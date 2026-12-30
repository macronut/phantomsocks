//go:build (linux || darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && bpf

package packet

import (
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"slices"

	"github.com/google/gopacket"
	"golang.org/x/net/bpf"

	"github.com/macronut/phantomsocks/internal/netutil"
)

// ErrBPFReadTimeout is returned by BPFFrameConn.ReadFrames when a read timeout expires.
var ErrBPFReadTimeout = errors.New("bpf read timeout")

// BPFFrameConn reads and writes raw link-layer frames on a BPF or AF_PACKET handle.
type BPFFrameConn interface {
	ReadFrames(onFrame func([]byte)) error
	WriteFrame(frame []byte) error
	Close() error
}

var rawHintMap = selectHints(
	"none",
	"https", "h2", "h3",
	"ipv4", "ipv6", "fakeip",
	"move", "strip", "fronting", "tls1.3",
	"ttl", "tcp-ttl", "w-md5", "tcp-badopt", "ipv6-ah", "ipv6-destopt", "ipv6-padn", "n-ack", "w-ack", "w-csum", "w-seq", "w-time", "oob",
	"tfo", "udp", "quic", "no-tcp", "delay", "race",
	"reverse", "ofo", "df", "sat", "rand", "rand-flow", "tcp-frag", "tls-frag", "tls-subfrag", "tls-diffver", "insecure", "tls-bad-fake", "keep-alive", "synx2", "udp-init-zero",
	"quic-frag", "quic-ttl", "quic-rand", "quic-reverse", "quic-bogus", "quic-ack",
)

var bpfMonitors deviceMonitorSet

func (rawBackend) Name() string { return "bpf" }

func (rawBackend) DefaultDevice() string {
	name, err := netutil.DefaultRouteDevice(nil)
	if err != nil {
		slog.Error("detect default device failed", "err", err)
	}
	return name
}

func ensureBPFMonitor(device string) bool {
	if !bpfMonitors.tryAdd(device) {
		return false
	}
	go monitorBPFDevice(device)
	return true
}

func ensureBPFMonitorForIP(ip net.IP) {
	if dev := interfaceNameForIP(ip); dev != "" {
		ensureBPFMonitor(dev)
	}
}

func (rawBackend) StartMonitor(devices []string) bool {
	started := false
	for _, dev := range devices {
		if ensureBPFMonitor(dev) {
			started = true
		}
	}
	return started
}

func (rawBackend) DialConnInfo(laddr, raddr *net.TCPAddr, cfg DialConfig, payload []byte) (net.Conn, *ConnectionInfo, error) {
	return dialTrackedHandshake(laddr, raddr, cfg, nil, ensureBPFMonitorForIP)
}

func buildBPFL3SYNFilter(l2 uint32) ([]bpf.RawInstruction, error) {
	// Inspect the IP version nibble directly so DLT_NULL/DLT_LOOP/DLT_RAW and AF_PACKET SOCK_DGRAM share one filter.
	prog := []bpf.Instruction{
		bpf.LoadAbsolute{Off: l2, Size: 1},                                        // 0: IP version byte
		bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0xf0},                            // 1: mask version nibble
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x40, SkipTrue: 1, SkipFalse: 0},     // 2: IPv4 -> 4
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x60, SkipTrue: 7, SkipFalse: 12},    // 3: IPv6 -> 11, else -> 16
		bpf.LoadAbsolute{Off: l2 + 9, Size: 1},                                    // 4: IPv4 proto
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 6, SkipTrue: 0, SkipFalse: 10},       // 5: TCP -> 6, else -> 16
		bpf.LoadAbsolute{Off: l2 + 6, Size: 2},                                    // 6: IPv4 flags+frag
		bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x1fff, SkipTrue: 8, SkipFalse: 0}, // 7: non-zero frag -> 16
		bpf.LoadMemShift{Off: l2},                                                 // 8: X = IPv4 header len
		bpf.LoadIndirect{Off: l2 + 13, Size: 1},                                   // 9: TCP flags (l2+X+13)
		bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x02, SkipTrue: 4, SkipFalse: 5},   // 10: SYN -> 15, else -> 16
		bpf.LoadAbsolute{Off: l2 + 6, Size: 1},                                    // 11: IPv6 NextHeader
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 6, SkipTrue: 0, SkipFalse: 3},        // 12: TCP -> 13, else -> 16
		bpf.LoadAbsolute{Off: l2 + 53, Size: 1},                                   // 13: TCP flags (l2+40+13)
		bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x02, SkipTrue: 0, SkipFalse: 1},   // 14: SYN -> 15, else -> 16
		bpf.RetConstant{Val: 65535},                                               // 15: accept
		bpf.RetConstant{Val: 0},                                                   // 16: reject
	}
	return bpf.Assemble(prog)
}

func sendDuplicateSYN(ipLayer gopacket.NetworkLayer, rawTCP []byte) {
	if len(rawTCP) >= 20 {
		tcpCopy := slices.Clone(rawTCP)
		tcpCopy[16] = 0
		tcpCopy[17] = 0
		binary.BigEndian.PutUint16(tcpCopy[16:18], computeTCPChecksum(ipLayer, tcpCopy))
		rawTCP = tcpCopy
	}
	if err := sendRawTCPBytes(ipLayer, rawTCP, false, 0, 1); err != nil {
		slog.Debug("BPF synx2 resend failed", "err", err)
	}
}

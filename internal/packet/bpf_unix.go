//go:build (darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && bpf

package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"unsafe"

	"github.com/google/gopacket"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"

	"github.com/macronut/phantomsocks/internal/netutil"
)

const (
	bpfDesiredBufLen  = 65536
	bpfFallbackBufLen = 32768
	bpfMaxDevices     = 256
)

var rawHintMap = selectHints(
	"none",
	"https", "h2", "h3",
	"ipv4", "ipv6", "fakeip",
	"move", "strip", "fronting", "tls1.3",
	"ttl", "w-md5", "n-ack", "w-ack", "w-csum", "w-seq", "w-time", "oob",
	"tfo", "udp", "quic", "no-tcp", "delay",
	"reverse", "ofo", "df", "sat", "rand", "tcp-frag", "tls-frag", "tls-subfrag", "tls-diffver", "insecure", "keep-alive", "synx2", "zero",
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

func bpfWordAlign(n int) int {
	return (n + unix.BPF_ALIGNMENT - 1) &^ (unix.BPF_ALIGNMENT - 1)
}

func openBPFFD() (int, error) {
	fd, err := unix.Open("/dev/bpf", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err == nil {
		return fd, nil
	}
	if !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.EBUSY) {
		return -1, fmt.Errorf("open /dev/bpf: %w", err)
	}

	var lastErr error = err
	for i := range bpfMaxDevices {
		path := fmt.Sprintf("/dev/bpf%d", i)
		fd, err = unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err == nil {
			return fd, nil
		}
		if errors.Is(err, unix.EBUSY) {
			lastErr = err
			continue
		}
		return -1, fmt.Errorf("open %s: %w", path, err)
	}
	return -1, fmt.Errorf("no available /dev/bpf device: %w", lastErr)
}

// buildBPFSYNFilter compiles a classic BPF program matching IPv4/IPv6 TCP packets with SYN set.
func buildBPFSYNFilter(dlt int) ([]bpf.RawInstruction, error) {
	var prog []bpf.Instruction
	switch dlt {
	case unix.DLT_EN10MB:
		// Ethernet header is 14 bytes; EtherType sits at bytes [12:14].
		prog = []bpf.Instruction{
			bpf.LoadAbsolute{Off: 12, Size: 2},                                        // 0: EtherType
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x0800, SkipTrue: 1, SkipFalse: 0},   // 1: IPv4 -> 3
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x86dd, SkipTrue: 7, SkipFalse: 12},  // 2: IPv6 -> 10, else -> 15
			bpf.LoadAbsolute{Off: 23, Size: 1},                                        // 3: IPv4 proto (14+9)
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: 6, SkipTrue: 0, SkipFalse: 10},       // 4: TCP -> 5, else -> 15
			bpf.LoadAbsolute{Off: 20, Size: 2},                                        // 5: IPv4 flags+frag (14+6)
			bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x1fff, SkipTrue: 8, SkipFalse: 0}, // 6: non-zero frag -> 15
			bpf.LoadMemShift{Off: 14},                                                 // 7: X = IPv4 header len
			bpf.LoadIndirect{Off: 27, Size: 1},                                        // 8: TCP flags (14+X+13)
			bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x02, SkipTrue: 4, SkipFalse: 5},   // 9: SYN -> 14, else -> 15
			bpf.LoadAbsolute{Off: 20, Size: 1},                                        // 10: IPv6 NextHeader (14+6)
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: 6, SkipTrue: 0, SkipFalse: 3},        // 11: TCP -> 12, else -> 15
			bpf.LoadAbsolute{Off: 67, Size: 1},                                        // 12: TCP flags (14+40+13)
			bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x02, SkipTrue: 0, SkipFalse: 1},   // 13: SYN -> 14, else -> 15
			bpf.RetConstant{Val: 65535},                                               // 14: accept
			bpf.RetConstant{Val: 0},                                                   // 15: reject
		}
	case unix.DLT_NULL, unix.DLT_LOOP, unix.DLT_RAW:
		l2 := uint32(0)
		if dlt != unix.DLT_RAW {
			l2 = 4
		}
		// Inspect the IP version nibble directly so DLT_NULL/DLT_LOOP work across endianness and AF_INET6 values.
		prog = []bpf.Instruction{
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
	default:
		return nil, fmt.Errorf("unsupported BPF datalink type %d", dlt)
	}
	return bpf.Assemble(prog)
}

func openBPFDevice(device string) (fd int, dlt int, bufLen int, err error) {
	if device == "" {
		return -1, 0, 0, fmt.Errorf("invalid BPF interface name %q", device)
	}

	fd, err = openBPFFD()
	if err != nil {
		return -1, 0, 0, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = unix.Close(fd)
		}
	}()

	// BIOCSBLEN must be configured before BIOCSETIF/BIOCSETLIF.
	if _, err := bpfSetBuflen(fd, bpfDesiredBufLen); err != nil {
		_, _ = bpfSetBuflen(fd, bpfFallbackBufLen)
	}

	if err = bpfSetInterface(fd, device); err != nil {
		return -1, 0, 0, fmt.Errorf("bind BPF to %s: %w", device, err)
	}

	bufLen, err = bpfGetBuflen(fd)
	if err != nil || bufLen <= 0 {
		return -1, 0, 0, fmt.Errorf("query BPF buffer length for %s: %w", device, err)
	}

	dlt, err = bpfGetDatalink(fd)
	if err != nil {
		return -1, 0, 0, fmt.Errorf("query BPF datalink type for %s: %w", device, err)
	}

	if err = bpfSetImmediate(fd, 1); err != nil {
		return -1, 0, 0, fmt.Errorf("enable BPF immediate mode for %s: %w", device, err)
	}

	// Ensure outbound SYN packets are visible for TCPHintSYNX2 and client window tracking.
	enableBPFSeeSent(fd)

	rawFilter, err := buildBPFSYNFilter(dlt)
	if err != nil {
		return -1, 0, 0, err
	}
	if err = bpfSetFilter(fd, rawFilter); err != nil {
		return -1, 0, 0, fmt.Errorf("attach BPF filter on %s: %w", device, err)
	}

	ok = true
	return fd, dlt, bufLen, nil
}

func monitorBPFDevice(device string) {
	defer bpfMonitors.remove(device)

	fd, dlt, bufLen, err := openBPFDevice(device)
	if err != nil {
		slog.Error("open BPF device failed", "device", device, "err", err)
		return
	}
	defer unix.Close(fd)

	handshakes.addMonitor()
	defer handshakes.removeMonitor()

	slog.Info("BPF monitoring device", "device", device, "dlt", dlt, "buflen", bufLen)

	buf := make([]byte, bufLen)
	for {
		n, err := unix.Read(fd, buf)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			slog.Error("BPF read failed", "device", device, "err", err)
			if errors.Is(err, unix.EBADF) || errors.Is(err, unix.ENXIO) || errors.Is(err, unix.ENETDOWN) {
				return
			}
			continue
		}

		parseBPFBuffer(buf[:n], func(frame []byte) {
			handleCapturedBPFFrame(dlt, frame, sendDuplicateSYN)
		})
	}
}

func parseBPFBuffer(buf []byte, onFrame func(frame []byte)) {
	// On macOS (XNU), SIZEOF_BPF_HDR is 18 bytes (excluding 2-byte struct tail padding),
	// so DLT_EN10MB sets bh_hdrlen = BPF_WORDALIGN(18+14)-14 = 18 < unix.SizeofBpfHdr (20).
	const minBpfHdrLen = int(unsafe.Offsetof(unix.BpfHdr{}.Hdrlen) + unsafe.Sizeof(unix.BpfHdr{}.Hdrlen))
	for offset := 0; offset+unix.SizeofBpfHdr <= len(buf); {
		hdr := (*unix.BpfHdr)(unsafe.Pointer(&buf[offset]))
		hdrLen := int(hdr.Hdrlen)
		capLen := int(hdr.Caplen)
		if hdrLen < minBpfHdrLen || capLen < 0 || offset+hdrLen+capLen > len(buf) {
			break
		}
		onFrame(buf[offset+hdrLen : offset+hdrLen+capLen])
		step := bpfWordAlign(hdrLen + capLen)
		if step <= 0 {
			break
		}
		offset += step
	}
}

func bpfFrameIPData(dlt int, frame []byte) ([]byte, bool) {
	switch dlt {
	case unix.DLT_EN10MB:
		if len(frame) < 14 {
			return nil, false
		}
		etherType := binary.BigEndian.Uint16(frame[12:14])
		if etherType != 0x0800 && etherType != 0x86dd {
			return nil, false
		}
		return frame[14:], true
	case unix.DLT_NULL, unix.DLT_LOOP:
		if len(frame) < 4 {
			return nil, false
		}
		return frame[4:], true
	case unix.DLT_RAW:
		return frame, true
	default:
		return nil, false
	}
}

func sendDuplicateSYN(ipLayer gopacket.NetworkLayer, rawTCP []byte) {
	if err := sendRawTCPBytes(ipLayer, rawTCP, false, 0, 1); err != nil {
		slog.Debug("BPF synx2 resend failed", "err", err)
	}
}

func handleCapturedBPFFrame(dlt int, frame []byte, dupSYN func(gopacket.NetworkLayer, []byte)) {
	ipData, ok := bpfFrameIPData(dlt, frame)
	if !ok {
		return
	}
	pkt, ok := parseCapturedIPTCP(ipData)
	if !ok {
		return
	}
	w := handshakes.lookup(pkt.handshakeKey())
	if w == nil {
		return
	}

	if !pkt.synAck {
		_, doSYNX2, _, _ := w.recordSYN(pkt.seq, pkt.window, pkt.flowLabel)
		if doSYNX2 && dupSYN != nil {
			ipLayer := pkt.outboundIPLayer(64)
			rawTCP := slices.Clone(pkt.rawTCP)
			go dupSYN(ipLayer, rawTCP)
		}
		return
	}

	_, clientWin, clientFlowLabel, _, _, _ := w.evaluateSYNACK(pkt.ack, false)
	w.deliver(pkt.buildClientConnInfo(clientWin, clientFlowLabel, 64, 64, nil, nil))
}

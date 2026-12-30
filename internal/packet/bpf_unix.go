//go:build (darwin || freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && bpf

package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync"
	"time"
	"unsafe"

	"github.com/google/gopacket"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

var bpfNonWritableDevs sync.Map // map[string]struct{}

func shouldDisableAutoFlowLabelPreBind(laddr *net.TCPAddr) bool {
	if laddr == nil || laddr.IP == nil {
		return false
	}
	dev := interfaceNameForIP(laddr.IP)
	if dev == "" {
		return false
	}
	_, nonWritable := bpfNonWritableDevs.Load(dev)
	return nonWritable
}

const (
	bpfDesiredBufLen  = 65536
	bpfFallbackBufLen = 32768
	bpfMaxDevices     = 256
)

func bpfWordAlign(n int) int {
	return (n + unix.BPF_ALIGNMENT - 1) &^ (unix.BPF_ALIGNMENT - 1)
}

func openBPFFDWithFlags(flags int) (int, error) {
	fd, err := unix.Open("/dev/bpf", flags, 0)
	if err == nil {
		return fd, nil
	}
	if !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.EBUSY) {
		return -1, fmt.Errorf("open /dev/bpf: %w", err)
	}

	var lastErr error = err
	for i := range bpfMaxDevices {
		path := fmt.Sprintf("/dev/bpf%d", i)
		fd, err = unix.Open(path, flags, 0)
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

func openBPFFD() (fd int, writable bool, err error) {
	fd, err = openBPFFDWithFlags(unix.O_RDWR | unix.O_CLOEXEC)
	if err == nil {
		return fd, true, nil
	}
	if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
		fd, err = openBPFFDWithFlags(unix.O_RDONLY | unix.O_CLOEXEC)
		if err == nil {
			return fd, false, nil
		}
	}
	return -1, false, err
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
		return buildBPFL3SYNFilter(l2)
	default:
		return nil, fmt.Errorf("unsupported BPF datalink type %d", dlt)
	}
	return bpf.Assemble(prog)
}

func openBPFDevice(device string) (fd int, dlt int, bufLen int, canWrite bool, err error) {
	if device == "" {
		return -1, 0, 0, false, fmt.Errorf("invalid BPF interface name %q", device)
	}

	var writable bool
	fd, writable, err = openBPFFD()
	if err != nil {
		return -1, 0, 0, false, err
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
		return -1, 0, 0, false, fmt.Errorf("bind BPF to %s: %w", device, err)
	}

	bufLen, err = bpfGetBuflen(fd)
	if err != nil || bufLen <= 0 {
		return -1, 0, 0, false, fmt.Errorf("query BPF buffer length for %s: %w", device, err)
	}

	dlt, err = bpfGetDatalink(fd)
	if err != nil {
		return -1, 0, 0, false, fmt.Errorf("query BPF datalink type for %s: %w", device, err)
	}

	if writable && dlt == unix.DLT_EN10MB {
		if err := unix.IoctlSetPointerInt(fd, unix.BIOCSHDRCMPLT, 1); err != nil {
			slog.Debug("BPF BIOCSHDRCMPLT failed, falling back to raw socket send", "device", device, "err", err)
		} else {
			canWrite = true
		}
	}

	if err = bpfSetImmediate(fd, 1); err != nil {
		return -1, 0, 0, false, fmt.Errorf("enable BPF immediate mode for %s: %w", device, err)
	}

	// Ensure outbound SYN packets are visible for TCPHintSYNX2 and client window tracking.
	enableBPFSeeSent(fd)

	rawFilter, err := buildBPFSYNFilter(dlt)
	if err != nil {
		return -1, 0, 0, false, err
	}
	if err = bpfSetFilter(fd, rawFilter); err != nil {
		return -1, 0, 0, false, fmt.Errorf("attach BPF filter on %s: %w", device, err)
	}

	ok = true
	return fd, dlt, bufLen, canWrite, nil
}

func monitorBPFDevice(device string) {
	defer bpfMonitors.remove(device)

	fd, dlt, bufLen, canWrite, err := openBPFDevice(device)
	if err != nil {
		slog.Error("open BPF device failed", "device", device, "err", err)
		return
	}
	if !canWrite {
		bpfNonWritableDevs.Store(device, struct{}{})
	} else {
		bpfNonWritableDevs.Delete(device)
	}
	var (
		writeMu    sync.Mutex
		closed     bool
		writeFrame func([]byte) error
	)
	defer func() {
		writeMu.Lock()
		closed = true
		_ = unix.Close(fd)
		writeMu.Unlock()
	}()

	if canWrite {
		writeFrame = func(raw []byte) error {
			writeMu.Lock()
			defer writeMu.Unlock()
			if closed {
				return errors.New("BPF device closed")
			}
			for {
				_, werr := unix.Write(fd, raw)
				if errors.Is(werr, unix.EINTR) {
					continue
				}
				return werr
			}
		}
	}

	handshakes.addMonitor()
	defer handshakes.removeMonitor()

	slog.Info("BPF monitoring device", "device", device, "dlt", dlt, "buflen", bufLen, "writable", canWrite)

	buf := make([]byte, bufLen)
	const maxBPFErrs = 64
	consecutiveErrs := 0
	backoff := 10 * time.Millisecond
	for {
		n, err := unix.Read(fd, buf)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			slog.Error("BPF read failed", "device", device, "err", err)
			if errors.Is(err, unix.EBADF) || errors.Is(err, unix.ENXIO) || errors.Is(err, unix.ENETDOWN) ||
				errors.Is(err, unix.ENODEV) || errors.Is(err, unix.EIO) || errors.Is(err, unix.EINVAL) {
				return
			}
			consecutiveErrs++
			if consecutiveErrs >= maxBPFErrs {
				return
			}
			time.Sleep(backoff)
			backoff = min(backoff*2, 500*time.Millisecond)
			continue
		}
		consecutiveErrs = 0
		backoff = 10 * time.Millisecond

		parseBPFBuffer(buf[:n], func(frame []byte) {
			handleCapturedBPFFrame(dlt, frame, writeFrame, sendDuplicateSYN)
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

func handleCapturedBPFFrame(dlt int, frame []byte, writeFrame func([]byte) error, dupSYN func(gopacket.NetworkLayer, []byte)) {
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
		if doSYNX2 {
			if dlt == unix.DLT_EN10MB && writeFrame != nil {
				frameCopy := slices.Clone(frame)
				ipLayer := pkt.outboundIPLayer(64)
				rawTCP := slices.Clone(pkt.rawTCP)
				go func() {
					if err := writeFrame(frameCopy); err != nil && dupSYN != nil {
						dupSYN(ipLayer, rawTCP)
					}
				}()
			} else if dupSYN != nil {
				ipLayer := pkt.outboundIPLayer(64)
				rawTCP := slices.Clone(pkt.rawTCP)
				go dupSYN(ipLayer, rawTCP)
			}
		}
		return
	}

	_, clientWin, clientFlowLabel, _, _, _ := w.evaluateSYNACK(pkt.ack, false)
	var (
		link     gopacket.LinkLayer
		sendLink func([]byte) error
	)
	if dlt == unix.DLT_EN10MB && writeFrame != nil {
		if eth := invertEthernetHeader(frame); eth != nil {
			link = eth
			sendLink = writeFrame
		}
	}
	w.deliver(pkt.buildClientConnInfo(clientWin, clientFlowLabel, 64, 64, link, sendLink))
}

type unixBPFFrameConn struct {
	fd  int
	buf []byte
}

// OpenBPFEthernet opens a read-write Ethernet /dev/bpf handle bound to device with rawFilter and readTimeout.
func OpenBPFEthernet(device string, rawFilter []bpf.RawInstruction, readTimeout time.Duration) (BPFFrameConn, error) {
	if device == "" {
		return nil, fmt.Errorf("invalid BPF interface name %q", device)
	}
	fd, err := openBPFFDWithFlags(unix.O_RDWR | unix.O_CLOEXEC)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = unix.Close(fd)
		}
	}()

	if _, err := bpfSetBuflen(fd, bpfDesiredBufLen); err != nil {
		_, _ = bpfSetBuflen(fd, bpfFallbackBufLen)
	}
	if err := bpfSetInterface(fd, device); err != nil {
		return nil, fmt.Errorf("bind BPF to %s: %w", device, err)
	}
	bufLen, err := bpfGetBuflen(fd)
	if err != nil || bufLen <= 0 {
		return nil, fmt.Errorf("query BPF buffer length for %s: %w", device, err)
	}
	dlt, err := bpfGetDatalink(fd)
	if err != nil {
		return nil, fmt.Errorf("query BPF datalink type for %s: %w", device, err)
	}
	if dlt != unix.DLT_EN10MB {
		return nil, fmt.Errorf("BPF device %s has unsupported datalink type %d (expected Ethernet)", device, dlt)
	}
	if err := unix.IoctlSetPointerInt(fd, unix.BIOCSHDRCMPLT, 1); err != nil {
		return nil, fmt.Errorf("enable BPF header complete on %s: %w", device, err)
	}
	if err := bpfSetImmediate(fd, 1); err != nil {
		return nil, fmt.Errorf("enable BPF immediate mode on %s: %w", device, err)
	}
	if readTimeout > 0 {
		if err := bpfSetTimeout(fd, readTimeout); err != nil {
			return nil, fmt.Errorf("set BPF read timeout on %s: %w", device, err)
		}
	}
	if len(rawFilter) > 0 {
		if err := bpfSetFilter(fd, rawFilter); err != nil {
			return nil, fmt.Errorf("attach BPF filter on %s: %w", device, err)
		}
	}

	ok = true
	return &unixBPFFrameConn{
		fd:  fd,
		buf: make([]byte, bufLen),
	}, nil
}

func (c *unixBPFFrameConn) ReadFrames(onFrame func([]byte)) error {
	for {
		n, err := unix.Read(c.fd, c.buf)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.ETIMEDOUT) {
				return ErrBPFReadTimeout
			}
			return err
		}
		if n == 0 {
			return ErrBPFReadTimeout
		}
		parseBPFBuffer(c.buf[:n], onFrame)
		return nil
	}
}

func (c *unixBPFFrameConn) WriteFrame(frame []byte) error {
	for {
		_, err := unix.Write(c.fd, frame)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err
	}
}

func (c *unixBPFFrameConn) Close() error {
	return unix.Close(c.fd)
}

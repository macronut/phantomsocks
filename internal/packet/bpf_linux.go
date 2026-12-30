//go:build linux && bpf

package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/google/gopacket"
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

func shouldDisableAutoFlowLabelPreBind(*net.TCPAddr) bool { return false }

func openAFPacketDevice(device string) (int, error) {
	if device == "" {
		return -1, fmt.Errorf("invalid interface name %q", device)
	}
	iface, err := net.InterfaceByName(device)
	if err != nil {
		return -1, fmt.Errorf("lookup interface %s: %w", device, err)
	}

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("open AF_PACKET socket on %s: %w", device, err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = unix.Close(fd)
		}
	}()

	rawFilter, err := buildBPFL3SYNFilter(0)
	if err != nil {
		return -1, err
	}
	if err := attachLinuxBPFFilter(fd, device, rawFilter); err != nil {
		return -1, err
	}

	sa := &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_ALL),
		Ifindex:  iface.Index,
	}
	if err := unix.Bind(fd, sa); err != nil {
		return -1, fmt.Errorf("bind AF_PACKET to %s: %w", device, err)
	}

	ok = true
	return fd, nil
}

func monitorBPFDevice(device string) {
	defer bpfMonitors.remove(device)

	fd, err := openAFPacketDevice(device)
	if err != nil {
		slog.Error("open AF_PACKET device failed", "device", device, "err", err)
		return
	}
	var (
		sendMu sync.RWMutex
		closed bool
	)
	defer func() {
		sendMu.Lock()
		closed = true
		_ = unix.Close(fd)
		sendMu.Unlock()
	}()

	sendFrame := func(to *unix.SockaddrLinklayer, payload []byte) error {
		sendMu.RLock()
		defer sendMu.RUnlock()
		if closed {
			return errors.New("AF_PACKET device closed")
		}
		for {
			err := unix.Sendto(fd, payload, 0, to)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
	}

	handshakes.addMonitor()
	defer handshakes.removeMonitor()

	slog.Info("AF_PACKET monitoring device", "device", device)

	buf := make([]byte, 65536)
	const maxAFPacketErrs = 64
	consecutiveErrs := 0
	backoff := 10 * time.Millisecond
	for {
		n, sa, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			slog.Error("AF_PACKET recv failed", "device", device, "err", err)
			if errors.Is(err, unix.EBADF) || errors.Is(err, unix.ENXIO) || errors.Is(err, unix.ENETDOWN) ||
				errors.Is(err, unix.ENODEV) || errors.Is(err, unix.EIO) || errors.Is(err, unix.EINVAL) {
				return
			}
			consecutiveErrs++
			if consecutiveErrs >= maxAFPacketErrs {
				return
			}
			time.Sleep(backoff)
			backoff = min(backoff*2, 500*time.Millisecond)
			continue
		}
		consecutiveErrs = 0
		backoff = 10 * time.Millisecond
		from, _ := sa.(*unix.SockaddrLinklayer)
		handleCapturedAFPacket(buf[:n], from, sendFrame, sendDuplicateSYN)
	}
}

func afPacketTargetAddr(from *unix.SockaddrLinklayer, isIPv6 bool) *unix.SockaddrLinklayer {
	if from == nil || from.Ifindex <= 0 {
		return nil
	}
	proto := uint16(unix.ETH_P_IP)
	if isIPv6 {
		proto = unix.ETH_P_IPV6
	}
	return &unix.SockaddrLinklayer{
		Protocol: htons(proto),
		Ifindex:  from.Ifindex,
		Halen:    from.Halen,
		Addr:     from.Addr,
	}
}

func handleCapturedAFPacket(
	ipData []byte,
	from *unix.SockaddrLinklayer,
	sendLinkFrame func(*unix.SockaddrLinklayer, []byte) error,
	dupSYN func(gopacket.NetworkLayer, []byte),
) {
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
			// On AF_PACKET SOCK_DGRAM, outgoing frames populate from.Addr with the
			// local interface's source MAC rather than the gateway's MAC; send the
			// duplicate SYN through the raw IP socket so routing/ARP resolves dst MAC.
			ipLayer := pkt.outboundIPLayer(64)
			rawTCP := slices.Clone(pkt.rawTCP)
			go dupSYN(ipLayer, rawTCP)
		}
		return
	}

	_, clientWin, clientFlowLabel, _, _, _ := w.evaluateSYNACK(pkt.ack, false)
	var writeFrame func([]byte) error
	if target := afPacketTargetAddr(from, pkt.isIPv6); target != nil && sendLinkFrame != nil {
		writeFrame = func(raw []byte) error {
			return sendLinkFrame(target, raw)
		}
	}
	w.deliver(pkt.buildClientConnInfo(clientWin, clientFlowLabel, 64, 64, nil, writeFrame))
}

type linuxAFPacketFrameConn struct {
	fd  int
	buf []byte
}

func attachLinuxBPFFilter(fd int, device string, rawFilter []bpf.RawInstruction) error {
	if len(rawFilter) == 0 {
		return nil
	}
	insns := make([]unix.SockFilter, len(rawFilter))
	for i, ins := range rawFilter {
		insns[i] = unix.SockFilter{
			Code: ins.Op,
			Jt:   ins.Jt,
			Jf:   ins.Jf,
			K:    ins.K,
		}
	}
	fprog := unix.SockFprog{
		Len:    uint16(len(insns)),
		Filter: &insns[0],
	}
	err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog)
	runtime.KeepAlive(insns)
	if err != nil {
		return fmt.Errorf("attach BPF filter on %s: %w", device, err)
	}
	return nil
}

// OpenBPFEthernet opens an AF_PACKET SOCK_RAW Ethernet handle bound to device with rawFilter and readTimeout.
func OpenBPFEthernet(device string, rawFilter []bpf.RawInstruction, readTimeout time.Duration) (BPFFrameConn, error) {
	if device == "" {
		return nil, fmt.Errorf("invalid interface name %q", device)
	}
	iface, err := net.InterfaceByName(device)
	if err != nil {
		return nil, fmt.Errorf("lookup interface %s: %w", device, err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open AF_PACKET raw socket on %s: %w", device, err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = unix.Close(fd)
		}
	}()

	if err := attachLinuxBPFFilter(fd, device, rawFilter); err != nil {
		return nil, err
	}
	if readTimeout > 0 {
		tv := unix.NsecToTimeval(readTimeout.Nanoseconds())
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return nil, fmt.Errorf("set AF_PACKET read timeout on %s: %w", device, err)
		}
	}
	sa := &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_ALL),
		Ifindex:  iface.Index,
	}
	if err := unix.Bind(fd, sa); err != nil {
		return nil, fmt.Errorf("bind AF_PACKET raw socket to %s: %w", device, err)
	}

	ok = true
	return &linuxAFPacketFrameConn{
		fd:  fd,
		buf: make([]byte, 65536),
	}, nil
}

func (c *linuxAFPacketFrameConn) ReadFrames(onFrame func([]byte)) error {
	for {
		n, _, err := unix.Recvfrom(c.fd, c.buf, 0)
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
		onFrame(c.buf[:n])
		return nil
	}
}

func (c *linuxAFPacketFrameConn) WriteFrame(frame []byte) error {
	for {
		err := unix.Send(c.fd, frame, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err
	}
}

func (c *linuxAFPacketFrameConn) Close() error {
	return unix.Close(c.fd)
}

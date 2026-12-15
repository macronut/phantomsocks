//go:build tunnel && linux

package tunproxy

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
)

const (
	tunDevicePath    = "/dev/net/tun"
	maxMultiQueueFDs = 4
)

// Server owns a Linux TUN interface and its attached gVisor netstack.
type Server struct {
	name      string
	fds       []int
	stack     *Stack
	closeOnce sync.Once
}

// Name returns the actual Linux TUN interface name assigned by the kernel.
func (s *Server) Name() string {
	if s == nil {
		return ""
	}
	return s.name
}

// Close stops the gVisor stack and closes all underlying TUN file descriptors.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	var closeErr error
	s.closeOnce.Do(func() {
		if s.stack != nil {
			// Stack.Close waits for fdbased readv dispatchers to stop before
			// closing the TUN fds.
			closeErr = s.stack.Close()
		}
		for _, fd := range s.fds {
			if err := unix.Close(fd); err != nil && closeErr == nil {
				closeErr = err
			}
		}
	})
	return closeErr
}

// Start creates or attaches a Linux TUN interface, configures its MTU/IPs,
// attaches a gVisor netstack, and optionally runs the post-up script.
func Start(opts Options) (*Server, error) {
	name, fds, err := openLinuxTUN(opts)
	if err != nil {
		return nil, err
	}

	closeFDs := func() {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
	}

	if err := configureLinuxInterface(name, opts); err != nil {
		closeFDs()
		return nil, err
	}

	ep, err := fdbased.New(&fdbased.Options{
		FDs:                fds,
		MTU:                uint32(opts.MTU),
		EthernetHeader:     false,
		PacketDispatchMode: fdbased.Readv,
	})
	if err != nil {
		closeFDs()
		return nil, fmt.Errorf("create gVisor fdbased endpoint: %w", err)
	}

	st, err := NewStack(ep, StackConfig{})
	if err != nil {
		closeFDs()
		return nil, err
	}

	srv := &Server{
		name:  name,
		fds:   fds,
		stack: st,
	}

	if opts.Script != "" {
		if err := runPostUpScript(opts.Script, name, opts.MTU); err != nil {
			_ = srv.Close()
			return nil, err
		}
	}

	return srv, nil
}

// StartFromFD attaches a gVisor netstack to an already-open TUN file descriptor
// (for example, one obtained from Android VpnService.Builder.establish().detachFd()).
// Ownership of fd transfers to the returned Server on success; on error, fd is
// not closed so the caller retains responsibility for it.
func StartFromFD(fd int, mtu int, cfg StackConfig) (*Server, error) {
	if fd < 0 {
		return nil, fmt.Errorf("invalid TUN file descriptor %d", fd)
	}
	if mtu == 0 {
		mtu = DefaultMTU
	}
	if mtu < MinMTU || mtu > MaxMTU {
		return nil, fmt.Errorf("TUN MTU %d out of range [%d, %d]", mtu, MinMTU, MaxMTU)
	}

	ep, err := fdbased.New(&fdbased.Options{
		FDs:                []int{fd},
		MTU:                uint32(mtu),
		EthernetHeader:     false,
		PacketDispatchMode: fdbased.Readv,
	})
	if err != nil {
		return nil, fmt.Errorf("create gVisor fdbased endpoint: %w", err)
	}

	st, err := NewStack(ep, cfg)
	if err != nil {
		return nil, err
	}

	return &Server{
		name:  fmt.Sprintf("fd:%d", fd),
		fds:   []int{fd},
		stack: st,
	}, nil
}

func openLinuxTUN(opts Options) (string, []int, error) {
	queues := 1
	if opts.MultiQueue {
		queues = min(max(runtime.NumCPU(), 2), maxMultiQueueFDs)
	}

	flags := uint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if opts.MultiQueue {
		flags |= unix.IFF_MULTI_QUEUE
	}

	fds := make([]int, 0, queues)
	actualName := opts.Name
	for i := range queues {
		fd, err := unix.Open(tunDevicePath, unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil {
			for _, openFD := range fds {
				_ = unix.Close(openFD)
			}
			return "", nil, fmt.Errorf("open %s: %w", tunDevicePath, err)
		}

		ifr, err := unix.NewIfreq(actualName)
		if err != nil {
			_ = unix.Close(fd)
			for _, openFD := range fds {
				_ = unix.Close(openFD)
			}
			return "", nil, fmt.Errorf("prepare TUN ifreq %q: %w", actualName, err)
		}
		ifr.SetUint16(flags)

		if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
			_ = unix.Close(fd)
			for _, openFD := range fds {
				_ = unix.Close(openFD)
			}
			return "", nil, fmt.Errorf("TUNSETIFF %q (queue %d): %w", actualName, i, err)
		}

		if i == 0 {
			actualName = ifr.Name()
		}
		fds = append(fds, fd)
	}

	return actualName, fds, nil
}

func configureLinuxInterface(name string, opts Options) error {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return fmt.Errorf("lookup TUN interface %q: %w", name, err)
	}

	nlfd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("open netlink route socket: %w", err)
	}
	defer unix.Close(nlfd)

	tv := unix.Timeval{Sec: 5}
	_ = unix.SetsockoptTimeval(nlfd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	if err := unix.Bind(nlfd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("bind netlink route socket: %w", err)
	}

	var seq uint32 = 1
	linkMsg := buildNewLinkMsg(seq, iface.Index, uint32(opts.MTU))
	if err := sendNetlinkAndWaitAck(nlfd, linkMsg, seq); err != nil {
		return fmt.Errorf("configure TUN link %q (mtu=%d, up): %w", name, opts.MTU, err)
	}

	for _, prefix := range opts.Addresses {
		seq++
		addrMsg := buildNewAddrMsg(seq, iface.Index, prefix)
		if err := sendNetlinkAndWaitAck(nlfd, addrMsg, seq); err != nil {
			return fmt.Errorf("assign TUN address %s on %q: %w", prefix, name, err)
		}
	}

	return nil
}

func buildNewLinkMsg(seq uint32, ifIndex int, mtu uint32) []byte {
	const (
		nlHdrLen   = unix.SizeofNlMsghdr  // 16
		ifInfoLen  = unix.SizeofIfInfomsg // 16
		mtuAttrLen = unix.SizeofRtAttr + 4
		totalLen   = nlHdrLen + ifInfoLen + mtuAttrLen
	)

	buf := make([]byte, totalLen)
	// nlmsghdr
	binary.NativeEndian.PutUint32(buf[0:4], totalLen)
	binary.NativeEndian.PutUint16(buf[4:6], unix.RTM_NEWLINK)
	binary.NativeEndian.PutUint16(buf[6:8], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	binary.NativeEndian.PutUint32(buf[8:12], seq)
	// ifinfomsg
	buf[nlHdrLen] = unix.AF_UNSPEC
	binary.NativeEndian.PutUint32(buf[nlHdrLen+4:nlHdrLen+8], uint32(ifIndex))
	binary.NativeEndian.PutUint32(buf[nlHdrLen+8:nlHdrLen+12], unix.IFF_UP)
	binary.NativeEndian.PutUint32(buf[nlHdrLen+12:nlHdrLen+16], unix.IFF_UP)
	// IFLA_MTU rtattr
	off := nlHdrLen + ifInfoLen
	binary.NativeEndian.PutUint16(buf[off:off+2], mtuAttrLen)
	binary.NativeEndian.PutUint16(buf[off+2:off+4], unix.IFLA_MTU)
	binary.NativeEndian.PutUint32(buf[off+4:off+8], mtu)
	return buf
}

func buildNewAddrMsg(seq uint32, ifIndex int, prefix netip.Prefix) []byte {
	addr := prefix.Addr()
	var (
		family    uint8
		flags     uint8
		addrBytes []byte
	)
	if addr.Is4() {
		family = unix.AF_INET
		b := addr.As4()
		addrBytes = b[:]
	} else {
		family = unix.AF_INET6
		flags = unix.IFA_F_NODAD
		b := addr.As16()
		addrBytes = b[:]
	}

	const (
		nlHdrLen  = unix.SizeofNlMsghdr  // 16
		ifAddrLen = unix.SizeofIfAddrmsg // 8
	)
	attrLen := unix.SizeofRtAttr + len(addrBytes)
	totalLen := nlHdrLen + ifAddrLen + 2*attrLen

	buf := make([]byte, totalLen)
	// nlmsghdr
	binary.NativeEndian.PutUint32(buf[0:4], uint32(totalLen))
	binary.NativeEndian.PutUint16(buf[4:6], unix.RTM_NEWADDR)
	binary.NativeEndian.PutUint16(buf[6:8], unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_REPLACE)
	binary.NativeEndian.PutUint32(buf[8:12], seq)
	// ifaddrmsg
	buf[nlHdrLen] = family
	buf[nlHdrLen+1] = uint8(prefix.Bits())
	buf[nlHdrLen+2] = flags
	buf[nlHdrLen+3] = unix.RT_SCOPE_UNIVERSE
	binary.NativeEndian.PutUint32(buf[nlHdrLen+4:nlHdrLen+8], uint32(ifIndex))

	// IFA_LOCAL
	off := nlHdrLen + ifAddrLen
	binary.NativeEndian.PutUint16(buf[off:off+2], uint16(attrLen))
	binary.NativeEndian.PutUint16(buf[off+2:off+4], unix.IFA_LOCAL)
	copy(buf[off+4:off+attrLen], addrBytes)

	// IFA_ADDRESS
	off += attrLen
	binary.NativeEndian.PutUint16(buf[off:off+2], uint16(attrLen))
	binary.NativeEndian.PutUint16(buf[off+2:off+4], unix.IFA_ADDRESS)
	copy(buf[off+4:off+attrLen], addrBytes)

	return buf
}

func sendNetlinkAndWaitAck(fd int, msg []byte, seq uint32) error {
	dst := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Sendto(fd, msg, 0, dst); err != nil {
		return err
	}

	reply := make([]byte, 4096)
	for {
		n, _, err := unix.Recvfrom(fd, reply, 0)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return err
		}
		done, err := parseNetlinkAck(reply[:n], seq)
		if err != nil || done {
			return err
		}
	}
}

func parseNetlinkAck(buf []byte, seq uint32) (bool, error) {
	const hdrLen = unix.SizeofNlMsghdr
	for len(buf) >= hdrLen {
		msgLen := int(binary.NativeEndian.Uint32(buf[0:4]))
		msgType := binary.NativeEndian.Uint16(buf[4:6])
		msgSeq := binary.NativeEndian.Uint32(buf[8:12])
		if msgLen < hdrLen || msgLen > len(buf) {
			return false, fmt.Errorf("malformed netlink message length %d (remaining %d)", msgLen, len(buf))
		}
		if msgSeq == seq && msgType == unix.NLMSG_ERROR {
			data := buf[hdrLen:msgLen]
			if len(data) < 4 {
				return false, fmt.Errorf("short netlink error reply (%d bytes)", len(data))
			}
			errno := int32(binary.NativeEndian.Uint32(data[:4]))
			if errno == 0 {
				return true, nil
			}
			return false, unix.Errno(-errno)
		}
		aligned := (msgLen + unix.NLMSG_ALIGNTO - 1) &^ (unix.NLMSG_ALIGNTO - 1)
		if aligned >= len(buf) {
			break
		}
		buf = buf[aligned:]
	}
	return false, nil
}

func runPostUpScript(script, name string, mtu int) error {
	args := strings.Fields(script)
	if len(args) == 0 {
		return nil
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = append(os.Environ(),
		"TUN_NAME="+name,
		fmt.Sprintf("TUN_MTU=%d", mtu),
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("run TUN post-up script %q: %w (output: %s)", script, err, strings.TrimSpace(string(out)))
	}
	return nil
}

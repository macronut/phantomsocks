//go:build tunnel && darwin

package tunproxy

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	sysprotoControl = 2 // SYSPROTO_CONTROL in Darwin <sys/sys_domain.h>
	utunControlName = "com.apple.net.utun_control"
	utunOptIfname   = 2
	utunPIHeaderLen = 4
)

// Server owns a Darwin utun interface (macOS/iOS) and its attached gVisor netstack.
type Server struct {
	name      string
	fd        int
	bridge    *PacketBridge
	readDone  chan struct{}
	closeOnce sync.Once
}

// Name returns the actual utun interface name assigned by the kernel.
func (s *Server) Name() string {
	if s == nil {
		return ""
	}
	return s.name
}

// Close shuts down the gVisor stack and closes the underlying utun file descriptor.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	var closeErr error
	s.closeOnce.Do(func() {
		if s.fd >= 0 {
			if err := unix.Close(s.fd); err != nil {
				closeErr = err
			}
		}
		if s.readDone != nil {
			<-s.readDone
		}
		if s.bridge != nil {
			if err := s.bridge.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
	})
	return closeErr
}

// Start creates a macOS utun interface, configures its MTU/IPs via ifconfig,
// attaches a gVisor netstack, and optionally runs the post-up script.
func Start(opts Options) (*Server, error) {
	name, fd, err := openDarwinUTUN(opts.Name)
	if err != nil {
		return nil, err
	}

	if err := configureDarwinInterface(name, opts); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}

	srv, err := startDarwinFromFD(name, fd, opts.MTU, StackConfig{})
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}

	if opts.Script != "" {
		if err := runDarwinPostUpScript(opts.Script, name, opts.MTU); err != nil {
			_ = srv.Close()
			return nil, err
		}
	}
	return srv, nil
}

// StartFromFD attaches a gVisor netstack to an already-open Darwin utun file
// descriptor (handling the 4-byte AF_INET/AF_INET6 utun PI header). Ownership
// of fd transfers to the returned Server on success.
func StartFromFD(fd int, mtu int, cfg StackConfig) (*Server, error) {
	if fd < 0 {
		return nil, fmt.Errorf("invalid TUN file descriptor %d", fd)
	}
	return startDarwinFromFD(fmt.Sprintf("fd:%d", fd), fd, mtu, cfg)
}

func startDarwinFromFD(name string, fd int, mtu int, cfg StackConfig) (*Server, error) {
	if mtu == 0 {
		mtu = DefaultMTU
	}
	if mtu < MinMTU || mtu > MaxMTU {
		return nil, fmt.Errorf("TUN MTU %d out of range [%d, %d]", mtu, MinMTU, MaxMTU)
	}

	var writeMu sync.Mutex
	writeBuf := make([]byte, utunPIHeaderLen+mtu+64)
	bridge, err := NewPacketBridge(mtu, cfg, func(packet []byte, family int) {
		var af uint32
		switch family {
		case 4:
			af = unix.AF_INET
		case 6:
			af = unix.AF_INET6
		default:
			return
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		needed := utunPIHeaderLen + len(packet)
		if cap(writeBuf) < needed {
			writeBuf = make([]byte, needed)
		}
		frame := writeBuf[:needed]
		binary.BigEndian.PutUint32(frame[:utunPIHeaderLen], af)
		copy(frame[utunPIHeaderLen:], packet)
		for {
			_, err := unix.Write(fd, frame)
			if err == unix.EINTR {
				continue
			}
			return
		}
	})
	if err != nil {
		return nil, err
	}

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, utunPIHeaderLen+mtu+64)
		for {
			n, err := unix.Read(fd, buf)
			if err != nil {
				if err == unix.EINTR {
					continue
				}
				return
			}
			if n <= utunPIHeaderLen {
				continue
			}
			_ = bridge.InjectInbound(buf[utunPIHeaderLen:n])
		}
	}()

	return &Server{
		name:     name,
		fd:       fd,
		bridge:   bridge,
		readDone: readDone,
	}, nil
}

func openDarwinUTUN(requested string) (string, int, error) {
	var unit uint32
	if strings.HasPrefix(requested, "utun") {
		if suffix := strings.TrimPrefix(requested, "utun"); suffix != "" {
			n, err := strconv.Atoi(suffix)
			if err != nil || n < 0 {
				return "", -1, fmt.Errorf("invalid Darwin utun name %q", requested)
			}
			unit = uint32(n + 1)
		}
	}

	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		return "", -1, fmt.Errorf("open AF_SYSTEM control socket: %w", err)
	}
	unix.CloseOnExec(fd)

	ctlInfo := &unix.CtlInfo{}
	copy(ctlInfo.Name[:], utunControlName)
	if err := unix.IoctlCtlInfo(fd, ctlInfo); err != nil {
		_ = unix.Close(fd)
		return "", -1, fmt.Errorf("CTLIOCGINFO %s: %w", utunControlName, err)
	}

	if err := unix.Connect(fd, &unix.SockaddrCtl{ID: ctlInfo.Id, Unit: unit}); err != nil {
		_ = unix.Close(fd)
		return "", -1, fmt.Errorf("connect utun control socket: %w", err)
	}

	name, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfname)
	if err != nil {
		_ = unix.Close(fd)
		return "", -1, fmt.Errorf("query utun interface name: %w", err)
	}
	name = strings.TrimRight(name, "\x00")
	return name, fd, nil
}

func configureDarwinInterface(name string, opts Options) error {
	if out, err := exec.Command("ifconfig", name, "mtu", strconv.Itoa(opts.MTU), "up").CombinedOutput(); err != nil {
		return fmt.Errorf("configure utun %q mtu=%d: %w (output: %s)", name, opts.MTU, err, strings.TrimSpace(string(out)))
	}
	for _, prefix := range opts.Addresses {
		addr := prefix.Addr()
		var cmd *exec.Cmd
		if addr.Is4() {
			cmd = exec.Command("ifconfig", name, "inet", prefix.String(), addr.String(), "up")
		} else {
			cmd = exec.Command("ifconfig", name, "inet6", prefix.String(), "up")
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("assign utun address %s on %q: %w (output: %s)", prefix, name, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func runDarwinPostUpScript(script, name string, mtu int) error {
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

//go:build (solaris || illumos) && bpf

package packet

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

//go:cgo_import_dynamic libc_ioctl ioctl "libc.so"

//go:linkname procSolarisIoctl libc_ioctl
var procSolarisIoctl uintptr

//go:linkname syscall_sysvicall6 syscall.sysvicall6
func syscall_sysvicall6(trap, nargs, a1, a2, a3, a4, a5, a6 uintptr) (r1, r2 uintptr, err syscall.Errno)

func solarisIoctlPtr(fd, req int, arg unsafe.Pointer) error {
	_, _, e1 := syscall_sysvicall6(uintptr(unsafe.Pointer(&procSolarisIoctl)), 3, uintptr(fd), uintptr(req), uintptr(arg), 0, 0, 0)
	if e1 != 0 {
		return e1
	}
	return nil
}

func enableBPFSeeSent(fd int) {
	_ = unix.IoctlSetPointerInt(fd, unix.BIOCSSEESENT, 1)
}

func bpfSetBuflen(fd, size int) (int, error) {
	if err := unix.IoctlSetPointerInt(fd, unix.BIOCSBLEN, size); err != nil {
		return 0, err
	}
	return unix.IoctlGetInt(fd, unix.BIOCGBLEN)
}

func bpfSetInterface(fd int, device string) error {
	if device == "" {
		return fmt.Errorf("invalid BPF interface name %q", device)
	}
	var lif unix.Lifreq
	if err := lif.SetName(device); err != nil {
		return fmt.Errorf("invalid BPF interface name %q: %w", device, err)
	}
	if err := unix.IoctlLifreq(fd, unix.BIOCSETLIF, &lif); err != nil {
		if errors.Is(err, unix.ENOTTY) || errors.Is(err, unix.EINVAL) {
			return unix.IoctlLifreq(fd, unix.BIOCSETIF, &lif)
		}
		return err
	}
	return nil
}

func bpfGetBuflen(fd int) (int, error) {
	return unix.IoctlGetInt(fd, unix.BIOCGBLEN)
}

func bpfGetDatalink(fd int) (int, error) {
	return unix.IoctlGetInt(fd, unix.BIOCGDLT)
}

func bpfSetImmediate(fd, enable int) error {
	return unix.IoctlSetPointerInt(fd, unix.BIOCIMMEDIATE, enable)
}

func bpfSetTimeout(fd int, timeout time.Duration) error {
	tv := unix.NsecToTimeval(timeout.Nanoseconds())
	return solarisIoctlPtr(fd, unix.BIOCSRTIMEOUT, unsafe.Pointer(&tv))
}

func bpfSetFilter(fd int, rawFilter []bpf.RawInstruction) error {
	if len(rawFilter) == 0 {
		return nil
	}
	insns := make([]unix.BpfInsn, len(rawFilter))
	for i, ins := range rawFilter {
		insns[i] = unix.BpfInsn{
			Code: ins.Op,
			Jt:   ins.Jt,
			Jf:   ins.Jf,
			K:    ins.K,
		}
	}
	prog := unix.BpfProgram{
		Len:   uint32(len(insns)),
		Insns: &insns[0],
	}
	err := solarisIoctlPtr(fd, unix.BIOCSETF, unsafe.Pointer(&prog))
	runtime.KeepAlive(insns)
	return err
}

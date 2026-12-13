//go:build (darwin || freebsd || openbsd || netbsd || dragonfly) && rawsocket

package packet

import (
	"fmt"
	"syscall"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

func bpfSetBuflen(fd, size int) (int, error) {
	return syscall.SetBpfBuflen(fd, size)
}

func bpfSetInterface(fd int, device string) error {
	if device == "" || len(device) >= unix.IFNAMSIZ {
		return fmt.Errorf("invalid BPF interface name %q", device)
	}
	return syscall.SetBpfInterface(fd, device)
}

func bpfGetBuflen(fd int) (int, error) {
	return syscall.BpfBuflen(fd)
}

func bpfGetDatalink(fd int) (int, error) {
	return syscall.BpfDatalink(fd)
}

func bpfSetImmediate(fd, enable int) error {
	return syscall.SetBpfImmediate(fd, enable)
}

func bpfSetFilter(fd int, rawFilter []bpf.RawInstruction) error {
	insns := make([]syscall.BpfInsn, len(rawFilter))
	for i, ins := range rawFilter {
		insns[i] = syscall.BpfInsn{
			Code: ins.Op,
			Jt:   ins.Jt,
			Jf:   ins.Jf,
			K:    ins.K,
		}
	}
	return syscall.SetBpf(fd, insns)
}

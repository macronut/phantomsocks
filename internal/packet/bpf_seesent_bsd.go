//go:build (darwin || freebsd || netbsd || dragonfly) && bpf

package packet

import "golang.org/x/sys/unix"

func enableBPFSeeSent(fd int) {
	_ = unix.IoctlSetPointerInt(fd, unix.BIOCSSEESENT, 1)
}

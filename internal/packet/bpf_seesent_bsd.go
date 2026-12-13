//go:build (darwin || freebsd || netbsd || dragonfly) && rawsocket

package packet

import "golang.org/x/sys/unix"

func enableBPFSeeSent(fd int) {
	_ = unix.IoctlSetPointerInt(fd, unix.BIOCSSEESENT, 1)
}

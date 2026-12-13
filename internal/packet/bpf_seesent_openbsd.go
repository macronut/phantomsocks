//go:build openbsd && rawsocket

package packet

import "golang.org/x/sys/unix"

func enableBPFSeeSent(fd int) {
	// BIOCSDIRFILT=0 disables direction filtering so both inbound and outbound packets are captured.
	_ = unix.IoctlSetPointerInt(fd, unix.BIOCSDIRFILT, 0)
}

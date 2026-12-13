package sysproxy

import (
	"errors"
	"path/filepath"
	"syscall"
)

// A FIFO with no reader indicates that runsv has exited. Permission and
// other I/O errors must not be mistaken for an inactive supervisor.
func init() {
	supervisorGone = func(dir string) bool {
		fd, err := syscall.Open(filepath.Join(dir, "supervise", "ok"), syscall.O_WRONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
		if err == nil {
			syscall.Close(fd)
			return false
		}
		return errors.Is(err, syscall.ENXIO)
	}
}

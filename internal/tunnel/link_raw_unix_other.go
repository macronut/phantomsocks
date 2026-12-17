//go:build tunnel && ((freebsd && rawsocket) || ((freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && bpf))

package tunnel

func bindRawSocketDevice(int, string) error {
	return nil
}

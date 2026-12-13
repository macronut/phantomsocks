//go:build tunnel && (freebsd || openbsd || netbsd || dragonfly || solaris || illumos) && rawsocket

package tunnel

func bindRawSocketDevice(int, string) error {
	return nil
}

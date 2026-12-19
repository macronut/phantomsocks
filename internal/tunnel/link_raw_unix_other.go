//go:build tunnel && freebsd && rawsocket

package tunnel

func bindRawSocketDevice(int, string) error {
	return nil
}

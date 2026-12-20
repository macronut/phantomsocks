//go:build wireguard

package wireguard

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/macronut/phantomsocks/internal/packet"
	"golang.zx2c4.com/wireguard/conn"
)

func TestOuterSessionRecovery(t *testing.T) {
	attempts := 0
	b, peer, err := newOuterBind("peer.invalid:51820", func(host string, port int) (net.Conn, error) {
		attempts++
		if host != "peer.invalid" || port != 51820 {
			t.Fatal("incorrect peer")
		}
		if attempts == 1 {
			return nil, net.ErrClosed
		}
		a, z := net.Pipe()
		a.SetDeadline(time.Now().Add(3 * time.Second))
		go func() {
			defer z.Close()
			var p [1]byte
			if _, err := z.Read(p[:]); err == nil {
				z.Write(p[:])
			}
		}()
		return a, nil
	}, packet.UDPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	f, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	send := func() error { return b.Send([][]byte{{42}}, &conn.StdNetEndpoint{AddrPort: peer}) }
	if !errors.Is(send(), net.ErrClosed) {
		t.Fatal("unexpected fallback after dial error")
	}
	for i := 0; i < 2; i++ {
		if err := send(); err != nil {
			if i != 1 {
				t.Fatal(err)
			}
			if err = send(); err != nil {
				t.Fatal(err)
			}
		}
		buf := [][]byte{{0}}
		sizes := make([]int, 1)
		eps := make([]conn.Endpoint, 1)
		if _, err := f[0](buf, sizes, eps); err != nil || buf[0][0] != 42 || sizes[0] != 1 {
			t.Fatalf("read: %v", err)
		}
	}
	if attempts != 3 {
		t.Fatal(attempts)
	}
	b.Close()
	if _, err := f[0](nil, nil, nil); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

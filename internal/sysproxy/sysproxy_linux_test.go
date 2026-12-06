package sysproxy

import (
	"crypto/tls"
	"net"
	"testing"
)

func TestSetKeepAliveTLS(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if err := SetKeepAlive(conn); err != nil {
		t.Fatal(err)
	}
	if err := SetKeepAlive(tls.Server(conn, &tls.Config{})); err != nil {
		t.Fatal(err)
	}
}

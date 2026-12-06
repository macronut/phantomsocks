package proxy_test

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/proxy/httpproxy"
	"github.com/macronut/phantomsocks/internal/proxy/socksproxy"
	"github.com/macronut/phantomsocks/internal/socks5"
)

func TestProxyConnect(t *testing.T) {
	// Keep routing local and restore package configuration after the test.
	profile, outbound := config.DefaultProfile, config.DefaultOutbound
	config.DefaultProfile = &config.Profile{DomainMap: make(map[string]*config.Outbound)}
	config.DefaultOutbound = nil
	defer func() { config.DefaultProfile, config.DefaultOutbound = profile, outbound }()

	for _, protocol := range []string{"socks5", "http"} {
		t.Run(protocol, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()

			deadline := time.Now().Add(5 * time.Second)
			listener.SetDeadline(deadline)

			upstreamDone := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					upstreamDone <- err
					return
				}
				defer conn.Close()
				conn.SetDeadline(deadline)

				request := make([]byte, 4)
				_, err = io.ReadFull(conn, request)
				if err == nil && string(request) != "ping" {
					err = fmt.Errorf("unexpected request %q", request)
				}
				if err == nil {
					_, err = conn.Write([]byte("pong"))
				}
				upstreamDone <- err
			}()

			client, proxy := net.Pipe()
			defer client.Close()
			defer proxy.Close()
			client.SetDeadline(deadline)
			proxy.SetDeadline(deadline)

			done := make(chan struct{})
			go func() {
				defer close(done)
				if protocol == "socks5" {
					socksproxy.Serve(proxy)
				} else {
					httpproxy.Serve(proxy)
				}
			}()

			port := listener.Addr().(*net.TCPAddr).Port
			var reader io.Reader = client

			if protocol == "socks5" {
				if _, err := client.Write([]byte{5, 1, 0}); err != nil {
					t.Fatal(err)
				}
				greeting := make([]byte, 2)
				if _, err := io.ReadFull(client, greeting); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(greeting, []byte{5, 0}) {
					t.Fatalf("bad greeting: %x", greeting)
				}

				request := []byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 0}
				binary.BigEndian.PutUint16(request[8:], uint16(port))
				if _, err := client.Write(request); err != nil {
					t.Fatal(err)
				}
				rep, _, err := socks5.ReadAddrReply(client)
				if err != nil || rep != 0 {
					t.Fatalf("CONNECT reply: %d, %v", rep, err)
				}
			} else {
				if _, err := fmt.Fprintf(client, "CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n", port); err != nil {
					t.Fatal(err)
				}
				buffered := bufio.NewReader(client)
				response, err := http.ReadResponse(buffered, &http.Request{Method: "CONNECT"})
				if err != nil {
					t.Fatal(err)
				}
				if response.StatusCode != 200 {
					t.Fatalf("CONNECT status: %d", response.StatusCode)
				}
				reader = buffered
			}

			if _, err := client.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, 4)
			if _, err := io.ReadFull(reader, reply); err != nil {
				t.Fatal(err)
			}
			if string(reply) != "pong" {
				t.Fatalf("bad tunneled reply: %q", reply)
			}
			if err := <-upstreamDone; err != nil {
				t.Fatal(err)
			}

			client.Close()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("proxy did not release connection")
			}
		})
	}
}

//go:build masque && quicgo

package masque

import (
	"crypto/tls"
	"errors"
	quicgo "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"io"
	"log/slog"
	"net"
	"net/http"
)

type h3Listener struct {
	*http3.Server
	pc net.PacketConn
}

func oversizedDatagram(err error) bool {
	_, ok := errors.AsType[*quicgo.DatagramTooLargeError](err)
	return ok
}

func (h *h3Listener) Close() error {
	err := h.Server.Close()
	h.pc.Close()
	return err
}
func startHTTP3(address string, cert tls.Certificate, handler http.Handler) (io.Closer, error) {
	pc, err := net.ListenPacket("udp", address)
	if err != nil {
		return nil, err
	}
	s := &http3.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}, EnableDatagrams: true, Handler: handler, MaxHeaderBytes: 32768}
	go func() {
		if err := s.Serve(pc); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			slog.Error("MASQUE HTTP/3 stopped", "err", err)
		}
	}()
	return &h3Listener{s, pc}, nil
}

type h3Stream struct {
	*http3.Stream
}

func (s h3Stream) abortWrite() {
	s.CancelWrite(quicgo.StreamErrorCode(http3.ErrCodeNoError))
}

func (s h3Stream) Close() error {
	// Close only finishes the send direction; cancel the read side so
	// readClientCapsules unblocks promptly if the peer keeps its write side open.
	s.CancelRead(quicgo.StreamErrorCode(http3.ErrCodeNoError))
	return s.Stream.Close()
}

func takeHTTP3Stream(w http.ResponseWriter) datagramStream {
	s := w.(http3.HTTPStreamer).HTTPStream()
	if s == nil {
		return nil
	}
	return h3Stream{s}
}

package proxy

import (
	"math/rand/v2"
	"net"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/quic"
)

// UDPSession wraps an upstream UDP/QUIC connection with optional QUIC Initial rewriting.
type UDPSession struct {
	Conn     net.Conn
	Outbound *config.Outbound
	Rewriter *quic.InitialRewriter
}

// NewUDPSession creates a UDPSession for conn and outbound, initializing a QUIC rewriter when configured.
func NewUDPSession(conn net.Conn, outbound *config.Outbound) UDPSession {
	var rewriter *quic.InitialRewriter
	if outbound != nil && outbound.Hints.QUIC&config.QUICHintFrag != 0 {
		rewriter = &quic.InitialRewriter{}
	}
	return UDPSession{
		Conn:     conn,
		Outbound: outbound,
		Rewriter: rewriter,
	}
}

// WriteZeroPadding writes a random-length zero-filled datagram when UDPHintInitZero is enabled.
func (s *UDPSession) WriteZeroPadding() error {
	if s.Outbound == nil || s.Outbound.Hints.UDP&config.UDPHintInitZero == 0 {
		return nil
	}
	zeroData := make([]byte, 8+rand.IntN(1024))
	_, err := s.Conn.Write(zeroData)
	return err
}

// FlushInitial writes initial datagrams through QUIC rewriting/TTL options when configured.
func (s *UDPSession) FlushInitial(datagrams [][]byte) error {
	if s.Rewriter != nil || (s.Outbound != nil && s.Outbound.Hints.QUIC&config.QUICHintModify != 0) {
		return quic.WriteInitialDatagrams(s.Conn, datagrams, s.Outbound.QUICWriteOptions(), s.Rewriter)
	}
	for _, datagram := range datagrams {
		if _, err := s.Conn.Write(datagram); err != nil {
			return err
		}
	}
	return nil
}

// WriteUpstream writes a single client datagram, rewriting QUIC Initial packets when configured.
func (s *UDPSession) WriteUpstream(payload []byte) error {
	if s.Rewriter != nil || (s.Outbound != nil && s.Outbound.Hints.QUIC&config.QUICHintRewrite != 0 && quic.IsInitialDatagram(payload)) {
		return quic.WriteDatagram(s.Conn, payload, s.Outbound.QUICWriteOptions(), s.Rewriter)
	}
	_, err := s.Conn.Write(payload)
	return err
}

// RewriteServer remaps server Initial ACK ranges when a QUIC rewriter is active.
func (s *UDPSession) RewriteServer(reply []byte) []byte {
	if s.Rewriter != nil {
		return s.Rewriter.RewriteServer(reply)
	}
	return reply
}

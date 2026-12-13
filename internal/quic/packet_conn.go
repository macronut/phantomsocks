package quic

import (
	"io"
	"net"
	"sync"
	"time"

	"github.com/macronut/phantomsocks/internal/netutil"
)

type rewritingPacketConn struct {
	base     net.PacketConn
	opts     WriteOptions
	rewriter *InitialRewriter
	writeMu  sync.Mutex
}

// WrapPacketConn wraps pconn so outgoing QUIC Initial datagrams apply opts and
// optional SNI-splitting fragmentation, while incoming Initial ACKs are remapped
// back transparently. The returned net.PacketConn intentionally hides *net.UDPConn
// and OOB/GSO interfaces so QUIC transports send and receive via WriteTo/ReadFrom.
func WrapPacketConn(pconn net.PacketConn, opts WriteOptions, fragment bool) net.PacketConn {
	if pconn == nil || (!fragment && opts == (WriteOptions{})) {
		return pconn
	}
	var rewriter *InitialRewriter
	if fragment {
		rewriter = &InitialRewriter{}
	}
	return &rewritingPacketConn{
		base:     pconn,
		opts:     opts,
		rewriter: rewriter,
	}
}

func writeDatagramSliceTo(pconn net.PacketConn, addr net.Addr, datagrams [][]byte, reverse bool) error {
	if reverse {
		for i := len(datagrams) - 1; i >= 0; i-- {
			if _, err := pconn.WriteTo(datagrams[i], addr); err != nil {
				return err
			}
		}
		return nil
	}
	for _, datagram := range datagrams {
		if _, err := pconn.WriteTo(datagram, addr); err != nil {
			return err
		}
	}
	return nil
}

// WriteInitialDatagramsTo rewrites, optionally injects low-TTL fakes, and writes
// QUIC Initial datagrams to addr via pconn.
func WriteInitialDatagramsTo(pconn net.PacketConn, addr net.Addr, datagrams [][]byte, opts WriteOptions, rewriter *InitialRewriter) error {
	if len(datagrams) == 0 {
		return nil
	}
	realDatagrams := make([][]byte, 0, len(datagrams)+1)
	for _, data := range datagrams {
		realDatagrams = append(realDatagrams, rewriter.RewriteClient(data)...)
	}
	expectedPN := rewriter.initialPN()
	realDatagrams = decorateInitialDatagrams(realDatagrams, opts, expectedPN)
	if opts.FakeTTL > 0 && netutil.CanWriteUDPToWithTTL(pconn) {
		if fakeDatagrams := buildFakeInitialDatagrams(realDatagrams, opts.Randomize, expectedPN); len(fakeDatagrams) > 0 {
			if err := netutil.WriteUDPDatagramsToWithTTL(pconn, addr, fakeDatagrams, opts.FakeTTL, opts.RestoreTTL); err != nil {
				return err
			}
		}
	}
	return writeDatagramSliceTo(pconn, addr, realDatagrams, opts.Reverse)
}

func (c *rewritingPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.base.ReadFrom(b)
	if err != nil || c.rewriter == nil || n == 0 || b[0]&0x80 == 0 {
		return n, addr, err
	}
	rewritten := c.rewriter.RewriteServer(b[:n])
	if len(rewritten) > 0 && &rewritten[0] != &b[0] {
		if len(rewritten) > len(b) {
			return 0, addr, io.ErrShortBuffer
		}
		n = copy(b, rewritten)
	}
	return n, addr, nil
}

func (c *rewritingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) == 0 || p[0]&0x80 == 0 {
		return c.base.WriteTo(p, addr)
	}
	if _, _, _, retry, err := locateInitial(p); err != nil || retry {
		return c.base.WriteTo(p, addr)
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := WriteInitialDatagramsTo(c.base, addr, [][]byte{p}, c.opts, c.rewriter); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *rewritingPacketConn) Close() error                       { return c.base.Close() }
func (c *rewritingPacketConn) LocalAddr() net.Addr                { return c.base.LocalAddr() }
func (c *rewritingPacketConn) SetDeadline(t time.Time) error      { return c.base.SetDeadline(t) }
func (c *rewritingPacketConn) SetReadDeadline(t time.Time) error  { return c.base.SetReadDeadline(t) }
func (c *rewritingPacketConn) SetWriteDeadline(t time.Time) error { return c.base.SetWriteDeadline(t) }

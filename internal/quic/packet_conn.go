package quic

import (
	"bytes"
	"io"
	"net"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"

	"github.com/macronut/phantomsocks/internal/netutil"
)

type oobPacketConn interface {
	net.PacketConn
	SyscallConn() (syscall.RawConn, error)
	SetReadBuffer(int) error
	ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error)
	WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error)
}

type batchPacketConn interface {
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
}

type rewritingPacketConn struct {
	base     net.PacketConn
	opts     WriteOptions
	rewriter *InitialRewriter
	writeMu  sync.RWMutex
}

type queuedPacket struct {
	data []byte
	oob  []byte
	addr *net.UDPAddr
}

// oobRewritingPacketConn wraps an OOB-capable PacketConn (such as *net.UDPConn)
// so QUIC transports keep UDP GSO/GRO/ECN and socket-buffer tuning for 1-RTT traffic
// while still rewriting Initial datagrams on ReadMsgUDP/WriteMsgUDP.
type oobRewritingPacketConn struct {
	rewritingPacketConn
	oob       oobPacketConn
	batch     batchPacketConn
	readMu    sync.Mutex
	readQueue []queuedPacket
}

// WrapPacketConn wraps pconn so outgoing QUIC Initial datagrams apply opts and
// optional SNI-splitting fragmentation, while incoming Initial ACKs are remapped
// back transparently. When pconn supports OOB/GSO interfaces (e.g. *net.UDPConn),
// the wrapper preserves OOBCapablePacketConn for 1-RTT performance while intercepting
// Initial packets on both ReadFrom/WriteTo and ReadMsgUDP/WriteMsgUDP/ReadBatch.
func WrapPacketConn(pconn net.PacketConn, opts WriteOptions, fragment bool) net.PacketConn {
	if pconn == nil || (!fragment && opts == (WriteOptions{})) {
		return pconn
	}
	var rewriter *InitialRewriter
	if fragment {
		rewriter = &InitialRewriter{}
	}
	if oob, ok := pconn.(oobPacketConn); ok {
		var batch batchPacketConn
		if bc, ok := pconn.(batchPacketConn); ok {
			batch = bc
		} else if _, ok := pconn.(net.Conn); ok {
			batch = ipv4.NewPacketConn(pconn)
		}
		return &oobRewritingPacketConn{
			rewritingPacketConn: rewritingPacketConn{
				base:     pconn,
				opts:     opts,
				rewriter: rewriter,
			},
			oob:   oob,
			batch: batch,
		}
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
	isInitial := len(p) > 0 && p[0]&0x80 != 0
	if isInitial {
		if _, _, _, retry, err := locateInitial(p); err != nil || retry {
			isInitial = false
		}
	}
	if !isInitial {
		if c.opts.FakeTTL > 0 {
			c.writeMu.RLock()
			defer c.writeMu.RUnlock()
		}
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

func (c *oobRewritingPacketConn) SyscallConn() (syscall.RawConn, error) {
	return c.oob.SyscallConn()
}

func (c *oobRewritingPacketConn) SetReadBuffer(bytes int) error {
	return c.oob.SetReadBuffer(bytes)
}

func (c *oobRewritingPacketConn) SetWriteBuffer(bytes int) error {
	if wb, ok := c.base.(interface{ SetWriteBuffer(int) error }); ok {
		return wb.SetWriteBuffer(bytes)
	}
	return nil
}

func (c *oobRewritingPacketConn) popQueuedRead() (queuedPacket, bool) {
	if c.rewriter == nil {
		return queuedPacket{}, false
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(c.readQueue) == 0 {
		return queuedPacket{}, false
	}
	pkt := c.readQueue[0]
	c.readQueue[0] = queuedPacket{}
	c.readQueue = c.readQueue[1:]
	if len(c.readQueue) == 0 {
		c.readQueue = nil
	}
	return pkt, true
}

func (c *oobRewritingPacketConn) queueRemainingReads(segs [][]byte, oob []byte, addr *net.UDPAddr) {
	if len(segs) == 0 {
		return
	}
	queued := make([]queuedPacket, 0, len(segs))
	for _, seg := range segs {
		queued = append(queued, queuedPacket{
			data: bytes.Clone(seg),
			oob:  oob,
			addr: addr,
		})
	}
	c.readMu.Lock()
	c.readQueue = append(c.readQueue, queued...)
	c.readMu.Unlock()
}

func (c *oobRewritingPacketConn) enqueueRemainingBatch(ms []ipv4.Message) {
	for i := range ms {
		msg := &ms[i]
		if msg.N == 0 || len(msg.Buffers) == 0 || len(msg.Buffers[0]) == 0 {
			continue
		}
		b := msg.Buffers[0][:msg.N]
		oob := msg.OOB[:msg.NN]
		udpAddr, _ := msg.Addr.(*net.UDPAddr)
		if groSize := parseUDPGROReceiveSize(oob); groSize > 0 && groSize < len(b) {
			if !hasLongHeaderSegment(b, groSize) {
				c.queueRemainingReads([][]byte{b}, bytes.Clone(oob), udpAddr)
				continue
			}
			var segs [][]byte
			for off := 0; off < len(b); off += groSize {
				seg := b[off:min(off+groSize, len(b))]
				if seg[0]&0x80 != 0 {
					seg = c.rewriter.RewriteServer(seg)
				}
				segs = append(segs, seg)
			}
			c.queueRemainingReads(segs, bytes.Clone(stripUDPGRO(oob)), udpAddr)
			continue
		}
		out := b
		if out[0]&0x80 != 0 {
			out = c.rewriter.RewriteServer(out)
		}
		c.queueRemainingReads([][]byte{out}, bytes.Clone(oob), udpAddr)
	}
}

func (c *oobRewritingPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if pkt, ok := c.popQueuedRead(); ok {
		n := copy(b, pkt.data)
		if len(pkt.data) > len(b) {
			return n, pkt.addr, io.ErrShortBuffer
		}
		return n, pkt.addr, nil
	}
	return c.rewritingPacketConn.ReadFrom(b)
}

func (c *oobRewritingPacketConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	if c.rewriter != nil {
		drained := 0
		for drained < len(ms) && len(ms[drained].Buffers) > 0 {
			pkt, ok := c.popQueuedRead()
			if !ok {
				break
			}
			n := copy(ms[drained].Buffers[0], pkt.data)
			ms[drained].N = n
			ms[drained].NN = copy(ms[drained].OOB, pkt.oob)
			ms[drained].Flags = 0
			ms[drained].Addr = pkt.addr
			if len(pkt.data) > len(ms[drained].Buffers[0]) {
				if drained > 0 {
					return drained, nil
				}
				return 0, io.ErrShortBuffer
			}
			drained++
		}
		if drained > 0 {
			return drained, nil
		}
	}

	if c.batch == nil {
		if len(ms[0].Buffers) == 0 {
			return 0, io.ErrShortBuffer
		}
		n, oobn, rflags, addr, err := c.ReadMsgUDP(ms[0].Buffers[0], ms[0].OOB)
		if err != nil {
			return 0, err
		}
		ms[0].N = n
		ms[0].NN = oobn
		ms[0].Flags = rflags
		ms[0].Addr = addr
		return 1, nil
	}

	n, err := c.batch.ReadBatch(ms, flags)
	if n == 0 || c.rewriter == nil {
		return n, err
	}
	for i := range n {
		msg := &ms[i]
		if msg.N == 0 || len(msg.Buffers) == 0 || len(msg.Buffers[0]) == 0 {
			continue
		}
		b := msg.Buffers[0]
		if groSize := parseUDPGROReceiveSize(msg.OOB[:msg.NN]); groSize > 0 && groSize < msg.N {
			udpAddr, _ := msg.Addr.(*net.UDPAddr)
			newN, newOOBN, newFlags, _, splitQueued, rerr := c.rewriteGRORead(b, msg.N, msg.OOB, msg.NN, msg.Flags, udpAddr, groSize)
			if rerr != nil {
				c.enqueueRemainingBatch(ms[i+1 : n])
				if i > 0 {
					return i, nil
				}
				return 0, rerr
			}
			msg.N = newN
			msg.NN = newOOBN
			msg.Flags = newFlags
			if splitQueued {
				c.enqueueRemainingBatch(ms[i+1 : n])
				return i + 1, err
			}
			continue
		}
		if b[0]&0x80 == 0 {
			continue
		}
		rewritten := c.rewriter.RewriteServer(b[:msg.N])
		if len(rewritten) > 0 && &rewritten[0] != &b[0] {
			if len(rewritten) > len(b) {
				c.enqueueRemainingBatch(ms[i+1 : n])
				if i > 0 {
					return i, nil
				}
				return 0, io.ErrShortBuffer
			}
			msg.N = copy(b, rewritten)
		}
	}
	return n, err
}

func (c *oobRewritingPacketConn) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error) {
	if pkt, ok := c.popQueuedRead(); ok {
		n = copy(b, pkt.data)
		oobn = copy(oob, pkt.oob)
		if len(pkt.data) > len(b) {
			return n, oobn, 0, pkt.addr, io.ErrShortBuffer
		}
		return n, oobn, 0, pkt.addr, nil
	}
	n, oobn, flags, addr, err = c.oob.ReadMsgUDP(b, oob)
	if err != nil || c.rewriter == nil || n == 0 {
		return n, oobn, flags, addr, err
	}
	if groSize := parseUDPGROReceiveSize(oob[:oobn]); groSize > 0 && groSize < n {
		rn, roobn, rflags, raddr, _, rerr := c.rewriteGRORead(b, n, oob, oobn, flags, addr, groSize)
		return rn, roobn, rflags, raddr, rerr
	}
	if b[0]&0x80 == 0 {
		return n, oobn, flags, addr, nil
	}
	rewritten := c.rewriter.RewriteServer(b[:n])
	if len(rewritten) > 0 && &rewritten[0] != &b[0] {
		if len(rewritten) > len(b) {
			return 0, oobn, flags, addr, io.ErrShortBuffer
		}
		n = copy(b, rewritten)
	}
	return n, oobn, flags, addr, nil
}

func hasLongHeaderSegment(b []byte, segSize int) bool {
	for off := 0; off < len(b); off += segSize {
		if b[off]&0x80 != 0 {
			return true
		}
	}
	return false
}

func (c *oobRewritingPacketConn) rewriteGRORead(b []byte, n int, oob []byte, oobn, flags int, addr *net.UDPAddr, groSize int) (int, int, int, *net.UDPAddr, bool, error) {
	if !hasLongHeaderSegment(b[:n], groSize) {
		return n, oobn, flags, addr, false, nil
	}

	var segs [][]byte
	lengthChanged := false
	for off := 0; off < n; off += groSize {
		seg := b[off:min(off+groSize, n)]
		out := seg
		if seg[0]&0x80 != 0 {
			out = c.rewriter.RewriteServer(seg)
			lengthChanged = lengthChanged || len(out) != len(seg)
		}
		segs = append(segs, out)
	}
	if !lengthChanged {
		off := 0
		for _, seg := range segs {
			if len(seg) > 0 && &seg[0] != &b[off] {
				copy(b[off:], seg)
			}
			off += len(seg)
		}
		return n, oobn, flags, addr, false, nil
	}

	stripped := bytes.Clone(stripUDPGRO(oob[:oobn]))
	c.queueRemainingReads(segs[1:], stripped, addr)
	if len(segs[0]) > len(b) {
		return copy(b, segs[0]), copy(oob, stripped), flags, addr, len(segs) > 1, io.ErrShortBuffer
	}
	return copy(b, segs[0]), copy(oob, stripped), flags, addr, len(segs) > 1, nil
}

func isRewritableInitial(p []byte) bool {
	if len(p) == 0 || p[0]&0x80 == 0 {
		return false
	}
	_, _, _, retry, err := locateInitial(p)
	return err == nil && !retry
}

func hasInitialSegment(b []byte, segSize int) bool {
	for off := 0; off < len(b); off += segSize {
		if isRewritableInitial(b[off:min(off+segSize, len(b))]) {
			return true
		}
	}
	return false
}

func (c *oobRewritingPacketConn) writeOOBPassthrough(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	if c.opts.FakeTTL > 0 {
		c.writeMu.RLock()
		defer c.writeMu.RUnlock()
	}
	return c.oob.WriteMsgUDP(b, oob, addr)
}

func (c *oobRewritingPacketConn) writeGSOInitialBatch(b []byte, addr *net.UDPAddr, gsoSize int) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	for off := 0; off < len(b); off += gsoSize {
		seg := b[off:min(off+gsoSize, len(b))]
		if isRewritableInitial(seg) {
			if err := WriteInitialDatagramsTo(c.base, addr, [][]byte{seg}, c.opts, c.rewriter); err != nil {
				return err
			}
		} else if _, err := c.base.WriteTo(seg, addr); err != nil {
			return err
		}
	}
	return nil
}

func (c *oobRewritingPacketConn) writeMsgUDPWithGSO(b, oob []byte, addr *net.UDPAddr, gsoSize int) (int, int, error) {
	if gsoSize > 0 && gsoSize < len(b) {
		if !hasInitialSegment(b, gsoSize) {
			return c.writeOOBPassthrough(b, oob, addr)
		}
		if err := c.writeGSOInitialBatch(b, addr, gsoSize); err != nil {
			return 0, 0, err
		}
		return len(b), len(oob), nil
	}
	if !isRewritableInitial(b) {
		return c.writeOOBPassthrough(b, oob, addr)
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := WriteInitialDatagramsTo(c.base, addr, [][]byte{b}, c.opts, c.rewriter); err != nil {
		return 0, 0, err
	}
	return len(b), len(oob), nil
}

func (c *oobRewritingPacketConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	return c.writeMsgUDPWithGSO(b, oob, addr, parseUDPSegmentSize(oob))
}

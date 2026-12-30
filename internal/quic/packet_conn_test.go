package quic

import (
	"bytes"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

type mockPacketConn struct {
	written    [][]byte
	ttlWritten [][]byte
	ttlUsed    int
	readQueue  [][]byte
	remoteAddr net.Addr
	localAddr  net.Addr
}

func (m *mockPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	pkt := m.readQueue[0]
	m.readQueue = m.readQueue[1:]
	return copy(b, pkt), m.remoteAddr, nil
}

func (m *mockPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	m.written = append(m.written, bytes.Clone(b))
	return len(b), nil
}

func (m *mockPacketConn) WriteToWithTTL(_ net.Addr, datagrams [][]byte, ttl int) error {
	m.ttlUsed = ttl
	for _, d := range datagrams {
		m.ttlWritten = append(m.ttlWritten, bytes.Clone(d))
	}
	return nil
}

func (m *mockPacketConn) Close() error                     { return nil }
func (m *mockPacketConn) LocalAddr() net.Addr              { return m.localAddr }
func (m *mockPacketConn) SetDeadline(time.Time) error      { return nil }
func (m *mockPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (m *mockPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestWrapPacketConnRewriteAndPassthrough(t *testing.T) {
	const version uint32 = 0x00000001
	dcid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	ch := buildTestTLSClientHello("dns.example.com", 0)
	initial := buildTestQUICInitial(t, version, dcid, 0, 0, ch)

	base := &mockPacketConn{
		localAddr:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000},
		remoteAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 853},
	}

	// No-op options return base unchanged.
	if got := WrapPacketConn(base, WriteOptions{}, false); got != base {
		t.Fatal("expected WrapPacketConn with no options to return original conn")
	}

	wrapped := WrapPacketConn(base, WriteOptions{
		FakeTTL:     3,
		RestoreTTL:  64,
		Reverse:     true,
		BogusCrypto: true,
		PrefixACK:   true,
	}, true)

	// Wrapper must hide underlying concrete/TTL methods so QUIC stacks use WriteTo/ReadFrom.
	if _, ok := wrapped.(*mockPacketConn); ok {
		t.Fatal("wrapper should not expose underlying concrete PacketConn")
	}

	// 1. Outgoing Initial packet gets fragmented, decorated, fake-TTL injected, and reversed.
	n, err := wrapped.WriteTo(initial, base.remoteAddr)
	if err != nil {
		t.Fatalf("WriteTo(initial) failed: %v", err)
	}
	if n != len(initial) {
		t.Fatalf("WriteTo(initial) returned %d, want %d", n, len(initial))
	}
	if len(base.written) != 2 {
		t.Fatalf("expected 2 fragmented Initial datagrams, got %d", len(base.written))
	}
	if base.ttlUsed != 3 || len(base.ttlWritten) != 2 {
		t.Fatalf("expected 2 fake TTL=3 datagrams, got ttl=%d count=%d", base.ttlUsed, len(base.ttlWritten))
	}
	// Verify reversed order: first written datagram has PN 1, second has PN 0.
	key, iv, hp, ok := clientInitialSecrets(version, dcid)
	if !ok {
		t.Fatal("clientInitialSecrets failed")
	}
	_, pn0, _, err := decryptInitialWithExpected(base.written[0], key, iv, hp, 0)
	if err != nil {
		t.Fatalf("decrypt first written datagram: %v", err)
	}
	_, pn1, _, err := decryptInitialWithExpected(base.written[1], key, iv, hp, 0)
	if err != nil {
		t.Fatalf("decrypt second written datagram: %v", err)
	}
	if pn0 != 1 || pn1 != 0 {
		t.Fatalf("expected reversed PNs [1, 0], got [%d, %d]", pn0, pn1)
	}

	// 2. Incoming server Initial ACK acknowledging PN 0..1 is remapped back to PN 0..0.
	sKey, sIV, sHP, ok := initialSecrets(version, dcid, true)
	if !ok {
		t.Fatal("server initialSecrets failed")
	}
	ackPlain, err := appendAckFrame(nil, ackFrame{
		frameType: 0x02,
		ranges:    []ackRange{{smallest: 0, largest: 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sc, err := newInitialCipher(sKey, sIV, sHP)
	if err != nil {
		t.Fatal(err)
	}
	serverAck, err := encryptPaddedInitial(&initialParse{
		version: version,
		dcid:    []byte{9, 8, 7, 6},
		scid:    dcid,
	}, 0, 1, ackPlain, sc, 0)
	if err != nil {
		t.Fatal(err)
	}
	base.readQueue = append(base.readQueue, serverAck)

	buf := make([]byte, 2048)
	rn, _, err := wrapped.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom(serverAck) failed: %v", err)
	}
	plain, _, _, err := decryptInitialWithExpected(buf[:rn], sKey, sIV, sHP, 0)
	if err != nil {
		t.Fatalf("decrypt remapped server ACK: %v", err)
	}
	parsedAck, _, err := parseAckFrame(plain, 1, plain[0])
	if err != nil {
		t.Fatalf("parseAckFrame: %v", err)
	}
	if len(parsedAck.ranges) != 1 || parsedAck.ranges[0].smallest != 0 || parsedAck.ranges[0].largest != 0 {
		t.Fatalf("expected remapped ACK [0..0], got %+v", parsedAck.ranges)
	}

	// 3. Short-header (1-RTT) packet passes straight through untouched.
	shortPkt := []byte{0x40, 0x01, 0x02, 0x03, 0x04}
	beforeCount := len(base.written)
	if n, err := wrapped.WriteTo(shortPkt, base.remoteAddr); err != nil || n != len(shortPkt) {
		t.Fatalf("WriteTo(short) = (%d, %v)", n, err)
	}
	if len(base.written) != beforeCount+1 || !bytes.Equal(base.written[beforeCount], shortPkt) {
		t.Fatalf("short-header packet was modified: %x", base.written[beforeCount])
	}
}

type mockOOBPacketConn struct {
	mockPacketConn
	oobWritten [][]byte
}

func (m *mockOOBPacketConn) SyscallConn() (syscall.RawConn, error) { return nil, nil }
func (m *mockOOBPacketConn) SetReadBuffer(int) error               { return nil }
func (m *mockOOBPacketConn) ReadMsgUDP(b, _ []byte) (int, int, int, *net.UDPAddr, error) {
	pkt := m.readQueue[0]
	m.readQueue = m.readQueue[1:]
	uaddr, _ := m.remoteAddr.(*net.UDPAddr)
	return copy(b, pkt), 0, 0, uaddr, nil
}
func (m *mockOOBPacketConn) WriteMsgUDP(b, _ []byte, _ *net.UDPAddr) (int, int, error) {
	m.oobWritten = append(m.oobWritten, bytes.Clone(b))
	return len(b), 0, nil
}

func TestOOBRewritingPacketConnGSOSplit(t *testing.T) {
	const version uint32 = 0x00000001
	dcid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	ch := buildTestTLSClientHello("dns.example.com", 0)
	initial := buildTestQUICInitial(t, version, dcid, 0, 0, ch)
	shortPkt := make([]byte, len(initial))
	shortPkt[0] = 0x40
	shortPkt[1] = 0xAA

	base := &mockOOBPacketConn{
		mockPacketConn: mockPacketConn{
			localAddr:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000},
			remoteAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 853},
		},
	}
	wrapped := WrapPacketConn(base, WriteOptions{}, true).(*oobRewritingPacketConn)
	batch := append(bytes.Clone(initial), shortPkt...)
	addr := base.remoteAddr.(*net.UDPAddr)

	if n, _, err := wrapped.writeMsgUDPWithGSO(batch, nil, addr, len(initial)); err != nil || n != len(batch) {
		t.Fatalf("writeMsgUDPWithGSO = (%d, %v)", n, err)
	}
	// Fragmented Initial produces 2 datagrams + 1 untouched short-header datagram = 3 separate WriteTo calls.
	if len(base.written) != 3 {
		t.Fatalf("expected 3 unsegmented datagrams, got %d", len(base.written))
	}
	if !bytes.Equal(base.written[2], shortPkt) {
		t.Fatalf("trailing GSO segment was corrupted or coalesced into Initial")
	}
	if len(base.oobWritten) != 0 {
		t.Fatalf("expected Initial GSO batch to bypass raw WriteMsgUDP")
	}

	// Non-Initial GSO batch stays on the raw WriteMsgUDP fast path.
	shortBatch := append(bytes.Clone(shortPkt), shortPkt...)
	if _, _, err := wrapped.writeMsgUDPWithGSO(shortBatch, nil, addr, len(shortPkt)); err != nil {
		t.Fatalf("non-Initial GSO WriteMsgUDP failed: %v", err)
	}
	if len(base.oobWritten) != 1 || !bytes.Equal(base.oobWritten[0], shortBatch) {
		t.Fatalf("expected non-Initial GSO batch to pass through untouched")
	}
}

func TestOOBRewritingPacketConnQueuedShortBuffer(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	base := &mockOOBPacketConn{
		mockPacketConn: mockPacketConn{localAddr: addr, remoteAddr: addr},
	}
	wrapped := WrapPacketConn(base, WriteOptions{}, true).(*oobRewritingPacketConn)
	big := bytes.Repeat([]byte{0x41}, 128)
	next := []byte{0x40, 1, 2, 3, 4}
	wrapped.queueRemainingReads([][]byte{big, next}, nil, addr)

	smallBuf := make([]byte, 32)
	if _, _, err := wrapped.ReadFrom(smallBuf); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("ReadFrom oversized queued pkt err = %v, want io.ErrShortBuffer", err)
	}
	// Oversized packet must have been popped so the next read succeeds cleanly.
	n, _, err := wrapped.ReadFrom(smallBuf)
	if err != nil || !bytes.Equal(smallBuf[:n], next) {
		t.Fatalf("ReadFrom after short buffer = (%x, %v), want (%x, nil)", smallBuf[:n], err, next)
	}
}

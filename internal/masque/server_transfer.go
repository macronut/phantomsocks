//go:build masque

package masque

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/netip"
	"sync"

	"github.com/macronut/phantomsocks/internal/quic"
)

const masqueDatagramPoolBufSize = 4096

var masqueDatagramBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, masqueDatagramPoolBufSize)
		return &b
	},
}

type inboundCapsule struct {
	kind capsuleType
	data []byte
	buf  *[]byte
}

func (c inboundCapsule) release() {
	if c.buf != nil {
		masqueDatagramBufPool.Put(c.buf)
	}
}

func readClientCapsules(ctx context.Context, r io.Reader, events chan<- inboundCapsule) {
	defer close(events)
	p := quic.NewCapsuleParserSize(r, 4096)
	for {
		kind, cr, err := p.Next()
		if err != nil {
			return
		}
		if cr.N > maxDatagramCapsuleSize {
			return
		}
		if kind != capsuleDatagram && kind != capsuleAddressRequest {
			continue
		}
		n := int(cr.N)
		var (
			buf  *[]byte
			data []byte
		)
		if kind == capsuleDatagram && n <= masqueDatagramPoolBufSize {
			buf = masqueDatagramBufPool.Get().(*[]byte)
			data = (*buf)[:n]
		} else {
			data = make([]byte, n)
		}
		if _, err = io.ReadFull(cr, data); err != nil {
			if buf != nil {
				masqueDatagramBufPool.Put(buf)
			}
			return
		}
		ev := inboundCapsule{kind: kind, data: data, buf: buf}
		select {
		case events <- ev:
		case <-ctx.Done():
			ev.release()
			return
		}
	}
}

func writeServerCapsuleBuf(w io.Writer, writeMu *sync.Mutex, buf []byte, kind capsuleType, data []byte) ([]byte, error) {
	buf = quic.AppendCapsule(buf[:0], kind, data)
	writeMu.Lock()
	_, err := w.Write(buf)
	if err == nil {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}
	writeMu.Unlock()
	return buf, err
}

func (s *server) assign(w io.Writer, writeMu *sync.Mutex, data []byte) error {
	requests, err := decodeAddressRequest(bytes.NewReader(data))
	if err != nil {
		return err
	}
	var entries []assignedAddress
	var routes []ipAddressRange
	for _, req := range requests {
		p := s.ips[0]
		if req.Prefix.Addr().Is6() {
			p = s.ips[1]
		}
		if !p.IsValid() {
			continue
		}
		entries = append(entries, assignedAddress{RequestID: req.RequestID, Prefix: p})
		routes = append(routes, prefixToRange(netip.PrefixFrom(p.Addr(), 0).Masked(), 0))
	}
	a, err := encodeAddressAssign(entries)
	if err != nil {
		return err
	}
	var buf []byte
	if buf, err = writeServerCapsuleBuf(w, writeMu, buf, capsuleAddressAssign, a); err != nil {
		return err
	}
	adv, err := encodeRouteAdvertisement(routes)
	if err != nil {
		return err
	}
	_, err = writeServerCapsuleBuf(w, writeMu, buf, capsuleRouteAdvertisement, adv)
	return err
}

// Decouples inbound capsule/datagram consumption from outbound writes so
// backpressure on one direction never stalls the other.
func (s *server) transfer(parent context.Context, proto string, r io.Reader, w io.Writer, stream datagramStream, out <-chan []byte, inject func([]byte) error) {
	ctx, cancel := context.WithCancel(parent)
	var writeMu sync.Mutex
	var wg sync.WaitGroup
	defer wg.Wait()
	defer func() {
		cancel()
		if ab, ok := w.(interface{ abortWrite() }); ok {
			ab.abortWrite()
		}
	}()

	// Dedicated outbound writer goroutine with reusable framing buffers.
	wg.Go(func() {
		defer cancel()
		dgBuf := make([]byte, 1, s.cfg.MTU+16)
		capBuf := make([]byte, 0, s.cfg.MTU+32)
		for {
			select {
			case <-ctx.Done():
				return
			case p := <-out:
				dgBuf = append(dgBuf[:0], 0)
				dgBuf = append(dgBuf, p...)
				if stream != nil {
					err := stream.SendDatagram(dgBuf)
					if err == nil {
						continue
					}
					if !oversizedDatagram(err) {
						return
					}
				}
				var err error
				if capBuf, err = writeServerCapsuleBuf(w, &writeMu, capBuf, capsuleDatagram, dgBuf); err != nil {
					return
				}
			}
		}
	})

	receive := func(dg []byte) error {
		id, n, err := quic.ParseVarint(dg)
		if err != nil || id != ipDatagramContextID {
			return nil
		}
		return inject(dg[n:])
	}

	if stream != nil {
		wg.Go(func() {
			defer cancel()
			for {
				dg, err := stream.ReceiveDatagram(ctx)
				if err != nil {
					return
				}
				if receive(dg) != nil {
					return
				}
			}
		})
	}

	events := make(chan inboundCapsule, 64)
	go readClientCapsules(ctx, r, events)

	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-events:
			if !ok {
				return
			}
			var err error
			switch event.kind {
			case capsuleAddressRequest:
				if proto == connectIPProtocol {
					err = s.assign(w, &writeMu, event.data)
				}
			case capsuleDatagram:
				err = receive(event.data)
			}
			event.release()
			if err != nil {
				return
			}
		}
	}
}

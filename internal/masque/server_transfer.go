//go:build masque

package masque

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/netip"
)

type inboundCapsule struct {
	kind capsuleType
	data []byte
}

func readClientCapsules(ctx context.Context, r io.Reader, events chan<- inboundCapsule) {
	defer close(events)
	p := newCapsuleParser(r)
	for {
		kind, cr, err := p.Next()
		if err != nil {
			return
		}
		if p.cur.N > maxDatagramCapsuleSize {
			return
		}
		if kind != capsuleDatagram && kind != capsuleAddressRequest {
			continue
		}
		data := make([]byte, int(p.cur.N))
		if _, err = io.ReadFull(cr, data); err != nil {
			return
		}
		select {
		case events <- inboundCapsule{kind, data}:
		case <-ctx.Done():
			return
		}
	}
}

func writeServerCapsule(w io.Writer, kind capsuleType, data []byte) error {
	if _, err := w.Write(appendCapsule(nil, kind, data)); err != nil {
		return err
	}
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	return nil
}

func (s *server) assign(w io.Writer, data []byte) error {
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
	if err = writeServerCapsule(w, capsuleAddressAssign, a); err != nil {
		return err
	}
	adv, err := encodeRouteAdvertisement(routes)
	if err != nil {
		return err
	}
	return writeServerCapsule(w, capsuleRouteAdvertisement, adv)
}

// Only this loop writes to the response stream. Both HTTP versions share
// capsule negotiation and forwarding, including Context ID zero.
func (s *server) transfer(parent context.Context, proto string, r io.Reader, w io.Writer, stream datagramStream, out <-chan []byte, inject func([]byte) error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	events := make(chan inboundCapsule)
	go readClientCapsules(ctx, r, events)
	var datagrams chan []byte
	if stream != nil {
		datagrams = make(chan []byte)
		go func() {
			defer cancel()
			for {
				dg, err := stream.ReceiveDatagram(ctx)
				if err != nil {
					return
				}
				select {
				case datagrams <- dg:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	receive := func(dg []byte) error {
		id, n, err := parseVarint(dg)
		if err != nil || id != ipDatagramContextID {
			return nil
		}
		return inject(dg[n:])
	}
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-events:
			if !ok {
				return
			}
			switch event.kind {
			case capsuleAddressRequest:
				if proto == connectIPProtocol && s.assign(w, event.data) != nil {
					return
				}
			case capsuleDatagram:
				if receive(event.data) != nil {
					return
				}
			}
		case dg := <-datagrams:
			if receive(dg) != nil {
				return
			}
		case p := <-out:
			dg := append([]byte{0}, p...)
			if stream != nil {
				err := stream.SendDatagram(dg)
				if err == nil {
					continue
				}
				if !oversizedDatagram(err) {
					return
				}
			}
			if writeServerCapsule(w, capsuleDatagram, dg) != nil {
				return
			}
		}
	}
}

package proxy

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/packet"
)

type proxyDialer interface {
	DialTCP(ctx context.Context, host string, port int) (net.Conn, error)
	DialUDP(ctx context.Context, host string, port int) (net.Conn, error)
	Close() error
}

type proxyClientPool[T proxyDialer] struct {
	mu      sync.RWMutex
	clients map[*config.Outbound]T
	factory func(*config.Outbound) (T, error)
}

func newProxyClientPool[T proxyDialer](factory func(*config.Outbound) (T, error)) *proxyClientPool[T] {
	return &proxyClientPool[T]{
		clients: make(map[*config.Outbound]T),
		factory: factory,
	}
}

func (p *proxyClientPool[T]) CloseAll() {
	p.mu.Lock()
	clients := p.clients
	p.clients = make(map[*config.Outbound]T)
	p.mu.Unlock()

	for _, cl := range clients {
		_ = cl.Close()
	}
}

func (p *proxyClientPool[T]) GetOrCreate(outbound *config.Outbound) (T, error) {
	p.mu.RLock()
	cl, ok := p.clients[outbound]
	p.mu.RUnlock()
	if ok {
		return cl, nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if cl, ok := p.clients[outbound]; ok {
		return cl, nil
	}
	cl, err := p.factory(outbound)
	if err != nil {
		var zero T
		return zero, err
	}
	p.clients[outbound] = cl
	return cl, nil
}

func (p *proxyClientPool[T]) DialTCP(outbound *config.Outbound, host string, port int, header []byte) (net.Conn, packet.PacketSender, error) {
	cl, err := p.GetOrCreate(outbound)
	if err != nil {
		return nil, nil, err
	}

	ctx := context.Background()
	var cancel context.CancelFunc
	if outbound.Timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, time.Millisecond*time.Duration(outbound.Timeout))
		defer cancel()
	}

	conn, err := cl.DialTCP(ctx, host, port)
	if err != nil {
		return nil, nil, err
	}
	if len(header) > 0 {
		if _, err := conn.Write(header); err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
	}
	return conn, nil, nil
}

func (p *proxyClientPool[T]) DialUDP(outbound *config.Outbound, host string, port int, deadline time.Time) (net.Conn, error) {
	cl, err := p.GetOrCreate(outbound)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	var cancel context.CancelFunc
	if !deadline.IsZero() {
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	} else if outbound.Timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, time.Millisecond*time.Duration(outbound.Timeout))
		defer cancel()
	}

	return cl.DialUDP(ctx, host, port)
}

type sessionHolder[S any] struct {
	dialMu  sync.Mutex
	mu      sync.RWMutex
	current *S
}

func (h *sessionHolder[S]) active(usable func(*S) bool) *S {
	h.mu.RLock()
	sess := h.current
	h.mu.RUnlock()
	if sess != nil && usable(sess) {
		return sess
	}
	return nil
}

func (h *sessionHolder[S]) ensure(
	ctx context.Context,
	parentCtx context.Context,
	timeout time.Duration,
	usable func(*S) bool,
	closeFn func(*S),
	dialFn func(context.Context) (*S, error),
) (*S, error) {
	if err := parentCtx.Err(); err != nil {
		return nil, net.ErrClosed
	}
	if sess := h.active(usable); sess != nil {
		return sess, nil
	}

	h.dialMu.Lock()
	defer h.dialMu.Unlock()

	if err := parentCtx.Err(); err != nil {
		return nil, net.ErrClosed
	}
	if sess := h.active(usable); sess != nil {
		return sess, nil
	}

	h.mu.Lock()
	prev := h.current
	h.current = nil
	h.mu.Unlock()
	if prev != nil {
		closeFn(prev)
	}

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stopWatch := context.AfterFunc(parentCtx, cancel)
	defer stopWatch()

	sess, err := dialFn(dialCtx)
	if err != nil {
		return nil, err
	}

	h.mu.Lock()
	if parentCtx.Err() != nil {
		h.mu.Unlock()
		closeFn(sess)
		return nil, net.ErrClosed
	}
	h.current = sess
	h.mu.Unlock()
	return sess, nil
}

func (h *sessionHolder[S]) clear(closeFn func(*S)) {
	h.dialMu.Lock()
	h.mu.Lock()
	prev := h.current
	h.current = nil
	h.mu.Unlock()
	h.dialMu.Unlock()
	if prev != nil {
		closeFn(prev)
	}
}

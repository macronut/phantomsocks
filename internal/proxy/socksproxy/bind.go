package socksproxy

import (
	"errors"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/socks5"
)

func bindReplyCode(err error) byte {
	if err == nil {
		return socks5.RepSucceeded
	}
	if errors.Is(err, syscall.EADDRINUSE) {
		return socks5.RepConnectionRefused
	}
	if errors.Is(err, syscall.EADDRNOTAVAIL) {
		return socks5.RepHostUnreachable
	}
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return socks5.RepNotAllowed
	}
	if opErr, ok := errors.AsType[*net.OpError](err); ok && opErr.Err != nil {
		return bindReplyCode(opErr.Err)
	}
	return socks5.RepGeneralFailure
}

func bindListenNetwork(la *net.TCPAddr, reqAddr net.IP) string {
	if !socks5.IsUnspecifiedIP(reqAddr) {
		if reqAddr.To4() != nil {
			return "tcp"
		}
		return "tcp6"
	}
	if la.IP.To4() != nil {
		return "tcp"
	}
	return "tcp6"
}

func bindListenAddr(reqAddr net.IP, reqPort int) string {
	if socks5.IsUnspecifiedIP(reqAddr) {
		if reqPort == 0 {
			return ":0"
		}
		return ":" + strconv.Itoa(reqPort)
	}
	if reqPort == 0 {
		return net.JoinHostPort(reqAddr.String(), "0")
	}
	return net.JoinHostPort(reqAddr.String(), strconv.Itoa(reqPort))
}

func bindReplyAddr(la *net.TCPAddr, reqAddr net.IP, listener net.Listener) *net.TCPAddr {
	bound := listener.Addr().(*net.TCPAddr)
	if socks5.IsUnspecifiedIP(reqAddr) {
		return &net.TCPAddr{IP: la.IP, Port: bound.Port}
	}
	return bound
}

var errBindQueueCanceled = errors.New("bind queue canceled")

type bindWaiter struct {
	notify chan struct{}
	done   chan struct{}
	once   sync.Once
	wg     sync.WaitGroup
	popped bool // guarded by bindPortQueue.mu
}

func (w *bindWaiter) finish() {
	w.once.Do(func() { close(w.done) })
}

func (w *bindWaiter) canceled() bool {
	select {
	case <-w.done:
		return true
	default:
		return false
	}
}

type bindPortQueue struct {
	key       string
	mu        sync.Mutex
	listening bool
	waiters   []*bindWaiter
}

var (
	bindPortQueues   = make(map[string]*bindPortQueue)
	bindPortQueuesMu sync.Mutex
)

func bindPortKey(network, addr string) string {
	return network + "\x00" + addr
}

func getBindPortQueue(key string) *bindPortQueue {
	bindPortQueuesMu.Lock()
	defer bindPortQueuesMu.Unlock()
	q := bindPortQueues[key]
	if q == nil {
		q = &bindPortQueue{key: key}
		bindPortQueues[key] = q
	}
	return q
}

func maybeDeleteBindQueue(q *bindPortQueue) {
	q.mu.Lock()
	empty := !q.listening && len(q.waiters) == 0
	q.mu.Unlock()
	if !empty {
		return
	}

	bindPortQueuesMu.Lock()
	if cur := bindPortQueues[q.key]; cur == q {
		cur.mu.Lock()
		empty = !cur.listening && len(cur.waiters) == 0
		cur.mu.Unlock()
		if empty {
			delete(bindPortQueues, q.key)
		}
	}
	bindPortQueuesMu.Unlock()
}

func (q *bindPortQueue) removeWaiter(w *bindWaiter) {
	q.mu.Lock()
	q.waiters = slices.DeleteFunc(q.waiters, func(x *bindWaiter) bool { return x == w })
	q.mu.Unlock()
	maybeDeleteBindQueue(q)
}

// watchBindControl polls the control connection until stopped returns true,
// and calls abort once the client closes it or sends data early.
func watchBindControl(client net.Conn, stopped func() bool, abort func()) {
	var b [1]byte
	for !stopped() {
		if err := client.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			abort()
			return
		}
		_, err := client.Read(b[:])
		if err != nil {
			if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
				continue
			}
			abort()
			return
		}
		abort()
		return
	}
}

func acquireBindListener(client net.Conn, network, addr string) (net.Listener, error) {
	key := bindPortKey(network, addr)
	for {
		q := getBindPortQueue(key)
		q.mu.Lock()
		if !q.listening {
			ln, err := net.Listen(network, addr)
			if err == nil {
				q.listening = true
				q.mu.Unlock()
				return ln, nil
			}
			q.mu.Unlock()
			forwardBindSlot(q)
			return nil, err
		}

		w := &bindWaiter{
			notify: make(chan struct{}, 1),
			done:   make(chan struct{}),
		}
		q.waiters = append(q.waiters, w)
		q.mu.Unlock()

		w.wg.Go(func() {
			watchBindControl(client, w.canceled, func() {
				q.removeWaiter(w)
				w.finish()
			})
		})

		select {
		case <-w.notify:
			w.finish()
		case <-w.done:
			// the slot may have been handed to this waiter concurrently
			q.mu.Lock()
			popped := w.popped
			q.mu.Unlock()
			if popped {
				<-w.notify
				forwardBindSlot(q)
			}
			return nil, errBindQueueCanceled
		}

		// make sure the watcher stopped reading the control connection
		client.SetReadDeadline(time.Now())
		w.wg.Wait()
		client.SetReadDeadline(time.Time{})
	}
}

func forwardBindSlot(q *bindPortQueue) {
	q.mu.Lock()
	if !q.listening && len(q.waiters) > 0 {
		w := q.waiters[0]
		q.waiters[0] = nil
		q.waiters = q.waiters[1:]
		if len(q.waiters) == 0 {
			q.waiters = nil
		}
		w.popped = true
		q.mu.Unlock()
		w.notify <- struct{}{}
		return
	}
	q.mu.Unlock()
	maybeDeleteBindQueue(q)
}

func releaseBindListener(network, addr string) {
	q := getBindPortQueue(bindPortKey(network, addr))
	q.mu.Lock()
	q.listening = false
	q.mu.Unlock()
	forwardBindSlot(q)
}

func serveBind(client net.Conn, host string, reqAddr net.IP, reqPort int) {
	la, ok := client.LocalAddr().(*net.TCPAddr)
	if !ok {
		client.Write(socks5.AddrReply(socks5.RepGeneralFailure, &net.TCPAddr{}))
		return
	}

	if host != "" {
		client.Write(socks5.AddrReply(socks5.RepAddrTypeNotSupported, la))
		return
	}

	network := bindListenNetwork(la, reqAddr)
	bindAddr := bindListenAddr(reqAddr, reqPort)
	listener, err := acquireBindListener(client, network, bindAddr)
	if err != nil {
		if !errors.Is(err, errBindQueueCanceled) {
			slog.Error("Socks(BIND) listen failed", "client", client.RemoteAddr(), "err", err)
			client.Write(socks5.AddrReply(bindReplyCode(err), la))
		}
		return
	}

	bnd := bindReplyAddr(la, reqAddr, listener)

	if _, err = client.Write(socks5.AddrReply(socks5.RepSucceeded, bnd)); err != nil {
		listener.Close()
		releaseBindListener(network, bindAddr)
		return
	}
	slog.Info("Socks(BIND)", "client", client.RemoteAddr(), "bind", bnd)

	var ctrlStop atomic.Bool
	var ctrlWg sync.WaitGroup
	ctrlWg.Go(func() {
		watchBindControl(client,
			ctrlStop.Load,
			func() { listener.Close() })
	})

	inbound, err := listener.Accept()
	ctrlStop.Store(true)
	client.SetReadDeadline(time.Now())
	ctrlWg.Wait()
	client.SetReadDeadline(time.Time{})

	if err != nil {
		slog.Error("Socks(BIND) accept failed", "client", client.RemoteAddr(), "err", err)
		listener.Close()
		releaseBindListener(network, bindAddr)
		return
	}

	listener.Close()
	releaseBindListener(network, bindAddr)
	defer inbound.Close()

	peer, ok := inbound.RemoteAddr().(*net.TCPAddr)
	if !ok {
		client.Write(socks5.AddrReply(socks5.RepGeneralFailure, la))
		return
	}
	if _, err = client.Write(socks5.AddrReply(socks5.RepSucceeded, peer)); err != nil {
		return
	}
	slog.Info("Socks(BIND) accepted", "client", client.RemoteAddr(), "peer", peer)

	netutil.Relay(client, inbound)
}

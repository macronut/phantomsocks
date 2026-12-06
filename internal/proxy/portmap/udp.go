package portmap

import (
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/macronut/phantomsocks/internal/netutil"
)

// ServeUDP forwards UDP datagrams from address to target.
func ServeUDP(address, target string) error {
	addresses := parseAddresses(target)
	if len(addresses) == 0 {
		return nil
	}
	target = addresses[0]

	slog.Info("UDPMapping", "address", address, "target", target)

	localPort, err := strconv.Atoi(address)
	if err == nil {
		serverAddr := net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: localPort}
		localConn, err := net.ListenUDP("udp", &serverAddr)
		if err != nil {
			return err
		}

		var srcAddr *net.UDPAddr
		conn, err := netutil.DialUDP(target)
		if err != nil {
			return err
		}

		go func(raddr **net.UDPAddr, conn net.Conn) {
			data := make([]byte, 1500)
			for {
				n, err := conn.Read(data)
				if err != nil {
					slog.Error("UDP portmap upstream read failed", "err", err)
					continue
				}
				if *raddr != nil {
					localConn.WriteToUDP(data[:n], *raddr)
				}
			}
		}(&srcAddr, conn)

		data := make([]byte, 1500)
		for {
			var n int
			n, srcAddr, err = localConn.ReadFromUDP(data)
			if err != nil {
				srcAddr = nil
				slog.Error("UDP portmap read failed", "err", err)
				continue
			}
			conn.Write(data[:n])
		}
	}

	localConn, err := netutil.ListenUDP(address)
	if err != nil {
		slog.Error("UDP portmap listen failed", "address", address, "err", err)
		return err
	}
	defer localConn.Close()

	var udpLock sync.Mutex
	udpMap := make(map[string]net.Conn)
	data := make([]byte, 1500)

	for {
		n, clientAddr, err := localConn.ReadFromUDP(data)
		if err != nil {
			slog.Error("UDP portmap read failed", "err", err)
			continue
		}

		udpLock.Lock()
		udpConn, ok := udpMap[clientAddr.String()]
		if ok {
			udpConn.Write(data[:n])
			udpLock.Unlock()
			continue
		}

		slog.Info("UDP portmap", "client", clientAddr.String(), "target", target)
		udpLock.Unlock()

		remoteConn, err := netutil.DialUDP(target)
		if err != nil {
			slog.Error("UDP portmap dial failed", "target", target, "err", err)
			continue
		}

		udpLock.Lock()
		udpMap[clientAddr.String()] = remoteConn
		_, err = remoteConn.Write(data[:n])
		udpLock.Unlock()
		if err != nil {
			slog.Error("UDP portmap write failed", "err", err)
			continue
		}

		go func(clientAddr net.UDPAddr, remoteConn net.Conn) {
			buf := make([]byte, 1500)
			remoteConn.SetReadDeadline(time.Now().Add(2 * time.Minute))
			for {
				n, err := remoteConn.Read(buf)
				if err != nil {
					udpLock.Lock()
					delete(udpMap, clientAddr.String())
					udpLock.Unlock()
					remoteConn.Close()
					return
				}
				remoteConn.SetReadDeadline(time.Now().Add(2 * time.Minute))
				localConn.WriteToUDP(buf[:n], &clientAddr)
			}
		}(*clientAddr, remoteConn)
	}
}

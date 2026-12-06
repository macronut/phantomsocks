package portmap

import (
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"os/exec"
	"strings"

	"github.com/macronut/phantomsocks/internal/socks5"
)

func parseAddresses(list string) []string {
	var addresses []string
	for addr := range strings.SplitSeq(list, ",") {
		if addr != "" {
			addresses = append(addresses, addr)
		}
	}
	return addresses
}

func tcpRelay(incoming net.Conn, address, script string) {
	defer incoming.Close()

	if script != "" {
		args := strings.Fields(script)
		cmd := exec.Command(args[0])
		cmd.Args = args
		if out, err := cmd.CombinedOutput(); err != nil {
			slog.Error("portmap script failed", "cmd", cmd.String(), "output", string(out), "err", err)
			return
		}
	}

	remote, err := net.Dial("tcp", address)
	if err != nil {
		slog.Error("portmap dial failed", "address", address, "err", err)
		return
	}
	defer remote.Close()

	go io.Copy(remote, incoming)
	if _, err = io.Copy(incoming, remote); err != nil {
		return
	}
}

// ServeTCP forwards inbound TCP connections from listen to one of the comma-separated target addresses.
func ServeTCP(listen, address, script string) error {
	addresses := parseAddresses(address)
	if len(addresses) == 0 {
		return nil
	}

	if socks5.IsListen(listen) {
		cfg, err := socks5.ParseListen(listen)
		if err != nil {
			return err
		}

		for {
			ctrl, bnd, err := socks5.DialTCPBind(cfg)
			if err != nil {
				return err
			}

			slog.Info("TCP-BIND waiting", "bind", bnd)

			peer, err := socks5.WaitBindInbound(ctrl)
			if err != nil {
				ctrl.Close()
				return err
			}

			target := addresses[rand.IntN(len(addresses))]
			slog.Info("TCP-BIND accepted", "peer", peer, "target", target)
			go tcpRelay(ctrl, target, script)
		}
	}

	var (
		listener net.Listener
		err      error
	)
	if listen[0] == '[' {
		listener, err = net.Listen("tcp6", listen)
	} else {
		listener, err = net.Listen("tcp", listen)
	}
	if err != nil {
		return err
	}
	defer listener.Close()

	for {
		client, err := listener.Accept()
		if err != nil {
			slog.Error("TCP portmap accept failed", "err", err)
			return err
		}

		target := addresses[rand.IntN(len(addresses))]
		slog.Info("TCP portmap", "client", client.RemoteAddr().String(), "target", target)
		go tcpRelay(client, target, script)
	}
}

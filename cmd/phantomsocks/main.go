package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/masque"
	"github.com/macronut/phantomsocks/internal/proxy/dnsproxy"
	"github.com/macronut/phantomsocks/internal/proxy/httpproxy"
	"github.com/macronut/phantomsocks/internal/proxy/portmap"
	"github.com/macronut/phantomsocks/internal/proxy/quicproxy"
	"github.com/macronut/phantomsocks/internal/proxy/redirect"
	"github.com/macronut/phantomsocks/internal/proxy/sniproxy"
	"github.com/macronut/phantomsocks/internal/proxy/socksproxy"
	"github.com/macronut/phantomsocks/internal/proxy/tproxy"
	"github.com/macronut/phantomsocks/internal/proxy/tunproxy"
	"github.com/macronut/phantomsocks/internal/sysproxy"
	"github.com/macronut/phantomsocks/internal/wireguard"
)

var (
	configFile = "config.json"
	logLevel   = "error"
	allowlist  map[string]bool
)

func configureLogging(levelStr string) {
	level, discard, ok := parseLogLevel(levelStr)
	if discard {
		slog.SetDefault(slog.New(slog.DiscardHandler))
		return
	}
	handler := slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: level,
	})
	slog.SetDefault(slog.New(handler))
	if !ok {
		slog.Error("invalid log level, defaulting to error", "value", levelStr)
	}
}

func parseLogLevel(levelStr string) (level slog.Level, discard bool, ok bool) {
	switch strings.ToLower(strings.TrimSpace(levelStr)) {
	case "", "error":
		return slog.LevelError, false, true
	case "warn":
		return slog.LevelWarn, false, true
	case "info":
		return slog.LevelInfo, false, true
	case "debug":
		return slog.LevelDebug, false, true
	case "off":
		return slog.LevelError, true, true
	default:
		return slog.LevelError, false, false
	}
}

func listenAndServe(addr, certFile, keyFile string, serve func(net.Conn)) {
	var (
		l   net.Listener
		err error
	)

	certFile = strings.TrimSpace(certFile)
	keyFile = strings.TrimSpace(keyFile)
	if certFile != "" || keyFile != "" {
		if certFile == "" || keyFile == "" {
			slog.Error("TLS requires both public_key and private_key", "addr", addr)
			return
		}
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			slog.Error("load TLS key pair failed", "err", err)
			return
		}
		config := &tls.Config{Certificates: []tls.Certificate{cert}}
		l, err = tls.Listen("tcp", addr, config)
		if err != nil {
			slog.Error("TLS listen failed", "addr", addr, "err", err)
			return
		}
	} else {
		l, err = net.Listen("tcp", addr)
		if err != nil {
			slog.Error("TCP listen failed", "addr", addr, "err", err)
			return
		}
	}

	if allowlist != nil {
		var backoff time.Duration
		for {
			client, err := l.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				slog.Error("accept failed", "addr", addr, "err", err)
				if backoff == 0 {
					backoff = 5 * time.Millisecond
				} else {
					backoff = min(backoff*2, time.Second)
				}
				time.Sleep(backoff)
				continue
			}
			backoff = 0
			if err := sysproxy.SetKeepAlive(client); err != nil {
				slog.Warn("set keep-alive failed", "client", client.RemoteAddr(), "err", err)
				client.Close()
				continue
			}

			var clientIP string
			if ta, ok := client.RemoteAddr().(*net.TCPAddr); ok && ta != nil {
				clientIP = ta.IP.String()
			} else if host, _, err := net.SplitHostPort(client.RemoteAddr().String()); err == nil {
				clientIP = host
			}
			if _, ok := allowlist[clientIP]; ok {
				go serve(client)
			} else {
				client.Close()
			}
		}
	}

	var backoff time.Duration
	for {
		client, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			slog.Error("accept failed", "addr", addr, "err", err)
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else {
				backoff = min(backoff*2, time.Second)
			}
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		if err := sysproxy.SetKeepAlive(client); err != nil {
			slog.Warn("set keep-alive failed", "client", client.RemoteAddr(), "err", err)
			client.Close()
			continue
		}

		go serve(client)
	}
}

func pacServer(listenAddr, profile, proxyAddr string) {
	l, err := net.Listen("tcp", listenAddr)
	if err != nil {
		slog.Error("PAC listen failed", "addr", listenAddr, "err", err)
		panic(err)
	}
	pac := config.GetPAC(proxyAddr, profile)
	response := fmt.Appendf(nil, "HTTP/1.1 200 OK\r\nContent-Length:%d\r\n\r\n%s", len(pac), pac)
	slog.Info("listening", "protocol", "pac", "addr", listenAddr)
	var backoff time.Duration
	for {
		client, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			slog.Error("PAC accept failed", "addr", listenAddr, "err", err)
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else {
				backoff = min(backoff*2, time.Second)
			}
			time.Sleep(backoff)
			continue
		}
		backoff = 0

		go func() {
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(10 * time.Second))
			var b [1024]byte
			if _, err := client.Read(b[:]); err != nil {
				return
			}
			if _, err := client.Write(response); err != nil {
				return
			}
		}()
	}
}

func startService() {
	if err := enableCrashLog(); err != nil {
		fmt.Fprintln(os.Stderr, "enable crash.log:", err)
	}
	configureLogging(logLevel)

	conf, err := os.Open(configFile)
	if err != nil {
		slog.Error("open config failed", "file", configFile, "err", err)
		return
	}

	data, err := io.ReadAll(conf)
	conf.Close()
	if err != nil {
		slog.Error("read config failed", "file", configFile, "err", err)
		panic(err)
	}

	var proxyConfig config.ServiceConfig

	if err := json.Unmarshal(data, &proxyConfig); err != nil {
		slog.Error("parse config failed", "file", configFile, "err", err)
		panic(err)
	}

	if proxyConfig.VirtualAddrPrefix != "" {
		if err := dns.SetVirtualAddrPrefix(proxyConfig.VirtualAddrPrefix); err != nil {
			slog.Error("invalid vaddrprefix", "value", proxyConfig.VirtualAddrPrefix, "err", err)
		}
	}

	config.CreateDNS(proxyConfig.DNS)
	devices := config.CreateOutbounds(proxyConfig.Outbounds)
	defer config.CloseOutbounds()

	if err := proxyConfig.LoadRules(); err != nil {
		return
	}

	if len(proxyConfig.Clients) > 0 {
		allowlist = make(map[string]bool, len(proxyConfig.Clients))
		for _, c := range proxyConfig.Clients {
			allowlist[c] = true
		}
	}

	var defaultProxy string
	for _, inbound := range proxyConfig.Inbounds {
		listen := inbound.Listen
		if listen == "" {
			listen = inbound.Address
		}
		switch inbound.Protocol {
		case "dns":
			slog.Info("listening", "protocol", "dns", "addr", listen)
			go func() {
				if err := dnsproxy.ServeUDP(listen); err != nil {
					slog.Error("DNS server failed", "addr", listen, "err", err)
				}
			}()
			go listenAndServe(listen, "", "", dnsproxy.ServeTCP)
		case "doh":
			certFile := strings.TrimSpace(inbound.PublicKey)
			keyFile := strings.TrimSpace(inbound.PrivateKey)
			if certFile == "" || keyFile == "" {
				slog.Error("DoH inbound requires public_key and private_key", "name", inbound.Name, "addr", listen)
				continue
			}
			go func() {
				slog.Info("listening", "protocol", "doh", "addr", listen)
				mux := http.NewServeMux()
				mux.HandleFunc("/dns-query", dnsproxy.ServeDoH)
				srv := &http.Server{
					Addr:              listen,
					Handler:           mux,
					ReadHeaderTimeout: 5 * time.Second,
					ReadTimeout:       10 * time.Second,
					IdleTimeout:       60 * time.Second,
				}
				if err := srv.ListenAndServeTLS(certFile, keyFile); err != nil {
					slog.Error("DoH server failed", "addr", listen, "err", err)
				}
			}()
		case "http":
			slog.Info("listening", "protocol", "http", "addr", listen)
			go listenAndServe(listen, inbound.PublicKey, inbound.PrivateKey, httpproxy.Serve)
			defaultProxy = "HTTP " + listen
		case "socks5", "socks":
			slog.Info("listening", "protocol", inbound.Protocol, "addr", listen)
			go listenAndServe(listen, inbound.PublicKey, inbound.PrivateKey, socksproxy.Serve)
			go socksproxy.ServeUDP(listen)
			defaultProxy = strings.ToUpper(inbound.Protocol) + " " + listen
		case "redirect":
			slog.Info("listening", "protocol", "redirect", "addr", listen)
			go redirect.ServeTCP(listen)
			go redirect.ServeUDP(listen)
		case "tproxy":
			slog.Info("listening", "protocol", "tproxy", "addr", listen)
			go tproxy.ServeTCP(listen)
			go tproxy.ServeUDP(listen)
		case "masque":
			srv, err := masque.Listen(inbound.MasqueConfig(), tunproxy.StackConfig{}.OpenBridge, httpproxy.OpenConnectUDP)
			if err != nil {
				slog.Error("start MASQUE inbound failed", "name", inbound.Name, "err", err)
				continue
			}
			defer srv.Close()
			slog.Info("listening", "protocol", "masque", "addr", inbound.Listen)
		case "wireguard":
			srv, err := wireguard.Listen(inbound.Listen, inbound.MTU, inbound.PrivateKey, inbound.Tunnel, tunproxy.StackConfig{})
			if err != nil {
				slog.Error("start WireGuard inbound failed", "name", inbound.Name, "err", err)
				continue
			}
			defer srv.Close()
			slog.Info("listening", "protocol", "wireguard", "addr", inbound.Listen)
		case "tun":
			opts, err := tunproxy.ParseOptions(inbound.Listen, inbound.Address, inbound.MTU, inbound.MultiQueue, inbound.Script)
			if err != nil {
				slog.Error("invalid TUN inbound config", "name", inbound.Name, "err", err)
				continue
			}
			srv, err := tunproxy.Start(opts)
			if err != nil {
				slog.Error("start TUN inbound failed", "name", opts.Name, "err", err)
				continue
			}
			slog.Info("listening", "protocol", "tun", "device", srv.Name(), "mtu", opts.MTU, "multiqueue", opts.MultiQueue)
			defer srv.Close()
		case "tcp":
			slog.Info("listening", "protocol", "tcp", "listen", inbound.Listen, "target", inbound.Address)
			go portmap.ServeTCP(inbound.Listen, inbound.Address, inbound.Script)
		case "udp":
			go portmap.ServeUDP(inbound.Listen, inbound.Address)
		case "pac":
			if defaultProxy != "" {
				go pacServer(listen, "", defaultProxy)
			}
		case "reverse":
			slog.Info("listening", "protocol", "reverse", "addr", listen)
			go listenAndServe(listen, inbound.PublicKey, inbound.PrivateKey, sniproxy.Serve)
			go quicproxy.Serve(listen)
		}
	}

	sysproxy.SetProxyForDevices(devices, proxyConfig.SystemProxy, true)

	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	s := <-c
	slog.Info("received signal, shutting down", "signal", s)

	sysproxy.SetProxyForDevices(devices, proxyConfig.SystemProxy, false)
}

func main() {
	var (
		flagServiceInstall bool
		flagServiceRemove  bool
		flagServiceStart   bool
		flagServiceStop    bool
	)

	flag.StringVar(&configFile, "c", "config.json", "Config file")
	flag.StringVar(&logLevel, "log", "error", "Log level (error, warn, info, debug, off)")
	flag.BoolVar(&flagServiceInstall, "install", false, "Install service")
	flag.BoolVar(&flagServiceRemove, "remove", false, "Remove service")
	flag.BoolVar(&flagServiceStart, "start", false, "Start service")
	flag.BoolVar(&flagServiceStop, "stop", false, "Stop service")
	flag.Parse()

	if flagServiceInstall {
		sysproxy.InstallService("-c", configFile, "-log", logLevel)
		return
	}
	if flagServiceRemove {
		sysproxy.RemoveService()
		return
	}
	if flagServiceStart {
		sysproxy.StartService()
		return
	}
	if flagServiceStop {
		sysproxy.StopService()
		return
	}
	if sysproxy.RunAsService(startService) {
		return
	}

	startService()
}

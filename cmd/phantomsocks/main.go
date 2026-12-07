package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/proxy/dnsproxy"
	"github.com/macronut/phantomsocks/internal/proxy/httpproxy"
	"github.com/macronut/phantomsocks/internal/proxy/portmap"
	"github.com/macronut/phantomsocks/internal/proxy/quicproxy"
	"github.com/macronut/phantomsocks/internal/proxy/redirect"
	"github.com/macronut/phantomsocks/internal/proxy/sniproxy"
	"github.com/macronut/phantomsocks/internal/proxy/socksproxy"
	"github.com/macronut/phantomsocks/internal/proxy/tproxy"
	"github.com/macronut/phantomsocks/internal/sysproxy"
)

var (
	configFile  = "config.json"
	logLevel    = "error"
	maxProcs    = 1
	passiveMode = false
	allowlist   map[string]bool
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

func listenAndServe(addr, key string, serve func(net.Conn)) {
	var (
		l   net.Listener
		err error
	)

	keys := strings.Split(key, ",")
	if len(keys) == 2 {
		cert, err := tls.LoadX509KeyPair(keys[0], keys[1])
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
		for {
			client, err := l.Accept()
			if err != nil {
				slog.Error("accept failed", "addr", addr, "err", err)
				panic(err)
			}
			if err := sysproxy.SetKeepAlive(client); err != nil {
				slog.Error("set keep-alive failed", "err", err)
				panic(err)
			}

			remoteAddr := client.RemoteAddr()
			remoteTCPAddr, _ := net.ResolveTCPAddr(remoteAddr.Network(), remoteAddr.String())
			if _, ok := allowlist[remoteTCPAddr.IP.String()]; ok {
				go serve(client)
			} else {
				client.Close()
			}
		}
	}

	for {
		client, err := l.Accept()
		if err != nil {
			slog.Error("accept failed", "addr", addr, "err", err)
			panic(err)
		}
		if err := sysproxy.SetKeepAlive(client); err != nil {
			slog.Error("set keep-alive failed", "err", err)
			panic(err)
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
	response := []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length:%d\r\n\r\n%s", len(pac), pac))
	slog.Info("listening", "protocol", "pac", "addr", listenAddr)
	for {
		client, err := l.Accept()
		if err != nil {
			slog.Error("PAC accept failed", "addr", listenAddr, "err", err)
			panic(err)
		}

		go func() {
			defer client.Close()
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

	var proxyConfig struct {
		VirtualAddrPrefix int    `json:"vaddrprefix,omitempty"`
		SystemProxy       string `json:"proxy,omitempty"`
		HostsFile         string `json:"hosts,omitempty"`

		Clients   []string                `json:"clients,omitempty"`
		Profiles  []string                `json:"profiles,omitempty"`
		DNS       []config.DNSConfig      `json:"dns,omitempty"`
		Inbounds  []config.InboundConfig  `json:"inbounds,omitempty"`
		Outbounds []config.OutboundConfig `json:"outbounds,omitempty"`
	}

	if err := json.Unmarshal(data, &proxyConfig); err != nil {
		slog.Error("parse config failed", "file", configFile, "err", err)
		panic(err)
	}

	if maxProcs > 0 {
		runtime.GOMAXPROCS(maxProcs)
	}

	config.PassiveMode = passiveMode
	config.CreateDNS(proxyConfig.DNS)
	devices := config.CreateOutbounds(proxyConfig.Outbounds)
	defer config.CloseOutbounds()

	for _, filename := range proxyConfig.Profiles {
		if err := config.LoadProfile(filename); err != nil {
			slog.Error("load profile failed", "file", filename, "err", err)
			return
		}
	}

	if proxyConfig.HostsFile != "" {
		if err := config.LoadHosts(proxyConfig.HostsFile); err != nil {
			slog.Error("load hosts failed", "file", proxyConfig.HostsFile, "err", err)
			return
		}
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
			go listenAndServe(listen, "", dnsproxy.ServeTCP)
		case "doh":
			certs := strings.Split(inbound.PrivateKey, ",")
			go func() {
				slog.Info("listening", "protocol", "doh", "addr", listen)
				http.HandleFunc("/dns-query", dnsproxy.ServeDoH)
				if err := http.ListenAndServeTLS(listen, certs[0], certs[1], nil); err != nil {
					slog.Error("DoH server failed", "addr", listen, "err", err)
				}
			}()
		case "http":
			slog.Info("listening", "protocol", "http", "addr", listen)
			go listenAndServe(listen, inbound.PrivateKey, httpproxy.Serve)
			defaultProxy = "HTTP " + listen
		case "socks5", "socks":
			slog.Info("listening", "protocol", inbound.Protocol, "addr", listen)
			go listenAndServe(listen, inbound.PrivateKey, socksproxy.Serve)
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
			go listenAndServe(listen, inbound.PrivateKey, sniproxy.Serve)
			go quicproxy.Serve(listen)
		}
	}

	if proxyConfig.SystemProxy != "" {
		for _, dev := range devices {
			if err := sysproxy.SetProxy(dev, proxyConfig.SystemProxy, true); err != nil {
				slog.Error("set system proxy failed", "device", dev, "err", err)
			}
		}
	}

	if proxyConfig.VirtualAddrPrefix != 0 {
		dns.VirtualAddrPrefix = byte(proxyConfig.VirtualAddrPrefix)
	}

	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	s := <-c
	slog.Info("received signal, shutting down", "signal", s)

	if proxyConfig.SystemProxy != "" {
		for _, dev := range devices {
			if err := sysproxy.SetProxy(dev, proxyConfig.SystemProxy, false); err != nil {
				slog.Error("clear system proxy failed", "device", dev, "err", err)
			}
		}
	}
}

func main() {
	var (
		flagServiceInstall bool
		flagServiceRemove  bool
		flagServiceStart   bool
		flagServiceStop    bool
	)

	if len(os.Args) > 1 {
		flag.StringVar(&configFile, "c", "config.json", "Config file")
		flag.StringVar(&logLevel, "log", "error", "Log level (error, warn, info, debug, off)")
		flag.IntVar(&maxProcs, "maxprocs", 0, "Max processes")
		flag.BoolVar(&passiveMode, "passive", false, "Passive mode")
		flag.BoolVar(&flagServiceInstall, "install", false, "Install service")
		flag.BoolVar(&flagServiceRemove, "remove", false, "Remove service")
		flag.BoolVar(&flagServiceStart, "start", false, "Start service")
		flag.BoolVar(&flagServiceStop, "stop", false, "Stop service")
		flag.Parse()

		if flagServiceInstall {
			sysproxy.InstallService()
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
	} else if sysproxy.RunAsService(startService) {
		return
	}

	startService()
}

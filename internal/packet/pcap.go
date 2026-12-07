//go:build pcap

package packet

import (
	"errors"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"

	"github.com/macronut/phantomsocks/internal/netutil"
)

var pcapHintMap = selectHints(
	"none",
	"https", "h2", "h3",
	"ipv4", "ipv6", "fakeip",
	"move", "strip", "fronting", "tls1.3",
	"ttl", "w-md5", "n-ack", "w-ack", "w-csum", "w-seq", "w-time", "oob",
	"tfo", "udp", "quic", "no-tcp", "delay",
	"reverse", "df", "sat", "rand", "tcp-frag", "tls-frag", "tls-subfrag", "tls-diffver", "keep-alive", "synx2", "zero",
	"quic-frag", "quic-ttl", "quic-rand", "quic-reverse", "quic-bogus", "quic-ack",
)

var (
	connWait4  [65536]uint32
	connWait6  [65536]uint32
	pcapHandle *pcap.Handle
)

type pcapBackend struct {
	baseBackend
}

var defaultBackend Backend = pcapBackend{}

func (pcapBackend) Name() string            { return "pcap" }
func (pcapBackend) Hints() map[string]Hints { return pcapHintMap }
func (pcapBackend) SupportsInjection() bool { return true }

func (pcapBackend) DefaultDevice() string {
	switch runtime.GOOS {
	case "linux", "android":
		out, err := exec.Command("ip", "r").CombinedOutput()
		if err != nil {
			slog.Error("detect default device failed", "err", err)
			return ""
		}
		for line := range strings.SplitSeq(string(out), "\n") {
			route := strings.Fields(line)
			if len(route) > 4 && route[0] == "default" {
				return route[4]
			}
		}
	case "windows":
		out, err := exec.Command("route", "print", "0.0.0.0").CombinedOutput()
		if err != nil {
			slog.Error("detect default device failed", "err", err)
			return ""
		}
		for line := range strings.SplitSeq(string(out), "\n") {
			route := strings.Fields(line)
			if len(route) >= 5 && route[0] == "0.0.0.0" && route[1] == "0.0.0.0" {
				if name := getDevFromIP(route[3]); name != "" {
					return name
				}
			}
		}
	case "darwin", "freebsd", "openbsd", "netbsd", "dragonfly", "solaris", "illumos":
		out, err := exec.Command("route", "-n", "get", "default").CombinedOutput()
		if err != nil {
			slog.Error("detect default device failed", "err", err)
			return ""
		}
		for line := range strings.SplitSeq(string(out), "\n") {
			line = strings.TrimSpace(line)
			if iface, ok := strings.CutPrefix(line, "interface:"); ok {
				return strings.TrimSpace(iface)
			}
		}
	}
	return ""
}

func (pcapBackend) StartMonitor(devices []string) bool {
	for i := 0; i < 65536; i++ {
		connInfo4[i] = make(chan *ConnectionInfo)
		connInfo6[i] = make(chan *ConnectionInfo)
	}

	for _, dev := range devices {
		go monitorPcapDevice(dev)
	}

	return true
}

func pcapWriteEthernetPacket(connInfo *ConnectionInfo, payload []byte, hint uint32, ttl uint8, count int) error {
	if connInfo.Link == nil {
		return errors.New("Invalid LinkLayer")
	}

	tcpLayer := buildModifiedTCP(connInfo, hint, false)
	payload, options := applyTCPHints(tcpLayer, payload, hint)
	link := connInfo.Link.(*layers.Ethernet)
	outgoingPacket := serializePacketLayers(link, connInfo.IP, tcpLayer, payload, hint, ttl, options)

	for i := 0; i < count; i++ {
		if err := pcapHandle.WritePacketData(outgoingPacket); err != nil {
			return err
		}
	}

	return nil
}

func waitForPcapConnInfo(raddr, laddr *net.TCPAddr) *ConnectionInfo {
	defer DelConn(raddr.String())

	if raddr.IP.To4() != nil {
		select {
		case connInfo := <-connInfo4[laddr.Port]:
			return connInfo
		case <-time.After(time.Second):
		}
	} else {
		select {
		case connInfo := <-connInfo6[laddr.Port]:
			return connInfo
		case <-time.After(time.Second):
		}
	}

	return nil
}

func getDevFromIP(addr string) string {
	ip := net.ParseIP(addr)
	if ip4 := ip.To4(); ip4 != nil {
		ifaces, _ := net.Interfaces()
		for _, iface := range ifaces {
			addrs, _ := iface.Addrs()
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok && n.IP.To4().Equal(ip4) {
					return iface.Name
				}
			}
		}
	}
	return ""
}

func findDev(name string) string {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		slog.Error("pcap find devices failed", "err", err)
		os.Exit(1)
	}

	addr4, err := netutil.GetLocalTCPAddr(name, false)
	if err != nil {
		slog.Error("get local TCP address failed", "device", name, "err", err)
		os.Exit(1)
	}

	for _, device := range devices {
		for _, address := range device.Addresses {
			if addr4.IP.Equal(address.IP) {
				slog.Info("pcap device found", "device", device.Name)
				return device.Name
			}
		}
	}

	return ""
}

func monitorPcapDevice(device string) {
	slog.Info("pcap monitoring device", "device", device)
	if runtime.GOOS == "windows" {
		device = findDev(device)
	}

	const snapLen int32 = 65535
	const filter = "(ip6[6]==6 and ip6[53]&2==2) or (tcp[13]&2==2)"

	var err error
	pcapHandle, err = pcap.OpenLive(device, snapLen, true, pcap.BlockForever)
	if err != nil {
		slog.Error("pcap open live failed", "device", device, "err", err)
		return
	}

	if err = pcapHandle.SetBPFFilter(filter); err != nil {
		slog.Error("pcap set BPF filter failed", "device", device, "err", err)
		return
	}
	defer pcapHandle.Close()

	packetSource := gopacket.NewPacketSource(pcapHandle, pcapHandle.LinkType())
	packetSource.NoCopy = false
	for {
		packet, err := packetSource.NextPacket()
		if err != nil {
			slog.Error("pcap read packet failed", "err", err)
			continue
		}

		link := packet.LinkLayer()
		ip := packet.NetworkLayer()
		tcp := packet.TransportLayer().(*layers.TCP)
		synack := tcp.SYN && tcp.ACK

		switch ip := ip.(type) {
		case *layers.IPv4:
			var (
				srcPort layers.TCPPort
				synAddr string
				hint    uint32
			)
			if synack {
				hint = connWait4[tcp.DstPort]
				if hint == 0 {
					continue
				}
				srcPort = tcp.DstPort
				addr := net.TCPAddr{IP: ip.SrcIP, Port: int(tcp.SrcPort)}
				synAddr = addr.String()
			} else {
				srcPort = tcp.SrcPort
				addr := net.TCPAddr{IP: ip.DstIP, Port: int(tcp.DstPort)}
				synAddr = addr.String()
				if result, ok := connSyn.Load(synAddr); ok {
					hint = result.(synInfo).Hint
				}
			}

			if hint == 0 {
				continue
			}

			if synack {
				srcIP := ip.DstIP
				ip.DstIP = ip.SrcIP
				ip.SrcIP = srcIP
				ip.TTL = 64

				tcp.DstPort = tcp.SrcPort
				tcp.SrcPort = srcPort
				ack := tcp.Seq + 1
				tcp.Seq = tcp.Ack - 1
				tcp.Ack = ack
			}

			ch := connInfo4[srcPort]
			var connInfo *ConnectionInfo
			switch link := link.(type) {
			case *layers.Ethernet:
				if synack {
					srcMAC := link.DstMAC
					link.DstMAC = link.SrcMAC
					link.SrcMAC = srcMAC
				}
				connInfo = &ConnectionInfo{Link: link, IP: ip, TCP: *tcp}
			default:
				connInfo = &ConnectionInfo{IP: ip, TCP: *tcp}
			}

			if hint&TCPHintSYNX2 != 0 {
				if synack {
					connWait4[srcPort] = 0
				} else {
					sendPacket(packet)
				}
			}

			go func() {
				select {
				case ch <- connInfo:
				case <-time.After(2 * time.Second):
				}
			}()
		case *layers.IPv6:
			var (
				srcPort layers.TCPPort
				synAddr string
				hint    uint32
			)
			if synack {
				hint = connWait6[tcp.DstPort]
				if hint == 0 {
					continue
				}
				srcPort = tcp.DstPort
				addr := net.TCPAddr{IP: ip.SrcIP, Port: int(tcp.SrcPort)}
				synAddr = addr.String()
			} else {
				srcPort = tcp.SrcPort
				addr := net.TCPAddr{IP: ip.DstIP, Port: int(tcp.DstPort)}
				synAddr = addr.String()
				if result, ok := connSyn.Load(synAddr); ok {
					hint = result.(synInfo).Hint
				}
			}

			if hint == 0 {
				continue
			}

			if synack {
				srcIP := ip.DstIP
				ip.DstIP = ip.SrcIP
				ip.SrcIP = srcIP
				ip.HopLimit = 64

				tcp.DstPort = tcp.SrcPort
				tcp.SrcPort = srcPort
				ack := tcp.Seq + 1
				tcp.Seq = tcp.Ack - 1
				tcp.Ack = ack
			}

			ch := connInfo6[srcPort]
			var connInfo *ConnectionInfo
			switch link := link.(type) {
			case *layers.Ethernet:
				if synack {
					srcMAC := link.DstMAC
					link.DstMAC = link.SrcMAC
					link.SrcMAC = srcMAC
				}
				connInfo = &ConnectionInfo{Link: link, IP: ip, TCP: *tcp}
			default:
				connInfo = &ConnectionInfo{IP: ip, TCP: *tcp}
			}

			if hint&TCPHintSYNX2 != 0 {
				if synack {
					connWait6[srcPort] = 0
				} else {
					sendPacket(packet)
				}
			}

			go func() {
				select {
				case ch <- connInfo:
				case <-time.After(2 * time.Second):
				}
			}()
		}
	}
}

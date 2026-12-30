//go:build pcap

package packet

import (
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"os"
	"runtime"
	"slices"
	"sync"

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
	"ttl", "tcp-ttl", "w-md5", "tcp-badopt", "ipv6-ah", "ipv6-destopt", "ipv6-padn", "n-ack", "w-ack", "w-csum", "w-seq", "w-time", "oob",
	"tfo", "udp", "quic", "no-tcp", "delay", "race",
	"reverse", "ofo", "df", "sat", "rand", "rand-flow", "tcp-frag", "tls-frag", "tls-subfrag", "tls-diffver", "insecure", "tls-bad-fake", "keep-alive", "synx2", "udp-init-zero",
	"quic-frag", "quic-ttl", "quic-rand", "quic-reverse", "quic-bogus", "quic-ack",
)

var pcapMonitors deviceMonitorSet

type pcapBackend struct {
	baseBackend
}

var defaultBackend Backend = pcapBackend{}

func (pcapBackend) Name() string            { return "pcap" }
func (pcapBackend) Hints() map[string]Hints { return pcapHintMap }
func (pcapBackend) SupportsInjection() bool { return true }

func (pcapBackend) DefaultDevice() string {
	name, err := netutil.DefaultRouteDevice(getDevFromIP)
	if err != nil {
		slog.Error("detect default device failed", "err", err)
	}
	return name
}

func ensurePcapMonitor(device string) bool {
	if !pcapMonitors.tryAdd(device) {
		return false
	}
	go monitorPcapDevice(device)
	return true
}

func ensurePcapMonitorForIP(ip net.IP) {
	if dev := interfaceNameForIP(ip); dev != "" {
		ensurePcapMonitor(dev)
	}
}

func (pcapBackend) StartMonitor(devices []string) bool {
	started := false
	for _, dev := range devices {
		if ensurePcapMonitor(dev) {
			started = true
		}
	}
	return started
}

func (pcapBackend) DialConnInfo(laddr, raddr *net.TCPAddr, cfg DialConfig, payload []byte) (net.Conn, *ConnectionInfo, error) {
	return dialTrackedHandshake(laddr, raddr, cfg, nil, ensurePcapMonitorForIP)
}

func shouldDisableAutoFlowLabelPreBind(*net.TCPAddr) bool { return false }

func pcapWriteEthernetPacket(connInfo *ConnectionInfo, payload []byte, hint uint32, ttl uint8, count int) error {
	if shouldSkipIPv6OnlyFake(connInfo.IP, hint) {
		return nil
	}
	link, ok := connInfo.Link.(*layers.Ethernet)
	if !ok || link == nil || connInfo.sendLink == nil {
		return errors.New("Invalid LinkLayer")
	}

	tcpLayer := buildModifiedTCP(connInfo, hint, len(connInfo.TCP.Options) > 0)
	payload, options := applyTCPHints(tcpLayer, payload, hint)
	var randFlow uint32
	if hint&TCPHintRandFlow != 0 {
		randFlow = connInfo.nextRandFlowLabel()
	}
	outgoingPacket := serializePacketLayersWithFlow(link, connInfo.IP, tcpLayer, payload, hint, ttl, randFlow, options)

	for range count {
		if err := connInfo.sendLink(outgoingPacket); err != nil {
			return err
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

func pcapFrameIPData(linkType layers.LinkType, frame []byte) (ipData []byte, isEthernet bool, ok bool) {
	switch linkType {
	case layers.LinkTypeEthernet:
		if len(frame) < 14 {
			return nil, false, false
		}
		etherType := binary.BigEndian.Uint16(frame[12:14])
		if etherType != 0x0800 && etherType != 0x86dd {
			return nil, false, false
		}
		return frame[14:], true, true
	case layers.LinkTypeLinuxSLL:
		if len(frame) < 16 {
			return nil, false, false
		}
		proto := binary.BigEndian.Uint16(frame[14:16])
		if proto != 0x0800 && proto != 0x86dd {
			return nil, false, false
		}
		return frame[16:], false, true
	case layers.LinkTypeNull, layers.LinkTypeLoop:
		if len(frame) < 4 {
			return nil, false, false
		}
		return frame[4:], false, true
	case layers.LinkTypeRaw, layers.LinkTypeIPv4, layers.LinkTypeIPv6:
		return frame, false, true
	default:
		return nil, false, false
	}
}

func monitorPcapDevice(device string) {
	defer pcapMonitors.remove(device)

	pcapDev := device
	slog.Info("pcap monitoring device", "device", device)
	if runtime.GOOS == "windows" {
		pcapDev = findDev(device)
		if pcapDev == "" {
			slog.Error("pcap device not found", "device", device)
			return
		}
	}

	const snapLen int32 = 65535
	const filter = "(ip6[6]==6 and ip6[53]&2==2) or (tcp[13]&2==2)"

	handle, err := pcap.OpenLive(pcapDev, snapLen, false, pcap.BlockForever)
	if err != nil {
		slog.Error("pcap open live failed", "device", pcapDev, "err", err)
		return
	}

	var (
		writeMu sync.Mutex
		closed  bool
	)
	defer func() {
		writeMu.Lock()
		closed = true
		handle.Close()
		writeMu.Unlock()
	}()

	if err = handle.SetBPFFilter(filter); err != nil {
		slog.Error("pcap set BPF filter failed", "device", pcapDev, "err", err)
		return
	}

	writeFrame := func(raw []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		if closed {
			return errors.New("pcap device closed")
		}
		return handle.WritePacketData(raw)
	}
	linkType := handle.LinkType()

	handshakes.addMonitor()
	defer handshakes.removeMonitor()

	for {
		data, _, err := handle.ZeroCopyReadPacketData()
		if err != nil {
			if errors.Is(err, pcap.NextErrorTimeoutExpired) {
				continue
			}
			slog.Error("pcap read packet failed", "device", pcapDev, "err", err)
			return
		}
		handleCapturedPcapFrame(linkType, data, writeFrame)
	}
}

func handleCapturedPcapFrame(linkType layers.LinkType, frame []byte, writeFrame func([]byte) error) {
	ipData, isEthernet, ok := pcapFrameIPData(linkType, frame)
	if !ok {
		return
	}
	pkt, ok := parseCapturedIPTCP(ipData)
	if !ok {
		return
	}
	w := handshakes.lookup(pkt.handshakeKey())
	if w == nil {
		return
	}

	if !pkt.synAck {
		_, doSYNX2, _, _ := w.recordSYN(pkt.seq, pkt.window, pkt.flowLabel)
		if doSYNX2 {
			frameCopy := slices.Clone(frame)
			rawTCPCopy := slices.Clone(pkt.rawTCP)
			ipLayer := pkt.outboundIPLayer(64)
			go sendPcapDuplicateSYN(isEthernet, frameCopy, ipLayer, rawTCPCopy, writeFrame)
		}
		return
	}

	_, clientWin, clientFlowLabel, _, _, _ := w.evaluateSYNACK(pkt.ack, false)
	var link gopacket.LinkLayer
	if isEthernet {
		if eth := invertEthernetHeader(frame); eth != nil {
			link = eth
		}
	}
	w.deliver(pkt.buildClientConnInfo(clientWin, clientFlowLabel, 64, 64, link, writeFrame))
}

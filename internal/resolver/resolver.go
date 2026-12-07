package resolver

import (
	"encoding/binary"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/macronut/phantomsocks/internal/config"
	"github.com/macronut/phantomsocks/internal/dns"
	"github.com/macronut/phantomsocks/internal/netutil"
	"github.com/macronut/phantomsocks/internal/packet"
)

// TCPDialer dials an outbound TCP connection for DNS-over-TCP queries.
// It is registered by internal/proxy at package initialization.
var TCPDialer func(outbound *config.Outbound, host string, port int, payload []byte, offset, length int) (net.Conn, error)

func dialDNSTCP(address string, payload []byte) (net.Conn, error) {
	raddr, err := net.ResolveTCPAddr("tcp", address)
	if err != nil {
		return nil, err
	}
	outbound := config.DefaultProfile.GetOutboundByIP(raddr.IP)
	if outbound != nil && TCPDialer != nil {
		host, port := netutil.SplitHostPort(address)
		return TCPDialer(outbound, host, port, payload, 2, len(payload)-2)
	}
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err == nil {
		_, err = conn.Write(payload)
	}
	return conn, err
}

func dialDNSTFO(addr *net.TCPAddr, payload []byte) (net.Conn, error) {
	backend := packet.Current()
	if backend.SupportsTFOInjection() {
		cfg := packet.DialConfig{
			Timeout: 5000,
			TCPHint: config.TCPHintTFO,
		}
		conn, synPacket, err := backend.DialConnInfo(nil, addr, cfg, payload)
		if err != nil {
			return nil, err
		}
		if len(payload) > 0 && !synPacket.TFOInjected() {
			conn.Close()
			time.Sleep(50 * time.Millisecond)
			conn, synPacket, err = backend.DialConnInfo(nil, addr, cfg, payload)
			if err != nil {
				return nil, err
			}
			if !synPacket.TFOInjected() {
				conn.Close()
				return nil, packet.ErrFastOpenFailed
			}
		}
		return conn, nil
	}

	const timeout = 5 * time.Second
	conn, err := packet.DialWithOption(nil, addr, 0, 0, true, false, timeout)
	if err != nil {
		return nil, err
	}
	conn, err = packet.EnsureFastOpen(conn, nil, addr, 0, 0, false, timeout)
	if err != nil {
		return nil, err
	}
	if _, err = conn.Write(payload); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// NSLookup resolves name using outbound's DNS settings and returns its FakeIP index and IPs.
func NSLookup(outbound *config.Outbound, name string, qtype uint16) (uint32, []net.IP) {
	ipHint := outbound.Hints.IP

	if qtype == 0 {
		ipv4 := ipHint&config.IPHintIPv4 != 0
		ipv6 := ipHint&config.IPHintIPv6 != 0
		if outbound.Protocol == config.ProtocolNAT64 {
			qtype = 1
		} else if outbound.Protocol == config.Protocol6in4 || outbound.Protocol == config.Protocol6to4 {
			qtype = 28
		} else if ipv4 == ipv6 {
			ch := make(chan []net.IP, 1)
			go func() {
				_, addresses := NSLookup(outbound, name, 1)
				ch <- addresses
			}()

			index, addresses := NSLookup(outbound, name, 28)
			if len(addresses) != 0 {
				return index, addresses
			}
			return index, <-ch
		} else if ipv6 {
			qtype = 28
		} else {
			qtype = 1
		}
	}

	records := dns.LoadCache(name)
	if records == nil {
		records = new(dns.Records)
		dns.StoreCache(name, records)

		offset := 0
		for i := 0; i < config.SubdomainDepth; i++ {
			off := strings.Index(name[offset:], ".")
			if off == -1 {
				break
			}
			offset += off
			if top := dns.LoadCache(name[offset:]); top != nil {
				*records = *top
				break
			}
			offset++
		}
	}

	switch qtype {
	case 1:
		if records.IPv4Hint != nil {
			slog.Debug("dns cache hit", "name", name, "qtype", qtype, "addrs", records.IPv4Hint.Addresses)
			return records.Index, records.IPv4Hint.Addresses
		}
	case 28:
		if records.IPv6Hint != nil {
			slog.Debug("dns cache hit", "name", name, "qtype", qtype, "addrs", records.IPv6Hint.Addresses)
			return records.Index, records.IPv6Hint.Addresses
		}
	default:
		return 0, nil
	}

	var (
		response []byte
		options  dns.ServerOptions
		err      error
	)

	queryName := name
	if records.CNAME != "" {
		queryName = records.CNAME
	}

	if upstream := outbound.DNS; upstream != nil && upstream.URL != nil && upstream.URL.Host != "" {
		options = upstream.Options
		request := dns.PackRequestWithOptions(queryName, qtype, 0, options)
		response, err = upstream.Lookup(request, dialDNSTCP, dialDNSTFO)
		if errors.Is(err, dns.ErrUnknownProtocol) {
			records.Index = config.AddDNSLie(name, outbound)
			records.ALPN = outbound.Hints.HTTP & config.HTTPHintALPN
			return records.Index, nil
		}
	}
	if err != nil {
		slog.Error("dns lookup failed", "name", name, "err", err)
		return 0, nil
	}

	if ipHint&config.IPHintFakeIP != 0 && records.Index == 0 {
		records.Index = config.AddDNSLie(name, outbound)
		records.ALPN = outbound.Hints.HTTP & config.HTTPHintALPN
	}

	records.GetAnswers(response, options)
	dns.RecordMutex.Lock()
	defer dns.RecordMutex.Unlock()

	switch qtype {
	case 1:
		if records.IPv4Hint == nil && options.Hints&dns.HintFallback4 != 0 {
			slog.Debug("dns fallback", "name", name, "fallback", options.Fallback)
			records.IPv4Hint = &dns.RecordAddresses{Addresses: []net.IP{options.Fallback}}
		}
		if records.IPv4Hint == nil {
			records.IPv4Hint = &dns.RecordAddresses{Addresses: []net.IP{}}
		}
		slog.Debug("nslookup", "name", name, "qtype", qtype, "addrs", records.IPv4Hint.Addresses)
		addresses := make([]net.IP, len(records.IPv4Hint.Addresses))
		copy(addresses, records.IPv4Hint.Addresses)
		return records.Index, addresses
	case 28:
		if records.IPv6Hint == nil && options.Hints&dns.HintFallback6 != 0 {
			records.IPv6Hint = &dns.RecordAddresses{Addresses: []net.IP{options.Fallback}}
		}
		if records.IPv6Hint == nil {
			records.IPv6Hint = &dns.RecordAddresses{Addresses: []net.IP{}}
		}
		slog.Debug("nslookup", "name", name, "qtype", qtype, "addrs", records.IPv6Hint.Addresses)
		addresses := make([]net.IP, len(records.IPv6Hint.Addresses))
		copy(addresses, records.IPv6Hint.Addresses)
		return records.Index, addresses
	}

	return records.Index, nil
}

// NSRequest handles a wire DNS query against config.DefaultProfile and DNS cache.
func NSRequest(request []byte, cache bool) (uint32, []byte) {
	name, qtype, end := dns.GetQName(request)
	if name == "" {
		slog.Warn("DNS malformed query")
		return 0, dns.BuildServfail(request)
	}
	binary.BigEndian.PutUint16(request[10:12], 0)
	request = request[:end]

	var (
		outbound *config.Outbound
		records  *dns.Records
	)
	if cache {
		records = dns.LoadCache(name)
		if records == nil {
			records = new(dns.Records)
			dns.StoreCache(name, records)

			var offset int
			outbound, offset = config.DefaultProfile.GetOutbound(name)
			if top := dns.LoadCache(name[offset:]); top != nil {
				*records = *top
			}
		}
	} else {
		records = new(dns.Records)
	}

	currentTime := time.Now().Unix()
	isUnknownType := false

	switch qtype {
	case 1:
		if records.IPv4Hint != nil {
			if records.IPv4Hint.TTL == 0 || records.IPv4Hint.TTL > currentTime {
				return records.Index, records.BuildResponse(request, qtype, 60)
			}
			records.IPv4Hint = nil
		} else if records.Index > 0 {
			return records.Index, records.BuildResponse(request, qtype, 60)
		}
	case 28:
		if records.IPv6Hint != nil {
			if records.IPv6Hint.TTL == 0 || records.IPv6Hint.TTL > currentTime {
				return records.Index, records.BuildResponse(request, qtype, 60)
			}
			records.IPv6Hint = nil
		} else if records.Index > 0 {
			return records.Index, records.BuildResponse(request, qtype, 60)
		}
	case 65:
		if records.ALPN&config.HTTPHintALPN != 0 {
			return records.Index, records.BuildResponse(request, qtype, 3600)
		}
	default:
		isUnknownType = true
	}

	if outbound == nil {
		outbound, _ = config.DefaultProfile.GetOutbound(name)
	}

	if outbound != nil {
		records.ALPN = outbound.Hints.HTTP & config.HTTPHintALPN
		slog.Debug("dns request", "name", name, "qtype", qtype, "dns", outbound.DNS, "protocol", outbound.Protocol)
	} else {
		slog.Debug("dns request no answer", "name", name, "qtype", qtype)
		return 0, records.BuildResponse(request, qtype, 3600)
	}

	if outbound.Hints.IP&config.IPHintFakeIP != 0 {
		if isUnknownType {
			return records.Index, records.BuildResponse(request, qtype, 3600)
		}
		if records.Index == 0 {
			records.Index = config.AddDNSLie(name, outbound)
		}
		return records.Index, records.BuildResponse(request, qtype, 600)
	}

	upstream := outbound.DNS
	if upstream == nil || upstream.URL == nil {
		return 0, dns.BuildNxdomain(request, 86400)
	}

	options := upstream.Options
	queryReq := request
	queryType := uint16(qtype)
	if options.Hints&dns.HintIPv4 != 0 && qtype == 28 {
		return records.Index, records.BuildResponse(request, qtype, 60)
	}
	if options.Hints&dns.HintIPv6 != 0 && qtype == 1 {
		return records.Index, records.BuildResponse(request, qtype, 60)
	}

	if options.Hints&dns.HintRepack != 0 || queryType != uint16(qtype) || records.CNAME != "" {
		id := binary.BigEndian.Uint16(request[:2])
		queryName := name
		if records.CNAME != "" {
			queryName = records.CNAME
		}
		queryReq = dns.PackRequestWithOptions(queryName, queryType, id, options)
	}

	response, err := upstream.Lookup(queryReq, dialDNSTCP, dialDNSTFO)
	if err != nil {
		if errors.Is(err, dns.ErrUnknownProtocol) {
			slog.Error("unknown dns protocol", "scheme", upstream.URL.Scheme)
		} else {
			slog.Error("dns upstream lookup failed", "name", name, "err", err)
		}
		return 0, dns.BuildServfail(request)
	}

	switch queryType {
	case 1:
		records.GetAnswers(response, options)
		if records.IPv4Hint == nil && options.Hints&dns.HintFallback4 != 0 {
			slog.Debug("dns fallback", "name", name, "qtype", qtype, "fallback", options.Fallback)
			records.IPv4Hint = &dns.RecordAddresses{Addresses: []net.IP{options.Fallback}}
		}
		if records.IPv4Hint == nil {
			slog.Debug("dns no answer", "name", name, "qtype", qtype)
			records.IPv4Hint = &dns.RecordAddresses{Addresses: []net.IP{}}
			return 0, records.BuildResponse(request, qtype, 0)
		}
		slog.Debug("dns response", "name", name, "qtype", qtype, "addrs", records.IPv4Hint.Addresses)
	case 28:
		records.GetAnswers(response, options)
		if records.IPv6Hint == nil && options.Hints&dns.HintFallback6 != 0 {
			slog.Debug("dns fallback", "name", name, "qtype", qtype, "fallback", options.Fallback)
			records.IPv6Hint = &dns.RecordAddresses{Addresses: []net.IP{options.Fallback}}
		}
		if records.IPv6Hint == nil {
			slog.Debug("dns no answer", "name", name, "qtype", qtype)
			records.IPv6Hint = &dns.RecordAddresses{Addresses: []net.IP{}}
			return 0, records.BuildResponse(request, qtype, 0)
		}
		slog.Debug("dns response", "name", name, "qtype", qtype, "addrs", records.IPv6Hint.Addresses)
	default:
		return 0, response
	}

	return records.Index, records.BuildResponse(request, qtype, 0)
}

// ResolveTCPAddr resolves host to a single TCPAddr using outbound's DNS settings.
func ResolveTCPAddr(outbound *config.Outbound, host string, port int) (*net.TCPAddr, error) {
	if ip := net.ParseIP(host); ip != nil {
		return &net.TCPAddr{IP: ip, Port: port}, nil
	}

	_, addrs := NSLookup(outbound, host, 0)
	if len(addrs) == 0 {
		return nil, errors.New("no such host")
	}

	return &net.TCPAddr{IP: addrs[rand.IntN(len(addrs))], Port: port}, nil
}

// ResolveTCPAddrs resolves host to all available TCPAddrs using outbound's DNS settings.
func ResolveTCPAddrs(outbound *config.Outbound, host string, port int) ([]*net.TCPAddr, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []*net.TCPAddr{{IP: ip, Port: port}}, nil
	}

	_, addrs := NSLookup(outbound, host, 0)
	if len(addrs) == 0 {
		return nil, errors.New("no such host")
	}
	tcpAddrs := make([]*net.TCPAddr, len(addrs))
	for i, addr := range addrs {
		tcpAddrs[i] = &net.TCPAddr{IP: addr, Port: port}
	}

	return tcpAddrs, nil
}

// GetRemoteAddresses resolves the target TCP endpoints for outbound according to its protocol.
func GetRemoteAddresses(outbound *config.Outbound, host string, port int) ([]*net.TCPAddr, error) {
	switch outbound.Protocol {
	case config.ProtocolDirect, config.Protocol6in4, config.Protocol6to4:
		return ResolveTCPAddrs(outbound, host, port)
	case config.ProtocolRedirect:
		if outbound.Address != "" {
			var portStr string
			var err error
			host, portStr, err = net.SplitHostPort(outbound.Address)
			if err != nil {
				return nil, err
			}
			port, err = strconv.Atoi(portStr)
			if err != nil {
				return nil, err
			}
		}
		return ResolveTCPAddrs(outbound, host, port)
	case config.ProtocolNAT64:
		addrs, err := ResolveTCPAddrs(outbound, host, port)
		if err != nil {
			return nil, err
		}
		tcpAddrs := make([]*net.TCPAddr, len(addrs))
		for i, addr := range addrs {
			proxyAddr := outbound.Address + addr.IP.String()
			tcpAddrs[i] = &net.TCPAddr{IP: net.ParseIP(proxyAddr), Port: port}
		}
		return tcpAddrs, nil
	default:
		host, portStr, err := net.SplitHostPort(outbound.Address)
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, err
		}
		ob, _ := config.DefaultProfile.GetOutbound(host)
		return ResolveTCPAddrs(ob, host, port)
	}
}

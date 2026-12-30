package config

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/macronut/phantomsocks/internal/dns"
)

const maxProfileLineBytes = 1024 * 1024

// ValidateProfile checks profile syntax against currently configured outbounds
// (or any syntactically valid section name when no outbounds are configured yet).
func ValidateProfile(content string) error {
	runtimeMu.RLock()
	names := make([]string, 0, len(outboundsMap))
	for name := range outboundsMap {
		names = append(names, name)
	}
	runtimeMu.RUnlock()
	return ValidateProfileWithOutbounds(content, names)
}

// ValidateProfileWithOutbounds checks profile text syntax without mutating
// active routing or DNS state. When outboundNames is non-empty, every [section]
// header must match one of the declared outbound names.
func ValidateProfileWithOutbounds(content string, outboundNames []string) error {
	var allowed map[string]struct{}
	if len(outboundNames) > 0 {
		allowed = make(map[string]struct{}, len(outboundNames))
		for _, name := range outboundNames {
			allowed[name] = struct{}{}
		}
	}

	scanner := bufio.NewScanner(strings.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), maxProfileLineBytes)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if len(line) == 0 || line[0] == '#' {
			continue
		}

		l, _, _ := strings.Cut(line, "#")
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}

		key, val, hasEq := strings.Cut(l, "=")
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)

		if !hasEq {
			if section, ok := strings.CutPrefix(key, "["); ok {
				if !strings.HasSuffix(section, "]") {
					return fmt.Errorf("line %d: unclosed section header %q", lineNo, key)
				}
				name := strings.TrimSpace(strings.TrimSuffix(section, "]"))
				if name == "" {
					return fmt.Errorf("line %d: empty section name", lineNo)
				}
				if allowed != nil {
					if _, exists := allowed[name]; !exists {
						return fmt.Errorf("line %d: unknown outbound %q", lineNo, name)
					}
				}
				continue
			}
			if len(key) > domainRuleLimit(key) {
				return fmt.Errorf("line %d: domain rule %q exceeds %d bytes", lineNo, key, domainRuleLimit(key))
			}
			continue
		}

		switch {
		case key == "dns-min-ttl":
			ttl, err := strconv.Atoi(val)
			if err != nil || ttl < 0 {
				return fmt.Errorf("line %d: invalid dns-min-ttl %q", lineNo, val)
			}
		case key == "subdomain":
			continue
		case strings.HasSuffix(key, "]"):
			domain, kind, ok := strings.Cut(strings.TrimSuffix(key, "]"), "[")
			if !ok || domain == "" {
				return fmt.Errorf("line %d: invalid record directive %q", lineNo, key)
			}
			if len(domain) > domainRuleLimit(domain) {
				return fmt.Errorf("line %d: domain rule %q exceeds %d bytes", lineNo, domain, domainRuleLimit(domain))
			}
			switch kind {
			case "cname":
				if val == "" {
					return fmt.Errorf("line %d: empty cname value for %q", lineNo, domain)
				}
			case "ech":
				if _, err := base64.StdEncoding.DecodeString(val); err != nil {
					return fmt.Errorf("line %d: invalid base64 ech for %q: %w", lineNo, domain, err)
				}
			default:
				return fmt.Errorf("line %d: unsupported record directive %q", lineNo, kind)
			}
		default:
			if key == "" {
				return fmt.Errorf("line %d: missing domain before '='", lineNo)
			}
			if len(key) > domainRuleLimit(key) {
				return fmt.Errorf("line %d: domain rule %q exceeds %d bytes", lineNo, key, domainRuleLimit(key))
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan profile: %w", err)
	}
	return nil
}

// LoadProfile reads routing rules from a profile file into DefaultProfile.
func LoadProfile(filename string) error {
	conf, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer conf.Close()

	profileLoadMu.Lock()
	defer profileLoadMu.Unlock()

	if DefaultProfile == nil {
		DefaultProfile = new(Profile)
	}
	staged := DefaultProfile.clone()

	scanner := bufio.NewScanner(conf)
	scanner.Buffer(make([]byte, 0, 64*1024), maxProfileLineBytes)
	currentOutbound := GetDefaultOutbound()

	for scanner.Scan() {
		raw := scanner.Bytes()
		if len(raw) == 0 || raw[0] == '#' {
			continue
		}

		lB, _, _ := bytes.Cut(raw, []byte{'#'})
		keyB, valB, hasEq := bytes.Cut(lB, []byte{'='})
		domainB := keyB
		if hasEq && bytes.HasSuffix(keyB, []byte{']'}) {
			domainB, _, _ = bytes.Cut(keyB, []byte{'['})
		}
		if !bytes.HasPrefix(keyB, []byte{'['}) && oversizedRuleBytes(domainB, filename) {
			continue
		}
		if hasEq {
			line := string(raw)
			l := string(lB)
			key := string(keyB)
			val := string(valB)
			if err := applyProfileAssignment(staged, line, l, key, val, currentOutbound); err != nil {
				return err
			}
			continue
		}
		if len(keyB) == 0 {
			continue
		}
		key := string(keyB)
		if section, ok := strings.CutPrefix(key, "["); ok {
			if outbound := GetOutboundByName(strings.TrimSuffix(section, "]")); outbound != nil {
				currentOutbound = outbound
				slog.Debug("profile outbound", "section", key, "outbound", currentOutbound)
			} else {
				slog.Warn("invalid profile outbound", "section", key)
			}
			continue
		}
		addProfileRouteEntry(staged, key, currentOutbound, false)
	}

	if err := scanner.Err(); err != nil {
		slog.Error("read profile failed", "file", filename, "err", err)
		return err
	}

	slices.SortFunc(staged.longIPv6Bits, func(a, b int) int {
		return cmp.Compare(b, a)
	})
	slices.SortStableFunc(staged.IPv4Ranges, func(a, b ipv4Range) int {
		return cmp.Compare(a.start, b.start)
	})
	slices.SortStableFunc(staged.IPv6Ranges, func(a, b ipv6Range) int {
		return cmp.Compare(a.start, b.start)
	})
	DefaultProfile.replaceFrom(staged)

	slog.Info("loaded profile", "file", filename)
	return nil
}

func oversizedRuleBytes(name []byte, filename string) bool {
	limit := 255
	if len(name) > 0 && name[0] == '.' {
		limit = 64 // Includes the leading dot.
	}
	if len(name) <= limit {
		return false
	}
	slog.Warn("skipping oversized domain rule", "file", filename, "bytes", len(name), "limit", limit, "prefix", string(name[:limit]))
	return true
}

func applyProfileAssignment(p *Profile, line, entry, key, val string, currentOutbound *Outbound) error {
	switch {
	case key == "dns-min-ttl":
		slog.Debug("profile dns-min-ttl", "line", line)
		ttl, err := strconv.Atoi(val)
		if err != nil || ttl < 0 {
			slog.Error("invalid profile dns-min-ttl", "line", line, "err", err)
			if err != nil {
				return err
			}
			return fmt.Errorf("invalid profile dns-min-ttl: %s", val)
		}
		dns.SetMinTTL(uint32(ttl))
	case key == "subdomain":
		return nil // Ignore the retired setting in existing profiles.
	case strings.HasSuffix(key, "]"):
		if domain, kind, ok := strings.Cut(strings.TrimSuffix(key, "]"), "["); ok {
			if records := dns.LoadCache(domain); records != nil {
				var err error
				dns.RecordMutex.Lock()
				switch kind {
				case "cname":
					records.CNAME = val
				case "ech":
					var ech []byte
					ech, err = base64.StdEncoding.DecodeString(val)
					if err == nil {
						records.ECH = &dns.RecordECH{TTL: dns.PermanentTTL, Data: ech}
					}
				}
				dns.RecordMutex.Unlock()
				if err != nil {
					slog.Error("profile entry decode failed", "entry", entry, "err", err)
				}
			}
		}
	case strings.HasPrefix(val, "["):
		quote := strings.TrimSuffix(strings.TrimPrefix(val, "["), "]")
		if records := dns.LoadCache(quote); records != nil {
			dns.StoreCache(key, records)
		}
		if outbound, ok := p.domainMap[quote]; ok {
			p.setDomain(key, outbound)
		}
	default:
		addProfileRecords(p, key, val, currentOutbound)
	}
	return nil
}

func addProfileRecords(p *Profile, key, val string, currentOutbound *Outbound) {
	ip := net.ParseIP(key)
	records := new(dns.Records)
	if currentOutbound != nil && currentOutbound.Hints.IP&IPHintFakeIP != 0 {
		records.Index = AddDNSLie(key, currentOutbound)
		records.ALPN = currentOutbound.Hints.HTTP & HTTPHintALPN
	}

	for rawAddr := range strings.SplitSeq(val, ",") {
		parsedAddr, err := netip.ParseAddr(rawAddr)
		if err != nil {
			if result := dns.LoadCache(rawAddr); result != nil {
				dns.RecordMutex.RLock()
				if result.IPv4Hint != nil {
					if records.IPv4Hint == nil {
						records.IPv4Hint = &dns.RecordAddresses{TTL: dns.PermanentTTL}
					}
					records.IPv4Hint.Addresses = append(records.IPv4Hint.Addresses, result.IPv4Hint.Addresses...)
				}
				if result.IPv6Hint != nil {
					if records.IPv6Hint == nil {
						records.IPv6Hint = &dns.RecordAddresses{TTL: dns.PermanentTTL}
					}
					records.IPv6Hint.Addresses = append(records.IPv6Hint.Addresses, result.IPv6Hint.Addresses...)
				}
				dns.RecordMutex.RUnlock()
			} else {
				records.CNAME = rawAddr
			}
			continue
		}

		parsedAddr = parsedAddr.Unmap()
		if parsedAddr.Is4() {
			if records.IPv4Hint == nil {
				records.IPv4Hint = &dns.RecordAddresses{TTL: dns.PermanentTTL}
			}
			records.IPv4Hint.Addresses = append(records.IPv4Hint.Addresses, parsedAddr)
		} else {
			if records.IPv6Hint == nil {
				records.IPv6Hint = &dns.RecordAddresses{TTL: dns.PermanentTTL}
			}
			records.IPv6Hint.Addresses = append(records.IPv6Hint.Addresses, parsedAddr)
		}
	}

	target := key
	if ip != nil {
		target = ip.String()
	}
	p.setDomain(target, currentOutbound)
	dns.StoreCache(target, records)
}

func addProfileRoute(p *Profile, key string, currentOutbound *Outbound) {
	addProfileRouteEntry(p, key, currentOutbound, true)
}

func addProfileRouteEntry(p *Profile, key string, currentOutbound *Outbound, sortBits bool) {
	if strings.IndexByte(key, '/') >= 0 {
		if prefix, err := netip.ParsePrefix(key); err == nil {
			if prefix.Addr().Is4() {
				length := uint32(1) << (32 - prefix.Bits())
				start := binary.BigEndian.Uint32(prefix.Masked().Addr().AsSlice())
				p.IPv4Ranges = append(
					p.IPv4Ranges,
					ipv4Range{start: start, end: start + length, outbound: currentOutbound},
				)
			} else if prefix.Addr().Is6() {
				// The fast range index below only stores the upper 64 bits.
				if bits := prefix.Bits(); bits > 64 {
					if p.longIPv6 == nil {
						p.longIPv6 = make(map[netip.Prefix]*Outbound)
					}
					p.longIPv6[prefix.Masked()] = currentOutbound
					if !slices.Contains(p.longIPv6Bits, bits) {
						p.longIPv6Bits = append(p.longIPv6Bits, bits)
						if sortBits {
							slices.SortFunc(p.longIPv6Bits, func(a, b int) int {
								return cmp.Compare(b, a)
							})
						}
					}
					return
				}
				length := uint64(1) << (64 - prefix.Bits())
				start := binary.BigEndian.Uint64(prefix.Masked().Addr().AsSlice()[:16])
				p.IPv6Ranges = append(
					p.IPv6Ranges,
					ipv6Range{start: start, end: start + length, outbound: currentOutbound},
				)
			}
			return
		}
	}

	if strings.IndexByte(key, ':') >= 0 {
		if addr, err := net.ResolveTCPAddr("tcp", key); err == nil {
			p.setDomain(addr.String(), currentOutbound)
			return
		}
	}

	if ip := net.ParseIP(key); ip != nil {
		p.setDomain(ip.String(), currentOutbound)
		return
	}

	if currentOutbound != nil && (currentOutbound.DNS != nil || currentOutbound.Protocol != 0 || currentOutbound.UsesTunnel()) {
		p.setDomain(key, currentOutbound)
		dns.StoreCache(key, new(dns.Records))
	} else {
		p.setDomain(key, nil)
	}
}

// LoadHosts reads tab-separated hosts entries into the DNS cache.
func LoadHosts(filename string) error {
	hosts, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer hosts.Close()

	scanner := bufio.NewScanner(hosts)
	scanner.Buffer(make([]byte, 0, 64*1024), maxProfileLineBytes)
	for scanner.Scan() {
		raw := scanner.Bytes()
		if len(raw) == 0 || raw[0] == '#' {
			continue
		}

		ipB, nameB, ok := bytes.Cut(raw, []byte{'\t'})
		if !ok || (len(nameB) > 0 && nameB[0] == '.' && oversizedRuleBytes(nameB, filename)) {
			continue
		}

		name := string(nameB)
		if dns.LoadCache(name) != nil {
			continue
		}

		records := new(dns.Records)
		if parent := dns.LoadParentCache(name); parent != nil {
			dns.RecordMutex.RLock()
			*records = *parent
			dns.RecordMutex.RUnlock()
		}

		outbound, _ := DefaultProfile.GetOutbound(name)
		if outbound != nil && !outbound.Hints.IsZero() {
			records.Index = AddDNSLie(name, outbound)
			records.ALPN = outbound.Hints.HTTP & HTTPHintALPN
		}

		ipStr := string(ipB)
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			slog.Warn("invalid hosts IP", "ip", ipStr, "host", name)
			continue
		}
		addr = addr.Unmap()
		if addr.Is4() {
			records.IPv4Hint = &dns.RecordAddresses{TTL: dns.PermanentTTL, Addresses: []netip.Addr{addr}}
		} else {
			records.IPv6Hint = &dns.RecordAddresses{TTL: dns.PermanentTTL, Addresses: []netip.Addr{addr}}
		}
		dns.StoreCache(name, records)
	}
	if err := scanner.Err(); err != nil {
		slog.Error("read hosts failed", "file", filename, "err", err)
		return err
	}

	return nil
}

// GetPAC generates a Proxy Auto-Config script for address and profile.
func GetPAC(address, profile string) string {
	if profile == "" {
		const tmpl = `function FindProxyForURL(url, host) {
	return '%s';
}`
		return fmt.Sprintf(tmpl, address)
	}

	var rule strings.Builder
	if p := DefaultProfile; p != nil {
		p.mu.RLock()
		for host := range p.domainMap {
			fmt.Fprintf(&rule, "%q:1,\n", host)
		}
		p.mu.RUnlock()
	}
	const tmpl = `var proxy = 'SOCKS %s';
var rules = {
%s}
function FindProxyForURL(url, host) {
	if (rules[host] != undefined) {
		return proxy;
	}
	while (host.length) {
		var dot = host.indexOf(".");
		if (dot == -1) {return 'DIRECT';}
		host = host.slice(dot);
		if (rules[host] != undefined) {return proxy;}
		host = host.slice(1);
	}
	return 'DIRECT';
}
`
	return fmt.Sprintf(tmpl, address, rule.String())
}

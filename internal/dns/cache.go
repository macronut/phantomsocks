package dns

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// Lie records a FakeIP mapping entry from a synthetic index to a domain name and target outbound.
type Lie struct {
	Name   string
	Target any
}

// DefaultVirtualAddrPrefix is the default IPv4 CIDR used for synthetic FakeIP addresses.
var DefaultVirtualAddrPrefix = netip.MustParsePrefix("198.18.0.0/16")

var (
	// VirtualAddrPrefix is the IPv4 CIDR used for synthetic FakeIP addresses.
	VirtualAddrPrefix = DefaultVirtualAddrPrefix
	// MinTTL is the minimum TTL floor applied to parsed DNS answer records.
	MinTTL uint32

	// CacheMutex guards Cache.
	CacheMutex sync.RWMutex
	// RecordMutex guards mutations to Records fields.
	RecordMutex sync.RWMutex
	// Cache maps domain names to cached DNS records.
	Cache = make(map[string]*Records)

	lies     = []Lie{{Name: "phantom.socks"}}
	liesLock sync.Mutex
)

// SetVirtualAddrPrefix parses and sets the IPv4 CIDR used for synthetic FakeIP addresses.
func SetVirtualAddrPrefix(cidr string) error {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return fmt.Errorf("parse virtual address CIDR %q: %w", cidr, err)
	}
	addr := prefix.Addr()
	if addr.Zone() != "" {
		return fmt.Errorf("virtual address CIDR %q must not have a zone", cidr)
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
		bits := prefix.Bits() - 96
		if bits < 0 {
			return fmt.Errorf("virtual address CIDR %q has invalid IPv4-mapped prefix length", cidr)
		}
		prefix = netip.PrefixFrom(addr, bits)
	}
	if !prefix.Addr().Is4() {
		return fmt.Errorf("virtual address CIDR %q must be an IPv4 prefix", cidr)
	}
	if prefix.Bits() < 1 || prefix.Bits() > 30 {
		return fmt.Errorf("virtual address CIDR %q prefix length must be between /1 and /30", cidr)
	}
	VirtualAddrPrefix = prefix.Masked()
	return nil
}

// FakeIPv4 encodes a FakeIP table index into an IPv4 address within VirtualAddrPrefix.
func FakeIPv4(index uint32) [4]byte {
	prefix := VirtualAddrPrefix.Masked()
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		prefix = DefaultVirtualAddrPrefix
	}
	base := binary.BigEndian.Uint32(prefix.Addr().AsSlice())
	hostBits := 32 - prefix.Bits()
	hostMask := uint32((uint64(1) << hostBits) - 1)
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], base|(index&hostMask))
	return out
}

// IsFakeIP reports whether ip falls within the configured FakeIP range.
func IsFakeIP(ip net.IP) bool {
	_, ok := ParseFakeIPIndex(ip)
	return ok
}

// ParseFakeIPIndex extracts the FakeIP table index from ip if it belongs to the FakeIP range.
func ParseFakeIPIndex(ip net.IP) (int, bool) {
	if len(ip) == 0 {
		return 0, false
	}
	if ip4 := ip.To4(); ip4 != nil {
		addr, ok := netip.AddrFromSlice(ip4)
		if !ok {
			return 0, false
		}
		prefix := VirtualAddrPrefix.Masked()
		if !prefix.IsValid() || !prefix.Contains(addr) {
			return 0, false
		}
		hostBits := 32 - prefix.Bits()
		hostMask := uint32((uint64(1) << hostBits) - 1)
		return int(binary.BigEndian.Uint32(ip4) & hostMask), true
	}
	if len(ip) == net.IPv6len && ip[0] == 0 {
		return int(binary.BigEndian.Uint16(ip[14:16])), true
	}

	return 0, false
}

// LoadCache returns the cached DNS records for qname, or nil if absent.
func LoadCache(qname string) *Records {
	CacheMutex.RLock()
	defer CacheMutex.RUnlock()

	if records, ok := Cache[qname]; ok {
		return records
	}
	return nil
}

// LoadParentCache finds the longest leading-dot suffix under a single read lock.
func LoadParentCache(name string) *Records {
	CacheMutex.RLock()
	defer CacheMutex.RUnlock()
	for len(name) > 0 {
		i := strings.IndexByte(name, '.')
		if i < 0 {
			break
		}
		if rec := Cache[name[i:]]; rec != nil {
			return rec
		}
		name = name[i+1:]
	}
	return nil
}

// StoreCache stores records for qname in Cache.
func StoreCache(qname string, records *Records) {
	CacheMutex.Lock()
	defer CacheMutex.Unlock()

	Cache[qname] = records
}

func clearDynamicHints(records *Records) bool {
	if records == nil {
		return false
	}
	flushed := false
	if records.IPv4Hint != nil && records.IPv4Hint.TTL != 0 {
		records.IPv4Hint = nil
		flushed = true
	}
	if records.IPv6Hint != nil && records.IPv6Hint.TTL != 0 {
		records.IPv6Hint = nil
		flushed = true
	}
	return flushed
}

// FlushCache clears dynamic (non-zero TTL) cached address records for qname.
// It reports whether any cached address hints were cleared.
func FlushCache(qname string) bool {
	records := LoadCache(qname)
	if records == nil {
		return false
	}
	RecordMutex.Lock()
	defer RecordMutex.Unlock()
	return clearDynamicHints(records)
}

// FlushAllCache clears dynamic (non-zero TTL) cached address records for all domains.
// It returns the number of cache entries that had dynamic hints cleared.
func FlushAllCache() int {
	CacheMutex.RLock()
	entries := make([]*Records, 0, len(Cache))
	for _, records := range Cache {
		entries = append(entries, records)
	}
	CacheMutex.RUnlock()

	RecordMutex.Lock()
	defer RecordMutex.Unlock()
	flushed := 0
	for _, records := range entries {
		if clearDynamicHints(records) {
			flushed++
		}
	}
	return flushed
}

// AddLie appends a FakeIP mapping entry and returns its assigned index.
func AddLie(name string, target any) uint32 {
	liesLock.Lock()
	index := uint32(len(lies))
	lies = append(lies, Lie{Name: name, Target: target})
	liesLock.Unlock()
	return index
}

// GetLie returns the FakeIP entry at index, or false if index is out of range.
func GetLie(index int) (Lie, bool) {
	liesLock.Lock()
	defer liesLock.Unlock()
	if index < 0 || index >= len(lies) {
		return Lie{}, false
	}
	return lies[index], true
}

// Reset clears the in-memory DNS cache, FakeIP mapping table, and minimum TTL floor.
func Reset() {
	CacheMutex.Lock()
	Cache = make(map[string]*Records)
	CacheMutex.Unlock()

	liesLock.Lock()
	lies = []Lie{{Name: "phantom.socks"}}
	liesLock.Unlock()

	MinTTL = 0
}

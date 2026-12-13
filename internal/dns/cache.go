package dns

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
)

// Lie records a FakeIP mapping entry from a synthetic index to a domain name and target outbound.
type Lie struct {
	Name   string
	Target any
}

var (
	// VirtualAddrPrefix is the leading IPv4 octet used for synthetic FakeIP addresses.
	VirtualAddrPrefix byte = 255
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

// ParseFakeIPIndex extracts the FakeIP table index from ip if it belongs to the FakeIP range.
func ParseFakeIPIndex(ip net.IP) (int, bool) {
	switch ip[0] {
	case 0:
		if len(ip) == net.IPv6len {
			return int(binary.BigEndian.Uint16(ip[14:16])), true
		}
	case VirtualAddrPrefix:
		if len(ip) == net.IPv4len {
			return int(binary.BigEndian.Uint16(ip[2:4])), true
		}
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

// LieCount returns the number of registered FakeIP entries.
func LieCount() int {
	liesLock.Lock()
	defer liesLock.Unlock()
	return len(lies)
}

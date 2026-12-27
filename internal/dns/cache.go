package dns

import (
	"encoding/binary"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxDNSCacheEntries = 16384
	// FakeIPTTL is the default DNS TTL (seconds) for dynamically allocated FakeIP mappings.
	FakeIPTTL uint32 = 600
)

// Lie records a FakeIP mapping entry from a synthetic index to a domain name and target outbound.
type Lie struct {
	Name    string
	Target  any
	Expires int64 // Unix timestamp seconds; PermanentTTL means pinned (never expires)
}

type virtualAddrConfig struct {
	prefix   netip.Prefix
	base     uint32
	hostMask uint32
	maxSlots uint32
}

func makeVirtualAddrConfig(prefix netip.Prefix) *virtualAddrConfig {
	prefix = prefix.Masked()
	hostBits := 32 - prefix.Bits()
	hostMask := uint32((uint64(1) << hostBits) - 1)
	slots := hostMask
	if slots < 2 {
		slots = 2
	}
	return &virtualAddrConfig{
		prefix:   prefix,
		base:     binary.BigEndian.Uint32(prefix.Addr().AsSlice()),
		hostMask: hostMask,
		maxSlots: slots,
	}
}

// DefaultVirtualAddrPrefix is the default IPv4 CIDR used for synthetic FakeIP addresses.
var DefaultVirtualAddrPrefix = netip.MustParsePrefix("198.18.0.0/16")

// DefaultVirtualAddrPrefix6 is the dedicated ULA CIDR used for synthetic IPv6 FakeIP addresses.
var DefaultVirtualAddrPrefix6 = netip.MustParsePrefix("fd00:fabe::/112")

var (
	// VirtualAddrPrefix is the IPv4 CIDR used for synthetic FakeIP addresses.
	VirtualAddrPrefix   = DefaultVirtualAddrPrefix
	virtualAddrPrefixMu sync.Mutex
	virtualAddrCfg      atomic.Pointer[virtualAddrConfig]
	minTTL              atomic.Uint32

	// CacheMutex guards Cache and nextEvictThreshold.
	CacheMutex         sync.RWMutex
	nextEvictThreshold = maxDNSCacheEntries
	// RecordMutex guards mutations to Records fields.
	RecordMutex sync.RWMutex
	// Cache maps domain names to cached DNS records.
	Cache = make(map[string]*Records)

	lies     = []Lie{{Name: "phantom.socks", Expires: PermanentTTL}}
	liesNext uint32
	liesLock sync.Mutex
)

func init() {
	virtualAddrCfg.Store(makeVirtualAddrConfig(DefaultVirtualAddrPrefix))
}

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
	cfg := makeVirtualAddrConfig(prefix)
	virtualAddrPrefixMu.Lock()
	VirtualAddrPrefix = cfg.prefix
	virtualAddrCfg.Store(cfg)
	virtualAddrPrefixMu.Unlock()
	return nil
}

// FakeIPv4 encodes a FakeIP table index into an IPv4 address within VirtualAddrPrefix.
func FakeIPv4(index uint32) [4]byte {
	cfg := virtualAddrCfg.Load()
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], cfg.base|(index&cfg.hostMask))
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
		cfg := virtualAddrCfg.Load()
		if !cfg.prefix.Contains(addr) {
			return 0, false
		}
		return int(binary.BigEndian.Uint32(ip4) & cfg.hostMask), true
	}
	if len(ip) == net.IPv6len {
		addr, ok := netip.AddrFromSlice(ip)
		if ok && DefaultVirtualAddrPrefix6.Contains(addr) {
			return int(binary.BigEndian.Uint16(ip[14:16])), true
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

// StoreCache stores records for qname in Cache, evicting expired or dynamic entries
// when the cache exceeds maxDNSCacheEntries.
func StoreCache(qname string, records *Records) {
	CacheMutex.Lock()
	defer CacheMutex.Unlock()

	if _, exists := Cache[qname]; !exists && len(Cache) >= nextEvictThreshold {
		evictCacheLocked(time.Now().Unix())
		if len(Cache) >= maxDNSCacheEntries {
			nextEvictThreshold = len(Cache) + maxDNSCacheEntries/4
		} else {
			nextEvictThreshold = maxDNSCacheEntries
		}
	}
	Cache[qname] = records
}

func isPinnedRecordLocked(name string, rec *Records) bool {
	if rec.CNAME != "" ||
		(rec.ECH != nil && rec.ECH.TTL == PermanentTTL) ||
		(rec.IPv4Hint != nil && rec.IPv4Hint.TTL == PermanentTTL) ||
		(rec.IPv6Hint != nil && rec.IPv6Hint.TTL == PermanentTTL) {
		return true
	}
	return rec.Index != 0 && isLiePinnedLocked(rec.Index, name)
}

func canEvictRecordLocked(name string, rec *Records, now int64, expiredOnly bool) bool {
	if rec == nil {
		return true
	}
	if isPinnedRecordLocked(name, rec) {
		return false
	}
	echDynamic := rec.ECH != nil && rec.ECH.TTL != PermanentTTL
	if rec.Index == 0 && rec.IPv4Hint == nil && rec.IPv6Hint == nil && !echDynamic {
		return true
	}
	v4Dynamic := rec.IPv4Hint != nil && rec.IPv4Hint.TTL != PermanentTTL
	v6Dynamic := rec.IPv6Hint != nil && rec.IPv6Hint.TTL != PermanentTTL
	if !expiredOnly {
		if rec.Index != 0 {
			return !matchLieLocked(rec.Index, name, now)
		}
		return v4Dynamic || v6Dynamic || echDynamic
	}
	v4Expired := rec.IPv4Hint == nil || (v4Dynamic && rec.IPv4Hint.TTL <= now)
	v6Expired := rec.IPv6Hint == nil || (v6Dynamic && rec.IPv6Hint.TTL <= now)
	echExpired := !echDynamic || rec.ECH.TTL <= now
	if rec.Index != 0 {
		return !matchLieLocked(rec.Index, name, now) && v4Expired && v6Expired && echExpired
	}
	return (v4Dynamic || v6Dynamic || echDynamic) && v4Expired && v6Expired && echExpired
}

func evictCacheLocked(now int64) {
	RecordMutex.RLock()
	liesLock.Lock()
	defer liesLock.Unlock()
	defer RecordMutex.RUnlock()

	for k, rec := range Cache {
		if canEvictRecordLocked(k, rec, now, true) {
			delete(Cache, k)
		}
	}
	target := maxDNSCacheEntries * 3 / 4
	if len(Cache) <= target {
		return
	}
	for k, rec := range Cache {
		if len(Cache) <= target {
			break
		}
		if canEvictRecordLocked(k, rec, now, false) {
			delete(Cache, k)
		}
	}
}

func clearDynamicHints(records *Records) bool {
	if records == nil {
		return false
	}
	flushed := false
	if records.IPv4Hint != nil && records.IPv4Hint.TTL != PermanentTTL {
		records.IPv4Hint = nil
		flushed = true
	}
	if records.IPv6Hint != nil && records.IPv6Hint.TTL != PermanentTTL {
		records.IPv6Hint = nil
		flushed = true
	}
	if records.ECH != nil && records.ECH.TTL != PermanentTTL {
		records.ECH = nil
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
	entries := slices.Collect(maps.Values(Cache))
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

func maxLieSlots() uint32 {
	return virtualAddrCfg.Load().maxSlots
}

func nameMatchesLie(lieName, name string) bool {
	return lieName == name || (strings.HasPrefix(lieName, ".") && strings.HasSuffix(name, lieName))
}

func isLiePinnedLocked(index uint32, name string) bool {
	idx := int(index)
	return idx > 0 && idx < len(lies) && lies[idx].Expires == PermanentTTL && nameMatchesLie(lies[idx].Name, name)
}

func matchLieLocked(index uint32, name string, now int64) bool {
	idx := int(index)
	if idx <= 0 || idx >= len(lies) {
		return false
	}
	l := lies[idx]
	return nameMatchesLie(l.Name, name) && now < l.Expires
}

func findExpiredLieLocked(now int64) uint32 {
	n := uint32(len(lies))
	if n <= 1 {
		return 0
	}
	start := liesNext
	if start < 1 || start >= n {
		start = 1
	}
	for off := range n - 1 {
		idx := 1 + ((start - 1 + off) % (n - 1))
		if now >= lies[idx].Expires {
			next := idx + 1
			if next >= n {
				next = 1
			}
			liesNext = next
			return idx
		}
	}
	return 0
}

func addLieLocked(name string, target any, ttl uint32, now int64) uint32 {
	expires := PermanentTTL
	if ttl > 0 {
		expires = now + int64(ttl)
	}
	entry := Lie{Name: name, Target: target, Expires: expires}
	if uint32(len(lies)) < maxLieSlots() {
		index := uint32(len(lies))
		lies = append(lies, entry)
		return index
	}
	// Only recycle a slot whose DNS TTL has expired; never overwrite pinned or active slots.
	if idx := findExpiredLieLocked(now); idx != 0 {
		lies[idx] = entry
		return idx
	}
	return 0
}

// AddLie registers a pinned (non-expiring) FakeIP mapping entry and returns its assigned index,
// or 0 if the slot space is full with no expired dynamic slots available for reuse.
func AddLie(name string, target any) uint32 {
	liesLock.Lock()
	defer liesLock.Unlock()
	return addLieLocked(name, target, 0, time.Now().Unix())
}

// AddLieWithTTL registers a dynamic FakeIP mapping entry with a DNS TTL (in seconds).
// When the slot space is full, only slots whose DNS TTL has expired are recycled.
// Returns 0 if no slot is available.
func AddLieWithTTL(name string, target any, ttl uint32) uint32 {
	liesLock.Lock()
	defer liesLock.Unlock()
	return addLieLocked(name, target, ttl, time.Now().Unix())
}

// RefreshLie extends a non-pinned FakeIP slot's expiration timestamp to at least now+ttl
// so the slot is not recycled while a client's DNS cache still holds it.
func RefreshLie(index uint32, ttl uint32) {
	if index == 0 || ttl == 0 {
		return
	}
	expires := time.Now().Unix() + int64(ttl)
	liesLock.Lock()
	idx := int(index)
	if idx > 0 && idx < len(lies) && expires > lies[idx].Expires {
		lies[idx].Expires = expires
	}
	liesLock.Unlock()
}

// MatchLie reports whether index is still valid (pinned or unexpired and matching name).
func MatchLie(index uint32, name string, now int64) bool {
	if index == 0 {
		return false
	}
	liesLock.Lock()
	defer liesLock.Unlock()
	return matchLieLocked(index, name, now)
}

// MatchAndRefreshLie atomically verifies that index matches name and is unexpired,
// and extends a non-pinned slot's expiration timestamp to at least now+ttl.
func MatchAndRefreshLie(index uint32, name string, now int64, ttl uint32) bool {
	if index == 0 {
		return false
	}
	liesLock.Lock()
	defer liesLock.Unlock()
	if !matchLieLocked(index, name, now) {
		return false
	}
	idx := int(index)
	if ttl > 0 {
		if expires := now + int64(ttl); expires > lies[idx].Expires {
			lies[idx].Expires = expires
		}
	}
	return true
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

// LoadMinTTL returns the minimum TTL floor applied to parsed DNS answer records.
func LoadMinTTL() uint32 {
	return minTTL.Load()
}

// SetMinTTL sets the minimum TTL floor applied to parsed DNS answer records.
func SetMinTTL(ttl uint32) {
	minTTL.Store(ttl)
}

// Reset clears the in-memory DNS cache, FakeIP mapping table, and minimum TTL floor.
func Reset() {
	CacheMutex.Lock()
	Cache = make(map[string]*Records)
	nextEvictThreshold = maxDNSCacheEntries
	CacheMutex.Unlock()

	liesLock.Lock()
	lies = []Lie{{Name: "phantom.socks", Expires: PermanentTTL}}
	liesNext = 0
	liesLock.Unlock()

	minTTL.Store(0)
}

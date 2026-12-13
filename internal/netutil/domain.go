package netutil

import (
	"bytes"
	"math/rand/v2"
)

// Curated common suffixes from IANA 2026121200. No brand-specific TLDs.
var tldsByLength = [...][]string{
	2: {"ai", "au", "br", "ca", "cn", "co", "de", "es", "eu", "fr", "in", "io", "it", "jp", "kr", "me", "nl", "ru", "tw", "uk", "us"},
	3: {"com", "edu", "gov", "net", "org"},
}

const maxListedTLD = len(tldsByLength) - 1

const letters = "abcdefghijklmnopqrstuvwxyz"
const alphanumeric = letters + "0123456789"

// DomainBytes is the character set allowed within generated ASCII labels.
const DomainBytes = alphanumeric + "-"

// randomDomain rewrites a hostname in place, retaining label boundaries.
// HTTP Host can include a numeric port, which is outside the domain.
func randomDomain(host []byte) bool {
	name, port, found := bytes.Cut(host, []byte(":"))
	if found {
		if len(port) == 0 {
			return false
		}
		for _, c := range port {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	last := bytes.LastIndexByte(name, '.')
	if last <= 0 || len(name) > 253 {
		return false
	}
	tld := name[last+1:]
	if len(tld) > 63 || (len(tld) <= maxListedTLD && len(tldsByLength[len(tld)]) == 0) {
		return false
	}
	first := name[0]
	for label := range bytes.SplitSeq(name[:last], []byte(".")) {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := range label {
			alphabet := DomainBytes
			// Avoid leading/trailing hyphens and reserved IDNA "--" at 3-4.
			if i == 0 || i == len(label)-1 || (i == 3 && label[2] == '-') {
				alphabet = alphanumeric
			}
			label[i] = alphabet[rand.IntN(len(alphabet))]
		}
	}
	// Even a one-character label and a unique TLD must produce a different name.
	for name[0]|0x20 == first|0x20 {
		name[0] = alphanumeric[rand.IntN(len(alphanumeric))]
	}
	if len(tld) <= maxListedTLD {
		options := tldsByLength[len(tld)]
		copy(tld, options[rand.IntN(len(options))])
	} else {
		for i := range tld {
			tld[i] = letters[rand.IntN(len(letters))]
		}
	}
	return true
}

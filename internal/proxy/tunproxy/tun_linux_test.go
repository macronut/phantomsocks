//go:build tunnel && linux

package tunproxy

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

func TestBuildNewLinkMsg(t *testing.T) {
	msg := buildNewLinkMsg(7, 42, 8500)
	if len(msg) != unix.SizeofNlMsghdr+unix.SizeofIfInfomsg+unix.SizeofRtAttr+4 {
		t.Fatalf("unexpected link msg len: %d", len(msg))
	}
	if got := binary.NativeEndian.Uint32(msg[0:4]); got != uint32(len(msg)) {
		t.Fatalf("nlmsg_len = %d, want %d", got, len(msg))
	}
	if got := binary.NativeEndian.Uint16(msg[4:6]); got != unix.RTM_NEWLINK {
		t.Fatalf("nlmsg_type = %d, want %d", got, unix.RTM_NEWLINK)
	}
	if got := binary.NativeEndian.Uint32(msg[8:12]); got != 7 {
		t.Fatalf("nlmsg_seq = %d, want 7", got)
	}
	if got := binary.NativeEndian.Uint32(msg[20:24]); got != 42 {
		t.Fatalf("ifi_index = %d, want 42", got)
	}
	if got := binary.NativeEndian.Uint32(msg[24:28]); got != unix.IFF_UP {
		t.Fatalf("ifi_flags = %#x, want %#x", got, unix.IFF_UP)
	}
	if got := binary.NativeEndian.Uint32(msg[36:40]); got != 8500 {
		t.Fatalf("IFLA_MTU = %d, want 8500", got)
	}
}

func TestBuildNewAddrMsg(t *testing.T) {
	t.Run("IPv4", func(t *testing.T) {
		p := netip.MustParsePrefix("198.18.0.1/16")
		msg := buildNewAddrMsg(2, 9, p)
		if msg[16] != unix.AF_INET {
			t.Fatalf("family = %d, want AF_INET", msg[16])
		}
		if msg[17] != 16 {
			t.Fatalf("prefixlen = %d, want 16", msg[17])
		}
		if msg[18] != 0 {
			t.Fatalf("flags = %#x, want 0", msg[18])
		}
		if got := binary.NativeEndian.Uint32(msg[20:24]); got != 9 {
			t.Fatalf("ifindex = %d, want 9", got)
		}
	})

	t.Run("IPv6", func(t *testing.T) {
		p := netip.MustParsePrefix("fc00::1/64")
		msg := buildNewAddrMsg(3, 9, p)
		if msg[16] != unix.AF_INET6 {
			t.Fatalf("family = %d, want AF_INET6", msg[16])
		}
		if msg[17] != 64 {
			t.Fatalf("prefixlen = %d, want 64", msg[17])
		}
		if msg[18] != unix.IFA_F_NODAD {
			t.Fatalf("flags = %#x, want IFA_F_NODAD", msg[18])
		}
	})
}

func TestParseNetlinkAck(t *testing.T) {
	makeErrMsg := func(seq uint32, errno int32) []byte {
		buf := make([]byte, unix.SizeofNlMsghdr+4)
		binary.NativeEndian.PutUint32(buf[0:4], uint32(len(buf)))
		binary.NativeEndian.PutUint16(buf[4:6], unix.NLMSG_ERROR)
		binary.NativeEndian.PutUint32(buf[8:12], seq)
		binary.NativeEndian.PutUint32(buf[16:20], uint32(errno))
		return buf
	}

	done, err := parseNetlinkAck(makeErrMsg(5, 0), 5)
	if !done || err != nil {
		t.Fatalf("ACK parse = (%v, %v), want (true, nil)", done, err)
	}

	done, err = parseNetlinkAck(makeErrMsg(5, -int32(unix.EEXIST)), 5)
	if done || err != unix.EEXIST {
		t.Fatalf("error parse = (%v, %v), want (false, EEXIST)", done, err)
	}

	done, err = parseNetlinkAck(makeErrMsg(4, 0), 5)
	if done || err != nil {
		t.Fatalf("mismatched seq parse = (%v, %v), want (false, nil)", done, err)
	}
}

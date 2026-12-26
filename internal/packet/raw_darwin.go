//go:build darwin && rawsocket && !bpf

package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/google/gopacket/layers"
	"golang.org/x/sys/unix"

	"github.com/macronut/phantomsocks/internal/netutil"
)

const (
	darwinPCBListSysctl = "net.inet.tcp.pcblist64"

	darwinXInpGenSize  = 24
	darwinXTcpCb64Size = 472
	darwinOffXtLen     = 0
	darwinOffInpFPort  = 20
	darwinOffInpLPort  = 22
	darwinOffInpFlow   = 92
	darwinOffInpVFlag  = 96
	darwinOffInpFAddr6 = 100
	darwinOffInpFAddr4 = 112
	darwinOffInpLAddr6 = 116
	darwinOffInpLAddr4 = 128
	darwinOffTState    = 292
	darwinOffTFlags    = 296
	darwinOffSndNxt    = 312
	darwinOffRcvNxt    = 336
	darwinOffRcvWnd    = 344
	darwinOffRcvScale  = 423
	darwinOffTsRecent  = 428

	darwinInpVFlagIPv4 = 0x1
	darwinInpVFlagIPv6 = 0x2

	darwinTFRcvdTstmp = 0x00100

	darwinTCPStateListen   = 1
	darwinTCPStateTimeWait = 10
)

type darwinTCPPCB64 struct {
	localIP    netip.Addr
	remoteIP   netip.Addr
	localPort  uint16
	remotePort uint16
	flowLabel  uint32
	tState     int32
	tFlags     uint32
	sndNxt     uint32
	rcvNxt     uint32
	rcvWnd     uint32
	rcvScale   uint8
	tsRecent   uint32
}

func (p darwinTCPPCB64) window() uint16 {
	return scaledTCPWindow(p.rcvWnd, p.rcvScale)
}

func normalizeDarwinPCBIPv6(raw [16]byte) netip.Addr {
	// Clear KAME embedded scope IDs on link-local unicast and interface/link-local multicast addresses.
	if (raw[0] == 0xfe && (raw[1]&0xc0) == 0x80) || (raw[0] == 0xff && (raw[1]&0x0f) <= 0x02) {
		raw[2] = 0
		raw[3] = 0
	}
	return netip.AddrFrom16(raw).Unmap()
}

func parseDarwinTCPPCB64(entry []byte) (darwinTCPPCB64, bool) {
	if len(entry) < darwinXTcpCb64Size {
		return darwinTCPPCB64{}, false
	}

	vflag := entry[darwinOffInpVFlag]
	var localIP, remoteIP netip.Addr
	switch {
	case vflag&darwinInpVFlagIPv6 != 0:
		localIP = normalizeDarwinPCBIPv6([16]byte(entry[darwinOffInpLAddr6 : darwinOffInpLAddr6+16]))
		remoteIP = normalizeDarwinPCBIPv6([16]byte(entry[darwinOffInpFAddr6 : darwinOffInpFAddr6+16]))
	case vflag&darwinInpVFlagIPv4 != 0:
		localIP = netip.AddrFrom4([4]byte(entry[darwinOffInpLAddr4 : darwinOffInpLAddr4+4]))
		remoteIP = netip.AddrFrom4([4]byte(entry[darwinOffInpFAddr4 : darwinOffInpFAddr4+4]))
	default:
		return darwinTCPPCB64{}, false
	}

	return darwinTCPPCB64{
		localIP:    localIP,
		remoteIP:   remoteIP,
		localPort:  binary.BigEndian.Uint16(entry[darwinOffInpLPort : darwinOffInpLPort+2]),
		remotePort: binary.BigEndian.Uint16(entry[darwinOffInpFPort : darwinOffInpFPort+2]),
		flowLabel:  binary.BigEndian.Uint32(entry[darwinOffInpFlow:darwinOffInpFlow+4]) & 0x000fffff,
		tState:     int32(binary.NativeEndian.Uint32(entry[darwinOffTState : darwinOffTState+4])),
		tFlags:     binary.NativeEndian.Uint32(entry[darwinOffTFlags : darwinOffTFlags+4]),
		sndNxt:     binary.NativeEndian.Uint32(entry[darwinOffSndNxt : darwinOffSndNxt+4]),
		rcvNxt:     binary.NativeEndian.Uint32(entry[darwinOffRcvNxt : darwinOffRcvNxt+4]),
		rcvWnd:     binary.NativeEndian.Uint32(entry[darwinOffRcvWnd : darwinOffRcvWnd+4]),
		rcvScale:   entry[darwinOffRcvScale],
		tsRecent:   binary.NativeEndian.Uint32(entry[darwinOffTsRecent : darwinOffTsRecent+4]),
	}, true
}

func findDarwinTCPPCB64(buf []byte, localAddr, remoteAddr netip.AddrPort) (darwinTCPPCB64, bool) {
	if len(buf) < darwinXInpGenSize {
		return darwinTCPPCB64{}, false
	}
	xigLen := int(binary.NativeEndian.Uint32(buf[:4]))
	if xigLen < darwinXInpGenSize || xigLen > len(buf) {
		return darwinTCPPCB64{}, false
	}

	localIP := localAddr.Addr().Unmap()
	remoteIP := remoteAddr.Addr().Unmap()
	localPort := localAddr.Port()
	remotePort := remoteAddr.Port()

	var fallback darwinTCPPCB64
	hasFallback := false

	for off := xigLen; off+darwinXInpGenSize <= len(buf); {
		xtLen := int(binary.NativeEndian.Uint32(buf[off+darwinOffXtLen : off+darwinOffXtLen+4]))
		if xtLen <= darwinXInpGenSize || off+xtLen > len(buf) {
			break
		}
		if xtLen >= darwinXTcpCb64Size {
			entry := buf[off : off+xtLen]
			// Fast-filter by 2-byte ports before parsing full IPv4/IPv6 PCB fields.
			if binary.BigEndian.Uint16(entry[darwinOffInpLPort:darwinOffInpLPort+2]) == localPort &&
				binary.BigEndian.Uint16(entry[darwinOffInpFPort:darwinOffInpFPort+2]) == remotePort {
				pcb, ok := parseDarwinTCPPCB64(entry)
				if ok && pcb.localIP == localIP && pcb.remoteIP == remoteIP &&
					pcb.tState > darwinTCPStateListen && pcb.tState != darwinTCPStateTimeWait {
					if pcb.tState >= int32(tcpStateEstablished) {
						return pcb, true
					}
					fallback = pcb
					hasFallback = true
				}
			}
		}
		off += xtLen
	}
	return fallback, hasFallback
}

func lookupDarwinTCPPCB64(localAddr, remoteAddr *net.TCPAddr) (darwinTCPPCB64, error) {
	localAP := netutil.TCPAddrPort(localAddr)
	remoteAP := netutil.TCPAddrPort(remoteAddr)
	if !localAP.IsValid() || !remoteAP.IsValid() {
		return darwinTCPPCB64{}, errors.New("invalid TCP endpoint address")
	}

	buf, err := unix.SysctlRaw(darwinPCBListSysctl)
	if err != nil {
		return darwinTCPPCB64{}, fmt.Errorf("sysctl %s: %w", darwinPCBListSysctl, err)
	}
	pcb, ok := findDarwinTCPPCB64(buf, localAP, remoteAP)
	if !ok {
		return darwinTCPPCB64{}, fmt.Errorf("TCP PCB not found for %s -> %s", localAP, remoteAP)
	}
	return pcb, nil
}

func (rawBackend) DialConnInfo(laddr, raddr *net.TCPAddr, cfg DialConfig, payload []byte) (net.Conn, *ConnectionInfo, error) {
	return dialRawConnInfo(laddr, raddr, cfg, func(_ net.Conn, localTCP, remoteTCP *net.TCPAddr) (uint32, uint32, uint16, []layers.TCPOption, error) {
		pcb, err := lookupDarwinTCPPCB64(localTCP, remoteTCP)
		if err != nil {
			return 0, 0, 0, nil, err
		}
		var opts []layers.TCPOption
		if pcb.tFlags&darwinTFRcvdTstmp != 0 {
			// xtcpcb64 exposes the peer's TSval (ts_recent) without XNU's per-socket t_ts_offset,
			// so emit TSval=0 alongside the peer's real TSecr.
			opts = []layers.TCPOption{
				makeStaleTimestampOption(staleTimestampDelta, pcb.tsRecent),
			}
		}
		return pcb.sndNxt - 1, pcb.rcvNxt, pcb.window(), opts, nil
	})
}

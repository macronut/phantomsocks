//go:build wireguard

package wireguard

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

func normalizeMTU(mtu int) (int, error) {
	if mtu == 0 {
		mtu = 1420
	}
	if mtu < 576 || mtu > 65535-80 {
		return 0, errors.New("invalid WireGuard MTU")
	}
	return mtu, nil
}

// Both roles use the same keys and device configuration protocol.
type deviceConfig struct {
	strings.Builder
	private *ecdh.PrivateKey
}

func decodeKey(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 || [32]byte(b) == [32]byte{} {
		return nil, errors.New("expected a nonzero 32-byte base64 key")
	}
	return b, nil
}

func newDeviceConfig(key string) (*deviceConfig, error) {
	raw, err := decodeKey(key)
	if err != nil {
		return nil, fmt.Errorf("private_key: %w", err)
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, err
	}
	u := &deviceConfig{private: priv}
	fmt.Fprintf(u, "private_key=%x\n", raw)
	return u, nil
}

func (u *deviceConfig) addPeer(public, psk string) (string, error) {
	raw, err := decodeKey(public)
	if err != nil {
		return "", fmt.Errorf("public_key: %w", err)
	}
	pk, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return "", err
	}
	if _, err = u.private.ECDH(pk); err != nil || u.private.PublicKey().Equal(pk) {
		return "", errors.New("invalid WireGuard peer")
	}
	id := hex.EncodeToString(raw)
	fmt.Fprintf(u, "public_key=%s\n", id)
	if psk != "" {
		b, err := decodeKey(psk)
		if err != nil {
			return "", fmt.Errorf("preshared_key: %w", err)
		}
		fmt.Fprintf(u, "preshared_key=%x\n", b)
	}
	return id, nil
}

// Outbound addresses may include interface prefixes. Inbound peers own only host routes.
func addresses(v4, v6 string, mtu int, hostOnly bool) ([]netip.Addr, error) {
	if v6 != "" && mtu < 1280 {
		return nil, errors.New("IPv6 requires MTU >= 1280")
	}
	var ips []netip.Addr
	for i, s := range []string{v4, v6} {
		if s == "" {
			continue
		}
		var ip netip.Addr
		var err error
		if strings.Contains(s, "/") {
			p, e := netip.ParsePrefix(s)
			if e != nil || hostOnly && p.Bits() != p.Addr().BitLen() {
				return nil, errors.New("invalid WireGuard address prefix")
			}
			ip = p.Addr()
		} else {
			ip, err = netip.ParseAddr(s)
		}
		if err != nil || ip.Is4() != (i == 0) || ip.Is4In6() || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || hostOnly && !ip.IsGlobalUnicast() {
			return nil, errors.New("invalid WireGuard address")
		}
		ips = append(ips, ip)
	}
	if len(ips) == 0 {
		return nil, errors.New("wireguard requires ip4addr or ip6addr")
	}
	return ips, nil
}

// start takes ownership of nic even on failure.
func (u *deviceConfig) start(nic tun.Device, bind conn.Bind) (*device.Device, error) {
	d := device.NewDevice(nic, bind, device.NewLogger(device.LogLevelSilent, ""))
	if err := d.IpcSet(u.String()); err != nil {
		d.Close()
		// Do not expose key material from the UAPI input.
		return nil, errors.New("could not configure WireGuard device")
	}
	if err := d.Up(); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

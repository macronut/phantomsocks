//go:build tunnel && pcap

package tunnel

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

type pcapFrameConn struct {
	handle *pcap.Handle
}

func (c pcapFrameConn) ReadFrames(onFrame func([]byte)) error {
	frame, _, err := c.handle.ZeroCopyReadPacketData()
	if err != nil {
		if errors.Is(err, pcap.NextErrorTimeoutExpired) {
			return errL2ReadTimeout
		}
		return err
	}
	onFrame(frame)
	return nil
}

func (c pcapFrameConn) WriteFrame(frame []byte) error {
	return c.handle.WritePacketData(frame)
}

func (c pcapFrameConn) Close() error {
	c.handle.Close()
	return nil
}

func resolvePcapDeviceName(ifaceName string, local netip.Addr) (string, error) {
	if runtime.GOOS != "windows" {
		return ifaceName, nil
	}
	devs, err := pcap.FindAllDevs()
	if err != nil {
		return "", fmt.Errorf("pcap list devices: %w", err)
	}
	localSlice := local.AsSlice()
	for _, dev := range devs {
		for _, a := range dev.Addresses {
			if ip4 := a.IP.To4(); ip4 != nil && bytes.Equal(ip4, localSlice) {
				return dev.Name, nil
			}
		}
	}
	return "", fmt.Errorf("pcap device not found for %s (%s)", ifaceName, local)
}

func openProtocol41Link(local, peer netip.Addr, device string) (PacketLink, error) {
	return openL2Protocol41Link(local, peer, device, "pcap", func(iface *net.Interface) (l2FrameConn, error) {
		pcapDev, err := resolvePcapDeviceName(device, local)
		if err != nil {
			return nil, err
		}

		inactive, err := pcap.NewInactiveHandle(pcapDev)
		if err != nil {
			return nil, fmt.Errorf("pcap init %s: %w", pcapDev, err)
		}
		defer inactive.CleanUp()

		if err := inactive.SetSnapLen(65535); err != nil {
			return nil, fmt.Errorf("pcap set snaplen: %w", err)
		}
		if err := inactive.SetPromisc(false); err != nil {
			return nil, fmt.Errorf("pcap set promisc: %w", err)
		}
		if err := inactive.SetTimeout(100 * time.Millisecond); err != nil {
			return nil, fmt.Errorf("pcap set timeout: %w", err)
		}
		_ = inactive.SetImmediateMode(true)

		handle, err := inactive.Activate()
		if err != nil {
			return nil, fmt.Errorf("pcap activate %s: %w", pcapDev, err)
		}
		if handle.LinkType() != layers.LinkTypeEthernet {
			handle.Close()
			return nil, fmt.Errorf("pcap device %s has unsupported link type %s (expected Ethernet)", device, handle.LinkType())
		}
		filter := pcapProtocol41Filter(local, peer, iface.HardwareAddr)
		if err := handle.SetBPFFilter(filter); err != nil {
			handle.Close()
			return nil, fmt.Errorf("pcap set BPF filter: %w", err)
		}
		return pcapFrameConn{handle: handle}, nil
	})
}

# phantomsocks
A cross-platform proxy client/server for Linux/Windows/macOS with Pcap/RawSocket/WinDivert

## Usage
```
./phantomsocks -h
Usage of ./phantomsocks:
  -log string
    	Log level (error, warn, info, debug, off) (default "error")
  -install
    	Install service
  -remove
    	Remove service
  -start
    	Start service
  -stop
    	Stop service
```

## System service

Requires administrator / root privileges. Linux auto-detects the active service manager.

| Platform / Manager | Service definition | Logs |
| --- | --- | --- |
| Windows (SCM) | Service `phantomsocks` | — |
| Linux (systemd) | `/etc/systemd/system/phantomsocks.service` | `journalctl -u phantomsocks.service` |
| Linux (procd) | `/etc/init.d/phantomsocks` | syslog (`logread`) |
| Linux (OpenRC) | `/etc/init.d/phantomsocks` (requires `supervise-daemon`) | `/var/log/phantomsocks.log` |
| Linux (runit) | `/etc/sv/phantomsocks/run` (linked into a persistent scan dir) | inherited from `runsvdir` |
| macOS (launchd) | `/Library/LaunchDaemons/com.macronut.phantomsocks.plist` | `/var/log/phantomsocks.log` |

```sh
sudo /absolute/path/phantomsocks -install -c config.json -log info
sudo /absolute/path/phantomsocks -start
sudo /absolute/path/phantomsocks -stop
sudo /absolute/path/phantomsocks -remove
```

- `-install` registers the service at boot without starting it, recording the executable path, working directory (executable directory on Windows, current directory on Linux/macOS), and runtime flags (`-c`, `-log`). Run `-remove` before reinstalling with new options.
- Unexpected exits restart after 5 s (Windows SCM and OpenRC cap at 5 restarts/hour; macOS restarts on non-zero exit).

## Domain matching

- Exact rules (`example.com`, max 255 bytes) match only that host; leading-dot rules (`.example.com`, max 64 bytes) match subdomains at any depth.
- Exact matches take priority, followed by the longest matching suffix. Add both bare and leading-dot rules to cover a domain and its subdomains.

## Crash reports

Unhandled panics and fatal Go runtime errors append full goroutine stacks to `crash.log` in the working directory (`0600` on Unix), independent of `-log`. On startup, previous crash logs are capped at 5 MiB and rotated to `crash.log.1`–`crash.log.3` (clean starts without crashes overwrite in place).

## Configure
### config.json:
```
{
    "vaddrprefix": "6.0.0.0/8",
    "proxy": "socks://address:port",
    "profiles": ["1.conf", "2.conf", "3.conf"],
    "dns": [
        {
            "name": "default",
            "address": "udp://8.8.8.8:53"
        },
        {
            "name": "doh",
            "address": "https://cloudflare-dns.com/dns-query"
        },
        {
            "name": "dot",
            "address": "tls://8.8.8.8:853"
        },
        {
            "name": "ecs",
            "address": "udp://8.8.8.8:53/?ecs=35.190.247.1"
        }
    ],
    "inbounds": [
        {
            "name": "dns",
            "protocol": "dns",
            "listen": "127.0.0.1:5353"
        },
        {
            "name": "socks",
            "protocol": "socks",
            "listen": "127.0.0.1:1081"
        },
        {
            "name": "redirect",
            "protocol": "redirect",
            "listen": "0.0.0.0:6"
        },
        {
            "name": "tproxy",
            "protocol": "tproxy",
            "listen": "0.0.0.0:7"
        }
    ],
    "outbounds": [
        {
            "name": "default",
            "dns": "default"
        },
        {
            "name": "https",
            "dns": "default",
            "device": "eth0",
            "hint": "https"
        },
        {
            "name": "doh",
            "dns": "doh"
        },
        {
            "name": "dot",
            "dns": "dot"
        },
        {
            "name": "ecs",
            "dns": "ecs"
        },
        {
            "name": "socks5",
            "protocol": "socks5",
            "address": "127.0.0.1:1080"
        },
        {
            "name": "socks4",
            "dns": "default",
            "protocol": "socks4",
            "address": "127.0.0.1:1080"
        }
    ]
}
```
### Socks:
```
Windows:
config.json:
    "proxy" :"socks://127.0.0.1:1080/?dns=127.0.0.1",
    "inbounds": [
        {
            "name": "DNS",
            "protocol": "dns",
            "listen": "127.0.0.1:53"
        },
        {
            "name": "Socks",
            "protocol": "socks",
            "listen": "127.0.0.1:1080"
        }
    ]

macOS:
config.json:
    "proxy": "socks://127.0.0.1:1080",
    "inbounds": [
        {
            "name": "Socks",
            "protocol": "socks",
            "listen": "127.0.0.1:1080"
        }
    ]
```
### Redirect:
```
Linux:
iptables -t nat -A OUTPUT -d 6.0.0.0/8 -p tcp -j REDIRECT --to-port 6
config.json:
    "vaddrprefix": "6.0.0.0/8",
    "inbounds": [
        {
            "name": "DNS",
            "protocol": "dns",
            "listen": "127.0.0.1:53"
        },
        {
            "name": "Redirect",
            "protocol": "redirect",
            "listen": "0.0.0.0:6"
        }
    ]

Windows(windivert):
config.json:
    "vaddrprefix": "6.0.0.0/8",
    "proxy": "redirect://6.0.0.0:6",
    "inbounds": [
        {
            "name": "Redirect",
            "protocol": "redirect",
            "listen": "0.0.0.0:6"
        }
    ]
```
### TProxy:
Linux:
```
ip rule add fwmark 1 lookup 100
ip route add local 0.0.0.0/0 dev lo table 100
iptables -t mangle -A PREROUTING -p udp -j TPROXY \
    --on-port 7 --tproxy-mark 0x1/0x1
```
UDP sessions are tracked in userspace. Do not use a UDP
`-m socket --transparent` DIVERT rule, because all requests must reach the
TProxy listener. IPv6 requires equivalent `ip -6` and `ip6tables` rules.

### TUN (Linux / OpenWrt):
Build with `-tags tunnel` (pure Go, `CGO_ENABLED=0`; requires `kmod-tun` on OpenWrt):
```
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags tunnel ./cmd/phantomsocks
```
```json
    "inbounds": [
        {
            "name": "tun",
            "protocol": "tun",
            "listen": "tun0",
            "address": "198.18.0.1/16,fc00::1/64",
            "mtu": 8500,
            "multiqueue": false,
            "script": "/etc/phantomsocks/tun-up.sh"
        }
    ]
```
`listen` sets the TUN device name (default `tun0`), `address` optionally assigns comma-separated IPv4/IPv6 CIDRs (omit if configured externally by `netifd`), and `script` runs after the interface is brought up (`TUN_NAME` and `TUN_MTU` are exported in the environment). Configure outbound `device` (or routing policy) so outbound traffic bypasses the TUN device to avoid routing loops.

### WireGuard:
Build with `-tags wireguard` (userspace WireGuard, no kernel interface or route changes required).

Outbound (`outbounds`):
```json
{
    "name": "wg",
    "protocol": "wireguard",
    "address": "vpn.example.com:51820",
    "dns": "default",
    "mtu": 1420,
    "private_key": "<base64>",
    "public_key": "<base64>",
    "tunnel": {
        "ip4addr": "10.7.0.2/32",
        "ip6addr": "fd00:7::2/128",
        "keepalive": 25
    }
}
```
At least one of `ip4addr`/`ip6addr` is required (`preshared_key` is optional; IPv6 requires `mtu >= 1280`). Set `"device": "@<outbound>"` to chain WireGuard over another UDP-capable outbound (e.g. SOCKS5, HTTP CONNECT-UDP, CONNECT-IP, or WireGuard), or share this tunnel from other outbounds via `"device": "@wg"`.

Inbound (`inbounds`):
```json
{
    "name": "wg-in",
    "protocol": "wireguard",
    "listen": ":51820",
    "mtu": 1420,
    "private_key": "<base64>",
    "tunnel": {
        "peers": [
            {
                "public_key": "<base64>",
                "ip4addr": "10.7.0.2",
                "ip6addr": "fd00:7::2"
            }
        ]
    }
}
```
Each peer requires a unique `public_key` and at least one unique host address (`ip4addr`/`ip6addr`, optional `preshared_key`).

### MASQUE:
Build with `-tags masque` for HTTP/2 (TCP), or `-tags masque,quicgo` for HTTP/2 + HTTP/3 (UDP).

Outbound (`outbounds`):
```json
{
    "name": "masque",
    "protocol": "connect-ip",
    "address": "https://masque.example.com:8443/.well-known/masque/ip/*/*/",
    "hint": "h3,ipv4,ipv6",
    "username": "user",
    "password": "replace-me",
    "mtu": 1280,
    "private_key": "<optional mTLS client key>",
    "public_key": "<optional pinned server public key>",
    "tunnel": {
        "uri": "https://masque.example.com/.well-known/masque/ip/*/*/",
        "ip4addr": "10.200.0.2/32",
        "ip6addr": "fd00:200::2/128"
    }
}
```
Use `h2` or `h3` in `hint` to select transport (`ipv4`/`ipv6` to restrict families, `insecure` to skip cert verification). `username`/`password`, `private_key`, `public_key`, and `tunnel` are all optional. Another outbound can share the tunnel via `"device": "@masque"`.

Inbound (`inbounds`):
```json
{
    "name": "masque-in",
    "protocol": "masque",
    "listen": ":8443",
    "public_key": "cert.pem",
    "private_key": "key.pem",
    "username": "user",
    "password": "replace-me",
    "mtu": 1280,
    "tunnel": {
        "ip4addr": "10.200.0.2",
        "ip6addr": "fd00:200::2"
    }
}
```
`public_key` and `private_key` specify the TLS certificate chain and private key PEM paths. Non-loopback listeners require `username` and `password`. Omit `ip4addr` or `ip6addr` inside `tunnel` for single-stack (omit `tunnel` for dual-stack defaults). Supports CONNECT-IP (`/.well-known/masque/ip/*/*/`) and CONNECT-UDP (`/.well-known/masque/udp/{target_host}/{target_port}/`, requires `"hint": "udp"` on matching outbounds).

### Local Redirect (unsafe):
```
config.json:
    "vaddrprefix": "127.0.0.0/8",
    "proxy": "dns://127.0.0.1/?if=Ethernet",
    "inbounds": [
        {
            "name": "Redirect",
            "protocol": "redirect",
            "listen": "0.0.0.0:443"
        }
    ]
```
### Port Mapping:
```
config.json:
    "inbounds": [
        {
            "name": "tcp",
            "protocol": "tcp",
            "listen": "127.0.0.1:8080",
            "address": "192.168.1.1:80,192.168.1.2:80"
        },
        {
            "name": "udp",
            "protocol": "udp",
            "listen": "127.0.0.1:53",
            "address": "8.8.8.8:53"
        }
    ]
```

### Rules
```
  [default]         #domains below will use the config of this interface
  domain=ip,ip,...  #this domain will use these IPs
  domain            #this domain will be resolved by DNS
  domain=[domain]   #this domain will use the config of this domain
  domain=domain     #this domain will use the addresses of this domain
  
  [dot]             #domains below will use the config of dot
  domain
  [socks5]          #domains below will use the config of socks5
  domain
```
## Installation
```
go install github.com/macronut/phantomsocks/cmd/phantomsocks@latest
```

Sample configuration files are located in `configs/` (`configs/config.json` and `configs/default.conf`).

## Compile
```
go build ./cmd/phantomsocks
```

### pcap version
static linking for pcap
```
sudo apt-get install -y libpcap-dev
go build -tags pcap -ldflags '-extldflags "-static"' ./cmd/phantomsocks
```
### raw socket version
Linux, macOS, and FreeBSD
```
go build -tags rawsocket ./cmd/phantomsocks
```
### bpf version
Linux (`AF_PACKET`), macOS, BSD, and Solaris/illumos (`/dev/bpf`)
```
go build -tags bpf ./cmd/phantomsocks
```
### windivert version
windivert is Windows only
```
env GOOS=windows GOARCH=amd64 go build -tags windivert ./cmd/phantomsocks
```

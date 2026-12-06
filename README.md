# phantomsocks
A cross-platform proxy client/server for Linux/Windows/macOS with Pcap/RawSocket/WinDivert
## Usage
```
./phantomsocks -h
Usage of ./phantomsocks:
  -log string
    	Log level (error, warn, info, debug, off) (default "error")
  -maxprocs int
    	MaxProcesses
  -install
    	Install service (Windows)
  -remove
    	Remove service (Windows)
  -start
    	Start service (Windows)
  -stop
    	Stop service (Windows)
```
## Configure
### config.json:
```
{
    "vaddrprefix": 6,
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
    "vaddrprefix": 6,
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
    "vaddrprefix": 6,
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

### Local Redirect (unsafe):
```
config.json:
    "vaddrprefix": 127,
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
raw socket is Linux only
```
go build -tags rawsocket ./cmd/phantomsocks
```
### windivert version
windivert is Windows only
```
env GOOS=windows GOARCH=amd64 go build -tags windivert ./cmd/phantomsocks
```

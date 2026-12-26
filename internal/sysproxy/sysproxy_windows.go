package sysproxy

import (
	"log"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"

	"github.com/macronut/phantomsocks/internal/packet"
	"github.com/macronut/phantomsocks/internal/resolver"
)

const serviceName = "phantomsocks"

// SetProxy configures Windows system proxy, DNS settings, or WinDivert redirection.
func SetProxy(dev, address string, enabled bool) error {
	u, err := url.Parse(address)
	if err != nil {
		return err
	}

	if enabled {
		switch u.Scheme {
		case "redirect":
			proxyTCPAddr, err := net.ResolveTCPAddr("tcp", u.Host)
			if err != nil {
				return err
			}

			go packet.Current().Redirect(proxyTCPAddr.IP.String(), proxyTCPAddr.Port, true)
			go resolver.RedirectDNS()

			cmd := exec.Command("ipconfig", "/flushdns")
			if _, err := cmd.CombinedOutput(); err != nil {
				return err
			}
		case "socks":
			proxyTCPAddr, err := net.ResolveTCPAddr("tcp", u.Host)
			if err != nil {
				return err
			}
			key, _, err := registry.CreateKey(registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.SET_VALUE)
			if err != nil {
				return err
			}
			defer key.Close()
			if err := key.SetStringValue(`ProxyServer`, "socks="+u.Host); err != nil {
				return err
			}
			if err := key.SetDWordValue(`ProxyEnable`, 1); err != nil {
				return err
			}

			if ifs, ok := u.Query()["if"]; ok {
				for _, netif := range ifs {
					cmd := exec.Command("netsh", "interface", "ip", "set", "dnsservers", netif, "static", proxyTCPAddr.IP.String(), "primary")
					if _, err := cmd.CombinedOutput(); err != nil {
						return err
					}
				}
			}
		case "dns":
			if ifs, ok := u.Query()["if"]; ok {
				for _, netif := range ifs {
					cmd := exec.Command("netsh", "interface", "ip", "set", "dnsservers", netif, "static", u.Host, "primary")
					if _, err := cmd.CombinedOutput(); err != nil {
						return err
					}
				}
			}
			cmd := exec.Command("ipconfig", "/flushdns")
			if _, err := cmd.CombinedOutput(); err != nil {
				return err
			}
		default:
			return nil
		}
		return nil
	}

	switch u.Scheme {
	case "socks":
		key, _, err := registry.CreateKey(registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.SET_VALUE)
		if err != nil {
			return err
		}
		defer key.Close()
		if err := key.SetDWordValue(`ProxyEnable`, 0); err != nil {
			return err
		}

		if ifs, ok := u.Query()["if"]; ok {
			for _, netif := range ifs {
				cmd := exec.Command("netsh", "interface", "ip", "set", "dnsservers", netif, "dhcp")
				if _, err := cmd.CombinedOutput(); err != nil {
					return err
				}
			}
		}
	case "dns":
		if ifs, ok := u.Query()["if"]; ok {
			for _, netif := range ifs {
				cmd := exec.Command("netsh", "interface", "ip", "set", "dnsservers", netif, "dhcp")
				if _, err := cmd.CombinedOutput(); err != nil {
					return err
				}
			}
		}
	default:
		return nil
	}

	return nil
}

// SetKeepAlive is a no-op on Windows.
func SetKeepAlive(conn net.Conn) error {
	return nil
}

// InstallService installs phantomsocks as a Windows service.
func InstallService(args ...string) {
	appPath, err := executablePath()
	if err != nil {
		log.Fatal(err)
	}
	log.Println("Installing", appPath)
	if err := installWindowsService(appPath, args...); err != nil {
		log.Fatalf("installService(%s, %s): %v\n", serviceName, "", err)
	}
	log.Println(serviceName, "installed")
}

// RemoveService removes the phantomsocks Windows service.
func RemoveService() {
	if err := deleteService(serviceName); err != nil {
		log.Fatalln("removeService:", err)
	}
	log.Println(serviceName, "removed")
}

// StartService starts the phantomsocks Windows service.
func StartService() {
	if err := startService(serviceName); err != nil {
		log.Fatalln("startService:", err)
	}
	log.Println(serviceName, "started")
}

// StopService stops the phantomsocks Windows service.
func StopService() {
	if err := stopService(serviceName); err != nil {
		log.Fatalln("stopService:", err)
	}
	log.Println(serviceName, "stopped")
}

// RunAsService runs start when launched by the Windows Service Control Manager.
func RunAsService(start func()) bool {
	isService, err := svc.IsWindowsService()
	if err != nil {
		log.Fatalf("svc.IsWindowsService: %v\n", err)
	}
	if isService {
		log.Println("main:", "runService")

		appPath, err := executablePath()
		if err != nil {
			log.Fatal(err)
		}

		if err := os.Chdir(filepath.Dir(appPath)); err != nil {
			log.Fatal(err)
		}

		stop := func() {
			cmd := exec.Command("ipconfig", "/flushdns")
			if out, err := cmd.CombinedOutput(); err != nil {
				log.Println(string(out), err)
			}
			// Return so the handler can report SERVICE_STOPPED before the process exits.
		}

		if err := runService(serviceName, start, stop); err != nil {
			log.Fatalf("svc.Run: %v\n", err)
		}
		return true
	}

	return false
}

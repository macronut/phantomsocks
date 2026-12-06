package sysproxy

import (
	"log"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/chai2010/winsvc"
	"golang.org/x/sys/windows/registry"

	"github.com/macronut/phantomsocks/internal/packet"
	"github.com/macronut/phantomsocks/internal/resolver"
)

const serviceName = "PhantomSocks"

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
			key, _, _ := registry.CreateKey(registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.ALL_ACCESS)
			key.SetStringValue(`ProxyServer`, "socks="+u.Host)
			key.SetDWordValue(`ProxyEnable`, 1)
			defer key.Close()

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
		key, _, _ := registry.CreateKey(registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.ALL_ACCESS)
		key.SetDWordValue(`ProxyEnable`, 0)
		defer key.Close()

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

// InstallService installs PhantomSocks as a Windows service.
func InstallService() {
	appPath, err := winsvc.GetAppPath()
	log.Println("Installing", appPath)
	if err != nil {
		log.Fatal(err)
	}
	if err := winsvc.InstallService(appPath, serviceName, ""); err != nil {
		log.Fatalf("installService(%s, %s): %v\n", serviceName, "", err)
	}
	log.Println(serviceName, "installed")
}

// RemoveService removes the PhantomSocks Windows service.
func RemoveService() {
	if err := winsvc.RemoveService(serviceName); err != nil {
		log.Fatalln("removeService:", err)
	}
	log.Println(serviceName, "removed")
}

// StartService starts the PhantomSocks Windows service.
func StartService() {
	if err := winsvc.StartService(serviceName); err != nil {
		log.Fatalln("startService:", err)
	}
	log.Println(serviceName, "started")
}

// StopService stops the PhantomSocks Windows service.
func StopService() {
	if err := winsvc.StopService(serviceName); err != nil {
		log.Fatalln("stopService:", err)
	}
	log.Println(serviceName, "stopped")
}

// RunAsService runs start as a Windows service when launched non-interactively.
func RunAsService(start func()) bool {
	if !winsvc.IsAnInteractiveSession() {
		log.Println("main:", "runService")

		appPath, err := winsvc.GetAppPath()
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
			os.Exit(0)
		}

		if err := winsvc.RunAsService(serviceName, start, stop, false); err != nil {
			log.Fatalf("svc.Run: %v\n", err)
		}
		return true
	}

	return false
}

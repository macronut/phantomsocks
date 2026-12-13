//go:build linux || darwin

package sysproxy

import (
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

func serviceAction(platform, action string, args []string) {
	if os.Geteuid() != 0 {
		log.Fatal("service management requires root; run with sudo")
	}
	path := "/etc/systemd/system/phantomsocks.service"
	scanDir := ""
	if platform == "linux" {
		backend, err := detectLinuxService("/", exec.LookPath)
		if err != nil {
			log.Fatal(err)
		}
		platform, scanDir = backend.name, backend.scanDir
		switch platform {
		case "procd", "openrc":
			path = "/etc/init.d/phantomsocks"
		case "runit":
			path = "/etc/sv/phantomsocks"
			// /var/service and /run/runit/... commonly resolve into /etc. Use
			// that persistent target so the boot link survives a reboot.
			scanDir, err = filepath.EvalSymlinks(scanDir)
			if err != nil {
				log.Fatal(err)
			}
			lock, err := os.Open(scanDir)
			if err != nil {
				log.Fatal(err)
			}
			defer lock.Close()
			if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
				log.Fatalf("cannot lock service management: %v", err)
			}
			if action == "install" && (scanDir == "/run" || strings.HasPrefix(scanDir, "/run/") || scanDir == "/tmp" || strings.HasPrefix(scanDir, "/tmp/") || scanDir == "/var/run" || strings.HasPrefix(scanDir, "/var/run/")) {
				log.Fatalf("runit scan directory %s is volatile; cannot persist boot registration safely", scanDir)
			}
		}
	}
	if platform == "darwin" {
		path = "/Library/LaunchDaemons/" + launchLabel + ".plist"
	}
	manager := serviceManager{platform: platform, path: path, scanDir: scanDir, run: serviceCommand, ready: waitRunitSupervisor}
	if err := manager.action(action, args); err != nil {
		log.Fatalf("%s service: %v", action, err)
	}
	log.Printf("service %s succeeded (%s)", action, platform)
}

package sysproxy

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDetectLinuxService(t *testing.T) {
	tests := []struct {
		name, init, backend, scan string
		files                     map[string]string
		tools                     []string
		wantError                 bool
	}{
		{name: "systemd", init: "systemd", backend: "systemd", files: map[string]string{"/run/systemd/system/marker": ""}, tools: []string{"systemctl"}},
		{name: "procd without distribution files", init: "procd", backend: "procd", files: map[string]string{"/etc/rc.common": "", "/lib/functions/procd.sh": ""}, tools: []string{"ubus"}},
		{name: "openrc with sysv pid1", init: "init", backend: "openrc", files: map[string]string{"/run/openrc/softlevel": "default"}, tools: []string{"rc-service", "rc-update", "openrc-run", "supervise-daemon"}},
		{name: "runit actual scanner", init: "runit", backend: "runit", scan: "/run/runit/custom", files: map[string]string{"/proc/42/comm": "runsvdir\n", "/proc/42/status": "Uid:\t0\t0\t0\t0\n", "/proc/42/cmdline": "runsvdir\x00-P\x00/run/runit/custom\x00log text\x00", "/run/runit/custom/marker": ""}, tools: []string{"sv"}},
		{name: "runit with stale OpenRC marker", init: "runit", backend: "runit", scan: "/run/runit/custom", files: map[string]string{"/run/openrc/softlevel": "default", "/proc/42/comm": "runsvdir\n", "/proc/42/status": "Uid:\t0\t0\t0\t0\n", "/proc/42/cmdline": "runsvdir\x00-P\x00/run/runit/custom\x00log text\x00", "/run/runit/custom/marker": ""}, tools: []string{"sv", "rc-service", "openrc-run", "rc-update", "supervise-daemon"}},
		{name: "ambiguous init", init: "init", wantError: true, backend: "runit", scan: "/run/runit/custom", files: map[string]string{"/run/openrc/softlevel": "default", "/proc/42/comm": "runsvdir\n", "/proc/42/status": "Uid:\t0\t0\t0\t0\n", "/proc/42/cmdline": "runsvdir\x00-P\x00/run/runit/custom\x00log text\x00", "/run/runit/custom/marker": ""}, tools: []string{"sv", "rc-service", "openrc-run", "rc-update", "supervise-daemon"}},
		{name: "commands installed but no running manager", init: "sh", tools: []string{"systemctl", "ubus", "rc-service", "rc-update", "openrc-run", "supervise-daemon", "sv"}, wantError: true},
		{name: "systemd runtime missing", init: "systemd", tools: []string{"systemctl"}, wantError: true},
		{name: "procd tools missing", init: "procd", files: map[string]string{"/etc/rc.common": "", "/lib/functions/procd.sh": ""}, wantError: true},
		{name: "openrc tools missing", init: "init", files: map[string]string{"/run/openrc/softlevel": "default"}, tools: []string{"rc-service"}, wantError: true},
		{name: "unprivileged runsvdir ignored", init: "init", files: map[string]string{"/proc/42/comm": "runsvdir", "/proc/42/status": "Uid:\t1000\t1000\t1000\t1000\n", "/proc/42/cmdline": "runsvdir\x00/service\x00", "/service/marker": ""}, tools: []string{"sv"}, wantError: true},
		{name: "multiple scanners refused", init: "runit", files: map[string]string{"/proc/42/comm": "runsvdir", "/proc/42/status": "Uid:\t0\t0\t0\t0\n", "/proc/42/cmdline": "runsvdir\x00/service\x00", "/proc/43/comm": "runsvdir", "/proc/43/status": "Uid:\t0\t0\t0\t0\n", "/proc/43/cmdline": "runsvdir\x00/other\x00", "/service/marker": "", "/other/marker": ""}, tools: []string{"sv"}, wantError: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			write := func(name, value string) {
				p := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(name, "/")))
				if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(value), 0644); err != nil {
					t.Fatal(err)
				}
			}
			write("/proc/1/comm", tt.init+"\n")
			for name, value := range tt.files {
				write(name, value)
			}
			found, err := detectLinuxService(root, func(name string) (string, error) {
				if slices.Contains(tt.tools, name) {
					return "/sbin/" + name, nil
				}
				return "", fmt.Errorf("not found")
			})
			if tt.wantError {
				if err == nil {
					t.Fatalf("unexpected detection: %+v", found)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if found.name != tt.backend || found.scanDir != tt.scan {
				t.Fatalf("got %+v", found)
			}
		})
	}
}

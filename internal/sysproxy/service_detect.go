package sysproxy

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

type linuxServiceBackend struct{ name, scanDir string }

// Detection uses runtime state, never distribution names or mere command presence.
// root and lookup make the probe testable without the host's init system.
func detectLinuxService(root string, lookup func(string) (string, error)) (linuxServiceBackend, error) {
	local := func(p string) string { return filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(p, "/"))) }
	exists := func(p string) bool { _, err := os.Stat(local(p)); return err == nil }
	commands := func(names ...string) bool {
		for _, name := range names {
			if _, err := lookup(name); err != nil {
				return false
			}
		}
		return true
	}
	data, err := os.ReadFile(local("/proc/1/comm"))
	if err != nil {
		return linuxServiceBackend{}, fmt.Errorf("read init process: %w", err)
	}
	init := strings.TrimSpace(string(data))
	if executable, err := os.Readlink(local("/proc/1/exe")); err == nil {
		// procd can be invoked with argv[0] == init.
		base := path.Base(strings.TrimSuffix(executable, " (deleted)"))
		if base == "systemd" || base == "procd" || base == "runit" || base == "openrc-init" {
			init = base
		}
	}
	if init == "systemd" {
		if !exists("/run/systemd/system") || !commands("systemctl") {
			return linuxServiceBackend{}, fmt.Errorf("systemd is PID 1 but its runtime directory or systemctl is unavailable")
		}
		return linuxServiceBackend{name: "systemd"}, nil
	}
	if init == "procd" {
		if !exists("/etc/rc.common") || !exists("/lib/functions/procd.sh") || !commands("ubus") {
			return linuxServiceBackend{}, fmt.Errorf("procd is PID 1 but rc.common, procd.sh or ubus is unavailable")
		}
		return linuxServiceBackend{name: "procd"}, nil
	}
	// runit may use a generic init as PID 1. Find the actual root-owned scanner
	// and use its directory argument rather than guessing from installed directories.
	entries, err := os.ReadDir(local("/proc"))
	if err != nil {
		return linuxServiceBackend{}, err
	}
	scans := map[string]bool{}
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		prefix := "/proc/" + entry.Name()
		comm, err := os.ReadFile(local(prefix + "/comm"))
		if err != nil || strings.TrimSpace(string(comm)) != "runsvdir" {
			continue
		}
		status, err := os.ReadFile(local(prefix + "/status"))
		if err != nil {
			continue
		}
		rootOwned := false
		for line := range strings.SplitSeq(string(status), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[0] == "Uid:" && fields[1] == "0" && fields[2] == "0" {
				rootOwned = true
			}
		}
		if !rootOwned {
			continue
		}
		data, err := os.ReadFile(local(prefix + "/cmdline"))
		if err != nil {
			continue
		}
		argv := strings.Split(strings.TrimRight(string(data), "\x00"), "\x00")
		var directory string
		for _, arg := range argv[1:] {
			if arg == "--" {
				continue
			}
			if strings.HasPrefix(arg, "-") {
				continue
			}
			directory = arg
			break
		}
		if directory == "" {
			continue
		}
		if !path.IsAbs(directory) {
			cwd, err := os.Readlink(local(prefix + "/cwd"))
			if err != nil {
				continue
			}
			directory = path.Join(cwd, directory)
		}
		if exists(directory) {
			scans[path.Clean(directory)] = true
		}
	}
	// OpenRC is not necessarily PID 1. Its softlevel file is created at boot.
	if exists("/run/openrc/softlevel") && init != "runit" {
		if len(scans) > 0 && init != "openrc-init" {
			return linuxServiceBackend{}, fmt.Errorf("conflicting OpenRC and runit runtime evidence")
		}
		if !commands("openrc-run", "rc-service", "rc-update", "supervise-daemon") {
			return linuxServiceBackend{}, fmt.Errorf("OpenRC runtime found but required service tools are unavailable")
		}
		return linuxServiceBackend{name: "openrc"}, nil
	}
	if len(scans) > 1 {
		return linuxServiceBackend{}, fmt.Errorf("multiple root runsvdir directories found; cannot safely select the system service directory")
	}
	for directory := range scans {
		if !commands("sv") {
			return linuxServiceBackend{}, fmt.Errorf("runsvdir is running but sv is unavailable")
		}
		return linuxServiceBackend{name: "runit", scanDir: directory}, nil
	}
	return linuxServiceBackend{}, fmt.Errorf("unsupported or inactive Linux service manager (PID 1: %s); supported: systemd, procd, OpenRC, runit", init)
}

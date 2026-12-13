package sysproxy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }

func linuxServiceScript(backend, executable, directory string, args []string) []byte {
	words := []string{shellQuote(executable)}
	for _, arg := range args {
		words = append(words, shellQuote(arg))
	}
	command := strings.Join(words, " ")
	switch backend {
	case "procd":
		return fmt.Appendf(nil, `#!/bin/sh /etc/rc.common
START=99
STOP=10
USE_PROCD=1

start_service() {
 procd_open_instance
 procd_set_param command %s
 procd_set_param workdir %s
 procd_set_param respawn 3600 5 5
 procd_set_param term_timeout 30
 procd_set_param stdout 1
 procd_set_param stderr 1
 procd_close_instance
}
`, command, shellQuote(directory))
	case "openrc":
		// Supply argv directly rather than using OpenRC's eval-based command_args.
		return fmt.Appendf(nil, `#!/sbin/openrc-run
name=phantomsocks
description='phantomsocks proxy'
supervisor=supervise-daemon

depend() {
 need net
 after firewall
}

start() {
 ebegin "Starting phantomsocks"
 supervise-daemon "$RC_SVCNAME" --start --chdir %s \
  --respawn-delay 5 --respawn-max 5 --respawn-period 3600 \
  --retry TERM/30/KILL/5 \
  --stdout /var/log/phantomsocks.log --stderr /var/log/phantomsocks.log \
  %s -- %s
 eend $?
}

stop() {
 ebegin "Stopping phantomsocks"
 supervise-daemon "$RC_SVCNAME" --stop
 eend $?
}
`, shellQuote(directory), shellQuote(executable), strings.Join(words[1:], " "))
	default:
		return fmt.Appendf(nil, `#!/bin/sh
exec 2>&1
cd %s || exit 1
exec %s
`, shellQuote(directory), command)
	}
}

// runsv executes finish after the service exits and waits for it before
// respawning. Keep the initial start immediate and delay only restarts.
const runitFinish = "#!/bin/sh\nsleep 5\n"

func (m serviceManager) initAction(action string) error {
	if m.platform == "procd" {
		return m.run(m.path, action)
	}
	switch action {
	case "enable":
		return m.run("rc-update", "add", "phantomsocks", "default")
	case "disable":
		return m.run("rc-update", "del", "phantomsocks", "default")
	default:
		return m.run("rc-service", "phantomsocks", action)
	}
}

var supervisorGone = func(string) bool { return false }

func waitRunitSupervisor(directory string) error {
	return pollSupervisor(directory, serviceCommand, 15*time.Second)
}

func pollSupervisor(dir string, run func(string, ...string) error, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		err := run("sv", "status", dir)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("waiting for runsv: %w", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (m serviceManager) runitAction(action string, args []string) error {
	if m.scanDir == "" {
		return errors.New("missing runit scan directory")
	}
	parent := filepath.Dir(m.path)
	link := filepath.Join(m.scanDir, "phantomsocks")
	direct := link == m.path
	if a, e := os.Stat(parent); e == nil {
		if b, e := os.Stat(m.scanDir); e == nil && os.SameFile(a, b) {
			direct = true
		}
	}
	// A hidden directory remains addressable by sv after withdrawal from a direct scanner.
	retired := filepath.Join(parent, ".phantomsocks-removing")
	if info, err := os.Lstat(retired); err == nil {
		if !info.IsDir() || !removalPending(retired) || (action != "remove" && action != "install") {
			return errors.New("unfinished runit removal; retry -remove")
		}
		if err := m.finishRemoval(retired); err != nil {
			return err
		}
		if action == "remove" {
			return nil
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if action == "install" {
		if err := os.MkdirAll(parent, 0755); err != nil {
			return err
		}
		if info, err := os.Lstat(m.path); err == nil {
			if !info.IsDir() {
				return os.ErrExist
			}
			if _, err := os.Stat(filepath.Join(m.path, ".installing")); err != nil {
				return fmt.Errorf("%s: %w", m.path, os.ErrExist)
			}
			if err := m.runitAction("remove", nil); err != nil {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		if !direct {
			if _, err := os.Lstat(link); err == nil {
				return fmt.Errorf("%s: %w", link, os.ErrExist)
			} else if !os.IsNotExist(err) {
				return err
			}
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		exe, err = filepath.EvalSymlinks(exe)
		if err != nil {
			return err
		}
		cwd, err := os.Getwd()
		if err != nil {
			return err
		}
		stage, err := os.MkdirTemp(parent, ".phantomsocks-install-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stage)
		if err := os.Chmod(stage, 0755); err != nil {
			return err
		}
		for _, name := range []string{"down", ".installing"} {
			if err := os.WriteFile(filepath.Join(stage, name), nil, 0644); err != nil {
				return err
			}
		}
		if err := os.WriteFile(filepath.Join(stage, "run"), linuxServiceScript("runit", exe, cwd, args), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(stage, "finish"), []byte(runitFinish), 0755); err != nil {
			return err
		}
		if err := os.Rename(stage, m.path); err != nil {
			return err
		}
		if !direct {
			if err := os.Symlink(m.path, link); err != nil {
				return errors.Join(err, os.RemoveAll(m.path))
			}
		}
		rollback := func(cause error) error { return errors.Join(cause, m.withdrawRunit(direct, link, retired)) }
		if err := m.ready(m.path); err != nil {
			return rollback(err)
		}
		if err := m.run("sv", "-w", "15", "down", m.path); err != nil {
			return rollback(err)
		}
		if err := os.Remove(filepath.Join(m.path, "down")); err != nil {
			return rollback(err)
		}
		if err := os.Remove(filepath.Join(m.path, ".installing")); err != nil {
			return rollback(err)
		}
		return nil
	}
	info, err := os.Lstat(m.path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("invalid service directory %s", m.path)
	}
	linked := false
	if !direct {
		target, err := os.Readlink(link)
		if err == nil {
			if !filepath.IsAbs(target) {
				target = filepath.Join(m.scanDir, target)
			}
			if filepath.Clean(target) != filepath.Clean(m.path) {
				return fmt.Errorf("unrelated runit link %s", link)
			}
			linked = true
		} else if !os.IsNotExist(err) || action != "remove" {
			return err
		}
	}
	switch action {
	case "start":
		return m.run("sv", "-w", "30", "up", m.path)
	case "stop":
		return m.run("sv", "-w", "30", "down", m.path)
	case "remove":
		if err := checkRunitFiles(m.path); err != nil {
			return err
		}
		if err := inhibitRunit(m.path); err != nil {
			return err
		}
		if direct || linked {
			if err := m.run("sv", "-w", "30", "down", m.path); err != nil {
				// An interrupted install may never have reached a live supervisor.
				if _, pending := os.Stat(filepath.Join(m.path, ".installing")); pending != nil && !supervisorGone(m.path) {
					return err
				}
			}
		}
		return m.withdrawRunit(direct, link, retired)
	}
	return fmt.Errorf("unsupported service action %q", action)
}

func inhibitRunit(dir string) error {
	f, err := os.OpenFile(filepath.Join(dir, "down"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if os.IsExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}

func checkRunitFiles(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		switch entry.Name() {
		case "run", "down", ".installing", ".removing":
			if entry.Type().IsRegular() {
				continue
			}
		case "finish":
			data, err := os.ReadFile(filepath.Join(dir, "finish"))
			if err == nil && string(data) == runitFinish && entry.Type().IsRegular() {
				continue
			}
			return fmt.Errorf("preserving custom runit finish script %s", dir)
		case "supervise":
			if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
		}
		return fmt.Errorf("preserving additional runit file %s; move it before retrying -remove", filepath.Join(dir, entry.Name()))
	}
	return nil
}

func (m serviceManager) withdrawRunit(direct bool, link, retired string) error {
	if err := inhibitRunit(m.path); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(m.path, ".removing"), []byte("phantomsocks-runit-v1"), 0600); err != nil {
		return err
	}
	if !direct {
		target, err := os.Readlink(link)
		if err == nil {
			if !filepath.IsAbs(target) {
				target = filepath.Join(m.scanDir, target)
			}
			if filepath.Clean(target) != filepath.Clean(m.path) {
				return fmt.Errorf("unrelated runit link %s", link)
			}
			if err := os.Remove(link); err != nil {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if err := os.Rename(m.path, retired); err != nil {
		return err
	}
	return m.finishRemoval(retired)
}

func (m serviceManager) finishRemoval(dir string) error {
	if err := checkRunitFiles(dir); err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(dir, "supervise", "ok")); err == nil {
		if err := m.run("sv", "-w", "15", "shutdown", dir); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.RemoveAll(filepath.Join(dir, "supervise")); err != nil {
		return err
	}
	for _, name := range []string{"run", "finish", ".installing", "down"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := os.Remove(filepath.Join(dir, ".removing")); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.Remove(dir)
}

func removalPending(dir string) bool {
	data, err := os.ReadFile(filepath.Join(dir, ".removing"))
	if err == nil {
		return string(data) == "phantomsocks-runit-v1"
	}
	entries, err := os.ReadDir(dir)
	return err == nil && len(entries) == 0
}

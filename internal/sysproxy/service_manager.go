package sysproxy

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

var errServiceNotLoaded = errors.New("service is not loaded")

const launchLabel = "com.macronut.phantomsocks"

// serviceManager separates service definition and commands from the host for testing.
type serviceManager struct {
	platform, path string
	run            func(string, ...string) error
	scanDir        string // active runsvdir directory (runit only)
	ready          func(string) error
}

func serviceCommand(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil && name == "launchctl" && len(args) > 0 && args[0] == "print" && strings.Contains(string(out), "Could not find service") {
		return fmt.Errorf("%w: %s", errServiceNotLoaded, strings.TrimSpace(string(out)))
	}
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func systemdQuote(s string, command bool) string {
	s = strings.ReplaceAll(s, "%", "%%")
	if command {
		s = strings.ReplaceAll(s, "$", "$$")
	}
	return strconv.Quote(s)
}

func serviceDefinition(platform, executable, directory string, args []string) ([]byte, error) {
	if platform == "procd" || platform == "openrc" || platform == "runit" {
		return linuxServiceScript(platform, executable, directory, args), nil
	}
	if platform == "systemd" {
		words := []string{systemdQuote(executable, true)}
		for _, arg := range args {
			words = append(words, systemdQuote(arg, true))
		}
		return []byte("[Unit]\nDescription=phantomsocks proxy\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=simple\nWorkingDirectory=" + systemdQuote(directory, false) + "\nExecStart=" + strings.Join(words, " ") + "\nRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n"), nil
	}
	var b bytes.Buffer
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>" + launchLabel + "</string>\n<key>ProgramArguments</key><array>\n")
	for _, arg := range append([]string{executable}, args...) {
		b.WriteString("<string>")
		if err := xml.EscapeText(&b, []byte(arg)); err != nil {
			return nil, err
		}
		b.WriteString("</string>\n")
	}
	b.WriteString("</array>\n<key>WorkingDirectory</key><string>")
	if err := xml.EscapeText(&b, []byte(directory)); err != nil {
		return nil, err
	}
	b.WriteString("</string>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n<key>ThrottleInterval</key><integer>5</integer>\n<key>StandardOutPath</key><string>/var/log/phantomsocks.log</string>\n<key>StandardErrorPath</key><string>/var/log/phantomsocks.log</string>\n</dict></plist>\n")
	return b.Bytes(), nil
}

func (m serviceManager) action(action string, args []string) (result error) {
	if m.platform == "runit" {
		return m.runitAction(action, args)
	}
	if action == "install" {
		executable, err := os.Executable()
		if err != nil {
			return err
		}
		executable, err = filepath.EvalSymlinks(executable)
		if err != nil {
			return err
		}
		directory, err := os.Getwd()
		if err != nil {
			return err
		}
		data, err := serviceDefinition(m.platform, executable, directory, args)
		if err != nil {
			return err
		}
		// Refuse replacement so an existing service is never silently overwritten.
		mode := os.FileMode(0644)
		if m.platform == "procd" || m.platform == "openrc" {
			mode = 0755
		}
		f, err := os.OpenFile(m.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		committed, enabling, reload := false, false, false
		defer func() {
			if committed {
				return
			}
			if enabling {
				var undo error
				switch m.platform {
				case "procd", "openrc":
					undo = m.initAction("disable")
				case "systemd":
					undo = m.run("systemctl", "disable", "phantomsocks.service")
				}
				if undo != nil {
					result = errors.Join(result, fmt.Errorf("rollback disable failed: %w", undo))
				}
			}
			result = errors.Join(result, os.Remove(m.path))
			if reload {
				result = errors.Join(result, m.run("systemctl", "daemon-reload"))
			}
		}()
		_, err = f.Write(data)
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		if m.platform == "procd" || m.platform == "openrc" {
			enabling = true
			if err := m.initAction("enable"); err != nil {
				return err
			}
			committed = true
			return nil
		}
		if m.platform == "systemd" {
			if err := m.run("systemctl", "daemon-reload"); err != nil {
				return err
			}
			reload, enabling = true, true
			if err := m.run("systemctl", "enable", "phantomsocks.service"); err != nil {
				return err
			}
			committed = true
			return nil
		}
		if err := m.run("launchctl", "enable", "system/"+launchLabel); err != nil {
			return err
		}
		committed = true
		return nil
	}
	if _, err := os.Stat(m.path); err != nil {
		return err
	}
	if m.platform == "procd" || m.platform == "openrc" {
		switch action {
		case "start", "stop":
			return m.initAction(action)
		case "remove":
			if err := m.initAction("stop"); err != nil {
				return err
			}
			if err := m.initAction("disable"); err != nil {
				return err
			}
			return os.Remove(m.path)
		}
		return fmt.Errorf("unsupported service action %q", action)
	}
	if m.platform == "systemd" {
		switch action {
		case "start", "stop":
			return m.run("systemctl", action, "phantomsocks.service")
		case "remove":
			if err := m.run("systemctl", "disable", "--now", "phantomsocks.service"); err != nil {
				return err
			}
			if err := os.Remove(m.path); err != nil {
				return err
			}
			return m.run("systemctl", "daemon-reload")
		}
	} else {
		target := "system/" + launchLabel
		switch action {
		case "start":
			if err := m.run("launchctl", "enable", target); err != nil {
				return err
			}
			if err := m.run("launchctl", "print", target); err == nil {
				return m.run("launchctl", "kickstart", target)
			} else if !errors.Is(err, errServiceNotLoaded) {
				return err
			}
			return m.run("launchctl", "bootstrap", "system", m.path)
		case "stop", "remove":
			// bootout removes the job so KeepAlive cannot restart it. An unloaded job is already stopped.
			if err := m.run("launchctl", "print", target); err == nil {
				if err := m.run("launchctl", "bootout", target); err != nil {
					return err
				}
			} else if !errors.Is(err, errServiceNotLoaded) {
				return err
			}
			if action == "remove" {
				if err := m.run("launchctl", "disable", target); err != nil {
					return err
				}
				return os.Remove(m.path)
			}
			return nil
		}
	}
	return fmt.Errorf("unsupported service action %q", action)
}

package sysproxy

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func fakeSupervisor(dir string) error {
	if err := os.MkdirAll(filepath.Join(dir, "supervise"), 0700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "supervise", "ok"), nil, 0600)
}

func directRunit(t *testing.T) serviceManager {
	t.Helper()
	scan := t.TempDir()
	return serviceManager{platform: "runit", scanDir: scan, path: filepath.Join(scan, "phantomsocks"), ready: func(dir string) error {
		for _, name := range []string{"down", "run"} {
			if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
		return fakeSupervisor(dir)
	}, run: func(string, ...string) error { return nil }}
}

func TestRunitDirectRecovery(t *testing.T) {
	for _, action := range []string{"install", "remove"} {
		t.Run(action, func(t *testing.T) {
			m := directRunit(t)
			if action == "remove" {
				if err := m.action("install", nil); err != nil {
					t.Fatal(err)
				}
			}
			failure := errors.New("shutdown timeout")
			m.run = func(_ string, args ...string) error {
				if args[2] == "shutdown" {
					if _, err := os.Stat(filepath.Join(args[3], "down")); err != nil {
						t.Fatal("missing down guard", err)
					}
					return failure
				}
				if action == "install" {
					return errors.New("down failed")
				}
				return nil
			}
			if err := m.action(action, nil); !errors.Is(err, failure) {
				t.Fatal(err)
			}
			if _, err := os.Lstat(m.path); !os.IsNotExist(err) {
				t.Fatal("still published", err)
			}
			m.run = func(string, ...string) error { return nil }
			if err := m.action(action, nil); err != nil {
				t.Fatal("retry", err)
			}
			if action == "install" {
				if err := m.action("remove", nil); err != nil {
					t.Fatal(err)
				}
			}
			entries, err := os.ReadDir(m.scanDir)
			if err != nil || len(entries) != 0 {
				t.Fatal(entries, err)
			}
		})
	}
}

func TestRunitExtraFilePreflight(t *testing.T) {
	m := directRunit(t)
	if err := m.action("install", nil); err != nil {
		t.Fatal(err)
	}
	check := filepath.Join(m.path, "check")
	if err := os.WriteFile(check, []byte("custom"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := m.action("remove", nil); err == nil {
		t.Fatal("expected refusal")
	}
	for _, name := range []string{"check", "run", "supervise/ok"} {
		if _, err := os.Stat(filepath.Join(m.path, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(check); err != nil {
		t.Fatal(err)
	}
	if err := m.action("remove", nil); err != nil {
		t.Fatal(err)
	}
}

func TestRunitProbeRetries(t *testing.T) {
	dir := t.TempDir()
	if err := fakeSupervisor(dir); err != nil {
		t.Fatal(err)
	}
	attempts := 0
	fail := errors.New("no reader")
	probe := func(name string, args ...string) error {
		if name != "sv" || !reflect.DeepEqual(args, []string{"status", dir}) {
			t.Fatal(name, args)
		}
		attempts++
		if attempts < 3 {
			return fail
		}
		return nil
	}
	if err := pollSupervisor(dir, probe, 0); !errors.Is(err, fail) {
		t.Fatal(err)
	}
	if err := pollSupervisor(dir, probe, time.Second); err != nil || attempts != 3 {
		t.Fatal(attempts, err)
	}
}

func TestPartialEnableRollback(t *testing.T) {
	for _, backend := range []string{"systemd", "openrc", "procd"} {
		t.Run(backend, func(t *testing.T) {
			failed := errors.New("partial enable")
			enabled := false
			loads := 0
			m := serviceManager{platform: backend, path: filepath.Join(t.TempDir(), "service")}
			m.run = func(_ string, args ...string) error {
				switch args[0] {
				case "daemon-reload":
					loads++
					if loads == 2 {
						if _, err := os.Stat(m.path); !os.IsNotExist(err) {
							t.Fatal("reloaded before removal")
						}
					}
				case "enable", "add":
					enabled = true
					return failed
				case "disable", "del":
					if _, err := os.Stat(m.path); err != nil {
						t.Fatal(err)
					}
					enabled = false
				default:
					t.Fatal(strings.Join(args, " "))
				}
				return nil
			}
			if err := m.action("install", nil); !errors.Is(err, failed) || enabled {
				t.Fatal(err, enabled)
			}
			if backend == "systemd" && loads != 2 {
				t.Fatal(loads)
			}
			if _, err := os.Stat(m.path); !os.IsNotExist(err) {
				t.Fatal(err)
			}
		})
	}
}

func TestRunitLinkedShutdownRetry(t *testing.T) {
	m := directRunit(t)
	if err := m.action("install", nil); err != nil {
		t.Fatal(err)
	}
	m.scanDir = t.TempDir()
	link := filepath.Join(m.scanDir, "phantomsocks")
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", link, m.path).CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
	} else if err := os.Symlink(m.path, link); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("shutdown timeout")
	m.run = func(_ string, args ...string) error {
		if args[2] == "shutdown" {
			return failed
		}
		return nil
	}
	if err := m.action("remove", nil); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Fatal("link restored", err)
	}
	m.run = func(string, ...string) error { return nil }
	if err := m.action("remove", nil); err != nil {
		t.Fatal(err)
	}
}

func TestRunitFinishDelay(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("POSIX shell unavailable")
	}
	script := "sleep() { test \"$#\" = 1 && test \"$1\" = 5; }\n" + runitFinish
	if out, err := exec.Command(shell, "-c", script).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	m := directRunit(t)
	if err := m.action("install", nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(m.path, "finish"))
	if err != nil || string(data) != runitFinish {
		t.Fatal(err, string(data))
	}
	if err := os.WriteFile(filepath.Join(m.path, "finish"), []byte("custom"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := m.action("remove", nil); err == nil {
		t.Fatal("removed custom finish")
	}
	if err := os.WriteFile(filepath.Join(m.path, "finish"), []byte(runitFinish), 0755); err != nil {
		t.Fatal(err)
	}
	if err := m.action("remove", nil); err != nil {
		t.Fatal(err)
	}
}

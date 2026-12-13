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
)

func TestInitBackendLifecycle(t *testing.T) {
	for _, backend := range []string{"procd", "openrc"} {
		t.Run(backend, func(t *testing.T) {
			var calls []string
			m := serviceManager{platform: backend, path: filepath.Join(t.TempDir(), "phantomsocks"), run: func(name string, args ...string) error {
				calls = append(calls, name+" "+strings.Join(args, " "))
				return nil
			}}
			for _, action := range []string{"install", "start", "stop", "remove"} {
				if err := m.action(action, []string{"-c", "custom.json"}); err != nil {
					t.Fatal(action, err)
				}
			}
			want := []string{m.path + " enable", m.path + " start", m.path + " stop", m.path + " stop", m.path + " disable"}
			if backend == "openrc" {
				want = []string{"rc-update add phantomsocks default", "rc-service phantomsocks start", "rc-service phantomsocks stop", "rc-service phantomsocks stop", "rc-update del phantomsocks default"}
			}
			if !reflect.DeepEqual(calls, want) {
				t.Fatalf("got %q; want %q", calls, want)
			}
			if _, err := os.Stat(m.path); !os.IsNotExist(err) {
				t.Fatal(err)
			}
		})
	}
}

func TestInitBackendFailurePreservesDefinition(t *testing.T) {
	for _, backend := range []string{"procd", "openrc"} {
		m := serviceManager{platform: backend, path: filepath.Join(t.TempDir(), "phantomsocks"), run: func(string, ...string) error { return errors.New("failed") }}
		if err := m.action("install", nil); err == nil {
			t.Fatal("expected enable failure")
		}
		if _, err := os.Stat(m.path); !os.IsNotExist(err) {
			t.Fatal("failed install left file")
		}
		if err := os.WriteFile(m.path, []byte("original"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := m.action("remove", nil); err == nil {
			t.Fatal("expected stop failure")
		}
		data, err := os.ReadFile(m.path)
		if err != nil || string(data) != "original" {
			t.Fatal("removed service on failure", err)
		}
	}
}

func requireSymlink(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Symlink(dir, filepath.Join(dir, "link")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("Windows symlink privilege unavailable:", err)
		}
		t.Fatal(err)
	}
}

func TestRunitLifecycle(t *testing.T) {
	requireSymlink(t)
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	if err := os.Mkdir(scan, 0755); err != nil {
		t.Fatal(err)
	}
	var calls []string
	m := serviceManager{platform: "runit", path: filepath.Join(root, "sv", "phantomsocks"), scanDir: scan, ready: func(dir string) error { return fakeSupervisor(dir) }, run: func(name string, args ...string) error {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil
	}}
	for _, action := range []string{"install", "start", "stop", "start", "remove"} {
		if err := m.action(action, []string{"-c", "custom.json"}); err != nil {
			t.Fatal(action, err)
		}
		if action == "install" {
			if _, err := os.Stat(filepath.Join(m.path, "down")); !os.IsNotExist(err) {
				t.Fatal("boot inhibition remains", err)
			}
			if err := m.action("install", nil); err == nil {
				t.Fatal("overwrote service")
			}
		}
	}
	want := []string{"sv -w 15 down " + m.path, "sv -w 30 up " + m.path, "sv -w 30 down " + m.path, "sv -w 30 up " + m.path, "sv -w 30 down " + m.path, "sv -w 15 shutdown " + filepath.Join(root, "sv", ".phantomsocks-removing")}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("got %q; want %q", calls, want)
	}
	for _, p := range []string{m.path, filepath.Join(scan, "phantomsocks")} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatal("remains", p, err)
		}
	}
}

func TestRunitRollback(t *testing.T) {
	requireSymlink(t)
	root := t.TempDir()
	scan := filepath.Join(root, "scan")
	_ = os.Mkdir(scan, 0755)
	m := serviceManager{platform: "runit", path: filepath.Join(root, "sv", "phantomsocks"), scanDir: scan, ready: func(string) error { return errors.New("scanner unavailable") }, run: func(string, ...string) error { return nil }}
	if err := m.action("install", nil); err == nil {
		t.Fatal("expected failure")
	}
	for _, p := range []string{m.path, filepath.Join(scan, "phantomsocks")} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatal("rollback left", p, err)
		}
	}
}

// On a POSIX host, execute generated scripts against harmless shell stubs. This
// checks real shell parsing, not just the text of the quoting implementation.
func TestLinuxScriptArguments(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("POSIX shell unavailable")
	}
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "supervise-daemon"), []byte("#!/bin/sh\nprintf '%s\\000' \"$@\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	executable := "/opt/a '$HOME;`echo BAD`/phantomsocks"
	directory := "/work/with 'quotes' and $HOME"
	args := []string{"-c", "a b'\"$HOME;`echo BAD`\\file.json", "", "-passive=true"}
	for _, backend := range []string{"procd", "openrc", "runit"} {
		t.Run(backend, func(t *testing.T) {
			script := string(linuxServiceScript(backend, executable, directory, args))
			lines := strings.SplitN(script, "\n", 2)
			stub := `capture() { printf '%s\000' "$@"; }
procd_open_instance() { :; }
procd_close_instance() { :; }
procd_set_param() { case "$1" in command|workdir) capture "$@" ;; esac; }
ebegin() { :; }
eend() { return "$1"; }
cd() { capture cd "$@"; }
`
			if backend == "runit" { // Avoid exec of a real binary; capture its literal argv instead.
				lines[1] = strings.ReplaceAll(lines[1], "exec 2>&1", "# stderr")
				lines[1] = strings.ReplaceAll(lines[1], "exec ", "capture ")
			}
			call := ""
			if backend == "procd" {
				call = "\nstart_service"
			}
			if backend == "openrc" {
				call = "\nRC_SVCNAME=phantomsocks; start"
			}
			cmd := exec.Command(shell, "-c", stub+lines[1]+call)
			cmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatal(err, string(out))
			}
			values := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
			want := append([]string{}, args...)
			switch backend {
			case "procd":
				want = append(append([]string{"command", executable}, args...), "workdir", directory)
			case "openrc":
				want = append([]string{"phantomsocks", "--start", "--chdir", directory, "--respawn-delay", "5", "--respawn-max", "5", "--respawn-period", "3600", "--retry", "TERM/30/KILL/5", "--stdout", "/var/log/phantomsocks.log", "--stderr", "/var/log/phantomsocks.log", executable, "--"}, args...)
			case "runit":
				want = append([]string{"cd", directory, executable}, args...)
			}
			if !reflect.DeepEqual(values, want) {
				t.Fatalf("got %q; want %q", values, want)
			}
		})
	}
}

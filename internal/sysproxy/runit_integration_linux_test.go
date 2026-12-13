//go:build linux && runit_integration

package sysproxy

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The generated run script re-executes this test binary. Record each start
// only after installing the TERM handler, so shutdown can be verified.
func TestRunitWorker(t *testing.T) {
	log := os.Getenv("PHANTOMSOCKS_RUNIT_EVENTS")
	if log == "" {
		t.Skip("only invoked by runsv")
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM)
	defer signal.Stop(signals)
	record := func(event string) {
		f, err := os.OpenFile(log, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if event == "start" {
			_, err = fmt.Fprintf(f, "%s %d %d\n", event, os.Getpid(), time.Now().UnixNano())
		} else {
			_, err = fmt.Fprintf(f, "%s %d\n", event, os.Getpid())
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	record("start")
	<-signals
	record("stop")
}

func TestRunitIntegration(t *testing.T) {
	for _, tool := range []string{"runsvdir", "runsv", "sv"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatal(err)
		}
	}
	for _, layout := range []string{"linked", "direct"} {
		t.Run(layout, func(t *testing.T) {
			root := t.TempDir()
			scan := filepath.Join(root, "scan")
			parent := filepath.Join(root, "sv")
			if layout == "direct" {
				parent = scan
			}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(os.Mkdir(scan, 0755))
			events := filepath.Join(root, "events")
			must(os.WriteFile(events, nil, 0600))
			readEvents := func() string { data, err := os.ReadFile(events); must(err); return string(data) }
			m := serviceManager{platform: "runit", path: filepath.Join(parent, "phantomsocks"), scanDir: scan, run: serviceCommand, ready: waitRunitSupervisor}
			retired := filepath.Join(parent, ".phantomsocks-removing")
			args := []string{"-test.run=^TestRunitWorker$", "-test.timeout=2m"}
			action := func(name string) {
				t.Helper()
				if err := m.action(name, args); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
			}
			empty := func() {
				t.Helper()
				for _, dir := range []string{scan, parent} {
					entries, err := os.ReadDir(dir)
					must(err)
					if len(entries) != 0 {
						t.Fatalf("left in %s: %v", dir, entries)
					}
				}
			}
			// Without a scanner real sv must time out. The same installation must
			// succeed once supervision becomes available.
			m.ready = func(dir string) error { return pollSupervisor(dir, serviceCommand, 300*time.Millisecond) }
			if err := m.action("install", args); err == nil || !strings.Contains(err.Error(), "waiting for runsv") {
				t.Fatalf("missing scanner: %v", err)
			}
			empty()
			m.ready = waitRunitSupervisor
			scanner := exec.Command("runsvdir", scan)
			scanner.Env = append(os.Environ(), "PHANTOMSOCKS_RUNIT_EVENTS="+events)
			scanner.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			scanner.Stdout, scanner.Stderr = os.Stdout, os.Stderr
			must(scanner.Start())
			t.Cleanup(func() {
				// runsvdir without -P keeps all descendants in this private group.
				_ = syscall.Kill(-scanner.Process.Pid, syscall.SIGKILL)
				_ = scanner.Wait()
			})
			waitFor := func(label string, ok func() bool) {
				t.Helper()
				deadline := time.Now().Add(10 * time.Second)
				for !ok() {
					if time.Now().After(deadline) {
						t.Fatalf("timed out: %s, events %q", label, readEvents())
					}
					time.Sleep(50 * time.Millisecond)
				}
			}
			action("install")
			status, err := exec.Command("sv", "status", m.path).CombinedOutput()
			must(err)
			if !strings.HasPrefix(string(status), "down:") || readEvents() != "" {
				t.Fatalf("started during install: %s %s", status, readEvents())
			}
			if _, err := os.Stat(filepath.Join(m.path, "down")); !os.IsNotExist(err) {
				t.Fatal("boot inhibit remains", err)
			}
			if layout == "linked" {
				target, err := os.Readlink(filepath.Join(scan, "phantomsocks"))
				must(err)
				if target != m.path {
					t.Fatal(target)
				}
			}
			start := func() int {
				prior := readEvents()
				action("start")
				waitFor("worker start", func() bool { return strings.HasPrefix(strings.TrimPrefix(readEvents(), prior), "start ") })
				var pid int
				_, err := fmt.Sscanf(strings.TrimPrefix(readEvents(), prior), "start %d", &pid)
				must(err)
				if pid <= 1 {
					t.Fatal(pid)
				}
				must(syscall.Kill(pid, 0))
				return pid
			}
			stopped := func(pid int) {
				t.Helper()
				if !strings.HasSuffix(readEvents(), fmt.Sprintf("stop %d\n", pid)) || !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
					t.Fatalf("worker %d did not exit cleanly: %s", pid, readEvents())
				}
			}
			pid := start()
			// Kill the actual service, not its supervisor. Use the time before
			// SIGKILL as a conservative lower bound for the restart delay.
			prior := readEvents()
			crashedAt := time.Now()
			must(syscall.Kill(pid, syscall.SIGKILL))
			waitFor("automatic restart after crash", func() bool {
				current := readEvents()
				if !strings.HasPrefix(current, prior) {
					t.Fatalf("event log lost its prefix: %q", current)
				}
				return strings.Contains(strings.TrimPrefix(current, prior), "\n")
			})
			elapsed := time.Since(crashedAt)
			if elapsed < 5*time.Second {
				t.Fatalf("restarted too early after %v; events %q", elapsed, readEvents())
			}
			var replacement int
			var startedAt int64
			added := strings.TrimPrefix(readEvents(), prior)
			if _, err := fmt.Sscanf(added, "start %d %d\n", &replacement, &startedAt); err != nil {
				t.Fatalf("invalid crash restart event %q: %v", added, err)
			}
			// Check the worker's own start time as well. Polling latency must
			// not conceal a restart that happened just before five seconds.
			if delay := time.Unix(0, startedAt).Sub(crashedAt); delay < 5*time.Second {
				t.Fatalf("worker restarted before five seconds: %v", delay)
			}
			if replacement <= 1 || replacement == pid || strings.Count(added, "start ") != 1 ||
				strings.Contains(added, "stop ") {
				t.Fatalf("unexpected crash restart events %q", added)
			}
			must(syscall.Kill(replacement, 0))
			if !errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
				t.Fatalf("crashed worker %d is still present", pid)
			}
			t.Logf("crashed worker %d restarted as %d after %v", pid, replacement, elapsed)
			pid = replacement
			action("stop")
			stopped(pid)
			// Observe longer than the configured restart delay. Poll throughout
			// the interval so even a brief unwanted restart fails the test.
			afterStop := readEvents()
			until := time.Now().Add(6 * time.Second)
			for time.Now().Before(until) {
				if current := readEvents(); current != afterStop {
					t.Fatalf("manual stop triggered a restart: %q", current)
				}
				time.Sleep(50 * time.Millisecond)
			}
			status, err = exec.Command("sv", "status", m.path).CombinedOutput()
			must(err)
			if !strings.HasPrefix(string(status), "down:") || readEvents() != afterStop {
				t.Fatalf("service did not remain stopped: %s, events %q", status, readEvents())
			}
			pid = start()
			check := filepath.Join(m.path, "custom.conf")
			must(os.WriteFile(check, []byte("preserve"), 0600))
			if err := m.action("remove", nil); err == nil {
				t.Fatal("unexpected removal with custom file")
			}
			data, err := os.ReadFile(check)
			must(err)
			if string(data) != "preserve" {
				t.Fatal("custom file changed")
			}
			must(syscall.Kill(pid, 0))
			must(os.Remove(check))

			// Freeze only the scanner, leaving its runsv child running. Hide the
			// control FIFO after the real down succeeds so real sv shutdown fails.
			must(scanner.Process.Signal(syscall.SIGSTOP))
			waitFor("scanner paused", func() bool {
				data, err := os.ReadFile("/proc/" + strconv.Itoa(scanner.Process.Pid) + "/status")
				must(err)
				return strings.Contains(string(data), "State:\tT")
			})
			control := filepath.Join(retired, "supervise", "control")
			injected := false
			m.run = func(name string, argv ...string) error {
				if len(argv) > 2 && argv[2] == "shutdown" {
					must(os.Rename(control, control+".held"))
					injected = true
				}
				return serviceCommand(name, argv...)
			}
			err = m.action("remove", nil)
			if err == nil || !injected || !strings.Contains(err.Error(), "shutdown") {
				t.Fatalf("expected real shutdown failure: %v", err)
			}
			stopped(pid)
			before := readEvents()
			if _, err := os.Lstat(filepath.Join(scan, "phantomsocks")); !os.IsNotExist(err) {
				t.Fatal("service still published", err)
			}
			_, err = os.Stat(filepath.Join(retired, "down"))
			must(err)
			must(os.Rename(control+".held", control))
			m.run = serviceCommand
			action("remove")
			empty()
			must(scanner.Process.Signal(syscall.SIGCONT))
			action("install")
			if readEvents() != before {
				t.Fatalf("unexpected restart: %s", readEvents())
			}
			pid = start()
			action("remove")
			stopped(pid)
			empty()
		})
	}
}

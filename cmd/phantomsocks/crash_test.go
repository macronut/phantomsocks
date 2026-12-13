package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCrashOutput(t *testing.T) {
	if mode := os.Getenv("PHANTOM_TEST_CRASH"); mode != "" {
		configureLogging("off")
		if err := enableCrashLog(); err != nil {
			t.Fatal(err)
		}
		if mode == "panic" {
			go func() { panic("phantom crash probe") }()
			select {}
		}
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "crash.log")
	for _, mode := range []string{"clean", "panic"} {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCrashOutput$")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "PHANTOM_TEST_CRASH="+mode)
		cmd.WaitDelay = 5 * time.Second
		out, err := cmd.CombinedOutput()
		if mode == "clean" {
			if err != nil {
				t.Fatal(err, string(out))
			}
			data, err := os.ReadFile(path)
			if err != nil || !bytes.Contains(data, []byte("process-start")) || bytes.Contains(data, []byte("panic:")) {
				t.Fatal(err, string(data))
			}
			continue
		}
		if err == nil || ctx.Err() != nil || !bytes.Contains(out, []byte("panic: phantom crash probe")) {
			t.Fatalf("panic stderr: %v %s", err, out)
		}
		if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
			t.Fatalf("clean startup should not have rotated into backup: %v", err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err, string(out))
		}
		for _, want := range []string{"panic: phantom crash probe", "goroutine ", "crash_test.go:"} {
			if !strings.Contains(string(data), want) {
				t.Fatalf("missing %q in %s", want, data)
			}
		}
		fields := strings.Fields(string(data))
		if _, err := time.Parse(time.RFC3339Nano, fields[1]); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			t.Fatal(info.Mode())
		}
	}
}

func TestCrashStartupRotationAndLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crash.log")
	const limit = 256
	for i := range 6 {
		f, err := prepareCrashLog(path, limit)
		if err != nil {
			t.Fatal(err)
		}
		report := "panic " + string(rune('0'+i)) + "\n" + strings.Repeat("x", 512)
		if _, err := f.WriteString(report); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	f, err := prepareCrashLog(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(path + "*")
	if err != nil || len(files) != 4 {
		t.Fatal(files, err)
	}
	for i, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if len(data) > limit {
			t.Fatal(file, len(data))
		}
		if i > 0 {
			if len(data) != limit || !bytes.HasSuffix(data, []byte(crashTruncated)) || !bytes.Contains(data, []byte("panic "+string(rune('6'-i)))) {
				t.Fatal(file, string(data))
			}
		}
	}
}

func TestCrashCleanRestartsPreserveBackups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crash.log")
	const limit = 256

	// Record one real crash.
	f, err := prepareCrashLog(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("panic: real crash 1\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate 10 consecutive clean starts without any new crashes.
	for range 10 {
		f, err := prepareCrashLog(path, limit)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}

	// Only crash.log and crash.log.1 should exist, preserving the real crash.
	files, err := filepath.Glob(path + "*")
	if err != nil || len(files) != 2 {
		t.Fatalf("unexpected files after clean restarts: %v (err=%v)", files, err)
	}
	backup, err := os.ReadFile(path + ".1")
	if err != nil || !bytes.Contains(backup, []byte("panic: real crash 1")) {
		t.Fatalf("lost real crash backup: %v %q", err, backup)
	}

	// A second real crash should rotate into .1 and shift the first crash to .2.
	f, err = os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("panic: real crash 2\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	f, err = prepareCrashLog(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	b1, err := os.ReadFile(path + ".1")
	if err != nil || !bytes.Contains(b1, []byte("panic: real crash 2")) {
		t.Fatalf("unexpected crash.log.1: %v %q", err, b1)
	}
	b2, err := os.ReadFile(path + ".2")
	if err != nil || !bytes.Contains(b2, []byte("panic: real crash 1")) {
		t.Fatalf("unexpected crash.log.2: %v %q", err, b2)
	}
}

func TestCrashInvalidDestination(t *testing.T) {
	dir := t.TempDir()
	if _, err := prepareCrashLog(dir, 256); err == nil {
		t.Fatal("accepted directory")
	}
	if _, err := prepareCrashLog(filepath.Join(dir, "missing", "crash.log"), 256); err == nil {
		t.Fatal("accepted missing directory")
	}
	path := filepath.Join(dir, "crash.log")
	if _, err := prepareCrashLog(path, 8); err == nil {
		t.Fatal("accepted undersized limit")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("invalid limit changed files", err)
	}
}

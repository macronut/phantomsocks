package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

const (
	crashLimit   = 5 << 20
	crashBackups = 3
)

const crashTruncated = "\n[crash report truncated at next startup]\n"

func enableCrashLog() error {
	f, err := prepareCrashLog("crash.log", crashLimit)
	if err != nil {
		return err
	}
	defer f.Close()
	debug.SetTraceback("all")
	return debug.SetCrashOutput(f, debug.CrashOptions{})
}

// isCleanStartOnly reports whether path is empty or contains only a single
// startup banner written by prepareCrashLog with no crash output appended.
func isCleanStartOnly(path string, size int64) (bool, error) {
	if size == 0 {
		return true, nil
	}
	if size > 128 {
		return false, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	const prefix = "\n--- "
	const suffix = " ---\n"
	if !bytes.HasPrefix(data, []byte(prefix)) || !bytes.HasSuffix(data, []byte(suffix)) {
		return false, nil
	}
	inner := string(data[len(prefix) : len(data)-len(suffix)])
	if strings.ContainsAny(inner, "\r\n") {
		return false, nil
	}
	fields := strings.Split(inner, " ")
	if len(fields) != 3 || fields[1] != "process-start" {
		return false, nil
	}
	if _, err := time.Parse(time.RFC3339Nano, fields[0]); err != nil {
		return false, nil
	}
	pidStr, ok := strings.CutPrefix(fields[2], "pid=")
	if !ok {
		return false, nil
	}
	_, err = strconv.Atoi(pidStr)
	return err == nil, nil
}

// Runtime writes cannot be intercepted safely. Cap and rotate old reports
// at startup before attaching the new descriptor. Clean-start-only logs are
// replaced in place so normal restarts do not evict real crash backups.
func prepareCrashLog(path string, limit int64) (*os.File, error) {
	if limit < int64(len(crashTruncated)+64) {
		return nil, errors.New("crash log limit too small")
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("not a regular crash log: %s", path)
		}
		cleanOnly, err := isCleanStartOnly(path, info.Size())
		if err != nil {
			return nil, err
		}
		if cleanOnly {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		} else {
			if info.Size() > limit {
				f, err := os.OpenFile(path, os.O_WRONLY, 0600)
				if err != nil {
					return nil, err
				}
				_, writeErr := f.WriteAt([]byte(crashTruncated), limit-int64(len(crashTruncated)))
				if err := errors.Join(writeErr, f.Truncate(limit), f.Close()); err != nil {
					return nil, err
				}
			}
			for i := crashBackups; i >= 1; i-- {
				src := path
				if i > 1 {
					src = fmt.Sprintf("%s.%d", path, i-1)
				}
				dst := fmt.Sprintf("%s.%d", path, i)
				if err := os.Rename(src, dst); err != nil && !errors.Is(err, os.ErrNotExist) {
					return nil, err
				}
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(f, "\n--- %s process-start pid=%d ---\n", time.Now().UTC().Format(time.RFC3339Nano), os.Getpid()); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

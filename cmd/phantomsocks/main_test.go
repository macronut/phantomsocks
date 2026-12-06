package main

import (
	"log/slog"
	"testing"
)

func TestParseLogLevel(t *testing.T) {
	tests := []struct {
		input   string
		level   slog.Level
		discard bool
		ok      bool
	}{
		{input: "", level: slog.LevelError, ok: true},
		{input: "error", level: slog.LevelError, ok: true},
		{input: "ERROR", level: slog.LevelError, ok: true},
		{input: "warn", level: slog.LevelWarn, ok: true},
		{input: "info", level: slog.LevelInfo, ok: true},
		{input: "debug", level: slog.LevelDebug, ok: true},
		{input: "off", level: slog.LevelError, discard: true, ok: true},
		{input: "0", level: slog.LevelError, ok: false},
		{input: "1", level: slog.LevelError, ok: false},
		{input: "verbose", level: slog.LevelError, ok: false},
	}

	for _, tc := range tests {
		level, discard, ok := parseLogLevel(tc.input)
		if level != tc.level || discard != tc.discard || ok != tc.ok {
			t.Errorf("parseLogLevel(%q) = (%v, %v, %v), want (%v, %v, %v)",
				tc.input, level, discard, ok, tc.level, tc.discard, tc.ok)
		}
	}
}

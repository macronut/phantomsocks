package sysproxy

import (
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestServiceDefinitions(t *testing.T) {
	data, err := serviceDefinition("systemd", "/opt/a b/bin", "/opt/100%", []string{"-c", "a\"b\\c$HOME%.json", "-passive=true"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`WorkingDirectory="/opt/100%%"`, `ExecStart="/opt/a b/bin" "-c" "a\"b\\c$$HOME%%.json"`, "WantedBy=multi-user.target"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("missing %q in %s", want, data)
		}
	}
	data, err = serviceDefinition("darwin", "/opt/a & b", "/work/<dir>", []string{"-c", "a<&\".json"})
	if err != nil {
		t.Fatal(err)
	}
	decoder := xml.NewDecoder(strings.NewReader(string(data)))
	var values []string
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if element, ok := token.(xml.StartElement); ok && element.Name.Local == "string" {
			var value string
			if err := decoder.DecodeElement(&value, &element); err != nil {
				t.Fatal(err)
			}
			values = append(values, value)
		}
	}
	if !strings.Contains(string(data), "<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>") {
		t.Errorf("expected SuccessfulExit=false KeepAlive in %s", data)
	}
	if !reflect.DeepEqual(values[:5], []string{launchLabel, "/opt/a & b", "-c", "a<&\".json", "/work/<dir>"}) {
		t.Fatal(values)
	}
}

func TestServiceLifecycle(t *testing.T) {
	for _, platform := range []string{"systemd", "darwin"} {
		t.Run(platform, func(t *testing.T) {
			var calls []string
			loaded := false
			m := serviceManager{platform: platform, path: filepath.Join(t.TempDir(), "service"), run: func(name string, args ...string) error {
				calls = append(calls, name+" "+strings.Join(args, " "))
				if args[0] == "print" && !loaded {
					return errServiceNotLoaded
				}
				if args[0] == "bootstrap" {
					loaded = true
				}
				if args[0] == "bootout" {
					loaded = false
				}
				return nil
			}}
			for _, action := range []string{"install", "start", "stop", "start", "remove"} {
				if err := m.action(action, []string{"-c", "custom.json"}); err != nil {
					t.Fatalf("%s: %v", action, err)
				}
				if action == "install" {
					if err := m.action(action, nil); err == nil {
						t.Fatal("overwrote existing service")
					}
				}
			}
			if _, err := os.Stat(m.path); !os.IsNotExist(err) {
				t.Fatal(err)
			}
			var want []string
			if platform == "systemd" {
				want = []string{"systemctl daemon-reload", "systemctl enable phantomsocks.service", "systemctl start phantomsocks.service", "systemctl stop phantomsocks.service", "systemctl start phantomsocks.service", "systemctl disable --now phantomsocks.service", "systemctl daemon-reload"}
			} else {
				target := "system/" + launchLabel
				want = []string{"launchctl enable " + target, "launchctl enable " + target, "launchctl print " + target, "launchctl bootstrap system " + m.path, "launchctl print " + target, "launchctl bootout " + target, "launchctl enable " + target, "launchctl print " + target, "launchctl bootstrap system " + m.path, "launchctl print " + target, "launchctl bootout " + target, "launchctl disable " + target}
			}
			if !reflect.DeepEqual(calls, want) {
				t.Fatalf("got %q; want %q", calls, want)
			}
		})
	}
}

func TestServiceCommandFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service")
	if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("permission denied")
	for _, platform := range []string{"systemd", "darwin"} {
		m := serviceManager{platform: platform, path: path, run: func(string, ...string) error { return failure }}
		if err := m.action("start", nil); !errors.Is(err, failure) {
			t.Fatal(err)
		}
		if platform == "systemd" {
			if err := m.action("remove", nil); !errors.Is(err, failure) {
				t.Fatal(err)
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatal("removed service after failed stop", err)
			}
		}
	}
}

func TestInstallFailureRollsBack(t *testing.T) {
	for _, platform := range []string{"systemd", "darwin"} {
		m := serviceManager{platform: platform, path: filepath.Join(t.TempDir(), "service"), run: func(string, ...string) error { return errors.New("manager unavailable") }}
		if err := m.action("install", nil); err == nil {
			t.Fatal("expected installation failure")
		}
		if _, err := os.Stat(m.path); !os.IsNotExist(err) {
			t.Fatal("failed install left definition behind", err)
		}
	}
}

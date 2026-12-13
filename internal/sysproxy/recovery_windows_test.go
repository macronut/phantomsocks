package sysproxy

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc/mgr"
)

func TestWindowsRecovery(t *testing.T) {
	existing := errors.New("already installed")
	denied := errors.New("cannot configure")
	cleanup := errors.New("cannot remove")
	for _, tc := range []struct {
		name                         string
		install, configure, rollback error
	}{
		{"success", nil, nil, nil}, {"existing", existing, nil, nil}, {"rollback", nil, denied, nil}, {"rollback error", nil, denied, cleanup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configured, removed := false, false
			err := registerWithRecovery(func() error { return tc.install }, func(actions []mgr.RecoveryAction, reset uint32) error {
				configured = true
				if reset != 3600 || len(actions) != 6 || actions[5].Type != mgr.NoAction {
					t.Fatalf("invalid reset or retry limit: %d %+v", reset, actions)
				}
				for _, a := range actions[:5] {
					if a.Type != mgr.ServiceRestart || a.Delay != 5*time.Second {
						t.Fatal(a)
					}
				}
				return tc.configure
			}, func() error { removed = true; return tc.rollback })
			if configured != (tc.install == nil) || removed != (tc.configure != nil) {
				t.Fatal("unexpected configure or removal", configured, removed)
			}
			if tc.install == nil && tc.configure == nil && err != nil {
				t.Fatal(err)
			}
			for _, want := range []error{tc.install, tc.configure, tc.rollback} {
				if want != nil && !errors.Is(err, want) {
					t.Fatalf("lost error %v: %v", want, err)
				}
			}
		})
	}
}

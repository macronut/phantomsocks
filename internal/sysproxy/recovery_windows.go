package sysproxy

import (
	"errors"
	"fmt"
	"time"

	"github.com/chai2010/winsvc"
	"golang.org/x/sys/windows/svc/mgr"
)

func installWindowsService(path string, args ...string) error {
	return registerWithRecovery(
		func() error { return winsvc.InstallService(path, serviceName, "", args...) },
		func(actions []mgr.RecoveryAction, reset uint32) error {
			scm, err := mgr.Connect()
			if err != nil {
				return err
			}
			defer scm.Disconnect()
			service, err := scm.OpenService(serviceName)
			if err != nil {
				return err
			}
			defer service.Close()
			return service.SetRecoveryActions(actions, reset)
		},
		func() error { return winsvc.RemoveService(serviceName) },
	)
}

func registerWithRecovery(install func() error, configure func([]mgr.RecoveryAction, uint32) error, rollback func() error) error {
	if err := install(); err != nil {
		return err
	}
	// SCM repeats the final action indefinitely. End with NoAction to cap retries.
	actions := make([]mgr.RecoveryAction, 6)
	for i := range 5 {
		actions[i] = mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: 5 * time.Second}
	}
	actions[5] = mgr.RecoveryAction{Type: mgr.NoAction}
	if err := configure(actions, 3600); err != nil {
		failure := fmt.Errorf("configure Windows service recovery: %w", err)
		if undo := rollback(); undo != nil {
			return errors.Join(failure, fmt.Errorf("remove newly installed service: %w", undo))
		}
		return failure
	}
	return nil
}

package sysproxy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

// Thin helpers over golang.org/x/sys/windows/svc for installing, controlling
// and running phantomsocks as a Windows service.

const serviceControlTimeout = 10 * time.Second

// executablePath returns the absolute path of the running executable.
func executablePath() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		p = resolved
	}
	return filepath.Abs(p)
}

// withService connects to the SCM, opens the named service and calls fn.
func withService(name string, fn func(*mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("open service %s: %w", name, err)
	}
	defer s.Close()
	return fn(s)
}

// createService registers an auto-start service and its event log source.
func createService(exePath, name string, args ...string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(name); err == nil {
		s.Close()
		return fmt.Errorf("service %s already exists", name)
	}
	s, err := m.CreateService(name, exePath, mgr.Config{
		DisplayName: name,
		StartType:   mgr.StartAutomatic,
	}, args...)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := eventlog.InstallAsEventCreate(name, eventlog.Error|eventlog.Warning|eventlog.Info); err != nil {
		failure := fmt.Errorf("install event log source: %w", err)
		if undo := s.Delete(); undo != nil {
			return errors.Join(failure, fmt.Errorf("remove newly created service: %w", undo))
		}
		return failure
	}
	return nil
}

// deleteService marks the service for deletion and removes its event log source.
func deleteService(name string) error {
	if err := withService(name, (*mgr.Service).Delete); err != nil {
		return err
	}
	if err := eventlog.Remove(name); err != nil {
		return fmt.Errorf("remove event log source: %w", err)
	}
	return nil
}

func startService(name string) error {
	return withService(name, func(s *mgr.Service) error {
		if err := s.Start(); err != nil {
			return fmt.Errorf("start service %s: %w", name, err)
		}
		return nil
	})
}

// stopService sends a stop request and waits for the service to stop.
func stopService(name string) error {
	return withService(name, func(s *mgr.Service) error {
		status, err := s.Control(svc.Stop)
		if err != nil {
			return fmt.Errorf("stop service %s: %w", name, err)
		}
		deadline := time.Now().Add(serviceControlTimeout)
		for status.State != svc.Stopped {
			if time.Now().After(deadline) {
				return fmt.Errorf("timeout waiting for service %s to stop", name)
			}
			time.Sleep(300 * time.Millisecond)
			if status, err = s.Query(); err != nil {
				return fmt.Errorf("query service %s: %w", name, err)
			}
		}
		return nil
	})
}

// runService hands control to the SCM until the service is stopped.
func runService(name string, start, stop func()) error {
	elog, err := eventlog.Open(name)
	if err != nil {
		return err
	}
	defer elog.Close()

	elog.Info(1, fmt.Sprintf("starting %s service", name))
	if err := svc.Run(name, &serviceHandler{start: start, stop: stop, elog: elog}); err != nil {
		elog.Error(1, fmt.Sprintf("%s service failed: %v", name, err))
		return err
	}
	elog.Info(1, fmt.Sprintf("%s service stopped", name))
	return nil
}

type serviceHandler struct {
	start, stop func()
	elog        *eventlog.Log
}

func (h *serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}
	go h.start()
	changes <- svc.Status{State: svc.Running, Accepts: accepted}

	for req := range requests {
		switch req.Cmd {
		case svc.Interrogate:
			changes <- req.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			h.stop()
			return false, windows.NO_ERROR
		default:
			h.elog.Warning(1, fmt.Sprintf("unexpected service control request #%d", req.Cmd))
		}
	}
	return false, windows.NO_ERROR
}

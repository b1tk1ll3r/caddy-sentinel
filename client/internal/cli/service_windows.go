//go:build windows

package cli

import (
	"context"
	"log/slog"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"

	"github.com/b1tk1ll3r/caddy-sentinel/client/internal/device"
)

// Event IDs in the Application log (source CaddySentinelDevice).
const (
	eventInfo    = 1
	eventWarning = 2
	eventError   = 3
)

// runWindowsService runs under the service control manager.
func runWindowsService() error {
	el, err := eventlog.Open(serviceName)
	if err != nil {
		el = nil // event source missing: run without event log
	}
	err = svc.Run(serviceName, &winService{elog: el})
	if el != nil {
		if err != nil {
			_ = el.Error(eventError, "Dienst fehlgeschlagen: "+err.Error())
		}
		el.Close()
	}
	return err
}

type winService struct {
	elog *eventlog.Log
}

func (w *winService) emit(level slog.Level, line string) error {
	if w.elog == nil {
		return nil
	}
	switch {
	case level >= slog.LevelError:
		return w.elog.Error(eventError, line)
	case level >= slog.LevelWarn:
		return w.elog.Warning(eventWarning, line)
	default:
		return w.elog.Info(eventInfo, line)
	}
}

// Execute implements svc.Handler.
func (w *winService) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	p := currentPaths()
	cfg, err := loadConfig(p.ConfigFile)
	if err != nil {
		_ = w.emit(slog.LevelError, "Konfiguration: "+err.Error())
		return true, 1 // non-zero exit: recovery restarts the service
	}
	level, _ := device.ParseLevel(cfg.LogLevel)
	log := slog.New(newLineHandler(level, w.emit))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runDaemon(ctx, cfg, runCAPath(p, cfg), log, statusWritePath(p)) }()

	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 10000}
				cancel()
				select {
				case <-done:
				case <-time.After(10 * time.Second):
				}
				return false, 0
			}
		case err := <-done:
			if err != nil {
				return true, 2
			}
			return false, 0
		}
	}
}

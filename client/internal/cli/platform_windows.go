//go:build windows

package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/b1tk1ll3r/caddy-sentinel/client/internal/device"
)

const (
	exeName            = "sentinel-device.exe"
	adminHint          = "Administratorrechte nötig (Eingabeaufforderung bzw. PowerShell »Als Administrator ausführen«)"
	serviceName        = "CaddySentinelDevice"
	serviceDisplayName = "Caddy Sentinel Device"
	serviceDescription = "Meldet dieses Gerät regelmäßig bei Caddy Sentinel, damit dessen IP-Adressen für geschützte Websites freigegeben werden (Geräte-Freigabe)."
	dirName            = "Caddy Sentinel Device"

	// Owner Administrators; protected DACL (no inheritance from
	// ProgramData) with full control for SYSTEM and Administrators only,
	// inherited by everything inside. Equivalent to
	//   icacls <dir> /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F
	// but language independent and without an external program.
	configDirSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
)

func knownFolder(id *windows.KNOWNFOLDERID, env, def string) string {
	if p, err := windows.KnownFolderPath(id, 0); err == nil && p != "" {
		return p
	}
	if v := os.Getenv(env); v != "" {
		return v
	}
	return def
}

func currentPaths() paths {
	data := filepath.Join(knownFolder(windows.FOLDERID_ProgramData, "ProgramData", `C:\ProgramData`), dirName)
	bin := filepath.Join(knownFolder(windows.FOLDERID_ProgramFiles, "ProgramFiles", `C:\Program Files`), dirName)
	return paths{
		ConfigDir:  data,
		ConfigFile: filepath.Join(data, "config.json"),
		CAFile:     filepath.Join(data, "ca.pem"),
		StatusFile: filepath.Join(data, "status.json"),
		BinDir:     bin,
		BinFile:    filepath.Join(bin, exeName),
	}
}

// isAdmin: the process token is elevated (UAC) or – checked separately for
// tokens that do not report elevation – an enabled member of
// Administrators or LocalSystem (software distribution agents).
func isAdmin() bool {
	if windows.GetCurrentProcessToken().IsElevated() {
		return true
	}
	for _, id := range []windows.WELL_KNOWN_SID_TYPE{windows.WinBuiltinAdministratorsSid, windows.WinLocalSystemSid} {
		sid, err := windows.CreateWellKnownSid(id)
		if err != nil {
			continue
		}
		// Token 0: the effective token of the calling thread
		if ok, err := windows.Token(0).IsMember(sid); err == nil && ok {
			return true
		}
	}
	return false
}

func runConfigPath(p paths) string                 { return p.ConfigFile }
func runCAPath(_ paths, cfg *device.Config) string { return cfg.CAFile }
func statusWritePath(p paths) string               { return p.StatusFile }
func scheduleDeleteAtReboot(path string) error {
	return moveFileEx(path, "", windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}
func moveFileEx(from, to string, flags uint32) error {
	f, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	var t *uint16
	if to != "" {
		if t, err = windows.UTF16PtrFromString(to); err != nil {
			return err
		}
	}
	return windows.MoveFileEx(f, t, flags)
}

// prepareConfigDir creates the data directory and restricts it to SYSTEM
// and Administrators (owner reset too, in case someone pre-created it).
func prepareConfigDir(dir string) error {
	if fi, err := os.Lstat(dir); err == nil && fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return errors.New("ist ein Link oder Abzweigungspunkt – bitte entfernen")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(configDirSDDL)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil)
}

// replaceFile renames tmp over dst. A still locked dst (executable not yet
// released) is moved aside – allowed for running executables – and deleted
// at the next reboot.
func replaceFile(tmp, dst string) error {
	var err error
	for range 20 {
		if err = os.Rename(tmp, dst); err == nil {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	old := fmt.Sprintf("%s.old-%d", dst, time.Now().UnixNano())
	if err2 := os.Rename(dst, old); err2 != nil {
		return err
	}
	_ = scheduleDeleteAtReboot(old)
	return os.Rename(tmp, dst)
}

func platformInstall(p paths, _ *device.Config, stdout io.Writer) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("Dienststeuerung: %v", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	exists := err == nil
	if exists {
		defer s.Close()
		// the service may run from the target file: stop it before copying
		if err := stopService(s, 30*time.Second); err != nil {
			return fmt.Errorf("Dienst %s stoppen: %v", serviceName, err)
		}
	}

	copied, err := copyExecutable(p.BinFile)
	if err != nil {
		return fmt.Errorf("Binärdatei nach %s kopieren: %v", p.BinFile, err)
	}
	if copied {
		fmt.Fprintf(stdout, "Binärdatei installiert: %s\n", p.BinFile)
	} else {
		fmt.Fprintf(stdout, "Binärdatei unverändert: %s\n", p.BinFile)
	}

	if exists {
		c, err := s.Config()
		if err != nil {
			return fmt.Errorf("Dienstkonfiguration lesen: %v", err)
		}
		c.ServiceType = windows.SERVICE_WIN32_OWN_PROCESS
		c.BinaryPathName = syscall.EscapeArg(p.BinFile) + " service"
		c.DisplayName = serviceDisplayName
		c.Description = serviceDescription
		c.StartType = mgr.StartAutomatic
		c.DelayedAutoStart = true
		c.ErrorControl = mgr.ErrorNormal
		if err := s.UpdateConfig(c); err != nil {
			return fmt.Errorf("Dienst aktualisieren: %v", err)
		}
	} else {
		s, err = m.CreateService(serviceName, p.BinFile, mgr.Config{
			ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
			DisplayName:      serviceDisplayName,
			Description:      serviceDescription,
			StartType:        mgr.StartAutomatic,
			DelayedAutoStart: true,
			ErrorControl:     mgr.ErrorNormal,
		}, "service")
		if err != nil {
			return fmt.Errorf("Dienst anlegen: %v", err)
		}
		defer s.Close()
	}
	// restart 10 s after a crash or an exit with error code, every time
	restart := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: 10 * time.Second}
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{restart, restart, restart}, 24*60*60); err != nil {
		return fmt.Errorf("Wiederherstellung einrichten: %v", err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("Wiederherstellung einrichten: %v", err)
	}
	if err := installEventSource(); err != nil {
		fmt.Fprintf(stdout, "Warnung: Ereignisquelle %s nicht registriert: %v\n", serviceName, err)
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("Dienst starten: %v", err)
	}
	if err := waitState(s, svc.Running, 20*time.Second); err != nil {
		return fmt.Errorf("Dienst starten: %v", err)
	}
	fmt.Fprintf(stdout, "Dienst %s (%s) eingerichtet und gestartet (Protokoll: Ereignisanzeige › Windows-Protokolle › Anwendung, Quelle %s)\n",
		serviceName, serviceDisplayName, serviceName)
	return nil
}

func installEventSource() error {
	err := eventlog.InstallAsEventCreate(serviceName, eventlog.Error|eventlog.Warning|eventlog.Info)
	if err != nil && strings.Contains(err.Error(), "already exists") {
		return nil
	}
	return err
}

func stopService(s *mgr.Service, timeout time.Duration) error {
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State == svc.Stopped {
		return nil
	}
	if st.State != svc.StopPending {
		if _, err := s.Control(svc.Stop); err != nil {
			if st2, qerr := s.Query(); qerr == nil && st2.State == svc.Stopped {
				return nil
			}
			return err
		}
	}
	return waitState(s, svc.Stopped, timeout)
}

func waitState(s *mgr.Service, want svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		if want == svc.Running && st.State == svc.Stopped {
			return fmt.Errorf("Dienst hat sich sofort wieder beendet (Exit-Code %d/%d) – Ereignisanzeige prüfen", st.Win32ExitCode, st.ServiceSpecificExitCode)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("Zeitüberschreitung (Zustand %d)", st.State)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func platformUninstall(p paths, purge bool, stdout io.Writer) error {
	var errs []error
	if m, err := mgr.Connect(); err != nil {
		errs = append(errs, fmt.Errorf("Dienststeuerung: %v", err))
	} else {
		if s, err := m.OpenService(serviceName); err == nil {
			if err := stopService(s, 30*time.Second); err != nil {
				fmt.Fprintln(stdout, "Warnung: Dienst stoppen:", err)
			}
			if err := s.Delete(); err != nil {
				errs = append(errs, fmt.Errorf("Dienst entfernen: %v", err))
			} else {
				fmt.Fprintf(stdout, "Dienst %s entfernt\n", serviceName)
			}
			s.Close()
		}
		m.Disconnect()
	}
	_ = eventlog.Remove(serviceName)

	// leftovers of earlier updates
	if old, _ := filepath.Glob(p.BinFile + ".old-*"); len(old) > 0 {
		for _, f := range old {
			if os.Remove(f) != nil {
				_ = scheduleDeleteAtReboot(f)
			}
		}
	}
	os.Remove(p.BinFile + ".new")

	if isRunningExecutable(p.BinFile) {
		// a running EXE cannot delete itself: let cmd.exe do it once this
		// process has exited, and fall back to deletion at reboot
		if err := deleteAfterExit(p.BinFile, p.BinDir); err != nil {
			_ = scheduleDeleteAtReboot(p.BinFile)
			fmt.Fprintf(stdout, "Binärdatei wird beim nächsten Neustart entfernt: %s\n", p.BinFile)
		} else {
			fmt.Fprintf(stdout, "Binärdatei wird nach Programmende entfernt: %s\n", p.BinFile)
		}
	} else {
		var err error
		for range 20 {
			if err = os.Remove(p.BinFile); err == nil || errors.Is(err, fs.ErrNotExist) {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		switch {
		case err == nil:
			fmt.Fprintf(stdout, "Binärdatei entfernt: %s\n", p.BinFile)
		case errors.Is(err, fs.ErrNotExist):
		default:
			_ = scheduleDeleteAtReboot(p.BinFile)
			fmt.Fprintf(stdout, "Binärdatei gesperrt, wird beim nächsten Neustart entfernt: %s\n", p.BinFile)
		}
		_ = os.Remove(p.BinDir) // only if empty
	}

	if purge {
		if err := os.RemoveAll(p.ConfigDir); err != nil {
			errs = append(errs, err)
		} else {
			fmt.Fprintf(stdout, "Konfiguration und Status entfernt: %s\n", p.ConfigDir)
		}
	}
	return errors.Join(errs...)
}

func isRunningExecutable(path string) bool {
	self, err := os.Executable()
	if err != nil {
		return false
	}
	a, err1 := os.Stat(self)
	b, err2 := os.Stat(path)
	return err1 == nil && err2 == nil && os.SameFile(a, b)
}

// deleteAfterExit starts a hidden cmd.exe that waits ~2 s (ping) and then
// deletes the executable and its (then empty) directory.
func deleteAfterExit(exe, dir string) error {
	comspec := os.Getenv("ComSpec")
	if comspec == "" {
		comspec = filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	}
	cmd := exec.Command(comspec)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:       fmt.Sprintf(`"%s" /d /c ping -n 3 127.0.0.1 >nul & del /f /q "%s" & rmdir "%s"`, comspec, exe, dir),
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

func cmdService() error {
	isSvc, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !isSvc {
		return usageErr("»service« wird nur vom Dienststeuerungs-Manager aufgerufen – im Vordergrund: %s run", exeName)
	}
	return runWindowsService()
}

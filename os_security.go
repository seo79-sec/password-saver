package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"password-saver/internal/hello"
	"password-saver/internal/ossec"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

const (
	defaultClipboardClearSeconds = 30
	maxClipboardClearSeconds     = 300
)

var (
	osSecSupported             = ossec.Supported
	osSecSetScreenCapture      = ossec.SetScreenCaptureProtection
	osSecCopySecretToClipboard = ossec.CopySecretToClipboard
	osSecClearClipboardIfMatch = ossec.ClearSecretFromClipboardIfUnchanged
	osSecStartSessionMonitor   = ossec.StartSessionLockMonitor
	osSecStartSystemTray       = ossec.StartSystemTray
	osSecEmitLockedEvent       = emitOSLockedEvent
	osSecWindowShow            = wailsWindowShow
	osSecWindowHide            = wailsWindowHide
	osSecWindowMinimise        = wailsWindowMinimise
	osSecAppQuit               = wailsAppQuit

	errOSSecurityUnsupported = errors.New("защита уровня ОС доступна только на Windows")
	errClipboardEmpty        = errors.New("нельзя скопировать пустое значение")
	errClipboardTimeout      = errors.New("некорректный тайм-аут очистки буфера обмена")
)

// OSSecurityStatus describes OS-level security controls active for the desktop
// window and clipboard. All fields are non-secret configuration flags.
type OSSecurityStatus struct {
	Supported              bool `json:"supported"`
	ScreenCaptureProtected bool `json:"screenCaptureProtected"`
	LockOnOSLock           bool `json:"lockOnOSLock"`
	SecureClipboardNative  bool `json:"secureClipboardNative"`
	TrayAvailable          bool `json:"trayAvailable"`
	MinimizeToTray         bool `json:"minimizeToTray"`
	LockOnMinimize         bool `json:"lockOnMinimize"`
}

func emitOSLockedEvent(ctx context.Context, reason string) {
	if ctx == nil || ctx.Value("events") == nil {
		return
	}
	wailsruntime.EventsEmit(ctx, "os-locked", reason)
}

func wailsWindowShow(ctx context.Context) {
	if ctx == nil || ctx.Value("events") == nil {
		return
	}
	wailsruntime.WindowUnminimise(ctx)
	wailsruntime.WindowShow(ctx)
}

func wailsWindowHide(ctx context.Context) {
	if ctx == nil || ctx.Value("events") == nil {
		return
	}
	wailsruntime.WindowHide(ctx)
}

func wailsWindowMinimise(ctx context.Context) {
	if ctx == nil || ctx.Value("events") == nil {
		return
	}
	wailsruntime.WindowMinimise(ctx)
}

func wailsAppQuit(ctx context.Context) {
	if ctx == nil || ctx.Value("events") == nil {
		return
	}
	wailsruntime.Quit(ctx)
}

// GetOSSecurityStatus returns current Windows OS hardening settings.
func (a *App) GetOSSecurityStatus() OSSecurityStatus {
	a.mu.RLock()
	defer a.mu.RUnlock()
	supported := osSecSupported()
	return OSSecurityStatus{
		Supported:              supported,
		ScreenCaptureProtected: supported && a.screenCaptureProtected,
		LockOnOSLock:           supported && a.lockOnOSLock,
		SecureClipboardNative:  supported,
		TrayAvailable:          supported && a.trayActive,
		MinimizeToTray:         supported && a.trayActive && a.minimizeToTray,
		LockOnMinimize:         supported && a.lockOnMinimize,
	}
}

// SetScreenCaptureProtection enables or disables Windows screen-capture
// exclusion (WDA_EXCLUDEFROMCAPTURE) on the main PasswordSaver window.
func (a *App) SetScreenCaptureProtection(enabled bool) (OSSecurityStatus, error) {
	if !osSecSupported() {
		return a.GetOSSecurityStatus(), errOSSecurityUnsupported
	}
	a.mu.Lock()
	if a.stopScreenProtectRetry != nil {
		a.stopScreenProtectRetry()
		a.stopScreenProtectRetry = nil
	}
	a.mu.Unlock()

	if err := osSecSetScreenCapture(hello.WindowClass, enabled); err != nil {
		if errors.Is(err, ossec.ErrUnsupported) {
			return a.GetOSSecurityStatus(), errOSSecurityUnsupported
		}
		return a.GetOSSecurityStatus(), err
	}

	a.mu.Lock()
	a.screenCaptureProtected = enabled
	a.mu.Unlock()
	return a.GetOSSecurityStatus(), nil
}

// SetLockOnOSLock toggles automatic vault locking on Windows session lock,
// console/RDP disconnect, or system sleep/hibernation.
func (a *App) SetLockOnOSLock(enabled bool) (OSSecurityStatus, error) {
	if !osSecSupported() {
		return a.GetOSSecurityStatus(), errOSSecurityUnsupported
	}
	a.mu.Lock()
	a.lockOnOSLock = enabled
	a.mu.Unlock()
	return a.GetOSSecurityStatus(), nil
}

// SetMinimizeToTray toggles hiding PasswordSaver to the Windows notification
// area instead of keeping it on the taskbar or exiting on window close.
func (a *App) SetMinimizeToTray(enabled bool) (OSSecurityStatus, error) {
	if !osSecSupported() {
		return a.GetOSSecurityStatus(), errOSSecurityUnsupported
	}
	a.mu.Lock()
	if enabled && !a.trayActive {
		a.mu.Unlock()
		return a.GetOSSecurityStatus(), ossec.ErrTrayUnavailable
	}
	a.minimizeToTray = enabled
	a.mu.Unlock()
	return a.GetOSSecurityStatus(), nil
}

// SetLockOnMinimize toggles automatic vault locking whenever the main window is
// minimized or hidden to the system tray.
func (a *App) SetLockOnMinimize(enabled bool) (OSSecurityStatus, error) {
	if !osSecSupported() {
		return a.GetOSSecurityStatus(), errOSSecurityUnsupported
	}
	a.mu.Lock()
	a.lockOnMinimize = enabled
	a.mu.Unlock()
	return a.GetOSSecurityStatus(), nil
}

// HandleWindowMinimise is invoked by the custom Windows titlebar minimize
// button. It locks the vault if LockOnMinimize is enabled and hides to the
// system tray when MinimizeToTray is active.
func (a *App) HandleWindowMinimise() {
	a.mu.Lock()
	ctx := a.ctx
	lockOnMin := a.lockOnMinimize
	hideToTray := a.minimizeToTray && a.trayActive
	wasOpen := a.cm != nil || a.v2Session != nil || a.vault != nil
	if lockOnMin {
		a.logoutLocked()
	}
	a.mu.Unlock()

	if lockOnMin && wasOpen {
		osSecEmitLockedEvent(ctx, "minimize")
	}
	if hideToTray {
		osSecWindowHide(ctx)
		return
	}
	osSecWindowMinimise(ctx)
}

// QuitApp explicitly exits the application even when MinimizeToTray is enabled.
func (a *App) QuitApp() {
	a.mu.Lock()
	ctx := a.ctx
	a.quitting = true
	a.logoutLocked()
	a.mu.Unlock()
	osSecAppQuit(ctx)
}

func (a *App) handleBeforeClose() bool {
	a.mu.Lock()
	ctx := a.ctx
	hideToTray := !a.quitting && a.minimizeToTray && a.trayActive
	lockOnMin := a.lockOnMinimize
	wasOpen := a.cm != nil || a.v2Session != nil || a.vault != nil
	if hideToTray {
		if lockOnMin {
			a.logoutLocked()
		}
		a.mu.Unlock()
		if lockOnMin && wasOpen {
			osSecEmitLockedEvent(ctx, "minimize")
		}
		osSecWindowHide(ctx)
		return true
	}
	a.logoutLocked()
	a.mu.Unlock()
	return false
}

func (a *App) restoreFromTray() {
	a.mu.RLock()
	ctx := a.ctx
	a.mu.RUnlock()
	osSecWindowShow(ctx)
}

func (a *App) lockFromTray() {
	a.mu.Lock()
	ctx := a.ctx
	wasOpen := a.cm != nil || a.v2Session != nil || a.vault != nil
	a.logoutLocked()
	a.mu.Unlock()
	if wasOpen {
		osSecEmitLockedEvent(ctx, "tray")
	}
}

// CopySecretToClipboard writes a secret to the Windows clipboard with
// clipboard-history and cloud-sync exclusion markers, and schedules automatic
// removal after clearAfterSeconds if the clipboard still contains the secret.
func (a *App) CopySecretToClipboard(value string, clearAfterSeconds int) error {
	a.mu.RLock()
	if a.isLockedLocked() {
		a.mu.RUnlock()
		return errors.New("хранилище заблокировано")
	}
	lockGen := a.authLockGeneration
	a.mu.RUnlock()
	return a.copySecretForGeneration(value, clearAfterSeconds, lockGen)
}

// copySecretForGeneration serializes clipboard writes against clearTrackedClipboard
// and verifies sessionLockSeq before AND after writing so a concurrent lock/logout
// can never leave a secret in the clipboard after the vault closes.
func (a *App) copySecretForGeneration(value string, clearAfterSeconds int, expectedLockGen uint64) error {
	if value == "" {
		return errClipboardEmpty
	}
	if clearAfterSeconds < 0 {
		return errClipboardTimeout
	}
	if clearAfterSeconds == 0 {
		clearAfterSeconds = defaultClipboardClearSeconds
	}
	if clearAfterSeconds > maxClipboardClearSeconds {
		clearAfterSeconds = maxClipboardClearSeconds
	}

	a.clipboardMu.Lock()
	defer a.clipboardMu.Unlock()

	if a.sessionLockSeq.Load() != expectedLockGen {
		return errors.New("хранилище заблокировано")
	}
	if err := osSecCopySecretToClipboard(value); err != nil {
		if errors.Is(err, ossec.ErrUnsupported) {
			return errOSSecurityUnsupported
		}
		return err
	}
	if a.sessionLockSeq.Load() != expectedLockGen {
		_, _ = osSecClearClipboardIfMatch(value)
		return errors.New("хранилище заблокировано")
	}

	if a.clipboardClearTimer != nil {
		a.clipboardClearTimer.Stop()
		a.clipboardClearTimer = nil
	}
	a.clipboardGeneration++
	gen := a.clipboardGeneration
	a.lastCopiedSecret = value
	a.clipboardClearTimer = time.AfterFunc(time.Duration(clearAfterSeconds)*time.Second, func() {
		a.clearTrackedClipboardIfGeneration(gen)
	})
	return nil
}

func (a *App) clearTrackedClipboard() {
	a.clipboardMu.Lock()
	defer a.clipboardMu.Unlock()
	if a.clipboardClearTimer != nil {
		a.clipboardClearTimer.Stop()
		a.clipboardClearTimer = nil
	}
	a.clipboardGeneration++
	secret := a.lastCopiedSecret
	a.lastCopiedSecret = ""

	if secret != "" {
		_, _ = osSecClearClipboardIfMatch(secret)
	}
}

func (a *App) clearTrackedClipboardIfGeneration(gen uint64) {
	a.clipboardMu.Lock()
	defer a.clipboardMu.Unlock()
	if a.clipboardGeneration != gen {
		return
	}
	a.clipboardClearTimer = nil
	secret := a.lastCopiedSecret
	a.lastCopiedSecret = ""

	if secret != "" {
		_, _ = osSecClearClipboardIfMatch(secret)
	}
}

func (a *App) handleOSSessionLockEvent(reason string) {
	a.mu.Lock()
	shouldLock := a.lockOnOSLock
	ctx := a.ctx
	wasOpen := a.cm != nil || a.v2Session != nil || a.vault != nil
	if shouldLock {
		a.logoutLocked()
	}
	a.mu.Unlock()

	if shouldLock && wasOpen {
		osSecEmitLockedEvent(ctx, reason)
	}
}

func (a *App) startOSSecurityLocked() {
	if !osSecSupported() {
		return
	}
	if a.screenCaptureProtected {
		if a.stopScreenProtectRetry != nil {
			a.stopScreenProtectRetry()
			a.stopScreenProtectRetry = nil
		}
		if err := osSecSetScreenCapture(hello.WindowClass, true); errors.Is(err, ossec.ErrWindowNotFound) {
			stopCh := make(chan struct{})
			var once sync.Once
			a.stopScreenProtectRetry = func() {
				once.Do(func() { close(stopCh) })
			}
			go func() {
				ticker := time.NewTicker(100 * time.Millisecond)
				defer ticker.Stop()
				for i := 0; i < 30; i++ {
					select {
					case <-stopCh:
						return
					case <-ticker.C:
						a.mu.RLock()
						enabled := a.screenCaptureProtected
						a.mu.RUnlock()
						if !enabled {
							return
						}
						if err := osSecSetScreenCapture(hello.WindowClass, true); !errors.Is(err, ossec.ErrWindowNotFound) {
							return
						}
					}
				}
			}()
		}
	}
	if a.stopSessionMonitor == nil {
		a.stopSessionMonitor = osSecStartSessionMonitor(func(reason string) {
			a.handleOSSessionLockEvent(reason)
		})
	}
	if a.stopSystemTray == nil {
		if stopTray, err := osSecStartSystemTray("PasswordSaver", ossec.TrayCallbacks{
			OnOpen: func() { a.restoreFromTray() },
			OnLock: func() { a.lockFromTray() },
			OnQuit: func() { a.QuitApp() },
		}); err == nil && stopTray != nil {
			a.stopSystemTray = stopTray
			a.trayActive = true
		} else {
			a.trayActive = false
		}
	}
}

func (a *App) stopOSSecurityLocked() {
	if a.stopScreenProtectRetry != nil {
		a.stopScreenProtectRetry()
		a.stopScreenProtectRetry = nil
	}
	if a.stopSessionMonitor != nil {
		a.stopSessionMonitor()
		a.stopSessionMonitor = nil
	}
	if a.stopSystemTray != nil {
		a.stopSystemTray()
		a.stopSystemTray = nil
		a.trayActive = false
	}
}

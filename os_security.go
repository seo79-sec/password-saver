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
	osSecEmitLockedEvent       = emitOSLockedEvent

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
}

func emitOSLockedEvent(ctx context.Context, reason string) {
	if ctx == nil || ctx.Value("events") == nil {
		return
	}
	wailsruntime.EventsEmit(ctx, "os-locked", reason)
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

// CopySecretToClipboard writes a secret to the Windows clipboard with
// clipboard-history and cloud-sync exclusion markers, and schedules automatic
// removal after clearAfterSeconds if the clipboard still contains the secret.
func (a *App) CopySecretToClipboard(value string, clearAfterSeconds int) error {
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
	if err := osSecCopySecretToClipboard(value); err != nil {
		if errors.Is(err, ossec.ErrUnsupported) {
			return errOSSecurityUnsupported
		}
		return err
	}

	a.clipboardMu.Lock()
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
	a.clipboardMu.Unlock()
	return nil
}

func (a *App) clearTrackedClipboard() {
	a.clipboardMu.Lock()
	if a.clipboardClearTimer != nil {
		a.clipboardClearTimer.Stop()
		a.clipboardClearTimer = nil
	}
	a.clipboardGeneration++
	secret := a.lastCopiedSecret
	a.lastCopiedSecret = ""
	a.clipboardMu.Unlock()

	if secret != "" {
		_, _ = osSecClearClipboardIfMatch(secret)
	}
}

func (a *App) clearTrackedClipboardIfGeneration(gen uint64) {
	a.clipboardMu.Lock()
	if a.clipboardGeneration != gen {
		a.clipboardMu.Unlock()
		return
	}
	a.clipboardClearTimer = nil
	secret := a.lastCopiedSecret
	a.lastCopiedSecret = ""
	a.clipboardMu.Unlock()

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
}

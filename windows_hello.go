package main

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/pquerna/otp/totp"
	"password-saver/internal/hello"
)

type helloPlatform struct {
	check  func(context.Context) error
	verify func(context.Context, string) error
	device func() (string, error)
}

var systemHello = helloPlatform{hello.Check, hello.Verify, hello.Device}
var errHelloExpired = errors.New("Запрос Windows Hello завершён. Откройте действие ещё раз")

type WindowsHelloStatus struct {
	Available bool   `json:"available"`
	Enabled   bool   `json:"enabled"`
	Message   string `json:"message"`
}

const helloEnable = "enable"
const helloDeleteHint = "delete-hint"

type helloRequest struct {
	token, action, device string
	session               *v2VaultSession
	folder                os.FileInfo
	revision              passwordChangeRevision
	hint                  masterHintRecord
	started, verified     bool
	ctx                   context.Context
	cancel                context.CancelFunc
}

func (a *App) clearHelloLocked() {
	if a.pendingHello != nil {
		a.pendingHello.cancel()
		a.pendingHello = nil
	}
}

func (a *App) helloDirectoryLocked() (string, error) {
	if a.idleTimeout > 0 && time.Since(a.lastActivity) >= a.idleTimeout {
		a.logoutLocked()
	}
	if a.vault == nil || a.isLockedLocked() {
		return "", errMasterHintLocked
	}
	if a.v2Session == nil || a.v2Session.isClosed() || a.deviceWorkspaceExistsLocked() {
		return "", errors.New("Для подтверждений Windows Hello откройте локальное хранилище v2")
	}
	return a.activeSessionDirectoryLocked()
}

func (a *App) GetWindowsHelloStatus() WindowsHelloStatus {
	a.mu.Lock()
	if _, err := a.helloDirectoryLocked(); err != nil {
		a.mu.Unlock()
		return WindowsHelloStatus{Message: err.Error()}
	}
	device, deviceErr := a.hello.device()
	enabled := deviceErr == nil && device != "" && a.vault.HelloConfirmationDevice == device
	a.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	status := WindowsHelloStatus{Enabled: enabled}
	if err := a.hello.check(ctx); err != nil {
		status.Message = err.Error()
		return status
	}
	if deviceErr != nil || device == "" {
		status.Message = "Не удалось определить профиль Windows"
		return status
	}
	status.Available = true
	status.Message = "Windows Hello доступен. Windows предложит настроенный PIN-код, лицо или отпечаток."
	return status
}

func (a *App) DisableWindowsHello() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.helloDirectoryLocked(); err != nil {
		return err
	}
	a.clearHelloLocked()
	return a.updateVault(func(v *Vault) { v.HelloConfirmationDevice = "" })
}

// Begin authenticates enrollment, or binds deletion to the exact hint being shown.
// The returned id only identifies an in-flight request. It cannot authorize a commit.
func (a *App) BeginWindowsHello(action, password, code string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	dir, err := a.helloDirectoryLocked()
	if err != nil {
		return "", err
	}
	if a.pendingHello != nil && a.pendingHello.ctx.Err() == nil {
		return "", errors.New("Другое подтверждение Windows Hello ещё открыто")
	}
	a.clearHelloLocked()
	device, err := a.hello.device()
	if err != nil || device == "" {
		return "", errors.New("Не удалось определить профиль Windows")
	}
	req := &helloRequest{action: action, session: a.v2Session, device: device}
	switch action {
	case helloEnable:
		if _, err := a.verifyMasterHintAuthLocked(password, code); err != nil {
			return "", err
		}
	case helloDeleteHint:
		if device != a.vault.HelloConfirmationDevice {
			return "", errors.New("Сначала включите подтверждение через Windows Hello")
		}
		if err := a.checkTOTPAttemptsLocked(); err != nil {
			return "", err
		}
		if a.vault.TwoFAEnabled && !totp.Validate(code, a.vault.TwoFASecret) {
			a.recordTOTPFailureLocked()
			return "", errors.New("Неверный код 2FA")
		}
		var ok bool
		req.hint, ok, err = readMasterHintRecord(dir)
		if err != nil {
			return "", err
		}
		if !ok {
			return "", errors.New("Подсказка уже удалена")
		}
	default:
		return "", errors.New("Неизвестное действие Windows Hello")
	}
	req.folder, err = passwordChangeDirectoryInfo(dir)
	if err != nil {
		return "", err
	}
	req.revision = passwordChangeRevision{present: true, digest: a.v2Session.digest}
	if !req.revision.matches(a.v2Session.path) {
		return "", ErrVaultSessionChanged
	}
	req.token, err = newChallengeToken()
	if err != nil {
		return "", err
	}
	req.ctx, req.cancel = context.WithTimeout(context.Background(), challengeLifetime)
	a.pendingHello = req
	return req.token, nil
}

func (a *App) VerifyWindowsHello(token string) error {
	a.mu.Lock()
	req := a.pendingHello
	if req == nil || token != req.token || req.started || req.ctx.Err() != nil {
		a.mu.Unlock()
		return errHelloExpired
	}
	req.started = true
	a.mu.Unlock()
	message := "PasswordSaver — включить Windows Hello для удаления подсказки"
	if req.action == helloDeleteHint {
		message = "PasswordSaver — удалить подсказку к мастер-паролю с экрана входа"
	}
	err := a.hello.verify(req.ctx, message)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pendingHello != req {
		return errHelloExpired
	}
	if err != nil {
		a.clearHelloLocked()
		return err
	}
	if req.ctx.Err() != nil {
		a.clearHelloLocked()
		return errHelloExpired
	}
	req.verified = true
	return nil
}

// Only the still-open initiating view calls Commit after the native prompt returns.
func (a *App) CommitWindowsHello(token string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	req := a.pendingHello
	if req == nil || token != req.token || !req.verified {
		return errHelloExpired
	}
	defer a.clearHelloLocked()
	dir, err := a.helloDirectoryLocked()
	if err != nil {
		return err
	}
	if req.ctx.Err() != nil || req.session != a.v2Session {
		return errHelloExpired
	}
	folder, err := passwordChangeDirectoryInfo(dir)
	if err != nil || !os.SameFile(folder, req.folder) {
		return ErrVaultSessionChanged
	}
	selection, err := ResolveVaultSelection(dir)
	if err != nil || !selection.ActiveV2 || !req.revision.matches(req.session.path) {
		return ErrVaultSessionChanged
	}
	device, err := a.hello.device()
	if err != nil || device != req.device {
		return ErrVaultSessionChanged
	}
	if err := a.checkTOTPAttemptsLocked(); err != nil {
		return err
	}
	if req.action == helloEnable {
		return a.updateVault(func(v *Vault) { v.HelloConfirmationDevice = device })
	}
	if a.vault.HelloConfirmationDevice != device {
		return errHelloExpired
	}
	current, ok, err := readMasterHintRecord(dir)
	if err != nil {
		return err
	}
	if !ok || current != req.hint {
		return errors.New("Подсказка изменилась. Откройте действие ещё раз")
	}
	if err := removeMasterHintRecord(dir); err != nil {
		return err
	}
	a.totpFailures, a.totpBlockedUntil = 0, time.Time{}
	return nil
}

func (a *App) CancelWindowsHello(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pendingHello != nil && token == a.pendingHello.token {
		a.clearHelloLocked()
	}
}

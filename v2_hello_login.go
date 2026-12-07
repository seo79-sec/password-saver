package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	cryptov2 "password-saver/crypto/v2"
	"password-saver/internal/authrecovery"
	"password-saver/internal/hello"
)

var (
	helloLoginWindow         = hello.WindowHandle
	helloLoginAssert         = authrecovery.AssertWindowsHelloPRF
	errHelloLoginUnavailable = errors.New("Вход через Windows Hello недоступен для этого профиля Windows. Войдите мастер-паролем")
)

func isHardwareHello(aaguid string) bool {
	return strings.EqualFold(aaguid, windowsHelloAAGUIDHex) ||
		strings.EqualFold(aaguid, "08987058cadc4b81b6e130de50dcbe96")
}

func helloLoginSlotForDevice(slot *cryptov2.AuthRecoverySlot, currentDevice func() (string, error)) bool {
	if slot == nil || slot.WindowsHelloDevice == "" || !isHardwareHello(slot.AuthenticatorID) || currentDevice == nil {
		return false
	}
	device, err := currentDevice()
	return err == nil && slot.WindowsHelloDevice == device
}

type helloLoginAttempt struct {
	path, profileID, device string
	folder                  os.FileInfo
	revision                passwordChangeRevision
	expires                 time.Time
}

func (request *helloLoginAttempt) check() error {
	if time.Now().After(request.expires) {
		return errHelloExpired
	}
	dir, err := activeVaultStorageDirectory()
	if err != nil || !sameStoragePath(dir, filepath.Dir(request.path)) || deviceWorkspaceOnDisk(dir) {
		return ErrVaultSessionChanged
	}
	folder, err := passwordChangeDirectoryInfo(dir)
	if err != nil || !os.SameFile(folder, request.folder) {
		return ErrVaultSessionChanged
	}
	selection, err := ResolveVaultSelection(dir)
	if err != nil || !selection.ActiveV2 || !request.revision.matches(request.path) {
		return ErrVaultSessionChanged
	}
	return nil
}

// LoginV2WithWindowsHello authenticates the active primary with the previously
// registered platform credential. Login, logout or window close can invalidate
// the request while Windows shows the dialog.
func (a *App) LoginV2WithWindowsHello() (bool, error) {
	a.mu.Lock()
	if !a.isLockedLocked() || a.cm != nil || a.v2Session != nil || a.helloLogin != nil {
		a.mu.Unlock()
		return false, errHelloLoginUnavailable
	}
	if err := a.checkTOTPAttemptsLocked(); err != nil {
		a.mu.Unlock()
		return false, err
	}
	a.logoutLocked()
	dir, err := activeVaultStorageDirectory()
	if err != nil {
		a.mu.Unlock()
		return false, err
	}
	engine, err := a.v2EngineLocked()
	if err != nil {
		a.mu.Unlock()
		return false, err
	}
	path := vaultPaths(dir).v2
	data, err := readV2File(path)
	if err != nil {
		a.mu.Unlock()
		return false, errHelloLoginUnavailable
	}
	slot, err := engine.InspectAuthRecoverySlot(data)
	if err != nil || !helloLoginSlotForDevice(slot, a.hello.device) {
		a.mu.Unlock()
		return false, errHelloLoginUnavailable
	}
	folder, err := passwordChangeDirectoryInfo(dir)
	if err != nil {
		a.mu.Unlock()
		return false, err
	}
	request := &helloLoginAttempt{path: path, profileID: slot.ProfileID, device: slot.WindowsHelloDevice, folder: folder,
		revision: revisionOf(data), expires: time.Now().Add(challengeLifetime)}
	if err := request.check(); err != nil {
		a.mu.Unlock()
		return false, err
	}
	a.helloLogin = request
	a.mu.Unlock()

	defer func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.helloLogin == request && a.v2Session == nil {
			a.helloLogin = nil
		}
	}()
	hwnd, err := helloLoginWindow()
	if err != nil {
		return false, err
	}
	// The engine already validated canonical encodings, sizes and slot format.
	credentialID, _ := base64.RawURLEncoding.DecodeString(slot.CredentialID)
	salt, _ := base64.StdEncoding.DecodeString(slot.PRFSalt)
	prfOutput, err := helloLoginAssert(hwnd, authRecoveryRPID, credentialID, salt)
	defer wipeBytes(prfOutput)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.helloLogin != request {
		return false, errHelloExpired
	}
	if err != nil {
		return false, mapAuthRecoveryError(err)
	}
	if err := request.check(); err != nil {
		return false, err
	}
	if err := a.checkTOTPAttemptsLocked(); err != nil {
		return false, err
	}
	device, err := a.hello.device()
	if err != nil || device != slot.WindowsHelloDevice {
		return false, errHelloLoginUnavailable
	}
	session, plaintext, err := engine.UnlockWithWindowsHello(prfOutput, request.profileID, device, data)
	if err != nil {
		return false, mapAuthRecoveryError(err)
	}
	defer wipeBytes(plaintext)
	var vault Vault
	if err := json.Unmarshal(plaintext, &vault); err != nil || vault.ProfileID != request.profileID {
		session.Close()
		wipeVault(&vault)
		return false, ErrVaultV2Corrupt
	}
	if err := request.check(); err != nil {
		session.Close()
		wipeVault(&vault)
		return false, err
	}
	needsTOTP := a.installV2LoginLocked(&v2VaultSession{crypto: session, engine: engine, path: path, digest: request.revision.digest}, &vault)
	if !needsTOTP {
		a.helloLogin = nil
	}
	return needsTOTP, nil
}

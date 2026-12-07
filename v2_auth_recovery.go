package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	cryptov2 "password-saver/crypto/v2"
	"password-saver/internal/authrecovery"
	"password-saver/internal/hello"
)

const (
	authRecoveryRPID            = "passwordsaver.local"
	authRecoveryUserDisplayName = "PasswordSaver"
	authRecoveryMaxLabelRunes   = 80
	windowsHelloAAGUIDHex       = "9ddd1817af5a4672a2b93e3dd95000a9"
)

var (
	authRecoveryProbe    = authrecovery.ProbeWebAuthn
	authRecoveryRegister = authrecovery.RegisterWebAuthnPRF
	authRecoveryAssert   = authrecovery.AssertWebAuthnPRF

	errAuthRecoveryLocked         = errors.New("разблокируйте хранилище v2 для настройки восстановления с аутентификатором")
	errAuthRecoveryUnavailable    = errors.New("восстановление с аутентификатором не настроено для этого хранилища")
	errAuthRecoveryInvalid        = errors.New("не удалось подтвердить зарегистрированный аутентификатор и контейнер")
	errAuthRecoveryCancelled      = errors.New("подтверждение аутентификатора отменено пользователем")
	errAuthRecoveryPRFUnsupported = errors.New("выбранный аутентификатор не поддерживает WebAuthn PRF")
	errAuthRecoveryDeviceMissing  = errors.New("совместимый аутентификатор не найден или не подключён")
	errAuthRecoveryNotFound       = errors.New("учётная запись аутентификатора не найдена или отозвана на устройстве")
	errAuthRecoveryPlatform       = errors.New("восстановление с WebAuthn PRF недоступно на этой системе")
	errAuthRecoveryLabelInvalid   = errors.New("название аутентификатора содержит недопустимые символы или превышает 80 символов")
)

// AuthRecoveryStatus exposes only non-secret capability and configuration state
// to the frontend. Credential IDs, salts, wrapped keys, and PRF outputs never
// leave Go memory.
type AuthRecoveryStatus struct {
	Available                  bool   `json:"available"`
	PRFApiReady                bool   `json:"prfApiReady"`
	APIVersion                 uint32 `json:"apiVersion"`
	UVPAAvailable              bool   `json:"uvpaAvailable"`
	Configured                 bool   `json:"configured"`
	BackupConfigured           bool   `json:"backupConfigured"`
	BackupLabel                string `json:"backupLabel,omitempty"`
	WindowsHelloRecovery       bool   `json:"windowsHelloRecovery,omitempty"`
	BackupWindowsHelloRecovery bool   `json:"backupWindowsHelloRecovery,omitempty"`
	Label                      string `json:"label,omitempty"`
	Method                     string `json:"method,omitempty"`
	AuthenticatorID            string `json:"authenticatorID,omitempty"`
	WindowsHelloLogin          bool   `json:"windowsHelloLogin,omitempty"`
	V3Blocked                  bool   `json:"v3Blocked,omitempty"`
}

// GetAuthRecoveryStatus returns platform WebAuthn PRF readiness and whether the
// active local v2 container (or its backup) has an attached authenticator slot.
func (a *App) GetAuthRecoveryStatus() AuthRecoveryStatus {
	caps := authRecoveryProbe()
	status := AuthRecoveryStatus{
		Available:     caps.Available,
		PRFApiReady:   caps.PRFApiReady,
		APIVersion:    caps.APIVersion,
		UVPAAvailable: caps.UVPAAvailable,
	}

	location := storageLocationStatus()
	if location.State != "ready" {
		return status
	}
	status.V3Blocked = deviceWorkspaceOnDisk(location.Path)

	a.mu.Lock()
	engine, engineErr := a.v2EngineLocked()
	a.mu.Unlock()
	if engineErr != nil {
		return status
	}

	vaultActivationMu.Lock()
	defer vaultActivationMu.Unlock()
	v2VaultFileMu.Lock()
	defer v2VaultFileMu.Unlock()

	paths := vaultPaths(location.Path)
	selector, err := readVaultSelector(paths.selector)
	if err != nil || validateVaultSelectorRecord(selector) != nil || selector.Mode != selectorActiveV2 {
		return status
	}
	if primary, err := readV2File(paths.v2); err == nil {
		if slot, slotErr := engine.InspectAuthRecoverySlot(primary); slotErr == nil {
			status.Configured = true
			status.Label = slot.Label
			status.Method = slot.Method
			status.AuthenticatorID = slot.AuthenticatorID
			status.WindowsHelloRecovery = caps.UVPAAvailable && isHardwareHello(slot.AuthenticatorID)
			status.WindowsHelloLogin = helloLoginSlotForDevice(slot, a.hello.device)
		}
	}
	if backup, err := readV2File(paths.v2 + ".bak"); err == nil {
		if slot, slotErr := engine.InspectAuthRecoverySlot(backup); slotErr == nil {
			status.BackupConfigured = true
			status.BackupLabel = slot.Label
			status.BackupWindowsHelloRecovery = caps.UVPAAvailable && isHardwareHello(slot.AuthenticatorID)
			if !status.Configured {
				status.Label = slot.Label
				status.Method = slot.Method
				status.AuthenticatorID = slot.AuthenticatorID
			}
		}
	}
	return status
}

func inspectActiveV2AuthRecoverySummary(directory string) (bool, string, bool) {
	engine, err := createDefaultV2Engine()
	if err != nil {
		return false, "", false
	}
	paths := vaultPaths(directory)
	v2VaultFileMu.Lock()
	defer v2VaultFileMu.Unlock()
	if primary, err := readV2File(paths.v2); err == nil {
		if slot, slotErr := engine.InspectAuthRecoverySlot(primary); slotErr == nil {
			return true, slot.Label, !deviceWorkspaceOnDisk(directory) && helloLoginSlotForDevice(slot, hello.Device)
		}
	}
	if backup, err := readV2File(paths.v2 + ".bak"); err == nil {
		if slot, slotErr := engine.InspectAuthRecoverySlot(backup); slotErr == nil {
			return true, slot.Label, false
		}
	}
	return false, "", false
}

// RegisterAuthRecovery registers or replaces a WebAuthn PRF authenticator for
// an unlocked local v2 vault. Fresh master password and valid TOTP (when
// enabled) are mandatory. Existing recovery key / Shamir shares remain valid.
func (a *App) RegisterAuthRecovery(password, code, label string) (AuthRecoveryStatus, error) {
	return a.registerAuthRecovery(password, code, label, false)
}

func (a *App) RegisterWindowsHelloLogin(password, code, label string) (AuthRecoveryStatus, error) {
	return a.registerAuthRecovery(password, code, label, true)
}

func (a *App) registerAuthRecovery(password, code, label string, enableLogin bool) (AuthRecoveryStatus, error) {
	cleanLabel, err := sanitizeAuthRecoveryLabel(label)
	if err != nil {
		return AuthRecoveryStatus{}, err
	}

	// Phase 1: authenticate unlocked session, master password, and TOTP under
	// locks, capture current disk revisions, and prepare registration inputs.
	var (
		sessionRef   *v2VaultSession
		engine       *cryptov2.Engine
		profileID    string
		profileBytes []byte
		prfSalt      []byte
		primaryHash  passwordChangeRevision
		backupHash   passwordChangeRevision
		loginDevice  string
	)

	err = func() error {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.deviceWorkspaceExistsLocked() {
			return errDeviceRekey
		}
		if a.v2Session == nil || a.vault == nil || a.isLockedLocked() {
			return errAuthRecoveryLocked
		}
		if a.idleTimeout > 0 && time.Since(a.lastActivity) >= a.idleTimeout {
			a.logoutLocked()
			return errAuthRecoveryLocked
		}
		if err := a.checkTOTPAttemptsLocked(); err != nil {
			return err
		}

		session := a.v2Session
		if session.isClosed() {
			a.logoutLocked()
			return errAuthRecoveryLocked
		}
		session.mu.Lock()
		defer session.mu.Unlock()
		if session.closed || session.crypto == nil || session.engine == nil {
			return errAuthRecoveryLocked
		}

		vaultActivationMu.Lock()
		defer vaultActivationMu.Unlock()
		v2VaultFileMu.Lock()
		defer v2VaultFileMu.Unlock()

		disk, err := captureRecoveryKeyDisk()
		if err != nil {
			return err
		}
		paths := vaultPaths(disk.directory)
		if !sameStoragePath(session.path, paths.v2) || !disk.primary.hash.present || disk.primary.hash.digest != session.digest {
			return ErrVaultSessionChanged
		}
		plaintext, err := session.engine.Decrypt(password, disk.primary.data)
		if err != nil {
			return mapV2RecoveryError(err)
		}
		defer wipeBytes(plaintext)
		if err := a.authenticateRecoveryPayload(plaintext, code); err != nil {
			return err
		}
		if enableLogin {
			loginDevice, err = a.hello.device()
			if err != nil || loginDevice == "" {
				return errAuthRecoveryPlatform
			}
		}

		var parsed Vault
		if err := json.Unmarshal(plaintext, &parsed); err != nil {
			return ErrVaultV2Corrupt
		}
		defer wipeVault(&parsed)

		if validProfileIDHex(parsed.ProfileID) {
			profileID = parsed.ProfileID
			profileBytes, _ = hex.DecodeString(profileID)
		} else {
			profileBytes = make([]byte, 16)
			if _, err := rand.Read(profileBytes); err != nil {
				return err
			}
			profileID = hex.EncodeToString(profileBytes)
		}

		prfSalt = make([]byte, cryptov2.SaltSize)
		if _, err := rand.Read(prfSalt); err != nil {
			return err
		}

		sessionRef = session
		engine = session.engine
		primaryHash = disk.primary.hash
		backupHash = disk.backup.hash
		return nil
	}()
	if err != nil {
		return AuthRecoveryStatus{}, err
	}

	// Phase 2: run interactive WebAuthn PRF registration WITHOUT holding locks.
	var hwnd uintptr
	var attachment uint32
	if enableLogin {
		hwnd, err = helloLoginWindow()
		if err != nil {
			return AuthRecoveryStatus{}, err
		}
		attachment = 1 // WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM
	}
	reg, err := authRecoveryRegister(hwnd, authRecoveryRPID, authRecoveryUserDisplayName, profileBytes, prfSalt, attachment)
	if err != nil {
		return AuthRecoveryStatus{}, mapAuthRecoveryError(err)
	}
	if reg == nil || len(reg.CredentialID) == 0 || !reg.PRFEnabled {
		return AuthRecoveryStatus{}, errAuthRecoveryPRFUnsupported
	}
	prfOutput := reg.PRFOutput
	defer func() { wipeBytes(prfOutput) }()
	if enableLogin {
		if !isHardwareHello(reg.AAGUIDHex) || reg.UsedTransport != 0x10 || !reg.DeviceBound {
			return AuthRecoveryStatus{}, errHelloLoginUnavailable
		}
		wipeBytes(prfOutput)
		// Check the newly created credential through the same path used at login.
		prfOutput, err = helloLoginAssert(hwnd, authRecoveryRPID, reg.CredentialID, prfSalt)
		if err != nil {
			return AuthRecoveryStatus{}, mapAuthRecoveryError(err)
		}
	} else if len(prfOutput) != cryptov2.DEKSize {
		wipeBytes(prfOutput)
		prfOutput, err = authRecoveryAssert(0, authRecoveryRPID, reg.CredentialID, prfSalt)
		if err != nil {
			return AuthRecoveryStatus{}, mapAuthRecoveryError(err)
		}
	}
	if len(prfOutput) != cryptov2.DEKSize {
		return AuthRecoveryStatus{}, errAuthRecoveryPRFUnsupported
	}
	if cleanLabel == "" {
		if strings.EqualFold(reg.AAGUIDHex, windowsHelloAAGUIDHex) {
			cleanLabel = "Windows Hello"
		} else {
			cleanLabel = "FIDO2 аутентификатор"
		}
	}

	// Phase 3: re-acquire locks, verify state unchanged, wrap DEK into rev 4
	// AuthRecoverySlot, verify both unlock paths, and commit atomically.
	err = func() error {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.deviceWorkspaceExistsLocked() {
			return errDeviceRekey
		}
		if a.v2Session == nil || a.v2Session != sessionRef || a.vault == nil || a.isLockedLocked() {
			return errAuthRecoveryLocked
		}
		if enableLogin {
			device, err := a.hello.device()
			if err != nil || device != loginDevice {
				return ErrVaultSessionChanged
			}
		}
		expired := func() bool {
			return a.idleTimeout > 0 && time.Since(a.lastActivity) >= a.idleTimeout
		}
		if expired() {
			a.logoutLocked()
			return errAuthRecoveryLocked
		}

		var closeSession bool
		defer func() {
			if closeSession {
				a.logoutLocked()
			}
		}()

		session := a.v2Session
		session.mu.Lock()
		defer session.mu.Unlock()
		if session.closed || session.crypto == nil || session.engine != engine {
			closeSession = true
			return errAuthRecoveryLocked
		}

		vaultActivationMu.Lock()
		defer vaultActivationMu.Unlock()
		v2VaultFileMu.Lock()
		defer v2VaultFileMu.Unlock()

		disk, err := captureRecoveryKeyDisk()
		if err != nil {
			return err
		}
		paths := vaultPaths(disk.directory)
		if !sameStoragePath(session.path, paths.v2) ||
			disk.primary.hash != primaryHash ||
			disk.backup.hash != backupHash ||
			disk.primary.hash.digest != session.digest {
			closeSession = true
			return ErrVaultSessionChanged
		}

		plaintext, err := engine.Decrypt(password, disk.primary.data)
		if err != nil {
			return mapV2RecoveryError(err)
		}
		defer wipeBytes(plaintext)

		var parsed Vault
		if err := json.Unmarshal(plaintext, &parsed); err != nil {
			return ErrVaultV2Corrupt
		}
		defer wipeVault(&parsed)
		parsed.ProfileID = profileID
		updatedPlaintext, err := json.Marshal(&parsed)
		if err != nil {
			return err
		}
		defer wipeBytes(updatedPlaintext)

		input := cryptov2.AuthRecoveryInput{
			Method:             cryptov2.AuthRecoveryMethodWebAuthnPRF,
			ProfileID:          profileID,
			AuthenticatorID:    strings.ToLower(reg.AAGUIDHex),
			CredentialID:       reg.CredentialID,
			Label:              cleanLabel,
			PRFSalt:            prfSalt,
			PRFOutput:          prfOutput,
			WindowsHelloDevice: loginDevice,
		}
		replacement, err := engine.SetAuthRecoverySlot(disk.primary.data, password, updatedPlaintext, input)
		if err != nil {
			return mapAuthRecoveryError(err)
		}

		replacementSession, verifiedPass, err := engine.Unlock(password, replacement)
		defer wipeBytes(verifiedPass)
		if err != nil || !bytes.Equal(verifiedPass, updatedPlaintext) {
			replacementSession.Close()
			return ErrVaultV2Corrupt
		}
		defer func() { replacementSession.Close() }()

		verifiedAuth, err := engine.DecryptWithAuthRecovery(prfOutput, profileID, replacement)
		defer wipeBytes(verifiedAuth)
		if err != nil || !bytes.Equal(verifiedAuth, updatedPlaintext) {
			return errAuthRecoveryInvalid
		}

		if err := disk.commit(replacement, func() error {
			if expired() {
				return errAuthRecoveryLocked
			}
			return nil
		}); err != nil {
			closeSession = true
			return err
		}
		session.crypto.Close()
		session.crypto, replacementSession = replacementSession, nil
		session.digest = revisionOf(replacement).digest
		a.vault.ProfileID = profileID
		a.lastActivity = time.Now()
		return nil
	}()
	if err != nil {
		return AuthRecoveryStatus{}, err
	}
	return a.GetAuthRecoveryStatus(), nil
}

// DisableAuthRecovery removes the authenticator recovery slot from an unlocked
// local v2 vault after verifying fresh master password and TOTP. Any existing
// single recovery key or Shamir shares remain valid; when no other recovery
// slot exists, the DEK is rotated.
func (a *App) DisableAuthRecovery(password, code string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.deviceWorkspaceExistsLocked() {
		return errDeviceRekey
	}
	if a.v2Session == nil || a.vault == nil || a.isLockedLocked() {
		return errAuthRecoveryLocked
	}
	expired := func() bool {
		return a.idleTimeout > 0 && time.Since(a.lastActivity) >= a.idleTimeout
	}
	if expired() {
		a.logoutLocked()
		return errAuthRecoveryLocked
	}
	if err := a.checkTOTPAttemptsLocked(); err != nil {
		return err
	}

	var closeSession bool
	defer func() {
		if closeSession {
			a.logoutLocked()
		}
	}()

	session := a.v2Session
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.closed || session.crypto == nil || session.engine == nil {
		closeSession = true
		return errAuthRecoveryLocked
	}
	vaultActivationMu.Lock()
	defer vaultActivationMu.Unlock()
	v2VaultFileMu.Lock()
	defer v2VaultFileMu.Unlock()

	disk, err := captureRecoveryKeyDisk()
	if err != nil {
		return err
	}
	paths := vaultPaths(disk.directory)
	if !sameStoragePath(session.path, paths.v2) || !disk.primary.hash.present || disk.primary.hash.digest != session.digest {
		closeSession = true
		return ErrVaultSessionChanged
	}
	plaintext, err := session.engine.Decrypt(password, disk.primary.data)
	if err != nil {
		return mapV2RecoveryError(err)
	}
	defer wipeBytes(plaintext)
	if err := a.authenticateRecoveryPayload(plaintext, code); err != nil {
		return err
	}
	if expired() {
		closeSession = true
		return errAuthRecoveryLocked
	}
	if !session.crypto.HasAuthRecovery() {
		return errAuthRecoveryUnavailable
	}

	replacement, err := session.engine.RemoveAuthRecoverySlot(disk.primary.data, password)
	if err != nil {
		return mapAuthRecoveryError(err)
	}
	replacementSession, verified, err := session.engine.Unlock(password, replacement)
	defer wipeBytes(verified)
	if err != nil || !bytes.Equal(verified, plaintext) {
		replacementSession.Close()
		return ErrVaultV2Corrupt
	}
	defer func() { replacementSession.Close() }()

	if err := disk.commit(replacement, func() error {
		if expired() {
			return errAuthRecoveryLocked
		}
		return nil
	}); err != nil {
		closeSession = true
		return err
	}
	session.crypto.Close()
	session.crypto, replacementSession = replacementSession, nil
	session.digest = revisionOf(replacement).digest
	return nil
}

// PrepareAuthRecoveryReset confirms the registered WebAuthn PRF authenticator,
// decrypts the selected local v2 container (or explicit .bak backup), verifies
// profile binding and TOTP policy, and prepares a new master-password container
// behind the standard single-use confirmation token. No files are written until
// ConfirmRecoveryKeyReset / ConfirmRecoveryKeyResetWithHint is called.
func (a *App) PrepareAuthRecoveryReset(code, password, confirmation string, fromBackup bool) (string, error) {
	var (
		engine               *cryptov2.Engine
		disk                 recoveryKeyDisk
		targetData           []byte
		slot                 *cryptov2.AuthRecoverySlot
		credID               []byte
		prfSalt              []byte
		primaryValidWithSlot bool
		primarySlotProfileID string
	)

	// Phase 1: validate locked state, password policy, backup eligibility, and
	// read the slot metadata needed for WebAuthn assertion.
	err := func() error {
		a.mu.Lock()
		defer a.mu.Unlock()
		if err := a.requireRecoveryKeyResetLocked(); err != nil {
			return err
		}
		if a.pendingRecoveryKey.token != "" {
			return errRecoveryKeySession
		}
		if !utf8.ValidString(password) || utf8.RuneCountInString(password) < 12 {
			return errPasswordChangeShort
		}
		if password != confirmation {
			return errPasswordChangeMismatch
		}
		var err error
		engine, err = a.v2EngineLocked()
		if err != nil {
			return err
		}

		vaultActivationMu.Lock()
		defer vaultActivationMu.Unlock()
		v2VaultFileMu.Lock()
		defer v2VaultFileMu.Unlock()

		disk, err = captureRecoveryKeyDisk()
		if err != nil {
			return err
		}

		var assertSlot *cryptov2.AuthRecoverySlot
		if fromBackup {
			if disk.primary.data != nil {
				valErr := engine.ValidateContainer(disk.primary.data)
				if valErr != nil {
					if errors.Is(valErr, cryptov2.ErrUnsupportedFormat) ||
						errors.Is(valErr, cryptov2.ErrUnsupportedAlgorithm) ||
						recoveryHeaderIsUnsupported(disk.primary.data) {
						return ErrVaultUnsupportedFormat
					}
					// Corrupt/truncated primary: allow inspecting explicit backup.
				} else {
					primarySlot, slotErr := engine.InspectAuthRecoverySlot(disk.primary.data)
					if slotErr != nil {
						// Valid primary has no authenticator recovery slot: never
						// silently downgrade to an older .bak where an old
						// authenticator might still exist.
						return mapAuthRecoveryError(slotErr)
					}
					primaryValidWithSlot = true
					primarySlotProfileID = primarySlot.ProfileID
					assertSlot = primarySlot
				}
			}
			if !disk.backup.hash.present {
				return errors.New("резервная копия v2 отсутствует")
			}
			targetData = disk.backup.data
			backupSlot, slotErr := engine.InspectAuthRecoverySlot(targetData)
			if slotErr != nil {
				return mapAuthRecoveryError(slotErr)
			}
			slot = backupSlot
			if assertSlot == nil {
				assertSlot = backupSlot
			}
		} else {
			if !disk.primary.hash.present {
				return ErrVaultV2Corrupt
			}
			targetData = disk.primary.data
			primarySlot, slotErr := engine.InspectAuthRecoverySlot(targetData)
			if slotErr != nil {
				return mapAuthRecoveryError(slotErr)
			}
			slot = primarySlot
			assertSlot = primarySlot
		}

		credID, err = base64.RawURLEncoding.Strict().DecodeString(assertSlot.CredentialID)
		if err != nil || len(credID) == 0 {
			return ErrVaultV2Corrupt
		}
		prfSalt, err = base64.StdEncoding.Strict().DecodeString(assertSlot.PRFSalt)
		if err != nil || len(prfSalt) != cryptov2.SaltSize {
			return ErrVaultV2Corrupt
		}
		return nil
	}()
	if err != nil {
		return "", err
	}

	// Phase 2: run interactive WebAuthn PRF assertion WITHOUT holding locks.
	prfOutput, err := authRecoveryAssert(0, authRecoveryRPID, credID, prfSalt)
	if err != nil {
		return "", mapAuthRecoveryError(err)
	}
	defer wipeBytes(prfOutput)
	if len(prfOutput) != cryptov2.DEKSize {
		return "", errAuthRecoveryInvalid
	}

	// Phase 3: re-acquire locks, confirm disk revisions match, enforce backup
	// anti-downgrade, decrypt, verify profile binding and TOTP, and stage the
	// replacement behind the standard single-use confirmation challenge.
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.requireRecoveryKeyResetLocked(); err != nil {
		return "", err
	}
	if a.pendingRecoveryKey.token != "" {
		return "", errRecoveryKeySession
	}

	vaultActivationMu.Lock()
	defer vaultActivationMu.Unlock()
	v2VaultFileMu.Lock()
	defer v2VaultFileMu.Unlock()

	if err := disk.check(disk.primary, disk.backup); err != nil {
		return "", err
	}

	if fromBackup && primaryValidWithSlot {
		primaryPlaintext, primaryErr := engine.DecryptWithAuthRecovery(prfOutput, primarySlotProfileID, disk.primary.data)
		wipeBytes(primaryPlaintext)
		switch {
		case primaryErr == nil:
			return "", errRecoveryKeyUsePrimary
		case errors.Is(primaryErr, cryptov2.ErrAuthRecoveryPayload):
			// Primary wrapper authenticated, payload tag failed: explicit
			// backup repair is permitted.
		default:
			return "", mapAuthRecoveryError(primaryErr)
		}
	}

	plaintext, err := engine.DecryptWithAuthRecovery(prfOutput, slot.ProfileID, targetData)
	if err != nil {
		return "", mapAuthRecoveryError(err)
	}
	defer wipeBytes(plaintext)

	// Verify decrypted Vault payload is explicitly bound to this profile ID.
	var parsed Vault
	if err := json.Unmarshal(plaintext, &parsed); err != nil {
		return "", ErrVaultV2Corrupt
	}
	profileMatches := validProfileIDHex(parsed.ProfileID) &&
		subtle.ConstantTimeCompare([]byte(parsed.ProfileID), []byte(slot.ProfileID)) == 1
	wipeVault(&parsed)
	if !profileMatches {
		return "", errAuthRecoveryInvalid
	}

	// Enforce TOTP policy explicitly after decryption (6-digit TOTP is never
	// used as a decryption key and cannot reset the vault alone).
	if err := a.authenticateRecoveryPayload(plaintext, code); err != nil {
		return "", err
	}

	replacement, err := engine.Encrypt(password, plaintext)
	if err != nil {
		return "", err
	}
	verified, err := engine.Decrypt(password, replacement)
	defer wipeBytes(verified)
	if err != nil || !bytes.Equal(verified, plaintext) {
		return "", ErrVaultV2Corrupt
	}

	token, err := newChallengeToken()
	if err != nil {
		return "", err
	}
	expires := time.Now().Add(recoveryChallengeLifetime)
	a.pendingRecoveryKey = recoveryKeyResetChallenge{
		token:       token,
		expires:     expires,
		disk:        disk,
		replacement: replacement,
	}
	a.pendingRecoveryKey.timer = time.AfterFunc(time.Until(expires), func() {
		a.CancelRecoveryKeyReset(token)
	})
	return token, nil
}

func mapAuthRecoveryError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, authrecovery.ErrUserCancelled):
		return errAuthRecoveryCancelled
	case errors.Is(err, authrecovery.ErrPRFNotSupported):
		return errAuthRecoveryPRFUnsupported
	case errors.Is(err, authrecovery.ErrDeviceUnavailable):
		return errAuthRecoveryDeviceMissing
	case errors.Is(err, authrecovery.ErrCredentialNotFound):
		return errAuthRecoveryNotFound
	case errors.Is(err, authrecovery.ErrPlatformUnsupported):
		return errAuthRecoveryPlatform
	case errors.Is(err, cryptov2.ErrAuthRecoveryUnavailable):
		return errAuthRecoveryUnavailable
	case errors.Is(err, cryptov2.ErrAuthRecoveryInvalid),
		errors.Is(err, cryptov2.ErrAuthRecoveryPayload),
		errors.Is(err, authrecovery.ErrAuthRecoveryInvalid):
		return errAuthRecoveryInvalid
	default:
		return mapV2RecoveryError(err)
	}
}

func sanitizeAuthRecoveryLabel(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if !utf8.ValidString(trimmed) || utf8.RuneCountInString(trimmed) > authRecoveryMaxLabelRunes {
		return "", errAuthRecoveryLabelInvalid
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			return "", errAuthRecoveryLabelInvalid
		}
	}
	return trimmed, nil
}

func validProfileIDHex(value string) bool {
	if len(value) != 32 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

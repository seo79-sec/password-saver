package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	cryptov2 "password-saver/crypto/v2"
	"password-saver/internal/authrecovery"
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
	Available        bool   `json:"available"`
	PRFApiReady      bool   `json:"prfApiReady"`
	APIVersion       uint32 `json:"apiVersion"`
	UVPAAvailable    bool   `json:"uvpaAvailable"`
	Configured       bool   `json:"configured"`
	BackupConfigured bool   `json:"backupConfigured"`
	Label            string `json:"label,omitempty"`
	Method           string `json:"method,omitempty"`
	AuthenticatorID  string `json:"authenticatorID,omitempty"`
	V3Blocked        bool   `json:"v3Blocked,omitempty"`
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
	if slot, ok := inspectV3AuthRecoverySlot(location.Path, engine); ok && slot != nil {
		status.Configured = true
		status.Label = slot.Label
		status.Method = slot.Method
		status.AuthenticatorID = slot.AuthenticatorID
	}
	if backup, err := readV2File(paths.v2 + ".bak"); err == nil {
		if slot, slotErr := engine.InspectAuthRecoverySlot(backup); slotErr == nil {
			status.BackupConfigured = true
			if !status.Configured && !status.V3Blocked {
				status.Label = slot.Label
				status.Method = slot.Method
				status.AuthenticatorID = slot.AuthenticatorID
			}
		}
	}
	return status
}

func inspectActiveV2AuthRecoverySummary(directory string) (bool, string) {
	engine, err := createDefaultV2Engine()
	if err != nil {
		return false, ""
	}
	paths := vaultPaths(directory)
	v2VaultFileMu.Lock()
	defer v2VaultFileMu.Unlock()
	if slot, ok := inspectV3AuthRecoverySlot(directory, engine); ok && slot != nil {
		return true, slot.Label
	}
	if !deviceWorkspaceOnDisk(directory) {
		if backup, err := readV2File(paths.v2 + ".bak"); err == nil {
			if slot, slotErr := engine.InspectAuthRecoverySlot(backup); slotErr == nil {
				return true, slot.Label
			}
		}
	}
	return false, ""
}

// RegisterAuthRecovery registers or replaces a WebAuthn PRF authenticator for
// an unlocked local v2 vault. Fresh master password and valid TOTP (when
// enabled) are mandatory. Existing recovery key / Shamir shares remain valid.
func (a *App) RegisterAuthRecovery(password, code, label string) (AuthRecoveryStatus, error) {
	cleanLabel, err := sanitizeAuthRecoveryLabel(label)
	if err != nil {
		return AuthRecoveryStatus{}, err
	}

	a.mu.Lock()
	isV3 := a.deviceWorkspaceExistsLocked()
	a.mu.Unlock()
	if isV3 {
		return a.registerV3AuthRecovery(password, code, cleanLabel)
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
		// Refresh idle deadline before opening the interactive OS WebAuthn prompt.
		a.lastActivity = time.Now()
		a.armIdleTimerLocked()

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
	reg, err := authRecoveryRegister(0, authRecoveryRPID, authRecoveryUserDisplayName, profileBytes, prfSalt, 0)
	if err != nil {
		return AuthRecoveryStatus{}, mapAuthRecoveryError(err)
	}
	if reg == nil || len(reg.CredentialID) == 0 || !reg.PRFEnabled {
		return AuthRecoveryStatus{}, errAuthRecoveryPRFUnsupported
	}
	prfOutput := reg.PRFOutput
	if len(prfOutput) != cryptov2.DEKSize {
		wipeBytes(prfOutput)
		prfOutput, err = authRecoveryAssert(0, authRecoveryRPID, reg.CredentialID, prfSalt)
		if err != nil {
			return AuthRecoveryStatus{}, mapAuthRecoveryError(err)
		}
	}
	defer wipeBytes(prfOutput)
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
			Method:          cryptov2.AuthRecoveryMethodWebAuthnPRF,
			ProfileID:       profileID,
			AuthenticatorID: strings.ToLower(reg.AAGUIDHex),
			CredentialID:    reg.CredentialID,
			Label:           cleanLabel,
			PRFSalt:         prfSalt,
			PRFOutput:       prfOutput,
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
		a.armIdleTimerLocked()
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
		return a.disableV3AuthRecoveryLocked(password, code)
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
	a.lastActivity = time.Now()
	a.armIdleTimerLocked()
	return nil
}

// PrepareAuthRecoveryReset confirms the registered WebAuthn PRF authenticator,
// decrypts the selected local v2 container (or explicit .bak backup), verifies
// profile binding and TOTP policy, and prepares a new master-password container
// behind the standard single-use confirmation token. No files are written until
// ConfirmRecoveryKeyReset / ConfirmRecoveryKeyResetWithHint is called.
func (a *App) PrepareAuthRecoveryReset(code, password, confirmation string, fromBackup bool) (string, error) {
	if !fromBackup {
		if dir, err := activeVaultStorageDirectory(); err == nil && deviceWorkspaceOnDisk(dir) {
			return a.prepareV3AuthRecoveryReset(code, password, confirmation)
		}
	}
	var (
		engine               *cryptov2.Engine
		disk                 recoveryKeyDisk
		targetData           []byte
		slot                 *cryptov2.AuthRecoverySlot
		credID               []byte
		prfSalt              []byte
		primaryValidWithSlot bool
		primarySlotProfileID string
		attemptGeneration    uint64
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
		attemptGeneration = a.authLockGeneration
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
	if a.authLockGeneration != attemptGeneration {
		return "", errAuthRecoveryCancelled
	}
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

	// Enforce TOTP (or single-use 2FA backup code) explicitly after decryption.
	// 6-digit TOTP is never used as a decryption key and cannot reset the vault alone.
	updatedPlaintext, err := a.authenticateRecoveryPayloadForReset(plaintext, code)
	if err != nil {
		return "", err
	}
	defer wipeBytes(updatedPlaintext)

	replacement, err := engine.Encrypt(password, updatedPlaintext)
	if err != nil {
		return "", err
	}
	verified, err := engine.Decrypt(password, replacement)
	defer wipeBytes(verified)
	if err != nil || !bytes.Equal(verified, updatedPlaintext) {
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

// LoginV2WithAuth unlocks an active local v2 container using a previously
// registered WebAuthn PRF authenticator (e.g. Windows Hello or FIDO2 security
// key). The master password is not required for daily unlock, and the opaque
// session retains only the DEK.
//
// If 2FA (TOTP) is enabled on the vault, LoginV2WithAuth returns (true, nil)
// and keeps the session locked until Verify2FA succeeds — Windows Hello never
// bypasses 2FA. Blocked when a v3 synced workspace is present on disk.
func (a *App) LoginV2WithAuth() (bool, error) {
	if dir, err := activeVaultStorageDirectory(); err == nil && deviceWorkspaceOnDisk(dir) {
		return a.loginV3WithAuth(dir)
	}
	var (
		engine            *cryptov2.Engine
		directory         string
		primaryPath       string
		primaryHash       [sha256.Size]byte
		slot              *cryptov2.AuthRecoverySlot
		credID            []byte
		prfSalt           []byte
		attemptGeneration uint64
	)

	// Phase 1: check rate limit, resolve active v2 storage, verify no v3
	// workspace is present, and inspect AuthRecoverySlot metadata under locks.
	err := func() error {
		a.mu.Lock()
		defer a.mu.Unlock()
		if err := a.checkTOTPAttemptsLocked(); err != nil {
			return err
		}
		a.logoutLocked()
		attemptGeneration = a.authLockGeneration

		var err error
		directory, err = activeVaultStorageDirectory()
		if err != nil {
			return err
		}
		if deviceWorkspaceOnDisk(directory) {
			return errDeviceRekey
		}
		engine, err = a.v2EngineLocked()
		if err != nil {
			return err
		}

		vaultActivationMu.Lock()
		defer vaultActivationMu.Unlock()
		v2VaultFileMu.Lock()
		defer v2VaultFileMu.Unlock()

		selection, err := resolveVaultSelectionLocked(directory)
		if err != nil {
			return err
		}
		if !selection.ActiveV2 {
			return ErrVaultV2NotActive
		}
		paths := vaultPaths(directory)
		primaryPath, err = filepath.Abs(paths.v2)
		if err != nil {
			return err
		}
		serialized, err := readV2File(primaryPath)
		if err != nil {
			return ErrVaultV2Corrupt
		}
		primaryHash = sha256.Sum256(serialized)

		inspected, slotErr := engine.InspectAuthRecoverySlot(serialized)
		if slotErr != nil {
			return mapAuthRecoveryError(slotErr)
		}
		slot = inspected

		credID, err = base64.RawURLEncoding.Strict().DecodeString(slot.CredentialID)
		if err != nil || len(credID) == 0 {
			return ErrVaultV2Corrupt
		}
		prfSalt, err = base64.StdEncoding.Strict().DecodeString(slot.PRFSalt)
		if err != nil || len(prfSalt) != cryptov2.SaltSize {
			return ErrVaultV2Corrupt
		}
		return nil
	}()
	if err != nil {
		return false, err
	}

	// Phase 2: run interactive WebAuthn PRF assertion WITHOUT holding locks.
	prfOutput, err := authRecoveryAssert(0, authRecoveryRPID, credID, prfSalt)
	if err != nil {
		return false, mapAuthRecoveryError(err)
	}
	defer wipeBytes(prfOutput)
	if len(prfOutput) != cryptov2.DEKSize {
		return false, errAuthRecoveryInvalid
	}

	// Phase 3: re-acquire locks, confirm no lock/logout/login superseded this
	// interactive attempt, confirm container revision unchanged, unwrap DEK into
	// an opaque Session, verify ProfileID binding, and install session.
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.authLockGeneration != attemptGeneration {
		return false, errAuthRecoveryCancelled
	}
	if err := a.checkTOTPAttemptsLocked(); err != nil {
		return false, err
	}
	a.logoutLocked()

	currentDir, err := activeVaultStorageDirectory()
	if err != nil {
		return false, err
	}
	if !sameStoragePath(currentDir, directory) {
		return false, ErrVaultSessionChanged
	}
	if deviceWorkspaceOnDisk(currentDir) {
		return false, errDeviceRekey
	}

	vaultActivationMu.Lock()
	v2VaultFileMu.Lock()
	selection, selErr := resolveVaultSelectionLocked(currentDir)
	if selErr != nil || !selection.ActiveV2 {
		v2VaultFileMu.Unlock()
		vaultActivationMu.Unlock()
		if selErr != nil {
			return false, selErr
		}
		return false, ErrVaultV2NotActive
	}
	current, readErr := readV2File(primaryPath)
	if readErr != nil {
		v2VaultFileMu.Unlock()
		vaultActivationMu.Unlock()
		return false, ErrVaultSessionChanged
	}
	if sha256.Sum256(current) != primaryHash {
		v2VaultFileMu.Unlock()
		vaultActivationMu.Unlock()
		return false, ErrVaultSessionChanged
	}
	cryptoSession, plaintext, unlockErr := engine.UnlockWithAuthRecovery(prfOutput, slot.ProfileID, current)
	v2VaultFileMu.Unlock()
	vaultActivationMu.Unlock()
	if unlockErr != nil {
		return false, mapAuthRecoveryError(unlockErr)
	}
	defer wipeBytes(plaintext)

	var vault Vault
	if err := json.Unmarshal(plaintext, &vault); err != nil {
		cryptoSession.Close()
		return false, ErrVaultV2Corrupt
	}
	if !validProfileIDHex(vault.ProfileID) ||
		subtle.ConstantTimeCompare([]byte(vault.ProfileID), []byte(slot.ProfileID)) != 1 {
		cryptoSession.Close()
		wipeVault(&vault)
		return false, errAuthRecoveryInvalid
	}
	if err := ensureV2FileUnchanged(primaryPath, current); err != nil {
		cryptoSession.Close()
		wipeVault(&vault)
		return false, ErrVaultSessionChanged
	}

	a.cm = nil
	a.v2Session = &v2VaultSession{
		crypto: cryptoSession,
		engine: engine,
		path:   primaryPath,
		digest: primaryHash,
	}
	a.vault = &vault
	needsTOTP := vault.TwoFAEnabled
	a.twoFAVerified = !needsTOTP
	if !needsTOTP {
		a.totpFailures = 0
		a.totpBlockedUntil = time.Time{}
	}
	a.lastActivity = time.Now()
	a.armIdleTimerLocked()
	return needsTOTP, nil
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

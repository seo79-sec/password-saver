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
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	cryptov2 "password-saver/crypto/v2"
)

func authRecoverySlotsMatch(a, b *cryptov2.AuthRecoverySlot) bool {
	if a == nil || b == nil {
		return false
	}
	return a.ProfileID == b.ProfileID &&
		a.CredentialID == b.CredentialID &&
		a.PRFSalt == b.PRFSalt &&
		a.Method == b.Method
}

// inspectV3AuthRecoverySlot verifies that vault.v2.enc and every v3-workspace
// container on disk carry a matching WebAuthn PRF AuthRecoverySlot.
func inspectV3AuthRecoverySlot(directory string, engine *cryptov2.Engine) (*cryptov2.AuthRecoverySlot, bool) {
	if engine == nil {
		return nil, false
	}
	paths := vaultPaths(directory)
	primary, err := readV2File(paths.v2)
	if err != nil {
		return nil, false
	}
	primarySlot, err := engine.InspectAuthRecoverySlot(primary)
	if err != nil {
		return nil, false
	}
	if !deviceWorkspaceOnDisk(directory) {
		return primarySlot, true
	}
	wsDir := filepath.Join(directory, "v3-workspace")
	wsBytes, err := readV2File(filepath.Join(wsDir, "workspace.v2.enc"))
	if err != nil {
		return nil, false
	}
	wsSlot, err := engine.InspectAuthRecoverySlot(wsBytes)
	if err != nil || !authRecoverySlotsMatch(primarySlot, wsSlot) {
		return nil, false
	}
	localPath := filepath.Join(wsDir, "local.v2.enc")
	if _, statErr := os.Stat(localPath); statErr == nil {
		localBytes, err := readV2File(localPath)
		if err != nil {
			return nil, false
		}
		localSlot, err := engine.InspectAuthRecoverySlot(localBytes)
		if err != nil || !authRecoverySlotsMatch(primarySlot, localSlot) {
			return nil, false
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, false
	}
	return primarySlot, true
}

// registerV3AuthRecovery attaches a shared WebAuthn PRF authenticator slot
// across vault.v2.enc (+ .bak), workspace.v2.enc, and optional local.v2.enc
// atomically via the durable v3 recovery journal.
func (a *App) registerV3AuthRecovery(password, code, cleanLabel string) (AuthRecoveryStatus, error) {
	var (
		sessionRef   *v2VaultSession
		engine       *cryptov2.Engine
		profileID    string
		profileBytes []byte
		prfSalt      []byte
		primaryHash  passwordChangeRevision
		backupHash   passwordChangeRevision
		wsDigest     [32]byte
		hasLocal     bool
		localDigest  [32]byte
	)

	// Phase 1: verify unlocked v3 session, password, TOTP, and snapshot all file revisions.
	err := func() error {
		a.mu.Lock()
		defer a.mu.Unlock()
		if !a.deviceWorkspaceExistsLocked() {
			return errV3RecoveryNotActive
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
		if a.v3ExchangeBusyLocked() {
			return errV3RecoveryBusy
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

		if dir, dirErr := activeVaultStorageDirectory(); dirErr == nil {
			if recErr := reconcileV3RecoveryJournalLocked(dir); recErr != nil {
				return recErr
			}
		}

		disk, err := captureRecoveryKeyDisk()
		if err != nil {
			return err
		}
		paths := vaultPaths(disk.directory)
		if !sameStoragePath(session.path, paths.v2) || !disk.primary.hash.present || disk.primary.hash.digest != session.digest {
			closeSession = true
			return ErrVaultSessionChanged
		}

		wsDir := filepath.Join(disk.directory, "v3-workspace")
		if err := validateDeviceDirectory(wsDir, false); err != nil {
			return err
		}
		wsPath := filepath.Join(wsDir, "workspace.v2.enc")
		wsOrig, err := readV2File(wsPath)
		if err != nil {
			return err
		}
		wsDigest = sha256.Sum256(wsOrig)
		if a.devices != nil && a.devices.revision != [32]byte{} && a.devices.revision != wsDigest {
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

		wsPlain, err := session.engine.Decrypt(password, wsOrig)
		if err != nil {
			return mapV2RecoveryError(err)
		}
		defer wipeBytes(wsPlain)
		var cfg deviceConfig
		if err := json.Unmarshal(wsPlain, &cfg); err != nil || cfg.Version != 1 {
			return ErrVaultV2Corrupt
		}
		if cfg.Local {
			localPath := filepath.Join(wsDir, "local.v2.enc")
			localOrig, err := readV2File(localPath)
			if err != nil {
				return err
			}
			localDigest = sha256.Sum256(localOrig)
			if a.devices != nil && a.devices.localHash != [32]byte{} && a.devices.localHash != localDigest {
				closeSession = true
				return ErrVaultSessionChanged
			}
			localPlain, err := session.engine.Decrypt(password, localOrig)
			if err != nil {
				return mapV2RecoveryError(err)
			}
			wipeBytes(localPlain)
			hasLocal = true
		}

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

	// Phase 3: re-acquire locks, confirm all files unchanged, wrap DEKs across
	// vault.v2.enc, workspace.v2.enc, and optional local.v2.enc, and commit atomically.
	err = func() error {
		a.mu.Lock()
		defer a.mu.Unlock()
		if !a.deviceWorkspaceExistsLocked() {
			return errV3RecoveryNotActive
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
		if a.v3ExchangeBusyLocked() {
			return errV3RecoveryBusy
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

		wsDir := filepath.Join(disk.directory, "v3-workspace")
		wsPath := filepath.Join(wsDir, "workspace.v2.enc")
		wsOrig, err := readV2File(wsPath)
		if err != nil || sha256.Sum256(wsOrig) != wsDigest {
			closeSession = true
			return ErrVaultSessionChanged
		}

		var (
			localPath string
			localOrig []byte
		)
		if hasLocal {
			localPath = filepath.Join(wsDir, "local.v2.enc")
			localOrig, err = readV2File(localPath)
			if err != nil || sha256.Sum256(localOrig) != localDigest {
				closeSession = true
				return ErrVaultSessionChanged
			}
		}

		oldV2Sess, vaultPlain, err := engine.Unlock(password, disk.primary.data)
		if err != nil {
			return mapV2RecoveryError(err)
		}
		defer oldV2Sess.Close()
		defer wipeBytes(vaultPlain)
		var parsed Vault
		if err := json.Unmarshal(vaultPlain, &parsed); err != nil {
			return ErrVaultV2Corrupt
		}
		defer wipeVault(&parsed)
		parsed.ProfileID = profileID
		updatedVaultPlain, err := json.Marshal(&parsed)
		if err != nil {
			return err
		}
		defer wipeBytes(updatedVaultPlain)

		wsPlain, err := engine.Decrypt(password, wsOrig)
		if err != nil {
			return mapV2RecoveryError(err)
		}
		defer wipeBytes(wsPlain)
		var cfg deviceConfig
		if err := json.Unmarshal(wsPlain, &cfg); err != nil || cfg.Version != 1 {
			return ErrVaultV2Corrupt
		}

		var (
			hasReplicaKey bool
			replicaKey    [cryptov2.ReplicaKeySize]byte
		)
		if !cfg.Local && cfg.ID != [16]byte{} && len(cfg.WrappedKey) > 0 {
			replicaKey, err = oldV2Sess.OpenReplicaKey(cfg.ID, cfg.WrappedKey)
			if err != nil {
				return err
			}
			defer clear(replicaKey[:])
			hasReplicaKey = true
		}

		var localPlain []byte
		if hasLocal {
			localPlain, err = engine.Decrypt(password, localOrig)
			if err != nil {
				return mapV2RecoveryError(err)
			}
			defer wipeBytes(localPlain)
		}

		input := cryptov2.AuthRecoveryInput{
			Method:          cryptov2.AuthRecoveryMethodWebAuthnPRF,
			ProfileID:       profileID,
			AuthenticatorID: strings.ToLower(reg.AAGUIDHex),
			CredentialID:    reg.CredentialID,
			Label:           cleanLabel,
			PRFSalt:         prfSalt,
			PRFOutput:       prfOutput,
		}

		newVaultBytes, err := engine.SetAuthRecoverySlot(disk.primary.data, password, updatedVaultPlain, input)
		if err != nil {
			return mapAuthRecoveryError(err)
		}
		newV2Sess, verifiedVault, err := engine.Unlock(password, newVaultBytes)
		defer wipeBytes(verifiedVault)
		if err != nil || !bytes.Equal(verifiedVault, updatedVaultPlain) {
			newV2Sess.Close()
			return ErrVaultV2Corrupt
		}
		defer func() { newV2Sess.Close() }()
		if check, err := engine.DecryptWithAuthRecovery(prfOutput, profileID, newVaultBytes); err != nil || !bytes.Equal(check, updatedVaultPlain) {
			wipeBytes(check)
			return errAuthRecoveryInvalid
		} else {
			wipeBytes(check)
		}

		updatedWSPlain := wsPlain
		if hasReplicaKey {
			if checkKey, checkErr := newV2Sess.OpenReplicaKey(cfg.ID, cfg.WrappedKey); checkErr != nil || checkKey != replicaKey {
				clear(checkKey[:])
				rewrapped, wrapErr := newV2Sess.WrapReplicaKey(cfg.ID, replicaKey)
				if wrapErr != nil {
					return wrapErr
				}
				verifyKey, verifyErr := newV2Sess.OpenReplicaKey(cfg.ID, rewrapped)
				if verifyErr != nil || verifyKey != replicaKey {
					clear(verifyKey[:])
					return ErrVaultV2Corrupt
				}
				clear(verifyKey[:])
				cfg.WrappedKey = rewrapped
				updatedWSPlain, err = json.Marshal(cfg)
				if err != nil {
					return err
				}
				defer wipeBytes(updatedWSPlain)
			} else {
				clear(checkKey[:])
			}
		}

		newWSBytes, err := engine.SetAuthRecoverySlot(wsOrig, password, updatedWSPlain, input)
		if err != nil {
			return mapAuthRecoveryError(err)
		}
		newMetaSess, verifiedWS, err := engine.Unlock(password, newWSBytes)
		defer wipeBytes(verifiedWS)
		if err != nil || !bytes.Equal(verifiedWS, updatedWSPlain) {
			newMetaSess.Close()
			return ErrVaultV2Corrupt
		}
		defer func() { newMetaSess.Close() }()
		if check, err := engine.DecryptWithAuthRecovery(prfOutput, profileID, newWSBytes); err != nil || !bytes.Equal(check, updatedWSPlain) {
			wipeBytes(check)
			return errAuthRecoveryInvalid
		} else {
			wipeBytes(check)
		}

		var (
			newLocalBytes []byte
			newLocalSess  *cryptov2.Session
		)
		if hasLocal {
			newLocalBytes, err = engine.SetAuthRecoverySlot(localOrig, password, localPlain, input)
			if err != nil {
				return mapAuthRecoveryError(err)
			}
			var verifiedLocal []byte
			newLocalSess, verifiedLocal, err = engine.Unlock(password, newLocalBytes)
			defer wipeBytes(verifiedLocal)
			if err != nil || !bytes.Equal(verifiedLocal, localPlain) {
				newLocalSess.Close()
				return ErrVaultV2Corrupt
			}
			defer func() { newLocalSess.Close() }()
			if check, err := engine.DecryptWithAuthRecovery(prfOutput, profileID, newLocalBytes); err != nil || !bytes.Equal(check, localPlain) {
				wipeBytes(check)
				return errAuthRecoveryInvalid
			} else {
				wipeBytes(check)
			}
		}

		if err := commitV3WorkspaceFiles(
			paths.v2, disk.primary.hash.digest, newVaultBytes, disk.backup,
			wsPath, wsOrig, wsDigest, newWSBytes,
			hasLocal, localPath, localOrig, localDigest, newLocalBytes,
			func() error {
				return disk.commit(newVaultBytes, func() error {
					if expired() {
						return errAuthRecoveryLocked
					}
					return nil
				})
			},
		); err != nil {
			closeSession = true
			return err
		}

		session.crypto.Close()
		session.crypto, newV2Sess = newV2Sess, nil
		session.digest = revisionOf(newVaultBytes).digest
		a.vault.ProfileID = profileID
		if a.devices != nil {
			if a.devices.meta != nil {
				a.devices.meta.Close()
			}
			a.devices.meta, newMetaSess = newMetaSess, nil
			a.devices.revision = sha256.Sum256(newWSBytes)
			a.devices.config = cfg
			if hasLocal {
				if a.devices.local != nil {
					a.devices.local.Close()
				}
				a.devices.local, newLocalSess = newLocalSess, nil
				a.devices.localHash = sha256.Sum256(newLocalBytes)
			}
		}
		a.lastActivity = time.Now()
		a.armIdleTimerLocked()
		return nil
	}()
	if err != nil {
		return AuthRecoveryStatus{}, err
	}
	return a.GetAuthRecoveryStatus(), nil
}

// disableV3AuthRecoveryLocked removes the WebAuthn PRF AuthRecoverySlot from
// vault.v2.enc, workspace.v2.enc, and optional local.v2.enc atomically via the
// v3 recovery journal. When removing the slot rotates vault.v2.enc's DEK, the
// v3 SQLite replica key is re-wrapped under the new DEK before sealing.
func (a *App) disableV3AuthRecoveryLocked(password, code string) error {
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
	if a.v3ExchangeBusyLocked() {
		return errV3RecoveryBusy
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

	if dir, dirErr := activeVaultStorageDirectory(); dirErr == nil {
		if recErr := reconcileV3RecoveryJournalLocked(dir); recErr != nil {
			return recErr
		}
	}

	disk, err := captureRecoveryKeyDisk()
	if err != nil {
		return err
	}
	paths := vaultPaths(disk.directory)
	if !sameStoragePath(session.path, paths.v2) || !disk.primary.hash.present || disk.primary.hash.digest != session.digest {
		closeSession = true
		return ErrVaultSessionChanged
	}

	wsDir := filepath.Join(disk.directory, "v3-workspace")
	if err := validateDeviceDirectory(wsDir, false); err != nil {
		return err
	}
	wsPath := filepath.Join(wsDir, "workspace.v2.enc")
	wsOrig, err := readV2File(wsPath)
	if err != nil {
		return err
	}
	wsDigest := sha256.Sum256(wsOrig)
	if a.devices != nil && a.devices.revision != [32]byte{} && a.devices.revision != wsDigest {
		closeSession = true
		return ErrVaultSessionChanged
	}

	oldV2Sess, vaultPlain, err := session.engine.Unlock(password, disk.primary.data)
	if err != nil {
		return mapV2RecoveryError(err)
	}
	defer oldV2Sess.Close()
	defer wipeBytes(vaultPlain)
	if err := a.authenticateRecoveryPayload(vaultPlain, code); err != nil {
		return err
	}
	if expired() {
		closeSession = true
		return errAuthRecoveryLocked
	}
	if !oldV2Sess.HasAuthRecovery() {
		return errAuthRecoveryUnavailable
	}

	wsPlain, err := session.engine.Decrypt(password, wsOrig)
	if err != nil {
		return mapV2RecoveryError(err)
	}
	defer wipeBytes(wsPlain)
	var cfg deviceConfig
	if err := json.Unmarshal(wsPlain, &cfg); err != nil || cfg.Version != 1 {
		return ErrVaultV2Corrupt
	}

	var (
		localPath   string
		localOrig   []byte
		localDigest [32]byte
		localPlain  []byte
	)
	if cfg.Local {
		localPath = filepath.Join(wsDir, "local.v2.enc")
		localOrig, err = readV2File(localPath)
		if err != nil {
			return err
		}
		localDigest = sha256.Sum256(localOrig)
		if a.devices != nil && a.devices.localHash != [32]byte{} && a.devices.localHash != localDigest {
			closeSession = true
			return ErrVaultSessionChanged
		}
		localPlain, err = session.engine.Decrypt(password, localOrig)
		if err != nil {
			return mapV2RecoveryError(err)
		}
		defer wipeBytes(localPlain)
	}

	var (
		hasReplicaKey bool
		replicaKey    [cryptov2.ReplicaKeySize]byte
	)
	if !cfg.Local && cfg.ID != [16]byte{} && len(cfg.WrappedKey) > 0 {
		replicaKey, err = oldV2Sess.OpenReplicaKey(cfg.ID, cfg.WrappedKey)
		if err != nil {
			return err
		}
		defer clear(replicaKey[:])
		hasReplicaKey = true
	}

	newVaultBytes, err := session.engine.RemoveAuthRecoverySlot(disk.primary.data, password)
	if err != nil {
		return mapAuthRecoveryError(err)
	}
	newV2Sess, verifiedVault, err := session.engine.Unlock(password, newVaultBytes)
	defer wipeBytes(verifiedVault)
	if err != nil || !bytes.Equal(verifiedVault, vaultPlain) {
		newV2Sess.Close()
		return ErrVaultV2Corrupt
	}
	defer func() { newV2Sess.Close() }()

	// If vault.v2.enc's DEK rotated (no Paper Key/Shares RecoverySlot present),
	// re-wrap the SQLite replica key under the new DEK and seal workspace.v2.enc.
	var newWSBytes []byte
	var expectedWSPlain = wsPlain
	dekRotated := false
	if hasReplicaKey {
		if checkKey, checkErr := newV2Sess.OpenReplicaKey(cfg.ID, cfg.WrappedKey); checkErr != nil || checkKey != replicaKey {
			clear(checkKey[:])
			dekRotated = true
			rewrapped, wrapErr := newV2Sess.WrapReplicaKey(cfg.ID, replicaKey)
			if wrapErr != nil {
				return wrapErr
			}
			verifyKey, verifyErr := newV2Sess.OpenReplicaKey(cfg.ID, rewrapped)
			if verifyErr != nil || verifyKey != replicaKey {
				clear(verifyKey[:])
				return ErrVaultV2Corrupt
			}
			clear(verifyKey[:])
			cfg.WrappedKey = rewrapped
			expectedWSPlain, err = json.Marshal(cfg)
			if err != nil {
				return err
			}
			defer wipeBytes(expectedWSPlain)
		} else {
			clear(checkKey[:])
		}
	}

	if dekRotated {
		newWSBytes, err = session.engine.Encrypt(password, expectedWSPlain)
	} else if _, slotErr := session.engine.InspectAuthRecoverySlot(wsOrig); slotErr == nil {
		newWSBytes, err = session.engine.RemoveAuthRecoverySlot(wsOrig, password)
	} else {
		newWSBytes = append([]byte(nil), wsOrig...)
	}
	if err != nil {
		return mapAuthRecoveryError(err)
	}
	newMetaSess, verifiedWS, err := session.engine.Unlock(password, newWSBytes)
	defer wipeBytes(verifiedWS)
	if err != nil || !bytes.Equal(verifiedWS, expectedWSPlain) {
		newMetaSess.Close()
		return ErrVaultV2Corrupt
	}
	defer func() { newMetaSess.Close() }()

	var (
		newLocalBytes []byte
		newLocalSess  *cryptov2.Session
	)
	if cfg.Local {
		if _, slotErr := session.engine.InspectAuthRecoverySlot(localOrig); slotErr == nil {
			newLocalBytes, err = session.engine.RemoveAuthRecoverySlot(localOrig, password)
		} else {
			newLocalBytes = append([]byte(nil), localOrig...)
		}
		if err != nil {
			return mapAuthRecoveryError(err)
		}
		var verifiedLocal []byte
		newLocalSess, verifiedLocal, err = session.engine.Unlock(password, newLocalBytes)
		defer wipeBytes(verifiedLocal)
		if err != nil || !bytes.Equal(verifiedLocal, localPlain) {
			newLocalSess.Close()
			return ErrVaultV2Corrupt
		}
		defer func() { newLocalSess.Close() }()
	}

	if err := commitV3WorkspaceFiles(
		paths.v2, disk.primary.hash.digest, newVaultBytes, disk.backup,
		wsPath, wsOrig, wsDigest, newWSBytes,
		cfg.Local, localPath, localOrig, localDigest, newLocalBytes,
		func() error {
			return disk.commit(newVaultBytes, func() error {
				if expired() {
					return errAuthRecoveryLocked
				}
				return nil
			})
		},
	); err != nil {
		closeSession = true
		return err
	}

	session.crypto.Close()
	session.crypto, newV2Sess = newV2Sess, nil
	session.digest = revisionOf(newVaultBytes).digest
	if a.devices != nil {
		if a.devices.meta != nil {
			a.devices.meta.Close()
		}
		a.devices.meta, newMetaSess = newMetaSess, nil
		a.devices.revision = sha256.Sum256(newWSBytes)
		a.devices.config = cfg
		if cfg.Local {
			if a.devices.local != nil {
				a.devices.local.Close()
			}
			a.devices.local, newLocalSess = newLocalSess, nil
			a.devices.localHash = sha256.Sum256(newLocalBytes)
		}
	}
	a.lastActivity = time.Now()
	a.armIdleTimerLocked()
	return nil
}

// loginV3WithAuth unlocks both vault.v2.enc and the v3 workspace using a single
// WebAuthn PRF assertion (Windows Hello / FIDO2), respecting 2FA and lock races.
func (a *App) loginV3WithAuth(directory string) (bool, error) {
	var (
		engine            *cryptov2.Engine
		primaryPath       string
		primaryHash       [sha256.Size]byte
		wsPath            string
		wsHash            [sha256.Size]byte
		hasLocal          bool
		localPath         string
		localHash         [sha256.Size]byte
		slot              *cryptov2.AuthRecoverySlot
		credID            []byte
		prfSalt           []byte
		attemptGeneration uint64
	)

	// Phase 1: reconcile any interrupted journal and inspect all v3 container slots.
	err := func() error {
		a.mu.Lock()
		defer a.mu.Unlock()
		if err := a.checkTOTPAttemptsLocked(); err != nil {
			return err
		}
		a.logoutLocked()
		attemptGeneration = a.authLockGeneration

		var err error
		engine, err = a.v2EngineLocked()
		if err != nil {
			return err
		}

		vaultActivationMu.Lock()
		defer vaultActivationMu.Unlock()
		v2VaultFileMu.Lock()
		defer v2VaultFileMu.Unlock()

		if recErr := reconcileV3RecoveryJournalLocked(directory); recErr != nil {
			return recErr
		}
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

		primarySlot, slotErr := engine.InspectAuthRecoverySlot(serialized)
		if slotErr != nil {
			return mapAuthRecoveryError(slotErr)
		}

		wsDir := filepath.Join(directory, "v3-workspace")
		wsPath = filepath.Join(wsDir, "workspace.v2.enc")
		wsBytes, err := readV2File(wsPath)
		if err != nil {
			return errAuthRecoveryUnavailable
		}
		wsHash = sha256.Sum256(wsBytes)
		wsSlot, wsErr := engine.InspectAuthRecoverySlot(wsBytes)
		if wsErr != nil || !authRecoverySlotsMatch(primarySlot, wsSlot) {
			return errAuthRecoveryUnavailable
		}

		localPath = filepath.Join(wsDir, "local.v2.enc")
		if _, statErr := os.Stat(localPath); statErr == nil {
			localBytes, err := readV2File(localPath)
			if err != nil {
				return errAuthRecoveryUnavailable
			}
			localSlot, lErr := engine.InspectAuthRecoverySlot(localBytes)
			if lErr != nil || !authRecoverySlotsMatch(primarySlot, localSlot) {
				return errAuthRecoveryUnavailable
			}
			hasLocal = true
			localHash = sha256.Sum256(localBytes)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return errAuthRecoveryUnavailable
		}

		slot = primarySlot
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

	// Phase 2: single interactive WebAuthn PRF assertion WITHOUT holding locks.
	prfOutput, err := authRecoveryAssert(0, authRecoveryRPID, credID, prfSalt)
	if err != nil {
		return false, mapAuthRecoveryError(err)
	}
	defer wipeBytes(prfOutput)
	if len(prfOutput) != cryptov2.DEKSize {
		return false, errAuthRecoveryInvalid
	}

	// Phase 3: re-acquire locks, verify lock generation & revisions, open vault + v3 workspace.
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
	if !sameStoragePath(currentDir, directory) || !deviceWorkspaceOnDisk(currentDir) {
		return false, ErrVaultSessionChanged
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
	if readErr != nil || sha256.Sum256(current) != primaryHash {
		v2VaultFileMu.Unlock()
		vaultActivationMu.Unlock()
		return false, ErrVaultSessionChanged
	}
	wsCur, wsReadErr := readV2File(wsPath)
	if wsReadErr != nil || sha256.Sum256(wsCur) != wsHash {
		v2VaultFileMu.Unlock()
		vaultActivationMu.Unlock()
		return false, ErrVaultSessionChanged
	}
	if hasLocal {
		localCur, lReadErr := readV2File(localPath)
		if lReadErr != nil || sha256.Sum256(localCur) != localHash {
			v2VaultFileMu.Unlock()
			vaultActivationMu.Unlock()
			return false, ErrVaultSessionChanged
		}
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

	staged, stageErr := a.stageV3LoginWithAuthLocked(prfOutput, slot.ProfileID)
	if stageErr != nil {
		a.logoutLocked()
		return false, mapAuthRecoveryError(stageErr)
	}
	a.pendingV3Login = staged

	needsTOTP := vault.TwoFAEnabled
	a.twoFAVerified = !needsTOTP
	if !needsTOTP {
		a.totpFailures = 0
		a.totpBlockedUntil = time.Time{}
		if actErr := a.activatePendingV3LoginLocked(); actErr != nil {
			a.logoutLocked()
			return false, actErr
		}
	}
	a.lastActivity = time.Now()
	a.armIdleTimerLocked()
	return needsTOTP, nil
}

// prepareV3AuthRecoveryReset resets the master password of a v3 vault bundle
// using its registered WebAuthn PRF authenticator (Windows Hello / FIDO2).
// The prepared bundle is staged in a.pendingV3Recovery and committed atomically
// by ConfirmV3RecoveryResetWithHint (which forbids setting a hint during reset).
func (a *App) prepareV3AuthRecoveryReset(code, password, confirmation string) (string, error) {
	var (
		engine            *cryptov2.Engine
		disk              recoveryKeyDisk
		wsDir             string
		wsPath            string
		wsOrig            []byte
		wsDigest          [32]byte
		hasLocal          bool
		localPath         string
		localOrig         []byte
		localDigest       [32]byte
		slot              *cryptov2.AuthRecoverySlot
		credID            []byte
		prfSalt           []byte
		attemptGeneration uint64
	)

	err := func() error {
		a.mu.Lock()
		defer a.mu.Unlock()
		if !a.isLockedLocked() || a.v2Session != nil || a.cm != nil {
			return errors.New("заблокируйте хранилище перед восстановлением по ключу")
		}
		if a.pendingV3Recovery.token != "" || a.pendingRecoveryKey.token != "" {
			return errRecoveryKeySession
		}
		if err := a.checkTOTPAttemptsLocked(); err != nil {
			return err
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

		dir, err := activeVaultStorageDirectory()
		if err != nil {
			return err
		}
		if recErr := reconcileV3RecoveryJournalLocked(dir); recErr != nil {
			return recErr
		}
		disk, err = captureRecoveryKeyDisk()
		if err != nil {
			return err
		}
		if !disk.primary.hash.present {
			return ErrVaultV2Corrupt
		}
		primarySlot, slotErr := engine.InspectAuthRecoverySlot(disk.primary.data)
		if slotErr != nil {
			return mapAuthRecoveryError(slotErr)
		}

		wsDir = filepath.Join(disk.directory, "v3-workspace")
		if err := validateDeviceDirectory(wsDir, false); err != nil {
			return err
		}
		wsPath = filepath.Join(wsDir, "workspace.v2.enc")
		wsOrig, err = readV2File(wsPath)
		if err != nil {
			return err
		}
		wsDigest = sha256.Sum256(wsOrig)
		wsSlot, wsErr := engine.InspectAuthRecoverySlot(wsOrig)
		if wsErr != nil || !authRecoverySlotsMatch(primarySlot, wsSlot) {
			return errAuthRecoveryUnavailable
		}

		localPath = filepath.Join(wsDir, "local.v2.enc")
		if _, statErr := os.Stat(localPath); statErr == nil {
			localOrig, err = readV2File(localPath)
			if err != nil {
				return err
			}
			localSlot, lErr := engine.InspectAuthRecoverySlot(localOrig)
			if lErr != nil || !authRecoverySlotsMatch(primarySlot, localSlot) {
				return errAuthRecoveryUnavailable
			}
			hasLocal = true
			localDigest = sha256.Sum256(localOrig)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}

		slot = primarySlot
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
		return "", err
	}

	prfOutput, err := authRecoveryAssert(0, authRecoveryRPID, credID, prfSalt)
	if err != nil {
		return "", mapAuthRecoveryError(err)
	}
	defer wipeBytes(prfOutput)
	if len(prfOutput) != cryptov2.DEKSize {
		return "", errAuthRecoveryInvalid
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.authLockGeneration != attemptGeneration {
		return "", errAuthRecoveryCancelled
	}
	if !a.isLockedLocked() || a.v2Session != nil || a.cm != nil {
		return "", errors.New("заблокируйте хранилище перед восстановлением по ключу")
	}
	if a.pendingV3Recovery.token != "" || a.pendingRecoveryKey.token != "" {
		return "", errRecoveryKeySession
	}
	if err := a.checkTOTPAttemptsLocked(); err != nil {
		return "", err
	}

	vaultActivationMu.Lock()
	defer vaultActivationMu.Unlock()
	v2VaultFileMu.Lock()
	defer v2VaultFileMu.Unlock()

	if err := disk.check(disk.primary, disk.backup); err != nil {
		return "", err
	}
	wsCur, err := readV2File(wsPath)
	if err != nil || sha256.Sum256(wsCur) != wsDigest {
		return "", ErrVaultSessionChanged
	}
	if hasLocal {
		localCur, err := readV2File(localPath)
		if err != nil || sha256.Sum256(localCur) != localDigest {
			return "", ErrVaultSessionChanged
		}
	}

	oldV2Sess, vaultPlain, err := engine.UnlockWithAuthRecovery(prfOutput, slot.ProfileID, disk.primary.data)
	if err != nil {
		return "", mapAuthRecoveryError(err)
	}
	defer oldV2Sess.Close()
	defer wipeBytes(vaultPlain)

	var parsed Vault
	if err := json.Unmarshal(vaultPlain, &parsed); err != nil {
		return "", ErrVaultV2Corrupt
	}
	profileMatches := validProfileIDHex(parsed.ProfileID) &&
		subtle.ConstantTimeCompare([]byte(parsed.ProfileID), []byte(slot.ProfileID)) == 1
	wipeVault(&parsed)
	if !profileMatches {
		return "", errAuthRecoveryInvalid
	}

	updatedVaultPlain, err := a.authenticateRecoveryPayloadForReset(vaultPlain, code)
	if err != nil {
		return "", err
	}
	defer wipeBytes(updatedVaultPlain)

	wsPlain, err := engine.DecryptWithAuthRecovery(prfOutput, slot.ProfileID, wsOrig)
	if err != nil {
		return "", mapAuthRecoveryError(err)
	}
	defer wipeBytes(wsPlain)
	var cfg deviceConfig
	if err := json.Unmarshal(wsPlain, &cfg); err != nil || cfg.Version != 1 {
		return "", ErrVaultV2Corrupt
	}

	var localPlain []byte
	if cfg.Local {
		if !hasLocal {
			return "", ErrVaultV2Corrupt
		}
		localPlain, err = engine.DecryptWithAuthRecovery(prfOutput, slot.ProfileID, localOrig)
		if err != nil {
			return "", mapAuthRecoveryError(err)
		}
		defer wipeBytes(localPlain)
	}

	var (
		hasReplicaKey bool
		replicaKey    [cryptov2.ReplicaKeySize]byte
	)
	if !cfg.Local && cfg.ID != [16]byte{} && len(cfg.WrappedKey) > 0 {
		replicaKey, err = oldV2Sess.OpenReplicaKey(cfg.ID, cfg.WrappedKey)
		if err != nil {
			return "", err
		}
		defer clear(replicaKey[:])
		hasReplicaKey = true
	}

	newVaultBytes, err := engine.Encrypt(password, updatedVaultPlain)
	if err != nil {
		return "", err
	}
	newV2Sess, verifiedVault, err := engine.Unlock(password, newVaultBytes)
	defer wipeBytes(verifiedVault)
	if err != nil || !bytes.Equal(verifiedVault, updatedVaultPlain) {
		newV2Sess.Close()
		return "", ErrVaultV2Corrupt
	}
	defer newV2Sess.Close()

	if hasReplicaKey {
		rewrapped, err := newV2Sess.WrapReplicaKey(cfg.ID, replicaKey)
		if err != nil {
			return "", err
		}
		checkKey, err := newV2Sess.OpenReplicaKey(cfg.ID, rewrapped)
		if err != nil || checkKey != replicaKey {
			clear(checkKey[:])
			return "", ErrVaultV2Corrupt
		}
		clear(checkKey[:])
		cfg.WrappedKey = rewrapped
	}

	newWSPlain, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	defer wipeBytes(newWSPlain)

	newWSBytes, err := engine.Encrypt(password, newWSPlain)
	if err != nil {
		return "", err
	}
	verifiedWS, err := engine.Decrypt(password, newWSBytes)
	defer wipeBytes(verifiedWS)
	if err != nil || !bytes.Equal(verifiedWS, newWSPlain) {
		return "", ErrVaultV2Corrupt
	}

	var newLocalBytes []byte
	if cfg.Local {
		newLocalBytes, err = engine.Encrypt(password, localPlain)
		if err != nil {
			return "", err
		}
		verifiedLocal, err := engine.Decrypt(password, newLocalBytes)
		defer wipeBytes(verifiedLocal)
		if err != nil || !bytes.Equal(verifiedLocal, localPlain) {
			return "", ErrVaultV2Corrupt
		}
	}

	token, err := newChallengeToken()
	if err != nil {
		return "", err
	}
	expires := time.Now().Add(recoveryChallengeLifetime)
	a.pendingV3Recovery = v3RecoveryResetChallenge{
		token:            token,
		expires:          expires,
		disk:             disk,
		replacementVault: newVaultBytes,
		wsDir:            wsDir,
		wsOrig:           wsOrig,
		wsDigest:         wsDigest,
		replacementWS:    newWSBytes,
		hasLocal:         cfg.Local,
		localOrig:        localOrig,
		localDigest:      localDigest,
		replacementLocal: newLocalBytes,
	}
	a.pendingV3Recovery.timer = time.AfterFunc(time.Until(expires), func() {
		a.CancelV3RecoveryReset(token)
	})
	return token, nil
}

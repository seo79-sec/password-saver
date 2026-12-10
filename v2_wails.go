package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"time"

	"github.com/pquerna/otp/totp"
	cryptov2 "password-saver/crypto/v2"
)

const (
	VaultStateUninitialized = "uninitialized"
	VaultStateV1Active      = "v1-active"
	VaultStateV1Prepared    = "v1-prepared"
	VaultStateV2Active      = "v2-active"
	VaultStateAmbiguous     = "ambiguous"
)

// VaultPublicStatus is the only format information exposed to Wails. It never
// contains container metadata, hashes, password data, TOTP secrets, or keys.
type VaultPublicStatus struct {
	State                  string `json:"state"`
	V2ContainerPresent     bool   `json:"v2ContainerPresent"`
	V2BackupPresent        bool   `json:"v2BackupPresent"`
	PreparationFresh       bool   `json:"preparationFresh"`
	MasterPasswordHint     string `json:"masterPasswordHint,omitempty"`
	AuthRecoveryConfigured bool   `json:"authRecoveryConfigured,omitempty"`
	AuthRecoveryLabel      string `json:"authRecoveryLabel,omitempty"`
	V3WorkspacePresent     bool   `json:"v3WorkspacePresent,omitempty"`
}

var (
	defaultV2EngineOnce sync.Once
	defaultV2Engine     *cryptov2.Engine
	defaultV2EngineErr  error
	storageFolderOpener = openStorageFolder
)

func createDefaultV2Engine() (*cryptov2.Engine, error) {
	defaultV2EngineOnce.Do(func() {
		defaultV2Engine, defaultV2EngineErr = cryptov2.NewEngine(cryptov2.Options{})
	})
	return defaultV2Engine, defaultV2EngineErr
}

func (a *App) v2EngineLocked() (*cryptov2.Engine, error) {
	if a.v2Engine != nil {
		return a.v2Engine, nil
	}
	engine, err := createDefaultV2Engine()
	if err != nil {
		return nil, err
	}
	a.v2Engine = engine
	return engine, nil
}

func (a *App) v2ActivationLocked() *v2ActivationService {
	if a.v2Activation == nil {
		a.v2Activation = &v2ActivationService{}
	}
	return a.v2Activation
}

// GetVaultStatus returns a small, nonsecret summary for the login and security
// screens. A valid active selector remains v2-active even if its file is
// missing, so the frontend cannot offer a v1 downgrade.
func (a *App) GetVaultStatus() VaultPublicStatus {
	location := storageLocationStatus()
	if location.State != "ready" {
		return VaultPublicStatus{State: VaultStateAmbiguous}
	}
	vaultActivationMu.Lock()
	defer vaultActivationMu.Unlock()
	return vaultPublicStatusLocked(location.Path)
}

// GetStorageLocationStatus contains paths and format metadata only. It never
// includes vault contents, password values, TOTP secrets, or cryptographic keys.
func (a *App) GetStorageLocationStatus() StorageLocationStatus {
	return storageLocationStatus()
}

// OpenStorageFolder opens only the configured per-user vault directory.
func (a *App) OpenStorageFolder() error {
	route, err := discoverStorageRoute()
	if err != nil {
		if !errors.Is(err, ErrVaultStorageUnsafe) {
			return err
		}
		// A suspicious child must remain untouched, but the user still needs
		// to inspect/export it manually. Only open the fixed managed directory
		// after rechecking every directory component; never follow a child.
		location, locationErr := configuredStorageLocation()
		if locationErr != nil {
			return locationErr
		}
		if pathErr := checkExistingPathComponents(location.Root); pathErr != nil {
			return pathErr
		}
		info, statErr := os.Lstat(location.Root)
		if statErr != nil || !info.IsDir() {
			return ErrVaultStorageUnsafe
		}
		return storageFolderOpener(location.Root)
	}
	if route.State == storageRouteNeedsMigration {
		return ErrVaultDataLocation
	}
	if route.State == storageRouteReady {
		if err := ensureStorageScaffold(route.Location, true); err != nil {
			return err
		}
	}
	return storageFolderOpener(route.Location.Root)
}

// OpenLegacyStorageFolder exposes only the detected legacy directory, never a
// caller-supplied arbitrary path.
func (a *App) OpenLegacyStorageFolder() error {
	route, err := discoverStorageRoute()
	if err != nil {
		return err
	}
	if len(route.LegacyDirs) == 0 {
		return os.ErrNotExist
	}
	return storageFolderOpener(route.LegacyDirs[0])
}

func openStorageFolder(path string) error {
	if !filepath.IsAbs(path) {
		return ErrVaultDataLocation
	}
	if err := checkExistingPathComponents(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrVaultStorageUnsafe
	}
	var command *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		command = exec.Command("explorer.exe", path)
	case "darwin":
		command = exec.Command("open", path)
	default:
		command = exec.Command("xdg-open", path)
	}
	return command.Start()
}

func vaultPublicStatusLocked(directory string) VaultPublicStatus {
	paths := vaultPaths(directory)
	hint := ""
	if rec, ok, hintErr := readMasterHintRecord(directory); hintErr == nil && ok {
		hint = rec.Text
	}
	record, err := readVaultSelector(paths.selector)
	if errors.Is(err, os.ErrNotExist) {
		candidate, candidateErr := pathExists(paths.v2)
		if candidateErr != nil || candidate {
			return VaultPublicStatus{State: VaultStateAmbiguous}
		}
		// A genuinely empty directory is ready for direct v2 creation.
		// Even a lone v1 backup or orphan v2 backup must block this path.
		for _, legacy := range []string{paths.v1, paths.v1 + ".bak", paths.v2 + ".bak"} {
			present, checkErr := pathExists(legacy)
			if checkErr != nil {
				return VaultPublicStatus{State: VaultStateAmbiguous}
			}
			if present {
				if legacy == paths.v1 {
					return VaultPublicStatus{State: VaultStateV1Active, MasterPasswordHint: hint}
				}
				return VaultPublicStatus{State: VaultStateAmbiguous}
			}
		}
		return VaultPublicStatus{State: VaultStateUninitialized}
	}
	if err != nil || validateVaultSelectorRecord(record) != nil {
		return VaultPublicStatus{State: VaultStateAmbiguous}
	}
	candidate, candidateErr := pathExists(paths.v2)
	if candidateErr != nil {
		candidate = false
	}
	backup, backupErr := pathExists(paths.v2 + ".bak")
	if backupErr != nil {
		backup = false
	}
	switch record.Mode {
	case selectorActiveV1:
		return VaultPublicStatus{State: VaultStateV1Active, V2ContainerPresent: candidate, MasterPasswordHint: hint}
	case selectorPreparedV2:
		fresh := false
		if selection, selectionErr := resolveVaultSelectionLocked(directory); selectionErr == nil {
			fresh = selection.Fresh
		}
		return VaultPublicStatus{State: VaultStateV1Prepared, V2ContainerPresent: candidate, PreparationFresh: fresh, MasterPasswordHint: hint}
	case selectorActiveV2:
		authConfigured, authLabel := inspectActiveV2AuthRecoverySummary(directory)
		return VaultPublicStatus{
			State:                  VaultStateV2Active,
			V2ContainerPresent:     candidate,
			V2BackupPresent:        backup,
			MasterPasswordHint:     hint,
			AuthRecoveryConfigured: authConfigured,
			AuthRecoveryLabel:      authLabel,
			V3WorkspacePresent:     deviceWorkspaceOnDisk(directory),
		}
	default:
		return VaultPublicStatus{State: VaultStateAmbiguous}
	}
}

// LoginV2 is the Wails entry point for active v2 storage. The master password
// is used only for this call; the opaque session retains a DEK, never the
// password. A pending session remains locked until Verify2FA succeeds.
func (a *App) LoginV2(password string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.checkTOTPAttemptsLocked(); err != nil {
		return false, err
	}
	a.logoutLocked()
	directory, err := activeVaultStorageDirectory()
	if err != nil {
		return false, err
	}
	selection, err := ResolveVaultSelection(directory)
	if err != nil {
		return false, err
	}
	if !selection.ActiveV2 {
		return false, ErrVaultV2NotActive
	}
	if err := reconcileV3RecoveryJournal(directory); err != nil {
		return false, err
	}
	primaryPath := filepath.Join(directory, dataFileV2)
	present, statErr := pathExists(primaryPath)
	if statErr != nil || !present {
		return false, ErrVaultV2Corrupt
	}
	engine, err := a.v2EngineLocked()
	if err != nil {
		return false, err
	}
	session, vault, err := openActiveV2VaultSession(primaryPath, engine, password)
	if err != nil {
		if errors.Is(err, cryptov2.ErrAuthentication) {
			return false, ErrVaultV2Authentication
		}
		if errors.Is(err, cryptov2.ErrInvalidContainer) || errors.Is(err, cryptov2.ErrInputTooLarge) {
			return false, ErrVaultV2Corrupt
		}
		if errors.Is(err, cryptov2.ErrUnsupportedFormat) || errors.Is(err, cryptov2.ErrUnsupportedAlgorithm) {
			return false, ErrVaultUnsupportedFormat
		}
		return false, err
	}
	a.cm = nil
	a.v2Session = session
	a.vault = vault
	needsTOTP := vault.TwoFAEnabled
	a.twoFAVerified = !needsTOTP
	// A correct master password alone must not reset the TOTP attempt budget.
	// Only successful second-factor verification (or a vault without 2FA)
	// may clear the counter and lockout state.
	if !needsTOTP {
		a.totpFailures = 0
		a.totpBlockedUntil = time.Time{}
	}
	a.lastActivity = time.Now()
	a.armIdleTimerLocked()
	// Seamless v3 workspace activation: when no 2FA is pending, open the v3
	// workspace immediately; when 2FA is pending, stage only opaque crypto
	// sessions (zero plaintext password retained) and open SQLite after Verify2FA.
	if a.deviceWorkspaceExistsLocked() {
		if !needsTOTP {
			_ = a.openDevicesLocked(password)
		} else if staged, stageErr := a.stageV3LoginLocked(password); stageErr == nil {
			a.pendingV3Login = staged
		}
	}
	return needsTOTP, nil
}

// PrepareV2Migration requires a live, fully authenticated v1 session and
// reauthenticates the supplied password and TOTP before staging or preparing
// a candidate. It never activates v2; that requires ConfirmV2Migration.
func (a *App) PrepareV2Migration(password, totpCode string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cm == nil || a.v2Session != nil || a.vault == nil || a.isLockedLocked() {
		return "", errors.New("разблокируйте активное хранилище v1 перед подготовкой миграции")
	}
	if err := a.checkTOTPAttemptsLocked(); err != nil {
		return "", err
	}
	directory, err := activeVaultStorageDirectory()
	if err != nil {
		return "", err
	}
	vaultActivationMu.Lock()
	status := vaultPublicStatusLocked(directory)
	vaultActivationMu.Unlock()
	if status.State == VaultStateV2Active {
		return "", ErrVaultV2Protected
	}
	if status.State == VaultStateAmbiguous {
		return "", ErrVaultSelectionAmbiguous
	}
	if status.State == VaultStateV1Prepared && !status.V2ContainerPresent {
		return "", ErrVaultV2Corrupt
	}

	paths := vaultPaths(directory)
	vaultFileMu.Lock()
	source, err := readVaultFile(paths.v1)
	vaultFileMu.Unlock()
	if err != nil {
		return "", err
	}
	verified, err := decryptV1MigrationData(source, password)
	if err != nil {
		return "", err
	}
	if !reflect.DeepEqual(verified, a.vault) {
		wipeVault(verified)
		return "", ErrVaultMigrationSourceChanged
	}
	defer wipeVault(verified)
	if verified.TwoFAEnabled && !totp.Validate(totpCode, verified.TwoFASecret) {
		a.recordTOTPFailureLocked()
		return "", errors.New("неверный код 2FA")
	}
	a.totpFailures = 0
	a.totpBlockedUntil = time.Time{}

	engine, err := a.v2EngineLocked()
	if err != nil {
		return "", err
	}
	service := a.v2ActivationLocked()
	if !status.V2ContainerPresent {
		if err := migrateV1ToV2Paths(paths.v1, paths.v2, password, engine); err != nil {
			return "", err
		}
	}
	return service.prepareForSession(directory, password, totpCode, engine, a.vault)
}

// ConfirmV2Migration is the explicit second activation step. It verifies the
// active v1 session, current password, TOTP, and prepared file snapshots again
// before the selector is committed and the previous session is closed.
func (a *App) ConfirmV2Migration(token, password, totpCode string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cm == nil || a.v2Session != nil || a.vault == nil || a.isLockedLocked() {
		return errors.New("для активации требуется открытая сессия v1")
	}
	if err := a.checkTOTPAttemptsLocked(); err != nil {
		return err
	}
	if a.vault.TwoFAEnabled && !totp.Validate(totpCode, a.vault.TwoFASecret) {
		a.recordTOTPFailureLocked()
		return errors.New("неверный код 2FA")
	}
	service := a.v2ActivationLocked()
	if _, err := activeVaultStorageDirectory(); err != nil {
		return err
	}
	engine, err := a.v2EngineLocked()
	if err != nil {
		return err
	}
	err = a.confirmV2ActivationLocked(service, token, password, totpCode, engine)
	if err == nil {
		a.totpFailures = 0
		a.totpBlockedUntil = time.Time{}
	}
	return err
}

// BeginCancelV2Preparation and ConfirmCancelV2Preparation are explicit
// Wails-bound wrappers around the durable backend cancellation challenge.
func (a *App) BeginCancelV2Preparation() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	directory, err := activeVaultStorageDirectory()
	if err != nil {
		return "", err
	}
	return a.v2ActivationLocked().BeginCancelV2Preparation(directory)
}

func (a *App) ConfirmCancelV2Preparation(token string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := activeVaultStorageDirectory(); err != nil {
		return err
	}
	return a.v2ActivationLocked().ConfirmCancelV2Preparation(token)
}

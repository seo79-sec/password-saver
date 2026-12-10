package main

import (
	"errors"
	"os"
	cryptov2 "password-saver/crypto/v2"
	"path/filepath"
	"strings"
)

// Recognize only our bounded workspace, rather than relaxing the managed vault
// directory's file allowlist. Reparse points and unexpected children fail closed.
func validateDeviceDirectory(path string, pairing bool) error {
	if err := checkExistingPathComponents(path); err != nil {
		return err
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	if len(entries) > 32 {
		return ErrVaultStorageUnsafe
	}
	for _, entry := range entries {
		name := entry.Name()
		child := filepath.Join(path, name)
		if !pairing && name == "pairing" {
			if err = validateDeviceDirectory(child, true); err != nil {
				return err
			}
			continue
		}
		if !pairing && name == "lan-relay" {
			if err = validateLANRelayDirectory(child); err != nil {
				return err
			}
			continue
		}
		known := false
		if pairing {
			known = name == v3PairingFile
		} else {
			switch name {
			case "workspace.v2.enc", "local.v2.enc", "local.v2.enc.bak", "replica.sqlite", "exchange.sqlite", v3MarkerFile, v3SourceFile,
				v3RecoveryJournalFile, v3StageVaultFile, v3StageWorkspaceFile, v3StageLocalFile:
				known = true
			}
			for _, database := range []string{"replica.sqlite", "exchange.sqlite"} {
				if name == database+"-wal" || name == database+"-shm" || name == database+"-journal" {
					known = true
				}
			}
		}
		if !known && !isVaultWriteTemporary(name) {
			return ErrVaultStorageUnsafe
		}
		if _, err = statStorageFile(child, cryptov2.MaxContainerSize); err != nil {
			if errors.Is(err, os.ErrNotExist) && (strings.HasSuffix(name, "-wal") || strings.HasSuffix(name, "-shm") || strings.HasSuffix(name, "-journal") || isVaultWriteTemporary(name)) {
				continue
			}
			return err
		}
	}
	return nil
}

func validateLANRelayDirectory(path string) error {
	if err := checkExistingPathComponents(path); err != nil {
		return err
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	if len(entries) > 16 {
		return ErrVaultStorageUnsafe
	}
	for _, entry := range entries {
		name := entry.Name()
		child := filepath.Join(path, name)
		known := false
		switch name {
		case "relay.sqlite", "relay.sqlite-wal", "relay.sqlite-shm", "relay.sqlite-journal", "tls-ca.crt", "tls-ca.key":
			known = true
		}
		if !known && !isVaultWriteTemporary(name) {
			return ErrVaultStorageUnsafe
		}
		if _, err = statStorageFile(child, cryptov2.MaxContainerSize); err != nil {
			if errors.Is(err, os.ErrNotExist) && (strings.HasSuffix(name, "-wal") || strings.HasSuffix(name, "-shm") || strings.HasSuffix(name, "-journal") || isVaultWriteTemporary(name)) {
				continue
			}
			return err
		}
	}
	return nil
}

func cleanupDeviceCandidate(c v3MigrationCandidate) {
	// Only the exact generated temporary directory is eligible. Resolve and
	// verify the absolute target before recursive removal on Windows.
	resolved, err := filepath.EvalSymlinks(c.profile)
	if err != nil {
		return
	}
	temp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return
	}
	if !filepath.IsAbs(resolved) || !sameStoragePath(filepath.Dir(resolved), temp) || !strings.HasPrefix(filepath.Base(resolved), "passwordsaver-v3-") {
		return
	}
	entries, err := os.ReadDir(resolved)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			return
		}
		if _, err = statStorageFile(filepath.Join(resolved, e.Name()), cryptov2.MaxContainerSize); err != nil {
			return
		}
	}
	_ = os.RemoveAll(resolved)
}

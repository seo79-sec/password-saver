package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"path/filepath"

	cryptov2 "password-saver/crypto/v2"
	"password-saver/internal/replicastore"
)

// pendingV3Workspace holds opaque crypto/v2 sessions for workspace.v2.enc (and
// optional local.v2.enc) between LoginV2 and Verify2FA without retaining the
// plaintext master password. SQLite is never opened until Verify2FA succeeds.
type pendingV3Workspace struct {
	dir        string
	config     deviceConfig
	revision   [32]byte
	meta       *cryptov2.Session
	local      *cryptov2.Session
	localVault *Vault
	localHash  [32]byte
}

func (p *pendingV3Workspace) close() {
	if p == nil {
		return
	}
	if p.meta != nil {
		p.meta.Close()
		p.meta = nil
	}
	if p.local != nil {
		p.local.Close()
		p.local = nil
	}
	wipeVault(p.localVault)
	p.localVault = nil
	p.config = deviceConfig{}
}

func (a *App) clearPendingV3LoginLocked() {
	if a.pendingV3Login != nil {
		a.pendingV3Login.close()
		a.pendingV3Login = nil
	}
}

func (a *App) stageV3LoginLocked(password string) (*pendingV3Workspace, error) {
	return a.stageV3LoginWithUnlockerLocked(func(engine *cryptov2.Engine, data []byte) (*cryptov2.Session, []byte, error) {
		return engine.Unlock(password, data)
	})
}

func (a *App) stageV3LoginWithAuthLocked(prfOutput []byte, profileID string) (*pendingV3Workspace, error) {
	return a.stageV3LoginWithUnlockerLocked(func(engine *cryptov2.Engine, data []byte) (*cryptov2.Session, []byte, error) {
		return engine.UnlockWithAuthRecovery(prfOutput, profileID, data)
	})
}

func (a *App) stageV3LoginWithUnlockerLocked(unlock func(*cryptov2.Engine, []byte) (*cryptov2.Session, []byte, error)) (*pendingV3Workspace, error) {
	if a.v2Session == nil || a.v2Session.engine == nil {
		return nil, ErrVaultSessionClosed
	}
	dir := a.deviceDirLocked()
	if _, err := passwordChangeDirectoryInfo(dir); err != nil {
		return nil, err
	}
	data, err := readV2File(filepath.Join(dir, "workspace.v2.enc"))
	if err != nil {
		return nil, err
	}
	metaSess, plain, err := unlock(a.v2Session.engine, data)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	staged := &pendingV3Workspace{
		dir:      dir,
		meta:     metaSess,
		revision: sha256.Sum256(data),
	}
	ok := false
	defer func() {
		if !ok {
			staged.close()
		}
	}()

	if json.Unmarshal(plain, &staged.config) != nil || staged.config.Version != 1 || (staged.config.Role != "owner" && staged.config.Role != "recipient") {
		return nil, ErrVaultSelectionAmbiguous
	}
	if staged.config.Local {
		localData, err := readV2File(filepath.Join(dir, "local.v2.enc"))
		if err != nil {
			return nil, err
		}
		localSess, payload, err := unlock(a.v2Session.engine, localData)
		if err != nil {
			return nil, err
		}
		defer clear(payload)
		var localVault *Vault
		if json.Unmarshal(payload, &localVault) != nil || localVault == nil {
			localSess.Close()
			return nil, ErrVaultV2Corrupt
		}
		staged.local = localSess
		staged.localVault = localVault
		staged.localHash = sha256.Sum256(localData)
	}
	ok = true
	return staged, nil
}

func (a *App) activatePendingV3LoginLocked() error {
	staged := a.pendingV3Login
	a.pendingV3Login = nil
	if staged == nil {
		return nil
	}
	if a.isLockedLocked() || a.v2Session == nil || a.v2Session.crypto == nil {
		staged.close()
		return ErrVaultSessionClosed
	}
	if a.devices != nil {
		a.devices.close()
		a.devices = nil
	}

	authID, err := newChallengeToken()
	if err != nil {
		staged.close()
		return err
	}
	d := &deviceWorkspace{
		authID:     authID,
		dir:        staged.dir,
		config:     staged.config,
		revision:   staged.revision,
		meta:       staged.meta,
		local:      staged.local,
		localVault: staged.localVault,
		localHash:  staged.localHash,
	}
	// Ownership of sessions transferred to d.
	staged.meta = nil
	staged.local = nil
	staged.localVault = nil

	failed := true
	defer func() {
		if failed {
			d.close()
		}
	}()

	if !d.config.Local && d.config.ID != [16]byte{} {
		key, err := a.v2Session.crypto.OpenReplicaKey(d.config.ID, d.config.WrappedKey)
		if err != nil {
			return err
		}
		defer clear(key[:])
		name := "replica.sqlite"
		if d.config.Confirmed != nil {
			name = "exchange.sqlite"
		}
		d.store, err = replicastore.Open(context.Background(), filepath.Join(d.dir, name), key)
		if err != nil {
			return err
		}
		if d.store.Identity() != d.config.ID {
			return replicastore.ErrAuthentication
		}
		if d.config.Confirmed != nil {
			if err = d.recoverRemoval(); err != nil {
				return err
			}
			if err = d.initializeExchange(); err != nil {
				return err
			}
			if err = d.restoreSession(); err != nil && !errors.Is(err, replicastore.ErrExchangeDisconnected) {
				return err
			}
		}
	}

	accounts, err := d.accounts(context.Background())
	if err != nil {
		return err
	}
	a.devices = d
	clear(a.vault.Accounts)
	a.vault.Accounts = accounts
	failed = false
	return nil
}

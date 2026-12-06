package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"password-saver/internal/syncmerge"
	"password-saver/internal/syncwire"
	"time"
)

func validateDeviceSnapshot(receiver *syncwire.Receiver) error {
	for _, record := range receiver.Snapshot() {
		for _, version := range record.Versions {
			if version.Action != syncmerge.Delete {
				if err := validateDeviceAccount(record.ID, version.Data); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func validateDeviceAccount(record string, data []byte) error {
	var acc Account
	if json.Unmarshal(data, &acc) != nil || acc.ID == "" {
		return ErrVaultMigrationMismatch
	}
	id := deviceRecordID(acc.ID)
	if hex.EncodeToString(id[:]) != record {
		return ErrVaultMigrationMismatch
	}
	return nil
}

// The UI supplies the exact version it displayed. A concurrent unseen change
// remains a conflict; a fresh store read must never acknowledge it implicitly.
func (a *App) UpdateV3Account(id, title, login, password, parent string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return err
	}
	if a.devices == nil || a.devices.config.Confirmed == nil || a.devices.config.Local || parent == "" {
		return errors.New("Обновите список v3 перед правкой")
	}
	acc := Account{ID: id, Title: title, Login: login, Password: password, UpdatedAt: time.Now().Unix()}
	data, err := json.Marshal(acc)
	if err != nil {
		return err
	}
	defer clear(data)
	if err = a.devices.queue(id, "", data, false, []string{parent}); err != nil {
		return err
	}
	return a.refreshDeviceAccountsLocked()
}
func (a *App) DeleteV3Account(id, parent string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return err
	}
	if a.devices == nil || a.devices.config.Confirmed == nil || a.devices.config.Local || parent == "" {
		return errors.New("Обновите список v3 перед удалением")
	}
	if err := a.devices.queue(id, "", nil, true, []string{parent}); err != nil {
		return err
	}
	return a.refreshDeviceAccountsLocked()
}
func clearDeviceVersions(accounts []Account) {
	for i := range accounts {
		accounts[i].SyncVersion = ""
	}
}

func (a *App) ReadV3ConflictVersion(record, version string, generation int64) (Account, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		return Account{}, err
	}
	d := a.devices
	if d == nil || d.config.Confirmed == nil || d.store == nil {
		return Account{}, errDeviceWorkspaceClosed
	}
	view, err := d.store.ReadExchange(context.Background(), *d.config.Confirmed)
	if err != nil {
		return Account{}, err
	}
	if view.Generation != generation {
		return Account{}, errors.New("Конфликт изменился: обновите экран")
	}
	for _, r := range view.Snapshot {
		if r.ID == record && len(r.Versions) > 1 {
			for _, v := range r.Versions {
				if v.ID == version {
					var acc Account
					if json.Unmarshal(v.Data, &acc) != nil {
						return Account{}, ErrVaultMigrationMismatch
					}
					id := deviceRecordID(acc.ID)
					if hex.EncodeToString(id[:]) != r.ID {
						return Account{}, ErrVaultMigrationMismatch
					}
					return acc, nil
				}
			}
		}
	}
	return Account{}, errors.New("Вариант недоступен: обновите экран")
}

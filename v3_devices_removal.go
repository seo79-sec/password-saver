package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"password-saver/internal/syncpair"
	"password-saver/internal/syncsession"
	"time"
)

func (d *deviceWorkspace) recoverRemoval() error {
	active, err := d.store.ReadActivatedRemoval(context.Background())
	if err != nil || active == nil {
		return err
	}
	if d.config.Confirmed.Binding != active.Previous {
		return nil
	}
	if d.config.NextToken == "" {
		return errors.New("Сохраните профиль: нет подготовленного доступа новой эпохи")
	}
	keys, err := syncpair.RestoreSpaceKeys(d.config.Seed, d.config.Exchange, d.config.Controller)
	if err != nil {
		return err
	}
	defer keys.Close()
	next, err := syncsession.ActivateRemoval(context.Background(), d.store, *d.config.Confirmed, active.PreviousMembership, d.config.Fingerprint, keys)
	if err != nil {
		return err
	}
	clear(d.config.Confirmed.EpochKey)
	clear(d.config.Confirmed.Checkpoint)
	d.config.Confirmed = &next
	d.config.Confirmed.ValidateData = validateDeviceAccount
	d.config.Membership = active.Transition.Membership
	d.config.Token = d.config.NextToken
	d.config.NextToken = ""
	return d.save()
}

func (a *App) RevokeV3Device(sessionID, id string) error {
	a.mu.Lock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		a.mu.Unlock()
		return err
	}
	d := a.devices
	if d != nil && !challengeMatches(d.authID, sessionID) {
		a.mu.Unlock()
		return syncsession.ErrSessionChanged
	}
	if d == nil || d.config.Confirmed == nil || d.config.Role != "owner" || d.adminCancel != nil {
		a.mu.Unlock()
		return errV3PairingState
	}
	b, err := hex.DecodeString(id)
	if err != nil || len(b) != 16 {
		a.mu.Unlock()
		return errV3PairingState
	}
	var removed [16]byte
	copy(removed[:], b)
	keys, err := syncpair.RestoreSpaceKeys(d.config.Seed, d.config.Exchange, d.config.Controller)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	defer keys.Close()
	if d.session != nil {
		d.session.SetAccess(false, true)
	}
	d.enabled = false
	view, err := d.store.ReadExchange(context.Background(), *d.config.Confirmed)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	var staged syncsession.RemovalCandidate
	if view.State.Removal != nil {
		staged = *view.State.Removal
	} else {
		staged, err = syncsession.PrepareRemoval(context.Background(), d.store, *d.config.Confirmed, d.config.Membership, d.config.Fingerprint, keys, removed)
		if err == nil {
			err = d.store.StageRemoval(context.Background(), d.config.Confirmed.Binding, d.config.Membership, d.config.Fingerprint, keys, staged)
		}
		if err != nil {
			a.mu.Unlock()
			return err
		}
	}
	// Validate the selected ID even on a retry of the stored transition.
	m, err := syncpair.VerifyRemoval(staged.Membership, d.config.Membership, d.config.Fingerprint)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	prior, err := syncpair.VerifySignedMembership(d.config.Membership, d.config.Fingerprint)
	if err != nil || len(prior.Header.Members) != 2 || prior.Header.Members[1].DeviceID != removed || m.Header.OwnerID == removed {
		a.mu.Unlock()
		return errV3PairingState
	}
	if d.config.NextToken == "" {
		var raw [32]byte
		rand.Read(raw[:])
		d.config.NextToken = base64.RawURLEncoding.EncodeToString(raw[:])
		clear(raw[:])
		if err = d.save(); err != nil {
			a.mu.Unlock()
			return err
		}
	}
	oldClient, err := d.relayClient()
	if err != nil {
		a.mu.Unlock()
		return err
	}
	copy := *d
	copy.config = d.config
	copy.config.Token = d.config.NextToken
	nextClient, err := copy.relayClient()
	if err != nil {
		a.mu.Unlock()
		return err
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(d.config.NextToken)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	nextHash := sha256.Sum256(raw)
	clear(raw)
	transition := sha256.Sum256(staged.Checkpoint)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	d.adminCancel = cancel
	a.mu.Unlock()
	err = oldClient.Revoke(ctx, id, transition, nextHash)
	if err != nil {
		err = nextClient.Revoke(ctx, id, transition, nextHash)
	}
	cancel()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d || a.isLockedLocked() {
		return errors.Join(err, ErrVaultSessionClosed)
	}
	d.adminCancel = nil
	if err != nil {
		return err
	}
	if _, err = syncsession.ActivateRemoval(context.Background(), d.store, *d.config.Confirmed, d.config.Membership, d.config.Fingerprint, keys); err != nil {
		return err
	}
	if err = d.recoverRemoval(); err != nil {
		a.logoutLocked()
		return err
	}
	if err = d.restoreSession(); err != nil {
		return err
	}
	return a.refreshDeviceAccountsLocked()
}

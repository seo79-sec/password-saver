package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"password-saver/internal/replicastore"
	"password-saver/internal/syncmerge"
	"password-saver/internal/syncpair"
	"password-saver/internal/syncwire"
)

func deviceFingerprint(text string) ([32]byte, error) {
	var fp [32]byte
	b, e := hex.DecodeString(text)
	if e != nil || len(b) != 32 || hex.EncodeToString(b) != text {
		return fp, errV3PairingFingerprint
	}
	copy(fp[:], b)
	if fp == [32]byte{} {
		return fp, errV3PairingFingerprint
	}
	return fp, nil
}

func (a *App) BeginV3DeviceRequest(password, code, fingerprint string) (string, error) {
	fp, err := deviceFingerprint(fingerprint)
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err = a.deviceAuthLocked(password, code); err != nil {
		return "", err
	}
	if len(a.vault.DeviceInvitation) > 0 {
		inv, e := parseDeviceInvitation(a.vault.DeviceInvitation)
		if e != nil {
			return "", e
		}
		if inv.Fingerprint != fingerprint {
			return "", errV3PairingFingerprint
		}
	}
	if a.devices != nil || a.deviceWorkspaceExistsLocked() || len(a.vault.Accounts) != 0 {
		return "", errors.New("Для подключения нужен пустой локальный профиль. Сначала сохраните зашифрованный экспорт существующих записей")
	}
	dir := a.deviceDirLocked()
	if err = os.Mkdir(dir, 0700); err != nil {
		return "", err
	}
	var retErr error
	committed := false
	defer func() {
		if !committed && !errors.Is(retErr, errVaultCommitUncertain) {
			_ = os.RemoveAll(dir)
		}
	}()
	if retErr = secureStorageDirectory(dir); retErr != nil {
		return "", retErr
	}
	pairDir := filepath.Join(dir, "pairing")
	if retErr = os.Mkdir(pairDir, 0700); retErr != nil {
		return "", retErr
	}
	profile, err := openV3PairingProfile(pairDir, a.v2Session.engine)
	if err != nil {
		retErr = err
		return "", err
	}
	request, digest, err := profile.beginPairing(password, fp, time.Now())
	if err != nil {
		retErr = err
		return "", err
	}
	state, _, err := profile.read(password)
	if err != nil {
		retErr = err
		return "", err
	}
	defer state.wipe()
	d := &deviceWorkspace{dir: dir, meta: a.v2Session.crypto, request: request, config: deviceConfig{Version: 1, Role: "recipient", TransportMode: a.vault.DeviceTransportMode, LocalRelayDir: a.vault.DeviceLocalRelayDir, Fingerprint: fp, Seed: state.Pending.Keys.SigningSeed, Exchange: state.Pending.Keys.ExchangePrivate}}
	if retErr = d.save(); retErr != nil {
		return "", retErr
	}
	committed = true
	if err = a.openDevicesLocked(password); err != nil {
		return "", err
	}
	a.devices.request = request
	return hex.EncodeToString(digest[:]), nil
}
func (a *App) SaveV3DeviceRequest() (string, error) {
	a.mu.Lock()
	d := a.devices
	if d == nil || d.config.Role != "recipient" || len(d.request) == 0 {
		a.mu.Unlock()
		return "", errV3PairingState
	}
	wire := bytes.Clone(d.request)
	a.mu.Unlock()
	defer clear(wire)
	return a.savePreparedDeviceFile(d, "passwordsaver-request.cbor", wire)
}
func (a *App) ReviewV3DeviceRequest() (string, error) {
	a.mu.Lock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		a.mu.Unlock()
		return "", err
	}
	d := a.devices
	if d == nil || d.config.Role != "owner" || d.config.Confirmed != nil || len(d.answer) > 0 {
		a.mu.Unlock()
		return "", errV3PairingState
	}
	ctx := a.ctx
	a.mu.Unlock()
	path, err := deviceOpenFile(ctx)
	if err != nil || path == "" {
		return "", err
	}
	wire, err := readDeviceFile(path, 512)
	if err != nil {
		return "", err
	}
	r, fp, err := syncpair.ParseRequest(wire, time.Now())
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d || a.isLockedLocked() {
		return "", ErrVaultSessionClosed
	}
	if r.Header.ControllerFingerprint != d.config.Fingerprint {
		return "", errV3PairingFingerprint
	}
	d.request = wire
	d.config.Request = bytes.Clone(wire)
	if err = d.save(); err != nil {
		return "", err
	}
	return hex.EncodeToString(fp[:]), nil
}

// Request and answer bytes are immutable once accepted. The owner profile
// saves both the encrypted answer and its local epoch material before export.
func (a *App) IssueV3DeviceAnswer(password, code, fingerprint string) (string, error) {
	fp, err := deviceFingerprint(fingerprint)
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	if err = a.deviceAuthLocked(password, code); err != nil {
		a.mu.Unlock()
		return "", err
	}
	d := a.devices
	if d == nil || d.config.Role != "owner" || d.config.Confirmed != nil || sha256.Sum256(d.request) != fp {
		a.mu.Unlock()
		return "", errV3PairingFingerprint
	}
	err = a.prepareV3DeviceAnswerLocked(d, password, fp)
	wire := bytes.Clone(d.answer)
	a.mu.Unlock()
	defer clear(wire)
	if err != nil {
		return "", err
	}
	return a.savePreparedDeviceFile(d, "passwordsaver-answer.cbor", wire)
}

func (a *App) prepareV3DeviceAnswerLocked(d *deviceWorkspace, password string, fp [32]byte) error {
	if len(d.answer) > 0 {
		if !syncpair.IssuedAnswerMatchesRequest(d.answer, fp) {
			return errV3PairingReplay
		}
		return nil
	}
	keys, err := syncpair.RestoreSpaceKeys(d.config.Seed, d.config.Exchange, d.config.Controller)
	if err != nil {
		return err
	}
	defer keys.Close()
	initial, err := syncpair.VerifySignedMembership(d.config.Initial, d.config.Fingerprint)
	if err != nil {
		return err
	}
	var epochKey [32]byte
	rand.Read(epochKey[:])
	defer clear(epochKey[:])
	owner := initial.Header.Members[0]
	source := syncwire.NewReceiver(initial.Header.SpaceID, initial.Header.Epoch, epochKey[:], map[[16]byte]ed25519.PublicKey{owner.DeviceID: owner.SigningPub[:]})
	accounts, err := d.accounts(context.Background())
	if err != nil {
		return err
	}
	defer clear(accounts)
	signer := keys.DeviceSigningKey()
	defer clear(signer)
	var previous [32]byte
	for i, acc := range accounts {
		data, e := json.Marshal(acc)
		if e != nil {
			return e
		}
		wire, digest, e := syncwire.SealOperation(syncwire.Header{Type: 1, Version: 1, SpaceID: initial.Header.SpaceID, Epoch: initial.Header.Epoch, DeviceID: owner.DeviceID, Seq: uint64(i + 1), PrevHash: previous}, syncwire.LocalOperation{RecordID: deviceRecordID(acc.ID), Action: syncmerge.Put, Data: data}, epochKey[:], signer)
		clear(data)
		if e != nil {
			return e
		}
		if result := source.Receive(wire); result.Status != syncmerge.Applied {
			return errors.Join(ErrVaultMigrationMismatch, result.Err)
		}
		previous = digest
	}
	pairDir := filepath.Join(d.dir, "pairing")
	if err = os.Mkdir(pairDir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	profile, err := openV3PairingProfile(pairDir, a.v2Session.engine)
	if err != nil {
		return err
	}
	answer, err := profile.issuePairingAnswer(password, keys, d.config.Initial, d.request, fp, source, time.Now())
	if err != nil {
		return err
	}
	state, _, err := profile.read(password)
	if err != nil {
		return err
	}
	defer state.wipe()
	if state.OwnerAccepted == nil {
		return errV3PairingState
	}
	d.config.Membership = bytes.Clone(state.OwnerAccepted.Membership)
	d.config.Request = bytes.Clone(d.request)
	if err = d.save(); err != nil {
		return err
	}
	d.answer = bytes.Clone(answer)
	return nil
}
func (a *App) AcceptV3DeviceAnswer(password, code, fingerprint string) error {
	_, err := a.OpenAndAcceptV3DeviceAnswer(password, code, fingerprint)
	return err
}
func (a *App) OpenAndAcceptV3DeviceAnswer(password, code, fingerprint string) (bool, error) {
	fp, err := deviceFingerprint(fingerprint)
	if err != nil {
		return false, err
	}
	a.mu.Lock()
	if err = a.deviceAuthLocked(password, code); err != nil {
		a.mu.Unlock()
		return false, err
	}
	d := a.devices
	if d == nil || d.config.Role != "recipient" || fp != d.config.Fingerprint {
		a.mu.Unlock()
		return false, errV3PairingFingerprint
	}
	ctx := a.ctx
	a.mu.Unlock()
	path, err := deviceOpenFile(ctx)
	if err != nil || path == "" {
		return false, err
	}
	wire, err := readDeviceFile(path, syncpair.MaxAnswerSize)
	if err != nil {
		return false, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d {
		return false, ErrVaultSessionClosed
	}
	if _, err = a.replicaKeySessionLocked(); err != nil {
		return false, err
	}
	profile, err := openV3PairingProfile(filepath.Join(d.dir, "pairing"), a.v2Session.engine)
	if err != nil {
		return false, err
	}
	profile.validateSnapshot = validateDeviceSnapshot
	if _, err = profile.acceptPairingAnswer(password, wire, fp, time.Now()); err != nil {
		return false, err
	}
	state, _, err := profile.read(password)
	if err != nil {
		return false, err
	}
	defer state.wipe()
	if state.Accepted == nil {
		return false, errV3PairingState
	}
	d.config.Membership = state.Accepted.Membership
	if err = d.save(); err != nil {
		return false, err
	}
	return true, nil
}
func (a *App) ConfigureV3Relay(password, code, origin, token, caPEM string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.deviceAuthLocked(password, code); err != nil {
		return err
	}
	return a.finalizeV3RelayLocked(password, "private", origin, token, caPEM)
}

func (a *App) finalizeV3RelayLocked(password, transportMode, origin, token, caPEM string) error {
	d := a.devices
	if d == nil {
		return errDeviceWorkspaceClosed
	}
	if d.config.Confirmed != nil {
		return errors.New("Привязка реле уже зафиксирована. Используйте переключение способа обмена ниже или отключение и проверенный экспорт")
	}
	if len(caPEM) > 64<<10 || len(token) > 64 || len(origin) > 2048 {
		return ErrVaultSelectionAmbiguous
	}
	candidate := *d
	candidate.config = d.config
	candidate.config.RelayURL, candidate.config.Token, candidate.config.CAPEM = origin, token, caPEM
	client, err := candidate.relayClient()
	if err != nil {
		return err
	}
	normalizedOrigin := client.Origin()
	profile, err := openV3PairingProfile(filepath.Join(d.dir, "pairing"), a.v2Session.engine)
	if err != nil {
		return err
	}
	state, _, err := profile.read(password)
	if err != nil {
		return err
	}
	defer state.wipe()
	accepted := state.Accepted
	if d.config.Role == "owner" {
		accepted = state.OwnerAccepted
	}
	if accepted == nil {
		return errors.New("Сначала завершите обмен подписанными файлами")
	}
	m, err := syncpair.VerifySignedMembership(accepted.Membership, d.config.Fingerprint)
	if err != nil {
		return err
	}
	signers := map[[16]byte]ed25519.PublicKey{}
	var deviceID [16]byte
	private := ed25519.NewKeyFromSeed(d.config.Seed)
	pub := private.Public().(ed25519.PublicKey)
	clear(private)
	for _, member := range m.Header.Members {
		signers[member.DeviceID] = member.SigningPub[:]
		if bytes.Equal(pub, member.SigningPub[:]) {
			deviceID = member.DeviceID
		}
	}
	if deviceID == [16]byte{} {
		return errV3PairingState
	}
	confirmed := replicastore.ExchangeContext{Binding: replicastore.ExchangeBinding{SpaceID: m.Header.SpaceID, Epoch: m.Header.Epoch, DeviceID: deviceID, MembershipHash: sha256.Sum256(accepted.Membership), CheckpointHash: sha256.Sum256(accepted.Checkpoint), RelayURL: normalizedOrigin}, Checkpoint: append([]byte{}, accepted.Checkpoint...), EpochKey: append([]byte{}, accepted.EpochKey...), Signers: signers}
	// Persist the wrapped DB key and confirmed inputs before its first commit.
	// Reopening can finish a missing initialization without creating transport.
	var key [replicastore.KeySize]byte
	rand.Read(key[:])
	defer clear(key[:])
	exchangePath := filepath.Join(d.dir, "exchange.sqlite")
	store, e := replicastore.Create(context.Background(), exchangePath, key)
	if e != nil {
		return e
	}
	id := store.Identity()
	wrap, e := a.v2Session.crypto.WrapReplicaKey(id, key)
	if e != nil {
		store.Close()
		_ = os.Remove(exchangePath)
		_ = os.Remove(exchangePath + "-wal")
		_ = os.Remove(exchangePath + "-shm")
		return e
	}
	if d.store != nil {
		d.store.Close()
	}
	d.store = store
	switch transportMode {
	case "managed":
		d.config.TransportMode = "managed"
		d.config.LocalRelayDir = ""
		d.config.LANHost = false
	case "lan":
		d.config.TransportMode = "lan"
		d.config.LocalRelayDir = ""
		d.config.LANHost = d.config.Role == "owner"
	default:
		d.config.TransportMode = "private"
		d.config.LANHost = false
	}
	d.config.PendingPairingCode = ""
	d.config.RelayURL, d.config.Token, d.config.CAPEM = normalizedOrigin, token, caPEM
	d.config.ID = id
	d.config.WrappedKey = wrap
	d.config.Confirmed = &confirmed
	if err = d.save(); err != nil {
		if !errors.Is(err, errVaultCommitUncertain) {
			store.Close()
			d.store = nil
			_ = os.Remove(exchangePath)
			_ = os.Remove(exchangePath + "-wal")
			_ = os.Remove(exchangePath + "-shm")
		}
		a.logoutLocked()
		return err
	}
	if err = d.initializeExchange(); err != nil {
		a.logoutLocked()
		return err
	}
	if err = d.restoreSession(); err != nil {
		return err
	}
	return a.refreshDeviceAccountsLocked()
}

func (a *App) ExportV3AndReturnLocal(password, code string) (string, error) {
	a.mu.Lock()
	if err := a.deviceAuthLocked(password, code); err != nil {
		a.mu.Unlock()
		return "", err
	}
	d := a.devices
	if d == nil || d.config.Confirmed == nil {
		a.mu.Unlock()
		return "", errDeviceWorkspaceClosed
	}
	v, err := d.store.ReadExchange(context.Background(), *d.config.Confirmed)
	if err != nil || !v.State.Disconnected {
		a.mu.Unlock()
		return "", errors.New("Сначала отключите обмен")
	}
	ctx := a.ctx
	a.mu.Unlock()
	path, err := deviceSaveFile(ctx, "vault-v3-export.v2.enc")
	if err != nil || path == "" {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d {
		return "", ErrVaultSessionClosed
	}
	if err = a.deviceAuthLocked(password, code); err != nil {
		return "", err
	}
	if d.config.Confirmed == nil {
		return "", errDeviceWorkspaceClosed
	}
	rechecked, err := d.store.ReadExchange(context.Background(), *d.config.Confirmed)
	if err != nil || rechecked.State == nil || !rechecked.State.Disconnected {
		return "", errors.New("Сначала отключите обмен")
	}
	records, err := d.records(context.Background())
	if err != nil {
		return "", err
	}
	for _, r := range records {
		if len(r.Versions) > 1 {
			return "", errV3MigrationConflict
		}
	}
	accounts, err := d.accounts(context.Background())
	if err != nil {
		return "", err
	}
	vault := cloneVault(a.vault)
	vault.Accounts = accounts
	clearDeviceVersions(vault.Accounts)
	defer wipeVault(vault)
	container, err := verifiedV3V2Export(a.v2Session.engine, a.v2Session.crypto, password, vault)
	if err != nil {
		return "", err
	}
	if path, err = externalBackupPath(path, filepath.Dir(a.v2Session.path)); err != nil {
		return "", err
	}
	if err = writeFileAtomicNoReplaceChecked(path, container, func() error { return nil }); err != nil {
		return "", err
	}
	if err = ensureV2FileUnchanged(path, container); err != nil {
		return "", err
	}
	localPath := filepath.Join(d.dir, "local.v2.enc")
	local, readErr := readV2File(localPath)
	if errors.Is(readErr, os.ErrNotExist) {
		if err = writeFileAtomicNoReplaceChecked(localPath, container, func() error { return nil }); err != nil {
			return "", err
		}
		local = container
	} else if readErr != nil {
		return "", readErr
	} else {
		plain, e := a.v2Session.engine.Decrypt(password, local)
		if e != nil {
			return "", e
		}
		defer clear(plain)
		want, e := json.Marshal(vault)
		if e != nil {
			return "", e
		}
		defer clear(want)
		if !bytes.Equal(plain, want) {
			return "", ErrVaultSessionChanged
		}
	}
	if err = ensureV2FileUnchanged(localPath, local); err != nil {
		return "", err
	}
	d.config.Local = true
	if err = d.save(); err != nil {
		a.logoutLocked()
		return "", err
	}
	if err = a.openDevicesLocked(password); err != nil {
		return "", err
	}
	return path, nil
}

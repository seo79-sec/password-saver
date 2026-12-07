package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"password-saver/internal/syncpair"
	"password-saver/internal/syncrelay"
	"password-saver/internal/syncsession"
)

func managedClientForBuild() (*syncrelay.ManagedClient, string, string, error) {
	origin, caPEM, ok := configuredManagedRelay()
	if !ok {
		return nil, "", "", errors.New("Режим «Через сервер PasswordSaver» не включён в этой сборке")
	}
	httpClient, err := buildRelayHTTPClient(caPEM, 15*time.Second)
	if err != nil {
		return nil, "", "", err
	}
	mc, err := syncrelay.NewManagedClient(origin, httpClient)
	if err != nil {
		return nil, "", "", err
	}
	return mc, origin, caPEM, nil
}

// StartManagedV3Pairing publishes the owner's signed public invitation to the
// managed HTTPS relay and returns a short-lived one-time lookup code.
// The code is only a locator; trust is verified cryptographically and confirmed explicitly.
func (a *App) StartManagedV3Pairing(password, code string) (ManagedPairingView, error) {
	mc, _, _, err := managedClientForBuild()
	if err != nil {
		return ManagedPairingView{}, err
	}
	a.mu.Lock()
	if err := a.deviceAuthLocked(password, code); err != nil {
		a.mu.Unlock()
		return ManagedPairingView{}, err
	}
	d := a.devices
	if d == nil || d.config.Role != "owner" || d.config.Confirmed != nil || !bytes.Equal(d.config.Membership, d.config.Initial) || len(d.answer) > 0 {
		a.mu.Unlock()
		return ManagedPairingView{}, errV3PairingState
	}
	if d.adminCancel != nil {
		a.mu.Unlock()
		return ManagedPairingView{}, syncsession.ErrRunInProgress
	}
	initial, err := syncpair.VerifySignedMembership(d.config.Initial, d.config.Fingerprint)
	if err != nil {
		a.mu.Unlock()
		return ManagedPairingView{}, err
	}
	inv := deviceInvitation{
		Format:      "passwordsaver-device-invitation",
		Version:     1,
		Fingerprint: hex.EncodeToString(d.config.Fingerprint[:]),
		Membership:  d.config.Initial,
	}
	invWire, err := json.Marshal(inv)
	if err == nil {
		_, err = parseDeviceInvitation(invWire)
	}
	if err != nil {
		a.mu.Unlock()
		return ManagedPairingView{}, err
	}
	spaceID := hex.EncodeToString(initial.Header.SpaceID[:])
	ownerID := hex.EncodeToString(initial.Header.OwnerID[:])
	seedCopy := bytes.Clone(d.config.Seed)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	d.adminCancel = cancel
	a.mu.Unlock()

	defer func() {
		clear(seedCopy)
		cancel()
		a.mu.Lock()
		if a.devices == d {
			d.adminCancel = nil
		}
		a.mu.Unlock()
	}()

	ownerKey := ed25519.NewKeyFromSeed(seedCopy)
	defer clear(ownerKey)
	slot, err := mc.CreatePairing(ctx, spaceID, ownerID, ownerKey, invWire, time.Now())
	if err != nil {
		return ManagedPairingView{}, err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d || a.isLockedLocked() {
		return ManagedPairingView{}, ErrVaultSessionClosed
	}
	view := ManagedPairingView{
		Code:      slot.Code,
		State:     "open",
		ExpiresAt: slot.ExpiresAt,
	}
	d.managedPairing = &view
	d.config.TransportMode = "managed"
	d.config.PendingPairingCode = slot.Code
	_ = d.save()
	return view, nil
}

// CheckManagedV3Pairing checks whether a second device has submitted a signed
// pairing request for the active one-time code, verifies its signature and
// ControllerFingerprint in Go, and exposes its SHA-256 for owner confirmation.
func (a *App) CheckManagedV3Pairing() (ManagedPairingView, error) {
	mc, _, _, err := managedClientForBuild()
	if err != nil {
		return ManagedPairingView{}, err
	}
	a.mu.Lock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		a.mu.Unlock()
		return ManagedPairingView{}, err
	}
	d := a.devices
	if d == nil || d.config.Role != "owner" || d.config.Confirmed != nil {
		a.mu.Unlock()
		return ManagedPairingView{}, errV3PairingState
	}
	pairingCode := d.config.PendingPairingCode
	if d.managedPairing != nil && d.managedPairing.Code != "" {
		pairingCode = d.managedPairing.Code
	}
	if pairingCode == "" {
		a.mu.Unlock()
		return ManagedPairingView{}, errors.New("Сначала нажмите «Добавить устройство», чтобы получить код подключения")
	}
	if d.adminCancel != nil {
		a.mu.Unlock()
		return ManagedPairingView{}, syncsession.ErrRunInProgress
	}
	initial, err := syncpair.VerifySignedMembership(d.config.Initial, d.config.Fingerprint)
	if err != nil {
		a.mu.Unlock()
		return ManagedPairingView{}, err
	}
	ownerID := hex.EncodeToString(initial.Header.OwnerID[:])
	seedCopy := bytes.Clone(d.config.Seed)
	ownerFP := d.config.Fingerprint
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	d.adminCancel = cancel
	a.mu.Unlock()

	defer func() {
		clear(seedCopy)
		cancel()
		a.mu.Lock()
		if a.devices == d {
			d.adminCancel = nil
		}
		a.mu.Unlock()
	}()

	ownerKey := ed25519.NewKeyFromSeed(seedCopy)
	defer clear(ownerKey)
	st, err := mc.PairingStatus(ctx, pairingCode, ownerID, ownerKey, time.Now())
	if err != nil {
		return ManagedPairingView{}, err
	}

	var reqFP string
	var verifiedReq []byte
	if st.State == "requested" && len(st.Request) > 0 {
		parsed, fp, parseErr := syncpair.ParseRequest(st.Request, time.Now())
		if parseErr != nil {
			return ManagedPairingView{}, parseErr
		}
		if parsed.Header.ControllerFingerprint != ownerFP {
			return ManagedPairingView{}, errV3PairingFingerprint
		}
		reqFP = hex.EncodeToString(fp[:])
		verifiedReq = st.Request
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d || a.isLockedLocked() {
		return ManagedPairingView{}, ErrVaultSessionClosed
	}
	if len(verifiedReq) > 0 {
		d.request = verifiedReq
		d.config.Request = bytes.Clone(verifiedReq)
		if err := d.save(); err != nil {
			return ManagedPairingView{}, err
		}
	}
	view := ManagedPairingView{
		Code:               pairingCode,
		State:              st.State,
		ExpiresAt:          st.ExpiresAt,
		RequestFingerprint: reqFP,
	}
	d.managedPairing = &view
	return view, nil
}

// ApproveManagedV3Pairing signs the HPKE answer locally, uploads it to the
// managed relay so the relay provisions per-device bearer tokens AFTER owner
// confirmation, and automatically configures the owner's relay binding.
func (a *App) ApproveManagedV3Pairing(password, code, requestFingerprint string) error {
	mc, origin, caPEM, err := managedClientForBuild()
	if err != nil {
		return err
	}
	fp, err := deviceFingerprint(requestFingerprint)
	if err != nil {
		return err
	}
	a.mu.Lock()
	if err := a.deviceAuthLocked(password, code); err != nil {
		a.mu.Unlock()
		return err
	}
	d := a.devices
	if d == nil || d.config.Role != "owner" || d.config.Confirmed != nil || sha256.Sum256(d.request) != fp {
		a.mu.Unlock()
		return errV3PairingFingerprint
	}
	if d.adminCancel != nil {
		a.mu.Unlock()
		return syncsession.ErrRunInProgress
	}
	pairingCode := d.config.PendingPairingCode
	if d.managedPairing != nil && d.managedPairing.Code != "" {
		pairingCode = d.managedPairing.Code
	}
	if pairingCode == "" {
		a.mu.Unlock()
		return errV3PairingState
	}
	if err := a.prepareV3DeviceAnswerLocked(d, password, fp); err != nil {
		a.mu.Unlock()
		return err
	}
	m, err := syncpair.VerifySignedMembership(d.config.Membership, d.config.Fingerprint)
	if err != nil || len(m.Header.Members) != 2 {
		a.mu.Unlock()
		return errV3PairingState
	}
	spaceID := hex.EncodeToString(m.Header.SpaceID[:])
	ownerID := hex.EncodeToString(m.Header.OwnerID[:])
	recID := ""
	for _, member := range m.Header.Members {
		if member.DeviceID != m.Header.OwnerID {
			recID = hex.EncodeToString(member.DeviceID[:])
		}
	}
	if recID == "" {
		a.mu.Unlock()
		return errV3PairingState
	}
	answerWire := bytes.Clone(d.answer)
	seedCopy := bytes.Clone(d.config.Seed)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	d.adminCancel = cancel
	a.mu.Unlock()

	defer func() {
		clear(answerWire)
		clear(seedCopy)
		cancel()
		a.mu.Lock()
		if a.devices == d {
			d.adminCancel = nil
		}
		a.mu.Unlock()
	}()

	ownerKey := ed25519.NewKeyFromSeed(seedCopy)
	defer clear(ownerKey)
	ownerToken, err := mc.ApprovePairing(ctx, pairingCode, spaceID, ownerID, recID, ownerKey, answerWire, time.Now())
	if err != nil {
		return err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d || a.isLockedLocked() {
		return ErrVaultSessionClosed
	}
	if err := a.finalizeV3RelayLocked(password, "managed", origin, ownerToken, caPEM); err != nil {
		return err
	}
	d.managedPairing = nil
	return nil
}

// CancelManagedV3Pairing cancels the owner's active pairing code on the server
// and clears local pending pairing metadata.
func (a *App) CancelManagedV3Pairing() error {
	mc, _, _, err := managedClientForBuild()
	if err != nil {
		return err
	}
	a.mu.Lock()
	if _, err := a.replicaKeySessionLocked(); err != nil {
		a.mu.Unlock()
		return err
	}
	d := a.devices
	if d == nil || d.config.Role != "owner" {
		a.mu.Unlock()
		return errV3PairingState
	}
	pairingCode := d.config.PendingPairingCode
	if d.managedPairing != nil && d.managedPairing.Code != "" {
		pairingCode = d.managedPairing.Code
	}
	if pairingCode == "" {
		d.managedPairing = nil
		a.mu.Unlock()
		return nil
	}
	initial, err := syncpair.VerifySignedMembership(d.config.Initial, d.config.Fingerprint)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	ownerID := hex.EncodeToString(initial.Header.OwnerID[:])
	seedCopy := bytes.Clone(d.config.Seed)
	a.mu.Unlock()

	defer clear(seedCopy)
	ownerKey := ed25519.NewKeyFromSeed(seedCopy)
	defer clear(ownerKey)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = mc.CancelPairing(ctx, pairingCode, ownerID, ownerKey, time.Now())

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d || a.isLockedLocked() {
		return ErrVaultSessionClosed
	}
	d.managedPairing = nil
	d.config.PendingPairingCode = ""
	if d.config.Confirmed == nil && len(d.answer) == 0 {
		clear(d.request)
		d.request = nil
		d.config.Request = nil
	}
	return d.save()
}

// LookupManagedV3Pairing fetches a signed public invitation from the managed
// relay using the one-time lookup code, cryptographically verifies the owner's
// signature and fingerprint in Go, and stores the verified invitation locally.
func (a *App) LookupManagedV3Pairing(pairingCode string) (string, error) {
	mc, _, _, err := managedClientForBuild()
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	session, err := a.replicaKeySessionLocked()
	if err != nil {
		a.mu.Unlock()
		return "", err
	}
	if a.deviceWorkspaceExistsLocked() {
		a.mu.Unlock()
		return "", errV3PairingState
	}
	a.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	lookup, err := mc.LookupPairing(ctx, strings.TrimSpace(pairingCode))
	if err != nil {
		return "", err
	}
	inv, err := parseDeviceInvitation(lookup.Invitation)
	if err != nil {
		return "", err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	current, err := a.replicaKeySessionLocked()
	if err != nil || current != session || a.deviceWorkspaceExistsLocked() {
		return "", ErrVaultSessionClosed
	}
	if err := a.updateVault(func(v *Vault) {
		v.DeviceSetupRole = "recipient"
		v.DeviceTransportMode = "managed"
		v.DeviceInvitation = bytes.Clone(lookup.Invitation)
	}); err != nil {
		return "", err
	}
	a.managedJoinCode = strings.TrimSpace(pairingCode)
	return inv.Fingerprint, nil
}

// SubmitManagedV3PairingRequest creates the recipient's local keys & signed
// syncpair.Request and submits it to the managed relay slot. Returns the 64-hex
// request SHA-256 for explicit comparison on both devices.
func (a *App) SubmitManagedV3PairingRequest(password, code, pairingCode, ownerFingerprint string) (string, error) {
	mc, _, _, err := managedClientForBuild()
	if err != nil {
		return "", err
	}
	trimmedCode := strings.TrimSpace(pairingCode)
	if trimmedCode == "" {
		a.mu.Lock()
		trimmedCode = a.managedJoinCode
		a.mu.Unlock()
	}
	if trimmedCode == "" {
		return "", errors.New("Введите код подключения с основного компьютера")
	}
	digest, err := a.BeginV3DeviceRequest(password, code, ownerFingerprint)
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	d := a.devices
	if d == nil {
		a.mu.Unlock()
		return "", ErrVaultSessionClosed
	}
	reqWire := bytes.Clone(d.request)
	seedCopy := bytes.Clone(d.config.Seed)
	a.mu.Unlock()

	defer clear(reqWire)
	defer clear(seedCopy)

	parsed, _, err := syncpair.ParseRequest(reqWire, time.Now())
	if err != nil {
		return "", err
	}
	recID := hex.EncodeToString(parsed.Header.DeviceID[:])
	recKey := ed25519.NewKeyFromSeed(seedCopy)
	defer clear(recKey)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := mc.SubmitPairingRequest(ctx, trimmedCode, recID, recKey, reqWire, time.Now()); err != nil {
		// Roll back unsubmitted workspace cleanly so user can retry with a fresh code.
		a.mu.Lock()
		if a.devices == d && !a.isLockedLocked() {
			_ = a.cancelV3DeviceSetupLocked(password)
		}
		a.mu.Unlock()
		return "", err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d || a.isLockedLocked() {
		return "", ErrVaultSessionClosed
	}
	d.config.TransportMode = "managed"
	d.config.PendingPairingCode = trimmedCode
	if err := d.save(); err != nil {
		return "", err
	}
	d.managedPairing = &ManagedPairingView{
		Code:               trimmedCode,
		State:              "requested",
		RequestFingerprint: digest,
	}
	return digest, nil
}

// ClaimManagedV3Pairing claims the single-use encrypted answer and per-device
// bearer token after the owner approves the request, verifies the owner's
// signature and snapshot locally, and configures the managed relay binding.
func (a *App) ClaimManagedV3Pairing(password, code, ownerFingerprint string) error {
	mc, origin, caPEM, err := managedClientForBuild()
	if err != nil {
		return err
	}
	fp, err := deviceFingerprint(ownerFingerprint)
	if err != nil {
		return err
	}
	a.mu.Lock()
	if err := a.deviceAuthLocked(password, code); err != nil {
		a.mu.Unlock()
		return err
	}
	d := a.devices
	if d == nil || d.config.Role != "recipient" || d.config.Confirmed != nil || fp != d.config.Fingerprint {
		a.mu.Unlock()
		return errV3PairingFingerprint
	}
	if d.adminCancel != nil {
		a.mu.Unlock()
		return syncsession.ErrRunInProgress
	}
	pairingCode := d.config.PendingPairingCode
	if d.managedPairing != nil && d.managedPairing.Code != "" {
		pairingCode = d.managedPairing.Code
	}
	if pairingCode == "" {
		a.mu.Unlock()
		return errV3PairingState
	}
	reqWire := bytes.Clone(d.request)
	seedCopy := bytes.Clone(d.config.Seed)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	d.adminCancel = cancel
	a.mu.Unlock()

	defer func() {
		clear(reqWire)
		clear(seedCopy)
		cancel()
		a.mu.Lock()
		if a.devices == d {
			d.adminCancel = nil
		}
		a.mu.Unlock()
	}()

	parsed, _, err := syncpair.ParseRequest(reqWire, time.Now())
	if err != nil {
		return err
	}
	recID := hex.EncodeToString(parsed.Header.DeviceID[:])
	recKey := ed25519.NewKeyFromSeed(seedCopy)
	defer clear(recKey)

	claim, err := mc.ClaimPairing(ctx, pairingCode, recID, recKey, time.Now())
	if err != nil {
		return err
	}
	defer clear(claim.Answer)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.devices != d || a.isLockedLocked() {
		return ErrVaultSessionClosed
	}
	profile, err := openV3PairingProfile(filepath.Join(d.dir, "pairing"), a.v2Session.engine)
	if err != nil {
		return err
	}
	profile.validateSnapshot = validateDeviceSnapshot
	if _, err := profile.acceptPairingAnswer(password, claim.Answer, fp, time.Now()); err != nil {
		return err
	}
	state, _, err := profile.read(password)
	if err != nil {
		return err
	}
	defer state.wipe()
	if state.Accepted == nil {
		return errV3PairingState
	}
	d.config.Membership = state.Accepted.Membership
	if err := d.save(); err != nil {
		return err
	}
	if err := a.finalizeV3RelayLocked(password, "managed", origin, claim.Token, caPEM); err != nil {
		return err
	}
	d.managedPairing = nil
	a.managedJoinCode = ""
	return nil
}

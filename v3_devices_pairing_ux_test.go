package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"password-saver/internal/syncpair"
)

func deviceFileDialogs(t *testing.T) {
	t.Helper()
	open, save := deviceOpenFile, deviceSaveFile
	t.Cleanup(func() { deviceOpenFile, deviceSaveFile = open, save })
}

func TestDeviceInvitationAndPreparedFileLifecycle(t *testing.T) {
	owner, _, original := passwordChangeFixture(t, true)
	owner.idleTimeout = 0
	code := currentCode(t, original.TwoFASecret)
	deviceTestPrepare(t, owner, code)
	recipient := deviceTestRecipient(t, owner)
	defer owner.Logout()
	defer recipient.Logout()
	deviceFileDialogs(t)
	usb := t.TempDir()
	invitationPath := filepath.Join(usb, "invitation.cbor")
	deviceSaveFile = func(_ context.Context, name string) (string, error) {
		if name != "passwordsaver-invitation.json" {
			t.Fatal(name)
		}
		return invitationPath, nil
	}
	_, err := owner.SaveV3DeviceInvitation()
	deviceCheck(t, err)
	wire := readPasswordChangeTestFile(t, invitationPath)
	inv, err := parseDeviceInvitation(wire)
	deviceCheck(t, err)
	// The public format has exactly four keys, never vault or private-key data.
	var fields map[string]json.RawMessage
	deviceCheck(t, json.Unmarshal(wire, &fields))
	if len(fields) != 4 {
		t.Fatal("unexpected invitation fields")
	}
	deviceOpenFile = func(context.Context) (string, error) { return invitationPath, nil }
	restoreRecipient := setStorageDirectoryOverrideForTest(filepath.Dir(recipient.v2Session.path))
	got, err := recipient.OpenV3DeviceInvitation()
	restoreRecipient()
	deviceCheck(t, err)
	if got != inv.Fingerprint {
		t.Fatal("owner changed")
	}
	status, err := recipient.GetDevicesStatus()
	deviceCheck(t, err)
	if status.Role != "recipient" || status.Fingerprint != got {
		t.Fatal(status)
	}
	if _, err = recipient.BeginV3DeviceRequest(migrationTestPassword, "", hex.EncodeToString(bytes.Repeat([]byte{1}, 32))); !errors.Is(err, errV3PairingFingerprint) {
		t.Fatal("request ignored the imported owner binding", err)
	}
	// A closed native dialog must leave the fully prepared request persisted.
	deviceSaveFile = func(_ context.Context, name string) (string, error) {
		if name != "passwordsaver-request.cbor" || recipient.devices == nil || len(recipient.devices.request) == 0 {
			t.Fatal("dialog before request preparation")
		}
		return "", nil
	}
	path, err := recipient.CreateAndSaveV3DeviceRequest(migrationTestPassword, "", got)
	deviceCheck(t, err)
	if path != "" {
		t.Fatal("cancelled save claimed success")
	}
	request := bytes.Clone(recipient.devices.request)
	fingerprint := sha256.Sum256(request)
	deviceCheck(t, recipient.OpenV3Devices(migrationTestPassword, ""))
	if !bytes.Equal(request, recipient.devices.request) {
		t.Fatal("reopen regenerated request")
	}
	requestPath := filepath.Join(usb, "request.cbor")
	deviceSaveFile = func(context.Context, string) (string, error) { return requestPath, nil }
	_, err = recipient.SaveV3DeviceRequest() // No fresh password/TOTP.
	deviceCheck(t, err)
	if !bytes.Equal(request, readPasswordChangeTestFile(t, requestPath)) {
		t.Fatal("retry changed bytes")
	}
	if _, err = recipient.SaveV3DeviceRequest(); !errors.Is(err, ErrVaultV2TargetExists) {
		t.Fatalf("overwrote request: %v", err)
	}
	deviceOpenFile = func(context.Context) (string, error) { return requestPath, nil }
	review, err := owner.ReviewV3DeviceRequest()
	deviceCheck(t, err)
	if review != hex.EncodeToString(fingerprint[:]) {
		t.Fatal("review digest changed")
	}
	deviceSaveFile = func(context.Context, string) (string, error) {
		if len(owner.devices.answer) == 0 {
			t.Fatal("dialog before answer preparation")
		}
		return "", nil
	}
	path, err = owner.IssueV3DeviceAnswer(migrationTestPassword, code, review)
	deviceCheck(t, err)
	if path != "" {
		t.Fatal("cancelled answer save claimed success")
	}
	answer := bytes.Clone(owner.devices.answer)
	deviceCheck(t, owner.OpenV3Devices(migrationTestPassword, code))
	if !bytes.Equal(answer, owner.devices.answer) {
		t.Fatal("reopen lost prepared answer")
	}
	status, err = owner.GetDevicesStatus()
	deviceCheck(t, err)
	if !status.AnswerPrepared || status.Role != "owner" || status.RequestFingerprint != review {
		t.Fatal(status)
	}
	answerPath := filepath.Join(usb, "answer.cbor")
	deviceSaveFile = func(context.Context, string) (string, error) { return answerPath, nil }
	_, err = owner.SaveV3DeviceAnswer()
	deviceCheck(t, err)
	if !bytes.Equal(answer, readPasswordChangeTestFile(t, answerPath)) {
		t.Fatal("answer retry changed bytes")
	}
	deviceOpenFile = func(context.Context) (string, error) { return "", nil }
	accepted, err := recipient.OpenAndAcceptV3DeviceAnswer(migrationTestPassword, "", got)
	deviceCheck(t, err)
	if accepted {
		t.Fatal("cancelled picker accepted an answer")
	}
	deviceOpenFile = func(context.Context) (string, error) { return answerPath, nil }
	accepted, err = recipient.OpenAndAcceptV3DeviceAnswer(migrationTestPassword, "", got)
	deviceCheck(t, err)
	if !accepted {
		t.Fatal("answer not accepted")
	}
	accounts, err := recipient.GetAccounts()
	deviceCheck(t, err)
	if len(accounts) != 0 {
		t.Fatal("recipient records available before exchange initialization")
	}
}

func TestDeviceInvitationRejectsTampering(t *testing.T) {
	membership, fp, keys, err := syncpair.NewSpace()
	deviceCheck(t, err)
	defer keys.Close()
	inv := deviceInvitation{"passwordsaver-device-invitation", 1, hex.EncodeToString(fp[:]), membership}
	for _, kind := range []string{"version", "fingerprint", "signature", "unknown", "trailing"} {
		t.Run(kind, func(t *testing.T) {
			candidate := inv
			candidate.Membership = bytes.Clone(inv.Membership)
			switch kind {
			case "version":
				candidate.Version++
			case "fingerprint":
				candidate.Fingerprint = hex.EncodeToString(bytes.Repeat([]byte{1}, 32))
			case "signature":
				candidate.Membership[len(membership)-1] ^= 1
			}
			wire, err := json.Marshal(candidate)
			deviceCheck(t, err)
			if kind == "unknown" {
				wire = bytes.Replace(wire, []byte(`"version":1`), []byte(`"version":1,"secret":"forbidden"`), 1)
			}
			if kind == "trailing" {
				wire = append(wire, []byte(`{}`)...)
			}
			if _, err = parseDeviceInvitation(wire); err == nil {
				t.Fatal("tampering accepted")
			}
		})
	}
}

func TestDeviceRequestExpiryAndWrongOwnerDoNotChangeReview(t *testing.T) {
	owner, _, _ := passwordChangeFixture(t, false)
	owner.idleTimeout = 0
	defer owner.Logout()
	deviceTestPrepare(t, owner, "")
	deviceFileDialogs(t)
	fp := owner.devices.config.Fingerprint
	for _, kind := range []string{"expired", "wrong-owner"} {
		t.Run(kind, func(t *testing.T) {
			now := time.Now()
			controller := fp
			if kind == "expired" {
				now = now.Add(-11 * time.Minute)
			} else {
				controller[0] ^= 1
			}
			wire, _, _, err := syncpair.NewRequest(controller, now)
			deviceCheck(t, err)
			path := filepath.Join(t.TempDir(), "request.cbor")
			deviceCheck(t, os.WriteFile(path, wire, 0600))
			deviceOpenFile = func(context.Context) (string, error) { return path, nil }
			before := bytes.Clone(owner.devices.request)
			if _, err = owner.ReviewV3DeviceRequest(); err == nil {
				t.Fatal("invalid request accepted")
			}
			if !bytes.Equal(before, owner.devices.request) {
				t.Fatal("review changed on failure")
			}
		})
	}
}

func TestDeviceRoleChangePreservesSourceAndLateSaveCannotWrite(t *testing.T) {
	owner, engine, original := passwordChangeFixture(t, false)
	owner.idleTimeout = 0
	defer owner.Logout()
	deviceCheck(t, owner.SelectV3DeviceRole("owner", "", ""))
	// Role selection is stored in the authenticated v2 profile, before migration.
	stored, err := readV2VaultAt(owner.v2Session.path, engine, migrationTestPassword)
	deviceCheck(t, err)
	if stored.DeviceSetupRole != "owner" {
		t.Fatal("role choice was not persisted")
	}
	wipeVault(stored)
	deviceTestPrepare(t, owner, "")
	if err = owner.SelectV3DeviceRole("recipient", "wrong", ""); err == nil {
		t.Fatal("role changed without auth")
	}
	deviceCheck(t, owner.SelectV3DeviceRole("recipient", migrationTestPassword, ""))
	status, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	if status.Role != "recipient" || status.State != "local-v2" {
		t.Fatal(status)
	}
	accounts, err := owner.GetAccounts()
	deviceCheck(t, err)
	if !reflect.DeepEqual(accounts, buildAccountSummaries(original.Accounts)) {
		t.Fatal("role change lost source accounts")
	}
	deviceTestPrepare(t, owner, "")
	deviceFileDialogs(t)
	path := filepath.Join(t.TempDir(), "late-invitation.cbor")
	deviceSaveFile = func(context.Context, string) (string, error) {
		deviceCheck(t, owner.SelectV3DeviceRole("recipient", migrationTestPassword, ""))
		return path, nil
	}
	if _, err = owner.SaveV3DeviceInvitation(); err == nil {
		t.Fatal("late save after role change accepted")
	}
	if _, err = os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("late file was written after role change")
	}
	deviceTestPrepare(t, owner, "")
	deviceSaveFile = func(context.Context, string) (string, error) { owner.Logout(); return path, nil }
	if _, err = owner.SaveV3DeviceInvitation(); err == nil {
		t.Fatal("late save after lock accepted")
	}
	if _, err = os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("late file was written")
	}
}

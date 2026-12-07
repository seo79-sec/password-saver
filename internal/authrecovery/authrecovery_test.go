package authrecovery

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	cryptov2 "password-saver/crypto/v2"
)

func TestWebAuthnPRFWrapperRoundTripForeignAuthenticatorAndProfileBinding(t *testing.T) {
	engine, err := cryptov2.NewEngine(cryptov2.Options{})
	if err != nil {
		t.Fatal(err)
	}
	const masterPass = "Synthetic-Master-Pass-Auth-2026!"
	syntheticPlain := []byte(`{"accounts":[{"id":"1","title":"Synthetic Vault","login":"user@example.test","password":"Synthetic-Entry-Secret"}]}`)
	container, printableKey, err := engine.EncryptWithRecoveryKey(masterPass, syntheticPlain)
	if err != nil {
		t.Fatal(err)
	}
	recoverySecret, err := DecodeRecoverySecret(printableKey)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(recoverySecret)

	var profileA, profileB [ProfileIDSize]byte
	rand.Read(profileA[:])
	rand.Read(profileB[:])
	credID := []byte("synthetic-webauthn-credential-id-01")
	prfSalt := make([]byte, SaltSize)
	prfGood := make([]byte, SecretSize)
	prfForeign := make([]byte, SecretSize)
	rand.Read(prfSalt)
	rand.Read(prfGood)
	rand.Read(prfForeign)

	w, err := SealWithPRF(profileA, "08987058cadc4b81b6e130de50dcbe96", credID, prfSalt, prfGood, recoverySecret, "Windows Hello (Synthetic)")
	if err != nil {
		t.Fatalf("SealWithPRF: %v", err)
	}
	raw, err := MarshalWrapper(w)
	if err != nil {
		t.Fatalf("MarshalWrapper: %v", err)
	}
	// Serialized wrapper must NEVER contain master password, raw PRF output, or plaintext recovery key.
	if bytes.Contains(raw, []byte(masterPass)) ||
		bytes.Contains(raw, []byte(printableKey)) ||
		bytes.Contains(raw, prfGood) ||
		strings.Contains(string(raw), base64.StdEncoding.EncodeToString(prfGood)) ||
		strings.Contains(string(raw), base64.StdEncoding.EncodeToString(recoverySecret)) {
		t.Fatalf("wrapper leaked sensitive secret material: %s", raw)
	}

	// Simulate app restart: re-parse wrapper from disk bytes and unwrap with registered authenticator's PRF output.
	reloaded, err := ParseWrapper(raw)
	if err != nil {
		t.Fatalf("ParseWrapper: %v", err)
	}
	openedSecret, err := OpenWithPRF(reloaded, profileA, prfGood)
	if err != nil {
		t.Fatalf("OpenWithPRF valid: %v", err)
	}
	defer clear(openedSecret)
	reconstructedKey, err := EncodeRecoveryKeyFromSecret(openedSecret)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := engine.DecryptWithRecoveryKey(reconstructedKey, container)
	if err != nil || !bytes.Equal(plain, syntheticPlain) {
		t.Fatalf("DecryptWithRecoveryKey after authenticator unwrap failed: err=%v", err)
	}

	// Foreign authenticator (different PRF output) MUST fail!
	if _, err := OpenWithPRF(reloaded, profileA, prfForeign); !errors.Is(err, ErrAuthRecoveryInvalid) {
		t.Fatalf("foreign authenticator must fail with ErrAuthRecoveryInvalid, got %v", err)
	}

	// Different profile ID MUST fail!
	if _, err := OpenWithPRF(reloaded, profileB, prfGood); !errors.Is(err, ErrProfileMismatch) {
		t.Fatalf("different profile must fail with ErrProfileMismatch, got %v", err)
	}

	// Tampered AAD metadata (authenticatorID / credentialID) MUST fail!
	tampered := *reloaded
	tampered.AuthenticatorID = "ffffffffffffffffffffffffffffffff"
	if _, err := OpenWithPRF(&tampered, profileA, prfGood); !errors.Is(err, ErrAuthRecoveryInvalid) {
		t.Fatalf("tampered authenticatorID must fail AEAD, got %v", err)
	}
}

func TestRecoveryScenariosCancelMissingRevokedOldBackupAndTOTPIndependence(t *testing.T) {
	engine, err := cryptov2.NewEngine(cryptov2.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var profileID [ProfileIDSize]byte
	rand.Read(profileID[:])

	// 1. 6-digit TOTP code can NEVER be used as decryption key material!
	if err := RejectShortCodeAsKeyMaterial([]byte("123456")); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("6-digit TOTP must be rejected as key material, got %v", err)
	}
	prfSalt := make([]byte, SaltSize)
	prfOut1 := make([]byte, SecretSize)
	prfOut2 := make([]byte, SecretSize)
	rand.Read(prfSalt)
	rand.Read(prfOut1)
	rand.Read(prfOut2)

	// 2. Old backup vs rotated/replaced registration + Shamir & single-key coexistence regression.
	oldPlain := []byte(`{"accounts":[{"id":"old-1","title":"Old Backup"}]}`)
	oldBackup, oldKey, err := engine.EncryptWithRecoveryKey("Old-Master-Pass-2026!", oldPlain)
	if err != nil {
		t.Fatal(err)
	}
	// Verify Shamir 2-of-3 shares continue working identically in crypto/v2.
	shamirContainer, shares, err := engine.EncryptWithRecoveryShares("Old-Master-Pass-2026!", oldPlain)
	if err != nil || len(shares) != 3 {
		t.Fatalf("EncryptWithRecoveryShares regression: %v", err)
	}
	combinedKey, err := cryptov2.CombineRecoveryKeyShares(shares[0], shares[2])
	if err != nil {
		t.Fatalf("CombineRecoveryKeyShares regression: %v", err)
	}
	if shamirPlain, err := engine.DecryptWithRecoveryKey(combinedKey, shamirContainer); err != nil || !bytes.Equal(shamirPlain, oldPlain) {
		t.Fatalf("DecryptWithRecoveryKey from shares regression: err=%v", err)
	}

	oldSecret, _ := DecodeRecoverySecret(oldKey)
	defer clear(oldSecret)
	oldWrapper, err := SealWithPRF(profileID, "aaguid-1", []byte("cred-1"), prfSalt, prfOut1, oldSecret, "Old Auth")
	if err != nil {
		t.Fatal(err)
	}

	// Replace with a NEW registration (new DEK + new recovery secret + new authenticator).
	newPlain := []byte(`{"accounts":[{"id":"new-1","title":"Current Vault"}]}`)
	newPrimary, newKey, err := engine.EncryptWithRecoveryKey("New-Master-Pass-2026!", newPlain)
	if err != nil {
		t.Fatal(err)
	}
	newSecret, _ := DecodeRecoverySecret(newKey)
	defer clear(newSecret)
	newWrapper, err := SealWithPRF(profileID, "aaguid-2", []byte("cred-2"), prfSalt, prfOut2, newSecret, "New Auth")
	if err != nil {
		t.Fatal(err)
	}

	// 6-digit TOTP passed directly to OpenWithPRF is rejected.
	if _, err := OpenWithPRF(newWrapper, profileID, []byte("123456")); !errors.Is(err, ErrAuthRecoveryInvalid) {
		t.Fatalf("6-digit TOTP must not open PRF wrapper, got %v", err)
	}

	// Old wrapper still opens old backup (same slot), NOT new primary (replaced/revoked slot)!
	unwrappedOld, err := OpenWithPRF(oldWrapper, profileID, prfOut1)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(unwrappedOld)
	oldRecKey, _ := EncodeRecoveryKeyFromSecret(unwrappedOld)
	if got, err := engine.DecryptWithRecoveryKey(oldRecKey, oldBackup); err != nil || !bytes.Equal(got, oldPlain) {
		t.Fatalf("old backup should still open with old wrapper: %v", err)
	}
	if _, err := engine.DecryptWithRecoveryKey(oldRecKey, newPrimary); err == nil {
		t.Fatal("old revoked/replaced wrapper must NOT open rotated new primary container")
	}

	// New wrapper opens new primary, NOT old backup!
	unwrappedNew, err := OpenWithPRF(newWrapper, profileID, prfOut2)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(unwrappedNew)
	newRecKey, _ := EncodeRecoveryKeyFromSecret(unwrappedNew)
	if got, err := engine.DecryptWithRecoveryKey(newRecKey, newPrimary); err != nil || !bytes.Equal(got, newPlain) {
		t.Fatalf("new primary should open with new wrapper: %v", err)
	}
	if _, err := engine.DecryptWithRecoveryKey(newRecKey, oldBackup); err == nil {
		t.Fatal("new wrapper must NOT open old backup from previous recovery slot")
	}

	// Verify explicit error types for cancel, unavailable device, and revoked credential.
	for _, sentinel := range []error{ErrUserCancelled, ErrDeviceUnavailable, ErrCredentialNotFound, ErrPRFNotSupported} {
		if sentinel == nil || sentinel.Error() == "" {
			t.Fatal("expected non-empty sentinel error")
		}
	}
}

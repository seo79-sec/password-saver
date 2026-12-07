package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	cryptov2 "password-saver/crypto/v2"
	"password-saver/internal/authrecovery"
)

type fakeWebAuthnAuthenticator struct {
	name          string
	aaguidHex     string
	secretSeed    []byte
	credID        []byte
	omitCreatePRF bool
	registerErr   error
	assertErr     error
	apiVersion    uint32
	uvpaAvailable bool
	available     bool
}

func newFakeWebAuthnAuthenticator(name string, seedByte byte) *fakeWebAuthnAuthenticator {
	return &fakeWebAuthnAuthenticator{
		name:          name,
		aaguidHex:     windowsHelloAAGUIDHex,
		secretSeed:    bytes.Repeat([]byte{seedByte}, 32),
		credID:        []byte("synthetic-cred-" + name),
		apiVersion:    9,
		uvpaAvailable: true,
		available:     true,
	}
}

func (f *fakeWebAuthnAuthenticator) prf(credID, prfSalt []byte) []byte {
	mac := hmac.New(sha256.New, f.secretSeed)
	mac.Write(credID)
	mac.Write(prfSalt)
	return mac.Sum(nil)
}

func installFakeWebAuthn(t *testing.T, active **fakeWebAuthnAuthenticator) {
	t.Helper()
	origProbe := authRecoveryProbe
	origReg := authRecoveryRegister
	origAssert := authRecoveryAssert
	t.Cleanup(func() {
		authRecoveryProbe = origProbe
		authRecoveryRegister = origReg
		authRecoveryAssert = origAssert
	})

	authRecoveryProbe = func() authrecovery.WebAuthnCapabilities {
		cur := *active
		if cur == nil || !cur.available {
			return authrecovery.WebAuthnCapabilities{}
		}
		return authrecovery.WebAuthnCapabilities{
			Available:     true,
			APIVersion:    cur.apiVersion,
			PRFApiReady:   cur.apiVersion >= 6,
			UVPAAvailable: cur.uvpaAvailable,
			Authenticators: []authrecovery.AuthenticatorInfo{
				{Name: cur.name, IDHex: cur.aaguidHex},
			},
		}
	}
	authRecoveryRegister = func(hwnd uintptr, rpID, userDisplayName string, userID, prfSalt []byte, attachment uint32) (*authrecovery.WebAuthnRegistration, error) {
		cur := *active
		if cur == nil || !cur.available {
			return nil, authrecovery.ErrPlatformUnsupported
		}
		if cur.registerErr != nil {
			return nil, cur.registerErr
		}
		reg := &authrecovery.WebAuthnRegistration{
			CredentialID: append([]byte(nil), cur.credID...),
			AAGUIDHex:    cur.aaguidHex,
			PRFEnabled:   true,
		}
		if !cur.omitCreatePRF {
			reg.PRFOutput = cur.prf(cur.credID, prfSalt)
		}
		return reg, nil
	}
	authRecoveryAssert = func(hwnd uintptr, rpID string, credentialID, prfSalt []byte) ([]byte, error) {
		cur := *active
		if cur == nil || !cur.available {
			return nil, authrecovery.ErrPlatformUnsupported
		}
		if cur.assertErr != nil {
			return nil, cur.assertErr
		}
		return cur.prf(credentialID, prfSalt), nil
	}
}

func TestAuthRecoveryRegisterRestartAndRecover(t *testing.T) {
	app, engine, original := passwordChangeFixture(t, true)
	code := func() string { return currentCode(t, original.TwoFASecret) }

	ownerAuth := newFakeWebAuthnAuthenticator("owner-hello", 0x31)
	foreignAuth := newFakeWebAuthnAuthenticator("foreign-key", 0x99)
	active := ownerAuth
	installFakeWebAuthn(t, &active)

	// Registration requires fresh master password and valid TOTP.
	before := importFileSnapshot(t, ".")
	if _, err := app.RegisterAuthRecovery("wrong synthetic password", code(), "Windows Hello"); !errors.Is(err, ErrVaultV2Authentication) {
		t.Fatalf("wrong password error = %v", err)
	}
	if _, err := app.RegisterAuthRecovery(migrationTestPassword, "000000", "Windows Hello"); err == nil {
		t.Fatal("wrong TOTP accepted during auth recovery registration")
	}
	expectImportSnapshot(t, ".", before)

	// Register authenticator (also verify fallback when MakeCredential omits PRFOutput).
	ownerAuth.omitCreatePRF = true
	status, err := app.RegisterAuthRecovery(migrationTestPassword, code(), "Windows Hello PC")
	if err != nil {
		t.Fatalf("RegisterAuthRecovery failed: %v", err)
	}
	if !status.Configured || status.Label != "Windows Hello PC" || status.Method != cryptov2.AuthRecoveryMethodWebAuthnPRF {
		t.Fatalf("unexpected auth status: %+v", status)
	}
	if !status.WindowsHelloRecovery || !status.BackupWindowsHelloRecovery || status.WindowsHelloLogin {
		t.Fatalf("unexpected Hello recovery or login capabilities: %+v", status)
	}

	// Ordinary CRUD after registration must keep the rev 4 AuthRecoverySlot intact.
	if err := app.AddAccount("AfterAuthReg", "user@example.test", "SyntheticEntry!99"); err != nil {
		t.Fatalf("AddAccount after auth registration failed: %v", err)
	}
	app.Logout()

	// Simulate fresh process restart.
	restarted := passwordChangeApp(t, engine)
	pubStatus := restarted.GetVaultStatus()
	if !pubStatus.AuthRecoveryConfigured || pubStatus.AuthRecoveryLabel != "Windows Hello PC" {
		t.Fatalf("public status missing auth recovery summary: %+v", pubStatus)
	}

	// Foreign authenticator must fail cleanly without touching files.
	snapshotBeforeReset := importFileSnapshot(t, ".")
	active = foreignAuth
	if _, err := restarted.PrepareAuthRecoveryReset(code(), rotatedTestPassword, rotatedTestPassword, false); !errors.Is(err, errAuthRecoveryInvalid) {
		t.Fatalf("foreign authenticator error = %v, want %v", err, errAuthRecoveryInvalid)
	}
	expectImportSnapshot(t, ".", snapshotBeforeReset)

	// Registered authenticator + wrong TOTP must fail (TOTP enforced explicitly).
	active = ownerAuth
	if _, err := restarted.PrepareAuthRecoveryReset("000000", rotatedTestPassword, rotatedTestPassword, false); err == nil {
		t.Fatal("wrong TOTP accepted during auth recovery reset")
	}
	expectImportSnapshot(t, ".", snapshotBeforeReset)

	// Registered authenticator + valid TOTP prepares confirmation token without touching files yet.
	token, err := restarted.PrepareAuthRecoveryReset(code(), rotatedTestPassword, rotatedTestPassword, false)
	if err != nil || token == "" {
		t.Fatalf("PrepareAuthRecoveryReset failed: %v", err)
	}
	expectImportSnapshot(t, ".", snapshotBeforeReset)

	// Confirm reset commits new password container and preserves entries.
	if err := restarted.ConfirmRecoveryKeyReset(token); err != nil {
		t.Fatalf("ConfirmRecoveryKeyReset failed: %v", err)
	}

	reopened := passwordChangeApp(t, engine)
	if _, err := reopened.LoginV2(migrationTestPassword); !errors.Is(err, ErrVaultV2Authentication) {
		t.Fatalf("old password still accepted: %v", err)
	}
	needsTOTP, err := reopened.LoginV2(rotatedTestPassword)
	if err != nil || !needsTOTP {
		t.Fatalf("new password login failed: needsTOTP=%v err=%v", needsTOTP, err)
	}
	if err := reopened.Verify2FA(code()); err != nil {
		t.Fatalf("Verify2FA after reset failed: %v", err)
	}
	accounts, err := reopened.GetAccounts()
	if err != nil {
		t.Fatalf("GetAccounts failed: %v", err)
	}
	found := false
	for _, acc := range accounts {
		if acc.Title == "AfterAuthReg" && acc.Password == "SyntheticEntry!99" {
			found = true
		}
	}
	if !found {
		t.Fatalf("post-registration account missing after recovery: %+v", accounts)
	}
}

func TestAuthRecoveryCoexistsWithShamirAndSingleRecoveryKey(t *testing.T) {
	app, engine, _ := passwordChangeFixture(t, false)
	auth1 := newFakeWebAuthnAuthenticator("hello-1", 0x11)
	auth2 := newFakeWebAuthnAuthenticator("yubikey-2", 0x22)
	active := auth1
	installFakeWebAuthn(t, &active)

	// Step 1: create Shamir 2-of-3 shares.
	shares, err := app.CreateRecoveryKeyShares(migrationTestPassword, "")
	if err != nil || len(shares) != 3 {
		t.Fatalf("CreateRecoveryKeyShares failed: %v", err)
	}

	// Step 2: attach authenticator -> Shamir shares MUST keep working!
	if _, err := app.RegisterAuthRecovery(migrationTestPassword, "", "Hello 1"); err != nil {
		t.Fatalf("RegisterAuthRecovery failed: %v", err)
	}
	if err := app.VerifyRecoveryKeyShares(migrationTestPassword, "", shares[0], shares[1]); err != nil {
		t.Fatalf("Shamir shares broke after RegisterAuthRecovery: %v", err)
	}

	// Step 3: replace authenticator -> old authenticator fails, new works, Shamir still works!
	active = auth2
	if _, err := app.RegisterAuthRecovery(migrationTestPassword, "", "YubiKey 2"); err != nil {
		t.Fatalf("replace RegisterAuthRecovery failed: %v", err)
	}
	if err := app.VerifyRecoveryKeyShares(migrationTestPassword, "", shares[1], shares[2]); err != nil {
		t.Fatalf("Shamir shares broke after replacing authenticator: %v", err)
	}

	// Step 4: verify old authenticator cannot recover, while auth2 CAN prepare reset (then cancel).
	app.Logout()
	restarted := passwordChangeApp(t, engine)
	active = auth1
	if _, err := restarted.PrepareAuthRecoveryReset("", rotatedTestPassword, rotatedTestPassword, false); !errors.Is(err, errAuthRecoveryInvalid) {
		t.Fatalf("replaced authenticator error = %v", err)
	}
	active = auth2
	token, err := restarted.PrepareAuthRecoveryReset("", rotatedTestPassword, rotatedTestPassword, false)
	if err != nil {
		t.Fatalf("replacement authenticator failed: %v", err)
	}
	restarted.CancelRecoveryKeyReset(token)

	// Step 5: log back in and disable authenticator -> Shamir shares STILL recover the vault!
	if _, err := restarted.LoginV2(migrationTestPassword); err != nil {
		t.Fatalf("LoginV2 failed: %v", err)
	}
	if err := restarted.DisableAuthRecovery(migrationTestPassword, ""); err != nil {
		t.Fatalf("DisableAuthRecovery failed: %v", err)
	}
	restarted.Logout()

	if _, err := restarted.PrepareAuthRecoveryReset("", rotatedTestPassword, rotatedTestPassword, false); !errors.Is(err, errAuthRecoveryUnavailable) {
		t.Fatalf("disabled auth recovery error = %v", err)
	}
	shamirToken, err := restarted.PrepareRecoverySharesReset(shares[0], shares[2], "", rotatedTestPassword, rotatedTestPassword, false)
	if err != nil {
		t.Fatalf("Shamir recovery failed after disabling authenticator: %v", err)
	}
	if err := restarted.ConfirmRecoveryKeyReset(shamirToken); err != nil {
		t.Fatalf("ConfirmRecoveryKeyReset with Shamir failed: %v", err)
	}
}

func TestAuthRecoveryErrorModesCancelMissingRevokedLeaveFilesUntouched(t *testing.T) {
	app, engine, _ := passwordChangeFixture(t, false)
	auth := newFakeWebAuthnAuthenticator("hello", 0x55)
	active := auth
	installFakeWebAuthn(t, &active)

	// Cancel / missing / unsupported during registration leave files untouched.
	beforeReg := importFileSnapshot(t, ".")
	for _, tc := range []struct {
		name    string
		regErr  error
		wantErr error
	}{
		{"cancelled", authrecovery.ErrUserCancelled, errAuthRecoveryCancelled},
		{"missing device", authrecovery.ErrDeviceUnavailable, errAuthRecoveryDeviceMissing},
		{"prf unsupported", authrecovery.ErrPRFNotSupported, errAuthRecoveryPRFUnsupported},
	} {
		t.Run("register-"+tc.name, func(t *testing.T) {
			auth.registerErr = tc.regErr
			if _, err := app.RegisterAuthRecovery(migrationTestPassword, "", "Test"); !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
			expectImportSnapshot(t, ".", beforeReg)
		})
	}
	auth.registerErr = nil

	// Register cleanly, then test recovery failures and cancel before confirmation.
	if _, err := app.RegisterAuthRecovery(migrationTestPassword, "", "Test"); err != nil {
		t.Fatal(err)
	}
	app.Logout()
	restarted := passwordChangeApp(t, engine)
	beforeRecover := importFileSnapshot(t, ".")

	for _, tc := range []struct {
		name      string
		assertErr error
		wantErr   error
	}{
		{"cancelled", authrecovery.ErrUserCancelled, errAuthRecoveryCancelled},
		{"missing device", authrecovery.ErrDeviceUnavailable, errAuthRecoveryDeviceMissing},
		{"revoked credential", authrecovery.ErrCredentialNotFound, errAuthRecoveryNotFound},
		{"prf unsupported", authrecovery.ErrPRFNotSupported, errAuthRecoveryPRFUnsupported},
	} {
		t.Run("recover-"+tc.name, func(t *testing.T) {
			auth.assertErr = tc.assertErr
			if _, err := restarted.PrepareAuthRecoveryReset("", rotatedTestPassword, rotatedTestPassword, false); !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
			expectImportSnapshot(t, ".", beforeRecover)
		})
	}
	auth.assertErr = nil

	// Prepare then cancel -> files byte-identical and old password still works.
	token, err := restarted.PrepareAuthRecoveryReset("", rotatedTestPassword, rotatedTestPassword, false)
	if err != nil {
		t.Fatal(err)
	}
	restarted.CancelRecoveryKeyReset(token)
	if err := restarted.ConfirmRecoveryKeyReset(token); !errors.Is(err, errRecoveryKeyExpired) {
		t.Fatalf("cancelled token confirm error = %v", err)
	}
	expectImportSnapshot(t, ".", beforeRecover)
	if _, err := restarted.LoginV2(migrationTestPassword); err != nil {
		t.Fatalf("old password broke after cancel: %v", err)
	}
}

func TestAuthRecoveryBackupRestoreAndAntiDowngrade(t *testing.T) {
	app, engine, _ := passwordChangeFixture(t, false)
	auth := newFakeWebAuthnAuthenticator("hello-bak", 0x77)
	active := auth
	installFakeWebAuthn(t, &active)

	if _, err := app.RegisterAuthRecovery(migrationTestPassword, "", "Backup Hello"); err != nil {
		t.Fatal(err)
	}
	withAuthBytes := readPasswordChangeTestFile(t, dataFileV2)
	app.Logout()

	// 1. Valid primary MUST refuse fromBackup=true (use primary instead).
	restarted := passwordChangeApp(t, engine)
	if _, err := restarted.PrepareAuthRecoveryReset("", rotatedTestPassword, rotatedTestPassword, true); !errors.Is(err, errRecoveryKeyUsePrimary) {
		t.Fatalf("valid primary fromBackup error = %v, want %v", err, errRecoveryKeyUsePrimary)
	}

	// 2. Corrupt primary (truncated garbage) -> explicit fromBackup=true recovers .bak cleanly!
	if err := os.WriteFile(dataFileV2, []byte("{corrupt-primary"), 0600); err != nil {
		t.Fatal(err)
	}
	token, err := restarted.PrepareAuthRecoveryReset("", rotatedTestPassword, rotatedTestPassword, true)
	if err != nil {
		t.Fatalf("fromBackup recovery of corrupt primary failed: %v", err)
	}
	if err := restarted.ConfirmRecoveryKeyReset(token); err != nil {
		t.Fatalf("ConfirmRecoveryKeyReset from backup failed: %v", err)
	}
	reopened := passwordChangeApp(t, engine)
	if _, err := reopened.LoginV2(rotatedTestPassword); err != nil {
		t.Fatalf("login after backup recovery failed: %v", err)
	}
	reopened.Logout()

	// 3. Anti-downgrade: after reset (rev 2, no authenticator slot), planting the
	// old rev 4 container into .bak MUST NOT allow recovery while primary is valid!
	if err := os.WriteFile(dataFileV2+".bak", withAuthBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.PrepareAuthRecoveryReset("", migrationTestPassword, migrationTestPassword, true); !errors.Is(err, errAuthRecoveryUnavailable) {
		t.Fatalf("stale backup downgrade error = %v, want %v", err, errAuthRecoveryUnavailable)
	}

	// 4. Primary with valid rev 4 header but corrupted payload tag -> explicit .bak allowed!
	var container cryptov2.Container
	if err := os.WriteFile(dataFileV2, withAuthBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dataFileV2+".bak", withAuthBytes, 0600); err != nil {
		t.Fatal(err)
	}
	_ = container
	raw := readPasswordChangeTestFile(t, dataFileV2)
	// Flip a bit in the payload ciphertext inside primary JSON while keeping header valid.
	c := decodeJSONContainerForTest(t, raw)
	ct, _ := base64.StdEncoding.DecodeString(c.Ciphertext)
	ct[len(ct)-1] ^= 1
	c.Ciphertext = base64.StdEncoding.EncodeToString(ct)
	if err := os.WriteFile(dataFileV2, marshalJSONContainerForTest(t, c), 0600); err != nil {
		t.Fatal(err)
	}
	token2, err := reopened.PrepareAuthRecoveryReset("", migrationTestPassword, migrationTestPassword, true)
	if err != nil {
		t.Fatalf("payload-corrupt primary fromBackup failed: %v", err)
	}
	reopened.CancelRecoveryKeyReset(token2)
}

func TestAuthRecoveryBlockedOnActiveV3Workspace(t *testing.T) {
	app, _, _ := passwordChangeFixture(t, false)
	auth := newFakeWebAuthnAuthenticator("hello-v3", 0x88)
	active := auth
	installFakeWebAuthn(t, &active)

	// Simulate active v3 workspace on disk.
	v3Dir := filepath.Join(".", "v3-workspace")
	if err := os.MkdirAll(v3Dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v3Dir, "workspace.v2.enc"), []byte("synthetic-v3"), 0600); err != nil {
		t.Fatal(err)
	}

	if !app.GetAuthRecoveryStatus().V3Blocked {
		t.Fatal("expected V3Blocked=true when active v3 workspace exists")
	}
	if _, err := app.RegisterAuthRecovery(migrationTestPassword, "", "V3 Test"); !errors.Is(err, errDeviceRekey) {
		t.Fatalf("RegisterAuthRecovery on v3 error = %v, want %v", err, errDeviceRekey)
	}
	if err := app.DisableAuthRecovery(migrationTestPassword, ""); !errors.Is(err, errDeviceRekey) {
		t.Fatalf("DisableAuthRecovery on v3 error = %v, want %v", err, errDeviceRekey)
	}
	app.Logout()
	if _, err := app.PrepareAuthRecoveryReset("", rotatedTestPassword, rotatedTestPassword, false); !errors.Is(err, errDeviceRekey) {
		t.Fatalf("PrepareAuthRecoveryReset on v3 error = %v, want %v", err, errDeviceRekey)
	}
}

func decodeJSONContainerForTest(t *testing.T, data []byte) cryptov2.Container {
	t.Helper()
	var c cryptov2.Container
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func marshalJSONContainerForTest(t *testing.T, c cryptov2.Container) []byte {
	t.Helper()
	out, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"password-saver/internal/syncrelay"
)

func TestV3AuthRecoveryFullLifecycleLoginResetDisableAndPostDisconnect(t *testing.T) {
	owner, _, _ := passwordChangeFixture(t, false)
	owner.idleTimeout = 0
	if err := owner.AddAccount("v3-hello-sentinel|||Work", "hello@example.test", "SynthPass!99"); err != nil {
		t.Fatalf("AddAccount: %v", err)
	}
	deviceTestPrepare(t, owner, "")
	recipient := deviceTestRecipient(t, owner)
	statusBefore, err := owner.GetDevicesStatus()
	deviceCheck(t, err)
	fp, err := recipient.BeginV3DeviceRequest(migrationTestPassword, "", statusBefore.Fingerprint)
	deviceCheck(t, err)
	tmp := t.TempDir()
	reqFile, ansFile := filepath.Join(tmp, "request.cbor"), filepath.Join(tmp, "answer.cbor")
	oldOpen, oldSave := deviceOpenFile, deviceSaveFile
	t.Cleanup(func() { deviceOpenFile, deviceSaveFile = oldOpen, oldSave; owner.Logout(); recipient.Logout() })
	deviceSaveFile = func(context.Context, string) (string, error) { return reqFile, nil }
	_, err = recipient.SaveV3DeviceRequest()
	deviceCheck(t, err)
	deviceOpenFile = func(context.Context) (string, error) { return reqFile, nil }
	_, err = owner.ReviewV3DeviceRequest()
	deviceCheck(t, err)
	deviceSaveFile = func(context.Context, string) (string, error) { return ansFile, nil }
	_, err = owner.IssueV3DeviceAnswer(migrationTestPassword, "", fp)
	deviceCheck(t, err)

	log := syncrelay.NewLog(64, 64*syncrelay.MaxEnvelopeSize)
	tok := bytes.Repeat([]byte{9}, 32)
	srv := httptest.NewTLSServer(syncrelay.NewHandler(log, sha256.Sum256(tok)))
	defer srv.Close()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	deviceCheck(t, owner.ConfigureV3Relay(migrationTestPassword, "", srv.URL, base64.RawURLEncoding.EncodeToString(tok), caPEM))

	// 1. Disconnect exchange and verify v3 recovery & Windows Hello are NOT falsely blocked by d.closing.
	deviceCheck(t, owner.DisconnectV3Exchange(owner.devices.authID))

	auth := newFakeWebAuthnAuthenticator("hello-v3-real", 0x71)
	active := auth
	installFakeWebAuthn(t, &active)

	status, err := owner.RegisterAuthRecovery(migrationTestPassword, "", "Windows Hello V3")
	if err != nil {
		t.Fatalf("RegisterAuthRecovery on disconnected v3: %v", err)
	}
	if !status.Configured || status.Label != "Windows Hello V3" {
		t.Fatalf("unexpected v3 auth status after register: %+v", status)
	}
	readiness, err := owner.GetRecoveryReadiness()
	if err != nil {
		t.Fatalf("GetRecoveryReadiness on v3: %v", err)
	}
	if !readiness.AuthRecoveryConfigured || readiness.AuthRecoveryLabel != "Windows Hello V3" {
		t.Fatalf("expected readiness to reflect v3 Windows Hello: %+v", readiness)
	}

	// 2. Also verify Windows Hello settings panel works on v3.
	owner.hello = helloPlatform{
		check:  func(context.Context) error { return nil },
		verify: func(context.Context, string) error { return nil },
		device: func() (string, error) { return "win-v3-profile", nil },
	}
	helloStatus := owner.GetWindowsHelloStatus()
	if !helloStatus.Available {
		t.Fatalf("expected Windows Hello confirmation available on v3, got %+v", helloStatus)
	}
	helloTok, err := owner.BeginWindowsHello(helloEnable, migrationTestPassword, "")
	if err != nil {
		t.Fatalf("BeginWindowsHello on v3: %v", err)
	}
	if err := owner.VerifyWindowsHello(helloTok); err != nil {
		t.Fatalf("VerifyWindowsHello on v3: %v", err)
	}
	if err := owner.CommitWindowsHello(helloTok); err != nil {
		t.Fatalf("CommitWindowsHello on v3: %v", err)
	}
	if !owner.GetWindowsHelloStatus().Enabled {
		t.Fatal("expected Windows Hello confirmation enabled on v3")
	}
	if err := owner.DisableWindowsHello(); err != nil {
		t.Fatalf("DisableWindowsHello on v3: %v", err)
	}

	// 3. Logout and unlock v3 workspace via a single Windows Hello prompt.
	owner.Logout()
	if !owner.IsLocked() {
		t.Fatal("expected owner locked after Logout")
	}
	needs2FA, err := owner.LoginV2WithAuth()
	if err != nil {
		t.Fatalf("LoginV2WithAuth on v3: %v", err)
	}
	if needs2FA {
		t.Fatal("unexpected 2FA requirement")
	}
	if owner.IsLocked() || owner.devices == nil {
		t.Fatal("expected v3 workspace active after Windows Hello login")
	}
	accounts, err := owner.GetAccounts()
	if err != nil || len(accounts) == 0 {
		t.Fatalf("expected v3 accounts readable after Windows Hello login, got len=%d err=%v", len(accounts), err)
	}

	// 4. Disable Windows Hello on v3 -> DEK rotates and SQLite replica key is re-wrapped cleanly.
	if err := owner.DisableAuthRecovery(migrationTestPassword, ""); err != nil {
		t.Fatalf("DisableAuthRecovery on v3: %v", err)
	}
	if owner.GetAuthRecoveryStatus().Configured {
		t.Fatal("expected Configured=false after DisableAuthRecovery on v3")
	}

	// 5. Re-login with master password to confirm re-wrapped SQLite replica opens cleanly,
	//    and confirm Paper Key creation works on disconnected v3.
	owner.Logout()
	if _, err := owner.LoginV2(migrationTestPassword); err != nil {
		t.Fatalf("LoginV2 after v3 DisableAuthRecovery: %v", err)
	}
	if owner.devices == nil {
		t.Fatal("expected v3 workspace auto-opened after DisableAuthRecovery")
	}
	if _, err := owner.CreateV3RecoveryPaperKeyKit(migrationTestPassword, ""); err != nil {
		t.Fatalf("CreateV3RecoveryPaperKeyKit after disconnect must succeed: %v", err)
	}

	// 6. Re-enroll Windows Hello and test full password reset on v3 via Windows Hello.
	if _, err := owner.RegisterAuthRecovery(migrationTestPassword, "", "Hello Reset V3"); err != nil {
		t.Fatalf("re-register v3 auth: %v", err)
	}
	owner.Logout()
	resetToken, err := owner.PrepareAuthRecoveryReset("", rotatedTestPassword, rotatedTestPassword, false)
	if err != nil {
		t.Fatalf("PrepareAuthRecoveryReset on v3: %v", err)
	}
	if err := owner.ConfirmV3RecoveryReset(resetToken); err != nil {
		t.Fatalf("ConfirmV3RecoveryReset after auth prepare: %v", err)
	}
	if _, err := owner.LoginV2(rotatedTestPassword); err != nil {
		t.Fatalf("LoginV2 with new password after v3 auth reset: %v", err)
	}
	if owner.devices == nil {
		t.Fatal("expected v3 workspace auto-opened with new password after auth reset")
	}

	// 7. Enable 2FA (TOTP + 8 backup codes) directly on an active v3 workspace and verify login enforces 2FA.
	setup, err := owner.Generate2FA()
	if err != nil {
		t.Fatalf("Generate2FA on v3: %v", err)
	}
	codes, err := owner.ConfirmAndEnable2FAWithBackupCodes(setup.Secret, currentCode(t, setup.Secret))
	if err != nil || len(codes) != 8 {
		t.Fatalf("ConfirmAndEnable2FAWithBackupCodes on v3: len=%d err=%v", len(codes), err)
	}
	owner.Logout()
	needs2FA, err = owner.LoginV2(rotatedTestPassword)
	if err != nil || !needs2FA {
		t.Fatalf("expected 2FA required on v3 after enabling TOTP, got needs2FA=%v err=%v", needs2FA, err)
	}
	if err := owner.Verify2FA(codes[0]); err != nil {
		t.Fatalf("Verify2FA with backup code on v3: %v", err)
	}
	if owner.devices == nil {
		t.Fatal("expected v3 workspace activated after Verify2FA")
	}
}

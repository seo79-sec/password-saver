package main

import (
	"password-saver/internal/qrtransfer"
	"testing"
)

func TestPhoneTransferRequiresFullUnlockAndCancelsOnLock(t *testing.T) {
	app, _, vault := passwordChangeFixture(t, true)
	before := importFileSnapshot(t, ".")
	invitation, err := app.BeginPhoneTransfer("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	c, err := qrtransfer.NewClient(invitation.Invitation)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Register(); err != nil {
		t.Fatal(err)
	}
	if err := app.ConfirmPhoneTransfer("stale-id", c.Fingerprint()); err == nil {
		t.Fatal("stale invitation approved")
	}
	if err := app.ConfirmPhoneTransfer(invitation.ID, c.Fingerprint()); err != nil {
		t.Fatal(err)
	}
	records, err := c.Poll()
	if err != nil || len(records) != len(vault.Accounts) {
		t.Fatalf("copy count: %v", err)
	}
	want := map[string]bool{}
	for _, r := range vault.Accounts {
		want[r.ID] = true
	}
	for _, r := range records {
		if !want[r.ID] {
			t.Fatal("source ID changed")
		}
	}
	expectImportSnapshot(t, ".", before)
	app.CancelPhoneTransfer("stale-id")
	if _, err := app.PhoneTransferStatus(invitation.ID); err != nil {
		t.Fatal("stale cancellation closed current session")
	}
	app.Logout()
	if _, err := c.Poll(); err == nil {
		t.Fatal("lock did not stop endpoint")
	}
	if _, err := app.BeginPhoneTransfer("127.0.0.1"); err == nil {
		t.Fatal("locked vault exported")
	}
	if needs, err := app.LoginV2(migrationTestPassword); !needs || err != nil {
		t.Fatal("fixture did not enter pending TOTP")
	}
	if _, err := app.BeginPhoneTransfer("127.0.0.1"); err == nil {
		t.Fatal("pending TOTP exported")
	}
}

func TestPhoneTransferWorksOnActiveV3Workspace(t *testing.T) {
	app, _, _ := passwordChangeFixture(t, false)
	defer app.Logout()
	app.idleTimeout = 0
	if err := app.AddAccount("V3PhoneEntry|||Общие", "v3@example.test", "V3-Secret!Pass99"); err != nil {
		t.Fatalf("AddAccount before v3 prepare: %v", err)
	}
	deviceTestPrepare(t, app, "")

	invitation, err := app.BeginPhoneTransfer("127.0.0.1")
	if err != nil {
		t.Fatalf("BeginPhoneTransfer on active v3 workspace: %v", err)
	}
	defer app.CancelPhoneTransfer(invitation.ID)
	c, err := qrtransfer.NewClient(invitation.Invitation)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Register(); err != nil {
		t.Fatal(err)
	}
	if err := app.ConfirmPhoneTransfer(invitation.ID, c.Fingerprint()); err != nil {
		t.Fatal(err)
	}
	records, err := c.Poll()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range records {
		if r.Title == "V3PhoneEntry|||Общие" && r.Password == "V3-Secret!Pass99" {
			found = true
		}
	}
	if !found {
		t.Fatalf("active v3 record missing from phone transfer snapshot: %+v", records)
	}
}

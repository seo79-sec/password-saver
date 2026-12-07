package cryptov2

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestWindowsHelloLoginOptInIsAuthenticated(t *testing.T) {
	engine := testEngine(t)
	profileID := "b5aec0a20541676256704025bb6ea0e4"
	input := testAuthRecoveryInput(t, 0x7a, profileID)
	base, err := engine.Encrypt(testPassword, []byte(`{"accounts":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	recoveryOnly, err := engine.SetAuthRecoverySlot(base, testPassword, nil, input)
	if err != nil {
		t.Fatal(err)
	}
	device := strings.Repeat("a", 64)
	if _, _, err := engine.UnlockWithWindowsHello(input.PRFOutput, profileID, device, recoveryOnly); !errors.Is(err, ErrAuthRecoveryUnavailable) {
		t.Fatal(err)
	}
	tampered := decodeTestContainer(t, recoveryOnly)
	tampered.AuthRecovery.WindowsHelloDevice = device
	changed, err := json.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := engine.UnlockWithWindowsHello(input.PRFOutput, profileID, device, changed); !errors.Is(err, ErrAuthRecoveryInvalid) {
		t.Fatal(err)
	}
	input.WindowsHelloDevice = device
	enabled, err := engine.SetAuthRecoverySlot(base, testPassword, nil, input)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := engine.UnlockWithWindowsHello(nil, profileID, device, enabled); !errors.Is(err, ErrAuthRecoveryInvalid) {
		t.Fatal(err)
	}
	session, plain, err := engine.UnlockWithWindowsHello(input.PRFOutput, profileID, device, enabled)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	defer wipe(plain)
	if string(plain) != `{"accounts":[]}` {
		t.Fatal("wrong synthetic payload")
	}
}

func testAuthRecoveryInput(t *testing.T, prfByte byte, profileID string) AuthRecoveryInput {
	t.Helper()
	prfSalt := bytes.Repeat([]byte{0x41}, SaltSize)
	prfOutput := bytes.Repeat([]byte{prfByte}, DEKSize)
	return AuthRecoveryInput{
		Method:          AuthRecoveryMethodWebAuthnPRF,
		ProfileID:       profileID,
		AuthenticatorID: "9ddd1817af5a4672a2b93e3dd95000a9",
		CredentialID:    []byte("synthetic-webauthn-cred-id-001"),
		Label:           "Windows Hello",
		PRFSalt:         prfSalt,
		PRFOutput:       prfOutput,
	}
}

func TestAuthRecoverySlotRoundTripAndSessionPreservation(t *testing.T) {
	engine := testEngine(t)
	profileID := "b5aec0a20541676256704025bb6ea0e4"
	initial := []byte(`{"profileID":"b5aec0a20541676256704025bb6ea0e4","accounts":[]}`)

	base, err := engine.Encrypt(testPassword, initial)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.InspectAuthRecoverySlot(base); !errors.Is(err, ErrAuthRecoveryUnavailable) {
		t.Fatalf("expected unavailable on rev 2, got %v", err)
	}

	input := testAuthRecoveryInput(t, 0x7a, profileID)
	withAuth, err := engine.SetAuthRecoverySlot(base, testPassword, initial, input)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(withAuth, input.PRFOutput) {
		t.Fatal("raw PRF output leaked into container")
	}

	c := decodeTestContainer(t, withAuth)
	if c.Version != AuthRecoveryFormatVersion || c.AuthRecovery == nil || c.Recovery != nil {
		t.Fatalf("unexpected rev 4 container state: version=%d auth=%v rec=%v", c.Version, c.AuthRecovery != nil, c.Recovery != nil)
	}
	inspected, err := engine.InspectAuthRecoverySlot(withAuth)
	if err != nil {
		t.Fatal(err)
	}
	if inspected.ProfileID != profileID || inspected.Label != "Windows Hello" || inspected.AuthenticatorID != input.AuthenticatorID {
		t.Fatalf("unexpected inspected slot: %+v", inspected)
	}

	// Password session must preserve rev 4 AuthRecoverySlot across ordinary saves.
	session, opened, err := engine.Unlock(testPassword, withAuth)
	if err != nil || !session.HasAuthRecovery() || session.HasRecoveryKey() || !bytes.Equal(opened, initial) {
		t.Fatalf("unlock failed: err=%v hasAuth=%v hasRec=%v", err, session.HasAuthRecovery(), session.HasRecoveryKey())
	}
	defer session.Close()

	updatedPayload := []byte(`{"profileID":"b5aec0a20541676256704025bb6ea0e4","accounts":[{"id":"1","title":"Demo"}]}`)
	saved, err := session.Encrypt(updatedPayload)
	if err != nil {
		t.Fatal(err)
	}

	// Master password change must preserve rev 4 AuthRecoverySlot byte-for-byte.
	const newPass = "rotated synthetic password 2026"
	rotated, err := engine.ChangeMasterPassword(saved, testPassword, newPass)
	if err != nil {
		t.Fatal(err)
	}
	if *decodeTestContainer(t, rotated).AuthRecovery != *c.AuthRecovery {
		t.Fatal("ChangeMasterPassword mutated AuthRecoverySlot")
	}

	// Both new password and registered authenticator open the updated container.
	gotAuth, err := engine.DecryptWithAuthRecovery(input.PRFOutput, profileID, rotated)
	if err != nil || !bytes.Equal(gotAuth, updatedPayload) {
		t.Fatalf("DecryptWithAuthRecovery failed: err=%v", err)
	}
	gotPass, err := engine.Decrypt(newPass, rotated)
	if err != nil || !bytes.Equal(gotPass, updatedPayload) {
		t.Fatalf("Decrypt with new password failed: err=%v", err)
	}

	// Foreign authenticator output or mismatched profile ID must fail.
	wrongPRF := bytes.Repeat([]byte{0x55}, DEKSize)
	if _, err := engine.DecryptWithAuthRecovery(wrongPRF, profileID, rotated); !errors.Is(err, ErrAuthRecoveryInvalid) {
		t.Fatalf("wrong PRF error = %v", err)
	}
	if _, err := engine.DecryptWithAuthRecovery(input.PRFOutput, "00000000000000000000000000000000", rotated); !errors.Is(err, ErrAuthRecoveryInvalid) {
		t.Fatalf("wrong profileID error = %v", err)
	}
}

func TestAuthRecoveryCoexistsWithRecoveryKeyAndShamirShares(t *testing.T) {
	engine := testEngine(t)
	profileID := "11112222333344445555666677778888"
	initial := []byte(`{"profileID":"11112222333344445555666677778888","accounts":[{"id":"a"}]}`)

	// Start with Shamir 2-of-3 shares (rev 3).
	rev3, shares, err := engine.EncryptWithRecoveryShares(testPassword, initial)
	if err != nil {
		t.Fatal(err)
	}
	combinedKey, err := CombineRecoveryKeyShares(shares[0], shares[2])
	if err != nil {
		t.Fatal(err)
	}

	// Attach authenticator -> rev 4 with BOTH Recovery and AuthRecovery!
	input1 := testAuthRecoveryInput(t, 0x33, profileID)
	rev4, err := engine.SetAuthRecoverySlot(rev3, testPassword, initial, input1)
	if err != nil {
		t.Fatal(err)
	}
	c4 := decodeTestContainer(t, rev4)
	if c4.Version != AuthRecoveryFormatVersion || c4.Recovery == nil || c4.AuthRecovery == nil {
		t.Fatalf("expected both slots in rev 4: version=%d rec=%v auth=%v", c4.Version, c4.Recovery != nil, c4.AuthRecovery != nil)
	}

	// Existing Shamir shares MUST STILL WORK on rev 4!
	if got, err := engine.DecryptWithRecoveryKey(combinedKey, rev4); err != nil || !bytes.Equal(got, initial) {
		t.Fatalf("existing Shamir shares broke after adding authenticator: %v", err)
	}
	// Authenticator MUST ALSO WORK on rev 4!
	if got, err := engine.DecryptWithAuthRecovery(input1.PRFOutput, profileID, rev4); err != nil || !bytes.Equal(got, initial) {
		t.Fatalf("authenticator failed on rev 4 with Shamir: %v", err)
	}

	// Replace authenticator while keeping Shamir shares working.
	input2 := testAuthRecoveryInput(t, 0x99, profileID)
	input2.CredentialID = []byte("synthetic-webauthn-cred-id-002")
	input2.Label = "YubiKey 5C"
	replaced, err := engine.SetAuthRecoverySlot(rev4, testPassword, nil, input2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.DecryptWithAuthRecovery(input1.PRFOutput, profileID, replaced); !errors.Is(err, ErrAuthRecoveryInvalid) {
		t.Fatalf("replaced old authenticator still worked: %v", err)
	}
	if got, err := engine.DecryptWithAuthRecovery(input2.PRFOutput, profileID, replaced); err != nil || !bytes.Equal(got, initial) {
		t.Fatalf("new authenticator failed: %v", err)
	}
	if got, err := engine.DecryptWithRecoveryKey(combinedKey, replaced); err != nil || !bytes.Equal(got, initial) {
		t.Fatalf("Shamir shares broke after replacing authenticator: %v", err)
	}

	// Remove authenticator -> drops back cleanly to rev 3 with Shamir shares intact!
	removed, err := engine.RemoveAuthRecoverySlot(replaced, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	c3 := decodeTestContainer(t, removed)
	if c3.Version != RecoveryFormatVersion || c3.Recovery == nil || c3.AuthRecovery != nil {
		t.Fatalf("expected rev 3 after removing auth slot: version=%d rec=%v auth=%v", c3.Version, c3.Recovery != nil, c3.AuthRecovery != nil)
	}
	if _, err := engine.DecryptWithAuthRecovery(input2.PRFOutput, profileID, removed); !errors.Is(err, ErrAuthRecoveryUnavailable) {
		t.Fatalf("removed auth slot error = %v", err)
	}
	if got, err := engine.DecryptWithRecoveryKey(combinedKey, removed); err != nil || !bytes.Equal(got, initial) {
		t.Fatalf("Shamir shares broke after removing authenticator: %v", err)
	}
}

func TestAuthRecoveryRemoveWithoutRecoveryKeyRotatesDEK(t *testing.T) {
	engine := testEngine(t)
	profileID := "aaaa1111bbbb2222cccc3333dddd4444"
	initial := []byte(`{"profileID":"aaaa1111bbbb2222cccc3333dddd4444","accounts":[]}`)

	base, err := engine.Encrypt(testPassword, initial)
	if err != nil {
		t.Fatal(err)
	}
	input := testAuthRecoveryInput(t, 0x42, profileID)
	withAuth, err := engine.SetAuthRecoverySlot(base, testPassword, initial, input)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := engine.openContainer(testPassword, withAuth)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(opened.dek)
	defer wipe(opened.plaintext)

	removed, err := engine.RemoveAuthRecoverySlot(withAuth, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	c2 := decodeTestContainer(t, removed)
	if c2.Version != FormatVersion || c2.Recovery != nil || c2.AuthRecovery != nil {
		t.Fatalf("expected clean rev 2 after remove, got v=%d", c2.Version)
	}
	validated, err := engine.validateContainer(removed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validated.openPayload(opened.dek); !errors.Is(err, ErrAuthentication) {
		t.Fatal("old DEK opened container after removing sole authenticator recovery slot")
	}
}

func TestAuthRecoveryRejectsTampering(t *testing.T) {
	engine := testEngine(t)
	profileID := "deadbeef0123456789abcdef01234567"
	initial := []byte(`{"profileID":"deadbeef0123456789abcdef01234567","accounts":[]}`)
	base, err := engine.Encrypt(testPassword, initial)
	if err != nil {
		t.Fatal(err)
	}
	input := testAuthRecoveryInput(t, 0x66, profileID)
	encoded, err := engine.SetAuthRecoverySlot(base, testPassword, initial, input)
	if err != nil {
		t.Fatal(err)
	}
	bitflip := func(text string) string {
		data, _ := base64.StdEncoding.DecodeString(text)
		data[len(data)-1] ^= 1
		return base64.StdEncoding.EncodeToString(data)
	}
	for _, tc := range []struct {
		name             string
		modify           func(*Container)
		passErr, authErr error
	}{
		{"slot removed without downgrade", func(c *Container) { c.AuthRecovery = nil }, ErrUnsupportedFormat, ErrUnsupportedFormat},
		{"version downgrade", func(c *Container) { c.Version, c.AuthRecovery = FormatVersion, nil }, ErrAuthentication, ErrAuthRecoveryUnavailable},
		{"slot version", func(c *Container) { c.AuthRecovery.Version++ }, ErrUnsupportedFormat, ErrUnsupportedFormat},
		{"slot method", func(c *Container) { c.AuthRecovery.Method = "other" }, ErrUnsupportedFormat, ErrUnsupportedFormat},
		{"slot profileID", func(c *Container) { c.AuthRecovery.ProfileID = "00000000000000000000000000000000" }, ErrAuthentication, ErrAuthRecoveryInvalid},
		{"slot label", func(c *Container) { c.AuthRecovery.Label = "Tampered" }, ErrAuthentication, ErrAuthRecoveryInvalid},
		{"slot authenticatorID", func(c *Container) { c.AuthRecovery.AuthenticatorID = "00000000000000000000000000000000" }, ErrAuthentication, ErrAuthRecoveryInvalid},
		{"slot credentialID", func(c *Container) {
			c.AuthRecovery.CredentialID = base64.RawURLEncoding.EncodeToString([]byte("other-cred"))
		}, ErrAuthentication, ErrAuthRecoveryInvalid},
		{"slot prfSalt", func(c *Container) { c.AuthRecovery.PRFSalt = bitflip(c.AuthRecovery.PRFSalt) }, ErrAuthentication, ErrAuthRecoveryInvalid},
		{"slot salt", func(c *Container) { c.AuthRecovery.Salt = bitflip(c.AuthRecovery.Salt) }, ErrAuthentication, ErrAuthRecoveryInvalid},
		{"slot nonce", func(c *Container) { c.AuthRecovery.Nonce = bitflip(c.AuthRecovery.Nonce) }, ErrAuthentication, ErrAuthRecoveryInvalid},
		{"slot wrappedDEK", func(c *Container) { c.AuthRecovery.WrappedDEK = bitflip(c.AuthRecovery.WrappedDEK) }, ErrAuthentication, ErrAuthRecoveryInvalid},
		{"payload tag", func(c *Container) { c.Ciphertext = bitflip(c.Ciphertext) }, ErrAuthentication, ErrAuthRecoveryPayload},
	} {
		t.Run(tc.name, func(t *testing.T) {
			container := decodeTestContainer(t, encoded)
			tc.modify(&container)
			changed := marshalTestContainer(t, container)
			if _, err := engine.Decrypt(testPassword, changed); !errors.Is(err, tc.passErr) {
				t.Fatalf("password error = %v, want %v", err, tc.passErr)
			}
			if _, err := engine.DecryptWithAuthRecovery(input.PRFOutput, profileID, changed); !errors.Is(err, tc.authErr) {
				t.Fatalf("auth error = %v, want %v", err, tc.authErr)
			}
		})
	}
}

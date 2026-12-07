package cryptov2

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
)

func TestPasswordMinimumCountsUnicodeRunesWithLegacyDecryptCompat(t *testing.T) {
	engine, err := NewEngine(Options{
		KDF: KDFConfig{Time: 2, MemoryKiB: 19 * 1024, Threads: 1},
	})
	if err != nil {
		t.Fatal(err)
	}

	shortPasswords := []string{
		"пароль",      // 6 Cyrillic runes, 12 UTF-8 bytes
		"паролькакой", // 11 Cyrillic runes, 22 UTF-8 bytes
		"🔐🔑🛡️",        // 4 runes (incl. variation selector), 14 UTF-8 bytes
		"short123456", // 11 ASCII runes
		string([]byte{0xff, 0xfe, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l'}),
	}
	for _, password := range shortPasswords {
		if _, err := engine.Encrypt(password, []byte("secret")); !errors.Is(err, ErrPasswordTooShort) {
			t.Fatalf("Encrypt accepted short/invalid password %q: %v", password, err)
		}
	}

	validCyrillic := "парольдлиной" // 12 Cyrillic runes
	ct, err := engine.Encrypt(validCyrillic, []byte("payload"))
	if err != nil {
		t.Fatalf("Encrypt rejected 12-rune Cyrillic password: %v", err)
	}
	for _, password := range shortPasswords {
		if _, err := engine.ChangeMasterPassword(ct, validCyrillic, password); !errors.Is(err, ErrPasswordTooShort) {
			t.Fatalf("ChangeMasterPassword accepted short/invalid password %q: %v", password, err)
		}
	}

	// Synthesize a legacy container encrypted with a 6-Cyrillic-rune (12-byte) password
	// and verify Decrypt + ChangeMasterPassword can still open and upgrade it.
	legacyPass := "пароль"
	legacyPlain := []byte(`{"accounts":[]}`)
	alg := engine.algorithms[AEADAES256GCM]
	salt := bytes.Repeat([]byte{0x01}, SaltSize)
	dek := bytes.Repeat([]byte{0x02}, DEKSize)
	wrapNonce := bytes.Repeat([]byte{0x03}, alg.NonceSize())
	payloadNonce := bytes.Repeat([]byte{0x04}, alg.NonceSize())
	c := Container{
		Format:    FormatID,
		Version:   FormatVersion,
		AEAD:      AEADAES256GCM,
		KDF:       KDFMetadata{ID: KDFArgon2id, Version: Argon2idVersion, Time: 2, MemoryKiB: 19 * 1024, Threads: 1, Salt: base64.StdEncoding.EncodeToString(salt)},
		WrapNonce: base64.StdEncoding.EncodeToString(wrapNonce),
		Nonce:     base64.StdEncoding.EncodeToString(payloadNonce),
	}
	kek := deriveKEK([]byte(legacyPass), salt, engine.kdf)
	wrapped, err := sealAEAD(alg, kek, wrapNonce, dek, makeWrapAAD(c, salt, wrapNonce))
	if err != nil {
		t.Fatal(err)
	}
	c.WrappedDEK = base64.StdEncoding.EncodeToString(wrapped)
	sealed, err := sealAEAD(alg, dek, payloadNonce, legacyPlain, makePayloadAAD(c, payloadNonce))
	if err != nil {
		t.Fatal(err)
	}
	c.Ciphertext = base64.StdEncoding.EncodeToString(sealed)
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}

	got, err := engine.Decrypt(legacyPass, raw)
	if err != nil || !bytes.Equal(got, legacyPlain) {
		t.Fatalf("legacy 12-byte container failed to decrypt: %v", err)
	}
	upgraded, err := engine.ChangeMasterPassword(raw, legacyPass, validCyrillic)
	if err != nil {
		t.Fatalf("failed to upgrade legacy 12-byte container password: %v", err)
	}
	got, err = engine.Decrypt(validCyrillic, upgraded)
	if err != nil || !bytes.Equal(got, legacyPlain) {
		t.Fatalf("upgraded container failed to decrypt: %v", err)
	}
}

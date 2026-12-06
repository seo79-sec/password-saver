package cryptov2

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestRecoverySharesAllPairsAndStrictFormat(t *testing.T) {
	e := testEngine(t)
	plaintext := []byte(`{"accounts":[{"title":"synthetic-only"}]}`)
	encrypted, shares, err := e.EncryptWithRecoveryShares(testPassword, plaintext)
	if err != nil || len(shares) != 3 {
		t.Fatalf("issue shares: %v", err)
	}
	_, other, err := e.EncryptWithRecoveryShares(testPassword, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		for j := i + 1; j < 3; j++ {
			key, err := CombineRecoveryKeyShares(shares[i], shares[j])
			if err != nil {
				t.Fatal(err)
			}
			got, err := e.DecryptWithRecoveryKey(key, encrypted)
			if err != nil || !bytes.Equal(got, plaintext) {
				t.Fatalf("pair %d/%d did not recover", i+1, j+1)
			}
			wipe(got)
		}
	}
	malformed := shares[0][:len(shares[0])-1] + "!"
	for _, pair := range [][2]string{
		{shares[0], ""}, {shares[0], shares[0]}, {shares[0], other[1]},
		{malformed, shares[1]}, {strings.Repeat("x", 4096), shares[1]},
		{"PSRS2-" + shares[0][6:], shares[1]}, {shares[0] + "=", shares[1]},
		{" " + shares[0], shares[1]}, {shares[0] + "\n", shares[1]},
	} {
		if key, err := CombineRecoveryKeyShares(pair[0], pair[1]); key != "" || !errors.Is(err, ErrRecoverySharesInvalid) {
			t.Fatal("malformed pair accepted")
		}
	}
	// Checksum-valid changes are not authentication: the slot must reject them.
	a, _ := decodeRecoveryShare(shares[0])
	defer wipe(a)
	a[17] ^= 1
	forged := encodeRecoveryShare(a[:recoverySharePayloadSize])
	wrong, err := CombineRecoveryKeyShares(forged, shares[1])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.DecryptWithRecoveryKey(wrong, encrypted); !errors.Is(err, ErrRecoveryKeyInvalid) {
		t.Fatalf("forged key authenticated: %v", err)
	}
	a[16] = 0
	if _, err := CombineRecoveryKeyShares(encodeRecoveryShare(a[:recoverySharePayloadSize]), shares[1]); !errors.Is(err, ErrRecoverySharesInvalid) {
		t.Fatal("invalid ordinal accepted")
	}
	for _, share := range shares {
		if len(share) != 78 || bytes.Contains(encrypted, []byte(share)) {
			t.Fatal("share format or storage leak")
		}
	}
}

func TestRecoverySharesRandomFailureReturnsNothing(t *testing.T) {
	for _, n := range []int{0, 32, 47, 48} {
		e, err := NewEngine(Options{KDF: testEngine(t).kdf, Random: bytes.NewReader(make([]byte, n))})
		if err != nil {
			t.Fatal(err)
		}
		data, shares, err := e.EncryptWithRecoveryShares(testPassword, []byte("synthetic"))
		if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("random failure: %v", err)
		}
		if data != nil || shares != nil {
			t.Fatal("partial result escaped on failure")
		}
	}
}

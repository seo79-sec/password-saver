package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	cryptov2 "password-saver/crypto/v2"
	"password-saver/internal/authrecovery"
)

const (
	probeVaultFile   = "synthetic-vault.v2.enc"
	probeWrapperFile = "synthetic-auth-wrapper.json"
	probeProfileFile = "synthetic-profile.hex"
	probeRPID        = "passwordsaver.local"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "probe":
		runProbe()
	case "tpm":
		if len(os.Args) < 4 {
			usage()
			os.Exit(2)
		}
		runTPM(os.Args[2], os.Args[3])
	case "webauthn-prf":
		if len(os.Args) < 4 {
			usage()
			os.Exit(2)
		}
		runWebAuthnPRF(os.Args[2], os.Args[3])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  auth-recovery-probe probe")
	fmt.Fprintln(os.Stderr, "  auth-recovery-probe tpm <register|open|revoke> <dir>")
	fmt.Fprintln(os.Stderr, "  auth-recovery-probe webauthn-prf <register|open> <dir>")
}

func runProbe() {
	caps := authrecovery.ProbeWebAuthn()
	out := struct {
		WebAuthn authrecovery.WebAuthnCapabilities `json:"webauthn"`
		TPM2CNG  bool                              `json:"tpm2CNG"`
	}{
		WebAuthn: caps,
		TPM2CNG:  authrecovery.ProbeWindowsTPM(),
	}
	raw, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(raw))
}

func runTPM(action, dir string) {
	switch action {
	case "register":
		if err := os.MkdirAll(dir, 0700); err != nil {
			fatal(err)
		}
		var profileID [authrecovery.ProfileIDSize]byte
		if _, err := rand.Read(profileID[:]); err != nil {
			fatal(err)
		}
		engine, err := cryptov2.NewEngine(cryptov2.Options{})
		if err != nil {
			fatal(err)
		}
		syntheticPlain := []byte(`{"accounts":[{"id":"syn-1","title":"Synthetic TPM Probe","login":"probe@example.test","password":"Synthetic-Record-Value-01"}]}`)
		container, printableKey, err := engine.EncryptWithRecoveryKey("Synthetic-Forgotten-Master-Pass-2026!", syntheticPlain)
		if err != nil {
			fatal(err)
		}
		secret, err := authrecovery.DecodeRecoverySecret(printableKey)
		if err != nil {
			fatal(err)
		}
		defer clear(secret)

		keyName := "PasswordSaver-Stage1-TPM-" + hex.EncodeToString(profileID[:])
		w, err := authrecovery.SealWithTPM(profileID, keyName, secret, "Windows TPM 2.0 (Stage 1 Probe)")
		if err != nil {
			fatal(err)
		}
		wBytes, err := authrecovery.MarshalWrapper(w)
		if err != nil {
			fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, probeVaultFile), container, 0600); err != nil {
			fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, probeWrapperFile), wBytes, 0600); err != nil {
			fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, probeProfileFile), []byte(hex.EncodeToString(profileID[:])), 0600); err != nil {
			fatal(err)
		}
		fmt.Printf("TPM_REGISTER_OK profile=%s key=%s\n", hex.EncodeToString(profileID[:]), keyName)

	case "open":
		profileID, w, container := loadProbeDir(dir)
		secret, err := authrecovery.OpenWithTPM(w, profileID)
		if err != nil {
			fatal(err)
		}
		defer clear(secret)
		printableKey, err := authrecovery.EncodeRecoveryKeyFromSecret(secret)
		if err != nil {
			fatal(err)
		}
		engine, err := cryptov2.NewEngine(cryptov2.Options{})
		if err != nil {
			fatal(err)
		}
		plain, err := engine.DecryptWithRecoveryKey(printableKey, container)
		if err != nil {
			fatal(err)
		}
		defer clear(plain)
		fmt.Printf("TPM_OPEN_OK bytes=%d\n", len(plain))

	case "revoke":
		_, w, _ := loadProbeDir(dir)
		keyNameBytes, err := base64.RawURLEncoding.Strict().DecodeString(w.CredentialID)
		if err != nil {
			fatal(err)
		}
		if err := authrecovery.DeleteTPMKey(string(keyNameBytes)); err != nil {
			fatal(err)
		}
		fmt.Println("TPM_REVOKE_OK")

	default:
		usage()
		os.Exit(2)
	}
}

func runWebAuthnPRF(action, dir string) {
	switch action {
	case "register":
		if err := os.MkdirAll(dir, 0700); err != nil {
			fatal(err)
		}
		var profileID [authrecovery.ProfileIDSize]byte
		prfSalt := make([]byte, authrecovery.SaltSize)
		if _, err := rand.Read(profileID[:]); err != nil {
			fatal(err)
		}
		if _, err := rand.Read(prfSalt); err != nil {
			fatal(err)
		}
		reg, err := authrecovery.RegisterWebAuthnPRF(0, probeRPID, "PasswordSaver Synthetic Profile", profileID[:], prfSalt, 0)
		if err != nil {
			fatal(err)
		}
		prfOut := reg.PRFOutput
		if len(prfOut) != authrecovery.SecretSize {
			prfOut, err = authrecovery.AssertWebAuthnPRF(0, probeRPID, reg.CredentialID, prfSalt)
			if err != nil {
				fatal(err)
			}
		}
		defer clear(prfOut)

		engine, err := cryptov2.NewEngine(cryptov2.Options{})
		if err != nil {
			fatal(err)
		}
		syntheticPlain := []byte(`{"accounts":[{"id":"syn-prf-1","title":"Synthetic WebAuthn PRF Probe","login":"prf@example.test","password":"Synthetic-PRF-Value-01"}]}`)
		container, printableKey, err := engine.EncryptWithRecoveryKey("Synthetic-Forgotten-Master-Pass-2026!", syntheticPlain)
		if err != nil {
			fatal(err)
		}
		secret, err := authrecovery.DecodeRecoverySecret(printableKey)
		if err != nil {
			fatal(err)
		}
		defer clear(secret)

		w, err := authrecovery.SealWithPRF(profileID, reg.AAGUIDHex, reg.CredentialID, prfSalt, prfOut, secret, "WebAuthn PRF Authenticator")
		if err != nil {
			fatal(err)
		}
		wBytes, err := authrecovery.MarshalWrapper(w)
		if err != nil {
			fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, probeVaultFile), container, 0600); err != nil {
			fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, probeWrapperFile), wBytes, 0600); err != nil {
			fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, probeProfileFile), []byte(hex.EncodeToString(profileID[:])), 0600); err != nil {
			fatal(err)
		}
		fmt.Printf("WEBAUTHN_PRF_REGISTER_OK profile=%s aaguid=%s transport=0x%x\n", hex.EncodeToString(profileID[:]), reg.AAGUIDHex, reg.UsedTransport)

	case "open":
		profileID, w, container := loadProbeDir(dir)
		credID, err := base64.RawURLEncoding.Strict().DecodeString(w.CredentialID)
		if err != nil {
			fatal(err)
		}
		prfSalt, err := base64.StdEncoding.Strict().DecodeString(w.PRFSalt)
		if err != nil {
			fatal(err)
		}
		prfOut, err := authrecovery.AssertWebAuthnPRF(0, probeRPID, credID, prfSalt)
		if err != nil {
			fatal(err)
		}
		defer clear(prfOut)
		secret, err := authrecovery.OpenWithPRF(w, profileID, prfOut)
		if err != nil {
			fatal(err)
		}
		defer clear(secret)
		printableKey, err := authrecovery.EncodeRecoveryKeyFromSecret(secret)
		if err != nil {
			fatal(err)
		}
		engine, err := cryptov2.NewEngine(cryptov2.Options{})
		if err != nil {
			fatal(err)
		}
		plain, err := engine.DecryptWithRecoveryKey(printableKey, container)
		if err != nil {
			fatal(err)
		}
		defer clear(plain)
		fmt.Printf("WEBAUTHN_PRF_OPEN_OK bytes=%d\n", len(plain))

	default:
		usage()
		os.Exit(2)
	}
}

func loadProbeDir(dir string) ([authrecovery.ProfileIDSize]byte, *authrecovery.Wrapper, []byte) {
	var profileID [authrecovery.ProfileIDSize]byte
	rawProfile, err := os.ReadFile(filepath.Join(dir, probeProfileFile))
	if err != nil {
		fatal(err)
	}
	b, err := hex.DecodeString(string(rawProfile))
	if err != nil || len(b) != authrecovery.ProfileIDSize {
		fatal(fmt.Errorf("invalid profile id file"))
	}
	copy(profileID[:], b)
	wBytes, err := os.ReadFile(filepath.Join(dir, probeWrapperFile))
	if err != nil {
		fatal(err)
	}
	w, err := authrecovery.ParseWrapper(wBytes)
	if err != nil {
		fatal(err)
	}
	container, err := os.ReadFile(filepath.Join(dir, probeVaultFile))
	if err != nil {
		fatal(err)
	}
	return profileID, w, container
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
	os.Exit(1)
}

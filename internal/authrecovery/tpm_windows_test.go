//go:build windows

package authrecovery

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPhysicalWindowsWebAuthnProbeAndCrossProcessTPMPrototype(t *testing.T) {
	caps := ProbeWebAuthn()
	t.Logf("WebAuthn Probe: available=%v apiVersion=%d uvpa=%v prfApiReady=%v authenticators=%+v",
		caps.Available, caps.APIVersion, caps.UVPAAvailable, caps.PRFApiReady, caps.Authenticators)

	if !ProbeWindowsTPM() {
		t.Skip("Microsoft Platform Crypto Provider (hardware TPM 2.0) is not available on this host")
	}

	// Build the standalone Stage 1 CLI into TempDir so register, open, and revoke
	// execute in completely separate OS processes (proving persistence after app exit).
	binDir := t.TempDir()
	probeDir := t.TempDir()
	probeExe := filepath.Join(binDir, "auth-recovery-probe.exe")
	buildCmd := exec.Command("go", "build", "-buildvcs=false", "-o", probeExe, "password-saver/cmd/auth-recovery-probe")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build probe CLI failed: %v\n%s", err, out)
	}

	// Process 1: Register hardware TPM 2.0 key & seal synthetic v2 vault, then exit.
	out1, err := exec.Command(probeExe, "tpm", "register", probeDir).CombinedOutput()
	if err != nil {
		t.Fatalf("Process 1 (tpm register) failed: %v\n%s", err, out1)
	}
	if !strings.Contains(string(out1), "TPM_REGISTER_OK") {
		t.Fatalf("unexpected register output: %s", out1)
	}
	defer func() {
		_ = exec.Command(probeExe, "tpm", "revoke", probeDir).Run()
	}()

	// Process 2 (fresh OS process after exit): Reopen synthetic v2 vault via persisted hardware TPM key.
	out2, err := exec.Command(probeExe, "tpm", "open", probeDir).CombinedOutput()
	if err != nil {
		t.Fatalf("Process 2 (tpm open after restart) failed: %v\n%s", err, out2)
	}
	if !strings.Contains(string(out2), "TPM_OPEN_OK") {
		t.Fatalf("unexpected open output: %s", out2)
	}

	// Process 3: Revoke persisted TPM key.
	out3, err := exec.Command(probeExe, "tpm", "revoke", probeDir).CombinedOutput()
	if err != nil || !strings.Contains(string(out3), "TPM_REVOKE_OK") {
		t.Fatalf("Process 3 (tpm revoke) failed: %v\n%s", err, out3)
	}

	// Process 4: Attempt to reopen after revocation MUST fail cleanly!
	out4, err := exec.Command(probeExe, "tpm", "open", probeDir).CombinedOutput()
	if err == nil {
		t.Fatalf("Process 4 (tpm open after revoke) MUST fail, got: %s", out4)
	}
	if bytes.Contains(out4, []byte("Synthetic-Record-Value-01")) {
		t.Fatalf("error output leaked plaintext secret: %s", out4)
	}
}

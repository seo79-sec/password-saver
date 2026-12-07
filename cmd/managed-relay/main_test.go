package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"password-saver/internal/syncrelay"
)

func TestManagedRelayProcessRestartAndBackupRestore(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "managed-relay.exe")
	build := exec.Command("go", "build", "-buildvcs=false", "-o", exe, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build managed-relay: %v\n%s", err, out)
	}

	cert := filepath.Join(dir, "tls.crt")
	key := filepath.Join(dir, "tls.key")
	db := filepath.Join(dir, "managed.sqlite")
	if out, err := exec.Command(exe, "init-local-tls", "-cert", cert, "-key", key, "-host", "127.0.0.1").CombinedOutput(); err != nil {
		t.Fatalf("init-local-tls: %v\n%s", err, out)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	origin := "https://" + addr

	pemBytes, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pemBytes)
	httpClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}},
	}

	startServer := func(dbFile string) *exec.Cmd {
		t.Helper()
		cmd := exec.Command(exe, "serve", "-db", dbFile, "-listen", addr, "-cert", cert, "-key", key, "-max-spaces", "2")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			resp, reqErr := httpClient.Get(origin + "/v1/envelopes?after=0&limit=1")
			if reqErr == nil {
				resp.Body.Close()
				return cmd
			}
			time.Sleep(100 * time.Millisecond)
		}
		_ = cmd.Process.Kill()
		t.Fatal("managed-relay process did not start")
		return nil
	}

	proc := startServer(db)
	mc, err := syncrelay.NewManagedClient(origin, httpClient)
	if err != nil {
		_ = proc.Process.Kill()
		t.Fatal(err)
	}
	_, ownerKey, _ := ed25519.GenerateKey(rand.Reader)
	_, recKey, _ := ed25519.GenerateKey(rand.Reader)
	spaceID := "12121212121212121212121212121212"
	ownerID := "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
	recID := "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
	ctx := context.Background()

	slot, err := mc.CreatePairing(ctx, spaceID, ownerID, ownerKey, []byte(`{"ok":true}`), time.Now())
	if err != nil {
		_ = proc.Process.Kill()
		t.Fatal(err)
	}
	if err := mc.SubmitPairingRequest(ctx, slot.Code, recID, recKey, []byte("req"), time.Now()); err != nil {
		_ = proc.Process.Kill()
		t.Fatal(err)
	}
	ownerTok, err := mc.ApprovePairing(ctx, slot.Code, spaceID, ownerID, recID, ownerKey, []byte("ans"), time.Now())
	if err != nil {
		_ = proc.Process.Kill()
		t.Fatal(err)
	}
	claim, err := mc.ClaimPairing(ctx, slot.Code, recID, recKey, time.Now())
	if err != nil {
		_ = proc.Process.Kill()
		t.Fatal(err)
	}
	oc, _ := syncrelay.NewClient(origin, ownerTok, httpClient)
	if cur, err := oc.Push(ctx, []byte("persisted-managed-envelope")); err != nil || cur != 1 {
		_ = proc.Process.Kill()
		t.Fatalf("push: %d %v", cur, err)
	}

	// Stop process, create offline backup copy in new dir, restart on restored DB.
	_ = proc.Process.Kill()
	_, _ = proc.Process.Wait()
	backupDir := t.TempDir()
	backupDB := filepath.Join(backupDir, "managed-restored.sqlite")
	rawDB, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backupDB, rawDB, 0600); err != nil {
		t.Fatal(err)
	}

	proc2 := startServer(backupDB)
	defer func() {
		_ = proc2.Process.Kill()
		_, _ = proc2.Process.Wait()
	}()
	rc, _ := syncrelay.NewClient(origin, claim.Token, httpClient)
	entries, next, err := rc.Pull(ctx, 0, 10)
	if err != nil || next != 1 || len(entries) != 1 || string(entries[0].Wire) != "persisted-managed-envelope" {
		t.Fatalf("pull after backup restore: %+v next=%d err=%v", entries, next, err)
	}
}

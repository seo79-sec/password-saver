package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net"
	"net/http"
	"os"
	"os/exec"
	"password-saver/internal/syncrelay"
	"path/filepath"
	"testing"
	"time"
)

func TestRelayProcessHelper(t *testing.T) {
	if os.Getenv("PASSWORDSAVER_TEST_RELAY_PROCESS") == "" {
		return
	}
	os.Args = append([]string{"private-relay", "serve"}, os.Args[3:]...)
	if err := run(); err != nil {
		os.Exit(2)
	}
	os.Exit(0)
}
func TestDurableRelayProcessRestartAndOfflineRestore(t *testing.T) {
	if testing.Short() {
		t.Skip("process integration")
	}
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := initializeTLS(cert, key); err != nil {
		t.Fatal(err)
	}
	if err := initializeTLS(cert, key); err == nil {
		t.Fatal("TLS private key overwritten")
	}
	pem, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("invalid certificate")
	}
	raw := bytes.Repeat([]byte{0x61}, 32)
	token := base64.RawURLEncoding.EncodeToString(raw)
	dbPath := filepath.Join(dir, "relay.sqlite")
	d, err := syncrelay.OpenDurable(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	id := "01000000000000000000000000000000"
	if err = d.Grant(t.Context(), id, raw, false); err != nil {
		t.Fatal(err)
	}
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	client, err := syncrelay.NewClient("https://"+address, token, &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}})
	if err != nil {
		t.Fatal(err)
	}
	start := func(path string) *exec.Cmd {
		command := exec.Command(os.Args[0], "-test.run=^TestRelayProcessHelper$", "--", "-listen", address, "-db", path, "-cert", cert, "-key", key)
		command.Env = append(os.Environ(), "PASSWORDSAVER_TEST_RELAY_PROCESS=1")
		if e := command.Start(); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() {
			if command.ProcessState == nil {
				command.Process.Kill()
				command.Wait()
			}
		})
		// A TLS connection, rather than a successful authenticated request,
		// also works when verifying that a revoked token stays revoked.
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			c, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", address, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13})
			if e == nil {
				c.Close()
				return command
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal("relay process did not start")
		return nil
	}
	stop := func(c *exec.Cmd) {
		if err := c.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = c.Wait()
	}
	wire := []byte("synthetic opaque committed envelope")
	p := start(dbPath)
	cursor, err := client.Push(context.Background(), wire)
	if err != nil || cursor != 1 {
		t.Fatalf("push: %d %v", cursor, err)
	}
	stop(p)
	p = start(dbPath)
	page, next, err := client.Pull(t.Context(), 0, 64)
	if err != nil || next != 1 || len(page) != 1 || !bytes.Equal(page[0].Wire, wire) {
		t.Fatalf("restart lost committed envelope: %v", err)
	}
	// Revoke while the process is running; access decisions are not cached.
	d, err = syncrelay.OpenDurable(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = d.Revoke(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	d.Close()
	if _, _, err = client.Pull(t.Context(), 0, 64); err == nil {
		t.Fatal("revoked token accepted before restart")
	}
	stop(p)
	p = start(dbPath)
	if _, _, err = client.Pull(t.Context(), 0, 64); err == nil {
		t.Fatal("revocation lost after process restart")
	}
	stop(p)
	// An offline backup restores both the log and access table, not a new
	// permissive token file. This is the documented deployment backup method.
	backup, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(t.TempDir(), "restored.sqlite")
	if err = os.WriteFile(restored, backup, 0600); err != nil {
		t.Fatal(err)
	}
	p = start(restored)
	if _, _, err = client.Pull(t.Context(), 0, 64); err == nil {
		t.Fatal("offline restore reauthorized the revoked token")
	}
	stop(p)
	d, err = syncrelay.OpenDurable(restored)
	if err != nil {
		t.Fatal(err)
	}
	if err = d.Grant(t.Context(), id, raw, false); err != nil {
		t.Fatal(err)
	}
	d.Close()
	p = start(restored)
	page, next, err = client.Pull(t.Context(), 0, 64)
	if err != nil || next != 1 || !bytes.Equal(page[0].Wire, wire) {
		t.Fatal("offline restore lost log")
	}
	stop(p)
}

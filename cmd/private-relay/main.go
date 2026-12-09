// private-relay runs one durable, private HTTPS space. Administrative commands
// are local; there is no remote token issuance or secret-bearing logging.
package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"password-saver/internal/syncrelay"
	"strings"
	"syscall"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) < 2 {
		return fmt.Errorf("use init-local-tls, serve, grant or revoke")
	}
	f := flag.NewFlagSet("private-relay", flag.ContinueOnError)
	db := f.String("db", "relay.sqlite", "local state file")
	addr := f.String("listen", "127.0.0.1:8443", "HTTPS listen address")
	cert := f.String("cert", "", "certificate PEM")
	key := f.String("key", "", "TLS key PEM")
	host := f.String("host", "localhost", "IP or DNS name for the local test certificate")
	id := f.String("device", "", "32-character device ID")
	token := f.String("token-file", "", "protected base64url token file")
	owner := f.Bool("owner", false, "allow revocation of recipient access")
	if err := f.Parse(os.Args[2:]); err != nil {
		return err
	}
	if os.Args[1] == "init-local-tls" {
		return initializeTLSHost(*cert, *key, *host)
	}
	d, err := syncrelay.OpenDurable(*db)
	if err != nil {
		return err
	}
	defer d.Close()
	switch os.Args[1] {
	case "grant":
		b, err := os.ReadFile(*token)
		if err != nil {
			return err
		}
		defer clear(b)
		raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimSpace(string(b)))
		if err != nil {
			return err
		}
		defer clear(raw)
		return d.Grant(context.Background(), *id, raw, *owner)
	case "revoke":
		return d.Revoke(context.Background(), *id)
	case "serve":
		s := &http.Server{Addr: *addr, Handler: d, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
		sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		errCh := make(chan error, 1)
		go func() {
			errCh <- s.ListenAndServeTLS(*cert, *key)
		}()
		select {
		case err := <-errCh:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-sigCtx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = s.Shutdown(shutdownCtx)
			err := <-errCh
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		}
	default:
		return fmt.Errorf("unknown command")
	}
}

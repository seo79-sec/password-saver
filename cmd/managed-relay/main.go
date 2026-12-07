// managed-relay serves PasswordSaver's managed HTTPS sync relay with durable
// SQLite storage, space isolation, and one-time authenticated pairing slots.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"password-saver/internal/syncrelay"
	"strings"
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
		return fmt.Errorf("use init-local-tls or serve")
	}
	f := flag.NewFlagSet("managed-relay", flag.ContinueOnError)
	db := f.String("db", "managed-relay.sqlite", "local SQLite database file")
	addr := f.String("listen", "127.0.0.1:8443", "HTTPS listen address")
	cert := f.String("cert", "", "certificate PEM")
	key := f.String("key", "", "TLS key PEM")
	host := f.String("host", "localhost", "IP or DNS name for the local test certificate")
	maxSpaces := f.Int("max-spaces", 1, "maximum isolated sync spaces (start with 1 on test server)")
	pairingTTL := f.Duration("pairing-ttl", 10*time.Minute, "one-time pairing invitation lifetime")
	if err := f.Parse(os.Args[2:]); err != nil {
		return err
	}
	switch os.Args[1] {
	case "init-local-tls":
		return initializeTLSHost(*cert, *key, *host)
	case "serve":
		relay, err := syncrelay.OpenManaged(*db, syncrelay.ManagedOptions{
			MaxSpaces:  *maxSpaces,
			PairingTTL: *pairingTTL,
		})
		if err != nil {
			return err
		}
		defer relay.Close()
		s := &http.Server{
			Addr:              *addr,
			Handler:           relay,
			TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       20 * time.Second,
			WriteTimeout:      20 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    8192,
		}
		return s.ListenAndServeTLS(*cert, *key)
	default:
		return fmt.Errorf("unknown command")
	}
}

func initializeTLSHost(certPath, keyPath, host string) error {
	ip := net.ParseIP(host)
	if ip == nil {
		if len(host) == 0 || len(host) > 253 {
			return errors.New("invalid certificate host")
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return errors.New("invalid certificate host")
			}
			for _, c := range label {
				if c != '-' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
					return errors.New("invalid certificate host")
				}
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "PasswordSaver managed test relay"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(14 * 24 * time.Hour),
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	if ip != nil {
		template.IPAddresses = append(template.IPAddresses, ip)
	} else if host != "localhost" {
		template.DNSNames = append(template.DNSNames, host)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	defer clear(pk)
	for _, file := range []struct {
		path string
		data []byte
	}{
		{keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})},
		{certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})},
	} {
		f, e := os.OpenFile(file.path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		_, e = f.Write(file.data)
		clear(file.data)
		if e == nil {
			e = f.Sync()
		}
		closeErr := f.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

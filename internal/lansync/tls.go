// Package lansync implements local-network (LAN) synchronization over an
// embedded durable syncrelay.Durable SQLite relay, automatic TLS 1.3,
// non-secret UDP discovery, camera-free short-code pairing (with optional QR),
// and cryptographic verification of host IP changes.
package lansync

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	caCertFile = "tls-ca.crt"
	caKeyFile  = "tls-ca.key"
)

// ValidateLocalIPv4 accepts only an explicit private or loopback IPv4 address.
func ValidateLocalIPv4(host string) (net.IP, error) {
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil || ip.String() != host || (!ip.IsPrivate() && !ip.IsLoopback()) {
		return nil, errors.New("выберите частный локальный IPv4-адрес этого компьютера")
	}
	return ip.To4(), nil
}

// loadOrCreateCA loads a persistent LAN CA from dir or creates a fresh ECDSA P-256 CA.
// Keeping one stable CA per LAN host allows issuing a new leaf certificate whenever
// DHCP assigns a new local IPv4 address without breaking pinned TLS trust on peers.
func loadOrCreateCA(dir string) (*x509.Certificate, *ecdsa.PrivateKey, string, [32]byte, error) {
	certPath := filepath.Join(dir, caCertFile)
	keyPath := filepath.Join(dir, caKeyFile)
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	if certErr == nil && keyErr == nil {
		defer clear(keyPEM)
		cb, _ := pem.Decode(certPEM)
		kb, _ := pem.Decode(keyPEM)
		if cb == nil || kb == nil {
			return nil, nil, "", [32]byte{}, errors.New("corrupt LAN CA files")
		}
		cert, err := x509.ParseCertificate(cb.Bytes)
		if err != nil {
			return nil, nil, "", [32]byte{}, err
		}
		pkAny, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
		clear(kb.Bytes)
		if err != nil {
			return nil, nil, "", [32]byte{}, err
		}
		pk, ok := pkAny.(*ecdsa.PrivateKey)
		if !ok {
			return nil, nil, "", [32]byte{}, errors.New("unexpected LAN CA key type")
		}
		return cert, pk, string(certPEM), sha256.Sum256(cert.Raw), nil
	}
	if !errors.Is(certErr, os.ErrNotExist) || !errors.Is(keyErr, os.ErrNotExist) {
		return nil, nil, "", [32]byte{}, errors.New("incomplete LAN CA state")
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, "", [32]byte{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, "", [32]byte{}, err
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "PasswordSaver LAN Sync CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, "", [32]byte{}, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, "", [32]byte{}, err
	}
	pkDER, err := x509.MarshalPKCS8PrivateKey(caKey)
	if err != nil {
		return nil, nil, "", [32]byte{}, err
	}
	defer clear(pkDER)
	caCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkDER})
	defer clear(caKeyPEM)

	if err := writeExclusive0600(keyPath, caKeyPEM); err != nil {
		return nil, nil, "", [32]byte{}, err
	}
	if err := writeExclusive0600(certPath, caCertPEM); err != nil {
		_ = os.Remove(keyPath)
		return nil, nil, "", [32]byte{}, err
	}
	return caCert, caKey, string(caCertPEM), sha256.Sum256(caDER), nil
}

func writeExclusive0600(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

// issueLeafForIP signs a short-lived TLS 1.3 server certificate for the chosen local IPv4.
func issueLeafForIP(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, ip net.IP) (tls.Certificate, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "PasswordSaver LAN Host " + ip.String()},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		IPAddresses:           []net.IP{ip},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{leafDER, caCert.Raw},
		PrivateKey:  leafKey,
	}, nil
}

// CertPEMSHA256 computes the canonical SHA-256 hex digest of the first PEM certificate.
func CertPEMSHA256(caPEM string) (string, error) {
	b, _ := pem.Decode([]byte(caPEM))
	if b == nil || b.Type != "CERTIFICATE" {
		return "", errors.New("invalid CA PEM")
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:]), nil
}

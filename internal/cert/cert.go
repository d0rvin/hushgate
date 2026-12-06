package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	certFileName  = "cert.pem"
	keyFileName   = "key.pem"
	tokenFileName = "token"
)

// Identity holds the persistent server TLS material, bearer token, and SHA-256 fingerprint.
type Identity struct {
	CertPEM     []byte
	KeyPEM      []byte
	Token       string
	Fingerprint string // "sha256:<64-lower-hex>"
}

// FingerprintDER returns the canonical "sha256:<hex>" digest of a raw DER certificate.
func FingerprintDER(rawDER []byte) string {
	sum := sha256.Sum256(rawDER)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ParseFingerprint validates and decodes a "sha256:<64-hex>" fingerprint string.
func ParseFingerprint(fp string) ([]byte, error) {
	fp = strings.TrimSpace(strings.ToLower(fp))
	if !strings.HasPrefix(fp, "sha256:") {
		return nil, errors.New("fingerprint must start with sha256:")
	}
	hexPart := strings.TrimPrefix(fp, "sha256:")
	if len(hexPart) != 64 {
		return nil, fmt.Errorf("invalid sha256 fingerprint length: got %d hex chars, want 64", len(hexPart))
	}
	raw, err := hex.DecodeString(hexPart)
	if err != nil {
		return nil, fmt.Errorf("invalid sha256 fingerprint hex: %w", err)
	}
	return raw, nil
}

// Generate creates a fresh self-signed ECDSA P-256 server certificate and random bearer token.
func Generate() (*Identity, tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, tls.Certificate{}, fmt.Errorf("generate key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, tls.Certificate{}, fmt.Errorf("generate serial: %w", err)
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "hushgate",
			Organization: []string{"HushGate Local"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "hushgate"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, tls.Certificate{}, fmt.Errorf("create certificate: %w", err)
	}
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, tls.Certificate{}, fmt.Errorf("marshal private key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	tokenBytes := make([]byte, 24)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, tls.Certificate{}, fmt.Errorf("generate token: %w", err)
	}
	token := "hgt_" + base64.RawURLEncoding.EncodeToString(tokenBytes)

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, tls.Certificate{}, fmt.Errorf("load generated keypair: %w", err)
	}

	id := &Identity{
		CertPEM:     certPEM,
		KeyPEM:      keyPEM,
		Token:       token,
		Fingerprint: FingerprintDER(derBytes),
	}
	return id, tlsCert, nil
}

// LoadOrGenerate loads persisted server credentials from dataDir, or generates & persists
// new ones if missing or rotate is true. Restarting without rotate preserves the Pairing URI.
func LoadOrGenerate(dataDir string, rotate bool) (*Identity, tls.Certificate, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, tls.Certificate{}, fmt.Errorf("create data dir: %w", err)
	}

	certPath := filepath.Join(dataDir, certFileName)
	keyPath := filepath.Join(dataDir, keyFileName)
	tokenPath := filepath.Join(dataDir, tokenFileName)

	if !rotate && fileExists(certPath) && fileExists(keyPath) && fileExists(tokenPath) {
		certPEM, err := os.ReadFile(certPath)
		if err != nil {
			return nil, tls.Certificate{}, fmt.Errorf("read cert: %w", err)
		}
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, tls.Certificate{}, fmt.Errorf("read key: %w", err)
		}
		tokRaw, err := os.ReadFile(tokenPath)
		if err != nil {
			return nil, tls.Certificate{}, fmt.Errorf("read token: %w", err)
		}
		tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, tls.Certificate{}, fmt.Errorf("parse stored keypair: %w", err)
		}
		if len(tlsCert.Certificate) == 0 {
			return nil, tls.Certificate{}, errors.New("stored certificate chain is empty")
		}
		tok := strings.TrimSpace(string(tokRaw))
		if tok == "" {
			return nil, tls.Certificate{}, errors.New("stored token is empty")
		}
		return &Identity{
			CertPEM:     certPEM,
			KeyPEM:      keyPEM,
			Token:       tok,
			Fingerprint: FingerprintDER(tlsCert.Certificate[0]),
		}, tlsCert, nil
	}

	id, tlsCert, err := Generate()
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	if err := writeAtomic(certPath, id.CertPEM, 0o600); err != nil {
		return nil, tls.Certificate{}, err
	}
	if err := writeAtomic(keyPath, id.KeyPEM, 0o600); err != nil {
		return nil, tls.Certificate{}, err
	}
	if err := writeAtomic(tokenPath, []byte(id.Token+"\n"), 0o600); err != nil {
		return nil, tls.Certificate{}, err
	}
	return id, tlsCert, nil
}

// ServerTLSConfig returns a TLS 1.3-first config for the HushGate WSS server.
func ServerTLSConfig(tlsCert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{tlsCert},
	}
}

// ClientTLSConfig builds a TLS 1.3 client config that enforces strict SHA-256 leaf
// certificate pinning without touching the operating system trust store.
func ClientTLSConfig(pinnedFingerprint string) (*tls.Config, error) {
	expected, err := ParseFingerprint(pinnedFingerprint)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Self-signed certs cannot be verified via OS CA roots; VerifyPeerCertificate
		// enforces strict cryptographic leaf-certificate pinning instead.
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("server presented no TLS certificate")
			}
			actual := sha256.Sum256(rawCerts[0])
			if subtle.ConstantTimeCompare(actual[:], expected) != 1 {
				return fmt.Errorf("TLS certificate fingerprint mismatch: got %s", FingerprintDER(rawCerts[0]))
			}
			return nil
		},
	}, nil
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func writeAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

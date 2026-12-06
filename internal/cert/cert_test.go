package cert_test

import (
	"testing"

	"github.com/d0rvin/hushgate/internal/cert"
)

func TestLoadOrGeneratePersistRotateAndPinning(t *testing.T) {
	dir := t.TempDir()

	id1, tls1, err := cert.LoadOrGenerate(dir, false)
	if err != nil {
		t.Fatalf("LoadOrGenerate initial: %v", err)
	}
	if len(tls1.Certificate) == 0 || id1.Token == "" {
		t.Fatalf("expected generated cert and token")
	}
	if _, err := cert.ParseFingerprint(id1.Fingerprint); err != nil {
		t.Fatalf("ParseFingerprint(%q): %v", id1.Fingerprint, err)
	}

	// Reload without rotate must return identical fingerprint and token.
	id2, _, err := cert.LoadOrGenerate(dir, false)
	if err != nil {
		t.Fatalf("LoadOrGenerate reload: %v", err)
	}
	if id2.Fingerprint != id1.Fingerprint || id2.Token != id1.Token {
		t.Fatalf("expected persistent credentials across reload")
	}

	// Rotate must produce brand-new cert & token.
	id3, tls3, err := cert.LoadOrGenerate(dir, true)
	if err != nil {
		t.Fatalf("LoadOrGenerate rotate: %v", err)
	}
	if id3.Fingerprint == id1.Fingerprint || id3.Token == id1.Token {
		t.Fatalf("expected rotated credentials to change")
	}

	// Pinning config must accept matching cert and reject rotated cert.
	cliCfg, err := cert.ClientTLSConfig(id1.Fingerprint)
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	if err := cliCfg.VerifyPeerCertificate(tls1.Certificate, nil); err != nil {
		t.Fatalf("expected matching cert to pass pinning: %v", err)
	}
	if err := cliCfg.VerifyPeerCertificate(tls3.Certificate, nil); err == nil {
		t.Fatalf("expected mismatched cert to fail pinning")
	}
}

package store_test

import (
	"bytes"
	"os"
	"testing"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/store"
)

type memKeyStore struct {
	m        map[string]string
	getCount int
}

func (k *memKeyStore) Get(key string) (string, error) {
	k.getCount++
	v, ok := k.m[key]
	if !ok {
		return "", os.ErrNotExist
	}
	return v, nil
}

func (k *memKeyStore) Set(key, val string) error {
	k.m[key] = val
	return nil
}

func TestEncryptedStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	ks := &memKeyStore{m: map[string]string{}}
	st := store.New(dir, ks)

	cfg := model.DefaultConfig()
	cfg.Gateways = append(cfg.Gateways, model.GatewayConfig{
		ID:          "gw-1",
		Name:        "Corp Jump",
		Endpoint:    "jump.internal:8443",
		Path:        "/ws",
		Fingerprint: "sha256:abcdef",
		Token:       "hgt_super_secret_token",
	})
	cfg.Groups = append(cfg.Groups, model.GroupConfig{
		ID:        "grp-1",
		Name:      "BI",
		GatewayID: "gw-1",
		Enabled:   true,
		Rules: []model.RuleConfig{
			{ID: "r1", Name: "Doris", Proto: model.ProtoTCP, LocalPort: 19030, RemoteAddr: "10.0.0.5:9030", Enabled: true},
		},
	})

	if err := st.Save(cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// Ensure on-disk file is encrypted and does not contain plaintext token.
	raw, err := os.ReadFile(st.Path())
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if bytes.Contains(raw, []byte("hgt_super_secret_token")) {
		t.Fatalf("secret token leaked in plaintext on disk!")
	}

	loaded, err := st.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(loaded.Gateways) != 1 || loaded.Gateways[0].Token != "hgt_super_secret_token" {
		t.Fatalf("loaded gateway mismatch: %+v", loaded.Gateways)
	}
	if len(loaded.Groups) != 1 || len(loaded.Groups[0].Rules) != 1 || loaded.Groups[0].Rules[0].LocalPort != 19030 {
		t.Fatalf("loaded groups mismatch: %+v", loaded.Groups)
	}

	// Subsequent saves on the same Store instance must use cached key (no repeated OS keyring IPC).
	getsBefore := ks.getCount
	for i := 0; i < 5; i++ {
		if err := st.Save(cfg); err != nil {
			t.Fatalf("repeated Save %d: %v", i, err)
		}
	}
	if ks.getCount != getsBefore {
		t.Fatalf("expected master key to be cached, but KeyStore.Get was called %d extra times", ks.getCount-getsBefore)
	}
}

func TestCorruptConfigCreatesBackup(t *testing.T) {
	dir := t.TempDir()
	ks := &memKeyStore{m: map[string]string{}}
	st := store.New(dir, ks)

	corrupt := []byte("HGV1-corrupted-ciphertext-bytes-123456789012345678901234567890")
	if err := os.WriteFile(st.Path(), corrupt, 0o600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	if _, err := st.Load(); err == nil {
		t.Fatalf("expected Load of corrupt config to fail")
	}
	bak, err := os.ReadFile(st.Path() + ".bak")
	if err != nil {
		t.Fatalf("expected backup file %s.bak to exist: %v", st.Path(), err)
	}
	if !bytes.Equal(bak, corrupt) {
		t.Fatalf("backup file contents mismatch")
	}
}

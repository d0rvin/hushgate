package store_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/store"
)

type memKeyStore struct {
	m        map[string]string
	getCount int
	setCount int
	getErr   error
}

func (k *memKeyStore) Get(key string) (string, error) {
	k.getCount++
	if k.getErr != nil {
		return "", k.getErr
	}
	v, ok := k.m[key]
	if !ok {
		return "", os.ErrNotExist
	}
	return v, nil
}

func (k *memKeyStore) Set(key, val string) error {
	k.setCount++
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

func TestLocalMasterKeyPersistenceAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	st1 := store.New(dir, nil)

	cfg := model.DefaultConfig()
	cfg.Gateways = append(cfg.Gateways, model.GatewayConfig{
		ID:       "gw-local",
		Name:     "dev01",
		Endpoint: "10.224.1.16:8443",
		Path:     "/ws",
		Token:    "hgt_local_key_secret",
	})
	if err := st1.Save(cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}

	keyInfo, err := os.Stat(st1.KeyPath())
	if err != nil {
		t.Fatalf("expected local master key at %s: %v", st1.KeyPath(), err)
	}
	if runtime.GOOS != "windows" && keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected .master.key permissions 0600, got %o", keyInfo.Mode().Perm())
	}

	// Simulate CRLF newline appended (e.g. Windows/manual copy) and reload in a fresh Store.
	rawKey, err := os.ReadFile(st1.KeyPath())
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	if err := os.WriteFile(st1.KeyPath(), append(rawKey, '\r', '\n'), 0o600); err != nil {
		t.Fatalf("rewrite key with CRLF: %v", err)
	}

	st2 := store.New(dir, nil)
	loaded, err := st2.Load()
	if err != nil {
		t.Fatalf("fresh Store.Load failed: %v", err)
	}
	if len(loaded.Gateways) != 1 || loaded.Gateways[0].Token != "hgt_local_key_secret" {
		t.Fatalf("unexpected loaded config: %+v", loaded.Gateways)
	}
}

func TestLoadNeverOverwritesExistingKeyStoreOnError(t *testing.T) {
	dir := t.TempDir()
	ks := &memKeyStore{m: map[string]string{}}
	st1 := store.New(dir, ks)

	cfg := model.DefaultConfig()
	cfg.Gateways = append(cfg.Gateways, model.GatewayConfig{
		ID: "gw-1", Name: "dev01", Endpoint: "10.0.0.1:8443", Path: "/ws", Token: "tok",
	})
	if err := st1.Save(cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	origKey := ks.m["hushgate-config-master-key"]
	if origKey == "" {
		t.Fatalf("expected key in memKeyStore")
	}

	// Remove local .master.key and simulate a macOS Keychain ACL denial error on Get().
	if err := os.Remove(st1.KeyPath()); err != nil {
		t.Fatalf("remove local key: %v", err)
	}
	ks.getErr = errors.New("keychain: read: User interaction is not allowed (OSStatus -25308)")
	setsBefore := ks.setCount

	st2 := store.New(dir, ks)
	if _, err := st2.Load(); err == nil {
		t.Fatalf("expected Load to fail when keyStore denies access")
	}
	if ks.setCount != setsBefore {
		t.Fatalf("Load must NEVER call KeyStore.Set to overwrite existing key (setCount %d -> %d)", setsBefore, ks.setCount)
	}
	if ks.m["hushgate-config-master-key"] != origKey {
		t.Fatalf("original master key in KeyStore was modified!")
	}
}

func TestMigratesLegacyKeyStoreToLocalFile(t *testing.T) {
	dir := t.TempDir()
	ks := &memKeyStore{m: map[string]string{}}
	st1 := store.New(dir, ks)

	cfg := model.DefaultConfig()
	cfg.Gateways = append(cfg.Gateways, model.GatewayConfig{
		ID: "gw-legacy", Name: "legacy", Endpoint: "10.0.0.2:8443", Path: "/ws", Token: "legacy_tok",
	})
	if err := st1.Save(cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	// Simulate legacy state: key only in OS keyring, no .master.key yet.
	if err := os.Remove(st1.KeyPath()); err != nil {
		t.Fatalf("remove local key: %v", err)
	}

	// Loading with legacy keyStore should migrate the key into .master.key.
	st2 := store.New(dir, ks)
	if _, err := st2.Load(); err != nil {
		t.Fatalf("Load with legacy keyStore: %v", err)
	}

	// Subsequent launch without any keyStore (nil) must load cleanly from .master.key.
	st3 := store.New(dir, nil)
	loaded, err := st3.Load()
	if err != nil {
		t.Fatalf("Load after migration without keyStore: %v", err)
	}
	if len(loaded.Gateways) != 1 || loaded.Gateways[0].Token != "legacy_tok" {
		t.Fatalf("unexpected migrated config: %+v", loaded.Gateways)
	}
}

func TestDefaultDirUsesOSConfigDir(t *testing.T) {
	dir := store.DefaultDir()
	if filepath.Base(dir) != "HushGate" && filepath.Base(dir) != ".hushgate" {
		t.Fatalf("unexpected DefaultDir basename: %q", dir)
	}
	if base, err := os.UserConfigDir(); err == nil && base != "" {
		want := filepath.Clean(filepath.Join(base, "HushGate"))
		if dir != want {
			t.Fatalf("DefaultDir() = %q, want %q", dir, want)
		}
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

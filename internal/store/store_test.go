package store_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/d0rvin/hushgate/internal/model"
	"github.com/d0rvin/hushgate/internal/store"
)

func TestEncryptedStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st := store.New(dir)

	cfg := model.DefaultConfig()
	cfg.Gateways = append(cfg.Gateways,
		model.GatewayConfig{
			ID:          "gw-1",
			Name:        "Corp Jump",
			TLS:         true,
			TLSInsecure: true,
			Endpoint:    "jump.internal:8443",
			Path:        "/ws",
			PublicKey:   "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			Token:       "hgt_super_secret_token",
		},
		model.GatewayConfig{
			ID:        "gw-2",
			Name:      "Direct LAN",
			TLS:       false,
			Endpoint:  "10.0.0.10:8443",
			Path:      "",
			PublicKey: "AwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			Token:     "hgt_direct_secret_token",
		},
	)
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
	if len(loaded.Gateways) != 2 {
		t.Fatalf("loaded gateway count mismatch: %+v", loaded.Gateways)
	}
	gw1 := loaded.Gateways[0]
	if !gw1.TLS || !gw1.TLSInsecure || gw1.PublicKey != cfg.Gateways[0].PublicKey || gw1.Token != "hgt_super_secret_token" {
		t.Fatalf("loaded gw-1 mismatch: %+v", gw1)
	}
	if gw1.WSURL() != "wss://jump.internal:8443/ws" {
		t.Fatalf("gw-1 WSURL = %q, want wss://jump.internal:8443/ws", gw1.WSURL())
	}
	gw2 := loaded.Gateways[1]
	if gw2.TLS || gw2.PublicKey != cfg.Gateways[1].PublicKey {
		t.Fatalf("loaded gw-2 mismatch: %+v", gw2)
	}
	if gw2.WSURL() != "ws://10.0.0.10:8443/ws" {
		t.Fatalf("gw-2 WSURL = %q, want ws://10.0.0.10:8443/ws", gw2.WSURL())
	}
	if len(loaded.Groups) != 1 || len(loaded.Groups[0].Rules) != 1 || loaded.Groups[0].Rules[0].LocalPort != 19030 {
		t.Fatalf("loaded groups mismatch: %+v", loaded.Groups)
	}

	// Repeated saves reuse the same master key cleanly.
	origKey, err := os.ReadFile(st.KeyPath())
	if err != nil {
		t.Fatalf("read master key: %v", err)
	}
	for i := 0; i < 5; i++ {
		if err := st.Save(cfg); err != nil {
			t.Fatalf("repeated Save %d: %v", i, err)
		}
	}
	afterKey, err := os.ReadFile(st.KeyPath())
	if err != nil || !bytes.Equal(origKey, afterKey) {
		t.Fatalf("master key changed across repeated saves")
	}
}

func TestLocalMasterKeyPersistenceAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	st1 := store.New(dir)

	cfg := model.DefaultConfig()
	cfg.Gateways = append(cfg.Gateways, model.GatewayConfig{
		ID:        "gw-local",
		Name:      "dev01",
		TLS:       false,
		Endpoint:  "10.224.1.16:8443",
		Path:      "/ws",
		PublicKey: "AgBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
		Token:     "hgt_local_key_secret",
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

	st2 := store.New(dir)
	loaded, err := st2.Load()
	if err != nil {
		t.Fatalf("fresh Store.Load failed: %v", err)
	}
	if len(loaded.Gateways) != 1 || loaded.Gateways[0].Token != "hgt_local_key_secret" {
		t.Fatalf("unexpected loaded config: %+v", loaded.Gateways)
	}
}

func TestLoadNeverCreatesMasterKeyWhenMissing(t *testing.T) {
	dir := t.TempDir()
	st1 := store.New(dir)

	cfg := model.DefaultConfig()
	cfg.Gateways = append(cfg.Gateways, model.GatewayConfig{
		ID: "gw-1", Name: "dev01", Endpoint: "10.0.0.1:8443", Path: "/ws", Token: "tok",
	})
	if err := st1.Save(cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := os.Remove(st1.KeyPath()); err != nil {
		t.Fatalf("remove master key: %v", err)
	}

	st2 := store.New(dir)
	if _, err := st2.Load(); err == nil {
		t.Fatalf("expected Load to fail when .master.key is missing")
	}
	if _, err := os.Stat(st2.KeyPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load must never create a fresh .master.key on failure, stat err=%v", err)
	}
	if _, err := os.Stat(st2.Path() + ".bak"); err != nil {
		t.Fatalf("expected backup file %s.bak after missing-key failure: %v", st2.Path(), err)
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
	st := store.New(dir)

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

func encryptTestConfig(t *testing.T, key, plain []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	const magic = "HGV1"
	out := make([]byte, 0, len(magic)+len(nonce)+len(plain)+gcm.Overhead())
	out = append(out, magic...)
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, plain, []byte(magic))
}

func TestLoadConfigDefaultsOmittedAdvancedSettings(t *testing.T) {
	dir := t.TempDir()
	st := store.New(dir)

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	if err := os.WriteFile(st.KeyPath(), []byte(base64.RawStdEncoding.EncodeToString(key)), 0o600); err != nil {
		t.Fatalf("write master key: %v", err)
	}

	rawJSON := `{
		"version": 1,
		"gateways": [
			{
				"id": "gw-1",
				"name": "Jump",
				"endpoint": "jump.internal:8443",
				"path": "/ws",
				"public_key": "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
				"token": "hgt_token"
			}
		],
		"groups": [
			{
				"id": "grp-1",
				"name": "Prod Services",
				"gateway_id": "gw-1",
				"enabled": true,
				"rules": [
					{
						"id": "r-tcp",
						"name": "Postgres",
						"proto": "tcp",
						"local_host": "127.0.0.1",
						"local_port": 15432,
						"remote_addr": "10.1.2.3:5432",
						"enabled": true
					}
				]
			}
		],
		"settings": {
			"language": "en",
			"allow_lan": true,
			"keepalive_sec": 7,
			"probe_interval_sec": 45
		}
	}`

	ct := encryptTestConfig(t, key, []byte(rawJSON))
	if err := os.WriteFile(st.Path(), ct, 0o600); err != nil {
		t.Fatalf("write config.hg: %v", err)
	}

	loaded, err := st.Load()
	if err != nil {
		t.Fatalf("Load config: %v", err)
	}
	if _, err := os.Stat(st.Path() + ".bak"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("load must not create corrupt backup, stat err=%v", err)
	}
	if len(loaded.Gateways) != 1 || len(loaded.Groups) != 1 || len(loaded.Groups[0].Rules) != 1 {
		t.Fatalf("loaded gateways/groups mismatch: %+v", loaded)
	}
	if loaded.Settings.Language != "en" || !loaded.Settings.AllowLAN || loaded.Settings.KeepAliveSec != 7 || loaded.Settings.ProbeIntervalSec != 45 {
		t.Fatalf("settings corrupted: %+v", loaded.Settings)
	}
	if loaded.Settings.HandshakeTimeoutSec != model.DefaultHandshakeTimeoutSec ||
		loaded.Settings.MaxBackoffSec != model.DefaultMaxBackoffSec ||
		loaded.Settings.ReconnectGraceSec != model.DefaultReconnectGraceSec ||
		loaded.Settings.DialTimeoutSec != model.DefaultDialTimeoutSec ||
		loaded.Settings.UDPIdleTimeoutSec != model.DefaultUDPIdleTimeoutSec {
		t.Fatalf("expected defaults for omitted advanced settings, got %+v", loaded.Settings)
	}
}

func TestAdvancedSettingsPersistenceAndZeroProbeInterval(t *testing.T) {
	dir := t.TempDir()
	st := store.New(dir)

	cfg := model.DefaultConfig()
	cfg.Settings = model.Settings{
		Language:            "en",
		AllowLAN:            true,
		HandshakeTimeoutSec: 20,
		KeepAliveSec:        12,
		MaxBackoffSec:       45,
		ReconnectGraceSec:   10,
		DialTimeoutSec:      25,
		ProbeIntervalSec:    0, // explicitly disable auto-probe
		UDPIdleTimeoutSec:   120,
	}
	if err := st.Save(cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, err := store.New(dir).Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Settings != cfg.Settings {
		t.Fatalf("advanced settings mismatch:\ngot  %+v\nwant %+v", loaded.Settings, cfg.Settings)
	}
}

func TestGatewayWSURLNormalization(t *testing.T) {
	cases := []struct {
		gw   model.GatewayConfig
		want string
	}{
		{model.GatewayConfig{Endpoint: "1.2.3.4:8443", Path: "/ws", TLS: false}, "ws://1.2.3.4:8443/ws"},
		{model.GatewayConfig{Endpoint: "1.2.3.4:8443", Path: "", TLS: false}, "ws://1.2.3.4:8443/ws"},
		{model.GatewayConfig{Endpoint: "tunnel.example.com", Path: "ws-custom", TLS: true}, "wss://tunnel.example.com/ws-custom"},
		{model.GatewayConfig{Endpoint: "[2001:db8::1]:8443", Path: "/v2/ws", TLS: true}, "wss://[2001:db8::1]:8443/v2/ws"},
	}
	for _, tc := range cases {
		if got := tc.gw.WSURL(); got != tc.want {
			t.Fatalf("WSURL(%+v) = %q, want %q", tc.gw, got, tc.want)
		}
	}
}

func TestSaveNeverOverwritesCorruptMasterKey(t *testing.T) {
	dir := t.TempDir()
	st1 := store.New(dir)

	cfg := model.DefaultConfig()
	cfg.Gateways = append(cfg.Gateways, model.GatewayConfig{
		ID: "gw-1", Name: "dev01", Endpoint: "10.0.0.1:8443", Path: "/ws", Token: "secret_tok",
	})
	if err := st1.Save(cfg); err != nil {
		t.Fatalf("initial Save: %v", err)
	}
	origCfgBytes, err := os.ReadFile(st1.Path())
	if err != nil {
		t.Fatalf("read config.hg: %v", err)
	}

	corruptKey := []byte("corrupt-not-valid-base64!!!")
	if err := os.WriteFile(st1.KeyPath(), corruptKey, 0o600); err != nil {
		t.Fatalf("corrupt .master.key: %v", err)
	}

	st2 := store.New(dir)
	if _, err := st2.Load(); err == nil {
		t.Fatalf("expected Load to fail with corrupt .master.key")
	}
	if err := st2.Save(model.DefaultConfig()); err == nil {
		t.Fatalf("expected Save to fail instead of overwriting corrupt .master.key")
	}
	gotKey, err := os.ReadFile(st2.KeyPath())
	if err != nil || !bytes.Equal(gotKey, corruptKey) {
		t.Fatalf(".master.key was overwritten or lost: err=%v got=%q", err, gotKey)
	}
	gotCfg, err := os.ReadFile(st2.Path())
	if err != nil || !bytes.Equal(gotCfg, origCfgBytes) {
		t.Fatalf("config.hg was modified despite invalid master key: err=%v", err)
	}
}

func TestSaveNeverOverwritesUnreadableMasterKey(t *testing.T) {
	dir := t.TempDir()
	st1 := store.New(dir)

	if err := st1.Save(model.DefaultConfig()); err != nil {
		t.Fatalf("initial Save: %v", err)
	}
	// Replace .master.key with a directory so os.ReadFile returns a non-ErrNotExist error on all OSes.
	if err := os.Remove(st1.KeyPath()); err != nil {
		t.Fatalf("remove .master.key: %v", err)
	}
	if err := os.Mkdir(st1.KeyPath(), 0o700); err != nil {
		t.Fatalf("mkdir .master.key: %v", err)
	}

	st2 := store.New(dir)
	if _, err := st2.Load(); err == nil {
		t.Fatalf("expected Load to fail when .master.key cannot be read")
	}
	if err := st2.Save(model.DefaultConfig()); err == nil {
		t.Fatalf("expected Save to fail when .master.key read returns non-ErrNotExist error")
	}
	info, err := os.Stat(st2.KeyPath())
	if err != nil || !info.IsDir() {
		t.Fatalf("expected unreadable .master.key path to remain untouched, err=%v info=%v", err, info)
	}
}

func TestCorruptBackupFallsBackToTimestampedWhenBakExists(t *testing.T) {
	dir := t.TempDir()
	st := store.New(dir)

	corrupt1 := []byte("HGV1-corrupt-first-payload-123456789012345678901234567890")
	if err := os.WriteFile(st.Path(), corrupt1, 0o600); err != nil {
		t.Fatalf("write corrupt1: %v", err)
	}
	if _, err := st.Load(); err == nil {
		t.Fatalf("expected first corrupt Load to fail")
	}
	bak1, err := os.ReadFile(st.Path() + ".bak")
	if err != nil || !bytes.Equal(bak1, corrupt1) {
		t.Fatalf("expected config.hg.bak to equal corrupt1, err=%v", err)
	}

	corrupt2 := []byte("HGV1-corrupt-second-payload-abcdefghijklmnopqrstuvwxyz012345")
	if err := os.WriteFile(st.Path(), corrupt2, 0o600); err != nil {
		t.Fatalf("write corrupt2: %v", err)
	}
	if _, err := st.Load(); err == nil {
		t.Fatalf("expected second corrupt Load to fail")
	}

	// Original config.hg.bak must remain untouched.
	stillBak1, err := os.ReadFile(st.Path() + ".bak")
	if err != nil || !bytes.Equal(stillBak1, corrupt1) {
		t.Fatalf("config.hg.bak was clobbered: err=%v", err)
	}

	// A timestamped config.hg.bak.<ts> sibling must hold corrupt2.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	foundTS := false
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "config.hg.bak.") {
			raw, readErr := os.ReadFile(filepath.Join(dir, e.Name()))
			if readErr == nil && bytes.Equal(raw, corrupt2) {
				foundTS = true
				break
			}
		}
	}
	if !foundTS {
		t.Fatalf("expected timestamped config.hg.bak.<ts> containing corrupt2")
	}

	// BackupExisting should return the already-created backup without creating duplicates.
	bakPath, err := st.BackupExisting()
	if err != nil || bakPath == "" {
		t.Fatalf("BackupExisting failed: path=%q err=%v", bakPath, err)
	}
}

func TestConcurrentSavesAtomicAndLeaveNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	st := store.New(dir)

	var wg sync.WaitGroup
	errCh := make(chan error, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cfg := model.DefaultConfig()
			cfg.Settings.KeepAliveSec = 5 + idx
			if err := st.Save(cfg); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent Save failed: %v", err)
	}

	loaded, err := store.New(dir).Load()
	if err != nil {
		t.Fatalf("Load after concurrent saves failed: %v", err)
	}
	if loaded.Settings.KeepAliveSec < 5 || loaded.Settings.KeepAliveSec > 14 {
		t.Fatalf("unexpected KeepAliveSec after concurrent saves: %d", loaded.Settings.KeepAliveSec)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") || strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("stray temp file left behind: %s", e.Name())
		}
	}
}

package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
)

const (
	magicHeader   = "HGV1"
	secretName    = "hushgate-config-master-key"
	configFile    = "config.hg"
	masterKeyFile = ".master.key"
)

var errMasterKeyMissing = errors.New("master key not found")

// KeyStore optionally abstracts OS credential storage (e.g. legacy keyring migration or tests).
type KeyStore interface {
	Get(key string) (string, error)
	Set(key, value string) error
}

// Store persists AppConfig locally using AES-256-GCM encryption.
// The 256-bit master key is stored in a user-private file (.master.key, 0600) inside
// the per-OS user config directory so ad-hoc signed / self-built upgrades never lose
// access to saved configuration or trigger OS keychain password prompts.
type Store struct {
	dir       string
	keyStore  KeyStore
	mu        sync.Mutex
	cachedKey []byte
}

// DefaultDir returns the standard per-OS user configuration directory for HushGate:
//   - macOS:   ~/Library/Application Support/HushGate
//   - Windows: %AppData%\HushGate
//   - Linux:   $XDG_CONFIG_HOME/HushGate (defaults to ~/.config/HushGate)
func DefaultDir() string {
	base, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(base) == "" {
		home, _ := os.UserHomeDir()
		if strings.TrimSpace(home) == "" {
			return ".hushgate"
		}
		return filepath.Clean(filepath.Join(home, ".hushgate"))
	}
	return filepath.Clean(filepath.Join(base, "HushGate"))
}

func New(dir string, ks KeyStore) *Store {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultDir()
	}
	return &Store{dir: filepath.Clean(dir), keyStore: ks}
}

func (s *Store) Dir() string {
	return s.dir
}

func (s *Store) Path() string {
	return filepath.Join(s.dir, configFile)
}

func (s *Store) KeyPath() string {
	return filepath.Join(s.dir, masterKeyFile)
}

func (s *Store) Load() (model.AppConfig, error) {
	raw, err := os.ReadFile(s.Path())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return model.DefaultConfig(), nil
		}
		return model.AppConfig{}, fmt.Errorf("read config: %w", err)
	}

	// Read-only key lookup: Load must NEVER generate or overwrite a master key
	// when an encrypted config already exists on disk.
	key, err := s.loadMasterKey()
	if err != nil {
		s.backupCorrupt(raw)
		return model.AppConfig{}, fmt.Errorf("load master key: %w", err)
	}

	plain, err := decrypt(key, raw)
	if err != nil {
		s.backupCorrupt(raw)
		return model.AppConfig{}, fmt.Errorf("decrypt config: %w", err)
	}

	var cfg model.AppConfig
	if err := json.Unmarshal(plain, &cfg); err != nil {
		s.backupCorrupt(raw)
		return model.AppConfig{}, fmt.Errorf("unmarshal config: %w", err)
	}
	if cfg.Settings.Language != "en" && cfg.Settings.Language != "zh" {
		cfg.Settings.Language = "zh"
	}
	if cfg.Settings.KeepAliveSec <= 0 {
		cfg.Settings.KeepAliveSec = 5
	}
	if cfg.Settings.ProbeIntervalSec <= 0 {
		cfg.Settings.ProbeIntervalSec = 30
	}
	if cfg.Gateways == nil {
		cfg.Gateways = []model.GatewayConfig{}
	}
	if cfg.Groups == nil {
		cfg.Groups = []model.GroupConfig{}
	}
	return cfg, nil
}

func (s *Store) Save(cfg model.AppConfig) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	key, err := s.loadOrCreateMasterKey()
	if err != nil {
		return err
	}
	plain, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	ciphertext, err := encrypt(key, plain)
	if err != nil {
		return err
	}
	return writeFileAtomic(s.Path(), ciphertext, 0o600)
}

func (s *Store) backupCorrupt(raw []byte) {
	bakPath := s.Path() + ".bak"
	if _, err := os.Stat(bakPath); errors.Is(err, os.ErrNotExist) {
		_ = os.WriteFile(bakPath, raw, 0o600)
	}
}

// loadMasterKey reads an existing 32-byte AES master key without mutating or creating any key.
func (s *Store) loadMasterKey() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadMasterKeyLocked()
}

func (s *Store) loadMasterKeyLocked() ([]byte, error) {
	if len(s.cachedKey) == 32 {
		return s.cachedKey, nil
	}

	// 1. Prefer user-private local key file (.master.key, 0600) inside the OS config dir.
	keyPath := s.KeyPath()
	if raw, err := os.ReadFile(keyPath); err == nil {
		encoded := strings.TrimSpace(string(raw))
		if key, decErr := base64.RawStdEncoding.DecodeString(encoded); decErr == nil && len(key) == 32 {
			s.cachedKey = key
			return key, nil
		}
	}

	// 2. Optional legacy KeyStore fallback (e.g. upgrading from an earlier OS keyring build or tests).
	if s.keyStore != nil {
		encoded, err := s.keyStore.Get(secretName)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, errMasterKeyMissing
			}
			return nil, fmt.Errorf("key store get: %w", err)
		}
		encoded = strings.TrimSpace(encoded)
		if key, decErr := base64.RawStdEncoding.DecodeString(encoded); decErr == nil && len(key) == 32 {
			// Best-effort migration into local .master.key so future runs don't depend on OS keyring.
			if mkErr := os.MkdirAll(s.dir, 0o700); mkErr == nil {
				_ = writeFileAtomic(keyPath, []byte(encoded), 0o600)
			}
			s.cachedKey = key
			return key, nil
		}
	}

	return nil, errMasterKeyMissing
}

func (s *Store) loadOrCreateMasterKey() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key, err := s.loadMasterKeyLocked()
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, errMasterKeyMissing) {
		return nil, err
	}

	// If an unreadable config.hg already exists before creating a fresh key, preserve a backup first.
	if raw, readErr := os.ReadFile(s.Path()); readErr == nil && len(raw) > 0 {
		s.backupCorrupt(raw)
	}

	// First run: generate a fresh 32-byte AES-256 master key and persist it locally (0600).
	key = make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate master key: %w", err)
	}
	encoded := base64.RawStdEncoding.EncodeToString(key)

	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, fmt.Errorf("create config dir: %w", err)
	}
	if err := writeFileAtomic(s.KeyPath(), []byte(encoded), 0o600); err != nil {
		return nil, fmt.Errorf("save master key: %w", err)
	}
	if s.keyStore != nil {
		_ = s.keyStore.Set(secretName, encoded)
	}
	s.cachedKey = key
	return key, nil
}

// writeFileAtomic writes data to a temporary sibling file and renames it into place,
// retrying briefly to tolerate transient antivirus/indexer locks on Windows.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return fmt.Errorf("write tmp %s: %w", filepath.Base(path), err)
	}
	var renameErr error
	for attempt := 0; attempt < 3; attempt++ {
		if renameErr = os.Rename(tmp, path); renameErr == nil {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	_ = os.Remove(tmp)
	return renameErr
}

func encrypt(key, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(magicHeader)+len(nonce)+len(plain)+gcm.Overhead())
	out = append(out, magicHeader...)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, plain, []byte(magicHeader))
	return out, nil
}

func decrypt(key, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	minLen := len(magicHeader) + gcm.NonceSize() + gcm.Overhead()
	if len(data) < minLen || string(data[:len(magicHeader)]) != magicHeader {
		return nil, errors.New("invalid encrypted config header")
	}
	nonceStart := len(magicHeader)
	nonceEnd := nonceStart + gcm.NonceSize()
	return gcm.Open(nil, data[nonceStart:nonceEnd], data[nonceEnd:], []byte(magicHeader))
}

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
	"sync"
	"time"

	"github.com/d0rvin/hushgate/internal/model"
)

const (
	magicHeader = "HGV1"
	secretName  = "hushgate-config-master-key"
	configFile  = "config.hg"
	fallbackKey = ".master.key"
)

// KeyStore abstracts OS credential storage (e.g. mygo.Secrets).
type KeyStore interface {
	Get(key string) (string, error)
	Set(key, value string) error
}

// Store persists AppConfig locally using AES-256-GCM encryption.
type Store struct {
	dir       string
	keyStore  KeyStore
	mu        sync.Mutex
	cachedKey []byte
}

func DefaultDir() string {
	base, err := os.UserConfigDir()
	if err != nil || base == "" {
		home, _ := os.UserHomeDir()
		if home == "" {
			return ".hushgate"
		}
		return filepath.Join(home, ".hushgate")
	}
	return filepath.Join(base, "HushGate")
}

func New(dir string, ks KeyStore) *Store {
	if dir == "" {
		dir = DefaultDir()
	}
	return &Store{dir: dir, keyStore: ks}
}

func (s *Store) Path() string {
	return filepath.Join(s.dir, configFile)
}

func (s *Store) Load() (model.AppConfig, error) {
	raw, err := os.ReadFile(s.Path())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return model.DefaultConfig(), nil
		}
		return model.AppConfig{}, fmt.Errorf("read config: %w", err)
	}

	key, err := s.loadOrCreateMasterKey()
	if err != nil {
		return model.AppConfig{}, err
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
	tmp := s.Path() + ".tmp"
	if err := os.WriteFile(tmp, ciphertext, 0o600); err != nil {
		return fmt.Errorf("write tmp config: %w", err)
	}
	var renameErr error
	for attempt := 0; attempt < 3; attempt++ {
		if renameErr = os.Rename(tmp, s.Path()); renameErr == nil {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return renameErr
}

func (s *Store) backupCorrupt(raw []byte) {
	bakPath := s.Path() + ".bak"
	if _, err := os.Stat(bakPath); errors.Is(err, os.ErrNotExist) {
		_ = os.WriteFile(bakPath, raw, 0o600)
	}
}

func (s *Store) loadOrCreateMasterKey() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cachedKey) == 32 {
		return s.cachedKey, nil
	}

	// 1. Try OS native secret store first (mygo.Secrets).
	if s.keyStore != nil {
		if encoded, err := s.keyStore.Get(secretName); err == nil && encoded != "" {
			if key, decErr := base64.RawStdEncoding.DecodeString(encoded); decErr == nil && len(key) == 32 {
				s.cachedKey = key
				return key, nil
			}
		}
	}

	// 2. Fallback to restricted local key file if OS keyring is unavailable.
	keyPath := filepath.Join(s.dir, fallbackKey)
	if raw, err := os.ReadFile(keyPath); err == nil {
		if key, decErr := base64.RawStdEncoding.DecodeString(string(raw)); decErr == nil && len(key) == 32 {
			s.cachedKey = key
			return key, nil
		}
	}

	// 3. First run: generate a fresh 32-byte AES-256 master key.
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate master key: %w", err)
	}
	encoded := base64.RawStdEncoding.EncodeToString(key)

	if s.keyStore != nil {
		if err := s.keyStore.Set(secretName, encoded); err == nil {
			s.cachedKey = key
			return key, nil
		}
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, []byte(encoded), 0o600); err != nil {
		return nil, fmt.Errorf("save fallback key: %w", err)
	}
	s.cachedKey = key
	return key, nil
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

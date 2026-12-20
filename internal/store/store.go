package store

import (
	"bytes"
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
	configFile    = "config.hg"
	masterKeyFile = ".master.key"
)

var (
	errMasterKeyMissing = errors.New("master key not found")
	errMasterKeyInvalid = errors.New("master key invalid or corrupt")
)

// Store persists AppConfig locally using AES-256-GCM encryption.
// The 256-bit master key is stored in a user-private file (.master.key, 0600) inside
// the per-OS user config directory so ad-hoc signed / self-built upgrades never lose
// access to saved configuration or trigger OS keychain password prompts.
type Store struct {
	dir            string
	mu             sync.Mutex
	cachedKey      []byte
	loadFailed     bool
	lastBackupPath string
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

func New(dir string) *Store {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultDir()
	}
	return &Store{dir: filepath.Clean(dir)}
}

func (s *Store) Path() string {
	return filepath.Join(s.dir, configFile)
}

func (s *Store) KeyPath() string {
	return filepath.Join(s.dir, masterKeyFile)
}

// Load reads and decrypts AppConfig from config.hg.
func (s *Store) Load() (model.AppConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := os.ReadFile(s.Path())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.loadFailed = false
			return model.DefaultConfig(), nil
		}
		s.loadFailed = true
		return model.AppConfig{}, fmt.Errorf("read config: %w", err)
	}

	// Read-only key lookup: Load must NEVER generate or overwrite a master key
	// when an encrypted config already exists on disk.
	key, err := s.loadMasterKeyLocked()
	if err != nil {
		s.loadFailed = true
		_, _ = s.backupCorruptLocked(raw)
		return model.AppConfig{}, fmt.Errorf("load master key: %w", err)
	}

	plain, err := decrypt(key, raw)
	if err != nil {
		s.loadFailed = true
		_, _ = s.backupCorruptLocked(raw)
		return model.AppConfig{}, fmt.Errorf("decrypt config: %w", err)
	}

	cfg := model.DefaultConfig()
	if err := json.Unmarshal(plain, &cfg); err != nil {
		s.loadFailed = true
		_, _ = s.backupCorruptLocked(raw)
		return model.AppConfig{}, fmt.Errorf("unmarshal config: %w", err)
	}
	cfg.Settings = cfg.Settings.Normalize()
	if cfg.Gateways == nil {
		cfg.Gateways = []model.GatewayConfig{}
	}
	if cfg.Groups == nil {
		cfg.Groups = []model.GroupConfig{}
	}
	s.loadFailed = false
	return cfg, nil
}

// BackupExisting ensures any existing on-disk config.hg is backed up (returning the
// backup path if present or newly written). Safe to call after a failed Load().
func (s *Store) BackupExisting() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := os.ReadFile(s.Path())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s.lastBackupPath, nil
		}
		return s.lastBackupPath, fmt.Errorf("read config for backup: %w", err)
	}
	return s.backupCorruptLocked(raw)
}

func (s *Store) Save(cfg model.AppConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	// If Load() failed earlier on an existing config.hg, ensure it is safely backed up
	// before overwriting it (refusing to overwrite if the existing file is unreadable).
	if s.loadFailed {
		raw, readErr := os.ReadFile(s.Path())
		if readErr == nil && len(raw) > 0 {
			if _, bakErr := s.backupCorruptLocked(raw); bakErr != nil {
				return fmt.Errorf("backup unreadable config before save: %w", bakErr)
			}
		} else if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			return fmt.Errorf("refusing to overwrite unreadable config: %w", readErr)
		}
	}
	key, err := s.loadOrCreateMasterKeyLocked()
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
	if err := writeFileAtomic(s.Path(), ciphertext, 0o600); err != nil {
		return err
	}
	s.loadFailed = false
	return nil
}

// backupCorruptLocked preserves raw config bytes to config.hg.bak when absent, or to a
// unique timestamped config.hg.bak.<ts> sibling when config.hg.bak already exists with
// different contents so earlier backups are never overwritten or dropped.
func (s *Store) backupCorruptLocked(raw []byte) (string, error) {
	bakPath := s.Path() + ".bak"
	if existing, err := os.ReadFile(bakPath); err == nil {
		if bytes.Equal(existing, raw) {
			s.lastBackupPath = bakPath
			return bakPath, nil
		}
		if s.lastBackupPath != "" && s.lastBackupPath != bakPath {
			if prev, pErr := os.ReadFile(s.lastBackupPath); pErr == nil && bytes.Equal(prev, raw) {
				return s.lastBackupPath, nil
			}
		}
		tsPath := nextTimestampedBackupPath(bakPath)
		if err := writeFileAtomic(tsPath, raw, 0o600); err != nil {
			return "", err
		}
		s.lastBackupPath = tsPath
		return tsPath, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		tsPath := nextTimestampedBackupPath(bakPath)
		if err := writeFileAtomic(tsPath, raw, 0o600); err != nil {
			return "", err
		}
		s.lastBackupPath = tsPath
		return tsPath, nil
	}
	if err := writeFileAtomic(bakPath, raw, 0o600); err != nil {
		return "", err
	}
	s.lastBackupPath = bakPath
	return bakPath, nil
}

func nextTimestampedBackupPath(bakPath string) string {
	ts := time.Now().UTC().Format("20060102-150405.000000000")
	candidate := fmt.Sprintf("%s.%s", bakPath, ts)
	for i := 1; ; i++ {
		if _, err := os.Stat(candidate); errors.Is(err, os.ErrNotExist) {
			return candidate
		}
		candidate = fmt.Sprintf("%s.%s-%d", bakPath, ts, i)
	}
}

func (s *Store) loadMasterKeyLocked() ([]byte, error) {
	if len(s.cachedKey) == 32 {
		return s.cachedKey, nil
	}

	// Prefer user-private local key file (.master.key, 0600) inside the OS config dir.
	keyPath := s.KeyPath()
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errMasterKeyMissing
		}
		return nil, fmt.Errorf("read master key: %w", err)
	}
	encoded := strings.TrimSpace(string(raw))
	key, decErr := base64.RawStdEncoding.DecodeString(encoded)
	if decErr != nil || len(key) != 32 {
		return nil, fmt.Errorf("%w: unexpected format or length", errMasterKeyInvalid)
	}
	s.cachedKey = key
	return key, nil
}

func (s *Store) loadOrCreateMasterKeyLocked() ([]byte, error) {
	key, err := s.loadMasterKeyLocked()
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, errMasterKeyMissing) {
		return nil, err
	}

	// If an unreadable config.hg already exists before creating a fresh key, preserve a backup first.
	if raw, readErr := os.ReadFile(s.Path()); readErr == nil && len(raw) > 0 {
		_, _ = s.backupCorruptLocked(raw)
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
	s.cachedKey = key
	return key, nil
}

// writeFileAtomic writes data to a unique temporary sibling file, enforces perm, syncs to disk,
// and renames it into place, retrying briefly to tolerate transient antivirus/indexer locks on Windows.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create tmp %s: %w", filepath.Base(path), err)
	}
	tmp := f.Name()

	cleanup := func() {
		_ = os.Remove(tmp)
	}

	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		cleanup()
		return fmt.Errorf("chmod tmp %s: %w", filepath.Base(path), err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		cleanup()
		return fmt.Errorf("write tmp %s: %w", filepath.Base(path), err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanup()
		return fmt.Errorf("sync tmp %s: %w", filepath.Base(path), err)
	}
	if err := f.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close tmp %s: %w", filepath.Base(path), err)
	}

	var renameErr error
	for attempt := 0; attempt < 5; attempt++ {
		if renameErr = os.Rename(tmp, path); renameErr == nil {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	cleanup()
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

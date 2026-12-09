package keys

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	"github.com/euthyne-labs/euthyne/internal/fsutil"
	"github.com/zalando/go-keyring"
)

const (
	DeviceKeyName     = "device-key"
	CommitmentKeyName = "commitment-key"
)

var (
	ErrNotFound = errors.New("key not found")
	keyName     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
)

type KeyStore interface {
	Get(name string) ([]byte, error)
	Put(name string, secret []byte) error
}

type Keychain struct {
	Service string
}

func (k Keychain) Get(name string) ([]byte, error) {
	if err := validateName(name); err != nil {
		return nil, err
	}
	encoded, err := keyring.Get(k.Service, name)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, fmt.Errorf("keychain item %s/%s: %w", k.Service, name, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("read keychain item %s/%s: %w", k.Service, name, err)
	}
	secret, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode keychain item %s/%s: %w", k.Service, name, err)
	}
	return secret, nil
}

func (k Keychain) Put(name string, secret []byte) error {
	if err := validateName(name); err != nil {
		return err
	}
	if err := keyring.Set(k.Service, name, base64.StdEncoding.EncodeToString(secret)); err != nil {
		return fmt.Errorf("write keychain item %s/%s: %w", k.Service, name, err)
	}
	return nil
}

type FileStore struct {
	Dir string
}

func (f FileStore) Get(name string) ([]byte, error) {
	if err := validateName(name); err != nil {
		return nil, err
	}
	path := filepath.Join(f.Dir, name)
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("key file %s: %w", path, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("stat key file %s: %w", path, err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("key file %s has mode %v, want 0600", path, info.Mode().Perm())
	}
	secret, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key file %s: %w", path, err)
	}
	return secret, nil
}

func (f FileStore) Put(name string, secret []byte) error {
	if err := validateName(name); err != nil {
		return err
	}
	if err := fsutil.EnsurePrivateDir(f.Dir); err != nil {
		return fmt.Errorf("key dir: %w", err)
	}
	return fsutil.WriteFileAtomic(filepath.Join(f.Dir, name), secret, 0o600)
}

func validateName(name string) error {
	if !keyName.MatchString(name) {
		return fmt.Errorf("invalid key name %q", name)
	}
	return nil
}

package keys

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"

	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const commitmentKeySize = 32

type Device struct {
	Key           ed25519.PrivateKey
	CommitmentKey []byte
}

func (d Device) Fingerprint() string {
	return receipt.Fingerprint(d.Key.Public().(ed25519.PublicKey))
}

func LoadOrCreateDevice(store KeyStore, random io.Reader) (Device, error) {
	seed, err := loadOrCreateSecret(store, DeviceKeyName, ed25519.SeedSize, random)
	if err != nil {
		return Device{}, err
	}
	commitmentKey, err := loadOrCreateSecret(store, CommitmentKeyName, commitmentKeySize, random)
	if err != nil {
		return Device{}, err
	}
	return Device{Key: ed25519.NewKeyFromSeed(seed), CommitmentKey: commitmentKey}, nil
}

func ReplaceDeviceKey(store KeyStore, random io.Reader) (Device, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(random, seed); err != nil {
		return Device{}, fmt.Errorf("generate %s: %w", DeviceKeyName, err)
	}
	if err := store.Put(DeviceKeyName, seed); err != nil {
		return Device{}, fmt.Errorf("store %s: %w", DeviceKeyName, err)
	}
	return LoadOrCreateDevice(store, random)
}

func LoadDevice(store KeyStore) (Device, error) {
	seed, err := loadSecret(store, DeviceKeyName, ed25519.SeedSize)
	if err != nil {
		return Device{}, err
	}
	commitmentKey, err := loadSecret(store, CommitmentKeyName, commitmentKeySize)
	if err != nil {
		return Device{}, err
	}
	return Device{Key: ed25519.NewKeyFromSeed(seed), CommitmentKey: commitmentKey}, nil
}

func loadSecret(store KeyStore, name string, size int) ([]byte, error) {
	secret, err := store.Get(name)
	if err != nil {
		return nil, err
	}
	if len(secret) != size {
		return nil, fmt.Errorf("%s has %d bytes, want %d", name, len(secret), size)
	}
	return secret, nil
}

func loadOrCreateSecret(store KeyStore, name string, size int, random io.Reader) ([]byte, error) {
	secret, err := loadSecret(store, name, size)
	if err == nil || !errors.Is(err, ErrNotFound) {
		return secret, err
	}
	secret = make([]byte, size)
	if _, err := io.ReadFull(random, secret); err != nil {
		return nil, fmt.Errorf("generate %s: %w", name, err)
	}
	if err := store.Put(name, secret); err != nil {
		return nil, fmt.Errorf("store %s: %w", name, err)
	}
	return secret, nil
}

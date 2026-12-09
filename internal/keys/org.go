package keys

import (
	"crypto/ed25519"
	"errors"
	"io"
)

const OrgKeyName = "org-key"

func LoadOrgKey(store KeyStore) (ed25519.PrivateKey, error) {
	seed, err := loadSecret(store, OrgKeyName, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func LoadOrCreateOrgKey(store KeyStore, random io.Reader) (ed25519.PrivateKey, bool, error) {
	_, err := loadSecret(store, OrgKeyName, ed25519.SeedSize)
	created := errors.Is(err, ErrNotFound)
	if err != nil && !created {
		return nil, false, err
	}
	seed, err := loadOrCreateSecret(store, OrgKeyName, ed25519.SeedSize, random)
	if err != nil {
		return nil, false, err
	}
	return ed25519.NewKeyFromSeed(seed), created, nil
}

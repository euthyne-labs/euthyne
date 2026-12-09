package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/zalando/go-keyring"
)

func testStores(t *testing.T) map[string]KeyStore {
	t.Helper()
	keyring.MockInit()
	return map[string]KeyStore{
		"file":     FileStore{Dir: filepath.Join(t.TempDir(), "keys")},
		"keychain": Keychain{Service: "euthyne-test"},
	}
}

func TestKeyStores(t *testing.T) {
	for name, store := range testStores(t) {
		t.Run(name, func(t *testing.T) {
			if _, err := store.Get(DeviceKeyName); !errors.Is(err, ErrNotFound) {
				t.Fatalf("Get on empty store: err = %v, want ErrNotFound", err)
			}
			secret := []byte{0, 1, 2, 255}
			if err := store.Put(DeviceKeyName, secret); err != nil {
				t.Fatal(err)
			}
			got, err := store.Get(DeviceKeyName)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, secret) {
				t.Fatalf("Get = %x, want %x", got, secret)
			}
			if err := store.Put("../escape", secret); err == nil {
				t.Fatal("Put accepted a path-like name")
			}
		})
	}
}

func TestFileStorePermissions(t *testing.T) {
	store := FileStore{Dir: filepath.Join(t.TempDir(), "keys")}
	if err := store.Put(DeviceKeyName, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(store.Dir, DeviceKeyName)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %v, want 0600", info.Mode().Perm())
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(DeviceKeyName); err == nil {
		t.Fatal("Get accepted a world-readable key file")
	}
}

func TestLoadOrCreateDevice(t *testing.T) {
	store := FileStore{Dir: filepath.Join(t.TempDir(), "keys")}
	first, err := LoadOrCreateDevice(store, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadOrCreateDevice(store, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Key.Equal(second.Key) || !bytes.Equal(first.CommitmentKey, second.CommitmentKey) {
		t.Fatal("device keys changed between loads")
	}
	if len(first.CommitmentKey) != 32 {
		t.Fatalf("commitment key has %d bytes", len(first.CommitmentKey))
	}
	replaced, err := ReplaceDeviceKey(store, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadDevice(store)
	if err != nil || replaced.Key.Equal(first.Key) || !loaded.Key.Equal(replaced.Key) || !bytes.Equal(loaded.CommitmentKey, first.CommitmentKey) {
		t.Fatalf("replaced device key: same as before %v, persisted %v, commitment kept %v, %v",
			replaced.Key.Equal(first.Key), loaded.Key.Equal(replaced.Key), bytes.Equal(loaded.CommitmentKey, first.CommitmentKey), err)
	}
}

func TestSessionCertifiedByDevice(t *testing.T) {
	store := FileStore{Dir: filepath.Join(t.TempDir(), "keys")}
	device, err := LoadOrCreateDevice(store, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(1760000000000)
	s, err := NewSession(device, receipt.SessionClaims{Session: "sess-1", Org: "acme", Human: "github:42"}, now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ck, err := receipt.VerifyCert(s.Cert)
	if err != nil {
		t.Fatal(err)
	}
	if !ck.Device.Equal(device.Key.Public()) || !ck.Subkey.Equal(s.Key.Public()) {
		t.Fatal("certificate does not bind the session key to the device")
	}
	if !s.ValidAt(now.Add(time.Hour)) || s.ValidAt(now.Add(receipt.MaxSessionTTL+time.Second)) {
		t.Fatal("session validity window is wrong")
	}
	if s.Device != device.Fingerprint() {
		t.Fatalf("session device = %s", s.Device)
	}
	if ck.Cert.Org != "acme" || ck.Cert.Human != "github:42" || !s.Binds("acme", "github:42") || s.Binds("other", "github:42") {
		t.Fatal("session does not bind the trusted org and human")
	}
}

func TestSessionCache(t *testing.T) {
	cache := SessionCache{Dir: filepath.Join(t.TempDir(), "sessions")}
	if _, err := cache.Load("sess-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load on empty cache: err = %v", err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(1760000000000)
	s, err := NewSession(Device{Key: priv, CommitmentKey: make([]byte, 32)}, receipt.SessionClaims{Session: "sess-1", Org: "acme"}, now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.Save(s); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(cache.Dir, "sess-1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("session cache mode = %v", info.Mode().Perm())
	}
	got, err := cache.Load("sess-1")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Key.Equal(s.Key) || got.NotAfter != s.NotAfter || got.Device != s.Device || got.Org != "acme" {
		t.Fatal("session cache round trip lost data")
	}
	if err := cache.Delete("sess-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Load("sess-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load after Delete: err = %v", err)
	}
	if _, err := cache.Load("../x"); err == nil {
		t.Fatal("Load accepted a path-like session id")
	}
}

func TestSessionCacheNeverHoldsCommitmentKey(t *testing.T) {
	store := FileStore{Dir: filepath.Join(t.TempDir(), "keys")}
	device, err := LoadOrCreateDevice(store, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cache := SessionCache{Dir: filepath.Join(t.TempDir(), "sessions")}
	s, err := NewSession(device, receipt.SessionClaims{Session: "sess-1", Org: "acme"}, time.Now(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.Save(s); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(cache.Dir, "sess-1.json"))
	if err != nil {
		t.Fatal(err)
	}
	k := device.CommitmentKey
	for _, encoded := range [][]byte{k, []byte(base64.StdEncoding.EncodeToString(k)), []byte(base64.RawStdEncoding.EncodeToString(k)), []byte(hex.EncodeToString(k))} {
		if bytes.Contains(raw, encoded) {
			t.Fatal("the session cache holds the device commitment key")
		}
	}
}

func TestSweepExpiredSessions(t *testing.T) {
	cache := SessionCache{Dir: filepath.Join(t.TempDir(), "sessions")}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device := Device{Key: priv, CommitmentKey: make([]byte, 32)}
	for _, id := range []string{"old", "fresh"} {
		s, err := NewSession(device, receipt.SessionClaims{Session: id, Org: "acme"}, time.Now(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := cache.Save(s); err != nil {
			t.Fatal(err)
		}
	}
	stale := time.Now().Add(-receipt.MaxSessionTTL - time.Hour)
	if err := os.Chtimes(filepath.Join(cache.Dir, "old.json"), stale, stale); err != nil {
		t.Fatal(err)
	}
	leftover := filepath.Join(cache.Dir, ".crashed.json.tmp-1")
	if err := os.WriteFile(leftover, []byte("seed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(leftover, stale, stale); err != nil {
		t.Fatal(err)
	}
	if err := cache.SweepExpired(time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Load("old"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired session survived the sweep: %v", err)
	}
	if _, err := os.Stat(leftover); !os.IsNotExist(err) {
		t.Fatal("a crashed temp file survived the sweep")
	}
	if _, err := cache.Load("fresh"); err != nil {
		t.Fatalf("fresh session swept: %v", err)
	}
}

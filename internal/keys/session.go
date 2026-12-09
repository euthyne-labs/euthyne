package keys

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/euthyne-labs/euthyne/internal/fsutil"
	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

var sessionID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

const (
	EndedGrace     = 2 * time.Minute
	endedSuffix    = ".ended"
	enrolledSuffix = ".enrolled"
	decidedSuffix  = ".decided"
	cachedSuffix   = ".json"
)

type Session struct {
	ID              string
	Org             string
	Human           string
	Key             ed25519.PrivateKey
	Cert            dsse.Envelope
	NotAfter        time.Time
	Device          string
	SaltKey         []byte
	CommitmentKeyID string
}

func ValidateSessionID(id string) error {
	if !sessionID.MatchString(id) {
		return fmt.Errorf("session id must be 1-128 letters, digits, dot, underscore or hyphen (%d bytes, value withheld)", len(id))
	}
	return nil
}

func NewSession(device Device, claims receipt.SessionClaims, now time.Time, random io.Reader) (Session, error) {
	if err := ValidateSessionID(claims.Session); err != nil {
		return Session{}, err
	}
	pub, priv, err := ed25519.GenerateKey(random)
	if err != nil {
		return Session{}, fmt.Errorf("generate session key: %w", err)
	}
	notBefore := now.Truncate(time.Millisecond)
	notAfter := notBefore.Add(receipt.MaxSessionTTL)
	cert, err := receipt.Certify(device.Key, claims, pub, notBefore, notAfter)
	if err != nil {
		return Session{}, fmt.Errorf("certify session key: %w", err)
	}
	return Session{
		ID:              claims.Session,
		Org:             claims.Org,
		Human:           claims.Human,
		Key:             priv,
		Cert:            cert,
		NotAfter:        notAfter,
		Device:          device.Fingerprint(),
		SaltKey:         receipt.SessionCommitmentKey(device.CommitmentKey, claims.Session),
		CommitmentKeyID: receipt.CommitmentKeyID(device.CommitmentKey),
	}, nil
}

func (s Session) ValidAt(t time.Time) bool {
	return !t.After(s.NotAfter)
}

func (s Session) Binds(org, human string) bool {
	return s.Org == org && s.Human == human
}

type SessionCache struct {
	Dir string
}

type cachedSession struct {
	ID              string        `json:"id"`
	Org             string        `json:"org"`
	Human           string        `json:"human,omitempty"`
	Seed            []byte        `json:"seed"`
	Cert            dsse.Envelope `json:"cert"`
	NotAfter        int64         `json:"not_after"`
	Device          string        `json:"device"`
	SaltKey         []byte        `json:"salt_key"`
	CommitmentKeyID string        `json:"commitment_key_id"`
}

func (c SessionCache) path(id string) (string, error) {
	if err := ValidateSessionID(id); err != nil {
		return "", err
	}
	return filepath.Join(c.Dir, id+cachedSuffix), nil
}

func (c SessionCache) Load(id string) (Session, error) {
	path, err := c.path(id)
	if err != nil {
		return Session{}, err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Session{}, fmt.Errorf("session cache %s: %w", path, ErrNotFound)
	}
	if err != nil {
		return Session{}, fmt.Errorf("read session cache %s: %w", path, err)
	}
	var cs cachedSession
	if err := json.Unmarshal(raw, &cs); err != nil {
		return Session{}, fmt.Errorf("decode session cache %s: %w", path, err)
	}
	if len(cs.Seed) != ed25519.SeedSize || cs.ID != id || len(cs.SaltKey) != commitmentKeySize {
		return Session{}, fmt.Errorf("session cache %s is corrupt", path)
	}
	return Session{
		ID:              cs.ID,
		Org:             cs.Org,
		Human:           cs.Human,
		Key:             ed25519.NewKeyFromSeed(cs.Seed),
		Cert:            cs.Cert,
		NotAfter:        time.UnixMilli(cs.NotAfter),
		Device:          cs.Device,
		SaltKey:         cs.SaltKey,
		CommitmentKeyID: cs.CommitmentKeyID,
	}, nil
}

func (c SessionCache) Save(s Session) error {
	path, err := c.path(s.ID)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(cachedSession{
		ID:              s.ID,
		Org:             s.Org,
		Human:           s.Human,
		Seed:            s.Key.Seed(),
		Cert:            s.Cert,
		NotAfter:        s.NotAfter.UnixMilli(),
		Device:          s.Device,
		SaltKey:         s.SaltKey,
		CommitmentKeyID: s.CommitmentKeyID,
	})
	if err != nil {
		return fmt.Errorf("encode session cache: %w", err)
	}
	if err := fsutil.EnsurePrivateDir(c.Dir); err != nil {
		return fmt.Errorf("session cache dir: %w", err)
	}
	return fsutil.WriteFileAtomic(path, raw, 0o600)
}

func (c SessionCache) Delete(id string) error {
	path, err := c.path(id)
	if err != nil {
		return err
	}
	for _, p := range []string{path, strings.TrimSuffix(path, cachedSuffix) + endedSuffix, strings.TrimSuffix(path, cachedSuffix) + enrolledSuffix, strings.TrimSuffix(path, cachedSuffix) + decidedSuffix} {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("delete session cache %s: %w", p, err)
		}
	}
	return nil
}

func (c SessionCache) Exists(id string) bool {
	path, err := c.path(id)
	if err != nil {
		return false
	}
	_, err = os.Stat(path)
	return err == nil
}

func (c SessionCache) MarkEnrolled(id string) error {
	path, err := c.path(id)
	if err != nil {
		return err
	}
	marker := strings.TrimSuffix(path, cachedSuffix) + enrolledSuffix
	if _, err := os.Stat(marker); err == nil {
		return nil
	}
	if err := fsutil.WriteFileAtomic(marker, nil, 0o600); err != nil {
		return fmt.Errorf("mark session %s as in an enrolled repository: %w", id, err)
	}
	return nil
}

func (c SessionCache) Enrolled(id string) bool {
	path, err := c.path(id)
	if err != nil {
		return false
	}
	_, err = os.Stat(strings.TrimSuffix(path, cachedSuffix) + enrolledSuffix)
	return err == nil
}

func (c SessionCache) MarkDecided(id, useID string) error {
	path, err := c.path(id)
	if err != nil {
		return err
	}
	if useID == "" || strings.ContainsAny(useID, "\r\n") {
		return nil
	}
	if err := fsutil.EnsurePrivateDir(c.Dir); err != nil {
		return err
	}
	f, err := os.OpenFile(strings.TrimSuffix(path, cachedSuffix)+decidedSuffix, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("note decided tool call in session %s: %w", id, err)
	}
	if _, err := f.WriteString(useID + "\n"); err != nil {
		_ = f.Close()
		return fmt.Errorf("note decided tool call in session %s: %w", id, err)
	}
	return f.Close()
}

func (c SessionCache) Decided(id, useID string) bool {
	path, err := c.path(id)
	if err != nil || useID == "" {
		return false
	}
	raw, err := os.ReadFile(strings.TrimSuffix(path, cachedSuffix) + decidedSuffix)
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if line == useID {
			return true
		}
	}
	return false
}

func (c SessionCache) RecordsUsage(id string) bool {
	path, err := c.path(id)
	if err != nil {
		return false
	}
	if _, err := os.Stat(path); err != nil {
		return false
	}
	_, err = os.Stat(strings.TrimSuffix(path, cachedSuffix) + enrolledSuffix)
	return err == nil
}

func (c SessionCache) MarkEnded(id string) error {
	path, err := c.path(id)
	if err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(strings.TrimSuffix(path, cachedSuffix)+endedSuffix, nil, 0o600); err != nil {
		return fmt.Errorf("mark session %s ended: %w", id, err)
	}
	return nil
}

func (c SessionCache) Ended(id string) (time.Time, bool) {
	path, err := c.path(id)
	if err != nil {
		return time.Time{}, false
	}
	info, err := os.Stat(strings.TrimSuffix(path, cachedSuffix) + endedSuffix)
	if err != nil {
		return time.Time{}, false
	}
	return info.ModTime(), true
}

func (c SessionCache) Resume(id string) error {
	path, err := c.path(id)
	if err != nil {
		return err
	}
	if err := os.Remove(strings.TrimSuffix(path, cachedSuffix) + endedSuffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("resume session %s: %w", id, err)
	}
	return nil
}

func (c SessionCache) Live() ([]string, []string, error) {
	entries, err := os.ReadDir(c.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("list session cache: %w", err)
	}
	var live, ended []string
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), cachedSuffix)
		if !ok || ValidateSessionID(id) != nil {
			continue
		}
		if _, isEnded := c.Ended(id); isEnded {
			ended = append(ended, id)
		} else {
			live = append(live, id)
		}
	}
	return live, ended, nil
}

func (c SessionCache) SweepExpired(now time.Time) error {
	entries, err := os.ReadDir(c.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list session cache: %w", err)
	}
	for _, e := range entries {
		info, err := e.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("stat session cache entry: %w", err)
		}
		if id, ended := strings.CutSuffix(e.Name(), endedSuffix); ended && !info.IsDir() && now.After(info.ModTime().Add(EndedGrace)) {
			if err := c.Delete(id); err != nil {
				return err
			}
			continue
		}
		if info.IsDir() || !now.After(info.ModTime().Add(receipt.MaxSessionTTL)) {
			continue
		}
		if err := os.Remove(filepath.Join(c.Dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("sweep expired session cache: %w", err)
		}
	}
	return nil
}

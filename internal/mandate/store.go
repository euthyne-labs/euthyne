package mandate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/euthyne-labs/euthyne/internal/fsutil"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const (
	dirName   = "mandates"
	stateName = "state.json"
)

var (
	safeName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	recordName = regexp.MustCompile(`^v([0-9]{6})\.json$`)
)

type Store struct {
	Home string
}

type Record struct {
	Version    int              `json:"version"`
	ID         string           `json:"id"`
	Digest     string           `json:"digest"`
	Credential json.RawMessage  `json:"credential"`
	Cert       receipt.Envelope `json:"cert"`
	CreatedAt  int64            `json:"created_at"`
	LogIndex   *uint64          `json:"log_index,omitempty"`
	Rejected   string           `json:"rejected,omitempty"`
	Org        string           `json:"-"`
	Session    string           `json:"-"`
	Path       string           `json:"-"`
}

type state struct {
	Version int    `json:"version"`
	ID      string `json:"id"`
	Digest  string `json:"digest"`
	Issuer  string `json:"issuer"`
	ModeRaw string `json:"mode_raw,omitempty"`
	Content string `json:"content"`
	Stats   []Stat `json:"stats"`
}

type ResolveInput struct {
	Org       string
	Human     string
	Device    string
	Session   string
	Harness   string
	HookMode  string
	Paths     Paths
	Source    Source
	Key       ed25519.PrivateKey
	Cert      receipt.Envelope
	CommitKey []byte
	NotAfter  time.Time
	Now       time.Time
	Random    io.Reader
}

type Current struct {
	Subject Subject
	Ref     receipt.MandateRef
	Created bool
}

func (s Store) dir(org, session string) (string, error) {
	if !safeName.MatchString(org) || !safeName.MatchString(session) {
		return "", errors.New("org or session is not a safe mandate directory name")
	}
	return filepath.Join(s.Home, dirName, org, session), nil
}

func (s Store) Resolve(in ResolveInput) (Current, error) {
	dir, err := s.dir(in.Org, in.Session)
	if err != nil {
		return Current{}, err
	}
	st, exists, err := readState(filepath.Join(dir, stateName))
	if err != nil {
		return Current{}, err
	}
	issuer := DIDKey(in.Key.Public().(ed25519.PublicKey))
	src := in.source()
	stats := statPaths(src.Watched())
	modeChanged := in.HookMode != "" && in.HookMode != st.ModeRaw
	if exists && issuer == st.Issuer && !modeChanged && slices.Equal(stats, st.Stats) {
		return currentVersion(dir, st)
	}

	captured, err := src.Capture()
	if err != nil {
		return Current{}, err
	}
	previous := ""
	if exists {
		previous = st.ModeRaw
	}
	mode := sessionMode(in.HookMode, previous, captured.DefaultMode)
	subject := buildSubject(in, captured, mode)
	content, err := contentHash(subject)
	if err != nil {
		return Current{}, err
	}
	if exists && issuer == st.Issuer && content == st.Content {
		st.Stats = stats
		if err := writeState(filepath.Join(dir, stateName), st); err != nil {
			return Current{}, err
		}
		return currentVersion(dir, st)
	}

	subject.Version = 1
	if exists {
		subject.Version = st.Version + 1
		prev := st.Digest
		subject.Previous = &prev
	}
	id, err := receipt.NewULID("mdt_", in.Now, in.Random)
	if err != nil {
		return Current{}, err
	}
	cred := Credential{
		Context:           []string{ContextVC, ContextMandate},
		Type:              []string{"VerifiableCredential", CredentialType},
		ID:                IDPrefix + id,
		Issuer:            issuer,
		ValidFrom:         in.Now.UTC().Truncate(time.Second).Format(time.RFC3339),
		ValidUntil:        in.NotAfter.UTC().Truncate(time.Second).Format(time.RFC3339),
		CredentialSubject: subject,
	}
	prefix := src.Prefix()
	for _, read := range captured.Sources {
		salt := receipt.Salt(in.CommitKey, cred.ID, "settings_source:"+read.ID)
		sum := sha256.New()
		sum.Write(salt)
		sum.Write(read.Raw)
		cred.RelatedResource = append(cred.RelatedResource, RelatedResource{ID: prefix + read.ID, DigestSRI: "sha256-" + base64.StdEncoding.EncodeToString(sum.Sum(nil))})
	}
	signed, err := Sign(cred, in.Key, in.Now)
	if err != nil {
		return Current{}, fmt.Errorf("sign mandate: %w", err)
	}
	rec := Record{Version: subject.Version, ID: cred.ID, Digest: signed.Digest, Credential: signed.Raw, Cert: in.Cert, CreatedAt: in.Now.UnixMilli()}
	raw, err := json.Marshal(rec)
	if err != nil {
		return Current{}, fmt.Errorf("encode mandate record: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Current{}, fmt.Errorf("create mandate dir %s: %w", dir, err)
	}
	if err := fsutil.CreateExclusive(filepath.Join(dir, versionName(rec.Version)), raw, 0o600); err != nil {
		return Current{}, fmt.Errorf("save mandate version %d: %w", rec.Version, err)
	}
	next := state{Version: rec.Version, ID: rec.ID, Digest: rec.Digest, Issuer: issuer, ModeRaw: mode.Raw, Content: content, Stats: stats}
	if err := writeState(filepath.Join(dir, stateName), next); err != nil {
		return Current{}, err
	}
	return Current{Subject: subject, Ref: receipt.MandateRef{ID: rec.ID, Digest: rec.Digest, Version: rec.Version}, Created: true}, nil
}

func (in ResolveInput) source() Source {
	if in.Source != nil {
		return in.Source
	}
	return in.Paths
}

func (s Store) Current(org, session string) (Current, error) {
	dir, err := s.dir(org, session)
	if err != nil {
		return Current{}, err
	}
	st, exists, err := readState(filepath.Join(dir, stateName))
	if err != nil {
		return Current{}, err
	}
	if !exists {
		return Current{}, fmt.Errorf("no mandate recorded for session %s", session)
	}
	return currentVersion(dir, st)
}

func currentVersion(dir string, st state) (Current, error) {
	rec, err := readRecord(filepath.Join(dir, versionName(st.Version)))
	if err != nil {
		return Current{}, err
	}
	var c Credential
	if err := json.Unmarshal(rec.Credential, &c); err != nil {
		return Current{}, fmt.Errorf("decode mandate %s: %w", rec.ID, err)
	}
	return Current{Subject: c.CredentialSubject, Ref: receipt.MandateRef{ID: st.ID, Digest: st.Digest, Version: st.Version}}, nil
}

func sessionMode(hook, previous, configured string) Mode {
	mode := Mode{Raw: hook, Source: "hook"}
	switch {
	case hook != "":
	case previous != "":
		mode.Raw = previous
	case configured != "":
		mode = Mode{Raw: configured, Source: "settings"}
	default:
		mode.Source = "unknown"
	}
	mode.Normalized = NormalizeMode(mode.Raw)
	return mode
}

func PreviewSubject(c Captured, projectDir, hookMode string) Subject {
	return buildSubject(ResolveInput{Paths: Paths{ProjectDir: projectDir}}, c, sessionMode(hookMode, "", c.DefaultMode))
}

func buildSubject(in ResolveInput, c Captured, mode Mode) Subject {
	project := in.source().Project()
	dirs := []string{"."}
	for _, d := range c.AdditionalDirectories {
		if filepath.IsAbs(d) && project != "" && within(project, filepath.Clean(d)) {
			if rel, err := filepath.Rel(project, filepath.Clean(d)); err == nil {
				d = filepath.ToSlash(rel)
			}
		}
		if !slices.Contains(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	nonNil := func(s []string) []string {
		if s == nil {
			return []string{}
		}
		return s
	}
	servers := c.MCPServers
	if servers == nil {
		servers = []MCPServer{}
	}
	return Subject{
		ID:                 SessionPrefix + in.Session,
		AgentKind:          AgentAutomatic,
		Agent:              AgentID(in.Harness, in.Device, in.Human),
		Harness:            Harness{Name: in.Harness, Surface: "cli"},
		Principal:          Principal{Human: in.Human, Org: in.Org, Device: in.Device},
		PermissionMode:     mode,
		DefaultMode:        c.DefaultMode,
		DisableBypassMode:  c.DisableBypass,
		Rules:              Rules{Allow: nonNil(c.Allow), Ask: nonNil(c.Ask), Deny: nonNil(c.Deny), Verbatim: !c.Incomplete, Scoped: c.Scoped},
		Scope:              ScopeFor(c.Allow, c.Ask),
		MCPServers:         servers,
		WorkingDirectories: dirs,
		Sandbox:            c.Sandbox,
		Spend:              Spend{Merchants: []string{}, Categories: []string{}},
	}
}

func AgentID(harness, device, human string) string {
	sum := sha256.Sum256([]byte("euthyne/v1/agent\x00" + harness + "\x00" + device + "\x00" + human))
	var b [16]byte
	copy(b[:], sum[:16])
	return "agt_" + receipt.EncodeULIDBytes(b)
}

func contentHash(s Subject) (string, error) {
	s.Version, s.Previous = 0, nil
	raw, err := canonical(s)
	if err != nil {
		return "", fmt.Errorf("canonicalize mandate subject: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func versionName(v int) string {
	return fmt.Sprintf("v%06d.json", v)
}

func readState(path string) (state, bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return state{}, false, nil
	}
	if err != nil {
		return state{}, false, fmt.Errorf("read mandate state %s: %w", path, err)
	}
	var st state
	if err := json.Unmarshal(raw, &st); err != nil {
		return state{}, false, fmt.Errorf("decode mandate state %s: %w", path, err)
	}
	return st, true, nil
}

func writeState(path string, st state) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("encode mandate state: %w", err)
	}
	if err := fsutil.WriteFileAtomic(path, raw, 0o600); err != nil {
		return fmt.Errorf("save mandate state: %w", err)
	}
	return nil
}

func readRecord(path string) (Record, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Record{}, fmt.Errorf("read mandate record: %w", err)
	}
	var r Record
	if err := json.Unmarshal(raw, &r); err != nil {
		return Record{}, fmt.Errorf("decode mandate record %s: %w", path, err)
	}
	r.Path = path
	return r, nil
}

func (s Store) Session(org, session string) ([]Record, error) {
	dir, err := s.dir(org, session)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list mandates of %s: %w", session, err)
	}
	var out []Record
	for _, e := range entries {
		if !recordName.MatchString(e.Name()) {
			continue
		}
		r, err := readRecord(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		r.Org, r.Session = org, session
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b Record) int { return a.Version - b.Version })
	return out, nil
}

func (s Store) All() ([]Record, error) {
	root := filepath.Join(s.Home, dirName)
	orgs, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list mandates: %w", err)
	}
	var out []Record
	for _, o := range orgs {
		if !o.IsDir() || !safeName.MatchString(o.Name()) {
			continue
		}
		sessions, err := os.ReadDir(filepath.Join(root, o.Name()))
		if err != nil {
			return nil, fmt.Errorf("list mandates of %s: %w", o.Name(), err)
		}
		for _, sd := range sessions {
			if !sd.IsDir() || !safeName.MatchString(sd.Name()) {
				continue
			}
			recs, err := s.Session(o.Name(), sd.Name())
			if err != nil {
				return nil, err
			}
			out = append(out, recs...)
		}
	}
	return out, nil
}

func (s Store) Find(org, session, digest string) (Record, bool, error) {
	recs, err := s.Session(org, session)
	if err != nil {
		return Record{}, false, err
	}
	for _, r := range recs {
		if r.Digest == digest {
			return r, true, nil
		}
	}
	return Record{}, false, nil
}

func (s Store) Update(r Record) error {
	if r.Path == "" || !strings.HasPrefix(r.Path, filepath.Join(s.Home, dirName)+string(filepath.Separator)) {
		return errors.New("mandate record has no path in this store")
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("encode mandate record: %w", err)
	}
	if err := fsutil.WriteFileAtomic(r.Path, raw, 0o600); err != nil {
		return fmt.Errorf("save mandate record %s: %w", r.ID, err)
	}
	return nil
}

func (s Store) LatestSession() (string, string, error) {
	recs, err := s.All()
	if err != nil {
		return "", "", err
	}
	var best Record
	for _, r := range recs {
		if r.CreatedAt >= best.CreatedAt {
			best = r
		}
	}
	if best.ID == "" {
		return "", "", errors.New("no mandate recorded on this machine yet")
	}
	return best.Org, best.Session, nil
}

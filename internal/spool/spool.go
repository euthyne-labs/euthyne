package spool

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/fsutil"
	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

const (
	pendingDir  = "spool"
	sentDir     = "sent"
	rejectedDir = "rejected"
	bundleDir   = "bundles"
	stateFile   = ".state.json"
	lockFile    = ".lock"
	seqWidth    = 10
)

var safeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

type Spool struct {
	Home string
}

type State struct {
	Seq   uint64           `json:"seq"`
	Prev  string           `json:"prev,omitempty"`
	Model receipt.Model    `json:"model"`
	Head  string           `json:"head,omitempty"`
	Usage receipt.Counters `json:"usage"`

	Harness string `json:"harness,omitempty"`
}

var ErrNothingToAppend = errors.New("nothing to append")

type Entry struct {
	Org     string
	Session string
	Seq     uint64
	Path    string
}

func (s Spool) Append(org, session string, build func(State) (dsse.Envelope, State, error)) (entry Entry, err error) {
	if err := validateNames(org, session); err != nil {
		return Entry{}, err
	}
	dir := filepath.Join(s.Home, pendingDir, org, session)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Entry{}, fmt.Errorf("create spool dir %s: %w", dir, err)
	}
	unlock, err := lock(filepath.Join(dir, lockFile))
	if err != nil {
		return Entry{}, fmt.Errorf("lock session %s: %w", session, err)
	}
	defer func() {
		if uerr := unlock(); uerr != nil {
			err = errors.Join(err, fmt.Errorf("unlock session %s: %w", session, uerr))
		}
	}()

	state, err := readState(filepath.Join(dir, stateFile))
	if err != nil {
		return Entry{}, err
	}
	state, err = s.recover(org, session, state)
	if err != nil {
		return Entry{}, err
	}
	env, next, err := build(state)
	if err != nil {
		return Entry{}, err
	}
	if next.Seq != state.Seq+1 {
		return Entry{}, fmt.Errorf("builder returned seq %d after %d", next.Seq, state.Seq)
	}
	raw, err := receipt.MarshalEnvelope(env)
	if err != nil {
		return Entry{}, err
	}
	path := filepath.Join(dir, seqName(next.Seq))
	if err := fsutil.CreateExclusive(path, raw, 0o600); err != nil {
		return Entry{}, fmt.Errorf("spool receipt: %w", err)
	}
	stateRaw, err := json.Marshal(next)
	if err != nil {
		return Entry{}, fmt.Errorf("encode spool state: %w", err)
	}
	if err := fsutil.WriteFileAtomic(filepath.Join(dir, stateFile), stateRaw, 0o600); err != nil {
		return Entry{}, fmt.Errorf("save spool state: %w", err)
	}
	return Entry{Org: org, Session: session, Seq: next.Seq, Path: path}, nil
}

func (s Spool) Pending() ([]Entry, error) {
	return list(filepath.Join(s.Home, pendingDir))
}

func (s Spool) Sent() ([]Entry, error) {
	return list(filepath.Join(s.Home, sentDir))
}

type Sent struct {
	LogIndex uint64        `json:"log_index"`
	Envelope dsse.Envelope `json:"envelope"`
}

func (s Spool) MarkSent(e Entry, logIndex uint64) (Entry, error) {
	if err := validateNames(e.Org, e.Session); err != nil {
		return Entry{}, err
	}
	env, err := ReadEnvelope(e.Path)
	if err != nil {
		return Entry{}, err
	}
	raw, err := json.Marshal(Sent{LogIndex: logIndex, Envelope: env})
	if err != nil {
		return Entry{}, fmt.Errorf("encode sent record: %w", err)
	}
	dir := filepath.Join(s.Home, sentDir, e.Org, e.Session)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Entry{}, fmt.Errorf("create sent dir %s: %w", dir, err)
	}
	dest := filepath.Join(dir, seqName(e.Seq))
	if err := fsutil.WriteFileAtomic(dest, raw, 0o600); err != nil {
		return Entry{}, fmt.Errorf("save sent record: %w", err)
	}
	if err := os.Remove(e.Path); err != nil {
		return Entry{}, fmt.Errorf("clear spooled receipt %s: %w", e.Path, err)
	}
	e.Path = dest
	return e, nil
}

func ReadSent(path string) (Sent, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Sent{}, fmt.Errorf("read sent record: %w", err)
	}
	var sent Sent
	if err := json.Unmarshal(raw, &sent); err != nil {
		return Sent{}, fmt.Errorf("decode sent record %s: %w", path, err)
	}
	return sent, nil
}

type Rejected struct {
	Reason   string        `json:"reason"`
	Envelope dsse.Envelope `json:"envelope"`
}

func (s Spool) MarkRejected(e Entry, reason string) (Entry, error) {
	if err := validateNames(e.Org, e.Session); err != nil {
		return Entry{}, err
	}
	env, err := ReadEnvelope(e.Path)
	if err != nil {
		return Entry{}, err
	}
	raw, err := json.Marshal(Rejected{Reason: reason, Envelope: env})
	if err != nil {
		return Entry{}, fmt.Errorf("encode rejected record: %w", err)
	}
	dir := filepath.Join(s.Home, rejectedDir, e.Org, e.Session)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Entry{}, fmt.Errorf("create rejected dir %s: %w", dir, err)
	}
	dest := filepath.Join(dir, seqName(e.Seq))
	if err := fsutil.WriteFileAtomic(dest, raw, 0o600); err != nil {
		return Entry{}, fmt.Errorf("save rejected record: %w", err)
	}
	if err := os.Remove(e.Path); err != nil {
		return Entry{}, fmt.Errorf("clear spooled receipt %s: %w", e.Path, err)
	}
	e.Path = dest
	return e, nil
}

func (s Spool) Rejected() ([]Entry, error) {
	return list(filepath.Join(s.Home, rejectedDir))
}

func (s Spool) recover(org, session string, state State) (State, error) {
	latest, path, envelopeOf := state.Seq, "", ReadEnvelope
	for _, src := range []struct {
		root string
		read func(string) (dsse.Envelope, error)
	}{
		{pendingDir, ReadEnvelope},
		{sentDir, func(p string) (dsse.Envelope, error) {
			r, err := ReadSent(p)
			return r.Envelope, err
		}},
		{rejectedDir, func(p string) (dsse.Envelope, error) {
			r, err := readRejected(p)
			return r.Envelope, err
		}},
	} {
		dir := filepath.Join(s.Home, src.root, org, session)
		files, err := readDirNames(dir)
		if err != nil {
			return State{}, err
		}
		for _, name := range files {
			seq, ok := parseSeqName(name)
			if ok && seq > latest {
				latest, path, envelopeOf = seq, filepath.Join(dir, name), src.read
			}
		}
	}
	if path == "" {
		return state, nil
	}
	env, err := envelopeOf(path)
	if err != nil {
		return State{}, err
	}
	d, err := receipt.DigestOf(env)
	if err != nil {
		return State{}, err
	}
	state.Seq, state.Prev = latest, d.String()
	return state, nil
}

func readRejected(path string) (Rejected, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Rejected{}, fmt.Errorf("read rejected record: %w", err)
	}
	var r Rejected
	if err := json.Unmarshal(raw, &r); err != nil {
		return Rejected{}, fmt.Errorf("decode rejected record %s: %w", path, err)
	}
	return r, nil
}

func (s Spool) BundlePath(receiptID string) (string, error) {
	if err := receipt.ValidateID(receiptID); err != nil {
		return "", err
	}
	return filepath.Join(s.Home, bundleDir, receiptID+".json"), nil
}

func (s Spool) HasBundle(receiptID string) (bool, error) {
	path, err := s.BundlePath(receiptID)
	if err != nil {
		return false, err
	}
	_, err = os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("stat bundle %s: %w", path, err)
	}
	return true, nil
}

func (s Spool) WriteBundle(receiptID string, raw []byte) (string, error) {
	path, err := s.BundlePath(receiptID)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", fmt.Errorf("create bundle dir: %w", err)
	}
	if err := fsutil.WriteFileAtomic(path, raw, 0o600); err != nil {
		return "", fmt.Errorf("save bundle: %w", err)
	}
	return path, nil
}

func ReadEnvelope(path string) (dsse.Envelope, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return dsse.Envelope{}, fmt.Errorf("read spooled receipt: %w", err)
	}
	var env dsse.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return dsse.Envelope{}, fmt.Errorf("decode spooled receipt %s: %w", path, err)
	}
	return env, nil
}

func readState(path string) (State, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, fmt.Errorf("read spool state %s: %w", path, err)
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return State{}, fmt.Errorf("decode spool state %s: %w", path, err)
	}
	return st, nil
}

func list(root string) ([]Entry, error) {
	var entries []Entry
	orgs, err := readDirNames(root)
	if err != nil {
		return nil, err
	}
	for _, org := range orgs {
		sessions, err := readDirNames(filepath.Join(root, org))
		if err != nil {
			return nil, err
		}
		for _, session := range sessions {
			dir := filepath.Join(root, org, session)
			files, err := readDirNames(dir)
			if err != nil {
				return nil, err
			}
			for _, name := range files {
				seq, ok := parseSeqName(name)
				if !ok {
					continue
				}
				entries = append(entries, Entry{Org: org, Session: session, Seq: seq, Path: filepath.Join(dir, name)})
			}
		}
	}
	return entries, nil
}

func readDirNames(dir string) ([]string, error) {
	des, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", dir, err)
	}
	names := make([]string, 0, len(des))
	for _, de := range des {
		if strings.HasPrefix(de.Name(), ".") {
			continue
		}
		names = append(names, de.Name())
	}
	slices.Sort(names)
	return names, nil
}

func seqName(seq uint64) string {
	return fmt.Sprintf("%0*d.json", seqWidth, seq)
}

func parseSeqName(name string) (uint64, bool) {
	digits, ok := strings.CutSuffix(name, ".json")
	if !ok || len(digits) != seqWidth {
		return 0, false
	}
	seq, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		return 0, false
	}
	return seq, true
}

func validateNames(org, session string) error {
	if !safeName.MatchString(org) {
		return errors.New("org is not a safe spool directory name")
	}
	if !safeName.MatchString(session) {
		return errors.New("session id is not a safe spool directory name")
	}
	return nil
}

package capture

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/otel"
	"github.com/euthyne-labs/euthyne/internal/policy"
	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/euthyne-labs/euthyne/internal/spool"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

const (
	gitTimeout        = 5 * time.Second
	eventUsageSummary = "UsageSummary"
)

var (
	ErrNoConsent      = errors.New("recording was not accepted on this device for this org: run euthyne init")
	ErrNotEnrolled    = errors.New("this session is outside every enrolled repository")
	ErrFromCursor     = errors.New("a Claude Code hook ran inside Cursor, which euthyne hook cursor records")
	ErrFromCopilot    = errors.New("a Claude Code hook ran inside Copilot CLI, which euthyne hook copilot records")
	ErrFromGrok       = errors.New("a Claude Code hook ran inside Grok Build, which euthyne hook grok-build records")
	ErrCursorFromGrok = errors.New("a Cursor hook ran inside Grok Build, which euthyne hook grok-build records")
)

type Config struct {
	Home             string
	Keys             keys.KeyStore
	Trusted          config.Config
	Harness          string
	Claude           mandate.Paths
	Codex            mandate.CodexPaths
	Cursor           mandate.CursorPaths
	Gemini           mandate.GeminiPaths
	Grok             mandate.GrokPaths
	Copilot          mandate.CopilotPaths
	Event            string
	OpenCode         mandate.OpenCodePaths
	Antigravity      AntigravityPaths
	Hermes           HermesPaths
	ProjectDir       string
	HookDir          string
	Protect          policy.Protection
	HookMissing      bool
	OwnerHookMissing func(harness string) bool
	Now              func() time.Time
	Random           io.Reader
}

type Recorded struct {
	Pre       bool
	Decision  *policy.Decision
	ID        string
	Digest    receipt.Digest
	Seq       uint64
	Path      string
	Session   string
	Malformed string
}

func (cfg Config) defersTo(owner string, pre bool) bool {
	if !cfg.Trusted.AgentAccepted(owner) {
		return false
	}
	return !pre || cfg.OwnerHookMissing == nil || !cfg.OwnerHookMissing(owner)
}

func (cfg Config) sessions() keys.SessionCache {
	return keys.SessionCache{Dir: filepath.Join(cfg.Home, "sessions")}
}

func (cfg Config) usage() otel.Store {
	return otel.Store{Dir: filepath.Join(cfg.Home, "usage")}
}

func (cfg Config) mandates() mandate.Store {
	return mandate.Store{Home: cfg.Home}
}

func (cfg Config) covers(ctx context.Context, root string) (config.Repo, bool) {
	if r, ok := cfg.Trusted.RepoFor(root); ok || len(cfg.Trusted.RemotePatterns) == 0 {
		return r, ok
	}
	return cfg.Trusted.Covers(root, originRemote(ctx, root))
}

func (cfg Config) dirCovered(ctx context.Context, dir string) bool {
	if dir == "" || !filepath.IsAbs(dir) {
		return false
	}
	state, inRepo, err := readRepo(ctx, dir)
	if err != nil || !inRepo {
		return false
	}
	_, ok := cfg.covers(ctx, state.Root)
	return ok
}

func Record(ctx context.Context, cfg Config, raw []byte) (Recorded, error) {
	if err := cfg.Trusted.Validate(); err != nil {
		return Recorded{}, fmt.Errorf("trusted config: %w", err)
	}
	if !cfg.Trusted.Consented() {
		return Recorded{}, ErrNoConsent
	}
	rec, err := recordHook(ctx, cfg, raw)
	var bad *MalformedError
	if !errors.As(err, &bad) {
		return rec, err
	}
	reduced, rerr := recordMalformed(ctx, cfg, raw)
	if errors.Is(rerr, ErrNotEnrolled) {
		return Recorded{}, rerr
	}
	if rerr != nil {
		return Recorded{}, errors.Join(err, rerr)
	}
	reduced.Malformed = bad.Reason
	return reduced, nil
}

func recordHook(ctx context.Context, cfg Config, raw []byte) (Recorded, error) {
	if len(raw) > MaxPayloadBytes {
		return Recorded{}, malformed("hook payload exceeds %d bytes", MaxPayloadBytes)
	}
	a, err := adapterFor(cfg.Harness)
	if err != nil {
		return Recorded{}, err
	}
	ev, err := a.decode(cfg, raw)
	if err != nil {
		return Recorded{}, err
	}
	now := cfg.Now()

	cache := cfg.sessions()
	if err := cache.SweepExpired(now); err != nil {
		return Recorded{}, err
	}
	gitCtx, cancel := context.WithTimeout(ctx, gitTimeout)
	defer cancel()
	state, inRepo, err := readRepo(gitCtx, ev.cwd)
	if err != nil {
		return Recorded{}, err
	}
	enrolled, isEnrolled := config.Repo{}, false
	if inRepo {
		enrolled, isEnrolled = cfg.covers(gitCtx, state.Root)
	}
	if !isEnrolled && (inRepo || !cache.Enrolled(ev.session)) {
		if ev.pre && ev.tool != nil {
			return outsideDecision(cfg, a, ev, inRepo, state.Root, cache.Enrolled(ev.session), now), ErrNotEnrolled
		}
		return Recorded{}, ErrNotEnrolled
	}
	session, err := loadSession(cfg, cache, ev.session, now)
	if err != nil {
		return Recorded{}, err
	}
	if !ev.ends {
		if err := cache.Resume(ev.session); err != nil {
			return Recorded{}, err
		}
	}

	var files []receipt.File
	if isEnrolled {
		if err := state.validate(); err != nil {
			return Recorded{}, err
		}
		files, err = touchedFiles(ev.paths, ev.cwd, state)
		if err != nil {
			return Recorded{}, err
		}
	}
	if isEnrolled {
		if err := cache.MarkEnrolled(ev.session); err != nil {
			return Recorded{}, err
		}
	}
	project := projectDir(cfg.ProjectDir, inRepo, state.Root, ev.cwd)
	settings := a.settings(cfg, ev, project)
	checks := checkInputs(cfg, a, ev, project)
	harness := a.harness()

	rec := Recorded{Pre: ev.pre}
	pol := loadPolicy(cfg.Home, session.Org, cfg.Keys, ev.tool != nil, now)
	if ev.pre && !pol.cached {
		return Recorded{}, ErrNoPolicy
	}
	var decision *receipt.Decision
	var replay *Replay
	if ev.tool != nil && pol.cached {
		in := policyInput(cfg, ev, policyChecks(cfg, a, ev, project), session.Human)
		d := pol.decide(in)
		rec.Decision, decision = &d, receiptDecision(d)
		if replay, err = newReplay(in, ev.cwd, project); err != nil {
			return Recorded{}, err
		}
	}
	notes := gapNotes(cfg, harness, ev, pol, cache)
	entry, err := spool.Spool{Home: cfg.Home}.Append(session.Org, ev.session, func(st spool.State) (dsse.Envelope, spool.State, error) {
		id, err := receipt.NewID(now, cfg.Random)
		if err != nil {
			return dsse.Envelope{}, spool.State{}, err
		}
		model, err := ev.model(cfg, st.Model)
		if err != nil {
			return dsse.Envelope{}, spool.State{}, err
		}
		subjects, err := commitments(session.SaltKey, id, raw, ev.content, ev.web)
		if err != nil {
			return dsse.Envelope{}, spool.State{}, err
		}
		if replay != nil {
			replay.Receipt, replay.Session = id, ev.session
			subjects = append(subjects, replay.subjects(session.SaltKey)...)
		}
		current, err := cfg.mandates().Resolve(mandate.ResolveInput{
			Org: session.Org, Human: session.Human, Device: session.Device, Session: ev.session, Harness: harness,
			HookMode: ev.mode, Source: settings, Key: session.Key, Cert: session.Cert, CommitKey: session.SaltKey,
			NotAfter: session.NotAfter, Now: now, Random: cfg.Random,
		})
		if err != nil {
			return dsse.Envelope{}, spool.State{}, fmt.Errorf("mandate: %w", err)
		}
		result := evaluate(&current.Subject, checks, ev.partial)
		action := receipt.Action{
			ID:             id,
			Time:           now.UnixMilli(),
			OccurredAt:     rfc3339(now),
			Notes:          notes,
			Org:            session.Org,
			Device:         session.Device,
			Human:          session.Human,
			Harness:        receipt.Harness{Name: harness},
			Model:          model,
			Agent:          ev.agent,
			Session:        receipt.Session{ID: ev.session, Seq: st.Seq + 1, Prev: st.Prev, Cert: session.Cert},
			Event:          ev.native,
			EventType:      ev.eventType,
			Web:            ev.web.web,
			PermissionMode: permissionMode(ev.mode, current.Subject),
			Mandate:        &current.Ref,
			Check:          &receipt.Check{Result: result.Result, Rule: result.Rule, Source: result.Source, Reason: result.Reason},
			Policy:         pol.ref(),
			Decision:       decision,
			Files:          files,
			SaltKey:        receipt.SaltKey{ID: session.CommitmentKeyID, Epoch: receipt.CommitmentEpoch},
		}
		if ev.tool != nil {
			tool := *ev.tool
			if tool.DurationMS != nil {
				tool.StartedAt = rfc3339(now.Add(-time.Duration(*tool.DurationMS) * time.Millisecond))
			}
			action.Tool = &tool
		}
		usage, total, err := usageSince(a, cfg, ev, st.Usage)
		if err != nil {
			return dsse.Envelope{}, spool.State{}, err
		}
		action.Usage = usage
		head := st.Head
		if isEnrolled {
			action.Repo = &receipt.Repo{Remote: enrolled.Remote, Branch: state.Branch, Head: state.Head}
			if st.Head != "" && state.Head != "" && state.Head != st.Head {
				action.Commit = state.Head
			}
			head = state.Head
		}
		env, digest, err := sign(session, subjects, action)
		if err != nil {
			return dsse.Envelope{}, spool.State{}, err
		}
		rec.ID, rec.Digest, rec.Session = id, digest, ev.session
		return env, spool.State{Seq: st.Seq + 1, Prev: digest.String(), Model: model, Head: head, Usage: total, Harness: stateHarness(harness)}, nil
	})
	if err != nil {
		return Recorded{Pre: rec.Pre, Decision: rec.Decision}, err
	}
	rec.Seq, rec.Path = entry.Seq, entry.Path
	if replay != nil {
		if err := replay.save(cfg.Home); err != nil {
			return rec, err
		}
		if ev.pre && ev.tool.UseID != "" {
			if err := cache.MarkDecided(ev.session, ev.tool.UseID); err != nil {
				return rec, err
			}
		}
	}

	if ev.ends {
		if a.lateUsage(cfg) {
			err = cache.MarkEnded(ev.session)
		} else {
			err = cache.Delete(ev.session)
		}
		if err != nil {
			return rec, err
		}
	}
	return rec, nil
}

func RecordUsage(cfg Config, sessionID string) (Recorded, bool, error) {
	if err := cfg.Trusted.Validate(); err != nil {
		return Recorded{}, false, fmt.Errorf("trusted config: %w", err)
	}
	if !cfg.Trusted.Consented() {
		return Recorded{}, false, ErrNoConsent
	}
	session, err := cfg.sessions().Load(sessionID)
	if errors.Is(err, keys.ErrNotFound) {
		return Recorded{}, false, nil
	}
	if err != nil {
		return Recorded{}, false, err
	}
	now := cfg.Now()
	if !session.ValidAt(now) || !session.Binds(cfg.Trusted.Org, cfg.Trusted.Human) || session.Device != cfg.Trusted.Device {
		return Recorded{}, false, nil
	}
	certDigest, err := receipt.DigestOf(session.Cert)
	if err != nil {
		return Recorded{}, false, err
	}
	var rec Recorded
	entry, err := spool.Spool{Home: cfg.Home}.Append(session.Org, sessionID, func(st spool.State) (dsse.Envelope, spool.State, error) {
		usage, total, err := usageSince(claudeAdapter{}, cfg, event{session: sessionID}, st.Usage)
		if err != nil {
			return dsse.Envelope{}, spool.State{}, err
		}
		if usage == nil {
			return dsse.Envelope{}, spool.State{}, spool.ErrNothingToAppend
		}
		current, err := cfg.mandates().Current(session.Org, sessionID)
		if err != nil {
			return dsse.Envelope{}, spool.State{}, fmt.Errorf("mandate: %w", err)
		}
		id, err := receipt.NewID(now, cfg.Random)
		if err != nil {
			return dsse.Envelope{}, spool.State{}, err
		}
		model := st.Model
		if model.ID == "" {
			model = receipt.Model{ID: "unknown", Source: receipt.ModelSourceUnknown}
		}
		action := receipt.Action{
			ID:             id,
			Time:           now.UnixMilli(),
			OccurredAt:     rfc3339(now),
			Org:            session.Org,
			Device:         session.Device,
			Human:          session.Human,
			Harness:        receipt.Harness{Name: harnessOfState(st)},
			Model:          model,
			Session:        receipt.Session{ID: sessionID, Seq: st.Seq + 1, Prev: st.Prev, Cert: session.Cert},
			Event:          eventUsageSummary,
			EventType:      eventTypes[eventUsageSummary],
			PermissionMode: permissionMode("", current.Subject),
			Mandate:        &current.Ref,
			Check:          &receipt.Check{Result: mandate.ResultUnknown, Source: mandate.SourceNone, Reason: mandate.ReasonNoAction},
			Usage:          usage,
			SaltKey:        receipt.SaltKey{ID: session.CommitmentKeyID, Epoch: receipt.CommitmentEpoch},
		}
		subjects := []receipt.Subject{{Name: "session_cert", Digest: map[string]string{"sha256": certDigest.String()}}}
		env, digest, err := sign(session, subjects, action)
		if err != nil {
			return dsse.Envelope{}, spool.State{}, err
		}
		rec = Recorded{ID: id, Digest: digest}
		return env, spool.State{Seq: st.Seq + 1, Prev: digest.String(), Model: st.Model, Head: st.Head, Usage: total, Harness: st.Harness}, nil
	})
	if errors.Is(err, spool.ErrNothingToAppend) {
		return Recorded{}, false, nil
	}
	if err != nil {
		return Recorded{}, false, err
	}
	rec.Seq, rec.Path = entry.Seq, entry.Path
	return rec, true, nil
}

func sign(session keys.Session, subjects []receipt.Subject, action receipt.Action) (dsse.Envelope, receipt.Digest, error) {
	payload, err := receipt.NewStatement(subjects, action).Marshal()
	if err != nil {
		return dsse.Envelope{}, receipt.Digest{}, err
	}
	env, err := receipt.Sign(session.Key, receipt.PayloadType, payload)
	if err != nil {
		return dsse.Envelope{}, receipt.Digest{}, err
	}
	digest, err := receipt.DigestOf(env)
	if err != nil {
		return dsse.Envelope{}, receipt.Digest{}, err
	}
	return env, digest, nil
}

func usageSince(a adapter, cfg Config, ev event, reported receipt.Counters) (*receipt.Usage, receipt.Counters, error) {
	total, models, source, err := a.usage(cfg, ev)
	if err != nil {
		return nil, reported, err
	}
	delta := total.Since(reported)
	if delta.IsZero() {
		return nil, reported, nil
	}
	return receipt.NewUsage(delta, total, models, source), total, nil
}

func stateHarness(harness string) string {
	if harness == harnessClaudeCode {
		return ""
	}
	return harness
}

func harnessOfState(st spool.State) string {
	if st.Harness == "" {
		return harnessClaudeCode
	}
	return st.Harness
}

func permissionMode(hookMode string, s mandate.Subject) *receipt.PermissionMode {
	raw := hookMode
	if raw == "" {
		raw = s.PermissionMode.Raw
	}
	return &receipt.PermissionMode{Raw: raw, Normalized: mandate.NormalizeMode(raw)}
}

func projectDir(fromEnv string, inRepo bool, root, cwd string) string {
	switch {
	case fromEnv != "" && filepath.IsAbs(fromEnv):
		return filepath.Clean(fromEnv)
	case inRepo:
		return root
	}
	return cwd
}

func checkInputs(cfg Config, a adapter, ev event, project string) []mandate.ActionInput {
	home, userDir := a.checkDirs(cfg)
	checks := make([]mandate.ActionInput, len(ev.checks))
	for i, in := range ev.checks {
		in.Cwd, in.ProjectDir, in.Home, in.UserDir = ev.cwd, project, home, userDir
		checks[i] = in
	}
	return checks
}

func policyChecks(cfg Config, a adapter, ev event, project string) []mandate.ActionInput {
	if ev.policy == nil {
		return checkInputs(cfg, a, ev, project)
	}
	home, userDir := a.checkDirs(cfg)
	checks := make([]mandate.ActionInput, len(ev.policy))
	for i, in := range ev.policy {
		if in.Cwd == "" {
			in.Cwd = ev.cwd
		}
		in.ProjectDir, in.Home, in.UserDir = project, home, userDir
		checks[i] = in
	}
	return checks
}

func outsideDecision(cfg Config, a adapter, ev event, inRepo bool, root string, enrolledSession bool, now time.Time) Recorded {
	pol := loadPolicy(cfg.Home, cfg.Trusted.Org, cfg.Keys, true, now)
	if !pol.covers(enrolledSession) {
		return Recorded{}
	}
	checks := policyChecks(cfg, a, ev, projectDir(cfg.ProjectDir, inRepo, root, ev.cwd))
	d := pol.decide(policyInput(cfg, ev, checks, cfg.Trusted.Human))
	return Recorded{Pre: true, Decision: &d}
}

func loadSession(cfg Config, cache keys.SessionCache, id string, now time.Time) (keys.Session, error) {
	s, err := cache.Load(id)
	if err == nil && s.ValidAt(now) && s.Binds(cfg.Trusted.Org, cfg.Trusted.Human) && s.Device == cfg.Trusted.Device {
		return s, nil
	}
	if err != nil && !errors.Is(err, keys.ErrNotFound) {
		return keys.Session{}, err
	}
	if cfg.Trusted.Device == "" {
		return keys.Session{}, errors.New("this device is not enrolled: run euthyne init")
	}
	device, err := keys.LoadDevice(cfg.Keys)
	if err != nil {
		return keys.Session{}, fmt.Errorf("load device key: %w", err)
	}
	if device.Fingerprint() != cfg.Trusted.Device {
		return keys.Session{}, fmt.Errorf("device key %s is not the enrolled device %s: run euthyne init again", device.Fingerprint(), cfg.Trusted.Device)
	}
	claims := receipt.SessionClaims{Session: id, Org: cfg.Trusted.Org, Human: cfg.Trusted.Human}
	s, err = keys.NewSession(device, claims, now, cfg.Random)
	if err != nil {
		return keys.Session{}, err
	}
	if err := cache.Save(s); err != nil {
		return keys.Session{}, err
	}
	return s, nil
}

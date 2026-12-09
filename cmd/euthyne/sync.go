package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/euthyne-labs/euthyne/internal/apiclient"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/fsutil"
	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/euthyne-labs/euthyne/internal/spool"
	"github.com/euthyne-labs/euthyne/internal/verify"
	"github.com/euthyne-labs/euthyne/internal/witness"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	"github.com/spf13/cobra"
	"github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/mod/sumdb/note"
)

const (
	bundlePoll       = 200 * time.Millisecond
	deviceTokenName  = "device-token"
	seenCheckpoints  = "checkpoints.json"
	rejectedExitCode = 1
)

type syncState struct {
	LastAttemptAt string `json:"last_attempt_at,omitempty"`
	LastSuccessAt string `json:"last_success_at,omitempty"`
	LastError     string `json:"last_error,omitempty"`
}

const (
	syncStateName = "sync.json"
	maxSyncPasses = 5
)

func readSyncState(home string) syncState {
	var s syncState
	if raw, err := os.ReadFile(filepath.Join(home, syncStateName)); err == nil {
		_ = json.Unmarshal(raw, &s)
	}
	return s
}

func recordSync(home string, runErr error) error {
	s := readSyncState(home)
	now := time.Now().UTC().Format(time.RFC3339)
	s.LastAttemptAt = now
	failed := filepath.Join(home, syncFailedName)
	if runErr == nil {
		s.LastSuccessAt, s.LastError = now, ""
		if err := os.Remove(failed); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("clear sync failure marker: %w", err)
		}
	} else {
		s.LastError = runErr.Error()
		if err := fsutil.WriteFileAtomic(failed, []byte(now+"\n"), 0o600); err != nil {
			return fmt.Errorf("mark sync failure: %w", err)
		}
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("encode sync state: %w", err)
	}
	return fsutil.WriteFileAtomic(filepath.Join(home, syncStateName), raw, 0o600)
}

func newSyncCmd(g *globals) *cobra.Command {
	var server string
	var wait time.Duration
	var detached bool
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Upload spooled receipts and fetch their log proofs",
		Long:  "Uploads every spooled receipt of this device, checks each new log checkpoint for consistency with the ones seen before, then saves each receipt's verified bundle for euthyne verify. Receipts the server rejects move to rejected/ with the reason.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := g.stateDir()
			if err != nil {
				return err
			}
			cfg, err := config.Load(home)
			if err != nil {
				return err
			}
			if cfg.Device == "" {
				return errors.New("this device is not enrolled: run euthyne init")
			}
			unlock, free, err := fsutil.TryLock(filepath.Join(home, syncLockName))
			if err != nil {
				return err
			}
			if !free {
				if !detached {
					newUI(cmd.OutOrStdout()).warn("Another euthyne sync is running")
				}
				return nil
			}
			defer func() { _ = unlock() }()
			out := cmd.OutOrStdout()
			if detached {
				f, err := os.OpenFile(filepath.Join(home, "sync.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
				if err != nil {
					return err
				}
				defer f.Close()
				out = f
			}
			var runErr error
			for range maxSyncPasses {
				if runErr = g.syncOnce(cmd, home, cfg, server, wait, newUI(out)); runErr != nil {
					break
				}
				pending, err := spool.Spool{Home: home}.Pending()
				if err != nil || len(pending) == 0 {
					runErr = err
					break
				}
			}
			if err := recordSync(home, runErr); err != nil {
				return errors.Join(runErr, err)
			}
			if detached && runErr != nil {
				_, _ = fmt.Fprintf(out, "%s sync failed: %v\n", time.Now().UTC().Format(time.RFC3339), runErr)
				return nil
			}
			return runErr
		},
	}
	cmd.Flags().StringVar(&server, "server", "", "Euthyne API base URL (env EUTHYNE_SERVER, default the server this device enrolled with)")
	cmd.Flags().DurationVar(&wait, "wait", 30*time.Second, "how long to wait for checkpoints covering new receipts")
	cmd.Flags().BoolVar(&detached, "detach", false, "run quietly in the background, logging to sync.log (used by hooks)")
	_ = cmd.Flags().MarkHidden("detach")
	return cmd
}

func (g *globals) syncOnce(cmd *cobra.Command, home string, cfg config.Config, server string, wait time.Duration, u ui) error {
	if err := (keys.SessionCache{Dir: filepath.Join(home, "sessions")}).SweepExpired(time.Now()); err != nil {
		return err
	}
	server = resolveServer(server, cfg)
	if err := config.CheckServer(server); err != nil {
		return err
	}
	trusted, err := g.trustedLogKey(u)
	if err != nil {
		return err
	}
	store, err := g.keyStore()
	if err != nil {
		return err
	}
	token, err := store.Get(deviceTokenName)
	if err != nil {
		return fmt.Errorf("device token: %w", err)
	}
	s := syncer{
		ctx:      cmd.Context(),
		ui:       u,
		spool:    spool.Spool{Home: home},
		mandates: mandate.Store{Home: home},
		client:   apiclient.Client{BaseURL: server, HTTP: httpClient(), DeviceToken: string(token)},
		witness:  witness.Store{Path: filepath.Join(home, seenCheckpoints)},
		device:   cfg.Device,
		logKey:   trusted.verifier,
		vkey:     trusted.vkey,
		server:   server,
	}
	if changed, err := refreshPolicy(s.ctx, s.client, store, home, cfg.Org, time.Now(), false); err != nil {
		u.warn("Org policy not refreshed: %v", err)
	} else if changed {
		u.ok("Org policy refreshed")
	}
	return s.run(wait)
}

func resolveServer(flagValue string, cfg config.Config) string {
	switch {
	case flagValue != "":
		return flagValue
	case os.Getenv("EUTHYNE_SERVER") != "":
		return os.Getenv("EUTHYNE_SERVER")
	case cfg.Server != "":
		return cfg.Server
	}
	return defaultServer
}

func httpClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second}
}

type syncer struct {
	ctx      context.Context
	ui       ui
	spool    spool.Spool
	mandates mandate.Store
	client   apiclient.Client
	witness  witness.Store
	device   string
	logKey   note.Verifier
	vkey     string
	server   string
}

type awaiting struct {
	id       string
	logIndex uint64
	envelope dsse.Envelope
	org      string
	session  string
	mandate  *receipt.MandateRef
}

func (s syncer) run(wait time.Duration) error {
	advertised, err := s.client.LogKey(s.ctx)
	if err != nil {
		return err
	}
	if advertised != s.vkey {
		return fmt.Errorf("the server signs its log with a key other than the trusted %s: refusing to sync", s.logKey.Name())
	}
	uploaded, rejected, mandates, err := s.upload()
	if err != nil {
		return err
	}
	todo, err := s.missingBundles()
	if err != nil {
		return err
	}
	if uploaded == 0 && rejected == 0 && mandates == 0 && len(todo) == 0 {
		s.ui.ok("Nothing to sync")
		return nil
	}
	if mandates > 0 {
		s.ui.ok("Logged %d %s before the receipts citing %s", mandates, plural(mandates, "mandate", "mandates"), plural(mandates, "it", "them"))
	}
	if uploaded > 0 {
		s.ui.ok("Uploaded %d %s to %s", uploaded, plural(uploaded, "receipt", "receipts"), s.server)
	}
	if len(todo) > 0 {
		cp, err := s.client.Checkpoint(s.ctx)
		if err != nil {
			return err
		}
		if err := s.witnessCheckpoint(cp); err != nil {
			return err
		}
	}
	left, err := s.fetchBundles(todo, time.Now().Add(wait))
	if err != nil {
		return err
	}
	if len(left) > 0 {
		s.ui.warn("%d %s waiting for a checkpoint, run euthyne sync again", len(left), plural(len(left), "receipt", "receipts"))
	}
	if rejected > 0 {
		return exitError{code: rejectedExitCode, err: fmt.Errorf("%d %s rejected and moved to rejected/", rejected, plural(rejected, "receipt was", "receipts were"))}
	}
	return nil
}

func (s syncer) reject(e spool.Entry, reason string) error {
	if _, err := s.spool.MarkRejected(e, reason); err != nil {
		return err
	}
	s.ui.fail("Receipt %d of session %s rejected: %s", e.Seq, e.Session, reason)
	return nil
}

func (s syncer) pendingMandates() ([]mandate.Record, []apiclient.MandateUpload, error) {
	all, err := s.mandates.All()
	if err != nil {
		return nil, nil, err
	}
	var recs []mandate.Record
	var uploads []apiclient.MandateUpload
	for _, r := range all {
		if r.LogIndex != nil || r.Rejected != "" {
			continue
		}
		if err := checkLocalMandate(r, s.device); err != nil {
			r.Rejected = "bad_mandate: " + err.Error()
			if err := s.mandates.Update(r); err != nil {
				return nil, nil, err
			}
			s.ui.fail("Mandate v%d of session %s not sent: %v", r.Version, r.Session, err)
			continue
		}
		recs = append(recs, r)
		uploads = append(uploads, apiclient.MandateUpload{Credential: r.Credential, Cert: r.Cert})
	}
	return recs, uploads, nil
}

func checkLocalMandate(r mandate.Record, device string) error {
	signed, err := mandate.Parse(r.Credential)
	if err != nil {
		return err
	}
	if signed.Digest != r.Digest {
		return fmt.Errorf("digest %s differs from the record %s", signed.Digest, r.Digest)
	}
	ck, err := receipt.VerifyCert(r.Cert)
	if err != nil {
		return err
	}
	if receipt.Fingerprint(ck.Device) != device || !signed.Issuer.Equal(ck.Subkey) {
		return errors.New("not issued by a session key of this device")
	}
	return nil
}

func (s syncer) recordMandates(recs []mandate.Record, results []apiclient.BatchResult) (int, error) {
	logged := 0
	for i, r := range results {
		rec := recs[i]
		switch r.Status {
		case apiclient.StatusAccepted, apiclient.StatusDuplicate:
			if r.Digest != rec.Digest || r.LogIndex == nil {
				return logged, fmt.Errorf("server echoed digest %s for mandate %s, want %s", r.Digest, rec.ID, rec.Digest)
			}
			idx := *r.LogIndex
			rec.LogIndex = &idx
			logged++
		case apiclient.StatusRejected:
			rec.Rejected = r.Code + ": " + r.Error
			s.ui.fail("Mandate v%d of session %s rejected: %s", rec.Version, rec.Session, rec.Rejected)
		default:
			return logged, fmt.Errorf("server answered status %q for mandate %s", r.Status, rec.ID)
		}
		if err := s.mandates.Update(rec); err != nil {
			return logged, err
		}
	}
	return logged, nil
}

func (s syncer) upload() (int, int, int, error) {
	pending, err := s.spool.Pending()
	if err != nil {
		return 0, 0, 0, err
	}
	// Spool first: hooks write a mandate before any receipt citing it, so this batch carries every cited mandate.
	mandateRecs, mandateUploads, err := s.pendingMandates()
	if err != nil {
		return 0, 0, 0, err
	}
	var batch []spool.Entry
	var envs []dsse.Envelope
	var digests []receipt.Digest
	rejected := 0
	for _, e := range pending {
		env, err := spool.ReadEnvelope(e.Path)
		if err != nil {
			return 0, rejected, 0, err
		}
		v, err := verify.Envelope(env)
		if err != nil {
			rejected++
			if err := s.reject(e, "bad_envelope: "+err.Error()); err != nil {
				return 0, rejected, 0, err
			}
			continue
		}
		if v.Statement.Predicate.Device != s.device {
			rejected++
			if err := s.reject(e, "device_mismatch: signed by "+v.Statement.Predicate.Device+", this machine is enrolled as "+s.device); err != nil {
				return 0, rejected, 0, err
			}
			continue
		}
		batch, envs, digests = append(batch, e), append(envs, env), append(digests, v.Digest)
	}
	uploaded, logged := 0, 0
	for start := 0; start < len(batch) || (start == 0 && len(mandateUploads) > 0); start += apiclient.MaxBatch {
		end := min(start+apiclient.MaxBatch, len(batch))
		var sendMandates []apiclient.MandateUpload
		if start == 0 {
			sendMandates = mandateUploads
		}
		mandateResults, results, err := s.client.UploadBatch(s.ctx, sendMandates, envs[start:end])
		if err != nil {
			return uploaded, rejected, logged, err
		}
		if start == 0 {
			if logged, err = s.recordMandates(mandateRecs, mandateResults); err != nil {
				return uploaded, rejected, logged, err
			}
		}
		for i, r := range results {
			e := batch[start+i]
			switch r.Status {
			case apiclient.StatusAccepted, apiclient.StatusDuplicate:
				if r.Digest != digests[start+i].String() || r.LogIndex == nil {
					return uploaded, rejected, logged, fmt.Errorf("server echoed digest %s for receipt %d of session %s, want %s", r.Digest, e.Seq, e.Session, digests[start+i])
				}
				if r.ClockSkew {
					s.ui.warn("Receipt %s: device clock is more than 5 minutes off the server", r.ID)
				}
				if _, err := s.spool.MarkSent(e, *r.LogIndex); err != nil {
					return uploaded, rejected, logged, err
				}
				uploaded++
			case apiclient.StatusRejected:
				rejected++
				if err := s.reject(e, r.Code+": "+r.Error); err != nil {
					return uploaded, rejected, logged, err
				}
			default:
				return uploaded, rejected, logged, fmt.Errorf("server answered status %q for receipt %d of session %s", r.Status, e.Seq, e.Session)
			}
		}
	}
	return uploaded, rejected, logged, nil
}

func (s syncer) missingBundles() ([]awaiting, error) {
	sent, err := s.spool.Sent()
	if err != nil {
		return nil, err
	}
	var todo []awaiting
	for _, e := range sent {
		record, err := spool.ReadSent(e.Path)
		if err != nil {
			return nil, err
		}
		v, err := verify.Envelope(record.Envelope)
		if err != nil {
			return nil, fmt.Errorf("sent receipt %s no longer verifies: %w", e.Path, err)
		}
		id := v.Statement.Predicate.ID
		has, err := s.spool.HasBundle(id)
		if err != nil {
			return nil, err
		}
		if !has {
			todo = append(todo, awaiting{id: id, logIndex: record.LogIndex, envelope: record.Envelope, org: e.Org, session: e.Session, mandate: v.Statement.Predicate.Mandate})
		}
	}
	return todo, nil
}

func (s syncer) fetchBundles(todo []awaiting, deadline time.Time) ([]awaiting, error) {
	for len(todo) > 0 {
		var next []awaiting
		for _, a := range todo {
			p, ready, err := s.client.Proof(s.ctx, a.logIndex)
			if err != nil {
				return nil, err
			}
			if !ready {
				next = append(next, a)
				continue
			}
			if err := s.witnessCheckpoint([]byte(p.Checkpoint)); err != nil {
				return nil, err
			}
			mproof, ready, err := s.mandateProof(a)
			if err != nil {
				return nil, err
			}
			if !ready {
				next = append(next, a)
				continue
			}
			raw, err := receipt.Bundle{Envelope: a.envelope, Log: p, Mandate: mproof}.Marshal()
			if err != nil {
				return nil, err
			}
			seen, err := s.witness.Load(s.logKey.Name())
			if err != nil {
				return nil, err
			}
			if report := verify.Bundle(raw, s.logKey, verify.Options{Known: seen.Roots}); !report.Genuine() {
				return nil, fmt.Errorf("the log proof for %s does not verify against the trusted log key", a.id)
			}
			path, err := s.spool.WriteBundle(a.id, raw)
			if err != nil {
				return nil, err
			}
			s.ui.ok("%s witnessed at index %d %s", s.ui.proof(a.id), a.logIndex, s.ui.muted(path))
		}
		todo = next
		if len(todo) == 0 || time.Now().After(deadline) {
			break
		}
		select {
		case <-s.ctx.Done():
			return nil, s.ctx.Err()
		case <-time.After(bundlePoll):
		}
	}
	return todo, nil
}

func (s syncer) mandateProof(a awaiting) (*receipt.MandateProof, bool, error) {
	if a.mandate == nil {
		return nil, true, nil
	}
	rec, found, err := s.mandates.Find(a.org, a.session, a.mandate.Digest)
	if err != nil {
		return nil, false, err
	}
	if !found || rec.LogIndex == nil {
		s.ui.warn("%s cites mandate %s, which this machine has not logged", a.id, short(a.mandate.Digest))
		return nil, true, nil
	}
	p, ready, err := s.client.Proof(s.ctx, *rec.LogIndex)
	if err != nil || !ready {
		return nil, ready, err
	}
	if err := s.witnessCheckpoint([]byte(p.Checkpoint)); err != nil {
		return nil, false, err
	}
	return &receipt.MandateProof{Credential: rec.Credential, Log: p}, true, nil
}

func (s syncer) witnessCheckpoint(raw []byte) error {
	cp, _, _, err := log.ParseCheckpoint(raw, s.logKey.Name(), s.logKey)
	if err != nil {
		return fmt.Errorf("checkpoint from %s does not verify against the trusted log key: %w", s.server, err)
	}
	seen, err := s.witness.Load(s.logKey.Name())
	if err != nil {
		return err
	}
	if root, ok := seen.Roots[cp.Size]; ok {
		if !bytes.Equal(root, cp.Hash) {
			return fmt.Errorf("log fork: checkpoint of size %d differs from the one seen before", cp.Size)
		}
		return nil
	}
	if size, root, ok := seen.Latest(); ok && size > 0 {
		if size > cp.Size {
			return fmt.Errorf("log rollback: the server shows size %d after this machine saw size %d", cp.Size, size)
		}
		p, err := s.client.Consistency(s.ctx, size, cp.Size)
		if err != nil {
			return err
		}
		if err := proof.VerifyConsistency(rfc6962.DefaultHasher, size, cp.Size, p, root, cp.Hash); err != nil {
			return fmt.Errorf("log fork: checkpoint of size %d is not consistent with size %d seen before: %w", cp.Size, size, err)
		}
	}
	seen.Roots[cp.Size] = cp.Hash
	return s.witness.Save(seen)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/euthyne-labs/euthyne/internal/capture"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/fsutil"
	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/policy"
	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/euthyne-labs/euthyne/internal/spool"
	"github.com/euthyne-labs/euthyne/internal/verify"
	"github.com/spf13/cobra"
)

type replayOptions struct {
	disclosure string
	policies   []string
	export     string
	server     string
	asJSON     bool
}

func readReceiptEnvelope(path string) (receipt.Envelope, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return receipt.Envelope{}, fmt.Errorf("read receipt: %w", err)
	}
	if b, err := receipt.ParseBundle(raw); err == nil {
		return b.Envelope, nil
	}
	if s, err := spool.ReadSent(path); err == nil && s.Envelope.Payload != "" {
		return s.Envelope, nil
	}
	return spool.ReadEnvelope(path)
}

func readDisclosures(path string) (map[string]capture.Disclosure, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var list []capture.Disclosure
	if err := json.Unmarshal(raw, &list); err != nil {
		var one capture.Disclosure
		if err := json.Unmarshal(raw, &one); err != nil {
			return nil, fmt.Errorf("%s is not a disclosure or a list of them: %w", path, err)
		}
		list = []capture.Disclosure{one}
	}
	out := map[string]capture.Disclosure{}
	for _, d := range list {
		out[d.Receipt] = d
	}
	return out, nil
}

type policyFetcher func(id, digest string) (policy.Signed, error)

func (g *globals) replayPolicies(ctx context.Context, home string, files []string, server string) (policyFetcher, error) {
	known := map[string]policy.Signed{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		p, err := policy.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		known[p.Digest] = p
	}
	return func(id, digest string) (policy.Signed, error) {
		if p, ok := known[digest]; ok {
			return p, nil
		}
		if cfg, err := config.Load(home); err == nil {
			if cache, err := policy.NewCache(home, cfg.Org); err == nil {
				if raw, err := os.ReadFile(filepath.Join(cache.Dir, "policy.json")); err == nil {
					if p, err := policy.Parse(raw); err == nil && p.Digest == digest {
						return p, nil
					}
				}
			}
		}
		pc, err := g.policyClient(server)
		if err != nil {
			return policy.Signed{}, fmt.Errorf("not in --policy and no server to fetch it from: %w", err)
		}
		raw, err := pc.client.PolicyVersion(ctx, id, digest)
		if err != nil {
			return policy.Signed{}, err
		}
		p, err := policy.Parse(raw)
		if err != nil {
			return policy.Signed{}, fmt.Errorf("policy version from the server: %w", err)
		}
		known[p.Digest] = p
		return p, nil
	}, nil
}

func (g *globals) localDisclosure(home string, a receipt.Action) (capture.Disclosure, error) {
	r, ok, err := capture.LoadReplay(home, a.ID)
	if err != nil {
		return capture.Disclosure{}, err
	}
	if !ok {
		return capture.Disclosure{}, fmt.Errorf("this machine keeps no decision input for %s: pass --disclosure", a.ID)
	}
	store, err := g.keyStore()
	if err != nil {
		return capture.Disclosure{}, err
	}
	device, err := keys.LoadDevice(store)
	if err != nil {
		return capture.Disclosure{}, fmt.Errorf("device key: %w", err)
	}
	if device.Fingerprint() != a.Device || receipt.CommitmentKeyID(device.CommitmentKey) != a.SaltKey.ID {
		return capture.Disclosure{}, fmt.Errorf("receipt %s was not signed with this machine's keys: pass --disclosure", a.ID)
	}
	return r.Disclose(receipt.SessionCommitmentKey(device.CommitmentKey, a.Session.ID)), nil
}

func runReplay(cmd *cobra.Command, g *globals, home string, files []string, o replayOptions) error {
	if len(files) == 0 {
		return exitError{code: exitCannot, err: errors.New("pass the receipt files to replay")}
	}
	if o.export != "" {
		abs, err := filepath.Abs(o.export)
		if err != nil {
			return exitError{code: exitCannot, err: err}
		}
		target := filepath.Join(resolvedOr(filepath.Dir(abs)), filepath.Base(abs))
		wd, _ := os.Getwd()
		if rule, hit := policy.Protect(hookProtection(home), []mandate.ActionInput{{Tool: "Write", Input: map[string]any{"file_path": target}, Cwd: wd}}); hit {
			return exitError{code: exitCannot, err: fmt.Errorf("--export %s: refusing to write where Euthyne protects its state and hook settings (%s)", o.export, rule)}
		}
	}
	var given map[string]capture.Disclosure
	if o.disclosure != "" {
		var err error
		if given, err = readDisclosures(o.disclosure); err != nil {
			return exitError{code: exitCannot, err: err}
		}
	}
	fetch, err := g.replayPolicies(cmd.Context(), home, o.policies, o.server)
	if err != nil {
		return exitError{code: exitCannot, err: err}
	}
	var reports []capture.ReplayReport
	var exported []capture.Disclosure
	for _, f := range files {
		env, err := readReceiptEnvelope(f)
		if err != nil {
			return exitError{code: exitCannot, err: fmt.Errorf("%s: %w", f, err)}
		}
		v, err := verify.Envelope(env)
		if err != nil {
			return exitError{code: exitTampered, err: fmt.Errorf("%s does not verify: %w", f, err)}
		}
		a := v.Statement.Predicate
		if a.Decision == nil {
			continue
		}
		d, ok := given[a.ID]
		if !ok {
			if o.disclosure != "" {
				reports = append(reports, capture.ReplayReport{Receipt: a.ID, Status: capture.ReplayNotReplayable, Detail: "not in the disclosure file"})
				continue
			}
			if d, err = g.localDisclosure(home, a); err != nil {
				reports = append(reports, capture.ReplayReport{Receipt: a.ID, Status: capture.ReplayNotReplayable, Detail: err.Error()})
				continue
			}
		}
		exported = append(exported, d)
		reports = append(reports, capture.CheckReplay(v.Statement, d, fetch))
	}
	if o.export != "" {
		raw, err := json.MarshalIndent(exported, "", "  ")
		if err != nil {
			return exitError{code: exitCannot, err: err}
		}
		if err := fsutil.WriteFileAtomic(o.export, raw, 0o600); err != nil {
			return exitError{code: exitCannot, err: err}
		}
	}
	if o.asJSON {
		raw, err := json.Marshal(reports)
		if err != nil {
			return exitError{code: exitCannot, err: err}
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
	} else {
		u := newUI(cmd.OutOrStdout())
		if len(reports) == 0 {
			u.println("No policy decisions in these receipts.")
		}
		for _, r := range reports {
			switch r.Status {
			case capture.ReplayMatch:
				u.ok("%s: replayed %s, as recorded", u.proof(r.Receipt), r.Replayed)
			case capture.ReplayMismatch:
				u.fail("%s: recorded %s, replay gives %s: %s", u.proof(r.Receipt), r.Recorded, orDash(r.Replayed), r.Detail)
			default:
				u.warn("%s: not replayable: %s", u.proof(r.Receipt), r.Detail)
			}
		}
	}
	code := 0
	for _, r := range reports {
		switch {
		case r.Status == capture.ReplayMismatch:
			code = exitTampered
		case r.Status == capture.ReplayNotReplayable && code == 0:
			code = exitCannot
		}
	}
	if code != 0 {
		return exitError{code: code}
	}
	return nil
}

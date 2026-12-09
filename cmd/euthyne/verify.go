package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/euthyne-labs/euthyne/internal/anchor"
	"github.com/euthyne-labs/euthyne/internal/anchor/ots"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/fsutil"
	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/euthyne-labs/euthyne/internal/verify"
	"github.com/euthyne-labs/euthyne/internal/witness"
	"github.com/spf13/cobra"
)

const (
	exitTampered = 1
	exitCannot   = 2
)

type verifyJSON struct {
	Verdict string         `json:"verdict"`
	Receipt *receiptJSON   `json:"receipt,omitempty"`
	Log     *logJSON       `json:"log,omitempty"`
	Mandate *mandateRow    `json:"mandate,omitempty"`
	Anchor  *anchorJSON    `json:"anchor,omitempty"`
	Checks  []verify.Check `json:"checks"`
}

type anchorJSON struct {
	Status         string   `json:"status"`
	CheckpointSize uint64   `json:"checkpoint_size,omitempty"`
	BlockHeight    uint64   `json:"block_height,omitempty"`
	BlockTime      string   `json:"block_time,omitempty"`
	BlockHash      string   `json:"block_hash,omitempty"`
	Heights        []uint64 `json:"heights,omitempty"`
}

type mandateRow struct {
	ID             string  `json:"id,omitempty"`
	Digest         string  `json:"digest,omitempty"`
	Version        int     `json:"version,omitempty"`
	Status         string  `json:"status"`
	Detail         string  `json:"detail"`
	LogIndex       *uint64 `json:"log_index,omitempty"`
	PermissionMode string  `json:"permission_mode,omitempty"`
}

type receiptJSON struct {
	ID      string `json:"id"`
	Digest  string `json:"digest"`
	Time    string `json:"time"`
	Org     string `json:"org"`
	Human   string `json:"human,omitempty"`
	Device  string `json:"device"`
	Harness string `json:"harness"`
	Model   string `json:"model"`
	Session string `json:"session"`
	Seq     uint64 `json:"seq"`
	Event   string `json:"event"`
	Tool    string `json:"tool,omitempty"`

	PermissionMode *receipt.PermissionMode `json:"permission_mode,omitempty"`
	Check          *receipt.Check          `json:"check,omitempty"`
	Web            *receipt.Web            `json:"web,omitempty"`
	MCP            *receipt.MCPTool        `json:"mcp,omitempty"`
	Usage          *receipt.Usage          `json:"usage,omitempty"`
}

type logJSON struct {
	Origin string `json:"origin"`
	Index  uint64 `json:"index"`
	Size   uint64 `json:"size"`
}

func newVerifyCmd(g *globals) *cobra.Command {
	var asJSON, last, offline, replay bool
	var server, anchorNode string
	var ro replayOptions
	cmd := &cobra.Command{
		Use:   "verify <receipt-file>",
		Short: "Check a receipt bundle",
		Long:  "Checks a receipt bundle: the session key signature, the device's certification of that key, the inclusion proof against a checkpoint signed by the trusted log key, that checkpoint against the ones this machine saw before, the independent timestamp of the log, and that the mandate the receipt cites was logged before it. Online, it fetches the timestamp proof from the log when the bundle lacks a confirmed one and checks it against block headers from two public sources (env " + envEsplora + ") or from --anchor-node; --offline skips the network and reports the header as not checked. Exits 0 when genuine (timestamp pending included), 1 when tampered, 2 when it cannot check. A mandate that fails its check is reported on its own row and does not change the receipt's verdict. With --replay it instead re-runs the org policy decision of each receipt file from the committed decision input, cwd and project dir, against the signed policy version the receipt cites, and exits 1 on any mismatch and 2 when a decision cannot be replayed.",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			home, err := g.stateDir()
			if err != nil {
				return exitError{code: exitCannot, err: err}
			}
			if replay {
				ro.asJSON, ro.server = asJSON, server
				if last {
					latest, err := latestBundle(home)
					if err != nil {
						return exitError{code: exitCannot, err: err}
					}
					args = append(args, latest)
				}
				return runReplay(cmd, g, home, args, ro)
			}
			if len(args) > 1 {
				return exitError{code: exitCannot, err: errors.New("pass one receipt file or --last")}
			}
			var target string
			switch {
			case last && len(args) == 0:
				if target, err = latestBundle(home); err != nil {
					return exitError{code: exitCannot, err: err}
				}
			case !last && len(args) == 1:
				target = args[0]
			default:
				return exitError{code: exitCannot, err: errors.New("pass one receipt file or --last")}
			}
			raw, err := os.ReadFile(target)
			if err != nil {
				return exitError{code: exitCannot, err: fmt.Errorf("read receipt: %w", err)}
			}
			trusted, err := g.trustedLogKey(newUI(cmd.ErrOrStderr()))
			if err != nil {
				return exitError{code: exitCannot, err: err}
			}
			seen, err := witness.Store{Path: filepath.Join(home, seenCheckpoints)}.Load(trusted.verifier.Name())
			if err != nil {
				return exitError{code: exitCannot, err: err}
			}
			opts := verify.Options{Known: seen.Roots}
			fetched := false
			if !offline {
				warn := newUI(cmd.ErrOrStderr())
				raw, fetched = fetchAnchor(cmd.Context(), warn, raw, anchorServer(server, home))
				if opts.Headers, err = headerSource(cmd.Context(), anchorNode); err != nil {
					return exitError{code: exitCannot, err: err}
				}
			}
			report := verify.Bundle(raw, trusted.verifier, opts)
			if fetched && report.Genuine() && anchorSettled(report.Anchor) && inDir(filepath.Join(home, "bundles"), target) {
				if err := fsutil.WriteFileAtomic(target, raw, 0o600); err != nil {
					return exitError{code: exitCannot, err: fmt.Errorf("save the anchored bundle: %w", err)}
				}
			}
			if asJSON {
				if err := printVerifyJSON(cmd, report); err != nil {
					return exitError{code: exitCannot, err: err}
				}
			} else {
				printVerify(newUI(cmd.OutOrStdout()), report)
			}
			if !report.Genuine() {
				return exitError{code: exitTampered}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the verdict as JSON")
	cmd.Flags().BoolVar(&last, "last", false, "verify the most recent receipt bundle synced on this machine")
	cmd.Flags().BoolVar(&offline, "offline", false, "do not fetch the timestamp proof or block headers")
	cmd.Flags().StringVar(&anchorNode, "anchor-node", "", "Esplora-compatible API of a node you trust, used instead of the two public block header sources")
	cmd.Flags().StringVar(&server, "server", "", "Euthyne log to fetch the timestamp proof from (env EUTHYNE_SERVER, default the server this device enrolled with)")
	cmd.Flags().BoolVar(&replay, "replay", false, "replay the policy decision of each receipt file offline and report mismatches")
	cmd.Flags().StringVar(&ro.disclosure, "disclosure", "", "with --replay: the opened decision inputs and salts (from --export on the signing machine)")
	cmd.Flags().StringArrayVar(&ro.policies, "policy", nil, "with --replay: a signed policy version the receipts cite (repeatable; default the local cache, then the server by id and digest)")
	cmd.Flags().StringVar(&ro.export, "export", "", "with --replay: write the opened decision inputs and their salts to this file for a third party")
	return cmd
}

const envEsplora = "EUTHYNE_ESPLORA_URLS"

func anchorServer(flagValue, home string) string {
	cfg, err := config.Load(home)
	if err != nil {
		cfg = config.Config{}
	}
	if flagValue == "" && os.Getenv("EUTHYNE_SERVER") == "" && cfg.Server == "" {
		return ""
	}
	return resolveServer(flagValue, cfg)
}

func fetchAnchor(ctx context.Context, u ui, raw []byte, server string) ([]byte, bool) {
	if server == "" {
		return raw, false
	}
	b, err := receipt.ParseBundle(raw)
	if err != nil || anchorConfirmed(b.Anchor) {
		return raw, false
	}
	if err := config.CheckServer(server); err != nil {
		u.warn("Not fetching the timestamp proof: %v", err)
		return raw, false
	}
	p, err := anchor.FetchProof(ctx, httpClient(), server, b.Log.Index)
	if err != nil {
		u.warn("Could not fetch the timestamp proof: %v", err)
		return raw, false
	}
	if p == nil || (b.Anchor != nil && !anchorConfirmed(p)) {
		return raw, false
	}
	b.Anchor = p
	updated, err := b.Marshal()
	if err != nil {
		return raw, false
	}
	return updated, true
}

func anchorSettled(a *verify.AnchorResult) bool {
	return a != nil && (a.Status == verify.Pass || a.Status == verify.Pending)
}

func anchorConfirmed(p *receipt.AnchorProof) bool {
	if p == nil {
		return false
	}
	f, err := ots.ParseFile(p.OTS)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(f.Timestamp.All(), func(a ots.Attested) bool { return a.Attestation.IsBitcoin() })
}

func headerSource(ctx context.Context, anchorNode string) (verify.HeaderFunc, error) {
	list, source := os.Getenv(envEsplora), envEsplora
	if anchorNode != "" {
		list, source = anchorNode, "--anchor-node"
	}
	urls := anchor.DefaultEsplora
	if strings.TrimSpace(list) != "" {
		parsed, err := anchor.ParseSources(list)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", source, err)
		}
		urls = parsed
	}
	es := anchor.Esplora{URLs: urls, HTTP: httpClient()}
	return func(height uint64) ([]byte, error) {
		h, err := es.Header(ctx, height)
		if err != nil {
			return nil, err
		}
		return h[:], nil
	}, nil
}

func inDir(dir, path string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(dir, abs)
	return err == nil && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel)
}

func latestBundle(home string) (string, error) {
	paths, err := filepath.Glob(filepath.Join(home, "bundles", "rcpt_*.json"))
	if err != nil {
		return "", fmt.Errorf("list bundles: %w", err)
	}
	if len(paths) == 0 {
		return "", errors.New("no receipt bundle on this machine yet: run euthyne sync")
	}
	slices.Sort(paths)
	return paths[len(paths)-1], nil
}

func printVerify(u ui, r verify.Report) {
	if r.Genuine() {
		a := r.Receipt.Statement.Predicate
		pending := ""
		if r.Anchor != nil && r.Anchor.Status == verify.Pending {
			pending = ", timestamp pending"
		}
		u.ok("Genuine %s%s", u.proof(a.ID), pending)
		u.println("  " + summary(r))
		u.println("  org " + a.Org + identitySuffix(a.Human) + " · " + time.UnixMilli(a.Time).UTC().Format("2006-01-02 15:04:05 UTC"))
	} else {
		u.fail("Tampered: this receipt does not match its signature or its log entry")
	}
	if r.Genuine() {
		a := r.Receipt.Statement.Predicate
		if a.Check != nil {
			u.println("  " + checkLine(a))
		}
		if a.Usage != nil {
			u.println("  " + usageLine(a.Usage))
		}
	}
	u.println("")
	checks := r.Checks
	if r.Mandate != nil {
		checks = append(slices.Clone(checks), r.Mandate.Check)
	}
	width := 0
	for _, c := range checks {
		width = max(width, len(c.Name))
	}
	for _, c := range checks {
		line := fmt.Sprintf("%-*s  %s", width, c.Name, u.muted(c.Detail))
		switch c.Status {
		case verify.Pass:
			u.ok("%s", line)
		case verify.Fail:
			u.fail("%s", line)
		default:
			u.warn("%s", line)
		}
	}
}

func checkLine(a receipt.Action) string {
	parts := []string{"check " + a.Check.Result}
	if a.Check.Rule != "" {
		parts = append(parts, "rule "+strings.ReplaceAll(a.Check.Rule, "\n", " + "))
	}
	parts = append(parts, "from "+a.Check.Source)
	if a.Check.Reason != "" {
		parts = append(parts, "reason "+a.Check.Reason)
	}
	if a.PermissionMode != nil {
		parts = append(parts, "mode "+orDash(a.PermissionMode.Raw))
	}
	if a.Mandate != nil {
		parts = append(parts, fmt.Sprintf("mandate v%d %s", a.Mandate.Version, short(a.Mandate.Digest)))
	}
	return strings.Join(parts, " · ")
}

func usageLine(u *receipt.Usage) string {
	line := fmt.Sprintf("tokens %d in · %d out · %d cache read · %d cache write · $%.4f · %d requests · %.1f s API", u.TokensIn, u.TokensOut, u.TokensCacheRead, u.TokensCacheWrite, u.CostUSD, u.Requests, float64(u.APIDurationMS)/1000)
	if t := u.Totals; t != nil {
		line += fmt.Sprintf(" (session so far %d in · %d out · $%.4f)", t.TokensIn, t.TokensOut, t.CostUSD)
	}
	return line
}

func summary(r verify.Report) string {
	a := r.Receipt.Statement.Predicate
	parts := []string{a.Event}
	if a.Tool != nil {
		parts = append(parts, a.Tool.Name)
	}
	parts = append(parts, a.Harness.Name, "model "+a.Model.ID)
	if a.Tool != nil && a.Tool.MCP != nil {
		parts = append(parts, "mcp "+a.Tool.MCP.Server)
	}
	if a.Web != nil && a.Web.Domain != "" {
		parts = append(parts, "web "+a.Web.Domain)
	}
	if a.Repo != nil && a.Repo.Remote != "" {
		parts = append(parts, a.Repo.Remote)
	}
	return strings.Join(parts, " · ")
}

func identitySuffix(human string) string {
	if human == "" {
		return ""
	}
	return " · human " + human
}

func printVerifyJSON(cmd *cobra.Command, r verify.Report) error {
	out := verifyJSON{Verdict: "tampered", Checks: r.Checks}
	if r.Genuine() {
		out.Verdict = "genuine"
		a := r.Receipt.Statement.Predicate
		rj := &receiptJSON{
			ID:      a.ID,
			Digest:  r.Receipt.Digest.String(),
			Time:    time.UnixMilli(a.Time).UTC().Format(time.RFC3339Nano),
			Org:     a.Org,
			Human:   a.Human,
			Device:  a.Device,
			Harness: a.Harness.Name,
			Model:   a.Model.ID,
			Session: a.Session.ID,
			Seq:     a.Session.Seq,
			Event:   a.Event,
		}
		if a.Tool != nil {
			rj.Tool = a.Tool.Name
			rj.MCP = a.Tool.MCP
		}
		rj.PermissionMode, rj.Check, rj.Web, rj.Usage = a.PermissionMode, a.Check, a.Web, a.Usage
		out.Receipt = rj
		out.Log = &logJSON{Origin: r.Log.Origin, Index: r.Log.Index, Size: r.Log.Size}
		if an := r.Anchor; an != nil {
			status := map[verify.Status]string{verify.Pass: "confirmed", verify.Pending: "pending", verify.Unchecked: "unchecked"}[an.Status]
			row := &anchorJSON{Status: status, CheckpointSize: an.Size, BlockHeight: an.Height, BlockHash: an.BlockHash, Heights: an.Heights}
			if !an.BlockTime.IsZero() {
				row.BlockTime = an.BlockTime.Format(time.RFC3339)
			}
			out.Anchor = row
		}
		if m := r.Mandate; m != nil {
			row := &mandateRow{Status: string(m.Check.Status), Detail: m.Check.Detail}
			if a.Mandate != nil {
				row.ID, row.Digest, row.Version = a.Mandate.ID, a.Mandate.Digest, a.Mandate.Version
			}
			if m.Check.Status == verify.Pass {
				idx := m.LogIndex
				row.LogIndex = &idx
			}
			if m.Credential != nil {
				row.PermissionMode = m.Credential.CredentialSubject.PermissionMode.Raw
			}
			out.Mandate = row
		}
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("encode verdict: %w", err)
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
	return err
}

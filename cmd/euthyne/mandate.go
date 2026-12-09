package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/spf13/cobra"
)

type mandateJSON struct {
	Version    int             `json:"version"`
	ID         string          `json:"id"`
	Digest     string          `json:"digest"`
	LogIndex   *uint64         `json:"log_index"`
	Rejected   string          `json:"rejected,omitempty"`
	Credential json.RawMessage `json:"credential"`
}

func newMandateCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "mandate",
		Short: "Show the permission mandates captured for your sessions",
		Long:  "A mandate is the agent's permission config in force for a session, signed by the session key and logged before any receipt that cites it: for Claude Code the mode, allow, ask and deny rules, MCP servers and sandbox; for Codex the approval policy, sandbox mode, execpolicy rules and MCP servers; for Cursor the cursor-agent CLI allow and deny lists and MCP servers; for OpenCode the permission rules and MCP servers from opencode.json, kept as text; for Gemini CLI the tool rules and MCP servers in its settings.json files. Agents never see it.",
	}
	var session string
	var asJSON bool
	show := &cobra.Command{
		Use:   "show",
		Short: "Print the mandate versions of a session, the latest by default",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := g.stateDir()
			if err != nil {
				return err
			}
			store := mandate.Store{Home: home}
			recs, err := sessionMandates(store, session)
			if err != nil {
				return err
			}
			if asJSON {
				out := make([]mandateJSON, len(recs))
				for i, r := range recs {
					out[i] = mandateJSON{Version: r.Version, ID: r.ID, Digest: r.Digest, LogIndex: r.LogIndex, Rejected: r.Rejected, Credential: r.Credential}
				}
				raw, err := json.MarshalIndent(out, "", "  ")
				if err != nil {
					return fmt.Errorf("encode mandates: %w", err)
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
				return err
			}
			return printMandates(newUI(cmd.OutOrStdout()), recs)
		},
	}
	show.Flags().StringVar(&session, "session", "", "agent session id (default: the session with the newest mandate)")
	show.Flags().BoolVar(&asJSON, "json", false, "print the signed credentials as JSON")
	cmd.AddCommand(show)
	return cmd
}

func sessionMandates(store mandate.Store, session string) ([]mandate.Record, error) {
	if session == "" {
		org, latest, err := store.LatestSession()
		if err != nil {
			return nil, err
		}
		return store.Session(org, latest)
	}
	all, err := store.All()
	if err != nil {
		return nil, err
	}
	var recs []mandate.Record
	for _, r := range all {
		if r.Session == session {
			recs = append(recs, r)
		}
	}
	if len(recs) == 0 {
		return nil, fmt.Errorf("no mandate recorded on this machine for session %q", session)
	}
	return recs, nil
}

func printMandates(u ui, recs []mandate.Record) error {
	if len(recs) == 0 {
		return errors.New("no mandate recorded")
	}
	u.println("Session " + recs[0].Session + u.muted(" · org "+recs[0].Org))
	var current mandate.Signed
	for _, r := range recs {
		signed, err := mandate.Parse(r.Credential)
		if err != nil {
			u.fail("v%d %s does not verify: %v", r.Version, r.ID, err)
			continue
		}
		current = signed
		s := signed.Credential.CredentialSubject
		logged := u.muted("not uploaded yet")
		switch {
		case r.Rejected != "":
			logged = "rejected: " + r.Rejected
		case r.LogIndex != nil:
			logged = fmt.Sprintf("logged at index %d", *r.LogIndex)
		}
		line := fmt.Sprintf("v%d %s mode %s (%s) · %s %s", r.Version, u.proof(short(r.Digest)), orDash(s.PermissionMode.Raw), s.PermissionMode.Normalized, time.UnixMilli(r.CreatedAt).UTC().Format("15:04:05"), logged)
		if r.Rejected != "" {
			u.fail("%s", line)
		} else {
			u.ok("%s", line)
		}
	}
	if current.Credential.ID == "" {
		return errors.New("no mandate of this session verifies")
	}
	s := current.Credential.CredentialSubject
	u.println("")
	u.println(fmt.Sprintf("In force: v%d %s, valid until %s", s.Version, current.Credential.ID, current.Credential.ValidUntil))
	for _, l := range []struct {
		name  string
		rules []string
	}{{"allow", s.Rules.Allow}, {"ask", s.Rules.Ask}, {"deny", s.Rules.Deny}} {
		u.println(fmt.Sprintf("  %-5s %s", l.name, u.muted(fmt.Sprintf("(%d)", len(l.rules)))))
		for _, r := range l.rules {
			u.println("        " + r)
		}
	}
	servers := make([]string, 0, len(s.MCPServers))
	for _, m := range s.MCPServers {
		servers = append(servers, fmt.Sprintf("%s (%s, %s)", m.Name, m.Transport, m.Source))
	}
	u.println("  mcp   " + orDash(strings.Join(servers, ", ")))
	u.println("  dirs  " + strings.Join(s.WorkingDirectories, ", "))
	u.println("  sandbox " + onOff(s.Sandbox.Enabled) + " · spend reserved, empty")
	return nil
}

func short(digest string) string {
	if len(digest) > 12 {
		return digest[:12]
	}
	return digest
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/euthyne-labs/euthyne/internal/capture"
	"github.com/euthyne-labs/euthyne/internal/jcs"
	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/euthyne-labs/euthyne/internal/verify"
	"github.com/spf13/cobra"
)

type revealJSON struct {
	Receipt string          `json:"receipt"`
	Field   string          `json:"field"`
	Salt    string          `json:"salt"`
	Value   json.RawMessage `json:"value"`
}

func newRevealCmd(g *globals) *cobra.Command {
	var fromStdin, asJSON bool
	cmd := &cobra.Command{
		Use:     "reveal <receipt-file> <field>",
		Short:   "Open one committed field of a receipt this device signed",
		Long:    "Recomputes the salt of one field of a receipt this device signed and checks a JSON value read from stdin against its commitment. Prints the receipt ID, field, salt and value for an auditor. Revealing one field opens nothing else.",
		Example: `  echo '{"command":"npm test"}' | euthyne reveal rcpt_01K7.json tool_input --value-from-stdin`,
		Args:    cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !fromStdin {
				return exitError{code: exitCannot, err: errors.New("pass --value-from-stdin: reading values from the transcript is not built yet")}
			}
			raw, err := os.ReadFile(args[0])
			if err != nil {
				return exitError{code: exitCannot, err: fmt.Errorf("read receipt: %w", err)}
			}
			b, err := receipt.ParseBundle(raw)
			if err != nil {
				return exitError{code: exitTampered, err: err}
			}
			v, err := verify.Envelope(b.Envelope)
			if err != nil {
				return exitError{code: exitTampered, err: fmt.Errorf("receipt does not verify: %w", err)}
			}
			a, field := v.Statement.Predicate, args[1]
			digest := ""
			for _, s := range v.Statement.Subject {
				if s.Name == field {
					digest = s.Digest["sha256"]
				}
			}
			if digest == "" {
				return exitError{code: exitCannot, err: fmt.Errorf("receipt %s has no commitment named %q", a.ID, field)}
			}
			store, err := g.keyStore()
			if err != nil {
				return exitError{code: exitCannot, err: err}
			}
			device, err := keys.LoadDevice(store)
			if err != nil {
				return exitError{code: exitCannot, err: fmt.Errorf("device key: %w", err)}
			}
			if device.Fingerprint() != a.Device {
				return exitError{code: exitCannot, err: fmt.Errorf("receipt was signed by device %s, this machine holds %s", a.Device, device.Fingerprint())}
			}
			if receipt.CommitmentKeyID(device.CommitmentKey) != a.SaltKey.ID {
				return exitError{code: exitCannot, err: fmt.Errorf("receipt uses commitment key %s, this machine holds another", a.SaltKey.ID)}
			}
			value, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), capture.MaxPayloadBytes+1))
			if err != nil {
				return exitError{code: exitCannot, err: fmt.Errorf("read value: %w", err)}
			}
			canonical, err := jcs.Canonicalize(value)
			if err != nil {
				return exitError{code: exitCannot, err: fmt.Errorf("value on stdin must be one JSON value: %w", err)}
			}
			salt := receipt.Salt(receipt.SessionCommitmentKey(device.CommitmentKey, a.Session.ID), a.ID, field)
			if receipt.Commitment(salt, canonical) != digest {
				return exitError{code: exitTampered, err: fmt.Errorf("the value does not open the %s commitment of %s", field, a.ID)}
			}
			out := revealJSON{Receipt: a.ID, Field: field, Salt: hex.EncodeToString(salt), Value: canonical}
			if asJSON {
				enc, err := json.Marshal(out)
				if err != nil {
					return exitError{code: exitCannot, err: fmt.Errorf("encode reveal: %w", err)}
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(enc))
				return err
			}
			u := newUI(cmd.OutOrStdout())
			u.ok("Opened %s of %s", field, u.proof(a.ID))
			u.println("  salt  " + out.Salt)
			u.println("  value " + string(canonical))
			return nil
		},
	}
	cmd.Flags().BoolVar(&fromStdin, "value-from-stdin", false, "read the claimed value as JSON from stdin")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the reveal as JSON")
	return cmd
}

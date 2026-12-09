package verify

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/euthyne-labs/euthyne/internal/anchor/ots"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/mod/sumdb/note"
)

type Status string

const (
	Pass      Status = "pass"
	Fail      Status = "fail"
	Skip      Status = "skip"
	Unchecked Status = "unchecked"
	Pending   Status = "pending"
)

const (
	CheckFormat      = "Format"
	CheckStatement   = "Statement"
	CheckSessionKey  = "Session key"
	CheckSignature   = "Signature"
	CheckInclusion   = "Log inclusion"
	CheckConsistency = "Consistency"
	CheckMandate     = "Mandate"
	CheckAnchor      = "Timestamp"
)

type HeaderFunc func(height uint64) ([]byte, error)

type Options struct {
	Known   map[uint64][]byte
	Headers HeaderFunc
}

type Check struct {
	Name   string `json:"name"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
}

type Receipt struct {
	Statement receipt.Statement
	Digest    receipt.Digest
	Key       receipt.CertifiedKey
}

type LogResult struct {
	Index  uint64
	Size   uint64
	Root   []byte
	Origin string
}

type Report struct {
	Checks  []Check
	Receipt *Receipt
	Log     *LogResult
	Mandate *MandateResult
	Anchor  *AnchorResult
}

type AnchorResult struct {
	Status    Status
	Size      uint64
	Heights   []uint64
	Height    uint64
	BlockHash string
	BlockTime time.Time
	Calendars []string
}

type MandateResult struct {
	Check      Check
	Credential *mandate.Credential
	Digest     string
	LogIndex   uint64
}

func (r Report) Genuine() bool {
	if len(r.Checks) == 0 {
		return false
	}
	for _, c := range r.Checks {
		if c.Status != Pass && c.Status != Unchecked && c.Status != Pending {
			return false
		}
	}
	return true
}

func Envelope(env receipt.Envelope) (Receipt, error) {
	c := &checker{}
	r := envelopeChecks(c, env)
	if c.failure != nil {
		return Receipt{}, c.failure
	}
	return r, nil
}

func Bundle(raw []byte, logKey note.Verifier, opts Options) Report {
	c := &checker{}
	var b receipt.Bundle
	c.run(CheckFormat, func() (string, error) {
		parsed, err := receipt.ParseBundle(raw)
		if err != nil {
			return "", err
		}
		b = parsed
		return "canonical receipt bundle", nil
	})
	r := envelopeChecks(c, b.Envelope)
	var lr *LogResult
	c.run(CheckInclusion, func() (string, error) {
		res, err := inclusion(b.Log, r.Digest, logKey)
		if err != nil {
			return "", err
		}
		lr = &res
		return fmt.Sprintf("entry %d of %d in %s, checkpoint signed by the log key", res.Index, res.Size, res.Origin), nil
	})
	c.runStatus(CheckConsistency, func() (string, Status, error) {
		seen, ok := opts.Known[lr.Size]
		if !ok {
			return fmt.Sprintf("not checked offline: no checkpoint of size %d seen on this machine before", lr.Size), Unchecked, nil
		}
		if !bytes.Equal(seen, lr.Root) {
			return "", Fail, fmt.Errorf("checkpoint of size %d differs from the one seen before: the log forked", lr.Size)
		}
		return fmt.Sprintf("checkpoint of size %d matches the one seen before", lr.Size), Pass, nil
	})
	var anchor *AnchorResult
	c.runStatus(CheckAnchor, func() (string, Status, error) {
		res, detail, err := anchorCheck(b.Anchor, r.Digest, lr.Index, logKey, opts)
		anchor = res
		if err != nil {
			return "", Fail, err
		}
		return detail, res.Status, nil
	})
	report := Report{Checks: c.checks, Log: lr, Anchor: anchor}
	if c.failure == nil {
		report.Receipt = &r
		report.Mandate = mandateBinding(b, r, *lr, logKey)
	}
	return report
}

func mandateBinding(b receipt.Bundle, r Receipt, receiptLog LogResult, logKey note.Verifier) *MandateResult {
	a := r.Statement.Predicate
	if a.Mandate == nil {
		return &MandateResult{Check: Check{Name: CheckMandate, Status: Skip, Detail: "receipt cites no mandate"}}
	}
	res := &MandateResult{Digest: a.Mandate.Digest}
	fail := func(format string, args ...any) *MandateResult {
		res.Check = Check{Name: CheckMandate, Status: Fail, Detail: fmt.Sprintf(format, args...)}
		return res
	}
	if b.Mandate == nil {
		return fail("the bundle carries no mandate for %s", a.Mandate.ID)
	}
	signed, err := mandate.Parse(b.Mandate.Credential)
	if err != nil {
		return fail("mandate credential: %v", err)
	}
	cred := signed.Credential
	res.Credential = &cred
	subject := cred.CredentialSubject
	switch {
	case signed.Digest != a.Mandate.Digest:
		return fail("mandate digest %s is not the %s the receipt cites", signed.Digest, a.Mandate.Digest)
	case cred.ID != a.Mandate.ID || subject.Version != a.Mandate.Version:
		return fail("mandate is %s v%d, the receipt cites %s v%d", cred.ID, subject.Version, a.Mandate.ID, a.Mandate.Version)
	case !signed.Issuer.Equal(r.Key.Subkey):
		return fail("mandate was not issued by this session's key")
	case cred.Session() != a.Session.ID:
		return fail("mandate is for session %q, the receipt names %q", cred.Session(), a.Session.ID)
	case subject.Principal.Org != a.Org || subject.Principal.Human != a.Human || subject.Principal.Device != a.Device:
		return fail("mandate principal does not match the receipt's org, human and device")
	}
	from, until, err := cred.Validity()
	if err != nil {
		return fail("%v", err)
	}
	if t := time.UnixMilli(a.Time); t.Before(from) || t.After(until) {
		return fail("receipt time is outside the mandate's validity")
	}
	idx, err := mandateInclusion(b.Mandate.Log, signed.Digest, logKey)
	if err != nil {
		return fail("mandate log inclusion: %v", err)
	}
	res.LogIndex = idx
	if idx >= receiptLog.Index {
		return fail("This mandate was recorded after the action: index %d, receipt at %d", idx, receiptLog.Index)
	}
	res.Check = Check{Name: CheckMandate, Status: Pass, Detail: fmt.Sprintf("v%d logged at index %d before the receipt at %d, signed by the session key", subject.Version, idx, receiptLog.Index)}
	return res
}

func mandateInclusion(p receipt.LogProof, digest string, logKey note.Verifier) (uint64, error) {
	if err := canonicalNoteSignatures(p.Checkpoint); err != nil {
		return 0, fmt.Errorf("checkpoint: %w", err)
	}
	cp, _, _, err := log.ParseCheckpoint([]byte(p.Checkpoint), logKey.Name(), logKey)
	if err != nil {
		return 0, fmt.Errorf("checkpoint: %w", err)
	}
	leafData, err := mandate.LeafData(digest)
	if err != nil {
		return 0, err
	}
	leaf := rfc6962.DefaultHasher.HashLeaf(leafData)
	if err := proof.VerifyInclusion(rfc6962.DefaultHasher, p.Index, cp.Size, leaf, p.Inclusion, cp.Hash); err != nil {
		return 0, fmt.Errorf("inclusion proof for entry %d: %w", p.Index, err)
	}
	return p.Index, nil
}

func envelopeChecks(c *checker, env receipt.Envelope) Receipt {
	var r Receipt
	c.run(CheckStatement, func() (string, error) {
		payload, err := receipt.DecodePayload(env)
		if err != nil {
			return "", err
		}
		st, err := receipt.ParseStatement(payload)
		if err != nil {
			return "", err
		}
		d, err := receipt.DigestOf(env)
		if err != nil {
			return "", err
		}
		r.Statement, r.Digest = st, d
		return "in-toto Statement v1, " + st.PredicateType, nil
	})
	c.run(CheckSessionKey, func() (string, error) {
		a := r.Statement.Predicate
		ck, err := receipt.VerifyCert(a.Session.Cert)
		if err != nil {
			return "", err
		}
		device := receipt.Fingerprint(ck.Device)
		switch {
		case device != a.Device:
			return "", fmt.Errorf("certificate is for device %s, receipt names %s", device, a.Device)
		case ck.Cert.Session != a.Session.ID:
			return "", fmt.Errorf("certificate is for session %q, receipt names %q", ck.Cert.Session, a.Session.ID)
		case ck.Cert.Org != a.Org:
			return "", fmt.Errorf("certificate binds org %q, receipt names %q", ck.Cert.Org, a.Org)
		case ck.Cert.Human != a.Human:
			return "", fmt.Errorf("certificate binds human %q, receipt names %q", ck.Cert.Human, a.Human)
		case !ck.Cert.Covers(time.UnixMilli(a.Time)):
			return "", fmt.Errorf("receipt time %s is outside the session key validity", time.UnixMilli(a.Time).UTC().Format(time.RFC3339))
		}
		r.Key = ck
		expires := time.UnixMilli(ck.Cert.NotAfter).UTC().Format(time.RFC3339)
		return fmt.Sprintf("certified by device %s, valid until %s", device, expires), nil
	})
	c.run(CheckSignature, func() (string, error) {
		if _, err := receipt.Open(r.Key.Subkey, env, receipt.PayloadType); err != nil {
			return "", err
		}
		return "signed by session key " + receipt.Fingerprint(r.Key.Subkey), nil
	})
	return r
}

func inclusion(p receipt.LogProof, d receipt.Digest, logKey note.Verifier) (LogResult, error) {
	if logKey == nil {
		return LogResult{}, errors.New("no log key to check the checkpoint against")
	}
	if err := canonicalNoteSignatures(p.Checkpoint); err != nil {
		return LogResult{}, fmt.Errorf("checkpoint: %w", err)
	}
	cp, _, _, err := log.ParseCheckpoint([]byte(p.Checkpoint), logKey.Name(), logKey)
	if err != nil {
		return LogResult{}, fmt.Errorf("checkpoint: %w", err)
	}
	leaf := rfc6962.DefaultHasher.HashLeaf(receipt.LeafData(d))
	if err := proof.VerifyInclusion(rfc6962.DefaultHasher, p.Index, cp.Size, leaf, p.Inclusion, cp.Hash); err != nil {
		return LogResult{}, fmt.Errorf("inclusion proof for entry %d: %w", p.Index, err)
	}
	return LogResult{Index: p.Index, Size: cp.Size, Root: cp.Hash, Origin: cp.Origin}, nil
}

func anchorCheck(a *receipt.AnchorProof, d receipt.Digest, index uint64, logKey note.Verifier, opts Options) (*AnchorResult, string, error) {
	if a == nil {
		return &AnchorResult{Status: Pending}, "pending: not anchored yet", nil
	}
	if err := canonicalNoteSignatures(a.Checkpoint); err != nil {
		return nil, "", fmt.Errorf("anchored checkpoint: %w", err)
	}
	cp, _, _, err := log.ParseCheckpoint([]byte(a.Checkpoint), logKey.Name(), logKey)
	if err != nil {
		return nil, "", fmt.Errorf("anchored checkpoint: %w", err)
	}
	if cp.Size <= index {
		return nil, "", fmt.Errorf("anchored checkpoint of size %d does not cover entry %d", cp.Size, index)
	}
	leaf := rfc6962.DefaultHasher.HashLeaf(receipt.LeafData(d))
	if err := proof.VerifyInclusion(rfc6962.DefaultHasher, index, cp.Size, leaf, a.Inclusion, cp.Hash); err != nil {
		return nil, "", fmt.Errorf("entry %d is not in the anchored checkpoint of size %d: %w", index, cp.Size, err)
	}
	if seen, ok := opts.Known[cp.Size]; ok && !bytes.Equal(seen, cp.Hash) {
		return nil, "", fmt.Errorf("anchored checkpoint of size %d differs from the one seen before: the log forked", cp.Size)
	}
	f, err := ots.ParseFile(a.OTS)
	if err != nil {
		return nil, "", fmt.Errorf("anchor proof: %w", err)
	}
	sum := sha256.Sum256([]byte(a.Checkpoint))
	if f.HashOp != ots.OpSHA256 || !bytes.Equal(f.Digest(), sum[:]) {
		return nil, "", fmt.Errorf("anchor proof is not for the checkpoint of size %d", cp.Size)
	}
	res := &AnchorResult{Size: cp.Size}
	var blocks []ots.Attested
	for _, at := range f.Timestamp.All() {
		switch {
		case at.Attestation.IsBitcoin():
			blocks = append(blocks, at)
			if !slices.Contains(res.Heights, at.Attestation.Height) {
				res.Heights = append(res.Heights, at.Attestation.Height)
			}
		case at.Attestation.IsPending():
			res.Calendars = append(res.Calendars, at.Attestation.URI)
		}
	}
	slices.Sort(res.Heights)
	slices.SortFunc(blocks, func(x, y ots.Attested) int { return cmp.Compare(x.Attestation.Height, y.Attestation.Height) })
	if len(blocks) == 0 {
		res.Status = Pending
		return res, fmt.Sprintf("pending: checkpoint of size %d submitted to %d calendars, not confirmed yet", cp.Size, len(res.Calendars)), nil
	}
	if opts.Headers == nil {
		res.Status = Unchecked
		return res, fmt.Sprintf("anchored in block %d, header not checked", res.Heights[0]), nil
	}
	var unchecked []string
	for _, at := range blocks {
		raw, err := opts.Headers(at.Attestation.Height)
		if err != nil {
			unchecked = append(unchecked, err.Error())
			continue
		}
		h, err := ots.ParseHeader(raw)
		if err != nil {
			unchecked = append(unchecked, err.Error())
			continue
		}
		if err := at.Attestation.VerifyHeader(at.Msg, h); err != nil {
			return nil, "", fmt.Errorf("anchor proof: %w", err)
		}
		if res.Status != Pass {
			res.Status, res.Height, res.BlockHash, res.BlockTime = Pass, at.Attestation.Height, h.Hash(), h.Time()
		}
	}
	if res.Status == Pass {
		return res, fmt.Sprintf("timestamped independently in block %d on %s, checkpoint of size %d", res.Height, res.BlockTime.Format("2006-01-02 15:04:05 UTC"), cp.Size), nil
	}
	res.Status = Unchecked
	return res, fmt.Sprintf("anchored in block %d, header not checked: %s", res.Heights[0], strings.Join(unchecked, "; ")), nil
}

type checker struct {
	checks  []Check
	failure error
}

func (c *checker) runStatus(name string, fn func() (string, Status, error)) {
	if c.failure != nil {
		c.checks = append(c.checks, Check{Name: name, Status: Skip, Detail: "not checked, an earlier check failed"})
		return
	}
	detail, status, err := fn()
	if err != nil {
		c.failure = fmt.Errorf("%s: %w", name, err)
		c.checks = append(c.checks, Check{Name: name, Status: Fail, Detail: err.Error()})
		return
	}
	c.checks = append(c.checks, Check{Name: name, Status: status, Detail: detail})
}

func (c *checker) run(name string, fn func() (string, error)) {
	if c.failure != nil {
		c.checks = append(c.checks, Check{Name: name, Status: Skip, Detail: "not checked, an earlier check failed"})
		return
	}
	detail, err := fn()
	if err != nil {
		c.failure = fmt.Errorf("%s: %w", name, err)
		c.checks = append(c.checks, Check{Name: name, Status: Fail, Detail: err.Error()})
		return
	}
	c.checks = append(c.checks, Check{Name: name, Status: Pass, Detail: detail})
}

func canonicalNoteSignatures(note string) error {
	split := strings.LastIndex(note, "\n\n")
	if split < 0 {
		return errors.New("note has no signature block")
	}
	for _, line := range strings.Split(strings.TrimSuffix(note[split+2:], "\n"), "\n") {
		rest, ok := strings.CutPrefix(line, "\u2014 ")
		if !ok {
			return errors.New("note signature line does not start with an em dash")
		}
		_, sig, ok := strings.Cut(rest, " ")
		if !ok {
			return errors.New("note signature line has no signature")
		}
		raw, err := base64.StdEncoding.DecodeString(sig)
		if err != nil || base64.StdEncoding.EncodeToString(raw) != sig {
			return errors.New("note signature is not canonical base64")
		}
	}
	return nil
}

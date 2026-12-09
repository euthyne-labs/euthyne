package mandate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/euthyne-labs/euthyne/internal/jcs"
)

const (
	ProofType          = "DataIntegrityProof"
	Cryptosuite        = "eddsa-jcs-2022"
	ProofPurpose       = "assertionMethod"
	proofValueName     = "proofValue"
	maxProofValueChars = 100
)

type ProofOptions struct {
	Created            time.Time
	VerificationMethod string
	ProofPurpose       string
}

func SignDocument(doc map[string]any, priv ed25519.PrivateKey, opts ProofOptions) (map[string]any, error) {
	if _, has := doc["proof"]; has {
		return nil, errors.New("document already carries a proof")
	}
	proof := map[string]any{
		"type":               ProofType,
		"cryptosuite":        Cryptosuite,
		"created":            opts.Created.UTC().Format(time.RFC3339),
		"verificationMethod": opts.VerificationMethod,
		"proofPurpose":       opts.ProofPurpose,
	}
	if ctx, ok := doc["@context"]; ok {
		proof["@context"] = ctx
	}
	hash, err := hashData(doc, proof)
	if err != nil {
		return nil, err
	}
	proof[proofValueName] = multibase(ed25519.Sign(priv, hash))
	return proof, nil
}

func VerifyDocument(secured map[string]any) (ed25519.PublicKey, error) {
	proof, ok := secured["proof"].(map[string]any)
	if !ok {
		return nil, errors.New("credential has no single proof object")
	}
	value, ok := proof[proofValueName].(string)
	if !ok {
		return nil, errors.New("proof has no proofValue")
	}
	if len(value) > maxProofValueChars {
		return nil, fmt.Errorf("proofValue of %d characters is too long for an Ed25519 signature", len(value))
	}
	sig, err := decodeMultibase(value)
	if err != nil {
		return nil, fmt.Errorf("proofValue: %w", err)
	}
	if len(sig) != ed25519.SignatureSize || multibase(sig) != value {
		return nil, errors.New("proofValue is not a canonical Ed25519 signature")
	}
	options := make(map[string]any, len(proof))
	for k, v := range proof {
		if k != proofValueName {
			options[k] = v
		}
	}
	unsecured := make(map[string]any, len(secured))
	for k, v := range secured {
		if k != "proof" {
			unsecured[k] = v
		}
	}
	if ctx, has := options["@context"]; has {
		if !contextPrefix(secured["@context"], ctx) {
			return nil, errors.New("proof @context is not a prefix of the credential @context")
		}
		unsecured["@context"] = ctx
	}
	if options["type"] != ProofType || options["cryptosuite"] != Cryptosuite {
		return nil, fmt.Errorf("proof is not a %s with cryptosuite %s", ProofType, Cryptosuite)
	}
	if options["proofPurpose"] != ProofPurpose {
		return nil, fmt.Errorf("proof purpose is not %s", ProofPurpose)
	}
	method, ok := options["verificationMethod"].(string)
	if !ok {
		return nil, errors.New("proof has no verificationMethod")
	}
	pub, err := ParseDIDKey(method)
	if err != nil {
		return nil, fmt.Errorf("verificationMethod: %w", err)
	}
	hash, err := hashData(unsecured, options)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, hash, sig) {
		return nil, errors.New("eddsa-jcs-2022 proof does not verify")
	}
	return pub, nil
}

func hashData(unsecured, proofConfig map[string]any) ([]byte, error) {
	if proofConfig["type"] != ProofType || proofConfig["cryptosuite"] != Cryptosuite {
		return nil, fmt.Errorf("proof is not a %s with cryptosuite %s", ProofType, Cryptosuite)
	}
	created, ok := proofConfig["created"].(string)
	if !ok {
		return nil, errors.New("proof has no created time")
	}
	if _, err := time.Parse(time.RFC3339, created); err != nil {
		return nil, fmt.Errorf("proof created %q is not an RFC 3339 date-time", created)
	}
	doc, err := canonical(unsecured)
	if err != nil {
		return nil, fmt.Errorf("canonicalize credential: %w", err)
	}
	cfg, err := canonical(proofConfig)
	if err != nil {
		return nil, fmt.Errorf("canonicalize proof configuration: %w", err)
	}
	cfgHash, docHash := sha256.Sum256(cfg), sha256.Sum256(doc)
	return append(cfgHash[:], docHash[:]...), nil
}

func canonical(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return jcs.Canonicalize(raw)
}

func contextPrefix(doc, prefix any) bool {
	d, dok := contextList(doc)
	p, pok := contextList(prefix)
	return dok && pok && len(p) <= len(d) && slices.Equal(d[:len(p)], p)
}

func contextList(v any) ([]string, bool) {
	switch x := v.(type) {
	case string:
		return []string{x}, true
	case []any:
		out := make([]string, len(x))
		for i, e := range x {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			out[i] = s
		}
		return out, true
	}
	return nil, false
}

func decodeDocument(raw []byte) (map[string]any, error) {
	var doc map[string]any
	if err := jsonv2.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse credential: %w", err)
	}
	if doc == nil {
		return nil, errors.New("credential is not a JSON object")
	}
	return doc, nil
}

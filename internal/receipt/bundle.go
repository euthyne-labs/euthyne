package receipt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

type Bundle struct {
	Envelope Envelope      `json:"envelope"`
	Log      LogProof      `json:"log"`
	Mandate  *MandateProof `json:"mandate,omitempty"`
	Anchor   *AnchorProof  `json:"anchor,omitempty"`
}

type AnchorProof struct {
	Checkpoint string   `json:"checkpoint"`
	Inclusion  [][]byte `json:"inclusion"`
	OTS        []byte   `json:"ots"`
}

type MandateProof struct {
	Credential json.RawMessage `json:"credential"`
	Log        LogProof        `json:"log"`
}

type LogProof struct {
	Index      uint64   `json:"index"`
	Checkpoint string   `json:"checkpoint"`
	Inclusion  [][]byte `json:"inclusion"`
}

func (b Bundle) Marshal() ([]byte, error) {
	out, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode bundle: %w", err)
	}
	return append(out, '\n'), nil
}

func ParseBundle(raw []byte) (Bundle, error) {
	var b Bundle
	if err := decodeStrict(raw, &b); err != nil {
		return Bundle{}, fmt.Errorf("decode bundle: %w", err)
	}
	canonical, err := json.Marshal(b)
	if err != nil {
		return Bundle{}, fmt.Errorf("re-encode bundle: %w", err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return Bundle{}, fmt.Errorf("compact bundle: %w", err)
	}
	if !bytes.Equal(compact.Bytes(), canonical) {
		return Bundle{}, errors.New("bundle is not in canonical form")
	}
	return b, nil
}

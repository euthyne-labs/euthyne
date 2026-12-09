//go:build js

package receipt

// Same JSON shape as dsse.Envelope; the dsse package imports x/crypto/ssh, too heavy for the wasm verifier.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

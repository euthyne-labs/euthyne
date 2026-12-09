//go:build !js

package receipt

import "github.com/secure-systems-lab/go-securesystemslib/dsse"

type (
	Envelope  = dsse.Envelope
	Signature = dsse.Signature
)

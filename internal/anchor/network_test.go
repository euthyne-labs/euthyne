//go:build otsnetwork

package anchor

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"flag"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/euthyne-labs/euthyne/internal/anchor/ots"
)

var update = flag.Bool("update", false, "rewrite the calendar fixtures in testdata from the public calendars")

func TestPublicHeaderSourcesConfirmOurBlockProof(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "block-100000-tx2.bin.ots"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := ots.ParseFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	at := f.Timestamp.All()[0]
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	h, err := Esplora{URLs: DefaultEsplora, HTTP: &http.Client{Timeout: 15 * time.Second}}.Header(ctx, at.Attestation.Height)
	if err != nil {
		t.Fatal(err)
	}
	if err := at.Attestation.VerifyHeader(at.Msg, h); err != nil {
		t.Fatal(err)
	}
}

func TestPublicCalendarsTakeAStamp(t *testing.T) {
	digest := make([]byte, 32)
	if _, err := rand.Read(digest); err != nil {
		t.Fatal(err)
	}
	if *update {
		content, err := os.ReadFile(filepath.Join("testdata", "calendars.txt"))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(content)
		digest = sum[:]
	}
	f, err := ots.NewFile(ots.OpSHA256, digest)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 20 * time.Second}
	answered := 0
	for _, url := range DefaultCalendars {
		stamp, err := Calendar{URL: url, HTTP: client}.Submit(ctx, digest)
		if err != nil {
			t.Logf("%s: %v", url, err)
			continue
		}
		for _, at := range stamp.All() {
			if !at.Attestation.IsPending() || !Allowlist(DefaultUpgradeFrom).Allows(at.Attestation.URI) {
				t.Fatalf("%s answered %s", url, at.Attestation)
			}
			if _, err := (Calendar{URL: at.Attestation.URI, HTTP: client}).Timestamp(ctx, at.Msg); !errors.Is(err, ErrPending) {
				t.Logf("%s upgrade right after submission: %v", at.Attestation.URI, err)
			}
		}
		if err := f.Timestamp.Merge(stamp); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s took the stamp", url)
		answered++
	}
	if answered < DefaultMinCalendars {
		t.Fatalf("%d calendars answered", answered)
	}
	if *update {
		writeFixture(t, "calendars.txt.ots", f)
	}
}

func TestPublicCalendarUpgradesOurProof(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "calendars.txt.ots"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := ots.ParseFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 20 * time.Second}
	for _, pending := range f.Timestamp.All() {
		upgraded, err := Calendar{URL: pending.Attestation.URI, HTTP: client}.Timestamp(ctx, pending.Msg)
		if errors.Is(err, ErrPending) {
			t.Logf("%s has not confirmed the commitment yet", pending.Attestation.URI)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Timestamp.Find(pending.Msg).Merge(upgraded); err != nil {
			t.Fatal(err)
		}
	}
	confirmed := 0
	for _, at := range f.Timestamp.All() {
		if !at.Attestation.IsBitcoin() {
			continue
		}
		h, err := Esplora{URLs: DefaultEsplora, HTTP: client}.Header(ctx, at.Attestation.Height)
		if err != nil {
			t.Fatal(err)
		}
		if err := at.Attestation.VerifyHeader(at.Msg, h); err != nil {
			t.Fatal(err)
		}
		t.Logf("confirmed in block %d at %s", at.Attestation.Height, h.Time())
		confirmed++
	}
	if confirmed == 0 {
		t.Fatal("no calendar upgraded the proof stamped for testdata/calendars.txt yet: Bitcoin confirms it a few hours after the stamp")
	}
	if *update {
		writeFixture(t, "calendars-confirmed.txt.ots", f)
	}
}

func writeFixture(t *testing.T, name string, f *ots.File) {
	t.Helper()
	raw, err := f.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("testdata", name), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote testdata/%s", name)
}

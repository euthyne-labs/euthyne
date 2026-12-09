package spool

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

func signer(t *testing.T) func(State) (dsse.Envelope, State, error) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return func(st State) (dsse.Envelope, State, error) {
		seq := st.Seq + 1
		env, err := receipt.Sign(key, receipt.PayloadType, fmt.Appendf(nil, `{"seq":%d,"prev":%q}`, seq, st.Prev))
		if err != nil {
			return dsse.Envelope{}, State{}, err
		}
		d, err := receipt.DigestOf(env)
		if err != nil {
			return dsse.Envelope{}, State{}, err
		}
		return env, State{Seq: seq, Prev: d.String(), Model: st.Model}, nil
	}
}

func TestAppendAssignsSequence(t *testing.T) {
	s := Spool{Home: t.TempDir()}
	build := signer(t)
	for want := uint64(1); want <= 3; want++ {
		e, err := s.Append("local", "sess-1", build)
		if err != nil {
			t.Fatal(err)
		}
		if e.Seq != want {
			t.Fatalf("seq = %d, want %d", e.Seq, want)
		}
		info, err := os.Stat(e.Path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("spool file mode = %v", info.Mode().Perm())
		}
	}
	pending, err := s.Pending()
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 3 || pending[0].Seq != 1 || pending[2].Seq != 3 {
		t.Fatalf("pending = %+v", pending)
	}
}

func TestConcurrentAppendsChain(t *testing.T) {
	s := Spool{Home: t.TempDir()}
	build := signer(t)
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Go(func() {
			if _, err := s.Append("local", "sess-1", build); err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	pending, err := s.Pending()
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != n {
		t.Fatalf("got %d entries, want %d", len(pending), n)
	}
	prev := ""
	for i, e := range pending {
		if e.Seq != uint64(i+1) {
			t.Fatalf("entry %d has seq %d", i, e.Seq)
		}
		env, err := ReadEnvelope(e.Path)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := receipt.DecodePayload(env)
		if err != nil {
			t.Fatal(err)
		}
		if want := fmt.Sprintf(`{"seq":%d,"prev":%q}`, e.Seq, prev); string(payload) != want {
			t.Fatalf("entry %d payload %s, want %s", i, payload, want)
		}
		d, err := receipt.DigestOf(env)
		if err != nil {
			t.Fatal(err)
		}
		prev = d.String()
	}
}

func TestMarkSentAndBundles(t *testing.T) {
	s := Spool{Home: t.TempDir()}
	e, err := s.Append("local", "sess-1", signer(t))
	if err != nil {
		t.Fatal(err)
	}
	env, err := ReadEnvelope(e.Path)
	if err != nil {
		t.Fatal(err)
	}
	sent, err := s.MarkSent(e, 41)
	if err != nil {
		t.Fatal(err)
	}
	record, err := ReadSent(sent.Path)
	if err != nil {
		t.Fatal(err)
	}
	if record.LogIndex != 41 || record.Envelope.Payload != env.Payload {
		t.Fatalf("sent record = %+v", record)
	}
	if _, err := os.Stat(e.Path); !os.IsNotExist(err) {
		t.Fatalf("pending file still present: %v", err)
	}
	pending, err := s.Pending()
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatalf("pending = %+v", pending)
	}
	all, err := s.Sent()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].Path != sent.Path {
		t.Fatalf("sent = %+v", all)
	}

	id := "rcpt_01K7ZQ8V3M4N5P6Q7R8S9T0V1W"
	if ok, err := s.HasBundle(id); err != nil || ok {
		t.Fatalf("HasBundle before write = %v, %v", ok, err)
	}
	path, err := s.WriteBundle(id, []byte("{}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(path) != id+".json" {
		t.Fatalf("bundle path = %s", path)
	}
	if ok, err := s.HasBundle(id); err != nil || !ok {
		t.Fatalf("HasBundle after write = %v, %v", ok, err)
	}
	if _, err := s.WriteBundle("../x", nil); err == nil {
		t.Fatal("WriteBundle accepted a path-like id")
	}
}

func TestRejectsUnsafeNames(t *testing.T) {
	s := Spool{Home: t.TempDir()}
	for _, name := range []string{"", "..", "../x", "a/b", ".hidden"} {
		if _, err := s.Append(name, "sess-1", signer(t)); err == nil {
			t.Fatalf("Append accepted org %q", name)
		}
		if _, err := s.Append("local", name, signer(t)); err == nil {
			t.Fatalf("Append accepted session %q", name)
		}
	}
}

func TestStateCarriesModel(t *testing.T) {
	s := Spool{Home: t.TempDir()}
	build := signer(t)
	setModel := func(st State) (dsse.Envelope, State, error) {
		env, next, err := build(st)
		next.Model = receipt.Model{ID: "claude-x", Source: receipt.ModelSourceHook}
		return env, next, err
	}
	if _, err := s.Append("local", "sess-1", setModel); err != nil {
		t.Fatal(err)
	}
	var seen receipt.Model
	if _, err := s.Append("local", "sess-1", func(st State) (dsse.Envelope, State, error) {
		seen = st.Model
		return build(st)
	}); err != nil {
		t.Fatal(err)
	}
	if seen.ID != "claude-x" {
		t.Fatalf("model not carried: %+v", seen)
	}
}

func TestAppendRecoversFromAStaleState(t *testing.T) {
	s := Spool{Home: t.TempDir()}
	build := signer(t)
	first, err := s.Append("local", "sess-1", build)
	if err != nil {
		t.Fatal(err)
	}
	firstRaw, err := os.ReadFile(first.Path)
	if err != nil {
		t.Fatal(err)
	}
	firstEnv, err := ReadEnvelope(first.Path)
	if err != nil {
		t.Fatal(err)
	}
	d1, err := receipt.DigestOf(firstEnv)
	if err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(filepath.Dir(first.Path), stateFile)
	crash := func() {
		t.Helper()
		if err := os.WriteFile(statePath, []byte(`{"seq":0}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	crash()
	var seen State
	second, err := s.Append("local", "sess-1", func(st State) (dsse.Envelope, State, error) {
		seen = st
		return build(st)
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.Seq != 2 || seen.Prev != d1.String() {
		t.Fatalf("after a crash: seq %d prev %q, want 2 and the digest of receipt 1", second.Seq, seen.Prev)
	}
	after, err := os.ReadFile(first.Path)
	if err != nil || !bytes.Equal(after, firstRaw) {
		t.Fatal("receipt 1 was overwritten")
	}

	pending, err := s.Pending()
	if err != nil {
		t.Fatal(err)
	}
	for i, e := range pending {
		if _, err := s.MarkSent(e, uint64(i)); err != nil {
			t.Fatal(err)
		}
	}
	crash()
	third, err := s.Append("local", "sess-1", build)
	if err != nil {
		t.Fatal(err)
	}
	if third.Seq != 3 {
		t.Fatalf("seq %d reused after the receipts moved to sent", third.Seq)
	}
}

func TestCreateNeverReplacesASpooledReceipt(t *testing.T) {
	s := Spool{Home: t.TempDir()}
	build := signer(t)
	first, err := s.Append("local", "sess-1", build)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Append("local", "sess-1", func(st State) (dsse.Envelope, State, error) {
		env, next, err := build(State{})
		next.Seq = st.Seq + 1
		if err := os.WriteFile(filepath.Join(filepath.Dir(first.Path), seqName(next.Seq)), []byte("squatter"), 0o600); err != nil {
			t.Fatal(err)
		}
		return env, next, err
	}); err == nil {
		t.Fatal("Append replaced a file that appeared under its seq")
	}
}

func TestMarkRejectedKeepsTheReason(t *testing.T) {
	s := Spool{Home: t.TempDir()}
	e, err := s.Append("local", "sess-1", signer(t))
	if err != nil {
		t.Fatal(err)
	}
	moved, err := s.MarkRejected(e, "bad_signature: test")
	if err != nil {
		t.Fatal(err)
	}
	pending, err := s.Pending()
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending = %v, %v", pending, err)
	}
	rejected, err := s.Rejected()
	if err != nil || len(rejected) != 1 || rejected[0].Path != moved.Path {
		t.Fatalf("rejected = %v, %v", rejected, err)
	}
	r, err := readRejected(moved.Path)
	if err != nil || r.Reason != "bad_signature: test" {
		t.Fatalf("record = %+v, %v", r, err)
	}
	if err := os.WriteFile(filepath.Join(s.Home, pendingDir, "local", "sess-1", stateFile), []byte(`{"seq":0}`), 0o600); err != nil {
		t.Fatal(err)
	}
	next, err := s.Append("local", "sess-1", signer(t))
	if err != nil || next.Seq != 2 {
		t.Fatalf("seq after a rejected receipt = %d, %v", next.Seq, err)
	}
}

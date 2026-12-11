package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/euthyne-labs/euthyne/internal/apiclient"
	"github.com/euthyne-labs/euthyne/internal/receipt"
	"golang.org/x/mod/sumdb/note"
)

const fakeOrg = "euthyne-labs"

type fakeDevice struct {
	fingerprint string
	consents    []apiclient.Consent
	withdrawn   bool
}

type fakeServer struct {
	url      string
	vkey     string
	recorder *bodyRecorder

	mu       sync.Mutex
	grants   map[string]string
	devices  map[string]*fakeDevice
	enrolled map[string]bool
}

func startFakeServer(t *testing.T) *fakeServer {
	t.Helper()
	_, vkey, err := note.GenerateKey(rand.Reader, "fake.euthyne.local/log")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeServer{vkey: vkey, grants: map[string]string{}, devices: map[string]*fakeDevice{}, enrolled: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/devices", f.enrol)
	mux.HandleFunc("POST /v1/device/consent", f.recordConsent)
	mux.HandleFunc("POST /v1/device/consent:withdraw", f.withdrawConsent)
	f.recorder = &bodyRecorder{next: mux}
	srv := httptest.NewServer(f.recorder)
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

func (f *fakeServer) endpoint() string { return f.url }

func (f *fakeServer) logKey() string { return f.vkey }

func (f *fakeServer) token(t *testing.T, human string) string {
	t.Helper()
	token := "eut_enr_" + rand.Text()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.grants[token] = human
	return token
}

func (f *fakeServer) withdrawn(device string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, d := range f.devices {
		if d.fingerprint == device {
			return d.withdrawn
		}
	}
	return false
}

func fakeReply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func fakeError(w http.ResponseWriter, status int, msg string) {
	fakeReply(w, status, map[string]string{"error": msg})
}

func validConsent(c apiclient.Consent) bool {
	_, err := time.Parse(time.RFC3339, c.AcceptedAt)
	return c.TextVersion != "" && c.Surface != "" && err == nil
}

func (f *fakeServer) authenticate(w http.ResponseWriter, r *http.Request) (*fakeDevice, bool) {
	d := f.devices[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	if d == nil || d.withdrawn {
		fakeError(w, http.StatusUnauthorized, "device token is unknown or revoked")
		return nil, false
	}
	return d, true
}

func (f *fakeServer) enrol(w http.ResponseWriter, r *http.Request) {
	var req apiclient.EnrolRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		fakeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Consent != nil && !validConsent(*req.Consent) {
		fakeError(w, http.StatusBadRequest, "consent needs a text version, a surface and an RFC 3339 acceptance time")
		return
	}
	pub, err := base64.StdEncoding.DecodeString(req.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		fakeError(w, http.StatusBadRequest, "public_key must be a base64 ed25519 public key")
		return
	}
	sig, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil || !ed25519.Verify(pub, apiclient.EnrolmentMessage(apiclient.TokenHash(req.Token), req.PublicKey), sig) {
		fakeError(w, http.StatusUnauthorized, "proof of possession of the device key does not verify")
		return
	}
	fingerprint := receipt.Fingerprint(pub)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.enrolled[fingerprint] {
		fakeError(w, http.StatusConflict, "device is already enrolled")
		return
	}
	human, ok := f.grants[req.Token]
	if !ok {
		fakeError(w, http.StatusUnauthorized, "enrolment token is unknown, used or expired")
		return
	}
	delete(f.grants, req.Token)
	d := &fakeDevice{fingerprint: fingerprint}
	if req.Consent != nil {
		d.consents = append(d.consents, *req.Consent)
	}
	deviceToken := "eut_dev_" + rand.Text()
	f.devices[deviceToken] = d
	f.enrolled[fingerprint] = true
	fakeReply(w, http.StatusCreated, apiclient.EnrolResponse{Device: fingerprint, Org: fakeOrg, Human: human, DeviceToken: deviceToken})
}

func (f *fakeServer) recordConsent(w http.ResponseWriter, r *http.Request) {
	var c apiclient.Consent
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil || !validConsent(c) {
		fakeError(w, http.StatusBadRequest, "consent needs a text version, a surface and an RFC 3339 acceptance time")
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.authenticate(w, r)
	if !ok {
		return
	}
	d.consents = append(d.consents, c)
	accepted, _ := time.Parse(time.RFC3339, c.AcceptedAt)
	fakeReply(w, http.StatusCreated, apiclient.ConsentRecord{
		ID: "cns_" + rand.Text(), Org: fakeOrg, Device: d.fingerprint, TextVersion: c.TextVersion,
		Surface: c.Surface, AcceptedAt: accepted, RecordedAt: time.Now().UTC(),
	})
}

func (f *fakeServer) withdrawConsent(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.authenticate(w, r)
	if !ok {
		return
	}
	d.withdrawn = true
	fakeReply(w, http.StatusOK, apiclient.ConsentWithdrawal{Device: d.fingerprint, Org: fakeOrg, Withdrawn: len(d.consents), WithdrawnAt: time.Now().UTC()})
}

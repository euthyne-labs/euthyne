package devicelogin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func fakeServer(t *testing.T, verification string, answers ...string) (*httptest.Server, *[]map[string]string) {
	t.Helper()
	var mu sync.Mutex
	var seen []map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		seen = append(seen, body)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/device/code":
			_ = json.NewEncoder(w).Encode(Code{DeviceCode: "dc", UserCode: "ABCD-EFGH", VerificationURI: verification, ExpiresIn: 900, Interval: 5})
		case "/v1/device/token":
			mu.Lock()
			next := answers[0]
			answers = answers[1:]
			mu.Unlock()
			if next == "ok" {
				_ = json.NewEncoder(w).Encode(Grant{EnrolmentToken: "eut_enr_secret", Org: "org_1", Human: "euthyne:u1", Device: "sha256:dev"})
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(problem{Code: next, Detail: "x"})
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

func TestDeviceFlowBacksOffOnSlowDown(t *testing.T) {
	srv, seen := fakeServer(t, "https://app.euthyne.com/device", "authorization_pending", "slow_down", "authorization_pending", "ok")
	c := Client{BaseURL: srv.URL}
	code, err := c.Start(context.Background(), CodeRequest{ClientName: "euthyne-cli", OS: "darwin/arm64", ClientVersion: "dev", PublicKey: "pk"})
	if err != nil {
		t.Fatal(err)
	}
	var waits []time.Duration
	clock := time.Unix(1760000000, 0)
	g, err := c.Wait(context.Background(), code, func() time.Time { return clock }, func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		clock = clock.Add(d)
		return nil
	})
	if err != nil || g.EnrolmentToken != "eut_enr_secret" || g.Org != "org_1" {
		t.Fatalf("grant %+v %v", g, err)
	}
	if !slices.Equal(waits, []time.Duration{5 * time.Second, 5 * time.Second, 10 * time.Second, 10 * time.Second}) {
		t.Fatalf("waits %v", waits)
	}
	if (*seen)[0]["public_key"] != "pk" || (*seen)[0]["client_version"] != "dev" || (*seen)[1]["device_code"] != "dc" {
		t.Fatalf("requests %v", *seen)
	}
}

func TestDeviceFlowStops(t *testing.T) {
	for answer, want := range map[string]error{"access_denied": ErrDenied, "expired_token": ErrExpired, "invalid_grant": ErrExpired} {
		srv, _ := fakeServer(t, "https://app.euthyne.com/device", answer)
		c := Client{BaseURL: srv.URL}
		code, err := c.Start(context.Background(), CodeRequest{})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Wait(context.Background(), code, time.Now, func(context.Context, time.Duration) error { return nil })
		if !errors.Is(err, want) {
			t.Fatalf("%s: %v", answer, err)
		}
		if strings.Contains(err.Error(), "dc") {
			t.Fatal("the device code leaked into an error")
		}
	}
	srv, _ := fakeServer(t, "https://app.euthyne.com/device", "authorization_pending", "authorization_pending")
	c := Client{BaseURL: srv.URL}
	code, _ := c.Start(context.Background(), CodeRequest{})
	clock := time.Unix(0, 0)
	code.ExpiresIn = 6
	_, err := c.Wait(context.Background(), code, func() time.Time { return clock }, func(_ context.Context, d time.Duration) error { clock = clock.Add(d); return nil })
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("expiry: %v", err)
	}
}

func TestVerificationURLMustBeSafe(t *testing.T) {
	for _, bad := range []string{"javascript:alert(1)", "file:///etc/passwd", "http://evil.example.com/device", "https://user:pw@app.euthyne.com/device"} {
		srv, _ := fakeServer(t, bad)
		if _, err := (Client{BaseURL: srv.URL}).Start(context.Background(), CodeRequest{}); err == nil {
			t.Fatalf("accepted verification URL %q", bad)
		}
	}
	for _, good := range []string{"https://app.euthyne.com/device", "http://127.0.0.1:3000/device"} {
		if _, err := SafeURL(good); err != nil {
			t.Fatalf("rejected %q: %v", good, err)
		}
	}
}

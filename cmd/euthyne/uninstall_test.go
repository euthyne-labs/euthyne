package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/config"
)

func TestUninstallAllWithdrawsConsentOnTheServer(t *testing.T) {
	srv := startFakeServer(t)
	m := enrolledMachine(t, srv)
	settings := filepath.Join(m.repo, ".claude", "settings.local.json")
	before, err := config.Load(m.home)
	if err != nil || before.Device == "" || !before.Consented() {
		t.Fatalf("config after init %+v %v", before, err)
	}

	t.Setenv("EUTHYNE_SERVER", "http://127.0.0.1:1")
	res := euthyne(t, "", append([]string{"uninstall", "--all", "--yes"}, m.global...)...)
	if res.code == 0 || !strings.Contains(res.stderr, "nothing was removed") {
		t.Fatalf("uninstall --all with the server down: exit %d %s%s", res.code, res.stdout, res.stderr)
	}
	if kept, err := config.Load(m.home); err != nil || !kept.Consented() || kept.Device != before.Device {
		t.Fatalf("a failed withdrawal changed the config: %+v %v", kept, err)
	}
	if raw, err := os.ReadFile(settings); err != nil || !strings.Contains(string(raw), "euthyne") {
		t.Fatalf("a failed withdrawal removed the hooks: %v", err)
	}

	t.Setenv("EUTHYNE_SERVER", "")
	res = euthyne(t, "", append([]string{"uninstall", "--all", "--yes"}, m.global...)...)
	if res.code != 0 || !strings.Contains(res.stdout, "Consent withdrawn on "+srv.url) {
		t.Fatalf("uninstall --all: exit %d %s%s", res.code, res.stdout, res.stderr)
	}
	if !srv.withdrawn(before.Device) {
		t.Fatalf("uninstall --all never withdrew consent for %s on the server", before.Device)
	}
	after, err := config.Load(m.home)
	if err != nil || after.Consent != nil || after.Device != "" || len(after.Repos) != 0 {
		t.Fatalf("config after withdrawal %+v %v", after, err)
	}

	token := srv.token(t, "")
	t.Chdir(m.repo)
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--no-otel", "--server", srv.url, "--token", token}, m.global...)...); res.code != 0 {
		t.Fatalf("init after a withdrawal: %s%s", res.stdout, res.stderr)
	}
	again, err := config.Load(m.home)
	if err != nil || again.Device == "" || again.Device == before.Device || !again.Consented() {
		t.Fatalf("re-enrolled config %+v %v", again, err)
	}
}

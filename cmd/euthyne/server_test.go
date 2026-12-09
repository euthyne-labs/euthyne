package main

import (
	"testing"

	"github.com/euthyne-labs/euthyne/internal/config"
)

func TestResolveServerPrecedence(t *testing.T) {
	enrolled := config.Config{Server: "https://enrolled.example"}
	cases := []struct {
		name, flag, env string
		cfg             config.Config
		want            string
	}{
		{"default is production", "", "", config.Config{}, "https://api.euthyne.com"},
		{"enrolled server beats the default", "", "", enrolled, "https://enrolled.example"},
		{"env beats the enrolled server", "", "http://127.0.0.1:8080", enrolled, "http://127.0.0.1:8080"},
		{"flag beats env", "https://flag.example", "http://127.0.0.1:8080", enrolled, "https://flag.example"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("EUTHYNE_SERVER", tc.env)
			if got := resolveServer(tc.flag, tc.cfg); got != tc.want {
				t.Fatalf("resolveServer = %q, want %q", got, tc.want)
			}
		})
	}
}

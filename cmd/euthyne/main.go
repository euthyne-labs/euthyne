package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"charm.land/fang/v2"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/spf13/cobra"
	"golang.org/x/mod/sumdb/note"
)

const (
	keystoreKeychain = "keychain"
	keystoreFile     = "file"
	keychainService  = "euthyne"
	defaultServer    = "https://api.euthyne.com"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

type exitError struct {
	code int
	err  error
}

func (e exitError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("exit status %d", e.code)
	}
	return e.err.Error()
}

func (e exitError) Unwrap() error { return e.err }

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	root := newRootCmd()
	root.SetArgs(args)
	root.SetIn(stdin)
	root.SetOut(stdout)
	root.SetErr(stderr)
	err := fang.Execute(ctx, root,
		fang.WithErrorHandler(handleError),
		fang.WithColorSchemeFunc(colorScheme),
		fang.WithNotifySignal(os.Interrupt),
		fang.WithVersion(version),
		fang.WithCommit(commit),
	)
	return exitCode(err)
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var exit exitError
	if errors.As(err, &exit) {
		return exit.code
	}
	return 1
}

func handleError(w io.Writer, _ fang.Styles, err error) {
	var exit exitError
	if errors.As(err, &exit) && exit.err == nil {
		return
	}
	u := ui{out: w, p: terminalPalette(w)}
	u.fail("%s", err.Error())
	if isUsageError(err) {
		u.println(u.muted("Try --help for usage."))
	}
}

func isUsageError(err error) bool {
	for _, prefix := range []string{"unknown command", "unknown flag", "unknown shorthand", "accepts ", "requires ", "invalid argument"} {
		if strings.HasPrefix(err.Error(), prefix) {
			return true
		}
	}
	return false
}

var (
	pinnedLogKey string
	version      = "dev"
	commit       string
)

type globals struct {
	home     string
	keystore string
	logKey   string
	run      *hookState
}

type trustedKey struct {
	vkey     string
	verifier note.Verifier
}

func (g *globals) trustedLogKey(u ui) (trustedKey, error) {
	vkey, source := pinnedLogKey, "built into this binary"
	switch {
	case g.logKey != "":
		vkey, source = g.logKey, "--log-key"
	case os.Getenv("EUTHYNE_LOG_KEY") != "":
		vkey, source = os.Getenv("EUTHYNE_LOG_KEY"), "EUTHYNE_LOG_KEY"
	default:
		if cfg, err := config.Load(g.home); err == nil && cfg.LogKey != "" {
			vkey, source = cfg.LogKey, "the key trusted at euthyne init"
		}
	}
	if vkey == "" {
		return trustedKey{}, errors.New("no trusted log key: this build has none built in, pass --log-key or set EUTHYNE_LOG_KEY")
	}
	verifier, err := note.NewVerifier(strings.TrimSpace(vkey))
	if err != nil {
		return trustedKey{}, fmt.Errorf("parse log key from %s: %w", source, err)
	}
	if pinnedLogKey != "" && strings.TrimSpace(vkey) != pinnedLogKey {
		u.warn("Trusting log key %s from %s instead of the one built into this binary", verifier.Name(), source)
	}
	return trustedKey{vkey: strings.TrimSpace(vkey), verifier: verifier}, nil
}

func (g *globals) explicitLogKey() string {
	if g.logKey != "" {
		return strings.TrimSpace(g.logKey)
	}
	return strings.TrimSpace(os.Getenv("EUTHYNE_LOG_KEY"))
}

func (g *globals) stateDir() (string, error) {
	if g.home == "" {
		return "", errors.New("no state directory: set --home or EUTHYNE_HOME")
	}
	return g.home, nil
}

func (g *globals) keyStore() (keys.KeyStore, error) {
	switch g.keystore {
	case keystoreKeychain:
		return keys.Keychain{Service: keychainService}, nil
	case keystoreFile:
		return keys.FileStore{Dir: filepath.Join(g.home, "keys")}, nil
	}
	return nil, fmt.Errorf("unknown keystore %q, want %s or %s", g.keystore, keystoreKeychain, keystoreFile)
}

func newRootCmd() *cobra.Command {
	g := &globals{}
	root := &cobra.Command{
		Use:   "euthyne",
		Short: "Signed receipts for what coding agents do",
		Long:  "Euthyne signs a receipt for every agent action on this machine, logs it in a public transparency log, and verifies receipts offline.",
	}
	root.PersistentFlags().StringVar(&g.home, "home", defaultHome(), "state directory (env EUTHYNE_HOME)")
	root.PersistentFlags().StringVar(&g.keystore, "keystore", envOr("EUTHYNE_KEYSTORE", keystoreKeychain), "where device keys live: keychain or file (env EUTHYNE_KEYSTORE)")
	root.PersistentFlags().StringVar(&g.logKey, "log-key", "", "log verifier key to trust instead of the one built into this binary (env EUTHYNE_LOG_KEY)")
	root.AddCommand(
		newInitCmd(g),
		newLoginCmd(g),
		newStatusCmd(g),
		newHookCmd(g),
		newSyncCmd(g),
		newVerifyCmd(g),
		newRevealCmd(g),
		newMandateCmd(g),
		newPolicyCmd(g),
		newUninstallCmd(g),
		newOtelCmd(g),
		newBenchCmd(g),
	)
	return root
}

func defaultHome() string {
	if v := os.Getenv("EUTHYNE_HOME"); v != "" {
		return v
	}
	if v := os.Getenv("XDG_DATA_HOME"); v != "" {
		return filepath.Join(v, "euthyne")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".local", "share", "euthyne")
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

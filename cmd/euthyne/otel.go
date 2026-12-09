package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/euthyne-labs/euthyne/internal/capture"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/otel"
	"github.com/spf13/cobra"
)

const (
	receiverIdle    = 30 * time.Minute
	receiverTick    = 2 * time.Second
	receiverLogName = "otel.log"
	maxReceiverLog  = 1 << 20
)

func newOtelCmd(g *globals) *cobra.Command {
	var port int
	cmd := &cobra.Command{
		Use:    "otel",
		Short:  "Run the local OpenTelemetry receiver (started by hooks)",
		Long:   "Listens on 127.0.0.1 for Claude Code's OTLP/HTTP JSON exports, keeps only tokens, cost, duration, model and session ids for sessions this device records, and signs a usage summary for usage that arrives after a session ended. Exits 30 minutes after the last live session. Hooks start it on demand; it never blocks them.",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := g.stateDir()
			if err != nil {
				return err
			}
			return runReceiver(cmd.Context(), home, port, receiverIdle)
		},
	}
	cmd.Flags().IntVar(&port, "port", otel.DefaultPort, "port on 127.0.0.1")
	return cmd
}

func runReceiver(ctx context.Context, home string, port int, idle time.Duration) error {
	cfg, err := config.Load(home)
	if err != nil || !cfg.Consented() {
		return err
	}
	unlock, ok, err := lockReceiver(home)
	if err != nil || !ok {
		return err
	}
	defer func() { _ = unlock() }()
	logger, closeLog, err := receiverLogger(home)
	if err != nil {
		return err
	}
	defer closeLog()

	if _, err := otel.ReadSecret(home); err != nil {
		logger.Error("no usable receiver secret, not listening", "err", err)
		return fmt.Errorf("receiver secret: %w", err)
	}
	ln, err := net.Listen("tcp", otel.Addr(port))
	if err != nil {
		logger.Error("cannot listen", "port", port, "err", err)
		_ = os.WriteFile(filepath.Join(home, otel.FailedMarker), []byte(err.Error()+"\n"), 0o600)
		return fmt.Errorf("listen on 127.0.0.1:%d: %w", port, err)
	}
	if err := os.Remove(filepath.Join(home, otel.FailedMarker)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		logger.Warn("clear failure marker", "err", err)
	}
	cache := keys.SessionCache{Dir: filepath.Join(home, "sessions")}
	recv := &otel.Receiver{
		Store:  otel.Store{Dir: filepath.Join(home, "usage")},
		Secret: func() (string, error) { return otel.ReadSecret(home) },
		Known:  cache.RecordsUsage,
		Logger: logger,
	}
	recv.Touch()
	srv := &http.Server{Handler: recv.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	logger.Info("receiver listening", "addr", ln.Addr().String())

	capCfg := capture.Config{Home: home, Trusted: cfg, Now: time.Now, Random: rand.Reader}
	lastLive := time.Now()
	ticker := time.NewTicker(receiverTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return shutdown(srv)
		case err := <-served:
			if !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("serve OTLP: %w", err)
			}
			return nil
		case now := <-ticker.C:
			live, ended, err := cache.Live()
			if err != nil {
				logger.Warn("list sessions", "err", err)
			}
			for _, id := range ended {
				if rec, signed, err := capture.RecordUsage(capCfg, id); err != nil {
					logger.Warn("sign usage summary", "session", id, "err", err)
				} else if signed {
					logger.Info("usage summary signed", "session", id, "receipt", rec.ID)
				}
			}
			if err := cache.SweepExpired(now); err != nil {
				logger.Warn("sweep sessions", "err", err)
			}
			if len(live)+len(ended) > 0 {
				lastLive = now
			}
			if now.Sub(lastLive) > idle && now.Sub(recv.LastActivity()) > idle {
				logger.Info("no live session, exiting")
				return shutdown(srv)
			}
		}
	}
}

func lockReceiver(home string) (func() error, bool, error) {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, false, fmt.Errorf("create %s: %w", home, err)
	}
	for range 10 {
		unlock, ok, err := otel.TryLock(filepath.Join(home, otel.LockFile))
		if err != nil || ok {
			return unlock, ok, err
		}
		time.Sleep(30 * time.Millisecond)
	}
	return nil, false, nil
}

func receiverLogger(home string) (*slog.Logger, func(), error) {
	path := filepath.Join(home, receiverLogName)
	flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if info, err := os.Stat(path); err == nil && info.Size() > maxReceiverLog {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", path, err)
	}
	return slog.New(slog.NewTextHandler(f, nil)), func() { _ = f.Close() }, nil
}

func shutdown(srv *http.Server) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("stop OTLP receiver: %w", err)
	}
	if err := srv.Close(); err != nil {
		return fmt.Errorf("close OTLP receiver: %w", err)
	}
	return nil
}

package otel

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const (
	LockFile     = "otel.lock"
	FailedMarker = "otel.failed"
	retryAfter   = 5 * time.Minute
)

func EnsureRunning(home string, now time.Time, spawn func() error) (bool, error) {
	unlock, free, err := TryLock(filepath.Join(home, LockFile))
	if err != nil {
		return false, err
	}
	if !free {
		return false, nil
	}
	if err := unlock(); err != nil {
		return false, err
	}
	info, err := os.Stat(filepath.Join(home, FailedMarker))
	switch {
	case err == nil && now.Sub(info.ModTime()) < retryAfter:
		return false, nil
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return false, err
	}
	return true, spawn()
}

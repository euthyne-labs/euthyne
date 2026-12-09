package otel

import "github.com/euthyne-labs/euthyne/internal/fsutil"

func TryLock(path string) (func() error, bool, error) {
	return fsutil.TryLock(path)
}

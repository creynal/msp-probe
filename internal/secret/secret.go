// Package secret reads the small files that hold credentials.
package secret

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrExposed means that other accounts can read a secret.
var ErrExposed = errors.New("accessible to other accounts")

const maxSize = 64 << 10

// ReadFile reads a small file. A secret must not be readable by others.
func ReadFile(path string, private bool) ([]byte, error) {
	info, err := os.Stat(path) // before opening: a FIFO would block
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxSize {
		return nil, fmt.Errorf("%s: expected a regular file of at most 64 KiB", path)
	}
	if perm := info.Mode().Perm(); private && perm&0o077 != 0 && !managed(path) {
		return nil, fmt.Errorf("%s: %w (mode %04o), expected 0600", path, ErrExposed, perm)
	}
	return os.ReadFile(path)
}

// managed recognizes the systemd credentials: their directory is private,
// but an access list makes their mode look wider.
func managed(path string) bool {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	return dir != "" && filepath.Dir(path) == filepath.Clean(dir)
}

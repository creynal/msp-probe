// Package secret reads the small files that hold credentials.
package secret

import (
	"fmt"
	"os"
	"path/filepath"
)

const maxSize = 64 << 10

// ReadFile reads a small file. A secret must not be readable by others.
func ReadFile(path string, private bool) ([]byte, error) {
	info, err := os.Stat(path) // before opening: a FIFO would block
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxSize {
		return nil, fmt.Errorf("%s : fichier ordinaire de 64 Kio au plus attendu", path)
	}
	if perm := info.Mode().Perm(); private && perm&0o077 != 0 && !managed(path) {
		return nil, fmt.Errorf("%s : accessible à d'autres comptes (mode %04o), 0600 attendu", path, perm)
	}
	return os.ReadFile(path)
}

// managed recognizes the systemd credentials: their directory is private,
// but an access list makes their mode look wider.
func managed(path string) bool {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	return dir != "" && filepath.Dir(path) == filepath.Clean(dir)
}

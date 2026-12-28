//go:build unix

package retention

import "golang.org/x/sys/unix"

// FreeSpace returns what an ordinary account may still write below path.
func FreeSpace(path string) (int64, error) {
	var s unix.Statfs_t
	if err := unix.Statfs(path, &s); err != nil {
		return 0, err
	}
	return int64(s.Bavail) * int64(s.Bsize), nil
}

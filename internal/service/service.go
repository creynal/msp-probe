// Package service installs the probe as a systemd unit. Installing again
// changes nothing that is already right.
package service

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/creynal/msp-probe/internal/config"
)

// Installed paths, also used by the unit and by the RMM.
const (
	Binary     = "/usr/local/bin/probe"
	ConfigDir  = "/etc/probe"
	ConfigFile = ConfigDir + "/config.toml"
	StateDir   = "/var/lib/probe"
	UnitName   = "probe.service"
	unitFile   = "/etc/systemd/system/" + UnitName

	account = "probe"
)

//go:embed probe.service
var unit []byte

// Installer changes the system below Root. Tests replace every field.
type Installer struct {
	Root   string
	Run    func(name string, args ...string) error
	Lookup func(account string) (uid, gid int, err error)
	Chown  func(path string, uid, gid int) error
	Owner  func(path string, info fs.FileInfo) (uid, gid int)
}

// Install puts a binary, its configuration, the account, the directories and
// the unit in place. It returns what changed. It does not start the service.
func (i Installer) Install(binary string, text []byte) (changes []string, err error) {
	// Everything is checked before the first change.
	cfg, err := config.Parse(text)
	if err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	if cfg.Storage.StateDir != StateDir {
		return nil, fmt.Errorf("storage.state_dir: the systemd service uses %s", StateDir)
	}
	program, err := os.ReadFile(binary)
	if err != nil {
		return nil, err
	}

	if _, _, err := i.Lookup(account); err != nil {
		if err := i.Run("systemd-sysusers", "--inline", `u probe - "Network probe" `+StateDir); err != nil {
			return nil, err
		}
		changes = append(changes, "account "+account)
	}
	uid, gid, err := i.Lookup(account)
	if err != nil {
		return changes, err
	}
	if uid == 0 {
		return changes, fmt.Errorf("account %s is root", account)
	}

	done := func(what string, changed bool, stepErr error) {
		if changed {
			changes = append(changes, what)
		}
		if err == nil {
			err = stepErr
		}
	}
	dir := func(path string, mode fs.FileMode, uid, gid int) {
		if err == nil {
			changed, stepErr := i.dir(path, mode, uid, gid)
			done(path, changed, stepErr)
		}
	}
	file := func(path string, data []byte, mode fs.FileMode, uid, gid int) {
		if err == nil {
			changed, stepErr := i.file(path, data, mode, uid, gid)
			done(path, changed, stepErr)
		}
	}
	dir(ConfigDir, 0o750, 0, gid)
	dir(StateDir, 0o700, uid, gid)
	// The secrets put there by the RMM: readable by the service only.
	type protected struct {
		path string
		mode fs.FileMode
		uid  int
	}
	files := []protected{{cfg.Sync.ClientKey, 0o600, uid}, {cfg.Sync.TokenFile, 0o600, uid}, {cfg.Sync.ClientCert, 0o640, 0}, {cfg.Sync.CAFile, 0o640, 0},
		{cfg.Directory.PasswordFile, 0o600, uid}, {cfg.Directory.CAFile, 0o640, 0},
		{cfg.DHCPWindows.File, 0o640, 0}}
	for _, s := range cfg.SNMP {
		for _, path := range []string{s.AuthFile, s.PrivFile, s.CommunityFile} {
			files = append(files, protected{path, 0o600, uid})
		}
	}
	for _, s := range files {
		if err != nil || filepath.Dir(s.path) != ConfigDir {
			continue // elsewhere, the administrator decides
		}
		changed, stepErr := i.rights(s.path, s.mode, s.uid, gid)
		if errors.Is(stepErr, fs.ErrNotExist) {
			stepErr = nil // may come later; the status will tell
		}
		done(s.path, changed, stepErr)
	}
	file(ConfigFile, text, 0o640, 0, gid)
	file(Binary, program, 0o755, 0, 0)
	before := len(changes)
	file(unitFile, unit, 0o644, 0, 0)
	if err != nil {
		return changes, err
	}
	if len(changes) > before {
		if err := i.Run("systemctl", "daemon-reload"); err != nil {
			return changes, err
		}
	}
	return changes, i.Run("systemctl", "enable", "--quiet", UnitName)
}

// Secret writes a file that only the service can read, once installed.
func (i Installer) Secret(name string, data []byte) (changed bool, err error) {
	uid, gid, err := i.Lookup(account)
	if err != nil {
		return false, err
	}
	return i.file(name, data, 0o600, uid, gid)
}

func (i Installer) path(p string) string { return filepath.Join(i.Root, p) }

func (i Installer) dir(name string, mode fs.FileMode, uid, gid int) (changed bool, err error) {
	path := i.path(name)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		if err := os.Mkdir(path, 0o700); err != nil {
			return false, err
		}
		changed = true
	}
	info, err := os.Lstat(path)
	if err != nil {
		return changed, err
	}
	if !info.IsDir() {
		return changed, fmt.Errorf("%s is not a directory", name)
	}
	fixed, err := i.fix(path, info, mode, uid, gid)
	return changed || fixed, err
}

// rights only touches a regular file: a link could lead anywhere.
func (i Installer) rights(name string, mode fs.FileMode, uid, gid int) (changed bool, err error) {
	path := i.path(name)
	info, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("%s is not a regular file", name)
	}
	return i.fix(path, info, mode, uid, gid)
}

func (i Installer) fix(path string, info fs.FileInfo, mode fs.FileMode, uid, gid int) (changed bool, err error) {
	if u, g := i.Owner(path, info); u != uid || g != gid {
		if err := i.Chown(path, uid, gid); err != nil {
			return false, err
		}
		changed = true
	}
	if info.Mode().Perm() != mode {
		return true, os.Chmod(path, mode)
	}
	return changed, nil
}

// file replaces the content atomically: a power cut leaves the old or the
// new one, and a running binary is not disturbed.
func (i Installer) file(name string, data []byte, mode fs.FileMode, uid, gid int) (changed bool, err error) {
	path := i.path(name)
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return i.rights(name, mode, uid, gid)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(f.Name()) // no effect once renamed
	_, err = f.Write(data)
	if err := errors.Join(err, i.Chown(f.Name(), uid, gid), f.Chmod(mode), f.Sync(), f.Close()); err != nil {
		return false, err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return false, err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return true, err
	}
	return true, errors.Join(d.Sync(), d.Close())
}

// commandError keeps the explanation of a failed command.
func commandError(name string, output []byte, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(output)))
}

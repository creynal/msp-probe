package service

import (
	"errors"
	"io/fs"
	"os"
)

// backupDir belongs to deploy/probe-rmm.sh.
const backupDir = "/var/backups/probe"

// Accounts of persons start here on Debian and Ubuntu.
const firstPerson = 1000

// installedPaths are in the order of the removal.
var installedPaths = []string{unitFile, unitFile + ".d", Binary, ConfigDir, StateDir, backupDir}

func (i Installer) present(name string) bool {
	_, err := os.Lstat(i.path(name))
	return !errors.Is(err, fs.ErrNotExist)
}

// Installed reports whether anything of the probe is on this system.
func (i Installer) Installed() bool {
	for _, p := range installedPaths {
		if i.present(p) {
			return true
		}
	}
	return false
}

// Uninstall stops the service, then deletes everything that belongs to the
// probe, including its identity and its data. It returns what it removed.
func (i Installer) Uninstall() (removed []string, err error) {
	if i.present(unitFile) {
		// A running service would write its state again.
		if err := i.Run("systemctl", "disable", "--now", UnitName); err != nil {
			return nil, err
		}
	}
	unitRemoved := false
	for _, p := range installedPaths {
		if !i.present(p) {
			continue
		}
		if stepErr := os.RemoveAll(i.path(p)); stepErr != nil {
			err = errors.Join(err, stepErr) // the rest must go all the same
			continue
		}
		removed = append(removed, p)
		unitRemoved = unitRemoved || p == unitFile
	}
	if unitRemoved {
		err = errors.Join(err, i.Run("systemctl", "daemon-reload"))
	}
	if uid, _, lookupErr := i.Lookup(account); lookupErr == nil && uid > 0 && uid < firstPerson {
		if stepErr := i.Run("userdel", account); stepErr != nil {
			err = errors.Join(err, stepErr)
		} else {
			removed = append(removed, "account "+account)
		}
	}
	return removed, err
}

package service

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
)

// System installs on this machine.
func System() (Installer, error) {
	if os.Geteuid() != 0 {
		return Installer{}, errors.New("à lancer en root")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return Installer{}, errors.New("systemd n'est pas actif sur cette machine")
	}
	return Installer{
		Root: "/",
		Run: func(name string, args ...string) error {
			output, err := exec.Command(name, args...).CombinedOutput()
			return commandError(name, output, err)
		},
		Lookup: func(account string) (uid, gid int, err error) {
			u, err := user.Lookup(account)
			if err != nil {
				return 0, 0, err
			}
			uid, uidErr := strconv.Atoi(u.Uid)
			gid, gidErr := strconv.Atoi(u.Gid)
			return uid, gid, errors.Join(uidErr, gidErr)
		},
		Chown: os.Lchown,
		Owner: func(_ string, info fs.FileInfo) (uid, gid int) {
			s := info.Sys().(*syscall.Stat_t)
			return int(s.Uid), int(s.Gid)
		},
	}, nil
}

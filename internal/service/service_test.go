package service

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const local = "mode = \"local\"\n[inventory]\ninterfaces = [\"eth0\"]\nsegments = [\"192.168.1.0/24\"]\n"

type system struct {
	Installer
	t        *testing.T
	created  bool
	commands []string
	owners   map[string][2]int
}

func newSystem(t *testing.T) *system {
	s := &system{t: t, owners: make(map[string][2]int)}
	root := t.TempDir()
	for _, dir := range []string{"etc/systemd/system", "usr/local/bin", "var/lib"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	s.Installer = Installer{Root: root,
		Run: func(name string, args ...string) error {
			s.commands = append(s.commands, name+" "+strings.Join(args, " "))
			s.created = s.created || name == "systemd-sysusers"
			return nil
		},
		Lookup: func(string) (int, int, error) {
			if !s.created {
				return 0, 0, errors.New("unknown account")
			}
			return 990, 991, nil
		},
		Chown: func(path string, uid, gid int) error {
			// The temporary file takes the name of its target.
			dir, name := filepath.Split(path)
			if strings.HasPrefix(name, ".") {
				name, _, _ = strings.Cut(name[1:], "-")
			}
			s.owners[dir+name] = [2]int{uid, gid}
			return nil
		},
		Owner: func(path string, _ fs.FileInfo) (int, int) { o := s.owners[path]; return o[0], o[1] },
	}
	return s
}

func (s *system) install(binary, configPath string) ([]string, error) {
	s.t.Helper()
	text, err := os.ReadFile(configPath)
	if err != nil {
		s.t.Fatal(err)
	}
	return s.Install(binary, text)
}

func (s *system) source(name, text string) string {
	s.t.Helper()
	path := filepath.Join(s.t.TempDir(), name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		s.t.Fatal(err)
	}
	return path
}

func (s *system) want(name string, mode fs.FileMode, uid, gid int, content string) {
	s.t.Helper()
	info, err := os.Stat(s.path(name))
	if err != nil {
		s.t.Error(err)
		return
	}
	if u, g := s.Owner(s.path(name), info); info.Mode().Perm() != mode || u != uid || g != gid {
		s.t.Errorf("%s: %v %d:%d, want %v %d:%d", name, info.Mode().Perm(), u, g, mode, uid, gid)
	}
	if content != "" {
		if text, _ := os.ReadFile(s.path(name)); string(text) != content {
			s.t.Errorf("%s = %q", name, text)
		}
	}
}

func TestInstall(t *testing.T) {
	s := newSystem(t)
	binary, cfg := s.source("new-probe", "v1"), s.source("site.toml", local)
	changes, err := s.install(binary, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"account probe", ConfigDir, StateDir, ConfigFile, Binary, unitFile}; !slices.Equal(changes, want) {
		t.Errorf("changes = %q", changes)
	}
	s.want(ConfigDir, 0o750, 0, 991, "")
	s.want(StateDir, 0o700, 990, 991, "")
	s.want(ConfigFile, 0o640, 0, 991, local)
	s.want(Binary, 0o755, 0, 0, "v1")
	s.want(unitFile, 0o644, 0, 0, string(unit))
	if last := s.commands[len(s.commands)-1]; last != "systemctl enable --quiet probe.service" {
		t.Errorf("commands = %q", s.commands)
	}

	// Again, from the installed files: nothing changes.
	s.commands = nil
	changes, err = s.install(s.path(Binary), s.path(ConfigFile))
	if err != nil || len(changes) != 0 || len(s.commands) != 1 {
		t.Errorf("second time: %q, %q, %v", changes, s.commands, err)
	}

	// An upgrade only replaces the binary, and repairs the rights.
	if err := os.Chmod(s.path(ConfigFile), 0o666); err != nil {
		t.Fatal(err)
	}
	changes, err = s.install(s.source("p", "v2"), s.path(ConfigFile))
	if want := []string{ConfigFile, Binary}; err != nil || !slices.Equal(changes, want) {
		t.Errorf("upgrade: %q, %v", changes, err)
	}
	s.want(Binary, 0o755, 0, 0, "v2")
	s.want(ConfigFile, 0o640, 0, 991, local)
	if left, _ := filepath.Glob(s.path("/usr/local/bin/.*")); len(left) != 0 {
		t.Errorf("left behind: %q", left)
	}
}

func TestInstallSecrets(t *testing.T) {
	s := newSystem(t)
	cfg := s.source("c", strings.Replace(local, "local", "sync", 1)+
		"[sync]\nhost = \"ingest.example.test\"\ncustomer = \"acme\"\nsite = \"headquarters\"\nclient_cert = \"/etc/probe/client.pem\"\nclient_key = \"/etc/probe/client.key\"\nca_file = \"/srv/ca.pem\"\n")
	if err := os.Mkdir(s.path(ConfigDir), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"client.pem", "client.key"} {
		if err := os.WriteFile(s.path(ConfigDir+"/"+name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.install(s.source("p", "v1"), cfg); err != nil {
		t.Fatal(err)
	}
	s.want(ConfigDir+"/client.key", 0o600, 990, 991, "x")
	s.want(ConfigDir+"/client.pem", 0o640, 0, 991, "x")

	// A link is not followed.
	if err := errors.Join(os.Remove(s.path(ConfigDir+"/client.key")), os.Symlink("/etc/shadow", s.path(ConfigDir+"/client.key"))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.install(s.source("p", "v1"), cfg); err == nil {
		t.Error("a link was accepted")
	}
}

func TestInstallCollectorSecrets(t *testing.T) {
	s := newSystem(t)
	cfg := s.source("c", local+`[directory]
server = "dc1.corp.test"
address = "192.168.1.10"
base_dn = "DC=corp,DC=test"
bind_user = "a@corp.test"
password_file = "/etc/probe/ad-password"
ca_file = "/etc/probe/ad-ca.pem"
[dhcp_windows]
file = "/etc/probe/dhcp-windows.csv"
[[snmp]]
name = "a"
address = "192.168.1.2"
user = "u"
auth_password_file = "/etc/probe/snmp-auth"
priv_password_file = "/etc/probe/snmp-priv"
[[snmp]]
name = "b"
address = "192.168.1.3"
version = "2c"
community_file = "/etc/probe/snmp-community"
`)
	if err := os.Mkdir(s.path(ConfigDir), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ad-password", "ad-ca.pem", "dhcp-windows.csv", "snmp-auth", "snmp-priv", "snmp-community"} {
		if err := os.WriteFile(s.path(ConfigDir+"/"+name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.install(s.source("p", "v1"), cfg); err != nil {
		t.Fatal(err)
	}
	s.want(ConfigDir+"/ad-password", 0o600, 990, 991, "x")
	s.want(ConfigDir+"/ad-ca.pem", 0o640, 0, 991, "x")
	s.want(ConfigDir+"/dhcp-windows.csv", 0o640, 0, 991, "x")
	for _, name := range []string{"snmp-auth", "snmp-priv", "snmp-community"} {
		s.want(ConfigDir+"/"+name, 0o600, 990, 991, "x")
	}
}

func TestInstallRefusesBeforeChanging(t *testing.T) {
	for name, text := range map[string]string{
		"invalid": "mode = \"local\"\n", "other state": local + "[storage]\nstate_dir = \"/srv/probe\"\n",
	} {
		s := newSystem(t)
		changes, err := s.install(s.source("p", "v1"), s.source("c", text))
		if _, statErr := os.Stat(s.path(ConfigDir)); err == nil || len(changes)+len(s.commands) != 0 || statErr == nil {
			t.Errorf("%s: %q, %q, %v", name, changes, s.commands, err)
		}
	}
}

func TestUninstall(t *testing.T) {
	s := newSystem(t)
	if s.Installed() {
		t.Error("installed on an empty system")
	}
	if _, err := s.install(s.source("p", "v1"), s.source("c", local)); err != nil {
		t.Fatal(err)
	}
	kept := s.path("/var/lib/other")
	for _, dir := range []string{s.path(backupDir + "/last"), s.path(unitFile + ".d"), kept, s.path(StateDir + "/tsnet")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// A link is removed, not what it leads to.
	if err := errors.Join(os.WriteFile(kept+"/file", nil, 0o600), os.Symlink(kept, s.path(ConfigDir+"/link"))); err != nil {
		t.Fatal(err)
	}
	if !s.Installed() {
		t.Error("installation not seen")
	}

	// A service that does not stop keeps everything.
	run := s.Run
	s.Run = func(name string, args ...string) error { return errors.New("no") }
	if removed, err := s.Uninstall(); err == nil || len(removed) != 0 {
		t.Errorf("service still running: %q, %v", removed, err)
	}
	s.want(Binary, 0o755, 0, 0, "v1")

	s.Run, s.commands = run, nil
	removed, err := s.Uninstall()
	if want := []string{unitFile, unitFile + ".d", Binary, ConfigDir, StateDir, backupDir, "account probe"}; err != nil || !slices.Equal(removed, want) {
		t.Errorf("removed = %q, %v", removed, err)
	}
	if want := []string{"systemctl disable --now probe.service", "systemctl daemon-reload", "userdel probe"}; !slices.Equal(s.commands, want) {
		t.Errorf("commands = %q", s.commands)
	}
	if s.Installed() {
		t.Error("something is left")
	}
	if _, err := os.Stat(kept + "/file"); err != nil {
		t.Errorf("outside the probe: %v", err)
	}

	// The account of a person is never deleted.
	s.Lookup = func(string) (int, int, error) { return 1000, 1000, nil }
	s.commands = nil
	if removed, err := s.Uninstall(); err != nil || len(removed) != 0 || slices.Contains(s.commands, "userdel probe") {
		t.Errorf("account of a person: %q, %q, %v", removed, s.commands, err)
	}
}

// Package deploy only holds the tests of the shipped scripts.
package deploy

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// machine is a temporary root with fake system tools. The real "probe
// install" has its own tests, and systemd is only tried in the lab VM.
type machine struct {
	t                    *testing.T
	root, script, digest string
	env                  []string
}

const fakeProbe = `#!/bin/bash
# build %s
echo "probe $*" >>"$PROBE_ROOT/log"
case $1 in
version) echo "probe %[1]s" ;;
status) echo "Installation OK"; [[ ! -e $PROBE_ROOT/refused ]] || exit 4 ;;
install)
	[[ ${PROBE_AUTH_KEY:-} != tskey-auth-synthetic ]] || echo "key received" >>"$PROBE_ROOT/log"
	[[ " $* " != *" refused "* ]] || exit 3
	[[ " $* " != *" broken "* ]] || exit 1
	[[ " $* " != *" --dry-run "* ]] || exit 0
	if [[ -t 0 ]]; then read -r answer; echo "answer $answer" >>"$PROBE_ROOT/log"; fi
	mkdir -p "$PROBE_ROOT/etc/probe"
	[[ $* != *--customer* ]] && [[ -e $PROBE_ROOT/etc/probe/config.toml ]] || echo "$*" >"$PROBE_ROOT/etc/probe/config.toml"
	echo unit >"$PROBE_ROOT/etc/systemd/system/probe.service"
	cp "$0" "$PROBE_ROOT/usr/local/bin/probe" ;;
esac
`

const fakeRMM = `#!/bin/bash
echo "rmm $1" >>"$PROBE_ROOT/log"
[[ ! -e $PROBE_ROOT/rmm-fails ]] || exit "$(cat "$PROBE_ROOT/rmm-fails")"
[[ $1 != upgrade ]] || cp "$2" "$PROBE_ROOT/usr/local/bin/probe"
`

func newMachine(t *testing.T) *machine {
	m := &machine{t: t, root: t.TempDir()}
	for _, dir := range []string{"run/systemd/system", "etc/systemd/system", "usr/local/bin", "var/lib", "tools"} {
		if err := os.MkdirAll(filepath.Join(m.root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{
		"id":               "echo ${FAKE_UID:-0}",
		"uname":            "echo ${FAKE_MACHINE:-Linux x86_64}",
		"df":               "printf 'header\\nx x x %s x\\n' ${FAKE_FREE:-9999999}",
		"timedatectl":      "echo ${FAKE_CLOCK:-yes}",
		"systemd-sysusers": "exit 1",
		"systemctl":        "[[ $1 == is-active ]]",
		"curl":             `echo "curl ${@: -1}" >>"$PROBE_ROOT/log"; [[ -z ${FAKE_OFFLINE:-} ]] || exit 6; while [[ $1 != -o ]]; do shift; done; cp "$PROBE_ROOT/archive" "$2"`,
	} {
		m.write("tools/"+name, "#!/bin/bash\n"+body+"\n")
	}
	m.env = append(os.Environ(), "PROBE_ROOT="+m.root, "PATH="+filepath.Join(m.root, "tools")+":"+os.Getenv("PATH"), "PROBE_AUTH_KEY=")
	m.release("1.2.3")
	return m
}

func (m *machine) write(name, body string) {
	m.t.Helper()
	path := filepath.Join(m.root, name)
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, []byte(body), 0o755)); err != nil {
		m.t.Fatal(err)
	}
}

// release publishes a version, as scripts/release.sh does.
func (m *machine) release(version string) {
	m.t.Helper()
	name := "probe-" + version
	for _, arch := range []string{"amd64", "arm64"} {
		m.write("build/"+name+"/probe-linux-"+arch, fmt.Sprintf(fakeProbe, version+" "+arch))
	}
	m.write("build/"+name+"/deploy/probe-rmm.sh", fakeRMM)
	archive := filepath.Join(m.root, "archive")
	if out, err := exec.Command("tar", "-C", filepath.Join(m.root, "build"), "-czf", archive, name).CombinedOutput(); err != nil {
		m.t.Fatalf("%v: %s", err, out)
	}
	data, err := os.ReadFile(archive)
	if err != nil {
		m.t.Fatal(err)
	}
	m.digest = fmt.Sprintf("%x", sha256.Sum256(data))
	text, err := os.ReadFile("install.sh")
	if err != nil {
		m.t.Fatal(err)
	}
	m.write("install.sh", strings.NewReplacer("@VERSION@", version, "@SHA256@", m.digest).Replace(string(text)))
	m.script = filepath.Join(m.root, "install.sh")
}

func (m *machine) log() string {
	data, _ := os.ReadFile(filepath.Join(m.root, "log"))
	os.Remove(filepath.Join(m.root, "log"))
	return string(data)
}

// run executes the script without a terminal and returns the calls it made.
func (m *machine) run(want int, fragment string, env []string, args ...string) string {
	m.t.Helper()
	cmd := exec.Command("bash", append([]string{m.script}, args...)...)
	cmd.Env = append(m.env, env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // no /dev/tty
	out, _ := cmd.CombinedOutput()
	calls := m.log()
	if code := cmd.ProcessState.ExitCode(); code != want || !strings.Contains(string(out), fragment) {
		m.t.Errorf("%q %q: code %d, want %d and %q in\n%s%s", env, args, code, want, fragment, out, calls)
	}
	if strings.Contains(string(out)+calls, "synthetic") {
		m.t.Errorf("%q: key shown in\n%s%s", args, out, calls)
	}
	if left, _ := filepath.Glob(filepath.Join(m.root, "var/cache/*")); len(left) != 0 {
		m.t.Errorf("%q: left behind: %q", args, left)
	}
	return calls
}

func TestInstallScript(t *testing.T) {
	t.Parallel()
	m := newMachine(t)
	contains := func(calls string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(calls, w) {
				t.Errorf("missing %q in\n%s", w, calls)
			}
		}
	}

	// Refused before any call to the program.
	for _, tt := range []struct {
		fragment string
		env      []string
		args     []string
	}{
		{"must run as root", []string{"FAKE_UID=1000"}, []string{"--unattended"}},
		{"unsupported machine", []string{"FAKE_MACHINE=Linux armv7l"}, []string{"--unattended"}},
		{"less than 1 GB", []string{"FAKE_FREE=1000"}, []string{"--unattended"}},
		{"use --unattended", nil, nil},
		{"unknown option: --bogus", nil, []string{"--unattended", "--bogus=x"}},
		{"unknown option: stray", nil, []string{"stray"}},
		{"--customer: empty value", nil, []string{"--unattended", "--customer", ""}},
		{"--site: empty value", nil, []string{"--unattended", "--site"}},
		{"cannot download", []string{"FAKE_OFFLINE=1"}, []string{"--unattended"}},
		{"checksum mismatch", nil, []string{"--unattended", "--sha256", strings.Repeat("0", 64)}},
		{"unreadable archive", nil, []string{"--unattended", "--archive", "missing"}},
	} {
		if calls := m.run(2, tt.fragment, tt.env, tt.args...); strings.Contains(calls, "probe ") {
			t.Errorf("%s: program called: %s", tt.fragment, calls)
		}
	}
	m.run(0, "--auth-key-file", nil, "--help")
	m.run(2, "", nil, "--unattended", "--customer", "refused")
	m.run(3, "incomplete", nil, "--unattended", "--customer", "broken")
	if calls := m.run(0, "", nil, "--unattended", "--dry-run", "--customer", "acme"); strings.Contains(calls, "rmm") || !strings.Contains(calls, "--dry-run") {
		t.Errorf("dry run: %s", calls)
	}
	if _, err := os.Stat(filepath.Join(m.root, "usr/local/bin/probe")); err == nil {
		t.Fatal("installed in spite of the refusals")
	}

	calls := m.run(0, "not synchronized", []string{"PROBE_AUTH_KEY=tskey-auth-synthetic", "FAKE_CLOCK=no"}, "--unattended", "--customer=acme", "--site", "head office")
	contains(calls, "releases/download/v1.2.3/probe-1.2.3.tar.gz", "probe install --unattended --customer acme --site head office\n", "key received", "rmm restart", "probe status --first-contact")
	// Run again: nothing to do, the service is not disturbed.
	if calls := m.run(0, "already up to date", nil, "--unattended"); strings.Contains(calls, "rmm") {
		t.Errorf("run again: %s", calls)
	}
	contains(m.run(0, "starting", nil, "--unattended", "--customer", "other"), "rmm restart")
	m.write("refused", "")
	m.run(3, "", nil, "--unattended")
	os.Remove(filepath.Join(m.root, "refused"))
	m.write("rmm-fails", "3")
	m.run(3, "starting", nil, "--unattended", "--customer", "third")

	// Another version goes through the upgrade, with its codes.
	m.release("1.3.0")
	m.write("rmm-fails", "1")
	m.run(1, "", nil, "--unattended")
	if calls := m.run(2, "", nil, "--unattended", "--customer", "refused"); strings.Contains(calls, "rmm") {
		t.Errorf("upgraded before a refusal: %s", calls)
	}
	os.Remove(filepath.Join(m.root, "rmm-fails"))
	archive := filepath.Join(m.root, "archive")
	if calls := m.run(0, "", nil, "--unattended", "--archive", archive); !strings.Contains(calls, "rmm upgrade") || strings.Contains(calls, "curl") {
		t.Errorf("upgrade: %s", calls)
	}

	// The script of the repository has no version of its own.
	m.script = "install.sh"
	m.run(2, "not published", nil, "--unattended")
	m.run(0, "up to date", nil, "--unattended", "--archive", archive, "--sha256", m.digest)

	// A script cut during its download does nothing.
	text, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	m.write("cut.sh", strings.TrimSuffix(string(text), "main \"$@\"\n"))
	m.script = filepath.Join(m.root, "cut.sh")
	if calls := m.run(0, "", nil, "--unattended"); calls != "" {
		t.Errorf("cut script: %s", calls)
	}
}

func TestInstallScriptArchitecture(t *testing.T) {
	t.Parallel()
	for machine, arch := range map[string]string{"Linux x86_64": "amd64", "Linux aarch64": "arm64"} {
		m := newMachine(t)
		m.run(0, "Installation OK", []string{"FAKE_MACHINE=" + machine}, "--unattended")
		got, err := os.ReadFile(filepath.Join(m.root, "usr/local/bin/probe"))
		if err != nil || !strings.Contains(string(got), "# build 1.2.3 "+arch+"\n") {
			t.Errorf("%s: %v, installed %.40q, want %s", machine, err, got, arch)
		}
	}
}

// TestInstallScriptPiped answers in a terminal while the script itself comes
// from the standard input or from an argument.
func TestInstallScriptPiped(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("script"); err != nil {
		t.Skip("script (util-linux) missing")
	}
	for _, tt := range []struct {
		command, sudo string
		accepted      bool
	}{
		{"cat '%s' | bash -s -- --customer acme", "", true},
		{`bash -c "$(cat '%s')" probe-install --customer acme`, "/bin/bash", true},
		// Seen on a real machine: the question never receives its answer.
		{"cat '%s' | bash -s -- --customer acme", "/bin/bash", false},
	} {
		m := newMachine(t)
		cmd := exec.Command("script", "-qec", fmt.Sprintf(tt.command, m.script), os.DevNull)
		cmd.Env = append(m.env, "SUDO_COMMAND="+tt.sudo)
		cmd.Stdin = strings.NewReader("typed\n")
		out, err := cmd.CombinedOutput()
		calls := m.log()
		if tt.accepted && (err != nil || !strings.Contains(calls, "answer typed") || !strings.Contains(calls, "rmm restart")) {
			t.Errorf("%s: %v\n%s%s", tt.command, err, out, calls)
		}
		if !tt.accepted && (cmd.ProcessState.ExitCode() != 2 || !strings.Contains(string(out), "sudo bash -c") || calls != "") {
			t.Errorf("%s through sudo: %v\n%s%s", tt.command, err, out, calls)
		}
	}
}

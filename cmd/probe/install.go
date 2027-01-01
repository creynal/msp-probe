package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/term"

	"github.com/creynal/msp-probe/internal/config"
	"github.com/creynal/msp-probe/internal/secret"
	"github.com/creynal/msp-probe/internal/service"
	"github.com/creynal/msp-probe/internal/tailnet"
)

// keyVariable holds the enrolment key. An option would show it to every
// account of the machine, in the list of processes.
const keyVariable = "PROBE_AUTH_KEY"

// Replaced by tests.
var (
	input           io.Reader = os.Stdin
	systemInstaller           = service.System
	detected                  = service.Detect()
	interactive               = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
	readSecret                = readHidden
)

const keyHint = "Get a Tailscale Auth Key from your Tailscale console (Settings/Keys)\n"

const installUsage = `Usage: probe install [--config <file>] [options]

Sets up the account, the directories, the configuration and the systemd
unit, and copies this program to ` + service.Binary + `. Does nothing if
everything is in place. Does not start or restart the service. Requires root.

Each setting comes from the command line, or else from the file, or else from
its default. In a terminal, the settings absent from both are asked for, and
Enter accepts the default. The result is written to ` + defaultConfigPath + `.

  --config         TOML file. Default: the installed configuration, if any
  --mode           "sync" (default) or "local" (mode)
  --api            Full name of the API in the private network (sync.host)
  --customer       Slug of the customer (sync.customer)
  --site           Slug of the site (sync.site)
  --interface      Interface to listen on (inventory.interfaces)
                   Default: the one of the default route
  --segment        Network to inventory (inventory.segments)
                   Default: the private IPv4 networks of the interface
  --exclude        Address or network never to query (inventory.exclusions)
  --max-megabytes  Disk space of the probe, default 500 (storage.max_megabytes)
  --auth-key-file  File in mode 0600 with the Tailscale enrollment key. The
                   ` + keyVariable + ` environment variable may hold the key instead
  --unattended     Ask nothing, even in a terminal, and refuse to install in
                   sync mode a probe that has no enrollment key
  --dry-run        Show the resulting configuration and change nothing

--interface, --segment and --exclude accept several values, separated by
commas or by repeating the option.
`

// installOptions are the settings that the command line can give.
var installOptions = []struct {
	name, key string
	several   bool
}{
	{"mode", "mode", false}, {"api", "sync.host", false}, {"customer", "sync.customer", false}, {"site", "sync.site", false},
	{"interface", "inventory.interfaces", true}, {"segment", "inventory.segments", true}, {"exclude", "inventory.exclusions", true},
	{"max-megabytes", "storage.max_megabytes", false},
}

func runInstall(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("install", flag.ContinueOnError)
	path := flags.String("config", "", "")
	keyPath := flags.String("auth-key-file", "", "")
	unattended := flags.Bool("unattended", false, "")
	dryRun := flags.Bool("dry-run", false, "")
	given := make(map[string]string)
	for _, o := range installOptions {
		flags.Func(o.name, "", func(v string) error {
			if v = strings.TrimSpace(v); v == "" {
				return errors.New("empty value") // a variable of the RMM without a value
			}
			if o.several && given[o.key] != "" {
				v = given[o.key] + "," + v
			}
			given[o.key] = v
			return nil
		})
	}
	if code, done := parseFlags(flags, args, installUsage, stdout, stderr); done {
		return code
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "probe: installation failed: %v\n", err)
		return exitFailure
	}
	refuse := func(format string, args ...any) int {
		fmt.Fprintf(stderr, "probe: "+format+"\nNothing was changed.\n", args...)
		return exitConfig
	}
	installer, systemErr := systemInstaller()
	root := installer.Root
	if root == "" {
		root = "/"
	}

	var document []byte
	source := *path
	if source == "" {
		source = filepath.Join(root, service.ConfigFile)
	}
	document, err := config.ReadFile(source)
	if *path == "" && errors.Is(err, fs.ErrNotExist) {
		document, err, source = nil, nil, "command line and defaults"
	}
	if err != nil {
		return configError(stderr, source, err)
	}

	request := config.Request{Given: given, Detect: detected}
	if interactive() && !*unattended {
		lines := bufio.NewReader(input)
		intro := "Enter accepts the value in brackets.\n"
		request.Ask = func(question string) (string, error) {
			if systemErr != nil && !*dryRun {
				return "", systemErr // before the questions, not after
			}
			fmt.Fprint(stderr, intro+question)
			intro = ""
			return lines.ReadString('\n')
		}
	}
	// Before the questions, so that the technician has the time to create it.
	stateDir := filepath.Join(root, service.StateDir)
	if installed, err := config.Parse(document); request.Ask != nil && (systemErr == nil || *dryRun) && *keyPath == "" && os.Getenv(keyVariable) == "" &&
		given["mode"] != config.ModeLocal && !(err == nil && installed.Mode == config.ModeLocal && given["mode"] == "") && !tailnet.Enrolled(stateDir) {
		fmt.Fprint(stderr, keyHint+"\n")
	}
	document, settings, err := config.Complete(document, request)
	if err != nil && systemErr != nil && errors.Is(err, systemErr) {
		return fail(systemErr)
	} else if err != nil {
		return configError(stderr, source, err)
	}
	cfg, err := config.Parse(document)
	if err != nil {
		return configError(stderr, source, err)
	}
	if systemErr != nil && !*dryRun {
		return fail(systemErr)
	}

	// The key, before any change.
	key, keyNote := "", ""
	keyFile := filepath.Join(service.StateDir, tailnet.KeyFile)
	if cfg.Mode == config.ModeSync {
		if key, err = givenKey(*keyPath); err != nil {
			return refuse("enrollment key: %v", err)
		}
		_, waitingErr := os.Lstat(filepath.Join(root, keyFile))
		switch {
		case tailnet.Enrolled(stateDir):
			if key != "" {
				key, keyNote = "", "Probe already enrolled: the enrollment key is ignored.\n"
			}
		case key != "" || waitingErr == nil && request.Ask == nil:
		case errors.Is(waitingErr, fs.ErrPermission): // dry run without the rights
			keyNote = "Enrollment: unknown without root.\n"
		case request.Ask != nil:
			if key, err = askKey(stderr, waitingErr == nil); err != nil {
				return refuse("enrollment key: %v", err)
			}
		case *unattended:
			return refuse("enrollment key missing: use --auth-key-file or %s", keyVariable)
		default:
			keyNote = "Probe not enrolled: deliver an enrollment key.\n"
		}
	}

	summary := "Settings:\n"
	for _, s := range settings {
		summary += fmt.Sprintf("  %-22s %s (%s)\n", s.Key, s.Value, s.Source)
	}
	for _, name := range cfg.Inventory.Interfaces {
		if _, err := net.InterfaceByName(name); err != nil {
			summary += fmt.Sprintf("Warning: interface %s not found on this machine.\n", name)
		}
	}
	fmt.Fprint(stderr, summary)
	if *dryRun {
		return output(stdout, stderr, string(document)+"\n"+keyNote+"Dry run. Nothing was changed.\n")
	}
	if request.Ask != nil {
		answer, err := request.Ask("Install with these settings? [Y/n]: ")
		if err != nil && !errors.Is(err, io.EOF) {
			return fail(err)
		}
		if a := strings.ToLower(strings.TrimSpace(answer)); err != nil || a != "" && a != "y" && a != "yes" {
			return refuse("installation cancelled")
		}
	}

	binary, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	changes, err := installer.Install(binary, document)
	if err == nil && key != "" {
		var changed bool
		if changed, err = installer.Secret(keyFile, []byte(key+"\n")); changed {
			changes = append(changes, "enrollment key")
		}
	}
	text := ""
	for _, c := range changes {
		text += "Installed: " + c + "\n"
	}
	if err != nil {
		output(stdout, stderr, text)
		return fail(err)
	}
	if text == "" {
		text = "Already installed, nothing changed.\n"
	} else {
		text += "To apply: systemctl restart " + service.UnitName + "\n"
	}
	text += keyNote
	if cfg.Mode == config.ModeSync {
		text += fmt.Sprintf("Sync: customer %s, site %s, API %s\n", cfg.Sync.Customer, cfg.Sync.Site, cfg.Sync.Host)
	}
	return output(stdout, stderr, text)
}

// givenKey returns the key of the command line or of the environment, or "".
func givenKey(path string) (string, error) {
	text := os.Getenv(keyVariable)
	if err := os.Unsetenv(keyVariable); err != nil { // not for systemctl
		return "", err
	}
	if path != "" {
		data, err := secret.ReadFile(path, true)
		if err != nil {
			return "", err
		}
		text = string(data)
	} else if text == "" {
		return "", nil
	}
	return tailnet.ParseKey(text)
}

// askKey returns "" to keep a key delivered before, which may also have been
// refused since.
func askKey(stderr io.Writer, waiting bool) (string, error) {
	question := "Tailscale enrollment key, single-use (not shown): "
	if waiting {
		question = "Tailscale enrollment key, single-use (not shown). Enter keeps the one already delivered: "
	}
	for range 3 {
		fmt.Fprint(stderr, question)
		text, err := readSecret()
		fmt.Fprintln(stderr)
		if err != nil {
			return "", err
		}
		if waiting && strings.TrimSpace(text) == "" {
			return "", nil
		}
		key, err := tailnet.ParseKey(text)
		if err == nil {
			return key, nil
		}
		fmt.Fprintf(stderr, "Not valid: %v.\n", err)
	}
	return "", errors.New("no valid key")
}

// readHidden reads a line without showing it. An interruption must not leave
// the terminal silent.
func readHidden() (string, error) {
	fd := int(os.Stdin.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return "", err
	}
	signals, done := make(chan os.Signal, 1), make(chan struct{})
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer func() { signal.Stop(signals); close(done) }()
	go func() {
		select {
		case <-signals:
			_ = term.Restore(fd, state)
			os.Exit(130)
		case <-done:
		}
	}()
	text, err := term.ReadPassword(fd)
	return string(text), err
}

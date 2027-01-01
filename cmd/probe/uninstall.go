package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/creynal/msp-probe/internal/config"
	"github.com/creynal/msp-probe/internal/service"
)

const uninstallUsage = `Usage: probe uninstall [--yes]

Stops the service and deletes everything that belongs to the probe: program,
configuration, secrets, inventory, results not sent yet, identity, backups
and account. This cannot be undone. Asks for a confirmation: type Y.
Requires root.

  --yes  Do not ask for the confirmation, for the RMM
`

func runUninstall(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	yes := flags.Bool("yes", false, "")
	if code, done := parseFlags(flags, args, uninstallUsage, stdout, stderr); done {
		return code
	}
	installer, err := systemInstaller()
	if err != nil {
		fmt.Fprintf(stderr, "probe: cannot uninstall: %v\n", err)
		return exitFailure
	}
	if !installer.Installed() {
		return output(stdout, stderr, "The probe is not installed, nothing to remove.\n")
	}

	// Read before the deletion, if it is still readable.
	name, console, pending := "", "", 0
	if cfg, err := config.Load(filepath.Join(installer.Root, service.ConfigFile)); err == nil {
		if cfg.Mode == config.ModeSync {
			console = consoleURL(cfg)
		}
		if s, err := readStatus(context.Background(), cfg); err == nil {
			name, pending = nodeName(s.ProbeUUID), s.Sync.Queue.Pending
		}
	}
	if !*yes {
		if !interactive() {
			return usageError(stderr, "uninstall: no terminal to confirm, use --yes")
		}
		fmt.Fprintf(stderr, "This deletes the probe %s: program, configuration, secrets, inventory, identity and backups.\n", name)
		if pending > 0 {
			fmt.Fprintf(stderr, "%d events were not sent yet and will be lost.\n", pending)
		}
		fmt.Fprint(stderr, "This cannot be undone. Type Y to confirm: ")
		answer, err := bufio.NewReader(input).ReadString('\n')
		if err != nil || !strings.EqualFold(strings.TrimSpace(answer), "y") {
			fmt.Fprintln(stderr, "\nNot confirmed. Nothing was changed.")
			return exitFailure
		}
	}
	removed, err := installer.Uninstall()
	text := ""
	for _, r := range removed {
		text += "Removed: " + r + "\n"
	}
	if err != nil {
		output(stdout, stderr, text)
		fmt.Fprintf(stderr, "probe: uninstallation incomplete: %v\n", err)
		return exitFailure
	}
	text += "Probe uninstalled\n"
	if name == "" {
		name = "of this machine"
	}
	if console != "" || name == "of this machine" {
		text += "\nPlease remove the probe " + name + " from the Tailscale console"
		if console != "" {
			text += "\nNext, please remove it from the MSP console : " + console
		}
		text += "\n"
	}
	return output(stdout, stderr, text)
}

// Command probe is a standalone network inventory and quality probe.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/creynal/msp-probe/internal/config"
)

// Exit codes are a stable contract used by the RMM; see README.md.
const (
	exitOK      = 0
	exitFailure = 1
	exitUsage   = 2
	exitConfig  = 3
)

// version is set at link time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `Sonde d'inventaire et de qualité réseau.

Usage : probe <commande> [options]

Commandes :
  version       Afficher la version, la révision, l'OS et l'architecture
  check-config  Valider un fichier de configuration
  help          Afficher cette aide
`

const versionUsage = `Usage : probe version

Affiche la version, la révision, l'OS et l'architecture, sans accès réseau.
`

const checkConfigUsage = `Usage : probe check-config --config <fichier>

Valide strictement la configuration, sans accès réseau ni modification.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	command, rest := args[0], args[1:]
	switch {
	case command == "help" || isHelp(command):
		if len(rest) > 0 {
			return usageError(stderr, "argument inattendu : %q", rest[0])
		}
		return output(stdout, stderr, usage)
	case command == "version":
		return runVersion(rest, stdout, stderr)
	case command == "check-config":
		return runCheckConfig(rest, stdout, stderr)
	case strings.HasPrefix(command, "-"):
		return usageError(stderr, "option inconnue : %q", command)
	default:
		return usageError(stderr, "commande inconnue : %q", command)
	}
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && isHelp(args[0]) {
		return output(stdout, stderr, versionUsage)
	}
	if len(args) > 0 {
		return usageError(stderr, "version : option ou argument inattendu : %q", args[0])
	}
	return output(stdout, stderr, fmt.Sprintf("probe %s\nrevision: %s\nos/arch: %s/%s\n",
		version, revision(), runtime.GOOS, runtime.GOARCH))
}

func runCheckConfig(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("check-config", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return output(stdout, stderr, checkConfigUsage)
	} else if err != nil {
		return usageError(stderr, "check-config : %v", err)
	}
	if flags.NArg() > 0 {
		return usageError(stderr, "check-config : argument inattendu : %q", flags.Arg(0))
	}
	if *path == "" {
		return usageError(stderr, "check-config : --config <fichier> est obligatoire")
	}
	if _, err := config.Load(*path); err != nil {
		fmt.Fprintf(stderr, "probe : configuration invalide : %s\n%v\n", *path, err)
		return exitConfig
	}
	return output(stdout, stderr, fmt.Sprintf("Configuration valide : %s\n", *path))
}

// revision returns the VCS revision embedded by the Go toolchain, if any.
func revision() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	rev, suffix := "", ""
	for _, s := range info.Settings {
		switch {
		case s.Key == "vcs.revision":
			rev = s.Value
		case s.Key == "vcs.modified" && s.Value == "true":
			suffix = "-dirty"
		}
	}
	if rev == "" {
		return "unknown"
	}
	return rev + suffix
}

func isHelp(arg string) bool {
	return arg == "-h" || arg == "--help"
}

func output(stdout, stderr io.Writer, text string) int {
	if _, err := io.WriteString(stdout, text); err != nil {
		fmt.Fprintf(stderr, "probe : écriture impossible : %v\n", err)
		return exitFailure
	}
	return exitOK
}

func usageError(stderr io.Writer, format string, args ...any) int {
	fmt.Fprintf(stderr, "probe : "+format+"\nVoir « probe help ».\n", args...)
	return exitUsage
}

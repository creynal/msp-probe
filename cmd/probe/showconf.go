package main

import (
	"flag"
	"io"

	"github.com/creynal/msp-probe/internal/config"
)

const showConfUsage = `Usage: probe show-conf [--config <file>]

Shows the configuration file as it is, and nothing else on the standard
output. It names the files that hold secrets, never their content. Exit code
3 if it is missing, unreadable or invalid. The installed file requires root.
Default configuration: ` + defaultConfigPath + `
`

func runShowConf(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("show-conf", flag.ContinueOnError)
	path := flags.String("config", defaultConfigPath, "")
	if code, done := parseFlags(flags, args, showConfUsage, stdout, stderr); done {
		return code
	}
	document, err := config.ReadFile(*path)
	if err != nil {
		return configError(stderr, *path, err)
	}
	if code := output(stdout, stderr, string(document)); code != exitOK {
		return code
	}
	if _, err := config.Parse(document); err != nil {
		return configError(stderr, *path, err)
	}
	return exitOK
}

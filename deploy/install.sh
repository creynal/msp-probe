#!/bin/bash
# Installs, configures or upgrades the probe. Run as root, by a technician or
# by the RMM. Usage: install.sh --help
#
# scripts/release.sh writes the version and the checksum below: a script only
# installs the version it was published with.
set -uo pipefail
umask 077

version='@VERSION@' sha256='@SHA256@'
releases=https://github.com/creynal/msp-probe/releases
# Another root is only for the tests.
root=${PROBE_ROOT:-}
bin=$root/usr/local/bin/probe config=$root/etc/probe/config.toml
unit=$root/etc/systemd/system/probe.service key=$root/var/lib/probe/enroll.key

usage() {
	cat <<TEXT
Installs, configures or upgrades the network probe, version $version.

  sudo bash -c "\$(curl -fsSL $releases/latest/download/install.sh)"
  sudo bash -c "\$(curl -fsSL $releases/latest/download/install.sh)" probe-install [options]
  install.sh --unattended [options]          for the RMM

Each setting comes from the command line, or else from the TOML file, or else
from its default. In a terminal, what is missing is asked for.

Required in sync mode, on the command line or in the file:
  --api <name>             Full name of the API, example: ingest.example.ts.net
  --customer <slug>        Customer, as declared in the API
  --site <slug>            Site, as declared in the API
and, for a probe not enrolled yet, a single-use Tailscale key:
  --auth-key-file <file>   File in mode 0600, or the PROBE_AUTH_KEY variable

Optional:
  --config <file>          TOML file. Default: the installed one, if any
  --mode sync|local        Default: sync. "local" sends nothing
  --interface <name>       Default: the one of the default route
  --segment <network>      Default: the private IPv4 networks of the interface
  --exclude <address>      Address or network never to query. Default: none
  --max-megabytes <n>      Disk space of the probe. Default: 500
  --archive <file>         Local probe-$version.tar.gz, instead of a download
  --sha256 <checksum>      Checksum of the archive, if it is not the published one
  --unattended             Ask nothing, refuse if something is missing
  --dry-run                Show the resulting configuration, change nothing

--interface, --segment and --exclude accept several values, separated by
commas or by repeating the option.

Exit codes: 0 succeeded, 1 upgrade failed and previous version running again,
2 refused, 3 action required on the machine.
TEXT
}

say() { echo "probe-install: $*"; }
refuse() { say "refused: $*" >&2; exit 2; }

# What requires a restart of the service when it changes.
fingerprint() { sha256sum "$bin" "$config" "$unit" "$key" 2>/dev/null; }

# Everything is in a function: a script cut during its download does nothing.
main() {
	local archive= unattended= dry_run= options=() input=/dev/null
	while (($#)); do
		case $1 in
		-h | --help) usage; exit 0 ;;
		--unattended) unattended=1 options+=("$1"); shift; continue ;;
		--dry-run) dry_run=1; shift; continue ;;
		--*=*) set -- "${1%%=*}" "${1#*=}" "${@:2}" ;;
		esac
		case $1 in
		--config | --auth-key-file | --archive | --sha256 | --api | --customer | --site | --mode | --interface | --segment | --exclude | --max-megabytes) ;;
		*) refuse "unknown option: ${1%%=*}, see --help" ;;
		esac
		[[ -n ${2:-} ]] || refuse "$1: empty value"
		case $1 in
		--archive) archive=$2 ;;
		--sha256) sha256=${2,,} ;;
		*) options+=("$1" "$2") ;;
		esac
		shift 2
	done
	# Only "probe install" receives the key.
	local auth_key=${PROBE_AUTH_KEY:-}
	unset PROBE_AUTH_KEY

	[[ $(id -u) == 0 ]] || refuse "must run as root, for example with sudo"
	[[ -d $root/run/systemd/system ]] || refuse "systemd is required"
	local arch tool
	case $(uname -sm) in
	"Linux x86_64") arch=amd64 ;;
	"Linux aarch64") arch=arm64 ;;
	*) refuse "unsupported machine: $(uname -sm), expected 64-bit Linux" ;;
	esac
	for tool in tar gzip sha256sum flock systemd-sysusers; do
		command -v "$tool" >/dev/null || refuse "$tool is missing"
	done
	if [[ -z $unattended ]]; then
		# With "curl | bash", the standard input is the script. Through sudo, the
		# answers typed in the terminal may then never arrive.
		if [[ -t 0 ]]; then input=/dev/stdin
		elif [[ -n ${SUDO_COMMAND:-} ]]; then refuse "sudo cannot ask questions behind a pipe. Use: sudo bash -c \"\$(curl -fsSL $releases/download/v$version/install.sh)\", or --unattended"
		elif { : </dev/tty; } 2>/dev/null; then input=/dev/tty; else refuse "no terminal to ask questions, use --unattended"; fi
	fi
	exec 8>"$root/run/probe-install.lock" && flock -n 8 || refuse "another installation is in progress"
	if [[ ! -e $bin ]] && (($(df -Pk "$root/var/lib" | awk 'NR == 2 {print $4}') < 1048576)); then
		refuse "less than 1 GB free for /var/lib"
	fi
	[[ $(timedatectl show -p NTPSynchronized --value 2>/dev/null) != no ]] || say "warning: the clock is not synchronized, check it with timedatectl" >&2

	# /tmp may forbid the execution of programs.
	mkdir -p "$root/var/cache" && work=$(mktemp -d "$root/var/cache/probe-install.XXXXXX") || refuse "cannot write to /var/cache"
	trap 'rm -rf -- "$work"' EXIT
	trap 'exit 130' INT TERM HUP
	[[ $sha256 =~ ^[0-9a-f]{64}$ ]] || refuse "this script was not published with a version, use --archive and --sha256"
	if [[ -n $archive ]]; then
		cp -- "$archive" "$work/archive" || refuse "unreadable archive"
	else
		[[ $version =~ ^[0-9] ]] || refuse "this script was not published with a version, use --archive"
		command -v curl >/dev/null || refuse "curl is missing"
		say "downloading version $version"
		curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 20 -o "$work/archive" "$releases/download/v$version/probe-$version.tar.gz" ||
			refuse "cannot download the archive. Without access to GitHub, use --archive"
	fi
	[[ $(sha256sum "$work/archive" | cut -d' ' -f1) == "$sha256" ]] || refuse "checksum mismatch"
	mkdir "$work/probe" && tar -xzf "$work/archive" -C "$work/probe" --strip-components=1 --no-same-owner || refuse "unusable archive"
	local new=$work/probe/probe-linux-$arch rmm=$work/probe/deploy/probe-rmm.sh
	"$new" version >/dev/null 2>&1 || refuse "program not usable on this machine"

	install_probe() { PROBE_AUTH_KEY=$auth_key "$new" install ${options[@]+"${options[@]}"} "$@" 8>&-; }
	if [[ -n $dry_run ]]; then
		install_probe --dry-run <"$input" || exit 2
		exit 0
	fi

	local before code
	if [[ -e $bin && -e $config && -e $unit ]] && ! cmp -s "$new" "$bin"; then
		# Nobody will correct an option after the upgrade: check them before.
		if [[ -n $unattended ]]; then install_probe --dry-run </dev/null >/dev/null || exit 2; fi
		"$rmm" upgrade "$new" "$(sha256sum "$new" | cut -d' ' -f1)" </dev/null 8>&- || exit
	fi
	before=$(fingerprint)
	install_probe <"$input"
	code=$?
	case $code in
	0) ;;
	2 | 3) exit 2 ;;
	*) say "installation incomplete, correct the cause shown and run it again" >&2; exit 3 ;;
	esac
	if [[ $(fingerprint) == "$before" ]] && systemctl is-active --quiet probe.service; then
		say "already up to date"
	else
		say "starting the service, then waiting for its first connection (up to 2 min)"
		"$rmm" restart </dev/null 8>&- || exit 3
	fi
	# Nothing after it: what a person must approve is the last thing shown.
	echo
	"$bin" status --first-contact || exit 3
	exit 0
}

main "$@"

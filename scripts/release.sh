#!/bin/bash
# Prepares the archive delivered to the RMM.
#
#   scripts/release.sh <version, for example 1.0.0>
#
# Produces dist/release/probe-<version>.tar.gz, its SHA-256 checksum and
# install.sh, which only installs this archive. The
# binaries are built from a clean clone of the last commit: nothing local or
# uncommitted can slip in. Two runs on the same commit, with the same Go
# version, give a bit-for-bit identical archive.
#
# Signing is not done here: it is the job of the MSP's tooling, whose key must
# never enter this repository. Nothing is published.
set -euo pipefail
export LC_ALL=C TZ=UTC
umask 022

version=${1:-}
[[ $# -eq 1 && $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "usage: scripts/release.sh <x.y.z[-suffix]>" >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
[[ -z $(git -C "$root" status --porcelain) ]] || { echo "Uncommitted changes: the archive would not match a commit." >&2; exit 2; }

work=$(mktemp -d "${TMPDIR:-/tmp}/probe-release.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
git clone -q --no-hardlinks "$root" "$work/src"
cd "$work/src"
revision=$(git rev-parse HEAD) date=$(git log -1 --format=%cI)
make -j2 build-linux VERSION="$version" >"$work/build.log" 2>&1 || { tail -20 "$work/build.log" >&2; exit 1; }
for a in amd64 arm64; do
	info=$(go version -m "dist/probe-linux-$a")
	[[ $info == *"vcs.revision=$revision"* && $info == *"vcs.modified=false"* ]] || { echo "Binary $a: revision missing or modified." >&2; exit 1; }
done

name=probe-$version
out=$work/$name
mkdir "$out"
install -m 0755 dist/probe-linux-amd64 dist/probe-linux-arm64 "$out"
mkdir "$out/deploy"
install -m 0755 deploy/probe-rmm.sh "$out/deploy"
install -m 0644 deploy/export-dhcp-windows.ps1 "$out/deploy"
cp -r examples docs README.md LICENSE "$out"
{
	echo "version: $version"
	echo "revision: $revision"
	echo "commit date: $date"
	echo "compiler: $(go env GOVERSION)"
} >"$out/VERSION"

# The licenses of the shipped components must accompany the binary.
{
	echo "Third-party components compiled into the binaries and their licenses."
	printf '\n===== Go (standard library) %s\n\n' "$(go env GOVERSION)"
	cat "$(go env GOROOT)/LICENSE"
	export GOFLAGS; GOFLAGS=$(make -s goflags)
	for a in amd64 arm64; do
		CGO_ENABLED=0 GOOS=linux GOARCH=$a go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/probe
	done | sort -u | while read -r module v dir; do
		files=$(find "$dir" -maxdepth 1 -type f -not -name '*.go' \( -iname 'licen[cs]e*' -o -iname 'copying*' -o -iname 'notice*' -o -iname 'patents*' \) | sort)
		[[ -n $files ]] || { echo "No license found for $module." >&2; exit 1; }
		while read -r f; do
			printf '\n===== %s %s : %s\n\n' "$module" "$v" "$(basename "$f")"
			cat "$f"
		done <<<"$files"
	done
} >"$out/THIRD-PARTY-LICENSES.txt"

chmod -R u=rwX,go=rX "$out"
(cd "$out" && find . -type f -not -name SHA256SUMS -printf '%P\n' | sort | xargs -d '\n' sha256sum >SHA256SUMS)
tar -C "$work" --sort=name --mtime="$date" --owner=0 --group=0 --numeric-owner --format=gnu -c "$name" | gzip -9n >"$work/$name.tar.gz"
mkdir -p "$root/dist/release"
(cd "$work" && sha256sum "$name.tar.gz" >"$name.tar.gz.sha256" && mv "$name.tar.gz" "$name.tar.gz.sha256" "$root/dist/release/")
sum=$(cut -d' ' -f1 "$root/dist/release/$name.tar.gz.sha256")
sed "s/@VERSION@/$version/; s/@SHA256@/$sum/" deploy/install.sh >"$work/install.sh"
if grep -q '@VERSION@\|@SHA256@' "$work/install.sh"; then echo "install.sh: version not written." >&2; exit 1; fi
install -m 0755 "$work/install.sh" "$root/dist/release/install.sh"
cd "$root/dist/release"
cat "$name.tar.gz.sha256"

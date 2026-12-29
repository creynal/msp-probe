#!/bin/bash
# Prépare l'archive remise au RMM.
#
#   scripts/release.sh <version, par exemple 1.0.0>
#
# Produit dist/release/probe-<version>.tar.gz et sa somme SHA-256. Les
# binaires sont compilés depuis un clone propre du dernier commit : rien de
# local ni de non commité ne peut s'y glisser. Deux exécutions sur le même
# commit, avec la même version de Go, donnent la même archive au bit près.
#
# La signature n'est pas faite ici : elle relève de l'outillage du MSP, dont
# la clé ne doit jamais entrer dans ce dépôt. Rien n'est publié.
set -euo pipefail
export LC_ALL=C TZ=UTC
umask 022

version=${1:-}
[[ $# -eq 1 && $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "usage : scripts/release.sh <x.y.z[-suffixe]>" >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
[[ -z $(git -C "$root" status --porcelain) ]] || { echo "Modifications non commitées : l'archive ne correspondrait pas à un commit." >&2; exit 2; }

work=$(mktemp -d "${TMPDIR:-/tmp}/probe-release.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
git clone -q --no-hardlinks "$root" "$work/src"
cd "$work/src"
revision=$(git rev-parse HEAD) date=$(git log -1 --format=%cI)
make -j2 build-linux VERSION="$version" >"$work/build.log" 2>&1 || { tail -20 "$work/build.log" >&2; exit 1; }
for a in amd64 arm64; do
	info=$(go version -m "dist/probe-linux-$a")
	[[ $info == *"vcs.revision=$revision"* && $info == *"vcs.modified=false"* ]] || { echo "Binaire $a : révision absente ou modifiée." >&2; exit 1; }
done

name=probe-$version
out=$work/$name
mkdir "$out"
install -m 0755 dist/probe-linux-amd64 dist/probe-linux-arm64 "$out"
mkdir "$out/deploy"
install -m 0755 deploy/probe-rmm.sh "$out/deploy"
install -m 0644 deploy/export-dhcp-windows.ps1 "$out/deploy"
cp -r examples docs README.md AGENTS.md "$out"
{
	echo "version : $version"
	echo "révision : $revision"
	echo "date du commit : $date"
	echo "compilateur : $(go env GOVERSION)"
} >"$out/VERSION"

# Les licences des composants livrés exigent d'accompagner le binaire.
{
	echo "Composants tiers compilés dans les binaires et leurs licences."
	printf '\n===== Go (bibliothèque standard) %s\n\n' "$(go env GOVERSION)"
	cat "$(go env GOROOT)/LICENSE"
	export GOFLAGS; GOFLAGS=$(make -s goflags)
	for a in amd64 arm64; do
		CGO_ENABLED=0 GOOS=linux GOARCH=$a go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/probe
	done | sort -u | while read -r module v dir; do
		files=$(find "$dir" -maxdepth 1 -type f -not -name '*.go' \( -iname 'licen[cs]e*' -o -iname 'copying*' -o -iname 'notice*' -o -iname 'patents*' \) | sort)
		[[ -n $files ]] || { echo "Aucune licence trouvée pour $module." >&2; exit 1; }
		while read -r f; do
			printf '\n===== %s %s : %s\n\n' "$module" "$v" "$(basename "$f")"
			cat "$f"
		done <<<"$files"
	done
} >"$out/LICENCES-TIERCES.txt"

chmod -R u=rwX,go=rX "$out"
(cd "$out" && find . -type f -not -name SHA256SUMS -printf '%P\n' | sort | xargs -d '\n' sha256sum >SHA256SUMS)
tar -C "$work" --sort=name --mtime="$date" --owner=0 --group=0 --numeric-owner --format=gnu -c "$name" | gzip -9n >"$work/$name.tar.gz"
mkdir -p "$root/dist/release"
(cd "$work" && sha256sum "$name.tar.gz" >"$name.tar.gz.sha256" && mv "$name.tar.gz" "$name.tar.gz.sha256" "$root/dist/release/")
cd "$root/dist/release"
cat "$name.tar.gz.sha256"

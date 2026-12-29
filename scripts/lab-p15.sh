#!/bin/bash
# Installation systemd, redémarrage de l'OS, mise à niveau et retour arrière,
# dans une VM Debian jetable.
#
#   make build-linux && scripts/lab-p15.sh [amd64|arm64]
#   make build-linux && scripts/lab-p15.sh amd64 p16    disque plein et coupure de courant
#   make build-linux && scripts/lab-p15.sh amd64 p17    laboratoires d'écoute P07 et P17
#   make build-linux && LAB_DEBS=<dossier> scripts/lab-p15.sh amd64 p18
#                                                       vrai contrôleur Samba AD ; le dossier contient
#                                                       samba-ad-dc, samba-ad-provision, winbind,
#                                                       ldb-tools et leurs dépendances (Debian 13)
#   make build-linux && LAB_DEBS=<dossier> scripts/lab-p15.sh amd64 p19
#                                                       vrai agent Net-SNMP ; le dossier contient
#                                                       snmpd et ses dépendances (Debian 13)
#
# LAB_RELEASE=<archive de scripts/release.sh> essaie les fichiers de cette
# archive, après contrôle des sommes, au lieu de dist/ et deploy/.
#
# Sans sudo, et sans rien installer ni modifier sur cette machine. La VM n'a
# accès ni au LAN ni à Internet. Prérequis : qemu-system, qemu-img, ssh, et
# pour ARM64 le micrologiciel qemu-efi-aarch64. QEMU_ROOT peut désigner un
# répertoire où ces paquets ont été extraits. Avec /dev/kvm accessible, 5 min
# environ ; sinon tout est émulé, 15 à 40 min.
#
# L'image Debian est téléchargée une fois dans LAB_CACHE et vérifiée.
set -euo pipefail

arch=${1:-amd64} phase=${2:-p15} old=b80d5fc # dernière version sans file d'envoi : base plus ancienne
[[ $phase =~ ^p1[5-9]$ ]] || { echo "Phase inconnue : $phase" >&2; exit 2; }
[[ $phase != p1[89] || -n $(ls "${LAB_DEBS:-/nonexistent}"/*.deb 2>/dev/null) ]] || { echo "LAB_DEBS : aucun paquet." >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
cache=${LAB_CACHE:-$HOME/.cache/probe-lab}
case $arch in amd64) other=arm64 cpu=x86_64 ;; arm64) other=amd64 cpu=aarch64 ;; *) sed -n '2,27s/^# \{0,1\}//p' "$0" >&2; exit 2 ;; esac
dist=$root/dist deploy=$root/deploy release=
if [[ -n ${LAB_RELEASE:-} ]]; then
	release=$(mktemp -d /tmp/probe-lab.XXXXXX)
	trap 'rm -rf -- "$release"' EXIT
	(cd "$(dirname "$LAB_RELEASE")" && sha256sum -c --strict "$(basename "$LAB_RELEASE").sha256")
	tar -xzf "$LAB_RELEASE" -C "$release" --strip-components=1
	(cd "$release" && sha256sum -c --quiet --strict SHA256SUMS && sed "s/^/Archive : /" VERSION)
	dist=$release deploy=$release/deploy
fi
for a in amd64 arm64; do [[ -x $dist/probe-linux-$a ]] || { echo "dist/probe-linux-$a manquant : lancer « make build-linux »." >&2; exit 2; }; done

prefix=${QEMU_ROOT:-}
[[ -z $prefix ]] || export LD_LIBRARY_PATH=$prefix/usr/lib/$(uname -m)-linux-gnu PATH=$prefix/usr/bin:$PATH QEMU_MODULE_DIR=$prefix/usr/lib/$(uname -m)-linux-gnu/qemu
command -v "qemu-system-$cpu" qemu-img ssh scp ssh-keygen >/dev/null || { echo "qemu-system-$cpu, qemu-img ou ssh manquant." >&2; exit 2; }

image=debian-13-genericcloud-$arch.qcow2 url=https://cloud.debian.org/images/cloud/trixie/latest
mkdir -p "$cache"
if [[ ! -f $cache/$image ]]; then
	echo "Téléchargement de $image"
	curl -fsSL --proto '=https' -o "$cache/$image.part" "$url/$image"
	(cd "$cache" && curl -fsSL --proto '=https' "$url/SHA512SUMS" | sed -n "s/  $image\$/  $image.part/p" | sha512sum -c --quiet --strict -)
	mv "$cache/$image.part" "$cache/$image"
fi

work=$(mktemp -d /tmp/probe-lab.XXXXXX) vm=
trap '[[ -z $vm ]] || kill "$vm" 2>/dev/null || true; wait 2>/dev/null || true; rm -rf -- "$work" ${release:+"$release"}' EXIT
trap 'exit 130' INT TERM HUP

# Fichiers copiés dans la VM.
mkdir "$work/lab" "$work/old" "$work/seed"
cp "$dist/probe-linux-$arch" "$work/lab/probe"
cp "$dist/probe-linux-$other" "$work/lab/probe-foreign"
cp "$deploy/probe-rmm.sh" "$root/test/vm/guest.sh" "$work/lab/"
git -C "$root" archive "$old" | tar -x -C "$work/old"
(cd "$work/old" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -buildvcs=false -trimpath -ldflags "-X main.version=ancienne" -o "$work/lab/probe-old" ./cmd/probe)
if [[ $phase == p1[789] ]]; then
	mkdir -p "$work/lab/repo/dist/lab"
	cp -r "$root/scripts" "$root/testdata" "$work/lab/repo/"
	cp "$dist/probe-linux-$arch" "$work/lab/repo/dist/lab/probe"
	(cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -o "$work/lab/repo/dist/lab/labtool" ./test/labtool)
fi
if [[ $phase == p1[89] ]]; then
	mkdir "$work/lab/debs"
	cp "$LAB_DEBS"/*.deb "$work/lab/debs/"
	cp "$root"/test/vm/{directory,snmp}.sh "$work/lab/"
fi
cat >"$work/lab/config.toml" <<TOML
mode = "local"
[inventory]
interfaces = ["eth0"]
segments = ["10.0.2.0/24"]
TOML

# La clé SSH ne sert qu'à cette VM.
ssh-keygen -q -t ed25519 -N '' -f "$work/key"
printf 'instance-id: probe-lab\nlocal-hostname: probe-lab\n' >"$work/seed/meta-data"
cat >"$work/seed/user-data" <<YAML
#cloud-config
disable_root: false
users:
  - name: root
    ssh_authorized_keys: ["$(cat "$work/key.pub")"]
package_update: false
write_files:
  - {path: /etc/probe-lab-vm, content: "jetable"}
YAML
qemu-img create -q -f qcow2 -F qcow2 -b "$cache/$image" "$work/disk.qcow2" 8G

port=$((20000 + RANDOM % 20000))
args=(-m 1024 -smp 2 -display none -serial "file:$work/console" -monitor none
	-drive "file=$work/disk.qcow2,if=virtio,cache=unsafe"
	-drive "driver=vvfat,dir=$work/seed,label=cidata,read-only=on,if=virtio"
	-netdev "user,id=n0,restrict=on,hostfwd=tcp:127.0.0.1:$port-:22" -device virtio-net-pci,netdev=n0,romfile=
	-device virtio-rng-pci)
boot_timeout=900
[[ $arch == amd64 ]] || boot_timeout=3600
if [[ $arch == arm64 ]]; then args+=(-M virt -bios "$prefix/usr/share/qemu-efi-aarch64/QEMU_EFI.fd"); else args+=(-M q35); fi
[[ -z $prefix ]] || args+=(-L "$prefix/usr/share/qemu" -L "$prefix/usr/share/seabios")
power_on() { # l'accès à /dev/kvm peut changer entre deux démarrages
	local cpu_args=(-accel tcg,thread=multi -cpu max)
	accel=émulation
	if [[ $cpu == "$(uname -m)" && -r /dev/kvm && -w /dev/kvm ]]; then cpu_args=(-accel kvm -cpu host) accel=kvm; fi
	echo "Démarrage de la VM $arch ($accel)"
	"qemu-system-$cpu" "${args[@]}" "${cpu_args[@]}" &
	vm=$!
}
power_cut() { kill -KILL "$vm"; wait "$vm" 2>/dev/null || true; }
power_on

options=(-q -i "$work/key" -o UserKnownHostsFile="$work/known" -o StrictHostKeyChecking=accept-new -o IdentitiesOnly=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=20 -F none)
guest() { ssh "${options[@]}" -p "$port" root@127.0.0.1 "$@"; }
wait_guest() { # wait_guest <commande qui doit réussir>
	local end=$((SECONDS + boot_timeout))
	until guest "$1" 2>/dev/null; do
		kill -0 "$vm" 2>/dev/null || { echo "la VM s'est arrêtée" >&2; tail -5 "$work/console" >&2; exit 1; }
		((SECONDS < end)) || { echo "la VM ne répond pas" >&2; tail -20 "$work/console" >&2; exit 1; }
		sleep 5
	done
}
wait_guest 'cloud-init status --wait >/dev/null; test -e /etc/probe-lab-vm'
scp "${options[@]}" -P "$port" -r "$work/lab" root@127.0.0.1:/root/lab
# Le nom de l'interface dépend de l'image.
guest 'command -v ip ss ping nsenter setpriv >/dev/null && dev=$(ip -o route get 10.0.2.2 | sed "s/.* dev \([^ ]*\).*/\1/") && sed -i "s/eth0/$dev/" /root/lab/config.toml && grep interfaces /root/lab/config.toml'

status=0
if [[ $phase == p1[89] ]]; then
	[[ $phase == p18 ]] && script=directory || script=snmp
	guest "SUDO_UID=1000 SUDO_GID=1000 bash /root/lab/$script.sh" || status=1
	[[ $status -eq 0 ]] && echo "Tous les contrôles ont réussi ($arch, $phase, $accel)." || echo "Des contrôles ont échoué." >&2
	exit $status
fi
if [[ $phase == p17 ]]; then
	for lab in p07 p17; do
		echo "Laboratoire $lab"
		guest "SUDO_UID=1000 SUDO_GID=1000 bash /root/lab/repo/scripts/lab-$lab.sh" || status=1
	done
	[[ $status -eq 0 ]] && echo "Tous les contrôles ont réussi ($arch, $phase, $accel)." || echo "Des contrôles ont échoué." >&2
	exit $status
fi
if [[ $phase == p16 ]]; then
	guest 'bash /root/lab/guest.sh disk' || status=1
	power_cut
	power_on
	wait_guest 'systemctl is-system-running --wait >/dev/null; test -e /etc/probe-lab-vm'
	guest 'bash /root/lab/guest.sh power' || status=1
	[[ $status -eq 0 ]] && echo "Tous les contrôles ont réussi ($arch, $phase, $accel)." || echo "Des contrôles ont échoué." >&2
	exit $status
fi
guest 'bash /root/lab/guest.sh first' || status=1
boot=$(guest 'cat /proc/sys/kernel/random/boot_id')
guest 'systemctl reboot' || true
wait_guest "test \$(cat /proc/sys/kernel/random/boot_id) != $boot && systemctl is-system-running --wait >/dev/null; test \$(cat /proc/sys/kernel/random/boot_id) != $boot"
guest 'bash /root/lab/guest.sh second' || status=1
[[ $status -eq 0 ]] && echo "Tous les contrôles ont réussi ($arch, $accel)." || echo "Des contrôles ont échoué." >&2
exit $status

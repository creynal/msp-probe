#!/bin/bash
# Contrôles de P15, exécutés en root DANS la VM jetable par scripts/lab-p15.sh.
# Ils créent un compte et un service : ne jamais lancer ailleurs.
set -uo pipefail
[[ $EUID -eq 0 && -e /etc/probe-lab-vm ]] || { echo "Réservé à la VM de laboratoire." >&2; exit 2; }
cd /root/lab || exit 2

failed=0
ok() { echo "OK     $*"; }
ko() { echo "ÉCHEC  $*"; failed=1; }
check() { local what=$1 out; shift; if out=$("$@" 2>&1); then ok "$what${out:+ ($out)}"; else ko "$what"; [[ -z $out ]] || tail -15 <<<"$out" | sed 's/^/       /'; fi; }
equal() { [[ $1 == "$2" ]] || { echo "obtenu « $1 », attendu « $2 »"; return 1; }; }
pid() { systemctl show -p MainPID --value probe.service; }
uuid() { probe status --json | sed -n 's/.*"probe_uuid": "\(.*\)".*/\1/p'; }
devices() { probe inventory --json | grep -c '"interfaces"'; }
up() { local i; for ((i = 0; i < 90; i++)); do [[ $(probe status --json 2>/dev/null) == *'"running": true'* ]] && return 0; sleep 2; done; systemctl status --no-pager probe.service; return 1; }
wait_status() { # wait_status <texte>
	local i; for ((i = 0; i < 90; i++)); do [[ $(probe status 2>&1) == *"$1"* ]] && return 0; sleep 2; done; probe status; return 1; }
traffic() { ip neigh flush all; ping -c 2 -W 2 10.0.2.2 >/dev/null 2>&1; ping -c 1 -W 1 10.0.2.77 >/dev/null 2>&1; true; }
snapshot() { stat -c '%n %a %U:%G %Y %i' /usr/local/bin/probe /etc/probe /etc/probe/config.toml /etc/systemd/system/probe.service /var/lib/probe; getent passwd probe; }
field() { awk -v k="$1:" '$1 == k {print $2}' "/proc/$(pid)/status"; }
sum() { sha256sum "$1" | cut -d' ' -f1; }
rmm() { # rmm <code attendu> <arguments...>
	local want=$1 code; shift
	/root/lab/probe-rmm.sh "$@"; code=$?
	equal "$code" "$want"; }

first() {
	echo "Système : $(. /etc/os-release; echo "$PRETTY_NAME"), $(uname -rm), systemd $(systemctl --version | awk 'NR == 1 {print $2}')"
	check "installation refusée sans root" bash -c '! setpriv --reuid=65534 --regid=65534 --clear-groups /opt/lab/probe install --config /opt/lab/config.toml'
	check "première installation" ./probe install --config config.toml
	check "service démarré" systemctl start probe.service
	check "signe de vie enregistré" up
	check "compte non root" bash -c "[[ $(field Uid) != 0 ]] && equal() { [[ \$1 == \$2 ]]; } && equal '$(ps -o user= -p "$(pid)" | tr -d ' ')' probe"
	check "seul droit : CAP_NET_RAW" equal "$(field CapEff) $(field CapPrm) $(field CapBnd)" "0000000000002000 0000000000002000 0000000000002000"
	check "NoNewPrivileges et seccomp actifs" equal "$(field NoNewPrivs) $(field Seccomp)" "1 2"
	check "aucun port en écoute" bash -c "! ss -Hlnptu | grep 'pid=$(pid),'"
	# En root dans l'espace du service : seul le montage en lecture seule s'y oppose.
	check "système de fichiers en lecture seule hors de l'état" bash -c 'for f in /etc/probe/x /usr/local/bin/x /var/lib/x /root/x /boot/x; do nsenter -t $(pid) -m touch $f 2>/dev/null && { echo "$f accepté"; exit 1; }; done; nsenter -t $(pid) -m touch /var/lib/probe/x && rm /var/lib/probe/x'
	traffic
	check "un appareil observé" bash -c 'for i in $(seq 60); do n=$(probe inventory --json | grep -c "\"interfaces\""); ((n > 0)) && exit 0; sleep 2; done; exit 1'
	check "status sain" probe_ok
	check "fichiers d'état privés" bash -c '! find /var/lib/probe -mindepth 0 \( -perm /077 -o ! -user probe \) | grep .'
	check "diagnostics sans problème" bash -c 'probe diagnostics | grep "Problèmes : aucun"'
	check "diagnostics refusés à un autre compte, sans fuite" bash -c '! setpriv --reuid=65534 --regid=65534 --clear-groups probe diagnostics 2>/dev/null | grep 10.0.2'
	echo "INFO   $(systemd-analyze security probe.service --no-pager | tail -1 | tr -cd '[:print:]')"

	local before after p
	before=$(snapshot) p=$(pid)
	check "deuxième installation" bash -c './probe install --config config.toml | grep "aucun changement"'
	after=$(snapshot)
	check "deuxième installation sans effet" equal "$after" "$before"
	check "service non perturbé" equal "$(pid)" "$p"

	systemctl kill -s KILL probe.service
	sleep 12
	check "redémarrage après un arrêt brutal" up
	check "arrêt propre" bash -c 'systemctl stop probe.service && journalctl -u probe.service -o cat -n 8 | grep "écoute arrêtée"'
	check "consultation en root, service arrêté" bash -c 'probe status | grep "service arrêté"'
	check "redémarrage après cette consultation" bash -c 'systemctl start probe.service'
	check "état lisible ensuite" up
	uuid >uuid; devices >devices; cat /proc/sys/kernel/random/boot_id >boot
}
probe_ok() { local i; for ((i = 0; i < 40; i++)); do probe status >/dev/null && return 0; sleep 2; done; probe status; return 1; }

second() {
	check "la VM a redémarré" bash -c '[[ $(cat /proc/sys/kernel/random/boot_id) != $(cat boot) ]]'
	check "service relancé au démarrage" up
	check "arrêt propre au redémarrage" bash -c 'journalctl -b -1 -u probe.service -o cat -n 8 | grep -q "écoute arrêtée"'
	check "même identité" equal "$(uuid)" "$(cat uuid)"

	# Base d'une version antérieure, puis mise à niveau et retour arrière.
	systemctl stop probe.service
	rm -rf /var/lib/probe/probe.db* && install -m 0755 probe-old /usr/local/bin/probe
	check "ancienne version démarrée" systemctl start probe.service
	check "ancienne version en service" up
	traffic; sleep 15
	local id n; id=$(uuid) n=$(devices)
	check "un appareil connu de l'ancienne version" bash -c "(($n > 0))"
	check "somme de contrôle fausse refusée" rmm 2 upgrade ./probe "$(sum probe-old)"
	check "autre architecture refusée" rmm 2 upgrade ./probe-foreign "$(sum probe-foreign)"
	printf '#!/bin/sh\n[ "$1" = run ] && exit 1\n[ "$1" = install ] && exec install -m 0755 "$0" /usr/local/bin/probe\nexec /root/lab/probe "$@"\n' >broken; chmod +x broken
	export PROBE_START_TIMEOUT=60
	check "version défectueuse : retour automatique" rmm 1 upgrade ./broken "$(sum broken)"
	check "ancienne version toujours là" equal "$(sum /usr/local/bin/probe) $(uuid)" "$(sum probe-old) $id"
	export PROBE_START_TIMEOUT=180
	check "mise à niveau" rmm 0 upgrade ./probe "$(sum probe)"
	check "nouvelle version, même identité" equal "$(sum /usr/local/bin/probe) $(uuid)" "$(sum probe) $id"
	check "appareils conservés" bash -c "(($(devices) >= $n))"
	check "retour arrière" rmm 0 rollback
	check "ancienne version, même identité" equal "$(sum /usr/local/bin/probe) $(uuid)" "$(sum probe-old) $id"
	check "appareils conservés après retour" bash -c "(($(devices) >= $n))"
	check "sauvegardes privées" equal "$(stat -c %a /var/backups/probe)" 700
	check "nouvelle mise à niveau" rmm 0 upgrade ./probe "$(sum probe)"

	# Transmission demandée mais impossible : le bac à sable accepte le nœud.
	sed 's/mode = "local"/mode = "sync"/' config.toml >sync.toml
	printf '[sync]\nhost = "ingest.example.ts.net"\ntoken_file = "/etc/probe/token"\n' >>sync.toml
	echo synthetic-token-for-lab >/etc/probe/token
	install -o probe -g probe -m 0600 /dev/stdin /var/lib/probe/enroll.key <<<tskey-auth-synthetic
	check "passage en mode sync" bash -c './probe install --config sync.toml && systemctl restart probe.service'
	check "droits du jeton corrigés" equal "$(stat -c '%a %U' /etc/probe/token)" "600 probe"
	check "service en marche" up
	local p; p=$(pid)
	check "absence de réseau privé signalée" bash -c 'for i in $(seq 200); do probe status | grep -E "transmission : (inaccessible|accès refusé)" && exit 0; sleep 2; done; probe status; exit 1'
	check "service toujours en marche" equal "$(pid)" "$p"
	check "aucun port TCP en écoute" bash -c "! ss -Hlnpt | grep 'pid=$p,'"
	check "secrets absents du journal et du diagnostic" bash -c '! { journalctl -u probe.service -o cat; probe diagnostics; probe diagnostics --json; } | grep synthetic'
	echo "INFO   mémoire du service : $(($(field VmRSS) / 1024)) Mo, pic $(($(field VmHWM) / 1024)) Mo"
}

# P16 : l'état est sur un petit disque à part, que d'autres remplissent.
intact() { # contrôle une copie, le service peut tourner
	rm -rf copy && mkdir copy && cp /var/lib/probe/probe.db* copy/ && python3 - <<'PY'
import sqlite3
c = sqlite3.connect("copy/probe.db")
r = c.execute("PRAGMA integrity_check").fetchone()[0], len(c.execute("PRAGMA foreign_key_check").fetchall())
print(*r)
raise SystemExit(r != ("ok", 0))
PY
}
fill() { # fill <Mio à laisser libres>
	rm -f /var/lib/probe/filler
	local free; free=$(df -Pm /var/lib/probe | awk 'NR == 2 {print $4}')
	fallocate -l $(((free - $1) * 1048576)) /var/lib/probe/filler; }
disk() {
	truncate -s 400M /root/state.img && mkfs.ext4 -q -m 0 /root/state.img
	mkdir -p /var/lib/probe && echo '/root/state.img /var/lib/probe ext4 loop 0 0' >>/etc/fstab && mount /var/lib/probe && rmdir /var/lib/probe/lost+found
	sed 's/mode = "local"/mode = "sync"/' config.toml >sync.toml
	printf '[sync]\nhost = "ingest.example.ts.net"\ntoken_file = "/etc/probe/token"\n[[links]]\nname = "box"\npath = "lan"\nprotocol = "icmp"\ntarget = "10.0.2.2"\nevery = "5s"\n' >>sync.toml
	check "installation" ./probe install --config sync.toml
	install -o probe -g probe -m 0600 /dev/stdin /etc/probe/token <<<synthetic-token-for-lab
	check "service démarré" systemctl start probe.service
	check "signe de vie enregistré" up
	uuid >uuid; local p; p=$(pid)
	fill 30
	check "disque presque plein signalé" wait_status "espace disque presque épuisé"
	fill 0; dd if=/dev/zero of=/var/lib/probe/rest bs=4k 2>/dev/null
	echo "INFO   octets libres : $(df -PB1 /var/lib/probe | awk 'NR == 2 {print $4}')"
	for ((i = 0; i < 30; i++)); do traffic; sleep 5; done
	check "service toujours en marche, disque plein" equal "$(pid)" "$p"
	check "consultation possible, disque plein" bash -c 'probe status; (($? == 0 || $? == 4))'
	rm -f /var/lib/probe/filler /var/lib/probe/rest
	sleep 75 # un signe de vie par minute
	check "enregistrement repris" up
	check "disque plein levé" bash -c 'for i in $(seq 40); do probe status | grep -q "espace disque" || exit 0; sleep 3; done; exit 1'
	check "service jamais relancé" equal "$(pid)" "$p"
	check "base intacte" intact
	traffic
	check "un appareil enregistré avant la coupure" bash -c 'for i in $(seq 40); do n=$(probe inventory --json | grep -c "\"interfaces\""); ((n > 0)) && exit 0; sleep 3; done; exit 1'
	devices >devices; sync
	# La coupure suit, pendant que la sonde écrit.
	for ((i = 0; i < 6; i++)); do traffic; sleep 2; done
}
power() {
	check "service relancé après la coupure" up
	check "même identité" equal "$(uuid)" "$(cat uuid)"
	check "base intacte" intact
	check "appareils conservés" bash -c "(($(devices) >= $(cat devices)))"
	check "arrêt précédent non annoncé" bash -c '! journalctl -b -1 -u probe.service -o cat -n 3 | grep "écoute arrêtée"'
}

export -f equal pid
mkdir -p /opt/lab && cp probe config.toml /opt/lab && chmod -R a+rX /opt/lab
"$1"
exit $failed

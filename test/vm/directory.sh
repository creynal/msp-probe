#!/bin/bash
# Contrôles de P18 avec un vrai contrôleur de domaine Samba AD, exécutés en
# root DANS la VM jetable par scripts/lab-p15.sh. Installe des paquets et
# crée un domaine : ne jamais lancer ailleurs.
[[ $EUID -eq 0 && -e /etc/probe-lab-vm ]] || { echo "Réservé à la VM de laboratoire." >&2; exit 2; }
site=voisinage
. /root/lab/repo/scripts/lab-common.sh

echo "Installation de Samba"
printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d; chmod +x /usr/sbin/policy-rc.d # aucun service lancé
DEBIAN_FRONTEND=noninteractive dpkg -i /root/lab/debs/*.deb >"$work/dpkg.log" 2>&1 || { tail -20 "$work/dpkg.log"; exit 1; }
rm -f /etc/samba/smb.conf
samba-tool domain provision --realm=CORP.TEST --domain=CORP --server-role=dc --dns-backend=SAMBA_INTERNAL \
	--host-name=dc1 --host-ip=192.168.1.200 --adminpass=Synthetic-Admin-1 >"$work/provision.log" 2>&1 || { tail -20 "$work/provision.log"; exit 1; }
sam=/var/lib/samba/private/sam.ldb

# Autorité de test, et une autre qui n'a rien signé.
cd "$work"
for ca in ca other; do openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$ca" -keyout $ca.key -out $ca.pem 2>/dev/null; done
openssl req -newkey rsa:2048 -nodes -subj /CN=dc1.corp.test -keyout dc.key -out dc.csr 2>/dev/null
openssl x509 -req -in dc.csr -CA ca.pem -CAkey ca.key -days 2 -extfile <(echo subjectAltName=DNS:dc1.corp.test) -out dc.pem 2>/dev/null
mkdir -p -m 0700 /var/lib/samba/private/tls
install -m 0600 dc.key /var/lib/samba/private/tls/lab.key; install -m 0644 dc.pem /var/lib/samba/private/tls/lab.pem; install -m 0644 ca.pem /var/lib/samba/private/tls/labca.pem
sed -i '/^\[global\]/a tls keyfile = tls/lab.key\ntls certfile = tls/lab.pem\ntls cafile = tls/labca.pem' /etc/samba/smb.conf

samba-tool user create probe-lecture Synthetic-Read-1 >/dev/null
# Sans seuil de verrouillage, Samba ne compte pas les mots de passe refusés.
samba-tool domain passwordsettings set --account-lockout-threshold=5 >/dev/null
# Samba crée ces comptes désactivés jusqu'à leur jonction : 4096 les active.
declare -A dns
computer() { # computer <nom> <adresse DNS> <os> <version>
	samba-tool computer create "$1" >/dev/null
	dns[${1,,}]=$2
	ldbmodify -H $sam >/dev/null <<LDIF
dn: CN=$1,CN=Computers,DC=corp,DC=test
changetype: modify
replace: userAccountControl
userAccountControl: 4096
-
replace: dNSHostName
dNSHostName: ${1,,}.corp.test
-
replace: operatingSystem
operatingSystem: $3
-
replace: operatingSystemVersion
operatingSystemVersion: $4
LDIF
}
computer PC-COMPTA 192.168.1.50 "Windows 11 Pro" "10.0 (26100)"
computer VIEUX-PC 192.168.1.51 "Windows 7 Professionnel" "6.1 (7601)"
computer NAS 192.168.1.99 "Windows Server 2022 Standard" "10.0 (20348)" # même nom qu'un appareil vu, autre adresse
computer DESACTIVE 192.168.1.52 "Windows 10 Pro" "10.0 (19045)"
samba-tool user disable 'DESACTIVE$' >/dev/null
samba-tool computer create JAMAIS-JOINT >/dev/null
ldbmodify -H $sam >/dev/null <<'LDIF'
dn: CN=JAMAIS-JOINT,CN=Computers,DC=corp,DC=test
changetype: modify
replace: userAccountControl
userAccountControl: 4096
LDIF
ldbsearch -H $sam "(sAMAccountName=JAMAIS-JOINT\$)" dNSHostName | grep -q ^dNSHostName: && ldbmodify -H $sam >/dev/null <<'LDIF'
dn: CN=JAMAIS-JOINT,CN=Computers,DC=corp,DC=test
changetype: modify
delete: dNSHostName
LDIF
for ((i = 0; i < 700; i++)); do
	printf 'dn: CN=LOT-%d,CN=Computers,DC=corp,DC=test\nobjectClass: computer\nsAMAccountName: LOT-%d$\nuserAccountControl: 4096\ndNSHostName: lot-%d.corp.test\noperatingSystem: Windows 10 Pro\n\n' $i $i $i
done >lot.ldif
ldbadd -H $sam lot.ldif | tail -1
guid=$(ldbsearch -H $sam '(sAMAccountName=PC-COMPTA$)' objectGUID | sed -n 's/^objectGUID: //p')
echo "Domaine prêt : $(ldbsearch -H $sam '(objectCategory=computer)' dn | grep -c '^dn: CN') comptes d'ordinateurs"

create_network
ip -n "$probe_ns" address add 192.168.1.250/24 dev eth0
ip -n "$peer_ns" address add 192.168.1.200/24 dev peer0
ip -n "$peer_ns" link set lo up
ip netns exec "$peer_ns" samba -i --no-process-group >"$work/samba.log" 2>&1 &
samba=$!; pids+=("$samba")
for ((i = 0; i < 120; i++)); do in_peer ss -Hltn 'sport = :636' | grep -q 636 && in_peer ss -Hlun 'sport = :53' | grep -q 53 && break; sleep 1; done
for name in "${!dns[@]}"; do
	in_peer samba-tool dns add 192.168.1.200 corp.test "$name" A "${dns[$name]}" -U administrator%Synthetic-Admin-1 >"$work/dns.log" 2>&1 || { cat "$work/dns.log"; tail -20 "$work/samba.log"; exit 1; }
done

secret() { install -o "$user" -g "$group" -m 0600 /dev/stdin "$work/password" <<<"$1"; }
configure() { # configure <autorité>
	cat >"$work/config.toml" <<TOML
mode = "local"
[inventory]
interfaces = ["eth0"]
segments = ["192.168.1.0/24"]
[storage]
state_dir = "$work/state"
[directory]
server = "dc1.corp.test"
address = "192.168.1.200"
ca_file = "$work/$1.pem"
base_dn = "DC=corp,DC=test"
bind_user = "probe-lecture@corp.test"
password_file = "$work/password"
TOML
}
status() { as_user "$work/probe" status --config "$work/config.toml" 2>&1; }
wait_status() { local i; for ((i = 0; i < 90; i++)); do [[ $(status) == *"$1"* ]] && return 0; sleep 2; done; status; return 1; }
bad_passwords() { ldbsearch -H $sam '(sAMAccountName=probe-lecture)' badPwdCount | sed -n 's/^badPwdCount: //p'; }

# 1. Certificat d'une autorité inconnue : le mot de passe ne part pas.
secret Wrong-Password-1; configure other
start_probe
check "certificat refusé" wait_status "AD directory: unreachable (certificate refused"
[[ $(bad_passwords) =~ ^0?$ ]] && ok "aucune authentification tentée" || ko "authentification tentée : $(bad_passwords)"
stop_probe

# 2. Compte refusé : une seule tentative.
configure ca
start_probe
check "compte refusé" wait_status "AD directory: access denied (account or password refused)"
sleep 75
[[ $(bad_passwords) == 1 ]] && ok "une seule tentative" || ko "tentatives : $(bad_passwords)"
stop_probe

# 3. Lecture réelle.
secret Synthetic-Read-1
start_probe
check "émission du jeu « voisinage »" in_peer "$work/labtool" replay peer0 "$work/frames.txt"
check "annuaire lu" wait_status "AD directory: healthy"
expected() { python3 - "$work/live.json" "$guid" <<'PY'
import json, sys
devices = json.load(open(sys.argv[1]))["devices"]
errors = []
def expect(ok, what):
    if not ok: errors.append(what)
known = lambda d: [i["value"] for i in d["external_ids"] if i["kind"] == "ad_object_guid"]
named = lambda n: [d for d in devices if d["attributes"].get("name", {}).get("value", "").lower().split(".")[0] == n]
expect(sum(1 for d in devices if known(d)) == 704, "%d ordinateurs de l'annuaire" % sum(1 for d in devices if known(d)))
expect(not named("desactive") and not named("jamais-joint"), "compte désactivé ou jamais joint importé")
pc = named("pc-compta")
expect(len(pc) == 1 and known(pc[0]) == [sys.argv[2]] and [i["mac"] for i in pc[0]["interfaces"]] == ["00:11:22:00:00:0a"], "PC non relié : %s" % pc)
if pc:
    a = pc[0]["attributes"]
    expect(pc[0]["type"] == "workstation" and a["os"]["value"] == "Windows 11 Pro" and not a["os"].get("conflicts") and a["os_version"]["value"] == "10.0 (26100)", "PC mal décrit : %s" % a)
    expect(pc[0]["state"] == "recent", "PC " + pc[0]["state"])
old = named("vieux-pc")
expect(len(old) == 1 and old[0]["state"] == "external" and old[0]["last_seen"] is None and old[0]["type"] == "workstation", "ancien PC : %s" % old)
nas = named("nas")
expect(len(nas) == 2 and all(bool(known(d)) != bool(d["interfaces"]) for d in nas), "NAS relié sur son seul nom")
dc = named("dc1")
expect(len(dc) == 1 and dc[0]["type"] == "server" and [r["value"] for r in dc[0]["roles"]] == ["domain_controller"], "contrôleur : %s" % dc)
print("\n".join(errors) or "%d appareils" % len(devices))
sys.exit(bool(errors))
PY
}
wait_expected() { local i; for ((i = 0; i < 30; i++)); do inventory live.json; expected >/dev/null && break; sleep 5; done; expected; }
check "inventaire enrichi, sans fusion sur un seul nom" wait_expected
check "nouveaux appareils : ceux vus sur le LAN seulement" bash -c "[[ \$(setpriv --reuid=$user --regid=$group --clear-groups $work/probe status --config $work/config.toml) == *'New in the last 24 h: 9'* ]]"
echo "Mémoire de la sonde : $(awk '/VmRSS|VmHWM/ {print $1, $2, $3}' "/proc/$service/status" | tr '\n' ' ')"

# 4. Annuaire arrêté : rien ne disparaît.
kill -TERM "$samba"; sleep 5; pkill -KILL -x samba || true
sleep 30
check "écoute sans interruption" wait_status "capture eth0: healthy"
check "inventaire conservé" wait_expected
stop_probe

# 5. Seules destinations : le contrôleur, en LDAPS et en DNS.
check "seules destinations : le contrôleur, ports 636 et 53" python3 - "$work/sniff0" <<'PY'
import collections, sys
seen = collections.Counter()
for line in open(sys.argv[1]):
    f = bytes.fromhex(line.split()[1])
    kind = f[12:14].hex()
    if kind == "0806": seen["ARP " + ".".join(map(str, f[38:42]))] += 1
    elif kind == "0800": seen["%s/%d" % (".".join(map(str, f[30:34])), int.from_bytes(f[36:38], "big"))] += 1
    else: seen[kind] += 1
print(dict(seen))
sys.exit(not set(seen) <= {"ARP 192.168.1.200", "192.168.1.200/636", "192.168.1.200/53"} or "192.168.1.200/636" not in seen)
PY
grep -qi "synthetic\|pc-compta" "$work/run.log" && ko "secret ou nom dans le journal" || ok "ni secret ni nom d'appareil dans le journal"
finish

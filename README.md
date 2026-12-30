# probe

Sonde autonome d'inventaire et de qualité réseau pour MSP, destinée à Debian et Ubuntu 64 bits (AMD64 et ARM64, dont Raspberry Pi). Les règles de développement sont dans `CLAUDE.md`, à la racine du dépôt, et l'historique dans [docs/progress.md](docs/progress.md).

**État : P23, non prête pour la production.** Preuves, chiffres et contrôles ouverts : [docs/qualification.md](docs/qualification.md). `probe run` écoute ARP, DHCPv4, NDP, mDNS/DNS-SD, LLMNR, NetBIOS, SSDP et LLDP sur les interfaces configurées, tient l'inventaire local et mesure la qualité des liens désignés. L'installation en service et la mise à niveau par le RMM sont décrites dans [docs/exploitation.md](docs/exploitation.md). Pour les techniciens sur site : [docs/guide-technicien.md](docs/guide-technicien.md). La transmission à l'API passe par un nœud Tailscale intégré, voir [docs/tailnet.md](docs/tailnet.md). Le contrat proposé à l'API est dans [docs/ingestion.md](docs/ingestion.md).

## Développement

**Toujours compiler avec `make`** : il retire des fonctions de Tailscale indésirables, voir [docs/tailnet.md](docs/tailnet.md). Pour une commande `go` directe, reprendre les étiquettes avec `export GOFLAGS=$(make -s goflags)`.

Prérequis : Go (version minimale dans `go.mod`), un compilateur C pour les tests de concurrence, `make` et `file`.

```sh
make -j4 check          # format, modules, vet, tests, tests -race
make -j2 build-linux    # dist/probe-linux-amd64 et dist/probe-linux-arm64
make build-linux VERSION=0.1.0
scripts/release.sh 0.1.0 # archive pour le RMM, depuis le dernier commit
```

Le scénario de référence « box seule » est dans `testdata/box-seule` : des trames synthétiques et l'inventaire JSON attendu. `testdata/voisinage` fait de même pour LLMNR, NetBIOS, SSDP et LLDP. `go test ./cmd/probe -run Replay` les rejoue du décodage jusqu'à la CLI. Après un changement voulu, régénérer avec `-update` et relire le diff du JSON.

La capture réelle se valide dans un réseau virtuel isolé, sans toucher aux interfaces de la machine :

```sh
make lab-build
sudo scripts/lab-p07.sh    # écoute passive, 40 s
sudo scripts/lab-p08.sh    # vérifications ARP et DNS inverse, 2 min
sudo scripts/lab-p09.sh    # santé et interruptions de l'écoute, 4 min
sudo scripts/lab-p11.sh    # mesures ICMP, DNS, HTTPS et chute d'un VPN, 2 à 4 min
sudo scripts/lab-p17.sh    # LLMNR, NetBIOS, SSDP et LLDP passifs, 30 s
scripts/lab-p14.sh         # transport privé, sans sudo, dans un vrai tailnet de test
scripts/lab-p15.sh         # installation et mise à niveau, sans sudo, dans une VM jetable (après make build-linux)
scripts/lab-p15.sh amd64 p16   # disque plein et coupure de courant, même VM
LAB_DEBS=<dossier> scripts/lab-p15.sh amd64 p18   # vrai contrôleur Samba AD, même VM (voir l'en-tête du script)
LAB_DEBS=<dossier> scripts/lab-p15.sh amd64 p19   # vrai agent Net-SNMP, même VM
```

## Utilisation

```sh
probe version
probe check-config --config examples/box-seule.toml
probe run --config /etc/probe/config.toml                # chemin par défaut
probe status --config /etc/probe/config.toml             # --json pour le RMM
probe inventory --json --config /etc/probe/config.toml   # chemin par défaut
probe inventory --table  # résumé lisible, une ligne par appareil
probe diagnostics                                        # droits, compteurs, limites de visibilité
probe install --config site.toml                         # service systemd, en root
probe help
```

`probe version` affiche la révision Git inscrite à la compilation : `unknown` sans commit, suffixe `-dirty` si l'arbre de travail était modifié.

## Configuration

Partir de [examples/box-seule.toml](examples/box-seule.toml). Toute clé inconnue est refusée, y compris celles des modules pas encore développés.

| Clé | Obligatoire | Règle |
|---|---|---|
| `mode` | oui | `"local"` : aucune transmission. `"sync"` : voir « Transmission » |
| `inventory.interfaces` | oui | Noms exacts, sans motif. `lo` est refusée |
| `inventory.segments` | oui | Réseaux RFC 1918 (`/16` au plus large) ou `fc00::/7` (`/48` au plus large), sans chevauchement |
| `inventory.exclusions` | non | Adresses ou réseaux inclus dans un segment |
| `inventory.recent_after` | non | Durée de `1m` à `168h`, par défaut `15m` |
| `verification.known_every` | non | Durée de `1m` à `24h`. Absente : appareils connus non vérifiés |
| `verification.discovery_segments` | non | Réseaux IPv4 inclus dans un segment, `/22` au plus large. Absente : aucune découverte |
| `verification.discovery_every` | non | Durée de `1h` à `168h`, par défaut `24h` |
| `verification.max_per_second` | non | De 1 à 20 requêtes ARP par seconde, par défaut 5 |
| `reverse_dns.server` | non | Adresse privée du serveur. Absente : aucune requête DNS |
| `reverse_dns.every` | non | Durée de `1h` à `168h` avant de redemander un nom, par défaut `24h` |
| `[directory]` | non | Lecture d'Active Directory, voir « Annuaire » |
| `[dhcp_windows]` | non | Import de baux, voir « Baux DHCP Windows » |
| `[[snmp]]` | non | Équipements réseau à lire, voir « SNMP » |
| `[[links]]` | non | Jusqu'à 50 cibles à mesurer, voir « Mesures de liens » |
| `[[throughput]]` | non | Tests de débit, voir « Débit » |
| `[sync]` | si `mode = "sync"` | Voir « Transmission ». Refusée en mode `local` |
| `storage.state_dir` | non | Chemin absolu, par défaut `/var/lib/probe` |
| `storage.max_megabytes` | non | Taille maximale de ce répertoire, de 50 à 5000, par défaut 500 |

Limites : un site dont le LAN utilise des adresses publiques, IPv4 ou IPv6 globales, ne peut pas les déclarer comme segment. `check-config` ne vérifie pas que les interfaces existent sur la machine.

## Écoute

`probe run` reste au premier plan jusqu'à SIGTERM ou SIGINT et écrit son journal sur la sortie d'erreur, sans nom ni adresse d'appareil.

- **Droits** : Linux et `CAP_NET_RAW`, sans être root. Sans ce droit, la commande s'arrête avec le code 1.
- **Passif par défaut** : rien n'est émis sans section `[verification]`, `[reverse_dns]`, `[directory]`, `[[snmp]]`, `[[links]]` ou `[[throughput]]`. La carte accepte tout le multicast, nécessaire pour NDP, mais n'est pas mise en mode promiscuous. Un filtre dans le noyau écarte le reste du trafic.
- **Interfaces** : seules celles de `inventory.interfaces`, Ethernet ou Wi-Fi. Une interface absente ou coupée est réessayée toutes les 5 s sans gêner les autres.
- **VLAN** : les trames étiquetées sont ignorées. Un VLAN s'observe par sa propre interface, préparée par l'administrateur.
- **Écritures** : un appareil nouveau est enregistré en 10 s au plus. Un appareil déjà connu est confirmé toutes les 5 min au plus, ou plus souvent si `recent_after` est inférieur à 15 min. `last_seen` peut donc retarder d'autant. Les dernières observations sont enregistrées à l'arrêt.
- **Pertes** : comptées et signalées dans le journal, au plus une fois par minute.
- La machine qui héberge la sonde n'apparaît pas dans l'inventaire.

## Santé

`probe status` lit la base sans la modifier, service démarré ou non, et ne cite aucun appareil. Il renvoie le code 0 si tout est sain et 4 si un problème est signalé.

- **Service** : `run` enregistre un signe de vie chaque minute. Au-delà de 3 min de silence, le service est considéré comme interrompu.
- **Collecteurs** : `healthy`, `partial`, `unreachable`, `denied`, `disabled` (non configuré) ou `pending` (pas encore de résultat). Ces deux derniers n'ont pas de date `since` dans le JSON.
- **Écoute sans trame** : signalée après `recent_after`, car un câble débranché ne provoque aucune erreur.
- **Couverture** d'un segment : `covered` (écoute et découverte ARP), `partial` (écoute seule : les appareils muets restent invisibles) ou `invisible` (aucun appareil vu récemment). Même `covered` ne garantit pas que tout est vu.
- **Nouveaux appareils** : un seul événement par appareil, à sa première présence sur le LAN. Une simple attribution DHCP n'en crée pas. Au premier démarrage, tout le parc est nouveau. Une MAC privée renouvelée compte comme un nouvel appareil.

## Vérifications actives

Facultatives, voir [examples/verifications.toml](examples/verifications.toml). Valider leur impact avec l'équipe sécurité avant de les activer chez un client.

- **ARP seulement** : ni ICMP, ni balayage de ports. ARP ne franchit pas un routeur, et un PC qui bloque le ping y répond.
- **Appareils connus** (`known_every`) : seuls ceux restés silencieux pendant la moitié de cette durée sont redemandés, et plus du tout après 24 h de silence.
- **Découverte** (`discovery_segments`) : chaque adresse est demandée une fois par période. Un premier passage a lieu 30 s après chaque démarrage.
- **Périmètre** : juste avant l'envoi, chaque adresse doit être dans un segment déclaré, hors exclusions et dans le réseau de l'interface. L'interface doit donc avoir une adresse IPv4 dans ce segment.
- **DNS inverse** : une question à la fois, au seul serveur configuré, pour les adresses observées dans les segments. Le nom obtenu a une confiance faible, car un enregistrement peut être périmé. Une panne DNS est signalée dans le journal, réessayée toutes les 5 min et ne gêne pas l'écoute.

Limites : IPv6 n'est pas vérifié activement. Un routeur ou un répéteur qui répond en ARP pour d'autres machines (proxy ARP) se verra attribuer leurs adresses, surtout pendant une découverte.

## Annuaire

Facultatif, voir [examples/annuaire.toml](examples/annuaire.toml). La sonde lit les comptes d'ordinateurs d'Active Directory pour compléter nom, système et version. Sans annuaire, le reste fonctionne à l'identique.

| Clé | Obligatoire | Règle |
|---|---|---|
| `directory.server` | oui | Nom complet du contrôleur de domaine, vérifié dans son certificat |
| `directory.address` | oui | Son adresse IP privée. Le port est toujours 636 (LDAPS) |
| `directory.base_dn` | oui | Où chercher, par exemple l'unité d'organisation du site |
| `directory.bind_user` | oui | Compte dédié en lecture seule, sous la forme `compte@domaine` |
| `directory.password_file` | oui | Fichier de mode 0600 contenant son mot de passe |
| `directory.ca_file` | non | Autorité interne du domaine. Absente : autorités du système |
| `directory.dns_server` | non | Serveur DNS du domaine en adresse privée, par défaut `address` |
| `directory.every` | non | Durée de `1h` à `168h`, par défaut `6h` |

- **Lecture seule** : une authentification et des recherches paginées, limitées aux ordinateurs activés et à cinq attributs. Aucun utilisateur n'est lu, et les renvois vers d'autres serveurs sont ignorés.
- **Présence** : l'annuaire n'en prouve aucune. Un ordinateur jamais vu sur le LAN a l'état `external` et ne compte pas comme nouvel appareil.
- **Rapprochement** : AD ne connaît pas les adresses MAC. Un ordinateur n'est relié à un appareil vu que si deux indices concordent : l'appareil a annoncé ce nom lui-même (DHCP, LLMNR, NetBIOS, mDNS), et le DNS du domaine donne l'adresse IP qu'il utilise. Sinon, les deux restent séparés : un PC peut donc apparaître deux fois.
- **Compte refusé** : pas de nouvel essai avant 24 h, pour ne pas verrouiller le compte, sauf si le fichier du mot de passe change. Un redémarrage du service provoque aussi un essai.
- **Panne** : signalée par `probe status`, réessayée toutes les 5 min puis jusqu'à une fois par heure. Rien n'est effacé.
- **Suppression** : un ordinateur retiré de l'annuaire et absent du LAN est oublié après 30 jours, si l'annuaire est resté lisible.
- **Limite** : 5000 ordinateurs. Au-delà, restreindre `base_dn`.

Une machine du LAN qui usurpe à la fois le nom et l'adresse d'un ordinateur du domaine serait prise pour lui : la sonde n'authentifie pas les appareils.

## Baux DHCP Windows

Facultatif, voir [examples/dhcp-windows.toml](examples/dhcp-windows.toml). La sonde lit un fichier exporté par le serveur DHCP et déposé par le RMM. Elle ne se connecte jamais à ce serveur. La mise en place, le format et les règles sont dans [docs/import-dhcp-windows.md](docs/import-dhcp-windows.md).

| Clé | Obligatoire | Règle |
|---|---|---|
| `dhcp_windows.file` | oui | Chemin absolu du fichier, non modifiable par tous les comptes |
| `dhcp_windows.scopes` | non | Réseaux IPv4 privés du site, par défaut ceux de `inventory.segments`. Les autres baux sont ignorés |
| `dhcp_windows.max_age` | non | Âge maximal de l'export, de `1h` à `168h`, par défaut `24h` |

Un bail ne prouve pas la présence de l'appareil et ne fusionne rien.

## SNMP

Facultatif, voir [examples/snmp.toml](examples/snmp.toml). La sonde lit l'identité, le modèle, la disponibilité et les compteurs d'interfaces des équipements désignés. Un bloc `[[snmp]]` par équipement, 32 au plus.

| Clé | Obligatoire | Règle |
|---|---|---|
| `name` | oui | 1 à 32 minuscules, chiffres, `-` ou `_`, sans doublon |
| `address` | oui | Adresse IP privée, non exclue. Le port est toujours 161 (UDP) |
| `version` | non | `3` par défaut. `2c` seulement s'il est demandé explicitement |
| `user` | en v3 | Compte en lecture seule, réservé à la sonde |
| `auth_protocol` | non | `sha256` par défaut, `sha512` ou `sha` |
| `priv_protocol` | non | `aes` (128 bits) par défaut, `aes256`, ou `aes256c` pour la variante de Cisco |
| `auth_password_file`, `priv_password_file` | en v3 | Fichiers de mode 0600, 8 caractères au moins |
| `community_file` | en v2c | Fichier de mode 0600 contenant la communauté |
| `tables` | non | `true` pour lire aussi ce que l'équipement sait des autres appareils. `false` par défaut |
| `every` | non | Durée de `1m` à `1h`, par défaut `5m` |

- **Lecture seule** : uniquement des requêtes GET et GETBULK, jamais SET. Aucune communauté n'est devinée. Le contact et l'emplacement ne sont pas lus.
- **SNMPv3** est toujours authentifié et chiffré. MD5 et DES sont refusés. **SNMPv2c** transmet la communauté en clair : ne jamais lui donner un droit d'écriture.
- **Limites par lecture** : 1 min, 400 requêtes, 4 Mio, 512 interfaces. Quatre équipements à la fois au plus.
- **Compte refusé** : pas de nouvel essai avant 24 h, ou une heure si ces identifiants ont déjà fonctionné, sauf si le fichier du mot de passe change ou au redémarrage du service. En v2c, une communauté refusée ne se distingue pas d'un équipement éteint : les essais s'espacent jusqu'à une heure tant que l'équipement n'a jamais répondu.
- **Rapprochement** : l'équipement n'est relié à un appareil vu sur le LAN que si la carte qui utilise l'adresse figure parmi ses interfaces. Derrière un routeur, il est identifié par sa propre adresse MAC et reste `external`. Une réponse SNMP ne vaut pas présence sur le LAN.
- **Compteurs** : différences entre deux lectures. Après un redémarrage, une remise à zéro ou un doute, le compteur est absent, voir [docs/mesures.md](docs/mesures.md#relevés-snmp).
- **Tables réseau** (`tables = true`), lues toutes les 30 min : adresses MAC par port et VLAN d'un switch, voisins LLDP, voisins IP d'un routeur. Elles ajoutent `switch_port`, `vlan` et `neighbor_addresses` aux appareils connus, et créent en `external` ceux que la sonde ne voit pas. Elles ne prouvent jamais une présence et ne fusionnent aucun appareil.
- **`switch_port`** (`<name> <port>`) est absent si le port mène à un autre switch ou à une borne Wi-Fi : voisin LLDP de ce type, switch configuré ici, ou plus de 3 adresses sur le port. Derrière un petit switch non administrable, le port indiqué est celui qui y mène. Lire tous les switchs du site améliore ce tri.
- **Tables incomplètes** : signalées dans `status`, et aucun port n'est alors déduit. Limite de 5 000 lignes par table. Les voisins IPv6 et les tables propres à un constructeur ne sont pas lus. Certains switchs, dont des Cisco, ne montrent ainsi que le VLAN par défaut.
- **Exclusions** : un appareil n'est reconnu comme exclu dans ces tables que si la table des voisins IP donne son adresse.
- **Imprimantes et onduleurs** : reconnus d'eux-mêmes par leurs objets standard (Printer-MIB, UPS-MIB). État, alertes, compteur de pages et consommables, ou source, batterie, charge et autonomie. Beaucoup d'onduleurs n'ont que les objets de leur constructeur et ne sont pas reconnus ainsi.
- **Volume** : environ 2,4 Mo par jour en local pour un switch de 48 ports actifs. Au-delà d'une dizaine, allonger `every`.

## Mesures de liens

Facultatives, voir [examples/liens.toml](examples/liens.toml). Chaque section `[[links]]` désigne une cible. Le calcul est décrit dans [docs/mesures.md](docs/mesures.md).

| Clé | Obligatoire | Règle |
|---|---|---|
| `name` | oui | Nom unique, 1 à 32 minuscules, chiffres, `-` ou `_` |
| `path` | oui | Chemin attendu : `lan`, `inter_vlan`, `vpn` ou `internet`. `lan` exige une cible dans un segment déclaré |
| `protocol` | oui | `icmp`, `dns` ou `https` |
| `target` | oui | Adresse IP, ou URL `https://` sans compte ni paramètre |
| `query` | pour `dns` | Nom à demander (enregistrement A). Il doit exister |
| `interface` | non | Seule interface autorisée pour cette mesure. Absente : routes de la machine |
| `every` | non | `icmp` : `30s`, minimum `5s`. `dns` : `1m`, minimum `10s`. `https` : `1m`, minimum `30s`. Maximum `5m` |
| `timeout` | non | `icmp` : `2s`, `dns` : `3s`, `https` : `10s`. De `100ms` à `30s`, inférieur à `every` |

- **VPN monté sur la machine** : renseigner `interface`. Si le tunnel tombe, la mesure est signalée impossible au lieu de passer par Internet. Si le VPN est monté par la box ou le firewall, la sonde ne peut pas vérifier le chemin réel.
- **Destinations refusées** : boucle locale, multicast, adresse de diffusion d'un segment, `inventory.exclusions` et adresses Tailscale. Un nom HTTPS est vérifié de nouveau à chaque résolution.
- **HTTPS** : certificat validé avec les autorités du système. Une autorité interne doit donc y être installée. Les redirections et les proxys ne sont pas suivis, et le contenu n'est pas lu.
- **`probe status`** montre la dernière période de chaque lien. Une cible en panne ne change pas le code de sortie : la sonde fonctionne, c'est son résultat. Une mesure impossible à émettre donne le code 4.

## Débit

Facultatif et **désactivé par défaut**, voir [examples/debit.toml](examples/debit.toml). La sonde télécharge de temps en temps un fichier que vous hébergez. Chaque test occupe le lien du client : choisir les limites en conséquence. Le calcul est décrit dans [docs/mesures.md](docs/mesures.md#débit-applicatif-observé).

| Clé | Obligatoire | Règle |
|---|---|---|
| `name`, `path`, `interface` | comme `[[links]]` | Mêmes règles que les mesures de liens |
| `target` | oui | URL `https://` sans compte ni paramètre. Jamais l'API d'ingestion ni une adresse Tailscale |
| `every` | non | Durée de `1h` à `168h`, par défaut `24h` |
| `max_megabytes` | non | De 1 à 1000 (millions d'octets) par test, par défaut 50 |
| `max_duration` | non | Durée de `1s` à `1m`, par défaut `10s` |

- **Quatre cibles au plus, un seul test à la fois.** `probe diagnostics` affiche le volume maximal par jour.
- **Premier test** entre 5 min et 1 h 05 après le démarrage, à un instant aléatoire. Un redémarrage ne rapproche pas le test suivant. L'heure de la journée ne se choisit pas.
- **Fichier** : prévoir au moins `max_megabytes`, sur un serveur maîtrisé et de préférence compatible avec les plages (`Range`).
- **Pendant un test**, les temps de réponse des liens peuvent augmenter : c'est l'effet du téléchargement.
- **Lien lent** : le test s'arrête à `max_duration`. À 10 Mbit/s, il reçoit environ 12 Mo en 10 s.

## Transmission

`mode = "sync"` et la section `[sync]`, voir [examples/transmission.toml](examples/transmission.toml). L'enrôlement dans le réseau privé est décrit dans [docs/tailnet.md](docs/tailnet.md). Si l'API est injoignable, tout reste en file et `probe status` signale le défaut avec le code 4 : aucun envoi ne contourne le réseau privé. La file est bornée, voir « Rétention ».

| Clé | Obligatoire | Règle |
|---|---|---|
| `sync.host` | oui | Nom complet de l'API, sans `https://` ni port |
| `sync.client_cert`, `sync.client_key` | l'un ou l'autre | Certificat propre à la sonde et sa clé, au format PEM |
| `sync.token_file` | l'un ou l'autre | Fichier contenant un jeton propre à la sonde, de 16 à 4096 caractères |
| `sync.ca_file` | non | Autorité de l'API. Absente : autorités du système |

- **Secrets** : jamais dans le TOML. Les fichiers de clé et de jeton doivent être en mode 0600. Les credentials systemd sont acceptés. `check-config` vérifie les chemins, pas les fichiers, qui sont relus à chaque envoi : un renouvellement ne demande pas de redémarrage.
- **Rythme** : toutes les 5 min, à un instant propre à chaque sonde. En cas de panne, les essais s'espacent jusqu'à une heure environ. Le détail est dans [docs/ingestion.md](docs/ingestion.md).
- **Arrêt** : le dernier état de santé reste en file et part au démarrage suivant.

## État local

Le répertoire `storage.state_dir` contient `probe.db` (SQLite en mode WAL, avec `probe.db-wal` et `probe.db-shm`) et `probe.lock`.

- Le répertoire est créé en mode 0700 et les fichiers en 0600. Un répertoire existant accessible à d'autres comptes est refusé, sans modification.
- Une seule instance peut écrire à la fois. Le noyau libère le verrou si le processus meurt.
- L'UUID de la sonde est créé une seule fois. Ne jamais copier ce répertoire d'une sonde à l'autre.
- Une base écrite par une version plus récente est refusée. Un retour arrière peut donc exiger de restaurer la sauvegarde de la base.
- Ne pas copier `probe.db` seul pendant que la sonde fonctionne : les dernières écritures peuvent être dans le WAL.
- Une coupure de courant peut faire perdre les toutes dernières écritures, sans corrompre la base (`synchronous=NORMAL`, choisi pour ménager les cartes SD).

La table `outbox` contient ce qui attend d'être transmis. En mode `local`, elle reste vide : personne ne la viderait. L'activation ultérieure de la transmission enverra d'abord un inventaire complet.

## Rétention

La taille du répertoire d'état est bornée par `storage.max_megabytes`, dont 16 Mo réservés au journal SQLite et à l'état Tailscale. SQLite refuse lui-même d'aller au-delà. Le fichier ne rétrécit pas après une purge : la place libérée est réutilisée.

**En temps normal**, une purge par heure efface :

- les mesures locales et les événements refusés par l'API, après 7 jours ;
- les anciennes valeurs d'un nom, d'un service ou d'une adresse remplacés depuis 7 jours ;
- les appareils absents depuis 30 jours, seulement si la sonde a vraiment écouté 5 des 7 derniers jours. S'ils reviennent, ils sont nouveaux. Un ordinateur encore présent dans l'annuaire n'est pas oublié.

Un événement en attente d'envoi n'expire jamais.

**Si la base dépasse 75 % de sa limite**, la sonde sacrifie dans cet ordre, jusqu'à redescendre à 65 % :

1. les copies locales des mesures de plus de 24 h ;
2. la précision des mesures en attente de plus de 24 h, regroupées par heure ;
3. les états d'appareils dépassés et les états de santé de plus de 24 h ;
4. les mesures en attente, des plus anciennes aux plus récentes ;
5. les états d'appareils en attente, remplacés ensuite par un inventaire complet.

Les événements d'identité (nouvel appareil, fusion) ne sont jamais effacés avant leur acquittement.

**Au-delà de 90 %, ou s'il reste moins de 64 Mio sur le disque**, la collecte est réduite : seule la présence des appareils déjà connus est enregistrée. Si le disque est rempli par un autre programme, rien n'est sacrifié dans la file, car cela ne libérerait pas le disque.

`probe status` affiche la place utilisée et le total des pertes, avec le code 4 pendant 24 h après une perte. `health` les transmet aussi à l'API.

## Inventaire

`probe inventory --json` lit la base sans la modifier, même pendant que le service tourne. Il échoue avec le code 1 si la sonde n'a jamais démarré.

`probe inventory --table` en donne un résumé : nom, type, constructeur, modèle, IP, MAC et dernière observation. Les appareils récents viennent d'abord, puis les anciens, triés par adresse. L'état exact n'est que dans le JSON. Une seule IP est affichée, de préférence IPv4 et non reprise par un autre appareil, et une seule MAC, la dernière vue. Les noms trop longs sont coupés et leurs caractères de contrôle retirés. Ce format est destiné à la lecture et peut changer : un script doit utiliser `--json`.

- **Rapprochement** : un appareil est reconnu par un identifiant fort (par exemple un GUID AD), sinon par son adresse MAC. Une IP ou un nom ne suffit jamais. Deux appareils connus ne fusionnent que si une observation portant un identifiant fort les relie.
- **`private`** : adresse MAC locale, souvent aléatoire. Après rotation, l'appareil apparaît comme nouveau.
- **`shared`** : carte réseau vue sur plusieurs appareils, par exemple une station d'accueil. Une observation par la seule MAC va au dernier appareil identifié dessus et peut donc être mal attribuée.
- **`reassigned`** : l'IP a depuis été utilisée par un autre appareil. **`conflict`** : utilisée par un autre dans la même période.
- **`attributes`** : la valeur la plus fiable, puis la plus récente, avec source, confiance (`low`, `medium`, `high`), règle et date. Les valeurs contradictoires sont dans `conflicts`. Un attribut absent est inconnu.
- **`type`** : conclusion des règles, ou `unknown` si rien n'est concluant ou si deux indices aussi fiables se contredisent. Le détail est dans `attributes.type`.
- **`state`**, calculé à la date `generated_at` : `recent` (vu sur le LAN depuis moins de `recent_after`), `stale` (vu avant, puis absent alors que la sonde écoutait vraiment depuis au moins `recent_after`), `external` (seulement mentionné par une autre source, par exemple une attribution DHCP), `undetermined` (la sonde n'a pas assez écouté pour conclure : arrêt, câble débranché, redémarrage récent, ou horloge qui a reculé).
- **`first_seen` et `last_seen`** ne concernent que le LAN. `documented_at` date la dernière mention par une source externe, qui ne prouve pas la présence.
- **`roles`** : un appareil peut en cumuler, par exemple une box `dhcp_server` et `ipv6_router`.
- **`services`** : ce que l'appareil annonce, avec quelques propriétés utiles à la classification. Un service d'impression ne prouve pas que l'appareil est une imprimante : un serveur peut partager la sienne.

### Ce que prouvent les trames

| Trame | Information retenue |
|---|---|
| ARP, émetteur | Présence et IP. Un test d'adresse (émetteur `0.0.0.0`) ne prouve que la présence |
| DHCP, client | Présence, nom, classe fournisseur (`dhcp_vendor_class`), options demandées (`dhcp_parameters`). L'IP n'est retenue que si le client l'utilise déjà comme source |
| DHCP, serveur | Présence, IP et rôle `dhcp_server` |
| DHCP, attribution (ACK) | `dhcp_lease` sur le client, sans présence ni adresse utilisée |
| DHCP, offre ou refus | Rien sur le client |
| NDP, émetteur | Présence et IPv6 utilisées. Un test d'adresse (émetteur `::`) ne prouve que la présence |
| NDP, annonce de routeur | Rôle `ipv6_router`, seulement si l'émetteur se déclare routeur par défaut |
| mDNS, tout émetteur | Présence et IP |
| mDNS, réponse | Nom et services, seulement si le message les relie à l'adresse IP de l'émetteur |
| LLMNR | Présence et IP. Nom, seulement quand l'émetteur vérifie que le sien est libre : les autres demandes nomment la machine recherchée |
| NetBIOS, enregistrement de nom | Présence, IP et nom de machine. Les noms de groupe et de personne sont ignorés |
| NetBIOS, annonce au voisinage réseau | Nom et type de serveur déclaré (`netbios_server_type`) |
| SSDP, annonce UPnP | Présence, IP, type d'appareil et logiciel déclarés, seulement si l'URL annoncée désigne l'émetteur |
| SSDP, recherche ou départ | Présence et IP |
| LLDP | Présence, nom, description, fonctions actives (`lldp_capabilities`), adresse d'administration déclarée (`management_address`), constructeur et modèle LLDP-MED |

Une passerelle peut répéter les annonces mDNS d'un autre segment : elles ne lui sont pas attribuées. Les annonces sans adresse ne donnent ni nom ni service. Les URL, numéros de série et notes contenus dans les annonces ne sont pas conservés, et aucune URL n'est visitée. L'URL d'une annonce SSDP est seulement comparée à l'adresse de l'émetteur, puis oubliée.

LLDP décrit en principe le voisin direct de la sonde. Certains switchs non administrables laissent toutefois passer ces trames : l'appareil décrit peut alors être plus loin. L'appareil est identifié par l'adresse MAC de son châssis, si elle est annoncée, et non par celle du port. L'adresse d'administration n'est qu'une déclaration : elle n'est pas ajoutée aux adresses vues sur le LAN.

LLMNR, NetBIOS et SSDP ne sont pas chiffrés ni authentifiés : une machine du LAN peut mentir sur elle-même. LLMNR et NetBIOS sont souvent désactivés par sécurité, et leur absence est normale.

Les messages DHCP relayés et les trames étiquetées 802.1Q sont ignorés : ils concernent un autre segment. Un renouvellement DHCP unicast entre deux autres machines n'est pas visible derrière un switch. Un routeur qui répond en ARP pour d'autres machines (proxy ARP) apparaît avec leurs adresses.

### Règles de classification

Les règles sont appliquées à la lecture : une nouvelle version (`rules_version`) reclasse aussi les appareils déjà connus. Chaque conclusion garde la source et la date du fait utilisé.

| Indice | Conclusion | Confiance |
|---|---|---|
| Classe DHCP `MSFT 5.0` | OS Windows, sans version ni type | moyenne |
| Classe DHCP `android-dhcp-N` | OS Android N, sans type | moyenne |
| Classe DHCP `Cisco Systems, Inc. IP Phone …` | Téléphone IP, constructeur, modèle | moyenne |
| Rôles `dhcp_server` et `ipv6_router` réunis | Routeur. Un firewall se comporte de même | faible |
| IPP avec la file `ipp/print` | Imprimante, constructeur et modèle annoncés | moyenne |
| Port d'impression brut (`_pdl-datastream`) seul | Imprimante | faible |
| File `printers/…` ou `classes/…` | Rôle `print_server`, sans type ni modèle | moyenne |
| Liste d'options DHCP d'Apple | Constructeur Apple, sans type | faible |
| La même avec les options 95, 44 et 46 | Poste sous macOS | faible |
| Modèle Apple dans `_airplay`, `_raop` ou `_companion-link` | Poste, smartphone, tablette ou IoT, avec OS | moyenne |
| Modèle Apple dans `_device-info` | Idem, mais un Mac peut y être imité par un NAS | faible pour un Mac |
| `_googlecast` | IoT et modèle | moyenne |
| Catégorie HomeKit (`_hap`) | IoT ou caméra, et modèle | moyenne |
| `_matter` | IoT | faible |
| Annonce NetBIOS d'un contrôleur de domaine Windows | Serveur, OS Windows, rôle `domain_controller` | moyenne |
| Annonce NetBIOS d'un serveur Windows | Serveur, OS Windows | moyenne |
| SNMP : identifiant produit FortiGate, VMware ESXi, Windows ou Windows Server | Firewall, hyperviseur, poste ou serveur | moyenne |
| SNMP : compteur de pages d'une imprimante, ou batterie et source d'un onduleur | Imprimante, onduleur | haute |
| SNMP : couche liaison seulement | Switch | basse |
| Annuaire : contrôleur de domaine, ou OS `Windows Server …` | Serveur | haute |
| Annuaire : OS `Windows 11 …`, `Windows 10 …` et antérieurs | Poste | haute |
| Autre annonce NetBIOS de Windows | OS Windows (moyenne) et poste | faible |
| LLDP, fonction téléphone | Téléphone IP | moyenne |
| LLDP, fonction Wi-Fi sans routage | Point d'accès | moyenne |
| LLDP, pont seul | Switch, sauf si la description mentionne Linux | faible |
| LLDP, routeur seul | Routeur, sauf si la description mentionne Linux | faible |
| UPnP `InternetGatewayDevice`, `Printer`, `DigitalSecurityCamera`, `ZonePlayer` | Routeur, imprimante, caméra, IoT | faible |
| Classe DHCP ou description LLDP `Omada Switch …` | Constructeur TP-Link et modèle, sans type | moyenne |
| UPnP `ZonePlayer` d'un logiciel Sonos | Constructeur Sonos et modèle | faible |
| Nom contenant le mot `iPhone`, `iPad` ou `Watch`, avec un indice Apple | Constructeur Apple ; smartphone sous iOS, tablette sous iPadOS, IoT | faible |
| Nom `deco-<modèle>`, avec un client DHCP `udhcp` | Point d'accès TP-Link et modèle | faible |
| Nom `NOVA-<12 chiffres hexadécimaux>` | Point d'accès Tenda | faible |
| Nom `dreame_vacuum_<modèle>`, `blink-sync-module`, ou `Legrand Gateway` avec HomeKit | IoT, constructeur, modèle s'il est connu | faible |

Un nom ne sert à déduire un type que s'il est donné par le fabricant, comme ceux du tableau, et toujours en confiance faible : n'importe qui peut choisir le même. « Indice Apple » désigne la liste d'options DHCP d'Apple, hors variante des Mac, ou un service `_apple-mobdev2` ou `_rdlink`. Un Deco utilisé comme routeur est classé point d'accès si rien d'autre ne le signale. Le préfixe de l'adresse MAC ne sert jamais.

Les noms aléatoires de la forme d'un UUID, qu'Apple utilise pour certains services, sont ignorés.

Un pont HomeKit, ou un service HomeKit ou Matter annoncé par une machine qui propose aussi `_smb`, `_ssh` ou `_workstation`, ne donne aucun type : il s'agit souvent d'un logiciel domotique sur un serveur.

Une annonce NetBIOS qui porte la marque Unix vient de Samba, donc d'un NAS, d'une imprimante ou d'un serveur : elle ne donne ni type ni OS. Un équipement LLDP à la fois pont et routeur peut être un switch de niveau 3 ou un firewall : il reste `unknown`. Les lecteurs et serveurs multimédias UPnP aussi, car un PC les annonce également.

Sans annuaire, un PC Windows qui ne s'annonce pas par NetBIOS reste `unknown` avec l'OS Windows : sa demande DHCP est identique à celle d'un serveur. Une box sans IPv6 n'a que le rôle `dhcp_server`.

## Codes de sortie

| Code | Signification |
|---|---|
| 0 | Succès |
| 1 | Échec d'exécution ou d'installation, par exemple une sortie impossible à écrire |
| 2 | Erreur d'usage : commande, option ou argument inconnu, ou commande absente |
| 3 | Configuration introuvable, illisible ou invalide |
| 4 | `status` ou `diagnostics` a réussi et signale un problème |

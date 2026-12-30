# Progression

Statuts : `à faire`, `en cours`, `à vérifier sur Linux`, `bloquée`, `validée`.

| Phase | Statut |
|---|---|
| P00 | validée |
| P01 | validée |
| P02 | validée |
| P03 | validée |
| P04 | validée |
| P05 | validée |
| P06 | validée |
| P07 | validée |
| P08 | validée |
| P09 | validée |
| P10 | validée |
| P11 | validée |
| P12 | validée |
| P13 | validée |
| P14 | validée |
| P15 | validée |
| P16 | validée |
| P17 | validée |
| P18 | validée |
| P19 | validée |
| P20 | validée |
| P21 | validée |
| P22 | validée |
| P23 | à vérifier sur Linux |

## P00 — Initialisation (2026-12-27)

**Plateforme** : Ubuntu 24.04.5 LTS, AMD64 natif. Go 1.27.5 (archive officielle), gcc 13.3.0, GNU Make 4.3.

| Commande exécutée | Résultat |
|---|---|
| `make -j4 check` | Réussi : gofmt, `go mod verify`, `go mod tidy -diff`, vet (natif, Linux AMD64 et ARM64), tests avec `CGO_ENABLED=0`, tests `-race` |
| `make -j2 build-linux` | Réussi : deux ELF statiques, x86-64 et ARM aarch64, environ 2,4 Mo chacun |
| `probe version` et `probe help` (AMD64) | Code 0 |
| `probe --bogus` et `probe version --bogus` (AMD64) | Refusés, code 2 |
| `strace -f -e trace=network` sur `version` et `help` | Aucun appel système réseau |

**Décisions**

- Module `github.com/creynal/msp-probe`, version minimale Go 1.27.0.
- Codes de sortie 0, 1 et 2, décrits dans le README.
- Aucune dépendance externe, donc pas encore de `go.sum`.

**Tests manquants**

- Livrable ARM64 compilé mais jamais exécuté. Une machine ARM64 est nécessaire.
- Développement et tests non exécutés sur Mac.

**Blocages** : aucun.

## P01 — Configuration TOML stricte (2026-12-27)

**Plateforme** : identique à P00.

| Commande exécutée | Résultat |
|---|---|
| `make -j4 check` | Réussi, tests `-race` compris |
| `make -j2 build-linux` | Réussi : deux ELF statiques, environ 4,0 Mo (AMD64) et 3,8 Mo (ARM64) |
| `probe check-config --config examples/box-seule.toml` (AMD64) | Accepté sans AD, SNMP ni API, code 0 |
| `check-config` avec clé inconnue, plage interdite, durée invalide (AMD64) | Refusés, code 3 |
| `strace -f -e trace=network` sur `check-config` | Aucun appel système réseau |

**Décisions**

- `github.com/pelletier/go-toml/v2` v2.4.3 : licence MIT, aucune dépendance transitive.
- Code de sortie 3 pour une configuration illisible ou invalide.
- `mode = "local"` obligatoire et seule valeur admise jusqu'à la synchronisation.
- Segments limités à RFC 1918 et `fc00::/7`. 100.64.0.0/10 est refusé car utilisé par Tailscale.
- Les clés des modules futurs sont refusées tant que le module n'existe pas.

**Limites**

- LAN en adresses publiques (IPv4 ou IPv6 globales) non déclarable comme segment.
- go-toml ignore la casse des noms de clés : `Mode` est accepté comme `mode`.

**Tests manquants** : livrable ARM64 non exécuté, aucun test sur Mac.

**Blocages** : aucun.

## P02 — SQLite, migrations et état de sonde (2026-12-27)

**Plateforme** : identique à P00.

| Commande exécutée | Résultat |
|---|---|
| `make -j2 check build-linux` | Réussi, tests `-race` compris |
| `go test -count=1 -v ./internal/store` | 9 tests réussis : création, réouverture, UUID stable, migration rejouée, migration en échec puis reprise, transaction annulée (erreur, contexte annulé, panique), second écrivain refusé, base endommagée ou plus récente refusée |
| `go test -c ./internal/store` avec `CGO_ENABLED=0` | Édition de liens réussie pour Linux AMD64, Linux ARM64 et macOS ARM64 |

**Décisions**

- `modernc.org/sqlite` v1.64.0 (BSD-3-Clause), dépendances sous licences permissives. UUID v4 par la bibliothèque standard.
- Version de schéma dans `PRAGMA user_version`, validée dans la même transaction que la migration.
- Seule la table `probe_state` existe. Les autres seront créées par la phase qui les utilise.
- `synchronous=NORMAL`. L'identité est forcée sur disque dès sa création, avant tout usage.

**Limites**

- Aucune commande n'ouvre encore la base. Les binaires livrés n'embarquent donc pas SQLite : leur taille augmentera en P03.
- La sauvegarde avant migration incompatible sera ajoutée avec la première migration de ce type.
- Arrêt brutal et coupure de courant non testés : prévus en P16 et sur Raspberry Pi 4.

**Tests manquants** : ARM64 et macOS compilés mais non exécutés.

**Blocages** : aucun.

## P03 — Observations, rapprochement et inventaire JSON (2026-12-27)

**Plateforme** : identique à P00.

| Commande exécutée | Résultat |
|---|---|
| `make -j2 check build-linux` | Réussi, tests `-race` compris |
| Tests `internal/inventory` | IP réattribuée ou dupliquée, même IP sur deux segments, MAC privée, double interface, station d'accueil, nom dupliqué, conflits d'attributs, entrées invalides, redémarrage à l'identique |
| `probe inventory --json` (AMD64, jeu synthétique) | JSON attendu, service ouvert ou arrêté, aucun appel réseau selon `strace` |
| Même commande, 1 000 appareils synthétiques (AMD64) | 0,06 s, 20 Mo de RSS. 2 000 observations écrites en 0,87 s dans une transaction |
| Taille des livrables avec SQLite | 12,1 Mo (AMD64), 11,6 Mo (ARM64) |

**Décisions**

- Une observation sans MAC ni identifiant fort est refusée.
- La fusion conserve l'appareil le plus ancien. L'autre UUID reste en base avec `merged_into`, utile à la synchronisation.
- Une ligne par valeur et par source, avec première et dernière dates. Aucune ligne par paquet.
- Portée d'une MAC universelle : le site. Portée d'une MAC privée et d'une IP : le segment.

**Limites**

- Station d'accueil : une observation par la seule MAC est attribuée au dernier appareil identifié. `shared` le signale.
- Un nom qui revient à son ancienne valeur (A, B, puis A) reste signalé comme conflit.
- Une fusion ne peut pas être annulée.
- `unknown` explicite, type d'appareil et états de fraîcheur : P06 et P09.

**Tests manquants** : ARM64 et macOS non exécutés. Mesures à refaire sur Raspberry Pi 4.

**Blocages** : aucun.

## P04 — Décodeurs ARP et DHCP en mémoire (2026-12-27)

**Plateforme** : identique à P00. Trames synthétiques uniquement.

| Commande exécutée | Résultat |
|---|---|
| `make -j2 check build-linux` | Réussi, tests `-race` compris |
| Tests `internal/decode` | Trames valides, tronquées à chaque longueur possible, options absentes ou malformées, appareil à IP fixe, offre, refus et attribution. Couverture 93,8 % |
| `go test -run '^$' -fuzz '^FuzzFrame$' -fuzztime 25s ./internal/decode` | 208 988 exécutions, aucun échec |

**Décisions**

- Décodeurs écrits avec la bibliothèque standard, sans dépendance ajoutée.
- Une attribution DHCP est une information documentaire (`dhcp_lease`), jamais une présence. Une offre n'est pas enregistrée.
- Classe fournisseur et options demandées sont conservées telles quelles. L'OS en sera déduit par les règles de P06.
- Une trame incohérente est refusée en entier, par exemple un émetteur ARP différent de l'émetteur Ethernet.

**Limites**

- Messages relayés, trames 802.1Q et DHCP fragmenté ignorés.
- Sommes de contrôle IP et UDP non vérifiées.
- Proxy ARP : les adresses relayées sont attribuées au routeur.
- La durée du bail n'est pas conservée.
- Un appareil derrière un répéteur Wi-Fi qui réécrit l'émetteur Ethernet sans réécrire l'ARP est refusé, donc invisible par ARP. À observer en laboratoire en P07.

**Tests manquants** : trames réelles (P07), ARM64 et macOS non exécutés.

**Blocages** : aucun.

## P05 — mDNS/DNS-SD et NDP passif (2026-12-27)

**Plateforme** : identique à P00. Trames synthétiques uniquement.

| Commande exécutée | Résultat |
|---|---|
| `make -j2 check build-linux` | Réussi, tests `-race` compris |
| Tests `internal/decode` | Imprimante, imprimantes partagées par un serveur, mobile IPv6 à MAC privée, noms malformés, compression DNS piégée, limites de taille, troncature à chaque longueur. Couverture 93,8 % |
| Fuzzing `FuzzFrame`, 20 s | 185 512 exécutions, aucun échec |
| Fuzzing `FuzzPayloads`, 20 s | 218 593 exécutions, aucun échec |

**Décisions**

- Analyseur DNS interne : les noms DNS-SD contiennent des points, que les bibliothèques courantes ne distinguent pas des séparateurs. Limites : 256 enregistrements par message, 255 octets par nom.
- Nom et services attribués seulement si un enregistrement d'adresse correspond à l'IP source.
- Table `device_services` ajoutée (migration 3). Les rôles deviennent une liste, car une box en cumule plusieurs.
- Propriétés conservées : `ty`, `usb_mfg`, `usb_mdl`, `rp`, `model`, `md`.

**Limites**

- Une réponse mDNS sans enregistrement d'adresse ne donne que la présence.
- mDNS unicast, en-têtes d'extension IPv6 et fragments ignorés.
- Les adresses IPv6 temporaires s'accumulent jusqu'à la purge prévue en P16.
- Somme de contrôle ICMPv6 non vérifiée.

**Tests manquants** : trames réelles (P07), ARM64 et macOS non exécutés.

**Blocages** : aucun.

## P06 — Classification, fraîcheur et rejeu « box seule » (2026-12-27)

**Plateforme** : identique à P00. Trames synthétiques uniquement.

| Commande exécutée | Résultat |
|---|---|
| `make -j4 check` | Réussi, tests `-race` compris |
| `make -j2 build-linux` | Réussi : 12,2 Mo (AMD64), 11,7 Mo (ARM64) |
| `TestBoxReplay` (`cmd/probe`) | 19 trames rejouées jusqu'à la CLI avec un redémarrage au milieu : 9 appareils, JSON identique à la référence. Second rejeu sans effet |
| Tests `internal/inventory` | 27 cas de règles, indices contradictoires, seuils de fraîcheur. Couverture 91,7 % |
| Fuzzing `FuzzFrame` puis `FuzzPayloads`, 20 s chacun, en parallèle | 52 323 et 32 553 exécutions, aucun échec |

**Résultat sur le jeu de référence** : 4 types trouvés (box, imprimante, téléphone IP, Mac), 5 `unknown` attendus (PC Windows, mobile Android, serveur d'impression, équipement inconnu, appareil silencieux). Aucun type erroné.

**Décisions**

- Règles appliquées à la lecture, rien de déduit n'est stocké. `rules_version` identifie la version des règles.
- Un PC Windows reste `unknown` avec l'OS Windows : sa classe DHCP est aussi celle des serveurs.
- Deux types aussi fiables l'un que l'autre donnent `unknown`, avec les deux indices conservés.
- Correction de P05 : une annonce de routeur de durée nulle ne donne plus le rôle `ipv6_router`.

**Limites**

- `dhcp_parameters` n'est pas encore exploité : les listes connues doivent être vérifiées sur des trames réelles (P07).
- Constructeur non déduit du préfixe MAC : aucune table embarquée.
- Règles présentes pour quelques familles seulement. Les autres types ne viendront que de nouvelles règles ou de sources administrées.
- `state` ne tient pas compte d'une sonde arrêtée : après une interruption, les appareils passent à `stale`. À traiter en P09.

**Tests manquants** : trames réelles (P07), ARM64 et macOS non exécutés. La démonstration sur Mac prévue par le jalon P06 reste donc à faire.

**Blocages** : aucun.

## P07 — Capture Linux et `probe run` (2026-12-27)

**Plateforme** : identique à P00, noyau 6.8.

| Commande exécutée | Résultat |
|---|---|
| `make -j4 check` | Réussi, tests `-race` compris |
| `make -j2 build-linux` | Réussi : 12,8 Mo (AMD64), 12,2 Mo (ARM64) |
| `go build ./internal/capture` pour macOS AMD64 et ARM64 | Réussi, adaptateur « capture indisponible » |
| Tests `internal/collect`, 30 répétitions avec `-race` | Réussis : regroupement, reprise d'interface, écriture en échec, pertes, arrêt. Couverture 97,8 % |
| Tests `internal/capture` | Filtre exécuté en mémoire : 19 trames de référence acceptées, trafic étranger écarté |
| `probe run` sans `CAP_NET_RAW` (AMD64) | Refus explicite, code 1 |
| `sudo scripts/lab-p07.sh` (AMD64, espaces réseau isolés) | Réussi, 13 contrôles sur 13 : compte non root avec `CAP_NET_RAW` seul, 9 appareils conformes à la référence, autre interface et VLAN étiqueté invisibles, reprise après coupure en 5 s, arrêt propre, aucune trame émise |
| Mémoire pendant ce laboratoire | 9,0 Mo de RSS, 20 trames reçues, aucune perte. Non représentatif d'un site réel |

**Décisions**

- `golang.org/x/net/bpf` v0.65.0 et `golang.org/x/sys` v0.51.0 (BSD-3-Clause) : assemblage du filtre, testable en mémoire, et appels AF_PACKET.
- Réception de tout le multicast plutôt que mode promiscuous : les sollicitations NDP utilisent une adresse par cible.
- Les étiquettes VLAN sont testées dans le noyau, qui les retire de la trame avant de la remettre.
- Un fait nouveau est écrit en 10 s au plus, un fait connu est confirmé toutes les 5 min au plus, pour ménager les cartes SD.

**Limites**

- Derrière un switch qui filtre le multicast IPv6 (MLD snooping), une partie de NDP et de mDNS peut manquer.
- Les compteurs ne sont visibles que dans le journal. État de santé et `status` : P09.
- La réception de tout le multicast peut coûter cher avec un flux IPTV sur le LAN : à mesurer sur Raspberry Pi 4.

**Tests manquants** : ARM64. LAN physique : voir l'essai du 2026-12-28 ci-dessous.

**Blocages** : aucun. Les laboratoires root sont lancés par l'utilisateur.

## P08 — Vérifications ARP et DNS inverse (2026-12-27)

**Plateforme** : identique à P07.

| Commande exécutée | Résultat |
|---|---|
| `make -j4 check` | Réussi, tests `-race` compris |
| `make -j2 build-linux` | Réussi : 13,5 Mo (AMD64), 12,8 Mo (ARM64) |
| Tests `internal/collect` avec simulateur, `-race` | Réussis : 236 adresses par découverte sur un `/24` avec 17 exclusions, budget par seconde, cibles hostiles refusées, panne DNS limitée à 3 questions par période, réponses DNS falsifiées ignorées. Couverture 94 % |
| `labtool audit` sur 8 enregistrements synthétiques | L'enregistrement correct est accepté, les 7 fautifs sont refusés |
| `sudo scripts/lab-p07.sh` (scripts réorganisés, AMD64) | Réussi, 13 contrôles sur 13 |
| `sudo scripts/lab-p08.sh` (AMD64, espaces réseau isolés) | Réussi, 14 contrôles sur 14 : appareils muets découverts, nommés et revérifiés, exclusion et adresse hors périmètre jamais interrogées, panne DNS sans effet sur l'écoute |
| Émissions relevées pendant ce laboratoire, noyau compris | 236 adresses, 239 requêtes ARP, 21 au plus par seconde pour un plafond de 20, 9 requêtes DNS |

**Décisions**

- ARP plutôt que l'ICMP : reste sur le segment, fonctionne malgré un pare-feu Windows, n'exige que `CAP_NET_RAW`.
- Le contrôle du périmètre est au seul endroit qui émet. Les adresses des appareils connus viennent du réseau et ne sont donc pas fiables.
- Serveur DNS explicite et en adresse privée : interroger un résolveur public divulguerait les adresses internes.
- Aucune dépendance ajoutée : `dnsmessage` fait partie de `golang.org/x/net`.

**Limites**

- IPv6 non vérifié activement.
- Le plafond ARP peut être dépassé d'une requête sur une seconde glissante, sans compter les résolutions du noyau.
- Un redémarrage relance une découverte après 30 s.
- Proxy ARP : les adresses relayées sont attribuées au routeur ou au répéteur.

**Tests manquants** : vérifications actives sur LAN physique (seule l'écoute passive y a été essayée), avis de l'équipe sécurité sur l'effet EDR, ARM64.

**Blocages** : aucun. Les laboratoires root sont lancés par l'utilisateur.

## Essai passif sur un LAN physique (2026-12-28)

**Plateforme** : Ubuntu 24.04.5 AMD64, machine physique, noyau 6.8, Ethernet 1 Gbit/s. LAN avec box Internet, autorisé par son propriétaire. Commande : `sudo scripts/lan-passive.sh <interface> <segment> 60`. Ni vérification ARP ni DNS.

| Mesure | Résultat sur 1 h |
|---|---|
| Trames retenues par le filtre | 12 891, aucune refusée par les décodeurs, aucune perdue |
| Appareils | 37, dont 13 nommés et 5 MAC privées. Aucun conflit d'IP |
| Recoupement | 37 des 39 MAC de la table de voisins du serveur |
| Types | 4 trouvés (routeur, poste, 2 IoT), 33 `unknown`. Exactitude à confirmer par le propriétaire |
| Processeur | 0,3 % d'un cœur AMD64 |
| Mémoire | 14,4 Mo en fin d'écoute, 15,1 Mo au maximum |
| Écritures disque | 5,3 Mo, soit environ 130 Mo par jour à ce rythme |

**Enseignements**

- Détection satisfaisante en passif. La table de voisins peut contenir d'anciennes entrées : elle ne donne pas le nombre réel d'appareils.
- Classification à étendre : la plupart des appareils ne se montrent qu'en ARP. `_hap` et `_matter` sont annoncés mais non exploités.
- Listes d'options DHCP réelles relevées, utiles pour une règle Apple : `1,121,3,6,15,108,114,119,162,252`, et la même suivie de `95,44,46`.

**Limites** : une seule heure, un seul site, AMD64. Ne remplace ni la mesure de 24 h sur Raspberry Pi 4 ni la recette.

## P09 — Présence, santé et `status` (2026-12-28)

**Plateforme** : Ubuntu 24.04.5 AMD64, noyau 6.8.

| Commande exécutée | Résultat |
|---|---|
| `make -j4 check` | Réussi, tests `-race` compris |
| `make -j2 build-linux` | Réussi : 13,5 Mo (AMD64), 12,9 Mo (ARM64) |
| Tests avec horloge simulée | Réussis : un seul événement de nouveauté (redémarrage, longue absence, fusion, transaction annulée), signe de vie, périodes d'écoute, sources périmées, arrêt brutal, câble débranché, horloge qui recule |
| Tests `internal/collect`, 20 répétitions avec `-race` | Réussis |
| Migration d'une copie de la base de l'essai LAN | Réussie : 37 appareils conservés, `undetermined` et non `stale` |
| `sudo scripts/lab-p07.sh` et `lab-p08.sh`, rejoués (AMD64) | Réussis, 13 contrôles sur 13 et 14 sur 14 |
| `sudo scripts/lab-p09.sh` (AMD64, espaces réseau isolés) | Réussi, 11 contrôles sur 11 : câble débranché signalé sans aucun appareil `stale`, puis seul l'appareil réellement absent le devient. Aucun événement en double, aucune trame émise |

**Décisions**

- `stale` exige une écoute prouvée par des trames reçues depuis la dernière vue, sur chaque segment de l'appareil. Corrige la limite notée en P06.
- Santé, observations et événements sont écrits dans la même transaction (migration 4).
- L'événement de nouveauté naît à la première présence, pas à la première mention : un import AD ne créera pas des milliers de « nouveaux » appareils.
- Code de sortie 4 pour un état dégradé.

**Limites**

- Un segment dont l'interface n'est plus écoutée laisse ses appareils `undetermined`.
- Le signe de vie ajoute au plus une écriture par minute.
- La couverture se déduit des appareils vus : un segment réellement vide est `invisible`.
- Synchronisation et taille de file : sans objet jusqu'à P12.

**Tests manquants** : ARM64.

**Blocages** : aucun. Les laboratoires root sont lancés par l'utilisateur.

## Lot complémentaire — Règles HomeKit, Matter et Apple (2026-12-28)

**Plateforme** : identique à P09. `rules_version` passe à 2.

| Commande exécutée | Résultat |
|---|---|
| `make -j4 check` | Réussi, tests `-race` compris |
| `TestClassification` | 46 cas réussis, dont logiciels domotiques, ponts et listes DHCP voisines qui ne doivent rien conclure |
| Rejeu « box seule » | Seul `rules_version` change |
| Règles appliquées à une copie de la base de l'essai LAN | Appareils `unknown` : de 33 à 32 sur 37. Constructeur connu : de 3 à 5. Aucun conflit de type |

**Décisions**

- Liste DHCP d'Apple relevée sur trames réelles : elle vient aussi d'un appareil Apple classé IoT, elle ne prouve donc que le constructeur. La variante des Mac donne un poste sous macOS, en confiance faible.
- Catégories HomeKit vérifiées dans le code public de HAP-NodeJS, clé `rpMd` et `am` dans la documentation de pyatv.
- Un pont HomeKit ou une machine offrant aussi `_smb`, `_ssh` ou `_workstation` ne donne aucun type.

**Limites**

- La catégorie HomeKit n'était pas conservée pendant l'essai LAN : l'effet de cette règle reste à mesurer sur une nouvelle écoute.
- La plupart des appareils inconnus ne se montrent qu'en ARP : aucune règle passive ne peut les typer. Les progrès viendront de P17, de P19 à P21 et de l'écoute prolongée des demandes DHCP.

## P10 — Calcul des mesures et agrégats (2026-12-28)

**Plateforme** : identique à P09. Calcul pur, sans réseau ni Linux requis.

| Commande exécutée | Résultat |
|---|---|
| `make -j4 check` | Réussi, tests `-race` compris |
| `make -j2 build-linux` | Réussi |
| Tests `internal/measure`, 5 répétitions avec `-race` | Réussis : séries connues, pertes partielles et totales, aucune émission, fenêtre incomplète, processus bloqué, passages à l'heure d'été et d'hiver, horloge avancée ou reculée, réponse tardive. Couverture 98.2 % |

**Décisions**

- Conventions décrites dans `docs/mesures.md` : fenêtres alignées sur UTC, p95 au rang le plus proche, variation entre réponses valides successives.
- Calendrier fixe : le nombre de mesures prévues est connu même si la sonde a été bloquée.
- Saut d'horloge détecté en comparant l'heure à une horloge monotone. Aucune mesure manquante n'est inventée.

**Limites**

- Rien n'est encore mesuré ni enregistré : table `link_metrics`, configuration des cibles et émission en P11.
- Avec une mesure toutes les 30 s, le p95 d'une fenêtre est égal à son maximum.

**Tests manquants** : ARM64 et macOS non exécutés.

**Blocages** : aucun.

## P11 — Mesures ICMP, DNS et HTTPS (2026-12-28)

**Plateforme** : identique à P09.

| Commande exécutée | Résultat |
|---|---|
| `make -j4 check` | Réussi, tests `-race` compris |
| `make -j2 build-linux` | Réussi : 18,4 Mo (AMD64), 17,3 Mo (ARM64), soit environ 5 Mo de plus à cause du client HTTPS |
| Tests DNS et HTTPS sur boucle locale | Réussis : succès, délai dépassé, certificat inconnu ou d'un autre nom, port fermé, redirection non suivie, réponse excessive, proxy ignoré, destination interdite, interface absente |
| Tests d'ordonnancement avec horloge simulée | Réussis : cible bloquée, muette ou refusée sans effet sur les autres, arrêt pendant une mesure, saut d'horloge |
| Tests `internal/measure` (20 répétitions) et `internal/collect` (10) avec `-race` | Réussis, après correction de deux défauts qu'elles ont révélés : délai dépassé parfois classé `protocol`, et mesure du tout premier instant comptée sans être faite |
| `sudo scripts/lab-p08.sh` et `lab-p09.sh`, rejoués (AMD64) | Réussis, 14 contrôles sur 14 et 11 sur 11 |
| `sudo scripts/lab-p11.sh`, premier passage (AMD64) | **Échec, 29 contrôles sur 30** : ICMP, ICMPv6, DNS, HTTPS et absence de repli du VPN réussis. Une adresse absente du LAN donne `timeout` au lieu de `unreachable`. Cause : boucle locale éteinte dans l'espace réseau simulé, donc défaut du laboratoire |
| `sudo scripts/lab-p11.sh`, boucle locale active (AMD64) | Réussi, 30 contrôles sur 30, sans changement de la sonde |

**Décisions**

- `interface` est imposée par le noyau (`SO_BINDTODEVICE`, possible avec `CAP_NET_RAW`) : pas de repli par un autre chemin.
- Une route est vérifiée avant l'envoi, sans rien émettre, pour distinguer un problème local d'une réponse du réseau.
- Une cible en panne ne dégrade pas `probe status`. Une mesure impossible à émettre le dégrade.
- Agrégats écrits par le même chemin et dans la même transaction que l'inventaire (migration 5). Conservés en mémoire si la base est indisponible, dans la limite de 1 500, pertes comptées.

**Limites**

- `link_metrics` n'est pas encore purgée : P16.
- Un VPN monté par la box n'est pas distinguable du chemin Internet.

**Tests manquants** : ARM64, mesures vers de vraies cibles.

**Blocages** : aucun. Les laboratoires root sont lancés par l'utilisateur.

## P12 — File transactionnelle et contrat d'ingestion (2026-12-28)

**Plateforme** : identique à P09. Aucun réseau ni root requis.

| Commande exécutée | Résultat |
|---|---|
| `make -j4 check` | Réussi, tests `-race` compris |
| `make -j2 build-linux` | Réussi : 18,6 Mo (AMD64), 17,5 Mo (ARM64) |
| Migration d'une copie de la base de l'essai LAN | Réussie, 37 appareils conservés |
| Tests `internal/outbox` | Réussis : copie des fichiers avant et après validation, transaction annulée, ordre, rejeu, même identifiant après redémarrage, acquittement partiel, réponse incohérente, événement rejeté isolé, inventaire fragmenté, base restaurée |
| Convergence, 4 séquences aléatoires | Réussie : malgré pertes, doublons et désordre, le récepteur de référence retrouve l'inventaire local et chaque nouveauté n'est annoncée qu'une fois |
| Mutations volontaires du code | Détectées : ordre ignoré, instantané incomplet traité comme complet, fusion oubliée, flux non renouvelé, voisins non relus |
| Exemples JSON de `docs/ingestion.md` | Décodés strictement et identiques à ce que produit le code |
| Mesure ponctuelle, 1 000 appareils (AMD64) | Balayage complet : 0,1 s toutes les 5 min. Une observation : 7 ms. Confirmation des 1 000 : 0,46 s. Inventaire complet : 10 pages, 512 Ko, 35 Ko compressés (données synthétiques très régulières) |

**Décisions**

- Chaque changement transmet l'état complet de l'appareil, pas une différence : un message perdu ou tardif ne corrompt rien.
- `last_seen` n'est pas transmis à chaque confirmation. L'API reçoit les changements d'état (`recent`, `stale`…), puis toutes les dates une fois par jour.
- Un seul inventaire complet en attente à la fois.
- Noms d'instance des services non transmis : ils contiennent souvent un nom de personne. Le nom de l'appareil l'est.
- Identifiant de flux renouvelé si la base est restaurée d'une sauvegarde.
- File non alimentée en mode `local`.

**Limites**

- `run` n'alimente pas encore la file, faute de mode de transmission : configuration et client en P13. L'alimentation est validée par les tests, pas encore par un service réel.
- File non bornée et événements rejetés conservés : P16.
- Le contrat est une proposition, à relire avec l'équipe qui développe l'API.

**Tests manquants** : ARM64, durée sur Raspberry Pi avec 1 000 appareils.

**Blocages** : aucun.

**Prochaine action** : relecture du contrat, puis P13, client HTTPS et faux serveur.

## P13 — Client HTTPS et faux serveur de test (2026-12-28)

**Plateforme** : identique à P09. Aucun réseau ni root requis : le faux serveur est joint par des canaux en mémoire, en temps simulé.

| Commande exécutée | Résultat |
|---|---|
| `make -j4 check` | Réussi, tests `-race` compris. Ils ont révélé des accès concurrents dans le banc d'essai, corrigés ; aucun dans la sonde |
| `make -j2 build-linux` | Réussi : 19,2 Mo (AMD64), 18,1 Mo (ARM64) |
| Tests `internal/syncer` | Réussis, couverture 92 % |
| 23 pannes, une par une | Réussies : 400, 429, 500, 503, 204, redirection, coupure avant et après réception, silence, réponse sans fin, excessive, tronquée ou incohérente, commande, événement jamais envoyé. Rien n'est effacé et les mêmes identifiants repartent |
| 401 et 403 | Un seul essai en 5 h, un autre après 6 h, reprise dans les 5 min après changement du jeton |
| Panne d'une semaine, simulée | Délais de 30 s à une heure, une seule ligne de journal, reprise complète |
| Certificats | Réussis : certificat client accepté, certificat d'une autre autorité refusé (signalé parfois comme une simple coupure), API d'une autre autorité ou d'un autre nom refusée avant tout envoi |
| Service complet (`observe`) avec les trames « box seule » | Réussi : sans transport, défaut signalé et données gardées. Avec transport, les 9 appareils arrivent au récepteur |
| 9 mutations volontaires du code | Détectées. L'une ne l'était pas d'abord (limite de taille de la réponse) : test corrigé |

**Décisions**

- Le client reçoit son transport de l'extérieur et lui passe le nom de l'API sans le résoudre. `run` fournit un transport qui échoue toujours, jusqu'à P14. Aucun repli.
- Deux authentifications possibles, certificat client ou jeton, en attendant le choix de l'équipe de l'API.
- Après un acquittement partiel, la sonde attend l'envoi périodique suivant.
- Un événement refusé seul par un `413` est isolé, un seul par essai, pour qu'une API mal réglée ne vide pas la file.
- `409` : nouveau flux, puis inventaire complet.

**Limites**

- `mode = "sync"` est accepté mais n'envoie rien avant P14, et la file n'est pas bornée avant P16 : ne pas l'activer chez un client.
- Le dernier état de santé, écrit à l'arrêt, ne part qu'au démarrage suivant.
- Client jamais essayé contre une vraie API ni à travers un vrai réseau.

**Tests manquants** : ARM64, durée sur Raspberry Pi avec 1 000 appareils.

**Blocages** : aucun pour P13. P14 exige un tailnet de test réel.

**Prochaine action** : P14, tsnet et enrôlement privé.

## P14 — Transport privé et enrôlement (2026-12-28)

**Plateforme** : identique à P09. Tests avec un serveur de coordination, un relais et des nœuds Tailscale locaux, sur la boucle locale. Puis essai dans un tailnet réel réservé aux tests, avec la politique proposée.

| Commande exécutée | Résultat |
|---|---|
| `make fmt-check mod-check vet` | Réussi |
| `make test` et `make test-race` | Réussis |
| `make build-linux` | Réussi : 25,4 Mo (AMD64), 23,7 Mo (ARM64), symboles de débogage retirés. Étiquettes de compilation vérifiées dans les deux livrables |
| Tests `internal/tailnet` | Réussis : sans clé rien n'est émis, enrôlement, clé supprimée, même adresse après redémarrage, révocation à l'arrêt et en marche, nouvelle clé, clé refusée, clé OAuth ou lisible par d'autres refusée avant tout contact, identité sans étiquette refusée |
| Aucune sortie du tunnel | Réussi : adresses locales, publiques ou absentes du tailnet refusées |
| Connexions entrantes, politique locale permissive | Refusées, depuis l'API et depuis une autre sonde |
| 2 mutations volontaires du code | Détectées : protection entrante retirée, et `tsnet.Dial` utilisé directement, qui a bien ouvert une connexion hors tunnel |
| Répétition de `labtool tailnet` avec le serveur local | Enrôlement, ingestion HTTPS, redémarrage et révocation réussis. Les 5 contrôles de politique échouent, comme attendu : ce serveur autorise tout |
| `scripts/lab-p14.sh`, tailnet réel, lancé par l'utilisateur (AMD64) | 14 contrôles sur 14 : enrôlement et ingestion HTTPS, clés supprimées, redémarrage sans clé, sondes invisibles entre elles, port 80 de l'API et connexions API → sonde refusés par la politique seule, sonde révoquée refusée et signalée, l'autre sonde toujours fonctionnelle |
| Coût mesuré de tsnet (AMD64, serveur local) | Mémoire : 20 Mo avant, 28 Mo connecté, 30 Mo après 45 s. Processeur : 60 ms pour 45 s d'attente |

**Décisions**

- `tailscale.com` v1.106.8 (licence BSD 3 clauses). Go 1.27.4 au minimum.
- `tsnet.Dial` n'est pas utilisé : il passe par le réseau de la machine pour une adresse hors tailnet. La sonde cherche l'API parmi les machines du tailnet et se connecte par la pile réseau interne.
- Journaux vers Tailscale, UPnP, commandes du serveur de coordination, Serve, SSH et routes retirés à la compilation. Le `Makefile` vérifie les étiquettes du livrable.
- Clé d'enrôlement dans `<state_dir>/enroll.key`, supprimée après succès. Aucune option de configuration.
- Seule l'étiquette `tag:probe` est acceptée : une clé sans étiquette donnerait les droits d'une personne.
- Politique proposée dans `docs/tailscale-policy.hujson`, jamais appliquée automatiquement.

**Tests manquants**

- ARM64, coût sur Raspberry Pi, mémoire sur 24 h.
- `probe run` complet avec capture réelle et transport réel en même temps.

**Blocages** : aucun.

**Prochaine action** : P15, installation systemd, diagnostics et RMM. Une VM Linux jetable est nécessaire.

## P15 — Installation systemd, diagnostics et RMM (2026-12-28)

**Plateforme** : développement identique à P09. Validation dans une VM Debian 13 jetable (systemd 257, noyau 6.12), sans accès au LAN ni à Internet, processeur émulé par QEMU 8.2.2.

| Commande exécutée | Résultat |
|---|---|
| `make fmt-check mod-check vet`, `make -j2 test test-race` | Réussis |
| `make -j2 build-linux` | Réussi |
| `scripts/lab-p15.sh amd64` | Tous les contrôles réussis |
| Installation | Double installation sans effet ni perturbation du service. Refusée sans root |
| Isolation du service | Compte `probe`, seule capacité `CAP_NET_RAW`, `NoNewPrivileges` et seccomp actifs, aucun port TCP en écoute, tsnet compris. `systemd-analyze security` : 1,9 |
| Redémarrages | Après `SIGKILL` et après redémarrage de l'OS : service relancé, même UUID, arrêt propre |
| Mise à niveau depuis P11 (schéma plus ancien) | UUID et appareils conservés. Mauvaise somme et mauvaise architecture refusées sans arrêt du service. Version défectueuse : retour automatique |
| Retour arrière vers P11 | Base illisible par l'ancienne version, sauvegarde restaurée, même UUID |
| Mode `sync` sans réseau privé | Service en marche, défaut signalé, secrets absents du journal et des diagnostics |
| Mémoire en mode `sync`, sans réseau privé (AMD64) | 36 Mo |

**Décisions**

- `probe install` met en place compte, fichiers et unité, mais ne démarre pas le service : le RMM choisit le moment.
- Mise à niveau et retour arrière dans `deploy/probe-rmm.sh`, hors du binaire. Deux sauvegardes conservées.
- Un état dégradé n'annule pas une mise à niveau. Seule l'absence de signe de vie le fait.
- Procédure dans `docs/exploitation.md`.

**Tests manquants**

- Ubuntu, Raspberry Pi OS et systemd plus ancien : seule Debian 13 a été essayée.
- `scripts/lab-p15.sh arm64` : premier essai échoué, l'OS émulé n'avait pas fini de démarrer en 15 min. Aucun contrôle de la sonde exécuté. Délai porté à une heure, à relancer. Machine ARM64 réelle et processeur non émulé : à faire.
- Conservation de l'identité Tailscale pendant une mise à niveau : le répertoire est sauvegardé, mais l'essai n'a utilisé aucun nœud enrôlé.
- Archive RMM, sommes publiées et signature : P23.

**Blocages** : aucun.

**Prochaine action** : P16, rétention, saturation et reprise.

## P16 — Rétention, saturation et reprise (2026-12-28)

**Plateforme** : identique à P15, VM Debian 13 émulée comprise.

| Commande exécutée | Résultat |
|---|---|
| Une semaine sans API, 10 liens | Aucune perte. 21 Mo sur disque, vidés en 49 lots, au rythme réel de 5 min |
| Quota réduit : 4 Mo de base, une semaine sans API | Quota respecté, journal compris. Toutes les nouveautés reçues ensuite. Mesures reçues + perdues = mesures produites. Inventaire de l'API identique à l'inventaire local |
| Quota extrême et afflux de 3 000 appareils | Collecte réduite, refus comptés un par un, appareils connus toujours présents, inventaire réconcilié après retour de la place |
| `SIGKILL` d'un processus qui écrit et purge, 12 fois | Base intègre, UUID stable, aucun appareil sans événement, numéros jamais réutilisés |
| `scripts/lab-p15.sh amd64 p16` | 16 contrôles sur 16. Disque réellement plein (0 octet libre) : service jamais arrêté, défaut signalé, reprise seule, base intègre. VM tuée pendant l'activité : service relancé, même UUID, base intègre, appareils conservés |
| `scripts/lab-p15.sh amd64`, rejoué avec la nouvelle migration | 48 contrôles sur 48, dont le système de fichiers en lecture seule contrôlé en root |
| `make fmt-check mod-check vet`, `make -j2 test test-race`, `make -j2 build-linux` | Réussis |

**Défauts trouvés par ces essais, corrigés**

- Une écriture qui atteignait le plafond échouait sans fin, car la purge attendait sa réussite.
- Une mesure horaire effacée comptait pour une seule période perdue au lieu de douze.
- `probe-rmm.sh` pouvait ignorer un signe de vie : `grep -q` associé à `pipefail`.

**Décisions**

- Plafond imposé par SQLite (`max_page_count`), avec 16 Mo réservés au journal et à Tailscale. Seuils à 75 % et 90 %.
- Événements `device_new` et `device_merged` jamais sacrifiés. Ordre des sacrifices dans le README.
- Disque rempli par un autre programme : collecte réduite, mais rien d'effacé dans la file.
- Un appareil absent 30 jours est oublié, seulement si la sonde a écouté 5 des 7 derniers jours.
- Contrat : `merged` dans `link_window` et `storage` dans `health`, ajoutés sans changer de version. À confirmer avec l'équipe de l'API.

**Tests manquants**

- Coupure électrique réelle et usure de la carte SD sur Raspberry Pi. Tuer la VM perd ses écritures en mémoire, mais ne reproduit pas une carte SD.
- Reprise après panne avec le vrai transport Tailscale.
- Une base corrompue n'est pas réparée automatiquement : restaurer une sauvegarde.

**Blocages** : aucun.

**Prochaine action** : P17, LLMNR, NetBIOS, SSDP et LLDP passifs.

## P17 — LLMNR, NetBIOS, SSDP et LLDP passifs (2026-12-28)

**Plateforme** : identique à P16. La capture réelle a tourné dans la VM Debian 13 AMD64 émulée (Linux 6.12), entre deux espaces réseau isolés.

| Commande exécutée | Résultat |
|---|---|
| Rejeu par protocole : `go test ./cmd/probe -run Replay` | 11 trames `testdata/voisinage`, 8 appareils conformes. Scénario « box seule » inchangé, hors `rules_version` |
| Entrées malformées : `go test ./internal/decode` | Messages tronqués à chaque octet, en-têtes répétés, longueurs fausses, caractères de contrôle : refusés ou réduits à la présence |
| `FuzzFrame` et `FuzzPayloads`, 45 s chacun | Environ 200 000 essais chacun, aucun défaut |
| 30 défauts introduits volontairement dans une copie | Tous détectés, après correction d'un test trop faible |
| `scripts/lab-p15.sh amd64 p17` : P07 rejoué | Réussi, 9 appareils conformes, aucune trame émise |
| Le même : P17 | 9 contrôles sur 9. La sonde avait une adresse et un accès direct à l'URL piégée : aucune trame émise. Un témoin confirme qu'une visite aurait été vue |
| `make fmt-check mod-check vet`, `make -j2 test test-race`, `make -j2 build-linux` | Réussis |

**Défaut trouvé par ces essais, corrigé** : une description LLDP trop longue dépassait sa limite de quelques octets.

**Décisions**

- Règles de classification en version 3. Tableaux des preuves et des règles dans le README.
- Une demande LLMNR ou NetBIOS nomme la machine recherchée : elle ne donne jamais de nom à l'émetteur, sauf quand il vérifie ou enregistre le sien.
- L'URL SSDP sert seulement à vérifier que l'annonce concerne l'émetteur. Elle n'est ni conservée ni visitée.
- Une annonce NetBIOS de Samba ne donne ni type ni OS.
- LLDP : appareil identifié par la MAC de son châssis. L'adresse d'administration reste une déclaration. Numéros de série et d'inventaire ignorés.
- Les nouveaux attributs partent vers l'API dans le champ `attributes` existant, et les types UPnP dans `services` sous la forme `upnp:Type`. À signaler à l'équipe de l'API.

**Limites et tests manquants**

- Trames synthétiques seulement : aucun switch, téléphone ou PC Windows réel observé avec ces protocoles.
- LLMNR et NetBIOS sont souvent désactivés sur les postes récents ou durcis.
- Un switch qui filtre le multicast (IGMP snooping) peut masquer SSDP et LLMNR : la sonde ne s'abonne pas aux groupes, car cela émettrait des trames.
- Réponses unicast à LLMNR et SSDP invisibles, et non recherchées.
- ARM64 : compilation seulement.

**Blocages** : aucun.

**Prochaine action** : P18, enrichissement AD facultatif.

## P18 — Enrichissement AD facultatif (2026-12-28)

**Plateforme** : identique à P17. Annuaire de test : vrai contrôleur de domaine Samba AD 4.22 dans la VM Debian 13 AMD64 émulée, sans accès au LAN ni à Internet.

| Commande exécutée | Résultat |
|---|---|
| `scripts/lab-p15.sh amd64 p18` | 21 contrôles sur 21, détail ci-dessous |
| Certificat refusé | Autorité inconnue : connexion refusée, aucune authentification reçue par le contrôleur |
| Compte refusé | Signalé, une seule tentative comptée par le contrôleur en 75 s |
| Pagination | 704 ordinateurs lus sur 706 : le compte désactivé et celui jamais joint sont écartés |
| Données anciennes | Un vieux PC jamais vu reste `external`, sans présence ni événement de nouveauté |
| Rapprochement | PC relié à son compte. Un NAS de même nom qu'un compte, mais à une autre adresse, reste séparé |
| Destinations | Le contrôleur seulement, ports 636 et 53. Ni secret ni nom d'appareil dans le journal |
| Mémoire de la sonde | 34 Mo en pic avec 712 appareils |
| `go test ./internal/directory` | Faux serveur LDAPS : 17 échecs différents. Horloge simulée : compte refusé pendant 25 h, pannes de l'annuaire et du DNS, station d'accueil |
| 26 défauts introduits volontairement dans une copie | Tous détectés, après renforcement de deux tests |
| Scénarios « box seule » et « voisinage » | Inchangés, hors `rules_version` |
| `make fmt-check mod-check vet`, `make -j2 build-linux` | Réussis |
| `make -j2 test test-race` | Réussi, sauf un accès concurrent dans le test de `internal/directory`. Après correction du test, ce paquet passe trois fois avec `-race`. Les autres n'ont pas été rejoués |

**Défauts trouvés par ces essais, corrigés**

- Une carte partagée (station d'accueil) revenait au mauvais portable à cause d'un nom annoncé avant le changement.
- Une réponse vide de l'annuaire aurait reconfirmé l'ancienne liste.

**Décisions**

- Dépendance ajoutée : `go-ldap/ldap/v3` 3.4.15 et `asn1-ber` 1.5.8 (MIT), avec `go-ntlmssp` (MIT) en dépendance indirecte.
- Rapprochement seulement si le nom annoncé par l'appareil et le DNS du domaine concordent. Sinon, deux entrées séparées.
- Tous les ordinateurs activés sous `base_dn` entrent dans l'inventaire, 5000 au plus. Sur un domaine multisite, restreindre `base_dn` au site.
- Compte refusé : pas de nouvel essai avant 24 h, sauf changement du fichier ou redémarrage du service.
- Un ordinateur supprimé de l'annuaire est oublié après 30 jours, si l'annuaire est resté lisible.
- Identifiant fort `ad_object_guid`. Règles de classification en version 4.

**Limites et tests manquants**

- Aucun essai avec un contrôleur Windows Server réel.
- Panne prolongée de l'annuaire vérifiée avec une horloge simulée. En VM, seul le maintien de l'inventaire et de l'écoute après l'arrêt du contrôleur est vérifié.
- Un seul contrôleur configurable, sans bascule vers un second.
- Un PC qui n'annonce pas son nom, ou absent du DNS du domaine, apparaît deux fois.
- ARM64 : compilation seulement.

**Blocages** : aucun.

**Prochaine action** : P19, SNMP identité et interfaces.

## P19 — SNMP identité et interfaces (2026-12-28)

**Plateforme** : identique à P18. Agents de test : simulateur Go, et vrai agent Net-SNMP 5.9.4, sur la boucle locale puis dans la VM Debian 13 AMD64 émulée, sans accès au LAN.

| Commande exécutée | Résultat |
|---|---|
| `scripts/lab-p15.sh amd64 p19` | 19 contrôles sur 19 avec Net-SNMP et la sonde sous compte non root |
| SNMPv3 | Lu avec `sha`/`aes`, `sha256`/`aes` et `sha512`/`aes256` (`TestNetSNMP`, `PROBE_LAB_SNMPD` à définir) |
| SNMPv2c | Refusé sans demande explicite. Communauté en clair signalée par `diagnostics` |
| Mauvais secret | Reconnu, aucune requête pendant deux périodes, reprise dès la correction du fichier |
| Objets absents | Compteurs de 64 bits, châssis, pont, interfaces ou identité manquants : jamais remplacés par zéro |
| Compteurs remis à zéro | Redémarrage, remise à zéro d'une interface, débordement à 32 bits et retour à zéro après 497 jours distingués |
| Aucune écriture | Seulement GET et GETBULK, vérifié sur les trames émises vers un agent autorisé en écriture |
| Destinations | Les équipements désignés, port 161 |
| Mémoire de la sonde | 33 Mo en pic |
| 38 défauts introduits volontairement dans une copie | Tous détectés, après ajout des cas qui manquaient aux tests |
| Scénarios « box seule » et « voisinage » | Inchangés, hors `rules_version` |
| `make fmt-check mod-check vet`, `make -j2 test test-race`, `make -j2 build-linux` | Réussis |

**Défauts trouvés par ces essais, corrigés**

- La bibliothèque masque le refus d'un compte SNMPv3 : la sonde aurait cru à une panne et insisté. Elle lit maintenant ce refus elle-même.
- Une réponse courte qui terminait une colonne arrêtait la lecture sans le signaler.
- Un refus passager pendant le démarrage d'un équipement suspendait la lecture 24 h. C'est une heure si les identifiants ont déjà fonctionné.

**Décisions**

- Dépendance ajoutée : `gosnmp` 1.47.0 (BSD). Aucune fonction d'écriture n'est appelée.
- SNMPv3 `authPriv` obligatoire, sans MD5 ni DES.
- Le rapprochement exige que la carte vue sur le LAN figure parmi celles de l'équipement. Une réponse SNMP ne vaut pas présence.
- Un relevé par lecture, en différences et non en valeurs cumulées. Nouvel événement `snmp_sample`, à confirmer avec l'équipe de l'API.
- Le numéro de série du châssis est conservé (`serial_number`). Contact et emplacement ne sont pas lus.
- Règles de classification en version 5.

**Limites et tests manquants**

- Aucun essai avec un vrai switch, routeur ou firewall. `aes256c` (Cisco) n'est pas essayé.
- Une seule carte par équipement est reliée à l'inventaire : un routeur vu par deux interfaces du LAN peut apparaître deux fois.
- Dans une pile de switchs, seul le premier châssis est décrit.
- ARM64 : compilation seulement.

**Blocages** : aucun.

**Prochaine action** : P20, tables réseau et profils SNMP.

## P20 — Tables réseau et profils SNMP (2026-12-28)

**Plateforme** : identique à P19. Un sous-lot par famille : adresses MAC et VLAN, LLDP, voisins IP, imprimante, onduleur.

| Commande exécutée | Résultat |
|---|---|
| `scripts/lab-p15.sh amd64 p19` (rejoue P19 et ajoute P20) | 21 contrôles sur 21. Table des voisins IP réelle du noyau ; pont, LLDP, imprimante et onduleur simulés dans Net-SNMP |
| VLAN | Attribué seulement s'il est certain : ni base partagée entre VLAN, ni appareil vu dans plusieurs |
| Port montant | Reconnu par LLDP, par les autres switchs configurés ou au-delà de 3 adresses. Aucun port n'est alors attribué. Un téléphone et son PC gardent le leur |
| Table incomplète | Erreur, table trop longue ou agent qui se répète : signalée, aucun port déduit, les autres tables restent lues |
| Imprimante et onduleur simulés | Reconnus. Un serveur qui partage des imprimantes ne l'est pas. Niveaux inconnus absents |
| Pas de fusion abusive | Ni fusion, ni présence, ni adresse ajoutée. Même carte privée sur deux segments : non attribuée |
| 52 défauts introduits volontairement dans une copie | Tous détectés, après ajout des cas qui manquaient aux tests |
| Scénarios « box seule » et « voisinage » | Inchangés, hors `rules_version` |
| `make fmt-check mod-check vet`, `make -j2 test test-race`, `make -j2 build-linux` | Réussis |

**Défauts trouvés par ces essais, corrigés**

- Les adresses du switch et de la sonde comptaient dans le seuil de port montant.
- `TestPeriodicSending` (P13) échouait environ une fois sur 150, selon le créneau d'envoi tiré au hasard. Le défaut était dans le test. Vérifié sur 13 créneaux limites imposés.

**Décisions**

- Tables lues seulement avec `tables = true`, toutes les 30 min, et réécrites seulement si elles changent ou après 6 h, pour ménager la carte SD.
- Première lecture au deuxième passage, pour connaître d'abord tous les switchs configurés.
- `serial_number`, `switch_port`, `vlan` et `neighbor_addresses` sont transmis à l'API, à confirmer avec son équipe.
- Règles de classification en version 6.

**Limites et tests manquants**

- Aucun essai avec un vrai switch, routeur, imprimante ou onduleur.
- Voisins IPv6 et tables propres aux constructeurs non lus, dont les VLAN de certains Cisco et les onduleurs sans UPS-MIB.
- Un port montant sans LLDP, vers un switch non configuré et avec 3 adresses au plus, passe pour un port d'accès.
- ARM64 : compilation seulement.

**Blocages** : aucun.

**Prochaine action** : P21, import facultatif de baux et sources administrées.

## P21 — Import de baux DHCP Windows (2026-12-29)

**Plateforme** : Ubuntu 24.04 AMD64 natif. PowerShell 7.7.1 portable pour le script d'export, avec un faux module `DhcpServer`. Contrat : [import-dhcp-windows.md](import-dhcp-windows.md).

| Commande exécutée | Résultat |
|---|---|
| `go test ./internal/leases` | Export synthétique `testdata/dhcp-windows`, vraie base SQLite, horloge simulée |
| Baux expirés | Ignorés dès l'échéance, même si le fichier n'est pas renouvelé |
| Conflit de sources | Attribution entendue sur le LAN, annonce de l'appareil et AD : la valeur la plus fiable puis la plus récente l'emporte, les autres restent visibles |
| Présence et fusion | Aucune présence, adresse, nouveauté ni fusion. IP recyclée : deux appareils |
| Fichier absent, illisible, trop ancien, tronqué, UTF-16, modifiable par tous | Signalé, l'inventaire est conservé |
| `TestObserveWithLeases` | Scénario « box seule » avec import : appareils déjà vus inchangés, un appareil `external` ajouté |
| `TestExportScript` (`PROBE_LAB_PWSH` à définir) | 8 cas : quatre langues, trois fuseaux, étendue en échec, fichier précédent conservé |
| `FuzzParse`, 30 s | 126 677 essais, aucun défaut |
| 69 défauts introduits volontairement dans une copie | 65 détectés. Les 4 autres ne changent pas le comportement testé |
| `make fmt-check mod-check vet`, `make -j2 test test-race`, `make -j2 build-linux` | Réussis |

**Défaut trouvé pendant le développement, corrigé**

- Le script d'export aurait pu produire un fichier incomplet sans erreur : les fonctions d'un module PowerShell ignorent `$ErrorActionPreference` du script appelant.

**Décisions**

- Import d'un fichier local : aucune connexion au serveur DHCP, aucun compte sur la sonde, aucune nouvelle dépendance.
- Format CSV strict, avec dates UTC et date d'export. Un `Export-Csv` direct est refusé, car ses dates dépendent de la langue du serveur.
- Seuls les réseaux du site (`scopes`) sont importés : un serveur Windows dessert souvent plusieurs sites.
- `dhcp_lease` n'est pas transmis à l'API. À décider avec son équipe.

**Limites et tests manquants**

- Aucun essai avec un vrai serveur DHCP Windows, ni avec Windows PowerShell 5.1.
- Binaire installé non essayé avec cet import dans la VM : les droits du fichier sont vérifiés par les tests de l'installateur seulement.
- Un seul serveur. Clients identifiés par DUID, réservations inactives et IPv6 non lus.
- Autres produits (firewall, contrôleur Wi-Fi) : aucun connecteur, faute de produit identifié.
- ARM64 : compilation seulement.

**Blocages** : aucun.

**Prochaine action** : P22, débit facultatif plafonné.

## P22 — Débit facultatif plafonné (2026-12-29)

**Plateforme** : Ubuntu 24.04 AMD64 natif. Vrais téléchargements HTTPS depuis un serveur sur la boucle locale. Convention de calcul : [mesures.md](mesures.md#débit-applicatif-observé).

| Contrôle exécuté | Résultat |
|---|---|
| Conversion d'unités | 12,5 Mo en 1 s : 100 Mbit/s. Préfixes décimaux |
| Flux lent, muet ou bloqué | Arrêt à `max_duration`. Débit absent si rien n'a été reçu |
| Interruption par le serveur ou par l'arrêt de la sonde | Consignée, avec le débit de la partie reçue |
| Limite d'octets | Exacte, que le serveur respecte `Range` ou l'ignore |
| Redirection, 503, certificat inconnu, port fermé, HTTP simple, destination interdite, proxy de l'environnement | Aucun contournement, cause consignée |
| Aucun test par défaut | Vérifié sur le service entier, avec une horloge simulée |
| Fréquence, un seul test à la fois, redémarrage, recul d'horloge | Horloge simulée |
| 70 défauts introduits volontairement dans une copie | 69 détectés après ajout de tests. Le dernier est masqué par une seconde protection identique |
| `make fmt-check mod-check vet`, `make -j2 test test-race`, `make -j2 build-linux` | Réussis |

**Défaut trouvé pendant le développement, corrigé**

- À la limite de durée, un transfert interrompu pouvait être consigné comme un fichier complet.

**Décisions**

- Section `[[throughput]]` absente par défaut. Limites par défaut : 50 Mo, 10 s, une fois par jour. Maximum : 1 Go, 1 min, une fois par heure, quatre cibles.
- L'hôte de l'API d'ingestion est refusé comme cible.
- Nouvel événement `throughput` et nouvelle perte `throughput` dans le contrat, à confirmer avec l'équipe de l'API.

**Limites et tests manquants**

- Aucun essai sur un vrai lien Internet ou VPN, ni du débit maximal que la sonde peut elle-même atteindre sur Raspberry Pi.
- L'heure du test ne se choisit pas : il peut tomber pendant les heures de travail.
- Si le serveur ignore `Range`, quelques Mo déjà en route peuvent dépasser la limite.
- ARM64 : compilation seulement.

**Blocages** : aucun.

**Prochaine action** : P23, qualification des livrables.

## P23 — Qualification des livrables (2026-12-29)

**Plateforme** : Ubuntu 24.04 AMD64 natif et VM Debian 13 AMD64 avec KVM. Résultats complets : [qualification.md](qualification.md).

| Contrôle exécuté | Résultat |
|---|---|
| `TestMatrix` : avec ou sans AD, avec ou sans SNMP, deux segments | Tous les appareils visibles détectés, aucun type faux |
| `TestLoad`, 1 000 appareils simulés | Pic 39 Mo. Processeur : 1,2 % à 20 trames/s, 5,2 % à 100 trames/s |
| `scripts/release.sh` | Archive reproductible, avec sommes et licences tierces |
| `scripts/lab-p15.sh amd64` p15, p16 et p17, avec l'archive | 86 contrôles sur 86 |
| `govulncheck` sur les deux binaires | Aucune vulnérabilité connue |
| `make fmt-check mod-check vet`, `make -j2 test test-race` | Réussis |

**Écarts**

- Processeur au-dessus de l'objectif de 2 % à 100 trames/s. Profilé et légèrement allégé. Suite à décider après la mesure sur Raspberry Pi.
- `TestLoad` ne s'exécute que sur demande : la suite ordinaire l'affiche comme ignoré.

**Tests manquants** : ARM64 jamais exécuté, 24 h sur Raspberry Pi 4 avec et sans tsnet, et les autres contrôles ouverts de [qualification.md](qualification.md#contrôles-ouverts). La phase reste ouverte jusque-là.

**Blocages** : Raspberry Pi 4 et machine ARM64 non disponibles.

**Prochaine action** : endurance sur Raspberry Pi 4.

## Classification par nom de fabricant (2026-12-30)

**Plateforme** : Ubuntu 24.04 AMD64 natif. `rules_version` passe à 7. Aucune migration.

| Contrôle exécuté | Résultat |
|---|---|
| `make -j2 -k check` | Réussi, tests `-race` compris |
| `make -j2 build-linux` | Réussi : deux ELF statiques, 26,4 Mo (AMD64) et 24,6 Mo (ARM64) |
| `TestClassification` | 102 cas réussis, dont un PC nommé `iPhone`, un poste `deco-PC1` et un Mac nommé `iPad` |
| Scénarios « box seule » et « voisinage » | Inchangés, hors `rules_version` |
| Lecture de la base d'un essai LAN réel, 42 appareils | Appareils `unknown` : de 30 à 18. Aucun type existant modifié. Conflits de nom : de 36 à 3 |

**Décisions**

- Un nom donné par le fabricant peut désormais suggérer un type, en confiance faible. Il ne le pouvait pas auparavant.
- Un mot courant exige un second indice : liste DHCP ou service d'Apple, client DHCP `udhcp`, ou HomeKit.
- Les noms aléatoires d'Apple, de la forme d'un UUID, sont ignorés à la lecture. Ils restent en base.
- Fabricant par préfixe MAC : il sera déterminé par l'API, pas par la sonde.

**Limites**

- Règles écrites et mesurées sur le même réseau : le gain ailleurs est inconnu.
- Un Deco utilisé comme routeur est classé point d'accès si rien d'autre ne le signale.
- 10 des 18 appareils encore inconnus ne donnent que leurs adresses.

**Tests manquants** : ARM64 compilé, non exécuté.

## Constructeur Apple par nom (2026-12-30)

`rules_version` passe à 8. Un nom d'iPhone, d'iPad ou de Watch accepté avec un indice Apple donne aussi le constructeur, qui manquait sans la liste DHCP d'Apple.

`make -j2 -k check` : réussi, tests `-race` compris. Deux cas de `TestClassification` échouaient avant la règle. Scénarios « box seule » et « voisinage » inchangés, hors `rules_version`.

## `probe inventory --table` (2026-12-30)

Résumé lisible de l'inventaire, une ligne par appareil, les récents d'abord. Le format JSON ne change pas. Les noms venant du réseau sont coupés à 40 caractères et privés de leurs caractères de contrôle.

`make -j2 -k check` : réussi, tests `-race` compris. Une première exécution avait échoué sur `TestRefusedCredentials`, sans lien avec ce changement : le créneau d'envoi, tiré au hasard, pouvait tomber dans la dernière seconde de l'attente. Le montage du test est corrigé. Essai en lecture seule sur la base d'un LAN réel : 45 appareils affichés, colonnes alignées.

**Limite** : une seule IP et une seule MAC par appareil, le détail reste dans `--json`.

## Message de configuration, ordre du tableau et délai de l'API (2026-12-30)

- Un fichier de configuration absent donne « introuvable » et rappelle `--config`. Le code reste 3.
- `probe inventory --table` : nom, type, constructeur, modèle, IP, MAC, vu. La colonne d'état est retirée.
- Une réponse que l'API termine juste après l'échéance est un délai dépassé, plus une réponse incohérente. Révélé par un échec intermittent de `TestFailures` avec `-race`, reproduit à coup sûr par `TestLateEndOfResponse`.

Contrôles de `make check` : réussis, tests `-race` compris, exécutés en deux parties.

## Affichages en anglais (2026-12-30)

Aides, erreurs, journaux, `status`, `diagnostics`, tableau d'inventaire, unité systemd, exemples TOML et scripts de `deploy/` sont en anglais, en vue d'une publication. Les noms des champs JSON et leurs codes ne changent pas. Les phrases de `problems`, `limits`, `cause` et de l'état des fichiers changent de langue.

**Reste en français** : documentation, noms des fichiers d'exemple, sorties propres aux laboratoires. Les laboratoires cherchent les nouveaux textes, mais n'ont pas été relancés.

`make check` : réussi, tests `-race` compris, exécuté en deux parties. Sur la base d'un LAN réel, mêmes types d'appareils et mêmes champs JSON qu'avant.

## Codes stables dans le JSON (2026-12-30)

- Chaque échec de collecteur porte un code (`cause`) et un texte (`message`). `since` ne change plus quand seul le texte change.
- `status --json` et `diagnostics --json` passent en `schema_version` 2 : `problems` et `limits` sont des listes d'objets `code`, `subject`, `cause`, `message`. Le rôle et l'état des fichiers sont aussi des codes. Un secret trop ouvert (`exposed`) se distingue d'un fichier invalide.
- L'événement `health` transmet `cause`, jamais `message`, qui peut contenir des chemins ou des adresses du site.
- `snmp_sample` : `denied` est remplacé par `credentials`, `permission` et `file`. Le contrat reste en version 1, aucun récepteur n'existant encore.
- Migration 10 : colonne `collectors.message`. Une version antérieure refuse ensuite la base.

`make check` : réussi, tests `-race` compris, exécuté en deux parties. Migration essayée sur une copie de la base d'un LAN réel : base intègre, mêmes appareils et mêmes types. **Limite** : laboratoires non relancés.

## `since` absent sans résultat (2026-12-30)

Dans `status --json` et `diagnostics --json`, un collecteur `disabled` ou `pending` n'a plus de champ `since`, au lieu de `0001-01-01T00:00:00Z`. L'événement `health` ne change pas : il ne contient que des collecteurs datés.

`make check` : réussi, tests `-race` compris, exécuté en deux parties. Vu aussi en lecture seule sur la base d'un LAN réel. **Limite** : laboratoires non relancés.

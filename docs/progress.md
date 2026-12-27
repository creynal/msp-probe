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
| P07 à P23 | à faire |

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

**Prochaine action** : P07, capture Linux, filtres et `run` local. Les espaces réseau isolés exigent ici root : `unshare -Urn` est refusé et `sudo` demande un mot de passe.

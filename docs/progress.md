# Progression

Statuts : `à faire`, `en cours`, `à vérifier sur Linux`, `bloquée`, `validée`.

| Phase | Statut |
|---|---|
| P00 | validée |
| P01 | validée |
| P02 | validée |
| P03 à P23 | à faire |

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

**Prochaine action** : P03, observations, rapprochement et `inventory --json`.

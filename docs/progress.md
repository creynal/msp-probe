# Progression

Statuts : `à faire`, `en cours`, `à vérifier sur Linux`, `bloquée`, `validée`.

| Phase | Statut |
|---|---|
| P00 | validée |
| P01 à P23 | à faire |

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

**Prochaine action** : P01, configuration TOML stricte, `check-config` et exemple « box seule ».

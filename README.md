# probe

Sonde autonome d'inventaire et de qualité réseau pour MSP, destinée à Debian et Ubuntu 64 bits (AMD64 et ARM64, dont Raspberry Pi). La spécification est dans [AGENTS.md](AGENTS.md), l'avancement dans [docs/progress.md](docs/progress.md).

**État : P01.** Seules les commandes `version`, `check-config` et `help` existent. La sonde ne collecte encore rien.

## Développement

Prérequis : Go (version minimale dans `go.mod`), un compilateur C pour les tests de concurrence, `make` et `file`.

```sh
make -j4 check          # format, modules, vet, tests, tests -race
make -j2 build-linux    # dist/probe-linux-amd64 et dist/probe-linux-arm64
make build-linux VERSION=0.1.0
```

## Utilisation

```sh
probe version
probe check-config --config examples/box-seule.toml
probe help
```

`probe version` affiche la révision Git inscrite à la compilation : `unknown` sans commit, suffixe `-dirty` si l'arbre de travail était modifié.

## Configuration

Partir de [examples/box-seule.toml](examples/box-seule.toml). Toute clé inconnue est refusée, y compris celles des modules pas encore développés (AD, SNMP, API).

| Clé | Obligatoire | Règle |
|---|---|---|
| `mode` | oui | `"local"`, seule valeur prise en charge : aucune transmission |
| `inventory.interfaces` | oui | Noms exacts, sans motif. `lo` est refusée |
| `inventory.segments` | oui | Réseaux RFC 1918 (`/16` au plus large) ou `fc00::/7` (`/48` au plus large), sans chevauchement |
| `inventory.exclusions` | non | Adresses ou réseaux inclus dans un segment |
| `inventory.recent_after` | non | Durée de `1m` à `168h`, par défaut `15m` |
| `storage.state_dir` | non | Chemin absolu, par défaut `/var/lib/probe` |

Limites : un site dont le LAN utilise des adresses publiques, IPv4 ou IPv6 globales, ne peut pas les déclarer comme segment. `check-config` ne vérifie pas que les interfaces existent sur la machine.

## Codes de sortie

| Code | Signification |
|---|---|
| 0 | Succès |
| 1 | Échec d'exécution, par exemple une sortie impossible à écrire |
| 2 | Erreur d'usage : commande, option ou argument inconnu, ou commande absente |
| 3 | Configuration illisible ou invalide |

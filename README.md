# probe

Sonde autonome d'inventaire et de qualité réseau pour MSP, destinée à Debian et Ubuntu 64 bits (AMD64 et ARM64, dont Raspberry Pi). La spécification est dans [AGENTS.md](AGENTS.md), l'avancement dans [docs/progress.md](docs/progress.md).

**État : P00.** Seules les commandes `version` et `help` existent. La sonde ne collecte encore rien.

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
probe help
```

`probe version` affiche la révision Git inscrite à la compilation : `unknown` sans commit, suffixe `-dirty` si l'arbre de travail était modifié.

## Codes de sortie

| Code | Signification |
|---|---|
| 0 | Succès |
| 1 | Échec d'exécution, par exemple une sortie impossible à écrire |
| 2 | Erreur d'usage : commande, option ou argument inconnu, ou commande absente |

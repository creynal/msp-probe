# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

@AGENTS.md

`AGENTS.md` (importé ci-dessus) est la spécification et fait autorité. Ne pas en recopier le contenu ici : ce fichier ne contient que des repères de lecture et des compléments.

## Commandes

`make -j4 check` exécute tous les contrôles en parallèle et `make -j2 build-linux` produit les deux livrables dans `dist/`. Avancement et contrôles encore ouverts : `docs/progress.md`. Pour cibler un test pendant le développement :

```sh
go test -count=1 -run 'TestName/subtest' ./internal/inventory
go test -run '^$' -fuzz '^FuzzName$' -fuzztime 30s ./internal/decode   # un seul paquet et une seule cible à la fois
```

## Où chercher dans AGENTS.md

| Travail en cours | Sections |
|---|---|
| Choisir la prochaine phase et ses tests exigés | 1 (démarrage de session), 8 (tableau P00 à P23) |
| Décodeurs, rapprochement, classification | 4 |
| AD, DHCP, SNMP, mesures de liens, débit | 5 |
| SQLite, file d'envoi, contrat d'API, tsnet, durcissement | 6 |
| CLI, chemins installés, mise à niveau par le RMM | 7 |

## Contraintes transversales

Ces choix touchent plusieurs paquets et sont faciles à casser par une modification locale :

- **Un seul chemin de persistance.** Inventaire, mesures et SNMP passent tous par la même transaction SQLite, qui écrit aussi l'événement dans `outbox`. Un collecteur n'écrit pas directement en base et n'appelle pas l'API.
- **Capture et décodage séparés.** Seule la capture est propre à Linux (`*_linux.go`, avec un adaptateur `!linux`). Le décodage reste portable et testable avec des trames en mémoire.
- **Deux chemins réseau indépendants.** tsnet sert uniquement à l'ingestion. Les mesures passent par le réseau de l'hôte.
- **L'API ne commande rien.** Une réponse acquitte ou signale une erreur prévue, jamais une configuration, une URL ou une mise à jour.
- **L'inconnu est un résultat valide.** Conserver `unknown` et les conflits plutôt que de deviner un type, un OS ou une fusion d'appareils.

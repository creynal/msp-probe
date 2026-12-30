# CLAUDE.md

`probe` : sonde autonome d'inventaire et de qualité réseau pour MSP, sous Debian et Ubuntu 64 bits (AMD64, ARM64, dont Raspberry Pi). Un seul binaire Go, SQLite local, envoi périodique à une API privée par Tailscale.

Le développement initial est terminé, le projet est en phase d'amélioration. Ce fichier contient les règles à respecter. Le fonctionnement est décrit dans `README.md` et `docs/`.

## Travailler ici

- Répondre et documenter en français. En anglais : code, commentaires, et tout ce que la sonde affiche ou livre (aides, erreurs, journaux, unité systemd, exemples TOML, `deploy/`).
- Regarder l'état Git avant de modifier et préserver le travail de l'utilisateur. Changements limités au besoin, pas de refonte transversale.
- Écrire d'abord un test qui échoue, puis le minimum de code. Exécuter les contrôles, relire le diff.
- Ne jamais présenter comme réussi un test ignoré, simulé ou non exécuté. Une compilation croisée ne valide ni le démarrage ni le comportement réseau.
- Mettre à jour la documentation concernée dans le même lot. Ajouter à la fin de `docs/progress.md` une courte entrée : changement, contrôles exécutés, résultats, limites. Ce journal est long : n'en lire que la partie utile.
- Terminer par un bilan court : fichiers modifiés, preuves, limites.
- Ne pas pousser, publier, déployer ni modifier un réseau de production sans consigne explicite. Même règle pour les outils globaux et les droits de la machine.
- Ne pas exécuter l'agent en root. Les laboratoires qui demandent `sudo` sont lancés par l'utilisateur.

## Commandes

```sh
make -j4 check          # format, modules, vet, tests, tests -race
make -j2 build-linux    # les deux livrables, dans dist/
export GOFLAGS=$(make -s goflags)   # obligatoire avant toute commande go directe
go test -count=1 -run 'TestName/subtest' ./internal/inventory
go test ./cmd/probe -run Replay -update   # régénère les JSON attendus : relire leur diff
go test -run '^$' -fuzz '^FuzzName$' -fuzztime 30s ./internal/decode   # un paquet et une cible à la fois
```

Sans ces `GOFLAGS`, des fonctions Tailscale indésirables sont compilées, et tout est recompilé. Laboratoires isolés `scripts/lab-p*.sh` : voir le README.

## Où chercher

| Sujet | Fichier |
|---|---|
| Configuration, preuves tirées des trames, règles de classification, rétention, codes de sortie | `README.md` |
| Contrat de l'API | `docs/ingestion.md` |
| Calcul des mesures, SNMP, débit | `docs/mesures.md` |
| Transport Tailscale et enrôlement | `docs/tailnet.md` |
| Installation et mise à niveau par le RMM | `docs/exploitation.md`, `docs/guide-technicien.md` |
| Import des baux DHCP Windows | `docs/import-dhcp-windows.md` |
| Consommation mesurée et contrôles encore ouverts | `docs/qualification.md` |
| Historique et raisons des choix | `docs/progress.md` |

## Périmètre

- Trois fonctions : inventaire local continu, mesure de liens vers des cibles désignées (débit facultatif et plafonné), SNMP en lecture seule sur des cibles configurées.
- **Le site de référence n'a qu'une box Internet et un switch non administrable.** La sonde doit y être utile sans aucun compte ni accès d'administration, et hors ligne. Tout autre module est facultatif, désactivé par défaut, et sa panne n'affecte pas les autres.
- Hors périmètre : interface Web, serveur d'administration, shell distant, commande venue de l'API, mise à jour automatique (réservée au RMM), agent sur les postes. L'API, le portail et l'enrichissement Intune, Huntress ou Acronis relèvent d'autres projets.

## Architecture

Sources → observations → rapprochement → transaction SQLite avec file d'envoi → lots HTTPS. La classification est calculée à la lecture et n'est pas stockée.

- **Un seul chemin de persistance.** Inventaire, mesures et SNMP passent par la même transaction, qui écrit aussi l'événement dans `outbox`. Un collecteur n'écrit pas directement en base et n'appelle pas l'API.
- **Capture et décodage séparés.** Seule la capture est propre à Linux (`*_linux.go`, avec un adaptateur `!linux`). Le décodage reste portable et testable avec des trames en mémoire.
- **Deux chemins réseau indépendants.** tsnet sert uniquement à l'ingestion, sans repli par Internet. Les mesures passent par le réseau de l'hôte.
- **L'API ne commande rien.** Une réponse acquitte ou signale une erreur prévue, jamais une configuration, une URL ou une mise à jour.
- Files, délais et concurrence bornés, `context.Context` partout, aucune goroutine permanente par appareil. Pertes et saturations comptées et signalées. Arrêt propre au SIGTERM.
- Un seul écrivain par répertoire d'état. Les commandes de consultation ouvrent la base en lecture seule et n'émettent rien.
- Écritures groupées pour ménager les cartes SD. Migrations transactionnelles, sauvegarde avant une migration incompatible. Ne jamais copier à chaud le fichier SQLite sans son WAL.
- Livraison au moins une fois, identifiant d'événement stable. Seuls les événements acquittés sont purgés en fonctionnement normal. Aucun effacement silencieux.
- `CGO_ENABLED=0` en production. Aucun outil externe ni démon requis à l'exécution. Bibliothèque standard en priorité : pour tout ajout, vérifier licence, version et compilation des deux cibles.

## Inventaire

- **L'inconnu est un résultat valide.** Conserver `unknown` et les conflits plutôt que de deviner un type, un OS ou une fusion d'appareils.
- Une IP, un nom ou une MAC seuls ne suffisent pas à fusionner durablement deux appareils. Penser aux IP recyclées, MAC privées, noms dupliqués et stations d'accueil.
- Chaque attribut garde valeur, source, heure UTC, confiance et règle. Un bail, une entrée AD ou une ancienne table ARP ne prouvent pas une présence. Une panne de collecte ne doit pas faire disparaître le parc.
- Règles déterministes. Augmenter `RulesVersion` à chaque changement de règle. Un nom donné par le fabricant peut suggérer un type, en confiance faible, avec un second indice si le mot est courant. Des options DHCP ne donnent pas une version de Windows.
- Le préfixe MAC ne sert jamais à déduire un type ou un OS. Le fabricant par préfixe sera déterminé par l'API : pas de table IEEE dans la sonde.

## Sécurité

- Émission seulement si elle est configurée, vers des destinations vérifiées, dans les segments, exclusions et budgets définis. Le mode strictement passif doit rester possible. Ne jamais répondre à la place d'un autre équipement.
- Aucun balayage de ports, recherche de vulnérabilités, essai d'identifiants ou évitement d'EDR. SNMP : jamais de SET ni de recherche de communauté ; v2c seulement si activé pour la cible.
- Les données du réseau ne sont pas fiables : tailles bornées, et ne jamais suivre une URL SSDP, une redirection, un renvoi LDAP ou une cible annoncée.
- Ne jamais désactiver la validation TLS, y compris pour LDAPS.
- Service sous un compte non root, avec `CAP_NET_RAW` seul. Aucun port applicatif en écoute, aucune route annoncée, ni exit node, ni SSH, Serve ou Funnel. Politique Tailscale : `tag:probe` vers `tag:ingest` en TCP 443 seulement. Ne jamais l'appliquer automatiquement à un tailnet de production.
- L'identité tsnet est propre à chaque sonde, jamais clonée. L'API déduit le client de la sonde authentifiée, jamais de la charge utile.
- Secrets référencés depuis TOML sans y être écrits, fichiers en 0600. Ni secrets, ni corps de paquets, ni données client ou personnelles superflues dans les journaux, tests, exports ou dépôts. Jamais de clé de signature dans le dépôt.

## Tests

- Tests ordinaires : données synthétiques, bases temporaires, boucle locale. Les laboratoires exigent un choix explicite et refusent tout repli sur le LAN réel.
- Tout changement garde les scénarios `testdata/box-seule` et `testdata/voisinage` conformes. Décodeurs : prévoir trames tronquées, malformées et trop grandes.
- Objectifs sur Raspberry Pi 4, **non encore vérifiés** : mémoire au repos < 64 Mo, en pointe < 128 Mo, processeur < 2 % d'un cœur, données ≤ 500 Mo.
- Ne pas déclarer la version prête pour la production tant que les contrôles critiques de `docs/qualification.md` restent ouverts, notamment ARM64 réel et 24 h sur Raspberry Pi 4.

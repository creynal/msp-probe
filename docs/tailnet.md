# Transport privé

La sonde joint l'API d'ingestion par un nœud Tailscale intégré (`tsnet`). Aucun client Tailscale n'est à installer. Les mesures et l'inventaire continuent d'utiliser le réseau de la machine.

## Ce que la sonde garantit

- **Connexions sortantes seulement**, vers le port 443 d'une machine du tailnet dont le nom complet est `sync.host`. Le nom est cherché dans la liste des machines du tailnet, jamais dans un DNS.
- **Aucun repli** : une machine absente du tailnet donne une erreur. La connexion est ouverte dans la pile réseau interne du tunnel, qui n'a aucun accès direct à Internet.
- **Rien n'entre**, même si la politique du tailnet l'autorise. Ni SSH, ni Serve, ni Funnel, ni route, ni nœud de sortie.
- **Étiquette obligatoire** : la sonde refuse d'envoyer si son identité n'a pas `tag:probe` pour seule étiquette.
- **Aucun journal envoyé à Tailscale** et aucune demande d'ouverture de port à la box. Ces fonctions, comme les commandes que le serveur de coordination peut adresser à un nœud, sont retirées à la compilation par le `Makefile`. **Un binaire compilé sans `make` ne les retire pas toutes** : seuls les journaux et les demandes à la box restent alors bloqués.

## Flux réseau à prévoir

Avec `mode = "sync"` et une clé, la machine contacte les serveurs de Tailscale en HTTPS (coordination et relais) et émet de l'UDP (STUN, tunnel WireGuard). Si l'UDP est bloqué, le relais HTTPS suffit. En mode `local`, ou sans enrôlement, rien n'est émis.

## Préparer un tailnet

Utiliser un tailnet réservé au MSP, et un autre pour les tests.

1. Appliquer à la main la politique proposée dans [tailscale-policy.hujson](tailscale-policy.hujson), après relecture. **Retirer la règle générale permissive** créée par défaut : elle annulerait l'isolement.
2. Vérifier que MagicDNS est actif. Le nom complet de l'API (`machine.nom-du-tailnet.ts.net`) est la valeur de `sync.host`.
3. Donner à l'API un certificat valable pour ce nom.

## Enrôler une sonde

1. Dans la console, créer une clé d'authentification **à usage unique**, non éphémère, avec l'étiquette `tag:probe` et une expiration courte. Une clé OAuth ou d'API est refusée.
2. La déposer dans `<state_dir>/enroll.key`, en mode 0600, lisible et supprimable par le compte du service.
3. Démarrer la sonde. Le premier envoi a lieu dans les 5 min. La clé est supprimée après succès.

L'identité est ensuite dans `<state_dir>/tsnet`. Ne jamais la copier vers une autre sonde ni dans une image.

| `probe status` | Conduite à tenir |
|---|---|
| Sonde non enrôlée | Déposer une clé |
| Clé d'enrôlement inutilisable ou refusée | Vérifier le mode 0600, puis créer une nouvelle clé |
| Identité révoquée ou expirée | Volontaire : rien à faire. Sinon, déposer une nouvelle clé |
| En attente d'approbation | Approuver la machine, ou créer une clé préapprouvée |
| Identité sans la seule étiquette `tag:probe` | Supprimer la machine, corriger la clé |
| API absente du réseau privé, ou non autorisée | Vérifier `sync.host`, la machine de l'API et la politique |

Après correction, la sonde réessaie seule, au plus tard après une heure environ, ou dans les 5 min après un redémarrage.

## Révoquer une sonde

Supprimer la machine dans la console Tailscale, puis révoquer son certificat ou son jeton côté API. Les données non transmises restent sur la sonde.

## Valider dans un tailnet de test

Avec la politique ci-dessus et trois clés à usage unique (une `tag:ingest`, deux `tag:probe`) :

```sh
make lab-build
scripts/lab-p14.sh    # sans sudo, 2 min, puis une machine à supprimer dans la console
```

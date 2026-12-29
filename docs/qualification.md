# Qualification des livrables

État au 2026-12-29, commit suivant `00caafe`. **La version n'est pas prête pour la production** : les contrôles ouverts en fin de page exigent du matériel ou une décision.

## Matrice des sites

`go test -run TestMatrix -v ./cmd/probe`, une minute. Trames synthétiques, vrais collecteurs, vrais échanges LDAPS et SNMP sur la boucle locale, vraie base SQLite.

| Site | Visibles | Détectés | Types faux | Types inconnus | Noms inconnus | Systèmes inconnus |
|---|---|---|---|---|---|---|
| Box seule | 9 | 9 | 0 | 5 | 4 | 1 |
| Avec AD | 9 | 9 | 0 | 3 | 4 | 0 |
| Avec SNMP | 11 | 11 | 0 | 6 | 5 | 1 |
| Avec AD et SNMP | 11 | 11 | 0 | 4 | 5 | 0 |
| Deux segments, AD et SNMP | 20 | 20 | 0 | 9 | 9 | 1 |

- **Visibles** : les appareils dont au moins une trame, ou une ligne de table SNMP, parvient à la sonde. Un appareil muet n'y figure pas.
- **Systèmes inconnus** : seulement parmi les appareils dont le système devrait être connu.
- Le jeu contient un PC Windows qui bloque ICMP et une imprimante à adresse fixe. Aucune source absente n'est requise.
- L'AD ajoute un ancien poste jamais vu, présenté comme `external` et non comme présent.
- Les mêmes noms dans deux segments ne provoquent aucune fusion.
- **Ce jeu est petit et fabriqué** : ces parts ne prédisent pas celles d'un site réel.

## Charge

`PROBE_LOAD=5m go test -run TestLoad -v ./cmd/probe`, Ubuntu 24.04 AMD64, Celeron 3865U à 1,8 GHz, disque local. 1 000 appareils simulés, dont un quart annonce aussi des services. API injoignable, donc la file grossit. **Sans tsnet ni capture réelle**, et le simulateur est compté dans les chiffres.

| Trafic reçu | Durée | Mémoire, pic | Processeur | Écritures |
|---|---|---|---|---|
| 100 trames/s | 5 min | 38 Mo, 39 Mo | 5,2 % d'un cœur | 9 à 10 Mo par heure |
| 20 trames/s | 3 min | 36 Mo, 36 Mo | 1,2 % d'un cœur | Non significatif sur 3 min |

La découverte des 1 000 appareils en 10 s écrit environ 2,7 Mo, une seule fois. tsnet ajoute environ 10 Mo de mémoire (mesure de P14).

| Objectif | Constat provisoire |
|---|---|
| Mémoire au repos < 64 Mo, pic < 128 Mo | Tenu ici, avec tsnet compté |
| Processeur < 2 % d'un cœur | Tenu à 20 trames/s, **dépassé à 100 trames/s** |
| Données locales ≤ 500 Mo | Plafond appliqué et vérifié en P16 |

**Ces objectifs visent un Raspberry Pi 4 sur 24 h : ils ne sont pas atteints tant que cette mesure n'est pas faite.**

Répartition du processeur à 100 trames/s : réveils du programme à chaque trame (40 %, simulateur compris), écriture en base (24 %, surtout la préparation des requêtes SQL), décodage et regroupement (15 %). La clé de regroupement a été allégée : de 5,7 % à 5,2 % au total. Ajustements proposés, à décider après la mesure sur Raspberry Pi : lire les trames par lots, et garder les requêtes SQL préparées.

## Livrables

Archive d'essai `0.0.0-essai` produite par `scripts/release.sh` : deux constructions identiques au bit près, 20 Mo compressés. Refus vérifiés : modifications non commitées, version mal formée.

`LAB_RELEASE=<archive> scripts/lab-p15.sh amd64 [p15|p16|p17]`, VM Debian 13 AMD64 jetables avec KVM, sommes de l'archive contrôlées avant usage :

| Essai | Contrôles réussis |
|---|---|
| Installation, double installation, isolation, redémarrage de l'OS, mise à niveau, retour arrière | 48 sur 48 |
| Disque plein, coupure brutale de la VM, reprise | 16 sur 16 |
| Capture réelle dans un réseau isolé (laboratoires P07 et P17) | 22 sur 22 |

- **Mise à niveau** : identité et appareils conservés. Refus d'une somme fausse et d'une autre architecture. Une version défectueuse est remplacée automatiquement par la précédente.
- **Retour arrière** : réussi vers une version dont la base est plus ancienne, par restauration de la sauvegarde.
- **Mémoire du service installé**, mode `sync` sans réseau privé joignable : 38 Mo.

**ARM64 : jamais exécuté.** Le binaire est compilé et contrôlé, son comportement ne l'est pas.

## Sécurité

| Contrôle | Résultat |
|---|---|
| `govulncheck -mode binary` sur les deux binaires | Aucune vulnérabilité connue au 2026-12-29 |
| Licences des composants compilés | Présentes pour chacun, jointes à l'archive |
| Droits du service, fichiers d'état privés, secrets absents du journal et du diagnostic | Vérifiés dans la VM, voir « Livrables » |
| Aucun port TCP en écoute, aucune commande acceptée de l'API | Vérifiés dans la VM et par les tests de P13 |
| Refus sonde → sonde et API → sonde | Vérifiés en P14 dans un tailnet de test |
| Confidentialité entre clients | L'API associe la sonde authentifiée à son client. À valider dans le projet de l'API |

## Dimensionnement pour 1 000 sondes

| Situation | Volume |
|---|---|
| Régime normal | 1 000 lots toutes les 5 min, soit 3,3 requêtes par seconde, réparties par un décalage propre à chaque sonde |
| Inventaire complet | Une fois par jour et par sonde, à un instant propre à chacune |
| Reprise après une panne de l'API | Les essais s'espacent jusqu'à une heure environ : les sondes reviennent sur cette durée, pas toutes ensemble. Chacune envoie ensuite un lot par seconde, de 500 événements au plus, jusqu'à vider sa file |

La tenue en charge de l'API se valide dans son propre projet.

## Contrôles ouverts

| Contrôle | Ce qu'il faut |
|---|---|
| 24 h sur Raspberry Pi 4 avec 1 000 appareils, tsnet connecté puis sans tsnet | Un Raspberry Pi 4 |
| Exécution sur un processeur ARM64 réel | Le même |
| Coupure de courant réelle et usure de la carte SD | Le même |
| Capture réelle et transport réel dans le même service | Une clé d'enrôlement de test, et `sudo` ou une VM reliée au tailnet |
| Ubuntu et Raspberry Pi OS : installation, mise à niveau, retour arrière | Deux VM ou machines jetables |
| Identité Tailscale après une mise à niveau | Un nœud de test enrôlé |
| AD Windows, serveur DHCP Windows avec PowerShell 5.1, switch, imprimante et onduleur SNMP réels | Un site de laboratoire |
| Protocoles de P17 émis par de vrais équipements | Une écoute passive sur un LAN autorisé |
| Effet des vérifications actives sur l'EDR | L'équipe sécurité |
| Contrat d'ingestion | L'équipe de l'API, voir [ingestion.md](ingestion.md) |
| Signature de l'archive | L'outillage de publication du MSP |

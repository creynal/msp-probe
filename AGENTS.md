# AGENTS.md — Sonde d’inventaire et de qualité réseau pour MSP

Ce fichier s’applique à tout le dépôt. Il s’adresse à l’agent CLI chargé du développement. Nom de travail du binaire : `probe`. Répondre en français. Écrire les identifiants de code en anglais. Documenter en français le déploiement et les limites observées.

## 1. Mandat et premier démarrage

Construire une sonde autonome pour Debian et Ubuntu 64 bits, notamment sur Raspberry Pi. **Le site de référence possède une simple box Internet et un switch non administrable.** Aucun accès à la box, au DHCP, à un firewall administrable, à un annuaire, à un contrôleur Wi-Fi ou à un service cloud d’inventaire ne doit être nécessaire.

Trois fonctions uniquement :

1. Tenir un inventaire local continu des équipements visibles, avec type, nom, système, constructeur, modèle et provenance des informations.
2. Mesurer la qualité des chemins LAN, inter-VLAN, VPN et Internet vers des cibles désignées. Prévoir un test de débit facultatif et plafonné.
3. Interroger en lecture seule des équipements SNMP explicitement configurés, en option.

Persister localement dans SQLite. Transmettre périodiquement les résultats à une API privée MSP via Tailscale. La sonde reste utile hors ligne. **Les mises à jour sont exclusivement assurées par le RMM.**

Au début de chaque session :

- Lire le présent fichier, les instructions plus locales applicables, le README, `docs/progress.md` et les décisions déjà consignées, s’ils existent. Examiner les fichiers et l’état Git avant modification. Préserver les travaux de l’utilisateur.
- Sur dépôt vide, commencer par **P00**. Si la consigne est simplement de démarrer, terminer P00 et présenter le bilan. Si plusieurs phases sont demandées, les enchaîner en validant chacune séparément. Reprendre à la première phase demandée qui reste incomplète.
- Pour chaque phase, annoncer le résultat vérifiable, écrire un test qui expose le besoin, implémenter le minimum, exécuter les contrôles, puis relire le diff. Fractionner davantage si nécessaire. Éviter les refontes transversales.
- Tenir `docs/progress.md` à jour avec phase, statut, plateforme, commandes réellement exécutées, résultats chiffrés utiles, tests manquants, blocages et prochaine action. Aucun secret ni donnée client. Statuts : `à faire`, `en cours`, `à vérifier sur Linux`, `bloquée`, `validée`.
- Une compilation croisée ne valide ni le démarrage ni le comportement réseau. Ne jamais présenter comme réussi un test ignoré, simulé à la place du test réel requis ou non exécuté. Si un environnement manque, poursuivre les travaux indépendants autorisés et conserver le contrôle manquant ouvert.
- Terminer chaque lot par un bilan court avec fichiers modifiés, preuves de test, limites et prochaine phase. Ne pas pousser, publier, déployer ou modifier un réseau de production sans consigne explicite.

### Hors périmètre

Aucune interface Web locale, aucun serveur d’administration, aucun shell distant, aucune commande remontée par l’API, aucun auto-update, aucune installation d’agent sur les postes inventoriés. Ne pas développer ici le portail, l’API de production ou PostgreSQL. Fournir un contrat d’ingestion et un faux serveur de test. L’enrichissement Intune, Huntress ou Acronis relève du MSP central et reste indépendant.

## 2. Plateformes et outils

| Environnement | Travaux à effectuer |
|---|---|
| Mac Apple Silicon ou Intel | Développement Go, tests unitaires, relecture de traces synthétiques, SQLite, faux services, tests de concurrence, compilation croisée |
| VM Linux ARM64 sur Mac, par exemple Lima ou UTM, ou serveur Linux dédié | Capture Linux, permissions, systemd, interfaces virtuelles, tests de bout en bout en réseau isolé |
| Linux AMD64 et ARM64 natifs | Exécution des deux livrables, installation, service et tests de non-régression |
| Raspberry Pi 4 sous Linux 64 bits | Consommation, endurance, reprise après coupure et usure liée aux écritures |

Utiliser d’abord le Mac. Vérifier `uname -sm`, `command -v go`, `go version`, `go env GOOS GOARCH CGO_ENABLED` et l’outillage C pour les tests de concurrence. Si Go manque, proposer l’installateur officiel ou `brew install go` si Homebrew est disponible. Ne pas modifier une VM existante, la configuration réseau du Mac, les droits système ou les outils globaux sans autorisation. Un serveur Linux de laboratoire peut remplacer la VM.

Une VM en NAT ne reproduit pas les broadcasts du LAN physique. Pour les tests automatisés, préférer des espaces réseau Linux isolés et des paires virtuelles sur un pont sans sortie. Réserver la validation physique à un LAN de laboratoire autorisé. Ni le mode réseau de Docker sur Mac ni un test sur loopback ne prouvent la visibilité réelle d’un segment Ethernet.

### Pile technique

- Un module Go, version stable compatible avec les dépendances, version minimale inscrite dans `go.mod` et version de construction consignée. Versionner `go.sum`. Vérifier licences et versions avant chaque ajout. Employer la bibliothèque standard en priorité.
- Un seul exécutable autonome par cible, `linux/amd64` et `linux/arm64`, `CGO_ENABLED=0` en production. Pas de dépendance à Docker, Python, libpcap, Nmap, fping, sqlite3 en ligne de commande ou à un démon Tailscale local. Les fichiers de configuration et d’état restent externes.
- SQLite via `modernc.org/sqlite`, TOML strict, `tailscale.com/tsnet`, GoSNMP et client LDAP Go pour les modules facultatifs. Vérifier la compilation des deux cibles à chaque ajout. Dès qu’un laboratoire est disponible, mesurer le coût de tsnet sur une branche de test courte sans attendre P14.
- Isoler la capture AF_PACKET et les particularités système dans des fichiers `*_linux.go`. Fournir un adaptateur `//go:build !linux` explicite pour les commandes indisponibles. Le même décodeur doit accepter des trames en mémoire sur Mac. Ne pas construire une sonde de production macOS.
- Ne pas appeler d’outils externes pour collecter les données. Le script de validation et l’installation systemd peuvent utiliser les outils de l’OS. Aucune dépendance d’exécution au RMM pour collecter ou synchroniser.

### Commandes de référence

Après P00, depuis la racine du dépôt, automatiser les contrôles ci-dessous dans `make check` et `make build-linux` ou leurs équivalents documentés. Les tests ordinaires utilisent des données synthétiques, des bases temporaires et des serveurs de boucle locale. Ne pas lancer le moteur réel pendant les tests unitaires.

```sh
go mod verify
go vet ./...
go test -count=1 ./...
CGO_ENABLED=1 go test -race -count=1 ./...
mkdir -p dist
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o dist/probe-linux-amd64 ./cmd/probe
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o dist/probe-linux-arm64 ./cmd/probe
file dist/probe-linux-amd64 dist/probe-linux-arm64
```

Vérifier également le formatage `gofmt` des fichiers du projet, la cohérence `go.mod` / `go.sum` et les tests directement liés au changement. Sur Linux, ajouter `CGO_ENABLED=0 go test -count=1 ./...` et `go vet` pour le code Linux. Les tests `-race` sont natifs avec CGO activé, séparés des binaires livrés. Les tests d’intégration doivent exiger un choix explicite du laboratoire et refuser tout repli sur le LAN réel. Ne pas exécuter tout l’agent CLI en root.

## 3. Architecture d’exécution

Commencer avec des paquets simples. Créer chaque répertoire lorsqu’il devient utile.

| Emplacement proposé | Responsabilité |
|---|---|
| `cmd/probe` | CLI, assemblage des dépendances, cycle de vie |
| `internal/config` | Validation TOML, valeurs par défaut, références aux secrets |
| `internal/capture` et `internal/decode` | Entrées Linux et synthétiques, décodage portable |
| `internal/inventory` | Identités, historique, présence, règles de classification |
| `internal/collect` | Sources DNS, DHCP administré, LDAPS, réseau, SNMP facultatives |
| `internal/measure` | Ordonnancement, qualité des liens et débit |
| `internal/store` | SQLite, migrations, rétention, file d’envoi |
| `internal/syncer` | Contrat HTTPS, transport tsnet, reprise |
| `internal/service` | Installation et intégration systemd |
| `testdata`, `docs` | Scénarios synthétiques, contrat, progression et exploitation |

Flux : sources → observations normalisées → rapprochement et classification → transaction SQLite avec file d’envoi → lots HTTPS. Les mesures de liens et SNMP suivent le même chemin de persistance. Injecter horloge, transport et sources aux frontières nécessaires aux tests. Éviter un framework de plug-ins.

- Utiliser des files bornées, des délais d’attente, `context.Context` et un nombre limité de tâches concurrentes. Aucune goroutine permanente par appareil. Un collecteur indisponible ne doit pas bloquer les autres.
- Grouper les actualisations répétées, compter les pertes et signaler toute saturation. Ne pas masquer les dégradations. Au SIGTERM, arrêter les acquisitions, finaliser les écritures et fermer proprement SQLite et tsnet dans un délai borné.
- Garder une seule instance d’écriture par répertoire d’état. Les commandes de consultation ouvrent la base en lecture seule. La sonde reste opérationnelle pendant une panne de l’API, du DNS externe ou de Tailscale.

## 4. Inventaire en continu

### Couverture par site

| Contexte | Comportement attendu |
|---|---|
| Box seule, pas de compte | Exploiter les annonces visibles, le voisinage local et le DNS disponible. Autoriser des vérifications limitées selon la configuration. Aucune tentative d’administration de la box. |
| AD sans firewall administrable | Ajouter les attributs des objets ordinateurs par LDAPS. Conserver la détection locale comme source de présence. |
| Réseau administré sans AD | Exploiter si autorisés les baux, tables de voisins, ports, VLAN et associations Wi-Fi. Préserver les valeurs inconnues. |
| Réseau administré avec AD | Fusionner les observations sans doublonner les appareils et sans écraser une information plus fiable ou récente. |
| Plusieurs VLAN ou Wi-Fi isolé | Déclarer les segments couverts, partiellement couverts ou invisibles. Ne pas annoncer une couverture globale sur la seule foi d’une route IP. |

Viser une sonde par site. Un port d’accès ne donne généralement accès qu’aux broadcasts de son VLAN. Si nécessaire, utiliser des interfaces VLAN préparées par l’administrateur ou plusieurs sondes. La sonde ne crée ni trunk, ni pont, ni route. Un trunk ne transforme pas le port en port miroir. Un renouvellement DHCP unicast, un poste silencieux à IP fixe ou un mobile isolé peuvent rester invisibles. Signaler ces limites dans `diagnostics`.

### Collecte

- Écouter en continu sur les seules interfaces locales autorisées. Exclure par défaut les interfaces de tunnel, de conteneur et de boucle locale. Appliquer des filtres BPF, limiter la taille capturée et décoder seulement les informations nécessaires. Ne conserver ni paquets bruts ni contenus applicatifs.
- Priorité à ARP, DHCPv4 visible, mDNS/DNS-SD et NDP IPv6 passif. Ajouter ensuite LLMNR, annonces NetBIOS, SSDP et LLDP en réception. LLDP vu localement renseigne en premier lieu le voisin direct. Ne jamais répondre à la place d’un autre équipement.
- Pour DHCP, exploiter si présentes les options de nom, FQDN, classe fournisseur et paramètres demandés. Une combinaison d’options suggère une famille d’OS. Elle ne suffit pas à attribuer une version Windows. Distinguer une offre de bail d’une attribution et d’une présence effective.
- Distinguer la découverte de parc de la surveillance de quelques liens. Pas de balayage ICMP permanent du parc. Prévoir une vérification bornée, explicitement activée sur les segments administrés et des contrôles ponctuels des appareils connus. Prévoir aussi le mode strictement passif pour l’inventaire. Les tests de liens restent configurés séparément.
- Définir les interfaces, segments, exclusions, cibles et budgets localement. Vérifier les destinations avant toute émission. Aucun balayage de ports, aucune recherche de vulnérabilités, aucune tentative d’identifiants, aucune technique d’évitement des EDR. Valider l’impact avec l’équipe sécurité en laboratoire.
- Ne pas faire confiance aux noms, URL ou chemins contenus dans une annonce. Ne jamais suivre automatiquement une URL SSDP, une redirection, un renvoi LDAP ou une cible arbitraire proposée par le réseau. Les requêtes d’identification en lecture seule, par exemple IPP, sont limitées aux services déclarés et autorisés localement.
- Pour Windows avec pare-feu, utiliser les observations LAN et, si disponibles, DNS, AD ou rapprochement central. Aucun accès administratif aux postes requis. Si aucun signal fiable n’existe, retourner `unknown`.

### Identité et classification

- Identité interne UUID stable, séparée des interfaces, adresses et identifiants externes. Conserver le contexte site, segment et fenêtre de validité. Une IP seule, un nom seul ou une MAC seule ne suffisent pas à fusionner durablement deux appareils. Prévoir plusieurs interfaces par appareil.
- Pour chaque attribut, conserver valeur, source, heure d’observation UTC, niveau de confiance et règle explicable. Séparer `first_seen`, `last_seen` sur le LAN, dernière interrogation et dernière mise à jour documentaire. Un bail non expiré, une entrée AD ou une ancienne table ARP ne prouvent pas la présence instantanée.
- États explicites : observé récemment, anciennement observé, connu uniquement par une source externe, indéterminé. Les seuils de fraîcheur sont configurables. Une panne de collecte ne doit pas produire une disparition massive. Créer localement l’événement « nouvel appareil » dès la première observation valide et le transmettre au prochain envoi.
- Types minimaux : poste fixe ou portable, serveur physique ou virtuel, hyperviseur, switch, routeur, firewall, point d’accès, imprimante ou multifonction, NAS/SAN, téléphone IP, standard, smartphone, tablette, caméra/NVR, onduleur/PDU, IoT, inconnu. Séparer type, rôle, constructeur, modèle, OS et version.
- Utiliser des règles déterministes versionnées. Privilégier un modèle explicitement annoncé ou une source de gestion vérifiée. Une annonce IPP atteste d’un service d’impression qui peut aussi être partagé par un serveur. Un préfixe MAC peut identifier le fabricant de la carte réseau. Ne déduire ni le châssis ni l’OS à partir de ce seul indice. Ignorer l’attribution constructeur par préfixe pour les MAC locales ou privées. Si une table de constructeurs est embarquée, documenter sa provenance, sa licence et sa date.
- Conserver les conflits significatifs et éviter les fusions incertaines. Tester spécifiquement le recyclage d’une IP, la rotation d’une MAC privée, un nom dupliqué, une station d’accueil et la présence du même adressage privé chez plusieurs clients.

## 5. Collecteurs facultatifs et mesures

Tous les modules facultatifs sont désactivés tant qu’ils ne sont pas configurés. Chaque module a ses propres délais, limites et diagnostics. Distinguer « désactivé », « inaccessible », « accès refusé », « partiellement disponible » et « sain ». Une erreur d’authentification suspend les nouvelles tentatives répétitives et signale le défaut.

- **AD** : LDAPS avec validation du nom et de la chaîne de certificats, autorité interne configurable, compte dédié en lecture seule. Recherche paginée limitée aux ordinateurs et aux attributs nécessaires, notamment `objectGUID`, `dNSHostName`, `operatingSystem` et `operatingSystemVersion`. Ne pas importer les utilisateurs. Ne pas utiliser `lastLogonTimestamp` comme indicateur de présence.
- **DHCP et réseau** : distinguer écoute des échanges et lecture administrative des baux. Prévoir des adaptateurs facultatifs pour DHCP Windows, firewall ou contrôleur quand l’interface et le matériel sont connus. Commencer par un jeu de données synthétiques commun. Ne pas inventer d’API constructeur, présumer un accès à la box ou demander un compte administrateur de domaine.
- **SNMP** : cibles configurées, droits de lecture uniquement, SNMPv3 `authPriv` de préférence. SNMPv2c uniquement sur activation explicite par cible pour le matériel ancien. Aucun SET, aucune recherche de communauté. Plafonner le temps, le volume et le nombre d’objets par collecte. Commencer par identité, modèle, disponibilité et compteurs d’interfaces. Puis tables de voisins IP/MAC, MAC/port/VLAN et LLDP. Ajouter les profils imprimante et onduleur séparément si les objets sont disponibles. Traiter les redémarrages et remises à zéro de compteurs.
- **Liens** : pour chaque cible, configurer le chemin attendu et le protocole. Valeurs initiales à ajuster : un contrôle ICMP toutes les 30 s par cible désignée, DNS et HTTPS toutes les 60 s si configurés. Choisir la source locale appropriée. Les tests Internet, VPN client et inter-VLAN passent par le réseau de l’hôte, indépendamment du transport tsnet de l’API. Ne jamais utiliser une autre sonde comme serveur.
- **Agrégats sur 5 min** : nombre prévu, émis, reçu, expiré et non réalisé. Calculer pertes ICMP sur les émissions effectives, minimum, médiane, p95 et maximum des RTT réussis, variation moyenne absolue entre RTT successifs valides. Documenter les conventions. Zéro réponse donne des RTT absents. Aucune émission donne une perte inconnue. Distinguer ICMP filtré, échec applicatif et panne de collecte sans conclure à une coupure globale sur une seule cible.
- **Débit facultatif** : désactivé par défaut. Téléchargement HTTPS ponctuel ou planifié depuis une cible maîtrisée distincte de l’ingestion. Limites de durée, d’octets, de fréquence et de concurrence. Lecture en flux sans stockage. Mesurer `octets reçus × 8 / durée en secondes / 1 000 000` en Mbit/s. Consigner cache, erreur ou interruption éventuelle. Afficher « débit applicatif observé » sans prétendre mesurer la capacité maximale.

## 6. Persistance, transmission et sécurité

### SQLite

- Tables logiques minimales : `devices`, `device_identifiers`, `observations`, `link_metrics`, `snmp_metrics` et `outbox`. Ajouter seulement les tables nécessaires aux migrations, à la santé ou aux relations. Prévoir index ciblés, clés étrangères, migrations transactionnelles et sauvegarde cohérente avant migration incompatible.
- Regrouper les écritures pour limiter l’usure des cartes SD. Utiliser un écrivain, WAL avec checkpoints maîtrisés, temporisation des verrous et lectures courtes. Tester arrêt brutal et restauration. Ne jamais copier uniquement le fichier principal à chaud si le WAL contient des écritures.
- Enregistrer la modification métier et l’événement sortant dans la même transaction. Ne pas écrire une observation identique pour chaque paquet. Actualiser les horodatages par lots. Conserver l’inventaire courant et viser sept jours d’historique local.
- Budget initial de 500 Mo pour les données locales gérées, fichiers auxiliaires compris. Prévoir un seuil préventif et une réserve. Purger d’abord les données acquittées expirées, puis compacter les mesures anciennes. Préserver les événements d’identité non acquittés en priorité. Si la limite devient incompatible avec la rétention, réduire la collecte, compter et signaler les pertes, puis préparer une réconciliation. Aucun effacement silencieux. L’historique durable relève du MSP.

### Contrat de synchronisation

- Décrire dans `docs/ingestion.md` un contrat versionné proposé, avec exemples JSON fictifs. Lots HTTPS compressés toutes les 5 min, changements seuls, état de santé et inventaire complet paginé quotidien. Taille des lots et des réponses bornée. Échelonner les envois entre sondes pour éviter les pointes côté MSP.
- Un événement conserve le même identifiant lors de toute retransmission. Inclure version de schéma, identité de sonde, séquence, horodatage UTC, type et contenu minimal. Définir les règles de réception dans le désordre, d’acquittement partiel et de déduplication. L’API associe la sonde authentifiée au client et au site. Ne jamais faire confiance à un identifiant client libre dans la charge utile.
- Livraison au moins une fois. Purger uniquement les événements explicitement acquittés en fonctionnement normal. Reprendre après redémarrage avec temporisation exponentielle plafonnée. Respecter les limitations de débit. Isoler les événements invalides sans bloquer toute la file. Un inventaire incomplet n’autorise aucune suppression centrale.
- Une réponse d’API peut uniquement acquitter ou signaler une erreur prévue. Rejeter les réponses incohérentes, commandes, URL, mises à jour et changements de configuration. Ne pas suivre les redirections. Aucun envoi direct par Internet en cas d’échec tsnet.

### Isolation

- Tailnet spécifique au MSP. Utiliser `tsnet` embarqué pour les connexions sortantes d’ingestion uniquement. Conserver une identité persistante propre à la sonde, jamais clonée dans une image. Clé d’enrôlement à usage unique, retirée après succès. Aucun port applicatif en écoute, aucune route annoncée, aucun exit node, serveur SSH, Serve ou Funnel. Distinguer les sockets de transport Tailscale et d’écoute passive d’un service accessible à distance.
- Politique minimale Tailscale Grants : `tag:probe` peut initier uniquement TCP 443 vers `tag:ingest`. Retirer toute règle générale permissive. Refuser les nouvelles connexions sonde → sonde et API → sonde. Les réponses HTTPS sont autorisées dans la session initiée par la sonde. Ajouter des tests de politique et une validation avec deux sondes de laboratoire. Ne jamais appliquer automatiquement une politique à un tailnet de production.
- HTTPS avec validation stricte et authentification applicative révocable par sonde. Préférer un certificat client individuel si l’API le prend en charge. L’API d’ingestion reste privée. Les règles Tailscale ne protègent pas le LAN physique. Limiter aussi les droits du compte système et les destinations locales autorisées.
- Exécuter sous un compte dédié non root. Limiter `CAP_NET_RAW` au besoin réel de capture Linux. Éviter `CAP_NET_ADMIN` pour le service. Tester `NoNewPrivileges`, protection du système de fichiers et restrictions d’écriture avec systemd. En cas de privilège manquant, signaler la collecte indisponible sans s’élever automatiquement.
- Référencer les secrets depuis TOML sans les y inscrire. Utiliser les credentials systemd ou des fichiers réservés au compte de service. Répertoire d’état privé, fichiers sensibles en mode 0600. Ni secrets, ni corps de paquets, ni données personnelles superflues dans les journaux, tests, exports ou dépôts. Ne jamais désactiver la validation TLS.

## 7. CLI et exploitation RMM

Commandes à livrer progressivement :

| Commande | Effet attendu |
|---|---|
| `probe version` | Version, révision, OS et architecture, sans accès réseau |
| `probe check-config --config <fichier>` | Valider strictement la configuration sans accès réseau |
| `probe install --config <fichier>` | Sous Linux, préparer compte, chemins et unité systemd de manière idempotente |
| `probe run --config <fichier>` | Service au premier plan, arrêt propre |
| `probe status` | Santé, couverture, ancienneté des données, dernière synchronisation, taille de file |
| `probe inventory --json` | Inventaire local en lecture seule avec provenance et confiance |
| `probe diagnostics` | Collecteurs, limites de visibilité, permissions et compteurs, sans secrets |

Conventions proposées : `/etc/probe/config.toml`, `/var/lib/probe/` pour SQLite et l’état tsnet séparé, `/usr/local/bin/probe`, unité `probe.service`, journaux via journald. Documenter des codes de sortie stables utilisables par le RMM. Les consultations ne démarrent aucune capture et ne modifient pas les données.

Créer un exemple minimal « box seule » et un exemple administré sans secret réel. Valider le fichier avant toute émission réseau. Rejeter les valeurs invalides. L’absence de configuration facultative est normale. Un mode local explicite permet le fonctionnement sans enrôlement. Un échec de synchronisation configurée doit être visible, sans bascule silencieuse vers un autre transport.

Le RMM dépose et vérifie le livrable adapté à l’architecture, arrête le service, sauvegarde les données avant migration, remplace le binaire atomiquement, redémarre et contrôle la santé. Préserver configuration, UUID, certificats et identité tsnet. Documenter le retour à la version précédente et la restauration de la base si nécessaire. Livrer sommes de contrôle et procédure de signature avec l’outillage de publication du MSP. Ne jamais intégrer de clé de signature au dépôt. Aucun téléchargement de mise à jour par la sonde.


## 8. Plan de développement et critères de passage

Chaque ligne est un lot court avec un résultat observable. Les contrôles communs de la section 2 s’ajoutent aux tests ci-dessous. Dès P06, rejouer le scénario box à chaque phase. Développer sur Mac les parties portables. Pour les lots Linux, utiliser les mêmes scénarios dans un environnement isolé. Un test marqué « réel » exige une exécution sur la plateforme indiquée. Ne pas retarder la première démonstration « box seule » pour une intégration facultative.

| Phase | Livrable limité | Tests exigés pour valider |
|---|---|---|
| P00 | Initialisation Go, CLI `version` et aide, contrôles et journal de progression | Deux commandes hors ligne, option inconnue refusée, contrôles communs et deux ELF de bonne architecture |
| P01 | TOML strict, `check-config` et exemple box | Configuration minimale acceptée sans AD, SNMP ni API. Clé inconnue, plage interdite et durée invalide refusées. Aucune émission |
| P02 | SQLite, migrations et état de sonde | Création, réouverture, UUID stable, migration rejouée, transaction annulée sans effet partiel |
| P03 | Observations, rapprochement, `inventory --json` | IP réattribuée, MAC privée, double interface, doublons et conflits. Résultat identique après redémarrage |
| P04 | Décodeurs ARP et DHCP en mémoire | Trames synthétiques valides, tronquées, options absentes, appareil à IP fixe. Aucun faux bail confirmé |
| P05 | mDNS/DNS-SD et NDP passif | Imprimante, partage d’impression, mobile IPv6, noms malformés et limites de taille. Fuzzing court des décodeurs |
| P06 | Classification, fraîcheur et rejeu complet box | Jeu de référence PC, imprimante, téléphone IP, mobile privé, équipement inconnu et appareil silencieux. Comparer au JSON attendu, y compris les inconnues |
| P07 | Capture Linux, filtres et `run` local | Linux réel en laboratoire. Visibilité limitée à l’interface choisie, aucune émission de découverte en passif, permission manquante, arrêt propre |
| P08 | Vérifications locales facultatives et DNS inverse | Simulateur puis Linux isolé. Aucune destination hors périmètre, exclusions et budgets respectés, panne DNS sans blocage |
| P09 | Présence, état de santé et `status` | Un seul événement de nouveauté, horloge simulée, sources périmées, aucune disparition massive après interruption de capture |
| P10 | Calcul des mesures et agrégats | Séries connues, pertes partielles et totales, aucune émission, fenêtre incomplète et changement d’heure |
| P11 | Mesures ICMP, DNS et HTTPS | Linux isolé. Succès, délai dépassé, certificat invalide, chemin VPN simulé et panne d’une cible indépendante des autres |
| P12 | File transactionnelle et contrat d’ingestion | Arrêt avant et après validation, ordre, rejeu, même identifiant et réconciliation d’un instantané fragmenté |
| P13 | Client HTTPS et faux serveur local de test | Réponses partielles, doublons, 401, 429, 5xx, coupure après réception, redirection et réponse excessive. Aucun ordre exécuté |
| P14 | tsnet et enrôlement privé | Tailnet de test réel. Ingestion autorisée, refus sonde → sonde et API → sonde vérifiés, identité après redémarrage, révocation, aucun repli Internet |
| P15 | Installation systemd, diagnostics et RMM | VM Linux jetable. Double installation, compte non root, redémarrage OS, mise à niveau et retour arrière sans perte d’identité |
| P16 | Rétention, saturation et reprise | Quota réduit, panne API de sept jours simulée, WAL, disque presque plein, arrêt brutal puis reprise et réconciliation |
| P17 | LLMNR, NetBIOS, SSDP et LLDP passifs | Rejeu par protocole, entrées malformées, URL malveillante jamais visitée et aucune réponse émise |
| P18 | Enrichissement AD optionnel | Annuaire de test. Pagination, certificat refusé, données anciennes, compte refusé et maintien du scénario box |
| P19 | SNMP identité et interfaces | Agent simulé. v3, v2c explicitement activé, mauvais secret, absence d’objet, compteur remis à zéro, aucune écriture |
| P20 | Tables réseau et profils SNMP | Un sous-lot par famille. VLAN, port montant, table incomplète, imprimante et onduleur simulés. Pas de fusion abusive |
| P21 | Import facultatif de baux et sources administrées | Format synthétique, baux expirés, conflit de sources. Connecteur réel séparé par produit identifié avec contrat documenté |
| P22 | Débit facultatif plafonné | Serveur HTTPS local. Conversion d’unités, flux lent, interruption, limites d’octets et de durée, aucun test par défaut |
| P23 | Qualification des livrables | Exécuter la matrice finale, consigner les écarts, vérifier archive RMM, sommes de contrôle et procédure de retour arrière |

**Jalons.** P06 fournit la première démonstration reproductible sur Mac. P09 fournit l’inventaire réel sur un site simple. P16 couvre le fonctionnement de bout en bout avec synchronisation privée. P17 à P22 se développent indépendamment une fois leurs prérequis disponibles. La recette de base reste obligatoire même si aucun module optionnel n’est activé.

## 9. Recette de diffusion

- Rejouer les quatre combinaisons avec ou sans AD et avec ou sans infrastructure réseau administrable, puis un réseau segmenté. Dans le cas box seule, tester aussi un PC Windows qui bloque ICMP et une imprimante à IP fixe. Vérifier qu’aucune source absente n’est requise. Mesurer séparément la part des appareils visibles détectés, les erreurs de type et les champs inconnus.
- Exécuter réellement sur Linux AMD64 et ARM64. Sur Pi 4, mesurer pendant 24 h avec tsnet connecté, collecte active et jeu représentatif allant jusqu’à 1 000 équipements. Publier version de l’OS, matériel, charge générée, RSS au repos et en pointe, CPU moyen, stockage, écritures et pertes. Comparer une exécution sans tsnet pour isoler son coût.
- Objectifs à vérifier : RSS au repos < 64 Mo, pic en activité < 128 Mo, CPU moyen < 2 % d’un cœur sur Pi 4, données locales ≤ 500 Mo. En cas d’écart, profiler, documenter et proposer un ajustement avant de déclarer l’objectif atteint.
- Dimensionnement central visé : 1 000 sondes. Décrire le volume et les rafales prévisibles avec reprise simultanée. La tenue en charge de l’API se valide dans son propre projet.
- Vérifier les journaux, les droits des fichiers, l’absence d’interface de commande et la confidentialité interclients. Fournir README, exemples TOML, contrat d’ingestion, procédure RMM, preuves des contrôles et liste des limites restantes. Ne pas déclarer la version prête pour production tant que les validations réelles critiques restent ouvertes.

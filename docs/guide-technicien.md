# Guide du technicien

Installer, contrôler et dépanner une sonde sur un site client. Pour le détail : [exploitation.md](exploitation.md) (RMM), [tailnet.md](tailnet.md) (réseau privé), [README](../README.md) (toutes les clés de configuration).

> **Version non prête pour la production.** Sites pilotes seulement. Jamais essayée sur ARM64 ni Raspberry Pi, voir [qualification.md](qualification.md#contrôles-ouverts).

## En bref

La sonde est un petit service Linux, un par site. Elle :

- **écoute** le réseau local et tient l'inventaire des appareils ;
- **mesure**, si vous le configurez, la qualité de quelques liens ;
- **transmet**, si vous le configurez, ses résultats à l'API du MSP par Tailscale.

Elle n'a besoin d'aucun accès à la box, au switch ou aux postes. Elle n'a ni page Web ni accès à distance : tout se fait en ligne de commande sur la machine.

## Avant de partir

- [ ] Une machine **Debian ou Ubuntu 64 bits avec systemd**, allumée en permanence. Essayée sur Debian 13 seulement.
- [ ] Une prise **Ethernet sur le réseau à inventorier**. La sonde ne voit que le VLAN de sa prise.
- [ ] Un accès root (`sudo`), 2 Go de disque libres et une **heure juste** (`timedatectl`).
- [ ] L'archive `probe-<version>.tar.gz`, sa somme et sa signature, vérifiées selon la procédure du MSP.
- [ ] L'accord du client pour l'écoute de son réseau.

Si le site transmet à l'API, prévoir aussi :

- [ ] Le nom complet de l'API, par exemple `ingest.exemple.ts.net`.
- [ ] Le certificat et la clé **propres à cette sonde**, ou son jeton.
- [ ] Une clé Tailscale `tskey-auth-…` à **usage unique**, non éphémère, avec l'étiquette `tag:probe`.
- [ ] Une sortie HTTPS vers Internet. L'UDP est utile mais pas obligatoire.

## Installer

### 1. Choisir le programme

```sh
sha256sum -c probe-1.0.0.tar.gz.sha256
tar -xzf probe-1.0.0.tar.gz && cd probe-1.0.0
sha256sum -c --quiet SHA256SUMS && uname -m
```

| `uname -m` | Programme |
|---|---|
| `x86_64` | `probe-linux-amd64` |
| `aarch64` | `probe-linux-arm64` |

Autre réponse : machine non prise en charge. La suite prend l'exemple de `probe-linux-amd64`.

### 2. Relever l'interface et le réseau

```sh
ip -br addr
```

Exemple : `enp3s0  UP  192.168.1.40/24`. L'interface est `enp3s0`, le réseau `192.168.1.0/24`. Ne pas prendre `lo`, `docker0`, `tailscale0` ni une interface de VPN.

### 3. Écrire la configuration

```sh
cp examples/box-seule.toml site.toml
nano site.toml
./probe-linux-amd64 check-config --config site.toml
```

Le minimum :

```toml
mode = "local"

[inventory]
interfaces = ["enp3s0"]
segments = ["192.168.1.0/24"]
```

`check-config` signale toute erreur de saisie. **Il ne vérifie pas que l'interface existe.** Commencer en mode `local`, même si le site doit transmettre.

### 4. Installer et démarrer

```sh
sudo ./probe-linux-amd64 install --config site.toml
sudo systemctl start probe.service
```

### 5. Contrôler, après 2 minutes

```sh
sudo probe status
sudo probe diagnostics
```

- [ ] La première ligne indique `État : sain`.
- [ ] `écoute enp3s0 : sain`.
- [ ] Le nombre de trames reçues augmente d'une commande à l'autre.
- [ ] La ligne `Appareils` en compte au moins un récent. Le reste apparaît au fil des heures.

`partiellement couvert, appareils muets invisibles` est **normal** en écoute seule.

## Activer la transmission

1. Déposer les identifiants de la sonde. Ne jamais les envoyer par messagerie ni les mettre dans un ticket.

   ```sh
   sudo install -m 0600 client.key /etc/probe/client.key
   sudo install -m 0644 client.pem /etc/probe/client.pem
   ```

2. Dans `site.toml`, remplacer `mode = "local"` par `mode = "sync"` et ajouter à la fin :

   ```toml
   [sync]
   host = "ingest.exemple.ts.net"
   client_cert = "/etc/probe/client.pem"
   client_key = "/etc/probe/client.key"
   ```

   Avec un jeton : `token_file = "/etc/probe/token"` à la place des deux dernières lignes.

3. Installer cette configuration, qui corrige aussi les droits des fichiers :

   ```sh
   probe check-config --config site.toml && sudo probe install --config site.toml
   ```

4. Déposer la clé Tailscale : lancer la commande, coller la clé, `Entrée`, puis `Ctrl+D`. Elle ne reste ainsi pas dans l'historique.

   ```sh
   sudo install -o probe -g probe -m 0600 /dev/stdin /var/lib/probe/enroll.key
   ```

5. Redémarrer, puis contrôler après 5 à 10 minutes :

   ```sh
   sudo systemctl restart probe.service
   sudo probe status
   ```

   La dernière ligne doit indiquer `Synchronisation : dernier envoi réussi il y a …`. La clé est supprimée du disque après l'enrôlement.

6. Effacer les copies des secrets laissées sur la machine et sur votre poste.

## Mesurer des liens

Ajouter un bloc par cible dans `site.toml`. Autres exemples : [liens.toml](../examples/liens.toml).

```toml
[[links]]
name = "box"
path = "lan"
protocol = "icmp"
target = "192.168.1.1"
```

`path` vaut `lan`, `inter_vlan`, `vpn` ou `internet`. Ne viser que des cibles du client ou du MSP, ou autorisées. Le [test de débit](../examples/debit.toml) occupe le lien du client : l'activer seulement avec son accord.

## Gestes courants

| Besoin | Commande |
|---|---|
| État de la sonde | `sudo probe status` |
| Droits, interfaces, compteurs | `sudo probe diagnostics` |
| Inventaire complet | `sudo probe inventory --json` |
| Journal | `sudo journalctl -u probe.service -n 50` |
| Arrêter, démarrer | `sudo systemctl stop probe.service`, puis `start` |
| Version | `probe version` |

**Changer la configuration** : modifier `site.toml`, puis :

```sh
probe check-config --config site.toml && sudo probe install --config site.toml && sudo systemctl restart probe.service
```

**Liste lisible des appareils**, si `jq` est présent :

```sh
sudo probe inventory --json | jq -r '.devices[] | [.state, .type, .attributes.name.value // "?", .addresses[0].ip // "?"] | @tsv'
```

| État d'un appareil | Sens |
|---|---|
| `recent` | Vu il y a moins de 15 min |
| `stale` | Vu avant, absent depuis |
| `external` | Connu par une autre source (DHCP, AD, SNMP), pas forcément présent |
| `undetermined` | La sonde n'a pas assez écouté pour conclure |

`unknown` est une réponse normale : la sonde ne devine pas.

## Mettre à niveau et revenir en arrière

Par le RMM d'ordinaire. À la main, depuis le dossier de la nouvelle archive :

```sh
sudo deploy/probe-rmm.sh upgrade ./probe-linux-amd64 <somme lue dans SHA256SUMS>
sudo deploy/probe-rmm.sh rollback     # seulement en cas de problème
```

| Code (`echo $?`) | Que faire |
|---|---|
| 0 | Contrôler `probe status` |
| 1 | L'ancienne version tourne de nouveau. Transmettre le message affiché |
| 2 | Rien n'a changé. Corriger la cause affichée |
| 3 | **Ne rien supprimer**, escalader avec le message, qui indique la sauvegarde |

Un retour arrière peut retirer de l'inventaire ce qui a été recueilli depuis la mise à niveau.

## Dépanner

Toujours commencer par `sudo probe status` : les problèmes sont listés sous `État : dégradé`.

### Service

| Message | Que faire |
|---|---|
| `le service n'a encore rien enregistré` | `systemctl start probe.service`, puis lire le journal |
| `service arrêté depuis …` | Le redémarrer |
| `service sans signe de vie depuis …` | Lire le journal, puis redémarrer |
| `horloge incohérente` | Corriger l'heure de la machine |
| Le service s'arrête aussitôt, code 3 | Configuration refusée : `sudo probe check-config --config /etc/probe/config.toml` |
| `espace disque presque épuisé` | Libérer de la place **hors de** `/var/lib/probe` |

### Écoute et inventaire

| Constat | Que faire |
|---|---|
| `interface … : introuvable` | Corriger le nom avec `ip -br addr` |
| `interface … : coupée`, ou `écoute … : inaccessible` | Vérifier le câble et le port du switch |
| `aucune trame reçue depuis …` | Câble, mauvais VLAN, ou mauvaise interface |
| `invisible, aucun appareil vu récemment` | Le réseau déclaré n'est pas celui de la prise |
| Il manque des appareils | Autre VLAN, Wi-Fi isolé, ou appareil muet à adresse fixe. Attendre 24 h, puis voir la découverte ARP dans [verifications.toml](../examples/verifications.toml), **avec l'accord de l'équipe sécurité** |
| Un téléphone apparaît plusieurs fois | Normal : il change d'adresse MAC pour protéger sa vie privée |

### Transmission

| Message | Que faire |
|---|---|
| `sonde non enrôlée` | Déposer une clé Tailscale (étape 4) |
| `clé d'enrôlement refusée` ou `enrôlement sans réponse` | Clé expirée ou déjà utilisée, ou Internet bloqué. En créer une nouvelle |
| `sonde en attente d'approbation` | L'approuver dans la console Tailscale |
| `identité Tailscale révoquée ou expirée` | Demander si c'est voulu. Sinon, nouvelle clé |
| `API injoignable`, `réseau privé injoignable` | Vérifier la sortie Internet et `sync.host`, puis demander si l'API est en panne |
| `certificat de l'API refusé` | Heure de la machine, puis escalader. **Ne jamais contourner** |
| `authentification refusée`, `certificat de la sonde refusé`, `identifiants inutilisables` | Identifiant expiré, révoqué, ou droits de fichier incorrects. Relancer `probe install`, sinon en demander un nouveau |

Rien n'est perdu pendant une panne : les résultats attendent sur la sonde. Elle réessaie seule, au plus tard après une heure environ, ou dans les 5 min après un redémarrage.

### Liens

| Affichage | Sens |
|---|---|
| `bon` | La cible répond |
| `réponses partielles` | Des réponses manquent : lien chargé ou instable |
| `aucune réponse` | Cible éteinte **ou ping filtré** : essayer une autre cible avant de conclure à une coupure |
| `en échec` | La cible répond par une erreur, dont la cause est affichée |
| `non mesuré` | Problème sur la sonde, pas sur le lien |

## Escalader

Joindre au ticket :

```sh
probe version
sudo probe status
sudo probe diagnostics
sudo journalctl -u probe.service --since "2 hours ago"
```

Ces sorties ne contiennent ni secret ni nom d'appareil, mais les diagnostics citent les réseaux du site. **Ne pas joindre** `probe inventory`, `/etc/probe` ni `/var/lib/probe` : ils contiennent des données du client ou des secrets.

## À ne jamais faire

- **Cloner ou copier une machine** où la sonde a déjà démarré, ni copier `/var/lib/probe` vers une autre : deux sondes auraient la même identité.
- **Supprimer `/var/lib/probe`** pour « repartir propre » : la sonde perd son identité, son inventaire et ce qu'elle n'a pas encore transmis.
- **Lancer la sonde en root**, élargir ses droits ou ouvrir un port vers elle.
- **Réutiliser** une clé, un certificat ou un jeton d'une autre sonde.

## Retirer une sonde

1. Faire supprimer la machine dans Tailscale et révoquer son certificat ou son jeton côté API.
2. Vérifier que ses données ne sont plus utiles, puis :

```sh
sudo systemctl disable --now probe.service
sudo rm -rf /etc/systemd/system/probe.service /usr/local/bin/probe /etc/probe /var/lib/probe /var/backups/probe
sudo systemctl daemon-reload && sudo userdel probe
```

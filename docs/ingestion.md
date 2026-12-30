# Contrat d'ingestion, version 1

Proposition à relire avec l'équipe qui développe l'API. La sonde initie toutes les requêtes. L'API acquitte ou signale une erreur prévue, et ne commande jamais rien.

Un récepteur de référence et un faux serveur HTTPS, utilisés par les tests, appliquent ces règles : `internal/ingesttest`. Le client est `internal/syncer`.

## Requête

`POST /v1/probe/batches` en HTTPS, `Content-Type: application/json`, `Content-Encoding: gzip`, un lot par requête, port 443. TLS 1.2 au minimum. Uniquement par le réseau privé, voir [tailnet.md](tailnet.md).

- **Fréquence** : toutes les 5 min, avec un décalage propre à chaque sonde. S'il reste des événements, les lots suivants partent à une seconde d'intervalle.
- **Taille** : 500 événements et 1 Mio de données au plus avant compression. Un événement seul plus gros forme son propre lot. L'API devrait accepter 2 Mio décompressés.
- **Authentification** : certificat client propre à la sonde, de préférence, ou `Authorization: Bearer <jeton>` avec un jeton propre à la sonde. Les deux doivent être révocables individuellement. À choisir par l'équipe de l'API.
- **Identité** : l'API déduit la sonde, le client et le site de l'**authentification**. `probe_uuid` sert seulement de contrôle : s'il ne correspond pas, refuser la requête. Aucun champ ne désigne un client ou un site.

| Champ du lot | Sens |
|---|---|
| `schema_version` | `1` |
| `probe_uuid` | UUID permanent de la sonde |
| `stream` | Portée des numéros `seq`, voir « Flux » |
| `sent_at` | Heure d'envoi, UTC |
| `events` | Événements, du plus ancien au plus récent |

| Champ d'un événement | Sens |
|---|---|
| `id` | UUID, identique à chaque retransmission. **Seule clé de déduplication** |
| `seq` | Numéro croissant dans le flux. **Seul critère d'ordre**. Un trou n'est pas une erreur |
| `type` | Voir ci-dessous |
| `at` | Heure de la sonde, UTC. Peut être fausse ou reculer : ne pas s'en servir pour ordonner |
| `data` | Contenu, selon le type |

## Événements

| Type | Contenu | Émis |
|---|---|---|
| `device_changed` | État complet d'un appareil, qui remplace le précédent | À chaque changement |
| `device_new` | Première présence d'un appareil sur le LAN | Une fois par appareil |
| `device_merged` | `device` et `into` étaient le même appareil | À la fusion |
| `link_window` | Mesures d'un lien sur une période, voir [mesures.md](mesures.md) | Toutes les 5 min par lien |
| `snmp_sample` | Lecture d'un équipement SNMP configuré, voir [mesures.md](mesures.md#relevés-snmp) | Toutes les 5 min par équipement, par défaut |
| `throughput` | Test de débit facultatif, voir [mesures.md](mesures.md#débit-applicatif-observé) | Une fois par jour et par cible, par défaut |
| `health` | État de la sonde et de ses collecteurs | Toutes les 5 min et à l'arrêt |
| `snapshot_page` | Page de l'inventaire complet | Une fois par jour |

Une simple confirmation de présence n'est pas un changement. Tant qu'un appareil est `recent`, sa date `last_seen` n'est mise à jour côté API que par un autre changement ou par l'inventaire quotidien. Quand il cesse de l'être, l'événement porte sa dernière date exacte.

Un appareil déjà connu localement à l'activation de la transmission arrive par l'inventaire complet, sans `device_new`.

```json
{
  "schema_version": 1,
  "probe_uuid": "5f0c7f0a-3d56-4c53-9d0b-0d1f2a3b4c5d",
  "stream": "0b7e4a52-8f0e-4d0e-a1f5-6a7b8c9d0e1f",
  "sent_at": "2026-01-02T08:05:03Z",
  "events": [
    {
      "id": "11111111-1111-4111-8111-111111111111",
      "seq": 41,
      "type": "device_changed",
      "at": "2026-01-02T08:04:10Z",
      "data": {
        "uuid": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "type": "printer",
        "state": "recent",
        "first_seen": "2026-01-02T08:04:02Z",
        "last_seen": "2026-01-02T08:04:09Z",
        "documented_at": null,
        "interfaces": [{"mac": "00:11:22:00:00:0b", "private": false, "shared": false}],
        "addresses": [{"ip": "192.168.1.20", "segment": "eth0", "conflict": false}],
        "external_ids": [],
        "attributes": {
          "name": {
            "value": "imprimante",
            "source": "mdns",
            "confidence": "medium",
            "rule": "mdns-host",
            "observed_at": "2026-01-02T08:04:09Z",
            "conflicts": [{"value": "accueil", "source": "dns", "confidence": "low"}]
          },
          "type": {
            "value": "printer",
            "source": "mdns",
            "confidence": "medium",
            "rule": "ipp-queue",
            "observed_at": "2026-01-02T08:04:09Z"
          }
        },
        "roles": [],
        "services": ["_ipp._tcp"],
        "truncated": false
      }
    },
    {
      "id": "22222222-2222-4222-8222-222222222222",
      "seq": 42,
      "type": "device_new",
      "at": "2026-01-02T08:04:02Z",
      "data": {"device": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "first_seen": "2026-01-02T08:04:02Z"}
    },
    {
      "id": "33333333-3333-4333-8333-333333333333",
      "seq": 43,
      "type": "device_merged",
      "at": "2026-01-02T08:04:40Z",
      "data": {"device": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "into": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}
    },
    {
      "id": "44444444-4444-4444-8444-444444444444",
      "seq": 44,
      "type": "link_window",
      "at": "2026-01-02T08:05:02Z",
      "data": {
        "link": "box",
        "path": "lan",
        "protocol": "icmp",
        "target": "192.168.1.1",
        "start": "2026-01-02T08:00:00Z",
        "end": "2026-01-02T08:05:00Z",
        "complete": true,
        "planned": 10,
        "sent": 10,
        "received": 9,
        "expired": 1,
        "failed": 0,
        "not_done": 0,
        "unanswered_ratio": 0.1,
        "rtt": {"min_ns": 410000, "median_ns": 520000, "p95_ns": 1900000, "max_ns": 1900000, "variation_ns": 180000},
        "causes": {"timeout": 1},
        "verdict": "partial"
      }
    },
    {
      "id": "77777777-7777-4777-8777-777777777777",
      "seq": 45,
      "type": "snmp_sample",
      "at": "2026-01-02T08:05:02Z",
      "data": {
        "target": "switch-etage-1",
        "address": "192.168.1.2",
        "mac": "00:11:22:00:00:0c",
        "at": "2026-01-02T08:04:58Z",
        "answered": true,
        "uptime_s": 864000,
        "restarted": false,
        "elapsed_ms": 300020,
        "interfaces": [
          {
            "index": 1,
            "name": "Gi0/1",
            "status": "up",
            "speed_bps": 1000000000,
            "in_octets": 48213377,
            "out_octets": 9120045,
            "in_errors": 0,
            "out_errors": 0,
            "in_discards": 0,
            "out_discards": 12
          }
        ],
        "truncated": false
      }
    },
    {
      "id": "88888888-8888-4888-8888-888888888888",
      "seq": 46,
      "type": "throughput",
      "at": "2026-01-02T08:05:02Z",
      "data": {
        "target": "internet",
        "path": "internet",
        "url": "https://debit.exemple.fr/100Mo.bin",
        "at": "2026-01-02T08:04:41Z",
        "bytes": 50000000,
        "duration_ms": 4310,
        "mbit_s": 92.8,
        "end": "max_bytes",
        "cached": false
      }
    },
    {
      "id": "55555555-5555-4555-8555-555555555555",
      "seq": 47,
      "type": "health",
      "at": "2026-01-02T08:05:02Z",
      "data": {
        "service": {
          "version": "0.1.0",
          "started_at": "2026-01-02T07:00:00Z",
          "heartbeat_at": "2026-01-02T08:05:02Z",
          "stopped_at": null,
          "frames": 12891,
          "rejected": 0,
          "lost": 0
        },
        "collectors": [
          {"name": "capture:eth0", "state": "healthy", "since": "2026-01-02T07:00:00Z", "last_success": "2026-01-02T08:05:01Z"},
          {"name": "link:siege", "state": "unreachable", "cause": "interface", "since": "2026-01-02T08:01:00Z", "last_success": null}
        ],
        "queue": {"pending": 4, "rejected": 0},
        "storage": {
          "level": "high",
          "disk_full": false,
          "used_bytes": 335000000,
          "limit_bytes": 440000000,
          "losses": [{"kind": "precision", "count": 1440, "last_at": "2026-01-02T08:00:02Z"}]
        }
      }
    }
  ]
}
```

### État des collecteurs

- `state` : `healthy`, `partial`, `unreachable`, `denied`, `disabled`, `pending`. `since` date le dernier changement de `state` ou de `cause`.
- `cause` : code stable, absent si le collecteur est sain ou si la cause n'est pas connue. Pour `link:` et `throughput:`, ce sont les causes de [mesures.md](mesures.md#causes).

| `cause` | Sens |
|---|---|
| `permission` | Capacité `CAP_NET_RAW` manquante, ou droit de lecture insuffisant pour le compte |
| `credentials` | Compte, mot de passe, jeton, certificat de la sonde ou clé d'enrôlement refusés |
| `file` | Fichier absent, illisible, trop ouvert ou invalide |
| `interface` | Interface absente, coupée, non Ethernet ou sans adresse dans le segment |
| `timeout`, `refused`, `reset`, `no_route`, `unreachable` | Échec réseau |
| `resolution` | Le serveur DNS ne donne pas de réponse valide |
| `certificate`, `tls` | Certificat du serveur refusé, échec TLS |
| `protocol`, `http_<statut>`, `redirect` | Réponse illisible ou inattendue, statut HTTP, redirection refusée |
| `limit` | Limite de la sonde ou du serveur atteinte : résultat tronqué |
| `not_found` | Élément inconnu du serveur : `base_dn`, API absente du réseau privé |
| `empty`, `incomplete`, `outdated` | Rien d'exploitable, une partie manque, données trop anciennes |
| `not_enrolled`, `approval`, `revoked` | Sonde non enrôlée, en attente d'approbation, identité Tailscale révoquée ou expirée |
| `local` | Autre problème de la sonde ou de sa machine |

**Un code publié ne change jamais de sens, mais de nouveaux codes peuvent apparaître.** Face à un code inconnu, le récepteur se fie à `state`. Le détail lisible n'est pas transmis, car il peut contenir des chemins ou des adresses du site : `probe status` l'affiche sur place.

### Mesures regroupées et stockage

- Un `link_window` qui porte `merged` regroupe ce nombre de périodes successives, faute de place sur la sonde. Compteurs, minimum et maximum sont exacts. `median_ns` est la médiane des médianes, `p95_ns` le plus élevé des p95, et `variation_ns` est absent.
- **Il remplace les périodes du même lien, du même chemin, du même protocole et de la même cible comprises entre `start` et `end`** : certaines ont pu être reçues sans que l'acquittement parvienne à la sonde.
- `storage.losses` compte ce que la sonde a sacrifié depuis son installation : `link_window`, `snmp_sample`, `throughput`, `health`, `device_state` (suivi d'un inventaire complet), `local_measure`, `observation`, `precision`. `level` vaut `normal`, `high` ou `critical`.

### Relevé SNMP

- `snmp_sample` : une lecture d'un équipement configuré. Champs et causes : voir [mesures.md](mesures.md#relevés-snmp). `mac` permet de retrouver l'appareil dans l'inventaire ; elle est absente tant que rien de sûr ne l'identifie.
- Les compteurs sont des **différences** sur `elapsed_ms`, pas des valeurs cumulées. Un compteur absent est inconnu, jamais nul.
- Une interface absente de la liste ne fonctionnait pas au moment du relevé, sauf si `truncated` vaut `true`.
- 256 interfaces au plus par relevé.
- `printer` et `ups` ne sont présents que pour une imprimante ou un onduleur. 32 consommables au plus.

### Test de débit

- `mbit_s` décrit un téléchargement, pas la capacité du lien. **Absent si inconnu, jamais nul** : `cause` dit pourquoi.
- Champs, fins et causes : voir [mesures.md](mesures.md#débit-applicatif-observé).

### État d'un appareil

- `type`, `state`, attributs, confiance et conflits : mêmes sens que dans `probe inventory --json`, voir le [README](../README.md). `unknown` et `undetermined` sont des résultats normaux, à conserver tels quels.
- `addresses` : adresses utilisées dans les 24 h précédant `last_seen` et non reprises par un autre appareil.
- `segment` d'une interface : présent seulement pour une MAC privée.
- `serial_number`, `switch_port`, `vlan` et `neighbor_addresses` (adresses séparées par des virgules) viennent d'équipements lus par SNMP. `neighbor_addresses` est ce qu'un routeur a retenu : ne pas la confondre avec `addresses`, observées sur le LAN.
- `truncated` : une liste dépassait sa limite (16 interfaces ou adresses, 32 services). Le reste est omis.
- Les noms d'instance des services ne sont pas transmis, car ils contiennent souvent un nom de personne. Le nom annoncé par un appareil l'est, et peut aussi en contenir un.
- `services` contient des types DNS-SD (`_ipp._tcp`) et des types d'appareils UPnP (`upnp:InternetGatewayDevice`). Accepter les types et les attributs inconnus : une version suivante de la sonde peut en ajouter.
- Une MAC, une IP ou un nom peut se retrouver chez plusieurs clients : ne jamais rapprocher deux appareils de sondes différentes sur ce seul critère.

### Inventaire complet

```json
{
  "schema_version": 1,
  "probe_uuid": "5f0c7f0a-3d56-4c53-9d0b-0d1f2a3b4c5d",
  "stream": "0b7e4a52-8f0e-4d0e-a1f5-6a7b8c9d0e1f",
  "sent_at": "2026-01-02T08:10:03Z",
  "events": [
    {
      "id": "66666666-6666-4666-8666-666666666666",
      "seq": 48,
      "type": "snapshot_page",
      "at": "2026-01-02T08:10:01Z",
      "data": {
        "snapshot": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        "page": 1,
        "pages": 1,
        "devices": [
          {
            "uuid": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "type": "unknown",
            "state": "undetermined",
            "first_seen": "2026-01-02T08:04:02Z",
            "last_seen": "2026-01-02T08:04:09Z",
            "documented_at": null,
            "interfaces": [{"mac": "02:11:22:00:00:0b", "private": true, "segment": "eth0", "shared": false}],
            "addresses": [],
            "external_ids": [{"kind": "ad_object_guid", "value": "f3b0c442-98fc-4c14-9afb-f4c8996fb924"}],
            "attributes": {},
            "roles": [],
            "services": [],
            "truncated": false
          }
        ]
      }
    }
  ]
}
```

- 100 appareils et environ 128 Kio par page. Les pages d'un même `snapshot` ont des `seq` consécutifs et peuvent arriver dans plusieurs lots.
- **Un inventaire incomplet n'autorise aucune suppression.** Les appareils des pages reçues peuvent être utilisés tout de suite.
- Une fois les pages 1 à `pages` reçues, un appareil absent de toutes et dont le dernier état connu a un `seq` inférieur à celui de la page 1 n'existe plus pour la sonde. Il est conseillé de l'archiver plutôt que de l'effacer.
- La sonde ne prépare pas de nouvel inventaire tant que le précédent n'est pas entièrement acquitté.

## Règles de réception

1. **Déduplication** : un `id` déjà traité est acquitté de nouveau, sans autre effet. Conserver les `id` au moins 30 jours.
2. **Désordre** : pour un appareil, ignorer (mais acquitter) un état dont le `seq` est inférieur ou égal au dernier appliqué, à celui de sa fusion, ou inférieur à la page 1 du dernier inventaire complet. Même principe pour `health`.
3. **Fusion** : `device` disparaît au profit de `into`. Rattacher son historique, car son UUID a pu être déjà enregistré.
4. **Flux** : les `seq` ne se comparent qu'au sein d'un même `stream`. À l'arrivée d'un nouveau flux, considérer tous les états connus comme plus anciens. La sonde change de flux quand sa base a été restaurée d'une sauvegarde, puis envoie un inventaire complet.
5. **Acquittement** : n'acquitter un événement qu'après l'avoir enregistré durablement. La sonde l'efface aussitôt.

## Réponse

`200`, `Content-Type: application/json`, sans compression, avec le résultat par événement :

```json
{
  "schema_version": 1,
  "accepted": ["11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"],
  "rejected": [{"id": "33333333-3333-4333-8333-333333333333", "code": "invalid"}]
}
```

- Un événement non cité reste dans la file et sera renvoyé : l'acquittement partiel est donc permis. La sonde attend alors l'envoi périodique suivant. Une réponse qui ne cite aucun événement est traitée comme une panne.
- `rejected` est définitif : l'événement est isolé sur la sonde, signalé par `probe status` et jamais renvoyé. Codes admis : `invalid`, `unsupported_type`, `too_large`. Pour un problème passager, ne pas citer l'événement.
- La sonde refuse en bloc, sans rien effacer, une réponse qui cite un événement non envoyé ou deux fois le même, ou qui contient un code inconnu, un champ inconnu ou répété. Une réponse ne peut donc transporter ni commande, ni URL, ni configuration.
- Taille maximale : 128 Kio.

Erreurs portant sur toute la requête, sans effacement côté sonde :

| Statut | Sens | Conduite de la sonde |
|---|---|---|
| `400` | Lot illisible, version non prise en charge ou `probe_uuid` différent | Défaut signalé, nouvel essai après une heure |
| `401`, `403` | Authentification refusée ou révoquée | Défaut signalé. Nouvel essai après 6 h, au redémarrage, ou dans les 5 min si les fichiers d'identification changent |
| `409` | Le flux contient des `seq` déjà utilisés par d'autres événements | Nouveau flux, nouvel essai après 30 s, puis inventaire complet |
| `413` | Lot trop gros | Lots deux fois plus petits. Un événement refusé seul est isolé, comme un rejet `too_large`, à raison d'un par essai |
| `429`, `503` | Limitation ou indisponibilité | `Retry-After` respecté, entre 30 s et une heure. Absent : comme ci-dessous |
| Autre, dont toute redirection | Imprévu | Nouvel essai après 30 s, délai doublé à chaque échec jusqu'à une heure |

Chaque délai est allongé au hasard d'un quart au plus, pour que les sondes ne reviennent pas toutes ensemble. Une requête sans réponse complète est abandonnée après une minute. Un certificat client refusé pendant la négociation TLS est traité comme un `401`, ou comme une simple coupure si la connexion se ferme avant que la sonde lise le refus. Un `401` ou un `403` donne donc un diagnostic plus sûr.

L'API devrait répondre `409` si un `seq` déjà traité dans ce flux arrive avec un autre `id`.

## Volumes

Mesurés avec des données synthétiques, plus régulières et donc mieux compressées que des données réelles :

| Contenu | Brut | Compressé |
|---|---|---|
| Lot courant : santé et 10 liens | 5,6 Ko | 0,9 Ko |
| Inventaire complet de 1 000 appareils, 10 pages | 512 Ko | 35 Ko |

Pour 1 000 sondes bien étalées : 3 à 4 requêtes par seconde en moyenne. Après une panne de l'API, chaque sonde vide sa file par lots successifs. Une journée de panne représente environ 3 200 événements par sonde avec 10 liens, soit 7 lots, donc 7 000 requêtes pour 1 000 sondes. L'API peut étaler cette reprise avec `429` et `Retry-After`.

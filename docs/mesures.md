# Mesures de qualité des liens

Conventions des mesures et de leurs agrégats, appliquées par `internal/measure` et enregistrées dans la table `link_metrics`. Les relevés SNMP et les tests de débit sont décrits à la fin.

## Ce qui est mesuré

| Protocole | Mesure | Réponse valide |
|---|---|---|
| `icmp` | Une demande d'écho de 40 octets, IPv4 ou IPv6 | Écho identique venant de la cible |
| `dns` | Une question A en UDP, sans nouvel essai | Réponse sans erreur. Un nom inconnu est un échec |
| `https` | Une requête GET complète : résolution, connexion, TLS, en-têtes. Nouvelle connexion à chaque fois | Statut 200 à 399, certificat valide |

Pour HTTPS, seule la première adresse joignable est utilisée, IPv4 d'abord. En essayer d'autres masquerait une panne.

Chaque cible a son propre calendrier, avec un décalage aléatoire à chaque démarrage pour étaler les envois entre cibles et entre sites. Une mesure en retard de plus de 2 s est abandonnée et comptée `not_done`.

### Causes

| Résultat | Causes |
|---|---|
| `not_done` | `permission`, `interface` (absente ou coupée), `no_route`, `forbidden` (destination interdite), `local` |
| `expired` | `timeout` |
| `failed` | `unreachable` (signalé par un routeur ou par la machine), `refused`, `reset`, `resolution` (nom HTTPS), `certificate`, `tls`, `protocol`, `http_<statut>`, `nxdomain`, `servfail`, `dns_error` |

Une adresse absente du LAN n'est signalée `unreachable` par la machine qu'après environ 3 s. Avec le délai ICMP par défaut de 2 s, elle donne donc `timeout`, comme une cible qui filtre ICMP.

Limites : `resolution` compte comme un échec du lien HTTPS, même si le résolveur de la machine est seul en cause. Une mesure bloquée sans cause, par exemple par un processus figé, est `not_done` sans entrée dans `causes`.

## Fenêtres

- Une fenêtre dure 5 min et commence à un multiple de 5 min en UTC. Le passage à l'heure d'été ou d'hiver n'a donc aucun effet.
- `complete` vaut `false` si la fenêtre est partielle : démarrage, arrêt ou saut d'horloge. `start` et `end` donnent alors la période réellement couverte.
- Une mesure appartient à la fenêtre de son instant prévu, même si la réponse arrive après la fin.
- **Horloge corrigée de plus de 2 s**, ou machine suspendue : la fenêtre en cours s'arrête au dernier instant connu et une autre commence à la nouvelle heure. Après un recul, deux fenêtres peuvent donc couvrir la même heure UTC. En dessous de 2 s, la correction est ignorée.

## Compteurs

| Champ | Sens |
|---|---|
| `planned` | Mesures prévues par le calendrier pendant la période couverte |
| `sent` | Mesures réellement émises : `received + expired + failed` |
| `received` | Réponses valides de la cible |
| `expired` | Émises, sans réponse dans le délai |
| `failed` | Émises, avec un échec explicite : refus, certificat invalide, statut inattendu |
| `not_done` | Prévues mais non émises : problème local ou sonde bloquée. Ne dit rien du lien |
| `causes` | Nombre d'occurrences par cause d'échec ou de non-réalisation |

`unanswered_ratio` = (`sent` − `received`) / `sent`, de 0 à 1. Pour ICMP, c'est le taux de perte. Il porte sur les émissions effectives et reste **absent si rien n'a été émis** : la perte est alors inconnue, pas nulle.

## Temps de réponse

Calculés sur les seules réponses valides, en nanosecondes. `rtt` est **absent sans réponse valide**.

- `median_ns` : valeur centrale, ou moyenne des deux valeurs centrales si leur nombre est pair.
- `p95_ns` : rang le plus proche, ⌈0,95 × n⌉. C'est donc toujours une valeur mesurée. Avec 10 mesures par fenêtre, elle est égale au maximum.
- `variation_ns` : moyenne des écarts absolus entre réponses valides successives, dans l'ordre prévu. Une mesure perdue est sautée. Absente avec moins de deux réponses.

## Verdict

| Valeur | Sens |
|---|---|
| `ok` | Toutes les mesures émises ont reçu une réponse valide |
| `partial` | Une partie seulement |
| `no_answer` | Silence complet : cible arrêtée, chemin coupé **ou ICMP filtré** |
| `failing` | Aucune réponse valide, et au moins un échec explicite |
| `not_measured` | Rien n'a été émis : panne de collecte |

Un verdict ne concerne que sa cible. Aucune coupure générale ne s'en déduit.

## Relevés SNMP

Enregistrés dans la table `snmp_metrics` et transmis en événements `snmp_sample`. Un relevé par lecture, toutes les 5 min par défaut.

| Champ | Sens |
|---|---|
| `answered` | L'équipement a répondu. Sinon `cause` : `timeout`, `refused` (rien n'écoute sur le port), `credentials` (compte refusé), `permission` (droit de lecture insuffisant), `file` (fichier de secret inutilisable), `protocol` (réponse illisible ou erreur), `limit`, `local` |
| `uptime_s` | Durée de marche annoncée. Repart de zéro après 497 jours, sans que ce soit un redémarrage |
| `restarted` | L'équipement, ou son agent SNMP, a redémarré depuis la lecture précédente |
| `elapsed_ms` | Durée couverte par les compteurs, d'après l'horloge de l'équipement. Absente à la première lecture et après un redémarrage |
| `interfaces` | Interfaces en service, et celles qui viennent de changer d'état. Boucle locale exclue |
| `truncated` | Plus de 512 interfaces lues, ou de 256 à transmettre |

**Imprimante** (`printer`, si l'équipement en est une) : `status`, `errors` (par exemple `low_toner`, `no_paper`, `door_open`), `pages_total` depuis la fabrication, et `supplies`. `percent` est ce qui reste, y compris la place libre d'un bac de récupération (`receptacle`). Il est absent si l'imprimante ne sait pas le mesurer.

**Onduleur** (`ups`) : `output` (`mains`, `battery`, `bypass`…), `battery` (`normal`, `low`, `depleted`), et, s'ils sont fournis, `charge_percent`, `load_percent` (première phase), `remaining_min`, `on_battery_s`, `alarms`.

Pendant la suspension qui suit un compte refusé, il n'y a aucun relevé : la disponibilité est inconnue.

**Compteurs d'interface** (`in_octets`, `out_octets`, erreurs et rejets) : quantité gagnée sur `elapsed_ms`. Débit moyen = octets × 8 / durée. Un compteur est **absent** plutôt que faux dans ces cas :

- interface nouvelle, renommée, dont la carte a changé, ou dont l'équipement signale une remise à zéro ;
- compteur qui diminue, sauf un compteur d'octets de 32 bits dont le débordement est certain ;
- compteur d'octets de 32 bits sur une interface assez rapide pour déborder deux fois : à 5 min d'intervalle, au-delà d'environ 114 Mbit/s. Les équipements récents fournissent des compteurs de 64 bits, utilisés d'office.

Après une panne, la première comparaison couvre toute la durée de la panne.

## Débit applicatif observé

Test facultatif, enregistré dans la table `throughput_metrics` et transmis en événement `throughput`. La sonde télécharge un fichier désigné, sans rien conserver, par une seule connexion HTTPS (HTTP/1.1).

`mbit_s` = octets reçus × 8 / durée en secondes / 1 000 000. Les octets sont ceux du contenu, sans les en-têtes HTTP, TLS et TCP. La durée va de la réception des en-têtes au dernier octet. Le démarrage progressif de TCP est donc inclus.

**Ce n'est pas la capacité maximale du lien.** Le résultat dépend aussi du serveur, de la distance, du processeur de la sonde et du trafic du site au même moment.

| Champ | Sens |
|---|---|
| `bytes`, `duration_ms` | Contenu reçu et durée du transfert |
| `mbit_s` | Absent si le débit est inconnu, jamais nul |
| `end` | `content` (fichier entier), `max_bytes` ou `max_duration` (limite atteinte, normal), `interrupted`. Absent si le transfert n'a pas commencé |
| `cause` | Causes des mesures HTTPS, ou celles du tableau suivant |
| `cached` | Un cache intermédiaire dit avoir servi le fichier (`Age`, `X-Cache`, `Cache-Status`, `Cf-Cache-Status`). `false` ne prouve pas l'absence de cache |

| Cause | Sens |
|---|---|
| `interrupted` | Le serveur s'est arrêté avant la fin. `mbit_s` porte sur la partie reçue |
| `stopped` | La sonde s'arrêtait |
| `too_short` | Transfert de moins de 200 ms : choisir un fichier ou `max_megabytes` plus grand |
| `empty` | Aucun contenu |
| `timeout` | Pas d'en-têtes en 10 s, ou aucun contenu avant `max_duration` |
| `http_<statut>` | Tout statut autre que 200 ou 206. Les redirections ne sont pas suivies |

**Limite d'octets** : la sonde demande au serveur une plage (`Range`) de cette taille et cesse de lire au-delà. Si le serveur ignore cette demande, quelques Mo déjà en route peuvent arriver en plus, sans être comptés.

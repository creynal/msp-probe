# Import des baux DHCP Windows

Facultatif. La sonde lit un fichier local et ne se connecte jamais au serveur DHCP : ni compte, ni requête réseau. Produit visé : le rôle DHCP de Windows Server 2012 ou plus récent, IPv4 seulement.

## Mise en place

1. Sur le serveur DHCP, planifier [export-dhcp-windows.ps1](../deploy/export-dhcp-windows.ps1) toutes les heures, avec un compte du groupe « DHCP Users » (lecture seule) :

```powershell
powershell.exe -NoProfile -File export-dhcp-windows.ps1 -Path C:\ProgramData\probe\dhcp-windows.csv -ScopeId 192.168.1.0,192.168.20.0
```

2. Transférer le fichier vers la sonde par le RMM, puis le mettre en place d'un seul coup, en root :

```sh
install -o root -g probe -m 0640 dhcp-windows.csv /etc/probe/.dhcp-windows.new
mv /etc/probe/.dhcp-windows.new /etc/probe/dhcp-windows.csv
```

3. Ajouter la section `[dhcp_windows]`, voir [examples/dhcp-windows.toml](../examples/dhcp-windows.toml). Aucun redémarrage n'est ensuite nécessaire pour un nouvel export.

Sans `-ScopeId`, toutes les étendues sont exportées. Sur un serveur multisite, le préciser évite de déposer sur la sonde les données d'autres sites. Si l'export échoue, l'ancien fichier reste en place et finit par être signalé comme trop ancien.

Le fichier contient des noms et des adresses MAC. Limiter ses droits sur le serveur et pendant le transfert.

## Format

CSV en UTF-8, avec ou sans BOM, séparé par des virgules. Première ligne exactement :

```csv
IPAddress,ClientId,HostName,AddressState,LeaseExpiryTime,ExportedAt
192.168.1.10,00-11-22-00-00-10,pc-accueil.exemple.lan,Active,2026-01-09T08:00:00Z,2026-01-02T08:00:00Z
192.168.1.20,00-11-22-00-00-20,imprimante,ActiveReservation,,2026-01-02T08:00:00Z
```

| Colonne | Règle |
|---|---|
| `IPAddress` | Adresse IPv4 |
| `ClientId` | Adresse MAC, six octets séparés par `-`. Un autre identifiant est compté, puis ignoré |
| `HostName` | Facultatif |
| `AddressState` | Valeur de [`DhcpServerv4Lease`](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/dhcpserverpsprov/dhcpserverv4lease). `Active` et `ActiveReservation` sont importés, les autres valeurs connues ignorées |
| `LeaseExpiryTime` | Date UTC. Vide : sans échéance |
| `ExportedAt` | Date UTC du début de l'export, identique sur toutes les lignes |

Un `Get-DhcpServerv4Lease | Export-Csv` direct est refusé : ses dates dépendent de la langue et du fuseau du serveur, et rien n'y dit quand il a été fait.

Limites : 8 Mio et 5 000 baux. Une ligne invalide est refusée et signalée sans bloquer les autres. Un en-tête différent, plusieurs dates d'export ou une date dans le futur font refuser le fichier entier.

## Ce que la sonde en retient

- **`dhcp_lease`** (confiance moyenne) et **`name`** (faible, car l'appareil est plus fiable quand il s'annonce lui-même), avec la source `dhcp_windows` et la date de l'export.
- **Aucune présence** : un appareil connu seulement par son bail a l'état `external`. Le bail n'est ni une adresse utilisée ni un nouvel appareil, et ne fusionne rien.
- **Bail expiré** : ignoré, même si le fichier n'a pas été renouvelé depuis. La dernière valeur importée reste visible avec sa date.
- **Conflit** : la valeur la plus fiable l'emporte, puis la plus récente. Les autres restent dans `conflicts`. Une attribution entendue sur le LAN après l'export prévaut donc sur lui.
- **MAC privée** : retenue seulement si la sonde l'a vue sur un seul segment.
- **Annuaire AD** : un nom venu du bail ne sert pas à relier un appareil à son compte AD.
- **Absence** : un bail disparu du fichier n'efface rien. Un appareil dont plus rien ne parle est oublié après 30 jours, selon les règles de rétention.
- **Écritures** : un bail inchangé n'est réécrit qu'une fois toutes les 6 h.
- **API** : le nom et la carte sont transmis, pas `dhcp_lease`.

Le fichier est relu toutes les 5 min. `probe status` signale un fichier absent, illisible, trop ancien (`max_age`) ou incomplet. Le journal donne des nombres, jamais un nom ni une adresse.

## Limites

- Un seul fichier, donc un seul serveur. Deux serveurs en basculement ont les mêmes baux : en exporter un suffit. Des étendues partagées entre deux serveurs indépendants ne sont pas prises en charge.
- Un client identifié par un DUID, fréquent sous Linux, n'est pas importé.
- Les réservations inactives et les baux IPv6 ne sont pas lus.

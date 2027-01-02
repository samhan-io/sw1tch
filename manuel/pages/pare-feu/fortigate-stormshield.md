# FortiGate vers Stormshield

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Tout relire, puis essayer sur un équipement de test avant la production.

## Exporter la source

Une sauvegarde `.conf`, ou le résultat de `show full-configuration`.

## Convertir

Dans l'interface : « FortiGate → Stormshield », « Ouvrir des fichiers », « Convertir ».

```
sw1tch convertir exemples/fortigate.txt --sortie resultat-sns
```

Une conf à plusieurs VDOM est convertie en entier : voir [plus bas](#plusieurs-vdom).

Le numéro de politique Stormshield à remplir (1 à 10, 9 par défaut) et la version visée se choisissent aussi :

```
sw1tch convertir exemples/fortigate.txt --politique 5 --sns 4.3 --sortie resultat-p5
```

`--sns` ne change que la syntaxe de BIRD : version 1 avant SNS 4.8.1, version 2 ensuite. Dans l'interface : « Politique n° » et « SNS visé ».

## Ce qui est converti

| Élément | Remarque |
|---|---|
| Objets, groupes, services | Aussi en CSV |
| Politiques | Numéro de politique au choix |
| [NAT](nat.md) | VIP et pools |
| Routes statiques | |
| [IPv6](ipv6.md) | Adresses, objets, règles et routes statiques. Les règles IPv6 passent en tête |
| [Interfaces](interfaces.md) | Zones remplacées par leurs interfaces, jamais par `any` |
| [IPsec](ipsec.md) | Écrit dans la politique VPN n° 9 |
| [BGP et OSPF](bgp-ospf.md) | Syntaxe BIRD |
| [SD-WAN](sd-wan.md) | Objets routeur |
| [Utilisateurs, LDAP, RADIUS](utilisateurs.md) | |

## Ce qui ne l'est pas

Tunnels IPsec par politique, VPN IPsec pour postes nomades, plannings, profils de sécurité, accès d'administration sur les interfaces, NAT central (`central-nat`), Internet Service, et en [IPv6](ipv6.md) le NAT, les tunnels, DHCPv6 ou le routage dynamique. Pour le VPN SSL, voir [Accès distant](acces-distant.md). Une section non reprise est nommée dans « Points d'attention ».

## Plusieurs VDOM

Un VDOM est un pare-feu à part. Chacun donne donc **un Stormshield à part**. Ils ne sont pas fusionnés, car les règles `any` de l'un s'appliqueraient au trafic des autres.

**Dans l'interface**, l'écran « VDOM » s'ouvre après la conversion : une ligne par VDOM, avec son état. Un clic ouvre le VDOM, et ses interfaces se règlent à part. « Télécharger tous les VDOM » donne un seul fichier .zip.

**En ligne de commande** :

```
sw1tch convertir fortigate-vdom.conf --sortie resultat-vdoms
```

Chaque VDOM a son dossier, avec ses fichiers et son rapport. `synthese-vdom.csv` les résume. Pour un seul VDOM :

```
sw1tch convertir fortigate-vdom.conf --vdom root --sortie resultat-vdom
```

Ce qui concerne ce VDOM est aussi signalé dans son rapport :

| Dans la conf | Ce qu'il faut faire |
|---|---|
| Lien entre VDOM (`vdom-link`, `npu0_vlink`) | Relier les deux équipements par un câble ou un VLAN. Le rapport donne les deux bouts et leurs adresses |
| VLAN d'un VDOM sur le port d'un autre | Donner un port à chaque équipement |
| VDOM désactivé | Ne pas importer son dossier : ses règles s'appliqueraient. Code de retour 2 |
| VDOM en mode transparent | Mettre ses interfaces dans un pont, à la main |
| Mode NGFW « policy-based » | Refaire le filtrage à la main : les politiques de sécurité ne sont pas lues. Code de retour 2 |
| VDOM vide | Rien : il est nommé dans la synthèse, sans dossier. S'il ne reste qu'un VDOM rempli, il est nommé dans son rapport |

Un seul fichier `--interfaces` suffit : chaque VDOM prend ses lignes. `--modele` et `--politique` valent pour tous. `--cible` demande `--vdom`, car elle décrit un seul équipement. Dans l'interface, la conf cible ne vaut que pour le VDOM affiché.

## Sur la cible

1. Sauvegarder la conf.
2. Choisir un numéro de politique **inactif** : le script y ajoute ses règles.
3. Importer dans l'ordre de [Fichiers produits](../reference/fichiers.md).
4. Saisir les clés à la fin des lignes marquées (`psk=`).
5. Activer ensuite la politique VPN et la politique de filtrage.

!!! danger "Interfaces"

    Ce fichier peut changer l'adresse de ports existants. Garder un accès console et sauvegarder avant. Rien ne change tant que `CONFIG NETWORK INTERFACE ACTIVATE` n'est pas lancé.

## Pièges

| Piège | Ce qu'il faut savoir |
|---|---|
| Objet géographique | Non converti : la règle sort en accès élargi |
| Objet FQDN | Stormshield exige une IP initiale : `192.0.2.1` est provisoire |
| Ports `wan1`, `internal` | Indiquer leur nom Stormshield : `out`, `in`, `dmz1` |
| Annuaire externe | Peut détruire l'annuaire interne : sauvegarder |

Extrait réel de la conf produite par l'exemple :

```
CONFIG OBJECT NETWORK NEW name=LAN_Admin ip=10.10.30.0 mask=255.255.255.0 comment=""
CONFIG OBJECT FQDN NEW name=portail.example.com ip=192.0.2.1 comment=""
```

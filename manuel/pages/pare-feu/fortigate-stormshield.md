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

Plusieurs VDOM ? Un seul est converti à la fois, le premier par défaut :

```
sw1tch convertir fortigate-vdom.conf --vdom root --sortie resultat-vdom
```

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
| [Interfaces](interfaces.md) | Zones remplacées par leurs interfaces, jamais par `any` |
| [IPsec](ipsec.md) | Écrit dans la politique VPN n° 9 |
| [BGP et OSPF](bgp-ospf.md) | Syntaxe BIRD |
| [SD-WAN](sd-wan.md) | Objets routeur |
| [Utilisateurs, LDAP, RADIUS](utilisateurs.md) | |

## Ce qui ne l'est pas

Tunnels IPsec par politique, VPN IPsec pour postes nomades, plannings, profils de sécurité, IPv6, accès d'administration sur les interfaces, NAT central (`central-nat`), Internet Service. Pour le VPN SSL, voir [Accès distant](acces-distant.md). Une section non reprise est nommée dans « Points d'attention ».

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

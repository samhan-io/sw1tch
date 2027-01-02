# Stormshield vers FortiGate

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Tout relire, puis essayer sur un équipement de test avant la production.

## Exporter la source

Donner ensemble, dans des fichiers ou collés à la suite :

| Contenu | Comment l'obtenir |
|---|---|
| Objets | Export CSV |
| Règles | Export CSV (`CONFIG FILTER EXPORT` ou interface web) |
| Interfaces | `CONFIG NETWORK INTERFACE SHOW filter=Ethernet,Vlan,Agg,Bridge,Loopback,Dialup` |
| Routes, DHCP, IPsec, annuaires | Commandes CLI `CONFIG …` |
| Routage dynamique | Le fichier `bird.conf` |

Les sauvegardes `.na` ne sont pas lisibles : exporter en CSV. Pour les comptes et les groupes, voir [Utilisateurs, LDAP et RADIUS](utilisateurs.md).

## Convertir

Dans l'interface : « Stormshield → FortiGate », « Ouvrir des fichiers », « Convertir ».

En ligne de commande, avec deux fichiers et le tableau des interfaces :

```
sw1tch convertir objets.csv regles.csv --interfaces interfaces.txt --sortie resultat
```

Ajouter la version et le modèle visés (voir [Version de FortiOS](fortios.md)) :

```
sw1tch convertir exemples/stormshield.txt --modele 100F --fortios 7.6 --sortie resultat-100f
```

Le format de `interfaces.txt` est dans [Interfaces et ports](interfaces.md).

## Ce qui est converti

| Élément | Remarque |
|---|---|
| Objets réseau, groupes, services | Machines, réseaux, plages, FQDN |
| Règles de filtrage | Dans l'ordre |
| [NAT](nat.md) source et destination | |
| Routes statiques | |
| [IPv6](ipv6.md) | Adresses, objets, règles et routes statiques |
| [Interfaces](interfaces.md), VLAN, agrégats, loopbacks, ponts | |
| [IPsec](ipsec.md) site à site | Clés à ressaisir |
| [BGP et OSPF](bgp-ospf.md) en IPv4 | Avec `bird.conf` |
| [SD-WAN](sd-wan.md) | Objets routeur |
| [Utilisateurs, LDAP, RADIUS](utilisateurs.md) | Secrets à ressaisir |
| DHCP | Fichier « Services réseau » |

## Ce qui ne l'est pas

VPN IPsec pour postes nomades, tunnels routés (SNS 5.1), plannings, profils de sécurité, RIP, IS-IS, et une partie de l'[IPv6](ipv6.md) (NAT, tunnels, DHCPv6, routage dynamique). Pour le VPN SSL, voir [Accès distant](acces-distant.md). Les inspections (antivirus, filtrage d'URL…) sont nommées sur la règle : les recréer en profils FortiGate.

## Sur la cible

1. Sauvegarder la conf du FortiGate.
2. Importer les fichiers dans l'ordre de [Fichiers produits](../reference/fichiers.md), sur un équipement de test (Système > Configuration > Scripts).
3. Saisir les clés et secrets laissés vides.
4. Tester les flux, puis les tunnels.

## Pièges

| Piège | Ce qu'il faut savoir |
|---|---|
| Adresse du pare-feu (`Firewall_out`) non fixe | La règle vise `A_COMPLETER` : à remplacer |
| Administration du pare-feu | À régler avec `allowaccess` ou une `local-in-policy` |
| Interface non précisée | Écrite `any` si elle ne se déduit pas |
| Port physique inconnu | Jamais deviné : donner son nom cible |

Extrait réel du rapport de l'exemple :

```
"Règle";"9";"ERP stagiaire";"Politique 9";"À la main";"Critère non repris : utilisateur (stagiaire@example.com). Raison : annuaire « example.com » absent du fichier lu. | ACCÈS ÉLARGI : la règle reste active sans cette condition. | ..."
```

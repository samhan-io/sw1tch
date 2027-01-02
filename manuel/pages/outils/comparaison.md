# Comparer deux conversions

!!! note "Version suivante"

    Cette fonction est absente de la version 0.4.0. Elle est prévue dans la suivante.

La comparaison dit ce qui change entre une ancienne et une nouvelle conversion, avant de remplacer la conf importée.

## Dans l'interface

1. Convertir l'ancienne conf, puis ouvrir « Comparer ».
2. Cliquer sur « Garder cette conversion comme référence », modifier la conf ou les retouches et convertir, puis cliquer sur « Comparer ».

On peut aussi « Charger une deuxième conf » : elle est prise comme l'ancienne et la comparaison se lance. « Inverser » échange les deux, puis « Comparer » relance.

## En ligne de commande

```
sw1tch comparer ancienne.conf nouvelle.conf --sortie ref-comparaison
```

Les options de [`sw1tch convertir`](../reference/ligne-de-commande.md#sw1tch-convertir) valent pour les deux confs, dont `--vdom`, `--retouches`, `--pdf` et `--ecraser`. Avec `--vers fortigate`, deux conversions FortiGate vers FortiGate sont comparées, sans retouches.

## Ce qu'on reçoit

- Chaque accès ouvert et chaque accès fermé, avec un exemple et la règle en cause.
- Les changements de règles, objets, NAT, routes, interfaces et tunnels.
- Les points d'attention apparus ou disparus, et les fichiers produits qui diffèrent.
- `comparaison.csv`, et `comparaison.pdf` avec `--pdf`.

Les deux conversions doivent viser le même produit.

## Code de retour

| Code | Sens |
|---|---|
| 0 | Comparé, aucun accès ouvert en plus, aucun risque apparu |
| 1 | Erreur |
| 2 | Un accès s'ouvre ou un risque apparaît |

## Limites

- Chaque règle changée est croisée avec toutes celles qui décident l'inverse. Une recherche arrêtée avant la fin est un risque signalé, avec le code 2.
- Un critère perdu ou changé (horaire, pays, Internet Service, ZTNA, profil, groupe) est un risque, avec le code 2.
- DHCP, routage dynamique, annuaires, VPN SSL, SD-WAN et multicast sont comparés par le texte des fichiers et les points d'attention. Depuis un FortiGate, les comptes et groupes cités par une règle sont comparés.
- De FortiGate vers FortiGate, seules les règles `firewall policy` et leurs objets sont comparés par le sens. Une autre section de filtrage qui change est un risque signalé, avec le code 2.
- Les load balancers et F5 APM ne se comparent pas.

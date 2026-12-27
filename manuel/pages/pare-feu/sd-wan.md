# SD-WAN

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Tout relire, puis essayer sur un équipement de test avant la production.

Entre Stormshield et FortiGate, dans les deux sens.

| Stormshield | FortiGate |
|---|---|
| Objet routeur | `config system sdwan` |
| `route=` dans les règles et route par défaut | Règles SD-WAN, une zone par lien |

La conversion se fait avec le reste de la conf, sans option. L'exemple fourni n'a pas de SD-WAN.

## Repris

Liens, secours, poids, sondes ping et TCP, seuils de latence, de gigue et de perte, règles par source, destination et service.

## À refaire à la main

- choix du meilleur lien ou selon le débit ;
- Internet Service, champ DSCP, utilisateurs ;
- tout lien qui est un tunnel IPsec : Stormshield choisit un tunnel d'après les adresses.

## Pièges

| Sujet | Remarque |
|---|---|
| Sans répartition | Stormshield n'utilise qu'un lien et un secours. À partir de trois liens, le rapport nomme ceux qui ne servent jamais |
| Deux liens de même passerelle | Refusés |
| Sondes et seuils | SNS 4.3.0 ou plus récent |
| Route statique ou choix du lien | L'ordre exact reste à tester sur l'équipement |

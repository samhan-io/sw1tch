# Lire le résultat

Ne rien importer avant d'avoir lu cette page et le rapport.

## L'état de chaque règle

| État | Sens | Que faire |
|---|---|---|
| Reprise | Traduite | Relire |
| À vérifier | Traduite, avec un point à confirmer | Lire le détail |
| À la main | Pas de traduction fidèle | Corriger avant la mise en production |

## L'écran « À régler »

Il réunit les règles et tunnels actifs sans traduction fidèle. La colonne « Effet » dit ce qui se passe :

| Effet | Sens |
|---|---|
| Accès élargi | La règle laisse passer plus que l'original |
| Flux coupé | Une autorisation ne laisse plus passer le flux |
| Blocage absent | Un refus de la source ne bloque plus |
| Blocage incomplet | Un refus ne bloque qu'une partie |
| À compléter | Il manque une information à saisir |

Ne pas basculer tant qu'il en reste.

## La contre-vérification

La conf produite est relue, puis des flux d'essai sont rejoués des deux côtés, NAT compris. Un « Accès élargi : à corriger » s'affiche en rouge.

!!! note

    Ce contrôle essaie une partie des flux et peut rater des erreurs. Sans adresses d'interfaces, il est moins sûr.

## Les autres écrans

| Écran | Contenu |
|---|---|
| Points d'attention | Remarques hors des règles, contenu non repris |
| Audit de la source | Règles masquées ou redondantes, accès trop larges, services exposés, objets inutilisés |
| Renommages | Objets dont le nom a changé |

## Codes de retour

En ligne de commande :

| Code | Sens |
|---|---|
| 0 | Terminé |
| 1 | Erreur : rien n'est produit ou le travail est incomplet |
| 2 | Terminé, mais à lire avant tout import |

Pour un pare-feu, le code est 2 si un accès est élargi, un blocage perdu, un port cible absent ou donné deux fois, la version de FortiOS non recommandée, ou un « RISQUE » signalé au rapport. Dans la version qui suivra la 0.4.0, une [retouche](../outils/retouches.md) refusée ou faite en partie donne aussi le code 2.

!!! warning "Le code 0 ne veut pas dire « rien à faire »"

    Un flux coupé ou une valeur à compléter ne donnent pas le code 2. Toujours lire la ligne « À RÉGLER AVANT LA MISE EN PRODUCTION ». Sur `exemples/opnsense.xml`, la commande annonce une règle à régler et rend 0.

Pour un load balancer, le code est 2 dès qu'un point est à régler avant la mise en production.

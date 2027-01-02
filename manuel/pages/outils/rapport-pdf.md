# Rapport PDF

!!! note "Version suivante"

    Cette fonction est absente de la version 0.4.0. Elle est prévue dans la suivante.

Un document à joindre au dossier de migration.

## Dans l'interface

| Bouton « Rapport PDF » | Contenu |
|---|---|
| « Synthèse » | La conversion affichée |
| « VDOM » | Tous les VDOM dans un seul fichier |
| « Comparer » | La [comparaison](comparaison.md) affichée |

## En ligne de commande

`--pdf` écrit `rapport-migration.pdf` à côté du rapport CSV. Avec plusieurs VDOM, il y a un PDF dans chaque dossier.

```
sw1tch convertir exemples/stormshield.txt --pdf --sortie ref-pdf
```

Un fichier existant n'est remplacé qu'avec `--ecraser`.

## Ce qu'il contient

Le bilan, les risques, ce qui reste à régler avec un cadre pour la vérification, la contre-vérification, les points d'attention, les règles, les tunnels, les interfaces, les renommages, l'audit de la source et la liste des fichiers produits. S'il y a des retouches, une partie « Retouches » les reprend.

Il fonctionne aussi de FortiGate vers FortiGate. Il n'existe pas pour les load balancers ni F5 APM.

Les dates sont en UTC. Le PDF ne contient ni le texte des confs ni aucun secret. Il contient des noms et des adresses : le partager avec la même prudence que le rapport CSV.

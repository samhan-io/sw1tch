# Dépannage

| Message ou problème | Que faire |
|---|---|
| Le navigateur ne s'ouvre pas | Copier l'adresse affichée dans la fenêtre |
| `port local indisponible` | Retirer `--port`, ou en choisir un autre |
| `option inconnue` | Voir `sw1tch --aide` |
| `… existe déjà` | Autre dossier avec `--sortie`, ou `--ecraser` (pas pour `masquer`) |
| `ni conf FortiGate, ni conf Stormshield, ni sauvegarde pfSense ou OPNsense, ni configuration Palo Alto reconnue` | Vérifier l'export ; `.na` et fichiers chiffrés sont illisibles |
| `aucun objet ni règle reconnu` | La conf ne contient rien d'exploitable |
| `VDOM « … » absent` | Le message liste les VDOM présents |
| `--cible décrit un seul équipement` | Plusieurs VDOM : ajouter `--vdom NOM`, un VDOM à la fois |
| `Dans aucun VDOM, donc sans effet` | Une ligne de `--interfaces` ne correspond à rien : vérifier le nom |
| `aucune interface dans la conf cible` | Donner une conf cible avec ses interfaces |
| `--politique attend un nombre de 1 à 10` | Corriger la valeur |
| `conf de load balancer non reconnue` | Sources : HAProxy, nginx, Apache |
| `source ambiguë` | Convertir chaque conf à part |
| `une conf HAProxy se convertit un seul fichier à la fois` | Un fichier |
| `aucun service ni pool reconnu` | Ajouter les fichiers inclus |
| Masquage refusé | Lire les lignes indiquées ; aucune copie n'est produite |
| Une règle échoue à l'import | Interface absente ou non créée : voir le rapport |
| Contre-vérification incertaine | Compléter les adresses des interfaces |

Sous Windows, une compilation qui échoue avec `LNK1104` vient d'un chemin trop long : placer le dépôt plus près de la racine du disque.

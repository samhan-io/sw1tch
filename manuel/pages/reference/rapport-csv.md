# Rapport CSV

`rapport-migration.csv` : UTF-8 avec BOM, séparateur `;`, lignes en CRLF. Une cellule qui commence par `=`, `+`, `-` ou `@` est précédée d'une apostrophe, pour qu'un tableur ne la prenne pas pour une formule. Dans l'interface : « Exporter le rapport (CSV) ».

## Colonnes

| Colonne | Sens |
|---|---|
| `Type` | Nature de la ligne |
| `Source` | Numéro ou emplacement dans la source |
| `Nom` | Nom de la règle, du service… |
| `Résultat` | Ce qui a été écrit sur la cible |
| `État` | Voir plus bas |
| `Détail` | Explications, séparées par ` \| ` |

## Types de ligne

| Type | Pare-feu | Load balancer |
|---|---|---|
| `Bilan` | | Décompte en première ligne |
| `À régler avant la mise en production` | Oui | Oui |
| `Règle`, `Tunnel VPN` | Oui | |
| `Règle`, `Service`, `Pool` | | Oui |
| `Attention` | Oui | Oui |
| `Non repris` | Oui (`Détail` = nombre) | |
| `Audit` | Oui | |
| `Retouche` | Oui (absent de la 0.4.0) | |

## États

| Ligne | Valeurs |
|---|---|
| Élément | Reprise, À vérifier, À la main, Sans effet (load balancer) |
| À régler, pare-feu | Accès élargi, Flux coupé, Blocage absent, Blocage incomplet, À compléter |
| À régler, load balancer | Bloqué : authentification à remettre, Accès élargi, À la main |
| Attention | À la main, À vérifier, Info |
| Audit | Haute, Moyenne, Info |

Pour l'audit, la colonne `Nom` donne le constat : Masquée, Redondante, Any vers any, Trop large, Service exposé, Sans log, Désactivée, Inutilisés, Doublon.

## Exemple réel

```
"Type";"Source";"Nom";"Résultat";"État";"Détail"
"À régler avant la mise en production";"5";"Prestataire";"Règle 6";"Accès élargi";"Pays-FR → SRV-WEB, SSH"
```

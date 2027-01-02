# Fichiers produits

Un fichier n'est écrit que s'il a un contenu. Le rapport `rapport-migration.csv` est toujours produit.

## Vers FortiGate

| Ordre | Fichier | Contenu |
|---|---|---|
| 1 | `fortigate-interfaces.conf` | Interfaces |
| 2 | `fortigate-reseau.conf` | DHCP, objets routeurs, multicast |
| 2 | `fortigate-utilisateurs.conf` | Utilisateurs et annuaires |
| 2 | `fortigate-vpn.conf` | IPsec |
| 2 | `fortigate-acces-distant.conf` | Accès distant, après les utilisateurs |
| 3 | `fortigate-routes.conf` | Routes |
| 3 | `fortigate-regles.conf` | Objets et règles |
| 4 | `fortigate-routage.conf` | BGP et OSPF |

De FortiGate à FortiGate, un seul fichier de conf sort : `fortigate.conf`, avec tous les VDOM.

## Vers Stormshield

| Ordre | Fichier | Contenu |
|---|---|---|
| 1 | `stormshield-interfaces.txt` | Interfaces |
| 2 | `stormshield-reseau.txt` | DHCP |
| 2 | `stormshield-utilisateurs.txt` | Utilisateurs et annuaires |
| 2 | `stormshield-vpn.txt` | IPsec |
| 2 | `stormshield-acces-distant.txt` | Accès distant, après les utilisateurs |
| 3 | `stormshield-routes.txt` | Routes |
| 3 | `stormshield-regles.txt` | Objets et règles |
| 4 | `stormshield-bird.conf` | BGP et OSPF |
| 4 | `stormshield-routage-regles.txt` | Règles pour BGP et OSPF |
| — | `stormshield-objets.csv` | Les objets, en CSV |

L'ordre : interfaces d'abord ; utilisateurs avant les règles ; VPN avant les routes et les règles ; routage dynamique en dernier. Chaque écran de fichier de l'interface rappelle les précautions sous « Avant d'appliquer ».

### Plusieurs VDOM

| Fichier | Contenu |
|---|---|
| `synthese-vdom.csv` | Une ligne par VDOM, puis ce qui concerne l'équipement entier |
| `NOM-DU-VDOM/…` | Les fichiers ci-dessus et le rapport de ce VDOM |

Un nom de VDOM impossible comme dossier est adapté : `a_2` si `A` existe déjà, `vdom_CON` pour `CON`. La synthèse donne la correspondance.

## Load balancers

| Fichier | Contenu |
|---|---|
| `f5-ltm.conf` | Conf F5 LTM |
| `fortiadc.conf` | Conf FortiADC |
| `f5-apm.conf` | Accès distant F5 APM |
| `etapes-apm.txt` | Étapes à faire à la main pour F5 APM |

## Masquage

| Fichier | Contenu |
|---|---|
| `masque-1.txt`, `masque-2.conf`… | Copies, sous un nom neutre |
| `table-A-NE-PAS-PARTAGER.csv` | Correspondance, avec `--table` |

## Rapport PDF et comparaison

Absents de la version 0.4.0, prévus dans la suivante.

| Fichier | Contenu |
|---|---|
| `rapport-migration.pdf` | [Rapport PDF](../outils/rapport-pdf.md), avec `--pdf`, un par VDOM |
| `comparaison.csv` | [Comparaison](../outils/comparaison.md) de deux conversions |
| `comparaison.pdf` | La même, avec `--pdf` |

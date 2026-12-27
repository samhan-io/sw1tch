# Première conversion

Cet essai utilise la conf FortiGate fictive fournie avec l'outil, convertie vers Stormshield.

## Pas à pas

1. Lancer `sw1tch.exe` (voir l'installation sur [Windows](windows.md), [Linux](linux.md) ou [macOS](macos.md)). L'interface s'ouvre dans le navigateur.
2. Sur l'écran « Conf source », choisir « FortiGate → Stormshield ».
3. Cliquer sur « Charger l'exemple ». La conversion se lance et la « Synthèse » s'affiche.
4. Lire « À faire avant d'importer ». L'exemple donne :

    | Résultat | Nombre |
    |---|---|
    | Règles reprises | 4 |
    | Règles à vérifier | 1 |
    | Règles à traiter à la main | 1 |
    | Tunnels VPN repris | 1 |

5. Ouvrir « À régler » dans le menu. La règle 5, « Prestataire », filtre par pays. Cet objet ne se convertit pas : la règle reste active avec `any` en source, « ACCÈS ÉLARGI ».
6. Ouvrir « Règles », puis cliquer sur une ligne pour voir le détail.

    ![Rapport règle par règle](../images/rapport.jpg)

7. Ouvrir « Contre-vérification », « Points d'attention » et « Audit de la source ».
8. Sous « Fichiers produits », ouvrir chaque fichier, lire « Avant d'appliquer », puis « Télécharger ».

## Avec sa propre conf

1. Ouvrir ses fichiers avec « Ouvrir des fichiers », les déposer dans la page, ou coller la conf.
2. Cliquer sur « Convertir », en haut à droite.
3. Compléter « Interfaces » : nom cible des ports physiques, adresse et côté WAN. Voir [Interfaces et ports](../pare-feu/interfaces.md).
4. Cliquer de nouveau sur « Convertir ».

## La même chose en ligne de commande

Depuis la racine du dépôt :

```
sw1tch convertir exemples/fortigate.txt --sortie essai
```

```
4 règles reprises, 1 à vérifier, 1 à traiter à la main.
À RÉGLER AVANT LA MISE EN PRODUCTION : 1 règle(s) ou tunnel(s) sans traduction fidèle, en tête du rapport.
```

Le résultat diffère un peu de l'interface : l'exemple de l'interface remplit aussi le tableau des interfaces.

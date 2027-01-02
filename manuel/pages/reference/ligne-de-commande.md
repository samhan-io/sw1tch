# Ligne de commande

Les exemples écrivent `sw1tch`. Sous Windows, dans PowerShell, depuis son dossier : `.\sw1tch.exe`. Les chemins `exemples/…` partent de la racine du dépôt.

Les fichiers existants ne sont pas remplacés sans `--ecraser`.

## Interface : sw1tch

```
sw1tch
```

Ouvre l'interface dans le navigateur.

| Option | Effet |
|---|---|
| `--port N` | Port local à utiliser (libre par défaut) |
| `--sans-navigateur` | Affiche seulement l'adresse |

```
sw1tch --port 8765
sw1tch --sans-navigateur
```

## sw1tch convertir

```
sw1tch convertir exemples/stormshield.txt --sortie ref-conv
```

Le sens est reconnu tout seul. Plusieurs fichiers peuvent être donnés.

### `--vers CIBLE`

`fortigate` ou `stormshield`. Utile pour une conf FortiGate, convertie vers Stormshield sans cette option. Avec `fortigate` : [FortiGate vers FortiGate](../pare-feu/fortigate-fortigate.md). `--vdom` est alors refusé.

```
sw1tch convertir ancien.conf --vers fortigate --cible nouveau.conf --sortie ref-fgt
```

### `--sortie DOSSIER`

Où écrire le résultat (dossier courant par défaut).

```
sw1tch convertir objets.csv regles.csv --sortie ref-sortie
```

### `--interfaces FICHIER`

Une interface par ligne. Voir [Interfaces](../pare-feu/interfaces.md).

```
sw1tch convertir exemples/stormshield.txt --interfaces interfaces.txt --sortie ref-if
```

### `--cible FICHIER`

Conf de l'équipement cible, pour contrôler les ports. À répéter s'il y a plusieurs fichiers.

```
sw1tch convertir exemples/stormshield.txt --interfaces interfaces.txt --cible cible.conf --sortie ref-cible
```

### `--vdom NOM`

Convertit un seul VDOM, directement dans le dossier de sortie. Sans cette option, une conf à plusieurs VDOM est convertie en entier, avec un dossier par VDOM. Voir [Plusieurs VDOM](../pare-feu/fortigate-stormshield.md#plusieurs-vdom).

```
sw1tch convertir fortigate-vdom.conf --vdom root --sortie ref-vdom
sw1tch convertir fortigate-vdom.conf --sortie ref-vdoms
```

Avec plusieurs VDOM, le code de retour est le plus grave de tous.

### `--politique N`

Politique Stormshield à remplir, de 1 à 10 (9 par défaut).

```
sw1tch convertir exemples/fortigate.txt --politique 5 --sortie ref-pol
```

### `--fortios VERSION`

Version du FortiGate visé.

```
sw1tch convertir exemples/stormshield.txt --fortios 7.6 --sortie ref-fos
```

### `--modele NOM`

Modèle de la cible, utilisé pour les ports si `--cible` est absent.

```
sw1tch convertir exemples/stormshield.txt --modele 100F --sortie ref-mod
```

### `--sns VERSION`

Version du Stormshield visé : syntaxe de BIRD (4.8.1 et plus par défaut).

```
sw1tch convertir exemples/fortigate.txt --sns 4.3 --sortie ref-sns
```

### `--garder`

Garde les objets inutilisés.

```
sw1tch convertir exemples/stormshield.txt --garder --sortie ref-garder
```

### `--pdf`

Écrit aussi le [rapport PDF](../outils/rapport-pdf.md), un par VDOM. Absent de la version 0.4.0, prévu dans la suivante.

```
sw1tch convertir exemples/stormshield.txt --pdf --sortie ref-pdf
```

### `--retouches FICHIER`

Rejoue les [retouches](../outils/retouches.md) exportées par l'interface. Pas avec `--vers fortigate` sur une conf FortiGate. Absent de la version 0.4.0, prévu dans la suivante.

```
sw1tch convertir exemples/fortigate.txt --retouches retouches.json --sortie ref-retouches
```

### `--ecraser`

Remplace les fichiers déjà présents.

```
sw1tch convertir exemples/stormshield.txt --sortie ref-conv --ecraser
```

## sw1tch comparer

Convertit deux confs et dit ce qui change. Voir [Comparer deux conversions](../outils/comparaison.md). Absent de la version 0.4.0, prévu dans la suivante.

```
sw1tch comparer ancienne.conf nouvelle.conf --sortie ref-comparaison
```

Les options de `convertir` valent pour les deux confs. `--sortie DOSSIER` dit où écrire `comparaison.csv` (dossier courant par défaut). Le code de retour est 2 si un accès s'ouvre ou si un risque apparaît.

## sw1tch masquer

```
sw1tch masquer exemples/fortigate.txt --sortie ref-masque
```

Voir [Masquer une conf](../partager/masquer.md).

| Option | Effet |
|---|---|
| `--sortie DOSSIER` | Où écrire les copies (dossier courant par défaut) |
| `--prives` | Masque aussi les adresses privées |
| `--table` | Écrit la table de correspondance, à ne pas partager |

```
sw1tch masquer exemples/fortigate.txt --prives --sortie ref-prives
sw1tch masquer exemples/fortigate.txt --table --sortie ref-table
```

Il n'y a pas d'`--ecraser` pour `masquer` : choisir un dossier vide.

## sw1tch adc

```
sw1tch adc exemples/haproxy.cfg --vers f5 --sortie ref-adc
```

| Option | Effet |
|---|---|
| `--vers CIBLE` | `f5` ou `fortiadc` (obligatoire) |
| `--sortie DOSSIER` | Où écrire (dossier courant par défaut) |
| `--ecraser` | Remplace les fichiers déjà présents |

```
sw1tch adc exemples/nginx.conf --vers fortiadc --sortie ref-adc2
sw1tch adc exemples/nginx.conf --vers fortiadc --sortie ref-adc2 --ecraser
```

## sw1tch apm

VPN SSL d'un FortiGate vers F5 APM. Voir [la page dédiée](../load-balancers/f5-apm.md).

```
sw1tch apm exemples/fortigate-vpn-ssl.txt --sortie ref-apm
```

| Option | Effet |
|---|---|
| `--sortie DOSSIER` | Où écrire (dossier courant par défaut) |
| `--vdom NOM` | VDOM à convertir (le premier par défaut) |
| `--ecraser` | Remplace les fichiers déjà présents |

## Aide et version

```
sw1tch --aide
sw1tch --version
```

## Codes de retour

0 terminé, 1 erreur, 2 à lire avant tout import. Détail dans [Lire le résultat](../commencer/resultat.md#codes-de-retour).

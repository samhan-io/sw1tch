# Manuel de sw1tch

sw1tch traduit la configuration d'un pare-feu ou d'un load balancer vers un autre produit. Tout se passe sur votre PC : aucune conf n'est envoyée ailleurs.

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Tout relire, puis essayer sur un équipement de test avant la production.

| Source | Cible |
|---|---|
| Stormshield | FortiGate |
| FortiGate | Stormshield |
| pfSense, OPNsense, Palo Alto | FortiGate |
| FortiGate | FortiGate |
| HAProxy, nginx, Apache | F5 LTM, FortiADC |

![Synthèse d'une conversion FortiGate vers Stormshield](images/conversion.jpg)

## Commencer ici

1. [Présentation](commencer/presentation.md) : rôle et limites de l'outil.
2. Installer sur [Windows](commencer/windows.md), [Linux](commencer/linux.md) ou [macOS](commencer/macos.md).
3. [Première conversion](commencer/premiere-conversion.md) sur l'exemple fourni.
4. [Lire le résultat](commencer/resultat.md) avant tout import.

## Outils

Absents de la version 0.4.0, prévus dans la suivante.

1. [Retoucher la conf](outils/retouches.md) : noms, doublons et règles.
2. [Comparer deux conversions](outils/comparaison.md) : accès ouverts et fermés.
3. [Rapport PDF](outils/rapport-pdf.md) à joindre au dossier.

## Référence

1. [Ligne de commande](reference/ligne-de-commande.md) : toutes les commandes et options.
2. [Fichiers produits](reference/fichiers.md) et [rapport CSV](reference/rapport-csv.md).
3. [Règle « any » et accès élargi](reference/acces-elargi.md).
4. [Limites connues](reference/limites.md).

## Aide

1. [Dépannage](aide/depannage.md).
2. [Questions fréquentes](aide/faq.md).
3. [Obtenir de l'aide](aide/obtenir-de-l-aide.md).
4. [Compiler depuis les sources](aide/compiler.md) et [participer](aide/participer.md).

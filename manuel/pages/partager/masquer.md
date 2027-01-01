# Masquer une conf

Obtenir une copie sans secrets, noms ni adresses publiques, pour faire un essai ou la joindre à un ticket.

## Dans l'interface

1. Menu « Masquer une conf ».
2. « Ouvrir des fichiers », ou coller puis « Ajouter le texte collé comme fichier ».
3. Cocher au besoin « Masquer aussi les adresses privées », puis « Masquer ».
4. Lire le « Bilan du masquage » et l'aperçu, puis « Télécharger » chaque copie.

Donner ensemble les fichiers d'une même conf : les remplaçants seront les mêmes.

## En ligne de commande

```
sw1tch masquer exemples/fortigate.txt --sortie copie
```

```
Écrit : copie\masque-1.txt
Retirés : 1 secret(s), 0 certificat(s) ou clé(s), 1 valeur(s) de réglages inconnus, 0 ligne(s) non reconnue(s).
Remplacés : 0 adresse(s) IP, 0 adresse(s) MAC, 19 nom(s), 1 domaine(s) ou e-mail(s), 1 commentaire(s).
```

Avec les adresses privées et la table de correspondance :

```
sw1tch masquer exemples/fortigate.txt --prives --table --sortie copie-2
```

!!! danger "`--table` : ne jamais partager"

    `table-A-NE-PAS-PARTAGER.csv` redonne les vrais noms et adresses. Un nom ou un commentaire qui contient un mot de passe reconnu n'y est pas recopié.

## Ce que devient la conf

| Traitement | Éléments |
|---|---|
| Retirés | Mots de passe, clés, jetons, communautés SNMP, certificats, valeurs inconnues, lignes non reconnues |
| Remplacés | Adresses publiques, IPv6, MAC, noms, domaines, e-mails, commentaires |
| Gardés | Adresses privées, ports, numéros de VLAN et de règles, noms courants (`wan1`, `VLAN10`), modèle et version |

La copie est relue avant d'être rendue. S'il y reste un mot inconnu, un secret ou une adresse publique, aucune copie n'est produite et la ligne est indiquée.

## Limites

- **Relire la copie avant de la partager.** Le masquage peut laisser passer une information.
- La forme du réseau reste visible.
- Le dernier nombre d'une adresse est gardé, et une partie du troisième dans un grand réseau.
- Les très grandes plages publiques sont gardées ou arrondies : le résultat d'une conversion peut alors changer un peu.
- Les commandes Stormshield des utilisateurs sont masquées presque en entier : dans la copie, une règle à utilisateur ressort en accès élargi.
- Un problème dû à un nom précis disparaît avec lui : le décrire à part.
- Les fichiers pfSense, OPNsense et Palo Alto sont refusés, ainsi que les sauvegardes chiffrées ou `.na`.

# Version de FortiOS visée

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Tout relire, puis essayer sur un équipement de test avant la production.

Vers FortiGate, la conversion vise la version [recommandée par Fortinet](https://community.fortinet.com/fortigate-3/recommended-release-for-fortios-116639). L'outil ne se connecte à rien : la liste intégrée date du 02/01/2027.

| Modèles | Version |
|---|---|
| La plupart | 7.6.8 |
| 60E, 80E, 81E, 90E, 140E | 7.4.13 |
| 100E, 101E, 1500D, 1500DT | 7.2.14, fin de support |
| 1200D, 3800D | 7.0.19, fin de support |
| 5001D | 6.4.16, fin de support |
| 30E, 35D, 50E, 51E, 52E | 6.2.17, fin de support |
| 98D, 240D, 280D | 6.0.18, fin de support |

Pour l'[IPv6](ipv6.md), il faut la branche 6.4 ou plus. En dessous, rien n'est écrit en IPv6.

## Indiquer la cible

Dans l'interface : « FortiOS visé » et « Modèle cible ». En ligne de commande : `--fortios` et `--modele`.

```
sw1tch convertir exemples/stormshield.txt --modele 100F --fortios 7.4 --sortie resultat-74
```

Une autre branche que la recommandée est signalée, avec le code 2 :

```
ATTENTION : FortiOS 7.4 n'est pas dans la branche recommandée pour le modèle 100F : 7.6, version 7.6.8. Mettre le FortiGate dans cette branche avant l'import.
```

Vérifier la version de l'équipement avec `get system status`. Les commandes sont écrites pour FortiOS 7.6 : sur une branche plus ancienne, relire les messages d'erreur à l'import.

De [FortiGate à FortiGate](fortigate-fortigate.md), les commandes sont adaptées de FortiOS 6.2 à 7.6.5. Un retour à une version plus ancienne est signalé comme un risque, sans adaptation.

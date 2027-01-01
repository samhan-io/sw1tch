# BGP et OSPF

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Tout relire, puis essayer sur un équipement de test avant la production.

BGP et OSPF en IPv4, entre Stormshield et FortiGate. Pas depuis pfSense, OPNsense ou Palo Alto.

## Exporter et convertir

Côté Stormshield, donner le `bird.conf` avec les autres fichiers. Côté FortiGate, la sauvegarde suffit. La conversion est la même que pour les règles.

La syntaxe BIRD dépend de la version Stormshield (`--sns`, « SNS visé ») : BIRD v1 avant SNS 4.8.1, v2 ensuite.

```
sw1tch convertir exemples/fortigate.txt --sns 4.8.1 --sortie resultat-bird
```

L'exemple n'a pas de routage dynamique : aucun fichier de routage n'est alors produit.

## Fichiers

| Cible | Fichier | Usage |
|---|---|---|
| Stormshield | `stormshield-bird.conf` | À coller dans l'écran du routage dynamique |
| Stormshield | `stormshield-routage-regles.txt` | Ouvre les flux BGP et OSPF, voisin par voisin |
| FortiGate | `fortigate-routage.conf` | Script FortiOS |

Importer le routage **en dernier**, et utiliser « Vérifier la configuration » avant d'appliquer.

## Réglages non repris

!!! note

    Une session n'annonce et n'accepte jamais plus de routes que l'original. Un réglage ou un filtre non compris donne un voisin éteint, qui refuse tout, avec la raison au rapport.

- Aucun mot de passe n'est recopié : le voisin sort éteint jusqu'à la ressaisie.
- Une route statique de secours (distance plus grande) n'est pas reprise vers Stormshield, où elle passerait devant, sauf si BGP ou OSPF sort éteint. C'est signalé.
- Un point du rapport qui commence par « RISQUE » donne le code 2.

Non repris : agrégats, liens virtuels, groupes de voisins, chemins multiples, confédérations, BGP ou OSPF dans un tunnel vers Stormshield, RIP, IS-IS, IPv6. Rien n'a été essayé sur un équipement ni relu par BIRD.

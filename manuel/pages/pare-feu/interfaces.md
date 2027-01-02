# Interfaces et ports de la cible

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Tout relire, puis essayer sur un équipement de test avant la production.

Le port physique n'est jamais deviné. Indiquer son équivalent dans « Nom cible » : `port1`, `wan1`… côté FortiGate ; `out`, `in`, `dmz1`… côté Stormshield. Sans cela, le VLAN ou l'agrégat porté par ce port n'est pas créé.

## Dans l'interface

Menu « Interfaces » : remplir « Nom cible », « Adresse IP / préfixe » et la case « WAN », puis « Convertir ».

## En ligne de commande

Une interface par ligne : `source;cible;adresse/préfixe;wan ou lan`. Adresse et côté vides : ceux de la conf. Une ligne qui commence par `#` est ignorée.

```
out;wan1;203.0.113.2/29;wan
in;internal;10.10.0.1/16;lan
```

Avec `--interfaces` :

```
sw1tch convertir exemples/stormshield.txt --interfaces interfaces.txt --sortie resultat-if
```

## Contrôler avec la conf de la cible

Charger la conf de l'équipement cible, même presque vide : « Charger la conf cible » sur l'écran « Interfaces », ou `--cible`, à répéter s'il y a plusieurs fichiers. Côté Stormshield, le résultat de `CONFIG NETWORK INTERFACE SHOW` suffit.

```
sw1tch convertir exemples/stormshield.txt --interfaces interfaces.txt --cible cible.conf --sortie resultat-cible
```

- Ses vrais ports se choisissent dans une liste.
- Sont signalés : port absent, donné deux fois, déjà membre d'un agrégat ou d'un pont, avec une autre adresse, nom déjà pris.
- Un port absent ou donné deux fois donne le code 2.
- Rien n'est appliqué sans accord, et rien de la cible n'est converti.

Exemple réel, en donnant à `in` un port `port1` qui n'existe pas sur la cible :

```
ATTENTION : 1 interface(s) sans port valable sur la cible (absent, ou donné deux fois) :
  in : Port « port1 » absent de la conf cible.
```

## Sans conf cible : le modèle

`--modele` (« Modèle cible » dans l'interface) propose les ports d'un modèle :

```
sw1tch convertir exemples/fortigate.txt --modele SN2000 --sortie resultat-sn
```

Les listes viennent de la documentation des constructeurs et de confs d'usine FortiOS : 84 modèles FortiGate F et G sur 113, et le SN2000. Les autres restent en saisie libre ([ticket 8](https://github.com/samhan-io/sw1tch/issues/8)). La conf cible, plus sûre, passe toujours avant le modèle.

## Ce qui est repris

VLAN, agrégats (LACP, redondant), loopbacks, adresses fixes, secondaires ou DHCP, MTU, état, côté WAN, commentaire. Les adresses [IPv6](ipv6.md) fixes sont reprises. Un port physique avec une adresse est réglé, pas créé.

| Cas | Remarque |
|---|---|
| PPPoE | Sans identifiant ni mot de passe |
| Commutateurs FortiGate, ponts Stormshield | À vérifier |
| Serveurs et relais DHCP | Fichier « Services réseau » |
| `allowaccess` (vers FortiGate) | Écrit seulement si une règle ouvrait déjà ce service à tous depuis une interface interne |
| Interface en DHCP, PPPoE ou adresse publique, sans rôle | Tenue pour externe (FortiGate) |

À refaire à la main : accès d'administration vers Stormshield, interfaces de tunnel, Wi-Fi, VRF, VRRP, EMAC VLAN, VLAN dans un VLAN (QinQ). Un LACP statique n'a pas d'équivalent Stormshield. Les tunnels routés de pfSense et d'OPNsense, et les tunnels de Palo Alto, gardent leur nom d'interface vers FortiGate.

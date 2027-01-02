# IPv6

!!! warning "Jamais essayé sur un équipement réel en IPv6"

    Tout relire, puis essayer sur un équipement de test avant la production.

## Ce qui est converti

Vers FortiGate, depuis Stormshield, FortiGate, Palo Alto, pfSense et OPNsense, et de FortiGate vers Stormshield.

| Élément | Remarque |
|---|---|
| Adresses d'interface | Fixes seulement |
| Objets et groupes | Un groupe mixte donne un groupe par famille |
| Services | Dont ICMPv6 |
| Règles de filtrage | Les anciennes tables `policy6` et `consolidated` de FortiOS sont lues |
| Routes statiques | |

Les règles IPv4 et IPv6 sont traitées à part. Une liste qui ne contient rien dans une famille ne devient jamais `any`.

## Ce qui est seulement signalé

- NAT IPv6 : VIP6, NAT66, NAT64, NAT46, NPt.
- Tunnels en IPv6.
- DHCPv6 et annonces de routeur.
- Routage dynamique et SD-WAN en IPv6.
- Accès d'administration en IPv6.
- Adresses `fe80`.

## IPv6 coupé ou incertain dans la source

| Conf lue | Ce que fait sw1tch |
|---|---|
| IPv6 coupé | Aucune autorisation IPv6 n'est écrite |
| On ne sait pas s'il est actif | Les règles « any vers any » ne sont pas étendues à IPv6. Une règle « any vers any » propre à IPv6 n'est pas écrite, et le rapport la nomme |

## Vers FortiGate

Il faut FortiOS 6.4 ou plus (voir [Version de FortiOS](fortios.md)). En dessous, rien n'est écrit en IPv6 et chaque règle perdue est signalée.

Les règles IPv6 sont des politiques à part, à la suite des autres. Pour les voir dans l'interface web du FortiGate :

```
config system global
    set gui-ipv6 enable
end
```

## Vers Stormshield

Les règles IPv6 passent en tête de la politique, suivies de deux blocages de tout autre trafic IPv6. Sans eux, un `any` prévu en IPv4 pourrait ouvrir l'IPv6. Garder ces règles à cette place.

Les règles IPv4 sont donc numérotées plus loin. Le rapport donne le premier numéro.

!!! danger "Activer IPv6 à la main, avant l'import"

    sw1tch n'active jamais IPv6 sur le Stormshield, car l'éditeur présente ce réglage comme irréversible, sauf retour à la configuration d'usine. Faire une sauvegarde, puis l'activer dans la configuration réseau.

Un `any` de Stormshield est supposé valoir aussi pour IPv6. Relire les messages d'erreur à l'import, en particulier pour les services ICMPv6 et les deux blocages.

## Contrôles

- La conf écrite est relue, puis rejouée en IPv6.
- La [comparaison](../outils/comparaison.md) signale tout écart IPv6.
- Une [retouche](../outils/retouches.md) qui changerait la partie IPv6 est refusée.

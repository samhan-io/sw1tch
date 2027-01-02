# Présentation

sw1tch est un seul programme. Il lit la conf d'un équipement, puis écrit celle d'un autre, avec un rapport règle par règle.

L'interface s'affiche dans le navigateur, mais elle ne parle qu'à sw1tch, sur l'adresse locale 127.0.0.1. Aucun appel réseau. Une [ligne de commande](../reference/ligne-de-commande.md) fait la même chose.

## Les conversions

| Sens | Ce qu'on donne | Ce qu'on reçoit |
|---|---|---|
| [Stormshield vers FortiGate](../pare-feu/stormshield-fortigate.md) | CSV et commandes CLI | Script FortiOS |
| [FortiGate vers Stormshield](../pare-feu/fortigate-stormshield.md) | Sauvegarde `.conf` | Commandes CLI et CSV |
| [pfSense, OPNsense vers FortiGate](../pare-feu/pfsense-opnsense.md) | Sauvegarde `config.xml` | Script FortiOS |
| [Palo Alto vers FortiGate](../pare-feu/palo-alto.md) | `running-config.xml` | Script FortiOS |
| [FortiGate vers FortiGate](../pare-feu/fortigate-fortigate.md) | Sauvegarde `.conf` | `fortigate.conf` |
| [HAProxy](../load-balancers/haproxy.md), [nginx](../load-balancers/nginx.md), [Apache](../load-balancers/apache.md) | Fichiers de conf | Conf F5 LTM ou FortiADC |

On peut aussi [masquer une conf](../partager/masquer.md) avant de la partager.

Dans la version qui suivra la 0.4.0, on pourra aussi [retoucher la conf](../outils/retouches.md), [comparer deux conversions](../outils/comparaison.md) et produire un [rapport PDF](../outils/rapport-pdf.md).

## Trois principes

1. **La conf reste sur le PC.**
2. **Tout accès élargi est signalé.** Une règle qui ne se traduit pas fidèlement reste active, et le rapport le dit. Voir [Règle « any »](../reference/acces-elargi.md).
3. **Les secrets ne sont jamais recopiés.** Mots de passe et clés sont à ressaisir sur la cible.

!!! note "Ce que l'outil ne fait pas"

    Il ne se connecte à aucun équipement et n'applique rien. Il produit des fichiers, que vous relisez puis importez.

# NAT

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Tout relire, puis essayer sur un équipement de test avant la production.

## Ce qui est converti

| Source | NAT repris |
|---|---|
| FortiGate | VIP, pools d'adresses, NAT des politiques |
| Stormshield | Règles `nat` : source et destination |
| pfSense, OPNsense | Redirections de ports, un pour un, sortant |
| Palo Alto | Source (interface, pool), redirections de ports, statique dans les deux sens |

La [contre-vérification](../commencer/resultat.md) rejoue aussi les translations.

Le NAT IPv6 n'est pas converti, il est signalé (voir [IPv6](ipv6.md)).

## Serveurs publiés (VIP)

Vers FortiGate, une VIP ne vaut que pour les interfaces de sa redirection : c'est le réglage `srcintf-filter`.

| Cas | Résultat |
|---|---|
| Redirection et règle sur la même interface | Une VIP et une politique |
| Règle plus large que la redirection | Une politique vers la VIP, puis une copie avec l'adresse publique simple, pour les autres interfaces |
| Même adresse, un serveur par interface | Une VIP par interface |
| Deux VIP écrites pour les mêmes flux | « RISQUE » et code 2 : FortiGate peut choisir le mauvais serveur |
| Port redirigé et un pour un sur la même adresse | Même risque : limiter la seconde VIP aux autres ports |
| pfSense, OPNsense : une redirection limitée à une source, puis une autre pour tous | La seconde n'est pas convertie, sa règle vise `A_COMPLETER` : flux coupé, à refaire à la main. Ce cas seul laisse le code 0 |
| Interface qui est un lien SD-WAN | VIP sans limite, à vérifier : Fortinet ne documente pas ce cas |
| FortiOS plus ancien que 7.4 | « RISQUE » et code 2 : l'effet de `srcintf-filter` n'y est pas confirmé |

La conf écrite est ensuite relue : chaque adresse publiée est essayée depuis chaque réseau. Un accès en trop ou un mauvais serveur donne « accès élargi » et le code 2. Ce contrôle essaie une partie des flux et peut rater des erreurs.

Sur une conf très grosse, ce contrôle peut être réduit, et le rapport le dit. Si une adresse n'a pas pu être essayée depuis chaque réseau, c'est un « RISQUE », avec le code 2.

Sans adresses d'interface, le contrôle essaie toutes les interfaces citées par les règles et le NAT. S'il ne peut pas conclure, c'est un « RISQUE », avec le code 2 : donner les adresses dans le [tableau des interfaces](interfaces.md), puis convertir à nouveau.

Ne sont pas essayés : les flux qui arrivent par un tunnel (le rapport le rappelle quand ils peuvent compter), et, hors Palo Alto, les protocoles autres que TCP et UDP.

Vers Stormshield, le `srcintf-filter` de la VIP limite la règle et le NAT.

!!! danger "Conf convertie avec la version 0.2.1 ou une plus ancienne"

    Ces versions n'écrivaient pas cette limite. Un serveur publié vers une seule interface pouvait être ouvert aux autres. Pour chaque VIP, vérifier que « srcintf », dans les politiques qui la citent, ne contient que les interfaces de la redirection d'origine. Ou convertir à nouveau.

## À refaire ou à vérifier

| Cas | Effet |
|---|---|
| NAT central (`central-nat`) | Table SNAT et VIP non reprises |
| Répartition de charge NAT | Non reprise |
| Serveur publié sur une adresse non fixe | Donner l'adresse de l'interface, ou créer la VIP à la main |
| Redirection impossible à convertir | La règle vise `A_COMPLETER` |
| NAT vers `any` | Appliqué aux interfaces WAN seulement, ou non repris |
| NAT qui ne couvrait qu'une partie d'une règle | Signalé : sur FortiGate il s'applique à toute la politique |
| Réflexion NAT (pfSense, OPNsense) | Non reprise : passer `extintf` de la VIP à `any`, ajouter l'interface interne à son `srcintf-filter`, puis une politique. Sans `any`, FortiGate refuse cette politique |
| Exception de redirection ou de NAT un pour un | Sans équivalent, les redirections recoupées ne sont pas converties |

!!! note "VIP et « all »"

    Sur FortiGate, `all` ne couvre pas les VIP. Si une règle large ouvrait aussi les serveurs publiés, ajouter une politique dédiée. Le rapport le signale.

Extrait réel, sur l'exemple Stormshield :

```
"Attention";"Règle NAT 1";"";"";"À la main";"Redirection non convertie : Objet non résolu : Firewall_out (absent)."
```

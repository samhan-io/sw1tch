# NAT

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Tout relire, puis essayer sur un équipement de test avant la production.

## Ce qui est converti

| Source | NAT repris |
|---|---|
| FortiGate | VIP, pools d'adresses, NAT des politiques |
| Stormshield | Règles `nat` : source et destination |
| pfSense, OPNsense | Redirections de ports, un pour un, sortant |

La [contre-vérification](../commencer/resultat.md) rejoue aussi les translations.

## À refaire ou à vérifier

| Cas | Effet |
|---|---|
| NAT central (`central-nat`) | Table SNAT et VIP non reprises |
| Répartition de charge NAT | Non reprise |
| Serveur publié sur une adresse non fixe | Donner l'adresse de l'interface, ou créer la VIP à la main |
| Redirection impossible à convertir | La règle vise `A_COMPLETER` |
| NAT vers `any` | Appliqué aux interfaces WAN seulement, ou non repris |
| NAT qui ne couvrait qu'une partie d'une règle | Signalé : sur FortiGate il s'applique à toute la politique |
| Réflexion NAT (pfSense, OPNsense) | Non reprise |
| Exception de redirection ou de NAT un pour un | Sans équivalent, les redirections recoupées ne sont pas converties |

!!! note "VIP et « all »"

    Sur FortiGate, `all` ne couvre pas les VIP. Si une règle large ouvrait aussi les serveurs publiés, ajouter une politique dédiée. Le rapport le signale.

Extrait réel, sur l'exemple Stormshield :

```
"Attention";"Règle NAT 1";"";"";"À la main";"Redirection non convertie : Objet non résolu : Firewall_out (absent)."
```

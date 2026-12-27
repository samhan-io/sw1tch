# Règle « any » et accès élargi

**Aucune règle n'est désactivée par la conversion.** Si une adresse, un service ou une condition ne se traduit pas, la règle reste active avec `any` à la place. Le flux passe, mais **l'accès est plus large que l'original**. Le rapport dit « ACCÈS ÉLARGI » et le code de retour est 2.

## Quand `any` n'est pas utilisé

La règle reste active avec l'adresse provisoire `A_COMPLETER`, qui ne laisse rien passer et ne bloque rien :

| Cas | Raison |
|---|---|
| Règle de blocage | `any` couperait tout le trafic |
| Règle liée à une redirection ou à un tunnel non repris | Sinon elle viserait trop large |
| Flux qui partirait en clair au lieu de passer par son tunnel | |
| Adresse dynamique du pare-feu (PPPoE, DHCP) | Jamais `any` |

## Autres principes

- Un trafic dont l'authentification ne se convertit pas est **bloqué**, et signalé.
- Une liste d'adresses illisible laisse le service **ouvert**, et signalé.
- Ce qui n'a pas d'équivalent est nommé au rapport.
- Les secrets ne sont jamais recopiés.

## Que faire

1. Ouvrir « À régler » (ou lire le haut du rapport).
2. Restreindre chaque règle, ou compléter `A_COMPLETER`.
3. Ne pas basculer tant qu'il en reste.

# Accès distant (VPN SSL)

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Avant l'ouverture, essayer un compte de chaque groupe, et un compte sans droit.

!!! note "Après la v0.1.1"

    Pas encore dans la version à télécharger. En attendant la prochaine, [compiler depuis les sources](../aide/compiler.md).

| Sens | Résultat | Fichier |
|---|---|---|
| FortiGate vers Stormshield | VPN SSL | `stormshield-acces-distant.txt` |
| Stormshield vers FortiGate | IPsec IKEv2 pour postes nomades | `fortigate-acces-distant.conf` |

!!! danger "Vers FortiGate, le client change sur chaque PC"

    Le mode tunnel du VPN SSL n'existe plus à partir de FortiOS 7.6.3. sw1tch n'en écrit donc jamais.

L'importer après les utilisateurs et avant les règles.

Pour aller vers un F5 BIG-IP, voir [VPN SSL vers F5 APM](../load-balancers/f5-apm.md).

## Depuis un FortiGate

Repris : port, adresses des postes, réseaux joignables, DNS, groupes admis et règles. Le droit par défaut est bloqué. Chaque groupe cité par une politique active reçoit le sien.

- Les adresses des postes doivent former un réseau entier d'au moins /28, distinct des autres réseaux. Sinon le service sort éteint (`state=0`).
- Si le service n'écoutait que sur une interface, l'écoute y reste limitée (`BindAddr`, SNS 4.7 ou plus récent), sauf sur le port 443 : c'est alors signalé « ACCÈS ÉLARGI ».

## Depuis un Stormshield

L'export CSV ne contient pas ces réglages. Ajouter au lot :

| Contenu | Pourquoi |
|---|---|
| Réponse de `CONFIG OPENVPN SHOW` | Réglages du service |
| Commandes `USER ACCESS …` | Qui a le droit d'entrer |
| Commandes `CONFIG AUTH …` et `CONFIG HOSTCHECKING …` | Second facteur et contrôle du poste |

Sans les deux premières, le tunnel n'est pas créé. La clé prépartagée est à saisir.

## Ce qui ferme l'accès

Une authentification qui ne se traduit pas laisse l'accès fermé, et le rapport dit pourquoi :

- certificat client exigé ;
- second facteur (mot de passe à usage unique, TOTP) exigé de tous ou d'un groupe ;
- portail absent ou groupe illisible ;
- commande inconnue dans ces réglages.

## Ce qui est signalé « ACCÈS ÉLARGI »

Code de retour 2 si l'un de ces points est perdu :

- second facteur exigé d'un seul utilisateur : le compte est nommé dans le rapport ;
- adresses sources admises ;
- interface d'écoute, sauf si elle s'écrit (`BindAddr`, SNS 4.7 ou plus récent) ;
- contrôle du poste (`host-check`, `CONFIG HOSTCHECKING`).

## Règles communes au réseau local et aux postes

Elles sont coupées en deux au même rang, pour que chaque part garde sa condition.

## Non repris

Mode web, favoris et domaines (realms). Ils sont nommés un par un dans le rapport, sans l'adresse des favoris.

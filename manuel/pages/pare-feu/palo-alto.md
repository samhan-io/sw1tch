# Palo Alto vers FortiGate

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Tout relire, puis essayer sur un équipement de test avant la production.

!!! warning "À confirmer avec un vrai export"

    Lecture codée d'après la documentation et des exemples publiés par l'éditeur (PAN-OS 7.1 à 11.2). Relire chaque règle.

## Exporter la source

Sur le pare-feu : Device > Setup > Operations > Export named configuration snapshot, puis `running-config.xml`. Donner le fichier **en entier**.

| Fichier | Résultat |
|---|---|
| `running-config.xml` d'un pare-feu | Converti |
| Pare-feu géré par Panorama | Converti, avec un risque signalé (code 2) : les règles poussées manquent |
| Configuration de Panorama | Refusée |
| Commandes `set` | Refusées |
| Modèle dont les valeurs restent à remplir | Refusé s'il n'est pas du XML valide |

## Convertir

Dans l'interface : « Palo Alto → FortiGate ». Le fichier est reconnu tout seul.

```
sw1tch convertir exemples/palo-alto.xml --sortie resultat-palo
```

Plusieurs vsys : un seul est converti, le premier. `--vdom vsys2` en choisit un autre.

## Ce qui est converti

| Élément | Remarque |
|---|---|
| Objets | Adresses, plages, noms DNS, groupes statiques, services et groupes, du vsys et de `shared` |
| Interfaces | Ports, sous-interfaces, agrégats, loopback, client DHCP |
| Zones | Remplacées par leurs interfaces |
| Règles | Dans l'ordre, avec négation, règles désactivées et types *universal*, *intrazone*, *interzone* |
| Règles par défaut | Ouvert dans une même zone, fermé entre zones, ou selon les réglages modifiés |
| NAT | Source par interface ou pool, redirections, statique dans les deux sens, exceptions. Une règle dont le NAT source change selon le flux est découpée |
| [IPv6](ipv6.md) | Adresses fixes, objets, règles et routes statiques |
| Routes statiques | D'un seul routeur virtuel, celui qui a le plus d'interfaces. S'il y en a d'autres : risque, code 2 |
| Tunnels IPsec site à site | Repris, clé à saisir. Voir plus bas |

## Ce qui ne l'est pas

Nommés au rapport : GlobalProtect, haute disponibilité, routage dynamique, PBF, déchiffrement, profils de sécurité, listes externes, régions, groupes dynamiques, masques génériques, serveurs DHCP, le NAT et les tunnels en [IPv6](ipv6.md), autres vsys et routeurs virtuels.

Les routes par un tunnel non repris, et le réseau de son interface, sont écrits en « blackhole » : rien ne part en clair tant que le tunnel n'est pas refait.

## Tunnels IPsec

!!! warning "Jamais essayé sur un vrai équipement"

    Tout relire avant la mise en service.

| Élément | Ce que fait sw1tch |
|---|---|
| Réglages lus | IKEv1, IKEv2 et « IKEv2 préféré » (écrit en IKEv2 seul), correspondant par adresse ou par nom, identités, DPD, profils IKE et ESP, PFS, durées de vie, anti-rejeu, proxy-ID avec protocole et ports |
| Sans proxy-ID | 0.0.0.0/0 des deux côtés. Les routes et les règles limitent le trafic |
| Nom du tunnel | `tunnel.N` est gardé : ses zones, règles et routes suivent |
| Routes | Chacune est doublée d'une route « blackhole » pour que rien ne parte en clair si le tunnel est arrêté |
| Clé | Jamais recopiée, à saisir |
| NAT source vers un tunnel | Gardé avec son adresse. Adresse inconnue : non appliqué et signalé |

| Sortie | Cas |
|---|---|
| Non créé | Correspondant dynamique, clés manuelles, satellite GlobalProtect, mode transport, GRE, AH, IPv6, profil absent, proposition sans équivalent |
| Écrit désactivé | Certificat, mode agressif, DES, MD5, groupe DH 1, identité keyid ou partielle, réglage inconnu, plusieurs passerelles IKE, plusieurs tunnels sur une même interface, deux tunnels vers le même correspondant |
| Signalé en risque | BGP, OSPF ou RIP derrière un tunnel, règle PBF vers un tunnel, tunnel en secours d'une ligne, règle PBF qui bloque du trafic, tunnel sans aucune route (écrit désactivé), route par défaut par le tunnel alors que le WAN en reçoit une autre en DHCP ou PPPoE |
| À refaire | Surveillance du tunnel (`tunnel-monitor`), mode passif (`passive-mode`), MTU et adresse de l'interface du tunnel |

## App-ID et autres critères

| Cas | Ce que fait sw1tch |
|---|---|
| `application-default` avec web-browsing, ssl, dns, ssh, ntp ou ping | Port par défaut : 80, 443, 53, 22, 123, écho ICMP. À vérifier |
| `application-default` avec une autre application | Règle active, service « any », « ACCÈS ÉLARGI », code 2 |
| Application et service explicite | Service gardé ; « ACCÈS ÉLARGI » s'il dépasse le port par défaut de l'application |
| Utilisateur, catégorie d'URL, HIP, planning, champ inconnu | Règle active sans ce critère, « ACCÈS ÉLARGI », code 2 |
| Les mêmes critères sur un refus | Refus écrit sans effet, « Blocage absent », code 2. L'élargir couperait tout |
| Refus d'une application courante (ssh, par exemple) | Refus de tout son port, « BLOCAGE ÉLARGI », à vérifier |

Un port ne contrôle pas le contenu : une autre application passe sur le port 443.

## Pièges

| Sujet | Ce que fait sw1tch |
|---|---|
| Redirection | PAN-OS filtre sur l'adresse publique, mais avec la zone du serveur. Chaque redirection reçoit ses règles en tête, puis un refus |
| Redirection limitée à une zone | VIP limitée à ses interfaces par `srcintf-filter`. FortiOS 7.4 ou plus ; en dessous : risque, code 2 |
| Deux redirections de la même adresse, mêmes interfaces, sources différentes | Risque, code 2 : à séparer avec `src-filter` |
| Redirection vers un nom DNS | Non convertie : ses règles sont marquées « Flux coupé » |
| Route par un autre routeur virtuel ou vers un nom DNS | Non reprise : risque, code 2, son trafic suivrait la route par défaut |
| Route non installée (*no-install*) ou multicast | Non écrite, nommée au rapport |
| Redirection vers une adresse publiée « any » | Non convertie : donner l'adresse publique et refaire la VIP |
| Zone sans interface | La règle ne sert à rien : écrite avec une adresse provisoire, jamais « any » |
| Interface hors zone | Les règles « any » ne s'y étendent pas |
| Objet du même nom dans le vsys et `shared` | Le second devient `nom_commun` |

Un second contrôle relit le fichier d'origine et rejoue des flux d'essai avec l'ordre NAT, zone puis règle de PAN-OS : décision, adresse et port atteints. Ce contrôle essaie une partie des flux et peut rater des erreurs. Sur une conf trop grosse pour essayer chaque adresse publiée, le rapport dit « RISQUE », avec le code 2. Le NAT source n'y est pas comparé.

## Sur la cible

Sauvegarder, puis importer sur un équipement de test dans l'ordre de [Fichiers produits](../reference/fichiers.md).

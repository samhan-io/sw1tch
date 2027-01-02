# sw1tch

Un projet de **Thomas SAUTIER [@Samhan](https://github.com/samhan-io)**.

Traduire la conf d'un équipement réseau vers un autre, sur son propre PC. Un seul fichier `sw1tch.exe`, écrit en Rust, rien à installer.

- **Pare-feu** : **Stormshield ⇄ FortiGate**, dans les deux sens, et **pfSense, OPNsense, Palo Alto → FortiGate**. Règles, NAT, interfaces, tunnels IPsec, BGP, OSPF et SD-WAN. [IPv6](#ipv6) pour les adresses, les objets, les règles et les routes statiques. Depuis pfSense, OPNsense et Palo Alto, le routage dynamique n'est pas repris.
- **FortiGate → FortiGate** : changement de modèle ou de version de FortiOS.
- **Load balancers** : **HAProxy, nginx et Apache → F5 LTM et FortiADC**, dans l'interface et en ligne de commande.
- **Accès distant** : **VPN SSL FortiGate → F5 APM** (BIG-IP). Les objets sortent en texte ; la politique d'accès se construit à la main, avec les étapes fournies.
- **Outils** : retouches, comparaison de deux conversions et rapport PDF. Voir [plus bas](#retouches-comparaison-et-rapport-pdf).

**[Essayer la démo dans le navigateur](https://samhan-io.github.io/sw1tch/#demo)** : la vraie interface, sur une conf d'exemple. **[Lire le manuel](https://samhan-io.github.io/sw1tch/manuel/)** : pas à pas et référence.

> **Version bêta.** Testée sur des confs fictives, jamais sur un équipement réel. Tout relire et passer par un équipement de test avant la production.

*English: local, translates firewall configurations between Stormshield SNS and FortiGate, both ways, from pfSense, OPNsense and Palo Alto to FortiGate, and load balancer configurations from HAProxy, nginx and Apache to F5 LTM and FortiADC. FortiGate SSL VPN to F5 APM is partly manual. Written in Rust. No upload, no dependency. Beta, not yet validated on real devices. Interface in French.*

![Synthèse d'une conversion FortiGate vers Stormshield](docs/conversion.jpg)

## Où en est le projet

| Conversion | Avancement | État |
|---|---|---|
| Stormshield ⇄ FortiGate : règles, NAT, interfaces, IPsec | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | Disponible, en bêta |
| Stormshield ⇄ FortiGate : BGP, OSPF et SD-WAN | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | Disponible, en bêta |
| Stormshield ⇄ FortiGate : accès distant (VPN SSL) | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | Disponible, en bêta |
| IPv6 : adresses, objets, règles et routes statiques, vers FortiGate et de FortiGate vers Stormshield | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | En bêta, jamais essayé sur un équipement réel |
| FortiGate à plusieurs VDOM → un Stormshield par VDOM | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | Disponible, en bêta |
| FortiGate → FortiGate : changement de modèle ou de version de FortiOS | ![3 sur 5](docs/jauges/3.svg)&nbsp;3/5 | En bêta, jamais importé sur un vrai FortiGate |
| pfSense, OPNsense → FortiGate : règles, alias, NAT, interfaces, routes, DHCP, IPsec | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | En bêta, à confirmer avec un vrai export |
| HAProxy → F5 LTM, FortiADC | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | Disponible dans l'interface et en ligne de commande, en bêta |
| Palo Alto → FortiGate : règles, objets, NAT, zones, interfaces, routes, IPsec | ![3 sur 5](docs/jauges/3.svg)&nbsp;3/5 | En bêta, essayé sur des exemples publiés par l'éditeur, à confirmer avec un vrai export |
| SonicWall, Sophos | ![1 sur 5](docs/jauges/1.svg)&nbsp;1/5 | Il manque un fichier de test |
| nginx, Apache → F5 LTM, FortiADC | ![3 sur 5](docs/jauges/3.svg)&nbsp;3/5 | Disponible dans l'interface et en ligne de commande, en bêta |

Cinq étapes : format étudié, lecture, conversion, tests automatiques, essai sur un vrai équipement. Le détail, et comment débloquer un produit : [feuille de route](FEUILLE-DE-ROUTE.md).

## Principes

- **La conf reste sur le PC.** L'interface s'affiche dans le navigateur et ne communique qu'avec `sw1tch.exe`, sur l'adresse locale 127.0.0.1. Aucune bibliothèque externe, aucun appel réseau.
- **Tout accès élargi est signalé.** Une règle qui ne peut pas être traduite fidèlement reste active, avec `any` à la place de ce qui manque, et le rapport dit ce qui est élargi.
- **Contre-vérification.** La conf produite est relue, puis des flux d'essai sont comparés entre l'avant et l'après, NAT compris. Vers FortiGate, chaque adresse publiée est suivie jusqu'au serveur et au port atteints. Un accès élargi s'affiche en rouge dès la fin de la conversion.

## Utilisation

1. [Télécharger sw1tch](https://github.com/samhan-io/sw1tch/releases/tag/v0.5.0) pour Windows, Linux ou macOS ([guide d'installation](docs/installer.md)), puis lancer `sw1tch.exe` : l'interface s'ouvre dans le navigateur. Fermer la fenêtre noire pour quitter.
2. Ouvrir ses fichiers, coller une conf, ou cliquer sur « Charger l'exemple ».
3. Compléter le tableau des interfaces (nom cible des ports physiques, adresse et côté WAN), puis convertir à nouveau. Pour choisir les ports dans une liste, charger la conf de l'équipement cible, ou choisir son modèle.
4. Relire les règles « À vérifier » et « À la main », puis télécharger le résultat.

En ligne de commande :

```
sw1tch convertir objets.csv regles.csv --interfaces interfaces.txt --sortie resultat
```

Le sens est reconnu tout seul. Ajouter `--cible cible.conf` pour contrôler les ports choisis. `interfaces.txt` contient une interface par ligne, par exemple `out;wan1;203.0.113.2/29;wan`. Voir `sw1tch --aide` pour les autres options.

| Sens | En entrée | En sortie |
|---|---|---|
| Stormshield → FortiGate | Objets et règles en CSV, commandes CLI `CONFIG …` | Script FortiOS |
| FortiGate → Stormshield | Sauvegarde `.conf` ou `show full-configuration` | Commandes CLI, objets en CSV |
| pfSense, OPNsense → FortiGate | Sauvegarde `config.xml`, non chiffrée | Script FortiOS |
| Palo Alto → FortiGate | `running-config.xml` du pare-feu | Script FortiOS |
| FortiGate → FortiGate | Sauvegarde `.conf` ou `show full-configuration` | `fortigate.conf` |

Les interfaces sortent dans un fichier à part : `fortigate-interfaces.conf` ou `stormshield-interfaces.txt`. L'importer avant les règles, après l'avoir relu. Les tunnels IPsec ont aussi leur fichier (`fortigate-vpn.conf` ou `stormshield-vpn.txt`), à importer après les interfaces, et avant les routes et les règles.

![Rapport règle par règle](docs/rapport.jpg)

## Ce qui est converti

Objets réseau (machines, réseaux, plages, FQDN), groupes, services, règles de filtrage, NAT source et destination, routes statiques. L'outil signale aussi les règles masquées ou redondantes, les services exposés et les objets inutilisés.

Interfaces : VLAN, agrégats (LACP, redondant) et loopbacks, avec adresses (fixes, secondaires ou DHCP), MTU, état, côté WAN et commentaire. Un port physique qui a une adresse est réglé, pas créé.

Serveurs publiés, vers FortiGate : une VIP ne vaut que pour les interfaces de sa redirection (`srcintf-filter`, FortiOS 7.4 ou plus ; en dessous, risque signalé, code 2). Depuis les autres interfaces, la règle garde l'adresse publique simple. Deux VIP qui se disputent les mêmes flux sont un risque signalé. Un contrôle par échantillon suit chaque adresse publiée jusqu'au serveur ; s'il ne peut pas finir, c'est un risque signalé, code 2. Vers Stormshield, le `srcintf-filter` lu limite la règle et le NAT.

Aussi repris, avec un point à vérifier dans le rapport :

- PPPoE, sans identifiant ni mot de passe : les ressaisir. Stormshield utilise un modem à part, les règles sont corrigées ;
- commutateurs FortiGate et ponts Stormshield ;
- serveurs et relais DHCP, avec les réservations, dans un fichier « Services réseau » à importer après les interfaces ;
- vers Stormshield : zones remplacées par leurs interfaces (jamais par `any`), SD-WAN en objets routeur (route par défaut, routes statiques et `route=` dans les règles de filtrage), routes multicast écrites arrêtées ;
- vers FortiGate : objets routeur en SD-WAN (`config system sdwan`), avec une zone par lien pour que chaque politique garde ses interfaces ;
- vers FortiGate : `allowaccess`, seulement si une règle ouvrait déjà ce service à tous depuis une interface interne. Il n'est pas écrit si l'interface peut être externe : adresse publique ou dynamique, route par défaut, côté absent de la conf, pont avec un port externe. Il ne l'est pas non plus si un blocage placé avant le contredit ou ne se lit pas.

Le port physique n'est jamais deviné : indiquer son équivalent dans « Nom cible » (`port1`, `wan1`… côté FortiGate ; `out`, `in`, `dmz1`… côté Stormshield). Sans cela, le VLAN ou l'agrégat qu'il porte n'est pas créé, et la raison est donnée. Un nom refusé par la cible est changé, dans les règles aussi.

Sans rôle dans la conf FortiGate, une interface en DHCP, en PPPoE ou avec une adresse publique est tenue pour externe. Ce choix est signalé et se corrige avec la case WAN.

### Ports de l'équipement cible

Charger la conf de l'équipement cible, même presque vide (écran « Interfaces », ou `--cible FICHIER`, à répéter s'il y a plusieurs fichiers). Côté Stormshield, le résultat de `CONFIG NETWORK INTERFACE SHOW` suffit. Ses vrais ports se choisissent alors dans une liste, avec leur adresse et leur usage, et la saisie libre reste possible.

- Signalés sur la ligne et dans le rapport : port absent, donné deux fois, déjà membre d'un agrégat ou d'un pont, avec une autre adresse, port source sans équivalent, nom à créer déjà pris. Un port absent ou donné deux fois donne le code de retour 2.
- Si un seul port de la cible a la même adresse et le même côté, il est proposé. Rien n'est appliqué sans accord.
- Règles et objets de la cible ne sont ni convertis ni recopiés. Le fichier reste sur le PC et n'est pas enregistré. Une conf du même produit que la source est refusée.
- Côté Stormshield, « Nom cible » attend le nom d'usage (`in`, `dmz1`), que citent les règles. Les commandes d'interfaces utilisent le nom système (`ethernet1`), retrouvé dans la conf cible.

Sans conf cible, choisir le modèle (`--modele`) donne une liste tirée de la documentation des constructeurs et de [confs d'usine FortiOS](https://github.com/SpyL1nk/fortigate_default_config) : 84 modèles FortiGate F et G sur 113, et le SN2000. **Les 29 autres FortiGate n'ont que des informations partielles** : ils restent en saisie libre, et sont [à confirmer](https://github.com/samhan-io/sw1tch/issues/8). Pour les autres Stormshield, seuls quelques noms d'usage sont publiés, à vérifier sur l'équipement : le numéro `ethernetN` suit alors une règle générale, signalée dans le rapport. Les regroupements d'usine (`internal`, `lan`, `fortilink`) sont signalés quand ils sont connus : vérifier que les ports choisis sont libres. La conf cible, plus sûre, passe toujours avant le modèle.

## IPv6

Depuis Stormshield, FortiGate, Palo Alto, pfSense et OPNsense vers FortiGate, et de FortiGate vers Stormshield : adresses d'interface fixes, objets, groupes mixtes, services ICMPv6, règles de filtrage et routes statiques. Les anciennes tables `policy6` et `consolidated` de FortiOS sont lues.

- **FortiGate cible.** Il faut FortiOS 6.4 ou plus. En dessous, rien n'est écrit en IPv6 et chaque règle perdue est signalée.
- **Stormshield cible.** Les règles IPv6 passent en tête, suivies de deux blocages, pour qu'un `any` prévu en IPv4 n'ouvre pas l'IPv6. Les règles IPv4 sont donc numérotées plus loin. IPv6 est à activer à la main sur le boîtier : sw1tch ne le fait jamais, car l'éditeur présente ce réglage comme irréversible.
- **IPv6 coupé dans la source.** Aucune autorisation IPv6 n'est écrite. Si sw1tch ne sait pas, les règles « any vers any » ne sont pas étendues à IPv6.
- **Contrôles.** La conf écrite est relue et rejouée en IPv6. La comparaison signale tout écart IPv6. Une retouche qui changerait la partie IPv6 est refusée.

Restent signalés, sans être convertis : le NAT IPv6 (VIP6, NAT66, NAT64, NAT46, NPt), les tunnels en IPv6, DHCPv6 et les annonces de routeur, le routage dynamique IPv6, le SD-WAN IPv6, les accès d'administration IPv6 et les adresses `fe80`.

Rien n'a été essayé sur un équipement réel en IPv6. Un `any` de Stormshield est supposé valoir aussi pour IPv6. Détails dans le [manuel](https://samhan-io.github.io/sw1tch/manuel/pare-feu/ipv6/).

## FortiGate vers FortiGate

Pour changer de modèle ou de version de FortiOS.

```
sw1tch convertir ancien.conf --vers fortigate --cible nouveau.conf --sortie resultat
```

Sans `--vers fortigate`, une conf FortiGate est convertie vers Stormshield. La conf est gardée bloc par bloc, tous les VDOM dans un seul `fortigate.conf`, avec le rapport CSV. Les secrets sont à ressaisir. Détails et limites dans le [manuel](https://samhan-io.github.io/sw1tch/manuel/pare-feu/fortigate-fortigate/). Aucun import sur un vrai FortiGate n'a été essayé.

## FortiGate à plusieurs VDOM

```
sw1tch convertir fortigate-vdom.conf --sortie resultat
```

Chaque VDOM est converti pour **son propre Stormshield**, dans son dossier, avec son rapport. `synthese-vdom.csv` les résume. Les VDOM ne sont jamais réunis : les règles `any` de l'un s'appliqueraient au trafic des autres. `--vdom NOM` n'en convertit qu'un.

- **Lien entre VDOM** (`vdom-link`, `npu0_vlink`) : à remplacer par un câble ou un VLAN entre les deux équipements. Le rapport donne les deux bouts et leurs adresses.
- **Port partagé** : si un VDOM a un VLAN sur le port d'un autre, chaque équipement a besoin de son propre port.
- **VDOM désactivé** : converti, mais signalé comme un risque (code de retour 2). Ne pas importer son dossier : ses règles s'appliqueraient.
- Mode transparent, mode NGFW « policy-based », VDOM d'administration, VDOM vide et objets globaux (`g-…`) sont nommés dans la synthèse.

## Palo Alto vers FortiGate

Donner `running-config.xml` en entier, exporté du pare-feu. **Lecture codée d'après la documentation et des exemples publiés par l'éditeur, à confirmer avec un vrai export.** Un fichier de Panorama ou des commandes `set` sont refusés, avec la raison.

Repris : objets et groupes, zones, interfaces, routes statiques d'une table de routage, règles de sécurité dans l'ordre, règles par défaut, NAT source, redirections et NAT statique dans les deux sens.

- **NAT.** PAN-OS filtre sur l'adresse publique, mais avec la zone du serveur : chaque redirection reçoit ses propres règles, placées en tête, et sa VIP ne vaut que pour ses interfaces d'entrée (`srcintf-filter`, FortiOS 7.4 ou plus ; en dessous, risque signalé, code 2). Une règle dont le NAT source change selon le flux est découpée.
- **App-ID.** Avec `application-default`, six applications courantes (web-browsing, ssl, dns, ssh, ntp, ping) deviennent leur port par défaut. Pour les autres, la règle reste active sans ce critère et c'est signalé « ACCÈS ÉLARGI », code 2. Même chose pour un utilisateur, une catégorie d'URL, HIP, un planning ou tout champ inconnu.
- **Refus.** Un blocage qui dépend d'un critère perdu est écrit sans effet, et compté comme perdu. Seule exception : refuser une des six applications courantes devient le refus de tout son port (le port 22 pour ssh). Ce blocage plus large est signalé « BLOCAGE ÉLARGI », à vérifier.
- **Plusieurs vsys.** Un seul est converti, le premier ou celui de `--vdom NOM`. Les autres sont nommés.
- **VPN.** Les tunnels IPsec site à site sont repris (voir ci-dessous).
- **Non repris, mais nommé** : GlobalProtect, haute disponibilité, routage dynamique, PBF, déchiffrement, profils de sécurité, et ce que Panorama pousse. [IPv6](#ipv6) est repris en partie.

### Tunnels IPsec de Palo Alto

Les tunnels IPsec site à site sont repris vers FortiGate. **Jamais essayé sur un vrai équipement.**

- **Réglages lus.** IKEv1, IKEv2 et « IKEv2 préféré » (écrit en IKEv2 seul), correspondant par adresse ou par nom, identités, DPD, profils IKE et ESP, PFS, durées de vie, anti-rejeu, proxy-ID avec protocole et ports.
- **Sans proxy-ID.** Le tunnel est écrit avec 0.0.0.0/0 des deux côtés. Les routes et les règles limitent le trafic.
- **Nom et routes.** Le tunnel garde son nom `tunnel.N`, donc ses zones, règles et routes suivent. Chaque route est doublée d'une route « blackhole » pour que rien ne parte en clair si le tunnel est arrêté.
- **Clés.** Elles ne sont jamais recopiées. Elles sont à saisir.
- **NAT source.** Vers un tunnel, il est gardé avec son adresse. Si l'adresse est inconnue, il n'est pas appliqué et le rapport le signale.
- **Tunnels non créés.** Correspondant dynamique, clés manuelles, satellite GlobalProtect, mode transport, GRE, AH, IPv6, profil absent, proposition sans équivalent.
- **Tunnels écrits désactivés.** Certificat, mode agressif, DES, MD5, groupe DH 1, identité keyid ou partielle, réglage inconnu, plusieurs passerelles IKE, plusieurs tunnels sur une même interface, deux tunnels vers le même correspondant.
- **Signalés en risque.** BGP, OSPF ou RIP derrière un tunnel, règle PBF vers un tunnel, tunnel en secours d'une ligne, règle PBF qui bloque du trafic, tunnel sans aucune route (écrit désactivé), route par défaut par le tunnel alors que le WAN en reçoit une autre en DHCP ou PPPoE.
- **À refaire.** Surveillance du tunnel (`tunnel-monitor`), mode passif (`passive-mode`), MTU et adresse de l'interface du tunnel.

## pfSense et OPNsense vers FortiGate

Donner la sauvegarde `config.xml`, faite sans cocher le chiffrement : le produit est reconnu tout seul. **Lecture et conversion codées d'après le code source public des deux produits, à confirmer avec un vrai export.**

Repris : interfaces (VLAN, agrégats, ponts, PPPoE, adresses virtuelles), alias, règles d'interface, de groupe et flottantes, redirections de ports, NAT un pour un, NAT sortant, routes et passerelles, serveurs et relais DHCP, tunnels IPsec site à site. Pour OPNsense, les règles sont lues à l'ancien et au nouvel emplacement.

- **Ordre.** Les règles flottantes passent en premier. Celles sans « quick », où la dernière l'emporte, sont écrites à la fin et à l'envers.
- **NAT.** pf filtre après la redirection : les règles d'un serveur publié sont réécrites vers son adresse publique. Une règle de blocage est ajoutée si une règle plus large pouvait rattraper ces flux.
- **Règles automatiques.** Le blocage des réseaux privés et l'accès d'administration gardé par le système sont écrits. La liste « bogons » n'est pas dans la sauvegarde : ce blocage est signalé comme absent.
- **Règles sans effet à l'origine** (alias vide, interface éteinte) : non écrites, mais nommées dans le rapport.
- **Blocage non compris** (nom absent de la sauvegarde, par exemple) : compté comme blocage perdu, code de retour 2. Une autorisation non comprise est écartée et signalée.
- **Alias fournis par le produit** (`_private4_`, `__lan_network`…) : traduits. Ceux que le système remplit en marche (`bogons`, `sshlockout`…) sont signalés comme illisibles.
- **Listes téléchargées, pays, système du poste, planning, port source, portail captif** : la règle reste active et l'élargissement est signalé.
- **Passerelle imposée par une règle** : la règle est limitée à l'interface de cette passerelle. Le routage par politique reste à refaire.
- **VPN.** Les tunnels IPsec site à site sont repris (voir ci-dessous). Les accès des postes nomades, OpenVPN et WireGuard sont à refaire. Leurs réseaux lus sont bloqués pour que rien ne parte en clair.
- **DHCP.** Serveurs ISC, Kea et dnsmasq : seul le service en marche est repris, avec plages, passerelle, DNS, domaine, bail et réservations. Jamais deux serveurs sur une interface, ni rien du côté externe. Un serveur réservé aux machines connues le reste. Si les postes utilisaient le pare-feu comme DNS, le rapport demande d'activer ce service sur le FortiGate. Les autres options DHCP sont nommées, à refaire.
- Non repris, mais signalés : service DNS, DHCP en IPv6, QoS, extensions. [IPv6](#ipv6) est repris en partie. Ces fichiers ne vont pas vers Stormshield, et le masquage les refuse.

### Tunnels IPsec de pfSense et d'OPNsense

Les tunnels par politique et les tunnels routés (VTI) sont repris vers FortiGate. Formats lus : `phase1` et `phase2` de pfSense, ancien format et Swanctl d'OPNsense. **Codé d'après le code source public, à confirmer avec un vrai export, jamais essayé sur un vrai FortiGate.**

- **Clés.** Elles ne sont jamais recopiées. Le champ reste vide, à saisir.
- **Tunnels routés.** Le nom d'interface est gardé. Les adresses et les routes sont écrites.
- **Règles de l'onglet IPsec.** Une autorisation va seulement aux tunnels dont les réseaux correspondent. Sans tunnel correspondant, elle n'est pas ouverte et le rapport la nomme. Un blocage vaut pour tous les tunnels.
- **Tunnels non créés.** NAT dans le tunnel, AH, algorithmes « default », plusieurs adresses de correspondant, réglages illisibles. Leurs réseaux distants sont bloqués pour que rien ne parte en clair.
- **Tunnels écrits arrêtés.** Certificat, mode agressif avec clé partagée, identité keyid, port IKE particulier, groupe de passerelles, deux tunnels vers la même adresse, réglage inconnu, route par défaut dans le tunnel, interrupteur IPsec absent ou éteint alors que des tunnels sont actifs.
- **À régler à la main.** Tunnel par politique et tunnel routé vers des réseaux communs, tunnel routé sans route connue, routage dynamique actif, filtrage OPNsense réglé à moitié, mode transport seul (non repris).
- Les tunnels en IPv6 ne sont pas repris.

## Tunnels IPsec site à site

Cette partie concerne Stormshield et FortiGate.

Correspondant, version IKE, propositions, groupes DH, PFS, durées de vie, identités et réseaux échangés sont repris, avec toutes les valeurs écrites. Côté FortiGate, les routes vers les réseaux distants sont ajoutées, avec une route « blackhole » pour que rien ne parte en clair si le tunnel tombe.

- **Les clés ne sont jamais recopiées.** Leur place reste vide en fin de ligne : les saisir avant d'importer.
- **Règles d'un tunnel absent ou désactivé.** Si un tunnel n'est pas créé ou sort désactivé, ses règles restent actives, mais leur flux est coupé pour que rien ne parte en clair : par une règle de blocage côté Stormshield (à retirer ensuite), par des routes « blackhole » côté FortiGate, avec une politique de blocage en tête si une autre route les prenait de vitesse (à retirer aussi).
- Côté Stormshield, qui n'a pas d'interface de tunnel, une règle est limitée aux réseaux que le tunnel transporte. Les réseaux joints par un autre chemin sont exclus du tunnel (`peer=none`).
- Côté FortiGate, le NAT n'est appliqué au trafic d'un tunnel que si `beforevpn=on` le demandait.
- Un réglage qui n'est pas compris est nommé dans le rapport.
- Une proposition sans équivalent est retirée et signalée, jamais remplacée par une plus faible.
- Un tunnel sort désactivé s'il est ouvert à tous les réseaux (0.0.0.0/0), en mode agressif, avec certificat, avec DES, MD5 ou le groupe DH 1, ou s'il vise les mêmes réseaux qu'un autre tunnel.
- Il n'est pas créé si le correspondant n'a pas d'adresse fixe, ou si un réglage indispensable manque.
- Côté Stormshield, les tunnels se lisent depuis des commandes `CONFIG IPSEC …`. Les fichiers VPN d'une sauvegarde ne sont pas lus.

## Accès distant (VPN SSL)

Le résultat est dans un fichier à part, `stormshield-acces-distant.txt` ou `fortigate-acces-distant.conf`, à importer après les utilisateurs et avant les règles.

- **FortiGate → Stormshield** : port, adresses des postes, réseaux joignables, DNS, groupes admis et règles (`via=sslvpn`). Le droit par défaut est bloqué, puis chaque groupe cité par une politique active reçoit le sien. Si le service n'écoutait que sur une interface, l'écoute y reste limitée (`BindAddr`, SNS 4.7 ou plus récent). Si les adresses des postes ne forment pas un réseau entier libre d'au moins /28, le service sort éteint (`state=0`).
- **Stormshield → FortiGate** : le mode tunnel du VPN SSL n'existe plus à partir de FortiOS 7.6.3. L'accès devient un tunnel IPsec IKEv2 pour postes nomades, avec les groupes dans les politiques. **Le client est à changer sur chaque PC.** La clé prépartagée est à saisir. Le fichier doit contenir la réponse de `CONFIG OPENVPN SHOW` et les commandes `USER ACCESS` : sans elles, le tunnel n'est pas créé.
- **Une authentification qui ne se traduit pas bloque l'accès** : certificat client exigé, portail absent, groupe illisible. Un second facteur exigé de tous ou d'un groupe bloque aussi l'accès ; exigé d'un seul utilisateur, il est signalé « ACCÈS ÉLARGI », avec le code de retour 2. Une commande inconnue dans ces réglages laisse aussi l'accès fermé. Une adresse source, une interface d'écoute ou un contrôle du poste perdu est signalé « ACCÈS ÉLARGI », avec le code de retour 2.
- Mode web, favoris, domaines (realms) et contrôles du poste (`host-check`, `CONFIG HOSTCHECKING`) ne sont pas convertis : ils sont nommés un par un dans le rapport.
- Une règle qui sert à la fois au réseau local et aux postes nomades est coupée en deux au même rang, pour que chaque part garde sa condition.

## Utilisateurs, groupes et serveurs d'authentification

Serveurs LDAP, Active Directory et RADIUS, utilisateurs locaux et groupes passent dans un fichier à part : `stormshield-utilisateurs.txt` ou `fortigate-utilisateurs.conf`. L'importer après les interfaces et avant les règles.

- **La condition d'une règle est reprise en entier, sinon elle n'est pas reprise.** Si tous ses utilisateurs et groupes ont un équivalent, elle reste limitée à eux et passe « à vérifier ». Sinon elle est ouverte à tous, comme les autres conditions perdues, avec « ACCÈS ÉLARGI » et la raison.
- Un groupe vide, ou un annuaire désactivé, ne devient jamais « tout le monde » : la règle ne laisse rien passer.
- Deux groupes ou deux comptes que la cible confondrait (même nom et DN différents, ou nom à la casse près vers Stormshield) ne sont pas repris.
- **Aucun mot de passe, secret ou certificat n'est recopié.** Leur place reste vide en fin de ligne. Vers FortiGate, les utilisateurs locaux sortent désactivés. Vers Stormshield, le serveur RADIUS et la politique d'authentification sortent éteints.
- Côté Stormshield, il faut aussi activer le portail captif ou l'agent SSO, et régler la politique d'authentification. Sans cela, les règles à utilisateur ne laissent passer personne.
- **Déclarer un annuaire externe sur un Stormshield peut détruire son annuaire interne** : sauvegarder avant. C'est écrit en tête du fichier et signalé comme un risque (code de retour 2).
- LDAP sans chiffrement est repris tel quel et signalé comme un risque. StartTLS devient LDAPS vers Stormshield.
- Depuis un Stormshield, ajouter les commandes `CONFIG LDAP …` et `CONFIG AUTH …`, et la réponse de `USER GROUP LIST domainname=…` : elle donne le nom complet (DN) des groupes. Sans elle, il est tiré de `groupsdn` si la conf le donne, et signalé comme supposé. Sinon la condition n'est pas reprise.
- Toujours depuis un Stormshield, mettre aussi dans le fichier tous les comptes internes et les membres des groupes. S'ils manquent, ou si une commande a pu les retirer, la condition n'est pas reprise. Les suppressions de comptes ne sont pas rejouées : donner plutôt la réponse de `USER GROUP SHOW`.
- Non repris, et nommés dans le rapport : TACACS+, SAML, Kerberos, certificats, invités, groupes renvoyés par un serveur RADIUS, second facteur (pour l'accès distant, voir plus haut), blocage par utilisateur vers FortiGate. Les agents SSO (FSSO et celui de Stormshield) sont à réinstaller.

## Routage dynamique : BGP et OSPF

BGP et OSPF en IPv4 passent dans un fichier à part, à importer en dernier : `stormshield-bird.conf` (à coller dans l'écran du routage dynamique) ou `fortigate-routage.conf`. Côté Stormshield, donner le `bird.conf` avec les autres fichiers. L'option `--sns` choisit la syntaxe : BIRD v1 avant SNS 4.8.1, v2 ensuite.

- **Une session n'annonce et n'accepte jamais plus de routes que l'original.** Un réglage ou un filtre qui n'est pas compris donne un voisin éteint, qui refuse tout, avec la raison dans le rapport.
- Aucun mot de passe n'est recopié : le voisin sort éteint jusqu'à la ressaisie.
- Stormshield n'autorise ni BGP ni OSPF par une règle implicite : `stormshield-routage-regles.txt` ouvre ces flux, voisin par voisin.
- Une route statique de secours (distance plus grande) n'est pas reprise vers Stormshield, où elle passerait devant, sauf si BGP ou OSPF sort éteint : elle reste alors la seule route. C'est signalé.
- Un point du rapport qui commence par « RISQUE » (trafic en clair, réseau isolé mélangé, blocage perdu) fait rendre le code 2 à la commande.
- Non repris : agrégats, liens virtuels, groupes de voisins, chemins multiples, confédérations, BGP ou OSPF dans un tunnel vers Stormshield.
- Rien de tout cela n'a été essayé sur un équipement ni relu par BIRD : utiliser « Vérifier la configuration » avant d'appliquer.

## Retouches, comparaison et rapport PDF

Ces trois fonctions ne concernent pas les load balancers ni F5 APM.

### Retoucher la conf

Renommer un objet ou une règle, renommer en lot, fusionner les doublons, modifier une règle : menu « Retouche » de l'interface, ou `--retouches FICHIER` avec la liste exportée en JSON.

```
sw1tch convertir exemples/fortigate.txt --retouches retouches.json --sortie resultat
```

- La liste est rejouée dans l'ordre à chaque conversion. L'interface la garde tant que la page est ouverte, et chaque retouche vaut pour le VDOM affiché.
- Renommer ou fusionner ne doit changer aucun flux, sinon c'est refusé.
- Une règle qui ouvre un accès de plus est un risque, avec le code 2. Si sw1tch ne peut pas démontrer qu'une modification n'ouvre rien, il le signale aussi comme un risque.
- Une retouche impossible est ignorée, citée dans le rapport, avec le code 2.
- Une règle avec NAT, redirection, utilisateurs, passerelle imposée ou VPN SSL ne se modifie qu'en partie. L'outil dit pourquoi et quels champs restent libres.
- Pas de retouche de FortiGate vers FortiGate.

### Comparer deux conversions

```
sw1tch comparer ancienne.conf nouvelle.conf --sortie resultat
```

La comparaison donne chaque accès ouvert ou fermé, avec un exemple et la règle en cause, puis les changements de règles, objets, NAT, routes, interfaces et tunnels. Elle écrit `comparaison.csv`, et `comparaison.pdf` avec `--pdf`. Le code de retour est 2 si un accès s'ouvre ou si un risque apparaît. Chaque règle changée est croisée avec toutes celles qui décident l'inverse. DHCP, routage dynamique, annuaires, VPN SSL, SD-WAN et multicast sont comparés par le texte des fichiers. Depuis un FortiGate, les comptes et groupes cités par une règle sont comparés. Les options sont celles de `convertir`, et l'interface a un écran « Comparer ».

### Rapport PDF

`--pdf` écrit `rapport-migration.pdf` à côté du CSV, un par VDOM. L'interface a un bouton « Rapport PDF ». Le fichier ne contient ni le texte des confs ni aucun secret, mais il contient des noms et des adresses. Les dates sont en UTC. Un PDF existant n'est remplacé qu'avec `--ecraser`.

## Avant la mise en production

Aucune règle n'est désactivée par la conversion. Une règle qui autorise un flux, mais dont l'adresse, le service ou une condition ne se traduit pas, reste active avec `any` à la place : le flux passe, **mais l'accès est plus large que l'original**.

`any` n'est pas utilisé quand il serait dangereux ou inutile. La règle reste alors active avec l'adresse provisoire `A_COMPLETER`, qui ne laisse rien passer et ne bloque rien :

- une règle de blocage : `any` couperait tout le trafic ;
- une règle liée à une redirection (VIP) ou à un tunnel qui n'a pas pu être repris ;
- un flux qui partirait en clair au lieu de passer par son tunnel.

Ces règles sont réunies dans l'onglet « À régler avant la mise en production » et en tête du rapport CSV, avec leur effet : accès élargi, flux coupé, blocage absent ou incomplet. Ne pas basculer tant qu'il en reste. En ligne de commande, le code de retour est 2 si un accès est élargi, si un blocage est perdu, ou si un port cible est absent ou donné deux fois.

### Version du FortiGate

La conversion vers FortiGate vise la version [recommandée par Fortinet](https://community.fortinet.com/fortigate-3/recommended-release-for-fortios-116639) : FortiOS 7.6 (7.6.8) pour la plupart des modèles, une branche plus ancienne pour quelques modèles. Indiquer la version et le modèle visés (`--fortios`, `--modele`) : une autre branche est signalée en rouge. L'outil ne se connecte à rien : la liste date du 02/01/2027.

Le mode tunnel du VPN SSL n'existe plus à partir de FortiOS 7.6.3 : celui d'un Stormshield est converti en IPsec IKEv2 (voir « Accès distant »), jamais en VPN SSL.

## Limites connues

- Accès distant : aucune commande n'a été essayée sur un équipement réel. Essayer un compte de chaque groupe, et un compte sans droit.
- Non convertis : VPN IPsec pour postes nomades, tunnels IPsec par politique (FortiGate) ou routés (Stormshield 5.1), plannings, profils de sécurité, RIP, IS-IS.
- [IPv6](#ipv6) : NAT, tunnels, DHCPv6, annonces de routeur, routage dynamique, SD-WAN, accès d'administration et adresses `fe80` ne sont pas convertis.
- Interfaces à refaire à la main : accès d'administration vers Stormshield, interfaces de tunnel, Wi-Fi, VRF, VRRP, EMAC VLAN, VLAN dans un VLAN (QinQ). Chacune est nommée dans le rapport. Un LACP statique n'a pas d'équivalent Stormshield. Les tunnels routés de pfSense et d'OPNsense, et les tunnels de Palo Alto, gardent leur nom d'interface vers FortiGate.
- VRF : un tunnel d'une VRF n'est pas créé, et ses réseaux sont bloqués sur la cible. Les routes d'une VRF, ou d'une zone SD-WAN sans équivalent, ne sont pas écrites, mais elles servent encore à protéger les tunnels coupés.
- SD-WAN : liens, secours, poids, sondes ping et TCP, seuils de latence, de gigue et de perte, et règles par source, destination et service sont repris dans les deux sens. Restent à la main, et nommés dans le rapport : choix du meilleur lien ou selon le débit, Internet Service, champ DSCP, utilisateurs, et tout lien qui est un tunnel IPsec, car Stormshield choisit un tunnel d'après les adresses. Sans répartition, Stormshield n'utilise qu'un lien et un seul secours : à partir de trois liens, le rapport nomme ceux qui ne servent jamais. Deux liens de même passerelle sont refusés. Les sondes et les seuils demandent SNS 4.3.0 ou plus récent. L'ordre exact entre route statique et choix du lien reste à tester sur l'équipement.
- Pont avec un port externe : règles et routes visent le pont entier. « internet » y devient « tout sauf les réseaux internes ».
- Une règle vers l'adresse dynamique du pare-feu (PPPoE, DHCP) reste active vers `A_COMPLETER`, jamais vers `any`.
- DHCP : un seul réseau par interface côté FortiGate, le second est signalé. Si la conf Stormshield ne dit pas que le serveur est actif, il sort désactivé. Rien n'est distribué ni relayé côté externe.
- Une interface absente de la conf, ou non créée, est nommée sur chaque règle qui la cite : l'import de cette règle échouera tant que ce n'est pas corrigé.
- Un port physique sans adresse, qui ne porte ni VLAN ni agrégat, n'est pas repris, mais il est listé dans les points d'attention.
- Les commandes des utilisateurs et des serveurs d'authentification viennent de la documentation officielle, mais n'ont pas été essayées sur un équipement réel. Tester une connexion par groupe.
- Un portail captif n'est pas repris : les règles qui en dépendent restent actives sans authentification, et c'est signalé.
- Les commandes d'interfaces viennent de la documentation officielle, mais n'ont pas été essayées sur un équipement réel. Avant import, vérifier l'adresse des ports existants pour ne pas perdre l'accès.
- La conversion des tunnels n'a pas été essayée sur un équipement réel. Tester chaque tunnel, et vérifier que rien ne passe quand il est coupé.
- Les noms d'algorithmes IPsec Stormshield ne sont pas tous publiés pour la ligne de commande : les contrôler après l'import.
- Les sauvegardes Stormshield `.na` ne sont pas lisibles : exporter en CSV.
- Le format CSV des règles Stormshield a été reconstitué sans liste officielle des colonnes. Les colonnes inconnues sont signalées.
- La contre-vérification couvre le filtrage et le NAT, sur une partie des flux : elle peut rater des erreurs. Sans adresses d'interfaces, elle est moins sûre.

## Load balancers : HAProxy, nginx et Apache vers F5 LTM et FortiADC

```
sw1tch adc haproxy.cfg --vers f5 --sortie resultat
sw1tch adc haproxy.cfg --vers fortiadc --sortie resultat
sw1tch adc nginx.conf conf.d/site.conf --vers f5 --sortie resultat
sw1tch adc httpd.conf sites/site.conf --vers fortiadc --sortie resultat
```

Services, pools, serveurs, contrôles de santé, persistance, redirections, en-têtes et règles d'accès sont traduits. Dans l'interface, menu « Load balancer » : ouvrir, coller ou déposer la conf (ou charger un exemple HAProxy, nginx ou Apache), choisir F5 LTM ou FortiADC, puis « Convertir ». Les trafics bloqués et les accès élargis s'affichent en tête ; la conf produite et le rapport se lisent et se téléchargent. En ligne de commande, commencer par `rapport-migration.csv` : sa première ligne compte les trafics bloqués, les accès élargis et les autres points à régler.

La source est reconnue d'après le contenu. Une conf HAProxy se convertit un fichier à la fois ; si deux de ses sections de même rôle portent le même nom, elle est refusée : rien ne dit laquelle est la bonne. Pour nginx et Apache, donner ensemble tous les fichiers inclus : un fichier qui manque est signalé. Deux fichiers de même nom dans des dossiers différents (`pub/acl.inc`, `adm/acl.inc`) se donnent en ligne de commande, avec leur dossier ; sans lui, le doute est signalé « accès élargi possible ».

- **Authentification : bloquée.** Une page protégée par mot de passe ou par certificat client obligatoire ne peut pas être reprise. La cible refuse ce trafic, au même endroit que dans la source, jusqu'à ce que la protection y soit refaite.
- **Autres protections perdues : ouvertes et signalées.** Une liste d'adresses rangée dans un fichier à part, par exemple, n'est pas lue : le service sort ouvert à tous, avec « accès élargi » dans le rapport. **À régler avant la mise en production.**
- **Mots de passe et clés** des réglages prévus pour ne sont jamais recopiés. Les certificats sont à importer à la main. Un jeton écrit dans une adresse de page (`/sonde/<jeton>`) ressemble à une page ordinaire : il est recopié, comme un secret placé dans un en-tête au nom ordinaire. Les chercher avant de partager le résultat.
- **nginx et Apache : seul ce qui est transmis à un serveur est repris.** Les fichiers, PHP et FastCGI servis sur place sont refusés sur la cible, et signalés. Un changement interne du chemin (`rewrite`, `RewriteRule`) qui ne se traduit pas est refusé aussi, pour ne pas ouvrir un autre chemin.
- **nginx et Apache : certains refus sont à refaire à la main**, avec « accès élargi » dans le rapport : ceux qui dépendent de l'adresse du client quand elle est lue dans un en-tête (`set_real_ip_from`, `RemoteIPHeader`), d'un en-tête vide ou absent, d'un jeton ou d'un cookie, de `server_name $hostname`, ou d'un bloc `<If>` d'Apache.
- **nginx et Apache : méthodes HTTP.** Une expression comme `^P` devient la liste des méthodes connues qui y répondent. Une méthode inventée n'y est pas.
- Vers FortiADC, une adresse dont le chemin change avant l'envoi est refusée, à refaire à la main. La cible compare peut-être le chemin sans le décoder : c'est signalé quand des refus en dépendent.
- Vers FortiADC, le nom du certificat des serveurs n'est pas contrôlé, et c'est signalé.
- Rien n'a encore été chargé sur un vrai BIG-IP ou FortiADC.

## Accès distant : VPN SSL FortiGate vers F5 BIG-IP APM

```
sw1tch apm fortigate.conf --sortie resultat
```

Dans l'interface, menu « Accès distant ». Donner la conf complète du FortiGate ; `--vdom` choisit le VDOM. Trois fichiers sortent :

- `f5-apm.conf` : profils SSL, serveurs LDAP et RADIUS, et une ACL par politique du VPN, à charger sur le BIG-IP ;
- `etapes-apm.txt` : ce qui se fait à la main, dans l'ordre, avec les valeurs et les expressions à recopier ;
- `rapport-migration.csv` : ce qui est repris, bloqué ou élargi.

**La politique d'accès se construit à la main**, comme les plages d'adresses, les portails et les serveurs virtuels. L'accès reste fermé tant que ce n'est pas fait : le code de retour est donc toujours 2.

- **Bloqués, à refaire avant d'ouvrir** : comptes locaux, second facteur, certificat client, contrôle du poste, LDAP avec StartTLS, groupe renvoyé par un serveur RADIUS, connexion par domaine (realm), politique sans groupe, signet qui peut cacher un mot de passe. Un groupe bloqué ne donne ses droits à personne, même à un compte entré par un autre groupe.
- **Ouverts et signalés « accès élargi »** : liste d'adresses ou destination illisible, planning, date de fin, profils de sécurité, limites de session d'un groupe, blocage après des échecs de connexion, règles qui protègent le pare-feu lui-même (local-in, DoS).
- **Refus par groupe** : l'annuaire ne montre pas toujours tous les groupes d'un compte, dont le groupe principal. Chaque refus de ce genre est signalé et à essayer avec un compte visé.
- **Interface de sortie** : une ACL n'en a pas. Elle est remplacée par les réseaux qui sont derrière, d'après les routes de la conf. Un réseau privé que seule la route par défaut atteint est peut-être un réseau interne oublié : il est exclu d'une autorisation vers Internet, un refus vers l'intérieur le couvre, et c'est signalé. Une politique vers l'interface `any` reste ouverte telle quelle. Dans les autres doutes (routage dynamique, route de politique, interface sans réseau connu), une autorisation reste ouverte et un refus se limite aux réseaux sûrs, avec « accès élargi » dans le rapport.
- Les réseaux joignables viennent des politiques, jamais du tunnel partagé seul. La dernière ACL refuse tout le reste. Les ACL et les étapes écrites sont relues et comparées aux politiques, avec des flux d'essai. Cet essai ne couvre pas la réponse réelle de l'annuaire, les signets, les comptes locaux ni ce qui est réglé à la main.
- Le portail par défaut n'est jamais donné à tout le monde. Mots de passe et secrets sont à ressaisir : leurs lignes sont absentes du fichier.
- IPv4 seulement. FortiClient ne se connecte pas à APM : prévoir le client de F5 sur les postes.
- Rien n'a été essayé sur un vrai BIG-IP.

## Partager une conf sans la dévoiler

Dans l'interface, menu « Masquer une conf » : ouvrir ou coller un ou plusieurs fichiers, cliquer sur « Masquer », lire le bilan et l'aperçu, puis télécharger chaque copie sous un nom neutre (`masque-1.conf`…). Si le masquage est refusé, rien n'est téléchargeable et les lignes en cause sont indiquées. La table de correspondance a son propre bouton.

En ligne de commande, `sw1tch masquer sauvegarde.conf --sortie copie` écrit une copie de la conf sans ses secrets, pour faire un essai ou la joindre à un ticket. Pour des objets et des règles dans deux fichiers, les donner ensemble : les remplaçants seront les mêmes dans les deux. La copie se convertit comme l'original, avec autant de règles et, sauf exceptions ci-dessous, les mêmes résultats.

- **Retirés** : mots de passe, clés, jetons, communautés SNMP, certificats, valeurs de réglages inconnus et lignes non reconnues.
- **Remplacés, toujours de la même façon** : adresses publiques, IPv6 et MAC, noms d'objets, de groupes, de règles, d'interfaces, de machines et d'utilisateurs, domaines, e-mails et commentaires. Deux adresses d'un même réseau y restent.
- **Gardés** : adresses privées (`--prives` les remplace aussi), ports, numéros de VLAN et de règles, noms courants comme `wan1`, `VLAN10` ou `tcp_8443`, modèle et version du pare-feu.

Un mot n'est gardé que s'il figure dans une liste fermée de réglages et de valeurs connus. La copie est relue avant d'être rendue : s'il y reste un mot hors de ces listes, un secret ou une adresse publique, aucune copie n'est produite et la ligne en cause est indiquée.

`--table`, ou le bouton de l'interface, donne en plus la correspondance entre l'original et la copie. **Ce fichier ne doit jamais être partagé** : il redonne les vrais noms et adresses.

### Limites du masquage

- **Relire la copie avant de la partager.** Le masquage peut laisser passer une information.
- La forme du réseau reste visible : nombre de règles, ports ouverts, services, taille des réseaux. Quelqu'un qui connaît déjà le réseau peut le reconnaître.
- Le dernier nombre d'une adresse est gardé, et une partie du troisième dans un grand réseau.
- Les plages publiques immenses (comme `11.0.0.0-172.15.255.255`) sont gardées si leurs bornes sont rondes, arrondies sinon. Le résultat de la conversion peut alors changer un peu, et c'est signalé.
- Les commandes Stormshield des utilisateurs et des annuaires sont masquées presque en entier : dans la copie, une règle à utilisateur ressort en accès élargi.
- Un problème dû à un nom précis (trop long, caractère spécial) disparaît avec ce nom : le décrire à part.
- Un réglage ou une section que l'outil ne connaît pas perd son nom (`reglage_1`, `section_1`) et sa valeur. Pays, fuseau horaire et couleurs sont masqués aussi.
- Avec `--prives`, une adresse privée peut rester telle quelle quand la forme du réseau l'impose. Leur nombre est affiché.
- Testé sur des confs fictives seulement. Les sauvegardes chiffrées ou `.na` ne sont pas lues.

## Compiler et tester

Avec [Rust](https://rustup.rs) :

```
cargo build --release
cargo test --release
```

Le programme se trouve ensuite dans `target/release/`. Sous Windows, si l'assemblage échoue avec `LNK1104`, le chemin du dossier est trop long : placer le dépôt plus près de la racine du disque.

## Aider le projet

Le plus utile : l'export d'une **maquette** SonicWall ou Sophos. Un fichier suffit pour commencer. Un `config.xml` de pfSense ou d'OPNsense, ou un `running-config.xml` de Palo Alto, confirmerait la conversion actuelle : voir la [feuille de route](FEUILLE-DE-ROUTE.md#fournir-un-fichier-de-test). Les extraits de confs **anonymisés** aident aussi. Lire d'abord [CONTRIBUTING.md](CONTRIBUTING.md).

## Participer

sw1tch est open source. Pour aider, avec ou sans code :

- 🧪 **Essayer** une conversion sur un équipement de test et [raconter le résultat](https://github.com/samhan-io/sw1tch/issues/1).
- 📦 **Fournir une maquette** : un export de labo [suffit pour commencer](FEUILLE-DE-ROUTE.md#fournir-un-fichier-de-test).
- 🐛 **Signaler** une règle mal traduite ou proposer une idée, dans un [ticket](https://github.com/samhan-io/sw1tch/issues/new/choose), sans donnée réelle.
- 🦀 **Coder** : lire [CONTRIBUTING.md](CONTRIBUTING.md), puis ouvrir une pull request.

## Licence

Copyright © 2026 Thomas SAUTIER. [GPLv3](LICENSE) : utilisation, modification et partage libres, sans aucune garantie. Une version modifiée que l'on distribue doit rester sous GPLv3, avec son code source.

Projet indépendant de Thomas SAUTIER [@Samhan](https://github.com/samhan-io), sans lien avec Stormshield ni Fortinet. Les noms cités sont des marques de leurs propriétaires.

---

**sw1tch by [Samhan](https://samhan.fr)**, fait avec ❤️ à Nantes.

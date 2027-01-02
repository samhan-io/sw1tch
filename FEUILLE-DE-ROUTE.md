# Feuille de route

Où en est chaque conversion. Mise à jour : 02/01/2027.

## Lire les jauges

Chaque case bleue est une étape terminée. Les étapes sont les mêmes pour tous les produits :

| Jauge | Étape terminée | Ce que ça veut dire |
|---|---|---|
| ![1 sur 5](docs/jauges/1.svg)&nbsp;1/5 | Format étudié | On sait à quoi ressemble la conf et quels sont ses pièges. |
| ![2 sur 5](docs/jauges/2.svg)&nbsp;2/5 | Lecture | sw1tch lit la conf. |
| ![3 sur 5](docs/jauges/3.svg)&nbsp;3/5 | Conversion | sw1tch écrit la conf du nouvel équipement. |
| ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | Tests automatiques | Le résultat est relu et comparé à l'original, sur des confs fictives. |
| ![5 sur 5](docs/jauges/5.svg)&nbsp;5/5 | Essai sur un vrai équipement | La conf produite a été importée et vérifiée. |

**Aucune conversion n'a encore 5 sur 5.** Tout reste à relire avant la production. Suivi de l'essai réel : [ticket&nbsp;1](https://github.com/samhan-io/sw1tch/issues/1).

## Disponible, en bêta

Stormshield ⇄ FortiGate, dans les deux sens.

| Fonction | Avancement | Il manque |
|---|---|---|
| Règles, objets, NAT et routes statiques | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | Un essai sur un vrai équipement |
| Interfaces, VLAN et agrégats | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | Un essai sur un vrai équipement |
| Zones, ponts, PPPoE, DHCP, liens redondants | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | Un essai sur un vrai équipement. VRF, VRRP, Wi-Fi, EMAC VLAN et QinQ sont seulement signalés dans le rapport |
| Tunnels IPsec site à site | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | Un essai sur un vrai équipement |
| Utilisateurs, groupes, LDAP et RADIUS | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | Un essai sur un vrai équipement. TACACS+, SAML, Kerberos, second facteur et agents SSO sont seulement signalés |
| Accès distant (VPN SSL) : Stormshield ⇄ FortiGate | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | Un essai sur un vrai équipement. Vers FortiGate, il devient un IPsec IKEv2 : le client est à changer sur chaque PC. Un second facteur exigé de tous ou d'un groupe bloque l'accès ; exigé d'un seul utilisateur, il est signalé (code 2). Mode web, favoris, domaines et contrôles du poste sont seulement signalés |
| BGP et OSPF en IPv4 | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | Un essai sur un vrai équipement. Groupes de voisins, agrégats et chemins multiples sont seulement signalés |
| SD-WAN | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | Un essai sur un vrai équipement. Le choix du meilleur lien ou selon le débit, Internet Service et les tunnels IPsec membres restent à refaire à la main |
| IPv6 : adresses, objets, règles et routes statiques (vers FortiGate depuis toutes les sources pare-feu, et de FortiGate vers Stormshield) | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | Un essai sur un vrai équipement. NAT, tunnels, DHCPv6, annonces de routeur, routage dynamique, SD-WAN et accès d'administration en IPv6 sont seulement signalés |

Vers Stormshield seulement.

| Fonction | Avancement | Il manque |
|---|---|---|
| Conf FortiGate à plusieurs VDOM, converties ensemble | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | Un essai sur un vrai équipement. Un Stormshield par VDOM, sans fusion. Les liens entre VDOM, les ports partagés et le mode transparent sont signalés, à refaire à la main |

Vers FortiGate seulement.

| Fonction | Avancement | Il manque |
|---|---|---|
| pfSense et OPNsense → FortiGate | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | Lecture et conversion codées d'après le code source public, **à confirmer avec un vrai export** : la sauvegarde `config.xml`, sans cocher le chiffrement ([ticket&nbsp;6](https://github.com/samhan-io/sw1tch/issues/6) pour OPNsense, [ticket&nbsp;7](https://github.com/samhan-io/sw1tch/issues/7) pour pfSense). Serveurs et relais DHCP repris. Tunnels IPsec site à site, par politique et routés (VTI), jamais essayés sur un vrai FortiGate. Postes nomades, OpenVPN et WireGuard sont à refaire, leurs réseaux lus sont bloqués |
| Palo Alto → FortiGate | ![3 sur 5](docs/jauges/3.svg)&nbsp;3/5 | Lecture et conversion essayées sur des exemples publiés par l'éditeur (PAN-OS 7.1 à 11.2), **à confirmer avec un vrai export** : le fichier `running-config.xml` ([ticket&nbsp;5](https://github.com/samhan-io/sw1tch/issues/5)). Si le pare-feu est géré par Panorama, donner aussi l'export *device state*. Tunnels IPsec site à site repris, jamais essayés sur un vrai équipement : la clé est à saisir. GlobalProtect, haute disponibilité, routage dynamique et PBF sont seulement signalés ; Panorama et les commandes `set` sont refusés |
| FortiGate → FortiGate (nouveau modèle ou nouvelle version de FortiOS) | ![3 sur 5](docs/jauges/3.svg)&nbsp;3/5 | Un import sur un vrai FortiGate, jamais essayé. HA, commutateur matériel, FortiSwitch, points d'accès, FortiToken, Security Fabric et licences sont à refaire |

Load balancers, dans l'interface et en ligne de commande.

| Fonction | Avancement | Il manque |
|---|---|---|
| HAProxy → F5 LTM et FortiADC | ![4 sur 5](docs/jauges/4.svg)&nbsp;4/5 | Un essai sur un vrai équipement. Disponible dans l'interface et en ligne de commande. Les pages protégées par mot de passe sont bloquées, à refaire à la main |
| nginx et Apache → F5 LTM et FortiADC | ![3 sur 5](docs/jauges/3.svg)&nbsp;3/5 | Un essai sur un vrai équipement. Disponible dans l'interface et en ligne de commande. Les fichiers servis sur place et les réécritures internes de chemin sont refusés, à refaire à la main |

Accès distant, dans l'interface et en ligne de commande.

| Fonction | Avancement | Il manque |
|---|---|---|
| VPN SSL FortiGate → F5 APM | ![3 sur 5](docs/jauges/3.svg)&nbsp;3/5 | La politique d'accès se construit à la main, avec les étapes fournies, et l'accès reste fermé en attendant. Comptes locaux, second facteur et contrôle du poste sont à refaire. L'interface de sortie devient les réseaux qui sont derrière. Rien n'a été essayé sur un vrai BIG-IP |

## En cours

| Fonction | Avancement | Contenu |
|---|---|---|
| Ports des modèles FortiGate F et G | 84 modèles sur 113 | **À corriger : 29 modèles sans noms de ports confirmés.** sw1tch ne propose pas leurs ports. Liste et façon d'aider : [ticket&nbsp;8](https://github.com/samhan-io/sw1tch/issues/8). |

## En attente d'un fichier de test

Le format est étudié, mais la documentation ne dit pas tout. Sans un vrai export, on coderait en partie au hasard. **Un fichier de maquette suffit pour commencer.**

| Source | Avancement | Fichier à fournir | Ne convient pas | Suivi |
|---|---|---|---|---|
| SonicWall | ![1 sur 5](docs/jauges/1.svg)&nbsp;1/5 | Un export texte : `export current-config cli`, ou la sortie de `show current-config`. | Un fichier `.epf` (chiffré). | [ticket&nbsp;2](https://github.com/samhan-io/sw1tch/issues/2) |
| Sophos Firewall (XG, XGS) | ![1 sur 5](docs/jauges/1.svg)&nbsp;1/5 | L'export complet : *Backup & firmware > Import export*. C'est un `.tar` qui contient `Entities.xml`. | Une sauvegarde de *Backup & restore* (chiffrée). | [ticket&nbsp;3](https://github.com/samhan-io/sw1tch/issues/3) |
| Sophos UTM 9 (SG) | ![1 sur 5](docs/jauges/1.svg)&nbsp;1/5 | Le fichier `Entities.xml` produit par l'utilitaire de migration de Sophos. | Un fichier `.abf` ou `.ebf`. | [ticket&nbsp;4](https://github.com/samhan-io/sw1tch/issues/4) |

Pour envoyer une maquette, voir [comment fournir un fichier](#fournir-un-fichier-de-test).

## L'outil lui-même

| Fonction | Contenu |
|---|---|
| Masquage d'une conf | Remplacer adresses, noms et secrets avant de partager un fichier. Disponible dans l'interface et en ligne de commande (`sw1tch masquer`). |
| Installation simple | [Fichiers prêts](https://github.com/samhan-io/sw1tch/releases/tag/v0.5.0) pour Windows, Linux et macOS, avec leur empreinte SHA-256. Disponible. |
| Modifier dans l'outil | Renommer un objet ou une règle, renommer en lot, fusionner les doublons, modifier une règle. Disponible. Pas de retouche de FortiGate vers FortiGate, des load balancers ni de F5 APM. |
| Rapport PDF et comparaison | Un rapport PDF à joindre au dossier, et la comparaison de deux conversions : accès ouvert ou fermé, changements. Disponible. Pas pour les load balancers ni F5 APM. |

## Prévu ensuite

| Fonction | Contenu |
|---|---|
| Cisco ASA | Dès qu'un export de maquette est fourni. |
| Check Point | Dès qu'un export de maquette est fourni. |
| IPv6, suite | NAT, tunnels, DHCPv6 et routage dynamique en IPv6. |

L'ordre peut changer selon les fichiers reçus. Aucune date n'est promise.

## Fournir un fichier de test

Utiliser une **maquette**, jamais la conf d'un vrai site : un ticket GitHub est public.

1. Installer le pare-feu dans une machine virtuelle ou sur un équipement de labo, avec des mots de passe jetables.
2. Y mettre, si possible :
   - trois interfaces, dont une vers Internet, et un VLAN ;
   - quelques adresses, un groupe, une plage et un nom DNS ;
   - cinq à dix règles, dont un blocage et une règle désactivée ;
   - une redirection de port, un NAT de sortie et une route statique ;
   - un tunnel IPsec.
3. N'utiliser que des adresses privées, ou `192.0.2.x`, `198.51.100.x` et `203.0.113.x`.
4. Exporter la conf avec la méthode du tableau, et noter la version exacte du logiciel.
5. Retirer mots de passe, clés, certificats, licence et numéro de série. Lire [CONTRIBUTING.md](CONTRIBUTING.md).
6. Ouvrir un ticket « Fichier de test » et y joindre le fichier.

Même un export de trois règles est utile.

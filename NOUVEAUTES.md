# Nouveautés

## À venir

**IPv6, premier lot**

- Depuis Stormshield, FortiGate, Palo Alto, pfSense et OPNsense vers FortiGate, et de FortiGate vers Stormshield : adresses d'interface fixes, objets, groupes mixtes, services ICMPv6, règles de filtrage et routes statiques.
- Les anciennes tables `policy6` et `consolidated` de FortiOS sont lues.
- Vers FortiGate, il faut FortiOS 6.4 ou plus. En dessous, rien n'est écrit en IPv6 et chaque règle perdue est signalée.
- Vers Stormshield, les règles IPv6 passent en tête, suivies de deux blocages. Les numéros des règles IPv4 sont donc décalés. IPv6 est à activer à la main sur le boîtier.
- Si la source a IPv6 coupé, aucune autorisation IPv6 n'est écrite. Si sw1tch ne sait pas, les règles « any vers any » ne sont pas étendues à IPv6. Une règle propre à IPv6 dans ce cas n'est pas écrite du tout, et le rapport la nomme.
- La conf écrite est relue et rejouée en IPv6. La comparaison signale tout écart IPv6. Une retouche qui changerait la partie IPv6 est refusée.
- Restent signalés : NAT IPv6, tunnels en IPv6, DHCPv6, annonces de routeur, routage dynamique, SD-WAN, accès d'administration et adresses `fe80`.
- Jamais essayé sur un équipement réel en IPv6. Un `any` de Stormshield est supposé valoir aussi pour IPv6.

**Corrections**

- Une politique FortiGate qui ne visait qu'IPv6 devenait une règle IPv4 « any vers any ». Elle était annoncée « ACCÈS ÉLARGI ».
- Un service `PING6` faisait passer les services d'une règle à `any`. C'était annoncé aussi.
- pfSense et OPNsense : une règle ou un NAT qui excluait une adresse IPv6 s'ouvrait à tout l'IPv4, sans message. L'autorisation n'est plus ouverte, le NAT n'est plus repris, et le rapport le dit.
- pfSense et OPNsense : une règle ou un NAT qui excluait à la fois un alias vide et une adresse s'appliquait à tout le monde, sans message. L'adresse reste maintenant exclue, et le rapport nomme l'alias vide.
- pfSense et OPNsense : une exception de redirection illisible (alias, port ou protocole inconnu, liste téléchargée, nom DNS, alias avec exclusions) était oubliée, et les redirections suivantes étaient publiées en entier. Celles qu'elle peut concerner ne sont plus converties, et le rapport le dit.
- Stormshield vers FortiGate : une règle sur « internet » ou « tout sauf internet » tient compte des adresses secondaires des interfaces internes. Si l'adresse d'une interface interne est inconnue (DHCP par exemple), un accès élargi ou un blocage incomplet est annoncé, avec le code 2.
- Stormshield vers FortiGate : une règle qui vise un groupe contenant « internet » était écrite avec l'adresse provisoire A_COMPLETER, sans remarque. Elle garde maintenant son sens, et ce qui ne se traduit pas est annoncé.
- Comparaison : en NAT central, une redirection IPv6 changée est signalée comme un risque.

## 0.5.0 (2 janvier 2027)

**Retouches**

- Renommer un objet ou une règle, renommer en lot, fusionner les doublons, modifier une règle : menu « Retouche », ou `--retouches FICHIER` avec la liste exportée en JSON.
- Renommer ou fusionner ne change aucun flux, sinon c'est refusé. Une règle qui ouvre un accès de plus est un risque, avec le code 2. Si sw1tch ne peut pas démontrer qu'une modification n'ouvre rien, il le signale aussi comme un risque.
- Une retouche impossible est ignorée et citée dans le rapport, avec le code 2.
- Pas encore de FortiGate vers FortiGate, ni pour les load balancers et F5 APM.

**Comparaison de deux conversions**

- `sw1tch comparer ancienne.conf nouvelle.conf --sortie resultat`, ou l'écran « Comparer ».
- Accès ouverts et fermés, puis règles, objets, NAT, routes, interfaces et tunnels. Fichiers `comparaison.csv`, et `comparaison.pdf` avec `--pdf`.
- Code 2 si un accès s'ouvre ou si un risque apparaît.

**Rapport PDF**

- `--pdf` écrit `rapport-migration.pdf`, un par VDOM. Bouton « Rapport PDF » dans l'interface.

**Corrections**

- De FortiGate vers FortiGate, le rapport ne demande plus de réactiver un compte qui était déjà désactivé dans la conf lue.
- Un service de la conf qui porte le nom d'un service créé par sw1tch (`tcp_443`), avec un autre port, n'est plus utilisé à sa place.

## 0.4.0 (1er janvier 2027)

**FortiGate vers FortiGate : nouveau modèle ou nouvelle version de FortiOS**

- En ligne de commande : `--vers fortigate`. L'interface propose aussi le choix de la destination. Sans ce choix, une conf FortiGate va vers Stormshield comme avant.
- La conf est gardée bloc par bloc, tous les VDOM dans un seul `fortigate.conf`, avec le rapport CSV.
- Les ports sont renommés partout où ils sont cités. Un port absent de la cible est un risque, avec le code 2.
- Les commandes sont adaptées de FortiOS 6.2 à 7.6.5. Un retour à une version plus ancienne est signalé comme un risque, sans adaptation.
- Les secrets reconnus sont retirés. La liste à ressaisir est dans le rapport.
- Jamais importé sur un vrai FortiGate. Essayer d'abord sur un équipement de test.

**Masquage d'une conf : correction**

- Certaines communautés SNMP des contrôleurs de commutateurs et de points d'accès n'étaient pas masquées, quand leur nom ressemblait à celui d'une interface.
- La table privée (`--table`) recopiait un nom ou un commentaire contenant un mot de passe. Elle ne le fait plus quand le mot de passe est reconnu.
- Plusieurs communautés SNMP d'une même section recevaient le même nom dans la copie. Chacune a maintenant le sien.

**pfSense et OPNsense vers FortiGate : tunnels IPsec site à site**

- Tunnels par politique et routés (VTI). Formats lus : `phase1` et `phase2` de pfSense, ancien format et Swanctl d'OPNsense.
- La clé n'est jamais recopiée. Le champ reste vide, à saisir.
- Tunnels routés : le nom d'interface est gardé, les adresses et les routes sont écrites.
- Règles de l'onglet IPsec : une autorisation va seulement aux tunnels dont les réseaux correspondent. Sans tunnel correspondant, elle n'est pas ouverte et le rapport la nomme. Un blocage vaut pour tous les tunnels.
- Ne sont pas créés : NAT dans le tunnel, AH, algorithmes « default », plusieurs adresses de correspondant, réglages illisibles. Leurs réseaux distants sont bloqués pour que rien ne parte en clair.
- Sortent arrêtés : certificat, mode agressif avec clé partagée, identité keyid, port IKE particulier, groupe de passerelles, deux tunnels vers la même adresse, réglage inconnu, route par défaut dans le tunnel, interrupteur IPsec absent ou éteint alors que des tunnels sont actifs.
- À régler à la main : tunnel par politique et tunnel routé vers des réseaux communs, tunnel routé sans route connue, routage dynamique actif, filtrage OPNsense réglé à moitié, mode transport seul (non repris).
- Postes nomades, OpenVPN et WireGuard restent à refaire. Leurs réseaux lus sont bloqués. IPv6 non repris.
- Codé d'après le code source public, à confirmer avec un vrai export, jamais essayé sur un vrai FortiGate.

**Palo Alto vers FortiGate : tunnels IPsec site à site**

- Lus : IKEv1, IKEv2 et « IKEv2 préféré » (écrit en IKEv2 seul), correspondant par adresse ou par nom, identités, DPD, profils IKE et ESP, PFS, durées de vie, anti-rejeu, proxy-ID avec protocole et ports.
- Sans proxy-ID, le tunnel est écrit avec 0.0.0.0/0 des deux côtés. Les routes et les règles limitent le trafic.
- Le tunnel garde son nom `tunnel.N`, donc ses zones, règles et routes suivent. Chaque route est doublée d'une route « blackhole » pour que rien ne parte en clair si le tunnel est arrêté.
- La clé n'est jamais recopiée. Elle est à saisir.
- Un NAT source vers un tunnel est gardé avec son adresse. Si l'adresse est inconnue, il n'est pas appliqué et le rapport le signale.
- Ne sont pas créés : correspondant dynamique, clés manuelles, satellite GlobalProtect, mode transport, GRE, AH, IPv6, profil absent, proposition sans équivalent.
- Sortent désactivés : certificat, mode agressif, DES, MD5, groupe DH 1, identité keyid ou partielle, réglage inconnu, plusieurs passerelles IKE, plusieurs tunnels sur une même interface, deux tunnels vers le même correspondant.
- Signalés en risque : BGP, OSPF ou RIP derrière un tunnel, règle PBF vers un tunnel, tunnel en secours d'une ligne, règle PBF qui bloque du trafic, tunnel sans aucune route (écrit désactivé), route par défaut par le tunnel alors que le WAN en reçoit une autre en DHCP ou PPPoE.
- À refaire : surveillance du tunnel (`tunnel-monitor`), mode passif (`passive-mode`), MTU et adresse de l'interface du tunnel.
- Jamais essayé sur un vrai équipement.

**Palo Alto vers FortiGate : corrections**

- Un NAT source avec une liste de services était lu comme « tous les services ».
- Des routes étaient parfois prises dans le routeur virtuel d'un autre vsys.
- Une règle PBF qui bloque du trafic est maintenant signalée en risque.
- Le réglage « create-default-route » d'une interface en DHCP ou PPPoE est repris (`defaultgw`).

**Toutes les sources vers FortiGate : WAN en DHCP ou PPPoE**

- Si la route par défaut de la conf mène à un tunnel et que le WAN en reçoit une autre, le rapport le signale en risque.

## 0.3.0 (1er janvier 2027)

**pfSense, OPNsense et Stormshield vers FortiGate : serveurs publiés (correction importante)**

Défaut présent dans toutes les versions, de la 0.1.0 à la 0.2.1. Une VIP était écrite sans la limite d'interface de sa redirection, et souvent sans alerte : code 0, parfois « 1 écart à vérifier ».

- **Serveur ouvert à une interface de trop, Internet compris.** Il faut une redirection limitée à une interface (par exemple LAN), et une règle qui autorise l'adresse publique depuis d'autres : règle flottante ou de groupe sur pfSense et OPNsense, règle sans interface d'entrée ou à plusieurs interfaces sur Stormshield.
- **Mauvais serveur.** Il faut deux redirections de la même adresse et du même port, une par interface, vers deux serveurs.
- **Blocage perdu (Stormshield).** Un blocage d'une adresse publiée ne gardait que les ports redirigés : une règle placée plus bas pouvait laisser passer les autres. Un blocage large sur un port pouvait aussi manquer une redirection qui change ce port. Dans nos essais, le premier cas donnait déjà le code 2 ; le second sortait en code 0.
- **Blocage sans effet.** Quand l'adresse d'une interface manquait, un blocage vers une machine de ce réseau pouvait être écrit avec la sortie WAN, et ne jouait pas. Il vaut maintenant pour toutes les interfaces. Une autorisation dans le même cas est signalée « à vérifier ».
- Le cas le plus courant, redirection et règle sur le même WAN, sans règle de blocage, n'est pas touché.

**Conf déjà convertie : quoi vérifier.** Sur le FortiGate, pour chaque VIP, ouvrir les politiques qui la citent dans « dstaddr ». Leur « srcintf » ne doit contenir que les interfaces de la redirection d'origine : ni `any`, ni une interface de plus. Chercher aussi deux VIP de même « extip » et de même port. Au moindre doute, convertir à nouveau avec cette version et comparer.

Maintenant :

- la VIP porte ses interfaces (`srcintf-filter`), et ses politiques aussi. Pour les autres interfaces, la règle garde l'adresse publique simple, au même rang : un blocage garde son rang ;
- `srcintf-filter` n'est confirmé par Fortinet qu'à partir de FortiOS 7.4 : en dessous, le rapport dit « RISQUE », avec le code 2 ;
- deux VIP qui se disputent les mêmes flux, ou une VIP qui passe par un lien SD-WAN (non limitée), sont signalées ;
- la conf écrite est relue pour suivre chaque adresse publiée jusqu'au serveur. Un accès en trop ou un mauvais serveur donne « accès élargi » et le code 2. Ce contrôle essaie une partie des flux et peut rater des erreurs. Si la conf est trop grosse pour essayer chaque adresse depuis chaque réseau, le rapport dit « RISQUE », avec le code 2. Une conf sans adresses d'interface est contrôlée aussi ; si rien ne permet de conclure, c'est un « RISQUE » qui nomme les interfaces à compléter ;
- dans l'autre sens, le `srcintf-filter` d'une conf FortiGate est lu : la règle et le NAT sont limités à ces interfaces.

**Palo Alto vers FortiGate**

- Nouvelle source : `running-config.xml` de PAN-OS. Règles, objets, zones, NAT, interfaces et routes statiques. À confirmer avec un vrai export.
- Une application, un utilisateur, une catégorie d'URL ou un planning ne se traduit pas : la règle reste active et le rapport dit « ACCÈS ÉLARGI ». Six applications courantes deviennent leur port par défaut.
- Second contrôle : le fichier d'origine est relu à part, et des flux d'essai y sont comparés à la conf produite (décision, adresse et port atteints). Ce contrôle essaie une partie des flux, sans le NAT source, et peut rater des erreurs.
- Panorama, commandes `set` et modèles à compléter : refusés avec la raison. Le masquage refuse aussi ces fichiers.

**FortiGate à plusieurs VDOM**

- Tous les VDOM sont convertis en une fois, chacun dans son dossier, pour son propre Stormshield. Avant, seul le premier l'était. Une synthèse, `synthese-vdom.csv`, les résume. `--vdom NOM` n'en convertit qu'un, comme avant.
- Liens entre VDOM, ports partagés, VDOM désactivés, vides ou en mode transparent : signalés dans la synthèse et dans le rapport de chaque VDOM concerné.
- Un VDOM désactivé, en mode transparent ou filtré par des politiques de sécurité (NGFW « policy-based ») est signalé, même converti seul. Les deux derniers le sont aussi sur un FortiGate sans VDOM.

**Règles FortiGate**

- Un service qui impose un port source garde maintenant ses ports de destination. Avant, la règle s'ouvrait à tous les services. Le port source perdu reste signalé « Accès élargi », avec le code 2.
- Une sauvegarde faite depuis un seul VDOM est annoncée : les autres VDOM n'y sont pas.

**pfSense et OPNsense : DHCP**

- Serveurs DHCP convertis vers FortiGate : ISC, Kea et dnsmasq, avec plages, passerelle, DNS, domaine, bail et réservations. Avant, ils étaient seulement signalés. Seul le service en marche est repris, et une interface n'a jamais deux serveurs.
- Relais DHCP convertis, à l'ancien et au nouvel emplacement d'OPNsense.
- Un serveur réservé aux machines connues le reste. « Static ARP » et les refus par début d'adresse MAC n'ont pas d'équivalent : signalés « Accès élargi », avec le code 2.

**Modèles FortiGate**

- Ports proposés pour 13 modèles FortiGate de plus (40F-3G4G, 80F-POE, FortiWiFi 40F, 60F, 80F-2R…), d'après les confs d'usine de FortiOS 7.4.1 : 84 modèles F et G sur 113. Les regroupements d'usine (`internal`, `lan`) sont signalés sur 13 autres modèles : leurs ports sont à libérer avant l'import.
- Le modem cellulaire (`wwan`) n'est jamais présenté comme un port réseau ordinaire.

## 0.2.1 (28 décembre 2026)

Correction conseillée à tous ceux qui convertissent une conf FortiGate. Défauts trouvés avec une vraie conf FortiOS 7.6.

> **Version bêta.** Aucune conf produite n'a encore été importée sur un équipement réel. Tout relire et passer par un équipement de test avant la production.

- **FortiGate : une politique expirée (`policy-expiry`) était recréée active.** Le FortiGate ne l'appliquait plus : l'accès était donc rouvert, avec un simple « à vérifier ». Elle sort maintenant désactivée, comme dans la source. Si la date est à venir, l'accès est signalé « Accès élargi », avec le code 2.
- FortiGate : le déchiffrement SSL à recréer est signalé d'après la définition du profil, et plus d'après son nom.
- SD-WAN : une sonde vers les serveurs DNS du FortiGate est nommée dans le rapport.

## 0.2.0 (28 décembre 2026)

L'accès distant : le VPN SSL se convertit, vers un autre pare-feu ou vers F5 APM.

> **Version bêta.** Jamais testée sur un équipement réel. Tout relire et passer par un équipement de test avant la production.

**Accès distant (VPN SSL)**

- FortiGate → Stormshield : il reste un VPN SSL.
- Stormshield → FortiGate : il devient un IPsec IKEv2, car le mode tunnel du VPN SSL n'existe plus à partir de FortiOS 7.6.3. Le client est à changer sur chaque PC.
- FortiGate → F5 BIG-IP APM : profils SSL, serveurs LDAP et RADIUS et ACL en texte. La politique d'accès se construit à la main, avec les étapes fournies ; l'accès reste fermé en attendant.
- Vers F5 APM, l'interface de sortie d'une politique devient les réseaux qui sont derrière, d'après les routes.

**Sécurité**

- Une authentification qui ne se traduit pas laisse l'accès distant fermé, et le rapport dit pourquoi.
- De pare-feu à pare-feu, un second facteur exigé de tous ou d'un groupe ferme l'accès. Exigé d'un seul utilisateur, il est signalé, avec le code 2.
- De pare-feu à pare-feu, un contrôle du poste perdu est signalé « ACCÈS ÉLARGI ». Vers F5 APM, il bloque l'accès.

**Lecture des confs FortiGate**

- Sections répétées et commandes `append`, `unset`, `delete`, `move` appliquées dans l'ordre. Une politique définie deux fois garde la dernière version, comme sur l'équipement, et le doute est signalé : convertir deux confs séparément, pas dans le même fichier.
- Une section entière collée par erreur au milieu d'une règle ne fait plus perdre les règles suivantes : elles sont lues, et le doute est signalé, avec le code 2.

## 0.1.1 (27 décembre 2026)

Correction conseillée à tous ceux qui convertissent une conf FortiGate.

- FortiGate : si un `next` ou un `end` manque dans la conf (copier-coller incomplet, fichier abîmé), les règles suivantes disparaissaient sans alerte. Elles sont maintenant lues à leur place, et l'endroit du doute sort en tête du rapport, avec le code de retour 2. Une sauvegarde normale n'était pas touchée.

## 0.1.0 (27 décembre 2026)

Première version à télécharger, pour Windows, Linux et macOS. Un seul programme, sans installation. La conf reste sur le PC.

> **Version bêta.** Jamais testée sur un équipement réel. Tout relire et passer par un équipement de test avant la production.

**Pare-feu**

- Stormshield ⇄ FortiGate : objets, règles, NAT, interfaces, VLAN, agrégats, routes, IPsec site à site, BGP, OSPF, SD-WAN, utilisateurs, groupes, LDAP et RADIUS.
- pfSense et OPNsense → FortiGate : règles, alias, NAT, interfaces et routes. À confirmer avec un vrai export.
- Choix des ports de l'équipement cible, d'après son modèle ou sa conf. Les noms de ports sont confirmés pour 71 modèles FortiGate F et G sur 113, partiels pour les 42 autres.

**Load balancers**

- HAProxy, nginx et Apache → F5 LTM et FortiADC.

**Sécurité**

- Aucune règle désactivée par la conversion : ce qui ne se traduit pas devient `any` et sort en tête du rapport, « ACCÈS ÉLARGI ».
- Contre-vérification de la conf produite, avec des flux d'essai avant et après.
- Mots de passe et clés jamais recopiés : ils sont à ressaisir sur la cible.
- Masquage d'une conf avant de la partager.

**Documentation**

- [Manuel en ligne](https://samhan-io.github.io/sw1tch/manuel/) : installation, première conversion, une page par produit, toutes les options.

**À savoir**

- Les programmes ne sont pas signés : Windows et macOS affichent un avertissement au premier lancement. Le guide `INSTALLER.md`, dans l'archive, explique quoi faire et comment vérifier la somme SHA-256.
- Interface en français.

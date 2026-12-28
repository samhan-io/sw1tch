# Nouveautés

## À venir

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

Première version à télécharger, pour Windows, Linux et macOS. Un seul programme, rien à installer, rien ne sort du PC.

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

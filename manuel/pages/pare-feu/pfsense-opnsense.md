# pfSense et OPNsense vers FortiGate

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Tout relire, puis essayer sur un équipement de test avant la production.

!!! warning "À confirmer avec un vrai export"

    Lecture et conversion sont codées d'après le code source public des deux produits. Relire chaque règle.

## Exporter la source

| Produit | Menu |
|---|---|
| pfSense | Diagnostics > Backup & Restore |
| OPNsense | System > Configuration > Backups |

Télécharger `config.xml` **sans cocher le chiffrement**.

## Convertir

Dans l'interface : « pfSense → FortiGate » ou « OPNsense → FortiGate ». Le produit est reconnu tout seul.

```
sw1tch convertir exemples/pfsense.xml --sortie resultat-pf
sw1tch convertir exemples/opnsense.xml --sortie resultat-opn
```

## Ce qui est converti

| Élément | Remarque |
|---|---|
| Interfaces | VLAN, agrégats, ponts, PPPoE, adresses virtuelles |
| Alias | Dont les alias fournis par le produit (`_private4_`, `__lan_network`…) |
| Règles | D'interface, de groupe et flottantes. OPNsense : ancien et nouvel emplacement |
| NAT | Redirections de ports, un pour un, sortant |
| Routes et passerelles | |
| [IPv6](ipv6.md) | Adresses fixes, règles et routes statiques |
| Serveurs DHCP | ISC, Kea et dnsmasq : plages, passerelle, DNS, domaine, bail, réservations, WINS, serveur de temps. Dans `fortigate-reseau.conf` |
| Relais DHCP | Serveurs de chaque interface, dans `fortigate-interfaces.conf` |
| Tunnels IPsec site à site | Par politique et routés (VTI). Voir plus bas |

## Ce qui ne l'est pas

VPN des postes nomades, OpenVPN et WireGuard (à refaire ; leurs réseaux lus sont bloqués pour que rien ne parte en clair), service DNS, DHCP en IPv6, le NAT et les tunnels en [IPv6](ipv6.md), QoS, extensions, comptes. Pas de routage dynamique. Ces fichiers ne vont pas vers Stormshield.

## Tunnels IPsec

!!! warning "À confirmer avec un vrai export"

    Codé d'après le code source public, jamais essayé sur un vrai FortiGate.

Formats lus : `phase1` et `phase2` de pfSense, ancien format et Swanctl d'OPNsense. La clé n'est jamais recopiée : le champ reste vide, à saisir.

Pour les tunnels routés (VTI), le nom d'interface est gardé, et les adresses et les routes sont écrites.

### Règles de l'onglet IPsec

| Règle | Ce que fait sw1tch |
|---|---|
| Autorisation | Appliquée aux seuls tunnels dont les réseaux correspondent |
| Autorisation sans tunnel correspondant | Non ouverte, nommée au rapport |
| Blocage | Appliqué à tous les tunnels |

### Tunnels non créés ou arrêtés

| Sortie | Cas |
|---|---|
| Non créé, réseaux distants bloqués pour que rien ne parte en clair | NAT dans le tunnel, AH, algorithmes « default », plusieurs adresses de correspondant, réglages illisibles |
| Écrit arrêté | Certificat, mode agressif avec clé partagée, identité keyid, port IKE particulier, groupe de passerelles, deux tunnels vers la même adresse, réglage inconnu, route par défaut dans le tunnel, interrupteur IPsec absent ou éteint alors que des tunnels sont actifs |
| À régler à la main | Tunnel par politique et tunnel routé vers des réseaux communs, tunnel routé sans route connue, routage dynamique actif, filtrage OPNsense réglé à moitié, mode transport seul (non repris) |

Les tunnels en IPv6 ne sont pas repris.

## Sur la cible

Sauvegarder, puis importer sur un équipement de test dans l'ordre de [Fichiers produits](../reference/fichiers.md).

## Pièges

| Sujet | Ce que fait sw1tch |
|---|---|
| Ordre | Les règles flottantes passent en premier. Sans « quick », elles sont écrites à la fin, à l'envers |
| NAT | pf filtre après la redirection : les règles d'un serveur publié visent son adresse publique. Un blocage est ajouté si une règle plus large pouvait rattraper ces flux |
| Règles automatiques | Blocage des réseaux privés et accès d'administration écrits. La liste « bogons » n'est pas dans la sauvegarde |
| Règle sans effet (alias vide, interface éteinte) | Non écrite, mais nommée au rapport |
| Blocage non compris | Compté comme perdu, code 2 |
| Listes téléchargées, pays, planning, port source, portail captif | Règle active, élargissement signalé |
| Plusieurs services DHCP | Seul celui en marche est repris. Si deux l'étaient sur une interface, un seul est gardé : Kea, puis dnsmasq, puis ISC. S'il ne peut pas être écrit, l'autre ne prend pas sa place, sauf si le premier n'avait ni plage, ni réservation, ni restriction. Le rapport nomme les deux |
| DNS des postes | Sans réglage, pfSense et OPNsense annoncent le pare-feu lui-même : activer le service DNS du FortiGate sur ce port (`config system dns-server`) |
| DHCP réservé aux machines connues | Reste fermé aux autres (`mac-acl-default-action block`) |
| « Static ARP », refus par début d'adresse MAC | Sans équivalent : accès élargi signalé, code 2 |
| Plage réservée à côté d'une plage libre | Non reprise : le FortiGate n'a qu'une liste de machines par serveur |
| Plus de 200 réservations | Signalé : un FortiGate en accepte 10 à 200 selon le modèle (FortiOS 6.0) |
| Bail hors de 300 à 8640000 secondes, domaine de plus de 35 caractères | Bail ramené à la limite ; domaine non écrit, signalé |
| Kea réservé à une option DHCP, ou réglé à la main | Serveur non écrit, signalé |
| Autres options DHCP | Nommées au rapport, à refaire |
| Passerelle imposée | Règle limitée à l'interface de cette passerelle ; routage par politique à refaire |

Extrait réel du rapport de l'exemple pfSense :

```
"À régler avant la mise en production";"5";"Vers partenaires";"Politique 7";"Accès élargi";"Serveur_web → Partenaires, tcp_443"
```

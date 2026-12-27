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

## Ce qui ne l'est pas

Tunnels IPsec, OpenVPN et WireGuard (à refaire ; leurs réseaux sont bloqués pour que rien ne parte en clair), serveurs DHCP et DNS, IPv6, QoS, extensions, comptes. Pas de routage dynamique. Ces fichiers ne vont pas vers Stormshield.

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
| Passerelle imposée | Règle limitée à l'interface de cette passerelle ; routage par politique à refaire |

Extrait réel du rapport de l'exemple pfSense :

```
"À régler avant la mise en production";"5";"Vers partenaires";"Politique 7";"Accès élargi";"Serveur_web → Partenaires, tcp_443"
```

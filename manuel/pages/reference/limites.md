# Limites connues

!!! warning

    Testé sur des confs fictives seulement, jamais sur un équipement réel.

## Non converti

| Domaine | Éléments |
|---|---|
| VPN | Mode web du VPN SSL, IPsec pour postes nomades, tunnels par politique ou routés |
| Sécurité | Plannings, profils de sécurité |
| Réseau | RIP, IS-IS |
| [IPv6](../pare-feu/ipv6.md) | NAT, tunnels, DHCPv6, annonces de routeur, routage dynamique, SD-WAN, accès d'administration, adresses `fe80` |
| Interfaces | Tunnel, Wi-Fi, VRF, VRRP, EMAC VLAN, QinQ, administration vers Stormshield. Les tunnels routés de pfSense et d'OPNsense, et les tunnels de Palo Alto, gardent leur nom d'interface |
| Load balancer | Politique d'accès F5 APM (à construire à la main), contenu servi sur place, authentification |

## À savoir

- Une interface absente ou non créée est nommée sur chaque règle qui la cite : l'import de cette règle échouera tant que ce n'est pas corrigé.
- Un port physique sans adresse, VLAN ni agrégat n'est pas repris, mais il est listé.
- Pont avec un port externe : « internet » y devient « tout sauf les réseaux internes ».
- DHCP : un seul réseau et une seule liste de machines par interface côté FortiGate. DHCP en IPv6 non repris. Sans indication d'activité sur Stormshield, le serveur sort désactivé. Rien n'est distribué ni relayé côté externe.
- IPv6 : jamais essayé sur un équipement réel. Vers Stormshield, un `any` est supposé valoir aussi pour IPv6.
- Portail captif : non repris. Les règles restent actives sans authentification, et c'est signalé.
- Le format CSV des règles Stormshield a été reconstitué sans liste officielle des colonnes. Les colonnes inconnues sont signalées.
- Sauvegardes `.na` : illisibles.
- La contre-vérification essaie une partie des flux et peut rater des erreurs.
- FortiGate à plusieurs VDOM : un Stormshield par VDOM. Les liens entre VDOM, les ports partagés et le mode transparent sont signalés, à refaire à la main.
- FortiGate vers FortiGate : jamais importé sur un vrai FortiGate. HA, commutateur matériel, FortiSwitch, points d'accès, FortiToken, Security Fabric et licences sont à refaire. Un retour à une version plus ancienne n'est pas adapté. Voir [la page](../pare-feu/fortigate-fortigate.md#signale-sans-etre-converti) pour ce qui est seulement signalé.
- Palo Alto : applications (App-ID), utilisateurs, catégories d'URL, HIP et plannings ne se traduisent pas ; la règle reste active et c'est signalé. Un seul vsys et une seule table de routage à la fois. Panorama et les commandes `set` sont refusés.
- SonicWall, Sophos : non pris en charge. Il manque un fichier de test ([feuille de route](https://github.com/samhan-io/sw1tch/blob/main/FEUILLE-DE-ROUTE.md)).
- Retouches, comparaison et rapport PDF : pas pour les load balancers ni F5 APM.
- [Retouches](../outils/retouches.md) : pas de FortiGate vers FortiGate. Une règle ne se supprime pas et ne se déplace pas.
- [Comparaison](../outils/comparaison.md) : les flux d'essai sont des échantillons. Une partie de la conf n'est comparée que par le texte des fichiers.

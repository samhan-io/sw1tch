# Nouveautés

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

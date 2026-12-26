# Bascule

Traduire la conf d'un équipement réseau vers un autre, directement dans le navigateur.

Première conversion disponible : règles de pare-feu **Stormshield ⇄ FortiGate**, dans les deux sens. D'autres équipements sont envisagés, y compris hors pare-feu.

> **Version bêta.** Testée sur des confs fictives, jamais sur un équipement réel. Tout relire et passer par un équipement de test avant la production.

*English: browser-based, two-way firewall rule converter between Stormshield SNS and FortiGate. No upload, no dependency. Beta, not yet validated on real devices. Interface in French.*

![Conversion d'une conf Stormshield vers FortiGate](docs/conversion.jpg)

## Principes

- **Rien ne sort de la page.** Pas de serveur, pas de dépendance, et les connexions sortantes sont bloquées par la page elle-même.
- **Ne jamais élargir un accès en silence.** Une règle qui ne peut pas être traduite fidèlement sort désactivée et signalée.
- **Contre-vérification.** La conf produite est relue, puis des flux d'essai sont comparés entre l'avant et l'après, NAT compris. Un accès élargi s'affiche en rouge dès la fin de la conversion.

## Utilisation

1. Télécharger le dépôt et ouvrir `index.html` dans un navigateur récent.
2. Ouvrir ses fichiers, coller une conf, ou cliquer sur « Charger un exemple ».
3. Compléter le tableau des interfaces (adresse et côté WAN), puis convertir à nouveau.
4. Relire les règles « À vérifier » et « À la main », puis télécharger le résultat.

| Sens | En entrée | En sortie |
|---|---|---|
| Stormshield → FortiGate | Objets et règles en CSV, commandes CLI `CONFIG …` | Script FortiOS |
| FortiGate → Stormshield | Sauvegarde `.conf` ou `show full-configuration` | Commandes CLI, objets en CSV |

![Rapport règle par règle](docs/rapport.jpg)

## Ce qui est converti

Objets réseau (machines, réseaux, plages, FQDN), groupes, services, règles de filtrage, NAT source et destination, routes statiques. L'outil signale aussi les règles masquées ou redondantes, les services exposés et les objets inutilisés.

## Limites connues

- Non convertis : VPN IPsec et SSL, utilisateurs, plannings, profils de sécurité, IPv6, routage dynamique, réglages d'interfaces.
- Les sauvegardes Stormshield `.na` ne sont pas lisibles : exporter en CSV.
- Le format CSV des règles Stormshield a été reconstitué sans liste officielle des colonnes. Les colonnes inconnues sont signalées.
- La contre-vérification couvre le filtrage et le NAT, par échantillonnage : elle repère des erreurs, elle ne prouve pas leur absence. Sans adresses d'interfaces, elle est moins sûre.

## Tests

Ouvrir `tests.html` dans un navigateur : le résultat s'affiche en haut de la page.

## Aider le projet

Le plus utile : des extraits de vraies confs **anonymisés**. Lire d'abord [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

[GPLv3](LICENSE). Projet indépendant, sans lien avec Stormshield ni Fortinet. Les noms cités sont des marques de leurs propriétaires.

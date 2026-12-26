# Bascule

Traduire la conf d'un équipement réseau vers un autre, sur son propre PC. Un seul fichier `bascule.exe`, écrit en Rust, rien à installer.

Première conversion disponible : règles de pare-feu **Stormshield ⇄ FortiGate**, dans les deux sens. D'autres équipements sont envisagés, y compris hors pare-feu.

> **Version bêta.** Testée sur des confs fictives, jamais sur un équipement réel. Tout relire et passer par un équipement de test avant la production.

*English: local, two-way firewall rule converter between Stormshield SNS and FortiGate, written in Rust. No upload, no dependency. Beta, not yet validated on real devices. Interface in French.*

![Conversion d'une conf Stormshield vers FortiGate](docs/conversion.jpg)

## Principes

- **Rien ne sort du PC.** L'interface s'affiche dans le navigateur, mais elle ne parle qu'à `bascule.exe`, sur l'adresse locale 127.0.0.1. Aucune bibliothèque externe, aucun appel réseau.
- **Ne jamais élargir un accès en silence.** Une règle qui ne peut pas être traduite fidèlement sort désactivée et signalée.
- **Contre-vérification.** La conf produite est relue, puis des flux d'essai sont comparés entre l'avant et l'après, NAT compris. Un accès élargi s'affiche en rouge dès la fin de la conversion.

## Utilisation

1. Compiler Bascule (voir plus bas), puis lancer `bascule.exe` : l'interface s'ouvre dans le navigateur. Fermer la fenêtre noire pour quitter.
2. Ouvrir ses fichiers, coller une conf, ou cliquer sur « Exemple ».
3. Compléter le tableau des interfaces (adresse et côté WAN), puis convertir à nouveau.
4. Relire les règles « À vérifier » et « À la main », puis télécharger le résultat.

En ligne de commande :

```
bascule convertir objets.csv regles.csv --interfaces interfaces.txt --sortie resultat
```

Le sens est reconnu tout seul. `interfaces.txt` contient une interface par ligne, par exemple `out;wan1;203.0.113.2/29;wan`. Voir `bascule --aide` pour les autres options.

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

## Compiler et tester

Avec [Rust](https://rustup.rs) :

```
cargo build --release
cargo test --release
```

Le programme se trouve ensuite dans `target/release/`. Sous Windows, si l'assemblage échoue avec `LNK1104`, le chemin du dossier est trop long : placer le dépôt plus près de la racine du disque.

## Aider le projet

Le plus utile : des extraits de vraies confs **anonymisés**. Lire d'abord [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

[GPLv3](LICENSE). Projet indépendant, sans lien avec Stormshield ni Fortinet. Les noms cités sont des marques de leurs propriétaires.

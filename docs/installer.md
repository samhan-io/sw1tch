# Installer sw1tch

sw1tch est un seul programme. Il n'y a pas d'installeur : on le décompresse et on le lance.

> **Version bêta.** Jamais testée sur un équipement réel. Tout relire avant d'importer.

## Choisir le fichier

Les fichiers sont sur la page [Releases](https://github.com/samhan-io/sw1tch/releases). Si la page est vide, aucune version n'est encore publiée : [compiler soi-même](https://github.com/samhan-io/sw1tch#compiler-et-tester).

`X.Y.Z` est le numéro de version.

| Système | Fichier |
|---|---|
| Windows 64 bits (Intel ou AMD) | `sw1tch-vX.Y.Z-windows-x64.zip` |
| Linux 64 bits (Intel ou AMD) | `sw1tch-vX.Y.Z-linux-x64.tar.gz` |
| macOS, puce Apple | `sw1tch-vX.Y.Z-macos-arm64.tar.gz` |
| macOS, processeur Intel | `sw1tch-vX.Y.Z-macos-x64.tar.gz` |

Télécharger aussi le fichier `SHA256SUMS`, dans le même dossier.

Chaque version sort en même temps pour les trois systèmes. Ce qui change est dans [NOUVEAUTES.md](https://github.com/samhan-io/sw1tch/blob/main/NOUVEAUTES.md).

## Vérifier la somme SHA-256

La vérification montre que le fichier reçu est bien celui de la release. Elle ne prouve pas que le programme est sûr : `SHA256SUMS` vient de la même page.

### Windows

Dans PowerShell, dans le dossier des téléchargements :

```powershell
Get-FileHash .\sw1tch-vX.Y.Z-windows-x64.zip -Algorithm SHA256
Get-Content .\SHA256SUMS
```

Les deux sommes doivent être identiques. Les majuscules et minuscules ne comptent pas.

### Linux

```sh
sha256sum --ignore-missing -c SHA256SUMS
```

### macOS

```sh
shasum -a 256 --ignore-missing -c SHA256SUMS
```

Sous Linux et macOS, la ligne du fichier doit finir par `OK`. **Si la somme est différente, ne pas lancer le programme.**

## Lancer sur Windows

1. Clic droit sur le `.zip`, puis « Extraire tout ».
2. Ouvrir le dossier, puis lancer `sw1tch.exe`.
3. L'interface s'ouvre dans le navigateur. Fermer la fenêtre noire pour quitter.

**Avertissement Windows.** Le programme n'est pas signé. Windows peut afficher « Windows a protégé votre ordinateur », avec un éditeur inconnu. Pour continuer : « Informations complémentaires », puis « Exécuter quand même ».

Il faut le faire seulement si la somme SHA-256 est bonne et si vous faites confiance à ce projet.

Sur un poste d'entreprise, ou avec le « Contrôle intelligent des applications » de Windows 11, le programme peut être bloqué sans bouton pour passer outre. Un antivirus peut aussi le bloquer. Ne pas désactiver une protection pour cela : demander à l'équipe informatique, ou compiler soi-même.

## Lancer sur Linux

```sh
tar -xzf sw1tch-vX.Y.Z-linux-x64.tar.gz
cd sw1tch-vX.Y.Z-linux-x64
./sw1tch
```

Si le navigateur ne s'ouvre pas, copier l'adresse affichée dans le terminal. Ctrl+C pour quitter.

## Lancer sur macOS

```sh
tar -xzf sw1tch-vX.Y.Z-macos-arm64.tar.gz
cd sw1tch-vX.Y.Z-macos-arm64
./sw1tch
```

Sur un Mac Intel, remplacer `arm64` par `x64`. Ctrl+C pour quitter.

**Avertissement macOS.** Le programme n'est ni signé par un développeur identifié, ni vérifié par Apple. macOS peut le bloquer au premier lancement : Apple ne peut pas vérifier qu'il est sans logiciel malveillant.

Pour l'autoriser, après avoir vérifié la somme SHA-256 :

1. Essayer de lancer `sw1tch`, puis fermer le message.
2. Ouvrir « Réglages Système », puis « Confidentialité et sécurité ».
3. En bas de la page, cliquer sur « Ouvrir quand même », puis confirmer.

Autre solution, dans le Terminal. Elle retire la marque « téléchargé d'Internet » de ce seul fichier, donc le contrôle de macOS ne se fait plus pour lui :

```sh
xattr -d com.apple.quarantine sw1tch
```

Les libellés peuvent changer selon la version de macOS. Sur un Mac géré par une entreprise, l'autorisation peut être impossible.

## Désinstaller

Supprimer le dossier. sw1tch n'installe rien.

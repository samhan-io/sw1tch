# Installer sur macOS

!!! warning "Aucune version n'est publiée pour l'instant"

    Pour le moment, il faut [compiler depuis les sources](../aide/compiler.md). La suite de cette page servira dès la première version publiée.

## Avec une version publiée

| Mac | Fichier |
|---|---|
| Puce Apple | `sw1tch-vX.Y.Z-macos-arm64.tar.gz` |
| Processeur Intel | `sw1tch-vX.Y.Z-macos-x64.tar.gz` |

Prendre aussi `SHA256SUMS`, sur la page [Releases](https://github.com/samhan-io/sw1tch/releases).

1. Vérifier la somme. La ligne du fichier doit finir par `OK`.

    ```sh
    shasum -a 256 --ignore-missing -c SHA256SUMS
    ```

2. Décompresser et lancer (sur un Mac Intel, remplacer `arm64` par `x64`) :

    ```sh
    tar -xzf sw1tch-vX.Y.Z-macos-arm64.tar.gz
    cd sw1tch-vX.Y.Z-macos-arm64
    ./sw1tch
    ```

3. Ctrl+C pour quitter.

!!! danger "Somme différente"

    Ne pas lancer le programme.

## Avertissement macOS

Le programme n'est ni signé par un développeur identifié, ni vérifié par Apple. macOS peut le bloquer au premier lancement. Après avoir vérifié la somme :

1. Essayer de lancer `sw1tch`, puis fermer le message.
2. Ouvrir « Réglages Système », puis « Confidentialité et sécurité ».
3. En bas de la page, cliquer sur « Ouvrir quand même », puis confirmer.

Autre solution, dans le Terminal. Elle retire la marque « téléchargé d'Internet » de ce seul fichier, et macOS ne le contrôle plus :

```sh
xattr -d com.apple.quarantine sw1tch
```

Les libellés peuvent changer selon la version de macOS. Sur un Mac géré par une entreprise, l'autorisation peut être impossible.

## Désinstaller

Supprimer le dossier.

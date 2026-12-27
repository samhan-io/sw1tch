# Installer sur Linux

!!! warning "Aucune version n'est publiée pour l'instant"

    Pour le moment, il faut [compiler depuis les sources](../aide/compiler.md). La suite de cette page servira dès la première version publiée.

## Avec une version publiée

Sur la page [Releases](https://github.com/samhan-io/sw1tch/releases), prendre `sw1tch-vX.Y.Z-linux-x64.tar.gz` (64 bits, Intel ou AMD) et `SHA256SUMS`. `X.Y.Z` est le numéro de version.

1. Vérifier la somme. La ligne du fichier doit finir par `OK`.

    ```sh
    sha256sum --ignore-missing -c SHA256SUMS
    ```

2. Décompresser et lancer :

    ```sh
    tar -xzf sw1tch-vX.Y.Z-linux-x64.tar.gz
    cd sw1tch-vX.Y.Z-linux-x64
    ./sw1tch
    ```

3. Si le navigateur ne s'ouvre pas, copier l'adresse affichée dans le terminal. Ctrl+C pour quitter.

!!! danger "Somme différente"

    Ne pas lancer le programme.

## Désinstaller

Supprimer le dossier.

# Installer sur Linux

## Télécharger et lancer

Dernière version : [0.4.0](https://github.com/samhan-io/sw1tch/releases/tag/v0.4.0). On peut aussi [compiler depuis les sources](../aide/compiler.md).

Sur la page [Releases](https://github.com/samhan-io/sw1tch/releases), prendre `sw1tch-v0.4.0-linux-x64.tar.gz` (64 bits, Intel ou AMD) et `SHA256SUMS`.

1. Vérifier la somme. La ligne du fichier doit finir par `OK`.

    ```sh
    sha256sum --ignore-missing -c SHA256SUMS
    ```

2. Décompresser et lancer :

    ```sh
    tar -xzf sw1tch-v0.4.0-linux-x64.tar.gz
    cd sw1tch-v0.4.0-linux-x64
    ./sw1tch
    ```

3. Si le navigateur ne s'ouvre pas, copier l'adresse affichée dans le terminal. Ctrl+C pour quitter.

!!! danger "Somme différente"

    Ne pas lancer le programme.

## Désinstaller

Supprimer le dossier.

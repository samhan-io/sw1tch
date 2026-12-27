# Installer sur Windows

sw1tch n'a pas d'installeur : on le décompresse et on le lance.

!!! warning "Aucune version n'est publiée pour l'instant"

    Pour le moment, il faut [compiler depuis les sources](../aide/compiler.md). La suite de cette page servira dès la première version publiée.

## Avec une version publiée

Les fichiers seront sur la page [Releases](https://github.com/samhan-io/sw1tch/releases). `X.Y.Z` est le numéro de version.

1. Télécharger `sw1tch-vX.Y.Z-windows-x64.zip` (Windows 64 bits, Intel ou AMD) et le fichier `SHA256SUMS`.
2. Vérifier la somme, dans PowerShell, dans le dossier des téléchargements :

    ```powershell
    Get-FileHash .\sw1tch-vX.Y.Z-windows-x64.zip -Algorithm SHA256
    Get-Content .\SHA256SUMS
    ```

    Les deux sommes doivent être identiques. Majuscules et minuscules ne comptent pas.

3. Clic droit sur le `.zip`, puis « Extraire tout ».
4. Ouvrir le dossier et lancer `sw1tch.exe`.
5. L'interface s'ouvre dans le navigateur. Fermer la fenêtre noire pour quitter.

!!! danger "Somme différente"

    Ne pas lancer le programme.

## Avertissement Windows

Le programme n'est pas signé. Windows peut afficher « Windows a protégé votre ordinateur ». Pour continuer : « Informations complémentaires », puis « Exécuter quand même ». À faire seulement si la somme est bonne et si vous faites confiance à ce projet.

Sur un poste d'entreprise, ou avec le « Contrôle intelligent des applications » de Windows 11, le programme peut être bloqué. Ne pas désactiver une protection pour cela : demander à l'équipe informatique, ou compiler soi-même.

La somme montre que le fichier reçu est celui de la version publiée. Elle ne prouve pas que le programme est sûr.

## Désinstaller

Supprimer le dossier. sw1tch n'installe rien.

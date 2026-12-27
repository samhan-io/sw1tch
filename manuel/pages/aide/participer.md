# Participer

sw1tch est libre (GPLv3), et toute aide compte, même sans coder.

| Aide | Où |
|---|---|
| Raconter un essai sur un équipement de test | [ticket 1](https://github.com/samhan-io/sw1tch/issues/1) |
| Fournir un export de maquette (SonicWall, Sophos, Palo Alto, pfSense, OPNsense) | [feuille de route](https://github.com/samhan-io/sw1tch/blob/main/FEUILLE-DE-ROUTE.md) |
| Signaler une règle mal traduite, proposer une idée | [tickets](https://github.com/samhan-io/sw1tch/issues/new/choose) |
| Coder | [CONTRIBUTING.md](https://github.com/samhan-io/sw1tch/blob/main/CONTRIBUTING.md) |

Lire d'abord [Obtenir de l'aide](obtenir-de-l-aide.md) pour anonymiser.

## Proposer du code

1. Copier le dépôt, créer une branche, puis ouvrir une pull request qui dit ce qui change et pourquoi. Pour un gros changement, ouvrir d'abord un ticket.
2. Pas de dépendance ni d'appel réseau.
3. En cas de doute sur une traduction, la règle reste active et signalée.
4. Mettre à jour le site, le README, la feuille de route et ce manuel : un test échoue sinon.
5. Vérifier :

    ```
    cargo test --release
    cargo clippy --all-targets -- -D warnings
    ```

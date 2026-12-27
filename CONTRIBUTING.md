# Contribuer

## Avant de partager un extrait de conf

Un ticket est public. Ne jamais y joindre une conf complète, sauf l'export d'une maquette sans aucune donnée réelle (voir la [feuille de route](FEUILLE-DE-ROUTE.md#fournir-un-fichier-de-test)).

- Garder seulement les quelques lignes qui montrent le problème.
- Retirer mots de passe, clés, certificats, clés pré-partagées et empreintes, même chiffrés (`ENC …`).
- Remplacer les adresses publiques par `192.0.2.x`, `198.51.100.x` ou `203.0.113.x`.
- Remplacer noms de société, de personnes, de machines, domaines, e-mails et numéros de série.
- Relire les commentaires des règles : ils contiennent souvent des noms.
- Vérifier d'avoir le droit de partager cet extrait.

## Proposer une correction

Copier le dépôt (*fork*), créer une branche, faire la modification, puis ouvrir une pull request qui dit ce qui change et pourquoi. Pour un gros changement, ouvrir d'abord un ticket. Le code proposé est publié sous la même licence que le projet, la GPLv3.

- Pas de dépendance ni d'appel réseau.
- En cas de doute sur une traduction, la règle reste active et elle est signalée, avec ce que cela élargit.
- **Garder le site, le README et la feuille de route à jour** dans la même proposition : `tests/documentation.rs` échoue si une fonction de l'outil n'y est pas citée.
- Ajouter un test dans `tests/` et vérifier que `cargo test` et `cargo clippy --all-targets -- -D warnings` passent.

# Compiler depuis les sources

Une version prête à lancer existe pour [Windows](../commencer/windows.md), [Linux](../commencer/linux.md) et [macOS](../commencer/macos.md). Compiler sert à modifier sw1tch, ou à le vérifier soi-même.

1. Installer [Rust](https://rustup.rs).
2. Récupérer le code sur [github.com/samhan-io/sw1tch](https://github.com/samhan-io/sw1tch).
3. Dans le dossier du dépôt :

    ```
    cargo build --release
    ```

4. Le programme est dans `target/release/` (`sw1tch.exe` sous Windows).

Aucune bibliothèque externe n'est nécessaire.

## Tester

```
cargo test --release
```

!!! note "Windows : erreur `LNK1104`"

    Le chemin du dossier est trop long. Placer le dépôt plus près de la racine du disque.

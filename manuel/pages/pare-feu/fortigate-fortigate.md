# FortiGate vers FortiGate

!!! warning "Version bêta, aucun import essayé sur un vrai FortiGate"

    Absent de la version 0.3.0, prévu dans la suivante. Tout relire, puis importer d'abord sur un équipement de test.

Cette conversion sert à changer de modèle de FortiGate ou de version de FortiOS.

## Exporter la source

Une sauvegarde `.conf`, ou le résultat de `show full-configuration`. La conf doit être entière, VDOM compris.

## Convertir

Dans l'interface, choisir FortiGate comme destination.

```
sw1tch convertir ancien.conf --vers fortigate --cible nouveau.conf --sortie resultat
```

Sans `--vers fortigate`, une conf FortiGate est [convertie vers Stormshield](fortigate-stormshield.md). `--vdom` est refusé : tous les VDOM sont gardés.

Deux fichiers sortent : `fortigate.conf` et `rapport-migration.csv`. Le code de retour est 2 s'il reste un risque. Un guillemet jamais refermé arrête la conversion : aucun fichier n'est écrit.

## La cible

Donner la conf du nouvel équipement (`--cible`), même presque vide, ou son modèle (`--modele`). Sans l'un des deux, ses ports ne sont pas contrôlés. Le modèle et la version sont lus dans l'en-tête de la conf cible. La version visée peut aussi se choisir avec `--fortios`.

## Ports

Le fichier `--interfaces` donne le nouveau nom de chaque port. Le port est renommé partout où il est cité. Une adresse différente est signalée, jamais appliquée.

Un port absent de la cible est un risque, avec le code 2. Le rapport nomme ce qui en dépend.

## Ce qui est gardé

La conf est gardée bloc par bloc. Tous les VDOM sont dans le même fichier. Les sections que l'outil ne connaît pas sont gardées, et listées.

Une seconde lecture compare la sortie à la source, règle par règle.

## Versions de FortiOS

Les commandes sont adaptées de FortiOS 6.2 à 7.6.5. Un retour à une version plus ancienne est signalé comme un risque, sans adaptation.

À partir de la 7.6.3, le VPN SSL en mode tunnel n'est jamais écrit. Les règles concernées sont nommées.

## Secrets

Les secrets reconnus sont retirés. La liste à ressaisir est dans le rapport.

- Un compte local sans mot de passe est écrit désactivé.
- Un administrateur sans mot de passe n'est pas écrit.

!!! warning

    Un mot de passe recopié dans un nom est remplacé par `masque_1`. Dans un commentaire, il est retiré s'il est reconnu. Un mot de passe fait d'un mot courant peut rester dans un nom. Relire `fortigate.conf` avant de le partager.

## À refaire

HA, commutateur matériel, FortiSwitch, points d'accès, FortiToken, Security Fabric et licences.

## Signalé sans être converti

- `consolidated policy`
- services Internet donnés par numéro
- `dlp-sensor`
- DNS over TLS (`dns-over-tls`)
- algorithmes SSH
- `auth-url` SAML
- NAT central vers un membre SD-WAN
- profils proxy sur les modèles à 2 Go
- NAT46 et NAT64, à partir de FortiOS 7.0.1
- portails VPN SSL sans client
- `cert-probe-failure`

## Sur la cible

1. Sauvegarder la conf du nouvel équipement.
2. Si la source a des VDOM, activer le mode multi-VDOM avant l'import.
3. Ressaisir les secrets listés dans le rapport, avant l'import. Sinon un groupe ou un compte peut être refusé, et une règle s'ouvrir à tous.
4. Importer d'abord sur un équipement de test.

# Questions fréquentes

## Ma conf est-elle envoyée quelque part ?

Non. L'interface ne parle qu'à sw1tch, sur 127.0.0.1. Il n'y a aucun appel réseau.

## L'outil applique-t-il la conf ?

Non. Il produit des fichiers à relire et à importer.

## Puis-je mettre le résultat en production ?

Pas sans relecture ni essai sur un équipement de test. L'outil est en bêta, jamais essayé sur un équipement réel.

## Pourquoi une règle est-elle en `any` ?

Elle ne se traduisait pas fidèlement. Voir [Règle « any »](../reference/acces-elargi.md).

## Où sont mes mots de passe et clés ?

Jamais recopiés. Leur place est vide, à saisir avant l'import.

## Comment savoir si un accès a été élargi ?

Écran « À régler », rapport CSV, ou code de retour 2.

## Puis-je essayer sans installer ?

Une [démo dans le navigateur](https://samhan-io.github.io/sw1tch/#demo) convertit une conf d'exemple.

## Le VPN SSL est-il converti ?

Oui, entre Stormshield et FortiGate. Vers FortiGate, il devient un IPsec IKEv2. Voir [Accès distant](../pare-feu/acces-distant.md).

## Puis-je corriger une règle ou renommer un objet ?

Pas avec la version 0.4.0. La suivante aura les [retouches](../outils/retouches.md).

## Comment voir ce qui change entre deux versions d'une conf ?

Avec la [comparaison](../outils/comparaison.md) : elle montre chaque accès ouvert ou fermé. Elle est absente de la version 0.4.0, prévue dans la suivante.

## Y a-t-il un rapport PDF ?

Pas dans la version 0.4.0. La suivante aura le [rapport PDF](../outils/rapport-pdf.md).

# Apache

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Tout relire, puis essayer sur un équipement de test avant la production.

Apache utilisé en mandataire inverse ou en répartition de charge.

## Exporter la source

Le `httpd.conf` **et tous les fichiers inclus**.

## Convertir

Interface : « Convertir une conf », « Ouvrir des fichiers », choisir la cible, « Convertir ».

```
sw1tch adc exemples/apache.conf --vers f5 --sortie resultat-apache
sw1tch adc httpd.conf sites/site.conf --vers fortiadc --sortie resultat-apache-2
```

## Ce qui est converti

Chaque écoute devient un service. Ses `VirtualHost`, dans l'ordre où Apache les choisit : `RewriteRule`, `Redirect`, accès, puis envoi vers les serveurs (`ProxyPass`, `BalancerMember`).

## Ce qui ne l'est pas

| Cas | Effet |
|---|---|
| Ce qui n'est transmis à aucun serveur (fichiers, PHP, FastCGI) | Refusé, signalé |
| Authentification (`Require`, certificat client obligatoire) | Bloqué |
| `RewriteRule` interne non traduisible | Refusé |
| Refus qui dépendent d'un bloc `<If>`, de `RemoteIPHeader`, d'un en-tête vide ou absent, d'un jeton, d'un cookie | À refaire à la main, accès élargi |

## Pièges

Apache compare un chemin décodé et réduit (`%xx`, `//`, `..`). Sur FortiADC, la cible compare peut-être le chemin reçu tel quel : c'est signalé « ACCÈS ÉLARGI possible ». À essayer avant la mise en production.

Sur la cible : voir [F5 LTM](f5-ltm.md) ou [FortiADC](fortiadc.md).

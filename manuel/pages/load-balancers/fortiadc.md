# Vers FortiADC

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Tout relire, puis essayer sur un équipement de test avant la production.

La sortie est `fortiadc.conf`, en commandes CLI, avec `rapport-migration.csv`.

```
sw1tch adc exemples/haproxy.cfg --vers fortiadc --sortie pour-fadc
```

## Sur la cible

1. Lire le rapport.
2. Remplacer chaque `A_COMPLETER` : interface de chaque serveur virtuel, adresses de sortie (ippool) des services TCP.
3. Créer les objets cités au rapport, par exemple l'autorité (CA) d'un contrôle de certificat.
4. Importer les certificats, ressaisir les secrets.
5. Importer sur un équipement de test.

!!! danger

    Un serveur virtuel est actif dès sa création : compléter d'abord les valeurs `A_COMPLETER`.

## Différences signalées

- Une adresse dont le chemin change avant l'envoi est refusée, à refaire à la main.
- La cible compare peut-être le chemin sans le décoder.
- Le nom du certificat des serveurs n'est pas contrôlé.

Rien n'a encore été chargé sur un vrai FortiADC.

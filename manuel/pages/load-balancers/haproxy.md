# HAProxy

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Tout relire, puis essayer sur un équipement de test avant la production.

## Exporter la source

Le fichier `haproxy.cfg`. **Un seul fichier à la fois.**

## Convertir

Interface : « Convertir une conf » (menu « Load balancer »), ouvrir ou coller, choisir « F5 LTM » ou « FortiADC », puis « Convertir ». « Charger l'exemple » permet un essai.

```
sw1tch adc exemples/haproxy.cfg --vers f5 --sortie resultat-f5
sw1tch adc exemples/haproxy.cfg --vers fortiadc --sortie resultat-fadc
```

Résultat réel sur l'exemple, vers F5 :

```
3 service(s) et 3 pool(s) repris, 20 point(s) à vérifier.
ATTENTION, avant la mise en production : 0 trafic(s) bloqué(s), 0 accès élargi(s), 1 autre(s) point(s). Détail en tête du rapport :
```

## Ce qui est converti

Services, pools, serveurs, contrôles de santé, persistance, redirections, en-têtes et règles d'accès.

## Ce qui ne l'est pas

| Cas | Effet sur la cible |
|---|---|
| Page protégée par mot de passe ou certificat client obligatoire | Trafic **bloqué** tant que la protection n'est pas refaite |
| Liste d'adresses dans un fichier à part | Non lue : service ouvert, « accès élargi » |
| Directive inconnue | Signalée avec sa ligne |

## Sur la cible

Lire `rapport-migration.csv`, puis [F5 LTM](f5-ltm.md) ou [FortiADC](fortiadc.md).

## Pièges

- Deux sections de même rôle avec le même nom : la conf est refusée.
- Des serveurs chiffrés et en clair derrière le même service : la cible chiffre vers tous. Séparer en deux services.
- Les limites de connexions font attendre dans HAProxy ; la cible refuse.
- Un jeton écrit dans une adresse de page, ou un secret dans un en-tête au nom ordinaire, est recopié. Le chercher avant de partager.

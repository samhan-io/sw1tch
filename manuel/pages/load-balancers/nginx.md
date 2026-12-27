# nginx

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Tout relire, puis essayer sur un équipement de test avant la production.

## Exporter la source

Le fichier principal **et tous les fichiers inclus** (`include`). Un fichier manquant est signalé.

## Convertir

Interface : « Convertir une conf », « Ouvrir des fichiers » (ajouter chaque fichier), choisir la cible, « Convertir ».

```
sw1tch adc exemples/nginx.conf --vers f5 --sortie resultat-nginx
sw1tch adc nginx.conf conf.d/site.conf --vers fortiadc --sortie resultat-nginx-2
```

Deux fichiers de même nom dans des dossiers différents se donnent en ligne de commande, avec leur dossier.

## Ce qui est converti

Les blocs `http` et `stream` : services, pools, serveurs, réécritures, accès, envoi vers les serveurs. **Seul ce qui est transmis à un serveur est repris.**

## Ce qui ne l'est pas

| Cas | Effet |
|---|---|
| Fichiers, PHP, FastCGI servis sur place | Refusés sur la cible, signalés |
| `rewrite` interne non traduisible | Refusé |
| `auth_basic` et autres authentifications | Bloqué |
| `limit_req` | Accès élargi : à refaire |
| Adresse du client lue dans un en-tête (`set_real_ip_from`), en-tête vide ou absent, jeton, cookie, `server_name $hostname` | Refus à refaire à la main, accès élargi |

## Pièges

- Une expression de méthode comme `^P` devient la liste des méthodes connues ; une méthode inventée n'y est pas.
- Extrait réel sur l'exemple :

```
ligne 83 : ACCÈS ÉLARGI : protection « limit_req » sans équivalent. À refaire à la main avant d'ouvrir le service.
```

Sur la cible : voir [F5 LTM](f5-ltm.md) ou [FortiADC](fortiadc.md).

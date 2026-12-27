# Vers F5 LTM

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Tout relire, puis essayer sur un équipement de test avant la production.

La sortie est `f5-ltm.conf`, au format de `bigip.conf`, avec `rapport-migration.csv`.

```
sw1tch adc exemples/haproxy.cfg --vers f5 --sortie pour-f5
```

## Sur la cible

1. Lire le rapport.
2. Sauvegarder la conf, et utiliser un équipement de test.
3. Copier le fichier dans `/var/tmp`, puis faire un essai sans effet :

    ```
    load sys config verify merge file /var/tmp/f5-ltm.conf
    ```

4. Puis la même commande sans `verify`.

!!! warning

    Un objet du même nom déjà présent serait modifié.

Importer les certificats à la main. Ressaisir mots de passe et clés. Rien n'a encore été chargé sur un vrai BIG-IP. Pour un accès distant, voir [VPN SSL vers F5 APM](f5-apm.md).

# VPN SSL FortiGate vers F5 APM

!!! warning "Version bêta, jamais testée sur un vrai BIG-IP"

    L'accès reste fermé tant que les étapes ne sont pas faites à la main.

!!! note "Après la v0.1.1"

    Pas encore dans la version à télécharger. En attendant la prochaine, [compiler depuis les sources](../aide/compiler.md).

```
sw1tch apm exemples/fortigate-vpn-ssl.txt --sortie pour-apm
```

Dans l'interface : menu « Accès distant ». Donner la sauvegarde complète du FortiGate, avec ses interfaces et ses routes. Sans elles, plus d'accès sont signalés « ACCÈS ÉLARGI ».

| Fichier | Contenu |
|---|---|
| `f5-apm.conf` | Profils SSL, serveurs LDAP et RADIUS, une ACL par politique, refus final |
| `etapes-apm.txt` | Étapes à la main, dans l'ordre, avec les valeurs |
| `rapport-migration.csv` | Ce qui est repris, bloqué ou élargi |

Le code de retour est toujours 2 : il reste des étapes à faire.

## Sur la cible

1. Lire le rapport, puis la liste « NE PAS OUVRIR L'ACCÈS » en tête de `etapes-apm.txt`.
2. Sauvegarder la conf, et utiliser un équipement de test.
3. Suivre les étapes dans l'ordre. Les serveurs virtuels, qui ouvrent l'accès, viennent en dernier.
4. Essayer un compte de chaque groupe, et un compte sans droit.

FortiClient ne se connecte pas à APM : prévoir le client de F5 sur les postes.

## Ce qui reste bloqué

Comptes locaux, second facteur, certificat client, contrôle du poste, StartTLS, groupe RADIUS, domaine (realm), politique sans groupe. Chacun a sa case à cocher dans les étapes.

## Interface de sortie

Une ACL de F5 ne connaît pas l'interface de sortie. sw1tch la remplace par les réseaux qui sont derrière, d'après les interfaces et les routes.

- Une autorisation vers Internet ne couvre pas les réseaux privés, sauf si une route précise y mène.
- Un réseau interne que seule la route par défaut vers Internet atteint est fermé par prudence, et signalé dans le rapport.
- Une politique dont l'interface de sortie est `any` reste ouverte telle quelle.
- Si la conf ne permet pas de trancher, la politique est signalée « ACCÈS ÉLARGI ».

## Non repris

IPv6, adresses des signets au-delà de l'hôte et du port, mots de passe et secrets : à saisir dans l'interface de F5.

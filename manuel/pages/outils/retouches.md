# Retoucher la conf

!!! note "Version suivante"

    Cette fonction est absente de la version 0.4.0. Elle est prévue dans la suivante.

Une retouche change la conf lue avant la conversion : un nom, des doublons ou une règle. Les contrôles habituels portent ensuite sur le résultat retouché.

## Ce qu'on peut faire

| Retouche | Dans l'interface |
|---|---|
| Renommer un objet | « Objets », ouvrir l'objet, « Renommer » |
| Renommer en lot | « Objets », cocher des lignes, « Renommer la sélection » : texte à remplacer, préfixe, suffixe, casse |
| Fusionner les doublons | « Doublons », choisir le nom gardé, « Fusionner » |
| Modifier ou renommer une règle | « Règles », ouvrir la règle, « Modifier » |

Sur une règle, on change l'état, l'action, le journal, le nom, le commentaire, la source, la destination, le service et les interfaces. Une adresse (`192.0.2.0/24`) ou un port (`tcp/443`) écrit à la main crée l'objet s'il manque. On ne peut ni supprimer ni déplacer une règle.

Seuls les objets strictement identiques se fusionnent. Un objet illisible, dynamique ou propre à l'équipement ne se fusionne pas.

## La liste des retouches

Les retouches sont rejouées dans l'ordre à chaque conversion. L'interface les garde tant que la page est ouverte. L'écran « Liste des retouches » permet de retirer une ligne, d'annuler la dernière, de tout retirer, d'exporter la liste en JSON et de la recharger.

Avec plusieurs VDOM, une retouche faite dans l'interface vaut pour le VDOM affiché.

## En ligne de commande

`--retouches FICHIER` rejoue une liste exportée par l'interface.

```
sw1tch convertir exemples/fortigate.txt --retouches retouches.json --sortie ref-retouches
```

Le même fichier sert pour tous les VDOM. Une retouche peut nommer le sien avec le champ `vdom` :

```json
{"sw1tch": "retouches", "version": 1, "ops": [
  {"op": "renommer", "kind": "addr", "from": "SRV_WEB", "to": "SRV_SITE"},
  {"op": "fusionner-tout", "kinds": ["addr", "svc"]},
  {"op": "regle", "id": "12", "vdom": "root", "set": {"log": true}}
]}
```

## Ce qui est contrôlé

- Renommer et fusionner ne doivent changer aucun flux. Sinon c'est refusé.
- Une règle modifiée qui ouvre un accès de plus est un risque, avec le code de retour 2. Si sw1tch ne peut pas démontrer qu'une modification n'ouvre rien, il le signale aussi comme un risque.
- Un accès fermé est signalé « à vérifier ».
- Une retouche impossible (objet ou règle absent, nom déjà pris, valeur illisible) est ignorée. Le rapport la cite et la commande rend le code 2.

Les flux d'essai sont des échantillons : relire les règles modifiées. Deux noms DNS différents sont tenus pour deux adresses différentes.

## Règles modifiables en partie

Certaines règles ne se changent pas entièrement. L'outil dit pourquoi et quels champs restent libres.

| Règle | Champs libres |
|---|---|
| Avec NAT, limitée à des utilisateurs, avec passerelle imposée ou lien SD-WAN, sans traduction fidèle | Nom, commentaire, journal, état |
| Liée à une redirection, découpée à la lecture, du VPN SSL ou ajoutée à la lecture | Nom, commentaire, journal |
| Limitée aux tunnels IPsec, ou dont les interfaces décident du NAT | Tout sauf les interfaces |

Depuis pfSense, OPNsense et Palo Alto, une règle éteinte d'une conf qui a des redirections ne se rallume pas : le faire sur l'équipement d'origine, puis reprendre l'export.

## Hors périmètre

Pas de retouche de FortiGate vers FortiGate, des load balancers ni de F5 APM.

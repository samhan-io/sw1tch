# IPsec

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Tout relire, puis essayer sur un équipement de test avant la production.

Tunnels site à site, entre Stormshield et FortiGate, dans les deux sens. Pour les tunnels lus depuis pfSense ou OPNsense, voir [pfSense et OPNsense vers FortiGate](pfsense-opnsense.md#tunnels-ipsec). Pour ceux de Palo Alto, voir [Palo Alto vers FortiGate](palo-alto.md#tunnels-ipsec).

## Ce qui est repris

Correspondant, version IKE, propositions, groupes DH, PFS, durées de vie, identités, réseaux échangés. Chaque valeur est écrite. Vers FortiGate, les routes vers les réseaux distants sont ajoutées, avec une route « blackhole » pour que rien ne parte en clair si le tunnel tombe.

Côté Stormshield, les tunnels se lisent depuis des commandes `CONFIG IPSEC …`. Les fichiers VPN d'une sauvegarde ne sont pas lus.

## Les clés

!!! danger "Jamais recopiées"

    Leur place reste vide en fin de ligne. Les saisir avant d'importer.

Extrait réel du fichier produit par l'exemple FortiGate :

```
CONFIG IPSEC PEER NEW name=agence-lyon dst=VPN_198_51_100_70 src=Firewall_wan1 conf=P1_agence-lyon ikeversion=2 dpd_mode=high method=psk natt=auto reauth=0 psk=
```

## Tunnel désactivé ou non créé

| Sortie | Cas |
|---|---|
| Désactivé | Ouvert à 0.0.0.0/0, mode agressif, certificat, DES, MD5, groupe DH 1, mêmes réseaux qu'un autre tunnel |
| Non créé | Correspondant sans adresse fixe, réglage indispensable manquant, tunnel d'une VRF |

Une proposition sans équivalent est retirée et signalée, jamais remplacée par une plus faible.

## Les règles suivent leur tunnel

Si un tunnel n'est pas créé ou sort désactivé, ses règles restent actives mais le flux est coupé :

| Cible | Moyen | Après réparation |
|---|---|---|
| Stormshield | Règle de blocage | La retirer |
| FortiGate | Routes « blackhole », parfois une politique de blocage en tête | La politique est à retirer |

## Sur la cible

1. Importer le fichier après les interfaces, avant les routes et les règles.
2. Vers Stormshield, les tunnels sont dans la politique VPN n° 9, vide ou non : la choisir vide, puis l'activer. Contrôler les noms d'algorithmes : la documentation publique ne les donne pas tous.
3. Vérifier que le NAT de sortie ne s'applique pas au trafic des tunnels.
4. Tester chaque tunnel, et vérifier que rien ne passe quand il est coupé.

Non convertis : VPN pour postes nomades, tunnels par politique (FortiGate) ou routés (Stormshield 5.1). Pour le VPN SSL, voir [Accès distant](acces-distant.md).

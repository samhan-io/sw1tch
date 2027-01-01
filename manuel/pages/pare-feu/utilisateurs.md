# Utilisateurs, LDAP et RADIUS

!!! warning "Version bêta, jamais testée sur un équipement réel"

    Tout relire, puis essayer sur un équipement de test avant la production.

Serveurs LDAP, Active Directory et RADIUS, utilisateurs locaux et groupes passent dans un fichier à part : `stormshield-utilisateurs.txt` ou `fortigate-utilisateurs.conf`. L'importer après les interfaces et avant les règles.

## Depuis un Stormshield

Ajouter au lot :

| Contenu | Pourquoi |
|---|---|
| Commandes `CONFIG LDAP …` et `CONFIG AUTH …` | Annuaires et authentification |
| Réponse de `USER GROUP LIST domainname=…` | Nom complet (DN) des groupes |
| Tous les comptes internes et membres des groupes | Sinon la condition n'est pas reprise |
| Réponse de `USER GROUP SHOW` | Les suppressions de comptes ne sont pas rejouées |

## Comment une règle est traitée

La condition d'une règle est reprise en entier, sinon elle n'est pas reprise. Si tous ses utilisateurs et groupes ont un équivalent, elle reste limitée à eux et passe « à vérifier ». Sinon elle est ouverte à tous, avec « ACCÈS ÉLARGI » et la raison. Un groupe vide ou un annuaire désactivé ne devient jamais « tout le monde ».

Deux groupes ou comptes que la cible confondrait ne sont pas repris.

## Sur la cible

!!! danger "Annuaire externe sur Stormshield"

    Déclarer un annuaire externe peut détruire l'annuaire interne. Sauvegarder avant. C'est signalé comme un risque (code 2).

- Aucun mot de passe, secret ou certificat n'est recopié : leur place reste vide en fin de ligne.
- Vers FortiGate, les comptes locaux sortent désactivés. Créer d'abord les autorités de certification.
- Vers Stormshield, le serveur RADIUS et la politique d'authentification sortent éteints. Activer aussi le portail captif ou l'agent SSO, sinon les règles à utilisateur ne laissent passer personne.
- LDAP sans chiffrement est repris tel quel et signalé. StartTLS devient LDAPS vers Stormshield.
- Tester une connexion par groupe : ces commandes n'ont pas été essayées sur un équipement réel.

## Non repris

TACACS+, SAML, Kerberos, certificats, invités, groupes renvoyés par RADIUS, second facteur, blocage par utilisateur vers FortiGate. Les agents SSO sont à réinstaller. Pour le VPN SSL, voir [Accès distant](acces-distant.md).

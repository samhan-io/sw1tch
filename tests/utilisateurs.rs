//! Utilisateurs, groupes et serveurs d'authentification : la condition d'une règle ne s'élargit jamais.

use sw1tch::masque::masquer;
use sw1tch::utilisateurs::controler;
use sw1tch::{convertir, Options, Resultat};

const PORTS: &str = "config system interface
edit port1
set ip 203.0.113.2 255.255.255.0
set role wan
next
edit port2
set ip 10.0.2.1 255.255.255.0
set role lan
next
end
";
const COMPTES: &str = r#"config user ldap
edit "AD"
set server "ad1.example.com"
set secondary-server "ad2.example.com"
set cnid "sAMAccountName"
set dn "dc=example,dc=com"
set type regular
set username "cn=lecteur,ou=services,dc=example,dc=com"
set password ENC SecretAnnuaire1
set secure ldaps
set ca-cert "CA_Interne"
next
end
config user radius
edit "RAD"
set server "10.0.2.9"
set secret ENC SecretRadius1
next
end
config user tacacs+
edit "TAC"
set server "10.0.2.8"
set key ENC SecretTacacs1
next
end
config user saml
edit "IDP"
set idp-entity-id "https://idp.example.com/"
next
end
config user local
edit "alice"
set type password
set passwd ENC SecretAlice1
next
edit "bruno"
set type password
set passwd ENC SecretBruno1
next
edit "carole"
set type ldap
set ldap-server "AD"
next
edit "denis"
set status disable
set type password
set passwd ENC SecretDenis1
next
edit "eve"
set type tacacs+
set tacacs+-server "TAC"
next
edit "admin"
set type password
set passwd ENC SecretAdmin1
next
end
config user group
edit "Compta"
set member "AD"
config match
edit 1
set server-name "AD"
set group-name "CN=GG_Compta,OU=Groupes,DC=example,DC=com"
next
end
next
edit "Tout_AD"
set member "AD"
next
edit "Tout_RAD"
set member "RAD"
next
edit "Locaux"
set member "alice" "bruno"
next
edit "Mixte"
set member "alice" "AD"
config match
edit 1
set server-name "AD"
set group-name "CN=GG_Vente,OU=Groupes,DC=example,DC=com"
next
end
next
edit "Vide"
next
edit "Eteints"
set member "denis"
next
edit "Avec_TAC"
set member "alice" "eve"
next
edit "Rad_Groupe"
set member "RAD"
config match
edit 1
set server-name "RAD"
set group-name "vpn"
next
end
next
edit "Fantome"
set member "alice" "absent"
next
edit "Hors_Base"
set member "AD"
config match
edit 1
set server-name "AD"
set group-name "CN=GG_X,DC=example,DC=net"
next
end
next
edit "SAML_G"
set member "IDP"
next
edit "Avec_Admin"
set member "admin"
next
end
"#;
fn politique(plus: &str, action: &str) -> String {
    format!("config firewall policy\nedit 7\nset name \"essai\"\nset srcintf \"port2\"\nset dstintf \"port1\"\nset srcaddr \"all\"\nset dstaddr \"all\"\nset action {action}\nset schedule \"always\"\nset service \"HTTPS\"\n{plus}\nnext\nend\n")
}
fn fgt_avec(comptes: &str, plus: &str, action: &str) -> Resultat {
    convertir(&format!("{PORTS}{comptes}{}", politique(plus, action)), true, &Options::default())
}
fn fgt(plus: &str) -> Resultat {
    fgt_avec(COMPTES, plus, "accept")
}
fn fichier<'a>(r: &'a Resultat, id: &str) -> &'a str {
    r.fichiers.iter().find(|f| f.id == id).map_or("", |f| &f.texte)
}
/// Lignes de filtrage écrites pour la règle.
#[track_caller]
fn lignes(r: &Resultat) -> Vec<&str> {
    let l: Vec<&str> = fichier(r, "conf").lines().filter(|l| l.contains(" type=filter ") && l.contains("FGT politique 7")).collect();
    assert!(!l.is_empty(), "règle absente :\n{}", fichier(r, "conf"));
    l
}
fn tout(r: &Resultat) -> String {
    r.fichiers.iter().map(|f| f.texte.as_str()).collect::<String>() + &r.rapport() + &r.json().ecrire()
}
#[track_caller]
fn gardee(r: &Resultat) {
    assert_eq!(r.ouvertes(), 0, "{}", r.rapport());
    assert_eq!(r.elargis(), 0, "{}", r.rapport());
    assert!(r.rapport().contains("Condition sur l'identité gardée"), "{}", r.rapport());
    assert!(!r.rapport().contains("ACCÈS ÉLARGI"), "{}", r.rapport());
}
#[track_caller]
fn elargie(r: &Resultat, raison: &str) {
    assert_eq!(r.ouvertes(), 1, "{}", r.rapport());
    assert!(r.rapport().contains("ACCÈS ÉLARGI") && r.rapport().contains(raison), "« {raison} » absent :\n{}", r.rapport());
}

/* ---------- FortiGate vers Stormshield ---------- */

#[test]
fn fgt_groupe_annuaire() {
    let r = fgt("set groups \"Compta\"");
    gardee(&r);
    let l = lignes(&r);
    assert!(!l.is_empty() && l.iter().all(|l| l.contains("srcuser=\"GG_Compta\" srcusertype=group srcuserdomain=example.com ")), "{l:?}");
    let u = fichier(&r, "utilisateurs");
    let ext = u.lines().find(|l| l.starts_with("CONFIG LDAP EXTERNAL")).unwrap();
    for m in ["domainname=example.com", "basedn=\"dc=example,dc=com\"", "host=ad1.example.com", "backuphost=ad2.example.com", "auth=SSL", "readonly=1", "FullAdminDN=1", "user=\"cn=lecteur,ou=services,dc=example,dc=com\""] {
        assert!(ext.contains(m), "{m} absent de {ext}");
    }
    assert!(ext.ends_with(" password="), "{ext}");
    assert!(u.contains("CONFIG LDAP SETMAP domainname=example.com uid=sAMAccountName"));
    assert!(u.contains("USER ACCESS INSERT state=off group=\"GG_Compta\""), "{u}");
    let p = r.rapport();
    for m in ["politique d'authentification", "Unknown users", "portail captif", "Aucun mot de passe ni secret", "autorité de certification"] {
        assert!(p.contains(m), "« {m} » absent :\n{p}");
    }
}

#[test]
fn fgt_une_ligne_par_identite() {
    let r = fgt("set groups \"Mixte\" \"Locaux\"\nset users \"carole\"");
    gardee(&r);
    let l = lignes(&r);
    for m in ["srcuser=\"GG_Vente\" srcusertype=group srcuserdomain=example.com", "srcuser=\"Mixte\" srcusertype=group srcuserdomain=annuaire.interne", "srcuser=\"Locaux\" srcusertype=group", "srcuser=\"carole\" srcusertype=user srcuserdomain=example.com"] {
        assert!(l.iter().any(|l| l.contains(m)), "{m} : {l:?}");
    }
    assert!(l.iter().all(|l| l.contains(" srcuser=\"")));
    let u = fichier(&r, "utilisateurs");
    assert!(u.contains("USER CREATE uid=\"alice\"") && u.contains("USER GROUP NEW name=\"Locaux\" member=\"alice\"") && u.contains("USER GROUP ADDTO group=\"Locaux\" member=\"bruno\""), "{u}");
    assert!(!u.contains("denis") && !u.contains("USER PASSWORD"), "{u}");
}

#[test]
fn fgt_serveur_entier() {
    let r = fgt("set groups \"Tout_AD\"");
    gardee(&r);
    assert!(lignes(&r).iter().all(|l| l.contains(" srcuser=any srcuserdomain=example.com ")));
    let r = fgt("set groups \"Tout_RAD\"");
    gardee(&r);
    assert!(lignes(&r).iter().all(|l| l.contains(" srcuser=any srcusermethod=radius ")));
    let u = fichier(&r, "utilisateurs");
    assert!(u.lines().any(|l| l == "CONFIG AUTH RADIUS state=0 host=10.0.2.9 key="), "{u}");
}

/// Un seul membre sans équivalent, et toute la condition est perdue : comme avant, et dit.
#[test]
fn fgt_non_repris_reste_signale() {
    for (g, raison) in [
        ("Avec_TAC", "tacacs+"), ("Rad_Groupe", "RADIUS"), ("Fantome", "absent"), ("Hors_Base", "hors de la base DN"),
        ("SAML_G", "absent de la conf, ou d'un type sans équivalent"), ("Inconnu", "absent de la conf"), ("Avec_Admin", "interdit sur Stormshield"),
    ] {
        let r = fgt(&format!("set groups \"{g}\""));
        elargie(&r, raison);
        assert!(lignes(&r).iter().all(|l| !l.contains("srcuser")), "{g}");
        // Avec un bon groupe à côté non plus : la règle ne doit pas garder qu'une partie de la condition.
        let r = fgt(&format!("set groups \"Compta\" \"{g}\""));
        elargie(&r, raison);
        assert!(lignes(&r).iter().all(|l| !l.contains("srcuser")), "{g}");
    }
}

/// Un groupe vide ne veut jamais dire « tout le monde ».
#[test]
fn fgt_groupe_vide_ne_laisse_rien_passer() {
    for g in ["Vide", "Eteints"] {
        let r = fgt(&format!("set groups \"{g}\""));
        assert_eq!(r.elargis(), 0, "{}", r.rapport());
        let l = lignes(&r);
        assert!(l.iter().all(|l| l.contains("A_COMPLETER")), "{g} : {l:?}");
        assert!(r.rapport().contains("sans aucun membre actif"), "{}", r.rapport());
    }
    let r = fgt("set groups \"Vide\" \"Compta\"");
    gardee(&r);
    assert!(lignes(&r).iter().all(|l| l.contains("GG_Compta")));
}

#[test]
fn fgt_homonymes_et_fsso() {
    let deux = COMPTES.replace("CN=GG_Vente,OU=Groupes", "CN=GG_Compta,OU=Autre");
    elargie(&fgt_avec(&deux, "set groups \"Compta\"", "accept"), "plusieurs groupes");
    let r = fgt("set fsso-groups \"CN=GG_Admin,OU=Groupes,DC=example,DC=com\"");
    gardee(&r);
    assert!(lignes(&r).iter().all(|l| l.contains("srcuser=\"GG_Admin\" srcusertype=group")));
    elargie(&fgt("set fsso-groups \"CN=GG_Admin,DC=example,DC=net\""), "FSSO");
}

#[test]
fn fgt_canal_et_second_facteur() {
    let clair = COMPTES.replace("set secure ldaps\n", "");
    let r = fgt_avec(&clair, "set groups \"Compta\"", "accept");
    assert!(r.risques().any(|p| p.msg.contains("LDAP sans chiffrement")));
    assert!(fichier(&r, "utilisateurs").contains(" auth=Simple"));
    let tls = COMPTES.replace("set secure ldaps\n", "set secure starttls\nset port 389\n");
    let r = fgt_avec(&tls, "set groups \"Compta\"", "accept");
    assert!(fichier(&r, "utilisateurs").contains(" auth=SSL") && !fichier(&r, "utilisateurs").contains("port=389") && r.rapport().contains("StartTLS"));
    // Reste le seul risque commun à toute déclaration d'annuaire externe.
    assert!(r.risques().all(|p| p.lieu == "Annuaires"), "{}", r.rapport());
    let jeton = COMPTES.replace("edit \"alice\"\n", "edit \"alice\"\nset two-factor fortitoken\n");
    assert!(fgt_avec(&jeton, "set groups \"Locaux\"", "accept").risques().any(|p| p.msg.contains("second facteur")));
}

#[test]
fn fgt_sans_equivalent_nomme() {
    let p = fgt("").rapport();
    for m in ["TACACS+", "TAC", "SAML", "IDP", "Rad_Groupe", "eve", "denis"] {
        assert!(p.contains(m), "« {m} » absent :\n{p}");
    }
}

/* ---------- Stormshield vers FortiGate ---------- */

const SNS: &str = "CONFIG LDAP EXTERNAL domainname=example.com basedn=\"dc=example,dc=com\" host=ad1.example.com port=636 user=\"cn=lecteur,ou=services\" password=SecretAnnuaire1 auth=SSL
CONFIG LDAP SETMAP domainname=example.com uid=sAMAccountName
CONFIG LDAP INITIALIZE domainname=interne.example o=essai dc=example password=SecretInterne1
CONFIG AUTH RADIUS state=1 host=10.0.2.9 port=1812 key=SecretRadius1
USER CREATE uid=alice name=Martin gname=Alice domainname=interne.example
USER CREATE uid=bruno name=Petit gname=Bruno domainname=interne.example
USER PASSWORD dn=alice password=SecretAlice1
USER GROUP NEW name=Locaux member=alice domainname=interne.example
USER GROUP ADDTO group=Locaux member=bruno domainName=interne.example
USER GROUP NEW name=Fantome member=absent domainname=interne.example
USER GROUP LIST domainname=example.com
cn=GG_Compta,ou=Groupes,dc=example,dc=com
";
fn sns_avec(t: &str, action: &str, plus: &str) -> Resultat {
    convertir(&format!("{t}CONFIG FILTER RULE INSERT index=1 type=filter state=on action={action} srctarget=any dsttarget=any dstport=https rulename=\"essai\" {plus}\n"), false, &Options::default())
}
fn sns(plus: &str) -> Resultat {
    sns_avec(SNS, "pass", plus)
}
fn bloc<'a>(t: &'a str, titre: &str, nom: &str) -> &'a str {
    t.split(&format!("config {titre}\n")).nth(1).and_then(|s| s.split("\nend\n").next()).and_then(|s| s.split(&format!("    edit \"{nom}\"\n")).nth(1)).map_or("", |s| s.split("\n    next").next().unwrap())
}

#[test]
fn sns_groupe_annuaire() {
    let r = sns("srcuser=GG_Compta srcusertype=group srcuserdomain=example.com");
    gardee(&r);
    assert!(fichier(&r, "conf").contains("set groups \"GG_Compta\""), "{}", fichier(&r, "conf"));
    let u = fichier(&r, "utilisateurs");
    let a = bloc(u, "user ldap", "example.com");
    for m in ["set server \"ad1.example.com\"", "set cnid \"sAMAccountName\"", "set dn \"dc=example,dc=com\"", "set secure ldaps", "set port 636", "set username \"cn=lecteur,ou=services,dc=example,dc=com\""] {
        assert!(a.contains(m), "{m} absent de {a}");
    }
    assert!(a.ends_with("set password "), "{a}");
    let g = bloc(u, "user group", "GG_Compta");
    assert!(g.contains("set member \"example.com\"") && g.contains("set server-name \"example.com\"") && g.contains("set group-name \"cn=GG_Compta,ou=Groupes,dc=example,dc=com\""), "{u}");
}

#[test]
fn sns_comptes_internes_sans_mot_de_passe() {
    let r = sns("srcuser=Locaux srcusertype=group srcuserdomain=interne.example");
    gardee(&r);
    let u = fichier(&r, "utilisateurs");
    assert_eq!(bloc(u, "user group", "Locaux").trim(), "set member \"alice\" \"bruno\"");
    for n in ["alice", "bruno"] {
        assert!(bloc(u, "user local", n).contains("set status disable"), "{u}");
    }
    let r = sns("srcuser=carole srcusertype=user srcuserdomain=example.com");
    gardee(&r);
    assert!(fichier(&r, "conf").contains("set users \"carole\""));
    let c = bloc(fichier(&r, "utilisateurs"), "user local", "carole");
    assert!(c.contains("set type ldap") && c.contains("set ldap-server \"example.com\""), "{c}");
}

#[test]
fn sns_tous_et_methodes() {
    let r = sns("srcuser=any srcusermethod=radius");
    gardee(&r);
    assert!(fichier(&r, "conf").contains("set groups \"Tous_RADIUS\"") && fichier(&r, "utilisateurs").contains("config user radius"));
    let r = sns("srcuser=any srcuserdomain=example.com");
    gardee(&r);
    assert!(!bloc(fichier(&r, "utilisateurs"), "user group", "Tous_example.com").contains("config match"));
    // Autre méthode : l'identité est gardée, la perte de la méthode reste signalée comme avant.
    let r = sns("srcuser=GG_Compta srcusertype=group srcuserdomain=example.com srcusermethod=kerberos");
    elargie(&r, "kerberos");
    assert!(fichier(&r, "conf").contains("set groups \"GG_Compta\""));
}

#[test]
fn sns_non_repris_reste_signale() {
    for (c, raison) in [
        ("srcuser=Fantome srcusertype=group srcuserdomain=interne.example", "absent du fichier lu"),
        ("srcuser=GG_Autre srcusertype=group srcuserdomain=example.com", "USER GROUP LIST"),
        ("srcuser=x srcusertype=group srcuserdomain=example.net", "absent du fichier lu"),
        ("srcuser=!alice srcusertype=user srcuserdomain=interne.example", "négation"),
        ("srcuser=unknown", "non authentifiés"),
        ("srcuser=zoe srcusertype=user srcuserdomain=interne.example", "absent du fichier lu"),
        ("srcuser=GG_Compta srcusertype=group", "annuaire"),
    ] {
        let r = sns(c);
        elargie(&r, raison);
        let f = fichier(&r, "conf");
        assert!(!f.contains("set groups") && !f.contains("set users"), "{c} : {f}");
    }
}

#[test]
fn sns_blocage_par_utilisateur() {
    let r = sns_avec(SNS, "block", "srcuser=GG_Compta srcusertype=group srcuserdomain=example.com");
    assert!(!fichier(&r, "conf").contains("set groups"));
    assert!(r.blocages_perdus() > 0 && r.rapport().contains("blocage selon l'utilisateur"), "{}", r.rapport());
}

#[test]
fn sns_politique_authentification() {
    let t = format!("{SNS}USER ACCESS INSERT state=on user=alice auth=block domainName=interne.example\nUSER ACCESS INSERT state=on group=Locaux auth=pass totp=1 domainName=interne.example\n");
    let r = sns_avec(&t, "pass", "srcuser=Locaux srcusertype=group srcuserdomain=interne.example");
    assert_eq!(r.risques().count(), 2, "{}", r.rapport());
}

#[test]
fn sns_regles_en_csv() {
    let csv = |u: &str| format!("{SNS}#type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,rulename,comment\nfilter,on,pass,,any,,any,,,https,{u},essai,\n");
    let r = convertir(&csv("GG_Compta@example.com"), false, &Options::default());
    gardee(&r);
    assert!(fichier(&r, "conf").contains("set groups \"GG_Compta\""));
    elargie(&convertir(&csv("inconnu@example.com"), false, &Options::default()), "utilisateur ou groupe");
}

/* ---------- contrôle croisé ---------- */

/// Le contrôle relit le texte produit : une condition retirée ou un groupe vidé se voit.
#[test]
fn sabotage() {
    let cas = |r: &Resultat, id: &str, a: &str, b: &str| {
        let mut f = r.fichiers.clone();
        let x = f.iter_mut().find(|f| f.id == id).unwrap();
        assert!(x.texte.contains(a), "{a} absent :\n{}", x.texte);
        x.texte = x.texte.replace(a, b);
        controler(&r.ir, &f).iter().filter(|e| e.elargi && !e.attendu).count()
    };
    let r = fgt("set groups \"Compta\"");
    assert_eq!(cas(&r, "conf", "srcuser", "srcuser"), 0);
    assert!(cas(&r, "conf", " srcuser=\"GG_Compta\"", "") > 0);
    assert!(cas(&r, "conf", " srcuser=\"GG_Compta\"", " srcuser=any") > 0);
    assert!(cas(&r, "conf", "srcuserdomain=example.com", "srcuserdomain=example.net") > 0);
    let r = sns("srcuser=GG_Compta srcusertype=group srcuserdomain=example.com");
    assert_eq!(cas(&r, "conf", "set groups", "set groups"), 0);
    assert!(cas(&r, "conf", "set groups \"GG_Compta\"", "") > 0);
    assert!(cas(&r, "conf", "set groups \"GG_Compta\"", "set groups \"Autre\"") > 0);
    assert!(cas(&r, "utilisateurs", "set member \"example.com\"", "") > 0);
}

/* ---------- secrets ---------- */

#[test]
fn aucun_secret_recopie() {
    for r in [fgt("set groups \"Compta\" \"Locaux\" \"Tout_RAD\""), sns("srcuser=any")] {
        assert!(!tout(&r).contains("Secret") || !tout(&r).replace("Secrets d'authentification", "").contains("Secret"), "{}", tout(&r));
    }
}

#[test]
fn aller_retour() {
    let r = fgt("set groups \"Compta\"");
    // Le DN n'est pas dans les commandes Stormshield : sans lui, la condition n'est pas devinée.
    let t = format!("{}{}", fichier(&r, "utilisateurs"), fichier(&r, "conf"));
    let b = convertir(&t, false, &Options::default());
    assert!(!fichier(&b, "conf").contains("set groups") && b.ouvertes() > 0 && b.rapport().contains("USER GROUP LIST"), "{}", b.rapport());
}

#[test]
fn masquage_des_comptes() {
    let f = format!("{PORTS}{COMPTES}{}", politique("set groups \"Compta\"\nset users \"carole\"", "accept"));
    let s = format!("{SNS}[EXT_LDAP]\nhost=ad1.example.com\nuser=cn=lecteur\npassword=SecretAnnuaire1\nCONFIG FILTER RULE INSERT index=1 type=filter state=on action=pass srctarget=any srcuser=GG_Compta srcusertype=group srcuserdomain=example.com dsttarget=any dstport=https\n");
    for t in [f, s] {
        let m = masquer(&t);
        assert!(m.refus.is_empty(), "{:?}", m.refus);
        let bas = m.texte.to_lowercase();
        for x in ["Secret", "alice", "bruno", "carole", "lecteur", "Compta", "example.com", "Locaux", "martin", "Petit"] {
            let fuite = bas.lines().find(|l| l.contains(&x.to_lowercase()) && !(x == "Secret" && l.trim().starts_with("set secret ")));
            assert!(fuite.is_none(), "« {x} » a fui : {fuite:?}");
        }
    }
}

/// Beaucoup de règles à identité : le contrôle croisé ne doit pas devenir lent.
#[test]
fn volume() {
    let r: String = (1..=2000).map(|i| format!("CONFIG FILTER RULE INSERT index={i} type=filter state=on action=pass srctarget=any srcuser=GG_Compta srcusertype=group srcuserdomain=example.com dsttarget=any dstport={i}\n")).collect();
    let d = std::time::Instant::now();
    let r = convertir(&format!("{SNS}{r}"), false, &Options::default());
    assert_eq!((fichier(&r, "conf").matches("set groups \"GG_Compta\"").count(), r.elargis()), (2000, 0));
    assert!(d.elapsed().as_secs() < 20, "{:?}", d.elapsed());
}

#[test]
fn sns_nat_par_utilisateur_signale() {
    let r = convertir(&format!("{SNS}CONFIG FILTER RULE INSERT index=1 type=nat state=on action=nat srctarget=any srcuser=alice dsttarget=any dstport=any natsrctarget=Firewall_out\n"), false, &Options::default());
    assert!(r.rapport().contains("Translation limitée à un utilisateur"), "{}", r.rapport());
}

/// Un membre retiré ensuite ne doit pas revenir dans le groupe.
#[test]
fn sns_membre_retire_et_dn_sur_une_ligne() {
    let c = "srcuser=Locaux srcusertype=group srcuserdomain=interne.example";
    for x in ["USER GROUP REMOVEFROM group=Locaux member=bruno", "USER GROUP DELUSER Locaux bruno", "USER REMOVE bruno"] {
        elargie(&sns_avec(&format!("{SNS}{x}\n"), "pass", c), "non suivies");
    }
    let montre = "USER GROUP SHOW group=Locaux domainname=interne.example\n[Group]\ncn=\"Locaux\"\nmember=\"cn=Alice Martin,ou=users,o=essai,dc=example\"\n";
    let r = sns_avec(&format!("{SNS}{montre}"), "pass", c);
    gardee(&r);
    assert_eq!(bloc(fichier(&r, "utilisateurs"), "user group", "Locaux").trim(), "set member \"alice\"");
    let deux = SNS.replace("cn=GG_Compta,ou=Groupes,dc=example,dc=com", "cn=GG_Autre,ou=Groupes,dc=example,dc=com cn=GG_Compta,ou=Groupes,dc=example,dc=com");
    let r = sns_avec(&deux, "pass", "srcuser=GG_Autre srcusertype=group srcuserdomain=example.com");
    gardee(&r);
    assert!(fichier(&r, "utilisateurs").contains("set group-name \"cn=GG_Autre,ou=Groupes,dc=example,dc=com\""));
}

/* ---------- défauts trouvés à la relecture ---------- */

/// Annuaire AD seul, puis deux politiques, 7 et 8.
fn deux_politiques(comptes: &str, un: &str, deux: &str) -> Resultat {
    let p = politique(un, "accept").replace("next\nend\n", "next\n") + &politique(deux, "accept").replace("config firewall policy\nedit 7\n", "edit 8\n");
    convertir(&format!("{PORTS}{comptes}{p}"), true, &Options::default())
}
const AD: &str = "config user ldap\nedit \"AD\"\nset server \"ad1.example.com\"\nset dn \"dc=example,dc=com\"\nset secure ldaps\nnext\nend\n";
/// Règle Stormshield seule, après les lignes données.
fn seule(t: &str, plus: &str) -> Resultat {
    sns_avec(t, "pass", plus)
}
const EXTERNE: &str = "CONFIG LDAP EXTERNAL domainname=example.com basedn=\"dc=example,dc=com\" host=ad1.example.com auth=SSL user=\"cn=l,ou=s\" password=Secret1 groupsdn=\"ou=Groupes,dc=example,dc=com\"\n";
const INTERNE: &str = "CONFIG LDAP INITIALIZE domainname=interne.example o=essai dc=example password=Secret2\nUSER CREATE uid=alice name=A domainname=interne.example\nUSER CREATE uid=bruno name=B domainname=interne.example\n";
#[track_caller]
fn personne(r: &Resultat) {
    assert_eq!((r.ouvertes(), r.elargis()), (0, 0), "{}", r.rapport());
    assert!(r.rapport().contains("sans aucun membre actif") && fichier(r, "conf").contains("A_COMPLETER"), "{}\n{}", r.rapport(), fichier(r, "conf"));
}

#[test]
fn homonymes_cites_par_les_regles_ou_dans_un_groupe_refuse() {
    let dn = |v: &str| format!("CN=Compta,OU={v},DC=example,DC=com");
    let r = deux_politiques(AD, &format!("set fsso-groups \"{}\"", dn("Paris")), &format!("set fsso-groups \"{}\"", dn("Lyon")));
    assert_eq!(r.ouvertes(), 2, "{}", r.rapport());
    assert!(!fichier(&r, "conf").contains("srcuser") && r.rapport().contains("plusieurs groupes « Compta »"));
    // Le second DN n'est que dans un groupe refusé pour une autre raison.
    let g = |n: &str, m: &str, v: &str| format!("edit \"{n}\"\nset member {m}\nconfig match\nedit 1\nset server-name \"AD\"\nset group-name \"{}\"\nnext\nend\nnext\n", dn(v));
    let c = format!("{AD}config user tacacs+\nedit \"TAC\"\nset server \"10.0.2.8\"\nnext\nend\nconfig user group\n{}{}end\n", g("G1", "\"AD\"", "Paris"), g("G2", "\"AD\" \"TAC\"", "Lyon"));
    let r = deux_politiques(&c, "set groups \"G1\"", "set groups \"G2\"");
    assert_eq!(r.ouvertes(), 2, "{}", r.rapport());
    // Le même DN, écrit autrement, n'est pas un homonyme.
    let r = deux_politiques(AD, &format!("set fsso-groups \"{}\"", dn("Paris")), &format!("set fsso-groups \"{}\"", dn("Paris").to_lowercase()));
    assert_eq!(r.ouvertes(), 0, "{}", r.rapport());
}

#[test]
fn secret_dans_une_adresse_jamais_recopie() {
    for h in ["ldap://svc:Secret3@ad1.example.com", "svc:Secret3@ad1.example.com", "ad1.example.com?p=Secret3"] {
        let t = format!("{INTERNE}CONFIG LDAP EXTERNAL domainname=example.com basedn=\"dc=example,dc=com\" host=\"{h}\" backuphost=\"{h}\" auth=SSL\nCONFIG AUTH RADIUS state=1 host=\"{h}\" bhost=\"{h}\" port=\"{h}\"\n");
        let r = seule(&t, &format!("srcuser=any srcuserdomain=\"{h}\" srcusermethod=\"{h}\""));
        let x = tout(&r).replace(&format!("srcuserdomain=\"{h}\""), "");
        assert!(!x.contains("Secret3"), "{x}");
        let r = fgt_avec(&COMPTES.replace("ad1.example.com", h).replace("10.0.2.9", h).replace("tacacs+\nset tacacs+-server \"TAC\"", &format!("\"{h}\"")).replace("set secure ldaps", &format!("set member-attr \"{h}\"\nset secure ldaps")), "set groups \"Compta\"", "accept");
        assert!(!tout(&r).contains("Secret3"), "{}", tout(&r));
        let m = masquer(&t);
        assert!(m.refus.is_empty() && !m.texte.contains("Secret3"), "{}", m.texte);
    }
}

#[test]
fn annuaires_fortigate_a_la_casse_pres() {
    let c = format!("{AD}config user ldap\nedit \"ad\"\nset server \"ad9.example.net\"\nset dn \"dc=example,dc=net\"\nset secure ldaps\nnext\nend\nconfig user local\nedit \"carole\"\nset type ldap\nset ldap-server \"ad\"\nnext\nend\n");
    let r = deux_politiques(&c, "set users \"carole\"", "set fsso-groups \"CN=Zed,OU=Lyon,DC=example,DC=net\"");
    let f = fichier(&r, "conf");
    assert!(f.contains("srcuser=\"carole\" srcusertype=user srcuserdomain=example.net") && f.contains("srcuser=\"Zed\" srcusertype=group srcuserdomain=example.net"), "{f}");
    assert!(!f.contains("example.com"), "{f}");
}

#[test]
fn comptes_internes_inconnus_ne_sont_pas_vides() {
    let t = format!("{EXTERNE}CONFIG LDAP INITIALIZE domainname=interne.example o=essai dc=example password=x\n");
    for c in ["srcuser=any", "srcuser=any srcuserdomain=interne.example"] {
        elargie(&seule(&t, c), "comptes de l'annuaire interne absents du fichier lu");
    }
    // Connus en partie : le groupe écrit ne contient que ceux du fichier, et c'est dit.
    let r = seule(INTERNE, "srcuser=any");
    gardee(&r);
    assert!(r.rapport().contains("que les comptes présents dans le fichier lu"));
}

#[test]
fn membres_ajoutes_avec_et_sans_annuaire() {
    let c = "srcuser=G srcusertype=group srcuserdomain=interne.example";
    let r = seule(&format!("{INTERNE}USER GROUP NEW name=G member=alice domainname=interne.example\nUSER GROUP ADDTO group=G member=bruno\n"), c);
    gardee(&r);
    assert_eq!(bloc(fichier(&r, "utilisateurs"), "user group", "G").trim(), "set member \"alice\" \"bruno\"");
    // Un ajout sans la création du groupe : les premiers membres sont inconnus.
    elargie(&seule(&format!("{INTERNE}USER GROUP ADDTO group=G member=bruno domainname=interne.example\n"), c), "une partie des membres");
    // Un ajout dont l'annuaire reste inconnu.
    elargie(&seule(&format!("{INTERNE}{EXTERNE}USER GROUP NEW name=G member=alice domainname=interne.example\nUSER GROUP ADDTO group=G member=bruno\n"), c), "une partie des membres");
}

#[test]
fn annuaire_eteint_retire_ou_renomme() {
    let bob = |d: &str| format!("srcuser=bob srcusertype=user srcuserdomain={d}");
    for x in ["CONFIG LDAP STATE domainname=example.com state=off", "CONFIG LDAP STATE state=0"] {
        personne(&seule(&format!("{EXTERNE}{x}\n"), &bob("example.com")));
    }
    gardee(&seule(&format!("{EXTERNE}CONFIG LDAP STATE state=off\nCONFIG LDAP STATE state=on\n"), &bob("example.com")));
    gardee(&seule(&format!("{EXTERNE}CONFIG LDAP STATE\n"), &bob("example.com")));
    for x in ["CONFIG LDAP REMOVE domainname=example.com force=on", "CONFIG LDAP REMOVE domain=example.com", "CONFIG LDAP RENAME domainname=example.com newname=nouveau.example"] {
        let r = seule(&format!("{EXTERNE}{x}\n"), &bob("example.com"));
        elargie(&r, "absent du fichier lu");
        assert!(!fichier(&r, "utilisateurs").contains("edit \"example.com\""));
    }
    let r = seule(&format!("{EXTERNE}CONFIG LDAP RENAME domainname=example.com newname=nouveau.example\n"), &bob("nouveau.example"));
    gardee(&r);
    assert!(bloc(fichier(&r, "utilisateurs"), "user local", "bob").contains("\"nouveau.example\""));
    // Retiré puis déclaré à nouveau : rien ne reste du premier.
    let r = seule(&format!("{EXTERNE}CONFIG LDAP REMOVE domainname=example.com\nCONFIG LDAP EXTERNAL domainname=example.com basedn=\"dc=example,dc=net\" host=ad2.example.net auth=SSL\n"), &bob("example.com"));
    gardee(&r);
    let a = bloc(fichier(&r, "utilisateurs"), "user ldap", "example.com");
    assert!(a.contains("dc=example,dc=net") && !a.contains("ad1") && a.contains("anonymous"), "{a}");
    // Le reste n'est pas suivi : l'annuaire devient incertain.
    for x in ["CONFIG LDAP DELMAP domainname=example.com", "CONFIG LDAP ACTIVATE CANCEL", "CONFIG LDAP NOUVEAUTE"] {
        elargie(&seule(&format!("{EXTERNE}{x}\n"), &bob("example.com")), "non suivie");
    }
}

#[test]
fn compte_retire_jamais_recree() {
    let t = format!("{INTERNE}USER CREATE uid=zed name=Z domainname=interne.example\nUSER REMOVE zed\n");
    for c in ["srcuser=zed srcusertype=user srcuserdomain=interne.example", "srcuser=any srcuserdomain=interne.example"] {
        let r = seule(&t, c);
        elargie(&r, "non suivies");
        assert!(!fichier(&r, "utilisateurs").contains("zed"), "{}", fichier(&r, "utilisateurs"));
    }
}

#[test]
fn comptes_a_la_casse_pres_refuses() {
    let c = "config user local\nedit \"alice\"\nset type password\nnext\nedit \"Alice\"\nset type password\nnext\nedit \"bob\"\nset type password\nnext\nend\nconfig user group\nedit \"L1\"\nset member \"alice\"\nnext\nend\n";
    let r = deux_politiques(c, "set groups \"L1\"", "set users \"Alice\"");
    assert_eq!(r.ouvertes(), 2, "{}", r.rapport());
    let u = fichier(&r, "utilisateurs");
    assert!(r.rapport().contains("à la casse près") && !u.to_lowercase().contains("alice") && u.contains("uid=\"bob\""), "{u}");
}

#[test]
fn radius_ajoute_a_tous_les_groupes() {
    let c = COMPTES.replace("set server \"10.0.2.9\"", "set server \"10.0.2.9\"\nset all-usergroup enable");
    for g in ["Locaux", "Vide", "Compta"] {
        let r = fgt_avec(&c, &format!("set groups \"{g}\""), "accept");
        gardee(&r);
        assert!(lignes(&r).iter().any(|l| l.contains(" srcuser=any srcusermethod=radius ")), "{g}");
        assert!(r.rapport().contains("all-usergroup"));
    }
}

#[test]
fn compte_et_groupe_d_usine() {
    let c = "config user local\nedit \"guest\"\nset type password\nnext\nedit \"bob\"\nset type password\nnext\nend\nconfig user group\nedit \"Guest-group\"\nset member \"guest\"\nnext\nend\n";
    let u = |plus: &str| { let r = fgt_avec(c, plus, "accept"); fichier(&r, "utilisateurs").to_string() };
    assert!(!u("").to_lowercase().contains("guest") && u("").contains("uid=\"bob\""), "{}", u(""));
    assert!(u("set users \"guest\"").contains("USER CREATE uid=\"guest\"") && !u("set users \"guest\"").contains("Guest-group"));
    let g = u("set groups \"Guest-group\"");
    assert!(g.contains("USER CREATE uid=\"guest\"") && g.contains("USER GROUP NEW name=\"Guest-group\" member=\"guest\""), "{g}");
}

#[test]
fn radius_eteint_n_authentifie_personne() {
    let t = format!("{EXTERNE}CONFIG AUTH RADIUS state=0 host=10.0.2.9 key=Secret2\n");
    let r = seule(&t, "srcuser=any");
    gardee(&r);
    assert!(fichier(&r, "conf").contains("set groups \"Tous_example.com\"\n"), "{}", fichier(&r, "conf"));
    personne(&seule(&t, "srcuser=any srcusermethod=radius"));
}

#[test]
fn reglage_de_l_annuaire_interne() {
    for x in ["CONFIG LDAP UPDATE domainname=interne.example nestedgroups=1", "CONFIG LDAP UPDATE nestedgroups=1", "CONFIG LDAP STATE domainname=interne.example state=on"] {
        let r = seule(&format!("{INTERNE}{x}\n"), "srcuser=any");
        gardee(&r);
        assert!(!fichier(&r, "utilisateurs").contains("config user ldap") && !r.rapport().contains("Annuaire interne.example"), "{}", r.rapport());
    }
    personne(&seule(&format!("{INTERNE}CONFIG LDAP STATE domainname=interne.example state=off\n"), "srcuser=any srcuserdomain=interne.example"));
}

#[test]
fn groupes_imbriques() {
    let t = format!("{INTERNE}USER GROUP NEW name=Sous member=bruno domainname=interne.example\nUSER GROUP NEW name=G member=alice domainname=interne.example\nUSER GROUP ADDTO group=G member=Sous domainname=interne.example\n");
    let c = "srcuser=G srcusertype=group srcuserdomain=interne.example";
    let regle = |n: &str| format!("{t}CONFIG LDAP UPDATE domainname=interne.example nestedgroups={n}\n");
    elargie(&seule(&regle("0"), c), "nestedgroups=0");
    let r = seule(&regle("1"), c);
    gardee(&r);
    assert!(!r.rapport().contains("nestedgroups"));
    let r = seule(&t, c);
    gardee(&r);
    assert!(r.rapport().contains("ne dit pas si les sous-groupes étaient admis"), "{}", r.rapport());
}

#[test]
fn dn_suppose_dit_clairement() {
    let c = "srcuser=Compta srcusertype=group srcuserdomain=example.com";
    let r = seule(EXTERNE, c);
    gardee(&r);
    assert!(r.rapport().contains("supposé d'après « groupsdn » (cn=Compta,ou=Groupes,dc=example,dc=com)") && r.rapport().contains("DN supposé"), "{}", r.rapport());
    let r = seule(&format!("{EXTERNE}USER GROUP LIST domainname=example.com\ncn=Compta,ou=Groupes,dc=example,dc=com\n"), c);
    gardee(&r);
    assert!(!r.rapport().contains("supposé"), "{}", r.rapport());
}

#[test]
fn port_radius_par_un_objet_service() {
    let port = |p: &str| { let r = fgt_avec(&COMPTES.replace("set server \"10.0.2.9\"", &format!("set server \"10.0.2.9\"\nset secondary-server \"10.0.2.10\"\nset radius-port {p}")), "", "accept"); fichier(&r, "utilisateurs").to_string() };
    let u = port("1645");
    let (objet, serveur) = (u.find("CONFIG OBJECT SERVICE NEW name=RADIUS_1645 port=1645 proto=udp").unwrap(), u.find("CONFIG AUTH RADIUS state=0 host=10.0.2.9 port=RADIUS_1645 key=").unwrap());
    assert!(objet < serveur && u.contains("bhost=10.0.2.10 bport=RADIUS_1645 bkey="), "{u}");
    assert!(!port("1812").contains("port="), "{}", port("1812"));
}

#[test]
fn annuaire_interne_menace_en_tete() {
    let r = fgt("set groups \"Compta\"");
    assert!(r.risques().any(|p| p.lieu == "Annuaires" && p.msg.contains("détruire l'annuaire interne")), "{}", r.rapport());
    assert!(fichier(&r, "utilisateurs").starts_with("# RISQUE : "));
    // Sans annuaire externe à déclarer, rien à craindre.
    let r = fgt_avec("config user local\nedit \"bob\"\nset type password\nnext\nend\n", "set users \"bob\"", "accept");
    assert!(r.risques().count() == 0 && !fichier(&r, "utilisateurs").contains('#'), "{}", r.rapport());
}

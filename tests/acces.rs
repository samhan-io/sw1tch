//! Accès distant : VPN SSL FortiGate vers Stormshield, et VPN SSL Stormshield vers IPsec IKEv2 FortiGate.
//! Un piège par essai. Adresses de documentation, noms et secrets fictifs.

use sw1tch::masque::masquer;
use sw1tch::modele::Trace;
use sw1tch::{convertir, Options, Resultat};

const BASE: &str = "config system interface
    edit \"wan1\"
        set vdom \"root\"
        set ip 203.0.113.2 255.255.255.0
        set role wan
        set type physical
    next
    edit \"port1\"
        set vdom \"root\"
        set ip 192.0.2.1 255.255.255.0
        set role lan
        set type physical
    next
end
config user local
    edit \"alice\"
        set type password
        set passwd ENC c2VjcmV0
    next
    edit \"bob\"
        set type password
    next
end
config user group
    edit \"Nomades\"
        set member \"alice\"
    next
    edit \"Presta\"
        set member \"bob\"
    next
end
config firewall address
    edit \"POOL_SSL\"
        set subnet 10.99.0.0 255.255.255.0
    next
    edit \"LAN\"
        set subnet 192.0.2.0 255.255.255.0
    next
    edit \"SRV\"
        set subnet 192.0.2.10 255.255.255.255
    next
    edit \"BUREAU\"
        set subnet 198.51.100.0 255.255.255.0
    next
end
";
const REGLAGES: &str = "config vpn ssl settings
    set servercert \"CertServeur\"
    set tunnel-ip-pools \"POOL_SSL\"
    set dns-server1 192.0.2.53
    set dns-suffix \"example.com\"
    set port 10443
    set source-interface \"wan1\"
    set source-address \"all\"
    set default-portal \"aucun\"
    config authentication-rule
        edit 1
            set groups \"Nomades\"
            set portal \"tunnel\"
        next
    end
end
";
const PORTAILS: &str = "config vpn ssl web portal
    edit \"tunnel\"
        set tunnel-mode enable
        set ip-pools \"POOL_SSL\"
        set split-tunneling-routing-address \"LAN\"
    next
    edit \"aucun\"
    next
    edit \"web\"
        set web-mode enable
        config bookmark-group
            edit \"gui-bookmarks\"
                config bookmarks
                    edit \"Intranet\"
                        set url \"https://lecteur:motdepasse9@intranet.example.com/a?jeton=abc123\"
                        set logon-user \"svc-intranet\"
                        set logon-password ENC ZmF2b3Jp
                    next
                    edit \"Bureau distant\"
                        set apptype rdp
                        set host \"192.0.2.77\"
                        set port 3389
                    next
                end
            next
        end
    next
end
";
const POLITIQUES: &str = "config firewall policy
    edit 1
        set name \"Nomades vers serveur\"
        set srcintf \"ssl.root\"
        set dstintf \"port1\"
        set srcaddr \"all\"
        set dstaddr \"SRV\"
        set action accept
        set schedule \"always\"
        set service \"HTTPS\"
        set groups \"Nomades\"
    next
end
";
/// Conf FortiGate complète, avec un remplacement par paire.
fn conf(l: &[(&str, &str)]) -> String {
    let mut t = [BASE, REGLAGES, PORTAILS, POLITIQUES].concat();
    for (a, b) in l {
        assert!(t.contains(a), "essai mal écrit : {a}");
        t = t.replace(a, b);
    }
    t
}
fn fichier<'a>(r: &'a Resultat, id: &str) -> &'a str {
    r.fichiers.iter().find(|f| f.id == id).map_or("", |f| f.texte.as_str())
}
fn ligne<'a>(t: &'a str, debut: &str) -> Vec<&'a str> {
    t.lines().filter(|l| l.trim_start().starts_with(debut)).collect()
}
fn trace(r: &Resultat) -> &Trace {
    r.trace.iter().find(|t| t.de == "VPN SSL").unwrap_or_else(|| panic!("aucune ligne VPN SSL : {:?}", r.ir.issues))
}
fn dit(r: &Resultat, m: &str) -> bool {
    r.rapport().contains(m)
}
/// Rien n'est élargi sans être annoncé, et la relecture ne trouve aucun écart inexpliqué.
fn sain(r: Resultat) -> Resultat {
    let v = r.verif.as_ref().expect("relecture");
    assert!(v.diffs.iter().all(|d| d.attendu), "{:#?}\n{:#?}\n{:#?}", v.diffs, r.fichiers, r.trace);
    r
}
fn sns(l: &[(&str, &str)]) -> Resultat {
    sain(convertir(&conf(l), true, &Options::default()))
}
/// Sortie 2 du programme.
fn alerte(r: &Resultat) -> bool {
    r.ouvertes() + r.risques().count() + r.blocages_perdus() > 0
}
fn droits(r: &Resultat) -> Vec<&str> {
    ligne(fichier(r, "acces"), "USER ACCESS RIGHT INSERT")
}
fn allume(r: &Resultat) -> bool {
    fichier(r, "acces").contains("CONFIG OPENVPN UPDATE state=1")
}
fn ferme(r: &Resultat) {
    assert!(!allume(r) && fichier(r, "acces").contains("CONFIG OPENVPN UPDATE state=0"), "{}", fichier(r, "acces"));
}

/* ---------- FortiGate vers Stormshield ---------- */

#[test]
fn vpn_ssl_complet() {
    let r = sns(&[]);
    let t = fichier(&r, "acces");
    let service = ligne(t, "CONFIG OPENVPN UPDATE state=")[0];
    for x in ["state=1", "udppool=NOMADES_POOL_UDP", " pool=NOMADES_POOL_TCP", "route=NOMADES_RESEAU_1", "primaryDns=NOMADES_DNS_1", "domainName=example.com", "serverPublicAddr=203.0.113.2", "Inactive=300"] {
        assert!(service.contains(x), "{x} : {service}");
    }
    assert!(t.contains("name=NOMADES_POOL_UDP ip=10.99.0.0 mask=255.255.255.128") && t.contains("name=NOMADES_POOL_TCP ip=10.99.0.128 mask=255.255.255.128"), "{t}");
    assert!(t.contains("name=NOMADES_RESEAU_1 ip=192.0.2.0 mask=255.255.255.0") && t.contains("name=NOMADES_DNS_1 ip=192.0.2.53"), "{t}");
    assert!(t.contains("CONFIG OPENVPN UPDATE port=10443 udpport=10443"), "{t}");
    assert_eq!(droits(&r), ["USER ACCESS RIGHT INSERT state=on group=\"Nomades\" DomainName=annuaire.interne sponsoring=default ipsec=default openvpn=pass"]);
    // Le blocage par défaut vient avant tout le reste.
    let p = |x: &str| t.find(x).unwrap();
    assert!(p("DEFAULT UPDATE openvpn=block") < p("RIGHT INSERT") && p("RIGHT INSERT") < p("state=1") && t.trim_end().ends_with("CONFIG OPENVPN ACTIVATE"), "{t}");
    let f = ligne(fichier(&r, "conf"), "CONFIG FILTER RULE INSERT");
    assert!(f.len() == 1 && f[0].contains("srcif=any via=sslvpn") && f[0].contains("srcuser=\"Nomades\" srcusertype=group") && f[0].contains("dsttarget=SRV"), "{f:?}");
    assert!(fichier(&r, "utilisateurs").contains("USER ACCESS INSERT state=off group=\"Nomades\""));
    assert!(!alerte(&r) && dit(&r, "Chaque poste doit passer au client VPN SSL de Stormshield"), "{}", r.rapport());
    assert!(!dit(&r, "Autres sections"), "{:?}", r.ir.skipped);
}
#[test]
fn certificat_client_exige_de_tous() {
    for x in ["set reqclientcert enable", "set user-peer \"pairs\"", "set force-two-factor-auth enable"] {
        let r = sns(&[("    set port 10443\n", &format!("    {x}\n"))]);
        assert!(droits(&r).iter().all(|l| l.ends_with("openvpn=block")) && dit(&r, "certificat client était exigé de tout le monde"), "{x}");
        assert!(!allume(&r) && trace(&r).effet == "Flux coupé", "{x}");
    }
}
#[test]
fn certificat_client_d_une_regle() {
    let r = sns(&[("            set portal \"tunnel\"\n        next\n", "            set portal \"tunnel\"\n            set client-cert enable\n        next\n        edit 2\n            set groups \"Presta\"\n            set portal \"tunnel\"\n        next\n"), ("        set groups \"Nomades\"\n    next\nend\n", "        set groups \"Nomades\" \"Presta\"\n    next\nend\n")]);
    let d = droits(&r);
    assert!(d.len() == 2 && d[0].contains("Nomades") && d[0].ends_with("openvpn=block") && d[1].contains("Presta") && d[1].ends_with("openvpn=pass"), "{d:?}");
    assert!(dit(&r, "Règle d'authentification 1 : certificat client exigé"));
}
#[test]
fn portail_par_defaut_pour_tous() {
    // « Presta » n'a pas de règle d'authentification : il entre par le portail par défaut. Les autres non plus, mais rien ne les cite.
    let r = sns(&[("set default-portal \"aucun\"", "set default-portal \"tunnel\""), ("        set groups \"Nomades\"\n    next\nend\n", "        set groups \"Nomades\" \"Presta\"\n    next\nend\n")]);
    let t = fichier(&r, "acces");
    assert!(droits(&r).len() == 2 && t.contains("DEFAULT UPDATE openvpn=block") && !t.contains("DEFAULT UPDATE openvpn=pass"), "{t}");
    assert!(dit(&r, "jamais « tous les utilisateurs »"));
}
#[test]
fn portail_par_defaut_sans_tunnel() {
    let r = sns(&[("        set groups \"Nomades\"\n    next\nend\n", "        set groups \"Nomades\" \"Presta\"\n    next\nend\n")]);
    let d = droits(&r);
    assert!(d.len() == 2 && d[1].contains("Presta") && d[1].ends_with("openvpn=block"), "{d:?}");
}
#[test]
fn source_limitee() {
    let r = sns(&[("set source-address \"all\"", "set source-address \"BUREAU\"")]);
    assert!(allume(&r) && r.ouvertes() == 1 && dit(&r, "ACCÈS ÉLARGI : le VPN SSL n'acceptait que ces adresses publiques : BUREAU"), "{}", r.rapport());
}
#[test]
fn source_niee() {
    let r = sns(&[("set source-address \"all\"", "set source-address \"BUREAU\"\n    set source-address-negate enable")]);
    assert!(r.ouvertes() == 1 && dit(&r, "tout sauf BUREAU"));
    // « Tout sauf tout » : personne n'entrait.
    let r = sns(&[("set source-address \"all\"", "set source-address \"all\"\n    set source-address-negate enable")]);
    ferme(&r);
    assert!(dit(&r, "personne ne pouvait se connecter"));
}
#[test]
fn source_limitee_d_une_regle() {
    let r = sns(&[("            set groups \"Nomades\"\n", "            set source-address \"BUREAU\"\n            set groups \"Nomades\"\n")]);
    assert!(r.ouvertes() == 1 && dit(&r, "règle d'authentification 1 n'admettait que ces adresses publiques : BUREAU"));
}
#[test]
fn portail_inconnu() {
    let r = sns(&[("set portal \"tunnel\"", "set portal \"absent\"")]);
    assert!(!fichier(&r, "acces").contains("openvpn=pass") && !allume(&r) && dit(&r, "Portail « absent » absent de la conf"), "{}", r.rapport());
}
#[test]
fn controle_du_poste_perdu() {
    for x in ["set host-check av", "set os-check enable", "set mac-addr-check enable"] {
        let r = sns(&[("        set tunnel-mode enable\n", &format!("        set tunnel-mode enable\n        {x}\n"))]);
        assert!(r.ouvertes() == 1 && dit(&r, "ACCÈS ÉLARGI : contrôle du poste perdu"), "{x}");
    }
}
#[test]
fn pool_qui_recouvre_un_reseau() {
    let r = sns(&[("set subnet 10.99.0.0 255.255.255.0", "set subnet 192.0.2.128 255.255.255.128")]);
    ferme(&r);
    assert!(!fichier(&r, "acces").contains("pool=N") && dit(&r, "recouvrent le réseau de l'interface « port1 »"), "{}", fichier(&r, "acces"));
}
#[test]
fn pool_qui_recouvre_une_route() {
    let route = "config router static\n    edit 1\n        set dst 10.0.0.0 255.0.0.0\n        set gateway 192.0.2.254\n        set device \"port1\"\n    next\nend\nconfig firewall policy";
    let r = sns(&[("config firewall policy", route)]);
    ferme(&r);
    assert!(dit(&r, "la route vers 10.0.0.0/8"));
}
#[test]
fn pool_en_plage() {
    let r = sns(&[("        set subnet 10.99.0.0 255.255.255.0", "        set type iprange\n        set start-ip 10.99.0.10\n        set end-ip 10.99.0.99")]);
    ferme(&r);
    assert!(dit(&r, "10.99.0.10-10.99.0.99") && fichier(&r, "acces").contains("# A COMPLETER"));
}
#[test]
fn pool_absent() {
    let r = sns(&[("    set tunnel-ip-pools \"POOL_SSL\"\n", ""), ("        set ip-pools \"POOL_SSL\"\n", "")]);
    ferme(&r);
    assert!(dit(&r, "tunnel-ip-pools vide"));
}
#[test]
fn tunnel_complet_ou_partage() {
    let r = sns(&[("        set split-tunneling-routing-address \"LAN\"\n", "        set split-tunneling disable\n")]);
    assert!(fichier(&r, "acces").contains("route=any"));
    // Sans liste, le FortiGate annonce les destinations des politiques, pas tout.
    let r = sns(&[("        set split-tunneling-routing-address \"LAN\"\n", "")]);
    let t = fichier(&r, "acces");
    assert!(t.contains("name=NOMADES_RESEAU_1 ip=192.0.2.10") && !t.contains("route=any"), "{t}");
    // Une liste niée n'est pas la liste.
    let r = sns(&[("routing-address \"LAN\"\n", "routing-address \"LAN\"\n        set split-tunneling-routing-negate enable\n")]);
    let t = fichier(&r, "acces");
    assert!(t.contains("ip=192.0.2.10") && !t.contains("name=NOMADES_RESEAU_1 ip=192.0.2.0") && dit(&r, "« tout sauf LAN » ne s'écrit pas"), "{t}");
}
#[test]
fn portails_partage_et_complet_melanges() {
    let r = sns(&[
        ("            set portal \"tunnel\"\n        next\n", "            set portal \"tunnel\"\n        next\n        edit 2\n            set groups \"Presta\"\n            set portal \"complet\"\n        next\n"),
        ("    edit \"aucun\"\n", "    edit \"complet\"\n        set tunnel-mode enable\n        set split-tunneling disable\n    next\n    edit \"aucun\"\n"),
        ("        set groups \"Nomades\"\n    next\nend\n", "        set groups \"Nomades\" \"Presta\"\n    next\nend\n"),
    ]);
    assert!(fichier(&r, "acces").contains("route=NOMADES_RESEAU_1") && dit(&r, "tunnel partagé pour tous"));
}
#[test]
fn politique_sans_groupe() {
    let r = sns(&[("        set groups \"Nomades\"\n    next\nend\n", "    next\nend\n")]);
    assert!(r.ouvertes() == 1 && dit(&r, "Politique du VPN SSL sans groupe ni utilisateur"), "{}", r.rapport());
    // Elle reste limitée au VPN.
    assert!(ligne(fichier(&r, "conf"), "CONFIG FILTER RULE INSERT").iter().all(|l| l.contains("via=sslvpn")));
}
#[test]
fn vpn_ssl_desactive() {
    let r = sns(&[("    set port 10443\n", "    set status disable\n")]);
    ferme(&r);
    assert!(!trace(&r).on && dit(&r, "désactivé dans la conf lue"));
    let r = sns(&[("    set source-interface \"wan1\"\n", "")]);
    ferme(&r);
    assert!(dit(&r, "Aucune interface d'écoute"));
}
#[test]
fn plusieurs_regles_dans_l_ordre() {
    // Même groupe deux fois : la première règle l'emporte. Ici elle ne donne pas de tunnel.
    let r = sns(&[("        edit 1\n            set groups \"Nomades\"\n            set portal \"tunnel\"\n        next\n", "        edit 5\n            set groups \"Nomades\"\n            set portal \"web\"\n        next\n        edit 2\n            set groups \"Presta\" \"Nomades\"\n            set portal \"tunnel\"\n        next\n"), ("        set groups \"Nomades\"\n    next\nend\n", "        set groups \"Nomades\" \"Presta\"\n    next\nend\n")]);
    let d = droits(&r);
    assert!(d.len() == 2 && d[0].contains("Nomades") && d[0].ends_with("openvpn=block") && d[1].contains("Presta") && d[1].ends_with("openvpn=pass"), "{d:?}");
}
#[test]
fn regle_d_authentification_sans_groupe() {
    let r = sns(&[("            set groups \"Nomades\"\n            set portal", "            set portal")]);
    assert!(dit(&r, "sans groupe ni utilisateur : 1") && !fichier(&r, "acces").contains("openvpn=pass"), "{}", r.rapport());
}
#[test]
fn groupe_intraduisible() {
    let r = sns(&[("        set member \"alice\"\n", "        set member \"disparu\"\n")]);
    assert!(droits(&r).is_empty() && !allume(&r) && dit(&r, "Accès BLOQUÉ pour le groupe « Nomades »"), "{}", r.rapport());
}
#[test]
fn portail_web_favoris_et_domaines_nommes() {
    let r = sns(&[
        ("            set portal \"tunnel\"\n", "            set portal \"web\"\n            set realm \"filiale\"\n"),
        ("config firewall policy", "config vpn ssl web realm\n    edit \"filiale\"\n        set max-concurrent-user 20\n    next\nend\nconfig firewall policy"),
    ]);
    for x in ["Mode web", "Favori « Intranet » (web)", "Favori « Bureau distant » (rdp)", "Domaine (realm) « filiale »", "20 connexions"] {
        assert!(dit(&r, x), "{x} : {}", r.rapport());
    }
}
#[test]
fn reglages_inconnus_signales() {
    let r = sns(&[("    set port 10443\n", "    set reglage-futur enable\n    set login-attempt-limit 5\n"), ("        set tunnel-mode enable\n", "        set tunnel-mode enable\n        set option-nouvelle enable\n")]);
    assert!(dit(&r, "reglage-futur") && dit(&r, "option-nouvelle") && dit(&r, "login-attempt-limit"), "{}", r.rapport());
}
#[test]
fn aucun_secret_ne_sort() {
    let r = sns(&[("            set portal \"tunnel\"\n", "            set portal \"web\"\n")]);
    let tout = format!("{}{}{}", r.fichiers.iter().map(|f| f.texte.as_str()).collect::<String>(), r.rapport(), r.json().ecrire());
    for x in ["motdepasse9", "abc123", "ZmF2b3Jp", "svc-intranet", "c2VjcmV0", "CertServeur"] {
        assert!(!tout.contains(x), "{x}");
    }
}
#[test]
fn acces_vers_les_postes() {
    let p = "end\nconfig firewall policy\n    edit 2\n        set srcintf \"port1\"\n        set dstintf \"ssl.root\"\n        set srcaddr \"LAN\"\n        set dstaddr \"all\"\n        set action accept\n        set schedule \"always\"\n        set service \"HTTPS\"\n    next\nend\n";
    let r = sns(&[("        set groups \"Nomades\"\n    next\nend\n", &format!("        set groups \"Nomades\"\n    next\n{p}"))]);
    let f = ligne(fichier(&r, "conf"), "CONFIG FILTER RULE INSERT");
    // Sans interface de sortie, « any » ouvrirait Internet : seules les adresses des postes restent.
    assert!(f.len() == 2 && f[1].contains("dsttarget=POOL_SSL") && !f[1].contains("dsttarget=any") && f[1].contains("dstif=any"), "{f:?}");
}
#[test]
fn route_et_nat_du_vpn() {
    let r = sns(&[
        ("config firewall policy", "config router static\n    edit 1\n        set dst 10.99.0.0 255.255.255.0\n        set device \"ssl.root\"\n    next\nend\nconfig firewall policy"),
        ("        set groups \"Nomades\"\n    next\nend\n", "        set groups \"Nomades\"\n        set nat enable\n    next\nend\n"),
    ]);
    assert!(allume(&r) && dit(&r, "Route vers l'interface du VPN SSL non reprise"));
    let n: Vec<&str> = fichier(&r, "conf").lines().chain(r.fichiers.iter().flat_map(|f| f.texte.lines())).filter(|l| l.contains("type=nat")).collect();
    assert!(!n.is_empty() && n.iter().all(|l| l.contains("srctarget=POOL_SSL")), "{n:?}");
}
#[test]
fn regle_any_ouverte_aux_postes() {
    let p = "        set groups \"Nomades\"\n    next\n    edit 3\n        set srcintf \"any\"\n        set dstintf \"port1\"\n        set srcaddr \"all\"\n        set dstaddr \"SRV\"\n        set action accept\n        set schedule \"always\"\n        set service \"HTTP\"\n    next\nend\n";
    let r = sns(&[("        set groups \"Nomades\"\n    next\nend\n", p)]);
    assert!(dit(&r, "valent aussi pour les postes nomades, sans condition de groupe : 3"), "{}", r.rapport());
}
#[test]
fn reglages_absents_du_fichier() {
    let r = sain(convertir(&[BASE, POLITIQUES].concat(), true, &Options::default()));
    assert!(fichier(&r, "acces").is_empty() && dit(&r, "ne sont pas dans le fichier") && fichier(&r, "conf").contains("via=sslvpn"));
}
#[test]
fn port_refuse() {
    let r = sns(&[("set port 10443", "set port 992")]);
    assert!(!fichier(&r, "acces").contains("port=992") && dit(&r, "Port 992 refusé"));
}

/* ---------- Stormshield vers FortiGate ---------- */

const SNS: &str = "[ethernet0]
Name=out
Address=203.0.113.2
Mask=255.255.255.0
Protected=0
[ethernet1]
Name=in
Address=192.0.2.1
Mask=255.255.255.0
Protected=1
CONFIG OBJECT NETWORK NEW name=PoolTCP ip=10.98.0.0 mask=255.255.255.0
CONFIG OBJECT NETWORK NEW name=PoolUDP ip=10.99.0.0 mask=255.255.255.0
CONFIG OBJECT NETWORK NEW name=LAN ip=192.0.2.0 mask=255.255.255.0
CONFIG OBJECT HOST NEW name=SRV ip=192.0.2.10
CONFIG OBJECT HOST NEW name=DNS1 ip=192.0.2.53
CONFIG LDAP INITIALIZE domainname=corp.example.com
USER CREATE uid=alice name=Alice
USER CREATE uid=bob name=Bob
USER GROUP NEW name=Nomades member=alice
USER GROUP NEW name=Presta member=bob
USER ACCESS DEFAULT UPDATE openvpn=block
USER ACCESS RIGHT INSERT state=on group=Nomades openvpn=pass
USER ACCESS ACTIVATE
CONFIG OPENVPN UPDATE state=1 pool=PoolTCP udppool=PoolUDP route=LAN primaryDns=DNS1 domainName=example.com serverPublicAddr=203.0.113.2 Inactive=600
CONFIG FILTER RULE INSERT index=9 type=filter state=on action=pass srctarget=any srcif=any via=sslvpn srcuser=Nomades srcusertype=group dsttarget=SRV dstif=any dstport=https
";
fn fgt(l: &[(&str, &str)]) -> Resultat {
    let mut t = SNS.to_string();
    for (a, b) in l {
        assert!(t.contains(a), "essai mal écrit : {a}");
        t = t.replace(a, b);
    }
    let r = sain(convertir(&t, false, &Options::default()));
    assert!(!r.fichiers.iter().any(|f| f.texte.contains("vpn ssl") || f.texte.contains("ssl.root")), "VPN SSL écrit");
    r
}
fn sans_tunnel(r: &Resultat) {
    assert!(!r.fichiers.iter().any(|f| f.texte.contains("phase1-interface") || f.texte.contains("VPN_NOMADES")), "{:#?}", r.fichiers);
}

#[test]
fn devient_un_ipsec_ikev2() {
    let r = fgt(&[]);
    let t = fichier(&r, "acces");
    for x in ["type dynamic", "interface \"out\"", "ike-version 2", "authmethod psk", "mode-cfg enable", "eap enable", "eap-identity send-request", "assign-ip-from name", "ipv4-name \"NOMADES_POOL\"", "ipv4-split-include \"NOMADES_RESEAU_1\"", "ipv4-dns-server1 192.0.2.53", "idle-timeoutinterval 10"] {
        assert!(t.contains(&format!("        set {x}\n")), "{x} : {t}");
    }
    assert!(t.contains("        set psksecret \n") && !t.contains("authusrgrp"), "{t}");
    assert!(t.contains("start-ip 10.99.0.1\n") && t.contains("end-ip 10.99.0.254\n") && t.contains("start-ip 10.98.0.1\n"), "{t}");
    let c = fichier(&r, "conf");
    assert!(c.contains("set srcintf \"VPN_NOMADES\"") && c.contains("set groups \"Nomades\""), "{c}");
    assert!(dit(&r, "LE CLIENT EST À CHANGER SUR CHAQUE PC") && dit(&r, "EAP-TTLS") && dit(&r, "Clé prépartagée") && !alerte(&r), "{}", r.rapport());
}
#[test]
fn reponse_de_show_lue() {
    let r = fgt(&[(
        "CONFIG OPENVPN UPDATE state=1 pool=PoolTCP udppool=PoolUDP route=LAN primaryDns=DNS1 domainName=example.com serverPublicAddr=203.0.113.2 Inactive=600\n",
        "CONFIG OPENVPN SHOW\n[Config]\nstate=1\npool=PoolTCP\nudppool=PoolUDP\nroute=LAN\nprimaryDns=DNS1\n",
    )]);
    assert!(fichier(&r, "acces").contains("ipv4-split-include"));
}
#[test]
fn regle_vpn_sans_identite() {
    // Sur Stormshield, tout poste connecté est authentifié : les admis deviennent les groupes de la politique.
    for x in ["", " srcuser=any", " srcusermethod=openvpn srcuser=any"] {
        let r = fgt(&[(" srcuser=Nomades srcusertype=group", x)]);
        let c = fichier(&r, "conf");
        assert!(c.contains("set srcintf \"VPN_NOMADES\"") && c.contains("set groups \"Nomades\"") && !c.contains("Presta"), "{x} : {c}");
    }
}
#[test]
fn groupe_sans_droit() {
    // Le citer dans la politique lui ouvrirait le tunnel.
    let r = fgt(&[("srcuser=Nomades", "srcuser=Presta")]);
    sans_tunnel(&r);
    assert!(dit(&r, "« Presta » n'avait pas") && r.trace.iter().any(|t| t.de == "1" && t.effet == "Flux coupé"), "{}", r.rapport());
}
#[test]
fn droit_par_defaut_ouvert() {
    let r = fgt(&[("DEFAULT UPDATE openvpn=block", "DEFAULT UPDATE openvpn=pass"), ("group=Nomades openvpn=pass", "group=Presta openvpn=block")]);
    // Un membre refusé ne se retranche pas d'un groupe admis.
    assert!(r.risques().any(|p| p.msg.contains("interdit à groupe « Presta »")), "{}", r.rapport());
}
#[test]
fn droit_par_defaut_inconnu() {
    let r = fgt(&[("USER ACCESS DEFAULT UPDATE openvpn=block\n", ""), ("USER ACCESS RIGHT INSERT state=on group=Nomades openvpn=pass\n", "")]);
    sans_tunnel(&r);
    assert!(dit(&r, "Droit VPN SSL par défaut absent du fichier"));
}
#[test]
fn droits_modifies_plus_loin() {
    let r = fgt(&[("USER ACCESS ACTIVATE\n", "USER ACCESS RIGHT REMOVE position=1\nUSER ACCESS ACTIVATE\n")]);
    sans_tunnel(&r);
    assert!(dit(&r, "non suivies ont pu changer les droits"));
}
#[test]
fn service_eteint_ou_absent() {
    let r = fgt(&[("UPDATE state=1", "UPDATE state=0")]);
    sans_tunnel(&r);
    assert!(!trace(&r).on && dit(&r, "VPN SSL éteint dans la conf lue"));
    let l = SNS.lines().find(|l| l.starts_with("CONFIG OPENVPN")).unwrap().to_string() + "\n";
    let r = fgt(&[(&l, "")]);
    sans_tunnel(&r);
    assert!(dit(&r, "CONFIG OPENVPN SHOW"));
}
#[test]
fn tunnel_partage_illisible() {
    // Sans liste, le FortiGate enverrait tout dans le tunnel.
    for x in ["route=Absent ", ""] {
        let r = fgt(&[("route=LAN ", x)]);
        sans_tunnel(&r);
        assert!(dit(&r, "tout le trafic des postes passerait par le tunnel"), "{x}");
    }
}
#[test]
fn tunnel_complet_annonce() {
    let r = fgt(&[("route=LAN ", "route=any ")]);
    assert!(!fichier(&r, "acces").contains("split-include") && fichier(&r, "acces").contains("type dynamic") && dit(&r, "Tout le trafic des postes passe par le tunnel"));
}
#[test]
fn pool_sns_qui_recouvre() {
    let r = fgt(&[("name=PoolTCP ip=10.98.0.0", "name=PoolTCP ip=192.0.2.0")]);
    sans_tunnel(&r);
    assert!(dit(&r, "recouvrent le réseau de l'interface « in »"));
}
#[test]
fn blocage_du_vpn_garde() {
    let r = fgt(&[("CONFIG FILTER RULE INSERT", "CONFIG FILTER RULE INSERT index=9 type=filter state=on action=block srctarget=any srcif=sslvpn dsttarget=DNS1 dstif=any dstport=any\nCONFIG FILTER RULE INSERT")]);
    let c = fichier(&r, "conf");
    assert!(c.matches("set srcintf \"VPN_NOMADES\"").count() == 2 && c.contains("set action deny"), "{c}");
}
#[test]
fn regle_limitee_par_les_adresses_des_postes() {
    // Sans « via », la règle vise quand même les postes : elle doit exiger un groupe.
    let r = fgt(&[("srctarget=any srcif=any via=sslvpn srcuser=Nomades srcusertype=group", "srctarget=PoolUDP srcif=any")]);
    let c = fichier(&r, "conf");
    assert!(c.contains("set srcintf \"VPN_NOMADES\"") && c.contains("set groups \"Nomades\""), "{c}");
}
#[test]
fn regle_any_nomme_les_postes() {
    let r = fgt(&[("USER ACCESS ACTIVATE\n", "USER ACCESS ACTIVATE\nCONFIG FILTER RULE INSERT index=9 type=filter state=on action=pass srctarget=any srcif=any dsttarget=SRV dstif=any dstport=http\n")]);
    assert!(dit(&r, "valent aussi pour les postes nomades, sans condition de groupe : 1"), "{}", r.rapport());
}
#[test]
fn nat_des_postes() {
    let r = fgt(&[("dsttarget=SRV dstif=any dstport=https\n", "dsttarget=SRV dstif=any dstport=https\nCONFIG FILTER RULE INSERT index=9 type=nat state=on action=nat srctarget=any srcif=any via=sslvpn dsttarget=any dstif=in dstport=any natsrctarget=Firewall_in natdsttarget=original\n")]);
    assert!(!dit(&r, "NAT limité à une provenance") && fichier(&r, "conf").contains("set nat enable"), "{}", fichier(&r, "conf"));
}
#[test]
fn nom_du_tunnel_deja_pris() {
    let r = fgt(&[("Name=in\n", "Name=VPN_NOMADES\n")]);
    assert!(fichier(&r, "acces").contains("edit \"VPN_NOMADES_2\"") && fichier(&r, "conf").contains("set srcintf \"VPN_NOMADES_2\""), "{}", fichier(&r, "acces"));
}
#[test]
fn domaine_dns_non_porte() {
    assert!(dit(&fgt(&[]), "Nom de domaine « example.com »"));
}

/* ---------- masquage ---------- */

#[test]
fn masquage_des_sections() {
    let t = conf(&[("    set port 10443\n", "    set port 10443\n    set server-hostname \"portail.acme.fr\"\n")]);
    let m = masquer(&t).texte;
    for x in ["motdepasse9", "abc123", "ZmF2b3Jp", "svc-intranet", "intranet.example.com", "acme", "CertServeur", "alice"] {
        assert!(!m.contains(x), "{x} : {m}");
    }
    // Le texte masqué se convertit pareil.
    let (a, b) = (convertir(&t, true, &Options::default()), convertir(&m, true, &Options::default()));
    assert_eq!((allume(&a), droits(&a).len(), trace(&a).effet, trace(&a).flags.len()), (allume(&b), droits(&b).len(), trace(&b).effet, trace(&b).flags.len()), "{m}");
}
#[test]
fn masquage_stormshield() {
    let t = SNS.replace("serverPublicAddr=203.0.113.2", "serverPublicAddr=vpn.acme.fr");
    let m = masquer(&t).texte;
    assert!(!m.contains("acme") && !m.contains("domainName=example.com"), "{m}");
    assert!(m.contains("CONFIG OPENVPN UPDATE state=1 pool=") && m.contains(" udppool=") && m.contains(" route=LAN"), "{m}");
    // Les comptes sont masqués en entier : l'accès reste donc fermé, et le rapport dit pourquoi.
    let r = convertir(&m, false, &Options::default());
    assert!(!fichier(&r, "acces").contains("type dynamic") && trace(&r).effet == "Flux coupé", "{m}\n{}", r.rapport());
}

/* ---------- pièges relevés à la relecture ---------- */

/// Politique de plus, placée après celle du VPN.
fn politique(corps: &str) -> String {
    format!("        set groups \"Nomades\"\n    next\n    edit 9\n{corps}        set schedule \"always\"\n    next\nend\n")
}
const FIN: &str = "        set groups \"Nomades\"\n    next\nend\n";
const TOUS: &str = "        set groups \"Nomades\" \"Presta\"\n    next\nend\n";
const REGLE1: &str = "            set portal \"tunnel\"\n        next\n";
fn filtres(r: &Resultat) -> Vec<&str> {
    ligne(fichier(r, "conf"), "CONFIG FILTER RULE INSERT")
}
/// Politiques FortiGate, une par bloc.
fn blocs(r: &Resultat) -> Vec<&str> {
    let t = fichier(r, "conf");
    t.find("config firewall policy").map_or(vec![], |i| t[i..].split("\n    edit ").skip(1).collect())
}
const REGLE_SNS: &str = "dsttarget=SRV dstif=any dstport=https\n";
fn suite(l: &str) -> String {
    format!("{REGLE_SNS}{l}\n")
}

#[test]
fn blocage_vers_les_postes_et_une_autre_interface() {
    for action in ["deny", "accept"] {
        let p = politique(&format!("        set srcintf \"port1\"\n        set dstintf \"ssl.root\" \"wan1\"\n        set srcaddr \"LAN\"\n        set dstaddr \"all\"\n        set action {action}\n        set service \"ALL\"\n"));
        let r = sns(&[(FIN, &p)]);
        let f = filtres(&r);
        let mot = if action == "deny" { "action=block" } else { "action=pass" };
        // Les deux parts se suivent : la sortie, puis les adresses des postes.
        let k = f.iter().position(|l| l.contains("dstif=wan1")).unwrap_or_else(|| panic!("{f:#?}"));
        assert!(f[k].contains(mot) && f[k + 1].contains(mot) && f[k + 1].contains("dsttarget=POOL_SSL") && f[k + 1].contains("dstif=any"), "{action} {f:#?}");
        assert!(!dit(&r, "ouvrait aussi"));
    }
    // Adresses des postes illisibles : le blocage est perdu, et annoncé.
    let p = politique("        set srcintf \"port1\"\n        set dstintf \"ssl.root\" \"wan1\"\n        set srcaddr \"LAN\"\n        set dstaddr \"all\"\n        set action deny\n        set service \"ALL\"\n");
    let r = sns(&[(FIN, &p), ("    set tunnel-ip-pools \"POOL_SSL\"\n", ""), ("        set ip-pools \"POOL_SSL\"\n", "")]);
    assert!(r.blocages_perdus() == 1 && filtres(&r).iter().any(|l| l.contains("action=block") && l.contains("dstif=wan1")), "{}", r.rapport());
}
#[test]
fn groupe_sans_droit_jamais_cite_sur_le_tunnel() {
    for l in [
        "CONFIG FILTER RULE INSERT index=9 type=filter state=on action=pass srctarget=any srcif=any via=sslvpn srcuser=Presta srcusertype=group dsttarget=LAN dstif=any dstport=http",
        "CONFIG FILTER RULE INSERT index=9 type=filter state=on action=pass srctarget=any srcif=any srcuser=Presta srcusertype=group dsttarget=LAN dstif=any dstport=http",
        "CONFIG FILTER RULE INSERT index=9 type=filter state=on action=pass srctarget=PoolUDP srcif=any srcuser=Presta srcusertype=group dsttarget=LAN dstif=any dstport=http",
    ] {
        let r = fgt(&[(REGLE_SNS, &suite(l))]);
        assert!(fichier(&r, "acces").contains("type dynamic"), "{l}\n{}", r.rapport());
        for b in blocs(&r) {
            assert!(!b.contains("\"Presta\"") || !(b.contains("VPN_NOMADES") || b.contains("srcintf \"any\"")), "{l}\n{b}");
        }
        assert!(blocs(&r).iter().any(|b| b.contains("\"Nomades\"") && b.contains("srcintf \"VPN_NOMADES\"")), "{l}");
        assert!(dit(&r, "« Presta » n'avait pas"), "{l}\n{}", r.rapport());
    }
}
#[test]
fn second_facteur_ferme_le_tunnel() {
    for l in ["CONFIG AUTH TOTP UPDATE State=1 AuthSslVpn=on", "CONFIG AUTH TOTP UPDATE State=1", "CONFIG AUTH SHOW\n[totp]\nState=1\nAuthSslVpn=1"] {
        let r = fgt(&[("USER ACCESS ACTIVATE\n", &format!("USER ACCESS ACTIVATE\n{l}\n"))]);
        sans_tunnel(&r);
        assert!(dit(&r, "mot de passe à usage unique (TOTP) était exigé"), "{l}\n{}", r.rapport());
    }
    for l in ["CONFIG AUTH TOTP UPDATE State=0 AuthSslVpn=on", "CONFIG AUTH TOTP UPDATE State=1 AuthSslVpn=off", "CONFIG AUTH TOTP UPDATE State=1 AuthSslVpn=on\nCONFIG AUTH TOTP UPDATE State=0"] {
        assert!(fichier(&fgt(&[("USER ACCESS ACTIVATE\n", &format!("USER ACCESS ACTIVATE\n{l}\n"))]), "acces").contains("type dynamic"), "{l}");
    }
}
#[test]
fn authentification_forte_d_un_groupe() {
    for x in ["auth=pass authmethod=plain totp=1", "auth=pass authmethod=ssl", "auth=block"] {
        let r = fgt(&[("USER ACCESS ACTIVATE\n", &format!("USER ACCESS INSERT state=on group=Nomades {x} src=any\nUSER ACCESS ACTIVATE\n"))]);
        sans_tunnel(&r);
        assert!(dit(&r, "Accès BLOQUÉ pour le groupe « Nomades »"), "{x}\n{}", r.rapport());
    }
    // Une ligne limitée au réseau interne ne concerne pas les postes nomades.
    let r = fgt(&[("USER ACCESS ACTIVATE\n", "USER ACCESS INSERT state=on group=Nomades auth=block src=in\nUSER ACCESS ACTIVATE\n")]);
    assert!(fichier(&r, "acces").contains("type dynamic"), "{}", r.rapport());
    // Ligne changée ensuite : on ne sait plus ce qui vaut.
    sans_tunnel(&fgt(&[("USER ACCESS ACTIVATE\n", "USER ACCESS UPDATE position=1 auth=block\nUSER ACCESS ACTIVATE\n")]));
}
#[test]
fn controle_du_poste_stormshield() {
    for l in ["CONFIG HOSTCHECKING UPDATE State=1 AntivirusState=1 LocalFirewallState=1", "CONFIG HOSTCHECKING SHOW\n[Global]\nState=1\nOptional=0\n[Antivirus]\nState=1\n[LocalFirewall]\nState=1"] {
        let r = fgt(&[("USER ACCESS ACTIVATE\n", &format!("USER ACCESS ACTIVATE\n{l}\n"))]);
        assert!(alerte(&r) && dit(&r, "ACCÈS ÉLARGI") && dit(&r, "antivirus, pare-feu du poste"), "{l}\n{}", r.rapport());
    }
    let r = fgt(&[("USER ACCESS ACTIVATE\n", "USER ACCESS ACTIVATE\nCONFIG HOSTCHECKING UPDATE State=1 Optional=1 AntivirusState=1\n")]);
    assert!(!alerte(&r) && dit(&r, "Il était facultatif"), "{}", r.rapport());
    assert!(!dit(&fgt(&[("USER ACCESS ACTIVATE\n", "USER ACCESS ACTIVATE\nCONFIG HOSTCHECKING UPDATE State=0 AntivirusState=1\n")]), "Contrôle du poste"));
}
#[test]
fn ecoute_limitee_a_une_interface() {
    let r = sns(&[("set source-interface \"wan1\"", "set source-interface \"port1\"")]);
    let s = ligne(fichier(&r, "acces"), "CONFIG OPENVPN UPDATE state=")[0];
    assert!(s.contains("state=1") && s.contains(" BindAddr=Firewall_port1 udpBindAddr=Firewall_port1"), "{s}");
    // Plusieurs interfaces, ou le port du portail captif : la limite ne s'écrit pas.
    let trois = ("    next\nend\nconfig user local\n", "    next\n    edit \"port2\"\n        set vdom \"root\"\n        set ip 198.51.100.1 255.255.255.0\n        set type physical\n    next\nend\nconfig user local\n");
    for x in [("set source-interface \"wan1\"", "set source-interface \"wan1\" \"port1\""), ("    set port 10443\n", "    set port 443\n")] {
        let r = sns(&[trois, x]);
        assert!(alerte(&r) && dit(&r, "le service n'écoutait que sur") && !fichier(&r, "acces").contains("BindAddr"), "{}", r.rapport());
    }
}
#[test]
fn refus_intraduisible_avant_un_droit() {
    let avant = |g: &str| format!("    config authentication-rule\n        edit 7\n            set groups \"{g}\"\n            set portal \"web\"\n        next\n");
    let r = sns(&[("    config authentication-rule\n", &avant("Disparu"))]);
    assert!(allume(&r) && alerte(&r) && dit(&r, "le tunnel était refusé à"), "{}", r.rapport());
    // Le même refus placé après ne retirait rien.
    let r = sns(&[(REGLE1, &format!("{REGLE1}        edit 7\n            set groups \"Disparu\"\n            set portal \"web\"\n        next\n"))]);
    assert!(!alerte(&r), "{}", r.rapport());
}
#[test]
fn sections_repetees_fusionnees() {
    let r = sns(&[(PORTAILS, &format!("config vpn ssl settings\n    set reqclientcert enable\nend\n{PORTAILS}"))]);
    assert!(!allume(&r) && dit(&r, "certificat client était exigé"), "{}", r.rapport());
    // La seconde ne dit rien des interfaces ni des sources : celles de la première restent.
    let r = sns(&[(PORTAILS, &format!("config vpn ssl settings\n    set idle-timeout 60\nend\n{PORTAILS}config vpn ssl web portal\n    edit \"tunnel\"\n        set host-check av\n    next\nend\n"))]);
    assert!(allume(&r) && fichier(&r, "acces").contains("Inactive=60") && dit(&r, "contrôle du poste perdu") && alerte(&r), "{}", r.rapport());
}
#[test]
fn regle_sans_groupe_partagee_avec_le_reseau_local() {
    for src in ["srctarget=PoolUDP,LAN srcif=any", "srctarget=any srcif=in,sslvpn"] {
        let r = fgt(&[(REGLE_SNS, &suite(&format!("CONFIG FILTER RULE INSERT index=9 type=filter state=on action=pass {src} dsttarget=DNS1 dstif=any dstport=http")))]);
        let b: Vec<&str> = blocs(&r).into_iter().filter(|b| b.contains("\"DNS1\"")).collect();
        assert!(b.len() == 2, "{src} {b:#?}\n{}", r.rapport());
        assert!(!b[0].contains("VPN_NOMADES") && !b[0].contains("set groups"), "{}", b[0]);
        assert!(b[1].contains("srcintf \"VPN_NOMADES\"") && b[1].contains("set groups \"Nomades\""), "{}", b[1]);
    }
}
#[test]
fn tunnel_non_cree_sans_toucher_au_reseau_local() {
    let mixte = |a: &str| suite(&format!("CONFIG FILTER RULE INSERT index=9 type=filter state=on action={a} srctarget=any srcif=in,sslvpn dsttarget=DNS1 dstif=any dstport=http"));
    for (x, y) in [("CONFIG OPENVPN UPDATE state=1", "CONFIG OPENVPN UPDATE state=0"), ("USER ACCESS ACTIVATE\n", "USER ACCESS RIGHT MOVE position=1 to=2\n")] {
        for a in ["block", "pass"] {
            let r = fgt(&[(REGLE_SNS, &mixte(a)), (x, y)]);
            sans_tunnel(&r);
            let b = blocs(&r).into_iter().find(|b| b.contains("\"DNS1\"")).unwrap_or_else(|| panic!("{}", fichier(&r, "conf")));
            assert!(b.contains("srcintf \"in\"") && !b.contains("A_COMPLETER") && !b.contains("set status disable") && b.contains("set action accept") == (a == "pass"), "{b}");
        }
    }
    // Adresses des postes communes avec le réseau local : un blocage du réseau local n'est pas un blocage du VPN.
    let r = fgt(&[("name=PoolUDP ip=10.99.0.0", "name=PoolUDP ip=192.0.2.0"), (REGLE_SNS, &suite("CONFIG FILTER RULE INSERT index=9 type=filter state=on action=block srctarget=LAN srcif=any dsttarget=DNS1 dstif=any dstport=http"))]);
    sans_tunnel(&r);
    let b = blocs(&r).into_iter().find(|b| b.contains("\"DNS1\"")).unwrap();
    assert!(b.contains("srcaddr \"LAN\"") && !b.contains("A_COMPLETER"), "{b}");
}
#[test]
fn nom_du_tunnel_egal_a_un_port() {
    let o = Options { ifaces: vec![sw1tch::modele::LigneIface { src: "sslvpn".into(), dst: "out".into(), ..Default::default() }], ..Default::default() };
    let r = sain(convertir(SNS, false, &o));
    assert!(fichier(&r, "acces").contains("edit \"VPN_NOMADES\"") && dit(&r, "Le nom demandé pour le tunnel"), "{}", fichier(&r, "acces"));
}
#[test]
fn rien_de_perdu_sans_un_mot() {
    let r = sns(&[(REGLE1, "            set portal \"tunnel\"\n            set cipher medium\n        next\n")]);
    assert!(dit(&r, "niveau de chiffrement « medium »"), "{}", r.rapport());
    let r = sns(&[("    edit \"aucun\"\n", "    edit \"libre\"\n        set tunnel-mode enable\n        set host-check av\n    next\n    edit \"aucun\"\n")]);
    assert!(dit(&r, "libre (contrôle du poste : antivirus"), "{}", r.rapport());
    let r = sns(&[("    set port 10443\n", "    set status disable\n    set login-timeout 60\n"), (PORTAILS, &format!("{PORTAILS}config vpn ssl web realm\n    edit \"partenaires\"\n    next\nend\n"))]);
    assert!(dit(&r, "Favori « Intranet »") && dit(&r, "« partenaires »") && dit(&r, "login-timeout"), "{}", r.rapport());
    let r = sns(&[("set dns-suffix \"example.com\"", "set dns-suffix \"ex ample*com/\"")]);
    assert!(dit(&r, "Suffixe DNS illisible") || fichier(&r, "acces").contains("domainName=ex "), "{}", r.rapport());
    let r = sns(&[("set dns-suffix \"example.com\"", "set dns-suffix \"ex*ample.com\"")]);
    assert!(dit(&r, "Suffixe DNS illisible") && !fichier(&r, "acces").contains("domainName="), "{}", r.rapport());
    for (l, m) in [("CONFIG OPENVPN CHANGER state=0", "CONFIG OPENVPN CHANGER"), ("USER ACCESS RIGHT CHANGER position=1", "USER ACCESS RIGHT CHANGER"), ("USER ACCESS DEFAULT CHANGER openvpn=pass", "USER ACCESS DEFAULT CHANGER")] {
        let r = fgt(&[("USER ACCESS ACTIVATE\n", &format!("USER ACCESS ACTIVATE\n{l}\n"))]);
        sans_tunnel(&r);
        assert!(dit(&r, m), "{l}\n{}", r.rapport());
    }
}
#[test]
fn regle_any_avec_groupe() {
    let l = |g: &str| suite(&format!("CONFIG FILTER RULE INSERT index=9 type=filter state=on action=pass srctarget=any srcif=any {g}dsttarget=LAN dstif=any dstport=http"));
    assert!(!dit(&fgt(&[(REGLE_SNS, &l("srcuser=Nomades srcusertype=group "))]), "sans condition de groupe"));
    assert!(dit(&fgt(&[(REGLE_SNS, &l(""))]), "sans condition de groupe : 2"));
}
#[test]
fn regle_d_authentification_sans_politique() {
    let deux = format!("{REGLE1}        edit 2\n            set groups \"Presta\"\n            set portal \"tunnel\"\n        next\n");
    let r = sns(&[(REGLE1, &deux)]);
    assert!(droits(&r).len() == 1 && droits(&r)[0].contains("Nomades") && dit(&r, "aucune politique active du VPN SSL ne le cite"), "{:?}", droits(&r));
    assert_eq!(droits(&sns(&[(REGLE1, &deux), (FIN, TOUS)])).len(), 2);
}
#[test]
fn nom_de_favori_qui_ressemble_a_un_secret() {
    let r = sns(&[("edit \"Intranet\"", "edit \"jeton=ZXCV1234\""), ("edit \"Bureau distant\"", "edit \"https://u:QWER5678@h.example.com\""), ("set apptype rdp", "set apptype \"TYUI9012\"")]);
    let l = |g: &str| r.fichiers.iter().any(|f| f.texte.contains(g)) || dit(&r, g);
    assert!(!l("ZXCV1234") && !l("QWER5678") && !l("TYUI9012") && dit(&r, "(nom masqué)"), "{}", r.rapport());
}
#[test]
fn sources_du_service() {
    assert!(dit(&fgt(&[]), "répond à toutes les adresses sur l'interface externe") && !alerte(&fgt(&[])));
    let r = fgt(&[(REGLE_SNS, &suite("CONFIG FILTER RULE INSERT index=9 type=filter state=on action=block srctarget=any srcif=out dsttarget=Firewall_out dstif=any dstport=https"))]);
    assert!(alerte(&r) && dit(&r, "limitait les adresses qui atteignaient le VPN SSL"), "{}", r.rapport());
}
/// Une conf masquée garde ce qui ferme l'accès.
#[test]
fn masquage_du_second_facteur_et_des_controles() {
    let t = "CONFIG AUTH TOTP UPDATE State=1 AuthSslVpn=on Issuer=Acme\nCONFIG HOSTCHECKING UPDATE State=1 AntivirusState=1 MachineDomainNameList=corp.acme.fr\nCONFIG HOSTCHECKING SHOW\n[Global]\nState=1\nOptional=0\n[Antivirus]\nState=1\n";
    let m = masquer(t).texte;
    assert!(m.contains("CONFIG AUTH TOTP UPDATE State=1 AuthSslVpn=on") && m.contains("CONFIG HOSTCHECKING UPDATE State=1 AntivirusState=1") && m.contains("[Antivirus]") && m.contains("Optional=0"), "{m}");
    assert!(!m.to_lowercase().contains("acme"), "{m}");
}

/* ---------- favoris et confs retouchées ---------- */

#[test]
fn adresse_de_favori_sans_secret() {
    let ancien = "https://lecteur:motdepasse9@intranet.example.com/a?jeton=abc123";
    let lu = |u: &str| {
        let r = sns(&[(ancien, u)]);
        assert!(!r.fichiers.iter().any(|f| f.texte.contains("S3C")) && !dit(&r, "S3C") && !dit(&r, "R3T"), "{u}");
        let v = r.ir.acces.fgt.as_ref().unwrap();
        v.portails.iter().flat_map(|p| &p.signets).find(|s| s.nom == "Intranet").unwrap().clone()
    };
    for u in ["https://user:S3C/R3T@192.0.2.9/a", "https://user:S3CR3T?x@192.0.2.9/a", "https://user:S3CR3T#x@192.0.2.9/a", "user:S3CR3T", "https://user:S3CR3T/a", "user:S3C://R3T@192.0.2.9"] {
        assert!(lu(u).adresse.is_empty() && lu(u).secret, "{u} : {}", lu(u).adresse);
    }
    for (u, a) in [
        ("https://user:S3CR3T@192.0.2.9:8443/a", "https://192.0.2.9:8443/a"), ("https://192.0.2.9/a?token=S3CR3T", "https://192.0.2.9/a"), ("https://192.0.2.9/a;sid=S3CR3T/b", "https://192.0.2.9"),
        ("https://192.0.2.9/login/token/S3CR3T", "https://192.0.2.9"), ("user:S3CR3T@192.0.2.9", "192.0.2.9"),
    ] {
        assert!(lu(u).adresse == a && lu(u).secret, "{u} : {}", lu(u).adresse);
    }
    let x = lu("https://intranet.example.com/accueil/page.html");
    assert!(x.adresse == "https://intranet.example.com/accueil/page.html");
}
/// Une politique ordinaire, puis des commandes qui y reviennent.
fn retouche(l: &str) -> Resultat {
    convertir(&format!("{}{l}", conf(&[])), true, &Options::default())
}
#[test]
fn politique_reprise_plus_bas() {
    let r = retouche("config firewall policy\n    edit 1\n        set status disable\n    next\nend\n");
    let f = filtres(&r);
    assert!(f.len() == 1 && f[0].contains("state=off") && !alerte(&r), "{f:?}\n{}", r.rapport());
    // « append », « unselect » et « unset » ne touchent que leur champ.
    let r = retouche("config firewall policy\n    edit 1\n        append dstaddr \"LAN\"\n        unselect dstaddr \"SRV\"\n        unset name\n    next\nend\n");
    let f = filtres(&r);
    assert!(f.len() == 1 && f[0].contains("dsttarget=LAN") && !f[0].contains("rulename") && f[0].contains("srcuser=\"Nomades\"") && !alerte(&r), "{f:?}");
    // Un groupe retiré n'est pas une politique ouverte à tous sans le dire.
    assert!(alerte(&retouche("config firewall policy\n    edit 1\n        unset groups\n    next\nend\n")));
}
#[test]
fn deux_confs_ensemble() {
    let r = retouche(&POLITIQUES.replace("\"SRV\"", "\"LAN\""));
    assert!(filtres(&r).len() == 1 && filtres(&r)[0].contains("dsttarget=LAN") && r.risques().count() == 1 && dit(&r, "firewall policy 1 défini deux fois"), "{}", r.rapport());
    // La même conf deux fois ne change rien.
    let r = retouche(&conf(&[]));
    assert!(filtres(&r) == filtres(&sns(&[])) && r.risques().count() == 0, "{}", r.rapport());
    let e = "#config-version=FGT60F-7.4.8-FW-build2795-250101:opmode=0:vdom=0:user=admin\n";
    let r = convertir(&format!("{e}{}{e}config firewall policy\n    edit 7\n        set action deny\n    next\nend\n", conf(&[])), true, &Options::default());
    assert!(dit(&r, "plusieurs sauvegardes complètes") && alerte(&r));
}
#[test]
fn commandes_de_table() {
    let deux = "config firewall policy\n    edit 2\n        set srcintf \"port1\"\n        set dstintf \"wan1\"\n        set srcaddr \"all\"\n        set dstaddr \"all\"\n        set action deny\n        set schedule \"always\"\n        set service \"ALL\"\n    next\n";
    let r = retouche(&format!("{deux}    move 2 before 1\nend\n"));
    assert!(filtres(&r).len() == 2 && filtres(&r)[0].contains("action=block") && !alerte(&r), "{:?}", filtres(&r));
    let r = retouche(&format!("{deux}    delete 1\n    rename 2 to 5\nend\n"));
    assert!(filtres(&r).len() == 1 && filtres(&r)[0].contains("politique 5") && !alerte(&r), "{:?}", filtres(&r));
    // « edit 0 » crée une entrée à chaque fois.
    assert_eq!(filtres(&retouche(&deux.replace("edit 2", "edit 0").repeat(2).replace("next\nconfig", "next\nend\nconfig"))).len(), 3);
    for l in ["config firewall policy\n    move 8 before 1\nend\n", "config firewall policy\n    clone 1 to 3\nend\n", "config firewall address\n    rename \"SRV\" to \"SRV2\"\nend\n"] {
        assert!(retouche(l).risques().count() == 1, "{l}");
    }
}

/* ---------- politique d'authentification, versions et blocs mal fermés ---------- */

const ANY_PLAIN: &str = "USER ACCESS INSERT state=on user=any auth=pass authmethod=plain src=any";
fn authentifie(l: &str) -> Resultat {
    fgt(&[("USER ACCESS ACTIVATE\n", &format!("CONFIG OBJECT NETWORK NEW name=SITE ip=198.51.100.0 mask=255.255.255.0\n{l}\nUSER ACCESS ACTIVATE\n"))])
}
#[test]
fn ligne_limitee_n_arrete_pas_la_recherche() {
    for src in ["SITE", "in,LAN", "SRV"] {
        for x in ["auth=pass authmethod=ssl", "auth=pass authmethod=plain totp=1", "auth=block", "auth=pass authmethod=inconnue"] {
            let r = authentifie(&format!("USER ACCESS INSERT state=on group=Nomades auth=pass authmethod=plain src={src}\nUSER ACCESS INSERT state=on group=Nomades {x} src=any"));
            sans_tunnel(&r);
            assert!(dit(&r, "Accès BLOQUÉ pour le groupe « Nomades »"), "{src} {x}\n{}", r.rapport());
        }
    }
    // Suivie d'une ligne sans limite, elle ne change rien ; seule, sa limite est perdue.
    let limitee = "USER ACCESS INSERT state=on group=Nomades auth=pass authmethod=plain src=SITE";
    assert!(!alerte(&authentifie(&format!("{limitee}\n{ANY_PLAIN}"))));
    let r = authentifie(limitee);
    assert!(alerte(&r) && dit(&r, "que depuis certaines adresses"), "{}", r.rapport());
}
#[test]
fn authentification_forte_d_un_membre() {
    for x in ["auth=pass authmethod=ssl", "auth=pass authmethod=plain totp=1", "auth=block"] {
        let l = format!("USER ACCESS INSERT state=on user=alice {x} src=any\n{ANY_PLAIN}");
        // Seul membre du groupe : le groupe entier est fermé.
        sans_tunnel(&authentifie(&l));
        // Un membre sur deux, directement ou par un sous-groupe : service ouvert, compte nommé.
        for (a, b) in [("USER GROUP NEW name=Nomades member=alice", "USER GROUP NEW name=Nomades member=alice\nUSER GROUP ADDTO group=Nomades member=bob"), ("USER GROUP NEW name=Nomades member=alice", "USER GROUP NEW name=Interne member=alice\nUSER GROUP NEW name=Nomades member=bob\nUSER GROUP ADDTO group=Nomades member=Interne")] {
            let r = fgt(&[(a, b), ("USER ACCESS ACTIVATE\n", &format!("{l}\nUSER ACCESS ACTIVATE\n"))]);
            assert!(fichier(&r, "acces").contains("type dynamic") && alerte(&r) && dit(&r, "perdue pour « alice »"), "{x} {b}\n{}", r.rapport());
            // Ce compte n'est jamais cité seul.
            let r = fgt(&[(a, b), ("USER ACCESS ACTIVATE\n", &format!("{l}\nUSER ACCESS ACTIVATE\n")), (REGLE_SNS, &suite("CONFIG FILTER RULE INSERT index=9 type=filter state=on action=pass srctarget=any srcif=any via=sslvpn srcuser=alice srcusertype=user dsttarget=DNS1 dstif=any dstport=ssh"))]);
            assert!(!blocs(&r).iter().any(|b| b.contains("set users \"alice\"")), "{}", fichier(&r, "conf"));
        }
    }
    // Une ligne qui nomme le sous-groupe, ou un groupe plus large.
    let r = fgt(&[("USER GROUP NEW name=Nomades member=alice", "USER GROUP NEW name=Interne member=alice\nUSER GROUP NEW name=Nomades member=bob\nUSER GROUP ADDTO group=Nomades member=Interne"), ("USER ACCESS ACTIVATE\n", &format!("USER ACCESS INSERT state=on group=Interne auth=pass authmethod=ssl src=any\n{ANY_PLAIN}\nUSER ACCESS ACTIVATE\n"))]);
    assert!(r.risques().count() == 1 && dit(&r, "« alice »"), "{}", r.rapport());
    sans_tunnel(&fgt(&[("USER GROUP NEW name=Presta", "USER GROUP NEW name=Tout member=Nomades\nUSER GROUP ADDTO group=Tout member=bob\nUSER GROUP NEW name=Presta"), ("USER ACCESS ACTIVATE\n", &format!("USER ACCESS INSERT state=on group=Tout auth=pass authmethod=ssl src=any\n{ANY_PLAIN}\nUSER ACCESS ACTIVATE\n"))]));
    // La première ligne qui convient l'emporte.
    let r = authentifie(&format!("{ANY_PLAIN}\nUSER ACCESS INSERT state=on user=alice auth=block src=any"));
    assert!(fichier(&r, "acces").contains("type dynamic") && !dit(&r, "perdue pour"), "{}", r.rapport());
}
#[test]
fn ecoute_selon_la_version_de_sns() {
    let v = |s: &str| sain(convertir(&conf(&[]), true, &Options { sns: s.into(), ..Default::default() }));
    for s in ["", "4.7.0", "5.1.5"] {
        assert!(fichier(&v(s), "acces").contains(" BindAddr=Firewall_wan1") && !alerte(&v(s)), "{s}");
    }
    for s in ["4.3", "4.6.9"] {
        assert!(allume(&v(s)) && !fichier(&v(s), "acces").contains("indAddr") && alerte(&v(s)) && dit(&v(s), "le service n'écoutait que sur wan1"), "{s}");
    }
    ferme(&v("3.1"));
}
#[test]
fn second_facteur_peut_etre_exige() {
    let r = authentifie("CONFIG AUTH TOTP UPDATE Digits=8");
    sans_tunnel(&r);
    assert!(dit(&r, "était peut-être exigé") && !dit(&r, "était exigé"), "{}", r.rapport());
}
#[test]
fn next_ou_end_manquant() {
    let regle = |n: u8, a: &str| format!("    edit {n}\n        set srcintf \"port1\"\n        set dstintf \"wan1\"\n        set srcaddr \"LAN\"\n        set dstaddr \"all\"\n        set action {a}\n        set schedule \"always\"\n        set service \"ALL\"\n");
    let r = retouche(&format!("config firewall policy\n{}{}    next\n{}    next\nend\n", regle(2, "deny"), regle(3, "accept"), regle(4, "deny")));
    let f = filtres(&r);
    assert!(f.len() == 4 && f[1].contains("action=block") && f[2].contains("action=pass") && f[3].contains("action=block"), "{f:#?}");
    assert!(r.risques().count() == 1 && dit(&r, "firewall policy 2 : « next » manquant"), "{}", r.rapport());
    // « end » manquant, après une entrée fermée ou non, et après des réglages.
    for avant in ["config firewall address\n    edit \"X\"\n        set subnet 192.0.2.20 255.255.255.255\n    next\n", "config firewall address\n    edit \"X\"\n        set subnet 192.0.2.20 255.255.255.255\n", "config system global\n    set hostname \"fw\"\n"] {
        let r = retouche(&format!("{avant}config firewall policy\n{}    next\nend\n", regle(2, "deny")));
        assert!(filtres(&r).len() == 2 && r.risques().count() == 1 && dit(&r, "« end » manquant"), "{avant}\n{}", r.rapport());
    }
    // Un « end » de trop : la suite n'est pas lue, et c'est dit.
    assert!(alerte(&retouche(&format!("config firewall policy\n{}    next\nend\n{}    next\nend\n", regle(2, "deny"), regle(3, "deny")))));
}
/// Ligne abîmée : le secret se retrouve à la place du nom du réglage.
#[test]
fn nom_de_reglage_illisible_jamais_montre() {
    let politique = "        set schedule \"always\"\n        set service \"HTTPS\"\n";
    for x in ["S3CR3T", "k9x2vb7q", "motdepasse!", "secret77", "https://u:abc@h", "mon mot"] {
        let r = sns(&[("    set port 10443\n", &format!("    set port 10443\n    set \"{x}\" valeur\n    set nouveau-reglage2 oui\n")), (politique, &format!("{politique}        set \"{x}\" valeur\n"))]);
        assert!(!dit(&r, x) && dit(&r, "réglage illisible (vpn ssl settings)") && dit(&r, "nouveau-reglage2"), "{x}\n{}", r.rapport());
        assert!(r.rapport().matches("réglage illisible").count() == 2, "{x}\n{}", r.rapport());
    }
    let r = fgt(&[("Inactive=600", "Inactive=600 k9x2vb7q=1 nouveau=1")]);
    assert!(!dit(&r, "k9x2vb7q") && dit(&r, "nouveau"), "{}", r.rapport());
}

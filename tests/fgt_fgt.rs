//! FortiGate vers FortiGate : autre modèle ou autre version, en gardant la conf bloc par bloc.

use std::path::{Path, PathBuf};
use std::process::Command;
use sw1tch::cible::{self, Cible};
use sw1tch::fgt_fgt::{convertir, Resultat};
use sw1tch::modele::RISQUE;
use sw1tch::{lit_fgt, LigneIface, Options};

/* ---------- confs d'essai ---------- */

const TETE: &str = "#config-version=FGT60F-7.6.8-FW-build3600-261101:opmode=0:vdom=0:user=admin\n#conf_file_ver=1\n";
const PORTS: &str = r#"config system interface
    edit "port1"
        set vdom "root"
        set ip 203.0.113.2 255.255.255.0
        set allowaccess ping https ssh
        set type physical
        set role wan
        set snmp-index 1
    next
    edit "port2"
        set vdom "root"
        set ip 192.0.2.1 255.255.255.0
        set type physical
        set alias "port1"
        set role lan
        set snmp-index 2
    next
    edit "port3"
        set vdom "root"
        set type physical
    next
    edit "vlan30"
        set vdom "root"
        set ip 198.51.100.1 255.255.255.0
        set interface "port2"
        set vlanid 30
    next
end
"#;
const OBJETS: &str = r#"config firewall address
    edit "all"
    next
    edit "port1"
        set comment "port1"
        set subnet 192.0.2.10 255.255.255.255
    next
    edit "Postes"
        set associated-interface "port2"
        set subnet 192.0.2.0 255.255.255.0
    next
end
"#;
const REGLES: &str = r#"config firewall policy
    edit 7
        set name "port2"
        set srcintf "port2"
        set dstintf "port1"
        set action accept
        set srcaddr "port1" "Postes"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set comments "vers port1"
        set nat enable
    next
    edit 3
        set name "refus"
        set srcintf "port2" "vlan30"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
    next
end
"#;
const STATIQUE: &str = "config router static\n    edit 1\n        set gateway 203.0.113.1\n        set device \"port1\"\n    next\nend\n";

fn base() -> String {
    [TETE, PORTS, OBJETS, REGLES, STATIQUE].concat()
}
fn lignes(l: &[(&str, &str)]) -> Vec<LigneIface> {
    l.iter().map(|x| LigneIface { src: x.0.into(), dst: x.1.into(), ..Default::default() }).collect()
}
fn avec(t: &str, l: &[(&str, &str)], cible: Option<Cible>) -> Resultat {
    convertir(t, &Options { ifaces: lignes(l), cible, ..Default::default() }).unwrap()
}
fn simple(t: &str) -> Resultat {
    avec(t, &[], None)
}
fn vers(t: &str, v: &str) -> Resultat {
    convertir(t, &Options { fortios: v.into(), ..Default::default() }).unwrap()
}
fn conf(r: &Resultat) -> &str {
    &r.fichiers[0].texte
}
/// Conf d'un FortiGate neuf qui a ces ports.
fn neuf(ports: &[&str]) -> Option<Cible> {
    let l: String = ports.iter().map(|p| format!("    edit \"{p}\"\n        set type physical\n    next\n")).collect();
    Some(cible::lire(&format!("config system interface\n{l}end\n"), false).unwrap())
}
/// Une entrée de la sortie, de « edit » à « next ».
fn entree<'a>(t: &'a str, sec: &str, nom: &str) -> &'a str {
    t.match_indices(&format!("config {sec}\n")).find_map(|(i, _)| {
        let s = &t[i..];
        let s = &s[..s.find("\nend\n")? + 1];
        let d = s.find(&format!("\n    edit {nom}\n"))?;
        let s = &s[d + 1..];
        Some(&s[..s.find("\n    next\n")? + 1])
    }).unwrap_or_else(|| panic!("{sec} {nom} absent de :\n{t}"))
}
fn dit(r: &Resultat, mots: &[&str]) -> bool {
    r.points.iter().any(|p| mots.iter().all(|m| p.msg.contains(m) || p.lieu.contains(m)))
}
fn juste(r: &Resultat) {
    assert_eq!(r.stats.ecarts, 0, "{:#?}", r.points);
    assert_eq!(r.stats.compares, r.stats.pareils);
}
fn rang(t: &str, x: &str) -> usize {
    t.find(x).unwrap_or_else(|| panic!("« {x} » absent de :\n{t}"))
}

/* ---------- ports ---------- */

#[test]
fn deux_ports_echanges() {
    let r = avec(&base(), &[("port1", "port2"), ("port2", "port1")], None);
    let t = conf(&r);
    let p = entree(t, "firewall policy", "7");
    assert!(p.contains("set srcintf \"port1\"\n") && p.contains("set dstintf \"port2\"\n"), "{p}");
    assert!(entree(t, "system interface", "\"port2\"").contains("203.0.113.2"));
    assert!(entree(t, "system interface", "\"vlan30\"").contains("set interface \"port1\""));
    assert!(entree(t, "router static", "1").contains("set device \"port2\""));
    assert_eq!(r.stats.renommees, 2);
    assert_eq!(r.stats.flux, r.stats.flux_pareils);
    assert!(r.stats.flux > 0);
    juste(&r);
}

/// Un objet, un alias, un commentaire ou un nom de règle qui s'appelle « port1 » n'est pas le port.
#[test]
fn les_homonymes_ne_bougent_pas() {
    let r = avec(&base(), &[("port1", "wan1"), ("port2", "internal1")], None);
    let t = conf(&r);
    let p = entree(t, "firewall policy", "7");
    assert!(p.contains("set srcaddr \"port1\" \"Postes\"\n") && p.contains("set name \"port2\"") && p.contains("set comments \"vers port1\""), "{p}");
    assert!(entree(t, "firewall address", "\"port1\"").contains("set comment \"port1\""));
    assert!(entree(t, "firewall address", "\"Postes\"").contains("set associated-interface \"internal1\""));
    assert!(entree(t, "system interface", "\"internal1\"").contains("set alias \"port1\""));
    juste(&r);
}

/// Chaque couple (section, réglage) qui cite un port suit le renommage.
#[test]
fn toutes_les_references_suivent() {
    for (sec, corps) in [
        ("system zone", "edit \"Z\"\nset interface \"P\"\nnext"),
        ("system dhcp server", "edit 1\nset interface \"P\"\nnext"),
        ("system dns-server", "edit \"P\"\nset mode forward-only\nnext"),
        ("system link-monitor", "edit \"a\"\nset srcintf \"P\"\nnext"),
        ("system sdwan", "config members\nedit 1\nset interface \"P\"\nnext\nend\nconfig service\nedit 1\nset input-device \"P\"\nnext\nend"),
        ("firewall vip", "edit \"v\"\nset extintf \"P\"\nset srcintf-filter \"P\"\nnext"),
        ("firewall ippool", "edit \"v\"\nset associated-interface \"P\"\nset arp-intf \"P\"\nnext"),
        ("firewall local-in-policy", "edit 1\nset intf \"P\"\nnext"),
        ("firewall DoS-policy", "edit 1\nset interface \"P\"\nnext"),
        ("firewall central-snat-map", "edit 1\nset srcintf \"P\"\nset dstintf \"P\"\nnext"),
        ("vpn ipsec phase1-interface", "edit \"t\"\nset interface \"P\"\nnext"),
        ("router policy", "edit 1\nset input-device \"P\"\nset output-device \"P\"\nnext"),
        ("router ospf", "set passive-interface \"P\"\nconfig ospf-interface\nedit \"o\"\nset interface \"P\"\nnext\nend"),
        ("router bgp", "config neighbor\nedit \"192.0.2.9\"\nset interface \"P\"\nset update-source \"P\"\nnext\nend"),
        ("router rip", "config interface\nedit \"P\"\nset send-version 2\nnext\nend"),
        ("router multicast", "config interface\nedit \"P\"\nset pim-mode sparse-mode\nnext\nend"),
        ("log syslogd setting", "set status enable\nset interface \"P\""),
        ("user radius", "edit \"r\"\nset interface \"P\"\nnext"),
    ] {
        let t = format!("{TETE}{PORTS}config {sec}\n{}\nend\n", corps.replace('P', "port1").replace("port1IM", "PIM"));
        let r = avec(&t, &[("port1", "x7")], None);
        let s = &conf(&r)[rang(conf(&r), &format!("config {sec}\n"))..];
        assert!(!s.contains("\"port1\"") && s.matches("\"x7\"").count() == corps.matches("\"P\"").count(), "{sec} :\n{s}");
        juste(&r);
    }
}

/// Un réglage inconnu qui vaut le nom d'un port renommé est montré, jamais deviné.
#[test]
fn un_reglage_inconnu_est_signale() {
    let t = base() + "config system nouveaute\n    edit 1\n        set sortie \"port1\"\n    next\nend\n";
    let r = avec(&t, &[("port1", "wan1")], None);
    assert!(conf(&r).contains("set sortie \"port1\""));
    assert!(dit(&r, &["Ports renommés", "system nouveaute", "sortie", "port1"]));
    juste(&r);
}

#[test]
fn port_absent_du_nouvel_equipement() {
    let r = avec(&base(), &[("port1", "wan1")], neuf(&["wan1", "lan1"]));
    let risque = r.risques().find(|p| p.lieu == "Interface port2").expect("risque attendu");
    for m in ["règle 7", "règle 3", "vlan30", "firewall address Postes"] {
        assert!(risque.msg.contains(m), "{m} : {}", risque.msg);
    }
    assert_eq!((r.code(), r.ports_fautifs()), (2, 1));
    // Rien n'est deviné : la règle garde le nom lu, et le port inconnu n'est pas créé.
    assert!(entree(conf(&r), "firewall policy", "7").contains("set srcintf \"port2\""));
    assert!(!conf(&r).contains("    edit \"port2\"\n"));
    assert!(r.regles.iter().all(|x| x.etat() == "À la main"));
    juste(&r);
}

/// Un port libre de l'ancien équipement ne fait aucun bruit, et son nom peut servir à un autre.
#[test]
fn un_port_libre_n_est_pas_un_risque() {
    let r = avec(&base(), &[("port1", "port3")], neuf(&["port2", "port3"]));
    assert_eq!(r.risques().count(), 0, "{:#?}", r.points);
    assert!(entree(conf(&r), "system interface", "\"port3\"").contains("203.0.113.2"));
    assert_eq!(conf(&r).matches("edit \"port3\"").count(), 1);
    juste(&r);
}

/// Deux interfaces sous un même nom mélangeraient leurs règles.
#[test]
fn jamais_deux_interfaces_sous_le_meme_nom() {
    for l in [&[("port1", "x1"), ("port2", "x1")][..], &[("port1", "port2")], &[("port1", "vlan30")]] {
        let r = avec(&base(), l, None);
        assert_eq!(r.code(), 2, "{l:?}");
        let p = entree(conf(&r), "firewall policy", "7");
        let v = |k: &str| p.lines().find(|x| x.trim_start().starts_with(k)).unwrap().split('"').nth(1).unwrap().to_string();
        assert_ne!(v("set srcintf"), v("set dstintf"), "{l:?}");
        juste(&r);
    }
}

#[test]
fn le_modele_controle_les_ports() {
    let r = convertir(&base(), &Options { modele: "FG-60F".into(), ..Default::default() }).unwrap();
    assert!(r.risques().any(|p| p.lieu == "Interface port1" && p.msg.contains("FG-60F")));
    assert_eq!(r.code(), 2);
}

/* ---------- forme ---------- */

const MULTI: &str = r#"#config-version=FGT100F-7.6.8-FW-build3600-261101:opmode=0:vdom=1:user=admin
config vdom
edit root
next
edit Invites
next
end
config global
config system interface
    edit "port1"
        set vdom "root"
        set ip 203.0.113.2 255.255.255.0
        set allowaccess https
    next
    edit "port2"
        set vdom "Invites"
        set ip 192.0.2.1 255.255.255.0
    next
    edit "tunnel"
        set vdom "root"
        set type tunnel
        set ip 198.51.100.1 255.255.255.255
        set interface "port1"
    next
end
end
config vdom
edit root
config firewall address
    edit "Serveur"
        set subnet 192.0.2.10 255.255.255.255
    next
end
config vpn ipsec phase1-interface
    edit "tunnel"
        set interface "port1"
        set dhgrp 14
    next
end
config firewall policy
    edit 1
        set srcintf "tunnel"
        set dstintf "port1"
        set srcaddr "Serveur"
        set dstaddr "Serveur"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
end
config vdom
edit Invites
config firewall address
    edit "Serveur"
        set subnet 198.51.100.10 255.255.255.255
    next
end
config firewall policy
    edit 1
        set srcintf "port2"
        set dstintf "port2"
        set srcaddr "Serveur"
        set dstaddr "Serveur"
        set schedule "always"
        set service "ALL"
    next
end
end
"#;

/// Plusieurs VDOM restent une seule conf, sans mélange.
#[test]
fn les_vdom_restent_ensemble() {
    let r = avec(MULTI, &[("port1", "x1"), ("port2", "x2")], None);
    let t = conf(&r);
    assert_eq!(r.fichiers.len(), 1);
    assert_eq!(r.vdoms, ["root", "Invites"]);
    assert_eq!(lit_fgt::vdoms(t), ["root", "Invites"]);
    let (a, b) = (lit_fgt::lire(t, "root"), lit_fgt::lire(t, "Invites"));
    assert_eq!((a.rules[0].sif.clone(), a.rules[0].pass), (vec!["tunnel".to_string()], true));
    assert_eq!((b.rules[0].sif.clone(), b.rules[0].pass), (vec!["x2".to_string()], false));
    assert_ne!(a.addr.get("Serveur").unwrap().ip(), b.addr.get("Serveur").unwrap().ip());
    // L'adresse d'un tunnel se règle après le tunnel lui-même.
    assert!(rang(t, "config vpn ipsec phase1-interface") < rang(t, "set ip 198.51.100.1"));
    assert!(dit(&r, &["VDOM", "multi-VDOM"]));
    assert!(r.stats.flux > 0 && r.stats.flux == r.stats.flux_pareils);
    juste(&r);
}

#[test]
fn valeurs_sur_plusieurs_lignes() {
    let cert = "        set ca \"-----BEGIN CERTIFICATE-----\nAAAA\n  next\nend\nBBBB==\n-----END CERTIFICATE-----\"\n";
    let msg = "        set buffer \"<html>\n  <p class=\\\"a\\\">port1</p>\n\n</html>\"\n";
    let t = format!("{}config vpn certificate ca\n    edit \"AC\"\n{cert}    next\nend\nconfig system replacemsg http \"accueil\"\n{}end\n", base(), msg.replacen("        ", "    ", 1));
    let r = avec(&t, &[("port1", "wan1")], None);
    assert!(conf(&r).contains(cert), "{}", conf(&r));
    assert!(conf(&r).contains(msg.trim_start()));
    juste(&r);
}

/// Sans rien à changer, chaque ligne de réglage ressort telle quelle.
#[test]
fn rien_d_inutile_ne_change() {
    let t = base();
    let r = simple(&t);
    let garde = |t: &str| t.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty() && !l.contains("snmp-index")).map(str::to_string).collect::<Vec<_>>();
    assert_eq!(garde(&t), garde(conf(&r)));
}

#[test]
fn convertir_deux_fois_ne_change_plus_rien() {
    for t in [base(), MULTI.to_string(), tout_secret(), vieille()] {
        let a = simple(&t);
        let b = simple(conf(&a));
        assert_eq!(conf(&a), conf(&b));
        juste(&b);
    }
}

#[test]
fn une_section_inconnue_est_gardee_et_dite() {
    let t = base() + "config quantique relais\n    edit \"q\"\n        set angle 42\n        config bras\n            edit 1\n                set pas 3\n            next\n        end\n    next\nend\n";
    let r = simple(&t);
    assert!(conf(&r).contains("config quantique relais\n    edit \"q\"\n        set angle 42\n        config bras\n            edit 1\n                set pas 3\n"));
    assert_eq!(r.inconnues, ["quantique relais"]);
    assert!(dit(&r, &["Sections inconnues", "quantique relais"]));
    juste(&r);
}

/// Un groupe suit ce qu'il contient, une zone suit le tunnel qu'elle cite, et les règles gardent leur ordre.
#[test]
fn defini_avant_d_etre_cite() {
    let t = format!("{TETE}{PORTS}config system zone\n    edit \"Z\"\n        set interface \"tun\"\n    next\nend\nconfig firewall addrgrp\n    edit \"G\"\n        set member \"H\"\n    next\n    edit \"H\"\n        set member \"Postes\"\n    next\nend\n{OBJETS}{REGLES}config vpn ipsec phase1-interface\n    edit \"tun\"\n        set interface \"vlan30\"\n        set dhgrp 14\n    next\nend\n");
    let r = simple(&t);
    let s = conf(&r);
    assert!(rang(s, "config vpn ipsec phase1-interface") < rang(s, "config system zone"));
    assert!(rang(s, "edit \"vlan30\"") < rang(s, "config vpn ipsec phase1-interface"));
    assert!(rang(s, "config firewall address\n") < rang(s, "config firewall addrgrp"));
    assert!(rang(s, "edit \"H\"") < rang(s, "edit \"G\""));
    assert!(rang(s, "    edit 7\n") < rang(s, "    edit 3\n"));
    juste(&r);
}

#[test]
fn un_objet_absent_est_signale() {
    let r = simple(&base().replace("set dstaddr \"all\"\n        set schedule \"always\"\n        set service \"ALL\"\n        set comments", "set dstaddr \"Fantome\"\n        set schedule \"always\"\n        set service \"ALL\"\n        set comments"));
    assert!(dit(&r, &["Objets absents", "Fantome", "règle 7"]));
    assert!(conf(&r).contains("set dstaddr \"Fantome\""));
}

/// Conf coupée au milieu : ce qui a été lu est rendu, avec un risque.
#[test]
fn une_conf_tronquee_est_un_risque() {
    let t = base();
    let r = simple(&t[..t.find("    edit 3\n").unwrap() + 40]);
    assert!(r.risques().any(|p| p.lieu == "Fichier" && p.msg.contains("tronquée")));
    assert_eq!(r.code(), 2);
}

/* ---------- ancien équipement ---------- */

#[test]
fn ce_qui_tient_a_l_ancien_equipement_reste_dehors() {
    let t = base() + "config system ha\n    set mode a-p\n    set hbdev \"port3\" 50\n    set monitor \"port1\"\nend\nconfig system virtual-switch\n    edit \"interne\"\n        config port\n            edit \"port3\"\n            next\n        end\n    next\nend\nconfig system npu\n    set fastpath disable\nend\nconfig switch-controller managed-switch\n    edit \"S000000000000001\"\n        set name \"sw\"\n    next\nend\nconfig system replacemsg mail \"vide\"\nend\n";
    let r = simple(&t);
    for x in ["#config-version", "config system ha", "config system virtual-switch", "config system npu", "managed-switch", "S000000000000001", "snmp-index", "replacemsg"] {
        assert!(!conf(&r).contains(x), "{x}");
        assert!(x == "S000000000000001" || x == "#config-version" || x == "replacemsg" || dit(&r, &[x.trim_start_matches("config ")]), "{x} non signalé");
    }
    assert!(dit(&r, &["system ha", "port3", "port1"]));
    juste(&r);
}

#[test]
fn l_acces_d_administration_est_annonce() {
    let r = avec(&base(), &[("port1", "wan1")], None);
    assert!(dit(&r, &["Accès à l'équipement", "wan1, ex-port1", "203.0.113.2/24", "https, ssh"]));
}

/* ---------- versions ---------- */

/// Conf 6.0 : SD-WAN, IPv6, inspection et VPN SSL à l'ancienne.
fn vieille() -> String {
    format!("#config-version=FGT60E-6.0.9-FW-build0335-200121:opmode=0:vdom=0:user=admin\n{}{OBJETS}{}", PORTS.replace("ping https ssh", "ping https capwap"), r#"config system settings
    set inspection-mode proxy
end
config system virtual-wan-link
    set status enable
    config members
        edit 1
            set interface "port1"
        next
    end
end
config firewall address6
    edit "all"
    next
    edit "Site6"
        set ip6 2001:db8::/64
    next
end
config vpn ipsec phase1-interface
    edit "tun"
        set interface "port1"
    next
end
config vpn ipsec phase2-interface
    edit "tun"
        set phase1name "tun"
        set pfs disable
    next
end
config firewall policy
    edit 4
        set srcintf "port2"
        set dstintf "virtual-wan-link"
        set srcaddr "Postes"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
    edit 5
        set srcintf "port2"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
    next
end
config firewall policy6
    edit 4
        set srcintf "port2"
        set dstintf "port1"
        set srcaddr "Site6"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
    edit 2
        set srcintf "port2"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
    next
end
config router static
    edit 1
        set virtual-wan-link enable
    next
end
"#)
}

#[test]
fn le_sdwan_prend_son_nouveau_nom() {
    let r = simple(&vieille());
    let t = conf(&r);
    assert!(!t.contains("config system virtual-wan-link") && t.contains("config system sdwan\n"));
    assert!(t.contains("    config zone\n        edit \"virtual-wan-link\"\n"));
    assert!(entree(t, "router static", "1").contains("set sdwan-zone \"virtual-wan-link\""));
    assert!(entree(t, "firewall policy", "4").contains("set dstintf \"virtual-wan-link\""));
    juste(&r);
}

#[test]
fn les_regles_ipv6_rejoignent_la_table_commune() {
    let r = simple(&vieille());
    let t = conf(&r);
    assert!(!t.contains("policy6"));
    let p = entree(t, "firewall policy", "6");
    assert!(p.contains("set srcaddr6 \"Site6\"") && p.contains("set dstaddr6 \"all\"") && !p.contains("set srcaddr "), "{p}");
    assert!(rang(t, "    edit 5\n") < rang(t, "    edit 6\n") && rang(t, "    edit 6\n") < rang(t, "    edit 7\n"));
    assert_eq!(r.regles.iter().map(|x| (x.de.as_str(), x.vers.as_str())).collect::<Vec<_>>(), [("4", "4"), ("5", "5"), ("4", "6"), ("2", "7")]);
    juste(&r);
}

/// Un réglage laissé par défaut garde son ancien effet quand le défaut change.
#[test]
fn les_defauts_changes_sont_ecrits() {
    let r = simple(&vieille());
    let t = conf(&r);
    assert!(entree(t, "vpn ipsec phase1-interface", "\"tun\"").contains("set dhgrp 14 5"));
    assert!(!entree(t, "vpn ipsec phase2-interface", "\"tun\"").contains("dhgrp"));
    assert!(entree(t, "firewall policy", "5").contains("set match-vip disable"));
    assert!(!entree(t, "firewall policy", "4").contains("match-vip"));
    assert!(entree(t, "firewall policy", "4").contains("set inspection-mode proxy"));
    assert!(entree(t, "system interface", "\"port1\"").contains("set allowaccess ping https fabric"));
    // Même version des deux côtés : rien à écrire.
    let t = base() + "config vpn ipsec phase1-interface\n    edit \"tun\"\n        set interface \"port1\"\n    next\nend\n";
    assert!(!conf(&simple(&t)).contains("dhgrp") && !conf(&simple(&t)).contains("match-vip"));
}

const SSL: &str = r#"config vpn ssl web portal
    edit "acces"
        set tunnel-mode enable
    next
end
config vpn ssl settings
    set source-interface "port1"
    set default-portal "acces"
end
config firewall policy
    edit 20
        set srcintf "ssl.root"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "Postes"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
"#;

#[test]
fn le_vpn_ssl_n_est_jamais_ecrit_en_7_6_3() {
    for v in ["", "7.6", "7.6.3", "7.6.8", "8.0"] {
        let r = vers(&(base() + SSL), v);
        assert!(!conf(&r).contains("vpn ssl"), "{v}");
        let p = r.points.iter().find(|p| p.lieu == "VPN SSL").unwrap();
        assert!(p.sev == "manual" && p.msg.contains("règle 20") && !p.msg.contains("règle 7"), "{}", p.msg);
        assert_eq!(r.regles.iter().find(|x| x.de == "20").unwrap().etat(), "À la main");
        assert!(conf(&r).contains("    edit 20\n"));
        juste(&r);
    }
    assert!(conf(&vers(&(base().replace("7.6.8", "7.4.4") + SSL), "7.4.13")).contains("config vpn ssl settings"));
}

#[test]
fn un_retour_de_version_est_un_risque() {
    let r = vers(&base(), "7.4");
    assert!(r.risques().any(|p| p.msg.contains("retour en arrière")));
    assert_eq!(r.code(), 2);
    // Sans version demandée, une conf plus récente que la version recommandée garde la sienne.
    let r = simple(&base().replace("7.6.8", "7.6.9"));
    assert_eq!((r.vers.as_str(), r.risques().count()), ("7.6.9", 0));
    assert!(!vers(&base(), "7.6").risques().any(|p| p.msg.contains("retour en arrière")));
}

/// Une condition qui n'existe plus élargit la règle : elle reste active, et c'est dit.
#[test]
fn une_condition_disparue_est_un_risque() {
    let r = simple(&vieille().replace("        set srcaddr \"Postes\"\n", "        set srcaddr \"Postes\"\n        set devices \"windows-pc\"\n"));
    assert!(r.risques().any(|p| p.msg.contains("devices") && p.msg.contains("règle 4")));
    assert!(!conf(&r).contains("devices"));
    juste(&r);
}

#[test]
fn le_nat_central_est_garde() {
    let t = base() + "config system settings\n    set central-nat enable\nend\nconfig firewall central-snat-map\n    edit 1\n        set srcintf \"port2\"\n        set dstintf \"port1\"\n        set orig-addr \"Postes\"\n        set dst-addr \"all\"\n    next\nend\n";
    let r = avec(&t, &[("port1", "wan1")], None);
    assert!(conf(&r).contains("set central-nat enable"));
    assert!(entree(conf(&r), "firewall central-snat-map", "1").contains("set dstintf \"wan1\""));
    assert!(dit(&r, &["NAT central"]));
    juste(&r);
}

/* ---------- secrets ---------- */

/// Une conf qui a un secret dans chaque réglage connu : « Secret0Nn » partout.
fn tout_secret() -> String {
    let mut n = 0;
    let corps = [
        ("system admin", "edit \"admin\"\nset accprofile \"super_admin\"\nset password ENC @@\nnext\nedit \"distant\"\nset remote-auth enable\nset accprofile \"super_admin\"\nset remote-group \"G\"\nnext\nedit \"nu\"\nset accprofile \"super_admin\"\nnext"),
        ("system api-user", "edit \"robot\"\nset api-key ENC @@\nnext"),
        ("system snmp community", "edit 1\nset name \"@@\"\nconfig hosts\nedit 1\nset ip 192.0.2.5 255.255.255.255\nnext\nend\nnext"),
        ("system snmp user", "edit \"sup\"\nset auth-pwd ENC @@\nset priv-pwd ENC @@\nnext"),
        ("system ntp", "config ntpserver\nedit 1\nset server \"192.0.2.9\"\nset key ENC @@\nnext\nend"),
        ("system email-server", "set server \"mail.example.com\"\nset password ENC @@"),
        ("system automation-action", "edit \"appel\"\nset action-type webhook\nset uri \"hooks.example.com/@@\"\nconfig http-headers\nedit 1\nset key \"Authorization\"\nset value \"Bearer @@\"\nnext\nend\nnext"),
        ("system sdn-connector", "edit \"nuage\"\nset access-key \"@@\"\nset secret-key ENC @@\nnext"),
        ("system external-resource", "edit \"liste\"\nset resource \"https://u:@@@example.com/l.txt\"\nnext"),
        ("user local", "edit \"jean\"\nset type password\nset passwd ENC @@\nnext\nedit \"paul\"\nset type ldap\nset two-factor fortitoken\nset fortitoken \"FTKMOB0000000001\"\nset ldap-server \"L\"\nnext"),
        ("user ldap", "edit \"L\"\nset server \"192.0.2.7\"\nset password ENC @@\nnext"),
        ("user radius", "edit \"R\"\nset server \"192.0.2.8\"\nset secret ENC @@\nset secondary-secret \"@@\"\nnext"),
        ("user tacacs+", "edit \"T\"\nset key ENC @@\nnext"),
        ("user group", "edit \"G\"\nset member \"jean\" \"L\"\nnext\nedit \"I\"\nset group-type guest\nconfig guest\nedit \"u\"\nset password ENC @@\nnext\nend\nnext"),
        ("user krb-keytab", "edit \"k\"\nset keytab \"@@\"\nnext"),
        ("vpn certificate local", "edit \"web\"\nset password ENC @@\nset private-key \"-----BEGIN ENCRYPTED PRIVATE KEY-----\n@@\n-----END ENCRYPTED PRIVATE KEY-----\"\nset certificate \"-----BEGIN CERTIFICATE-----\nPUBLIC\n-----END CERTIFICATE-----\"\nnext\nedit \"Fortinet_SSL\"\nset private-key \"-----BEGIN ENCRYPTED PRIVATE KEY-----\n@@\n-----END ENCRYPTED PRIVATE KEY-----\"\nnext"),
        ("vpn ipsec phase1-interface", "edit \"tun\"\nset interface \"port1\"\nset dhgrp 14\nset psksecret ENC @@\nset keylife 28800\nnext\nedit \"tun2\"\nset interface \"port1\"\nset dhgrp 14\nset psksecret \"@@\"\nset comments \"clef @=\"\nnext"),
        ("firewall ssl-ssh-profile", "edit \"profond\"\nset server-cert \"web\"\nnext"),
        ("wireless-controller vap", "edit \"wifi\"\nset ssid \"Bureau\"\nset passphrase ENC @@\nnext"),
        ("router bgp", "config neighbor\nedit \"192.0.2.9\"\nset remote-as 65001\nset password ENC @@\nset send-community6 disable\nnext\nend"),
        ("router ospf", "config ospf-interface\nedit \"o\"\nset interface \"port1\"\nset authentication md5\nconfig md5-keys\nedit 1\nset key-string ENC @@\nnext\nend\nnext\nend"),
        ("router rip", "config interface\nedit \"port1\"\nset auth-string \"@@\"\nnext\nend"),
        ("router key-chain", "edit \"c\"\nconfig key\nedit \"1\"\nset key-string \"@@\"\nnext\nend\nnext"),
        ("system nouveaute", "set jeton-token \"@@\"\nset autre ENC @@\nset truc \"FortinetPasswordMask\""),
    ];
    let mut t = base();
    for (s, c) in corps {
        t += &format!("config {s}\n{c}\nend\n");
    }
    while t.contains("@@") {
        n += 1;
        t = t.replacen("@@", &format!("Secret0N{n:02}"), 1);
        // « @= » : le même secret, recopié dans un commentaire juste après.
        if let (Some(a), Some(b)) = (t.find("@="), t.find("@@")) {
            if a < b {
                t = t.replacen("@=", &format!("Secret0N{n:02}"), 1);
            }
        }
    }
    t
}

/// Balayage : aucune valeur secrète, nulle part, ni dans la conf ni dans le rapport ni dans le JSON.
#[test]
fn aucun_secret_ne_sort() {
    let t = tout_secret();
    assert!(t.contains("Secret0N28") && t.contains("clef Secret0N"));
    let r = avec(&t, &[("port1", "wan1")], neuf(&["wan1", "port2"]));
    for s in [conf(&r).to_string(), r.rapport(), r.json().ecrire()] {
        for x in ["Secret0N", "ENC ", "PRIVATE KEY", "FortinetPasswordMask", "FTKMOB"] {
            assert!(!s.contains(x), "{x} dans :\n{}", s.lines().filter(|l| l.contains(x)).collect::<Vec<_>>().join("\n"));
        }
    }
    juste(&r);
}

/// Chaque secret retiré est listé avec son endroit et son réglage.
#[test]
fn chaque_secret_est_a_ressaisir() {
    let r = simple(&tout_secret());
    for (sec, nom, attr) in [
        ("system admin", "admin", "password"), ("system snmp community", "1", "name"), ("user ldap", "L", "password"), ("user radius", "R", "secondary-secret"), ("vpn ipsec phase1-interface", "tun", "psksecret"),
        ("wireless-controller vap", "wifi", "passphrase"), ("router bgp", "neighbor, 192.0.2.9", "password"), ("vpn certificate local", "web", "private-key"), ("system nouveaute", "", "autre"), ("system automation-action", "appel", "uri"),
    ] {
        assert!(r.secrets.iter().any(|s| s.section == sec && s.entree == nom && s.attributs.iter().any(|a| a == attr)), "{sec} {nom} {attr} : {:#?}", r.secrets);
    }
    assert!(r.rapport().contains("Secret à ressaisir"));
    // Des réglages au nom voisin ne sont pas des secrets.
    assert!(conf(&r).contains("set keylife 28800") && conf(&r).contains("set send-community6 disable"));
}

/// Un secret retiré n'ouvre jamais un accès.
#[test]
fn sans_son_secret_un_compte_reste_ferme() {
    let r = simple(&tout_secret());
    let t = conf(&r);
    for n in ["\"jean\"", "\"paul\""] {
        assert!(entree(t, "user local", n).contains("set status disable"), "{n}");
    }
    assert!(!entree(t, "user local", "\"paul\"").contains("two-factor"));
    assert!(t.contains("edit \"distant\"") && !t.contains("edit \"admin\"") && !t.contains("edit \"nu\"") && !t.contains("edit \"robot\""));
    assert!(!t.contains("config system snmp community") || !t.contains("edit \"sup\""));
    assert!(!t.contains("edit \"wifi\""));
    assert!(t.contains("set shutdown enable"));
    assert!(!t.contains("edit \"web\"") && dit(&r, &["vpn certificate local web", "firewall ssl-ssh-profile profond"]));
}

/* ---------- rien de perdu ---------- */

/// Chaque règle lue est dans la sortie, avec les mêmes réglages, même dans une conf où tout est à revoir.
#[test]
fn aucune_regle_ne_se_perd() {
    for t in [base(), vieille(), tout_secret(), MULTI.to_string(), base() + SSL] {
        for v in ["6.4", "7.2", "7.4", "7.6"] {
            let r = convertir(&t, &Options { fortios: v.into(), ifaces: lignes(&[("port2", "port9")]), ..Default::default() }).unwrap();
            juste(&r);
            let sortie = sw1tch::fgt_fgt::convertir(conf(&r), &Options { fortios: v.into(), ..Default::default() }).unwrap();
            assert_eq!(r.regles.len(), sortie.regles.len(), "{v}");
            assert!(r.regles.iter().zip(&sortie.regles).all(|(a, b)| a.vers == b.de && a.nom == b.nom && a.vdom == b.vdom), "{v}");
        }
    }
}

#[test]
fn refus_clairs() {
    assert!(convertir("\0\0", &Options::default()).is_err());
    assert!(convertir("[ethernet0]\nname=out\n", &Options::default()).is_err());
}

/* ---------- ligne de commande et serveur ---------- */

struct Dossier(PathBuf);
impl Dossier {
    fn neuf(n: &str) -> Self {
        let d = std::env::temp_dir().join(format!("sw1tch-fgt-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dossier(d)
    }
    fn ecrire(&self, n: &str, t: &str) -> PathBuf {
        let f = self.0.join(n);
        std::fs::write(&f, t).unwrap();
        f
    }
}
impl Drop for Dossier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn lancer(conf: &Path, sortie: &Path, plus: &[&str]) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_sw1tch")).arg("convertir").arg(conf).arg("--sortie").arg(sortie).args(plus).output().unwrap();
    (o.status.code().unwrap(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
}

#[test]
fn en_ligne_de_commande() {
    let d = Dossier::neuf("cli");
    let (f, tbl) = (d.ecrire("s.conf", &base()), d.ecrire("i.csv", "port1;wan1\nport2;lan1\n"));
    let s = d.0.join("sortie");
    let (c, m) = lancer(&f, &s, &["--vers", "fortigate", "--interfaces", tbl.to_str().unwrap()]);
    assert_eq!(c, 0, "{m}");
    assert!(std::fs::read_to_string(s.join("fortigate.conf")).unwrap().contains("set dstintf \"wan1\""));
    assert!(s.join("rapport-migration.csv").is_file());
    let cb = d.ecrire("c.conf", "config system interface\n    edit \"a\"\n    next\nend\n");
    let (c, m) = lancer(&f, &d.0.join("s2"), &["--vers", "fortigate", "--cible", cb.to_str().unwrap()]);
    assert!(c == 2 && m.contains("Interface port1"), "{m}");
    assert_eq!(lancer(&f, &d.0.join("s3"), &["--vers", "fortigate", "--vdom", "root"]).0, 1);
    assert_eq!(lancer(&f, &d.0.join("s4"), &["--vers", "autre"]).0, 1);
}

/// Sans l'option, une conf FortiGate va toujours vers Stormshield.
#[test]
fn le_sens_habituel_ne_change_pas() {
    let d = Dossier::neuf("sens");
    let f = d.ecrire("s.conf", &base());
    let (a, b) = (d.0.join("a"), d.0.join("b"));
    lancer(&f, &a, &[]);
    lancer(&f, &b, &["--vers", "stormshield"]);
    let noms = |d: &Path| { let mut l: Vec<_> = std::fs::read_dir(d).unwrap().flatten().map(|e| e.file_name()).collect(); l.sort(); l };
    assert_eq!(noms(&a), noms(&b));
    assert!(!a.join("fortigate.conf").exists());
    for n in noms(&a) {
        assert_eq!(std::fs::read(a.join(&n)).unwrap(), std::fs::read(b.join(&n)).unwrap());
    }
}

#[test]
fn par_le_serveur() {
    use std::io::{Read, Write};
    use sw1tch::{json::J, serveur};
    let l = serveur::ecouter(0).unwrap();
    let p = l.local_addr().unwrap().port();
    std::thread::spawn(|| serveur::servir(l));
    let demande = |chemin: &str, corps: String| {
        let mut c = std::net::TcpStream::connect(("127.0.0.1", p)).unwrap();
        write!(c, "POST {chemin} HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{corps}", corps.len()).unwrap();
        let mut s = String::new();
        c.read_to_string(&mut s).unwrap();
        assert!(s.starts_with("HTTP/1.1 200 "), "{s}");
        J::lire(s.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    };
    let t = |s: &str| J::T(s.into());
    let ligne = J::O(vec![("src", t("port1")), ("dst", t("wan1"))]);
    let r = demande("/api/fgt-fgt", J::O(vec![("text", J::T(base())), ("ifaces", J::L(vec![ligne]))]).ecrire());
    assert_eq!(r.get("dir").texte(), "fgt-fgt");
    assert!(r.get("files").liste()[0].get("text").texte().contains("set dstintf \"wan1\""));
    assert_eq!(r.get("rules").liste().len(), 2);
    let c = demande("/api/cible", J::O(vec![("text", t("config system interface\n edit \"a\"\n next\nend\n")), ("dir", t("fgt")), ("to", t("fgt"))]).ecrire());
    assert_eq!(c.get("dir").texte(), "fgt");
}

/// Le message de risque commence comme ailleurs, pour que l'interface le reconnaisse.
#[test]
fn les_risques_ont_leur_forme() {
    let r = avec(&base(), &[], neuf(&["a"]));
    assert!(r.risques().all(|p| p.sev == "manual" && p.msg.starts_with(RISQUE)));
}

/* ---------- relecture : un défaut, un essai ---------- */

fn tete(v: &str) -> String {
    TETE.replace("7.6.8", v)
}
/// Conf d'une version donnée, avec deux ports.
fn petite(v: &str, suite: &str) -> String {
    tete(v) + "config system interface\n edit \"port1\"\n set vdom \"root\"\n set ip 203.0.113.2 255.255.255.0\n set type physical\n next\n edit \"port2\"\n set vdom \"root\"\n set ip 192.0.2.1 255.255.255.0\n set type physical\n next\nend\n" + suite
}
fn regle(id: u32, plus: &str) -> String {
    format!(" edit {id}\n set srcintf \"port2\"\n set dstintf \"port1\"\n set srcaddr \"all\"\n set dstaddr \"all\"\n set service \"ALL\"\n set schedule \"always\"\n set action accept\n{plus} next\n")
}
fn regles(l: &str) -> String {
    format!("config firewall policy\n{l}end\n")
}
fn risque(r: &Resultat, mots: &[&str]) -> bool {
    r.code() == 2 && r.risques().any(|p| mots.iter().all(|m| p.msg.contains(m) || p.lieu.contains(m)))
}
/// Tout ce qui sort : conf, rapport, réponse du serveur.
fn tout(r: &Resultat) -> String {
    format!("{}{}{}", conf(r), r.rapport(), r.json().ecrire())
}

#[test]
fn defaut_1_les_robots_restent_dans_le_profil_ips() {
    let r = vers(&petite("6.0.9", "config ips sensor\n edit \"s\"\n set scan-botnet-connections block\n next\nend\n"), "7.6.8");
    assert!(conf(&r).contains("set scan-botnet-connections block"));
    let r = vers(&petite("6.0.9", &regles(&regle(1, " set scan-botnet-connections block\n"))), "7.6.8");
    assert!(!conf(&r).contains("scan-botnet") && risque(&r, &["profil IPS"]));
}
#[test]
fn defaut_2_nat46_et_nat64_sont_des_risques() {
    let t = petite("6.4.9", "config firewall vip46\n edit \"v46\"\n set extip 203.0.113.9\n next\nend\nconfig firewall policy46\n edit 41\n set action accept\n next\nend\nconfig firewall policy64\n edit 64\n set action accept\n next\nend\n");
    let r = vers(&t, "7.0.1");
    assert!(risque(&r, &["NAT46", "policy46 41", "policy64 64", "v46"]));
    assert!(r.regles.iter().all(|l| l.etat() == "À la main"));
    assert!(!risque(&vers(&t, "7.0.0"), &["NAT46"]));
}
#[test]
fn defaut_3_modele_et_version_de_la_conf_cible() {
    let c = |m: &str| Some(cible::lire(&petite("7.4.4", "").replace("FGT60F", m), false).unwrap());
    let r = avec(&petite("7.2.8", ""), &[], c("FGT60F"));
    assert_eq!(r.vers, "7.4.4");
    assert!(dit(&r, &["modèle 60F", "FortiOS 7.4.4"]));
    for (code, nom) in [("FG3H0E", "300E"), ("FG1K5D", "1500D"), ("FGVM64", ""), ("FG100F", "100F")] {
        assert_eq!(c(code).unwrap().equipement, nom);
    }
    let r = convertir(&petite("7.2.8", ""), &Options { cible: c("FGT60F"), modele: "100F".into(), fortios: "7.6.8".into(), ..Default::default() }).unwrap();
    assert_eq!(r.vers, "7.6.8");
    assert!(risque(&r, &["100F", "60F"]) && risque(&r, &["7.6.8", "7.4.4"]));
    let r = convertir(&petite("7.2.8", ""), &Options { cible: c("FGT60F"), modele: "FortiGate-60F".into(), fortios: "7.4".into(), ..Default::default() }).unwrap();
    assert!(!r.points.iter().any(|p| p.msg.contains("retenu")));
}
#[test]
fn defaut_4_un_guillemet_perdu_arrete_tout() {
    for x in ["set comments \"abc\n set psksecret ENC ZZsecret1\n set comment \"x\"\n", "set comments \"abc\n set psksecret ZZsecret1\n"] {
        let e = convertir(&petite("7.6.8", &format!("config vpn ipsec phase1-interface\n edit \"t\"\n {x} next\nend\n")), &Options::default()).err().unwrap();
        assert!(e.contains("ligne 17") && e.contains("guillemet") && !e.contains("ZZ") && !e.contains("abc"), "{e}");
    }
    let e = convertir(&petite("7.6.8", "config user local\n edit \"\"u\"\n set passwd ENC ZZsecret1\n next\n\"end\n"), &Options::default()).err().unwrap();
    assert!(e.contains("ligne 16") && !e.contains("ZZ"), "{e}");
    // Refermé par le guillemet d'un autre réglage : la valeur avalée ne sort pas.
    let r = simple(&petite("7.6.8", "config firewall address\n edit \"a\"\n set comment \"abc\n set password ZZsecret1\n set b c\"\n next\nend\n"));
    assert!(!tout(&r).contains("ZZsecret1") && risque(&r, &["guillemet perdu"]));
}
#[test]
fn defaut_5_secrets_dans_des_reglages_ordinaires() {
    for (s, x) in [
        ("switch-controller snmp-community", "set name \"ZZsecret1\""), ("system machin", "set truc 1 ENC ZZsecret1"), ("system machin", "set truc \"enc ZZsecret1\""), ("firewall ldb-monitor", "set http-get \"/sante?token=ZZsecret1\""),
        ("system external-resource", "set resource \"https://h.example/f.txt?x=ZZsecret1\""), ("system external-resource", "set resource \"u:ZZsecret1@h.example/f.txt\""), ("system external-resource", "set resource \"h.example/f.txt?x=ZZsecret1\""),
        ("system automation-trigger", "set webhook \"ZZsecret1\""), ("system sms-server", "set http-body \"ZZsecret1\""), ("system replacemsg webproxy", "set buffer \"<a>password=ZZsecret1</a>\""), ("system machin", "set pskseXcret ZZsecret1"),
        ("system machin", "set buffer \"#!/bin/sh\npassword=ZZsecret1\n\""),
    ] {
        let r = simple(&petite("7.6.8", &format!("config {s}\n edit 1\n {x}\n next\nend\n")));
        assert!(!tout(&r).contains("ZZse"), "{s} {x}\n{}", tout(&r));
        assert!(!r.secrets.is_empty(), "{x}");
    }
    let r = simple(&petite("7.6.8", "config wireless-controller snmp\n config community\n edit 1\n set name \"ZZsecret1\"\n next\n end\nend\n"));
    assert!(!tout(&r).contains("ZZse"));
}
#[test]
fn defaut_6_un_secret_recopie_dans_un_nom() {
    let t = petite("7.6.8", &("config user radius\n edit \"r\"\n set secret ZZsecret1\n next\nend\nconfig firewall address\n edit \"h-ZZsecret1\"\n set subnet 192.0.2.9 255.255.255.255\n next\n edit \"b\"\n set comment \"mot de passe wifi : QQautre22\"\n next\n edit \"c\"\n set comment \"mot de passe chez Paul\"\n next\nend\nconfig system zone\n edit \"ZZsecret1\"\n set interface \"port2\"\n next\nend\n".to_string()
        + &regles(&regle(1, " set name \"psk ZZsecret1\"\n").replace("srcaddr \"all\"", "srcaddr \"h-ZZsecret1\"").replace("\"port2\"", "\"ZZsecret1\""))));
    let r = simple(&t);
    let s = tout(&r);
    assert!(!s.contains("ZZse") && !s.contains("QQautre"), "{s}");
    // Le nom et ce qui le cite restent d'accord.
    assert!(conf(&r).contains("edit \"h-masque_1\"") && conf(&r).contains("set srcaddr \"h-masque_1\"") && conf(&r).contains("set srcintf \"masque_1\""));
    assert!(dit(&r, &["Noms", "3 nom(s)"]));
    assert!(dit(&r, &["Commentaires", "firewall address c"]) && conf(&r).contains("chez Paul"));
    assert!(!conf(&r).lines().next().unwrap().contains("Aucun secret"));
    juste(&r);
}
#[test]
fn une_section_au_nom_impossible_n_est_pas_ecrite() {
    let r = simple(&petite("7.6.8", "config ZZsecret1\n set a b\nend\nconfig switch-controller security-policy 802-1X\n edit \"802-1X-policy-default\"\n set open-auth disable\n next\nend\nconfig firewall DoS-policy6\n edit 1\n set interface \"port1\"\n next\nend\nconfig rule iotd \"Produit.V2 é\"\n set status enable\nend\n"));
    assert!(!tout(&r).contains("ZZse") && risque(&r, &["nom impossible"]));
    assert!(conf(&r).contains("security-policy 802-1X") && conf(&r).contains("DoS-policy6") && conf(&r).contains("Produit.V2 é"));
    juste(&r);
}
#[test]
fn defaut_7_la_negation_ipv6_est_gardee() {
    let t = |v: &str| petite(v, &regles(&regle(1, " set srcaddr6 \"x\"\n set srcaddr-negate enable\n")));
    let r = vers(&t("6.4.9"), "7.6.8");
    assert!(conf(&r).contains("set srcaddr6-negate enable") && conf(&r).contains("set srcaddr-negate enable") && !risque(&r, &["IPv6 inversées"]));
    let r = vers(&t("6.4.9"), "7.2.0");
    assert!(!conf(&r).contains("srcaddr6-negate") && risque(&r, &["IPv6 inversées", "règle 1"]));
    assert!(risque(&vers(&t("7.2.1"), "7.6.8"), &["IPv6 inversées"]));
    // Depuis l'ancienne table IPv6, l'option IPv4 n'a plus d'objet.
    let r = vers(&petite("6.0.9", &format!("config firewall policy6\n{}end\n", regle(1, " set dstaddr-negate enable\n"))), "7.6.8");
    assert!(conf(&r).contains("set dstaddr6-negate enable") && !conf(&r).contains("set dstaddr-negate"));
    juste(&r);
}
#[test]
fn defaut_8_ce_qui_se_perd_est_un_risque() {
    let ssl = "config vpn ssl settings\n set source-interface \"port1\"\nend\n";
    assert!(risque(&vers(&petite("7.4.4", ssl), "7.6.3"), &["mode tunnel du VPN SSL"]));
    assert!(risque(&simple(&petite("7.6.8", "config system ha\n set mode a-p\n set hbdev \"port2\" 50\nend\n")), &["grappe"]));
    assert!(risque(&vers(&petite("7.2.8", "config system interface\n edit \"fl\"\n set fortilink enable\n set allowaccess ping ssh\n next\nend\n"), "7.6.8"), &["FortiLink"]));
    assert!(risque(&vers(&petite("6.2.3", &regles(&regle(1, " set internet-service enable\n set internet-service-id 65536\n"))), "7.6.8"), &["service Internet"]));
    let pair = "config user peer\n edit \"P\"\n set two-factor enable\n set passwd ENC abcdef\n next\nend\nconfig vpn ipsec phase1-interface\n edit \"t\"\n set interface \"port1\"\n set peer \"P\"\n set dhgrp 14\n next\nend\n";
    assert!(risque(&simple(&petite("7.6.8", pair)), &["user peer P", "non écrit, mais cité"]));
    let sans = petite("7.6.8", "config vpn ipsec phase1-interface\n edit \"t1\"\n set interface \"port1\"\n next\n edit \"t2\"\n set interface \"port1\"\n set dhgrp 14\n next\nend\n").replace("#config-version=", "#autre=");
    let r = simple(&sans);
    assert!(risque(&r, &["Diffie-Hellman", "phase1-interface t1"]) && !risque(&r, &["Diffie-Hellman", "t2"]));
}
#[test]
fn defaut_9_le_mode_web_est_nomme_a_part() {
    let t = petite("7.4.4", "config vpn ssl web portal\n edit \"w\"\n set web-mode enable\n next\nend\nconfig vpn ssl settings\n set source-interface \"port1\"\n set default-portal \"w\"\nend\n");
    let f = |m: &str| convertir(&t, &Options { fortios: "7.6.3".into(), modele: m.into(), ..Default::default() }).unwrap();
    assert!(risque(&f("100F"), &["mode web", " w.", "sslvpn-web-mode enable"]));
    assert!(risque(&f("90G"), &["mode web", "n'a plus de VPN SSL"]));
}
#[test]
fn defaut_10_faux_secrets_gardes() {
    let r = simple(&petite("7.6.8", "config router route-map\n edit \"rm\"\n config rule\n edit 1\n set set-extcommunity-rt \"65000:1\"\n next\n end\n next\nend\nconfig user radius\n edit \"r\"\n set password-encoding ISO-8859-1\n set sso-attribute-key \"abc\"\n next\nend\n\
        config system password-policy\n set reuse-password-limit 3\nend\nconfig firewall vip\n edit \"v\"\n set ssl-client-rekey-count 300\n next\nend\nconfig authentication scheme\n edit \"k\"\n set kerberos-keytab \"ktab\"\n next\nend\nconfig user krb-keytab\n edit \"ktab\"\n set keytab \"BQIAAAexemple1\"\n next\nend\n\
        config wireless-controller vap\n edit \"o\"\n set security open\n set gtk-rekey-intv 3600\n set ptk-rekey-intv 3600\n next\nend\n"));
    for x in ["set-extcommunity-rt", "password-encoding", "sso-attribute-key", "reuse-password-limit", "ssl-client-rekey-count", "kerberos-keytab \"ktab\"", "gtk-rekey-intv", "ptk-rekey-intv"] {
        assert!(conf(&r).contains(x), "{x}");
    }
    // Le fichier de clés, lui, est un secret.
    assert_eq!(r.secrets.len(), 1, "{:?}", r.secrets);
    assert!(!tout(&r).contains("BQIAAA"));
}
#[test]
fn defaut_11_toutes_les_references_de_ports() {
    let t = petite("7.6.8", "config system sdwan\n config duplication\n edit 1\n set srcintf \"port1\"\n set dstintf \"port2\"\n next\n end\nend\nconfig router bgp\n config vrf\n edit \"1\"\n config leak-target\n edit \"2\"\n set interface \"port1\"\n next\n end\n next\n end\nend\nconfig switch-controller vlan-policy\n edit \"x\"\n set fortilink \"port1\"\n next\nend\n\
        config system pcp-server\n config pools\n edit \"x\"\n set ext-intf \"port1\"\n set intl-intf \"port2\"\n next\n end\nend\nconfig system mac-address-table\n edit 00:11:22:33:44:55\n set interface \"port1\"\n next\nend\nconfig system dns-database\n edit \"d\"\n set source-ip-interface \"port1\"\n next\nend\nconfig vpn ipsec concentrator\n edit \"c\"\n set member \"port1\"\n next\nend\n");
    let r = avec(&t, &[("port1", "x1"), ("port2", "x2")], None);
    assert!(!conf(&r).contains("\"port1\"") && !conf(&r).contains("\"port2\""), "{}", conf(&r));
    juste(&r);
    // Un nom d'entrée n'est pas changé, mais il est signalé ; s'il désigne maintenant un autre port, c'est un risque.
    let t = petite("7.6.8", "config switch-controller fortilink-settings\n edit \"port1\"\n set nac-ports 1\n next\nend\n");
    assert!(dit(&avec(&t, &[("port1", "x1")], None), &["Ports renommés", "fortilink-settings", "port1"]));
    assert!(risque(&avec(&t, &[("port1", "port2"), ("port2", "port1")], None), &["Ports renommés", "fortilink-settings"]));
}
#[test]
fn defaut_12_le_createur_suit_son_interface() {
    let t = petite("7.6.8", &("config wireless-controller vap\n edit \"wifi\"\n set security open\n next\nend\nconfig system vdom-link\n edit \"lk\"\n next\nend\nconfig system interface\n edit \"wifi\"\n set type vap-switch\n next\n edit \"lk0\"\n set type vdom-link\n next\n edit \"lk1\"\n set type vdom-link\n next\nend\n".to_string() + &regles(&regle(1, "").replace("port2", "wifi"))));
    let r = avec(&t, &[("wifi", "ap"), ("lk0", "pont0"), ("lk1", "pont1")], None);
    assert!(!conf(&r).contains("\"wifi\"") && conf(&r).contains("config wireless-controller vap\n    edit \"ap\""));
    assert!(conf(&r).contains("config system vdom-link\n    edit \"pont\"") && conf(&r).contains("edit \"pont1\""));
    juste(&r);
    let r = avec(&t, &[("lk0", "zz0")], None);
    assert!(conf(&r).contains("edit \"lk0\"") && !conf(&r).contains("zz0") && risque(&r, &["Lien entre VDOM", "lk"]));
}
#[test]
fn defaut_13_une_zone_homonyme_d_un_autre_vdom() {
    let t = tete("7.6.8").replace("vdom=0", "vdom=1") + "config vdom\nedit root\nnext\nedit A\nnext\nend\nconfig global\nconfig system interface\n edit \"lan\"\n set vdom \"root\"\n set type physical\n next\n edit \"port2\"\n set vdom \"A\"\n set type physical\n next\nend\nend\nconfig vdom\nedit root\n"
        + &regles(&regle(1, "").replace("port2", "lan")) + "end\nconfig vdom\nedit A\nconfig system zone\n edit \"lan\"\n set interface \"port2\"\n next\nend\n" + &regles(&regle(2, "").replace("port2", "lan")) + "end\n";
    let r = avec(&t, &[("lan", "lan9")], None);
    let (a, b) = conf(&r).split_once("config vdom\nedit A\nconfig").unwrap();
    assert!(a.contains("set srcintf \"lan9\"") && b.contains("set srcintf \"lan\"") && !b.contains("lan9"), "{}", conf(&r));
    juste(&r);
}
#[test]
fn defaut_14_deux_regles_du_meme_nom() {
    let t = petite("6.0.9", &(regles(&regle(1, " set name \"Sortie\"\n")) + "config firewall policy6\n" + &regle(1, " set name \"Sortie\"\n") + &regle(2, " set name \"Sortie\"\n") + "end\n"));
    let r = vers(&t, "7.6.8");
    for x in ["\"Sortie\"", "\"Sortie IPv6\"", "\"Sortie IPv6 2\""] {
        assert_eq!(conf(&r).matches(&format!("set name {x}")).count(), 1);
    }
    assert!(dit(&r, &["même nom", "Sortie IPv6"]));
    juste(&r);
}
#[test]
fn defaut_15_un_compte_sans_mot_de_passe_est_desactive() {
    let r = simple(&petite("7.6.8", "config user local\n edit \"u\"\n set type password\n next\n edit \"v\"\n set type ldap\n set ldap-server \"L\"\n next\nend\n"));
    assert!(entree(conf(&r), "user local", "\"u\"").contains("set status disable"));
    assert!(!entree(conf(&r), "user local", "\"v\"").contains("status"));
    assert!(dit(&r, &["user local u", "désactivé"]));
}
#[test]
fn defaut_16_l_ordre_des_tunnels_ne_compte_pas() {
    // Le second tunnel sort par le premier : les deux changent de place, sans rien changer au résultat.
    let t = petite("7.6.8", "config vpn ipsec phase1-interface\n edit \"b\"\n set interface \"a\"\n set dhgrp 14\n next\nend\nconfig system interface\n edit \"a\"\n set type tunnel\n set interface \"port1\"\n next\nend\nconfig vpn ipsec phase1-interface\n edit \"a\"\n set interface \"port1\"\n set dhgrp 14\n next\nend\n");
    let r = simple(&t);
    juste(&r);
    assert!(rang(conf(&r), "config vpn ipsec phase1-interface\n    edit \"a\"") < rang(conf(&r), "config vpn ipsec phase1-interface\n    edit \"b\""));
}
#[test]
fn defaut_17_profondeur_limitee() {
    let t = petite("7.6.8", &"config a\n".repeat(50_000));
    let e = convertir(&t, &Options::default()).err().unwrap();
    assert!(e.contains("64"), "{e}");
    let r = sw1tch::convertir(&t, true, &Options::default());
    assert!(r.ir.issues.iter().any(|p| p.msg.contains("plus de 64")));
}
#[test]
fn doutes_dits_et_jamais_de_regle_ouverte() {
    let t = petite("7.4.4", "config firewall ssl-ssh-profile\n edit \"d\"\n config https\n set ports 443\n set status deep-inspection\n end\n next\nend\n");
    assert!(dit(&vers(&t, "7.6.8"), &["cert-probe-failure", "ssl-ssh-profile d"]));
    let ssl = "config vpn ssl settings\n set source-interface \"port1\"\nend\n";
    for m in ["61E", "81E", "91E"] {
        let r = convertir(&petite("7.4.4", ssl), &Options { fortios: "7.6.0".into(), modele: m.into(), ..Default::default() }).unwrap();
        assert!(!conf(&r).contains("vpn ssl"), "{m}");
    }
}
#[test]
fn reprise_1_deux_noms_differents_le_restent() {
    let rad = "config user radius\n edit \"r\"\n set secret \"ZZsecret1a\"\n next\nend\n";
    let l = ["ZZsecret1a", "ZZsecret1a2", "ZZsecret1a_2", "ZZsecret1a_", "ZZsecret1a__2", "zzsecret1A", "zzsecret1A2", "h-ZZsecret1a", "ZZsecret1aZZsecret1a"];
    let adr: String = l.iter().enumerate().map(|(i, n)| format!(" edit \"{n}\"\n set subnet 192.0.2.{i} 255.255.255.255\n next\n")).collect();
    let t = petite("7.6.8", &(rad.to_string() + "config firewall address\n" + &adr + "end\n" + &regles(&regle(1, "").replace("srcaddr \"all\"", "srcaddr \"ZZsecret1a2\"").replace("dstaddr \"all\"", "dstaddr \"ZZsecret1a_2\""))));
    let r = simple(&t);
    let c = conf(&r);
    let noms: std::collections::HashSet<&str> = c.split("config firewall address\n").nth(1).unwrap().split("\nend\n").next().unwrap().lines().filter(|x| x.starts_with("    edit ")).collect();
    assert_eq!(noms.len(), l.len(), "{c}");
    assert!(!tout(&r).to_lowercase().contains("zzsecret"));
    // Chaque adresse citée est bien la sienne.
    for (k, i) in [("srcaddr", 1), ("dstaddr", 2)] {
        let n = c.split(&format!("set {k} ")).nth(1).unwrap().lines().next().unwrap();
        assert!(entree(c, "firewall address", n).contains(&format!("192.0.2.{i} ")), "{k} {n}");
    }
    assert!(!risque(&r, &["Noms"]));
    juste(&r);
}
#[test]
fn reprise_2_un_membre_a_ressaisir_n_est_pas_un_risque() {
    let regle = |g: &str| regles(&regle(1, g));
    let ldap = "config user ldap\n edit \"L\"\n set server 192.0.2.5\n set password ENC abcdef\n next\nend\nconfig user group\n edit \"G\"\n set member \"L\"\n next\n edit \"GG\"\n set member \"G\"\n next\nend\n";
    let fsso = "config user fsso\n edit \"F\"\n set server 192.0.2.5\n set password ENC abcdef\n next\nend\nconfig user adgrp\n edit \"CN=X\"\n set server-name \"F\"\n next\nend\nconfig user group\n edit \"G\"\n set group-type fsso-service\n set member \"CN=X\"\n next\nend\n";
    for (t, g) in [(ldap, "G"), (ldap, "GG"), (fsso, "G")] {
        let r = simple(&petite("7.6.8", &(t.to_string() + &regle(&format!(" set groups \"{g}\"\n")))));
        assert_eq!(r.code(), 0, "{:#?}", r.points);
        assert!(r.points.iter().any(|p| p.sev == "manual" && p.lieu == "Groupes d'utilisateurs" && p.msg.contains(&format!("user group {g}")) && p.msg.contains("règle 1") && p.msg.contains("avant l'import") && p.msg.contains("membres")), "{:#?}", r.points);
    }
    // Groupe d'usine, ou groupe sans rien à ressaisir : rien à dire.
    let r = simple(&petite("7.6.8", &regle(" set groups \"Guest-group\" \"SSO_Guest_Users\"\n")));
    assert!(r.code() == 0 && !dit(&r, &["Groupes d'utilisateurs"]));
    // Groupe ou compte non écrit, cité par la règle.
    let invite = "config user peer\n edit \"P\"\n set passwd ENC abcdef\n next\nend\n";
    assert!(risque(&simple(&petite("7.6.8", &(invite.to_string() + &regle(" set users \"P\"\n")))), &["Groupes d'utilisateurs", "règle 1"]));
    assert!(risque(&simple(&petite("7.6.8", &regle(" set groups \"absent\"\n"))), &["Groupes d'utilisateurs", "règle 1"]));
}
#[test]
fn reprise_3_secrets_reconnus_a_leur_forme() {
    for x in ["set entete \"Authorization: Bearer ZZsecret1abc\"", "set entete \"Authorization: Basic ZZsecretabc=\"", "set x \"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.ZZsecret1abc\"", "set x \"SH2ZZsecret1abcdefABCDEF=\"",
        "set url \"https://hooks.slack.com/services/T0/B0/ZZsecret1abc\"", "set url \"https://h.example/#access=ZZsecret1abc\"", "unset secret ZZsecret1a", "set comment \"Bearer ZZsecret1abc\""] {
        let r = simple(&petite("7.6.8", &format!("config system machin\n edit 1\n {x}\n next\nend\n")));
        assert!(!tout(&r).contains("ZZse") && !tout(&r).contains("eyJ"), "{x}\n{}", tout(&r));
        assert_eq!(r.secrets.len(), 1, "{x}");
    }
    let r = simple(&petite("7.6.8", "config user radius\n edit \"r\"\n set secret ZZsecret1a\n unset auth-type\n next\nend\nconfig firewall address\n edit \"a\"\n set comment \"x zzSECRET1A\"\n next\n edit \"b\"\n set comment \"profil basic standard\"\n next\nend\n"));
    assert!(!tout(&r).to_lowercase().contains("zzsecret") && conf(&r).contains("unset auth-type") && conf(&r).contains("profil basic standard"));
    juste(&r);
}

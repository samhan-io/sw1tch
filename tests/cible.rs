//! Choix des ports d'après la conf de l'équipement cible, ou d'après son modèle.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::Command;
use sw1tch::cible::{self, Cible};
use sw1tch::json::J;
use sw1tch::{convertir, modeles, serveur, LigneIface, Options, Resultat};

/* ---------- confs d'entrée ---------- */

const FGT: &str = r#"config system interface
    edit "wan1"
        set ip 203.0.113.2 255.255.255.248
        set role wan
    next
    edit "port1"
        set alias "Bureau"
        set ip 192.0.2.1 255.255.255.0
        set role lan
    next
    edit "port2"
        set role lan
        set status down
    next
    edit "port3"
    next
    edit "port4"
    next
    edit "port5"
    next
    edit "wan2"
        set mode dhcp
        set role wan
    next
    edit "agg1"
        set type aggregate
        set member "port3" "port4"
    next
    edit "vlan30"
        set interface "port5"
        set vlanid 30
        set ip 198.51.100.129 255.255.255.128
    next
end
config system zone
    edit "Bureaux"
        set interface "port1"
    next
end
config firewall policy
    edit 4242
        set name "REGLE_DE_LA_CIBLE"
        set srcintf "port5"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "ALL"
        set schedule "always"
    next
end
"#;
const SNS_CIBLE: &str = "[ethernet0]\nname=out\nstate=1\nprotected=0\nAddress=203.0.113.2\nMask=255.255.255.248\n\n[ethernet1]\nname=in\nstate=1\nprotected=1\nBridge=bridge0\n\n[ethernet2]\nname=dmz1\nstate=1\nprotected=1\nBridge=bridge0\n\n[ethernet3]\nname=serveurs\nstate=1\nprotected=1\n\n[bridge0]\nname=bridge\nstate=1\nprotected=1\n";

/// Source Stormshield avec un port par (nom, corps).
fn sns(l: &[(&str, &str)]) -> String {
    l.iter().enumerate().map(|(k, (n, c))| format!("[ethernet{k}]\nname={n}\nstate=1\n{}\n", c.replace(';', "\n"))).collect()
}
const LAN: &str = "protected=1;address=192.0.2.1;mask=255.255.255.0";
const LAN2: &str = "protected=1;address=198.51.100.1;mask=255.255.255.128";

fn noms(l: &[(&str, &str, &str, bool)]) -> Vec<LigneIface> {
    l.iter().map(|x| LigneIface { src: x.0.into(), dst: x.1.into(), ip: x.2.into(), wan: x.3 }).collect()
}
fn avec(t: &str, de_fgt: bool, cible: Option<Cible>, l: &[(&str, &str, &str, bool)]) -> Resultat {
    convertir(t, de_fgt, &Options { ifaces: noms(l), cible, ..Default::default() })
}
fn fgt() -> Option<Cible> {
    Some(cible::lire(FGT, false).unwrap())
}
fn avis(r: &Resultat, n: &str) -> String {
    r.avis.iter().filter(|a| a.iface == n).map(|a| format!("{} {}\n", a.sev, a.msg)).collect()
}
fn ifs(r: &Resultat) -> &str {
    &r.fichiers.iter().find(|f| f.id == "ifs").unwrap().texte
}

/* ---------- lecture de la cible ---------- */

#[test]
fn lit_les_ports_fortigate() {
    let c = fgt().unwrap();
    let p = |n: &str| c.port(n).unwrap();
    assert!(p("wan1").wan && p("wan1").cite && p("wan1").adresses == [(0xCB007102, 29)]);
    assert!(p("wan2").dynamique && p("wan2").utilise());
    assert!(p("port2").off && !p("port2").utilise() && !p("port2").wan);
    assert_eq!(p("port3").membre.as_deref(), Some("agg1"));
    assert!(p("port5").cite && p("port5").porte);
    assert_eq!(p("port1").zone.as_deref(), Some("Bureaux"));
    assert_eq!(p("vlan30").quoi, "VLAN 30 sur port5");
    assert!(p("port1").description().contains("192.0.2.1/24"));
    assert!(c.port("PORT1").is_none());
}
#[test]
fn lit_les_ports_stormshield() {
    let c = cible::lire(SNS_CIBLE, true).unwrap();
    assert_eq!(c.port("serveurs").unwrap().sys, "ethernet3");
    assert_eq!(c.port("IN").unwrap().membre.as_deref(), Some("bridge"));
    assert!(c.port("out").unwrap().wan);
}
#[test]
fn lit_les_commutateurs() {
    let t = "config system interface\n edit \"lan\"\n  set type hard-switch\n next\n edit \"soft\"\n  set type switch\n next\n edit \"port9\"\n next\nend\nconfig system virtual-switch\n edit \"lan\"\n  config port\n   edit \"lan1\"\n   next\n   edit \"lan2\"\n   next\n  end\n next\nend\nconfig system switch-interface\n edit \"soft\"\n  set member \"port9\"\n next\nend\n";
    let c = cible::lire(t, false).unwrap();
    assert_eq!(c.port("lan1").unwrap().membre.as_deref(), Some("lan"));
    assert_eq!(c.port("port9").unwrap().membre.as_deref(), Some("soft"));
}
#[test]
fn lit_tous_les_vdom() {
    let t = "config vdom\nedit root\nconfig system settings\nend\nnext\nedit client\nconfig system settings\nend\nnext\nend\nconfig global\nconfig system interface\nedit \"port1\"\nset vdom \"root\"\nnext\nedit \"port2\"\nset vdom \"client\"\nnext\nend\nend\n";
    let c = cible::lire(t, false).unwrap();
    assert_eq!(c.port("port2").unwrap().vdom, "client");
    let r = avec(&sns(&[("in", LAN)]), false, Some(c), &[("in", "port2", "192.0.2.1/24", false)]);
    assert!(avis(&r, "in").contains("VDOM « client »"), "{}", avis(&r, "in"));
}
#[test]
fn refuse_le_mauvais_produit() {
    let e = cible::lire(FGT, true).unwrap_err();
    assert!(e.contains("FortiGate, comme la source") && e.contains("Stormshield cible"), "{e}");
    assert!(cible::lire(SNS_CIBLE, false).unwrap_err().contains("Stormshield, comme la source"));
    assert!(cible::lire("bonjour", false).unwrap_err().contains("non reconnue"));
    assert!(cible::lire("", false).unwrap_err().contains("non reconnue"));
    assert!(cible::lire("config system interface\0", false).unwrap_err().contains("binaire"));
}
#[test]
fn refuse_une_cible_sans_interface() {
    assert!(cible::lire("config system global\nend\n", false).unwrap_err().contains("aucune interface"));
    assert!(cible::lire("host,srv,192.0.2.9,,static,,\"\"\n", true).unwrap_err().contains("aucune interface"));
}

/* ---------- contrôles ---------- */

#[test]
fn port_absent() {
    let r = avec(&sns(&[("in", LAN)]), false, fgt(), &[("in", "port9", "192.0.2.1/24", false)]);
    assert!(avis(&r, "in").contains("manual Port « port9 » absent de la conf cible"));
    assert_eq!(r.ports_fautifs(), 1);
    assert!(r.rapport().contains("« port9 » absent de la conf cible"));
    // Rien n'est changé en silence.
    assert!(ifs(&r).contains("edit \"port9\""));
}
#[test]
fn port_non_choisi() {
    let r = avec(&sns(&[("in", LAN)]), false, fgt(), &[]);
    assert!(avis(&r, "in").contains("Aucun port cible choisi"));
    assert_eq!(r.ports_fautifs(), 1);
}
#[test]
fn port_inutilise_non_signale() {
    let r = avec(&sns(&[("out", LAN2), ("in", "protected=1")]), false, fgt(), &[("out", "port2", "198.51.100.1/25", false)]);
    assert_eq!(avis(&r, "in"), "");
    assert_eq!(r.ports_fautifs(), 0);
}
#[test]
fn port_donne_deux_fois() {
    let t = sns(&[("out", LAN2), ("in", LAN)]);
    let l = [("out", "port2", "198.51.100.1/25", false), ("in", "port2", "192.0.2.1/24", false)];
    for c in [fgt(), None] {
        let r = avec(&t, false, c, &l);
        assert!(avis(&r, "in").contains("donné aussi à : out") && avis(&r, "out").contains("donné aussi à : in"));
        assert_eq!(r.ports_fautifs(), 2);
        // Une seule remarque dans le rapport.
        assert_eq!(r.ir.issues.iter().filter(|p| p.msg.contains("plusieurs interfaces") || p.msg.contains("donné aussi à")).count(), 1);
    }
}
#[test]
fn port_donne_deux_fois_avec_des_regles_seules() {
    let t = "CONFIG FILTER RULE INSERT index=1 state=on action=pass srctarget=any srcif=in dsttarget=any dstif=out dstport=any\n";
    let r = avec(t, false, None, &[("in", "wan1", "", false), ("out", "wan1", "", true)]);
    assert_eq!(r.ports_fautifs(), 2);
    assert!(r.rapport().contains("« wan1 » donné aussi à"));
}
#[test]
fn port_membre_d_un_agregat() {
    let r = avec(&sns(&[("in", LAN)]), false, fgt(), &[("in", "port3", "192.0.2.1/24", false)]);
    assert!(avis(&r, "in").contains("manual Port « port3 » déjà membre de « agg1 »"));
    assert_eq!(r.ports_fautifs(), 0);
}
#[test]
fn port_membre_du_pont_d_usine() {
    let src = "config system interface\nedit \"lan\"\nset ip 192.0.2.1 255.255.255.0\nset role lan\nnext\nend\n";
    let r = avec(src, true, Some(cible::lire(SNS_CIBLE, true).unwrap()), &[("lan", "dmz1", "192.0.2.1/24", false)]);
    assert!(avis(&r, "lan").contains("déjà membre de « bridge »"));
}
#[test]
fn port_avec_une_autre_adresse() {
    let t = sns(&[("in", LAN2)]);
    let r = avec(&t, false, fgt(), &[("in", "port1", "198.51.100.1/25", false)]);
    assert!(avis(&r, "in").contains("verify Port « port1 » : porte déjà 192.0.2.1/24"));
    let r = avec(&t, false, fgt(), &[("in", "wan2", "198.51.100.1/25", false)]);
    assert!(avis(&r, "in").contains("DHCP ou PPPoE") && avis(&r, "in").contains("côté WAN sur la cible"));
}
#[test]
fn meme_adresse_sans_remarque() {
    let r = avec(&sns(&[("in", LAN)]), false, fgt(), &[("in", "port1", "192.0.2.1/24", false)]);
    assert_eq!(avis(&r, "in"), "");
}
#[test]
fn nom_a_creer_deja_pris() {
    let t = sns(&[("in", LAN)]) + "[vlan0]\nname=vlan30\nstate=1\nprotected=1\nphysical=ethernet0\ntag=30\n[vlan1]\nname=Bureaux\nstate=1\nprotected=1\nphysical=ethernet0\ntag=31\n[vlan2]\nname=neuf\nstate=1\nprotected=1\nphysical=ethernet0\ntag=32\n";
    let r = avec(&t, false, fgt(), &[("in", "port1", "192.0.2.1/24", false)]);
    assert!(avis(&r, "vlan30").contains("existe déjà sur la cible"));
    assert!(avis(&r, "Bureaux").contains("nom d'une zone"));
    // Un VLAN à créer n'a pas à exister sur la cible.
    assert_eq!(avis(&r, "neuf"), "");
    assert_eq!(r.ports_fautifs(), 0);
}
#[test]
fn propose_sans_appliquer() {
    let t = sns(&[("in", LAN)]);
    let r = avec(&t, false, fgt(), &[]);
    assert_eq!(r.propositions.iter().map(|p| (p.iface.as_str(), p.port.as_str())).collect::<Vec<_>>(), [("in", "port1")]);
    assert!(!ifs(&r).contains("port1"));
    let j = J::lire(&r.json().ecrire()).unwrap();
    assert_eq!(j.get("ifaces").liste()[0].get("offer").get("port").texte(), "port1");
    assert_eq!(j.get("ifaces").liste()[0].get("dst").texte(), "in");
    // Autre côté : rien n'est proposé.
    assert!(avec(&t, false, fgt(), &[("in", "", "192.0.2.1/24", true)]).propositions.is_empty());
}
#[test]
fn nom_d_usage_et_nom_systeme_stormshield() {
    let src = "config system interface\nedit \"lan\"\nset ip 192.0.2.1 255.255.255.0\nset role lan\nnext\nend\n";
    let c = || Some(cible::lire(SNS_CIBLE, true).unwrap());
    // Un port renommé sur la cible est réglé par son nom système.
    let r = avec(src, true, c(), &[("lan", "serveurs", "192.0.2.1/24", false)]);
    assert!(ifs(&r).contains("UPDATE ifname=ethernet3"), "{}", ifs(&r));
    assert_eq!(avis(&r, "lan"), "");
    let r = avec(src, true, c(), &[("lan", "ethernet3", "192.0.2.1/24", false)]);
    assert!(avis(&r, "lan").contains("nom système : indiquer « serveurs »"));
}
#[test]
fn rien_de_la_cible_dans_les_fichiers() {
    let r = avec(&sns(&[("in", LAN)]), false, fgt(), &[("in", "port1", "192.0.2.1/24", false)]);
    let tout: String = r.fichiers.iter().map(|f| f.texte.as_str()).collect::<String>() + &r.rapport();
    for x in ["REGLE_DE_LA_CIBLE", "4242", "Bureau", "agg1"] {
        assert!(!tout.contains(x), "{x}");
    }
    assert_eq!(r.stats.rules, 0);
}
#[test]
fn aucun_secret_de_la_cible() {
    let t = FGT.replace("set mode dhcp", "set mode pppoe\n        set username \"SECRET_COMPTE\"\n        set password ENC SECRET_CLE") + "config vpn ipsec phase1-interface\n edit \"tun\"\n  set interface \"wan1\"\n  set psksecret ENC SECRET_PSK\n next\nend\n";
    let c = cible::lire(&t, false).unwrap();
    assert!(c.port("wan2").unwrap().dynamique);
    let r = avec(&sns(&[("in", LAN)]), false, Some(c), &[("in", "wan2", "192.0.2.1/24", false)]);
    assert!(!r.json().ecrire().contains("SECRET"));
}
#[test]
fn nom_de_port_hostile_jamais_ecrit() {
    let c = cible::lire("[ethernet1]\nname=in\nstate=1\n[ethernet2 ; CONFIG X]\nname=pire\nstate=1\n[ethernet3]\nname=a b\"c\nstate=1\n", true).unwrap();
    let src = "config system interface\nedit \"lan\"\nset ip 192.0.2.1 255.255.255.0\nnext\nend\n";
    for n in ["pire", "a b\"c"] {
        let r = avec(src, true, Some(c.clone()), &[("lan", n, "192.0.2.1/24", false)]);
        assert_eq!(ifs(&r), "", "{n}");
    }
}
#[test]
fn sans_cible_rien_ne_change() {
    let r = avec(&sns(&[("in", LAN)]), false, None, &[("in", "port9", "192.0.2.1/24", false)]);
    assert!(r.avis.is_empty() && r.propositions.is_empty() && r.cible.is_none());
}

/* ---------- modèles ---------- */

// Table d'essai : ces modèles et ces ports n'existent pas.
const TABLE_FGT: &str = "modele\tserie\tconfiance\tports\twan\tha_mgmt\tregroupements_par_defaut\tsource_url\nFortiGate 1Z\tZ\tconfirmé\tessai1-essai4, sortie1\tsortie1\tha\tlan=essai3-essai4; fortilink=essai2\t\n1Z-LTE\tZ\tpartiel\t[1],essai1\t\t\t\t\n";
const TABLE_SNS: &str = "modele\tgamme\tconfiance\tports\tnoms_par_defaut\tetiquettes\tpont_usine\tmodules_option\tsource_url\nSNZ1\tZ\tconfirmé\tethernet0-ethernet2\tethernet0=mgmt1; ethernet1=out; ethernet2=in\tMGMT1 ; 1-2\ttous les ports (essai)\t1 emplacement\t\nSNZ2\tZ\tpartiel\t\tport1=out; port2=in; DMZ=dmz (suffixe non précisé)\t1-4\texiste ; membres non publiés\taucun\t\n";

#[test]
fn modele_confirme() {
    let l = modeles::lire(TABLE_FGT, true);
    let c = modeles::trouver(&l, "fg-1z").unwrap().cible().unwrap();
    assert_eq!(c.ports.iter().map(|p| p.nom.as_str()).collect::<Vec<_>>(), ["essai1", "essai2", "essai3", "essai4", "sortie1", "ha", "lan"]);
    assert!(c.port("ha").unwrap().description().contains("port d'administration ou HA, à vérifier"));
    assert!(c.port("essai2").unwrap().description().contains("souvent réservé à FortiLink") && c.port("essai2").unwrap().membre.is_none());
    assert!(!c.port("essai1").unwrap().utilise() && c.note.contains("regroupements d'usine"));
    assert!(c.port("sortie1").unwrap().wan);
    let t = sns(&[("in", LAN)]);
    let r = avec(&t, false, Some(c.clone()), &[("in", "essai3", "192.0.2.1/24", false)]);
    assert!(avis(&r, "in").contains("membre de « lan » en sortie d'usine. Le libérer"));
    // Le modèle ne dit pas ce qui a été créé sur la cible : à vérifier, sans code de retour 2.
    let r = avec(&t, false, Some(c), &[("in", "autre", "192.0.2.1/24", false)]);
    assert!(avis(&r, "in").contains("verify « autre » n'est pas un port du modèle"));
    assert_eq!(r.ports_fautifs(), 0);
}
#[test]
fn modele_non_confirme() {
    let l = modeles::lire(TABLE_FGT, true);
    assert!(modeles::trouver(&l, "1Z-LTE").unwrap().cible().is_none());
    assert!(modeles::trouver(&l, "2Z").is_none() && modeles::trouver(&l, "").is_none());
}
const SRC_FGT: &str = "config system interface\nedit \"lan\"\nset ip 192.0.2.1 255.255.255.0\nset role lan\nnext\nend\n";

#[test]
fn modele_stormshield_confirme() {
    let c = modeles::lire(TABLE_SNS, false)[0].cible().unwrap();
    let p = c.port("in").unwrap();
    assert_eq!((p.sys.as_str(), p.membre.as_deref()), ("ethernet2", Some("pont d'usine")));
    assert!(p.description().contains("ethernet2") && c.note.contains("MGMT"));
    // Le nom système vient du modèle, pas de la règle générale.
    let r = avec(SRC_FGT, true, Some(c), &[("lan", "in", "192.0.2.1/24", false)]);
    assert!(ifs(&r).contains("ifname=ethernet2") && !ifs(&r).contains("ethernet1"), "{}", ifs(&r));
    assert!(!r.rapport().contains("règle générale"));
}
#[test]
fn modele_stormshield_partiel() {
    let c = modeles::lire(TABLE_SNS, false)[1].cible().unwrap();
    assert!(c.incertain);
    assert_eq!(c.ports.iter().map(|p| p.nom.as_str()).collect::<Vec<_>>(), ["out", "in"]);
    assert!(c.ports.iter().all(|p| p.sys.is_empty()));
    assert!(c.port("in").unwrap().description().contains("port 2 en façade, à vérifier sur l'équipement"));
    // Liste incomplète : un autre nom n'est pas une erreur. Le résultat reste le même, avec un point à vérifier.
    let l = [("lan", "dmz1", "192.0.2.1/24", false)];
    let r = avec(SRC_FGT, true, Some(c), &l);
    assert_eq!(avis(&r, "lan"), "");
    assert_eq!(ifs(&r), ifs(&avec(SRC_FGT, true, None, &l)));
    assert!(r.rapport().contains("règle générale") && r.rapport().contains("dmz1 = ethernet2"));
}
#[test]
fn table_stormshield_embarquee() {
    let l = modeles::tous(false);
    assert_eq!(l.len(), 31);
    assert_eq!(modeles::trouver(&l, "SN2000").unwrap().cible().unwrap().port("in").unwrap().sys, "ethernet3");
    assert_eq!(l.iter().filter(|m| m.confirme).count(), 1);
    for n in ["SN2100", "SN3000", "SN3100", "SN6000", "SN6100", "SN-L-Series-2200", "SN-L-Series-3200", "SN-XL-Series-5200", "SN-XL-Series-6200"] {
        let c = modeles::trouver(&l, n).unwrap().cible().unwrap();
        assert!(c.incertain && c.note.contains("modules d'extension"), "{n}");
    }
    assert!(modeles::trouver(&l, "SN310").unwrap().note.is_empty());
    assert!(l.iter().filter(|m| !m.confirme).flat_map(|m| &m.ports).all(|p| p.sys.is_empty() && !p.nom.starts_with("ethernet")));
}
#[test]
fn table_fortigate_embarquee() {
    let l = modeles::tous(true);
    assert_eq!((l.len(), l.iter().filter(|m| m.confirme).count()), (113, 84));
    assert!(l.iter().filter(|m| m.confirme).all(|m| m.cible().is_some()));
    assert!(l.iter().filter(|m| !m.confirme).all(|m| m.cible().is_none() && m.ports.is_empty()));
    let c = modeles::trouver(&l, "60F").unwrap().cible().unwrap();
    assert!(c.port("internal5").is_some() && c.port("wan1").unwrap().wan);
    for (n, m) in [("FortiWiFi 60F", "FWF-60F"), ("FortiGate Rugged 70F", "FGR-70F"), ("FWF-40F", "FWF-40F"), ("60F", "FG-60F")] {
        assert_eq!(modeles::trouver(&l, n).unwrap().nom, m);
    }
    for n in ["100F", "FortiGate-100F", "FG 100 F", "fg-100f"] {
        assert_eq!(modeles::trouver(&l, n).unwrap().nom, "FG-100F");
    }
    // Variantes citées par leur page officielle ; les châssis à modules restent à confirmer.
    assert!(modeles::trouver(&l, "3801G").unwrap().cible().unwrap().port("port22").is_some());
    assert!(modeles::trouver(&l, "7081F").unwrap().cible().is_none());
    // Lus dans les confs d'usine : ports, côté WAN, regroupements et modem.
    let c = modeles::trouver(&l, "FWF-81F-2R-3G4G-POE").unwrap().cible().unwrap();
    assert!(c.port("wan2").unwrap().wan && c.port("internal6").unwrap().membre.as_deref() == Some("internal") && c.port("aplink1").unwrap().membre.as_deref() == Some("aplink"));
    assert!(c.port("wwan").unwrap().reserve.is_some_and(|m| m.contains("modem")));
    let lan = |m: &str, p: &str| modeles::trouver(&l, m).unwrap().cible().unwrap().port(p).unwrap().membre.clone();
    assert_eq!((lan("100F", "port20").as_deref(), lan("60F", "internal1").as_deref(), lan("FGR-70F", "sfp2").as_deref()), (Some("lan"), Some("internal"), Some("lan")));
    // Les ports d'administration passent en dernier.
    let c = modeles::trouver(&l, "4200F").unwrap().cible().unwrap();
    assert_eq!(c.ports[0].nom, "port1");
    assert!(c.port("aux1").unwrap().reserve == Some(cible::ADMIN));
}
#[test]
fn option_modele() {
    let o = |m: &str| Options { modele: m.into(), ifaces: noms(&[("in", "a", "192.0.2.1/24", false)]), ..Default::default() };
    let t = sns(&[("in", LAN)]);
    let r = convertir(&t, false, &o("FortiGate-60F"));
    assert!(avis(&r, "in").contains("souvent réservé à FortiLink"));
    assert_eq!(r.ports_fautifs(), 0);
    let r = convertir(&t, false, &o("FWF-70G"));
    assert!(r.avis.is_empty() && r.rapport().contains("non confirmés par la documentation"));
    // Modèle inconnu : comme sans modèle.
    let r = convertir(&t, false, &o("30E"));
    assert!(r.avis.is_empty() && r.cible.is_none() && r.rapport().contains("Modèle « 30E » inconnu"));
}
#[test]
fn conf_cible_avant_le_modele() {
    let r = convertir(&sns(&[("in", LAN)]), false, &Options { cible: fgt(), modele: "60F".into(), ..Default::default() });
    assert!(r.cible.unwrap().modele.is_none());
}
#[test]
fn noms_embarques_valides() {
    for fgt in [true, false] {
        for m in modeles::tous(fgt) {
            for p in &m.ports {
                assert!(!p.nom.is_empty() && p.nom.len() <= 15 && p.nom.chars().all(|c| c.is_ascii_alphanumeric()), "{} : {}", m.nom, p.nom);
                assert!(fgt || !m.confirme || p.sys.strip_prefix("ethernet").is_some_and(|k| k.parse::<u8>().is_ok()), "{} : {}", m.nom, p.sys);
            }
        }
    }
    assert!(!include_str!("../src/modeles-fortigate.tsv").contains('['));
}

/* ---------- ligne de commande et serveur ---------- */

struct Dossier(PathBuf);
impl Dossier {
    fn new(n: &str) -> Self {
        let d = std::env::temp_dir().join(format!("sw1tch-cible-{n}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        Dossier(d)
    }
    fn ecrire(&self, n: &str, t: &str) {
        std::fs::write(self.0.join(n), t).unwrap();
    }
    fn lancer(&self, args: &str) -> (i32, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_sw1tch")).current_dir(&self.0).args(args.split(' ')).output().unwrap();
        (o.status.code().unwrap(), String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr))
    }
}
impl Drop for Dossier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
#[test]
fn ligne_de_commande() {
    let d = Dossier::new("cli");
    d.ecrire("source.txt", &sns(&[("in", LAN)]));
    d.ecrire("cible.conf", FGT);
    d.ecrire("bon.txt", "in;port1;;\n");
    d.ecrire("absent.txt", "in;port9;;\n");
    let (c, t) = d.lancer("convertir source.txt --sortie a --interfaces absent.txt --cible cible.conf");
    assert_eq!(c, 2, "{t}");
    assert!(t.contains("« port9 » absent de la conf cible"));
    assert_eq!(d.lancer("convertir source.txt --sortie b --interfaces absent.txt").0, 0);
    let (c, t) = d.lancer("convertir source.txt --sortie c --interfaces bon.txt --cible cible.conf");
    assert_eq!(c, 0, "{t}");
    let (c, t) = d.lancer("convertir source.txt --sortie e --cible source.txt");
    assert!(c == 1 && t.contains("comme la source") && !d.0.join("e").exists(), "{t}");
    assert!(d.lancer("--aide").1.contains("--cible FICHIER"));
}
#[test]
fn api_cible() {
    let l = serveur::ecouter(0).unwrap();
    let p = l.local_addr().unwrap().port();
    std::thread::spawn(|| serveur::servir(l));
    let demande = |tete: String, corps: &str, taille: usize| {
        let mut c = std::net::TcpStream::connect(("127.0.0.1", p)).unwrap();
        write!(c, "{tete}\r\nContent-Length: {taille}\r\n\r\n{corps}").unwrap();
        let mut s = String::new();
        c.read_to_string(&mut s).unwrap();
        s
    };
    let ici = format!("Host: 127.0.0.1:{p}\r\nContent-Type: application/json");
    let corps = |dir: &'static str| J::O(vec![("text", J::T(FGT.into())), ("dir", J::T(dir.into()))]).ecrire();
    let poste = |chemin: &str, c: &str| demande(format!("POST {chemin} HTTP/1.1\r\n{ici}"), c, c.len());
    let r = poste("/api/cible", &corps("sns"));
    let j = J::lire(r.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(j.get("ports").liste()[0].get("name").texte(), "wan1");
    let r = poste("/api/cible", &corps("fgt"));
    assert!(r.starts_with("HTTP/1.1 400 ") && r.contains("comme la source"));
    // Mêmes protections que la conversion.
    let c = corps("sns");
    assert!(demande(format!("POST /api/cible HTTP/1.1\r\n{ici}\r\nOrigin: https://example.com"), &c, c.len()).starts_with("HTTP/1.1 403 "));
    assert!(demande(format!("POST /api/cible HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Type: text/plain"), &c, c.len()).starts_with("HTTP/1.1 400 "));
    assert!(demande(format!("POST /api/cible HTTP/1.1\r\n{ici}"), "", 200_000_001).starts_with("HTTP/1.1 413 "));
    // Conversion avec la conf cible.
    let q = |cible: &str| J::O(vec![("text", J::T(sns(&[("in", LAN)]))), ("dir", J::T("sns".into())), ("ifaces", J::L(vec![])), ("target", J::T(cible.into()))]).ecrire();
    let r = poste("/api/convertir", &q(FGT));
    let j = J::lire(r.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert!(!j.get("res").get("target").get("ports").liste().is_empty());
    assert!(!j.get("res").get("ifaces").liste()[0].get("flags").liste().is_empty());
    assert!(poste("/api/convertir", &q(SNS_CIBLE)).starts_with("HTTP/1.1 400 "));
    assert!(demande(format!("GET /api/modeles HTTP/1.1\r\n{ici}"), "", 0).contains("\"fgt\""));
}

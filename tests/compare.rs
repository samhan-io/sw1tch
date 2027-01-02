//! Comparaison de deux conversions : ce qui change, et surtout les accès ouverts ou fermés.

use std::path::PathBuf;
use std::process::Command;
use sw1tch::compare::{comparer, Comparaison, Conversion};
use sw1tch::json::J;
use sw1tch::{convertir, detecter, exemples, fgt_fgt, vdom, LigneIface, Options};

fn seule(t: &str, ifaces: &[LigneIface]) -> Conversion {
    Conversion::Seule(convertir(t, detecter(t).unwrap(), &Options { ifaces: ifaces.to_vec(), ..Default::default() }))
}
/// Une comparaison dans les deux sens : ce qui s'ouvre dans l'un se ferme dans l'autre.
fn cmp(a: &str, b: &str) -> Comparaison {
    let (x, y) = (seule(a, &[]), seule(b, &[]));
    let (c, d) = (comparer(&x, &y, ["", ""]).unwrap(), comparer(&y, &x, ["", ""]).unwrap());
    assert_eq!(c.ouverts.is_empty(), d.fermes.is_empty(), "{:#?}\n{:#?}", c.ouverts, d.fermes);
    assert_eq!(c.fermes.is_empty(), d.ouverts.is_empty(), "{:#?}\n{:#?}", c.fermes, d.ouverts);
    c
}
const IFS: &str = "config system interface
 edit \"wan1\"
  set ip 203.0.113.2 255.255.255.248
  set role wan
 next
 edit \"lan\"
  set ip 10.10.0.1 255.255.0.0
  set role lan
 next
 edit \"dmz\"
  set ip 172.16.10.1 255.255.255.0
  set role dmz
 next
end
";
const OBJETS: &str = "config firewall address
 edit \"all\"
 next
 edit \"Postes\"
  set subnet 10.10.20.0 255.255.255.0
 next
 edit \"Serveur\"
  set subnet 172.16.10.10 255.255.255.255
 next
 edit \"Autre\"
  set subnet 172.16.10.20 255.255.255.255
 next
end
config firewall addrgrp
 edit \"Serveurs\"
  set member \"Serveur\" \"Autre\"
 next
end
config firewall service custom
 edit \"WEB\"
  set tcp-portrange 443
 next
 edit \"RDP\"
  set tcp-portrange 3389
 next
end
config firewall service group
 edit \"Usuels\"
  set member \"WEB\" \"RDP\"
 next
end
";
fn regle(id: usize, de: &str, vers: &str, src: &str, dst: &str, svc: &str, pass: bool) -> String {
    let mut t = format!(" edit {id}\n  set name \"regle {id}\"\n  set srcintf \"{de}\"\n  set dstintf \"{vers}\"\n  set srcaddr \"{src}\"\n  set dstaddr \"{dst}\"\n  set schedule \"always\"\n  set service \"{svc}\"\n  set logtraffic all\n");
    if pass {
        t += "  set action accept\n";
    }
    t + " next\n"
}
fn base() -> Vec<String> {
    vec![regle(1, "lan", "dmz", "Postes", "Serveur", "WEB", true), regle(2, "lan", "dmz", "Postes", "Autre", "RDP", false), regle(3, "lan", "wan1", "Postes", "all", "WEB", true)]
}
fn conf(objets: &str, regles: &[String], reste: &str) -> String {
    format!("#config-version=FGT60F-7.4.4-FW-build2662-240514:opmode=0:vdom=0:user=admin\n{IFS}{objets}{reste}config firewall policy\n{}end\n", regles.concat())
}
fn avec(regles: &[String]) -> String {
    conf(OBJETS, regles, "")
}
/// Les changements d'une catégorie : « changement nom ».
fn vus(c: &Comparaison, cat: &str) -> Vec<String> {
    c.elements.iter().filter(|x| x.cat == cat).map(|x| format!("{} {}", x.change, x.nom)).collect()
}
fn champs(c: &Comparaison) -> Vec<&'static str> {
    c.elements.iter().flat_map(|x| x.champs.iter().map(|c| c.nom)).collect()
}
fn rien(c: &Comparaison) {
    assert!(c.identique(), "{:#?}\n{:#?}\n{:#?}\n{:#?}\n{:#?}", c.elements, c.ouverts, c.nouveaux, c.partis, c.fichiers);
    assert_eq!(c.code(), 0);
}

#[test]
fn meme_conf_aucun_changement() {
    for (t, l) in [
        (exemples::STORMSHIELD, exemples::ifaces(false)), (exemples::FORTIGATE, exemples::ifaces(true)), (exemples::PFSENSE, exemples::ifaces_pf(false)),
        (exemples::OPNSENSE, exemples::ifaces_pf(true)), (exemples::PANOS, exemples::ifaces_panos()), (include_str!("../exemples/fortigate-vpn-ssl.txt"), vec![]),
    ] {
        for l in [l, vec![]] {
            let (a, b) = (seule(t, &l), seule(t, &l));
            let c = comparer(&a, &b, ["", ""]).unwrap();
            rien(&c);
            assert!(c.n > 100, "{} : {}", a.source(), c.n);
        }
    }
    let m = |t: &str| Conversion::Meme(fgt_fgt::convertir(t, &Options::default()).unwrap());
    for t in [exemples::FORTIGATE, include_str!("../exemples/fortigate-vpn-ssl.txt")] {
        let c = comparer(&m(t), &m(t), ["", ""]).unwrap();
        rien(&c);
        assert!(c.n > 100);
    }
}

#[test]
fn regle_ajoutee_ou_retiree() {
    let mut l = base();
    l.push(regle(4, "wan1", "dmz", "all", "Serveur", "RDP", true));
    let c = cmp(&avec(&base()), &avec(&l));
    assert_eq!(vus(&c, "rules"), ["added 4 regle 4"]);
    assert_eq!(c.code(), 2);
    assert!(c.fermes.is_empty(), "{:#?}", c.fermes);
    assert_eq!(c.ouverts.len(), 1, "{:#?}", c.ouverts);
    let x = &c.ouverts[0];
    assert!(x.regle == "4" && x.ex.ends_with("vers 172.16.10.10, tcp/3389") && x.count > 1, "{x:?}");
    assert!(x.apres.contains("autorisé par la règle 4"), "{x:?}");
    // Retirée : l'accès se ferme, code 0.
    let c = cmp(&avec(&l), &avec(&base()));
    assert_eq!((vus(&c, "rules"), c.code(), c.fermes.len()), (vec!["removed 4 regle 4".into()], 0, 1));
    // Un blocage retiré devant une règle large ouvre aussi un accès.
    let large = |bloque: bool| {
        let mut l = vec![regle(5, "lan", "dmz", "Postes", "all", "ALL", true)];
        if bloque { l.insert(0, regle(2, "lan", "dmz", "Postes", "Autre", "RDP", false)) }
        avec(&l)
    };
    let c = cmp(&large(true), &large(false));
    assert_eq!(c.code(), 2);
    assert!(c.ouverts.iter().all(|x| x.regle == "5" && x.avant.contains("règle 2") && x.ex.contains("172.16.10.20, tcp/3389")), "{:#?}", c.ouverts);
}

/// Une règle masquée par une autre : la conf change, pas le trafic.
#[test]
fn regle_masquee() {
    let mut l = base();
    l.insert(1, regle(9, "lan", "dmz", "Postes", "Serveur", "WEB", false));
    let c = cmp(&avec(&base()), &avec(&l));
    assert_eq!(vus(&c, "rules"), ["added 9 regle 9"]);
    assert!(c.ouverts.is_empty() && c.fermes.is_empty() && c.n == c.pareils, "{:#?}", c.fermes);
    assert!(!c.identique());
}

#[test]
fn regle_modifiee() {
    let neuve = |r: String| { let mut l = base(); l[0] = r; cmp(&avec(&base()), &avec(&l)) };
    let c = neuve(regle(1, "lan", "dmz", "Postes", "Serveurs", "WEB", true));
    assert_eq!((vus(&c, "rules"), champs(&c)), (vec!["changed 1 regle 1".into()], vec!["Destination"]));
    assert!(c.ouverts.len() == 1 && c.ouverts[0].ex.contains("172.16.10.20, tcp/443"), "{:#?}", c.ouverts);
    let c = neuve(regle(1, "lan", "dmz", "Postes", "Serveur", "Usuels", true));
    assert!(champs(&c) == ["Service"] && c.ouverts.iter().all(|x| x.ex.ends_with("tcp/3389")) && !c.ouverts.is_empty(), "{:#?}", c.ouverts);
    let c = neuve(regle(1, "lan", "dmz", "Postes", "Serveur", "WEB", false));
    assert!(champs(&c).contains(&"Action") && c.ouverts.is_empty() && !c.fermes.is_empty());
    let c = neuve(regle(1, "wan1", "dmz", "all", "Serveur", "WEB", true));
    assert!(champs(&c) == ["Source", "Interface d'entrée"] && !c.ouverts.is_empty() && !c.fermes.is_empty(), "{:#?}", c.elements);
    let c = neuve(regle(1, "lan", "dmz", "Postes", "Serveur", "WEB", true).replace(" next", "  set status disable\n next"));
    assert!(champs(&c) == ["État"] && c.code() == 0 && !c.fermes.is_empty());
    // Ni le nom ni le commentaire ne touchent au trafic.
    let c = neuve(regle(1, "lan", "dmz", "Postes", "Serveur", "WEB", true).replace("regle 1", "portail").replace(" next", "  set comments \"note\"\n next"));
    assert!(champs(&c) == ["Nom", "Commentaire"] && c.n == c.pareils, "{:#?}", c.elements);
}

/// Stormshield : l'identifiant est un rang. Une règle insérée en tête décale toutes les autres.
#[test]
fn identifiants_decales() {
    let t = exemples::STORMSHIELD;
    let i = t.find("#type_slot").unwrap();
    let i = i + t[i..].find('\n').unwrap() + 1;
    let objet = format!("{}filter,on,block,log,any,,any,,tcp,telnet,,,,,,,,,neuve,\n{}", &t[..i], &t[i..]);
    let l = exemples::ifaces(false);
    let c = comparer(&seule(t, &l), &seule(&objet, &l), ["", ""]).unwrap();
    let r = vus(&c, "rules");
    assert_eq!(r.len(), 1, "{r:#?}");
    assert!(r[0].starts_with("added 1"), "{r:#?}");
    assert!(c.ouverts.is_empty() && c.risques().count() == 0, "{:#?}\n{:#?}", c.ouverts, c.nouveaux);
    // Et dans l'autre sens, la règle de tête est retirée.
    let c = comparer(&seule(&objet, &l), &seule(t, &l), ["", ""]).unwrap();
    assert!(vus(&c, "rules").len() == 1 && vus(&c, "rules")[0].starts_with("removed 1"), "{:?}", vus(&c, "rules"));
}
/// Insertion, retrait, modification et doublons dans une suite numérotée par rang.
#[test]
fn rangs_et_doublons() {
    let t = |l: &[&str]| {
        let r: String = l.iter().map(|p| format!("CONFIG FILTER RULE INSERT type=filter state=on action={} srctarget=any dsttarget=h dstport={}\n", if p.starts_with('-') { "block" } else { "pass" }, p.trim_start_matches('-'))).collect();
        seule(&format!("CONFIG OBJECT HOST NEW name=h ip=192.0.2.10 type=host\n{r}"), &[])
    };
    let c = |a: &[&str], b: &[&str]| { let c = comparer(&t(a), &t(b), ["", ""]).unwrap(); (vus(&c, "rules"), c.ouverts.len()) };
    assert_eq!(c(&["http", "ssh", "https"], &["ftp", "http", "ssh", "https"]), (vec!["added 1".to_string()], 1));
    assert_eq!(c(&["http", "ssh", "http"], &["http", "http", "ssh", "http"]).0.len(), 1);
    assert_eq!(c(&["http", "ssh", "https", "smtp"], &["http", "https", "smtp"]), (vec!["removed 2".to_string()], 0));
    // Décalée et modifiée à la fois : une règle ajoutée, une règle changée.
    assert_eq!(c(&["http", "ssh", "https", "smtp"], &["ftp", "http", "ssh", "-https", "smtp"]), (vec!["added 1".to_string(), "changed 4".into()], 1));
    assert_eq!(c(&["http", "ssh", "https", "smtp"], &["smtp", "http", "ssh", "https"]), (vec!["moved 1".to_string()], 0));
}
/// FortiGate : règles renumérotées, même contenu.
#[test]
fn renumerotation() {
    let l: Vec<String> = base().iter().enumerate().map(|(i, r)| r.replacen(&format!("edit {}", i + 1), &format!("edit {}", i + 50), 1)).collect();
    let c = cmp(&avec(&base()), &avec(&l));
    assert!(vus(&c, "rules").is_empty() && c.n == c.pareils, "{:#?}", c.elements);
    // Renumérotées, avec une règle de plus en tête et une autre modifiée.
    let mut l = l;
    l[2] = l[2].replace("\"WEB\"", "\"Usuels\"");
    l.insert(0, regle(1, "lan", "dmz", "Postes", "Autre", "WEB", true));
    let c = cmp(&avec(&base()), &avec(&l));
    assert_eq!(vus(&c, "rules"), ["added 1 regle 1", "changed 52 regle 3"]);
}

#[test]
fn ordre() {
    // Objets et membres rangés autrement : aucun changement de sens.
    let autre = OBJETS.replace("\"Serveur\" \"Autre\"", "\"Autre\" \"Serveur\"").replace("\"WEB\" \"RDP\"", "\"RDP\" \"WEB\"");
    assert_ne!(autre, OBJETS);
    let mut l = base();
    l.push(regle(4, "lan", "dmz", "Postes", "Serveurs", "Usuels", true));
    let c = cmp(&conf(OBJETS, &l, ""), &conf(&autre, &l, ""));
    assert!(c.elements.is_empty() && c.n == c.pareils, "{:#?}", c.elements);
    // Règle déplacée sans effet, puis avec effet.
    let b = base();
    let c = cmp(&avec(&b), &avec(&[b[2].clone(), b[0].clone(), b[1].clone()]));
    assert_eq!(vus(&c, "rules"), ["moved 3 regle 3"]);
    assert!(c.n == c.pareils && c.elements[0].champs[0].apres.starts_with("aucun"), "{:#?}", c.elements);
    let (p, q) = (regle(1, "lan", "dmz", "Postes", "Serveur", "WEB", false), regle(2, "lan", "dmz", "Postes", "Serveurs", "Usuels", true));
    let c = cmp(&avec(&[p.clone(), q.clone()]), &avec(&[q, p]));
    assert_eq!((vus(&c, "rules").len(), c.code()), (1, 2));
    assert!(c.elements[0].change == "moved" && c.elements[0].champs[0].apres.contains("décide l'inverse"), "{:#?}", c.elements);
    assert!(c.ouverts.iter().all(|x| x.ex.contains("172.16.10.10, tcp/443")) && !c.ouverts.is_empty());
}

#[test]
fn objets_et_services() {
    let mut l = base();
    l.push(regle(4, "lan", "dmz", "Postes", "Serveurs", "Usuels", true));
    let c = |de: &str, vers: &str| { let n = OBJETS.replace(de, vers); assert_ne!(n, OBJETS); cmp(&conf(OBJETS, &l, ""), &conf(&n, &l.iter().map(|r| r.replace("\"Postes\"", if vers.contains("Bureaux") { "\"Bureaux\"" } else { "\"Postes\"" })).collect::<Vec<_>>(), "")) };
    // Un objet élargi : dit une fois sur l'objet, et sur les règles qui le citent, avec ce qui s'ouvre.
    let x = c("10.10.20.0 255.255.255.0", "10.10.20.0 255.255.254.0");
    assert_eq!(vus(&x, "addr"), ["changed Postes"]);
    assert_eq!(vus(&x, "rules").len(), 4);
    assert!(x.elements.iter().find(|e| e.cat == "rules").unwrap().champs[0].apres == "Postes, avec en plus 10.10.21.0/24", "{:#?}", x.elements);
    assert!(x.code() == 2 && x.ouverts.iter().all(|o| o.ex.starts_with("10.10.21.")), "{:#?}", x.ouverts);
    // Un membre change de valeur : le groupe lui-même n'est pas répété.
    assert_eq!(vus(&c("172.16.10.20", "172.16.10.21"), "addr"), ["changed Autre"]);
    assert_eq!(vus(&c("set tcp-portrange 3389", "set tcp-portrange 3390"), "svc"), ["changed RDP"]);
    assert_eq!(vus(&c("\"Serveur\" \"Autre\"", "\"Serveur\""), "addr"), ["changed Serveurs"]);
    assert_eq!(vus(&c("\"WEB\" \"RDP\"", "\"WEB\""), "svc"), ["changed Usuels"]);
    // Renommé : un seul changement, et aucun sur les règles.
    let x = c("\"Postes\"", "\"Bureaux\"");
    assert!(vus(&x, "addr") == ["changed Bureaux"] && champs(&x) == ["Nom"] && vus(&x, "rules").is_empty(), "{:#?}", x.elements);
    // Ajouts et retraits.
    let plus = OBJETS.replace("config firewall address\n", "config firewall address\n edit \"Neuf\"\n  set subnet 192.0.2.7 255.255.255.255\n next\n").replace("config firewall service custom\n", "config firewall service custom\n edit \"Neuf\"\n  set udp-portrange 5000\n next\n");
    let x = cmp(&conf(OBJETS, &l, ""), &conf(&plus, &l, ""));
    assert_eq!((vus(&x, "addr"), vus(&x, "svc")), (vec!["added Neuf".into()], vec!["added Neuf".into()]));
    let x = cmp(&conf(&plus, &l, ""), &conf(OBJETS, &l, ""));
    assert_eq!((vus(&x, "addr"), vus(&x, "svc")), (vec!["removed Neuf".into()], vec!["removed Neuf".into()]));
}

/// Un groupe de 2 000 adresses, dont une seule change : elle doit être visée par les flux.
#[test]
fn une_adresse_dans_un_grand_groupe() {
    let t = |seule: &str| {
        let noms: Vec<String> = (0..2000).map(|i| format!("h{i}")).collect();
        let objets: String = (0..2000).map(|i| format!(" edit \"h{i}\"\n  set subnet {} 255.255.255.255\n next\n", if i == 1234 { seule.to_string() } else { format!("198.51.{}.{}", 100 + i / 125, 2 * (i % 125) + 1) })).collect();
        conf(&format!("config firewall address\n edit \"all\"\n next\n{objets}end\nconfig firewall addrgrp\n edit \"Gros\"\n  set member {}\n next\nend\n", noms.iter().map(|n| format!("\"{n}\"")).collect::<Vec<_>>().join(" ")), &[regle(1, "lan", "wan1", "all", "Gros", "HTTPS", true)], "")
    };
    let c = cmp(&t("192.0.2.10"), &t("192.0.2.200"));
    assert!(c.ouverts.iter().any(|x| x.ex.contains("vers 192.0.2.200")), "{:#?}", c.ouverts);
    assert!(c.fermes.iter().any(|x| x.ex.contains("vers 192.0.2.10,")), "{:#?}", c.fermes);
    assert_eq!(vus(&c, "addr"), ["changed h1234"]);
}

#[test]
#[ignore = "affiche un rapport, pour le relire"]
fn apercu() {
    let mut l = base();
    l[0] = regle(1, "lan", "dmz", "Postes", "Serveurs", "Usuels", true);
    l.push(regle(4, "wan1", "dmz", "all", "Serveur", "RDP", true));
    let c = cmp(&avec(&base()), &avec(&l));
    println!("{}\n{}", c.rapport(), c.fichiers.iter().map(|f| format!("{}\n{}", f.nom, f.diff)).collect::<String>());
    let c = comparer(&seule(exemples::STORMSHIELD, &exemples::ifaces(false)), &seule(exemples::PFSENSE, &exemples::ifaces_pf(false)), ["", ""]).unwrap();
    println!("{}", c.rapport());
}
#[test]
fn nat_routes_interfaces_tunnels() {
    let vip = |ip: &str| format!("config firewall vip\n edit \"vip\"\n  set extip 203.0.113.3\n  set mappedip \"{ip}\"\n  set extintf \"wan1\"\n  set portforward enable\n  set extport 443\n  set mappedport 8443\n next\nend\n");
    let r = [regle(1, "wan1", "dmz", "all", "vip", "ALL", true)];
    let c = cmp(&conf(OBJETS, &r, &vip("172.16.10.10")), &conf(OBJETS, &r, &vip("172.16.10.20")));
    assert_eq!(vus(&c, "nats").len(), 1, "{:#?}", c.elements);
    assert!(vus(&c, "nats")[0].starts_with("changed") && champs(&c).contains(&"Destination traduite"), "{:#?}", c.elements);
    assert!(c.code() == 2 && c.ouverts[0].apres.contains("redirigé vers 172.16.10.20:8443") && c.ouverts[0].avant.contains("172.16.10.10:8443"), "{:#?}", c.ouverts);

    let route = |net: &str, gw: &str| format!("config router static\n edit 1\n  set dst {net} 255.255.255.0\n  set gateway {gw}\n  set device \"dmz\"\n next\nend\n");
    let avec_route = |t: &str| conf(OBJETS, &base(), t);
    let c = cmp(&avec_route(&route("192.0.2.0", "172.16.10.254")), &avec_route(&route("192.0.2.0", "172.16.10.253")));
    assert!(vus(&c, "routes") == ["changed 192.0.2.0/24"] && champs(&c) == ["Passerelle"], "{:#?}", c.elements);
    let c = cmp(&avec_route(""), &avec_route(&route("192.0.2.0", "172.16.10.254")));
    assert_eq!(vus(&c, "routes"), ["added 192.0.2.0/24"]);

    let itf = |de: &str, vers: &str| { let t = avec(&base()); assert!(t.contains(de)); cmp(&t, &t.replace(de, vers)) };
    let c = itf("172.16.10.1 255.255.255.0", "172.16.10.2 255.255.255.0");
    assert!(vus(&c, "ifaces") == ["changed dmz"] && champs(&c) == ["Adresse"], "{:#?}", c.elements);
    let c = itf(" edit \"dmz\"\n  set ip", " edit \"port9\"\n  set ip 192.0.2.1 255.255.255.0\n next\n edit \"dmz\"\n  set ip");
    assert_eq!(vus(&c, "ifaces"), ["added port9"]);

    let vpn = |gw: &str| format!("config vpn ipsec phase1-interface\n edit \"agence\"\n  set interface \"wan1\"\n  set ike-version 2\n  set proposal aes256-sha256\n  set dhgrp 20\n  set remote-gw {gw}\n  set psksecret ENC SecretFictif123\n next\nend\nconfig vpn ipsec phase2-interface\n edit \"agence-lan\"\n  set phase1name \"agence\"\n  set proposal aes256-sha256\n  set dhgrp 20\n  set src-subnet 10.10.0.0 255.255.0.0\n  set dst-subnet 10.69.0.0 255.255.255.0\n next\nend\n");
    let c = cmp(&avec_route(&vpn("198.51.100.7")), &avec_route(&vpn("198.51.100.8")));
    assert!(vus(&c, "tunnels") == ["changed agence"] && champs(&c) == ["Correspondant"], "{:#?}", c.elements);
    assert!(!c.json().ecrire().contains("SecretFictif123"));
    let c = cmp(&avec_route(""), &avec_route(&vpn("198.51.100.8")));
    assert_eq!(vus(&c, "tunnels"), ["added agence"]);
}

/// Une route ou un réseau de tunnel change : les règles sont les mêmes, pas le trafic.
#[test]
fn trafic_change_sans_les_regles() {
    let r = [regle(1, "lan", "dmz", "Postes", "all", "WEB", true)];
    let t = |dev: &str, gw: &str| conf(OBJETS, &r, &format!("config router static\n edit 1\n  set gateway 203.0.113.1\n  set device \"wan1\"\n next\n edit 2\n  set dst 198.51.100.0 255.255.255.0\n  set gateway {gw}\n  set device \"{dev}\"\n next\nend\n"));
    let c = cmp(&t("dmz", "172.16.10.254"), &t("wan1", "203.0.113.1"));
    assert!(vus(&c, "rules").is_empty() && c.ouverts.is_empty() && c.fermes.iter().any(|x| x.ex.contains("vers 198.51.100.")), "{:#?}", c.fermes);

    let vpn = |net: &str| format!("config vpn ipsec phase1-interface\n edit \"agence\"\n  set interface \"wan1\"\n  set ike-version 2\n  set proposal aes256-sha256\n  set dhgrp 20\n  set remote-gw 198.51.100.7\n  set psksecret ENC x\n next\nend\nconfig vpn ipsec phase2-interface\n edit \"p2\"\n  set phase1name \"agence\"\n  set proposal aes256-sha256\n  set dhgrp 20\n  set src-subnet 10.10.0.0 255.255.0.0\n  set dst-subnet {net}\n next\nend\nconfig router static\n edit 1\n  set dst 192.0.2.0 255.255.255.0\n  set device \"agence\"\n next\nend\n");
    let r = [regle(1, "lan", "agence", "Postes", "all", "WEB", true)];
    let c = cmp(&conf(OBJETS, &r, &vpn("192.0.2.0 255.255.255.128")), &conf(OBJETS, &r, &vpn("192.0.2.0 255.255.255.0")));
    assert!(vus(&c, "tunnels") == ["changed agence"] && c.code() == 2 && !c.ouverts.is_empty(), "{:#?}\n{:#?}", c.elements, c.ouverts);
}
/// La même comparaison donne toujours la même réponse.
#[test]
fn reproductible() {
    let (a, b) = (seule(exemples::STORMSHIELD, &exemples::ifaces(false)), seule(exemples::PFSENSE, &exemples::ifaces_pf(false)));
    let j = || comparer(&a, &b, ["", ""]).unwrap().json().ecrire();
    assert_eq!(j(), j());
}

/// Un port de la cible change de nom : l'interface le dit, les règles ne bougent pas.
#[test]
fn autre_nom_de_port() {
    let t = exemples::STORMSHIELD;
    let (l, mut m) = (exemples::ifaces(false), exemples::ifaces(false));
    m[2].dst = "port7".into();
    let c = comparer(&seule(t, &l), &seule(t, &m), ["", ""]).unwrap();
    assert_eq!(vus(&c, "ifaces"), ["changed dmz"]);
    assert!(vus(&c, "rules").is_empty() && c.n == c.pareils && c.ouverts.is_empty(), "{:#?}", c.elements);
    assert!(!c.fichiers.is_empty() && c.fichiers[0].diff.contains("+") && c.fichiers[0].diff.contains("port7"));
}

/// Administration ouverte sur une interface, vers FortiGate.
#[test]
fn administration() {
    let m = |t: &str| Conversion::Meme(fgt_fgt::convertir(t, &Options::default()).unwrap());
    let t = avec(&base());
    let c = comparer(&m(&t), &m(&t.replace("  set role wan", "  set allowaccess https ssh\n  set role wan")), ["", ""]).unwrap();
    assert!(c.code() == 2 && c.ouverts.iter().any(|x| x.ex.contains("https, ssh") && x.ex.contains("wan1")), "{:#?}", c.ouverts);
}

#[test]
fn utilisateurs() {
    let g = "config user local\n edit \"compte\"\n  set type password\n next\nend\nconfig user group\n edit \"Equipe\"\n  set member \"compte\"\n next\nend\n";
    let r = regle(1, "lan", "dmz", "Postes", "Serveur", "WEB", true);
    let limite = r.replace(" next", "  set groups \"Equipe\"\n next");
    // La condition disparaît : l'accès s'ouvre à tout le monde.
    let c = cmp(&conf(OBJETS, &[limite], g), &conf(OBJETS, &[r], g));
    assert!(c.code() == 2 && champs(&c).contains(&"Utilisateurs") && !c.ouverts.is_empty(), "{:#?}\n{:#?}", c.elements, c.ouverts);
}

/// Sans tableau des interfaces, un export Stormshield ne dit pas par où passe un flux.
#[test]
fn sans_interfaces() {
    let t = "host,serveur,192.0.2.10,,,\"\"\n";
    let r = |d: &str| format!("{t}CONFIG FILTER RULE INSERT type=filter state=on action=pass srctarget=any dsttarget={d} dstport=https rulename=essai\n");
    let c = cmp(&r("serveur"), &r("any"));
    assert!(c.aveugle && c.code() == 2 && c.notes.iter().any(|n| n.contains("Aucune adresse d'interface")), "{:?}", c.notes);
}

#[test]
fn points_et_risques() {
    // Un objet illisible remplacé par « any » : l'accès s'ouvre, et le risque est dit.
    let t = conf(&OBJETS.replace("config firewall address\n", "config firewall address\n edit \"Pays\"\n  set type geography\n  set country \"FR\"\n next\n"), &[regle(1, "wan1", "dmz", "Postes", "Serveur", "WEB", true)], "");
    let c = cmp(&t, &t.replace("set srcaddr \"Postes\"", "set srcaddr \"Pays\""));
    assert!(c.risques().count() > 0 && c.code() == 2 && champs(&c).contains(&"Conversion"), "{:#?}", c.nouveaux);
    let c = cmp(&t.replace("set srcaddr \"Postes\"", "set srcaddr \"Pays\""), &t);
    assert!(c.partis.iter().any(|p| p.risque) && c.risques().count() == 0 && c.code() == 0, "{:#?}", c.nouveaux);
}

fn a_vdom(l: &[(&str, &[String])]) -> String {
    let mut t = "#config-version=FG100F-7.6.4-FW-build3596-250820:opmode=0:vdom=1:user=admin\nconfig vdom\n".to_string();
    l.iter().for_each(|(n, _)| t += &format!("edit {n}\nnext\n"));
    t += "end\nconfig global\nconfig system interface\n";
    for (k, (n, _)) in l.iter().enumerate() {
        t += &format!(" edit \"lan{k}\"\n  set vdom \"{n}\"\n  set ip 10.{k}.0.1 255.255.0.0\n next\n edit \"dmz{k}\"\n  set vdom \"{n}\"\n  set ip 172.16.10.1 255.255.255.0\n next\n");
    }
    t += "end\nend\n";
    for (k, (n, r)) in l.iter().enumerate() {
        t += &format!("config vdom\nedit {n}\n{OBJETS}config firewall policy\n{}end\nend\n", r.concat().replace("\"lan\"", &format!("\"lan{k}\"")).replace("\"dmz\"", &format!("\"dmz{k}\"")).replace("\"wan1\"", &format!("\"dmz{k}\"")));
    }
    t
}
#[test]
fn par_vdom() {
    let (r, mut p) = (base(), base());
    p.push(regle(4, "lan", "dmz", "all", "Autre", "WEB", true));
    let (a, b) = (a_vdom(&[("root", &r), ("sites", &r)]), a_vdom(&[("root", &r), ("sites", &p), ("neuf", &r)]));
    let lot = |t: &str| Conversion::Lot(vdom::convertir_tous(t, &Options::default()));
    let c = comparer(&lot(&a), &lot(&b), ["", ""]).unwrap();
    assert_eq!(c.vdoms, [("root".to_string(), "same"), ("sites".into(), "changed"), ("neuf".into(), "added")], "{:#?}", c.elements);
    assert!(c.elements.iter().all(|x| x.vdom != "root") && c.elements.iter().any(|x| x.vdom == "sites" && x.nom == "4 regle 4"));
    assert!(c.ouverts.iter().any(|x| x.vdom == "sites") && c.ouverts.iter().any(|x| x.vdom == "neuf") && c.code() == 2);
    let c = comparer(&lot(&b), &lot(&a), ["", ""]).unwrap();
    assert!(c.vdoms.contains(&("neuf".into(), "removed")) && c.ouverts.is_empty() && c.code() == 0, "{:#?}\n{:#?}", c.ouverts, c.nouveaux);
    let c = comparer(&lot(&a), &lot(&a), ["", ""]).unwrap();
    rien(&c);
    // La même chose vers FortiGate, où tous les VDOM restent ensemble.
    let m = |t: &str| Conversion::Meme(fgt_fgt::convertir(t, &Options::default()).unwrap());
    rien(&comparer(&m(&a), &m(&a), ["", ""]).unwrap());
    let c = comparer(&m(&a), &m(&b), ["", ""]).unwrap();
    assert!(c.vdoms.contains(&("neuf".into(), "added")) && c.ouverts.iter().any(|x| x.vdom == "sites" && x.regle == "4"), "{:?} {:#?}", c.vdoms, c.ouverts);
    assert!(c.fichiers.len() == 1 && c.notes.iter().any(|n| n.contains("firewall policy")));
}

#[test]
fn fortigate_vers_fortigate() {
    let m = |t: &str, l: &[(&str, &str)]| Conversion::Meme(fgt_fgt::convertir(t, &Options { ifaces: l.iter().map(|x| LigneIface { src: x.0.into(), dst: x.1.into(), ..Default::default() }).collect(), ..Default::default() }).unwrap());
    let mut l = base();
    l[0] = regle(1, "lan", "dmz", "Postes", "Serveurs", "WEB", true);
    let c = comparer(&m(&avec(&base()), &[]), &m(&avec(&l), &[]), ["", ""]).unwrap();
    assert!(vus(&c, "rules") == ["changed 1 regle 1"] && c.ouverts.len() == 1 && c.code() == 2, "{:#?}", c.elements);
    // Un port renommé seulement : aucune règle changée.
    let c = comparer(&m(&avec(&base()), &[]), &m(&avec(&base()), &[("dmz", "port3")]), ["", ""]).unwrap();
    assert!(vus(&c, "rules").is_empty() && vus(&c, "ifaces") == ["changed dmz"] && c.ouverts.is_empty() && c.n == c.pareils, "{:#?}", c.elements);
}

#[test]
fn marques_differentes() {
    // Stormshield puis pfSense : même cible, comparaison permise et annoncée.
    let c = comparer(&seule(exemples::STORMSHIELD, &exemples::ifaces(false)), &seule(exemples::PFSENSE, &exemples::ifaces_pf(false)), ["", ""]).unwrap();
    assert!(c.notes.iter().any(|n| n.contains("marques différentes")) && c.n > 100);
    let e = comparer(&seule(exemples::STORMSHIELD, &[]), &seule(exemples::FORTIGATE, &[]), ["", ""]).err().unwrap();
    assert!(e.contains("la même cible"), "{e}");
    let m = Conversion::Meme(fgt_fgt::convertir(exemples::FORTIGATE, &Options::default()).unwrap());
    assert!(comparer(&seule(exemples::STORMSHIELD, &[]), &m, ["", ""]).is_err());
}

/// Confs coupées, abîmées ou mélangées : une erreur claire ou un résultat, jamais une panique.
#[test]
fn fichiers_hostiles() {
    let bon = avec(&base());
    let mut l = vec![String::new(), "\0\0".into(), "config firewall policy\n".into(), "config firewall policy\nedit 1\nedit 1\nedit 1\nnext\nend\n".into(), bon.replace("10.10.0.1", "999.1.1.1"), bon.replace("edit 2", "edit 1").replace("edit 3", "edit 1")];
    for t in [bon.as_str(), exemples::STORMSHIELD, exemples::PFSENSE, exemples::PANOS, exemples::OPNSENSE, exemples::FORTIGATE] {
        for k in 1..8 {
            let mut n = t.len() * k / 8;
            while !t.is_char_boundary(n) { n += 1 }
            l.push(t[..n].into());
            l.push(t[n..].into());
        }
    }
    l.push(conf(&OBJETS.replace("\"Serveur\" \"Autre\"", "\"Serveurs\" \"Autre\""), &base(), ""));
    let lues: Vec<Conversion> = l.iter().filter_map(|t| detecter(t).map(|f| Conversion::Seule(convertir(t, f, &Options::default())))).collect();
    assert!(lues.len() > 30);
    let repere = [seule(&bon, &[]), seule(exemples::STORMSHIELD, &[])];
    for x in &lues {
        for y in &repere {
            if let Ok(c) = comparer(x, y, ["", ""]) {
                c.json().ecrire();
            }
        }
        if let Ok(c) = comparer(x, x, ["", ""]) {
            rien(&c);
        }
    }
    let e = comparer(&seule("config firewall policy\nend\n", &[]), &repere[0], ["", ""]).err().unwrap();
    assert!(e.contains("rien de reconnu"), "{e}");
}

/// 5 000 règles de chaque côté, avec une insertion en tête : quelques secondes au plus.
#[test]
fn volume() {
    let t = |plus: bool| {
        let objets: String = (0..5000).map(|i| format!(" edit \"n{i}\"\n  set subnet 10.{}.{}.0 255.255.255.0\n next\n", 20 + i / 250, i % 250)).collect();
        let mut r: Vec<String> = (0..5000).map(|i| regle(i + 2, "lan", if i % 2 == 0 { "dmz" } else { "wan1" }, &format!("n{i}"), &format!("n{}", (i * 7 + 1) % 5000), if i % 3 == 0 { "HTTPS" } else { "SSH" }, i % 5 != 0)).collect();
        if plus {
            r.insert(0, regle(1, "lan", "dmz", "n7", "n9", "RDP", true));
            r.remove(3000);
        }
        conf(&format!("config firewall address\n edit \"all\"\n next\n{objets}end\n"), &r, "")
    };
    let (a, b) = (seule(&t(false), &[]), seule(&t(true), &[]));
    let d = std::time::Instant::now();
    let c = comparer(&a, &b, ["", ""]).unwrap();
    let s = d.elapsed();
    println!("comparaison : {s:?}, {} flux", c.n);
    assert_eq!(vus(&c, "rules").len(), 2, "{:?}", vus(&c, "rules"));
    assert!(c.ouverts.iter().any(|x| x.regle == "1") && c.n > 15_000);
    // Large marge : les essais tournent à plusieurs sur une machine chargée, et sans optimisation.
    assert!(s.as_secs() < 60, "{s:?}");
}

#[test]
fn reponse_json() {
    let mut l = base();
    l.push(regle(4, "wan1", "dmz", "all", "Serveur", "RDP", true));
    let (a, b) = (seule(&avec(&base()), &[]), seule(&avec(&l), &[]));
    let c = comparer(&a, &b, ["vieux.conf", ""]).unwrap();
    let j = J::lire(&c.json().ecrire()).unwrap();
    assert_eq!((j.get("a").get("label").texte(), j.get("b").get("label").texte()), ("vieux.conf", "FortiGate"));
    assert!(matches!(j.get("counts").get("rules").get("added"), J::N(1.0)) && !j.get("same").vrai());
    for k in ["rules", "addr", "svc", "nats", "routes", "ifaces", "tunnels"] {
        assert!(matches!(j.get("counts").get(k).get("moved"), J::N(0.0)), "{k}");
    }
    let x = &j.get("items").liste()[0];
    assert_eq!((x.get("cat").texte(), x.get("change").texte(), x.get("name").texte(), x.get("before").texte()), ("rules", "added", "4 regle 4", ""));
    assert!(x.get("after").texte().starts_with("autorise : tout (wan1) vers Serveur (dmz), RDP"), "{}", x.get("after").texte());
    assert_eq!(j.get("flows").get("opened").liste()[0].get("rule").texte(), "4");
    assert!(j.get("files").liste().iter().any(|f| f.get("diff").texte().contains("\n+")));
    let r = j.get("report");
    assert!(r.get("name").texte() == "comparaison.csv" && r.get("text").texte().contains("\"Accès ouvert\";\"\";\"\";\"Règle 4\""), "{}", r.get("text").texte());
}

fn dossier(n: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sw1tch-compare-{n}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
#[test]
fn ligne_de_commande() {
    let d = dossier("cli");
    let mut l = base();
    l.push(regle(4, "wan1", "dmz", "all", "Serveur", "RDP", true));
    let f = |n: &str, t: &str| { std::fs::write(d.join(n), t).unwrap(); d.join(n).to_string_lossy().to_string() };
    let (a, b, s, x) = (f("a.conf", &avec(&base())), f("b.conf", &avec(&l)), f("s.txt", exemples::STORMSHIELD), f("x.txt", "bonjour"));
    let lancer = |args: &[&str], ou: &str| {
        let o = Command::new(env!("CARGO_BIN_EXE_sw1tch")).arg("comparer").args(args).arg("--sortie").arg(d.join(ou)).output().unwrap();
        (o.status.code().unwrap(), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
    };
    let (c, _, e) = lancer(&[&a, &b], "1");
    assert!(c == 2 && e.contains("accès ouverts") && e.contains("tcp/3389"), "{c} {e}");
    assert!(std::fs::read_to_string(d.join("1/comparaison.csv")).unwrap().contains("Accès ouvert"));
    assert_eq!(lancer(&[&b, &a], "2").0, 0);
    let (c, o, _) = lancer(&[&a, &a], "3");
    assert!(c == 0 && o.contains("Aucun changement"), "{o}");
    assert_eq!(lancer(&[&a, &b, "--vers", "fortigate"], "4").0, 2);
    for (args, dit) in [(vec![a.as_str()], "deux fichiers"), (vec![&a, &s], "la même cible"), (vec![&a, &x], "Nouvelle conf"), (vec![&a, &b, "--vdom", "zzz"], "absent")] {
        let (c, _, e) = lancer(&args, "5");
        assert!(c == 1 && e.contains(dit), "{args:?} : {c} {e}");
    }
    // Un résultat existant n'est pas remplacé sans le demander.
    assert_eq!(lancer(&[&a, &b], "1").0, 1);
    assert!(!d.join("5").exists());
    // La table des interfaces vaut pour les deux confs.
    let t = f("t.csv", "lan;in;;\nwan1;out;;wan\n");
    assert_eq!(lancer(&[&a, &a, "--interfaces", &t], "6").0, 0);
    let _ = std::fs::remove_dir_all(&d);
}

/// /api/comparer, avec les mêmes demandes que les conversions.
#[test]
fn api() {
    use std::io::{Read, Write};
    let l = sw1tch::serveur::ecouter(0).unwrap();
    let p = l.local_addr().unwrap().port();
    std::thread::spawn(|| sw1tch::serveur::servir(l));
    let t = |s: &str| J::T(s.into());
    let demander = |a: J, b: J, meme: bool| {
        let q = J::O(vec![("a", a), ("b", b), ("meme", J::B(meme))]).ecrire();
        let mut c = std::net::TcpStream::connect(("127.0.0.1", p)).unwrap();
        write!(c, "POST /api/comparer HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{q}", q.len()).unwrap();
        let mut s = String::new();
        c.read_to_string(&mut s).unwrap();
        (s.starts_with("HTTP/1.1 200 "), J::lire(s.split("\r\n\r\n").nth(1).unwrap()).unwrap())
    };
    let q = |x: &str| J::O(vec![("text", t(x)), ("dir", t("fgt"))]);
    let mut r = base();
    r.push(regle(4, "wan1", "dmz", "all", "Serveur", "RDP", true));
    for meme in [false, true] {
        let (ok, j) = demander(q(&avec(&base())), q(&avec(&r)), meme);
        assert!(ok && matches!(j.get("code"), J::N(2.0)) && !j.get("flows").get("opened").liste().is_empty(), "{j:?}");
    }
    let (r1, r2) = (base(), base());
    let v = a_vdom(&[("root", &r1), ("sites", &r2)]);
    let (ok, j) = demander(q(&v), q(&v), false);
    assert!(ok && j.get("vdoms").liste().len() == 2 && j.get("same").vrai(), "{j:?}");
    // Un seul VDOM, puis la forme de /api/vdoms.
    let un = J::O(vec![("text", t(&v)), ("vdom", t("sites"))]);
    assert!(demander(un.clone(), un, false).1.get("vdoms").liste().is_empty());
    let tous = J::O(vec![("text", t(&v)), ("vdom", t("sites")), ("edits", J::L(vec![]))]);
    assert_eq!(demander(tous.clone(), tous, false).1.get("vdoms").liste().len(), 2);
    for (a, b) in [(q(""), q(&v)), (q(&avec(&base())), q(exemples::STORMSHIELD)), (J::Nul, J::Nul)] {
        let (ok, j) = demander(a, b, false);
        assert!(!ok && !j.get("erreur").texte().is_empty(), "{j:?}");
    }
}

/* ---------- recherche exacte : rien ne doit manquer ---------- */

/// Règle d'essai, écrite ensuite dans la langue de chaque marque.
#[derive(Clone, Debug, PartialEq)]
struct Essai {
    nom: String,
    de: usize,
    vers: usize,
    src: &'static str,
    dst: &'static str,
    port: u32,
    pass: bool,
    on: bool,
    note: &'static str,
}
/// Réseaux d'essai : nom, première adresse, longueur. « tout » et le port 0 : sans limite.
const LIEUX: &[(&str, [u32; 4], u32)] = &[
    ("postes", [10, 10, 20, 0], 24), ("poste", [10, 10, 20, 9], 32), ("admins", [10, 10, 30, 0], 24), ("srv", [172, 16, 10, 77], 32), ("srv2", [172, 16, 10, 80], 32), ("dmzb", [172, 16, 10, 64], 26),
    ("mal", [198, 51, 100, 0], 24), ("mal1", [198, 51, 100, 7], 32), ("part", [192, 0, 2, 0], 25), ("ext", [8, 8, 8, 8], 32),
];
/// La première des règles sans rapport : les autres se jugent comme elle, aucun essai ne les distingue.
const SANS_RAPPORT: &[(&str, [u32; 4], u32)] = &[("p0", [10, 10, 60, 5], 32), ("h0", [172, 16, 10, 130], 32)];
const PORTS_ESSAI: [u32; 4] = [22, 443, 3389, 8123];
#[derive(Clone, Copy, Debug, PartialEq)]
enum Marque {
    Forti,
    Meme,
    Vdom,
    Sns,
    Pf,
    Palo,
}
fn ip4(a: [u32; 4]) -> u32 {
    a[0] << 24 | a[1] << 16 | a[2] << 8 | a[3]
}
/// Bornes d'un réseau d'essai. « hN » et « pN » : postes et serveurs sans rapport.
fn bornes(n: &str) -> (u32, u32) {
    if n == "tout" {
        return (0, u32::MAX);
    }
    let (_, a, l) = LIEUX.iter().chain(SANS_RAPPORT).find(|x| x.0 == n).unwrap();
    (ip4(*a), ip4(*a) + ((1u64 << (32 - l)) - 1) as u32)
}
/// Interface d'une adresse : 0 internet, 1 réseau interne, 2 serveurs.
fn cote_de(a: u32) -> usize {
    match a >> 8 {
        x if x >> 8 == 10 << 8 | 10 => 1,
        x if x == 172 << 16 | 16 << 8 | 10 => 2,
        _ => 0,
    }
}
/// Une adresse sans route précise peut se trouver derrière n'importe quelle interface citée.
fn cotes(a: u32) -> &'static [usize] {
    match cote_de(a) { 0 => &[0, 1, 2], 1 => &[1], _ => &[2] }
}
/// Juge des essais, sans rien reprendre du moteur : la première règle qui convient décide.
fn passe(l: &[Essai], m: Marque, (s, de): (u32, usize), (d, vers): (u32, usize), port: u32) -> bool {
    l.iter().find(|r| {
        let (a, b) = (bornes(r.src), bornes(r.dst));
        r.on && r.de == de && (m == Marque::Pf || r.vers == vers) && a.0 <= s && s <= a.1 && b.0 <= d && d <= b.1 && (r.port == 0 || r.port == port)
    }).is_some_and(|r| r.pass)
}
/// Un flux refusé avant et autorisé après. Les bornes de chaque réseau suffisent à tout voir.
/// `large` : aussi par les interfaces où le routage ne mène pas.
fn ouvert(a: &[Essai], b: &[Essai], m: Marque, large: bool) -> Option<(u32, u32, u32)> {
    let mut pts: Vec<u32> = LIEUX.iter().chain(SANS_RAPPORT).flat_map(|x| { let (d, f) = bornes(x.0); [d, f, f + 1] }).chain([0, ip4([10, 10, 0, 0]), ip4([10, 11, 0, 0]), ip4([172, 16, 10, 0]), ip4([172, 16, 11, 0])]).collect();
    pts.sort_unstable();
    pts.dedup();
    let pts: Vec<(u32, usize)> = pts.into_iter().flat_map(|a| cotes(a).iter().map(move |c| (a, *c))).filter(|(a, c)| large || *c == cote_de(*a)).collect();
    for &s in &pts {
        for &d in &pts {
            for port in PORTS_ESSAI.into_iter().chain([5000]) {
                if !passe(a, m, s, d, port) && passe(b, m, s, d, port) {
                    return Some((s.0, d.0, port));
                }
            }
        }
    }
    None
}
/// Les règles telles que le juge les voit, celles sans rapport comprises.
fn avec_autres(l: &[Essai], autres: usize) -> Vec<Essai> {
    let mut o = l.to_vec();
    o.extend((autres > 0).then(|| Essai { nom: "n0".into(), de: 1, vers: 2, src: "p0", dst: "h0", port: 443, pass: true, on: true, note: "" }));
    o
}
fn ecrire(m: Marque, l: &[Essai], autres: usize) -> Conversion {
    let pt = |a: [u32; 4]| a.map(|x| x.to_string()).join(".");
    // Règles sans rapport : le juge n'en essaie que la première.
    let objets: Vec<(String, String, u32)> = LIEUX.iter().map(|x| (x.0.to_string(), pt(x.1), x.2)).chain((0..autres).flat_map(|i| [(format!("p{i}"), format!("10.10.{}.5", 60 + i), 32), (format!("h{i}"), format!("172.16.10.{}", 130 + i), 32)])).collect();
    let mut regles: Vec<_> = l.iter().map(|r| (r.nom.clone(), r.de, r.vers, r.src.to_string(), r.dst.to_string(), r.port, r.pass, r.on, r.note)).collect();
    regles.extend((0..autres).map(|i| (format!("n{i}"), 1, 2, format!("p{i}"), format!("h{i}"), 443, true, true, "")));
    let table = |x: [&str; 3]| [("wan1", "203.0.113.2/29", true), ("internal", "10.10.0.1/16", false), ("dmz", "172.16.10.1/24", false)].iter().zip(x).map(|(i, s)| LigneIface { src: s.into(), dst: i.0.into(), ip: i.1.into(), wan: i.2 }).collect::<Vec<_>>();
    match m {
        Marque::Forti | Marque::Meme | Marque::Vdom => {
            let masque = |l: u32| if l == 32 { "255.255.255.255" } else if l == 24 { "255.255.255.0" } else if l == 26 { "255.255.255.192" } else { "255.255.255.128" };
            let o: String = objets.iter().map(|(n, a, l)| format!(" edit \"{n}\"\n  set subnet {a} {}\n next\n", masque(*l))).collect();
            let s: String = PORTS_ESSAI.iter().map(|p| format!(" edit \"t{p}\"\n  set tcp-portrange {p}\n next\n")).collect();
            let nom = |n: &str| if n == "tout" { "all".to_string() } else { n.to_string() };
            let r: String = regles.iter().enumerate().map(|(i, r)| {
                // Un numéro qui suit la règle, pas sa place.
                let id = r.0[1..].parse::<usize>().map_or(i + 1, |n| if r.0.starts_with('n') { 1000 + n } else { n + 1 });
                let svc = if r.5 == 0 { "ALL".to_string() } else { format!("t{}", r.5) };
                let mut t = regle(id, ["wan1", "lan", "dmz"][r.1], ["wan1", "lan", "dmz"][r.2], &nom(&r.3), &nom(&r.4), &svc, r.6);
                if !r.7 { t = t.replace(" next\n", "  set status disable\n next\n") }
                if !r.8.is_empty() { t = t.replace(" next\n", &format!("  set comments \"{}\"\n next\n", r.8)) }
                t
            }).collect();
            let corps = format!("config router static\n edit 1\n  set gateway 203.0.113.1\n  set device \"wan1\"\n next\nend\nconfig firewall address\n{o}end\nconfig firewall service custom\n{s}end\nconfig firewall policy\n{r}end\n");
            let tete = "#config-version=FGT60F-7.4.4-FW-build2662-240514:opmode=0:vdom=0:user=admin\n";
            if m == Marque::Vdom {
                let t = format!("{}config vdom\nedit root\nnext\nedit vide\nnext\nend\nconfig global\n{}end\nconfig vdom\nedit root\n{corps}end\nconfig vdom\nedit vide\nconfig system settings\n set opmode nat\nend\nend\n", tete.replace("vdom=0", "vdom=1"), IFS.replace("  set role", "  set vdom \"root\"\n  set role"));
                let l = vdom::convertir_tous(&t, &Options::default());
                assert_eq!(l.vdoms.len(), 2);
                return Conversion::Lot(l);
            }
            let t = format!("{tete}{IFS}{corps}");
            if m == Marque::Meme { Conversion::Meme(fgt_fgt::convertir(&t, &Options::default()).unwrap()) } else { seule(&t, &[]) }
        }
        Marque::Sns => {
            let o: String = objets.iter().map(|(n, a, l)| if *l == 32 { format!("host,{n},{a},,static,,\n") } else { format!("network,{n},{a},{},{l},,,\n", if *l == 24 { "255.255.255.0" } else if *l == 26 { "255.255.255.192" } else { "255.255.255.128" }) }).collect();
            let s: String = PORTS_ESSAI.iter().map(|p| format!("service,t{p},tcp,{p},,\n")).collect();
            let nom = |n: &str| if n == "tout" { "any".to_string() } else { n.to_string() };
            let r: String = regles.iter().map(|r| format!("filter,{},{},,{},{},{},{},,{},,,,,,,,,{},{}\n", if r.7 { "on" } else { "off" }, if r.6 { "pass" } else { "block" }, nom(&r.3), ["out", "in", "dmz"][r.1], nom(&r.4), ["out", "in", "dmz"][r.2], if r.5 == 0 { "any".into() } else { format!("t{}", r.5) }, r.0, r.8)).collect();
            seule(&format!("{o}{s}#type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,schedule,antivirus,urlfiltering,natsrctarget,natsrcport,natdsttarget,natdstport,rulename,comment\n{r}"), &table(["out", "in", "dmz"]))
        }
        Marque::Pf => {
            let o: String = objets.iter().map(|(n, a, l)| format!("<alias><name>{n}</name><type>network</type><address>{a}/{l}</address></alias>")).collect();
            let nom = |n: &str| if n == "tout" { "<any/>".to_string() } else { format!("<address>{n}</address>") };
            let r: String = regles.iter().map(|r| format!("<rule><type>{}</type><interface>{}</interface><ipprotocol>inet</ipprotocol>{}{}<source>{}</source><destination>{}{}</destination><descr>{} {}</descr></rule>", if r.6 { "pass" } else { "block" }, ["wan", "lan", "opt1"][r.1], if r.5 == 0 { "" } else { "<protocol>tcp</protocol>" }, if r.7 { "" } else { "<disabled/>" }, nom(&r.3), nom(&r.4), if r.5 == 0 { String::new() } else { format!("<port>{}</port>", r.5) }, r.0, r.8)).collect();
            let t = format!("<?xml version=\"1.0\"?><pfsense><version>22.9</version><system><hostname>x</hostname></system><interfaces><wan><enable/><if>em0</if><ipaddr>203.0.113.2</ipaddr><subnet>29</subnet></wan><lan><enable/><if>em1</if><ipaddr>10.10.0.1</ipaddr><subnet>16</subnet></lan><opt1><enable/><descr>DMZ</descr><if>em2</if><ipaddr>172.16.10.1</ipaddr><subnet>24</subnet></opt1></interfaces><aliases>{o}</aliases><filter>{r}</filter></pfsense>");
            seule(&t, &[])
        }
        Marque::Palo => {
            let o: String = objets.iter().map(|(n, a, l)| format!("<entry name=\"{n}\"><ip-netmask>{a}/{l}</ip-netmask></entry>")).collect();
            let s: String = PORTS_ESSAI.iter().map(|p| format!("<entry name=\"t{p}\"><protocol><tcp><port>{p}</port></tcp></protocol></entry>")).collect();
            let nom = |n: &str| if n == "tout" { "any".to_string() } else { n.to_string() };
            let zone = ["untrust", "trust", "dmz"];
            let r: String = regles.iter().map(|r| {
                let m = |c: &str, v: &str| format!("<{c}><member>{v}</member></{c}>");
                format!("<entry name=\"{}\">{}{}{}{}{}{}<action>{}</action>{}{}</entry>", r.0, m("from", zone[r.1]), m("to", zone[r.2]), m("source", &nom(&r.3)), m("destination", &nom(&r.4)), m("application", "any"), m("service", &if r.5 == 0 { "any".into() } else { format!("t{}", r.5) }), if r.6 { "allow" } else { "deny" }, if r.7 { "" } else { "<disabled>yes</disabled>" }, if r.8.is_empty() { String::new() } else { format!("<description>{}</description>", r.8) })
            }).collect();
            let port = |n: usize, ip: &str| format!("<entry name=\"ethernet1/{n}\"><layer3><ip><entry name=\"{ip}\"/></ip></layer3></entry>");
            let z: String = zone.iter().enumerate().map(|(i, n)| format!("<entry name=\"{n}\"><network><layer3><member>ethernet1/{}</member></layer3></network></entry>", i + 1)).collect();
            let t = format!("<config version=\"11.1.0\" urldb=\"paloaltonetworks\"><devices><entry name=\"localhost.localdomain\"><network><interface><ethernet>{}{}{}</ethernet></interface><virtual-router><entry name=\"default\"><interface><member>ethernet1/1</member><member>ethernet1/2</member><member>ethernet1/3</member></interface><routing-table><ip><static-route><entry name=\"defaut\"><nexthop><ip-address>203.0.113.1</ip-address></nexthop><interface>ethernet1/1</interface><destination>0.0.0.0/0</destination></entry></static-route></ip></routing-table></entry></virtual-router></network><vsys><entry name=\"vsys1\"><zone>{z}</zone><address>{o}</address><service>{s}</service><rulebase><security><rules>{r}</rules></security></rulebase></entry></vsys></entry></devices></config>", port(1, "203.0.113.2/29"), port(2, "10.10.0.1/16"), port(3, "172.16.10.1/24"));
            seule(&t, &table(["ethernet1/1", "ethernet1/2", "ethernet1/3"]))
        }
    }
}
/// Tirage reproductible.
struct Hasard(u64);
impl Hasard {
    fn n(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        ((self.0 >> 33) % n as u64) as usize
    }
    fn un<T: Copy>(&mut self, l: &[T]) -> T {
        l[self.n(l.len())]
    }
}
/// Un blocage X vers tout, puis une autorisation tout vers Y, et d'autres règles. Puis un changement.
fn tirer(h: &mut Hasard) -> (Vec<Essai>, Vec<Essai>, &'static str) {
    let r = |k: usize, de, vers, src, dst, port, pass| Essai { nom: format!("r{k}"), de, vers, src, dst, port, pass, on: true, note: "" };
    let port = |h: &mut Hasard| h.un(&[0, 0, 22, 443, 8123]);
    let mut l = vec![
        r(1, 0, 2, h.un(&["mal", "mal1", "part"]), "tout", port(h), false),
        r(2, 0, 2, h.un(&["tout", "tout", "mal"]), h.un(&["srv", "dmzb", "srv2"]), port(h), true),
        r(3, 1, 0, h.un(&["postes", "admins"]), "tout", port(h), h.n(4) > 0),
    ];
    for k in 0..h.n(3) {
        let (de, vers) = h.un(&[(0, 2), (1, 2), (1, 0)]);
        let lieu = |h: &mut Hasard, c: usize| match c { 0 => h.un(&["mal", "mal1", "part", "ext", "tout"]), 1 => h.un(&["postes", "poste", "admins", "tout"]), _ => h.un(&["srv", "srv2", "dmzb", "tout"]) };
        let x = r(4 + k, de, vers, lieu(h, de), lieu(h, vers), port(h), h.n(2) == 0);
        let ou = h.n(l.len() + 1);
        l.insert(ou, x);
    }
    let mut b = l.clone();
    let k = if h.n(3) > 0 { b.iter().position(|x| x.nom == "r1").unwrap() } else { h.n(b.len()) };
    let quoi = match h.n(7) {
        0 => { b.remove(k); "retirée" }
        1 => { b[k].src = h.un(&["mal1", "ext", "poste"]); "source réduite" }
        2 => { b[k].port = h.un(&[22, 3389]); "service réduit" }
        3 => { b[k].on = false; "éteinte" }
        4 => { b[k].dst = h.un(&["srv", "srv2", "ext"]); "destination réduite" }
        5 => { b[k].pass = !b[k].pass; "action inversée" }
        _ => {
            let mut x = b.remove(k);
            x.note = "vu";
            let ou = h.n(b.len() + 1);
            b.insert(ou, x);
            "déplacée et commentée"
        }
    };
    (l, b, quoi)
}
#[test]
fn tirage_cible_aucune_ouverture_manquee() {
    let (mut h, mut ouvertes, mut detours, mut fausses, mut total) = (Hasard(20261), 0, 0, vec![], 0);
    let tours = std::env::var("TIRAGES").ok().and_then(|n| n.parse().ok()).unwrap_or(40);
    for m in [Marque::Forti, Marque::Meme, Marque::Vdom, Marque::Sns, Marque::Pf, Marque::Palo] {
        for autres in [0, 117] {
            for _ in 0..tours {
                let (a, b, quoi) = tirer(&mut h);
                let c = comparer(&ecrire(m, &a, autres), &ecrire(m, &b, autres), ["", ""]).unwrap();
                let (sa, sb) = (avec_autres(&a, autres), avec_autres(&b, autres));
                let vrai = ouvert(&sa, &sb, m, true);
                total += 1;
                if let Some(x) = vrai {
                    ouvertes += 1;
                    detours += usize::from(ouvert(&sa, &sb, m, false).is_none());
                    assert_eq!(c.code(), 2, "{m:?}, {autres} règles de plus, règle {quoi}, flux {x:x?} manqué\n{a:#?}\n{b:#?}");
                    assert!(!c.ouverts.is_empty(), "{m:?} {quoi} : ouverture non montrée, {x:x?}");
                } else if c.code() != 0 {
                    fausses.push((m, autres, quoi, a, b, c.ouverts, c.nouveaux.iter().filter(|p| p.risque).map(|p| p.msg.clone()).collect::<Vec<_>>()));
                }
            }
        }
    }
    println!("{total} couples, {ouvertes} ouvertures dont {detours} hors du routage, 0 manquée, {} fausse(s) alerte(s)", fausses.len());
    assert!(ouvertes > total / 5, "tirage trop pauvre : {ouvertes} ouvertures sur {total}");
    assert!(fausses.is_empty(), "{} fausses alertes : {:#?}", fausses.len(), fausses.first());
}

/* ---------- critères que les flux d'essai ne jugent pas ---------- */

fn meme(t: &str) -> Conversion {
    Conversion::Meme(fgt_fgt::convertir(t, &Options::default()).unwrap())
}
const PLUS: &str = "config firewall schedule recurring
 edit \"nuit\"
  set day monday
  set start 02:00
  set end 03:00
 next
end
config firewall address6
 edit \"srv6\"
  set ip6 2001:db8::10/128
 next
end
config user group
 edit \"admins\"
  set member \"alice\"
 next
end
";
/// Une politique qui autorise internet vers le serveur, avec ses réglages.
fn publie(src: &str, plus: &str) -> String {
    publie_avec(src, plus, "")
}
fn publie_avec(src: &str, plus: &str, reste: &str) -> String {
    let o = OBJETS.replacen("config firewall address\n", "config firewall address\n edit \"FR\"\n  set type geography\n  set country \"FR\"\n next\n edit \"BE\"\n  set type geography\n  set country \"BE\"\n next\n", 1);
    let r = regle(1, "wan1", "dmz", src, "Serveur", "WEB", true).replace(" next\n", &format!("{plus} next\n"));
    let r = if plus.contains("schedule") { r.replace("  set schedule \"always\"\n", "") } else { r };
    conf(&o, &[r], &format!("{PLUS}{reste}"))
}
/// Code de la comparaison dans un sens puis dans l'autre, de FortiGate vers FortiGate.
fn codes(a: &str, b: &str) -> [i32; 2] {
    let (x, y) = (meme(a), meme(b));
    [comparer(&x, &y, ["", ""]).unwrap().code(), comparer(&y, &x, ["", ""]).unwrap().code()].map(|c| c as i32)
}
#[test]
fn critere_retire_signale() {
    let libre = publie("all", "");
    for (src, plus, nom) in [
        ("FR", "", "source"), ("all", "  set schedule \"nuit\"\n", "horaire nuit"), ("all", "  set internet-service-src enable\n  set internet-service-src-name \"Google-Web\"\n", "internet-service-src"),
        ("all", "  set ztna-status enable\n  set ztna-ems-tag \"Conforme\"\n", "ztna-ems-tag Conforme"), ("all", "  set utm-status enable\n  set ips-sensor \"strict\"\n", "ips-sensor strict"), ("all", "  set groups \"admins\"\n", ""),
    ] {
        let avec = publie(src, plus);
        let (x, y) = (meme(&avec), meme(&libre));
        let c = comparer(&x, &y, ["", ""]).unwrap();
        assert_eq!(c.code(), 2, "{src} {plus} : {:#?}", c.elements);
        assert_eq!(c.elements.len(), 1, "{src} {plus} : {:#?}", c.elements);
        assert!(c.nouveaux.iter().any(|p| p.risque && p.msg.contains("accès peut-être ouvert") && p.msg.contains(nom)) || !c.ouverts.is_empty(), "{:#?}", c.nouveaux);
        // Un critère ajouté resserre : le changement se voit, sans risque.
        let c = comparer(&y, &x, ["", ""]).unwrap();
        assert_eq!((c.code(), c.elements.len()), (0, 1), "{src} {plus} : {:#?}\n{:#?}", c.nouveaux, c.ouverts);
        rien(&comparer(&x, &x, ["", ""]).unwrap());
    }
}
#[test]
fn critere_change_ou_redefini() {
    assert_eq!(codes(&publie("FR", ""), &publie("BE", "")), [2, 2]);
    // Un pays de moins : plus strict.
    assert_eq!(codes(&publie("FR\" \"BE", ""), &publie("FR", "")), [0, 2]);
    // L'horaire garde son nom, pas ses heures.
    let nuit = publie("all", "  set schedule \"nuit\"\n");
    assert_eq!(codes(&nuit, &nuit.replace("set end 03:00", "set end 23:00")), [2, 2]);
    // Renommé partout : rien ne change.
    assert_eq!(codes(&nuit, &nuit.replace("\"nuit\"", "\"nocturne\"")), [0, 0]);
    // Sur une règle éteinte, ou qui bloque avec un profil : sans effet.
    let eteinte = |t: String| t.replace("  set action accept\n", "  set action accept\n  set status disable\n");
    assert_eq!(codes(&eteinte(nuit.clone()), &eteinte(publie("all", ""))), [0, 0]);
    // Un blocage de nuit qui devient permanent ferme ; l'inverse ouvre.
    let bloque = |plus: &str| {
        let r = regle(1, "wan1", "dmz", "all", "Serveur", "WEB", false).replace("  set schedule \"always\"\n", plus);
        conf(OBJETS, &[r, regle(2, "wan1", "dmz", "all", "Serveur", "WEB", true)], PLUS)
    };
    assert_eq!(codes(&bloque("  set schedule \"nuit\"\n"), &bloque("  set schedule \"always\"\n")), [0, 2]);
}
#[test]
fn section_qui_filtre_non_jugee() {
    let local = |a: &str| format!("config firewall local-in-policy\n edit 1\n  set intf \"wan1\"\n  set srcaddr \"{a}\"\n  set dstaddr \"all\"\n  set service \"ALL\"\n  set schedule \"always\"\n next\nend\n");
    let six = |d: &str| format!("  set srcaddr6 \"all\"\n  set dstaddr6 \"{d}\"\n");
    let c = comparer(&meme(&publie_avec("all", "", &local("all"))), &meme(&publie_avec("all", "", &local("Postes"))), ["", ""]).unwrap();
    assert_eq!(c.code(), 2);
    assert!(c.nouveaux.iter().any(|p| p.risque && p.lieu == "Section « firewall local-in-policy »" && p.msg.contains("n'a pas été jugée")), "{:#?}", c.nouveaux);
    assert_eq!(codes(&publie_avec("all", "", &local("all")), &publie("all", "")), [2, 2]);
    assert_eq!(codes(&publie("all", &six("srv6")), &publie("all", &six("all"))), [2, 2]);
    // L'objet cité change, pas la section.
    assert_eq!(codes(&publie_avec("all", "", &local("Postes")), &publie_avec("all", "", &local("Postes")).replace("10.10.20.0", "10.10.21.0")), [2, 2]);
    // Ce qui ne filtre pas, et un commentaire : rien.
    for (a, b) in [("config system global\n set hostname \"a\"\nend\n", "config system global\n set hostname \"b\"\nend\n"), ("config system ntp\n set ntpsync enable\nend\n", "config system ntp\n set ntpsync disable\nend\n")] {
        assert_eq!(codes(&publie_avec("all", "", a), &publie_avec("all", "", b)), [0, 0]);
    }
    assert_eq!(codes(&publie_avec("all", "", &local("all")), &publie_avec("all", "", &local("all").replace("  set intf", "  set comments \"vu\"\n  set intf"))), [0, 0]);
}
#[test]
fn second_acces_internet() {
    // Le routage ne mène au réseau visé que par wan1 ; la règle éteinte passe par wan2.
    for adresse in ["  set ip 198.18.0.2 255.255.255.248\n", "  set mode dhcp\n"] {
        let t = |on: &str| {
            let r = regle(1, "wan2", "dmz", "Postes", "Serveur", "WEB", true).replace("\"Postes\"", "\"Part\"").replace(" next\n", on);
            let o = OBJETS.replacen("config firewall address\n", "config firewall address\n edit \"Part\"\n  set subnet 192.0.2.0 255.255.255.128\n next\n", 1);
            conf(&o, &[r], "config router static\n edit 1\n  set gateway 203.0.113.1\n  set device \"wan1\"\n next\nend\n").replacen("config system interface\n", &format!("config system interface\n edit \"wan2\"\n{adresse}  set role wan\n next\n"), 1)
        };
        let (a, b) = (t("  set status disable\n next\n"), t(" next\n"));
        let c = cmp(&a, &b);
        assert!(c.code() == 2 && c.ouverts.len() == 1, "{adresse} {:#?}", c.ouverts);
        assert_eq!(codes(&a, &b), [2, 0], "{adresse}");
    }
}
#[test]
fn sans_effet_aucune_alerte() {
    let mut l = base();
    l.push(regle(4, "wan1", "dmz", "all", "Serveur", "RDP", true));
    let t = avec(&l);
    // Réordre de règles disjointes.
    let mut m = l.clone();
    m.swap(0, 3);
    let c = cmp(&t, &avec(&m));
    assert!(c.ouverts.is_empty() && c.fermes.is_empty() && c.code() == 0);
    // Objet renommé, commentaire posé.
    for (x, y) in [("\"Serveur\"", "\"Srv\""), ("  set action accept\n", "  set action accept\n  set comments \"vu\"\n")] {
        let c = cmp(&t, &t.replace(x, y));
        assert!(c.ouverts.is_empty() && c.fermes.is_empty() && c.code() == 0, "{x} {:#?}", c.ouverts);
        assert_eq!(codes(&t, &t.replace(x, y)), [0, 0]);
    }
}

#[test]
fn serveur_publie_parmi_beaucoup() {
    // 150 serveurs publiés : une seule redirection mène ailleurs, aucune politique ne change.
    let t = |vers: &str| {
        let v: String = (0..150).map(|i| format!(" edit \"V{i}\"\n  set extip 198.18.1.{i}\n  set extintf \"any\"\n  set mappedip \"{}\"\n next\n", if i == 97 { vers.to_string() } else { format!("172.16.10.{}", i + 30) })).collect();
        let r: Vec<String> = (0..150).map(|i| regle(i + 1, "wan1", "dmz", "all", &format!("V{i}"), "WEB", true)).collect();
        conf(OBJETS, &r, &format!("config firewall vip\n{v}end\n"))
    };
    let (a, b) = (t("172.16.10.127"), t("172.16.10.250"));
    assert_eq!(cmp(&a, &b).code(), 2);
    assert_eq!(codes(&a, &b), [2, 2]);
    assert_eq!(codes(&a, &a), [0, 0]);
}
#[test]
fn blocage_par_nom_dns_retire() {
    let o = OBJETS.replacen("config firewall address\n", "config firewall address\n edit \"Site\"\n  set type fqdn\n  set fqdn \"exemple.test\"\n next\n", 1);
    let r = [regle(1, "lan", "wan1", "all", "Site", "ALL", false), regle(2, "lan", "wan1", "Postes", "all", "WEB", true)];
    let (a, b) = (conf(&o, &r, ""), conf(&o, &r[1..], ""));
    assert_eq!(codes(&a, &b), [2, 0]);
    let c = comparer(&seule(&a, &[]), &seule(&b, &[]), ["", ""]).unwrap();
    assert_eq!(c.code(), 2);
}
#[test]
fn critere_non_convertible_remplace_par_any() {
    // Les deux conversions ont « any » à la place du pays ou de l'horaire : le critère perdu se dit quand même.
    for (src, plus) in [("FR", ""), ("all", "  set schedule \"nuit\"\n")] {
        let (a, b) = (seule(&publie(src, plus), &[]), seule(&publie("all", ""), &[]));
        let c = comparer(&a, &b, ["", ""]).unwrap();
        assert!(c.code() == 2 && c.nouveaux.iter().any(|p| p.risque && p.msg.contains("peut-être ouvert")), "{src} {plus} {:#?}", c.nouveaux);
        // Dans l'autre sens, seul l'objet mal converti est un risque : aucun accès ne s'ouvre.
        let c = comparer(&b, &a, ["", ""]).unwrap();
        assert!(c.ouverts.is_empty() && !c.nouveaux.iter().any(|p| p.msg.contains("peut-être ouvert")), "{src} {plus} {:#?}", c.nouveaux);
    }
}

/* ---------- définitions que les lecteurs ne convertissent pas ---------- */

/// Chaque cas : nom, conf, ce qui change, ce qui le remplace. Redéfini : code 2 dans les deux sens. Identique : 0.
fn redefinis(quoi: &str, l: &[LigneIface], cas: &[(&str, String, &str, &str)]) {
    let juge = |x: &Conversion, y: &Conversion| comparer(x, y, ["", ""]).unwrap();
    let mut rates = vec![];
    for (nom, t, de, vers) in cas {
        assert!(t.contains(de), "{quoi}, {nom} : « {de} » absent");
        let (a, b) = (seule(t, l), seule(&t.replace(de, vers), l));
        rien(&juge(&a, &a));
        for (sens, c) in [("aller", juge(&a, &b)), ("retour", juge(&b, &a))] {
            let dit = c.nouveaux.iter().any(|p| p.risque && p.msg.contains("accès peut-être ouvert"));
            let texte = format!("{:?} {:?} {:?} {}", c.nouveaux, c.elements, c.notes, c.json().ecrire());
            assert!(!texte.contains("JETON"), "{quoi}, {nom} : valeur sensible montrée");
            if c.code() != 2 || !(dit || !c.ouverts.is_empty()) || c.elements.is_empty() {
                rates.push(format!("{nom} ({sens}) : code {}, {} changement(s), {:?}", c.code(), c.elements.len(), c.nouveaux));
            }
        }
    }
    assert!(rates.is_empty(), "{quoi} :\n{}", rates.join("\n"));
}
#[test]
fn definitions_fortigate() {
    let adresse = |def: &str| publie("FR", "").replace("  set type geography\n  set country \"FR\"\n", def);
    let horaire = |def: &str| publie_avec("all", "  set schedule \"H\"\n", def);
    let groupe = publie("G2", "").replace("config firewall addrgrp\n", "config firewall addrgrp\n edit \"G1\"\n  set member \"Postes\" \"FR\"\n next\n edit \"G2\"\n  set member \"G1\" \"Autre\"\n next\n");
    let isdb = "config firewall internet-service-custom\n edit \"Perso\"\n  config entry\n   edit 1\n    set protocol 6\n    set dst \"Postes\"\n   next\n  end\n next\nend\n";
    let vip = "config firewall vip\n edit \"Ferme\"\n  set type server-load-balance\n  set extip 198.18.1.9\n  set extintf \"any\"\n  config realservers\n   edit 1\n    set ip 172.16.10.30\n   next\n  end\n next\nend\n";
    let recurrent = " edit \"J\"\n  set day monday\n  set start 08:00\n  set end 18:00\n next\n";
    redefinis("FortiGate", &[], &[
        ("pays", publie("FR", ""), "set country \"FR\"", "set country \"US\""),
        ("pays dans deux groupes imbriqués", groupe, "set country \"FR\"", "set country \"US\""),
        ("adresse dynamique", adresse("  set type dynamic\n  set sub-type sdn\n  set filter \"Tag=web\"\n"), "Tag=web", "Tag=tout"),
        ("adresse MAC", adresse("  set type mac\n  set macaddr 00:00:5e:00:53:01\n"), "53:01", "53:02"),
        ("nom DNS générique", adresse("  set type fqdn\n  set fqdn \"*.exemple.test\"\n"), "*.exemple.test", "*.test"),
        ("groupe avec exclusions", publie("G", "").replace("config firewall addrgrp\n", "config firewall addrgrp\n edit \"G\"\n  set member \"Postes\"\n  set exclude enable\n  set exclude-member \"Autre\"\n next\n"), "set exclude-member \"Autre\"", "set exclude-member \"Serveur\""),
        ("liste externe", publie_avec("Flux", "", "config system external-resource\n edit \"Flux\"\n  set type address\n  set resource \"https://exemple.test/a?cle=JETON\"\n next\nend\n"), "test/a?", "test/b?"),
        ("horaire récurrent", horaire(&format!("config firewall schedule recurring\n{}end\n", recurrent.replace("\"J\"", "\"H\""))), "18:00", "23:00"),
        ("horaire ponctuel", horaire("config firewall schedule onetime\n edit \"H\"\n  set start 08:00 2027/01/01\n  set end 18:00 2027/01/02\n next\nend\n"), "2027/01/02", "2029/01/02"),
        ("groupe d'horaires", horaire(&format!("config firewall schedule recurring\n{recurrent}end\nconfig firewall schedule group\n edit \"H\"\n  set member \"J\"\n next\nend\n")), "18:00", "23:00"),
        ("Internet Service personnalisé", publie_avec("all", "  set internet-service-src enable\n  set internet-service-src-custom \"Perso\"\n", isdb), "set protocol 6", "set protocol 17"),
        ("profil IPS", publie_avec("all", "  set utm-status enable\n  set ips-sensor \"fort\"\n", "config ips sensor\n edit \"fort\"\n  config entries\n   edit 1\n    set action block\n   next\n  end\n next\nend\n"), "set action block", "set action pass"),
        ("service limité à une destination", publie("all", "").replace("  set tcp-portrange 443\n", "  set tcp-portrange 443\n  set iprange 172.16.10.10\n"), "set iprange 172.16.10.10", "set iprange 172.16.10.20"),
        ("VIP de répartition", publie_avec("all", "", vip).replace("set dstaddr \"Serveur\"", "set dstaddr \"Ferme\""), "172.16.10.30", "172.16.10.40"),
    ]);
    // Le blocage d'un pays redéfini ouvre l'ancien pays.
    let t = publie("FR", "").replace("  set action accept\n", "");
    let r = regle(2, "wan1", "dmz", "all", "Serveur", "WEB", true);
    let t = format!("{}{r}end\n", t.trim_end().strip_suffix("end").unwrap());
    redefinis("FortiGate, blocage", &[], &[("pays", t, "set country \"FR\"", "set country \"US\"")]);
}
#[test]
fn definitions_stormshield() {
    let regle = |plus: &str| format!("CONFIG OBJECT HOST NEW name=srv ip=172.16.10.10\nCONFIG FILTER RULE INSERT index=1 type=filter state=on action=pass srctarget=any srcif=out dsttarget=srv dstif=dmz dstport=https {plus}\n");
    let conf = |objets: &str, plus: &str| format!("{objets}{}", regle(plus));
    let l = &[LigneIface { src: "out".into(), dst: "wan1".into(), ip: "203.0.113.2/29".into(), wan: true }, LigneIface { src: "dmz".into(), dst: "dmz".into(), ip: "172.16.10.1/24".into(), wan: false }];
    redefinis("Stormshield", l, &[
        ("horaire en CSV", conf("time,bureau,08:00,18:00,lundi,\n", "schedule=bureau"), "18:00", "23:00"),
        ("horaire en commandes", conf("CONFIG OBJECT TIME NEW name=bureau\nCONFIG OBJECT TIME EVENT ADD name=bureau time=\"08:00-18:00\"\n", "schedule=bureau"), "18:00", "23:00"),
        ("groupe de pays", conf("CONFIG OBJECT GEOGROUP NEW name=zone\nCONFIG OBJECT GEOGROUP ADDTO group=zone node=fr\n", "srcgeo=zone"), "node=fr", "node=us"),
        ("pays", conf("", "srcgeo=fr"), "srcgeo=fr", "srcgeo=us"),
        ("groupe de réputation", conf("CONFIG OBJECT IPREPGROUP NEW name=rep\nCONFIG OBJECT IPREPGROUP ADDTO group=rep node=spam\n", "srciprep=rep"), "node=spam", "node=tor"),
        ("profil de filtrage", conf("", "urlfiltering=strict"), "urlfiltering=strict", "urlfiltering=libre"),
    ]);
}
/// Un objet IPv6 change : risque dès qu'une règle peut laisser passer ou bloquer ce trafic, simple remarque sinon.
#[test]
fn objet_ipv6_redefini_stormshield() {
    let conf = |action: &str, dst: &str, ip: &str| format!("CONFIG OBJECT HOST NEW name=srv ip=172.16.10.10\nCONFIG OBJECT HOST NEW name=srv6 ipv6=2001:db8:1::9\nCONFIG OBJECT HOST NEW name=six ipv6={ip}\nCONFIG FILTER RULE INSERT index=1 type=filter state=on action={action} srctarget=six srcif=out dsttarget={dst} dstif=dmz dstport=https\n");
    let juge = |a: &str, b: &str| comparer(&seule(a, &[]), &seule(b, &[]), ["", ""]).unwrap();
    for (action, dst) in [("pass", "any"), ("pass", "srv6"), ("block", "any"), ("block", "srv6")] {
        let (a, b) = (conf(action, dst, "2001:db8::1"), conf(action, dst, "2001:db8::2"));
        rien(&juge(&a, &a));
        for c in [juge(&a, &b), juge(&b, &a)] {
            assert!(c.code() == 2 && c.nouveaux.iter().any(|p| p.risque && p.lieu == "IPv6"), "{action} {dst} {:#?}", c.nouveaux);
        }
    }
    // Source IPv6, destination IPv4 : aucun paquet ne correspond. L'objet changé est dit, sans risque annoncé.
    let (a, b) = (conf("pass", "srv", "2001:db8::1"), conf("pass", "srv", "2001:db8::2"));
    let c = juge(&a, &b);
    assert!(c.code() == 0 && c.ouverts.is_empty() && c.nouveaux.iter().any(|p| p.msg.contains("Objets ou services IPv6 différents")), "{:#?}", c.nouveaux);
    assert!(convertir(&a, detecter(&a).unwrap(), &Options::default()).rapport().contains("elles ne visent aucun trafic"));
    // La même règle prend une destination IPv6 : elle se met à ouvrir, et c'est un risque.
    assert_eq!(juge(&a, &conf("pass", "srv6", "2001:db8::1")).code(), 2);
}
#[test]
fn definitions_pfsense_et_opnsense() {
    let ifs = "<interfaces><wan><enable/><if>em0</if><ipaddr>203.0.113.2</ipaddr><subnet>29</subnet></wan><opt1><enable/><descr>DMZ</descr><if>em2</if><ipaddr>172.16.10.1</ipaddr><subnet>24</subnet></opt1></interfaces>";
    let pf = |alias: &str, src: &str, plus: &str| format!("<?xml version=\"1.0\"?><pfsense><version>22.9</version><system><hostname>x</hostname></system>{ifs}<aliases>{alias}</aliases><filter><rule><type>pass</type><interface>wan</interface><ipprotocol>inet</ipprotocol><protocol>tcp</protocol>{src}<destination><address>172.16.10.77</address><port>443</port></destination>{plus}</rule></filter></pfsense>");
    let opn = |alias: &str, src: &str| format!("<?xml version=\"1.0\"?><opnsense><system><hostname>x</hostname></system>{ifs}<OPNsense><Firewall><Alias><aliases>{alias}</aliases></Alias><Filter><rules><rule><enabled>1</enabled><sequence>1</sequence><action>pass</action><quick>1</quick><interface>wan</interface><direction>in</direction><ipprotocol>inet</ipprotocol><protocol>TCP</protocol>{src}<destination_net>172.16.10.77</destination_net><destination_port>443</destination_port></rule></rules></Filter></Firewall></OPNsense></opnsense>");
    let liste = "<alias><name>L</name><type>urltable</type><url>https://exemple.test/a?cle=JETON</url><address>https://exemple.test/a?cle=JETON</address></alias>";
    let horaire = "<schedules><schedule><name>H</name><descr>bureau</descr><timerange><position>1,2</position><hour>8:00-18:00</hour></timerange></schedule></schedules>";
    let deux = "<source_not>1</source_not><source_net>203.0.113.40,198.51.100.0/24</source_net>";
    let ldeux = "<alias><name>G</name><type>network</type><address>10.0.0.0/8 L</address></alias>";
    let src = |n: &str| format!("<source><address>{n}</address></source>");
    let geo = "<alias><enabled>1</enabled><name>Pays</name><type>geoip</type><content>FR</content></alias>";
    redefinis("pfSense", &[], &[
        ("liste téléchargée", pf(liste, &src("L"), ""), "test/a?", "test/b?"),
        ("liste dans un alias", pf(&format!("{liste}{ldeux}"), &src("G"), ""), "test/a?", "test/b?"),
        ("horaire", pf("", "<source><any/></source>", "<sched>H</sched>").replace("<filter>", &format!("{horaire}<filter>")), "18:00", "23:00"),
        ("limite de connexions", pf("", "<source><any/></source>", "<max-src-conn>10</max-src-conn>"), "conn>10<", "conn>9000<"),
        ("liste de ports", pf("<alias><name>P</name><type>urltable_ports</type><url>https://exemple.test/p1</url></alias>", "<source><any/></source>", "").replace("<port>443<", "<port>P<"), "test/p1", "test/p2"),
    ]);
    let opn = |alias: &str, src: &str| opn(alias, src).replace("<enable/>", "<enable>1</enable>");
    redefinis("OPNsense", &[], &[
        ("pays", opn(geo, "<source_net>Pays</source_net>"), ">FR<", ">US<"),
        ("adresse MAC", opn(&geo.replace("geoip", "mac").replace("FR", "00:00:5e:00:53:01"), "<source_net>Pays</source_net>"), "53:01", "53:02"),
        ("exclusion de plusieurs réseaux", opn("", deux), "203.0.113.40", "203.0.113.41"),
    ]);
}
#[test]
fn definitions_palo_alto() {
    let conf = |objets: &str, src: &str, plus: &str| {
        let port = |n: usize, ip: &str| format!("<entry name=\"ethernet1/{n}\"><layer3><ip><entry name=\"{ip}\"/></ip></layer3></entry>");
        let zone = |n: usize, z: &str| format!("<entry name=\"{z}\"><network><layer3><member>ethernet1/{n}</member></layer3></network></entry>");
        let m = |c: &str, v: &str| if plus.contains(&format!("<{c}>")) { String::new() } else { format!("<{c}><member>{v}</member></{c}>") };
        format!("<config version=\"11.1.0\" urldb=\"paloaltonetworks\"><devices><entry name=\"localhost.localdomain\"><network><interface><ethernet>{}{}</ethernet></interface></network><vsys><entry name=\"vsys1\"><zone>{}{}</zone><service><entry name=\"web\"><protocol><tcp><port>443</port></tcp></protocol></entry></service>{objets}<rulebase><security><rules><entry name=\"r\">{}{}{}{}{}{}<action>allow</action>{plus}</entry></rules></security></rulebase></entry></vsys></entry></devices></config>",
            port(1, "203.0.113.2/29"), port(2, "172.16.10.1/24"), zone(1, "untrust"), zone(2, "dmz"), m("from", "untrust"), m("to", "dmz"), m("source", src), m("destination", "172.16.10.77"), m("application", "any"), m("service", "web"))
    };
    let membre = |c: &str, v: &str| format!("<{c}><member>{v}</member></{c}>");
    let adresse = |v: &str| format!("<address><entry name=\"A\">{v}</entry></address>");
    let appli = "<application><entry name=\"maison\"><default><port><member>tcp/8443</member></port></default></entry></application>";
    let hip = "<profiles><hip-objects><entry name=\"sain\"><host-info><criteria><os>11</os></criteria></host-info></entry></hip-objects><hip-profiles><entry name=\"conforme\"><match>\"sain\"</match></entry></hip-profiles></profiles>";
    let profils = "<profile-group><entry name=\"tous\"><virus><member>av</member></virus></entry></profile-group><profiles><virus><entry name=\"av\"><decoder><entry name=\"http\"><action>reset-both</action></entry></decoder></entry></virus></profiles>";
    let table = [("ethernet1/1", "wan1", "203.0.113.2/29", true), ("ethernet1/2", "dmz", "172.16.10.1/24", false)].map(|x| LigneIface { src: x.0.into(), dst: x.1.into(), ip: x.2.into(), wan: x.3 });
    redefinis("Palo Alto", &table, &[
        ("horaire", conf("<schedule><entry name=\"H\"><schedule-type><recurring><daily><member>08:00-18:00</member></daily></recurring></schedule-type></entry></schedule>", "any", "<schedule>H</schedule>"), "18:00", "23:00"),
        ("liste externe", conf("<external-list><entry name=\"L\"><type><ip><url>https://exemple.test/a?cle=JETON</url></ip></type></entry></external-list>", "L", ""), "test/a?", "test/b?"),
        ("liste externe dans un groupe", conf("<external-list><entry name=\"L\"><type><ip><url>https://exemple.test/a</url></ip></type></entry></external-list><address-group><entry name=\"G\"><static><member>L</member></static></entry></address-group>", "G", ""), "test/a<", "test/b<"),
        ("masque générique", conf(&adresse("<ip-wildcard>10.0.0.1/0.0.255.0</ip-wildcard>"), "A", ""), "0.0.255.0", "0.255.255.0"),
        ("groupe dynamique", conf("<address-group><entry name=\"G\"><dynamic><filter>'web'</filter></dynamic></entry></address-group>", "G", ""), "'web'", "'tout'"),
        ("étiquette d'un groupe dynamique", conf(&format!("{}<address-group><entry name=\"G\"><dynamic><filter>'web'</filter></dynamic></entry></address-group>", adresse("<ip-netmask>198.51.100.7</ip-netmask><tag><member>web</member></tag>")), "G", ""), "<tag><member>web<", "<tag><member>autre<"),
        ("région", conf("<region><entry name=\"Zone\"><address><member>198.51.100.0/24</member></address></entry></region>", "Zone", ""), "198.51.100.0", "192.0.2.0"),
        ("application personnalisée", conf(appli, "any", &membre("application", "maison")), "tcp/8443", "tcp/22"),
        ("filtre d'applications dans un groupe", conf("<application-filter><entry name=\"F\"><risk><member>1</member></risk></entry></application-filter><application-group><entry name=\"AG\"><members><member>F</member></members></entry></application-group>", "any", &membre("application", "AG")), "<risk><member>1<", "<risk><member>5<"),
        ("catégorie d'URL", conf("<profiles><custom-url-category><entry name=\"C\"><list><member>exemple.test/</member></list></entry></custom-url-category></profiles>", "any", &membre("category", "C")), "exemple.test/", "autre.test/"),
        ("état du poste", conf(hip, "any", &membre("source-hip", "conforme")), "<os>11<", "<os>7<"),
        ("profil de sécurité", conf(profils, "any", "<profile-setting><group><member>tous</member></group></profile-setting>"), "reset-both", "allow"),
    ]);
}
#[test]
fn definition_sans_effet() {
    // Commentaire d'un objet non converti, et objet redéfini que seule une règle éteinte cite.
    let t = publie("FR", "").replace("  set country \"FR\"\n", "  set country \"FR\"\n  set comment \"un\"\n");
    let code = |a: &str, b: &str| comparer(&seule(a, &[]), &seule(b, &[]), ["", ""]).unwrap().code();
    assert_eq!(code(&t, &t.replace("\"un\"", "\"deux\"")), 0);
    let e = t.replace("  set action accept\n", "  set action accept\n  set status disable\n");
    assert_eq!(code(&e, &e.replace("country \"FR\"", "country \"US\"")), 0);
    // Un pays défini mais cité nulle part.
    assert_eq!(code(&t, &t.replace("country \"BE\"", "country \"US\"")), 0);
    // Horaire renommé, mêmes heures.
    let h = publie("all", "  set schedule \"nuit\"\n");
    let c = comparer(&seule(&h, &[]), &seule(&h.replace("\"nuit\"", "\"nocturne\""), &[]), ["", ""]).unwrap();
    assert!(!c.nouveaux.iter().any(|p| p.msg.contains("peut-être ouvert")), "{:#?}", c.nouveaux);
}

/* ---------- état du réseau, redirections, comptes ---------- */

const DEFAUT: &str = "config router static\n edit 1\n  set gateway 203.0.113.1\n  set device \"wan1\"\n next\nend\n";
/// Chaque cas : nom, conf fermée, conf ouverte. Ouvrir donne le code 2, fermer le code 0, et deux fois la même conf ne dit rien.
fn ouvre(cas: &[(&str, String, String)]) {
    let mut rates = vec![];
    for (nom, a, b) in cas {
        assert_ne!(a, b, "{nom} : rien ne change");
        for (quoi, f) in [("vers Stormshield", (|t: &str| seule(t, &[])) as fn(&str) -> Conversion), ("vers FortiGate", meme)] {
            let (x, y) = (f(a), f(b));
            rien(&comparer(&x, &x, ["", ""]).unwrap());
            let (c, d) = (comparer(&x, &y, ["", ""]).unwrap(), comparer(&y, &x, ["", ""]).unwrap());
            if (c.code(), d.code()) != (2, 0) {
                rates.push(format!("{nom}, {} : {} puis {}\n  aller {:?} {:?}\n  retour {:?} {:?}", quoi, c.code(), d.code(), c.ouverts, c.risques().collect::<Vec<_>>(), d.ouverts, d.risques().collect::<Vec<_>>()));
            }
        }
    }
    assert!(rates.is_empty(), "{}", rates.join("\n"));
}
const VIP: &str = "config firewall vip\n edit \"V\"\n  set extip 203.0.113.4\n  set extintf \"any\"\n  set mappedip \"172.16.10.10\"\n next\nend\n";
const VIP_PORT: &str = "config firewall vip\n edit \"V\"\n  set extip 203.0.113.4\n  set extintf \"any\"\n  set portforward enable\n  set mappedip \"172.16.10.10\"\n  set extport 8443\n  set mappedport 443\n next\nend\n";
fn vers_vip() -> String {
    regle(9, "wan1", "dmz", "all", "V", "ALL", true)
}
fn blocage(vers: &str, dst: &str, svc: &str, match_vip: &str) -> String {
    regle(1, "wan1", vers, "Postes", dst, svc, false).replace("Postes", "Serveur").replacen("\"Serveur\"", "\"Mechant\"", 1).replace(" next", &format!("{match_vip} next"))
}
fn mechant() -> String {
    OBJETS.replacen("config firewall address\n", "config firewall address\n edit \"Mechant\"\n  set subnet 198.51.100.0 255.255.255.0\n next\n", 1)
}
#[test]
fn blocage_devant_une_redirection() {
    let t = |vip: &str, l: &[String]| conf(&mechant(), l, &format!("{DEFAUT}{vip}"));
    let oui = "  set match-vip enable\n";
    let non = "  set match-vip disable\n";
    let mut cas = vec![];
    for (nom, vip) in [("VIP entière", VIP), ("VIP de port", VIP_PORT)] {
        for vers in ["dmz", "any"] {
            cas.push((nom, t(vip, &[vers_vip()]), t(vip, &[blocage(vers, "all", "ALL", oui), vers_vip()])));
            cas.push((nom, t(vip, &[blocage(vers, "all", "ALL", non), vers_vip()]), t(vip, &[blocage(vers, "all", "ALL", oui), vers_vip()])));
        }
        // Le blocage se compare au port interne.
        cas.push((nom, t(vip, &[vers_vip()]), t(vip, &[blocage("dmz", "all", "WEB", oui), vers_vip()])));
        // Défaut de la version : 7.4.4 bloque aussi les redirections.
        cas.push((nom, t(vip, &[vers_vip()]), t(vip, &[blocage("dmz", "all", "ALL", ""), vers_vip()])));
    }
    ouvre(&cas.into_iter().map(|(n, ouverte, fermee)| (n, fermee, ouverte)).collect::<Vec<_>>());
    // Ce blocage ne touche pas la VIP : autre sortie, autre port interne, ou match-vip éteint.
    for (vip, b) in [(VIP, blocage("lan", "all", "ALL", oui)), (VIP_PORT, blocage("dmz", "all", "RDP", oui)), (VIP, blocage("dmz", "all", "ALL", non)), (VIP, blocage("any", "all", "ALL", non))] {
        assert_eq!(codes(&t(vip, &[b.clone(), vers_vip()]), &t(vip, &[vers_vip()])), [0, 0], "{b}");
        // Et il n'empêche pas une redirection neuve d'ouvrir un accès à cette source.
        let pour_lui = vers_vip().replace("\"all\"", "\"Mechant\"");
        ouvre(&[("redirection derrière un blocage qui ne la vise pas", t(vip, std::slice::from_ref(&b)), t(vip, &[b.clone(), pour_lui]))]);
    }
    // Version inconnue : rien ne dit si ce blocage vise la VIP. Le doute est signalé.
    let sans = |t: String| t.lines().skip(1).map(|l| format!("{l}\n")).collect::<String>();
    let (a, b) = (sans(t(VIP, &[blocage("dmz", "all", "ALL", ""), vers_vip()])), sans(t(VIP, &[vers_vip()])));
    let c = comparer(&seule(&a, &[]), &seule(&b, &[]), ["", ""]).unwrap();
    assert!(c.code() == 2 && c.nouveaux.iter().any(|p| p.risque && p.msg.contains("match-vip")), "{:#?}", c.nouveaux);
}
#[test]
fn comptes_et_groupes() {
    let t = |comptes: &str, groupe: &str, qui: &str| {
        let r = regle(1, "wan1", "dmz", "all", "Serveur", "WEB", true).replace(" next", &format!("  set {qui}\n next"));
        conf(OBJETS, &[r], &format!("{DEFAUT}config user ldap\n edit \"Annuaire\"\n  set server \"10.10.0.9\"\n  set password ENC JETON\n next\nend\nconfig user local\n edit \"alice\"\n  set type password\n  set passwd ENC JETON\n next\n edit \"bob\"\n  set type ldap\n  set ldap-server \"Annuaire\"\n{comptes} next\nend\nconfig user group\n edit \"g\"\n{groupe} next\nend\n"))
    };
    let filtre = |l: &[&str]| format!("  set member \"Annuaire\"\n  config match\n{}  end\n", l.iter().enumerate().map(|(i, g)| format!("   edit {}\n    set server-name \"Annuaire\"\n    set group-name \"CN={g}\"\n   next\n", i + 1)).collect::<String>());
    let (un, deux, eteint) = ("  set member \"alice\"\n", "  set member \"alice\" \"bob\"\n", "  set status disable\n");
    let jeton = "  set two-factor fortitoken\n  set fortitoken \"FTKMOB0000000000\"\n";
    let mdp = |etat: &str| t("", deux, "groups \"g\"").replace("  set type password\n", &format!("  set type password\n{etat}"));
    ouvre(&[
        ("compte ajouté au groupe", t("", un, "groups \"g\""), t("", deux, "groups \"g\"")),
        ("compte du groupe rallumé", t(eteint, deux, "groups \"g\""), t("", deux, "groups \"g\"")),
        ("compte à mot de passe rallumé", mdp(eteint), mdp("")),
        ("compte rallumé, conf exportée sans mot de passe", mdp(eteint).replace("  set passwd ENC JETON\n", ""), mdp("").replace("  set passwd ENC JETON\n", "")),
        ("compte à jeton rallumé", mdp(&format!("{eteint}{jeton}")), mdp(jeton)),
        ("compte cité rallumé", t(eteint, un, "users \"bob\""), t("", un, "users \"bob\"")),
        ("groupe d'annuaire ajouté", t("", &filtre(&["A"]), "groups \"g\""), t("", &filtre(&["A", "B"]), "groups \"g\"")),
    ]);
    let (x, y) = (t("", &filtre(&["A"]), "groups \"g\""), t("", "  set member \"Annuaire\"\n", "groups \"g\""));
    assert_eq!(codes(&x, &y)[0], 2);
    // Un compte éteint ajouté n'admet personne ; un mot de passe changé non plus, et il ne se montre jamais.
    let (x, y) = (seule(&t(eteint, un, "groups \"g\""), &[]), seule(&t(eteint, deux, "groups \"g\""), &[]));
    assert_eq!(comparer(&x, &y, ["", ""]).unwrap().code(), 0);
    let (a, b) = (t("", un, "groups \"g\""), t("", deux, "groups \"g\"").replace("JETON", "JETON2"));
    assert_eq!(codes(&a, &a.replace("JETON", "JETON2")), [0, 0]);
    for f in [|t: &str| seule(t, &[]), meme] {
        let c = comparer(&f(&a), &f(&b), ["", ""]).unwrap();
        assert!(!c.json().ecrire().contains("JETON") && !c.rapport().contains("JETON"));
        assert!(!c.notes.iter().any(|n| n.contains(", utilisateurs et annuaires") || n.contains("seulement : utilisateurs")), "{:?}", c.notes);
    }
}
#[test]
fn routes_et_interfaces_eteintes() {
    let objets = OBJETS.replacen("config firewall address\n", "config firewall address\n edit \"Loin\"\n  set subnet 10.50.0.0 255.255.0.0\n next\n", 1);
    let t = |routes: &str, l: &[String]| conf(&objets, l, &format!("config router static\n{routes}end\n"));
    let defaut = " edit 1\n  set gateway 203.0.113.1\n  set device \"wan1\"\n next\n";
    let route = |plus: &str| format!("{defaut} edit 2\n  set dst 10.50.0.0 255.255.0.0\n{plus} next\n");
    let par_dmz = "  set gateway 172.16.10.9\n  set device \"dmz\"\n";
    let loin = |de: &str, vers: &str| vec![regle(1, de, vers, "all", "Loin", "WEB", true)];
    let depuis = vec![regle(1, "dmz", "wan1", "Loin", "all", "WEB", true)];
    let mut cas = vec![];
    for l in [loin("wan1", "dmz"), loin("lan", "any")] {
        cas.push(("route de rejet remplacée", t(&route("  set blackhole enable\n"), &l), t(&route(par_dmz), &l)));
    }
    cas.push(("route rallumée", t(&route(&format!("{par_dmz}  set status disable\n")), &loin("wan1", "dmz")), t(&route(par_dmz), &loin("wan1", "dmz"))));
    cas.push(("route rallumée, sans route par défaut", t(&route(&format!("{par_dmz}  set status disable\n")).replace(defaut, ""), &loin("lan", "any")), t(&route(par_dmz).replace(defaut, ""), &loin("lan", "any"))));
    cas.push(("route rallumée, en source", t(&route(&format!("{par_dmz}  set status disable\n")), &depuis), t(&route(par_dmz), &depuis)));
    // Interface éteinte, puis rallumée.
    let eteinte = |t: &str, i: &str| t.replace(&format!(" edit \"{i}\"\n  set ip"), &format!(" edit \"{i}\"\n  set status down\n  set ip"));
    let port = |de: &str, vers: &str, dst: &str| t(defaut, &[regle(1, de, vers, "all", dst, "WEB", true)]);
    for (nom, x, i) in [
        ("interface de sortie", port("wan1", "dmz", "Serveur"), "dmz"), ("interface de sortie, règle vers any", port("lan", "any", "Serveur"), "dmz"), ("interface d'entrée", port("dmz", "wan1", "all"), "dmz"),
        ("accès Internet", port("lan", "wan1", "all"), "wan1"), ("réseau derrière une interface éteinte", t(&route(par_dmz), &loin("wan1", "dmz")), "dmz"),
        ("serveur publié derrière une interface éteinte", conf(OBJETS, &[vers_vip()], &format!("{DEFAUT}{VIP}")), "dmz"),
    ] {
        cas.push((nom, eteinte(&x, i), x));
    }
    // VLAN, et parent d'un VLAN.
    let vlan = |plus: &str| port("lan", "v20", "Loin").replace("config firewall address\n", "config system interface\n edit \"v20\"\n  set vdom \"root\"\n  set ip 10.50.0.1 255.255.0.0\n  set interface \"lan2\"\n  set vlanid 20\n next\n edit \"lan2\"\n  set ip 10.60.0.1 255.255.255.0\n next\nend\nconfig firewall address\n").replace(plus, &format!("{plus}  set status down\n"));
    cas.push(("VLAN rallumé", vlan(" edit \"v20\"\n"), vlan("rien")));
    cas.push(("parent du VLAN rallumé", vlan(" edit \"lan2\"\n"), vlan("rien")));
    // Tunnel IPsec, qui mène au réseau « Loin ».
    let tunnel = |etat: &str| t(" edit 1\n  set gateway 203.0.113.1\n  set device \"wan1\"\n next\n edit 2\n  set dst 10.50.0.0 255.255.0.0\n  set device \"tun1\"\n next\n", &loin("dmz", "tun1")).replace("config firewall address\n", &format!("config system interface\n edit \"tun1\"\n  set vdom \"root\"\n  set type tunnel\n{etat}  set interface \"wan1\"\n next\nend\nconfig vpn ipsec phase1-interface\n edit \"tun1\"\n  set interface \"wan1\"\n  set remote-gw 198.51.100.9\n  set psksecret ENC JETON\n next\nend\nconfig vpn ipsec phase2-interface\n edit \"p2\"\n  set phase1name \"tun1\"\n  set src-subnet 172.16.10.0 255.255.255.0\n  set dst-subnet 10.50.0.0 255.255.0.0\n next\nend\nconfig firewall address\n"));
    cas.push(("tunnel rallumé", tunnel("  set status down\n"), tunnel("")));
    // Adresse secondaire : le réseau devient joignable par cette interface.
    let b = t(defaut, &loin("wan1", "dmz")).replace("  set ip 172.16.10.1 255.255.255.0\n", "  set ip 172.16.10.1 255.255.255.0\n  set secondary-IP enable\n  config secondaryip\n   edit 1\n    set ip 10.50.0.1 255.255.0.0\n   next\n  end\n");
    cas.push(("adresse secondaire", t(defaut, &loin("wan1", "dmz")), b));
    // Membre ajouté à une zone, et trafic permis entre membres.
    let zone = |membres: &str, entre: &str| t(defaut, &[regle(1, "wan1", "Z", "all", "Serveur", "WEB", true)]).replace("config firewall address\n", &format!("config system zone\n edit \"Z\"\n{entre}  set interface {membres}\n next\nend\nconfig firewall address\n"));
    cas.push(("membre ajouté à une zone", zone("\"lan\"", ""), zone("\"lan\" \"dmz\"", "")));
    cas.push(("trafic entre membres d'une zone", zone("\"lan\" \"dmz\"", "  set intrazone deny\n"), zone("\"lan\" \"dmz\"", "  set intrazone allow\n")));
    // Redirection éteinte.
    let publiee = |plus: &str| conf(OBJETS, &[vers_vip()], &format!("{DEFAUT}{}", VIP.replace("  set extip", &format!("{plus}  set extip"))));
    cas.push(("VIP rallumée", publiee("  set status disable\n"), publiee("")));
    ouvre(&cas);
    // Éteinte des deux côtés, l'interface ne cache pas une règle neuve.
    let x = eteinte(&port("wan1", "dmz", "Serveur"), "dmz");
    assert_eq!(codes(&x.replace("  set action accept\n", ""), &x), [2, 0]);
    // Une route de rejet en secours, à une distance plus grande, ne bloque rien.
    let secours = |plus: &str| t(&format!("{}{plus}", route(par_dmz)), &loin("wan1", "dmz"));
    assert_eq!(codes(&secours(" edit 3\n  set dst 10.50.0.0 255.255.0.0\n  set blackhole enable\n  set distance 254\n next\n"), &secours("")), [0, 0]);
}
#[test]
fn nat_central() {
    let t = |vip: &str| conf(OBJETS, &[regle(1, "wan1", "dmz", "all", "Serveurs", "WEB", true)], &format!("{DEFAUT}config system settings\n set central-nat enable\nend\n{vip}"));
    let risque = |a: &str, b: &str| for f in [|t: &str| seule(t, &[]), meme] {
        let c = comparer(&f(a), &f(b), ["", ""]).unwrap();
        assert!(c.code() == 2 && c.risques().any(|p| p.msg.contains("central-nat")), "{:#?}", c.nouveaux);
    };
    let (a, b) = (t(VIP), t(&VIP.replace("172.16.10.10", "172.16.10.20")));
    risque(&a, &b);
    risque(&b, &a);
    risque(&t(""), &a);
    // Une VIP retirée, éteinte ou renommée n'ouvre rien.
    assert_eq!(codes(&a, &t("")), [0, 2]);
    assert_eq!(codes(&a, &t(&VIP.replace("  set extip", "  set status disable\n  set extip"))), [0, 2]);
    assert_eq!(codes(&a, &t(&VIP.replace("\"V\"", "\"W\"").replace("  set extip", "  set comment \"vu\"\n  set extip"))), [0, 0]);
}
#[test]
fn renommage_et_doublon_sans_alerte() {
    let t = publie("FR", "");
    assert_eq!(codes(&t, &t.replace("\"FR\"", "\"France\"").replace("country \"France\"", "country \"FR\"")), [0, 0]);
    // Une règle à nom DNS en double.
    let objets = OBJETS.replacen("config firewall address\n", "config firewall address\n edit \"Nom\"\n  set type fqdn\n  set fqdn \"maj.exemple.test\"\n next\n", 1);
    let l = [regle(1, "lan", "wan1", "Postes", "Nom", "WEB", true), regle(2, "lan", "wan1", "Postes", "all", "ALL", false)];
    let double = [l[0].clone(), l[0].replace("edit 1", "edit 3"), l[1].clone()];
    let (a, b) = (conf(&objets, &l, DEFAUT), conf(&objets, &double, DEFAUT));
    assert_eq!((codes(&a, &b), codes(&b, &a)), ([0, 0], [0, 0]));
}

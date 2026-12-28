//! Conf FortiGate à plusieurs VDOM : un Stormshield par VDOM, sans rien mélanger.

use std::path::{Path, PathBuf};
use std::process::Command;
use sw1tch::modele::{Point, RISQUE};
use sw1tch::vdom::{completer_tous, convertir_avec, convertir_tous, dossiers, Lot, Propre};
use sw1tch::{completer, convertir, LigneIface, Options, Resultat};

/// Corps d'un VDOM : mêmes noms d'objets partout, valeurs propres à chacun (`n`).
fn corps(n: usize, lan: &str, wan: &str, plus: &str) -> String {
    format!(
        r#"config system settings
    set gui-dns-database enable
end
config firewall address
    edit "Serveur"
        set subnet 192.0.2.{n} 255.255.255.255
    next
    edit "Propre_{n}"
        set subnet 203.0.113.{n} 255.255.255.255
    next
end
config firewall addrgrp
    edit "Groupe"
        set member "Serveur" "Propre_{n}"
    next
end
config firewall service custom
    edit "Appli"
        set tcp-portrange 80{n}
    next
end
config user local
    edit "compte{n}"
        set type password
    next
end
config user group
    edit "Equipe"
        set member "compte{n}"
    next
end
config firewall policy
    edit 1
        set name "sortie-{n}"
        set srcintf "{lan}"
        set dstintf "{wan}"
        set action accept
        set srcaddr "Groupe"
        set dstaddr "all"
        set schedule "always"
        set service "Appli"
        set nat enable
    next
    edit 2
        set name "refus-{n}"
        set srcintf "{lan}"
        set dstintf "{wan}"
        set srcaddr "Serveur"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
    next
end
{plus}"#
    )
}
fn itf(n: &str, vdom: &str, reste: &str) -> String {
    format!("    edit \"{n}\"\n{}{}    next\n", if vdom.is_empty() { String::new() } else { format!("        set vdom \"{vdom}\"\n") }, reste.split(';').filter(|x| !x.is_empty()).map(|x| format!("        set {x}\n")).collect::<String>())
}
/// `edit root / next…`, puis « config global », puis un bloc par VDOM : l'ordre d'une sauvegarde.
fn assembler(global: &str, l: &[(&str, String)]) -> String {
    let mut t = "#config-version=FG100F-7.6.4-FW-build3596-250820:opmode=0:vdom=1:user=admin\nconfig vdom\n".to_string();
    l.iter().for_each(|(n, _)| t += &format!("edit {n}\nnext\n"));
    t += &format!("end\n\nconfig global\nconfig system global\n    set hostname \"exemple\"\nend\n{global}end\n");
    for (n, c) in l.iter().filter(|x| !x.1.is_empty()) {
        t += &format!("\nconfig vdom\nedit {n}\n{c}end\n");
    }
    t
}
fn ports() -> String {
    [
        itf("port1", "root", "ip 198.51.100.1 255.255.255.0;type physical;role wan"),
        itf("port2", "root", "ip 10.0.0.1 255.255.255.0;type physical;role lan"),
        itf("port3", "clientA", "ip 10.0.0.1 255.255.255.0;type physical;role lan"),
        itf("vlanA", "clientA", "ip 198.51.100.65 255.255.255.192;role wan;interface \"port1\";vlanid 20"),
        itf("port4", "clientB", "ip 10.0.0.1 255.255.255.0;type physical;role lan"),
        itf("lien0", "root", "ip 10.255.0.1 255.255.255.252;type vdom-link"),
        itf("lien1", "clientB", "ip 10.255.0.2 255.255.255.252;type vdom-link"),
        itf("port5", "vieux", "ip 10.9.0.1 255.255.255.0;type physical;role lan"),
        itf("port6", "vieux", "ip 10.8.0.1 255.255.255.0;type physical;role wan"),
        itf("port7", "vide", "ip 10.7.0.1 255.255.255.0;type physical"),
    ]
    .concat()
}
fn conf() -> String {
    let route = |gw: &str, dev: &str| format!("config router static\n    edit 1\n        set gateway {gw}\n        set device \"{dev}\"\n    next\nend\n");
    assembler(&format!("config system interface\n{}end\nconfig system vdom-link\n    edit \"lien\"\n    next\nend\n", ports()), &[
        ("root", corps(1, "port2", "port1", &(route("198.51.100.2", "port1") + "config system zone\n    edit \"zone_root\"\n        set interface \"port2\"\n    next\nend\n"))),
        ("clientA", corps(2, "port3", "vlanA", &route("198.51.100.66", "vlanA"))),
        ("clientB", corps(3, "port4", "lien1", &route("10.255.0.1", "lien1"))),
        ("vieux", corps(4, "port5", "port6", "").replace("config system settings\n", "config system settings\n    set status disable\n")),
        ("vide", String::new()),
    ])
}
fn lot(t: &str) -> Lot {
    convertir_tous(t, &Options::default())
}
fn de<'a>(l: &'a Lot, n: &str) -> &'a Resultat {
    &l.vdoms.iter().find(|u| u.nom == n).unwrap().r
}
fn textes(r: &Resultat) -> String {
    r.fichiers.iter().map(|f| f.texte.as_str()).collect()
}
fn dit(l: &[Point], lieu: &str, mots: &[&str]) {
    assert!(l.iter().any(|p| p.lieu == lieu && mots.iter().all(|m| p.msg.contains(m))), "{lieu} {mots:?} absent de {l:#?}");
}

/* ---------- étanchéité ---------- */

#[test]
fn un_equipement_par_vdom() {
    let l = lot(&conf());
    assert_eq!(l.vdoms.iter().map(|u| (u.nom.as_str(), u.dossier.as_str())).collect::<Vec<_>>(), [("root", "root"), ("clientA", "clientA"), ("clientB", "clientB"), ("vieux", "vieux")]);
    let propres: [(&str, usize, &[&str]); 4] = [("root", 1, &["port1", "port2", "lien0", "zone_root"]), ("clientA", 2, &["port3", "vlanA"]), ("clientB", 3, &["port4", "lien1"]), ("vieux", 4, &["port5", "port6"])];
    for (nom, n, ifs) in propres {
        let r = de(&l, nom);
        let t = textes(r);
        for x in [format!("192.0.2.{n}"), format!("203.0.113.{n}"), format!("80{n}"), format!("compte{n}"), format!("sortie-{n}")] {
            assert!(t.contains(&x), "{nom} : {x} perdu\n{t}");
        }
        assert_eq!((r.stats.rules, r.ir.rules.len()), (2, 2), "{nom}");
        for (autre, k, leurs) in propres.iter().filter(|x| x.0 != nom) {
            // Fichiers et modèle : rien d'un autre VDOM. Le port porteur du VLAN est le seul nom cité ailleurs.
            for x in [format!("192.0.2.{k}\n"), format!("ip=192.0.2.{k} "), format!("Propre_{k}"), format!("203.0.113.{k} "), format!("compte{k}"), format!("sortie-{k}"), format!("refus-{k}")] {
                assert!(!t.contains(&x), "{x} de {autre} passe dans {nom}\n{t}");
            }
            for i in leurs.iter().filter(|i| !(nom == "clientA" && **i == "port1")) {
                assert!(!r.ir.ifaces.has(i) && !t.contains(i), "{i} de {autre} passe dans {nom}");
            }
        }
        for i in ifs.iter().filter(|i| **i != "zone_root") {
            assert!(r.ir.ifaces.has(i), "{nom} : {i} perdu");
        }
        assert_eq!(r.ir.ifaces.len(), if nom == "clientA" { 3 } else { ifs.iter().filter(|i| **i != "zone_root").count() }, "{nom}");
        assert_eq!(r.elargis(), 0, "{nom}");
    }
    assert_eq!(de(&l, "clientB").ir.routes.len(), 1);
    assert!(de(&l, "vieux").ir.routes.is_empty());
}

/// Chaque VDOM donne exactement ce que donne `--vdom`, aux points sur l'équipement près.
#[test]
fn comme_un_vdom_seul() {
    let t = conf();
    let l = lot(&t);
    for u in &l.vdoms {
        let seul = convertir(&t, true, &Options { vdom: u.nom.clone(), ..Default::default() });
        assert_eq!(u.r.fichiers.iter().map(|f| (f.nom, &f.texte)).collect::<Vec<_>>(), seul.fichiers.iter().map(|f| (f.nom, &f.texte)).collect::<Vec<_>>());
        let neufs: Vec<String> = l.points.iter().map(|p| p.msg.clone()).collect();
        let msgs = |r: &Resultat| r.ir.issues.iter().filter(|p| p.lieu != "VDOM" && !neufs.contains(&p.msg)).map(|p| (p.sev, p.lieu.clone(), p.msg.clone())).collect::<Vec<_>>();
        assert_eq!(msgs(&u.r), msgs(&seul), "{}", u.nom);
        assert_eq!(format!("{:?} {:?}", u.r.trace, u.r.stats), format!("{:?} {:?}", seul.trace, seul.stats));
        assert_eq!(u.r.ecarts(), seul.ecarts());
        assert!(!u.r.rapport().contains("Seul le VDOM"));
        // Un VDOM demandé : simple information. Aucun choix fait : à voir absolument.
        dit(&seul.ir.issues, "VDOM", &["Seul le VDOM", &u.nom]);
        assert!(seul.ir.issues.iter().any(|p| p.lieu == "VDOM" && p.sev == "info"));
    }
    let r = convertir(&t, true, &Options::default());
    assert!(r.ir.issues.iter().any(|p| p.lieu == "VDOM" && p.sev == "manual" && p.msg.contains("le premier de la conf")));
}

#[test]
fn moins_de_deux_vdoms() {
    assert!(lot(include_str!("../exemples/fortigate.txt")).vdoms.is_empty());
    let l = lot(&assembler("", &[("root", corps(1, "port2", "port1", "")), ("vide", String::new())]));
    assert!(l.vdoms.is_empty() && l.points.is_empty());
}

/* ---------- entre VDOM ---------- */

#[test]
fn lien_entre_vdoms() {
    let l = lot(&conf());
    let mots = ["lien0", "VDOM root, 10.255.0.1/30", "lien1", "VDOM clientB, 10.255.0.2/30", "câble ou un VLAN", "ces deux adresses", "à la main sur ce port"];
    for p in [&l.points, &de(&l, "root").ir.issues, &de(&l, "clientB").ir.issues] {
        dit(p, "Lien entre VDOM lien", &mots);
        assert_eq!(p.iter().filter(|x| x.lieu.starts_with("Lien entre")).count(), 1);
    }
    assert!(!de(&l, "clientA").rapport().contains("Lien entre VDOM"));
    // Règle et route par ce lien : une fois le port choisi, elles le suivent.
    let ifaces = vec![LigneIface { src: "lien1".into(), dst: "dmz2".into(), ip: "10.255.0.2/30".into(), wan: true }];
    let l = convertir_tous(&conf(), &Options { ifaces, ..Default::default() });
    let t = textes(de(&l, "clientB"));
    assert!(t.lines().any(|x| x.contains("RULE INSERT") && x.contains("dmz2") && x.contains("sortie-3")), "{t}");
    assert!(t.contains("DEFAULTROUTE SET type=ipv4 name=GW_10_255_0_1") && !t.contains("lien1"), "{t}");
}

#[test]
fn lien_materiel_et_vlan() {
    let i = |l: &[String]| format!("config system interface\n{}end\n", l.concat());
    let deux = |g: &str| lot(&assembler(g, &[("root", corps(1, "port2", "port1", "")), ("Marketing", corps(2, "m", "Marketing-link", "")), ("Engineering", corps(3, "e", "Engineering-link", ""))]));
    // Exemple de la documentation : les deux bouts sont dans root, les VLAN dans les VDOM.
    let l = deux(&i(&[
        itf("npu0_vlink0", "root", "type physical"), itf("npu0_vlink1", "root", "type physical"),
        itf("Marketing-link", "Marketing", "ip 192.0.2.12/24;interface \"npu0_vlink0\";vlanid 100"),
        itf("Engineering-link", "Engineering", "ip 192.0.2.22/24;interface \"npu0_vlink1\";vlanid 100"),
    ]));
    dit(&l.points, "Lien entre VDOM Marketing-link et Engineering-link", &["192.0.2.12/24", "192.0.2.22/24"]);
    assert_eq!(l.points.len(), 1, "{:#?}", l.points);
    // Un bout dans chaque VDOM, sans adresse d'un côté, et une route sans passerelle.
    let t = assembler(&i(&[itf("npu0_vlink0", "root", "ip 192.0.2.1 255.255.255.252"), itf("npu0_vlink1", "Marketing", "type physical")]), &[
        ("root", corps(1, "port2", "port1", "")), ("Marketing", corps(2, "m", "npu0_vlink1", "config router static\n edit 1\n set device \"npu0_vlink1\"\n next\nend\n")),
    ]);
    dit(&lot(&t).points, "Lien entre VDOM npu0_vlink", &["sans adresse", "deux adresses d'un même réseau", "Dans Marketing, 1 route(s) sans passerelle", "leur donner 192.0.2.1."]);
    // Lien dont l'autre bout manque, et paire restée dans un seul VDOM.
    let l = deux(&i(&[itf("x0", "root", "type vdom-link"), itf("npu0_vlink0", "root", "type physical"), itf("npu0_vlink1", "root", "type physical")]));
    dit(&l.points, "Lien entre VDOM x0", &["autre bout est absent"]);
    assert_eq!(l.points.len(), 1, "{:#?}", l.points);
}

#[test]
fn port_porteur_d_un_autre_vdom() {
    let l = lot(&conf());
    for p in [&l.points, &de(&l, "root").ir.issues, &de(&l, "clientA").ir.issues] {
        dit(p, "Port partagé port1", &["appartient au VDOM root", "vlanA (VDOM clientA)", "son propre port"]);
    }
    assert!(!de(&l, "clientB").rapport().contains("port1"));
    // Le VLAN se crée sur le port choisi ; l'adresse de port1 reste à root.
    let ligne = |s: &str, d: &str| (LigneIface { src: s.into(), dst: d.into(), ..Default::default() }, None);
    let lignes = [ligne("port1", "out"), ligne("port3", "in"), ligne("port2", "in"), ligne("inconnue", "dmz1")];
    let l = convertir_tous(&conf(), &Options { ifaces: completer_tous(&conf(), &lignes), ..Default::default() });
    let a = de(&l, "clientA");
    let ifs = &a.fichiers.iter().find(|f| f.id == "ifs").unwrap().texte;
    assert!(ifs.contains("198.51.100.65") && ifs.contains("ethernet0") && !ifs.contains("198.51.100.1 "), "{ifs}");
    assert!(a.ir.ifaces.get("port1").unwrap().ip.is_none() && !a.ir.ifaces.get("port1").unwrap().wan && !a.ir.ifaces.has("port2"));
    let root = de(&l, "root").ir.ifaces.get("port1").unwrap();
    assert!(root.ip.is_some() && root.wan && root.to == "out");
    dit(&l.points, "Tableau des interfaces", &["Dans aucun VDOM", "inconnue"]);
    assert!(l.vdoms.iter().all(|u| !u.r.ir.ifaces.has("inconnue") && u.r.ports_fautifs() == 0));
}

#[test]
fn agregat_et_vlan_porteurs() {
    let g = format!("config system interface\n{}end\n", [
        itf("agg1", "root", "type aggregate;member \"port8\" \"port9\";status down"), itf("vx", "A", "interface \"agg1\";vlanid 30;ip 192.0.2.1 255.255.255.0"),
        itf("ext", "root", "interface \"port1\";vlanid 100"), itf("inner", "A", "interface \"ext\";vlanid 7;ip 198.51.100.1 255.255.255.0"),
        itf("port5", "root", "type physical"), itf("vy", "A", "interface \"port5\";vlanid 31;ip 203.0.113.1 255.255.255.0"),
    ].concat());
    let l = lot(&assembler(&g, &[("root", corps(1, "a", "b", "")), ("A", corps(2, "vx", "inner", ""))]));
    dit(&l.points, "Port partagé agg1", &["agrégat (port8, port9)", "éteint", "vx (VDOM A)", "Seul ce VDOM"]);
    dit(&l.points, "Port partagé ext", &["étiquette externe 100", "inner (VDOM A)"]);
    assert!(l.points.iter().any(|p| p.lieu == "Port partagé port5" && p.sev == "verify"));
}

#[test]
fn commutateur_d_un_autre_vdom() {
    let g = format!("config system interface\n{}end\nconfig system switch-interface\n edit \"sw\"\n set vdom \"root\"\n set member \"port8\" \"port9\"\n next\nend\n", itf("sw", "root", "type switch;ip 192.0.2.1 255.255.255.0"));
    let l = lot(&assembler(&g, &[("root", corps(1, "sw", "b", "")), ("A", corps(2, "c", "d", ""))]));
    assert!(de(&l, "root").rapport().contains("port8") && !de(&l, "A").rapport().contains("port8"));
}

/* ---------- réglages d'un VDOM ---------- */

#[test]
fn vdom_desactive() {
    let l = lot(&conf());
    let r = de(&l, "vieux");
    assert!(r.risques().any(|p| p.msg.starts_with(RISQUE) && p.msg.contains("désactivé") && p.msg.contains("Ne pas importer")));
    dit(&l.points, "VDOM vieux", &["désactivé"]);
    // Une règle n'est jamais désactivée par la conversion.
    assert!(r.ir.rules.iter().all(|x| x.on));
    assert!(["root", "clientA", "clientB"].iter().all(|n| !de(&l, n).rapport().contains("désactivé dans la conf lue (status")));
}

#[test]
fn autres_reglages() {
    let avec = |x: &str| corps(1, "a", "b", "").replace("    set gui-dns-database enable\n", x);
    let secu = "config firewall security-policy\n edit 1\n set action accept\n next\n edit 2\n next\nend\n";
    let g = "config system vdom-exception\n edit 1\n set object log.syslogd.setting\n next\nend\nconfig webfilter profile\n edit \"g-default\"\n next\nend\n";
    let hors = itf("libre", "", "ip 192.0.2.1 255.255.255.0") + &itf("perdue", "ailleurs", "ip 192.0.2.9 255.255.255.0") + &itf("ssl.t", "", "type tunnel");
    let l = lot(&assembler(&format!("{g}config system interface\n{hors}end\n"), &[
        ("t", avec("    set opmode transparent\n    set manageip 192.0.2.5 255.255.255.0\n")),
        ("n", avec("    set ngfw-mode policy-based\n") + secu),
        ("adm", avec("    set vdom-type admin\n")),
        ("lan", avec("    set vdom-type lan-extension\n")),
        ("g", corps(1, "a", "b", "").replace("        set nat enable\n", "        set utm-status enable\n        set webfilter-profile \"g-default\"\n")),
    ]));
    dit(&l.points, "VDOM t", &["transparent", "pont"]);
    dit(&l.points, "VDOM n", &[RISQUE, "2 politique(s) de sécurité", "refus compris"]);
    dit(&l.points, "VDOM adm", &["aucun trafic"]);
    dit(&l.points, "VDOM lan", &["lan-extension"]);
    dit(&l.points, "VDOM g", &["g-default", "chaque équipement"]);
    dit(&l.points, "Exceptions (vdom-exception)", &["log.syslogd.setting"]);
    dit(&l.points, "Interfaces sans VDOM", &["libre", "un seul équipement"]);
    dit(&l.points, "VDOM ailleurs", &["perdue", "absent"]);
    assert!(!l.points.iter().any(|p| p.msg.contains("ssl.t")));
    assert_eq!((de(&l, "t").risques().count(), de(&l, "n").risques().count()), (0, 1));
    // Une section oubliée hors des blocs n'est pas perdue en silence.
    let l = lot(&(conf() + "config firewall address\n edit \"dehors\"\n next\nend\n"));
    dit(&l.points, "Fichier", &["firewall address", "non lues"]);
}

/// L'alerte suit le VDOM partout : converti seul, ou reconverti avec ses propres interfaces.
#[test]
fn alertes_jamais_perdues() {
    let seul = convertir(&conf(), true, &Options { vdom: "vieux".into(), ..Default::default() });
    assert!(seul.risques().any(|p| p.msg.contains("désactivé")));
    let ifaces = vec![LigneIface { src: "port5".into(), dst: "in".into(), ip: "10.9.0.9/24".into(), wan: false }];
    let l = convertir_avec(&conf(), &Options::default(), vec![Propre { nom: "vieux".into(), ifaces, cible: None }]);
    let r = de(&l, "vieux");
    assert!(r.risques().any(|p| p.msg.contains("désactivé")) && textes(r).contains("10.9.0.9") && !r.rapport().contains("Seul le VDOM"));
    assert_eq!(textes(de(&l, "root")), textes(de(&lot(&conf()), "root")));
    // Conf sans VDOM : le mode de fonctionnement est dit aussi.
    let secu = "config firewall security-policy\n edit 1\n set action accept\n next\nend\n";
    let plat = |x: &str| convertir(&(corps(1, "a", "b", "").replace("    set gui-dns-database enable\n", x) + secu), true, &Options::default());
    let r = plat("    set ngfw-mode policy-based\n");
    dit(&r.ir.issues, "Mode de fonctionnement", &[RISQUE, "1 politique(s) de sécurité"]);
    dit(&plat("    set opmode transparent\n").ir.issues, "Mode de fonctionnement", &["transparent"]);
    assert!(!plat("").rapport().contains("Mode de fonctionnement"));
}

/// Un « end » oublié ne verse pas les règles d'un VDOM dans un autre, et reste signalé.
#[test]
fn end_manquant_sans_melange() {
    let t = conf();
    let fin = t.find("\nconfig vdom\nedit clientB\n").unwrap();
    let abime = format!("{}{}", t[..fin].strip_suffix("end\n").unwrap(), &t[fin..]);
    let l = lot(&abime);
    assert_eq!(l.vdoms.len(), 4);
    assert!(!textes(de(&l, "clientA")).contains("sortie-3") && textes(de(&l, "clientB")).contains("sortie-3"));
    assert!(de(&l, "clientA").risques().any(|p| p.msg.contains("« end » manquant")));
}
/// Même coupé au milieu d'une politique, un VDOM ne reçoit rien du suivant.
#[test]
fn coupe_profonde_sans_melange() {
    let t = conf();
    let fin = t.find("\nconfig vdom\nedit clientB\n").unwrap();
    let debut = &t[..t[..fin].rfind("set action accept").unwrap()];
    let l = lot(&format!("{debut}{}", &t[fin..]));
    assert_eq!(l.vdoms.len(), 4);
    assert!(!textes(de(&l, "clientA")).contains("sortie-3") && textes(de(&l, "clientB")).contains("sortie-3"));
    assert!(de(&l, "clientA").risques().any(|p| p.msg.contains("« end » manquant")));
}
/// La synthèse, l'écran et le code de retour disent la même chose.
#[test]
fn etats_et_vdom_vide() {
    let secu = "config system settings\n set ngfw-mode policy-based\nend\nconfig firewall security-policy\n edit 1\n next\nend\n";
    let l = lot(&assembler("", &[("root", corps(1, "a", "b", "")), ("pb", secu.into()), ("tr", corps(2, "c", "d", "").replace("config system settings\n", "config system settings\n    set opmode transparent\n"))]));
    assert!(de(&l, "pb").vide() && de(&l, "pb").etat() == "todo" && de(&l, "tr").etat() == "todo");
    let s = l.synthese();
    for n in ["pb", "tr"] {
        assert!(s.lines().any(|x| x.starts_with(&format!("\"VDOM\";\"{n}\"")) && x.contains("À régler avant")), "{s}");
    }
    // Un seul VDOM rempli : le vide est nommé dans son rapport.
    let r = convertir(&assembler("", &[("root", corps(1, "a", "b", "")), ("vide", String::new())]), true, &Options::default());
    dit(&r.ir.issues, "VDOM vide", &["rien à convertir"]);
}

/* ---------- synthèse et dossiers ---------- */

#[test]
fn synthese() {
    let l = lot(&conf());
    let s = l.synthese();
    let lignes: Vec<Vec<&str>> = s.trim_start_matches('\u{feff}').split("\r\n").map(|x| x[1..x.len() - 1].split("\";\"").collect()).collect();
    assert!(lignes.iter().all(|x| x.len() == 11), "{s}");
    assert_eq!(lignes.iter().filter(|x| x[0] == "VDOM").map(|x| (x[1], x[2], x[3])).collect::<Vec<_>>(), [("root", "root", "2"), ("clientA", "clientA", "2"), ("clientB", "clientB", "2"), ("vieux", "vieux", "2")]);
    let vieux = lignes.iter().find(|x| x[1] == "vieux").unwrap();
    assert_eq!((vieux[8], vieux[9]), ("1", "À régler avant la mise en production"));
    let vide = lignes.iter().find(|x| x[1] == "VDOM vide").unwrap();
    assert!(vide[0] == "Attention" && vide[10].contains("VDOM vide") && vide[10].contains("port7"));
}

#[test]
fn noms_de_dossiers() {
    let d = |l: &[&str]| dossiers(&l.iter().map(|x| x.to_string()).collect::<Vec<_>>());
    assert_eq!(d(&["root", "A", "a", "a_2"]), ["root", "A", "a_2", "a_2_2"]);
    assert_eq!(d(&["CON", "nul", "Com1", "lpt9", "com10", "aux"]), ["vdom_CON", "vdom_nul", "vdom_Com1", "vdom_lpt9", "com10", "vdom_aux"]);
    let l = d(&["..", "", " ", ".", "../../x", "C:\\x", "fin.", "fin ", "a/b", "a?b", "-rf", "é*", "con.txt", "synthese-vdom.csv", "名", "COM¹", &"x".repeat(200)]);
    let mut vus = std::collections::HashSet::new();
    for x in &l {
        assert!(!x.is_empty() && x.len() < 70 && x.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') && !x.starts_with('-'), "{x}");
        assert!(vus.insert(x.to_lowercase()), "{x} deux fois");
        let b = x.to_lowercase();
        assert!(!["con", "prn", "aux", "nul", "com1"].contains(&b.as_str()), "{x}");
        assert_eq!(Path::new("s").join(x).parent(), Some(Path::new("s")));
    }
}

/* ---------- ligne de commande ---------- */

struct Dossier(PathBuf);
impl Dossier {
    fn new(n: &str) -> Self {
        let d = std::env::temp_dir().join(format!("sw1tch-vdom-{n}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("c.conf"), conf()).unwrap();
        Dossier(d)
    }
    /// Code, sortie, puis erreurs.
    fn lancer(&self, args: &str) -> (i32, String, String) {
        let o = Command::new(env!("CARGO_BIN_EXE_sw1tch")).current_dir(&self.0).args(args.split(' ')).output().unwrap();
        (o.status.code().unwrap(), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
    }
    fn lu(&self, f: &str) -> String {
        std::fs::read_to_string(self.0.join(f)).unwrap_or_else(|e| panic!("{f} : {e}"))
    }
}
impl Drop for Dossier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn commande_tous_les_vdoms() {
    let d = Dossier::new("tous");
    let (c, o, e) = d.lancer("convertir c.conf --sortie s");
    assert_eq!(c, 2, "{o}{e}");
    for (n, k) in [("root", 1), ("clientA", 2), ("clientB", 3), ("vieux", 4)] {
        assert!(o.contains(&format!("VDOM {n}, dossier {n}")), "{o}");
        assert!(d.lu(&format!("s/{n}/stormshield-regles.txt")).contains(&format!("sortie-{k}")));
        assert!(d.lu(&format!("s/{n}/rapport-migration.csv")).contains("Règle"));
    }
    assert!(!d.0.join("s/vide").exists() && !d.0.join("s/rapport-migration.csv").exists());
    assert!(d.lu("s/synthese-vdom.csv").contains("VDOM vide") && o.contains("VDOM vide :"));
    assert!(e.contains("[vieux] ATTENTION") && !e.contains("[root] ATTENTION"), "{e}");
    // Sans VDOM désactivé et avec les ports choisis, rien n'est grave.
    std::fs::write(d.0.join("i.txt"), "port1;out;;\nport2;in;;\nport3;in;;\nport4;in;;\nport5;in;;\nport6;out;;\nlien0;dmz1;;\nlien1;out;;\n").unwrap();
    std::fs::write(d.0.join("sain.conf"), conf().replace("    set status disable\n", "")).unwrap();
    let (c, o, e) = d.lancer("convertir sain.conf --interfaces i.txt --sortie sain");
    assert_eq!(c, 0, "{o}{e}");
    let (c, _, e) = d.lancer("convertir c.conf --sortie t --cible c.conf");
    assert!(c == 1 && e.contains("--vdom NOM") && !d.0.join("t").exists(), "{e}");
    let (c, _, e) = d.lancer("convertir sain.conf --sortie m --modele SN2000");
    assert!(c != 1 && d.0.join("m/clientB/stormshield-regles.txt").exists(), "{e}");
}

#[test]
fn commande_tout_ou_rien() {
    let d = Dossier::new("rien");
    std::fs::create_dir_all(d.0.join("s/vieux")).unwrap();
    std::fs::write(d.0.join("s/vieux/rapport-migration.csv"), "garde").unwrap();
    let (c, _, e) = d.lancer("convertir c.conf --sortie s");
    assert!(c == 1 && e.contains("existe déjà"), "{e}");
    assert!(!d.0.join("s/root").exists() && !d.0.join("s/synthese-vdom.csv").exists());
    assert_eq!(d.lu("s/vieux/rapport-migration.csv"), "garde");
    assert_eq!(d.lancer("convertir c.conf --sortie s --ecraser").0, 2);
    assert!(d.lu("s/vieux/rapport-migration.csv").contains("désactivé"));
    // Un reste d'essai précédent est nommé, jamais effacé.
    std::fs::write(d.0.join("s/root/stormshield-vpn.txt"), "ancien").unwrap();
    std::fs::create_dir_all(d.0.join("s/disparu")).unwrap();
    std::fs::write(d.0.join("s/disparu/rapport-migration.csv"), "ancien").unwrap();
    let (_, _, e) = d.lancer("convertir c.conf --sortie s --ecraser");
    assert!(e.contains("conversion précédente") && e.contains("stormshield-vpn.txt") && e.contains("disparu"), "{e}");
    assert_eq!(d.lu("s/root/stormshield-vpn.txt"), "ancien");
    // Un fichier à la place d'un dossier.
    std::fs::create_dir_all(d.0.join("f")).unwrap();
    std::fs::write(d.0.join("f/clientB"), "x").unwrap();
    let (c, _, e) = d.lancer("convertir c.conf --sortie f --ecraser");
    assert!(c == 1 && e.contains("n'est pas un dossier") && !d.0.join("f/root").exists(), "{e}");
}

#[test]
fn commande_un_vdom() {
    let d = Dossier::new("un");
    let (c, o, e) = d.lancer("convertir c.conf --vdom clientA --sortie s");
    assert!(c == 2 && !o.contains("[clientA]") && !e.contains("[clientA]"), "{o}{e}");
    assert!(d.lu("s/stormshield-regles.txt").contains("sortie-2") && !d.0.join("s/clientA").exists() && !d.0.join("s/synthese-vdom.csv").exists());
    assert!(d.lu("s/rapport-migration.csv").contains("Seul le VDOM « clientA » est converti."));
    d.lancer("convertir c.conf --sortie t");
    assert_eq!(d.lu("s/stormshield-regles.txt"), d.lu("t/clientA/stormshield-regles.txt"));
    let (c, _, e) = d.lancer("convertir c.conf --vdom absent --sortie u");
    assert!(c == 1 && e.contains("clientB"), "{e}");
    // Un tableau pour tout l'équipement : chaque VDOM prend ses lignes, l'adresse vient de la conf.
    std::fs::write(d.0.join("i.txt"), "port1;out;;\nport2;in;;\nport3;in;;\nport4;in;;\nrien;dmz1;;\n").unwrap();
    let (_, o, _) = d.lancer("convertir c.conf --sortie v --interfaces i.txt");
    assert!(o.contains("Dans aucun VDOM") && o.contains("rien"), "{o}");
    let ifs = |n: &str| d.lu(&format!("v/{n}/stormshield-interfaces.txt"));
    assert!(ifs("root").contains("198.51.100.1") && ifs("root").contains("10.0.0.1") && ifs("clientA").contains("198.51.100.65") && ifs("clientB").contains("10.0.0.1"));
    // Même résultat qu'en complétant le tableau pour un seul VDOM.
    let l = [(LigneIface { src: "port4".into(), dst: "in".into(), ..Default::default() }, None)];
    assert_eq!(format!("{:?}", completer(&conf(), true, "clientB", &l)), format!("{:?}", completer_tous(&conf(), &l)));
}

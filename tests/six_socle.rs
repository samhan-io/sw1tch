//! Socle IPv6 : sans IPv6 dans la conf lue, rien ne change ; et les règles de tri entre les deux familles.

use std::collections::HashMap;
use sw1tch::compare::{comparer, Conversion};
use sw1tch::modele::six::*;
use sw1tch::modele::*;
use sw1tch::{convertir, exemples, fgt_fgt, vdom, Options, Resultat};

/* ---------- sorties des exemples, comparées à celles d'avant IPv6 ---------- */

/// Empreintes des sorties. À refaire seulement quand une sortie change exprès, sans rapport avec IPv6 :
/// lancer ce fichier d'essais avec la variable SIX_REFERENCE=1, puis relire la différence.
const REFERENCE: &str = include_str!("six_reference.txt");
const VPN_SSL: &str = include_str!("../exemples/fortigate-vpn-ssl.txt");

/// Empreinte FNV-1a : la même sur tous les systèmes et avec toutes les versions de Rust.
fn fnv(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3))
}
/// Seule date des sorties : celle de la liste des versions de FortiOS, mise à jour à chaque version de l'outil.
fn sans_date(t: &str) -> String {
    let mut m = t.split("(liste lue le ");
    let mut o = m.next().unwrap_or("").to_string();
    for x in m {
        o += "(liste lue le DATE";
        o += x.trim_start_matches(|c: char| c.is_ascii_digit() || c == '/');
    }
    o
}
/// Un JSON tient sur une ligne : il est coupé à chaque objet, pour situer un écart.
fn lignes(t: &str) -> Vec<&str> {
    t.split_inclusive(['\n', '{']).collect()
}

type Pieces = Vec<(String, String)>;
fn pieces(o: &mut Pieces, cas: &str, r: &Resultat) {
    for f in &r.fichiers {
        o.push((format!("{cas} | {}", f.nom), f.texte.clone()));
    }
    o.push((format!("{cas} | rapport.csv"), r.rapport()));
    o.push((format!("{cas} | rapport.json"), r.json().ecrire()));
    o.push((format!("{cas} | bilan"), format!("{} {} {} {} {} {}", r.etat(), r.ouvertes(), r.blocages_perdus(), r.elargis(), r.ecarts(), r.risques().count())));
}
fn sources() -> Vec<(&'static str, &'static str, bool, Vec<LigneIface>)> {
    vec![
        ("stormshield", exemples::STORMSHIELD, false, exemples::ifaces(false)), ("fortigate", exemples::FORTIGATE, true, exemples::ifaces(true)), ("fortigate-vpn-ssl", VPN_SSL, true, vec![]),
        ("pfsense", exemples::PFSENSE, false, exemples::ifaces_pf(false)), ("opnsense", exemples::OPNSENSE, false, exemples::ifaces_pf(true)), ("palo-alto", exemples::PANOS, false, exemples::ifaces_panos()),
    ]
}
fn tout() -> Pieces {
    let mut o = vec![];
    let avec = |l: &[LigneIface]| Options { ifaces: l.to_vec(), ..Default::default() };
    for (nom, t, fgt, l) in sources() {
        let r = convertir(t, fgt, &avec(&l));
        pieces(&mut o, nom, &r);
        pieces(&mut o, &format!("{nom}, sans tableau"), &convertir(t, fgt, &avec(&[])));
        pieces(&mut o, &format!("{nom}, tout garder"), &convertir(t, fgt, &Options { garder: true, slot: 3, fortios: "6.2.17".into(), sns: "4.3".into(), ..avec(&l) }));
        // Retour : la conf écrite est convertie dans l'autre sens.
        let retour: Vec<LigneIface> = r.ifaces.iter().map(|(i, _)| LigneIface { src: i.dst.clone(), dst: i.src.clone(), ..i.clone() }).collect();
        pieces(&mut o, &format!("{nom}, retour"), &convertir(&r.fichiers[0].texte, !fgt, &avec(&retour)));
        // Comparaison avec la même conf lue sans tableau des interfaces.
        let c = comparer(&Conversion::Seule(r), &Conversion::Seule(convertir(t, fgt, &avec(&[]))), ["avant", "après"]).unwrap();
        o.push((format!("{nom}, comparaison | rapport.csv"), c.rapport()));
        o.push((format!("{nom}, comparaison | rapport.json"), c.json().ecrire()));
    }
    for (nom, t) in [("fortigate", exemples::FORTIGATE), ("fortigate-vpn-ssl", VPN_SSL)] {
        let m = || fgt_fgt::convertir(t, &Options::default()).unwrap();
        let r = m();
        let cas = format!("{nom} vers fortigate");
        o.extend(r.fichiers.iter().map(|f| (format!("{cas} | {}", f.nom), f.texte.clone())));
        o.push((format!("{cas} | rapport.csv"), r.rapport()));
        o.push((format!("{cas} | rapport.json"), r.json().ecrire()));
        let c = comparer(&Conversion::Meme(r), &Conversion::Meme(m()), ["", ""]).unwrap();
        o.push((format!("{cas}, comparaison | rapport.csv"), c.rapport()));
    }
    let lot = vdom::convertir_tous(&format!("config vdom\nedit A\n{}\nnext\nedit B\n{VPN_SSL}\nnext\nend\n", exemples::FORTIGATE), &Options::default());
    assert_eq!(lot.vdoms.len(), 2);
    o.push(("deux VDOM | synthese.csv".into(), lot.synthese()));
    lot.vdoms.iter().for_each(|u| pieces(&mut o, &format!("VDOM {}", u.nom), &u.r));
    o.iter_mut().for_each(|x| x.1 = sans_date(&x.1));
    o
}
/// Une ligne de titre par sortie, puis quatre chiffres hexadécimaux par ligne de texte.
fn resume(l: &Pieces) -> String {
    let mut o = String::new();
    for (nom, t) in l {
        let h: Vec<String> = lignes(t).iter().map(|x| format!("{:04x}", fnv(x) & 0xffff)).collect();
        o += &format!("== {nom} | {:016x}\n", fnv(t));
        h.chunks(40).for_each(|c| o += &(c.concat() + "\n"));
    }
    o
}
fn lire_reference(t: &str) -> HashMap<&str, (&str, String)> {
    let blocs = t.split("== ").filter(|b| !b.trim().is_empty());
    blocs.filter_map(|b| b.split_once('\n')).filter_map(|(titre, corps)| titre.trim().rsplit_once(" | ").map(|(nom, h)| (nom, (h, corps.split_whitespace().collect())))).collect()
}

#[test]
fn sorties_des_exemples_inchangees() {
    let l = tout();
    if std::env::var_os("SIX_REFERENCE").is_some() {
        std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/six_reference.txt"), resume(&l)).unwrap();
        return;
    }
    let mut avant = lire_reference(REFERENCE);
    let mut ecarts = vec![];
    for (nom, t) in &l {
        let Some((h, detail)) = avant.remove(nom.as_str()) else {
            ecarts.push(format!("{nom} : sortie absente de la référence"));
            continue;
        };
        if h == format!("{:016x}", fnv(t)) {
            continue;
        }
        let vues = lignes(t);
        let k = (0..vues.len()).find(|&k| detail.get(4 * k..4 * k + 4) != Some(format!("{:04x}", fnv(vues[k]) & 0xffff).as_str()));
        ecarts.push(match k {
            Some(k) => format!("{nom} : {} ligne(s) au lieu de {}, premier écart à la ligne {} :\n    {}", vues.len(), detail.len() / 4, k + 1, vues[k].trim_end()),
            None => format!("{nom} : {} ligne(s) au lieu de {}, la fin manque", vues.len(), detail.len() / 4),
        });
    }
    ecarts.extend(avant.keys().map(|n| format!("{n} : sortie disparue")));
    assert!(ecarts.is_empty(), "{} sortie(s) changée(s) :\n{}", ecarts.len(), ecarts.join("\n"));
}

/// Une conf FortiGate a toujours ses objets IPv6 d'usine : ils ne suffisent pas.
#[test]
fn objets_d_usine_seuls() {
    let usine = "config firewall address6\nedit \"all\"\nnext\nedit \"none\"\nset ip6 ::/128\nnext\nend\nconfig firewall service custom\nedit \"ALL_ICMP6\"\nset protocol ICMP6\nunset icmptype\nnext\nedit \"PING6\"\nset protocol ICMP6\nset icmptype 128\nnext\nend\n";
    let r = convertir(&format!("{usine}{}", exemples::FORTIGATE), true, &Options { ifaces: exemples::ifaces(true), ..Default::default() });
    assert!(r.ir.six.is_none());
    assert!(!r.rapport().contains("(IPv6)"));
    assert!(!r.json().ecrire().contains("rules6"));
    for (_, t, fgt, l) in sources() {
        assert!(convertir(t, fgt, &Options { ifaces: l, ..Default::default() }).ir.six.is_none());
    }
}

/* ---------- adresses ---------- */

fn a(s: &str) -> u128 {
    ip6(s).unwrap()
}
#[test]
fn adresses_ecrites_et_relues() {
    assert_eq!(ip6("2001:DB8::1"), ip6("2001:0db8:0000:0000:0000:0000:0000:0001"));
    assert_eq!(texte6(a("2001:0DB8:0:0:0:0:0:1")), "2001:db8::1");
    assert_eq!((texte6(0), texte6(MAX6)), ("::".into(), "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".into()));
    for s in ["fe80::1%port1", "::ffff:10.0.0.1", "::ffff:a00:1", "::10.0.0.1", "64:ff9b::10.0.0.1", "10.0.0.1", "", "::1/64", "2001:db8::1::2", "[::1]"] {
        assert_eq!(ip6(s), None, "{s}");
    }
    assert_eq!(cidr6(" 2001:db8::1/64 "), Some((a("2001:db8::1"), 64)));
    assert_eq!(cidr6("2001:db8::1"), Some((a("2001:db8::1"), 128)));
    assert_eq!(cidr6("::/0"), Some((0, 0)));
    for s in ["::/129", "::/", "::/-1", "::/+1", "::/ 1", "::/256", "::/1000", "fe80::1%port1/64", "::ffff:10.0.0.0/104", "::ffff:a00:0/104", "10.0.0.0/8"] {
        assert_eq!(cidr6(s), None, "{s}");
    }
    // Le bloc entier des adresses IPv4 écrites en IPv6 est souvent bloqué : il se lit, et se relit.
    let (n, l) = cidr6("::ffff:0:0/96").unwrap();
    assert_eq!(cidr6(&format!("{}/{l}", texte6(n))), Some((n, l)));
}
#[test]
fn bornes_des_reseaux() {
    let n = a("2001:db8::ffff");
    assert_eq!(reseau6(n, 0), (0, MAX6));
    assert_eq!(reseau6(n, 1), (0, MAX6 >> 1));
    assert_eq!(reseau6(a("8000::"), 1), (1 << 127, MAX6));
    assert_eq!(reseau6(n, 127), (n - 1, n));
    assert_eq!(reseau6(n, 128), (n, n));
    assert_eq!(reseau6(MAX6, 128), (MAX6, MAX6));
    for l in 0..=128 {
        assert_eq!(longueur6(reseau6(n, l)), Some(l));
    }
    for iv in [(1, 2), (0, 2), (n, n + 1), (1, MAX6), (0, MAX6 - 1), (2, 1)] {
        assert_eq!(longueur6(iv), None, "{iv:?}");
    }
}
#[test]
fn intervalles() {
    assert_eq!(merge6(&[(5, 9), (0, 4), (20, 30), (25, 26)]), [(0, 9), (20, 30)]);
    assert_eq!(merge6(&[(0, MAX6), (3, 4), (MAX6, MAX6)]), [(0, MAX6)]);
    assert_eq!(merge6(&[(MAX6, MAX6), (MAX6 - 1, MAX6 - 1)]), [(MAX6 - 1, MAX6)]);
    assert_eq!(invert6(&[]), [(0, MAX6)]);
    assert_eq!(invert6(&[(0, MAX6)]), []);
    assert_eq!(invert6(&[(0, 0)]), [(1, MAX6)]);
    assert_eq!(invert6(&[(MAX6, MAX6)]), [(0, MAX6 - 1)]);
    let l = [reseau6(a("2001:db8::"), 32), reseau6(a("fc00::"), 7)];
    assert_eq!(invert6(&invert6(&l)), l);
}

/* ---------- tri entre les deux familles ---------- */

fn groupe(l: &[&str]) -> Groupe {
    Groupe { members: noms(l), comment: String::new() }
}
fn noms(l: &[&str]) -> Vec<String> {
    l.iter().map(|x| x.to_string()).collect()
}
/// `q4` n'est qu'en IPv4, `s6` qu'en IPv6, `double` dans les deux, `dns` est un nom, `flou` est illisible.
fn base() -> (Ir, Ir6) {
    let (mut ir, mut six) = (Ir::default(), Ir6 { etat: Etat6::Actif, ..Default::default() });
    for (n, g) in [("q4", Genre::Ip(167772161, 167772161)), ("double", Genre::Ip(167772162, 167772162)), ("dns", Genre::Fqdn("www.Example.com".into())), ("flou", Genre::Bad("objet temps".into())), ("s6", Genre::Bad(ADRESSE_V6.into()))] {
        ir.addr.set(n, Addr::new(n, g, ""));
    }
    for (n, x) in [("s6", "2001:db8::6"), ("double", "2001:db8::2")] {
        six.addr.set(n, Addr6::new(n, Genre6::Ip(a(x), a(x)), ""));
    }
    for (n, l) in [("g4", &["q4"][..]), ("g6", &["s6"]), ("mixte", &["q4", "s6"]), ("imbrique", &["q4", "g6"]), ("creux", &[]), ("avec_creux", &["q4", "s6", "creux"]), ("rond", &["rond"]), ("avec_flou", &["s6", "flou"])] {
        ir.agrp.set(n, groupe(l));
    }
    for (n, l) in [("web", vec![Atom::new(6, 80, 80)]), ("ping", vec![Atom::new(1, 8, 8)])] {
        ir.svc.set(n, Svc::new(n, l, ""));
    }
    ir.svc.set("ping6", Svc { why: Some(SERVICE_V6.into()), ..Svc::new("ping6", vec![], "") });
    ir.svc.set("casse", Svc { why: Some("port illisible".into()), ..Svc::new("casse", vec![], "") });
    six.svc.set("ping6", Svc::new("ping6", vec![Atom::new(ICMP6, 128, 128)], ""));
    for (n, l) in [("pings", &["ping", "ping6"][..]), ("seul6", &["ping6"]), ("tout_lu", &["web", "pings"])] {
        ir.sgrp.set(n, groupe(l));
    }
    (ir, six)
}
fn regle(id: &str, pass: bool, src: &[&str], dst: &[&str], svc: &[&str]) -> Regle {
    Regle { id: id.into(), pass, src: noms(src), dst: noms(dst), svc: noms(svc), ..Default::default() }
}
fn regle6(id: &str, pass: bool, src: &[&str], dst: &[&str], svc: &[&str]) -> Regle6 {
    Regle6::new(regle(id, pass, &[], &[], svc), (noms(src), false), (noms(dst), false))
}

/// Une liste vidée par le tri donne « pas de règle », jamais « any ».
#[test]
fn liste_videe_jamais_any() {
    let (ir, six) = base();
    let p = |l: &[&str], v6| projeter(&ir, &six, &noms(l), false, v6);
    for l in [&["s6"][..], &["g6"], &["s6", "g6"]] {
        assert_eq!(p(l, false), Part::Absente, "{l:?}");
        assert_eq!(p(l, false).cote(false), None);
        assert_eq!(p(l, true), Part::Reste(noms(l)));
    }
    for l in [&["q4"][..], &["g4", "q4"]] {
        assert_eq!(p(l, true), Part::Absente, "{l:?}");
        assert_eq!(p(l, false), Part::Reste(noms(l)));
    }
    assert_eq!((p(&["q4", "s6", "double"], false), p(&["q4", "s6", "double"], true)), (Part::Reste(noms(&["q4", "double"])), Part::Reste(noms(&["s6", "double"]))));
    for v6 in [false, true] {
        assert_eq!(p(&["any"], v6), Part::Tout);
        assert_eq!(p(&["dns"], v6), Part::Reste(noms(&["dns"])));
        assert_eq!(p(&["imbrique"], v6), Part::Reste(noms(&["imbrique"])));
        // Vide ou illisible dès l'origine : ce n'est pas « vidé ».
        assert_eq!(p(&[], v6), Part::Illisible(vec![]));
        for n in ["creux", "avec_creux", "rond", "flou", "avec_flou", "inconnu"] {
            assert_eq!(p(&[n], v6), Part::Illisible(noms(&[n])), "{n}");
        }
    }
}
#[test]
fn negation_dans_chaque_famille() {
    let (ir, six) = base();
    let p = |l: &[&str], v6| projeter(&ir, &six, &noms(l), true, v6).cote(true);
    let tout = Some((noms(&["any"]), false));
    // « Sauf une adresse IPv6 » vaut tout IPv4, et le contraire.
    assert_eq!((p(&["g6"], false), p(&["g6"], true)), (tout.clone(), Some((noms(&["g6"]), true))));
    assert_eq!((p(&["q4"], false), p(&["q4"], true)), (Some((noms(&["q4"]), true)), tout));
    assert_eq!((p(&["mixte"], false), p(&["mixte"], true)), (Some((noms(&["mixte"]), true)), Some((noms(&["mixte"]), true))));
    // « Tout sauf tout » ne vise rien.
    assert_eq!(p(&["any"], true), Some((noms(&["any"]), true)));
    let r = Resolveur6::new(&ir, &six);
    let n = a("2001:db8::6");
    assert_eq!(r.cote(&noms(&["mixte"]), true).iv, [(0, n - 1), (n + 1, MAX6)]);
    assert!(r.cote(&noms(&["any"]), true).iv.is_empty() && !r.cote(&noms(&["any"]), true).all);
    assert!(r.cote(&[], true).missing && r.cote(&[], true).iv.is_empty());
}
#[test]
fn services_de_chaque_famille() {
    let (ir, six) = base();
    let p = |l: &[&str], v6| projeter_svc(&ir, &six, &noms(l), v6);
    assert_eq!((p(&["ping", "ping6"], false), p(&["ping", "ping6"], true)), (Part::Reste(noms(&["ping"])), Part::Reste(noms(&["ping6"]))));
    assert_eq!((p(&["ping6"], false), p(&["ping"], true)), (Part::Absente, Part::Absente));
    assert_eq!((p(&["seul6"], false), p(&["seul6"], true)), (Part::Absente, Part::Reste(noms(&["seul6"]))));
    for v6 in [false, true] {
        assert_eq!(p(&["any"], v6), Part::Tout);
        assert_eq!(p(&["web"], v6), Part::Reste(noms(&["web"])));
        assert_eq!(p(&["casse"], v6), Part::Illisible(noms(&["casse"])));
    }
    let r = Resolveur6::new(&ir, &six);
    assert_eq!(r.svcs(&noms(&["tout_lu"])), Some(vec![Atom::new(6, 80, 80), Atom::new(ICMP6, 128, 128)]));
    assert_eq!(r.svcs(&noms(&["ping"])), Some(vec![]));
    assert_eq!(r.svcs(&noms(&["any"])), None);
}
#[test]
fn groupes_partages() {
    let (mut ir, mut six) = base();
    separer_groupes(&mut ir, &mut six, false);
    separer_groupes(&mut ir, &mut six, true);
    let g = |c: &sw1tch::outils::Carte<Groupe>, n: &str| c.get(n).map(|g| g.members.clone());
    for (n, quatre, seize) in [("g4", Some(&["q4"][..]), None), ("g6", None, Some(&["s6"][..])), ("mixte", Some(&["q4"]), Some(&["s6"])), ("imbrique", Some(&["q4"]), Some(&["g6"])), ("creux", Some(&[]), Some(&[])), ("avec_creux", Some(&["q4", "creux"]), Some(&["s6", "creux"]))] {
        assert_eq!((g(&ir.agrp, n), g(&six.agrp, n)), (quatre.map(noms), seize.map(noms)), "{n}");
    }
    assert_eq!((g(&ir.sgrp, "tout_lu"), g(&six.sgrp, "tout_lu")), (Some(noms(&["web", "pings"])), Some(noms(&["web", "pings"]))));
    assert_eq!((g(&ir.sgrp, "seul6"), g(&ir.sgrp, "pings"), g(&six.sgrp, "pings")), (None, Some(noms(&["ping"])), Some(noms(&["ping6"]))));
    // Le tri donne encore la même réponse une fois les groupes partagés.
    assert_eq!(projeter(&ir, &six, &noms(&["g6"]), false, false), Part::Absente);
    assert_eq!(projeter(&ir, &six, &noms(&["g4"]), false, true), Part::Absente);
}
#[test]
fn regles_partagees() {
    let (mut ir, six) = base();
    ir.rules = vec![
        regle("1", true, &["q4"], &["any"], &["web"]), regle("2", false, &["s6"], &["any"], &["any"]), regle("3", true, &["mixte"], &["any"], &["pings"]),
        regle("4", true, &["any"], &["any"], &["any"]), regle("5", true, &["any"], &["any"], &["ping6"]), regle("6", true, &["q4"], &["s6"], &["any"]),
    ];
    ir.nats = vec![Regle { regle: Some(1), ..regle("NAT 1", true, &["s6"], &["any"], &["any"]) }, Regle { regle: Some(2), ..regle("NAT 2", true, &["mixte"], &["any"], &["any"]) }];
    let mut seul4 = ir.clone();
    separer(&mut ir, six.clone(), |_| Famille::Deux);
    let ids = |l: Vec<&Regle>| l.iter().map(|r| r.id.clone()).collect::<Vec<_>>();
    let s = ir.six.as_ref().unwrap();
    assert_eq!(ids(ir.rules.iter().collect()), ["1", "3", "4"]);
    assert_eq!(ids(s.rules.iter().map(|r| &r.base).collect()), ["2", "3", "4", "5"]);
    assert_eq!(s.lues, 6);
    // IPv4 vers IPv6 : rien ne passe, et le rapport le dit.
    assert!(ir.issues.iter().any(|p| p.msg.contains("aucun trafic") && p.msg.ends_with(" : 6.")));
    assert!(s.rules.iter().all(|r| r.base.src.is_empty() && r.base.dst.is_empty() && !r.src.is_empty() && !r.dst.is_empty()));
    assert_eq!(ir.nats.iter().map(|n| (n.id.as_str(), n.regle)).collect::<Vec<_>>(), [("NAT 2", Some(1))]);
    assert!(ir.issues.iter().any(|p| p.sev == "manual" && p.msg.contains("NAT 1")));
    // Une règle écrite pour IPv4 ne s'étend pas à IPv6, et le contraire.
    separer(&mut seul4, six, |r| if r.id == "4" { Famille::V4 } else { Famille::V6 });
    assert_eq!(ids(seul4.rules.iter().collect()), ["4"]);
    assert!(!seul4.six.unwrap().rules.iter().any(|r| r.base.id == "4"));
}
/// Des objets IPv6 que rien ne cite ne changent rien.
#[test]
fn objets_inutilises() {
    let (mut ir, six) = base();
    ir.rules = vec![regle("1", true, &["any"], &["dns"], &["web"]), regle("2", true, &["g4"], &["any"], &["ping"])];
    let avant = format!("{:?} {:?}", ir.rules, ir.agrp.iter().collect::<Vec<_>>());
    separer(&mut ir, six, |_| Famille::Deux);
    assert!(ir.six.is_none());
    assert_eq!(format!("{:?} {:?}", ir.rules, ir.agrp.iter().collect::<Vec<_>>()), avant);
}

/* ---------- ce qui ne se traduit pas ---------- */

fn completer(six: Ir6, regles: Vec<Regle6>) -> Ir {
    let (mut ir, _) = base();
    ir.rules = vec![regle("1", true, &["q4"], &["double"], &["web"])];
    ir.six = Some(Box::new(Ir6 { rules: regles, ..six }));
    completer6(&mut ir);
    assert_eq!(format!("{:?}", ir.rules), format!("{:?}", [regle("1", true, &["q4"], &["double"], &["web"])]), "la partie IPv4 a changé");
    ir
}
fn actif(regles: Vec<Regle6>) -> Vec<Regle6> {
    completer(base().1, regles).six.unwrap().rules
}
fn dit(r: &Regle6, m: &str) -> bool {
    r.base.flags.iter().any(|f| f.sev == "manual" && f.msg.contains(m))
}

#[test]
fn autorisation_illisible_en_any_v6() {
    let l = actif(vec![regle6("1", true, &["flou"], &["s6"], &["web"]), regle6("2", true, &["s6"], &["s6"], &["web", "casse"]), regle6("3", true, &["s6"], &["double"], &["web"])]);
    assert_eq!((&l[0].src, &l[0].dst, &l[0].base.svc), (&noms(&["any"]), &noms(&["s6"]), &noms(&["web"])));
    assert_eq!((&l[1].src, &l[1].base.svc), (&noms(&["s6"]), &noms(&["any"])));
    for r in &l[..2] {
        assert!(dit(r, "ACCÈS ÉLARGI") && r.base.effet == "Accès élargi" && r.base.src.is_empty(), "{r:?}");
    }
    assert!(l[2].base.flags.is_empty() && l[2].base.effet.is_empty());
    // Ligne du rapport, et alerte qui donne le code 2.
    let t = l[0].trace("Politique 9");
    assert_eq!((t.de.as_str(), t.effet, t.a_regler(), t.flux.as_str()), ("1 (IPv6)", "Accès élargi", true, "flou → s6, web"));
    let mut r = convertir(exemples::FORTIGATE, true, &Options { ifaces: exemples::ifaces(true), ..Default::default() });
    let avant = r.ouvertes();
    r.trace.push(t);
    assert_eq!((r.ouvertes(), r.etat()), (avant + 1, "todo"));
}
#[test]
fn port_source_oublie_sans_tout_ouvrir() {
    let (mut ir, mut six) = base();
    ir.svc.set("source", Svc { why: Some(PORT_SOURCE.into()), ..Svc::new("source", vec![Atom::new(6, 443, 443)], "") });
    six.rules = vec![regle6("1", true, &["s6"], &["s6"], &["ping6", "source"])];
    ir.six = Some(Box::new(six));
    completer6(&mut ir);
    let six = ir.six.as_ref().unwrap();
    assert!(dit(&six.rules[0], "le port source n'est plus imposé"));
    assert_eq!(Resolveur6::new(&ir, six).svcs(&six.rules[0].base.svc), Some(vec![Atom::new(ICMP6, 128, 128), Atom::new(6, 443, 443)]));
}
#[test]
fn blocage_illisible_signale() {
    let mut nie = regle6("3", false, &["flou", "s6"], &["any"], &["any"]);
    nie.src_neg = true;
    let l = actif(vec![regle6("1", false, &["s6", "flou"], &["any"], &["web", "casse"]), regle6("2", false, &["flou"], &["any"], &["any"]), nie]);
    assert_eq!((&l[0].src, &l[0].base.svc, l[0].base.effet), (&noms(&["s6"]), &noms(&["web"]), "Blocage incomplet"));
    assert!(dit(&l[0], "Blocage incomplet"));
    for r in &l[1..] {
        assert!(r.base.vide && r.trace("").a_regler() && r.trace("").effet == "Blocage absent", "{r:?}");
    }
}
/// Si une liste vidée arrive jusqu'ici malgré tout, la règle ne laisse rien passer, et le rapport le dit.
#[test]
fn liste_videe_par_erreur() {
    for r in [regle6("1", true, &[], &["any"], &["any"]), regle6("1", true, &["q4"], &["any"], &["any"]), regle6("1", true, &["s6"], &["s6"], &[]), regle6("1", true, &["s6"], &["s6"], &["ping"])] {
        let l = actif(vec![r]);
        assert!(l[0].base.vide && dit(&l[0], "sans rien pour IPv6") && !dit(&l[0], "ACCÈS ÉLARGI"), "{:?}", l[0]);
        assert_eq!(l[0].trace("").effet, "Flux coupé");
    }
    // Niée, une liste sans IPv6 vaut tout.
    let mut r = regle6("1", false, &["q4"], &["any"], &["any"]);
    r.src_neg = true;
    let l = actif(vec![r]);
    assert!(l[0].src == ["any"] && !l[0].src_neg && !l[0].base.vide);
}
#[test]
fn etat_d_ipv6() {
    let regles = || vec![regle6("1", false, &["any"], &["any"], &["web"]), regle6("2", true, &["s6"], &["any"], &["any"]), regle6("3", true, &["any"], &["any"], &["any"]), regle6("4", true, &["any"], &["dns"], &["web"])];
    for (etat, attendues) in [(Etat6::Actif, &["1", "2", "3", "4"][..]), (Etat6::Doute, &["1", "2"]), (Etat6::Inactif, &["1"])] {
        let ir = completer(Ir6 { etat, pourquoi: "option absente".into(), ..base().1 }, regles());
        assert_eq!(ir.six.unwrap().rules.iter().map(|r| r.base.id.as_str()).collect::<Vec<_>>(), attendues, "{etat:?}");
        assert_eq!(ir.issues.iter().filter(|p| p.lieu == "IPv6" && p.msg.contains("option absente") && p.msg.contains("3, 4")).count(), usize::from(etat != Etat6::Actif));
    }
    assert_eq!(Ir6::default().etat, Etat6::Doute);
}
/// Une condition perdue élargit une autorisation, et coupe un blocage.
#[test]
fn condition_perdue() {
    let avec = |pass| {
        let mut r = regle6("1", pass, &["s6"], &["any"], &["web"]);
        r.base.flag("manual", "Planning « nuit » à recréer.");
        actif(vec![r]).remove(0)
    };
    assert!(dit(&avec(true), "ACCÈS ÉLARGI") && avec(true).src == ["s6"]);
    assert!(avec(false).base.vide);
}
/// Une règle limitée à un tunnel ne s'étend pas aux autres interfaces.
#[test]
fn regle_d_un_tunnel() {
    let (mut ir, mut six) = base();
    ir.tunnels.push(sw1tch::vpn::Tunnel { nom: "site".into(), ..Default::default() });
    let mut l = vec![regle6("1", true, &["s6"], &["any"], &["web"]), regle6("2", true, &["s6"], &["any"], &["web"])];
    l[0].base.sif = noms(&["site"]);
    l[1].base.sif = noms(&["site", "lan"]);
    six.rules = l;
    ir.six = Some(Box::new(six));
    completer6(&mut ir);
    let l = ir.six.unwrap().rules;
    assert!(l[0].base.vide && dit(&l[0], "tunnel"));
    assert!(!l[1].base.vide && l[1].base.sif == ["lan"]);
}

/* ---------- résolution et routage ---------- */

#[test]
fn resolution_des_noms() {
    let (ir, six) = base();
    let r = Resolveur6::new(&ir, &six);
    let c = |l: &[&str]| r.cote(&noms(l), false);
    assert_eq!(c(&["double", "s6", "q4", "dns"]), Cote6 { noms: noms(&["fqdn:www.example.com"]), iv: vec![(a("2001:db8::2"), a("2001:db8::2")), (a("2001:db8::6"), a("2001:db8::6"))], ..Default::default() });
    // Un objet propre à IPv4 ne donne rien : ni tout, ni illisible.
    assert_eq!(c(&["q4"]), Cote6::default());
    for n in ["flou", "inconnu", "creux", "avec_creux"] {
        assert!(c(&[n]).missing, "{n}");
    }
    assert!(c(&["any"]).all && c(&["any"]).iv == [(0, MAX6)]);
}
#[test]
fn routage_sans_supposition() {
    let mut six = base().1;
    for (n, l) in [("lan", &["2001:db8:1::1/64", "fe80::1/64"][..]), ("dmz", &["2001:db8:2::1/64"]), ("wan", &["2001:db8:f::2/64"])] {
        six.ifaces.set(n, Iface6 { adresses: l.iter().map(|x| cidr6(x).unwrap()).collect(), ..Default::default() });
    }
    let route = |net: &str, gw: Option<&str>, ifc: &str, blackhole| { let (net, len) = cidr6(net).unwrap(); Route6 { on: true, net, len, gw: gw.map(a), ifc: ifc.into(), blackhole, distance: 10, comment: String::new() } };
    let iface = |six: &Ir6, x: &str| Routage6::new(six).iface(a(x)).map(str::to_string);
    assert_eq!(iface(&six, "2001:db8:1::42").as_deref(), Some("lan"));
    // Sans route par défaut lue, rien n'est supposé.
    assert_eq!(iface(&six, "2001:db8:999::1"), None);
    six.routes = vec![
        route("::/0", Some("2001:db8:f::1"), "", false), route("2001:db8:10::/48", Some("2001:db8:2::9"), "", false), route("2001:db8:10:5::/64", None, "", true),
        route("2001:db8:20::/48", Some("fe80::9"), "", false), route("2001:db8:30::/48", Some("fe80::9"), "dmz", false),
    ];
    for (x, i) in [("2001:db8:999::1", Some("wan")), ("2001:db8:10::1", Some("dmz")), ("2001:db8:10:5::1", None), ("2001:db8:20::1", None), ("2001:db8:30::1", Some("dmz")), ("fe80::42", None), ("ff02::1", None)] {
        assert_eq!(iface(&six, x).as_deref(), i, "{x}");
    }
    let t = Routage6::new(&six);
    let c = |l: &[&str]| Cote6 { iv: l.iter().map(|x| { let (n, l) = cidr6(x).unwrap(); reseau6(n, l) }).collect(), ..Default::default() };
    assert_eq!(t.deduire(&c(&["2001:db8:1::/65", "2001:db8:2::1"])), ["lan", "dmz"]);
    // À cheval sur plusieurs réseaux, tout, ou un nom DNS : aucune interface imposée.
    for x in [c(&["2001:db8::/32"]), c(&["2001:db8:10::/48"]), Cote6 { all: true, ..c(&["::/0"]) }, Cote6 { noms: noms(&["fqdn:x"]), ..c(&["2001:db8:1::1"]) }, Cote6 { missing: true, ..c(&["2001:db8:1::1"]) }, Cote6::default()] {
        assert!(t.deduire(&x).is_empty(), "{x:?}");
    }
}

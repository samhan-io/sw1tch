//! Écriture IPv6 : le texte est relu ici par un petit modèle de chaque équipement, et non par les lecteurs de l'outil.

use std::collections::HashMap;
use sw1tch::modele::six::{self, *};
use sw1tch::modele::*;
use sw1tch::{ecrit_fgt, ecrit_ifs, ecrit_sns};

/* ---------- modèles d'équipement ---------- */

#[derive(Clone, Copy, Debug, PartialEq)]
enum Ad {
    V4(i64),
    V6(u128),
}
/// Un paquet : protocole, puis port ou type ICMP.
type Paquet = (Ad, Ad, i64, i64);

fn mots(l: &str) -> Vec<String> {
    let (mut o, mut m, mut q, mut plein) = (vec![], String::new(), false, false);
    for c in l.chars() {
        match c {
            '"' => (q, plein) = (!q, true),
            ' ' if !q => {
                if plein || !m.is_empty() {
                    o.push(std::mem::take(&mut m));
                }
                plein = false;
            }
            c => m.push(c),
        }
    }
    assert!(!q, "guillemet ouvert : {l}");
    if plein || !m.is_empty() {
        o.push(m);
    }
    o
}
fn quatre(s: &str) -> i64 {
    sw1tch::outils::ip2n(s).unwrap_or_else(|| panic!("IPv4 : {s}"))
}
fn seize(s: &str) -> u128 {
    ip6(s).unwrap_or_else(|| panic!("IPv6 : {s}"))
}
const DNS: [Ad; 2] = [Ad::V4(3_405_803_777), Ad::V6(0x2001_0db8_00ff << 80 | 9)];

#[derive(Debug)]
enum Obj {
    Q(i64, i64),
    S(u128, u128),
    Dns,
    Groupe(Vec<String>),
}
fn dans(t: &HashMap<String, Obj>, n: &str, a: Ad) -> bool {
    match (t.get(n).unwrap_or_else(|| panic!("objet « {n} » non défini")), a) {
        (Obj::Q(x, y), Ad::V4(n)) => *x <= n && n <= *y,
        (Obj::S(x, y), Ad::V6(n)) => *x <= n && n <= *y,
        (Obj::Dns, a) => DNS.contains(&a),
        (Obj::Groupe(l), a) => l.iter().any(|m| dans(t, m, a)),
        _ => false,
    }
}

/// Stormshield dans le pire cas : « any » vaut pour les deux familles. Un nom inconnu ou défini deux fois est une erreur.
#[derive(Default)]
struct Sns {
    objets: HashMap<String, Obj>,
    services: HashMap<String, (i64, i64, i64)>,
    sgroupes: HashMap<String, Vec<String>>,
    protos: HashMap<String, i64>,
    regles: Vec<HashMap<String, String>>,
}
impl Sns {
    fn lire(t: &str) -> Sns {
        let (mut s, mut actif) = (Sns::default(), false);
        for l in t.lines().filter(|l| !l.is_empty()) {
            let m = mots(l);
            let fin = m.iter().position(|x| x.contains('=')).unwrap_or(m.len());
            let o: HashMap<String, String> = m[fin..].iter().map(|x| x.split_once('=').unwrap_or_else(|| panic!("{x} dans {l}"))).map(|(a, b)| (a.into(), b.into())).collect();
            let v = |k: &str| o.get(k).cloned().unwrap_or_default();
            let quoi = m[..fin].join(" ");
            assert!(quoi.starts_with("CONFIG FILTER") || !actif, "objet créé après l'activation : {l}");
            let objet = |s: &mut Sns, x: Obj| assert!(s.objets.insert(v("name"), x).is_none(), "défini deux fois : {l}");
            match quoi.as_str() {
                "CONFIG OBJECT HOST NEW" => {
                    let x = if o.contains_key("begin") { Obj::Q(quatre(&v("begin")), quatre(&v("end"))) } else if o.contains_key("ip") { Obj::Q(quatre(&v("ip")), quatre(&v("ip"))) } else if o.contains_key("beginv6") {
                        assert!(seize(&v("beginv6")) < seize(&v("endv6")));
                        Obj::S(seize(&v("beginv6")), seize(&v("endv6")))
                    } else { Obj::S(seize(&v("ipv6")), seize(&v("ipv6"))) };
                    objet(&mut s, x);
                }
                "CONFIG OBJECT NETWORK NEW" => {
                    let x = if o.contains_key("ip") {
                        let l = sw1tch::outils::mask2len(&v("mask")).unwrap();
                        Obj::Q(quatre(&v("ip")), quatre(&v("ip")) + sw1tch::outils::taille(l) - 1)
                    } else {
                        let l: u8 = v("prefixlenv6").parse().unwrap();
                        assert!((1..128).contains(&l), "longueur refusée : {l}");
                        let (a, b) = reseau6(seize(&v("ipv6")), l);
                        assert_eq!(a, seize(&v("ipv6")));
                        Obj::S(a, b)
                    };
                    objet(&mut s, x);
                }
                "CONFIG OBJECT FQDN NEW" => objet(&mut s, Obj::Dns),
                "CONFIG OBJECT GROUP NEW" => objet(&mut s, Obj::Groupe(vec![])),
                "CONFIG OBJECT GROUP ADDTO" => {
                    assert!(s.objets.contains_key(&v("node")), "membre absent : {l}");
                    let Some(Obj::Groupe(g)) = s.objets.get_mut(&v("group")) else { panic!("{l}") };
                    g.push(v("node"));
                }
                "CONFIG OBJECT SERVICE NEW" => {
                    let a = v("port").parse().unwrap();
                    let p = proto(&v("proto")).unwrap();
                    assert!(s.services.insert(v("name"), (p, a, v("toport").parse().unwrap_or(a))).is_none(), "{l}");
                }
                "CONFIG OBJECT SERVICEGROUP NEW" => assert!(s.sgroupes.insert(v("name"), vec![]).is_none(), "{l}"),
                "CONFIG OBJECT SERVICEGROUP ADDTO" => s.sgroupes.get_mut(&v("group")).unwrap().push(v("node")),
                "CONFIG OBJECT PROTOCOL NEW" => assert!(s.protos.insert(v("name"), v("protonumber").parse().unwrap()).is_none(), "{l}"),
                "CONFIG OBJECT ACTIVATE" => actif = true,
                "CONFIG FILTER RULE INSERT" => {
                    assert!(actif, "règle avant l'activation des objets");
                    if v("type") == "filter" {
                        s.regles.push(o);
                    }
                }
                "CONFIG FILTER ACTIVATE" => {}
                x => panic!("commande inconnue : {x}"),
            }
        }
        // Toutes les citations doivent exister, même dans une règle jamais atteinte.
        for r in &s.regles {
            s.touche(r, &(Ad::V4(1), Ad::V4(1), 6, 1));
        }
        s
    }
    fn service(&self, n: &str, p: i64, k: i64) -> bool {
        if let Some(g) = self.sgroupes.get(n) {
            return g.iter().any(|m| self.service(m, p, k));
        }
        let x = self.services.get(n).unwrap_or_else(|| panic!("service « {n} » non défini"));
        x.0 == p && x.1 <= k && k <= x.2
    }
    fn touche(&self, r: &HashMap<String, String>, (s, d, p, k): &Paquet) -> bool {
        let cote = |c: &str, a: Ad| {
            let (nie, l) = r[c].strip_prefix('!').map_or((false, r[c].as_str()), |x| (true, x));
            assert!(!(nie && l.contains(',')), "négation ambiguë : {l}");
            // Pas de raccourci : chaque nom doit exister.
            l.split(',').map(|n| n == "any" || dans(&self.objets, n, a)).fold(false, |x, y| x | y) != nie
        };
        let ip = r.get("ipproto").is_none_or(|x| proto(x).or(self.protos.get(x).copied()).unwrap_or_else(|| panic!("protocole « {x} »")) == *p);
        let ty = r.get("icmptype").is_none_or(|t| t.parse::<i64>().unwrap() == *k);
        let port = r["dstport"].split(',').map(|n| n == "any" || self.service(n, *p, *k)).fold(false, |x, y| x | y);
        cote("srctarget", *s) & cote("dsttarget", *d) & ip & ty & port
    }
    /// Numéro et action de la première règle qui prend le paquet.
    fn juge(&self, p: &Paquet) -> (usize, bool) {
        self.regles.iter().enumerate().find(|(_, r)| r["state"] == "on" && self.touche(r, p)).map_or((0, false), |(i, r)| (i + 1, r["action"] == "pass"))
    }
}

/// FortiGate : une politique vaut pour la famille de ses adresses.
#[derive(Default)]
struct Fgt {
    a4: HashMap<String, Obj>,
    a6: HashMap<String, Obj>,
    svc: HashMap<String, Vec<String>>,
    sgrp: HashMap<String, Vec<String>>,
    pol: Vec<(usize, HashMap<String, Vec<String>>)>,
}
impl Fgt {
    fn lire(t: &str) -> Fgt {
        let mut f = Fgt { a4: HashMap::from([("all".into(), Obj::Q(0, sw1tch::outils::MAX))]), a6: HashMap::from([("all".into(), Obj::S(0, MAX6))]), ..Default::default() };
        let (mut sec, mut nom, mut o): (String, String, HashMap<String, Vec<String>>) = Default::default();
        for l in t.lines() {
            let m = mots(l);
            match m.first().map(String::as_str) {
                None => {}
                Some("config") => sec = m[1..].join(" "),
                Some("edit") => (nom, o) = (m[1].clone(), HashMap::new()),
                Some("set") => assert!(o.insert(m[1].clone(), m[2..].to_vec()).is_none(), "réglage répété : {l}"),
                Some("next") => f.ranger(&sec, &nom, std::mem::take(&mut o)),
                Some("end") => sec.clear(),
                x => panic!("{x:?}"),
            }
        }
        for p in &f.pol {
            f.touche(&p.1, &(Ad::V4(1), Ad::V4(1), 6, 1));
            f.touche(&p.1, &(Ad::V6(1), Ad::V6(1), 6, 1));
        }
        f
    }
    fn ranger(&mut self, sec: &str, n: &str, o: HashMap<String, Vec<String>>) {
        let v = |k: &str| o.get(k).map_or("", |l| l[0].as_str());
        let neuf = |x: bool| assert!(x, "« {n} » défini deux fois dans {sec}");
        match sec {
            "firewall address" => {
                let x = match v("type") {
                    "fqdn" => Obj::Dns,
                    "iprange" => Obj::Q(quatre(v("start-ip")), quatre(v("end-ip"))),
                    _ => { let (a, m) = (quatre(v("subnet")), sw1tch::outils::mask2len(&o["subnet"][1]).unwrap()); Obj::Q(a, a + sw1tch::outils::taille(m) - 1) }
                };
                neuf(self.a4.insert(n.into(), x).is_none());
            }
            "firewall address6" => {
                let x = match v("type") {
                    "fqdn" => Obj::Dns,
                    "iprange" => Obj::S(seize(v("start-ip")), seize(v("end-ip"))),
                    // Sans « ip6 », l'objet vaudrait ::/0.
                    _ => { let (a, l) = cidr6(v("ip6")).unwrap(); let r = reseau6(a, l); assert_eq!(r.0, a); Obj::S(r.0, r.1) }
                };
                neuf(self.a6.insert(n.into(), x).is_none());
            }
            "firewall addrgrp" | "firewall addrgrp6" => {
                let t = if sec.ends_with('6') { &mut self.a6 } else { &mut self.a4 };
                assert!(o["member"].iter().all(|m| t.contains_key(m)), "membre absent : {n}");
                neuf(t.insert(n.into(), Obj::Groupe(o["member"].clone())).is_none());
            }
            "firewall service custom" => {
                let l = o.iter().filter(|x| x.0 != "comment").map(|(k, v)| format!("{k} {}", v.join(" "))).collect();
                neuf(self.svc.insert(n.into(), l).is_none());
            }
            "firewall service group" => neuf(self.sgrp.insert(n.into(), o["member"].clone()).is_none()),
            "firewall policy" => {
                let id = n.parse().unwrap();
                assert!(self.pol.iter().all(|p| p.0 != id && p.1["name"] != o["name"]), "politique {id} : numéro ou nom repris");
                self.pol.push((id, o));
            }
            "router static6" | "firewall ippool" | "firewall vip" => {}
            x => panic!("section {x}"),
        }
    }
    fn service(&self, n: &str, p: i64, k: i64) -> bool {
        if n == "ALL" {
            return true;
        }
        if let Some(g) = self.sgrp.get(n) {
            return g.iter().map(|m| self.service(m, p, k)).fold(false, |x, y| x | y);
        }
        let l = self.svc.get(n).unwrap_or_else(|| panic!("service « {n} » non défini"));
        let v = |c: &str| l.iter().find_map(|x| x.strip_prefix(&format!("{c} ")));
        match v("protocol") {
            Some("ICMP") => p == 1 && v("icmptype").is_none_or(|t| t.parse() == Ok(k)),
            Some("ICMP6") => p == 58 && v("icmptype").is_none_or(|t| t.parse() == Ok(k)),
            Some("IP") => v("protocol-number").unwrap().parse() == Ok(p),
            _ => [(6, "tcp"), (17, "udp"), (132, "sctp")].iter().any(|(q, c)| *q == p && v(&format!("{c}-portrange")).is_some_and(|l| l.split(' ').any(|x| {
                let (a, b) = x.split_once('-').unwrap_or((x, x));
                a.parse::<i64>().unwrap() <= k && k <= b.parse::<i64>().unwrap()
            }))),
        }
    }
    fn touche(&self, o: &HashMap<String, Vec<String>>, (s, d, p, k): &Paquet) -> bool {
        let six = matches!(s, Ad::V6(_));
        let t = if six { &self.a6 } else { &self.a4 };
        let cote = |c: &str, a: Ad| {
            let cle = if six { format!("{c}6") } else { c.to_string() };
            let Some(l) = o.get(&cle) else { return false };
            l.iter().map(|n| dans(t, n, a)).fold(false, |x, y| x | y) != (o.contains_key(&format!("{cle}-negate")) || o.contains_key(&format!("{c}-negate")))
        };
        let svc = o["service"].iter().map(|n| self.service(n, *p, *k)).fold(false, |x, y| x | y);
        cote("srcaddr", *s) & cote("dstaddr", *d) & svc
    }
    fn juge(&self, p: &Paquet) -> (usize, bool) {
        self.pol.iter().find(|(_, o)| !o.contains_key("status") && self.touche(o, p)).map_or((0, false), |(i, o)| (*i, o["action"][0] == "accept"))
    }
}

/* ---------- confs d'essai ---------- */

fn noms(l: &[&str]) -> Vec<String> {
    l.iter().map(|x| x.to_string()).collect()
}
fn regle(id: &str, pass: bool, src: &[&str], dst: &[&str], svc: &[&str]) -> Regle {
    Regle { id: id.into(), name: format!("r{id}"), pass, src: noms(src), dst: noms(dst), svc: noms(svc), ..Default::default() }
}
fn regle6(id: &str, pass: bool, src: &[&str], dst: &[&str], svc: &[&str]) -> Regle6 {
    Regle6::new(regle(id, pass, &[], &[], svc), (noms(src), false), (noms(dst), false))
}
fn sauf(mut r: Regle6, src: bool, dst: bool) -> Regle6 {
    (r.src_neg, r.dst_neg) = (src, dst);
    r
}
/// `srv` et `www` existent dans les deux familles, comme le groupe `G`. `dns` est un nom.
fn base(fgt: bool) -> (Ir, Ir6) {
    let (mut ir, mut six) = (Ir { fgt, ..Default::default() }, Ir6 { etat: Etat6::Actif, ..Default::default() });
    for (n, g) in [("lan4", Genre::Ip(167772160, 167772415)), ("srv", Genre::Ip(167772161, 167772161)), ("dns", Genre::Fqdn("www.example.com".into())), ("marque", Genre::Bad(ADRESSE_V6.into()))] {
        ir.addr.set(n, Addr::new(n, g, ""));
    }
    let iv = |s: &str| { let (a, l) = cidr6(s).unwrap(); reseau6(a, l) };
    for (n, x) in [("lan6", "2001:db8:1::/64"), ("dmz6", "2001:db8:2::/64"), ("srv", "2001:db8:2::1"), ("marque", "2001:db8:1::7"), ("tout6", "::/0"), ("moitie", "::/1"), ("fin", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")] {
        let (a, b) = iv(x);
        six.addr.set(n, Addr6::new(n, Genre6::Ip(a, b), "objet \"v6\"\nfin"));
    }
    six.addr.set("plage", Addr6::new("plage", Genre6::Ip(seize("2001:db8:1::10"), seize("2001:db8:1::20")), ""));
    six.addr.set("flou", Addr6::new("flou", Genre6::Bad("type inconnu".into()), ""));
    let g = |l: &[&str]| Groupe { members: noms(l), comment: String::new() };
    ir.agrp.set("G", g(&["lan4", "srv"]));
    for (n, l) in [("G", &["lan6", "srv"][..]), ("imbrique", &["G", "dmz6"]), ("avec_dns", &["lan6", "dns"]), ("avec_tout", &["lan6", "tout6"]), ("avec_flou", &["lan6", "flou"]), ("rond", &["rond", "lan6"])] {
        six.agrp.set(n, g(l));
    }
    for (n, l) in [("web", vec![Atom::new(6, 80, 80), Atom::new(6, 443, 443)]), ("ssh", vec![Atom::new(6, 22, 22)]), ("ping", vec![Atom::new(1, 8, 8)]), ("gre", vec![Atom::new(47, 0, 65535)]), ("mele", vec![Atom::new(1, 8, 8), Atom::new(6, 8080, 8090), Atom::new(17, 53, 53)])] {
        ir.svc.set(n, Svc::new(n, l, ""));
    }
    ir.svc.set("ping6", Svc { why: Some(SERVICE_V6.into()), ..Svc::new("ping6", vec![], "") });
    for (n, a) in [("ping6", Atom::new(58, 128, 128)), ("tout_icmp6", Atom::new(58, 0, 255)), ("erreurs6", Atom::new(58, 1, 4))] {
        six.svc.set(n, Svc::new(n, vec![a], ""));
    }
    ir.sgrp.set("S", g(&["ssh", "web", "ping"]));
    six.sgrp.set("S", g(&["ssh", "web", "ping6"]));
    ir.rules = vec![regle("1", true, &["lan4"], &["srv"], &["web"]), regle("2", false, &["lan4"], &["dns"], &["any"]), regle("3", true, &["any"], &["any"], &["any"])];
    (ir, six)
}
fn pret(mut ir: Ir, six: Ir6, regles: Vec<Regle6>) -> Ir {
    ir.six = Some(Box::new(Ir6 { rules: regles, ..six }));
    ir.completer();
    completer6(&mut ir);
    ir
}
fn vers_sns(ir: &Ir) -> Sortie {
    let mut s = ecrit_sns::ecrire(ir, false, 9);
    six::ecrit_sns::ecrire(ir, &mut s, false, 9);
    s
}
fn vers_fgt(ir: &Ir, branche: (u32, u32)) -> Sortie {
    let mut s = ecrit_fgt::ecrire(ir, false);
    six::ecrit_fgt::ecrire(ir, &mut s, false, branche);
    s
}
fn dit(t: &Trace, m: &str) -> bool {
    t.flags.iter().any(|f| f.sev == "manual" && f.msg.contains(m))
}
fn trace<'a>(s: &'a Sortie, de: &str) -> &'a Trace {
    s.trace.iter().find(|t| t.de == de).unwrap()
}
/// Adresses aux bords de chaque objet, et quelques autres.
fn adresses6() -> Vec<Ad> {
    let mut o = vec![0, 1, MAX6, MAX6 >> 1, 1 << 127, seize("2600::1"), seize("2001:db8:1::42"), six_dns()];
    for (a, b) in [("2001:db8:1::", 64), ("2001:db8:2::", 64), ("2001:db8:2::1", 128), ("2001:db8:1::7", 128)].map(|(a, l)| reseau6(seize(a), l)).into_iter().chain([(seize("2001:db8:1::10"), seize("2001:db8:1::20"))]) {
        o.extend([a - 1, a, b, b + 1]);
    }
    o.into_iter().map(Ad::V6).collect()
}
fn six_dns() -> u128 {
    if let Ad::V6(n) = DNS[1] { n } else { unreachable!() }
}
const SERVICES: [(i64, i64); 13] = [(6, 80), (6, 443), (6, 22), (6, 8085), (6, 9), (17, 53), (17, 54), (58, 128), (58, 1), (58, 4), (58, 5), (47, 0), (132, 80)];
/// Ce que les règles lues disent d'un paquet IPv6. Un « ping » IPv4 n'y vaut rien.
fn attendu(ir: &Ir, (s, d, p, k): &Paquet) -> Option<(String, bool)> {
    let six = ir.six.as_ref().unwrap();
    let res = Resolveur6::new(ir, six);
    let cote = |l: &[String], nie: bool, a: &Ad| {
        let Ad::V6(n) = a else { unreachable!() };
        let c = res.cote(l, false);
        (c.iv.iter().any(|v| v.0 <= *n && *n <= v.1) || (DNS.contains(a) && c.noms.iter().any(|x| x.starts_with("fqdn:")))) != nie
    };
    six.rules.iter().find(|r| r.base.on && !r.base.vide && cote(&r.src, r.src_neg, s) && cote(&r.dst, r.dst_neg, d) && res.svcs(&r.base.svc).is_none_or(|l| l.iter().any(|a| a.p == *p && a.a <= *k && *k <= a.b)))
        .map(|r| (r.id(), r.base.pass))
}
fn paquets6() -> Vec<Paquet> {
    let l = adresses6();
    l.iter().flat_map(|&s| l.iter().flat_map(move |&d| SERVICES.iter().map(move |&(p, k)| (s, d, p, k)))).collect()
}
fn paquets4() -> Vec<Paquet> {
    let l: Vec<Ad> = [0, 1, 167772159, 167772160, 167772161, 167772162, 167772415, 167772416, 4294967295].into_iter().map(Ad::V4).chain([DNS[0]]).collect();
    l.iter().flat_map(|&s| l.iter().flat_map(move |&d| [(6, 80), (6, 22), (17, 53), (1, 8), (1, 0), (47, 0)].into_iter().map(move |(p, k)| (s, d, p, k)))).collect()
}
/// Numéro annoncé au rapport, pour une règle.
fn annonce(s: &Sortie, de: &str) -> std::ops::RangeInclusive<usize> {
    let v: Vec<usize> = trace(s, de).vers.split(' ').filter_map(|x| x.parse().ok()).collect();
    v[0]..=*v.last().unwrap()
}
/// Le texte écrit décide comme les règles lues, dans les deux familles, et le rapport cite les bons numéros.
fn comparer(ir: &Ir) {
    let sans = Ir { six: None, ..ir.clone() };
    let (s, s0) = (vers_sns(ir), ecrit_sns::ecrire(&sans, false, 9));
    let (e, e0) = (Sns::lire(&s.fichiers[0].texte), Sns::lire(&s0.fichiers[0].texte));
    let k = e.regles.len() - e0.regles.len();
    for p in paquets4() {
        let (n, pass) = e0.juge(&p);
        assert_eq!(e.juge(&p), (if n == 0 { 0 } else { n + k }, pass), "IPv4 changé : {p:?}\n{}", s.fichiers[0].texte);
    }
    let fortis: Vec<(Sortie, Fgt)> = [(7, 6), (7, 2), (7, 0)].iter().map(|&b| vers_fgt(ir, b)).map(|s| { let f = Fgt::lire(&s.fichiers[0].texte); (s, f) }).collect();
    let f0 = ecrit_fgt::ecrire(&sans, false);
    let f0 = Fgt::lire(&f0.fichiers[0].texte);
    for (_, f) in &fortis {
        for p in paquets4() {
            assert_eq!(f.juge(&p), f0.juge(&p), "{p:?}");
        }
    }
    for p in paquets6() {
        let x = attendu(ir, &p);
        let (n, pass) = e.juge(&p);
        assert_eq!(pass, x.as_ref().is_some_and(|x| x.1), "Stormshield : {p:?} pris par {x:?}, règle {n}\n{}", s.fichiers[0].texte);
        // Sans règle lue : c'est la fermeture qui bloque, jamais une règle IPv4.
        match &x {
            Some((id, _)) => assert!(annonce(&s, id).contains(&n), "{p:?} : règle {n}, {id} annoncée en {}", trace(&s, id).vers),
            None => assert!(n == k || n == k - 1, "{p:?} : règle {n}"),
        }
        for (s, f) in &fortis {
            let (n, pass) = f.juge(&p);
            assert_eq!(pass, x.as_ref().is_some_and(|x| x.1), "FortiGate : {p:?} pris par {x:?}, politique {n}\n{}", s.fichiers[0].texte);
            if let Some((id, _)) = &x {
                assert!(annonce(s, id).contains(&n), "{p:?} : politique {n}, {id}");
            }
        }
    }
}

/* ---------- les deux cibles ---------- */

#[test]
fn chaque_forme_d_adresse_et_de_service() {
    let (ir, six) = base(true);
    for l in [&["lan6"][..], &["srv"], &["marque"], &["plage"], &["G"], &["imbrique"], &["avec_tout"], &["tout6"], &["any"], &["moitie"], &["fin"], &["rond"], &["lan6", "dmz6"], &["G", "imbrique"]] {
        for nie in [false, true] {
            let r = vec![sauf(regle6("4", true, l, &["any"], &["web"]), nie, false), sauf(regle6("5", true, &["any"], l, &["any"]), false, nie)];
            comparer(&pret(ir.clone(), six.clone(), r));
        }
    }
    for l in [&["web"][..], &["ping6"], &["tout_icmp6"], &["erreurs6"], &["S"], &["mele"], &["gre"], &["ssh", "ping6"], &["mele", "gre", "S"], &["any"]] {
        for pass in [true, false] {
            comparer(&pret(ir.clone(), six.clone(), vec![regle6("4", pass, &["lan6"], &["any"], l), regle6("5", !pass, &["any"], &["any"], &["any"])]));
        }
    }
}
/// Des politiques tirées au sort, toujours les mêmes, avec blocages, négations et noms DNS mêlés.
#[test]
fn politiques_au_hasard() {
    let (ir, six) = base(true);
    let mut g = 12345u64;
    let mut h = |n: usize| { g = g.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (g >> 33) as usize % n };
    let adr = ["any", "lan6", "dmz6", "srv", "marque", "plage", "G", "imbrique", "avec_tout", "dns", "avec_dns"];
    let svc = ["any", "web", "ssh", "ping6", "erreurs6", "S", "mele", "gre"];
    for _ in 0..60 {
        let mut l = vec![];
        for k in 0..5 {
            let s: Vec<&str> = (0..1 + h(2)).map(|_| adr[h(adr.len())]).collect();
            // Un nom DNS des deux côtés change la règle : il a son propre essai.
            let d: Vec<&str> = (0..1 + h(2)).map(|_| adr[h(adr.len() - 2)]).collect();
            let v: Vec<&str> = (0..1 + h(2)).map(|_| svc[h(svc.len())]).collect();
            let mut r = regle6(&format!("{}", k + 10), h(2) == 0, &s, &d, &v);
            r.base.on = h(6) != 0;
            l.push(sauf(r, h(4) == 0, h(4) == 0));
        }
        comparer(&pret(ir.clone(), six.clone(), l));
    }
}
/// Le rang d'un blocage décide de tout.
#[test]
fn blocage_avant_autorisation() {
    let (ir, six) = base(true);
    let ir = pret(ir, six, vec![regle6("4", false, &["marque"], &["any"], &["any"]), regle6("5", true, &["lan6"], &["any"], &["any"])]);
    comparer(&ir);
    let (marque, autre, d) = (Ad::V6(seize("2001:db8:1::7")), Ad::V6(seize("2001:db8:1::8")), Ad::V6(seize("2600::1")));
    for juge in [Sns::lire(&vers_sns(&ir).fichiers[0].texte).juge(&(marque, d, 6, 80)), Fgt::lire(&vers_fgt(&ir, (7, 6)).fichiers[0].texte).juge(&(marque, d, 6, 80))] {
        assert!(!juge.1 && juge.0 > 0);
    }
    assert!(Sns::lire(&vers_sns(&ir).fichiers[0].texte).juge(&(autre, d, 6, 80)).1);
}
#[test]
fn rien_d_utilisable_ne_devient_pas_any() {
    let (ir, six) = base(true);
    // Un blocage gardé en partie, une règle sans objet IPv6, une négation de tout.
    let l = vec![regle6("4", false, &["flou", "lan6"], &["any"], &["web"]), regle6("5", true, &["lan4"], &["any"], &["any"]), sauf(regle6("6", true, &["any"], &["any"], &["any"]), true, false), regle6("7", true, &["lan6"], &["any"], &["ping"]), regle6("8", false, &["avec_flou"], &["any"], &["ssh"])];
    let ir = pret(ir, six, l);
    comparer(&ir);
    for s in [vers_sns(&ir), vers_fgt(&ir, (7, 6))] {
        assert_eq!(trace(&s, "4 (IPv6)").effet, "Blocage incomplet");
        for de in ["5 (IPv6)", "6 (IPv6)", "7 (IPv6)"] {
            assert!(trace(&s, de).a_regler() && trace(&s, de).effet == "Flux coupé", "{:?}", trace(&s, de));
        }
        assert!(s.fichiers[0].texte.contains("A_COMPLETER_v6"));
        assert!(s.points.iter().any(|p| p.lieu == "Groupe avec_flou (IPv6)"));
    }
}
/// Une règle posée sans passer par `completer6` : l'écriture a ses propres gardes.
#[test]
fn gardes_de_l_ecriture() {
    let (mut ir, mut six) = base(true);
    six.rules = vec![regle6("4", true, &[], &["any"], &["any"]), regle6("5", true, &["flou"], &["lan6"], &["any"]), regle6("6", true, &["lan6"], &["inconnu"], &["any"]), regle6("7", true, &["lan6"], &["any"], &["inconnu"]), sauf(regle6("8", true, &["avec_flou"], &["any"], &["any"]), true, false)];
    ir.six = Some(Box::new(six));
    let (s, f) = (vers_sns(&ir), vers_fgt(&ir, (7, 6)));
    let (x, y) = (Sns::lire(&s.fichiers[0].texte), Fgt::lire(&f.fichiers[0].texte));
    for p in paquets6() {
        assert!(!x.juge(&p).1 && !y.juge(&p).1, "{p:?}");
    }
    for t in s.trace.iter().chain(&f.trace).filter(|t| t.de.contains("IPv6")) {
        assert!(t.a_regler() && t.effet == "Flux coupé", "{t:?}");
    }
}
#[test]
fn meme_nom_dans_les_deux_familles() {
    let (ir, six) = base(true);
    let ir = pret(ir, six, vec![regle6("4", true, &["G"], &["srv"], &["S"])]);
    comparer(&ir);
    for s in [vers_sns(&ir), vers_fgt(&ir, (7, 6))] {
        let t = &s.fichiers[0].texte;
        for n in ["srv_v6", "G_v6"] {
            assert!(t.contains(n), "{n}\n{t}");
        }
        assert!(s.renommes.contains(&("srv".into(), "srv_v6".into())));
        // L'objet lu comme « IPv6 seul » n'est pas un objet IPv4 : il garde son nom.
        assert!(!t.contains("marque_v6"));
    }
    // Et dans l'autre sens : « srv_v6 » est déjà pris par l'utilisateur.
    let (mut ir, six) = base(true);
    ir.addr.set("SRV_V6", Addr::new("SRV_V6", Genre::Ip(5, 5), ""));
    ir.rules.push(regle("9", true, &["SRV_V6"], &["any"], &["any"]));
    ir.addr.set("Tout_IPv6", Addr::new("Tout_IPv6", Genre::Ip(6, 6), ""));
    ir.rules.push(regle("10", true, &["Tout_IPv6"], &["any"], &["any"]));
    comparer(&pret(ir, six, vec![regle6("4", true, &["any"], &["srv"], &["any"])]));
}

/* ---------- FortiGate ---------- */

#[test]
fn politiques_v4_inchangees() {
    let (ir, six) = base(false);
    let sans = ecrit_fgt::ecrire(&ir, false);
    let avec = vers_fgt(&pret(ir, six, vec![regle6("4", true, &["lan6"], &["any"], &["web", "ping6"]), regle6("5", false, &["any"], &["any"], &["any"])]), (7, 6));
    let pol = |t: &str| t[t.find("config firewall policy").unwrap()..].to_string();
    assert!(pol(&avec.fichiers[0].texte).starts_with(&pol(&sans.fichiers[0].texte)));
    assert_eq!(avec.trace.iter().map(|t| t.vers.as_str()).collect::<Vec<_>>(), ["Politique 1", "Politique 2", "Politique 3", "Politique 4", "Politique 5"]);
    let six = pol(&avec.fichiers[0].texte)[pol(&sans.fichiers[0].texte).len()..].to_string();
    for x in ["nat enable", "srcaddr \"", "dstaddr \"", "match-vip", "ip6-allowaccess"] {
        assert!(!six.contains(x), "{x}\n{six}");
    }
    assert!(six.contains("    edit 4\n        set name \"r4_v6\"\n") && six.contains("set srcaddr6 \"lan6\"\n        set dstaddr6 \"all\"\n"));
}
#[test]
fn negation_selon_la_branche() {
    let (ir, six) = base(false);
    let l = vec![sauf(regle6("4", true, &["lan6"], &["any"], &["any"]), true, false), sauf(regle6("5", false, &["any"], &["dns"], &["any"]), false, true)];
    let ir = pret(ir, six, l);
    let t = |b| vers_fgt(&ir, b);
    let (neuf, milieu, vieux) = (t((7, 4)), t((7, 2)), t((7, 0)));
    assert!(neuf.fichiers[0].texte.contains("srcaddr6 \"lan6\"") && neuf.fichiers[0].texte.contains("set srcaddr6-negate enable") && neuf.fichiers[0].texte.contains("set dstaddr6-negate enable"));
    assert!(trace(&neuf, "5 (IPv6)").flags.iter().all(|f| f.sev != "manual"));
    for s in [&milieu, &vieux] {
        assert!(s.fichiers[0].texte.contains("set srcaddr6 \"Sauf_lan6\"") && !s.fichiers[0].texte.contains("srcaddr6-negate") && !s.fichiers[0].texte.contains("srcaddr-negate"));
    }
    // Un nom DNS n'a pas de complément : l'option de la branche, et une alerte là où elle peut manquer.
    assert!(vieux.fichiers[0].texte.contains("set dstaddr-negate enable") && milieu.fichiers[0].texte.contains("set dstaddr6-negate enable"));
    assert!(trace(&milieu, "5 (IPv6)").a_regler() && trace(&milieu, "5 (IPv6)").effet.starts_with("Blocage"));
}
/// Rien en IPv6 sous 6.4, et tout est dit : un blocage perdu donne le code 2.
#[test]
fn fortios_trop_ancien() {
    let (ir, mut six) = base(false);
    six.routes.push(route("2001:db8:9::/48", Some("2001:db8:2::9"), "dmz", 10));
    let ir = pret(ir, six, vec![regle6("4", false, &["lan6"], &["any"], &["any"]), regle6("5", true, &["any"], &["any"], &["web"])]);
    let (avant, s) = (ecrit_fgt::ecrire(&ir, false), vers_fgt(&ir, (6, 2)));
    for (a, b) in avant.fichiers.iter().zip(&s.fichiers) {
        assert_eq!(a.texte, b.texte);
    }
    assert!(trace(&s, "4 (IPv6)").a_regler() && trace(&s, "4 (IPv6)").effet == "Blocage absent");
    assert!(trace(&s, "5 (IPv6)").a_regler() && trace(&s, "5 (IPv6)").effet == "Flux coupé");
    assert!(s.points.iter().any(|p| p.sev == "manual" && p.msg.contains("2 règle(s)") && p.msg.contains("2001:db8:9::/48")));
    assert!(vers_fgt(&ir, (6, 4)).fichiers[0].texte.contains("srcaddr6"));
    // Les interfaces non plus.
    let (ir, points) = (avec_ifaces(ir), &mut vec![]);
    assert!(!ecrit_ifs::fortigate(&ir, false, points).texte.contains("ipv6"));
    assert!(points.iter().any(|p| p.sev == "manual" && p.msg.contains("FortiOS avant 6.4") && p.msg.contains("port1, port2")));
}
#[test]
fn internet_en_ipv6() {
    let (mut ir, six) = base(false);
    ir.ifaces.set("wan", Iface { name: "wan".into(), wan: true, genre: TypeIf::Port, ..Default::default() });
    ir.ifaces.set("lan", Iface { name: "lan".into(), genre: TypeIf::Port, ..Default::default() });
    let l = || vec![regle6("4", true, &["lan6"], &["internet"], &["any"]), regle6("5", false, &["any"], &["internet", "dmz6"], &["ssh"])];
    // Réseaux internes inconnus : limité à l'interface WAN, sinon signalé.
    let s = vers_fgt(&pret(ir.clone(), six.clone(), l()), (7, 6));
    assert!(s.fichiers[0].texte.contains("set dstintf \"wan\"\n        set action accept\n        set srcaddr6 \"lan6\"\n        set dstaddr6 \"all\""));
    assert!(trace(&s, "5 (IPv6)").effet == "Blocage absent" && trace(&s, "5 (IPv6)").a_regler());
    // Connus : exactement le reste d'IPv6, quel que soit le rang dans la liste.
    let mut six = six;
    six.ifaces.set("lan", Iface6 { adresses: vec![cidr6("2001:db8:1::1/64").unwrap()], ..Default::default() });
    let s = vers_fgt(&pret(ir.clone(), six.clone(), l()), (7, 6));
    let f = Fgt::lire(&s.fichiers[0].texte);
    let (lan, srv, dehors) = (Ad::V6(seize("2001:db8:1::5")), Ad::V6(seize("2001:db8:2::5")), Ad::V6(seize("2600::1")));
    assert!(f.juge(&(lan, dehors, 6, 22)).1 && !f.juge(&(lan, lan, 6, 22)).1);
    assert!(f.touche(&f.pol.last().unwrap().1, &(lan, srv, 6, 22)) && !f.touche(&f.pol.last().unwrap().1, &(lan, lan, 6, 22)));
    // Ni réseau interne ni WAN : accès élargi, et dit.
    ir.ifaces = Default::default();
    six.ifaces = Default::default();
    let s = vers_fgt(&pret(ir, six, l()), (7, 6));
    assert!(trace(&s, "4 (IPv6)").effet == "Accès élargi" && dit(trace(&s, "4 (IPv6)"), "ACCÈS ÉLARGI"));
}
fn route(net: &str, gw: Option<&str>, ifc: &str, distance: i64) -> Route6 {
    let (net, len) = cidr6(net).unwrap();
    Route6 { on: true, net, len, gw: gw.map(seize), ifc: ifc.into(), blackhole: false, distance, comment: String::new() }
}
fn avec_ifaces(mut ir: Ir) -> Ir {
    for (n, a) in [("port1", &["2001:db8:2::f/64", "2001:db8:3::f/64", "fe80::1/64"][..]), ("port2", &["2001:db8:1::f/64"])] {
        ir.ifaces.set(n, Iface { name: n.into(), to: n.into(), genre: TypeIf::Port, ipv6: true, ..Default::default() });
        ir.six.as_mut().unwrap().ifaces.set(n, Iface6 { adresses: a.iter().map(|x| cidr6(x).unwrap()).collect(), ..Default::default() });
    }
    ir
}
#[test]
fn routes_et_interfaces_deduites() {
    let (ir, mut six) = base(false);
    six.routes = vec![
        route("::/0", Some("2001:db8:2::1"), "", 10), route("2001:db8:7::/48", Some("fe80::9"), "port2", 20), route("2001:db8:8::/48", Some("fe80::9"), "", 10),
        Route6 { blackhole: true, ..route("2001:db8:a::/48", None, "", 254) }, Route6 { on: false, ..route("2001:db8:b::/48", Some("2001:db8:1::9"), "", 10) }, route("2001:db8:c::/48", None, "tun", 10),
    ];
    let mut ir = avec_ifaces(pret(ir, six, vec![regle6("4", true, &["lan6"], &["srv"], &["web"]), regle6("5", false, &["lan6"], &["srv"], &["any"])]));
    ir.tunnels.push(sw1tch::vpn::Tunnel { nom: "tun".into(), ..Default::default() });
    let s = vers_fgt(&ir, (7, 6));
    let r = &s.fichiers[1].texte;
    for x in ["dst ::/0\n        set gateway 2001:db8:2::1\n        set device \"port1\"\n    next", "dst 2001:db8:7::/48\n        set gateway fe80::9\n        set device \"port2\"\n        set distance 20", "dst 2001:db8:a::/48\n        set blackhole enable\n        set distance 254", "dst 2001:db8:b::/48\n        set gateway 2001:db8:1::9\n        set device \"port2\"\n        set status disable", "dst 2001:db8:c::/48\n        set blackhole enable\n    next"] {
        assert!(r.contains(x), "{x}\n{r}");
    }
    assert!(r.contains("config router static6\n") && !r.contains("tun"));
    assert!(s.points.iter().any(|p| p.sev == "manual" && p.lieu == "Route 2001:db8:c::/48") && s.points.iter().any(|p| p.lieu == "Route 2001:db8:8::/48" && p.msg.contains("device")));
    // L'autorisation suit le routage IPv6. Le blocage reste partout.
    let t = &s.fichiers[0].texte;
    assert!(t.contains("set srcintf \"port2\"\n        set dstintf \"port1\"\n        set action accept\n        set srcaddr6") && t.contains("set srcintf \"any\"\n        set dstintf \"any\"\n        set action deny\n        set srcaddr6"));
}

/* ---------- interfaces ---------- */

/// Un port qui n'a qu'une adresse IPv6 est écrit. Une adresse reçue du réseau est signalée, pas inventée.
#[test]
fn ports_en_ipv6() {
    let (ir, six) = base(false);
    let mut ir = avec_ifaces(pret(ir, six, vec![]));
    ir.ifaces.set("port3", Iface { name: "port3".into(), to: "port3".into(), genre: TypeIf::Port, ipv6: true, ..Default::default() });
    ir.ifaces.set("port4", Iface { name: "port4".into(), to: "port4".into(), genre: TypeIf::Port, refus: Some("adresse double".into()), ..Default::default() });
    ir.ifaces.set("port5", Iface { name: "port5".into(), to: "port5".into(), genre: TypeIf::Port, ipv6: true, ..Default::default() });
    let x = ir.six.as_mut().unwrap();
    x.ifaces.set("port3", Iface6 { auto: Some("DHCPv6".into()), notes: vec!["annonces de routeur".into()], ..Default::default() });
    x.ifaces.set("port4", Iface6 { adresses: vec![cidr6("2001:db8:4::1/64").unwrap()], ..Default::default() });
    let mut p = vec![];
    let t = ecrit_ifs::fortigate(&ir, true, &mut p).texte;
    assert!(t.contains("    edit \"port1\"\n        config ipv6\n            set ip6-mode static\n            set ip6-address 2001:db8:2::f/64\n            config ip6-extra-addr\n                edit 2001:db8:3::f/64\n                next\n            end\n        end\n    next\n"), "{t}");
    assert_eq!(t.lines().filter(|l| l.trim_start().starts_with("config ")).count(), t.lines().filter(|l| l.trim() == "end").count());
    for x in ["ip6-allowaccess", "fe80", "port3", "2001:db8:4::1"] {
        assert!(!t.contains(x), "{x}");
    }
    let dit = |p: &[Point], lieu: &str, m: &str| p.iter().any(|x| x.sev == "manual" && x.lieu == lieu && x.msg.contains(m));
    assert!(dit(&p, "Interface port3", "DHCPv6") && dit(&p, "Interface port3", "annonces de routeur") && dit(&p, "Interfaces", "non écrites") == dit(&p, "Interfaces", "xx"));
    assert!(dit(&p, "Interfaces", "ne sont pas écrites : port4.") && dit(&p, "Interfaces", "Adresses IPv6 non reprises : port5."), "{p:?}");

    for (n, c) in [("port1", "in"), ("port2", "dmz1"), ("port3", "dmz2")] {
        ir.ifaces.get_mut(n).unwrap().to = c.into();
    }
    let t = ecrit_ifs::stormshield(&ir, &mut vec![]).texte;
    for x in ["CONFIG NETWORK INTERFACE UPDATE ifname=ethernet1 ", "CONFIG NETWORK INTERFACE IPV6 ADDRESS ADD ifname=ethernet1 address=2001:db8:2::f mask=64\n", "CONFIG NETWORK INTERFACE IPV6 ADDRESS ADD ifname=ethernet1 address=2001:db8:3::f mask=64\n", "ifname=ethernet2 address=2001:db8:1::f mask=64\n"] {
        assert!(t.contains(x), "{x}\n{t}");
    }
    assert!(!t.contains("fe80") && !t.contains("ethernet3") && !t.contains("IPV6 STATE"));
}

/* ---------- Stormshield ---------- */

const V6: Paquet = (Ad::V6(0x2600 << 112 | 1), Ad::V6(0x2001_0db8_0001 << 80 | 5), 6, 443);

/// Une règle IPv4 « any vers any » ne doit pas laisser passer IPv6, avec ou sans règle IPv6.
#[test]
fn fermeture_toujours_ecrite() {
    for (etat, l) in [(Etat6::Actif, vec![]), (Etat6::Inactif, vec![regle6("3", true, &["any"], &["any"], &["any"])]), (Etat6::Actif, vec![regle6("4", true, &["lan6"], &["any"], &["web"])])] {
        let (ir, six) = base(true);
        let ir = pret(ir, Ir6 { etat, ..six }, l);
        assert!(Sns::lire(&ecrit_sns::ecrire(&ir, false, 9).fichiers[0].texte).juge(&V6).1, "sans le bloc, IPv6 passe");
        let s = vers_sns(&ir);
        comparer(&ir);
        let r: Vec<&str> = s.fichiers[0].texte.lines().filter(|l| l.contains("FILTER RULE INSERT")).collect();
        let k = r.len() - 3;
        assert!(r[k - 2].contains("action=block") && r[k - 2].contains("srctarget=Tout_IPv6 srcif=any dsttarget=any") && r[k - 1].contains("srctarget=any srcif=any dsttarget=Tout_IPv6"));
        assert!(!s.fichiers.iter().any(|f| f.texte.contains("IPV6 STATE")));
        let p = s.points.iter().find(|p| p.sev == "manual" && p.msg.contains("activer IPv6")).unwrap();
        assert!(p.msg.contains("irréversible"));
    }
}
/// Le contenu des règles IPv4 ne change pas. Seuls leurs numéros, dans la trace et dans les points.
#[test]
fn numeros_decales() {
    let (mut ir, six) = base(true);
    // Un tunnel coupé ajoute une « Règle 1 ».
    ir.tunnels.push(sw1tch::vpn::Tunnel { nom: "site".into(), refus: vec!["essai".into()], liens: vec![sw1tch::vpn::Lien { on: true, local: vec![(167772160, 167772415)], distant: vec![(167837696, 167837951)], ..Default::default() }], ..Default::default() });
    ir.rules[0].svc = noms(&["web", "gre"]);
    let avant = ecrit_sns::ecrire(&ir, false, 9);
    assert!(avant.points.iter().any(|p| p.msg.starts_with("Règle 1 ajoutée")) && avant.trace[0].vers == "Règles 2 à 3", "{:?}", avant.trace[0]);
    let ir = pret(ir, six, vec![regle6("4", true, &["lan6"], &["any"], &["web", "ping6"]), regle6("5", false, &["any"], &["any"], &["any"])]);
    let s = vers_sns(&ir);
    let lignes = |t: &str| t.lines().filter(|l| l.contains("RULE INSERT")).map(str::to_string).collect::<Vec<_>>();
    let (a, b) = (lignes(&avant.fichiers[0].texte), lignes(&s.fichiers[0].texte));
    let k = b.len() - a.len();
    assert_eq!((k, &b[k..]), (5, &a[..]));
    assert!(s.points.iter().any(|p| p.msg.starts_with("Règle 6 ajoutée")) && !s.points.iter().any(|p| p.msg.starts_with("Règle 1 ajoutée")));
    assert_eq!(s.trace.iter().map(|t| (t.de.as_str(), t.vers.as_str())).collect::<Vec<_>>(), [("1", "Règles 7 à 8"), ("2", "Règle 9"), ("3", "Règle 10"), ("4 (IPv6)", "Règles 1 à 2"), ("5 (IPv6)", "Règle 3")]);
    comparer(&ir);
}
/// Un nom DNS vaut pour les deux familles : des deux côtés, la règle IPv6 ouvrirait aussi IPv4.
#[test]
fn nom_dns_des_deux_cotes() {
    let (mut ir, six) = base(true);
    ir.rules.insert(0, regle("0", false, &["any"], &["any"], &["any"]));
    let mut nie = regle6("6", true, &["avec_dns"], &["dns"], &["ssh"]);
    nie.src_neg = true;
    let ir = pret(ir, six, vec![regle6("4", true, &["dns"], &["avec_dns"], &["web"]), regle6("5", false, &["dns"], &["dns"], &["any"]), nie, regle6("7", true, &["lan6"], &["dns"], &["gre"])]);
    let s = vers_sns(&ir);
    let e = Sns::lire(&s.fichiers[0].texte);
    for p in paquets4() {
        assert!(!e.juge(&p).1, "{p:?}\n{}", s.fichiers[0].texte);
    }
    for de in ["4 (IPv6)", "6 (IPv6)"] {
        assert!(trace(&s, de).effet == "Accès élargi" && dit(trace(&s, de), "ACCÈS ÉLARGI"));
    }
    assert_eq!(trace(&s, "5 (IPv6)").effet, "Blocage absent");
    assert!(trace(&s, "7 (IPv6)").effet != "Accès élargi" && e.juge(&(Ad::V6(seize("2001:db8:1::5")), DNS[1], 47, 0)).1);
    // Un seul objet DNS, sous son vrai nom.
    assert_eq!(s.fichiers[0].texte.matches("FQDN NEW name=www.example.com ").count(), 1);
}
#[test]
fn routes_stormshield() {
    let (ir, mut six) = base(true);
    six.routes = vec![
        route("::/0", Some("2001:db8:2::1"), "port1", 10), route("2001:db8:7::/48", Some("fe80::9"), "port2", 10), route("2001:db8:7::/48", Some("2001:db8:2::9"), "port1", 5),
        Route6 { on: false, ..route("2001:db8:b::/48", Some("2001:db8:1::9"), "", 10) }, route("2001:db8::/32", None, "tun", 10), route("2001:db8:9::1/128", Some("2001:db8:2::1"), "", 10), route("2001:db8:d::/48", Some("fe80::9"), "", 10),
    ];
    let mut ir = avec_ifaces(pret(ir, six, vec![regle6("4", true, &["any"], &["any"], &["any"])]));
    ir.tunnels.push(sw1tch::vpn::Tunnel { nom: "tun".into(), ..Default::default() });
    let s = vers_sns(&ir);
    let r = &s.fichiers[1].texte;
    for x in ["CONFIG OBJECT HOST NEW name=GW6_2001_db8_2__1 ipv6=2001:db8:2::1 resolve=static\n", "CONFIG NETWORK DEFAULTROUTE SET name=GW6_2001_db8_2__1 type=ipv6\n", "CONFIG OBJECT NETWORK NEW name=RT6_2001_db8_7___48 ipv6=2001:db8:7:: prefixlenv6=48\n", "ROUTE IPV6 ADD remote=RT6_2001_db8_7___48 interface=port1 gateway=GW6_2001_db8_2__9\n", "HOST NEW name=RT6_2001_db8_9__1 ipv6=2001:db8:9::1 "] {
        assert!(r.contains(x), "{x}\n{r}");
    }
    assert!(r.find("OBJECT ACTIVATE").unwrap() < r.find("CONFIG NETWORK").unwrap() && !r.contains("2001:db8:b::") && !r.contains("2001:db8:d::") && !r.contains("/32"));
    assert!(s.points.iter().any(|p| p.msg.contains("distance 10") && p.lieu == "Route 2001:db8:7::/48"));
    // Une route perdue dont le trafic suivrait la route par défaut.
    assert!(s.points.iter().any(|p| p.lieu == "Route 2001:db8:d::/48" && p.msg.starts_with(RISQUE)));
    // Les réseaux du tunnel sont bloqués, pas ceux qui sont raccordés ou routés ailleurs.
    let e = Sns::lire(&s.fichiers[0].texte);
    for (x, n) in [("2001:db8:55::1", 1), ("2001:db8:1::5", 2), ("2001:db8:2::5", 2), ("2001:db8:7::5", 2), ("2600::1", 2)] {
        assert_eq!(e.juge(&(V6.0, Ad::V6(seize(x)), 6, 80)).0, n, "{x}");
    }
    assert!(s.points.iter().any(|p| p.msg.starts_with("Règle 1 ajoutée") && p.msg.contains("IPv6")));
}
#[test]
fn csv_des_objets() {
    let (ir, six) = base(true);
    let ir = pret(ir, six, vec![regle6("4", true, &["lan6", "marque", "plage"], &["srv"], &["web"])]);
    let s = vers_sns(&ir);
    let c = &s.fichiers[2].texte;
    for x in ["\nnetwork,lan6,,,,2001:db8:1::,64,\"objet  v6 fin\"\n", "\nhost,marque,,2001:db8:1::7,static,,\"", "\nrange,plage,,,2001:db8:1::10,2001:db8:1::20,\"\"\n", "\ngroup,Tout_IPv6,\"Tout_IPv6_bas,Tout_IPv6_haut\","] {
        assert!(c.contains(x), "{x}\n{c}");
    }
    assert!(!c.contains("\n\n"));
}
#[test]
fn objets_inutilises_gardes() {
    let (ir, six) = base(true);
    let ir = pret(ir, six, vec![]);
    let mut s = ecrit_sns::ecrire(&ir, true, 9);
    six::ecrit_sns::ecrire(&ir, &mut s, true, 9);
    let mut f = ecrit_fgt::ecrire(&ir, true);
    six::ecrit_fgt::ecrire(&ir, &mut f, true, (7, 6));
    Sns::lire(&s.fichiers[0].texte);
    Fgt::lire(&f.fichiers[0].texte);
    for t in [&s.fichiers[0].texte, &f.fichiers[0].texte] {
        assert!(t.contains("dmz6") && t.contains("imbrique") && !t.contains("name=flou ") && !t.contains("\"flou\""));
    }
    assert!(f.fichiers[0].texte.contains("set protocol ICMP6\n        set icmptype 128"));
}
/// Les règles du routage dynamique gardent leur rang, mais après le bloc IPv6 : leurs objets valent pour les deux familles.
#[test]
fn routage_dynamique_apres_le_bloc() {
    let (ir, six) = base(true);
    let ir = pret(ir, six, vec![regle6("4", false, &["lan6"], &["any"], &["web", "ping6"])]);
    let mut f = vers_sns(&ir).fichiers;
    let avant = "CONFIG FILTER RULE INSERT index=9 position=1 type=filter state=on action=pass\n";
    f.push(Fichier { id: "bird-regles", nom: "x", label: "x", texte: avant.repeat(2) });
    six::ecrit_sns::apres_le_bloc(&mut f);
    // Deux lignes pour la règle, deux pour la fermeture.
    assert_eq!(f.last().unwrap().texte, avant.replace("position=1", "position=5").repeat(2));
}
/// Une interface interne à l'adresse inconnue : « internet » compte son réseau comme externe, des deux côtés.
#[test]
fn internet_sans_le_reseau_d_une_interface() {
    for auto in [None, Some("SLAAC".to_string())] {
        let (mut ir, mut six) = base(true);
        for (n, wan) in [("wan", true), ("lan", false), ("wifi", false)] {
            ir.ifaces.set(n, Iface { name: n.into(), wan, genre: TypeIf::Port, ..Default::default() });
        }
        six.ifaces.set("lan", Iface6 { adresses: vec![cidr6("2001:db8:1::1/64").unwrap()], ..Default::default() });
        if auto.is_some() {
            six.ifaces.set("wifi", Iface6 { auto: auto.clone(), ..Default::default() });
        }
        six.agrp.set("dehors", Groupe { members: noms(&["internet"]), comment: String::new() });
        six.agrp.set("loin", Groupe { members: noms(&["dehors", "dmz6"]), comment: String::new() });
        let l = vec![regle6("4", true, &["lan6"], &["loin"], &["web"]), regle6("5", false, &["any"], &["loin"], &["ssh"]), sauf(regle6("6", false, &["any"], &["internet"], &["ssh"]), false, true)];
        let sur = pret(ir, six, l);
        for s in [vers_sns(&sur), vers_fgt(&sur, (7, 6))] {
            let t = |n: &str| trace(&s, n);
            assert_eq!(t("4 (IPv6)").effet == "Accès élargi" && t("4 (IPv6)").a_regler() && dit(t("4 (IPv6)"), "wifi"), auto.is_some(), "{:#?}", t("4 (IPv6)"));
            assert_eq!(t("5 (IPv6)").flags.iter().any(|f| f.sev == "verify" && f.msg.contains("wifi")), auto.is_some(), "{:#?}", t("5 (IPv6)"));
            assert_eq!(t("6 (IPv6)").effet == "Blocage incomplet" && t("6 (IPv6)").a_regler() && dit(t("6 (IPv6)"), "wifi"), auto.is_some(), "{:#?}", t("6 (IPv6)"));
        }
    }
}

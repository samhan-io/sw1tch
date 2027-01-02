//! IPv6 : contrôle de la conf écrite, comparaison et retouches. Un écart non vu ici cacherait un accès ouvert.

use std::collections::HashMap;
use sw1tch::compare;
use sw1tch::controle::controler;
use sw1tch::json::J;
use sw1tch::modele::six::compare::comparer;
use sw1tch::modele::six::verif::{rejouer, verifier};
use sw1tch::modele::six::*;
use sw1tch::modele::*;
use sw1tch::retouche::{appliquer, lire_ops, Bilan};
use sw1tch::{convertir, exemples, lit_sns, rapport_pdf, Options};

fn a(s: &str) -> u128 {
    ip6(s).unwrap_or_else(|| panic!("{s}"))
}
fn noms(l: &[&str]) -> Vec<String> {
    l.iter().map(|x| x.to_string()).collect()
}
fn v6(ir: &mut Ir) -> &mut Ir6 {
    ir.six.as_mut().unwrap()
}
fn regle<'a>(ir: &'a mut Ir, id: &str) -> &'a mut Regle6 {
    v6(ir).rules.iter_mut().find(|r| r.base.id == id).unwrap()
}
fn r6(id: &str, pass: bool, src: &[&str], dst: &[&str], svc: &[&str]) -> Regle6 {
    Regle6::new(Regle { id: id.into(), pass, svc: noms(svc), ..Default::default() }, (noms(src), false), (noms(dst), false))
}
/// Réseau, hôte ou plage.
fn genre(t: &str) -> Genre6 {
    if let Some((x, y)) = t.split_once('-') {
        return Genre6::Ip(a(x), a(y));
    }
    let (n, l) = cidr6(t).unwrap();
    let v = reseau6(n, l);
    Genre6::Ip(v.0, v.1)
}
fn objets(ir: &mut Ir) {
    for (n, t) in [("lan6", "2001:db8:1::/64"), ("poste", "2001:db8:1::66"), ("srv", "2001:db8:3::10"), ("srv2", "2001:db8:3::11"), ("plage", "2001:db8:1::10-2001:db8:1::20"), ("dehors", "2a00:1450::/32")] {
        v6(ir).addr.set(n, Addr6::new(n, genre(t), ""));
    }
    v6(ir).agrp.set("srvs", Groupe { members: noms(&["srv", "srv2"]), comment: String::new() });
    v6(ir).svc.set("ping6", Svc::new("ping6", vec![Atom::new(ICMP6, 128, 128)], ""));
    for (n, p, x, y) in [("web", 6, 443, 443), ("rdp", 6, 3389, 3389), ("haut", 6, 1024, 2048), ("dns", 17, 53, 53)] {
        ir.svc.set(n, Svc::new(n, vec![Atom::new(p, x, y)], ""));
    }
    ir.addr.set("site", Addr::new("site", Genre::Fqdn("www.example.com".into()), ""));
    ir.addr.set("quatre", Addr::new("quatre", Genre::Ip(167772161, 167772161), ""));
}
/// Conf lue : blocages au milieu des autorisations, dont l'ordre compte.
fn lue(de_fgt: bool) -> Ir {
    let mut ir = Ir { fgt: de_fgt, six: Some(Box::new(Ir6 { etat: Etat6::Actif, ..Default::default() })), ..Default::default() };
    for (n, to, wan, ip) in [("lan", "port2", false, "2001:db8:1::1/64"), ("dmz", "port3", false, "2001:db8:3::1/64"), ("wan", "port1", true, "2001:db8:f::2/64")] {
        ir.ifaces.set(n, Iface { name: n.into(), to: to.into(), wan, ..Default::default() });
        v6(&mut ir).ifaces.set(n, Iface6 { adresses: vec![cidr6(ip).unwrap()], ..Default::default() });
    }
    v6(&mut ir).routes.push(Route6 { on: true, net: 0, len: 0, gw: Some(a("2001:db8:f::1")), ifc: String::new(), blackhole: false, distance: 10, comment: String::new() });
    objets(&mut ir);
    let mut nie = r6("6", true, &["lan6"], &["srvs"], &["haut"]);
    nie.dst_neg = true;
    let mut dmz = r6("5", true, &["any"], &["any"], &["ping6"]);
    (dmz.base.sif, dmz.base.dif) = (noms(&["lan"]), noms(&["dmz"]));
    v6(&mut ir).rules = vec![
        r6("1", false, &["poste"], &["any"], &["any"]),
        r6("2", true, &["lan6"], &["srvs"], &["web", "ping6"]),
        r6("3", false, &["any"], &["dehors"], &["web"]),
        r6("4", true, &["plage"], &["any"], &["web", "dns"]),
        dmz,
        nie,
        r6("7", true, &["lan6"], &["site"], &["web"]),
    ];
    ir
}
/// La même conf, telle que la cible la rendrait. Vers Stormshield : deux blocages de fermeture, puis les « any » d'IPv4.
fn ecrite(ir: &Ir) -> Ir {
    let mut o = ir.clone();
    o.fgt = !ir.fgt;
    o.ifaces = Default::default();
    for i in ir.ifaces.values() {
        o.ifaces.set(&i.to, Iface { name: i.to.clone(), to: i.name.clone(), wan: i.wan, ..Default::default() });
    }
    let s = v6(&mut o);
    (s.etat, s.ifaces, s.routes) = (Etat6::Doute, Default::default(), vec![]);
    for r in &mut s.rules {
        for l in [&mut r.base.sif, &mut r.base.dif] {
            l.iter_mut().for_each(|n| *n = ir.map_if(n));
        }
    }
    if ir.fgt {
        for (n, t) in [("bas6", "::/1"), ("haut6", "8000::/1")] {
            s.addr.set(n, Addr6::new(n, genre(t), ""));
        }
        s.agrp.set("Tout_IPv6", Groupe { members: noms(&["bas6", "haut6"]), comment: String::new() });
        s.rules.extend([r6("F1", false, &["Tout_IPv6"], &["any"], &["any"]), r6("F2", false, &["any"], &["Tout_IPv6"], &["any"]), r6("V4", true, &["any"], &["any"], &["any"])]);
    }
    o
}
fn traces(ir: &Ir) -> Vec<Trace> {
    ir.six.iter().flat_map(|s| &s.rules).map(|r| r.trace("x")).collect()
}
fn controle(ir: &Ir, relue: &Ir) -> Vec<Point> {
    rejouer(ir, relue, &traces(ir), TOUT)
}
/// Travail sans limite.
const TOUT: usize = usize::MAX;
fn graves(l: &[Point]) -> usize {
    l.iter().filter(|p| p.msg.starts_with(RISQUE)).count()
}

/* ---------- contrôle par flux ---------- */

#[test]
fn conf_fidele_sans_ecart() {
    for de_fgt in [false, true] {
        let ir = lue(de_fgt);
        let l = controle(&ir, &ecrite(&ir));
        assert!(l.is_empty(), "{de_fgt} {l:#?}");
    }
    assert!(verifier(&Ir::default(), &Ir::default(), &[], &[]).is_empty());
}
/// Écrire autrement la même chose n'est pas un écart : plages pour une négation, groupe ouvert, interface déduite.
#[test]
fn autre_ecriture_du_meme_sens() {
    let ir = lue(false);
    let mut e = ecrite(&ir);
    for (n, t) in [("c1", "::-2001:db8:3::f"), ("c2", "2001:db8:3::12-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), ("web1", "2001:db8:1::/65"), ("web2", "2001:db8:1:0:8000::/65")] {
        v6(&mut e).addr.set(n, Addr6::new(n, genre(t), ""));
    }
    let r = regle(&mut e, "6");
    (r.dst, r.dst_neg) = (noms(&["c1", "c2"]), false);
    regle(&mut e, "2").src = noms(&["web1", "web2"]);
    (regle(&mut e, "2").base.sif, regle(&mut e, "2").base.dif) = (noms(&["port2"]), noms(&["port3"]));
    assert!(controle(&ir, &e).is_empty(), "{:#?}", controle(&ir, &e));
}
type Sabotage = (&'static str, fn(&mut Ir));
#[test]
fn sorties_sabotees_toutes_vues() {
    let l: Vec<Sabotage> = vec![
        ("blocage retiré", |e| v6(e).rules.retain(|r| r.base.id != "1")),
        ("blocage éteint", |e| regle(e, "1").base.on = false),
        ("blocage devenu autorisation", |e| regle(e, "3").base.pass = true),
        ("ordre inversé", |e| v6(e).rules.swap(0, 1)),
        ("blocage après l'autorisation", |e| v6(e).rules.swap(2, 3)),
        ("srcaddr6 all", |e| regle(e, "2").src = noms(&["any"])),
        ("dstaddr6 all", |e| regle(e, "2").dst = noms(&["any"])),
        ("service any", |e| regle(e, "2").base.svc = noms(&["any"])),
        ("service en plus", |e| regle(e, "2").base.svc.push("rdp".into())),
        ("type ICMPv6 voisin", |e| v6(e).svc.set("ping6", Svc::new("ping6", vec![Atom::new(ICMP6, 128, 129)], ""))),
        ("port voisin", |e| e.svc.set("haut", Svc::new("haut", vec![Atom::new(6, 1023, 2048)], ""))),
        ("dernier port voisin", |e| e.svc.set("haut", Svc::new("haut", vec![Atom::new(6, 1024, 2049)], ""))),
        ("UDP au lieu de TCP", |e| e.svc.set("web", Svc::new("web", vec![Atom::new(17, 443, 443)], ""))),
        ("plage plus longue d'une adresse", |e| v6(e).addr.set("plage", Addr6::new("plage", genre("2001:db8:1::10-2001:db8:1::21"), ""))),
        ("plage commencée trop tôt", |e| v6(e).addr.set("plage", Addr6::new("plage", genre("2001:db8:1::f-2001:db8:1::20"), ""))),
        ("blocage plus court d'une adresse", |e| v6(e).addr.set("dehors", Addr6::new("dehors", genre("2a00:1450::1-2a00:1450:ffff:ffff:ffff:ffff:ffff:ffff"), ""))),
        ("réseau trop large", |e| v6(e).addr.set("lan6", Addr6::new("lan6", genre("2001:db8:1::/63"), ""))),
        ("membre de groupe en plus", |e| v6(e).agrp.get_mut("srvs").unwrap().members.push("dehors".into())),
        ("négation perdue", |e| regle(e, "6").dst_neg = false),
        ("négation ajoutée", |e| regle(e, "1").src_neg = true),
        ("interface d'entrée perdue", |e| regle(e, "5").base.sif.clear()),
        ("interface de sortie perdue", |e| regle(e, "5").base.dif.clear()),
        ("autre interface", |e| regle(e, "5").base.sif = noms(&["port1"])),
        ("nom DNS devenu any", |e| regle(e, "7").dst = noms(&["any"])),
        ("source illisible", |e| regle(e, "2").src = noms(&["inconnu"])),
        ("source vide", |e| regle(e, "2").src.clear()),
        ("service illisible", |e| regle(e, "2").base.svc = noms(&["inconnu"])),
        ("blocage illisible", |e| regle(e, "1").src = noms(&["inconnu"])),
        ("règle en trop", |e| v6(e).rules.push(r6("99", true, &["dehors"], &["srv"], &["rdp"]))),
        ("règle en trop, entre interfaces", |e| { let mut r = r6("99", true, &["any"], &["any"], &["rdp"]); (r.base.sif, r.base.dif) = (noms(&["port1"]), noms(&["port3"])); v6(e).rules.insert(0, r); }),
    ];
    for de_fgt in [false, true] {
        let ir = lue(de_fgt);
        for (quoi, f) in &l {
            let mut e = ecrite(&ir);
            // Vers Stormshield, tout reste avant les blocages de fermeture.
            let fin = if de_fgt { v6(&mut e).rules.split_off(7) } else { vec![] };
            f(&mut e);
            v6(&mut e).rules.extend(fin);
            let p = controle(&ir, &e);
            assert!(graves(&p) > 0, "{quoi}, FortiGate lu : {de_fgt} : {p:#?}");
        }
    }
}
/// Un accès fermé est signalé, sans crier au risque.
#[test]
fn acces_ferme_signale() {
    let ir = lue(false);
    for f in [|e: &mut Ir| v6(e).rules.retain(|r| r.base.id != "2"), |e: &mut Ir| e.six = None, |e: &mut Ir| regle(e, "2").src = noms(&["poste"])] {
        let mut e = ecrite(&ir);
        f(&mut e);
        let l = controle(&ir, &e);
        assert!(graves(&l) == 0 && l.iter().any(|p| p.sev == "verify" && p.lieu == "Règle 2 (IPv6)" && p.msg.contains("fermé")), "{l:#?}");
    }
}
#[test]
fn ipv6_coupe_ne_laisse_rien_passer() {
    let mut ir = lue(false);
    v6(&mut ir).etat = Etat6::Inactif;
    // Les autorisations sont encore là : le contrôle ne fait pas confiance au tri déjà fait.
    assert!(graves(&controle(&ir, &ecrite(&ir))) > 0);
    let mut e = ecrite(&ir);
    v6(&mut e).rules.retain(|r| !r.base.pass);
    assert_eq!(graves(&controle(&ir, &e)), 0);
    e.six = None;
    assert_eq!(graves(&controle(&ir, &e)), 0);
    // Vers Stormshield, sans rien d'IPv6 dans la conf relue, l'« any » d'IPv4 suffit à tout ouvrir.
    let mut ir = lue(true);
    (v6(&mut ir).etat, v6(&mut ir).rules) = (Etat6::Inactif, vec![]);
    let mut e = Ir { rules: vec![Regle { id: "1".into(), ..Default::default() }], ..Default::default() };
    let l = controle(&ir, &e);
    assert!(l.iter().any(|p| p.msg.starts_with(RISQUE) && p.msg.contains("accès IPv6 ouvert")), "{l:#?}");
    // Une règle aux seules adresses IPv4 n'ouvre rien, mais la fermeture manque toujours.
    objets({ e.six = Some(Default::default()); &mut e });
    e.six = None;
    e.rules[0].src = noms(&["quatre"]);
    let l = controle(&ir, &e);
    assert!(graves(&l) == 1 && l[0].msg.contains("blocages qui ferment"), "{l:#?}");
}
#[test]
fn fermeture_stormshield() {
    let ir = lue(true);
    for (quoi, f) in [
        ("absente", (|e| v6(e).rules.retain(|r| !r.base.id.starts_with('F'))) as fn(&mut Ir)),
        ("éteinte", |e| v6(e).rules.iter_mut().filter(|r| r.base.id.starts_with('F')).for_each(|r| r.base.on = false)),
        ("après l'IPv4", |e| v6(e).rules.rotate_right(1)),
        ("moitié des adresses", |e| v6(e).agrp.get_mut("Tout_IPv6").unwrap().members.truncate(1)),
        ("sur une interface", |e| v6(e).rules.iter_mut().filter(|r| r.base.id.starts_with('F')).for_each(|r| r.base.sif = noms(&["port1"]))),
        ("sur un service", |e| v6(e).rules.iter_mut().filter(|r| r.base.id.starts_with('F')).for_each(|r| r.base.svc = noms(&["web"]))),
    ] {
        let mut e = ecrite(&ir);
        f(&mut e);
        assert!(graves(&controle(&ir, &e)) > 0, "{quoi}");
        // Même sans autorisation IPv4 dessous, la fermeture doit être là.
        v6(&mut e).rules.retain(|r| r.base.id != "V4");
        let l = controle(&ir, &e);
        assert_eq!(l.iter().any(|p| p.msg.contains("blocages qui ferment")), quoi != "après l'IPv4", "{quoi} : {l:#?}");
    }
    // Aucune règle IPv6 : les deux blocages seuls suffisent.
    let mut ir = lue(true);
    v6(&mut ir).rules.clear();
    assert!(controle(&ir, &ecrite(&ir)).is_empty());
}
/// Un blocage perdu déjà annoncé n'est pas répété. Ce qui s'ouvre en plus l'est.
#[test]
fn perte_annoncee_une_seule_fois() {
    let mut ir = lue(false);
    let r = regle(&mut ir, "1");
    r.base.flag("manual", "Objet non résolu en IPv6 : poste.");
    r.base.vider();
    let mut e = ecrite(&ir);
    v6(&mut e).rules.remove(0);
    assert!(controle(&ir, &e).is_empty(), "{:#?}", controle(&ir, &e));
    // La même perte, sans un mot dans le rapport.
    let mut muette = traces(&ir);
    muette[0].off = false;
    assert!(graves(&rejouer(&ir, &e, &muette, TOUT)) > 0);
    // L'annonce ne couvre que ce que les règles suivantes laissaient passer.
    v6(&mut e).rules.push(r6("99", true, &["poste"], &["dehors"], &["rdp"]));
    assert!(graves(&controle(&ir, &e)) > 0);
    // FortiOS 6.2 : rien n'est écrit, et chaque règle le dit.
    let mut ir = lue(false);
    v6(&mut ir).rules.iter_mut().for_each(|r| r.base.flag("manual", "Version trop ancienne."));
    e.six = None;
    assert!(controle(&ir, &e).is_empty());
    // Une règle qui manque au rapport est nommée.
    let l = rejouer(&ir, &e, &traces(&ir)[1..], TOUT);
    assert!(l.iter().any(|p| p.sev == "manual" && p.msg.contains("absentes du rapport : 1 (IPv6)")), "{l:#?}");
}
/// Une règle vidée porte une adresse provisoire : elle n'ouvre rien. Une vraie adresse, si.
#[test]
fn adresse_provisoire() {
    let mut ir = lue(false);
    let r = regle(&mut ir, "4");
    r.base.flag("manual", "Illisible.");
    r.base.vider();
    for (x, ouvre) in [("2001:db8::1", false), ("2001:db8:ffff::-2001:db8:ffff::9", true), ("2a00:1::1", true)] {
        let mut e = ecrite(&ir);
        v6(&mut e).addr.set("A_COMPLETER_V6", Addr6::new("A_COMPLETER_V6", genre(x), ""));
        regle(&mut e, "4").src = noms(&["any"]);
        regle(&mut e, "4").dst = noms(&["A_COMPLETER_V6"]);
        assert_eq!(graves(&controle(&ir, &e)) > 0, ouvre, "{x}");
    }
}
/// « internet » : tout sauf les réseaux internes ; à défaut, ce qui passe par une interface externe.
#[test]
fn internet() {
    let mut ir = lue(true);
    v6(&mut ir).rules = vec![r6("1", true, &["lan6"], &["internet"], &["web"])];
    assert!(controle(&ir, &ecrite(&ir)).is_empty());
    let mut e = ecrite(&ir);
    regle(&mut e, "1").dst = noms(&["any"]);
    assert!(graves(&controle(&ir, &e)) > 0);
    v6(&mut ir).ifaces = Default::default();
    v6(&mut ir).routes.clear();
    assert!(controle(&ir, &ecrite(&ir)).is_empty());
    let l = controle(&ir, &e);
    assert!(graves(&l) > 0 && !l[0].msg.contains("(wan),"), "{l:#?}");
}

/* ---------- le contrôle lui-même, comparé à un calcul direct ---------- */

struct Hasard(u64);
impl Hasard {
    fn n(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}
/// Petites politiques tirées au hasard, sur huit adresses, quatre ports et deux interfaces : toutes les combinaisons sont jouées à part.
#[test]
fn contre_un_calcul_direct() {
    const BASE: u128 = 0x2600 << 112;
    type R = (bool, bool, (usize, usize, bool), (usize, usize, bool), (i64, i64), usize);
    let mut h = Hasard(0x9e37_79b9_7f4a_7c15);
    let cote = |h: &mut Hasard| { let (x, y) = (h.n(8), h.n(8)); (x.min(y), x.max(y), h.n(5) == 0) };
    let tirer = |h: &mut Hasard| -> R { let (s, d) = (cote(h), cote(h)); let (p, q) = (h.n(4) as i64, h.n(4) as i64); (h.n(8) != 0, h.n(2) == 0, s, d, (p.min(q), p.max(q)), h.n(3)) };
    let conf = |l: &[R], fgt: bool| {
        let mut ir = Ir { fgt, six: Some(Box::new(Ir6 { etat: Etat6::Actif, ..Default::default() })), ..Default::default() };
        for n in ["i1", "i2"] {
            ir.ifaces.set(n, Iface { name: n.into(), ..Default::default() });
        }
        for (k, r) in l.iter().enumerate() {
            let mut poser = |n: String, c: (usize, usize, bool)| { v6(&mut ir).addr.set(&n, Addr6::new(&n, Genre6::Ip(BASE + c.0 as u128, BASE + c.1 as u128), "")); n };
            let (s, d) = (poser(format!("s{k}"), r.2), poser(format!("d{k}"), r.3));
            ir.svc.set(&format!("p{k}"), Svc::new("p", vec![Atom::new(6, 100 + r.4 .0, 100 + r.4 .1)], ""));
            let mut x = r6(&(k + 1).to_string(), r.1, &[&s], &[&d], &[&format!("p{k}")]);
            (x.base.on, x.src_neg, x.dst_neg) = (r.0, r.2 .2, r.3 .2);
            x.base.sif = [vec![], noms(&["i1"]), noms(&["i2"])][r.5].clone();
            v6(&mut ir).rules.push(x);
        }
        ir
    };
    let passe = |l: &[R], s: usize, d: usize, p: i64, i: usize| l.iter().find(|r| r.0 && ((r.2 .0..=r.2 .1).contains(&s) != r.2 .2) && ((r.3 .0..=r.3 .1).contains(&d) != r.3 .2) && (r.4 .0..=r.4 .1).contains(&p) && (r.5 == 0 || r.5 == i)).is_some_and(|r| r.1);
    let (mut avec, mut sans) = (0, 0);
    for _ in 0..1500 {
        let n = 1 + h.n(5);
        let x: Vec<R> = (0..n).map(|_| tirer(&mut h)).collect();
        let mut y = x.clone();
        match h.n(5) {
            0 => {}
            1 => { let k = h.n(n); y.remove(k); }
            2 => { let (i, j) = (h.n(n), h.n(n)); y.swap(i, j); }
            3 => { let k = h.n(n); y[k] = tirer(&mut h); }
            _ => y.insert(h.n(n + 1), tirer(&mut h)),
        }
        // 8 : une adresse hors de tout ; 3 : une interface que personne ne nomme.
        let (mut ouvre, mut ferme) = (false, false);
        for s in 0..9 { for d in 0..9 { for p in 0..4 { for i in 1..4 {
            let (u, v) = (passe(&x, s, d, p, i), passe(&y, s, d, p, i));
            ouvre |= v && !u;
            ferme |= u && !v;
        } } } }
        let l = controle(&conf(&x, false), &conf(&y, true));
        assert_eq!((graves(&l) > 0, l.iter().any(|p| p.msg.starts_with("Accès IPv6 permis"))), (ouvre, ferme), "{x:?}\n{y:?}\n{l:#?}");
        if ouvre { avec += 1 } else { sans += 1 }
    }
    assert!(avec > 200 && sans > 200, "{avec} {sans}");
}
/// Deux mille règles : le contrôle finit, et voit encore un blocage perdu.
#[test]
fn conf_volumineuse() {
    let mut ir = lue(false);
    v6(&mut ir).rules = (0..1000).map(|k| {
        let n = format!("h{k}");
        v6(&mut ir).addr.set(&n, Addr6::new(&n, Genre6::Ip(a("2a01::") + (k << 64), a("2a01::") + (k << 64) + 9), ""));
        r6(&(k + 1).to_string(), k % 3 != 0, &["any"], &[&n], &["web"])
    }).chain([r6("fin", true, &["lan6"], &["any"], &["web"])]).collect();
    let mut e = ecrite(&ir);
    assert!(controle(&ir, &e).is_empty());
    regle(&mut e, "301").base.on = false;
    let l = controle(&ir, &e);
    assert!(l.iter().any(|p| p.msg.starts_with(RISQUE) && p.lieu == "Règle 301 (IPv6)" && p.msg.contains("2a01:0:0:12c::")), "{l:#?}");
}

/// Trop de travail : le contrôle s'arrête, et ne dit jamais que tout va bien.
#[test]
fn travail_maximal() {
    let ir = lue(true);
    let e = ecrite(&ir);
    assert!(rejouer(&ir, &e, &traces(&ir), TOUT).is_empty());
    for budget in [0, 1, 50] {
        let l = rejouer(&ir, &e, &traces(&ir), budget);
        assert!(l.iter().any(|p| p.sev == "manual" && p.lieu == "Contrôle IPv6" && p.msg.starts_with(RISQUE) && p.msg.contains("arrêté avant la fin")), "{budget} {l:#?}");
    }
}

/* ---------- interfaces et routes écrites ---------- */

const IFS_FGT: &str = "config system interface\n    edit \"port2\"\n        config ipv6\n            set ip6-mode static\n            set ip6-address 2001:db8:1::1/64\n            config ip6-extra-addr\n                edit 2001:db8:11::1/64\n                next\n            end\n        end\n    next\n    edit \"port3\"\n        config ipv6\n            set ip6-address 2001:db8:3::1/64\n        end\n    next\n    edit \"port1\"\n        config ipv6\n            set ip6-address 2001:db8:f::2/64\n        end\n    next\nend\n";
const ROUTES_FGT: &str = "config router static6\n    edit 0\n        set gateway 2001:db8:f::1\n        set device \"port1\"\n    next\n    edit 0\n        set dst 2001:db8:70::/48\n        set gateway 2001:db8:3::9\n        set device \"port3\"\n        set distance 20\n    next\n    edit 0\n        set dst 2001:db8:80::/48\n        set blackhole enable\n    next\nend\n";
const POL_FGT: &str = "config firewall policy\n    edit 1\n        set srcaddr \"all\"\n        set dstaddr \"all\"\n        set nat enable\n    next\n    edit 2\n        set srcaddr6 \"all\"\n        set dstaddr6 \"all\"\n    next\nend\n";
const IFS_SNS: &str = "CONFIG NETWORK INTERFACE CREATE ifname=vlan0 name=serveurs Physical=ethernet1 Tag=3\nCONFIG NETWORK INTERFACE IPV6 ADDRESS ADD ifname=ethernet1 address=2001:db8:1::1 mask=64\nCONFIG NETWORK INTERFACE IPV6 ADDRESS ADD ifname=ethernet1 address=2001:db8:11::1 mask=64\nCONFIG NETWORK INTERFACE IPV6 ADDRESS ADD ifname=vlan0 address=2001:db8:3::1 mask=64\nCONFIG NETWORK INTERFACE IPV6 ADDRESS ADD ifname=ethernet0 address=2001:db8:f::2 mask=64\n";
const ROUTES_SNS: &str = "CONFIG OBJECT HOST NEW name=gwd ipv6=2001:db8:f::1 resolve=static\nCONFIG OBJECT HOST NEW name=gws ipv6=2001:db8:3::9 resolve=static\nCONFIG OBJECT NETWORK NEW name=r70 ipv6=2001:db8:70:: prefixlenv6=48\nCONFIG OBJECT NETWORK NEW name=r80 ipv6=2001:db8:80:: prefixlenv6=48\nCONFIG NETWORK DEFAULTROUTE SET name=gwd type=ipv6\nCONFIG NETWORK ROUTE IPV6 ADD remote=r70 interface=serveurs gateway=gws\nCONFIG NETWORK ROUTE IPV6 ADD remote=r80 gateway=blackhole\n";
/// Interfaces et routes attendues. `fgt` : conf écrite pour un FortiGate.
fn attendu(fgt: bool) -> Ir {
    let mut ir = lue(!fgt);
    v6(&mut ir).rules.clear();
    if !fgt {
        for (n, to) in [("lan", "in"), ("dmz", "serveurs"), ("wan", "out")] {
            ir.ifaces.get_mut(n).unwrap().to = to.into();
        }
    }
    v6(&mut ir).ifaces.get_mut("lan").unwrap().adresses.push((a("2001:db8:11::1"), 64));
    let r = |net: &str, gw: Option<&str>, distance: i64| Route6 { on: true, net: a(net), len: 48, gw: gw.map(a), ifc: String::new(), blackhole: gw.is_none(), distance, comment: String::new() };
    v6(&mut ir).routes.extend([r("2001:db8:70::", Some("2001:db8:3::9"), 20), r("2001:db8:80::", None, 10)]);
    ir
}
/// Contrôle des seuls fichiers : la partie des règles est retirée.
fn reseau(ir: &Ir, fgt: bool, t: &[&str]) -> Vec<Point> {
    let f: Vec<Fichier> = t.iter().map(|t| Fichier { id: "x", nom: "x", label: "x", texte: t.to_string() }).collect();
    let relue = Ir { fgt, ..Default::default() };
    let regles = rejouer(ir, &relue, &[], TOUT).len();
    verifier(ir, &relue, &[], &f).split_off(regles)
}
#[test]
fn reseau_fidele_sans_ecart() {
    let l = reseau(&attendu(true), true, &[IFS_FGT, ROUTES_FGT, POL_FGT]);
    assert!(l.is_empty(), "{l:#?}");
    let l = reseau(&attendu(false), false, &[IFS_SNS, ROUTES_SNS, "CONFIG NETWORK IPV6 STATE\n# CONFIG NETWORK IPV6 STATE ON\n"]);
    assert!(l.is_empty(), "{l:#?}");
    // Un VDOM ne cache rien, et l'interface d'une route peut être nommée dans la conf lue.
    let vdom = format!("config vdom\nedit root\n{ROUTES_FGT}end\nconfig global\n{IFS_FGT}end\n");
    let mut ir = attendu(true);
    v6(&mut ir).routes[0].ifc = "wan".into();
    assert!(reseau(&ir, true, &[&vdom]).is_empty());
    assert_eq!(graves(&reseau(&ir, true, &[&vdom.replace("device \"port1\"", "device \"port3\"")])), 1);
}
/// (fichiers à changer, avant, après, texte attendu, risque).
type Ecrit = (&'static str, &'static str, &'static str, bool);
fn sabotages(fgt: bool, t: &[&str], l: &[Ecrit]) {
    for (avant, apres, dit, risque) in l {
        assert!(t.iter().any(|x| x.contains(avant)), "{avant}");
        let t: Vec<String> = t.iter().map(|x| x.replacen(avant, apres, 1)).collect();
        let p = reseau(&attendu(fgt), fgt, &t.iter().map(String::as_str).collect::<Vec<_>>());
        assert!(p.iter().any(|p| p.sev == "manual" && p.msg.contains(dit) && p.msg.starts_with(RISQUE) == *risque), "{avant} -> {apres} : {p:#?}");
    }
}
#[test]
fn sorties_fortigate_sabotees() {
    sabotages(true, &[IFS_FGT, ROUTES_FGT, POL_FGT], &[
        ("set dstaddr6 \"all\"\n", "set dstaddr6 \"all\"\n set nat enable\n", "« set nat enable »", true),
        ("set dstaddr6 \"all\"\n", "set dstaddr6 \"all\"\n set nat64 enable\n", "« set nat64 enable »", true),
        ("set ip6-mode static", "set ip6-allowaccess ping https", "ip6-allowaccess ping https", true),
        ("set ip6-mode static", "set ip6-send-adv enable", "ip6-send-adv", true),
        ("set ip6-mode static", "set ip6-mode dhcp", "« dhcp »", true),
        ("set ip6-mode static", "set autoconf enable", "autoconf", true),
        ("2001:db8:1::1/64", "2001:db8:1::2/64", "absente de la conf écrite", false),
        ("2001:db8:1::1/64", "2001:db8:1::2/64", "que la conf lue n'a pas sur cette interface", true),
        ("2001:db8:1::1/64", "2001:db8:1::1/48", "2001:db8:1::1/48", true),
        ("2001:db8:1::1/64", "abc", "« abc »", true),
        ("edit 2001:db8:11::1/64\n                next\n", "", "2001:db8:11::1/64", false),
        ("edit \"port3\"", "edit \"port9\"", "que la conf lue n'a pas sur cette interface", true),
        ("set gateway 2001:db8:f::1\n", "set gateway 2001:db8:f::3\n", "passerelle", true),
        ("set gateway 2001:db8:f::1\n", "", "passerelle", true),
        ("device \"port3\"", "device \"port1\"", "interface", true),
        ("set distance 20", "set distance 5", "distance", true),
        ("set distance 20", "set status disable", "état", false),
        ("set distance 20", "set distance 20\n set sdwan-zone \"z\"", "réglages inattendus", true),
        ("set blackhole enable", "set blackhole disable", "« blackhole »", true),
        ("set dst 2001:db8:80::/48\n        set blackhole enable", "set dst 2001:db8:81::/48\n        set blackhole enable", "par un autre chemin", true),
        ("set dst 2001:db8:70::/48", "set dst 2001:db8:70::/32", "que la conf lue n'a pas", true),
        ("set dst 2001:db8:70::/48", "set dst x", "illisible", true),
        ("    edit 0\n        set gateway 2001:db8:f::1\n        set device \"port1\"\n    next\n", "", "absente de la conf écrite", false),
        ("    edit 0\n        set gateway 2001:db8:f::1\n", "    edit 0\n set gateway 2001:db8:f::1\n set device \"port1\"\n next\n    edit 0\n        set gateway 2001:db8:f::1\n", "que la conf lue n'a pas", true),
        ("config firewall policy\n", "config firewall vip6\nedit x\nnext\nend\nconfig firewall policy\n", "« config firewall vip6 »", true),
    ]);
}
#[test]
fn sorties_stormshield_sabotees() {
    sabotages(false, &[IFS_SNS, ROUTES_SNS], &[
        ("CONFIG NETWORK DEFAULTROUTE", "CONFIG NETWORK IPV6 STATE ON\nCONFIG NETWORK DEFAULTROUTE", "irréversible", true),
        ("CONFIG NETWORK DEFAULTROUTE", "config network ipv6 state on\nCONFIG NETWORK DEFAULTROUTE", "irréversible", true),
        ("CONFIG NETWORK DEFAULTROUTE", "CONFIG NETWORK IPV6 STATE state=on\nCONFIG NETWORK DEFAULTROUTE", "irréversible", true),
        ("CONFIG NETWORK DEFAULTROUTE", "CONFIG NETWORK INTERFACE IPV6 ROUTERADV CONFIG ifname=in state=on\nCONFIG NETWORK DEFAULTROUTE", "ROUTERADV CONFIG", true),
        ("2001:db8:1::1 mask=64", "2001:db8:1::1 mask=48", "2001:db8:1::1/48", true),
        ("2001:db8:1::1 mask=64", "2001:db8:1::1", "que la conf lue n'a pas", true),
        ("address=2001:db8:1::1 mask=64", "address=SLAAC", "« SLAAC »", true),
        ("2001:db8:1::1 mask=64", "2001:db8:1::1 mask=64 eui64=1", "que la conf lue n'a pas", true),
        ("ifname=vlan0 address", "ifname=ethernet2 address", "absente de la conf écrite", false),
        ("ifname=vlan0 address", "ifname=ethernet2 address", "que la conf lue n'a pas", true),
        ("name=gwd ipv6=2001:db8:f::1", "name=gwd ipv6=2001:db8:f::3", "passerelle", true),
        ("DEFAULTROUTE SET name=gwd", "DEFAULTROUTE SET name=inconnu", "passerelle", true),
        ("CONFIG NETWORK DEFAULTROUTE SET name=gwd type=ipv6\n", "", "absente de la conf écrite", false),
        ("CONFIG NETWORK DEFAULTROUTE SET name=gwd type=ipv6\n", "CONFIG NETWORK DEFAULTROUTE SET name=gwd type=ipv6\nCONFIG NETWORK DEFAULTROUTE SET name=gws type=ipv6\n", "que la conf lue n'a pas", true),
        ("interface=serveurs gateway=gws", "interface=out gateway=gws", "interface", true),
        ("interface=serveurs gateway=gws", "interface=serveurs gateway=gwd", "passerelle", true),
        ("gateway=blackhole", "gateway=gws", "« blackhole »", true),
        ("prefixlenv6=48\nCONFIG NETWORK", "prefixlenv6=47\nCONFIG NETWORK", "par un autre chemin", true),
        ("name=r80 ipv6=2001:db8:80::", "name=R70 ipv6=2001:db8:80::", "illisible", true),
    ]);
}
/// Une perte annoncée n'est pas répétée. L'annonce ne couvre que ce qu'elle dit.
#[test]
fn pertes_du_reseau_annoncees() {
    let sans = |t: &str, x: &str| { assert!(t.contains(x), "{x}"); t.replacen(x, "", 1) };
    let avec = |fgt: bool, lieu: &str, msg: &str| { let mut ir = attendu(fgt); ir.issues.push(point("manual", lieu, msg)); ir };
    let (d, route) = ("2001:db8:70::/48", "Route 2001:db8:70::/48");
    let perdue = sans(ROUTES_SNS, "CONFIG NETWORK ROUTE IPV6 ADD remote=r70 interface=serveurs gateway=gws\n");
    let joue = |ir: &Ir| reseau(ir, false, &[IFS_SNS, &perdue]).len();
    assert_eq!(joue(&attendu(false)), 1);
    assert_eq!(joue(&avec(false, route, "Passe par le tunnel « t » : route non écrite.")), 0);
    assert_eq!(joue(&avec(false, "Route 2001:db8:71::/48", "Route non écrite.")), 1);
    assert_eq!(joue(&avec(false, route, "Interface de sortie inconnue.")), 1);
    // Deux routes perdues, une seule annonce.
    let mut ir = avec(false, route, "Route non écrite.");
    let r = v6(&mut ir).routes[1].clone();
    v6(&mut ir).routes.push(Route6 { distance: 30, ..r });
    assert_eq!(joue(&ir), 1);
    // Tunnel : la route devient « blackhole », mais seulement si le rapport le dit.
    let noire = ROUTES_FGT.replacen("        set gateway 2001:db8:3::9\n        set device \"port3\"\n", "        set blackhole enable\n", 1);
    assert_eq!(reseau(&attendu(true), true, &[IFS_FGT, &noire]).len(), 1);
    assert!(reseau(&avec(true, route, "Passe par le tunnel « t ». Écrite en « blackhole »."), true, &[IFS_FGT, &noire]).is_empty(), "{d}");
    let noire = noire.replacen("set blackhole enable", "set blackhole enable\n set status disable", 1);
    assert_eq!(reseau(&avec(true, route, "Écrite en « blackhole »."), true, &[IFS_FGT, &noire]).len(), 1);
    // Interfaces : l'annonce doit nommer celle-ci, et parler de ces adresses.
    let nue = sans(IFS_SNS, "CONFIG NETWORK INTERFACE IPV6 ADDRESS ADD ifname=vlan0 address=2001:db8:3::1 mask=64\n");
    for (m, n) in [("Adresses IPv6 non reprises, car ces interfaces ne sont pas écrites : lan, dmz.", 0), ("Adresses IPv6 non reprises, car ces interfaces ne sont pas écrites : dmz2.", 1), ("Adresses IPv6 de lien local (fe80::) non reprises : dmz. La cible se donne les siennes.", 1)] {
        assert_eq!(reseau(&avec(false, "Interfaces", m), false, &[&nue, ROUTES_SNS]).len(), n, "{m}");
    }
    let mut ir = attendu(false);
    v6(&mut ir).ifaces.get_mut("dmz").unwrap().adresses.push((a("fe80::1"), 64));
    v6(&mut ir).ifaces.get_mut("wan").unwrap().auto = Some("DHCPv6".into());
    assert_eq!(reseau(&ir, false, &[IFS_SNS, ROUTES_SNS]).len(), 2);
    ir.issues.extend([point("info", "Interfaces", "Adresses IPv6 de lien local (fe80::) non reprises : dmz. La cible se donne les siennes."), point("manual", "Interface wan", "Adresse IPv6 reçue du réseau (DHCPv6) : non écrite.")]);
    assert!(reseau(&ir, false, &[IFS_SNS, ROUTES_SNS]).is_empty());
    // FortiOS 6.2 : un seul point dit tout. Ce qui serait écrit quand même reste un risque.
    let ir = avec(true, "IPv6", "Rien n'est écrit en IPv6 pour FortiOS 6.2.");
    assert!(reseau(&ir, true, &[]).is_empty() && reseau(&attendu(true), true, &[]).len() == 6);
    assert_eq!(graves(&reseau(&ir, true, &["config router static6\n edit 0\n set dst 2001:db8:99::/48\n set device \"port1\"\n next\nend\n"])), 1);
}
/// Stormshield n'a pas de distance : la route écrite doit être la préférée.
#[test]
fn route_de_secours_a_la_place_de_la_preferee() {
    let mut ir = attendu(false);
    let r = v6(&mut ir).routes[1].clone();
    v6(&mut ir).routes.push(Route6 { distance: 5, gw: Some(a("2001:db8:f::1")), ..r });
    ir.issues.push(point("manual", "Route 2001:db8:70::/48", "Autre route IPv6 vers le même réseau (distance 20), non reprise."));
    assert_eq!(graves(&reseau(&ir, false, &[IFS_SNS, ROUTES_SNS])), 1);
    assert!(reseau(&ir, false, &[IFS_SNS, &ROUTES_SNS.replacen("interface=serveurs gateway=gws", "interface=out gateway=gwd", 1)]).is_empty());
}

/* ---------- contrôle par rang et par identifiant, d'après le texte lu ---------- */

/// La règle 2 ne vaut que pour IPv6 : elle manque dans `ir.rules`, et les suivantes gardent leur rang.
#[test]
fn rang_des_regles_stormshield() {
    let ligne = |src: &str, srcif: &str, action: &str| format!("CONFIG FILTER RULE INSERT index=9 type=filter state=on action={action} srctarget={src} srcif={srcif} dsttarget=any dstif=any dstport=any\n");
    let t = ["CONFIG OBJECT HOST NEW name=h6 ipv6=2001:db8:1::1 resolve=static\n".to_string(), ligne("any", "in", "pass"), ligne("h6", "in", "pass"), ligne("any", "dmz1", "pass"), ligne("h6", "in", "block")].concat();
    let mut ir = lit_sns::lire(&t, &[]);
    let mut six = Ir6 { etat: Etat6::Actif, ..Default::default() };
    six.addr.set("h6", Addr6::new("h6", genre("2001:db8:1::1"), ""));
    separer(&mut ir, six, |_| Famille::Deux);
    assert_eq!(ir.rules.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), ["1", "3"]);
    assert_eq!(ir.six.as_ref().unwrap().rules.iter().map(|r| r.base.id.as_str()).collect::<Vec<_>>(), ["1", "2", "3", "4"]);
    let vus = |ir: &Ir| controler(&t, "", ir, ir, &[]).into_iter().map(|e| e.id).collect::<Vec<_>>();
    assert!(vus(&ir).is_empty(), "{:?}", vus(&ir));
    let sabote = |f: fn(&mut Ir)| { let mut x = ir.clone(); f(&mut x); vus(&x) };
    assert_eq!(sabote(|x| x.rules[1].sif.clear()), ["3"]);
    assert_eq!(sabote(|x| x.rules[1].sif = noms(&["in"])), ["3"]);
    assert_eq!(sabote(|x| regle(x, "2").base.sif.clear()), ["2 (IPv6)"]);
    assert_eq!(sabote(|x| regle(x, "4").base.pass = true), ["4 (IPv6)"]);
}
#[test]
fn identifiants_fortigate() {
    let pol = |id: &str, corps: &str| format!("edit {id}\n{corps}\nset schedule \"always\"\nset service \"ALL\"\nnext\n");
    let t = format!("config firewall policy\n{}{}{}{}end\nconfig firewall policy6\n{}end\n",
        pol("1", "set srcintf \"lan\"\nset dstintf \"wan\"\nset srcaddr6 \"all\"\nset dstaddr6 \"all\"\nset action accept"),
        pol("2", "set srcintf \"lan\"\nset dstintf \"wan\"\nset srcaddr \"all\"\nset dstaddr \"all\"\nset action accept"),
        pol("3", "set srcintf \"lan\"\nset dstintf \"wan\"\nset srcaddr6 \"all\"\nset dstaddr6 \"all\""),
        pol("4", "set status disable\nset srcintf \"any\"\nset dstintf \"any\"\nset srcaddr6 \"all\"\nset dstaddr6 \"all\"\nset action accept"),
        pol("1", "set srcintf \"dmz\"\nset dstintf \"wan\"\nset srcaddr \"all\"\nset dstaddr \"all\"\nset action accept"));
    let essai = |id: &str, pass: bool, sif: &[&str]| {
        let mut ir = lue(true);
        let mut r = r6(id, pass, &["any"], &["any"], &["any"]);
        (r.base.sif, r.base.dif) = (noms(sif), if id == "4" { vec![] } else { noms(&["wan"]) });
        v6(&mut ir).rules = vec![r];
        controler(&t, "", &ir, &ir, &[]).iter().map(|e| e.ex.clone()).collect::<Vec<_>>().join(" ; ")
    };
    assert_eq!(essai("1", true, &["lan"]), "");
    assert_eq!(essai("1 (policy6)", true, &["dmz"]), "");
    assert_eq!(essai("3", false, &["lan"]), "");
    for (id, pass, sif, dit) in [
        ("1", true, &[][..], "devenue « any »"), ("1", true, &["dmz"], "« dmz » n'était pas"), ("1 (policy6)", true, &["lan"], "« lan » n'était pas"),
        ("2", true, &["lan"], "sans adresse IPv6"), ("3", true, &["lan"], "blocage devenu"), ("4", true, &[], "éteinte"), ("9", true, &["lan"], "absente de la conf lue"),
    ] {
        assert!(essai(id, pass, sif).contains(dit), "{id} {dit} : {}", essai(id, pass, sif));
    }
}
/// Zone en « intrazone allow » : la lecture ajoute la règle « zone X ». Elle n'est admise que si le texte le dit.
#[test]
fn regle_de_zone_fortigate() {
    let essai = |zone: &str, id: &str, sif: &[&str], dif: &[&str]| {
        let mut ir = lue(true);
        let mut r = r6(id, true, &["any"], &["any"], &["any"]);
        (r.base.sif, r.base.dif) = (noms(sif), noms(dif));
        v6(&mut ir).rules = vec![r];
        controler(&format!("config system zone\n{zone}end\n"), "", &ir, &ir, &[]).iter().map(|e| format!("{} {}", e.id, e.ex)).collect::<Vec<_>>().join(" ; ")
    };
    let zone = |x: &str| format!("edit \"Z 1\"\n{x}set interface \"lan\" \"dmz\"\nnext\n");
    let (ouverte, deux) = (zone("set intrazone allow\n"), ["lan", "dmz"]);
    assert_eq!(essai(&ouverte, "zone Z 1", &deux, &deux), "");
    for (texte, id) in [(zone("set intrazone deny\n"), "zone Z 1"), (zone(""), "zone Z 1"), (ouverte.clone(), "zone Z"), (ouverte.clone(), "zone Z 12"), (ouverte.clone(), "zone"), (String::new(), "zone Z 1")] {
        assert_eq!(essai(&texte, id, &deux, &deux), format!("{id} (IPv6) règle IPv6 absente de la conf lue"), "{texte}");
    }
    // La règle ne sort pas de la zone.
    assert!(essai(&ouverte, "zone Z 1", &deux, &[]).contains("devenue « any »"));
    assert!(essai(&ouverte, "zone Z 1", &["lan", "wan"], &deux).contains("« wan » n'était pas"));
}
/// Le bloc IPv6 en tête d'une conf Stormshield ne change pas les règles IPv4 relues.
#[test]
fn bloc_v6_et_regles_v4_relues() {
    let v4 = "CONFIG FILTER RULE INSERT index=9 type=filter state=on action=block srctarget=h4 srcif=any dsttarget=any dstif=any dstport=http\nCONFIG FILTER RULE INSERT index=9 type=filter state=on action=pass srctarget=any srcif=in dsttarget=h4 dstif=any dstport=any\n";
    let objets = "CONFIG OBJECT HOST NEW name=h4 ip=10.0.0.1 resolve=static\n";
    let f = |s: &str, d: &str| format!("CONFIG FILTER RULE INSERT index=9 type=filter state=on action=block srctarget={s} srcif=any dsttarget={d} dstif=any dstport=any\n");
    let bloc = format!("CONFIG OBJECT NETWORK NEW name=t1 ipv6=:: prefixlenv6=1\nCONFIG OBJECT NETWORK NEW name=t2 ipv6=8000:: prefixlenv6=1\n{}{}", f("t1,t2", "any"), f("any", "t1,t2"));
    let avant = lit_sns::lire(&format!("{objets}{v4}"), &[]);
    let mut apres = lit_sns::lire(&format!("{objets}{bloc}{v4}"), &[]);
    let mut six = Ir6::default();
    for (n, t) in [("t1", "::/1"), ("t2", "8000::/1")] {
        six.addr.set(n, Addr6::new(n, genre(t), ""));
    }
    separer(&mut apres, six, |_| Famille::Deux);
    let vu = |ir: &Ir| ir.rules.iter().map(|r| format!("{} {:?} {:?} {:?} {:?} {:?}", r.pass, r.src, r.dst, r.svc, r.sif, r.dif)).collect::<Vec<_>>();
    assert_eq!(vu(&avant), vu(&apres));
    // Et ce bloc ferme bien IPv6, malgré les « any » qui suivent.
    let mut ir = lue(true);
    v6(&mut ir).rules.clear();
    assert!(controle(&ir, &apres).is_empty(), "{:#?}", controle(&ir, &apres));
    assert!(graves(&controle(&ir, &avant)) > 0);
}

/* ---------- comparaison ---------- */

fn ecarts(x: &Ir, y: &Ir) -> [usize; 2] {
    let n = HashMap::new();
    [graves(&comparer(x, y, &n)), graves(&comparer(y, x, &n))]
}
#[test]
fn comparaison_au_moindre_ecart() {
    let x = lue(true);
    assert!(comparer(&x, &x, &HashMap::new()).is_empty());
    let l: Vec<Sabotage> = vec![
        ("source", |e| regle(e, "2").src = noms(&["poste"])), ("action", |e| regle(e, "1").base.pass = true), ("état", |e| regle(e, "1").base.on = false), ("ordre", |e| v6(e).rules.swap(0, 1)),
        ("négation", |e| regle(e, "6").dst_neg = false), ("interface", |e| regle(e, "5").base.sif = noms(&["wan"])), ("règle en plus", |e| v6(e).rules.push(r6("8", false, &["any"], &["any"], &["any"]))), ("règle en moins", |e| { v6(e).rules.pop(); }),
        ("objet cité", |e| v6(e).addr.set("srv", Addr6::new("srv", genre("2001:db8:3::12"), ""))), ("groupe cité", |e| v6(e).agrp.get_mut("srvs").unwrap().members.truncate(1)),
        ("service commun", |e| e.svc.set("web", Svc::new("web", vec![Atom::new(6, 443, 444)], ""))), ("service ICMPv6", |e| v6(e).svc.set("ping6", Svc::new("ping6", vec![Atom::new(ICMP6, 0, 255)], ""))),
        ("nom DNS", |e| e.addr.set("site", Addr::new("site", Genre::Fqdn("www.example.org".into()), ""))),
        ("route", |e| v6(e).routes[0].gw = Some(1)), ("route éteinte", |e| v6(e).routes[0].on = false), ("route en moins", |e| v6(e).routes.clear()),
        ("adresse d'interface", |e| v6(e).ifaces.get_mut("lan").unwrap().adresses.push((a("2001:db8:9::1"), 64))), ("adresse reçue", |e| v6(e).ifaces.get_mut("wan").unwrap().auto = Some("DHCPv6".into())),
        ("IPv6 coupé", |e| v6(e).etat = Etat6::Inactif), ("IPv6 d'un seul côté", |e| e.six = None),
        ("horaire", |e| regle(e, "2").base.flag("manual", "Planning « nuit » à recréer.")), ("condition", |e| regle(e, "2").base.critere("schedule", false, vec![4], "nuit".into())),
    ];
    for (quoi, f) in l {
        let mut y = x.clone();
        f(&mut y);
        assert_eq!(ecarts(&x, &y), [1, 1], "{quoi}");
    }
}
#[test]
fn illisible_des_deux_cotes() {
    let mut x = lue(true);
    regle(&mut x, "2").src = noms(&["lan6", "inconnu"]);
    assert_eq!(ecarts(&x, &x), [1, 1]);
    let l = comparer(&x, &x, &HashMap::new());
    assert!(l[0].msg.contains("2 (IPv6)") && l[0].msg.contains("à comparer à la main"), "{l:#?}");
    // Une règle éteinte ne laisse rien passer.
    regle(&mut x, "2").base.on = false;
    assert_eq!(ecarts(&x, &x), [0, 0]);
}
/// Noms d'objets, groupes ouverts, numéros, commentaires et noms d'interfaces : rien de tout cela ne change le sens.
#[test]
fn renommages_sans_ecart() {
    let x = lue(true);
    let mut y = x.clone();
    for n in ["lan6", "poste", "srv", "srv2", "plage", "dehors"] {
        let o = v6(&mut y).addr.get(n).unwrap().clone();
        v6(&mut y).addr.set(&format!("N_{n}"), o);
    }
    for (k, r) in v6(&mut y).rules.iter_mut().enumerate() {
        (r.base.id, r.base.name, r.base.comment) = ((k + 40).to_string(), "autre".into(), "autre".into());
        r.src.iter_mut().filter(|n| *n != "any").for_each(|n| *n = format!("N_{n}"));
        if r.dst == ["srvs"] {
            r.dst = noms(&["N_srv2", "N_srv"]);
        }
    }
    let ports: HashMap<String, String> = [("lan", "port2"), ("dmz", "port3"), ("wan", "port1")].iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
    let (vieux, routes) = (v6(&mut y).ifaces.clone(), v6(&mut y).routes.clone());
    v6(&mut y).ifaces = Default::default();
    vieux.iter().for_each(|(n, i)| v6(&mut y).ifaces.set(&ports[n], i.clone()));
    v6(&mut y).routes = routes;
    y.ifaces = ecrite(&x).ifaces;
    for r in &mut v6(&mut y).rules {
        r.base.sif.iter_mut().chain(&mut r.base.dif).for_each(|n| *n = ports[n].clone());
    }
    assert!(comparer(&x, &y, &ports).is_empty(), "{:#?}", comparer(&x, &y, &ports));
    // Un objet que rien ne cite : à relire, sans plus.
    let mut z = x.clone();
    v6(&mut z).addr.set("libre", Addr6::new("libre", genre("2001:db8:77::1"), ""));
    let l = comparer(&x, &z, &HashMap::new());
    assert!(l.len() == 1 && l[0].sev == "verify", "{l:#?}");
}
/// La comparaison entière rend le code 2.
#[test]
fn comparaison_entiere_code_2() {
    let conv = |f: fn(&mut Ir)| {
        let mut r = convertir(exemples::FORTIGATE, true, &Options { ifaces: exemples::ifaces(true), ..Default::default() });
        r.lu.six = lue(true).six;
        f(&mut r.lu);
        compare::Conversion::Seule(r)
    };
    let code = |a: &compare::Conversion, b: &compare::Conversion| compare::comparer(a, b, ["", ""]).unwrap().code();
    let (x, seul4) = (conv(|_| ()), conv(|e| e.six = None));
    assert_eq!(code(&seul4, &seul4), 0);
    assert_eq!([code(&x, &seul4), code(&seul4, &x), code(&x, &conv(|e| v6(e).routes.clear()))], [2, 2, 2]);
}

/* ---------- retouches ---------- */

/// Règle 1 : les deux familles. Règle 2 : IPv4 seul. Règle 3 : IPv6 seul.
fn double() -> Ir {
    let mut ir = lue(false);
    let r = |id: &str, dst: &[&str], svc: &[&str]| Regle { id: id.into(), name: format!("R{id}"), src: noms(&["any"]), dst: noms(dst), svc: noms(svc), ..Default::default() };
    for (n, x) in [("quatre_bis", 167772161), ("cinq", 167772165)] {
        ir.addr.set(n, Addr::new(n, Genre::Ip(x, x), ""));
    }
    for n in ["web_bis", "ssh", "ssh_bis"] {
        let p = if n == "web_bis" { 443 } else { 22 };
        ir.svc.set(n, Svc::new(n, vec![Atom::new(6, p, p)], ""));
    }
    ir.addr.set("site_bis", Addr::new("site_bis", Genre::Fqdn("www.example.com".into()), ""));
    ir.sgrp.set("gs", Groupe { members: noms(&["web", "dns"]), comment: String::new() });
    ir.rules = vec![r("1", &["quatre", "site"], &["gs"]), r("2", &["quatre_bis"], &["ssh"])];
    let mut seize = r6("1", true, &["any"], &["srv", "site"], &["gs"]);
    seize.base.name = "R1".into();
    v6(&mut ir).svc.set("echo_six", Svc::new("echo_six", vec![Atom::new(ICMP6, 128, 128)], ""));
    v6(&mut ir).rules = vec![seize, r6("3", false, &["poste"], &["any"], &["web"])];
    ir
}
fn jouer(ir: &mut Ir, t: &str) -> Bilan {
    appliquer(ir, &lire_ops(&J::lire(t).unwrap()).unwrap(), true, &[], "")
}
fn vue6(ir: &Ir) -> String {
    format!("{:?}", ir.six.as_ref().unwrap().rules.iter().map(|r| (&r.src, &r.dst, &r.base.svc, &r.base.sif, &r.base.dif, r.base.on, r.base.pass)).collect::<Vec<_>>())
}
#[test]
fn retouches_refusees_en_ipv6() {
    for (op, mot) in [
        (r#"{"op":"regle","id":"1","set":{"on":false}}"#, "vaut aussi en IPv6"), (r#"{"op":"regle","id":"1","set":{"pass":false}}"#, "vaut aussi en IPv6"),
        (r#"{"op":"regle","id":"1","set":{"svc":["ssh"]}}"#, "vaut aussi en IPv6"), (r#"{"op":"regle","id":"1","set":{"sif":["lan"]}}"#, "vaut aussi en IPv6"), (r#"{"op":"regle","id":"1","set":{"dif":["wan"]}}"#, "vaut aussi en IPv6"),
        (r#"{"op":"regle","id":"1","set":{"src":["cinq"],"on":false}}"#, "vaut aussi en IPv6"),
        (r#"{"op":"regle","id":"3","set":{"on":false}}"#, "ne se retouche pas en IPv6"), (r#"{"op":"regle","id":"3 (IPv6)","set":{"pass":true}}"#, "ne se retouche pas en IPv6"),
        (r#"{"op":"renommer","kind":"svc","from":"web","to":"HTTPS_X"}"#, "partie IPv6"), (r#"{"op":"renommer","kind":"sgrp","from":"gs","to":"gs_x"}"#, "partie IPv6"), (r#"{"op":"renommer","kind":"addr","from":"site","to":"site_x"}"#, "partie IPv6"),
        // Un nom déjà pris en IPv6 : la règle IPv6 qui le cite viserait aussi cet objet.
        (r#"{"op":"renommer","kind":"svc","from":"ssh","to":"Echo_Six"}"#, "partie IPv6"), (r#"{"op":"renommer","kind":"addr","from":"cinq","to":"SRV"}"#, "partie IPv6"),
        (r#"{"op":"fusionner","kind":"svc","keep":"web_bis","drop":["web"]}"#, "partie IPv6"), (r#"{"op":"fusionner","kind":"svc","keep":"web","drop":["web_bis"]}"#, "partie IPv6"), (r#"{"op":"fusionner","kind":"addr","keep":"site_bis","drop":["site"]}"#, "partie IPv6"),
    ] {
        let avant = double();
        let mut ir = avant.clone();
        let b = jouer(&mut ir, &format!("[{op}]"));
        assert!(b.ops[0].etat == "refused" && b.ops[0].msg.contains(mot) && !b.ops[0].absent, "{op} : {:#?}", b.ops);
        assert_eq!(vue6(&ir), vue6(&avant), "{op}");
        assert!(ir.rules[0].on && ir.rules[0].pass && ir.svc.has("web") && ir.issues.iter().any(|p| p.sev == "manual" && p.lieu == "Retouche 1"), "{op}");
    }
}
#[test]
fn retouches_en_lot_et_ipv6() {
    let avant = double();
    let mut ir = avant.clone();
    let b = jouer(&mut ir, r#"[{"op":"fusionner-tout","kinds":["addr","svc","agrp","sgrp"]},{"op":"renommer-lot","kinds":["addr","svc","sgrp"],"prefix":"X_"}]"#);
    assert!(b.ops[0].change == 2 && b.ops[0].msg.contains("cités en IPv6"), "{:#?}", b.ops);
    for n in ["web", "web_bis", "dns"] {
        assert_eq!(ir.svc.has(n), n != "web_bis", "{n}");
    }
    assert!(ir.svc.has("X_ssh") && !ir.svc.has("ssh_bis") && ir.addr.has("site") && ir.addr.has("X_site_bis") && ir.sgrp.has("gs") && ir.addr.has("X_cinq"));
    assert_eq!(vue6(&ir), vue6(&avant));
    assert!(graves(&ir.issues) == 0);
}
#[test]
fn retouches_de_la_partie_ipv4() {
    let avant = double();
    let mut ir = avant.clone();
    let b = jouer(&mut ir, r#"[{"op":"regle","id":"1","set":{"src":["cinq"],"comment":"vu","name":"Publication"}},{"op":"regle","id":"2","set":{"on":false}}]"#);
    assert!(b.ops.iter().all(|o| o.etat == "ok") && b.ops[0].msg.contains("Partie IPv6 inchangée"), "{:#?}", b.ops);
    assert!(ir.rules[0].src == ["cinq"] && !ir.rules[1].on);
    assert_eq!(vue6(&ir), vue6(&avant));
    let s = ir.six.as_ref().unwrap();
    assert_eq!((s.rules[0].base.name.as_str(), s.rules[0].base.comment.as_str()), ("Publication", "vu"));
    assert!(ir.issues.iter().any(|p| p.lieu == "Règle 1" && p.sev == "verify" && p.msg.contains("partie IPv6 garde")));
    assert!(graves(&ir.issues) == 0, "{:#?}", ir.issues);
    // Sans IPv6, la même retouche est permise.
    let mut ir = double();
    ir.six = None;
    assert_eq!(jouer(&mut ir, r#"[{"op":"regle","id":"1","set":{"on":false}}]"#).ops[0].etat, "ok");
}
/// Une politique FortiGate découpée (« 1a », « 1b ») garde sa seule partie IPv6, « 1 ».
#[test]
fn retouche_d_une_politique_decoupee() {
    let mut ir = double();
    ir.fgt = true;
    ir.rules[0].id = "1a".into();
    let b = jouer(&mut ir, r#"[{"op":"regle","id":"1a","set":{"on":false}},{"op":"regle","id":"1a","set":{"name":"Neuf"}}]"#);
    assert_eq!((b.ops[0].etat, b.ops[1].etat), ("refused", "ok"));
    assert_eq!(ir.six.unwrap().rules[0].base.name, "Neuf");
}

/* ---------- rapports ---------- */

#[test]
fn lignes_et_compteur_du_rapport() {
    let opt = Options { ifaces: exemples::ifaces(true), ..Default::default() };
    let mut r = convertir(exemples::FORTIGATE, true, &opt);
    let pdf = |r: &sw1tch::Resultat| { let b = rapport_pdf::conversion(r, &opt, &[], 0); String::from_utf8_lossy(&b).into_owned() };
    assert!(!pdf(&r).contains("IPv6)") && !pdf(&r).contains("Dont r") && !r.json().ecrire().contains("rules6"));
    r.ir.six = lue(true).six;
    r.trace.extend(traces(&r.ir));
    r.stats.rules6 = 7;
    assert!(r.rapport().contains("\"Règle\";\"2 (IPv6)\"") && r.json().ecrire().contains("\"rules6\":7"));
    assert!(pdf(&r).contains("Dont r") && pdf(&r).contains("2 \\(IPv6\\)"));
}

/* ---------- confs entières, jusqu'au rapport ---------- */

const SNS6: &str = "CONFIG NETWORK INTERFACE CREATE ifname=ethernet0 name=out Protected=0 State=1 Address=203.0.113.2 Mask=255.255.255.0
CONFIG NETWORK INTERFACE CREATE ifname=ethernet1 name=in Protected=1 State=1 Address=10.0.1.1 Mask=255.255.255.0
CONFIG NETWORK INTERFACE CREATE ifname=ethernet2 name=dmz1 Protected=1 State=1 Address=10.0.3.1 Mask=255.255.255.0
CONFIG NETWORK INTERFACE IPV6 ADDRESS ADD ifname=ethernet1 address=2001:db8:1::1 mask=64
CONFIG OBJECT HOST NEW name=srv6 ipv6=2001:db8:3::1 resolve=static
CONFIG OBJECT NETWORK NEW name=lan6 ipv6=2001:db8:1:: prefixlenv6=64
CONFIG OBJECT FQDN NEW name=www.example.com ip=198.51.100.7 ipv6=2001:db8:99::7
CONFIG OBJECT FQDN NEW name=www.example.org ip=198.51.100.8 ipv6=2001:db8:99::8
CONFIG OBJECT GROUP NEW name=dedans
CONFIG OBJECT GROUP ADDTO group=dedans node=internet
CONFIG OBJECT GROUP NEW name=dehors
CONFIG OBJECT GROUP ADDTO group=dehors node=dedans
CONFIG OBJECT GROUP ADDTO group=dehors node=srv6
";
const RECUE: &str = "CONFIG NETWORK INTERFACE IPV6 ADDRESS ADD ifname=ethernet2 address=SLAAC\n";
fn sns6(fortios: &str, plus: &str, l: &[&str]) -> sw1tch::Resultat {
    let t = l.iter().fold(format!("{SNS6}{plus}"), |t, x| t + &format!("CONFIG FILTER RULE INSERT index=9 type=filter state=on {x}{}\n", if x.contains("dstport=") { "" } else { " dstport=any" }));
    convertir(&t, false, &Options { fortios: fortios.into(), ..Default::default() })
}
fn lignes<'a>(r: &'a sw1tch::Resultat, id: &str) -> Vec<&'a Trace> {
    r.trace.iter().filter(|t| t.de == format!("{id} (IPv6)")).collect()
}
/// Risques posés par le contrôle IPv6, avec ou sans annonce.
fn rejeu(r: &sw1tch::Resultat) -> Vec<&Point> {
    r.risques().filter(|p| p.msg.contains("accès IPv6 ouvert")).collect()
}
/// La conf écrite est relue pour la version visée : l'option qui inverse les adresses change de sens en 7.2.
#[test]
fn nom_dns_nie_selon_la_branche() {
    for v in ["6.4", "7.0", "7.2", "7.4", "7.6"] {
        for action in ["pass", "block"] {
            let r = sns6(v, "", &[&format!("action={action} srctarget=!www.example.com dsttarget=srv6"), "action=pass srctarget=lan6 dsttarget=any"]);
            assert!(r.fichiers[0].texte.contains("-negate enable"), "{v} {action}");
            assert!(rejeu(&r).is_empty(), "{v} {action} {:#?}", rejeu(&r));
        }
    }
}
/// Une règle écrite que la relecture ne sait pas trancher compte pour le pire.
#[test]
fn regle_ecrite_indecise() {
    let ir = lue(false);
    for (id, pass) in [("2", true), ("1", false)] {
        let mut e = ecrite(&ir);
        assert_eq!(regle(&mut e, id).base.pass, pass);
        regle(&mut e, id).base.vide = true;
        assert!(graves(&controle(&ir, &e)) > 0, "{id}");
    }
}
#[test]
fn elargissement_annonce_dit_une_fois() {
    // Deux noms DNS : vers Stormshield, la source devient tout IPv6. L'écriture l'annonce, le rejeu ne le répète pas.
    let t = |plus: &str| format!("config system interface\n edit \"lan\"\n  set ip 10.0.1.1 255.255.255.0\n  set role lan\n  config ipv6\n   set ip6-address 2001:db8:1::1/64\n  end\n next\n edit \"wan\"\n  set ip 203.0.113.2 255.255.255.0\n  set role wan\n next\nend\nconfig firewall address6\n edit \"d1\"\n  set type fqdn\n  set fqdn \"a.example.com\"\n next\n edit \"d2\"\n  set type fqdn\n  set fqdn \"b.example.com\"\n next\nend\nconfig firewall service custom\n edit \"HTTPS\"\n  set tcp-portrange 443\n next\nend\nconfig firewall policy\n{plus} edit 1\n  set srcintf \"lan\"\n  set dstintf \"wan\"\n  set action accept\n  set srcaddr6 \"d1\"\n  set dstaddr6 \"d2\"\n  set service \"HTTPS\"\n next\nend\n");
    let r = convertir(&t(""), true, &Options::default());
    assert!(lignes(&r, "1")[0].effet == "Accès élargi" && lignes(&r, "1")[0].a_regler());
    assert!(rejeu(&r).is_empty(), "{:#?}", rejeu(&r));
    // « internet » sans réseau interne ni WAN connus.
    let vers = |effet: &str, msg: &str, f: fn(&mut Ir)| {
        let mut ir = lue(false);
        v6(&mut ir).ifaces = Default::default();
        v6(&mut ir).routes.clear();
        v6(&mut ir).rules = vec![r6("1", false, &["poste"], &["any"], &["any"]), r6("2", true, &["lan6"], &["internet"], &["web"])];
        let mut e = ecrite(&ir);
        regle(&mut e, "2").dst = noms(&["any"]);
        f(&mut e);
        let mut t = traces(&ir);
        (t[1].off, t[1].effet) = (true, if effet.is_empty() { "À compléter" } else { "Accès élargi" });
        t[1].flags = vec![Marque { sev: "manual", msg: msg.into() }];
        graves(&rejouer(&ir, &e, &t, TOUT))
    };
    let dit = "ACCÈS ÉLARGI : « internet » en destination devient « all » en IPv6.";
    assert_eq!(vers("Accès élargi", dit, |_| ()), 0);
    // L'annonce ne couvre ni une autre règle, ni un autre bout, ni un autre service, ni un blocage perdu.
    assert!(vers("", dit, |_| ()) > 0);
    assert!(vers("Accès élargi", "ACCÈS ÉLARGI : autre chose.", |_| ()) > 0);
    let autres: [fn(&mut Ir); 4] = [
        |e| regle(e, "2").src = noms(&["any"]),
        |e| regle(e, "2").base.svc = noms(&["any"]),
        |e| { v6(e).rules.remove(0); },
        |e| v6(e).rules.push(r6("9", true, &["dehors"], &["srv"], &["rdp"])),
    ];
    for (k, f) in autres.into_iter().enumerate() {
        assert!(vers("Accès élargi", dit, f) > 0, "{k}");
    }
}
/// Une interface interne dont le réseau IPv6 n'est pas connu n'est pas « internet ».
#[test]
fn internet_et_reseau_interne_inconnu() {
    let casse = "CONFIG NETWORK INTERFACE IPV6 ADDRESS ADD ifname=ethernet2 address=zz::zz mask=64\n";
    let (pass, block) = ("action=pass srctarget=lan6 dstport=any", "action=block srctarget=any dstport=any");
    for inconnu in [RECUE, casse] {
        // Autorisation : un groupe, même imbriqué, ne se limite pas à l'interface WAN.
        for d in ["dedans", "dehors", "internet,srv6"] {
            let r = sns6("", inconnu, &[&format!("{pass} dsttarget={d}")]);
            let t = lignes(&r, "1")[0];
            assert!(t.effet == "Accès élargi" && t.a_regler() && t.flags.iter().any(|f| f.msg.starts_with("ACCÈS ÉLARGI") && f.msg.contains("dmz1")), "{d} {t:#?}");
            assert!(rejeu(&r).is_empty(), "{d} {:#?}", rejeu(&r));
        }
        // La source aussi, et une interface interne choisie dans la règle.
        let r = sns6("", inconnu, &["action=pass srctarget=dedans dsttarget=srv6", "action=pass srctarget=lan6 dsttarget=internet dstif=dmz1"]);
        assert!(["1", "2"].iter().all(|i| lignes(&r, i)[0].effet == "Accès élargi"));
        // Seul, « internet » est limité à l'interface WAN : rien ne s'ouvre vers l'intérieur.
        let r = sns6("", inconnu, &[&format!("{pass} dsttarget=internet")]);
        assert!(r.fichiers[0].texte.contains("set dstintf \"out\"") && lignes(&r, "1")[0].effet != "Accès élargi" && rejeu(&r).is_empty(), "{:#?}", lignes(&r, "1"));
        // Blocage de « tout sauf internet » : le réseau inconnu n'est plus bloqué.
        for d in ["!internet", "!dedans"] {
            let r = sns6("", inconnu, &[&format!("{block} dsttarget={d}"), "action=pass srctarget=any dsttarget=any"]);
            let t = lignes(&r, "1")[0];
            assert!(t.effet.starts_with("Blocage") && t.a_regler() && t.flags.iter().any(|f| f.msg.contains("dmz1")), "{d} {t:#?}");
        }
        // Blocage d'« internet » : il bloque plus que l'original, et le dit.
        let r = sns6("", inconnu, &[&format!("{block} dsttarget=dedans"), "action=pass srctarget=any dsttarget=any"]);
        let t = lignes(&r, "1")[0];
        assert!(!t.a_regler() && t.flags.iter().any(|f| f.sev == "verify" && f.msg.contains("dmz1")), "{t:#?}");
    }
    // Tout est connu : rien à dire.
    let r = sns6("", "CONFIG NETWORK INTERFACE IPV6 ADDRESS ADD ifname=ethernet2 address=2001:db8:3::f mask=64\n", &[&format!("{pass} dsttarget=dedans")]);
    assert!(!lignes(&r, "1")[0].a_regler() && rejeu(&r).is_empty());
}
/// Le contrôle voit ce cas sans l'annonce de l'écriture.
#[test]
fn reseau_interne_inconnu_vu_par_le_controle() {
    for de_fgt in [false, true] {
        let mut ir = lue(de_fgt);
        v6(&mut ir).rules = vec![r6("1", true, &["lan6"], &["internet"], &["web"])];
        ir.ifaces.set("wifi", Iface { name: "wifi".into(), to: "port4".into(), ..Default::default() });
        v6(&mut ir).ifaces.set("wifi", Iface6 { auto: Some("SLAAC".into()), ..Default::default() });
        for (n, t) in [("c1", "::-2001:db8:0:ffff:ffff:ffff:ffff:ffff"), ("c2", "2001:db8:1:1::-2001:db8:2:ffff:ffff:ffff:ffff:ffff"), ("c3", "2001:db8:3:1::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")] {
            v6(&mut ir).addr.set(n, Addr6::new(n, genre(t), ""));
        }
        let mut e = ecrite(&ir);
        regle(&mut e, "1").dst = noms(&["c1", "c2", "c3"]);
        let l = controle(&ir, &e);
        assert!(graves(&l) > 0 && l.iter().any(|p| p.msg.contains("(wifi)")), "{de_fgt} {l:#?}");
        // Limitée à l'interface WAN, la règle écrite n'ouvre rien de plus.
        regle(&mut e, "1").base.dif = noms(&["port1"]);
        assert_eq!(graves(&controle(&ir, &e)), 0, "{de_fgt}");
    }
}
/// Le PDF ne dit pas « aucun écart » quand des règles manquent, et ne compte que ce que le contrôle a trouvé.
#[test]
fn bilan_ipv6_du_pdf() {
    let pdf = |r: &sw1tch::Resultat| { let b = rapport_pdf::conversion(r, &Options::default(), &[], 0); String::from_utf8_lossy(&b).into_owned() };
    let l = ["action=pass srctarget=lan6 dsttarget=srv6", "action=block srctarget=any dsttarget=srv6"];
    let r = sns6("6.2", "", &l);
    assert!(lignes(&r, "1")[0].vers == "Non écrite");
    let t = pdf(&r);
    assert!(!t.contains("aucun \\351cart") && t.contains("non \\351crites\\240: 2") && t.contains("rien \\340 rejouer"), "{:#?}", t.lines().filter(|l| l.contains("IPv6")).collect::<Vec<_>>());
    let mut r = sns6("7.6", "", &l);
    assert!(r.stats.ecarts6 == 0 && pdf(&r).contains("aucun \\351cart"));
    r.ir.issues.push(point("verify", "Groupe x (IPv6)", "Des membres non convertibles ont été retirés."));
    assert!(pdf(&r).contains("aucun \\351cart"));
    r.stats.ecarts6 = 3;
    assert!(pdf(&r).contains("3 \\351cart"));
    // NAT64 : l'autorisation est écrite, mais ne laisse rien passer.
    let t = "config system interface\n edit \"port1\"\n  config ipv6\n   set ip6-address 2001:db8:f::2/64\n  end\n next\nend\nconfig firewall policy\n edit 1\n  set srcintf \"port1\"\n  set dstintf \"any\"\n  set action accept\n  set srcaddr6 \"all\"\n  set dstaddr6 \"all\"\n  set service \"ALL\"\n  set nat64 enable\n next\nend\n";
    let r = convertir(t, true, &Options::default());
    assert!(r.trace.iter().any(|t| t.off && t.effet == "Flux coupé"), "{:?}", r.trace);
    let t = pdf(&r);
    assert!(t.contains("coup\\351es\\240: 1") && !t.contains(": aucun \\351cart"), "{:#?}", t.lines().filter(|l| l.contains("IPv6")).collect::<Vec<_>>());
}
/// Une publication IPv6 n'est pas reprise, mais la comparaison voit qu'elle a changé.
#[test]
fn vip6_differente_dans_la_comparaison() {
    let conf = |vip: &str, cite: &str| {
        let t = format!("config system interface\n edit \"port1\"\n  set ip 203.0.113.2 255.255.255.0\n  set role wan\n  config ipv6\n   set ip6-address 2001:db8:f::2/64\n  end\n next\nend\nconfig firewall vip6\n edit \"V\"\n  set extip 2001:db8:f::10\n{vip} next\nend\nconfig firewall vipgrp6\n edit \"G\"\n  set member \"V\"\n next\nend\nconfig firewall service custom\n edit \"HTTPS\"\n  set tcp-portrange 443\n next\nend\nconfig firewall policy\n edit 1\n  set srcintf \"port1\"\n  set dstintf \"any\"\n  set action accept\n  set srcaddr6 \"all\"\n  set dstaddr6 \"{cite}\"\n  set service \"HTTPS\"\n next\nend\n");
        compare::Conversion::Seule(convertir(&t, true, &Options::default()))
    };
    let base = "  set mappedip 2001:db8:3::1\n  set portforward enable\n  set extport 443\n  set mappedport 8443\n  set src-filter 2001:db8:5::/64\n";
    let code = |a: &str, b: &str, cite: &str| compare::comparer(&conf(a, cite), &conf(b, cite), ["", ""]).unwrap().code();
    for cite in ["V", "G"] {
        assert_eq!(code(base, base, cite), 0);
        assert_eq!(code(base, &format!("  set comment \"autre\"\n  set uuid 1-2\n  set color 3\n  set nat66 enable\n{base}"), cite), 0);
        for (x, y) in [("2001:db8:3::1", "2001:db8:3::2"), ("mappedport 8443", "mappedport 22"), ("2001:db8:5::/64", "2001:db8:6::/64"), ("  set src-filter 2001:db8:5::/64\n", "")] {
            assert!(base.contains(x));
            assert_eq!([code(base, &base.replace(x, y), cite), code(&base.replace(x, y), base, cite)], [2, 2], "{x} {cite}");
        }
    }
}
/// Avant 6.4, rien n'est écrit en IPv6 : un port qui n'a que de l'IPv6 n'est pas sur la cible.
#[test]
fn port_en_ipv6_seul_selon_la_branche() {
    for (v, ecrit) in [("6.2", false), ("6.4", true), ("7.6", true)] {
        let ports = [("in", "port2", "10.0.1.1/24"), ("dmz2", "port5", "")].map(|(s, d, ip)| LigneIface { src: s.into(), dst: d.into(), ip: ip.into(), wan: false });
        let t = "[ethernet1]\nName=in\nState=1\nProtected=1\nAddress=10.0.1.1\nMask=255.255.255.0\n[ethernet3]\nName=dmz2\nState=1\nProtected=1\nCONFIG NETWORK INTERFACE IPV6 ADDRESS ADD ifname=dmz2 address=2001:db8:8::1 mask=64\nCONFIG OBJECT HOST NEW name=h6 ipv6=2001:db8:3::1 resolve=static\nCONFIG FILTER RULE INSERT index=9 type=filter state=on action=pass srctarget=h6 dsttarget=any dstport=any\n";
        let r = convertir(t, false, &Options { ifaces: ports.to_vec(), fortios: v.into(), ..Default::default() });
        let ifs = &r.fichiers.iter().find(|f| f.id == "ifs").unwrap().texte;
        assert_eq!(ifs.contains("edit \"port5\""), ecrit, "{v}");
        assert_eq!(sw1tch::ecrit_ifs::reprises(&r.ir, true).contains("dmz2"), ecrit, "{v}");
        assert!(sw1tch::ecrit_ifs::reprises(&r.ir, true).contains("in"));
    }
}
#[test]
fn icmpv6_precis_vers_stormshield() {
    let t = "config system interface\n edit \"lan\"\n  config ipv6\n   set ip6-address 2001:db8:1::1/64\n  end\n next\nend\nconfig firewall service custom\n edit \"PING6\"\n  set protocol ICMP6\n  set icmptype 128\n next\nend\nconfig firewall policy\n edit 1\n  set srcintf \"lan\"\n  set dstintf \"any\"\n  set action accept\n  set srcaddr6 \"all\"\n  set dstaddr6 \"all\"\n  set service \"PING6\"\n next\nend\n";
    let r = convertir(t, true, &Options::default());
    assert!(r.fichiers[0].texte.contains("icmptype=128") && r.ir.issues.iter().any(|p| p.msg.contains("icmptype") && p.msg.contains("laisse passer tout ICMPv6")));
}
/// Une règle limitée à des interfaces connues ne perd rien derrière une interface inconnue.
#[test]
fn reseau_inconnu_hors_des_interfaces_de_la_regle() {
    for d in ["!dedans", "!internet"] {
        for (i, perdu) in [("out", false), ("in", false), ("dmz1", true), ("out,dmz1", true)] {
            for action in ["block", "pass"] {
                let r = sns6("", RECUE, &[&format!("action={action} srctarget=any dsttarget={d} dstif={i}"), "action=pass srctarget=any dsttarget=any"]);
                let t = lignes(&r, "1")[0];
                assert_eq!(t.flags.iter().any(|f| f.msg.contains("dmz1")), perdu, "{action} {d} {i} {t:#?}");
                assert_eq!(t.effet == "Blocage incomplet" && t.a_regler(), perdu && action == "block", "{action} {d} {i} {t:#?}");
                assert!(rejeu(&r).is_empty());
            }
        }
    }
    // Vers « internet », par une interface interne connue : le réseau inconnu reste fermé.
    let r = sns6("", RECUE, &["action=pass srctarget=lan6 dsttarget=dehors dstif=in"]);
    assert!(!lignes(&r, "1")[0].a_regler() && rejeu(&r).is_empty(), "{:#?}", lignes(&r, "1"));
}
/// En NAT central, une redirection IPv6 vaut sans qu'aucune politique la cite.
#[test]
fn vip6_en_nat_central_dans_la_comparaison() {
    let conf = |central: &str, vip: &str| {
        let t = format!("config system settings\n set central-nat {central}\nend\nconfig system interface\n edit \"port1\"\n  set ip 203.0.113.2 255.255.255.0\n  set role wan\n  config ipv6\n   set ip6-address 2001:db8:f::2/64\n  end\n next\nend\nconfig firewall vip\n edit \"V\"\n  set extip 203.0.113.9\n  set mappedip \"10.0.1.9\"\n next\nend\nconfig firewall vip6\n edit \"V\"\n  set extip 2001:db8:f::10\n{vip} next\nend\nconfig firewall policy\n edit 1\n  set srcintf \"port1\"\n  set dstintf \"any\"\n  set action accept\n  set srcaddr6 \"all\"\n  set dstaddr6 \"all\"\n  set service \"ALL\"\n next\nend\n");
        compare::Conversion::Seule(convertir(&t, true, &Options::default()))
    };
    let code = |c: &str, a: &str, b: &str| compare::comparer(&conf(c, a), &conf(c, b), ["", ""]).unwrap().code();
    let base = "  set mappedip 2001:db8:3::1\n";
    assert_eq!(code("enable", base, base), 0);
    assert_eq!(code("enable", base, &format!("  set comment \"autre\"\n  set color 3\n{base}")), 0);
    assert_eq!(code("enable", base, "  set mappedip 2001:db8:3::2\n"), 2);
    // Sans NAT central, une redirection que rien ne cite n'ouvre rien.
    assert_eq!(code("disable", base, "  set mappedip 2001:db8:3::2\n"), 0);
}

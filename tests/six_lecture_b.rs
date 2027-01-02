//! Lecture IPv6 de pfSense, d'OPNsense et de Palo Alto. Confs fictives, adresses de documentation.

use sw1tch::modele::six::*;
use sw1tch::modele::*;
use sw1tch::{convertir, lit_panos, lit_pf, Options, Resultat};

/* ---------- outils ---------- */

fn a(s: &str) -> u128 {
    ip6(s).unwrap()
}
fn six(ir: &Ir) -> &Ir6 {
    ir.six.as_ref().expect("pas de partie IPv6")
}
fn ids(l: &[Regle]) -> Vec<&str> {
    l.iter().map(|r| r.id.as_str()).collect()
}
fn ids6(ir: &Ir) -> Vec<&str> {
    ir.six.iter().flat_map(|s| &s.rules).map(|r| r.base.id.as_str()).collect()
}
fn r6<'a>(ir: &'a Ir, id: &str) -> &'a Regle6 {
    six(ir).rules.iter().find(|r| r.base.id == id).unwrap_or_else(|| panic!("règle {id} absente : {:?}", ids6(ir)))
}
fn dit(ir: &Ir, m: &str) -> bool {
    ir.issues.iter().any(|p| p.lieu.contains(m) || p.msg.contains(m))
}
fn flux(p: i64, port: i64) -> Atom {
    Atom::new(p, port, port)
}
/// Décision des règles IPv6, dans l'ordre : la première qui correspond l'emporte, sinon refus.
fn passe6(ir: &Ir, de: &str, src: &str, dst: &str, f: Atom) -> bool {
    let s = six(ir);
    let z = Resolveur6::new(ir, s);
    let dans = |l: &[String], neg, x: &str| { let c = z.cote(l, neg); assert!(!c.missing, "{l:?} illisible"); c.iv.iter().any(|v| v.0 <= a(x) && a(x) <= v.1) };
    for r in s.rules.iter().filter(|r| r.base.on && !r.base.vide) {
        let b = &r.base;
        let svc = z.svcs(&b.svc).is_none_or(|l| l.iter().any(|x| x.p == f.p && x.a <= f.a && f.a <= x.b));
        if (b.sif.is_empty() || b.sif.iter().any(|i| i == de)) && (!b.sif.is_empty() || b.dif.is_empty()) && svc && dans(&r.src, r.src_neg, src) && dans(&r.dst, r.dst_neg, dst) {
            return b.pass;
        }
    }
    false
}
fn passe4(ir: &Ir, de: &str, src: i64, dst: i64, f: Atom) -> bool {
    let z = Resolveur::new(ir);
    for r in ir.rules.iter().filter(|r| r.on && !r.vide) {
        let dans = |l: &[String], neg, x: i64| { let c = z.cote(l, neg); assert!(!c.missing, "{l:?} illisible"); c.iv.iter().any(|v| v.0 <= x && x <= v.1) };
        if (r.sif.is_empty() || r.sif.iter().any(|i| i == de)) && (!r.sif.is_empty() || r.dif.is_empty()) && z.svcs(&r.svc).is_none_or(|l| l.iter().any(|x| x.p == f.p && x.a <= f.a && f.a <= x.b)) && dans(&r.src, r.src_neg, src) && dans(&r.dst, r.dst_neg, dst) {
            return r.pass;
        }
    }
    false
}
fn n4(s: &str) -> i64 {
    sw1tch::outils::ip2n(s).unwrap()
}
/// Aucune règle IPv6 égarée dans le code IPv4, et aucune liste vide.
fn saine(ir: &Ir) {
    // Les règles lues sont comptées une fois, même si elles sont écrites dans les deux familles.
    assert!(six(ir).lues > 0 && !six(ir).addr.keys().any(|n| n.starts_with(PLACE_A)), "aucune adresse provisoire ne vient de la lecture");
    for r in &six(ir).rules {
        assert!(r.base.src.is_empty() && r.base.dst.is_empty() && !r.src.is_empty() && !r.dst.is_empty() && !r.base.svc.is_empty(), "{r:?}");
    }
}

/* ---------- pfSense et OPNsense ---------- */

const SANS: &str = "<webgui><protocol>https</protocol><noantilockout/></webgui><disablenatreflection>yes</disablenatreflection>";
const SNAT: &str = "<nat><outbound><mode>disabled</mode></outbound></nat>";
const IFS: &str = "<interfaces><wan><enable>1</enable><if>em0</if><ipaddr>203.0.113.2</ipaddr><subnet>29</subnet><ipaddrv6>2001:db8:f::2</ipaddrv6><subnetv6>64</subnetv6><gateway>GW</gateway></wan><lan><enable>1</enable><if>em1</if><ipaddr>10.0.0.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan><opt1><enable>1</enable><if>em2</if><descr>DMZ</descr><ipaddr>172.16.10.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:2::1</ipaddrv6><subnetv6>64</subnetv6></opt1></interfaces>";

/// pfSense, IPv6 permis.
fn pf(corps: &str) -> String {
    format!("<pfsense><system>{SANS}<ipv6allow/></system>{SNAT}{IFS}{corps}</pfsense>")
}
/// OPNsense récent, IPv6 permis.
fn opn(corps: &str) -> String {
    format!("<opnsense><system>{SANS}</system>{SNAT}{IFS}<OPNsense><Interfaces><settings><disableipv6>0</disableipv6></settings></Interfaces></OPNsense>{corps}</opnsense>")
}
fn lire(t: &str) -> Ir {
    lit_pf::lire(t, &[])
}
fn conv(t: &str) -> Resultat {
    convertir(t, false, &Options::default())
}
fn filtre(l: &[String]) -> String {
    format!("<filter>{}</filter>", l.iter().map(|r| format!("<rule>{r}</rule>")).collect::<String>())
}
/// Règle du LAN : action, famille, source, destination, reste.
fn regle(action: &str, famille: &str, src: &str, dst: &str, reste: &str) -> String {
    let bout = |x: &str| {
        let (not, x) = x.strip_prefix('!').map_or(("", x), |x| ("<not>1</not>", x));
        if x == "any" { format!("<any>1</any>{not}") } else if ["lan", "opt1", "wan", "lanip", "(self)"].contains(&x) { format!("<network>{x}</network>{not}") } else { format!("<address>{x}</address>{not}") }
    };
    let f = if famille.is_empty() { String::new() } else { format!("<ipprotocol>{famille}</ipprotocol>") };
    format!("<type>{action}</type><interface>lan</interface>{f}<source>{}</source><destination>{}</destination>{reste}", bout(src), bout(dst))
}
fn alias(l: &[(&str, &str)]) -> String {
    format!("<aliases>{}</aliases>", l.iter().map(|(n, c)| format!("<alias><name>{n}</name><type>network</type><address>{c}</address></alias>")).collect::<String>())
}

#[test]
fn familles_des_deux_produits() {
    let l: Vec<String> = ["inet", "inet6", "inet46", ""].iter().map(|f| regle("pass", f, "any", "any", "")).collect();
    let (p, o) = (lire(&pf(&filtre(&l))), lire(&opn(&filtre(&l))));
    assert_eq!((ids(&p.rules), ids6(&p)), (vec!["1", "3", "4"], vec!["2", "3"]));
    // Sans famille, OPNsense laisse pf la déduire : les deux.
    assert_eq!((ids(&o.rules), ids6(&o)), (vec!["1", "3", "4"], vec!["2", "3", "4"]));
    for ir in [&p, &o] {
        saine(ir);
        assert_eq!((six(ir).etat, six(ir).lues), (Etat6::Actif, 4));
        assert!(!dit(ir, "Non repris : règle"), "{:?}", ir.issues);
        assert!(!ir.rules.iter().flat_map(|r| &r.flags).any(|f| f.msg.contains("seule la partie IPv4")));
    }
    // Sans famille, mais des adresses, un protocole ou une passerelle qui n'en ont qu'une.
    let gw = "<gateways><gateway_item><interface>wan</interface><gateway>203.0.113.1</gateway><name>GW</name></gateway_item><gateway_item><interface>wan</interface><gateway>fe80::1</gateway><name>GW6</name><ipprotocol>inet6</ipprotocol></gateway_item></gateways>";
    let o = lire(&opn(&format!("{gw}{}", filtre(&[
        regle("pass", "", "10.0.0.0/24", "any", ""), regle("pass", "", "any", "2001:db8:9::/48", ""), regle("pass", "", "any", "any", "<protocol>icmp</protocol>"), regle("pass", "", "any", "any", "<protocol>ipv6-icmp</protocol>"),
        regle("pass", "", "any", "any", "<gateway>GW</gateway>"), regle("pass", "", "any", "any", "<gateway>GW6</gateway>"),
    ]))));
    assert_eq!((ids(&o.rules).into_iter().filter(|i| !i.ends_with('G')).collect::<Vec<_>>(), ids6(&o)), (vec!["1", "3", "5"], vec!["2", "4", "6"]));
    assert_eq!(r6(&o, "6").base.dif, ["WAN"]);
}
/// Une règle écrite pour les deux familles est au même rang dans chacune.
#[test]
fn meme_ordre_qu_en_ipv4() {
    let f = |q: &str, dir: &str| format!("<floating>yes</floating>{q}<direction>{dir}</direction>");
    let l = [
        regle("pass", "inet46", "any", "opt1", ""), regle("block", "inet46", "any", "any", &f("", "in")), regle("pass", "inet46", "lan", "any", &f("<quick>1</quick>", "any")), regle("block", "inet46", "any", "opt1", &f("<quick>1</quick>", "out")),
        regle("pass", "inet46", "any", "wan", &f("", "in")), regle("block", "inet46", "lan", "any", "<disabled>1</disabled>"), regle("reject", "inet46", "any", "any", "<log>1</log>"),
    ];
    for t in [pf(&filtre(&l)), opn(&filtre(&l))] {
        let ir = lire(&t);
        assert_eq!(ids(&ir.rules), ids6(&ir));
        assert!(ids6(&ir).len() >= 7, "{:?}", ids6(&ir));
        for (x, y) in ir.rules.iter().zip(&six(&ir).rules) {
            assert_eq!((x.pass, x.on, x.reset, x.log, &x.sif, &x.dif, x.src_neg, x.dst_neg), (y.base.pass, y.base.on, y.base.reset, y.base.log, &y.base.sif, &y.base.dif, y.src_neg, y.dst_neg));
        }
    }
}
/// La lecture IPv6 d'une conf décide comme la lecture IPv4 de sa jumelle, où chaque adresse IPv6 est changée
/// pour une adresse IPv4 et où il ne reste que les règles IPv6.
#[test]
fn jumelle_ipv4() {
    const PAIRES: [(&str, &str); 7] = [("any", "any"), ("lan", "lan"), ("opt1", "opt1"), ("MIXTE", "QUATRE"), ("SIX", "SIX4"), ("2001:db8:2::10", "172.16.10.10"), ("IMBRIQUE", "IMBRIQUE4")];
    let al = alias(&[("MIXTE", "10.9.9.9 192.0.2.0/24 2001:db8:2::/65"), ("QUATRE", "172.16.10.0/25"), ("SIX", "2001:db8:9::/48"), ("SIX4", "198.51.100.0/24"), ("IMBRIQUE", "SIX V4 2001:db8:1::5"), ("V4", "192.0.2.7"), ("IMBRIQUE4", "SIX4 10.0.0.5")]);
    let mut g: u64 = 7;
    let mut tire = |n: usize| { g = g.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); ((g >> 33) as usize) % n };
    let (mut n, mut oui) = (0, 0);
    for tour in 0..600 {
        let est_pf = tour % 2 == 0;
        let (mut mixte, mut seule) = (vec![], vec![]);
        for _ in 0..1 + tire(6) {
            let (act, fam) = (["pass", "pass", "block"][tire(3)], ["inet6", "inet46", "inet"][tire(3)]);
            let (s, d) = (PAIRES[tire(PAIRES.len())], PAIRES[tire(PAIRES.len())]);
            let (ns, nd) = (if tire(5) == 0 { "!" } else { "" }, if tire(5) == 0 { "!" } else { "" });
            let mut reste = ["", "", "<protocol>tcp</protocol>", "<protocol>tcp/udp</protocol>"][tire(4)].to_string();
            if tire(2) == 0 {
                reste += &format!("<floating>yes</floating><direction>in</direction>{}", if tire(2) == 0 { "<quick>1</quick>" } else if est_pf { "" } else { "<quick>0</quick>" });
            }
            mixte.push(regle(act, fam, &format!("{ns}{}", s.0), &format!("{nd}{}", d.0), &reste));
            if fam != "inet" {
                seule.push(regle(act, "inet", &format!("{ns}{}", s.1), &format!("{nd}{}", d.1), &reste));
            }
        }
        let fait = |l: &[String]| lire(&if est_pf { pf(&format!("{al}{}", filtre(l))) } else { opn(&format!("{al}{}", filtre(l))) });
        let (x, y) = (fait(&mixte), fait(&seule));
        for (de6, de4) in [("2001:db8:1::5", "10.0.0.5"), ("2001:db8:1::42", "10.0.0.42")] {
            for (v6, v4) in [("2001:db8:2::10", "172.16.10.10"), ("2001:db8:2:0:8000::1", "172.16.10.200"), ("2001:db8:9::1", "198.51.100.1"), ("2001:db8:77::1", "192.0.2.1")] {
                for f in [flux(6, 443), flux(17, 53), flux(47, 0)] {
                    let (p, q) = (passe6(&x, "LAN", de6, v6, f), passe4(&y, "LAN", n4(de4), n4(v4), f));
                    assert_eq!(p, q, "{v6} {f:?}\n{mixte:#?}\n{:#?}", six(&x).rules);
                    (n, oui) = (n + 1, oui + usize::from(p));
                }
            }
        }
    }
    assert!(n > 10000 && oui > n / 10 && oui < n * 9 / 10, "{n} {oui}");
}
/// Dans la conf d'usine, « LAN IPv6 vers any » existe même quand IPv6 est coupé.
#[test]
fn ipv6_coupe_aucune_autorisation() {
    let usine = filtre(&[regle("pass", "inet", "lan", "any", "<descr>Default allow LAN to any rule</descr>"), regle("pass", "inet6", "lan", "any", "<descr>Default allow LAN IPv6 to any rule</descr>"), regle("pass", "inet46", "2001:db8:1::/64", "any", ""), regle("block", "inet6", "any", "2001:db8:2::/64", "<descr>non</descr>")]);
    for t in [pf(&usine).replace("<ipv6allow/>", ""), opn(&usine).replace("<disableipv6>0", "<disableipv6>1"), opn(&usine).replace("<OPNsense><Interfaces><settings><disableipv6>0</disableipv6></settings></Interfaces></OPNsense>", "").replace("<system>", "<system><ipv6allow>0</ipv6allow>")] {
        let ir = lire(&t);
        assert_eq!(six(&ir).etat, Etat6::Inactif);
        let r = conv(&t);
        assert_eq!(ids6(&r.ir), ["4"], "{t}");
        assert!(r.ir.six.iter().flat_map(|s| &s.rules).all(|r| !r.base.pass));
        assert!(dit(&r.ir, "aucune autorisation IPv6 n'est écrite") && dit(&r.ir, "Default allow LAN IPv6"), "{}", r.rapport());
        assert!(!dit(&r.ir, "« non »"), "un blocage gardé n'est pas « non repris »");
        assert_eq!(ids(&r.ir.rules), ["1"]);
    }
}
#[test]
fn interrupteur_de_sens_inverse() {
    let usine = filtre(&[regle("pass", "inet6", "lan", "any", ""), regle("pass", "inet46", "any", "any", ""), regle("block", "inet46", "any", "opt1", "")]);
    let neuf = "<OPNsense><Interfaces><settings><disableipv6>0</disableipv6></settings></Interfaces></OPNsense>";
    for s in [neuf, "<OPNsense><Interfaces><settings/></Interfaces></OPNsense>"] {
        assert_eq!(six(&lire(&opn(&usine).replace(neuf, s))).etat, Etat6::Actif, "{s}");
    }
    // Ancien réglage seul ; puis les deux : le récent décide.
    let ancien = opn(&usine).replace("<system>", "<system><ipv6allow>1</ipv6allow>");
    assert_eq!(six(&lire(&ancien.replace(neuf, ""))).etat, Etat6::Actif);
    assert_eq!(six(&lire(&ancien.replace("<disableipv6>0", "<disableipv6>1"))).etat, Etat6::Inactif);
    // Ni l'un ni l'autre : doute, alerte, et pas d'autorisation any vers any.
    let t = opn(&usine).replace(neuf, "");
    assert_eq!(six(&lire(&t)).etat, Etat6::Doute);
    let r = conv(&t);
    assert_eq!(ids6(&r.ir), ["1", "3"]);
    assert!(r.risques().any(|p| p.lieu == "IPv6" && p.msg.contains("sont écrites : 1.")), "{}", r.rapport());
    assert!(dit(&r.ir, "ne sont écrites que pour IPv4 : 2."));
    // Permis, mais aucune adresse : doute aussi, sans alerte.
    let nue = pf(&filtre(&[regle("pass", "inet6", "any", "any", ""), regle("pass", "inet6", "any", "2001:db8:2::/64", "")])).replace("ipaddrv6", "sans");
    assert_eq!((six(&lire(&nue)).etat, ids6(&conv(&nue).ir)), (Etat6::Doute, vec!["2"]));
}
/// Une liste vidée par le tri ne devient jamais « any ».
#[test]
fn alias_d_une_seule_famille() {
    let al = alias(&[("SIX", "2001:db8:9::/48 2001:db8:a::1"), ("QUATRE", "198.51.100.0/24 192.0.2.1"), ("MIXTE", "198.51.100.7 2001:db8:9::7"), ("GROUPE", "SIX"), ("VIDE", "")]);
    let l: Vec<String> = ["SIX", "QUATRE", "MIXTE", "GROUPE", "VIDE", "!SIX", "!QUATRE", "!MIXTE"].iter().map(|d| regle("pass", "inet46", "any", d, "")).collect();
    for t in [pf(&format!("{al}{}", filtre(&l))), opn(&format!("{al}{}", filtre(&l)))] {
        let ir = lire(&t);
        saine(&ir);
        assert_eq!((ids(&ir.rules), ids6(&ir)), (vec!["2", "3", "6", "7", "8"], vec!["1", "3", "4", "6", "7", "8"]));
        let v4 = |id: &str| { let r = ir.rules.iter().find(|r| r.id == id).unwrap(); (r.dst.join(","), r.dst_neg) };
        let v6 = |id: &str| { let r = r6(&ir, id); (r.dst.join(","), r.dst_neg) };
        assert_eq!((v4("6"), v6("6")), (("any".into(), false), ("SIX".into(), true)));
        assert_eq!((v4("7"), v6("7")), (("QUATRE".into(), true), ("any".into(), false)));
        assert_eq!((v4("8"), v6("8")), (("MIXTE".into(), true), ("MIXTE".into(), true)));
        assert_eq!(Resolveur6::new(&ir, six(&ir)).cote(&["GROUPE".into()], false).iv, [reseau6(a("2001:db8:9::"), 48), (a("2001:db8:a::1"), a("2001:db8:a::1"))]);
        // Seule la règle sans aucune adresse est dite non écrite, une fois.
        let non: Vec<&str> = ir.issues.iter().filter(|p| p.msg.starts_with("Non écrite")).map(|p| p.lieu.as_str()).collect();
        assert_eq!(non, ["Règle 5"], "{:?}", ir.issues);
        assert!(!dit(&ir, "dans l'alias"));
    }
}
#[test]
fn contenu_des_alias() {
    let al = alias(&[("PLAGE", "2001:db8:9::1-2001:db8:9::3"), ("UN", "2001:db8:9::8"), ("DNS", "www.example.com"), ("DNS2", "www.example.com 2001:db8:9::9 10.1.1.1"), ("FLOU", "2001:db8:9::1 ???"), ("CACHE", "::ffff:10.0.0.1 2001:db8:9::1")])
        + "<x/>";
    let l: Vec<String> = ["PLAGE", "UN", "DNS", "DNS2", "FLOU", "CACHE"].iter().map(|d| regle("block", "inet6", "any", d, "")).collect();
    let ir = lire(&pf(&format!("{al}{}", filtre(&l))));
    let z = Resolveur6::new(&ir, six(&ir));
    let c = |n: &str| z.cote(&[n.to_string()], false);
    assert_eq!(c("PLAGE").iv, [(a("2001:db8:9::1"), a("2001:db8:9::3"))]);
    assert!(six(&ir).addr.has("UN") && six(&ir).agrp.get("UN").is_none());
    assert_eq!((c("DNS").noms, c("DNS").iv), (vec!["fqdn:www.example.com".to_string()], vec![]));
    assert_eq!((c("DNS2").noms.len(), c("DNS2").iv.len(), c("DNS2").missing), (1, 1, false));
    // Une adresse IPv4 cachée dans une adresse IPv6 n'est pas devinée.
    assert!(c("FLOU").missing && c("CACHE").missing);
    // Liste téléchargée : illisible dans les deux familles, jamais oubliée.
    let liste = "<aliases><alias><name>L</name><type>urltable</type><address>https://listes.example.com/x</address></alias></aliases>";
    let r = conv(&pf(&format!("{liste}{}", filtre(&[regle("pass", "inet46", "any", "L", ""), regle("block", "inet6", "any", "L", "")]))));
    assert!(r6(&r.ir, "1").dst == ["any"] && r6(&r.ir, "1").base.effet == "Accès élargi");
    assert!(r6(&r.ir, "2").base.vide);
    // OPNsense : hôte à préfixe variable. Il n'a pas d'IPv4, la règle IPv4 ne s'ouvre donc pas.
    let hote = "<OPNsense><Firewall><Alias><aliases><alias><enabled>1</enabled><name>H</name><type>dynipv6host</type><content>::10</content></alias></aliases></Alias></Firewall></OPNsense>";
    let ir = lire(&opn(&format!("{hote}{}", filtre(&[regle("pass", "inet46", "any", "H", "")]))));
    assert!(ir.rules.is_empty() && ids6(&ir) == ["1"] && six(&ir).addr.get("H").unwrap().bad());
}
#[test]
fn elements_systeme() {
    let l: Vec<String> = ["_private6_", "_private46_", "_private4_", "_reserved6_", "bogonsv6", "bogons"].iter().map(|s| regle("block", "inet46", s, "any", "")).collect();
    let ir = lire(&pf(&filtre(&l)));
    assert_eq!((ids(&ir.rules), ids6(&ir)), (vec!["2", "3", "6"], vec!["1", "2", "4", "5"]));
    let z = Resolveur6::new(&ir, six(&ir));
    assert_eq!(z.cote(&r6(&ir, "2").src, false).iv, [reseau6(a("fc00::"), 7)]);
    assert!(["4", "5"].iter().all(|i| z.cote(&r6(&ir, i).src, false).missing));
    let ir = lire(&opn(&filtre(&[regle("pass", "inet46", "__lan_network", "__opt1_network", "")])));
    assert!(passe6(&ir, "LAN", "2001:db8:1::9", "2001:db8:2::9", flux(6, 80)) && !passe6(&ir, "LAN", "2001:db8:1::9", "2001:db8:3::9", flux(6, 80)));
}
#[test]
fn blocages_automatiques_gardes() {
    for t in [pf(""), opn("")] {
        let t = t.replace("<if>em0</if>", "<if>em0</if><blockpriv>1</blockpriv><blockbogons>1</blockbogons>").replace("</interfaces>", "</interfaces><filter><rule><type>pass</type><interface>wan</interface><ipprotocol>inet6</ipprotocol><source><any/></source><destination><network>opt1</network></destination></rule></filter>");
        let ir = lire(&t);
        assert_eq!(ids6(&ir), ["auto-prives-wan", "auto-bogons-wan", "1"]);
        let r = r6(&ir, "auto-prives-wan");
        assert!(!r.base.pass && r.base.sif == ["WAN"]);
        assert_eq!(Resolveur6::new(&ir, six(&ir)).cote(&r.src, false).iv, [reseau6(a("fc00::"), 7)]);
        // La liste n'est pas dans la sauvegarde : le blocage perdu compte comme tel.
        let b = conv(&t);
        assert!(r6(&b.ir, "auto-bogons-wan").base.vide && r6(&b.ir, "auto-bogons-wan").trace("").effet == "Blocage absent");
    }
}
#[test]
fn icmpv6() {
    let p = "<protocol>icmp</protocol>";
    let ir = lire(&pf(&filtre(&[regle("pass", "inet46", "any", "any", &format!("{p}<icmptype>echoreq</icmptype>")), regle("pass", "inet6", "any", "any", p), regle("pass", "inet6", "any", "any", &format!("{p}<icmptype>toobig,neighbrsol</icmptype>")), regle("pass", "inet6", "any", "any", &format!("{p}<icmptype>mystere</icmptype>"))])));
    let svc = |ir: &Ir, id: &str| Resolveur6::new(ir, six(ir)).svcs(&r6(ir, id).base.svc).unwrap();
    assert_eq!(Resolveur::new(&ir).svcs(&ir.rules[0].svc).unwrap().to_vec(), [Atom::new(1, 8, 8)]);
    assert_eq!((svc(&ir, "1"), svc(&ir, "2"), svc(&ir, "3")), (vec![flux(58, 128)], vec![Atom::new(58, 0, 255)], vec![flux(58, 2), flux(58, 135)]));
    assert!(manuel(&r6(&ir, "4").base.flags));
    assert!(!ir.svc.values().any(|s| s.atoms.iter().flatten().any(|a| a.p == 58)), "ICMPv6 reste hors des services IPv4");
    // Une règle d'ICMPv6 ne donne rien en IPv4.
    let ir = lire(&opn(&filtre(&[regle("pass", "inet46", "any", "any", "<protocol>ipv6-icmp</protocol><icmp6-type>echoreq</icmp6-type>"), regle("pass", "inet", "any", "any", "<protocol>ipv6-icmp</protocol>"), regle("pass", "inet46", "any", "any", "")])));
    assert_eq!((ids(&ir.rules), ids6(&ir)), (vec!["3"], vec!["1", "3"]));
    assert_eq!(svc(&ir, "1"), [flux(58, 128)]);
    assert!(dit(&ir, "ICMPv6 dans une règle IPv4) : 2."));
    // Les règles que le système ajoute : nommées, jamais écrites.
    for (ir, types) in [(lire(&pf("")), "1, 2, 135 et 136"), (lire(&opn("")), "1, 2, 3, 4, 135 et 136")] {
        assert!(ir.issues.iter().any(|p| p.lieu == "ICMPv6" && p.msg.contains(types)));
        assert!(ids6(&ir).is_empty());
    }
}
#[test]
fn interfaces_et_reseaux_recus() {
    let t = pf(&format!("<virtualip><vip><mode>ipalias</mode><interface>opt1</interface><subnet>fd00:2::1</subnet><subnet_bits>64</subnet_bits></vip></virtualip>{}", filtre(&[
        regle("pass", "inet6", "lan", "any", ""), regle("pass", "inet6", "any", "lanip", ""), regle("pass", "inet6", "any", "opt1", ""), regle("block", "inet6", "any", "(self)", ""), regle("pass", "inet6", "wan", "any", ""), regle("pass", "inet6", "any", "!wan", ""),
    ]))).replace("<ipaddrv6>2001:db8:1::1</ipaddrv6>", "<ipaddrv6>track6</ipaddrv6><track6-interface>wan</track6-interface>").replace("<ipaddrv6>2001:db8:f::2</ipaddrv6>", "");
    let ir = lire(&t);
    let s = six(&ir);
    assert_eq!(s.ifaces.get("LAN").unwrap().auto.as_deref(), Some("préfixe délégué"));
    assert_eq!(s.ifaces.get("DMZ").unwrap().adresses, [(a("2001:db8:2::1"), 64), (a("fd00:2::1"), 64)]);
    assert!(!s.ifaces.has("WAN") && s.etat == Etat6::Actif && !dit(&ir, "adresse virtuelle"));
    let z = Resolveur6::new(&ir, s);
    assert!(z.cote(&r6(&ir, "1").src, false).missing);
    assert_eq!(z.cote(&r6(&ir, "3").dst, false).iv, [reseau6(a("2001:db8:2::"), 64), reseau6(a("fd00:2::"), 64)]);
    // Le pare-feu lui-même, avec une adresse reçue : rien n'est ouvert à la place.
    assert!(r6(&ir, "2").base.vide && r6(&ir, "4").dst.contains(&"Firewall_all".into()) && r6(&ir, "4").dst.contains(&"Firewall_LAN".into()));
    // Le WAN n'a pas d'adresse IPv6 : son réseau ne désigne personne, et « tout sauf lui » est incertain : rien n'est ouvert.
    assert!(!ids6(&ir).contains(&"5") && r6(&ir, "6").dst == ["any"] && r6(&ir, "6").base.vide, "ouverte sur un doute");
    let r = conv(&t);
    assert_eq!(r6(&r.ir, "1").base.effet, "Accès élargi");
    // Interface éteinte, et adresse de lien local.
    let ir = lire(&pf("").replace("<opt1><enable>1</enable>", "<opt1>").replace("2001:db8:1::1", "fe80::1"));
    assert_eq!(six(&ir).ifaces.keys().collect::<Vec<_>>(), ["WAN"]);
    assert!(dit(&ir, "adresse de DMZ, interface éteinte") && dit(&ir, "adresse de lien local de LAN"));
}
#[test]
fn passerelles_et_routes() {
    let t = pf(&format!("{}<gateways><gateway_item><interface>wan</interface><gateway>fe80::1%em0</gateway><name>GW6</name><ipprotocol>inet6</ipprotocol></gateway_item><gateway_item><interface>opt1</interface><gateway>2001:db8:2::fe</gateway><name>COEUR6</name><ipprotocol>inet6</ipprotocol></gateway_item><gateway_item><interface>wan</interface><gateway>203.0.113.1</gateway><name>GW</name></gateway_item><defaultgw4>GW</defaultgw4><defaultgw6>GW6</defaultgw6></gateways><staticroutes><route><network>2001:db8:30::1/48</network><gateway>COEUR6</gateway></route><route><network>2001:db8:40::/48</network><gateway>Null6</gateway></route><route><network>SITES</network><gateway>COEUR6</gateway></route><route><network>2001:db8:50::/48</network><gateway>PERDUE</gateway></route><route><network>2001:db8:60::/48</network><gateway>COEUR6</gateway><disabled/></route></staticroutes><openvpn><openvpn-server><remote_networkv6>2001:db8:70::/48</remote_networkv6></openvpn-server></openvpn>", alias(&[("SITES", "2001:db8:31::/48 10.31.0.0/16")])));
    let ir = lire(&t);
    let vue: Vec<(String, Option<u128>, &str, bool, bool)> = six(&ir).routes.iter().map(|r| (format!("{}/{}", texte6(r.net), r.len), r.gw, r.ifc.as_str(), r.blackhole, r.on)).collect();
    let c = Some(a("2001:db8:2::fe"));
    let attendu = [("2001:db8:30::/48", c, "DMZ", false, true), ("2001:db8:40::/48", None, "", true, true), ("2001:db8:31::/48", c, "DMZ", false, true), ("2001:db8:60::/48", c, "DMZ", false, false), ("::/0", Some(a("fe80::1")), "WAN", false, true), ("2001:db8:70::/48", None, "", true, true)];
    assert_eq!(vue, attendu.map(|x| (x.0.to_string(), x.1, x.2, x.3, x.4)));
    assert!(dit(&ir, "« PERDUE »") && !dit(&ir, "Non repris : route"), "{:?}", ir.issues);
    // Les routes IPv4 ne changent pas.
    assert!(ir.routes.iter().all(|r| r.len == 0), "{:?}", ir.routes);
}
/// Le NAT IPv6 n'est pas repris : sa règle ne doit pas ouvrir le serveur interne.
#[test]
fn regle_d_une_redirection_ipv6() {
    let nat = "<nat><outbound><mode>disabled</mode></outbound><rule><ipprotocol>inet6</ipprotocol><interface>wan</interface><protocol>tcp</protocol><source><any/></source><destination><network>wanip</network><port>443</port></destination><target>2001:db8:2::10</target><local-port>443</local-port><associated-rule-id>n1</associated-rule-id></rule></nat>";
    let f = "<filter><rule><type>pass</type><interface>wan</interface><ipprotocol>inet6</ipprotocol><protocol>tcp</protocol><source><any/></source><destination><address>2001:db8:2::10</address><port>443</port></destination><associated-rule-id>n1</associated-rule-id></rule></filter>";
    let t = pf(f).replace(SNAT, nat);
    let ir = lire(&t);
    assert!(!passe6(&ir, "WAN", "2001:db8:99::1", "2001:db8:2::10", flux(6, 443)));
    assert_eq!(r6(&ir, "1").dst, ["Firewall_WAN"]);
    let r = conv(&t);
    assert!(r6(&r.ir, "1").base.vide && r6(&r.ir, "1").trace("").effet == "Flux coupé" && dit(&r.ir, "redirection nat1"), "{}", r.rapport());
}
#[test]
fn trafic_d_un_vpn_non_ouvert() {
    let ir = lire(&pf("<filter><rule><type>pass</type><interface>enc0</interface><ipprotocol>inet46</ipprotocol><source><any/></source><destination><any/></destination></rule></filter>"));
    assert!(r6(&ir, "1").base.vide);
}
/// Sans IPv6, la lecture est celle d'avant, au caractère près, même quand des règles pourraient valoir pour IPv6.
#[test]
fn sans_ipv6_rien_ne_change() {
    let f = filtre(&[regle("pass", "", "any", "any", ""), regle("pass", "", "openvpn", "virusprot", ""), regle("block", "", "__captiveportal_zone_0", "any", "<protocol>tcp</protocol>")]);
    let t = opn(&f).replace("ipaddrv6", "sans");
    let (x, y) = (lire(&t), lire(&t.replace("</interface><source>", "</interface><ipprotocol>inet</ipprotocol><source>")));
    assert!(x.six.is_none() && y.six.is_none());
    // L'index des tables n'a pas d'ordre fixe : il est laissé de côté.
    let vue = |i: &Ir| format!("{:?}", (&i.rules, &i.issues, &i.routes, i.addr.iter().collect::<Vec<_>>(), i.agrp.iter().collect::<Vec<_>>(), i.svc.iter().collect::<Vec<_>>(), i.sgrp.iter().collect::<Vec<_>>(), i.ifaces.iter().collect::<Vec<_>>()));
    assert_eq!(vue(&x), vue(&y));
    let ir = lire(&pf(&filtre(&[regle("pass", "inet46", "any", "any", "<protocol>icmp</protocol>")])).replace("ipaddrv6", "sans"));
    assert!(ir.six.is_none() && ir.rules[0].flags.iter().any(|f| f.msg.contains("seule la partie IPv4")));
}
/// La partie IPv4 d'une conf mixte est celle de la même conf sans ses éléments IPv6.
#[test]
fn partie_ipv4_inchangee() {
    let conf = |six: bool| {
        let (m, f) = if six { ("198.51.100.7 2001:db8:9::7", "inet46") } else { ("198.51.100.7", "inet") };
        let mut l = vec![regle("pass", f, "lan", "M", "<protocol>tcp</protocol>"), regle("block", f, "any", "opt1", ""), regle("pass", f, "any", "any", "")];
        if six {
            l.insert(2, regle("block", "inet6", "any", "2001:db8:2::/64", ""));
        }
        conv(&pf(&format!("{}{}", alias(&[("M", &format!("{m} 192.0.2.9"))]), filtre(&l))).replace(if six { "rien" } else { "ipaddrv6" }, "sans"))
    };
    let (avec, sans) = (conf(true), conf(false));
    let politiques = |r: &Resultat| {
        let t = &r.fichiers[0].texte;
        let (d, f) = (t.find("config firewall policy").unwrap(), t[t.find("config firewall policy").unwrap()..].find("\nend").unwrap());
        t[d..d + f].replace("regle 4", "regle 3").replace("Regle_4", "Regle_3")
    };
    assert_eq!(politiques(&avec), politiques(&sans));
}

/* ---------- Palo Alto ---------- */

const V6: &str = "<ipv6><enabled>yes</enabled><address><entry name=\"ADR\"/></address></ipv6>";
fn panos(session: &str, objets: &str, regles: &[String]) -> String {
    let port = |n: u8, v4: &str, v6: &str| format!("<entry name=\"ethernet1/{n}\"><layer3><ip><entry name=\"{v4}\"/></ip>{}</layer3></entry>", V6.replace("ADR", v6));
    let zone = |n: &str, i: u8| format!("<entry name=\"{n}\"><network><layer3><member>ethernet1/{i}</member></layer3></network></entry>");
    format!(r#"<config version="11.1.0" urldb="paloaltonetworks"><devices><entry name="localhost.localdomain"><deviceconfig><setting><session>{session}</session></setting></deviceconfig><network><interface><ethernet>{}{}{}</ethernet></interface><virtual-router><entry name="default"><interface><member>ethernet1/1</member><member>ethernet1/2</member><member>ethernet1/3</member></interface><routing-table><ip><static-route><entry name="d"><nexthop><ip-address>203.0.113.1</ip-address></nexthop><interface>ethernet1/1</interface><destination>0.0.0.0/0</destination></entry></static-route></ip><ipv6><static-route>ROUTES</static-route></ipv6></routing-table></entry></virtual-router></network><vsys><entry name="vsys1"><zone>{}{}{}</zone>{objets}<rulebase><security><rules>{}</rules></security>DEFAUTS</rulebase></entry></vsys></entry></devices></config>"#,
        port(1, "203.0.113.2/29", "2001:db8:f::2/64"), port(2, "10.0.0.1/24", "2001:db8:1::1/64"), port(3, "172.16.10.1/24", "2001:db8:2::1/64"), zone("untrust", 1), zone("trust", 2), zone("dmz", 3), regles.concat())
}
fn lire_pan(t: &str) -> Ir {
    lit_panos::lire(&t.replace("ROUTES", "").replace("DEFAUTS", ""), "", &[])
}
/// Règle de trust vers dmz. « ! » devant une liste : négation.
fn rp(nom: &str, action: &str, src: &str, dst: &str, reste: &str) -> String {
    let m = |c: &str, l: &str| format!("<{c}>{}</{c}>", l.split(',').map(|x| format!("<member>{x}</member>")).collect::<String>());
    let cote = |c: &str, l: &str| l.strip_prefix('!').map_or_else(|| m(c, l), |l| format!("{}<negate-{c}>yes</negate-{c}>", m(c, l)));
    let appli = if reste.contains("<application>") { String::new() } else { m("application", "any") };
    let svc = if reste.contains("<service>") { String::new() } else { m("service", "any") };
    format!("<entry name=\"{nom}\">{}{}{}{}{appli}{svc}<action>{action}</action>{reste}</entry>", m("from", "trust"), m("to", "dmz"), cote("source", src), cote("destination", dst))
}
const OBJETS: &str = r#"<address><entry name="Q"><ip-netmask>172.16.10.10</ip-netmask></entry><entry name="S"><ip-netmask>2001:db8:2::10/128</ip-netmask></entry><entry name="P"><ip-range>2001:db8:2::20-2001:db8:2::29</ip-range></entry><entry name="N"><fqdn>www.example.com</fqdn></entry><entry name="T"><ip-netmask>::/0</ip-netmask></entry></address><address-group><entry name="GM"><static><member>Q</member><member>S</member><member>GS</member></static></entry><entry name="GS"><static><member>P</member></static></entry><entry name="GQ"><static><member>Q</member></static></entry><entry name="GT"><static><member>T</member><member>Q</member></static></entry></address-group>"#;
const W: (&str, &str) = ("2001:db8:1::5", "ethernet1/2");

#[test]
fn panos_trie_les_familles() {
    let l: Vec<String> = ["Q", "S", "GM", "GS", "GQ", "any", "N", "!S", "!Q", "!GM", "2001:db8:2::/65", "!any", "Q,S"].iter().enumerate().map(|(k, d)| rp(&format!("R{}", k + 1), "allow", "any", d, "")).collect();
    let ir = lire_pan(&panos("", OBJETS, &l));
    saine(&ir);
    let sans_defaut = |l: Vec<&str>| l.into_iter().filter(|i| !i.ends_with("default")).map(str::to_string).collect::<Vec<_>>();
    assert_eq!(sans_defaut(ids(&ir.rules)), ["1", "3", "5", "6", "7", "8", "9", "10", "13"]);
    assert_eq!(sans_defaut(ids6(&ir)), ["2", "3", "4", "6", "7", "8", "9", "10", "11", "13"]);
    let v4 = |id: &str| { let r = ir.rules.iter().find(|r| r.id == id).unwrap(); (r.dst.join(","), r.dst_neg) };
    let v6 = |id: &str| { let r = r6(&ir, id); (r.dst.join(","), r.dst_neg) };
    // « Sauf une adresse IPv6 » vaut tout IPv4, et le contraire.
    assert_eq!((v4("8"), v6("8")), (("any".into(), false), ("S".into(), true)));
    assert_eq!((v4("9"), v6("9")), (("Q".into(), true), ("any".into(), false)));
    assert_eq!((v4("13"), v6("13")), (("Q".into(), false), ("S".into(), false)));
    assert_eq!(Resolveur6::new(&ir, six(&ir)).cote(&["GM".into()], false).iv, [(a("2001:db8:2::10"), a("2001:db8:2::10")), (a("2001:db8:2::20"), a("2001:db8:2::29"))]);
    assert_eq!(ir.agrp.get("GM").unwrap().members, ["Q"]);
    let r = r6(&ir, "2");
    assert_eq!((&r.base.sif[..], &r.base.dif[..]), (&["ethernet1/2".to_string()][..], &["ethernet1/3".to_string()][..]));
    assert_eq!((six(&ir).etat, six(&ir).lues), (Etat6::Actif, 13));
    assert!(dit(&ir, "non écrites : 12 (R12).") && dit(&ir, "sans partie IPv4 : 2 (R2), 4 (R4), 11 (R11)."), "{:?}", ir.issues);
    assert!(!dit(&ir, "retiré des règles et des groupes"));
}
#[test]
fn panos_ordre_et_regles_par_defaut() {
    let l = [rp("B", "deny", "any", "S", ""), rp("A", "allow", "any", "any", ""), rp("E", "deny", "any", "any", "<disabled>yes</disabled>")];
    let t = panos("", OBJETS, &l);
    let ir = lire_pan(&t);
    assert_eq!(ids6(&ir), ["1", "2", "3", "intrazone-default", "intrazone-default", "intrazone-default"]);
    let p = |ir: &Ir, d: &str| passe6(ir, W.1, W.0, d, flux(6, 443));
    assert!(!p(&ir, "2001:db8:2::10") && p(&ir, "2001:db8:2::11") && !r6(&ir, "3").base.on);
    for r in six(&ir).rules.iter().skip(3) {
        assert!(r.base.pass && r.base.sif == r.base.dif && r.base.sif.len() == 1);
    }
    // Règles par défaut changées par l'utilisateur.
    let d = |a: &str, b: &str| t.replace("DEFAUTS", &format!("<default-security-rules><rules><entry name=\"intrazone-default\"><action>{a}</action></entry><entry name=\"interzone-default\"><action>{b}</action></entry></rules></default-security-rules>"));
    assert!(!ids6(&lire_pan(&d("deny", "deny"))).iter().any(|i| i.ends_with("default")));
    assert_eq!(ids6(&lire_pan(&d("allow", "allow")))[3..], ["interzone-default"]);
}
/// IPv6 coupé, ou état inconnu : ni « any » ni la règle par défaut d'une zone ne l'ouvrent.
#[test]
fn panos_ipv6_coupe_ou_en_doute() {
    let l = [rp("B", "deny", "any", "S", ""), rp("S", "allow", "any", "P", ""), rp("A", "allow", "any", "any", ""), rp("Q", "allow", "any", "Q", "")];
    let coupe = panos("<ipv6-firewalling>no</ipv6-firewalling>", OBJETS, &l);
    let pret = |t: &str| t.replace("ROUTES", "").replace("DEFAUTS", "");
    let r = conv(&pret(&coupe));
    assert_eq!(six(&lire_pan(&coupe)).etat, Etat6::Inactif);
    assert_eq!(ids6(&r.ir), ["1"]);
    assert!(dit(&r.ir, "aucune autorisation IPv6 n'est écrite"));
    assert_eq!(six(&lire_pan(&coupe.replace(">no<", ">yes<"))).etat, Etat6::Actif);
    // Adresse écrite, mais IPv6 non activé sur les interfaces.
    for t in [pret(&panos("", OBJETS, &l)).replace("<enabled>yes</enabled>", ""), pret(&panos("", OBJETS, &l)).replace("<ipv6><enabled>yes", "<autre><enabled>yes").replace("</address></ipv6>", "</address></autre>")] {
        let r = conv(&t);
        assert_eq!((six(&r.ir).etat, ids6(&r.ir)), (Etat6::Doute, vec!["1", "2"]), "{t}");
        assert!(dit(&r.ir, "ne sont écrites que pour IPv4 : 3, intrazone-default"), "{}", r.rapport());
    }
}
/// D'après l'éditeur, « ::/0 » attrape aussi l'IPv4.
#[test]
fn panos_prefixe_qui_attrape_l_ipv4() {
    let l = [rp("B", "deny", "any", "T", ""), rp("P", "allow", "any", "T", ""), rp("G", "allow", "any", "GT", ""), rp("N", "allow", "any", "!T", ""), rp("A", "allow", "any", "any", "")];
    let t = panos("", OBJETS, &l);
    let ir = lire_pan(&t);
    let v4: Vec<(&str, bool, String)> = ir.rules.iter().filter(|r| !r.id.ends_with("default")).map(|r| (r.id.as_str(), r.pass, r.dst.join(","))).collect();
    // Le blocage vaut pour l'IPv4. L'autorisation n'y est pas ouverte, et le rapport la nomme.
    assert_eq!(v4, [("1", false, "any".into()), ("3", true, "GT".into()), ("5", true, "any".into())]);
    assert_eq!(ir.agrp.get("GT").unwrap().members, ["Q"]);
    assert_eq!(ids6(&ir)[..4], ["1", "2", "3", "5"]);
    assert!(dit(&ir, "à ajouter si elle servait : 2 (P), 3 (G)."), "{:?}", ir.issues);
    // Le second contrôle le sait aussi.
    for l in [&l[..1], &l[1..3], &l[..]] {
        let r = conv(&panos("", OBJETS, l).replace("ROUTES", "").replace("DEFAUTS", ""));
        assert_eq!((r.elargis(), r.ecarts()), (0, 0), "{:#?}", r.verif.as_ref().map(|v| &v.diffs));
    }
    // « ::/97 » et un préfixe ordinaire, non.
    for x in ["::/97", "2001:db8::/32", "::1/128", "8000::/1"] {
        let ir = lire_pan(&panos("", "", &[rp("B", "deny", "any", x, "")]));
        assert!(ir.rules.iter().all(|r| r.id.ends_with("default")), "{x}");
    }
    for x in ["::/8", "::/96", "::/0"] {
        assert_eq!(lire_pan(&panos("", "", &[rp("B", "deny", x, "any", "")])).rules[0].src, ["any"], "{x}");
    }
}
#[test]
fn panos_icmpv6() {
    let app = |l: &str, s: &str| format!("<application>{}</application><service><member>{s}</member></service>", l.split(',').map(|x| format!("<member>{x}</member>")).collect::<String>());
    let l = [rp("A", "allow", "any", "any", &app("ipv6-icmp", "application-default")), rp("B", "allow", "any", "any", &app("ping,ping6", "application-default")), rp("C", "allow", "any", "any", &app("ping", "any")), rp("D", "allow", "any", "any", &app("ping6,ssh", "application-default")), rp("E", "allow", "any", "any", &app("ping6", "service-https"))];
    let ir = lire_pan(&panos("", OBJETS, &l));
    let svc4 = |id: &str| ir.rules.iter().find(|r| r.id == id).map(|r| Resolveur::new(&ir).svcs(&r.svc).map(|l| l.to_vec()));
    let svc6 = |id: &str| Resolveur6::new(&ir, six(&ir)).svcs(&r6(&ir, id).base.svc);
    // « ping6 » ne rend pas le service IPv4 illisible, donc « any ».
    assert_eq!((svc4("1"), svc4("2"), svc4("4")), (None, Some(Some(vec![flux(1, 8)])), Some(Some(vec![flux(6, 22)]))));
    assert_eq!((svc6("1"), svc6("2")), (Some(vec![Atom::new(58, 0, 255)]), Some(vec![flux(58, 128)])));
    assert!(!ids6(&ir).contains(&"3") && r6(&ir, "5").base.vide);
    // Mélange d'ICMPv6 et de ports : chacun garde sa place.
    assert_eq!(svc6("4"), Some(vec![flux(6, 22), flux(58, 128)]), "{:?}", r6(&ir, "4"));
}
#[test]
fn panos_interfaces_et_routes() {
    let route = |n: &str, d: &str, s: &str, r: &str| format!("<entry name=\"{n}\"><destination>{d}</destination><nexthop>{s}</nexthop>{r}</entry>");
    let gw = |g: &str| format!("<ipv6-address>{g}</ipv6-address>");
    let r = [
        route("d", "::/0", &gw("fe80::1"), "<interface>ethernet1/1</interface>"), route("s", "::/0", &gw("2001:db8:f::9"), "<metric>50</metric>"), route("o", "RES", &gw("GWO"), ""), route("n", "2001:db8:40::/48", "<discard/>", ""),
        route("v", "2001:db8:41::/48", "<next-vr>autre</next-vr>", ""), route("t", "2001:db8:42::/48", "<none/>", "<interface>tunnel.1</interface>"), route("x", "2001:db8:43::/48", &gw("2001:db8:2::9"), "<option><no-install/></option>"),
    ].concat();
    let objets = "<address><entry name=\"RES\"><ip-netmask>2001:db8:30::/48</ip-netmask></entry><entry name=\"GWO\"><ip-netmask>2001:db8:2::9</ip-netmask></entry></address>";
    let t = panos("", objets, &[rp("A", "allow", "any", "any", "")]).replace("ROUTES", &r).replace("</ethernet></interface>", "</ethernet><tunnel><units><entry name=\"tunnel.1\"/></units></tunnel></interface>").replace("<entry name=\"2001:db8:1::1/64\"/>", "<entry name=\"2001:db8:1::1/64\"/><entry name=\"fe80::1/64\"/><entry name=\"2001:db8:9::/64\"><prefix/></entry>");
    let ir = lire_pan(&t);
    let vue: Vec<(String, Option<u128>, &str, bool)> = six(&ir).routes.iter().map(|r| (format!("{}/{}", texte6(r.net), r.len), r.gw, r.ifc.as_str(), r.blackhole)).collect();
    let attendu = [("::/0", Some(a("fe80::1")), "ethernet1/1", false), ("2001:db8:30::/48", Some(a("2001:db8:2::9")), "", false), ("2001:db8:40::/48", None, "", true), ("2001:db8:42::/48", None, "", true)];
    assert_eq!(vue, attendu.map(|x| (x.0.to_string(), x.1, x.2, x.3)), "{:?}", ir.issues);
    assert!(ir.issues.iter().any(|p| p.msg.starts_with(RISQUE) && p.msg.contains("2001:db8:41::/48")) && dit(&ir, "2001:db8:43::/48") && dit(&ir, "Route de secours vers ::/0"));
    let i = six(&ir).ifaces.get("ethernet1/2").unwrap();
    assert_eq!((i.adresses.len(), i.auto.is_some()), (1, true));
    assert_eq!(ir.routes.len(), 1);
}
#[test]
fn panos_sans_ipv6() {
    let t = panos("", "<address><entry name=\"S\"><ip-netmask>2001:db8:2::10/128</ip-netmask></entry></address>", &[rp("A", "allow", "any", "any", ""), rp("V", "allow", "any", "!any", "")]).replace("<ipv6><enabled>yes", "<autre><enabled>yes").replace("</address></ipv6>", "</address></autre>");
    let ir = lire_pan(&t);
    // Un objet que rien ne cite ne suffit pas : il reste signalé comme avant.
    assert!(ir.six.is_none() && dit(&ir, "retiré des règles et des groupes : adresse S.") && dit(&ir, "sans adresse possible, non écrites : 2 (V)."));
}
#[test]
fn ipv6_coupe_blocage_double_ecrit() {
    let c = filtre(&[regle("block", "inet46", "2001:db8:1::/64", "any", ""), regle("block", "inet46", "any", "opt1", ""), regle("pass", "inet46", "any", "any", "")]);
    let double = |t: &str| conv(t).ir.rules.iter().filter(|r| r.flags.iter().any(|f| f.msg.contains("seule la partie IPv4"))).map(|r| r.id.clone()).collect::<Vec<_>>();
    assert_eq!(double(&pf(&c).replace("<ipv6allow/>", "")), ["3"], "le blocage est écrit dans les deux familles");
    assert!(double(&pf(&c)).is_empty());
}

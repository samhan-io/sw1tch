//! Défauts de la lecture IPv6 trouvés à la relecture. Confs fictives, adresses de documentation.

use sw1tch::modele::six::*;
use sw1tch::modele::*;
use sw1tch::{convertir, lit_pf, LigneIface, Options, Resultat};

fn a(s: &str) -> u128 {
    ip6(s).unwrap()
}
fn plage(s: &str) -> Iv6 {
    let (n, l) = cidr6(s).unwrap();
    reseau6(n, l)
}
fn conv(t: &str, fgt: bool) -> Resultat {
    convertir(t, fgt, &Options::default())
}
fn six(ir: &Ir) -> &Ir6 {
    ir.six.as_ref().expect("pas de partie IPv6")
}
fn r4<'a>(ir: &'a Ir, id: &str) -> Option<&'a Regle> {
    ir.rules.iter().find(|r| r.id == id)
}
fn r6<'a>(ir: &'a Ir, id: &str) -> Option<&'a Regle6> {
    ir.six.iter().flat_map(|s| &s.rules).find(|r| r.base.id == id)
}
fn dit(ir: &Ir, m: &str) -> bool {
    ir.issues.iter().any(|p| p.msg.contains(m))
}
fn marque(l: &[Marque], m: &str) -> bool {
    l.iter().any(|f| f.msg.contains(m))
}
fn cote6(ir: &Ir, l: &[String], nie: bool) -> Cote6 {
    Resolveur6::new(ir, six(ir)).cote(l, nie)
}
/// Une autorisation active de tous vers tous, dans une famille ou l'autre.
fn ouvre_tout(src: &[String], dst: &[String], r: &Regle) -> bool {
    r.on && r.pass && !r.vide && src == ["any"] && dst == ["any"]
}
fn tout4(ir: &Ir, id: &str) -> bool {
    r4(ir, id).is_some_and(|r| ouvre_tout(&r.src, &r.dst, r))
}
fn tout6(ir: &Ir, id: &str) -> bool {
    r6(ir, id).is_some_and(|r| ouvre_tout(&r.src, &r.dst, &r.base))
}

/* ---------- pfSense et OPNsense ---------- */

const LAN: &str = "<lan><enable>1</enable><if>em1</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>";
const WAN: &str = "<wan><enable>1</enable><if>em0</if><ipaddr>203.0.113.2</ipaddr><subnet>29</subnet><ipaddrv6>2001:db8:f::2</ipaddrv6><subnetv6>64</subnetv6></wan>";
const SANS: &str = "<webgui><protocol>https</protocol><noantilockout/></webgui>";
fn pf(corps: &str) -> String {
    format!("<pfsense><system>{SANS}<ipv6allow/></system><interfaces>{WAN}{LAN}</interfaces><nat><outbound><mode>disabled</mode></outbound></nat>{corps}</pfsense>")
}
const NEUF: &str = "<disableipv6>0</disableipv6>";
/// `mvc` : règles du modèle récent, en plus de celles du corps.
fn opn(corps: &str, mvc: &[&str]) -> String {
    let m: String = mvc.iter().enumerate().map(|(k, r)| format!("<rule><enabled>1</enabled><sequence>{k}</sequence><interface>lan</interface><quick>1</quick><direction>in</direction><protocol>any</protocol>{r}</rule>")).collect();
    format!("<opnsense><system>{SANS}</system><interfaces>{WAN}{LAN}</interfaces><nat><outbound><mode>disabled</mode></outbound></nat><OPNsense><Interfaces><settings>{NEUF}</settings></Interfaces><Firewall><Filter><rules>{m}</rules></Filter></Firewall></OPNsense>{corps}</opnsense>")
}
fn regle(action: &str, famille: &str, src: &str, dst: &str) -> String {
    let bout = |x: &str| {
        let (not, x) = x.strip_prefix('!').map_or(("", x), |x| ("<not>1</not>", x));
        if x == "any" { format!("<any>1</any>{not}") } else if x == "lan" { format!("<network>lan</network>{not}") } else { format!("<address>{x}</address>{not}") }
    };
    let f = if famille.is_empty() { String::new() } else { format!("<ipprotocol>{famille}</ipprotocol>") };
    format!("<rule><type>{action}</type><interface>lan</interface>{f}<source>{}</source><destination>{}</destination></rule>", bout(src), bout(dst))
}
fn filtre(l: &[String]) -> String {
    format!("<filter>{}</filter>", l.concat())
}
fn alias(l: &[(&str, &str)]) -> String {
    format!("<aliases>{}</aliases>", l.iter().map(|(n, c)| format!("<alias><name>{n}</name><type>network</type><address>{c}</address></alias>")).collect::<String>())
}

/// Point 1. Groupe d'un côté, objet simple de l'autre, sous le même nom.
#[test]
fn groupe_d_une_famille_et_objet_de_l_autre() {
    let l = filtre(&[regle("pass", "inet46", "lan", "2001:db8:9::/48"), regle("pass", "inet46", "lan", "any"), regle("block", "inet6", "lan", "any")]);
    let vip = |ip: &str, m: u8| format!("<virtualip><vip><mode>ipalias</mode><interface>lan</interface><subnet>{ip}</subnet><subnet_bits>{m}</subnet_bits></vip></virtualip>");
    for t in [pf(&format!("{}{l}", vip("192.168.5.1", 24))), opn(&format!("{}{l}", vip("192.168.5.1", 24)), &[])] {
        let ir = conv(&t, false).ir;
        assert!(ir.agrp.has("Network_LAN") && !six(&ir).agrp.has("Network_LAN"));
        for id in ["1", "2", "3"] {
            let r = r6(&ir, id).unwrap();
            assert_eq!((cote6(&ir, &r.src, r.src_neg).iv, r.base.effet, r.base.vide), (vec![plage("2001:db8:1::/64")], "", false), "{r:?}");
        }
    }
    // L'inverse : deux réseaux IPv6, un seul réseau IPv4.
    let ir = conv(&pf(&format!("{}{l}", vip("fd00:5::1", 64))), false).ir;
    assert!(!ir.agrp.has("Network_LAN") && six(&ir).agrp.has("Network_LAN"));
    let r = r4(&ir, "2").unwrap();
    assert_eq!((Resolveur::new(&ir).cote(&r.src, false).iv, r.effet), (vec![(3232235776, 3232236031)], ""));
    assert_eq!(cote6(&ir, &r6(&ir, "2").unwrap().src, false).iv, [plage("2001:db8:1::/64"), plage("fd00:5::/64")]);
}
/// Point 1, services : mêmes noms dans les deux sens.
#[test]
fn groupe_et_service_du_meme_nom() {
    let g = |l: &[&str]| Groupe { members: l.iter().map(|x| x.to_string()).collect(), comment: String::new() };
    let (mut ir, mut s) = (Ir::default(), Ir6::default());
    ir.svc.set("ping", Svc::new("ping", vec![Atom::new(1, 8, 8)], ""));
    ir.sgrp.set("X", g(&["ping"]));
    s.svc.set("X", Svc::new("X", vec![Atom::new(58, 128, 128)], ""));
    ir.svc.set("Y", Svc::new("Y", vec![Atom::new(6, 80, 80)], ""));
    s.svc.set("ping6", Svc::new("ping6", vec![Atom::new(58, 128, 128)], ""));
    s.sgrp.set("Y", g(&["ping6"]));
    separer_groupes(&mut ir, &mut s, true);
    assert!(ir.sgrp.has("X") && !s.sgrp.has("X"));
    let n = |x: &str| vec![x.to_string()];
    assert_eq!(projeter_svc(&ir, &s, &n("X"), true), Part::Reste(n("X")));
    assert_eq!(projeter_svc(&ir, &s, &n("Y"), false), Part::Reste(n("Y")), "le service IPv4 passe devant le groupe IPv6");
}
/// Point 2a. Sans famille écrite, une adresse écrite en clair la donne.
#[test]
fn famille_donnee_par_une_adresse_niee() {
    let l = filtre(&[
        regle("pass", "", "!10.0.0.0/8", "any"), regle("pass", "", "any", "!10.0.0.1"), regle("pass", "", "!2001:db8:7::/48", "any"), regle("block", "", "!10.0.0.0/8", "any"), regle("pass", "", "10.0.0.0/8", "any"), regle("pass", "", "!10.0.0.0/8", "2001:db8:7::/48"),
    ]);
    let ir = lit_pf::lire(&opn(&l, &["<action>pass</action><source_net>10.0.0.0/8,172.16.0.0/12</source_net><source_not>1</source_not>"]), &[]);
    for id in ["1", "2", "4", "5", "M1"] {
        assert!(r6(&ir, id).is_none(), "règle {id} : elle ne vaut que pour IPv4");
        assert!(r4(&ir, id).is_some() && !tout4(&ir, id), "{id}");
    }
    assert!(r4(&ir, "3").is_none() && r6(&ir, "3").unwrap().src_neg);
    // Une famille de chaque côté : pf n'en tire aucune règle.
    assert!(!tout6(&ir, "6") && !tout4(&ir, "6") && r4(&ir, "6").is_none());
}
/// Point 2a, suite : un alias ne dit pas la famille. Rien n'est ouvert sur ce doute, et c'est dit.
#[test]
fn alias_nie_sans_famille() {
    let al = alias(&[("QUATRE", "10.0.0.0/8"), ("SIX", "2001:db8:7::/48"), ("DANS", "SIX")]);
    let l = filtre(&[regle("pass", "", "!QUATRE", "any"), regle("pass", "", "!SIX", "any"), regle("block", "", "!QUATRE", "any"), regle("pass", "", "!DANS", "any"), regle("pass", "inet46", "!SIX", "any")]);
    let r = conv(&opn(&format!("{al}{l}"), &[]), false);
    let ir = &r.ir;
    assert!(!tout6(ir, "1") && marque(&r6(ir, "1").unwrap().base.flags, "effet incertain"));
    for id in ["2", "4"] {
        assert!(!tout4(ir, id) && marque(&r4(ir, id).unwrap().flags, "effet incertain"), "{id}");
    }
    assert!(r6(ir, "3").is_some_and(|r| !r.base.vide && !r.base.pass), "un blocage reste");
    // Famille écrite : la table ne contient personne en IPv4, l'effet est sûr.
    assert!(tout4(ir, "5"));
}
/// Point 2b. Aucun élément exclu ne se perd, dans aucun des deux sens ni dans aucun ordre.
#[test]
fn exclusion_de_plusieurs_adresses() {
    let m = |f: &str, src: &str| format!("<action>pass</action><ipprotocol>{f}</ipprotocol><source_net>{src}</source_net><source_not>1</source_not>");
    let l = [m("inet46", "10.0.0.0/8,2001:db8:7::/48"), m("inet46", "2001:db8:7::/48,10.0.0.0/8"), m("inet46", "10.0.0.0/8"), m("inet46", "2001:db8:7::/48"), m("inet", "2001:db8:7::/48"), m("inet46", "QUATRE,2001:db8:7::/48"), m("inet46", "10.0.0.0/8,2001:db8:7::/48,2001:db8:8::/48")];
    let l: Vec<&str> = l.iter().map(String::as_str).collect();
    let r = conv(&opn(&alias(&[("QUATRE", "172.16.0.0/12")]), &l), false);
    let ir = &r.ir;
    for id in ["M1", "M2"] {
        let (q, s) = (r4(ir, id).unwrap(), r6(ir, id).unwrap());
        assert!(q.src_neg && Resolveur::new(ir).cote(&q.src, false).iv == [(167772160, 184549375)], "{q:?}");
        assert!(s.src_neg && cote6(ir, &s.src, false).iv == [plage("2001:db8:7::/48")], "{s:?}");
        assert!(marque(&q.flags, "2001:db8:7::/48") && marque(&s.base.flags, "10.0.0.0/8"));
    }
    // Une adresse niée de l'autre famille n'ouvre rien, et le rapport le dit.
    assert!(!tout6(ir, "M3") && marque(&r6(ir, "M3").unwrap().base.flags, "effet incertain"));
    for id in ["M4", "M5"] {
        assert!(!tout4(ir, id) && marque(&r4(ir, id).unwrap().flags, "effet incertain"), "{id}");
    }
    assert!(r6(ir, "M4").is_some_and(|r| r.src_neg && !r.base.vide));
    // Exclusion multiple dans une même famille : signalée, comme en IPv4.
    let s = r6(ir, "M7").unwrap();
    assert!(s.base.effet == "Accès élargi" && marque(&s.base.flags, "ACCÈS ÉLARGI"), "{s:?}");
    // Un alias sans adresse IPv6 n'exclut personne : l'autre adresse reste exclue.
    let s = r6(ir, "M6").unwrap();
    assert!(s.src_neg && cote6(ir, &s.src, false).iv == [plage("2001:db8:7::/48")] && marque(&s.base.flags, "« QUATRE »"), "{s:?}");
}
/// Point 2b, NAT : une source IPv6 niée ne publie pas un serveur pour tous.
#[test]
fn nat_avec_une_adresse_ipv6_niee() {
    let nat = |src: &str| pf("").replace("</outbound>", &format!("</outbound><rule><interface>wan</interface><protocol>tcp</protocol><source><address>{src}</address><not/></source><destination><network>wanip</network><port>443</port></destination><target>192.168.1.10</target><local-port>443</local-port></rule>"));
    assert_eq!(lit_pf::lire(&nat("198.51.100.0/24"), &[]).nats.len(), 1);
    let ir = lit_pf::lire(&nat("2001:db8:7::/48"), &[]);
    assert!(ir.nats.is_empty() && dit(&ir, "Non reprise : adresse IPv6"), "{:?}", ir.issues);
}
/// pfSense, OPNsense ancien et OPNsense récent, sans IPv6 : une règle par action et par source exclue.
fn exclusions(l: &[(&str, &str)], nat: &str) -> [String; 3] {
    let al = alias(&[("VIDE", ""), ("CREUX", "VIDE"), ("DIX", "10.0.0.0/8")]);
    let vieux = filtre(&l.iter().map(|(act, src)| regle(act, "inet", &format!("!{src}"), "any")).collect::<Vec<_>>());
    let neuf: Vec<String> = l.iter().map(|(act, src)| format!("<action>{act}</action><ipprotocol>inet</ipprotocol><source_net>{src}</source_net><source_not>1</source_not>")).collect();
    let neuf: Vec<&str> = neuf.iter().map(String::as_str).collect();
    [pf(&format!("{al}{vieux}")), opn(&format!("{al}{vieux}"), &[]), opn(&al, &neuf)].map(|t| t.replace("ipaddrv6", "sans").replace("</outbound>", &format!("{nat}</outbound>")))
}
const DIX: [(i64, i64); 1] = [(167772160, 184549375)];
/// En IPv4 : un alias vide à côté d'une adresse exclue ne fait pas perdre l'exclusion, et rien n'est tu.
#[test]
fn exclusion_d_un_alias_vide_en_ipv4() {
    let l = [
        ("pass", "VIDE,10.0.0.0/8"), ("pass", "10.0.0.0/8,VIDE"), ("pass", "CREUX,DIX"), ("pass", "VIDE,10.0.0.0/8,172.16.0.0/12"), ("pass", "VIDE"), ("pass", "INCONNU"), ("pass", "VIDE,INCONNU"), ("pass", "10.0.0.0/8,INCONNU"), ("pass", "any,10.0.0.0/8"),
        ("block", "VIDE,10.0.0.0/8"), ("block", "VIDE"), ("block", "INCONNU"), ("block", "VIDE,INCONNU"), ("pass", "any"), ("pass", "10.0.0.0/8"),
    ];
    for (k, t) in exclusions(&l, "").iter().enumerate() {
        let r = conv(t, false);
        let ir = &r.ir;
        assert!(ir.six.is_none());
        let id = |n: usize| if k == 2 { format!("M{n}") } else { n.to_string() };
        for (n, nom) in [(1, "« VIDE »"), (2, "« VIDE »"), (3, "« CREUX »"), (9, "« any »")] {
            let x = r4(ir, &id(n)).unwrap();
            assert!(x.src_neg && Resolveur::new(ir).cote(&x.src, false).iv == DIX && marque(&x.flags, nom), "{k} {x:?}");
        }
        // Deux exclusions à garder : pas d'écriture fidèle.
        let x = r4(ir, &id(4)).unwrap();
        assert!(x.effet == "Accès élargi" && marque(&x.flags, "ACCÈS ÉLARGI") && marque(&x.flags, "« VIDE »"), "{x:?}");
        assert_eq!((r.ouvertes(), r.elargis(), r.ecarts(), r.etat()), (1, 0, 0, "todo"));
        // Seul : il n'exclut personne, comme à l'origine, et c'est dit.
        let x = r4(ir, &id(5)).unwrap();
        assert!(tout4(ir, &id(5)) && marque(&x.flags, "« VIDE »"), "{x:?}");
        // Inconnu : rien n'est ouvert, et le rapport le nomme.
        for n in [6, 7, 8] {
            assert!(r4(ir, &id(n)).is_none() && ir.issues.iter().any(|p| p.lieu == format!("Règle {}", id(n)) && p.msg.contains("INCONNU")), "{n} {:?}", ir.issues);
        }
        // Un blocage ne rétrécit pas en silence.
        let x = r4(ir, &id(10)).unwrap();
        assert!(x.src == ["any"] && !x.vide && marque(&x.flags, "« VIDE »"), "{x:?}");
        assert!(r4(ir, &id(11)).is_some_and(|x| x.src == ["any"] && !x.vide && marque(&x.flags, "« VIDE »")));
        assert_eq!(r.blocages_perdus(), 2);
        for n in [12, 13] {
            assert!(r4(ir, &id(n)).unwrap().vide);
        }
        // « Sauf any » est ignoré par les deux produits, et une exclusion ordinaire ne change pas.
        assert!(r4(ir, &id(14)).unwrap().flags.is_empty() && r4(ir, &id(15)).unwrap().flags.is_empty());
    }
}
/// La même chose dans une redirection, un NAT un pour un et un NAT sortant.
#[test]
fn nat_et_exclusion_d_un_alias_vide() {
    let sortant = |src: &str| format!("<rule><interface>wan</interface><source><network>any</network></source><destination><address>{src}</address><not>1</not></destination><target/></rule>");
    let autres = |src: &str| format!("<rule><interface>wan</interface><protocol>tcp</protocol><source><address>{src}</address><not>1</not></source><destination><network>wanip</network><port>443</port></destination><target>192.168.1.10</target><local-port>443</local-port></rule><onetoone><interface>wan</interface><external>203.0.113.3</external><source><address>192.168.1.11</address></source><destination><address>{src}</address><not>1</not></destination></onetoone>");
    for k in 0..2 {
        let lu = |src: &str| {
            let t = exclusions(&[], &sortant(src))[k].replace("<mode>disabled</mode>", "<mode>advanced</mode>").replace("</nat>", &format!("{}</nat>", autres(src)));
            lit_pf::lire(&t, &[])
        };
        let nats = |ir: &Ir| -> Vec<(String, Vec<String>, bool)> { ir.nats.iter().map(|n| if n.to_dst.is_some() { (n.id.clone(), n.src.clone(), n.src_neg) } else { (n.id.clone(), n.dst.clone(), n.dst_neg) }).collect() };
        let simple = lu("10.0.0.0/8");
        assert!(simple.nats.len() >= 4 && simple.nats.iter().any(|n| n.to_dst.is_some()), "{:#?}", simple.nats);
        for src in ["VIDE,10.0.0.0/8", "10.0.0.0/8,VIDE", "CREUX,10.0.0.0/8"] {
            let ir = lu(src);
            assert_eq!(nats(&ir), nats(&simple), "{src}");
            assert!(ir.nats.iter().all(|n| marque(&n.flags, if src.contains("CREUX") { "« CREUX »" } else { "« VIDE »" })), "{:#?}", ir.nats);
        }
        // Seul : personne n'est exclu, et c'est dit.
        let ir = lu("VIDE");
        assert!(ir.nats.len() == simple.nats.len() && nats(&ir).iter().all(|n| n.1 == ["any"] && !n.2) && ir.nats.iter().all(|n| marque(&n.flags, "« VIDE »")), "{:#?}", ir.nats);
        // Inconnu, seul ou non : pas de NAT, et le rapport le dit.
        for src in ["INCONNU", "VIDE,INCONNU", "10.0.0.0/8,INCONNU"] {
            let ir = lu(src);
            assert!(ir.nats.is_empty(), "{src} {:#?}", ir.nats);
            assert!(ir.issues.iter().filter(|p| p.msg.starts_with("Non repris")).count() >= 3, "{:?}", ir.issues);
        }
        // Deux exclusions : le NAT n'est pas écrit pour « any », et le rapport le dit.
        let ir = lu("VIDE,10.0.0.0/8,172.16.0.0/12");
        assert!(nats(&ir).iter().all(|n| n.1 == ["Exclusion_multiple"]), "{:?}", nats(&ir));
        let t = exclusions(&[], &sortant("VIDE,10.0.0.0/8,172.16.0.0/12"))[k].replace("<mode>disabled</mode>", "<mode>advanced</mode>").replace("</nat>", &format!("{}</nat>", autres("VIDE,10.0.0.0/8,172.16.0.0/12").replace("</local-port>", "</local-port><associated-rule-id>pass</associated-rule-id>")));
        let r = conv(&t, false);
        assert!(!r.fichiers.iter().any(|f| f.texte.contains("config firewall vip")) && r.elargis() == 0 && r.etat() == "todo");
        assert!(r.rapport().contains("Redirection non convertie : Objet non résolu : Exclusion_multiple"), "{}", r.rapport());
    }
}
/// Une règle sans famille, écartée avant la fin de sa lecture, ne change pas celle du NAT.
#[test]
fn nat_apres_une_regle_sans_famille_ecartee() {
    let nat = "<rule><interface>wan</interface><source><network>any</network></source><destination><address>SIX</address><not>1</not></destination><target/></rule>";
    for fin in ["<rule><type>match</type><interface>lan</interface><source><any>1</any></source><destination><any>1</any></destination></rule>", ""] {
        let t = opn(&format!("{}<filter>{}{fin}</filter>", alias(&[("SIX", "2001:db8:7::/48")]), regle("pass", "", "any", "any")), &[]).replace("<mode>disabled</mode>", "<mode>advanced</mode>").replace("</outbound>", &format!("{nat}</outbound>"));
        let ir = lit_pf::lire(&t, &[]);
        assert!(ir.nats.len() == 1 && ir.nats[0].dst == ["any"] && !ir.nats[0].dst_neg && marque(&ir.nats[0].flags, "« SIX »"), "{:?} {:?}", ir.nats, ir.issues);
    }
}
/// Une exception de redirection illisible peut retirer une partie des suivantes : elles le disent.
#[test]
fn exception_de_redirection_illisible() {
    const M: &str = "Une exception de redirection placée avant en retire une partie.";
    let suite = |port: u16| format!("<rule><interface>wan</interface><protocol>tcp</protocol><source><any>1</any></source><destination><network>wanip</network><port>{port}</port></destination><target>192.168.1.10</target><local-port>{port}</local-port></rule>");
    // Redirections qui portent la remarque, après cette exception : ports 443, puis 8443.
    let vues = |ifc: &str, src: &str, dst: &str, plus: &str, k: usize| {
        let bout = |x: &str, port: &str| { let (n, x) = x.strip_prefix('!').map_or(("", x), |x| ("<not>1</not>", x)); format!("{}{n}{port}", if x == "any" { "<any>1</any>".into() } else { format!("<address>{x}</address>") }) };
        let e = format!("<rule><nordr>1</nordr><interface>{ifc}</interface><protocol>tcp</protocol><source>{}</source><destination>{}</destination>{plus}</rule>", bout(src, ""), bout(dst, if plus.contains("sansport") { "<port>PERDU</port>" } else { "<port>443</port>" }));
        let t = exclusions(&[], "")[k].replace("</nat>", &format!("{e}{}{}</nat>", suite(443), suite(8443)));
        let ir = lit_pf::lire(&t, &[]);
        let n = |id: &str| ir.nats.iter().find(|n| n.id == id).map(|n| marque(&n.flags, M)).unwrap_or_else(|| panic!("{id} : {:?}", ir.nats));
        (n("NAT2"), n("NAT3"))
    };
    for k in 0..2 {
        for (src, dst) in [("any", "!VIDE,INCONNU"), ("any", "INCONNU"), ("any", "INCONNU,198.51.100.7"), ("any", "!INCONNU"), ("INCONNU", "any"), ("any", "!2001:db8:7::/48")] {
            assert_eq!(vues("wan", src, dst, "", k), (true, false), "{src} {dst}");
        }
        assert_eq!(vues("wan", "any", "any", "<sansport/>", k), (true, true), "ports illisibles : tous");
        assert_eq!(vues("perdue", "any", "any", "", k), (true, false), "interface illisible : toutes");
        // Lisible, coupée, sans effet, ou ailleurs : rien à dire de plus qu'avant.
        assert_eq!(vues("wan", "any", "any", "", k), (true, false));
        assert_eq!(vues("wan", "any", "INCONNU", "<disabled>1</disabled>", k), (false, false));
        assert_eq!(vues("wan", "any", "VIDE", "", k), (false, false));
        assert_eq!(vues("lan", "any", "INCONNU", "", k), (false, false));
        assert_eq!(vues("openvpn", "any", "INCONNU", "", k), (false, false));
        assert_eq!(vues("wan", "INCONNU", "198.51.100.7", "", k), (false, false), "sa destination, lisible, n'est pas celle des autres");
    }
}
/// Une destination dont le contenu n'est pas dans la sauvegarde peut recouper toutes les autres, d'un côté comme de l'autre.
#[test]
fn exception_de_redirection_au_contenu_illisible() {
    const M: &str = "Une exception de redirection placée avant en retire une partie.";
    let objets = alias(&[("DNS", "www.example.com"), ("MIXTE", "198.51.100.7 www.example.com"), ("HORS", "198.51.100.0/24 !198.51.100.7"), ("DANS", "LISTE"), ("CLAIR", "198.51.100.7 198.51.100.8")]).replacen("<aliases>", "<aliases><alias><name>LISTE</name><type>urltable</type><address>https://example.com/l</address><content>https://example.com/l</content></alias>", 1);
    let bout = |x: &str, port: &str| {
        let (n, x) = x.strip_prefix('!').map_or(("", x), |x| ("<not>1</not>", x));
        format!("{}{n}{port}", if x == "any" { "<any>1</any>".into() } else { format!("<address>{x}</address>") })
    };
    let lue = |k: usize, src: &str, exc: &str, red: &str, fixe: bool| {
        let n = |tete: &str, src: &str, dst: &str, fin: &str| format!("<rule>{tete}<interface>wan</interface><protocol>tcp</protocol><source>{}</source><destination>{}</destination>{fin}</rule>", bout(src, ""), bout(dst, "<port>443</port>"));
        let nat = n("<nordr>1</nordr>", src, exc, "") + &n("", "any", red, "<target>192.168.1.10</target><local-port>443</local-port><associated-rule-id>pass</associated-rule-id>");
        let t = [pf(&objets), opn(&objets, &[])][k].replace("ipaddrv6", "sans").replace("</outbound>", &format!("</outbound>{nat}"));
        let r = conv(&if fixe { t } else { t.replace("<ipaddr>203.0.113.2</ipaddr>", "<ipaddr>dhcp</ipaddr>") }, false);
        let dite = marque(&r.ir.nats.iter().find(|n| n.id == "NAT2").unwrap_or_else(|| panic!("{:?}", r.ir.nats)).flags, M);
        (dite, r.fichiers.iter().any(|f| f.texte.contains("set extip 203.0.113.9")))
    };
    for k in 0..2 {
        for exc in ["LISTE", "DANS", "DNS", "MIXTE", "HORS", "!LISTE", "!DNS", "!198.51.100.7,203.0.113.9", "198.51.100.7,LISTE", "virusprot"] {
            assert_eq!(lue(k, "any", exc, "203.0.113.9", true), (true, false), "{k} {exc}");
            assert_eq!(lue(k, "INCONNU", exc, "203.0.113.9", true), (true, false), "{k} source illisible, {exc}");
        }
        // Lisible et ailleurs, ou adresse non fixe du pare-feu : la redirection reste publiée.
        for src in ["any", "INCONNU"] {
            for (exc, fixe) in [("198.51.100.7", true), ("CLAIR", true), ("!203.0.113.9", true), ("wanip", true), ("wanip", false)] {
                assert_eq!(lue(k, src, exc, "203.0.113.9", fixe), (false, true), "{k} {src} {exc} {fixe}");
            }
        }
        // Dans l'autre sens : la destination de la redirection est illisible, celle de l'exception se lit.
        for red in ["LISTE", "DANS", "DNS", "MIXTE", "HORS"] {
            assert_eq!(lue(k, "any", "203.0.113.9", red, true), (true, false), "{k} redirection vers {red}");
        }
    }
}
/// Point 3. « Écrite que pour IPv4 » et « pas écrite du tout » sont deux choses.
#[test]
fn regle_ipv6_seule_dans_le_doute() {
    let l = filtre(&[regle("pass", "inet6", "any", "any"), regle("pass", "inet46", "any", "any"), regle("pass", "inet6", "any", "2001:db8:7::/48")]);
    let ir = conv(&pf(&l).replace("ipaddrv6", "sans"), false).ir;
    assert_eq!(six(&ir).etat, Etat6::Doute);
    let p = |m: &str| ir.issues.iter().find(|p| p.msg.contains(m)).unwrap_or_else(|| panic!("{m} : {:?}", ir.issues)).msg.clone();
    assert!(p("ne sont écrites que pour IPv4").contains("IPv4 : 2."));
    assert!(p("ne sont pas écrites du tout").contains("du tout : 1."));
    // Une seule des deux phrases quand l'autre n'a rien à dire.
    let ir = conv(&pf(&filtre(&[regle("pass", "inet6", "any", "any"), regle("block", "inet6", "any", "2001:db8:7::/48")])).replace("ipaddrv6", "sans"), false).ir;
    assert!(dit(&ir, "ne sont pas écrites du tout") && !dit(&ir, "que pour IPv4"));
}
/// Soupçon : les deux réglages d'OPNsense se contredisent.
#[test]
fn opnsense_reglages_contradictoires() {
    let l = filtre(&[regle("pass", "inet6", "any", "any")]);
    let etat = |neuf: &str, ancien: &str| six(&lit_pf::lire(&opn(&l, &[]).replace(NEUF, neuf).replace("<system>", &format!("<system>{ancien}")), &[])).etat;
    assert_eq!(etat("", "<ipv6allow>0</ipv6allow>"), Etat6::Doute);
    assert_eq!(etat("", "<ipv6allow>1</ipv6allow>"), Etat6::Actif);
    assert_eq!(etat("", ""), Etat6::Actif);
    assert_eq!(etat(NEUF, "<ipv6allow>0</ipv6allow>"), Etat6::Actif);
    assert_eq!(etat("<disableipv6>1</disableipv6>", "<ipv6allow>1</ipv6allow>"), Etat6::Inactif);
}

/* ---------- FortiGate ---------- */

fn fgt(port1: &str, services: &str, politiques: &str) -> String {
    format!("config system interface\nedit \"port1\"\nset ip 203.0.113.2 255.255.255.0\nset role wan\n{port1}next\nedit \"port2\"\nset ip 10.0.1.1 255.255.255.0\nset role lan\nnext\nend\nconfig firewall address\nedit \"all\"\nnext\nend\nconfig firewall service custom\nedit \"HTTP\"\nset tcp-portrange 80\nnext\n{services}end\nconfig firewall policy\n{politiques}end\n")
}
fn pol(id: u8, plus: &str) -> String {
    format!("edit {id}\nset srcintf \"port2\"\nset dstintf \"port1\"\nset action accept\nset schedule \"always\"\nset srcaddr \"all\"\nset dstaddr \"all\"\n{plus}next\n")
}
/// Point 4. Un numéro de protocole 58 dans une conf sans IPv6 est un protocole comme un autre.
#[test]
fn protocole_58_sans_ipv6() {
    let conf = |n: u8| {
        let t = fgt("", &format!("edit \"PX\"\nset protocol IP\nset protocol-number {n}\nnext\n"), &[pol(1, "set service \"HTTP\" \"PX\"\n"), pol(2, "set service \"PX\"\n"), pol(3, "set service \"GX\"\n"), pol(4, "set service \"PX\"\nset service-negate enable\n")].concat());
        t.replace("config firewall policy\n", "config firewall service group\nedit \"GX\"\nset member \"PX\" \"HTTP\"\nnext\nend\nconfig firewall policy\n")
    };
    let (x, y) = (conv(&conf(58), true), conv(&conf(99), true));
    assert!(x.ir.six.is_none());
    assert_eq!(x.ir.rules.iter().map(|r| (&r.id, &r.svc)).collect::<Vec<_>>(), y.ir.rules.iter().map(|r| (&r.id, &r.svc)).collect::<Vec<_>>());
    assert_eq!(x.ir.sgrp.get("GX").unwrap().members, ["PX", "HTTP"]);
    assert_eq!(x.ir.issues.len(), y.ir.issues.len(), "{:?}", x.ir.issues);
    // Le service ICMP6 du produit, lui, n'a rien à faire en IPv4.
    let z = conv(&fgt("", "edit \"PING6\"\nset protocol ICMP6\nset icmptype 128\nnext\n", &pol(1, "set service \"HTTP\" \"PING6\"\n")), true);
    assert_eq!(z.ir.rules[0].svc, ["HTTP"]);
}
/// Point 6. Un port source et `PING6` dans le même groupe.
#[test]
fn port_source_et_ping6_dans_un_groupe() {
    let svc = "edit \"PS\"\nset tcp-portrange 80:1024-2000\nnext\nedit \"PING6\"\nset protocol ICMP6\nset icmptype 128\nnext\nend\nconfig firewall service group\nedit \"G\"\nset member \"PS\" \"PING6\"\nnext\nedit \"GG\"\nset member \"G\" \"HTTP\"\nnext\n";
    for (g, attendu) in [("G", vec![Atom::new(6, 80, 80), Atom::new(58, 128, 128)]), ("GG", vec![Atom::new(6, 80, 80), Atom::new(58, 128, 128)])] {
        let t = fgt("config ipv6\nset ip6-address 2001:db8:f::2/64\nend\n", svc, &pol(1, &format!("set srcaddr6 \"all\"\nset dstaddr6 \"all\"\nset service \"{g}\"\n"))).replace("config firewall service custom", "config firewall address6\nedit \"all\"\nnext\nend\nconfig firewall service custom");
        let r = conv(&t, true);
        let s = r6(&r.ir, "1").unwrap();
        let mut l = Resolveur6::new(&r.ir, six(&r.ir)).svcs(&s.base.svc).expect("any");
        l.sort_by_key(|x| (x.p, x.a));
        l.dedup();
        assert_eq!(l, attendu, "{s:?}");
        assert!(marque(&s.base.flags, "le port source n'est plus imposé") && s.base.effet == "Accès élargi");
    }
}
/// Soupçon : le modem PPPoE prend la place du port, avec ses adresses IPv6.
#[test]
fn pppoe_avec_adresse_ipv6_fixe() {
    let t = fgt("set mode pppoe\nconfig ipv6\nset ip6-address 2001:db8:f::2/64\nend\n", "", &pol(1, "set srcaddr6 \"all\"\nset dstaddr6 \"all\"\nset service \"HTTP\"\n")).replace("config firewall service custom", "config firewall address6\nedit \"all\"\nnext\nend\nconfig router static6\nedit 1\nset gateway 2001:db8:f::1\nset device \"port1\"\nnext\nend\nconfig firewall service custom").replace("set ip 203.0.113.2 255.255.255.0\n", "");
    let ports = [("port1", "out"), ("port2", "in")].map(|(n, to)| LigneIface { src: n.into(), dst: to.into(), ..Default::default() });
    let r = convertir(&t, true, &Options { ifaces: ports.to_vec(), ..Default::default() });
    let s = six(&r.ir);
    assert!(r.ir.ifaces.has("port1_pppoe"));
    assert_eq!(s.ifaces.keys().collect::<Vec<_>>(), ["port1_pppoe"]);
    assert_eq!((s.routes[0].ifc.as_str(), Routage6::new(s).iface(a("2001:db8:f::9"))), ("port1_pppoe", Some("port1_pppoe")));
    let f = &r.fichiers.iter().find(|f| f.id == "ifs").unwrap().texte;
    assert!(f.contains("IPV6 ADDRESS ADD ifname=dialup0 address=2001:db8:f::2 mask=64"), "{f}");
    assert_eq!((r.elargis(), r.ecarts()), (0, 0), "{}", r.rapport());
}

/* ---------- Palo Alto ---------- */

fn panos(session: &str, v6: bool, objets: &str, regles: &str) -> String {
    let port = |n: u8, v4: &str, a6: &str| format!("<entry name=\"ethernet1/{n}\"><layer3><ip><entry name=\"{v4}\"/></ip>{}</layer3></entry>", if v6 { format!("<ipv6><enabled>yes</enabled><address><entry name=\"{a6}\"/></address></ipv6>") } else { String::new() });
    let zone = |n: &str, i: u8| format!("<entry name=\"{n}\"><network><layer3><member>ethernet1/{i}</member></layer3></network></entry>");
    format!("<config version=\"11.1.0\" urldb=\"paloaltonetworks\"><devices><entry name=\"localhost.localdomain\"><deviceconfig><setting><session>{session}</session></setting></deviceconfig><network><interface><ethernet>{}{}</ethernet></interface><virtual-router><entry name=\"default\"><interface><member>ethernet1/1</member><member>ethernet1/2</member></interface></entry></virtual-router></network><vsys><entry name=\"vsys1\"><zone>{}{}</zone>{objets}<rulebase><security><rules>{regles}</rules></security></rulebase></entry></vsys></entry></devices></config>",
        port(1, "203.0.113.2/29", "2001:db8:f::2/64"), port(2, "10.0.0.1/24", "2001:db8:1::1/64"), zone("untrust", 1), zone("trust", 2))
}
fn rp(nom: &str, action: &str, dst: &str) -> String {
    format!("<entry name=\"{nom}\"><from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source><destination><member>{dst}</member></destination><application><member>any</member></application><service><member>any</member></service><action>{action}</action></entry>")
}
/// Point 5. IPv6 coupé : le blocage IPv6 est écrit, seule l'autorisation ne l'est pas.
#[test]
fn panos_blocage_ipv6_non_dit_perdu() {
    let o = "<address><entry name=\"S\"><ip-netmask>2001:db8:7::/48</ip-netmask></entry></address>";
    let l = [rp("B", "deny", "S"), rp("P", "allow", "S"), rp("A", "allow", "any")].concat();
    let ir = conv(&panos("<ipv6-firewalling>no</ipv6-firewalling>", true, o, &l), false).ir;
    assert!(r6(&ir, "1").is_some_and(|r| !r.base.vide) && r6(&ir, "2").is_none());
    assert!(dit(&ir, "non écrites : 2 (P)."), "{:?}", ir.issues);
    assert!(dit(&ir, "sans partie IPv4 : 1 (B)."), "{:?}", ir.issues);
}
/// Point 7. Une boucle de groupes ne fait pas une conf IPv6.
#[test]
fn panos_groupes_en_boucle_sans_ipv6() {
    let g = |n: &str, m: &[&str]| format!("<entry name=\"{n}\"><static>{}</static></entry>", m.iter().map(|m| format!("<member>{m}</member>")).collect::<String>());
    let o = format!("<address><entry name=\"N\"><fqdn>www.example.com</fqdn></entry><entry name=\"Q\"><ip-netmask>192.0.2.1</ip-netmask></entry></address><address-group>{}{}{}</address-group>", g("G1", &["G2", "N"]), g("G2", &["G1", "Q"]), g("G3", &["G1", "Q"]));
    let ir = conv(&panos("", false, &o, &[rp("A", "allow", "G1"), rp("B", "deny", "G3")].concat()), false).ir;
    assert!(ir.six.is_none() && ir.rules.iter().filter(|r| ["1", "2"].contains(&r.id.as_str())).count() == 2);
}

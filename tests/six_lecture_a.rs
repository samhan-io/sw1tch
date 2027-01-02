//! Lecture de la partie IPv6 d'un FortiGate et d'un Stormshield.

use sw1tch::modele::six::*;
use sw1tch::modele::*;
use sw1tch::{convertir, exemples, LigneIface, Options, Resultat};

/* ---------- aides ---------- */

fn noms(l: &[&str]) -> Vec<String> {
    l.iter().map(|x| x.to_string()).collect()
}
fn a(s: &str) -> u128 {
    ip6(s).unwrap()
}
fn net(s: &str) -> Genre6 {
    let (n, l) = cidr6(s).unwrap();
    let v = reseau6(n, l);
    Genre6::Ip(v.0, v.1)
}
#[track_caller]
fn six(r: &Resultat) -> &Ir6 {
    r.ir.six.as_ref().expect("pas de partie IPv6")
}
/// Identifiants des règles IPv4, puis IPv6, après les remplacements.
fn ids(r: &Resultat) -> (Vec<String>, Vec<String>) {
    (r.ir.rules.iter().map(|x| x.id.clone()).collect(), r.ir.six.iter().flat_map(|x| &x.rules).map(|x| x.base.id.clone()).collect())
}
#[track_caller]
fn attendus(r: &Resultat, quatre: &[&str], seize: &[&str]) {
    assert_eq!(ids(r), (noms(quatre), noms(seize)));
}
#[track_caller]
fn quatre<'a>(r: &'a Resultat, id: &str) -> &'a Regle {
    r.ir.rules.iter().find(|x| x.id == id).expect("règle IPv4 absente")
}
#[track_caller]
fn seize<'a>(r: &'a Resultat, id: &str) -> &'a Regle6 {
    six(r).rules.iter().find(|x| x.base.id == id).expect("règle IPv6 absente")
}
fn dit(l: &[Marque], m: &str) -> bool {
    l.iter().any(|f| f.msg.contains(m))
}
fn point(r: &Resultat, sev: &str, m: &str) -> bool {
    r.ir.issues.iter().any(|p| p.sev == sev && p.msg.contains(m))
}
/// Plages visées par une règle IPv6 : source, destination.
fn vise(r: &Resultat, x: &Regle6) -> (Vec<Iv6>, Vec<Iv6>) {
    let t = Resolveur6::new(&r.ir, six(r));
    (t.cote(&x.src, x.src_neg).iv, t.cote(&x.dst, x.dst_neg).iv)
}
fn services(r: &Resultat, x: &Regle6) -> Option<Vec<Atom>> {
    Resolveur6::new(&r.ir, six(r)).svcs(&x.base.svc)
}
const TOUT: [Iv6; 1] = [(0, MAX6)];

/* ---------- confs d'essai : FortiGate ---------- */

const OBJETS: &str = "config firewall address
 edit \"all\"
 next
 edit \"lan4\"
  set subnet 10.0.1.0 255.255.255.0
 next
end
config firewall address6
 edit \"all\"
 next
 edit \"none\"
  set ip6 ::/128
 next
 edit \"lan6\"
  set ip6 2001:db8:1::1/64
 next
 edit \"srv6\"
  set ip6 2001:db8:3::1/128
  set comment \"serveur\"
 next
 edit \"plage6\"
  set type iprange
  set start-ip 2001:db8:2::1
  set end-ip 2001:db8:2::32
 next
 edit \"pays6\"
  set type geography
  set country \"FR\"
 next
 edit \"dns6\"
  set type fqdn
  set fqdn \"www.exemple.test\"
 next
end
config firewall addrgrp6
 edit \"g6\"
  set member \"srv6\" \"plage6\"
 next
 edit \"gg6\"
  set member \"g6\" \"lan6\"
 next
end
config firewall service custom
 edit \"ALL\"
  set protocol IP
 next
 edit \"HTTPS\"
  set tcp-portrange 443
 next
 edit \"PING\"
  set protocol ICMP
  set icmptype 8
  unset icmpcode
 next
 edit \"PING6\"
  set protocol ICMP6
  set icmptype 128
  unset icmpcode
 next
 edit \"ALL_ICMP6\"
  set protocol ICMP6
  unset icmptype
 next
end
config firewall service group
 edit \"pings\"
  set member \"PING\" \"PING6\"
 next
 edit \"icmp6\"
  set member \"PING6\"
 next
end
";
const IFACES: &str = "config system interface
 edit \"port1\"
  set ip 203.0.113.2 255.255.255.0
  set role wan
 next
 edit \"port2\"
  set ip 10.0.1.1 255.255.255.0
  set role lan
 next
 edit \"port3\"
  set ip 10.0.3.1 255.255.255.0
  set role dmz
 next
end
";
/// Politique `port2` vers `port1`, acceptée ; `plus` peut reprendre un réglage.
fn pol(id: u32, plus: &str) -> String {
    let plus: String = plus.split(';').filter(|x| !x.trim().is_empty()).map(|x| format!("  set {}\n", x.trim())).collect();
    let svc = if plus.contains("set service ") { "" } else { "  set service \"ALL\"\n" };
    let action = if plus.contains("set action ") { "" } else { "  set action accept\n" };
    format!(" edit {id}\n  set srcintf \"port2\"\n  set dstintf \"port1\"\n{action}  set schedule \"always\"\n{svc}{plus} next\n")
}
const A4: &str = "srcaddr \"all\";dstaddr \"all\"";
const A6: &str = "srcaddr6 \"all\";dstaddr6 \"all\"";
fn table(nom: &str, l: &[String]) -> String {
    format!("config firewall {nom}\n{}end\n", l.concat())
}
fn fgt_de(version: &str, l: &[String], plus: &str) -> Resultat {
    let t = format!("#config-version=FGVM64-{version}-FW-build1-1:opmode=0:vdom=0:user=admin\n{IFACES}{OBJETS}{plus}{}", table("policy", l));
    convertir(&t, true, &Options::default())
}
fn fgt(l: &[String]) -> Resultat {
    fgt_de("7.4.4", l, "")
}

/* ---------- FortiGate : familles ---------- */

/// Premier défaut corrigé : une politique IPv6 seule devenait une règle IPv4 any vers any.
#[test]
fn politique_ipv6_seule_sans_regle_ipv4() {
    for action in ["action accept", "action deny"] {
        let r = fgt(&[pol(1, &format!("srcaddr6 \"lan6\";dstaddr6 \"srv6\";service \"HTTPS\";{action}"))]);
        attendus(&r, &[], &["1"]);
        assert!(r.ir.nats.is_empty());
        let x = seize(&r, "1");
        assert_eq!(vise(&r, x), (vec![reseau6(a("2001:db8:1::"), 64)], vec![(a("2001:db8:3::1"), a("2001:db8:3::1"))]));
        assert!(x.base.src.is_empty() && x.base.dst.is_empty() && x.base.pass == action.ends_with("accept"));
        assert_eq!((&x.base.sif, &x.base.dif), (&noms(&["port2"]), &noms(&["port1"])));
        assert!(!r.rapport().contains("ACCÈS ÉLARGI"), "{}", r.rapport());
    }
}
#[test]
fn politique_double() {
    let r = fgt(&[pol(1, &format!("{A4};{A6}")), pol(2, "srcaddr \"lan4\";dstaddr \"all\";srcaddr6 \"gg6\";dstaddr6 \"all\";service \"HTTPS\"")]);
    attendus(&r, &["1", "2"], &["1", "2"]);
    assert_eq!(vise(&r, seize(&r, "1")), (TOUT.into(), TOUT.into()));
    assert_eq!(vise(&r, seize(&r, "2")).0, [reseau6(a("2001:db8:1::"), 64), (a("2001:db8:2::1"), a("2001:db8:2::32")), (a("2001:db8:3::1"), a("2001:db8:3::1"))]);
    assert_eq!((&quatre(&r, "2").src, services(&r, seize(&r, "2"))), (&noms(&["lan4"]), Some(vec![Atom::new(6, 443, 443)])));
    assert!(quatre(&r, "2").flags.iter().all(|f| f.sev == "info"), "{:?}", quatre(&r, "2").flags);
    assert_eq!((six(&r).etat, six(&r).lues), (Etat6::Actif, 2));
}
/// « all » d'une politique IPv4 ne vaut pas pour IPv6.
#[test]
fn all_ipv4_ne_couvre_pas_ipv6() {
    let r = fgt(&[pol(1, A4), pol(2, &format!("{A6};action deny"))]);
    attendus(&r, &["1"], &["2"]);
    assert!(fgt(&[pol(1, A4)]).ir.six.is_none());
}
/// Une sauvegarde complète écrit aussi les réglages IPv6 vides ou d'usine.
#[test]
fn reglages_ipv6_vides() {
    let r = fgt(&[pol(1, &format!("{A4};srcaddr6;dstaddr6;internet-service6 disable;internet-service6-src disable;srcaddr6-negate disable;nat64 disable;nat46 disable"))]);
    assert!(r.ir.six.is_none());
    attendus(&r, &["1"], &[]);
    assert!(!quatre(&r, "1").flags.iter().any(|f| f.sev != "info"));
}
#[test]
fn familles_depareillees() {
    // Source IPv4 et destination IPv6 : rien ne passe, ni d'un côté ni de l'autre.
    let r = fgt(&[pol(1, "srcaddr \"all\";dstaddr6 \"all\"")]);
    attendus(&r, &[], &["1"]);
    assert!(seize(&r, "1").base.vide && point(&r, "manual", "familles différentes"));
    // Partie IPv6 sans destination : la partie IPv4 reste entière.
    let r = fgt(&[pol(1, &format!("{A4};srcaddr6 \"lan6\""))]);
    attendus(&r, &["1"], &["1"]);
    assert!(seize(&r, "1").base.vide && !quatre(&r, "1").vide && !dit(&seize(&r, "1").base.flags, "ACCÈS ÉLARGI"));
}

/* ---------- FortiGate : services ---------- */

/// Second défaut corrigé : un service ICMPv6 faisait passer la règle IPv4 à tous les services.
#[test]
fn icmpv6_retire_de_la_partie_ipv4() {
    for svc in ["\"PING\" \"PING6\"", "\"pings\"", "\"PING\" \"icmp6\" \"ALL_ICMP6\"", "\"pings\" \"icmp6\" \"PING\""] {
        let r = fgt(&[pol(1, &format!("{A4};{A6};service {svc}"))]);
        attendus(&r, &["1"], &["1"]);
        let q = quatre(&r, "1");
        assert!(!q.svc.iter().any(|s| s == "any") && !manuel(&q.flags), "{svc} : {q:?}");
        // Un service cité deux fois, seul et par son groupe, reste en double : sans effet.
        let mut lus = Resolveur::new(&r.ir).svcs(&q.svc).map(|x| x.to_vec());
        lus.iter_mut().for_each(|x| x.dedup());
        assert_eq!(lus, Some(vec![Atom::new(1, 8, 8)]), "{svc}");
        assert!(services(&r, seize(&r, "1")).unwrap().iter().all(|x| x.p == ICMP6), "{svc}");
        assert!(!r.rapport().contains("ACCÈS ÉLARGI"));
    }
    // Sans IPv6 dans la politique, le service est nommé.
    let r = fgt(&[pol(1, &format!("{A4};service \"HTTPS\" \"pings\""))]);
    assert!(r.ir.six.is_none() && dit(&quatre(&r, "1").flags, "sans effet en IPv4 : PING6") && !manuel(&quatre(&r, "1").flags));
    // Les groupes que rien ne cite restent tels que lus.
    assert_eq!((&r.ir.sgrp.get("icmp6").unwrap().members, &r.ir.sgrp.get("pings").unwrap().members), (&noms(&["PING6"]), &noms(&["PING"])));
}
#[test]
fn service_d_une_seule_famille() {
    let r = fgt(&[pol(1, &format!("{A4};{A6};service \"PING6\"")), pol(2, &format!("{A4};{A6};service \"PING\"")), pol(3, &format!("{A4};service \"PING6\"")), pol(4, &format!("{A6};service \"PING\""))]);
    attendus(&r, &["2"], &["1"]);
    assert!(point(&r, "verify", "ne visent aucun trafic") && point(&r, "verify", " : 3, 4."));
    assert_eq!(services(&r, seize(&r, "1")), Some(vec![Atom::new(ICMP6, 128, 128)]));
}
#[test]
fn service_icmpv6_illisible() {
    let plus = "config firewall service custom\n edit \"precis\"\n  set protocol ICMP6\n  set icmptype 1\n  set icmpcode 4\n next\nend\n";
    let r = fgt_de("7.4.4", &[pol(1, &format!("{A4};{A6};service \"HTTPS\" \"precis\"")), pol(2, &format!("{A4};{A6};service \"HTTPS\" \"precis\";action deny"))], plus);
    // Seule la partie IPv6 est élargie, et c'est annoncé.
    assert_eq!(quatre(&r, "1").svc, ["HTTPS"]);
    assert!(!manuel(&quatre(&r, "1").flags));
    assert!(seize(&r, "1").base.svc == ["any"] && dit(&seize(&r, "1").base.flags, "ACCÈS ÉLARGI"));
    assert!(seize(&r, "2").base.svc == ["HTTPS"] && dit(&seize(&r, "2").base.flags, "Blocage incomplet"));
}
#[test]
fn services_inverses() {
    // Tout sauf PING : en IPv6, c'est tout. Tout sauf PING6 : illisible en IPv6, donc annoncé.
    let r = fgt(&[pol(1, &format!("{A6};service \"PING\";service-negate enable")), pol(2, &format!("{A6};service \"PING6\";service-negate enable")), pol(3, &format!("{A6};service \"PING6\";service-negate enable;action deny"))]);
    assert!(seize(&r, "1").base.svc == ["any"] && seize(&r, "1").base.flags.is_empty(), "{:?}", seize(&r, "1").base.flags);
    assert!(dit(&seize(&r, "2").base.flags, "ACCÈS ÉLARGI"));
    assert!(seize(&r, "3").base.vide && manuel(&seize(&r, "3").base.flags));
}

/* ---------- FortiGate : objets ---------- */

#[test]
fn objets_fortigate() {
    let plus = "config firewall address6
 edit \"defaut\"
 next
 edit \"casse\"
  set ip6 2001:db8::/129
 next
 edit \"zone\"
  set ip6 fe80::1%port1/64
 next
 edit \"envers\"
  set type iprange
  set start-ip 2001:db8::9
  set end-ip 2001:db8::1
 next
 edit \"debut\"
  set type iprange
  set end-ip 2001:db8::1
 next
 edit \"joker\"
  set type fqdn
  set fqdn \"*.exemple.test\"
 next
 edit \"internet\"
  set ip6 2001:db8:77::/48
 next
end
config firewall addrgrp6
 edit \"sauf\"
  set member \"lan6\"
  set exclude enable
  set exclude-member \"srv6\"
 next
 edit \"troue\"
  set member \"lan6\" \"lan4\"
 next
end
";
    let r = fgt_de("7.4.4", &[pol(1, "srcaddr6 \"internet\";dstaddr6 \"srv6\""), pol(2, "srcaddr6 \"defaut\";dstaddr6 \"srv6\""), pol(3, "srcaddr6 \"lan4\";dstaddr6 \"srv6\""), pol(4, "srcaddr6 \"troue\";dstaddr6 \"srv6\";action deny")], plus);
    let g = |n: &str| six(&r).addr.get(n).unwrap().genre.clone();
    assert_eq!((g("lan6"), g("srv6"), g("plage6"), g("dns6")), (net("2001:db8:1::/64"), net("2001:db8:3::1/128"), Genre6::Ip(a("2001:db8:2::1"), a("2001:db8:2::32")), Genre6::Fqdn("www.exemple.test".into())));
    // Sans `ip6`, c'est tout IPv6.
    assert_eq!((g("defaut"), g("debut")), (Genre6::Ip(0, MAX6), Genre6::Ip(0, a("2001:db8::1"))));
    for n in ["pays6", "casse", "zone", "envers", "joker", "sauf"] {
        assert!(matches!(g(n), Genre6::Bad(_)), "{n}");
    }
    assert_eq!(six(&r).addr.get("srv6").unwrap().comment, "serveur");
    // Un objet nommé « internet » n'est pas « internet ».
    assert_eq!(vise(&r, seize(&r, "1")).0, [reseau6(a("2001:db8:77::"), 48)]);
    assert_eq!(seize(&r, "2").src, ["any"]);
    // Un objet IPv4 cité en IPv6 est absent : la table est à part.
    assert!(seize(&r, "3").src == ["any"] && dit(&seize(&r, "3").base.flags, "ACCÈS ÉLARGI") && dit(&seize(&r, "3").base.flags, "absent"));
    assert!(dit(&seize(&r, "4").base.flags, "Blocage incomplet"));
}
/// Le même nom dans les deux tables désigne deux objets.
#[test]
fn meme_nom_dans_les_deux_tables() {
    let plus = "config firewall address\n edit \"X\"\n  set subnet 10.9.0.0 255.255.0.0\n next\nend\nconfig firewall addrgrp6\n edit \"X\"\n  set member \"srv6\"\n next\nend\n";
    let r = fgt_de("7.4.4", &[pol(1, "srcaddr \"X\";dstaddr \"all\";srcaddr6 \"X\";dstaddr6 \"all\"")], plus);
    assert_eq!(quatre(&r, "1").src, ["X"]);
    assert!(r.ir.addr.get("X").unwrap().ip().is_some());
    assert_eq!(vise(&r, seize(&r, "1")).0, [(a("2001:db8:3::1"), a("2001:db8:3::1"))]);
}
#[test]
fn negation_selon_la_version() {
    let regle = || [pol(1, "srcaddr \"lan4\";dstaddr \"all\";srcaddr6 \"lan6\";dstaddr6 \"all\";srcaddr-negate enable")];
    for (v, nie) in [("6.4.9", true), ("7.0.7", true), ("7.2.0", true), ("7.2.8", false), ("7.4.4", false), ("7.6.2", false)] {
        let r = fgt_de(v, &regle(), "");
        assert!(quatre(&r, "1").src_neg, "{v}");
        assert!(seize(&r, "1").src_neg == nie && !seize(&r, "1").base.vide, "{v}");
    }
    // Entre les deux, rien ne le dit : rien n'est ouvert.
    let r = fgt_de("7.2.1", &regle(), "");
    assert!(seize(&r, "1").base.vide && dit(&seize(&r, "1").base.flags, "inversées") && !quatre(&r, "1").vide);
    // Réglage propre à IPv6.
    let r = fgt(&[pol(1, "srcaddr \"lan4\";dstaddr \"all\";srcaddr6 \"lan6\";dstaddr6 \"srv6\";dstaddr6-negate enable")]);
    assert!(!quatre(&r, "1").dst_neg && seize(&r, "1").dst_neg && !seize(&r, "1").src_neg);
    assert_eq!(vise(&r, seize(&r, "1")).1, [(0, a("2001:db8:3::")), (a("2001:db8:3::2"), MAX6)]);
    assert!(!dit(&quatre(&r, "1").flags, "negate"));
}
#[test]
fn internet_service_ipv6() {
    let r = fgt(&[pol(1, "srcaddr \"lan4\";dstaddr \"all\";srcaddr6 \"lan6\";internet-service6 enable;internet-service6-name \"Google-DNS\""), pol(2, "srcaddr6 \"lan6\";internet-service6 enable;internet-service6-name \"Google-DNS\";action deny")]);
    attendus(&r, &["1", "2"][..1], &["1", "2"]);
    assert!(!manuel(&quatre(&r, "1").flags));
    assert!(seize(&r, "1").dst == ["any"] && dit(&seize(&r, "1").base.flags, "ACCÈS ÉLARGI"));
    assert!(seize(&r, "2").base.vide);
}

/* ---------- FortiGate : NAT ---------- */

const VIP6: &str = "config firewall vip6
 edit \"vip6\"
  set extip 2001:db8:ffff::10
  set mappedip 2001:db8:3::1
 next
 edit \"vip_ports\"
  set extip 2001:db8:ffff::11
  set mappedip 2001:db8:3::2
  set portforward enable
  set extport 8443
  set mappedport 443
 next
 edit \"vip_morte\"
  set extip 2001:db8:ffff::12
  set mappedip 2001:db8:3::3
  set status disable
 next
end
config firewall vipgrp6
 edit \"gv6\"
  set member \"vip6\" \"vip_ports\"
 next
end
";
/// L'adresse interne d'une redirection n'est jamais ouverte.
#[test]
fn vip6_vise_l_adresse_publiee() {
    let p = |x: &str| (a(x), a(x));
    let l = ["dstaddr6 \"vip6\"", "dstaddr6 \"gv6\"", "dstaddr6 \"vip6\";action deny", "dstaddr6 \"vip_morte\"", "dstaddr6 \"lan6\" \"vip_morte\"", "dstaddr6 \"vip6\" \"vip_morte\";action deny", "dstaddr6 \"vip6\";dstaddr6-negate enable"];
    let l: Vec<String> = l.iter().enumerate().map(|(k, x)| pol(k as u32 + 1, &format!("srcaddr6 \"all\";service \"HTTPS\";{x}"))).collect();
    let r = fgt_de("7.4.4", &l, VIP6);
    assert!(r.ir.rules.is_empty());
    let d = |n: &str| vise(&r, seize(&r, n)).1;
    assert_eq!((d("1"), d("2"), d("3")), (vec![p("2001:db8:ffff::10")], vec![(a("2001:db8:ffff::10"), a("2001:db8:ffff::11"))], vec![p("2001:db8:ffff::10")]));
    for x in &six(&r).rules {
        let interne = [a("2001:db8:3::1"), a("2001:db8:3::2"), a("2001:db8:3::3")];
        assert!(x.base.vide || !x.base.pass || !vise(&r, x).1.iter().any(|v| interne.iter().any(|n| v.0 <= *n && *n <= v.1)), "{x:?}");
    }
    // Le blocage est gardé ; une redirection illisible n'ouvre rien.
    assert!(!seize(&r, "3").base.vide && seize(&r, "4").base.vide && seize(&r, "7").base.vide);
    assert!(d("5") == [reseau6(a("2001:db8:1::"), 64)] && dit(&seize(&r, "5").base.flags, "vip_morte"));
    assert!(d("6") == [p("2001:db8:ffff::10")] && dit(&seize(&r, "6").base.flags, "Blocage incomplet"));
    assert!(point(&r, "manual", "Redirections IPv6 (VIP) non reprises"));
}
#[test]
fn nat64_et_nat46_n_ouvrent_rien() {
    let l = [pol(1, &format!("{A6};nat64 enable;nat enable")), pol(2, &format!("{A4};{A6};nat46 enable")), pol(3, &format!("{A4};srcaddr6 \"lan6\";dstaddr6 \"vip6\";nat64 enable"))];
    let r = fgt_de("7.4.4", &l, VIP6);
    attendus(&r, &["2", "3"], &["1", "2", "3"]);
    assert!(seize(&r, "1").base.vide && seize(&r, "2").base.vide);
    assert_eq!(vise(&r, seize(&r, "3")).1, [(a("2001:db8:ffff::10"), a("2001:db8:ffff::10"))]);
    // La partie IPv4 d'une politique NAT64 est écrite comme avant, avec une alerte.
    assert!(r.risques().any(|p| p.msg.contains("NAT64") && p.msg.ends_with(" : 3.")));
}
#[test]
fn nat66_signale() {
    let r = fgt(&[pol(1, &format!("{A4};{A6};nat enable"))]);
    let x = seize(&r, "1");
    assert!(dit(&x.base.flags, "NAT66") && !dit(&x.base.flags, "ACCÈS ÉLARGI") && !x.base.vide && point(&r, "manual", "NAT66"));
    assert!(!dit(&quatre(&r, "1").flags, "NAT66") && r.ir.nats.iter().any(|n| !n.keep));
}

/* ---------- FortiGate : tables d'avant la 6.4 ---------- */

#[test]
fn policy6_a_part() {
    let p6 = table("policy6", &[pol(30, "srcaddr \"lan6\";dstaddr \"srv6\";action deny"), pol(12, "srcaddr \"all\";dstaddr \"srv6\";srcaddr-negate enable"), pol(13, "srcaddr \"all\";dstaddr \"all\";service \"PING\"")]);
    let r = fgt_de("6.2.9", &[pol(12, A4), pol(5, "srcaddr \"lan4\";dstaddr \"all\"")], &p6);
    attendus(&r, &["12", "5"], &["30 (policy6)", "12 (policy6)"]);
    assert_eq!(seize(&r, "30 (policy6)").id(), "30 (policy6)");
    assert_eq!(vise(&r, seize(&r, "30 (policy6)")).1, [(a("2001:db8:3::1"), a("2001:db8:3::1"))]);
    assert!(seize(&r, "12 (policy6)").src_neg && six(&r).lues == 5);
    assert!(point(&r, "verify", "13 (policy6)"));
    // Les objets IPv4 du même nom ne sont pas touchés.
    assert_eq!(quatre(&r, "12").src, ["any"]);
}
#[test]
fn politiques_consolidees() {
    let c = table("consolidated policy", &[pol(1, "srcaddr4 \"lan4\";dstaddr4 \"all\";srcaddr6 \"lan6\";dstaddr6 \"srv6\""), pol(2, "srcaddr4 \"lan4\";dstaddr4 \"all\"")]);
    let r = fgt_de("6.2.9", &[], &c);
    attendus(&r, &[], &["1"]);
    assert!(point(&r, "manual", "Partie IPv4 des politiques") && point(&r, "manual", " : 1, 2."));
    assert_eq!(vise(&r, seize(&r, "1")).0, [reseau6(a("2001:db8:1::"), 64)]);
}

/* ---------- FortiGate : interfaces et routes ---------- */

#[test]
fn routes_fortigate() {
    let plus = "config router static6
 edit 1
  set gateway 2001:db8:f::1
  set device \"port1\"
 next
 edit 2
  set dst 2001:db8:9::/48
  set gateway fe80::9
  set device \"port2\"
 next
 edit 3
  set dst 2001:db8:10::/48
  set blackhole enable
 next
 edit 4
  set dst 2001:db8:11::/48
  set status disable
  set device \"port2\"
 next
 edit 5
  set gateway 2001:db8:f::2
  set device \"port1\"
  set distance 20
 next
 edit 6
  set dst 2001:db8:12::/48
  set device \"port2\"
  set sdwan-zone \"virtual-wan-link\"
 next
 edit 7
  set dst 2001:db8:13::/48
  set gateway fe80::1%port1
  set device \"port1\"
 next
 edit 8
  set dstaddr \"lan6\"
  set device \"port2\"
 next
 edit 9
  set dstaddr \"g6\"
  set device \"port2\"
 next
end
";
    let r = fgt_de("7.4.4", &[], plus);
    let l: Vec<String> = six(&r).routes.iter().map(|r| format!("{}/{} {} {} {}{}", texte6(r.net), r.len, r.gw.map_or("-".into(), texte6), r.ifc, r.on, if r.blackhole { " bh" } else { "" })).collect();
    assert_eq!(l, ["::/0 2001:db8:f::1 port1 true", "2001:db8:9::/48 fe80::9 port2 true", "2001:db8:10::/48 -  true bh", "2001:db8:11::/48 - port2 false", "2001:db8:1::/64 - port2 true"]);
    for m in ["Route de secours (distance 20", "SD-WAN", "fe80::1%port1", "Destination de route"] {
        assert!(point(&r, "manual", m), "{m}");
    }
    // La route IPv6 ne change rien au côté des interfaces ni aux routes IPv4.
    assert!(r.ir.routes.is_empty());
}
#[test]
fn route_ipv6_de_vrf_non_melangee() {
    let r = fgt_de("7.4.4", &[pol(1, A6)], "config router static6\n edit 1\n  set device \"port1\"\n  set vrf 3\n next\nend\n");
    assert!(six(&r).routes.is_empty() && point(&r, "manual", "VRF 3"));
}
/// Trafic permis entre les interfaces d'une zone : il l'était aussi en IPv6.
#[test]
fn zone_intrazone() {
    let z = "config system zone\n edit \"z\"\n  set intrazone allow\n  set interface \"port2\" \"port3\"\n next\nend\n";
    let r = fgt_de("7.4.4", &[pol(1, &format!("{A6};action deny")).replace("\"port2\"", "\"z\"")], z);
    attendus(&r, &["zone z"], &["1", "zone z"]);
    assert_eq!((&seize(&r, "1").base.sif, &seize(&r, "zone z").base.dif), (&noms(&["port2", "port3"]), &noms(&["port2", "port3"])));
    assert!(fgt_de("7.4.4", &[pol(1, A4)], z).ir.six.is_none());
}
/// Une couche IPv6 par VDOM.
#[test]
fn un_seul_vdom_en_ipv6() {
    let t = |p: &str| format!("{OBJETS}{}", table("policy", &[pol(1, p)]));
    let conf = |b: &str| format!("config global\n{}end\nconfig vdom\nedit A\n{}next\nedit B\n{}next\nend\n", IFACES.replace("  set role", "  set vdom \"A\"\n  set role").replace(" next\nend\n", "  config ipv6\n   set ip6-address 2001:db8:3::1/64\n  end\n next\nend\n"), t(A4), t(b));
    let lit = |b: &str, v: &str| convertir(&conf(b), true, &Options { vdom: v.into(), ..Default::default() });
    // L'interface du VDOM A a une adresse IPv6 : elle ne compte pas pour B.
    let r = lit(A4, "B");
    assert!(r.ir.six.is_none());
    assert_eq!(ids(&lit(A6, "B")).1, ["1"]);
    assert!(six(&lit(A6, "A")).rules.is_empty() && six(&lit(A6, "A")).ifaces.has("port3"));
}
#[test]
fn sections_lues_plus_signalees() {
    let passees = |r: &Resultat| r.ir.skipped.iter().map(|x| x.0.clone()).collect::<Vec<_>>().join(" | ");
    let (sans, avec) = (fgt_de("7.4.4", &[pol(1, A4)], VIP6), fgt_de("7.4.4", &[pol(1, A6)], VIP6));
    assert!(passees(&sans).contains("Objets IPv6") && passees(&sans).contains("firewall addrgrp6"));
    assert!(!passees(&avec).contains("Objets IPv6") && !passees(&avec).contains("addrgrp6") && passees(&avec).contains("firewall vip6"));
}

/* ---------- Stormshield ---------- */

const ETH: &str = "[ethernet0]\nName=out\nState=1\nProtected=0\nAddress=203.0.113.2\nMask=255.255.255.0\n[ethernet1]\nName=in\nState=1\nProtected=1\nAddress=10.0.1.1\nMask=255.255.255.0\n";
const ADRESSE: &str = "CONFIG NETWORK INTERFACE IPV6 ADDRESS ADD ifname=in address=2001:db8:1::1 mask=64\n";
const OBJ: &str = "CONFIG OBJECT HOST NEW name=h4 ip=192.0.2.1 resolve=static
CONFIG OBJECT HOST NEW name=h6 ipv6=2001:db8:3::1 resolve=static
CONFIG OBJECT HOST NEW name=h46 ip=192.0.2.2 ipv6=2001:db8:3::2 resolve=static
CONFIG OBJECT HOST NEW name=r6 beginv6=2001:db8:2::1 endv6=2001:db8:2::32
CONFIG OBJECT NETWORK NEW name=n6 ipv6=2001:db8:9::1 prefixlenv6=48
CONFIG OBJECT HOST NEW name=gw6 ipv6=2001:db8:f::1
CONFIG OBJECT GROUP NEW name=mixte
CONFIG OBJECT GROUP ADDTO group=mixte node=h4
CONFIG OBJECT GROUP ADDTO group=mixte node=h6
CONFIG OBJECT GROUP NEW name=seul6
CONFIG OBJECT GROUP ADDTO group=seul6 node=h6
";
fn reg(plus: &str) -> String {
    let action = if plus.contains("action=") { "" } else { "action=pass " };
    format!("CONFIG FILTER RULE INSERT index=1 type=filter state=on {action}{plus}\n")
}
fn sns(t: &str, l: &[&str]) -> Resultat {
    sns_avec(t, l, vec![])
}
fn sns_avec(t: &str, l: &[&str], ifaces: Vec<LigneIface>) -> Resultat {
    convertir(&format!("{t}{OBJ}{}", l.iter().map(|x| reg(x)).collect::<String>()), false, &Options { ifaces, ..Default::default() })
}
const ANY: &str = "srctarget=any dsttarget=any dstport=any";

#[test]
fn objets_stormshield() {
    let r = sns(&format!("{ETH}{ADRESSE}"), &["srctarget=h46 dsttarget=any", "srctarget=mixte dsttarget=any", "srctarget=seul6 dsttarget=n6", "srctarget=h4 dsttarget=any", "srctarget=h4 dsttarget=h6"]);
    attendus(&r, &["1", "2", "4"], &["1", "2", "3"]);
    assert_eq!(vise(&r, seize(&r, "1")).0, [(a("2001:db8:3::2"), a("2001:db8:3::2"))]);
    assert_eq!(r.ir.addr.get("h46").unwrap().ip(), Some((3221225986, 3221225986)));
    assert_eq!((&r.ir.agrp.get("mixte").unwrap().members, &six(&r).agrp.get("mixte").unwrap().members), (&noms(&["h4"]), &noms(&["h6"])));
    assert_eq!(vise(&r, seize(&r, "3")), (vec![(a("2001:db8:3::1"), a("2001:db8:3::1"))], vec![reseau6(a("2001:db8:9::"), 48)]));
    assert_eq!(six(&r).addr.get("r6").unwrap().genre, Genre6::Ip(a("2001:db8:2::1"), a("2001:db8:2::32")));
    assert!(six(&r).lues == 5 && point(&r, "verify", " : 5."));
    assert!(!r.rapport().contains("ACCÈS ÉLARGI"), "{}", r.rapport());
}
#[test]
fn objets_csv() {
    let csv = "host,c6,,2001:db8:3::1,static,00:0d:b4:00:00:01,seul\nhost,c46,192.0.2.9,2001:db8:3::9,static,,double\nhost,c4,192.0.2.8,,static,00:0d:b4:00:00:02,note : a::b\nhost,zero,192.0.2.7,::,static,,\nrange,cr,,,2001:db8:2::1,2001:db8:2::9,plage\nrange,cr4,10.0.0.1,10.0.0.9,,,plage\nnetwork,cn,,,,2001:db8:9::,48,reseau\nnetwork,cn46,10.9.0.0,255.255.0.0,16,2001:db8:a::,48,double\ngroup,cg,\"c4,c6\",groupe\n";
    let r = sns(&format!("{csv}{ETH}{ADRESSE}"), &["srctarget=cg dsttarget=cn"]);
    attendus(&r, &[], &["1"]);
    let g = |n: &str| six(&r).addr.get(n).map(|o| o.genre.clone());
    assert_eq!((g("c6"), g("c46"), g("cn"), g("cn46")), (Some(net("2001:db8:3::1")), Some(net("2001:db8:3::9")), Some(net("2001:db8:9::/48")), Some(net("2001:db8:a::/48"))));
    assert_eq!(g("cr"), Some(Genre6::Ip(a("2001:db8:2::1"), a("2001:db8:2::9"))));
    assert_eq!((g("c4"), g("zero"), g("cr4")), (None, None, None));
    assert_eq!(six(&r).agrp.get("cg").unwrap().members, ["c6"]);
}
/// Un objet IPv4 mal écrit n'est pas un objet IPv6 : sa règle ne disparaît pas.
#[test]
fn objet_illisible_jamais_pris_pour_ipv6() {
    let t = format!("{ETH}CONFIG OBJECT HOST NEW name=casse ip=192.0.2.999\nCONFIG OBJECT HOST NEW name=casse6 ipv6=2001:db8::zz\nCONFIG OBJECT NETWORK NEW name=sans ipv6=2001:db8::\n");
    let r = sns(&format!("{t}{ADRESSE}"), &["srctarget=casse dsttarget=h4", "srctarget=casse dsttarget=h4 action=block", "srctarget=casse6 dsttarget=any", "srctarget=sans dsttarget=any action=block"]);
    attendus(&r, &["1", "2"], &["3", "4"]);
    assert!(dit(&quatre(&r, "1").flags, "ACCÈS ÉLARGI") && quatre(&r, "2").vide);
    assert!(seize(&r, "3").src == ["any"] && dit(&seize(&r, "3").base.flags, "ACCÈS ÉLARGI") && seize(&r, "4").base.vide);
    // Sans IPv6 dans la conf, rien ne change.
    let r = convertir(&format!("{ETH}CONFIG OBJECT HOST NEW name=casse ip=192.0.2.999\n{}", reg("srctarget=casse dsttarget=any")), false, &Options::default());
    assert!(r.ir.six.is_none() && dit(&quatre(&r, "1").flags, "casse (objet IPv6 seul)"));
}
/// « any » vers « any » : étendu à IPv6 seulement si le pare-feu lu le laissait passer.
#[test]
fn any_selon_l_etat() {
    let l = [ANY, &format!("{ANY} action=block"), "srctarget=h6 dsttarget=any"];
    let cas = |t: &str| sns(&format!("{ETH}{t}"), &l);
    let r = cas(&format!("{ADRESSE}CONFIG NETWORK IPV6 STATE ON\n"));
    attendus(&r, &["1", "2"], &["1", "2", "3"]);
    assert_eq!(six(&r).etat, Etat6::Actif);
    // Coupé : aucune autorisation, même pour un objet IPv6.
    for t in [format!("{ADRESSE}CONFIG NETWORK IPV6 STATE OFF\n"), format!("[Config]\nIPv6State=0\n{ADRESSE}")] {
        let r = cas(&t);
        attendus(&r, &["1", "2"], &["2"]);
        assert!(six(&r).etat == Etat6::Inactif && point(&r, "verify", "IPv6 ne passait pas"));
    }
    // Pas d'adresse, ou sur une interface éteinte : doute.
    for t in ["", "CONFIG NETWORK IPV6 STATE ON\n", "[Config]\nIPv6State=1\n", "[ethernet2]\nName=dmz1\nState=0\nIPv6Address=2001:db8:7::1\nIPv6Mask=64\n"] {
        let r = cas(t);
        attendus(&r, &["1", "2"], &["2", "3"]);
        assert!(six(&r).etat == Etat6::Doute && point(&r, "manual", "ne dit pas si IPv6 passait"), "{t}");
    }
    // Rien d'IPv6 dans les règles ni les interfaces.
    let r = sns(ETH, &[ANY]);
    assert!(r.ir.six.is_none() && !r.rapport().contains("IPv6"));
    let r = sns(&format!("{ETH}CONFIG NETWORK IPV6 STATE ON\n"), &[ANY]);
    assert!(r.ir.six.is_none() && point(&r, "verify", "IPv6 est activé"));
}
#[test]
fn negations_stormshield() {
    let r = sns(&format!("{ETH}{ADRESSE}"), &["srctarget=!h6 dsttarget=any", "srctarget=!h4 dsttarget=any", "srctarget=!mixte dsttarget=any"]);
    attendus(&r, &["1", "2", "3"], &["1", "2", "3"]);
    assert!(quatre(&r, "1").src == ["any"] && !quatre(&r, "1").src_neg);
    let n = a("2001:db8:3::1");
    assert_eq!((vise(&r, seize(&r, "1")).0, vise(&r, seize(&r, "2")).0, vise(&r, seize(&r, "3")).0), (vec![(0, n - 1), (n + 1, MAX6)], TOUT.into(), vec![(0, n - 1), (n + 1, MAX6)]));
    assert!(quatre(&r, "3").src == ["mixte"] && quatre(&r, "3").src_neg);
}
#[test]
fn interfaces_stormshield() {
    let t = format!("{ETH}IPv6Address=2001:db8:1::1\nIPv6Mask=64\nIPv6Address1=2001:db8:11::1\nIPv6Mask1=ffff:ffff:ffff::\nIPv6Address2=fe80::1\nIPv6Mask2=64\n[ethernet2]\nName=dmz1\nState=1\nProtected=1\nCONFIG NETWORK INTERFACE IPV6 ADDRESS ADD ifname=ethernet0 address=SLAAC\nCONFIG NETWORK INTERFACE IPV6 ADDRESS ADD ifname=dmz1 address=2001:db8:5::1 mask=64\nCONFIG NETWORK INTERFACE IPV6 ROUTERADV CONFIG ifname=in state=on sendprefix=1\n");
    let r = sns(&t, &["srctarget=Network_in dsttarget=any", "srctarget=Network_internals dsttarget=any", "srctarget=any dsttarget=Firewall_out", "srctarget=any dsttarget=Firewall_out action=block", "srctarget=any dsttarget=Firewall_dmz1", "srctarget=any dsttarget=Firewall_in,Firewall_out"]);
    let i = |n: &str| six(&r).ifaces.get(n).unwrap();
    assert_eq!(i("in").adresses, [(a("2001:db8:1::1"), 64), (a("2001:db8:11::1"), 48)]);
    assert!(i("in").notes.iter().any(|n| n.contains("fe80::1")) && i("in").notes.iter().any(|n| n.contains("RA")));
    assert!(i("out").adresses.is_empty() && i("out").auto.as_deref() == Some("SLAAC"));
    let s = |n: &str| vise(&r, seize(&r, n)).0;
    assert_eq!((s("1"), s("2")), (vec![reseau6(a("2001:db8:1::"), 64), reseau6(a("2001:db8:11::"), 48)], vec![reseau6(a("2001:db8:1::"), 64), reseau6(a("2001:db8:5::"), 64), reseau6(a("2001:db8:11::"), 48)]));
    // Adresse reçue : rien n'est ouvert, et le blocage perdu est annoncé.
    assert!(seize(&r, "3").base.vide && !dit(&seize(&r, "3").base.flags, "ACCÈS ÉLARGI"));
    assert!(seize(&r, "4").base.vide && manuel(&seize(&r, "4").base.flags) && !quatre(&r, "4").vide);
    // Une interface qui n'a qu'une adresse IPv6 : la règle n'existe qu'en IPv6.
    assert!(!r.ir.rules.iter().any(|x| x.id == "5") && vise(&r, seize(&r, "5")).1 == [(a("2001:db8:5::1"), a("2001:db8:5::1"))]);
    assert_eq!(vise(&r, seize(&r, "6")).1, [(a("2001:db8:1::1"), a("2001:db8:1::1")), (a("2001:db8:11::1"), a("2001:db8:11::1"))]);
    assert!(six(&r).addr.get("Firewall_dmz1").unwrap().fw);
}
#[test]
fn routes_stormshield() {
    let t = format!("{ETH}{ADRESSE}CONFIG NETWORK ROUTE IPV6 ADD remote=n6 interface=ethernet1 gateway=gw6\nCONFIG NETWORK ROUTE IPV6 ADD remote=n6 gateway=gw6 state=0\nCONFIG NETWORK ROUTE IPV6 ADD remote=mixte gateway=gw6\nCONFIG NETWORK ROUTE IPV6 ADD remote=n6 gateway=h4\nCONFIG NETWORK DEFAULTROUTE SET name=h6 type=ipv6\nCONFIG NETWORK DEFAULTROUTE SET name=gw6 type=ipv6\nCONFIG NETWORK DEFAULTROUTE SET name=h4\n");
    let r = sns(&t, &[]);
    let l: Vec<String> = six(&r).routes.iter().map(|r| format!("{}/{} {} {} {}", texte6(r.net), r.len, r.gw.map_or("-".into(), texte6), r.ifc, r.on)).collect();
    assert_eq!(l, ["2001:db8:9::/48 2001:db8:f::1 in true", "2001:db8:9::/48 2001:db8:f::1  false", "::/0 2001:db8:f::1  true"]);
    assert_eq!(r.ir.issues.iter().filter(|p| p.msg.contains("non résolue en IPv6")).count(), 2);
    // La route par défaut IPv4 n'a pas bougé, et rien de ce qui est lu n'est dit ignoré.
    assert!(r.ir.routes.len() == 1 && r.ir.routes[0].len == 0 && r.ir.skipped.is_empty(), "{:?}", r.ir.skipped);
}
#[test]
fn icmpv6_stormshield() {
    let t = format!("{ETH}{ADRESSE}CONFIG OBJECT PROTOCOL NEW name=monicmp6 protonumber=58\n");
    let r = sns(&t, &["srctarget=any dsttarget=any ipproto=icmpv6 icmptype=128", "srctarget=any dsttarget=any ipproto=ipv6-icmp", "srctarget=any dsttarget=any ipproto=icmp", "srctarget=h6 dsttarget=any ipproto=icmp action=block", "srctarget=any dsttarget=any ipproto=monicmp6"]);
    attendus(&r, &["3"], &["1", "2", "5"]);
    let v = |n: &str| services(&r, seize(&r, n)).unwrap();
    assert_eq!((v("1"), v("2"), v("5")), (vec![Atom::new(ICMP6, 128, 128)], vec![Atom::new(ICMP6, 0, 255)], vec![Atom::new(ICMP6, 0, 255)]));
    // Un blocage « icmp » entre adresses IPv6 n'est pas perdu sans alerte.
    assert!(r.risques().any(|p| p.msg.contains("bloquent « icmp »") && p.msg.ends_with(" : 4.")));
    assert!(!r.ir.svc.values().any(|s| s.atoms.iter().flatten().any(|x| x.p == ICMP6)));
}
/// Éteinte dans la source, éteinte dans les deux familles.
#[test]
fn regle_eteinte_et_nat() {
    let t = format!("{ETH}{ADRESSE}");
    let eteinte = format!("{t}{OBJ}CONFIG FILTER RULE INSERT index=1 type=filter state=off action=pass srctarget=h46 dsttarget=any\nCONFIG FILTER RULE INSERT index=1 type=nat state=on action=nat srctarget=mixte dsttarget=any dstif=out natsrctarget=Firewall_out\nCONFIG FILTER RULE INSERT index=1 type=nat state=on action=nat srctarget=seul6 dsttarget=any dstif=out natsrctarget=Firewall_out\n");
    let r = convertir(&eteinte, false, &Options::default());
    assert!(!quatre(&r, "1").on && !seize(&r, "1").base.on);
    // Le NAT ne vaut que pour IPv4.
    assert_eq!(r.ir.nats.iter().filter(|n| !n.keep).count(), 1);
    assert!(point(&r, "manual", "NAT limité à IPv6"));
}
/// Le fichier produit vers un Stormshield se relit : les deux moitiés d'IPv6 ne deviennent pas « any ».
#[test]
fn moities_d_ipv6_relues() {
    let t = format!("{ETH}{ADRESSE}CONFIG OBJECT NETWORK NEW name=bas ipv6=:: prefixlenv6=1\nCONFIG OBJECT NETWORK NEW name=haut ipv6=8000:: prefixlenv6=1\nCONFIG OBJECT GROUP NEW name=Tout_IPv6\nCONFIG OBJECT GROUP ADDTO group=Tout_IPv6 node=bas\nCONFIG OBJECT GROUP ADDTO group=Tout_IPv6 node=haut\n");
    let r = sns(&t, &["srctarget=h6 dsttarget=Tout_IPv6", "srctarget=Tout_IPv6 dsttarget=any action=block", "srctarget=any dsttarget=Tout_IPv6 action=block", ANY]);
    attendus(&r, &["4"], &["1", "2", "3", "4"]);
    assert_eq!(vise(&r, seize(&r, "2")).0, TOUT);
}
/// Les exemples n'ont pas d'IPv6 : aucune couche, aucun mot de plus.
#[test]
fn exemples_sans_ipv6() {
    for (t, f) in [(exemples::FORTIGATE, true), (exemples::STORMSHIELD, false)] {
        let r = convertir(t, f, &Options { ifaces: exemples::ifaces(f), ..Default::default() });
        assert!(r.ir.six.is_none() && !r.rapport().contains("(IPv6)"));
    }
}
/// Le contrôle rapproche les règles par leur rang dans la conf : le nombre lu et les identifiants doivent le suivre.
#[test]
fn nombre_de_regles_lues_stormshield() {
    let sep = "CONFIG FILTER RULE ADDSEP index=1 type=filter color=\"c0c0c0\" comment=\"zone\"\n";
    let nat = "CONFIG FILTER RULE INSERT index=1 type=nat state=on action=nat srctarget=h4 dsttarget=any dstif=out natsrctarget=Firewall_out\n";
    let l = [
        reg("srctarget=h4 dsttarget=any"), sep.into(), reg("srctarget=h6 dsttarget=n6"), nat.into(), reg("srctarget=h46 dsttarget=any").replace("state=on", "state=off"),
        sep.into(), reg("srctarget=h4 dsttarget=h6"), reg(ANY), reg("srctarget=mixte dsttarget=any action=block"),
    ];
    for etat in [String::new(), ADRESSE.into(), format!("{ADRESSE}CONFIG NETWORK IPV6 STATE OFF\n")] {
        let t = format!("{ETH}{etat}{OBJ}{}", l.concat());
        let r = convertir(&t, false, &Options::default());
        let lu = r.lu.six.as_ref().unwrap();
        // Compté dans le texte : lignes de règle, sans le NAT ni les séparateurs.
        let dans_le_texte = t.lines().filter(|l| l.starts_with("CONFIG FILTER RULE INSERT") && !l.contains("type=nat")).count();
        assert_eq!((lu.lues, six(&r).lues, dans_le_texte), (6, 6, 6));
        let rangs = |l: Vec<&Regle>| l.iter().map(|x| (x.id.clone(), x.on)).collect::<Vec<_>>();
        let attendu = |l: &[&str]| l.iter().map(|x| (x.to_string(), *x != "3")).collect::<Vec<_>>();
        assert_eq!(rangs(r.lu.rules.iter().collect()), attendu(&["1", "3", "5", "6"]));
        assert_eq!(rangs(lu.rules.iter().map(|x| &x.base).collect()), attendu(&["2", "3", "5", "6"]));
    }
}
#[test]
fn audit_objet_utile_en_ipv6() {
    let r = fgt(&[pol(1, "set srcaddr6 \"gg6\"\nset dstaddr6 \"dns6\"")]);
    let m = r.audit.iter().filter(|c| c.genre == "Inutilisés").map(|c| c.msg.as_str()).collect::<String>();
    for n in ["gg6", "g6", "srv6", "lan6", "plage6", "dns6"] {
        assert!(!m.contains(n), "{n} sert : {m}");
    }
    assert!(m.contains("pays6") || m.contains("lan4"), "{m}");
}

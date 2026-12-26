//! Tunnels IPsec site à site, dans les deux sens.

use sw1tch::{completer, convertir, detecter, LigneIface, Options, Resultat};

/* ---------- conversion ---------- */

/// Comme le fait l'interface web : adresses et côté WAN repris de la conf.
fn avec(t: &str, de_fgt: bool, noms: &[(&str, &str)]) -> Resultat {
    let l: Vec<(LigneIface, Option<bool>)> = noms.iter().map(|x| (LigneIface { src: x.0.into(), dst: x.1.into(), ip: String::new(), wan: false }, None)).collect();
    let ifaces = completer(t, de_fgt, "", &l);
    convertir(t, de_fgt, &Options { ifaces, ..Default::default() })
}
fn vers_sns(t: &str) -> Resultat {
    avec(t, true, &[("wan1", "out"), ("internal", "in")])
}
fn vers_fgt(t: &str) -> Resultat {
    avec(t, false, &[("out", "wan1"), ("in", "internal")])
}

/* ---------- confs FortiGate ---------- */

/// Bloc `edit` : les lignes de `plus` remplacent celles de `base` qui ont la même clé ; « -clé » la retire.
fn edit(nom: &str, base: &[&str], plus: &[&str]) -> String {
    let cle = |l: &str| l.trim_start_matches('-').split(' ').next().unwrap_or("").to_string();
    let mut l: Vec<&str> = base.iter().copied().filter(|b| !plus.iter().any(|p| cle(p) == cle(b))).collect();
    l.extend(plus.iter().copied().filter(|p| !p.starts_with('-')));
    format!("    edit \"{nom}\"\n{}    next\n", l.iter().map(|x| format!("        set {x}\n")).collect::<String>())
}
fn p1(nom: &str, plus: &[&str]) -> String {
    edit(nom, &["interface \"wan1\"", "ike-version 2", "peertype any", "proposal aes256-sha256", "dhgrp 14", "remote-gw 198.51.100.7", "psksecret ENC c2VjcmV0QmxvYg=="], plus)
}
fn p2(nom: &str, tunnel: &str, plus: &[&str]) -> String {
    let t = format!("phase1name \"{tunnel}\"");
    edit(nom, &[&t, "proposal aes256-sha256", "dhgrp 14", "src-subnet 10.1.0.0 255.255.255.0", "dst-subnet 10.2.0.0 255.255.255.0"], plus)
}
fn section(titre: &str, l: &[String]) -> String {
    format!("config {titre}\n{}end\n", l.concat())
}
fn base_fgt() -> String {
    section("system interface", &[
        edit("wan1", &["ip 203.0.113.2 255.255.255.0", "role wan"], &[]),
        edit("internal", &["ip 10.1.0.1 255.255.255.0", "role lan"], &[]),
    ])
}
fn fconf(ph1: &[String], ph2: &[String], reste: &str) -> String {
    format!("{}{}{}{reste}", base_fgt(), section("vpn ipsec phase1-interface", ph1), section("vpn ipsec phase2-interface", ph2))
}
/// Un tunnel « t » seul, avec ses variantes de phase 1 et de phase 2.
fn un_fgt(a: &[&str], b: &[&str]) -> Resultat {
    vers_sns(&fconf(&[p1("t", a)], &[p2("t-1", "t", b)], ""))
}
fn politique(id: i64, de: &str, vers: &str, src: &str, dst: &str, plus: &[&str]) -> String {
    let (a, b, c, d) = (format!("srcintf \"{de}\""), format!("dstintf \"{vers}\""), format!("srcaddr \"{src}\""), format!("dstaddr \"{dst}\""));
    edit(&id.to_string(), &[&a, &b, "action accept", &c, &d, "schedule \"always\"", "service \"ALL\""], plus)
}
fn adresses() -> String {
    section("firewall address", &[
        edit("dc", &["subnet 10.0.0.0 255.0.0.0"], &[]),
        edit("loin", &["subnet 172.16.0.0 255.255.0.0"], &[]),
        edit("srv", &["subnet 10.2.0.5 255.255.255.255"], &[]),
        edit("nom", &["type fqdn", "fqdn \"exemple.test\""], &[]),
    ])
}
fn regles_fgt(l: &[String], ph1: &[String], ph2: &[String]) -> Resultat {
    vers_sns(&fconf(ph1, ph2, &format!("{}{}", adresses(), section("firewall policy", l))))
}

/* ---------- confs Stormshield ---------- */

const PORTS: &str = "[ethernet0]\nName=out\nState=1\nAddress=203.0.113.2\nMask=255.255.255.0\nProtected=0\n[ethernet1]\nName=in\nState=1\nAddress=10.1.0.1\nMask=255.255.255.0\nProtected=1\n";
const OBJETS: &str = "CONFIG OBJECT HOST NEW name=gw ip=198.51.100.7 resolve=static\n\
CONFIG OBJECT NETWORK NEW name=lyon ip=10.2.0.0 mask=255.255.255.0\n\
CONFIG OBJECT NETWORK NEW name=lyon2 ip=10.2.1.0 mask=255.255.255.0\n\
CONFIG OBJECT GROUP NEW name=g_lyon\nCONFIG OBJECT GROUP ADDTO group=g_lyon node=lyon\nCONFIG OBJECT GROUP ADDTO group=g_lyon node=lyon2\n\
CONFIG OBJECT HOST NEW name=srv ip=10.2.0.5 resolve=static\n\
CONFIG OBJECT HOST NEW name=plage begin=10.3.0.10 end=10.3.0.20\n";
const PH1: &str = "CONFIG IPSEC PROFILE PHASE1 NEW name=p1 defaultdh=14 defaultprf=SHA256 lifetime=21600 enc=aes/256 auth=sha2_256\n";
const PH2: &str = "CONFIG IPSEC PROFILE PHASE2 NEW name=p2 enc=aes/256 auth=hmac_sha256 pfs=14 lifetime=3600\n";
const PEER: &str = "CONFIG IPSEC PEER NEW name=site dst=gw src=Firewall_out conf=p1 ikeversion=2 method=psk psk=MotDePasseSecret dpd_mode=high\n";
const LIGNE: &str = "CONFIG IPSEC POLICY GATEWAY ADD slot=01 state=on local=Network_in remote=lyon peer=site conf=p2\n";

fn sconf(corps: &[&str]) -> String {
    format!("{PORTS}{OBJETS}{}", corps.concat())
}
fn un_sns(corps: &[&str]) -> Resultat {
    vers_fgt(&sconf(corps))
}
/// Le tunnel type, avec un remplacement dans l'un de ses éléments.
fn var_sns(de: &str, vers: &str) -> Resultat {
    let t = [PH1, PH2, PEER, LIGNE].concat();
    assert!(t.contains(de), "« {de} » introuvable dans la conf type");
    un_sns(&[&t.replacen(de, vers, 1)])
}
fn regle_s(src: &str, via: &str, dst: &str, plus: &str) -> String {
    format!("CONFIG FILTER RULE INSERT index=1 type=filter state=on action=pass srctarget={src}{via} dsttarget={dst} dstport=any{plus}\n")
}

/* Les deux confs d'exemple. */
fn ex_fgt() -> String {
    let ifs = section("system interface", &[
        edit("wan1", &["ip 203.0.113.2 255.255.255.0", "role wan"], &[]),
        edit("internal", &["ip 10.1.0.1 255.255.255.0", "role lan"], &[]),
        edit("lyon", &["type tunnel", "interface \"wan1\""], &[]),
        edit("routee", &["type tunnel", "interface \"wan1\""], &[]),
    ]);
    let ph1 = [
        p1("lyon", &["proposal aes256-sha256 aes256gcm-prfsha384 chacha20poly1305-prfsha256", "dhgrp 20 14"]),
        p1("routee", &["-ike-version", "-dhgrp", "-peertype", "proposal aes128-sha1", "remote-gw 198.51.100.8"]),
    ];
    let ph2 = [
        p2("lyon-a", "lyon", &["proposal aes256-sha256 aes128-sha256 aes256gcm", "dhgrp 20"]),
        p2("r", "routee", &["-dhgrp", "-src-subnet", "-dst-subnet", "proposal aes128-sha1"]),
    ];
    let pol = [
        politique(1, "internal", "lyon", "all", "dc", &[]),
        politique(2, "lyon", "internal", "all", "all", &[]),
        politique(3, "internal", "routee", "all", "all", &[]),
        politique(4, "internal", "wan1", "all", "all", &["nat enable"]),
    ];
    let routes = section("router static", &[edit("1", &["gateway 203.0.113.1", "device \"wan1\""], &[]), edit("2", &["dst 10.2.0.0 255.255.255.0", "device \"lyon\""], &[])]);
    format!("{ifs}{}{}{}{}{routes}", section("vpn ipsec phase1-interface", &ph1), section("vpn ipsec phase2-interface", &ph2), adresses(), section("firewall policy", &pol))
}
fn ex_sns() -> String {
    sconf(&[
        PH1,
        "CONFIG IPSEC PROFILE PHASE1 PROPOSALS ADD name=p1 enc=aes_gcm_16/256 auth=sha2_256\n",
        "CONFIG IPSEC PROFILE PHASE2 NEW name=p2 enc=aes_gcm_16/256,aes/256 auth=hmac_sha256 pfs=14 lifetime=3600\n",
        "CONFIG IPSEC PEER NEW name=\"site de lyon tres long\" dst=gw src=Firewall_out conf=p1 ikeversion=2 method=psk psk=MotDePasseSecret dpd_mode=high\n",
        "CONFIG IPSEC POLICY GATEWAY ADD slot=01 state=on local=Network_in remote=g_lyon peer=\"site de lyon tres long\" conf=p2 keepalive=30\n",
        "CONFIG IPSEC PSK ADD identifier=x psk=0x4142434445\n",
        &regle_s("Network_in", "", "g_lyon", ""),
        &regle_s("any", " via=ipsec", "Network_in", ""),
        &regle_s("Network_in", "", "internet", ""),
        "CONFIG NETWORK DEFAULTROUTE SET type=ipv4 name=gw_fai\nCONFIG OBJECT HOST NEW name=gw_fai ip=203.0.113.1 resolve=static\n",
    ])
}

/* ---------- lecture du résultat ---------- */

fn fichier<'a>(r: &'a Resultat, id: &str) -> &'a str {
    r.fichiers.iter().find(|f| f.id == id).map_or("", |f| &f.texte)
}
fn vpn(r: &Resultat) -> &str {
    fichier(r, "vpn")
}
/// Lignes du fichier VPN qui commencent ainsi.
fn lignes<'a>(r: &'a Resultat, debut: &str) -> Vec<&'a str> {
    vpn(r).lines().filter(|l| l.trim_start().starts_with(debut)).collect()
}
/// Blocs `edit` d'une section `config`.
fn blocs<'a>(t: &'a str, titre: &str) -> Vec<&'a str> {
    let cle = format!("config {titre}\n");
    let Some(i) = t.find(&cle) else { return vec![] };
    let s = &t[i + cle.len()..];
    let s = &s[..s.find("\nend").unwrap_or(s.len())];
    s.split("\n    next").filter(|b| b.contains("edit ")).collect()
}
fn phases1(r: &Resultat) -> Vec<&str> {
    blocs(vpn(r), "vpn ipsec phase1-interface")
}
fn phases2(r: &Resultat) -> Vec<&str> {
    blocs(vpn(r), "vpn ipsec phase2-interface")
}
/// Valeurs `set <cle>` d'un bloc.
fn val<'a>(b: &'a str, cle: &str) -> &'a str {
    b.lines().find_map(|l| l.trim().strip_prefix("set ")?.strip_prefix(cle)?.strip_prefix(' ')).unwrap_or_else(|| panic!("« set {cle} » absent de :\n{b}"))
}
/// Valeur `cle=…` d'une commande Stormshield.
fn arg<'a>(l: &'a str, cle: &str) -> &'a str {
    let k = format!(" {cle}=");
    let s = &l[l.find(&k).unwrap_or_else(|| panic!("« {cle}= » absent de : {l}")) + k.len()..];
    s.split(' ').next().unwrap()
}
/// Règles Stormshield écrites pour la politique FortiGate `id`.
fn regles(r: &Resultat, id: i64) -> Vec<&str> {
    let k = format!("FGT politique {id}\"");
    let l: Vec<&str> = fichier(r, "conf").lines().filter(|l| l.starts_with("CONFIG FILTER RULE") && l.contains("type=filter") && l.contains(&k)).collect();
    assert!(!l.is_empty(), "politique {id} non écrite :\n{}", fichier(r, "conf"));
    l
}
/// Objets cités par un champ d'une règle Stormshield, traduits en adresses d'après le fichier.
fn cibles(r: &Resultat, l: &str, cle: &str) -> Vec<String> {
    arg(l, cle).split(',').map(|n| {
        let k = format!(" name={n} ");
        fichier(r, "conf").lines().find(|x| x.starts_with("CONFIG OBJECT ") && x.contains(&k)).map_or(n.to_string(), |x| {
            if x.contains(" mask=") { format!("{}/{}", arg(x, "ip"), arg(x, "mask")) } else if x.contains(" begin=") { format!("{}-{}", arg(x, "begin"), arg(x, "end")) } else { arg(x, "ip").to_string() }
        })
    }).collect()
}
/// Politiques FortiGate tirées de la règle Stormshield `id`.
fn politiques(r: &Resultat, id: i64) -> Vec<&str> {
    let k = format!("SNS regle {id}\"");
    let l: Vec<&str> = blocs(fichier(r, "conf"), "firewall policy").into_iter().filter(|b| b.contains(&k)).collect();
    assert!(!l.is_empty(), "règle {id} non écrite :\n{}", fichier(r, "conf"));
    l
}
#[track_caller]
fn contient(s: &str, l: &[&str]) {
    for x in l {
        assert!(s.contains(x), "« {x} » absent de :\n{s}");
    }
}
#[track_caller]
fn absent(s: &str, l: &[&str]) {
    for x in l {
        assert!(!s.contains(x), "« {x} » présent dans :\n{s}");
    }
}
/// Un point ou une marque de tunnel, de cette gravité, contenant tous ces morceaux.
#[track_caller]
fn signale(r: &Resultat, sev: &str, l: &[&str]) {
    let tout: Vec<(String, String)> = r.ir.issues.iter().map(|p| (p.sev.to_string(), format!("{} {}", p.lieu, p.msg)))
        .chain(r.trace.iter().flat_map(|t| t.flags.iter().map(|f| (f.sev.to_string(), format!("{} {}", t.de, f.msg))))).collect();
    assert!(tout.iter().any(|(s, m)| s == sev && l.iter().all(|x| m.contains(x))), "aucun point « {sev} » avec {l:?} :\n{tout:#?}");
}
fn traces(r: &Resultat) -> Vec<&sw1tch::modele::Trace> {
    r.trace.iter().filter(|t| t.tunnel()).collect()
}
/// Tunnel non créé : rien d'écrit pour lui, et la raison est donnée.
#[track_caller]
fn non_cree(r: &Resultat, raison: &str) {
    absent(vpn(r), &["config vpn ipsec", "IPSEC PEER NEW", "POLICY GATEWAY ADD"]);
    let t = traces(r);
    assert_eq!(t.len(), 1);
    assert!(t[0].off && t[0].vers == "Non créé", "{} / {:?}", t[0].vers, t[0].flags);
    signale(r, "manual", &["Tunnel non créé", raison]);
}
/// Tunnel écrit mais coupé, côté FortiGate (depuis Stormshield).
#[track_caller]
fn coupe_fgt(r: &Resultat) {
    assert_eq!(phases1(r).len(), 1, "tunnel non créé : {:?}", traces(r)[0].flags);
    assert!(blocs(vpn(r), "system interface").iter().any(|b| b.contains("set status down")), "tunnel non désactivé :\n{}\n{:#?}", vpn(r), traces(r)[0].flags);
    assert!(traces(r)[0].off);
}
/// Tunnel écrit mais coupé, côté Stormshield (depuis FortiGate).
#[track_caller]
fn coupe_sns(r: &Resultat) {
    let l = lignes(r, "CONFIG IPSEC POLICY GATEWAY ADD");
    assert!(!l.is_empty() && l.iter().all(|x| x.contains(" state=off ")), "tunnel non désactivé :\n{}\n{:#?}", vpn(r), traces(r)[0].flags);
    assert!(traces(r)[0].off);
}
/// Tout ce que la conversion produit : fichiers, rapport et JSON.
fn tout(r: &Resultat) -> String {
    format!("{}\n{}\n{}", r.fichiers.iter().map(|f| f.texte.as_str()).collect::<Vec<_>>().join("\n"), r.rapport(), r.json().ecrire())
}

/* ---------- valeurs écrites ---------- */

#[test]
fn valeurs_fortigate_vers_stormshield() {
    let r = vers_sns(&ex_fgt());
    let t = vpn(&r);
    contient(t, &[
        "CONFIG IPSEC PROFILE PHASE1 NEW name=P1_lyon defaultdh=20 lifetime=86400 enc=aes/256 auth=sha2_256 dh=20 prf=SHA256\n",
        "CONFIG IPSEC PROFILE PHASE1 PROPOSALS ADD name=P1_lyon enc=aes/256 auth=sha2_256 dh=14 prf=SHA256\n",
        "CONFIG IPSEC PROFILE PHASE1 PROPOSALS ADD name=P1_lyon enc=aes_gcm_16/256 auth=sha2_384 dh=20 prf=SHA384\n",
        "CONFIG IPSEC PROFILE PHASE1 PROPOSALS ADD name=P1_lyon enc=aes_gcm_16/256 auth=sha2_384 dh=14 prf=SHA384\n",
        "CONFIG IPSEC PROFILE PHASE2 NEW name=P2_lyon_1 enc=aes/256,aes/128,aes_gcm_16/256 auth=hmac_sha256 pfs=20 lifetime=43200\n",
        "CONFIG IPSEC ACTIVATE",
        "resolve=static",
    ]);
    let pair = lignes(&r, "CONFIG IPSEC PEER NEW name=lyon ")[0];
    contient(pair, &[" src=Firewall_out ", " conf=P1_lyon ", " ikeversion=2 ", " method=psk ", " dpd_mode=high ", " natt=auto"]);
    assert!(pair.ends_with(" psk="), "{pair}");
    let l = lignes(&r, "CONFIG IPSEC POLICY GATEWAY ADD");
    let l = l.iter().find(|x| x.contains(" peer=lyon ")).unwrap();
    contient(l, &["slot=9 state=on local=VPN_10_1_0_0_24 remote=VPN_10_2_0_0_24 ", " conf=P2_lyon_1 ", " keepalive=0 "]);
    signale(&r, "verify", &["VPN lyon", "chacha20poly1305"]);
}
#[test]
fn valeurs_stormshield_vers_fortigate() {
    let r = vers_fgt(&ex_sns());
    let a = phases1(&r);
    assert_eq!(a.len(), 1, "{}", vpn(&r));
    let a = a[0];
    for (k, v) in [("type", "static"), ("interface", "\"wan1\""), ("ike-version", "2"), ("remote-gw", "198.51.100.7"), ("proposal", "aes256-sha256 aes256gcm-prfsha256"), ("dhgrp", "14"),
        ("keylife", "21600"), ("dpd", "on-idle"), ("dpd-retrycount", "3"), ("dpd-retryinterval", "5"), ("authmethod", "psk"), ("nattraversal", "enable"), ("peertype", "any")] {
        assert_eq!(val(a, k), v, "{k}");
    }
    let b = phases2(&r);
    assert_eq!(b.len(), 2, "un couple par membre, sans fusionner les réseaux voisins :\n{}", vpn(&r));
    for (b, d) in b.iter().zip(["10.2.0.0", "10.2.1.0"]) {
        for (k, v) in [("proposal", "aes256gcm aes256-sha256".to_string()), ("pfs", "enable".into()), ("dhgrp", "14".into()), ("keylifeseconds", "3600".into()), ("keylife-type", "seconds".into()),
            ("auto-negotiate", "enable".into()), ("replay", "enable".into()), ("protocol", "0".into()), ("src-subnet", "10.1.0.0 255.255.255.0".into()), ("dst-subnet", format!("{d} 255.255.255.0"))] {
            assert_eq!(val(b, k), v, "{k}");
        }
    }
    // Seules les routes peuvent regrouper les deux réseaux voisins.
    assert!(phases2(&r).iter().all(|b| !b.contains("255.255.254.0")), "{}", vpn(&r));
}
#[test]
fn durees_par_defaut_de_la_source() {
    let r = un_fgt(&[], &[]);
    contient(vpn(&r), &[" lifetime=86400 ", " lifetime=43200"]);
    let r = un_sns(&[&PH1.replace(" lifetime=21600", ""), &PH2.replace(" lifetime=3600", ""), PEER, LIGNE]);
    assert_eq!(val(phases1(&r)[0], "keylife"), "21600");
    assert_eq!(val(phases2(&r)[0], "keylifeseconds"), "3600");
}
#[test]
fn durees_explicites() {
    let r = un_fgt(&["keylife 7200"], &["keylifeseconds 1800"]);
    contient(vpn(&r), &[" lifetime=7200 ", " lifetime=1800"]);
    let r = un_sns(&[&PH1.replace("21600", "7200"), &PH2.replace("3600", "1800"), PEER, LIGNE]);
    assert_eq!(val(phases1(&r)[0], "keylife"), "7200");
    assert_eq!(val(phases2(&r)[0], "keylifeseconds"), "1800");
}
#[test]
fn duree_hors_limites() {
    non_cree(&un_fgt(&["keylife 60"], &[]), "hors limites");
    non_cree(&var_sns("lifetime=3600", "lifetime=200000"), "hors limites");
}
#[test]
fn ike_v1_et_defauts_fortigate() {
    let r = un_fgt(&["-ike-version", "-dhgrp"], &["-dhgrp"]);
    let p = lignes(&r, "CONFIG IPSEC PEER NEW")[0];
    contient(p, &[" ikeversion=1 ", " mode=main"]);
    absent(p, &[" reauth="]);
    contient(vpn(&r), &["defaultdh=14 ", " pfs=14 "]);
    absent(vpn(&r), &[" prf="]);
    signale(&r, "verify", &["IKEv1"]);
    let r = var_sns("ikeversion=2", "ikeversion=1 mode=main");
    assert_eq!((val(phases1(&r)[0], "ike-version"), val(phases1(&r)[0], "mode")), ("1", "main"));
}

/* ---------- réseaux échangés ---------- */

#[test]
fn plage_d_adresses() {
    let r = un_fgt(&[], &["-dst-subnet", "dst-addr-type range", "dst-start-ip 10.3.0.10", "dst-end-ip 10.3.0.20"]);
    contient(vpn(&r), &["name=VPN_10_3_0_10-10_3_0_20 begin=10.3.0.10 end=10.3.0.20", " remote=VPN_10_3_0_10-10_3_0_20 "]);
    let r = var_sns("remote=lyon", "remote=plage");
    let b = phases2(&r)[0];
    assert_eq!((val(b, "dst-addr-type"), val(b, "dst-start-ip"), val(b, "dst-end-ip")), ("range", "10.3.0.10", "10.3.0.20"));
    let routes = blocs(vpn(&r), "router static");
    let dst: std::collections::HashSet<&str> = routes.iter().map(|x| val(x, "dst")).collect();
    let attendu = ["10.3.0.10 255.255.255.254", "10.3.0.12 255.255.255.252", "10.3.0.16 255.255.255.252", "10.3.0.20 255.255.255.255"];
    assert_eq!(dst, attendu.into_iter().collect(), "les routes couvrent exactement la plage");
}
#[test]
fn hote_seul() {
    let r = un_fgt(&[], &["dst-subnet 10.2.0.5 255.255.255.255"]);
    contient(vpn(&r), &["CONFIG OBJECT HOST NEW name=VPN_10_2_0_5 ip=10.2.0.5 resolve=static", " remote=VPN_10_2_0_5 "]);
    let r = var_sns("remote=lyon", "remote=srv");
    assert_eq!(val(phases2(&r)[0], "dst-subnet"), "10.2.0.5 255.255.255.255");
}
#[test]
fn protocole() {
    for (n, m) in [("6", "tcp"), ("17", "udp"), ("1", "icmp"), ("47", "gre")] {
        let r = un_fgt(&[], &[&format!("protocol {n}")]);
        contient(lignes(&r, "CONFIG IPSEC POLICY GATEWAY ADD")[0], &[&format!(" proto={m} ")]);
        let r = var_sns("conf=p2", &format!("conf=p2 proto={m}"));
        assert_eq!(val(phases2(&r)[0], "protocol"), n);
    }
    non_cree(&un_fgt(&[], &["protocol 89"]), "protocole 89");
    non_cree(&var_sns("conf=p2", "conf=p2 proto=zzz"), "protocole");
}
#[test]
fn groupe_fortigate_nomme_en_selecteur() {
    let g = format!("{}{}", section("firewall address", &[edit("a", &["subnet 10.2.0.0 255.255.255.0"], &[]), edit("b", &["subnet 10.2.1.0 255.255.255.0"], &[])]), section("firewall addrgrp", &[edit("g", &["member \"a\" \"b\""], &[])]));
    let r = vers_sns(&fconf(&[p1("t", &[])], &[p2("t-1", "t", &["-dst-subnet", "dst-addr-type name", "dst-name \"g\""])], &g));
    let l = lignes(&r, "CONFIG IPSEC POLICY GATEWAY ADD");
    assert_eq!(l.len(), 2, "{}", vpn(&r));
    assert_eq!((arg(l[0], "remote"), arg(l[1], "remote")), ("VPN_10_2_0_0_24", "VPN_10_2_1_0_24"));
}
#[test]
fn reseaux_illisibles() {
    non_cree(&var_sns("remote=lyon", "remote=inconnu"), "réseaux illisibles");
    non_cree(&un_fgt(&[], &["dst-addr-type name", "dst-name \"inconnu\""]), "réseaux illisibles");
}
#[test]
fn tout_reseau_desactive() {
    coupe_sns(&un_fgt(&[], &["dst-subnet 0.0.0.0 0.0.0.0"]));
    coupe_sns(&un_fgt(&[], &["-src-subnet", "-dst-subnet"]));
    for (de, vers) in [("remote=lyon", "remote=any"), ("local=Network_in", "local=any")] {
        let r = var_sns(de, vers);
        coupe_fgt(&r);
        assert!(blocs(vpn(&r), "router static").iter().all(|b| !b.contains("set dst 0.0.0.0 0.0.0.0")), "{}", vpn(&r));
    }
}

/* ---------- clés ---------- */

#[test]
fn aucune_cle_dans_les_resultats() {
    let secrets = ["c2VjcmV0QmxvYg", "MotDePasseSecret", "4142434445", "CleEnClair", "AutreSecret", "PostQuantique"];
    let f = fconf(
        &[p1("a", &[]), p1("b", &["psksecret CleEnClair", "remote-gw 198.51.100.8", "psksecret-remote AutreSecret", "ppk-secret PostQuantique", "ppk require"]), p1("c", &["psksecret ENC c2VjcmV0QmxvYg==", "type dynamic"])],
        &[p2("a-1", "a", &[]), p2("b-1", "b", &["dst-subnet 10.9.0.0 255.255.255.0"]), p2("c-1", "c", &[])],
        "",
    );
    let s = [
        ex_sns(),
        "CONFIG IPSEC PEER UPDATE name=\"site de lyon tres long\" psk=AutreSecret ppk_secret=PostQuantique\nCONFIG IPSEC PSK UPDATE identifier=x psk=CleEnClair\nCONFIG IPSEC PPK ADD id=1 ppk_secret=PostQuantique\nCONFIG IPSEC PEER UPDATE name=absent psk=CleEnClair\n".to_string(),
    ].concat();
    for (r, src) in [(vers_sns(&f), "FortiGate"), (vers_fgt(&s), "Stormshield"), (vers_sns(&ex_fgt()), "FortiGate")] {
        let t = tout(&r);
        for x in secrets {
            assert!(!t.contains(x), "{src} : « {x} » recopié :\n{}", t.lines().filter(|l| l.contains(x)).collect::<Vec<_>>().join("\n"));
        }
        absent(&t, &["psksecret ENC", "PSK ADD", "0x4142"]);
    }
}
#[test]
fn emplacement_de_cle_en_fin_de_ligne() {
    let r = un_fgt(&["comments \"un commentaire\"", "localid \"moi\""], &[]);
    let p = lignes(&r, "CONFIG IPSEC PEER NEW")[0];
    assert!(p.ends_with(" psk="), "{p}");
    signale(&r, "manual", &["Clés des tunnels", "t"]);
    let r = var_sns("dpd_mode=high", "dpd_mode=high comment=\"un commentaire\" identifier=moi");
    let b: Vec<&str> = phases1(&r)[0].lines().collect();
    assert_eq!(b.last().unwrap().trim_start(), "set psksecret ", "{b:#?}");
    signale(&r, "manual", &["Clés des tunnels", "site"]);
}

/* ---------- propositions ---------- */

#[test]
fn rectangle_phase2_vers_stormshield() {
    let r = un_fgt(&[], &["proposal aes256-sha256 aes128-sha1"]);
    let l = lignes(&r, "CONFIG IPSEC PROFILE PHASE2 NEW")[0];
    assert_eq!((arg(l, "enc"), arg(l, "auth")), ("aes/256", "hmac_sha256"), "aucune combinaison ajoutée");
    signale(&r, "verify", &["Phase 2", "aes128-sha1"]);
    let r = un_fgt(&[], &["proposal aes256-sha256 aes128-sha256 aes256-sha512 aes128-sha512"]);
    let l = lignes(&r, "CONFIG IPSEC PROFILE PHASE2 NEW")[0];
    assert_eq!((arg(l, "enc"), arg(l, "auth")), ("aes/256,aes/128", "hmac_sha256,hmac_sha512"));
}
#[test]
fn rectangle_phase1_vers_fortigate() {
    let r = un_sns(&[
        &PH1.replace(" enc=aes/256", " dh=14 enc=aes/256"),
        "CONFIG IPSEC PROFILE PHASE1 PROPOSALS ADD name=p1 enc=aes/128 auth=sha2_512 prf=SHA512 dh=19\n",
        PH2, PEER, LIGNE,
    ]);
    let a = phases1(&r)[0];
    assert_eq!((val(a, "proposal"), val(a, "dhgrp")), ("aes256-sha256", "14"), "aucune combinaison ajoutée");
    signale(&r, "verify", &["Phase 1", "aes128-sha512"]);
}
#[test]
fn phase2_stormshield_en_produit_complet() {
    let r = var_sns("enc=aes/256 auth=hmac_sha256", "enc=aes/256,aes/128 auth=hmac_sha256,hmac_sha512");
    let mut l: Vec<&str> = val(phases2(&r)[0], "proposal").split(' ').collect();
    l.sort();
    assert_eq!(l, ["aes128-sha256", "aes128-sha512", "aes256-sha256", "aes256-sha512"]);
}
#[test]
fn chacha_retire_et_signale() {
    let r = un_fgt(&["proposal chacha20poly1305-prfsha256 aes256-sha256"], &["proposal chacha20poly1305 aes256-sha256"]);
    absent(vpn(&r), &["chacha"]);
    assert_eq!(arg(lignes(&r, "CONFIG IPSEC PROFILE PHASE2 NEW")[0], "enc"), "aes/256");
    signale(&r, "verify", &["Phase 1", "chacha20poly1305"]);
    signale(&r, "verify", &["Phase 2", "chacha20poly1305"]);
}
#[test]
fn aucune_proposition_possible() {
    non_cree(&un_fgt(&["proposal chacha20poly1305-prfsha256 aria256-sha256"], &[]), "équivalent");
    non_cree(&un_fgt(&[], &["proposal chacha20poly1305 null-sha256"]), "équivalent");
    non_cree(&var_sns("enc=aes/256 auth=hmac_sha256", "enc=aes_ctr/256 auth=hmac_sha256"), "équivalent");
    non_cree(&var_sns("enc=aes/256 auth=sha2_256", "enc=camellia/256 auth=sha2_256"), "équivalent");
    non_cree(&un_fgt(&["dhgrp 31"], &[]), "équivalent");
}
#[test]
fn casse_desactive() {
    for (a, b) in [(&["proposal des-sha256"][..], &[][..]), (&["proposal aes256-md5"], &[]), (&["dhgrp 1"], &[]), (&[], &["proposal des-sha1"]), (&[], &["proposal aes128-md5"])] {
        let r = un_fgt(a, b);
        coupe_sns(&r);
        signale(&r, "manual", &["cassé"]);
    }
    for (de, vers) in [("enc=aes/256 auth=sha2_256", "enc=des/64 auth=sha2_256"), ("enc=aes/256 auth=sha2_256", "enc=aes/256 auth=md5 prf=md5"), ("defaultdh=14", "defaultdh=1"), ("enc=aes/256 auth=hmac_sha256", "enc=aes/256 auth=md5")] {
        let r = var_sns(de, vers);
        coupe_fgt(&r);
        signale(&r, "manual", &["cassé"]);
    }
}
#[test]
fn casse_ecarte_si_autre_choix() {
    let r = un_fgt(&["proposal des-md5 aes256-sha256"], &["proposal des-md5 aes256-sha256"]);
    absent(vpn(&r), &["des/64", "md5"]);
    assert!(!traces(&r)[0].off, "{:?}", traces(&r)[0].flags);
    let r = un_fgt(&["dhgrp 1 14"], &[]);
    absent(vpn(&r), &["dh=1 ", "defaultdh=1 "]);
    contient(vpn(&r), &["defaultdh=14 "]);
}
#[test]
fn ancien_signale_mais_repris() {
    for a in [&["proposal 3des-sha256"][..], &["proposal aes256-sha1"], &["dhgrp 2"], &["dhgrp 5"]] {
        let r = un_fgt(a, &[]);
        signale(&r, "verify", &["Phase 1", "ancien"]);
        assert!(lignes(&r, "CONFIG IPSEC POLICY GATEWAY ADD")[0].contains(" state=on "), "{a:?}");
    }
    for b in [&["proposal 3des-sha256"][..], &["proposal aes256-sha1"], &["dhgrp 2"], &["dhgrp 5"]] {
        let r = un_fgt(&[], b);
        signale(&r, "verify", &["Phase 2", "ancien"]);
    }
    let r = var_sns("enc=aes/256 auth=sha2_256", "enc=3des auth=sha1 prf=SHA1");
    assert_eq!(val(phases1(&r)[0], "proposal"), "3des-sha1");
    signale(&r, "verify", &["Phase 1", "ancien"]);
}
#[test]
fn pfs_desactive_ou_inconnu() {
    let r = un_fgt(&[], &["pfs disable"]);
    let l = lignes(&r, "CONFIG IPSEC PROFILE PHASE2 NEW")[0];
    absent(l, &["pfs="]);
    signale(&r, "verify", &["pas de PFS"]);
    let r = var_sns(" pfs=14", "");
    assert_eq!(val(phases2(&r)[0], "pfs"), "disable");
    absent(phases2(&r)[0], &["set dhgrp"]);
    signale(&r, "verify", &["pas de PFS"]);
    non_cree(&un_fgt(&[], &["dhgrp 1"]), "PFS");
    non_cree(&var_sns("pfs=14", "pfs=abc"), "PFS");
    non_cree(&var_sns("pfs=14", "pfs=3"), "PFS");
}
#[test]
fn un_seul_groupe_pfs_cote_stormshield() {
    let r = un_fgt(&[], &["dhgrp 19 14"]);
    assert_eq!(arg(lignes(&r, "CONFIG IPSEC PROFILE PHASE2 NEW")[0], "pfs"), "19");
    signale(&r, "verify", &["un seul groupe PFS"]);
}
#[test]
fn propositions_absentes() {
    non_cree(&un_fgt(&["-proposal"], &[]), "propositions absentes");
    non_cree(&un_fgt(&[], &["-proposal"]), "propositions absentes");
    non_cree(&var_sns(" enc=aes/256 auth=sha2_256", ""), "proposition");
    non_cree(&var_sns(" enc=aes/256 auth=hmac_sha256", ""), "proposition");
}
#[test]
fn phase2_absente() {
    non_cree(&vers_sns(&fconf(&[p1("t", &[])], &[], "")), "phase 2");
    non_cree(&un_sns(&[PH1, PH2, PEER]), "phase 2");
}

/* ---------- cas hors d'un tunnel simple ---------- */

#[test]
fn mode_agressif_avec_cle() {
    let r = un_fgt(&["ike-version 1", "mode aggressive"], &[]);
    coupe_sns(&r);
    contient(lignes(&r, "CONFIG IPSEC PEER NEW")[0], &[" mode=aggressive"]);
    signale(&r, "manual", &["agressif"]);
    let r = var_sns("ikeversion=2", "ikeversion=1 mode=aggressive");
    coupe_fgt(&r);
    assert_eq!(val(phases1(&r)[0], "mode"), "aggressive");
    signale(&r, "manual", &["agressif"]);
}
#[test]
fn correspondant_dynamique() {
    non_cree(&un_fgt(&["type dynamic", "-remote-gw"], &[]), "adresse");
    non_cree(&var_sns("dst=gw ", "dst=any "), "adresse");
}
#[test]
fn correspondant_par_nom() {
    non_cree(&un_fgt(&["type ddns", "-remote-gw", "remotegw-ddns \"vpn.exemple.test\""], &[]), "vpn.exemple.test");
    let r = un_sns(&["CONFIG OBJECT FQDN NEW name=vpn.exemple.test\n", PH1, PH2, &PEER.replace("dst=gw ", "dst=vpn.exemple.test "), LIGNE]);
    let a = phases1(&r)[0];
    assert_eq!((val(a, "type"), val(a, "remotegw-ddns")), ("ddns", "\"vpn.exemple.test\""));
}
#[test]
fn certificat() {
    let r = un_fgt(&["authmethod signature", "certificate \"MonCert\"", "-psksecret"], &[]);
    coupe_sns(&r);
    let p = lignes(&r, "CONFIG IPSEC PEER NEW")[0];
    contient(p, &[" method=pki"]);
    absent(p, &["psk="]);
    signale(&r, "manual", &["certificat"]);
    let r = var_sns("method=psk psk=MotDePasseSecret", "method=pki cert=MonCert");
    coupe_fgt(&r);
    assert_eq!(val(phases1(&r)[0], "authmethod"), "signature");
    absent(vpn(&r), &["psksecret"]);
    signale(&r, "manual", &["certificat"]);
}
#[test]
fn xauth_et_acces_distant() {
    non_cree(&un_fgt(&["xauthtype auto"], &[]), "XAuth");
    non_cree(&un_fgt(&["mode-cfg enable"], &[]), "mode-cfg");
    non_cree(&un_fgt(&["eap enable"], &[]), "EAP");
    for m in ["xauth_pki", "pki_eap_gtc", "eap_gtc"] {
        non_cree(&var_sns("method=psk", &format!("method={m}")), m);
    }
}
#[test]
fn ipv6() {
    non_cree(&un_fgt(&["ip-version 6"], &[]), "IPv6");
    non_cree(&un_fgt(&[], &["src-addr-type subnet6", "dst-addr-type subnet6"]), "réseaux illisibles");
    let o = "CONFIG OBJECT HOST NEW name=six ip=2001:db8::1 resolve=static\n";
    let r = un_sns(&[o, PH1, PH2, PEER, &LIGNE.replace("remote=lyon", "remote=six")]);
    non_cree(&r, "réseaux illisibles");
}
#[test]
fn mode_transport_et_ports() {
    non_cree(&un_fgt(&[], &["encapsulation transport-mode"]), "transport");
    non_cree(&un_fgt(&[], &["src-port 80"]), "port");
    non_cree(&un_fgt(&[], &["dst-port 443"]), "port");
}
#[test]
fn profil_ou_correspondant_inconnu() {
    non_cree(&var_sns("src=Firewall_out conf=p1", "src=Firewall_out conf=absent"), "phase 1");
    non_cree(&var_sns("conf=p2", "conf=absent"), "phase 2");
    non_cree(&var_sns("dst=gw ", "dst=absent "), "absente");
    let r = var_sns("peer=site", "peer=fantome");
    signale(&r, "manual", &["fantome", "absent"]);
    absent(vpn(&r), &["config vpn ipsec phase2-interface"]);
}
#[test]
fn interface_de_sortie_inconnue() {
    let deux = "[ethernet2]\nName=dmz1\nState=1\nAddress=192.0.2.2\nMask=255.255.255.0\nProtected=0\n";
    let r = un_sns(&[deux, PH1, PH2, &PEER.replace("src=Firewall_out", "src=any"), LIGNE]);
    non_cree(&r, "interface de sortie inconnue");
    let r = var_sns("src=Firewall_out", "src=any");
    assert_eq!(val(phases1(&r)[0], "interface"), "\"wan1\"", "seule interface WAN");
    non_cree(&un_fgt(&["-interface"], &[]), "interface de sortie inconnue");
}

/* ---------- plusieurs tunnels, politiques VPN, commandes ---------- */

#[test]
fn deux_tunnels_memes_reseaux_vers_stormshield() {
    let r = vers_sns(&fconf(&[p1("a", &[]), p1("b", &["remote-gw 198.51.100.8"])], &[p2("a-1", "a", &[]), p2("b-1", "b", &[])], ""));
    let l = lignes(&r, "CONFIG IPSEC POLICY GATEWAY ADD");
    assert_eq!(l.iter().map(|x| arg(x, "state")).collect::<Vec<_>>(), ["on", "off"], "{}", vpn(&r));
    signale(&r, "manual", &["VPN b", "Mêmes réseaux"]);
}
#[test]
fn deux_tunnels_memes_reseaux_vers_fortigate() {
    let r = un_sns(&["CONFIG OBJECT HOST NEW name=gw2 ip=198.51.100.8 resolve=static\n", PH1, PH2, PEER, LIGNE, &PEER.replace("name=site", "name=secours").replace("dst=gw ", "dst=gw2 "), &LIGNE.replace("peer=site", "peer=secours")]);
    // Seule la première ligne sert sur la source : deux routes égales sur la cible répartiraient le trafic.
    signale(&r, "manual", &["secours"]);
}
#[test]
fn plusieurs_politiques_vpn() {
    let r = un_sns(&[PH1, PH2, PEER, LIGNE, &LIGNE.replace("slot=01", "slot=02").replace("remote=lyon", "remote=lyon2"), &LIGNE.replace("slot=01", "slot=1").replace("remote=lyon", "remote=srv")]);
    contient(vpn(&r), &["set dst-subnet 10.2.0.0 255.255.255.0", "set dst-subnet 10.2.0.5 255.255.255.255"]);
    absent(vpn(&r), &["10.2.1.0"]);
    signale(&r, "manual", &["Plusieurs politiques VPN"]);
}
#[test]
fn lignes_sans_correspondant_et_desactivees() {
    let r = un_sns(&[PH1, PH2, PEER, LIGNE, &LIGNE.replace("peer=site", "peer=none").replace("remote=lyon", "remote=srv"), &LIGNE.replace("state=on", "state=off").replace("remote=lyon", "remote=lyon2")]);
    assert_eq!(phases2(&r).len(), 1, "{}", vpn(&r));
    absent(vpn(&r), &["10.2.1.0", "10.2.0.5"]);
    signale(&r, "manual", &["peer=none"]);
    signale(&r, "info", &["désactivée", "non écrite"]);
    let r = var_sns("state=on", "state=off");
    assert!(phases2(&r).is_empty());
    assert!(blocs(vpn(&r), "system interface").iter().any(|b| b.contains("set status down")), "{}", vpn(&r));
    assert!(blocs(vpn(&r), "router static").is_empty());
}
#[test]
fn commandes_de_modification() {
    let r = un_sns(&[PH1, PH2, PEER, LIGNE, "CONFIG IPSEC PEER UPDATE name=site dpd_mode=passive\nCONFIG IPSEC PROFILE PHASE1 UPDATE name=p1 lifetime=7200\n"]);
    assert_eq!((val(phases1(&r)[0], "dpd"), val(phases1(&r)[0], "keylife")), ("disable", "7200"));
    let r = un_sns(&[PH1, PH2, PEER, LIGNE, "CONFIG IPSEC POLICY GATEWAY UPDATE slot=01 position=1 state=off\n"]);
    coupe_fgt(&r);
    signale(&r, "manual", &["POLICY GATEWAY UPDATE"]);
    let r = un_sns(&[PH1, PH2, PEER, LIGNE, "CONFIG IPSEC PROFILE PHASE1 UPDATE name=absent lifetime=10\n"]);
    coupe_fgt(&r);
}

/* ---------- noms ---------- */

fn noms_phase1(r: &Resultat) -> Vec<String> {
    phases1(r).iter().map(|b| b.lines().find_map(|l| l.trim().strip_prefix("edit ")).unwrap().trim_matches('"').to_string()).collect()
}
/// Deux à deux distincts, 15 caractères au plus, sans nom de port physique ni caractère spécial.
#[track_caller]
fn noms_valides(l: &[String]) {
    let mut vus = std::collections::HashSet::new();
    for n in l {
        assert!(!n.is_empty() && n.chars().count() <= 15, "longueur : {n:?}");
        assert!(!n.chars().any(|c| c.is_whitespace() || "\"'\\<>()#".contains(c)), "caractères : {n:?}");
        assert!(!["wan1", "port1", "internal", "dmz", "mgmt", "x1"].contains(&n.to_lowercase().as_str()), "nom réservé : {n:?}");
        assert!(vus.insert(n.to_lowercase()), "doublon : {l:?}");
    }
}
fn tunnels_nommes(noms: &[&str]) -> Resultat {
    let mut c = vec![PH1.to_string(), PH2.to_string()];
    for (k, n) in noms.iter().enumerate() {
        c.push(format!("CONFIG OBJECT NETWORK NEW name=r{k} ip=10.{}.0.0 mask=255.255.255.0\n", 50 + k));
        c.push(PEER.replace("name=site", &format!("name=\"{n}\"")));
        c.push(LIGNE.replace("peer=site", &format!("peer=\"{n}\"")).replace("remote=lyon", &format!("remote=r{k}")));
    }
    un_sns(&[&c.concat()])
}
#[test]
fn noms_de_tunnel_vers_fortigate() {
    let r = tunnels_nommes(&["agence de Marseille nord", "agence de Marseille sud", "wan1", "port1", "internal", "Été (secours)"]);
    let l = noms_phase1(&r);
    assert_eq!(l.len(), 6, "{}\n{:#?}", vpn(&r), r.ir.issues);
    noms_valides(&l);
    let p2: Vec<String> = phases2(&r).iter().map(|b| val(b, "phase1name").trim_matches('"').to_string()).collect();
    assert_eq!(p2, l, "chaque phase 2 désigne sa phase 1");
    let mut e: Vec<&str> = phases2(&r).iter().map(|b| b.lines().find_map(|x| x.trim().strip_prefix("edit ")).unwrap()).collect();
    assert!(e.iter().all(|x| x.len() <= 37), "{e:?}");
    e.sort();
    e.dedup();
    assert_eq!(e.len(), 6);
    let d: Vec<&str> = blocs(vpn(&r), "router static").iter().filter(|b| !b.contains("blackhole")).map(|b| val(b, "device")).collect();
    assert!(d.iter().all(|x| l.iter().any(|n| x.trim_matches('"') == n)), "{d:?}");
}
#[test]
fn tunnel_au_nom_d_une_interface_existante() {
    let r = tunnels_nommes(&["out"]);
    let l = noms_phase1(&r);
    noms_valides(&l);
    assert_eq!(l.len(), 1);
    assert_ne!(l[0], "out");
}
#[test]
fn noms_de_phase1_trop_longs_ou_reserves_vers_stormshield() {
    let r = vers_sns(&fconf(&[p1("out", &[]), p1("a b.c", &["remote-gw 198.51.100.8"])], &[p2("o", "out", &[]), p2("a", "a b.c", &["dst-subnet 10.9.0.0 255.255.255.0"])], ""));
    let l = lignes(&r, "CONFIG IPSEC PEER NEW");
    assert_eq!(l.len(), 2, "{}", vpn(&r));
    for x in l {
        let n = arg(x, "name");
        assert!(n.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c)), "{n}");
        assert!(lignes(&r, "CONFIG IPSEC POLICY GATEWAY ADD").iter().any(|y| arg(y, "peer") == n));
    }
}
fn guillemets_pairs(l: &str) -> bool {
    let mut n = 0;
    let mut echappe = false;
    for c in l.chars() {
        if c == '"' && !echappe {
            n += 1;
        }
        echappe = c == '\\' && !echappe;
    }
    n % 2 == 0
}
#[test]
fn injection_vers_stormshield() {
    let r = vers_sns(&fconf(
        &[p1("t", &["comments \"a \\\" psk=x\nCONFIG SYSTEM HALT\"", "localid \"m\\\"\nCONFIG SYSTEM REBOOT\"", "peertype one", "peerid \"x\\\" method=pki\""])],
        &[p2("p2 \\\"\nCONFIG SYSTEM HALT", "t", &[])],
        "",
    ));
    for l in vpn(&r).lines().filter(|l| !l.is_empty()) {
        assert!(l.starts_with("CONFIG OBJECT ") || l.starts_with("CONFIG IPSEC "), "ligne injectée : {l}\n{}", vpn(&r));
        assert!(guillemets_pairs(l), "guillemets : {l}");
    }
}
#[test]
fn injection_vers_fortigate() {
    let n = "x\\\" ; end #";
    let r = un_sns(&[
        PH1, PH2,
        &PEER.replace("name=site", "name=\"a'b # end\"").replace("dpd_mode=high", &format!("comment=\"{n}\" identifier=\"{n}\" peeridentifier=\"a\\\\\"")),
        &LIGNE.replace("peer=site", "peer=\"a'b # end\"").replace("conf=p2", &format!("conf=p2 comment=\"{n}\" rulename=\"q'\\\" end\"")),
    ]);
    for l in vpn(&r).lines().filter(|l| !l.is_empty()) {
        let ok = l.starts_with("config ") || l == "end" || l.starts_with("    edit ") || l == "    next" || l.starts_with("        set ");
        assert!(ok && guillemets_pairs(l), "ligne mal formée : {l}\n{}", vpn(&r));
    }
    noms_valides(&noms_phase1(&r));
}

/* ---------- routes ---------- */

#[test]
fn routes_et_trou_noir() {
    let r = vers_fgt(&ex_sns());
    let routes = blocs(vpn(&r), "router static");
    assert_eq!(routes.len(), 2, "{}", vpn(&r));
    let nom = &noms_phase1(&r)[0];
    // Deux réseaux voisins : une route exacte en /23.
    {
        let d = "10.2.0.0 255.255.254.0";
        let l: Vec<&&str> = routes.iter().filter(|b| val(b, "dst") == d).collect();
        assert!(l.iter().any(|b| b.contains(&format!("set device \"{nom}\""))), "{d} : route vers le tunnel");
        assert!(l.iter().any(|b| b.contains("set blackhole enable") && val(b, "distance") == "254"), "{d} : trou noir");
    }
    let r = un_sns(&["CONFIG OBJECT HOST NEW name=gw2 ip=198.51.100.8 resolve=static\n", PH1, PH2, PEER, LIGNE, &PEER.replace("name=site", "name=b").replace("dst=gw ", "dst=gw2 "), &LIGNE.replace("peer=site", "peer=b")]);
    assert_eq!(blocs(vpn(&r), "router static").iter().filter(|b| b.contains("blackhole")).count(), 1, "un seul trou noir par réseau");
}
#[test]
fn routes_fortigate_par_un_tunnel() {
    let routes = section("router static", &[edit("1", &["dst 10.2.0.0 255.255.255.0", "device \"t\""], &[]), edit("2", &["dst 10.77.0.0 255.255.0.0", "device \"t\""], &[])]);
    let r = vers_sns(&fconf(&[p1("t", &[])], &[p2("t-1", "t", &[])], &routes));
    absent(fichier(&r, "routes"), &["10_2_0_0", "10_77_0_0", "interface=\"t\""]);
    signale(&r, "manual", &["Route 10.77.0.0/16", "phase 2"]);
    assert!(!r.ir.issues.iter().any(|p| p.lieu.contains("Route 10.2.0.0")), "route couverte par la phase 2");
}

/* ---------- règles à travers un tunnel : FortiGate vers Stormshield ---------- */

fn avec_regles(l: &[String]) -> Resultat {
    // La route vers le réseau distant, comme sur un pare-feu réel.
    let route = section("router static", &[edit("1", &["dst 10.2.0.0 255.255.255.0", "device \"t\""], &[])]);
    vers_sns(&fconf(&[p1("t", &[])], &[p2("t-1", "t", &[])], &format!("{}{}{route}", adresses(), section("firewall policy", l))))
}
#[test]
fn regle_sortante_limitee_aux_reseaux_du_tunnel() {
    let r = avec_regles(&[politique(1, "internal", "t", "all", "dc", &[])]);
    let l = regles(&r, 1);
    assert_eq!(l.len(), 1);
    contient(l[0], &["state=on", "dstif=any "]);
    absent(l[0], &["via=ipsec"]);
    assert_eq!(cibles(&r, l[0], "dsttarget"), ["10.2.0.0/255.255.255.0"]);
}
#[test]
fn regle_entrante_via_ipsec() {
    let r = avec_regles(&[politique(1, "t", "internal", "all", "all", &[])]);
    let l = regles(&r, 1);
    contient(l[0], &["state=on", " via=ipsec ", "srcif=any "]);
    assert_eq!(cibles(&r, l[0], "srctarget"), ["10.2.0.0/255.255.255.0"]);
}
#[test]
fn tout_vers_tout_n_ouvre_pas_les_autres_sorties() {
    let r = avec_regles(&[politique(1, "internal", "t", "all", "all", &[])]);
    let l = regles(&r, 1);
    assert_eq!(cibles(&r, l[0], "dsttarget"), ["10.2.0.0/255.255.255.0"], "{}", l[0]);
    // Tunnel et interface réelle dans la même politique : chacun sa ligne.
    let r = regles_fgt(&[edit("1", &["srcintf \"internal\"", "dstintf \"t\" \"wan1\"", "action accept", "srcaddr \"all\"", "dstaddr \"all\"", "schedule \"always\"", "service \"ALL\""], &[])], &[p1("t", &[])], &[p2("t-1", "t", &[])]);
    for l in regles(&r, 1) {
        if l.contains("dstif=any ") {
            assert_eq!(cibles(&r, l, "dsttarget"), ["10.2.0.0/255.255.255.0"], "{l}");
        } else {
            contient(l, &["dstif=out "]);
        }
    }
}
#[test]
fn nat_dans_le_tunnel_non_repris() {
    let r = avec_regles(&[politique(1, "internal", "t", "all", "dc", &["nat enable"])]);
    assert!(regles(&r, 1).iter().all(|l| l.contains("state=on")));
    absent(fichier(&r, "conf"), &["type=nat"]);
    assert!(r.trace.iter().any(|t| t.de == "1" && t.off && t.flags.iter().any(|f| f.msg.contains("NAT"))));
}
#[test]
fn negation_vers_un_tunnel() {
    let r = avec_regles(&[politique(1, "internal", "t", "all", "srv", &["dstaddr-negate enable"])]);
    let l = regles(&r, 1)[0];
    let c = cibles(&r, l, "dsttarget");
    absent(l, &["dsttarget=!"]);
    assert!(c.iter().all(|x| x.starts_with("10.2.0.")) && !c.iter().any(|x| x == "10.2.0.5"), "{c:?}\n{l}");
}
#[test]
fn fqdn_internet_ou_hors_reseaux() {
    for (dst, cible) in [("nom", "TUN_10_2_0_0_24 "), ("loin", "A_COMPLETER ")] {
        let r = avec_regles(&[politique(1, "internal", "t", "all", dst, &[])]);
        assert!(regles(&r, 1).iter().all(|l| l.contains("state=on") && l.contains(&format!("dsttarget={cible}"))), "{dst} : {:?}", regles(&r, 1));
        assert!(r.trace.iter().any(|t| t.de == "1" && t.off));
    }
}
#[test]
fn regle_vers_tunnel_route_tout_vers_tout() {
    let r = vers_sns(&ex_fgt());
    assert!(regles(&r, 3).iter().all(|l| l.contains("state=on") && l.contains("dsttarget=A_COMPLETER ")), "{:?}", regles(&r, 3));
    assert!(regles(&r, 4).iter().all(|l| l.contains("state=on") && l.contains("dstif=out ")));
}
/// Règle active, mais ce qu'elle vise est bloqué par la règle 1 ou provisoire.
#[track_caller]
fn bloque_devant(r: &Resultat, id: i64) {
    let l = regles(r, id);
    assert!(!l.is_empty() && l.iter().all(|l| l.contains("state=on")), "{l:?}");
    let bloc = bloc_ajoute(r).unwrap_or_default();
    for l in l {
        let c = cibles(r, l, "dsttarget");
        assert!(l.contains("dsttarget=A_COMPLETER ") || l.contains(" via=ipsec") || (bloc.contains("10.2.0.0/") && c.iter().all(|x| x.starts_with("10.2.0."))), "{l}\n{bloc}");
    }
}
#[test]
fn regle_vers_un_tunnel_non_cree_bloquee() {
    // Le tunnel n'existe pas sur la cible : la règle reste active, mais rien ne part en clair.
    let r = regles_fgt(&[politique(1, "internal", "t", "all", "dc", &[])], &[p1("t", &["proposal chacha20poly1305-prfsha256"])], &[p2("t-1", "t", &[])]);
    bloque_devant(&r, 1);
    let r = regles_fgt(&[politique(1, "internal", "t", "all", "dc", &[])], &[p1("t", &["type dynamic", "-remote-gw"])], &[p2("t-1", "t", &[])]);
    bloque_devant(&r, 1);
}

/* ---------- règles à travers un tunnel : Stormshield vers FortiGate ---------- */

fn avec_regles_s(l: &[String]) -> Resultat {
    un_sns(&[PH1, PH2, PEER, LIGNE, &l.concat()])
}
#[test]
fn interface_de_tunnel_deduite() {
    let r = avec_regles_s(&[regle_s("Network_in", "", "lyon", "")]);
    let p = politiques(&r, 1)[0];
    assert_eq!((val(p, "srcintf"), val(p, "dstintf")), ("\"internal\"", "\"site\""));
    absent(p, &["set status disable"]);
}
#[test]
fn via_ipsec_vers_fortigate() {
    let r = avec_regles_s(&[regle_s("any", " via=ipsec", "Network_in", "")]);
    let p = politiques(&r, 1)[0];
    assert_eq!((val(p, "srcintf"), val(p, "dstintf")), ("\"site\"", "\"internal\""));
    absent(p, &["set status disable"]);
}
#[test]
fn via_ipsec_sans_tunnel_reste_a_la_main() {
    let r = un_sns(&[&regle_s("any", " via=ipsec", "Network_in", "")]);
    assert!(politiques(&r, 1).iter().all(|p| !p.contains("set status disable") && p.contains("dstaddr \"A_COMPLETER\"")));
    signale(&r, "manual", &["via"]);
}
#[test]
fn regle_vers_un_tunnel_refuse() {
    let r = un_sns(&[PH1, PH2, &PEER.replace("dst=gw ", "dst=any "), LIGNE, &regle_s("any", " via=ipsec", "Network_in", ""), &regle_s("Network_in", "", "lyon", "")]);
    for id in [1, 2] {
        assert!(politiques(&r, id).iter().all(|p| !p.contains("set status disable") && (p.contains("dstaddr \"A_COMPLETER\"") || (id == 2 && p.contains("dstaddr \"lyon\"")))), "règle {id} : {:?}", politiques(&r, id));
    }
}

/* ---------- aller-retour ---------- */

/// Valeurs d'un tunnel qui doivent survivre, sans les noms.
fn empreinte(r: &Resultat) -> Vec<String> {
    r.ir.tunnels.iter().map(|t| {
        let props: std::collections::BTreeSet<String> = t.props.iter().map(|p| format!("{}/{}/{}/{}", p.enc, p.auth, p.prf, p.dh)).collect();
        let mut liens = std::collections::BTreeSet::new();
        for l in t.liens.iter().filter(|l| l.on) {
            let p: std::collections::BTreeSet<String> = l.props.iter().map(|x| format!("{}-{}", x.0, x.1)).collect();
            for x in &l.local {
                for y in &l.distant {
                    liens.insert(format!("{x:?} {y:?} proto={} {p:?} pfs={:?} vie={} rejeu={} permanent={}", l.proto, l.pfs, l.vie, l.antirejeu, l.permanent));
                }
            }
        }
        format!("gw={:?} ike={} agressif={} dpd={:?} natt={} reauth={} id={}/{} vie={} {props:?} {liens:?}", t.passerelle, t.ike, t.agressif, t.dpd, t.natt_force, t.reauth, t.id_local, t.id_distant, t.vie)
    }).collect()
}
fn sorties(r: &Resultat) -> String {
    ["vpn", "conf", "routes"].iter().map(|i| format!("{}\n", fichier(r, i))).collect()
}
#[test]
fn aller_retour_depuis_fortigate() {
    let a = un_fgt(
        &["proposal aes256-sha256 aes256gcm-prfsha384", "dhgrp 19 14", "keylife 7200", "nattraversal forced", "reauth enable", "localid \"ici\"", "peertype one", "peerid \"labas\"", "dpd-retryinterval 120"],
        &["proposal aes256-sha256 aes128-sha256 aes128gcm", "dhgrp 19", "keylifeseconds 1800", "replay disable", "auto-negotiate enable", "protocol 6"],
    );
    let b = vers_fgt(&format!("{PORTS}{}", sorties(&a)));
    assert_eq!(empreinte(&b), empreinte(&a), "{}\n{}", sorties(&a), sorties(&b));
    assert!(!traces(&b)[0].off, "{:?}", traces(&b)[0].flags);
}
#[test]
fn aller_retour_depuis_stormshield() {
    let a = un_sns(&[
        PH1, "CONFIG IPSEC PROFILE PHASE1 PROPOSALS ADD name=p1 enc=aes_gcm_16/128 auth=sha2_384 prf=SHA384\n",
        &PH2.replace("enc=aes/256", "enc=aes/256,aes_gcm_16/128").replace("pfs=14", "pfs=19"),
        &PEER.replace("dpd_mode=high", "dpd_mode=high natt=force reauth=0 identifier=ici peeridentifier=labas"),
        &LIGNE.replace("remote=lyon", "remote=g_lyon").replace("conf=p2", "conf=p2 proto=udp keepalive=30"),
    ]);
    let b = vers_sns(&format!("{}{}", base_fgt(), sorties(&a)));
    assert_eq!(empreinte(&b), empreinte(&a), "{}\n{}", sorties(&a), sorties(&b));
    assert!(!traces(&b)[0].off, "{:?}", traces(&b)[0].flags);
}

#[test]
fn aller_retour_dpd() {
    for (m, a) in [("passive", "Passif"), ("low", "Lent"), ("high", "Rapide")] {
        let x = var_sns("dpd_mode=high", &format!("dpd_mode={m}"));
        let y = vers_sns(&format!("{}{}", base_fgt(), sorties(&x)));
        assert_eq!(format!("{:?}", y.ir.tunnels[0].dpd), a, "dpd_mode={m} après aller-retour");
    }
}

/* ---------- contre-vérification, rapport, détection ---------- */

#[test]
fn aucun_acces_elargi() {
    for r in [vers_sns(&ex_fgt()), vers_fgt(&ex_sns())] {
        let v = r.verif.as_ref().expect("contre-vérification absente");
        assert!(v.n > 0);
        assert_eq!(r.elargis(), 0, "{:#?}", v.diffs);
    }
}
#[test]
fn aucun_acces_elargi_regles_tout() {
    let r = avec_regles(&[politique(1, "internal", "t", "all", "all", &[]), politique(2, "t", "internal", "all", "all", &[]), politique(3, "internal", "t", "all", "srv", &["dstaddr-negate enable"])]);
    assert_eq!(r.elargis(), 0, "{:#?}", r.verif.as_ref().map(|v| &v.diffs));
    let r = avec_regles_s(&[regle_s("Network_in", "", "lyon", ""), regle_s("any", " via=ipsec", "any", "")]);
    assert_eq!(r.elargis(), 0, "{:#?}", r.verif.as_ref().map(|v| &v.diffs));
}
#[test]
fn trace_a_regler_et_comptes() {
    let r = vers_sns(&ex_fgt());
    assert_eq!((r.stats.tunnels, r.stats.rules), (2, 4));
    assert_eq!(r.stats.ok + r.stats.check + r.stats.manual, 4);
    let t = traces(&r);
    assert_eq!(t.iter().map(|x| x.de.as_str()).collect::<Vec<_>>(), ["VPN lyon", "VPN routee"]);
    assert_eq!(t.iter().map(|x| x.a_regler()).collect::<Vec<_>>(), [false, true]);
    assert_eq!(t[0].flux, "10.1.0.0/24 ↔ 10.2.0.0/24");
    assert_eq!(t[0].nom, "198.51.100.7");
    contient(&r.rapport(), &["\"Tunnel VPN\";\"VPN lyon\"", "\"À régler avant la mise en production\";\"VPN routee\""]);
    let r = vers_fgt(&ex_sns());
    assert_eq!((r.stats.tunnels, r.stats.rules), (1, 3));
    assert_eq!(traces(&r).len(), 1);
    assert!(!r.vide());
}
#[test]
fn conf_avec_les_seules_commandes_ipsec() {
    let t = [PH1, PH2, PEER, LIGNE].concat();
    assert_eq!(detecter(&t), Some(false));
    let r = convertir(&t, false, &Options::default());
    assert_eq!(r.stats.tunnels, 1);
    assert!(!r.vide());
    let f = section("vpn ipsec phase1-interface", &[p1("t", &[])]);
    assert_eq!(detecter(&f), Some(true));
    assert_eq!(convertir(&f, true, &Options::default()).stats.tunnels, 1);
}
#[test]
fn sans_tunnel_pas_de_fichier_vpn() {
    assert!(vers_fgt(PORTS).fichiers.iter().all(|f| f.id != "vpn"));
    assert!(vers_sns(&base_fgt()).fichiers.iter().all(|f| f.id != "vpn"));
}

/* ---------- confs abîmées ---------- */

struct Alea(u64);
impl Alea {
    fn n(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n.max(1) as u64) as usize
    }
}
const DEBRIS: [&str; 26] = ["\"", "'", "\\", "\n", " ", "=", ",", "!", "any", "0", "-1", "999999999999", "0.0.0.0", "255.255.255.255", "é€", "[", "]", "end\n", "next\n", "config ", "edit ", "set ", "peer=", "slot=", "/", "prf"];
fn abimer(t: &str, h: &mut Alea) -> String {
    let mut l: Vec<String> = t.lines().map(str::to_string).collect();
    for _ in 0..1 + h.n(6) {
        if l.is_empty() {
            break;
        }
        let i = h.n(l.len());
        let mut c: Vec<char> = l[i].chars().collect();
        match h.n(7) {
            0 => { l.remove(i); }
            1 => { let x = l[i].clone(); let j = h.n(l.len()); l.insert(j, x); }
            2 => { let j = h.n(l.len()); l.swap(i, j); }
            3 => { c.truncate(h.n(c.len() + 1)); l[i] = c.into_iter().collect(); }
            4 => {
                let j = h.n(c.len() + 1);
                c.splice(j..j, DEBRIS[h.n(DEBRIS.len())].chars());
                l[i] = c.into_iter().collect();
            }
            5 => {
                // Valeur d'un champ remplacée.
                let mut m: Vec<String> = l[i].split(' ').map(str::to_string).collect();
                let j = h.n(m.len());
                let d = DEBRIS[h.n(DEBRIS.len())];
                m[j] = m[j].split_once('=').map_or(d.to_string(), |(k, _)| format!("{k}={d}"));
                l[i] = m.join(" ");
            }
            _ => {
                if !c.is_empty() {
                    let j = h.n(c.len());
                    c.remove(j);
                    l[i] = c.into_iter().collect();
                }
            }
        }
    }
    l.join("\n")
}
fn sans_panique(t: &str, de_fgt: bool, quoi: &str) {
    let ok = std::panic::catch_unwind(|| {
        detecter(t);
        let r = if de_fgt { vers_sns(t) } else { vers_fgt(t) };
        tout(&r).len()
    });
    assert!(ok.is_ok(), "panique ({quoi}) sur :\n{t}");
}
#[test]
fn confs_tronquees() {
    for (t, de_fgt) in [(ex_fgt(), true), (ex_sns(), false)] {
        let c: Vec<char> = t.chars().collect();
        for n in (0..c.len()).step_by(11) {
            sans_panique(&c[..n].iter().collect::<String>(), de_fgt, "début");
            sans_panique(&c[n..].iter().collect::<String>(), de_fgt, "fin");
        }
    }
}
#[test]
fn confs_abimees() {
    let mut h = Alea(0x9E37_79B9_7F4A_7C15);
    for (t, de_fgt) in [(ex_fgt(), true), (ex_sns(), false)] {
        for k in 0..1500 {
            sans_panique(&abimer(&t, &mut h), de_fgt, &format!("tirage {k}"));
        }
    }
}

/* ---------- garde-fous ---------- */

const TUNNEL: &[&str] = &[PH1, PH2, PEER, LIGNE];
const DEFAUT: &str = "CONFIG OBJECT HOST NEW name=gw_fai ip=203.0.113.1 resolve=static\nCONFIG NETWORK DEFAULTROUTE SET type=ipv4 name=gw_fai\n";
fn sns_plus(l: &[&str]) -> Resultat {
    un_sns(&[TUNNEL, &[DEFAUT], l].concat())
}
fn route_t(dst: &str) -> String {
    section("router static", &[edit("1", &["gateway 203.0.113.1", "device \"wan1\""], &[]), edit("2", &[&format!("dst {dst}"), "device \"t\""], &[])])
}
/// Routes FortiGate écrites vers `dst` : (interface ou « blackhole », distance).
fn routes_vers(r: &Resultat, dst: &str) -> Vec<(String, String)> {
    blocs(vpn(r), "router static").iter().filter(|b| val(b, "dst") == dst)
        .map(|b| (if b.contains("blackhole") { "blackhole".into() } else { val(b, "device").trim_matches('"').to_string() }, val(b, "distance").to_string())).collect()
}

#[test]
fn reseau_distant_qui_englobe_le_local() {
    let r = un_sns(&[PH1, PH2, PEER, DEFAUT, "CONFIG OBJECT NETWORK NEW name=siege ip=10.0.0.0 mask=255.0.0.0\n", &LIGNE.replace("remote=lyon", "remote=siege"),
        &regle_s("Network_in", "", "internet", ""), &regle_s("any", " via=ipsec", "Network_in", ""), &regle_s("Network_in", "", "siege", "")]);
    let p = politiques(&r, 1);
    assert!(p.iter().any(|b| val(b, "srcintf") == "\"internal\"" && val(b, "dstintf") == "\"wan1\""), "{p:?}");
    let p = politiques(&r, 2);
    assert_eq!((val(p[0], "srcintf"), val(p[0], "dstintf")), ("\"site\"", "\"internal\""));
    let d = val(politiques(&r, 3)[0], "dstintf");
    assert!(d == "\"any\"" || d.contains("site"), "{d}");
    signale(&r, "verify", &["englobent", "in"]);
    // Le même tunnel, impossible à créer : sa règle ne doit pas s'ouvrir vers une autre sortie.
    let r = un_sns(&[&PH1.replace("enc=aes/256", "enc=aes_ctr/256"), PH2, PEER, DEFAUT, "CONFIG OBJECT NETWORK NEW name=siege ip=10.0.0.0 mask=255.0.0.0\n", &LIGNE.replace("remote=lyon", "remote=siege"), &regle_s("Network_in", "", "siege", "")]);
    assert!(politiques(&r, 1).iter().all(|b| !b.contains("set status disable") && b.contains("dstaddr \"siege\"")));
    assert_eq!(routes_vers(&r, "10.0.0.0 255.0.0.0"), [("blackhole".to_string(), "254".to_string())]);
}
#[test]
fn tunnel_refuse_garde_ses_trous_noirs_et_coupe_ses_regles() {
    for corps in [vec![PH1, PH2, PEER, LIGNE], vec![PH2, LIGNE]] {
        // Premier cas : chiffrement inconnu de FortiGate. Second : correspondant absent du fichier.
        let c: Vec<String> = corps.iter().map(|x| x.replace("enc=aes/256 auth=sha2_256", "enc=aes_ctr/256 auth=sha2_256")).collect();
        let mut c: Vec<&str> = c.iter().map(String::as_str).collect();
        let (a, b, d) = (regle_s("Network_in", "", "lyon", ""), regle_s("lyon", "", "Network_in", ""), regle_s("any", " via=ipsec", "Network_in", ""));
        c.extend([DEFAUT, &a, &b, &d]);
        let r = un_sns(&c);
        assert!(phases1(&r).is_empty());
        for id in 1..=3 {
            let cible = if id == 1 { "dstaddr \"lyon\"" } else { "dstaddr \"A_COMPLETER\"" };
            assert!(politiques(&r, id).iter().all(|b| !b.contains("set status disable") && b.contains(cible)), "règle {id} :\n{}", fichier(&r, "conf"));
        }
        assert_eq!(routes_vers(&r, "10.2.0.0 255.255.255.0"), [("blackhole".to_string(), "254".to_string())]);
        assert_eq!(r.elargis(), 0);
    }
}
#[test]
fn tunnel_coupe_coupe_ses_regles_stormshield() {
    let pol = [politique(1, "internal", "t", "all", "srv", &[]), politique(2, "t", "internal", "srv", "all", &[])];
    for (a, b) in [(&["proposal aes256-md5"][..], &[][..]), (&[], &["dst-subnet 0.0.0.0 0.0.0.0"])] {
        let r = regles_fgt(&pol, &[p1("t", a)], &[p2("t-1", "t", b)]);
        coupe_sns(&r);
        for id in [1, 2] {
            bloque_devant(&r, id);
            signale(&r, "manual", &["non créé ou désactivé"]);
        }
        assert_eq!(r.elargis(), 0);
    }
}
#[test]
fn tunnel_arrete_reste_arrete() {
    let c = fconf(&[p1("t", &[])], &[p2("t-1", "t", &[])], &format!("{}{}", adresses(), section("firewall policy", &[politique(1, "internal", "t", "all", "srv", &[])])));
    let c = c.replacen("config system interface\n", "config system interface\n    edit \"t\"\n        set type tunnel\n        set status down\n        set interface \"wan1\"\n    next\n", 1);
    let r = vers_sns(&c);
    let l = lignes(&r, "CONFIG IPSEC POLICY GATEWAY ADD");
    assert!(!l.is_empty() && l.iter().all(|x| x.contains(" state=off ")) && !traces(&r)[0].on, "{l:?}");
    assert!(regles(&r, 1).iter().all(|l| l.contains("state=on") && l.contains("dsttarget=A_COMPLETER ")));
    signale(&r, "info", &["arrêté"]);
}
#[test]
fn cote_local_du_tunnel_aussi_limite() {
    let ifs = base_fgt().replace("end\n", &format!("{}end\n", edit("guest", &["ip 10.9.0.1 255.255.255.0", "role lan"], &[])));
    let c = |ph2: &[String], pol: &[String]| format!("{ifs}{}{}{}{}{}", section("vpn ipsec phase1-interface", &[p1("t", &[])]), section("vpn ipsec phase2-interface", ph2), adresses(), section("firewall policy", pol), route_t("10.2.0.0 255.255.0.0"));
    let conv = |t: &str| avec(t, true, &[("wan1", "out"), ("internal", "in"), ("guest", "dmz1")]);
    let r = conv(&c(&[p2("a", "t", &[])], &[politique(1, "internal\" \"guest", "t", "all", "all", &[])]));
    for l in regles(&r, 1) {
        assert_eq!(cibles(&r, l, "srctarget"), ["10.1.0.0/255.255.255.0"], "{l}");
        assert_eq!(cibles(&r, l, "dsttarget"), ["10.2.0.0/255.255.255.0"], "{l}");
    }
    assert_eq!(r.elargis(), 0);
    // Deux phases 2 : les couples ne se mélangent pas.
    let r = conv(&c(&[p2("a", "t", &[]), p2("b", "t", &["src-subnet 10.9.0.0 255.255.255.0", "dst-subnet 10.2.1.0 255.255.255.0"])], &[politique(1, "internal\" \"guest", "t", "all", "all", &[])]));
    let mut couples: Vec<(String, String)> = regles(&r, 1).iter().map(|l| (cibles(&r, l, "srctarget").join(","), cibles(&r, l, "dsttarget").join(","))).collect();
    couples.sort();
    couples.dedup();
    assert_eq!(couples, [("10.1.0.0/255.255.255.0".to_string(), "10.2.0.0/255.255.255.0".to_string()), ("10.9.0.0/255.255.255.0".into(), "10.2.1.0/255.255.255.0".into())]);
    assert_eq!(r.elargis(), 0);
}
#[test]
fn phase2_limitee_a_un_protocole() {
    let r = regles_fgt(&[politique(1, "internal", "t", "all", "srv", &[])], &[p1("t", &[])], &[p2("a", "t", &["protocol 6"])]);
    assert!(regles(&r, 1).iter().all(|l| l.contains("state=on") && l.contains("dsttarget=A_COMPLETER ")));
    signale(&r, "manual", &["protocole tcp"]);
}
#[test]
fn nom_d_interface_piege() {
    let piege = "wan1\nCONFIG FILTER RULE INSERT index=9 type=filter state=on action=pass srctarget=any dsttarget=any";
    let r = un_fgt(&[&format!("interface \"{piege}\"")], &[]);
    for f in &r.fichiers {
        assert!(!f.texte.lines().any(|l| l.trim_start().starts_with("CONFIG FILTER RULE INSERT index=9")), "{}", f.texte);
    }
    let r = un_fgt(&["interface \"nexistepas\""], &[]);
    signale(&r, "verify", &["nexistepas", "pas définie"]);
}
#[test]
fn routes_sans_numero_impose() {
    let r = vers_fgt(&ex_sns());
    let mut n = 0;
    for f in &r.fichiers {
        for b in blocs(&f.texte, "router static") {
            assert!(b.contains("edit 0"), "{} : {b}", f.id);
            n += 1;
        }
    }
    assert!(n >= 3, "{n} routes");
}
#[test]
fn deux_tunnels_vers_le_meme_reseau_distant() {
    let r = sns_plus(&["CONFIG OBJECT NETWORK NEW name=dmz ip=10.8.0.0 mask=255.255.255.0\n", &PEER.replace("name=site", "name=site2"), &LIGNE.replace("local=Network_in", "local=dmz").replace("peer=site", "peer=site2")]);
    signale(&r, "manual", &["Mêmes réseaux distants", "policy routes"]);
    assert_eq!(traces(&r).iter().filter(|t| t.off).count(), 1);
}
#[test]
fn phase2_plus_large_que_les_routes() {
    let c = |autres: &str| fconf(&[p1("t", &[])], &[p2("a", "t", &["dst-subnet 10.0.0.0 255.0.0.0"])], &format!("{}{}{autres}", adresses(), section("firewall policy", &[politique(1, "internal", "t", "all", "dc", &[])])));
    let routes = section("router static", &[edit("1", &["gateway 203.0.113.1", "device \"wan1\""], &[]), edit("2", &["dst 10.2.0.0 255.255.0.0", "device \"t\""], &[]), edit("3", &["dst 10.4.0.0 255.255.0.0", "gateway 10.1.0.254", "device \"internal\""], &[])]);
    let r = vers_sns(&c(&routes));
    signale(&r, "verify", &["10.4.0.0/16", "autre chemin"]);
    signale(&r, "verify", &["sans route"]);
    let l = lignes(&r, "CONFIG IPSEC POLICY GATEWAY ADD");
    let hors = l.iter().rposition(|x| x.contains("peer=none")).expect("ligne d'exception");
    let vrai = l.iter().position(|x| !x.contains("peer=none")).unwrap();
    assert!(hors < vrai, "l'exception doit précéder le tunnel : {l:#?}");
    assert_eq!(r.elargis(), 0, "{:#?}", r.verif.as_ref().map(|v| &v.diffs));
}
#[test]
fn route_plus_precise_que_le_tunnel() {
    let r = sns_plus(&["CONFIG OBJECT NETWORK NEW name=demi ip=10.2.0.0 mask=255.255.255.128\nCONFIG NETWORK ROUTE ADD remote=demi gateway=gw_fai interface=out\n"]);
    for d in ["10.2.0.0 255.255.255.0", "10.2.0.0 255.255.255.128"] {
        let l = routes_vers(&r, d);
        assert!(l.contains(&("site".into(), "5".into())) && l.contains(&("blackhole".into(), "254".into())), "{d} : {l:?}");
    }
    signale(&r, "verify", &["10.2.0.0/25", "prioritaire"]);
}
#[test]
fn internet_couvre_les_sites_distants() {
    let r = sns_plus(&[&regle_s("Network_in", "", "internet", "")]);
    let p = politiques(&r, 1);
    assert!(p.iter().any(|b| val(b, "dstintf") == "\"site\""), "{p:?}");
    assert!(p.iter().any(|b| val(b, "dstintf") == "\"wan1\""), "{p:?}");
    assert_eq!(r.elargis(), 0);
}
#[test]
fn nat_et_tunnel() {
    let nat = |plus: &str| format!("CONFIG FILTER RULE INSERT index=1 type=nat state=on action=nat srctarget=Network_in dsttarget=any dstport=any natsrctarget=Firewall_out natsrcport=ephemeral_fw{plus}\n");
    let r = sns_plus(&[&regle_s("Network_in", "", "lyon", ""), &nat("")]);
    assert!(politiques(&r, 1).iter().all(|b| !b.contains("set nat enable")), "{:?}", politiques(&r, 1));
    signale(&r, "verify", &["NAT", "beforevpn=on"]);
    let r = sns_plus(&[&regle_s("Network_in", "", "any", ""), &nat("")]);
    for b in politiques(&r, 1).iter().filter(|b| val(b, "dstintf").contains("site")) {
        assert!(!b.contains("set nat enable"), "{b}");
    }
    let r = sns_plus(&[&regle_s("Network_in", "", "lyon", ""), &nat(" beforevpn=on")]);
    assert!(politiques(&r, 1).iter().any(|b| b.contains("set nat enable")));
    signale(&r, "verify", &["NAT avant chiffrement"]);
    let r = sns_plus(&["CONFIG FILTER RULE INSERT index=1 type=nat state=on action=nat srctarget=any via=ipsec dsttarget=Firewall_out dstport=https natdsttarget=srv natdstport=https\n", &regle_s("any", "", "srv", "")]);
    signale(&r, "manual", &["via ipsec"]);
    absent(&tout(&r), &["config firewall vip\n    edit"]);
}
#[test]
fn reglages_inconnus_nommes() {
    let r = un_fgt(&["passive-mode enable", "esn require", "idle-timeout enable", "reglage-invente 42"], &["initiator-ts-narrow enable", "autre-invente oui"]);
    for x in ["réponse seulement", "esn", "idle-timeout", "reglage-invente", "initiator-ts-narrow", "autre-invente"] {
        assert!(tout(&r).contains(x), "{x} non signalé : {:#?}", traces(&r)[0].flags);
    }
    signale(&un_fgt(&["peertype one"], &[]), "manual", &["identité du correspondant"]);
    let r = var_sns("dpd_mode=high", "dpd_mode=high peercert=cert_lyon ikedscp=46 invente=7");
    signale(&r, "manual", &["peercert"]);
    signale(&r, "verify", &["ikedscp", "invente"]);
    signale(&var_sns("conf=p2\n", "conf=p2 tfc=1\n"), "verify", &["tfc"]);
}
#[test]
fn tout_en_deux_moities() {
    let r = vers_sns(&fconf(&[p1("t", &[])], &[p2("a", "t", &["dst-subnet 0.0.0.0 128.0.0.0"]), p2("b", "t", &["dst-subnet 128.0.0.0 128.0.0.0"])], ""));
    coupe_sns(&r);
    signale(&r, "manual", &["couvrent toutes les adresses"]);
}
#[test]
fn noms_qui_ont_un_sens() {
    let r = vers_sns(&fconf(&[p1("none", &[])], &[p2("a", "none", &[])], ""));
    absent(vpn(&r), &["peer=none ", "PEER NEW name=none "]);
    let r = un_sns(&[PH1, PH2, &PEER.replace("name=site", "name=any"), &LIGNE.replace("peer=site", "peer=any"), &regle_s("any", " via=ipsec", "Network_in", "")]);
    assert!(politiques(&r, 1).iter().all(|b| val(b, "srcintf") != "\"any\""));
    assert_eq!(r.elargis(), 0);
}
#[test]
fn trop_de_couples() {
    let membres = |n: &str, o: i64| (0..40).map(|i| format!("CONFIG OBJECT HOST NEW name={n}{i} ip=10.{o}.{i}.1 resolve=static\nCONFIG OBJECT GROUP ADDTO group={n} node={n}{i}\n")).collect::<String>();
    let r = un_sns(&[PH1, PH2, PEER, "CONFIG OBJECT GROUP NEW name=ga\nCONFIG OBJECT GROUP NEW name=gb\n", &membres("ga", 20), &membres("gb", 30), &LIGNE.replace("local=Network_in remote=lyon", "local=ga remote=gb")]);
    assert!(phases2(&r).is_empty());
    signale(&r, "manual", &["couples de réseaux"]);
}
#[test]
fn cle_jamais_affichee_meme_mal_ecrite() {
    let r = un_sns(&[PH1, PH2, PEER, LIGNE, "CONFIG IPSEC PSK ADD psk = MOTSECRET identifier = x\nCONFIG IPSEC TRUC MOTSECRET\n"]);
    absent(&tout(&r), &["MOTSECRET", "MotDePasseSecret"]);
}
#[test]
fn postes_nomades_signales() {
    let r = sns_plus(&["CONFIG IPSEC POLICY MOBILE ADD slot=01 state=on local=Network_in peer=nomades conf=p2\n", &regle_s("any", " via=ipsec", "Network_in", "")]);
    signale(&r, "verify", &["postes nomades"]);
}
#[test]
fn route_de_secours_fortigate_non_reprise() {
    let routes = section("router static", &[edit("1", &["dst 10.2.0.0 255.255.255.0", "device \"t\""], &[]), edit("2", &["dst 10.2.0.0 255.255.255.0", "blackhole enable", "distance 254"], &[])]);
    let r = vers_sns(&fconf(&[p1("t", &[])], &[p2("a", "t", &[])], &routes));
    absent(&tout(&r), &["gateway=blackhole"]);
    signale(&r, "verify", &["10.2.0.0/24", "blackhole"]);
}
#[test]
fn identite_trop_longue_signalee() {
    let r = un_fgt(&["peertype one", &format!("peerid \"{}\"", "a".repeat(230))], &[]);
    signale(&r, "manual", &["Identité IKE"]);
    coupe_sns(&r);
}
#[test]
fn ikev1_et_gcm() {
    let r = un_sns(&[&PH1.replace("enc=aes/256", "enc=aes_gcm_16/256"), PH2, &PEER.replace("ikeversion=2", "ikeversion=1"), LIGNE]);
    absent(vpn(&r), &["aes256gcm"]);
    non_cree(&r, "phase 1");
}
#[test]
fn plage_inversee() {
    let r = sns_plus(&["CONFIG OBJECT HOST NEW name=envers begin=10.5.0.9 end=10.5.0.1\n", &regle_s("Network_in", "", "envers", "")]);
    assert!(politiques(&r, 1).iter().all(|b| !b.contains("set status disable") && b.contains("dstaddr \"all\"")));
    signale(&r, "manual", &["plage inversée"]);
    signale(&r, "manual", &["ACCÈS ÉLARGI", "destination"]);
}
#[test]
fn valeurs_supposees_annoncees() {
    let r = un_sns(&[PH1, &PH2.replace(" pfs=14", ""), &PEER.replace("ikeversion=2", "ikeversion=1"), LIGNE]);
    signale(&r, "info", &["valeurs habituelles supposées", "mode", "natt"]);
    signale(&r, "verify", &["PFS absent"]);
}

/* ---------- défauts trouvés à la relecture ---------- */

fn internet(id: i64) -> String {
    politique(id, "internal", "wan1", "all", "all", &[])
}
fn conf_r(ph1: &[String], ph2: &[String], pol: &[String], routes: &str) -> Resultat {
    vers_sns(&fconf(ph1, ph2, &format!("{}{}{routes}", adresses(), section("firewall policy", pol))))
}
fn bloc_ajoute(r: &Resultat) -> Option<String> {
    let l = fichier(r, "conf").lines().find(|l| l.starts_with("CONFIG FILTER RULE"))?;
    l.contains("Tunnel IPsec coupe").then(|| {
        contient(l, &["state=on action=block", "srctarget=any srcif=any", "dstif=any"]);
        cibles(r, l, "dsttarget").join(",")
    })
}
#[test]
fn tunnel_coupe_ses_reseaux_sont_bloques() {
    let route = route_t("10.2.0.0 255.255.255.0");
    for (a, b) in [(&["proposal chacha20poly1305-prfsha256"][..], &[][..]), (&["proposal aes256-md5"], &[]), (&[], &["dst-subnet 0.0.0.0 0.0.0.0"])] {
        let r = conf_r(&[p1("t", a)], &[p2("a", "t", b)], &[internet(1)], &route);
        assert_eq!(bloc_ajoute(&r).as_deref(), Some("10.2.0.0/255.255.255.0"), "{a:?} {b:?}\n{}", fichier(&r, "conf"));
        signale(&r, "verify", &["Règle 1 ajoutée"]);
        assert!(regles(&r, 1)[0].contains("state=on"));
        assert_eq!(r.elargis(), 0);
    }
    // Un autre tunnel, actif, porte le même réseau : ne pas le bloquer.
    let r = conf_r(&[p1("t", &[]), p1("u", &["proposal chacha20poly1305-prfsha256", "remote-gw 198.51.100.9"])], &[p2("a", "t", &[]), p2("b", "u", &[])], &[internet(1)], &route);
    assert_eq!(bloc_ajoute(&r), None);
    let r = conf_r(&[p1("t", &[])], &[p2("a", "t", &[])], &[internet(1)], &route);
    assert_eq!(bloc_ajoute(&r), None);
}
#[test]
fn blocage_garde_sans_son_tunnel() {
    let refus = politique(1, "internal", "t", "all", "srv", &["action deny"]);
    let r = conf_r(&[p1("t", &["proposal chacha20poly1305-prfsha256"])], &[p2("a", "t", &[])], &[refus, internet(2)], &route_t("10.2.0.0 255.255.255.0"));
    assert!(regles(&r, 1).iter().all(|l| l.contains("state=on action=block")), "{:?}", regles(&r, 1));
    assert_eq!(r.elargis(), 0);
    let r = un_sns(&[&PH1.replace("enc=aes/256", "enc=aes_ctr/256"), PH2, PEER, LIGNE, DEFAUT, &regle_s("Network_in", "", "srv", "").replace("action=pass", "action=block"), &regle_s("Network_in", "", "any", "")]);
    for b in politiques(&r, 1) {
        contient(b, &["set action deny"]);
        absent(b, &["set status disable", "\"site\""]);
    }
    assert_eq!(r.elargis(), 0);
}
#[test]
fn exceptions_stormshield_hors_du_tunnel() {
    let plus = "CONFIG OBJECT NETWORK NEW name=siege ip=10.0.0.0 mask=255.0.0.0\nCONFIG OBJECT NETWORK NEW name=interne ip=10.4.0.0 mask=255.255.0.0\nCONFIG OBJECT HOST NEW name=rt ip=10.1.0.254 resolve=static\nCONFIG NETWORK ROUTE ADD remote=interne gateway=rt interface=in\n";
    let exc = "CONFIG IPSEC POLICY GATEWAY ADD slot=01 state=on local=Network_in remote=interne peer=none\n";
    let large = LIGNE.replace("remote=lyon", "remote=siege");
    let (a, b) = (regle_s("Network_in", "", "interne", ""), regle_s("Network_in", "", "lyon", ""));
    let r = un_sns(&[plus, PH1, PH2, PEER, exc, &large, DEFAUT, &a, &b]);
    assert_eq!(val(politiques(&r, 1)[0], "dstintf"), "\"internal\"");
    assert_eq!(val(politiques(&r, 2)[0], "dstintf"), "\"site\"");
    assert_eq!(val(phases2(&r)[0], "dst-subnet"), "10.0.0.0 255.0.0.0", "la phase 2 reste celle de l'autre côté");
    let (net, masque) = (|s: &str| s.split('.').fold(0u32, |x, y| x * 256 + y.parse::<u32>().unwrap()), blocs(vpn(&r), "router static"));
    assert!(!masque.is_empty());
    for x in masque {
        let (i, m) = val(x, "dst").split_once(' ').unwrap();
        assert_ne!(net("10.4.0.5") & net(m), net(i), "{x}");
    }
    // Placée après le tunnel, l'exception ne servait pas.
    let r = un_sns(&[plus, PH1, PH2, PEER, &large, exc, DEFAUT, &a]);
    assert_eq!(val(politiques(&r, 1)[0], "dstintf"), "\"site\"");
    // Elle ne vise qu'une machine locale : pas d'équivalent par les routes.
    let un = format!("CONFIG OBJECT HOST NEW name=pc ip=10.1.0.9 resolve=static\n{}", exc.replace("local=Network_in", "local=pc"));
    let r = un_sns(&[plus, PH1, PH2, PEER, &un, &large, DEFAUT, &a]);
    signale(&r, "manual", &["qu'une partie des flux locaux"]);
}
#[test]
fn double_parmi_plusieurs_reseaux() {
    let c = fconf(&[p1("a", &[]), p1("b", &["remote-gw 198.51.100.8"])], &[p2("a1", "a", &[]), p2("a2", "a", &["dst-subnet 10.2.1.0 255.255.255.0"]), p2("b1", "b", &[])], "");
    let r = vers_sns(&c);
    signale(&r, "manual", &["VPN b", "Mêmes réseaux que le tunnel « a »"]);
    assert_eq!(traces(&r).iter().map(|t| t.off).collect::<Vec<_>>(), [false, true]);
}
#[test]
fn exception_sans_deborder_sur_un_autre_tunnel() {
    let routes = section("router static", &[edit("1", &["dst 10.0.0.0 255.0.0.0", "device \"a\""], &[]), edit("2", &["dst 10.4.0.0 255.255.0.0", "gateway 10.1.0.254", "device \"internal\""], &[])]);
    let r = vers_sns(&fconf(&[p1("a", &[]), p1("b", &["remote-gw 198.51.100.8"])], &[p2("a1", "a", &["dst-subnet 10.0.0.0 255.0.0.0"]), p2("b1", "b", &["dst-subnet 10.4.1.0 255.255.255.0"])], &routes));
    let l: Vec<&str> = lignes(&r, "CONFIG IPSEC POLICY GATEWAY ADD").into_iter().filter(|x| x.contains("peer=none")).collect();
    assert!(!l.is_empty());
    for x in l {
        let o = arg(x, "remote").trim_start_matches("VPN_").to_string();
        let p: Vec<u32> = o.split('_').map(|x| x.parse().unwrap()).collect();
        let (n, m) = (p[..4].iter().fold(0, |a, b| a * 256 + b), u32::MAX << (32 - p.get(4).copied().unwrap_or(32)));
        assert_ne!((10 << 24 | 4 << 16 | 1 << 8 | 7) & m, n, "{x}");
    }
}
#[test]
fn regle_internet_sans_les_reseaux_du_tunnel() {
    let pol = [politique(1, "internal", "t", "all", "srv", &["service \"HTTPS\""]), internet(2), politique(3, "internal", "wan1", "all", "dc", &[]), politique(4, "internal", "wan1", "all", "srv", &[])];
    let r = conf_r(&[p1("t", &[])], &[p2("a", "t", &[])], &pol, &route_t("10.2.0.0 255.255.255.0"));
    assert_eq!(arg(regles(&r, 2)[0], "dsttarget"), "!TUN_RESEAUX");
    contient(fichier(&r, "conf"), &["GROUP NEW name=TUN_RESEAUX", "ADDTO group=TUN_RESEAUX node=TUN_10_2_0_0_24"]);
    assert_eq!(cibles(&r, regles(&r, 3)[0], "dsttarget"), ["10.0.0.0/255.254.0.0", "10.2.1.0-10.255.255.255"]);
    contient(regles(&r, 4)[0], &["state=on", "dsttarget=A_COMPLETER "]);
    assert_eq!(r.elargis(), 0);
    let r = conf_r(&[], &[], &[internet(2)], "");
    assert_eq!(arg(regles(&r, 2)[0], "dsttarget"), "any");
}
#[test]
fn tunnel_large_refuse_sans_couper_le_reseau_local() {
    let r = un_sns(&[&PH1.replace("enc=aes/256", "enc=aes_ctr/256"), PH2, PEER, DEFAUT, "CONFIG OBJECT NETWORK NEW name=siege ip=10.0.0.0 mask=255.0.0.0\n", &LIGNE.replace("remote=lyon", "remote=siege"),
        &regle_s("Network_in", "", "any", ""), &regle_s("Network_in", "", "siege", "")]);
    assert!(politiques(&r, 1).iter().all(|b| !b.contains("set status disable")), "{:?}", politiques(&r, 1));
    assert!(politiques(&r, 2).iter().all(|b| b.contains("dstaddr \"siege\"") && !b.contains("set status disable")));
}
#[test]
fn exclusion_sans_route_lue_signalee() {
    let ph = (&[p1("t", &[])], &[p2("a", "t", &[])]);
    let r = conf_r(ph.0, ph.1, &[internet(1)], "");
    assert_eq!(arg(regles(&r, 1)[0], "dsttarget"), "!TUN_RESEAUX");
    signale(&r, "verify", &["aucune route vers ce tunnel"]);
    assert_eq!(r.elargis(), 0);
    let r = conf_r(ph.0, ph.1, &[internet(1)], &route_t("10.2.0.0 255.255.255.0"));
    assert!(!format!("{:?}", traces(&r).iter().flat_map(|t| &t.flags).map(|f| &f.msg).collect::<Vec<_>>()).contains("aucune route vers ce tunnel"));
}
#[test]
fn tunnel_qui_porte_tout_coupe_sans_fuite() {
    let dst = ["any", "internet", "nomdns", "!srv", "absent"];
    let l: String = dst.iter().map(|d| regle_s("Network_in", "", d, "")).collect();
    let fq = "CONFIG OBJECT FQDN NEW name=nomdns ip=198.51.100.20\nfqdn,nomdns,198.51.100.20,,\"\"\n";
    let tout = LIGNE.replace("remote=lyon", "remote=any");
    // Refusé (profil absent), puis créé mais arrêté (certificat imposé).
    for peer in [PEER.replace("conf=p1", "conf=px"), PEER.replace("psk=", "peercert=x psk=")] {
        let r = un_sns(&[PH1, PH2, &peer, DEFAUT, fq, &tout, &l]);
        for i in 1..=dst.len() as i64 {
            assert!(politiques(&r, i).iter().all(|b| b.contains("dstaddr \"A_COMPLETER\"")), "{} : {:?}", dst[i as usize - 1], politiques(&r, i));
        }
        assert_eq!(r.elargis(), 0);
    }
}
#[test]
fn route_plus_precise_que_le_tunnel_coupe_bloquee() {
    let route = "CONFIG OBJECT NETWORK NEW name=demi ip=10.2.0.0 mask=255.255.255.128\nCONFIG OBJECT HOST NEW name=mpls ip=10.1.0.254 resolve=static\nCONFIG NETWORK ROUTE ADD remote=demi gateway=mpls interface=in state=1\n";
    let regle = regle_s("Network_in", "", "any", "");
    for peer in [PEER.replace("conf=p1", "conf=px"), PEER.replace("psk=", "peercert=x psk=")] {
        let r = un_sns(&[PH1, PH2, &peer, DEFAUT, route, LIGNE, &regle]);
        let t = fichier(&r, "conf").split("config firewall policy").nth(1).unwrap();
        let p = t.split("    edit ").nth(1).unwrap();
        contient(p, &["action deny", "dstintf \"any\"", "TUN_COUPE_SRC_1_1", "TUN_COUPE_DST_1_1"]);
        contient(fichier(&r, "conf"), &["start-ip 10.2.0.0", "end-ip 10.2.0.255"]);
        assert!(!r.rapport().contains("distance 5") && r.elargis() == 0);
    }
    // Tunnel actif, ou aucune route concurrente : rien à ajouter.
    for l in [vec![PH1, PH2, PEER, DEFAUT, route, LIGNE, &regle], vec![PH1, PH2, &PEER.replace("conf=p1", "conf=px"), DEFAUT, LIGNE, &regle]] {
        assert!(!fichier(&un_sns(&l), "conf").contains("TUN_COUPE"));
    }
}
#[test]
fn nom_dns_et_reseaux_du_tunnel_signales() {
    let ph = (&[p1("t", &[])], &[p2("a", "t", &[])]);
    let r = regles_fgt(&[politique(1, "internal", "wan1", "all", "dc\" \"nom", &[]), politique(2, "internal", "wan1", "all", "nom", &["dstaddr-negate enable"]), politique(3, "internal", "wan1", "all", "nom", &[])], ph.0, ph.1);
    let effets: Vec<&str> = r.trace.iter().filter(|t| !t.tunnel()).map(|t| if t.a_regler() { t.effet } else { "" }).collect();
    assert_eq!(effets, ["Accès élargi", "Accès élargi", ""]);
}

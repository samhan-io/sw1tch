//! Adresses publiées (pfSense, OPNsense, Stormshield) : une VIP ne sert que les interfaces de sa redirection, un blocage
//! garde son rang, chacun arrive au bon serveur. Adresses de documentation, noms fictifs.

use sw1tch::outils::n2ip;
use sw1tch::{convertir, LigneIface, Options, Resultat};

const IFS: &str = "<interfaces><wan><enable>1</enable><if>em0</if><ipaddr>203.0.113.2</ipaddr><subnet>24</subnet><gateway>GW</gateway></wan><lan><enable>1</enable><if>em1</if><ipaddr>10.0.0.1</ipaddr><subnet>24</subnet></lan><opt1><enable>1</enable><if>em2</if><descr>DMZ</descr><ipaddr>172.16.10.1</ipaddr><subnet>24</subnet></opt1><opt2><enable>1</enable><if>em3</if><descr>WIFI</descr><ipaddr>10.0.9.1</ipaddr><subnet>24</subnet></opt2></interfaces>";
const SANS: &str = "<system><webgui><protocol>https</protocol><noantilockout/></webgui><disablenatreflection>yes</disablenatreflection></system>";

fn ligne(src: &str, dst: &str, ip: &str, wan: bool) -> LigneIface {
    LigneIface { src: src.into(), dst: dst.into(), ip: ip.into(), wan }
}
fn produit(p: &str, nat: &str, regles: &str, plus: &str) -> Resultat {
    let t = format!("<{p}>{SANS}{IFS}{plus}<nat><outbound><mode>disabled</mode></outbound>{nat}</nat><filter>{regles}</filter></{p}>");
    let l = vec![ligne("WAN", "wan1", "203.0.113.2/24", true), ligne("LAN", "internal", "10.0.0.1/24", false), ligne("DMZ", "dmz", "172.16.10.1/24", false), ligne("WIFI", "port4", "10.0.9.1/24", false)];
    convertir(&t, false, &Options { ifaces: l, ..Default::default() })
}
/// La même conf, dans les deux produits : ils ont le même moteur.
fn les_deux(nat: &str, regles: &str, f: impl Fn(&Resultat)) {
    for p in ["pfsense", "opnsense"] {
        f(&produit(p, nat, regles, ""));
    }
}
fn dnat(ifs: &str, serveur: &str) -> String {
    format!("<rule><interface>{ifs}</interface><protocol>tcp</protocol><source><any>1</any></source><destination><address>203.0.113.10</address><port>443</port></destination><target>{serveur}</target><local-port>443</local-port><descr>n</descr></rule>")
}
fn regle(act: &str, ifs: &str, dst: &str, flottante: bool) -> String {
    let d = if dst == "any" { "<any>1</any>".into() } else { format!("<address>{dst}</address><port>443</port>") };
    let f = if flottante { "<floating>yes</floating><quick>yes</quick><direction>in</direction>" } else { "" };
    let p = if dst == "any" { "" } else { "<protocol>tcp</protocol>" };
    format!("<rule>{f}<type>{act}</type><interface>{ifs}</interface>{p}<source><any>1</any></source><destination>{d}</destination><descr>{act} {dst}</descr></rule>")
}
const WEB: &str = "172.16.10.10";
const WEB2: &str = "172.16.10.11";
const PUB: &str = "203.0.113.10";

/// Stormshield : réseaux raccordés connus, objets usuels, puis les règles et le NAT.
fn sns(lignes: &[&str]) -> Resultat {
    sns_avec("", lignes, "")
}
fn sns_avec(plus: &str, lignes: &[&str], fortios: &str) -> Resultat {
    let t = format!("[ethernet0]\nname=out\nstate=1\nprotected=0\nAddress=203.0.113.2\nMask=255.255.255.0\n[ethernet1]\nname=in\nstate=1\nprotected=1\nAddress=10.0.0.1\nMask=255.255.255.0\n[ethernet2]\nname=dmz1\nstate=1\nprotected=1\nAddress=172.16.10.1\nMask=255.255.255.0\n\
        host,pub,203.0.113.10,,static,,\"\"\nhost,pub2,203.0.113.11,,static,,\"\"\nhost,web,172.16.10.10,,static,,\"\"\nhost,web2,172.16.10.11,,static,,\"\"\nhost,gw,203.0.113.1,,static,,\"\"\nnetwork,lan,10.0.0.0,255.255.255.0,24,,\"\"\n\
        service,https,tcp,443,,\"\"\nservice,alt,tcp,8443,,\"\"\ngroup,publiees,\"pub,pub2\",\"\"\n{plus}\
        #type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,schedule,antivirus,urlfiltering,natsrctarget,natsrcport,natdsttarget,natdstport,rulename,comment\n{}\nCONFIG NETWORK DEFAULTROUTE SET type=ipv4 name=gw\n", lignes.join("\n"));
    let l = vec![ligne("out", "wan1", "203.0.113.2/24", true), ligne("in", "internal", "10.0.0.1/24", false), ligne("dmz1", "dmz", "172.16.10.1/24", false)];
    convertir(&t, false, &Options { ifaces: l, fortios: fortios.into(), ..Default::default() })
}
fn f(act: &str, src: &str, sif: &str, dst: &str, svc: &str) -> String {
    format!("filter,on,{act},,{src},\"{sif}\",{dst},,,{svc},,,,,,,,,,")
}
fn n(sif: &str, dst: &str, svc: &str, serveur: &str, port: &str) -> String {
    format!("nat,on,nat,,any,\"{sif}\",{dst},,,{svc},,,,,original,,{serveur},{port},,")
}

#[derive(Debug)]
struct P {
    sif: String,
    dif: String,
    dst: String,
    passe: bool,
}
fn politiques(r: &Resultat) -> Vec<P> {
    let t = r.fichiers[0].texte.split("config firewall policy").nth(1).unwrap_or("").split("\nend").next().unwrap();
    t.split("    edit ").skip(1).map(|p| {
        let v = |k: &str| p.lines().find_map(|l| l.trim().strip_prefix(&format!("set {k} "))).unwrap_or("").replace('"', "");
        P { sif: v("srcintf"), dif: v("dstintf"), dst: v("dstaddr"), passe: v("action") == "accept" }
    }).collect()
}
/// Politiques qui visent une VIP : interface d'entrée, VIP, action.
fn vers_vip(r: &Resultat) -> Vec<(String, String, bool)> {
    politiques(r).into_iter().filter(|p| p.dst.starts_with("VIP_")).map(|p| (p.sif, p.dst, p.passe)).collect()
}
fn filtres(r: &Resultat) -> Vec<String> {
    r.fichiers[0].texte.lines().filter_map(|l| l.trim().strip_prefix("set srcintf-filter ")).map(|l| l.replace('"', "")).collect()
}
/// Aucun accès élargi, aucun écart, aucun risque : la conf peut sortir en code 0.
#[track_caller]
fn fidele(r: &Resultat) {
    let v = r.verif.as_ref().expect("pas de contre-vérification");
    assert!(v.n > 0 && v.diffs.iter().all(|d| d.attendu), "{:#?}\n{}", v.diffs, r.fichiers[0].texte);
    assert_eq!((r.elargis(), r.risques().count()), (0, 0), "{:#?}\n{}", r.ir.issues, r.fichiers[0].texte);
}

/* ---------- pfSense et OPNsense ---------- */

#[test]
fn redirection_interne_jamais_ouverte_au_wan() {
    // Redirection sur le LAN seul, règle flottante LAN et WAN vers l'adresse publique : avant, le WAN atteignait le serveur.
    les_deux(&dnat("lan", WEB), &regle("pass", "lan,wan", PUB, true), |r| {
        fidele(r);
        assert_eq!(filtres(r), ["internal"]);
        assert!(vers_vip(r).iter().all(|p| p.0 == "internal" && !p.2), "{}", r.fichiers[0].texte);
        // Du WAN, la règle garde l'adresse publique, qui n'est pas redirigée.
        assert!(politiques(r).iter().any(|p| p.sif == "internal wan1" && p.dst == PUB && p.dif == "wan1" && p.passe));
    });
}
#[test]
fn chaque_interface_a_son_serveur() {
    let nat = dnat("wan", WEB) + &dnat("lan", WEB2);
    les_deux(&nat, &(regle("pass", "wan", WEB, false) + &regle("pass", "lan", WEB2, false)), |r| {
        fidele(r);
        assert_eq!(filtres(r), ["wan1", "internal"]);
        let v = vers_vip(r);
        assert!(v.len() == 2 && v[0].0 == "wan1" && v[1].0 == "internal" && v[0].1 != v[1].1 && v.iter().all(|p| p.2), "{v:?}");
    });
}
#[test]
fn blocage_flottant_vers_une_adresse_publiee_garde() {
    let l = regle("block", "lan,wan", PUB, true) + &regle("pass", "wan", WEB, false) + &regle("pass", "lan", "any", false);
    les_deux(&dnat("wan", WEB), &l, |r| {
        fidele(r);
        let p = politiques(r);
        let bloc = p.iter().position(|p| !p.passe && p.dst == PUB && p.sif.contains("internal")).expect("blocage perdu");
        assert!(bloc < p.iter().position(|p| p.passe && p.sif == "internal" && p.dst == "all").unwrap(), "{p:#?}");
    });
}
#[test]
fn groupe_d_interfaces_et_plusieurs_ports() {
    let g = "<ifgroups><ifgroupentry><members>lan opt2</members><ifname>POSTES</ifname></ifgroupentry></ifgroups>";
    for p in ["pfsense", "opnsense"] {
        let r = produit(p, &(dnat("wan", WEB) + &dnat("lan,opt2", WEB2)), &(regle("pass", "wan", WEB, false) + &regle("pass", "POSTES", WEB2, false)), g);
        fidele(&r);
        assert_eq!(filtres(&r), ["wan1", "internal port4"]);
        assert!(vers_vip(&r).iter().any(|p| p.0 == "internal port4" && p.2), "{}", r.fichiers[0].texte);
    }
}
#[test]
fn cas_courant_sans_politique_en_double() {
    les_deux(&dnat("wan", WEB), &regle("pass", "wan", WEB, false), |r| {
        fidele(r);
        assert_eq!(filtres(r), ["wan1"]);
        let v = vers_vip(r);
        assert!(v.len() == 1 && v[0].0 == "wan1" && v[0].2, "{v:?}");
        assert!(politiques(r).iter().all(|p| p.dst != PUB));
    });
}
#[test]
fn redirection_desactivee_sans_politique() {
    let nat = dnat("opt1", WEB).replace("<interface>", "<disabled>1</disabled><associated-rule-id>pass</associated-rule-id><interface>");
    les_deux(&nat, &regle("pass", "opt1", WEB, false), |r| {
        fidele(r);
        assert!(!r.fichiers[0].texte.lines().any(|l| l.contains("set dstaddr") && l.contains(PUB)) || r.fichiers[0].texte.contains("set status disable"), "{}", r.fichiers[0].texte);
        assert_eq!(politiques(r).iter().filter(|p| p.dst == PUB).count(), 1);
    });
}

/* ---------- Stormshield ---------- */

#[test]
fn stormshield_regle_sans_interface() {
    // NAT depuis « in » seulement : du WAN, la règle ne mène pas au serveur.
    let r = sns(&[&f("pass", "any", "", "pub", "https"), &n("in", "pub", "https", "web", "")]);
    fidele(&r);
    assert_eq!(filtres(&r), ["internal"]);
    let p = politiques(&r);
    assert_eq!(p.len(), 2, "{p:#?}");
    assert!(p[0].dst.starts_with("VIP_") && p[0].sif == "internal" && p[1].dst == "pub" && p[1].sif == "any", "{p:#?}");
}
#[test]
fn stormshield_blocage_sans_interface() {
    let r = sns(&[&f("block", "any", "", "pub", "https"), &f("pass", "lan", "in", "any", "any"), &n("out", "pub", "https", "web", "")]);
    fidele(&r);
    let p = politiques(&r);
    assert!(!p[0].passe && p[0].dst.starts_with("VIP_") && p[0].sif == "wan1", "{p:#?}");
    assert!(!p[1].passe && p[1].dst == "pub" && p[1].sif == "any" && p[2].passe, "{p:#?}");
}
#[test]
fn stormshield_une_adresse_deux_serveurs() {
    let nats = [n("out", "pub", "https", "web", ""), n("in", "pub", "https", "web2", "")];
    let r = sns(&[&f("pass", "any", "", "pub", "https"), &nats[0], &nats[1]]);
    fidele(&r);
    let v = vers_vip(&r);
    assert!(v.len() == 2 && v[0].0 == "wan1" && v[1].0 == "internal" && v[0].1 != v[1].1, "{v:?}");
    // Règle qui ne vise que ces deux interfaces : rien d'autre à écrire.
    let r = sns(&[&f("pass", "any", "out,in", "pub", "https"), &nats[0], &nats[1]]);
    fidele(&r);
    assert_eq!(politiques(&r).len(), 2);
}
#[test]
fn stormshield_cas_courants_sans_double() {
    for (regle, nat) in [(f("pass", "any", "out", "pub", "https"), n("out", "pub", "https", "web", "alt")), (f("pass", "any", "", "pub", "https"), n("", "pub", "https", "web", "alt")), (f("pass", "internet", "", "pub", "https"), n("out", "pub", "https", "web", "alt"))] {
        let r = sns(&[&regle, &nat]);
        fidele(&r);
        let p = politiques(&r);
        assert!(p.len() == 1 && p[0].dst.starts_with("VIP_") && p[0].dif == "dmz", "{p:#?}");
        assert_eq!(filtres(&r).len(), usize::from(!nat.contains("\"\"")));
    }
}
#[test]
fn stormshield_groupe_et_plage() {
    // Le groupe garde sa politique ordinaire, pour l'adresse non redirigée et pour les autres interfaces.
    let r = sns(&[&f("block", "any", "", "publiees", "https"), &f("pass", "any", "", "pub", "https"), &n("out", "pub", "https", "web", "")]);
    fidele(&r);
    let p = politiques(&r);
    assert!(!p[0].passe && p[0].dst.starts_with("VIP_") && !p[1].passe && p[1].dst == "publiees" && p[1].sif == "any", "{p:#?}");
    // Plage publiée vers une plage de même taille : chacun garde son rang.
    let plages = "range,pubs,203.0.113.16,203.0.113.19,,,\"\"\nrange,webs,172.16.10.16,172.16.10.19,,,\"\"\n";
    let r = sns_avec(plages, &[&f("pass", "any", "out,dmz1", "pubs", "https"), &n("out", "pubs", "https", "webs", "")], "");
    fidele(&r);
    let p = politiques(&r);
    assert!(p[0].dst.starts_with("VIP_") && p[0].sif == "wan1" && p[1].dst == "pubs" && p[1].sif == "wan1 dmz", "{p:#?}");
}
#[test]
fn stormshield_blocage_plus_large_que_la_redirection() {
    // Tous les services bloqués, un seul redirigé : les autres restent bloqués aussi.
    let r = sns(&[&f("block", "any", "out", "pub", "any"), &f("pass", "any", "out", "any", "any"), &n("out", "pub", "https", "web", "")]);
    fidele(&r);
    let p = politiques(&r);
    assert!(!p[0].passe && p[0].dst.starts_with("VIP_") && !p[1].passe && p[1].dst == "pub", "{p:#?}");
}
#[test]
fn stormshield_blocage_large_et_port_traduit() {
    // FortiGate compare le service au port interne : « tout bloquer en 443 » manquerait la VIP 443 vers 8443.
    let l = [f("block", "any", "", "any", "https"), f("pass", "any", "", "pub", "https"), n("out", "pub", "https", "web", "alt")];
    let r = sns(&[&l[0], &l[1], &l[2]]);
    fidele(&r);
    let p = politiques(&r);
    assert!(!p[0].passe && p[0].dst.starts_with("VIP_") && p[0].sif == "wan1" && !p[1].passe && p[1].dst == "all", "{p:#?}");
}
#[test]
fn stormshield_nat_masque_ou_dispute() {
    // La première redirection prend tout : la seconde ne servait jamais.
    let r = sns(&[&f("pass", "any", "", "pub", "https"), &n("", "pub", "https", "web", ""), &n("out", "pub", "https", "web2", "")]);
    fidele(&r);
    assert_eq!(r.fichiers[0].texte.matches("set extip").count(), 1);
    assert!(r.rapport().contains("jamais atteinte"));
    // Une source d'abord, puis tout le monde : FortiGate ne regarde pas la source.
    let r = sns(&[&f("pass", "any", "out", "pub", "https"), &n("out", "pub", "https", "web", "").replace("nat,,any", "nat,,lan"), &n("out", "pub", "https", "web2", "")]);
    assert!(r.risques().any(|p| p.msg.contains("src-filter")), "{:#?}", r.ir.issues);
}
#[test]
fn stormshield_nat_de_sortie_place_avant() {
    // Le NAT de sortie des postes passe avant la redirection : ils ne sont pas redirigés à l'origine, FortiGate les redirigerait.
    let sortie = "nat,on,nat,,lan,in,any,out,,any,,,,,Firewall_out,ephemeral_fw,original,,,";
    let r = sns(&[&f("pass", "any", "", "pub", "https"), sortie, &n("in", "pub", "https", "web", "")]);
    assert!(r.elargis() > 0, "{:#?}", r.verif);
    let v = r.verif.unwrap();
    assert!(v.diffs.iter().any(|d| d.ex.contains("au lieu de 203.0.113.10/443")), "{:#?}", v.diffs);
}
/// `publies` serveurs en https, `partenaires` avec chacun son port, `postes` règles internes. Un NAT de sortie placé avant
/// les redirections : sur Stormshield, le LAN n'atteint pas le serveur de rang `fautif` ; sur FortiGate, si, sur tous ses ports.
fn grosse(publies: usize, partenaires: usize, postes: usize, fautif: usize) -> String {
    let mut o = String::from("[ethernet0]\nname=out\nstate=1\nprotected=0\nAddress=203.0.113.2\nMask=255.255.255.0\n[ethernet1]\nname=in\nstate=1\nprotected=1\nAddress=10.10.0.1\nMask=255.255.0.0\n[ethernet2]\nname=dmz1\nstate=1\nprotected=1\nAddress=172.16.10.1\nMask=255.255.255.0\nhost,gw,203.0.113.1,,static,,\"\"\nnetwork,lan,10.10.0.0,255.255.0.0,16,,\"\"\nservice,https,tcp,443,,\"\"\nservice,ssh,tcp,22,,\"\"\n");
    o.extend((0..publies).map(|i| format!("host,pub{i},203.0.113.{},,static,,\"\"\nhost,srv{i},172.16.10.{},,static,,\"\"\n", 10 + i, 10 + i)));
    o.extend((0..partenaires).map(|i| format!("host,par{i},198.51.100.{},,static,,\"\"\nservice,sp{i},tcp,{},,\"\"\n", 1 + i, 9000 + i)));
    o.extend((0..postes).map(|i| format!("host,pc{i},10.10.{}.{},,static,,\"\"\n", 1 + i / 200, 1 + i % 200)));
    o += "#type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,schedule,antivirus,urlfiltering,natsrctarget,natsrcport,natdsttarget,natdstport,rulename,comment\n";
    let mut l: Vec<String> = (0..publies).map(|i| f("pass", "any", "out", &format!("pub{i}"), "https")).collect();
    l.extend((0..partenaires).map(|i| f("pass", &format!("par{i}"), "out", &format!("pub{}", i % publies), &format!("sp{i}"))));
    l.extend((0..postes).map(|i| f("pass", &format!("pc{i}"), "in", &format!("srv{}", i % publies), "ssh")));
    l.push(f("pass", "lan", "in", &format!("pub{fautif}"), "any"));
    l.push("nat,on,nat,,lan,in,any,out,,any,,,,,Firewall_out,ephemeral_fw,original,,,".into());
    l.extend((0..publies).map(|i| n("", &format!("pub{i}"), "any", &format!("srv{i}"), "")));
    o + &l.join("\n") + "\nCONFIG NETWORK DEFAULTROUTE SET type=ipv4 name=gw\n"
}
#[test]
fn stormshield_meme_controle_petite_ou_grosse_conf() {
    // Avant, le contrôle s'arrêtait en silence : le même défaut donnait le code 2 en petit et le code 0 en gros.
    for (publies, partenaires, postes) in [(3, 5, 10), (20, 60, 200), (60, 200, 500), (100, 50, 1000)] {
        for fautif in [0, publies / 2, publies - 1] {
            let r = convertir(&grosse(publies, partenaires, postes, fautif), false, &Options::default());
            let attendue = format!("au lieu de 203.0.113.{}/", 10 + fautif);
            let v = r.verif.as_ref().unwrap();
            assert!(r.elargis() > 0 && v.diffs.iter().any(|e| e.elargi && e.ex.contains(&attendue)), "{publies} {fautif} : {:#?}", v.diffs);
            assert_eq!(r.risques().filter(|p| p.msg.contains("non terminé")).count(), 0);
        }
    }
}
#[test]
fn port_et_un_pour_un_sur_la_meme_adresse() {
    let bon = "limiter « VIP_web2 » aux ports que « VIP_web_tcp_443 » ne prend pas";
    let r = sns(&[&f("pass", "any", "out", "pub", "any"), &n("out", "pub", "https", "web", ""), &n("out", "pub", "any", "web2", "")]);
    let l: Vec<&str> = r.risques().map(|p| p.msg.as_str()).filter(|m| m.contains("mauvais serveur")).collect();
    assert!(l.len() == 1 && l[0].contains(bon) && !l[0].contains("src-filter") && !l[0].contains("srcintf-filter"), "{l:#?}");
}
/// Comme `grosse`, mais sans section d'interface, ou avec des sections privées de certaines adresses.
fn sans_adresses(sections: &str, lignes: &[String], table: &[&str]) -> Resultat {
    let t = format!("{sections}host,gw,203.0.113.1,,static,,\"\"\nnetwork,lan,10.10.0.0,255.255.0.0,16,,\"\"\nhost,pub,203.0.113.10,,static,,\"\"\nhost,pub2,203.0.113.11,,static,,\"\"\nhost,web,172.16.10.10,,static,,\"\"\nhost,web2,172.16.10.11,,static,,\"\"\nservice,https,tcp,443,,\"\"\n\
        #type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,schedule,antivirus,urlfiltering,natsrctarget,natsrcport,natdsttarget,natdstport,rulename,comment\n{}\nCONFIG NETWORK DEFAULTROUTE SET type=ipv4 name=gw\n", lignes.join("\n"));
    let ifaces = table.iter().map(|n| ligne(n, &format!("port_{n}"), "", false)).collect();
    convertir(&t, false, &Options { ifaces, ..Default::default() })
}
const SANS_IN: &str = "[ethernet0]\nname=out\nstate=1\nprotected=0\nAddress=203.0.113.2\nMask=255.255.255.0\n[ethernet1]\nname=in\nstate=1\nprotected=1\n[ethernet2]\nname=dmz1\nstate=1\nprotected=1\nAddress=172.16.10.1\nMask=255.255.255.0\n";
fn sortie(sif: &str, dif: &str) -> String {
    format!("nat,on,nat,,lan,{sif},any,{dif},,any,,,,,Firewall_out,ephemeral_fw,original,,,")
}
/// Trois façons de ne pas connaître le réseau interne : aucune section, une table sans adresses, `in` sans adresse.
fn trois_facons(lignes: &[String], f: impl Fn(&Resultat)) {
    f(&sans_adresses("", lignes, &[]));
    f(&sans_adresses("", lignes, &["out", "in", "dmz1"]));
    f(&sans_adresses(SANS_IN, lignes, &[]));
}
#[test]
fn stormshield_sans_adresses_acces_vu() {
    // Avant, aucun flux n'était essayé sans adresses d'interface : code 0, alors que le LAN atteignait le serveur.
    let l = [f("pass", "any", "out", "pub", "https"), f("pass", "any", "out", "pub2", "https"), f("pass", "lan", "in", "pub2", "any"), sortie("in", "out"), n("", "pub", "any", "web", ""), n("", "pub2", "any", "web2", "")];
    trois_facons(&l, |r| {
        let v = &r.verif.as_ref().unwrap().diffs;
        assert!(r.elargis() > 0 && v.iter().any(|e| e.elargi && e.ex.contains("arrive à 172.16.10.11/") && e.ex.contains("au lieu de 203.0.113.11/")), "{v:#?}");
    });
    // Aucune ligne ne cite l'interface du LAN : elle est essayée quand même.
    let l = [f("pass", "any", "out", "pub", "https"), f("pass", "lan", "", "pub", "any"), sortie("", "out"), n("", "pub", "any", "web", "")];
    let r = sans_adresses("", &l, &[]);
    assert!(r.elargis() > 0, "{:#?}", r.verif);
}
#[test]
fn stormshield_sans_adresses_conf_saine_muette() {
    let communes = [f("pass", "any", "out", "pub", "https"), f("pass", "lan", "in", "any", "any")];
    for nat in [vec![sortie("in", "out"), n("", "pub", "https", "web", "")], vec![n("out", "pub", "https", "web", ""), sortie("in", "out")], vec![sortie("", "out"), n("out", "pub", "https", "web", "")]] {
        trois_facons(&[&communes[..], &nat[..]].concat(), |r| {
            let v = r.verif.as_ref().map_or(0, |v| v.diffs.iter().filter(|d| d.elargi).count());
            assert_eq!((v, r.elargis(), r.risques().count()), (0, 0, 0), "{:#?}\n{:#?}", r.ir.issues, r.verif);
        });
    }
}
#[test]
fn stormshield_sortie_inconnue_dite() {
    // Rien ne dit si l'adresse publique est derrière « fibre » : le contrôle ne peut pas conclure, et nomme les interfaces.
    let l = [f("pass", "lan", "in", "pub", "https"), sortie("in", "fibre"), n("", "pub", "https", "web", "")];
    let r = sans_adresses("", &l, &["in", "fibre"]);
    let m: Vec<&str> = r.risques().map(|p| p.msg.as_str()).collect();
    assert!(m.len() == 1 && ["203.0.113.10", "fibre", "in", "tableau des interfaces"].iter().all(|x| m[0].contains(x)), "{m:#?}");
    // Sans redirection, rien à dire.
    let r = sans_adresses("", &l[..2], &["in", "fibre"]);
    assert_eq!(r.risques().count(), 0);
}
#[test]
fn ancienne_branche_signalee() {
    let l = [f("pass", "any", "out", "pub", "https"), n("out", "pub", "https", "web", "")];
    for (b, risque) in [("7.2", true), ("7.0", true), ("7.4", false), ("7.6", false)] {
        let r = sns_avec("", &[&l[0], &l[1]], b);
        assert_eq!(r.risques().any(|p| p.msg.contains("srcintf-filter")), risque, "{b}");
    }
    // Redirection valable partout : rien à limiter, rien à signaler.
    let r = sns_avec("", &[&l[0], &n("", "pub", "https", "web", "")], "7.2");
    assert!(filtres(&r).is_empty() && r.risques().next().is_none());
}

/* ---------- SD-WAN, postes nomades ---------- */

#[test]
fn lien_sdwan_sans_filtre_mais_signale() {
    let base = "[ethernet0]\nname=out\nstate=1\nprotected=0\naddress=203.0.113.2\nmask=255.255.255.0\n[ethernet1]\nname=in\nstate=1\nprotected=1\naddress=10.0.2.1\nmask=255.255.255.0\n[ethernet2]\nname=dmz1\nstate=1\nprotected=0\naddress=198.51.100.2\nmask=255.255.255.0\n\
        CONFIG OBJECT HOST NEW name=gw1 ip=203.0.113.1 resolve=static\nCONFIG OBJECT HOST NEW name=gw2 ip=198.51.100.1 resolve=static\nCONFIG OBJECT HOST NEW name=dns ip=192.0.2.53 resolve=static\nCONFIG OBJECT HOST NEW name=pub ip=203.0.113.10 resolve=static\nCONFIG OBJECT HOST NEW name=web ip=10.0.2.10 resolve=static\nCONFIG OBJECT HOST NEW name=web2 ip=10.0.2.11 resolve=static\n\
        CONFIG OBJECT ROUTER NEW name=multi monitor=icmp loadbalancing=srchash onfailpolicy=block tries=4 wait=2 frequency=10\nCONFIG OBJECT ROUTER GATEWAY ADD name=multi type=principalgateway host=gw1 check=dns weight=1\nCONFIG OBJECT ROUTER GATEWAY ADD name=multi type=principalgateway host=gw2 check=dns weight=1\nCONFIG NETWORK DEFAULTROUTE SET type=ipv4 name=multi\n";
    let filtre = |act: &str, sif: &str| format!("CONFIG FILTER RULE INSERT index=9 type=filter state=on action={act} srctarget=any srcif={sif} dsttarget=pub dstif=any dstport=https\n");
    let nat = |sif: &str, vers: &str| format!("CONFIG FILTER RULE INSERT index=9 type=nat state=on action=nat srctarget=any srcif={sif} dsttarget=pub dstif=any dstport=https natsrctarget=original natdsttarget={vers}\n");
    let conv = |suite: String| {
        let t = format!("{base}{suite}");
        let l = sw1tch::completer(&t, false, "", &[("out", "wan1"), ("in", "port2"), ("dmz1", "wan2")].map(|(s, d)| (LigneIface { src: s.into(), dst: d.into(), ..Default::default() }, None)));
        convertir(&t, false, &Options { ifaces: l, ..Default::default() })
    };
    let r = conv(filtre("block", "any") + &filtre("pass", "out") + &nat("out", "web"));
    assert!(r.fichiers[0].texte.contains("config system sdwan"), "{}", r.fichiers[0].texte);
    assert!(filtres(&r).is_empty() && r.fichiers[0].texte.contains("set extintf \"any\""));
    assert!(r.ir.issues.iter().any(|p| p.lieu == "SD-WAN" && p.msg.contains("VIP")));
    fidele(&r);
    let p = politiques(&r);
    assert!(p[0].sif == "SDW_wan1" && p[0].dst.starts_with("VIP_") && !p[0].passe && p[1].dst == "pub" && p[1].sif == "any" && !p[1].passe, "{p:#?}");
    // Une autre redirection de la même adresse, côté interne : sans filtre sur le lien, elles se disputent les flux.
    let r = conv(filtre("pass", "any") + &nat("out", "web") + &nat("in", "web2"));
    assert!(r.risques().any(|p| p.msg.contains("mauvais serveur")), "{:#?}", r.ir.issues);
}
#[test]
fn postes_nomades_redirection_a_eux() {
    let t = "[ethernet0]\nName=out\nAddress=203.0.113.2\nMask=255.255.255.0\nProtected=0\n[ethernet1]\nName=in\nAddress=192.0.2.1\nMask=255.255.255.0\nProtected=1\n\
        CONFIG OBJECT NETWORK NEW name=PoolTCP ip=10.98.0.0 mask=255.255.255.0\nCONFIG OBJECT NETWORK NEW name=PoolUDP ip=10.99.0.0 mask=255.255.255.0\nCONFIG OBJECT NETWORK NEW name=LAN ip=192.0.2.0 mask=255.255.255.0\nCONFIG OBJECT HOST NEW name=SRV ip=192.0.2.10\nCONFIG OBJECT HOST NEW name=DNS1 ip=192.0.2.53\nCONFIG OBJECT HOST NEW name=PUB ip=203.0.113.10\n\
        CONFIG LDAP INITIALIZE domainname=corp.example.com\nUSER CREATE uid=alice name=Alice\nUSER GROUP NEW name=Nomades member=alice\nUSER ACCESS DEFAULT UPDATE openvpn=block\nUSER ACCESS RIGHT INSERT state=on group=Nomades openvpn=pass\nUSER ACCESS ACTIVATE\n\
        CONFIG OPENVPN UPDATE state=1 pool=PoolTCP udppool=PoolUDP route=LAN primaryDns=DNS1 domainName=example.com serverPublicAddr=203.0.113.2 Inactive=600\n\
        CONFIG FILTER RULE INSERT index=9 type=filter state=on action=pass srctarget=any srcif=any via=sslvpn srcuser=Nomades srcusertype=group dsttarget=PUB dstif=any dstport=https\n\
        CONFIG FILTER RULE INSERT index=9 type=filter state=on action=pass srctarget=any srcif=out dsttarget=PUB dstif=any dstport=https\n\
        CONFIG FILTER RULE INSERT index=9 type=nat state=on action=nat srctarget=any srcif=any via=sslvpn dsttarget=PUB dstif=any dstport=https natsrctarget=original natdsttarget=SRV\n";
    let r = convertir(t, false, &Options::default());
    fidele(&r);
    assert_eq!(filtres(&r), ["VPN_NOMADES"]);
    let p = politiques(&r);
    // Internet n'atteint pas le serveur publié aux seuls postes nomades.
    assert!(p.iter().filter(|p| p.dst.starts_with("VIP_")).all(|p| p.sif == "VPN_NOMADES"), "{p:#?}");
    assert!(p.iter().any(|p| p.sif == "out" && p.dst == "PUB"), "{p:#?}");
}

/* ---------- FortiGate lu, dans l'autre sens ---------- */

#[test]
fn srcintf_filter_relu_vers_stormshield() {
    let t = |vip: &str, sif: &str| format!("config system interface\nedit wan1\nset ip 203.0.113.2 255.255.255.0\nset role wan\nnext\nedit port1\nset ip 10.0.0.1 255.255.255.0\nnext\nedit port2\nset ip 10.0.9.1 255.255.255.0\nnext\nedit dmz\nset ip 172.16.10.1 255.255.255.0\nnext\nend\n\
        config system zone\nedit POSTES\nset interface port1 port2\nnext\nend\n\
        config firewall vip\nedit v\nset extip 203.0.113.10\nset mappedip 172.16.10.10\nset extintf any\n{vip}next\nend\n\
        config firewall policy\nedit 1\nset srcintf {sif}\nset dstintf dmz\nset action accept\nset srcaddr all\nset dstaddr v\nset schedule always\nset service ALL\nnext\nend\n");
    let sif = |r: &Resultat| (r.ir.rules[0].sif.clone(), r.ir.nats.iter().filter(|n| n.to_dst.is_some()).map(|n| n.sif.clone()).collect::<Vec<_>>());
    let conv = |x: &str| convertir(x, true, &Options::default());
    // Sans filtre : « extintf » ne limite rien, toutes les interfaces de la politique restent.
    let r = conv(&t("", "any"));
    assert_eq!(sif(&r), (vec![], vec![vec![]]));
    // Politique « any », VIP limitée au WAN : règle et NAT aussi.
    let r = conv(&t("set srcintf-filter wan1\n", "any"));
    assert_eq!(sif(&r), (vec!["wan1".into()], vec![vec!["wan1".into()]]));
    assert!(r.fichiers[0].texte.contains("type=filter state=on action=pass") && !r.fichiers[0].texte.contains("srcif=any"), "{}", r.fichiers[0].texte);
    // Zone de deux ports, filtre sur un seul.
    assert_eq!(sif(&conv(&t("set srcintf-filter port1 wan1\n", "POSTES"))).0, ["port1"]);
    // Aucune interface commune : la politique ne laissait rien passer, et le rapport le dit.
    let r = conv(&t("set srcintf-filter wan1\n", "POSTES"));
    assert!(r.ir.rules[0].vide && r.ir.nats.iter().all(|n| n.to_dst.is_none()) && r.rapport().contains("srcintf-filter"), "{:#?}", r.ir.rules);
}
#[test]
fn aller_retour_stormshield() {
    let r = sns(&[&f("pass", "any", "", "pub", "https"), &n("out", "pub", "https", "web", ""), &n("in", "pub", "https", "web2", "")]);
    let ifs = "config system interface\nedit wan1\nset ip 203.0.113.2 255.255.255.0\nset role wan\nnext\nedit internal\nset ip 10.0.0.1 255.255.255.0\nnext\nedit dmz\nset ip 172.16.10.1 255.255.255.0\nnext\nend\n";
    let r = convertir(&format!("{ifs}{}", r.fichiers[0].texte), true, &Options::default());
    let l: Vec<(Vec<String>, String)> = r.ir.nats.iter().filter_map(|n| Some((n.sif.clone(), n2ip(r.ir.addr.get(n.to_dst.as_ref()?).and_then(|o| o.ip()).unwrap().0)))).collect();
    assert_eq!(l, [(vec!["wan1".to_string()], "172.16.10.10".to_string()), (vec!["internal".to_string()], "172.16.10.11".to_string())]);
    assert_eq!(r.elargis(), 0, "{:#?}", r.verif);
}

/// Un blocage sans interface de sortie, quand une interface n'a pas d'adresse connue, ne doit pas viser la route par défaut.
#[test]
fn blocage_sans_adresse_d_interface() {
    let conf = |adresse: &str, regle: &str| {
        let t = format!("[ethernet0]\nname=out\nstate=1\nprotected=0\nAddress=203.0.113.2\nMask=255.255.255.0\n[ethernet1]\nname=in\nstate=1\nprotected=1\nAddress=10.0.0.1\nMask=255.255.255.0\n[ethernet2]\nname=dmz1\nstate=1\nprotected=1\n{adresse}\
            host,web,172.16.10.10,,static,,\"\"\nhost,gw,203.0.113.1,,static,,\"\"\nservice,https,tcp,443,,\"\"\n\
            #type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,schedule,antivirus,urlfiltering,natsrctarget,natsrcport,natdsttarget,natdstport,rulename,comment\n{regle}\n{}\nCONFIG NETWORK DEFAULTROUTE SET type=ipv4 name=gw\n", f("pass", "any", "in", "any", "any"));
        convertir(&t, false, &Options::default())
    };
    let connue = "Address=172.16.10.1\nMask=255.255.255.0\n";
    for (adresse, attendu) in [("", "any"), (connue, "dmz1")] {
        let r = conf(adresse, &f("block", "any", "in", "web", "https"));
        let p = politiques(&r);
        assert!(!p[0].passe && p[0].dif == attendu, "{p:?}");
    }
    // Une autorisation garde l'interface déduite, mais le rapport le dit.
    let dit = |a: &str| conf(a, &f("pass", "any", "in", "web", "https")).trace.iter().any(|t| t.flags.iter().any(|f| f.msg.contains("déduite de la route par défaut")));
    assert!(dit("") && !dit(connue));
}

/// Liste noire sans interface d'entrée : la politique de VIP garde les interfaces de sa redirection, jamais « any ».
#[test]
fn liste_noire_vers_un_serveur_publie() {
    let r = sns_avec("host,mechant,198.51.100.66,,static,,\"\"\n", &[&f("block", "mechant", "", "pub", "https"), &f("pass", "any", "out", "pub", "https"), &n("out", "pub", "https", "web", "https")], "");
    let v = vers_vip(&r);
    assert!(v.len() == 2 && !v[0].2 && v[1].2 && v[0].0 == v[1].0 && v[0].0 == "wan1", "{v:?}");
}

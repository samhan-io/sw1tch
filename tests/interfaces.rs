//! Interfaces, VLAN, agrégats et loopbacks, dans les deux sens.

use sw1tch::{completer, convertir, detecter, LigneIface, Options, Resultat};

fn avec(t: &str, de_fgt: bool, ifaces: Vec<LigneIface>) -> Resultat {
    convertir(t, de_fgt, &Options { ifaces, ..Default::default() })
}
/// Ligne du tableau des interfaces : source, cible, adresse, côté WAN.
fn li(src: &str, dst: &str, ip: &str, wan: bool) -> LigneIface {
    LigneIface { src: src.into(), dst: dst.into(), ip: ip.into(), wan }
}
/// Correspondance de noms seule, sans adresse.
fn noms(l: &[(&str, &str)]) -> Vec<LigneIface> {
    l.iter().map(|x| li(x.0, x.1, "", false)).collect()
}

/* ---------- confs d'entrée ---------- */

/// Interface FortiGate : `corps` contient les lignes `set`, séparées par des points-virgules.
fn e(nom: &str, corps: &str) -> String {
    let c: String = corps.split(';').filter(|x| !x.trim().is_empty()).map(|x| format!("        {}\n", x.trim())).collect();
    format!("    edit \"{nom}\"\n{c}    next\n")
}
fn fconf(l: &[String]) -> String {
    format!("config system interface\n{}end\n", l.concat())
}
fn port(nom: &str) -> String {
    e(nom, "set type physical")
}
fn vlan(nom: &str, parent: &str, tag: i64, reste: &str) -> String {
    e(nom, &format!("set type vlan;set interface \"{parent}\";set vlanid {tag};{reste}"))
}
/// Section d'interface Stormshield : `corps` contient des lignes `Cle=valeur`, séparées par des points-virgules.
fn s(section: &str, corps: &str) -> String {
    let c: String = corps.split(';').filter(|x| !x.is_empty()).map(|x| format!("{x}\n")).collect();
    format!("[{section}]\n{c}")
}
fn sport(section: &str, nom: &str) -> String {
    s(section, &format!("name={nom};state=1;protected=1"))
}

/// FortiGate vers Stormshield, `port1` devenant le port `in`.
fn vers_sns(l: &[String]) -> Resultat {
    avec(&fconf(l), true, noms(&[("port1", "in")]))
}
/// Stormshield vers FortiGate, le port `in` devenant `port1`.
fn vers_fgt(l: &[String]) -> Resultat {
    avec(&l.concat(), false, noms(&[("in", "port1")]))
}

/* ---------- lecture du résultat ---------- */

fn ifs(r: &Resultat) -> &str {
    &r.fichiers.iter().find(|f| f.id == "ifs").expect("fichier des interfaces absent").texte
}
/// Bloc `edit "nom"` du script FortiGate.
#[track_caller]
fn bloc<'a>(r: &'a Resultat, nom: &str) -> &'a str {
    let debut = format!("    edit \"{nom}\"\n");
    let t = ifs(r);
    let i = t.find(&debut).unwrap_or_else(|| panic!("interface « {nom} » absente de :\n{t}"));
    let reste = &t[i..];
    &reste[..reste.find("\n    next").expect("bloc non fermé")]
}
/// Commande Stormshield `CREATE` de l'interface nommée.
#[track_caller]
fn creation<'a>(r: &'a Resultat, nom: &str) -> &'a str {
    let t = ifs(r);
    let cle = format!(" name={nom} ");
    t.lines()
        .find(|l| l.starts_with("CONFIG NETWORK INTERFACE CREATE ") && l.contains(&cle))
        .unwrap_or_else(|| panic!("interface « {nom} » non créée :\n{t}\n{:#?}", r.ir.issues))
}
/// Nom système (`vlan0`, `agg0`…) donné à une interface créée.
#[track_caller]
fn systeme<'a>(r: &'a Resultat, nom: &str) -> &'a str {
    creation(r, nom).split_once("ifname=").unwrap().1.split(' ').next().unwrap()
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
/// Un point à traiter, de cette gravité, dont le lieu ou le message contient tous ces morceaux.
#[track_caller]
fn signale(r: &Resultat, sev: &str, l: &[&str]) {
    assert!(
        r.ir.issues.iter().any(|p| p.sev == sev && l.iter().all(|x| format!("{} {}", p.lieu, p.msg).contains(x))),
        "aucun point « {sev} » avec {l:?} :\n{:#?}",
        r.ir.issues
    );
}
#[track_caller]
fn rang(t: &str, x: &str) -> usize {
    t.find(x).unwrap_or_else(|| panic!("« {x} » absent de :\n{t}"))
}

/* ---------- VLAN et agrégats ---------- */

#[test]
fn vlan_sur_port_vers_stormshield() {
    let r = vers_sns(&[port("port1"), vlan("compta", "port1", 10, "set ip 10.1.10.1 255.255.255.0")]);
    contient(creation(&r, "compta"), &["ifname=vlan0 ", "Physical=ethernet1 ", "Tag=10 ", "Address=10.1.10.1 ", "Mask=255.255.255.0 ", "State=1"]);
}
#[test]
fn vlan_sur_port_vers_fortigate() {
    let r = vers_fgt(&[sport("ethernet1", "in"), s("vlan0", "name=compta;state=1;physical=ethernet1;tag=10;address=10.1.10.1;mask=255.255.255.0")]);
    contient(bloc(&r, "compta"), &["set vdom \"root\"", "set interface \"port1\"", "set vlanid 10", "set ip 10.1.10.1 255.255.255.0"]);
    contient(ifs(&r), &["config system interface\n"]);
}
#[test]
fn vlan_sur_agregat_vers_stormshield() {
    // Le VLAN est volontairement décrit avant l'agrégat qui le porte.
    let r = avec(
        &fconf(&[vlan("compta", "lan_agg", 10, ""), port("port1"), port("port2"), e("lan_agg", "set type aggregate;set member \"port1\" \"port2\"")]),
        true,
        noms(&[("port1", "in"), ("port2", "dmz1")]),
    );
    contient(creation(&r, "lan_agg"), &["ifname=agg0 ", "Interfaces=ethernet1,ethernet2 "]);
    contient(creation(&r, "compta"), &["Physical=agg0 ", "Tag=10 "]);
    assert!(rang(ifs(&r), "name=lan_agg ") < rang(ifs(&r), "name=compta "), "{}", ifs(&r));
}
#[test]
fn vlan_sur_agregat_vers_fortigate() {
    let r = avec(
        &[s("vlan0", "name=compta;state=1;physical=agg0;tag=10"), sport("ethernet2", "dmz1"), sport("ethernet3", "dmz2"), s("agg0", "name=lan_agg;state=1;interfaces=ethernet2,ethernet3")].concat(),
        false,
        noms(&[("dmz1", "port3"), ("dmz2", "port4")]),
    );
    contient(bloc(&r, "lan_agg"), &["set type aggregate", "set member \"port3\" \"port4\"", "set lacp-mode active"]);
    contient(bloc(&r, "compta"), &["set interface \"lan_agg\"", "set vlanid 10"]);
    assert!(rang(ifs(&r), "edit \"lan_agg\"") < rang(ifs(&r), "edit \"compta\""), "{}", ifs(&r));
}
fn agregat_fgt(genre: &str) -> Resultat {
    avec(&fconf(&[port("port1"), port("port2"), e("lan_agg", &format!("{genre};set member \"port1\" \"port2\""))]), true, noms(&[("port1", "in"), ("port2", "dmz1")]))
}
#[test]
fn agregat_lacp_vers_stormshield() {
    let r = agregat_fgt("set type aggregate");
    contient(creation(&r, "lan_agg"), &["Interfaces=ethernet1,ethernet2 "]);
    absent(ifs(&r), &["Laggmode=failover"]);
}
#[test]
fn agregat_redondant_devient_failover() {
    contient(creation(&agregat_fgt("set type redundant"), "lan_agg"), &["Interfaces=ethernet1,ethernet2 ", "Laggmode=failover "]);
}
#[test]
fn agregat_statique_refuse_vers_stormshield() {
    let r = agregat_fgt("set type aggregate;set lacp-mode static");
    absent(ifs(&r), &["lan_agg", "agg0"]);
    signale(&r, "manual", &["lan_agg", "static"]);
}
#[test]
fn agregat_failover_devient_redondant() {
    let r = avec(
        &[sport("ethernet2", "dmz1"), sport("ethernet3", "dmz2"), s("agg0", "name=secours;state=1;interfaces=ethernet2,ethernet3;laggmode=failover")].concat(),
        false,
        noms(&[("dmz1", "port3"), ("dmz2", "port4")]),
    );
    contient(bloc(&r, "secours"), &["set type redundant", "set member \"port3\" \"port4\""]);
    absent(bloc(&r, "secours"), &["lacp-mode"]);
}

/* ---------- adressage et état ---------- */

#[test]
fn adresses_secondaires_vers_stormshield() {
    let r = vers_sns(&[
        port("port1"),
        vlan("compta", "port1", 10, "set ip 10.1.10.1 255.255.255.0;set secondary-IP enable;config secondaryip;edit 1;set ip 10.1.11.1 255.255.255.0;next;edit 2;set ip 10.1.12.1 255.255.255.128;next;end"),
    ]);
    let v = systeme(&r, "compta");
    contient(ifs(&r), &[
        &format!("CONFIG NETWORK INTERFACE ADDRESS ADD ifname={v} address=10.1.11.1 mask=255.255.255.0"),
        &format!("CONFIG NETWORK INTERFACE ADDRESS ADD ifname={v} address=10.1.12.1 mask=255.255.255.128"),
    ]);
    // Les adresses supplémentaires s'ajoutent après la création.
    assert!(rang(ifs(&r), "name=compta ") < rang(ifs(&r), "address=10.1.11.1 "));
}
#[test]
fn adresses_secondaires_vers_fortigate() {
    let r = vers_fgt(&[
        sport("ethernet1", "in"),
        s("vlan0", "name=compta;state=1;physical=ethernet1;tag=10;address=10.1.10.1;mask=255.255.255.0;address1=10.1.11.1;mask1=255.255.255.0"),
    ]);
    contient(bloc(&r, "compta"), &["set ip 10.1.10.1 255.255.255.0", "set secondary-IP enable", "config secondaryip", "set ip 10.1.11.1 255.255.255.0"]);
}
#[test]
fn dhcp_vers_stormshield() {
    let r = vers_sns(&[e("port1", "set type physical;set mode dhcp"), vlan("invites", "port1", 20, "set mode dhcp")]);
    contient(ifs(&r), &["CONFIG NETWORK INTERFACE ADDRESS ADD ifname=ethernet1 address=DHCP"]);
    contient(creation(&r, "invites"), &["Address=DHCP "]);
}
#[test]
fn dhcp_vers_fortigate() {
    let r = vers_fgt(&[s("ethernet1", "name=in;state=1;address=DHCP"), s("vlan0", "name=invites;state=1;physical=ethernet1;tag=20;address=DHCP")]);
    for n in ["port1", "invites"] {
        contient(bloc(&r, n), &["set mode dhcp"]);
        absent(bloc(&r, n), &["set ip "]);
    }
}
#[test]
fn defaut_recu_devant_celui_de_la_conf() {
    // FortiGate prend par défaut la route de l'opérateur, de distance 5 : elle passerait devant l'autre sortie.
    let sns = |dhcp: &str| avec(&[s("ethernet0", "name=out;state=1;address=203.0.113.2;mask=255.255.255.248"), s("ethernet1", &format!("name=secours;state=1;{dhcp}")), "host,gw,203.0.113.1,,static,,\"\"\nCONFIG NETWORK DEFAULTROUTE SET type=ipv4 name=gw\n".into()].concat(), false, vec![]);
    let pf = "<pfsense><interfaces><wan><enable/><if>em0</if><descr>WAN</descr><ipaddr>203.0.113.2</ipaddr><subnet>29</subnet><gateway>GW</gateway></wan><opt1><enable/><if>em2</if><descr>WAN2</descr><ipaddr>dhcp</ipaddr></opt1></interfaces><gateways><gateway_item><interface>wan</interface><gateway>203.0.113.1</gateway><name>GW</name><ipprotocol>inet</ipprotocol></gateway_item><defaultgw4>GW</defaultgw4></gateways><filter></filter></pfsense>";
    for r in [sns("address=DHCP"), convertir(pf, false, &Options::default())] {
        assert!(r.rapport().lines().any(|l| l.contains("\"Route par défaut\"") && l.contains("À la main") && l.contains("set defaultgw disable")), "{}", r.rapport());
    }
    assert!(!sns("address=10.0.0.1;mask=255.255.255.0").rapport().contains("set defaultgw disable"));
}
#[test]
fn interface_desactivee_vers_stormshield() {
    let r = vers_sns(&[port("port1"), vlan("ancien", "port1", 30, "set status down")]);
    contient(creation(&r, "ancien"), &["State=0"]);
}
#[test]
fn interface_desactivee_vers_fortigate() {
    let r = vers_fgt(&[sport("ethernet1", "in"), s("vlan0", "name=ancien;state=0;physical=ethernet1;tag=30")]);
    contient(bloc(&r, "ancien"), &["set status down"]);
}
#[test]
fn mtu_dans_les_deux_sens() {
    let r = vers_sns(&[port("port1"), vlan("stockage", "port1", 40, "set mtu-override enable;set mtu 9000")]);
    contient(creation(&r, "stockage"), &["MTU=9000"]);
    let r = vers_fgt(&[sport("ethernet1", "in"), s("vlan0", "name=stockage;state=1;physical=ethernet1;tag=40;mtu=1400")]);
    contient(bloc(&r, "stockage"), &["set mtu-override enable", "set mtu 1400"]);
}
#[test]
fn role_wan_devient_protected_0() {
    let r = vers_sns(&[port("port1"), vlan("fibre", "port1", 50, "set role wan"), vlan("lan", "port1", 51, "set role lan")]);
    contient(creation(&r, "fibre"), &["Protected=0 "]);
    contient(creation(&r, "lan"), &["Protected=1 "]);
}
#[test]
fn protected_0_devient_role_wan() {
    let r = vers_fgt(&[
        sport("ethernet1", "in"),
        s("vlan0", "name=fibre;state=1;protected=0;physical=ethernet1;tag=50"),
        s("vlan1", "name=lan;state=1;protected=1;physical=ethernet1;tag=51"),
    ]);
    contient(bloc(&r, "fibre"), &["set role wan"]);
    absent(bloc(&r, "lan"), &["set role wan"]);
}
#[test]
fn loopback_vers_stormshield() {
    let r = vers_sns(&[e("lo_admin", "set type loopback;set ip 10.255.0.1 255.255.255.255")]);
    contient(creation(&r, "lo_admin"), &["ifname=loopback0 ", "Address=10.255.0.1 ", "Mask=255.255.255.255 "]);
}
#[test]
fn loopback_vers_fortigate() {
    let r = vers_fgt(&[s("loopback0", "name=lo_admin;state=1;address=10.255.0.1;mask=255.255.255.255")]);
    contient(bloc(&r, "lo_admin"), &["set type loopback", "set ip 10.255.0.1 255.255.255.255"]);
}

/* ---------- noms ---------- */

#[test]
fn nom_refuse_renomme_vers_stormshield_et_repris_dans_les_regles() {
    let politique = "config firewall policy\n edit 1\n set srcintf \"vlan100\"\n set dstintf \"port1\"\n set srcaddr \"all\"\n set dstaddr \"all\"\n set schedule \"always\"\n set service \"ALL\"\n set action accept\n next\nend\n";
    let t = fconf(&[port("port1"), vlan("vlan100", "port1", 100, "set ip 10.1.100.1 255.255.255.0")]) + politique;
    let r = avec(&t, true, noms(&[("port1", "in")]));
    contient(creation(&r, "if_vlan100"), &["Tag=100 "]);
    absent(ifs(&r), &["name=vlan100 "]);
    contient(&r.fichiers[0].texte, &["if_vlan100"]);
    absent(&r.fichiers[0].texte.replace("if_vlan100", ""), &["vlan100"]);
    signale(&r, "info", &["vlan100", "if_vlan100"]);
}
#[test]
fn nom_de_plus_de_15_caracteres_raccourci_vers_fortigate() {
    let regle = "CONFIG FILTER RULE INSERT index=9 type=filter position=end state=on action=pass srcif=comptabilite_du_siege srctarget=any dsttarget=any dstport=any\n";
    let t = [sport("ethernet1", "in"), s("vlan0", "name=comptabilite_du_siege;state=1;physical=ethernet1;tag=10;address=10.1.10.1;mask=255.255.255.0")].concat() + regle;
    let r = avec(&t, false, noms(&[("in", "port1")]));
    contient(bloc(&r, "comptabilite_du"), &["set vlanid 10", "set alias \"comptabilite_du_siege\""]);
    contient(&r.fichiers[0].texte, &["set srcintf \"comptabilite_du\""]);
    absent(&r.fichiers[0].texte, &["\"comptabilite_du_siege\""]);
}
#[test]
fn deux_noms_raccourcis_identiques_restent_distincts() {
    let r = vers_fgt(&[
        sport("ethernet1", "in"),
        s("vlan0", "name=comptabilite_du_siege;state=1;physical=ethernet1;tag=10"),
        s("vlan1", "name=comptabilite_du_depot;state=1;physical=ethernet1;tag=11"),
    ]);
    contient(bloc(&r, "comptabilite_du"), &["set vlanid 10"]);
    contient(bloc(&r, "comptabilite__2"), &["set vlanid 11"]);
}
#[test]
fn meme_nom_cible_pour_deux_interfaces() {
    let r = avec(
        &fconf(&[port("port1"), vlan("a", "port1", 10, ""), vlan("b", "port1", 11, "")]),
        true,
        noms(&[("port1", "in"), ("a", "commun"), ("b", "commun")]),
    );
    assert_eq!(ifs(&r).matches(" name=commun ").count(), 1, "{}", ifs(&r));
    signale(&r, "manual", &["Interface b", "commun", "plusieurs"]);
}
#[test]
fn meme_port_cible_pour_deux_ports() {
    let r = avec(
        &fconf(&[e("port1", "set ip 10.0.1.1 255.255.255.0"), e("port2", "set ip 10.0.2.1 255.255.255.0")]),
        true,
        vec![li("port1", "in", "10.0.1.1/24", false), li("port2", "in", "10.0.2.1/24", false)],
    );
    assert_eq!(ifs(&r).matches("INTERFACE UPDATE ifname=ethernet1 ").count(), 1, "{}", ifs(&r));
    absent(ifs(&r), &["10.0.2.1"]);
    signale(&r, "manual", &["port2", "plusieurs"]);
}

/* ---------- ports physiques ---------- */

#[test]
fn port_sans_equivalent_vers_stormshield() {
    let r = avec(
        &fconf(&[port("port1"), port("port2"), vlan("compta", "port1", 10, ""), e("lan_agg", "set type aggregate;set member \"port2\"")]),
        true,
        vec![],
    );
    absent(ifs(&r), &["compta", "lan_agg", "INTERFACE CREATE"]);
    signale(&r, "manual", &["compta", "port1"]);
    signale(&r, "manual", &["lan_agg", "port2"]);
    signale(&r, "verify", &["Ports physiques", "port1", "port2", "Nom cible"]);
}
#[test]
fn port_sans_equivalent_vers_fortigate() {
    let t = [sport("ethernet1", "in"), s("vlan0", "name=compta;state=1;physical=ethernet1;tag=10")].concat();
    let r = avec(&t, false, vec![]);
    absent(ifs(&r), &["compta"]);
    signale(&r, "manual", &["compta", "in"]);
    signale(&r, "verify", &["Ports physiques", "in", "Nom cible"]);
    // La correspondance saisie par l'utilisateur débloque la création.
    contient(bloc(&avec(&t, false, noms(&[("in", "port1")])), "compta"), &["set interface \"port1\""]);
}
#[test]
fn ligne_de_correspondance_incomplete_garde_adresse_et_cote_lus() {
    let c = fconf(&[e("port1", "set ip 10.0.1.1 255.255.255.0;set role wan")]);
    let l = completer(&c, true, "", &[(li("port1", "out", "", false), None)]);
    assert_eq!((l[0].ip.as_str(), l[0].wan), ("10.0.1.1/24", true));
    contient(ifs(&avec(&c, true, l)), &["ifname=ethernet0 Protected=0", "ADDRESS ADD ifname=ethernet0 address=10.0.1.1 mask=255.255.255.0"]);
    // Ce qui est précisé l'emporte.
    let l = completer(&c, true, "", &[(li("port1", "out", "10.0.2.1/24", false), Some(false))]);
    assert_eq!((l[0].ip.as_str(), l[0].wan), ("10.0.2.1/24", false));
}
#[test]
fn ipv6_et_ports_libres_signales() {
    let r = vers_sns(&[e("port1", "set ip 10.0.1.1 255.255.255.0;config ipv6;set ip6-address 2001:db8::1/64;end"), e("port9", "set status down")]);
    let l = |x: &str| r.ir.issues.iter().any(|i| i.msg.contains(x));
    assert!(!l("IPv6 non reprises") && l("port9 (désactivé)"), "{:?}", r.ir.issues);
    contient(ifs(&r), &["CONFIG NETWORK INTERFACE IPV6 ADDRESS ADD ifname=ethernet1 address=2001:db8::1 mask=64"]);
}
#[test]
fn adresses_ipv6_d_un_fortigate() {
    let r = vers_sns(&[
        e("port1", "set ip 10.0.1.1 255.255.255.0;config ipv6;set ip6-address 2001:db8::1/64;set ip6-send-adv enable;config ip6-extra-addr;edit 2001:db8:1::1/64;next;edit fe80::1/64;next;end;end"),
        e("port2", "config ipv6;set ip6-mode dhcp;set ip6-address 2001:db8:9::1/64;end"), e("port3", "config ipv6;set autoconf enable;end"), e("port4", "config ipv6;set ip6-mode delegated;set ip6-subnet ::1:0:0:0:1/64;end"),
        e("port5", "config ipv6;set ip6-address ::/0;end"),
    ]);
    let six = r.ir.six.as_ref().unwrap();
    let i = |n: &str| six.ifaces.get(n).unwrap();
    assert_eq!(i("port1").adresses.iter().map(|x| x.1).collect::<Vec<_>>(), [64, 64]);
    assert!(i("port1").auto.is_none() && i("port1").notes.iter().any(|n| n.contains("fe80::1")) && i("port1").notes.iter().any(|n| n.contains("RA")));
    for (n, a) in [("port2", "DHCPv6"), ("port3", "SLAAC"), ("port4", "préfixe délégué")] {
        assert!(i(n).auto.as_deref() == Some(a) && i(n).adresses.is_empty(), "{n}");
    }
    assert!(i("port4").notes.iter().any(|n| n.contains("ip6-subnet")) && !six.ifaces.has("port5"));
    // Une adresse de lien local seule, ou des réglages d'usine : pas d'IPv6 à convertir.
    for c in ["config ipv6;set ip6-address fe80::1/64;end", "config ipv6;set ip6-address ::/0;set ip6-send-adv enable;end"] {
        assert!(vers_sns(&[e("port1", &format!("set ip 10.0.1.1 255.255.255.0;{c}"))]).ir.six.is_none(), "{c}");
    }
}

/* ---------- ce qui ne peut pas être créé ---------- */

#[test]
fn numero_de_vlan_absent_ou_invalide() {
    let r = vers_sns(&[
        port("port1"),
        e("sans", "set type vlan;set interface \"port1\""),
        vlan("zero", "port1", 0, ""),
        vlan("trop", "port1", 4095, ""),
        vlan("bon", "port1", 4094, ""),
    ]);
    contient(creation(&r, "bon"), &["Tag=4094 "]);
    for n in ["sans", "zero", "trop"] {
        absent(ifs(&r), &[&format!("name={n} ")]);
        signale(&r, "manual", &[n, "VLAN"]);
    }
}
#[test]
fn numero_de_vlan_en_double_sur_le_meme_port() {
    let r = avec(
        &fconf(&[port("port1"), port("port2"), vlan("a", "port1", 10, ""), vlan("b", "port1", 10, ""), vlan("c", "port2", 10, "")]),
        true,
        noms(&[("port1", "in"), ("port2", "dmz1")]),
    );
    contient(creation(&r, "a"), &["Physical=ethernet1 "]);
    contient(creation(&r, "c"), &["Physical=ethernet2 "]);
    absent(ifs(&r), &["name=b "]);
    signale(&r, "manual", &["Interface b", "10"]);
}
#[test]
fn vlan_dans_un_vlan_refuse() {
    let r = vers_sns(&[port("port1"), vlan("externe", "port1", 10, ""), vlan("interne", "externe", 20, "")]);
    contient(creation(&r, "externe"), &["Tag=10 "]);
    absent(ifs(&r), &["name=interne "]);
    signale(&r, "manual", &["interne", "VLAN"]);
    let r = vers_fgt(&[sport("ethernet1", "in"), s("vlan0", "name=externe;state=1;physical=ethernet1;tag=10"), s("vlan1", "name=interne;state=1;physical=vlan0;tag=20")]);
    absent(ifs(&r), &["edit \"interne\""]);
    signale(&r, "manual", &["interne", "VLAN"]);
}
#[test]
fn vlan_8021ad_refuse() {
    let r = vers_sns(&[port("port1"), vlan("operateur", "port1", 10, "set vlan-protocol 8021ad")]);
    absent(ifs(&r), &["operateur"]);
    signale(&r, "manual", &["operateur", "QinQ"]);
}
#[test]
fn pppoe_repris_sans_secret() {
    let pppoe = "set mode pppoe;set username \"abonne@fai\";set password ENC SecretPppoe123==";
    let r = vers_sns(&[e("port1", &format!("set type physical;{pppoe}")), vlan("fibre", "port1", 835, pppoe)]);
    contient(creation(&r, "fibre"), &["Tag=835 "]);
    contient(creation(&r, "fibre_pppoe"), &["DialType=PPPoE DialInterface=vlan0 DialAuthName=\"\" DialAuthKey=\"\" DialMode=ddial", "Protected=0"]);
    contient(creation(&r, "port1_pppoe"), &["DialInterface=ethernet1 "]);
    absent(ifs(&r), &["address="]);
    signale(&r, "manual", &["fibre_pppoe", "saisir avant l'import"]);
    signale(&r, "manual", &["port1_pppoe", "saisir avant l'import"]);
    let tout: String = r.fichiers.iter().map(|f| f.texte.as_str()).collect::<String>() + &r.rapport() + &format!("{:?}", r.ir.issues);
    absent(&tout, &["SecretPppoe123", "abonne@fai"]);
}
#[test]
fn pont_tunnel_et_wifi_fortigate_a_recreer() {
    let r = vers_sns(&[
        e("pont_lan", "set type switch"),
        e("tunnel_agence", "set type tunnel;set interface \"port1\""),
        e("wifi_invites", "set type vap-switch"),
    ]);
    absent(ifs(&r), &["pont_lan", "tunnel_agence", "wifi_invites"]);
    signale(&r, "manual", &["recréer", "pont_lan", "tunnel_agence", "wifi_invites"]);
}
#[test]
fn pont_tunnel_et_wifi_stormshield_a_recreer() {
    let r = vers_fgt(&[s("bridge0", "name=pont_lan;state=1"), s("gretun0", "name=tunnel_agence;state=1"), s("wifi0", "name=wifi_invites;state=1")]);
    absent(ifs(&r), &["pont_lan", "tunnel_agence", "wifi_invites"]);
    signale(&r, "manual", &["recréer", "pont_lan", "Pont", "tunnel_agence", "GRE", "wifi_invites", "Wi-Fi"]);
}

/* ---------- formats d'entrée Stormshield ---------- */

#[test]
fn commentaires_et_valeurs_entre_guillemets() {
    let t = "[ethernet1]\nName=in\nState=1   # 1 = active\n[vlan0]\nName=\"compta\"   # nom d'usage\nState=1\nPhysical=ethernet1 # port porteur\nTag=10    # numero\nAddress=10.1.10.1  # passerelle\nMask=255.255.255.0\nComment=\"Etage #2 # comptabilite\"   # hors des guillemets\n";
    let r = avec(t, false, noms(&[("in", "port1")]));
    contient(bloc(&r, "compta"), &["set interface \"port1\"", "set vlanid 10\n", "set ip 10.1.10.1 255.255.255.0", "set description \"Etage #2 # comptabilite\""]);
    absent(bloc(&r, "compta"), &["hors des guillemets", "nom d'usage", "status down"]);
}
#[test]
fn commandes_cli() {
    let t = "CONFIG NETWORK INTERFACE UPDATE ifname=ethernet1 name=in State=1\n\
CONFIG NETWORK INTERFACE CREATE ifname=vlan0 name=brouillon Physical=ethernet1 Tag=10 State=1 Address=10.1.10.1 Mask=255.255.255.0 comment=\"Service compta\"\n\
CONFIG NETWORK INTERFACE UPDATE ifname=vlan0 MTU=1400\n\
CONFIG NETWORK INTERFACE ADDRESS ADD ifname=vlan0 address=10.1.11.1 mask=255.255.255.0\n\
CONFIG NETWORK INTERFACE RENAME ifname=vlan0 name=compta\n\
CONFIG NETWORK INTERFACE ACTIVATE\n";
    assert_eq!(detecter(t), Some(false));
    let r = avec(t, false, noms(&[("in", "port1")]));
    contient(bloc(&r, "compta"), &[
        "set interface \"port1\"", "set vlanid 10", "set ip 10.1.10.1 255.255.255.0", "set ip 10.1.11.1 255.255.255.0", "set mtu 1400", "set description \"Service compta\"",
    ]);
    absent(ifs(&r), &["brouillon"]);
}
#[test]
fn commandes_cli_sans_definition_du_port_porteur() {
    // Un script de commandes ne décrit pas forcément les ports physiques.
    let t = "CONFIG NETWORK INTERFACE CREATE ifname=vlan0 name=compta Physical=ethernet1 Tag=10 State=1\n";
    let r = avec(t, false, noms(&[("ethernet1", "port1")]));
    contient(bloc(&r, "compta"), &["set interface \"port1\"", "set vlanid 10"]);
}

/* ---------- garde-fous ---------- */

#[test]
fn conf_avec_seulement_des_interfaces_acceptee() {
    let f = fconf(&[port("port1"), vlan("compta", "port1", 10, "")]);
    let n = [sport("ethernet1", "in"), s("vlan0", "name=compta;state=1;physical=ethernet1;tag=10")].concat();
    assert_eq!(detecter(&f), Some(true));
    assert_eq!(detecter(&n), Some(false));
    for r in [avec(&f, true, noms(&[("port1", "in")])), avec(&n, false, noms(&[("in", "port1")]))] {
        assert!(!r.vide());
        assert_eq!(r.stats.ifaces, 2);
        contient(ifs(&r), &["compta"]);
    }
}
#[test]
fn allowaccess_jamais_ecrit_mais_signale() {
    let r = avec(
        &fconf(&[e("port1", "set ip 10.0.1.1 255.255.255.0;set allowaccess ping https ssh"), vlan("compta", "port1", 10, "set allowaccess ping https")]),
        true,
        vec![li("port1", "in", "10.0.1.1/24", false)],
    );
    absent(&ifs(&r).to_lowercase(), &["allowaccess", "https", "ssh"]);
    signale(&r, "verify", &["administration"]);
    let r = vers_fgt(&[sport("ethernet1", "in"), s("vlan0", "name=compta;state=1;physical=ethernet1;tag=10")]);
    absent(&ifs(&r).to_lowercase(), &["allowaccess"]);
    signale(&r, "verify", &["administration", "allowaccess"]);
}
#[test]
fn injection_par_la_description_vers_stormshield() {
    let mal = "set description \"a\\\" State=0\nCONFIG SYSTEM REBOOT\n\\\"b\"";
    let r = vers_sns(&[port("port1"), vlan("compta", "port1", 10, mal)]);
    assert!(ifs(&r).lines().all(|l| l.is_empty() || l.starts_with("CONFIG NETWORK INTERFACE ")), "{}", ifs(&r));
    let l = creation(&r, "compta");
    assert_eq!(l.matches('"').count(), 2, "{l}");
    contient(l, &["State=1", "REBOOT"]);
    assert!(l.ends_with('"') && l.find("REBOOT") > l.find("comment=\""), "{l}");
}
#[test]
fn injection_par_la_description_vers_fortigate() {
    let mal = "a\"\n        set allowaccess telnet\n    next\n    edit \"mal\\";
    let t = [sport("ethernet1", "in"), s("vlan0", "name=compta;state=1;physical=ethernet1;tag=10")].concat()
        + &format!("comment={}\n", mal.replace('\n', "\r"));
    let r = vers_fgt(&[t]);
    let b = bloc(&r, "compta");
    let d = b.lines().find(|l| l.trim_start().starts_with("set description ")).expect("description absente");
    assert_eq!(d.matches('"').count(), 2, "{d}");
    assert!(!d.contains('\\') && !d.contains('\r'), "{d:?}");
    assert!(ifs(&r).lines().all(|l| !l.trim_start().starts_with("set allowaccess") && l.trim() != "edit \"mal\""), "{}", ifs(&r));
}

/* ---------- aller-retour ---------- */

#[test]
fn aller_retour_fortigate_stormshield_fortigate() {
    let t = fconf(&[
        port("port1"),
        port("port2"),
        port("port3"),
        e("lan_agg", "set type aggregate;set member \"port2\" \"port3\""),
        vlan("compta", "port1", 10, "set ip 10.1.10.1 255.255.255.0"),
        vlan("voix", "lan_agg", 20, "set ip 10.1.20.1 255.255.255.0"),
    ]);
    let aller = avec(&t, true, noms(&[("port1", "in"), ("port2", "dmz1"), ("port3", "dmz2")]));
    let retour = avec(ifs(&aller), false, noms(&[("ethernet1", "port1"), ("ethernet2", "port2"), ("ethernet3", "port3")]));
    contient(bloc(&retour, "compta"), &["set interface \"port1\"", "set vlanid 10", "set ip 10.1.10.1 255.255.255.0"]);
    contient(bloc(&retour, "lan_agg"), &["set type aggregate", "set member \"port2\" \"port3\""]);
    contient(bloc(&retour, "voix"), &["set interface \"lan_agg\"", "set vlanid 20", "set ip 10.1.20.1 255.255.255.0"]);
}

/* ---------- relecture ---------- */

fn dit(r: &Resultat, x: &str) -> bool {
    r.ir.issues.iter().any(|i| i.msg.contains(x))
}
#[test]
fn role_absent_dhcp_ou_public_tenu_pour_externe() {
    let r = avec(&fconf(&[e("port1", "set mode dhcp"), e("port2", "set ip 8.8.8.1 255.255.255.0"), e("port3", "set ip 192.168.1.1 255.255.255.0"), e("port4", "set role lan;set ip 9.9.9.1 255.255.255.0")]), true, vec![]);
    let w: Vec<bool> = r.ifaces.iter().map(|(i, _)| i.wan).collect();
    assert_eq!(w, [true, true, false, false]);
    assert!(dit(&r, "externes (DHCP, PPPoE ou adresse publique) : port1, port2.") && dit(&r, "internes (adresse privée) : port3."));
}
#[test]
fn deux_ports_vers_le_meme_nom_leurs_vlan_ne_se_melangent_pas() {
    let r = avec(&fconf(&[port("port2"), port("port3"), vlan("va", "port2", 10, ""), vlan("vb", "port3", 10, "")]), true, noms(&[("port2", "in"), ("port3", "in")]));
    assert!(ifs(&r).contains("name=va") && !ifs(&r).contains("name=vb"));
}
#[test]
fn interface_creee_ne_prend_pas_le_nom_d_un_port() {
    let r = vers_sns(&[port("port1"), vlan("dmz1", "port1", 20, "")]);
    contient(ifs(&r), &["name=if_dmz1"]);
    let r = avec(&format!("{}{}", sport("ethernet1", "in"), s("vlan0", "name=dmz;state=1;protected=1;physical=ethernet1;tag=20")), false, noms(&[("in", "port1")]));
    contient(ifs(&r), &["edit \"if_dmz\""]);
    assert!(!ifs(&r).contains("edit \"dmz\""));
}
#[test]
fn port_desactive_reste_desactive() {
    let r = avec(&fconf(&[e("port3", "set status down")]), true, noms(&[("port3", "dmz1")]));
    contient(ifs(&r), &["ifname=ethernet2", "State=0"]);
    let r = avec(&fconf(&[e("port1", "set status down"), port("port2"), e("ag", "set type aggregate;set member \"port1\" \"port2\"")]), true, noms(&[("port1", "in"), ("port2", "dmz1")]));
    assert!(dit(&r, "Membre d'agrégat désactivé"));
}
#[test]
fn portail_captif_regle_a_regler() {
    let c = fconf(&[port("port1"), vlan("invites", "port1", 30, "set security-mode captive-portal")]);
    let c = c + "config firewall policy\n edit 1\n set srcintf \"invites\"\n set dstintf \"port1\"\n set srcaddr \"all\"\n set dstaddr \"all\"\n set action accept\n set schedule \"always\"\n set service \"ALL\"\n next\nend\n";
    let r = avec(&c, true, noms(&[("port1", "out")]));
    assert!(r.trace[0].a_regler() && r.trace[0].effet == "Accès élargi" && dit(&r, "captive-portal"));
}
#[test]
fn reglages_non_repris_signales() {
    let r = avec(&fconf(&[e("lan", "set type hard-switch;set ip 10.0.0.1 255.255.255.0"), vlan("ssl.compta", "lan", 50, "")]), true, noms(&[("lan", "in")]));
    assert!(dit(&r, "commutateur matériel") && ifs(&r).contains("Tag=50"));
    let r = avec(&s("ethernet0", "name=out;state=1;address=10.9.0.1;gateway=GW"), false, vec![]);
    assert!(dit(&r, "sans masque") && dit(&r, "passerelle « GW »"));
}
#[test]
fn nom_systeme_et_casse_designent_la_meme_interface() {
    let t = "CONFIG NETWORK INTERFACE ADDRESS ADD ifname=ethernet1 address=10.0.0.1 mask=255.255.255.0\n";
    let r = avec(t, false, vec![]);
    assert_eq!(r.ifaces.iter().map(|(i, _)| i.src.as_str()).collect::<Vec<_>>(), ["in"]);
    let t = s("vlan0", "name=Utilisateurs_Paris;state=1;physical=ethernet1;tag=7") + "#type_slot,state,action,srctarget,srcif,dsttarget,dstif,dstport,dstportop,natsrctarget,natdsttarget\nfilter,on,pass,any,utilisateurs_paris,any,,http\n";
    let r = avec(&t, false, noms(&[("in", "port1")]));
    contient(ifs(&r), &["edit \"Utilisateurs_Pa\""]);
    contient(&r.fichiers[0].texte, &["srcintf \"Utilisateurs_Pa\""]);
}
#[test]
fn adresse_saisie_remplace_le_dhcp() {
    let r = avec(&fconf(&[e("port1", "set mode dhcp")]), true, vec![li("port1", "out", "192.0.2.1/24", true)]);
    assert!(ifs(&r).contains("address=192.0.2.1") && !ifs(&r).contains("DHCP"));
}

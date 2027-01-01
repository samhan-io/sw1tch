//! Configurations Palo Alto vers FortiGate. Confs fictives, adresses de documentation.

use sw1tch::{convertir, detecter, exemples, lit_panos, masque, LigneIface, Options, Resultat};

const NET: &str = r#"<network><interface><ethernet>
<entry name="ethernet1/1"><layer3><ip><entry name="203.0.113.2/29"/></ip></layer3></entry>
<entry name="ethernet1/2"><layer3><ip><entry name="10.0.0.1/24"/></ip></layer3></entry>
<entry name="ethernet1/3"><layer3><ip><entry name="172.16.10.1/24"/></ip></layer3></entry>
<entry name="ethernet1/4"><layer3><ip><entry name="10.0.4.1/24"/></ip></layer3></entry>
</ethernet>TUNNEL</interface><virtual-router><entry name="default"><interface><member>ethernet1/1</member><member>ethernet1/2</member><member>ethernet1/3</member><member>ethernet1/4</member></interface><routing-table><ip><static-route>
<entry name="defaut"><nexthop><ip-address>203.0.113.1</ip-address></nexthop><interface>ethernet1/1</interface><destination>0.0.0.0/0</destination></entry>ROUTES</static-route></ip></routing-table></entry></virtual-router></network>"#;
const ZONES: &str = r#"<zone><entry name="untrust"><network><layer3><member>ethernet1/1</member></layer3></network></entry><entry name="trust"><network><layer3><member>ethernet1/2</member><member>ethernet1/4</member></layer3></network></entry><entry name="dmz"><network><layer3><member>ethernet1/3</member></layer3></network></entry><entry name="vide"/></zone>
<address><entry name="Web"><ip-netmask>172.16.10.10</ip-netmask></entry><entry name="Pub"><ip-netmask>203.0.113.3/32</ip-netmask></entry><entry name="Lan"><ip-netmask>10.0.0.0/24</ip-netmask></entry><entry name="Joker"><ip-wildcard>10.0.0.1/0.0.255.0</ip-wildcard></entry><entry name="Six"><ip-netmask>2001:db8::1/128</ip-netmask></entry></address>"#;

fn ifaces() -> Vec<LigneIface> {
    [("ethernet1/1", "wan1", "203.0.113.2/29", true), ("ethernet1/2", "internal", "10.0.0.1/24", false), ("ethernet1/3", "dmz", "172.16.10.1/24", false), ("ethernet1/4", "port4", "10.0.4.1/24", false)]
        .map(|x| LigneIface { src: x.0.into(), dst: x.1.into(), ip: x.2.into(), wan: x.3 }).to_vec()
}
fn config(vsys: &str) -> String {
    format!(r#"<config version="11.1.0" urldb="paloaltonetworks"><devices><entry name="localhost.localdomain">{}<vsys><entry name="vsys1">{ZONES}{vsys}</entry></vsys></entry></devices></config>"#, NET.replace("TUNNEL", "").replace("ROUTES", ""))
}
fn conv(t: &str) -> Resultat {
    assert_eq!(detecter(t), Some(false));
    convertir(t, false, &Options { ifaces: ifaces(), ..Default::default() })
}
/// Règle : zones, source, destination, puis le reste en XML.
fn regle(nom: &str, de: &str, vers: &str, src: &str, dst: &str, reste: &str) -> String {
    let m = |c: &str, l: &str| format!("<{c}>{}</{c}>", l.split(',').map(|x| format!("<member>{x}</member>")).collect::<String>());
    let defaut = |c: &str, v: &str| if reste.contains(&format!("<{c}>")) { String::new() } else { v.to_string() };
    format!("<entry name=\"{nom}\">{}{}{}{}{}{}{}{reste}</entry>", m("from", de), m("to", vers), m("source", src), m("destination", dst), defaut("application", &m("application", "any")), defaut("service", &m("service", "any")), defaut("action", "<action>allow</action>"))
}
fn regles(l: &[String]) -> String {
    format!("<security><rules>{}</rules></security>", l.concat())
}
fn base(l: &[String]) -> Resultat {
    conv(&config(&format!("<rulebase>{}</rulebase>", regles(l))))
}
const DNAT: &str = r#"<nat><rules><entry name="Publier"><from><member>untrust</member></from><to><member>untrust</member></to><source><member>any</member></source><destination><member>Pub</member></destination><service>service-https</service><destination-translation><translated-address>Web</translated-address><translated-port>8443</translated-port></destination-translation></entry></rules></nat>"#;

fn politiques(r: &Resultat) -> Vec<&str> {
    let t = &r.fichiers[0].texte;
    t.split("config firewall policy").nth(1).map_or(vec![], |p| p.split("\nend").next().unwrap().split("    edit ").skip(1).collect())
}
#[track_caller]
fn politique<'a>(r: &'a Resultat, m: &str) -> &'a str {
    politiques(r).into_iter().find(|p| p.contains(m)).unwrap_or_else(|| panic!("« {m} » absent de :\n{}", r.fichiers[0].texte))
}
#[track_caller]
fn contient(s: &str, l: &[&str]) {
    for x in l {
        assert!(s.contains(x), "« {x} » absent de :\n{s}");
    }
}
#[track_caller]
fn fidele(r: &Resultat) {
    let v = r.verif.as_ref().expect("pas de contre-vérification");
    assert!(v.n > 0 && v.diffs.iter().all(|d| d.attendu) && v.nat_diffs.iter().all(|d| d.attendu), "{:#?}\n{:#?}\n{}", v.diffs, v.nat_diffs, r.fichiers[0].texte);
    assert_eq!(r.elargis(), 0, "{:#?}", v.diffs);
}

/* ---------- reconnaissance et refus ---------- */

#[test]
fn reconnu_par_son_contenu() {
    let t = config("");
    assert_eq!(lit_panos::produit(&t), Some("Palo Alto"));
    assert_eq!(lit_panos::produit(&format!("\u{feff}<?xml version=\"1.0\"?>\n<!-- note -->\n{t}")), Some("Palo Alto"));
    assert_eq!(lit_panos::produit(&format!("<response status=\"success\"><result>{t}</result></response>")), Some("Palo Alto"));
    for x in ["<config><autre/></config>", exemples::PFSENSE, exemples::OPNSENSE, exemples::FORTIGATE, exemples::STORMSHIELD, "config system global\nset hostname x\nend\n", ""] {
        assert_eq!(lit_panos::produit(x), None);
        assert!(!lit_panos::trace_de_panos(x));
    }
}
#[test]
fn formats_refuses_clairement() {
    let refus = |t: &str, m: &str| {
        let r = conv(t);
        assert!(r.vide(), "{t}");
        contient(&r.ir.issues[0].msg, &[m, "Rien n'a été converti."]);
    };
    refus("set deviceconfig system hostname pare-feu\nset rulebase security rules r1 action allow\n", "commandes « set »");
    refus("<config version=\"11.0.0\"><shared><pre-rulebase/></shared><devices><entry name=\"x\"><device-group><entry name=\"g\"/></device-group></entry></devices></config>", "Panorama");
    refus("<config><mgt-config><users/></mgt-config></config>", "vsys");
    refus(&config("<address><entry name=\"a\"><ip-netmask><IP-DU-SITE></ip-netmask></entry></address>"), "mal fermées");
    refus(&format!("<?xml version=\"1.0\"?>{}", config("").replace("</config>", "")), "coupé");
    let piege = format!("<!DOCTYPE config [<!ENTITY a \"b\">]>{}", config(""));
    assert!(lit_panos::produit(&piege).is_none() || conv(&piege).vide());
    refus(&config("").replace("<devices>", &"<vsys>".repeat(100)), "");
}
#[test]
fn le_masquage_refuse() {
    for t in [config("<x><phash>empreinte-fictive</phash></x>"), "set mgt-config users admin phash empreinte-fictive\n".into(), "<entry name=\"admin\"><phash>empreinte-fictive</phash></entry>".into()] {
        let m = masque::masquer(&t);
        assert!(!format!("{m:?}").contains("empreinte-fictive"));
        contient(&format!("{m:?}"), &["Palo Alto"]);
    }
}
#[test]
fn aucun_secret_ne_sort() {
    let t = config(&format!("<rulebase>{}</rulebase>", regles(&[regle("r", "trust", "untrust", "any", "any", "")]))).replace("<devices>", "<mgt-config><users><entry name=\"admin\"><phash>SECRET1</phash><public-key>SECRET2</public-key></entry></users></mgt-config><shared><certificate><entry name=\"c\"><private-key>SECRET3</private-key></entry></certificate></shared><devices>")
        .replace("<network>", "<network><ike><gateway><entry name=\"site-b\"><authentication><pre-shared-key><key>SECRET4</key></pre-shared-key></authentication></entry></gateway></ike>")
        .replacen("<layer3><ip>", "<layer3><pppoe><enable>no</enable><username>SECRET5</username><password>SECRET6</password></pppoe><ip>", 1);
    let r = conv(&t);
    let tout = format!("{}{}{:?}", r.fichiers.iter().map(|f| f.texte.as_str()).collect::<String>(), r.rapport(), r.ir);
    assert!(!tout.contains("SECRET"));
    contient(&r.rapport(), &["Passerelles IKE non repris : site-b"]);
}

/* ---------- règles ---------- */

#[test]
fn l_exemple_est_fidele() {
    let r = convertir(exemples::PANOS, false, &Options { ifaces: exemples::ifaces_panos(), ..Default::default() });
    fidele(&r);
    let p = politiques(&r);
    // Une seule règle demande un choix : celle qui dépendait d'un utilisateur.
    assert_eq!(p.iter().filter(|p| p.contains("[A VERIFIER]")).count(), 1, "{p:#?}");
    contient(&r.rapport(), &["ACCÈS ÉLARGI", "utilisateur : "]);
    contient(politique(&r, "regle 1\""), &["srcintf \"wan1\"", "dstintf \"vlan20\"", "dstaddr \"VIP_"]);
    contient(&r.fichiers[0].texte, &["extip 203.0.113.3", "mappedip \"172.16.10.10\"", "extport 443", "mappedport 8443", "extip 203.0.113.4", "mappedip \"172.16.10.25\""]);
}
#[test]
fn zones_et_defauts() {
    let r = base(&[regle("Sortie", "trust", "untrust", "any", "any", "")]);
    fidele(&r);
    contient(politique(&r, "regle 1\""), &["srcintf \"internal\" \"port4\"", "dstintf \"wan1\"", "action accept"]);
    // Même zone : ouvert par défaut. Entre zones : le refus implicite.
    contient(politique(&r, "intrazone trust"), &["srcintf \"internal\" \"port4\"", "dstintf \"internal\" \"port4\"", "action accept"]);
    assert!(!r.fichiers[0].texte.contains("interzone-default"));
}
#[test]
fn regles_par_defaut_modifiees() {
    let d = |n: &str, a: &str| format!("<entry name=\"{n}\"><action>{a}</action><log-end>yes</log-end></entry>");
    let t = |l: String| conv(&config(&format!("<rulebase>{}<default-security-rules><rules>{l}</rules></default-security-rules></rulebase>", regles(&[regle("Sortie", "trust", "untrust", "any", "any", "")]))));
    let r = t(d("intrazone-default", "deny"));
    fidele(&r);
    assert!(!r.fichiers[0].texte.contains("intrazone"), "{}", r.fichiers[0].texte);
    let r = t(d("interzone-default", "allow"));
    fidele(&r);
    contient(politique(&r, "interzone-default"), &["action accept", "srcintf \"any\""]);
    contient(&r.rapport(), &["interzone-default avait été passée"]);
    let r = t(d("intrazone-default", "drop") + &d("interzone-default", "allow"));
    fidele(&r);
    contient(politique(&r, "intrazone trust"), &["action deny"]);
}
#[test]
fn types_de_regle() {
    let r = base(&[
        regle("Interne", "any", "any", "any", "any", "<rule-type>intrazone</rule-type><action>drop</action>"),
        regle("Entre", "trust,dmz", "trust,dmz", "any", "any", "<rule-type>interzone</rule-type>"),
    ]);
    fidele(&r);
    contient(politique(&r, "regle 1.2"), &["srcintf \"internal\" \"port4\"", "dstintf \"internal\" \"port4\"", "action deny"]);
    contient(politique(&r, "regle 2.1"), &["srcintf \"internal\" \"port4\"", "dstintf \"dmz\""]);
    contient(politique(&r, "regle 2.2"), &["srcintf \"dmz\"", "dstintf \"internal\" \"port4\""]);
}
#[test]
fn zone_sans_interface_jamais_any() {
    let r = base(&[regle("Perdue", "vide", "untrust", "any", "any", ""), regle("Partielle", "vide,trust", "untrust", "any", "any", "")]);
    contient(politique(&r, "regle 1\""), &["dstaddr \"A_COMPLETER\""]);
    contient(politique(&r, "regle 2\""), &["srcintf \"internal\" \"port4\""]);
    assert_eq!(r.elargis(), 0);
}
#[test]
fn interface_hors_zone() {
    let t = config(&format!("<rulebase>{}</rulebase>", regles(&[regle("Tout", "any", "any", "any", "any", "")]))).replace("<member>ethernet1/4</member></layer3>", "</layer3>");
    let r = conv(&t);
    let p = politique(&r, "regle 1\"");
    contient(p, &["srcintf \"wan1\" \"internal\" \"dmz\""]);
    assert!(!p.contains("port4"));
}
#[test]
fn actions_negation_et_desactivee() {
    let r = base(&[
        regle("Refus", "trust", "untrust", "Lan", "any", "<negate-source>yes</negate-source><action>reset-both</action>"),
        regle("Eteinte", "trust", "untrust", "any", "any", "<disabled>yes</disabled>"),
        regle("Passe", "trust", "untrust", "any", "any", ""),
    ]);
    fidele(&r);
    contient(politique(&r, "regle 1\""), &["srcaddr-negate enable", "action deny", "send-deny-packet enable"]);
    contient(politique(&r, "regle 2\""), &["status disable"]);
    assert!(!politique(&r, "regle 3\"").contains("status disable"));
}

/* ---------- App-ID et autres critères ---------- */

const APPD: &str = "<service><member>application-default</member></service>";
fn applis(l: &str) -> String {
    format!("<application>{}</application>", l.split(',').map(|x| format!("<member>{x}</member>")).collect::<String>())
}
#[test]
fn application_connue_devient_son_port() {
    let r = base(&[regle("Noms", "trust", "untrust", "any", "any", &(applis("dns,ping") + APPD)), regle("Refus", "trust", "untrust", "any", "any", &(applis("ssh") + APPD + "<action>deny</action>"))]);
    fidele(&r);
    contient(politique(&r, "regle 1\""), &["service \"udp_53\" \"tcp_53\" \"icmp_8\""]);
    contient(politique(&r, "regle 2\""), &["service \"tcp_22\"", "action deny"]);
    contient(&r.rapport(), &["remplacée par son port par défaut"]);
    assert!(!r.rapport().contains("ACCÈS ÉLARGI"));
}
#[test]
fn application_perdue_annoncee() {
    for x in [applis("quic") + APPD, applis("ssl"), APPD.to_string(), applis("dns,autre") + APPD, applis("ssh") + "<service><member>service-https</member></service>"] {
        let r = base(&[regle("R", "trust", "untrust", "any", "any", &x)]);
        contient(politique(&r, "regle 1\""), &["action accept", "[A VERIFIER]"]);
        contient(&r.rapport(), &["ACCÈS ÉLARGI"]);
        // Le même critère sur un refus ne doit pas tout couper.
        let r = base(&[regle("R", "trust", "untrust", "any", "any", &(x + "<action>deny</action>")), regle("Suite", "trust", "untrust", "any", "any", "")]);
        contient(politique(&r, "regle 1\""), &["action deny", "dstaddr \"A_COMPLETER\""]);
        assert_eq!(r.blocages_perdus(), 1);
    }
}
#[test]
fn criteres_sans_equivalent() {
    for (x, m) in [
        ("<source-user><member>exemple\\compta</member></source-user>", "utilisateur"), ("<category><member>gambling</member></category>", "catégorie"), ("<hip-profiles><member>poste</member></hip-profiles>", "HIP"),
        ("<source-hip><member>poste</member></source-hip>", "HIP"), ("<schedule>journee</schedule>", "planning"),
    ] {
        let r = base(&[regle("R", "trust", "untrust", "any", "any", x)]);
        contient(&r.rapport(), &["ACCÈS ÉLARGI", m]);
        assert!(r.ouvertes() > 0);
        let r = base(&[regle("R", "trust", "untrust", "any", "any", &format!("{x}<action>drop</action>"))]);
        contient(politique(&r, "regle 1\""), &["dstaddr \"A_COMPLETER\""]);
    }
    let any = "<source-user><member>any</member></source-user><category><member>any</member></category><source-hip><member>any</member></source-hip>";
    let r = base(&[regle("R", "trust", "untrust", "any", "any", any)]);
    assert!(!r.rapport().contains("ACCÈS ÉLARGI"));
}
#[test]
fn objets_illisibles() {
    for x in ["Joker", "FR", "panw-highrisk-ip-list", "Inconnu"] {
        let r = base(&[regle("R", "trust", "untrust", "any", x, "")]);
        contient(&r.rapport(), &["ACCÈS ÉLARGI", x]);
        let r = base(&[regle("R", "trust", "untrust", "any", x, "<action>deny</action>")]);
        assert_eq!(r.blocages_perdus(), 1, "{x}");
    }
    // IPv6 seul : jamais « any ».
    let r = base(&[regle("R6", "trust", "untrust", "any", "Six", ""), regle("Mixte", "trust", "untrust", "any", "Six,198.51.100.7", "")]);
    fidele(&r);
    contient(&r.rapport(), &["1 (R6)"]);
    contient(politique(&r, "regle 2\""), &["dstaddr \"198.51.100.7\""]);
}
#[test]
fn objet_du_vsys_avant_le_commun() {
    let t = config(&format!("<rulebase>{}</rulebase>", regles(&[regle("R", "trust", "untrust", "Lan", "Groupe", "")])))
        .replace("<devices>", "<shared><address><entry name=\"Web\"><ip-netmask>198.51.100.9</ip-netmask></entry></address><address-group><entry name=\"Groupe\"><static><member>Web</member></static></entry></address-group></shared><devices>");
    let r = conv(&t);
    fidele(&r);
    contient(&r.fichiers[0].texte, &["edit \"Web_commun\"", "member \"Web_commun\"", "subnet 198.51.100.9 255.255.255.255"]);
}

/* ---------- NAT ---------- */

#[test]
fn redirection_zone_apres_nat() {
    let r = conv(&config(&format!("<rulebase>{DNAT}{}</rulebase>", regles(&[
        regle("Mauvaise zone", "untrust", "untrust", "any", "Pub", "<action>deny</action>"),
        regle("Publier", "untrust", "dmz", "any", "Pub", "<service><member>service-https</member></service>"),
    ]))));
    fidele(&r);
    let p = politiques(&r);
    // La règle « untrust vers untrust » ne voit pas ce flux : elle ne doit pas le bloquer.
    contient(p[0], &["regle 2", "action accept", "srcintf \"wan1\"", "dstintf \"dmz\"", "dstaddr \"VIP_Publier"]);
    contient(p[1], &["regle N1F", "action deny"]);
}
#[test]
fn redirection_atteinte_par_une_regle_large() {
    let r = conv(&config(&format!("<rulebase>{DNAT}{}</rulebase>", regles(&[regle("Large", "untrust", "dmz", "any", "any", "")]))));
    fidele(&r);
    contient(politiques(&r)[0], &["dstaddr \"VIP_", "action accept"]);
    // Aucune règle ne l'autorise : le blocage reste.
    let r = conv(&config(&format!("<rulebase>{DNAT}{}</rulebase>", regles(&[regle("Ailleurs", "trust", "untrust", "any", "any", "")]))));
    fidele(&r);
    contient(politiques(&r)[0], &["regle N1F", "action deny"]);
}
#[test]
fn redirection_sans_adresse_fixe() {
    let t = config(&format!("<rulebase>{}{}</rulebase>", DNAT.replace("<destination><member>Pub</member></destination>", "<destination><member>any</member></destination>"), regles(&[regle("P", "untrust", "dmz", "any", "any", "")])));
    contient(&conv(&t).rapport(), &["Redirection non convertie", "pas fixe"]);
}
fn nat_source(corps: &str) -> String {
    format!("<entry name=\"Sortie\"><from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source><destination><member>any</member></destination><service>any</service>{corps}</entry>")
}
#[test]
fn nat_source_et_exception() {
    let sortie = nat_source("<source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/1</interface><ip>203.0.113.2/29</ip></interface-address></dynamic-ip-and-port></source-translation>");
    let regle = regles(&[regle("Vers", "trust", "untrust", "any", "any", "")]);
    let r = conv(&config(&format!("<rulebase><nat><rules>{sortie}</rules></nat>{regle}</rulebase>")));
    fidele(&r);
    contient(politique(&r, "regle 1\""), &["nat enable"]);
    let r = conv(&config(&format!("<rulebase><nat><rules>{}{sortie}</rules></nat>{regle}</rulebase>", nat_source(""))));
    fidele(&r);
    assert!(!politique(&r, "regle 1\"").contains("nat enable"));
    let pool = sortie.replace("203.0.113.2/29", "203.0.113.5/29");
    let r = conv(&config(&format!("<rulebase><nat><rules>{pool}</rules></nat>{regle}</rulebase>")));
    fidele(&r);
    contient(&r.fichiers[0].texte, &["startip 203.0.113.5", "endip 203.0.113.5"]);
}
#[test]
fn nat_statique_dans_les_deux_sens() {
    let n = "<nat><rules><entry name=\"Un pour un\"><from><member>dmz</member></from><to><member>untrust</member></to><source><member>Web</member></source><destination><member>any</member></destination><service>any</service><source-translation><static-ip><translated-address>Pub</translated-address><bi-directional>yes</bi-directional></static-ip></source-translation></entry></rules></nat>";
    let r = conv(&config(&format!("<rulebase>{n}{}</rulebase>", regles(&[regle("Entre", "untrust", "dmz", "any", "Pub", "<service><member>service-http</member></service>"), regle("Sort", "dmz", "untrust", "Web", "any", "")]))));
    fidele(&r);
    contient(politique(&r, "regle 1\""), &["dstaddr \"VIP_", "srcintf \"wan1\""]);
    contient(politique(&r, "regle 2\""), &["poolname", "nat enable"]);
    let r = conv(&config(&format!("<rulebase>{}</rulebase>", n.replace(">yes<", ">no<"))));
    assert!(!r.fichiers[0].texte.contains("config firewall vip"));
}

/* ---------- vsys, Panorama, routes ---------- */

#[test]
fn plusieurs_vsys() {
    let t = config(&format!("<import><network><interface><member>ethernet1/1</member><member>ethernet1/2</member></interface></network></import><rulebase>{}</rulebase>", regles(&[regle("Un", "trust", "untrust", "any", "any", "")])))
        .replace("</vsys>", "<entry name=\"vsys2\"><import><network><interface><member>ethernet1/3</member></interface></network></import><zone><entry name=\"seul\"><network><layer3><member>ethernet1/3</member></layer3></network></entry></zone></entry></vsys>");
    assert_eq!(lit_panos::vsys(&t), ["vsys1", "vsys2"]);
    let r = conv(&t);
    contient(&r.rapport(), &["Seul « vsys1 » est converti. Non repris : vsys2"]);
    let r = convertir(&t, false, &Options { vdom: "vsys2".into(), ..Default::default() });
    contient(&r.rapport(), &["Seul « vsys2 » est converti", "Aucune règle de sécurité"]);
    assert!(!r.ir.ifaces.has("ethernet1/1"));
}
#[test]
fn panorama_annonce() {
    let r = conv(&config(&format!("<rulebase>{}</rulebase>", regles(&[regle("R", "trust", "untrust", "any", "any", "")]))).replace("<vsys><entry", "<deviceconfig><system><panorama-server>192.0.2.9</panorama-server></system></deviceconfig><vsys><entry"));
    contient(&r.rapport(), &["géré par Panorama"]);
    assert!(r.risques().next().is_some());
}
#[test]
fn tunnel_jamais_en_clair() {
    let t = config(&format!("<rulebase>{}</rulebase>", regles(&[regle("Site", "trust", "vpn", "any", "any", "")])))
        .replace("</ethernet>", "</ethernet><tunnel><units><entry name=\"tunnel.1\"/></units></tunnel>")
        .replace("</static-route>", "<entry name=\"site\"><interface>tunnel.1</interface><destination>10.99.0.0/16</destination></entry></static-route>")
        .replace("<entry name=\"vide\"/>", "<entry name=\"vpn\"><network><layer3><member>tunnel.1</member></layer3></network></entry>");
    let r = conv(&t);
    let routes = &r.fichiers.iter().find(|f| f.id == "routes").unwrap().texte;
    contient(routes, &["dst 10.99.0.0 255.255.0.0\n        set blackhole enable"]);
    contient(&r.rapport(), &["Routes par un tunnel non repris"]);
}
#[test]
fn interfaces_lues() {
    let t = config("").replace("</ethernet>", "<entry name=\"ethernet1/5\"><aggregate-group>ae1</aggregate-group></entry><entry name=\"ethernet1/6\"><aggregate-group>ae1</aggregate-group></entry><entry name=\"ethernet1/7\"><layer3><dhcp-client><enable>yes</enable></dhcp-client></layer3></entry></ethernet><aggregate-ethernet><entry name=\"ae1\"><layer3><lacp><enable>yes</enable></lacp><units><entry name=\"ae1.30\"><tag>30</tag><ip><entry name=\"192.0.2.1/25\"/></ip></entry></units></layer3></entry></aggregate-ethernet><loopback><units><entry name=\"loopback.1\"><ip><entry name=\"192.0.2.200\"/></ip></entry></units></loopback>");
    let r = conv(&t);
    let i = |n: &str| r.ir.ifaces.get(n).unwrap();
    assert_eq!((i("ae1").mode.as_str(), i("ae1").membres.len()), ("lacp", 2));
    assert_eq!((i("ae1.30").tag, i("ae1.30").parent.as_str()), (30, "ae1"));
    assert!(i("ethernet1/7").dhcp && i("ethernet1/7").wan);
    assert_eq!(i("loopback.1").ip.map(|x| x.1), Some(32));
}

/* ---------- adresse publiée, selon la zone d'entrée ---------- */

/// Redirection de `Pub` : zones d'entrée, source, adresse du serveur.
fn dnat(nom: &str, de: &str, src: &str, vers: &str) -> String {
    let m = |l: &str| l.split(',').map(|x| format!("<member>{x}</member>")).collect::<String>();
    format!("<entry name=\"{nom}\"><from>{}</from><to><member>untrust</member></to><source>{}</source><destination><member>Pub</member></destination><service>any</service><destination-translation><translated-address>{vers}</translated-address></destination-translation></entry>", m(de), m(src))
}
fn avec_nat(nats: &[String], l: &[String]) -> String {
    config(&format!("<rulebase><nat><rules>{}</rules></nat>{}</rulebase>", nats.concat(), regles(l)))
}
#[test]
fn serveur_publie_pour_l_interne_ferme_a_internet() {
    let r = conv(&avec_nat(&[dnat("Interne", "trust", "any", "Web")], &[regle("Publique", "trust,untrust", "untrust", "any", "Pub", "")]));
    fidele(&r);
    contient(&r.fichiers[0].texte, &["set srcintf-filter \"internal\" \"port4\""]);
    contient(politique(&r, "regle 1\""), &["dstintf \"wan1\"", "dstaddr \"Pub\"", "action accept"]);
    assert!(politiques(&r).iter().all(|p| !(p.contains("VIP_") && p.contains("wan1"))), "{}", r.fichiers[0].texte);
    // Adresse publiée citée par un groupe ou une plage : même résultat.
    for (x, objet) in [("Publiees", "<address-group><entry name=\"Publiees\"><static><member>Pub</member></static></entry></address-group>"), ("203.0.113.3-203.0.113.3", "")] {
        let t = avec_nat(&[dnat("Externe", "untrust", "any", "Web")], &[regle("Large", "any", "dmz", "any", x, "")]).replace("<rulebase>", &format!("{objet}<rulebase>"));
        let r = conv(&t);
        fidele(&r);
        let l: Vec<&str> = politiques(&r).into_iter().filter(|p| p.contains("regle 1\"")).collect();
        assert_eq!(l.len(), 1, "{l:#?}");
        contient(l[0], &["srcintf \"wan1\"", "dstaddr \"VIP_"]);
    }
}
#[test]
fn refus_vers_l_adresse_publique_garde() {
    let r = conv(&avec_nat(&[dnat("Externe", "untrust", "any", "Web")], &[regle("Stop", "trust,untrust", "any", "any", "Pub", "<action>deny</action>"), regle("Sortie", "trust", "untrust", "any", "any", "")]));
    fidele(&r);
    let p = politiques(&r);
    let i = p.iter().position(|p| p.contains("action deny") && p.contains("\"internal\"") && p.contains("dstaddr \"Pub\"") && p.contains("dstintf \"wan1\"")).expect("refus interne perdu");
    assert!(i < p.iter().position(|p| p.contains("regle 2\"")).unwrap());
}
#[test]
fn meme_adresse_deux_serveurs() {
    let t = avec_nat(&[dnat("Externe", "untrust", "any", "Web"), dnat("Interne", "trust", "any", "172.16.10.11")], &[regle("Tous", "trust,untrust", "dmz", "any", "Pub", "")]);
    let r = conv(&t);
    fidele(&r);
    assert!(r.risques().next().is_none());
    contient(&r.fichiers[0].texte, &["set srcintf-filter \"wan1\"", "set srcintf-filter \"internal\" \"port4\""]);
    // Sens de srcintf-filter confirmé à partir de FortiOS 7.4 seulement.
    let r = convertir(&t, false, &Options { ifaces: ifaces(), fortios: "7.2".into(), ..Default::default() });
    assert!(r.risques().any(|p| p.msg.contains("srcintf-filter")));
    // Même zone, sources différentes : FortiGate ne sait pas choisir.
    let r = conv(&avec_nat(&[dnat("A", "untrust", "198.51.100.0/24", "Web"), dnat("B", "untrust", "any", "172.16.10.11")], &[regle("Tous", "untrust", "dmz", "any", "Pub", "")]));
    assert!(r.risques().any(|p| p.msg.contains("mauvais serveur")), "{}", r.rapport());
}
#[test]
fn redirection_vers_un_nom_marque_sa_regle() {
    let r = conv(&avec_nat(&[dnat("Nom", "untrust", "any", "Site")], &[regle("Publier", "untrust", "dmz", "any", "Pub", "")]).replace("<address>", "<address><entry name=\"Site\"><fqdn>www.example.com</fqdn></entry>"));
    contient(&r.rapport(), &["Redirection non convertie", "\"Publier\"", "Flux coupé"]);
    contient(politique(&r, "regle 1\""), &["[A VERIFIER]"]);
}
#[test]
fn nat_source_partiel_decoupe() {
    let n = |nom: &str, src: &str, x: &str| nat_source(x).replace("name=\"Sortie\"", &format!("name=\"{nom}\"")).replace("<source><member>any</member></source>", &format!("<source><member>{src}</member></source>"));
    let ici = "<source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/1</interface></interface-address></dynamic-ip-and-port></source-translation>";
    let pool = "<source-translation><dynamic-ip-and-port><translated-address><member>Pub</member></translated-address></dynamic-ip-and-port></source-translation>";
    let r = conv(&avec_nat(&[n("Un", "10.0.0.9", pool), n("Autres", "Lan", ici)], &[regle("DNS", "trust,dmz", "untrust", "any", "any", ""), regle("Stop", "trust,dmz", "untrust", "any", "any", "<action>deny</action>")]));
    fidele(&r);
    assert!(!r.rapport().contains("ne concernait qu'une partie"));
    contient(politique(&r, "regle 1.1\""), &["srcaddr \"10.0.0.9\"", "poolname"]);
    contient(politique(&r, "regle 1.2\""), &["srcaddr \"Lan\"", "nat enable"]);
    let p = politique(&r, "regle 1.3\"");
    contient(p, &["srcaddr \"all\"", "\"dmz\"", "action accept"]);
    assert!(!p.contains("nat enable"));
}

/* ---------- critères inconnus, noms et groupes piégés, routes ---------- */

#[test]
fn champ_inconnu_jamais_ignore() {
    for x in ["<source-imei><member>123456789012345</member></source-imei>", "<source-device><member>Camera</member></source-device>", "<critere-futur><mode>strict</mode></critere-futur>"] {
        let r = base(&[regle("R", "trust", "untrust", "any", "any", x)]);
        contient(&r.rapport(), &["ACCÈS ÉLARGI", "critère « "]);
        assert!(r.ouvertes() > 0);
        let r = base(&[regle("R", "trust", "untrust", "any", "any", &format!("{x}<action>deny</action>"))]);
        assert_eq!(r.blocages_perdus(), 1, "{x}");
    }
    let r = base(&[regle("R", "trust", "untrust", "any", "any", "<source-imei><member>any</member></source-imei><devices/><log-setting>x</log-setting><option><disable-server-response-inspection>yes</disable-server-response-inspection></option>")]);
    assert!(!r.rapport().contains("ACCÈS ÉLARGI"));
}
#[test]
fn refus_par_port_annonce_plus_large() {
    let r = base(&[regle("R", "trust", "untrust", "any", "any", &(applis("ssh") + APPD + "<action>deny</action>"))]);
    contient(&r.rapport(), &["BLOCAGE ÉLARGI"]);
}
#[test]
fn noms_et_groupes_pieges() {
    let t = |g: &str, dst: &str, act: &str| conv(&config(&format!("<address-group>{g}</address-group><rulebase>{}</rulebase>", regles(&[regle("R", "trust", "untrust", "any", dst, act)]))).replace("<address>", "<address><entry name=\"A_COMPLETER\"><ip-netmask>198.51.100.8</ip-netmask></entry>"));
    let r = t("", "A_COMPLETER", "");
    fidele(&r);
    contient(politique(&r, "regle 1\""), &["dstaddr \"A_COMPLETER_objet\""]);
    let boucle = "<entry name=\"G1\"><static><member>G2</member><member>Web</member></static></entry><entry name=\"G2\"><static><member>G1</member></static></entry>";
    contient(&t(boucle, "G1", "").rapport(), &["ACCÈS ÉLARGI"]);
    assert_eq!(t(boucle, "G2", "<action>deny</action>").blocages_perdus(), 1);
}
#[test]
fn description_piegee() {
    let t = config(&format!("<rulebase>{}</rulebase>", regles(&[regle("R", "trust", "untrust", "any", "any", "<description>note\nconfig firewall policy\nedit 1</description>")])));
    fidele(&conv(&t));
}
#[test]
fn routes_perdues_ou_inertes() {
    let r = |x: &str| conv(&config("").replace("</static-route>", &format!("<entry name=\"essai\"><destination>10.8.0.0/16</destination>{x}</entry></static-route>")));
    let routes = |r: &Resultat| r.fichiers.iter().find(|f| f.id == "routes").unwrap().texte.clone();
    for x in ["<nexthop><next-vr>autre</next-vr></nexthop>", "<nexthop><fqdn>gw.example.com</fqdn></nexthop>"] {
        assert!(r(x).risques().any(|p| p.msg.contains("10.8.0.0/16")), "{x}");
    }
    for x in ["<route-table><no-install/></route-table>", "<option><no-install/></option>", "<route-table><multicast/></route-table>"] {
        let r = r(&format!("<nexthop><ip-address>172.16.10.8</ip-address></nexthop><interface>ethernet1/3</interface>{x}"));
        assert!(!routes(&r).contains("10.8.0.0"));
        contient(&r.rapport(), &["Route essai", "10.8.0.0/16"]);
    }
    let deux = config("").replace("<member>ethernet1/4</member></interface>", "</interface>").replace("</virtual-router>", "<entry name=\"isole\"><interface><member>ethernet1/4</member></interface></entry></virtual-router>");
    assert!(conv(&deux).risques().any(|p| p.msg.contains("tables de routage")));
}

/* ---------- NAT à plusieurs services, routes d'un vsys, groupes d'applications ---------- */

#[test]
fn nat_source_a_plusieurs_services() {
    let corps = "<source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/1</interface></interface-address></dynamic-ip-and-port></source-translation>";
    let services = "<service><entry name=\"S80\"><protocol><tcp><port>80</port></tcp></protocol></entry><entry name=\"S443\"><protocol><tcp><port>443</port></tcp></protocol></entry></service><service-group><entry name=\"Dans\"><members><member>S443</member></members></entry><entry name=\"Web\"><members><member>S80</member><member>Dans</member></members></entry></service-group>";
    let essai = |service: &str| {
        let nat = nat_source(corps).replace("<service>any</service>", service);
        conv(&config(&format!("{services}<rulebase><nat><rules>{nat}</rules></nat>{}</rulebase>", regles(&[regle("Vers", "trust", "untrust", "any", "any", "")]))))
    };
    // Groupe, groupe imbriqué ou liste : seuls ces ports sont traduits, jamais tout le trafic.
    for s in ["<service>Web</service>", "<service><member>S80</member><member>S443</member></service>"] {
        let r = essai(s);
        fidele(&r);
        for p in politiques(&r).iter().filter(|p| p.contains("nat enable")) {
            assert!(!p.contains("service \"ALL\""), "{s} : {p}");
        }
        assert!(politiques(&r).iter().any(|p| p.contains("nat enable")) && politiques(&r).iter().any(|p| p.contains("service \"ALL\"") && !p.contains("nat enable")), "{s}\n{}", r.fichiers[0].texte);
    }
}
#[test]
fn routes_du_vsys_choisi() {
    let vr = |nom: &str, ifs: &str, passerelle: &str| format!("<entry name=\"{nom}\"><interface>{ifs}</interface><routing-table><ip><static-route><entry name=\"d-{nom}\"><nexthop><ip-address>{passerelle}</ip-address></nexthop><destination>0.0.0.0/0</destination></entry><entry name=\"trou-{nom}\"><nexthop><discard/></nexthop><destination>198.51.100.0/24</destination></entry></static-route></ip></routing-table></entry>");
    let t = config("<import><network><interface><member>ethernet1/1</member><member>ethernet1/2</member></interface></network></import>")
        .replace("</vsys>", "<entry name=\"vsys2\"><import><network><interface><member>ethernet1/3</member></interface>IMPORT</network></import></entry></vsys>");
    let (a, b) = (t.find("<virtual-router>").unwrap(), t.find("</virtual-router>").unwrap());
    let avec = |vrs: &str, import: &str| {
        let t = format!("{}<virtual-router>{vrs}{}", &t[..a], &t[b..]).replace("IMPORT", import);
        convertir(&t, false, &Options { vdom: "vsys2".into(), ..Default::default() })
    };
    let routes = |r: &Resultat| r.fichiers.iter().find(|f| f.id == "routes").map_or(String::new(), |f| f.texte.clone());
    let un = vr("vr1", "<member>ethernet1/1</member><member>ethernet1/2</member>", "203.0.113.1");
    let r = avec(&(un.clone() + &vr("vr2", "<member>ethernet1/3</member>", "172.16.10.254")), "");
    contient(&routes(&r), &["172.16.10.254"]);
    assert!(!routes(&r).contains("203.0.113.1"));
    // Aucune table ne porte ses interfaces : celles du voisin ne sont pas prises.
    assert!(!routes(&avec("", "")).contains("set dst"));
    let r = avec(&un, "");
    assert!(!routes(&r).contains("set dst") && !routes(&r).contains("203.0.113.1"), "{}", routes(&r));
    contient(&r.rapport(), &["Aucune table de routage ne porte une interface de ce système virtuel"]);
    // Table importée par le système virtuel, sans interface : c'est la sienne.
    let r = avec(&(un + &vr("vr2", "", "172.16.10.254")), "<virtual-router><member>vr2</member></virtual-router>");
    contient(&routes(&r), &["172.16.10.254"]);
}
#[test]
fn groupe_d_applications_devient_ses_ports() {
    let groupes = "<application-group><entry name=\"Noms\"><members><member>dns</member><member>Admin</member></members></entry><entry name=\"Admin\"><members><member>ssh</member></members></entry></application-group>";
    let essai = |apps: &str, svc: &str| conv(&config(&format!("{groupes}<rulebase>{}</rulebase>", regles(&[regle("G", "trust", "untrust", "any", "any", &(applis(apps) + svc))]))));
    let r = essai("Noms,ping", APPD);
    fidele(&r);
    let p = politique(&r, "regle 1\"");
    contient(p, &["\"udp_53\"", "\"tcp_53\"", "\"tcp_22\"", "\"icmp_8\""]);
    assert!(!p.contains("\"ALL\""), "{p}");
    // Une application inconnue dans la liste : la règle s'ouvre, et le dit.
    let r = essai("Noms,inconnue-x", APPD);
    contient(&r.rapport(), &["ACCÈS ÉLARGI"]);
}

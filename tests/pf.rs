//! Sauvegardes pfSense et OPNsense vers FortiGate. Confs fictives : aucun vrai export n'a servi.

use sw1tch::{completer, convertir, detecter, lit_pf, masque, LigneIface, Options, Resultat};

const PF: &str = include_str!("../exemples/pfsense.xml");
const OPN: &str = include_str!("../exemples/opnsense.xml");
const IFS: &str = "<interfaces><wan><enable/><if>em0</if><ipaddr>203.0.113.2</ipaddr><subnet>29</subnet><gateway>GW</gateway></wan><lan><enable/><if>em1</if><ipaddr>10.0.0.1</ipaddr><subnet>24</subnet></lan><opt1><enable/><if>em2</if><descr>DMZ</descr><ipaddr>172.16.10.1</ipaddr><subnet>24</subnet></opt1></interfaces><gateways><gateway_item><interface>wan</interface><gateway>203.0.113.1</gateway><name>GW</name></gateway_item></gateways>";
const SANS: &str = "<system><webgui><protocol>https</protocol><noantilockout/></webgui><disablenatreflection>yes</disablenatreflection></system><nat><outbound><mode>disabled</mode></outbound></nat>";

fn ifaces() -> Vec<LigneIface> {
    [("WAN", "wan1", "203.0.113.2/29", true), ("LAN", "internal", "10.0.0.1/24", false), ("DMZ", "dmz", "172.16.10.1/24", false)].map(|x| LigneIface { src: x.0.into(), dst: x.1.into(), ip: x.2.into(), wan: x.3 }).to_vec()
}
fn conv(t: &str) -> Resultat {
    assert_eq!(detecter(t), Some(false));
    convertir(t, false, &Options { ifaces: ifaces(), ..Default::default() })
}
/// pfSense sans règle automatique ni NAT sortant.
fn pf(corps: &str) -> Resultat {
    conv(&format!("<pfsense>{SANS}{IFS}{corps}</pfsense>"))
}
fn opn(corps: &str) -> Resultat {
    conv(&format!("<opnsense>{SANS}{}{corps}</opnsense>", IFS.replace("<enable/>", "<enable>1</enable>")))
}
fn regle(corps: &str) -> String {
    format!("<rule>{corps}</rule>")
}
fn filtre(l: &[&str]) -> String {
    format!("<filter>{}</filter>", l.iter().map(|r| regle(r)).collect::<String>())
}
const TOUT: &str = "<source><any/></source><destination><any/></destination>";
fn politiques(r: &Resultat) -> Vec<&str> {
    let t = &r.fichiers[0].texte;
    t.split("config firewall policy").nth(1).map_or(vec![], |p| p.split("\nend").next().unwrap().split("    edit ").skip(1).collect())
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
    assert!(v.n > 0 && v.diffs.iter().all(|d| d.attendu), "{:#?}\n{}", v.diffs, r.fichiers[0].texte);
    assert_eq!(r.elargis(), 0);
}
#[track_caller]
fn nommee(r: &Resultat, l: &[&str]) {
    contient(&r.rapport(), l);
}
/// Position d'une politique d'après son commentaire.
#[track_caller]
fn rang(r: &Resultat, m: &str) -> usize {
    politiques(r).iter().position(|p| p.contains(m)).unwrap_or_else(|| panic!("« {m} » absent de :\n{}", r.fichiers[0].texte))
}

/* ---------- lecture du fichier ---------- */

#[test]
fn les_deux_produits_sont_reconnus() {
    assert_eq!(lit_pf::produit(PF), Some("pfSense"));
    assert_eq!(lit_pf::produit(OPN), Some("OPNsense"));
    assert_eq!(lit_pf::produit("<?xml version=\"1.0\"?><opnsense><a/></opnsense>"), Some("OPNsense"));
    assert_eq!(lit_pf::produit("<pfsenseur>"), None);
    assert_eq!(lit_pf::produit("config firewall policy\nend\n"), None);
}
#[test]
fn un_fichier_douteux_est_refuse_en_entier() {
    for (t, m) in [
        ("---- BEGIN config.xml ----\nVersion: x\n\nAAAA\n---- END config.xml ----\n".to_string(), "chiffrée"),
        (PF[..PF.len() / 2].to_string(), "coupé"),
        (PF.replace("</filter>", ""), "mal fermées"),
        (format!("{PF}{OPN}"), "plusieurs sauvegardes"),
        ("<?xml version=\"1.0\"?>\n<!DOCTYPE x [<!ENTITY a SYSTEM \"file:///etc/passwd\">]>\n<pfsense>&a;</pfsense>".into(), "DTD"),
        (format!("<pfsense>{}{}</pfsense>", "<a>".repeat(200), "</a>".repeat(200)), "profonde"),
        ("<pfsense>\n<x".into(), "jamais fermée"),
    ] {
        let r = conv(&t);
        assert!(r.vide(), "{m}");
        contient(&r.ir.issues[0].msg, &[m]);
    }
}
#[test]
fn entites_cdata_et_commentaires() {
    let r = pf(&filtre(&[&format!("<type>pass</type><interface>lan</interface>{TOUT}<descr><![CDATA[R&eacute;seau &amp; co]]></descr><!-- <disabled/> -->")]));
    assert_eq!(r.ir.rules[0].comment, "Réseau & co");
    assert!(r.ir.rules[0].on);
    let r = opn(&filtre(&[&format!("<type>pass</type><interface>lan</interface>{TOUT}<descr>a &#233; &#x26; b</descr>")]));
    assert_eq!(r.ir.rules[0].comment, "a é & b");
}
#[test]
fn aucun_secret_ne_sort() {
    let t = PF.replace("</pfsense>", "<ppps><ppp><if>pppoe0</if><type>pppoe</type><ports>igb0</ports><username>SECRET1</username><password>SECRET2</password></ppp></ppps><ipsec><phase1><ikeid>1</ikeid><interface>wan</interface><remote-gateway>198.51.100.9</remote-gateway><pre-shared-key>SECRET3</pre-shared-key><descr>Agence</descr></phase1><phase2><ikeid>1</ikeid><mode>tunnel</mode><localid><type>lan</type></localid><remoteid><type>network</type><address>10.99.0.0</address><netbits>24</netbits></remoteid></phase2></ipsec><cert><prv>SECRET4</prv></cert></pfsense>");
    let r = conv(&t);
    let tout = format!("{}{}{:?}", r.fichiers.iter().map(|f| f.texte.as_str()).collect::<String>(), r.rapport(), r.json());
    assert!(!tout.contains("SECRET") && !tout.contains("EMPREINTE"));
}
#[test]
fn le_masquage_refuse_ces_fichiers() {
    for t in [PF, OPN] {
        let (copies, m) = masque::masquer_lot(&[t.to_string()], false);
        assert!(copies.is_empty() && m.refus.len() == 1 && m.table.is_empty());
        contient(&m.refus[0].motif, &["pfSense ou OPNsense"]);
    }
}

/* ---------- exemples complets ---------- */

#[test]
fn exemple_pfsense() {
    let r = conv(PF);
    fidele(&r);
    let t = &r.fichiers[0].texte;
    // La règle associée vise la cible interne : elle est ramenée à l'adresse publique, avec son port interne.
    contient(t, &["set extip 203.0.113.4", "set mappedip \"172.16.10.10\"", "set extport 443", "set mappedport 8443", "pfSense regle 1 - NAT Site web"]);
    assert!(!t.contains("SNS regle"), "{t}");
    // Navigation après le blocage, administration avant.
    assert!(rang(&r, "Administration des serveurs") < rang(&r, "LAN vers DMZ interdit") && rang(&r, "LAN vers DMZ interdit") < rang(&r, "Navigation"));
    // Liste téléchargée : active, ouverte et signalée.
    contient(politiques(&r)[rang(&r, "Vers partenaires")], &["set dstaddr \"all\"", "[A VERIFIER]"]);
    assert_eq!(r.ouvertes(), 1);
    nommee(&r, &["ACCÈS ÉLARGI", "Partenaires", "Serveur DHCP LAN", "à confirmer avec un vrai export"]);
    let tout: String = r.fichiers.iter().map(|f| f.texte.as_str()).collect();
    contient(&tout, &["set dst 10.20.0.0 255.255.0.0", "set gateway 203.0.113.1", "set gateway 10.10.0.254"]);
}
#[test]
fn exemple_opnsense() {
    let r = conv(OPN);
    fidele(&r);
    // Le modèle récent d'abord, trié par séquence, puis l'ancien emplacement.
    assert!(rang(&r, "Sauvegarde des bases") < rang(&r, "Bases interdites") && rang(&r, "Bases interdites") < rang(&r, "Sortie du LAN"));
    contient(&r.fichiers[0].texte, &["OPNsense regle NAT1R - Site web", "set extip 203.0.113.2", "set mappedport 8443"]);
    assert_eq!(r.ouvertes(), 0, "{}", r.rapport());
}

/* ---------- ordre et sens ---------- */

#[test]
fn flottantes_quick_et_non_quick() {
    let f = |t: &str, q: &str, d: &str| format!("<type>{t}</type><interface>lan</interface><floating>yes</floating><direction>in</direction>{q}{TOUT}<descr>{d}</descr>");
    let l = |t: &str, d: &str| format!("<type>{t}</type><interface>lan</interface>{TOUT}<descr>{d}</descr>");
    let r = pf(&filtre(&[&l("block", "interface"), &f("pass", "", "lente1"), &f("block", "", "lente2"), &f("pass", "<quick>yes</quick>", "rapide")]));
    let ordre: Vec<&str> = r.ir.rules.iter().map(|x| x.comment.as_str()).collect();
    assert_eq!(ordre, ["rapide", "interface", "lente2", "lente1"]);
    fidele(&r);
}
#[test]
fn groupes_avant_interfaces() {
    let g = "<ifgroups><ifgroupentry><ifname>internes</ifname><members>lan opt1</members></ifgroupentry></ifgroups>";
    let r = pf(&format!("{g}{}", filtre(&[&format!("<type>pass</type><interface>lan</interface>{TOUT}<descr>lan</descr>"), &format!("<type>block</type><interface>internes</interface>{TOUT}<descr>groupe</descr>")])));
    assert_eq!(r.ir.rules[0].comment, "groupe");
    assert_eq!(r.ir.rules[0].sif, ["LAN", "DMZ"]);
}
#[test]
fn blocage_en_sortie_place_en_tete() {
    let r = pf(&filtre(&[&format!("<type>pass</type><interface>lan</interface>{TOUT}<descr>lan</descr>"), &format!("<type>block</type><interface>opt1</interface><floating>yes</floating><quick>yes</quick><direction>out</direction>{TOUT}<descr>sortie</descr>")]));
    assert_eq!((r.ir.rules[0].comment.as_str(), r.ir.rules[0].dif.as_slice(), r.ir.rules[0].pass), ("sortie", &["DMZ".to_string()][..], false));
    contient(politiques(&r)[0], &["set dstintf \"dmz\"", "set srcintf \"any\"", "set action deny"]);
}
#[test]
fn autorisation_en_sortie_sans_effet_mais_nommee() {
    let r = pf(&filtre(&[&format!("<type>pass</type><interface>opt1</interface><floating>yes</floating><direction>out</direction>{TOUT}<descr>dehors</descr>")]));
    assert!(politiques(&r).iter().all(|p| !p.contains("accept")));
    nommee(&r, &["autorise en sortie (dehors)"]);
}

/* ---------- règles que pf ignore, ou à moitié lisibles ---------- */

#[test]
fn ce_que_pf_ignore_n_est_pas_ecrit_mais_nomme() {
    let a = |d: &str| format!("<type>pass</type><interface>lan</interface><source><any/></source><destination><address>{d}</address></destination><descr>r {d}</descr>");
    let al = "<aliases><alias><name>Creux</name><type>host</type><address></address></alias><alias><name>Six</name><type>host</type><address>2001:db8::1</address></alias></aliases>";
    let r = pf(&format!("{al}{}", filtre(&[&a("Creux"), &a("Six"), &a("Inconnu"), &a("2001:db8::2"), &format!("<type>pass</type><interface>opt9</interface>{TOUT}<descr>r opt9</descr>")])));
    assert!(r.ir.rules.is_empty(), "{:?}", r.ir.rules);
    nommee(&r, &["« Creux » est vide", "« Six » n'a que des adresses IPv6", "« Inconnu » n'existe pas", "r 2001:db8::2", "opt9"]);
}
#[test]
fn condition_perdue_active_et_signalee() {
    let r = pf(&format!("<schedules><schedule><name>Bureau</name></schedule></schedules>{}", filtre(&[
        &format!("<type>pass</type><interface>lan</interface><os>Linux</os>{TOUT}"),
        &format!("<type>pass</type><interface>lan</interface><sched>Bureau</sched>{TOUT}"),
        "<type>pass</type><interface>lan</interface><protocol>udp</protocol><source><any/><port>5000</port></source><destination><any/></destination>",
    ])));
    assert_eq!(r.ouvertes(), 3, "{}", r.rapport());
    assert!(!r.fichiers[0].texte.contains("status disable"));
    nommee(&r, &["système du poste (Linux)", "Planning « Bureau »", "port source (5000)", "ACCÈS ÉLARGI"]);
}
#[test]
fn blocage_partiel_jamais_elargi() {
    let r = pf(&filtre(&[&format!("<type>block</type><interface>lan</interface><os>Linux</os>{TOUT}<descr>b</descr>"), &format!("<type>pass</type><interface>lan</interface>{TOUT}<descr>p</descr>")]));
    assert_eq!(r.blocages_perdus(), 1);
    assert_eq!(r.elargis(), 0);
}
#[test]
fn regle_desactivee_ipv6_et_double_pile() {
    let r = pf(&filtre(&[
        &format!("<type>pass</type><disabled/><interface>lan</interface>{TOUT}<descr>morte</descr>"),
        &format!("<type>pass</type><ipprotocol>inet6</ipprotocol><interface>lan</interface>{TOUT}<descr>six</descr>"),
        &format!("<type>pass</type><ipprotocol>inet46</ipprotocol><interface>lan</interface>{TOUT}<descr>deux</descr>"),
    ]));
    assert_eq!(r.ir.rules.len(), 2);
    contient(politiques(&r)[0], &["status disable", "morte"]);
    nommee(&r, &["« six »", "seule la partie IPv4"]);
}
#[test]
fn negation_alias_imbrique_et_ports() {
    let al = "<aliases><alias><name>A</name><type>host</type><address>10.0.0.5 B</address></alias><alias><name>B</name><type>network</type><address>10.0.0.64/28</address></alias><alias><name>P</name><type>port</type><address>Q 8000:8010</address></alias><alias><name>Q</name><type>port</type><address>22</address></alias></aliases>";
    let r = pf(&format!("{al}{}", filtre(&["<type>pass</type><interface>lan</interface><protocol>tcp/udp</protocol><source><address>A</address></source><destination><network>opt1</network><not/><port>P</port></destination><descr>n</descr>"])));
    fidele(&r);
    let t = &r.fichiers[0].texte;
    contient(t, &["set dstaddr-negate enable", "8000-8010", "set srcaddr \"A\""]);
    assert_eq!(r.ouvertes(), 0);
}
#[test]
fn alias_desactive_ou_protocole_inconnu() {
    let r = opn("<OPNsense><Firewall><Alias><aliases><alias><enabled>0</enabled><name>Off</name><type>host</type><content>10.0.0.9</content></alias></aliases></Alias><Filter><rules><rule><enabled>1</enabled><action>pass</action><interface>lan</interface><source_net>Off</source_net><destination_net>any</destination_net><description>x</description></rule><rule><enabled>1</enabled><action>pass</action><interface>lan</interface><protocol>zzz</protocol><description>y</description></rule></rules></Filter></Firewall></OPNsense>");
    assert_eq!(r.ir.rules.len(), 1);
    nommee(&r, &["« Off » est désactivé", "zzz"]);
    assert_eq!(r.ouvertes(), 1);
}

/* ---------- NAT ---------- */

const FWD: &str = "<source><any/></source><destination><network>wanip</network><port>8080</port></destination><protocol>tcp</protocol><target>172.16.10.10</target><local-port>80</local-port><interface>wan</interface>";
fn nat(regles: &str, reste: &str, f: &[&str]) -> Resultat {
    let s = SANS.split("<nat>").next().unwrap();
    conv(&format!("<pfsense>{s}{IFS}<nat><outbound><mode>disabled</mode></outbound>{regles}</nat>{reste}{}</pfsense>", filtre(f)))
}

#[test]
fn redirection_sans_regle_reste_fermee() {
    let r = nat(&regle(FWD), "", &[]);
    assert!(politiques(&r).iter().all(|p| !p.contains("action accept")), "{}", r.fichiers[0].texte);
    nommee(&r, &["Aucune règle ne l'autorisait"]);
}
#[test]
fn regle_large_vers_l_adresse_publique_ne_rattrape_pas_la_redirection() {
    // Sur pf, le flux redirigé ne vise plus wanip : cette règle ne le laisse pas passer.
    let r = nat(&regle(FWD), "", &["<type>pass</type><interface>wan</interface><source><any/></source><destination><network>wanip</network></destination><descr>large</descr>"]);
    let k = r.ir.rules.iter().position(|x| x.id == "NAT1F").expect("fin de redirection absente");
    assert!(!r.ir.rules[k].pass && k < r.ir.rules.iter().position(|x| x.comment == "large").unwrap());
    // Le reste de cette règle visait le pare-feu lui-même : l'écart est dit, et rien n'est ouvert en trop.
    assert_eq!(r.elargis(), 0);
    assert!(r.verif.as_ref().unwrap().diffs.iter().all(|d| !d.elargi && d.vers == "block"));
}
#[test]
fn bloquer_avant_d_autoriser_la_cible() {
    let v = |t: &str, s: &str, d: &str| format!("<type>{t}</type><interface>wan</interface><protocol>tcp</protocol><source>{s}</source><destination><address>172.16.10.10</address><port>80</port></destination><descr>{d}</descr>");
    let r = nat(&regle(FWD), "", &[&v("block", "<address>198.51.100.0/24</address>", "non"), &v("pass", "<any/>", "oui")]);
    fidele(&r);
    assert!(rang(&r, "- non") < rang(&r, "- oui"));
    contient(politiques(&r)[rang(&r, "- oui")], &["set action accept", "set srcintf \"wan1\""]);
    contient(&r.fichiers[0].texte, &["set extport 8080", "set mappedport 80"]);
}
#[test]
fn redirection_pass_ouvre_sans_regle() {
    let r = nat(&regle(&format!("{FWD}<associated-rule-id>pass</associated-rule-id>")), "", &[]);
    assert!(politiques(&r).iter().any(|p| p.contains("action accept") && p.contains("wan1")));
    fidele(&r);
}
#[test]
fn source_limitee_par_la_redirection() {
    let f = FWD.replace("<source><any/></source>", "<source><address>198.51.100.7</address></source>");
    let r = nat(&regle(&f), "", &["<type>pass</type><interface>wan</interface><protocol>tcp</protocol><source><any/></source><destination><address>172.16.10.10</address><port>80</port></destination><descr>oui</descr>"]);
    assert_eq!(r.ir.rules[0].src, ["198.51.100.7"]);
    fidele(&r);
}
#[test]
fn adresse_wan_recue_coupe_et_signale() {
    let t = format!("<pfsense>{}{}<nat><outbound><mode>automatic</mode></outbound>{}</nat>{}</pfsense>", SANS.split("<nat>").next().unwrap(), IFS.replace("<ipaddr>203.0.113.2</ipaddr><subnet>29</subnet><gateway>GW</gateway>", "<ipaddr>dhcp</ipaddr>"), regle(FWD),
        filtre(&["<type>pass</type><interface>wan</interface><protocol>tcp</protocol><source><any/></source><destination><address>172.16.10.10</address><port>80</port></destination><descr>oui</descr>"]));
    let l = [("WAN", "wan1", "", true), ("LAN", "internal", "10.0.0.1/24", false), ("DMZ", "dmz", "172.16.10.1/24", false)].map(|x| LigneIface { src: x.0.into(), dst: x.1.into(), ip: x.2.into(), wan: x.3 }).to_vec();
    let r = convertir(&t, false, &Options { ifaces: l, ..Default::default() });
    nommee(&r, &["adresse non fixe"]);
    assert!(!r.fichiers[0].texte.contains("config firewall vip"), "{}", r.fichiers[0].texte);
    assert_eq!(r.elargis(), 0);
}
#[test]
fn un_pour_un_dans_les_deux_sens() {
    let r = nat("<onetoone><external>203.0.113.5</external><source><address>172.16.10.20</address></source><destination><any/></destination><interface>wan</interface><descr>paire</descr></onetoone>", "", &[
        "<type>pass</type><interface>wan</interface><protocol>tcp</protocol><source><any/></source><destination><address>172.16.10.20</address><port>25</port></destination><descr>courrier</descr>",
        &format!("<type>pass</type><interface>opt1</interface>{TOUT}<descr>dmz</descr>")]);
    fidele(&r);
    contient(&r.fichiers[0].texte, &["set extip 203.0.113.5", "set mappedip \"172.16.10.20\"", "config firewall ippool", "set startip 203.0.113.5"]);
}
#[test]
fn nat_sortant_selon_le_mode() {
    let f = filtre(&[&format!("<type>pass</type><interface>lan</interface>{TOUT}<descr>lan</descr>")]);
    let s = SANS.split("<nat>").next().unwrap();
    let c = |n: &str| conv(&format!("<pfsense>{s}{IFS}<nat>{n}</nat>{f}</pfsense>"));
    contient(&c("").fichiers[0].texte, &["set nat enable"]);
    contient(&c("<outbound><mode>automatic</mode></outbound>").fichiers[0].texte, &["set nat enable"]);
    assert!(!c("<outbound><mode>disabled</mode></outbound>").fichiers[0].texte.contains("set nat enable"));
    let m = "<rule><interface>wan</interface><source><network>10.0.0.0/24</network></source><destination><any/></destination><target>203.0.113.6</target><target_subnet>32</target_subnet></rule>";
    let r = c(&format!("<outbound><mode>advanced</mode>{m}</outbound>"));
    contient(&r.fichiers[0].texte, &["set startip 203.0.113.6", "set ippool enable"]);
    // En mode automatique, une règle manuelle restée dans le fichier ne sert pas.
    assert!(!c(&format!("<outbound><mode>automatic</mode>{m}</outbound>")).fichiers[0].texte.contains("203.0.113.6"));
}

/* ---------- système ---------- */

#[test]
fn acces_d_administration_garde() {
    let s = "<system><webgui><protocol>https</protocol></webgui></system><nat><outbound><mode>disabled</mode></outbound></nat>";
    let r = conv(&format!("<pfsense>{s}{IFS}{}</pfsense>", filtre(&[&format!("<type>block</type><interface>lan</interface>{TOUT}")])));
    assert_eq!(r.ir.rules[0].id, "auto-admin");
    assert!(pf(&filtre(&[&format!("<type>block</type><interface>lan</interface>{TOUT}")])).ir.rules.iter().all(|x| x.id != "auto-admin"));
}
#[test]
fn reseaux_prives_et_bogons() {
    let t = format!("<pfsense>{SANS}{}{}</pfsense>", IFS.replace("<gateway>GW</gateway></wan>", "<gateway>GW</gateway><blockpriv/><blockbogons/></wan>"), filtre(&[&format!("<type>pass</type><interface>wan</interface>{TOUT}<descr>w</descr>")]));
    let r = conv(&t);
    assert_eq!(r.ir.rules[0].id, "auto-prives-wan");
    assert!(!r.ir.rules[0].pass);
    // La liste des bogons est inconnue : blocage perdu et dit.
    assert_eq!(r.blocages_perdus(), 1);
    // Une balise vide vaut « actif » sur pfSense, « inactif » sur OPNsense.
    assert!(!r.rapport().is_empty() && conv(&t.replace("pfsense>", "opnsense>").replace("<enable/>", "<enable>1</enable>")).ir.rules.iter().all(|x| x.id != "auto-prives-wan"));
}
#[test]
fn portail_captif_reste_ouvert_et_signale() {
    for f in ["", "<floating>yes</floating><quick>yes</quick><direction>in</direction>"] {
        let i = if f.is_empty() { "lan" } else { "" };
        let r = pf(&format!("<captiveportal><z><interface>lan</interface><enable/></z></captiveportal>{}", filtre(&[&format!("<type>pass</type><interface>{i}</interface>{f}{TOUT}<descr>p</descr>")])));
        nommee(&r, &["Portail captif sur LAN", "ACCÈS ÉLARGI"]);
        assert_eq!(r.ouvertes(), 1);
        assert!(politiques(&r).iter().any(|p| p.contains("action accept") && p.contains("set dstaddr \"all\"")), "{}", r.fichiers[0].texte);
    }
}
#[test]
fn un_tunnel_non_repris_ne_part_pas_en_clair() {
    let p = "<ipsec><phase1><ikeid>1</ikeid><interface>wan</interface><remote-gateway>198.51.100.9</remote-gateway><descr>Agence</descr></phase1><phase2><ikeid>1</ikeid><mode>tunnel</mode><localid><type>lan</type></localid><remoteid><type>network</type><address>10.99.0.0</address><netbits>24</netbits></remoteid></phase2></ipsec>";
    let r = pf(&format!("{p}{}", filtre(&[&format!("<type>pass</type><interface>lan</interface>{TOUT}<descr>lan</descr>")])));
    assert_eq!(r.ir.tunnels.len(), 1);
    let tout: String = r.fichiers.iter().map(|f| f.texte.as_str()).collect();
    contient(&tout, &["10.99.0.0"]);
    nommee(&r, &["Tunnel non créé", "méthode d'authentification absente"]);
    assert_eq!(r.elargis(), 0);
}
#[test]
fn les_autres_vpn_ne_partent_pas_en_clair() {
    let v = "<openvpn><openvpn-client><vpnid>1</vpnid><remote_network>10.98.0.0/24</remote_network></openvpn-client></openvpn><snmpd><syslocation>SALLE</syslocation></snmpd>";
    let r = pf(&format!("{v}{}", filtre(&["<type>pass</type><interface>openvpn</interface><source><any/></source><destination><any/></destination><descr>postes</descr>"])));
    assert!(r.ir.routes.iter().any(|x| x.blackhole && x.len == 24));
    // Le trafic qui sortait du VPN n'est ouvert nulle part ailleurs.
    assert!(politiques(&r).iter().all(|p| !p.contains("action accept") || p.contains("A_COMPLETER")), "{}", r.fichiers[0].texte);
    nommee(&r, &["OpenVPN", "10.98.0.0_24", "Section « snmpd »"]);
    let t = format!("<pfsense>{SANS}{}<staticroutes><route><network>10.97.0.0/16</network><gateway>VTI</gateway></route></staticroutes></pfsense>",
        IFS.replace("</interfaces>", "<opt2><enable/><if>ipsec1000</if></opt2></interfaces>").replace("</gateways>", "<gateway_item><interface>opt2</interface><gateway>192.0.2.9</gateway><name>VTI</name></gateway_item></gateways>"));
    let r = conv(&t);
    assert!(r.ir.routes.iter().any(|x| x.len == 16 && x.blackhole));
    nommee(&r, &["Routes par un tunnel non repris : 10.97.0.0/16 (OPT2)"]);
}
#[test]
fn interfaces_vlan_agregat_et_pppoe() {
    let t = "<pfsense><interfaces><wan><enable/><if>pppoe0</if><ipaddr>pppoe</ipaddr></wan><lan><enable/><if>lagg0.30</if><ipaddr>10.0.0.1</ipaddr><subnet>24</subnet></lan><opt1><if>em9</if><ipaddr>10.9.0.1</ipaddr><subnet>24</subnet></opt1></interfaces><vlans><vlan><if>lagg0</if><tag>30</tag><vlanif>lagg0.30</vlanif></vlan></vlans><laggs><lagg><members>em1,em2</members><proto>lacp</proto><laggif>lagg0</laggif></lagg></laggs><ppps><ppp><if>pppoe0</if><type>pppoe</type><ports>em0</ports></ppp></ppps></pfsense>";
    let r = conv(t);
    let i = |n: &str| r.ir.ifaces.get(n).unwrap_or_else(|| panic!("{n} absente"));
    assert_eq!((i("LAN").tag, i("LAN").parent.as_str()), (30, "lagg0"));
    assert_eq!((i("lagg0").membres.as_slice(), i("lagg0").mode.as_str()), (&["em1".to_string(), "em2".to_string()][..], "lacp"));
    assert!(i("WAN").pppoe.is_some() && i("WAN").wan && i("OPT1").off);
}
#[test]
fn le_tableau_garde_ce_que_dit_la_conf() {
    let l = completer(PF, false, "", &[(LigneIface { src: "WAN".into(), dst: "port1".into(), ..Default::default() }, None)]);
    assert_eq!((l[0].ip.as_str(), l[0].wan), ("203.0.113.2/29", true));
}

/* ---------- le modèle décide-t-il comme pf ? ---------- */

/// Règle de l'évaluateur : passe, flottante, quick, interface (vide : toutes), source, destination, port.
type R = (bool, bool, bool, &'static str, &'static str, &'static str, u16);
const EXT: &str = "203.0.113.2";
const SRV: &str = "172.16.10.10";
/// Redirection wanip:8080 vers SRV:80, et NAT un pour un 203.0.113.5 <-> 172.16.10.20.
fn traduire(ifc: &str, dst: &str, port: u16) -> (String, u16) {
    match (ifc, dst, port) {
        ("wan", EXT, 8080) => (SRV.into(), 80),
        ("wan", "203.0.113.5", p) => ("172.16.10.20".into(), p),
        _ => (dst.into(), port),
    }
}
/// Décision de pf, écrite à part du lecteur : la redirection, puis « quick » arrête, sinon la dernière gagne.
fn pf_decide(l: &[R], ifc: &str, src: &str, dst: &str, port: u16) -> bool {
    let (dst, port) = traduire(ifc, dst, port);
    let mut avis = false;
    for flottantes in [true, false] {
        for r in l.iter().filter(|r| r.1 == flottantes) {
            if (r.3.is_empty() || r.3 == ifc) && ["any", src].contains(&r.4) && ["any", dst.as_str()].contains(&r.5) && [0, port].contains(&r.6) {
                avis = r.0;
                if r.2 || !flottantes {
                    return avis;
                }
            }
        }
    }
    avis
}
fn modele_decide(ir: &sw1tch::modele::Ir, ifc: &str, src: &str, dst: &str, port: u16) -> bool {
    modele_vers(ir, ifc, src, dst, port)
}
/// Décision du modèle, interface de sortie comprise.
fn modele_vers(ir: &sw1tch::modele::Ir, ifc: &str, src: &str, dst: &str, port: u16) -> bool {
    let z = sw1tch::modele::Resolveur::new(ir);
    let ip = |s: &str| sw1tch::outils::ip2n(s).unwrap();
    let dans = |n: &[String], neg: bool, a: i64| z.cote(n, neg).iv.iter().any(|v| v.0 <= a && a <= v.1) || (n == ["any"] && !neg);
    let affiche = |k: &str| match k { "wan" => "WAN", "lan" => "LAN", _ => "DMZ" };
    let (nom, sortie) = (affiche(ifc), affiche(cote_de(dst)));
    ir.rules.iter().filter(|r| r.on && !r.vide && (r.dif.is_empty() || r.dif.iter().any(|i| i == sortie))).find(|r| {
        (r.sif.is_empty() || r.sif.iter().any(|i| i == nom)) && dans(&r.src, r.src_neg, ip(src)) && dans(&r.dst, r.dst_neg, ip(dst))
            && z.svcs(&r.svc).is_none_or(|a| a.iter().any(|a| a.p == 6 && a.a <= port as i64 && port as i64 <= a.b))
    }).is_some_and(|r| r.pass)
}
#[test]
fn le_modele_decide_comme_pf() {
    const POOL: [R; 9] = [
        (true, false, true, "wan", "any", SRV, 80),
        (false, false, true, "wan", "198.51.100.7", SRV, 0),
        (true, false, true, "wan", "any", EXT, 0),
        (false, false, true, "wan", "any", "any", 22),
        (true, false, true, "wan", "any", "172.16.10.20", 25),
        (true, true, false, "", "any", "any", 0),
        (false, true, false, "wan", "any", SRV, 80),
        (false, true, true, "", "198.51.100.8", "any", 0),
        (true, false, true, "lan", "any", "any", 80),
    ];
    let xml = |r: &R| {
        let a = |t: &str| if t == "any" { "<any/>".to_string() } else { format!("<address>{t}</address>") };
        let p = if r.6 > 0 { format!("<port>{}</port>", r.6) } else { String::new() };
        format!("<rule><type>{}</type><interface>{}</interface>{}{}<protocol>tcp</protocol><source>{}</source><destination>{}{p}</destination></rule>", if r.0 { "pass" } else { "block" }, r.3, if r.1 { "<floating>yes</floating><direction>in</direction>" } else { "" }, if r.1 && r.2 { "<quick>yes</quick>" } else { "" }, a(r.4), a(r.5))
    };
    let binat = "<onetoone><external>203.0.113.5</external><source><address>172.16.10.20</address></source><destination><any/></destination><interface>wan</interface></onetoone>";
    let (mut n, mut oui) = (0, 0);
    for (i, a) in POOL.iter().enumerate() {
        for (j, b) in POOL.iter().enumerate() {
            for (k, c) in POOL.iter().enumerate() {
                if i == j || j == k || i == k {
                    continue;
                }
                let l = [*a, *b, *c];
                let t = format!("<pfsense>{}{IFS}<nat><outbound><mode>disabled</mode></outbound>{}{binat}</nat><filter>{}</filter></pfsense>", SANS.split("<nat>").next().unwrap(), regle(FWD), l.iter().map(xml).collect::<String>());
                let ir = lit_pf::lire(&t, &[]);
                for ifc in ["wan", "lan"] {
                    for src in ["198.51.100.7", "198.51.100.8", "198.51.100.9"] {
                        for dst in [EXT, "203.0.113.5", SRV, "172.16.10.20", "192.0.2.50"] {
                            for port in [22, 25, 80, 8080] {
                                let (a, b) = (pf_decide(&l, ifc, src, dst, port), modele_decide(&ir, ifc, src, dst, port));
                                assert_eq!(a, b, "pf {a}, modèle {b} : {ifc} {src} vers {dst}:{port}\n{l:#?}\n{:#?}", ir.rules);
                                (n, oui) = (n + 1, oui + usize::from(a));
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(n == 504 * 120 && oui > n / 10 && oui < n, "{oui} sur {n}");
}

/* ---------- le site montre une vraie sortie ---------- */

#[test]
fn la_scene_du_site_est_une_vraie_sortie() {
    let site = include_str!("../site/index.html");
    let cas = site.split("id=\"cas2\"").nth(1).unwrap().split("id=\"cas3\"").next().unwrap();
    let lignes = |k: usize| -> Vec<String> {
        cas.split("<pre").nth(k).unwrap().split_once('>').unwrap().1.split("</pre>").next().unwrap().split("<span class=\"l").skip(1)
            .map(|l| l.split_once('>').unwrap().1.replace("</span>", "").replace("<b>", "").replace("</b>", "").replace("&lt;", "<").replace("&gt;", ">").trim().to_string()).collect()
    };
    let al = "<aliases><alias><name>POSTES</name><type>network</type><address>10.0.0.0/25</address></alias><alias><name>SRV_WEB</name><type>host</type><address>172.16.10.10</address></alias></aliases>";
    let r = convertir(&format!("<pfsense>{SANS}{}{al}<filter>{}</filter></pfsense>", IFS, lignes(1).concat()), false, &Options::default());
    let sortie: Vec<&str> = r.fichiers[0].texte.lines().map(str::trim).collect();
    for l in lignes(2) {
        assert!(sortie.contains(&l.as_str()), "« {l} » absent de :\n{}", r.fichiers[0].texte);
    }
    let annonce = cas.split("<span>Critère").nth(1).unwrap().split("</span>").next().unwrap();
    for p in annonce.split(". ") {
        nommee(&r, &[p.trim_end_matches('.').trim_start_matches(" non repris : ")]);
    }
}

/* ---------- relecture : blocages perdus sans être comptés ---------- */

const ALIAS_PF: &str = "<aliases><alias><name>VIDE</name><type>host</type><address></address></alias><alias><name>SIX</name><type>network</type><address>2001:db8::/32</address></alias></aliases>";
/// Règle OPNsense du modèle récent.
fn mvc(l: &[&str], alias: &str) -> Resultat {
    let r: String = l.iter().enumerate().map(|(k, x)| format!("<rule><enabled>1</enabled><sequence>{k}</sequence>{x}</rule>")).collect();
    opn(&format!("<OPNsense><Firewall><Alias><aliases>{alias}</aliases></Alias><Filter><rules>{r}</rules></Filter></Firewall></OPNsense>"))
}
fn bloque(d: &str) -> String {
    format!("<type>block</type><interface>lan</interface><source><any/></source><destination>{d}</destination><descr>non</descr>")
}
fn passe_tout() -> String {
    format!("<type>pass</type><interface>lan</interface>{TOUT}<descr>oui</descr>")
}

#[test]
fn quick_ecrit_sur_une_ancienne_regle_opnsense() {
    let l = [format!("<quick>0</quick>{}", passe_tout()), format!("<quick>0</quick>{}", bloque("<network>opt1</network>"))];
    let r = opn(&filtre(&[&l[0], &l[1]]));
    assert_eq!(r.ir.rules.iter().map(|x| x.comment.as_str()).collect::<Vec<_>>(), ["non", "oui"]);
    // pfSense ne lit « quick » que sur les flottantes.
    let r = pf(&filtre(&[&l[0], &l[1]]));
    assert_eq!(r.ir.rules.iter().map(|x| x.comment.as_str()).collect::<Vec<_>>(), ["oui", "non"]);
}
#[test]
fn direction_ecrite_sur_une_ancienne_regle_opnsense() {
    let r = opn(&filtre(&[&format!("<direction>out</direction>{}", passe_tout())]));
    assert!(r.ir.rules.is_empty());
    nommee(&r, &["autorise en sortie"]);
    let r = opn(&filtre(&[&format!("<direction>out</direction>{}", bloque("<any/>")), &passe_tout()]));
    assert_eq!((r.ir.rules[0].dif.as_slice(), r.ir.rules[0].sif.len(), r.ir.rules[0].pass), (&["LAN".to_string()][..], 0, false));
    assert!(r.ir.rules[1].pass);
    // Flottante sans direction : « in » sur OPNsense, les deux sens sur pfSense.
    let f = filtre(&[&format!("<floating>yes</floating><quick>yes</quick>{}", bloque("<any/>"))]);
    assert_eq!((opn(&f).ir.rules.len(), pf(&f).ir.rules.len()), (1, 2));
}
#[test]
fn alias_fournis_par_pfsense() {
    let r = pf(&filtre(&[&bloque("<address>_private4_</address>"), &passe_tout()]));
    fidele(&r);
    contient(politiques(&r)[0], &["set action deny", "set dstaddr \"_private4_\""]);
    assert_eq!(r.blocages_perdus(), 0);
    let r = pf(&filtre(&[&passe_tout().replace("<destination><any/>", "<destination><address>_private4_</address><not/>")]));
    contient(politiques(&r)[0], &["set action accept", "set dstaddr-negate enable"]);
    // Imbriqués, et versions à deux familles.
    let al = "<aliases><alias><name>INTERNES</name><type>network</type><address>_private46_ _loopback4_ _linklocal6_</address></alias></aliases>";
    let r = pf(&format!("{al}{}", filtre(&[&bloque("<address>INTERNES</address>"), &passe_tout()])));
    fidele(&r);
    let z = sw1tch::modele::Resolveur::new(&r.ir);
    assert_eq!(z.un("INTERNES").iv.len(), 4);
    assert!(!z.un("INTERNES").missing);
    // Une adresse de chaque plage réservée est bien couverte.
    let r = pf(&filtre(&[&bloque("<address>_reserved4_</address>"), &passe_tout()]));
    for a in ["0.0.0.1", "100.64.0.1", "192.0.0.1", "192.88.99.1", "198.19.0.1", "203.0.113.1", "239.0.0.1", "255.255.255.255"] {
        assert!(!modele_decide(&r.ir, "lan", "10.0.0.9", a, 80), "{a}");
    }
    assert!(modele_decide(&r.ir, "lan", "10.0.0.9", "9.9.9.9", 80));
}
#[test]
fn alias_fournis_par_opnsense() {
    let b = "<action>block</action><interface>lan</interface><destination_net>__opt1_network</destination_net>";
    let p = "<action>pass</action><interface>lan</interface>";
    for r in [opn(&filtre(&[&bloque("<network>__opt1_network</network>"), &passe_tout()])), mvc(&[b, p], "")] {
        fidele(&r);
        contient(politiques(&r)[0], &["set action deny", "set dstaddr \"Network_DMZ\""]);
    }
    let r = mvc(&[&b.replace("__opt1_network", "NETS"), p], "<alias><enabled>1</enabled><name>NETS</name><type>networkgroup</type><content>__opt1_network</content></alias>");
    fidele(&r);
    assert!(!modele_decide(&r.ir, "lan", "10.0.0.9", SRV, 80) && modele_decide(&r.ir, "lan", "10.0.0.9", "9.9.9.9", 80));
    // Tables remplies en marche : le blocage est compté comme perdu.
    for n in ["virusprot", "sshlockout", "bogons", "__captiveportal_zone_0"] {
        assert_eq!(mvc(&[&b.replace("__opt1_network", n), p], "").blocages_perdus(), 1, "{n}");
    }
}
#[test]
fn tout_sauf_un_alias_vide_vise_tout_le_monde() {
    for n in ["VIDE", "SIX", "_private6_"] {
        let r = pf(&format!("{ALIAS_PF}{}", filtre(&[&bloque(&format!("<address>{n}</address><not/>")), &passe_tout()])));
        assert_eq!((r.ir.rules[0].pass, r.ir.rules[0].dst[0].as_str()), (false, "any"), "{n}");
        fidele(&r);
        // Sans négation, rien ne lui correspond.
        let r = pf(&format!("{ALIAS_PF}{}", filtre(&[&bloque(&format!("<address>{n}</address>")), &passe_tout()])));
        assert_eq!((r.ir.rules.len(), r.blocages_perdus()), (1, 0), "{n}");
        nommee(&r, &["sans effet sur pfSense"]);
    }
    let al = "<alias><enabled>0</enabled><name>OLD</name><type>host</type><content>192.0.2.9</content></alias>";
    let r = mvc(&["<action>block</action><interface>lan</interface><destination_net>OLD</destination_net><destination_not>1</destination_not>", "<action>pass</action><interface>lan</interface>"], al);
    assert_eq!((r.ir.rules[0].pass, r.ir.rules[0].dst[0].as_str()), (false, "any"));
    // Une interface éteinte n'est pas un alias vide : le produit écarte la règle.
    let t = format!("<pfsense>{SANS}{}{}</pfsense>", IFS.replace("<opt1><enable/>", "<opt1>"), filtre(&[&bloque("<network>opt1</network><not/>"), &passe_tout()]));
    assert_eq!(conv(&t).ir.rules.len(), 1);
}
#[test]
fn un_element_vide_ne_fait_pas_perdre_la_liste() {
    let al = "<alias><enabled>1</enabled><name>VIDE</name><type>host</type><content></content></alias><alias><enabled>0</enabled><name>OLD</name><type>host</type><content>192.0.2.9</content></alias>";
    let b = |d: &str| format!("<action>block</action><interface>lan</interface><destination_net>{d}</destination_net>");
    let p = "<action>pass</action><interface>lan</interface>";
    let r = mvc(&[&b("opt1,VIDE"), &b("192.0.2.50,OLD"), p], al);
    fidele(&r);
    assert_eq!((r.ir.rules[0].dst.as_slice(), r.ir.rules[1].dst.as_slice()), (&["Network_DMZ".to_string()][..], &["192.0.2.50".to_string()][..]));
    nommee(&r, &["« VIDE » est vide", "« OLD » est désactivé"]);
    // Élément inconnu : le reste bloque toujours, et la perte est comptée.
    let r = mvc(&[&b("opt1,ZZZ"), p], al);
    assert_eq!((r.ir.rules[0].dst[0].as_str(), r.blocages_perdus()), ("Network_DMZ", 1));
    contient(politiques(&r)[0], &["set action deny", "Network_DMZ"]);
}
#[test]
fn un_blocage_non_compris_est_toujours_compte() {
    let p = passe_tout();
    for b in [
        bloque("<address>INCONNU</address>"),
        bloque("<address>INCONNU</address><not/>"),
        bloque("<any/>").replace("<interface>lan", "<interface>opt9"),
        bloque("<any/><port>PORTS</port>").replace("<source>", "<protocol>tcp</protocol><source>"),
        bloque("<any/>").replace("<source><any/>", "<protocol>tcp</protocol><source><any/><port>PORTS</port>"),
        bloque("<any/>").replace("<source>", "<protocol>zzz</protocol><source>"),
    ] {
        for r in [pf(&filtre(&[&b, &p])), opn(&filtre(&[&b, &p]))] {
            assert_eq!((r.blocages_perdus(), r.elargis()), (1, 0), "{b}\n{}", r.rapport());
        }
        // La même, en autorisation : jamais ouverte à tous.
        let a = b.replace("<type>block", "<type>pass");
        if !b.contains("zzz") {
            let r = pf(&filtre(&[&a]));
            assert!(r.ir.rules.is_empty(), "{a}");
            nommee(&r, &["Autorisation non écrite"]);
        }
    }
    // Désactivée : rien n'est perdu.
    assert_eq!(pf(&filtre(&[&format!("<disabled/>{}", bloque("<address>INCONNU</address>")), &p])).blocages_perdus(), 0);
}
#[test]
fn negation_de_any_et_ports_sans_protocole() {
    // Les deux produits ignorent « not » sur any.
    let r = pf(&filtre(&[&bloque("<any/><not/>"), &passe_tout()]));
    assert_eq!((r.ir.rules[0].pass, r.ir.rules[0].dst[0].as_str()), (false, "any"));
    // Un port ne compte qu'avec un protocole : pfSense suppose TCP s'il manque, OPNsense l'ignore.
    let b = bloque("<any/><port>22</port>");
    assert_eq!(pf(&filtre(&[&b])).ir.rules[0].svc, ["tcp_22"]);
    assert_eq!(opn(&filtre(&[&b])).ir.rules[0].svc, ["any"]);
}
#[test]
fn exclusion_d_interfaces() {
    let i = |l: &str, a: &str| format!("<action>{a}</action><interface>{l}</interface><interfacenot>1</interfacenot><description>r</description>");
    assert_eq!(mvc(&[&i("wan", "pass")], "").ir.rules[0].sif, ["LAN", "DMZ"]);
    // Plusieurs à la fois : le moteur écrit une règle « sauf elle » par interface, donc toutes.
    let r = mvc(&[&i("wan,lan,opt1", "pass")], "");
    assert_eq!((r.ouvertes(), r.ir.rules[0].sif.len()), (1, 0));
    nommee(&r, &["exclut plusieurs interfaces"]);
    let r = mvc(&[&i("wan,lan", "block")], "");
    assert_eq!((r.ir.rules[0].sif.len(), r.blocages_perdus()), (0, 0));
    // La seule interface active exclue : il ne reste rien, surtout pas « toutes ».
    let t = format!("<opnsense>{SANS}<interfaces><lan><enable>1</enable><if>em1</if><ipaddr>10.0.0.1</ipaddr><subnet>24</subnet></lan></interfaces><OPNsense><Firewall><Filter><rules><rule>{}</rule></rules></Filter></Firewall></OPNsense></opnsense>", i("lan", "pass"));
    assert!(conv(&t).ir.rules.is_empty());
}
#[test]
fn une_passerelle_imposee_limite_la_sortie() {
    let g = |g: &str| format!("<gateway>{g}</gateway>{}", passe_tout().replace("oui", "sortie"));
    let r = pf(&filtre(&[&g("GW")]));
    fidele(&r);
    contient(politiques(&r)[0], &["set dstintf \"wan1\"", "set action accept"]);
    nommee(&r, &["Passerelle imposée « GW »", "router policy"]);
    // Une règle plus bas vers la DMZ n'était jamais atteinte.
    let bas = "<type>pass</type><interface>lan</interface><source><any/></source><destination><network>opt1</network></destination><descr>bas</descr>";
    let r = pf(&filtre(&[&g("GW"), bas]));
    assert_eq!(r.ir.rules.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(), ["1", "1G", "2"]);
    assert!(!r.ir.rules[1].pass);
    // Groupe de passerelles, puis passerelle inconnue.
    let grp = "<gateways><gateway_group><name>SECOURS</name><item>GW|1</item></gateway_group></gateways>";
    assert_eq!(pf(&format!("{grp}{}", filtre(&[&g("SECOURS")]))).ir.rules[0].dif, ["WAN"]);
    let r = pf(&filtre(&[&g("PERDUE")]));
    assert_eq!(r.ouvertes(), 1);
    nommee(&r, &["ACCÈS ÉLARGI", "« PERDUE »"]);
    // Sur un blocage, les deux produits l'ignorent.
    assert!(pf(&filtre(&[&format!("<gateway>GW</gateway>{}", bloque("<any/>"))])).ir.rules[0].dif.is_empty());
}
#[test]
fn aucun_identifiant_d_adresse_de_page_ne_sort() {
    const U: &str = "https://lecteur:MotDePasse123@listes.example.com/a.txt";
    let tout = |r: &Resultat| format!("{}{}{:?}", r.fichiers.iter().map(|f| f.texte.as_str()).collect::<String>(), r.rapport(), r.json());
    for t in ["url", "host", "network", "networkgroup", "urltable", "urljson", "port", "url_ports", "zzz"] {
        let al = format!("<alias><enabled>1</enabled><name>LISTE</name><type>{t}</type><content>{U}</content></alias>");
        let r = mvc(&["<action>pass</action><interface>lan</interface><protocol>TCP</protocol><destination_net>LISTE</destination_net><destination_port>LISTE</destination_port>"], &al);
        assert!(!tout(&r).contains("MotDePasse") && !tout(&r).contains("lecteur"), "{t}");
        let al = format!("<aliases><alias><name>LISTE</name><type>{t}</type><address>{U}</address><url>{U}</url><aliasurl>{U}</aliasurl></alias></aliases>");
        let r = pf(&format!("{al}{}", filtre(&["<type>pass</type><interface>lan</interface><protocol>tcp</protocol><source><any/></source><destination><address>LISTE</address></destination>"])));
        assert!(!tout(&r).contains("MotDePasse") && !tout(&r).contains("lecteur"), "{t}");
    }
    // La même valeur, à tous les endroits que le rapport cite.
    let d = "<destination><any/></destination>";
    let regles: Vec<String> = ["os", "tag", "tagged", "dscp", "gateway", "sched", "statetype", "protocol", "interface", "icmptype", "type"].iter().map(|c| format!("<type>block</type><interface>lan</interface><source><any/></source>{d}<{c}>{U}</{c}>"))
        .chain([format!("<type>block</type><interface>lan</interface><protocol>icmp</protocol><icmptype>{U}</icmptype><source><any/></source>{d}"), format!("<type>block</type><interface>lan</interface><protocol>tcp</protocol><source><address>{U}</address><port>{U}</port></source><destination><network>{U}</network><port>{U}</port></destination>")]).collect();
    let f = filtre(&regles.iter().map(String::as_str).collect::<Vec<_>>());
    let autres = format!("<staticroutes><route><network>{U}</network><gateway>{U}</gateway></route><route><network>192.0.2.0/24</network><gateway>{U}</gateway></route></staticroutes><virtualip><vip><mode>{U}</mode><interface>x</interface><subnet>{U}</subnet></vip><vip><mode>{U}</mode><interface>wan</interface><subnet>203.0.113.6</subnet><subnet_bits>32</subnet_bits></vip></virtualip><nat><rule><interface>wan</interface><protocol>tcp</protocol><source><any/></source><destination><address>{U}</address><port>{U}</port></destination><target>{U}</target><local-port>{U}</local-port></rule><rule><interface>wan</interface><protocol>tcp</protocol><source><any/></source><destination><network>wanip</network><port>80</port></destination><target>{U}</target></rule><onetoone><external>{U}</external><source><address>{U}</address></source></onetoone></nat><gateways><defaultgw4>{U}</defaultgw4></gateways>");
    for r in [pf(&format!("{f}{autres}")), opn(&format!("{f}{autres}"))] {
        assert!(!tout(&r).contains("MotDePasse") && !tout(&r).contains("lecteur"), "{}", tout(&r).split("MotDePasse").next().unwrap().chars().rev().take(300).collect::<Vec<_>>().iter().rev().collect::<String>());
    }
}

/* ---------- quick, sens, négation, alias vide : la décision, depuis le XML ---------- */

/// Règle décrite à part du lecteur : action, flottante, quick écrit, sens écrit, interface, destination, négation.
type X = (bool, bool, Option<&'static str>, &'static str, &'static str, &'static str, bool);
#[derive(Clone, Copy, PartialEq, Debug)]
enum Forme {
    Pf,
    Ancienne,
    Recente,
}
fn cote_de(ip: &str) -> &'static str {
    if ip.starts_with("10.0.0.") { "lan" } else if ip.starts_with("172.16.10.") { "opt1" } else { "wan" }
}
/// L'adresse est-elle dans cet élément ? Un alias vide, désactivé ou IPv6 ne contient rien.
fn contenu(d: &str, ip: &str) -> bool {
    match d {
        "any" => true,
        "opt1" | "__opt1_network" => cote_de(ip) == "opt1",
        "_private4_" => cote_de(ip) != "wan",
        "VIDE" | "OLD" | "SIX" => false,
        x => x == ip,
    }
}
fn decide(l: &[X], f: Forme, de: &str, ip: &str) -> bool {
    let passage = |ifc: &str, sens: &str, defaut: bool| {
        let mut avis = defaut;
        for tour in [true, false] {
            for r in l {
                let flottante = if f == Forme::Recente { r.4.is_empty() } else { r.1 };
                let quick = match (f, r.2) {
                    (Forme::Pf, q) => !flottante || q.is_some(),
                    (_, Some(q)) => !q.is_empty() && q != "0",
                    (Forme::Ancienne, None) => !flottante,
                    (Forme::Recente, None) => true,
                };
                let direction = match (f, r.3) {
                    (Forme::Pf, _) if !flottante => "in",
                    (Forme::Pf, "") => "any",
                    (_, "") => "in",
                    (_, d) => d,
                };
                if flottante == tour && ["any", sens].contains(&direction) && (r.4.is_empty() || r.4 == ifc) && contenu(r.5, ip) != r.6 {
                    avis = r.0;
                    if quick {
                        return avis;
                    }
                }
            }
        }
        avis
    };
    passage(de, "in", false) && passage(cote_de(ip), "out", true)
}
#[test]
fn quick_sens_negation_et_alias_vides_comme_pf() {
    const POOL: [X; 13] = [
        (true, false, Some("0"), "", "lan", "any", false),
        (false, false, Some("0"), "", "lan", "opt1", false),
        (false, false, None, "out", "lan", "any", false),
        (true, false, None, "out", "lan", "any", false),
        (true, false, None, "", "opt1", "any", false),
        (false, false, None, "in", "lan", "VIDE", true),
        (true, false, Some("1"), "in", "lan", "OLD", true),
        (false, false, None, "", "lan", "VIDE", false),
        (false, false, None, "", "lan", "RESERVE", false),
        (true, false, None, "", "lan", "RESERVE", true),
        (false, true, Some("1"), "", "", "SIX", true),
        (false, true, None, "any", "opt1", SRV, false),
        (true, true, Some("yes"), "", "", "any", false),
    ];
    for f in [Forme::Pf, Forme::Ancienne, Forme::Recente] {
        let (mut n, mut oui, mut ecartes) = (0, 0, 0);
        for i in 0..POOL.len().pow(3) {
            let k = [i / 169, i / 13 % 13, i % 13];
            if k[0] == k[1] || k[1] == k[2] || k[0] == k[2] {
                continue;
            }
            let l = k.map(|k| {
                let mut r = POOL[k];
                if r.5 == "RESERVE" {
                    r.5 = if f == Forme::Pf { "_private4_" } else { "__opt1_network" };
                }
                r
            });
            let regles: String = l.iter().enumerate().map(|(k, r)| {
                let q = r.2.map_or(String::new(), |q| format!("<quick>{q}</quick>"));
                let (a, d) = (if r.0 { "pass" } else { "block" }, format!("<direction>{}</direction>", r.3));
                if f == Forme::Recente {
                    return format!("<rule><enabled>1</enabled><sequence>{k}</sequence><action>{a}</action>{q}{d}<interface>{}</interface><ipprotocol>inet</ipprotocol><protocol>any</protocol><source_net>any</source_net><destination_net>{}</destination_net><destination_not>{}</destination_not></rule>", r.4, r.5, u8::from(r.6));
                }
                let dst = if r.5 == "any" { "<any>1</any>".into() } else if r.5 == "opt1" { "<network>opt1</network>".into() } else { format!("<address>{}</address>", r.5) };
                format!("<rule><type>{a}</type>{q}{d}<interface>{}</interface>{}<source><any>1</any></source><destination>{dst}{}</destination></rule>", r.4, if r.1 { "<floating>yes</floating>" } else { "" }, if r.6 { "<not>1</not>" } else { "" })
            }).collect();
            let t = if f == Forme::Pf {
                format!("<pfsense>{SANS}{IFS}{}<filter>{regles}</filter></pfsense>", ALIAS_PF.replace("</aliases>", "<alias><name>OLD</name><type>host</type><address></address></alias></aliases>"))
            } else {
                let al = ["VIDE", "OLD", "SIX"].map(|n| format!("<alias><enabled>{}</enabled><name>{n}</name><type>host</type><content>{}</content></alias>", u8::from(n != "OLD"), match n { "OLD" => "192.0.2.50", "SIX" => "2001:db8::1", _ => "" })).concat();
                let (a, b) = if f == Forme::Recente { (String::new(), regles) } else { (regles, String::new()) };
                format!("<opnsense>{SANS}{}<filter>{a}</filter><OPNsense><Firewall><Alias><aliases>{al}</aliases></Alias><Filter><rules>{b}</rules></Filter></Firewall></OPNsense></opnsense>", IFS.replace("<enable/>", "<enable>1</enable>"))
            };
            let ir = lit_pf::lire(&t, &[]);
            // Une exception à un blocage de sortie est annoncée comme blocage perdu, pas traduite.
            if ir.rules.iter().any(|r| sw1tch::modele::manuel(&r.flags)) {
                assert!(ir.rules.iter().flat_map(|r| &r.flags).filter(|m| m.sev == "manual").all(|m| m.msg.contains("autre règle lève en partie")), "{t}");
                ecartes += 1;
                continue;
            }
            for (de, ip) in [("lan", SRV), ("lan", "192.0.2.50"), ("opt1", "10.0.0.9"), ("opt1", "192.0.2.50"), ("wan", "10.0.0.9"), ("wan", SRV)] {
                let (a, b) = (decide(&l, f, de, ip), modele_vers(&ir, de, "198.51.100.9", ip, 80));
                assert_eq!(a, b, "{f:?} : pf {a}, modèle {b} : {de} vers {ip}\n{l:#?}\n{:#?}", ir.rules);
                (n, oui) = (n + 1, oui + usize::from(a));
            }
        }
        assert!(n > 6000 && oui > n / 10 && ecartes < 400, "{f:?} {n} {oui} {ecartes}");
    }
}

/* ---------- DHCP ---------- */

const PLAGE: &str = "<range><from>10.0.0.100</from><to>10.0.0.199</to></range>";
/// Fichier des services réseau, vide s'il n'y en a pas.
fn reseau(r: &Resultat) -> &str {
    r.fichiers.iter().find(|f| f.id == "reseau").map_or("", |f| f.texte.as_str())
}
fn serveurs(r: &Resultat) -> usize {
    reseau(r).matches("set interface ").count()
}
fn isc(corps: &str) -> String {
    format!("<dhcpd><lan><enable/>{corps}</lan></dhcpd>")
}
fn fixe(mac: &str, ip: &str, nom: &str) -> String {
    format!("<staticmap><mac>{mac}</mac><ipaddr>{ip}</ipaddr><hostname>{nom}</hostname></staticmap>")
}
const M1: &str = "02:00:00:00:00:01";
const M2: &str = "02:00:00:00:00:02";
const M3: &str = "02:00:00:00:00:03";

#[test]
fn dhcp_isc_et_ses_valeurs_par_defaut() {
    // La balise vide suffit, sur OPNsense aussi : c'est ce qu'écrit sa conf d'usine.
    for r in [opn(&format!("<unbound><enable>1</enable></unbound>{}", isc(PLAGE))), pf(&format!("<unbound><enable/></unbound>{}", isc(PLAGE)))] {
        contient(reseau(&r), &["config system dhcp server", "set interface \"internal\"", "set netmask 255.255.255.0", "set default-gateway 10.0.0.1", "set dns-server1 10.0.0.1", "set lease-time 7200", "set start-ip 10.0.0.100", "set end-ip 10.0.0.199"]);
        assert!(serveurs(&r) == 1 && !reseau(&r).contains("mac-acl"), "{}", reseau(&r));
        nommee(&r, &["doit donc répondre au DNS sur « internal »", "Bail de 7200 secondes"]);
        assert!(!r.rapport().contains("Serveurs DHCP") && r.risques().count() == 0);
        assert_eq!(r.elargis(), 0);
    }
    // Sans service DNS local : les serveurs du système, IPv4 seulement.
    let r = conv(&format!("<opnsense>{}{}{}</opnsense>", SANS.replace("<system>", "<system><dnsserver>192.0.2.53</dnsserver><dnsserver>2001:db8::53</dnsserver><domain>example.com</domain>"), IFS.replace("<enable/>", "<enable>1</enable>"), isc(PLAGE)));
    contient(reseau(&r), &["set dns-server1 192.0.2.53", "set domain \"example.com\""]);
    assert!(!r.rapport().contains("répondre au DNS"));
}
#[test]
fn dhcp_isc_reglages_ecrits() {
    let c = format!("{PLAGE}<pool><range><from>10.0.0.210</from><to>10.0.0.220</to></range><dnsserver>192.0.2.99</dnsserver></pool><gateway>10.0.0.254</gateway><dnsserver>192.0.2.53</dnsserver><dnsserver>192.0.2.54</dnsserver><domain>lan.example.com</domain><defaultleasetime>3600</defaultleasetime><maxleasetime>9000</maxleasetime><ntpserver>192.0.2.12</ntpserver><winsserver>192.0.2.13</winsserver><netboot/><nextserver>10.0.0.5</nextserver><filename>pxe/start.0</filename>\
        <numberoptions><item><number>150</number><type>text</type><value>SECRET1</value></item></numberoptions><ddnsupdate/><ddnsdomainkey>SECRET2</ddnsdomainkey><omapikey>SECRET3</omapikey><failover_peerip>10.0.0.3</failover_peerip>{}{}<staticmap><cid>poste</cid><ipaddr>10.0.0.12</ipaddr></staticmap>", fixe(M1, "10.0.0.10", "imprimante"), fixe(M2, "10.0.9.10", "ailleurs"));
    let r = pf(&isc(&c));
    contient(reseau(&r), &["set start-ip 10.0.0.210", "set default-gateway 10.0.0.254", "set dns-server2 192.0.2.54", "set domain \"lan.example.com\"", "set lease-time 3600", "set ntp-server1 192.0.2.12", "set wins-server1 192.0.2.13", "set next-server 10.0.0.5", "set filename \"pxe/start.0\"", "set ip 10.0.0.10", &format!("set mac {M1}"), "set description \"imprimante\""]);
    assert!(!reseau(&r).contains(M2) && !reseau(&r).contains("192.0.2.99"));
    nommee(&r, &["options DHCP 150", "mises à jour DNS", "second serveur DHCP de secours", "durée maximale de bail", "1 réservation(s) par identifiant client", "réglages propres à la plage 10.0.0.210 à 10.0.0.220 (DNS)", "hors du réseau de l'interface"]);
    assert!(!format!("{}{}{:?}", reseau(&r), r.rapport(), r.json()).contains("SECRET"));
    // « none » : aucune passerelle annoncée.
    let r = pf(&isc(&format!("{PLAGE}<gateway>none</gateway>")));
    assert!(serveurs(&r) == 1 && !reseau(&r).contains("default-gateway"));
}
#[test]
fn dhcp_reserve_aux_machines_connues() {
    let connue = format!("<staticmap><mac>{M2}</mac></staticmap>");
    let ailleurs = format!("<opt1><enable/>{}</opt1>", fixe(M3, "172.16.10.30", "c"));
    for (mode, voisine) in [("<denyunknown/>", true), ("<denyunknown>enabled</denyunknown>", true), ("<denyunknown>class</denyunknown>", false)] {
        let r = pf(&isc(&format!("{PLAGE}{mode}{}{connue}", fixe(M1, "10.0.0.10", "a"))).replace("</dhcpd>", &format!("{ailleurs}</dhcpd>")));
        let t = reseau(&r);
        contient(t, &["set mac-acl-default-action block", M1]);
        assert_eq!(t.matches("set action assign").count(), if voisine { 2 } else { 1 }, "{mode}\n{t}");
        assert_eq!(t.contains(M3), voisine);
        nommee(&r, &["toute autre machine est refusée"]);
    }
    let r = pf(&isc(&format!("{PLAGE}<denyunknown>disabled</denyunknown>")));
    assert!(serveurs(&r) == 1 && !reseau(&r).contains("mac-acl"));
}
#[test]
fn dhcp_listes_de_machines() {
    // Liste d'admises, moins une refusée ; un début d'adresse ne s'écrit pas et reste refusé.
    let r = pf(&isc(&format!("{PLAGE}<mac_allow>{M1},{M2},02:aa:bb</mac_allow><mac_deny>{M2}</mac_deny>")));
    let t = reseau(&r);
    contient(t, &["set mac-acl-default-action block", M1, "set action assign"]);
    assert!(!t.contains(M2));
    nommee(&r, &["02:aa:bb"]);
    assert_eq!(r.risques().count(), 0);
    // Liste de refusées : une réservation est servie malgré tout, comme chez ISC.
    let r = pf(&isc(&format!("{PLAGE}<mac_deny>{M1},{M2}</mac_deny>{}", fixe(M1, "10.0.0.10", "a"))));
    let t = reseau(&r);
    assert!(!t.contains("mac-acl") && t.matches(M1).count() == 1 && t.matches("set action block").count() == 1, "{t}");
    // Un début d'adresse refusé ne peut pas être tenu : le serveur reste, et c'est dit avec le code 2.
    let r = pf(&isc(&format!("{PLAGE}<mac_deny>02:aa:bb</mac_deny>")));
    assert!(serveurs(&r) == 1 && r.risques().count() == 1);
    nommee(&r, &["ACCÈS ÉLARGI", "02:aa:bb"]);
    // Une plage réservée à côté d'une plage libre : la première n'est pas ouverte à tous.
    let r = pf(&isc(&format!("{PLAGE}<pool><range><from>10.0.0.210</from><to>10.0.0.220</to></range><denyunknown/></pool>")));
    assert!(!reseau(&r).contains("10.0.0.210") && reseau(&r).contains("10.0.0.100"));
    nommee(&r, &["10.0.0.210 à 10.0.0.220"]);
    let r = pf(&isc(&format!("{PLAGE}<staticarp/>")));
    assert_eq!(r.risques().count(), 1);
    nommee(&r, &["Static ARP"]);
}
#[test]
fn dhcp_arrete_ou_externe_n_est_pas_ecrit() {
    let r = pf(&format!("<dhcpd><lan>{PLAGE}</lan><opt7><enable/>{PLAGE}</opt7></dhcpd>"));
    assert_eq!(serveurs(&r), 0);
    nommee(&r, &["Désactivé à l'origine", "Son interface n'existe plus"]);
    let r = pf("<dhcpd><wan><enable/><range><from>203.0.113.3</from><to>203.0.113.4</to></range></wan></dhcpd>");
    assert_eq!(serveurs(&r), 0);
    nommee(&r, &["interface externe"]);
    let r = pf(&isc("<range><from>10.0.5.1</from><to>10.0.5.9</to></range>"));
    assert_eq!(serveurs(&r), 0);
    nommee(&r, &["Plage 10.0.5.1 à 10.0.5.9 hors du réseau"]);
}
#[test]
fn dhcp_kea_de_pfsense_lit_les_memes_reglages() {
    let r = pf(&format!("<dhcpbackend>kea</dhcpbackend><kea><custom_kea_config>SECRET</custom_kea_config></kea>{}", isc(&format!("{PLAGE}<denyunknown>class</denyunknown><mac_allow>{M1}</mac_allow>{}{}", fixe(M1, "", "a"), fixe(M2, "", "b")))));
    // Kea exige les deux conditions, là où ISC se contente d'une.
    assert!(serveurs(&r) == 1 && reseau(&r).contains(M1) && !reseau(&r).contains(M2), "{}", reseau(&r));
    nommee(&r, &["réglages Kea libres"]);
    assert!(!r.rapport().contains("SECRET"));
}
fn kea(general: &str, sous: &str, reste: &str) -> String {
    format!("<OPNsense><Kea><dhcp4><general><enabled>1</enabled><interfaces>lan,opt1</interfaces>{general}</general><subnets><subnet4 uuid=\"k1\"><subnet>10.0.0.0/24</subnet>{sous}</subnet4></subnets>{reste}</dhcp4></Kea></OPNsense>")
}
#[test]
fn dhcp_kea_d_opnsense() {
    let corps = "<pools>10.0.0.100 - 10.0.0.150\n10.0.0.192/28</pools><option_data><routers>10.0.0.1</routers><domain_name_servers>192.0.2.53,192.0.2.54</domain_name_servers><domain_name>example.com</domain_name><domain_search>example.com</domain_search></option_data>";
    let res = format!("<reservations><reservation uuid=\"r1\"><subnet>k1</subnet><ip_address>10.0.0.10</ip_address><hw_address>02-00-00-00-00-01</hw_address><hostname>nas</hostname></reservation><reservation uuid=\"r2\"><subnet>autre</subnet><ip_address>10.0.0.11</ip_address><hw_address>{M2}</hw_address></reservation></reservations>");
    let r = opn(&kea("<valid_lifetime>4000</valid_lifetime>", corps, &res));
    let t = reseau(&r);
    contient(t, &["set end-ip 10.0.0.150", "set start-ip 10.0.0.192", "set end-ip 10.0.0.207", "set dns-server2 192.0.2.54", "set lease-time 4000", "set default-gateway 10.0.0.1", M1, "\"nas\""]);
    assert!(!t.contains(M2));
    nommee(&r, &["domaines de recherche"]);
    // Kea n'annonce rien de lui-même.
    let r = opn(&kea("", "<pools>10.0.0.100-10.0.0.150</pools>", ""));
    assert!(serveurs(&r) == 1 && !reseau(&r).contains("default-gateway") && !reseau(&r).contains("dns-server"));
    for (g, s, m) in [("<manual_config>1</manual_config>", "", "absent de la sauvegarde"), ("", "<interface>lan</interface><match_code>60</match_code>", "il aurait servi tout le monde")] {
        let r = opn(&kea(g, &format!("<pools>10.0.0.100-10.0.0.150</pools>{s}"), ""));
        assert_eq!(serveurs(&r), 0);
        nommee(&r, &[m]);
    }
    let r = opn(&kea("", corps, "").replace("<enabled>1", "<enabled>0"));
    assert_eq!(serveurs(&r), 0);
    nommee(&r, &["Désactivé à l'origine"]);
}
#[test]
fn dhcp_machines_d_une_interface_eteinte_ou_absente() {
    let eteinte = "<opt2><if>em3</if><ipaddr>172.16.20.1</ipaddr><subnet>24</subnet></opt2></interfaces>";
    let corps = format!("<dhcpd><lan><enable/>{PLAGE}<denyunknown/>{}</lan><opt2><enable/>{}</opt2><opt9><enable/>{}</opt9></dhcpd>", fixe(M1, "10.0.0.10", "a"), fixe(M2, "172.16.20.5", "b"), fixe(M3, "172.16.90.5", "c"));
    for (racine, ifs) in [("pfsense", IFS.to_string()), ("opnsense", IFS.replace("<enable/>", "<enable>1</enable>"))] {
        let r = conv(&format!("<{racine}>{SANS}{}{corps}</{racine}>", ifs.replace("</interfaces>", eteinte)));
        contient(reseau(&r), &["mac-acl-default-action block", M1]);
        assert!(!reseau(&r).contains(M2) && !reseau(&r).contains(M3) && !reseau(&r).contains("set action assign"), "{}", reseau(&r));
        nommee(&r, &["non admises", M2, M3]);
    }
}
#[test]
fn dhcp_domaine_ecrit_tel_quel_ou_nomme() {
    for (d, ecrit) in [("lan.example.com", true), ("mon_domaine.lan", false), ("une-tres-longue-zone.interne.example.com", false)] {
        let r = pf(&isc(&format!("{PLAGE}<domain>{d}</domain>")));
        assert_eq!(reseau(&r).contains("set domain"), ecrit, "{d}");
        assert_eq!(r.rapport().contains(&format!("Domaine « {d} » non écrit")), !ecrit);
    }
}
#[test]
fn dhcp_bail_ramene_aux_limites() {
    for (lu, ecrit) in [("120", 300), ("99999999", 8_640_000), ("99999999999999999999", 8_640_000)] {
        let r = pf(&isc(&format!("{PLAGE}<defaultleasetime>{lu}</defaultleasetime>")));
        contient(reseau(&r), &[&format!("set lease-time {ecrit}\n")]);
        nommee(&r, &["hors des limites du FortiGate"]);
        assert!(!r.rapport().contains("bail non lue") && !r.rapport().contains("9223372036854775807"));
    }
}
#[test]
fn dhcp_trop_de_reservations() {
    let l = |n: usize| (0..n).map(|k| format!("<staticmap><mac>02:00:00:00:01:{k:02x}</mac><ipaddr>10.0.0.{}</ipaddr></staticmap>", k + 2)).collect::<String>();
    let p = "<range><from>10.0.0.250</from><to>10.0.0.254</to></range>";
    assert!(pf(&isc(&format!("{p}{}", l(201)))).rapport().contains("201 machines dans la liste"));
    assert!(!pf(&isc(&format!("{p}{}", l(200)))).rapport().contains("machines dans la liste"));
}
#[test]
fn dhcp_adresses_a_ne_jamais_donner() {
    let r = opn(&kea("", "<pools>10.0.0.0/24</pools>", &format!("<reservations><reservation><subnet>k1</subnet><ip_address>10.0.0.1</ip_address><hw_address>{M1}</hw_address></reservation></reservations>")));
    assert!(reseau(&r).contains("start-ip 10.0.0.2\n") && reseau(&r).contains("end-ip 10.0.0.254\n") && reseau(&r).matches("start-ip").count() == 1 && !reseau(&r).contains(M1), "{}", reseau(&r));
    nommee(&r, &["elles sont retirées", "Réservation de 10.0.0.1"]);
    // Le pare-feu au milieu : une plage de chaque côté.
    let lignes = ifaces().into_iter().map(|l| LigneIface { ip: l.ip.replace("10.0.0.1/", "10.0.0.50/"), ..l }).collect();
    let conf = format!("<opnsense>{SANS}{}{}</opnsense>", IFS.replace("<enable/>", "<enable>1</enable>").replace("10.0.0.1<", "10.0.0.50<"), kea("", "<pools>10.0.0.0/25</pools>", ""));
    let r = convertir(&conf, false, &Options { ifaces: lignes, ..Default::default() });
    contient(reseau(&r), &["start-ip 10.0.0.1\n", "end-ip 10.0.0.49\n", "start-ip 10.0.0.51\n", "end-ip 10.0.0.127\n"]);
}
#[test]
fn dhcp_meme_machine_deux_fois() {
    let r = pf(&isc(&format!("{PLAGE}{}{}", fixe(M1, "10.0.0.10", "a"), fixe(M1, "10.0.0.11", "b"))));
    assert!(reseau(&r).contains("10.0.0.10\n") && !reseau(&r).contains("10.0.0.11"));
    nommee(&r, &["Réservation de 10.0.0.11", "cette machine a déjà 10.0.0.10", "chaque poste reçoit bien son adresse"]);
}
#[test]
fn dhcp_dnsmasq_le_refus_l_emporte() {
    let r = opn(&dnsmasq(&format!("{PLAGE_DM}<dhcp><reply_delay>5</reply_delay></dhcp><hosts><ip>10.0.0.10</ip><hwaddr>{M1}</hwaddr></hosts><hosts><hwaddr>{M1}</hwaddr><ignore>1</ignore></hosts>")));
    assert!(reseau(&r).contains("set action block") && !reseau(&r).contains("10.0.0.10\n"), "{}", reseau(&r));
    nommee(&r, &["le refus l'emporte", "reply_delay"]);
    // Adresse incomplète refusée : impossible à tenir, dit avec le code 2.
    let r = opn(&dnsmasq(&format!("{PLAGE_DM}<hosts><hwaddr>02:aa:bb:*:*:*</hwaddr><ignore>1</ignore></hosts>")));
    assert_eq!(r.risques().count(), 1);
}
#[test]
fn dhcp_listes_differentes_selon_la_plage() {
    let deux = |a: &str, b: &str| pf(&isc(&format!("{PLAGE}{a}<pool><range><from>10.0.0.210</from><to>10.0.0.220</to></range>{b}</pool>")));
    let r = deux(&format!("<mac_allow>{M1}</mac_allow>"), &format!("<mac_allow>{M2}</mac_allow>"));
    contient(reseau(&r), &["mac-acl-default-action block", M1, M2]);
    nommee(&r, &["Chaque plage avait sa propre liste"]);
    for m in [M1, "02:aa:bb"] {
        let r = deux("", &format!("<mac_deny>{m}</mac_deny>"));
        assert!(!reseau(&r).contains("set action block") && r.risques().count() == 0);
        nommee(&r, &["Machines refusées sur une partie des plages seulement", m, "À vérifier si des règles dépendent de ces adresses"]);
    }
}
#[test]
fn dhcp_class_et_liste_de_machines() {
    let corps = |liste: &str| format!("<dhcpd><lan><enable/>{PLAGE}<denyunknown>class</denyunknown><mac_allow>{liste}</mac_allow>{}</lan><opt1><enable/>{}</opt1></dhcpd>", fixe(M1, "", "a"), fixe(M2, "", "b"));
    // ISC : déclarée ici, ou bien listée et déclarée ailleurs ; listée sans être déclarée ne suffit pas.
    let r = pf(&corps(&format!("{M2},{M3}")));
    assert!(reseau(&r).contains(M1) && reseau(&r).contains(M2) && !reseau(&r).contains(M3), "{}", reseau(&r));
    nommee(&pf(&corps("02:aa:bb")), &["début d'adresse MAC (02:aa:bb)"]);
}
#[test]
fn dhcp_service_sans_plage_laisse_la_place() {
    let r = opn(&format!("{}{}", kea("", "<pools/><allocator>random</allocator><ping_check>1</ping_check>", ""), isc(PLAGE)));
    assert!(serveurs(&r) == 1 && reseau(&r).contains("10.0.0.100"));
    nommee(&r, &["celui de ISC est repris, celui de Kea ne l'est pas (aucune plage utilisable)"]);
    let r = opn(&kea("", "<pools>10.0.0.100-10.0.0.150</pools><allocator>random</allocator><ping_check>1</ping_check>", ""));
    nommee(&r, &["allocator", "ping_check"]);
}
/// Un service qui tient l'interface sans être écrit ne laisse pas l'ancien ISC l'ouvrir à tous.
fn isc_reste_ecarte(tenant: &str, nom: &str, raison: &str) {
    let r = opn(&format!("{tenant}{}", isc(PLAGE)));
    assert!(serveurs(&r) == 0, "{}", reseau(&r));
    nommee(&r, &[&format!("sur cette interface : {nom} et ISC"), raison, "celui de ISC ne prend pas sa place", "Vérifier lequel répondait"]);
}
#[test]
fn dhcp_kea_reserve_a_une_option_ecarte_isc() {
    isc_reste_ecarte(&kea("", "<pools>10.0.0.20-10.0.0.30</pools><interface>lan</interface><match_code>60</match_code>", ""), "Kea", "option DHCP précise");
}
#[test]
fn dhcp_kea_regle_a_la_main_ecarte_isc() {
    isc_reste_ecarte(&kea("<manual_config>1</manual_config>", "<pools>10.0.0.20-10.0.0.30</pools>", ""), "Kea", "réglé à la main");
}
#[test]
fn dhcp_dnsmasq_sans_reservation_lue_ecarte_isc() {
    isc_reste_ecarte(&dnsmasq("<dhcp_ranges><interface>lan</interface><start_addr>10.0.0.0</start_addr><mode>static</mode></dhcp_ranges>"), "dnsmasq", "que des réservations");
}
#[test]
fn dhcp_kea_avec_une_seule_reservation_ecarte_isc() {
    isc_reste_ecarte(&kea("", "<pools/>", &format!("<reservations><reservation><subnet>k1</subnet><ip_address>10.0.0.10</ip_address><hw_address>{M1}</hw_address></reservation></reservations>")), "Kea", "aucune plage utilisable");
}
#[test]
fn dhcp_class_nomme_la_machine_d_une_interface_eteinte() {
    let r = pf(&format!("<dhcpd><lan><enable/>{PLAGE}<denyunknown>class</denyunknown><mac_allow>{M1}</mac_allow></lan><opt9><enable/>{}{}</opt9></dhcpd>", fixe(M1, "", "a"), fixe(M2, "", "b")));
    assert!(!reseau(&r).contains(M1));
    nommee(&r, &[&format!("non admises : {M1}.")]);
}
fn dnsmasq(corps: &str) -> String {
    format!("<dnsmasq><enable>1</enable><port>53053</port><interface>lan</interface>{corps}</dnsmasq>")
}
const PLAGE_DM: &str = "<dhcp_ranges><interface>lan</interface><start_addr>10.0.0.100</start_addr><end_addr>10.0.0.199</end_addr></dhcp_ranges>";
#[test]
fn dhcp_dnsmasq_d_opnsense() {
    let corps = format!("{PLAGE_DM}<dhcp_ranges><interface>lan</interface><start_addr>::1000</start_addr><constructor>lan</constructor></dhcp_ranges>\
        <hosts uuid=\"h1\"><host>nas</host><ip>10.0.0.10</ip><hwaddr>{M1}</hwaddr></hosts><hosts uuid=\"h2\"><host>intrus</host><hwaddr>{M2}</hwaddr><ignore>1</ignore></hosts><hosts uuid=\"h3\"><host>dns-seul</host><ip>10.0.0.77</ip></hosts>");
    let r = opn(&dnsmasq(&corps));
    let t = reseau(&r);
    contient(t, &["set default-gateway 10.0.0.1", "set dns-server1 10.0.0.1", "set lease-time 86400", "set start-ip 10.0.0.100", "set ip 10.0.0.10", "set action block"]);
    assert!(serveurs(&r) == 1 && !t.contains("10.0.0.77") && t.matches("set action").count() == 1, "{t}");
    nommee(&r, &["plages DHCP de dnsmasq"]);
    // Options : celle de l'interface passe avant la générale, 0.0.0.0 désigne le pare-feu.
    let r = opn(&dnsmasq(&format!("{PLAGE_DM}<dhcp_options><type>set</type><option>6</option><interface>lan</interface><value>192.0.2.53</value></dhcp_options><dhcp_options><type>set</type><option>6</option><value>192.0.2.99</value></dhcp_options><dhcp_options><type>set</type><option>3</option><value/></dhcp_options><dhcp_options><type>set</type><option>42</option><value>0.0.0.0</value></dhcp_options><dhcp_options><type>set</type><option>150</option><value>SECRET</value></dhcp_options>")));
    contient(reseau(&r), &["set dns-server1 192.0.2.53", "set ntp-server1 10.0.0.1"]);
    assert!(!reseau(&r).contains("default-gateway") && !reseau(&r).contains("192.0.2.99"));
    nommee(&r, &["option DHCP 150"]);
    assert!(!r.rapport().contains("SECRET"));
    // Mode « static » : rien pour les autres machines.
    let r = opn(&dnsmasq(&format!("<dhcp_ranges><interface>lan</interface><start_addr>10.0.0.0</start_addr><mode>static</mode><lease_time>0</lease_time></dhcp_ranges><hosts><ip>10.0.0.10</ip><hwaddr>{M1}</hwaddr></hosts>")));
    contient(reseau(&r), &["mac-acl-default-action block", "set start-ip 10.0.0.10\n", "set end-ip 10.0.0.10\n", "set lease-time 0"]);
    // Interface où il ne distribue rien, ou service arrêté.
    let r = opn(&dnsmasq(&format!("<dhcp><no_interface>lan</no_interface></dhcp>{PLAGE_DM}")));
    assert_eq!(serveurs(&r), 0);
    let r = opn(&dnsmasq(PLAGE_DM).replace("<enable>1", "<enable>0"));
    assert_eq!(serveurs(&r), 0);
    nommee(&r, &["Désactivé à l'origine"]);
}
#[test]
fn jamais_deux_serveurs_sur_une_interface() {
    let r = opn(&format!("{}{}{}", isc(PLAGE), dnsmasq(PLAGE_DM), kea("", "<pools>10.0.0.20-10.0.0.30</pools>", "")));
    assert!(serveurs(&r) == 1 && reseau(&r).contains("10.0.0.20"), "{}", reseau(&r));
    nommee(&r, &["celui de Kea est repris, celui de dnsmasq ne l'est pas", "celui de Kea est repris, celui de ISC ne l'est pas"]);
}
#[test]
fn relais_dhcp() {
    let port = |r: &Resultat| r.fichiers.iter().find(|f| f.id == "ifs").map_or(String::new(), |f| f.texte.clone());
    let ancien = |e: &str| format!("<dhcrelay>{e}<interface>lan,opt1</interface><server>172.16.10.5,192.0.2.67</server><agentoption/></dhcrelay>");
    let r = pf(&ancien("<enable/>"));
    contient(&port(&r), &["set dhcp-relay-ip \"172.16.10.5\" \"192.0.2.67\"", "set dhcp-relay-ip \"192.0.2.67\"\n"]);
    nommee(&r, &["Serveur 172.16.10.5 déjà dans le réseau", "L'option 82 était ajoutée"]);
    for r in [pf(&ancien("")), opn(&ancien("<enable/>"))] {
        assert!(!port(&r).contains("dhcp-relay"));
        nommee(&r, &["Relais DHCP", "Désactivé à l'origine"]);
    }
    let mvc = |on: &str| format!("<OPNsense><DHCRelay><relays uuid=\"a\"><enabled>{on}</enabled><interface>lan</interface><destination>d1</destination><agent_info>0</agent_info></relays><destinations uuid=\"d1\"><name>Siège</name><server>192.0.2.67</server></destinations></DHCRelay></OPNsense>");
    contient(&port(&opn(&mvc("1"))), &["set dhcp-relay-service enable", "set dhcp-relay-ip \"192.0.2.67\""]);
    assert!(!port(&opn(&mvc("0"))).contains("dhcp-relay"));
    // Jamais du côté externe.
    let r = pf("<dhcrelay><enable/><interface>wan</interface><server>192.0.2.67</server></dhcrelay>");
    assert!(!port(&r).contains("dhcp-relay"));
}

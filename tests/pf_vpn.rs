//! Tunnels IPsec de pfSense et d'OPNsense vers FortiGate. Confs inventées, d'après le code source public des deux produits.

use sw1tch::{convertir, LigneIface, Options, Resultat};

const IFS: &str = "<interfaces><wan><enable>1</enable><if>em0</if><ipaddr>203.0.113.2</ipaddr><subnet>29</subnet><gateway>GW</gateway></wan><lan><enable>1</enable><if>em1</if><ipaddr>10.0.0.1</ipaddr><subnet>24</subnet></lan><opt1><enable>1</enable><if>em2</if><descr>DMZ</descr><ipaddr>172.16.10.1</ipaddr><subnet>24</subnet></opt1>PLUS</interfaces>";
const GWS: &str = "<gateway_item><interface>wan</interface><gateway>203.0.113.1</gateway><name>GW</name><priority>1</priority></gateway_item>";
const SANS: &str = "<system><webgui><protocol>https</protocol><noantilockout/></webgui><disablenatreflection>yes</disablenatreflection></system><nat><outbound><mode>disabled</mode></outbound></nat>";

fn conv(t: &str) -> Resultat {
    let ifaces = [("WAN", "wan1", "203.0.113.2/29", true), ("LAN", "internal", "10.0.0.1/24", false), ("DMZ", "dmz", "172.16.10.1/24", false)].map(|x| LigneIface { src: x.0.into(), dst: x.1.into(), ip: x.2.into(), wan: x.3 }).to_vec();
    convertir(t, false, &Options { ifaces, ..Default::default() })
}
fn pf(corps: &str) -> Resultat {
    conv(&format!("<pfsense>{SANS}{}<gateways>{GWS}</gateways>{corps}</pfsense>", IFS.replace("PLUS", "")))
}
fn opn(corps: &str) -> Resultat {
    conv(&format!("<opnsense>{SANS}{}<gateways>{GWS}</gateways>{corps}</opnsense>", IFS.replace("PLUS", "")))
}
/// Phase 1 pfSense complète ; `plus` s'ajoute, `sauf` remplace.
fn p1(plus: &str) -> String {
    format!("<phase1><ikeid>1</ikeid><iketype>ikev2</iketype><interface>wan</interface><protocol>inet</protocol><remote-gateway>198.51.100.9</remote-gateway><authentication_method>pre_shared_key</authentication_method><pre-shared-key>CLE_SECRETE</pre-shared-key><myid_type>myaddress</myid_type><peerid_type>peeraddress</peerid_type>\
        <encryption><item><encryption-algorithm><name>aes</name><keylen>256</keylen></encryption-algorithm><hash-algorithm>sha256</hash-algorithm><dhgroup>14</dhgroup></item></encryption><lifetime>28800</lifetime><dpd_delay>10</dpd_delay><dpd_maxfail>5</dpd_maxfail><nat_traversal>on</nat_traversal><descr>Agence</descr>{plus}</phase1>")
}
fn p2(reqid: u32, local: &str, distant: &str, plus: &str) -> String {
    let (a, n) = distant.split_once('/').unwrap();
    format!("<phase2><ikeid>1</ikeid><reqid>{reqid}</reqid><mode>tunnel</mode><localid><type>{local}</type></localid><remoteid><type>network</type><address>{a}</address><netbits>{n}</netbits></remoteid><protocol>esp</protocol>\
        <encryption-algorithm-option><name>aes</name><keylen>256</keylen></encryption-algorithm-option><hash-algorithm-option>hmac_sha256</hash-algorithm-option><pfsgroup>14</pfsgroup><lifetime>3600</lifetime>{plus}</phase2>")
}
fn simple() -> String {
    p2(1, "lan", "10.99.0.0/24", "")
}
fn ipsec(a: &str, b: &str) -> String {
    format!("<ipsec>{a}{b}</ipsec>")
}
fn regles(l: &[&str]) -> String {
    format!("<filter>{}</filter>", l.iter().map(|r| format!("<rule>{r}</rule>")).collect::<String>())
}
const LAN: &str = "<type>pass</type><interface>lan</interface><source><network>lan</network></source><destination><any/></destination><descr>sortie</descr>";

fn fichier<'a>(r: &'a Resultat, n: &str) -> &'a str {
    r.fichiers.iter().find(|f| f.id == n).map_or("", |f| &f.texte)
}
fn politiques(r: &Resultat) -> Vec<&str> {
    fichier(r, "conf").split("config firewall policy").nth(1).map_or(vec![], |p| p.split("\nend").next().unwrap().split("    edit ").skip(1).collect())
}
#[track_caller]
fn politique<'a>(r: &'a Resultat, m: &str) -> &'a str {
    politiques(r).into_iter().find(|p| p.contains(m)).unwrap_or_else(|| panic!("« {m} » absent de :\n{}\n{}", fichier(r, "conf"), r.rapport()))
}
#[track_caller]
fn contient(s: &str, l: &[&str]) {
    for x in l {
        assert!(s.contains(x), "« {x} » absent de :\n{s}");
    }
}
#[track_caller]
fn sans(s: &str, l: &[&str]) {
    for x in l {
        assert!(!s.contains(x), "« {x} » de trop dans :\n{s}");
    }
}
/// Tunnel écrit, mais arrêté et signalé.
#[track_caller]
fn arrete(r: &Resultat, l: &[&str]) {
    contient(&r.rapport(), l);
    contient(fichier(r, "vpn"), &["set status down"]);
    assert_eq!(r.etat(), "todo");
}
/// Tunnel non créé : ses réseaux restent bloqués.
#[track_caller]
fn refuse(r: &Resultat, l: &[&str]) {
    contient(&r.rapport(), l);
    sans(fichier(r, "vpn"), &["phase1-interface"]);
    assert_eq!(r.etat(), "todo");
}

/* ---------- pfSense : phase 1 ---------- */

#[test]
fn un_tunnel_ikev2_est_ecrit_en_entier() {
    let r = pf(&format!("{}{}", ipsec(&p1(""), &simple()), regles(&[LAN])));
    let v = fichier(&r, "vpn");
    contient(v, &[
        "edit \"Agence\"", "set type static", "set interface \"wan1\"", "set ike-version 2", "set remote-gw 198.51.100.9", "set peertype one", "set peerid \"198.51.100.9\"", "set localid-type address", "set localid \"203.0.113.2\"",
        "set proposal aes256-sha256", "set dhgrp 14", "set keylife 28800", "set reauth disable", "set dpd on-idle", "set dpd-retrycount 5", "set dpd-retryinterval 10", "set nattraversal enable", "set authmethod psk",
        "set phase1name \"Agence\"", "set pfs enable", "set keylifeseconds 3600", "set replay enable", "set auto-negotiate disable", "set src-subnet 10.0.0.0 255.255.255.0", "set dst-subnet 10.99.0.0 255.255.255.0",
        "set dst 10.99.0.0 255.255.255.0", "set device \"Agence\"", "set blackhole enable",
    ]);
    sans(v, &["status down"]);
}
#[test]
fn la_cle_n_est_jamais_recopiee() {
    let r = pf(&ipsec(&p1(""), &simple()));
    sans(&r.fichiers.iter().map(|f| f.texte.clone()).collect::<String>(), &["CLE_SECRETE"]);
    sans(&r.rapport(), &["CLE_SECRETE"]);
    contient(&r.rapport(), &["Aucune clé n'est recopiée"]);
    assert_eq!(r.etat(), "todo");
}
#[test]
fn ikev1_agressif_reste_arrete() {
    let r = pf(&ipsec(&p1("").replace("ikev2", "ikev1").replace("<protocol>inet<", "<mode>aggressive</mode><protocol>inet<"), &simple()));
    contient(fichier(&r, "vpn"), &["set ike-version 1", "set mode aggressive"]);
    arrete(&r, &["Mode agressif avec clé partagée"]);
}
#[test]
fn version_auto_devient_ikev2_et_le_dit() {
    let r = pf(&ipsec(&p1("").replace("ikev2", "auto"), &simple()));
    contient(fichier(&r, "vpn"), &["set ike-version 2"]);
    contient(&r.rapport(), &["IKEv1 et IKEv2 étaient acceptés"]);
}
#[test]
fn adresse_virtuelle_devient_local_gw() {
    let r = pf(&format!("<virtualip><vip><mode>ipalias</mode><interface>wan</interface><uniqid>ABC12</uniqid><subnet>203.0.113.3</subnet><subnet_bits>32</subnet_bits></vip></virtualip>{}", ipsec(&p1("").replace("<interface>wan<", "<interface>_vipABC12<"), &simple())));
    contient(fichier(&r, "vpn"), &["set interface \"wan1\"", "set local-gw 203.0.113.3", "set localid \"203.0.113.3\""]);
}
#[test]
fn groupe_de_passerelles_reste_arrete() {
    let r = conv(&format!("<pfsense>{SANS}{}<gateways>{GWS}<gateway_group><name>Secours</name><item>GW|1|address</item></gateway_group></gateways>{}</pfsense>", IFS.replace("PLUS", ""), ipsec(&p1("").replace("<interface>wan<", "<interface>Secours<"), &simple())));
    arrete(&r, &["groupe de passerelles « Secours »"]);
}
#[test]
fn interface_inconnue_rien_n_est_cree() {
    let r = pf(&ipsec(&p1("").replace("<interface>wan<", "<interface>opt9<"), &simple()));
    refuse(&r, &["interface de sortie « opt9 » introuvable"]);
    contient(fichier(&r, "vpn"), &["set dst 10.99.0.0 255.255.255.0", "set blackhole enable"]);
}
#[test]
fn correspondant_par_nom_dns() {
    let r = pf(&ipsec(&p1("").replace("198.51.100.9", "agence.example.net"), &simple()));
    contient(fichier(&r, "vpn"), &["set type ddns", "set remotegw-ddns \"agence.example.net\"", "set peertype any"]);
    contient(&r.rapport(), &["connue par son nom DNS"]);
}
#[test]
fn certificat_a_importer() {
    let r = pf(&ipsec(&p1("").replace("pre_shared_key", "cert"), &simple()));
    contient(fichier(&r, "vpn"), &["set authmethod signature"]);
    arrete(&r, &["Authentification par certificat"]);
}
#[test]
fn identites_ecrites_selon_leur_type() {
    let r = pf(&ipsec(&p1("").replace("<myid_type>myaddress</myid_type>", "<myid_type>fqdn</myid_type><myid_data>siege.example.net</myid_data>").replace("<peerid_type>peeraddress</peerid_type>", "<peerid_type>user_fqdn</peerid_type><peerid_data>vpn@example.net</peerid_data>"), &simple()));
    contient(fichier(&r, "vpn"), &["set localid-type fqdn", "set localid \"siege.example.net\"", "set peerid \"vpn@example.net\""]);
    sans(fichier(&r, "vpn"), &["status down"]);
}
#[test]
fn identite_keyid_reste_arretee() {
    let r = pf(&ipsec(&p1("").replace("<myid_type>myaddress</myid_type>", "<myid_type>keyid tag</myid_type><myid_data>site7</myid_data>"), &simple()));
    arrete(&r, &["Identité locale de type « keyid tag »"]);
}
#[test]
fn gcm_prend_la_prf_choisie() {
    let p = p1("").replace("<name>aes</name><keylen>256</keylen>", "<name>aes256gcm</name><keylen>128</keylen>").replace("<dhgroup>14<", "<prf-algorithm>sha384</prf-algorithm><dhgroup>19<");
    contient(fichier(&pf(&ipsec(&p, &simple())), "vpn"), &["set proposal aes256gcm-prfsha256", "set dhgrp 19"]);
    let p = p.replace("<descr>", "<prfselect_enable>yes</prfselect_enable><descr>");
    contient(fichier(&pf(&ipsec(&p, &simple())), "vpn"), &["set proposal aes256gcm-prfsha384"]);
}
#[test]
fn gcm_a_controle_court_est_refuse() {
    let r = pf(&ipsec(&p1("").replace("<name>aes</name><keylen>256</keylen>", "<name>aes256gcm</name><keylen>64</keylen>"), &simple()));
    refuse(&r, &["aucune proposition de phase 1 n'a d'équivalent", "aes256gcm64"]);
}
#[test]
fn chacha20_dans_les_deux_phases() {
    let r = pf(&ipsec(&p1("").replace("<name>aes</name><keylen>256</keylen>", "<name>chacha20poly1305</name><keylen/>"), &simple().replace("<name>aes</name><keylen>256</keylen>", "<name>chacha20poly1305</name><keylen>auto</keylen>")));
    contient(fichier(&r, "vpn"), &["set proposal chacha20poly1305-prfsha256", "set proposal chacha20poly1305\n"]);
}
#[test]
fn duree_de_vie_absente_est_calculee_et_signalee() {
    let r = pf(&ipsec(&p1("").replace("<lifetime>28800</lifetime>", "<reauth_time>9000</reauth_time>"), &simple()));
    contient(fichier(&r, "vpn"), &["set keylife 10000", "set reauth enable"]);
    contient(&r.rapport(), &["Phase 1 : durée de vie non donnée, 10000 s"]);
}
#[test]
fn sans_dpd_rien_n_est_ajoute() {
    let r = pf(&ipsec(&p1("").replace("<dpd_delay>10</dpd_delay>", ""), &simple()));
    contient(fichier(&r, "vpn"), &["set dpd disable"]);
}
#[test]
fn nat_t_force_et_ouverture_permanente() {
    let r = pf(&ipsec(&p1("<startaction>start</startaction>").replace("<nat_traversal>on", "<nat_traversal>force"), &simple()));
    contient(fichier(&r, "vpn"), &["set nattraversal forced", "set auto-negotiate enable"]);
}
#[test]
fn port_particulier_reste_arrete() {
    arrete(&pf(&ipsec(&p1("<ikeport>5500</ikeport>"), &simple())), &["Port IKE ou NAT-T particulier"]);
}
#[test]
fn reglage_inconnu_reste_arrete() {
    arrete(&pf(&ipsec(&p1("<ppkid>7</ppkid>"), &simple())), &["Réglages non compris : ppkid"]);
}
#[test]
fn tunnel_eteint_est_ecrit_eteint() {
    let r = pf(&ipsec(&p1("<disabled/>"), &simple()));
    contient(fichier(&r, "vpn"), &["set status down"]);
    sans(fichier(&r, "vpn"), &["router static"]);
}
#[test]
fn postes_nomades_jamais_crees() {
    let r = pf(&format!("{}{}", ipsec(&p1("<mobile/>"), "<client><pool_address>10.50.0.0</pool_address><pool_netbits>24</pool_netbits></client>"), regles(&["<type>pass</type><interface>enc0</interface><source><any/></source><destination><any/></destination><descr>postes</descr>"])));
    contient(&r.rapport(), &["Accès IPsec de postes nomades, jamais créés ici : Agence", "10.50.0.0_24"]);
    sans(fichier(&r, "vpn"), &["phase1-interface"]);
    contient(fichier(&r, "routes"), &["set dst 10.50.0.0 255.255.255.0"]);
    assert!(politiques(&r).iter().all(|p| !p.contains("action accept") || p.contains("A_COMPLETER")));
    assert_eq!(r.etat(), "todo");
}
#[test]
fn deux_tunnels_vers_la_meme_adresse() {
    let b = p1("").replace("<ikeid>1<", "<ikeid>2<").replace("Agence", "Double");
    let r = pf(&ipsec(&(p1("") + &b), &(simple() + &p2(2, "lan", "10.98.0.0/24", "").replace("<ikeid>1<", "<ikeid>2<"))));
    arrete(&r, &["Un autre tunnel va déjà vers 198.51.100.9"]);
}

/* ---------- pfSense : phase 2 ---------- */

#[test]
fn plusieurs_phases_2() {
    let r = pf(&ipsec(&p1(""), &(simple() + &p2(2, "opt1", "10.98.0.0/24", "<pinghost>10.98.0.1</pinghost>"))));
    contient(fichier(&r, "vpn"), &["edit \"Agence_p2_2\"", "set src-subnet 172.16.10.0 255.255.255.0", "set dst-subnet 10.98.0.0 255.255.255.0", "set auto-negotiate enable"]);
    contient(&r.rapport(), &["chaque réseau local pouvait joindre chaque réseau distant"]);
    let r = pf(&ipsec(&p1("<splitconn/>"), &(simple() + &p2(2, "opt1", "10.98.0.0/24", ""))));
    sans(&r.rapport(), &["chaque réseau local pouvait joindre"]);
}
#[test]
fn cle_auto_propose_les_trois_tailles() {
    let r = pf(&ipsec(&p1(""), &simple().replace("<keylen>256</keylen>", "<keylen>auto</keylen>").replace("<pfsgroup>14<", "<pfsgroup>0<")));
    contient(fichier(&r, "vpn"), &["set proposal aes256-sha256 aes192-sha256 aes128-sha256", "set pfs disable"]);
    contient(&r.rapport(), &["pas de PFS"]);
}
#[test]
fn nat_dans_le_tunnel_est_nomme_et_coupe() {
    let r = pf(&format!("{}{}", ipsec(&p1(""), &p2(1, "lan", "10.99.0.0/24", "<natlocalid><type>network</type><address>10.200.0.0</address><netbits>24</netbits></natlocalid>")), regles(&[LAN])));
    refuse(&r, &["NAT dans le tunnel (10.0.0.0_24 présenté comme 10.200.0.0_24), non repris"]);
    contient(fichier(&r, "vpn"), &["set dst 10.99.0.0 255.255.255.0", "set blackhole enable"]);
}
#[test]
fn ah_et_transport_non_repris() {
    refuse(&pf(&ipsec(&p1(""), &simple().replace("<protocol>esp<", "<protocol>ah<"))), &["en AH, sans chiffrement"]);
    refuse(&pf(&ipsec(&p1(""), &simple().replace("<mode>tunnel<", "<mode>transport<"))), &["en mode transport", "aucun réseau à échanger"]);
}
#[test]
fn phase_2_ipv6_nommee() {
    let r = pf(&ipsec(&p1(""), &(simple() + &simple().replace("<mode>tunnel<", "<mode>tunnel6<"))));
    contient(&r.rapport(), &["phase 2 IPv6 de « Agence »"]);
    contient(fichier(&r, "vpn"), &["edit \"Agence_p2_1\""]);
    sans(fichier(&r, "vpn"), &["Agence_p2_2"]);
}
#[test]
fn reseau_local_illisible_coupe_tout_vers_le_distant() {
    let r = pf(&format!("{}{}", ipsec(&p1(""), &p2(1, "opt8", "10.99.0.0/24", "")), regles(&[LAN])));
    refuse(&r, &["réseau local illisible"]);
    contient(fichier(&r, "vpn"), &["set dst 10.99.0.0 255.255.255.0"]);
}
#[test]
fn un_tunnel_arrete_ne_laisse_rien_partir_en_clair() {
    // Une route plus précise que celle du tunnel enverrait ce flux en clair : un blocage passe devant.
    let r = pf(&format!("{}{}<staticroutes><route><network>10.99.0.128/25</network><gateway>GW</gateway></route></staticroutes>", ipsec(&p1("").replace("pre_shared_key", "cert"), &simple()), regles(&[LAN])));
    let p = politiques(&r);
    contient(p[0], &["set action deny", "TUN_COUPE"]);
    contient(fichier(&r, "vpn"), &["set blackhole enable"]);
}

/* ---------- pfSense : règles de l'interface IPsec ---------- */

fn deux_sites() -> String {
    let b = p1("").replace("<ikeid>1<", "<ikeid>2<").replace("Agence", "Depot").replace("198.51.100.9", "198.51.100.20");
    ipsec(&(p1("") + &b), &(simple() + &p2(2, "opt1", "10.98.0.0/24", "").replace("<ikeid>1<", "<ikeid>2<")))
}
#[test]
fn une_regle_ipsec_va_au_tunnel_de_ses_reseaux() {
    let r = pf(&format!("{}{}", deux_sites(), regles(&["<type>pass</type><interface>enc0</interface><source><address>10.99.0.0/24</address></source><destination><network>lan</network></destination><descr>entree</descr>"])));
    let p = politique(&r, "entree");
    contient(p, &["set srcintf \"Agence\"", "set action accept"]);
    sans(p, &["Depot", "\"any\""]);
    assert!(r.verif.as_ref().is_some_and(|v| v.n > 0));
    assert_eq!((r.elargis(), r.ecarts()), (0, 0));
}
#[test]
fn une_regle_ipsec_sans_source_vaut_pour_tous_les_tunnels() {
    let r = pf(&format!("{}{}", deux_sites(), regles(&["<type>pass</type><interface>enc0</interface><source><any/></source><destination><any/></destination><descr>entree</descr>"])));
    let p = politique(&r, "entree");
    contient(p, &["\"Agence\"", "\"Depot\""]);
    sans(p.split("dstintf").next().unwrap(), &["\"any\"", "wan1"]);
}
#[test]
fn une_regle_ipsec_hors_de_tout_tunnel_ne_s_ouvre_pas() {
    let r = pf(&format!("{}{}", deux_sites(), regles(&["<type>pass</type><interface>enc0</interface><source><address>10.77.0.0/24</address></source><destination><any/></destination><descr>perdue</descr>"])));
    contient(&r.rapport(), &["aucun tunnel lu ne porte ces adresses"]);
    assert!(politiques(&r).iter().all(|p| !p.contains("perdue") || p.contains("A_COMPLETER") || p.contains("action deny")));
    assert_eq!(r.etat(), "todo");
}
#[test]
fn un_blocage_ipsec_vaut_pour_tous_les_tunnels() {
    let r = pf(&format!("{}{}", deux_sites(), regles(&["<type>block</type><interface>enc0</interface><source><address>10.77.0.0/24</address></source><destination><any/></destination><descr>stop</descr>"])));
    contient(politique(&r, "stop"), &["\"Agence\"", "\"Depot\"", "set action deny"]);
}
#[test]
fn aucune_ouverture_ike_sur_le_wan() {
    let r = pf(&format!("{}{}", ipsec(&p1(""), &simple()), regles(&[LAN])));
    assert!(politiques(&r).iter().all(|p| !p.contains("set srcintf \"wan1\"")));
    sans(fichier(&r, "conf"), &["IKE", "ESP"]);
}

/* ---------- pfSense : tunnels routés ---------- */

fn vti(route: &str, mode: &str, plus: &str) -> Resultat {
    let p = "<phase2><ikeid>1</ikeid><reqid>3</reqid><mode>vti</mode><localid><type>network</type><address>192.0.2.9</address><netbits>30</netbits></localid><remoteid><type>address</type><address>192.0.2.10</address></remoteid><protocol>esp</protocol><encryption-algorithm-option><name>aes256gcm</name><keylen>128</keylen></encryption-algorithm-option><pfsgroup>19</pfsgroup><lifetime>3600</lifetime></phase2>";
    conv(&format!("<pfsense>{SANS}{}<gateways>{GWS}<gateway_item><interface>opt2</interface><gateway>192.0.2.10</gateway><name>VTIGW</name></gateway_item><defaultgw4>GW</defaultgw4></gateways><staticroutes><route><network>{route}</network><gateway>VTIGW</gateway></route></staticroutes>{}{plus}</pfsense>",
        IFS.replace("PLUS", "<opt2><enable/><if>ipsec3</if><descr>SITE</descr></opt2>"), ipsec(&p1(""), &format!("{p}{mode}"))))
}
#[test]
fn un_tunnel_route_garde_son_interface_et_ses_routes() {
    let r = vti("10.97.0.0/16", "", &regles(&[LAN]));
    let v = fichier(&r, "vpn");
    contient(v, &[
        "edit \"SITE\"", "set src-subnet 0.0.0.0 0.0.0.0", "set dst-subnet 0.0.0.0 0.0.0.0", "set proposal aes256gcm\n", "set ip 192.0.2.9 255.255.255.255", "set remote-ip 192.0.2.10 255.255.255.252", "set status up",
        "set dst 10.97.0.0 255.255.0.0", "set device \"SITE\"", "set blackhole enable", "set auto-negotiate enable",
    ]);
    sans(v, &["status down"]);
    sans(fichier(&r, "routes"), &["10.97.0.0"]);
    sans(&r.rapport(), &["Routes par un tunnel non repris"]);
}
#[test]
fn un_tunnel_route_refuse_bloque_ses_routes() {
    let r = vti("10.97.0.0/16", "", "");
    assert!(fichier(&r, "vpn").contains("phase1-interface"));
    let t = vti("10.97.0.0/16", "<phase2><ikeid>1</ikeid><reqid>4</reqid><mode>tunnel</mode><localid><type>lan</type></localid><remoteid><type>network</type><address>10.96.0.0</address><netbits>24</netbits></remoteid><protocol>esp</protocol></phase2>", "");
    refuse(&t, &["phases 2 routées et par politique dans le même tunnel"]);
    contient(fichier(&t, "vpn"), &["set dst 10.97.0.0 255.255.0.0", "set dst 10.96.0.0 255.255.255.0", "set blackhole enable"]);
    sans(fichier(&t, "vpn"), &["set device"]);
}
#[test]
fn une_regle_posee_sur_le_tunnel_route_est_sans_effet_par_defaut() {
    let regle = regles(&["<type>pass</type><interface>opt2</interface><source><any/></source><destination><any/></destination><descr>surVti</descr>", "<type>pass</type><interface>enc0</interface><source><address>10.97.1.0/24</address></source><destination><network>lan</network></destination><descr>surEnc</descr>"]);
    let r = vti("10.97.0.0/16", "", &regle);
    contient(&r.rapport(), &["alors que le filtrage se fait sur l'interface IPsec commune"]);
    assert!(politiques(&r).iter().all(|p| !p.contains("surVti")));
    contient(politique(&r, "surEnc"), &["set srcintf \"SITE\""]);
    // Réglage « if_ipsec » : c'est l'inverse.
    let r = vti("10.97.0.0/16", "<filtermode>if_ipsec</filtermode>", &regle);
    contient(politique(&r, "surVti"), &["set srcintf \"SITE\""]);
    assert!(politiques(&r).iter().all(|p| !p.contains("surEnc")));
}
#[test]
fn une_route_par_defaut_dans_le_tunnel_le_laisse_arrete() {
    let r = vti("0.0.0.0/0", "", &regles(&[LAN]));
    arrete(&r, &["La route par défaut passe par ce tunnel"]);
    contient(politique(&r, "sortie"), &["set dstaddr \"A_COMPLETER\""]);
}
#[test]
fn tunnel_route_eteint_ses_routes_restent_bloquees() {
    let t = vti("10.97.0.0/16", "", "");
    assert_eq!(t.ir.tunnels.len(), 1);
    let r = conv(&format!("<pfsense>{SANS}{}<gateways>{GWS}<gateway_item><interface>opt2</interface><gateway>192.0.2.10</gateway><name>VTIGW</name></gateway_item></gateways><staticroutes><route><network>10.97.0.0/16</network><gateway>VTIGW</gateway></route></staticroutes>{}</pfsense>",
        IFS.replace("PLUS", "<opt2><enable/><if>ipsec3</if><descr>SITE</descr></opt2>"), ipsec(&p1("<disabled/>"), &simple().replace("<reqid>1<", "<reqid>3<").replace("<mode>tunnel<", "<mode>vti<"))));
    contient(fichier(&r, "routes"), &["set dst 10.97.0.0 255.255.0.0", "set blackhole enable"]);
}

/* ---------- OPNsense, ancien format ---------- */

fn ancien(plus: &str, p2: &str) -> String {
    format!("<ipsec><enable>1</enable><phase1><ikeid>1</ikeid><iketype>ikev2</iketype><interface>wan</interface><protocol>inet</protocol><remote-gateway>198.51.100.9</remote-gateway><authentication_method>pre_shared_key</authentication_method><pre-shared-key>CLE_SECRETE</pre-shared-key><myid_type>myaddress</myid_type><peerid_type>peeraddress</peerid_type>\
        <encryption-algorithm><name>aes</name><keylen>256</keylen></encryption-algorithm><hash-algorithm>sha256,sha512</hash-algorithm><dhgroup>14,19</dhgroup><lifetime>28800</lifetime><dpd_delay>10</dpd_delay><dpd_maxfail>5</dpd_maxfail><auto>start</auto><descr>Agence</descr>{plus}</phase1>{p2}</ipsec>")
}
fn phase2_opn(plus: &str) -> String {
    simple().replace("<name>aes</name><keylen>256</keylen>", "<name>aes256gcm16</name>") + plus
}
#[test]
fn opnsense_ancien_format() {
    let r = opn(&ancien("", &phase2_opn("")));
    let v = fichier(&r, "vpn");
    contient(v, &["set proposal aes256-sha256 aes256-sha512", "set dhgrp 14 19", "set proposal aes256gcm\n", "set keylife 28800", "set auto-negotiate enable", "set dpd-retrycount 5"]);
    sans(v, &["status down"]);
    sans(&(v.to_string() + &r.rapport()), &["CLE_SECRETE"]);
}
#[test]
fn opnsense_ipsec_eteint_en_general() {
    let r = opn(&ancien("", &phase2_opn("")).replace("<enable>1</enable>", ""));
    contient(fichier(&r, "vpn"), &["set status down"]);
}
#[test]
fn opnsense_tunnel_route_ancien_format() {
    let p = phase2_opn("").replace("<mode>tunnel<", "<tunnel_local>192.0.2.9</tunnel_local><tunnel_remote>192.0.2.10</tunnel_remote><mode>route-based<");
    let r = conv(&format!("<opnsense>{SANS}{}<gateways>{GWS}<gateway_item><interface>opt2</interface><gateway>192.0.2.10</gateway><name>V</name><priority>255</priority></gateway_item></gateways><staticroutes><route><network>10.97.0.0/16</network><gateway>V</gateway></route></staticroutes>{}</opnsense>",
        IFS.replace("PLUS", "<opt2><enable>1</enable><if>ipsec1</if><descr>SITE</descr></opt2>"), ancien("", &p)));
    contient(fichier(&r, "vpn"), &["edit \"SITE\"", "set remote-ip 192.0.2.10 255.255.255.255", "set dst 10.97.0.0 255.255.0.0"]);
}
#[test]
fn opnsense_spd_manuel_est_un_nat() {
    let r = opn(&ancien("", &phase2_opn("").replace("</phase2>", "<spd>10.60.0.0/24</spd></phase2>")));
    refuse(&r, &["NAT dans le tunnel"]);
}

/* ---------- OPNsense, Swanctl ---------- */

const C: &str = "11111111-1111-4111-8111-111111111111";
const E: &str = "22222222-2222-4222-8222-222222222222";
fn swan(conn: &str, enfant: &str, plus: &str) -> String {
    format!("<ipsec><enable>1</enable></ipsec><OPNsense><IPsec><general><enabled/><preferred_oldsa>0</preferred_oldsa></general><preSharedKeys><preSharedKey uuid=\"a\"><ident>203.0.113.2</ident><keyType>PSK</keyType><Key>CLE_SECRETE</Key></preSharedKey></preSharedKeys></IPsec><Swanctl><Connections><Connection uuid=\"{C}\"><enabled>1</enabled><proposals>aes256gcm16-sha256-x25519,aes256-sha256-modp2048</proposals><unique>no</unique><aggressive>0</aggressive><version>2</version><mobike>1</mobike><local_addrs>203.0.113.2</local_addrs><remote_addrs>198.51.100.9</remote_addrs><encap>0</encap><rekey_time>20000</rekey_time><dpd_delay>10</dpd_delay><dpd_timeout>50</dpd_timeout><description>Agence</description>{conn}</Connection></Connections>\
        <locals><local uuid=\"l\"><enabled>1</enabled><connection>{C}</connection><round>0</round><auth>psk</auth></local></locals><remotes><remote uuid=\"r\"><enabled>1</enabled><connection>{C}</connection><round>0</round><auth>psk</auth><id>@agence.example.net</id></remote></remotes>\
        <children><child uuid=\"{E}\"><enabled>1</enabled><connection>{C}</connection><esp_proposals>aes256-sha256-modp2048,aes256gcm16-modp2048</esp_proposals><sha256_96>0</sha256_96><start_action>start</start_action><close_action>none</close_action><dpd_action>clear</dpd_action><mode>tunnel</mode><policies>1</policies><local_ts>10.0.0.0/24</local_ts><remote_ts>10.99.0.0/24,10.98.0.0/24</remote_ts><rekey_time>3600</rekey_time><description>p2</description>{enfant}</child></children>{plus}</Swanctl></OPNsense>")
}
#[test]
fn swanctl_est_lu_en_entier() {
    let r = opn(&swan("", "", ""));
    let v = fichier(&r, "vpn");
    contient(v, &[
        "edit \"Agence\"", "set interface \"wan1\"", "set local-gw 203.0.113.2", "set remote-gw 198.51.100.9", "set peerid \"agence.example.net\"", "set localid \"203.0.113.2\"", "set keylife 22000", "set dpd-retrycount 5",
        "set proposal aes256-sha256 aes256gcm", "set dhgrp 14\n", "set keylifeseconds 3960", "set auto-negotiate enable", "set dst-subnet 10.98.0.0 255.255.255.0", "set dst-subnet 10.99.0.0 255.255.255.0",
    ]);
    sans(&(v.to_string() + &r.rapport()), &["CLE_SECRETE"]);
    sans(v, &["status down"]);
}
#[test]
fn swanctl_algorithmes_par_defaut_non_devines() {
    let t = swan("", "", "");
    refuse(&opn(&t.replace("aes256gcm16-sha256-x25519,aes256-sha256-modp2048", "default")), &["phase 1 : algorithmes laissés au choix de strongSwan"]);
    refuse(&opn(&t.replace("aes256-sha256-modp2048,aes256gcm16-modp2048", "default")), &["algorithmes laissés au choix de strongSwan"]);
}
#[test]
fn swanctl_post_quantique_jamais_affaibli_en_silence() {
    let r = opn(&swan("", "", "").replace("aes256gcm16-sha256-x25519,aes256-sha256-modp2048", "aes256gcm16-sha256-x25519-ke1_mlkem768"));
    refuse(&r, &["aucune proposition n'a d'équivalent"]);
}
#[test]
fn swanctl_sans_pfs_garde_le_plus_fort() {
    let r = opn(&swan("", "", "").replace("aes256gcm16-modp2048</esp", "aes256gcm16</esp"));
    contient(fichier(&r, "vpn"), &["set pfs enable"]);
    contient(&r.rapport(), &["sans PFS étaient acceptées"]);
}
#[test]
fn swanctl_postes_nomades() {
    let r = opn(&swan("<pools>pool1</pools>", "", "<Pools><Pool uuid=\"p\"><enabled>1</enabled><name>pool1</name><addrs>10.50.0.0/24</addrs></Pool></Pools>"));
    contient(&r.rapport(), &["jamais créés ici : Agence"]);
    sans(fichier(&r, "vpn"), &["phase1-interface"]);
}
#[test]
fn swanctl_nat_par_la_base_de_politiques() {
    let r = opn(&swan("", "", &format!("<SPDs><SPD uuid=\"s\"><enabled>1</enabled><protocol>esp</protocol><connection_child>{E}</connection_child><source>192.168.5.0/24</source></SPD></SPDs>")));
    refuse(&r, &["NAT dans le tunnel (Security Policy Database)"]);
    contient(fichier(&r, "vpn"), &["set dst 10.99.0.0 255.255.255.0"]);
}
#[test]
fn swanctl_plusieurs_correspondants_et_tours() {
    let t = swan("", "", "");
    refuse(&opn(&t.replace("<remote_addrs>198.51.100.9<", "<remote_addrs>198.51.100.9,198.51.100.10<")), &["plusieurs adresses de correspondant"]);
    refuse(&opn(&t.replace("</locals>", &format!("<local uuid=\"m\"><enabled>1</enabled><connection>{C}</connection><round>1</round><auth>psk</auth></local></locals>"))), &["plusieurs tours"]);
}
#[test]
fn swanctl_tunnel_route() {
    let corps = swan("", "<reqid>10</reqid>", "<VTIs><VTI uuid=\"v\"><enabled>1</enabled><reqid>10</reqid><tunnel_local>192.0.2.9</tunnel_local><tunnel_remote>192.0.2.10</tunnel_remote></VTI></VTIs>").replace("<policies>1", "<policies>0").replace("<local_ts>10.0.0.0/24", "<local_ts>0.0.0.0/0").replace("<remote_ts>10.99.0.0/24,10.98.0.0/24", "<remote_ts>0.0.0.0/0");
    let r = conv(&format!("<opnsense>{SANS}{}<gateways>{GWS}<gateway_item><interface>opt2</interface><gateway>192.0.2.10</gateway><name>V</name><priority>255</priority></gateway_item></gateways><staticroutes><route><network>10.97.0.0/16</network><gateway>V</gateway></route></staticroutes>{corps}</opnsense>",
        IFS.replace("PLUS", "<opt2><enable>1</enable><if>ipsec10</if><descr>SITE</descr></opt2>")));
    let v = fichier(&r, "vpn");
    contient(v, &["edit \"SITE\"", "set ip 192.0.2.9 255.255.255.255", "set dst-subnet 0.0.0.0 0.0.0.0", "set dst 10.97.0.0 255.255.0.0"]);
    sans(v, &["status down"]);
}
#[test]
fn swanctl_sans_interface_ni_politique_est_refuse() {
    refuse(&opn(&swan("", "", "").replace("<policies>1", "<policies>0")), &["sans politique installée ni interface de tunnel"]);
}
#[test]
fn swanctl_connexion_eteinte() {
    let r = opn(&swan("", "", "").replacen("<enabled>1</enabled><proposals>", "<enabled>0</enabled><proposals>", 1));
    contient(fichier(&r, "vpn"), &["set status down"]);
    sans(fichier(&r, "vpn"), &["router static"]);
}

/* ---------- défauts trouvés à la relecture ---------- */

const PAS_EN_CLAIR: &[&str] = &["set dst 10.99.0.0 255.255.255.0", "set blackhole enable"];
/// Routes « blackhole », où qu'elles soient écrites.
fn bloque(r: &Resultat, net: &str) -> bool {
    [fichier(r, "vpn"), fichier(r, "routes")].concat().split("    next").any(|e| e.contains(&format!("set dst {net}\n")) && e.contains("set blackhole enable"))
}
fn vers(r: &Resultat, net: &str, par: &str) -> bool {
    [fichier(r, "vpn"), fichier(r, "routes")].concat().split("    next").any(|e| e.contains(&format!("set dst {net}\n")) && e.contains(&format!("set device \"{par}\"")))
}
fn risque(r: &Resultat) -> bool {
    r.risques().count() > 0
}
/// OPNsense avec l'interface SITE posée sur `ipsec10`, et une route par elle.
fn opn_route(route: &str, corps: &str) -> Resultat {
    let st = if route.is_empty() { String::new() } else { format!("<staticroutes><route><network>{route}</network><gateway>V</gateway></route></staticroutes>") };
    conv(&format!("<opnsense>{SANS}{}<gateways>{GWS}<gateway_item><interface>opt2</interface><gateway>192.0.2.10</gateway><name>V</name><priority>255</priority></gateway_item></gateways>{st}{corps}</opnsense>",
        IFS.replace("PLUS", "<opt2><enable>1</enable><if>ipsec10</if><descr>SITE</descr></opt2>")))
}
const UNE_VTI: &str = "<VTIs><VTI uuid=\"v\"><enabled>1</enabled><reqid>10</reqid><tunnel_local>192.0.2.9</tunnel_local><tunnel_remote>192.0.2.10</tunnel_remote></VTI></VTIs>";
fn swan_route(autres: &str) -> String {
    swan("", "<reqid>10</reqid>", UNE_VTI).replace("<policies>1", "<policies>0").replace("<local_ts>10.0.0.0/24", "<local_ts>0.0.0.0/0").replace("<remote_ts>10.99.0.0/24,10.98.0.0/24", "<remote_ts>0.0.0.0/0").replace("</children>", &format!("{autres}</children>"))
}
fn enfant(u: u32, on: u8, distant: &str, plus: &str) -> String {
    format!("<child uuid=\"{u}\"><enabled>{on}</enabled><connection>{C}</connection><esp_proposals>aes256-sha256-modp2048</esp_proposals><sha256_96>0</sha256_96><start_action>start</start_action><mode>tunnel</mode><policies>1</policies><local_ts>10.0.0.0/24</local_ts><remote_ts>{distant}</remote_ts><rekey_time>3600</rekey_time><description>p{u}</description>{plus}</child>")
}
/// Tunnel pfSense routé (SITE), avec ses routes, et d'autres phases 1 et 2.
fn pf_route(routes: &[(&str, &str)], p1b: &str, p2b: &str, plus: &str) -> Resultat {
    let p = "<phase2><ikeid>1</ikeid><reqid>3</reqid><mode>vti</mode><localid><type>network</type><address>192.0.2.9</address><netbits>30</netbits></localid><remoteid><type>address</type><address>192.0.2.10</address></remoteid><protocol>esp</protocol><encryption-algorithm-option><name>aes256gcm</name><keylen>128</keylen></encryption-algorithm-option><pfsgroup>19</pfsgroup><lifetime>3600</lifetime></phase2>";
    let st: String = routes.iter().map(|(n, g)| format!("<route><network>{n}</network><gateway>{g}</gateway></route>")).collect();
    conv(&format!("<pfsense>{SANS}{}<gateways>{GWS}<gateway_item><interface>opt2</interface><gateway>192.0.2.10</gateway><name>VTIGW</name></gateway_item><defaultgw4>GW</defaultgw4></gateways><staticroutes>{st}</staticroutes>{}{plus}</pfsense>",
        IFS.replace("PLUS", "<opt2><enable/><if>ipsec3</if><descr>SITE</descr></opt2>"), ipsec(&(p1("") + p1b), &format!("{p}{p2b}"))))
}
fn autre_p1() -> String {
    p1("").replace("<ikeid>1<", "<ikeid>2<").replace("198.51.100.9", "198.51.100.20").replace("Agence", "Pol")
}

#[test]
fn swanctl_l_interrupteur_est_celui_d_ipsec() {
    // `general/enabled` est toujours vide dans une sauvegarde : il ne dit rien.
    let r = opn(&(swan("", "", "") + &regles(&[LAN])));
    sans(fichier(&r, "vpn"), &["status down"]);
    assert!(vers(&r, "10.99.0.0 255.255.255.0", "Agence"));
    // Absent, vide ou incompris, alors qu'une connexion est active : dit, et rien ne part en clair.
    for e in ["", "<ipsec></ipsec>", "<ipsec><enable/></ipsec>", "<ipsec><enable>0</enable></ipsec>"] {
        let r = opn(&(swan("", "", "").replace("<ipsec><enable>1</enable></ipsec>", e) + &regles(&[LAN])));
        arrete(&r, &["Interrupteur général d'IPsec"]);
        contient(fichier(&r, "vpn"), PAS_EN_CLAIR);
        assert!(r.trace.iter().any(|t| t.de == "VPN Agence" && t.a_regler()));
    }
    let r = opn(&ancien("", &phase2_opn("")).replace("<enable>1</enable>", ""));
    arrete(&r, &["Interrupteur général d'IPsec"]);
    contient(fichier(&r, "vpn"), PAS_EN_CLAIR);
}
#[test]
fn vieux_pfsense_sans_interrupteur_ipsec_reste_arrete() {
    let conf = |v: &str| pf(&(format!("<version>{v}</version>") + &ipsec(&p1(""), &simple()) + &regles(&[LAN])));
    for v in ["12.8", "11.7", "9"] {
        let r = conf(v);
        arrete(&r, &["Interrupteur général d'IPsec"]);
        contient(fichier(&r, "vpn"), PAS_EN_CLAIR);
    }
    for v in ["12.9", "12.10", "21.7", "illisible"] {
        sans(fichier(&conf(v), "vpn"), &["status down"]);
    }
}
#[test]
fn swanctl_route_a_cote_d_une_autre_phase_2_garde_ses_blocages() {
    let r = opn_route("10.97.0.0/16", &(swan_route(&enfant(2, 1, "10.96.0.0/16", "")) + &regles(&[LAN])));
    refuse(&r, &["une phase 2 routée à côté d'autres phases 2"]);
    assert!(bloque(&r, "10.97.0.0 255.255.0.0"), "{}", r.rapport());
    assert!(bloque(&r, "10.96.0.0 255.255.0.0"), "{}", r.rapport());
    // Deux phases 2 routées, sans réseau dans l'une ni l'autre.
    let deux = enfant(2, 1, "0.0.0.0/0", "<reqid>11</reqid>").replace("<policies>1", "<policies>0").replace("<local_ts>10.0.0.0/24", "<local_ts>0.0.0.0/0");
    let r = opn_route("10.97.0.0/16", &swan_route(&deux).replace("</VTIs>", "<VTI uuid=\"w\"><enabled>1</enabled><reqid>11</reqid><tunnel_local>192.0.2.13</tunnel_local><tunnel_remote>192.0.2.14</tunnel_remote></VTI></VTIs>"));
    refuse(&r, &["une phase 2 routée à côté d'autres phases 2"]);
    assert!(bloque(&r, "10.97.0.0 255.255.0.0"));
}
#[test]
fn les_reseaux_d_une_connexion_de_postes_nomades_restent_bloques() {
    let t = swan("", "", "");
    for x in [t.replace("<round>0</round><auth>psk</auth><id>", "<round>0</round><auth>eap-mschapv2</auth><id>"), swan("<pools>radius</pools>", "", "")] {
        let r = opn(&(x + &regles(&[LAN])));
        contient(&r.rapport(), &["jamais créés ici : Agence"]);
        assert!(bloque(&r, "10.99.0.0 255.255.255.0") && bloque(&r, "10.98.0.0 255.255.255.0"), "{}", r.rapport());
    }
    let r = pf(&ipsec(&p1("").replace("pre_shared_key", "hybrid_cert_server"), &(simple() + &p2(2, "lan", "10.98.0.0/24", "<disabled/>"))));
    assert!(bloque(&r, "10.99.0.0 255.255.255.0"));
    assert!(!bloque(&r, "10.98.0.0 255.255.255.0"), "phase 2 désactivée : rien à bloquer");
}
#[test]
fn tunnel_par_politique_et_tunnel_route_vers_des_reseaux_communs() {
    for (route, pol) in [("10.97.0.0/16", "10.97.0.0/16"), ("10.97.0.0/16", "10.97.5.0/24"), ("10.97.5.0/24", "10.97.0.0/16")] {
        let r = pf_route(&[(route, "VTIGW")], &autre_p1(), &p2(4, "lan", pol, "").replace("<ikeid>1<", "<ikeid>2<"), &regles(&[LAN]));
        assert_eq!(r.ir.tunnels.iter().filter(|t| t.off() && t.flags.iter().any(|f| f.sev == "manual" && f.msg.contains("Réseaux communs"))).count(), 2, "{route} {pol}\n{}", r.rapport());
    }
    let r = pf_route(&[("10.97.0.0/16", "VTIGW")], &autre_p1(), &p2(4, "lan", "10.96.0.0/24", "").replace("<ikeid>1<", "<ikeid>2<"), "");
    sans(&r.rapport(), &["Réseaux communs"]);
}
#[test]
fn un_tunnel_route_sans_route_connue_est_un_risque() {
    // Sans route ni règle qui l'emploie, puis avec un routage dynamique, même à côté d'une route statique.
    let frr = "<installedpackages><frr><config><enable>on</enable></config></frr></installedpackages>";
    for (l, plus) in [(&[][..], ""), (&[], frr), (&[("10.97.0.0/16", "VTIGW")], frr)] {
        let r = pf_route(l, "", "", &(regles(&[LAN]) + plus));
        arrete(&r, &["VPN SITE"]);
        assert!(risque(&r), "{}", r.rapport());
    }
    let quagga = "<OPNsense><quagga><general><enabled>1</enabled></general></quagga></OPNsense>";
    assert!(risque(&opn_route("", &(swan_route("") + quagga))));
    // Routage dynamique éteint, ou règle qui envoie vers sa passerelle : pas de risque.
    assert!(!risque(&pf_route(&[("10.97.0.0/16", "VTIGW")], "", "", &frr.replace("on<", "<"))));
    let r = pf_route(&[], "", "", &regles(&[&format!("{LAN}<gateway>VTIGW</gateway>")]));
    assert!(!risque(&r), "{}", r.rapport());
    sans(fichier(&r, "vpn"), &["status down"]);
}
#[test]
fn une_phase_2_desactivee_et_illisible_n_empeche_rien() {
    let illisible = p2(2, "opt9", "10.98.0.0/24", "<disabled/><inconnu>5</inconnu>");
    for p in [illisible.clone(), illisible.replace("<address>10.98.0.0</address>", "<address>fd00::</address>"), illisible.replace("<mode>tunnel<", "<mode>autre<"), illisible.replace("<mode>tunnel<", "<mode>vti<")] {
        let r = pf(&ipsec(&p1(""), &(simple() + &p)));
        contient(fichier(&r, "vpn"), &["edit \"Agence\"", "set dst 10.99.0.0 255.255.255.0"]);
        sans(fichier(&r, "vpn"), &["status down"]);
        contient(&r.rapport(), &["désactivée"]);
    }
    let eteint = enfant(2, 0, "fd00::/64", "<inconnu>5</inconnu>").replace("<sha256_96>0", "<sha256_96>1");
    let r = opn(&swan("", "", "").replace("</children>", &format!("{eteint}</children>")));
    contient(fichier(&r, "vpn"), &["edit \"Agence\""]);
    sans(fichier(&r, "vpn"), &["status down"]);
}
#[test]
fn une_route_plus_precise_hors_du_tunnel_route_reste_hors_du_tunnel() {
    let r = pf_route(&[("10.97.0.0/16", "VTIGW"), ("10.97.5.0/24", "GW")], "", "", &regles(&[LAN]));
    assert!(vers(&r, "10.97.0.0 255.255.0.0", "SITE"));
    assert!(!vers(&r, "10.97.5.0 255.255.255.0", "SITE"), "{}", fichier(&r, "vpn"));
    contient(fichier(&r, "routes"), &["set dst 10.97.5.0 255.255.255.0"]);
    sans(&r.rapport(), &["prioritaire (distance 5)"]);
    // Le préfixe exact compte : fondu dans le plus large, 10.97.5.0/24 repartirait par le WAN.
    let r = pf_route(&[("10.0.0.0/8", "VTIGW"), ("10.97.5.0/24", "VTIGW"), ("10.97.0.0/16", "GW")], "", "", "");
    assert!(vers(&r, "10.97.5.0 255.255.255.0", "SITE"), "{}", fichier(&r, "vpn"));
    assert!(!vers(&r, "10.97.0.0 255.255.0.0", "SITE"));
}
#[test]
fn la_surveillance_reste_dans_les_bornes_de_fortios() {
    let r = pf(&ipsec(&p1("").replace("<dpd_delay>10<", "<dpd_delay>86400<").replace("<dpd_maxfail>5<", "<dpd_maxfail>40<"), &simple()));
    contient(fichier(&r, "vpn"), &["set dpd-retryinterval 3600\n", "set dpd-retrycount 10\n"]);
    contient(&r.rapport(), &["86400 s entre deux essais", "3600 au plus", "40 essais"]);
    sans(&pf(&ipsec(&p1("").replace("<dpd_delay>10<", "<dpd_delay>3600<"), &simple())).rapport(), &["au plus sur FortiGate"]);
}
#[test]
fn un_reglage_vide_n_est_pas_annonce() {
    let r = pf(&ipsec(&p1("<closeaction></closeaction><keyingtries/><unique/><inactivity_timeout/>"), &simple()));
    sans(&r.rapport(), &["action à la fermeture", "nombre d'essais", "unicité", "inactivité"]);
    contient(&pf(&ipsec(&p1("<closeaction>start</closeaction><tfc_enable/>"), &simple())).rapport(), &["action à la fermeture", "bourrage TFC"]);
}
#[test]
fn opnsense_filtrage_a_moitie_regle_garde_les_blocages() {
    let regle = regles(&["<type>block</type><interface>opt2</interface><source><address>10.97.0.9</address></source><destination><any/></destination><descr>bloqueVti</descr>", "<type>pass</type><interface>opt2</interface><source><any/></source><destination><any/></destination><descr>ouvreVti</descr>", "<type>pass</type><interface>enc0</interface><source><any/></source><destination><any/></destination><descr>ouvreEnc</descr>"]);
    let s = |l: &[(&str, &str)]| format!("<sysctl>{}</sysctl>", l.iter().map(|(k, v)| format!("<item><tunable>{k}</tunable><value>{v}</value></item>")).collect::<String>());
    let r = opn_route("10.97.0.0/16", &(s(&[("net.inet.ipsec.filtertunnel", "1")]) + &swan_route("") + &regle));
    contient(politique(&r, "bloqueVti"), &["set srcintf \"SITE\""]);
    assert!(!politique(&r, "bloqueVti").contains("action accept"));
    assert!(politiques(&r).iter().all(|p| !p.contains("ouvreVti")));
    arrete(&r, &["filtertunnel"]);
    // Les deux réglages ensemble : seule l'interface du tunnel filtre, sans doute possible.
    let r = opn_route("10.97.0.0/16", &(s(&[("net.inet.ipsec.filtertunnel", "1"), ("net.enc.in.ipsec_filter_mask", "0")]) + &swan_route("") + &regle));
    sans(fichier(&r, "vpn"), &["status down"]);
}
#[test]
fn un_tunnel_en_transport_seul_est_a_regler() {
    let l = [pf(&ipsec(&p1(""), &simple().replace("<mode>tunnel<", "<mode>transport<"))), opn(&swan("", "", "").replace("<mode>tunnel<", "<mode>transport<"))];
    for r in &l {
        assert!(r.trace.iter().any(|t| t.de == "VPN Agence" && t.a_regler()), "{}", r.rapport());
        contient(&r.rapport(), &["À régler avant la mise en production"]);
    }
    let r = pf(&ipsec(&p1("<disabled/>"), &simple().replace("<mode>tunnel<", "<mode>transport<")));
    assert!(r.trace.iter().all(|t| !t.a_regler()));
}
#[test]
fn une_route_vers_un_reseau_de_postes_nomades_est_bloquee() {
    // La politique IPsec passait avant la table de routage : par cette route, le trafic partirait en clair.
    let st = |n: &str| format!("<staticroutes><route><network>{n}</network><gateway>GW</gateway></route></staticroutes>");
    let p = ipsec(&p1("").replace("pre_shared_key", "hybrid_cert_server"), &simple());
    for (n, d) in [("10.99.0.0/24", "10.99.0.0 255.255.255.0"), ("10.99.0.128/25", "10.99.0.128 255.255.255.128")] {
        let r = pf(&(st(n) + &p + &regles(&[LAN])));
        assert!(bloque(&r, d) && !vers(&r, d, "wan1"), "{n}\n{}\n{}", fichier(&r, "routes"), r.rapport());
        contient(&r.rapport(), &["Routes vers des réseaux joints par des postes nomades"]);
    }
    // Un tunnel repris vers le même réseau recevrait le trafic de l'autre site.
    let r = pf_route(&[("10.99.0.0/16", "VTIGW")], &autre_p1().replace("pre_shared_key", "hybrid_cert_server"), &simple().replace("<ikeid>1<", "<ikeid>2<"), "");
    arrete(&r, &["Réseaux communs avec une connexion de postes nomades non reprise (10.99.0.0_24)"]);
    assert!(vers(&pf(&(st("10.90.0.0/24") + &p)), "10.90.0.0 255.255.255.0", "wan1"));
}
#[test]
fn un_blocage_vers_un_tunnel_eteint_ne_se_limite_pas_au_tunnel() {
    // Le tunnel éteint n'a pas de route : le flux sort par le WAN, où le blocage doit encore agir.
    let l = regles(&["<type>block</type><interface>lan</interface><source><any/></source><destination><address>10.99.0.0/24</address></destination><descr>coupe</descr>", LAN]);
    for r in [pf(&(ipsec(&p1("<disabled/>"), &simple()) + &l)), opn(&(swan("", "", "").replacen("<enabled>1</enabled><proposals>", "<enabled>0</enabled><proposals>", 1) + &l))] {
        contient(politique(&r, "coupe"), &["set dstintf \"any\""]);
    }
    contient(politique(&pf(&(ipsec(&p1(""), &simple()) + &l)), "coupe"), &["set dstintf \"Agence\""]);
}

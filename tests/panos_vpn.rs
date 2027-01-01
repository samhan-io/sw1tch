//! Tunnels IPsec d'une conf Palo Alto vers FortiGate. Confs inventées, adresses de documentation.

use sw1tch::{convertir, LigneIface, Options, Resultat};

/// Morceaux d'une conf, chacun remplaçable.
#[derive(Clone)]
struct C {
    passerelles: String,
    tunnels: String,
    profils: String,
    interfaces: String,
    routes: String,
    zones: String,
    regles: String,
    nats: String,
    plus: String,
    ifaces: Vec<LigneIface>,
}
const IKE: &str = "<entry name=\"P1\"><encryption><member>aes-256-cbc</member></encryption><hash><member>sha256</member></hash><dh-group><member>group14</member></dh-group><lifetime><hours>8</hours></lifetime></entry>";
const ESP: &str = "<entry name=\"P2\"><esp><encryption><member>aes-256-cbc</member></encryption><authentication><member>sha256</member></authentication></esp><dh-group>group14</dh-group><lifetime><hours>1</hours></lifetime></entry>";
fn profils(ike: &str, esp: &str) -> String {
    format!("<crypto-profiles><ike-crypto-profiles>{ike}</ike-crypto-profiles><ipsec-crypto-profiles>{esp}</ipsec-crypto-profiles></crypto-profiles>")
}
const PSK: &str = "<authentication><pre-shared-key><key>-AQ==CLESECRETE</key></pre-shared-key></authentication>";
const GW: &str = "<entry name=\"GW-B\"><authentication><pre-shared-key><key>-AQ==CLESECRETE</key></pre-shared-key></authentication><protocol><version>ikev2</version><ikev2><ike-crypto-profile>P1</ike-crypto-profile><dpd><enable>yes</enable></dpd></ikev2></protocol><local-address><interface>ethernet1/1</interface><ip>203.0.113.2/29</ip></local-address><peer-address><ip>198.51.100.7</ip></peer-address></entry>";
const TUN: &str = "<entry name=\"Site-B\"><auto-key><ike-gateway><entry name=\"GW-B\"/></ike-gateway><ipsec-crypto-profile>P2</ipsec-crypto-profile></auto-key><tunnel-interface>tunnel.1</tunnel-interface></entry>";
fn route(nom: &str, dst: &str, par: &str) -> String {
    format!("<entry name=\"{nom}\"><interface>{par}</interface><destination>{dst}</destination></entry>")
}
fn m(l: &str) -> String {
    l.split(',').map(|x| format!("<member>{x}</member>")).collect()
}
fn zone(nom: &str, l: &str) -> String {
    format!("<entry name=\"{nom}\"><network><layer3>{}</layer3></network></entry>", m(l))
}
fn regle(nom: &str, de: &str, vers: &str, dst: &str, reste: &str) -> String {
    let d = |c: &str, v: &str| if reste.contains(&format!("<{c}>")) { String::new() } else { format!("<{c}>{v}</{c}>") };
    format!("<entry name=\"{nom}\"><from>{}</from><to>{}</to><source>{}</source><destination>{}</destination>{}{}{}{reste}</entry>", m(de), m(vers), m("any"), m(dst), d("application", &m("any")), d("service", &m("any")), d("action", "allow"))
}
impl C {
    fn new() -> C {
        C {
            passerelles: GW.into(), tunnels: TUN.into(), profils: profils(IKE, ESP), interfaces: "<entry name=\"tunnel.1\"/>".into(), routes: route("site-b", "10.99.0.0/16", "tunnel.1"),
            zones: zone("untrust", "ethernet1/1") + &zone("trust", "ethernet1/2") + &zone("vpn", "tunnel.1"), regles: regle("Vers B", "trust", "vpn", "any", "") + &regle("Sortie", "trust", "untrust", "any", ""),
            nats: String::new(), plus: String::new(), ifaces: vec![],
        }
    }
    fn xml(&self) -> String {
        format!("<config urldb=\"paloaltonetworks\"><devices><entry name=\"l\"><network><interface><ethernet><entry name=\"ethernet1/1\"><layer3><ip><entry name=\"203.0.113.2/29\"/></ip></layer3></entry><entry name=\"ethernet1/2\"><layer3><ip><entry name=\"10.0.0.1/24\"/></ip></layer3></entry></ethernet><tunnel><units>{}</units></tunnel></interface>\
<ike><gateway>{}</gateway>{}</ike><tunnel><ipsec>{}</ipsec></tunnel><virtual-router><entry name=\"default\"><interface>{}</interface><routing-table><ip><static-route><entry name=\"defaut\"><nexthop><ip-address>203.0.113.1</ip-address></nexthop><interface>ethernet1/1</interface><destination>0.0.0.0/0</destination></entry>{}</static-route></ip></routing-table>{}</entry></virtual-router></network>\
<vsys><entry name=\"vsys1\"><zone>{}</zone><rulebase><security><rules>{}</rules></security><nat><rules>{}</rules></nat></rulebase></entry></vsys></entry></devices></config>",
            self.interfaces, self.passerelles, self.profils, self.tunnels, m("ethernet1/1,ethernet1/2,tunnel.1,tunnel.2"), self.routes, self.plus, self.zones, self.regles, self.nats)
    }
    #[track_caller]
    fn conv(&self) -> Resultat {
        let r = convertir(&self.xml(), false, &Options { ifaces: self.ifaces.clone(), ..Default::default() });
        // Vrai dans tous les cas : aucune clé, aucun accès élargi.
        let tout = format!("{}{}{:?}", r.fichiers.iter().map(|f| f.texte.as_str()).collect::<String>(), r.rapport(), r.ir);
        assert!(!tout.contains("CLESECRETE"), "clé recopiée");
        assert_eq!(r.elargis(), 0, "{:#?}\n{tout}", r.verif.as_ref().unwrap().diffs);
        r
    }
    fn gw(mut self, a: &str, b: &str) -> C {
        assert!(self.passerelles.contains(a), "{a}");
        self.passerelles = self.passerelles.replace(a, b);
        self
    }
    fn tun(mut self, a: &str, b: &str) -> C {
        assert!(self.tunnels.contains(a), "{a}");
        self.tunnels = self.tunnels.replace(a, b);
        self
    }
    fn proxy(self, l: &[(&str, &str, &str, &str)]) -> C {
        let p: String = l.iter().map(|(n, a, b, p)| format!("<entry name=\"{n}\"><local>{a}</local><remote>{b}</remote>{p}</entry>")).collect();
        self.tun("</auto-key>", &format!("<proxy-id>{p}</proxy-id></auto-key>"))
    }
}
fn fichier<'a>(r: &'a Resultat, id: &str) -> &'a str {
    r.fichiers.iter().find(|f| f.id == id).map_or("", |f| f.texte.as_str())
}
/// Le second tunnel d'une conf : même forme, autre nom, autre interface, autre correspondant.
fn second(t: &str) -> String {
    t.replace("Site-B", "Site-C").replace("GW-B", "GW-C").replace("tunnel.1", "tunnel.2").replace("198.51.100.7", "198.51.100.8")
}
#[track_caller]
fn contient(s: &str, l: &[&str]) {
    for x in l {
        assert!(s.contains(x), "« {x} » absent de :\n{s}");
    }
}
#[track_caller]
fn politique<'a>(r: &'a Resultat, m: &str) -> &'a str {
    let t = r.fichiers[0].texte.split("config firewall policy").nth(1).unwrap_or("");
    t.split("    edit ").find(|p| p.contains(m)).unwrap_or_else(|| panic!("« {m} » absent de :\n{t}"))
}
const NOIRE: &str = "set dst 10.99.0.0 255.255.0.0\n        set blackhole enable\n        set distance 254";
const ROUTE: &str = "set dst 10.99.0.0 255.255.0.0\n        set device \"tunnel.1\"";
/// Écrit, mais arrêté, avec sa route de garde.
#[track_caller]
fn arrete(r: &Resultat, motif: &str) {
    contient(fichier(r, "vpn"), &["edit \"tunnel.1\"\n        set status down", NOIRE]);
    contient(&r.rapport(), &[motif]);
}
/// Non créé, avec sa route de garde.
#[track_caller]
fn refuse(r: &Resultat, motif: &str) {
    let v = fichier(r, "vpn");
    assert!(!v.contains("phase1-interface") && !v.contains("set device"), "{v}");
    contient(v, &[NOIRE]);
    contient(&r.rapport(), &["Tunnel non créé", motif]);
    let p = politique(r, "\"Vers B\"");
    contient(p, &["set dstaddr \"A_COMPLETER\""]);
}

/* ---------- le cas ordinaire ---------- */

#[test]
fn tunnel_route_complet() {
    let r = C::new().conv();
    let v = fichier(&r, "vpn");
    contient(v, &["edit \"tunnel.1\"", "set interface \"ethernet1/1\"", "set ike-version 2", "set local-gw 203.0.113.2", "set remote-gw 198.51.100.7", "set proposal aes256-sha256", "set dhgrp 14", "set keylife 28800", "set psksecret \n",
        "set comments \"Site-B\"", "set pfs enable", "set keylifeseconds 3600", "set replay enable", "set src-subnet 0.0.0.0 0.0.0.0", "set dst-subnet 0.0.0.0 0.0.0.0", "set protocol 0", ROUTE, NOIRE]);
    assert!(!v.contains("status down"), "{v}\n{}", r.rapport());
    // La route n'est écrite qu'une fois, avec son tunnel.
    assert!(!fichier(&r, "routes").contains("10.99.0.0"));
    contient(politique(&r, "\"Vers B\""), &["set srcintf \"ethernet1/2\"", "set dstintf \"tunnel.1\"", "set dstaddr \"all\"", "action accept"]);
    contient(politique(&r, "\"Sortie\""), &["set dstintf \"ethernet1/1\""]);
    assert_eq!((r.stats.tunnels, r.risques().count()), (1, 0), "{}", r.rapport());
}
#[test]
fn nom_cible_suivi_partout() {
    let mut c = C::new();
    c.ifaces = [("ethernet1/1", "wan1", "203.0.113.2/29", true), ("ethernet1/2", "internal", "10.0.0.1/24", false), ("tunnel.1", "vers-b", "", false)].map(|x| LigneIface { src: x.0.into(), dst: x.1.into(), ip: x.2.into(), wan: x.3 }).to_vec();
    let r = c.conv();
    contient(fichier(&r, "vpn"), &["edit \"vers-b\"", "set interface \"wan1\"", "set device \"vers-b\"", "set phase1name \"vers-b\""]);
    contient(politique(&r, "\"Vers B\""), &["set dstintf \"vers-b\""]);
}
#[test]
fn route_plus_precise_gardee() {
    // 10.0.0.0/8 dans le tunnel, sauf un réseau interne : la route la plus précise l'emporte, des deux côtés.
    let mut c = C::new();
    c.routes = route("large", "10.0.0.0/8", "tunnel.1") + "<entry name=\"interne\"><nexthop><ip-address>10.0.0.254</ip-address></nexthop><interface>ethernet1/2</interface><destination>10.5.0.0/16</destination></entry>";
    c.regles = regle("Interne", "trust", "trust", "10.5.0.9", "") + &c.regles;
    for c in [c.clone(), c.gw("<peer-address>", "<local-id><type>keyid</type><id>abcd</id></local-id><peer-address>")] {
        let r = c.conv();
        contient(fichier(&r, "vpn"), &["set dst 10.0.0.0 255.0.0.0\n        set device \"tunnel.1\"", "set dst 10.0.0.0 255.0.0.0\n        set blackhole enable"]);
        assert!(!fichier(&r, "vpn").contains("10.5.0.0"));
        contient(fichier(&r, "routes"), &["dst 10.5.0.0 255.255.0.0"]);
        assert!(!r.fichiers[0].texte.contains("Tunnel IPsec coupe"), "{}", r.fichiers[0].texte);
        contient(politique(&r, "\"Interne\""), &["set dstintf \"ethernet1/2\""]);
    }
}
#[test]
fn route_par_defaut_dans_le_tunnel() {
    let mut c = C::new();
    c.routes = "<entry name=\"pair\"><nexthop><ip-address>203.0.113.1</ip-address></nexthop><interface>ethernet1/1</interface><destination>198.51.100.7/32</destination></entry>".into();
    let t = c.xml().replace("<nexthop><ip-address>203.0.113.1</ip-address></nexthop><interface>ethernet1/1</interface><destination>0.0.0.0/0</destination>", "<interface>tunnel.1</interface><destination>0.0.0.0/0</destination>");
    let r = convertir(&t, false, &Options::default());
    contient(fichier(&r, "vpn"), &["set dst 0.0.0.0 0.0.0.0\n        set device \"tunnel.1\"", "set dst 0.0.0.0 0.0.0.0\n        set blackhole enable"]);
    assert!(!r.ir.ifaces.get("tunnel.1").unwrap().wan);
}
#[test]
fn reseau_du_tunnel_et_passerelle_dedans() {
    let mut c = C::new();
    c.interfaces = "<entry name=\"tunnel.1\"><ip><entry name=\"192.0.2.1/30\"/></ip></entry>".into();
    c.routes = "<entry name=\"b\"><nexthop><ip-address>192.0.2.2</ip-address></nexthop><destination>10.99.0.0/16</destination></entry>".into();
    let r = c.conv();
    contient(fichier(&r, "vpn"), &[ROUTE, NOIRE, "set dst 192.0.2.0 255.255.255.252\n        set device \"tunnel.1\""]);
    contient(&r.rapport(), &["Adresse IP de l'interface du tunnel non reprise"]);
    // Seconde adresse et MTU : le réseau suit, le réglage perdu est nommé.
    let mut c = C::new();
    c.interfaces = "<entry name=\"tunnel.1\"><mtu>1427</mtu><ip><entry name=\"192.0.2.1/30\"/><entry name=\"192.0.2.17/29\"/></ip></entry>".into();
    let r = c.conv();
    contient(fichier(&r, "vpn"), &["set dst 192.0.2.16 255.255.255.248\n        set device \"tunnel.1\"", "set dst 192.0.2.16 255.255.255.248\n        set blackhole enable"]);
    contient(&r.rapport(), &["MTU 1427"]);
}

/* ---------- rien ne part en clair ---------- */

#[test]
fn tunnel_desactive() {
    let r = C::new().tun("</tunnel-interface>", "</tunnel-interface><disabled>yes</disabled>").conv();
    contient(fichier(&r, "vpn"), &["edit \"tunnel.1\"\n        set status down", ROUTE, NOIRE]);
    let r = C::new().gw("<peer-address>", "<disabled>yes</disabled><peer-address>").conv();
    contient(fichier(&r, "vpn"), &["set status down", NOIRE]);
}
#[test]
fn tunnels_sans_equivalent() {
    let cle = "<auto-key><ike-gateway><entry name=\"GW-B\"/></ike-gateway><ipsec-crypto-profile>P2</ipsec-crypto-profile></auto-key>";
    refuse(&C::new().tun(cle, "<manual-key><local-spi>100</local-spi><esp><encryption><key>CLESECRETE</key></encryption></esp></manual-key>").conv(), "manual-key");
    let r = C::new().tun(cle, "<global-protect-satellite><portal-address>vpn.example.com</portal-address></global-protect-satellite>").conv();
    refuse(&r, "satellite GlobalProtect");
    assert_eq!(r.risques().count(), 1);
    refuse(&C::new().tun("</auto-key>", "</auto-key><ipsec-mode>transport</ipsec-mode>").conv(), "mode transport");
    refuse(&C::new().tun("</auto-key>", "</auto-key><enable-gre-encapsulation>yes</enable-gre-encapsulation>").conv(), "GRE");
}
#[test]
fn zone_mixte_tunnel_et_port() {
    let mut c = C::new();
    c.zones = zone("untrust", "ethernet1/1") + &zone("trust", "ethernet1/2,tunnel.1");
    c.regles = regle("Entre", "untrust", "trust", "any", "");
    let r = c.conv();
    contient(politique(&r, "\"Entre\""), &["set dstintf \"ethernet1/2\" \"tunnel.1\""]);
    // Tunnel non créé : la règle garde son port, jamais « any », et le dit.
    let r = c.gw("<ip>198.51.100.7</ip>", "<dynamic/>").conv();
    contient(politique(&r, "\"Entre\""), &["set dstintf \"ethernet1/2\"\n"]);
    contient(&r.rapport(), &["elle ne couvre que ses autres interfaces"]);
}
#[test]
fn tunnel_hors_zone() {
    let mut c = C::new();
    c.zones = zone("untrust", "ethernet1/1") + &zone("trust", "ethernet1/2");
    c.regles = regle("Tout", "any", "any", "any", "");
    let r = c.conv();
    let p = politique(&r, "\"Tout\"");
    assert!(!p.contains("tunnel.1") && !p.contains("\"any\""), "{p}");
}
#[test]
fn routage_dynamique_annonce() {
    let mut c = C::new();
    for (x, n) in [("<protocol><bgp><enable>yes</enable></bgp></protocol>", 1), ("<protocol><ospf><enable>yes</enable><area><entry name=\"0.0.0.0\"><interface><entry name=\"tunnel.1\"/></interface></entry></area></ospf></protocol>", 1), ("<protocol><bgp><enable>no</enable></bgp></protocol>", 0)] {
        c.plus = x.into();
        assert_eq!(c.conv().risques().count(), n, "{x}");
    }
}
#[test]
fn regle_pbf_vers_un_tunnel() {
    let t = C::new().xml().replace("<rulebase>", "<rulebase><pbf><rules><entry name=\"Detour\"><action><forward><egress-interface>tunnel.1</egress-interface></forward></action></entry></rules></pbf>");
    assert!(convertir(&t, false, &Options::default()).risques().any(|p| p.msg.contains("Detour")));
}

/* ---------- correspondant et phase 1 ---------- */

#[test]
fn pair_dynamique() {
    refuse(&C::new().gw("<ip>198.51.100.7</ip>", "<dynamic/>").conv(), "sans adresse fixe");
}
#[test]
fn pair_par_nom_ou_par_objet() {
    let r = C::new().gw("<ip>198.51.100.7</ip>", "<fqdn>b.example.com</fqdn>").conv();
    contient(fichier(&r, "vpn"), &["set type ddns", "set remotegw-ddns \"b.example.com\""]);
    let t = C::new().gw("<ip>198.51.100.7</ip>", "<ip>Pair_B</ip>").xml().replace("<rulebase>", "<address><entry name=\"Pair_B\"><ip-netmask>198.51.100.9</ip-netmask></entry></address><rulebase>");
    contient(fichier(&convertir(&t, false, &Options::default()), "vpn"), &["set remote-gw 198.51.100.9"]);
    refuse(&C::new().gw("<ip>198.51.100.7</ip>", "<ip>Absent</ip>").conv(), "adresse du correspondant illisible");
    refuse(&C::new().gw("<ip>198.51.100.7</ip>", "<ip>2001:db8::7</ip>").conv(), "IPv6");
}
#[test]
fn versions_ike() {
    let r = C::new().gw("<version>ikev2</version>", "<version>ikev2-preferred</version>").conv();
    contient(fichier(&r, "vpn"), &["set ike-version 2"]);
    contient(&r.rapport(), &["IKEv2 seul est écrit"]);
    let un = |mode: &str| C::new().gw("<version>ikev2</version><ikev2>", &format!("<ikev1>{mode}")).gw("</ikev2>", "</ikev1>");
    let r = un("").conv();
    contient(fichier(&r, "vpn"), &["set ike-version 1", "set mode main", "set proposal aes256-sha256"]);
    assert!(!fichier(&r, "vpn").contains("status down"));
    arrete(&un("<exchange-mode>aggressive</exchange-mode>").conv(), "Mode agressif");
}
#[test]
fn detection_de_coupure() {
    let avec = |d: &str| C::new().gw("<version>ikev2</version><ikev2>", "<ikev1>").gw("</ikev2>", "</ikev1>").gw("<dpd><enable>yes</enable></dpd>", d).conv();
    contient(fichier(&avec("<dpd><enable>yes</enable><interval>20</interval><retry>4</retry></dpd>"), "vpn"), &["set dpd on-idle", "set dpd-retrycount 4", "set dpd-retryinterval 20"]);
    let r = avec("<dpd><enable>yes</enable><interval>20</interval><retry>50</retry></dpd>");
    contient(fichier(&r, "vpn"), &["set dpd-retrycount 10"]);
    contient(&r.rapport(), &["10 essais écrits"]);
    contient(&avec("<dpd><enable>yes</enable></dpd>").rapport(), &["délai ou nombre d'essais absent"]);
    let r = avec("<dpd><enable>no</enable></dpd>");
    assert!(!fichier(&r, "vpn").contains("dpd on-idle"));
}
#[test]
fn certificat() {
    let r = C::new().gw(PSK, "<authentication><certificate><local-certificate><name>cert-b</name></local-certificate></certificate></authentication>").conv();
    arrete(&r, "Authentification par certificat");
    contient(fichier(&r, "vpn"), &["set authmethod signature"]);
    assert!(!fichier(&r, "vpn").contains("psksecret"));
}
#[test]
fn identites() {
    let avec = |x: &str| C::new().gw("<peer-address>", &format!("{x}<peer-address>")).conv();
    let r = avec("<local-id><type>fqdn</type><id>a.example.com</id></local-id><peer-id><type>ipaddr</type><id>192.0.2.7</id></peer-id>");
    contient(fichier(&r, "vpn"), &["set localid-type fqdn", "set localid \"a.example.com\"", "set peertype one", "set peerid \"192.0.2.7\""]);
    contient(&C::new().conv().rapport(), &["PAN-OS attendait l'adresse du correspondant comme identité"]);
    arrete(&avec("<peer-id><type>keyid</type><id>0a0b</id></peer-id>"), "de type « keyid » non reprise");
}
#[test]
fn reglages_inconnus() {
    arrete(&C::new().gw("</ikev2>", "<pq-ppk><enable>yes</enable></pq-ppk></ikev2>").conv(), "pq-ppk");
    assert!(!fichier(&C::new().gw("</ikev2>", "<pq-ppk><enable>no</enable></pq-ppk></ikev2>").conv(), "vpn").contains("status down"));
    let r = C::new().gw("<peer-address>", "<protocol-common><passive-mode>yes</passive-mode></protocol-common><peer-address>").conv();
    contient(&r.rapport(), &["tunnel en réponse seulement"]);
}
#[test]
fn interface_de_sortie_absente() {
    refuse(&C::new().gw("<interface>ethernet1/1</interface>", "<interface>ethernet1/9</interface>").conv(), "interface de sortie « ethernet1/9 »");
}
#[test]
fn plusieurs_passerelles() {
    arrete(&C::new().tun("<entry name=\"GW-B\"/>", "<entry name=\"GW-B\"/><entry name=\"GW-C\"/>").conv(), "Plusieurs passerelles IKE");
}

/* ---------- profils ---------- */

#[test]
fn profil_absent() {
    refuse(&C::new().gw("<ike-crypto-profile>P1<", "<ike-crypto-profile>Perdu<").conv(), "profil de phase 1 « Perdu » absent");
    refuse(&C::new().tun(">P2<", ">Perdu<").conv(), "profil de phase 2 « Perdu » absent");
}
#[test]
fn profil_d_usine_absent_du_fichier() {
    let r = C::new().gw("<ike-crypto-profile>P1</ike-crypto-profile>", "").tun("<ipsec-crypto-profile>P2</ipsec-crypto-profile>", "").conv();
    let v = fichier(&r, "vpn");
    assert_eq!(v.matches("set proposal aes128-sha1 3des-sha1").count(), 2, "{v}");
    assert_eq!(v.matches("set dhgrp 2\n").count(), 2, "{v}");
    contient(v, &["set keylife 28800", "set keylifeseconds 3600"]);
    contient(&r.rapport(), &["valeurs d'usine publiées par l'éditeur"]);
    // Celui du fichier passe avant.
    let mut c = C::new().gw(">P1<", ">default<");
    c.profils = profils(&IKE.replace("P1", "default"), ESP);
    contient(fichier(&c.conv(), "vpn"), &["set proposal aes256-sha256"]);
}
#[test]
fn chiffrement_gcm() {
    let gcm = |dh: &str| {
        let mut c = C::new();
        c.profils = profils(&IKE.replace("aes-256-cbc", "aes-256-gcm").replace("sha256", "non-auth").replace("group14", dh), &ESP.replace("aes-256-cbc", "aes-256-gcm").replace("sha256", "none"));
        c
    };
    let r = gcm("group20").conv();
    contient(fichier(&r, "vpn"), &["set proposal aes256gcm-prfsha384", "set proposal aes256gcm\n", "set dhgrp 20"]);
    contient(fichier(&gcm("group19").conv(), "vpn"), &["aes256gcm-prfsha256"]);
    // Hachage associé non documenté, ou GCM en IKEv1 : rien n'est deviné.
    refuse(&gcm("group21").conv(), "aucune proposition de phase 1");
    refuse(&gcm("group20").gw("<version>ikev2</version><ikev2>", "<ikev1>").gw("</ikev2>", "</ikev1>").conv(), "aucune proposition de phase 1");
}
#[test]
fn propositions_faibles_ou_inconnues() {
    let avec = |esp: String| { let mut c = C::new(); c.profils = profils(IKE, &esp); c.conv() };
    let r = avec(ESP.replace("<member>aes-256-cbc</member>", "<member>aes-256-cbc</member><member>null</member><member>aes-128-ccm</member>"));
    let v = fichier(&r, "vpn");
    assert!(v.contains("set proposal aes256-sha256") && !v.contains("null") && !v.contains("ccm"), "{v}");
    contient(&r.rapport(), &["propositions non reprises", "null", "aes128ccm"]);
    refuse(&avec(ESP.replace("aes-256-cbc", "null")), "aucune proposition n'a d'équivalent");
    refuse(&avec(ESP.replace("<member>sha256</member>", "<member>none</member>")), "aucune proposition n'a d'équivalent");
    refuse(&avec("<entry name=\"P2\"><ah><authentication><member>sha256</member></authentication></ah></entry>".into()), "AH");
    arrete(&avec(ESP.replace("aes-256-cbc", "des")), "Chiffrement cassé");
}
#[test]
fn pfs_duree_et_antirejeu() {
    let mut c = C::new().tun("</auto-key>", "</auto-key><anti-replay>no</anti-replay>");
    c.profils = profils(&IKE.replace("<hours>8</hours>", "<minutes>90</minutes>"), &ESP.replace(">group14<", ">no-pfs<").replace("<hours>1</hours>", "<seconds>1800</seconds>"));
    let r = c.conv();
    contient(fichier(&r, "vpn"), &["set pfs disable", "set replay disable", "set keylife 5400", "set keylifeseconds 1800"]);
    contient(&r.rapport(), &["pas de PFS", "anti-rejeu désactivée"]);
    // Groupe PFS absent : celui que documente l'éditeur, jamais « pas de PFS ».
    c.profils = profils(IKE, &ESP.replace("<dh-group>group14</dh-group>", ""));
    contient(fichier(&c.conv(), "vpn"), &["set pfs enable\n        set dhgrp 2"]);
}

/* ---------- proxy-ID ---------- */

#[test]
fn proxy_id_avec_port() {
    let c = C::new().proxy(&[("web", "10.0.0.0/24", "10.99.1.0/24", "<protocol><tcp><local-port>0</local-port><remote-port>443</remote-port></tcp></protocol>"), ("tout", "10.0.0.0/24", "10.99.2.0/24", "<protocol><any/></protocol>"), ("gre", "10.0.0.0/24", "10.99.3.0/24", "<protocol><number>47</number></protocol>")]);
    let r = c.conv();
    let v = fichier(&r, "vpn");
    let p: Vec<&str> = v.split("phase2-interface").nth(1).unwrap().split("    edit ").collect();
    contient(p[1], &["set protocol 6\n", "set dst-port 443", "set dst-subnet 10.99.1.0 255.255.255.0"]);
    assert!(!p[1].contains("src-port"));
    contient(p[2], &["set protocol 0\n", "set dst-subnet 10.99.2.0"]);
    contient(p[3], &["set protocol 47\n"]);
    // La route de la source est plus large : gardée entière, pour que le reste ne parte pas en clair.
    contient(v, &[ROUTE, NOIRE]);
    contient(&r.rapport(), &["absents de ses proxy-ID"]);
}
#[test]
fn proxy_id_illisible() {
    refuse(&C::new().proxy(&[("x", "Perdu", "10.99.0.0/16", "")]).conv(), "réseaux illisibles");
    refuse(&C::new().proxy(&[("x", "10.0.0.0/24", "10.99.0.0/16", "<protocol><number>99</number></protocol>")]).conv(), "protocole 99");
    let six = "<proxy-id-v6><entry name=\"s\"><local>2001:db8::/64</local></entry></proxy-id-v6></auto-key>";
    refuse(&C::new().tun("</auto-key>", six).conv(), "IPv6");
}

/* ---------- plusieurs tunnels ---------- */

fn deux() -> C {
    let mut c = C::new();
    c.passerelles += &second(GW);
    c.tunnels += &second(TUN);
    c.interfaces += "<entry name=\"tunnel.2\"/>";
    c.zones = c.zones.replace("<member>tunnel.1</member>", "<member>tunnel.1</member><member>tunnel.2</member>");
    c
}
#[test]
fn deux_tunnels_vers_le_meme_reseau() {
    let mut c = deux();
    c.routes += &route("secours", "10.99.0.0/16", "tunnel.2").replace("</entry>", "<metric>20</metric></entry>");
    let r = c.conv();
    let v = fichier(&r, "vpn");
    contient(v, &["edit \"tunnel.2\"", "set remote-gw 198.51.100.8", ROUTE]);
    assert_eq!(v.matches("set dst 10.99.0.0 ").count(), 2, "{v}");
    contient(&r.rapport(), &["Route de secours vers 10.99.0.0/16 non écrite", "Aucune route écrite ne mène à ce tunnel"]);
    contient(politique(&r, "\"Vers B\""), &["set dstintf \"tunnel.1\" \"tunnel.2\""]);
}
#[test]
fn tunnel_en_secours_d_une_ligne() {
    let mut c = C::new();
    c.routes = "<entry name=\"ligne\"><nexthop><ip-address>10.0.0.254</ip-address></nexthop><interface>ethernet1/2</interface><destination>10.99.0.0/16</destination></entry>".to_string() + &route("secours", "10.99.0.0/16", "tunnel.1").replace("</entry>", "<metric>20</metric></entry>");
    let r = c.conv();
    contient(fichier(&r, "routes"), &["10.99.0.0"]);
    assert!(!fichier(&r, "vpn").contains("10.99.0.0"));
    assert!(r.risques().any(|p| p.msg.contains("par le tunnel « tunnel.1 » non écrite")), "{}", r.rapport());
}
#[test]
fn deux_tunnels_sur_une_interface() {
    let mut c = deux();
    c.tunnels = c.tunnels.replace("tunnel.2", "tunnel.1");
    let r = c.conv();
    arrete(&r, "2 tunnels partagent l'interface");
    assert_eq!(fichier(&r, "vpn").matches("set remote-gw").count(), 1);
    contient(&r.rapport(), &["VPN Site-C", "il partage l'interface « tunnel.1 »"]);
    // L'autre était éteint : celui qui servait garde tout.
    c.tunnels = c.tunnels.replacen("</tunnel-interface>", "</tunnel-interface><disabled>yes</disabled>", 1);
    let r = c.conv();
    contient(fichier(&r, "vpn"), &["set remote-gw 198.51.100.8", ROUTE]);
    assert!(!fichier(&r, "vpn").contains("status down"));
    // Même chose quand c'est sa passerelle IKE qui est éteinte.
    let mut c = deux();
    c.tunnels = c.tunnels.replace("tunnel.2", "tunnel.1");
    c.passerelles = c.passerelles.replacen("<entry name=\"GW-B\">", "<entry name=\"GW-B\"><disabled>yes</disabled>", 1);
    let r = c.conv();
    contient(fichier(&r, "vpn"), &["set remote-gw 198.51.100.8", ROUTE]);
    assert!(!fichier(&r, "vpn").contains("status down"));
}
#[test]
fn deux_tunnels_meme_correspondant() {
    let mut c = deux();
    c.passerelles = c.passerelles.replace("198.51.100.8", "198.51.100.7");
    c.routes += &route("c", "10.98.0.0/16", "tunnel.2");
    let r = c.conv();
    contient(fichier(&r, "vpn"), &["edit \"tunnel.2\"\n        set status down", "set dst 10.98.0.0 255.255.0.0\n        set blackhole enable"]);
    contient(&r.rapport(), &["Même correspondant et même interface que le tunnel « tunnel.1 »"]);
}
#[test]
fn tunnel_d_un_autre_vsys() {
    let mut c = deux();
    c.zones = c.zones.replace("<member>tunnel.2</member>", "");
    let t = c.xml().replace("<entry name=\"vsys1\">", "<entry name=\"vsys1\"><import><network><interface><member>ethernet1/1</member><member>ethernet1/2</member><member>tunnel.1</member></interface></network></import>")
        .replace("</vsys>", "<entry name=\"vsys2\"><import><network><interface><member>tunnel.2</member></interface></network></import></entry></vsys>");
    let r = convertir(&t, false, &Options::default());
    assert_eq!(r.ir.tunnels.len(), 1);
    contient(&r.rapport(), &["Tunnels IPsec d'un autre système virtuel, non repris ici : Site-C"]);
}

/* ---------- NAT vers un tunnel ---------- */

#[test]
fn nat_source_vers_un_tunnel() {
    let n = |vers: &str, i: &str| format!("<entry name=\"N\"><from>{}</from><to>{}</to><source>{}</source><destination>{}</destination><service>any</service><source-translation><dynamic-ip-and-port><interface-address><interface>{i}</interface></interface-address></dynamic-ip-and-port></source-translation></entry>", m("trust"), m(vers), m("any"), m("any"));
    let mut c = C::new();
    c.interfaces = "<entry name=\"tunnel.1\"><ip><entry name=\"192.0.2.1/30\"/></ip></entry>".into();
    c.nats = n("vpn", "tunnel.1");
    let r = c.conv();
    contient(politique(&r, "\"Vers B\""), &["nat enable", "poolname"]);
    contient(&r.fichiers[0].texte, &["startip 192.0.2.1"]);
    assert!(!politique(&r, "\"Sortie\"").contains("nat enable"));
    // Le NAT de la sortie Internet ne touche pas le tunnel.
    c.nats = n("untrust", "ethernet1/1");
    let r = c.conv();
    assert!(!politique(&r, "\"Vers B\"").contains("nat enable"));
    contient(politique(&r, "\"Sortie\""), &["nat enable"]);
    // Adresse du tunnel inconnue : le trafic n'est pas traduit en silence.
    let mut c = C::new();
    c.nats = n("vpn", "tunnel.1");
    contient(&c.conv().rapport(), &["avec une adresse inconnue"]);
}

/* ---------- la route décide du tunnel, jamais les réseaux de phase 2 ---------- */

/// Deux tunnels : 10.99.0.0/16 par le premier, 10.0.0.0/8 par le second ; proxy-ID sur le premier seulement.
fn larges(proxy: &str) -> C {
    let mut c = C::new().proxy(&[("p", proxy, "10.99.0.0/16", "")]);
    c.passerelles += &second(GW);
    c.tunnels += &second(TUN);
    c.interfaces = "<entry name=\"tunnel.1\"><ip><entry name=\"192.0.2.1/30\"/></ip></entry><entry name=\"tunnel.2\"/>".into();
    c.zones = c.zones.replace("<member>tunnel.1</member>", "<member>tunnel.1</member><member>tunnel.2</member>");
    c.routes += &route("large", "10.0.0.0/8", "tunnel.2");
    c
}
#[test]
fn blocage_sur_le_tunnel_de_la_route() {
    let source = |s: &str| format!("<source>{}</source>", m(s));
    // Source hors des proxy-ID : avant NAT, ou simplement non prévue.
    for (proxy, src) in [("192.0.2.1/32", "any"), ("10.0.0.0/25", "10.0.0.200"), ("192.0.2.1/32", "10.0.0.0/24")] {
        for de in ["trust", "any"] {
            let mut c = larges(proxy);
            c.regles = regle("Bloque", de, "any", "10.99.5.0/24", "<action>deny</action>").replace(&source("any"), &source(src)) + &regle("Ouvre", "trust", "vpn", "any", "");
            let r = c.conv();
            let p = politique(&r, "\"Bloque\"");
            assert!(p.contains("\"tunnel.1\"") || p.contains("dstintf \"any\""), "{proxy} {src} {de} : {p}");
            contient(p, &["action deny"]);
        }
    }
}
#[test]
fn autorisation_sur_le_tunnel_de_la_route() {
    let mut c = larges("192.0.2.1/32");
    c.regles = regle("Permis", "any", "any", "10.99.5.0/24", "").replace("<source><member>any</member></source>", "<source><member>10.0.0.0/24</member></source>");
    let r = c.conv();
    contient(politique(&r, "\"Permis\""), &["set dstintf \"tunnel.1\""]);
    assert!(!r.rapport().contains("ce flux ne passera pas"), "{}", r.rapport());
}

/* ---------- route par défaut reçue de l'opérateur ---------- */

fn dynamique(c: &C, corps: &str) -> String {
    c.xml().replace("<entry name=\"ethernet1/1\"><layer3><ip><entry name=\"203.0.113.2/29\"/></ip></layer3></entry>", &format!("<entry name=\"ethernet1/1\"><layer3>{corps}</layer3></entry>"))
        .replace("<nexthop><ip-address>203.0.113.1</ip-address></nexthop><interface>ethernet1/1</interface><destination>0.0.0.0/0</destination>", "<interface>tunnel.1</interface><destination>0.0.0.0/0</destination>")
}
#[test]
fn defaut_recu_contre_tunnel_par_defaut() {
    let ifaces = vec![LigneIface { src: "ethernet1/1".into(), dst: "port1".into(), ip: String::new(), wan: true }, LigneIface { src: "ethernet1/2".into(), dst: "port2".into(), ip: "10.0.0.1/24".into(), wan: false }];
    let essai = |corps: &str| convertir(&dynamique(&C::new(), corps), false, &Options { ifaces: ifaces.clone(), ..Default::default() });
    for (debut, fin) in [("<dhcp-client><enable>yes</enable>", "</dhcp-client>"), ("<pppoe><enable>yes</enable>", "</pppoe>")] {
        let r = essai(&format!("{debut}<create-default-route>no</create-default-route>{fin}"));
        contient(fichier(&r, "ifs"), &["set defaultgw disable"]);
        assert_eq!(r.risques().count(), 0, "{}", r.rapport());
        for dit in ["<create-default-route>yes</create-default-route>", ""] {
            let r = essai(&format!("{debut}{dit}{fin}"));
            contient(fichier(&r, "ifs"), &["set defaultgw enable"]);
            assert!(r.risques().any(|p| p.lieu == "Route par défaut" && p.msg.contains("tunnel.1")), "{}", r.rapport());
        }
        // Sans table des interfaces, « defaultgw disable » n'est écrit nulle part : le risque reste.
        let r = convertir(&dynamique(&C::new(), &format!("{debut}<create-default-route>no</create-default-route>{fin}")), false, &Options::default());
        assert!(!fichier(&r, "ifs").contains("defaultgw"));
        assert!(r.risques().any(|p| p.lieu == "Route par défaut" && p.msg.contains("tunnel.1")), "{}", r.rapport());
    }
}

/* ---------- raccordements ---------- */

#[test]
fn interface_tunnel_nue_et_plusieurs_vsys() {
    let c = C::new();
    let avec = |ici: &str, la: &str| {
        let import = |l: &str| format!("<import><network><interface>{}</interface></network></import>", m(l));
        let t = c.xml().replace("tunnel.1", "tunnel").replace("<entry name=\"tunnel\"/></units>", "</units>").replace("<entry name=\"vsys1\">", &format!("<entry name=\"vsys1\">{}", import(ici))).replace("</vsys>", &format!("<entry name=\"vsys2\">{}</entry></vsys>", import(la)));
        convertir(&t, false, &Options::default())
    };
    let r = avec("ethernet1/1,ethernet1/2,tunnel", "ethernet1/3");
    contient(fichier(&r, "vpn"), &["set dst 10.99.0.0 255.255.0.0\n        set device", "set dst 10.99.0.0 255.255.0.0\n        set blackhole enable"]);
    assert_eq!(r.ir.tunnels.len(), 1);
    let r = avec("ethernet1/1,ethernet1/2", "ethernet1/3,tunnel");
    assert!(r.ir.tunnels.is_empty());
    contient(&r.rapport(), &["Tunnels IPsec d'un autre système virtuel"]);
}
#[test]
fn passerelle_dans_le_bon_reseau() {
    let par = |hop: &str| format!("<entry name=\"b\"><nexthop><ip-address>{hop}</ip-address></nexthop><destination>10.99.0.0/16</destination></entry>");
    // Réseau d'une adresse secondaire du tunnel.
    let mut c = C::new();
    c.interfaces = "<entry name=\"tunnel.1\"><ip><entry name=\"192.0.2.1/30\"/><entry name=\"192.0.2.17/29\"/></ip></entry>".into();
    c.routes = par("192.0.2.18");
    contient(fichier(&c.conv(), "vpn"), &[ROUTE, NOIRE]);
    // Réseau du tunnel plus large que le réseau interne : le plus précis l'emporte.
    c.interfaces = "<entry name=\"tunnel.1\"><ip><entry name=\"10.255.0.1/8\"/></ip></entry>".into();
    c.routes = par("10.0.0.254").replace("10.99.0.0/16", "172.20.0.0/16");
    let r = c.conv();
    contient(fichier(&r, "routes"), &["set dst 172.20.0.0 255.255.0.0\n        set gateway 10.0.0.254\n        set device \"ethernet1/2\""]);
    assert!(!fichier(&r, "vpn").contains("172.20.0.0"));
}
#[test]
fn reseau_d_une_interface_tunnel_sans_ipsec() {
    let mut c = C::new();
    c.interfaces += "<entry name=\"tunnel.2\"><ip><entry name=\"192.0.2.5/30\"/></ip></entry>";
    let r = c.conv();
    contient(fichier(&r, "routes"), &["set dst 192.0.2.4 255.255.255.252\n        set blackhole enable"]);
    contient(&r.rapport(), &["Réseau 192.0.2.4/30 de l'interface « tunnel.2 »"]);
}
#[test]
fn deux_phases_1_adresse_locale_ecrite_d_un_cote() {
    let mut c = deux();
    c.passerelles = GW.to_string() + &second(GW).replace("198.51.100.8", "198.51.100.7").replace("<ip>203.0.113.2/29</ip>", "");
    c.routes += &route("c", "10.98.0.0/16", "tunnel.2");
    let r = c.conv();
    contient(&r.rapport(), &["Même correspondant et même interface que le tunnel « tunnel.1 »"]);
    contient(fichier(&r, "vpn"), &["edit \"tunnel.2\"\n        set status down"]);
}
#[test]
fn tunnel_non_cree_ne_coupe_que_son_trafic() {
    // Route par défaut dans un tunnel non créé : les réseaux raccordés et les routes plus précises restent joints.
    let c = C { regles: regle("Interne", "trust", "trust", "any", "") + &regle("Site", "trust", "trust", "10.98.0.0/16", "") + &regle("Large", "any", "any", "8.8.8.0/24", ""), ..C::new() }.gw("<ip>198.51.100.7</ip>", "<dynamic/>");
    let t = c.xml().replace("<nexthop><ip-address>203.0.113.1</ip-address></nexthop><interface>ethernet1/1</interface><destination>0.0.0.0/0</destination>", "<interface>tunnel.1</interface><destination>0.0.0.0/0</destination>")
        .replace("</static-route>", "<entry name=\"site\"><nexthop><ip-address>10.0.0.254</ip-address></nexthop><interface>ethernet1/2</interface><destination>10.98.0.0/16</destination></entry></static-route>");
    let r = convertir(&t, false, &Options::default());
    contient(politique(&r, "\"Interne\""), &["set dstintf \"ethernet1/2\"", "set dstaddr \"all\""]);
    assert!(!politique(&r, "\"Site\"").contains("A_COMPLETER"));
    // Retenu par la route « blackhole », et annoncé.
    assert!(r.rapport().lines().any(|l| l.contains("\"Large\"") && l.contains("Tunnel IPsec « tunnel.1 » non créé")), "{}", r.rapport());
    contient(fichier(&r, "vpn"), &["set dst 0.0.0.0 0.0.0.0\n        set blackhole enable"]);
}

/* ---------- ce que les routes lues ne disent pas ---------- */

#[test]
fn regle_pbf_qui_jette() {
    let essai = |x: &str| convertir(&C::new().xml().replace("<rulebase>", &format!("<rulebase><pbf><rules><entry name=\"Jeter\"><action><discard/></action>{x}</entry></rules></pbf>")), false, &Options::default());
    assert!(essai("").risques().any(|p| p.msg.contains("Jeter")));
    assert_eq!(essai("<disabled>yes</disabled>").risques().count(), 0);
}
#[test]
fn bgp_sans_enable_avec_voisins() {
    let mut c = C::new();
    for (x, n) in [("<peer-group><entry name=\"g\"/></peer-group>", 1), ("", 0), ("<enable>no</enable><peer-group><entry name=\"g\"/></peer-group>", 0)] {
        c.plus = format!("<protocol><bgp>{x}</bgp></protocol>");
        assert_eq!(c.conv().risques().count(), n, "{x}");
    }
}
#[test]
fn tunnel_actif_sans_aucune_route() {
    let mut c = C::new();
    c.routes = String::new();
    let r = c.conv();
    contient(fichier(&r, "vpn"), &["edit \"tunnel.1\"\n        set status down"]);
    assert!(r.risques().any(|p| p.msg.contains("aucune route lue ne mène à ces tunnels actifs : tunnel.1")), "{}", r.rapport());
    // Le routage dynamique l'explique déjà : un seul risque, et le tunnel reste actif.
    c.plus = "<protocol><bgp><enable>yes</enable></bgp></protocol>".into();
    let r = c.conv();
    assert_eq!(r.risques().count(), 1);
    assert!(!fichier(&r, "vpn").contains("status down"));
}

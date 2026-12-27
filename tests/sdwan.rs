//! SD-WAN FortiGate et objets routeur Stormshield, dans les deux sens.

use sw1tch::{convertir, LigneIface, Options, Resultat};

#[track_caller]
fn contient(t: &str, l: &[&str]) {
    l.iter().for_each(|x| assert!(t.contains(x), "absent : {x}\n{t}"));
}
#[track_caller]
fn absent(t: &str, l: &[&str]) {
    l.iter().for_each(|x| assert!(!t.contains(x), "de trop : {x}\n{t}"));
}
fn fichier<'a>(r: &'a Resultat, id: &str) -> &'a str {
    r.fichiers.iter().find(|f| f.id == id).map_or("", |f| f.texte.as_str())
}
#[track_caller]
fn signale(r: &Resultat, sev: &str, m: &[&str]) {
    let l = &r.ir.issues;
    assert!(l.iter().any(|p| p.sev == sev && m.iter().all(|x| p.lieu.contains(x) || p.msg.contains(x))), "aucun point {sev} avec {m:?}\n{l:#?}");
}
#[track_caller]
fn propre(r: &Resultat) {
    assert_eq!((r.elargis(), r.ecarts()), (0, 0), "{:#?}", r.verif);
}
/// Lignes de filtrage écrites, dans l'ordre.
fn regles(r: &Resultat) -> Vec<&str> {
    fichier(r, "conf").lines().filter(|l| l.contains("RULE INSERT") && l.contains("type=filter")).collect()
}

/* ---------- FortiGate vers Stormshield ---------- */

const BASE: &str = "config system interface
edit port1
set ip 203.0.113.2 255.255.255.0
set role wan
next
edit port2
set ip 10.0.2.1 255.255.255.0
set role lan
next
edit port3
set ip 198.51.100.2 255.255.255.0
set role wan
next
end
config firewall address
edit voix
set subnet 10.0.2.64 255.255.255.192
next
edit operateur
set subnet 192.0.2.0 255.255.255.128
next
end
";
const DEFAUT: &str = "config router static\nedit 1\nset sdwan-zone virtual-wan-link\nnext\nend\n";
fn sdwan(tete: &str, m1: &str, m2: &str, services: &str) -> String {
    format!("config system sdwan\nset status enable\n{tete}\nconfig zone\nedit virtual-wan-link\nnext\nend\nconfig members\nedit 1\nset interface port1\nset gateway 203.0.113.1\n{m1}\nnext\nedit 2\nset interface port3\nset gateway 198.51.100.1\n{m2}\nnext\nend\nconfig health-check\nedit dns\nset server 192.0.2.53\nset interval 1500\nset failtime 4\nset members 1 2\nconfig sla\nedit 1\nset latency-threshold 150\nset jitter-threshold 50\nset packetloss-threshold 2\nnext\nend\nnext\nend\nconfig service\n{services}\nend\nend\n")
}
fn politique(n: u8, src: &str, dst: &str, vers: &str) -> String {
    format!("config firewall policy\nedit {n}\nset srcintf port2\nset dstintf {vers}\nset srcaddr {src}\nset dstaddr {dst}\nset action accept\nset schedule always\nset service ALL\nset nat enable\nnext\nend\n")
}
fn vers_sns(suite: &str) -> Resultat {
    vers_sns_plus(suite, &[], "")
}
fn vers_sns_plus(suite: &str, plus: &[(&str, &str, &str, bool)], sns: &str) -> Resultat {
    let l = [("port1", "out", "203.0.113.2/24", true), ("port2", "in", "10.0.2.1/24", false), ("port3", "dmz1", "198.51.100.2/24", true)];
    let ifaces = l.iter().chain(plus).map(|x| LigneIface { src: x.0.into(), dst: x.1.into(), ip: x.2.into(), wan: x.3 }).collect();
    convertir(&format!("{BASE}{suite}"), true, &Options { ifaces, sns: sns.into(), ..Default::default() })
}

#[test]
fn route_par_defaut_et_nat_par_lien() {
    let r = vers_sns(&(sdwan("", "", "", "") + DEFAUT + &politique(1, "all", "all", "virtual-wan-link")));
    contient(fichier(&r, "conf"), &[
        "name=SDWAN_virtual-wan-link monitor=icmp loadbalancing=srchash onfailpolicy=block tries=4 triesup=5 wait=1 frequency=2",
        "srcif=in dsttarget=any dstif=out dstport=any natsrctarget=Firewall_out",
        "srcif=in dsttarget=any dstif=dmz1 dstport=any natsrctarget=Firewall_dmz1",
    ]);
    contient(fichier(&r, "routes"), &["DEFAULTROUTE SET type=ipv4 name=SDWAN_virtual-wan-link"]);
    absent(fichier(&r, "conf"), &[" route="]);
    signale(&r, "verify", &["Route 1", "devient la route par défaut", "bloqué si tous"]);
    let c = fichier(&r, "conf");
    assert!(c.find("OBJECT ROUTER NEW").unwrap() < c.find("CONFIG OBJECT ACTIVATE").unwrap());
    assert!(c.find("name=NET_198_51_100_1 ").unwrap() < c.find("OBJECT ROUTER NEW").unwrap());
    propre(&r);
}
#[test]
fn priorite_des_liens_en_secours() {
    let r = vers_sns(&(sdwan("set load-balance-mode weight-based", "set weight 5\nset priority 10", "set weight 2", "") + DEFAUT));
    contient(fichier(&r, "conf"), &["loadbalancing=connhash onfailpolicy=block gatewaythreshold=1", "type=principalgateway host=NET_198_51_100_1 check=NET_192_0_2_53 weight=2", "type=backupgateway host=NET_203_0_113_1"]);
    signale(&r, "verify", &["Priorité des liens reprise", "port3 en service", "port1 en secours"]);
    signale(&r, "verify", &["weight-based", "par connexion"]);
}
#[test]
fn regle_sla_sur_une_partie_du_trafic() {
    let s = "edit 1\nset name voix\nset mode sla\nset src voix\nset dst operateur\nset protocol 17\nset start-port 5060\nset end-port 5061\nconfig sla\nedit dns\nset id 1\nnext\nend\nset priority-members 1 2\nnext";
    let r = vers_sns(&(sdwan("", "set cost 20", "set cost 5", s) + DEFAUT + &politique(1, "all", "all", "virtual-wan-link")));
    let c = fichier(&r, "conf");
    contient(c, &["name=SDWAN_R_voix monitor=icmp loadbalancing=none onfailpolicy=pass", "slause=1 slalatency=150 slajitter=30 slalossrate=2"]);
    // Coût le plus bas d'abord.
    assert!(c.find("name=SDWAN_R_voix type=principalgateway host=NET_198_51_100_1").unwrap() < c.find("name=SDWAN_R_voix type=backupgateway host=NET_203_0_113_1").unwrap());
    let l = regles(&r);
    assert_eq!(l.len(), 4, "{l:#?}");
    for x in &l[..2] {
        contient(x, &["action=pass", "srctarget=voix", "dsttarget=operateur", "route=SDWAN_R_voix", "dstport=udp_5060"]);
    }
    l[2..].iter().for_each(|x| absent(x, &["route="]));
    signale(&r, "verify", &["Règle SD-WAN voix", "SDWAN_R_voix", "30 ms"]);
    propre(&r);
}
#[test]
fn regle_qui_couvre_toute_la_politique() {
    let s = "edit 1\nset name tout\nset mode manual\nset src all\nset dst all\nset priority-members 2 1\nnext";
    let r = vers_sns(&(sdwan("", "", "", s) + DEFAUT + &politique(1, "voix", "all", "virtual-wan-link")));
    let l = regles(&r);
    assert_eq!(l.len(), 2, "{l:#?}");
    l.iter().for_each(|x| contient(x, &["route=SDWAN_R_tout"]));
    propre(&r);
}
#[test]
fn premiere_regle_sdwan_gagne() {
    let s = "edit 1\nset name a\nset src voix\nset dst all\nset priority-members 1\nnext\nedit 2\nset name b\nset src all\nset dst all\nset priority-members 2\nnext";
    let r = vers_sns(&(sdwan("", "", "", s) + DEFAUT + &politique(1, "all", "all", "virtual-wan-link")));
    let l = regles(&r);
    assert_eq!(l.len(), 4, "{l:#?}");
    contient(l[0], &["srctarget=voix", "route=SDWAN_R_a"]);
    contient(l[3], &["srctarget=any", "route=SDWAN_R_b"]);
}
#[test]
fn sortie_any_jamais_vers_l_interne() {
    let s = "edit 1\nset name tout\nset src all\nset dst all\nset priority-members 2\nnext";
    let r = vers_sns(&(sdwan("", "", "", s) + DEFAUT + &politique(1, "all", "all", "any")));
    for x in regles(&r).iter().filter(|x| x.contains("route=")) {
        absent(x, &["dsttarget=any", "10_0_2_0"]);
    }
    assert!(regles(&r).iter().any(|x| x.contains("route=")));
    propre(&r);
}
#[test]
fn reseau_route_en_interne_hors_du_choix_du_lien() {
    let s = "edit 1\nset name tout\nset src all\nset dst all\nset priority-members 2\nnext";
    let route = DEFAUT.replace("next\nend", "next\nedit 2\nset dst 10.40.0.0 255.255.0.0\nset gateway 10.0.2.254\nset device port2\nnext\nend");
    let r = vers_sns(&(sdwan("", "", "", s) + &route + &politique(1, "all", "all", "virtual-wan-link")));
    let l = regles(&r);
    assert!(l.iter().any(|x| x.contains("route=SDWAN_R_tout")));
    l.iter().filter(|x| x.contains("route=")).for_each(|x| absent(x, &["dsttarget=any"]));
    contient(fichier(&r, "conf"), &["begin=10.41.0.0 "]);
    propre(&r);
}
#[test]
fn condition_sans_equivalent_nommee() {
    let s = "edit 1\nset name visio\nset internet-service enable\nset internet-service-name Visio\nset priority-members 2\nnext\nedit 2\nset name qualite\nset mode priority\nset src all\nset dst operateur\nset health-check dns\nset priority-members 1 2\nnext\nedit 3\nset name partage\nset mode load-balance\nset src voix\nset dst all\nset priority-members 1 2\nnext";
    let r = vers_sns(&(sdwan("", "", "", s) + DEFAUT + &politique(1, "all", "all", "virtual-wan-link")));
    signale(&r, "manual", &["Règle SD-WAN visio", "Internet Service", "route par défaut"]);
    signale(&r, "manual", &["Règle SD-WAN qualite", "meilleur lien"]);
    signale(&r, "verify", &["Règle SD-WAN partage", "par connexion"]);
    contient(fichier(&r, "conf"), &["name=SDWAN_R_partage monitor=icmp loadbalancing=connhash", "name=SDWAN_R_qualite"]);
    absent(fichier(&r, "conf"), &["SDWAN_R_visio"]);
}
#[test]
fn route_statique_sans_repartition() {
    let route = "config router static\nedit 1\nset dst 172.16.0.0 255.240.0.0\nset sdwan-zone virtual-wan-link\nnext\nend\n";
    let r = vers_sns(&(sdwan("", "", "", "") + route));
    contient(fichier(&r, "routes"), &["ROUTE ADD remote=RT_172_16_0_0_12 gateway=SDWAN_virtual-wan-link_RT"]);
    contient(fichier(&r, "conf"), &["name=SDWAN_virtual-wan-link_RT monitor=icmp loadbalancing=none"]);
    // Déjà couverte par la route par défaut : rien à écrire.
    let r = vers_sns(&(sdwan("", "", "", "") + &route.replace("next\nend", "next\nedit 2\nset sdwan-zone virtual-wan-link\nnext\nend")));
    absent(fichier(&r, "routes"), &["ROUTE ADD"]);
    signale(&r, "info", &["172.16.0.0/12", "déjà couverte"]);
}
fn tunnel(suite: &str, d: &str) -> String {
    format!("config vpn ipsec phase1-interface\nedit vpnb\nset interface port1\nset ike-version 2\nset remote-gw 192.0.2.9\nset proposal aes256-sha256\nset dhgrp 14\n{suite}\nnext\nend\nconfig vpn ipsec phase2-interface\nedit p2\nset phase1name vpnb\nset proposal aes256-sha256\nset dhgrp 14\nset src-subnet 0.0.0.0 0.0.0.0\nset dst-subnet {d}\nnext\nend\n")
}
fn mixte(services: &str) -> String {
    sdwan("", "", "", services).replace("\nend\nconfig health", "\nedit 3\nset interface vpnb\nset zone overlay\nnext\nend\nconfig health")
}
#[test]
fn tunnel_membre_jamais_remplace_par_un_wan() {
    let s = "edit 1\nset name siege\nset src all\nset dst operateur\nset priority-members 3 1\nnext";
    let suite = DEFAUT.to_string() + &politique(1, "all", "all", "virtual-wan-link");
    // Phase 2 d'un autre réseau : le tunnel ne porte pas ce trafic, il partirait en clair.
    let r = vers_sns(&(mixte(s) + &tunnel("", "10.50.0.0 255.255.0.0") + &suite));
    let c = fichier(&r, "conf");
    absent(c, &["SDWAN_R_siege", "host=vpnb"]);
    let l = regles(&r);
    let b = l.iter().position(|x| x.contains("action=block") && x.contains("dsttarget=operateur") && x.contains("dstif=out")).expect("blocage absent");
    assert!(b < l.iter().position(|x| x.contains("action=pass")).unwrap());
    signale(&r, "manual", &["Règle SD-WAN siege", "vpnb", "en clair"]);
    signale(&r, "manual", &["SD-WAN overlay", "non créé", "tunnel IPsec"]);
    assert_eq!(r.elargis(), 0);
    // Une règle SD-WAN placée avant garde son trafic : le blocage vient après elle.
    let avant = format!("edit 7\nset name voix\nset src voix\nset dst operateur\nset priority-members 2\nnext\n{s}");
    let r = vers_sns(&(mixte(&avant) + &tunnel("", "10.50.0.0 255.255.0.0") + &suite));
    let l = regles(&r);
    assert!(l.iter().position(|x| x.contains("route=SDWAN_R_voix")).unwrap() < l.iter().position(|x| x.contains("dsttarget=operateur") && x.contains("action=block")).unwrap());
    // Tunnel actif qui porte ces réseaux : rien à bloquer.
    let r = vers_sns(&(mixte(s) + &tunnel("", "192.0.2.0 255.255.255.0") + &suite));
    assert!(!regles(&r).iter().any(|x| x.contains("dsttarget=operateur")));
    // Condition illisible : le risque est dit.
    let r = vers_sns(&(mixte(&s.replace("set dst operateur", "set internet-service enable")) + &tunnel("", "10.50.0.0 255.255.0.0") + &suite));
    assert!(r.risques().any(|p| p.lieu == "Règle SD-WAN siege"));
}
#[test]
fn zone_melant_wan_et_tunnel_non_ecrite() {
    let conf = mixte("").replace("set zone overlay\n", "");
    let r = vers_sns(&(conf + &tunnel("", "10.50.0.0 255.255.0.0") + "config router static\nedit 1\nset sdwan-zone virtual-wan-link\nnext\nedit 2\nset gateway 203.0.113.1\nset device port1\nset distance 20\nnext\nend\n" + &politique(1, "all", "all", "virtual-wan-link")));
    absent(fichier(&r, "conf"), &["OBJECT ROUTER"]);
    assert!(r.risques().any(|p| p.lieu == "Route 1"), "{:#?}", r.ir.issues);
}

/* ---------- Stormshield vers FortiGate ---------- */

const SNS: &str = "[ethernet0]
name=out
state=1
protected=0
address=203.0.113.2
mask=255.255.255.0
[ethernet1]
name=in
state=1
protected=1
address=10.0.2.1
mask=255.255.255.0
[ethernet2]
name=dmz1
state=1
protected=0
address=198.51.100.2
mask=255.255.255.0
CONFIG OBJECT HOST NEW name=gw1 ip=203.0.113.1 resolve=static
CONFIG OBJECT HOST NEW name=gw2 ip=198.51.100.1 resolve=static
CONFIG OBJECT HOST NEW name=dns ip=192.0.2.53 resolve=static
CONFIG OBJECT NETWORK NEW name=voix ip=10.0.2.64 mask=255.255.255.192
CONFIG OBJECT SERVICE NEW name=sip port=5060 toport=5061 proto=udp
";
const MULTI: &str = "CONFIG OBJECT ROUTER NEW name=multi monitor=icmp loadbalancing=srchash onfailpolicy=block tries=4 wait=2 frequency=10
CONFIG OBJECT ROUTER GATEWAY ADD name=multi type=principalgateway host=gw1 check=dns weight=1
CONFIG OBJECT ROUTER GATEWAY ADD name=multi type=principalgateway host=gw2 check=dns weight=1
";
const VOIX: &str = "CONFIG OBJECT ROUTER NEW name=rvoix monitor=icmp loadbalancing=none onfailpolicy=pass slause=1 slalatency=150 slalossrate=1.5
CONFIG OBJECT ROUTER GATEWAY ADD name=rvoix type=backupgateway host=gw1 check=dns
CONFIG OBJECT ROUTER GATEWAY ADD name=rvoix type=principalgateway host=gw2 check=dns
";
fn regle(x: &str) -> String {
    format!("CONFIG FILTER RULE INSERT index=9 type=filter state=on {x}\n")
}
fn defaut(n: &str) -> String {
    format!("CONFIG NETWORK DEFAULTROUTE SET type=ipv4 name={n}\n")
}
fn vers_fgt(suite: &str) -> Resultat {
    let t = format!("{SNS}{suite}");
    let l = sw1tch::completer(&t, false, "", &[("out", "wan1"), ("in", "port2"), ("dmz1", "wan2")].map(|(s, d)| (LigneIface { src: s.into(), dst: d.into(), ..Default::default() }, None)));
    convertir(&t, false, &Options { ifaces: l, ..Default::default() })
}
const SORTIE: &str = "action=pass srctarget=any srcif=in dsttarget=internet dstport=any";

#[test]
fn objet_routeur_par_defaut_en_sdwan() {
    let nat = "CONFIG FILTER RULE INSERT index=9 type=nat state=on action=nat srctarget=any srcif=in dsttarget=internet dstif=out natsrctarget=Firewall_out natsrcport=ephemeral_fw natdsttarget=original\nCONFIG FILTER RULE INSERT index=9 type=nat state=on action=nat srctarget=any srcif=in dsttarget=internet dstif=dmz1 natsrctarget=Firewall_dmz1 natsrcport=ephemeral_fw natdsttarget=original\n";
    let r = vers_fgt(&(MULTI.to_string() + &defaut("multi") + &regle(SORTIE) + nat));
    let c = fichier(&r, "conf");
    contient(c, &[
        "config system sdwan\n    set status enable\n    set load-balance-mode source-ip-based", "edit \"SDW_wan1\"", "set interface \"wan1\"", "set gateway 198.51.100.1",
        "set server \"192.0.2.53\"\n            set protocol ping", "set interval 10000", "set probe-timeout 2000", "set failtime 4", "set members 1 2", "set dstintf \"SDW_wan1\" \"SDW_wan2\"", "set nat enable",
    ]);
    absent(c, &["dstintf \"wan", "config service\n"]);
    assert!(c.find("system sdwan").unwrap() < c.find("firewall policy").unwrap());
    contient(fichier(&r, "routes"), &["set dst 0.0.0.0 0.0.0.0\n        set sdwan-zone \"SDW_wan1\" \"SDW_wan2\""]);
    signale(&r, "verify", &["Objet routeur multi", "avec répartition"]);
    propre(&r);
}
#[test]
fn route_dans_une_regle_en_regle_sdwan() {
    let r = vers_fgt(&(MULTI.to_string() + VOIX + &defaut("multi") + &regle("action=pass srctarget=voix srcif=in dsttarget=internet dstport=sip route=rvoix") + &regle(SORTIE)));
    let c = fichier(&r, "conf");
    contient(c, &[
        "set link-cost-factor latency packet-loss", "set latency-threshold 150", "set packetloss-threshold 2", "set mode sla", "set src \"voix\"", "set dst \"all\"", "set input-device \"port2\"",
        "set protocol 17", "set start-port 5060", "set end-port 5061", "set priority-members 2 1",
    ]);
    assert_eq!(c.matches("set priority-members").count(), 1);
    assert_eq!(c.matches("set server").count(), 1, "une sonde partagée\n{c}");
    propre(&r);
}
#[test]
fn regle_sans_routeur_placee_avant_garde_la_route_par_defaut() {
    let r = vers_fgt(&(VOIX.to_string() + &defaut("gw1") + &regle("action=pass srctarget=voix srcif=in dsttarget=internet dstport=any") + &regle(&format!("{SORTIE} route=rvoix"))));
    let c = fichier(&r, "conf");
    let s = &c[c.find("config service\n").expect("aucune règle SD-WAN")..];
    contient(s, &["set name \"SNS_1\"", "set name \"SNS_2\""]);
    assert!(s.find("set priority-members 1\n").unwrap() < s.find("set priority-members 2 1\n").unwrap());
    contient(c, &["set priority 1\n", "set priority 100\n"]);
}
#[test]
fn passerelle_inconnue_ou_absente_dite() {
    let r = vers_fgt(&(MULTI.replace("host=gw2", "host=perdu") + &defaut("multi") + &regle(&format!("{SORTIE} route=multi")) + &regle(&format!("{SORTIE} route=ailleurs"))));
    absent(fichier(&r, "conf"), &["system sdwan"]);
    signale(&r, "manual", &["Objet routeur multi", "perdu"]);
    let flags = |k: usize| r.trace[k].flags.iter().map(|f| f.msg.clone()).collect::<String>();
    contient(&flags(0), &["multi", "route par défaut"]);
    contient(&flags(1), &["ailleurs", "route par défaut"]);
    absent(fichier(&r, "conf"), &["status disable"]);
}
#[test]
fn blocage_perdu_si_tous_les_liens_tombent() {
    let seul = VOIX.replace("onfailpolicy=pass", "onfailpolicy=block").lines().filter(|l| !l.contains("backup")).collect::<Vec<_>>().join("\n") + "\n";
    let r = vers_fgt(&(MULTI.to_string() + &seul + &defaut("multi") + &regle(&format!("{SORTIE} route=rvoix"))));
    signale(&r, "manual", &["Objet routeur rvoix", "bloquait", "out"]);
}
#[test]
fn route_statique_par_un_objet_routeur() {
    let r = vers_fgt(&(VOIX.to_string() + &defaut("gw1") + "CONFIG OBJECT NETWORK NEW name=site ip=172.16.0.0 mask=255.240.0.0\nCONFIG NETWORK ROUTE ADD remote=site gateway=rvoix\n" + &regle(SORTIE)));
    contient(fichier(&r, "routes"), &["set dst 172.16.0.0 255.240.0.0\n        set sdwan-zone \"SDW_wan2\" \"SDW_wan1\""]);
    contient(fichier(&r, "conf"), &["edit \"site\"", "set dst \"site\""]);
}
#[test]
fn port_de_sonde_tcp_dans_les_deux_sens() {
    let r = vers_fgt(&(MULTI.replace("monitor=icmp", "monitor=tcp_probe port=sonde") + "CONFIG OBJECT SERVICE NEW name=sonde port=443 proto=tcp\n" + &defaut("multi") + &regle(SORTIE)));
    contient(fichier(&r, "conf"), &["set protocol tcp-connect", "set port 443"]);
    let r = vers_sns(&(sdwan("", "", "", "").replace("set interval", "set protocol tcp-connect\nset port 443\nset interval") + DEFAUT));
    contient(fichier(&r, "conf"), &["monitor=tcp_probe port=SONDE_tcp_443"]);
}
#[test]
fn passerelle_derriere_un_tunnel_est_un_risque() {
    let vpn = "CONFIG OBJECT HOST NEW name=pair ip=192.0.2.9 resolve=static\nCONFIG OBJECT NETWORK NEW name=siege ip=10.50.0.0 mask=255.255.0.0\nCONFIG OBJECT HOST NEW name=gwt ip=10.50.0.1 resolve=static\nCONFIG IPSEC PEER NEW name=p1 dst=pair src=Firewall_out ikeversion=2 method=psk\nCONFIG IPSEC POLICY GATEWAY ADD slot=1 state=on local=Network_in remote=siege peer=p1\n";
    let r = vers_fgt(&(vpn.to_string() + &MULTI.replace("host=gw2", "host=gwt") + &defaut("gw1") + &regle(&format!("{SORTIE} route=multi"))));
    absent(fichier(&r, "conf"), &["system sdwan"]);
    assert!(r.risques().any(|p| p.lieu == "Objet routeur multi"), "{:#?}", r.ir.issues);
}
#[test]
fn aller_retour_garde_les_liens() {
    let s = "edit 1\nset name voix\nset src voix\nset dst operateur\nset priority-members 2 1\nnext";
    let a = vers_sns(&(sdwan("", "", "", s) + DEFAUT + &politique(1, "all", "all", "virtual-wan-link")));
    let t = format!("{SNS}{}{}", fichier(&a, "conf"), fichier(&a, "routes"));
    let l = sw1tch::completer(&t, false, "", &[("out", "wan1"), ("in", "port2"), ("dmz1", "wan2")].map(|(s, d)| (LigneIface { src: s.into(), dst: d.into(), ..Default::default() }, None)));
    let b = convertir(&t, false, &Options { ifaces: l, ..Default::default() });
    contient(fichier(&b, "conf"), &["set src \"voix", "set priority-members 2 1", "set load-balance-mode source-ip-based"]);
    propre(&b);
}

/* ---------- défauts trouvés à la relecture ---------- */

const TOUT: &str = "edit 1\nset name tout\nset src all\nset dst all\nset priority-members 2 1\nnext";
fn vers_wan(suite: &str) -> String {
    DEFAUT.to_string() + suite + &politique(1, "all", "all", "virtual-wan-link")
}
/// Nom de chaque objet routeur créé.
fn routeurs(r: &Resultat) -> Vec<String> {
    fichier(r, "conf").lines().filter_map(|l| l.strip_prefix("CONFIG OBJECT ROUTER NEW name=")).map(|l| l.split(' ').next().unwrap().to_lowercase()).collect()
}
#[test]
fn entree_par_un_tunnel_coupe_jamais_ouverte_a_tous() {
    let s = "edit 1\nset name T\nset src all\nset dst operateur\nset priority-members 2\nset input-device vpnb\nnext";
    let coupe = tunnel("", "10.50.0.0 255.255.0.0").replace("set remote-gw 192.0.2.9", "set type dynamic");
    for (src, dst) in [("all", "all"), ("voix", "all")] {
        let r = vers_sns(&(sdwan("", "", "", s) + &coupe + DEFAUT + &politique(1, src, dst, "virtual-wan-link").replace("srcintf port2", "srcintf port2 vpnb")));
        // La contre-vérification doit voir ce défaut d'elle-même.
        assert_eq!(r.elargis(), 0, "{:#?}", r.verif);
        regles(&r).iter().filter(|x| x.contains("action=pass")).for_each(|x| contient(x, &["srcif=in "]));
    }
}
#[test]
fn noms_ecrits_tous_differents() {
    // Noms proches, puis noms longs coupés au même endroit.
    let long = "n".repeat(34);
    for (a, b) in [("Voix 1", "Voix/1"), ("Voix", "voix"), (&*format!("{long}a"), &*format!("{long}A"))] {
        let s = format!("edit 1\nset name \"{a}\"\nset src voix\nset dst operateur\nset priority-members 1\nnext\nedit 2\nset name \"{b}\"\nset src all\nset dst all\nset priority-members 2\nnext");
        let r = vers_sns(&(sdwan("", "", "", &s) + &vers_wan("")));
        let n = routeurs(&r);
        assert_eq!(n.iter().collect::<std::collections::HashSet<_>>().len(), 3, "{n:?}");
        let l = regles(&r);
        let route = |x: &str| x.split(" route=").nth(1).unwrap().split(' ').next().unwrap().to_lowercase();
        assert_ne!(route(l[0]), route(l[2]));
        l.iter().for_each(|x| assert!(n.contains(&route(x)), "{x}"));
    }
}
#[test]
fn noms_du_client_jamais_repris() {
    let s = "edit 1\nset name T\nset src voix\nset dst all\nset priority-members 1\nnext";
    let objets = "config firewall address\nedit \"SDWAN R T\"\nset subnet 10.0.2.9 255.255.255.255\nnext\nedit \"sdwan virtual-wan-link\"\nset subnet 10.0.2.8 255.255.255.255\nnext\nend\nconfig firewall service custom\nedit SONDE_tcp_443\nset tcp-portrange 8443\nnext\nend\n";
    let r = vers_sns(&(objets.to_string() + &sdwan("", "", "", s).replace("set interval", "set protocol tcp-connect\nset port 443\nset interval") + DEFAUT
        + &politique(1, "\"SDWAN R T\" \"sdwan virtual-wan-link\" voix", "all", "virtual-wan-link").replace("set service ALL", "set service SONDE_tcp_443")));
    let c = fichier(&r, "conf");
    // Chaque nom n'est créé qu'une fois, et la sonde cite bien son propre service.
    let mut vus = std::collections::HashSet::new();
    for l in c.lines().filter(|l| l.starts_with("CONFIG OBJECT") && l.contains(" NEW name=")) {
        let n = l.split("name=").nth(1).unwrap().split(' ').next().unwrap().to_lowercase();
        assert!(vus.insert(n), "nom pris deux fois : {l}\n{c}");
    }
    let sonde = c.lines().find(|l| l.contains("Sonde SD-WAN")).unwrap().split("name=").nth(1).unwrap().split(' ').next().unwrap();
    contient(c, &[&format!("name={sonde} port=443 proto=tcp"), &format!("monitor=tcp_probe port={sonde} ")]);
    contient(fichier(&r, "routes"), &[&format!("DEFAULTROUTE SET type=ipv4 name={}", c.split("CONFIG OBJECT ROUTER NEW name=").nth(1).unwrap().split(' ').next().unwrap())]);
    propre(&r);
}
#[test]
fn sans_repartition_un_principal_puis_des_secours() {
    let r = vers_sns(&(sdwan("", "", "", TOUT) + &vers_wan("")));
    contient(fichier(&r, "conf"), &[
        "name=SDWAN_R_tout monitor=icmp loadbalancing=none onfailpolicy=pass gatewaythreshold=1 activateallbackup=off",
        "name=SDWAN_R_tout type=principalgateway host=NET_198_51_100_1", "name=SDWAN_R_tout type=backupgateway host=NET_203_0_113_1",
    ]);
    // Selon le débit : le premier lien, puis le suivant en secours.
    let r = vers_sns(&(sdwan("set load-balance-mode usage-based", "", "", "") + DEFAUT));
    contient(fichier(&r, "conf"), &["loadbalancing=none onfailpolicy=block gatewaythreshold=1 activateallbackup=off", "type=backupgateway host=NET_198_51_100_1"]);
    // Trois liens : le troisième ne prend jamais le relais, et le rapport le dit.
    let trois = sdwan("", "", "", &TOUT.replace("2 1", "2 1 3")).replace("\nend\nconfig health", "\nedit 3\nset interface port4\nset gateway 192.0.2.129\nnext\nend\nconfig health").replace("set members 1 2", "set members 1 2 3");
    let ifc = "config system interface\nedit port4\nset ip 192.0.2.130 255.255.255.128\nset role wan\nnext\nend\n";
    let r = vers_sns_plus(&(ifc.to_string() + &trois + &vers_wan("")), &[("port4", "dmz2", "192.0.2.130/25", true)], "");
    let c = fichier(&r, "conf");
    assert_eq!(c.lines().filter(|l| l.contains("name=SDWAN_R_tout type=principalgateway")).count(), 1, "{c}");
    signale(&r, "manual", &["Règle SD-WAN tout", "port3 sert", "port1 prend le relais", "port4", "jamais"]);
}
#[test]
fn route_statique_un_principal_et_un_secours() {
    let route = "config router static\nedit 1\nset dst 172.16.0.0 255.240.0.0\nset sdwan-zone virtual-wan-link\nnext\nend\n";
    let r = vers_sns(&(sdwan("", "", "", "") + route));
    let c = fichier(&r, "conf");
    contient(c, &["name=SDWAN_virtual-wan-link_RT type=principalgateway host=NET_203_0_113_1", "name=SDWAN_virtual-wan-link_RT type=backupgateway host=NET_198_51_100_1"]);
    // Un seul lien : la route statique refuse aussi un objet routeur à répartition.
    let seul = sdwan("", "", "set status disable", "").replace("set members 1 2", "set members 1");
    let r = vers_sns(&(seul + route));
    let n = fichier(&r, "routes").split("remote=RT_172_16_0_0_12 gateway=").nth(1).unwrap().split(' ').next().unwrap().trim().to_string();
    contient(fichier(&r, "conf"), &[&format!("name={n} monitor=icmp loadbalancing=none")]);
}
#[test]
fn partage_entre_wan_et_tunnel_bloque() {
    let s = "edit 1\nset name T\nset src all\nset dst operateur\nset priority-members 1 3\nset load-balance enable\nnext";
    let r = vers_sns(&(mixte(s) + &tunnel("", "10.50.0.0 255.255.0.0") + &vers_wan("")));
    assert!(regles(&r).iter().any(|x| x.contains("action=block") && x.contains("dsttarget=operateur") && x.contains("dstif=out")), "{:#?}", regles(&r));
    signale(&r, "manual", &["Règle SD-WAN T", "partag", "bloque"]);
    assert!(!r.ir.issues.iter().any(|p| p.lieu == "Règle SD-WAN T" && p.msg.contains("que de secours")));
}
#[test]
fn blocage_annonce_seulement_s_il_est_ecrit() {
    let s = "edit 1\nset name T\nset src all\nset dst operateur\nset priority-members 3\nnext";
    let fqdn = "config firewall address\nedit intra\nset type fqdn\nset fqdn intra.example.com\nnext\nend\n";
    let conf = |dst: &str| fqdn.to_string() + &mixte(s) + &tunnel("", "10.50.0.0 255.255.0.0") + DEFAUT + &politique(1, "all", dst, "virtual-wan-link");
    let dit = |r: &Resultat| r.ir.issues.iter().any(|p| p.lieu == "Règle SD-WAN T" && p.msg.contains("une ligne ajoutée bloque"));
    let r = vers_sns(&conf("intra"));
    assert!(!regles(&r).iter().any(|x| x.contains("[A VERIFIER]")));
    assert!(!dit(&r), "{:#?}", r.ir.issues);
    assert!(r.risques().any(|p| p.lieu == "Règle SD-WAN T" && p.msg.contains("en clair")), "{:#?}", r.ir.issues);
    // Aucune règle ne laisse passer ce trafic : ni ligne, ni risque.
    let r = vers_sns(&conf("voix"));
    assert!(!dit(&r) && !r.risques().any(|p| p.lieu == "Règle SD-WAN T"), "{:#?}", r.ir.issues);
    assert!(dit(&vers_sns(&conf("all"))));
}
#[test]
fn blocage_du_tunnel_jamais_vers_une_dmz() {
    let s = "edit 1\nset name T\nset src all\nset dst all\nset priority-members 3 1\nnext";
    let ifc = "config system interface\nedit port4\nset ip 10.0.4.1 255.255.255.0\nset role dmz\nnext\nend\n";
    let r = vers_sns_plus(&(ifc.to_string() + &mixte(s) + &tunnel("", "10.50.0.0 255.255.0.0") + DEFAUT + &politique(1, "all", "all", "virtual-wan-link port4")), &[("port4", "dmz2", "10.0.4.1/24", false)], "");
    let l = regles(&r);
    let b: Vec<_> = l.iter().filter(|x| x.contains("action=block") && x.contains("srcif=in")).collect();
    assert_eq!(b.len(), 2, "{l:#?}");
    b.iter().for_each(|x| assert!(x.contains("dstif=out") || x.contains("dstif=dmz1"), "{x}"));
}
#[test]
fn meme_passerelle_sur_deux_liens_refusee() {
    let conf = sdwan("", "", "", &TOUT.replace("2 1", "2")).replace("set gateway 198.51.100.1", "set gateway 203.0.113.1");
    let r = vers_sns(&(conf + &vers_wan("")));
    absent(fichier(&r, "conf"), &["OBJECT ROUTER", "route="]);
    signale(&r, "manual", &["SD-WAN virtual-wan-link", "non créé", "même passerelle"]);
    signale(&r, "manual", &["Règle SD-WAN tout", "même passerelle"]);
}
#[test]
fn trafic_envoye_vers_un_lien_non_permis_reste_refuse() {
    let s = "edit 1\nset name A\nset src all\nset dst operateur\nset priority-members 1\nnext\nedit 2\nset name B\nset src all\nset dst all\nset priority-members 2\nnext";
    let r = vers_sns(&(sdwan("", "", "", s) + DEFAUT + &politique(1, "all", "all", "port3")));
    let l = regles(&r);
    contient(l[0], &["action=block", "dsttarget=operateur", "dstif=dmz1"]);
    absent(l[0], &["tunnel"]);
    contient(l[1], &["action=pass", "route=SDWAN_R_B"]);
    signale(&r, "manual", &["Règle SD-WAN A", "port1", "refusait"]);
    // Une autre règle le permettait par port1 : rien n'est bloqué.
    let r = vers_sns(&(sdwan("", "", "", s) + DEFAUT + &politique(1, "all", "all", "port3") + &politique(2, "all", "all", "port1")));
    assert!(!regles(&r).iter().any(|x| x.contains("action=block")));
    signale(&r, "manual", &["Règle SD-WAN A", "À refaire à la main"]);
}
#[test]
fn version_sns_trop_ancienne_pour_les_sondes() {
    let avec = |v: &str| vers_sns_plus(&(sdwan("", "", "", "") + DEFAUT), &[], v);
    signale(&avec("4.2.5"), "manual", &["4.3.0", "monitor", "4.2.5"]);
    for v in ["", "4.3", "4.3.0", "4.8.1"] {
        assert!(!avec(v).ir.issues.iter().any(|p| p.msg.contains("monitor=")), "{v}");
    }
}
const SITE: &str = "CONFIG OBJECT NETWORK NEW name=site ip=172.16.0.0 mask=255.240.0.0\nCONFIG OBJECT HOST NEW name=mpls ip=203.0.113.254 resolve=static\n";
fn bloc_service(r: &Resultat) -> String {
    let c = fichier(r, "conf");
    c[c.find("config service\n").expect("aucune règle SD-WAN")..].split("\n    end").next().unwrap().to_string()
}
#[test]
fn route_plus_precise_gardee_devant_la_repartition() {
    let suite = |gw: &str, dst: &str| MULTI.to_string() + VOIX + SITE + &format!("CONFIG NETWORK ROUTE ADD remote=site gateway={gw} interface=out state=1\n") + &defaut("multi")
        + &regle(&format!("action=pass srctarget=any srcif=in dsttarget={dst} dstif=out dstport=any")) + &regle("action=pass srctarget=voix srcif=in dsttarget=any dstport=any route=rvoix");
    // Toute la règle suit la route : pas de répartition.
    let r = vers_fgt(&suite("gw1", "site"));
    let s = bloc_service(&r);
    let un = s.split("next").next().unwrap();
    contient(un, &["set dst \"site\"", "set priority-members 1"]);
    absent(un, &["load-balance", "priority-members 1 2"]);
    // Une partie seulement : la route d'abord, la répartition ensuite.
    let r = vers_fgt(&suite("gw1", "any"));
    let s = bloc_service(&r);
    let l: Vec<&str> = s.split("next").collect();
    contient(l[0], &["set dst \"site\"", "set priority-members 1"]);
    absent(l[0], &["load-balance"]);
    contient(l[1], &["set dst \"all\"", "set load-balance enable"]);
    // Route impossible à écrire : le trafic suivrait la route par défaut.
    let r = vers_fgt(&suite("mpls", "site"));
    absent(fichier(&r, "routes"), &["172.16.0.0"]);
    assert!(r.risques().any(|p| p.lieu == "Route 172.16.0.0/12"), "{:#?}", r.ir.issues);
}

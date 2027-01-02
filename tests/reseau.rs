//! Services attachés aux interfaces : administration, DHCP, PPPoE, ponts, zones, SD-WAN, multicast…

use sw1tch::{convertir, LigneIface, Options, Resultat};

fn avec(t: &str, de_fgt: bool, noms: &[(&str, &str, &str, bool)]) -> Resultat {
    let ifaces = noms.iter().map(|x| LigneIface { src: x.0.into(), dst: x.1.into(), ip: x.2.into(), wan: x.3 }).collect();
    convertir(t, de_fgt, &Options { ifaces, ..Default::default() })
}
/// Trois ports : `port1` externe, `port2` et `port3` internes.
const PORTS: &str = "config system interface
edit port1
set ip 203.0.113.2 255.255.255.0
set role wan
PLUS1
next
edit port2
set ip 10.0.2.1 255.255.255.0
set role lan
PLUS2
next
edit port3
set ip 10.0.3.1 255.255.255.0
set role lan
PLUS3
next
PLUS
end
";
const CIBLES: [(&str, &str, &str, bool); 3] = [("port1", "out", "203.0.113.2/24", true), ("port2", "in", "10.0.2.1/24", false), ("port3", "dmz1", "10.0.3.1/24", false)];
fn conf(p: [&str; 4]) -> String {
    let t = PORTS.replace("PLUS1", p[0]).replace("PLUS2", p[1]).replace("PLUS3", p[2]);
    t.replace("PLUS", p[3])
}
/// FortiGate vers Stormshield : lignes en plus pour chaque port, puis sections en plus.
fn vers_sns(p: [&str; 4], suite: &str) -> Resultat {
    avec(&(conf(p) + suite), true, &CIBLES)
}
fn section(suite: &str) -> Resultat {
    vers_sns([""; 4], suite)
}
fn politique(de: &str, vers: &str) -> String {
    format!("config firewall policy\nedit 1\nset srcintf \"{de}\"\nset dstintf \"{vers}\"\nset srcaddr \"all\"\nset dstaddr \"all\"\nset action accept\nset schedule \"always\"\nset service \"HTTPS\"\nnext\nend\n")
}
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
protected=1
";
/// Stormshield vers FortiGate.
fn vers_fgt(suite: &str) -> Resultat {
    // Les ports gardent l'adresse lue : aucune ligne du tableau ne la remplace.
    let t = format!("{SNS}{suite}");
    let l = sw1tch::completer(&t, false, "", &[("out", "wan1"), ("in", "port2"), ("dmz1", "port3")].map(|(s, d)| (LigneIface { src: s.into(), dst: d.into(), ..Default::default() }, None)));
    convertir(&t, false, &Options { ifaces: l, ..Default::default() })
}
fn regle(corps: &str) -> String {
    format!("CONFIG FILTER RULE INSERT index=9 type=filter position=end state=on {corps}\n")
}

fn fichier<'a>(r: &'a Resultat, id: &str) -> &'a str {
    r.fichiers.iter().find(|f| f.id == id).map_or("", |f| &f.texte)
}
fn tout(r: &Resultat) -> String {
    r.fichiers.iter().map(|f| f.texte.as_str()).collect::<String>() + &r.rapport() + &r.json().ecrire()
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
#[track_caller]
fn signale(r: &Resultat, sev: &str, l: &[&str]) {
    assert!(r.ir.issues.iter().any(|p| p.sev == sev && l.iter().all(|x| format!("{} {}", p.lieu, p.msg).contains(x))), "aucun point « {sev} » avec {l:?} :\n{:#?}", r.ir.issues);
}

/* ---------- accès d'administration ---------- */

#[test]
fn acces_fortigate_nommes_et_jamais_ouverts() {
    let r = vers_sns(["set allowaccess ping https fmg-access scim valeur-inconnue", "set allowaccess ssh snmp", "", ""], "");
    signale(&r, "verify", &["Interface port1", "ping, https", "fmg-access, scim, valeur-inconnue", "Côté externe"]);
    signale(&r, "verify", &["Interface port2", "ssh, snmp"]);
    let f: String = r.fichiers.iter().map(|f| f.texte.as_str()).collect();
    absent(&f, &["WEBADMIN", "CONFIG SSH", "type=filter", "https"]);
}
#[test]
fn administration_fermee_mais_ouverte_par_les_regles_implicites() {
    let r = vers_sns(["", "set allowaccess https", "set allowaccess ping", ""], "");
    signale(&r, "verify", &["règles implicites", "port3"]);
}
#[test]
fn allowaccess_ecrit_si_une_regle_l_ouvrait() {
    let r = vers_fgt(&regle("action=pass srctarget=any srcif=in dsttarget=Firewall_in dstport=https,ssh"));
    // Ajout, pas remplacement : l'accès déjà en place sur le port reste.
    contient(fichier(&r, "ifs"), &["append allowaccess https ssh\n"]);
    assert_eq!(fichier(&r, "ifs").matches("allowaccess").count(), 1);
    signale(&r, "verify", &["Interface in", "allowaccess écrit", "trusthost"]);
}
#[test]
fn allowaccess_non_ecrit_si_l_acces_serait_elargi() {
    let mgmt = "CONFIG OBJECT HOST NEW name=mgmt ip=10.0.2.9 resolve=static\n";
    for (c, m) in [
        ("action=pass srctarget=any srcif=out dsttarget=Firewall_out dstport=https", "interface externe"),
        ("action=pass srctarget=mgmt srcif=in dsttarget=Firewall_in dstport=https", "limite les sources"),
        ("action=pass srctarget=any dsttarget=Firewall_in dstport=https", "non précisée"),
        ("action=pass srctarget=any srcif=in dsttarget=Firewall_in dstport=any", "tous les services"),
    ] {
        let r = vers_fgt(&(mgmt.to_string() + &regle(c)));
        absent(fichier(&r, "ifs"), &["allowaccess"]);
        signale(&r, "verify", &["https", "non écrit dans allowaccess", m]);
    }
    let r = vers_fgt(&format!("{mgmt}{}{}", regle("action=block srctarget=mgmt srcif=in dsttarget=Firewall_in dstport=https"), regle("action=pass srctarget=any srcif=in dsttarget=Firewall_in dstport=https")));
    absent(fichier(&r, "ifs"), &["allowaccess"]);
}
#[test]
fn https_non_ecrit_si_l_administration_etait_reservee() {
    let r = vers_fgt(&("CONFIG WEBADMIN ACCESS ADD mgmt_net\n".to_string() + &regle("action=pass srctarget=any srcif=in dsttarget=Firewall_in dstport=https")));
    absent(fichier(&r, "ifs"), &["allowaccess"]);
    signale(&r, "verify", &["Administration web", "mgmt_net", "trusthost"]);
}

/* ---------- adresses, VLAN, VRF, VRRP ---------- */

#[test]
fn adresses_secondaires_particulieres_signalees() {
    let sec = "config secondaryip\nedit 1\nset ip 10.0.2.2 255.255.255.0\nset allowaccess ping\nnext\nend";
    let r = vers_sns(["", &format!("set secondary-IP enable\n{sec}"), sec, ""], "");
    contient(fichier(&r, "ifs"), &["ifname=ethernet1 address=10.0.2.2 mask=255.255.255.0"]);
    absent(fichier(&r, "ifs"), &["ifname=ethernet2 address=10.0.2.2"]);
    signale(&r, "verify", &["port2", "10.0.2.2", "même réseau"]);
    signale(&r, "verify", &["port2", "administration", "ping"]);
    signale(&r, "info", &["port3", "inactives"]);
}
#[test]
fn qinq_donne_les_deux_etiquettes() {
    let r = vers_sns(["", "", "", "edit s\nset type vlan\nset vlan-protocol 8021ad\nset interface port2\nset vlanid 232\nnext\nedit c\nset type vlan\nset interface s\nset vlanid 444\nnext"], "");
    signale(&r, "manual", &["Interface s", "QinQ", "232"]);
    signale(&r, "manual", &["Interface c", "externe 232", "interne 444"]);
    absent(fichier(&r, "ifs"), &["Tag="]);
}
#[test]
fn meme_numero_de_vlan_sur_deux_ports_signale() {
    let v = |n: &str, p: &str| format!("edit {n}\nset type vlan\nset interface {p}\nset vlanid 10\nnext\n");
    let r = vers_sns(["", "", "", &(v("va", "port2") + &v("vb", "port3"))], "");
    signale(&r, "manual", &["VLAN 10", "va, vb", "unique"]);
}
#[test]
fn vrf_jamais_aplatie() {
    let r = vers_sns(["", "", "set vrf 10", ""], "config router static\nedit 1\nset dst 10.9.0.0 255.255.0.0\nset gateway 10.0.3.254\nset device port3\nnext\nend\n");
    absent(&(fichier(&r, "ifs").to_string() + fichier(&r, "routes")), &["10.0.3.1", "10.9.0.0"]);
    signale(&r, "manual", &["port3", "VRF 10"]);
    signale(&r, "manual", &["Route 1", "10.9.0.0/16", "VRF 10"]);
}
#[test]
fn vrrp_nomme_sans_alias() {
    let r = vers_sns(["", "config vrrp\nedit 7\nset vrip 10.0.2.254\nset priority 200\nset vrdst SecretVrrp\nnext\nend", "", ""], "");
    signale(&r, "manual", &["port2", "VRRP", "groupe 7", "10.0.2.254", "200", "conflit"]);
    absent(fichier(&r, "ifs"), &["10.0.2.254"]);
    absent(&tout(&r), &["SecretVrrp"]);
}
#[test]
fn emac_vlan_signale() {
    let r = vers_sns(["", "", "", "edit emac1\nset type emac-vlan\nset interface port2\nnext"], "");
    signale(&r, "manual", &["emac1", "EMAC VLAN", "sans équivalent"]);
}
#[test]
fn reglage_inconnu_nomme_sans_sa_valeur() {
    let r = vers_sns(["", "set reglage-nouveau ValeurSecrete\nset arpforward enable\nconfig tagging\nend", "", ""], "");
    signale(&r, "verify", &["port2", "reglage-nouveau", "bloc tagging"]);
    absent(&tout(&r), &["ValeurSecrete", "arpforward"]);
}

/* ---------- PPPoE, agrégats, ponts ---------- */

#[test]
fn regles_et_nat_suivent_le_modem_pppoe() {
    let c = conf(["", "", "", ""]).replace("set ip 203.0.113.2 255.255.255.0", "set mode pppoe\nset username u@fai\nset password ENC Secret==\nset service-name fibre");
    let r = avec(&(c + &politique("port2", "port1").replace("set action", "set nat enable\nset action")), true, &[("port1", "out", "", true), CIBLES[1], CIBLES[2]]);
    contient(fichier(&r, "ifs"), &["name=port1_pppoe DialType=PPPoE DialInterface=ethernet0", "DialService=\"fibre\""]);
    contient(fichier(&r, "conf"), &["dstif=port1_pppoe", "natsrctarget=Firewall_port1_pppoe"]);
    absent(fichier(&r, "conf"), &["dstif=out"]);
    absent(&tout(&r), &["Secret", "u@fai"]);
}
#[test]
fn modem_stormshield_devient_pppoe_sur_le_port() {
    let s = SNS.replace("address=203.0.113.2\nmask=255.255.255.0\n", "") + "[dialup0]\nname=fai\nstate=1\nprotected=0\ndialtype=PPPoE\ndialinterface=ethernet0\ndialauthname=u@fai\ndialauthkey=Secret\n";
    let t = s + &regle("action=pass srctarget=Network_in srcif=in dsttarget=any dstif=fai dstport=https");
    let r = avec(&t, false, &[("out", "wan1", "", true), ("in", "port2", "10.0.2.1/24", false)]);
    contient(fichier(&r, "ifs"), &["edit \"wan1\"\n        set mode pppoe\n"]);
    contient(fichier(&r, "conf"), &["set dstintf \"wan1\""]);
    signale(&r, "manual", &["PPPoE", "ressaisir"]);
    absent(&tout(&r), &["Secret", "u@fai"]);
}
#[test]
fn agregats_hors_limites_refuses() {
    let r = vers_sns(["", "", "", "edit secours\nset type redundant\nset member port1 port2 port3\nnext"], "");
    absent(fichier(&r, "ifs"), &["name=secours"]);
    signale(&r, "manual", &["secours", "exactement 2"]);
    let m = (1..=9).map(|k| format!("x{k}")).collect::<Vec<_>>().join(" ");
    let r = vers_sns(["", "", "", &format!("edit gros\nset type aggregate\nset member {m}\nnext")], "");
    signale(&r, "manual", &["gros", "9 ports", "8 au plus"]);
}
const DEUX_PORTS: &str = "config system interface\nedit port4\nset type physical\nnext\nedit port5\nset type physical\nnext\nedit GENRE\nset ip 10.0.4.1 255.255.255.0\nset role lan\nnext\nend\n";
fn pont(genre: &str, section: &str, cible: &str) -> Resultat {
    let t = DEUX_PORTS.replace("GENRE", &format!("lan1\nset type {genre}")) + section + &politique("lan1", "any");
    avec(&t, true, &[("port4", "dmz2", "", false), ("port5", "dmz3", "", false), ("lan1", cible, "10.0.4.1/24", false)])
}
#[test]
fn commutateurs_fortigate_en_pont() {
    let logiciel = "config system switch-interface\nedit lan1\nset member port4 port5\nnext\nend\n";
    let materiel = "config system virtual-switch\nedit lan1\nset physical-switch sw0\nconfig port\nedit port4\nnext\nedit port5\nnext\nend\nnext\nend\n";
    for (g, s) in [("switch", logiciel), ("hard-switch", materiel)] {
        let r = pont(g, s, "");
        contient(fichier(&r, "ifs"), &["CREATE ifname=bridge0 name=lan1 Interfaces=ethernet3,ethernet4 Address=10.0.4.1 "]);
        contient(fichier(&r, "conf"), &["srcif=lan1"]);
        signale(&r, "verify", &["lan1", "passait librement", "non vérifié"]);
        assert_eq!(fichier(&r, "conf").matches("type=filter").count(), 1, "aucune règle ajoutée");
    }
    // Un seul port choisi par l'utilisateur : le reste du commutateur est signalé.
    let r = pont("hard-switch", materiel, "in");
    contient(fichier(&r, "ifs"), &["UPDATE ifname=ethernet1"]);
    signale(&r, "manual", &["lan1", "port4, port5"]);
}
#[test]
fn pont_stormshield_en_commutateur_filtre() {
    let t = SNS.replace("address=10.0.2.1\nmask=255.255.255.0\n", "") + "[bridge0]\nname=pont\nstate=1\nprotected=1\naddress=10.0.5.1\nmask=255.255.255.0\ninterfaces=ethernet1,ethernet2\n"
        + &regle("action=pass srctarget=any srcif=in dsttarget=any dstif=out dstport=https");
    let r = avec(&t, false, &[("out", "wan1", "203.0.113.2/24", true), ("in", "port2", "", false), ("dmz1", "port3", "", false)]);
    contient(fichier(&r, "ifs"), &["config system switch-interface\n    edit \"pont\"", "set member \"port2\" \"port3\"", "set intra-switch-policy explicit", "set ip 10.0.5.1 255.255.255.0"]);
    // La limite au port « in » disparaît : l'élargissement est annoncé.
    contient(fichier(&r, "conf"), &["set srcintf \"pont\""]);
    assert!(r.trace[0].a_regler() && r.trace[0].effet == "Accès élargi", "{:?}", r.trace[0]);
}

/* ---------- DHCP ---------- */

const DHCP: &str = "config system dhcp server\nedit 1\nset interface port2\nset default-gateway 10.0.2.1\nset netmask 255.255.255.0\nset dns-server1 192.0.2.53\nset domain \"exemple.test\"\nPLUS\nconfig ip-range\nedit 1\nset start-ip 10.0.2.100\nset end-ip 10.0.2.200\nnext\nend\nconfig reserved-address\nedit 1\nset ip 10.0.2.20\nset mac 00:11:22:33:44:55\nset description \"Imprimante\"\nnext\nedit 2\nset mac 00:11:22:33:44:66\nset action block\nnext\nend\nnext\nend\n";
#[test]
fn serveur_dhcp_vers_stormshield() {
    let r = section(&DHCP.replace("PLUS\n", "set lease-time 3600\nconfig exclude-range\nedit 1\nset start-ip 10.0.2.150\nset end-ip 10.0.2.159\nnext\nend\n"));
    contient(fichier(&r, "reseau"), &[
        "name=DHCP_10_0_2_100_10_0_2_149 begin=10.0.2.100 end=10.0.2.149", "begin=10.0.2.160 end=10.0.2.200",
        "CONFIG DHCP RANGE ADD name=DHCP_10_0_2_100_10_0_2_149 gate=NET_10_0_2_1 dns1=NET_192_0_2_53 domain=exemple.test",
        "ip=10.0.2.20 resolve=static mac=00:11:22:33:44:55", "CONFIG DHCP HOST ADD name=DHCP_10_0_2_20", "CONFIG DHCP STATE On",
    ]);
    // Une machine refusée ne doit pas devenir une réservation.
    absent(fichier(&r, "reseau"), &["00:11:22:33:44:66"]);
    signale(&r, "verify", &["Serveur DHCP port2", "3600 s", "00:11:22:33:44:66 refusée"]);
}
#[test]
fn serveur_dhcp_refuse_cote_externe_ou_hors_reseau() {
    let r = section(&DHCP.replace("PLUS\n", "").replace("interface port2", "interface port1"));
    assert_eq!(fichier(&r, "reseau"), "");
    signale(&r, "manual", &["Serveur DHCP port1", "externe"]);
    let r = section(&DHCP.replace("PLUS\n", "").replace("interface port2", "interface port3"));
    signale(&r, "manual", &["Serveur DHCP port3", "hors du réseau"]);
    let r = section(&DHCP.replace("PLUS\n", "set status disable\n"));
    assert_eq!(fichier(&r, "reseau"), "");
    signale(&r, "info", &["Serveur DHCP port2", "Désactivé"]);
}
const DHCP_SNS: &str = "CONFIG OBJECT HOST NEW name=plage begin=10.0.2.100 end=10.0.2.200\nCONFIG OBJECT HOST NEW name=gw ip=10.0.2.1 resolve=static\nCONFIG OBJECT HOST NEW name=pc1 ip=10.0.2.20 resolve=static mac=00:11:22:33:44:55\nCONFIG DHCP RANGE ADD name=plage gate=gw dns1=gw domain=exemple.test\nCONFIG DHCP HOST ADD name=pc1 gate=gw\nCONFIG DHCP HOST ADD name=absent\n";
#[test]
fn serveur_dhcp_vers_fortigate() {
    let r = vers_fgt(&format!("{DHCP_SNS}CONFIG DHCP STATE On\n"));
    contient(fichier(&r, "reseau"), &[
        "config system dhcp server\n    edit 0\n", "set interface \"port2\"", "set netmask 255.255.255.0", "set default-gateway 10.0.2.1", "set dns-server1 10.0.2.1",
        "set start-ip 10.0.2.100", "set end-ip 10.0.2.200", "set ip 10.0.2.20", "set mac 00:11:22:33:44:55",
    ]);
    absent(fichier(&r, "reseau"), &["status disable"]);
    signale(&r, "manual", &["Réservation DHCP absent"]);
    contient(fichier(&vers_fgt(&format!("{DHCP_SNS}CONFIG DHCP STATE Off\n")), "reseau"), &["set status disable"]);
}
#[test]
fn dhcp_aller_retour() {
    let a = section(&DHCP.replace("PLUS\n", ""));
    let b = vers_fgt(fichier(&a, "reseau"));
    contient(fichier(&b, "reseau"), &["set interface \"port2\"", "set start-ip 10.0.2.100", "set end-ip 10.0.2.200", "set ip 10.0.2.20", "set domain \"exemple.test\""]);
}
#[test]
fn relais_dhcp_dans_les_deux_sens() {
    let relais = |ip: &str| format!("set dhcp-relay-service enable\nset dhcp-relay-ip {ip}");
    let r = vers_sns(["", &relais("\"10.0.3.5\""), &relais("\"10.0.2.5\""), ""], "");
    contient(fichier(&r, "reseau"), &["CONFIG DHCP RELAY SERVER name=NET_10_0_3_5", "CONFIG DHCP RELAY INTERFACE ADD name=in\n", "CONFIG DHCP RELAY STATE On"]);
    absent(fichier(&r, "reseau"), &["name=dmz1", "10.0.2.5"]);
    signale(&r, "manual", &["Relais DHCP port3", "10.0.2.5", "qu'un réglage"]);
    let r = vers_sns(["", &relais("\"10.0.3.5\" \"10.0.3.6\""), "", ""], "");
    signale(&r, "verify", &["groupe DHCP_RELAIS", "non vérifié"]);
    let r = vers_fgt("CONFIG OBJECT HOST NEW name=srv ip=10.0.9.5 resolve=static\nCONFIG DHCP RELAY SERVER name=srv\nCONFIG DHCP RELAY INTERFACE ADD name=in\nCONFIG DHCP RELAY STATE On\n");
    contient(fichier(&r, "ifs"), &["set dhcp-relay-service enable\n        set dhcp-relay-ip \"10.0.9.5\""]);
}

/* ---------- zones et SD-WAN ---------- */

fn zone(corps: &str) -> String {
    format!("config system zone\nedit z\n{corps}\nnext\nend\n")
}
#[test]
fn zone_remplacee_par_ses_interfaces() {
    let r = section(&(zone("set interface port2 port3") + &politique("z", "port1")));
    contient(fichier(&r, "conf"), &["srcif=in ", "srcif=dmz1 "]);
    absent(fichier(&r, "conf"), &["srcif=any", "srcif=z"]);
    assert_eq!(r.trace.len(), 1);
    signale(&r, "info", &["Zone z", "port2, port3"]);
}
#[test]
fn zone_vide_jamais_any() {
    let r = section(&(zone("set intrazone deny") + &politique("z", "port1")));
    contient(fichier(&r, "conf"), &["dsttarget=A_COMPLETER"]);
    assert!(r.trace[0].a_regler());
}
#[test]
fn intrazone_allow_donne_une_regle_limitee() {
    let r = section(&(zone("set interface port2 port3\nset intrazone allow") + &politique("z", "port1")));
    let l: Vec<&str> = fichier(&r, "conf").lines().filter(|l| l.contains("politique zone z")).collect();
    assert_eq!(l.len(), 4, "{l:?}");
    assert!(l.iter().all(|l| l.contains("state=on") && !l.contains("srcif=any") && !l.contains("dstif=any") && !l.contains("dstif=out")), "{l:?}");
    assert!(r.trace[1].flags.iter().any(|f| f.sev == "verify" && f.msg.contains("intrazone")));
    assert_eq!(r.elargis(), 0);
}
const SDWAN: &str = "config system sdwan\nset status enable\nconfig zone\nedit virtual-wan-link\nnext\nend\nconfig members\nedit 1\nset interface port1\nset gateway 203.0.113.1\nset weight 3\nnext\nedit 2\nset interface port3\nset gateway 10.0.3.254\nnext\nend\nconfig health-check\nedit dns\nset server \"192.0.2.53\"\nnext\nend\nconfig service\nedit 1\nset name voix\nset mode sla\nset src \"all\"\nset dst \"all\"\nnext\nend\nend\n";
#[test]
fn sdwan_en_objet_routeur_et_regles_par_interface() {
    let route = "config router static\nedit 1\nset sdwan-zone virtual-wan-link\nnext\nend\n";
    let r = section(&(SDWAN.to_string() + route + &politique("port2", "virtual-wan-link")));
    contient(fichier(&r, "conf"), &[
        "CONFIG OBJECT ROUTER NEW name=SDWAN_virtual-wan-link monitor=icmp loadbalancing=srchash onfailpolicy=block",
        "type=principalgateway host=NET_203_0_113_1 check=NET_192_0_2_53 weight=1", "host=NET_10_0_3_254",
    ]);
    contient(fichier(&r, "conf"), &["dstif=out", "dstif=dmz1"]);
    absent(fichier(&r, "conf"), &["dstif=any", "dstif=virtual-wan-link"]);
    signale(&r, "verify", &["SD-WAN virtual-wan-link", "Poids", "parts égales"]);
    signale(&r, "manual", &["Règle SD-WAN voix", "sla"]);
    signale(&r, "verify", &["Sonde SD-WAN dns"]);
    signale(&r, "verify", &["Route 1", "0.0.0.0/0", "virtual-wan-link", "devient la route par défaut"]);
    contient(fichier(&r, "routes"), &["DEFAULTROUTE SET type=ipv4 name=SDWAN_virtual-wan-link"]);
}
#[test]
fn sdwan_sans_passerelle_non_cree() {
    let r = section(&SDWAN.replace("set gateway 10.0.3.254\n", ""));
    absent(fichier(&r, "conf"), &["ROUTER"]);
    signale(&r, "manual", &["SD-WAN virtual-wan-link", "non créé", "port3"]);
}
#[test]
fn objet_routeur_stormshield_nomme() {
    let r = vers_fgt("CONFIG OBJECT ROUTER NEW name=multi loadbalancing=connhash\nCONFIG OBJECT ROUTER GATEWAY ADD name=multi type=backupgateway host=gw2\n");
    signale(&r, "info", &["Objet routeur multi", "Utilisé par aucune règle"]);
}

/* ---------- Wi-Fi et multicast ---------- */

#[test]
fn wifi_nomme_sans_cle_dans_les_deux_sens() {
    let r = section("config wireless-controller vap\nedit corp\nset ssid \"corp-wifi\"\nset security wpa3-sae\nset sae-password SecretWifi\nset intra-vap-privacy enable\nnext\nedit inv\nset ssid \"invites\"\nset passphrase ENC SecretWifi\nnext\nend\n");
    signale(&r, "manual", &["Wi-Fi corp", "corp-wifi", "wpa3-sae", "plus faible", "ApIsolate=1"]);
    signale(&r, "manual", &["Wi-Fi inv", "invites", "ressaisir"]);
    absent(&tout(&r), &["SecretWifi"]);
    let r = vers_fgt("[wifi0]\nname=wifi_inv\nstate=1\nssid=invites\nwpa=2\npassphrase=SecretWifi\n");
    signale(&r, "manual", &["wifi_inv", "invites", "ressaisir"]);
    absent(&tout(&r), &["SecretWifi"]);
}
const MULTI: &str = "config firewall multicast-address\nedit video\nset start-ip 239.1.1.1\nset end-ip 239.1.1.10\nnext\nend\nconfig firewall multicast-policy\nedit 5\nset srcintf port2\nset dstintf port3\nset srcaddr all\nset dstaddr video\nPLUS\nnext\nend\n";
#[test]
fn multicast_en_route_arretee() {
    let r = section(&MULTI.replace("PLUS\n", ""));
    contient(fichier(&r, "reseau"), &["begin=239.1.1.1 end=239.1.1.10", "CONFIG MULTICASTROUTING STATIC ROUTE ADD state=off srcif=in mgroup=MC_239_1_1_1_239_1_1_10 dstif=dmz1"]);
    signale(&r, "manual", &["Politique multicast 5", "arrêtée", "non vérifié"]);
}
#[test]
fn multicast_non_traduisible_nomme() {
    for (c, m) in [("set action deny", "blocage"), ("set snat enable", "translation"), ("set protocol 17", "protocole"), ("set status disable", "désactivée")] {
        let r = section(&MULTI.replace("PLUS", c));
        absent(fichier(&r, "reseau"), &["MULTICASTROUTING"]);
        signale(&r, "manual", &["Politique multicast 5", m]);
    }
    let r = section("config router multicast\nset multicast-routing enable\nconfig interface\nedit port2\nset pim-mode dense-mode\nnext\nend\nend\n");
    signale(&r, "manual", &["PIM", "port2 (dense-mode)"]);
    let r = vers_fgt("CONFIG MULTICASTROUTING STATIC ROUTE ADD state=on srcif=in mgroup=video dstif=dmz1\n");
    signale(&r, "manual", &["multicast", "video", "in", "dmz1"]);
}
#[test]
fn services_sans_injection_possible() {
    let r = section(&DHCP.replace("PLUS\n", "").replace("exemple.test", "a.test CONFIG SYSTEM REBOOT").replace("Imprimante", "x\\\" CONFIG SYSTEM REBOOT"));
    for l in fichier(&r, "reseau").lines() {
        assert!(l.starts_with("CONFIG OBJECT ") || l.starts_with("CONFIG DHCP "), "{l}");
        assert!(l.matches('"').count() % 2 == 0 && l.split('"').step_by(2).all(|x| !x.contains("SYSTEM REBOOT")), "{l}");
    }
}

/* ---------- relecture : rien ne s'ouvre, rien ne disparaît en silence ---------- */

/// Tunnel `vpnb` vers 10.50.0.0/16, ou vers tout.
fn tunnel_fgt(tout: bool) -> String {
    let (s, d) = if tout { ("0.0.0.0 0.0.0.0", "0.0.0.0 0.0.0.0") } else { ("10.0.2.0 255.255.255.0", "10.50.0.0 255.255.0.0") };
    format!("config vpn ipsec phase1-interface\nedit vpnb\nset interface port1\nset ike-version 2\nset remote-gw 192.0.2.9\nset proposal aes256-sha256\nset dhgrp 14\nnext\nend\nconfig vpn ipsec phase2-interface\nedit p2\nset phase1name vpnb\nset proposal aes256-sha256\nset src-subnet {s}\nset dst-subnet {d}\nnext\nend\n")
}
const ZONE_TUNNEL: &str = "config system sdwan\nset status enable\nconfig zone\nedit overlay\nnext\nend\nconfig members\nedit 1\nset zone overlay\nset interface vpnb\nnext\nend\nend\nconfig router static\nedit 1\nset dst 10.50.0.0 255.255.0.0\nset sdwan-zone overlay\nnext\nedit 2\nset gateway 203.0.113.1\nset device port1\nnext\nend\n";
#[track_caller]
fn dit(r: &Resultat, de: &str, sev: &str, m: &[&str]) {
    let t: Vec<_> = r.trace.iter().filter(|t| t.de == de).collect();
    assert!(t.iter().any(|t| t.flags.iter().any(|f| f.sev == sev && m.iter().all(|x| f.msg.contains(x)))), "{de} : aucune remarque « {sev} » avec {m:?} :\n{t:#?}");
}
/// Conf Stormshield complète, chaque port avec son équivalent.
fn sns(t: &str) -> Resultat {
    let noms = [("out", "wan1"), ("in", "port2"), ("dmz1", "port3"), ("dmz2", "port4"), ("fibre", "port5")];
    let l = sw1tch::completer(t, false, "", &noms.map(|(s, d)| (LigneIface { src: s.into(), dst: d.into(), ..Default::default() }, None)));
    convertir(t, false, &Options { ifaces: l, ..Default::default() })
}

#[test]
fn route_sdwan_ecartee_protege_encore_le_tunnel_coupe() {
    // Tunnel 0.0.0.0/0, écrit arrêté : seule la route perdue dit ce qu'il portait.
    let r = section(&(tunnel_fgt(true) + ZONE_TUNNEL + &politique("port2", "overlay")));
    let l: Vec<&str> = fichier(&r, "conf").lines().filter(|l| l.contains("RULE INSERT")).collect();
    contient(l[0], &["action=block", "dsttarget=TUN_10_50_0_0_16"]);
    signale(&r, "manual", &["Route 1", "overlay", "non reprise"]);
    // Tunnel actif : plus de fausse alerte « aucune route vers ce tunnel ».
    let r = section(&(tunnel_fgt(false) + ZONE_TUNNEL + &politique("port2", "port1")));
    contient(fichier(&r, "conf"), &["dsttarget=!TUN_"]);
    absent(&r.rapport(), &["aucune route vers ce tunnel"]);
    assert_eq!(r.elargis(), 0);
}
#[test]
fn tunnel_dans_une_vrf_refuse_et_ses_reseaux_bloques() {
    let route = "config router static\nedit 1\nset dst 10.50.0.0 255.255.0.0\nset device vpnb\nnext\nend\n";
    for tout in [false, true] {
        let r = vers_sns(["", "", "set vrf 10", "edit vpnb\nset vrf 10\nset type tunnel\nset interface port1\nnext"], &(tunnel_fgt(tout) + route + &politique("port2", "any")));
        absent(fichier(&r, "vpn"), &["PEER NEW", "GATEWAY ADD"]);
        dit(&r, "VPN vpnb", "manual", &["VRF 10", "isolés"]);
        let l = fichier(&r, "conf").lines().find(|l| l.contains("RULE INSERT")).unwrap();
        contient(l, &["action=block", "dsttarget=TUN_10_50_0_0_16"]);
    }
}
#[test]
fn allowaccess_jamais_ouvert_si_le_cote_est_douteux() {
    let acces = regle("action=pass srctarget=any srcif=fibre dsttarget=Firewall_fibre dstport=https,ssh");
    let port = |c: &str| format!("{SNS}[ethernet4]\nname=fibre\nstate=1\n{c}\n");
    let defaut = "CONFIG OBJECT HOST NEW name=gwf ip=10.0.9.254 resolve=static\nCONFIG NETWORK DEFAULTROUTE SET type=ipv4 name=gwf\n";
    let prive = "address=10.0.9.1\nmask=255.255.255.0";
    for (t, m) in [
        (port(prive) + &acces, "protected absent"),
        (port(&format!("protected=1\n{prive}")) + defaut + &acces, "route par défaut"),
        (port("protected=1\naddress=198.51.100.2\nmask=255.255.255.0") + &acces, "adresse publique"),
    ] {
        let r = sns(&t);
        absent(fichier(&r, "ifs"), &["allowaccess"]);
        signale(&r, "verify", &["Règle 1", "https, ssh", "non écrit dans allowaccess", m]);
    }
    // Adresse dynamique : inconnue, donc jamais « all ».
    absent(fichier(&sns(&(port("protected=1\naddress=DHCP") + &acces)), "ifs"), &["allowaccess"]);
    // Témoin : tout est écrit et privé, l'accès est repris.
    contient(fichier(&sns(&(port(&format!("protected=1\n{prive}")) + &acces)), "ifs"), &["append allowaccess https ssh"]);
}
const PONT_WAN: &str = "[ethernet0]\nname=out\nstate=1\nprotected=0\n[ethernet1]\nname=in\nstate=1\nprotected=1\n[ethernet2]\nname=dmz1\nstate=1\nprotected=1\n[bridge0]\nname=pont\nstate=1\naddress=10.0.5.1\nmask=255.255.255.0\nprotected=1\ninterfaces=ethernet0,ethernet1,ethernet2\nCONFIG OBJECT HOST NEW name=gw ip=10.0.5.254 resolve=static\nCONFIG OBJECT NETWORK NEW name=dist ip=10.77.0.0 mask=255.255.0.0\nCONFIG NETWORK ROUTE ADD remote=dist gateway=gw interface=in\n";
#[test]
fn pont_avec_un_port_externe_tenu_pour_externe() {
    let dhcp = "CONFIG OBJECT HOST NEW name=pl begin=10.0.5.100 end=10.0.5.150\nCONFIG DHCP RANGE ADD name=pl\nCONFIG DHCP STATE On\nCONFIG OBJECT HOST NEW name=srv ip=10.77.0.5 resolve=static\nCONFIG DHCP RELAY SERVER name=srv\nCONFIG DHCP RELAY INTERFACE ADD name=in\nCONFIG DHCP RELAY STATE On\n";
    let r = sns(&format!("{PONT_WAN}{dhcp}{}", regle("action=pass srctarget=any srcif=pont dsttarget=Firewall_pont dstport=https,ssh")));
    absent(fichier(&r, "ifs"), &["allowaccess", "dhcp-relay"]);
    assert_eq!(fichier(&r, "reseau"), "");
    signale(&r, "verify", &["https, ssh", "port externe", "pont"]);
    signale(&r, "manual", &["Serveur DHCP pont", "port externe"]);
    signale(&r, "manual", &["Relais DHCP pont", "port externe", "10.77.0.5"]);
}
#[test]
fn tunnel_sorti_par_un_modem_pppoe_repris() {
    let t = format!("{}{}", SNS.replace("address=203.0.113.2\nmask=255.255.255.0\n", ""), "[dialup0]\nname=adsl\nstate=1\nprotected=0\ndialtype=PPPoE\ndialinterface=ethernet0\nCONFIG OBJECT HOST NEW name=pair ip=192.0.2.9 resolve=static\nCONFIG OBJECT NETWORK NEW name=siteb ip=10.50.0.0 mask=255.255.0.0\nCONFIG IPSEC PROFILE PHASE1 NEW name=p1 lifetime=21600 defaultdh=14\nCONFIG IPSEC PROFILE PHASE1 PROPOSALS ADD name=p1 enc=aes/256 auth=sha2_256 dh=14\nCONFIG IPSEC PROFILE PHASE2 NEW name=p2 lifetime=3600 pfs=14\nCONFIG IPSEC PROFILE PHASE2 PROPOSALS ENCRYPTION ADD name=p2 algo=aes/256\nCONFIG IPSEC PROFILE PHASE2 PROPOSALS AUTHENTICATION ADD name=p2 algo=hmac_sha256\nCONFIG IPSEC PEER NEW name=pb dst=pair src=Firewall_adsl conf=p1 ikeversion=2 method=psk\nCONFIG IPSEC POLICY GATEWAY ADD slot=1 state=on local=Network_in remote=siteb peer=pb conf=p2\n");
    let r = sns(&(t + &regle("action=pass srctarget=Network_in srcif=in dsttarget=siteb dstport=any")));
    contient(fichier(&r, "vpn"), &["edit \"pb\"", "set interface \"wan1\"", "set dst-subnet 10.50.0.0 255.255.0.0"]);
    contient(fichier(&r, "conf"), &["set dstintf \"pb\""]);
    absent(&r.rapport(), &["interface de sortie inconnue"]);
}
#[test]
fn regles_et_routes_visent_le_pont_et_pas_ses_ports() {
    let r = sns(&format!("{PONT_WAN}{}{}", regle("action=pass srctarget=Network_pont srcif=pont dsttarget=internet dstport=http"), regle("action=pass srctarget=any srcif=in dsttarget=dist dstport=https")));
    contient(fichier(&r, "routes"), &["set device \"pont\""]);
    absent(&(fichier(&r, "routes").to_string() + fichier(&r, "conf")), &["\"port2\"", "\"wan1\""]);
    signale(&r, "verify", &["Route 10.77.0.0/16", "« in »", "pont"]);
    // « internet » ne doit pas ouvrir les machines internes du même pont.
    contient(fichier(&r, "conf"), &["set dstaddr \"Network_pont\" \"dist\"", "set dstaddr-negate enable"]);
    dit(&r, "1", "verify", &["internet", "ports internes", "pont"]);
    dit(&r, "2", "manual", &["Limite au port in perdue", "pont"]);
    assert!(r.ouvertes() == 1 && r.elargis() == 0);
}
#[test]
fn blocage_illisible_empeche_allowaccess() {
    let passe = regle("action=pass srctarget=any srcif=in dsttarget=Firewall_in dstport=https,ssh");
    let pirate = "CONFIG OBJECT HOST NEW name=pirate ip=10.0.2.66 resolve=static\n";
    for b in ["srctarget=pirate srcif=in dsttarget=Firewall_all dstport=https", "srctarget=pirate srcif=in dsttarget=Firewall_in dstport=inconnu_perso", "srctarget=absent srcif=in dsttarget=any dstport=https", "srctarget=pirate srcif=in dsttarget=objet_absent dstport=ssh"] {
        let r = vers_fgt(&format!("{pirate}{}{passe}", regle(&format!("action=block {b}"))));
        absent(fichier(&r, "ifs"), &["allowaccess"]);
        signale(&r, "verify", &["Règle 2", "une règle placée avant bloque"]);
        assert!(r.blocages_perdus() > 0 || b.contains("dsttarget=any"), "{b}");
    }
    // Une règle qui vise une autre interface de sortie n'ouvre pas celle-ci.
    let r = vers_fgt(&regle("action=pass srctarget=any srcif=in dsttarget=Firewall_in dstif=out dstport=ssh"));
    absent(fichier(&r, "ifs"), &["allowaccess"]);
    signale(&r, "verify", &["Règle 1", "autre interface de sortie"]);
}
#[test]
fn adresse_dynamique_du_pare_feu_jamais_any() {
    let t = SNS.replace("address=203.0.113.2\nmask=255.255.255.0\n", "") + "[dialup0]\nname=adsl\nstate=1\nprotected=1\ndialtype=PPPoE\ndialinterface=ethernet0\nCONFIG OBJECT HOST NEW name=srv ip=10.0.2.5 resolve=static\n";
    for (d, s) in [("Firewall_adsl", "any"), ("Firewall_all", "any"), ("srv", "Firewall_adsl")] {
        let r = sns(&(t.clone() + &regle(&format!("action=pass srctarget={s} dsttarget={d} dstport=https"))));
        let c = fichier(&r, "conf");
        contient(c, &["set action accept", "set dstaddr \"A_COMPLETER\""]);
        absent(c, &["set dstaddr \"all\"", "status disable"]);
        dit(&r, "1", "manual", &["pare-feu lui-même", "administration ou trafic local"]);
        assert_eq!(r.ouvertes(), 0);
    }
    // Avec une autre destination : elle reste, l'adresse inconnue est retirée et nommée.
    let r = sns(&(t + &regle("action=pass srctarget=any dsttarget=Firewall_adsl,srv dstport=https")));
    contient(fichier(&r, "conf"), &["set dstaddr \"srv\""]);
    dit(&r, "1", "verify", &["Firewall_out", "Retiré de la destination"]);
}
#[test]
fn sonde_sdwan_limitee_aux_liens_de_la_zone() {
    let conf = |membres: &str| SDWAN.replace("edit dns\n", &format!("edit autre\nset server \"10.99.0.1\"\nset members 9\nnext\nedit dns\nset members {membres}\n"));
    contient(fichier(&section(&conf("1 2")), "conf"), &["monitor=icmp", "check=NET_192_0_2_53"]);
    let r = section(&conf("1"));
    contient(fichier(&r, "conf"), &["OBJECT ROUTER NEW"]);
    absent(fichier(&r, "conf"), &["monitor=", "check=", "10.99.0.1"]);
    signale(&r, "verify", &["SD-WAN virtual-wan-link", "Aucune sonde"]);
}
const SECOND_RESEAU: &str = "CONFIG NETWORK INTERFACE ADDRESS ADD ifname=ethernet1 address=10.0.8.1 mask=255.255.255.0\nCONFIG OBJECT HOST NEW name=pl2 begin=10.0.8.100 end=10.0.8.200\nCONFIG OBJECT HOST NEW name=pl1 begin=10.0.2.100 end=10.0.2.200\nCONFIG DHCP RANGE ADD name=pl2\nCONFIG DHCP RANGE ADD name=pl1\nCONFIG DHCP STATE On\n";
#[test]
fn dhcp_un_serveur_par_reseau() {
    let r = vers_fgt(SECOND_RESEAU);
    let f = fichier(&r, "reseau");
    contient(f, &["set start-ip 10.0.2.100"]);
    absent(f, &["10.0.8."]);
    assert_eq!(f.matches("set interface").count(), 1);
    signale(&r, "manual", &["Serveur DHCP in", "Second réseau", "10.0.8.100 à 10.0.8.200"]);
}
#[test]
fn relais_dhcp_refuse_cote_externe_et_signale_avec_un_serveur() {
    let relais = "CONFIG OBJECT HOST NEW name=srv ip=10.0.9.5 resolve=static\nCONFIG DHCP RELAY SERVER name=srv\nCONFIG DHCP RELAY INTERFACE ADD name=out\nCONFIG DHCP RELAY INTERFACE ADD name=in\nCONFIG DHCP RELAY STATE On\n";
    let r = vers_fgt(&(SECOND_RESEAU.to_string() + relais));
    let f = fichier(&r, "ifs");
    assert_eq!(f.matches("dhcp-relay-service enable").count(), 1);
    absent(f.split("edit \"port2\"").next().unwrap(), &["dhcp-relay"]);
    signale(&r, "manual", &["Relais DHCP out", "10.0.9.5", "interface externe"]);
    signale(&r, "manual", &["Serveur DHCP in", "Serveur et relais DHCP"]);
}
#[test]
fn regle_intrazone_dit_quel_blocage_la_coupe() {
    let z = "config system zone\nedit z\nset interface port2 port3\nset intrazone allow\nnext\nend\n";
    let bloc = |de: &str, svc: &str| politique(de, "any").replace("accept", "deny").replace("\"HTTPS\"", svc);
    dit(&section(&(z.to_string() + &bloc("any", "ALL"))), "zone z", "verify", &["Jamais atteinte", "règle 1"]);
    dit(&section(&(z.to_string() + &bloc("z", "HTTPS"))), "zone z", "verify", &["Coupée en partie", "1"]);
}
#[test]
fn interface_absente_de_la_conf_dite_sur_la_regle() {
    let z = "config system zone\nedit zu\nset interface portX port2\nnext\nedit zv\nnext\nend\n";
    dit(&section(&(z.to_string() + &politique("zu", "port1"))), "1", "verify", &["« portX »", "absente de la conf lue"]);
    dit(&section(&politique("absente", "port1")), "1", "verify", &["« absente »", "absente de la conf lue"]);
    dit(&section(&(z.to_string() + &politique("zv\" \"port2", "port1"))), "1", "verify", &["Zone « zv » sans interface"]);
    // Refusé à l'import, un blocage laisserait tout passer.
    let r = section(&politique("absente", "port1").replace("accept", "deny"));
    assert_eq!(r.blocages_perdus(), 1);
}
#[test]
fn dhcp_stormshield_sans_etat_ecrit_desactive() {
    let r = vers_fgt(DHCP_SNS);
    contient(fichier(&r, "reseau"), &["set status disable"]);
    signale(&r, "manual", &["Serveur DHCP", "ne dit pas s'il est actif"]);
}
#[test]
fn sdwan_desactive_n_ouvre_aucune_interface() {
    let r = section(&(SDWAN.replace("set status enable\n", "") + &politique("port2", "virtual-wan-link")));
    contient(fichier(&r, "conf"), &["action=pass", "dsttarget=A_COMPLETER"]);
    absent(fichier(&r, "conf"), &["dstif=out", "dstif=dmz1"]);
    signale(&r, "verify", &["SD-WAN virtual-wan-link", "désactivé", "port1", "n'ouvrent pas"]);
}
#[test]
fn reservations_dhcp_en_double_ou_hors_reseau() {
    let t = DHCP.replace("PLUS\n", "").replace("edit 2\nset mac 00:11:22:33:44:66\nset action block\n", "edit 2\nset ip 10.0.2.20\nset mac 00:11:22:33:44:66\nnext\nedit 3\nset ip 10.0.77.20\nset mac 00:11:22:33:44:77\n");
    let objet = "config firewall address\nedit NET_10_0_2_1\nset subnet 10.44.0.0 255.255.0.0\nnext\nend\n";
    let r = section(&(t + objet + &politique("port2", "port1").replace("srcaddr \"all\"", "srcaddr NET_10_0_2_1")));
    let f = fichier(&r, "reseau");
    assert_eq!(f.matches("DHCP HOST ADD").count(), 1);
    signale(&r, "manual", &["10.0.2.20", "00:11:22:33:44:66", "déjà réservée à 00:11:22:33:44:55"]);
    signale(&r, "manual", &["10.0.77.20", "00:11:22:33:44:77", "hors du réseau"]);
    // L'objet du client garde son nom : la passerelle en prend un autre.
    contient(fichier(&r, "conf"), &["name=NET_10_0_2_1 ip=10.44.0.0"]);
    contient(f, &["name=NET_10_0_2_1_2 ip=10.0.2.1", "gate=NET_10_0_2_1_2"]);
}
#[test]
fn pont_non_cree_dit_sur_ses_regles_et_ses_routes() {
    let t = PONT_WAN.replace("name=dmz1", "name=zone8").replace("interface=in", "interface=pont");
    let r = sns(&format!("{t}{}{}", regle("action=pass srctarget=any srcif=pont dsttarget=dist dstport=https"), regle("action=block srctarget=any srcif=pont dsttarget=any dstport=ssh")));
    absent(fichier(&r, "ifs"), &["edit \"pont\""]);
    dit(&r, "1", "verify", &["« pont »", "non créée"]);
    dit(&r, "2", "manual", &["« pont »", "non créée"]);
    signale(&r, "manual", &["Route 10.77.0.0/16", "« pont »"]);
    assert_eq!(r.blocages_perdus(), 1);
}

/* ---------- contrôle croisé : une erreur injectée doit être vue ---------- */

#[test]
fn controle_croise_voit_une_ouverture_injectee() {
    use sw1tch::controle::controler;
    use sw1tch::modele::TypeIf;
    // Accès d'administration écrit sur l'interface externe, puis sur un pont qui a un port externe.
    let t = format!("{SNS}{}", regle("action=pass srctarget=any srcif=in dsttarget=Firewall_in dstport=https"));
    let r = sns(&t);
    let lu = sw1tch::lit_sns::lire(&t, &[]);
    let voit = |lu: &sw1tch::modele::Ir, ir: &sw1tch::modele::Ir, t: &str, f: &[sw1tch::modele::Fichier]| controler(t, "", lu, ir, f).iter().map(|e| format!("{} {}", e.id, e.ex)).collect::<Vec<_>>().join("\n");
    assert_eq!(voit(&lu, &r.ir, &t, &r.fichiers), "");
    let mut f = r.fichiers.clone();
    let k = f.iter().position(|x| x.id == "ifs").unwrap();
    f[k].texte = f[k].texte.replace("set role wan", "append allowaccess https\n        set role wan");
    contient(&voit(&lu, &r.ir, &t, &f), &["Interface out", "administration ouverte", "externe"]);

    // Zone remplacée par une interface de trop, ou par « any ».
    let t = conf([""; 4]) + "config system zone\nedit z\nset interface port2\nnext\nend\n" + &politique("z", "port1");
    let r = avec(&t, true, &CIBLES);
    let lu = sw1tch::lit_fgt::lire(&t, "");
    assert_eq!(voit(&lu, &r.ir, &t, &r.fichiers), "");
    let mut ir = r.ir.clone();
    ir.rules[0].sif.push("port3".into());
    contient(&voit(&lu, &ir, &t, &r.fichiers), &["srcintf", "port3"]);
    ir.rules[0].sif.clear();
    contient(&voit(&lu, &ir, &t, &r.fichiers), &["srcintf", "any"]);

    // Port remplacé par un pont sans que la règle le dise.
    let t = format!("{PONT_WAN}{}", regle("action=pass srctarget=any srcif=in dsttarget=dist dstport=https"));
    let r = sns(&t);
    let lu = sw1tch::lit_sns::lire(&t, &[]);
    assert!(r.ir.ifaces.get("pont").unwrap().genre == TypeIf::Pont);
    assert_eq!(voit(&lu, &r.ir, &t, &r.fichiers), "");
    let mut ir = r.ir.clone();
    ir.rules[0].flags.clear();
    contient(&voit(&lu, &ir, &t, &r.fichiers), &["srcif", "pont"]);

    // Tunnel d'une VRF écrit quand même.
    let t = conf([""; 4]) + &tunnel_fgt(false) + &politique("port2", "vpnb");
    let r = avec(&t, true, &CIBLES);
    let mut lu = sw1tch::lit_fgt::lire(&t, "");
    assert_eq!(voit(&lu, &r.ir, &t, &r.fichiers), "");
    lu.ifaces.get_mut("vpnb").unwrap().vrf = 10;
    contient(&voit(&lu, &r.ir, &t, &r.fichiers), &["VPN vpnb", "VRF 10"]);
}
#[test]
fn controle_croise_muet_sur_une_vip() {
    let vip = |n: &str, ip: &str| format!("edit {n}\nset extip {ip}\nset mappedip 10.0.3.5\nset extintf port1\nnext\n");
    let p = politique("port1", "port3").replace("dstaddr \"all\"", "dstaddr v1 v2");
    let r = section(&format!("config firewall vip\n{}{}end\n{p}", vip("v1", "203.0.113.3"), vip("v2", "203.0.113.4")));
    assert_eq!(r.trace.len(), 2);
    assert_eq!(r.elargis(), 0, "{:#?}", r.verif);
    // Un blocage vers une VIP ne crée pas de redirection : pas d'alerte non plus.
    let r = section(&format!("config firewall vip\n{}end\n{}", vip("v1", "203.0.113.3"), p.replace(" v2", "").replace("accept", "deny")));
    assert_eq!(r.elargis(), 0, "{:#?}", r.verif);
}

/* ---------- « internet » et réseaux internes inconnus ---------- */

const DMZ2: &str = "[ethernet3]\nname=dmz2\nstate=1\nprotected=1\naddress=10.0.4.1\nmask=255.255.255.0\n";
/// Le pont mixte, avec une autre interface interne connue. `pont` et `dmz2` : lignes d'adresse à la place des leurs.
fn ponts(pont: &str, dmz2: &str, regles: &str) -> Resultat {
    sns(&format!("{}{}{regles}", PONT_WAN.replace("address=10.0.5.1\nmask=255.255.255.0\n", pont), DMZ2.replace("address=10.0.4.1\nmask=255.255.255.0\n", dmz2)).replace("[ethernet3]", "\n[ethernet3]").replacen("CONFIG OBJECT HOST NEW name=gw", "\nCONFIG OBJECT HOST NEW name=gw", 1))
}
fn trace_de<'a>(r: &'a Resultat, de: &str) -> &'a sw1tch::modele::Trace {
    r.trace.iter().find(|t| t.de == de).unwrap()
}
/// Le contrôle seul, sans ce que l'écriture annonce.
fn vus_par_le_controle(r: &Resultat) -> Vec<String> {
    let tbl: Vec<LigneIface> = r.ifaces.iter().map(|x| x.0.clone()).collect();
    sw1tch::verif::internet_inconnu(&r.lu, &r.ir, fichier(r, "conf"), &tbl).into_iter().map(|e| { assert!(e.elargi); e.id }).collect()
}
const FIXE: &str = "address=10.0.5.1\nmask=255.255.255.0\n";
const DMZ2_FIXE: &str = "address=10.0.4.1\nmask=255.255.255.0\n";
#[test]
fn internet_par_un_pont_au_reseau_inconnu() {
    let vers = regle("action=pass srctarget=any srcif=dmz2 dsttarget=internet dstif=pont dstport=http");
    let depuis = regle("action=pass srctarget=internet srcif=pont dsttarget=any dstif=dmz2 dstport=http");
    for r in [&vers, &depuis] {
        let r = ponts("address=DHCP\n", DMZ2_FIXE, r);
        contient(fichier(&r, "conf"), &["-negate enable"]);
        dit(&r, "1", "manual", &["ACCÈS ÉLARGI", "internet", "pont", "pas connu"]);
        assert!(trace_de(&r, "1").effet == "Accès élargi" && r.ouvertes() == 1 && r.elargis() == 0);
        assert_eq!(vus_par_le_controle(&r), ["1"]);
    }
    // Un blocage bloque plus que l'original : rien ne s'ouvre.
    let r = ponts("address=DHCP\n", DMZ2_FIXE, &(vers.replace("=pass", "=block") + &regle("action=pass srctarget=any dsttarget=any")));
    assert!(!trace_de(&r, "1").a_regler() && vus_par_le_controle(&r).is_empty());
    dit(&r, "1", "verify", &["pas connu", "bloque aussi"]);
}
#[test]
fn internet_par_un_pont_connu_n_ouvre_rien() {
    let vers = regle("action=pass srctarget=Network_pont srcif=pont dsttarget=internet dstport=http");
    // La politique ne sort que par le pont : le réseau inconnu de dmz2 reste fermé.
    for dmz2 in [DMZ2_FIXE, "address=DHCP\n"] {
        let r = ponts(FIXE, dmz2, &vers);
        contient(fichier(&r, "conf"), &["set dstintf \"pont\"\n", "set dstaddr-negate enable"]);
        assert!(!trace_de(&r, "1").a_regler() && r.elargis() == 0 && vus_par_le_controle(&r).is_empty(), "{:#?}", trace_de(&r, "1"));
    }
    // Un deuxième réseau du pont est interne aussi, et ce qui est derrière lui.
    let suite = "CONFIG OBJECT HOST NEW name=gw9 ip=10.9.0.254 resolve=static\nCONFIG OBJECT NETWORK NEW name=loin ip=10.88.0.0 mask=255.255.0.0\nCONFIG NETWORK ROUTE ADD remote=loin gateway=gw9\n";
    let r = ponts(&format!("{FIXE}address1=10.9.0.1\nmask1=255.255.255.0\n"), DMZ2_FIXE, &(suite.to_string() + &vers));
    let c = fichier(&r, "conf");
    contient(c, &["set subnet 10.9.0.0 255.255.255.0", "set dstaddr-negate enable"]);
    let d = c.lines().find(|l| l.contains("set dstaddr ")).unwrap();
    assert!(d.contains("loin") && d.matches('"').count() == 8, "{d}");
    assert_eq!(r.elargis(), 0);
}
const SAUF: &str = "action=block srctarget=any dsttarget=!internet dstport=ssh";
/// `in` connue, `dmz1` selon le cas.
fn sauf(dmz1: &str, regles: &[&str]) -> Resultat {
    sns(&format!("{SNS}{dmz1}{}", regles.iter().map(|r| regle(r)).collect::<String>()))
}
#[test]
fn tout_sauf_internet_perd_un_reseau_inconnu() {
    let passe = "action=pass srctarget=any dsttarget=any dstport=any";
    for dmz1 in ["address=DHCP\n", "address=10.0.3.1\n"] {
        for (b, p) in [(SAUF, passe), ("action=block srctarget=!internet dsttarget=any dstport=ssh", passe), (SAUF, "action=pass srctarget=any dsttarget=!Network_in dstport=ssh"), (SAUF, "action=pass srctarget=Network_in dsttarget=any dstif=dmz1 dstport=ssh")] {
            let r = sauf(dmz1, &[b, p]);
            contient(fichier(&r, "conf"), &["\"Network_in\""]);
            dit(&r, "1", "manual", &["Blocage incomplet", "dmz1"]);
            assert!(trace_de(&r, "1").effet == "Blocage incomplet" && r.blocages_perdus() == 1 && r.elargis() == 0);
            assert_eq!(vus_par_le_controle(&r), ["1"], "{b} {p}");
        }
        // Une autorisation devient plus étroite : rien ne s'ouvre, mais un accès est coupé.
        let r = sauf(dmz1, &["action=pass srctarget=any dsttarget=!internet dstport=ssh"]);
        dit(&r, "1", "verify", &["dmz1", "coupé"]);
        assert!(!trace_de(&r, "1").a_regler() && vus_par_le_controle(&r).is_empty());
    }
}
#[test]
fn tout_sauf_internet_sans_perte_sans_alerte() {
    let passe = "action=pass srctarget=any dsttarget=any dstport=any";
    let rien = |r: &Resultat, m: &str| {
        let t = trace_de(r, "1");
        assert!(!t.a_regler() && !t.flags.iter().any(|f| f.sev != "info" && f.msg.contains("dmz1")) && r.elargis() == 0 && vus_par_le_controle(r).is_empty(), "{m} {t:#?}");
    };
    // Tout est connu, ou le port n'a pas d'IPv4, ou il est arrêté.
    for dmz1 in ["address=10.0.3.1\nmask=255.255.255.0\n", ""] {
        rien(&sauf(dmz1, &[SAUF, passe]), dmz1);
    }
    rien(&sns(&format!("{}{}{}", SNS.replace("name=dmz1\nstate=1", "name=dmz1\nstate=0"), "address=DHCP\n", regle(SAUF) + &regle(passe))), "arrêtée");
    // Une interface que seules les règles citent est inconnue aussi.
    let r = sauf("address=10.0.3.1\nmask=255.255.255.0\n", &[SAUF, "action=pass srctarget=any srcif=in dsttarget=any dstif=fibre dstport=any"]);
    dit(&r, "1", "manual", &["Blocage incomplet", "fibre"]);
    assert_eq!(vus_par_le_controle(&r), ["1"]);
    // Aucune autorisation suivante n'y mène.
    for p in ["action=pass srctarget=any dsttarget=internet dstport=any", "action=pass srctarget=any dsttarget=Network_in dstport=any", "action=pass srctarget=any dsttarget=any dstport=http", "action=pass srctarget=any dsttarget=any dstif=in dstport=any", "action=block srctarget=any dsttarget=any dstport=any"] {
        rien(&sauf("address=DHCP\n", &[SAUF, p]), p);
    }
    rien(&sauf("address=DHCP\n", &[SAUF]), "seule");
    // La règle ne vaut que pour une interface connue.
    rien(&sauf("address=DHCP\n", &["action=block srctarget=any dsttarget=!internet dstif=in dstport=ssh", passe]), "dstif");
    // Un deuxième réseau d'une interface est bloqué aussi.
    let r = sns(&format!("{}address=10.0.3.1\nmask=255.255.255.0\naddress1=10.9.0.1\nmask1=255.255.255.0\n{}{}", SNS, regle(SAUF), regle(passe)));
    rien(&r, "alias");
    contient(fichier(&r, "conf"), &["set subnet 10.9.0.0 255.255.255.0"]);
    // Le réseau d'une route qui passe par l'interface inconnue est connu, lui.
    let route = "CONFIG OBJECT HOST NEW name=gwr ip=10.0.3.254 resolve=static\nCONFIG OBJECT NETWORK NEW name=loin ip=10.88.0.0 mask=255.255.0.0\nCONFIG NETWORK ROUTE ADD remote=loin gateway=gwr interface=dmz1\n";
    let r = sns(&format!("{SNS}address=DHCP\n{route}{}{}", regle(SAUF), regle(passe)));
    assert!(fichier(&r, "conf").lines().any(|l| l.contains("set dstaddr ") && l.contains("loin") && l.contains("Network_in")), "{}", fichier(&r, "conf"));
}

/* ---------- groupes qui contiennent « internet » ---------- */

const GROUPES: &str = "CONFIG OBJECT HOST NEW name=srv ip=10.0.2.5 resolve=static\nCONFIG OBJECT FQDN NEW name=www.example.com ip=198.51.100.7\n";
fn groupes() -> String {
    [("seul", "internet"), ("imbrique", "seul"), ("mixte", "internet,srv"), ("profond", "imbrique,srv"), ("nom", "internet,www.example.com"), ("flou", "internet,srv,absent"), ("propre", "srv")].iter().fold(GROUPES.to_string(), |t, (n, l)| {
        l.split(',').fold(t + &format!("CONFIG OBJECT GROUP NEW name={n}\n"), |t, m| t + &format!("CONFIG OBJECT GROUP ADDTO group={n} node={m}\n"))
    })
}
const DMZ1_FIXE: &str = "address=10.0.3.1\nmask=255.255.255.0\n";
fn avec_groupes(dmz1: &str, suite: &str, regles: &[&str]) -> Resultat {
    sns(&format!("{SNS}{dmz1}{}{suite}{}", groupes(), regles.iter().map(|r| regle(r)).collect::<String>()))
}
/// Flux rejoués entre la conf lue, groupes compris, et le texte écrit : ouverts et fermés à tort.
fn rejoues(r: &Resultat) -> [usize; 2] {
    let tbl: Vec<LigneIface> = r.ifaces.iter().map(|x| x.0.clone()).collect();
    let v = sw1tch::verif::verifier(&r.lu, fichier(r, "conf"), true, &tbl);
    [true, false].map(|e| v.diffs.iter().filter(|d| d.elargi == e).count())
}
#[test]
fn groupe_avec_internet_traduit_sans_perte() {
    let passe = "action=pass srctarget=any dsttarget=any dstport=any";
    for g in ["seul", "imbrique", "mixte", "profond", "nom"] {
        for nie in ["", "!"] {
            for action in ["pass", "block"] {
                for (s, d) in [("any".to_string(), format!("{nie}{g}")), (format!("{nie}{g}"), "any".to_string())] {
                    let r = avec_groupes(DMZ1_FIXE, "", &[&format!("action={action} srctarget={s} dsttarget={d} dstport=ssh"), if action == "block" { passe } else { "action=block srctarget=any dsttarget=any dstport=any" }]);
                    let (c, t) = (fichier(&r, "conf"), trace_de(&r, "1"));
                    assert!(!c.contains("A_COMPLETER") && !c.contains("\"internet\""), "{action} {s} {d}\n{c}");
                    assert!(!t.a_regler() && r.elargis() == 0 && rejoues(&r) == [0, 0], "{action} {s} {d} {:?}\n{t:#?}\n{c}", r.verif);
                    assert!(t.flux.contains(g) && t.flags.iter().any(|f| f.msg.contains("internet")), "{t:#?}");
                }
            }
        }
    }
    // Seul dans son groupe, « internet » reste limité à l'interface WAN.
    let r = avec_groupes(DMZ1_FIXE, "", &["action=pass srctarget=any dsttarget=imbrique dstport=http"]);
    contient(fichier(&r, "conf"), &["set dstintf \"wan1\"\n", "set dstaddr \"all\"\n"]);
}
#[test]
fn groupe_avec_internet_sans_definition_annonce() {
    // Aucun réseau interne connu : « internet » ne se définit pas dans une liste.
    let sans = SNS.replace("address=10.0.2.1\nmask=255.255.255.0\n", "address=DHCP\n");
    let fait = |regles: &str| sns(&format!("{sans}{}{regles}", groupes()));
    for g in ["mixte", "!mixte", "!imbrique", "profond"] {
        let r = fait(&regle(&format!("action=pass srctarget=any dsttarget={g} dstport=ssh")));
        assert!(trace_de(&r, "1").effet == "Accès élargi" && r.ouvertes() == 1, "{g} {:#?}", trace_de(&r, "1"));
        dit(&r, "1", "manual", &["ACCÈS ÉLARGI"]);
        let r = fait(&(regle(&format!("action=block srctarget=any dsttarget={g} dstport=ssh")) + &regle("action=pass srctarget=any dsttarget=any")));
        assert!(r.blocages_perdus() == 1, "{g} {:#?}", trace_de(&r, "1"));
    }
    // Un membre absent : annoncé, et le reste du blocage est gardé.
    let r = avec_groupes(DMZ1_FIXE, "", &["action=block srctarget=any dsttarget=flou dstport=ssh", "action=pass srctarget=any dsttarget=flou dstport=http", "action=pass srctarget=any dsttarget=any"]);
    dit(&r, "1", "manual", &["Blocage incomplet"]);
    assert!(trace_de(&r, "2").effet == "Accès élargi" && !fichier(&r, "conf").contains("A_COMPLETER") && r.elargis() == 0, "{}", fichier(&r, "conf"));
}
#[test]
fn groupe_avec_internet_et_reseau_inconnu() {
    let passe = "action=pass srctarget=any dsttarget=any dstport=any";
    for g in ["mixte", "profond", "nom"] {
        let r = avec_groupes("address=DHCP\n", "", &[&format!("action=pass srctarget=any dsttarget={g} dstport=ssh")]);
        dit(&r, "1", "manual", &["ACCÈS ÉLARGI", "internet", "dmz1"]);
        assert!(trace_de(&r, "1").effet == "Accès élargi" && r.elargis() == 0 && vus_par_le_controle(&r) == ["1"], "{g}");
        // Limitée à une interface connue, la règle n'ouvre pas ce réseau.
        let r = avec_groupes("address=DHCP\n", "", &[&format!("action=pass srctarget=any dsttarget={g} dstif=in dstport=ssh")]);
        assert!(!trace_de(&r, "1").a_regler() && vus_par_le_controle(&r).is_empty(), "{g} {:#?}", trace_de(&r, "1"));
    }
    for g in ["seul", "imbrique", "mixte", "profond", "nom"] {
        let r = avec_groupes("address=DHCP\n", "", &[&format!("action=block srctarget=any dsttarget=!{g} dstport=ssh"), passe]);
        dit(&r, "1", "manual", &["Blocage incomplet", "dmz1"]);
        assert!(r.blocages_perdus() == 1 && r.elargis() == 0 && vus_par_le_controle(&r) == ["1"], "{g}");
    }
    let r = avec_groupes("address=DHCP\n", "", &["action=pass srctarget=any dsttarget=seul dstport=ssh"]);
    assert!(!trace_de(&r, "1").a_regler() && vus_par_le_controle(&r).is_empty());
}
#[test]
fn groupe_avec_internet_partage_et_nat() {
    // Les groupes sans « internet » gardent leur nom et leurs membres, et les autres règles leur texte.
    let autre = "action=pass srctarget=propre dsttarget=Network_dmz1 dstport=https";
    let seule = avec_groupes(DMZ1_FIXE, "", &["action=pass srctarget=any dsttarget=Network_in dstport=ssh", autre]);
    let r = avec_groupes(DMZ1_FIXE, "", &["action=pass srctarget=any dsttarget=mixte dstport=ssh", autre]);
    let politique = |r: &Resultat| fichier(r, "conf").split("    edit 2\n").nth(1).unwrap().to_string();
    assert_eq!(politique(&seule), politique(&r));
    contient(&politique(&r), &["set srcaddr \"propre\""]);
    assert_eq!(r.lu.agrp.get("mixte").unwrap().members, r.ir.agrp.get("mixte").unwrap().members);
    // NAT source vers un tel groupe : le même que vers « internet ».
    let nat = |d: &str| format!("CONFIG FILTER RULE INSERT index=9 type=nat state=on action=nat srctarget=Network_in dsttarget={d} dstif=out dstport=any natsrctarget=Firewall_out\n");
    let avec_nat = |d: &str, f: &str| avec_groupes(DMZ1_FIXE, &nat(d), &[&format!("action=pass srctarget=Network_in dsttarget={f} dstport=http")]);
    let temoin = avec_nat("internet", "internet");
    contient(fichier(&temoin, "conf"), &["set nat enable"]);
    let corps = |r: &Resultat| fichier(r, "conf").split("config firewall policy").nth(1).unwrap().to_string();
    for g in ["seul", "imbrique", "mixte", "profond", "nom"] {
        let r = avec_nat(g, "internet");
        assert_eq!(corps(&r), corps(&temoin), "{g}");
        assert!(r.verif.as_ref().unwrap().nat_diffs.is_empty(), "{g}");
    }
    let r = avec_nat("seul", "imbrique");
    assert_eq!(corps(&r), corps(&temoin));
    // « Tout sauf internet » avec un réseau inconnu : sa traduction est à vérifier, sans alerte.
    for (d, dit) in [("!internet", true), ("!imbrique", true), ("!mixte", true), ("internet", false)] {
        let r = avec_groupes("address=DHCP\n", &nat(d).replace(" dstif=out", ""), &["action=pass srctarget=Network_in dsttarget=Network_in dstport=http"]);
        assert_eq!(r.ir.issues.iter().any(|p| p.sev == "verify" && p.lieu.contains("NAT 1") && p.msg.contains("dmz1")), dit, "{d} {:#?}", r.ir.issues);
        assert_eq!(r.ouvertes() + r.blocages_perdus(), 0);
    }
}
/// Une redirection ne laisse pas passer ce que bloquait un groupe avec « internet ».
#[test]
fn groupe_avec_internet_devant_une_redirection() {
    let nat = "CONFIG OBJECT HOST NEW name=pub ip=203.0.113.9 resolve=static\nCONFIG FILTER RULE INSERT index=9 type=nat state=on action=nat srctarget=any dsttarget=pub dstport=https natsrctarget=original natdsttarget=srv\n";
    let publie = "action=pass srctarget=any dsttarget=pub dstport=https";
    for g in ["seul", "imbrique", "mixte", "profond", "nom"] {
        for (d, ferme) in [("", true), ("!", false)] {
            let r = avec_groupes(DMZ1_FIXE, nat, &[&format!("action=block srctarget=any dsttarget={d}{g} dstport=https"), publie]);
            let c = fichier(&r, "conf");
            let pol = c.split("config firewall policy").nth(1).unwrap();
            let refus = pol.split("    next\n").position(|p| p.contains("action deny") && p.contains("\"VIP_"));
            let passe = pol.split("    next\n").position(|p| p.contains("action accept") && p.contains("\"VIP_")).unwrap();
            assert_eq!(refus.is_some_and(|k| k < passe), ferme, "{d}{g}\n{pol}");
            assert!(r.elargis() == 0 && r.risques().count() == 0 && !trace_de(&r, "1").a_regler(), "{d}{g} {:#?}\n{pol}", trace_de(&r, "1"));
        }
    }
}
/// Une adresse publiée, citée à côté d'« internet » : l'accès au serveur garde sa politique.
#[test]
fn groupe_avec_internet_et_une_adresse_publiee() {
    let nat = "CONFIG OBJECT HOST NEW name=pub ip=203.0.113.9 resolve=static\nCONFIG OBJECT HOST NEW name=ailleurs ip=198.51.100.9 resolve=static\nCONFIG OBJECT GROUP NEW name=g\nCONFIG OBJECT GROUP ADDTO group=g node=internet\nCONFIG OBJECT GROUP ADDTO group=g node=pub\nCONFIG OBJECT GROUP NEW name=h\nCONFIG OBJECT GROUP ADDTO group=h node=internet\nCONFIG OBJECT GROUP ADDTO group=h node=ailleurs\nCONFIG FILTER RULE INSERT index=9 type=nat state=on action=nat srctarget=any dsttarget=pub dstport=https natsrctarget=original natdsttarget=srv\n";
    for (g, publie) in [("g", true), ("h", false), ("!g", false)] {
        let r = avec_groupes(DMZ1_FIXE, nat, &[&format!("action=pass srctarget=any dsttarget={g} dstport=https")]);
        let c = fichier(&r, "conf");
        assert_eq!(c.contains("set dstaddr \"VIP_srv_tcp_443\""), publie, "{g}\n{c}");
        assert!(!trace_de(&r, "1").a_regler() && r.elargis() == 0 && r.risques().count() == 0 && !c.contains("A_COMPLETER"), "{g} {:#?}\n{c}", trace_de(&r, "1"));
    }
}
/// Une liste qui visait déjà tout n'ouvre et ne perd rien.
#[test]
fn groupe_avec_internet_et_tout_le_reste() {
    let passe = "action=pass srctarget=any dsttarget=any dstport=any";
    let g = "CONFIG OBJECT GROUP NEW name=tout\nCONFIG OBJECT GROUP ADDTO group=tout node=internet\nCONFIG OBJECT GROUP ADDTO group=tout node=any\nCONFIG OBJECT GROUP NEW name=partout\nCONFIG OBJECT GROUP ADDTO group=partout node=internet\nCONFIG OBJECT GROUP ADDTO group=partout node=Network_internals\n";
    for d in ["tout", "partout", "internet,Network_internals"] {
        for dmz1 in [DMZ1_FIXE, "address=DHCP\n"] {
            let r = avec_groupes(dmz1, g, &[&format!("action=pass srctarget=any dsttarget={d} dstport=ssh")]);
            contient(fichier(&r, "conf"), &["set dstaddr \"all\"\n"]);
            assert!(!trace_de(&r, "1").a_regler() && r.elargis() == 0 && vus_par_le_controle(&r).is_empty(), "{d} {:#?} {:?}", trace_de(&r, "1"), r.verif);
            let r = avec_groupes(dmz1, g, &[&format!("action=block srctarget=any dsttarget=!{d} dstport=ssh"), passe]);
            assert!(!trace_de(&r, "1").flags.iter().any(|f| f.msg.contains("dmz1")) && vus_par_le_controle(&r).is_empty(), "!{d} {:#?}", trace_de(&r, "1"));
        }
    }
}
/// `ipsec` cité sans être décrit est un tunnel, pas un réseau interne.
#[test]
fn tunnel_cite_sans_etre_decrit() {
    for i in ["ipsec", "sslvpn", "gretun1"] {
        let r = avec_groupes(DMZ1_FIXE, "", &["action=block srctarget=any dsttarget=!internet dstport=ssh", &format!("action=pass srctarget=Network_in srcif=in dsttarget=any dstif={i} dstport=any"), &format!("action=pass srctarget=mixte srcif={i} dsttarget=Network_in dstport=http")]);
        for n in ["1", "3"] {
            assert!(!trace_de(&r, n).flags.iter().any(|f| f.msg.contains("pas connue")), "{i} {:#?}", trace_de(&r, n));
        }
        assert!(vus_par_le_controle(&r).is_empty(), "{i}");
    }
}

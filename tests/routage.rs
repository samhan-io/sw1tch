//! Routes statiques de secours et routage dynamique (BGP, OSPF), dans les deux sens.

use sw1tch::{completer, convertir, LigneIface, Options, Resultat};

fn avec(t: &str, de_fgt: bool, noms: &[(&str, &str)], sns: &str) -> Resultat {
    let l: Vec<(LigneIface, Option<bool>)> = noms.iter().map(|x| (LigneIface { src: x.0.into(), dst: x.1.into(), ip: String::new(), wan: false }, None)).collect();
    let ifaces = completer(t, de_fgt, "", &l);
    convertir(t, de_fgt, &Options { ifaces, sns: sns.into(), ..Default::default() })
}
fn vers_sns(t: &str) -> Resultat {
    avec(t, true, &[("wan1", "out"), ("internal", "in"), ("port3", "dmz"), ("port4", "lan2"), ("port5", "lan3")], "")
}
fn fichier<'a>(r: &'a Resultat, id: &str) -> &'a str {
    r.fichiers.iter().find(|f| f.id == id).map_or("", |f| &f.texte)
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
    assert!(r.ir.issues.iter().any(|p| p.sev == sev && l.iter().all(|x| p.msg.contains(x) || p.lieu.contains(x))), "{sev} {l:?} absent de {:#?}", r.ir.issues);
}

const IFS: &str = "config system interface
edit \"wan1\"
set ip 192.0.2.1 255.255.255.252
set role wan
next
edit \"internal\"
set ip 10.10.0.1 255.255.0.0
set role lan
next
end
";
fn statique(n: usize, l: &str) -> String {
    format!("config router static\nedit {n}\n{}\nnext\nend\n", l.split(';').map(|x| format!("set {x}")).collect::<Vec<_>>().join("\n"))
}

/* ---------- routes statiques ---------- */

#[test]
fn route_de_secours_ne_gagne_pas() {
    let secours = statique(1, "dst 10.99.0.0 255.255.0.0;gateway 10.10.0.254;device \"internal\";distance 210");
    let principale = statique(2, "dst 10.99.0.0 255.255.0.0;gateway 10.10.0.253;device \"internal\"");
    let r = vers_sns(&format!("{IFS}{secours}{principale}"));
    contient(fichier(&r, "routes"), &["GW_10_10_0_253"]);
    absent(fichier(&r, "routes"), &["10_10_0_254"]);
    signale(&r, "manual", &["10.99.0.0/16", "distance 210"]);
}
#[test]
fn route_par_defaut_de_secours_ne_gagne_pas() {
    let r = vers_sns(&format!("{IFS}{}{}", statique(1, "gateway 10.10.0.254;device \"internal\";distance 20"), statique(2, "gateway 192.0.2.2;device \"wan1\"")));
    contient(fichier(&r, "routes"), &["DEFAULTROUTE SET type=ipv4 name=GW_192_0_2_2"]);
}
/// Tunnel dont le réseau distant arrive par BGP, avec sa route « blackhole » de garde.
fn tunnel_bgp(distant: &str) -> String {
    format!("{IFS}config vpn ipsec phase1-interface
edit \"t\"
set interface \"wan1\"
set ike-version 2
set peertype any
set proposal aes256-sha256
set dhgrp 14
set remote-gw 198.51.100.7
next
end
config vpn ipsec phase2-interface
edit \"t-1\"
set phase1name \"t\"
set proposal aes256-sha256
set dhgrp 14
set src-subnet 10.10.0.0 255.255.0.0
set dst-subnet {distant}
next
end
{}", statique(1, "dst 192.168.1.0 255.255.255.0;blackhole enable;distance 254"))
}
#[test]
fn pas_de_trou_noir_sur_un_reseau_de_tunnel() {
    let r = vers_sns(&tunnel_bgp("192.168.1.0 255.255.255.0"));
    absent(fichier(&r, "routes"), &["gateway=blackhole"]);
    signale(&r, "verify", &["192.168.1.0/24", "tunnel"]);
}

/* ---------- BGP, FortiGate vers Stormshield ---------- */

const LISTES: &str = "config router prefix-list
edit \"PL-IN\"
config rule
edit 1
set prefix 198.51.100.0 255.255.255.0
unset ge
set le 28
next
end
next
edit \"PL-OUT\"
config rule
edit 1
set prefix 10.10.0.0 255.255.0.0
unset ge
unset le
next
end
next
end
";
const DEFAUT: &str = "config router static
edit 9
set gateway 192.0.2.2
set device \"wan1\"
next
end
";
const FILTRES: &str = "prefix-list-in \"PL-IN\";prefix-list-out \"PL-OUT\"";
fn sets(l: &str) -> String {
    l.split(';').filter(|x| !x.is_empty()).map(|x| format!("set {x}\n")).collect()
}
/// Un voisin externe, avec ses réglages, ceux du niveau global et des sections en plus.
fn bgp(voisin: &str, global: &str, sections: &str) -> String {
    format!("{IFS}{DEFAUT}{LISTES}config router bgp\nset as 65010\nset router-id 192.0.2.1\n{}config neighbor\nedit \"192.0.2.2\"\nset remote-as 65020\n{}next\nend\nconfig network\nedit 1\nset prefix 10.10.0.0 255.255.0.0\nnext\nend\n{sections}end\n", sets(global), sets(voisin))
}
fn bird(r: &Resultat) -> &str {
    fichier(r, "bird")
}
/// Le voisin sort éteint, sans filtre utilisable, sans règle de filtrage, et le rapport dit pourquoi.
#[track_caller]
fn eteint(r: &Resultat, raison: &str) {
    let b = bird(r).split("protocol bgp ").nth(1).expect("voisin absent");
    contient(b, &["disabled yes;", "import none;", "export none;"]);
    absent(b, &["import filter", "import all", "export filter", "export all"]);
    absent(fichier(r, "bird-regles"), &["dstport=bgp"]);
    signale(r, "manual", &["Voisin BGP", raison]);
}

#[test]
fn bgp_direct_avec_listes() {
    let r = vers_sns(&bgp(&format!("description \"Operateur A\";{FILTRES}"), "", ""));
    contient(bird(&r), &["router id 192.0.2.1;
protocol device {
    scan time 10;
}
protocol direct {
    ipv4;
}
filter vers_noyau {
    if net = 0.0.0.0/0 then reject;
    if source ~ [ RTS_BGP, RTS_OSPF, RTS_OSPF_IA, RTS_OSPF_EXT1, RTS_OSPF_EXT2 ] then accept;
    reject;
}
protocol kernel {
    learn;
    persist;
    scan time 20;
    ipv4 {
        import all;
        export filter vers_noyau;
        preference 254;
    };
}
function pl_PL_IN() {
    if net ~ [ 198.51.100.0/24{24,28} ] then return true;
    return false;
}
function pl_PL_OUT() {
    if net ~ [ 10.10.0.0/16 ] then return true;
    return false;
}
filter bgp_192_0_2_2_in {
    if ! pl_PL_IN() then reject;
    accept;
}
filter bgp_192_0_2_2_out {
    if ! (source = RTS_BGP || net ~ [ 10.10.0.0/16 ]) then reject;
    if ! pl_PL_OUT() then reject;
    accept;
}
protocol bgp bgp_192_0_2_2 {
    description \"Operateur A\";
    local as 65010;
    neighbor 192.0.2.2 as 65020;
    direct;
    hold time 180;
    keepalive time 60;
    graceful restart off;
    enforce first as on;
    ipv4 {
        preference 235;
        import filter bgp_192_0_2_2_in;
        export filter bgp_192_0_2_2_out;
    };
}
"]);
    contient(fichier(&r, "bird-regles"), &["name=BGP_192_0_2_2 ip=192.0.2.2", "srctarget=BGP_192_0_2_2 srcif=out dsttarget=Firewall_out", "srctarget=Firewall_out srcif=any dsttarget=BGP_192_0_2_2 dstif=out dstport=bgp"]);
    absent(fichier(&r, "bird-regles"), &["state=off"]);
    signale(&r, "verify", &["Aucune règle implicite"]);
    signale(&r, "verify", &["Voisin BGP 192.0.2.2", "SupportProtAddrIPv4"]);
    assert!(!r.ir.issues.iter().any(|p| p.sev == "manual"), "{:#?}", r.ir.issues);
    assert!(!r.ir.skipped.iter().any(|s| s.0.contains("router") || s.0 == "BGP"), "{:?}", r.ir.skipped);
}
#[test]
fn bgp_sans_filtre_n_annonce_pas_toute_la_table() {
    let r = vers_sns(&bgp("", "", ""));
    contient(bird(&r), &["if ! (source = RTS_BGP || net ~ [ 10.10.0.0/16 ]) then reject;"]);
    absent(bird(&r), &["export all"]);
}
#[test]
fn route_map_ordre_et_attributs() {
    let maps = "config router route-map
edit \"RM-IN\"
config rule
edit 20
next
edit 10
set match-ip-address \"PL-IN\"
set set-local-preference 200
next
end
next
edit \"RM-OUT\"
config rule
edit 1
set match-ip-address \"PL-OUT\"
set set-aspath \"65010 65011\"
set set-community \"65010:100\"
next
end
next
end
";
    let c = bgp("route-map-in \"RM-IN\";route-map-out \"RM-OUT\"", "", "");
    let r = vers_sns(&format!("{maps}{c}"));
    contient(bird(&r), &["filter bgp_192_0_2_2_in {
    if pl_PL_IN() then {
        bgp_local_pref = 200;
        accept;
    }
    accept;
}", "    if pl_PL_OUT() then {
        bgp_path.prepend(65011);
        bgp_path.prepend(65010);
        bgp_community.empty;
        bgp_community.add((65010,100));
        accept;
    }
    reject;
}"]);
    let r = vers_sns(&format!("{}{c}", maps.replace("set set-local", "set set-weight 50\nset set-local")));
    eteint(&r, "set-weight");
    let r = vers_sns(&format!("{}{c}", maps.replace("set set-community \"65010:100\"", "set set-aspath-action replace")));
    eteint(&r, "set-aspath-action");
}
#[test]
fn filtre_absent_vide_ou_inconnu_eteint_le_voisin() {
    eteint(&vers_sns(&bgp("prefix-list-out \"OUBLI\"", "", "")), "OUBLI");
    eteint(&vers_sns(&format!("{}config router prefix-list\nedit \"VIDE\"\nnext\nend\n", bgp("prefix-list-in \"VIDE\"", "", ""))), "VIDE");
    eteint(&vers_sns(&bgp("route-map-in \"RM\"", "", "")), "RM");
    eteint(&vers_sns(&bgp("prochaine-option enable", "", "")), "prochaine-option");
    eteint(&vers_sns(&bgp("remove-private-as enable", "", "")), "remove-private-as");
    eteint(&vers_sns(&bgp("", "always-compare-med enable", "")), "always-compare-med");
    eteint(&vers_sns(&bgp("", "", "config vrf\nedit \"10\"\nset role ce\nnext\nend\n")), "vrf");
    eteint(&vers_sns(&bgp("", "", "config aggregate-address\nedit 1\nset prefix 10.0.0.0 255.0.0.0\nset summary-only enable\nnext\nend\n")), "summary-only");
}
#[test]
fn valeurs_par_defaut_de_la_conf_complete_acceptees() {
    let r = vers_sns(&bgp("activate enable;capability-route-refresh enable;weight 4294967295;keep-alive-timer 4294967295;holdtime-timer 4294967295;maximum-prefix 0;maximum-prefix-threshold 75;send-community both;as-override disable;activate6 enable;allowas-in 3",
        "bestpath-med-confed disable;client-to-client-reflection enable;distance-external 20;cluster-id 0.0.0.0;holdtime-timer 180", "config redistribute \"isis\"\nset status disable\nend\n"));
    contient(bird(&r), &["import filter bgp_192_0_2_2_in;", "hold time 180;"]);
    absent(bird(&r), &["disabled"]);
}
#[test]
fn chemin_d_as_et_communautes() {
    let l = |re: &str| format!("config router aspath-list\nedit \"AP\"\nconfig rule\nedit 1\nset action permit\nset regexp \"{re}\"\nnext\nend\nnext\nend\n{}", bgp("filter-list-in \"AP\"", "", ""));
    for (re, b) in [("^$", "bgp_path.len = 0"), ("^65020$", "[= 65020 =]"), ("_65020_", "[= * 65020 * =]"), ("^65020_", "[= 65020 * =]"), ("_65020$", "[= * 65020 =]")] {
        contient(bird(&vers_sns(&l(re))), &["function ap_AP()", b, "import filter bgp_"]);
    }
    for re in ["^65020", "6502[01]", "_65020|_65021"] {
        eteint(&vers_sns(&l(re)), "AP");
    }
}
#[test]
fn secret_bgp_jamais_recopie() {
    let r = vers_sns(&bgp(&format!("password ENC c2VjcmV0LWZpY3RpZg==;{FILTRES}"), "", ""));
    contient(bird(&r), &["# Authentification presente", "source address 192.0.2.1;", "filter bgp_192_0_2_2_in {"]);
    eteint(&r, "authentification");
    let tout = format!("{}{}{:?}", r.rapport(), r.json().ecrire(), r.ir.issues);
    absent(&tout, &["c2VjcmV0", "ENC "]);
}
#[test]
fn redistribution_statique_sans_route_par_defaut() {
    let red = "config redistribute \"static\"\nset status enable\nend\nconfig redistribute \"connected\"\nset status enable\nend\n";
    let c = format!("{}{}", bgp("", "", red), statique(3, "dst 10.99.0.0 255.255.0.0;gateway 10.10.0.253;device \"internal\""));
    let r = vers_sns(&c);
    contient(bird(&r), &["net ~ [ 10.99.0.0/16 ]", "(source = RTS_DEVICE && net ~ [ 192.0.2.0/30, 10.10.0.0/16 ])", "if net ~ [ 0.0.0.0/0, 10.99.0.0/16 ] then reject;"]);
    absent(bird(&r), &["RTS_INHERIT", "RTS_STATIC"]);
    signale(&r, "manual", &["BGP", "route par défaut"]);
}
#[test]
fn preferences_ebgp_ibgp_ospf() {
    let deux = |plus: &str| bgp("", "", "").replace("set remote-as 65020\nnext\n", "set remote-as 65020\nnext\nedit \"10.10.0.9\"\nset remote-as 65010\nnext\n") + plus;
    let r = vers_sns(&deux(""));
    assert_eq!(bird(&r).matches("preference 235;").count(), 2);
    contient(bird(&r), &["multihop;\n    source address 10.10.0.1;"]);
    signale(&r, "verify", &["eBGP et iBGP"]);
    let r = vers_sns(&deux(OSPF_SEUL));
    eteint(&r, "eBGP, iBGP et OSPF");
    let r = vers_sns(&bgp("", "distance-external 10", ""));
    eteint(&r, "distance 10");
}
const OSPF_SEUL: &str = "config router ospf
set router-id 192.0.2.1
config ospf-interface
edit \"lan\"
set interface \"internal\"
set cost 5
next
end
config network
edit 1
set prefix 10.10.0.0 255.255.0.0
next
end
end
";
#[test]
fn transit_entre_deux_operateurs_signale() {
    let r = vers_sns(&bgp("", "", "").replace("set remote-as 65020\nnext\n", "set remote-as 65020\nnext\nedit \"10.10.0.9\"\nset remote-as 65030\nnext\n"));
    signale(&r, "manual", &["65020, 65030", "transit"]);
}
#[test]
fn voisin_dans_un_tunnel_eteint() {
    let c = bgp("update-source \"t\"", "", "").replace(IFS, "").replace("192.0.2.2\"", "172.16.0.2\"");
    let tun = tunnel_bgp("0.0.0.0 0.0.0.0").replace("config vpn ipsec phase1-interface", "config system interface\nedit \"t\"\nset type tunnel\nset ip 172.16.0.1 255.255.255.255\nset remote-ip 172.16.0.2 255.255.255.252\nset interface \"wan1\"\nnext\nend\nconfig vpn ipsec phase1-interface");
    let r = vers_sns(&format!("{tun}{c}"));
    eteint(&r, "tunnel");
    // Tunnel ouvert à tout : ce que sa garde protégeait reste bloqué, sans route qui le couperait plus tard.
    absent(fichier(&r, "routes"), &["blackhole"]);
    contient(fichier(&r, "conf"), &["action=block", "TUN_192_168_1_0_24"]);
}
#[test]
fn trou_noir_large_decoupe_autour_du_tunnel() {
    let c = tunnel_bgp("192.168.1.0 255.255.255.0").replace("dst 192.168.1.0 255.255.255.0;", "").replace("set dst 192.168.1.0 255.255.255.0\nset blackhole", "set dst 192.168.0.0 255.255.252.0\nset blackhole");
    let r = vers_sns(&c);
    contient(fichier(&r, "routes"), &["ip=192.168.0.0 mask=255.255.255.0", "ip=192.168.2.0 mask=255.255.254.0"]);
    absent(fichier(&r, "routes"), &["192.168.1.0"]);
}
#[test]
fn statique_de_secours_derriere_bgp() {
    let secours = |net: &str| statique(5, &format!("dst {net} 255.255.255.0;gateway 10.10.0.254;device \"internal\";distance 210"));
    let r = vers_sns(&format!("{}{}", bgp(FILTRES, "", ""), secours("198.51.100.0")));
    absent(fichier(&r, "routes"), &["RT_198_51_100_0"]);
    signale(&r, "manual", &["198.51.100.0/24", "distance 210"]);
    // Le filtre d'entrée exclut ce réseau : BGP ne peut pas l'apprendre, la statique est donc la seule.
    let r = vers_sns(&format!("{}{}", bgp(FILTRES, "", ""), secours("203.0.113.0")));
    contient(fichier(&r, "routes"), &["RT_203_0_113_0_24"]);
}
#[test]
fn injection_par_description_et_noms() {
    let c = bgp("description \"x\\\"; } protocol static { #\nexport all;\";prefix-list-in \"a b}#\"", "", "").replace("\"PL-IN\"", "\"a b}#\"");
    let r = vers_sns(&c);
    contient(bird(&r), &["function pl_a_b__()"]);
    absent(bird(&r), &["protocol static {", "\nexport all"]);
}
#[test]
fn deux_listes_au_nom_voisin_restent_distinctes() {
    let c = bgp("prefix-list-in \"PL-IN\";prefix-list-out \"PL_IN\"", "", "").replace("edit \"PL-OUT\"", "edit \"PL_IN\"");
    contient(bird(&vers_sns(&c)), &["function pl_PL_IN() {\n    if net ~ [ 198.51.100.0/24{24,28} ]", "function pl_PL_IN_2() {\n    if net ~ [ 10.10.0.0/16 ]"]);
}
#[test]
fn prefixe_any_et_route_par_defaut_distincts() {
    let l = |p: &str| bgp("prefix-list-in \"PL-IN\"", "", "").replace("set prefix 198.51.100.0 255.255.255.0\nunset ge\nset le 28", p);
    contient(bird(&vers_sns(&l("set prefix any"))), &["net ~ [ 0.0.0.0/0+ ]"]);
    contient(bird(&vers_sns(&l("set prefix 0.0.0.0 0.0.0.0"))), &["net ~ [ 0.0.0.0/0 ]"]);
    contient(bird(&vers_sns(&l("set prefix 10.0.0.0 255.0.0.0\nset ge 16"))), &["net ~ [ 10.0.0.0/8{16,32} ]"]);
}
#[test]
fn version_de_bird_selon_sns() {
    let c = bgp(FILTRES, "", "");
    let v = |s: &str| avec(&c, true, &[("wan1", "out"), ("internal", "in")], s);
    let r = v("4.3");
    contient(bird(&r), &["syntaxe BIRD v1", "protocol direct {\n}", "    export filter vers_noyau;", "    import filter bgp_192_0_2_2_in;"]);
    absent(bird(&r), &["ipv4 {", "ipv4;", "enforce first as"]);
    for s in ["", "4.8.1", "5.1.5", "4.8"] {
        contient(bird(&v(s)), &["syntaxe BIRD v2", "ipv4 {"]);
    }
    contient(bird(&v("4.8.0")), &["BIRD v1"]);
    signale(&v("nouvelle"), "manual", &["Version de SNS"]);
}
#[test]
fn sans_routage_dynamique_aucun_fichier() {
    let r = vers_sns(&format!("{IFS}{DEFAUT}config router bgp\nset keepalive-timer 60\nend\nconfig router ospf\nconfig redistribute \"static\"\nset status disable\nend\nend\n"));
    assert!(r.fichiers.iter().all(|f| !f.id.starts_with("bird")));
}

#[test]
fn definitions_en_double_refusees() {
    eteint(&vers_sns(&format!("{LISTES}{}", bgp(FILTRES, "", ""))), "deux fois");
    eteint(&vers_sns(&format!("{}config router bgp\nset as 65011\nend\n", bgp(FILTRES, "", ""))), "deux blocs");
}
#[test]
fn access_list_signalee() {
    let l = "config router access-list\nedit \"AL\"\nconfig rule\nedit 1\nset prefix 10.0.0.0 255.0.0.0\nset exact-match disable\nnext\nend\nnext\nend\n";
    let r = vers_sns(&format!("{l}{}", bgp("distribute-list-in \"AL\"", "", "")));
    contient(bird(&r), &["function al_AL() {\n    if net ~ [ 10.0.0.0/8{8,32} ]", "if ! al_AL() then reject;"]);
    signale(&r, "verify", &["access-list"]);
    let r = vers_sns(&format!("{}{}", l.replace("set exact-match disable", "set wildcard 10.0.0.0 0.255.255.255"), bgp("distribute-list-in \"AL\"", "", "")));
    eteint(&r, "wildcard");
}

/* ---------- OSPF, FortiGate vers Stormshield ---------- */

const OSPF: &str = "config system interface
edit \"port3\"
set ip 10.30.0.1 255.255.255.0
set speed 1000full
next
edit \"port4\"
set ip 10.31.0.1 255.255.255.0
set speed 1000full
next
edit \"port5\"
set ip 10.32.0.1 255.255.255.0
set speed 1000full
next
end
config router static
edit 1
set gateway 10.30.0.253
set device \"port3\"
next
edit 2
set dst 10.99.0.0 255.255.0.0
set gateway 10.30.0.254
set device \"port3\"
next
end
config router ospf
set router-id 10.30.0.1
set passive-interface \"port5\"
config area
edit 0.0.0.0
next
edit 0.0.0.1
set type stub
next
end
config ospf-interface
edit \"dmz\"
set interface \"port3\"
set cost 5
set priority 10
next
end
config network
edit 1
set prefix 10.30.0.0 255.255.255.0
next
edit 2
set prefix 10.31.0.0 255.255.255.0
set area 0.0.0.1
next
edit 3
set prefix 10.32.0.0 255.255.255.0
next
end
config redistribute \"static\"
set status enable
end
end
";
#[test]
fn ospf_zone_stub_passive_et_statiques() {
    let r = vers_sns(OSPF);
    contient(bird(&r), &["if net ~ [ 0.0.0.0/0, 10.99.0.0/16 ] then reject;", "filter ospf_out {
    if net ~ [ 10.99.0.0/16 ] then {
        ospf_metric2 = 10;
        accept;
    }
    reject;
}
protocol ospf v2 ospf_1 {
    graceful restart off;
    ecmp no;
    ipv4 {
        preference 145;
        import all;
        export filter ospf_out;
    };
    area 0.0.0.0 {
        interface 10.30.0.0/24 {
            type broadcast;
            cost 5;
            priority 10;
            hello 10;
            dead 40;
            retransmit 5;
            transmit delay 1;
        };
        interface 10.32.0.0/24 {
            stub yes;
            cost 1;
        };
    };
    area 0.0.0.1 {
        stub yes;
        summary yes;
        default cost 10;
        interface 10.31.0.0/24 {
            type broadcast;
            cost 1;"]);
    let g = fichier(&r, "bird-regles");
    contient(g, &["srctarget=Network_dmz srcif=dmz dsttarget=Firewall_dmz,OSPF_GROUPES", "Firewall_lan2", "ip=224.0.0.5"]);
    absent(g, &["lan3", "state=off"]);
    signale(&r, "info", &["OSPF", "route par défaut"]);
    signale(&r, "verify", &["Coût 1"]);
}
#[track_caller]
fn ospf_eteint(r: &Resultat, raison: &str) {
    let b = bird(r).split("protocol ospf ").nth(1).expect("OSPF absent");
    contient(b, &["disabled yes;", "import none;", "export none;"]);
    absent(b, &["import all;", "export filter"]);
    absent(fichier(r, "bird-regles"), &["ospf"]);
    signale(r, "manual", &["OSPF", raison]);
}
#[test]
fn ospf_bloque_reste_eteint() {
    ospf_eteint(&vers_sns(&OSPF.replace("set speed 1000full\n", "")), "débit inconnu");
    ospf_eteint(&vers_sns(&OSPF.replace("set router-id 10.30.0.1\n", "")), "router-id");
    ospf_eteint(&vers_sns(&OSPF.replace("set passive-interface", "set distribute-list-in \"X\"\nset passive-interface")), "distribute-list-in");
    ospf_eteint(&vers_sns(&OSPF.replace("set type stub", "set type stub\nconfig virtual-link\nedit \"v\"\nset peer 10.0.0.1\nnext\nend")), "virtual-link");
    let r = vers_sns(&OSPF.replace("set cost 5", "set cost 5\nset authentication md5\nconfig md5-keys\nedit 1\nset key-string ENC c2VjcmV0T3NwZg==\nnext\nend"));
    ospf_eteint(&r, "authentification");
    absent(&format!("{}{}", r.rapport(), r.json().ecrire()), &["c2VjcmV0"]);
}
#[test]
fn ospf_totalement_stub_et_metriques() {
    let r = vers_sns(&OSPF.replace("set type stub", "set type stub\nset stub-type no-summary").replace("set status enable", "set status enable\nset metric 50\nset metric-type 1\nset tag 7").replace("set router-id", "set default-information-originate enable\nset router-id"));
    contient(bird(&r), &["summary no;", "ospf_metric1 = 50;\n        ospf_tag = 7;", "if net = 0.0.0.0/0 then {\n        ospf_metric2 = 10;"]);
}

/* ---------- Stormshield vers FortiGate ---------- */

const SOCLE: &str = "protocol device { scan time 10; }
protocol direct { ipv4; }
filter vers_noyau {
    if net = 0.0.0.0/0 then reject;
    if source ~ [ RTS_BGP, RTS_OSPF, RTS_OSPF_IA, RTS_OSPF_EXT1, RTS_OSPF_EXT2 ] then accept;
    reject;
}
protocol kernel { learn; persist; scan time 20; ipv4 { import all; export filter vers_noyau; preference 254; }; }
";
const RES_SNS: &str = "[ethernet0]
Name=out
State=1
Address=203.0.113.2
Mask=255.255.255.0
[ethernet1]
Name=in
State=1
Protected=1
Address=10.20.0.1
Mask=255.255.0.0
[ethernet2]
Name=dmz1
State=1
Protected=1
Address=10.40.0.1
Mask=255.255.255.0
[loopback1]
Name=lo_bgp
State=1
Address=192.0.2.10
Mask=255.255.255.255
[ipsec1]
Name=vti
State=1
Protected=1
Address=172.16.0.1
Mask=255.255.255.252
CONFIG OBJECT HOST NEW name=gw ip=203.0.113.1 resolve=static
CONFIG NETWORK DEFAULTROUTE SET type=ipv4 name=gw
";
fn vers_fgt(bird: &str) -> Resultat {
    avec(&format!("{RES_SNS}{bird}"), false, &[("out", "wan1"), ("in", "port2"), ("dmz1", "port3"), ("lo_bgp", "loop0"), ("vti", "VPN-A")], "")
}
fn fgt(r: &Resultat) -> &str {
    fichier(r, "routage")
}
/// Voisin externe, avec ses filtres et des réglages en plus.
fn amont(filtres: &str, plus: &str) -> String {
    format!("router id 192.0.2.10;\n{SOCLE}protocol bgp amont {{\n    local as 65010;\n    neighbor 203.0.113.9 as 65030;\n    source address 192.0.2.10;\n    multihop 5;\n    hold time 90;\n    keepalive time 30;\n{plus}    ipv4 {{\n{filtres}\n    }};\n}}\n")
}
const BONS: &str = "import where net ~ [ 198.51.100.0/24+ ]; export where source = RTS_DEVICE;";
#[track_caller]
fn eteint_fgt(r: &Resultat, raison: &str) {
    let b = fgt(r).split("config neighbor").nth(1).expect("voisin absent");
    contient(b, &["set shutdown enable", "set prefix-list-in \"REFUS_TOUT\"", "set prefix-list-out \"REFUS_TOUT\""]);
    contient(fgt(r), &["edit \"REFUS_TOUT\"\n        config rule\n            edit 1\n                set action deny\n                set prefix any"]);
    signale(r, "manual", &["Voisin BGP", raison]);
}

#[test]
fn bird_ebgp_multihop() {
    let c = amont(BONS, "").replace("protocol direct { ipv4; }", "protocol direct { ipv4; interface \"in\"; }");
    let r = vers_fgt(&c);
    contient(fgt(&r), &["config router prefix-list
    edit \"BIRD_amont_IN\"
        config rule
            edit 1
                set prefix 198.51.100.0 255.255.255.0
                set ge 24
                set le 32
            next
        end
    next
    edit \"BIRD_amont_OUT\"
        config rule
            edit 1
                set prefix 10.20.0.0 255.255.0.0
                unset ge
                unset le
            next
        end
    next
end
config router bgp
    set as 65010
    set router-id 192.0.2.10
    set distance-external 155
    set distance-internal 155
    config neighbor
        edit \"203.0.113.9\"
            set description \"amont\"
            set remote-as 65030
            set ebgp-enforce-multihop enable
            set ebgp-multihop-ttl 5
            set update-source \"loop0\"
            set keep-alive-timer 30
            set holdtime-timer 90
            set prefix-list-in \"BIRD_amont_IN\"
            set prefix-list-out \"BIRD_amont_OUT\"
        next
    end
    config network
        edit 1
            set prefix 10.20.0.0 255.255.0.0
        next
    end
end
"]);
    assert!(!r.ir.issues.iter().any(|p| p.lieu == "Fichier"), "le fichier BIRD ne compte pas comme des lignes inconnues : {:?}", r.ir.issues);
    signale(&r, "verify", &["enforce-first-as"]);
    signale(&r, "verify", &["local-in-policy"]);
}
#[test]
fn bird_nom_systeme_inconnu_montre_dans_le_tableau() {
    let c = amont(BONS, "").replace("protocol direct { ipv4; }", "protocol direct { ipv4; interface \"em3\"; }");
    let r = vers_fgt(&c);
    signale(&r, "manual", &["em3", "tableau des interfaces"]);
    assert!(r.ifaces.iter().any(|i| i.0.src == "em3"));
    absent(fgt(&r), &["config network"]);
    // Rien d'autre à annoncer : surtout pas « tout ».
    contient(fgt(&r), &["set prefix-list-out \"REFUS_TOUT\""]);
}
#[test]
fn bird_filtres_non_traduisibles() {
    let f = "function pas_prive() { if net ~ [ 10.0.0.0/8+ ] then return false; return true; }\n";
    eteint_fgt(&vers_fgt(&format!("{f}{}", amont("import where pas_prive(); export where source = RTS_BGP;", ""))), "pas_prive");
    for (x, raison) in [
        ("import all; export all;", "toute la table"), ("export where source = RTS_BGP;", "entrée"), ("import all;", "sortie"), ("import all; export where source = RTS_INHERIT;", "statiques"),
        ("import all; export where source = RTS_OSPF;", "OSPF"), ("import all; export where net = 0.0.0.0/0;", "route par défaut"), ("import all; export where net ~ [ 0.0.0.0/0+ ];", "route par défaut"),
        ("import where net ~ [ 10.0.0.0/8- ]; export none;", "motif"), ("import where net = 10.0.0.0/8 && bgp_path.len < 3; export none;", "&&"), ("import filter absent; export none;", "absent"),
        ("import all; export filter { if net = 0.0.0.0/0 then reject; accept; };", "toute la table"), ("import all; export none; table autre;", "table autre"), ("import filter { if net = 10.0.0.0/8 then bgp_med = 5; accept; }; export none;", "if"),
    ] {
        eteint_fgt(&vers_fgt(&amont(x, "")), raison);
    }
    eteint_fgt(&vers_fgt(&amont(BONS, "    ttl security yes;\n")), "ttl security");
    eteint_fgt(&vers_fgt(&format!("include \"autre.conf\";\n{}", amont(BONS, ""))), "include");
}
#[test]
fn bird_secret_jamais_recopie() {
    let r = vers_fgt(&amont(BONS, "    password \"cle-fictive-42\";\n"));
    contient(fgt(&r), &["# Authentification presente", "set shutdown enable", "BIRD_amont_OUT"]);
    signale(&r, "manual", &["authentification"]);
    // Une chaîne mal fermée ne doit pas non plus faire apparaître le secret.
    let casse = vers_fgt(&amont(BONS, "    password \"cle-fictive-42;\n"));
    signale(&casse, "manual", &["illisible"]);
    for r in [&r, &casse] {
        absent(&format!("{}{}", r.rapport(), r.json().ecrire()), &["fictive", "set password"]);
    }
}
#[test]
fn bird_noyau_restrictif_ou_absent() {
    let sans = amont(BONS, "").replace("export filter vers_noyau;", "export none;");
    eteint_fgt(&vers_fgt(&sans), "kernel");
    let restreint = amont(BONS, "").replace("if net = 0.0.0.0/0 then reject;", "if net = 198.51.100.0/24 then reject;");
    eteint_fgt(&vers_fgt(&restreint), "198.51.100.0/24");
}
#[test]
fn bird_v1_sans_filtre_ecrit() {
    let v1 = "router id 192.0.2.10;\nprotocol direct { }\nprotocol kernel { learn; export all; import all; }\nprotocol bgp amont { local as 65010; neighbor 203.0.113.9 as 65030; }\n";
    let r = vers_fgt(v1);
    absent(fgt(&r), &["shutdown", "prefix-list-in"]);
    contient(fgt(&r), &["set prefix-list-out \"REFUS_TOUT\"", "set holdtime-timer 240", "set keep-alive-timer 80"]);
}
#[test]
fn bird_annonces_propres_a_chaque_voisin() {
    let deux = format!("{}protocol bgp autre {{ local as 65010; neighbor 203.0.113.8 as 65040; ipv4 {{ import all; export where source = RTS_BGP; }}; }}\n", amont("import all; export where net = 10.20.0.0/16 || source = RTS_BGP;", ""));
    let r = vers_fgt(&deux);
    contient(fgt(&r), &["edit \"BIRD_autre_OUT\"\n        config rule\n            edit 1\n                set action deny\n                set prefix 10.20.0.0 255.255.0.0\n                unset ge\n                unset le\n            next\n            edit 2\n                set prefix any"]);
    absent(fgt(&r), &["BIRD_amont_OUT"]);
}
#[test]
fn bird_attributs_en_route_map() {
    let r = vers_fgt(&amont("import filter { if net ~ [ 198.51.100.0/24 ] then { bgp_local_pref = 200; accept; } reject; };
        export filter { if source = RTS_DEVICE then { bgp_path.prepend(65011); bgp_path.prepend(65010); bgp_community.add((65010,100)); accept; } reject; };", ""));
    contient(fgt(&r), &["set route-map-in \"BIRD_amont_IN\"", "set set-local-preference 200", "set set-aspath \"65010 65011\"", "set set-community \"65010:100\"\n                set set-community-additive enable"]);
    absent(fgt(&r), &["shutdown"]);
}
#[test]
fn bird_ibgp_dans_un_tunnel() {
    let c = format!("router id 192.0.2.1;\n{SOCLE}
filter f_import {{ if source = RTS_BGP then accept; else reject; }}
filter f_export {{ if (net = 10.20.0.0/16) || (source = RTS_BGP) then accept; else reject; }}
protocol bgp site_a {{
    local as 65000;
    neighbor 172.16.0.2 as 65000;
    source address 172.16.0.1;
    multihop;
    rr client;
    hold time 30;
    ipv4 {{ next hop self; import filter f_import; export filter f_export; }};
}}
");
    let r = vers_fgt(&c);
    contient(fgt(&r), &["set update-source \"VPN-A\"", "set keep-alive-timer 10", "set next-hop-self enable\n            set next-hop-self-rr enable\n            set route-reflector-client enable", "set prefix 10.20.0.0 255.255.0.0"]);
    absent(fgt(&r), &["shutdown", "multihop"]);
    // Le noyau refusait la route par défaut apprise : FortiGate la refuse à l'entrée.
    contient(fgt(&r), &["edit \"BIRD_site_a_IN\"\n        config rule\n            edit 1\n                set action deny\n                set prefix 0.0.0.0 0.0.0.0\n                unset ge\n                unset le\n            next\n            edit 2\n                set prefix any"]);
    signale(&r, "manual", &["tunnel", "blackhole"]);
    let r = vers_fgt(&c.replace("import filter f_import", "import where net ~ [ 192.168.1.0/24 ]"));
    contient(fgt(&r), &["set dst 192.168.1.0 255.255.255.0\n        set blackhole enable\n        set distance 254"]);
}
const BIRD_OSPF: &str = "filter defaut_seul { if net = 0.0.0.0/0 then accept; else reject; }
protocol ospf MonOSPF {
    ipv4 { import all; export filter defaut_seul; };
    area 0.0.0.0 { interface \"dmz1\" { type broadcast; }; };
}
";
#[test]
fn bird_ospf_defauts_ecrits() {
    let c = format!("router id 10.40.0.1;\n{SOCLE}{BIRD_OSPF}");
    let r = vers_fgt(&c);
    contient(fgt(&r), &["set router-id 10.40.0.1\n    set distance 105", "set default-information-originate enable\n    set default-information-metric 10000\n    set default-information-metric-type 2", "set interface \"port3\"", "set cost 10", "set dead-interval 40", "set prefix 10.40.0.0 255.255.255.0\n            set area 0.0.0.0"]);
    absent(fgt(&r), &["redistribute"]);
    let r = vers_fgt(&c.replace("area 0.0.0.0 {", "area 0.0.0.1 { stub yes;"));
    contient(fgt(&r), &["set type stub\n            set stub-type no-summary\n            set default-cost 1000"]);
    for (de, vers, raison) in [("import all; export filter defaut_seul", "import all; export all", "toute la table"), ("import all; export", "import none; export", "entrée"), ("type broadcast;", "type broadcast; ttl security yes;", "ttl security")] {
        let r = vers_fgt(&c.replace(de, vers));
        absent(fgt(&r), &["config router ospf"]);
        signale(&r, "manual", &["OSPF", raison]);
    }
    let r = vers_fgt(&c.replace("type broadcast;", "type broadcast; authentication cryptographic; password \"cle-fictive-7\" { id 1; };"));
    contient(fgt(&r), &["set status disable"]);
    absent(&r.json().ecrire(), &["fictive"]);
}
#[test]
fn bird_ospf_redistribue_les_seuls_reseaux_acceptes() {
    let s = "CONFIG OBJECT NETWORK NEW name=n1 ip=10.98.0.0 mask=255.255.0.0\nCONFIG OBJECT NETWORK NEW name=n2 ip=10.99.0.0 mask=255.255.0.0\nCONFIG OBJECT HOST NEW name=g2 ip=10.20.0.254 resolve=static\nCONFIG NETWORK ROUTE ADD remote=n1 gateway=g2 interface=in state=1\nCONFIG NETWORK ROUTE ADD remote=n2 gateway=g2 interface=in state=1\n";
    let c = format!("{s}router id 10.40.0.1;\n{SOCLE}{}", BIRD_OSPF.replace("net = 0.0.0.0/0 then accept;", "net = 10.99.0.0/16 then { ospf_metric1 = 30; accept; }"));
    let r = vers_fgt(&c);
    contient(fgt(&r), &["config redistribute \"static\"\n        set status enable\n        set metric 30\n        set metric-type 1\n        set routemap \"BIRD_OSPF_STATIC_MAP\"", "set prefix 10.99.0.0 255.255.0.0"]);
    absent(fgt(&r), &["10.98.0.0", "default-information-originate", "redistribute \"connected\""]);
}
#[test]
fn bird_seul_reconnu_et_regles_gardees() {
    assert_eq!(sw1tch::detecter(&amont(BONS, "")), Some(false));
    // Un fichier BIRD mal fermé au milieu ne doit pas avaler la suite.
    let r = vers_fgt(&format!("{}\nCONFIG OBJECT HOST NEW name=apres ip=10.20.0.7 resolve=static\n", amont(BONS, "").replace("    };\n}\n", "")));
    assert!(r.ir.addr.has("apres"));
    signale(&r, "manual", &["Routage dynamique", "accolades"]);
}
#[test]
fn aller_retour_garde_les_memes_reseaux() {
    // Le fichier BIRD produit est relu par le lecteur strict : ses fonctions l'éteignent, il n'en déduit rien de plus.
    let a = vers_sns(&bgp("", "", ""));
    let r = vers_fgt(bird(&a));
    eteint_fgt(&r, "non compris");
    // OSPF ne passe par aucune fonction : il revient à l'identique.
    let a = vers_sns(OSPF);
    let retour = avec(&format!("[ethernet2]\nName=dmz\nState=1\nAddress=10.30.0.1\nMask=255.255.255.0\n[ethernet3]\nName=lan2\nState=1\nAddress=10.31.0.1\nMask=255.255.255.0\n[ethernet4]\nName=lan3\nState=1\nAddress=10.32.0.1\nMask=255.255.255.0\n{}\n{}", fichier(&a, "routes"), bird(&a)), false, &[("dmz", "port3"), ("lan2", "port4"), ("lan3", "port5")], "");
    contient(fgt(&retour), &["set router-id 10.30.0.1", "set distance 110", "set passive-interface \"port5\"", "set type stub\n            set stub-type summary\n            set default-cost 10", "set cost 5", "set priority 10", "config redistribute \"static\"\n        set status enable\n        set metric 10\n        set metric-type 2", "set prefix 10.99.0.0 255.255.0.0"]);
}

/* ---------- défauts relevés à la relecture ---------- */

/// Tunnel 0.0.0.0/0 sans route ni garde, avec une règle « any » en NAT et une vers Internet.
fn tunnel_ouvert(routage: &str) -> String {
    let (tete, vpn) = (IFS.trim_end_matches("end\n"), tunnel_bgp("0.0.0.0 0.0.0.0"));
    let vpn = &vpn[IFS.len()..vpn.find("config router static").unwrap()];
    let regle = |n: usize, vers: &str, dst: &str| format!("edit {n}\nset srcintf \"internal\"\nset dstintf \"{vers}\"\nset srcaddr \"all\"\nset dstaddr \"{dst}\"\nset action accept\nset schedule \"always\"\nset service \"ALL\"\nset nat enable\nnext\n");
    format!("{tete}edit \"t\"\nset type tunnel\nset ip 172.16.0.1 255.255.255.255\nset remote-ip 172.16.0.2 255.255.255.252\nset interface \"wan1\"\nnext\nend\n{DEFAUT}{vpn}config firewall address\nedit \"lan\"\nset subnet 10.10.0.0 255.255.0.0\nnext\nend\nconfig firewall policy\n{}{}{}end\n{routage}",
        regle(1, "any", "all"), regle(2, "wan1", "all"), regle(3, "any", "lan"))
}
const OSPF_TUNNEL: &str = "config router ospf\nset router-id 192.0.2.1\nconfig network\nedit 1\nset prefix 172.16.0.0 255.255.255.252\nnext\nend\nend\n";
fn bgp_tunnel(voisin: &str) -> String {
    format!("{LISTES}config router bgp\nset as 65010\nset router-id 192.0.2.1\nconfig neighbor\nedit \"172.16.0.2\"\nset remote-as 65020\n{}next\nend\nend\n", sets(voisin))
}
fn effet<'a>(r: &'a Resultat, de: &str) -> &'a str {
    r.trace.iter().find(|t| t.de == de && t.off).map_or("", |t| t.effet)
}
#[track_caller]
fn risque(r: &Resultat, l: &[&str]) {
    assert!(r.risques().any(|p| p.sev == "manual" && l.iter().all(|x| p.msg.contains(x) || p.lieu.contains(x))), "{l:?} absent de {:#?}", r.ir.issues);
}
#[test]
fn tunnel_aux_reseaux_inconnus_ne_sort_pas_en_clair() {
    for routage in [bgp_tunnel(""), OSPF_TUNNEL.to_string()] {
        let r = vers_sns(&tunnel_ouvert(&routage));
        risque(&r, &["réseaux inconnus", "« t »", "en clair", "Internet", ": 2."]);
        assert_eq!((effet(&r, "1"), effet(&r, "VPN t")), ("Flux coupé", "Trafic en clair possible"));
        let regles: Vec<&str> = fichier(&r, "conf").lines().filter(|l| l.contains("FGT politique 1")).collect();
        assert!(regles.len() == 1 && regles[0].contains("dsttarget=A_COMPLETER"), "{regles:#?}");
        // Vers un réseau connu, rien ne peut partir en clair.
        assert_eq!(effet(&r, "3"), "");
        assert_eq!(r.elargis(), 0);
    }
}
#[test]
fn tunnel_aux_reseaux_nommes_reste_bloque_sans_fermer_les_regles() {
    let r = vers_sns(&tunnel_ouvert(&bgp_tunnel("prefix-list-in \"PL-IN\"")));
    contient(fichier(&r, "conf"), &["action=block", "TUN_198_51_100_0_24"]);
    assert_eq!((r.risques().count(), effet(&r, "1")), (0, ""), "{:#?}", r.ir.issues);
    // Une route vers le voisin lui-même ne dit pas ce qu'il annonce.
    let r = vers_sns(&tunnel_ouvert(&format!("{}{}", bgp_tunnel("prefix-list-in \"PL-IN\""), statique(7, "dst 172.16.0.2 255.255.255.255;device \"t\""))));
    contient(fichier(&r, "conf"), &["TUN_198_51_100_0_24"]);
}
#[test]
fn bird_ospf_dans_un_tunnel_signale() {
    let c = format!("router id 10.40.0.1;\n{SOCLE}{}", BIRD_OSPF.replace("interface \"dmz1\"", "interface \"vti\" { type ptp; }; interface \"dmz1\""));
    risque(&vers_fgt(&c), &["OSPF, tunnel vti", "blackhole", "en clair"]);
    assert_eq!(vers_fgt(&format!("router id 10.40.0.1;\n{SOCLE}{BIRD_OSPF}")).risques().count(), 0);
}
#[test]
fn trou_noir_de_secours_ne_coupe_pas_une_route_apprise() {
    let noir = |net: &str, d: i64| statique(5, &format!("dst {net} 255.255.255.0;blackhole enable;distance {d}"));
    let r = vers_sns(&format!("{}{}", bgp(FILTRES, "", ""), noir("198.51.100.0", 254)));
    absent(fichier(&r, "routes"), &["blackhole"]);
    risque(&r, &["198.51.100.0/24", "blackhole", "BGP"]);
    // Prioritaire, ou jamais apprise : c'est un vrai blocage, que BIRD ne doit pas remplacer.
    for c in [noir("198.51.100.0", 10), noir("203.0.113.0", 254)] {
        let r = vers_sns(&format!("{}{c}", bgp(FILTRES, "", "")));
        contient(fichier(&r, "routes"), &["gateway=blackhole"]);
        contient(bird(&r), &["if net ~ [ 0.0.0.0/0, "]);
        assert_eq!(r.risques().count(), 0);
    }
}
#[test]
fn bird_prefixe_seulement_appris_non_declare_local() {
    let v = |n: &str, ip: &str, asn: i64, f: &str| format!("protocol bgp {n} {{ local as 65010; neighbor {ip} as {asn}; ipv4 {{ {f} }}; }}\n");
    let c = format!("router id 10.40.0.1;\n{SOCLE}{}{}{}", v("a", "203.0.113.9", 65030, "import where net ~ [ 198.51.100.0/24 ]; export none;"), v("b", "203.0.113.8", 65040, "import none; export where net ~ [ 198.51.100.0/24 ];"), v("c", "10.20.0.9", 65010, "import where net ~ [ 10.0.0.0/8+ ]; export where source = RTS_BGP;"));
    let r = vers_fgt(&c);
    absent(fgt(&r), &["config network", "BIRD_c_OUT"]);
    contient(fgt(&r), &["edit \"BIRD_b_OUT\"\n        config rule\n            edit 1\n                set prefix 198.51.100.0 255.255.255.0"]);
    signale(&r, "verify", &["Voisin BGP 203.0.113.8", "198.51.100.0/24"]);
}
#[test]
fn vrf_jamais_melangee() {
    let vrf = "config system interface\nedit \"port3\"\nset vrf 10\nset ip 10.50.0.1 255.255.255.0\nset speed 1000full\nnext\nend\n";
    let c = bgp("", "", "").replace("edit \"192.0.2.2\"", "edit \"10.50.0.2\"").replace("next\nend\nend\n", "next\nedit 2\nset prefix 10.50.0.0 255.255.255.0\nnext\nend\nend\n");
    let r = vers_sns(&format!("{vrf}{c}"));
    eteint(&r, "VRF 10");
    risque(&r, &["VRF 10", "port3"]);
    signale(&r, "manual", &["10.50.0.0/24", "VRF"]);
    let r = vers_sns(&format!("{vrf}{IFS}{DEFAUT}{}", OSPF_SEUL.replace("10.10.0.0 255.255.0.0", "0.0.0.0 0.0.0.0").replace("end\nend\n", "end\nconfig redistribute \"connected\"\nset status enable\nend\nend\n")));
    absent(bird(&r), &["10.50.0"]);
    signale(&r, "manual", &["OSPF, interface port3", "VRF 10"]);
}
#[test]
fn origine_posee_avant_d_etre_testee() {
    let map = |x: &str| format!("config router route-map\nedit \"RO\"\nconfig rule\nedit 1\nset action deny\nset match-origin {x}\nnext\nedit 2\nset action permit\nnext\nend\nnext\nend\n");
    let red = "config redistribute \"connected\"\nset status enable\nend\n";
    let r = vers_sns(&format!("{}{}", map("incomplete"), bgp("route-map-out \"RO\"", "", red)));
    contient(bird(&r), &["then reject;
    if source != RTS_BGP then {
        if net ~ [ 10.10.0.0/16 ] then {
            bgp_origin = ORIGIN_IGP;
        }
        else if source = RTS_DEVICE && net ~ [ 192.0.2.0/30, 10.10.0.0/16 ] then {
            bgp_origin = ORIGIN_INCOMPLETE;
        }
    }
    if bgp_origin = ORIGIN_INCOMPLETE then reject;
    accept;"]);
    // Dans une redistribution, la route n'a encore aucun attribut BGP.
    let r = vers_sns(&format!("{}{}", map("incomplete"), bgp("", "", &red.replace("enable\n", "enable\nset route-map \"RO\"\n"))));
    signale(&r, "manual", &["redistribution", "attribut BGP"]);
    absent(bird(&r), &["RTS_DEVICE &&"]);
}
#[test]
fn metrique_de_redistribution_en_bgp() {
    let r = vers_sns(&bgp("", "", "config redistribute \"connected\"\nset status enable\nset metric 77\nend\n"));
    contient(bird(&r), &["bgp_origin = ORIGIN_INCOMPLETE;\n            bgp_med = 77;"]);
}
#[test]
fn route_par_defaut_ne_change_pas_de_protocole() {
    let ospf = |s: &str| OSPF_SEUL.replace("end\nend\n", &format!("end\n{s}end\n"));
    let r = vers_sns(&format!("{}{}", bgp("", "", ""), ospf("config redistribute \"bgp\"\nset status enable\nend\n")));
    contient(bird(&r), &["if net != 0.0.0.0/0 && source = RTS_BGP then {"]);
    signale(&r, "manual", &["OSPF", "0.0.0.0/0", "BGP"]);
    let r = vers_sns(&format!("{}{}", bgp("", "", "config redistribute \"ospf\"\nset status enable\nend\n"), ospf("")));
    contient(bird(&r), &["(net != 0.0.0.0/0 && source ~ [ RTS_OSPF,"]);
    signale(&r, "manual", &["BGP", "route par défaut apprise en OSPF"]);
}
#[test]
fn bird_defaut_refusee_par_le_noyau() {
    let r = vers_fgt(&amont("import all; export none;", ""));
    contient(fgt(&r), &["set prefix-list-in \"BIRD_amont_IN\"", "set action deny\n                set prefix 0.0.0.0 0.0.0.0"]);
    signale(&r, "verify", &["BGP", "kernel", "0.0.0.0/0"]);
    let r = vers_fgt(&format!("router id 10.40.0.1;\n{SOCLE}{BIRD_OSPF}"));
    signale(&r, "manual", &["OSPF", "kernel", "0.0.0.0/0"]);
}
#[test]
fn secours_gardee_si_le_protocole_sort_eteint() {
    let s = statique(5, "dst 198.51.100.0 255.255.255.0;gateway 10.10.0.254;device \"internal\";distance 210");
    for c in [bgp(&format!("password ENC AAAA;{FILTRES}"), "", ""), bgp(&format!("remove-private-as enable;{FILTRES}"), "", "")] {
        let r = vers_sns(&format!("{c}{s}"));
        contient(fichier(&r, "routes"), &["RT_198_51_100_0_24"]);
        signale(&r, "manual", &["198.51.100.0/24", "BGP sort éteint", "vers_noyau"]);
    }
    let r = vers_sns(&bgp("password ENC AAAA", "", "").replace("set gateway 192.0.2.2", "set distance 210\nset gateway 192.0.2.2"));
    contient(fichier(&r, "routes"), &["DEFAULTROUTE SET type=ipv4 name=GW_192_0_2_2"]);
    let r = vers_sns(&format!("{IFS}{s}{}", OSPF_SEUL.replace("set cost 5", "set cost 5\nset md5-keychain \"K\"")));
    contient(fichier(&r, "routes"), &["RT_198_51_100_0_24"]);
}
#[test]
fn bfd_en_ibgp_sur_le_port_multihop() {
    let r = vers_sns(&bgp("bfd enable", "", "").replace("192.0.2.2\"\nset remote-as 65020", "10.10.0.9\"\nset remote-as 65010"));
    contient(fichier(&r, "bird-regles"), &["dstport=BFD_MULTI"]);
    absent(fichier(&r, "bird-regles"), &["dstport=BFD "]);
}
#[test]
fn prochain_saut_et_reflecteur() {
    let c = |x: &str| bgp("", "", "").replace("edit \"192.0.2.2\"\nset remote-as 65020\nnext\n", &format!("edit \"10.10.0.9\"\nset remote-as 65010\nset route-reflector-client enable\nnext\nedit \"10.10.0.8\"\nset remote-as 65010\nset next-hop-self enable\n{x}next\n"));
    contient(bird(&vers_sns(&c(""))), &["next hop self ebgp;"]);
    contient(bird(&vers_sns(&c("set next-hop-self-rr enable\n"))), &["next hop self;"]);
    let v = |x: &str| format!("router id 10.40.0.1;\n{SOCLE}protocol bgp a {{ local as 65010; neighbor 10.20.0.9 as 65010; rr client; ipv4 {{ next hop self{x}; import all; export where source = RTS_BGP; }}; }}\n");
    let r = vers_fgt(&v(" ebgp"));
    contient(fgt(&r), &["set next-hop-self enable"]);
    absent(fgt(&r), &["next-hop-self-rr"]);
    contient(fgt(&vers_fgt(&v(""))), &["set next-hop-self-rr enable"]);
}
#[test]
fn reseaux_non_annonces_nommes() {
    let red = "config redistribute \"static\"\nset status enable\nend\n";
    let tun = tunnel_bgp("10.77.0.0 255.255.0.0");
    let tun = &tun[IFS.len()..tun.find("config router static").unwrap()];
    let via = statique(6, "dst 10.77.0.0 255.255.0.0;device \"t\"");
    let r = vers_sns(&format!("{}{tun}{via}{}", bgp("", "", red), statique(7, "dst 203.0.113.0 255.255.255.0;blackhole enable")));
    signale(&r, "manual", &["BGP, redistribution", "10.77.0.0/16 (joint par un tunnel", "203.0.113.0/24 (route « blackhole »)"]);
    assert!(!r.ir.issues.iter().any(|p| p.msg.contains("aucun réseau connu")));
    let r = vers_sns(&format!("{}{tun}{via}", bgp("", "", "").replace("set prefix 10.10.0.0 255.255.0.0\nnext\nend\nend\n", "set prefix 10.77.0.0 255.255.0.0\nnext\nend\nend\n")));
    signale(&r, "manual", &["BGP, réseau 10.77.0.0/16", "tunnel"]);
}
#[test]
fn bird_interface_dans_deux_zones_refusee() {
    let c = format!("router id 10.40.0.1;\n{SOCLE}{}", BIRD_OSPF.replace("type broadcast; }; };", "type broadcast; }; }; area 1 { interface \"dmz1\" { cost 20; }; };"));
    let r = vers_fgt(&c);
    absent(fgt(&r), &["config router ospf"]);
    signale(&r, "manual", &["OSPF", "dmz1", "deux zones"]);
}
#[test]
fn bird_formes_de_neighbor() {
    let c = |l: &str, n: &str| format!("router id 10.40.0.1;\n{SOCLE}protocol bgp a {{ local {l}; neighbor {n}; ipv4 {{ import where net ~ [ 198.51.100.0/24 ]; export none; }}; }}\n");
    let r = vers_fgt(&c("203.0.113.2 port 179 as 65010", "203.0.113.9 port 179 as 65030"));
    contient(fgt(&r), &["edit \"203.0.113.9\"", "set remote-as 65030", "set update-source \"wan1\""]);
    absent(fgt(&r), &["shutdown"]);
    contient(fgt(&vers_fgt(&c("as 65010", "10.20.0.9 internal"))), &["set remote-as 65010"]);
    eteint_fgt(&vers_fgt(&c("as 65010", "203.0.113.9 port 1179 as 65030")), "port BGP");
    for n in ["203.0.113.9 external", "range 203.0.113.0/24 as 65030"] {
        let r = vers_fgt(&c("as 65010", n));
        absent(fgt(&r), &["0.0.0.0\"", "remote-as 0"]);
        signale(&r, "manual", &["Voisin BGP a", "Non écrit", "neighbor"]);
    }
}
#[test]
fn bird_ospf_sans_cle_ne_demarre_pas() {
    let c = format!("router id 10.40.0.1;\n{SOCLE}{}", BIRD_OSPF.replace("type broadcast;", "authentication cryptographic; password \"cle-fictive-8\";"));
    let r = vers_fgt(&c);
    absent(fgt(&r), &["set prefix 10.40.0.0", "fictive"]);
    contient(fgt(&r), &["#   10.40.0.0/24 area 0.0.0.0", "set status disable"]);
}
#[test]
fn bird_imbrication_limitee() {
    let p = |n: usize| format!("import where {}net = 10.0.0.0/8{}; export none;", "(".repeat(n), ")".repeat(n));
    let b = |n: usize| format!("import filter {}accept;{}; export none;", "{ ".repeat(n), " }".repeat(n));
    for x in [p(150), b(150)] {
        signale(&vers_fgt(&amont(&x, "")), "manual", &["illisible", "imbriquées"]);
    }
    contient(fgt(&vers_fgt(&amont(&p(20), ""))), &["set prefix 10.0.0.0 255.0.0.0"]);
    let si = format!("import filter {{ {}reject; }}; export none;", "if net = 10.0.0.0/8 then accept; else ".repeat(150));
    eteint_fgt(&vers_fgt(&amont(&si, "")), "imbriquées");
}

#[test]
fn bird_valeurs_hors_des_bornes_de_fortigate() {
    let r = vers_fgt(&amont("import all; export none;", "hold time 2; allow local as 12;"));
    contient(fgt(&r), &["set holdtime-timer 3\n", "set keep-alive-timer 1\n", "set allowas-in 10\n"]);
    signale(&r, "verify", &["hold time 2", "3 secondes"]);
    signale(&r, "verify", &["allow local as 12", "10"]);
    let r = vers_fgt(&amont("import all; export none;", "hold time 0; allow local as 0;"));
    contient(fgt(&r), &["set holdtime-timer 0\n"]);
    absent(fgt(&r), &["allowas-in"]);
    signale(&r, "verify", &["hold time 0"]);
}

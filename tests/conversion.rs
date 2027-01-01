//! Les règles à ne pas casser : surtout, ne jamais élargir un accès en silence.

use sw1tch::modele::{point, Trace};
use sw1tch::verif::{verifier, Ecart, Verif};
use sw1tch::{convertir, exemples, lit_fgt, LigneIface, Options, Resultat};

const H: &str = "#type_slot,state,action,srctarget,srcif,dsttarget,dstif,dstport,dstportop,natsrctarget,natdsttarget\n";
const NH: &str = "#type_slot,state,action,srctarget,srcif,dsttarget,dstif,dstport,dstportop,natsrctarget,natdsttarget,natdstport\n";
const NO: &str = "host,pub,203.0.113.4,,static,,\"\"\nhost,srv,172.16.10.10,,static,,\"\"\nhost,p,198.51.100.9,,static,,\"\"\nhost,p2,198.51.100.10,,static,,\"\"\ngroup,g,\"p,p2\",\"\"\ngroup,g2,\"p2,pub\",\"\"\nservice,rg,tcp,8000,8010,\"\"\nservice,rg2,tcp,9000,9010,\"\"\nservice,one,tcp,80,,\"\"\n";

fn fp(corps: &str) -> String {
    format!("config firewall policy\n edit 1\n set srcintf \"any\"\n set dstintf \"any\"\n set srcaddr \"all\"\n set dstaddr \"all\"\n set schedule \"always\"\n set service \"ALL\"\n set action accept\n{corps}\n next\nend\n")
}
fn avec(t: &str, fgt: bool, ifaces: Vec<LigneIface>) -> Resultat {
    convertir(t, fgt, &Options { ifaces, ..Default::default() })
}
fn sns(t: &str) -> Resultat {
    avec(t, false, vec![])
}
fn fgt(t: &str) -> Resultat {
    avec(t, true, vec![])
}
fn ex_sns() -> Resultat {
    avec(exemples::STORMSHIELD, false, exemples::ifaces(false))
}
fn ex_fgt() -> Resultat {
    avec(exemples::FORTIGATE, true, exemples::ifaces(true))
}
fn nat(regles: &str) -> Resultat {
    avec(&format!("{NO}{NH}{regles}"), false, exemples::ifaces(false))
}
fn conf(r: &Resultat) -> &str {
    &r.fichiers[0].texte
}
fn politique<'a>(r: &'a Resultat, nom: &str) -> &'a str {
    conf(r).split("    edit ").find(|b| b.contains(&format!("set name \"{nom}"))).expect("politique absente")
}
#[track_caller]
fn contient(s: &str, l: &[&str]) {
    for x in l {
        assert!(s.contains(x), "« {x} » absent de :\n{s}");
    }
}
/// Vrai si une ligne contient tous ces morceaux, dans cet ordre.
fn ligne(s: &str, l: &[&str]) -> bool {
    s.lines().any(|x| l.iter().try_fold(x, |reste, m| reste.split_once(m).map(|p| p.1)).is_some())
}
fn verif(r: &Resultat) -> &Verif {
    r.verif.as_ref().expect("pas de contre-vérification")
}
fn elargis(v: &Verif) -> Vec<&Ecart> {
    v.diffs.iter().filter(|d| d.elargi).collect()
}
/// La règle reste active, l'élargissement est écrit dans le rapport et ne compte pas comme une surprise.
#[track_caller]
fn active_elargie(r: &Resultat, attendu: &[&str]) {
    contient(conf(r), attendu);
    assert!(!conf(r).contains("status disable") && !conf(r).contains("state=off"), "{}", conf(r));
    assert!(r.trace[0].a_regler() && r.trace[0].effet == "Accès élargi" && r.ouvertes() == 1, "{:?}", r.trace[0]);
    contient(&r.rapport(), &["À régler avant la mise en production", "Accès élargi", "ACCÈS ÉLARGI"]);
    assert_eq!(r.elargis(), 0);
}
#[track_caller]
fn fidele(r: &Resultat) {
    let v = verif(r);
    assert!(v.n > 0 && v.diffs.iter().all(|d| d.attendu), "{:#?}", v.diffs);
}
#[track_caller]
fn nat_fidele(r: &Resultat) {
    let v = verif(r);
    assert!(v.nat_n > 0 && v.nat_diffs.iter().all(|d| d.attendu), "{:#?}", v.nat_diffs);
}
fn trace<'a>(r: &'a Resultat, id: &str) -> &'a Trace {
    r.trace.iter().find(|t| t.de == id).unwrap()
}
fn retour(r: &Resultat) -> Vec<LigneIface> {
    r.ifaces.iter().map(|(i, _)| LigneIface { src: i.dst.clone(), dst: i.src.clone(), ip: i.ip.clone(), wan: i.wan }).collect()
}
/// Abîme la conf produite : la contre-vérification doit le voir.
fn sabote(de_fgt: bool, ifaces: Option<Vec<LigneIface>>, f: impl Fn(&str) -> String) -> Verif {
    let t = if de_fgt { exemples::FORTIGATE } else { exemples::STORMSHIELD };
    let r = avec(t, de_fgt, ifaces.unwrap_or(exemples::ifaces(de_fgt)));
    let x = f(conf(&r));
    assert_ne!(x, conf(&r), "sabotage sans effet");
    verifier(&r.ir, &x, !de_fgt, &r.ifaces.iter().map(|i| i.0.clone()).collect::<Vec<_>>())
}

/* ---------- Stormshield vers FortiGate ---------- */

#[test]
fn sns_aucun_ecart() {
    let r = ex_sns();
    assert!(elargis(verif(&r)).is_empty());
    fidele(&r);
    nat_fidele(&r);
}
#[test]
fn sns_interfaces_deduites_du_routage() {
    contient(politique(&ex_sns(), "Admin DMZ"), &["srcintf \"internal\"", "dstintf \"dmz\""]);
}
#[test]
fn sns_internet_devient_all_cote_wan() {
    contient(politique(&ex_sns(), "Navigation web"), &["dstintf \"wan1\"", "dstaddr \"all\"", "nat enable"]);
}
#[test]
fn sns_vip_avec_port_traduit() {
    let r = ex_sns();
    contient(conf(&r), &["extip 203.0.113.2", "mappedip \"172.16.10.10\"", "extport 443", "mappedport 8443"]);
    contient(politique(&r, "Publication web"), &["service \"tcp_8443\"", "dstintf \"dmz\""]);
}
#[test]
fn sns_seule_une_regle_deja_coupee_reste_desactivee() {
    let r = ex_sns();
    // Critère utilisateur, trafic vers le pare-feu.
    for n in ["ERP stagiaire", "Admin pare-feu"] {
        assert!(!politique(&r, n).contains("status disable"));
    }
    contient(politique(&r, "TEST a supprimer"), &["status disable"]);
}
#[test]
fn sns_plage_et_fqdn() {
    contient(conf(&ex_sns()), &["start-ip 10.10.40.10", "end-ip 10.10.40.50", "fqdn \"update.example.com\""]);
}
#[test]
fn sns_route_par_defaut() {
    contient(&ex_sns().fichiers[1].texte, &["dst 0.0.0.0 0.0.0.0", "gateway 203.0.113.1", "device \"wan1\""]);
}
#[test]
fn sns_objet_inutilise_non_repris() {
    assert!(!conf(&ex_sns()).contains("vieux_nas"));
}
#[test]
fn sns_nat_vers_fqdn_a_verifier() {
    let r = ex_sns();
    contient(politique(&r, "Mises a jour"), &["nat enable"]);
    assert!(trace(&r, "8").flags.iter().any(|f| f.sev == "verify"));
}
#[test]
fn sns_regle_large_couvrant_une_vip_signalee() {
    assert!(trace(&ex_sns(), "12").flags.iter().any(|f| f.msg.contains("VIP")));
}
#[test]
fn sns_objet_absent_any_signale() {
    let r = sns(&format!("{H}filter,on,pass,inconnu,,any,,http\n"));
    active_elargie(&r, &["srcaddr \"all\""]);
    assert!(r.trace[0].flux.starts_with("inconnu →"), "{}", r.trace[0].flux);
}
#[test]
fn sns_service_absent_any_signale() {
    active_elargie(&sns(&format!("{H}filter,on,pass,any,,any,,svc_x\n")), &["service \"ALL\""]);
}
#[test]
fn sns_internet_sans_wan_reste_active_et_signalee() {
    let r = sns(&format!("{H}filter,on,pass,any,,internet,,http\nfilter,on,block,any,,internet,,http\n"));
    let (a, b) = conf(&r).split_once("edit 2").unwrap();
    contient(a, &["dstintf \"any\"", "dstaddr \"all\""]);
    assert!(!a.contains("status disable") && !b.contains("status disable") && b.contains("dstaddr \"A_COMPLETER\""));
    assert!(r.trace[0].flags.iter().any(|f| f.sev == "manual" && f.msg.contains("ÉLARGI")));
    assert!(r.ouvertes() == 1 && r.trace[1].a_regler());
    contient(&r.rapport(), &["À régler avant la mise en production", "Blocage absent"]);
}
#[test]
fn sns_operateurs_de_port() {
    let r = sns(&format!("{H}filter,on,pass,any,,any,,http,ne\nfilter,on,pass,any,,any,,http,gt\n"));
    contient(conf(&r), &["tcp-portrange 1-79", "tcp-portrange 81-65535"]);
}
#[test]
fn sns_negation() {
    let r = sns(&format!("host,a,10.0.0.1,,static,,\"\"\n{H}filter,on,pass,!a,,any,,http\n"));
    contient(conf(&r), &["srcaddr-negate enable"]);
}
#[test]
fn sns_exception_de_nat_placee_avant() {
    let r = sns(&format!("network,l,10.1.0.0,255.255.0.0,16,,,\"\"\nhost,p,192.0.2.50,,static,,\"\"\nhost,pub,198.51.100.9,,static,,\"\"\n{H}filter,on,pass,l,,p,,http\nfilter,on,pass,l,,any,,http\nnat,on,nat,l,,p,,any,,original,original\nnat,on,nat,l,,any,,any,,pub,original\n"));
    let p: Vec<&str> = conf(&r).split("config firewall policy").nth(1).unwrap().split("    next").collect();
    assert!(!p[0].contains("nat enable") && p[1].contains("poolname"));
}
#[test]
fn sns_ordre_des_csv_indifferent() {
    let s = exemples::STORMSHIELD.lines().filter(|l| !l.starts_with("CONFIG")).collect::<Vec<_>>().join("\n");
    let k = s.find("#type_slot").unwrap();
    let a = avec(&s, false, exemples::ifaces(false));
    let b = avec(&format!("{}\n{}", &s[k..], &s[..k]), false, exemples::ifaces(false));
    assert_eq!(b.stats.rules, 13);
    assert_eq!(format!("{:?}", a.stats), format!("{:?}", b.stats));
    assert_eq!(conf(&a), conf(&b));
}
#[test]
fn sns_services_seuls() {
    assert_eq!(sns("service,x,tcp,8080,,\"\"\n").stats.svc, 1);
}
#[test]
fn sns_groupes_circulaires() {
    let r = sns(&format!("host,a,10.0.0.1,,static,,\"\"\nhost,b,10.0.0.2,,static,,\"\"\ngroup,g1,\"a,g2\",\"\"\ngroup,g2,\"b,g1\",\"\"\n{H}filter,on,pass,g1,,a,,http\nfilter,on,block,g2,,a,,http\n"));
    // g1 et g2 contiennent les deux machines : la seconde règle n'est jamais atteinte.
    assert!(r.audit.iter().any(|a| a.genre == "Masquée" && a.id == "2"), "{:?}", r.audit);
}

/* ---------- FortiGate vers Stormshield ---------- */

#[test]
fn fgt_aucun_ecart() {
    let r = ex_fgt();
    assert!(elargis(verif(&r)).is_empty());
    fidele(&r);
    nat_fidele(&r);
}
#[test]
fn fgt_service_multi_ports_en_groupe() {
    contient(conf(&ex_fgt()), &["SERVICEGROUP NEW name=ERP", "port=9000 toport=9010 proto=tcp", "port=9443", "port=9000 proto=udp"]);
}
#[test]
fn fgt_noms_nettoyes_et_prefixes() {
    let r = ex_fgt();
    contient(conf(&r), &["name=LAN_Users", "name=Reseaux_internes", "name=FGT_HTTP ", "name=FGT_HTTPS "]);
    assert!(!conf(&r).contains("name=LAN Users"));
}
#[test]
fn fgt_geolocalisation_any() {
    assert!(ligne(conf(&ex_fgt()), &["state=on action=pass", "srctarget=any ", "Prestataire"]));
}
#[test]
fn fgt_vip_filtre_sur_port_public() {
    let r = ex_fgt();
    assert!(ligne(&conf(&r).to_lowercase(), &["type=nat ", "dsttarget=pub_vip-web ", "dstport=fgt_https ", "natdsttarget=srv-web natdstport=tcp_8443"]));
}
#[test]
fn fgt_nat_source_pool_et_ping() {
    contient(conf(&ex_fgt()), &["natsrctarget=Firewall_out natsrcport=ephemeral_fw", "natsrctarget=pool-admin", "ipproto=icmp icmptype=8"]);
}
#[test]
fn fgt_tunnel_ipsec_signale() {
    assert!(ex_fgt().trace.iter().any(|t| t.de == "VPN agence-lyon" && !t.off));
}
#[test]
fn fgt_aucun_secret_en_sortie() {
    let r = ex_fgt();
    assert!(exemples::FORTIGATE.contains("ZmljdGlm"));
    assert!(!r.json().ecrire().contains("ZmljdGlm") && !r.fichiers.iter().any(|f| f.texte.contains("psksecret")));
}
#[test]
fn fgt_action_absente_refus() {
    contient(conf(&fgt(&fp("").replace(" set action accept\n", ""))), &["action=block"]);
}
#[test]
fn fgt_criteres_non_repris_restent_actifs() {
    let port_source = format!("config firewall service custom\nedit S\nset tcp-portrange 80:1024-2000\nnext\nend\n{}", fp("").replace("\"ALL\"", "\"S\""));
    for t in [fp("set groups \"vpn\""), fp("").replace("\"always\"", "\"bureau\""), port_source] {
        active_elargie(&fgt(&t), &["state=on action=pass"]);
    }
}
/// Un port source imposé n'est pas repris : les ports de destination, connus, restent. Jamais « any », et toujours signalé.
#[test]
fn fgt_port_source_garde_la_destination() {
    let svc = "config firewall service custom\nedit S\nset udp-portrange 3478:50000-50019\nnext\nedit T\nset tcp-portrange 443\nnext\nedit X\nset protocol ICMP\nset icmptype x\nnext\nedit G_tout_port_source\nset tcp-portrange 22\nnext\nend\nconfig firewall service group\nedit G\nset member S T\nnext\nedit H\nset member S X\nnext\nend\n";
    let avec = |n: &str, plus: &str| fgt(&format!("{svc}{}", fp(plus).replace("\"ALL\"", n)));
    let r = avec("\"G\"", "");
    active_elargie(&r, &["state=on action=pass"]);
    assert!(!conf(&r).contains("dstport=any") && r.rapport().contains("Les ports de destination, eux, sont gardés"));
    let s = r.ir.svc.get("G_tout_port_source_2").unwrap();
    assert_eq!(s.atoms.as_ref().unwrap().iter().map(|a| (a.p, a.a, a.b)).collect::<Vec<_>>(), [(6, 443, 443), (17, 3478, 3478)]);
    assert_eq!(r.ir.rules[0].svc, ["G_tout_port_source_2"]);
    // Un autre service illisible dans le groupe : « any », comme avant.
    assert!(conf(&avec("\"H\"", "")).contains("dstport=any"));
    // Un blocage n'est jamais élargi.
    let b = avec("\"S\"", "").ir.rules.len();
    let r = fgt(&format!("{svc}{}", fp("").replace("\"ALL\"", "\"S\"").replace("set action accept", "set action deny")));
    assert!(b == 1 && !r.ir.svc.has("S_tout_port_source") && r.blocages_perdus() == 1);
    // Un groupe bloqué ne garde que ses services bien traduits.
    let r = fgt(&format!("{svc}{}", fp("").replace("\"ALL\"", "\"G\"").replace("set action accept", "set action deny")));
    assert!(r.ir.rules[0].svc == ["T"] && r.blocages_perdus() == 1, "{:?}", r.ir.rules[0].svc);
}
/// Deux types ICMP voisins restent deux types. Un port illisible n'est jamais passé sous silence.
#[test]
fn fgt_port_source_icmp_et_illisible() {
    let svc = |s: &str| format!("config firewall service custom\nedit S\nset udp-portrange 3478:50000-50019\nnext\nedit T8\nset protocol ICMP\nset icmptype 8\nnext\nedit T9\nset protocol ICMP\nset icmptype 9\nnext\nedit P\nset tcp-portrange {s}\nnext\nend\nconfig firewall service group\nedit G\nset member S T8 T9\nnext\nend\n");
    let r = fgt(&format!("{}{}", svc("443"), fp("").replace("\"ALL\"", "\"G\"")));
    let l = r.ir.svc.get("G_tout_port_source").unwrap().atoms.clone().unwrap();
    assert_eq!(l.iter().map(|a| (a.p, a.a, a.b)).collect::<Vec<_>>(), [(1, 8, 8), (1, 9, 9), (17, 3478, 3478)]);
    for p in ["443:1024-65535 8000-abc", "8000-abc 443:1000", "abc 443"] {
        let r = fgt(&format!("{}{}", svc(p), fp("").replace("\"ALL\"", "\"P\"")));
        active_elargie(&r, &["dstport=any"]);
        assert!(r.rapport().contains("port illisible"), "{p}");
    }
}
/// Internet Service : toujours ouvert et signalé, sans répéter que la destination et le service sont vides.
#[test]
fn fgt_internet_service_dit_une_fois() {
    let r = fgt(&fp("set internet-service enable\nset internet-service-name \"Google-Web\"").replace("set dstaddr \"all\"\n", "").replace("set service \"ALL\"\n", ""));
    active_elargie(&r, &["state=on action=pass", "dsttarget=any", "dstport=any"]);
    let l: Vec<&str> = r.trace[0].flags.iter().map(|f| f.msg.as_str()).collect();
    assert!(l.iter().any(|m| m.contains("Google-Web")) && l.iter().any(|m| m.starts_with("ACCÈS ÉLARGI : destination, service")), "{l:?}");
    assert!(!l.iter().any(|m| m.contains("vide")), "{l:?}");
}
/// Une sauvegarde faite depuis un VDOM ne contient que lui.
#[test]
fn fgt_sauvegarde_d_un_seul_vdom() {
    let dit = |t: &str| fgt(t).rapport().contains("Sauvegarde du seul VDOM « root »");
    assert!(dit(&format!("#config-version=FG200F-7.4.4-FW-build2662-240514:opmode=0:vdom=1:user=admin\n#global_vdom=0:vd_name=root/root\n{}", fp(""))));
    assert!(!dit(&format!("#config-version=FG60F-7.4.1-FW-build2462-230829:opmode=0:vdom=0:user=admin\n#global_vdom=1\n{}", fp(""))));
}
#[test]
fn fgt_service_illisible_any() {
    for d in ["set protocol ICMP\nset icmptype x", "set protocol IP\nset protocol-number x"] {
        let r = fgt(&format!("config firewall service custom\nedit S\n{d}\nnext\nend\n{}", fp("").replace("\"ALL\"", "\"S\"")));
        active_elargie(&r, &["state=on action=pass", "dstport=any "]);
    }
}
#[test]
fn fgt_vdom_choisi_seul_converti() {
    let v = format!("config vdom\nedit root\nnext\nedit A\nnext\nend\nconfig vdom\nedit root\n{}next\nedit A\n{}next\nend\n", fp("set name \"r\""), fp("set name \"x\""));
    assert_eq!(lit_fgt::vdoms(&v), ["root", "A"]);
    let r = convertir(&v, true, &Options { vdom: "A".into(), ..Default::default() });
    assert_eq!(r.stats.rules, 1);
    contient(conf(&r), &["rulename=\"x\""]);
}
#[test]
fn fgt_zone_developpee() {
    let r = fgt(&format!("config system zone\nedit Z\nset interface \"p1\" \"p2\"\nnext\nend\n{}", fp("").replace("srcintf \"any\"", "srcintf \"Z\"")));
    contient(conf(&r), &["srcif=p1", "srcif=p2"]);
}
#[test]
fn fgt_commentaire_sur_plusieurs_lignes() {
    contient(conf(&fgt(&fp("set comments \"ligne 1\nend\nligne 3\""))), &["ligne 1 end ligne 3"]);
}
#[test]
fn fgt_guillemets_sans_injection() {
    let r = fgt(&fp("set name \"a\\\" state=on\nCONFIG X\""));
    assert!(!conf(&r).lines().any(|l| l.starts_with("CONFIG X")));
}
#[test]
fn fgt_collision_de_noms() {
    let r = fgt(&format!("config firewall address\nedit \"a b\"\nset subnet 10.0.0.1/32\nnext\nedit \"a_b\"\nset subnet 10.0.0.2/32\nnext\nend\n{}", fp("").replace("srcaddr \"all\"", "srcaddr \"a b\" \"a_b\"")));
    contient(conf(&r), &["srctarget=a_b,a_b_2"]);
}

/* ---------- Aller-retour, audit, fichiers ---------- */

#[test]
fn aller_retour_sns() {
    let a = ex_sns();
    let b = avec(&format!("{}{}", conf(&a), a.fichiers[1].texte), true, retour(&a));
    assert!(b.stats.rules >= a.stats.rules);
    fidele(&b);
}
#[test]
fn aller_retour_fgt() {
    let a = ex_fgt();
    let b = avec(&format!("{}{}", conf(&a), a.fichiers[1].texte), false, retour(&a));
    fidele(&b);
    contient(conf(&b), &["mappedport 8443"]);
}
#[test]
fn audit() {
    let r = ex_sns();
    assert!(r.audit.iter().any(|a| a.genre == "Masquée" && a.id == "7"));
    assert!(r.audit.iter().any(|a| a.genre == "Doublon") && r.audit.iter().any(|a| a.genre == "Inutilisés"));
}
#[test]
fn fichier_binaire_message_clair() {
    assert!(sns("abc\0def").ir.issues[0].msg.contains(".na"));
    assert!(fgt("abc\0def").ir.issues[0].msg.contains("binaire"));
}
#[test]
fn rapport_sans_formule_de_tableur() {
    let mut r = ex_sns();
    r.ir.issues.push(point("info", "=1+1", "a\"b"));
    contient(&r.rapport(), &["\"'=1+1\"", "\"a\"\"b\""]);
}
#[test]
fn volume_3000_regles() {
    let mut s = String::new();
    for i in 0..3000 {
        s += &format!("host,h{i},10.{}.{}.1,,static,,\"\"\n", i >> 8, i & 255);
    }
    s += H;
    for i in 0..3000 {
        s += &format!("filter,on,pass,h{i},,h{},,https\n", i * 7 % 3000);
    }
    let r = sns(&s);
    assert_eq!(r.stats.ok, 3000);
    assert!(elargis(verif(&r)).is_empty());
}

/* ---------- Contre-vérification ---------- */

#[test]
fn sans_interfaces_pas_de_fausse_alerte() {
    let r = sns(exemples::STORMSHIELD);
    assert!(verif(&r).aveugle);
    fidele(&r);
    fidele(&fgt(exemples::FORTIGATE));
}
#[test]
fn sabotage_serveur_interne_change() {
    let v = sabote(false, None, |x| x.replace("mappedip \"172.16.10.10\"", "mappedip \"172.16.10.99\""));
    assert!(v.nat_diffs.iter().any(|d| d.vers.contains("10.99")));
}
#[test]
fn sabotage_port_interne_change() {
    let v = sabote(false, None, |x| x.replace("8443", "8444"));
    assert!(v.nat_diffs.iter().any(|d| d.vers.contains(":8444")));
}
#[test]
fn sabotage_nat_de_sortie_retire() {
    let sans = |x: &str, f: fn(&str) -> bool| x.lines().filter(|l| !f(l)).collect::<Vec<_>>().join("\n");
    let v = sabote(false, None, |x| sans(x, |l| l.trim() == "set nat enable"));
    assert!(v.nat_diffs.iter().any(|d| d.id == "2" && d.vers == "aucune"));
    let v = sabote(true, None, |x| sans(x, |l| l.contains("type=nat ") && l.contains("natsrctarget=Firewall_out")));
    assert!(v.nat_diffs.iter().any(|d| d.id == "1" && d.vers == "aucune"));
}
#[test]
fn sabotage_destination_ouverte_a_tous() {
    let v = sabote(false, None, |x| x.replacen("set dstaddr \"srv_web\" \"srv_mail\"", "set dstaddr \"all\"", 1));
    assert!(!elargis(&v).is_empty());
}
#[test]
fn sabotage_interface_source_retiree() {
    let i = |n: &str, wan| LigneIface { src: n.into(), dst: n.into(), ip: String::new(), wan };
    // La VIP porte la même limite : il faut retirer les deux pour ouvrir l'accès.
    let ouvre = |x: &str, i: &str| x.replace(&format!("set srcintf \"{i}\""), "set srcintf \"any\"").replace(&format!("        set srcintf-filter \"{i}\"\n"), "");
    let v = sabote(false, Some(vec![i("out", true), i("in", false)]), |x| ouvre(x, "out"));
    assert!(!elargis(&v).is_empty());
    let v = sabote(false, None, |x| ouvre(x, "wan1"));
    assert!(!elargis(&v).is_empty());
}

/* ---------- Redirections ---------- */

#[test]
fn redirection_plage_vers_un_port_refusee() {
    let r = nat("filter,on,pass,any,out,pub,,rg\nnat,on,nat,any,out,pub,,rg,,original,srv,one\n");
    assert!(!conf(&r).contains("firewall vip"));
    assert!(r.ir.issues.iter().any(|i| i.sev == "manual" && i.msg.contains("un pour un")));
}
#[test]
fn redirection_plage_vers_plage() {
    let r = nat("filter,on,pass,any,out,pub,,rg\nnat,on,nat,any,out,pub,,rg,,original,srv,rg2\n");
    contient(conf(&r), &["extport 8000-8010", "mappedport 9000-9010"]);
    assert!(verif(&r).nat_diffs.is_empty());
}
#[test]
fn redirection_limitee_a_une_source() {
    let r = nat("filter,on,pass,any,out,pub,,https\nnat,on,nat,p,out,pub,,https,,original,srv\n");
    contient(conf(&r), &["srcaddr \"p\""]);
    assert!(verif(&r).nat_diffs.is_empty() && elargis(verif(&r)).is_empty());
}
#[test]
fn redirection_sources_en_partie_communes() {
    let r = nat("filter,on,pass,g,out,pub,,https\nnat,on,nat,g2,out,pub,,https,,original,srv\n");
    assert!(!conf(&r).contains("status disable") && r.ouvertes() == 1);
}
#[test]
fn redirection_port_any_inchange() {
    let r = nat("filter,on,pass,any,out,pub,,https\nnat,on,nat,any,out,pub,,https,,original,srv,any\n");
    contient(conf(&r), &["extport 443", "mappedport 443"]);
    assert!(verif(&r).nat_diffs.is_empty());
}

/* ---------- règles gardées actives ---------- */

#[test]
fn un_blocage_n_est_jamais_elargi() {
    // « any » sur un blocage couperait tout : objet absent, condition perdue, négation.
    for l in ["filter,on,block,inconnu,,any,,http", "filter,on,block,!inconnu,,any,,http", "filter,on,block,any,,any,,svc_x"] {
        let r = sns(&format!("{H}{l}\nfilter,on,pass,any,,any,,http\n"));
        let p = conf(&r).split_once("edit 2").unwrap().0;
        contient(p, &["action deny", "dstaddr \"A_COMPLETER\""]);
        assert!(!p.contains("status disable") && r.trace[0].effet == "Blocage absent", "{:?}", r.trace[0]);
        assert_eq!(r.elargis(), 0);
    }
    let bloque = |plus: &str| fgt(&fp(plus).replace("set action accept", "set action deny"));
    for r in [bloque("set groups \"vpn\""), fgt(&fp("").replace("set action accept", "set action deny").replace("\"always\"", "\"bureau\""))] {
        contient(conf(&r), &["state=on action=block", "dsttarget=A_COMPLETER "]);
    }
}
#[test]
fn blocage_garde_ses_elements_connus() {
    let r = sns(&format!("host,a,10.0.0.1,,static,,\"\"\n{H}filter,on,block,\"a,inconnu\",,any,,http\n"));
    contient(conf(&r), &["srcaddr \"a\"", "action deny"]);
    assert_eq!(r.trace[0].effet, "Blocage incomplet");
}
#[test]
fn redirection_ou_tunnel_absent_jamais_any() {
    // Sans la redirection ni le tunnel, « any » n'ouvrirait que des accès non voulus.
    let vip = "config firewall vip\nedit v\nset type load-balance\nset extip 203.0.113.9\nset mappedip \"10.0.0.9\"\nset extintf any\nnext\nend\n";
    let r = fgt(&format!("{vip}{}", fp("").replace("set dstaddr \"all\"", "set dstaddr \"v\"")));
    contient(conf(&r), &["state=on action=pass", "dsttarget=A_COMPLETER "]);
    let r = fgt(&fp("").replace("set action accept", "set action ipsec"));
    contient(conf(&r), &["state=on action=pass", "dsttarget=A_COMPLETER "]);
    assert_eq!(r.trace[0].effet, "Flux coupé");
}
#[test]
fn nat_suit_la_regle_elargie() {
    let r = fgt(&fp("set nat enable\nset groups \"vpn\"").replace("set dstintf \"any\"", "set dstintf \"wan1\""));
    contient(conf(&r), &["type=nat state=on", "type=filter state=on"]);
}

#[test]
fn blocage_perdu_compte_comme_une_alerte() {
    let h = H.replace("dstportop", "dstportop,schedule");
    let r = sns(&format!("{NO}{h}filter,on,block,any,,srv,,ssh,,nuit\nfilter,on,pass,any,,srv,,any,,\n"));
    assert!(r.blocages_perdus() == 1 && r.elargis() == 0, "{:?}", r.trace[0]);
    assert_eq!(ex_sns().blocages_perdus(), 0);
}
#[test]
fn conditions_perdues_annoncees() {
    let sp = |l: &str| sns(&format!("{NO}{}{l}\n", H.replace("dstportop", "dstportop,proto")));
    contient(conf(&sp("filter,on,block,any,,srv,,any,,ssh")), &["action deny", "dstaddr \"A_COMPLETER\""]);
    active_elargie(&sp("filter,on,pass,any,,srv,,any,,http"), &["service \"ALL\""]);
    assert!(sp("filter,on,pass,any,,srv,,https,,ssl").trace[0].flags.iter().any(|f| f.sev == "verify" && f.msg.contains("tout protocole")));
    for c in ["set tos-mask 0xfc\nset tos 0xb8", "set src-vendor-mac 12 14", "set reputation-minimum 3"] {
        active_elargie(&fgt(&fp(c)), &["action=pass"]);
        contient(conf(&fgt(&fp(c).replace("set action accept", "set action deny"))), &["dsttarget=A_COMPLETER "]);
    }
    assert!(!fgt(&fp("set tos-mask 0x00\nset tos 0x00\nset uuid 1-2")).trace[0].a_regler());
    let r = fgt(&fp("set reglage-nouveau 5"));
    assert!(!r.trace[0].a_regler() && r.trace[0].flags.iter().any(|f| f.sev == "verify" && f.msg.contains("reglage-nouveau")));
}
fn vip(plus: &str, regle: &str) -> Resultat {
    fgt(&format!("config firewall service custom\nedit \"PLAGE\"\nset tcp-portrange 443:1000\nnext\nend\nconfig firewall vip\nedit v\nset extip 203.0.113.9\nset mappedip \"10.0.0.9\"\nset extintf any\n{plus}\nnext\nend\n{}", fp(regle).replace("set dstaddr \"all\"", "set dstaddr \"v\"")))
}
#[test]
fn vip_desactivee_jamais_publiee() {
    let r = vip("set status disable", "");
    contient(conf(&r), &["state=on action=pass", "dsttarget=A_COMPLETER "]);
    assert!(!conf(&r).contains("type=nat") && r.trace[0].effet == "Flux coupé");
    assert!(conf(&vip("set status enable", "")).contains("type=nat"));
}
#[test]
fn vip_au_service_illisible_reste_ouverte_et_signalee() {
    let port = "set portforward enable\nset extport 443\nset mappedport 8443";
    for (v, s) in [(port, "set service \"PLAGE\""), (port, "set service \"HTTPS\"\nset service-negate enable")] {
        let r = vip(v, s);
        active_elargie(&r, &["dstport=tcp_443"]);
        assert!(!r.rapport().contains("ne laissait rien passer"));
    }
    let r = vip("", "set service \"PLAGE\"");
    let nat = conf(&r).lines().find(|l| l.contains("type=nat")).unwrap();
    // Seul le port source est perdu : la redirection garde le port de destination.
    contient(nat, &["dstport=PLAGE_tout_port_source"]);
    assert_eq!(r.ir.svc.get("PLAGE_tout_port_source").unwrap().atoms, Some(vec![sw1tch::modele::Atom::new(6, 443, 443)]));
    // Service vraiment illisible : « any », comme la règle.
    let r = vip("", "set service \"ABSENT\"");
    contient(conf(&r).lines().find(|l| l.contains("type=nat")).unwrap(), &["dstport=any"]);
}
#[test]
fn sauf_internet_devient_les_reseaux_internes() {
    let r = avec(&format!("{NO}{H}filter,on,pass,!internet,,srv,,ssh\n"), false, exemples::ifaces(false));
    assert!(!politique(&r, "Regle_1").contains("srcaddr \"all\""), "{}", conf(&r));
    assert!(r.ouvertes() == 0 && elargis(verif(&r)).is_empty(), "{:?}", r.trace[0]);
}
#[test]
fn regle_vers_une_redirection_perdue_signalee() {
    let r = nat("filter,on,pass,any,out,pub,,http,,,,\nnat,on,nat,any,out,pub,,http,,,rg,\n");
    contient(politique(&r, "Regle_1"), &["dstaddr \"A_COMPLETER\""]);
    assert_eq!(r.trace[0].effet, "Flux coupé");
}
#[test]
fn regle_deja_coupee_au_message_exact() {
    let r = fgt(&fp("set status disable\nset groups \"vpn\""));
    let t = r.rapport();
    assert!(t.contains("si la règle est réactivée") && !t.contains("la règle reste active"), "{t}");
}

/* ---------- version de FortiOS ---------- */

#[test]
fn fortios_branche_recommandee() {
    use sw1tch::fortios::garde;
    let dit = |v: &str, m: &str| { let (p, h) = garde(v, m); (p.iter().map(|x| x.msg.clone()).collect::<Vec<_>>().join(" "), h) };
    for (v, m, h, mots) in [
        ("", "", false, "7.6.8"), ("7.6", "", false, "7.6.8"), ("v7.6.4", "FortiGate-100F", false, "le modèle 100F"), ("7.4.9", "", true, "7.6.8"), ("8.0.0", "", true, "7.6.8"),
        ("n'importe quoi", "", true, "7.6.8"), ("7.4", "FG-60E-POE", false, "7.4.13"), ("7.6", "60E", true, "7.4.13"), ("", "FGT100E", false, "plus de support technique"), ("", "FWF-60F", false, "sans client"),
        ("FortiOS 7.6.8", "", false, "7.6.8"), ("FortiOS v7.4", "", true, "7.6.8"), ("", "FortiGate 60 E", false, "7.4.13"), ("", "FWF-60F-3G4G", false, "le modèle 60F "),
    ] {
        let (t, hors) = dit(v, m);
        assert!(hors == h && t.contains(mots), "{v} {m} : {t}");
    }
    assert!(dit("", "").0.contains("VPN SSL") && !dit("", "60E").0.contains("VPN SSL"));
    let r = convertir(exemples::STORMSHIELD, false, &Options { fortios: "7.2".into(), ..Default::default() });
    assert!(r.hors_branche && r.rapport().contains("branche recommandée"));
    assert!(!ex_fgt().hors_branche && !ex_fgt().rapport().contains("Version de FortiOS"));
}
/// Un « next » ou un « end » oublié ne fait perdre aucune règle, et c'est signalé.
#[test]
fn next_ou_end_manquant() {
    let regle = |n: u8, a: &str| format!(" edit {n}\n set srcintf \"any\"\n set dstintf \"any\"\n set srcaddr \"all\"\n set dstaddr \"all\"\n set schedule \"always\"\n set service \"ALL\"\n set action {a}\n");
    let actions = |r: &Resultat| r.ir.rules.iter().map(|x| x.pass).collect::<Vec<_>>();
    let r = fgt(&format!("config firewall policy\n{}{} next\n{} next\nend\n", regle(1, "deny"), regle(2, "accept"), regle(3, "deny")));
    assert_eq!(actions(&r), [false, true, false]);
    assert!(r.risques().count() == 1 && r.rapport().contains("firewall policy 1 : « next » manquant"), "{}", r.rapport());
    for avant in ["config firewall address\n edit \"X\"\n set subnet 192.0.2.20 255.255.255.255\n next\n", "config firewall address\n edit \"X\"\n set subnet 192.0.2.20 255.255.255.255\n", "config system global\n set hostname \"fw\"\n"] {
        let r = fgt(&format!("{avant}config firewall policy\n{} next\nend\n", regle(1, "deny")));
        assert_eq!(actions(&r), [false], "{avant}");
        assert!(r.risques().count() == 1 && r.rapport().contains("« end » manquant"), "{avant}\n{}", r.rapport());
    }
    // Section ouverte par erreur au milieu d'une règle : la règle et les suivantes sont gardées, et c'est signalé.
    let coupee = regle(1, "deny").replace(" set service", " config firewall address\n edit \"X\"\n set subnet 192.0.2.20 255.255.255.255\n next\n end\n set service");
    let r = fgt(&format!("config firewall policy\n{coupee} next\n{} next\nend\n", regle(2, "accept")));
    assert_eq!(actions(&r), [false, true], "{}", r.rapport());
    assert!(r.risques().count() == 1 && !r.rapport().contains("non lue"), "{}", r.rapport());
    // « end » oublié dans un VDOM : le VDOM suivant reste à part.
    let r = fgt(&format!("config vdom\nedit A\nconfig firewall address\n edit \"X\"\n set subnet 192.0.2.20 255.255.255.255\nconfig firewall policy\n{} next\nend\nnext\nedit B\nconfig firewall policy\n{} next\nend\nnext\nend\n", regle(1, "deny"), regle(2, "accept")));
    assert_eq!(actions(&r), [false], "{}", r.rapport());
    assert!(r.risques().count() == 1 && r.rapport().contains("Relancer la conversion pour : B"), "{}", r.rapport());
    // Sans oubli : aucune alerte.
    assert_eq!(ex_fgt().ir.issues.iter().filter(|p| p.msg.contains("avec un doute")).count(), 0);
}

/// Une politique expirée ne laissait plus rien passer : la recréer active rouvrirait l'accès.
#[test]
fn politique_expiree_ou_a_terme() {
    let p = |date: &str, plus: &str| fgt(&fp(&format!(" set policy-expiry enable\n set policy-expiry-date {date}\n{plus}")));
    let r = p("2001-02-03 04:05:06", "");
    assert!(r.fichiers[0].texte.contains("state=off") && !r.fichiers[0].texte.contains("type=filter state=on"), "{}", r.fichiers[0].texte);
    assert!(r.rapport().contains("Politique expirée (policy-expiry, 2001-02-03 04:05:06)"), "{}", r.rapport());
    assert_eq!((r.ouvertes(), r.ecarts(), r.elargis()), (0, 0, 0));
    // À venir ou illisible : la règle reste active, avec le code 2.
    for d in ["2999-02-03 04:05:06", "0000-00-00 00:00:00"] {
        let r = p(d, "");
        assert!(r.fichiers[0].texte.contains("type=filter state=on") && r.ouvertes() == 1 && r.rapport().contains("accès ouvert sans limite"), "{d} {}", r.rapport());
    }
    // Un refus expiré ne bloquait plus ; un refus à terme reste, et c'est dit.
    assert!(p("2001-02-03 04:05:06", " set action deny\n").fichiers[0].texte.contains("state=off"));
    let r = p("2999-02-03 04:05:06", " set action deny\n");
    assert!(r.fichiers[0].texte.contains("state=on") && r.rapport().contains("ce refus restera ensuite"), "{}", r.rapport());
    // Sans « enable », la date ne compte pas.
    let r = fgt(&fp(" set policy-expiry disable\n set policy-expiry-date 2001-02-03 04:05:06\n"));
    assert!(r.fichiers[0].texte.contains("type=filter state=on") && !r.rapport().contains("policy-expiry"), "{}", r.rapport());
}

/// Le déchiffrement perdu se lit dans la définition du profil, pas dans son nom.
#[test]
fn dechiffrement_ssl_signale() {
    let profil = |etat: &str| format!("config firewall ssl-ssh-profile\n edit \"Profil-A\"\n config https\n set status {etat}\n end\n next\nend\n");
    let dit = |t: String| fgt(&t).rapport().contains("Déchiffrement SSL à recréer");
    let regle = |nom: &str| fp(&format!(" set ssl-ssh-profile \"{nom}\"\n"));
    assert!(dit(profil("deep-inspection") + &regle("Profil-A")));
    assert!(!dit(profil("certificate-inspection") + &regle("Profil-A")));
    assert!(dit(regle("SITE_DEEP")) && dit(regle("deep-inspection")) && !dit(regle("certificate-inspection")));
}

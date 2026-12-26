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
fn sns_regles_desactivees() {
    let r = ex_sns();
    // Critère utilisateur, trafic vers le pare-feu, règle déjà coupée.
    for n in ["ERP stagiaire", "Admin pare-feu", "TEST a supprimer"] {
        contient(politique(&r, n), &["status disable"]);
    }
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
fn sns_objet_absent_jamais_all() {
    contient(conf(&sns(&format!("{H}filter,on,pass,inconnu,,any,,http\n"))), &["srcaddr \"A_COMPLETER\"", "status disable"]);
}
#[test]
fn sns_service_absent_jamais_all() {
    contient(conf(&sns(&format!("{H}filter,on,pass,any,,any,,svc_x\n"))), &["service \"A_COMPLETER_SVC\"", "status disable"]);
}
#[test]
fn sns_internet_sans_wan_reste_active_et_signalee() {
    let r = sns(&format!("{H}filter,on,pass,any,,internet,,http\nfilter,on,block,any,,internet,,http\n"));
    let (a, b) = conf(&r).split_once("edit 2").unwrap();
    contient(a, &["dstintf \"any\"", "dstaddr \"all\""]);
    assert!(!a.contains("status disable") && b.contains("status disable"));
    assert!(r.trace[0].flags.iter().any(|f| f.sev == "verify" && f.msg.contains("ÉLARGI")));
    assert!(!r.trace[0].a_regler() && r.trace[1].a_regler());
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
fn fgt_geolocalisation_desactivee() {
    assert!(ligne(conf(&ex_fgt()), &["state=off action=pass", "Prestataire"]));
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
fn fgt_criteres_non_repris_desactivent() {
    let port_source = format!("config firewall service custom\nedit S\nset tcp-portrange 80:1024-2000\nnext\nend\n{}", fp("").replace("\"ALL\"", "\"S\""));
    for t in [fp("set groups \"vpn\""), fp("").replace("\"always\"", "\"bureau\""), port_source] {
        contient(conf(&fgt(&t)), &["state=off"]);
    }
}
#[test]
fn fgt_service_illisible_desactive() {
    for d in ["set protocol ICMP\nset icmptype x", "set protocol IP\nset protocol-number x"] {
        let r = fgt(&format!("config firewall service custom\nedit S\n{d}\nnext\nend\n{}", fp("").replace("\"ALL\"", "\"S\"")));
        contient(conf(&r), &["state=off"]);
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
    let v = sabote(false, Some(vec![i("out", true), i("in", false)]), |x| x.replace("set srcintf \"out\"", "set srcintf \"any\""));
    assert!(!elargis(&v).is_empty());
    let v = sabote(false, None, |x| x.replace("set srcintf \"wan1\"", "set srcintf \"any\""));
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
    contient(conf(&r), &["status disable"]);
}
#[test]
fn redirection_port_any_inchange() {
    let r = nat("filter,on,pass,any,out,pub,,https\nnat,on,nat,any,out,pub,,https,,original,srv,any\n");
    contient(conf(&r), &["extport 443", "mappedport 443"]);
    assert!(verif(&r).nat_diffs.is_empty());
}

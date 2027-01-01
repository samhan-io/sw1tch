//! La contre-vérification doit voir une sortie abîmée : chaque essai glisse une faute entre la conversion et la relecture.

use super::{convertir, Resultat};
use crate::{LigneIface, Options};
use std::cell::RefCell;

thread_local!(static FAUTE: RefCell<Option<(String, String)>> = const { RefCell::new(None) });

/// Glisse la faute demandée par l'essai en cours, s'il y en a une.
pub(super) fn abimer(t: String) -> String {
    FAUTE.with_borrow(|f| match f {
        Some((de, vers)) => {
            assert!(t.contains(de), "« {de} » absent de :\n{t}");
            t.replacen(de, vers, 1)
        }
        None => t,
    })
}
fn lancer(t: &str, ports: &[(&str, &str)], faute: Option<(&str, &str)>) -> Resultat {
    FAUTE.set(faute.map(|x| (x.0.into(), x.1.into())));
    let r = convertir(t, &Options { fortios: "7.6.8".into(), ifaces: ports.iter().map(|x| LigneIface { src: x.0.into(), dst: x.1.into(), ..Default::default() }).collect(), ..Default::default() }).unwrap();
    FAUTE.set(None);
    r
}
/// Sans faute, aucun écart ; avec elle, un écart et un risque.
fn vue(t: &str, ports: &[(&str, &str)], fautes: &[(&str, &str)]) {
    let r = lancer(t, ports, None);
    assert_eq!(r.stats.ecarts, 0, "{:#?}", r.points);
    for &f in fautes {
        let r = lancer(t, ports, Some(f));
        assert!(r.stats.ecarts > 0 && r.code() == 2, "faute non vue : {f:?}");
    }
}
fn tete(v: &str) -> String {
    format!("#config-version=FGT100F-{v}-FW-build1-240101:opmode=0:vdom=0:user=admin\nconfig system interface\n edit \"port1\"\n set vdom \"root\"\n set type physical\n next\n edit \"port2\"\n set vdom \"root\"\n set type physical\n next\nend\n")
}

/// Deux noms confondus par le remplacement d'un secret, dans la même section et le même VDOM.
#[test]
fn noms_confondus() {
    let t = |a: &str, b: &str, v: &str| format!("config firewall address\n edit \"{a}\"\n next\n edit \"{b}\"\n set name \"{v}\"\n next\nend\n");
    let c = super::juge::confondus;
    assert_eq!(c(&t("x1", "x2", "n"), &t("m", "m", "n")).len(), 1);
    assert!(c(&t("x1", "x2", "n"), &t("m", "m2", "n")).is_empty());
    assert!(c(&t("x1", "x1", "n"), &t("m", "m", "n")).is_empty());
    let (a, b) = (t("x1", "x2", "n1") + &t("x3", "x4", "n2"), t("x1", "x2", "n") + &t("x3", "x4", "n"));
    assert_eq!(c(&a, &b).len(), 1);
}
#[test]
fn profil_ips() {
    vue(&(tete("7.4.4") + "config ips sensor\n edit \"s\"\n set scan-botnet-connections block\n next\nend\n"), &[], &[("        set scan-botnet-connections block\n", ""), ("connections block", "connections monitor")]);
}
#[test]
fn regles_nat46() {
    let t = tete("6.4.9") + "config firewall policy46\n edit 4\n set srcintf \"port1\"\n set action accept\n next\n edit 5\n set srcintf \"port2\"\n next\nend\n";
    vue(&t, &[], &[("    edit 4\n        set srcintf \"port1\"\n        set action accept\n    next\n", ""), ("set action accept", "set action deny")]);
}
#[test]
fn negation_ipv6() {
    let t = tete("6.4.9") + "config firewall policy\n edit 1\n set srcintf \"port1\"\n set dstintf \"port2\"\n set srcaddr \"all\"\n set srcaddr6 \"x\"\n set srcaddr-negate enable\n next\nend\n";
    vue(&t, &[], &[("        set srcaddr6-negate enable\n", ""), ("srcaddr6-negate enable", "srcaddr6-negate disable")]);
}
#[test]
fn references_de_ports() {
    let t = tete("7.6.8") + "config system sdwan\n config duplication\n edit 1\n set srcintf \"port1\"\n next\n end\nend\nconfig system pcp-server\n config pools\n edit \"x\"\n set ext-intf \"port1\"\n next\n end\nend\nconfig system mac-address-table\n edit 00:11:22:33:44:55\n set interface \"port1\"\n next\nend\n";
    vue(&t, &[("port1", "x1")], &[("set srcintf \"x1\"", "set srcintf \"port1\""), ("set ext-intf \"x1\"", "set ext-intf \"port1\""), ("set interface \"x1\"", "set interface \"port2\"")]);
}
#[test]
fn createurs_d_interfaces() {
    let t = tete("7.6.8") + "config wireless-controller vap\n edit \"wifi\"\n set security open\n next\nend\nconfig system vdom-link\n edit \"lk\"\n next\nend\nconfig system interface\n edit \"wifi\"\n set type vap-switch\n next\n edit \"lk0\"\n set type vdom-link\n next\n edit \"lk1\"\n set type vdom-link\n next\nend\n";
    vue(&t, &[("wifi", "ap"), ("lk0", "pont0"), ("lk1", "pont1")], &[("config wireless-controller vap\n    edit \"ap\"", "config wireless-controller vap\n    edit \"wifi\""), ("edit \"pont\"", "edit \"lk\"")]);
}
#[test]
fn zone_et_port_de_meme_nom() {
    let t = "#config-version=FGT100F-7.6.8-FW-build1-240101:opmode=0:vdom=1:user=admin\nconfig vdom\nedit root\nnext\nedit A\nnext\nend\nconfig global\nconfig system interface\n edit \"lan\"\n set vdom \"root\"\n set type physical\n next\n edit \"port2\"\n set vdom \"A\"\n set type physical\n next\nend\nend\n\
        config vdom\nedit root\nconfig firewall policy\n edit 1\n set srcintf \"lan\"\n next\nend\nend\nconfig vdom\nedit A\nconfig system zone\n edit \"lan\"\n set interface \"port2\"\n next\nend\nconfig firewall policy\n edit 2\n set srcintf \"lan\"\n next\nend\nend\n";
    vue(t, &[("lan", "x9")], &[("set srcintf \"lan\"", "set srcintf \"x9\""), ("set srcintf \"x9\"", "set srcintf \"lan\"")]);
}

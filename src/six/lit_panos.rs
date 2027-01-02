//! Lecture de la partie IPv6 d'un Palo Alto : état, interfaces et routes. Objets et règles sont lus par
//! `lit_panos.rs`, en même temps que leur partie IPv4.

use super::{cidr6, ip6, reseau6, texte6, Etat6, Iface6, Ir6, Route6};
use crate::lit_pf::dit;
use crate::modele::{Ir, TypeIf, RISQUE};
use crate::outils::{clean, num, premiers};
use crate::xml::Noeud;

/// Applications propres à une famille : un « ping6 » illisible en IPv4 n'y devient pas « any ».
pub(crate) const APPLIS_V6: [(&str, (i64, i64)); 2] = [("ipv6-icmp", (0, 255)), ("ping6", (128, 128))];
pub(crate) const APPLIS_V4: [&str; 2] = ["ping", "icmp"];

/// PAN-OS tient l'IPv4 pour la part d'IPv6 dont les 96 premiers bits sont nuls : `::/0`, et les préfixes de `::/8` à
/// `::/96`, attrapent donc aussi tout l'IPv4. L'inverse est faux.
pub(crate) fn attrape_v4(s: &str) -> bool {
    s.contains(':') && !s.contains('-') && cidr6(s).is_some_and(|(a, l)| l <= 96 && reseau6(a, l).0 == 0)
}

fn oui(n: &Noeud, c: &str) -> bool {
    n.t(c) == "yes"
}
/// Adresses IPv6 d'une interface de couche 3. `brut` : valeur d'un objet adresse, si c'en est un. `None` : aucune.
pub(crate) fn interface(e: &Noeud, brut: impl Fn(&str) -> Option<String>) -> Option<Iface6> {
    let v = e.enfant("ipv6")?;
    let mut o = Iface6::default();
    for a in v.chemin("address/entry") {
        let t = brut(&a.cle).filter(|t| !t.is_empty()).unwrap_or(a.cle.clone());
        let Some((n, l)) = cidr6(&t).filter(|c| ip6(&texte6(c.0)).is_some()) else {
            o.notes.push(format!("adresse IPv6 « {} » illisible, non reprise", dit(&a.cle)));
            continue;
        };
        if a.t("enable-on-interface") == "no" {
            o.notes.push(format!("préfixe {} annoncé sans adresse sur l'interface, non repris", dit(&t)));
        } else if a.a("prefix") {
            // Seul le début est écrit : le reste vient de l'identifiant de l'interface.
            o.auto = Some("identifiant d'interface (EUI-64)".into());
        } else if n >> 118 == 0xfe80 >> 6 {
            o.notes.push("adresse de lien local non reprise".into());
        } else {
            if a.a("anycast") {
                o.notes.push(format!("adresse {} en anycast, écrite en adresse ordinaire", dit(&t)));
            }
            o.adresses.push((n, l));
        }
    }
    let demande = |c: &str| v.enfant(c).is_some_and(|d| d.t("enable") != "no" && !d.enfants.is_empty());
    if demande("dhcp-client") {
        o.auto = Some("DHCPv6".into());
    } else if demande("inherited") {
        o.auto = Some("préfixe délégué".into());
    }
    if o.auto.is_none() && o.adresses.is_empty() {
        return None;
    }
    if !oui(v, "enabled") {
        o.notes.push("IPv6 non activé sur cette interface à l'origine".into());
    }
    Some(o)
}

/// `actives` : au moins une interface en service a IPv6 activé et une adresse.
pub(crate) fn etat(dev: &Noeud, actives: bool) -> (Etat6, String) {
    match dev.chemin("deviceconfig/setting/session/ipv6-firewalling").first().map(|n| n.texte.trim()) {
        Some("no") => (Etat6::Inactif, "« ipv6-firewalling » est désactivé".into()),
        _ if actives => (Etat6::Actif, "filtrage IPv6 actif, et une interface active a une adresse IPv6".into()),
        _ => (Etat6::Doute, "filtrage IPv6 actif, mais aucune interface active n'a IPv6 activé avec une adresse".into()),
    }
}

/// Routes IPv6 d'une table. `brut` : comme pour les interfaces.
pub(crate) fn routes(ir: &mut Ir, six: &mut Ir6, table: &Noeud, brut: impl Fn(&str) -> Option<String>) {
    let val = |s: &str| brut(s).filter(|t| !t.is_empty()).unwrap_or(s.to_string());
    let mut l: Vec<(Route6, i64)> = vec![];
    let mut surveillees = vec![];
    for r in table.chemin("routing-table/ipv6/static-route/entry") {
        let lieu = format!("Route IPv6 {}", clean(&r.cle));
        let dest = val(r.t("destination"));
        let Some((net, len)) = cidr6(&dest).map(|(a, l)| (reseau6(a, l).0, l)) else {
            ir.point("manual", lieu, format!("{RISQUE}destination « {} » illisible : route non reprise, ce trafic suivrait une route plus large.", dit(&dest)));
            continue;
        };
        let cible = format!("{}/{len}", texte6(net));
        let inerte = !r.chemin("route-table/no-install").is_empty() || oui(r, "no-install") || r.chemin("option/no-install").iter().any(|n| n.texte.trim() != "no") || !r.chemin("route-table/multicast").is_empty();
        if inerte {
            ir.point("verify", lieu, format!("Route vers {cible} non installée ou réservée au multicast : sans effet sur le trafic ordinaire, non écrite."));
            continue;
        }
        let vide = Noeud::default();
        let saut = r.enfant("nexthop").unwrap_or(&vide);
        // « fe80::1 » n'a de sens qu'avec l'interface de la route.
        let gw = cidr6(&val(saut.t("ipv6-address"))).map(|c| c.0);
        let (ifc, noire) = (clean(r.t("interface")), saut.a("discard"));
        let risque = if len > 0 { RISQUE } else { "" };
        if !noire && gw.is_none() && (ifc.is_empty() || !saut.enfants.iter().all(|n| n.nom == "none")) {
            ir.point("manual", lieu, format!("{risque}route vers {cible} non reprise : passerelle illisible, ou autre table de routage. Ce trafic suivrait une route plus large."));
            continue;
        }
        if !ifc.is_empty() && !ir.ifaces.has(&ifc) {
            ir.point("manual", lieu, format!("{risque}route vers {cible} non reprise : son interface « {} » ne fait pas partie de ce système virtuel.", dit(&ifc)));
            continue;
        }
        if r.enfant("path-monitor").is_some_and(|p| oui(p, "enable")) {
            surveillees.push(cible);
        }
        l.push((Route6 { on: true, net, len, gw, ifc, blackhole: noire, distance: num(r.t("admin-dist")).unwrap_or(10), comment: clean(&r.cle) }, num(r.t("metric")).unwrap_or(10)));
    }
    // À destination égale, la plus petite distance puis la plus petite métrique servait seule.
    let rang = |x: &(Route6, i64)| (x.0.distance, x.1);
    for (i, x) in l.iter().enumerate() {
        if l.iter().enumerate().any(|(j, y)| (y.0.net, y.0.len) == (x.0.net, x.0.len) && (rang(y) < rang(x) || (rang(y) == rang(x) && j < i))) {
            ir.point("verify", format!("Route IPv6 {}", x.0.comment), format!("Route de secours vers {}/{} non écrite : à refaire avec distance et priorité.", texte6(x.0.net), x.0.len));
        } else {
            six.routes.push(x.0.clone());
        }
    }
    if !surveillees.is_empty() {
        ir.point("verify", "Routes", format!("Surveillance de chemin (path-monitor) non reprise pour {} : à refaire avec un link-monitor.", premiers(&surveillees, 10)));
    }
}

/// Aucun tunnel n'est repris en IPv6 : sans trou noir, son trafic partirait en clair par la route par défaut.
pub(crate) fn sans_clair(ir: &mut Ir, six: &mut Ir6) {
    let tunnel = |n: &str| ir.tunnel(n).is_some() || ir.ifaces.get(n).is_some_and(|i| i.genre == TypeIf::Tunnel || i.genre == TypeIf::Autre("Tunnel".into()));
    let mut par = vec![];
    for r in six.routes.iter_mut().filter(|r| r.on && !r.blackhole && tunnel(&r.ifc)) {
        par.push(format!("{}/{} par {}", texte6(r.net), r.len, r.ifc));
        (r.blackhole, r.gw, r.ifc) = (true, None, String::new());
    }
    let nus: Vec<(String, u128, u8)> = six.ifaces.iter().filter(|(n, _)| tunnel(n)).flat_map(|(n, i)| i.adresses.iter().map(|&(a, l)| (n.clone(), reseau6(a, l).0, l))).collect();
    for (i, net, len) in nus {
        if !six.routes.iter().any(|r| (r.net, r.len) == (net, len)) {
            par.push(format!("{}/{len} ({i})", texte6(net)));
            six.routes.push(Route6 { on: true, net, len, gw: None, ifc: String::new(), blackhole: true, distance: 0, comment: format!("Réseau de {i}") });
        }
    }
    if !par.is_empty() {
        ir.point("manual", "VPN", format!("Réseaux IPv6 joints par un tunnel, non repris : {}. Écrits en « blackhole » pour que rien ne parte en clair, à refaire avec le tunnel.", premiers(&par, 10)));
    }
}

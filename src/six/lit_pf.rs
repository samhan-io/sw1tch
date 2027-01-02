//! Lecture de la partie IPv6 de pfSense et OPNsense : adresses, services ICMPv6 et état. Les règles sont dans
//! `lit_pf/six.rs`, à côté de leur lecture IPv4. Palo Alto se sert aussi des outils d'ici.

use super::{cidr6, ip6, longueur6, reseau6, texte6, Addr6, Etat6, Famille, Genre6, Ir6, Iv6, ICMP6};
use crate::modele::{Atom, Ir, Regle, Svc};
use crate::outils::num;
use crate::xml::Noeud;
use std::collections::HashSet;

/// Types ICMPv6 par leur nom dans pf (table `icmp6_type` de pfctl).
const ICMP6_TYPES: [(&str, i64); 26] = [
    ("unreach", 1), ("toobig", 2), ("timex", 3), ("paramprob", 4), ("echoreq", 128), ("echorep", 129), ("groupqry", 130), ("listqry", 130), ("grouprep", 131), ("listenrep", 131), ("groupterm", 132), ("listendone", 132),
    ("routersol", 133), ("routeradv", 134), ("neighbrsol", 135), ("neighbradv", 136), ("redir", 137), ("routrrenum", 138), ("wrureq", 139), ("fqdnreq", 139), ("niqry", 139), ("wrurep", 140), ("fqdnrep", 140), ("nirep", 140),
    ("mtraceresp", 200), ("mtrace", 201),
];
pub(crate) fn type_icmp6(t: &str) -> Option<i64> {
    ICMP6_TYPES.iter().find(|x| x.0 == t).map(|x| x.1).or_else(|| num(t).filter(|x| *x < 256))
}

/// Adresse, réseau ou plage. Un réseau vaut en entier, même écrit avec l'adresse d'une machine.
pub(crate) fn plage6(s: &str) -> Option<Iv6> {
    if let Some((a, b)) = s.split_once('-') {
        return ip6(a).zip(ip6(b)).filter(|(a, b)| a <= b);
    }
    cidr6(s).map(|(a, l)| reseau6(a, l))
}
pub(crate) fn nom_plage6(v: Iv6) -> String {
    match longueur6(v) {
        Some(128) => texte6(v.0),
        Some(l) => format!("{}_{l}", texte6(v.0)),
        None => format!("{}-{}", texte6(v.0), texte6(v.1)),
    }
}
/// Réseaux qui couvrent exactement un intervalle.
pub(crate) fn reseaux6((a, b): Iv6) -> Vec<(u128, u8)> {
    let (mut o, mut debut) = (vec![], Some(a));
    while let Some(a) = debut.filter(|&a| a <= b) {
        let l = (0..=128).find(|&l| { let r = reseau6(a, l); r.0 == a && r.1 <= b }).unwrap_or(128);
        o.push((a, l));
        debut = reseau6(a, l).1.checked_add(1);
    }
    o
}
/// Nom libre dans les deux familles : le même nom pour deux choses différentes prêterait à confusion.
fn libre(ir: &Ir, six: &Ir6, base: &str) -> String {
    let (mut n, mut i) = (base.to_string(), 2);
    while six.addr.has(&n) || six.agrp.has(&n) || ir.addr.has(&n) || ir.agrp.has(&n) {
        n = format!("{base}_{i}");
        i += 1;
    }
    n
}
/// Objet déjà connu pour cet intervalle, sinon nouvel objet.
pub(crate) fn nouvelle6(ir: &Ir, six: &mut Ir6, v: Iv6) -> String {
    if let Some(o) = six.addr.values().find(|o| o.genre == Genre6::Ip(v.0, v.1)) {
        return o.name.clone();
    }
    let n = libre(ir, six, &nom_plage6(v));
    six.addr.set(&n, Addr6::new(&n, Genre6::Ip(v.0, v.1), ""));
    n
}
/// Un service ICMPv6 par suite de types.
pub(crate) fn services_icmp6(ir: &Ir, six: &mut Ir6, l: &[(i64, i64)]) -> Vec<String> {
    crate::outils::uniq(l.iter().map(|&(a, b)| {
        let atomes = vec![Atom::new(ICMP6, a, b)];
        let base = if (a, b) == (0, 255) { "icmpv6_all".into() } else if a == b { format!("icmpv6_{a}") } else { format!("icmpv6_{a}-{b}") };
        let (mut n, mut i) = (base.clone(), 2);
        while ir.svc.has(&n) || ir.sgrp.has(&n) || six.sgrp.has(&n) || six.svc.get(&n).is_some_and(|s| s.atoms.as_ref() != Some(&atomes)) {
            n = format!("{base}_{i}");
            i += 1;
        }
        six.svc.set(&n, Svc::new(&n, atomes, ""));
        n
    }).collect::<Vec<_>>())
}
/// Ce nom mène-t-il à une adresse IPv6 écrite ou illisible ? Un nom DNS ne suffit pas, ni un groupe en boucle.
pub(crate) fn cite6(six: &Ir6, n: &str) -> bool {
    fn rec(six: &Ir6, n: &str, vus: &mut HashSet<String>) -> bool {
        six.addr.get(n).is_some_and(|o| o.genre != Genre6::Bad(crate::lit_panos::CYCLE.into())) || (vus.insert(n.into()) && six.agrp.get(n).is_some_and(|g| g.members.iter().any(|m| rec(six, m, vus))))
    }
    rec(six, n, &mut HashSet::new())
}
/// Ajoute les règles lues pour IPv6, dans leur ordre, et remplit `ir.six` par `separer` : lui seul décide de ce qui
/// reste d'une liste dans chaque famille. Les règles de `ir.rules` ne valent ici que pour IPv4. `six.lues` est gardé,
/// car une règle des deux familles est présente deux fois.
pub(crate) fn joindre(ir: &mut Ir, six: Ir6, regles: Vec<Regle>) {
    const MARQUE: &str = "lue pour IPv6";
    let lues = six.lues;
    ir.rules.extend(regles.into_iter().map(|r| Regle { origine: MARQUE.into(), ..r }));
    super::separer(ir, six, |r| if r.origine == MARQUE { Famille::V6 } else { Famille::V4 });
    if let Some(s) = &mut ir.six {
        s.lues = lues;
        s.rules.iter_mut().for_each(|r| r.base.origine.clear());
    }
}

/// L'interrupteur global, puis les adresses. `adresse` : une interface active a une adresse IPv6.
///
/// Les deux produits ont un interrupteur de sens inverse. pfSense bloque tout sans `ipv6allow`. OPNsense a repris ce
/// réglage, puis l'a remplacé par `disableipv6` : sans l'un ni l'autre, rien ne dit de quelle version vient la conf.
/// Le booléen rendu est vrai dans ce dernier cas.
pub(crate) fn etat(x: &Noeud, opn: bool, adresse: bool) -> (Etat6, String, bool) {
    let un = |c: &str| x.chemin(c).into_iter().next();
    let ancien = un("system/ipv6allow");
    let recent = un("opnsense/interfaces/settings");
    let coupe = match (opn, recent, ancien) {
        (false, _, a) => a.is_none().then_some("« Allow IPv6 » n'est pas coché"),
        // L'ancien réglage coupe, le nouveau est absent : rien ne dit lequel servait.
        (true, Some(r), Some(a)) if !r.a("disableipv6") && a.texte.trim() == "0" => return (Etat6::Doute, "« disableipv6 » absent, et « ipv6allow » à 0".into(), true),
        (true, Some(r), _) => (!matches!(r.t("disableipv6"), "" | "0")).then_some("« Disable IPv6 » est coché"),
        (true, None, Some(a)) => (a.texte.trim() == "0").then_some("« Allow IPv6 » n'est pas coché"),
        (true, None, None) => return (Etat6::Doute, "ni « disableipv6 » ni « ipv6allow » dans la sauvegarde".into(), true),
    };
    match coupe {
        Some(m) => (Etat6::Inactif, m.into(), false),
        None if adresse => (Etat6::Actif, "IPv6 permis, et une interface active a une adresse IPv6".into(), false),
        None => (Etat6::Doute, "IPv6 permis, mais aucune interface active n'a d'adresse IPv6".into(), false),
    }
}

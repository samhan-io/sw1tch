//! Comparaison de la partie IPv6 de deux confs, ou de deux VDOM.
//!
//! Elle dit qu'un écart existe, sans conclure : ni « ouvert », ni « fermé ». Au moindre doute, elle alerte.

use super::verif::{Bout, Objets};
use super::*;
use crate::modele::{empreinte, point, Ir, Point, RISQUE};
use std::collections::{BTreeSet, HashMap};

/// Ce que vaut la partie IPv6 d'une conf, sans les noms des objets, les commentaires ni les numéros de règle.
struct Empreinte {
    etat: Etat6,
    ifaces: Vec<String>,
    routes: Vec<String>,
    /// Identifiant affiché, et valeur.
    regles: Vec<(String, u64)>,
    /// Règles actives dont un élément ne se lit pas.
    flous: Vec<String>,
    /// Valeurs des objets, cités ou non.
    objets: BTreeSet<String>,
}
fn valeur(b: &Bout) -> (Vec<Iv6>, &BTreeSet<String>, bool, bool) {
    // « Tout sauf » des adresses seules vaut les adresses restantes.
    if b.nie && b.noms.is_empty() && !b.internet { (invert6(&b.iv), &b.noms, false, false) } else { (b.iv.clone(), &b.noms, b.internet, b.nie) }
}
fn empreinte_de(ir: &Ir, six: &Ir6, port: &dyn Fn(&str) -> String) -> Empreinte {
    let o = Objets::new(ir, six);
    let ports = |l: &[String]| l.iter().map(|n| port(n)).collect::<BTreeSet<_>>();
    let mut ifaces: Vec<String> = six.ifaces.iter().map(|(n, i)| {
        let adresses: BTreeSet<_> = i.adresses.iter().collect();
        format!("{:?}", (port(n), adresses, &i.auto, i.notes.iter().collect::<BTreeSet<_>>()))
    }).collect();
    let mut routes: Vec<String> = six.routes.iter().map(|r| format!("{:?}", (r.on, reseau6(r.net, r.len), r.gw, if r.ifc.is_empty() { String::new() } else { port(&r.ifc) }, r.blackhole, r.distance))).collect();
    ifaces.sort();
    routes.sort();
    let (mut regles, mut flous) = (vec![], vec![]);
    for r in &six.rules {
        let b = &r.base;
        let (s, d, v) = (o.bout(&r.src, r.src_neg), o.bout(&r.dst, r.dst_neg), o.service(&b.svc));
        if b.on && (s.flou || d.flou || v.flou) {
            flous.push(r.id());
        }
        // Un service qui vaut tout rend les autres inutiles.
        let services = (v.tout, if v.tout { vec![] } else { v.l }, v.flou);
        // Conditions que la conversion ne reprend pas : un horaire ou un utilisateur changé compte aussi.
        let conditions: BTreeSet<String> = b.criteres.iter().map(|c| format!("{:?}", (&c.cle, &c.vals, c.ou, c.cote))).chain(b.flags.iter().filter(|f| f.sev != "info").map(|f| f.msg.clone()))
            .chain(b.qui.iter().map(|q| format!("{q:?}"))).chain(b.route.clone()).chain(b.admis.iter().cloned()).collect();
        let interieur = (b.on, b.pass, b.vide, b.via_ipsec, ports(&b.sif), ports(&b.dif), conditions);
        regles.push((r.id(), empreinte(format!("{:?}", (valeur(&s), s.flou, valeur(&d), d.flou, services, interieur)))));
    }
    let objets = six.addr.values().map(|a| match &a.genre {
        Genre6::Fqdn(f) => f.to_lowercase(),
        g => format!("{g:?}"),
    }).chain(six.svc.values().map(|s| format!("{:?}", (&s.atoms, &s.why)))).collect();
    Empreinte { etat: six.etat, ifaces, routes, regles, flous, objets }
}
fn mot(e: Etat6) -> &'static str {
    match e {
        Etat6::Actif => "actif",
        Etat6::Inactif => "coupé",
        Etat6::Doute => "inconnu",
    }
}
/// Règles entre le début et la fin communs aux deux listes.
fn milieu(a: &[(String, u64)], b: &[(String, u64)]) -> Option<String> {
    let debut = a.iter().zip(b).take_while(|(x, y)| x.1 == y.1).count();
    let (a, b) = (&a[debut..], &b[debut..]);
    let fin = a.iter().rev().zip(b.iter().rev()).take_while(|(x, y)| x.1 == y.1).count();
    let (a, b) = (&a[..a.len() - fin], &b[..b.len() - fin]);
    let noms = |l: &[(String, u64)]| {
        let l: Vec<String> = l.iter().map(|x| x.0.clone()).collect();
        if l.is_empty() { "aucune".into() } else { format!("{}{}", premiers(&l, 8), if l.len() > 8 { "…" } else { "" }) }
    };
    (!a.is_empty() || !b.is_empty()).then(|| format!("règles, ou leur ordre (avant : {} ; après : {})", noms(a), noms(b)))
}

/// Vrai si les deux parties IPv6 valent la même chose. Pour les retouches, qui ne doivent pas y toucher.
pub(crate) fn memes(a: &Ir, b: &Ir) -> bool {
    let e = |ir: &Ir| ir.six.as_deref().map(|x| empreinte_de(ir, x, &str::to_string)).map(|e| (e.etat, e.ifaces, e.routes, e.regles, e.objets));
    e(a) == e(b)
}

/// Écarts entre les parties IPv6. `a` et `b` : confs telles que lues, avant `completer6`. `ports` : interfaces de `a`, puis
/// leur nom dans `b`. Un écart, ou IPv6 d'un seul côté, commence par `RISQUE`, pour que la commande rende 2.
///
/// Pas appelée pour une conversion FortiGate vers FortiGate : `compare/criteres.rs` y regarde déjà IPv6.
pub fn comparer(a: &Ir, b: &Ir, ports: &HashMap<String, String>) -> Vec<Point> {
    let p = |msg: String| point("manual", "IPv6", format!("{RISQUE}{msg}"));
    let (x, y) = match (a.six.as_deref(), b.six.as_deref()) {
        (None, None) => return vec![],
        (Some(x), Some(y)) => (empreinte_de(a, x, &|n| ports.get(n).map_or(n, String::as_str).to_string()), empreinte_de(b, y, &str::to_string)),
        (x, _) => return vec![p(format!("partie IPv6 présente seulement dans {} conf, à comparer à la main.", if x.is_some() { "l'ancienne" } else { "la nouvelle" }))],
    };
    let mut quoi = vec![];
    if x.etat != y.etat {
        quoi.push(format!("état d'IPv6 ({}, puis {})", mot(x.etat), mot(y.etat)));
    }
    quoi.extend(milieu(&x.regles, &y.regles));
    if x.ifaces != y.ifaces {
        quoi.push("adresses des interfaces".into());
    }
    if x.routes != y.routes {
        quoi.push("routes".into());
    }
    let mut o = vec![];
    if !quoi.is_empty() {
        o.push(p(format!("partie IPv6 différente, à comparer à la main : {}. Rien ne dit ici si un accès s'ouvre ou se ferme.", quoi.join(", "))));
    } else if x.objets != y.objets {
        o.push(point("verify", "IPv6", "Objets ou services IPv6 différents, sans effet sur les règles IPv6 lues."));
    }
    if !(x.flous.is_empty() && y.flous.is_empty()) {
        let noms = |l: &[String]| if l.is_empty() { "aucune".into() } else { premiers(l, 8) };
        o.push(p(format!("règles IPv6 avec un élément illisible (avant : {} ; après : {}). Deux textes égaux ne prouvent pas le même accès : à comparer à la main.", noms(&x.flous), noms(&y.flous))));
    }
    o
}

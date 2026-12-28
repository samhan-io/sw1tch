//! Contrôle du résultat : relit les deux fichiers produits (ACL et étapes), puis rejoue des connexions
//! et des flux d'essai. Côté source, les droits sont recalculés ici depuis la conf lue, sans les
//! fonctions qui ont servi à écrire. Reste commun : la lecture du fichier FortiGate.

use super::acl::{apres, bornes, relire, Acl, Flux};
use super::lit::{adresses, services, Brut, Politique, Sens};
use super::{nom, texte_terme, ELARGI};
use crate::acces::{Identite, Sources, VpnSsl};
use crate::modele::{marque, Ir, Marque};
use crate::outils::*;
use crate::utilisateurs::{termes_acces, Terme};
use std::collections::HashSet;

/* ---------- côté cible : ce que disent les étapes ---------- */

#[derive(Debug, PartialEq)]
enum Si {
    Toujours,
    Groupe(String),
    Compte(String),
}
#[derive(Debug)]
struct Branche {
    si: Si,
    /// Une vérification précède : réseau d'origine ou contrôle du poste.
    limitee: bool,
    ouvre: bool,
    /// ACL données par cette branche seulement, avec le groupe qui y donne droit.
    acl: Vec<(Option<Si2>, Vec<String>)>,
}
#[derive(Debug, Default)]
struct Suite {
    objet: String,
    refuses: Vec<String>,
    communes: Vec<String>,
    droits: Vec<(Si2, Vec<String>)>,
    branches: Vec<Branche>,
}
/// Groupe (sinon compte), et son nom.
type Si2 = (bool, String);

fn entre<'a>(l: &'a str, a: &str, b: &str) -> Option<&'a str> {
    l.split_once(a)?.1.split_once(b).map(|x| x.0)
}
fn liste(l: &str) -> Vec<String> {
    l.rsplit(" : ").next().unwrap_or("").split(", ").map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
}
fn condition(l: &str) -> Option<Si> {
    if l.starts_with("sans condition") {
        return Some(Si::Toujours);
    }
    entre(l, "memberOf}] contains \"", "\"").map(|d| Si::Groupe(d.to_lowercase())).or_else(|| entre(l, "username}]] == \"", "\"").map(|n| Si::Compte(n.to_lowercase())))
}
/// Relit la partie « Politique d'accès » des étapes.
fn lire_etapes(t: &str) -> Vec<Suite> {
    #[derive(PartialEq)]
    enum Ou {
        Rien,
        Refus,
        Communes,
        Droits,
        Portail,
    }
    let (mut o, mut ou, mut qui): (Vec<Suite>, Ou, Option<Si2>) = (vec![], Ou::Rien, None);
    let corps = t.split_once("Politique d'accès, dans l'éditeur visuel").map_or("", |x| x.1).split(". Appliquer la politique").next().unwrap_or("");
    for l in corps.lines() {
        let x = l.trim();
        if l.starts_with("  ") && !l.starts_with("   ") {
            (ou, qui) = (Ou::Rien, None);
            if let Some(s) = entre(x, ") LDAP Auth sur ", " (").or_else(|| entre(x, ") RADIUS Auth sur ", " (")) {
                o.push(Suite { objet: s.into(), ..Default::default() });
            } else if x.contains(") Refuser d'abord") {
                ou = Ou::Refus;
            } else if x.contains("« ACL communes »") {
                ou = Ou::Communes;
            } else if x.contains(") LDAP Group Resource Assign") || x.contains(") Advanced Resource Assign pour") {
                ou = Ou::Droits;
            } else if x.contains(") Choix du portail") {
                ou = Ou::Portail;
            }
            continue;
        }
        let Some(s) = o.last_mut() else { continue };
        match ou {
            Ou::Rien => {}
            Ou::Refus => s.refuses.extend(x.split("username}]] == \"").skip(1).filter_map(|p| p.split('"').next()).map(str::to_lowercase)),
            Ou::Communes => if x.starts_with("Static ACL") { s.communes = liste(x) },
            Ou::Droits => {
                if let Some(d) = x.strip_prefix("« ").and_then(|d| d.strip_suffix(" »")) {
                    qui = Some((true, d.to_lowercase()));
                } else if let Some(Si::Compte(n)) = condition(x) {
                    qui = Some((false, n));
                } else if let (true, Some(q)) = (x.starts_with("Static ACL"), &qui) {
                    s.droits.push((q.clone(), liste(x)));
                }
            }
            Ou::Portail => {
                if x.split_once(". ").is_some_and(|(n, r)| chiffres(n) && (r.starts_with("groupe ") || r.starts_with("utilisateur "))) {
                    s.branches.push(Branche { si: Si::Toujours, limitee: false, ouvre: false, acl: vec![] });
                    continue;
                }
                let Some(b) = s.branches.last_mut() else { continue };
                if let Some(c) = condition(x) {
                    b.si = c;
                } else if x.starts_with("Étape « IP Subnet Match »") || x.starts_with("CONTRÔLE DU POSTE") {
                    b.limitee = true;
                } else if x.starts_with("Static ACL") {
                    let g = entre(x, "aussi membre de « ", " »").map(|d| (true, d.to_lowercase()));
                    b.acl.push((g.or_else(|| entre(x, "aussi « ", " »").map(|n| (false, n.to_lowercase()))), liste(x)));
                } else if let Some(v) = x.strip_prefix("-> ") {
                    b.ouvre = v.ends_with("Allow");
                }
            }
        }
    }
    o
}

/* ---------- comptes d'essai ---------- */

/// Un compte d'un serveur, avec ses groupes. `ok` : il remplit les limites de réseau et de poste.
struct Compte<'a> {
    serveur: &'a str,
    ldap: bool,
    dns: Vec<String>,
    nom: Option<String>,
    ok: bool,
    dit: String,
}
/// DN sans différence de casse ni d'espaces autour des virgules.
fn plat(dn: &str) -> String {
    dn.split(',').map(|p| p.split('=').map(str::trim).collect::<Vec<_>>().join("=")).collect::<Vec<_>>().join(",").to_lowercase()
}
fn passe(s: &Suite, c: &Compte) -> Option<Vec<String>> {
    let est = |x: &Si| match x {
        Si::Toujours => true,
        Si::Groupe(d) => c.dns.iter().any(|y| plat(d) == *y),
        Si::Compte(n) => c.nom.as_ref() == Some(n),
    };
    let porte = |(groupe, q): &Si2| est(&if *groupe { Si::Groupe(q.clone()) } else { Si::Compte(q.clone()) });
    if c.nom.as_ref().is_some_and(|n| s.refuses.contains(n)) {
        return None;
    }
    let b = s.branches.iter().find(|b| est(&b.si))?;
    if !b.ouvre || (b.limitee && !c.ok) {
        return None;
    }
    let mut o = s.communes.clone();
    for ((groupe, q), l) in &s.droits {
        if porte(&(*groupe, q.clone())) {
            o.extend(l.iter().cloned());
        }
    }
    for (g, l) in &b.acl {
        if g.as_ref().is_none_or(porte) {
            o.extend(l.iter().cloned());
        }
    }
    o.sort();
    o.dedup();
    Some(o)
}

/* ---------- côté source : les droits, recalculés ---------- */

fn membre(ir: &Ir, q: &Identite, c: &Compte) -> bool {
    termes_acces(ir, q.groupe, &q.nom, "").is_ok_and(|l| l.iter().any(|t| match t {
        Terme::Groupe { annuaire, dn, .. } => c.ldap && annuaire == c.serveur && c.dns.contains(&plat(dn)),
        Terme::Utilisateur { annuaire, nom } => c.ldap && annuaire == c.serveur && c.nom.as_ref() == Some(&nom.to_lowercase()),
        Terme::Tous { annuaire } => c.ldap && annuaire == c.serveur,
        Terme::TousRadius { serveur } => !c.ldap && serveur == c.serveur,
    }))
}
/// Identités dont les conditions d'entrée sont remplies : aucune, il n'entre pas.
fn admises<'a>(ir: &Ir, v: &VpnSsl, b: &'a Brut, c: &Compte) -> Vec<&'a Identite> {
    if c.nom.as_ref().is_some_and(|n| b.doubles.iter().chain(&b.eteints).any(|x| x.to_lowercase() == *n)) {
        return vec![];
    }
    let limite = |s: &Sources| s.inverse || !(s.noms.is_empty() || s.noms.iter().any(|n| n == "all"));
    let jamais = |s: &Sources| !s.inverse && !s.noms.is_empty() && s.noms.iter().all(|n| n == "none");
    let ouvre = |p: &str| v.portails.iter().find(|x| x.nom == p).is_some_and(|x| (x.tunnel || x.web) && (x.controles.is_empty() || c.ok));
    let mut o: Vec<&Identite> = vec![];
    for q in b.politiques.iter().filter(|p| p.accepte()).flat_map(|p| &p.qui) {
        if o.contains(&q) || !membre(ir, q, c) {
            continue;
        }
        let mut siennes = v.regles.iter().filter(|r| r.qui.contains(q)).peekable();
        let portail = if siennes.peek().is_none() { Some(&v.portail_defaut) } else {
            siennes.find(|r| {
                let methode = match r.methode.as_str() { "" | "any" => true, "ldap" => c.ldap, "radius" => !c.ldap, _ => false };
                // Ni certificat, ni domaine de connexion : la cible n'en vérifie aucun.
                r.royaume.is_empty() && !r.certificat_client && methode && !jamais(&r.sources) && (c.ok || !limite(&r.sources))
            }).map(|r| &r.portail)
        };
        if portail.is_some_and(|p| ouvre(p)) {
            o.push(q);
        }
    }
    o
}
fn dans(ir: &Ir, noms: &[String], a: i64, prof: usize) -> Option<bool> {
    let mut doute = noms.is_empty() || prof > 20;
    for n in noms.iter().filter(|_| prof <= 20) {
        let v = match (n.as_str(), ir.agrp.get(n), ir.addr.get(n).and_then(|x| x.ip())) {
            ("all", ..) => Some(true),
            ("none", ..) => Some(false),
            (_, Some(g), _) => if g.members.is_empty() { Some(false) } else { dans(ir, &g.members, a, prof + 1) },
            (_, None, Some((x, y))) => Some(x <= a && a <= y),
            _ => None,
        };
        match v {
            Some(true) => return Some(true),
            None => doute = true,
            _ => {}
        }
    }
    if doute { None } else { Some(false) }
}
fn sert(ir: &Ir, noms: &[String], f: &Flux, prof: usize) -> Option<bool> {
    let mut doute = noms.is_empty() || prof > 20;
    for n in noms.iter().filter(|_| prof <= 20) {
        let v = match (n.as_str(), ir.sgrp.get(n), ir.svc.get(n)) {
            ("ALL" | "any", ..) => Some(true),
            ("NONE", ..) => Some(false),
            (_, Some(g), _) => if g.members.is_empty() { Some(false) } else { sert(ir, &g.members, f, prof + 1) },
            (_, None, Some(s)) if s.why.is_none() => Some(s.atoms.as_ref().is_none_or(|l| l.iter().any(|x| x.p == f.p && x.a <= f.port && f.port <= x.b))),
            _ => None,
        };
        match v {
            Some(true) => return Some(true),
            None => doute = true,
            _ => {}
        }
    }
    if doute { None } else { Some(false) }
}
/// Par où sort une adresse, d'après la conf.
#[derive(Default)]
struct Sortie {
    /// `None` : la conf ne le dit pas. Vide de nom : route nulle.
    par: Option<Vec<String>>,
    raccorde: bool,
    /// Adresse privée que seule la route par défaut atteint : peut-être un réseau interne oublié.
    suspecte: bool,
}
fn sorties(ir: &Ir, b: &Brut, a: i64) -> Sortie {
    if ir.plages_ssl().iter().any(|v| v.0 <= a && a <= v.1) {
        return Sortie { par: Some(vec!["ssl.".into()]), raccorde: true, suspecte: false };
    }
    if b.routage_force {
        return Sortie::default();
    }
    let vives = || ir.ifaces.values().filter(|i| !i.off);
    let contient = |n: i64, l: i64| net_start(a, l) == net_start(n, l);
    let raccorde = vives().flat_map(|i| i.ip.iter().chain(&i.secondaires)).filter(|x| x.0 != 0 && contient(x.0, x.1)).map(|x| x.1).max();
    // Le préfixe le plus long, puis la plus petite distance.
    let route = ir.routes_lues().filter(|r| r.on && contient(r.net, r.len)).map(|r| (r.len, -r.distance)).max();
    if let Some(l) = raccorde.filter(|l| route.is_none_or(|r| *l >= r.0)) {
        let par = vives().filter(|i| i.ip.iter().chain(&i.secondaires).any(|x| x.0 != 0 && x.1 == l && contient(x.0, l))).map(|i| i.name.clone()).collect();
        return Sortie { par: Some(par), raccorde: true, suspecte: false };
    }
    if b.routage_partiel || ir.dynamique.present() || vives().any(|i| i.vrf != 0) {
        return Sortie::default();
    }
    let auto = || vives().filter(|i| i.wan && !i.dans_pont && (i.dhcp || i.pppoe.is_some())).map(|i| i.name.clone());
    let privee = crate::reseau::privee(a);
    let mut o = vec![];
    for r in ir.routes_lues().filter(|r| r.on && Some((r.len, -r.distance)) == route && contient(r.net, r.len)) {
        match (r.blackhole, ir.route_if(r)) {
            (true, _) => o.push(String::new()),
            (_, Some(i)) => o.push(i),
            _ => return Sortie::default(),
        }
    }
    if route.is_none_or(|r| r.0 == 0) {
        o.extend(auto());
    }
    if o.is_empty() {
        o = ir.wans();
        if privee || o.is_empty() {
            return Sortie::default();
        }
    }
    let suspecte = privee && route.is_none_or(|r| r.0 < 8) && o.iter().any(|i| (ir.wans().contains(i) && b.roles.get(i).is_none_or(|r| r == "wan")) || i == "virtual-wan-link");
    Sortie { par: Some(o), raccorde: false, suspecte }
}
/// La politique vise-t-elle ce flux ? `None` : le fichier lu ne permet pas de le dire.
fn vise(ir: &Ir, b: &Brut, p: &Politique, f: &Flux, s: &Sortie) -> Option<bool> {
    let non = |x: Option<bool>, n: bool| x.map(|x| x != n);
    let sortie = if p.sortie.iter().any(|x| x == "any") {
        // Une route nulle ne laisse passer personne, quelle que soit l'interface demandée.
        Some(!s.par.as_ref().is_some_and(|q| !q.is_empty() && q.iter().all(String::is_empty)))
    } else {
        let l: Vec<&String> = p.sortie.iter().flat_map(|n| b.zones.get(n).map_or(vec![n], |z| z.iter().collect())).collect();
        let est = |q: &String| l.iter().any(|n| *n == q || (q == "ssl." && n.starts_with("ssl.")));
        let connue = |n: &String| n.starts_with("ssl.") || ir.wans().contains(n) || ir.ifaces.get(n).is_some_and(|i| i.ip.is_some_and(|x| x.0 != 0) || !i.secondaires.is_empty()) || ir.routes_lues().any(|r| r.on && ir.route_if(r).as_ref() == Some(n));
        let dedans = || l.iter().any(|n| {
            let prive = ir.ifaces.get(n).is_some_and(|i| !i.dhcp && i.pppoe.is_none() && i.ip.is_some_and(|x| crate::reseau::privee(x.0)));
            !n.starts_with("ssl.") && n.as_str() != "virtual-wan-link" && match b.roles.get(*n) { Some(r) => r != "wan", None => prive || !ir.wans().contains(n) }
        });
        match &s.par {
            None => None,
            // Route oubliée ou vraie sortie vers Internet : ni ouvrir, ni perdre un refus.
            Some(q) if s.suspecte => if q.iter().any(est) || p.sortie.is_empty() || dedans() { None } else { Some(false) },
            Some(q) if !q.is_empty() && q.iter().all(est) => Some(true),
            Some(q) if q.iter().any(est) => None,
            Some(_) if !s.raccorde && (p.sortie.is_empty() || !l.iter().all(|n| connue(n))) => None,
            _ => Some(false),
        }
    };
    let l = [non(dans(ir, &p.src, f.src, 0), p.src_neg), non(dans(ir, &p.dst, f.dst, 0), p.dst_neg), non(sert(ir, &p.svc, f, 0), p.svc_neg), sortie];
    if l.contains(&Some(false)) { Some(false) } else if l.contains(&None) { None } else { Some(true) }
}

/* ---------- comparaison ---------- */

/// Un compte, les politiques qui le visent dans la source, et ses ACL sur la cible s'il entre.
type Cas<'a> = (&'a Compte<'a>, Vec<bool>, Option<Vec<String>>);

/// `ecrites` : ACL voulues. `sorties_acl` : pour chaque politique, son ACL et si un écart y est déjà signalé.
/// `serveurs` : nom dans la source, annuaire LDAP ou non, objet de la cible.
pub fn essayer(ir: &Ir, v: &VpnSsl, b: &Brut, fichiers: [&str; 2], ecrites: &[Acl], sorties_acl: &[(String, bool)], serveurs: &[(String, bool, String)]) -> (usize, Vec<Marque>) {
    let mut m = vec![];
    let faux = |m: &mut Vec<Marque>, e: String| marque(m, "manual", format!("{ELARGI} possible : {e}. Ne pas charger le fichier."));
    let acls = match relire(fichiers[0]) {
        Ok(l) if l.len() == ecrites.len() && l.iter().zip(ecrites).all(|(a, b)| a.nom == b.nom && a.entrees == b.entrees) => l,
        Ok(_) => {
            faux(&mut m, "les ACL relues ne sont pas celles voulues".into());
            return (0, m);
        }
        Err(e) => {
            faux(&mut m, e);
            return (0, m);
        }
    };
    let suites = lire_etapes(fichiers[1]);
    if suites.len() != serveurs.len() || !suites.iter().zip(serveurs).all(|(s, x)| s.objet == x.2 && s.communes.contains(&super::acl::FINALE.to_string())) {
        faux(&mut m, "les étapes relues ne donnent pas le refus final à chaque serveur".into());
        return (0, m);
    }
    let actives: Vec<(usize, &Politique)> = b.politiques.iter().enumerate().filter(|x| x.1.active()).collect();
    // Comptes : sans groupe, avec un groupe ou un nom cité, puis par deux. Chacun avec et sans les limites remplies.
    let mut comptes: Vec<Compte> = vec![];
    for (s, ldap, _) in serveurs {
        let mut traits: Vec<Terme> = vec![];
        for q in actives.iter().flat_map(|p| &p.1.qui) {
            for t in termes_acces(ir, q.groupe, &q.nom, "").unwrap_or_default() {
                if *ldap && matches!(&t, Terme::Groupe { annuaire, .. } | Terme::Utilisateur { annuaire, .. } if annuaire == s) && !traits.contains(&t) {
                    traits.push(t);
                }
            }
        }
        let mut doubles: Vec<&String> = b.doubles.iter().chain(&b.eteints).filter(|n| super::ecrivable(n)).collect();
        doubles.sort();
        traits.extend(doubles.into_iter().take(20).map(|n| Terme::Utilisateur { annuaire: s.clone(), nom: n.clone() }));
        let mut ens: Vec<Vec<&Terme>> = vec![vec![]];
        ens.extend(traits.iter().map(|t| vec![t]));
        for (i, x) in traits.iter().enumerate() {
            ens.extend(traits[i + 1..].iter().filter(|y| !matches!((x, y), (Terme::Utilisateur { .. }, Terme::Utilisateur { .. }))).map(|y| vec![x, y]));
        }
        for l in ens {
            let dns: Vec<String> = l.iter().filter_map(|t| match t { Terme::Groupe { dn, .. } => Some(plat(dn)), _ => None }).collect();
            let qui = l.iter().find_map(|t| match t { Terme::Utilisateur { nom, .. } => Some(nom.to_lowercase()), _ => None });
            let dit = if l.is_empty() { format!("un compte sans groupe de « {} »", nom(s)) } else { l.iter().map(|t| texte_terme(t)).collect::<Vec<_>>().join(" + ") };
            for ok in [true, false] {
                comptes.push(Compte { serveur: s, ldap: *ldap, dns: dns.clone(), nom: qui.clone(), ok, dit: dit.clone() });
            }
        }
    }
    let pools: Vec<Iv> = ir.plages_ssl();
    let ip = |f: fn(&Politique) -> &Vec<String>| actives.iter().flat_map(|p| adresses(ir, f(p.1)).0).collect::<Vec<_>>();
    let mut srcs: Vec<i64> = bornes(&[ip(|p| &p.src), pools.clone()].concat(), 0, MAX).into_iter().filter(|&a| pools.iter().any(|v| v.0 <= a && a <= v.1)).collect();
    if srcs.is_empty() {
        srcs.push(0);
    }
    let reseaux = ir.ifaces.values().flat_map(|i| i.ip.iter().chain(&i.secondaires).copied().collect::<Vec<_>>()).chain(ir.routes_lues().map(|r| (r.net, r.len))).filter(|x| x.0 != 0 && x.1 > 0);
    let reseaux: Vec<Iv> = reseaux.take(500).map(|(a, l)| (net_start(a, l), net_start(a, l) + taille(l) - 1)).collect();
    let mut dsts = bornes(&[ip(|p| &p.dst), reseaux].concat(), 0, MAX);
    dsts.extend(["203.0.113.77", "8.8.8.8", "10.254.253.252", "192.168.253.252"].iter().filter_map(|x| ip2n(x)));
    let mut svcs: Vec<(i64, i64)> = vec![(1, 8), (47, 0), (6, 9), (17, 9)];
    for p in &actives {
        for a in services(ir, &p.1.svc).0.into_iter().flatten() {
            svcs.extend(bornes(&[(a.a, a.b)], 0, 65535).into_iter().map(|x| (a.p, x)));
        }
    }
    for l in [&mut srcs, &mut dsts] {
        l.sort();
        l.dedup();
    }
    svcs.sort();
    svcs.dedup();
    // Deux comptes aux mêmes droits des deux côtés donnent les mêmes essais.
    let mut cas: Vec<Cas> = vec![];
    let mut vus = HashSet::new();
    for c in &comptes {
        let i = serveurs.iter().position(|s| s.0 == c.serveur && s.1 == c.ldap).unwrap_or(0);
        let cible = passe(&suites[i], c);
        let ad = admises(ir, v, b, c);
        let vaut: Vec<bool> = actives.iter().map(|(_, p)| !ad.is_empty() && (p.refuse_tous() || p.qui.iter().any(|q| if p.sens == Sens::Accepte { ad.contains(&q) } else { membre(ir, q, c) }))).collect();
        if vus.insert((vaut.clone(), cible.clone())) {
            cas.push((c, vaut, cible));
        }
    }
    let mut partiel = false;
    loop {
        let l = [cas.len(), srcs.len(), dsts.len(), svcs.len()];
        if l.iter().fold(actives.len().max(1), |a, &x| a.saturating_mul(x.max(1))) <= 4_000_000 || l.iter().all(|&n| n <= 2) {
            break;
        }
        partiel = true;
        // Une valeur sur deux, dans la liste la plus longue.
        let mut k = 0;
        let mut un = || { k += 1; k % 2 == 1 };
        match (0..4).max_by_key(|&i| l[i]) {
            Some(0) => cas.retain(|_| un()),
            Some(1) => srcs.retain(|_| un()),
            Some(2) => dsts.retain(|_| un()),
            _ => svcs.retain(|_| un()),
        }
    }
    let (mut n, mut connus, mut neufs, mut perdus, mut ex) = (0usize, 0usize, 0usize, 0usize, vec![]);
    for &dst in &dsts {
        let par_ou = sorties(ir, b, dst);
        for &src in &srcs {
            for &(p, port) in &svcs {
                let f = Flux { src, dst, p, port };
                let lus: Vec<Option<bool>> = actives.iter().map(|x| vise(ir, b, x.1, &f, &par_ou)).collect();
                for (c, vaut, cible) in &cas {
                    n += 1;
                    // Un élément illisible : une autorisation ne vaut pas, un refus vaut.
                    let avant = (0..actives.len()).filter(|&k| vaut[k]).find(|&k| match (actives[k].1, lus[k]) {
                        (q, Some(x)) => x && !(q.sens == Sens::Accepte && (q.horaire != "always" || q.fin != crate::lit_fgt::Fin::Aucune)),
                        (q, None) => q.sens == Sens::Refuse,
                    });
                    let permis = avant.is_some_and(|k| actives[k].1.sens == Sens::Accepte);
                    let (passe, par) = cible.as_ref().map_or((false, None), |l| apres(&acls, l, &f));
                    if passe && !permis {
                        // Une politique déjà signalée explique l'écart ; sinon l'outil s'est trompé.
                        let explique = avant.is_some_and(|k| sorties_acl[actives[k].0].1) || par.is_some_and(|a| sorties_acl.iter().any(|x| x.1 && x.0 == a));
                        if explique {
                            connus += 1;
                        } else {
                            neufs += 1;
                            if ex.len() < 5 {
                                ex.push(format!("{} de {}", f.texte(), c.dit));
                            }
                        }
                    } else if permis && !passe {
                        perdus += 1;
                    }
                }
            }
        }
    }
    if neufs > 0 {
        marque(&mut m, "manual", format!("{ELARGI} : {neufs} flux d'essai passent alors que la source les refuse. Exemples : {}. Ne pas charger le fichier.", ex.join(" ; ")));
    }
    if connus > 0 {
        marque(&mut m, "verify", format!("{connus} flux d'essai passent alors que la source les refuse, tous à cause de politiques déjà signalées plus haut."));
    }
    if perdus > 0 {
        marque(&mut m, "verify", format!("{perdus} flux d'essai permis par la source sont refusés : services non écrits, conditions d'entrée ou politiques plus strictes, voir plus haut."));
    }
    if partiel {
        marque(&mut m, "verify", "Conf trop grande pour essayer tous les flux : contrôle partiel.");
    }
    if comptes.is_empty() {
        marque(&mut m, "verify", "Aucune identité reprise : aucun flux à essayer.");
    } else if neufs + connus == 0 {
        marque(&mut m, "info", "Aucun flux d'essai refusé par la source ne passe, si les étapes sont suivies à la lettre.");
    }
    marque(&mut m, "info", "Essais par échantillon, en IPv4, d'après les ACL et les étapes écrites. Non couverts : ce que l'annuaire répond vraiment (groupe principal, casse), les signets, les comptes locaux, les réglages faits à la main, et une erreur de lecture du fichier d'origine : les interfaces, les routes et les objets lus sont les mêmes que pour la conversion, seul le calcul est refait.");
    (n, m)
}

#[cfg(test)]
mod essais {
    use super::*;

    type Faire<'a> = &'a dyn Fn(&str, &str) -> (String, String);

    /// Rejoue l'exemple avec des fichiers abîmés exprès : le contrôle doit le voir, sans explication toute prête.
    fn abime(faire: impl Fn(&str, &str) -> (String, String)) -> String {
        let t = include_str!("../../exemples/fortigate-vpn-ssl.txt").replace("set dstaddr \"extranet\"", "set dstaddr \"srv-commun\"");
        let (ir, b) = (crate::lit_fgt::lire(&t, ""), super::super::lit::lire(&t, ""));
        let r = super::super::convertir(&t, "").unwrap();
        let (c, e) = faire(&r.fichiers[0].texte, &r.fichiers[1].texte);
        let ecrites = relire(&c).unwrap();
        let sorties: Vec<(String, bool)> = b.politiques.iter().map(|p| (format!("vpn_p{}", p.id), false)).collect();
        let serveurs = [("annuaire".to_string(), true, "vpn_ldap_annuaire".to_string()), ("jetons".into(), false, "vpn_radius_jetons".into())];
        essayer(&ir, ir.acces.fgt.as_ref().unwrap(), &b, [&c, &e], &ecrites, &sorties, &serveurs).1.iter().map(|m| m.msg.clone() + "\n").collect()
    }
    fn change(t: &str, a: &str, b: &str) -> String {
        assert!(t.contains(a), "{a} absent : {t}");
        t.replacen(a, b, 1)
    }

    #[test]
    fn le_controle_voit_les_erreurs() {
        let bon = abime(|c, e| (c.into(), e.into()));
        assert!(!bon.contains("Ne pas charger") && bon.contains("Aucun flux d'essai refusé"), "{bon}");
        let cas: [(&str, Faire); 5] = [
            ("destination perdue", &|c, e| (change(c, "            dst-subnet 10.30.0.10/32\n", ""), e.into())),
            ("refus perdu", &|c, e| (c.into(), change(e, "Static ACL : vpn_p5, ", "Static ACL : "))),
            ("droit d'un autre groupe", &|c, e| (c.into(), change(e, "Static ACL : vpn_p5, vpn_p20", "Static ACL : vpn_p5, vpn_p10, vpn_p20"))),
            ("refus final retiré de la liste", &|c, e| (c.into(), change(e, "Static ACL : vpn_refus_final", "Static ACL : vpn_p10"))),
            ("portail ouvert à tous", &|c, e| (c.into(), change(e, "expr { [mcget {session.ldap.last.attr.memberOf}] contains \"cn=compta,ou=groupes,dc=example,dc=com\" }", "sans condition : tous"))),
        ];
        for (quoi, f) in cas {
            let r = abime(f);
            // Un portail ouvert sans droit ne laisse rien passer : les ACL refusent, il n'y a rien à signaler.
            assert_eq!(r.contains("Ne pas charger"), quoi != "portail ouvert à tous", "{quoi} : {r}");
        }
    }
}

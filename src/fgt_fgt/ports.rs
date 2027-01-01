//! Ports : table de correspondance, ports absents du nouvel équipement, et renommage de chaque référence.

use super::arbre::*;
use super::refs::{cite_iface, cite_objet, connue, de_regles, entree_iface, nomme_objet, texte_libre, CREATEURS};
use super::{endroit, lister, Journal};
use crate::cible::{Avis, Cible};
use crate::modele::{LigneIface, RISQUE};
use crate::outils::{cidr, n2ip, premiers, uniq};
use std::collections::{HashMap, HashSet};

/// Un port réel : ni VLAN, ni agrégat, ni tunnel. Un commutateur matériel en est un pour les règles.
fn physique(e: &Bloc, crees: &HashSet<String>) -> bool {
    let genre = e.val("type");
    ["", "physical", "hard-switch"].contains(&genre.as_str()) && e.get("vlanid").is_none() && !crees.contains(&e.nom) && !interne(&e.nom)
}
pub(crate) fn interne(n: &str) -> bool {
    ["ssl.", "naf.", "l2t."].iter().any(|p| n.starts_with(p))
}
/// Interfaces nées dans une autre section (tunnel, lien entre VDOM…), et section qui les crée.
pub(crate) fn creees(c: &Conf) -> HashMap<String, String> {
    let mut o = HashMap::new();
    for (_, s) in c.sections().filter(|x| CREATEURS.contains(&x.1.nom.as_str())) {
        for e in s.entrees() {
            if s.nom == "system vdom-link" {
                o.extend(["0", "1"].map(|k| (format!("{}{k}", e.nom), s.nom.clone())));
            } else {
                o.insert(e.nom.clone(), s.nom.clone());
            }
        }
    }
    o
}
/// Tous les endroits qui citent chaque interface.
fn citations(c: &Conf) -> HashMap<String, Vec<Lieu>> {
    let mut o: HashMap<String, Vec<Lieu>> = HashMap::new();
    for (v, s) in c.sections() {
        visiter(s, &Lieu::racine(v), &mut |l, b| {
            if b.edit && l.sec != "system interface" && entree_iface(&l.sec) && !CREATEURS.contains(&l.sec.as_str()) {
                o.entry(b.nom.clone()).or_default().push(l.clone());
            }
            for r in b.reglages().filter(|r| r.verbe != "unset" && cite_iface(&l.sec, &r.cle)) {
                r.vals.iter().for_each(|x| o.entry(x.0.clone()).or_default().push(l.clone()));
            }
        });
    }
    o
}
/// Ce qui cite ces interfaces, y compris à travers un VLAN ou un agrégat posé dessus.
fn dependants(noms: &[String], cit: &HashMap<String, Vec<Lieu>>) -> Vec<Lieu> {
    let (mut a_voir, mut vus, mut o) = (noms.to_vec(), HashSet::new(), vec![]);
    while let Some(n) = a_voir.pop() {
        if !vus.insert(n.clone()) {
            continue;
        }
        for l in cit.get(&n).into_iter().flatten() {
            if ["system interface", "vpn ipsec phase1-interface", "system switch-interface", "system zone", "system ipsec-aggregate", "system gre-tunnel", "system vxlan"].contains(&l.sec.as_str()) {
                a_voir.push(l.entree().to_string());
            }
            if !o.iter().any(|x: &Lieu| x.chemin == l.chemin && x.vdom == l.vdom) {
                o.push(l.clone());
            }
        }
    }
    o
}

pub(crate) struct Ports {
    /// Renommages retenus.
    pub table: HashMap<String, String>,
    pub avis: Vec<Avis>,
    /// Ports d'origine sans usage, non écrits.
    pub oublies: Vec<String>,
}

/// Zones de chaque VDOM.
fn zones(c: &Conf) -> HashSet<(String, String)> {
    c.sections().flat_map(|(v, s)| {
        let l: Vec<&Bloc> = match s.nom.as_str() {
            "system zone" => s.entrees().collect(),
            "system sdwan" | "system virtual-wan-link" => s.blocs().filter(|b| b.nom == "zone").flat_map(|b| b.entrees()).collect(),
            _ => vec![],
        };
        l.into_iter().map(move |e| (v.to_string(), e.nom.clone()))
    }).collect()
}

/// Contrôle la table, et retire les ports que le nouvel équipement n'a pas.
pub(crate) fn preparer(c: &mut Conf, lignes: &[LigneIface], cible: Option<&Cible>, j: &mut Journal) -> Ports {
    let crees: HashSet<String> = creees(c).into_keys().collect();
    liberer_fortilink(c, lignes, cible, j);
    let cit = citations(c);
    let entrees = || c.nommees("system interface").flat_map(|(_, s)| s.entrees());
    let mut noms: Vec<String> = uniq(entrees().map(|e| e.nom.clone()).chain(crees.iter().filter(|n| cit.contains_key(*n)).cloned()));
    let zones: HashSet<String> = c.sections().flat_map(|(_, s)| match s.nom.as_str() {
        "system zone" => s.entrees().map(|e| e.nom.clone()).collect::<Vec<_>>(),
        "system sdwan" | "system virtual-wan-link" => s.blocs().filter(|b| b.nom == "zone").flat_map(|b| b.entrees()).map(|e| e.nom.clone()).chain(["virtual-wan-link".into()]).collect(),
        _ => vec![],
    }).collect();
    // Cité par une règle mais défini nulle part : un port, peut-être, d'une conf incomplète.
    let inconnus: Vec<String> = uniq(cit.keys().filter(|n| !n.is_empty() && *n != "any" && n.parse::<f64>().is_err() && !noms.contains(n) && !zones.contains(*n) && !crees.contains(*n) && !interne(n)).cloned());
    let utile = |e: &Bloc| cit.contains_key(&e.nom) || cidr(&e.val("ip")).is_some_and(|x| x.0 != 0) || ["dhcp", "pppoe"].contains(&e.val("mode").as_str()) || e.est("dedicated-to", "management")
        || e.blocs().any(|b| (b.nom == "ipv6" && (b.get("ip6-address").is_some_and(|r| !r.a("::/0")) || b.get("ip6-mode").is_some())) || (b.nom == "secondaryip" && !b.fils.is_empty()));
    let reels: Vec<(String, bool)> = uniq(entrees().filter(|e| physique(e, &crees)).map(|e| e.nom.clone())).into_iter().map(|n| { let u = entrees().any(|e| e.nom == n && utile(e)); (n, u) }).chain(inconnus.iter().map(|n| (n.clone(), true))).collect();
    noms.extend(inconnus.iter().cloned());
    let oisif = |n: &str| reels.iter().any(|r| r.0 == n && !r.1);

    let mut avis: Vec<Avis> = vec![];
    let mut refuser = |iface: &str, msg: String, deps: &[Lieu], j: &mut Journal| {
        avis.push(Avis { iface: iface.into(), sev: "manual", msg: msg.clone(), bloquant: true, point: true });
        let suite = if deps.is_empty() { String::new() } else { format!(" En dépendent : {}.", lister(deps)) };
        j.point("manual", format!("Interface {iface}"), format!("{RISQUE}{msg}{suite}"));
        deps.iter().for_each(|l| j.marquer(l, "manual", format!("Port « {iface} » à régler sur le nouvel équipement.")));
    };
    // 1. Table donnée par l'utilisateur.
    let mut table: Vec<(String, String)> = vec![];
    let mut sans_effet = vec![];
    for l in lignes.iter().filter(|l| !l.src.is_empty()) {
        if !noms.contains(&l.src) {
            sans_effet.push(l.src.clone());
            continue;
        }
        if let Some(x) = cidr(&l.ip).filter(|x| x.0 != 0) {
            let lue = entrees().filter(|e| e.nom == l.src).find_map(|e| cidr(&e.val("ip")));
            if lue.is_none_or(|y| y != x) {
                j.point("verify", format!("Interface {}", l.src), format!("L'adresse {}/{} du tableau n'est pas celle de la conf : seul le nom du port sert ici, l'adresse lue est gardée.", n2ip(x.0), x.1));
            }
        }
        if !l.dst.is_empty() && l.dst != l.src && !table.iter().any(|t| t.0 == l.src) {
            table.push((l.src.clone(), l.dst.clone()));
        }
    }
    if !sans_effet.is_empty() {
        j.point("verify", "Tableau des interfaces", format!("Absentes de la conf lue, donc sans effet : {}. Vérifier l'orthographe.", premiers(&sans_effet, 12)));
    }
    // Deux interfaces ne finissent jamais sous le même nom : leurs règles se mélangeraient.
    let mut k = 0;
    while k < table.len() {
        let (src, dst) = table[k].clone();
        let autre = table.iter().enumerate().find(|(i, t)| *i < k && t.1 == dst).map(|x| x.1.0.clone())
            .or_else(|| (noms.contains(&dst) && !oisif(&dst) && !table.iter().any(|t| t.0 == dst)).then(|| dst.clone()))
            .or_else(|| zones.contains(&dst).then(|| dst.clone()));
        match autre {
            Some(a) => {
                table.remove(k);
                let quoi = if a == dst { "est déjà le nom d'une autre interface ou d'une zone de la conf, qui garde ce nom".to_string() } else { format!("est déjà donné à « {a} »") };
                refuser(&src, format!("Nom cible « {dst} » refusé : il {quoi}. « {src} » garde son nom. Donner un port différent à chaque interface."), &dependants(std::slice::from_ref(&src), &cit), j);
                k = 0;
            }
            None => k += 1,
        }
    }
    // Les deux bouts d'un lien entre VDOM tirent leur nom du lien : ils se renomment ensemble, ou pas du tout.
    for lien in uniq(c.nommees("system vdom-link").flat_map(|(_, s)| s.entrees()).map(|e| e.nom.clone())) {
        let bouts = ["0", "1"].map(|k| format!("{lien}{k}"));
        let neufs = bouts.clone().map(|b| table.iter().find(|t| t.0 == b).map(|t| t.1.clone()));
        let juste = match &neufs { [None, None] => true, [Some(a), Some(b)] => a.strip_suffix('0').is_some_and(|x| !x.is_empty() && b.strip_suffix('1') == Some(x)), _ => false };
        if !juste {
            table.retain(|t| !bouts.contains(&t.0));
            refuser(&bouts[0], format!("Lien entre VDOM « {lien} » : ses deux bouts portent son nom, suivi de 0 et de 1. Ils gardent leur nom. Donner aux deux le même nouveau nom, suivi de 0 et de 1."), &[], j);
        }
    }
    // 2. Ports absents du nouvel équipement.
    let mut absents: HashSet<String> = HashSet::new();
    let mut oublies: Vec<String> = vec![];
    for (n, util) in &reels {
        let choisi = table.iter().find(|t| t.0 == *n).map(|t| t.1.clone());
        if !util && choisi.is_none() && table.iter().any(|t| t.1 == *n) {
            oublies.push(n.clone());
            continue;
        }
        let Some(cb) = cible else { continue };
        let vers = choisi.clone().unwrap_or(n.clone());
        if cb.port(&vers).is_some() || cb.zones.iter().any(|z| z.0 == vers) {
            continue;
        }
        if !util {
            oublies.push(n.clone());
            continue;
        }
        let ou = cb.modele.as_ref().map_or("dans la conf cible".to_string(), |m| format!("sur le modèle {m}"));
        let msg = match &choisi {
            Some(d) => format!("Port « {d} » absent {ou}."),
            None => format!("Aucun port choisi, et « {n} » n'existe pas {ou}. Son réglage n'est pas écrit, et l'import refusera ce qui le cite : indiquer son port."),
        };
        refuser(n, msg, &dependants(std::slice::from_ref(n), &cit), j);
        if choisi.is_none() {
            absents.insert(n.clone());
        }
    }
    if !inconnus.is_empty() && cible.is_none() {
        j.point("verify", "Interfaces", format!("Citées, mais définies nulle part dans la conf lue : {}. Elles doivent exister sur le nouvel équipement.", premiers(&{ let mut l = inconnus.clone(); l.sort(); l }, 12)));
    }
    if cible.is_none() {
        j.point("verify", "Équipement cible", "Ni conf ni modèle du nouvel équipement : ses ports ne sont pas contrôlés. Donner l'un ou l'autre, sauf s'il est du même modèle.");
    }
    if !oublies.is_empty() {
        j.point("info", "Interfaces", format!("Ports sans usage dans la conf lue, non écrits : {}.", premiers(&oublies, 40)));
    }
    // Le réglage d'un port qui n'existe pas créerait une interface fausse.
    for (vdom, s) in c.sections_mut().filter(|x| x.1.nom == "system interface") {
        s.fils.retain(|e| {
            let Elt::B(b) = e else { return true };
            let ote = absents.contains(&b.nom) || oublies.contains(&b.nom);
            if ote {
                j.retire(&vdom, &format!("system interface|{}", b.nom), "*");
            }
            !ote
        });
    }
    Ports { table: table.into_iter().collect(), avis, oublies }
}

/// L'agrégat FortiLink du nouvel équipement a ses propres ports : ceux de l'ancien n'y sont pas imposés.
fn liberer_fortilink(c: &mut Conf, lignes: &[LigneIface], cible: Option<&Cible>, j: &mut Journal) {
    let Some(cb) = cible else { return };
    for (vdom, s) in c.sections_mut().filter(|x| x.1.nom == "system interface") {
        for e in s.entrees_mut().filter(|e| e.est("fortilink", "enable")) {
            let manque = e.get("member").is_some_and(|r| r.vals.iter().any(|m| cb.port(&m.0).is_none() && !lignes.iter().any(|l| l.src == m.0 && !l.dst.is_empty())));
            if manque {
                let l = e.val("member");
                e.oter("member");
                j.retire(&vdom, &format!("system interface|{}", e.nom), "member");
                j.point("verify", endroit(&vdom, "system interface", &e.nom), format!("FortiLink : ses ports ({l}) n'existent pas tous sur le nouvel équipement, ils ne sont pas repris. Y mettre les ports reliés aux FortiSwitch, s'il y en a."));
            }
        }
    }
}

/// Renomme les ports partout où ils sont cités, et seulement là.
pub(crate) fn renommer(c: &mut Conf, table: &HashMap<String, String>, j: &mut Journal) {
    if table.is_empty() {
        return;
    }
    let arrivees: HashSet<&String> = table.values().collect();
    let (mut doutes, mut faux): (Vec<String>, Vec<String>) = (vec![], vec![]);
    let zones = zones(c);
    for (vdom, s) in c.sections_mut() {
        // Dans un VDOM, le nom d'une de ses zones désigne la zone, pas le port homonyme d'un autre VDOM.
        let neuf = |n: &str| table.get(n).filter(|_| vdom.is_empty() || vdom == "global" || !zones.contains(&(vdom.clone(), n.to_string()))).cloned();
        let mut laisse = |n: &str, quoi: String| if arrivees.contains(&n.to_string()) { faux.push(quoi) } else { doutes.push(quoi) };
        visiter_mut(s, &Lieu::racine(&vdom), &mut |l, b| {
            if b.edit && entree_iface(&l.sec) {
                if let Some(n) = neuf(&b.nom) {
                    if l.sec == "system interface" && ["physical", "hard-switch"].contains(&b.val("type").as_str()) {
                        // Le nouveau port a déjà son type, peut-être différent.
                        b.oter("type");
                        j.retire(&vdom, &l.chemin, "type");
                    }
                    b.renommer(&n);
                }
            }
            if b.edit && !entree_iface(&l.sec) && table.contains_key(&b.nom) && !nomme_objet(&l.sec) {
                laisse(&b.nom, format!("{}, entrée « {} »", endroit(&vdom, &l.sec, ""), b.nom));
            }
            if l.sec == "system vdom-link" && b.edit {
                if let Some(n) = table.get(&format!("{}0", b.nom)) {
                    b.renommer(&n[..n.len() - 1]);
                }
            }
            for r in b.reglages_mut() {
                if r.verbe == "unset" {
                    continue;
                }
                if cite_iface(&l.sec, &r.cle) {
                    r.changer(&neuf);
                } else if r.vals.iter().any(|v| table.contains_key(&v.0)) && !texte_libre(&l.sec, &r.cle) {
                    let n = r.vals.iter().find(|v| table.contains_key(&v.0)).map_or("", |v| v.0.as_str());
                    laisse(n, format!("{}, « {} » contient « {n} »", endroit(&vdom, &l.sec, l.entree()), if r.cle.is_empty() { &r.verbe } else { &r.cle }));
                }
            }
        });
    }
    if !faux.is_empty() {
        j.point("manual", "Ports renommés", format!("{RISQUE}réglage(s) non reconnu(s) contenant un nom de port qui désigne maintenant un autre port, laissé(s) tel(s) quel(s) : {}{}. Le changer à la main si c'est bien un port, sinon il vise le mauvais.", premiers(&faux, 12), if faux.len() > 12 { format!(", et {} autre(s)", faux.len() - 12) } else { String::new() }));
    }
    if !doutes.is_empty() {
        j.point("verify", "Ports renommés", format!("Réglage(s) non reconnu(s) contenant le nom d'un port renommé, laissé(s) tel(s) quel(s). Le changer à la main si c'est bien ce port : {}{}.", premiers(&doutes, 12), if doutes.len() > 12 { format!(", et {} autre(s)", doutes.len() - 12) } else { String::new() }));
    }
}

/// Une règle qui cite un groupe ou un compte non écrit s'ouvrirait à tous : c'est un risque.
/// Un groupe écrit, dont un membre attend son secret, est seulement à vérifier après l'import.
pub(crate) fn groupes_fragiles(c: &Conf, omis: &[(String, String, String)], j: &mut Journal) {
    const CLES: [&str; 3] = ["groups", "users", "fsso-groups"];
    const USINE: [&str; 2] = ["SSO_Guest_Users", "Guest-group"];
    type Noms = HashSet<(String, String)>;
    let mut connus: HashSet<(&str, &str)> = HashSet::new();
    for (v, s) in c.sections().filter(|x| x.1.nom.starts_with("user ")) {
        connus.extend(s.entrees().map(|e| (v, e.nom.as_str())));
    }
    let perdus: Noms = omis.iter().filter(|o| o.1.starts_with("user ") && !o.1.contains('/')).map(|o| (o.0.clone(), o.2.clone())).collect();
    let absent = |v: &str, x: &str| !x.is_empty() && !connus.contains(&(v, x)) && (perdus.contains(&(v.into(), x.into())) || !(crate::masque_listes::integre(x) || USINE.contains(&x)));
    let mut fragiles: Noms = j.secrets.iter().filter(|s| s.section.starts_with("user ") && s.section != "user group").map(|s| (s.vdom.clone(), s.entree.split(", ").next().unwrap_or("").to_string())).collect();
    // Un groupe vaut ce que valent ses membres, qui peuvent être des groupes ou ceux d'un serveur FSSO.
    let mut groupes: Vec<Lieu> = vec![];
    loop {
        let mut l = vec![];
        for (v, s) in c.sections().filter(|x| ["user group", "user adgrp"].contains(&x.1.nom.as_str())) {
            let haut = Lieu::racine(v).dans(&Bloc::config(&s.nom, vec![]));
            for e in s.entrees().filter(|e| !fragiles.contains(&(v.to_string(), e.nom.clone()))) {
                if e.get("member").into_iter().chain(e.get("server-name")).chain(e.blocs().flat_map(|b| b.entrees()).filter_map(|m| m.get("server-name"))).any(|r| r.vals.iter().any(|x| fragiles.contains(&(v.into(), x.0.clone())) || absent(v, &x.0))) {
                    l.push(haut.dans(e));
                }
            }
        }
        if l.is_empty() {
            break;
        }
        fragiles.extend(l.iter().map(|x| (x.vdom.clone(), x.entree().to_string())));
        groupes.extend(l);
    }
    let (mut ouvertes, mut a_voir, mut cites): (Vec<Lieu>, Vec<Lieu>, Noms) = (vec![], vec![], HashSet::new());
    for (v, s) in c.sections().filter(|x| de_regles(&x.1.nom)) {
        let haut = Lieu::racine(v).dans(&Bloc::config(&s.nom, vec![]));
        for e in s.entrees() {
            let l: Vec<&str> = CLES.iter().filter_map(|k| e.get(k)).flat_map(|r| &r.vals).map(|x| x.0.as_str()).collect();
            if l.iter().any(|x| absent(v, x)) {
                ouvertes.push(haut.dans(e));
            }
            let f: Vec<(String, String)> = l.iter().map(|x| (v.to_string(), x.to_string())).filter(|x| fragiles.contains(x)).collect();
            if !f.is_empty() {
                a_voir.push(haut.dans(e));
                cites.extend(f);
            }
        }
    }
    if !ouvertes.is_empty() {
        ouvertes.iter().for_each(|l| j.marquer(l, "manual", "Filtrée par un groupe ou un compte qui n'est pas dans le fichier : sans lui, elle s'ouvre à tous."));
        j.point("manual", "Groupes d'utilisateurs", format!("{RISQUE}règle(s) filtrée(s) par un groupe ou un compte qui n'est pas dans le fichier. L'import le refuse, et la règle s'ouvre à tous. Le recréer avant d'importer les règles, puis vérifier que chacune a gardé son groupe : {}.", lister(&ouvertes)));
    }
    if !a_voir.is_empty() {
        a_voir.iter().for_each(|l| j.marquer(l, "manual", "Filtrée par un groupe ou un compte qui attend un secret : vérifier ses membres après l'import."));
        groupes.retain(|g| cites.contains(&(g.vdom.clone(), g.entree().to_string())));
        cites.retain(|x| !groupes.iter().any(|g| g.vdom == x.0 && g.entree() == x.1));
        let mut comptes: Vec<String> = cites.iter().map(|x| endroit(&x.0, "compte", &x.1)).collect();
        comptes.sort();
        let qui = [(!groupes.is_empty()).then(|| lister(&groupes)), (!comptes.is_empty()).then(|| premiers(&comptes, 12))].into_iter().flatten().collect::<Vec<_>>().join(", ");
        j.point("manual", "Groupes d'utilisateurs", format!("L'équipement peut refuser un serveur ou un compte sans son secret, et le retirer du groupe : {qui}. Ressaisir le secret avant l'import, puis vérifier les membres du groupe. Règles concernées : {}.", lister(&a_voir)));
    }
}

/// Objets cités mais définis nulle part. `omis` : ceux que la conversion n'a pas écrits.
pub(crate) fn orphelins(c: &Conf, omis: &[(String, String, String)], j: &mut Journal) {
    let mut connus: HashSet<(&str, String, &str)> = HashSet::new();
    let mut sections: HashSet<&str> = HashSet::new();
    for (v, s) in c.sections() {
        sections.insert(s.nom.as_str());
        visiter(s, &Lieu::racine(v), &mut |l, b| {
            if b.edit {
                connus.insert((v, l.sec.clone(), b.nom.as_str()));
            }
        });
    }
    let mut perdus: HashMap<(String, String, String), Vec<Lieu>> = HashMap::new();
    let mut manquants: Vec<(String, Lieu)> = vec![];
    for (v, s) in c.sections() {
        visiter(s, &Lieu::racine(v), &mut |l, b| {
            for r in b.reglages().filter(|r| r.verbe != "unset") {
                let Some(cibles) = cite_objet(&l.sec, &r.cle) else { continue };
                for (x, _) in &r.vals {
                    if x.is_empty() || cibles.split('|').any(|s| connus.contains(&(v, s.to_string(), x)) || connus.contains(&("global", s.to_string(), x))) {
                        continue;
                    }
                    if let Some(o) = omis.iter().find(|o| (o.0 == v || o.0 == "global") && o.2 == *x && cibles.split('|').any(|s| s == o.1)) {
                        perdus.entry(o.clone()).or_default().push(l.clone());
                    } else if !x.starts_with("Fortinet_") && !x.starts_with("g-") && !crate::masque_listes::integre(x) && cibles.split('|').any(|s| sections.contains(s)) {
                        manquants.push((x.clone(), l.clone()));
                    }
                }
            }
        });
    }
    let mut perdus: Vec<_> = perdus.into_iter().collect();
    perdus.sort_by(|a, b| a.0.cmp(&b.0));
    for ((v, s, n), l) in perdus {
        l.iter().for_each(|x| j.marquer(x, "manual", format!("Cite « {n} », non écrit : à recréer avant l'import.")));
        j.point("manual", endroit(&v, &s, &n), format!("{} écrit, mais cité par : {}. Le recréer avant l'import, sinon ces lignes sont refusées.", if s.starts_with("user ") && l.iter().any(|x| !x.sec.starts_with("user ")) { format!("{RISQUE}non") } else { "Non".into() }, lister(&l)));
    }
    if !manquants.is_empty() {
        manquants.iter().for_each(|(n, l)| j.marquer(l, "verify", format!("Cite « {n} », absent de la conf lue.")));
        let l = uniq(manquants.iter().map(|(n, l)| format!("« {n} » ({})", lister(std::slice::from_ref(l)))));
        j.point("verify", "Objets absents", format!("Cités, mais définis nulle part dans la conf lue : {}{}. Ils doivent exister sur le nouvel équipement, sinon l'import refuse ces lignes.", premiers(&l, 12), if l.len() > 12 { format!(", et {} autre(s)", l.len() - 12) } else { String::new() }));
    }
}
/// Sections gardées sans être comprises.
pub(crate) fn inconnues(c: &Conf) -> Vec<String> {
    uniq(c.sections().filter(|(_, s)| !connue(&s.nom) && !de_regles(&s.nom)).map(|(v, s)| endroit(v, &s.nom, "")))
}

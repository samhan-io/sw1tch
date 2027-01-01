//! Ordre d'écriture : un objet est défini avant d'être cité. Les tables dont l'ordre compte ne bougent pas.

use super::arbre::*;
use super::ports::creees;
use super::refs::{cite_iface, cite_objet, CREATEURS};
use std::collections::HashMap;

/// Ordre où chaque élément suit ceux dont il dépend ; sinon l'ordre de départ est gardé.
fn trier(n: usize, deps: &[Vec<usize>]) -> Vec<usize> {
    fn voir(i: usize, deps: &[Vec<usize>], vu: &mut [bool], o: &mut Vec<usize>) {
        if std::mem::replace(&mut vu[i], true) {
            return;
        }
        deps[i].iter().for_each(|&d| voir(d, deps, vu, o));
        o.push(i);
    }
    let (mut vu, mut o) = (vec![false; n], vec![]);
    (0..n).for_each(|i| voir(i, deps, &mut vu, &mut o));
    o
}

/// Groupes imbriqués : un groupe suit ceux qu'il contient. De même, un tunnel posé sur un autre suit cet autre.
fn groupes(s: &mut Bloc) {
    if !["firewall addrgrp", "firewall addrgrp6", "firewall service group", "vpn ipsec phase1-interface"].contains(&s.nom.as_str()) || s.blocs().count() != s.fils.len() {
        return;
    }
    let rang: HashMap<&str, usize> = s.blocs().enumerate().map(|(i, b)| (b.nom.as_str(), i)).collect();
    let deps: Vec<Vec<usize>> = s.blocs().map(|b| { let mut d: Vec<usize> = b.reglages().filter(|r| ["member", "exclude-member", "interface"].contains(&r.cle.as_str())).flat_map(|r| &r.vals).filter_map(|v| rang.get(v.0.as_str()).copied()).collect(); d.sort_unstable(); d }).collect();
    let o = trier(deps.len(), &deps);
    let mut l: Vec<Option<Elt>> = std::mem::take(&mut s.fils).into_iter().map(Some).collect();
    s.fils = o.into_iter().filter_map(|i| l[i].take()).collect();
}

pub(crate) fn ranger(c: &mut Conf) {
    let crees = creees(c);
    // Ces sections sont créées dans un VDOM, alors que « system interface » est global.
    let hors: std::collections::HashSet<String> = c.portees.iter().filter(|p| !p.global && !p.nom.is_empty()).flat_map(|p| &p.secs).filter(|s| CREATEURS.contains(&s.nom.as_str())).flat_map(|s| s.entrees().map(|e| e.nom.clone())).collect();
    let mut fin: Vec<Elt> = vec![];
    for p in &mut c.portees {
        // Chaque interface est un élément à part ; les autres sections restent entières.
        let (mut l, mut tard): (Vec<Bloc>, Vec<Bloc>) = (vec![], vec![]);
        let mut tardives: std::collections::HashSet<String> = crees.keys().cloned().collect();
        for s in p.secs.iter().filter(|s| s.nom == "system interface") {
            for e in s.entrees() {
                if ["interface", "member"].iter().any(|k| e.get(k).is_some_and(|r| r.vals.iter().any(|v| tardives.contains(&v.0)))) {
                    tardives.insert(e.nom.clone());
                }
            }
        }
        for mut s in std::mem::take(&mut p.secs) {
            if s.fils.is_empty() {
                continue;
            }
            groupes(&mut s);
            if s.nom != "system interface" || s.blocs().count() != s.fils.len() {
                l.push(s);
                continue;
            }
            for e in s.fils {
                let Elt::B(b) = &e else { continue };
                if p.global && (hors.contains(&b.nom) || b.get("interface").is_some_and(|r| r.vals.iter().any(|v| hors.contains(&v.0)))) {
                    fin.push(e);
                } else if tardives.contains(&b.nom) {
                    tard.push(Bloc::config("system interface", vec![e]));
                } else {
                    l.push(Bloc::config("system interface", vec![e]));
                }
            }
        }
        l.extend(tard);
        let deps = dependances(&l);
        let o = trier(l.len(), &deps);
        let mut l: Vec<Option<Bloc>> = l.into_iter().map(Some).collect();
        for b in o.into_iter().filter_map(|i| l[i].take()) {
            match p.secs.last_mut() {
                Some(d) if b.nom == "system interface" && d.nom == b.nom => d.fils.extend(b.fils),
                _ => p.secs.push(b),
            }
        }
    }
    if !fin.is_empty() {
        c.fin.push(Bloc::config("system interface", fin));
    }
    c.portees.retain(|p| !p.secs.is_empty());
}

/// Pour chaque élément, ceux qui doivent venir avant lui.
fn dependances(l: &[Bloc]) -> Vec<Vec<usize>> {
    // Objets définis, par section puis par nom. Une interface créée ailleurs naît dans la section qui la crée.
    let mut ou: HashMap<(String, &str), Vec<usize>> = HashMap::new();
    let mut ifs: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, b) in l.iter().enumerate() {
        visiter(b, &Lieu::default(), &mut |x, e| {
            if !e.edit {
                return;
            }
            ou.entry((x.sec.clone(), e.nom.as_str())).or_default().push(i);
            if b.nom == "system vdom-link" {
                ["0", "1"].iter().for_each(|k| ifs.entry(format!("{}{k}", e.nom)).or_default().push(i));
            } else if ["system zone", "system sdwan/zone"].contains(&x.sec.as_str()) || CREATEURS.contains(&x.sec.as_str()) {
                ifs.entry(e.nom.clone()).or_default().push(i);
            }
        });
    }
    for (i, b) in l.iter().enumerate().filter(|x| x.1.nom == "system interface") {
        for e in b.entrees() {
            ifs.entry(e.nom.clone()).or_insert_with(|| vec![i]);
        }
    }
    l.iter().enumerate().map(|(i, b)| {
        let mut o: Vec<usize> = vec![];
        visiter(b, &Lieu::default(), &mut |x, e| {
            if e.edit && b.nom == "system interface" && x.sec == "system interface" {
                o.extend(ifs.get(&e.nom).into_iter().flatten());
            }
            for r in e.reglages().filter(|r| r.verbe != "unset") {
                if cite_iface(&x.sec, &r.cle) {
                    r.vals.iter().for_each(|v| o.extend(ifs.get(&v.0).into_iter().flatten()));
                }
                if let Some(cibles) = cite_objet(&x.sec, &r.cle) {
                    for v in &r.vals {
                        cibles.split('|').for_each(|s| o.extend(ou.get(&(s.to_string(), v.0.as_str())).into_iter().flatten()));
                    }
                }
            }
        });
        // Deux sections du même nom se complètent : leur ordre ne change pas, sauf entre tunnels différents.
        let libre = |x: &Bloc| CREATEURS.contains(&b.nom.as_str()) && !x.entrees().any(|e| b.entrees().any(|f| f.nom == e.nom));
        o.extend(l[..i].iter().enumerate().filter(|(_, x)| x.nom == b.nom && b.nom != "system interface" && !libre(x)).map(|x| x.0));
        o.sort_unstable();
        o.dedup();
        o.retain(|&d| d != i);
        o
    }).collect()
}

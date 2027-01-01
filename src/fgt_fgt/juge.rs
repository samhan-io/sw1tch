//! Contre-vérification : les deux confs sont relues par un autre découpage, puis comparées réglage par réglage.
//! Toute différence que la conversion n'a pas annoncée est un risque.

use super::{endroit, Journal};
use crate::modele::RISQUE;
use crate::outils::{premiers, uniq};
use std::collections::{HashMap, HashSet};

/// Commandes d'un texte : mots, guillemets compris. Lu caractère par caractère, sans passer par les lignes.
fn commandes(t: &str) -> Vec<Vec<String>> {
    let (mut o, mut cmd, mut it) = (vec![], vec![], t.chars().filter(|c| *c != '\r').peekable());
    while let Some(&c) = it.peek() {
        if c == '\n' {
            it.next();
            if !cmd.is_empty() {
                o.push(std::mem::take(&mut cmd));
            }
        } else if c.is_whitespace() {
            it.next();
        } else if c == '#' && cmd.is_empty() {
            while it.peek().is_some_and(|c| *c != '\n') {
                it.next();
            }
        } else if c == '"' {
            it.next();
            let mut m = String::new();
            while let Some(c) = it.next() {
                match c {
                    '"' => break,
                    '\\' => m.extend(it.next()),
                    c => m.push(c),
                }
            }
            cmd.push(m);
        } else {
            let mut m = String::new();
            while let Some(c) = it.next_if(|c| !c.is_whitespace() && *c != '"') {
                m.push(c);
            }
            cmd.push(m);
        }
    }
    if !cmd.is_empty() {
        o.push(cmd);
    }
    o
}

/// Un bloc : VDOM, chemin (`section|entrée|section…`) et réglages.
#[derive(Default)]
struct Fiches {
    ordre: Vec<(String, String)>,
    l: HashMap<(String, String), HashMap<String, String>>,
    /// Pour chaque morceau du chemin, vrai si c'est une entrée (`edit`) et non une section.
    genres: HashMap<(String, String), Vec<bool>>,
}
fn fiches(t: &str) -> Fiches {
    let cmds = commandes(t);
    // « config vdom » vide ne fait que nommer les VDOM.
    let multi = cmds.iter().any(|c| c.len() == 2 && c[0] == "config" && c[1] == "global");
    let mut f = Fiches::default();
    let mut pile: Vec<(bool, String)> = vec![];
    let ou = |p: &[(bool, String)]| -> Option<(String, String)> {
        let (v, r) = match p {
            [(false, a), (true, v), r @ ..] if a == "vdom" => (v.as_str(), r),
            [(false, a), r @ ..] if a == "global" => ("global", r),
            [(false, a)] if a == "vdom" => return None,
            r => (if multi { "global" } else { "" }, r),
        };
        (!r.is_empty()).then(|| (v.to_string(), r.iter().map(|x| x.1.as_str()).collect::<Vec<_>>().join("|")))
    };
    let pointer = |f: &mut Fiches, p: &[(bool, String)]| {
        if let Some(k) = ou(p) {
            if !f.l.contains_key(&k) {
                f.ordre.push(k.clone());
                f.genres.insert(k.clone(), p[p.len() - k.1.split('|').count().min(p.len())..].iter().map(|x| x.0).collect());
                f.l.insert(k, HashMap::new());
            }
        }
    };
    for c in cmds {
        let dans_edit = pile.last().is_some_and(|p| p.0);
        match c[0].as_str() {
            "config" => {
                let n = c[1..].join(" ");
                if (n == "vdom" || n == "global") && pile.first().is_some_and(|p| !p.0 && (p.1 == "vdom" || p.1 == "global")) && pile.len() < 3 {
                    pile.clear();
                }
                pile.push((false, n));
            }
            "edit" => {
                if dans_edit {
                    pile.pop();
                }
                pile.push((true, c[1..].join(" ")));
                pointer(&mut f, &pile);
            }
            "next" => {
                if dans_edit {
                    pile.pop();
                }
            }
            "end" => {
                if dans_edit {
                    pile.pop();
                }
                pile.pop();
            }
            "set" | "unset" | "append" | "select" | "unselect" if c.len() > 1 => {
                pointer(&mut f, &pile);
                if let Some(a) = ou(&pile).and_then(|k| f.l.get_mut(&k)) {
                    a.insert(if c[0] == "set" { c[1].clone() } else { format!("{} {}", c[0], c[1]) }, c[2..].join("\u{1}"));
                }
            }
            "delete" | "move" | "rename" | "purge" | "clone" => {
                pointer(&mut f, &pile);
                if let Some(a) = ou(&pile).and_then(|k| f.l.get_mut(&k)) {
                    a.insert(c.join(" "), String::new());
                }
            }
            _ => {}
        }
    }
    f
}
/// Chemin des sections, sans les entrées : `system sdwan|members|1` donne `system sdwan/members`.
fn section(chemin: &str, genres: &[bool]) -> String {
    chemin.split('|').zip(genres).filter(|x| !x.1).map(|x| x.0).collect::<Vec<_>>().join("/")
}
fn lieu(v: &str, chemin: &str, genres: &[bool]) -> String {
    endroit(v, &section(chemin, genres), &chemin.split('|').zip(genres).filter(|x| *x.1).map(|x| x.0).collect::<Vec<_>>().join(", "))
}

pub(crate) struct Bilan {
    pub n: usize,
    pub pareils: usize,
    pub ecarts: Vec<String>,
}

// Ces listes sont écrites à part de celles de la conversion, et rangées autrement : par nom de réglage, et non par section.
// Un oubli d'un seul côté devient un écart.

/// Réglages qui nomment un port, où qu'ils soient.
const PORTS: &str = " srcintf dstintf extintf device input-device output-device srcintf-filter associated-interface source-interface source-ip-interface arp-intf phase1name interface intf upstream-interface wan-interface \
 monitor-interface update-source passive-interface register-source-interface match-interface server-interface-name interface-name ext-intf intl-intf fortilink vaps roaming-interface dhcp-relay-interface ip6-upstream-interface \
 fail-alert-interfaces span-dest-port span-source-port dhcp-proxy-interface dhcp6-proxy-interface ";
/// Réglages qui n'en nomment un que dans ces sections.
const PARFOIS: [(&str, &[&str]); 3] = [
    ("member", &["system interface", "system switch-interface", "system virtual-wire-pair", "system nd-proxy", "system ipsec-aggregate", "vpn ipsec concentrator"]),
    ("monitor", &["vpn ipsec phase1", "vpn ipsec phase1-interface"]),
    ("port", &["extension-controller extender-profile/lan-extension/backhaul"]),
];
fn attend_port(sec: &str, cle: &str) -> bool {
    PORTS.contains(&format!(" {cle} ")) || PARFOIS.iter().any(|(k, l)| *k == cle && l.contains(&sec))
}
/// Sections dont les entrées sont des interfaces.
fn attend_nom(sec: &str) -> bool {
    let (haut, bas) = sec.split_once(' ').unwrap_or(("", sec));
    match haut {
        "system" => bas.ends_with("-tunnel") && bas != "mobile-tunnel" && bas != "management-tunnel" || ["interface", "dns-server", "speed-test-schedule", "switch-interface", "vxlan", "geneve", "pppoe-interface", "ipsec-aggregate"].contains(&bas),
        "vpn" => bas == "ipsec phase1-interface",
        "wireless-controller" => bas == "vap",
        "router" => ["rip/interface", "ripng/interface", "isis/isis-interface", "multicast/interface", "multicast6/interface"].contains(&bas),
        _ => false,
    }
}

pub(crate) fn comparer(source: &str, sortie: &str, table: &HashMap<String, String>, j: &Journal) -> Bilan {
    let (a, b) = (fiches(source), fiches(sortie));
    // Une zone porte parfois le nom d'un port d'un autre VDOM : dans le sien, ce nom est le sien.
    let zones: HashSet<(&str, &str)> = a.ordre.iter().filter(|(v, _)| !v.is_empty() && v != "global").filter_map(|(v, c)| ["system zone|", "system sdwan|zone|", "system virtual-wan-link|zone|"].iter().find_map(|p| c.strip_prefix(p)).map(|n| (v.as_str(), n))).collect();
    let port = |v: &str, n: &str| table.get(n).filter(|_| !zones.contains(&(v, n))).cloned().unwrap_or_else(|| n.to_string());
    let ports = |v: &str, x: &str| x.split('\u{1}').map(|n| port(v, n)).collect::<Vec<_>>().join("\u{1}");
    // Chemin attendu dans la sortie : sections et entrées déplacées, puis ports renommés.
    let vers = |v: &str, lu: &str| -> String {
        let (c, g) = (j.cible(v, lu), &a.genres[&(v.to_string(), lu.to_string())]);
        let mut sec = String::new();
        c.split('|').zip(g).map(|(m, edit)| {
            if *edit {
                return match table.get(&format!("{m}0")) {
                    Some(n) if sec == "system vdom-link" => n.strip_suffix('0').unwrap_or(n).to_string(),
                    _ if attend_nom(&sec) => port(v, m),
                    _ => m.to_string(),
                };
            }
            sec = if sec.is_empty() { m.into() } else { format!("{sec}/{m}") };
            m.to_string()
        }).collect::<Vec<_>>().join("|")
    };
    let mut poses: HashMap<(&str, &str), Vec<(&str, &str)>> = HashMap::new();
    j.changes.iter().for_each(|((v, c, r), x)| poses.entry((v, c)).or_default().push((r, x)));
    let mut o = Bilan { n: 0, pareils: 0, ecarts: vec![] };
    let mut attendues: HashSet<(String, String)> = HashSet::new();
    for (v, c) in &a.ordre {
        if j.retiree(v, c, "*") {
            continue;
        }
        o.n += 1;
        let genres = &a.genres[&(v.clone(), c.clone())];
        let ici = || lieu(v, c, genres);
        let k = (v.clone(), vers(v, c));
        let lus = &a.l[&(v.clone(), c.clone())];
        let Some(ecrits) = b.l.get(&k) else {
            // Un bloc dont tous les réglages sont partis n'est plus écrit.
            if genres.last() == Some(&false) && lus.keys().all(|r| j.retiree(v, c, r)) {
                o.pareils += 1;
            } else {
                o.ecarts.push(format!("{} : absent de la sortie", ici()));
            }
            attendues.insert(k);
            continue;
        };
        o.pareils += 1;
        let sec = section(&k.1, genres);
        for (r, x) in lus {
            let (ote, change) = (j.retiree(v, c, r), j.changee(v, c, r));
            o.n += 1;
            let cle = r.rsplit(' ').next().unwrap_or("");
            let bon = match ecrits.get(r) {
                _ if change => true,
                None => ote,
                Some(_) if ote => false,
                Some(y) => if attend_port(&sec, cle) { *y == ports(v, x) } else { x == y },
            };
            if bon {
                o.pareils += 1;
            } else {
                o.ecarts.push(format!("{} : « {r} » {}", ici(), if ecrits.contains_key(r) { "différent" } else { "absent" }));
            }
        }
        for r in ecrits.keys().filter(|r| !lus.contains_key(*r) && !j.changee(v, c, r)) {
            o.ecarts.push(format!("{} : « {r} » ajouté", ici()));
        }
        // Chaque réglage que la conversion a écrit doit s'y trouver, avec la valeur annoncée.
        for (r, x) in poses.get(&(v.as_str(), c.as_str())).into_iter().flatten().filter(|p| p.0 != "*") {
            o.n += 1;
            let attendu = if attend_port(&sec, r) { ports(v, x) } else { x.to_string() };
            if ecrits.get(*r) == Some(&attendu) {
                o.pareils += 1;
            } else {
                o.ecarts.push(format!("{} : « {r} » n'a pas la valeur prévue", ici()));
            }
        }
        attendues.insert(k);
    }
    for (v, c) in b.ordre.iter().filter(|k| !attendues.contains(*k) && !(j.changee(&k.0, &j.origine(&k.0, &k.1), "*") && b.l[*k].is_empty())) {
        o.ecarts.push(format!("{} : ajouté", lieu(v, c, &b.genres[&(v.clone(), c.clone())])));
    }
    // Même ordre dans chaque table : VDOM, chemin de la table, puis sa section.
    type Tables = HashMap<(String, String, String), Vec<String>>;
    let ranger = |t: &mut Tables, v: &str, c: &str, g: &[bool]| {
        if let Some((table, e)) = c.rsplit_once('|').filter(|_| g.last() == Some(&true)) {
            t.entry((v.into(), table.into(), section(table, g))).or_default().push(e.into());
        }
    };
    let (mut lues, mut ecrites) = (Tables::new(), Tables::new());
    // Les règles IPv6 rejoignent la table commune après celles qui y étaient.
    for tard in [false, true] {
        for (v, c) in a.ordre.iter().filter(|(v, c)| c.starts_with("firewall policy6|") == tard && !j.retiree(v, c, "*")) {
            ranger(&mut lues, v, &vers(v, c), &a.genres[&(v.clone(), c.clone())]);
        }
    }
    b.ordre.iter().filter(|k| attendues.contains(*k)).for_each(|k| ranger(&mut ecrites, &k.0, &k.1, &b.genres[k]));
    for (k, l) in &lues {
        if !sans_ordre(&k.2) && ecrites.get(k).is_some_and(|e| e != l) {
            o.ecarts.push(format!("{} : ordre changé", endroit(&k.0, &k.2, "")));
        }
    }
    o.ecarts.sort();
    o
}

/// Noms que le remplacement des secrets aurait confondus : deux entrées d'une même section, ou deux règles, distinctes dans la conf lue et plus ensuite.
/// `lue` et `cachee` ont les mêmes lignes, dans le même ordre.
pub(crate) fn confondus(lue: &str, cachee: &str) -> Vec<String> {
    let (a, b) = (commandes(lue), commandes(cachee));
    if a.len() != b.len() {
        return vec!["découpage différent".into()];
    }
    // Chemin lu et chemin après remplacement ; un nom après remplacement ne doit venir que d'un seul nom lu.
    let (mut pa, mut pb): (Vec<String>, Vec<String>) = (vec![], vec![]);
    let mut edits: Vec<bool> = vec![];
    let mut vus: HashMap<String, String> = HashMap::new();
    let mut o = vec![];
    let cle = |p: &[String]| p.join("\u{1}");
    for (x, y) in a.iter().zip(&b) {
        let mut noter = |pa: &[String], pb: &[String], nom: bool| {
            if vus.entry(format!("{nom}{}", cle(pb))).or_insert_with(|| cle(pa)) != &cle(pa) {
                o.push(pb.iter().map(|m| if m.contains('\n') { "(nom illisible)" } else { m.as_str() }).collect::<Vec<_>>().join(" "));
            }
        };
        let fermer = |pa: &mut Vec<String>, pb: &mut Vec<String>, edits: &mut Vec<bool>| { pa.pop(); pb.pop(); edits.pop(); };
        match x[0].as_str() {
            m @ ("config" | "edit") => {
                if m == "edit" && edits.last() == Some(&true) {
                    fermer(&mut pa, &mut pb, &mut edits);
                }
                pa.push(x[1..].join(" "));
                pb.push(y[1..].join(" "));
                edits.push(m == "edit");
                noter(&pa, &pb, false);
            }
            "next" if edits.last() == Some(&true) => fermer(&mut pa, &mut pb, &mut edits),
            "end" => {
                if edits.last() == Some(&true) {
                    fermer(&mut pa, &mut pb, &mut edits);
                }
                fermer(&mut pa, &mut pb, &mut edits);
            }
            "set" if x.len() > 2 && x[1] == "name" && !pa.is_empty() => {
                let n = pa.len() - 1;
                let (mut qa, mut qb) = (pa[..n].to_vec(), pb[..n].to_vec());
                qa.push(x[2..].join(" "));
                qb.push(y[2..].join(" "));
                noter(&qa, &qb, true);
            }
            _ => {}
        }
    }
    uniq(o)
}

/// Un secret resté dans la sortie, quel que soit son réglage. Rend les endroits, jamais la valeur.
pub(crate) fn fuites(sortie: &str) -> Vec<String> {
    let f = fiches(sortie);
    uniq(f.ordre.iter().flat_map(|k| f.l[k].iter().filter(|(r, x)| {
        let m = r.to_lowercase();
        let nom = ["passwd", "password", "psksecret", "private-key", "api-key", "passphrase", "auth-pwd", "priv-pwd", "ppk-secret"].contains(&m.as_str()) && !["enable", "disable", ""].contains(&x.as_str());
        nom || *x == "ENC" || x.starts_with("ENC\u{1}") || x.contains("PRIVATE KEY") || x.contains("FortinetPasswordMask")
    }).map(|(r, _)| format!("{}, « {r} »", lieu(&k.0, &k.1, &f.genres[k]))).collect::<Vec<_>>()))
}
/// Table dont l'ordre ne fait rien : chaque entrée y est indépendante des autres.
fn sans_ordre(sec: &str) -> bool {
    ["system interface", "firewall addrgrp", "firewall addrgrp6", "firewall service group"].contains(&sec) || (attend_nom(sec) && !sec.starts_with("router ")) || sec == "system vdom-link"
}
/// Point du rapport pour les écarts.
pub(crate) fn dire(b: &Bilan, j: &mut Journal) {
    if !b.ecarts.is_empty() {
        j.point("manual", "Contre-vérification", format!("{RISQUE}{} différence(s) entre la conf lue et la sortie, que rien n'explique : {}{}. Ne pas importer sans les comprendre.", b.ecarts.len(), premiers(&b.ecarts, 12), if b.ecarts.len() > 12 { "…" } else { "" }));
    }
}

#[cfg(test)]
mod essais {
    use super::*;
    const SOURCE: &str = "config firewall policy\n edit 1\n set srcintf \"a\"\n set action accept\n next\n edit 2\n set srcintf \"b\"\n set srcaddr \"a\"\n next\nend\nconfig system sdwan\n config members\n edit 1\n set interface \"a\"\n next\n end\nend\n";

    fn ecarts(sortie: &str) -> usize {
        let table = HashMap::from([("a".to_string(), "x".to_string())]);
        comparer(SOURCE, sortie, &table, &Journal::default()).ecarts.len()
    }
    /// Une sortie juste passe ; la moindre faute glissée dedans est vue.
    #[test]
    fn chaque_faute_est_vue() {
        let juste = SOURCE.replace("srcintf \"a\"", "srcintf \"x\"").replace("interface \"a\"", "interface \"x\"");
        assert_eq!(ecarts(&juste), 0);
        for (de, vers) in [
            ("srcintf \"x\"", "srcintf \"a\""), ("srcintf \"b\"", "srcintf \"x\""), ("srcaddr \"a\"", "srcaddr \"x\""), (" set action accept\n", ""), ("action accept", "action deny"),
            (" set srcaddr \"a\"\n", " set srcaddr \"a\"\n set status disable\n"), (" edit 2\n", " edit 3\n"), ("interface \"x\"", "interface \"a\""), ("end\nconfig system", " edit 9\n next\nend\nconfig system"),
        ] {
            assert!(juste.contains(de) && ecarts(&juste.replacen(de, vers, 1)) > 0, "{de} devenu {vers}");
        }
        let (a, b) = (juste.find(" edit 1").unwrap(), juste.find(" edit 2").unwrap());
        let fin = juste.find("end\n").unwrap();
        assert_eq!(ecarts(&[&juste[..a], &juste[b..fin], &juste[a..b], &juste[fin..]].concat()), 1);
    }
    #[test]
    fn un_secret_oublie_est_vu() {
        for x in ["set psksecret abc", "set machin ENC abc", "set cle \"-----BEGIN PRIVATE KEY-----\nabc\"", "set x \"FortinetPasswordMask\""] {
            let l = fuites(&format!("config a b\n edit 1\n {x}\n next\nend\n"));
            assert!(l.len() == 1 && !l[0].contains("abc"), "{l:?}");
        }
    }
}

//! Lecture d'une conf FortiGate.

use crate::modele::*;
use crate::outils::*;
use crate::reseau;
use crate::six::Part;
use crate::vpn::{Dpd, Lien, PropIke, Tunnel};
use std::collections::HashMap;

#[derive(Default)]
pub(crate) struct Noeud {
    pub(crate) sets: HashMap<String, Vec<String>>,
    pub(crate) cfg: Vec<(String, usize)>,
    pub(crate) edits: Vec<usize>,
    pub(crate) nom: String,
}
impl Noeud {
    pub(crate) fn un(&self, k: &str) -> Option<String> {
        self.sets.get(k).map(|v| v.join(" "))
    }
    pub(crate) fn ou(&self, k: &str, d: &str) -> String {
        self.un(k).unwrap_or_else(|| d.into())
    }
    pub(crate) fn est(&self, k: &str, v: &str) -> bool {
        self.un(k).is_some_and(|x| x == v)
    }
    pub(crate) fn plein(&self, k: &str) -> bool {
        self.un(k).is_some_and(|x| !x.is_empty())
    }
    pub(crate) fn liste(&self, k: &str) -> Vec<String> {
        self.sets.get(k).cloned().unwrap_or_default()
    }
}
pub(crate) struct Arbre {
    pub(crate) n: Vec<Noeud>,
    mal_fermes: usize,
    /// Version annoncée par le fichier.
    pub(crate) version: Option<(u32, u32, u32)>,
    /// Commandes qui changent ce qui précède, et dont l'effet n'est pas sûr.
    doutes: Vec<String>,
}
/// Premier mot des sections complètes. Une sous-section n'en commence jamais par un, suivi d'un autre mot.
const RACINES: &[&str] = &["system", "firewall", "vpn", "user", "router", "log", "webfilter", "antivirus", "ips", "application", "wireless-controller", "switch-controller", "web-proxy", "dnsfilter", "emailfilter", "endpoint-control", "authentication"];
/// Bloc ouvert pendant la lecture.
struct Ouvert {
    k: usize,
    edit: bool,
    /// Déjà lu plus haut : l'équipement y revient et le complète.
    repris: bool,
    /// Routage dynamique : une seconde définition reste à part, et le service est refusé.
    a_part: bool,
    /// Fichier, « global » ou VDOM : seuls endroits où s'ouvre une section complète.
    racine: bool,
    lieu: String,
}
/// Nom d'une entrée, tel qu'il peut être montré.
fn montrable(s: &str) -> String {
    let ok = !s.is_empty() && s.chars().count() <= 40 && s.chars().all(|c| est_mot(c) || matches!(c, '-' | '.' | ' ')) && !crate::masque_listes::cle_tres_secrete(s);
    if ok { s.into() } else { "…".into() }
}

pub(crate) fn guillemet_ouvert(s: &str) -> bool {
    let (mut c, mut echap) = (false, false);
    for x in s.chars() {
        if echap {
            echap = false;
        } else if x == '\\' {
            echap = true;
        } else if x == '"' {
            c = !c;
        }
    }
    c
}
fn mots(l: &str) -> Vec<String> {
    let c: Vec<char> = l.chars().collect();
    let (mut o, mut i) = (vec![], 0);
    while i < c.len() {
        if c[i].is_whitespace() {
            i += 1;
        } else if c[i] == '"' {
            let (mut s, mut j, mut ferme) = (String::new(), i + 1, false);
            while j < c.len() {
                match c[j] {
                    '"' => {
                        ferme = true;
                        break;
                    }
                    '\\' if j + 1 < c.len() => {
                        s.push(c[j + 1]);
                        j += 2;
                    }
                    '\\' => break,
                    x => {
                        s.push(x);
                        j += 1;
                    }
                }
            }
            if ferme {
                o.push(s);
                i = j + 1;
            } else {
                i += 1;
            }
        } else {
            let d = i;
            while i < c.len() && !c[i].is_whitespace() && c[i] != '"' {
                i += 1;
            }
            o.push(c[d..i].iter().collect());
        }
    }
    o
}

/// « 7.4.4 » ; « 7.6 » est la dernière version de sa branche.
fn numero(v: &str) -> Option<(u32, u32, u32)> {
    let mut l = v.trim().split('.').map(|x| x.parse().ok());
    Some((l.next()??, l.next()??, l.next().flatten().unwrap_or(99)))
}
impl Arbre {
    pub(crate) fn lire(texte: &str) -> Arbre {
        let mut n = vec![Noeud::default()];
        let mut pile = vec![Ouvert { k: 0, edit: false, repris: false, a_part: false, racine: true, lieu: String::new() }];
        // Une section ou une entrée citée deux fois est la même : (parent, est un « edit », nom).
        let mut connus: HashMap<(usize, bool, String), usize> = HashMap::new();
        let (mut doutes, mut effaces): (Vec<String>, Vec<(usize, String, String)>) = (vec![], vec![]);
        let (mut entetes, mut version) = (0, None);
        let mut bad = 0;
        let lignes: Vec<&str> = texte.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).collect();
        let mut i = 0;
        // Entrée interrompue par une section complète, et profondeur où cette section s'est ouverte.
        let mut coupe: Option<(usize, Vec<Ouvert>)> = None;
        while i < lignes.len() {
            let mut ln = lignes[i].trim().to_string();
            i += 1;
            if ln.is_empty() || ln.starts_with('#') {
                entetes += usize::from(ln.starts_with("#config-version="));
                let annonce = ln.strip_prefix("#config-version=").and_then(|r| r.split('-').nth(1)).or(ln.strip_prefix("# Syntaxe : FortiOS "));
                version = version.or(annonce.and_then(numero));
                continue;
            }
            if guillemet_ouvert(&ln) {
                while i < lignes.len() {
                    ln.push('\n');
                    ln.push_str(lignes[i]);
                    i += 1;
                    if guillemet_ouvert(lignes[i - 1]) {
                        break;
                    }
                }
            }
            let tk = mots(&ln);
            // Section ouverte par erreur dans une entrée : une fois fermée, l'entrée reprend si la suite est la sienne.
            // Dans un VDOM, « next » et « end » ferment plutôt le VDOM.
            if let Some((bas, dessus)) = coupe.take_if(|c| c.0 >= pile.len()) {
                let sienne = match tk.first().map(String::as_str) {
                    Some("set" | "unset" | "append" | "edit") => true,
                    Some("next" | "end") => bas == 1,
                    _ => false,
                };
                if bas == pile.len() && sienne {
                    pile.extend(dessus);
                }
            }
            // Un « next » ou un « end » manque : la suite est lue à sa place, mais rien ne dit où finissait ce qui précède.
            match tk.first().map(String::as_str) {
                Some("edit") if pile.last().is_some_and(|p| p.edit) => {
                    let p = pile.pop().unwrap();
                    doutes.push(format!("{} : « next » manquant", p.lieu));
                }
                Some("edit") if pile.len() == 1 => doutes.push("entrée « edit » hors de toute section, non lue".into()),
                // Un nouveau bloc « config vdom » ou « config global » ferme celui qui ne l'a pas été : deux VDOM ne se mélangent pas.
                // Plus bas dans un VDOM, seule une ligne sans retrait est un tel bloc : c'est ainsi que l'équipement l'écrit.
                Some("config") if pile.len() > 1 && tk.len() == 2 && ["vdom", "global"].contains(&tk[1].as_str()) && (pile.last().unwrap().racine || (["vdom", "global"].contains(&pile[1].lieu.as_str()) && !lignes[i - 1].starts_with([' ', '\t']))) => {
                    doutes.push(format!("{} : « end » manquant", pile.last().unwrap().lieu));
                    pile.truncate(1);
                    coupe = None;
                }
                Some("config") if !pile.last().unwrap().racine && tk.len() > 2 && RACINES.contains(&tk[1].as_str()) => {
                    doutes.push(format!("{} : « end » manquant", pile.last().unwrap().lieu));
                    let bas = pile.iter().rposition(|p| p.racine).unwrap() + 1;
                    coupe = Some((bas, pile.split_off(bas)));
                }
                _ => {}
            }
            // Un équipement n'en ouvre jamais autant : la suite n'est pas lue, et la conf reste douteuse.
            if pile.len() > 64 {
                doutes.push(format!("ligne {i} : plus de 64 sections ou entrées ouvertes l'une dans l'autre, la suite n'est pas lue"));
                break;
            }
            let (cur, dans_edit, repris, a_part) = pile.last().map(|p| (p.k, p.edit, p.repris, p.a_part)).unwrap();
            let reste = |d: usize| tk.iter().skip(d).cloned().collect::<Vec<_>>();
            let cle = || tk.get(1).cloned().unwrap_or_default();
            match tk.first().map(String::as_str) {
                Some("config") => {
                    let nom = reste(1).join(" ");
                    let a_part = a_part || nom.strip_prefix("router ").is_some_and(|x| !["static", "static6", "policy", "policy6"].contains(&x));
                    let vu = connus.get(&(cur, false, nom.clone())).copied().filter(|_| !a_part);
                    let k = vu.unwrap_or(n.len());
                    if vu.is_none() {
                        n.push(Noeud::default());
                        n[cur].cfg.push((nom.clone(), k));
                        connus.insert((cur, false, nom.clone()), k);
                    }
                    let haut = pile.last().map_or("", |p| p.lieu.as_str());
                    let lieu = if haut.is_empty() { montrable(&nom) } else { format!("{haut}, {}", montrable(&nom)) };
                    pile.push(Ouvert { k, edit: false, repris: vu.is_some(), a_part, racine: cur == 0 && nom == "global", lieu });
                }
                Some("edit") => {
                    let nom = reste(1).join(" ");
                    // « edit 0 » crée toujours une entrée. Un VDOM annoncé vide en tête garde sa place de lecture.
                    let vu = connus.get(&(cur, true, nom.clone())).copied().filter(|&k| !a_part && nom != "0" && !nom.is_empty() && (cur == 0 || !n[k].cfg.is_empty() || !n[k].sets.is_empty()));
                    let k = vu.unwrap_or(n.len());
                    if vu.is_none() {
                        n.push(Noeud { nom: nom.clone(), ..Default::default() });
                        n[cur].edits.push(k);
                        connus.insert((cur, true, nom.clone()), k);
                    }
                    let lieu = format!("{} {}", pile.last().map_or("", |p| p.lieu.as_str()), montrable(&nom));
                    pile.push(Ouvert { k, edit: true, repris: vu.is_some(), a_part, racine: pile.len() == 2 && pile[1].lieu == "vdom", lieu });
                }
                Some("next") => {
                    if dans_edit {
                        pile.pop();
                    } else {
                        bad += 1;
                    }
                }
                Some("end") => {
                    if dans_edit {
                        pile.pop();
                    }
                    if pile.len() > 1 && !pile.last().unwrap().edit {
                        pile.pop();
                    } else {
                        bad += 1;
                    }
                }
                Some("set") => {
                    let ancien = n[cur].sets.insert(cle(), reste(2));
                    // Désactiver ou commenter plus bas est un ajout ordinaire ; remettre une autre valeur en est rarement un.
                    if repris && ancien.is_some_and(|a| a != reste(2)) && !["status", "name", "comment", "comments", "uuid"].contains(&cle().as_str()) {
                        doutes.push(format!("{} défini deux fois, avec des valeurs différentes : la dernière est gardée", pile.last().unwrap().lieu));
                    }
                }
                Some("append" | "select") => n[cur].sets.entry(cle()).or_default().extend(reste(2)),
                Some("unselect") => {
                    let l = reste(2);
                    if let Some(v) = n[cur].sets.get_mut(&cle()) {
                        v.retain(|x| !l.contains(x));
                        if v.is_empty() {
                            effaces.push((cur, cle(), pile.last().unwrap().lieu.clone()));
                        }
                    }
                }
                Some("unset") => {
                    if n[cur].sets.remove(&cle()).is_some_and(|v| !v.is_empty()) {
                        effaces.push((cur, cle(), pile.last().unwrap().lieu.clone()));
                    }
                }
                // Commandes de table. Elles n'ont pas de sens ailleurs.
                Some(x @ ("delete" | "move" | "rename" | "purge" | "clone")) if !dans_edit && cur != 0 => {
                    let lieu = pile.last().unwrap().lieu.clone();
                    let rang = |n: &[Noeud], nom: &str| n[cur].edits.iter().position(|&e| n[e].nom == nom);
                    let arg = |k: usize| tk.get(k).map_or("", String::as_str);
                    match (x, rang(&n, arg(1)), arg(2), rang(&n, arg(3))) {
                        ("purge", ..) => {
                            n[cur].edits.clear();
                            connus.retain(|c, _| c.0 != cur || !c.1);
                        }
                        ("delete", Some(r), "", _) => {
                            n[cur].edits.remove(r);
                            connus.remove(&(cur, true, cle()));
                        }
                        ("move", Some(r), sens @ ("before" | "after"), Some(_)) if arg(1) != arg(3) => {
                            let e = n[cur].edits.remove(r);
                            let c = rang(&n, arg(3)).unwrap_or(0) + usize::from(sens == "after");
                            n[cur].edits.insert(c, e);
                        }
                        ("rename", Some(r), "to", None) if !arg(3).is_empty() => {
                            let e = n[cur].edits[r];
                            n[e].nom = arg(3).into();
                            connus.remove(&(cur, true, cle()));
                            connus.insert((cur, true, arg(3).into()), e);
                            if lieu != "firewall policy" {
                                doutes.push(format!("{lieu} : entrée renommée ; les endroits qui la citent gardent l'ancien nom"));
                            }
                        }
                        _ => doutes.push(format!("{lieu} : commande « {x} » non appliquée")),
                    }
                }
                _ => {}
            }
        }
        // Une politique privée d'un champ obligatoire ne s'écrit pas sur l'équipement.
        for (k, cle, lieu) in effaces {
            let vide = |c: &str| n[k].sets.get(c).is_none_or(Vec::is_empty);
            if ["srcintf", "dstintf", "srcaddr", "dstaddr", "service", "groups", "users", "source-address", "source-interface"].contains(&cle.as_str()) && vide(&cle) && (!["groups", "users"].contains(&cle.as_str()) || (vide("groups") && vide("users"))) {
                doutes.push(format!("{lieu} : « {cle} » effacé"));
            }
        }
        if entetes > 1 {
            doutes.push("plusieurs sauvegardes complètes (« #config-version »)".into());
        }
        Arbre { mal_fermes: bad + pile.len() - 1, n, version, doutes: uniq(doutes) }
    }
    pub(crate) fn vdoms(&self) -> Vec<String> {
        uniq(
            self.n[0].cfg.iter().filter(|c| c.0 == "vdom").flat_map(|c| &self.n[c.1].edits)
                .filter(|&&e| !self.n[e].cfg.is_empty()).map(|&e| self.n[e].nom.clone()),
        )
    }
}
pub fn vdoms(texte: &str) -> Vec<String> {
    Arbre::lire(texte).vdoms()
}

/// Ports `80`, `80-90` ou `80:1024-65535`. Le texte dit ce qui n'en est pas repris : port source imposé, ou port illisible.
fn lire_ports(l: &[String], p: i64) -> (Vec<Atom>, Option<&'static str>) {
    const ILLISIBLE: &str = "port illisible";
    let (mut o, mut why) = (vec![], None);
    for v in l {
        let mut m = v.split(':');
        let d = m.next().unwrap_or("");
        let (a, b) = match d.split_once('-') {
            None => (num(d), None),
            Some((a, b)) => match num(b) {
                Some(b) => (num(a), Some(b)),
                None => {
                    why = Some(ILLISIBLE);
                    continue;
                }
            },
        };
        let Some(a) = a else {
            if !v.trim().is_empty() {
                why = Some(ILLISIBLE);
            }
            continue;
        };
        o.push(Atom::new(p, a.max(1), b.unwrap_or(if a == 0 { 65535 } else { a })));
        if why.is_none() && m.next().is_some_and(|s| !s.is_empty() && s != "0-65535" && s != "1-65535") {
            why = Some(PORT_SOURCE);
        }
    }
    (o, why)
}

fn usuels() -> Vec<(&'static str, Vec<Atom>)> {
    let t = |l: &[i64]| l.iter().map(|&x| Atom::new(6, x, x)).collect::<Vec<_>>();
    let u = |l: &[i64]| l.iter().map(|&x| Atom::new(17, x, x)).collect::<Vec<_>>();
    let tu = |l: &[i64]| [t(l), u(l)].concat();
    vec![
        ("ALL_TCP", vec![Atom::new(6, 1, 65535)]), ("ALL_UDP", vec![Atom::new(17, 1, 65535)]), ("ALL_ICMP", vec![Atom::new(1, 0, 255)]),
        ("HTTP", t(&[80])), ("HTTPS", t(&[443])), ("SSH", t(&[22])), ("TELNET", t(&[23])), ("FTP", t(&[21])), ("SMTP", t(&[25])),
        ("SMTPS", t(&[465])), ("POP3", t(&[110])), ("POP3S", t(&[995])), ("IMAP", t(&[143])), ("IMAPS", t(&[993])), ("LDAP", tu(&[389])),
        ("LDAPS", t(&[636])), ("DNS", tu(&[53])), ("NTP", tu(&[123])), ("SNMP", tu(&[161, 162])), ("SYSLOG", u(&[514])), ("SMB", t(&[445])),
        ("RDP", t(&[3389])), ("PING", vec![Atom::new(1, 8, 8)]),
    ]
}

/// Nom de la VIP, adresse interne, port public et port interne.
type Redirection = (String, Iv, Option<(Atom, Atom)>);
struct Vip {
    bad: String,
    extif: String,
    ext: Iv,
    map: Iv,
    ports: Option<(Atom, Atom)>,
    /// « srcintf-filter » : seules interfaces où la VIP s'applique. Vide : toutes, quel que soit « extintf ».
    filtre: Vec<String>,
}

fn intervalle(s: &str) -> Option<Iv> {
    let mut m = s.split('-');
    let a = ip2n(m.next()?)?;
    match m.next().filter(|x| !x.is_empty()) {
        None => Some((a, a)),
        Some(b) => Some((a, ip2n(b)?)),
    }
}

pub fn lire(texte: &str, vdom: &str) -> Ir {
    let mut ir = Ir { fgt: true, ..Default::default() };
    if texte.contains('\0') {
        ir.point("manual", "Fichier", "Fichier binaire, illisible ici. FortiGate : sauvegarde .conf non chiffrée. Stormshield : pas de sauvegarde .na, exporter les objets et les règles en CSV.");
        return ir;
    }
    lire_arbre(&Arbre::lire(texte), vdom)
}
/// Interfaces internes de FortiOS, sans équivalent à recréer.
pub(crate) fn interne(e: &Noeud) -> bool {
    (["ssl.", "naf.", "l2t."].iter().any(|p| e.nom.starts_with(p)) && !e.plein("vlanid") && !e.plein("ip")) || (e.nom == "modem" && !e.plein("ip"))
}
/// Conf déjà découpée : plusieurs VDOM se lisent sans relire le texte.
pub(crate) fn lire_arbre(t: &Arbre, vdom: &str) -> Ir {
    let mut ir = Ir { fgt: true, ..Default::default() };
    if t.mal_fermes > 0 {
        ir.point("verify", "Fichier", "Blocs config/edit mal fermés : la conf est peut-être tronquée.");
    }
    if !t.doutes.is_empty() {
        ir.point("manual", "Fichier", format!("{RISQUE}conf lue avec un doute : {}. Si le fichier réunit deux confs, les convertir séparément. Sinon, repartir d'une sauvegarde de l'équipement.", premiers(&t.doutes, 12)));
    }
    let vd = t.vdoms();
    let mut secs: Vec<&(String, usize)> = vec![];
    let mut voulu = String::new();
    if vd.is_empty() {
        secs.extend(&t.n[0].cfg);
    } else {
        voulu = if vd.iter().any(|v| v == vdom) { vdom.into() } else { vd[0].clone() };
        if vd.len() > 1 {
            let autres: Vec<_> = vd.iter().filter(|v| **v != voulu).cloned().collect();
            // Sans VDOM demandé, rien ne dit que l'utilisateur sait qu'il y en a d'autres.
            let (sev, choix) = if voulu == vdom { ("info", "") } else { ("manual", ", le premier de la conf") };
            ir.point(sev, "VDOM", format!("Seul le VDOM « {voulu} »{choix} est converti. Relancer la conversion pour : {}.", autres.join(", ")));
        }
        for c in &t.n[0].cfg {
            if c.0 == "global" {
                secs.extend(&t.n[c.1].cfg);
            }
            if c.0 == "vdom" {
                t.n[c.1].edits.iter().filter(|&&e| t.n[e].nom == voulu).for_each(|&e| secs.extend(&t.n[e].cfg));
            }
        }
    }
    let sec = |p: &str| -> Vec<&Noeud> { secs.iter().filter(|c| c.0 == p).flat_map(|c| &t.n[c.1].edits).map(|&e| &t.n[e]).collect() };

    for e in sec("system interface") {
        if !voulu.is_empty() && e.plein("vdom") && !e.est("vdom", &voulu) {
            continue;
        }
        if interne(e) {
            continue;
        }
        ir.ifaces.set(&e.nom, interface(t, e));
        reseau::interface_fgt(&mut ir, t, e);
    }
    let fgt = reseau::Fgt { t, secs: &secs };
    reseau::ponts_fgt(&mut ir, &fgt);
    ir.voir_porteurs();
    let zones = reseau::zones_fgt(&mut ir, &fgt);

    for e in sec("firewall address") {
        let ty = e.ou("type", "ipmask");
        let mut g = Genre::Bad(if ty == "fqdn" { "FQDN générique (*)".into() } else { format!("type « {ty} »") });
        match ty.as_str() {
            "ipmask" | "interface-subnet" => {
                if let Some((ip, l)) = cidr(&e.ou("subnet", "0.0.0.0 0.0.0.0")) {
                    let a = net_start(ip, l);
                    g = Genre::Ip(a, a + taille(l) - 1);
                }
            }
            "iprange" => {
                if let (Some(a), Some(b)) = (ip2n(&e.ou("start-ip", "")), ip2n(&e.ou("end-ip", ""))) {
                    if b >= a {
                        g = Genre::Ip(a, b);
                    }
                }
            }
            "fqdn" if e.plein("fqdn") && !e.ou("fqdn", "").contains('*') => g = Genre::Fqdn(e.ou("fqdn", "")),
            _ => {}
        }
        ir.addr.set(&e.nom, Addr::new(&e.nom, g, &e.ou("comment", "")));
    }
    for e in sec("firewall addrgrp") {
        if e.est("exclude", "enable") {
            ir.addr.set(&e.nom, Addr::new(&e.nom, Genre::Bad("groupe avec exclusions".into()), ""));
        } else {
            ir.agrp.set(&e.nom, Groupe { members: e.liste("member"), comment: e.ou("comment", "") });
        }
    }

    let mut vips: Carte<Vip> = Carte::new();
    for e in sec("firewall vip") {
        let mut v = Vip { bad: String::new(), extif: e.ou("extintf", "any"), ext: (0, 0), map: (0, 0), ports: None, filtre: uniq(e.liste("srcintf-filter").into_iter().filter(|n| n != "any").flat_map(|n| zones.get(&n).cloned().unwrap_or_else(|| vec![n]))) };
        let mi = e.liste("mappedip");
        match (intervalle(&e.ou("extip", "")), mi.first().and_then(|s| intervalle(s))) {
            (Some(x), Some(m)) if mi.len() == 1 => (v.ext, v.map) = (x, m),
            _ => v.bad = "adresses non prises en charge".into(),
        }
        let ty = e.ou("type", "static-nat");
        if ty != "static-nat" {
            v.bad = format!("type « {ty} »");
        }
        if e.sets.contains_key("src-filter") {
            v.bad = "filtre sur la source (src-filter)".into();
        }
        if e.est("portforward", "enable") {
            let p = e.ou("protocol", "tcp");
            let port = |s: String| lire_ports(&[s], proto(&p).unwrap_or(0)).0.first().copied();
            let ext = e.ou("extport", "");
            match (port(ext.clone()), port(e.ou("mappedport", &ext))) {
                (Some(x), Some(y)) if p == "tcp" || p == "udp" => {
                    let b = if y.b == y.a && x.b > x.a { y.a + x.b - x.a } else { y.b };
                    v.ports = Some((x, Atom::new(x.p, y.a, b)));
                }
                _ => v.bad = format!("redirection de port « {p} »"),
            }
        }
        if v.bad.is_empty() && e.est("status", "disable") {
            v.bad = "désactivée dans la conf lue".into();
        }
        vips.set(&e.nom, v);
    }
    let vgrp: HashMap<_, _> = sec("firewall vipgrp").iter().map(|e| (e.nom.clone(), e.liste("member"))).collect();
    let pools: HashMap<_, _> = sec("firewall ippool").iter().map(|e| (e.nom.clone(), ip2n(&e.ou("startip", "")).zip(ip2n(&e.ou("endip", ""))))).collect();

    for (n, a) in usuels() {
        ir.svc.set(n, Svc { auto: true, ..Svc::new(n, a, "") });
    }
    let mut six = crate::six::Ir6 { etat: crate::six::Etat6::Actif, ..Default::default() };
    for e in sec("firewall service custom") {
        let p = e.ou("protocol", "TCP/UDP/SCTP").to_uppercase();
        let mut s = Svc::new(&e.nom, vec![], &e.ou("comment", ""));
        if p == "ICMP" {
            s.atoms = Some(vec![match e.un("icmptype").map(|t| num(&t)) {
                None => Atom::new(1, 0, 255),
                Some(t) => {
                    if t.is_none() {
                        s.why = Some("type ICMP illisible".into());
                    }
                    let t = t.unwrap_or(0);
                    Atom::new(1, t, t)
                }
            }]);
            if e.sets.contains_key("icmpcode") {
                s.why = Some("code ICMP précis".into());
            }
        } else if p == "IP" {
            // 0 : tous les protocoles. Une valeur illisible ne doit surtout pas y être assimilée.
            match num(&e.ou("protocol-number", "0")) {
                Some(0) => s.atoms = None,
                Some(n) => s.atoms = Some(vec![Atom::new(n, 0, 65535)]),
                None => s.why = Some("numéro de protocole illisible".into()),
            }
        } else if p.starts_with("TCP") {
            let mut l = vec![];
            for (k, q) in [("tcp-portrange", 6), ("udp-portrange", 17), ("sctp-portrange", 132)] {
                let (a, why) = lire_ports(&e.liste(k), q);
                l.extend(a);
                // Un port illisible l'emporte : les ports de destination ne sont alors pas complets.
                if let Some(w) = why.filter(|&w| w != PORT_SOURCE || s.why.is_none()) {
                    s.why = Some(w.into());
                }
            }
            s.atoms = Some(l);
            if e.plein("fqdn") || (e.plein("iprange") && !e.est("iprange", "0.0.0.0")) {
                s.why = Some("service limité à une destination".into());
            }
        } else {
            s.why = Some(format!("protocole « {p} »"));
            if p == "ICMP6" {
                six.svc.set(&e.nom, crate::six::lit_fgt::service(e));
            }
        }
        if s.vide() && s.why.is_none() {
            s.why = Some("aucun port".into());
        }
        ir.svc.set(&e.nom, s);
    }
    for e in sec("firewall service group") {
        ir.sgrp.set(&e.nom, Groupe { members: e.liste("member"), comment: e.ou("comment", "") });
    }
    let groupes_lus = ir.sgrp.clone();
    crate::six::lit_fgt::usuels(&ir, &mut six);
    crate::six::separer_groupes(&mut ir, &mut six, true);

    let mut priorites = vec![];
    for e in sec("router static") {
        let mut c = cidr(&e.ou("dst", "0.0.0.0 0.0.0.0"));
        if e.plein("dstaddr") {
            c = ir.addr.get(&e.ou("dstaddr", "")).and_then(Addr::ip).and_then(|(a, b)| Some((a, span_len(a, b)?)));
        }
        let Some((ip, l)) = c.filter(|_| !e.plein("internet-service")) else {
            ir.point("manual", format!("Route {}", e.nom), "Destination de route non prise en charge.");
            continue;
        };
        let mut r = Route { on: !e.est("status", "disable"), net: net_start(ip, l), len: l, gw: ip2n(&e.ou("gateway", "")), ifc: e.ou("device", ""), comment: e.ou("comment", ""), blackhole: e.est("blackhole", "enable"), distance: num(&e.ou("distance", "")).unwrap_or(10) };
        if reseau::route_ecartee(&mut ir, e, &r, &zones) {
            continue;
        }
        if r.on && r.distance >= 255 {
            r.on = false;
            ir.point("verify", format!("Route {}/{}", n2ip(r.net), r.len), "Distance 255 : FortiGate n'utilise jamais cette route. Elle est écrite éteinte.");
        }
        if r.on && r.len == 0 {
            if let Some(i) = ir.ifaces.get_mut(&r.ifc) {
                i.wan = true;
            }
        }
        priorites.push((r.distance, num(&e.ou("priority", "")).unwrap_or(1).max(1)));
        ir.routes.push(r);
    }
    ecarter_secours(&mut ir, &priorites);
    for e in sec("vpn ipsec phase1-interface") {
        let mut t = tunnel(&ir, e, &sec("vpn ipsec phase2-interface"));
        if !t.ifc.is_empty() && !ir.ifaces.has(&t.ifc) {
            t.flag("verify", format!("L'interface de sortie « {} » n'est pas définie dans la conf lue.", clean(&t.ifc)));
            ir.ifaces.set(&t.ifc, Iface { name: t.ifc.clone(), ..Default::default() });
        }
        // Écrit à plat, le tunnel ouvrirait le site distant d'une VRF à toutes les autres.
        for n in [&t.nom, &t.ifc].map(String::clone) {
            if let Some(v) = ir.ifaces.get(&n).map(|i| i.vrf).filter(|&v| v != 0) {
                t.refuse(format!("« {} » est dans la VRF {v}, sans équivalent : ses réseaux doivent rester isolés", clean(&n)));
            }
        }
        ir.ajouter_tunnel(t);
    }
    // Hors tunnel, une route de VRF ne dit rien du trafic de la table commune.
    let perdues = std::mem::take(&mut ir.routes_perdues);
    ir.routes_perdues = perdues.into_iter().filter(|r| ir.ifaces.get(&r.ifc).is_none_or(|i| i.vrf == 0) || ir.tunnel(&r.ifc).is_some()).collect();
    crate::routage_fgt::lire(&mut ir, t, &secs);
    deduire_cote(&mut ir, &sec("system interface"));
    if secs.iter().any(|c| c.0 == "system settings" && t.n[c.1].est("central-nat", "enable")) {
        ir.point("manual", "NAT central", "Le mode central-nat est actif : la table central-snat-map et les VIP ne sont pas reprises automatiquement.");
    }
    crate::utilisateurs::lire_fgt(&mut ir, t, &secs);
    crate::acces::lire_fgt(&mut ir, t, &secs);
    let profils = sec("firewall ssl-ssh-profile");
    let politiques = sec("firewall policy");
    let profonds = uniq(politiques.iter().map(|e| e.ou("ssl-ssh-profile", "")).filter(|p| !p.is_empty() && dechiffre(t, &profils, p)));
    let absentes: Vec<&Noeud> = politiques.into_iter().filter(|e| !politique(&mut ir, &six, e, &zones, &mut vips, &vgrp, &pools, &profonds)).collect();
    ir.six = Some(Box::new(six));
    crate::six::lit_fgt::lire(&mut ir, t, &secs, &zones);
    dire_absentes(&mut ir, &absentes);
    if ir.six.is_none() {
        rendre_groupes(&mut ir, groupes_lus);
    }
    crate::acces::finir_fgt(&mut ir);
    reseau::finir_fgt(&mut ir, &fgt);
    crate::compare::definitions_fgt(t, &voulu, &mut ir);
    ir.verifier_refs();
    exceptions_utiles(&mut ir);
    non_repris(&mut ir, t, &secs);
    ir
}

/// Politiques sans partie IPv4 : rien à dire de celles que la partie IPv6 reprend, les autres sont nommées.
fn dire_absentes(ir: &mut Ir, l: &[&Noeud]) {
    let reprises: Vec<String> = ir.six.iter().flat_map(|x| &x.rules).map(|r| r.base.id.clone()).collect();
    let noms: Vec<String> = l.iter().filter(|e| !reprises.contains(&e.nom)).map(|e| e.nom.clone()).collect();
    if !noms.is_empty() {
        ir.point("verify", "IPv6", format!("Règles non écrites, car elles ne visent aucun trafic (leurs services ne valent pas pour la famille d'adresses qu'elles citent) : {}{}.", premiers(&noms, 20), if noms.len() > 20 { format!(" et {} autre(s)", noms.len() - 20) } else { String::new() }));
    }
    // L'équipement demande une source et une destination de la même famille.
    for e in l.iter().filter(|e| cotes(e, false).contains(&true) && cotes(e, false).contains(&false)) {
        ir.point("manual", format!("Politique {}", e.nom), "Source et destination de familles différentes (IPv4 d'un côté, IPv6 de l'autre) : rien n'est écrit en IPv4. À comparer avec l'original.");
    }
}
/// Sans partie IPv6, les groupes de services que rien ne cite en IPv4 restent tels que lus, avec leurs services ICMPv6.
fn rendre_groupes(ir: &mut Ir, lus: Carte<Groupe>) {
    let mut cites = Ens::new();
    let mut pile: Vec<String> = ir.rules.iter().chain(&ir.nats).flat_map(|r| r.svc.iter().cloned()).collect();
    while let Some(n) = pile.pop() {
        if let Some(g) = ir.sgrp.get(&n).filter(|_| cites.add(&n)) {
            pile.extend(g.members.iter().cloned());
        }
    }
    let mut o = Carte::new();
    for (n, g) in lus.iter() {
        o.set(n, ir.sgrp.get(n).filter(|_| cites.has(n)).unwrap_or(g).clone());
    }
    ir.sgrp = o;
}

/// Deux routes vers le même réseau : FortiGate garde la plus petite distance, puis la plus petite priorité.
/// Stormshield n'a ni l'une ni l'autre, une route de secours y passerait donc devant ou à égalité.
fn ecarter_secours(ir: &mut Ir, rang: &[(i64, i64)]) {
    let mut garde = vec![true; ir.routes.len()];
    let mut points = vec![];
    for (i, r) in ir.routes.iter().enumerate().filter(|(_, r)| r.on && !r.blackhole) {
        let memes = || ir.routes.iter().enumerate().filter(|(j, x)| *j != i && x.on && (x.net, x.len) == (r.net, r.len));
        let lieu = format!("Route {}/{}", n2ip(r.net), r.len);
        if memes().any(|(j, _)| rang[j] < rang[i]) {
            garde[i] = false;
            let tunnel = if ir.ifaces.get(&r.ifc).is_none() && !r.ifc.is_empty() { " Si elle passait par un tunnel IPsec, vérifier que ce tunnel ne prend pas ce trafic en permanence : Stormshield le consulte avant les routes." } else { "" };
            points.push(point("manual", lieu, format!("Route de secours (distance {}, priorité {}) par {} non reprise : sur Stormshield elle ne resterait pas en attente. Refaire la bascule avec un objet routeur.{tunnel}", r.distance, rang[i].1, r.gw.map_or(clean(&r.ifc), n2ip))));
        } else if r.len > 0 && memes().any(|(j, x)| j < i && !x.blackhole && rang[j] == rang[i]) {
            points.push(point("verify", lieu, "Plusieurs routes de même distance vers ce réseau : partage de charge à refaire avec un objet routeur."));
        }
    }
    ir.issues.extend(points);
    let mut g = garde.into_iter();
    ir.routes.retain(|_| g.next().unwrap());
}

/// Sans rôle dans la conf, une interface n'est tenue pour interne que si son adresse est privée.
fn deduire_cote(ir: &mut Ir, l: &[&Noeud]) {
    let (mut dedans, mut dehors) = (vec![], vec![]);
    for e in l.iter().filter(|e| !e.plein("role") || e.est("role", "undefined")) {
        let Some(i) = ir.ifaces.get_mut(&e.nom) else { continue };
        if i.wan || matches!(i.genre, TypeIf::Boucle | TypeIf::Tunnel | TypeIf::Autre(_)) || !(i.adressee() || i.refus.is_some()) {
            continue;
        }
        if i.dhcp || i.pppoe.is_some() || !i.ip.is_some_and(|x| reseau::privee(x.0)) {
            i.wan = true;
            dehors.push(i.name.clone());
        } else {
            dedans.push(i.name.clone());
        }
    }
    let mut dire = |l: Vec<String>, quoi: &str| {
        if !l.is_empty() {
            ir.point("verify", "Interfaces", format!("Rôle absent de la conf. {quoi} : {}. Corriger la case WAN si c'est faux.", l.join(", ")));
        }
    };
    dire(dehors, "Tenues pour externes (DHCP, PPPoE ou adresse publique)");
    dire(dedans, "Tenues pour internes (adresse privée)");
}

fn interface(t: &Arbre, e: &Noeud) -> Iface {
    let ty = e.ou("type", "");
    let mut i = Iface {
        name: e.nom.clone(), alias: e.ou("alias", ""), wan: e.est("role", "wan"), ip: cidr(&e.ou("ip", "")).filter(|c| c.0 != 0),
        dhcp: e.est("mode", "dhcp"), off: e.est("status", "down"), comment: e.ou("description", ""), ..Default::default()
    };
    i.ipv6 = e.cfg.iter().filter(|c| c.0 == "ipv6").any(|c| {
        let n = &t.n[c.1];
        !n.ou("ip6-address", "").is_empty() && n.ou("ip6-address", "") != "::/0" || n.est("ip6-mode", "dhcp")
    });
    i.vrf = num(&e.ou("vrf", "0")).unwrap_or(0);
    if e.est("mtu-override", "enable") {
        i.mtu = num(&e.ou("mtu", ""));
    }
    if e.est("secondary-IP", "enable") {
        let l = e.cfg.iter().filter(|c| c.0 == "secondaryip").flat_map(|c| &t.n[c.1].edits);
        i.secondaires = l.filter_map(|&k| cidr(&t.n[k].ou("ip", ""))).filter(|c| c.0 != 0).collect();
    }
    i.genre = match ty.as_str() {
        "aggregate" | "redundant" => TypeIf::Agregat,
        "loopback" => TypeIf::Boucle,
        "vlan" => TypeIf::Vlan,
        "" | "physical" | "hard-switch" if e.plein("vlanid") && e.plein("interface") => TypeIf::Vlan,
        "" | "physical" | "hard-switch" => TypeIf::Port,
        "emac-vlan" => TypeIf::Autre("EMAC VLAN, sans équivalent : une autre adresse MAC changerait le réseau".into()),
        x => TypeIf::Autre(x.into()),
    };
    match i.genre {
        TypeIf::Vlan => {
            i.parent = e.ou("interface", "");
            i.tag = num(&e.ou("vlanid", "")).unwrap_or(0);
            if e.est("vlan-protocol", "8021ad") {
                i.refus = Some(format!("VLAN 802.1ad (QinQ), étiquette externe {}, sans équivalent", i.tag));
            }
        }
        TypeIf::Agregat => {
            i.membres = e.liste("member");
            i.mode = if ty == "redundant" { "failover" } else if e.est("lacp-mode", "static") { "static" } else { "lacp" }.into();
            if e.est("fortilink", "enable") {
                i.genre = TypeIf::Autre("FortiLink".into());
            }
        }
        _ => {}
    }
    if i.dhcp {
        i.ip = None;
    }
    if ty == "hard-switch" {
        i.notes.push("commutateur matériel : ses autres ports ne sont pas repris".into());
    }
    let sm = e.ou("security-mode", "none");
    if sm != "none" {
        i.portail = sm == "captive-portal";
        i.notes.push(format!("authentification « {sm} » non reprise"));
    }
    if e.est("mode", "pppoe") {
        i.ip = None;
    }
    i
}

/// Tunnel en mode interface. Les valeurs absentes sont les défauts documentés de FortiOS.
fn tunnel(ir: &Ir, e: &Noeud, phases2: &[&Noeud]) -> Tunnel {
    let entier = |e: &Noeud, k: &str, d: i64| num(&e.ou(k, "")).unwrap_or(d);
    let groupes = |e: &Noeud| -> Vec<i64> { if e.plein("dhgrp") { e.liste("dhgrp").iter().filter_map(|x| num(x)).collect() } else { vec![14] } };
    let couper = |p: &str| p.split_once('-').map_or((p.to_string(), String::new()), |(a, b)| (a.to_string(), b.to_string()));
    let certificat = e.est("authmethod", "signature");
    let mut t = Tunnel {
        nom: e.nom.clone(), ifc: e.ou("interface", ""), local_gw: ip2n(&e.ou("local-gw", "")).filter(|&x| x != 0), ike: entier(e, "ike-version", 1),
        agressif: e.est("mode", "aggressive"), certificat, id_local: e.ou("localid", ""), reauth: e.est("reauth", "enable"), natt_force: e.est("nattraversal", "forced"),
        vie: entier(e, "keylife", 86_400), comment: e.ou("comments", ""), ..Default::default()
    };
    match e.ou("type", "static").as_str() {
        "static" => t.passerelle = ip2n(&e.ou("remote-gw", "")).filter(|&x| x != 0),
        "ddns" => t.dns = e.ou("remotegw-ddns", ""),
        _ => {}
    }
    for p in e.liste("proposal") {
        let (enc, a) = couper(&p);
        let (auth, prf) = a.strip_prefix("prf").map_or((a.clone(), a.clone()), |x| (String::new(), x.to_string()));
        t.props.extend(groupes(e).into_iter().map(|dh| PropIke { enc: enc.clone(), auth: auth.clone(), prf: prf.clone(), dh }));
    }
    if !e.plein("proposal") {
        t.refuse("propositions absentes de la conf : exporter avec « show full-configuration vpn ipsec phase1-interface »");
    }
    if !e.plein("ike-version") {
        t.flag("info", "Version IKE absente de la conf : IKEv1, le défaut de FortiOS.");
    }
    if e.est("peertype", "one") {
        t.id_distant = e.ou("peerid", "");
        if t.id_distant.is_empty() {
            t.flag("manual", "L'identité du correspondant doit être vérifiée, mais elle est absente de la conf.");
        }
    } else if e.est("peertype", "dialup") || e.est("peertype", "peergrp") || (certificat && e.plein("peer")) {
        t.flag("manual", "Filtre sur le correspondant (groupe ou certificat) à recréer.");
    }
    if ["keyid", "asn1dn"].iter().any(|x| e.est("localid-type", x)) {
        t.flag("verify", format!("Identité locale de type « {} » : vérifier son format sur la cible.", e.ou("localid-type", "")));
    }
    let lent = entier(e, "dpd-retryinterval", 0) > 60 || entier(e, "dpd-retrycount", 3) >= 5;
    if e.est("dpd", "disable") {
        t.dpd = Dpd::Passif;
    } else {
        t.dpd = if lent { Dpd::Lent } else { Dpd::Rapide };
        t.flag("info", "Détection de coupure (DPD) : délais remplacés par le profil le plus proche.");
    }
    if e.est("nattraversal", "disable") {
        t.flag("verify", "Traversée de NAT désactivée dans la conf lue ; elle sera automatique sur la cible.");
    }
    for (k, v, m) in [
        ("xauthtype", "disable", "authentification XAuth"), ("eap", "disable", "authentification EAP"), ("mode-cfg", "disable", "distribution d'adresses (mode-cfg)"),
        ("ip-version", "4", "tunnel IPv6"),
    ] {
        if e.plein(k) && !e.est(k, v) {
            t.refuse(format!("{m}, hors d'un tunnel site à site"));
        }
    }
    for (k, v, m) in [
        ("ppk", "disable", "clé post-quantique (PPK)"), ("suite-b", "disable", "mode Suite B"), ("rekey", "enable", "renouvellement de clé désactivé"),
        ("transport", "auto", "transport IKE imposé"), ("authmethod-remote", "", "authentification différente de l'autre côté"), ("encapsulation", "none", "encapsulation GRE ou VXLAN"),
        ("aggregate-member", "disable", "agrégat de tunnels"), ("monitor", "", "tunnel de secours (monitor)"), ("fec-egress", "disable", "correction d'erreurs (FEC)"),
        ("qkd", "disable", "distribution quantique de clés (QKD)"), ("network-overlay", "disable", "identifiant de réseau (network-id)"), ("passive-mode", "disable", "tunnel en réponse seulement"),
        ("fec-ingress", "disable", "correction d'erreurs (FEC)"), ("auto-discovery-sender", "disable", "tunnels dynamiques (ADVPN)"), ("auto-discovery-receiver", "disable", "tunnels dynamiques (ADVPN)"),
    ] {
        if e.plein(k) && !e.est(k, v) {
            t.flag("manual", format!("Réglage non repris : {m}."));
        }
    }
    if (1..=7).any(|k| e.plein(&format!("addke{k}"))) {
        t.flag("manual", "Réglage non repris : échanges de clés supplémentaires (post-quantique).");
    }
    for p in phases2.iter().filter(|p| p.est("phase1name", &e.nom)) {
        let mut l = Lien {
            nom: p.nom.clone(), proto: entier(p, "protocol", 0), pfs: if p.est("pfs", "disable") { vec![] } else { groupes(p) }, vie: entier(p, "keylifeseconds", 43_200),
            antirejeu: !p.est("replay", "disable"), permanent: p.est("auto-negotiate", "enable") || p.est("keepalive", "enable"), on: true, props: p.liste("proposal").iter().map(|x| couper(x)).collect(), ..Default::default()
        };
        if !p.plein("proposal") {
            t.refuse(format!("phase 2 « {} » : propositions absentes de la conf, exporter avec « show full-configuration vpn ipsec phase2-interface »", p.nom));
        }
        l.local = selecteur(ir, p, "src");
        l.distant = selecteur(ir, p, "dst");
        if entier(p, "src-port", 0) != 0 || entier(p, "dst-port", 0) != 0 {
            t.refuse(format!("phase 2 « {} » limitée à un port, sans équivalent", p.nom));
        }
        if p.est("encapsulation", "transport-mode") {
            t.refuse(format!("phase 2 « {} » en mode transport", p.nom));
        }
        if p.est("keylife-type", "kbs") || p.est("keylife-type", "both") {
            t.flag("verify", format!("Phase 2 « {} » : renouvellement de clé selon le volume non repris, seule la durée l'est.", p.nom));
        }
        if (1..=7).any(|k| p.plein(&format!("addke{k}"))) {
            t.flag("manual", "Réglage non repris : échanges de clés supplémentaires (post-quantique).");
        }
        dire_non_lus(&mut t, p, PHASE2, &format!("Phase 2 « {} »", p.nom));
        t.liens.push(l);
    }
    dire_non_lus(&mut t, e, PHASE1, "Phase 1");
    t
}
const PHASE1: &[&str] = &[
    "type", "interface", "ip-version", "ike-version", "local-gw", "remote-gw", "remotegw-ddns", "authmethod", "authmethod-remote", "mode", "peertype", "peerid", "peer", "peergrp",
    "certificate", "localid", "localid-type", "psksecret", "psksecret-remote", "proposal", "dhgrp", "keylife", "rekey", "reauth", "dpd", "dpd-retrycount", "dpd-retryinterval", "nattraversal",
    "comments", "xauthtype", "eap", "mode-cfg", "ppk", "suite-b", "transport", "encapsulation", "aggregate-member", "monitor", "fec-egress", "fec-ingress", "auto-discovery-sender",
    "auto-discovery-receiver", "qkd", "network-overlay", "passive-mode",
    // Sans effet sur ce qui est négocié ou autorisé.
    "add-route", "net-device", "distance", "priority", "keepalive", "negotiate-timeout", "fragmentation", "wizard-type", "default-gw-priority", "auto-negotiate", "auto-discovery-shortcuts",
    "ike-dscp", "fragmentation-mtu", "fec-base", "fec-redundant", "fec-send-timeout", "fec-receive-timeout", "fec-codec", "exchange-interface-ip", "tunnel-search", "uuid", "encapsulation-address",
    "link-cost", "monitor-min", "signature-hash-alg", "rsa-signature-format", "cert-id-validation", "peercert-id-validation", "inbound-dscp-copy", "assign-ip", "assign-ip-from", "acct-verify", "snmp-index",
];
const PHASE2: &[&str] = &[
    "phase1name", "proposal", "pfs", "dhgrp", "keylife-type", "keylifeseconds", "keylifekbs", "auto-negotiate", "keepalive", "replay", "encapsulation", "protocol", "comments",
    "src-addr-type", "src-subnet", "src-name", "src-start-ip", "src-end-ip", "src-port", "dst-addr-type", "dst-subnet", "dst-name", "dst-start-ip", "dst-end-ip", "dst-port",
    "add-route", "route-overlap", "uuid", "use-natip", "single-source", "inbound-dscp-copy", "auto-discovery-sender", "auto-discovery-forwarder",
];
fn dire_non_lus(t: &mut Tunnel, e: &Noeud, connus: &[&str], ou: &str) {
    let l = crate::vpn::non_lus(e.sets.iter().map(|(k, v)| (k, v.join(" "))).filter(|(k, _)| !k.starts_with("addke")), connus);
    if !l.is_empty() {
        t.flag("verify", format!("{ou} : réglages non interprétés, à comparer à la main : {}.", premiers(&l, 12)));
    }
}
/// Réseaux d'un côté de la phase 2. Vide : illisible, ou IPv6.
fn selecteur(ir: &Ir, p: &Noeud, c: &str) -> Vec<Iv> {
    let v = |k: &str, d: &str| p.ou(&format!("{c}-{k}"), d);
    match v("addr-type", "subnet").as_str() {
        "subnet" => cidr(&v("subnet", "0.0.0.0 0.0.0.0")).map(|(a, l)| (net_start(a, l), net_start(a, l) + taille(l) - 1)).into_iter().collect(),
        "ip" => ip2n(&v("start-ip", "")).map(|a| (a, a)).into_iter().collect(),
        "range" => ip2n(&v("start-ip", "")).zip(ip2n(&v("end-ip", ""))).filter(|(a, b)| a <= b).into_iter().collect(),
        "name" => crate::vpn::plages(ir, &v("name", "")),
        _ => vec![],
    }
}

/// Conditions qui réduisent le trafic visé par une politique.
const CONDITIONS: &[(&[&str], &str)] = &[
    (&["tos-mask"], "champ DSCP"),
    (&["src-vendor-mac"], "fabricant de la carte réseau"),
    (&["reputation-minimum"], "réputation minimale"),
    (&["sgt-check"], "étiquette SGT"),
    (&["ztna-status", "ztna-ems-tag-secondary", "ztna-geo-tag"], "ZTNA"),
    (&["internet-service-group", "internet-service-custom", "internet-service-custom-group", "internet-service-src-id", "internet-service-src-group", "internet-service-src-custom", "internet-service-src-custom-group", "network-service-dynamic", "network-service-src-dynamic"], "Internet Service"),
];
const CONDITIONS6: &[(&[&str], &str)] = &[(&["reputation-minimum6"], "réputation minimale")];
/// Réglages de politique déjà traités ailleurs, ou sans effet sur ce que la politique laisse passer.
const POLITIQUE: &[&str] = &[
    "policy-expiry", "policy-expiry-date", "policy-expiry-date-utc",
    "name", "uuid", "srcintf", "dstintf", "action", "srcaddr", "dstaddr", "srcaddr6", "dstaddr6", "srcaddr-negate", "dstaddr-negate", "service", "service-negate", "schedule", "status", "comments",
    "logtraffic", "logtraffic-start", "nat", "ippool", "poolname", "groups", "users", "fsso-groups", "internet-service", "internet-service-src", "internet-service-name", "internet-service-id", "internet-service-src-name",
    "ztna-ems-tag", "utm-status", "inspection-mode", "ssl-ssh-profile", "av-profile", "webfilter-profile", "ips-sensor", "application-list", "dnsfilter-profile", "emailfilter-profile", "file-filter-profile",
    "waf-profile", "profile-group", "profile-type", "profile-protocol-options", "traffic-shaper", "traffic-shaper-reverse", "per-ip-shaper", "match-vip", "match-vip-only", "send-deny-packet", "global-label", "label",
    "auto-asic-offload", "np-acceleration", "capture-packet", "vpntunnel", "inbound", "outbound", "tos", "tos-mask", "tos-negate", "src-vendor-mac", "reputation-minimum", "reputation-direction", "sgt-check", "sgt",
    "ztna-status", "ztna-ems-tag-secondary", "ztna-geo-tag", "internet-service-group", "internet-service-custom", "internet-service-custom-group", "internet-service-src-id", "internet-service-src-group",
    "internet-service-src-custom", "internet-service-src-custom-group", "network-service-dynamic", "network-service-src-dynamic", "schedule-timeout", "session-ttl", "tcp-mss-sender", "tcp-mss-receiver",
];

/// Date de fin d'une politique (`policy-expiry`).
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Fin {
    Aucune,
    Passee,
    /// À venir, ou illisible.
    Reste(String),
}
/// Jours depuis le 1er janvier 1970.
fn jours(a: i64, m: i64, j: i64) -> i64 {
    let a = a - i64::from(m <= 2);
    let (e, m) = (a.div_euclid(400), (m + 9) % 12);
    let an = a - e * 400;
    e * 146_097 + an * 365 + an / 4 - an / 100 + (153 * m + 2) / 5 + j - 1 - 719_468
}
pub(crate) fn fin(e: &Noeud) -> Fin {
    if !e.est("policy-expiry", "enable") {
        return Fin::Aucune;
    }
    let brut = ["policy-expiry-date-utc", "policy-expiry-date"].iter().map(|k| e.ou(k, "")).find(|x| !x.is_empty()).unwrap_or_default();
    let n: Vec<i64> = brut.split([' ', '-', ':']).filter_map(num).collect();
    let maintenant = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    match n[..] {
        [a, m, j, h, mi, s] if (1970..=9999).contains(&a) && (1..=12).contains(&m) && (1..=31).contains(&j) && h < 24 && mi < 60 && s < 61 => {
            // Fuseau horaire inconnu : un jour de marge avant de la dire passée.
            if jours(a, m, j) * 86_400 + h * 3600 + mi * 60 + s + 86_400 < maintenant { Fin::Passee } else { Fin::Reste(format!("le {j:02}/{m:02}/{a}")) }
        }
        _ => Fin::Reste("à une date illisible".into()),
    }
}
/// Le profil déchiffre-t-il le trafic ? Sa définition décide ; sans elle, son nom.
pub(crate) fn dechiffre(t: &Arbre, profils: &[&Noeud], nom: &str) -> bool {
    let Some(p) = profils.iter().find(|p| p.nom == nom) else { return nom.to_lowercase().contains("deep") };
    let etats: Vec<String> = p.cfg.iter().map(|c| &t.n[c.1]).filter_map(|n| n.un("status")).collect();
    // Sans état écrit, FortiOS déchiffre.
    etats.is_empty() || etats.iter().any(|s| s == "deep-inspection")
}
/// Réglage propre à « Internet Service » : source ou non, et ce qui suit dans son nom (« -name », « -group »…).
fn internet_service(k: &str, v6: bool) -> Option<(bool, &str)> {
    let r = k.strip_prefix("internet-service")?;
    let r = if v6 { r.strip_prefix('6')? } else { Some(r).filter(|r| !r.starts_with('6'))? };
    Some(r.strip_prefix("-src").map_or((false, r), |r| (true, r)))
}
/// Valeur d'usine ou vide : seules les conditions réelles comptent.
fn nul(e: &Noeud, k: &str) -> bool {
    e.liste(k).iter().all(|v| ["", "0", "0x0", "0x00", "disable"].contains(&v.as_str()))
}
/// La politique a-t-elle une source et une destination dans cette famille ?
pub(crate) fn cotes(e: &Noeud, v6: bool) -> [bool; 2] {
    let par_service = |src: bool| e.sets.keys().any(|k| internet_service(k, v6).is_some_and(|(s, r)| s == src && r != "-negate") && !nul(e, k));
    let s = if v6 { "6" } else { "" };
    [e.plein(&format!("srcaddr{s}")) || par_service(true), e.plein(&format!("dstaddr{s}")) || par_service(false)]
}
/// Réglages qui ne parlent que d'IPv6.
fn propre_a_six(k: &str) -> bool {
    ["srcaddr6", "dstaddr6", "srcaddr6-negate", "dstaddr6-negate", "poolname6", "reputation-minimum6", "reputation-direction6"].contains(&k) || internet_service(k, true).is_some()
}
/// Ce qu'une politique a de commun aux deux familles, dans la famille demandée : tout, sauf les adresses et le NAT.
/// `None` : aucun de ses services ne vaut dans cette famille.
pub(crate) fn commun(ir: &mut Ir, six: &crate::six::Ir6, e: &Noeud, zones: &HashMap<String, Vec<String>>, profonds: &[String], v6: bool) -> Option<Regle> {
    let accept = e.est("action", "accept");
    let mut r = Regle { id: e.nom.clone(), name: e.ou("name", ""), on: !e.est("status", "disable") && fin(e) != Fin::Passee, pass: accept, comment: e.ou("comments", ""), ..Default::default() };
    if e.est("action", "ipsec") {
        r.flag("manual", "Politique IPsec (mode policy-based) : tunnel à recréer.");
        // Sans son tunnel, ce flux partirait en clair.
        (r.pass, r.vide) = (true, true);
    }
    r.log = e.est("logtraffic", "all");
    match fin(e) {
        Fin::Aucune => {}
        _ if e.est("status", "disable") => {}
        Fin::Passee => r.flag("verify", format!("Politique expirée (policy-expiry, {}) : le FortiGate ne l'appliquait plus. Reprise désactivée, comme dans la source.", e.ou("policy-expiry-date", "date passée"))),
        Fin::Reste(q) if accept => r.flag("manual", format!("Fin prévue {q} (policy-expiry) non reprise : accès ouvert sans limite. À retirer à la main.")),
        Fin::Reste(q) => r.flag("verify", format!("Fin prévue {q} (policy-expiry) non reprise : ce refus restera ensuite. À retirer à la main.")),
    }
    let ifs = |k: &str| {
        let l = e.liste(k);
        if l.iter().any(|n| n == "any") {
            return vec![];
        }
        uniq(l.into_iter().flat_map(|n| zones.get(&n).cloned().unwrap_or_else(|| vec![n])))
    };
    r.sif = ifs("srcintf");
    r.dif = ifs("dstintf");
    for (k, l) in [("srcintf", &r.sif), ("dstintf", &r.dif)] {
        let noms = e.liste(k);
        // Une zone sans interface ne laisse rien passer : surtout pas « any ».
        if l.is_empty() && !noms.is_empty() && !noms.iter().any(|n| n == "any") {
            marque(&mut r.flags, "manual", format!("Zone sans interface : {}.", noms.join(", ")));
            r.vide = true;
        }
        for n in noms.iter().filter(|n| !l.is_empty() && zones.get(*n).is_some_and(|z| z.is_empty())) {
            marque(&mut r.flags, "verify", format!("Zone « {n} » sans interface : elle ne laissait rien passer, la règle garde ses autres interfaces."));
        }
    }
    for n in r.sif.iter().chain(&r.dif) {
        if !ir.ifaces.has(n) {
            ir.ifaces.set(n, Iface { name: n.clone(), ..Default::default() });
        }
    }
    let portails: Vec<String> = ir.ifaces.values().filter(|i| i.portail && (r.sif.is_empty() || r.sif.contains(&i.name))).map(|i| i.name.clone()).collect();
    if accept && !portails.is_empty() {
        r.flag(if r.sif.is_empty() { "verify" } else { "manual" }, format!("Portail captif sur {} : l'authentification n'est pas reprise.", portails.join(", ")));
    }
    r.svc = e.liste("service");
    if r.svc.iter().any(|s| s == "ALL" || s == "any") {
        r.svc = vec!["any".into()];
    }
    let negation = e.est("service-negate", "enable");
    match crate::six::projeter_svc(ir, six, &r.svc, v6) {
        // « Tout sauf » des services de l'autre famille.
        Part::Absente if negation && v6 => r.svc = vec!["any".into()],
        Part::Absente if !negation => return None,
        Part::Reste(l) | Part::Illisible(l) => {
            r.svc = l;
        }
        _ => {}
    }
    // « Tout sauf tout » : rien. « Tout sauf rien dans cette famille » : tout.
    let service_nie = negation && !(v6 && crate::six::projeter_svc(ir, six, &e.liste("service"), true) == Part::Absente);
    let services: &[(&str, &str)] = if v6 { &[("ztna-ems-tag", "tags ZTNA")] } else { &[
        ("internet-service-name", "Internet Service"),
        ("internet-service-id", "Internet Service"), ("internet-service-src-name", "Internet Service en source"), ("ztna-ems-tag", "tags ZTNA"),
    ] };
    for (k, l) in services {
        if let Some(v) = e.sets.get(*k) {
            r.flag("manual", format!("Critère non repris : {l} ({}).", premiers(v, 4)));
        }
    }
    if v6 {
        let mut l: Vec<&String> = e.sets.keys().filter(|k| internet_service(k, true).is_some_and(|x| !["", "-negate"].contains(&x.1)) && !nul(e, k)).collect();
        l.sort();
        for k in l {
            r.flag("manual", format!("Critère non repris : Internet Service ({}).", premiers(&e.liste(k), 4)));
        }
    }
    crate::utilisateurs::regle_fgt(ir, e, &mut r);
    let [vers, depuis] = if v6 { ["internet-service6", "internet-service6-src"] } else { ["internet-service", "internet-service-src"] };
    if (e.est(vers, "enable") || e.est(depuis, "enable")) && !r.flags.iter().any(|f| f.msg.starts_with("Critère non repris : Internet Service")) {
        r.flag("manual", "Critère non repris : Internet Service.");
    }
    if service_nie {
        r.flag("manual", "Négation sur le service non reprise.");
        r.svc = vec![];
    }
    for (l, noms) in CONDITIONS.iter().filter(|x| !v6 || x.1 != "Internet Service").chain(if v6 { CONDITIONS6 } else { &[] }) {
        if let Some(k) = l.iter().find(|k| !nul(e, k)) {
            r.flag("manual", format!("Critère non repris : {noms} ({}).", premiers(&e.liste(k), 4)));
        }
    }
    // Ce qui ne parle que d'IPv6 se lit avec la partie IPv6, et seulement s'il y en a une.
    let a_six = v6 || cotes(e, true).contains(&true);
    let perdus = if a_six { vec![] } else { crate::six::lit_fgt::icmp6_cites(six, &e.liste("service")) };
    if !perdus.is_empty() {
        r.flag("info", format!("Service propre à IPv6, sans effet en IPv4 : {}.", premiers(&perdus, 5)));
    }
    let reste = crate::vpn::non_lus(e.sets.iter().filter(|x| !a_six || !(propre_a_six(x.0) || (v6 && ["nat46", "nat64", "srcaddr4", "dstaddr4", "poolname4"].contains(&x.0.as_str())))).map(|(k, v)| (k, v.join(" "))), POLITIQUE);
    if !reste.is_empty() {
        r.flag("verify", format!("Réglages non interprétés, à comparer à la main : {}.", premiers(&reste, 12)));
    }
    let pl = e.ou("schedule", "always");
    if pl != "always" {
        r.flag("manual", format!("Planning « {pl} » à recréer."));
    }
    let utm: Vec<String> = ["av-profile", "webfilter-profile", "ips-sensor", "application-list", "dnsfilter-profile", "emailfilter-profile", "file-filter-profile", "waf-profile", "profile-group"]
        .iter().filter(|k| e.sets.contains_key(**k))
        .map(|k| {
            let court = ["-profile", "-sensor", "-list"].iter().find_map(|s| k.strip_suffix(s)).unwrap_or(k);
            format!("{court}={}", e.ou(k, ""))
        }).collect();
    if !utm.is_empty() {
        r.flag("verify", format!("Profils de sécurité à recréer : {}.", utm.join(", ")));
    }
    let ssl = e.ou("ssl-ssh-profile", "");
    if profonds.contains(&ssl) {
        r.flag("verify", format!("Déchiffrement SSL à recréer ({ssl})."));
    }
    if e.sets.contains_key("traffic-shaper") || e.sets.contains_key("per-ip-shaper") {
        r.flag("info", "Limitation de débit (shaper) non reprise.");
    }
    Some(r)
}
/// Partie IPv4 d'une politique. Faux : elle n'en a pas.
#[allow(clippy::too_many_arguments)]
fn politique(ir: &mut Ir, six: &crate::six::Ir6, e: &Noeud, zones: &HashMap<String, Vec<String>>, vips: &mut Carte<Vip>, vgrp: &HashMap<String, Vec<String>>, pools: &HashMap<String, Option<Iv>>, profonds: &[String]) -> bool {
    // Une liste vide à côté d'adresses IPv6 n'est pas « any ».
    if cotes(e, false).contains(&false) && cotes(e, true).contains(&true) {
        return false;
    }
    let Some(mut r) = commun(ir, six, e, zones, profonds, false) else { return false };
    r.src_neg = e.est("srcaddr-negate", "enable");
    r.dst_neg = e.est("dstaddr-negate", "enable");
    let dst: Vec<String> = e.liste("dstaddr").into_iter().flat_map(|n| vgrp.get(&n).cloned().unwrap_or_else(|| vec![n])).collect();
    let norme = |ir: &Ir, l: Vec<String>| {
        if l.iter().any(|n| n == "all" || ir.addr.get(n).is_some_and(|o| o.genre == Genre::Ip(0, MAX))) { vec!["any".to_string()] } else { l }
    };
    r.src = norme(ir, e.liste("srcaddr"));

    let (mut vip_d, mut simples): (Vec<_>, Vec<_>) = dst.iter().cloned().partition(|n| vips.has(n));
    if !vip_d.is_empty() && r.dst_neg {
        r.flag("manual", "Négation combinée à une VIP.");
        (vip_d, simples) = (vec![], vec![]);
    }
    let nat = e.est("nat", "enable") && r.pass;
    let mut pool_obj = None;
    if nat && e.est("ippool", "enable") {
        let pool = e.liste("poolname");
        if let Some((a, b)) = pool.first().and_then(|p| pools.get(p)).copied().flatten() {
            pool_obj = Some(ir.nouvelle_addr(&pool[0], a, b));
        }
        if pool_obj.is_none() || pool.len() > 1 {
            r.flag("verify", format!("IP pool à vérifier : {}.", pool.join(", ")));
        }
    }
    let mut parts: Vec<(Regle, Option<Redirection>)> = vec![];
    if !simples.is_empty() || vip_d.is_empty() {
        parts.push((Regle { dst: norme(ir, simples), ..r.clone() }, None));
    }
    for n in &vip_d {
        let v = vips.get_mut(n).unwrap();
        let mut q = Regle { dif: vec![], ..r.clone() };
        if !v.bad.is_empty() {
            q.flag("manual", format!("VIP « {n} » non reprise : {}.", v.bad));
            q.vide = true; // sans la redirection, « any » n'ouvrirait que des accès inutiles
            q.dst = vec![];
            parts.push((q, None));
            continue;
        }
        if !if_cov(&v.filtre, &q.sif) {
            if q.sif.is_empty() {
                q.sif = v.filtre.clone();
            } else {
                q.sif.retain(|i| v.filtre.contains(i));
            }
            if q.sif.is_empty() {
                // Aucune interface commune : la VIP ne s'appliquait jamais à cette politique.
                q.sif = r.sif.clone();
                q.flag("verify", format!("La VIP « {n} » est limitée à d'autres interfaces (srcintf-filter : {}) : la politique n'y laissait rien passer.", v.filtre.join(", ")));
                (q.dst, q.vide) = (vec![], true);
                parts.push((q, None));
                continue;
            }
            q.flag("info", format!("Entrée limitée à {} par la VIP « {n} » (srcintf-filter).", q.sif.join(", ")));
        }
        let fw = ir.ifaces.values().find(|i| i.ip.is_some_and(|x| x.0 == v.ext.0)).map(|i| i.name.clone());
        if v.ext.0 == 0 {
            match ir.ifaces.get(&v.extif).and_then(|i| i.ip) {
                Some((a, _)) => v.ext = (a, a),
                None => {
                    q.flag("manual", format!("VIP « {n} » : IP publique dynamique, à définir."));
                    q.vide = true;
                    q.dst = vec![];
                    parts.push((q, None));
                    continue;
                }
            }
        }
        q.dst = vec![ir.nouvelle_addr(&fw.map_or(format!("PUB_{n}"), |f| format!("IP_{f}")), v.ext.0, v.ext.1)];
        if let Some((ep, mp)) = v.ports {
            // FortiGate filtre sur le port APRÈS translation ; le modèle commun filtre avant.
            let at = Resolveur::new(ir).svcs(&r.svc);
            if ir.svc_inconnu(&r.svc) {
                q.flag("manual", format!("Service illisible ou nié : la règle vise toute la redirection de la VIP « {n} »."));
            } else if !s_cov(sl(&at), Some(&[mp])) {
                q.vide = !s_over(sl(&at), Some(&[mp]));
                q.flag("manual", if !q.vide {
                    format!("Le service ne couvre qu'une partie des ports de la VIP « {n} ».")
                } else {
                    format!("Le service de la règle ne correspond pas au port interne de la VIP « {n} » : elle ne laissait rien passer.")
                });
            }
            q.svc = vec![ir.nouveau_svc(&ep.nom(), vec![ep])];
        }
        parts.push((q, Some((n.clone(), v.map, v.ports))));
    }
    let plusieurs = parts.len() > 1;
    for (k, (mut q, v)) in parts.into_iter().enumerate() {
        if plusieurs {
            q.id = format!("{}{}", r.id, (b'a' + (k % 26) as u8) as char);
        }
        for n in q.src.clone().iter().chain(&q.dst.clone()) {
            if let Some(Genre::Bad(w)) = ir.addr.get(n).map(|o| &o.genre) {
                q.flag("manual", format!("Objet « {n} » non convertible : {w}."));
            }
        }
        let base = Regle { flags: vec![], name: String::new(), comment: format!("Politique {}", r.id), regle: Some(ir.rules.len()), ..q.clone() };
        if let Some((nom, map, ports)) = v {
            let mut x = Regle { dif: vec![], ..base };
            x.to_dst = Some(ir.nouvelle_addr(&format!("INT_{nom}"), map.0, map.1));
            if let Some((ep, mp)) = ports.filter(|(e, m)| e.a != m.a || e.b != m.b) {
                debug_assert_eq!(ep.p, mp.p);
                x.to_dst_port = Some(ir.nouveau_svc(&mp.nom(), vec![mp]));
            }
            if nat {
                if pool_obj.is_some() {
                    x.to_src = pool_obj.clone();
                } else if let [d] = r.dif.as_slice() {
                    x.to_src = Some(format!("@if:{d}"));
                } else {
                    q.flag("verify", "NAT source sur une VIP : interface de sortie ambiguë, à compléter.");
                }
            }
            if q.pass {
                ir.nats.push(x);
            }
        } else if nat {
            let sorties = if q.dif.is_empty() { ir.wans() } else { q.dif.clone() };
            if q.dif.is_empty() {
                q.flag("verify", if sorties.is_empty() { "NAT vers « any » : interface de sortie inconnue, NAT non repris." } else { "NAT vers « any » : appliqué aux interfaces WAN seulement." });
            }
            if pool_obj.is_some() {
                ir.nats.push(Regle { dif: if sorties.len() == 1 { sorties } else { q.dif.clone() }, to_src: pool_obj.clone(), ..base });
            } else {
                for o in sorties {
                    ir.nats.push(Regle { to_src: Some(format!("@if:{o}")), dif: vec![o], ..base.clone() });
                }
            }
        } else if q.pass {
            ir.nats.push(Regle { keep: true, ..base });
        }
        ir.rules.push(q);
    }
    true
}

/// Après une retouche : les exceptions « sans NAT » dépendent des règles, elles sont refaites puis triées comme à la lecture.
pub(crate) fn refaire_exceptions(ir: &mut Ir, touchees: &std::collections::HashSet<usize>) {
    ir.nats.retain(|n| !(n.keep && n.regle.is_some_and(|k| touchees.contains(&k))));
    let avec: std::collections::HashSet<usize> = ir.nats.iter().filter_map(|n| n.regle).collect();
    let perdu = |r: &Regle| r.flags.iter().any(|f| f.msg.starts_with("NAT vers « any » : interface de sortie inconnue"));
    let neuves: Vec<Regle> = ir.rules.iter().enumerate().filter(|(k, r)| r.pass && !r.vide && !avec.contains(k) && !perdu(r))
        .map(|(k, r)| Regle { flags: vec![], name: String::new(), comment: format!("Politique {}", r.id), regle: Some(k), keep: true, ..r.clone() }).collect();
    ir.nats.extend(neuves);
    ir.nats.sort_by_key(|n| n.regle);
    exceptions_utiles(ir);
}
/// Une exception « sans NAT » n'est utile que si une règle de NAT plus bas attraperait le même flux.
fn exceptions_utiles(ir: &mut Ir) {
    let garde: Vec<bool> = {
        let r = Resolveur::new(ir);
        let m: Vec<_> = ir.nats.iter().map(|n| (n, r.cote(&n.src, n.src_neg), r.cote(&n.dst, n.dst_neg), r.svcs(&n.svc))).collect();
        m.iter().enumerate().map(|(i, (n, s, d, v))| {
            !n.keep || (n.on && m[i + 1..].iter().any(|(y, ys, yd, yv)| {
                !y.keep && y.on && y.to_src.is_some() && if_over(&n.sif, &y.sif) && if_over(&n.dif, &y.dif) && s_over(sl(v), sl(yv)) && overlaps(s, ys) && overlaps(d, yd)
            }))
        }).collect()
    };
    let mut g = garde.into_iter();
    ir.nats.retain(|_| g.next().unwrap());
}

fn non_repris(ir: &mut Ir, t: &Arbre, secs: &[&(String, usize)]) {
    const CONNUS: [&str; 34] = [
        "vpn ssl settings", "vpn ssl web portal", "vpn ssl web realm",
        "user local", "user group", "user ldap", "user radius",
        "router bgp", "router ospf", "router prefix-list", "router access-list", "router route-map", "router aspath-list", "router community-list",
        "vpn ipsec phase1-interface", "vpn ipsec phase2-interface",
        "system dhcp server", "system sdwan", "system switch-interface", "system virtual-switch", "wireless-controller vap", "firewall multicast-policy",
        "system interface", "system zone", "firewall address", "firewall addrgrp", "firewall vip", "firewall vipgrp", "firewall ippool",
        "firewall service custom", "firewall service group", "firewall service category", "router static", "firewall policy",
    ];
    const LIBELLES: [(&str, &str); 15] = [
        ("vpn ipsec phase1", "Tunnels IPsec par politique"), ("vpn ssl web user-bookmark", "Favoris personnels du VPN SSL"),
        ("vpn ssl web user-group-bookmark", "Favoris de groupe du VPN SSL"), ("vpn ssl web host-check-software", "Logiciels contrôlés par le VPN SSL"), ("vpn ssl client", "Clients VPN SSL"),
        ("router policy", "Routage par politique"),
        ("firewall local-in-policy", "Règles local-in"),
        ("firewall schedule recurring", "Plannings récurrents"), ("firewall schedule onetime", "Plannings ponctuels"), ("firewall address6", "Objets IPv6"),
        ("firewall shaping-policy", "Règles de QoS"), ("firewall DoS-policy", "Règles DoS"), ("system ha", "Haute disponibilité"),
        ("system admin", "Comptes administrateurs"), ("firewall central-snat-map", "Table SNAT centrale"),
    ];
    let par_six = |p: &str| ir.six.is_some() && crate::six::lit_fgt::SECTIONS.contains(&p);
    let mut vus = vec![];
    for (p, l) in LIBELLES.iter().filter(|x| !par_six(x.0)) {
        let k: usize = secs.iter().filter(|c| c.0 == *p).map(|c| &t.n[c.1]).map(|n| if n.edits.is_empty() { usize::from(!n.sets.is_empty()) } else { n.edits.len() }).sum();
        if k > 0 {
            vus.push((l.to_string(), k));
        }
    }
    // Une sauvegarde complète contient toujours ces sections : elles ne comptent que si un réseau ou une interface y est cité.
    for (p, l, sous) in [("router rip", "Routage dynamique RIP", ["network", "interface"]), ("router isis", "Routage dynamique IS-IS", ["isis-net", "isis-interface"])] {
        let k: usize = secs.iter().filter(|c| c.0 == p).flat_map(|c| &t.n[c.1].cfg).filter(|c| sous.contains(&c.0.as_str())).map(|c| t.n[c.1].edits.len()).sum();
        if k > 0 {
            vus.push((l.into(), k));
        }
    }
    let autres = uniq(secs.iter().map(|c| c.0.clone()).filter(|p| !CONNUS.contains(&p.as_str()) && !par_six(p) && !LIBELLES.iter().any(|x| x.0 == p)));
    ir.skipped.extend(vus);
    if !autres.is_empty() {
        ir.skipped.push((format!("Autres sections : {}{}", premiers(&autres, 12), if autres.len() > 12 { "…" } else { "" }), autres.len()));
    }
}

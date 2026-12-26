//! Écriture des interfaces : ports, VLAN, agrégats et loopbacks.
//!
//! Le port physique qui porte un VLAN ou un agrégat n'est jamais deviné : s'il n'a pas
//! d'équivalent connu sur la cible, l'interface n'est pas créée et la raison est donnée.

use crate::modele::*;
use crate::outils::*;
use std::collections::{HashMap, HashSet};

/// Nom système d'un port Stormshield à partir de son nom d'usine.
pub fn port_sns(n: &str) -> Option<String> {
    match n.to_lowercase().as_str() {
        "out" => Some("ethernet0".into()),
        "in" => Some("ethernet1".into()),
        x => x.strip_prefix("dmz").and_then(num).filter(|&k| k > 0).map(|k| format!("ethernet{}", k + 1)),
    }
}
fn port_fgt(n: &str) -> bool {
    let suite = |p: &str, vide: bool| n.strip_prefix(p).is_some_and(|r| chiffres(r) || (vide && r.is_empty()));
    suite("port", false) || suite("wan", false) || suite("x", false) || suite("internal", true) || suite("mgmt", true) || n == "dmz"
}
fn nom_valide(n: &str, fgt: bool) -> bool {
    if fgt {
        return !n.is_empty() && n.chars().count() <= 15 && !["any", "all", "none"].iter().any(|x| n.eq_ignore_ascii_case(x)) && !n.chars().any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '<' | '>' | '(' | ')' | '#'));
    }
    !n.is_empty()
        && n.chars().all(|c| est_mot(c) || c == '-' || c == '.')
        && !["dynamic", "ipsec", "sslvpn", "any"].iter().any(|x| n.eq_ignore_ascii_case(x))
        && !a_prefixe(n, &["firewall", "network", "loopback", "serial", "agg", "bridge", "dialup", "ethernet", "vlan", "wifi"])
}

/// Nom d'interface sans caractère qui pourrait couper une commande Stormshield.
pub fn nom_sur(n: &str) -> String {
    remplace_suites(n, |c| !(est_mot(c) || c == '-' || c == '.'), '_')
}

/// Une interface créée ne doit pas prendre le nom d'un port physique de la cible.
pub fn nom_libre(n: &str, fgt: bool) -> bool {
    nom_valide(n, fgt) && !(if fgt { port_fgt(n) } else { port_sns(n).is_some() })
}

/// Propose un nom cible quand le nom d'origine est refusé par l'équipement cible.
pub fn nommer(ir: &mut Ir, fgt: bool) {
    let mut pris: HashSet<String> = ir.ifaces.keys().map(|n| ir.map_if(n).to_lowercase()).collect();
    let mut faits = vec![];
    for i in ir.ifaces.values_mut().filter(|i| (i.a_creer() || (fgt && i.genre == TypeIf::Tunnel)) && (i.to.is_empty() || i.to == i.name) && !nom_libre(&i.name, fgt)) {
        let s: String = i.name.chars().filter_map(sans_accent).collect();
        let s = remplace_suites(&s, |c| !(est_mot(c) || c == '-' || c == '.'), '_');
        let base = if nom_libre(&tronque(&s, if fgt { 15 } else { 60 }), fgt) { s } else { format!("if_{s}") };
        let max = if fgt { 15 } else { 60 };
        let (mut n, mut k) = (tronque(&base, max), 2);
        while pris.contains(&n.to_lowercase()) {
            let suf = format!("_{k}");
            n = tronque(&base, max - suf.len()) + &suf;
            k += 1;
        }
        pris.insert(n.to_lowercase());
        faits.push((i.name.clone(), n.clone()));
        i.to = n;
    }
    for (a, b) in faits {
        ir.point("info", format!("Interface {a}"), format!("Nom refusé par l'équipement cible : renommée « {b} », dans les règles aussi. Modifiable dans le tableau des interfaces."));
    }
}

struct Plan<'a> {
    /// Ports déjà présents sur la cible, à régler.
    ports: Vec<&'a Iface>,
    /// À créer, dans l'ordre : agrégats, loopbacks, puis VLAN.
    creees: Vec<&'a Iface>,
}

fn planifier<'a>(ir: &'a Ir, fgt: bool, points: &mut Vec<Point>) -> Plan<'a> {
    let connu = |i: &Iface| {
        let n = ir.map_if(&i.name);
        if fgt { port_fgt(&n) || (n != i.name && nom_valide(&n, true)) } else { port_sns(&n).is_some() }
    };
    let porteurs: HashSet<&str> = ir.ifaces.values().filter(|i| i.a_creer()).flat_map(|i| i.membres.iter().chain([&i.parent])).map(String::as_str).collect();
    let membres: HashSet<&str> = ir.ifaces.values().filter(|i| i.genre == TypeIf::Agregat).flat_map(|i| &i.membres).map(String::as_str).collect();
    let mut p = Plan { ports: vec![], creees: vec![] };
    let mut cibles: HashSet<String> = HashSet::new();
    let (mut inconnus, mut memes) = (vec![], vec![]);
    let mut rejetes: HashSet<&str> = HashSet::new();
    let mut vides = vec![];
    for i in ir.ifaces.values().filter(|i| i.genre == TypeIf::Port || (i.genre == TypeIf::Inconnu && porteurs.contains(i.name.as_str()))) {
        if !i.adressee() && i.refus.is_none() && !porteurs.contains(i.name.as_str()) {
            if i.off && !i.to.is_empty() && connu(i) && cibles.insert(ir.map_if(&i.name).to_lowercase()) {
                p.ports.push(i);
                continue;
            }
            vides.push(if i.off { format!("{} (désactivé)", i.name) } else { i.name.clone() });
            continue;
        }
        if !connu(i) {
            inconnus.push(i.name.clone());
        } else if !cibles.insert(ir.map_if(&i.name).to_lowercase()) {
            points.push(point("manual", format!("Interface {}", i.name), format!("Le nom cible « {} » est donné à plusieurs interfaces. Ni ce port ni ce qu'il porte n'est repris.", ir.map_if(&i.name))));
            rejetes.insert(&i.name);
            continue;
        } else if ir.map_if(&i.name) == i.name {
            memes.push(i.name.clone());
        }
        if let Some(m) = &i.refus {
            points.push(point("manual", format!("Interface {}", i.name), format!("Adresse non reprise : {m}.")));
        }
        if membres.contains(i.name.as_str()) {
            if i.off {
                points.push(point("verify", format!("Interface {}", i.name), "Membre d'agrégat désactivé dans la conf lue : le désactiver aussi sur la cible."));
            }
            if i.adressee() {
                points.push(point("verify", format!("Interface {}", i.name), "Ce port fait partie d'un agrégat : sa propre adresse n'est pas reprise."));
            }
        } else if connu(i) && i.genre == TypeIf::Port {
            p.ports.push(i);
        }
    }
    if !inconnus.is_empty() {
        let ex = if fgt { "le port FortiGate, par exemple port1 ou wan1" } else { "le nom d'usine du port Stormshield : out, in, dmz1, dmz2…" };
        points.push(point("verify", "Ports physiques", format!("Sans équivalent connu : {}. Indiquer dans « Nom cible » {ex}, puis convertir à nouveau.", inconnus.join(", "))));
    }
    if !memes.is_empty() {
        points.push(point("verify", "Ports physiques", format!("Même nom gardé sur la cible : {}. Vérifier que c'est bien le port voulu.", memes.join(", "))));
    }
    for i in ir.ifaces.values().filter(|i| !i.notes.is_empty()) {
        points.push(point("manual", format!("Interface {}", i.name), format!("À compléter : {}.", i.notes.join(" ; "))));
    }
    if !vides.is_empty() {
        points.push(point("info", "Ports physiques", format!("Sans adresse, VLAN ni agrégat, donc laissés tels quels sur la cible : {}.", vides.join(", "))));
    }
    let v6: Vec<&str> = ir.ifaces.values().filter(|i| i.ipv6).map(|i| i.name.as_str()).collect();
    if !v6.is_empty() {
        points.push(point("manual", "Interfaces", format!("Adresses IPv6 non reprises : {}.", v6.join(", "))));
    }
    // Un agrégat peut porter un VLAN : il doit être décidé avant lui.
    let mut l: Vec<&Iface> = ir.ifaces.values().filter(|i| i.a_creer()).collect();
    l.sort_by_key(|i| match i.genre {
        TypeIf::Agregat => 0,
        TypeIf::Boucle => 1,
        _ => 2,
    });
    let mut faites: HashSet<&str> = HashSet::new();
    let mut vlans: HashSet<(String, i64)> = HashSet::new();
    for i in l {
        let cible = ir.map_if(&i.name);
        let port = |n: &str| match ir.ifaces.get(n) {
            Some(x) if rejetes.contains(x.name.as_str()) => Some(format!("le port « {n} » n'est pas repris")),
            Some(x) if matches!(x.genre, TypeIf::Port | TypeIf::Inconnu) && connu(x) => None,
            Some(x) if matches!(x.genre, TypeIf::Port | TypeIf::Inconnu) => Some(format!("le port « {n} » n'a pas d'équivalent connu sur la cible")),
            Some(_) => Some(format!("« {n} » n'est pas un port physique")),
            None => Some("aucun port indiqué".into()),
        };
        let mut refus = i.refus.clone().or_else(|| (!nom_libre(&cible, fgt)).then(|| format!("nom cible « {cible} » refusé par l'équipement")));
        if refus.is_none() {
            refus = match i.genre {
                TypeIf::Agregat if i.membres.is_empty() => Some("aucun port membre".into()),
                TypeIf::Agregat if !(i.mode == "lacp" || i.mode == "failover" || (fgt && i.mode == "static")) => Some(format!("mode d'agrégation « {} » sans équivalent", i.mode)),
                TypeIf::Agregat => i.membres.iter().find_map(|m| port(m)),
                TypeIf::Vlan if !(1..=4094).contains(&i.tag) => Some("numéro de VLAN absent ou invalide".into()),
                TypeIf::Vlan => match ir.ifaces.get(&i.parent) {
                    Some(x) if x.genre == TypeIf::Agregat => (!faites.contains(x.name.as_str())).then(|| format!("l'agrégat « {} » n'est pas créé", x.name)),
                    Some(x) if x.genre == TypeIf::Vlan => Some("VLAN porté par un autre VLAN".into()),
                    Some(x) if membres.contains(x.name.as_str()) => Some(format!("le port « {} » fait déjà partie d'un agrégat", x.name)),
                    _ => port(&i.parent),
                }
                .or_else(|| (!vlans.insert((ir.map_if(&i.parent).to_lowercase(), i.tag))).then(|| format!("le VLAN {} existe déjà sur « {} »", i.tag, i.parent))),
                _ => None,
            };
        }
        if refus.is_none() && !cibles.insert(cible.to_lowercase()) {
            refus = Some(format!("nom cible « {cible} » donné à plusieurs interfaces"));
        }
        match refus {
            Some(m) => points.push(point("manual", format!("Interface {}", i.name), format!("Non créée : {m}."))),
            None => {
                faites.insert(&i.name);
                p.creees.push(i);
            }
        }
    }
    let autres: Vec<String> = ir.ifaces.values().filter_map(|i| if let TypeIf::Autre(t) = &i.genre { Some(format!("{} ({t})", i.name)) } else { None }).collect();
    if !autres.is_empty() {
        points.push(point("manual", "Interfaces", format!("À recréer à la main : {}.", autres.join(", "))));
    }
    if !p.ports.is_empty() || !p.creees.is_empty() {
        points.push(point("verify", "Interfaces", if fgt {
            "Accès d'administration non repris : aucun allowaccess n'est écrit. Vérifier aussi l'adresse des ports existants avant d'importer, pour ne pas perdre l'accès."
        } else {
            "Accès d'administration non repris. Rien n'est appliqué tant que CONFIG NETWORK INTERFACE ACTIVATE n'est pas lancé. Vérifier que les ports ne sont plus dans le pont d'usine et n'ont pas gardé une ancienne adresse, et que les numéros vlan0, agg0… sont libres sur la cible."
        }));
    }
    p
}

fn texte(s: &str, n: usize) -> String {
    format!("\"{}\"", tronque(&clean(s), n))
}

pub fn fortigate(ir: &Ir, points: &mut Vec<Point>) -> Fichier {
    let p = planifier(ir, true, points);
    let mut o: Vec<String> = vec![];
    let q = |n: &str| format!("\"{}\"", ir.map_if(n));
    for (i, neuve) in p.creees.iter().filter(|i| i.genre != TypeIf::Vlan).map(|i| (*i, true)).chain(p.ports.iter().map(|i| (*i, false))).chain(p.creees.iter().filter(|i| i.genre == TypeIf::Vlan).map(|i| (*i, true))) {
        o.push(format!("    edit {}", q(&i.name)));
        let mut set = |s: String| o.push(format!("        set {s}"));
        if neuve {
            set("vdom \"root\"".into());
        }
        match i.genre {
            TypeIf::Agregat => {
                set(format!("type {}", if i.mode == "failover" { "redundant" } else { "aggregate" }));
                set(format!("member {}", i.membres.iter().map(|m| q(m)).collect::<Vec<_>>().join(" ")));
                if i.mode != "failover" {
                    set(format!("lacp-mode {}", if i.mode == "static" { "static" } else { "active" }));
                }
            }
            TypeIf::Boucle => set("type loopback".into()),
            TypeIf::Vlan => {
                set(format!("interface {}", q(&i.parent)));
                set(format!("vlanid {}", i.tag));
            }
            _ => {}
        }
        if i.refus.is_none() {
            if i.dhcp {
                set("mode dhcp".into());
            } else if let Some((a, l)) = i.ip {
                if !neuve {
                    set("mode static".into());
                }
                set(format!("ip {} {}", n2ip(a), n2ip(len2mask(l))));
            }
        }
        if i.name != ir.map_if(&i.name) {
            set(format!("alias {}", texte(&i.name, 25)));
        }
        if !clean(&i.comment).is_empty() {
            set(format!("description {}", texte(&i.comment, 200)));
        }
        if i.wan {
            set("role wan".into());
        }
        if let Some(m) = i.mtu {
            set("mtu-override enable".into());
            set(format!("mtu {m}"));
        }
        if i.off {
            set("status down".into());
        }
        if !i.secondaires.is_empty() && !i.dhcp {
            set("secondary-IP enable".into());
            o.push("        config secondaryip".into());
            for (k, (a, l)) in i.secondaires.iter().enumerate() {
                o.extend([format!("            edit {}", k + 1), format!("                set ip {} {}", n2ip(*a), n2ip(len2mask(*l))), "            next".into()]);
            }
            o.push("        end".into());
        }
        o.push("    next".into());
    }
    if !o.is_empty() {
        o.insert(0, "config system interface".into());
        o.extend(["end".into(), String::new()]);
    }
    Fichier { id: "ifs", nom: "fortigate-interfaces.conf", label: "Interfaces", texte: o.join("\n") }
}

pub fn stormshield(ir: &Ir, points: &mut Vec<Point>) -> Fichier {
    let p = planifier(ir, false, points);
    let mut o: Vec<String> = vec![];
    // Nom système de chaque interface : ethernet1, agg0, vlan3…
    let mut sys: HashMap<&str, String> = ir.ifaces.values().filter(|i| matches!(i.genre, TypeIf::Port | TypeIf::Inconnu)).filter_map(|i| Some((i.name.as_str(), port_sns(&ir.map_if(&i.name))?))).collect();
    let (mut na, mut nb, mut nv) = (0, 0, 0);
    for i in &p.creees {
        let (pre, k) = match i.genre {
            TypeIf::Agregat => ("agg", &mut na),
            TypeIf::Boucle => ("loopback", &mut nb),
            _ => ("vlan", &mut nv),
        };
        sys.insert(&i.name, format!("{pre}{k}"));
        *k += 1;
    }
    let commun = |i: &Iface| {
        let mtu = i.mtu.map_or(String::new(), |m| format!(" MTU={m}"));
        let c = if clean(&i.comment).is_empty() { &i.alias } else { &i.comment };
        let c = if clean(c).is_empty() { String::new() } else { format!(" comment={}", texte(c, 200)) };
        format!(" Protected={} State={}{mtu}{c}", u8::from(!i.wan), u8::from(!i.off))
    };
    let adresse = |i: &Iface, (a, l): (i64, i64)| format!("CONFIG NETWORK INTERFACE ADDRESS ADD ifname={} address={} mask={}", sys[i.name.as_str()], n2ip(a), n2ip(len2mask(l)));
    let mut secondaires = vec![];
    for i in p.creees.iter().filter(|i| i.genre != TypeIf::Vlan).chain(&p.ports).chain(p.creees.iter().filter(|i| i.genre == TypeIf::Vlan)) {
        let s = &sys[i.name.as_str()];
        if i.genre == TypeIf::Port {
            o.push(format!("CONFIG NETWORK INTERFACE UPDATE ifname={s}{}", commun(i)));
            if i.refus.is_none() {
                if i.dhcp {
                    o.push(format!("CONFIG NETWORK INTERFACE ADDRESS ADD ifname={s} address=DHCP"));
                }
                o.extend(i.ip.filter(|_| !i.dhcp).map(|x| adresse(i, x)));
            }
        } else {
            let propre = match i.genre {
                TypeIf::Agregat => format!(" Interfaces={}{}", i.membres.iter().map(|m| sys[m.as_str()].clone()).collect::<Vec<_>>().join(","), if i.mode == "failover" { " Laggmode=failover" } else { "" }),
                TypeIf::Vlan => format!(" Physical={} Tag={}", sys[i.parent.as_str()], i.tag),
                _ => String::new(),
            };
            let ip = if i.dhcp { " Address=DHCP".into() } else { i.ip.map_or(String::new(), |(a, l)| format!(" Address={} Mask={}", n2ip(a), n2ip(len2mask(l)))) };
            o.push(format!("CONFIG NETWORK INTERFACE CREATE ifname={s} name={}{propre}{ip}{}", ir.map_if(&i.name), commun(i)));
        }
        if !i.dhcp && i.refus.is_none() {
            secondaires.extend(i.secondaires.iter().map(|&x| adresse(i, x)));
        }
    }
    o.extend(secondaires);
    if !o.is_empty() {
        o.push(String::new());
    }
    Fichier { id: "ifs", nom: "stormshield-interfaces.txt", label: "Interfaces", texte: o.join("\n") }
}

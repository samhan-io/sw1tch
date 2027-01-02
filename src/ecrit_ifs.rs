//! Écriture des interfaces : ports, VLAN, agrégats, ponts, modems PPPoE et loopbacks.
//!
//! Le port physique qui porte un VLAN ou un agrégat n'est jamais deviné : s'il n'a pas
//! d'équivalent connu sur la cible, l'interface n'est pas créée et la raison est donnée.

use crate::modele::*;
use crate::outils::*;
use crate::six::texte6;
use std::collections::{HashMap, HashSet};

/// Nom système d'un port Stormshield à partir de son nom d'usine.
pub fn port_sns(n: &str) -> Option<String> {
    match n.to_lowercase().as_str() {
        "out" => Some("ethernet0".into()),
        "in" => Some("ethernet1".into()),
        x => x.strip_prefix("dmz").and_then(num).filter(|&k| k > 0).map(|k| format!("ethernet{}", k + 1)),
    }
}
/// Nom système d'un port de la cible : d'abord ceux de sa conf, sinon les noms d'usine.
pub fn systeme(ir: &Ir, n: &str) -> Option<String> {
    ir.ports_cible.get(&n.to_lowercase()).filter(|_| nom_valide(n, false)).cloned().or_else(|| port_sns(n))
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

/// Vrai si ce port a un équivalent sûr sur la cible.
pub fn connu(ir: &Ir, nom: &str, fgt: bool) -> bool {
    let n = ir.map_if(nom);
    if fgt { port_fgt(&n) || ((n != nom || ir.ports_cible.contains_key(&n.to_lowercase())) && nom_valide(&n, true)) } else { systeme(ir, &n).is_some() }
}
/// Interfaces écrites sur la cible : un service ne peut s'appuyer que sur elles.
pub fn reprises(ir: &Ir, fgt: bool) -> HashSet<String> {
    let p = planifier(ir, fgt, !ir.six.as_ref().is_some_and(|x| x.sans_ecriture), &mut vec![]);
    p.ports.iter().chain(&p.creees).filter(|i| i.refus.is_none()).map(|i| i.name.clone()).collect()
}

struct Plan<'a> {
    /// Ports déjà présents sur la cible, à régler.
    ports: Vec<&'a Iface>,
    /// À créer, dans l'ordre : agrégats, loopbacks, puis VLAN.
    creees: Vec<&'a Iface>,
}

/// Adresse de lien local : chaque équipement se donne la sienne.
fn lien_local(n: u128) -> bool {
    n >> 118 == 0xfe80 >> 6
}
/// Adresses IPv6 à écrire sur une interface. Vide sans partie IPv6.
fn adresses6(ir: &Ir, n: &str) -> Vec<(u128, u8)> {
    ir.six.as_ref().and_then(|x| x.ifaces.get(n)).map_or(vec![], |i| i.adresses.iter().copied().filter(|a| !lien_local(a.0)).collect())
}
/// Ce qui n'est pas écrit en IPv6, interface par interface. `six` : la cible reçoit-elle de l'IPv6 ?
fn signaler6(ir: &Ir, p: &Plan, six: bool, points: &mut Vec<Point>) {
    let Some(x) = &ir.six else { return };
    let ecrites: HashSet<&str> = p.ports.iter().chain(&p.creees).filter(|i| i.refus.is_none()).map(|i| i.name.as_str()).collect();
    let (mut perdues, mut locales) = (vec![], vec![]);
    for (n, i) in x.ifaces.iter() {
        if !adresses6(ir, n).is_empty() && !(six && ecrites.contains(n.as_str())) {
            perdues.push(n.clone());
        }
        if i.adresses.iter().any(|a| lien_local(a.0)) {
            locales.push(n.clone());
        }
        if let Some(a) = &i.auto {
            points.push(point("manual", format!("Interface {n}"), format!("Adresse IPv6 reçue du réseau ({}) : non écrite. À régler à la main sur la cible.", clean(a))));
        }
        if !i.notes.is_empty() {
            points.push(point("manual", format!("Interface {n}"), format!("À compléter en IPv6 : {}.", i.notes.join(" ; "))));
        }
    }
    if !perdues.is_empty() {
        let raison = if six { "ces interfaces ne sont pas écrites" } else { "FortiOS avant 6.4 ne reçoit rien en IPv6" };
        points.push(point("manual", "Interfaces", format!("Adresses IPv6 non reprises, car {raison} : {}.", perdues.join(", "))));
    }
    if !locales.is_empty() {
        points.push(point("info", "Interfaces", format!("Adresses IPv6 de lien local (fe80::) non reprises : {}. La cible se donne les siennes. Une machine qui a l'ancienne pour passerelle est à corriger.", locales.join(", "))));
    }
}

/// `six` : reprendre aussi les adresses IPv6.
fn planifier<'a>(ir: &'a Ir, fgt: bool, six: bool, points: &mut Vec<Point>) -> Plan<'a> {
    let connu = |i: &Iface| connu(ir, &i.name, fgt);
    let adressee = |i: &Iface| i.adressee() || (six && !adresses6(ir, &i.name).is_empty());
    let porteurs: HashSet<&str> = ir.ifaces.values().filter(|i| i.a_creer()).flat_map(|i| i.membres.iter().chain([&i.parent])).map(String::as_str).collect();
    let membres: HashSet<&str> = ir.ifaces.values().filter(|i| matches!(i.genre, TypeIf::Agregat | TypeIf::Pont)).flat_map(|i| &i.membres).map(String::as_str).collect();
    let mut p = Plan { ports: vec![], creees: vec![] };
    let mut cibles: HashSet<String> = HashSet::new();
    let (mut inconnus, mut memes) = (vec![], vec![]);
    let mut rejetes: HashSet<&str> = HashSet::new();
    let mut vides = vec![];
    for i in ir.ifaces.values().filter(|i| i.genre == TypeIf::Port || (i.genre == TypeIf::Inconnu && porteurs.contains(i.name.as_str()))) {
        if !adressee(i) && i.refus.is_none() && !porteurs.contains(i.name.as_str()) {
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
                points.push(point("verify", format!("Interface {}", i.name), format!("Membre {} désactivé dans la conf lue : le désactiver aussi sur la cible.", if ir.ifaces.values().any(|x| x.genre == TypeIf::Pont && x.membres.contains(&i.name)) { "de pont" } else { "d'agrégat" })));
            }
            if i.adressee() {
                points.push(point("verify", format!("Interface {}", i.name), "Ce port fait partie d'un agrégat ou d'un pont : sa propre adresse n'est pas reprise."));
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
    let v6: Vec<&str> = ir.ifaces.values().filter(|i| i.ipv6 && !ir.six.as_ref().is_some_and(|x| x.ifaces.has(&i.name))).map(|i| i.name.as_str()).collect();
    if !v6.is_empty() {
        points.push(point("manual", "Interfaces", format!("Adresses IPv6 non reprises : {}.", v6.join(", "))));
    }
    // Un agrégat peut porter un VLAN : il doit être décidé avant lui.
    let mut l: Vec<&Iface> = ir.ifaces.values().filter(|i| i.a_creer()).collect();
    l.sort_by_key(|i| match i.genre {
        TypeIf::Agregat => 0,
        TypeIf::Boucle | TypeIf::Pont => 1,
        TypeIf::Modem => 3,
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
                TypeIf::Pont => i.membres.iter().find_map(|m| port(m)).map(|m| if fgt { m } else { format!("{m}. Indiquer chaque port, ou donner au commutateur le nom d'un seul port (in, dmz1…)") }),
                TypeIf::Modem => match ir.ifaces.get(&i.parent) {
                    Some(x) if x.genre == TypeIf::Vlan => (!faites.contains(x.name.as_str())).then(|| format!("PPPoE porté par le VLAN « {} », qui n'est pas créé", x.name)),
                    Some(x) if membres.contains(x.name.as_str()) => Some(format!("PPPoE : le port « {} » fait partie d'un agrégat ou d'un pont", x.name)),
                    _ => port(&i.parent).map(|m| format!("PPPoE : {m}")),
                },
                TypeIf::Agregat if !fgt && i.mode == "failover" && i.membres.len() != 2 => Some(format!("lien de secours avec {} port(s), Stormshield en demande exactement 2", i.membres.len())),
                TypeIf::Agregat if !fgt && i.membres.len() > 8 => Some(format!("{} ports, Stormshield en accepte 8 au plus", i.membres.len())),
                TypeIf::Agregat if i.membres.is_empty() => Some("aucun port membre".into()),
                TypeIf::Agregat if !(i.mode == "lacp" || i.mode == "failover" || (fgt && i.mode == "static")) => Some(format!("mode d'agrégation « {} » sans équivalent", i.mode)),
                TypeIf::Agregat => i.membres.iter().find_map(|m| port(m)),
                TypeIf::Vlan if !(1..=4094).contains(&i.tag) => Some("numéro de VLAN absent ou invalide".into()),
                TypeIf::Vlan => match ir.ifaces.get(&i.parent) {
                    Some(x) if x.genre == TypeIf::Agregat => (!faites.contains(x.name.as_str())).then(|| format!("l'agrégat « {} » n'est pas créé", x.name)),
                    Some(x) if x.genre == TypeIf::Vlan => Some(format!("VLAN porté par un autre VLAN (étiquette externe {}, interne {})", x.tag, i.tag)),
                    Some(x) if membres.contains(x.name.as_str()) => Some(format!("le port « {} » fait déjà partie d'un agrégat ou d'un pont", x.name)),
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
    signaler6(ir, &p, six, points);
    if !fgt {
        a_verifier(ir, &p, points);
    } else {
        for i in p.ports.iter().chain(&p.creees).filter(|i| i.pppoe.is_some()) {
            points.push(point("manual", format!("Interface {}", i.name), "PPPoE écrit sans identifiant ni mot de passe : les ressaisir. Vérifier aussi la route par défaut, reçue de l'opérateur."));
        }
        for i in p.creees.iter().filter(|i| i.genre == TypeIf::Pont) {
            points.push(point("verify", format!("Interface {}", i.name), "Pont écrit en commutateur logiciel, avec filtrage entre ses ports (explicit) : ajouter les règles voulues entre eux. Ses ports doivent être libres de toute adresse et de toute règle."));
        }
    }
    if !p.ports.is_empty() || !p.creees.is_empty() {
        points.push(point("verify", "Interfaces", if fgt {
            "Accès d'administration non repris : allowaccess n'est écrit que si une règle vers le pare-feu l'ouvrait à tous côté interne. Vérifier aussi l'adresse des ports existants avant d'importer, pour ne pas perdre l'accès."
        } else {
            "Accès d'administration non repris. Rien n'est appliqué tant que CONFIG NETWORK INTERFACE ACTIVATE n'est pas lancé. Vérifier que les ports ne sont plus dans le pont d'usine et n'ont pas gardé une ancienne adresse, et que les numéros vlan0, agg0, bridge0, dialup0… sont libres sur la cible."
        }));
    }
    p
}

/// Points propres à Stormshield, que la documentation seule ne permet pas de trancher.
fn a_verifier(ir: &Ir, p: &Plan, points: &mut Vec<Point>) {
    let mut etiquettes: HashMap<i64, Vec<&str>> = HashMap::new();
    for i in p.creees.iter() {
        let lieu = format!("Interface {}", i.name);
        match i.genre {
            TypeIf::Vlan => {
                etiquettes.entry(i.tag).or_default().push(&i.name);
                if ir.ifaces.get(&i.parent).is_some_and(|x| x.genre == TypeIf::Agregat) {
                    points.push(point("verify", lieu, "VLAN sur un agrégat : non vérifié dans la documentation Stormshield, à contrôler après import."));
                }
            }
            TypeIf::Agregat => points.push(point("verify", lieu, format!("Agrégat : réservé à certains modèles Stormshield.{}", if i.mode == "failover" { " Choisir le port principal (Master) à la main." } else { "" }))),
            TypeIf::Pont => points.push(point("verify", lieu, if i.mode == "explicit" {
                "Commutateur écrit en pont. Le trafic entre ses ports suivait déjà des règles : vérifier qu'elles s'appliquent toujours. Le pont d'usine (bridge0) peut déjà exister."
            } else {
                "Commutateur écrit en pont. Le trafic entre ses ports passait librement ; un pont Stormshield le filtre sans doute (non vérifié) : ajouter au besoin une règle limitée à ces ports. Le pont d'usine (bridge0) peut déjà exister."
            })),
            TypeIf::Modem => points.push(point("manual", lieu, "PPPoE : DialAuthName et DialAuthKey sont vides, les saisir avant l'import. Vérifier aussi la route par défaut par ce modem.")),
            _ => {}
        }
    }
    let mut l: Vec<_> = etiquettes.into_iter().filter(|x| x.1.len() > 1).collect();
    l.sort();
    for (tag, noms) in l {
        points.push(point("manual", format!("VLAN {tag}"), format!("Même numéro sur plusieurs ports ({}) : Stormshield demande un numéro unique, sauf VLAN traversant un pont. En changer un des deux côtés du lien.", noms.join(", "))));
    }
}

fn texte(s: &str, n: usize) -> String {
    format!("\"{}\"", tronque(&clean(s), n))
}

/// `six` : la version visée reçoit de l'IPv6.
pub fn fortigate(ir: &Ir, six: bool, points: &mut Vec<Point>) -> Fichier {
    let p = planifier(ir, true, six, points);
    let mut o: Vec<String> = vec![];
    let q = |n: &str| format!("\"{}\"", ir.map_if(n));
    let mut ponts: Vec<String> = vec![];
    for i in p.creees.iter().filter(|i| i.genre == TypeIf::Pont) {
        ponts.extend([format!("    edit {}", q(&i.name)), "        set vdom \"root\"".into(), format!("        set member {}", i.membres.iter().map(|m| q(m)).collect::<Vec<_>>().join(" ")), "        set intra-switch-policy explicit".into(), "    next".into()]);
    }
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
            TypeIf::Pont => set("type switch".into()),
            TypeIf::Vlan => {
                set(format!("interface {}", q(&i.parent)));
                set(format!("vlanid {}", i.tag));
            }
            _ => {}
        }
        if i.refus.is_none() {
            if i.pppoe.is_some() {
                set("mode pppoe".into());
                if let Some(x) = i.pppoe.as_deref().filter(|x| !x.is_empty()) {
                    set(format!("service-name {}", texte(x, 60)));
                }
            } else if i.dhcp {
                set("mode dhcp".into());
            } else if let Some((a, l)) = i.ip {
                if !neuve {
                    set("mode static".into());
                }
                set(format!("ip {} {}", n2ip(a), n2ip(len2mask(l))));
            }
            // Le défaut de FortiOS est « enable » : une route par défaut reçue passerait devant les autres.
            if let Some(oui) = i.defaut_recu.filter(|_| i.dhcp || i.pppoe.is_some()) {
                set(format!("defaultgw {}", if oui { "enable" } else { "disable" }));
            }
        }
        if !i.acces.is_empty() {
            // Sur un port existant, on ajoute sans retirer : l'accès en cours ne doit pas être perdu.
            o.push(format!("        {} allowaccess {}", if neuve { "set" } else { "append" }, i.acces.join(" ")));
        }
        let mut set = |s: String| o.push(format!("        set {s}"));
        if !i.relais.is_empty() && crate::reseau::externe(ir, &i.name).is_none() {
            set("dhcp-relay-service enable".into());
            set(format!("dhcp-relay-ip {}", i.relais.iter().map(|a| format!("\"{}\"", n2ip(*a))).collect::<Vec<_>>().join(" ")));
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
        // « ip6-allowaccess » n'est jamais écrit : il ouvrirait l'administration.
        if let Some(((a, l), autres)) = adresses6(ir, &i.name).split_first().filter(|_| six && i.refus.is_none()) {
            o.push("        config ipv6".into());
            if !neuve {
                o.push("            set ip6-mode static".into());
            }
            o.push(format!("            set ip6-address {}/{l}", texte6(*a)));
            if !autres.is_empty() {
                o.push("            config ip6-extra-addr".into());
                o.extend(autres.iter().flat_map(|(a, l)| [format!("                edit {}/{l}", texte6(*a)), "                next".into()]));
                o.push("            end".into());
            }
            o.push("        end".into());
        }
        o.push("    next".into());
    }
    if !o.is_empty() {
        o.insert(0, "config system interface".into());
        if !ponts.is_empty() {
            ponts.insert(0, "config system switch-interface".into());
            ponts.extend(["end".into(), String::new()]);
            o.splice(0..0, ponts);
        }
        o.extend(["end".into(), String::new()]);
    }
    Fichier { id: "ifs", nom: "fortigate-interfaces.conf", label: "Interfaces", texte: o.join("\n") }
}

pub fn stormshield(ir: &Ir, points: &mut Vec<Point>) -> Fichier {
    let p = planifier(ir, false, true, points);
    let mut o: Vec<String> = vec![];
    // Nom système de chaque interface : ethernet1, agg0, vlan3…
    let mut sys: HashMap<&str, String> = ir.ifaces.values().filter(|i| matches!(i.genre, TypeIf::Port | TypeIf::Inconnu)).filter_map(|i| Some((i.name.as_str(), systeme(ir, &ir.map_if(&i.name))?))).collect();
    // Sans la conf ni le modèle de la cible, le numéro de port n'est qu'une supposition : la dire.
    let supposes: Vec<String> = ir.ifaces.values().filter(|i| p.ports.iter().any(|x| x.name == i.name) || p.creees.iter().any(|x| x.parent == i.name || x.membres.contains(&i.name)))
        .filter(|i| !ir.ports_cible.contains_key(&ir.map_if(&i.name).to_lowercase())).filter_map(|i| Some(format!("{} = {}", ir.map_if(&i.name), sys.get(i.name.as_str())?))).collect();
    if !supposes.is_empty() {
        points.push(point("verify", "Ports physiques", format!("Noms système déduits de la règle générale, qui ne vaut pas pour tous les modèles : {}. Comparer avec CONFIG NETWORK INTERFACE SHOW sur l'équipement, ou charger sa conf comme cible.", supposes.join(", "))));
    }
    let (mut na, mut nb, mut nv, mut np, mut nm) = (0, 0, 0, 0, 0);
    for i in &p.creees {
        let (pre, k) = match i.genre {
            TypeIf::Agregat => ("agg", &mut na),
            TypeIf::Boucle => ("loopback", &mut nb),
            TypeIf::Pont => ("bridge", &mut np),
            TypeIf::Modem => ("dialup", &mut nm),
            _ => ("vlan", &mut nv),
        };
        sys.insert(&i.name, format!("{pre}{k}"));
        *k += 1;
    }
    let commun = |i: &Iface| {
        let mtu = i.mtu.map_or(String::new(), |m| format!(" MTU={m}"));
        let c = [&i.alias, &i.comment].map(|x| clean(x)).into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" - ");
        let c = if c.is_empty() { c } else { format!(" comment={}", texte(&c, 200)) };
        format!(" Protected={} State={}{mtu}{c}", u8::from(!i.wan), u8::from(!i.off))
    };
    let adresse = |i: &Iface, (a, l): (i64, i64)| format!("CONFIG NETWORK INTERFACE ADDRESS ADD ifname={} address={} mask={}", sys[i.name.as_str()], n2ip(a), n2ip(len2mask(l)));
    let (mut secondaires, mut six) = (vec![], vec![]);
    let apres = |i: &&&Iface| matches!(i.genre, TypeIf::Vlan | TypeIf::Modem);
    for i in p.creees.iter().filter(|i| !apres(i)).chain(&p.ports).chain(p.creees.iter().filter(apres)) {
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
                TypeIf::Pont => format!(" Interfaces={}", i.membres.iter().map(|m| sys[m.as_str()].clone()).collect::<Vec<_>>().join(",")),
                TypeIf::Modem => {
                    let svc = i.pppoe.as_deref().filter(|x| !x.is_empty()).map_or(String::new(), |x| format!(" DialService={}", texte(x, 60)));
                    format!(" DialType=PPPoE DialInterface={} DialAuthName=\"\" DialAuthKey=\"\" DialMode=ddial{svc}", sys[i.parent.as_str()])
                }
                TypeIf::Vlan => format!(" Physical={} Tag={}", sys[i.parent.as_str()], i.tag),
                _ => String::new(),
            };
            let ip = if i.dhcp { " Address=DHCP".into() } else { i.ip.map_or(String::new(), |(a, l)| format!(" Address={} Mask={}", n2ip(a), n2ip(len2mask(l)))) };
            o.push(format!("CONFIG NETWORK INTERFACE CREATE ifname={s} name={}{propre}{ip}{}", ir.map_if(&i.name), commun(i)));
        }
        if !i.dhcp && i.refus.is_none() {
            secondaires.extend(i.secondaires.iter().map(|&x| adresse(i, x)));
        }
        if i.refus.is_none() {
            six.extend(adresses6(ir, &i.name).iter().map(|(a, l)| format!("CONFIG NETWORK INTERFACE IPV6 ADDRESS ADD ifname={s} address={} mask={l}", texte6(*a))));
        }
    }
    o.extend(secondaires);
    o.extend(six);
    if !o.is_empty() {
        o.push(String::new());
    }
    Fichier { id: "ifs", nom: "stormshield-interfaces.txt", label: "Interfaces", texte: o.join("\n") }
}

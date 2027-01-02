//! SD-WAN : zones, liens, sondes et règles du FortiGate, objets routeur et routage par règle du Stormshield.
//!
//! FortiGate choisit le lien à part des politiques (config system sdwan). Stormshield le choisit dans la
//! route par défaut et dans chaque règle de filtrage (`route=`), à l'aide d'un objet routeur.
//! Un tunnel IPsec n'entre jamais dans un objet routeur : Stormshield le choisit d'après les adresses.

use crate::lit_fgt::{Arbre, Noeud};
use crate::modele::*;
use crate::outils::*;
use crate::reseau::{adresse, ou_rien, sous};
use crate::vpn::{a_bloquer, inter, non_lus};
use std::collections::{HashMap, HashSet};

type Champs = HashMap<String, String>;

/// Lien actif d'un SD-WAN FortiGate.
#[derive(Clone, Debug, Default)]
pub struct Membre {
    pub id: String,
    pub ifc: String,
    gw: Option<i64>,
    zone: String,
    cout: i64,
    priorite: i64,
    poids: i64,
}
#[derive(Clone, Debug, Default, PartialEq)]
struct Seuils {
    /// Millisecondes.
    latence: Option<i64>,
    gigue: Option<i64>,
    /// Pour cent.
    perte: Option<String>,
}
/// Rythme du test d'un lien, en secondes et en nombre d'essais.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Rythme {
    frequence: Option<i64>,
    attente: Option<i64>,
    essais: Option<i64>,
    retours: Option<i64>,
}
#[derive(Clone, Debug, Default)]
struct Sonde {
    nom: String,
    protocole: String,
    /// La cible est le serveur DNS de l'équipement.
    dns_systeme: bool,
    port: i64,
    cibles: Vec<String>,
    /// Liens suivis ; vide : tous.
    suivis: Vec<String>,
    rythme: Rythme,
    arrondi: bool,
    seuils: Vec<(String, Seuils)>,
}
impl Sonde {
    fn cible(&self) -> Option<i64> {
        self.cibles.first().and_then(|c| ip2n(c))
    }
    /// Un test qui a un équivalent dans un objet routeur.
    fn traduisible(&self) -> bool {
        self.cible().is_some() && (self.protocole == "ping" || (self.protocole == "tcp-connect" && self.port > 0))
    }
    fn suit(&self, l: &[&Membre]) -> bool {
        self.suivis.is_empty() || l.iter().all(|m| self.suivis.contains(&m.id))
    }
}
/// Règle de choix du lien (config service).
#[derive(Clone, Debug, Default)]
struct Choix {
    nom: String,
    src: Vec<String>,
    dst: Vec<String>,
    src_neg: bool,
    dst_neg: bool,
    entrees: Vec<String>,
    /// `None` : tous les services.
    svc: Option<Atom>,
    mode: String,
    partage: Option<String>,
    liens: Vec<String>,
    sla: Vec<(String, String)>,
    /// Conditions qui n'ont pas d'équivalent.
    refus: Vec<String>,
    notes: Vec<String>,
}
/// Passerelle d'un objet routeur.
#[derive(Clone, Debug, Default)]
struct Lien {
    ifc: String,
    gw: Option<i64>,
    poids: i64,
    secours: bool,
    teste: bool,
    /// Adresses ou noms testés ; vide : la passerelle elle-même.
    cibles: Vec<String>,
}
#[derive(Clone, Debug, Default)]
pub struct Routeur {
    pub nom: String,
    liens: Vec<Lien>,
    /// `none`, `srchash` ou `connhash`.
    partage: String,
    port: Option<i64>,
    rythme: Rythme,
    seuils: Option<Seuils>,
    bloque: bool,
    tous_secours: bool,
    /// Une passerelle est jointe par un tunnel IPsec.
    tunnel: bool,
    refus: Vec<String>,
    notes: Vec<String>,
}
impl Routeur {
    fn principaux(&self) -> impl Iterator<Item = &Lien> {
        self.liens.iter().filter(|l| !l.secours)
    }
    fn partage(&self) -> bool {
        self.partage != "none" && self.principaux().count() > 1
    }
    fn ifs(&self) -> String {
        self.liens.iter().map(|l| l.ifc.clone()).collect::<Vec<_>>().join(", ")
    }
}
/// Part d'une règle de filtrage qui passe par un objet routeur.
#[derive(Clone, Debug)]
pub struct Chemin {
    pub src: (Vec<String>, bool),
    pub dst: (Vec<String>, bool),
    pub svc: Vec<String>,
    pub sif: Vec<String>,
    /// Vide : trafic à bloquer vers les WAN.
    pub routeur: String,
    /// Raison du blocage, écrite en commentaire.
    pub motif: &'static str,
    /// Toute la règle est concernée.
    pub total: bool,
}
/// Le trafic prenait un tunnel absent : sans blocage, il sortirait en clair.
const ABSENT: &str = "tunnel IPsec absent, a retirer ensuite";
/// Le trafic partait par un lien que la politique ne permet pas : il était refusé.
const REFUSE: &str = "lien SD-WAN non permis";
/// Route qui passe par une zone SD-WAN ou par un objet routeur.
#[derive(Clone, Debug)]
struct Voie {
    lieu: String,
    route: Route,
    par: Vec<String>,
}
#[derive(Clone, Debug, Default)]
pub struct Sdwan {
    pub membres: Vec<Membre>,
    zones: Vec<String>,
    sondes: Vec<Sonde>,
    choix: Vec<Choix>,
    mode: String,
    voies: Vec<Voie>,
    /// Vers Stormshield : objet routeur de la route par défaut, puis des routes statiques.
    pub defaut: Option<String>,
    pub statiques: Vec<(Route, String)>,
    /// Objets adresse à écrire en plus de ceux des règles.
    pub extras: Vec<String>,
    pub plan: Option<Plan>,
}

/* ---------- lecture FortiGate ---------- */

const SERVICE: &[&str] = &[
    "name", "mode", "src", "dst", "src-negate", "dst-negate", "protocol", "start-port", "end-port", "health-check", "link-cost-factor", "link-cost-threshold", "priority-members", "priority-zone",
    "status", "load-balance", "hash-mode", "input-device", "addr-mode", "role", "hold-down-time", "comment", "uuid", "default", "gateway", "tie-break", "internet-service", "sla-compare-method",
];
/// Conditions d'une règle SD-WAN sans équivalent, et leur valeur neutre.
const CONDITIONS: &[(&str, &[&str], &str)] = &[
    ("internet-service", &["disable"], "Internet Service"),
    ("tos-mask", &["0x00", "0x0", "0"], "champ DSCP"),
    ("users", &[], "utilisateurs"),
    ("groups", &[], "groupes d'utilisateurs"),
    ("input-zone", &[], "zone d'entrée"),
    ("input-device-negate", &["disable"], "négation de l'interface d'entrée"),
    ("start-src-port", &["1", "0"], "port source"),
    ("end-src-port", &["65535", "0"], "port source"),
    ("src6", &[], "adresses IPv6"),
    ("dst6", &[], "adresses IPv6"),
];
fn entier(e: &Noeud, k: &str, d: i64) -> i64 {
    num(&e.ou(k, "")).unwrap_or(d)
}
/// Millisecondes en secondes entières, au moins une.
fn secondes(ms: i64) -> i64 {
    ((ms + 999) / 1000).max(1)
}

/// Liens actifs, sondes et règles d'un bloc `config system sdwan` en service.
pub(crate) fn lire_fgt(ir: &mut Ir, t: &Arbre, n: &Noeud) {
    let sd = &mut ir.sdwan;
    sd.mode = n.ou("load-balance-mode", "source-ip-based");
    for m in sous(t, n, "members").into_iter().filter(|m| !m.est("status", "disable") && m.plein("interface")) {
        let poids = if sd.mode == "measured-volume-based" { entier(m, "volume-ratio", 1) } else { entier(m, "weight", 1) };
        sd.membres.push(Membre { id: m.nom.clone(), ifc: m.ou("interface", ""), gw: adresse(m, "gateway"), zone: m.ou("zone", "virtual-wan-link"), cout: entier(m, "cost", 0), priorite: entier(m, "priority", 1).max(1), poids: poids.max(1) });
    }
    sd.zones = uniq(sd.zones.iter().cloned().chain(sd.membres.iter().map(|m| m.zone.clone())));
    for h in sous(t, n, "health-check") {
        let suivis = h.liste("members");
        let (i, p) = (entier(h, "interval", 500), entier(h, "probe-timeout", 500));
        sd.sondes.push(Sonde {
            nom: h.nom.clone(), protocole: h.ou("protocol", "ping"), port: entier(h, "port", 0), cibles: h.liste("server"), dns_systeme: h.est("system-dns", "enable"),
            suivis: if suivis.iter().any(|m| m == "0") { vec![] } else { suivis },
            rythme: Rythme { frequence: Some(secondes(i)), attente: Some(secondes(p)), essais: Some(entier(h, "failtime", 5)), retours: Some(entier(h, "recoverytime", 5)) },
            arrondi: i % 1000 != 0 || p % 1000 != 0,
            seuils: sous(t, h, "sla").into_iter().map(|s| {
                let f = if s.plein("link-cost-factor") { s.liste("link-cost-factor") } else { ["latency", "jitter", "packet-loss"].map(String::from).into() };
                let v = |c: &str, k: &str, d: i64| f.iter().any(|x| x == c).then(|| entier(s, k, d));
                (s.nom.clone(), Seuils { latence: v("latency", "latency-threshold", 5), gigue: v("jitter", "jitter-threshold", 5), perte: v("packet-loss", "packetloss-threshold", 0).map(|x| x.to_string()) })
            }).collect(),
        });
    }
    let mut points = vec![];
    for r in sous(t, n, "service") {
        let nom = if r.plein("name") { r.ou("name", "") } else { r.nom.clone() };
        if r.est("status", "disable") {
            points.push(point("info", format!("Règle SD-WAN {nom}"), "Désactivée dans la conf lue : non reprise."));
            continue;
        }
        let tout = |k: &str| { let l = r.liste(k); if l.iter().any(|x| x == "all") { vec!["any".to_string()] } else { l } };
        let mut c = Choix { nom, src: tout("src"), dst: tout("dst"), src_neg: r.est("src-negate", "enable"), dst_neg: r.est("dst-negate", "enable"), entrees: r.liste("input-device"), mode: r.ou("mode", "manual"), ..Default::default() };
        for (k, neutres, m) in CONDITIONS {
            if r.plein(k) && !r.liste(k).iter().all(|v| neutres.contains(&v.as_str())) && !c.refus.iter().any(|x| x == m) {
                c.refus.push(m.to_string());
            }
        }
        // Une source absente vaut toutes les sources ; une destination absente ne se devine pas.
        if c.src.is_empty() {
            c.src = vec!["any".into()];
        }
        if c.dst.is_empty() && c.refus.is_empty() {
            c.refus.push("destination absente".into());
        }
        let (p, a, b) = (entier(r, "protocol", 0), entier(r, "start-port", 1), entier(r, "end-port", 65535));
        let ports = a > 1 || b < 65535;
        c.svc = match p {
            0 if ports => { c.refus.push("ports sans protocole".into()); None }
            0 => None,
            6 | 17 => Some(Atom::new(p, a.max(1), b)),
            1 => Some(Atom::new(1, 0, 255)),
            _ => Some(Atom::new(p, 0, 65535)),
        };
        if c.mode == "load-balance" || r.est("load-balance", "enable") {
            c.partage = Some(r.ou("hash-mode", "round-robin"));
        }
        c.liens = r.liste("priority-members");
        for z in r.liste("priority-zone") {
            c.liens.extend(sd.membres.iter().filter(|m| m.zone == z).map(|m| m.id.clone()));
        }
        c.liens = uniq(std::mem::take(&mut c.liens));
        c.sla = sous(t, r, "sla").into_iter().map(|s| (s.nom.clone(), s.ou("id", "1"))).collect();
        if r.est("default", "enable") || r.est("gateway", "enable") {
            c.notes.push("Les options default et gateway, qui contournent la table de routage, n'ont pas d'équivalent.".into());
        }
        if r.plein("tie-break") && !["zone", "cfg-order"].contains(&r.ou("tie-break", "").as_str()) {
            c.notes.push("Départage des liens (tie-break) non repris.".into());
        }
        let reste = non_lus(r.sets.iter().filter(|(k, _)| !CONDITIONS.iter().any(|x| x.0 == **k)).map(|(k, v)| (k, v.join(" "))), SERVICE);
        if !reste.is_empty() {
            c.notes.push(format!("Réglages non repris : {}.", premiers(&reste, 8)));
        }
        sd.choix.push(c);
    }
    ir.issues.extend(points);
}

impl Sdwan {
    /// Listes de noms d'objets adresse.
    pub(crate) fn objets(&mut self, f: impl FnMut(&mut Vec<String>)) {
        self.choix.iter_mut().flat_map(|c| [&mut c.src, &mut c.dst]).chain([&mut self.extras]).for_each(f);
    }
    pub(crate) fn renommer(&mut self, mut change: impl FnMut(&mut String)) {
        self.membres.iter_mut().map(|m| &mut m.ifc).chain(self.choix.iter_mut().flat_map(|c| &mut c.entrees)).for_each(&mut change);
    }
}
/// Route FortiGate par des zones SD-WAN : gardée pour le choix de l'objet routeur.
pub(crate) fn voie_fgt(ir: &mut Ir, e: &Noeud, r: &Route, zones: Vec<String>) {
    // Par une zone SD-WAN, la distance par défaut est 1 et non 10.
    let distance = if e.plein("distance") { r.distance } else { 1 };
    ir.sdwan.voies.push(Voie { lieu: format!("Route {}", e.nom), route: Route { distance, ..r.clone() }, par: zones });
}

/* ---------- vers Stormshield ---------- */

/// Noms déjà pris, tels qu'ils seront écrits : un objet routeur ne doit remplacer aucun objet du client.
fn noms_pris(ir: &Ir) -> Nommeur {
    let mut n = Nommeur::new(60, true);
    for k in ir.addr.keys().chain(ir.agrp.keys()) {
        n.get(&format!("a:{k}"), k);
    }
    for k in ir.svc.keys().chain(ir.sgrp.keys()) {
        n.get(&format!("s:{k}"), k);
    }
    n
}
/// Interfaces WAN par où une règle peut sortir : les seules à bloquer.
pub fn sorties_wan(ir: &Ir, membres: &[Membre], dif: &[String]) -> Vec<String> {
    uniq(ir.wans().into_iter().chain(membres.iter().map(|m| m.ifc.clone())).filter(|w| ir.tunnel(w).is_none() && (dif.is_empty() || dif.contains(w))))
}
/// Sans répartition, Stormshield n'utilise que la première passerelle principale, puis le premier secours.
fn sans_partage(r: &mut Routeur) {
    r.partage = "none".into();
    r.tous_secours = false;
    r.liens.iter_mut().enumerate().for_each(|(k, l)| l.secours = k > 0);
}
/// Dit quels liens ne prendront jamais le relais.
fn relais(r: &Routeur) -> Option<String> {
    let noms = |l: &[&Lien]| l.iter().map(|x| x.ifc.clone()).collect::<Vec<_>>().join(", ");
    let (p, s): (Vec<&Lien>, Vec<&Lien>) = r.liens.iter().partition(|l| !l.secours);
    (s.len() > 1 && !r.tous_secours).then(|| format!("Stormshield n'active que le premier secours : {} sert, {} prend le relais, mais {} ne sert jamais. Changer l'ordre au besoin.", noms(&p), s[0].ifc, noms(&s[1..])))
}
/// Passerelles d'un objet routeur, ou ce qui empêche de le créer.
fn liens(ir: &Ir, l: &[&Membre], tous: &[Membre], reprises: &HashSet<String>) -> Result<Vec<Lien>, String> {
    if let Some(m) = l.iter().find(|m| ir.tunnel(&m.ifc).is_some()) {
        return Err(format!("« {} » est un tunnel IPsec, que Stormshield choisit d'après les adresses et non par un objet routeur", m.ifc));
    }
    let perdus: Vec<String> = l.iter().filter(|m| m.gw.is_none() || !reprises.contains(&m.ifc)).map(|m| m.ifc.clone()).collect();
    if !perdus.is_empty() {
        return Err(format!("passerelle inconnue ou interface non reprise pour {}", perdus.join(", ")));
    }
    // Stormshield trouve le lien par l'adresse de la passerelle : deux liens ne peuvent pas la partager.
    if let Some((m, o)) = l.iter().find_map(|m| Some((m, tous.iter().find(|o| o.ifc != m.ifc && o.gw == m.gw && ir.tunnel(&o.ifc).is_none())?))) {
        return Err(format!("{} et {} ont la même passerelle {}, qu'un objet routeur ne peut pas distinguer", m.ifc, o.ifc, m.gw.map_or(String::new(), n2ip)));
    }
    Ok(l.iter().map(|m| Lien { ifc: m.ifc.clone(), gw: m.gw, poids: m.poids, teste: true, ..Default::default() }).collect())
}
/// Met une sonde dans un objet routeur.
fn sonder(r: &mut Routeur, s: &Sonde) {
    r.rythme = s.rythme;
    r.port = (s.protocole == "tcp-connect").then_some(s.port);
    r.liens.iter_mut().for_each(|l| l.cibles = s.cibles.first().cloned().into_iter().collect());
}
/// Objet routeur d'une ou plusieurs zones : ce que fait la règle implicite.
fn de_zones(ir: &Ir, sd: &Sdwan, zones: &[String], reprises: &HashSet<String>, servies: &mut HashSet<String>, points: &mut Vec<Point>) -> Result<Routeur, String> {
    let l: Vec<&Membre> = sd.membres.iter().filter(|m| zones.contains(&m.zone)).collect();
    if l.is_empty() {
        return Err("aucun lien actif".into());
    }
    let mut r = Routeur { liens: liens(ir, &l, &sd.membres, reprises)?, bloque: true, ..Default::default() };
    let lieu = format!("SD-WAN {}", zones.join(", "));
    let mut dire = |m: String| points.push(point("verify", lieu.clone(), m));
    let premier = l.iter().map(|m| m.priorite).min().unwrap_or(1);
    let rangs: HashSet<i64> = l.iter().map(|m| m.priorite).filter(|&p| p != premier).collect();
    for (x, m) in r.liens.iter_mut().zip(&l) {
        x.secours = m.priorite != premier;
    }
    r.tous_secours = rangs.len() == 1;
    if !rangs.is_empty() {
        let p = |s: bool| r.liens.iter().filter(|x| x.secours == s).map(|x| x.ifc.clone()).collect::<Vec<_>>().join(", ");
        dire(format!("Priorité des liens reprise : {} en service, {} en secours.", p(false), p(true)));
        // Les secours se suivent dans l'ordre de leur priorité.
        let mut ordre: Vec<(i64, Lien)> = l.iter().map(|m| m.priorite).zip(r.liens.drain(..)).collect();
        ordre.sort_by_key(|x| x.0);
        r.liens = ordre.into_iter().map(|x| x.1).collect();
    }
    let seul = l.len() == 1;
    // Seules les répartitions par sessions et par volume tiennent compte des poids.
    let sans_poids = sd.mode.starts_with("source-");
    let inegaux = l.iter().any(|m| m.poids != l[0].poids);
    if sans_poids {
        if inegaux {
            dire(format!("Poids des liens non repris : le FortiGate les ignore en répartition « {} », à parts égales. Poids 1 écrit partout.", clean(&sd.mode)));
        }
        r.liens.iter_mut().for_each(|x| x.poids = 1);
    }
    r.partage = match sd.mode.as_str() {
        "source-ip-based" => {
            "srchash"
        }
        "usage-based" => {
            if !seul {
                dire("Débordement vers un autre lien selon le débit (usage-based) sans équivalent : le premier lien prend tout, les suivants servent de secours.".into());
            }
            "none"
        }
        x => {
            if !seul {
                dire(format!("Répartition « {} » sans équivalent exact : répartition par connexion{}.", clean(x), if x == "source-dest-ip-based" { ", une même paire d'adresses peut donc changer de lien" } else { ", selon les poids" }));
            }
            "connhash"
        }
    }.into();
    if r.partage == "none" {
        sans_partage(&mut r);
    }
    match sd.sondes.iter().filter(|s| s.traduisible() && s.suit(&l)).min_by_key(|s| s.protocole != "ping") {
        Some(s) => {
            sonder(&mut r, s);
            servies.insert(s.nom.clone());
        }
        None if !seul => dire("Aucune sonde reprenable ne surveille tous les liens de cette zone : objet routeur écrit sans test choisi. Sans test, Stormshield ne bascule pas.".into()),
        None => {}
    }
    points.extend(relais(&r).map(|m| point("manual", lieu, m)));
    Ok(r)
}
/// Objet routeur d'une règle SD-WAN.
fn de_choix(ir: &Ir, sd: &Sdwan, c: &Choix, reprises: &HashSet<String>, servies: &mut HashSet<String>, notes: &mut Vec<String>) -> Result<Routeur, String> {
    let mut l: Vec<&Membre> = c.liens.iter().filter_map(|i| sd.membres.iter().find(|m| m.id == *i)).collect();
    if l.is_empty() {
        return Err("aucun lien actif cité".into());
    }
    if c.mode == "sla" && c.partage.is_none() {
        l.sort_by_key(|m| m.cout); // tri stable : à coût égal, l'ordre de préférence reste
    }
    let mut r = Routeur { liens: liens(ir, &l, &sd.membres, reprises)?, partage: "none".into(), ..Default::default() };
    let voulue = c.sla.first().and_then(|(n, id)| Some((sd.sondes.iter().find(|s| s.nom == *n)?, id)));
    if c.mode == "sla" {
        match voulue.and_then(|(s, id)| Some((s, s.seuils.iter().find(|x| x.0 == *id)?))) {
            Some((_, (_, x))) => {
                let mut x = x.clone();
                if x.gigue.is_some_and(|g| g > 30) {
                    notes.push(format!("Seuil de gigue de {} ms ramené à 30 ms, le maximum de Stormshield.", x.gigue.unwrap_or(0)));
                    x.gigue = Some(30);
                }
                r.seuils = Some(x);
            }
            None => notes.push("Seuils de qualité introuvables : l'ordre des liens est repris, pas leur qualité.".into()),
        }
        if c.sla.len() > 1 {
            notes.push("Plusieurs sondes à respecter : seuls les seuils de la première sont repris.".into());
        }
    }
    if ["priority", "auto"].contains(&c.mode.as_str()) && l.len() > 1 {
        notes.push("Choix du meilleur lien sans équivalent : le premier de la liste sert tant qu'il répond.".into());
    }
    if let Some(h) = &c.partage {
        r.partage = if h == "source-ip-based" { "srchash" } else { "connhash" }.into();
        r.liens.iter_mut().for_each(|x| x.poids = 1);
        if r.partage == "connhash" {
            notes.push(format!("Répartition « {} » remplacée par une répartition par connexion.", clean(h)));
        }
    } else {
        r.liens.iter_mut().for_each(|x| x.poids = 1);
        sans_partage(&mut r);
        notes.extend(relais(&r));
    }
    let s = match voulue {
        Some((s, _)) => Some(s).filter(|s| s.traduisible() && s.suit(&l)),
        None => sd.sondes.iter().filter(|s| s.traduisible() && s.suit(&l)).min_by_key(|s| s.protocole != "ping"),
    };
    match s {
        Some(s) => {
            sonder(&mut r, s);
            servies.insert(s.nom.clone());
        }
        None => {
            r.seuils = None;
            if l.len() > 1 || c.mode == "sla" {
                notes.push("Aucune sonde reprenable ne surveille tous ces liens : écrit sans test choisi ni seuil. Sans test, Stormshield ne bascule pas.".into());
            }
        }
    }
    Ok(r)
}

/// Un bout de règle : des noms déjà connus, ou des adresses calculées.
enum Bout {
    Noms(Vec<String>, bool),
    Iv(Vec<Iv>),
}
/// Part d'une règle de filtrage, avant de nommer ses objets.
struct Part {
    src: Bout,
    dst: Bout,
    svc: Option<Vec<Atom>>,
    sif: Vec<String>,
    routeur: String,
    motif: &'static str,
    total: bool,
}
/// Une partie est un nom DNS et l'autre des adresses : le recouvrement ne se calcule pas.
fn flou(a: &Cote, b: &Cote) -> bool {
    !overlaps(a, b) && ((!a.op.is_empty() && !b.iv.is_empty()) || (!b.op.is_empty() && !a.iv.is_empty()))
}
/// Partie commune. `Ok(None)` : rien. `Err` : indécidable.
fn commun(a: &Cote, na: (&[String], bool), b: &Cote, nb: (&[String], bool), dans: Option<&[Iv]>) -> Result<Option<Bout>, ()> {
    if a.missing || b.missing {
        return Err(());
    }
    if !overlaps(a, b) {
        return Ok(None);
    }
    let iv = inter(&a.iv, &b.iv);
    if let Some(d) = dans {
        let r = inter(&iv, d);
        if r != merge(&iv) || iv.is_empty() {
            return if a.op.is_empty() && b.op.is_empty() { Ok((!r.is_empty()).then_some(Bout::Iv(r))) } else { Err(()) };
        }
    }
    if covers(b, a) {
        return Ok(Some(Bout::Noms(na.0.to_vec(), na.1)));
    }
    if covers(a, b) {
        return Ok(Some(Bout::Noms(nb.0.to_vec(), nb.1)));
    }
    if a.op.is_empty() && b.op.is_empty() { Ok(Some(Bout::Iv(iv))) } else { Err(()) }
}
fn nommer(ir: &mut Ir, b: Bout) -> (Vec<String>, bool) {
    match b {
        Bout::Noms(l, n) => (l, n),
        Bout::Iv(l) => (l.into_iter().map(|(a, b)| {
            let n = match span_len(a, b) {
                Some(32) => format!("SDW_{}", n2ip(a)),
                Some(m) => format!("SDW_{}_{m}", n2ip(a)),
                None => format!("SDW_{}-{}", n2ip(a), n2ip(b)),
            };
            ir.nouvelle_addr(&n.replace('.', "_"), a, b)
        }).collect(), false),
    }
}
fn nets(l: impl Iterator<Item = (i64, i64)>) -> Vec<Iv> {
    merge(&l.map(|(a, l)| (net_start(a, l), net_start(a, l) + taille(l) - 1)).collect::<Vec<_>>())
}
/// Au-delà, une règle découpée en adresses ne se relit plus.
const TROP: usize = 40;

/// FortiGate vers Stormshield : décide des objets routeur et des règles qui les utilisent.
pub fn juger_sns(ir: &mut Ir) {
    if ir.sdwan.zones.is_empty() {
        return;
    }
    let sd = std::mem::take(&mut ir.sdwan);
    let reprises = crate::ecrit_ifs::reprises(ir, false);
    let (mut points, mut servies, mut o) = (vec![], HashSet::new(), Sdwan { membres: sd.membres.clone(), ..Default::default() });

    // Zones : un objet routeur par groupe de zones cité par une route, puis un par zone restante.
    let mut faits: Vec<(Vec<String>, String)> = vec![];
    let mut refus: HashSet<String> = HashSet::new();
    let mut noms = noms_pris(ir);
    let mut routeur = |ir: &mut Ir, noms: &mut Nommeur, zones: &[String], points: &mut Vec<Point>| -> Option<String> {
        if let Some(x) = faits.iter().find(|x| x.0 == zones) {
            return Some(x.1.clone());
        }
        match de_zones(ir, &sd, zones, &reprises, &mut servies, points) {
            Ok(mut r) => {
                let voulu = format!("SDWAN_{}", zones.iter().map(|z| crate::ecrit_ifs::nom_sur(z)).collect::<Vec<_>>().join("_"));
                r.nom = noms.get(&format!("z:{}", zones.join("\0")), &tronque(&voulu, 56));
                let n = r.nom.clone();
                ir.routeurs.push(r);
                faits.push((zones.to_vec(), n.clone()));
                Some(n)
            }
            Err(m) => {
                if refus.insert(zones.join("\0")) {
                    let l: Vec<String> = sd.membres.iter().filter(|m| zones.contains(&m.zone)).map(|m| m.ifc.clone()).collect();
                    points.push(point("manual", format!("SD-WAN {}", zones.join(", ")), format!("Objet routeur non créé (liens : {}) : {m}.", ou_rien(&l))));
                }
                None
            }
        }
    };
    let mut voies = sd.voies.clone();
    voies.sort_by_key(|v| (v.route.len, v.route.distance));
    let mut servis: HashSet<String> = HashSet::new();
    let mut par_defaut: Option<Vec<String>> = None;
    for v in &voies {
        let (r, dest, zones) = (&v.route, format!("{}/{}", n2ip(v.route.net), v.route.len), v.par.join(", "));
        let mut dire = |sev, m: String| points.push(point(sev, v.lieu.clone(), m));
        if !r.on {
            dire("info", format!("Vers {dest}, par la zone SD-WAN « {zones} » : désactivée, non reprise."));
            continue;
        }
        let rival = ir.routes.iter().filter(|x| x.on && (x.net, x.len) == (r.net, r.len)).map(|x| x.distance).min();
        let perdue = if rival.is_some_and(|d| d <= r.distance) {
            Some("une autre route vers ce réseau passe avant elle ou à égalité".to_string())
        } else if r.len == 0 && par_defaut.is_some() {
            Some("une autre route par défaut est déjà reprise".into())
        } else {
            None
        };
        if let Some(m) = perdue {
            dire("manual", format!("Vers {dest}, par la zone SD-WAN « {zones} » : non reprise, {m}."));
            continue;
        }
        // Le tunnel d'une zone mêlée ne doit pas être remplacé en silence par une autre sortie.
        let tunnel = sd.membres.iter().any(|m| v.par.contains(&m.zone) && ir.tunnel(&m.ifc).is_some());
        let ailleurs = tunnel && r.len == 0 && rival.is_some();
        let mut p = vec![];
        let Some(n) = routeur(ir, &mut noms, &v.par, &mut p) else {
            points.extend(p);
            points.push(point("manual", v.lieu.clone(), format!("{}Vers {dest}, par la zone SD-WAN « {zones} » : non reprise.{} Choisir une passerelle à la main.", if ailleurs { RISQUE } else { "" }, if ailleurs { " Un de ses liens est un tunnel IPsec, et une autre route par défaut reste écrite : ce trafic pourrait sortir en clair." } else { "" })));
            continue;
        };
        points.extend(p);
        let mut dire = |sev, m: String| points.push(point(sev, v.lieu.clone(), m));
        if r.len == 0 {
            if rival.is_some() {
                dire("manual", "Une autre route par défaut, de distance plus grande, servait de secours : non reprise. L'ajouter comme passerelle de secours de l'objet routeur.".into());
            }
            dire("verify", format!("Vers {dest}, par la zone SD-WAN « {zones} » : l'objet routeur « {n} » devient la route par défaut. Trafic bloqué si tous ses liens tombent."));
            servis.insert(n.clone());
            o.defaut = Some(n);
            par_defaut = Some(v.par.clone());
            continue;
        }
        let dans = |net: i64, len: i64| len > 0 && len < r.len && net_start(r.net, len) == net;
        let coupee = ir.routes.iter().any(|x| x.on && dans(x.net, x.len)) || voies.iter().any(|x| x.route.on && x.par != v.par && dans(x.route.net, x.route.len)) || rival.is_some();
        if par_defaut.as_ref() == Some(&v.par) && !coupee {
            dire("info", format!("Vers {dest}, par la zone SD-WAN « {zones} » : déjà couverte par la route par défaut, qui passe par la même zone."));
            continue;
        }
        if rival.is_some() {
            dire("manual", format!("Vers {dest}, par la zone SD-WAN « {zones} » : non reprise, car une route de secours vers ce réseau est écrite et prendrait sa place."));
            continue;
        }
        let src = ir.routeurs.iter().find(|x| x.nom == n).cloned().unwrap_or_default();
        let n = if src.partage != "none" {
            // Une route statique n'accepte qu'un objet routeur sans répartition.
            let nom = noms.get(&format!("rt:{n}"), &format!("{n}_RT"));
            if !ir.routeurs.iter().any(|x| x.nom == nom) {
                let mut r = Routeur { nom: nom.clone(), ..src };
                sans_partage(&mut r);
                if let Some(m) = relais(&r) {
                    dire("manual", m);
                }
                ir.routeurs.push(r);
            }
            dire("verify", format!("Vers {dest}, par la zone SD-WAN « {zones} » : une route statique n'accepte pas de répartition. L'objet routeur « {nom} » garde l'ordre des liens, sans partage de charge."));
            nom
        } else {
            servis.insert(n.clone());
            dire("verify", format!("Vers {dest}, par la zone SD-WAN « {zones} » : passe par l'objet routeur « {n} »."));
            n
        };
        o.statiques.push((r.clone(), n));
    }
    for z in &sd.zones {
        let mut p = vec![];
        let deja = o.membres.iter().filter(|m| m.zone == *z).all(|m| ir.routeurs.iter().any(|r| r.liens.iter().any(|l| l.ifc == m.ifc)));
        if !deja {
            if let Some(n) = routeur(ir, &mut noms, std::slice::from_ref(z), &mut p) {
                p.push(point("manual", format!("SD-WAN {z}"), format!("Objet routeur « {n} » créé (liens : {}), mais pas encore utilisé : aucune route reprise ne passe par cette zone. Le mettre dans la route voulue.", ir.routeurs.last().map_or(String::new(), Routeur::ifs))));
            }
        }
        points.extend(p);
    }
    if ir.dynamique.present() && o.defaut.is_some() {
        points.push(point("verify", "SD-WAN", "La route par défaut passe par un objet routeur : vérifier ce que BGP ou OSPF en annonce."));
    }

    // Règles SD-WAN : l'objet routeur se met dans les règles de filtrage.
    let mut ports: HashSet<String> = sd.membres.iter().map(|m| m.ifc.clone()).filter(|i| ir.tunnel(i).is_none()).collect();
    ports.retain(|p| !p.is_empty());
    // Réseaux routés ailleurs : Stormshield peut faire passer le choix d'une règle avant une route statique.
    let ailleurs = nets(ir.routes.iter().filter(|r| r.on && r.len > 0 && (r.blackhole || !ir.route_if(r).is_some_and(|i| ports.contains(&i)))).map(|r| (r.net, r.len)));
    let raccordes = nets(ir.ifaces.values().flat_map(|i| i.ip.into_iter().chain(i.secondaires.iter().copied())));
    let autres = merge(&[raccordes, ailleurs.clone()].concat());
    let portes = merge(&ir.tunnels.iter().flat_map(|t| crate::vpn::routes_par(ir, t)).collect::<Vec<_>>());
    let precises = nets(voies.iter().filter(|v| v.route.on && v.route.len > 0).map(|v| (v.route.net, v.route.len)));
    let par_sdwan = if voies.iter().any(|v| v.route.on && v.route.len == 0) { merge(&[invert(&autres), precises].concat()) } else { precises };
    let hors_tunnel = invert(&portes);
    let bloques = a_bloquer(ir);
    struct Pret<'a> {
        c: &'a Choix,
        r: Option<Routeur>,
        notes: Vec<String>,
        regles: Vec<String>,
        rates: Vec<String>,
        muet: bool,
        /// Destinations qu'un tunnel absent portait : à bloquer vers les WAN.
        bloque: Option<Vec<Iv>>,
        ifs: Vec<String>,
        /// Interfaces des lignes de blocage écrites.
        vers: Vec<String>,
        /// Règles qui ne permettaient aucun de ces liens : bloquées, ou restées ouvertes.
        refusees: Vec<String>,
        ouvertes: Vec<String>,
        debut: String,
    }
    let mut prets: Vec<Pret> = vec![];
    for c in &sd.choix {
        let lieu = format!("Règle SD-WAN {}", c.nom);
        let mut notes = c.notes.clone();
        let l: Vec<&Membre> = c.liens.iter().filter_map(|i| sd.membres.iter().find(|m| m.id == *i)).collect();
        let ifs: Vec<String> = l.iter().map(|m| m.ifc.clone()).collect();
        let tunnels: Vec<&crate::vpn::Tunnel> = l.iter().filter_map(|m| ir.tunnel(&m.ifc)).collect();
        if !tunnels.is_empty() {
            let noms = tunnels.iter().map(|t| t.nom.clone()).collect::<Vec<_>>().join(", ");
            let (b, message) = garder_tunnel(ir, c, &tunnels, &bloques, ir.tunnel(&l[0].ifc).is_some() || c.mode != "manual" || c.partage.is_some());
            let debut = format!("{}Choix du lien non repris (mode {}, liens {}) : {noms} est un tunnel IPsec, que Stormshield choisit d'après les adresses. {}", if message.1 { RISQUE } else { "" }, c.mode, ou_rien(&ifs), message.0);
            prets.push(Pret { c, r: None, notes, regles: vec![], rates: vec![], muet: true, bloque: b, ifs, vers: vec![], refusees: vec![], ouvertes: vec![], debut });
            continue;
        }
        let r = if c.refus.is_empty() { de_choix(ir, &sd, c, &reprises, &mut servies, &mut notes) } else { Err(format!("condition sans équivalent : {}", c.refus.join(", "))) };
        let r = match r {
            Ok(mut r) => {
                r.nom = noms.get(&format!("r:{}", prets.len()), &tronque(&format!("SDWAN_R_{}", crate::ecrit_ifs::nom_sur(&c.nom)), 56));
                Some(r)
            }
            Err(m) => {
                points.push(point("manual", lieu, format!("Choix du lien non repris (mode {}, de {} vers {}) : {m}. Ce trafic suit la règle suivante ou la route par défaut.", c.mode, ou_rien(&c.src), ou_rien(&c.dst))));
                None
            }
        };
        let muet = r.is_none();
        prets.push(Pret { c, r, notes, regles: vec![], rates: vec![], muet, bloque: None, ifs, vers: vec![], refusees: vec![], ouvertes: vec![], debut: String::new() });
    }
    let mut chemins: Vec<Vec<Part>> = vec![];
    {
        let res = Resolveur::new(ir);
        // Une autre règle permet-elle ce trafic par ces liens ? `Some(true)` : tout, `Some(false)` : une partie.
        let ailleurs_permis = |k: usize, c: &Choix, ifs: &[String]| -> Option<bool> {
            let x = &ir.rules[k];
            let cote = |x: &Regle| (res.cote(&x.src, x.src_neg), res.cote(&x.dst, x.dst_neg), res.svcs(&x.svc));
            let (a, b, cv) = (cote(x), (res.cote(&c.src, c.src_neg), res.cote(&c.dst, c.dst_neg)), c.svc.map(|a| vec![a]));
            ir.rules.iter().enumerate().filter(|(j, y)| *j != k && y.on && y.pass && !y.vide && (y.dif.is_empty() || y.dif.iter().any(|i| ifs.contains(i)))).filter_map(|(_, y)| {
                let d = cote(y);
                let touche = if_over(&y.sif, &x.sif) && if_over(&y.sif, &c.entrees) && overlaps(&d.0, &a.0) && overlaps(&d.0, &b.0) && overlaps(&d.1, &a.1) && overlaps(&d.1, &b.1) && s_over(sl(&d.2), sl(&a.2)) && s_over(sl(&d.2), cv.as_deref());
                touche.then(|| (if_cov(&y.sif, &x.sif) || (!c.entrees.is_empty() && if_cov(&y.sif, &c.entrees))) && (covers(&d.0, &a.0) || covers(&d.0, &b.0)) && (covers(&d.1, &a.1) || covers(&d.1, &b.1)) && (s_cov(sl(&d.2), sl(&a.2)) || s_cov(sl(&d.2), cv.as_deref())))
            }).reduce(|a, b| a || b)
        };
        for (k, x) in ir.rules.iter().enumerate() {
            let mut l = vec![];
            let publie = ir.nats.iter().any(|n| n.regle == Some(k) && n.to_dst.is_some());
            let utile = x.pass && !x.vide && !publie && (x.dif.is_empty() || x.dif.iter().any(|i| ports.contains(i)));
            for p in prets.iter_mut().filter(|_| utile) {
                let (cs, cd) = (res.cote(&p.c.src, p.c.src_neg), res.cote(&p.c.dst, p.c.dst_neg));
                let (rs, rd) = (res.cote(&x.src, x.src_neg), res.cote(&x.dst, x.dst_neg));
                let at = res.svcs(&x.svc);
                let cv = p.c.svc.map(|a| vec![a]);
                if !if_over(&x.sif, &p.c.entrees) || !s_over(sl(&at), cv.as_deref()) || (!p.c.src.is_empty() && !rs.missing && !cs.missing && !overlaps(&rs, &cs) && !flou(&rs, &cs)) {
                    continue;
                }
                let tous = !x.dif.is_empty() && x.dif.iter().all(|i| ports.contains(i) || ir.tunnel(i).is_some());
                // Une sortie « any » ou interne ne doit pas envoyer du trafic interne vers un lien WAN.
                let mut dans = if tous { invert(&ailleurs) } else { par_sdwan.clone() };
                let entier = tous && inter(&rd.iv, &ailleurs).is_empty() && covers(&cs, &rs) && covers(&cd, &rd) && s_cov(cv.as_deref(), sl(&at)) && if_cov(&p.c.entrees, &x.sif) && !(rs.missing || rd.missing || cs.missing || cd.missing);
                if let Some(b) = &p.bloque {
                    dans = b.clone();
                } else if !entier {
                    dans = inter(&dans, &hors_tunnel);
                }
                let d = commun(&rd, (&x.dst, x.dst_neg), &cd, (&p.c.dst, p.c.dst_neg), Some(dans.as_slice()).filter(|d| p.bloque.is_some() || !(tous && *d == [(0, MAX)])));
                if matches!(d, Ok(None)) {
                    if flou(&rd, &cd) {
                        p.rates.push(x.id.clone());
                    }
                    continue;
                }
                // Aucun de ses liens n'est permis par la règle : le FortiGate refusait ce trafic.
                let refuse = p.bloque.is_none() && p.c.refus.is_empty() && !p.ifs.is_empty() && !x.dif.is_empty() && !p.ifs.iter().any(|i| x.dif.contains(i));
                if refuse {
                    if let Some(tout) = ailleurs_permis(k, p.c, &p.ifs) {
                        if tout { p.rates.push(x.id.clone()) } else { p.ouvertes.push(x.id.clone()) }
                        continue;
                    }
                }
                let nom = match &p.r {
                    _ if refuse || p.bloque.is_some() => String::new(),
                    Some(r) => r.nom.clone(),
                    None => {
                        p.rates.push(x.id.clone());
                        continue;
                    }
                };
                let motif = if refuse { REFUSE } else { ABSENT };
                if entier && !nom.is_empty() {
                    l.push(Part { src: Bout::Noms(x.src.clone(), x.src_neg), dst: Bout::Noms(x.dst.clone(), x.dst_neg), svc: None, sif: x.sif.clone(), routeur: nom, motif, total: true });
                    p.regles.push(x.id.clone());
                    break;
                }
                let s = commun(&rs, (&x.src, x.src_neg), &cs, (&p.c.src, p.c.src_neg), None);
                let v = match (sl(&at), cv.as_deref()) {
                    (None, None) => None,
                    (Some(a), None) => Some(a.to_vec()),
                    (None, Some(b)) => Some(b.to_vec()),
                    (Some(a), Some(b)) => Some(a.iter().flat_map(|a| b.iter().filter(move |b| a.p == b.p && a.a <= b.b && b.a <= a.b).map(move |b| Atom::new(a.p, a.a.max(b.a), a.b.min(b.b)))).collect()),
                };
                let trop = |b: &Bout| matches!(b, Bout::Iv(l) if l.len() > TROP);
                match (s, d) {
                    (Ok(None), _) if !flou(&rs, &cs) => {}
                    (Ok(Some(s)), Ok(Some(d))) if !trop(&s) && !trop(&d) && v.as_ref().is_none_or(|v| !v.is_empty()) => {
                        let sif = if p.c.entrees.is_empty() { x.sif.clone() } else if x.sif.is_empty() { p.c.entrees.clone() } else { x.sif.iter().filter(|i| p.c.entrees.contains(i)).cloned().collect() };
                        l.push(Part { src: s, dst: d, svc: v, sif, routeur: nom, motif, total: false });
                        if refuse || p.bloque.is_some() {
                            p.vers.extend(sorties_wan(ir, &sd.membres, &x.dif));
                        }
                        if refuse { p.refusees.push(x.id.clone()) } else { p.regles.push(x.id.clone()) }
                    }
                    _ if refuse => p.ouvertes.push(x.id.clone()),
                    _ => p.rates.push(x.id.clone()),
                }
                if covers(&cs, &rs) && covers(&cd, &rd) && s_cov(cv.as_deref(), sl(&at)) && if_cov(&p.c.entrees, &x.sif) {
                    break;
                }
            }
            chemins.push(l);
        }
    }
    for (k, l) in chemins.into_iter().enumerate() {
        for Part { src, dst, svc, sif, routeur, motif, total } in l {
            let svc = match svc {
                Some(v) if !total => v.into_iter().map(|a| ir.nouveau_svc(&a.nom(), vec![a])).collect(),
                _ => ir.rules[k].svc.clone(),
            };
            let (src, dst) = (nommer(ir, src), nommer(ir, dst));
            ir.rules[k].flag(if routeur.is_empty() { "verify" } else { "info" }, if routeur.is_empty() && motif == REFUSE { "Une partie du trafic partait par un lien SD-WAN que cette politique ne permet pas : bloquée ici aussi.".to_string() } else if routeur.is_empty() { "Une partie du trafic prenait un tunnel IPsec par le SD-WAN : bloquée vers les WAN tant que ce tunnel ne la porte pas.".to_string() } else { format!("Choix du lien par l'objet routeur « {routeur} »{}.", if total { "" } else { ", pour une partie du trafic" }) });
            ir.rules[k].chemins.push(Chemin { src, dst, svc, sif, routeur, motif, total });
        }
    }
    for p in prets {
        for x in ir.rules.iter_mut().filter(|x| p.rates.contains(&x.id)) {
            x.flag("verify", format!("Choix du lien de la règle SD-WAN « {} » non repris ici : ce trafic suit la règle suivante ou la route par défaut.", p.c.nom));
        }
        let lieu = format!("Règle SD-WAN {}", p.c.nom);
        let vers = premiers(&uniq(p.vers), 12);
        if !p.debut.is_empty() {
            let suite = match (&p.bloque, p.regles.is_empty(), p.rates.is_empty()) {
                (Some(_), false, _) => format!(" Dans la ou les règles {}, une ligne ajoutée bloque ce trafic vers {vers}, pour qu'il ne parte pas en clair. La retirer une fois le tunnel en place.", premiers(&uniq(p.regles.clone()), 12)),
                (Some(_), true, true) => " Aucune règle de filtrage reprise ne laisse sortir ce trafic : rien à bloquer.".into(),
                _ => String::new(),
            };
            points.push(point("manual", lieu.clone(), format!("{}{suite}", p.debut.trim_end())));
        }
        if !p.refusees.is_empty() {
            points.push(point("manual", lieu.clone(), format!("Ce trafic partait par {}, que la ou les règles {} ne permettent pas : le FortiGate le refusait. Une ligne ajoutée le bloque vers {vers}. Si ces liens tombaient, le FortiGate prenait la règle SD-WAN suivante, pas le Stormshield.", p.ifs.join(", "), premiers(&uniq(p.refusees.clone()), 12))));
        }
        if !p.ouvertes.is_empty() {
            points.push(point("manual", lieu.clone(), format!("{RISQUE}ce trafic partait par {}, que la ou les règles {} ne permettent pas : le FortiGate le refusait, au moins en partie. Blocage impossible à écrire sans couper d'autres flux : vérifier ces règles.", p.ifs.join(", "), premiers(&uniq(p.ouvertes), 12))));
        }
        let rates = if p.rates.is_empty() { String::new() } else { format!(" À refaire à la main sur : règle(s) {}, dont ce trafic suit la route par défaut.", premiers(&uniq(p.rates.clone()), 12)) };
        match p.r.filter(|_| !p.regles.is_empty()) {
            Some(r) => {
                let ordre = r.ifs();
                let m = format!("Choix du lien (mode {}) repris par l'objet routeur « {} » (liens : {ordre}), mis dans la ou les règles {}.{rates} Si tous ses liens tombent, la route par défaut sert, comme sur le FortiGate. {} L'ordre entre ce choix, les routes statiques et l'interface de sortie n'est pas décrit : tester ce flux.", p.c.mode, r.nom, premiers(&uniq(p.regles), 12), p.notes.join(" "));
                points.push(point(if p.rates.is_empty() && !p.notes.iter().any(|n| n.starts_with("Choix du meilleur lien") || n.contains("ne sert jamais")) { "verify" } else { "manual" }, lieu, m));
                ir.routeurs.push(r);
            }
            None if p.bloque.is_some() && !p.rates.is_empty() => points.push(point("manual", lieu, format!("{RISQUE}blocage impossible à écrire dans la ou les règles {} : ce trafic, qui prenait un tunnel IPsec, pourrait sortir en clair.", premiers(&uniq(p.rates), 12)))),
            None if p.muet => {
                if !rates.is_empty() {
                    points.push(point("info", lieu, format!("Règles de filtrage concernées : {}.", premiers(&uniq(p.rates), 12))));
                }
            }
            None if !p.refusees.is_empty() && rates.is_empty() => {}
            None => points.push(point(if rates.is_empty() { "verify" } else { "manual" }, lieu, format!("Choix du lien non utilisé : aucune règle de filtrage reprise ne laisse passer tout ou partie de ce trafic par ces liens.{rates}"))),
        }
    }
    for s in &sd.sondes {
        let lieu = format!("Sonde SD-WAN {}", s.nom);
        let test = format!("Test {} vers {}", s.protocole, if s.dns_systeme { "les serveurs DNS du FortiGate".into() } else { ou_rien(&s.cibles) });
        if !servies.contains(&s.nom) {
            points.push(point("verify", lieu, format!("{test} non repris : {}.", if s.traduisible() { "aucun objet routeur ne s'en sert" } else { "Stormshield ne teste qu'une adresse, par ping ou par connexion TCP" })));
            continue;
        }
        let r = s.rythme;
        let v = |x: Option<i64>| x.unwrap_or_default();
        points.push(point("verify", lieu, format!("{test} repris dans l'objet routeur : toutes les {} s, coupé après {} échecs, rétabli après {} succès.{}{}", v(r.frequence), v(r.essais), v(r.retours),
            if s.arrondi { " Délais arrondis à la seconde supérieure : la bascule est plus lente." } else { "" },
            if s.cibles.len() > 1 { " Seule la première adresse est testée." } else { "" })));
    }
    // Adresses des passerelles et des sondes.
    let hotes: Vec<i64> = ir.routeurs.iter().flat_map(|r| &r.liens).flat_map(|l| l.gw.into_iter().chain(l.cibles.iter().filter_map(|c| ip2n(c)))).collect();
    o.extras = uniq(hotes.into_iter().map(|a| ir.nouvelle_addr(&format!("NET_{}", n2ip(a).replace('.', "_")), a, a)).collect::<Vec<_>>());
    ir.issues.extend(points);
    ir.sdwan = o;
}

/// Trafic qu'une règle SD-WAN envoyait dans un tunnel : bloqué vers les WAN quand aucun tunnel actif ne le porte.
/// Rend les destinations à bloquer, l'explication, et vrai si un risque demeure.
fn garder_tunnel(ir: &Ir, c: &Choix, tunnels: &[&crate::vpn::Tunnel], bloques: &[Iv], premier: bool) -> (Option<Vec<Iv>>, (String, bool)) {
    if !premier {
        return (None, ("Un lien WAN était choisi en premier, le tunnel ne servait que de secours : ce secours est à refaire.".into(), false));
    }
    let res = Resolveur::new(ir);
    let (s, d) = (res.cote(&c.src, c.src_neg), res.cote(&c.dst, c.dst_neg));
    let porte = merge(&ir.tunnels.iter().filter(|t| !t.coupe() && tunnels.iter().any(|x| x.nom == t.nom)).flat_map(|t| &t.liens).filter(|l| l.on && l.proto == 0 && s.op.is_empty() && !s.missing && inter(&s.iv, &l.local) == merge(&s.iv)).flat_map(|l| &l.distant).copied().collect::<Vec<_>>());
    if porte == [(0, MAX)] {
        return (None, ("Ce tunnel est actif et prend tout le trafic de cette source : rien à ajouter. Vérifier le flux.".into(), false));
    }
    if !c.refus.is_empty() || s.missing || d.missing || !d.op.is_empty() || !s.op.is_empty() {
        return (None, (format!("Conditions non traduites ({}) : tant que ce tunnel ne porte pas ces flux, ils suivraient la route par défaut, en clair. Ajouter un blocage vers les interfaces WAN.", if c.refus.is_empty() { "adresses inconnues".into() } else { c.refus.join(", ") }), true));
    }
    // Les réseaux raccordés et routés en interne ne passaient pas par le SD-WAN.
    let reste = inter(&inter(&d.iv, &invert(&porte)), &invert(bloques));
    if reste.is_empty() {
        return (None, ("Ces réseaux passent par un tunnel actif, ou sont bloqués tant qu'il est coupé : rien ne part en clair. La bascule entre liens est à refaire.".into(), false));
    }
    let wans: Vec<String> = ir.wans().into_iter().filter(|w| ir.tunnel(w).is_none()).collect();
    if wans.is_empty() {
        return (None, ("Interface WAN inconnue : ce trafic pourrait sortir en clair par la route par défaut. Ajouter un blocage.".into(), true));
    }
    // Ce qui est vraiment écrit se dit plus tard, une fois les règles de filtrage parcourues.
    (Some(reste), (if c.partage.is_some() && c.liens.len() > tunnels.len() { "Le trafic était partagé entre ce tunnel et un WAN : la part du tunnel ne se distingue pas, tout est donc visé.".into() } else { String::new() }, false))
}

/// Les sondes et seuils des objets routeur n'existent qu'à partir de SNS 4.3.0.
pub fn juger_version(ir: &mut Ir, sns: &str) {
    let l: Vec<String> = ir.routeurs.iter().filter(|r| r.seuils.is_some() || r.liens.iter().any(|l| !l.cibles.is_empty())).map(|r| r.nom.clone()).collect();
    if !l.is_empty() && crate::routage::version_sns(sns).is_some_and(|v| v < (4, 3, 0)) {
        ir.point("manual", "SD-WAN", format!("Version visée {} : monitor=, triesup= et les seuils sla… demandent SNS 4.3.0 ou plus récent. Mettre le Stormshield à jour avant d'importer les objets routeur {}, sinon leurs commandes seront refusées.", clean(sns), premiers(&l, 12)));
    }
}

/// Commandes Stormshield des objets routeur. `nom` donne le nom écrit d'un objet adresse.
pub fn ecrire_sns(ir: &Ir, mut nom: impl FnMut(&str) -> String, mut service: impl FnMut(&str) -> String) -> Vec<String> {
    let mut c = vec![];
    let mut hote = |a: i64| ir.sdwan.extras.iter().find(|n| ir.addr.get(n).and_then(Addr::ip) == Some((a, a))).map_or(n2ip(a), |n| nom(n));
    let ports: HashSet<i64> = ir.routeurs.iter().filter_map(|r| r.port).collect();
    let mut ports: Vec<i64> = ports.into_iter().collect();
    ports.sort_unstable();
    let ports: HashMap<i64, String> = ports.into_iter().map(|p| {
        let n = service(&format!("SONDE_tcp_{p}"));
        c.push(format!("CONFIG OBJECT SERVICE NEW name={n} port={p} proto=tcp comment=\"Sonde SD-WAN\""));
        (p, n)
    }).collect();
    for r in &ir.routeurs {
        let teste = r.liens.iter().any(|l| !l.cibles.is_empty());
        let mut l = format!("CONFIG OBJECT ROUTER NEW name={}", r.nom);
        if teste {
            l += &r.port.map_or(" monitor=icmp".to_string(), |p| format!(" monitor=tcp_probe port={}", ports[&p]));
        }
        l += &format!(" loadbalancing={} onfailpolicy={}", r.partage, if r.bloque { "block" } else { "pass" });
        if r.liens.iter().any(|l| l.secours) {
            l += &format!(" gatewaythreshold=1 activateallbackup={}", if r.tous_secours { "on" } else { "off" });
        }
        for (k, v) in [("tries", r.rythme.essais), ("triesup", r.rythme.retours), ("wait", r.rythme.attente), ("frequency", r.rythme.frequence)] {
            if let Some(v) = v.filter(|_| teste) {
                l += &format!(" {k}={v}");
            }
        }
        if let Some(s) = &r.seuils {
            l += " slause=1";
            for (k, v) in [("slalatency", s.latence.map(|x| x.to_string())), ("slajitter", s.gigue.map(|x| x.to_string())), ("slalossrate", s.perte.clone())] {
                if let Some(v) = v {
                    l += &format!(" {k}={v}");
                }
            }
        }
        c.push(l);
        for x in &r.liens {
            let check = x.cibles.first().and_then(|c| ip2n(c)).map_or(String::new(), |a| format!(" check={}", hote(a)));
            c.push(format!("CONFIG OBJECT ROUTER GATEWAY ADD name={} type={}gateway host={}{check} weight={}", r.nom, if x.secours { "backup" } else { "principal" }, hote(x.gw.unwrap_or_default()), x.poids));
        }
    }
    c
}

/* ---------- lecture Stormshield ---------- */

fn val<'a>(o: &'a Champs, k: &str) -> &'a str {
    o.get(k).map_or("", String::as_str)
}
/// Commandes d'objets routeur, gardées jusqu'à ce que les adresses soient connues.
#[derive(Default)]
pub struct Lus {
    routeurs: Vec<(Champs, Vec<Champs>)>,
}
impl Lus {
    pub fn nouveau(&mut self, o: &Champs) {
        self.routeurs.push((o.clone(), vec![]));
    }
    /// Faux si l'objet routeur n'est pas dans le fichier.
    pub fn passerelle(&mut self, o: &Champs) -> bool {
        self.routeurs.iter_mut().find(|r| val(&r.0, "name").eq_ignore_ascii_case(val(o, "name"))).map(|r| r.1.push(o.clone())).is_some()
    }
    pub fn connait(&self, n: &str) -> bool {
        self.routeurs.iter().any(|r| val(&r.0, "name").eq_ignore_ascii_case(n))
    }
    pub fn finir(self, ir: &mut Ir) {
        for (o, l) in self.routeurs {
            let v = |k: &str| val(&o, k);
            let suivi = v("monitor").to_lowercase();
            let mut r = Routeur {
                nom: v("name").into(), partage: if v("loadbalancing").is_empty() { "none".into() } else { v("loadbalancing").to_lowercase() },
                rythme: Rythme { frequence: num(v("frequency")), attente: num(v("wait")), essais: num(v("tries")), retours: num(v("triesup")) },
                bloque: v("onfailpolicy").eq_ignore_ascii_case("block"), tous_secours: ["on", "1"].contains(&v("activateallbackup").to_lowercase().as_str()), ..Default::default()
            };
            if suivi == "tcp_probe" {
                r.port = Resolveur::new(ir).svcs(&[v("port").to_string()]).and_then(|a| if let [a] = a.as_slice() { (a.p == 6 && a.a == a.b).then_some(a.a) } else { None });
                if r.port.is_none() {
                    r.notes.push(format!("Port du test TCP « {} » illisible : liens écrits sans sonde.", clean(v("port"))));
                }
            }
            if v("slause") == "1" {
                let n = |k: &str| num(v(k)).filter(|&x| x > 0);
                r.seuils = Some(Seuils { latence: n("slalatency"), gigue: n("slajitter"), perte: v("slalossrate").parse::<f64>().ok().filter(|x| *x > 0.0).map(|x| (x.ceil() as i64).to_string()) }).filter(|s| *s != Seuils::default());
                if v("slalossrate").contains('.') {
                    r.notes.push("Taux de perte arrondi au pour cent supérieur.".into());
                }
                if !["", "0"].contains(&v("slaunreachablerate")) {
                    r.notes.push("Taux d'indisponibilité (slaunreachablerate) sans équivalent : non repris.".into());
                }
            }
            let principaux = l.iter().filter(|g| val(g, "type") != "backupgateway").count() as i64;
            let seuil = num(v("gatewaythreshold")).unwrap_or(1);
            if l.len() as i64 > principaux && seuil != 1 && principaux > 1 {
                r.notes.push("Les secours s'activaient avant la perte de tous les liens principaux (gatewaythreshold) : ici, seulement après.".into());
            }
            for g in &l {
                let n = val(g, "host");
                let dhcp = ir.ifaces.values().find(|i| i.dhcp && n.eq_ignore_ascii_case(&format!("Firewall_{}_router", i.name))).map(|i| i.name.clone());
                let gw = ip2n(n).or_else(|| ir.addr.get(n).and_then(Addr::ip).filter(|x| x.0 == x.1).map(|x| x.0));
                let ifc = dhcp.or_else(|| gw.and_then(|a| ir.ifaces.values().find(|i| i.ip.iter().chain(&i.secondaires).any(|&(x, l)| net_start(x, l) == net_start(a, l))).map(|i| i.name.clone())));
                r.tunnel |= gw.is_some_and(|a| ir.tunnels.iter().flat_map(|t| t.portes()).any(|v| v != (0, MAX) && a >= v.0 && a <= v.1)) || ifc.as_ref().and_then(|i| ir.ifaces.get(i)).is_some_and(|i| matches!(i.genre, TypeIf::Autre(_) | TypeIf::Tunnel));
                let Some(ifc) = ifc else {
                    r.refus.push(format!("passerelle « {} » sans adresse ou sans interface connue", clean(n)));
                    continue;
                };
                let c = val(g, "check");
                let cibles: Vec<String> = match ir.agrp.get(c) {
                    Some(x) => x.members.clone(),
                    None => [c.to_string()].into(),
                }.iter().filter(|x| !x.is_empty()).filter_map(|x| ip2n(x).map(n2ip).or_else(|| match &ir.addr.get(x)?.genre { Genre::Ip(a, b) if a == b => Some(n2ip(*a)), Genre::Fqdn(f) => Some(f.clone()), _ => None })).collect();
                if !c.is_empty() && cibles.is_empty() {
                    r.notes.push(format!("Cible du test « {} » inconnue : la passerelle elle-même est testée.", clean(c)));
                }
                if cibles.len() > 2 {
                    r.notes.push(format!("Groupe de test « {} » : seules les deux premières adresses sont reprises.", clean(c)));
                }
                r.liens.push(Lien {
                    ifc, gw, poids: num(val(g, "weight")).unwrap_or(1).clamp(1, 255), secours: val(g, "type") == "backupgateway",
                    teste: !val(g, "monitor").eq_ignore_ascii_case("none") && suivi != "none" && (suivi != "tcp_probe" || r.port.is_some()), cibles: cibles.into_iter().take(2).collect(),
                });
            }
            r.liens.sort_by_key(|l| l.secours);
            if r.liens.is_empty() && r.refus.is_empty() {
                r.refus.push("aucune passerelle lue".into());
            }
            let doubles = uniq(r.liens.iter().map(|l| l.ifc.clone())).len() < r.liens.len();
            if doubles {
                r.refus.push("deux passerelles derrière la même interface, qu'un SD-WAN ne peut citer qu'une fois".into());
            }
            // Un lien de la route par défaut mène à Internet.
            if ir.sdwan.voies.iter().any(|v| v.route.len == 0 && v.par[0].eq_ignore_ascii_case(&r.nom)) {
                for l in &r.liens {
                    if let Some(i) = ir.ifaces.get_mut(&l.ifc).filter(|i| i.genre != TypeIf::Tunnel) {
                        i.wan = true;
                    }
                }
            }
            ir.routeurs.push(r);
        }
    }
}
/// Route Stormshield dont la passerelle est un objet routeur.
pub fn voie_sns(ir: &mut Ir, dest: &str, route: Route, routeur: &str) {
    ir.sdwan.voies.push(Voie { lieu: format!("Route {dest}"), route, par: vec![routeur.into()] });
}

/* ---------- vers FortiGate ---------- */

#[derive(Clone, Debug)]
struct Place {
    ifc: String,
    zone: String,
    gw: Option<i64>,
    priorite: i64,
    poids: i64,
}
#[derive(Clone, Debug)]
struct Test {
    nom: String,
    cibles: Vec<String>,
    port: Option<i64>,
    rythme: Rythme,
    membres: Vec<usize>,
    seuils: Vec<Seuils>,
}
#[derive(Clone, Debug, Default)]
struct Service {
    nom: String,
    src: (Vec<String>, bool),
    dst: (Vec<String>, bool),
    entrees: Vec<String>,
    svc: Option<Atom>,
    membres: Vec<usize>,
    partage: Option<&'static str>,
    sla: Option<(String, usize)>,
}
/// Destinations calculées, modèle de règle, objet routeur et seuils.
type AServir = (Vec<Iv>, Service, Routeur, Option<(String, usize)>);
/// Ce qui sera écrit dans `config system sdwan`. Chaque lien a sa propre zone : une politique
/// limitée à une interface ne s'ouvre ainsi jamais à une autre.
#[derive(Clone, Debug, Default)]
pub struct Plan {
    liens: Vec<Place>,
    tests: Vec<Test>,
    services: Vec<Service>,
    mode: &'static str,
    /// Une route par défaut passe par toutes les zones.
    pub defaut: bool,
    /// Routes statiques : route et zones.
    pub routes: Vec<(Route, Vec<String>)>,
}
impl Plan {
    pub fn zones(&self) -> Vec<String> {
        self.liens.iter().map(|l| l.zone.clone()).collect()
    }
    /// Zone et passerelle d'une interface devenue lien SD-WAN.
    pub fn zone(&self, ifc: &str) -> Option<(&str, Option<i64>)> {
        self.liens.iter().find(|l| l.ifc == ifc).map(|l| (l.zone.as_str(), l.gw))
    }
    /// Interfaces par où sort le trafic sans route plus précise.
    pub fn sorties(&self) -> Vec<String> {
        if self.defaut { self.liens.iter().filter(|l| l.priorite < 100).map(|l| l.ifc.clone()).collect() } else { vec![] }
    }
    fn ids(&self, l: &[&Lien]) -> Vec<usize> {
        l.iter().filter_map(|l| self.liens.iter().position(|x| x.ifc == l.ifc)).map(|i| i + 1).collect()
    }
    /// Une ou deux règles SD-WAN pour un objet routeur : les secours d'une répartition viennent après.
    fn servir(&mut self, r: &Routeur, modele: Service, sla: Option<(String, usize)>) {
        let (p, s): (Vec<&Lien>, Vec<&Lien>) = r.liens.iter().partition(|l| !l.secours);
        let hash = if r.partage == "srchash" { "source-ip-based" } else { "round-robin" };
        let mut dire = |l: &[&Lien], partage: bool| {
            let membres = self.ids(l);
            self.services.push(Service { membres, partage: (partage && l.len() > 1).then_some(hash), sla: sla.clone(), ..modele.clone() });
        };
        if r.partage() {
            dire(&p, true);
            if !s.is_empty() {
                dire(&s, r.tous_secours);
            }
        } else {
            dire(&p.into_iter().chain(s).collect::<Vec<_>>(), false);
        }
    }
}

fn lieu_routeur(n: &str) -> String {
    format!("Objet routeur {n}")
}

/// Stormshield vers FortiGate : objets routeur utilisés, puis liens, sondes et règles à écrire.
pub fn juger_fgt(ir: &mut Ir) {
    let mut points = vec![];
    let voies = std::mem::take(&mut ir.sdwan.voies);
    let trouve = |ir: &Ir, n: &str| ir.routeurs.iter().find(|r| r.nom.eq_ignore_ascii_case(n)).cloned();
    let reprises = crate::ecrit_ifs::reprises(ir, true);
    // Un lien inutilisable refuse tout l'objet routeur : en écrire une partie changerait le choix du lien.
    let mut l = std::mem::take(&mut ir.routeurs);
    for r in l.iter_mut() {
        for x in &r.liens {
            if ir.tunnel(&x.ifc).is_some() || !reprises.contains(&x.ifc) {
                r.refus.push(format!("interface « {} » non reprise", x.ifc));
            }
        }
    }
    ir.routeurs = l;

    let mut utiles: Vec<Routeur> = vec![];
    let mut defaut: Option<(Routeur, bool)> = None;
    if let Some(v) = voies.iter().find(|v| v.route.on && v.route.len == 0) {
        match trouve(ir, &v.par[0]) {
            Some(r) if r.refus.is_empty() => defaut = Some((r, true)),
            Some(r) => points.push(point("manual", v.lieu.clone(), format!("Route par défaut non reprise : objet routeur « {} » ({}).", r.nom, r.refus.join(", ")))),
            None => {}
        }
    } else if let Some(r) = ir.routes.iter().find(|r| r.on && r.len == 0 && !r.blackhole) {
        // Route par défaut simple : son lien devient aussi un membre, sinon les règles SD-WAN ne serviraient pas.
        if let Some(i) = ir.route_if(r).filter(|i| reprises.contains(i)) {
            defaut = Some((Routeur { nom: "defaut".into(), partage: "none".into(), liens: vec![Lien { ifc: i, gw: r.gw.filter(|&g| g != 0), poids: 1, ..Default::default() }], ..Default::default() }, false));
        }
    }
    let mut cites: HashSet<String> = voies.iter().map(|v| v.par[0].to_lowercase()).collect();
    let mut aiguilles: Vec<Option<Routeur>> = vec![None; ir.rules.len()];
    for (k, aiguille) in aiguilles.iter_mut().enumerate() {
        let Some(n) = ir.rules[k].route.clone() else { continue };
        cites.insert(n.to_lowercase());
        let x = &ir.rules[k];
        let publie = x.dst.iter().any(|d| ir.addr.get(d).is_some_and(|a| a.fw) || d.eq_ignore_ascii_case("Firewall_all"));
        let r = trouve(ir, &n);
        let m = match &r {
            None => Some(("verify", format!("Routage par politique vers « {n} » à recréer (router policy) : ce n'est pas un objet routeur du fichier. Ici, ce trafic suit la route par défaut."))),
            Some(r) if !r.refus.is_empty() => Some(("verify", format!("Objet routeur « {n} » non repris : ce trafic suit la route par défaut au lieu du lien voulu."))),
            _ if !x.pass || !x.on => Some(("info", format!("Objet routeur « {n} » sans effet : règle inactive ou de blocage."))),
            _ if x.vide || x.effet == "Accès élargi" => Some(("verify", format!("Règle à compléter : le choix du lien par « {n} » n'est pas repris, il viserait trop de trafic."))),
            _ if publie => Some(("verify", format!("Objet routeur « {n} » sur du trafic vers le pare-feu ou une adresse publiée : non repris, les réponses suivent la route par défaut."))),
            _ if defaut.is_none() => Some(("verify", format!("Objet routeur « {n} » non repris : sans route par défaut reprise, une règle SD-WAN n'a pas d'effet."))),
            _ => None,
        };
        match m {
            Some((s, m)) => ir.rules[k].flag(s, m),
            None => *aiguille = r,
        }
    }
    for r in ir.routeurs.iter().filter(|r| !cites.contains(&r.nom.to_lowercase())) {
        points.push(point("info", lieu_routeur(&r.nom), "Utilisé par aucune règle ni route lue : non repris."));
    }
    for r in ir.routeurs.iter().filter(|r| cites.contains(&r.nom.to_lowercase()) && !r.refus.is_empty()) {
        points.push(point("manual", lieu_routeur(&r.nom), format!("{}Non repris : {}. Son trafic suit les autres routes.{}", if r.tunnel { RISQUE } else { "" }, r.refus.join(" ; "),
            if r.tunnel { " Cette passerelle est derrière un tunnel IPsec : ce trafic partirait en clair, bloquer ces flux vers Internet." } else { "" })));
    }
    // Une route par défaut simple, sans aucun objet routeur utilisable, reste une route ordinaire.
    let statiques: Vec<(&Voie, Routeur)> = voies.iter().filter(|v| v.route.on && v.route.len > 0).filter_map(|v| Some((v, trouve(ir, &v.par[0])?))).filter(|(v, r)| {
        if !r.refus.is_empty() {
            points.push(point("manual", v.lieu.clone(), format!("Non reprise : objet routeur « {} » ({}).", r.nom, r.refus.join(", "))));
        }
        r.refus.is_empty()
    }).collect();
    for v in voies.iter().filter(|v| !v.route.on) {
        points.push(point("info", v.lieu.clone(), "Désactivée dans la conf lue : non reprise."));
    }
    let lue = defaut.as_ref().is_some_and(|d| d.1);
    if !lue && statiques.is_empty() && aiguilles.iter().all(Option::is_none) {
        ir.issues.extend(points);
        return;
    }
    utiles.extend(defaut.iter().map(|d| d.0.clone()));
    for r in aiguilles.iter().flatten().chain(statiques.iter().map(|s| &s.1)) {
        if !utiles.iter().any(|x| x.nom == r.nom) {
            utiles.push(r.clone());
        }
    }

    let mut p = Plan { defaut: defaut.is_some(), mode: "source-ip-based", ..Default::default() };
    let mut zones = Nommeur::new(35, false);
    for (rang, r) in utiles.iter().enumerate() {
        let maitre = rang == 0 && defaut.is_some();
        let premiers = r.principaux().count();
        for (k, l) in r.liens.iter().enumerate() {
            // La règle implicite ne prend que les liens de plus petite priorité.
            let rang = if !r.partage() { k + 1 } else if !l.secours { 1 } else if r.tous_secours { 2 } else { k + 2 - premiers };
            if !p.liens.iter().any(|x| x.ifc == l.ifc) {
                p.liens.push(Place { ifc: l.ifc.clone(), zone: zones.get(&l.ifc, &format!("SDW_{}", ir.map_if(&l.ifc))), gw: l.gw, priorite: if maitre { rang as i64 } else { 100 }, poids: if maitre { l.poids } else { 1 } });
            }
        }
    }
    if let Some((d, true)) = &defaut {
        let inegaux = d.principaux().any(|l| l.poids != d.liens[0].poids);
        if d.partage() && (d.partage == "connhash" || inegaux) {
            p.mode = "weight-based";
            points.push(point("verify", lieu_routeur(&d.nom), "Répartition par poids de sessions (weight-based), la plus proche de la répartition d'origine."));
        }
    }
    for r in &utiles {
        for (k, l) in r.liens.iter().enumerate().filter(|x| x.1.teste) {
            let cibles = if l.cibles.is_empty() { l.gw.map(n2ip).into_iter().collect() } else { l.cibles.clone() };
            if cibles.is_empty() {
                points.push(point("verify", lieu_routeur(&r.nom), format!("Lien « {} » sans adresse à tester : aucune sonde écrite.", l.ifc)));
                continue;
            }
            let id = p.ids(&[l])[0];
            // Un serveur ne sert que dans une sonde : les objets routeur qui le partagent la partagent.
            let t = match p.tests.iter_mut().position(|t| t.cibles == cibles && t.port == r.port) {
                Some(t) => {
                    if p.tests[t].rythme != r.rythme {
                        points.push(point("verify", lieu_routeur(&r.nom), format!("Sonde vers {} partagée avec un autre objet routeur, dont les délais sont gardés.", cibles.join(", "))));
                    }
                    t
                }
                None => {
                    p.tests.push(Test { nom: format!("SDW_{}_{}", tronque(&crate::ecrit_ifs::nom_sur(&r.nom), 26), k + 1), cibles, port: r.port, rythme: r.rythme, membres: vec![], seuils: vec![] });
                    p.tests.len() - 1
                }
            };
            if !p.tests[t].membres.contains(&id) {
                p.tests[t].membres.push(id);
            }
        }
    }
    let mut noms = Nommeur::new(32, false);
    p.tests.iter_mut().enumerate().for_each(|(k, t)| t.nom = noms.get(&k.to_string(), &t.nom));

    // Seuils : une seule sonde doit suivre tous les liens de l'objet routeur.
    let sla = |p: &mut Plan, r: &Routeur, points: &mut Vec<Point>| -> Option<(String, usize)> {
        let s = r.seuils.clone()?;
        let ids = p.ids(&r.liens.iter().collect::<Vec<_>>());
        let Some(t) = p.tests.iter_mut().find(|t| ids.iter().all(|i| t.membres.contains(i))) else {
            let m = point("manual", lieu_routeur(&r.nom), "Seuils de qualité non repris : les liens n'ont pas tous la même cible de test. Donner une cible commune, puis ajouter le SLA.");
            if !points.iter().any(|x| x.lieu == m.lieu && x.msg == m.msg) {
                points.push(m);
            }
            return None;
        };
        let k = t.seuils.iter().position(|x| *x == s).unwrap_or_else(|| { t.seuils.push(s); t.seuils.len() - 1 });
        Some((t.nom.clone(), k + 1))
    };

    // Routes plus précises que la route par défaut et qui passent par un lien : Stormshield les suit,
    // alors qu'une règle SD-WAN du FortiGate passerait avant elles.
    let mut precises: Vec<(i64, i64, Routeur)> = ir.routes.iter().filter(|r| r.on && r.len > 0 && !r.blackhole).filter_map(|r| {
        let i = ir.route_if(r).filter(|i| p.zone(i).is_some())?;
        Some((r.net, r.len, Routeur { partage: "none".into(), liens: vec![Lien { ifc: i, ..Default::default() }], ..Default::default() }))
    }).chain(statiques.iter().map(|(v, r)| (v.route.net, v.route.len, r.clone()))).collect();
    precises.sort_by_key(|x| -x.1);
    let bornes = |net: i64, len: i64| (net_start(net, len), net_start(net, len) + taille(len) - 1);

    // Règles : la première qui correspond choisit le lien, des deux côtés.
    let mut manques: Vec<usize> = vec![];
    let mut notes: Vec<(usize, &str)> = vec![];
    // Destinations calculées (vide : celles du modèle), modèle, objet routeur et seuils.
    let mut a_servir: Vec<AServir> = vec![];
    {
        let res = Resolveur::new(ir);
        let cotes: Vec<_> = ir.rules.iter().map(|x| (res.cote(&x.src, x.src_neg), res.cote(&x.dst, x.dst_neg), res.svcs(&x.svc))).collect();
        for (k, x) in ir.rules.iter().enumerate() {
            let suivantes = |j: &usize| aiguilles[*j].is_some() && if_over(&x.sif, &ir.rules[*j].sif) && overlaps(&cotes[k].0, &cotes[*j].0) && overlaps(&cotes[k].1, &cotes[*j].1) && s_over(sl(&cotes[k].2), sl(&cotes[*j].2));
            let r = match (&aiguilles[k], &defaut) {
                (Some(r), _) => r,
                // Sans objet routeur, mais placée avant une règle qui en a un : elle garde la route par défaut.
                (None, Some((d, _))) if x.on && x.pass && !x.vide && (k + 1..ir.rules.len()).any(|j| suivantes(&j)) => d,
                _ => continue,
            };
            let bout = |l: &[String], neg: bool, dest: bool| -> Option<(Vec<String>, bool)> {
                if l == ["internet"] && !neg && (dest || !x.sif.is_empty()) {
                    return Some((vec!["any".into()], false));
                }
                (!l.is_empty() && l.iter().all(|n| n == "any" || (n != "internet" && ir.ok_a(n)))).then(|| (l.to_vec(), neg))
            };
            let entrees: Vec<String> = x.sif.iter().filter(|i| ir.tunnel(i).is_none_or(|t| t.refus.is_empty())).cloned().collect();
            let atomes: Option<Vec<Option<Atom>>> = match sl(&cotes[k].2) { None => Some(vec![None]), Some(a) if !a.is_empty() && a.len() <= TROP => Some(a.iter().copied().map(Some).collect()), _ => None };
            let (Some(src), Some(dst), Some(atomes), false) = (bout(&x.src, x.src_neg, false), bout(&x.dst, x.dst_neg, true), atomes, entrees.is_empty() && !x.sif.is_empty()) else {
                manques.push(k);
                continue;
            };
            let mut reste = if x.dst == ["internet"] { vec![(0, MAX)] } else { cotes[k].1.iv.clone() };
            let mut parts: Vec<(Vec<Iv>, &Routeur)> = vec![];
            for (net, len, t) in &precises {
                let vise = inter(&reste, &[bornes(*net, *len)]);
                if !vise.is_empty() {
                    reste = inter(&reste, &invert(&vise));
                    parts.push((vise, t));
                }
            }
            if aiguilles[k].is_some() {
                if !parts.is_empty() {
                    notes.push((k, "Une route statique plus précise couvre une partie de cette destination. Son ordre avec l'objet routeur dépend du réglage du Stormshield ; ici, l'objet routeur passe avant."));
                }
                parts.clear();
            } else if x.dst != ["internet"] && !cotes[k].1.op.is_empty() && !precises.is_empty() {
                notes.push((k, "Destination par nom DNS : si son adresse est derrière une route statique plus précise, la règle SD-WAN peut choisir un autre lien."));
            }
            if parts.iter().map(|x| x.0.len()).sum::<usize>() > TROP {
                manques.push(k);
                continue;
            }
            let plein = parts.is_empty() || !reste.is_empty() || (x.dst != ["internet"] && !cotes[k].1.op.is_empty());
            let modele = Service { nom: format!("SNS_{}", x.id), src, entrees, ..Default::default() };
            for (iv, r) in parts.into_iter().chain(plein.then(|| (vec![], r))) {
                let s = sla(&mut p, r, &mut points);
                a_servir.extend(atomes.iter().map(|a| (iv.clone(), Service { dst: dst.clone(), svc: *a, ..modele.clone() }, r.clone(), s.clone())));
            }
        }
    }
    let objet = |ir: &mut Ir, (a, b): Iv| {
        let n = match span_len(a, b) {
            Some(m) => format!("RT_{}_{m}", n2ip(a)),
            None => format!("RT_{}-{}", n2ip(a), n2ip(b)),
        };
        let n = ir.nouvelle_addr(&n.replace('.', "_"), a, b);
        ir.sdwan.extras.push(n.clone());
        n
    };
    for (iv, mut modele, r, s) in a_servir {
        if !iv.is_empty() {
            modele.dst = (iv.into_iter().map(|v| objet(ir, v)).collect(), false);
        }
        p.servir(&r, modele, s);
    }
    for (k, m) in notes {
        ir.rules[k].flag("verify", m);
    }
    for k in manques {
        ir.rules[k].flag("verify", "Choix du lien SD-WAN non repris pour cette règle : adresses, interfaces ou services impossibles à citer dans une règle SD-WAN. Le refaire à la main.");
    }
    for (k, r) in aiguilles.iter().enumerate() {
        if let Some(r) = r {
            ir.rules[k].flag("info", format!("Objet routeur « {} » repris par une règle SD-WAN.", r.nom));
        }
    }
    let tout = || (vec!["any".to_string()], false);
    for (v, r) in &statiques {
        let zs: Vec<String> = r.liens.iter().filter_map(|l| p.zone(&l.ifc)).map(|z| z.0.to_string()).collect();
        p.routes.push((v.route.clone(), zs));
        points.push(point("verify", v.lieu.clone(), format!("Passe par l'objet routeur « {} » : route par ses zones SD-WAN, et une règle SD-WAN pour l'ordre des liens.", r.nom)));
    }
    let large = defaut.as_ref().is_some_and(|d| d.1 && d.0.seuils.is_some());
    for (net, len, r) in &precises {
        // Une route par un seul lien n'a besoin d'une règle que si une règle plus large la couvre.
        let couverte = large || precises.iter().any(|x| !x.2.nom.is_empty() && x.1 < *len && net_start(*net, x.1) == net_start(x.0, x.1));
        if r.nom.is_empty() && !couverte {
            continue;
        }
        let n = objet(ir, bornes(*net, *len));
        let s = sla(&mut p, r, &mut points);
        p.servir(r, Service { nom: "SNS_route".into(), src: tout(), dst: (vec![n], false), ..Default::default() }, s);
    }
    if let Some((d, true)) = &defaut {
        if let Some(s) = sla(&mut p, d, &mut points) {
            p.servir(d, Service { nom: "SNS_defaut".into(), src: tout(), dst: tout(), ..Default::default() }, Some(s));
        }
    }

    for r in utiles.iter().filter(|r| r.nom != "defaut" || lue) {
        let lieu = lieu_routeur(&r.nom);
        r.notes.iter().for_each(|n| points.push(point("verify", lieu.clone(), n.clone())));
        let ordre = |s: bool| r.liens.iter().filter(|l| l.secours == s).map(|l| l.ifc.clone()).collect::<Vec<_>>().join(", ");
        let secours = ordre(true);
        points.push(point("verify", lieu.clone(), format!("Repris dans le SD-WAN : liens {}{}, {}.", ordre(false), if secours.is_empty() { String::new() } else { format!(", secours {secours}") }, if r.partage() { "avec répartition" } else { "dans cet ordre" })));
        let inutiles: Vec<String> = r.principaux().skip(1).chain(r.liens.iter().filter(|l| l.secours).skip(1)).map(|l| l.ifc.clone()).collect();
        if r.partage == "none" && !inutiles.is_empty() {
            points.push(point("verify", lieu.clone(), format!("Sans répartition, Stormshield n'utilisait que la première passerelle principale et le premier secours. Le FortiGate prendra aussi {} si les autres tombent.", inutiles.join(", "))));
        }
        if r.liens.iter().any(|l| l.gw.is_none()) {
            points.push(point("verify", lieu.clone(), "Une passerelle est reçue par DHCP : lien écrit sans passerelle fixe."));
        }
        if r.liens.len() > 1 && r.liens.iter().any(|l| !l.teste) {
            points.push(point("verify", lieu.clone(), "Des liens ne sont pas testés : une panne derrière la passerelle ne serait pas vue."));
        }
        if r.partage() && r.principaux().any(|l| l.poids != r.liens[0].poids) && aiguilles.iter().flatten().any(|x| x.nom == r.nom) {
            points.push(point("verify", lieu.clone(), "Poids inégaux non repris dans les règles SD-WAN : la répartition y est à parts égales."));
        }
        let autres: Vec<String> = p.liens.iter().filter(|x| !r.liens.iter().any(|l| l.ifc == x.ifc)).map(|x| x.ifc.clone()).collect();
        if !autres.is_empty() && r.bloque {
            points.push(point("manual", lieu, format!("Si tous ses liens tombent, Stormshield bloquait ce trafic. Le FortiGate l'enverrait par {} si une politique le permet : limiter l'interface de sortie des règles concernées.", autres.join(", "))));
        } else if !autres.is_empty() && defaut.as_ref().is_some_and(|d| d.0.nom == r.nom) {
            points.push(point("verify", lieu, format!("Si tous ses liens tombent, le trafic par défaut prendrait {}, qui ne servait qu'à certaines règles.", autres.join(", "))));
        }
    }
    if p.services.iter().any(|s| s.partage.is_some()) {
        points.push(point("verify", "SD-WAN", "Répartition dans une règle SD-WAN (load-balance enable) : demande FortiOS 7.4.1 ou plus récent."));
    }
    points.push(point("verify", "SD-WAN", format!("Liens {} mis dans config system sdwan, chacun dans sa propre zone, que les politiques et les routes citent. Une interface déjà citée par une politique ou une route du FortiGate est refusée : les retirer avant l'import.", p.liens.iter().map(|l| l.ifc.clone()).collect::<Vec<_>>().join(", "))));
    let mut vus = HashSet::new();
    points.retain(|x| vus.insert((x.lieu.clone(), x.msg.clone())));
    ir.issues.extend(points);
    ir.sdwan.plan = Some(p);
}

/// Bloc `config system sdwan`. `nom` donne le nom écrit d'un objet adresse.
pub fn ecrire_fgt(ir: &Ir, mut nom: impl FnMut(&str) -> String) -> Vec<String> {
    let Some(p) = &ir.sdwan.plan else { return vec![] };
    let q = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""));
    let ids = |l: &[usize]| l.iter().map(usize::to_string).collect::<Vec<_>>().join(" ");
    let mut o: Vec<String> = ["config system sdwan", "    set status enable"].map(String::from).into();
    o.push(format!("    set load-balance-mode {}", p.mode));
    let mut bloc = |titre: &str, l: Vec<(String, Vec<String>)>| {
        if l.is_empty() {
            return;
        }
        o.push(format!("    config {titre}"));
        for (n, l) in l {
            o.push(format!("        edit {n}"));
            o.extend(l.into_iter().map(|x| format!("            {x}")));
            o.push("        next".into());
        }
        o.push("    end".into());
    };
    bloc("zone", p.liens.iter().map(|l| (q(&l.zone), vec![])).collect());
    bloc("members", p.liens.iter().enumerate().map(|(k, l)| {
        let mut x = vec![format!("set interface {}", q(&ir.map_if(&l.ifc))), format!("set zone {}", q(&l.zone))];
        x.extend(l.gw.map(|g| format!("set gateway {}", n2ip(g))));
        x.push(format!("set priority {}", l.priorite));
        if l.poids != 1 {
            x.push(format!("set weight {}", l.poids));
        }
        ((k + 1).to_string(), x)
    }).collect());
    bloc("health-check", p.tests.iter().map(|t| {
        let mut x = vec![format!("set server {}", t.cibles.iter().map(|c| q(c)).collect::<Vec<_>>().join(" ")), format!("set protocol {}", if t.port.is_some() { "tcp-connect" } else { "ping" })];
        x.extend(t.port.map(|p| format!("set port {p}")));
        // Sans valeur lue, celles de Stormshield : 15 s, 2 s et 3 essais.
        let ms = |v: Option<i64>, d: i64| (v.unwrap_or(d) * 1000).clamp(20, 3_600_000);
        x.push(format!("set interval {}", ms(t.rythme.frequence, 15)));
        x.push(format!("set probe-timeout {}", ms(t.rythme.attente, 2)));
        x.push(format!("set failtime {}", t.rythme.essais.unwrap_or(3).clamp(1, 3600)));
        x.extend(t.rythme.retours.map(|r| format!("set recoverytime {}", r.clamp(1, 3600))));
        x.push(format!("set members {}", ids(&t.membres)));
        if !t.seuils.is_empty() {
            x.push("config sla".into());
            for (k, s) in t.seuils.iter().enumerate() {
                let l = [("latency", "latency-threshold", s.latence.map(|v| v.to_string())), ("jitter", "jitter-threshold", s.gigue.map(|v| v.to_string())), ("packet-loss", "packetloss-threshold", s.perte.clone())];
                x.push(format!("    edit {}", k + 1));
                x.push(format!("        set link-cost-factor {}", l.iter().filter(|v| v.2.is_some()).map(|v| v.0).collect::<Vec<_>>().join(" ")));
                x.extend(l.iter().filter_map(|v| Some(format!("        set {} {}", v.1, v.2.as_ref()?))));
                x.push("    next".into());
            }
            x.push("end".into());
        }
        (q(&t.nom), x)
    }).collect());
    let mut noms = Nommeur::new(35, false);
    bloc("service", p.services.iter().enumerate().map(|(k, s)| {
        let mut cote = |l: &[String]| l.iter().map(|n| q(&nom(n))).collect::<Vec<_>>().join(" ");
        let mut x = vec![format!("set name {}", q(&noms.get(&k.to_string(), &s.nom))), format!("set mode {}", if s.sla.is_some() { "sla" } else { "manual" })];
        x.push(format!("set src {}", cote(&s.src.0)));
        x.push(format!("set dst {}", cote(&s.dst.0)));
        if s.src.1 {
            x.push("set src-negate enable".into());
        }
        if s.dst.1 {
            x.push("set dst-negate enable".into());
        }
        if !s.entrees.is_empty() {
            x.push(format!("set input-device {}", uniq(s.entrees.iter().map(|i| ir.map_if(i))).iter().map(|i| q(i)).collect::<Vec<_>>().join(" ")));
        }
        if let Some(a) = s.svc {
            x.push(format!("set protocol {}", a.p));
            if a.avec_ports() {
                x.extend([format!("set start-port {}", a.a.max(1)), format!("set end-port {}", a.b)]);
            }
        }
        if let Some(h) = s.partage {
            x.extend(["set load-balance enable".into(), format!("set hash-mode {h}")]);
        }
        if let Some((n, id)) = &s.sla {
            x.extend(["config sla".into(), format!("    edit {}", q(n)), format!("        set id {id}"), "    next".into(), "end".into()]);
        }
        x.push(format!("set priority-members {}", ids(&s.membres)));
        ((k + 1).to_string(), x)
    }).collect());
    o.push("end".into());
    o
}

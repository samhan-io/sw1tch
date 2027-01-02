//! Contre-vérification de la partie IPv6 : la conf écrite est relue, et des flux d'essai sont rejoués des deux côtés.
//!
//! Les noms et les routes sont résolus ici une seconde fois, sans `Resolveur6`, `Routage6` ni rien de l'écriture : une
//! erreur commune aux deux ne se verrait pas.
//!
//! Les essais ne sont pas tirés au hasard. Entre deux limites d'intervalles voisines, toutes les adresses ont le même
//! sort : une seule par morceau suffit. Il en va de même pour les ports. Tous les couples sont joués.

use super::*;
use crate::lit_fgt::{Arbre, Noeud};
use crate::lit_sns::cles_valeurs;
use crate::modele::{point, Fichier, Genre, Ir, Point, Svc, Trace, PLACE_A, RISQUE};
use crate::outils::est_mot;
use std::collections::{BTreeSet, HashMap, HashSet};

/* ---------- objets ---------- */

/// Source ou destination. `flou` : un élément est absent ou illisible, ou la liste est vide.
#[derive(Clone, Debug, Default)]
pub(super) struct Bout {
    pub(super) iv: Vec<Iv6>,
    /// `iv` sans ce que « internet » y ajoute : tout ce qui vaut derrière une interface interne au réseau inconnu.
    propre: Vec<Iv6>,
    pub(super) noms: BTreeSet<String>,
    /// « internet », sans réseau interne connu : ce qui passe par une interface externe.
    pub(super) internet: bool,
    pub(super) nie: bool,
    pub(super) flou: bool,
}
#[derive(Clone, Debug, Default)]
pub(super) struct Serv {
    pub(super) tout: bool,
    /// (protocole, premier, dernier).
    pub(super) l: Vec<(i64, i64, i64)>,
    pub(super) flou: bool,
}
pub(super) struct Objets<'a> {
    pub(super) ir: &'a Ir,
    pub(super) six: &'a Ir6,
    pub(super) internes: Vec<Iv6>,
}
/// Lien local ou diffusion : ces adresses existent derrière chaque interface.
fn partout(n: u128) -> bool {
    (n >> 112) & 0xffc0 == 0xfe80 || n >> 120 == 0xff
}
/// Ports possibles d'un protocole. Sans ports, un seul essai suffit.
fn etendue(p: i64) -> (i64, i64) {
    match p {
        6 | 17 | 132 => (1, 65535),
        ICMP6 => (0, 255),
        _ => (0, 0),
    }
}
/// Interfaces d'une route : la sienne, ou celles qui joignent la passerelle.
fn par_ou<'a>(six: &'a Ir6, r: &'a Route6) -> Vec<&'a str> {
    if r.blackhole {
        return vec![];
    }
    if !r.ifc.is_empty() {
        return vec![&r.ifc];
    }
    let Some(g) = r.gw.filter(|g| !partout(*g)) else { return vec![] };
    six.ifaces.iter().filter(|x| x.1.adresses.iter().any(|&(a, l)| { let v = reseau6(a, l); v.0 <= g && g <= v.1 })).map(|x| x.0.as_str()).collect()
}
/// Interfaces internes dont le réseau IPv6 est inconnu : adresse reçue du réseau, ou qui ne se lit pas. Ce réseau n'est pas
/// « internet », mais rien ne dit quelles adresses il a.
fn internes_inconnues<'a>(ir: &'a Ir, six: &Ir6) -> HashSet<&'a String> {
    let muette = |x: &Iface6| x.auto.is_some() || x.notes.iter().any(|m| ["illisible", "non comprise", "sans adresse", "préfixes délégués"].iter().any(|t| m.contains(t))) || (x.adresses.is_empty() && x.notes.is_empty());
    let mal_lue = |n: &str, i: &str| ir.issues.iter().any(|p| p.msg.starts_with("Adresse IPv6") && p.msg.contains("illisible") && p.lieu.strip_prefix("Interface ").is_some_and(|l| l == n || (!i.is_empty() && l == i)));
    ir.ifaces.iter().filter(|(n, i)| !i.wan && !i.off && (six.ifaces.get(n).map_or(i.ipv6, muette) || mal_lue(n, &i.alias))).map(|x| x.0).collect()
}
/// Réseaux IPv6 derrière les interfaces internes.
pub(super) fn reseaux_internes(ir: &Ir, six: &Ir6) -> Vec<Iv6> {
    let interne = |n: &str| ir.ifaces.get(n).is_some_and(|i| !i.wan);
    let mut o = vec![];
    for (_, i) in six.ifaces.iter().filter(|x| interne(x.0)) {
        o.extend(i.adresses.iter().filter(|a| !partout(a.0)).map(|&(a, l)| reseau6(a, l)));
    }
    if o.is_empty() {
        return o;
    }
    for r in six.routes.iter().filter(|r| r.on && r.len != 0) {
        if par_ou(six, r).first().is_some_and(|n| interne(n)) {
            o.push(reseau6(r.net, r.len));
        }
    }
    merge6(&o)
}
impl<'a> Objets<'a> {
    pub(super) fn new(ir: &'a Ir, six: &'a Ir6) -> Self {
        Objets { ir, six, internes: reseaux_internes(ir, six) }
    }
    pub(super) fn bout(&self, l: &[String], nie: bool) -> Bout {
        let mut b = Bout { nie, flou: l.is_empty(), ..Default::default() };
        let mut vus = HashSet::new();
        l.iter().for_each(|n| self.adresse(n, &mut vus, &mut b));
        b.propre = merge6(&b.propre);
        b.iv = merge6(&b.iv);
        b
    }
    fn adresse<'b>(&'b self, n: &'b str, vus: &mut HashSet<&'b str>, b: &mut Bout) {
        if n == "any" {
            b.propre.push((0, MAX6));
            return b.iv.push((0, MAX6));
        }
        if n == "internet" {
            return if self.internes.is_empty() { b.internet = true } else { b.iv.extend(invert6(&self.internes)) };
        }
        let propre = self.six.addr.get(n);
        if let Some(g) = self.six.agrp.get(n).or_else(|| self.ir.agrp.get(n).filter(|_| propre.is_none())) {
            if vus.insert(n) {
                b.flou |= g.members.is_empty();
                g.members.iter().for_each(|m| self.adresse(m, vus, b));
            }
            return;
        }
        match (propre.map(|o| &o.genre), self.ir.addr.get(n).map(|o| &o.genre)) {
            (Some(Genre6::Ip(x, y)), _) if x <= y => {
                b.propre.push((*x, *y));
                b.iv.push((*x, *y));
            }
            (Some(Genre6::Fqdn(f)), _) | (None, Some(Genre::Fqdn(f))) => { b.noms.insert(f.to_lowercase()); }
            // Objet propre à IPv4 : il ne vise rien ici.
            (None, Some(Genre::Ip(..))) => {}
            _ => b.flou = true,
        }
    }
    pub(super) fn service(&self, l: &[String]) -> Serv {
        let mut s = Serv { flou: l.is_empty(), ..Default::default() };
        let mut vus = HashSet::new();
        l.iter().for_each(|n| self.un_service(n, &mut vus, &mut s));
        s.l.sort_unstable();
        let mut o: Vec<(i64, i64, i64)> = vec![];
        for x in std::mem::take(&mut s.l) {
            match o.last_mut().filter(|d| d.0 == x.0 && x.1 <= d.2 + 1) {
                Some(d) => d.2 = d.2.max(x.2),
                None => o.push(x),
            }
        }
        s.l = o;
        s
    }
    fn un_service<'b>(&'b self, n: &'b str, vus: &mut HashSet<&'b str>, s: &mut Serv) {
        if n == "any" {
            s.tout = true;
            return;
        }
        let propre = self.six.svc.get(n);
        if let Some(g) = self.six.sgrp.get(n).or_else(|| self.ir.sgrp.get(n).filter(|_| propre.is_none())) {
            if vus.insert(n) {
                s.flou |= g.members.is_empty();
                g.members.iter().for_each(|m| self.un_service(m, vus, s));
            }
            return;
        }
        let commun = self.ir.svc.get(n).filter(|x| propre.is_none() || x.why.as_deref() != Some(SERVICE_V6));
        let l: Vec<&Svc> = propre.into_iter().chain(commun).collect();
        s.flou |= l.is_empty();
        for x in l {
            match &x.atoms {
                _ if x.why.is_some() => s.flou = true,
                None => s.tout = true,
                Some(a) => {
                    s.flou |= a.is_empty();
                    // L'ICMP d'IPv4 n'existe pas ici.
                    for a in a.iter().filter(|a| a.p != 1) {
                        let (min, max) = etendue(a.p);
                        let (x, y) = if max == 0 { (0, 0) } else { (a.a.max(min), a.b.min(max)) };
                        if x <= y {
                            s.l.push((a.p, x, y));
                        }
                    }
                }
            }
        }
    }
}

/* ---------- règles et points d'essai ---------- */

#[derive(Clone, Copy, Debug, PartialEq)]
enum Part3 {
    Lue = 0,
    Ecrite = 1,
    Annoncee = 2,
}
#[derive(Clone)]
struct Ligne<'a> {
    r: &'a Regle6,
    s: Bout,
    d: Bout,
    v: Serv,
    part: Part3,
    /// Ce qu'une liste illisible vaut : tout, ou seulement ce qui s'en lit. Toujours le choix qui alerte le plus.
    large: bool,
}
/// Adresse provisoire de la conf écrite : elle ne mène nulle part.
fn provisoires(ir: &Ir6) -> HashSet<u128> {
    ir.addr.values().filter(|o| o.name.starts_with(PLACE_A)).filter_map(|o| match o.genre {
        Genre6::Ip(a, b) if a == b && (a >> 96 == 0x2001_0db8 || a >> 64 == 0x0100_0000_0000_0000 || a >> 8 == 0) => Some(a),
        _ => None,
    }).collect()
}
#[derive(Clone)]
struct Essai {
    n: u128,
    nom: Option<String>,
}
impl Essai {
    fn texte(&self) -> String {
        self.nom.clone().unwrap_or_else(|| texte6(self.n))
    }
}
fn dans(l: &[Iv6], n: u128) -> bool {
    let k = l.partition_point(|v| v.0 <= n);
    k > 0 && n <= l[k - 1].1
}
fn touche(b: &Bout, large: bool, e: &Essai, d: Derriere) -> bool {
    if b.flou && (large || b.nie) {
        return large;
    }
    let iv = if d == Derriere::Inconnue { &b.propre } else { &b.iv };
    (dans(iv, e.n) || e.nom.as_ref().is_some_and(|n| b.noms.contains(n)) || (b.internet && d == Derriere::Externe)) != b.nie
}
/// Nature de l'interface où passe un flux.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Derriere {
    Interne,
    Externe,
    /// Interne, et son réseau IPv6 n'est pas connu.
    Inconnue,
}
/// Première adresse de chaque morceau, celles d'Internet d'abord pour des exemples parlants ; puis les noms DNS.
/// Un nom n'a pas d'adresse connue : il en reçoit une qu'aucune règle ne vise de près.
fn essais(l: &[&Bout], reseaux: &[Iv6]) -> Vec<Essai> {
    let bornes = || l.iter().flat_map(|b| b.iv.iter().chain(&b.propre)).chain(reseaux);
    let mut s: BTreeSet<u128> = [0, 0x2000 << 112, 0x4000 << 112, 0xfe80 << 112, 0xfec0 << 112, 0xff << 120].into();
    for v in bornes() {
        s.insert(v.0);
        s.extend(v.1.checked_add(1));
    }
    let (publics, autres): (Vec<u128>, Vec<u128>) = s.into_iter().partition(|n| n >> 125 == 1);
    let mut o: Vec<Essai> = publics.into_iter().chain(autres).map(|n| Essai { n, nom: None }).collect();
    let loin = (0..).map(|k: u128| (0x2a0f_ffff << 96) + (k << 80) + 1).find(|n| !bornes().any(|v| v.1 - v.0 < 1 << 100 && v.0 <= *n && *n <= v.1)).unwrap_or(0x2000 << 112);
    let noms: BTreeSet<&String> = l.iter().flat_map(|b| &b.noms).collect();
    o.extend(noms.into_iter().map(|n| Essai { n: loin, nom: Some(n.clone()) }));
    o
}
/// Un port par morceau, pour chaque protocole cité et quelques autres.
fn ports(l: &[&Serv]) -> Vec<(i64, i64)> {
    let mut protos: BTreeSet<i64> = l.iter().flat_map(|s| &s.l).map(|x| x.0).collect();
    let libre = (143..253).find(|p| !protos.contains(p)).unwrap_or(253);
    protos.extend([6, 17, ICMP6, 47, 50, libre]);
    let mut o = vec![(6, 443), (17, 53), (ICMP6, 128)];
    for p in protos {
        let (min, max) = etendue(p);
        let bornes: BTreeSet<i64> = l.iter().flat_map(|s| &s.l).filter(|x| x.0 == p).flat_map(|x| [x.1, x.2 + 1]).chain([min]).filter(|x| (min..=max).contains(x)).collect();
        o.extend(bornes.into_iter().map(|x| (p, x)));
    }
    o
}
/// Interfaces derrière lesquelles se trouve une adresse. `None` : rien ne le dit, toutes sont essayées.
/// Une adresse qui n'est pas dans un réseau raccordé peut aussi être derrière une interface au réseau inconnu (`inconnues`).
fn derriere<'a>(six: &'a Ir6, inconnues: &HashSet<&'a String>, n: u128) -> Option<BTreeSet<&'a str>> {
    if partout(n) {
        return None;
    }
    let mut mieux: (i16, Option<BTreeSet<&str>>) = (-1, None);
    let mut voir = |v: Iv6, l: u8, ifs: Vec<&'a str>| {
        let l = i16::from(l);
        if v.0 > n || n > v.1 || l < mieux.0 {
            return;
        }
        let neuf = (!ifs.is_empty()).then(|| ifs.into_iter().collect::<BTreeSet<_>>());
        mieux = if l > mieux.0 { (l, neuf) } else { (l, mieux.1.take().zip(neuf).map(|(mut a, b)| { a.extend(b); a })) };
    };
    for (i, x) in six.ifaces.iter() {
        x.adresses.iter().filter(|a| !partout(a.0)).for_each(|&(a, l)| voir(reseau6(a, l), l, vec![i]));
    }
    six.routes.iter().filter(|r| r.on).for_each(|r| voir(reseau6(r.net, r.len), r.len, par_ou(six, r)));
    let raccorde = six.ifaces.values().flat_map(|i| &i.adresses).any(|&(a, l)| { let v = reseau6(a, l); !partout(a) && v.0 <= n && n <= v.1 });
    if let Some(l) = mieux.1.as_mut().filter(|_| !raccorde) {
        l.extend(inconnues.iter().map(|n| n.as_str()));
    }
    mieux.1
}

/* ---------- ensembles de règles, un bit chacune ---------- */

/// Règles lues, puis règles écrites, puis règles lues telles que le rapport les annonce. Les parts ne partagent pas de mot.
struct Forme {
    /// Première règle et premier mot de chaque part, puis la fin.
    debuts: [(usize, usize); 4],
}
impl Forme {
    fn new(n: [usize; 3]) -> Self {
        let mut debuts = [(0, 0); 4];
        for k in 0..3 {
            debuts[k + 1] = (debuts[k].0 + n[k], debuts[k].1 + n[k].div_ceil(64));
        }
        Forme { debuts }
    }
    fn mots(&self) -> usize {
        self.debuts[3].1
    }
    fn bits(&self, l: &[Ligne], f: impl Fn(usize, &Ligne) -> bool) -> Vec<u64> {
        let mut o = vec![0; self.mots()];
        for (i, x) in l.iter().enumerate().filter(|(i, x)| f(*i, x)) {
            let (regle, mot) = self.debuts[x.part as usize];
            let k = mot * 64 + i - regle;
            o[k / 64] |= 1 << (k % 64);
        }
        o
    }
    /// Première règle d'une part commune aux deux ensembles.
    fn premiere(&self, m: &[u64], v: &[u64], part: Part3) -> Option<usize> {
        let ((regle, de), (_, a)) = (self.debuts[part as usize], self.debuts[part as usize + 1]);
        (de..a).find_map(|k| {
            let x = m[k] & v[k];
            (x != 0).then(|| regle + (k - de) * 64 + x.trailing_zeros() as usize)
        })
    }
}
fn melange(l: &[u64]) -> u128 {
    l.iter().fold(0x6c62_272e_07bb_0142_62b8_2175_6295_c58d, |h: u128, x| {
        let h = (h ^ u128::from(*x)).wrapping_mul(0x2360_ed05_1fc6_5da4_4385_df64_9fcc_f645);
        h ^ (h >> 64)
    })
}
/// Un bout de flux : règles qu'il touche, et de quoi l'afficher.
struct Extremite {
    bits: Vec<u64>,
    texte: String,
}
/// Règle lue, règle écrite, accès ouvert.
type Cause = (Option<usize>, Option<usize>, bool);
/// Travail maximal, en mots de 64 bits comparés : quelques secondes.
const BUDGET: usize = 1_500_000_000;

/// Ce qu'une autorisation lue laisse passer une fois élargie comme le rapport l'annonce : le bout ou le service nommé, rien
/// d'autre. Un texte qui n'est pas reconnu n'excuse rien.
fn annoncer(x: &mut Ligne, traces: &[&Trace]) {
    let tout = || Bout { iv: vec![(0, MAX6)], propre: vec![(0, MAX6)], ..Default::default() };
    for m in traces.iter().filter(|t| t.off && t.effet == "Accès élargi").flat_map(|t| &t.flags).filter_map(|f| f.msg.strip_prefix("ACCÈS ÉLARGI : ")) {
        for (b, nom) in [(&mut x.s, "source"), (&mut x.d, "destination")] {
            if m.starts_with(&format!("« internet » en {nom} devient ")) || (nom == "source" && m.starts_with("source remplacée par toutes les adresses IPv6")) {
                *b = tout();
            } else if m.starts_with(&format!("« internet » en {nom} compte comme externe ")) {
                b.propre = b.iv.clone();
            }
        }
        if m.starts_with("port SCTP non repris") {
            x.v.l.push((132, 1, 65535));
        }
    }
}

/// Écarts entre la partie IPv6 lue et la conf écrite : règles, adresses d'interface et routes. Appelée seulement si `ir.six`
/// existe, quel que soit l'état : s'il est `Inactif`, aucun flux IPv6 ne doit passer.
///
/// `ir` : modèle écrit, après `completer6`, avec les points déjà posés par l'écriture. `relue` : la conf écrite, lue comme
/// une conf d'origine ; ses interfaces portent les noms de la cible (`Ir::map_if`). `trace` : lignes du rapport.
/// `fichiers` : tout ce qui est écrit. Un écart déjà annoncé au rapport n'est pas à répéter.
/// Un accès élargi commence par `RISQUE`, pour que la commande rende 2.
pub fn verifier(ir: &Ir, relue: &Ir, trace: &[Trace], fichiers: &[Fichier]) -> Vec<Point> {
    let mut o = rejouer(ir, relue, trace, BUDGET);
    o.extend(reseau(ir, relue.fgt, fichiers));
    o
}
/// La part des règles. `budget` : travail permis ; au-delà, le contrôle s'arrête et le dit.
pub fn rejouer(ir: &Ir, relue: &Ir, trace: &[Trace], budget: usize) -> Vec<Point> {
    let Some(six) = ir.six.as_deref() else { return vec![] };
    let mut o = vec![];
    // Sans IPv6 dans la conf relue, un « any » de Stormshield en laisse quand même passer. Sur FortiGate, non.
    let vide = Ir6::default();
    let communes: Vec<Regle6> = if relue.six.is_none() && !relue.fgt { relue.rules.iter().map(|r| Regle6::new(r.clone(), (r.src.clone(), r.src_neg), (r.dst.clone(), r.dst_neg))).collect() } else { vec![] };
    let (six_b, ecrites) = relue.six.as_deref().map_or((&vide, &communes), |x| (x, &x.rules));
    let (oa, attente) = (Objets::new(ir, six), provisoires(six_b));
    // « internet » a le même sens des deux côtés : les interfaces ne sont pas dans la conf relue.
    let ob = Objets { ir: relue, six: six_b, internes: oa.internes.clone() };
    let annonces: HashMap<&str, Vec<&Trace>> = trace.iter().fold(HashMap::new(), |mut m: HashMap<&str, Vec<&Trace>>, t| { m.entry(t.de.as_str()).or_default().push(t); m });
    let dit = |r: &Regle6, f: fn(&Trace) -> bool| annonces.get(r.id().as_str()).is_some_and(|l| l.iter().any(|t| t.off && f(t)));

    // Une autorisation que la conversion a vidée, ou qu'IPv6 coupé rendait sans effet, ne permet rien.
    let lues = six.rules.iter().filter(|r| r.base.on && !(r.base.pass && (r.base.vide || six.etat == Etat6::Inactif)));
    let mut l: Vec<Ligne> = lues.map(|r| Ligne { r, s: oa.bout(&r.src, r.src_neg), d: oa.bout(&r.dst, r.dst_neg), v: oa.service(&r.base.svc), part: Part3::Lue, large: !r.base.pass }).collect();
    let n = l.len();
    l.extend(ecrites.iter().filter(|r| r.base.on).map(|r| {
        let bout = |l: &[String], nie: bool| {
            let mut b = ob.bout(l, nie);
            if !nie {
                let mene = |v: &Iv6| v.0 != v.1 || !attente.contains(&v.0);
                b.iv.retain(mene);
                b.propre.retain(mene);
            }
            b
        };
        let (mut s, mut d, mut v) = (bout(&r.src, r.src_neg), bout(&r.dst, r.dst_neg), ob.service(&r.base.svc));
        if r.base.vide {
            // La relecture ne sait pas ce que vaut cette règle : une autorisation laisse tout passer, un blocage ne bloque rien.
            // L'adresse provisoire, elle, ne mène nulle part quoi qu'il arrive.
            let nulle_part = |b: &Bout| b.iv.is_empty() && b.noms.is_empty() && !(b.internet || b.nie || b.flou);
            for b in [&mut s, &mut d] {
                if !nulle_part(b) {
                    *b = Bout { flou: true, nie: true, ..Default::default() };
                }
            }
            v.flou = true;
        }
        Ligne { r, s, d, v, part: Part3::Ecrite, large: r.base.pass }
    }));
    let ecrites = l.len() - n;
    // Les mêmes règles lues, avec les pertes que le rapport annonce : un écart de cette sorte est déjà dit, mais rien de plus.
    let mut dites: Vec<Ligne> = l[..n].iter().filter(|x| x.r.base.pass || !dit(x.r, |t| t.effet.starts_with("Blocage"))).cloned().collect();
    for x in &mut dites {
        x.part = Part3::Annoncee;
        if x.r.base.pass {
            annoncer(x, annonces.get(x.r.id().as_str()).map_or(&[], Vec::as_slice));
        }
    }
    let forme = Forme::new([n, ecrites, dites.len()]);
    l.extend(dites);
    let inconnues = internes_inconnues(ir, six);

    let reseaux: Vec<Iv6> = six.ifaces.values().flat_map(|i| &i.adresses).map(|&(a, l)| reseau6(a, l)).chain(six.routes.iter().map(|r| reseau6(r.net, r.len))).collect();
    // `None` : une interface que la conf lue ne nomme pas. Seules les règles sans interface la visent.
    let noms: BTreeSet<&String> = ir.ifaces.keys().chain(six.ifaces.keys()).chain(six.rules.iter().flat_map(|r| r.base.sif.iter().chain(&r.base.dif))).collect();
    let ifs: Vec<Option<&String>> = noms.into_iter().map(Some).chain([None]).collect();
    let cote = |dest: bool| -> Vec<Extremite> {
        let face = |x: &Ligne| if dest { (x.d.clone(), x.r.base.dif.clone()) } else { (x.s.clone(), x.r.base.sif.clone()) };
        let faces: Vec<(Bout, Vec<String>)> = l.iter().map(face).collect();
        let classes: Vec<(Option<&String>, Derriere, Vec<u64>)> = ifs.iter().map(|i| {
            let ecrit = i.map(|i| ir.map_if(i));
            let bits = forme.bits(&l, |k, x| {
                let l = &faces[k].1;
                l.is_empty() || if x.part != Part3::Ecrite { i.is_some_and(|i| l.contains(i)) } else { l.iter().any(|x| x == "any" || Some(x) == ecrit.as_ref()) }
            });
            let nature = if i.is_some_and(|i| ir.est_wan(i)) { Derriere::Externe } else if i.is_some_and(|i| inconnues.contains(i)) { Derriere::Inconnue } else { Derriere::Interne };
            (*i, nature, bits)
        }).collect();
        // Sans rien qui les distingue, une seule interface suffit.
        let mut vues = HashSet::new();
        let libres: Vec<usize> = (0..classes.len()).filter(|&k| vues.insert((classes[k].1, &classes[k].2))).collect();
        let (mut vus, mut o) = (HashSet::new(), vec![]);
        for e in essais(&faces.iter().map(|f| &f.0).collect::<Vec<_>>(), &reseaux) {
            let sens = [Derriere::Interne, Derriere::Externe, Derriere::Inconnue].map(|d| forme.bits(&l, |k, x| touche(&faces[k].0, x.large, &e, d)));
            let chemins = if e.nom.is_some() { None } else { derriere(six, &inconnues, e.n) };
            let choix: Vec<usize> = chemins.map_or(libres.clone(), |c| (0..classes.len()).filter(|&k| classes[k].0.is_some_and(|i| c.contains(i.as_str()))).collect());
            for k in choix {
                let (i, nature, permises) = &classes[k];
                let bits: Vec<u64> = sens[*nature as usize].iter().zip(permises).map(|(a, b)| a & b).collect();
                if vus.insert(melange(&bits)) {
                    o.push(Extremite { bits, texte: format!("{}{}", e.texte(), i.map_or(String::new(), |i| format!(" ({i})"))) });
                }
            }
        }
        o
    };
    let (sources, dests) = (cote(false), cote(true));
    let mut vus = HashSet::new();
    let services: Vec<(Vec<u64>, String)> = ports(&l.iter().map(|x| &x.v).collect::<Vec<_>>()).into_iter().filter_map(|(p, port)| {
        let bits = forme.bits(&l, |_, x| x.v.tout || (x.v.flou && x.large) || x.v.l.iter().any(|a| a.0 == p && a.1 <= port && port <= a.2));
        let nom = if p == ICMP6 { format!("ICMPv6 type {port}") } else if etendue(p).1 > 0 { format!("{}/{port}", crate::modele::pname(p).unwrap_or("IP")) } else { crate::modele::pname(p).map_or(format!("IP {p}"), str::to_string) };
        vus.insert(melange(&bits)).then_some((bits, nom))
    }).collect();

    // Nombre de cas, et un exemple.
    let mut ecarts: Vec<(Cause, usize, String)> = vec![];
    let (mut travail, mut vus, mut ouverte) = (0, HashSet::new(), None);
    let mots = forme.mots();
    let mut m = vec![0u64; mots];
    'tout: for s in &sources {
        for d in &dests {
            travail += mots + 1;
            if travail > budget {
                break 'tout;
            }
            m.iter_mut().zip(s.bits.iter().zip(&d.bits)).for_each(|(m, (a, b))| *m = a & b);
            if !vus.insert(melange(&m)) {
                continue;
            }
            for (v, nom) in &services {
                travail += mots / 4 + 1;
                let exemple = || format!("{} vers {}, {nom}", s.texte, d.texte);
                let (x, y) = (forme.premiere(&m, v, Part3::Lue), forme.premiere(&m, v, Part3::Ecrite));
                if y.is_none() && ouverte.is_none() {
                    ouverte = Some(exemple());
                }
                let passe = |k: Option<usize>| k.is_some_and(|k| l[k].r.base.pass);
                if passe(x) == passe(y) {
                    continue;
                }
                let elargi = passe(y);
                if if elargi { passe(forme.premiere(&m, v, Part3::Annoncee)) } else { x.is_some_and(|k| dit(l[k].r, |_| true)) } {
                    continue;
                }
                let cle = (x, y, elargi);
                match ecarts.iter_mut().find(|e| e.0 == cle) {
                    Some(e) => e.1 += 1,
                    None => ecarts.push((cle, 1, exemple())),
                }
            }
        }
    }
    if travail > budget {
        o.push(point("manual", "Contrôle IPv6", format!("{RISQUE}contrôle arrêté avant la fin, la conf a trop de règles IPv6 : un accès ouvert a pu échapper. Comparer les règles IPv6 à la main.")));
    }
    // Stormshield : un « any » vaut peut-être aussi pour IPv6. Rien ne doit atteindre la fin des règles sans décision.
    if let Some(ex) = ouverte.filter(|_| !relue.fgt) {
        o.push(point("manual", "Contrôle IPv6", format!("{RISQUE}les deux blocages qui ferment la partie IPv6 manquent ou sont incomplets dans la conf écrite. Aucune règle ne décide pour {ex}.")));
    }
    ecarts.sort_by_key(|e| !e.0 .2);
    const MONTRES: usize = 30;
    for ((x, y, elargi), nb, ex) in ecarts.iter().take(MONTRES) {
        let ecrite = y.map_or("aucune règle écrite ne le prévoit".into(), |k| format!("règle écrite en cause : {}", l[k].r.base.id));
        let lieu = x.map_or_else(|| "Refus implicite (IPv6)".into(), |k| format!("Règle {}", l[k].r.id()));
        o.push(if *elargi {
            point("manual", lieu, format!("{RISQUE}accès IPv6 ouvert par la conf écrite, et bloqué dans la conf lue : {ex} ({nb} cas, {ecrite}). Ne pas importer avant de l'avoir corrigé."))
        } else {
            point("verify", lieu, format!("Accès IPv6 permis dans la conf lue, et fermé dans la conf écrite : {ex} ({nb} cas, {ecrite})."))
        });
    }
    if let Some(reste) = ecarts.get(MONTRES..).filter(|l| !l.is_empty()) {
        let graves = reste.iter().filter(|e| e.0 .2).count();
        o.push(if graves > 0 {
            point("manual", "Contrôle IPv6", format!("{RISQUE}{} autres écarts IPv6, dont {graves} accès ouverts.", reste.len()))
        } else {
            point("verify", "Contrôle IPv6", format!("{} autres accès IPv6 fermés.", reste.len()))
        });
    }
    // Une règle perdue sans un mot : même sans effet sur les flux, elle doit être au rapport.
    let muettes: Vec<String> = six.rules.iter().map(Regle6::id).filter(|n| !annonces.contains_key(n.as_str())).collect();
    if !muettes.is_empty() {
        o.push(point("manual", "Contrôle IPv6", format!("Règles IPv6 absentes du rapport : {}. Vérifier à la main ce qu'elles sont devenues.", premiers(&muettes, 12))));
    }
    o
}

/* ---------- interfaces et routes ---------- */

/// Une route lue dans ce qui est écrit. `sale` : réglages inattendus.
#[derive(Clone, Debug, Default)]
struct Ecrite {
    on: bool,
    reseau: Option<(u128, u8)>,
    gw: Option<u128>,
    /// La passerelle est écrite, mais ne se lit pas.
    gw_floue: bool,
    ifc: String,
    blackhole: bool,
    distance: i64,
    sale: Vec<String>,
}
/// Adresse et longueur. `Err` : adresse reçue du réseau, ou illisible.
type Adresse = Result<(u128, u8), String>;
/// Ce que les fichiers écrits disent d'IPv6, hors des règles.
#[derive(Default)]
struct Lecture {
    /// Nom de la cible, puis adresse.
    adresses: Vec<(String, Adresse)>,
    routes: Vec<Ecrite>,
    interdits: Vec<(String, String)>,
}
/// Un nom tel qu'il peut être écrit : les caractères refusés par la cible deviennent « _ ».
fn sobre(n: &str) -> String {
    let mut o = String::new();
    for c in n.chars() {
        let bon = est_mot(c) || c == '-' || c == '.';
        if bon || !o.ends_with('\u{1}') {
            o.push(if bon { c } else { '\u{1}' });
        }
    }
    o.replace('\u{1}', "_").to_lowercase()
}
fn sections<'a>(t: &'a Arbre, n: &'a Noeud, o: &mut Vec<(&'a str, &'a Noeud)>) {
    for (nom, k) in &n.cfg {
        match nom.as_str() {
            "global" => sections(t, &t.n[*k], o),
            "vdom" => t.n[*k].edits.iter().for_each(|&e| sections(t, &t.n[e], o)),
            _ => o.push((nom, &t.n[*k])),
        }
    }
}
fn lire_fgt(texte: &str, o: &mut Lecture) {
    let t = Arbre::lire(texte);
    let mut l = vec![];
    sections(&t, &t.n[0], &mut l);
    for (nom, sec) in l {
        let entrees = || sec.edits.iter().map(|&e| &t.n[e]);
        match nom {
            "firewall policy" | "firewall policy6" | "firewall consolidated policy" => {
                for e in entrees().filter(|e| nom.ends_with('6') || e.plein("srcaddr6") || e.plein("dstaddr6")) {
                    for k in ["nat", "nat46", "nat64"].iter().filter(|k| e.est(k, "enable")) {
                        o.interdits.push((format!("Politique {}", e.nom), format!("« set {k} enable » sur une politique IPv6 : la traduction d'adresses IPv6 n'est jamais reprise")));
                    }
                }
            }
            "system interface" => {
                for e in entrees() {
                    for six in e.cfg.iter().filter(|c| c.0 == "ipv6").map(|c| &t.n[c.1]) {
                        interface_fgt(&t, &e.nom, six, o);
                    }
                }
            }
            "router static6" => {
                for e in entrees() {
                    let adresse = |k: &str| e.un(k).map(|v| ip6(&v));
                    let connus = ["dst", "gateway", "device", "distance", "blackhole", "status", "comment"];
                    let gw = adresse("gateway");
                    o.routes.push(Ecrite {
                        on: !e.est("status", "disable"),
                        reseau: e.un("dst").map_or(Some((0, 0)), |d| cidr6(&d)),
                        gw: gw.flatten().filter(|&g| g != 0),
                        gw_floue: gw == Some(None),
                        ifc: e.ou("device", ""),
                        blackhole: e.est("blackhole", "enable"),
                        distance: e.ou("distance", "10").parse().unwrap_or(-1),
                        sale: premiers_reglages(e, &connus),
                    });
                }
            }
            "firewall address6" | "firewall addrgrp6" => {}
            // Une section IPv6 que la conversion n'écrit jamais : publication, réserve d'adresses, accès à l'équipement…
            _ if nom.split(' ').any(|m| m.ends_with('6')) => o.interdits.push(("IPv6".into(), format!("section « config {nom} » inattendue"))),
            _ => {}
        }
    }
}
fn premiers_reglages(e: &Noeud, connus: &[&str]) -> Vec<String> {
    let mut l: Vec<String> = e.sets.keys().filter(|k| !connus.contains(&k.as_str())).cloned().chain(e.cfg.iter().map(|c| format!("config {}", c.0))).collect();
    l.sort();
    l
}
fn interface_fgt(t: &Arbre, nom: &str, six: &Noeud, o: &mut Lecture) {
    let lieu = || format!("Interface {nom}");
    let mut lire = |a: &str| {
        if a != "::/0" {
            o.adresses.push((nom.into(), cidr6(a).ok_or_else(|| a.to_string())));
        }
    };
    six.un("ip6-address").iter().for_each(|a| lire(a));
    six.cfg.iter().filter(|c| c.0 == "ip6-extra-addr").flat_map(|c| &t.n[c.1].edits).for_each(|&e| lire(&t.n[e].nom));
    if let Some(m) = six.un("ip6-mode").filter(|m| m != "static") {
        o.adresses.push((nom.into(), Err(m)));
    }
    if six.plein("ip6-allowaccess") {
        o.interdits.push((lieu(), format!("« set ip6-allowaccess {} » ouvre l'administration en IPv6", six.ou("ip6-allowaccess", ""))));
    }
    if six.plein("ip6-send-adv") && !six.est("ip6-send-adv", "disable") {
        o.interdits.push((lieu(), "« set ip6-send-adv » annonce ce routeur aux machines du réseau".into()));
    }
    let mut reste = premiers_reglages(six, &["ip6-address", "ip6-mode", "ip6-allowaccess", "ip6-send-adv"]);
    reste.retain(|k| k != "config ip6-extra-addr");
    if !reste.is_empty() {
        o.interdits.push((lieu(), format!("réglages IPv6 inattendus : {}", reste.join(", "))));
    }
}
fn lire_sns(fichiers: &[Fichier], o: &mut Lecture) {
    let lignes: Vec<(String, HashMap<String, String>)> = fichiers.iter().filter(|f| f.id != "csv").flat_map(|f| f.texte.lines()).map(str::trim).filter(|l| !l.starts_with('#')).map(|l| {
        let mots: Vec<String> = l.split_whitespace().take_while(|m| !m.contains('=')).map(str::to_uppercase).collect();
        (mots.join(" "), cles_valeurs(l))
    }).collect();
    let val = |c: &HashMap<String, String>, k: &str| c.get(k).cloned().unwrap_or_default();
    // Objets cités par les routes. Un nom défini deux fois avec deux valeurs ne se lit plus.
    let mut objets: HashMap<String, Option<(u128, u8)>> = HashMap::new();
    let mut crees: HashMap<String, String> = HashMap::new();
    for (cmd, c) in &lignes {
        if let Some(v) = match cmd.as_str() {
            "CONFIG OBJECT HOST NEW" if c.contains_key("ipv6") => Some(ip6(&val(c, "ipv6")).map(|n| (n, 128))),
            "CONFIG OBJECT NETWORK NEW" if c.contains_key("ipv6") => Some(cidr6(&format!("{}/{}", val(c, "ipv6"), val(c, "prefixlenv6")))),
            _ => None,
        } {
            objets.entry(val(c, "name").to_lowercase()).and_modify(|x| if *x != v { *x = None }).or_insert(v);
        }
        if cmd == "CONFIG NETWORK INTERFACE CREATE" {
            crees.insert(val(c, "ifname").to_lowercase(), val(c, "name"));
        }
    }
    let objet = |n: &str| objets.get(&n.to_lowercase()).copied().flatten();
    for (cmd, c) in &lignes {
        let inconnus = |connus: &[&str]| { let mut l: Vec<String> = c.keys().filter(|k| !connus.contains(&k.as_str())).cloned().collect(); l.sort(); l };
        match cmd.as_str() {
            "CONFIG NETWORK INTERFACE IPV6 ADDRESS ADD" => {
                let (n, a, m) = (val(c, "ifname").to_lowercase(), val(c, "address"), val(c, "mask"));
                let lue = if c.get("eui64").is_some_and(|x| x != "0") { None } else { cidr6(&format!("{a}/{m}")).filter(|_| !m.is_empty()) };
                o.adresses.push((crees.get(&n).cloned().unwrap_or(n), lue.ok_or(a)));
            }
            "CONFIG NETWORK ROUTE IPV6 ADD" => {
                let (g, r) = (val(c, "gateway"), val(c, "remote"));
                let blackhole = g.eq_ignore_ascii_case("blackhole");
                let gw = objet(&g).filter(|x| x.1 == 128).map(|x| x.0);
                o.routes.push(Ecrite { on: true, reseau: if r.eq_ignore_ascii_case("any") { Some((0, 0)) } else { objet(&r) }, gw, gw_floue: gw.is_none() && !g.is_empty() && !blackhole, ifc: val(c, "interface"), blackhole, distance: 0, sale: inconnus(&["remote", "gateway", "interface", "comment"]) });
            }
            "CONFIG NETWORK DEFAULTROUTE SET" if val(c, "type").eq_ignore_ascii_case("ipv6") => {
                let gw = objet(&val(c, "name")).filter(|x| x.1 == 128).map(|x| x.0);
                o.routes.push(Ecrite { on: true, reseau: Some((0, 0)), gw, gw_floue: gw.is_none(), sale: inconnus(&["name", "type"]), ..Default::default() });
            }
            // Sans argument, la commande affiche l'état.
            "CONFIG NETWORK IPV6 STATE" if c.is_empty() => {}
            x if x.starts_with("CONFIG NETWORK IPV6") => o.interdits.push(("IPv6".into(), "une commande active ou règle IPv6 sur le Stormshield, ce qui peut être irréversible : ce choix revient à l'administrateur".into())),
            x if x.starts_with("CONFIG NETWORK ") && x.contains("IPV6") => o.interdits.push(("IPv6".into(), format!("commande « {x} » inattendue"))),
            _ if c.get("ipv6state").is_some_and(|v| v != "0") => o.interdits.push(("IPv6".into(), "un réglage « IPv6State » active IPv6 sur le Stormshield".into())),
            _ => {}
        }
    }
}
/// Port Stormshield sous son nom système : celui de la conf de la cible, sinon celui d'usine.
fn port_systeme(ir: &Ir, n: &str) -> Option<String> {
    let n = n.to_lowercase();
    ir.ports_cible.get(&n).map(|s| s.to_lowercase()).or_else(|| match n.as_str() {
        "out" => Some("ethernet0".into()),
        "in" => Some("ethernet1".into()),
        x => x.strip_prefix("dmz")?.parse::<u32>().ok().filter(|&k| k > 0).map(|k| format!("ethernet{}", k + 1)),
    })
}
/// Interfaces nommées à la fin d'un point, après « : ».
fn cite(msg: &str, n: &str) -> bool {
    msg.split_once(" : ").is_some_and(|(_, l)| l.split(". ").next().unwrap_or_default().trim_end_matches('.').split(", ").any(|x| x == n))
}
/// Adresses et routes écrites, comparées à celles de la conf lue. Seules, elles n'autorisent rien, mais une route de trop ou
/// mal dirigée fait sortir un flux par un chemin que la conf lue n'avait pas.
fn reseau(ir: &Ir, fgt: bool, fichiers: &[Fichier]) -> Vec<Point> {
    let Some(six) = ir.six.as_deref() else { return vec![] };
    let mut l = Lecture::default();
    if fgt { fichiers.iter().for_each(|f| lire_fgt(&f.texte, &mut l)) } else { lire_sns(fichiers, &mut l) }
    let mut o: Vec<Point> = l.interdits.iter().map(|(lieu, m)| point("manual", lieu.clone(), format!("{RISQUE}{m}. À retirer de la conf écrite."))).collect();
    // FortiOS avant 6.4 : rien n'est écrit en IPv6, et un seul point le dit.
    let rien = ir.issues.iter().any(|p| p.msg.starts_with("Rien n'est écrit en IPv6"));
    adresses(ir, six, fgt, &l, rien, &mut o);
    routes(ir, six, fgt, &l.routes, rien, &mut o);
    o
}
fn adresses(ir: &Ir, six: &Ir6, fgt: bool, l: &Lecture, rien: bool, o: &mut Vec<Point>) {
    let cible = |n: &str| sobre(&ir.map_if(n));
    let meme = |ecrit: &str, n: &str| sobre(ecrit) == cible(n) || (!fgt && port_systeme(ir, &ir.map_if(n)).is_some_and(|s| s == ecrit.to_lowercase()));
    let dire = |l: &[(u128, u8)]| l.iter().map(|&(a, n)| format!("{}/{n}", texte6(a))).collect::<Vec<_>>().join(", ");
    for (n, i) in six.ifaces.iter() {
        let annonce = |f: &dyn Fn(&str) -> bool| ir.issues.iter().any(|p| f(&p.msg) && p.msg.contains("IPv6") && (p.lieu == format!("Interface {n}") || cite(&p.msg, n)));
        let ecrites: Vec<&(u128, u8)> = l.adresses.iter().filter(|x| meme(&x.0, n)).filter_map(|x| x.1.as_ref().ok()).collect();
        let (locales, perdues): (Vec<_>, Vec<_>) = i.adresses.iter().copied().filter(|a| !ecrites.contains(&a)).partition(|a| partout(a.0));
        let non_repris = |m: &str| m.contains("non repris") || m.contains("non écrit");
        if !perdues.is_empty() && !rien && !annonce(&|m| non_repris(m) && !m.contains("lien local") && !m.contains("reçue du réseau")) {
            o.push(point("manual", format!("Interface {n}"), format!("Adresse IPv6 de la conf lue absente de la conf écrite, sans que le rapport le dise : {}.", dire(&perdues))));
        }
        if !locales.is_empty() && !rien && !annonce(&|m| non_repris(m) && m.contains("lien local")) {
            o.push(point("verify", format!("Interface {n}"), format!("Adresse IPv6 de lien local absente de la conf écrite, sans que le rapport le dise : {}.", dire(&locales))));
        }
        let recue = l.adresses.iter().any(|x| meme(&x.0, n) && x.1.is_err());
        if i.auto.is_some() && !recue && !rien && !annonce(&|m| m.contains("reçue du réseau")) {
            o.push(point("manual", format!("Interface {n}"), "Adresse IPv6 reçue du réseau dans la conf lue, et absente de la conf écrite, sans que le rapport le dise."));
        }
    }
    for (ecrit, a) in &l.adresses {
        let mut source = six.ifaces.iter().filter(|x| meme(ecrit, x.0));
        let (attendue, texte) = match a {
            Ok(a) => (source.any(|x| x.1.adresses.contains(a)), dire(&[*a])),
            Err(t) => (source.any(|x| x.1.auto.is_some()), if t.is_empty() { "sans valeur".into() } else { format!("« {t} »") }),
        };
        if !attendue {
            o.push(point("manual", format!("Interface {ecrit}"), format!("{RISQUE}adresse IPv6 écrite que la conf lue n'a pas sur cette interface : {texte}. À retirer, ou à corriger.")));
        }
    }
}
fn routes(ir: &Ir, six: &Ir6, fgt: bool, ecrites: &[Ecrite], rien: bool, o: &mut Vec<Point>) {
    let lieu = |n: u128, l: u8| format!("Route {}/{l}", texte6(n));
    let sorties = |r: &Route6| -> Vec<String> { par_ou(six, r).into_iter().map(|n| sobre(&ir.map_if(n))).collect() };
    let defaut = |r: &Route6| !fgt && r.len == 0;
    // Différences qui comptent entre une route lue et une route écrite vers le même réseau.
    let ecarts = |r: &Route6, e: &Ecrite| -> Vec<&'static str> {
        let mut d = vec![];
        if r.on != e.on {
            d.push("état");
        }
        if r.blackhole != e.blackhole {
            d.push("« blackhole »");
        } else if !r.blackhole {
            if e.gw_floue || r.gw.filter(|&g| g != 0) != e.gw {
                d.push("passerelle");
            }
            let s = sorties(r);
            // La route par défaut d'un Stormshield ne nomme pas d'interface : c'est la passerelle qui la donne.
            let voisine = || r.ifc.is_empty() || par_ou(six, &Route6 { ifc: String::new(), ..r.clone() }).contains(&r.ifc.as_str());
            if if defaut(r) && e.ifc.is_empty() { !voisine() } else if e.ifc.is_empty() { !s.is_empty() } else { !s.contains(&sobre(&e.ifc)) } {
                d.push("interface");
            }
        }
        // Stormshield n'a pas de distance. Hors des valeurs permises, celle d'usine est écrite.
        if fgt && e.distance != if (1..=255).contains(&r.distance) { r.distance } else { 10 } {
            d.push("distance");
        }
        if !e.sale.is_empty() {
            d.push("réglages inattendus");
        }
        d
    };
    let meme = |r: &Route6, e: &Ecrite| e.reseau.is_some_and(|(n, l)| l == r.len && reseau6(n, l) == reseau6(r.net, r.len));
    // La meilleure route d'abord : sans distance, c'est elle qui doit rester.
    let mut lues: Vec<&Route6> = six.routes.iter().collect();
    lues.sort_by_key(|r| (!r.on, r.distance));
    let mut libres: Vec<bool> = vec![true; ecrites.len()];
    let mut pris: Vec<Option<usize>> = vec![None; lues.len()];
    for exact in [true, false] {
        for (k, r) in lues.iter().enumerate() {
            if pris[k].is_none() {
                pris[k] = (0..ecrites.len()).find(|&j| libres[j] && meme(r, &ecrites[j]) && (!exact || ecarts(r, &ecrites[j]).is_empty()));
                if let Some(j) = pris[k] {
                    libres[j] = false;
                }
            }
        }
    }
    let mut dites: HashMap<String, usize> = HashMap::new();
    for (k, r) in lues.iter().enumerate() {
        let ici = lieu(r.net, r.len);
        let annonces = |mots: &[&str]| ir.issues.iter().filter(|p| p.sev != "info" && p.lieu == ici && mots.iter().any(|m| p.msg.contains(m))).count();
        let Some(j) = pris[k] else {
            let doublee = !fgt && r.on && lues[k + 1..].iter().zip(&pris[k + 1..]).any(|(x, p)| p.is_some() && x.on && x.distance > r.distance && (x.len, reseau6(x.net, x.len)) == (r.len, reseau6(r.net, r.len)));
            let n = dites.entry(ici.clone()).or_default();
            *n += 1;
            if doublee {
                o.push(point("manual", ici, format!("{RISQUE}la route IPv6 écrite vers ce réseau est une route de secours. La route préférée de la conf lue manque.")));
            } else if !rien && *n > annonces(&["non écrite", "non reprise", "à configurer à la main", "À configurer à la main"]) {
                let detour = r.on && ecrites.iter().any(|e| e.on && !e.blackhole && e.reseau.is_some_and(|(n, l)| l < r.len && reseau6(n, l) == reseau6(r.net, l)));
                o.push(if detour {
                    point("manual", ici, format!("{RISQUE}route IPv6 de la conf lue absente de la conf écrite, sans que le rapport le dise. Ce trafic suivrait une route plus large, par un autre chemin."))
                } else {
                    point("manual", ici, "Route IPv6 de la conf lue absente de la conf écrite, sans que le rapport le dise.")
                });
            }
            continue;
        };
        let e = &ecrites[j];
        let mut d = ecarts(r, e);
        if e.blackhole && annonces(&["blackhole"]) > 0 {
            d.retain(|x| *x != "« blackhole »");
        }
        if e.ifc.is_empty() && annonces(&["nterface de sortie"]) > 0 {
            d.retain(|x| *x != "interface");
        }
        if !d.is_empty() {
            let risque = if e.on && !e.blackhole { RISQUE } else { "" };
            o.push(point("manual", ici, format!("{risque}route IPv6 écrite autrement que dans la conf lue : {}. À corriger.", d.join(", "))));
        }
    }
    for e in ecrites.iter().zip(&libres).filter(|x| *x.1).map(|x| x.0) {
        let (ici, quoi) = e.reseau.map_or(("Routes IPv6".into(), "route IPv6 écrite vers un réseau illisible"), |(n, l)| (lieu(n, l), "route IPv6 écrite que la conf lue n'a pas"));
        o.push(point("manual", ici, format!("{RISQUE}{quoi}. À retirer, ou à corriger.")));
    }
}

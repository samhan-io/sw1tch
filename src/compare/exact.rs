//! Recherche exacte des accès ouverts entre deux listes de règles.
//!
//! Un flux s'ouvre si la première liste le refuse et si la seconde l'autorise. L'une des deux règles qui décident
//! a alors changé : règle ajoutée, retirée, modifiée, déplacée, allumée ou éteinte. Chaque règle changée est donc
//! croisée avec toutes celles qui décident l'inverse dans l'autre conf, moins ce que les règles placées avant décident déjà.
//! Une règle est un pavé à quatre côtés : source, destination, service, utilisateur. Un côté est une liste d'intervalles.
//! L'interface est comprise dans l'adresse : chaque couple d'interfaces possible a son propre espace d'adresses.

use super::aligne::{aligner, numeros};
use super::flux::{Bout, Juge};
use crate::modele::*;
use crate::outils::*;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

type Cotes = Rc<Vec<Iv>>;
type Pave = [Cotes; 4];

/// Ce qu'une règle vise peut-être, en plus ou à la place de ce que jugent les flux d'essai.
pub struct Flou {
    pub regle: usize,
    pub pass: bool,
    pub s: Cote,
    pub d: Cote,
    pub v: Services,
    pub criteres: Rc<Vec<Condition>>,
    /// À tenir pour changée, sans chercher sa pareille dans l'autre conf.
    pub force: bool,
}
/// Ce que les flux d'essai ne savent pas juger dans une conf.
#[derive(Default)]
pub struct Doutes {
    /// Conditions de chaque règle active, par rang.
    pub criteres: HashMap<usize, Rc<Vec<Condition>>>,
    pub flous: Vec<Flou>,
    /// La conf écrite a vraiment « any » à la place d'un objet illisible : une règle plus étroite n'ouvre rien.
    pub elargie: bool,
}

/// Point trouvé : flux, et interfaces d'entrée puis de sortie dans chaque conf.
pub struct Temoin {
    pub s: Bout,
    pub d: Bout,
    pub p: i64,
    pub port: i64,
    pub qui: Option<String>,
    pub entree: Couple,
    pub sortie: Couple,
}
type Couple = (Option<String>, Option<String>);

struct Bloc {
    regle: usize,
    pass: bool,
    p: Pave,
    criteres: Rc<Vec<Condition>>,
    /// Source, destination et service sans limite.
    plein: [bool; 3],
    /// Tient la place d'un nom dont l'adresse n'est pas connue.
    nom: bool,
    force: bool,
}

/* ---------- listes d'intervalles ---------- */

fn petit(a: &[Iv], b: &[Iv]) -> bool {
    a.len() * 8 < b.len()
}
/// Morceaux communs, dans l'ordre, tant que `f` rend vrai.
fn croiser(a: &[Iv], b: &[Iv], mut f: impl FnMut(Iv) -> bool) {
    let (a, b) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    if petit(a, b) {
        for x in a {
            for y in &b[b.partition_point(|y| y.1 < x.0)..] {
                if y.0 > x.1 {
                    break;
                }
                if !f((x.0.max(y.0), x.1.min(y.1))) {
                    return;
                }
            }
        }
        return;
    }
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        let v = (a[i].0.max(b[j].0), a[i].1.min(b[j].1));
        if v.0 <= v.1 && !f(v) {
            return;
        }
        if a[i].1 < b[j].1 { i += 1 } else { j += 1 }
    }
}
fn commun(a: &Cotes, b: &Cotes) -> Cotes {
    if Rc::ptr_eq(a, b) {
        return a.clone();
    }
    let mut o = vec![];
    croiser(a, b, |v| { o.push(v); true });
    if o == **a { a.clone() } else { Rc::new(o) }
}
fn moins(a: &[Iv], b: &[Iv]) -> Vec<Iv> {
    let (mut o, mut j) = (Vec::with_capacity(a.len()), 0);
    for x in a {
        let mut d = x.0;
        if petit(a, b) { j = b.partition_point(|y| y.1 < d) } else { while j < b.len() && b[j].1 < d { j += 1 } }
        let mut k = j;
        while k < b.len() && b[k].0 <= x.1 && d <= x.1 {
            if b[k].0 > d {
                o.push((d, b[k].0 - 1));
            }
            d = b[k].1 + 1;
            k += 1;
        }
        if d <= x.1 {
            o.push((d, x.1));
        }
    }
    o
}
#[derive(PartialEq)]
enum Place {
    Disjoint,
    Partiel,
    Couvert,
}
/// Place de `x` par rapport à `e`.
fn place(x: &Cotes, e: &Cotes) -> Place {
    if Rc::ptr_eq(x, e) {
        return Place::Couvert;
    }
    let (Some(x0), Some(x1), Some(e0), Some(e1)) = (x.first(), x.last(), e.first(), e.last()) else { return Place::Disjoint };
    if x1.1 < e0.0 || e1.1 < x0.0 {
        return Place::Disjoint;
    }
    // Chaque morceau de `x` doit tenir dans un morceau de `e`.
    if e.len() * 64 >= x.len() {
        let mut couvert = true;
        for v in x.iter() {
            let k = e.partition_point(|y| y.1 < v.0);
            if !e.get(k).is_some_and(|y| y.0 <= v.0 && y.1 >= v.1) {
                couvert = false;
                break;
            }
        }
        if couvert {
            return Place::Couvert;
        }
    }
    let mut touche = false;
    croiser(x, e, |_| { touche = true; false });
    if touche { Place::Partiel } else { Place::Disjoint }
}
fn separes(a: &Pave, b: &Pave) -> bool {
    (0..4).any(|k| place(&a[k], &b[k]) == Place::Disjoint)
}

/* ---------- espaces d'adresses ---------- */

/// Écart entre deux couples d'interfaces. Les noms suivent les adresses.
const PAS: i64 = 1 << 34;

struct Espace {
    couples: Vec<Couple>,
    /// Adresses et noms possibles derrière chaque couple.
    libres: Vec<Vec<Iv>>,
}
fn admet(l: &[String], i: Option<&str>) -> bool {
    i.is_none_or(|i| l.is_empty() || l.iter().any(|x| x == i || x == "any"))
}
/// Réseaux dont l'interface est écrite dans la conf.
fn portees(ir: &Ir) -> Vec<(Iv, Option<String>)> {
    let iv = |a: i64, l: i64| (net_start(a, l), net_start(a, l) + taille(l) - 1);
    let mut o: Vec<(Iv, Option<String>)> = ir.ifaces.values().filter_map(|i| i.ip.map(|(a, l)| (iv(a, l), Some(i.name.clone())))).collect();
    o.extend(ir.routes_lues().filter(|r| r.on && !r.blackhole && r.len > 0).map(|r| (iv(r.net, r.len), ir.route_if(r))));
    o.extend(ir.routes_ssl().into_iter().map(|(a, l, n)| (iv(a, l), Some(n))));
    for t in &ir.tunnels {
        o.extend(t.prefixes().into_iter().filter(|x| x.1 > 0).map(|(a, l)| (iv(a, l), Some(t.nom.clone()))));
    }
    o
}
impl Espace {
    fn new(a: &Juge, b: &Juge, noms: [&HashMap<String, String>; 2], source: bool, n: i64) -> Espace {
        let autre = |m: &HashMap<String, String>, x: &String| m.get(x).unwrap_or(x).clone();
        let vrai = |x: &&String| *x != "any" && *x != "@ipsec";
        let mut tous: Vec<Couple> = a.noms.iter().filter(vrai).map(|x| (Some(x.clone()), Some(autre(noms[0], x)))).collect();
        tous.extend(b.noms.iter().filter(vrai).map(|y| (Some(autre(noms[1], y)), Some(y.clone()))));
        if tous.is_empty() {
            tous.push((None, None));
        }
        let mut vus = HashSet::new();
        tous.retain(|c| vus.insert(c.clone()));
        let (pa, pb) = (portees(a.ir), portees(b.ir));
        // Une interface citée sans adresse connue peut mener à n'importe quel réseau.
        let muettes = |ir: &Ir| ir.sans_adresse().into_iter().filter(|n| ir.tunnel(n).is_none() && *n != "@ipsec").collect::<Vec<_>>();
        let (ma, mb) = (muettes(a.ir), muettes(b.ir));
        let mut bornes: Vec<i64> = pa.iter().chain(&pb).flat_map(|x| [x.0 .0, x.0 .1 + 1]).filter(|n| (0..=MAX).contains(n)).chain([0]).collect();
        bornes.sort_unstable();
        bornes.dedup();
        let (mut rang, mut couples, mut libres): (HashMap<Couple, usize>, Vec<Couple>, Vec<Vec<Iv>>) = Default::default();
        let mut poser = |c: Couple, v: Iv| {
            let k = *rang.entry(c.clone()).or_insert_with(|| {
                couples.push(c);
                libres.push(vec![]);
                libres.len() - 1
            });
            libres[k].push(v);
        };
        for (k, &d) in bornes.iter().enumerate() {
            let v = (d, bornes.get(k + 1).map_or(MAX, |x| x - 1));
            let ((ia, sa), (ib, sb)) = (a.chemin(d), b.chemin(d));
            let suivi = ia.is_some() && ib.is_some();
            if suivi {
                poser((ia, ib), v);
            }
            if !suivi || (!sa && !sb) {
                tous.iter().for_each(|c| poser(c.clone(), v));
                continue;
            }
            let ici = |l: &[(Iv, Option<String>)], m: &[String]| uniq(l.iter().filter(|x| x.0 .0 <= d && d <= x.0 .1).filter_map(|x| x.1.clone()).chain(m.iter().cloned()));
            ici(&pa, &ma).iter().for_each(|x| poser((Some(x.clone()), Some(autre(noms[0], x))), v));
            ici(&pb, &mb).iter().for_each(|y| poser((Some(autre(noms[1], y)), Some(y.clone())), v));
        }
        if n > 0 {
            tous.iter().for_each(|c| poser(c.clone(), (MAX + 1, MAX + n)));
        }
        // Deux couples que les règles ne distinguent pas n'en font qu'un.
        let listes = |j: &Juge| -> Vec<Vec<String>> {
            let l: HashSet<Vec<String>> = j.regles.l.iter().chain(&j.nats.l).map(|l| if source { l.sif.clone() } else { l.r.dif.clone() }).collect();
            l.into_iter().collect()
        };
        let (la, lb) = (listes(a), listes(b));
        let signe = |c: &Couple| {
            let un = |j: &Juge, l: &[Vec<String>], i: Option<&str>| (l.iter().map(|l| admet(l, i)).collect::<Vec<_>>(), i.is_some_and(|i| j.ir.est_wan(i)), i.filter(|i| j.tunnels.contains_key(*i) || j.eteintes.contains(*i)).map(str::to_string));
            (un(a, &la, c.0.as_deref()), un(b, &lb, c.1.as_deref()))
        };
        let mut o = Espace { couples: vec![], libres: vec![] };
        let mut pareils = HashMap::new();
        for (c, l) in couples.into_iter().zip(libres) {
            let k = *pareils.entry(signe(&c)).or_insert_with(|| {
                o.couples.push(c);
                o.libres.push(vec![]);
                o.libres.len() - 1
            });
            o.libres[k].extend(l);
        }
        o.libres.iter_mut().for_each(|l| *l = merge(l));
        o
    }
    /// Ce que visent une liste d'adresses et une liste d'interfaces. `b` : dans la seconde conf.
    fn cote(&self, j: &Juge, c: &Cote, l: &[String], b: bool, noms: &[String]) -> Vec<Iv> {
        let fin = MAX + noms.len() as i64;
        let mut s = if c.all { vec![(0, fin)] } else { c.iv.clone() };
        if !c.all {
            s.extend(noms.iter().enumerate().filter(|(_, t)| c.op.contains(t) || (c.ext && t.starts_with("fqdn:"))).map(|(k, _)| (MAX + 1 + k as i64, MAX + 1 + k as i64)));
            s = merge(&s);
        }
        let net = (!c.all && c.op.iter().any(|t| t == "internet")).then(|| merge(&[s.clone(), vec![(0, MAX)]].concat()));
        let mut o = vec![];
        for (k, (x, libre)) in self.couples.iter().zip(&self.libres).enumerate() {
            let i = if b { &x.1 } else { &x.0 }.as_deref();
            if admet(l, i) {
                let s = net.as_ref().filter(|_| i.is_some_and(|i| j.ir.est_wan(i))).unwrap_or(&s);
                let base = k as i64 * PAS;
                croiser(libre, s, |v| { o.push((v.0 + base, v.1 + base)); true });
            }
        }
        o
    }
}

/* ---------- services et utilisateurs ---------- */

fn ports_de(p: i64) -> Iv {
    match p {
        6 | 17 | 132 => (1, 65535),
        1 => (0, 255),
        _ => (0, 0),
    }
}

/// Listes déjà vues : deux contenus égaux partagent la même mémoire.
#[derive(Default)]
struct Memoire(HashMap<Rc<Vec<Iv>>, ()>);
impl Memoire {
    fn garder(&mut self, l: Vec<Iv>) -> Cotes {
        if let Some((x, _)) = self.0.get_key_value(&l) {
            return x.clone();
        }
        let x = Rc::new(l);
        self.0.insert(x.clone(), ());
        x
    }
}

struct Monde<'j, 'a> {
    juges: [&'j Juge<'a>; 2],
    espaces: [Espace; 2],
    noms: Vec<String>,
    protos: Vec<i64>,
    gens: Vec<String>,
    memoire: Memoire,
}
impl Monde<'_, '_> {
    fn service(&mut self, v: &Services) -> Cotes {
        let l = match sl(v) {
            None => self.protos.iter().map(|&p| { let u = ports_de(p); (p << 16 | u.0, p << 16 | u.1) }).collect(),
            Some(l) => merge(&l.iter().filter(|x| (0..=255).contains(&x.p)).filter_map(|x| {
                let u = ports_de(x.p);
                let (a, b) = (x.a.max(u.0), x.b.min(u.1));
                (a <= b).then_some((x.p << 16 | a, x.p << 16 | b))
            }).collect::<Vec<_>>()),
        };
        self.memoire.garder(l)
    }
    fn gens(&mut self, q: &Option<Vec<String>>) -> Cotes {
        let l = match q {
            None => vec![(0, self.gens.len() as i64)],
            Some(l) => merge(&l.iter().filter_map(|x| self.gens.iter().position(|g| g == x)).map(|k| (k as i64 + 1, k as i64 + 1)).collect::<Vec<_>>()),
        };
        self.memoire.garder(l)
    }
    fn cote(&mut self, n: usize, c: &Cote, l: &[String], sortie: bool) -> Cotes {
        let v = self.espaces[usize::from(sortie)].cote(self.juges[n], c, l, n == 1, &self.noms);
        self.memoire.garder(v)
    }
    /// Règles d'une conf, dans l'ordre.
    fn blocs(&mut self, n: usize, doutes: &Doutes) -> Vec<Bloc> {
        let j = self.juges[n];
        let mut par_regle: HashMap<usize, Vec<&Flou>> = HashMap::new();
        doutes.flous.iter().for_each(|f| par_regle.entry(f.regle).or_default().push(f));
        let (mut o, rien) = (vec![], Rc::new(vec![]));
        for (i, l) in j.regles.l.iter().enumerate() {
            let q = self.gens(&l.qui);
            for f in par_regle.get(&i).into_iter().flatten() {
                let p = [self.cote(n, &f.s, &l.sif, false), self.cote(n, &f.d, &l.r.dif, true), self.service(&f.v), q.clone()];
                o.push(Bloc { regle: i, pass: f.pass, p, criteres: f.criteres.clone(), plein: [f.s.all, f.d.all, f.v.is_none()], nom: false, force: f.force });
            }
            if !l.actif {
                continue;
            }
            let criteres = doutes.criteres.get(&i).unwrap_or(&rien).clone();
            let p = [self.cote(n, &l.s, &l.sif, false), self.cote(n, &l.d, &l.r.dif, true), self.service(&l.v), q];
            let plein = [l.s.all, l.d.all, l.v.is_none()];
            let noms = |c: &Cote| c.op.iter().filter(|t| t.starts_with("fqdn:") || t.starts_with('!')).cloned().collect::<Vec<_>>();
            let (ns, nd) = (if l.s.all { vec![] } else { noms(&l.s) }, if l.d.all { vec![] } else { noms(&l.d) });
            if !ns.is_empty() || !nd.is_empty() {
                // L'adresse d'un nom peut être n'importe laquelle.
                let tout = Cote { iv: vec![(0, MAX)], ..Default::default() };
                let (mut p, mut c) = (p.clone(), criteres.to_vec());
                for (k, mut l2) in [ns, nd].into_iter().enumerate().filter(|x| !x.1.is_empty()) {
                    l2.sort();
                    p[k] = self.cote(n, &tout, if k == 0 { &l.sif } else { &l.r.dif }, k == 1);
                    c.push(Condition { cle: format!("nom {k}"), dit: format!("nom DNS {}", premiers(&l2, 3).replace("fqdn:", "")), vals: l2, ou: true, cote: None });
                }
                o.push(Bloc { regle: i, pass: l.r.pass, p, criteres: Rc::new(c), plein, nom: true, force: false });
            }
            let Some(v) = &l.devant else {
                o.push(Bloc { regle: i, pass: l.r.pass, p, criteres, plein, nom: false, force: false });
                continue;
            };
            // Blocage devant des VIP : hors des adresses publiées, puis le trafic redirigé qu'il vise.
            let base = if l.d.all { Cote { op: self.noms.clone(), all: false, ..v.base.clone() } } else { v.base.clone() };
            let mut pose = |p: Pave, criteres| o.push(Bloc { regle: i, pass: l.r.pass, p, criteres, plein, nom: false, force: false });
            pose([p[0].clone(), self.cote(n, &base, &l.r.dif, true), p[2].clone(), p[3].clone()], criteres.clone());
            let (reste, parts) = v.reunies.as_ref().map_or((&v.reste[..], &v.parts[..]), |x| (&[], x));
            for (iv, s) in reste {
                pose([p[0].clone(), self.cote(n, &Cote { iv: iv.clone(), ..Default::default() }, &l.r.dif, true), self.service(s), p[3].clone()], criteres.clone());
            }
            for x in parts {
                let mut c = criteres.to_vec();
                if !x.sur {
                    c.push(Condition { cle: "match-vip".into(), vals: vec!["?".into()], ou: false, dit: "blocage devant une redirection, match-vip".into(), cote: None });
                }
                pose([p[0].clone(), self.cote(n, &Cote { iv: x.iv.clone(), ..Default::default() }, &[], true), self.service(&x.v), p[3].clone()], Rc::new(c));
            }
        }
        o.retain(|b| b.p.iter().all(|c| !c.is_empty()));
        o
    }
    /// Ce qu'un tunnel arrête : les couples d'adresses hors de ses réseaux.
    fn arrets(&mut self, n: usize) -> Vec<Pave> {
        let j = self.juges[n];
        let (v, q) = (self.service(&None), self.gens(&None));
        let adresses = |e: &Espace, c: &[Iv], t: Option<&str>| {
            let mut o = vec![];
            for (k, (x, libre)) in e.couples.iter().zip(&e.libres).enumerate() {
                if t.is_none() || if n == 1 { &x.1 } else { &x.0 }.as_deref() == t {
                    croiser(libre, c, |v| { o.push((v.0 + k as i64 * PAS, v.1 + k as i64 * PAS)); true });
                }
            }
            o
        };
        let mut noms: Vec<&String> = j.tunnels.keys().collect();
        noms.sort();
        let mut o = vec![];
        // Interfaces éteintes, réseaux sans route, routes de rejet.
        let tout = vec![(0, MAX + self.noms.len() as i64)];
        let partout = [adresses(&self.espaces[0], &tout, None), adresses(&self.espaces[1], &tout, None)];
        let mut eteintes: Vec<&String> = j.eteintes.iter().collect();
        eteintes.sort();
        let mut pose = |cote: usize, l: Vec<Iv>| if !l.is_empty() {
            let mut x = partout.clone();
            x[cote] = merge(&l);
            let [s, d] = x;
            o.push([self.memoire.garder(s), self.memoire.garder(d), v.clone(), q.clone()]);
        };
        for i in eteintes {
            [0, 1].into_iter().for_each(|c| pose(c, adresses(&self.espaces[c], &tout, Some(i))));
        }
        for (c, l) in [(0, &j.morts), (1, &j.morts), (1, &j.trous)] {
            l.iter().for_each(|x| pose(c, adresses(&self.espaces[c], &[*x], None)));
        }
        for t in noms {
            let portes = &j.tunnels[t].1;
            // Le côté distant est coupé aux bornes de ses réseaux : sur chaque morceau, les réseaux locaux admis sont les mêmes.
            let mut bornes: Vec<i64> = portes.iter().flat_map(|x| &x.1).flat_map(|v| [v.0, v.1 + 1]).chain([0]).filter(|n| *n <= MAX).collect();
            bornes.sort_unstable();
            bornes.dedup();
            let mut par: HashMap<Vec<Iv>, Vec<Iv>> = HashMap::new();
            for (k, &d) in bornes.iter().enumerate() {
                let f = bornes.get(k + 1).map_or(MAX, |x| x - 1);
                let admis: Vec<Iv> = portes.iter().filter(|x| x.1.iter().any(|v| v.0 <= d && d <= v.1)).flat_map(|x| x.0.clone()).collect();
                par.entry(invert(&admis)).or_default().push((d, f));
            }
            let mut par: Vec<_> = par.into_iter().filter(|x| !x.0.is_empty()).collect();
            par.sort();
            for (local, distant) in par {
                let distant = merge(&distant);
                for entree in [true, false] {
                    let (s, d) = if entree { (adresses(&self.espaces[0], &distant, Some(t)), adresses(&self.espaces[1], &local, None)) } else { (adresses(&self.espaces[0], &local, None), adresses(&self.espaces[1], &distant, Some(t))) };
                    if !s.is_empty() && !d.is_empty() {
                        o.push([self.memoire.garder(s), self.memoire.garder(d), v.clone(), q.clone()]);
                    }
                }
            }
        }
        o
    }
    fn temoin(&self, x: &Pave, essai: usize) -> Temoin {
        // Une adresse courante, si le pavé en a une.
        let adresse = |e: &Espace, l: &[Iv]| {
            let mut n = if essai & 1 == 0 { l[0].0 } else { l[l.len() - 1].1 };
            for v in l.iter().filter(|_| essai == 0) {
                let base = v.0 / PAS * PAS;
                let (a, b) = (v.0.max(base + 0x0100_0000), v.1.min(base + 0xdfff_ffff));
                if a <= b {
                    n = if b > a { a + 1 } else { a };
                    break;
                }
            }
            let (k, r) = ((n / PAS) as usize, n % PAS);
            (if r > MAX { Bout::Nom(self.noms[(r - MAX - 1) as usize].clone()) } else { Bout::Ip(r) }, e.couples[k].clone())
        };
        let ((s, entree), (d, sortie)) = (adresse(&self.espaces[0], &x[0]), adresse(&self.espaces[1], &x[1]));
        let v = if essai & 2 == 0 { x[2][0].0 } else { x[2][x[2].len() - 1].1 };
        let q = x[3][0].0;
        Temoin { s, d, p: v >> 16, port: v & 0xffff, qui: (q > 0).then(|| self.gens[q as usize - 1].clone()), entree, sortie }
    }
}

/* ---------- recherche ---------- */

/// Travail au plus : en tout, puis pour une seule recherche.
const TRAVAIL: u64 = 1_500_000_000;
#[cfg(not(test))]
fn travail() -> u64 {
    TRAVAIL
}
#[cfg(test)]
thread_local!(static LIMITE: std::cell::Cell<u64> = const { std::cell::Cell::new(TRAVAIL) });
#[cfg(test)]
fn travail() -> u64 {
    LIMITE.get()
}
const RECHERCHE: u64 = 60_000_000;
/// Exemples au plus pour une même règle changée.
const EXEMPLES: usize = 12;
const PROFONDEUR: usize = 200;

/// Recherche arrêtée avant la fin.
struct Coupe;
struct Calcul {
    reste: u64,
    ici: u64,
}
impl Calcul {
    /// Travail hors d'une recherche.
    fn payer_tout(&mut self, n: usize) -> Result<(), Coupe> {
        self.ici = RECHERCHE;
        self.payer(n)
    }
    fn payer(&mut self, n: usize) -> Result<(), Coupe> {
        let n = n as u64;
        if self.reste < n || self.ici < n {
            self.ici = 0;
            return Err(Coupe);
        }
        self.reste -= n;
        self.ici -= n;
        Ok(())
    }
    /// Un morceau de `x` hors de tous les pavés de `sauf`.
    fn chercher(&mut self, x: Pave, sauf: &[&Pave]) -> Result<Option<Pave>, Coupe> {
        self.ici = RECHERCHE;
        self.morceau(x, sauf.to_vec(), 0)
    }
    fn morceau(&mut self, mut x: Pave, mut l: Vec<&Pave>, prof: usize) -> Result<Option<Pave>, Coupe> {
        if prof > PROFONDEUR {
            return Err(Coupe);
        }
        loop {
            if x.iter().any(|c| c.is_empty()) {
                return Ok(None);
            }
            let mut reste: Vec<(&Pave, u8)> = Vec::with_capacity(l.len());
            let poids = x.iter().map(|c| c.len().min(64)).sum::<usize>();
            'pave: for e in l {
                self.payer(4 + poids)?;
                let mut m = 0;
                for k in [2, 1, 0, 3] {
                    match place(&x[k], &e[k]) {
                        Place::Disjoint => continue 'pave,
                        Place::Partiel => m |= 1 << k,
                        Place::Couvert => {}
                    }
                }
                if m == 0 {
                    return Ok(None);
                }
                reste.push((e, m));
            }
            if reste.is_empty() {
                return Ok(Some(x));
            }
            // Pavés qui ne débordent que d'un côté : retirés d'un coup, sans couper `x` en plusieurs morceaux.
            let mut ote = false;
            for (k, c) in x.iter_mut().enumerate() {
                let u: Vec<Iv> = reste.iter().filter(|r| r.1 == 1 << k).flat_map(|r| r.0[k].iter().copied()).collect();
                if !u.is_empty() {
                    self.payer(u.len() + c.len())?;
                    *c = Rc::new(moins(c, &merge(&u)));
                    ote = true;
                }
            }
            if ote {
                l = reste.into_iter().filter(|r| r.1.count_ones() > 1).map(|r| r.0).collect();
                continue;
            }
            // Un seul côté suffit souvent à les éviter tous.
            for k in 0..4 {
                let u: Vec<Iv> = reste.iter().flat_map(|r| r.0[k].iter().copied()).collect();
                self.payer(u.len() + x[k].len())?;
                let m = moins(&x[k], &merge(&u));
                if !m.is_empty() {
                    x[k] = Rc::new(m);
                    return Ok(Some(x));
                }
            }
            let choix = (0..reste.len()).min_by_key(|&i| reste[i].1.count_ones()).unwrap();
            let (e, m) = reste.swap_remove(choix);
            let autres: Vec<&Pave> = reste.into_iter().map(|r| r.0).collect();
            for k in (0..4).filter(|k| m & (1 << k) != 0) {
                let dehors = moins(&x[k], &e[k]);
                if !dehors.is_empty() {
                    let mut y = x.clone();
                    y[k] = Rc::new(dehors);
                    if let Some(r) = self.morceau(y, autres.clone(), prof + 1)? {
                        return Ok(Some(r));
                    }
                }
                x[k] = commun(&x[k], &e[k]);
            }
            return Ok(None);
        }
    }
}

/// Ce que la recherche a trouvé dans un sens.
#[derive(Default)]
pub struct Trouve {
    pub surs: Vec<Temoin>,
    /// Accès que seul un critère non jugé décide : exemple, règle d'avant et règle d'après en cause, critères d'avant et d'après.
    pub peut_etre: Vec<PeutEtre>,
    /// Recherches arrêtées avant la fin, et règles dont tous les exemples ne sont pas donnés.
    pub coupes: usize,
    pub abreges: usize,
}
/// Critères d'une règle en cause : conf, rang, textes.
pub type Cite = (usize, usize, Vec<String>);
pub struct PeutEtre {
    pub t: Temoin,
    /// Règle changée : conf (0 ou 1) et rang.
    pub change: (usize, usize),
    pub criteres: Vec<Cite>,
}

struct Conf<'c> {
    l: &'c [Bloc],
    change: &'c [bool],
    arrets: &'c [Pave],
    elargie: bool,
}
impl Conf<'_> {
    /// Règles qui touchent `x` et décident `pass`, parmi les `n` premières.
    fn touchees(&self, n: usize, x: &Pave, pass: bool) -> Vec<usize> {
        (0..n).filter(|&i| self.l[i].pass == pass && !self.l[i].force && !separes(&self.l[i].p, x)).collect()
    }
}
/// Les règles placées avant valent-elles pour ce flux ? Leurs critères doivent être remplis par l'une des deux règles croisées.
fn vaut(i: &Bloc, j: &Bloc, k: Option<&Bloc>, elargie: bool) -> bool {
    i.criteres.iter().all(|c| [Some(j), k].into_iter().flatten().any(|r| r.criteres.iter().any(|d| c.vaut_pour(d))) || (elargie && c.cote.is_some_and(|s| !j.plein[s])))
}
fn croises(x: &Pave, y: &Pave) -> Pave {
    std::array::from_fn(|k| commun(&x[k], &y[k]))
}
fn avant<'x>(l: &[usize], n: usize, b: &'x [Bloc]) -> Vec<&'x Bloc> {
    l.iter().take_while(|i| **i < n).map(|&i| &b[i]).collect()
}

/// Recherche complète : accès ouverts, puis accès fermés. `juger` rejoue un flux et dit s'il a le sort cherché.
pub fn tout(a: &Juge, b: &Juge, noms: [&HashMap<String, String>; 2], doutes: [&Doutes; 2], mut juger: impl FnMut(bool, &Temoin) -> bool) -> [Trouve; 2] {
    let lignes = || [a, b].into_iter().flat_map(|j| j.regles.l.iter().chain(&j.nats.l));
    let dns = uniq(lignes().flat_map(|l| l.s.op.iter().chain(&l.d.op)).filter(|t| *t != "internet").cloned());
    let gens = uniq(lignes().filter_map(|l| l.qui.as_ref()).flatten().cloned());
    let services = lignes().map(|l| &l.v).chain(doutes.iter().flat_map(|d| &d.flous).map(|f| &f.v));
    let mut protos: Vec<i64> = services.filter_map(sl).flatten().map(|x| x.p).chain([1, 6, 17, 47]).filter(|p| (0..=255).contains(p)).collect();
    protos.sort_unstable();
    protos.dedup();
    let espaces = [true, false].map(|s| Espace::new(a, b, noms, s, dns.len() as i64));
    let mut m = Monde { juges: [a, b], espaces, noms: dns, protos, gens, memoire: Memoire::default() };
    let (la, lb) = (m.blocs(0, doutes[0]), m.blocs(1, doutes[1]));
    let (ha, hb) = (m.arrets(0), m.arrets(1));
    // Règles de même effet, dans le même ordre : elles ne peuvent rien ouvrir à elles seules.
    let cle = |x: &Bloc| (x.p.clone(), x.pass, x.criteres.iter().map(|c| (c.cle.clone(), c.vals.clone())).collect::<Vec<_>>(), x.nom);
    let (na, nb) = numeros(la.iter().map(cle), lb.iter().map(cle));
    let paires: Vec<(usize, usize)> = aligner(&na, &nb).into_iter().filter(|(i, j)| !la[*i].force && !lb[*j].force).collect();
    let (mut ca, mut cb) = (vec![true; la.len()], vec![true; lb.len()]);
    paires.iter().for_each(|&(i, j)| (ca[i], cb[j]) = (false, false));
    let (xa, xb) = (Conf { l: &la, change: &ca, arrets: &ha, elargie: doutes[0].elargie }, Conf { l: &lb, change: &cb, arrets: &hb, elargie: doutes[1].elargie });
    let redirections = Redirections::new(&mut m, [&la, &lb], &paires);
    [true, false].map(|ouvre| {
        let (x, y) = if ouvre { (&xa, &xb) } else { (&xb, &xa) };
        let mut r = Recherche { m: &m, a: x, b: y, c: Calcul { reste: travail(), ici: RECHERCHE }, juger: |t: &Temoin| juger(ouvre, t), o: Trouve::default(), surs: HashMap::new(), flous: HashMap::new(), coupees: HashSet::new(), abregees: HashSet::new() };
        r.ouvertures();
        redirections.chercher(&mut r, ouvre);
        r.finir(ouvre)
    })
}

/// Ce que `a` refuse et que `b` autorise.
struct Recherche<'x, 'j, 'a, F: FnMut(&Temoin) -> bool> {
    m: &'x Monde<'j, 'a>,
    a: &'x Conf<'x>,
    b: &'x Conf<'x>,
    c: Calcul,
    juger: F,
    o: Trouve,
    /// Par règle changée : conf (0 pour `a`) et rang.
    surs: HashMap<(usize, usize), usize>,
    flous: HashMap<(usize, usize), PeutEtre>,
    coupees: HashSet<(usize, usize)>,
    abregees: HashSet<(usize, usize)>,
}
impl<F: FnMut(&Temoin) -> bool> Recherche<'_, '_, '_, F> {
    fn finir(mut self, ouvre: bool) -> Trouve {
        let mut l: Vec<_> = self.flous.into_iter().filter(|(de, _)| !self.surs.contains_key(de)).collect();
        l.sort_by_key(|x| x.0);
        self.o.peut_etre = l.into_iter().map(|x| x.1).collect();
        if !ouvre {
            self.o.peut_etre.iter_mut().for_each(|p| { p.change.0 = 1 - p.change.0; p.criteres.iter_mut().for_each(|c| c.0 = 1 - c.0) });
        }
        // Une règle dont un accès ouvert est déjà montré n'a plus rien à prouver.
        self.o.coupes += self.coupees.iter().filter(|de| !self.surs.contains_key(de)).count();
        self.o.abreges = self.abregees.len();
        self.o
    }
    fn ouvertures(&mut self) {
        let (a, b) = (self.a, self.b);
        // Blocages changés, contre tout ce que la nouvelle conf autorise.
        for k in (0..a.l.len()).filter(|&k| a.change[k] && !a.l[k].pass) {
            let r = &a.l[k];
            if self.c.payer_tout((a.l.len() + b.l.len()) * 8).is_err() {
                self.coupees.insert((0, k));
                continue;
            }
            let (avant_a, passe, avant_b) = (a.touchees(k, &r.p, true), b.touchees(b.l.len(), &r.p, true), b.touchees(b.l.len(), &r.p, false));
            for j in passe {
                if !self.paire((0, k), Some(k), j, &avant_a, &avant_b) {
                    break;
                }
            }
        }
        // Autorisations changées, contre tout ce que l'ancienne refuse, règle ou non.
        for j in (0..b.l.len()).filter(|&j| b.change[j] && b.l[j].pass) {
            let r = &b.l[j];
            if self.c.payer_tout((a.l.len() + b.l.len()) * 8).is_err() {
                self.coupees.insert((1, j));
                continue;
            }
            let (avant_a, refus, avant_b) = (a.touchees(a.l.len(), &r.p, true), a.touchees(a.l.len(), &r.p, false), b.touchees(j, &r.p, false));
            if !r.nom {
                self.paire((1, j), None, j, &avant_a, &avant_b);
            }
            // Un blocage changé a déjà été croisé avec toutes les règles.
            for k in refus.into_iter().filter(|&k| !a.change[k]) {
                if !self.paire((1, j), Some(k), j, &avant_a, &avant_b) {
                    break;
                }
            }
        }
        // Ce qu'un tunnel arrêtait et n'arrête plus.
        for h in a.arrets.iter().filter(|h| !b.arrets.contains(h)) {
            let refus = b.touchees(b.l.len(), h, false);
            for j in b.touchees(b.l.len(), h, true) {
                let sauf: Vec<&Pave> = avant(&refus, j, b.l).into_iter().filter(|i| vaut(i, &b.l[j], None, b.elargie)).map(|i| &i.p).chain(b.arrets).collect();
                match self.c.chercher(croises(h, &b.l[j].p), &sauf) {
                    Err(Coupe) => self.o.coupes += 1,
                    Ok(Some(r)) => {
                        let t = self.m.temoin(&r, 0);
                        if (self.juger)(&t) {
                            self.o.surs.push(t);
                        }
                    }
                    Ok(None) => {}
                }
            }
        }
    }
    /// `de` : règle changée. `k` : règle qui refuse dans `a` ; `None` : aucune règle n'autorise. `j` : règle qui autorise dans `b`.
    /// Rend faux quand la règle changée a déjà assez d'exemples.
    fn paire(&mut self, de: (usize, usize), k: Option<usize>, j: usize, avant_a: &[usize], avant_b: &[usize]) -> bool {
        if self.surs.get(&de).is_some_and(|n| *n >= EXEMPLES) {
            self.abregees.insert(de);
            return false;
        }
        let (a, b) = (self.a, self.b);
        let (rk, rj) = (k.map(|k| &a.l[k]), &b.l[j]);
        let x = rk.map_or_else(|| rj.p.clone(), |k| croises(&k.p, &rj.p));
        if x.iter().any(|c| c.is_empty()) {
            return true;
        }
        let (la, lb) = (avant(avant_a, k.unwrap_or(usize::MAX), a.l), avant(avant_b, j, b.l));
        // D'abord hors de toute règle au critère douteux, puis en ne gardant que celles dont le critère est rempli.
        // Le même nom DNS des deux côtés vaut les mêmes adresses.
        let strict: Vec<&Pave> = la.iter().map(|i| (i, a.elargie)).chain(lb.iter().map(|i| (i, b.elargie))).filter(|(i, e)| !i.nom || vaut(i, rj, rk, *e)).map(|(i, _)| &i.p).chain(b.arrets).collect();
        let memes = la.iter().chain(&lb).all(|i| !i.nom && i.criteres.is_empty());
        let mut r = self.c.chercher(x.clone(), &strict);
        if matches!(r, Ok(None)) && !memes && !self.surs.contains_key(&de) && !self.flous.contains_key(&de) {
            let large: Vec<&Pave> = la.iter().map(|i| (i, a.elargie)).chain(lb.iter().map(|i| (i, b.elargie))).filter(|(i, e)| vaut(i, rj, rk, *e)).map(|(i, _)| &i.p).chain(b.arrets).collect();
            r = self.c.chercher(x, &large);
        }
        match r {
            Err(Coupe) => drop(self.coupees.insert(de)),
            Ok(None) => {}
            Ok(Some(r)) => {
                let t = self.m.temoin(&r, 0);
                if (self.juger)(&t) {
                    *self.surs.entry(de).or_default() += 1;
                    self.o.surs.push(t);
                } else if let Entry::Vacant(place) = self.flous.entry(de) {
                    // Les flux d'essai ne voient pas cet accès : critère non jugé, ou nom sans adresse connue.
                    let point: Pave = std::array::from_fn(|k| Rc::new(vec![(r[k][0].0, r[k][0].0)]));
                    let cites = |n: usize, l: &[Bloc], sur: Option<usize>| l.iter().enumerate().filter(|(i, x)| Some(*i) == sur || (!x.criteres.is_empty() && !x.nom && !separes(&point, &x.p))).map(|(_, x)| (n, x.regle, x.criteres.iter().map(|c| c.dit.clone()).collect::<Vec<_>>())).collect::<Vec<_>>();
                    let mut criteres = cites(0, a.l, k);
                    criteres.extend(cites(1, b.l, Some(j)));
                    criteres.dedup();
                    let regle = if de.0 == 0 { a.l[de.1].regle } else { b.l[de.1].regle };
                    place.insert(PeutEtre { t, change: (de.0, regle), criteres });
                }
            }
        }
        true
    }
    /// Plusieurs points du même pavé : la traduction d'une plage varie d'une adresse et d'un port à l'autre.
    fn traduit_ailleurs(&mut self, x: Pave, sauf: &[&Pave]) -> bool {
        match self.c.chercher(x, sauf) {
            Err(Coupe) => self.o.coupes += 1,
            Ok(None) => {}
            Ok(Some(r)) => {
                for essai in 0..4 {
                    let t = self.m.temoin(&r, essai);
                    if (self.juger)(&t) {
                        self.o.surs.push(t);
                        return true;
                    }
                }
            }
        }
        false
    }
}

/* ---------- redirections ---------- */

struct Nat {
    p: Pave,
    /// Adresse et port atteints ; `None` : pas de redirection.
    vers: Option<String>,
}
/// Redirections des deux confs : un serveur publié qui change est un accès ouvert, sans que la règle change.
struct Redirections {
    fgt: bool,
    nats: [Vec<Nat>; 2],
    /// FortiGate : redirections de chaque règle.
    par_regle: [HashMap<usize, Vec<usize>>; 2],
    /// Redirections changées, ou règles dont les redirections ont changé.
    change: [Vec<bool>; 2],
}
impl Redirections {
    fn new(m: &mut Monde, regles: [&[Bloc]; 2], paires: &[(usize, usize)]) -> Self {
        let fgt = m.juges[0].ir.fgt;
        let mut par_regle: [HashMap<usize, Vec<usize>>; 2] = Default::default();
        let nats = [0, 1].map(|n| {
            let j = m.juges[n];
            let mut o = vec![];
            for (i, l) in j.nats.l.iter().enumerate().filter(|x| x.1.actif) {
                let p = [m.cote(n, &l.s, &l.sif, false), m.cote(n, &l.d, &l.r.dif, true), m.service(&l.v), m.gens(&l.qui)];
                let (ou, port) = &j.vers[i];
                // Une plage vers une plage de même taille garde le rang de l'adresse.
                let vers = ou.filter(|_| !l.r.keep).map(|v| format!("{v:?} {port:?} {:?} {:?}", if v.1 > v.0 { l.d.iv.clone() } else { vec![] }, port.as_ref().filter(|p| p.iter().any(|x| x.b > x.a)).map(|_| &l.v)));
                if let Some(r) = l.r.regle {
                    par_regle[n].entry(r).or_default().push(o.len());
                }
                o.push(Nat { p, vers });
            }
            o
        });
        let change = if fgt {
            let signe = |n: usize, i: usize| par_regle[n].get(&regles[n][i].regle).map_or(vec![], |l| l.iter().map(|&k| (nats[n][k].p.clone(), nats[n][k].vers.clone())).collect::<Vec<_>>());
            let mut c = [vec![true; regles[0].len()], vec![true; regles[1].len()]];
            paires.iter().filter(|&&(i, j)| signe(0, i) == signe(1, j)).for_each(|&(i, j)| (c[0][i], c[1][j]) = (false, false));
            c
        } else {
            let cle = |x: &Nat| (x.p.clone(), x.vers.clone());
            let (na, nb) = numeros(nats[0].iter().map(cle), nats[1].iter().map(cle));
            let mut c = [vec![true; na.len()], vec![true; nb.len()]];
            aligner(&na, &nb).into_iter().for_each(|(i, j)| (c[0][i], c[1][j]) = (false, false));
            c
        };
        Redirections { fgt, nats, par_regle, change }
    }
    fn chercher<F: FnMut(&Temoin) -> bool>(&self, r: &mut Recherche<F>, ouvre: bool) {
        let (ia, ib) = if ouvre { (0, 1) } else { (1, 0) };
        if self.nats.iter().all(|l| l.iter().all(|n| n.vers.is_none())) {
            return;
        }
        if self.fgt { self.par_politique(r, ia, ib) } else { self.par_liste(r, ia, ib) }
    }
    /// Table de NAT à part : la première ligne qui convient décide.
    fn par_liste<F: FnMut(&Temoin) -> bool>(&self, r: &mut Recherche<F>, ia: usize, ib: usize) {
        let (na, nb, b) = (&self.nats[ia], &self.nats[ib], r.b);
        for (n, x) in nb.iter().enumerate().filter(|x| x.1.vers.is_some()) {
            if r.c.payer_tout((na.len() + nb.len() + b.l.len()) * 8).is_err() {
                r.o.coupes += 1;
                return;
            }
            let neuf = self.change[ib][n];
            let avant_b: Vec<&Pave> = nb[..n].iter().map(|y| &y.p).filter(|p| !separes(p, &x.p)).chain(b.arrets).collect();
            let (passe, refus) = (b.touchees(b.l.len(), &x.p, true), b.touchees(b.l.len(), &x.p, false));
            let cas = (0..na.len()).filter(|&m| (neuf || self.change[ia][m]) && na[m].vers != x.vers && !separes(&na[m].p, &x.p)).map(Some).chain(neuf.then_some(None));
            for m in cas {
                let base = m.map_or_else(|| x.p.clone(), |m| croises(&x.p, &na[m].p));
                let mut sauf = avant_b.clone();
                sauf.extend(na[..m.unwrap_or(na.len())].iter().map(|y| &y.p).filter(|p| !separes(p, &base)));
                if matches!(r.c.chercher(base.clone(), &sauf), Ok(None)) {
                    continue;
                }
                for &j in passe.iter().filter(|&&j| !b.l[j].nom) {
                    let mut sauf = sauf.clone();
                    sauf.extend(avant(&refus, j, b.l).into_iter().filter(|i| vaut(i, &b.l[j], None, b.elargie)).map(|i| &i.p));
                    if r.traduit_ailleurs(croises(&base, &b.l[j].p), &sauf) {
                        break;
                    }
                }
            }
        }
    }
    /// FortiGate : les redirections sont celles de la politique qui laisse passer.
    fn par_politique<F: FnMut(&Temoin) -> bool>(&self, r: &mut Recherche<F>, ia: usize, ib: usize) {
        let (a, b) = (r.a, r.b);
        let de = |n: usize, x: &Bloc| -> &[usize] { self.par_regle[n].get(&x.regle).map_or(&[], |l| l) };
        let changees: Vec<usize> = (0..a.l.len()).filter(|&i| self.change[ia][i]).collect();
        for (j, y) in b.l.iter().enumerate().filter(|y| y.1.pass && !y.1.nom) {
            if !self.change[ib][j] && !changees.iter().any(|&i| a.l[i].pass && !separes(&a.l[i].p, &y.p)) {
                continue;
            }
            for (rang, n) in de(ib, y).iter().enumerate().map(|(k, &n)| (k, &self.nats[ib][n])).filter(|n| n.1.vers.is_some()) {
                let x = croises(&y.p, &n.p);
                if x.iter().any(|c| c.is_empty()) {
                    continue;
                }
                if r.c.payer_tout((a.l.len() + b.l.len()) * 8).is_err() {
                    r.o.coupes += 1;
                    return;
                }
                let avant_b: Vec<&Pave> = b.l[..j].iter().filter(|i| !i.force && vaut(i, y, None, b.elargie) && !separes(&i.p, &x)).map(|i| &i.p).chain(de(ib, y)[..rang].iter().map(|&k| &self.nats[ib][k].p)).chain(b.arrets).collect();
                for i in a.touchees(a.l.len(), &x, true).into_iter().filter(|&i| !a.l[i].nom && (self.change[ib][j] || self.change[ia][i])) {
                    let (z, base) = (&a.l[i], croises(&x, &a.l[i].p));
                    let avant_a: Vec<&Pave> = a.l[..i].iter().filter(|q| !q.force && vaut(q, y, Some(z), a.elargie) && !separes(&q.p, &base)).map(|q| &q.p).collect();
                    let l = de(ia, z);
                    for m in (0..=l.len()).filter(|&m| l.get(m).is_none_or(|&m| self.nats[ia][m].vers != n.vers)) {
                        let mut sauf = [avant_b.clone(), avant_a.clone()].concat();
                        sauf.extend(l[..m].iter().map(|&k| &self.nats[ia][k].p));
                        r.traduit_ailleurs(l.get(m).map_or_else(|| base.clone(), |&m| croises(&base, &self.nats[ia][m].p)), &sauf);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compare::{comparer, Conversion};

    /// Une recherche arrêtée avant la fin se dit, et donne le code 2 : jamais « aucun accès ouvert ».
    #[test]
    fn recherche_arretee_signalee() {
        let conf = |r: &str| {
            let t = format!("#config-version=FGT60F-7.4.4-FW-build2662-240514:opmode=0:vdom=0:user=admin\nconfig firewall address\n edit \"Poste\"\n  set subnet 10.0.0.9 255.255.255.255\n next\nend\nconfig firewall policy\n{r} edit 9\n  set srcintf \"lan\"\n  set dstintf \"wan1\"\n  set srcaddr \"all\"\n  set dstaddr \"all\"\n  set service \"ALL\"\n  set schedule \"always\"\n next\nend\n");
            Conversion::Seule(crate::convertir(&t, true, &Default::default()))
        };
        // Un blocage devant un autre blocage : rien ne s'ouvre quand il part.
        let (a, b) = (conf(" edit 1\n  set srcintf \"lan\"\n  set dstintf \"wan1\"\n  set srcaddr \"Poste\"\n  set dstaddr \"all\"\n  set service \"ALL\"\n  set schedule \"always\"\n next\n"), conf(""));
        assert_eq!(comparer(&a, &b, ["", ""]).unwrap().code(), 0);
        LIMITE.set(1);
        let c = comparer(&a, &b, ["", ""]).unwrap();
        LIMITE.set(TRAVAIL);
        assert!(c.code() == 2 && c.nouveaux.iter().any(|p| p.risque && p.msg.contains("recherche arrêtée avant la fin")), "{:#?}", c.nouveaux);
    }
}

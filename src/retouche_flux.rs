//! Ce qu'une retouche ouvre ou ferme.
//!
//! Des flux d'essai sont rejoués sur la conf lue, puis sur la conf retouchée. Ils donnent des exemples parlants, mais ne
//! prouvent rien. La réponse vient d'un calcul exact : la zone qu'une règle modifiée gagne ou perd est comparée à toutes
//! les autres règles. Ce que ce calcul ne démontre pas sans effet est annoncé comme un risque.

use crate::modele::*;
use crate::outils::*;
use crate::verif::{compiler, Bout, Cible, Flux, Hasard, Ligne};
use std::collections::{HashMap, HashSet};

/// Règle en cause, exemple et nombre de flux.
#[derive(Clone, Debug)]
pub struct Vu {
    pub regle: String,
    pub ex: String,
    pub n: usize,
    /// Un flux d'essai le montre. Sinon, le calcul n'a pas pu l'écarter.
    pub montre: bool,
    /// Les adresses de l'exemple peuvent être celles d'un poste, à sa place.
    pub parlant: bool,
}
#[derive(Clone, Debug, Default)]
pub struct Mesure {
    pub n: usize,
    pub same: usize,
    pub ouverts: Vec<Vu>,
    pub fermes: Vec<Vu>,
    /// Permis des deux côtés, mais avec une autre traduction.
    pub nat: Vec<Vu>,
    /// Règles plus larges, ou blocages plus étroits, sans accès en plus : le calcul exact le démontre.
    pub larges: Vec<String>,
    /// Règles qui n'ouvrent rien par les chemins que le routage permet, mais peut-être par un chemin qu'il exclut, avec un exemple.
    pub exclus: Vec<(String, Option<String>)>,
}

const PORTS: [(i64, i64); 7] = [(6, 80), (6, 443), (6, 22), (17, 53), (1, 8), (17, 40000), (47, 0)];
/// Comparaisons de règles au plus, pour tous les flux tirés d'une modification.
const TRAVAIL: usize = 40_000_000;

fn hors(a: &[Iv], b: &[Iv]) -> Vec<Iv> {
    crate::vpn::inter(&merge(a), &invert(b))
}
fn sans_double<T: PartialEq>(l: Vec<T>, max: usize) -> Vec<T> {
    let mut o: Vec<T> = vec![];
    for x in l {
        if o.len() >= max {
            break;
        }
        if !o.contains(&x) {
            o.push(x);
        }
    }
    o
}
fn bouts(l: Vec<i64>, noms: &[&Cote], max: usize) -> Vec<Bout> {
    let op = noms.iter().flat_map(|c| &c.op).filter(|t| !t.starts_with('!') && *t != "internet").cloned();
    let mut o: Vec<Bout> = uniq(op).into_iter().take(20).map(Bout::Nom).collect();
    o.extend(sans_double(l, max).into_iter().filter(|n| (0..=MAX).contains(n)).map(Bout::Ip));
    o
}
/// Adresses à essayer : toutes, puis seulement celles que la modification ajoute ou retire.
fn adresses(a: &Cote, b: &Cote, reperes: &[i64], avant: &[Iv]) -> (Vec<Bout>, Vec<Bout>) {
    let diff = [hors(&b.iv, &a.iv), hors(&a.iv, &b.iv)].concat();
    let dans = |l: &[Iv], n: &i64| l.iter().any(|v| *n >= v.0 && *n <= v.1);
    let autour = |l: &[Iv]| {
        let mut o: Vec<i64> = l.iter().take(40).flat_map(|v| [v.0, v.1, v.0 + (v.1 - v.0) / 2]).collect();
        o.extend(reperes.iter().filter(|n| dans(l, n)));
        // Bornes des règles placées avant : là où l'une d'elles cesse de décider.
        o.extend(avant.iter().flat_map(|v| [v.0 - 1, v.0, v.1, v.1 + 1]).filter(|n| dans(l, n)).take(60));
        o
    };
    let mut tout = autour(&diff);
    tout.extend(autour(&merge(&[a.iv.clone(), b.iv.clone()].concat())));
    tout.extend(a.iv.iter().chain(&b.iv).take(40).flat_map(|v| [v.0 - 1, v.1 + 1]));
    let changes = Cote { op: a.op.iter().filter(|t| !b.op.contains(t)).chain(b.op.iter().filter(|t| !a.op.contains(t))).cloned().collect(), ..Default::default() };
    (bouts(tout, &[a, b], 90), bouts(autour(&diff), &[&changes], 90))
}
type Ports = Vec<(i64, i64)>;
/// Sources, destinations et services à croiser.
type Cas<'a> = (&'a [Bout], &'a [Bout], &'a [(i64, i64)]);
fn ports(a: &Services, b: &Services, avant: &[Atom]) -> (Ports, Ports) {
    let bornes = |l: &[Atom]| l.iter().take(60).flat_map(|x| [(x.p, x.a), (x.p, x.b), (x.p, x.a + (x.b - x.a) / 2)]).collect::<Vec<_>>();
    let vise = |l: &Services, k: &(i64, i64)| l.as_ref().is_none_or(|l| l.iter().any(|x| x.p == k.0 && k.1 >= x.a && k.1 <= x.b));
    let mut o: Vec<(i64, i64)> = [a, b].iter().filter_map(|x| x.as_ref()).flat_map(|l| bornes(l)).collect();
    o.extend([a, b].iter().filter_map(|x| x.as_ref()).flat_map(|l| l.iter().take(30)).filter(|x| matches!(x.p, 6 | 17)).flat_map(|x| [(x.p, x.a - 1), (x.p, x.b + 1)]));
    o.extend(PORTS);
    o.extend(avant.iter().take(40).filter(|x| matches!(x.p, 6 | 17)).flat_map(|x| [(x.p, x.a), (x.p, x.b + 1)]));
    o.retain(|k| (0..=65535).contains(&k.1));
    let diff = o.iter().copied().filter(|k| vise(a, k) != vise(b, k)).collect();
    (sans_double(o, 120), sans_double(diff, 120))
}

struct Juge<'a> {
    a: Cible<'a>,
    b: Cible<'a>,
    /// Les mêmes, avec « any » à la place de ce qui ne se traduit pas.
    complets: Option<(Cible<'a>, Cible<'a>)>,
    touchees: HashSet<usize>,
    flous: &'a HashSet<usize>,
    ouverts: Carte<Vu>,
    fermes: Carte<Vu>,
    nat: Carte<Vu>,
    n: usize,
    same: usize,
    directs: Vec<Direct>,
    chemins: Chemins,
}
/// Interface, réseau raccordé et adresse du pare-feu dans ce réseau.
type Direct = (String, Iv, i64);
/// Deux postes d'un même réseau raccordé se parlent sans passer par le pare-feu. Pas avec un pont : il filtre entre ses ports.
fn directs(ir: &Ir) -> Vec<Direct> {
    if ir.ifaces.values().any(|i| i.dans_pont || matches!(i.genre, TypeIf::Pont)) {
        return vec![];
    }
    ir.ifaces.values().flat_map(|i| i.ip.iter().chain(&i.secondaires).map(move |x| (i, *x))).filter(|(_, x)| x.1 > 0).map(|(i, (ip, l))| (i.name.clone(), (net_start(ip, l), net_start(ip, l) + taille(l) - 1), ip)).collect()
}
/// Interfaces de la conf, puis noms que seules les règles citent.
fn ports_cites(a: &Ir, b: &Ir) -> Vec<String> {
    uniq(a.ifaces.values().filter(|i| !i.dans_pont).map(|i| i.name.clone()).chain(a.rules.iter().chain(&b.rules).flat_map(|r| r.sif.iter().chain(&r.dif).cloned())))
}
/// Chemins qu'aucun paquet ne prend : adresse raccordée ou routée ailleurs, route de rejet, interface éteinte.
/// Au moindre doute sur le routage, rien n'est exclu.
#[derive(Default)]
struct Chemins {
    eteintes: Vec<String>,
    /// Adresses et interfaces possibles. `true` : en destination.
    permis: Vec<(bool, Vec<Iv>, Vec<String>)>,
    /// Interfaces qui portent ou peuvent porter une route par défaut : le contrôle de route souple y accepte toute source.
    defauts: Vec<String>,
    /// Adresses internes et interfaces par où elles arrivent normalement.
    internes: Vec<(Vec<Iv>, Vec<String>)>,
}
/// `l` est trié.
fn dans(l: &[Iv], n: i64) -> bool {
    l.get(l.partition_point(|v| v.1 < n)).is_some_and(|v| v.0 <= n)
}
/// Ce qui mène à un réseau.
#[derive(PartialEq)]
enum Voie {
    Raccorde(String),
    Route(String),
    Tunnel(String),
    Rejet,
    Inconnue,
}
/// Réseaux au plus. Au-delà, rien n'est exclu.
const RESEAUX: usize = 4000;
impl Chemins {
    fn new(a: &Ir, b: &Ir) -> Self {
        let eteintes: Vec<String> = a.ifaces.values().filter(|i| i.off).map(|i| i.name.clone()).chain(a.tunnels.iter().filter(|t| t.arret).map(|t| t.nom.clone())).collect();
        if Self::routage_douteux(a) {
            return Chemins { eteintes, ..Default::default() };
        }
        let eteinte = |n: &String| eteintes.contains(n);
        let plage = |n: i64, l: i64| { let d = net_start(n, l); (d, d + taille(l) - 1) };
        let mut voies: Vec<(Iv, i64, Voie)> = vec![];
        for i in a.ifaces.values().filter(|i| !i.off) {
            voies.extend(i.ip.iter().chain(&i.secondaires).filter(|x| x.1 > 0).map(|x| (plage(x.0, x.1), x.1, Voie::Raccorde(i.name.clone()))));
        }
        for r in a.routes_lues().filter(|r| r.on && r.len > 0) {
            let v = if r.blackhole { Voie::Rejet } else {
                match a.route_if(r) {
                    Some(i) if eteinte(&i) => continue,
                    Some(i) if a.tunnel(&i).is_some() => Voie::Tunnel(i),
                    Some(i) if a.ifaces.has(&i) => Voie::Route(i),
                    _ => Voie::Inconnue,
                }
            };
            voies.push((plage(r.net, r.len), r.len, v));
        }
        for t in a.tunnels.iter().filter(|t| !t.arret) {
            voies.extend(t.prefixes().into_iter().chain(t.routes.clone().unwrap_or_default()).filter(|x| x.1 > 0).map(|x| (plage(x.0, x.1), x.1, Voie::Tunnel(t.nom.clone()))));
        }
        // Route lue mais écartée (secours, VRF) : elle peut servir, sans qu'on sache où elle mène.
        let mut ecartee = false;
        for p in a.issues.iter().filter_map(|p| p.lieu.strip_prefix("Route")).filter(|t| !t.starts_with(" par défaut")) {
            match cidr(p.trim()).filter(|_| p.contains('/')) {
                Some((n, l)) if l > 0 => voies.push((plage(n, l), l, Voie::Inconnue)),
                Some(_) => {}
                None => ecartee = true,
            }
        }
        voies.extend(a.routes_ssl().into_iter().filter(|x| x.1 > 0).map(|x| (plage(x.0, x.1), x.1, Voie::Tunnel(x.2))));
        if ecartee || voies.len() > RESEAUX {
            return Chemins { eteintes, ..Default::default() };
        }
        let dehors: Vec<String> = a.ifaces.values().filter(|i| i.wan || i.mixte || i.cote_absent).map(|i| i.name.clone()).collect();
        let pont = |n: &String| a.ifaces.get(n).is_none_or(|i| i.dans_pont || i.mixte || i.genre == TypeIf::Pont || i.genre == TypeIf::Inconnu && i.ip.is_none());
        // Nom cité sans être décrit : il peut être n'importe où. Adresse inconnue : son réseau peut être dans celui d'une route.
        let cites: Vec<String> = ports_cites(a, b).into_iter().filter(|n| a.ifaces.get(n).is_none_or(|i| i.genre == TypeIf::Inconnu && i.ip.is_none()) && a.tunnel(n).is_none()).collect();
        let caches: Vec<String> = a.sans_adresse().into_iter().chain(a.ifaces.values().filter(|i| i.ip.is_none() && (i.dhcp || i.pppoe.is_some())).map(|i| i.name.clone())).collect();
        // Route par défaut, active ou de secours. Celle que la lecture écarte ne dit pas toujours par où elle sort.
        let ecarte = a.issues.iter().any(|p| p.lieu == "Route 0.0.0.0/0") || !a.routes_lues().any(|r| r.on && r.len == 0);
        let defauts: Vec<String> = uniq(a.routes_lues().filter(|r| r.on && r.len == 0 && !r.blackhole).filter_map(|r| a.route_if(r))
            .chain(a.ifaces.values().filter(|i| (i.dhcp || i.pppoe.is_some() || i.genre == TypeIf::Modem) && i.defaut_recu != Some(false)).map(|i| i.name.clone()))
            .chain(a.tunnels.iter().filter(|t| t.par_defaut()).map(|t| t.nom.clone()))
            .chain(dehors.iter().filter(|_| ecarte).cloned())).into_iter().filter(|n| !eteinte(n)).collect();
        // Une adresse publiée part vers son serveur, pas vers le réseau qui la porte.
        let (mut publiees, mut partout) = (vec![], false);
        for ir in [a, b] {
            let z = Resolveur::new(ir);
            for n in ir.nats.iter().filter(|n| n.to_dst.is_some()) {
                let c = z.cote(&n.dst, n.dst_neg);
                partout |= c.all || c.ext || c.missing || !c.op.is_empty() || c.iv.is_empty();
                publiees.extend(c.iv);
            }
        }
        let publiees = merge(&publiees);
        let mut bornes: Vec<i64> = voies.iter().flat_map(|v| [v.0 .0, v.0 .1 + 1]).collect();
        bornes.sort_unstable();
        bornes.dedup();
        let mut permis: Vec<(bool, Vec<Iv>, Vec<String>)> = vec![];
        let mut internes: Vec<(Vec<Iv>, Vec<String>)> = vec![];
        let mut ajoute = |dest: bool, v: Iv, mut l: Vec<String>| {
            l.extend(cites.iter().cloned());
            l.sort();
            l.dedup();
            match permis.iter_mut().find(|p| p.0 == dest && p.2 == l) {
                Some(p) => p.1.push(v),
                None => permis.push((dest, vec![v], l)),
            }
        };
        for w in bornes.windows(2) {
            let ici = (w[0], w[1] - 1);
            let l: Vec<&(Iv, i64, Voie)> = voies.iter().filter(|v| v.0 .0 <= ici.0 && v.0 .1 >= ici.1).collect();
            let Some(long) = l.iter().map(|v| v.1).max() else { continue };
            // Seule la route la plus précise compte pour un rejet. La politique IPsec d'un Stormshield passe avant les routes.
            if l.iter().filter(|v| v.1 == long).all(|v| v.2 == Voie::Rejet) {
                if a.fgt || a.tunnels.is_empty() {
                    ajoute(true, ici, caches.clone());
                }
                continue;
            }
            let noms: Vec<String> = l.iter().filter_map(|v| if let Voie::Raccorde(n) | Voie::Route(n) | Voie::Tunnel(n) = &v.2 { Some(n.clone()) } else { None }).collect();
            if noms.iter().any(pont) || l.iter().any(|v| v.2 == Voie::Inconnue) {
                continue;
            }
            let externe = noms.iter().any(|n| dehors.contains(n));
            if l.iter().any(|v| matches!(v.2, Voie::Raccorde(_))) {
                // Un voisin du même accès internet peut arriver par l'autre, et ses adresses peuvent être publiées.
                if externe {
                    ajoute(false, ici, noms.into_iter().chain(dehors.iter().cloned()).chain(caches.iter().cloned()).collect());
                } else {
                    ajoute(false, ici, noms.iter().chain(&defauts).cloned().collect());
                    internes.push((vec![ici], noms.iter().chain(&cites).cloned().collect()));
                    ajoute(true, ici, noms);
                }
            } else if !externe && !l.iter().any(|v| matches!(v.2, Voie::Tunnel(_))) {
                // Route coupée, retour par un autre chemin : un tunnel ou un accès internet peut en remplacer un autre.
                let noms: Vec<String> = noms.into_iter().chain(caches.iter().cloned()).collect();
                ajoute(false, ici, noms.iter().chain(&defauts).cloned().collect());
                internes.push((vec![ici], noms.iter().chain(&cites).cloned().collect()));
                ajoute(true, ici, noms);
            }
        }
        for p in &mut permis {
            p.1 = merge(&p.1);
            if p.0 {
                p.1 = if partout { vec![] } else { oter(&p.1, &publiees) };
            }
        }
        permis.retain(|p| !p.1.is_empty());
        let mut unis: Vec<(Vec<Iv>, Vec<String>)> = vec![];
        for (v, l) in internes {
            match unis.iter_mut().find(|u| u.1 == l) {
                Some(u) => u.0.extend(v),
                None => unis.push((v, l)),
            }
        }
        unis.iter_mut().for_each(|u| u.0 = merge(&u.0));
        Chemins { eteintes, permis, defauts, internes: unis }
    }
    /// Interface par où arrive une adresse interne qui n'est pas derrière elle.
    fn usurpe<'b>(&self, k: &'b Flux) -> Option<&'b str> {
        let (Bout::Ip(n), Some(i)) = (&k.s, &k.si) else { return None };
        (self.defauts.contains(i) && self.internes.iter().any(|(l, noms)| dans(l, *n) && !noms.contains(i))).then_some(i.as_str())
    }
    fn exemple(&self, k: &Flux) -> String {
        format!("{}{}", exemple(k), self.usurpe(k).map_or(String::new(), |i| format!(", adresse interne arrivant par {i}")))
    }
    fn parlant(&self, k: &Flux) -> bool {
        parlant(k) && self.usurpe(k).is_none()
    }
    /// SD-WAN, objets routeurs, routage par politique ou dynamique, tables isolées : la table lue ne dit pas tout.
    fn routage_douteux(a: &Ir) -> bool {
        let mots = ["outage par politique", "outage par règle", "outage dynamique", "Passerelle imposée", "Écrites en « blackhole »"];
        let dit = |t: &str| mots.iter().any(|m| t.contains(m));
        a.dynamique.present() || !a.sdwan.membres.is_empty() || !a.routeurs.is_empty() || a.nomades || a.ifaces.values().any(|i| i.vrf != 0)
            || a.rules.iter().any(|r| r.route.is_some() || r.flags.iter().any(|f| dit(&f.msg))) || a.issues.iter().any(|p| dit(&p.lieu) || dit(&p.msg)) || a.skipped.iter().any(|s| dit(&s.0))
    }
    fn exclut(&self, k: &Flux) -> bool {
        [&k.si, &k.di].into_iter().flatten().any(|i| self.eteintes.contains(i))
            || self.permis.iter().any(|(dest, l, noms)| {
                let (x, i) = if *dest { (&k.d, &k.di) } else { (&k.s, &k.si) };
                let (Bout::Ip(n), Some(i)) = (x, i) else { return false };
                dans(l, *n) && !noms.contains(i)
            })
    }
    /// Les mêmes chemins, pour le calcul.
    fn boites(&self, tout: &Boite, ports: &[String]) -> Vec<Boite> {
        let sauf = |noms: &[String]| rangs(ports.iter().enumerate().filter(|p| !noms.contains(p.1)).map(|p| p.0));
        let eteintes = rangs(ports.iter().enumerate().filter(|p| self.eteintes.contains(p.1)).map(|p| p.0));
        let mut o = vec![];
        for (k, l) in [(3, eteintes.clone()), (4, eteintes)] {
            let mut b = tout.clone();
            b.0[k] = l;
            o.push(b);
        }
        for (dest, l, noms) in &self.permis {
            let mut b = tout.clone();
            (b.0[usize::from(*dest)], b.0[3 + usize::from(*dest)]) = (l.clone(), sauf(noms));
            o.push(b);
        }
        o.retain(|b| !b.vide());
        o
    }
    fn boites_usurpees(&self, tout: &Boite, ports: &[String]) -> Vec<Boite> {
        self.internes.iter().map(|(l, noms)| {
            let mut b = tout.clone();
            b.0[0] = l.clone();
            b.0[3] = rangs(ports.iter().enumerate().filter(|p| self.defauts.contains(p.1) && !noms.contains(p.1)).map(|p| p.0));
            b
        }).filter(|b| !b.vide()).collect()
    }
}
fn passe(x: &Option<&Ligne>) -> bool {
    x.is_some_and(|x| x.r.pass && !x.r.vide)
}
fn noter(l: &mut Carte<Vu>, c: &Chemins, regle: String, k: &Flux) {
    if !l.has(&regle) {
        l.set(&regle, Vu { regle: regle.clone(), ex: c.exemple(k), n: 0, montre: true, parlant: c.parlant(k) });
    }
    let v = l.get_mut(&regle).unwrap();
    v.n += 1;
    if !v.parlant && c.parlant(k) {
        (v.ex, v.parlant) = (c.exemple(k), true);
    }
}
/// Adresse qu'un poste peut porter : ni 0.x, ni boucle locale, ni multidiffusion ou au-delà.
fn de_poste(n: i64) -> bool {
    let tete = n >> 24;
    tete != 0 && tete != 127 && tete < 224
}
fn parlant(k: &Flux) -> bool {
    [&k.s, &k.d].iter().all(|x| if let Bout::Ip(n) = x { de_poste(*n) } else { true })
}
fn exemple(k: &Flux) -> String {
    format!("{}{}", k.exemple(), match (&k.si, &k.di) {
        (Some(a), Some(b)) => format!(", de {a} vers {b}"),
        (Some(a), None) => format!(", depuis {a}"),
        (None, Some(b)) => format!(", vers {b}"),
        _ => String::new(),
    })
}
impl Juge<'_> {
    /// `de` : règle modifiée dont vient ce flux.
    fn juger(&mut self, k: &Flux, de: Option<usize>) {
        if let (Bout::Ip(s), Bout::Ip(d), Some(i), true) = (&k.s, &k.d, &k.si, k.si == k.di) {
            if self.directs.iter().any(|(n, r, ip)| n == i && d != ip && [s, d].iter().all(|x| **x >= r.0 && **x <= r.1)) {
                return;
            }
        }
        if self.chemins.exclut(k) {
            return;
        }
        self.n += 1;
        let (x, y) = (self.a.decider(k), self.b.decider(k));
        let (px, py) = (passe(&x), passe(&y));
        let (cx, cy) = self.complets.as_ref().map_or((px, py), |(a, b)| (passe(&a.decider(k)), passe(&b.decider(k))));
        let rang = |l: &Option<&Ligne>| l.map(|l| l.i).filter(|i| self.touchees.contains(i));
        let qui = rang(&y).or(rang(&x)).or(de);
        let id = qui.or(y.or(x).map(|l| l.i)).and_then(|i| self.b.ir.rules.get(i)).map_or("refus implicite".to_string(), |r| r.id.clone());
        // À l'origine, une partie de la règle ne se lisait pas : ce flux passait peut-être.
        let flou = qui.is_some_and(|i| self.flous.contains(&i));
        if (!px && py && !(flou && cx)) || (!cx && cy) {
            noter(&mut self.ouverts, &self.chemins, id, k);
        } else if (px && !py) || (cx && !cy && !flou) {
            noter(&mut self.fermes, &self.chemins, id, k);
        } else if px && py && self.a.traduire(x.unwrap(), k) != self.b.traduire(y.unwrap(), k) {
            noter(&mut self.nat, &self.chemins, id, k);
        } else {
            self.same += 1;
        }
    }
}

/// `touchees` : rangs des règles modifiées. `flous` : celles dont une partie modifiée était illisible.
pub(crate) fn mesurer(a: &Ir, b: &Ir, touchees: &[usize], flous: &HashSet<usize>) -> Mesure {
    let aucun = HashMap::new();
    let illisible = |ir: &Ir| ir.rules.iter().any(|r| manuel(&r.flags));
    let complets = (!touchees.is_empty() && (illisible(a) || illisible(b))).then(|| {
        let (mut x, mut y) = (a.clone(), b.clone());
        x.completer();
        y.completer();
        (x, y)
    });
    let mut j = Juge {
        a: compiler(a, None, &aucun), b: compiler(b, None, &aucun), complets: complets.as_ref().map(|(x, y)| (compiler(x, None, &aucun), compiler(y, None, &aucun))),
        touchees: touchees.iter().copied().collect(), flous, ouverts: Carte::new(), fermes: Carte::new(), nat: Carte::new(), n: 0, same: 0, directs: directs(a), chemins: Chemins::new(a, b),
    };
    let rt = Routage::new(a);
    let nets: Vec<(i64, i64)> = a.ifaces.values().filter_map(|i| i.ip).filter(|x| x.1 < 32).map(|(n, l)| (net_start(n, l), l)).collect();
    let noms: Vec<String> = a.ifaces.values().filter(|i| !i.dans_pont).map(|i| i.name.clone()).collect();
    let wans = a.wans();
    let mut h = Hasard(7.0);
    // Toute la conf : quelques flux par règle et par NAT, des deux côtés.
    let par = (4000 / (a.rules.len() + a.nats.len()).max(1)).clamp(2, 24);
    let mut flux: Vec<Flux> = vec![];
    // Très longue conf : une règle sur `pas`, pour que la mesure reste courte.
    let lignes = a.rules.len() + a.nats.len();
    let pas = (lignes * par * 2 / (200_000_000 / (4 * (lignes + 1))).clamp(400, 20_000)).max(1);
    for c in [&j.a, &j.b].into_iter().flat_map(|c| c.rules.iter().chain(&c.nats)).step_by(pas) {
        for i in 0..par {
            let s = if i % 5 == 3 { h.voisin(&c.s) } else { None }.or_else(|| h.bout(&c.s, &nets));
            let d = if i % 5 == 4 { h.voisin(&c.d) } else { None }.or_else(|| h.bout(&c.d, &nets));
            let (Some(s), Some(d)) = (s, d) else { continue };
            let (p, port) = match sl(&c.v) {
                Some(v) if !v.is_empty() && i % 6 != 5 => {
                    let x = *h.dans(v);
                    (x.p, x.a + h.n(x.b - x.a + 1))
                }
                _ => *h.dans(&PORTS),
            };
            let mut iface = |x: &Bout, l: &[String]| {
                let route = if let Bout::Ip(n) = x { rt.iface(*n, *n) } else { None };
                route.or_else(|| h.un(l)).or_else(|| h.un(&wans)).or_else(|| h.un(&noms))
            };
            let (si, di) = (iface(&s, &c.r.sif), iface(&d, &c.r.dif));
            flux.push(Flux { s, d, p, port, si, di });
        }
    }
    flux.iter().for_each(|k| j.juger(k, None));
    // Chaque règle modifiée : bornes des adresses et des ports d'avant et d'après.
    let reperes: Vec<i64> = nets.iter().take(40).map(|(n, l)| n + taille(*l) / 2).chain(ip2n("203.0.113.250")).chain(ip2n("10.255.255.250")).collect();
    let budget = (TRAVAIL / (4 * (a.rules.len() + 1)) / touchees.len().max(1)).clamp(60, 24_000);
    let (mut larges, mut exclus) = (vec![], vec![]);
    for &k in touchees {
        let essais: Vec<(Flux, usize)> = {
            let paires: Vec<(&Ligne, &Ligne)> = [(&j.a, &j.b)].into_iter().chain(j.complets.as_ref().map(|(x, y)| (x, y))).map(|(x, y)| (&x.rules[k], &y.rules[k])).collect();
            let avant = &j.b.rules[..k];
            let mut o = vec![];
            for (x, y) in &paires {
                let (ps, pd): (Vec<Iv>, Vec<Iv>) = (avant.iter().rev().take(200).flat_map(|r| r.s.iv.iter().copied().take(8)).collect(), avant.iter().rev().take(200).flat_map(|r| r.d.iv.iter().copied().take(8)).collect());
                let pv: Vec<Atom> = avant.iter().rev().take(200).filter_map(|r| r.v.as_ref()).flat_map(|v| v.iter().copied().take(8)).collect();
                let (s, ds) = adresses(&x.s, &y.s, &reperes, &ps);
                let (d, dd) = adresses(&x.d, &y.d, &reperes, &pd);
                let (v, dv) = ports(&x.v, &y.v, &pv);
                let ifs = |f: fn(&Regle) -> &Vec<String>| {
                    let (l, m) = (f(x.r), f(y.r));
                    let mut o = uniq(l.iter().chain(m).cloned());
                    if l.is_empty() || m.is_empty() {
                        o = uniq(o.into_iter().chain(wans.iter().cloned()).chain(noms.iter().take(12).cloned()));
                    }
                    o
                };
                let (li, lo) = (ifs(|r| &r.sif), ifs(|r| &r.dif));
                let cases: [Cas; 4] = [(&s, &d, &v), (&ds, &d, &v), (&s, &dd, &v), (&s, &d, &dv)];
                for (s, d, v) in cases {
                    let total = s.len() * d.len() * v.len();
                    if total == 0 {
                        continue;
                    }
                    let part = budget / (4 * paires.len());
                    for i in 0..total.min(part) {
                        let (a, b, c) = if total <= part { (i / (d.len() * v.len()), i / v.len() % d.len(), i % v.len()) } else { (h.n(s.len() as i64) as usize, h.n(d.len() as i64) as usize, h.n(v.len() as i64) as usize) };
                        let (s, d) = (s[a].clone(), d[b].clone());
                        // L'interface suit le routage, ou c'est l'une de celles que la règle cite, avant ou après.
                        let mut par = |x: &Bout, l: &[String], cite: bool| (if let Bout::Ip(n) = x { rt.iface(*n, *n).filter(|i| !cite || l.contains(i) && h.n(2) == 0) } else { None }).or_else(|| h.un(l));
                        let (si, di) = (par(&s, &li, i % 4 == 3), par(&d, &lo, i % 4 == 3));
                        o.push((Flux { s, d, p: v[c].0, port: v[c].1, si, di }, k));
                    }
                }
            }
            o
        };
        essais.iter().for_each(|(f, k)| j.juger(f, Some(*k)));
    }
    // Calcul exact, pour chaque règle modifiée que les flux d'essai n'ont pas déjà montrée ouverte.
    let (ca, cb) = complets.as_ref().map_or((a, b), |(x, y)| (x, y));
    let m = Monde::new(a, b, ca, cb, &j.chemins);
    let tous = j.touchees.clone();
    let part = CALCUL / (2 * touchees.len().max(1));
    for &k in touchees {
        let id = b.rules[k].id.clone();
        let (mut doute, mut reste) = (None, part);
        let connu = j.ouverts.has(&id);
        // Un flux d'essai a pu montrer l'ouverture avec une adresse qu'aucun poste ne porte : le calcul en cherche une autre.
        if !j.ouverts.get(&id).is_some_and(|v| v.parlant) {
            let mut fini = Recherche::Finie;
            // D'abord les chemins ordinaires, puis les adresses internes qui arrivent par une route par défaut.
            for sens in [Sens::Normal, Sens::Usurpe] {
                if sens == Sens::Usurpe && (connu || matches!(fini, Recherche::Montree) || m.usurpes.is_empty()) {
                    break;
                }
                fini = m.chercher(k, &tous, (false, sens), &mut reste, |f| {
                    let avant = j.ouverts.values().map(|v| v.n).sum::<usize>();
                    j.juger(f, Some(k));
                    let vu = j.ouverts.values().map(|v| v.n).sum::<usize>() > avant;
                    if !vu && doute.is_none() {
                        doute = Some(format!("possible, non démontré : {}", j.chemins.exemple(f)));
                    }
                    vu
                });
            }
            match &fini {
                Recherche::Montree => doute = None,
                Recherche::Interrompue => doute = doute.or_else(|| Some("possible, non démontré : conf trop grande pour un calcul complet".into())),
                Recherche::Finie => {}
            }
            if let Some(ex) = doute.take() {
                let v = Vu { regle: id.clone(), ex, n: 1, montre: false, parlant: true };
                if !j.ouverts.has(&id) {
                    j.ouverts.set(&id, v);
                }
            } else if matches!(fini, Recherche::Finie) && !connu {
                // Rien par les chemins que le routage permet. Un chemin qu'il exclut se dit, sans en faire un risque.
                let (mut ex, mut reste) = (None, part);
                let libre = if m.exclus.is_empty() { Recherche::Finie } else { m.chercher(k, &tous, (false, Sens::Tout), &mut reste, |f| { ex = Some(exemple(f)); true }) };
                if !matches!(libre, Recherche::Finie) {
                    exclus.push((id.clone(), ex));
                } else if plus_large(&j.a.rules[k], &j.b.rules[k]) && !flous.contains(&k) {
                    larges.push(id.clone());
                }
            }
        }
        // Dans l'autre sens, le calcul ne sert qu'à trouver un exemple d'accès fermé.
        if !j.fermes.has(&id) {
            let mut reste = part;
            m.chercher(k, &tous, (true, Sens::Normal), &mut reste, |f| {
                let avant = j.fermes.values().map(|v| v.n).sum::<usize>();
                j.juger(f, Some(k));
                j.fermes.values().map(|v| v.n).sum::<usize>() > avant
            });
        }
    }
    let l = |c: &Carte<Vu>| c.values().cloned().collect();
    Mesure { n: j.n, same: j.same, ouverts: l(&j.ouverts), fermes: l(&j.fermes), nat: l(&j.nat), larges, exclus }
}
/// Une règle qui couvre plus, ou un blocage qui couvre moins.
fn plus_large(x: &Ligne, y: &Ligne) -> bool {
    let inclus = |x: &Ligne, y: &Ligne| covers(&y.s, &x.s) && covers(&y.d, &x.d) && s_cov(sl(&y.v), sl(&x.v)) && if_cov(&y.r.sif, &x.r.sif) && if_cov(&y.r.dif, &x.r.dif);
    let actif = |l: &Ligne, pass: bool| l.r.on && l.r.pass == pass;
    (actif(y, true) && !(actif(x, true) && inclus(y, x))) || (actif(x, false) && !(actif(y, false) && inclus(x, y)))
}

/* ---------- calcul exact ---------- */

/// Opérations au plus pour toutes les règles modifiées. Au-delà, rien n'est démontré.
const CALCUL: usize = 400_000_000;
/// Flux trouvés mais non confirmés, au plus, avant d'abandonner la recherche d'un exemple sûr.
const DOUTES: usize = 40;
/// 198.51.100.10 et 10.255.255.250 : pour un exemple qui se lise, quand la plage est très large.
const PARLANTES: [i64; 2] = [0xC633_640A, 0x0AFF_FFFA];

/// Ensemble de flux : source, destination, service, interfaces d'entrée et de sortie, chacun en intervalles triés.
/// Après la dernière adresse viennent les noms DNS. Un service vaut `protocole << 20 | port`.
#[derive(Clone, Debug)]
struct Boite([Vec<Iv>; 5]);
const PAS: i64 = 1 << 20;

fn croiser(a: &[Iv], b: &[Iv]) -> Vec<Iv> {
    let (mut o, mut i, mut j) = (vec![], 0, 0);
    while i < a.len() && j < b.len() {
        let (d, f) = (a[i].0.max(b[j].0), a[i].1.min(b[j].1));
        if d <= f {
            o.push((d, f));
        }
        if a[i].1 < b[j].1 { i += 1 } else { j += 1 }
    }
    o
}
fn oter(a: &[Iv], b: &[Iv]) -> Vec<Iv> {
    let (mut o, mut j) = (vec![], 0);
    for &(mut d, f) in a {
        while j < b.len() && b[j].1 < d {
            j += 1;
        }
        let mut i = j;
        while i < b.len() && b[i].0 <= f {
            if b[i].0 > d {
                o.push((d, b[i].0 - 1));
            }
            d = d.max(b[i].1 + 1);
            i += 1;
        }
        if d <= f {
            o.push((d, f));
        }
    }
    o
}
fn rencontre(a: &[Iv], b: &[Iv]) -> bool {
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        if a[i].0.max(b[j].0) <= a[i].1.min(b[j].1) {
            return true;
        }
        if a[i].1 < b[j].1 { i += 1 } else { j += 1 }
    }
    false
}
impl Boite {
    fn rencontre(&self, x: &Boite) -> bool {
        [3, 4, 2, 0, 1].iter().all(|&k| rencontre(&self.0[k], &x.0[k]))
    }
    fn vide(&self) -> bool {
        self.0.iter().any(Vec::is_empty)
    }
    fn croiser(&self, x: &Boite) -> Option<Boite> {
        let mut o: [Vec<Iv>; 5] = Default::default();
        for k in [3, 4, 2, 0, 1] {
            o[k] = croiser(&self.0[k], &x.0[k]);
            if o[k].is_empty() {
                return None;
            }
        }
        Some(Boite(o))
    }
    /// Ce qui reste sans `x`, en parts disjointes.
    fn oter(&self, x: &Boite) -> Vec<Boite> {
        let Some(c) = self.croiser(x) else { return vec![self.clone()] };
        let mut o = vec![];
        let mut r = self.clone();
        for k in 0..5 {
            let reste = oter(&r.0[k], &c.0[k]);
            if !reste.is_empty() {
                let mut p = r.clone();
                p.0[k] = reste;
                o.push(p);
            }
            r.0[k] = c.0[k].clone();
        }
        o
    }
    fn poids(&self) -> usize {
        1 + self.0.iter().map(Vec::len).sum::<usize>() / 4
    }
}
enum Etape<'a> {
    /// Ces flux sont décidés autrement : ils sortent du calcul.
    Ote(&'a Boite),
    /// Un de ces flux suffit.
    Trouve(&'a Boite),
}
enum Recherche {
    Montree,
    Finie,
    Interrompue,
}
/// Premier flux de `t` qui traverse toutes les étapes, ou qui en atteint une cherchée. `Err` : limite atteinte.
fn percer(t: Boite, etapes: &[Etape], fin: bool, reste: &mut usize) -> Result<Option<Boite>, ()> {
    let mut pile = vec![(t, 0)];
    while let Some((t, de)) = pile.pop() {
        let mut coupe = false;
        for (i, e) in etapes.iter().enumerate().skip(de) {
            let (Etape::Ote(x) | Etape::Trouve(x)) = e;
            *reste = reste.checked_sub(t.poids() + x.poids()).ok_or(())?;
            let Some(c) = (if t.rencontre(x) { t.croiser(x) } else { None }) else { continue };
            if matches!(e, Etape::Trouve(_)) {
                return Ok(Some(c));
            }
            pile.extend(t.oter(x).into_iter().map(|p| (p, i + 1)));
            coupe = true;
            break;
        }
        if !coupe && fin {
            return Ok(Some(t));
        }
    }
    Ok(None)
}

/// Chemins que la recherche accepte.
#[derive(Clone, Copy, PartialEq)]
enum Sens {
    Normal,
    /// Avec les adresses internes qui arrivent par une route par défaut.
    Usurpe,
    /// Même ceux que le routage exclut.
    Tout,
}
/// Une règle vue par le calcul.
struct Plan {
    on: bool,
    pass: bool,
    vide: bool,
    /// Flux visés à coup sûr. Vide si la règle a une condition que le calcul ne voit pas (utilisateur, planning…).
    surs: Vec<Boite>,
    /// Flux peut-être visés.
    larges: Vec<Boite>,
}
struct Monde<'a> {
    /// Règles lues, puis retouchées. Un blocage garde ses éléments illisibles, une autorisation les a en « any ».
    a: Vec<(Ligne<'a>, Plan)>,
    b: Vec<(Ligne<'a>, Plan)>,
    noms: Vec<String>,
    ports: Vec<String>,
    /// Même réseau raccordé des deux côtés : ces flux n'atteignent jamais le pare-feu.
    directs: Vec<Boite>,
    /// Chemins que le routage exclut.
    exclus: Vec<Boite>,
    /// Adresses internes arrivant par une interface qui porte une route par défaut.
    usurpes: Vec<Boite>,
    tout: Boite,
    wans: Vec<Iv>,
    /// Adresses publiées d'un FortiGate : une règle ne les vise que si elle les nomme.
    vips: Vec<Iv>,
    rt: Routage,
    lus: [&'a Ir; 2],
}
fn rangs(l: impl Iterator<Item = usize>) -> Vec<Iv> {
    merge(&l.map(|i| (i as i64, i as i64)).collect::<Vec<_>>())
}
/// Deux côtés d'une règle modifiée, à comparer : le même contenu illisible s'annule.
#[derive(Clone, Copy, PartialEq)]
enum Vue {
    Sure,
    Large,
}
impl<'a> Monde<'a> {
    fn new(a: &'a Ir, b: &'a Ir, ca: &'a Ir, cb: &'a Ir, chemins: &Chemins) -> Self {
        let aucun = HashMap::new();
        let lignes = |lu: &'a Ir, complet: &'a Ir| -> Vec<Ligne<'a>> { compiler(lu, None, &aucun).rules.into_iter().zip(compiler(complet, None, &aucun).rules).map(|(x, y)| if x.r.pass { y } else { x }).collect() };
        let (la, lb) = (lignes(a, ca), lignes(b, cb));
        let noms = uniq(la.iter().chain(&lb).flat_map(|l| l.s.op.iter().chain(&l.d.op)).flat_map(|t| t.trim_start_matches('!').split(',')).filter(|t| t.starts_with("fqdn:")).map(str::to_string));
        let mut ports = ports_cites(a, b);
        if ports.is_empty() {
            ports.push(String::new());
        }
        let svc: Vec<Iv> = (1..=254).map(|p| match p {
            6 | 17 | 33 | 132 | 136 => (p * PAS + 1, p * PAS + 65535),
            1 => (PAS, PAS + 255),
            _ => (p * PAS, p * PAS),
        }).collect();
        let adr = vec![(0, MAX + noms.len() as i64)];
        let ifs = vec![(0, ports.len() as i64 - 1)];
        let tout = Boite([adr.clone(), adr, svc, ifs.clone(), ifs]);
        let directs = directs(a).into_iter().filter_map(|(nom, r, ip)| {
            let n = ports.iter().position(|p| *p == nom)? as i64;
            let mut b = tout.clone();
            (b.0[0], b.0[1], b.0[3], b.0[4]) = (vec![r], oter(&[r], &[(ip, ip)]), vec![(n, n)], vec![(n, n)]);
            Some(b).filter(|b| !b.vide())
        }).collect();
        let wans = rangs(ports.iter().enumerate().filter(|p| a.est_wan(p.1)).map(|p| p.0));
        let z = Resolveur::new(a);
        let vips = if a.fgt { a.nats.iter().filter(|n| n.to_dst.is_some()).flat_map(|n| z.cote(&n.dst, n.dst_neg).iv).filter(|v| *v != (0, MAX)).collect() } else { vec![] };
        let (exclus, usurpes) = (chemins.boites(&tout, &ports), chemins.boites_usurpees(&tout, &ports));
        let mut m = Monde { a: vec![], b: vec![], noms, ports, directs, exclus, usurpes, tout, wans, vips: merge(&vips), rt: Routage::new(a), lus: [a, b] };
        m.a = la.into_iter().map(|l| { let p = m.plan(&l, a); (l, p) }).collect();
        m.b = lb.into_iter().map(|l| { let p = m.plan(&l, b); (l, p) }).collect();
        m
    }
    /// Un côté, en parts : adresses, et interfaces quand « internet » ne se définit que par elles.
    /// `autre` : le même côté après ou avant la retouche.
    fn cote(&self, c: &Cote, vue: Vue, autre: Option<&Cote>, flou: bool) -> Vec<(Vec<Iv>, Option<Vec<Iv>>)> {
        let total = self.tout.0[0].clone();
        if c.all || (flou && vue == Vue::Large) {
            return vec![(total, None)];
        }
        let nie: Option<Vec<&str>> = c.op.iter().find_map(|t| t.strip_prefix('!')).map(|t| t.split(',').collect());
        let vise = |t: &String| c.ext || c.op.contains(t);
        // L'adresse d'un nom DNS n'est pas connue : il peut être dans n'importe quelle plage citée.
        let peut = |t: &String, c: &Cote| !c.iv.is_empty() && nie.as_ref().is_none_or(|l| !l.contains(&t.as_str()));
        let couvre = |x: &Cote, t: &String| !x.all && !x.ext && !x.op.contains(t) && oter(&merge(&x.iv), &merge(&c.iv)).is_empty() && x.op.iter().filter(|t| t.starts_with('!')).eq(c.op.iter().filter(|t| t.starts_with('!')));
        let pris = self.noms.iter().enumerate().filter(|(_, t)| vise(t) || (peut(t, c) && (vue == Vue::Large || autre.is_some_and(|x| couvre(x, t))))).map(|x| x.0);
        let mut l = merge(&c.iv);
        l.extend(rangs(pris).into_iter().map(|v| (v.0 + MAX + 1, v.1 + MAX + 1)));
        let mut o = vec![(merge(&l), None)];
        if c.op.iter().any(|t| t == "internet") {
            o.push((vec![(0, MAX)], Some(self.wans.clone())));
        }
        o
    }
    fn services(&self, l: &Ligne, flou: bool) -> Vec<Iv> {
        let Some(v) = l.v.as_ref().filter(|_| !flou) else { return self.tout.0[2].clone() };
        let v: Vec<Iv> = v.iter().filter(|a| (1..=254).contains(&a.p)).map(|a| match a.p {
            6 | 17 | 33 | 132 | 136 => (a.p * PAS + a.a.clamp(0, 65535), a.p * PAS + a.b.clamp(0, 65535)),
            1 if (0..=255).contains(&a.a) => (PAS + a.a, PAS + a.b.clamp(a.a, 255)),
            1 => (PAS, PAS + 255),
            p => (p * PAS, p * PAS),
        }).filter(|v| v.0 <= v.1).collect();
        croiser(&merge(&v), &self.tout.0[2])
    }
    fn boites(&self, l: &Ligne, ir: &Ir, vue: Vue, autre: Option<&Ligne>) -> Vec<Boite> {
        let r = l.r;
        let perdu = !r.pass;
        // Champ rendu tel quel par la retouche : même contenu des deux côtés, même s'il est illisible.
        let meme = |f: fn(&Regle) -> (&Vec<String>, bool)| autre.is_some_and(|x| x.r.pass == r.pass && f(x.r) == f(r));
        let cote = |c: &Cote, x: Option<&Cote>, m: bool| {
            let flou = perdu && (c.missing || c.iv.is_empty() && c.op.is_empty() && !c.all || r.vide);
            self.cote(c, if m { Vue::Large } else { vue }, x, flou)
        };
        let s = cote(&l.s, autre.map(|x| &x.s), meme(|r| (&r.src, r.src_neg)));
        let d = cote(&l.d, autre.map(|x| &x.d), meme(|r| (&r.dst, r.dst_neg)));
        let v = self.services(l, perdu && (r.vide || ir.svc_inconnu(&r.svc)) && (vue == Vue::Large || meme(|r| (&r.svc, false))));
        let ifs = |l: &[String]| if l.is_empty() { self.tout.0[3].clone() } else { rangs(self.ports.iter().enumerate().filter(|p| l.contains(p.1)).map(|p| p.0)) };
        let (si, di) = (ifs(&r.sif), ifs(&r.dif));
        let avec = |i: &Vec<Iv>, w: &Option<Vec<Iv>>| w.as_ref().map_or(i.clone(), |w| croiser(i, w));
        s.iter().flat_map(|(sa, sw)| d.iter().map(move |(da, dw)| (sa, sw, da, dw))).map(|(sa, sw, da, dw)| Boite([sa.clone(), da.clone(), v.clone(), avec(&si, sw), avec(&di, dw)])).filter(|b| !b.vide()).collect()
    }
    fn plan(&self, l: &Ligne, ir: &Ir) -> Plan {
        let r = l.r;
        let sur = r.on && !r.vide && r.qui.is_none() && !r.via_ipsec && !manuel(&r.flags);
        let mut surs = if sur { self.boites(l, ir, Vue::Sure, None) } else { vec![] };
        let mut larges = if r.on { self.boites(l, ir, Vue::Large, None) } else { vec![] };
        if !self.vips.is_empty() {
            let z = Resolveur::new(ir);
            let nommees: Vec<Iv> = r.dst.iter().filter(|_| !r.dst_neg).flat_map(|n| z.un(n).iv).collect();
            let tues: Vec<Iv> = self.vips.iter().filter(|v| !nommees.contains(v)).copied().collect();
            let sans = |b: &Boite| Boite([b.0[0].clone(), oter(&b.0[1], &tues), b.0[2].clone(), b.0[3].clone(), b.0[4].clone()]);
            surs = surs.iter().map(sans).filter(|b| !b.vide()).collect();
            if r.pass {
                larges = larges.iter().map(|b| Some(sans(b)).filter(|x| !x.vide()).unwrap_or_else(|| b.clone())).collect();
            }
        }
        Plan { on: r.on, pass: r.pass, vide: r.vide, surs, larges }
    }
    /// Flux que la règle `k` ne décide plus comme avant.
    fn zone(&self, k: usize) -> Vec<Boite> {
        let ((x, p), (y, q)) = (&self.a[k], &self.b[k]);
        if !(p.on && q.on && p.pass == q.pass) {
            return p.larges.iter().chain(&q.larges).cloned().collect();
        }
        let sans = |t: Vec<Boite>, l: &[Boite]| l.iter().fold(t, |t, x| t.iter().flat_map(|b| b.oter(x)).collect());
        let mut o = sans(q.larges.clone(), &self.boites(x, self.lus[0], Vue::Sure, Some(y)));
        o.extend(sans(p.larges.clone(), &self.boites(y, self.lus[1], Vue::Sure, Some(x))));
        o
    }
    /// Cherche un flux bloqué avant et permis après à cause de la règle `k`. `inverse` : permis avant, bloqué après.
    /// Chaque flux trouvé passe par `essai`, qui dit s'il le confirme.
    fn chercher(&self, k: usize, touchees: &HashSet<usize>, (inverse, sens): (bool, Sens), reste: &mut usize, mut essai: impl FnMut(&Flux) -> bool) -> Recherche {
        let (a, b) = if inverse { (&self.b, &self.a) } else { (&self.a, &self.b) };
        let zone = self.zone(k);
        // Une règle modifiée se compare à elle-même : un nom DNS que les deux versions visent de la même façon s'annule.
        let meme = |j: usize| if touchees.contains(&j) && a[j].1.on && a[j].1.pass && !a[j].1.vide { self.boites(&a[j].0, self.lus[usize::from(inverse)], Vue::Sure, Some(&b[j].0)) } else { vec![] };
        let mut doutes = 0;
        for z in &zone {
            for (j, (_, regle)) in b.iter().enumerate().filter(|x| x.1.1.on && x.1.1.pass && !x.1.1.vide) {
                let propre = meme(j);
                for cible in &regle.larges {
                    *reste = match reste.checked_sub(z.poids() + cible.poids()) { Some(n) => n, None => return Recherche::Interrompue };
                    if !z.rencontre(cible) {
                        continue;
                    }
                    let Some(t) = z.croiser(cible) else { continue };
                    // Après la retouche, aucune règle placée avant ne prend ces flux.
                    let mut etapes: Vec<Etape> = self.directs.iter().chain(self.exclus.iter().filter(|_| sens != Sens::Tout)).chain(self.usurpes.iter().filter(|_| sens == Sens::Normal)).chain(b[..j].iter().flat_map(|x| &x.1.surs)).map(Etape::Ote).collect();
                    // Avant elle, c'est un blocage, ou rien, qui décide.
                    for i in (0..j).filter(|i| touchees.contains(i)).chain(if touchees.contains(&j) { j..a.len() } else { 0..0 }) {
                        let p = &a[i].1;
                        if p.on && p.pass && !p.vide {
                            etapes.extend(if i == j { &propre } else { &p.surs }.iter().map(Etape::Ote));
                        } else if p.on {
                            etapes.extend(p.larges.iter().map(Etape::Trouve));
                        }
                    }
                    etapes.retain(|e| { let (Etape::Ote(x) | Etape::Trouve(x)) = e; t.rencontre(x) });
                    *reste = reste.saturating_sub(j * 4);
                    match percer(t, &etapes, touchees.contains(&j), reste) {
                        Err(()) => return Recherche::Interrompue,
                        Ok(None) => {}
                        Ok(Some(f)) => {
                            if essai(&self.flux(&f)) {
                                return Recherche::Montree;
                            }
                            doutes += 1;
                            if doutes >= DOUTES {
                                return Recherche::Finie;
                            }
                        }
                    }
                }
            }
        }
        Recherche::Finie
    }
    /// Un flux de cet ensemble, avec l'interface du routage si elle en fait partie.
    fn flux(&self, b: &Boite) -> Flux {
        let bout = |l: &[Iv], ifs: &[Iv]| {
            let dans = |n: i64| ifs.iter().any(|v| n >= v.0 && n <= v.1);
            let essais: Vec<i64> = l.iter().filter(|v| v.0 <= MAX).take(200).flat_map(|v| { let f = v.1.min(MAX); [v.0 + (f - v.0) / 2, (v.0 + 1).min(f), v.0, f].into_iter().chain(PARLANTES.into_iter().filter(move |n| *n >= v.0 && *n <= f)) }).collect();
            let essais = [essais.iter().copied().filter(|n| de_poste(*n)).collect(), essais.iter().copied().filter(|n| !de_poste(*n)).collect::<Vec<_>>()].concat();
            let route = |n: i64| self.rt.iface(n, n).and_then(|i| self.ports.iter().position(|p| *p == i)).map(|i| i as i64).filter(|i| dans(*i));
            let (n, i) = essais.iter().find_map(|n| route(*n).map(|i| (*n, i))).unwrap_or((essais.first().copied().unwrap_or(l[0].0), ifs[0].0));
            let n = if n > MAX { Bout::Nom(self.noms[(n - MAX - 1) as usize].clone()) } else { Bout::Ip(n) };
            (n, Some(self.ports[i as usize].clone()).filter(|p| !p.is_empty()))
        };
        let ((s, si), (d, di)) = (bout(&b.0[0], &b.0[3]), bout(&b.0[1], &b.0[4]));
        let v = &b.0[2];
        let n = PORTS.iter().map(|(p, n)| p * PAS + n).find(|n| v.iter().any(|x| *n >= x.0 && *n <= x.1)).unwrap_or(v[0].0);
        Flux { s, d, p: n / PAS, port: n % PAS, si, di }
    }
}

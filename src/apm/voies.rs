//! Ce qui se trouve derrière une interface, d'après les réseaux raccordés et les routes de la conf.
//!
//! La cible ne connaît pas l'interface de sortie d'une politique : la destination la remplace.

use super::{lit::Brut, prefixes, premiers};
use crate::modele::Ir;
use crate::outils::*;
use crate::vpn::{inter, reseaux};
use std::collections::HashMap;

const SSL: &str = "ssl.";

/// Route qui jette le trafic : aucune interface ne mène là.
const TROU: &str = "(route nulle)";

/// Une route aussi large vaut une route par défaut (0.0.0.0/1 et 128.0.0.0/1 compris).
const LARGE: i64 = 8;

struct Case {
    v: Iv,
    /// Interfaces par où ces adresses sortent d'après la conf. Vide : elle ne le dit pas.
    qui: Vec<String>,
    /// Rien dans la conf ne fait douter de ces interfaces.
    sur: bool,
    /// Réseau raccordé : aucune route inconnue ne passe devant.
    direct: bool,
    /// Atteint par la route par défaut, ou par aucune route.
    defaut: bool,
    /// Adresse privée, ou visée par une politique tournée vers l'intérieur.
    interne: bool,
    /// Citée par une de ces politiques.
    prevue: bool,
}
pub struct Voies {
    zones: HashMap<String, Vec<String>>,
    cases: Vec<Case>,
    /// Interfaces dont la conf donne les réseaux.
    connues: Vec<String>,
    /// Interfaces tournées vers Internet.
    wans: Vec<String>,
    /// Parmi elles, celles qui peuvent aussi mener à l'intérieur : adresse privée, aucun rôle écrit.
    mixtes: Vec<String>,
    /// Destinations citées par les politiques tournées vers l'intérieur.
    prevues: Vec<Iv>,
}
/// Adresses derrière les interfaces d'une politique.
#[derive(Default)]
pub struct Derriere {
    pub sures: Vec<Iv>,
    pub douteuses: Vec<Iv>,
    /// Autorisation : exclues par prudence. Refus : refusées par prudence, et déjà dans `sures`.
    pub prudence: Vec<Iv>,
}

fn externe(wans: &[String], n: &str) -> bool {
    n == "virtual-wan-link" || wans.iter().any(|w| w == n)
}
fn elements<'a>(zones: &'a HashMap<String, Vec<String>>, sortie: &'a [String]) -> Vec<&'a str> {
    sortie.iter().flat_map(|n| zones.get(n).filter(|z| !z.is_empty() || n != "virtual-wan-link").map_or(vec![n.as_str()], |z| z.iter().map(String::as_str).collect())).map(|n| if n.starts_with(SSL) { SSL } else { n }).collect()
}

impl Voies {
    pub fn new(ir: &Ir, b: &Brut) -> Self {
        // Raccordé avant toute route ; puis le préfixe le plus long, et la plus petite distance, route nulle comprise.
        let mut t: HashMap<(i64, i64), Vec<Option<String>>> = HashMap::new();
        let mut raccorde: Vec<((i64, i64), String)> = vec![];
        let vives: Vec<_> = ir.ifaces.values().filter(|i| !i.off).collect();
        for i in &vives {
            raccorde.extend(i.ip.iter().chain(&i.secondaires).filter(|x| x.0 != 0).map(|&(a, l)| ((net_start(a, l), l), i.name.clone())));
        }
        raccorde.extend(ir.plages_ssl().into_iter().flat_map(reseaux).map(|n| (n, SSL.to_string())));
        let mut connues: Vec<String> = raccorde.iter().map(|x| x.1.clone()).collect();
        let mut proche: HashMap<(i64, i64), i64> = HashMap::new();
        for r in ir.routes_lues().filter(|r| r.on) {
            let d = proche.entry((net_start(r.net, r.len), r.len)).or_insert(r.distance);
            *d = r.distance.min(*d);
        }
        for r in ir.routes_lues().filter(|r| r.on) {
            let (n, par) = ((net_start(r.net, r.len), r.len), if r.blackhole { Some(TROU.into()) } else { ir.route_if(r) });
            connues.extend(par.clone());
            if proche[&n] == r.distance {
                t.entry(n).or_default().push(par);
            }
        }
        // Une adresse reçue par DHCP ou PPPoE amène aussi sa route par défaut.
        let wans: Vec<String> = ir.wans();
        for i in vives.iter().filter(|i| wans.contains(&i.name) && (i.dhcp || i.pppoe.is_some())) {
            t.entry((0, 0)).or_default().push(Some(i.name.clone()));
        }
        // Un rôle interne écrit l'emporte sur une route par défaut, de secours par exemple.
        let dehors: Vec<String> = wans.iter().filter(|n| !b.roles.get(*n).is_some_and(|r| r != "wan")).cloned().collect();
        let mixtes: Vec<String> = dehors.iter().filter(|n| !b.roles.contains_key(*n) && ir.ifaces.get(n).is_some_and(|i| !i.dhcp && i.pppoe.is_none() && i.ip.is_some_and(|x| crate::reseau::privee(x.0)))).cloned().collect();
        let sans_defaut = !t.contains_key(&(0, 0));
        if sans_defaut {
            t.insert((0, 0), wans.iter().cloned().map(Some).collect());
            connues.extend(wans.iter().cloned());
        }
        let flou = b.routage_partiel || ir.dynamique.present() || vives.iter().any(|i| i.vrf != 0);
        // Ce que des politiques cherchent à l'intérieur : la conf ne devrait pas l'envoyer vers Internet.
        let mut prevues = vec![];
        for p in b.politiques.iter().filter(|p| p.active() && !p.dst_neg && !p.sortie.iter().any(|n| n == "any")) {
            let l = elements(&b.zones, &p.sortie);
            if l.iter().any(|n| *n != SSL) && !l.iter().any(|n| externe(&dehors, n)) {
                prevues.extend(super::lit::adresses(ir, &p.dst).0.into_iter().filter(|v| v.1 - v.0 < 1 << 24));
            }
        }
        let prevues = merge(&prevues);
        let mut bords: Vec<i64> = vec![0, 10 << 24, 11 << 24, 0xAC10 << 16, 0xAC20 << 16, 0xC0A8 << 16, 0xC0A9 << 16];
        for &(a, l) in t.keys().chain(raccorde.iter().map(|x| &x.0)) {
            bords.extend([a, a + taille(l)]);
        }
        bords.extend(prevues.iter().flat_map(|v| [v.0, v.1 + 1]));
        bords.retain(|&x| x <= MAX);
        bords.sort();
        bords.dedup();
        let mut direct: HashMap<(i64, i64), Vec<String>> = HashMap::new();
        raccorde.into_iter().for_each(|(n, i)| direct.entry(n).or_default().push(i));
        let mut cases = vec![];
        for (k, &a) in bords.iter().enumerate() {
            let v = (a, bords.get(k + 1).map_or(MAX, |x| x - 1));
            let prevue = prevues.iter().any(|p| p.0 <= a && a <= p.1);
            let mut c = Case { v, qui: vec![], sur: false, direct: false, defaut: true, interne: prevue || crate::reseau::privee(a), prevue };
            // Une route plus précise qu'un réseau raccordé l'emporte, comme sur l'équipement.
            for l in (0..=32).rev() {
                let n = (net_start(a, l), l);
                if let Some(x) = direct.get(&n) {
                    // Une route de politique passe avant même les réseaux raccordés.
                    let ssl = x.iter().any(|i| i == SSL);
                    (c.qui, c.sur, c.direct, c.defaut) = (x.clone(), ssl || !b.routage_force, ssl || !b.routage_force, false);
                    break;
                }
                if let Some(x) = t.get(&n) {
                    c.defaut = l < LARGE;
                    let inconnu = x.iter().any(Option::is_none) || (l == 0 && sans_defaut && c.interne);
                    c.sur = !flou && !b.routage_force && !inconnu;
                    if !inconnu {
                        c.qui = uniq(x.iter().flatten().cloned());
                    }
                    break;
                }
            }
            cases.push(c);
        }
        Voies { zones: b.zones.clone(), cases, connues: uniq(connues), wans: dehors, mixtes, prevues }
    }
    /// `None` : aucune limite d'interface.
    pub fn derriere(&self, sortie: &[String], permet: bool) -> Option<Derriere> {
        let mut o = Derriere::default();
        let trou = |c: &Case| !c.qui.is_empty() && c.qui.iter().all(|q| q == TROU);
        if sortie.iter().any(|n| n == "any") {
            // Toute interface, mais une route nulle ne mène nulle part.
            if !permet || !self.cases.iter().any(trou) {
                return None;
            }
            for c in &self.cases {
                match (trou(c), c.sur) {
                    (true, true) => {}
                    (true, false) => o.douteuses.push(c.v),
                    _ => o.sures.push(c.v),
                }
            }
            return Some(o.net());
        }
        let l = elements(&self.zones, sortie);
        // Interface sans réseau connu : elle peut mener n'importe où, sauf vers un réseau attribué ailleurs avec certitude.
        let inconnue = sortie.is_empty() || l.iter().any(|n| !self.connues.iter().any(|c| c == n));
        let dedans = l.iter().any(|n| *n != SSL && (!externe(&self.wans, n) || self.mixtes.iter().any(|m| m == n)));
        let dehors = !l.is_empty() && !dedans && !l.contains(&SSL);
        for c in &self.cases {
            let n = c.qui.iter().filter(|q| l.contains(&q.as_str())).count();
            let (tous, un) = (n > 0 && n == c.qui.len(), n > 0);
            // Réseau sans doute interne, que la conf n'atteint que par Internet : une route a pu être oubliée.
            let suspect = c.defaut && c.interne && c.qui.iter().any(|q| externe(&self.wans, q));
            match (permet, c.sur) {
                (true, true) if suspect => {
                    if !un && inconnue {
                        o.douteuses.push(c.v);
                    } else if un || (dedans && c.prevue) {
                        o.prudence.push(c.v);
                    }
                }
                (true, false) if dehors && c.interne && (c.defaut || !tous) => o.prudence.push(c.v),
                (false, true) if suspect => {
                    if un || dedans {
                        o.sures.push(c.v);
                    }
                    if dedans && !tous {
                        o.prudence.push(c.v);
                    }
                }
                (false, false) if tous && !(c.defaut && c.interne) => {
                    o.sures.push(c.v);
                    o.prudence.push(c.v);
                }
                (_, false) => o.douteuses.push(c.v),
                (_, true) if tous => o.sures.push(c.v),
                (_, true) if un || (inconnue && !c.direct && !trou(c)) => o.douteuses.push(c.v),
                _ => {}
            }
        }
        Some(o.net())
    }
    /// Nomme des réseaux tenus pour internes, en peu de mots. `base` : destination de la politique.
    pub fn nommer(&self, l: &[Iv], base: &[Iv]) -> String {
        let blocs: Vec<Iv> = [(10 << 24, 8), (0xAC10 << 16, 12), (0xC0A8 << 16, 16)].iter().map(|&(a, n)| (a, a + taille(n) - 1)).collect();
        let (mut o, mut reste) = (vec![], l.to_vec());
        for b in &blocs {
            let x = inter(&reste, &[*b]);
            if !x.is_empty() && inter(base, &[*b]) == [*b] {
                o.push(format!("{}{}", prefixes(&[*b]).join(", "), if x == [*b] { "" } else { " (hors réseaux des routes)" }));
                reste = inter(&reste, &invert(&[*b]));
            }
        }
        let gros = !o.is_empty();
        o.extend(prefixes(&reste));
        let cites = if gros { prefixes(&inter(&inter(l, &self.prevues), &blocs)) } else { vec![] };
        format!("{}{}", premiers(&o, 8), if cites.is_empty() { String::new() } else { format!(", dont {}", premiers(&cites, 8)) })
    }
    /// Une politique tournée vers l'intérieur cite-t-elle ces adresses ?
    pub fn citees(&self, l: &[Iv]) -> bool {
        !inter(l, &self.prevues).is_empty()
    }
}
impl Derriere {
    fn net(self) -> Self {
        Derriere { sures: merge(&self.sures), douteuses: merge(&self.douteuses), prudence: merge(&self.prudence) }
    }
}

//! Droits réseau : une ACL par politique, une ACL finale qui refuse tout, puis relecture et rejeu.
//!
//! Sur la cible, un flux qu'aucune entrée ne vise est AUTORISÉ : sans l'ACL finale, tout serait ouvert.

use super::lit::{adresses, services, Politique, Sens};
use super::voies::{Derriere, Voies};
use super::premiers;
use crate::modele::{marque, Atom, Ir, Marque};
use crate::outils::*;
use crate::vpn::{inter, reseaux};
use std::fmt::Write;

pub const FINALE: &str = "vpn_refus_final";

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Acte {
    Permet,
    Rejette,
    /// Saute la suite de cette ACL et passe à la suivante.
    Suivante,
}
type Net = Option<(i64, i64)>;
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Entree {
    pub acte: Acte,
    pub src: Net,
    pub dst: Net,
    /// `None` : tous les protocoles. Ports 1 à 65535 : tous.
    pub svc: Option<Atom>,
}
#[derive(Clone, Debug)]
pub struct Acl {
    pub nom: String,
    pub ordre: i64,
    pub entrees: Vec<Entree>,
}

fn l_noms(l: &[String]) -> String {
    premiers(&l.iter().map(|x| super::nom(x)).collect::<Vec<_>>(), 5)
}
/// Seuls TCP et UDP ont une écriture sûre.
fn ecrivable(a: &Atom) -> bool {
    a.p == 6 || a.p == 17
}

/// Entrées qui reprennent une politique. `pools` : adresses données aux postes.
pub fn traduire(ir: &Ir, p: &Politique, voies: &Voies, pools: &[Iv], m: &mut Vec<Marque>) -> Vec<Entree> {
    let permet = p.sens == Sens::Accepte;
    let ((mut src, bs), (mut dst, bd), (mut svc, bv)) = (adresses(ir, &p.src), adresses(ir, &p.dst), services(ir, &p.svc));
    let (mut src_neg, mut dst_neg, mut svc_neg) = (p.src_neg, p.dst_neg, p.svc_neg);
    let manque = |l: &[String], bad: &[String]| l.is_empty() || !bad.is_empty();
    let (ms, md, mv) = (manque(&p.src, &bs), manque(&p.dst, &bd), manque(&p.svc, &bv));
    let dit = |quoi: &str, bad: &[String]| format!("{quoi}{}", if bad.is_empty() { " absent".into() } else { format!(" illisible ({})", l_noms(bad)) });
    let perdus: Vec<String> = [(ms, "source", &bs), (md, "destination", &bd), (mv, "service", &bv)].into_iter().filter(|x| x.0).map(|x| dit(x.1, x.2)).collect();
    if !perdus.is_empty() {
        if permet {
            marque(m, "manual", format!("ACCÈS ÉLARGI : {}, laissé en « any » faute de traduction. À restreindre.", perdus.join(", ")));
            if ms {
                (src, src_neg) = (vec![(0, MAX)], false);
            }
            if md {
                (dst, dst_neg) = (vec![(0, MAX)], false);
            }
            if mv {
                (svc, svc_neg) = (None, false);
            }
        } else if (ms && src_neg) || (md && dst_neg) || (mv && svc_neg) || src.is_empty() || dst.is_empty() || svc.as_ref().is_some_and(Vec::is_empty) {
            marque(m, "manual", format!("ACCÈS ÉLARGI : refus non repris, {}. Tout refuser couperait le reste. À remettre à la main.", perdus.join(", ")));
            return vec![];
        } else {
            marque(m, "manual", format!("ACCÈS ÉLARGI : refus incomplet, {}. Ces éléments ne sont plus refusés.", perdus.join(", ")));
        }
    }
    // L'interface de sortie n'existe pas sur la cible : la destination se réduit à ce qui est derrière elle.
    let base = if dst_neg { vec![(0, MAX)] } else { merge(&dst) };
    let mut reste = base.clone();
    if let Some(d) = voies.derriere(&p.sortie, permet) {
        let vises = if dst_neg { invert(&dst) } else { base.clone() };
        let flou = !inter(&d.douteuses, &vises).is_empty();
        let prudence = inter(&d.prudence, &vises);
        let ou = format!("« {} »", if p.sortie.is_empty() { "non indiquée".into() } else { l_noms(&p.sortie) });
        reste = inter(&base, &if permet && flou { merge(&[d.sures, d.douteuses].concat()) } else { d.sures });
        if flou {
            marque(m, "manual", if permet {
                format!("ACCÈS ÉLARGI : interface de sortie {ou}, la conf ne dit pas tout ce qu'il y a derrière. Les adresses douteuses restent ouvertes. À restreindre.")
            } else {
                format!("ACCÈS ÉLARGI : refus limité à l'interface de sortie {ou}, la conf ne dit pas tout ce qu'il y a derrière. Il n'est pas écrit pour les réseaux douteux. À compléter.")
            });
        }
        if !prudence.is_empty() {
            let quoi = voies.nommer(&prudence, &vises);
            if permet {
                // Un réseau cité quelque part a plus de chances d'exister qu'une plage privée entière.
                let sev = if vises != [(0, MAX)] || voies.citees(&prudence) { "manual" } else { "verify" };
                marque(m, sev, format!("Accès fermé par prudence vers {quoi} : aucune route sûre de la conf n'y mène, sauf vers Internet. C'est peut-être un réseau interne. Si cet accès est voulu, l'ajouter à la main dans l'ACL."));
            } else {
                marque(m, "verify", format!("Refus écrit aussi, par prudence, pour {quoi} : la conf ne dit pas avec certitude par où l'atteindre. S'il coupe un accès voulu, le réduire à la main."));
            }
        }
        if inter(&reste, &vises).is_empty() {
            if !flou && prudence.is_empty() {
                marque(m, "verify", format!("Aucune adresse visée ne se trouve derrière l'interface de sortie {ou}, d'après les routes de la conf : la politique ne servait pas, aucune ACL."));
            }
            return vec![];
        }
        if reste != base && !flou {
            marque(m, "verify", if p.sortie.iter().any(|n| n == "any") {
                "Destination réduite : les réseaux d'une route nulle (blackhole) n'étaient pas joignables.".into()
            } else {
                format!("Destination réduite à ce qui est derrière l'interface de sortie {ou}, d'après les réseaux raccordés et les routes de la conf.")
            });
        }
    }
    let mut o = vec![];
    // Une exclusion ne refuse rien : elle passe la main à la politique suivante.
    let saut = |src: Net, dst: Net, svc: Option<Atom>| Entree { acte: Acte::Suivante, src, dst, svc };
    let nets = |l: &[Iv]| l.iter().flat_map(|&v| reseaux(v)).collect::<Vec<_>>();
    if src_neg {
        o.extend(nets(&src).into_iter().map(|n| saut(Some(n), None, None)));
    }
    if dst_neg {
        o.extend(nets(&dst).into_iter().map(|n| saut(None, Some(n), None)));
    }
    if svc_neg {
        match &svc {
            None => {
                marque(m, "info", "Tout service exclu : ne vise aucun trafic, aucune ACL.");
                return vec![];
            }
            Some(l) => {
                let hors: Vec<String> = l.iter().filter(|a| !ecrivable(a)).map(Atom::nom).collect();
                if !hors.is_empty() {
                    marque(m, "manual", if permet { format!("ACCÈS ÉLARGI : exclusion de service non reprise pour {}, à ajouter à la main dans l'ACL.", premiers(&hors, 5)) } else { format!("Refus étendu à {} : exclusion de service à ajouter à la main dans l'ACL.", premiers(&hors, 5)) });
                }
                o.extend(l.iter().filter(|a| ecrivable(a)).map(|a| saut(None, None, Some(*a))));
            }
        }
    }
    // Le plus court des deux : la liste des réseaux, ou tout sauf les autres.
    if reste != base {
        let hors: Vec<_> = nets(&inter(&base, &invert(&reste)));
        if hors.len() + nets(&base).len() < nets(&reste).len() {
            o.extend(hors.into_iter().map(|n| saut(None, Some(n), None)));
            reste = base;
        }
    }
    let tout = |l: &[Iv]| l == [(0, MAX)];
    let couvre = !pools.is_empty() && pools.iter().all(|p| src.iter().any(|s| s.0 <= p.0 && s.1 >= p.1));
    let cote = |l: &[Iv], libre: bool| -> Vec<Net> { if libre || tout(l) { vec![None] } else { nets(l).into_iter().map(Some).collect() } };
    let (cs, cd) = (cote(&src, src_neg || couvre), cote(&reste, false));
    let cv: Vec<Option<Atom>> = match &svc {
        Some(l) if !svc_neg => {
            let hors: Vec<String> = l.iter().filter(|a| !ecrivable(a)).map(Atom::nom).collect();
            if !hors.is_empty() {
                let quoi = premiers(&hors, 5);
                marque(m, "manual", if permet { format!("Service {quoi} : non écrit dans l'ACL, donc refusé. À ajouter à la main dans l'interface (Access > Access Control Lists).") } else { format!("ACCÈS ÉLARGI : refus de {quoi} non écrit dans l'ACL, à ajouter à la main dans l'interface (Access > Access Control Lists).") });
            }
            l.iter().filter(|a| ecrivable(a)).map(|a| Some(*a)).collect()
        }
        _ => vec![None],
    };
    let acte = if permet { Acte::Permet } else { Acte::Rejette };
    let debut = o.len();
    for &src in &cs {
        for &dst in &cd {
            o.extend(cv.iter().map(|&svc| Entree { acte, src, dst, svc }));
        }
    }
    if o.len() == debut {
        if m.is_empty() {
            marque(m, "info", "Ne vise aucun trafic dans la source : aucune ACL.");
        }
        return vec![];
    }
    if o.len() > 500 {
        marque(m, "verify", format!("ACL de {} entrées : vérifier que l'équipement l'accepte, sinon regrouper des réseaux.", o.len()));
    }
    o
}

pub fn ecrire(a: &Acl) -> String {
    let mut t = format!("apm acl /Common/{} {{\n    acl-order {}\n    entries {{\n", a.nom, a.ordre);
    for e in &a.entrees {
        let _ = write!(t, "        {{\n            action {}\n", match e.acte { Acte::Permet => "allow", Acte::Rejette => "reject", Acte::Suivante => "continue" });
        for (k, n) in [("src-subnet", e.src), ("dst-subnet", e.dst)] {
            if let Some((a, l)) = n {
                let _ = writeln!(t, "            {k} {}/{l}", n2ip(a));
            }
        }
        if let Some(s) = e.svc {
            if (s.a, s.b) != (1, 65535) {
                let _ = write!(t, "            dst-start-port {}\n            dst-end-port {}\n", s.a, s.b);
            }
            let _ = writeln!(t, "            protocol {}", s.p);
        }
        t.push_str("            log packet\n        }\n");
    }
    t.push_str("    }\n    type static\n}\n");
    t
}

/* ---------- relecture ---------- */

/// Entrée en cours de lecture : protocole, premier et dernier port.
type Lue = (Entree, i64, i64, i64);

/// Relit les ACL du fichier produit, sans rien reprendre de ce qui a servi à l'écrire.
pub fn relire(conf: &str) -> Result<Vec<Acl>, String> {
    let (mut o, mut acl, mut e): (Vec<Acl>, Option<Acl>, Option<Lue>) = (vec![], None, None);
    for l in conf.lines() {
        if let Some(n) = l.strip_prefix("apm acl /Common/") {
            acl = Some(Acl { nom: n.trim_end_matches(" {").into(), ordre: -1, entrees: vec![] });
            continue;
        }
        let Some(a) = acl.as_mut() else { continue };
        if l == "}" {
            o.extend(acl.take());
            continue;
        }
        let m: Vec<&str> = l.split_whitespace().collect();
        let n = |s: &str| num(s).ok_or(format!("valeur illisible dans l'ACL {}", a.nom));
        match (m.as_slice(), &mut e) {
            (["acl-order", x], None) => a.ordre = n(x)?,
            (["entries", "{"] | ["type", "static"], None) => {}
            (["{"], None) => e = Some((Entree { acte: Acte::Permet, src: None, dst: None, svc: None }, 0, 0, 0)),
            (["}"], Some((x, p, d, f))) => {
                if *p > 0 {
                    x.svc = Some(Atom::new(*p, if *d == 0 { 1 } else { *d }, if *f == 0 { 65535 } else { *f }));
                } else if *d > 0 || *f > 0 {
                    return Err(format!("ports sans protocole dans l'ACL {}", a.nom));
                }
                a.entrees.push(*x);
                e = None;
            }
            (["}"], None) => {}
            (["action", x], Some(y)) => y.0.acte = match *x { "allow" => Acte::Permet, "reject" => Acte::Rejette, "continue" => Acte::Suivante, _ => return Err(format!("action inconnue dans l'ACL {}", a.nom)) },
            (["src-subnet", x], Some(y)) => y.0.src = Some(cidr(x).ok_or("réseau illisible dans une ACL")?),
            (["dst-subnet", x], Some(y)) => y.0.dst = Some(cidr(x).ok_or("réseau illisible dans une ACL")?),
            (["dst-start-port", x], Some(y)) => y.2 = n(x)?,
            (["dst-end-port", x], Some(y)) => y.3 = n(x)?,
            (["protocol", x], Some(y)) => y.1 = n(x)?,
            (["log", _], Some(_)) => {}
            _ => return Err(format!("ligne inattendue dans l'ACL {}", a.nom)),
        }
    }
    o.sort_by_key(|a| a.ordre);
    if o.windows(2).any(|w| w[0].ordre == w[1].ordre) {
        return Err("deux ACL ont le même ordre".into());
    }
    match o.last() {
        Some(a) if a.nom == FINALE && a.entrees == [Entree { acte: Acte::Rejette, src: None, dst: None, svc: None }] => Ok(o),
        _ => Err("l'ACL finale qui refuse tout manque ou n'est pas la dernière".into()),
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Flux {
    pub src: i64,
    pub dst: i64,
    pub p: i64,
    pub port: i64,
}
impl Flux {
    pub fn texte(&self) -> String {
        let s = if self.p == 6 || self.p == 17 { format!("{}/{}", crate::modele::pname(self.p).unwrap_or(""), self.port) } else { format!("protocole {}", self.p) };
        format!("{} vers {}, {s}", n2ip(self.src), n2ip(self.dst))
    }
}
/// Ce que la cible fait de ce flux : passe ou non, et l'ACL qui décide. Sans correspondance, il PASSE.
pub fn apres<'a>(acls: &'a [Acl], siennes: &[String], f: &Flux) -> (bool, Option<&'a str>) {
    let dans = |n: Net, a: i64| n.is_none_or(|(d, l)| net_start(d, l) == net_start(a, l));
    for a in acls.iter().filter(|a| siennes.contains(&a.nom)) {
        for e in &a.entrees {
            if dans(e.src, f.src) && dans(e.dst, f.dst) && e.svc.is_none_or(|s| s.p == f.p && s.a <= f.port && f.port <= s.b) {
                match e.acte {
                    Acte::Permet => return (true, Some(&a.nom)),
                    Acte::Rejette => return (false, Some(&a.nom)),
                    Acte::Suivante => break,
                }
            }
        }
    }
    (true, None)
}

/// Une politique, prête à être rejouée. Un élément illisible reste inconnu.
pub struct Origine {
    src: (Vec<Iv>, bool),
    dst: (Vec<Iv>, bool),
    svc: (Option<Vec<Atom>>, bool),
    neg: [bool; 3],
    /// Adresses derrière l'interface de sortie. `None` : aucune limite.
    ou: Option<Derriere>,
}
impl Origine {
    pub fn new(ir: &Ir, p: &Politique, voies: &Voies) -> Self {
        let ((s, bs), (d, bd), (v, bv)) = (adresses(ir, &p.src), adresses(ir, &p.dst), services(ir, &p.svc));
        Origine { src: (s, p.src.is_empty() || !bs.is_empty()), dst: (d, p.dst.is_empty() || !bd.is_empty()), svc: (v, p.svc.is_empty() || !bv.is_empty()), neg: [p.src_neg, p.dst_neg, p.svc_neg], ou: voies.derriere(&p.sortie, p.sens == Sens::Accepte) }
    }
    /// `None` : le fichier lu ne permet pas de le dire.
    pub fn vise(&self, f: &Flux) -> Option<bool> {
        let ip = |x: &(Vec<Iv>, bool), a: i64, neg: bool| if x.0.iter().any(|v| v.0 <= a && a <= v.1) { Some(!neg) } else if x.1 { None } else { Some(neg) };
        let v = match &self.svc.0 {
            None => Some(!self.neg[2]),
            // Hors TCP et UDP, les « ports » d'un service sont un type ICMP.
            Some(l) if l.iter().any(|s| s.p == f.p && s.a <= f.port && f.port <= s.b) => Some(!self.neg[2]),
            _ if self.svc.1 => None,
            _ => Some(self.neg[2]),
        };
        let a = |l: &[Iv]| l.iter().any(|v| v.0 <= f.dst && f.dst <= v.1);
        let ou = self.ou.as_ref().map_or(Some(true), |d| if a(&d.sures) { Some(true) } else if a(&d.douteuses) { None } else { Some(false) });
        let l = [ip(&self.src, f.src, self.neg[0]), ip(&self.dst, f.dst, self.neg[1]), v, ou];
        if l.contains(&Some(false)) { Some(false) } else if l.contains(&None) { None } else { Some(true) }
    }
}
/// Bornes à essayer pour des intervalles : premier, dernier, et voisins de chaque côté.
pub fn bornes(l: &[Iv], min: i64, max: i64) -> Vec<i64> {
    let mut o: Vec<i64> = l.iter().flat_map(|v| [v.0, v.1, v.0 - 1, v.1 + 1]).filter(|&x| x >= min && x <= max).collect();
    o.sort();
    o.dedup();
    o
}

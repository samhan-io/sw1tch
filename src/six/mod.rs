//! IPv6 : une couche à part, à côté du modèle IPv4.
//!
//! Un paquet est IPv4 ou IPv6, jamais les deux. Trier les règles par famille, en gardant leur ordre, donne
//! donc deux politiques exactes et indépendantes. `Ir::six` vaut `None` quand la conf n'a pas d'IPv6 à
//! convertir : aucun code d'ici ne tourne alors, et la sortie ne change pas.
//!
//! Deux principes. Une liste vidée par le tri ne devient jamais « any ». Ce qui est illisible en IPv6
//! n'élargit que la partie IPv6, et le rapport le dit.

pub mod compare;
pub mod ecrit_fgt;
pub mod ecrit_sns;
pub mod lit_fgt;
pub mod lit_panos;
pub mod lit_pf;
pub mod lit_sns;
pub mod modele;
pub mod outils;
pub mod verif;

pub use modele::*;
pub use outils::*;

use crate::modele::*;
use crate::outils::{clean, premiers, uniq, Carte, Ens};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

pub const ICMP6: i64 = 58;
/// Raison posée dans `Ir::addr` sur un objet qui n'a qu'une adresse IPv6 : il n'est pas illisible, il est absent d'IPv4.
pub const ADRESSE_V6: &str = "objet IPv6 seul";
/// La même chose dans `Ir::svc`, pour un service ICMPv6 de FortiGate.
pub const SERVICE_V6: &str = "protocole « ICMP6 »";

/* ---------- tri entre les deux familles ---------- */

/// Ce qu'une liste devient dans une famille.
#[derive(Clone, Debug, PartialEq)]
pub enum Part {
    /// Rien dans cette famille : la règle n'y existe pas. Surtout pas « any ».
    Absente,
    /// Noms à garder, avec la négation d'origine.
    Reste(Vec<String>),
    /// Tout, sans négation.
    Tout,
    /// Noms à garder, dont au moins un ne se lit pas. Vide : la liste l'était déjà.
    /// `Ir::completer` et `completer6` décident de la suite et la signalent.
    Illisible(Vec<String>),
}
impl Part {
    /// Liste et négation à mettre dans la règle. `None` : pas de règle dans cette famille.
    pub fn cote(self, nie: bool) -> Option<(Vec<String>, bool)> {
        match self {
            Part::Absente => None,
            Part::Tout => Some((vec!["any".into()], false)),
            Part::Reste(l) | Part::Illisible(l) => Some((l, nie)),
        }
    }
}

enum Feuille {
    Tout,
    Bonne,
    /// Lisible, mais dans l'autre famille seulement.
    Autre,
    Mauvaise(String),
}
/// Contenu d'un nom dans une famille, groupes ouverts.
#[derive(Default)]
struct Vu {
    tout: bool,
    bons: usize,
    autres: usize,
    mauvais: Vec<String>,
}
struct Tri<'a> {
    ir: &'a Ir,
    six: &'a Ir6,
    v6: bool,
    svc: bool,
}
impl Tri<'_> {
    fn groupe(&self, n: &str) -> Option<&Groupe> {
        let (a, b) = if self.svc { (&self.ir.sgrp, &self.six.sgrp) } else { (&self.ir.agrp, &self.six.agrp) };
        let (sien, autre) = if self.v6 { (b, a) } else { (a, b) };
        // Un FortiGate peut donner le même nom à un objet d'une famille et à un groupe de l'autre : le sien passe devant.
        let objet = if self.svc { if self.v6 { self.six.svc.has(n) } else { self.ir.svc.has(n) } } else if self.v6 { self.six.addr.has(n) } else { self.ir.addr.has(n) };
        sien.get(n).or_else(|| autre.get(n).filter(|_| !objet))
    }
    fn adresse(&self, n: &str) -> Feuille {
        let absent = || Feuille::Mauvaise(format!("{n} (absent)"));
        let mal = |w: &str| Feuille::Mauvaise(format!("{n} ({w})"));
        let (quatre, six) = (self.ir.addr.get(n).map(|o| &o.genre), self.six.addr.get(n).map(|o| &o.genre));
        if n == "any" {
            return Feuille::Tout;
        }
        if n == "internet" {
            return Feuille::Bonne;
        }
        if self.v6 {
            return match (six, quatre) {
                (Some(Genre6::Bad(w)), _) => mal(w),
                (Some(_), _) | (None, Some(Genre::Fqdn(_))) => Feuille::Bonne,
                (None, Some(Genre::Ip(..))) => Feuille::Autre,
                (None, Some(Genre::Bad(w))) => mal(w),
                (None, None) => absent(),
            };
        }
        match (quatre, six) {
            (Some(Genre::Bad(w)), _) if w == ADRESSE_V6 => Feuille::Autre,
            (Some(Genre::Bad(w)), _) => mal(w),
            (Some(_), _) => Feuille::Bonne,
            (None, Some(Genre6::Bad(w))) => mal(w),
            (None, Some(_)) => Feuille::Autre,
            (None, None) => absent(),
        }
    }
    fn service(&self, n: &str) -> Feuille {
        if n == "any" {
            return Feuille::Tout;
        }
        let (quatre, six) = (self.ir.svc.get(n), self.six.svc.get(n));
        // Un service propre à IPv6 reste dans `Ir::svc`, avec sa raison : il y est déjà signalé quand il ne sert pas.
        let propre = quatre.is_some_and(|s| s.why.as_deref() == Some(SERVICE_V6));
        let quatre = quatre.filter(|_| !propre);
        let (sien, autre) = if self.v6 { (six, quatre) } else { (quatre, None) };
        for s in [sien, autre].into_iter().flatten() {
            if let Some(w) = &s.why {
                return Feuille::Mauvaise(format!("{n} ({w})"));
            }
            if s.vide() {
                return Feuille::Mauvaise(format!("{n} (aucun port)"));
            }
        }
        // Sur un FortiGate, ICMPv6 a son propre type de service : un numéro 58 est un protocole IPv4 comme un autre.
        let refuse = if self.v6 { 1 } else if self.ir.fgt { -1 } else { ICMP6 };
        let mut lus = [sien, autre].into_iter().flatten().peekable();
        if lus.peek().is_none() {
            let d_ailleurs = !self.v6 && (propre || six.is_some_and(|s| s.atoms.as_ref().is_some_and(|a| a.iter().all(|a| a.p == ICMP6))));
            return if d_ailleurs { Feuille::Autre } else { Feuille::Mauvaise(format!("{n} (absent)")) };
        }
        if lus.any(|s| s.atoms.as_ref().is_none_or(|a| a.iter().any(|a| a.p != refuse))) { Feuille::Bonne } else { Feuille::Autre }
    }
    fn rec(&self, n: &str, vus: &mut HashSet<String>, o: &mut Vu) {
        if let Some(g) = self.groupe(n) {
            if vus.insert(n.into()) {
                if g.members.is_empty() {
                    o.mauvais.push(format!("{n} (groupe vide)"));
                }
                g.members.iter().for_each(|m| self.rec(m, vus, o));
            }
            return;
        }
        match if self.svc { self.service(n) } else { self.adresse(n) } {
            Feuille::Tout => (o.tout, o.bons) = (true, o.bons + 1),
            Feuille::Bonne => o.bons += 1,
            Feuille::Autre => o.autres += 1,
            Feuille::Mauvaise(m) => o.mauvais.push(m),
        }
    }
    fn voir(&self, n: &str) -> Vu {
        let mut o = Vu::default();
        self.rec(n, &mut HashSet::new(), &mut o);
        if o.bons + o.autres == 0 && o.mauvais.is_empty() {
            // Des groupes qui ne se contiennent qu'eux-mêmes.
            o.mauvais.push(format!("{n} (groupe vide)"));
        }
        o
    }
    /// Services lisibles, puis les autres. Un groupe qui a des deux est ouvert, les autres gardent leur nom.
    fn partage(&self, noms: &[String]) -> (Vec<String>, Vec<String>) {
        fn rec(t: &Tri, n: &str, vus: &mut HashSet<String>, o: &mut (Vec<String>, Vec<String>)) {
            let v = t.voir(n);
            if v.mauvais.is_empty() {
                if v.bons > 0 {
                    o.0.push(n.into());
                }
            } else if let Some(g) = t.groupe(n).filter(|_| v.bons > 0) {
                if vus.insert(n.into()) {
                    g.members.iter().for_each(|m| rec(t, m, vus, o));
                }
            } else {
                o.1.push(n.into());
            }
        }
        let (mut o, mut vus) = ((vec![], vec![]), HashSet::new());
        noms.iter().for_each(|n| rec(self, n, &mut vus, &mut o));
        (uniq(o.0), uniq(o.1))
    }
    fn liste(&self, noms: &[String], nie: bool) -> Part {
        if noms.is_empty() {
            return Part::Illisible(vec![]);
        }
        let vus: Vec<(&String, Vu)> = noms.iter().map(|n| (n, self.voir(n))).collect();
        if vus.iter().any(|v| v.1.tout) {
            // « Tout sauf tout » ne vise rien : la négation reste.
            return if nie { Part::Reste(vec!["any".into()]) } else { Part::Tout };
        }
        let gardes: Vec<String> = vus.iter().filter(|v| v.1.bons > 0 || !v.1.mauvais.is_empty()).map(|v| v.0.clone()).collect();
        if vus.iter().any(|v| !v.1.mauvais.is_empty()) {
            Part::Illisible(gardes)
        } else if !gardes.is_empty() {
            Part::Reste(gardes)
        } else if nie {
            Part::Tout
        } else {
            Part::Absente
        }
    }
}

/// Part d'une source ou d'une destination dans une famille. `nie` : la règle vise tout sauf cette liste.
/// Un nom DNS vaut dans les deux familles. Un groupe est gardé s'il y a au moins un membre : voir `separer_groupes`.
pub fn projeter(ir: &Ir, six: &Ir6, noms: &[String], nie: bool, v6: bool) -> Part {
    Tri { ir, six, v6, svc: false }.liste(noms, nie)
}
/// Part d'une liste de services dans une famille : ICMP en IPv4 seul, ICMPv6 en IPv6 seul, le reste dans les deux.
pub fn projeter_svc(ir: &Ir, six: &Ir6, noms: &[String], v6: bool) -> Part {
    Tri { ir, six, v6, svc: true }.liste(noms, false)
}
/// Partage chaque groupe de `Ir::agrp` (ou `Ir::sgrp`) entre les deux familles, sous le même nom.
/// Un groupe sans membre dans une famille n'y existe plus. Un groupe vide dès l'origine reste dans les deux.
/// Pas pour les adresses d'un FortiGate : `addrgrp` et `addrgrp6` y sont déjà séparés.
pub fn separer_groupes(ir: &mut Ir, six: &mut Ir6, svc: bool) {
    let (lu, autre) = (&*ir, &*six);
    let source = if svc { &lu.sgrp } else { &lu.agrp };
    let part = |v6: bool| {
        let t = Tri { ir: lu, six: autre, v6, svc };
        let mut o: Carte<Groupe> = Carte::new();
        for (n, g) in source.iter() {
            let dedans = |n: &str| { let v = t.voir(n); v.bons > 0 || !v.mauvais.is_empty() };
            if dedans(n) {
                o.set(n, Groupe { members: g.members.iter().filter(|m| dedans(m)).cloned().collect(), comment: g.comment.clone() });
            }
        }
        o
    };
    let (quatre, lus) = (part(false), part(true));
    let (a, b) = if svc { (&mut ir.sgrp, &mut six.sgrp) } else { (&mut ir.agrp, &mut six.agrp) };
    *a = quatre;
    for (n, g) in lus.iter() {
        // Groupe en IPv4, objet simple en IPv6 (réseau d'une interface) : l'objet suffit, un groupe vide le cacherait.
        let objet = if svc { six.svc.has(n) } else { six.addr.has(n) };
        if !b.has(n) && !objet {
            b.set(n, g.clone());
        }
    }
}

/// Familles auxquelles une règle s'applique, d'après la règle elle-même (`ipprotocol` de pfSense).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Famille {
    V4,
    V6,
    Deux,
}
/// Partage entre les deux familles une conf lue d'un seul bloc (Stormshield, pfSense, OPNsense, Palo Alto), et remplit `ir.six`.
///
/// En entrée, `ir.rules` a toutes les règles, dans l'ordre et avec leurs listes d'origine ; `six` a l'état, les
/// objets, les services, les interfaces et les routes, mais aucune règle. En sortie, chaque règle est dans `ir.rules`,
/// dans `ir.six.rules` ou dans les deux, sous le même identifiant. Le NAT ne garde que sa part IPv4.
/// Sans interface, route ni règle IPv6, `ir` reste intact et `ir.six` vaut `None`.
///
/// À appeler avant `Ir::verifier_refs`.
pub fn separer(ir: &mut Ir, mut six: Ir6, famille: impl Fn(&Regle) -> Famille) {
    debug_assert!(six.rules.is_empty());
    let cite = |r: &Regle| famille(r) == Famille::V6 || cite_six(ir, &six, &r.src, &r.dst, &r.svc);
    if six.ifaces.is_empty() && six.routes.is_empty() && !ir.rules.iter().any(cite) {
        return;
    }
    six.lues = ir.rules.len();
    let regles = std::mem::take(&mut ir.rules);
    let (mut rangs, mut gardees, mut nulles) = (vec![], vec![], vec![]);
    for r in regles {
        let f = famille(&r);
        let part = |v6: bool| {
            let (s, d) = (projeter(ir, &six, &r.src, r.src_neg, v6).cote(r.src_neg)?, projeter(ir, &six, &r.dst, r.dst_neg, v6).cote(r.dst_neg)?);
            Some((s, d, projeter_svc(ir, &six, &r.svc, v6).cote(false)?.0))
        };
        // La règle propre à une redirection ne vaut que pour l'adresse IPv4 publiée.
        let seize = part(true).filter(|_| f != Famille::V4 && !matches!(r.lien, Lien::Vip(_)));
        let quatre = part(false).filter(|_| f != Famille::V6);
        if seize.is_none() && quatre.is_none() {
            nulles.push(r.id.clone());
        }
        if let Some((s, d, svc)) = seize {
            six.rules.push(Regle6::new(Regle { svc, lien: Lien::Libre, chemins: vec![], ..r.clone() }, s, d));
        }
        rangs.push(quatre.is_some().then_some(gardees.len()));
        if let Some(((src, src_neg), (dst, dst_neg), svc)) = quatre {
            gardees.push(Regle { src, src_neg, dst, dst_neg, svc, ..r });
        }
    }
    ir.rules = gardees;
    if !nulles.is_empty() {
        ir.point("verify", "IPv6", format!("Règles non écrites, car elles ne visent aucun trafic (source, destination et service n'ont aucune famille d'adresses en commun) : {}.", premiers(&nulles, 12)));
    }
    let (mut nats, mut perdus) = (vec![], vec![]);
    for n in std::mem::take(&mut ir.nats) {
        let (s, d) = (projeter(ir, &six, &n.src, n.src_neg, false).cote(n.src_neg), projeter(ir, &six, &n.dst, n.dst_neg, false).cote(n.dst_neg));
        let regle = n.regle.map(|k| rangs.get(k).copied().flatten());
        match (s, d, projeter_svc(ir, &six, &n.svc, false).cote(false)) {
            (Some((src, src_neg)), Some((dst, dst_neg)), Some((svc, _))) if regle != Some(None) => nats.push(Regle { src, src_neg, dst, dst_neg, svc, regle: regle.flatten(), ..n }),
            _ => perdus.push(n.id),
        }
    }
    ir.nats = nats;
    if !perdus.is_empty() {
        ir.point("manual", "IPv6", format!("NAT limité à IPv6, non repris : {}.", premiers(&uniq(perdus), 12)));
    }
    separer_groupes(ir, &mut six, false);
    separer_groupes(ir, &mut six, true);
    ir.six = Some(Box::new(six));
}
/// Vrai si une de ces listes nomme un élément IPv6. Un « any » ou un nom DNS ne suffit pas.
fn cite_six(ir: &Ir, six: &Ir6, src: &[String], dst: &[String], svc: &[String]) -> bool {
    fn rec(g: [&Carte<Groupe>; 2], n: &str, vus: &mut HashSet<String>, f: &dyn Fn(&str) -> bool) -> bool {
        f(n) || (vus.insert(n.into()) && g.iter().filter_map(|g| g.get(n)).flat_map(|g| &g.members).any(|m| rec(g, m, vus, f)))
    }
    let adresse = |n: &str| six.addr.get(n).is_some_and(|o| !matches!(o.genre, Genre6::Fqdn(_))) || ir.addr.get(n).is_some_and(|o| o.genre == Genre::Bad(ADRESSE_V6.into()));
    let icmp6 = |s: &Svc| s.atoms.as_ref().is_some_and(|a| a.iter().any(|a| a.p == ICMP6));
    let service = |n: &str| six.svc.has(n) || ir.svc.get(n).is_some_and(|s| s.why.as_deref() == Some(SERVICE_V6) || icmp6(s));
    src.iter().chain(dst).any(|n| rec([&ir.agrp, &six.agrp], n, &mut HashSet::new(), &adresse)) || svc.iter().any(|n| rec([&ir.sgrp, &six.sgrp], n, &mut HashSet::new(), &service))
}

/* ---------- ce qui ne se traduit pas ---------- */

/// Joue `f` avec les règles IPv6 à la suite des règles IPv4, pour un traitement qui ne regarde ni l'ordre ni les
/// adresses. `f` ne doit ni ajouter ni retirer de règle.
pub(crate) fn avec_bases(ir: &mut Ir, f: impl FnOnce(&mut Ir)) {
    let Some(mut six) = ir.six.take() else { return f(ir) };
    let n = ir.rules.len();
    ir.rules.extend(six.rules.iter_mut().map(|r| std::mem::take(&mut r.base)));
    f(ir);
    assert_eq!(ir.rules.len(), n + six.rules.len(), "règle ajoutée ou retirée");
    for (r, b) in six.rules.iter_mut().zip(ir.rules.split_off(n)) {
        r.base = b;
    }
    ir.six = Some(six);
}

/// Même rôle que `Ir::completer`, pour les règles IPv6. Pose aussi les remarques de `Ir::verifier_refs`, et applique
/// l'état d'IPv6 : la lecture donne `etat` et toutes ses règles, sans rien écarter elle-même. `Inactif` : aucune
/// autorisation n'est gardée. `Doute` : seules restent celles qui nomment un objet ou un service IPv6. Les blocages restent toujours.
///
/// Ne touche à aucune règle IPv4.
pub fn completer6(ir: &mut Ir) {
    let Some(mut six) = ir.six.take() else { return };
    trier_selon_etat(ir, &mut six);
    let nies = nier_internet(ir, &mut six);
    let inconnus = internes_inconnus(ir, &six);
    let mut regles = std::mem::take(&mut six.rules);
    for (k, r) in regles.iter_mut().enumerate() {
        sans_tunnel(ir, r);
        if r.base.route.is_some() {
            r.base.flag("verify", "Chemin imposé par la règle (objet routeur) non repris en IPv6 : ce trafic suit la table de routage.");
        }
        completer_regle(ir, &six, r);
        for (nie, nom) in [(nies.get(k).is_some_and(|x| x.0), "source"), (nies.get(k).is_some_and(|x| x.1), "destination")] {
            if nie {
                let par = if nom == "source" { r.base.sif.clone() } else { r.base.dif.clone() };
                douter(r, nom, true, &par, &inconnus);
            }
        }
    }
    six.rules = regles;
    ir.six = Some(six);
}
fn trier_selon_etat(ir: &mut Ir, six: &mut Ir6) {
    if six.etat == Etat6::Actif {
        return;
    }
    let inactif = six.etat == Etat6::Inactif;
    let (gardees, otees): (Vec<Regle6>, Vec<Regle6>) = std::mem::take(&mut six.rules).into_iter().partition(|r| !r.base.pass || (!inactif && cite_six(ir, six, &r.src, &r.dst, &r.base.svc)));
    six.rules = gardees;
    let pourquoi = if six.pourquoi.is_empty() { String::new() } else { format!(" ({})", clean(&six.pourquoi)) };
    let liste = |l: &[String]| format!("{}{}", premiers(l, 20), if l.len() > 20 { format!(" et {} autre(s)", l.len() - 20) } else { String::new() });
    if inactif {
        let noms: Vec<String> = otees.iter().map(|r| r.base.id.clone()).collect();
        let suite = if noms.is_empty() { String::new() } else { format!(" Règles concernées : {}.", liste(&noms)) };
        ir.point("verify", "IPv6", format!("IPv6 ne passait pas sur le pare-feu lu{pourquoi} : aucune autorisation IPv6 n'est écrite.{suite}"));
    } else {
        // Une règle d'origine peut en donner plusieurs, « 3.1 » et « 3.2 », pas forcément découpées pareil dans les deux familles.
        let origine = |id: &str| id.split('.').next().unwrap_or("").to_string();
        let ecrites: HashSet<String> = ir.rules.iter().map(|r| origine(&r.id)).collect();
        let (quatre, nulles): (Vec<String>, Vec<String>) = otees.iter().map(|r| r.base.id.clone()).partition(|id| ecrites.contains(&origine(id)));
        if !quatre.is_empty() {
            ir.point("manual", "IPv6", format!("La conf lue ne dit pas si IPv6 passait{pourquoi}. Ces autorisations ne citent aucune adresse IPv6 et ne sont écrites que pour IPv4 : {}. Si elles servaient aussi en IPv6, les ajouter à la main.", liste(&quatre)));
        }
        if !nulles.is_empty() {
            ir.point("manual", "IPv6", format!("La conf lue ne dit pas si IPv6 passait{pourquoi}. Ces autorisations ne valent que pour IPv6, sans citer d'adresse, et ne sont pas écrites du tout : {}. Si elles servaient, les ajouter à la main.", liste(&nulles)));
        }
    }
}
/// Interfaces internes dont le réseau IPv6 n'est pas connu. « internet » est défini sans elles.
pub(crate) fn internes_inconnus(ir: &Ir, six: &Ir6) -> Vec<String> {
    let inconnu = |n: &String, i: &Iface| match six.ifaces.get(n) {
        // Une interface sans rien de lu a perdu une adresse illisible.
        Some(x) => x.auto.is_some() || (x.adresses.is_empty() && x.notes.is_empty()) || x.notes.iter().any(|m| ["illisible", "non comprise", "annoncé sans adresse", "préfixes délégués"].iter().any(|t| m.contains(t))),
        None => i.ipv6,
    };
    let illisible = |n: &String, i: &Iface| ir.issues.iter().any(|p| p.msg.starts_with("Adresse IPv6 « ") && p.msg.contains("illisible") && (p.lieu == format!("Interface {n}") || (!i.alias.is_empty() && p.lieu == format!("Interface {}", i.alias))));
    ir.ifaces.iter().filter(|(n, i)| !i.wan && !i.off && (inconnu(n, i) || illisible(n, i))).map(|x| x.0.clone()).collect()
}
/// « internet » est écrit comme « tout sauf les réseaux internes connus » : dit ce que valent les réseaux `inconnus`.
/// `par` : interfaces de la règle de ce côté. Vide : toutes. Un réseau qui n'est derrière aucune d'elles n'est ni ouvert ni perdu.
pub(crate) fn douter(r: &mut Regle6, nom: &str, nie: bool, par: &[String], inconnus: &[String]) {
    if inconnus.is_empty() || r.base.vide {
        return;
    }
    let vus: Vec<String> = inconnus.iter().filter(|n| par.is_empty() || par.contains(n)).cloned().collect();
    let atteint = !vus.is_empty();
    let l = premiers(if atteint { &vus } else { inconnus }, 5);
    match (r.base.pass, nie) {
        (_, true) if !atteint => {}
        (true, false) if atteint => {
            r.base.flag("manual", format!("ACCÈS ÉLARGI : « internet » en {nom} compte comme externe le réseau de {l}, dont l'adresse IPv6 n'est pas connue. La règle ouvre donc ce réseau interne. À restreindre."));
            r.base.effet = "Accès élargi";
        }
        (false, true) => {
            r.base.flag("manual", format!("Blocage incomplet : « tout sauf internet » en {nom} ne couvre pas le réseau de {l}, dont l'adresse IPv6 n'est pas connue. À bloquer à la main."));
            r.base.effet = "Blocage incomplet";
        }
        (true, true) => r.base.flag("verify", format!("« Tout sauf internet » en {nom} ne couvre pas le réseau de {l}, dont l'adresse IPv6 n'est pas connue : cet accès est coupé.")),
        (pass, false) => r.base.flag("verify", format!("L'adresse IPv6 de {l} n'est pas connue : ce réseau compte comme externe{}.", if pass { "" } else { ", et cette règle le bloque aussi" })),
    }
}
/// « Tout sauf internet » : ce sont les réseaux internes, quand ils sont connus. Rend, par règle, les bouts remplacés.
fn nier_internet(ir: &Ir, six: &mut Ir6) -> Vec<(bool, bool)> {
    let nie = |l: &[String], neg: bool| neg && l.len() == 1 && l[0] == "internet";
    let reseaux = internes6(ir, six);
    if reseaux.is_empty() || !six.rules.iter().any(|r| nie(&r.src, r.src_neg) || nie(&r.dst, r.dst_neg)) {
        return vec![];
    }
    let noms: Vec<String> = reseaux.iter().enumerate().map(|(k, v)| {
        if let Some(o) = six.addr.values().find(|o| o.genre == Genre6::Ip(v.0, v.1)) {
            return o.name.clone();
        }
        // Une seule base de noms sur Stormshield : celui-ci ne sert nulle part.
        let (base, mut n, mut i) = (format!("Reseau_interne_v6_{}", k + 1), format!("Reseau_interne_v6_{}", k + 1), 2);
        while six.addr.has(&n) || six.agrp.has(&n) || ir.addr.has(&n) || ir.agrp.has(&n) {
            n = format!("{base}_{i}");
            i += 1;
        }
        six.addr.set(&n, Addr6::new(&n, Genre6::Ip(v.0, v.1), ""));
        n
    }).collect();
    let mut remplaces = vec![];
    for r in six.rules.iter_mut() {
        let (s, d) = (nie(&r.src, r.src_neg), nie(&r.dst, r.dst_neg));
        if s || d {
            r.base.origine = r.flux();
            r.base.flag("info", "« Tout sauf internet » remplacé par les réseaux internes connus.");
        }
        if s {
            (r.src, r.src_neg) = (noms.clone(), false);
        }
        if d {
            (r.dst, r.dst_neg) = (noms.clone(), false);
        }
        remplaces.push((s, d));
    }
    remplaces
}
/// Les tunnels IPsec et le VPN SSL ne sont pas repris en IPv6 : une règle qui ne vaut que pour eux ne doit pas s'étendre aux autres interfaces.
fn sans_tunnel(ir: &Ir, r: &mut Regle6) {
    let perdue = |n: &String| ir.tunnel(n).is_some() || ir.est_ssl(n);
    for entree in [true, false] {
        let l = if entree { &mut r.base.sif } else { &mut r.base.dif };
        let perdus: Vec<String> = l.iter().filter(|n| perdue(n)).cloned().collect();
        if perdus.is_empty() {
            continue;
        }
        l.retain(|n| !perdus.contains(n));
        let seul = l.is_empty();
        let noms = premiers(&perdus, 5);
        if seul {
            r.base.flag("manual", format!("Partie IPv6 d'un tunnel, non reprise : {noms}. La règle ne sert pas tant que ce tunnel ne transporte pas IPv6."));
            r.base.vide = true;
        } else {
            r.base.flag("verify", format!("Partie IPv6 d'un tunnel, non reprise : {noms}. La règle ne couvre que ses autres interfaces."));
        }
    }
}
fn completer_regle(ir: &mut Ir, six: &Ir6, r: &mut Regle6) {
    // Une condition perdue, posée par la lecture. À regarder avant d'ajouter les remarques d'ici.
    let condition = r.base.flags.iter().any(|f| f.sev == "manual");
    let commence = |r: &Regle6, l: &[&str]| r.base.flags.iter().any(|f| f.sev == "manual" && l.iter().any(|x| f.msg.starts_with(x)));
    // La lecture vide exprès ces listes : ce qu'elles remplacent est illisible, et déjà dit.
    let internet_service = commence(r, &["Critère non repris : Internet Service"]);
    let service_nie = internet_service || commence(r, &["Négation sur le service", "Opérateur de port"]);
    let (mut parts, mut mauvais, mut rien) = (vec![], vec![], false);
    for (l, nie) in [(&mut r.src, &mut r.src_neg), (&mut r.dst, &mut r.dst_neg)] {
        // « Tout sauf » une liste qui n'a rien en IPv6.
        if projeter(ir, six, l, *nie, true) == Part::Tout {
            (*l, *nie) = (vec!["any".into()], false);
        }
    }
    for (l, nie, svc, annonce) in [(&r.src, r.src_neg, false, internet_service), (&r.dst, r.dst_neg, false, internet_service), (&r.base.svc, false, true, service_nie)] {
        let t = Tri { ir, six, v6: true, svc };
        let vus: Vec<(&String, Vu)> = l.iter().map(|n| (n, t.voir(n))).collect();
        mauvais.push(uniq(vus.iter().flat_map(|v| v.1.mauvais.clone())));
        // Vide sans raison, ou sans rien pour IPv6 : la lecture aurait dû écarter la règle. « any » l'ouvrirait à tort.
        rien |= if l.is_empty() { !annonce } else { t.liste(l, nie) == Part::Absente };
        let bons: Vec<String> = vus.iter().filter(|v| v.1.bons > 0).map(|v| v.0.clone()).collect();
        parts.push((l.is_empty() || vus.iter().any(|v| !v.1.mauvais.is_empty()), bons));
    }
    let adresses = uniq([mauvais[0].clone(), mauvais[1].clone()].concat());
    if !adresses.is_empty() {
        r.base.flag("manual", format!("Objet non résolu en IPv6 : {}.", premiers(&adresses, 5)));
    }
    if !mauvais[2].is_empty() {
        r.base.flag("manual", format!("Service non résolu en IPv6 : {}.", premiers(&mauvais[2], 5)));
    }
    if rien {
        r.base.flag("manual", "Source, destination ou service sans rien pour IPv6.");
    }
    if !manuel(&r.base.flags) && !r.base.vide {
        return;
    }
    if r.base.origine.is_empty() {
        r.base.origine = r.flux();
    }
    let [(ms, bs), (md, bd), (mv, bv)]: [(bool, Vec<String>); 3] = parts.try_into().unwrap();
    let any = || vec!["any".to_string()];
    if rien || r.base.vide {
        r.base.vider();
    } else if r.base.pass {
        let mut l = vec![];
        if ms {
            (r.src, r.src_neg) = (any(), false);
            l.push("source");
        }
        if md {
            (r.dst, r.dst_neg) = (any(), false);
            l.push("destination");
        }
        if mv {
            // Ce qui se lit en IPv6 reste tel quel ; pour le reste, seul un port source peut s'oublier sans tout ouvrir.
            let t = Tri { ir, six, v6: true, svc: true };
            // Groupes ouverts quand ils mêlent les deux : sinon la partie propre à IPv6 se perd avec le port source.
            let (lisibles, reste) = t.partage(&r.base.svc);
            if let Some(s) = ir.sans_port_source(&reste).filter(|s| matches!(projeter_svc(ir, six, s, true), Part::Reste(_) | Part::Tout)) {
                r.base.svc = [lisibles, s].concat();
                r.base.flag("manual", "ACCÈS ÉLARGI : le port source n'est plus imposé. Les ports de destination, eux, sont gardés.");
            } else {
                r.base.svc = any();
                l.push("service");
            }
        }
        if !l.is_empty() {
            r.base.flag("manual", format!("ACCÈS ÉLARGI : {} en « any », en IPv6 seulement, faute de traduction. À restreindre.", l.join(", ")));
        }
        if condition {
            r.base.flag("manual", if r.base.on { "ACCÈS ÉLARGI : la règle reste active sans cette condition." } else { "ACCÈS ÉLARGI si la règle est réactivée : elle a perdu cette condition." });
        }
        r.base.effet = "Accès élargi";
    } else if !condition && !(bs.is_empty() || bd.is_empty() || bv.is_empty() || (ms && r.src_neg) || (md && r.dst_neg)) {
        // Un groupe de services gardé entier bloquerait aussi pour ceux qui sont mal traduits.
        let svc = if mv { lisibles6(ir, six, &bv) } else { bv };
        (r.src, r.dst, r.base.svc) = (bs, bd, svc);
        r.base.flag("manual", "Blocage incomplet : les éléments non traduits sont laissés de côté.");
        r.base.effet = "Blocage incomplet";
    } else {
        r.base.vider();
    }
}
/// Services lisibles en IPv6, groupes ouverts.
fn lisibles6(ir: &Ir, six: &Ir6, noms: &[String]) -> Vec<String> {
    fn rec(t: &Tri, n: &str, vus: &mut HashSet<String>, o: &mut Ens) {
        match t.groupe(n) {
            Some(g) => {
                if vus.insert(n.into()) {
                    g.members.iter().for_each(|m| rec(t, m, vus, o));
                }
            }
            None if matches!(t.service(n), Feuille::Tout | Feuille::Bonne) => {
                o.add(n);
            }
            None => {}
        }
    }
    let (t, mut o) = (Tri { ir, six, v6: true, svc: true }, Ens::new());
    noms.iter().for_each(|n| rec(&t, n, &mut HashSet::new(), &mut o));
    o.iter().cloned().collect()
}

/* ---------- résolution et routage ---------- */

/// Réseaux IPv6 derrière les interfaces internes.
fn internes6(ir: &Ir, six: &Ir6) -> Vec<Iv6> {
    let interne = |n: &str| ir.ifaces.get(n).is_some_and(|i| !i.wan);
    let mut o: Vec<Iv6> = six.ifaces.iter().filter(|x| interne(x.0)).flat_map(|x| &x.1.adresses).filter(|a| !locale(a.0)).map(|&(a, l)| reseau6(a, l)).collect();
    if !o.is_empty() {
        o.extend(six.routes.iter().filter(|r| r.on && r.len > 0 && sortie(six, r).is_some_and(interne)).map(|r| reseau6(r.net, r.len)));
    }
    merge6(&o)
}
/// Adresse de lien local ou de diffusion : elle existe derrière chaque interface, et n'en désigne aucune.
fn locale(n: u128) -> bool {
    n >> 118 == 0xfe80 >> 6 || n >> 120 == 0xff
}
/// Interface de sortie d'une route : la sienne, ou celle dont le réseau contient la passerelle.
fn sortie<'a>(six: &'a Ir6, r: &'a Route6) -> Option<&'a str> {
    if !r.ifc.is_empty() {
        return Some(&r.ifc);
    }
    let g = r.gw.filter(|&g| !locale(g))?;
    six.ifaces.iter().find(|x| x.1.adresses.iter().any(|&(a, l)| reseau6(a, l) == reseau6(g, l))).map(|x| x.0.as_str())
}

/// Résout les noms cités par une règle IPv6. Un nom propre à IPv4 ne donne rien, sans être « illisible ».
pub struct Resolveur6<'a> {
    ir: &'a Ir,
    six: &'a Ir6,
    vus: RefCell<HashMap<String, Rc<Cote6>>>,
}
impl<'a> Resolveur6<'a> {
    pub fn new(ir: &'a Ir, six: &'a Ir6) -> Self {
        Resolveur6 { ir, six, vus: Default::default() }
    }
    fn un(&self, n: &str) -> Rc<Cote6> {
        if let Some(c) = self.vus.borrow().get(n) {
            return c.clone();
        }
        let (t, mut feuilles, mut c) = (Tri { ir: self.ir, six: self.six, v6: true, svc: false }, Ens::new(), Cote6::default());
        fn ouvrir(t: &Tri, n: &str, vus: &mut HashSet<String>, o: &mut Ens) -> bool {
            let Some(g) = t.groupe(n) else {
                o.add(n);
                return true;
            };
            // Un groupe vide dès l'origine est illisible.
            !vus.insert(n.into()) || (!g.members.is_empty() & g.members.iter().fold(true, |x, m| x & ouvrir(t, m, vus, o)))
        }
        c.missing = !ouvrir(&t, n, &mut HashSet::new(), &mut feuilles);
        for f in feuilles.iter() {
            match t.adresse(f) {
                Feuille::Tout => c.all = true,
                Feuille::Autre => {}
                Feuille::Mauvaise(_) => c.missing = true,
                Feuille::Bonne if f == "internet" => {
                    let i = internes6(self.ir, self.six);
                    if i.is_empty() { c.noms.push(f.clone()) } else { c.iv.extend(invert6(&i)) }
                }
                Feuille::Bonne => match (self.six.addr.get(f).map(|o| &o.genre), self.ir.addr.get(f).map(|o| &o.genre)) {
                    (Some(Genre6::Ip(a, b)), _) => c.iv.push((*a, *b)),
                    (Some(Genre6::Fqdn(x)), _) | (None, Some(Genre::Fqdn(x))) => c.noms.push(format!("fqdn:{}", x.to_lowercase())),
                    _ => c.missing = true,
                },
            }
        }
        let c = Rc::new(c);
        self.vus.borrow_mut().insert(n.into(), c.clone());
        c
    }
    /// Une liste vide ne vise rien, même niée : elle est rendue `missing`.
    pub fn cote(&self, noms: &[String], nie: bool) -> Cote6 {
        let mut c = Cote6 { missing: noms.is_empty(), ..Default::default() };
        for n in noms {
            let x = self.un(n);
            c.all |= x.all;
            c.missing |= x.missing;
            c.iv.extend(&x.iv);
            c.noms.extend(x.noms.iter().cloned());
        }
        c.noms = uniq(c.noms);
        c.iv = if c.all { vec![(0, MAX6)] } else { merge6(&c.iv) };
        if !nie || noms.is_empty() {
            return c;
        }
        let iv = invert6(&c.iv);
        let noms = if c.noms.is_empty() || c.all { vec![] } else { vec![format!("!{}", c.noms.join(","))] };
        Cote6 { all: !c.missing && noms.is_empty() && iv == [(0, MAX6)], missing: c.missing, noms, iv }
    }
    /// Services d'une règle IPv6, sans l'ICMP d'IPv4. `None` : tous. Un nom illisible ne donne rien : voir `projeter_svc`.
    pub fn svcs(&self, noms: &[String]) -> Option<Vec<Atom>> {
        let t = Tri { ir: self.ir, six: self.six, v6: true, svc: true };
        if noms.iter().any(|n| t.voir(n).tout) {
            return None;
        }
        let mut o: Vec<Atom> = vec![];
        for n in lisibles6(self.ir, self.six, noms) {
            for s in [self.six.svc.get(&n), self.ir.svc.get(&n)].into_iter().flatten().filter(|s| s.why.is_none()) {
                for a in s.atoms.as_ref()?.iter().filter(|a| a.p != 1) {
                    if !o.contains(a) {
                        o.push(*a);
                    }
                }
            }
        }
        Some(o)
    }
}

/// Table de routage IPv6, tirée des interfaces et des routes. Rien n'y est supposé : sans route par défaut lue
/// (elle vient souvent d'une annonce de routeur), une adresse extérieure n'a pas d'interface connue.
pub struct Routage6<'a> {
    /// Réseau, longueur, interface. `None` : destination jetée, ou sortie inconnue. Du plus précis au plus large.
    table: Vec<(Iv6, u8, Option<&'a str>)>,
}
impl<'a> Routage6<'a> {
    pub fn new(six: &'a Ir6) -> Self {
        let mut table: Vec<(Iv6, u8, Option<&str>)> = six.ifaces.iter().flat_map(|(n, i)| i.adresses.iter().filter(|a| !locale(a.0)).map(move |&(a, l)| (reseau6(a, l), l, Some(n.as_str())))).collect();
        table.extend(six.routes.iter().filter(|r| r.on).map(|r| (reseau6(r.net, r.len), r.len, sortie(six, r).filter(|_| !r.blackhole))));
        table.sort_by_key(|x| std::cmp::Reverse(x.1));
        Routage6 { table }
    }
    /// Interface derrière laquelle se trouve tout l'intervalle. `None` : indécidable.
    fn plage(&self, (a, b): Iv6) -> Option<&'a str> {
        if locale(a) || locale(b) {
            return None;
        }
        // Premier réseau touché : s'il ne contient pas tout, l'intervalle est à cheval sur plusieurs.
        let &((x, y), l, i) = self.table.iter().find(|t| a <= t.0 .1 && b >= t.0 .0)?;
        // Deux chemins de même longueur vers ce réseau : lequel sert ne se devine pas.
        let seul = self.table.iter().filter(|t| t.1 == l && t.0 == (x, y)).all(|t| t.2 == i);
        i.filter(|_| x <= a && b <= y && seul)
    }
    pub fn iface(&self, n: u128) -> Option<&str> {
        self.plage((n, n))
    }
    /// Interfaces derrière lesquelles se trouve une source ou une destination. Vide : ne rien imposer.
    pub fn deduire(&self, c: &Cote6) -> Vec<String> {
        if c.all || c.missing || !c.noms.is_empty() {
            return vec![];
        }
        c.iv.iter().map(|&v| self.plage(v).map(str::to_string)).collect::<Option<Vec<_>>>().map_or(vec![], uniq)
    }
}

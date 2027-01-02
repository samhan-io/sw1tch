//! FortiGate vers FortiGate : changement de modèle ou de version.
//!
//! La conf est gardée bloc par bloc, sans passer par le modèle commun : seuls changent les noms de ports,
//! les commandes qui ont évolué et ce qui tient à l'ancien équipement. Plusieurs VDOM restent une seule conf.
//! Les secrets sont retirés et listés. Le résultat est relu par `juge`, qui compare les deux confs.

pub(crate) mod arbre;
mod juge;
mod materiel;
mod ordre;
mod ports;
mod refs;
mod secrets;
mod versions;
#[cfg(test)]
mod essais;

pub use secrets::Ressaisir;

use crate::cible::{self, Avis, Cible, Proposition};
use crate::convertir::{csv, niveau};
use crate::json::J;
use crate::modele::*;
use crate::outils::*;
use crate::{fortios, lit_fgt, modeles, Options};
use arbre::{Conf, Lieu};
use secrets::Connus;
use std::collections::{HashMap, HashSet};

pub const FICHIER: &str = "fortigate.conf";

/// Ce que la conversion a changé, pour le rapport et pour la contre-vérification.
/// Les chemins sont toujours ceux de la conf lue.
#[derive(Default)]
struct Journal {
    points: Vec<Point>,
    retires: HashSet<(String, String, String)>,
    /// Réglages écrits ou modifiés, avec la valeur attendue dans la sortie, avant tout changement de port.
    changes: HashMap<(String, String, String), String>,
    /// VDOM, chemin lu, chemin écrit : sections renommées et règles renumérotées.
    deplaces: Vec<(String, String, String)>,
    secrets: Vec<Ressaisir>,
    marques: HashMap<(String, String), Vec<Marque>>,
    /// Entrées non écrites que d'autres peuvent citer : VDOM, section, nom.
    omis: Vec<(String, String, String)>,
}
fn prefixe(c: &str, de: &str, vers: &str) -> Option<String> {
    c.strip_prefix(de).filter(|r| r.is_empty() || r.starts_with('|')).map(|r| format!("{vers}{r}"))
}
impl Journal {
    fn point(&mut self, sev: &'static str, lieu: impl Into<String>, msg: impl Into<String>) {
        self.points.push(point(sev, lieu, msg));
    }
    fn origine(&self, v: &str, c: &str) -> String {
        self.deplaces.iter().rev().filter(|d| d.0 == v).fold(c.to_string(), |c, d| prefixe(&c, &d.2, &d.1).unwrap_or(c))
    }
    fn cible(&self, v: &str, c: &str) -> String {
        self.deplaces.iter().filter(|d| d.0 == v).fold(c.to_string(), |c, d| prefixe(&c, &d.1, &d.2).unwrap_or(c))
    }
    fn deplace(&mut self, v: &str, de: &str, vers: &str) {
        self.deplaces.push((v.into(), de.into(), vers.into()));
    }
    fn retire(&mut self, v: &str, c: &str, attr: &str) {
        let c = self.origine(v, c);
        self.retires.insert((v.into(), c, attr.into()));
    }
    /// `val` : valeur écrite, ses mots séparés par `\u{1}`.
    fn change(&mut self, v: &str, c: &str, attr: &str, val: &str) {
        let c = self.origine(v, c);
        self.changes.insert((v.into(), c, attr.into()), val.into());
    }
    fn omettre(&mut self, l: &Lieu) {
        self.retire(&l.vdom, &l.chemin, "*");
        self.omis.push((l.vdom.clone(), l.sec.clone(), l.chemin.rsplit('|').next().unwrap_or("").into()));
    }
    fn marquer(&mut self, l: &Lieu, sev: &'static str, msg: impl Into<String>) {
        // Un sous-bloc compte pour l'entrée qui le contient.
        let c = self.origine(&l.vdom, &l.chemin).split('|').take(2).collect::<Vec<_>>().join("|");
        marque(self.marques.entry((l.vdom.clone(), c)).or_default(), sev, msg);
    }
    /// Retiré, seul ou avec un bloc qui le contient.
    fn retiree(&self, v: &str, c: &str, attr: &str) -> bool {
        self.retires.contains(&(v.into(), c.into(), attr.into())) || self.entier(|k| self.retires.contains(k), v, c)
    }
    fn changee(&self, v: &str, c: &str, attr: &str) -> bool {
        self.changes.contains_key(&(v.into(), c.into(), attr.into())) || self.entier(|k| self.changes.contains_key(k), v, c)
    }
    fn entier(&self, a: impl Fn(&(String, String, String)) -> bool, v: &str, c: &str) -> bool {
        c.match_indices('|').map(|x| x.0).chain([c.len()]).any(|i| a(&(v.into(), c[..i].into(), "*".into())))
    }
}
/// « VDOM x, firewall policy 5 ».
fn endroit(vdom: &str, sec: &str, entree: &str) -> String {
    let v = if vdom.is_empty() || vdom == "global" { String::new() } else { format!("VDOM {vdom}, ") };
    // Un nom sur plusieurs lignes, ou démesuré, vient d'une conf abîmée : il n'est pas cité.
    let e = if entree.contains('\n') || entree.chars().count() > 80 { "(nom illisible)".into() } else { clean(entree) };
    format!("{v}{sec}{}{e}", if entree.is_empty() { "" } else { " " })
}
/// Les douze premiers endroits, puis le nombre des autres.
fn lister(l: &[Lieu]) -> String {
    let noms = uniq(l.iter().map(|l| {
        let (s, e) = (l.sec.split('/').next().unwrap_or(""), l.entree());
        endroit(&l.vdom, if s == "firewall policy" { "règle" } else { s }, e)
    }));
    format!("{}{}", premiers(&noms, 12), if noms.len() > 12 { format!(", et {} autre(s)", noms.len() - 12) } else { String::new() })
}

/// Une règle de la conf lue, et ce qu'elle devient.
#[derive(Clone, Debug)]
pub struct Ligne {
    pub vdom: String,
    pub section: String,
    pub de: String,
    pub nom: String,
    pub vers: String,
    pub marques: Vec<Marque>,
}
impl Ligne {
    pub fn etat(&self) -> &'static str {
        if manuel(&self.marques) { "À la main" } else if self.marques.is_empty() { "Reprise" } else { "À vérifier" }
    }
}
#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub regles: usize,
    pub reprises: usize,
    pub a_verifier: usize,
    pub a_la_main: usize,
    pub sections: usize,
    pub interfaces: usize,
    pub renommees: usize,
    pub secrets: usize,
    pub inconnues: usize,
    /// Réglages et entrées comparés par la contre-vérification, et ceux trouvés justes.
    pub compares: usize,
    pub pareils: usize,
    pub ecarts: usize,
    /// Flux d'essai rejoués sur les deux confs, et ceux de même issue.
    pub flux: usize,
    pub flux_pareils: usize,
}
pub struct Resultat {
    pub fichiers: Vec<Fichier>,
    pub points: Vec<Point>,
    pub regles: Vec<Ligne>,
    pub secrets: Vec<Ressaisir>,
    /// VDOM et nom des comptes actifs dans la conf lue et écrits désactivés.
    pub comptes_eteints: Vec<(String, String)>,
    /// VDOM, ligne du tableau, nature.
    pub ifaces: Vec<(String, LigneIface, String)>,
    pub avis: Vec<Avis>,
    pub propositions: Vec<Proposition>,
    pub vdoms: Vec<String>,
    /// Sections gardées sans être connues de l'outil.
    pub inconnues: Vec<String>,
    /// Versions lue (vide si inconnue) et visée.
    pub de: String,
    pub vers: String,
    pub hors_branche: bool,
    pub cible: Option<Cible>,
    pub stats: Stats,
}

fn texte_version(v: (u32, u32, u32)) -> String {
    if v.2 == 99 { format!("{}.{}", v.0, v.1) } else { format!("{}.{}.{}", v.0, v.1, v.2) }
}
/// Version visée : celle donnée ou lue dans la conf cible, sinon celle que Fortinet recommande pour ce modèle,
/// ou celle de la conf lue si elle est plus récente dans la même branche.
fn visee(fortios: &str, modele: &str, de: Option<(u32, u32, u32)>) -> (u32, u32, u32) {
    if let Some(v) = arbre::version(fortios) {
        return v;
    }
    let r = arbre::version(fortios::recommandee(modele)).unwrap_or((7, 6, 99));
    de.filter(|d| (d.0, d.1) == (r.0, r.1)).map_or(r, |d| d.max(r))
}

/// Modèle et version du nouvel équipement : ceux donnés, sinon ceux de l'en-tête de sa conf. Un désaccord est dit.
fn equipement(opt: &Options, j: &mut Journal) -> (String, String) {
    let (mut m, mut v) = (opt.modele.trim().to_string(), opt.fortios.trim().to_string());
    let Some(c) = &opt.cible else { return (m, v) };
    let lieu = "Équipement cible";
    if !c.equipement.is_empty() {
        if m.is_empty() {
            m = c.equipement.clone();
        } else if fortios::modele(&m) != fortios::modele(&c.equipement) {
            j.point("manual", lieu, format!("{RISQUE}modèle demandé « {} », mais la conf cible vient d'un {} : le modèle demandé est retenu. Corriger l'un des deux.", clean(&m), c.equipement));
        }
    }
    if let Some(lue) = arbre::version(&c.version) {
        match arbre::version(&v) {
            None => v = c.version.clone(),
            Some(d) if (d.0, d.1) != (lue.0, lue.1) || (d.2 != 99 && d.2 != lue.2) => j.point("manual", lieu, format!("{RISQUE}FortiOS {} demandé, mais la conf cible vient d'un équipement en {} : la version demandée est retenue. Mettre l'équipement dans cette version avant l'import, ou corriger la demande.", clean(&v), c.version)),
            _ => {}
        }
    }
    if opt.modele.trim().is_empty() && !m.is_empty() || opt.fortios.trim().is_empty() && !v.is_empty() {
        j.point("info", lieu, format!("Lu dans l'en-tête de la conf cible : {}.", [(opt.modele.trim().is_empty() && !m.is_empty()).then(|| format!("modèle {m}")), (opt.fortios.trim().is_empty() && !v.is_empty()).then(|| format!("FortiOS {v}"))].into_iter().flatten().collect::<Vec<_>>().join(", ")));
    }
    (m, v)
}

/// Convertit une conf FortiGate pour un autre FortiGate. `opt.vdom` est ignoré : tous les VDOM sont gardés ensemble.
pub fn convertir(texte: &str, opt: &Options) -> Result<Resultat, String> {
    if texte.contains('\0') {
        return Err("fichier binaire ou chiffré, illisible ici. Faire une sauvegarde .conf non chiffrée".into());
    }
    let texte = texte.strip_prefix('\u{feff}').unwrap_or(texte);
    if crate::detecter(texte) != Some(true) {
        return Err("la conf lue n'est pas celle d'un FortiGate".into());
    }
    let lue = Conf::lire(texte);
    if let Some(r) = lue.refus {
        return Err(r);
    }
    // Un secret recopié dans un nom ou un texte est remplacé avant toute chose : ni la conf ni le rapport ne peuvent le montrer.
    let connus = Connus::relever(&lue, texte);
    let confondus = { let t = connus.nettoyer(texte); let l = juge::confondus(texte, &t); (t, l) };
    let (texte, confondus) = (&confondus.0, confondus.1);
    let mut c = Conf::lire(texte);
    let ports_donnes: Vec<LigneIface> = opt.ifaces.iter().map(|l| LigneIface { src: connus.cacher(&l.src), ..l.clone() }).collect();
    let mut j = Journal::default();
    let (modele, version) = equipement(opt, &mut j);
    let (de, vers) = (c.version, visee(&version, &modele, c.version));
    c.impossibles.iter().for_each(|(v, s)| j.retire(v, s, "*"));
    materiel::lecture(&c, &mut j);
    connus.dire(&c, &mut j);
    if !confondus.is_empty() {
        j.point("manual", "Noms", format!("{RISQUE}deux noms différents sont devenus le même en y remplaçant un mot de passe : {}. Renommer ces entrées dans la conf lue, puis recommencer.", premiers(&confondus, 12)));
    }
    let (p, hors_branche) = fortios::conseil(&version, &modele);
    j.points.extend(p);

    // Équipement cible : sa conf, sinon son modèle.
    let mut cible = opt.cible.clone();
    if cible.is_none() && !opt.modele.trim().is_empty() {
        let l = modeles::tous(true);
        let m = modeles::trouver(&l, &opt.modele);
        cible = m.and_then(|m| m.cible());
        match m {
            None => j.point("verify", "Modèle de la cible", format!("Modèle « {} » inconnu, donc ignoré : les noms de ports ne sont pas contrôlés.", clean(opt.modele.trim()))),
            Some(m) if cible.is_none() => j.point("verify", "Modèle de la cible", format!("Noms des ports du modèle {} non confirmés par la documentation : ils ne sont pas contrôlés.", m.nom)),
            Some(m) => j.point("verify", format!("Modèle {}", m.nom), format!("{} Plus sûr : charger la conf de l'équipement cible.", m.note).trim().to_string()),
        }
    }

    let regles = lignes(&c);
    let sections = c.sections().count();
    versions::adapter(&mut c, vers, &modele, &mut j);
    materiel::retirer(&mut c, &mut j);
    secrets::retirer(&mut c, &connus, &mut j);
    secrets::second_facteur(&mut c, &mut j);
    let omis = std::mem::take(&mut j.omis);
    ports::groupes_fragiles(&c, &omis, &mut j);
    ports::orphelins(&c, &omis, &mut j);
    let p = ports::preparer(&mut c, &ports_donnes, cible.as_ref(), &mut j);
    let inconnues = ports::inconnues(&c);
    if !inconnues.is_empty() {
        j.point("verify", "Sections inconnues", format!("Gardées telles quelles, sans être comprises : {}{}. À relire, surtout si elles citent un port ou un équipement.", premiers(&inconnues, 20), if inconnues.len() > 20 { format!(", et {} autre(s)", inconnues.len() - 20) } else { String::new() }));
    }
    materiel::acces(&c, &|n| p.table.get(n).map_or(n.to_string(), |d| format!("{d}, ex-{n}")), &mut j);
    ports::renommer(&mut c, &p.table, &mut j);
    ordre::ranger(&mut c);
    #[cfg_attr(test, allow(unused_mut))]
    let mut sortie = c.ecrire(&format!("# Conf preparee par sw1tch pour un autre FortiGate. Les secrets reconnus en ont ete retires : relire le fichier avant de le transmettre.\n# Lire le rapport, ressaisir les secrets, puis importer sur un equipement de test.\n{}{}\n", arbre::MARQUE, texte_version(vers)));

    #[cfg(test)]
    let mut sortie = essais::abimer(sortie);
    // Contre-vérification, puis flux d'essai.
    let bilan = juge::comparer(texte, &sortie, &p.table, &j);
    juge::dire(&bilan, &mut j);
    let (ifaces, mut avis, propositions, flux) = relire(texte, &sortie, &c, &p, cible.as_ref(), &mut j);
    avis.splice(0..0, p.avis);
    let mut fuites = juge::fuites(&sortie);
    if connus.reste(&sortie) {
        fuites.push("valeur recopiée d'un secret".into());
    }
    if !fuites.is_empty() {
        sortie.clear();
        j.point("manual", "Secrets", format!("{RISQUE}un secret restait dans la sortie, qui n'est donc pas écrite. Endroits : {}. Merci de le signaler, sans joindre la conf.", premiers(&fuites, 12)));
    }
    // Un secret recopié dans un nom ne doit pas passer par le rapport.
    j.points.iter_mut().filter(|p| connus.reste(&p.msg) || connus.reste(&p.lieu)).for_each(|p| (p.msg, p.lieu) = (connus.cacher(&p.msg), connus.cacher(&p.lieu)));

    let mut regles = regles;
    for r in &mut regles {
        let chemin = format!("{}|{}", r.section, r.de);
        r.marques = j.marques.remove(&(r.vdom.clone(), chemin.clone())).unwrap_or_default();
        r.vers = j.cible(&r.vdom, &chemin).split('|').nth(1).unwrap_or("").into();
    }
    let nb = |e: &str| regles.iter().filter(|r| r.etat() == e).count();
    let stats = Stats {
        regles: regles.len(), reprises: nb("Reprise"), a_verifier: nb("À vérifier"), a_la_main: nb("À la main"), sections,
        interfaces: ifaces.len(), renommees: p.table.len(), secrets: j.secrets.iter().map(|s| s.attributs.len()).sum(), inconnues: inconnues.len(),
        compares: bilan.n, pareils: bilan.pareils, ecarts: bilan.ecarts.len(), flux: flux.0, flux_pareils: flux.1,
    };
    let poids = |s: &Point| if s.msg.starts_with(RISQUE) { 0 } else { match s.sev { "manual" => 1, "verify" => 2, _ => 3 } };
    j.points.sort_by_key(poids);
    let comptes_eteints = j.changes.iter().filter(|(c, v)| c.2 == "status" && *v == "disable").filter_map(|(c, _)| Some((c.0.clone(), c.1.strip_prefix("user local|")?.to_string()))).collect();
    Ok(Resultat {
        fichiers: vec![Fichier { id: "conf", nom: FICHIER, label: "Conf FortiGate", texte: sortie }],
        points: j.points, regles, secrets: j.secrets, comptes_eteints, ifaces, avis, propositions, vdoms: if c.avec_vdom { c.vdoms.clone() } else { vec![] }, inconnues,
        de: de.map_or(String::new(), texte_version), vers: texte_version(vers), hors_branche, cible, stats,
    })
}

fn lignes(c: &Conf) -> Vec<Ligne> {
    c.sections().filter(|x| refs::de_regles(&x.1.nom)).flat_map(|(v, s)| s.entrees().map(move |e| Ligne { vdom: v.into(), section: s.nom.clone(), de: e.nom.clone(), nom: clean(&e.val("name")), vers: String::new(), marques: vec![] })).collect()
}

/// VDOM, ligne du tableau, nature.
type Interfaces = Vec<(String, LigneIface, String)>;
/// Relit les deux confs avec le lecteur ordinaire : tableau des interfaces, remarques sur les ports, flux d'essai.
fn relire(source: &str, sortie: &str, c: &Conf, p: &ports::Ports, cible: Option<&Cible>, j: &mut Journal) -> (Interfaces, Vec<Avis>, Vec<Proposition>, (usize, usize)) {
    let (ta, tb) = (lit_fgt::Arbre::lire(source), lit_fgt::Arbre::lire(sortie));
    let noms = if c.avec_vdom { ta.vdoms() } else { vec![String::new()] };
    let (mut ifaces, mut avis, mut offres): (Interfaces, Vec<Avis>, Vec<Proposition>) = (vec![], vec![], vec![]);
    let (mut n, mut pareils, mut ecarts) = (0, 0, vec![]);
    // Un port peut passer d'un VDOM à l'autre : celui de la conf cible ne compte pas.
    let cible = cible.map(|c| { let mut c = c.clone(); c.ports.iter_mut().for_each(|p| p.vdom.clear()); c });
    for v in &noms {
        let mut a = lit_fgt::lire_arbre(&ta, v);
        let table: Vec<LigneIface> = a.ifaces.values().map(|i| LigneIface { src: i.name.clone(), dst: p.table.get(&i.name).unwrap_or(&i.name).clone(), ip: i.ip.map_or(String::new(), |(x, l)| format!("{}/{l}", n2ip(x))), wan: i.wan }).collect();
        a.appliquer_ifaces(&table);
        for (i, l) in a.ifaces.values().zip(&table).filter(|(i, _)| i.genre != TypeIf::Inconnu || p.avis.iter().any(|a| a.iface == i.name)) {
            if !ifaces.iter().any(|x| x.1.src == l.src) {
                ifaces.push((v.clone(), l.clone(), i.libelle()));
            }
        }
        if let Some(cb) = &cible {
            let (x, o) = cible::verifier(&a, Some(cb));
            let connu = |n: &str| cb.port(p.table.get(n).map_or(n, String::as_str)).is_some();
            avis.extend(x.into_iter().filter(|x| !x.bloquant && connu(&x.iface) && !p.oublies.contains(&x.iface)));
            offres.extend(o);
        }
        if a.rules.is_empty() || tb.vdoms().is_empty() != v.is_empty() {
            continue;
        }
        let r = crate::verif::verifier_lu(&a, lit_fgt::lire_arbre(&tb, v), true, &table);
        n += r.n;
        pareils += r.same;
        for d in &r.diffs {
            let connue = j.marques.get(&(v.clone(), format!("firewall policy|{}", d.id))).is_some_and(|m| !m.is_empty());
            ecarts.push((d.elargi && !connue, format!("{} ({})", endroit(v, "règle", &d.id), d.ex)));
        }
    }
    avis.iter().filter(|a| a.point).for_each(|a| j.points.push(point(a.sev, format!("Interface {}", a.iface), a.msg.clone())));
    offres.iter().for_each(|o| j.points.push(point("info", format!("Interface {}", o.iface), format!("Port proposé : « {} » ({}). Rien n'est appliqué : l'indiquer dans « Nom cible » s'il convient.", o.port, o.raison))));
    let (larges, autres): (Vec<_>, Vec<_>) = ecarts.into_iter().partition(|x| x.0);
    for (l, sev, risque, quoi) in [(larges, "manual", RISQUE, "flux acceptés par la sortie et pas par la conf lue"), (autres, "verify", "", "flux traités autrement par la sortie")] {
        if !l.is_empty() {
            j.point(sev, "Flux d'essai", format!("{risque}{quoi} : {}.", premiers(&l.iter().map(|x| x.1.clone()).collect::<Vec<_>>(), 8)));
        }
    }
    (ifaces, avis, offres, (n, pareils))
}

impl Resultat {
    pub fn risques(&self) -> impl Iterator<Item = &Point> {
        self.points.iter().filter(|p| p.msg.starts_with(RISQUE))
    }
    pub fn ports_fautifs(&self) -> usize {
        self.avis.iter().filter(|a| a.bloquant).map(|a| &a.iface).collect::<HashSet<_>>().len()
    }
    /// Code de retour de la commande : 2 s'il reste un risque à lire avant tout import.
    pub fn code(&self) -> u8 {
        if self.hors_branche || self.ports_fautifs() + self.risques().count() > 0 { 2 } else { 0 }
    }
    /// `todo`, `check`, `ok` ou `empty`, comme les autres conversions.
    pub fn etat(&self) -> &'static str {
        let a = |sev: &str| self.points.iter().any(|p| p.sev == sev);
        if self.code() == 2 || a("manual") || !self.secrets.is_empty() { "todo" } else if self.vide() { "empty" } else if a("verify") { "check" } else { "ok" }
    }
    pub fn vide(&self) -> bool {
        self.stats.sections == 0
    }
    /// Ce qui est à faire pour un secret : endroit, réglages, conséquence.
    pub(crate) fn ressaisies(&self) -> impl Iterator<Item = (String, String)> + '_ {
        self.secrets.iter().map(|s| (endroit(&s.vdom, &s.section, &s.entree), format!("À ressaisir : {}. {}", s.attributs.join(", "), s.effet)))
    }
    /// Rapport CSV, avec les mêmes colonnes que les autres conversions.
    pub fn rapport(&self) -> String {
        let mut l = vec!["Type;Source;Nom;Résultat;État;Détail".split(';').map(str::to_string).collect::<Vec<_>>()];
        let mut ligne = |x: [&str; 6]| l.push(x.map(str::to_string).into());
        self.risques().for_each(|p| ligne(["À régler avant la mise en production", &p.lieu, "", "", "À la main", &p.msg]));
        for (lieu, m) in self.ressaisies() {
            ligne(["Secret à ressaisir", &lieu, "", "", "À la main", &m]);
        }
        for r in &self.regles {
            ligne(["Règle", &endroit(&r.vdom, &r.section, &r.de), &r.nom, &r.vers, r.etat(), &r.marques.iter().map(|m| m.msg.clone()).collect::<Vec<_>>().join(" | ")]);
        }
        for (v, i, k) in &self.ifaces {
            ligne(["Interface", &endroit(v, "", &i.src).replace(",  ", ", "), k, &i.dst, "", &i.ip]);
        }
        self.points.iter().filter(|p| !p.msg.starts_with(RISQUE)).for_each(|p| ligne(["Attention", &p.lieu, "", "", niveau(p.sev), &p.msg]));
        let s = &self.stats;
        ligne(["Contre-vérification", "", "", "", if s.ecarts == 0 { "Info" } else { "À la main" }, &format!("{} réglages et entrées comparés, {} différence(s) inexpliquée(s). {} flux d'essai, {} de même issue.", s.compares, s.ecarts, s.flux, s.flux_pareils)]);
        csv(&l)
    }
    pub fn json(&self) -> J {
        let t = |s: &str| J::T(s.into());
        let n = |x: usize| J::N(x as f64);
        let avis = |i: &str| J::L(self.avis.iter().filter(|a| a.iface == i).map(|a| J::O(vec![("sev", t(a.sev)), ("msg", t(&a.msg)), ("blocking", J::B(a.bloquant))])).collect());
        let offre = |i: &str| self.propositions.iter().find(|p| p.iface == i).map_or(J::Nul, |p| J::O(vec![("port", t(&p.port)), ("why", t(&p.raison))]));
        let s = &self.stats;
        J::O(vec![
            ("dir", t("fgt-fgt")),
            ("from", t(&self.de)),
            ("to", t(&self.vers)),
            ("state", t(self.etat())),
            ("code", n(self.code().into())),
            ("vdoms", J::L(self.vdoms.iter().map(|v| t(v)).collect())),
            ("target", self.cible.as_ref().map_or(J::Nul, Cible::json)),
            ("ifaces", J::L(self.ifaces.iter().map(|(v, i, k)| J::O(vec![("vdom", t(v)), ("src", t(&i.src)), ("dst", t(&i.dst)), ("kind", t(k)), ("ip", t(&i.ip)), ("wan", J::B(i.wan)), ("flags", avis(&i.src)), ("offer", offre(&i.src))])).collect())),
            ("files", J::L(self.fichiers.iter().map(|f| J::O(vec![("id", t(f.id)), ("name", t(f.nom)), ("label", t(f.label)), ("text", t(&f.texte))])).collect())),
            ("rules", J::L(self.regles.iter().map(|r| J::O(vec![
                ("vdom", t(&r.vdom)), ("section", t(&r.section)), ("from", t(&r.de)), ("name", t(&r.nom)), ("to", t(&r.vers)), ("state", t(r.etat())),
                ("flags", J::L(r.marques.iter().map(|m| J::O(vec![("sev", t(m.sev)), ("msg", t(&m.msg))])).collect())),
            ])).collect())),
            ("secrets", J::L(self.secrets.iter().map(|s| J::O(vec![("where", J::T(endroit(&s.vdom, &s.section, &s.entree))), ("names", J::L(s.attributs.iter().map(|a| t(a)).collect())), ("effect", t(&s.effet))])).collect())),
            ("issues", J::L(self.points.iter().map(|p| J::O(vec![("sev", t(p.sev)), ("risk", J::B(p.msg.starts_with(RISQUE))), ("where", t(&p.lieu)), ("msg", t(&p.msg))])).collect())),
            ("unknown", J::L(self.inconnues.iter().map(|x| t(x)).collect())),
            ("verify", J::O(vec![("n", n(s.compares)), ("same", n(s.pareils)), ("gaps", n(s.ecarts)), ("flows", n(s.flux)), ("flows_same", n(s.flux_pareils))])),
            ("stats", J::O(vec![("rules", n(s.regles)), ("ok", n(s.reprises)), ("check", n(s.a_verifier)), ("manual", n(s.a_la_main)), ("sections", n(s.sections)), ("ifaces", n(s.interfaces)), ("renamed", n(s.renommees)), ("secrets", n(s.secrets)), ("unknown", n(s.inconnues)), ("risks", n(self.risques().count())), ("ports", n(self.ports_fautifs()))])),
            ("report", J::O(vec![("name", t("rapport-migration.csv")), ("text", J::T(self.rapport()))])),
        ])
    }
}

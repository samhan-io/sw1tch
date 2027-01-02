//! Comparaison de deux conversions : ce qui a changé, et surtout quel accès s'est ouvert ou fermé.
//!
//! Les éléments sont comparés par ce qu'ils valent, pas par leur texte : une plage écrite autrement, un groupe
//! rangé dans un autre ordre ou un identifiant décalé par une insertion ne sont pas des changements.
//! Les flux d'essai sont rejoués par `flux`, et les listes alignées par `aligne`.

mod aligne;
mod criteres;
mod exact;
mod flux;

pub use flux::Acces;

use crate::convertir::{csv, niveau};
use crate::json::J;
use crate::lit_fgt::{self, Arbre};
use crate::modele::*;
use crate::outils::*;
use crate::vpn::{inter, Tunnel};
use crate::{fgt_fgt, vdom, Resultat};
use aligne::{aligner, croissante, numeros};
pub(crate) use criteres::definitions_fgt;
use exact::{Doutes, Flou};
use flux::{Juge, Visee};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

pub const RAPPORT: &str = "comparaison.csv";

/// Une conversion à comparer, telle que l'outil la rend.
#[allow(clippy::large_enum_variant)]
pub enum Conversion {
    Seule(Resultat),
    /// Conf à plusieurs VDOM.
    Lot(vdom::Lot),
    /// FortiGate vers FortiGate.
    Meme(fgt_fgt::Resultat),
}
#[derive(Clone, Debug, PartialEq)]
pub struct Champ {
    pub nom: &'static str,
    pub avant: String,
    pub apres: String,
}
#[derive(Clone, Debug)]
pub struct Element {
    pub vdom: String,
    /// `rules`, `addr`, `svc`, `nats`, `routes`, `ifaces` ou `tunnels`.
    pub cat: &'static str,
    /// `added`, `removed`, `changed` ou `moved`.
    pub change: &'static str,
    pub nom: String,
    pub avant: String,
    pub apres: String,
    pub champs: Vec<Champ>,
}
#[derive(Clone, Debug)]
pub struct PointLu {
    pub vdom: String,
    pub sev: &'static str,
    pub lieu: String,
    pub msg: String,
    /// Annonce un accès élargi, un blocage perdu ou du trafic en clair.
    pub risque: bool,
}
#[derive(Clone, Debug)]
pub struct Fiche {
    pub vdom: String,
    pub nom: String,
    pub ajouts: usize,
    pub retraits: usize,
    pub diff: String,
    /// Lignes changées laissées hors de l'extrait.
    pub reste: usize,
}
#[derive(Clone, Debug, Default)]
pub struct Cote2 {
    pub label: String,
    pub stats: Vec<(&'static str, usize)>,
}
#[derive(Clone, Debug, Default)]
pub struct Comparaison {
    pub a: Cote2,
    pub b: Cote2,
    pub elements: Vec<Element>,
    pub n: usize,
    pub pareils: usize,
    pub ouverts: Vec<Acces>,
    pub fermes: Vec<Acces>,
    pub aveugle: bool,
    pub nouveaux: Vec<PointLu>,
    pub partis: Vec<PointLu>,
    pub fichiers: Vec<Fiche>,
    /// Ce qui n'a pas été comparé, ou seulement en partie.
    pub notes: Vec<String>,
    /// VDOM, puis `added`, `removed`, `changed` ou `same`. Vide pour une conf sans VDOM.
    pub vdoms: Vec<(String, &'static str)>,
}
pub const PARTIES: [(&str, &str); 7] = [("rules", "Règle"), ("addr", "Adresse"), ("svc", "Service"), ("nats", "NAT"), ("routes", "Route"), ("ifaces", "Interface"), ("tunnels", "Tunnel VPN")];
const CHANGES: [(&str, &str); 4] = [("added", "Ajouté"), ("removed", "Retiré"), ("changed", "Modifié"), ("moved", "Déplacé")];

/* ---------- entrée ---------- */

impl Conversion {
    /// Produit écrit.
    fn cible(&self) -> &'static str {
        let de = |r: &Resultat| if r.ir.fgt { "Stormshield" } else { "FortiGate" };
        match self {
            Conversion::Seule(r) => de(r),
            Conversion::Lot(l) => l.vdoms.first().map_or("Stormshield", |u| de(&u.r)),
            Conversion::Meme(_) => "FortiGate",
        }
    }
    /// Produit lu.
    pub fn source(&self) -> &'static str {
        match self {
            Conversion::Seule(r) if !r.ir.source.is_empty() => r.ir.source,
            Conversion::Seule(r) if !r.ir.fgt => "Stormshield",
            _ => "FortiGate",
        }
    }
    fn vide(&self) -> bool {
        match self {
            Conversion::Seule(r) => r.vide(),
            Conversion::Lot(l) => l.vdoms.iter().all(|u| u.r.vide()),
            Conversion::Meme(r) => r.vide(),
        }
    }
    fn stats(&self) -> Vec<(&'static str, usize)> {
        let un = |r: &Resultat| { let s = &r.stats; vec![("rules", s.rules), ("ok", s.ok), ("check", s.check), ("manual", s.manual), ("addr", s.addr), ("svc", s.svc), ("nats", s.nats), ("routes", s.routes), ("ifaces", s.ifaces), ("tunnels", s.tunnels)] };
        match self {
            Conversion::Seule(r) => un(r),
            Conversion::Lot(l) => l.vdoms.iter().map(|u| un(&u.r)).reduce(|a, b| a.into_iter().zip(b).map(|(x, y)| (x.0, x.1 + y.1)).collect()).unwrap_or_default(),
            Conversion::Meme(r) => { let s = &r.stats; vec![("rules", s.regles), ("ok", s.reprises), ("check", s.a_verifier), ("manual", s.a_la_main), ("ifaces", s.interfaces), ("sections", s.sections), ("secrets", s.secrets)] }
        }
    }
}

/// Ce qu'on compare pour une conf, ou pour un de ses VDOM.
struct Vue {
    nom: String,
    ir: Ir,
    /// Modèle des flux, quand il diffère de celui affiché.
    flux: Option<Ir>,
    /// Nom d'origine des interfaces, quand la conf écrite en a changé.
    sources: HashMap<String, String>,
    points: Vec<PointLu>,
    fichiers: Vec<(&'static str, String)>,
    /// L'outil écrit lui-même les accès d'administration.
    vers_fgt: bool,
    /// Critères que les flux d'essai ne jugent pas, par règle, et conf lue dont ils viennent.
    criteres: HashMap<String, Vec<Condition>>,
    lu: Option<Ir>,
    /// FortiGate vers FortiGate : la conf écrite, découpée.
    arbre: Option<Rc<Arbre>>,
    /// Comptes que la conversion a éteints.
    actifs: HashSet<String>,
}
fn risque(msg: &str) -> bool {
    msg.starts_with(RISQUE) || msg.contains("ACCÈS ÉLARGI")
}
fn vue(nom: &str, r: &Resultat) -> Vue {
    let mut points = vec![];
    let mut dire = |sev, lieu: String, msg: String, grave: bool| if sev != "info" { points.push(PointLu { vdom: String::new(), sev, risque: grave || risque(&msg), lieu, msg }) };
    for p in &r.ir.issues {
        dire(p.sev, p.lieu.clone(), p.msg.clone(), false);
    }
    for t in &r.trace {
        let perdu = t.a_regler() && (t.effet == "Accès élargi" || t.effet.starts_with("Blocage"));
        for f in &t.flags {
            dire(f.sev, if t.tunnel() { t.de.clone() } else { format!("Règle {}", t.de) }, f.msg.clone(), perdu && f.sev == "manual");
        }
    }
    for d in r.verif.iter().flat_map(|v| &v.diffs).filter(|d| d.elargi && !d.attendu) {
        dire("manual", if d.id.contains(' ') { d.id.clone() } else { format!("Règle {}", d.id) }, "Accès peut-être élargi par la conversion, d'après la contre-vérification.".into(), true);
    }
    Vue { nom: nom.into(), ir: r.ir.clone(), flux: None, sources: HashMap::new(), points, fichiers: r.fichiers.iter().map(|f| (f.nom, f.texte.clone())).collect(), vers_fgt: !r.ir.fgt, criteres: criteres::lus(&r.lu), lu: Some(r.lu.clone()), arbre: None, actifs: HashSet::new() }
}
fn vues(c: &Conversion) -> Vec<Vue> {
    match c {
        Conversion::Seule(r) => vec![vue("", r)],
        Conversion::Lot(l) => l.vdoms.iter().map(|u| vue(&u.nom, &u.r)).collect(),
        // La sortie est une conf FortiGate complète : elle est relue, VDOM par VDOM.
        Conversion::Meme(r) => {
            let t = Rc::new(Arbre::lire(r.fichiers.first().map_or("", |f| f.texte.as_str())));
            let noms = if r.vdoms.is_empty() { vec![String::new()] } else { t.vdoms() };
            noms.into_iter().map(|v| {
                let ir = lit_fgt::lire_arbre(&t, &v);
                let mut f = ir.clone();
                f.completer();
                let sources = r.ifaces.iter().filter(|i| i.0 == v && !i.1.dst.is_empty()).map(|i| (i.1.dst.clone(), i.1.src.clone())).collect();
                let actifs = r.comptes_eteints.iter().filter(|c| v.is_empty() || c.0 == v).map(|c| c.1.clone()).collect();
                Vue { nom: v, ir, flux: Some(f), sources, actifs, vers_fgt: true, arbre: Some(t.clone()), ..vue_vide() }
            }).collect()
        }
    }
}
/// Points et fichiers d'une conversion FortiGate vers FortiGate : ils valent pour tout l'équipement.
fn vue_entiere(r: &fgt_fgt::Resultat) -> Vue {
    let un = |sev, lieu: String, msg: &str| PointLu { vdom: String::new(), sev, risque: risque(msg), lieu, msg: msg.into() };
    let mut points: Vec<PointLu> = r.points.iter().filter(|p| p.sev != "info").map(|p| un(p.sev, p.lieu.clone(), &p.msg)).collect();
    for l in &r.regles {
        let lieu = format!("{}{} {}", if l.vdom.is_empty() { String::new() } else { format!("VDOM {}, ", l.vdom) }, l.section, clean(&l.de));
        points.extend(l.marques.iter().filter(|m| m.sev != "info").map(|m| un(m.sev, lieu.clone(), &m.msg)));
    }
    Vue { points, fichiers: r.fichiers.iter().map(|f| (f.nom, f.texte.clone())).collect(), vers_fgt: true, ..vue_vide() }
}

/// Compare deux conversions. `noms` : comment les appeler ; vide : le produit lu.
pub fn comparer(a: &Conversion, b: &Conversion, noms: [&str; 2]) -> Result<Comparaison, String> {
    for (c, q) in [(a, "l'ancienne"), (b, "la nouvelle")] {
        if c.vide() {
            return Err(format!("rien de reconnu dans {q} conf : aucune comparaison possible"));
        }
    }
    if a.cible() != b.cible() {
        return Err(format!("les deux conversions n'ont pas la même cible : {} pour l'ancienne, {} pour la nouvelle. Comparer deux conversions vers le même produit", a.cible(), b.cible()));
    }
    if matches!(a, Conversion::Meme(_)) != matches!(b, Conversion::Meme(_)) {
        return Err("une conversion FortiGate vers FortiGate ne se compare qu'à une autre du même genre".into());
    }
    let cote = |c: &Conversion, n: &str| Cote2 { label: if n.is_empty() { c.source().into() } else { n.into() }, stats: c.stats() };
    let mut o = Comparaison { a: cote(a, noms[0]), b: cote(b, noms[1]), ..Default::default() };
    if a.source() != b.source() {
        o.notes.push(format!("Sources de marques différentes ({} puis {}) : les noms et les identifiants ne se correspondent pas toujours. Se fier d'abord aux accès ouverts et fermés.", a.source(), b.source()));
    }
    let (va, mut vb) = (vues(a), vues(b).into_iter().map(Some).collect::<Vec<_>>());
    let seuls = va.len() == 1 && vb.len() == 1;
    let plusieurs = !seuls || (!va[0].nom.is_empty() && matches!(a, Conversion::Meme(_)));
    let mut couples: Vec<(Option<Vue>, Option<Vue>)> = vec![];
    for x in va {
        let mut j = vb.iter().position(|y| y.as_ref().is_some_and(|y| seuls || y.nom == x.nom));
        // Une conf sans VDOM répond au VDOM principal de l'autre.
        if j.is_none() && x.nom.is_empty() {
            j = vb.iter().position(|y| y.as_ref().is_some_and(|y| y.nom == "root")).or((!vb.is_empty()).then_some(0));
            o.notes.push(format!("L'ancienne conf n'a pas de VDOM : elle est comparée au VDOM « {} » de la nouvelle.", j.and_then(|j| vb[j].as_ref()).map_or("", |v| &v.nom)));
        }
        couples.push((Some(x), j.and_then(|j| vb[j].take())));
    }
    if let Some(k) = vb.iter().position(|y| y.as_ref().is_some_and(|y| y.nom.is_empty())) {
        if let Some(c) = couples.iter().position(|c| c.1.is_none() && c.0.as_ref().is_some_and(|v| v.nom == "root")).or(couples.iter().position(|c| c.1.is_none())) {
            couples[c].1 = vb[k].take();
            o.notes.push(format!("La nouvelle conf n'a pas de VDOM : elle est comparée au VDOM « {} » de l'ancienne.", couples[c].0.as_ref().map_or("", |v| &v.nom)));
        }
    }
    couples.extend(vb.into_iter().flatten().map(|y| (None, Some(y))));
    let premier = |de_b: bool| couples.iter().find_map(|(x, y)| if de_b { y } else { x }.as_ref()?.arbre.clone());
    let globales = premier(false).zip(premier(true));
    for (x, y) in couples {
        let nom = [&y, &x].into_iter().flatten().map(|v| v.nom.clone()).find(|n| !n.is_empty()).filter(|_| plusieurs).unwrap_or_default();
        let mut c = Comparaison::default();
        let etat = match (&x, &y) {
            (Some(x), Some(y)) => {
                une(x, y, &mut c);
                if c.identique() { "same" } else { "changed" }
            }
            (Some(x), None) => {
                une(x, &absente(x), &mut c);
                c.notes.push("VDOM retiré : tout ce qu'il contenait est compté comme retiré.".into());
                "removed"
            }
            (None, Some(y)) => {
                une(&absente(y), y, &mut c);
                c.notes.push("VDOM ajouté : tout ce qu'il contient est compté comme ajouté.".into());
                "added"
            }
            _ => continue,
        };
        if !nom.is_empty() {
            o.vdoms.push((nom.clone(), etat));
        }
        o.ajouter(&nom, c);
    }
    match (a, b) {
        (Conversion::Meme(a), Conversion::Meme(b)) => {
            let mut c = Comparaison::default();
            suite(&vue_entiere(a), &vue_entiere(b), &HashMap::new(), &mut c);
            if let Some((x, y)) = globales.as_ref() {
                let neutre = HashMap::new();
                c.nouveaux.extend(criteres::sections(&criteres::Lecture::new(x, "", &ports_meme(a, b)), &criteres::Lecture::new(y, "", &neutre), true).iter().map(|s| section_changee(s)));
            }
            o.ajouter("", c);
            o.notes.push("FortiGate vers FortiGate : seules les règles « firewall policy » et leurs objets sont comparés par le sens. Les autres sections le sont par le texte du fichier, et un changement dans une section qui filtre est un risque.".into());
        }
        // Ce qui concerne l'équipement entier est déjà répété dans chaque VDOM concerné.
        (Conversion::Lot(a), Conversion::Lot(b)) => {
            let generaux = |l: &vdom::Lot| Vue { points: l.points.iter().filter(|p| p.sev != "info").map(|p| PointLu { vdom: String::new(), sev: p.sev, risque: risque(&p.msg), lieu: p.lieu.clone(), msg: p.msg.clone() }).collect(), ..absente(&vue_vide()) };
            let mut c = Comparaison::default();
            suite(&generaux(a), &generaux(b), &HashMap::new(), &mut c);
            c.nouveaux.retain(|p| !o.nouveaux.iter().any(|x| x.lieu == p.lieu && x.msg == p.msg));
            c.partis.retain(|p| !o.partis.iter().any(|x| x.lieu == p.lieu && x.msg == p.msg));
            o.ajouter("", c);
        }
        _ => {}
    }
    o.notes = uniq(std::mem::take(&mut o.notes));
    Ok(o)
}
/// Une section qui filtre a changé, et rien ne dit ce qu'elle ouvre.
fn section_changee(s: &str) -> PointLu {
    PointLu { vdom: String::new(), sev: "manual", risque: true, lieu: format!("Section « {s} »"), msg: format!("{RISQUE}la section « {s} » a changé et n'a pas été jugée. Elle filtre du trafic : un accès a pu s'ouvrir. À comparer à la main.") }
}
/// Ports de l'ancienne conf écrite, sous leur nom de la nouvelle : ceux qui viennent du même port lu.
fn ports_meme(a: &fgt_fgt::Resultat, b: &fgt_fgt::Resultat) -> HashMap<String, String> {
    let m: HashMap<(&str, &str), &str> = b.ifaces.iter().filter(|i| !i.1.dst.is_empty()).map(|i| ((i.0.as_str(), i.1.src.as_str()), i.1.dst.as_str())).collect();
    a.ifaces.iter().filter(|i| !i.1.dst.is_empty()).filter_map(|i| Some((i.1.dst.clone(), m.get(&(i.0.as_str(), i.1.src.as_str()))?.to_string()))).collect()
}
fn vue_vide() -> Vue {
    Vue { nom: String::new(), ir: Ir::default(), flux: None, sources: HashMap::new(), points: vec![], fichiers: vec![], vers_fgt: false, criteres: HashMap::new(), lu: None, arbre: None, actifs: HashSet::new() }
}
/// Le côté qui manque quand un VDOM apparaît ou disparaît.
fn absente(de: &Vue) -> Vue {
    Vue { ir: Ir { fgt: de.ir.fgt, source: de.ir.source, ..Default::default() }, vers_fgt: de.vers_fgt, ..vue_vide() }
}

impl Comparaison {
    fn ajouter(&mut self, vdom: &str, mut c: Comparaison) {
        c.elements.iter_mut().for_each(|x| x.vdom = vdom.into());
        c.ouverts.iter_mut().chain(&mut c.fermes).for_each(|x| x.vdom = vdom.into());
        c.nouveaux.iter_mut().chain(&mut c.partis).for_each(|x| x.vdom = vdom.into());
        c.fichiers.iter_mut().for_each(|x| x.vdom = vdom.into());
        self.elements.append(&mut c.elements);
        self.ouverts.append(&mut c.ouverts);
        self.fermes.append(&mut c.fermes);
        self.nouveaux.append(&mut c.nouveaux);
        self.partis.append(&mut c.partis);
        self.fichiers.append(&mut c.fichiers);
        self.notes.extend(c.notes.into_iter().map(|n| if vdom.is_empty() { n } else { format!("VDOM {vdom} : {n}") }));
        (self.n, self.pareils, self.aveugle) = (self.n + c.n, self.pareils + c.pareils, self.aveugle | c.aveugle);
    }
    pub fn identique(&self) -> bool {
        self.elements.is_empty() && self.n == self.pareils && self.ouverts.is_empty() && self.fermes.is_empty() && self.nouveaux.is_empty() && self.partis.is_empty() && self.fichiers.is_empty()
            && self.vdoms.iter().all(|v| v.1 == "same" || v.1 == "changed")
    }
    pub fn compte(&self, cat: &str, change: &str) -> usize {
        self.elements.iter().filter(|x| x.cat == cat && x.change == change).count()
    }
    pub fn risques(&self) -> impl Iterator<Item = &PointLu> {
        self.nouveaux.iter().filter(|p| p.risque)
    }
    /// 2 si un accès s'ouvre ou si un risque apparaît.
    pub fn code(&self) -> u8 {
        if self.ouverts.is_empty() && self.risques().next().is_none() { 0 } else { 2 }
    }
    pub fn rapport(&self) -> String {
        let mut l: Vec<Vec<String>> = vec!["Partie;VDOM;Changement;Nom;Détail;Avant;Après".split(';').map(str::to_string).collect()];
        let mut ligne = |x: [&str; 7]| l.push(x.map(str::to_string).into());
        ligne(["Conversions", "", "", "", "", &self.a.label, &self.b.label]);
        ligne(["Bilan", "", "", "", &self.bilan(), "", ""]);
        for (k, s) in [("Accès ouvert", &self.ouverts), ("Accès fermé", &self.fermes)] {
            s.iter().for_each(|x| ligne([k, &x.vdom, "", &if x.regle.is_empty() { String::new() } else { format!("Règle {}", x.regle) }, &format!("{} ({} flux d'essai)", x.ex, x.count), &x.avant, &x.apres]));
        }
        for (k, s) in [("Apparu", &self.nouveaux), ("Disparu", &self.partis)] {
            s.iter().for_each(|p| ligne([if p.risque { "Risque" } else { "Point d'attention" }, &p.vdom, k, &p.lieu, &p.msg, if k == "Disparu" { niveau(p.sev) } else { "" }, if k == "Apparu" { niveau(p.sev) } else { "" }]));
        }
        for x in &self.elements {
            let (partie, change) = (mot(&PARTIES, x.cat), mot(&CHANGES, x.change));
            if x.champs.is_empty() {
                ligne([partie, &x.vdom, change, &x.nom, "", &x.avant, &x.apres]);
            }
            x.champs.iter().for_each(|c| ligne([partie, &x.vdom, change, &x.nom, c.nom, &c.avant, &c.apres]));
        }
        for f in &self.fichiers {
            ligne(["Fichier", &f.vdom, "Modifié", &f.nom, &format!("{} ligne(s) ajoutée(s), {} retirée(s)", f.ajouts, f.retraits), "", ""]);
        }
        for (n, e) in self.vdoms.iter().filter(|v| v.1 == "added" || v.1 == "removed") {
            ligne(["VDOM", n, mot(&CHANGES, e), n, "", "", ""]);
        }
        self.notes.iter().for_each(|n| ligne(["Note", "", "", "", n, "", ""]));
        csv(&l)
    }
    /// Une phrase : ce qui change pour le trafic, puis le reste.
    pub fn bilan(&self) -> String {
        if self.identique() {
            return "Aucun changement entre les deux conversions.".into();
        }
        format!("{} accès ouvert(s), {} accès fermé(s), {} changement(s), {} risque(s) apparu(s). {} flux d'essai rejoués, {} de même issue.", self.ouverts.len(), self.fermes.len(), self.elements.len(), self.risques().count(), self.n, self.pareils)
    }
    pub fn json(&self) -> J {
        let t = |s: &str| J::T(s.into());
        let n = |x: usize| J::N(x as f64);
        let cote = |c: &Cote2| J::O(vec![("label", t(&c.label)), ("stats", J::O(c.stats.iter().map(|(k, v)| (*k, n(*v))).collect()))]);
        let acces = |l: &[Acces]| J::L(l.iter().map(|x| J::O(vec![("vdom", t(&x.vdom)), ("ex", t(&x.ex)), ("count", n(x.count)), ("rule", t(&x.regle)), ("before", t(&x.avant)), ("after", t(&x.apres))])).collect());
        let points = |l: &[PointLu]| J::L(l.iter().map(|p| J::O(vec![("vdom", t(&p.vdom)), ("sev", t(p.sev)), ("risk", J::B(p.risque)), ("where", t(&p.lieu)), ("msg", t(&p.msg))])).collect());
        let mut comptes: HashMap<(&str, &str), usize> = HashMap::new();
        self.elements.iter().for_each(|x| *comptes.entry((x.cat, x.change)).or_default() += 1);
        J::O(vec![
            ("a", cote(&self.a)),
            ("b", cote(&self.b)),
            ("same", J::B(self.identique())),
            ("code", n(self.code().into())),
            ("summary", J::T(self.bilan())),
            ("counts", J::O(PARTIES.iter().map(|(c, _)| (*c, J::O(CHANGES.iter().map(|(k, _)| (*k, n(comptes.get(&(*c, *k)).copied().unwrap_or(0)))).collect()))).collect())),
            ("items", J::L(self.elements.iter().map(|x| J::O(vec![
                ("vdom", t(&x.vdom)), ("cat", t(x.cat)), ("change", t(x.change)), ("name", t(&x.nom)), ("before", t(&x.avant)), ("after", t(&x.apres)),
                ("fields", J::L(x.champs.iter().map(|c| J::O(vec![("field", t(c.nom)), ("before", t(&c.avant)), ("after", t(&c.apres))])).collect())),
            ])).collect())),
            ("flows", J::O(vec![("n", n(self.n)), ("same", n(self.pareils)), ("opened", acces(&self.ouverts)), ("closed", acces(&self.fermes)), ("blind", J::B(self.aveugle))])),
            ("points", J::O(vec![("new", points(&self.nouveaux)), ("gone", points(&self.partis))])),
            ("files", J::L(self.fichiers.iter().map(|f| J::O(vec![("vdom", t(&f.vdom)), ("name", t(&f.nom)), ("added", n(f.ajouts)), ("removed", n(f.retraits)), ("diff", t(&f.diff)), ("more", n(f.reste))])).collect())),
            ("notes", J::L(self.notes.iter().map(|x| t(x)).collect())),
            ("vdoms", J::L(self.vdoms.iter().map(|(v, e)| J::O(vec![("name", t(v)), ("change", t(e))])).collect())),
            ("report", J::O(vec![("name", t(RAPPORT)), ("text", J::T(self.rapport()))])),
        ])
    }
}
pub fn partie(cat: &str) -> &'static str {
    mot(&PARTIES, cat)
}
pub fn changement(c: &str) -> &'static str {
    mot(&CHANGES, c)
}
fn mot(l: &[(&'static str, &'static str)], k: &str) -> &'static str {
    l.iter().find(|x| x.0 == k).map_or("", |x| x.1)
}

/* ---------- une conf, ou un VDOM ---------- */

/// Nom commun aux deux côtés d'une interface : celui de l'ancienne, si elle existe des deux côtés.
struct Ports {
    de_a: HashMap<String, String>,
    de_b: HashMap<String, String>,
    couples: Vec<(String, String)>,
}
fn connue(i: &Iface) -> bool {
    i.genre != TypeIf::Inconnu
}
fn apparier_ports(a: &Vue, b: &Vue) -> Ports {
    let bas = |v: &Vue, i: &Iface| v.ir.map_if(&i.name).to_lowercase();
    let source = |v: &Vue, i: &Iface| v.sources.get(&i.name).unwrap_or(&i.name).clone();
    let reseau = |_: &Vue, i: &Iface| i.ip.map_or(String::new(), |(x, l)| format!("{}/{l}", net_start(x, l)));
    let memes = a.ir.fgt == b.ir.fgt && a.ir.source == b.ir.source;
    type Cle<'c> = &'c dyn Fn(&Vue, &Iface) -> String;
    let ordre: [Cle; 3] = if memes { [&source, &bas, &reseau] } else { [&bas, &source, &reseau] };
    let mut p = Ports { de_a: HashMap::new(), de_b: HashMap::new(), couples: vec![] };
    for cle in ordre {
        // Une clé portée par deux interfaces ne dit pas laquelle prendre.
        let libres = |v: &Vue, pris: &HashMap<String, String>| {
            let mut m: HashMap<String, Option<String>> = HashMap::new();
            for i in v.ir.ifaces.values().filter(|i| !pris.contains_key(&i.name)) {
                m.entry(cle(v, i)).and_modify(|x| *x = None).or_insert(Some(i.name.clone()));
            }
            m
        };
        let (la, lb) = (libres(a, &p.de_a), libres(b, &p.de_b));
        for i in a.ir.ifaces.values() {
            let k = cle(a, i);
            if let (false, Some(Some(x)), Some(Some(y))) = (k.is_empty(), la.get(&k), lb.get(&k)) {
                if *x == i.name {
                    p.de_a.insert(x.clone(), y.clone());
                    p.de_b.insert(y.clone(), x.clone());
                    p.couples.push((x.clone(), y.clone()));
                }
            }
        }
    }
    p
}

/// Une règle ou un NAT, avec l'empreinte de ce que chaque critère vaut.
struct Lue<'a> {
    r: &'a Regle,
    s: (u64, Rc<Cote>),
    d: (u64, Rc<Cote>),
    v: (u64, Services),
    sif: String,
    dif: String,
    /// NAT : adresses et port traduits.
    vers: [(u64, String); 3],
    /// Tout ce qui décide du trafic.
    sens: u64,
}
struct Lecteur<'a> {
    ir: &'a Ir,
    r: Resolveur<'a>,
    ports: &'a HashMap<String, String>,
    adr: HashMap<(Vec<String>, bool), (u64, Rc<Cote>)>,
    svc: HashMap<Vec<String>, (u64, Services)>,
}
impl<'a> Lecteur<'a> {
    fn new(ir: &'a Ir, ports: &'a HashMap<String, String>) -> Self {
        Lecteur { ir, r: Resolveur::new(ir), ports, adr: HashMap::new(), svc: HashMap::new() }
    }
    fn adresses(&mut self, l: &[String], neg: bool) -> (u64, Rc<Cote>) {
        if let Some(x) = self.adr.get(&(l.to_vec(), neg)) {
            return x.clone();
        }
        let c = self.r.cote(l, neg);
        let mut op = c.op.clone();
        op.sort();
        // « internet » suit les réseaux internes : une route de plus ne change pas la règle.
        let net = l.iter().any(|n| n == "internet");
        let (iv, noms): (Vec<Iv>, Vec<String>) = if net { (vec![], tries(l)) } else if c.missing { (c.iv.clone(), tries(l)) } else { (c.iv.clone(), vec![]) };
        let x = (empreinte((iv, op, c.all, net, c.missing, noms, neg && (net || c.missing))), Rc::new(c));
        self.adr.insert((l.to_vec(), neg), x.clone());
        x
    }
    fn services(&mut self, l: &[String]) -> (u64, Services) {
        if let Some(x) = self.svc.get(l) {
            return x.clone();
        }
        let v = self.r.svcs(l);
        let noms = if self.ir.svc_inconnu(l) { tries(l) } else { vec![] };
        let x = (empreinte((sl(&v).map(|v| atomes(v).iter().map(|a| (a.p, a.a, a.b)).collect::<Vec<_>>()), noms)), v);
        self.svc.insert(l.to_vec(), x.clone());
        x
    }
    /// Interface sous son nom de la nouvelle conf.
    fn iface(&self, n: &str) -> String {
        self.ports.get(n).cloned().unwrap_or(n.into())
    }
    fn liste(&self, l: &[String]) -> String {
        tries(&l.iter().filter(|n| *n != "any").map(|n| self.iface(n)).collect::<Vec<_>>()).join(", ")
    }
    fn regle(&mut self, r: &'a Regle, nat: bool) -> Lue<'a> {
        let (s, d, v) = (self.adresses(&r.src, r.src_neg), self.adresses(&r.dst, r.dst_neg), self.services(&r.svc));
        let adr = |x: &mut Self, t: &Option<String>| match t {
            None => (0, String::new()),
            Some(t) => match t.strip_prefix("@if:") {
                Some(n) => { let n = x.iface(n); (empreinte(("if", &n)), format!("adresse de « {n} »")) }
                None => (x.adresses(std::slice::from_ref(t), false).0, citer(t)),
            },
        };
        let port = match &r.to_dst_port { None => (0, String::new()), Some(t) => (self.services(std::slice::from_ref(t)).0, citer(t)) };
        let vers = [adr(self, &r.to_src), adr(self, &r.to_dst), port];
        let (sif, dif) = (self.liste(&r.sif), self.liste(&r.dif));
        // Une ligne de NAT ne laisse passer ni ne bloque rien.
        let sens = empreinte((r.on, r.pass || nat, r.reset && !nat, s.0, d.0, v.0, &sif, &dif, r.qui.as_ref().map(|q| &q.texte), (r.via_ipsec, r.avant_vpn, r.vide, r.keep, &r.route, r.vise_vip), (vers[0].0, vers[1].0, vers[2].0)));
        Lue { r, s, d, v, sif, dif, vers, sens }
    }
}
fn citer(t: &str) -> String {
    clean(t)
}
fn tries(l: &[String]) -> Vec<String> {
    let mut l = l.to_vec();
    l.sort();
    l.dedup();
    l
}
/// Services triés, ports qui se suivent réunis.
fn atomes(l: &[Atom]) -> Vec<Atom> {
    let mut l = l.to_vec();
    l.sort_by_key(|x| (x.p, x.a, x.b));
    let mut o: Vec<Atom> = vec![];
    for x in l {
        match o.last_mut().filter(|d| **d == x || ([6, 17, 132].contains(&d.p) && d.p == x.p && x.a <= d.b + 1)) {
            Some(d) => d.b = d.b.max(x.b),
            None => o.push(x),
        }
    }
    o
}

/* ---------- textes ---------- */

const MONTRES: usize = 8;
fn suite_de(l: Vec<String>, vide: &str) -> String {
    let n = l.len();
    if n == 0 { vide.into() } else { format!("{}{}", premiers(&l, MONTRES), if n > MONTRES { format!(" et {} autre(s)", n - MONTRES) } else { String::new() }) }
}
fn plage(v: &Iv) -> String {
    if *v == (0, MAX) {
        return "toutes les adresses".into();
    }
    match span_len(v.0, v.1) {
        Some(32) => n2ip(v.0),
        Some(l) => format!("{}/{l}", n2ip(v.0)),
        None => format!("{}-{}", n2ip(v.0), n2ip(v.1)),
    }
}
fn plages(l: &[Iv]) -> Vec<String> {
    l.iter().take(MONTRES + 1).map(plage).chain(l.iter().skip(MONTRES + 1).map(|_| String::new())).collect()
}
fn ports(l: &[Atom]) -> Vec<String> {
    l.iter().map(|a| {
        let p = pname(a.p).map_or(format!("IP {}", a.p), str::to_string);
        if a.avec_ports() || a.p == 132 { format!("{p}/{}", a.ports()) } else if a.p == 1 && !(a.a <= 0 && a.b >= 255) { format!("{p} type {}", a.ports()) } else { p }
    }).collect()
}
fn noms(l: &[String], neg: bool) -> String {
    let t = if l.iter().any(|n| n == "any") { "tout".into() } else { suite_de(l.iter().map(|n| citer(n)).collect(), "rien") };
    if neg { format!("tout sauf {t}") } else { t }
}
fn ou<'t>(t: &'t str, vide: &'t str) -> &'t str {
    if t.is_empty() { vide } else { t }
}
fn oui(b: bool) -> String {
    if b { "oui" } else { "non" }.into()
}
fn action(r: &Regle) -> &'static str {
    match (r.pass, r.reset) {
        (true, _) => "autorise",
        (false, true) => "bloque et répond",
        _ => "bloque",
    }
}
/// Les mêmes noms des deux côtés ne montrent rien : ce que chacun a seul est ajouté.
fn distinguer(a: String, b: String, seuls: impl FnOnce() -> (Vec<String>, Vec<String>)) -> (String, String) {
    if a != b {
        return (a, b);
    }
    let (x, y) = seuls();
    let dire = |t: String, l: Vec<String>| if l.is_empty() { t } else { format!("{t}, avec en plus {}", suite_de(l, "")) };
    (dire(a, x), dire(b, y))
}
fn que_la(a: &Cote, b: &Cote) -> (Vec<String>, Vec<String>) {
    let un = |a: &Cote, b: &Cote| {
        let mut l = plages(&inter(&a.iv, &invert(&b.iv)));
        l.extend(a.op.iter().filter(|t| !b.op.contains(t)).map(|t| t.replace("fqdn:", "")));
        l
    };
    (un(a, b), un(b, a))
}
fn que_la_svc(a: &Services, b: &Services) -> (Vec<String>, Vec<String>) {
    let l = flux::ecart_svc(a, b);
    let (x, y): (Vec<Atom>, Vec<Atom>) = l.into_iter().partition(|x| sl(a).is_some_and(|a| a.iter().any(|z| z.p == x.p && z.a <= x.a && z.b >= x.a)));
    (ports(&x), ports(&y))
}

impl Lue<'_> {
    fn nom(&self, ids: bool) -> String {
        let r = self.r;
        if ids || r.name.is_empty() { r.id.clone() } else { format!("{} {}", r.id, citer(&r.name)) }
    }
    fn resume(&self, nat: bool) -> String {
        let r = self.r;
        let via = |t: &str| if t.is_empty() { String::new() } else { format!(" ({t})") };
        let quoi = if nat {
            let mut l = vec![];
            for (k, v) in ["source", "destination", "port"].iter().zip(&self.vers) {
                if !v.1.is_empty() {
                    l.push(format!("{k} {}", v.1));
                }
            }
            if r.keep || l.is_empty() { "sans traduction".into() } else { format!("traduit {}", l.join(", ")) }
        } else {
            action(r).to_string()
        };
        format!("{}{quoi} : {}{} vers {}{}, {}", if r.on { "" } else { "éteinte, " }, noms(&r.src, r.src_neg), via(&self.sif), noms(&r.dst, r.dst_neg), via(&self.dif), noms(&r.svc, false).replace("tout", "tous les services"))
    }
    fn champs(&self, b: &Lue, nat: bool, criteres: [&[Condition]; 2]) -> Vec<Champ> {
        let (a, x, y) = (self, self.r, b.r);
        let mut o = vec![];
        let mut c = |nom, diff: bool, (avant, apres): (String, String)| if diff { o.push(Champ { nom, avant, apres }) };
        c("État", x.on != y.on, (if x.on { "active" } else { "éteinte" }.into(), if y.on { "active" } else { "éteinte" }.into()));
        c("Action", !nat && (x.pass, x.reset) != (y.pass, y.reset), (action(x).into(), action(y).into()));
        c("Exception", x.keep != y.keep, (oui(x.keep), oui(y.keep)));
        if a.s.0 != b.s.0 {
            c("Source", true, distinguer(noms(&x.src, x.src_neg), noms(&y.src, y.src_neg), || que_la(&a.s.1, &b.s.1)));
        }
        if a.d.0 != b.d.0 {
            c("Destination", true, distinguer(noms(&x.dst, x.dst_neg), noms(&y.dst, y.dst_neg), || que_la(&a.d.1, &b.d.1)));
        }
        if a.v.0 != b.v.0 {
            c("Service", true, distinguer(noms(&x.svc, false), noms(&y.svc, false), || que_la_svc(&a.v.1, &b.v.1)));
        }
        let ifc = |t: &str| ou(t, "toutes").to_string();
        c("Interface d'entrée", a.sif != b.sif, (ifc(&a.sif), ifc(&b.sif)));
        c("Interface de sortie", a.dif != b.dif, (ifc(&a.dif), ifc(&b.dif)));
        let qui = |r: &Regle| r.qui.as_ref().map_or("tout le monde".into(), |q| clean(&q.texte));
        c("Utilisateurs", qui(x) != qui(y), (qui(x), qui(y)));
        c("Seulement depuis un tunnel", x.via_ipsec != y.via_ipsec, (oui(x.via_ipsec), oui(y.via_ipsec)));
        let vip = |r: &Regle| r.vise_vip.map_or("selon la version".into(), oui);
        c("Bloque aussi les redirections", !nat && !x.pass && !y.pass && x.vise_vip != y.vise_vip, (vip(x), vip(y)));
        c("Avant chiffrement", x.avant_vpn != y.avant_vpn, (oui(x.avant_vpn), oui(y.avant_vpn)));
        let lien = |r: &Regle| clean(r.route.as_deref().unwrap_or("aucun"));
        c("Lien imposé", x.route != y.route, (lien(x), lien(y)));
        for (k, nom) in ["Source traduite", "Destination traduite", "Port traduit"].into_iter().enumerate() {
            let (p, q) = (&a.vers[k], &b.vers[k]);
            let (t, u) = (ou(&p.1, "aucune").to_string(), ou(&q.1, "aucune").to_string());
            c(nom, p.0 != q.0, if t == u { (format!("{t} (ancienne valeur)"), format!("{u} (nouvelle valeur)")) } else { (t, u) });
        }
        for cle in uniq(criteres.iter().flat_map(|l| l.iter()).map(|x| x.cle.clone())) {
            let [p, q] = criteres.map(|l| l.iter().find(|x| x.cle == cle));
            if p.zip(q).is_some_and(|(p, q)| p.egal(q)) {
                continue;
            }
            let dit = |x: Option<&Condition>| x.map(|x| x.dit.clone()).filter(|t| !t.is_empty()).unwrap_or("aucun".into());
            let (t, u) = (dit(p), dit(q));
            c(if cle == "schedule" { "Horaire" } else { "Critère" }, true, if t == u { (format!("{t} (ancienne valeur)"), format!("{u} (nouvelle valeur)")) } else { (t, u) });
        }
        c("Journal", x.log != y.log, (oui(x.log), oui(y.log)));
        c("Nom", x.name != y.name, (clean(&x.name), clean(&y.name)));
        c("Commentaire", x.comment != y.comment, (clean(&x.comment), clean(&y.comment)));
        let effet = |r: &Regle| ou(r.effet, "fidèle").to_string();
        c("Conversion", x.effet != y.effet, (effet(x), effet(y)));
        o
    }
}

/* ---------- appariement des règles ---------- */

/// Couples de règles, et si les identifiants ont glissé.
fn apparier(a: &[Lue], b: &[Lue], stables: bool) -> (Vec<(usize, usize)>, bool) {
    let avec_nom = |l: &Lue| (l.sens, l.r.name.clone());
    let (na, nb) = numeros(a.iter().map(avec_nom), b.iter().map(avec_nom));
    let (sa, sb) = numeros(a.iter().map(|x| x.sens), b.iter().map(|x| x.sens));
    let mut ids: HashMap<&str, Vec<usize>> = HashMap::new();
    b.iter().enumerate().rev().for_each(|(j, x)| ids.entry(&x.r.id).or_default().push(j));
    let par_id: Vec<(usize, usize)> = a.iter().enumerate().filter_map(|(i, x)| Some((i, ids.get_mut(x.r.id.as_str())?.pop()?))).collect();
    let justes = par_id.iter().filter(|(i, j)| sa[*i] == sb[*j]).count();
    let suite = aligner(&na, &nb);
    let (mut pa, mut pb) = (vec![None; a.len()], vec![None; b.len()]);
    let pose = |pa: &mut Vec<Option<usize>>, pb: &mut Vec<Option<usize>>, i: usize, j: usize| if pa[i].is_none() && pb[j].is_none() { (pa[i], pb[j]) = (Some(j), Some(i)) };
    let libres = |p: &[Option<usize>]| (0..p.len()).filter(|&i| p[i].is_none()).collect::<Vec<_>>();
    // Les identifiants tiennent s'ils retrouvent autant de règles inchangées que le contenu seul.
    let glisse = justes < suite.len() || (!stables && justes == 0);
    if !glisse {
        par_id.iter().for_each(|&(i, j)| pose(&mut pa, &mut pb, i, j));
    } else {
        suite.iter().for_each(|&(i, j)| pose(&mut pa, &mut pb, i, j));
    }
    // Même contenu : d'abord dans le même intervalle, sinon la règle a changé de place.
    let (la, lb) = (libres(&pa), libres(&pb));
    let places = Intervalles::new(&pa);
    for memes_places in [true, false] {
        let mut m: HashMap<(u32, usize), Vec<usize>> = HashMap::new();
        let k = |n: usize| if memes_places { n } else { 0 };
        lb.iter().rev().filter(|j| pb[**j].is_none()).for_each(|&j| m.entry((sb[j], k(places.b(j)))).or_default().push(j));
        for &i in &la {
            if pa[i].is_none() {
                if let Some(j) = m.get_mut(&(sa[i], k(places.a(i)))).and_then(Vec::pop) {
                    pose(&mut pa, &mut pb, i, j);
                }
            }
        }
    }
    // Même nom, s'il est unique.
    let seuls = |l: &[Lue], p: &[Option<usize>]| {
        let mut m: HashMap<String, Option<usize>> = HashMap::new();
        libres(p).into_iter().filter(|&i| !l[i].r.name.is_empty()).for_each(|i| { m.entry(l[i].r.name.clone()).and_modify(|x| *x = None).or_insert(Some(i)); });
        m
    };
    let (ma, mb) = (seuls(a, &pa), seuls(b, &pb));
    for (n, i) in &ma {
        if let (Some(i), Some(Some(j))) = (i, mb.get(n)) {
            pose(&mut pa, &mut pb, *i, *j);
        }
    }
    if glisse {
        // Entre deux règles reconnues : la plus ressemblante, avec au moins deux critères sur trois.
        let places = Intervalles::new(&pa);
        let mut m: HashMap<usize, Vec<usize>> = HashMap::new();
        libres(&pb).into_iter().for_each(|j| m.entry(places.b(j)).or_default().push(j));
        for i in libres(&pa) {
            let Some(l) = m.get(&places.a(i)) else { continue };
            let note = |j: usize| {
                let (x, y) = (&a[i], &b[j]);
                let egaux = [x.s.0 == y.s.0, x.d.0 == y.d.0, x.v.0 == y.v.0];
                let trois = egaux.iter().filter(|t| **t).count();
                // « any » des deux côtés ne rapproche pas deux règles.
                let parlant = egaux[0] && !x.s.1.all || egaux[1] && !x.d.1.all || egaux[2] && x.v.1.is_some();
                if trois < 2 || (trois == 2 && !(parlant && x.r.pass == y.r.pass && x.r.on == y.r.on)) { 0 } else { trois * 4 + usize::from(x.r.pass == y.r.pass) * 2 + usize::from((&x.sif, &x.dif) == (&y.sif, &y.dif)) }
            };
            if let Some((_, j)) = l.iter().take(300).filter(|j| pb[**j].is_none()).map(|&j| (note(j), j)).filter(|x| x.0 > 0).max_by_key(|x| (x.0, std::cmp::Reverse(x.1))) {
                pose(&mut pa, &mut pb, i, j);
            }
        }
    }
    (pa.into_iter().enumerate().filter_map(|(i, j)| Some((i, j?))).collect(), glisse)
}
/// Critères d'une règle. Une politique FortiGate qui vise des VIP est coupée en plusieurs : « 12a », « 12b ».
fn de_regle<'c>(m: &'c HashMap<String, Vec<Condition>>, id: &str) -> &'c [Condition] {
    m.get(id).or_else(|| m.get(id.trim_end_matches(|c: char| c.is_ascii_lowercase()))).map_or(&[], Vec::as_slice)
}
/// Place d'une règle par rapport à celles déjà reconnues dans l'ordre.
struct Intervalles(Vec<usize>, Vec<usize>);
impl Intervalles {
    fn new(pa: &[Option<usize>]) -> Self {
        let l: Vec<(usize, usize)> = pa.iter().enumerate().filter_map(|(i, j)| Some((i, (*j)?))).collect();
        let s = croissante(&l.iter().map(|x| x.1).collect::<Vec<_>>());
        Intervalles(s.iter().map(|&k| l[k].0).collect(), s.iter().map(|&k| l[k].1).collect())
    }
    fn a(&self, i: usize) -> usize {
        self.0.partition_point(|x| *x < i)
    }
    fn b(&self, j: usize) -> usize {
        self.1.partition_point(|x| *x < j)
    }
}

/// Règles déplacées dont l'effet est cherché une à une.
const DEPLACEES: usize = 300;

fn recoupe(a: &[Iv], b: &[Iv]) -> Option<Iv> {
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        let (d, f) = (a[i].0.max(b[j].0), a[i].1.min(b[j].1));
        if d <= f {
            return Some((d, f));
        }
        if a[i].1 < b[j].1 { i += 1 } else { j += 1 }
    }
    None
}
/// Les deux règles visent une partie des mêmes flux.
fn se_croisent(x: &Lue, y: &Lue) -> bool {
    let nommes = |a: &Cote, b: &Cote| overlaps(&Cote { iv: vec![], ..a.clone() }, &Cote { iv: vec![], ..b.clone() });
    let cote = |a: &Cote, b: &Cote| recoupe(&a.iv, &b.iv).is_some() || nommes(a, b);
    s_over(sl(&x.v.1), sl(&y.v.1)) && if_over(&x.r.sif, &y.r.sif) && if_over(&x.r.dif, &y.r.dif) && cote(&x.s.1, &y.s.1) && cote(&x.d.1, &y.d.1)
}

/// Compare deux listes ordonnées. Rend les règles à viser par les flux, et la correspondance des identifiants s'ils ont glissé.
fn listes(cat: &'static str, a: &[Lue], b: &[Lue], stables: bool, ordonnees: bool, criteres: [&HashMap<String, Vec<Condition>>; 2], o: &mut Comparaison) -> (Vec<Visee>, HashMap<String, String>) {
    let nat = cat == "nats";
    let (paires, glisse) = apparier(a, b, stables);
    let suite: HashSet<usize> = croissante(&paires.iter().map(|x| x.1).collect::<Vec<_>>()).into_iter().collect();
    let (mut visees, mut ids) = (vec![], HashMap::new());
    let (mut vus_a, mut vus_b) = (vec![false; a.len()], vec![false; b.len()]);
    let mut elements: Vec<(usize, Element)> = vec![];
    let mut deplacees = 0;
    let el = |change, nom, avant, apres, champs| Element { vdom: String::new(), cat, change, nom, avant, apres, champs };
    for (n, &(i, j)) in paires.iter().enumerate() {
        (vus_a[i], vus_b[j]) = (true, true);
        let (x, y) = (&a[i], &b[j]);
        if x.r.id != y.r.id {
            ids.insert(y.r.id.clone(), x.r.id.clone());
        }
        let mut champs = x.champs(y, nat, if nat { [&[], &[]] } else { [de_regle(criteres[0], &x.r.id), de_regle(criteres[1], &y.r.id)] });
        let (autre, bouge) = (x.sens != y.sens, ordonnees && !suite.contains(&n));
        if bouge && champs.is_empty() {
            deplacees += 1;
            if !nat && deplacees <= DEPLACEES {
                // Règles passées de l'autre côté, qui décident l'inverse pour une partie des mêmes flux.
                let mut croisees = paires.iter().filter(|(p, q)| (*p < i) != (*q < j)).filter(|(_, q)| b[*q].r.pass != y.r.pass && b[*q].r.on && y.r.on && !b[*q].r.vide && !y.r.vide);
                let effet = match croisees.find(|&&(_, q)| se_croisent(y, &b[q])) {
                    None => "aucun sur le trafic : les règles croisées ne décident pas l'inverse pour ces flux".into(),
                    Some(&(p, q)) => format!("passe {} la règle {}, qui décide l'inverse pour une partie des mêmes flux", if p < i { "avant" } else { "après" }, b[q].r.id),
                };
                champs.push(Champ { nom: "Effet", avant: String::new(), apres: effet });
            }
            elements.push((j, el("moved", y.nom(false), format!("position {}", i + 1), format!("position {}", j + 1), champs)));
        } else if !champs.is_empty() || autre {
            if bouge {
                champs.push(Champ { nom: "Position", avant: (i + 1).to_string(), apres: (j + 1).to_string() });
            }
            elements.push((j, el("changed", y.nom(false), x.resume(nat), y.resume(nat), champs)));
        }
        visees.push(Visee { a: Some(i), b: Some(j), change: autre || bouge });
    }
    for (i, x) in a.iter().enumerate().filter(|x| !vus_a[x.0]) {
        elements.push((i, el("removed", x.nom(false), x.resume(nat), String::new(), vec![])));
        visees.push(Visee { a: Some(i), b: None, change: true });
    }
    for (j, y) in b.iter().enumerate().filter(|y| !vus_b[y.0]) {
        elements.push((j, el("added", y.nom(false), String::new(), y.resume(nat), vec![])));
        visees.push(Visee { a: None, b: Some(j), change: true });
    }
    if deplacees > DEPLACEES && !nat {
        o.notes.push(format!("{deplacees} règles déplacées : l'effet n'est détaillé que pour les {DEPLACEES} premières. Les flux d'essai portent sur toutes."));
    }
    elements.sort_by_key(|x| x.0);
    o.elements.extend(elements.into_iter().map(|x| x.1));
    if !glisse {
        ids.clear();
    }
    (visees, ids)
}

/* ---------- objets, routes, interfaces, tunnels ---------- */

/// Élément comparé champ par champ. `cle` retrouve le même élément de l'autre côté, `valeur` un élément renommé.
struct Objet {
    cle: String,
    nom: String,
    resume: String,
    champs: Vec<(&'static str, u64, String)>,
    valeur: u64,
    /// Membres d'un groupe, triés.
    membres: Vec<String>,
}
/// Les éléments sans homonyme de même valeur, s'ils sont seuls à la porter, sont des renommages.
fn objets(cat: &'static str, a: Vec<Objet>, b: Vec<Objet>, o: &mut Comparaison) {
    let mut ia: HashMap<String, Vec<usize>> = HashMap::new();
    a.iter().enumerate().rev().for_each(|(i, x)| ia.entry(x.cle.clone()).or_default().push(i));
    let (mut vus, mut neufs, mut paires) = (vec![false; a.len()], vec![], vec![]);
    for (j, y) in b.iter().enumerate() {
        match ia.get_mut(&y.cle).and_then(Vec::pop) {
            Some(i) => {
                vus[i] = true;
                paires.push((i, j, false));
            }
            None => neufs.push(j),
        }
    }
    let mut par_valeur: HashMap<u64, (Vec<usize>, Vec<usize>)> = HashMap::new();
    a.iter().enumerate().filter(|x| !vus[x.0] && x.1.valeur != 0).for_each(|(i, x)| par_valeur.entry(x.valeur).or_default().0.push(i));
    neufs.iter().filter(|j| b[**j].valeur != 0).for_each(|&j| par_valeur.entry(b[j].valeur).or_default().1.push(j));
    for (i, j) in par_valeur.into_values().filter(|(x, y)| x.len() == 1 && y.len() == 1).map(|(x, y)| (x[0], y[0])) {
        vus[i] = true;
        neufs.retain(|n| *n != j);
        paires.push((i, j, true));
    }
    paires.sort_by_key(|x| x.1);
    let el = |change, nom: &str, avant: &str, apres: &str, champs| Element { vdom: String::new(), cat, change, nom: nom.into(), avant: avant.into(), apres: apres.into(), champs };
    for (i, j, renomme) in paires {
        let (x, y) = (&a[i], &b[j]);
        let mut l: Vec<Champ> = if renomme { vec![Champ { nom: "Nom", avant: x.nom.clone(), apres: y.nom.clone() }] } else { vec![] };
        for (p, q) in x.champs.iter().zip(&y.champs).filter(|(p, q)| p.1 != q.1) {
            let sans = |x: &[String], y: &[String]| x.iter().filter(|m| !y.contains(m)).map(|m| citer(m)).collect::<Vec<_>>();
            let (avant, apres) = distinguer(p.2.clone(), q.2.clone(), || (sans(&x.membres, &y.membres), sans(&y.membres, &x.membres)));
            l.push(Champ { nom: p.0, avant: if avant == apres { format!("{avant} (ancienne valeur)") } else { avant }, apres });
        }
        if !l.is_empty() {
            o.elements.push(el("changed", &y.nom, &x.resume, &y.resume, l));
        }
    }
    a.iter().enumerate().filter(|x| !vus[x.0]).for_each(|(_, x)| o.elements.push(el("removed", &x.nom, &x.resume, "", vec![])));
    neufs.iter().for_each(|&j| o.elements.push(el("added", &b[j].nom, "", &b[j].resume, vec![])));
}
fn champ(nom: &'static str, t: impl Into<String>) -> (&'static str, u64, String) {
    let t = t.into();
    (nom, empreinte(&t), t)
}

fn adresses(l: &mut Lecteur) -> Vec<Objet> {
    let ir = l.ir;
    let mut o = vec![];
    // Les objets propres aux interfaces suivent l'interface, déjà comparée.
    for x in ir.addr.values().filter(|x| !implicite(&x.name) && !x.fw) {
        let v = match &x.genre {
            Genre::Ip(a, b) => plage(&(*a, *b)),
            Genre::Fqdn(f) => f.to_lowercase(),
            Genre::Bad(w) => format!("illisible : {}", clean(w)),
        };
        let valeur = if x.bad() { 0 } else { empreinte(("adresse", &v)) };
        o.push(Objet { cle: x.name.clone(), nom: citer(&x.name), champs: vec![champ("Type", "adresse"), champ("Valeur", &v), champ("Commentaire", clean(&x.comment))], resume: v, valeur, membres: vec![] });
    }
    for (n, g) in ir.agrp.iter().filter(|x| !implicite(x.0)) {
        o.push(groupe(n, g, l.adresses(std::slice::from_ref(n), false).0));
    }
    o
}
/// Un groupe vaut ce que valent ses membres : leur ordre, ou un sous-groupe de plus, ne change rien.
fn groupe(n: &str, g: &Groupe, valeur: u64) -> Objet {
    let t = suite_de(tries(&g.members).iter().map(|m| citer(m)).collect(), "vide");
    Objet { cle: n.into(), nom: citer(n), resume: format!("groupe : {t}"), membres: tries(&g.members), champs: vec![champ("Type", "groupe"), ("Membres", valeur, t), champ("Commentaire", clean(&g.comment))], valeur: empreinte(("groupe", valeur)) }
}
fn services(l: &mut Lecteur) -> Vec<Objet> {
    let ir = l.ir;
    let mut o = vec![];
    for x in ir.svc.values().filter(|x| !x.auto) {
        let mut v = x.atoms.as_ref().map_or("tous les services".into(), |a| ports(&atomes(a)).join(", "));
        if let Some(w) = &x.why {
            v = format!("{v}{}{}", if v.is_empty() { "" } else { ", " }, clean(w));
        }
        let valeur = if x.why.is_some() || x.vide() { 0 } else { empreinte(("service", &v)) };
        o.push(Objet { cle: x.name.clone(), nom: citer(&x.name), champs: vec![champ("Type", "service"), champ("Valeur", &v), champ("Commentaire", clean(&x.comment))], resume: v, valeur, membres: vec![] });
    }
    for (n, g) in ir.sgrp.iter() {
        o.push(groupe(n, g, l.services(std::slice::from_ref(n)).0));
    }
    o
}
/// Un groupe dont les membres ont le même nom mais plus la même valeur : le changement est dit sur le membre.
fn groupes_suivis(a: &mut [Objet], b: &mut [Objet]) {
    let m: HashMap<String, usize> = a.iter().enumerate().map(|(i, x)| (x.cle.clone(), i)).collect();
    for y in b.iter_mut() {
        let Some(x) = m.get(&y.cle).map(|&i| &mut a[i]) else { continue };
        if x.champs[0].2 == "groupe" && y.champs[0].2 == "groupe" && x.champs[1].1 != y.champs[1].1 && x.membres == y.membres {
            y.champs[1].1 = x.champs[1].1;
        }
    }
}
fn routes(l: &Lecteur) -> Vec<Objet> {
    let mut o: Vec<Objet> = l.ir.routes.iter().map(|r| {
        let nom = if r.len == 0 { "par défaut".into() } else { format!("{}/{}", n2ip(r.net), r.len) };
        let par = r.gw.map_or("aucune".into(), n2ip);
        let ifc = if r.ifc.is_empty() { String::new() } else { l.iface(&r.ifc) };
        let resume = if r.blackhole { "rejet".into() } else { format!("{}{}", r.gw.map_or("directe".into(), |g| format!("par {}", n2ip(g))), if ifc.is_empty() { String::new() } else { format!(", interface {ifc}") }) };
        Objet { cle: nom.clone(), nom, resume, valeur: 0, membres: vec![], champs: vec![
            champ("État", if r.on { "active" } else { "éteinte" }), champ("Passerelle", par), champ("Interface", ou(&ifc, "déduite")), champ("Rejet", oui(r.blackhole)), champ("Distance", r.distance.to_string()), champ("Commentaire", clean(&r.comment)),
        ] }
    }).collect();
    // Plusieurs routes vers le même réseau : rangées par contenu, leur ordre ne compte pas.
    o.sort_by(|x, y| (&x.cle, x.champs.iter().map(|c| &c.2).collect::<Vec<_>>()).cmp(&(&y.cle, y.champs.iter().map(|c| &c.2).collect::<Vec<_>>())));
    o
}
/// Routes de même réseau : celles qui sont égales des deux côtés d'abord, sinon un ajout ferait passer les autres pour changées.
fn routes_egales(a: &mut [Objet], b: &mut [Objet]) {
    let mut m: HashMap<(String, Vec<String>), Vec<usize>> = HashMap::new();
    let cle = |x: &Objet| (x.cle.clone(), x.champs.iter().map(|c| c.2.clone()).collect::<Vec<_>>());
    a.iter().enumerate().for_each(|(i, x)| m.entry(cle(x)).or_default().push(i));
    for (j, y) in b.iter_mut().enumerate() {
        if let Some(i) = m.get_mut(&cle(y)).and_then(Vec::pop) {
            (a[i].cle, y.cle) = (format!("={j}"), format!("={j}"));
        }
    }
}
/// `autre` : l'autre conf, et le nom qu'y portent les interfaces.
fn interfaces(v: &Vue, l: &Lecteur, sources: bool, autre: (&Vue, &HashMap<String, String>)) -> Vec<Objet> {
    // Une interface connue du seul tableau de l'utilisateur ne compte que si la conf n'en décrit aucune, ou si l'autre est dans le même cas.
    let aucune = !v.ir.ifaces.values().any(|i| connue(i) && i.genre != TypeIf::Tunnel);
    let inconnue_aussi = |i: &Iface| autre.1.get(&i.name).and_then(|n| autre.0.ir.ifaces.get(n)).is_some_and(|x| !connue(x));
    v.ir.ifaces.values().filter(|i| i.genre != TypeIf::Tunnel && (connue(i) || (aucune && i.ip.is_some()) || inconnue_aussi(i))).map(|i| {
        let net = |x: &(i64, i64)| format!("{}/{}", n2ip(x.0), x.1);
        let ip = i.ip.as_ref().map_or_else(|| if i.pppoe.is_some() { "PPPoE".into() } else if i.dhcp { "DHCP".into() } else { "aucune".into() }, net);
        let genre = match &i.genre {
            TypeIf::Vlan => format!("VLAN {} sur {}", i.tag, l.iface(&i.parent)),
            TypeIf::Agregat | TypeIf::Pont => format!("{} : {}{}", if i.genre == TypeIf::Pont { "pont" } else { "agrégat" }, tries(&i.membres.iter().map(|m| l.iface(m)).collect::<Vec<_>>()).join(", "), if i.mode.is_empty() { String::new() } else { format!(" ({})", i.mode) }),
            TypeIf::Modem => format!("PPPoE sur {}", l.iface(&i.parent)),
            TypeIf::Inconnu => "non décrit".into(),
            _ => i.libelle(),
        };
        let cote = if i.wan { "externe" } else { "interne" };
        let source = v.sources.get(&i.name).unwrap_or(&i.name);
        let mut champs = vec![
            champ("Nom cible", citer(&v.ir.map_if(&i.name))), champ("Adresse", &ip), champ("Autres adresses", suite_de(tries(&i.secondaires.iter().map(net).collect::<Vec<_>>()), "aucune")), champ("Côté", cote),
            champ("Type", genre), champ("État", if i.off { "éteinte" } else { "active" }), champ("Administration", ou(&tries(&i.acces).join(", "), "aucune")), champ("MTU", i.mtu.map_or("par défaut".into(), |m| m.to_string())),
            champ("Relais DHCP", suite_de(i.relais.iter().map(|x| n2ip(*x)).collect(), "aucun")), champ("VRF", i.vrf.to_string()), champ("Commentaire", clean(&i.comment)),
        ];
        if sources {
            champs.push(champ("Nom source", citer(source)));
        }
        Objet { cle: l.iface(&i.name), nom: citer(source), resume: format!("{}, {ip}, {cote}", citer(&v.ir.map_if(&i.name))), champs, valeur: 0, membres: vec![] }
    }).collect()
}
fn tunnels(l: &Lecteur) -> Vec<Objet> {
    l.ir.tunnels.iter().map(|t: &Tunnel| {
        let vers = t.passerelle.map_or(ou(&clean(&t.dns), "inconnu").to_string(), n2ip);
        let liens = tries(&t.liens.iter().map(|x| format!("{}{} vers {}{}", if x.on { "" } else { "éteint : " }, suite_de(plages(&merge(&x.local)), "?"), suite_de(plages(&x.portes()), "?"), if x.proto != 0 || x.ports != (0, 0) { format!(" (protocole {}, ports {}/{})", x.proto, x.ports.0, x.ports.1) } else { String::new() })).collect::<Vec<_>>());
        let ike = tries(&t.props.iter().map(|p| format!("{} {} {} groupe {}", p.enc, p.auth, p.prf, p.dh).replace("  ", " ")).collect::<Vec<_>>()).join(", ");
        let ph2 = tries(&t.liens.iter().flat_map(|x| x.props.iter().map(|(e, a)| format!("{e} {a} PFS {:?}", x.pfs))).collect::<Vec<_>>()).join(", ");
        let etat = if t.coupe() { "coupé" } else { "actif" };
        // Les réseaux sont comparés en entier, même quand le texte n'en montre que le début.
        let reseaux = empreinte(tries(&t.liens.iter().map(|x| format!("{}{:?}{:?}{}{:?}", x.on, merge(&x.local), x.portes(), x.proto, x.ports)).collect::<Vec<_>>()));
        Objet { cle: l.iface(&t.nom), nom: citer(&t.nom), resume: format!("vers {vers}, IKEv{}, {etat}", t.ike), valeur: 0, membres: vec![], champs: vec![
            champ("Correspondant", &vers), champ("Interface", if t.ifc.is_empty() { "inconnue".into() } else { l.iface(&t.ifc) }), champ("État", etat), ("Réseaux", reseaux, suite_de(liens, "aucun")), champ("IKE", format!("v{}{}", t.ike, if t.agressif { ", mode agressif" } else { "" })),
            champ("Chiffrement IKE", ike), champ("Chiffrement IPsec", ph2), champ("Authentification", if t.certificat { "certificat" } else { "clé partagée" }),
            champ("Identités", format!("{} / {}", clean(&t.id_local), clean(&t.id_distant))), champ("Durées", format!("{} s, puis {}", t.vie, tries(&t.liens.iter().map(|x| format!("{} s", x.vie)).collect::<Vec<_>>()).join(", "))), champ("Par des routes", oui(t.par_route())),
        ] }
    }).collect()
}

/// Compare deux conf, ou deux VDOM.
fn une(a: &Vue, b: &Vue, o: &mut Comparaison) {
    let ports = apparier_ports(a, b);
    let neutre = HashMap::new();
    let arbres = [(a, &ports.de_a), (b, &neutre)].map(|(v, p)| v.arbre.as_ref().map(|t| { let mut l = criteres::Lecture::new(t, &v.nom, p); l.actifs = v.actifs.clone(); l }));
    let inconnus: HashSet<String> = arbres.iter().flatten().flat_map(criteres::inconnus).collect();
    let (ca, cb) = (criteres_de(a, arbres[0].as_ref(), &inconnus), criteres_de(b, arbres[1].as_ref(), &inconnus));
    let (mut la, mut lb) = (Lecteur::new(&a.ir, &ports.de_a), Lecteur::new(&b.ir, &neutre));
    let (ra, rb): (Vec<Lue>, Vec<Lue>) = (a.ir.rules.iter().map(|r| la.regle(r, false)).collect(), b.ir.rules.iter().map(|r| lb.regle(r, false)).collect());
    let (na, nb): (Vec<Lue>, Vec<Lue>) = (a.ir.nats.iter().map(|r| la.regle(r, true)).collect(), b.ir.nats.iter().map(|r| lb.regle(r, true)).collect());
    let stables = a.ir.fgt && b.ir.fgt;
    let (regles, ids) = listes("rules", &ra, &rb, stables, true, [&ca, &cb], o);
    for f in [adresses, services] {
        let (mut x, mut y) = (f(&mut la), f(&mut lb));
        groupes_suivis(&mut x, &mut y);
        objets(if std::ptr::fn_addr_eq(f, adresses as fn(&mut Lecteur) -> Vec<Objet>) { "addr" } else { "svc" }, x, y, o);
    }
    // Le NAT d'un FortiGate suit sa politique : son ordre propre ne veut rien dire.
    let (nats, _) = listes("nats", &na, &nb, stables, !stables, [&ca, &cb], o);
    let (mut x, mut y) = (routes(&la), routes(&lb));
    routes_egales(&mut x, &mut y);
    objets("routes", x, y, o);
    let memes = a.ir.fgt == b.ir.fgt && a.ir.source == b.ir.source;
    objets("ifaces", interfaces(a, &la, memes, (b, &ports.de_a)), interfaces(b, &lb, memes, (a, &ports.de_b)), o);
    objets("tunnels", tunnels(&la), tunnels(&lb), o);

    let noms = [&ports.de_a, &ports.de_b];
    let [(ia, ea), (ib, eb)] = &flux::preparer([a, b].map(|v| v.flux.as_ref().unwrap_or(&v.ir)), noms);
    let (mut ja, mut jb) = (Juge::new(ia, ea), Juge::new(ib, eb));
    let (x, y) = (ja.sans_issue(ea, &jb), jb.sans_issue(eb, &ja));
    ((ja.morts, ja.trous), (jb.morts, jb.trous)) = (x, y);
    let f = flux::rejouer(&ja, &jb, noms, &regles, &nats, [&doutes(a, &ca, &vides(b)), &doutes(b, &cb, &vides(a))]);
    (o.n, o.pareils, o.ouverts, o.fermes) = (f.n, f.same, f.ouverts, f.fermes);
    administration(a, b, &ports, o);
    o.aveugle = ja.aveugle() || jb.aveugle();
    if o.aveugle {
        o.notes.push("Aucune adresse d'interface connue d'un côté au moins : les flux d'essai supposent les interfaces citées par les règles. Remplir le tableau des interfaces, puis recommencer.".into());
    }
    if ja.lent() || jb.lent() {
        o.notes.push("Conf très volumineuse : dix fois moins de flux d'essai que d'habitude.".into());
    }
    if a.flux.is_some() {
        let n = a.ir.rules.iter().chain(&b.ir.rules).filter(|r| r.on && manuel(&r.flags)).count();
        if n > 0 {
            o.notes.push(format!("{n} règle(s) ont un critère que les flux d'essai ne savent pas juger : il y est remplacé par « any ». Un critère perdu ou changé est signalé comme un risque."));
        }
    }
    if f.abreges > 0 {
        o.notes.push(format!("{} règle(s) changée(s) ouvrent ou ferment beaucoup d'accès : seuls les premiers exemples sont donnés.", f.abreges));
    }
    if f.coupes[1] > 0 {
        o.notes.push(format!("Recherche des accès fermés arrêtée avant la fin pour {} règle(s) : des accès fermés peuvent manquer.", f.coupes[1]));
    }
    suite(a, b, &ids, o);
    let mut risques: Vec<PointLu> = vec![];
    if f.coupes[0] > 0 {
        risques.push(PointLu { vdom: String::new(), sev: "manual", risque: true, lieu: "Recherche des accès ouverts".into(), msg: format!("{RISQUE}recherche arrêtée avant la fin pour {} règle(s) changée(s) : un accès ouvert a pu échapper. Comparer ces règles à la main.", f.coupes[0]) });
    }
    risques.extend(f.peut_etre.iter().map(|(ex, change, criteres)| {
        let id = |n: usize, i: usize| [a, b][n].ir.rules.get(i).map_or("", |r| r.id.as_str());
        let quoi: Vec<String> = criteres.iter().map(|(n, i, l)| format!("règle {} {} ({})", id(*n, *i), ["avant", "après"][*n], if l.iter().all(|t| t.is_empty()) { "sans critère".into() } else { premiers(&l.iter().filter(|t| !t.is_empty()).cloned().collect::<Vec<_>>(), 4) })).collect();
        PointLu { vdom: String::new(), sev: "manual", risque: true, lieu: format!("Règle {}{}", id(change.0, change.1), if change.0 == 0 { " (avant)" } else { "" }), msg: format!("{RISQUE}accès peut-être ouvert, par exemple {ex}. Il dépend d'un critère que les flux d'essai ne jugent pas : {}. À vérifier à la main.", premiers(&uniq(quoi), 4)) }
    }));
    // NAT central : une VIP vaut pour toutes les politiques.
    let centrales = |v: &Vue| -> Vec<(String, u64)> { v.lu.as_ref().unwrap_or(&v.ir).definitions.iter().filter(|x| x.0 .0 == 'v').map(|x| (x.0 .1.clone(), *x.1)).collect() };
    let avant: HashSet<u64> = centrales(a).into_iter().map(|x| x.1).collect();
    let mut neuves: Vec<String> = centrales(b).into_iter().filter(|x| !avant.contains(&x.1)).map(|x| citer(&x.0)).collect();
    if !neuves.is_empty() {
        neuves.sort();
        risques.push(PointLu { vdom: String::new(), sev: "manual", risque: true, lieu: "NAT central".into(), msg: format!("{RISQUE}redirection ajoutée ou changée ({}) alors que le mode central-nat est actif : elle vaut pour toutes les règles, et les flux d'essai ne la jugent pas. Un autre serveur est peut-être joignable. À vérifier à la main.", premiers(&neuves, 6)) });
    }
    if let [Some(x), Some(y)] = &arbres {
        risques.extend(criteres::sections(x, y, false).iter().map(|s| section_changee(s)));
    } else if let (None, Some(y)) = (&arbres[0], &arbres[1]) {
        // VDOM ajouté : ses sections sont comparées à une conf vide.
        let (vide, p) = (Arbre::lire(""), HashMap::new());
        risques.extend(criteres::sections(&criteres::Lecture::new(&vide, "", &p), y, false).iter().map(|s| section_changee(s)));
    }
    if a.arbre.is_none() && b.arbre.is_none() {
        risques.extend(crate::six::compare::comparer(a.lu.as_ref().unwrap_or(&a.ir), b.lu.as_ref().unwrap_or(&b.ir), &ports.de_a).into_iter().map(|p| PointLu { vdom: String::new(), sev: p.sev, risque: risque(&p.msg), lieu: p.lieu, msg: p.msg }));
    }
    o.nouveaux.splice(0..0, risques);
    let parle = |f: fn(&Ir) -> bool| f(&a.ir) || f(&b.ir);
    if a.arbre.is_some() && parle(|i| i.rules.iter().any(|r| !r.admis.is_empty())) {
        o.notes.push("Comptes à mot de passe : la conversion les écrit tous désactivés. La comparaison se fait sur leur état dans la conf lue.".into());
    }
    let texte: Vec<&str> = [
        ("DHCP", parle(|i| !i.dhcp.is_empty())), ("BGP et OSPF", parle(|i| i.dynamique.present())), ("utilisateurs et annuaires", parle(|i| !i.ident.vide() && !i.fgt)), ("annuaires (les comptes et les groupes cités par une règle sont comparés)", parle(|i| !i.ident.vide() && i.fgt)), ("VPN SSL", parle(|i| !i.acces.vide())),
        ("SD-WAN", parle(|i| !i.sdwan.membres.is_empty() || !i.routeurs.is_empty())), ("multicast", parle(|i| !i.multicast.is_empty())),
    ].into_iter().filter(|x| x.1).map(|x| x.0).collect();
    if !texte.is_empty() {
        o.notes.push(format!("Comparés par le texte des fichiers et les points d'attention seulement : {}.", texte.join(", ")));
    }
}
fn criteres_de(v: &Vue, l: Option<&criteres::Lecture>, inconnus: &HashSet<String>) -> HashMap<String, Vec<Condition>> {
    let Some(l) = l else { return v.criteres.clone() };
    let mut m = criteres::politiques(l, inconnus);
    // Un objet n'est un critère que si le modèle commun ne sait pas le lire ; sinon les flux le jugent.
    let r = Resolveur::new(&v.ir);
    for (id, c) in m.iter_mut() {
        let parts: Vec<&Regle> = v.ir.rules.iter().filter(|r| r.id == *id || r.id.trim_end_matches(|c: char| c.is_ascii_lowercase()) == id).collect();
        let illisible = [
            parts.iter().any(|x| x.src.is_empty() || r.cote(&x.src, x.src_neg).missing),
            // Coupée parce qu'aucun compte n'est actif, la règle garde une destination lisible.
            parts.iter().any(|x| (x.vide && x.admis.is_empty()) || x.dst.is_empty() || r.cote(&x.dst, x.dst_neg).missing),
            parts.iter().any(|x| v.ir.svc_inconnu(&x.svc)),
        ];
        c.retain(|c| c.cote.is_none_or(|k| illisible[k]));
    }
    m
}
/// Règles qui autorisaient, et que la conversion a coupées.
fn vides(v: &Vue) -> HashSet<&str> {
    v.ir.rules.iter().filter(|r| r.on && r.pass && r.vide).map(|r| r.id.as_str()).collect()
}
/// Ce que les flux d'essai ne jugent pas dans une conf. `jumelles` : règles coupées de l'autre conf.
fn doutes(v: &Vue, criteres: &HashMap<String, Vec<Condition>>, jumelles: &HashSet<&str>) -> Doutes {
    let meme = v.arbre.is_some();
    let mut o = Doutes { elargie: !meme, ..Default::default() };
    let joue = v.flux.as_ref().unwrap_or(&v.ir);
    // Portée la plus large : « any » à la place de ce qui ne se lit pas.
    let lue = v.lu.as_ref().unwrap_or(&v.ir);
    let par_id: HashMap<&str, &Regle> = lue.rules.iter().map(|r| (r.id.as_str(), r)).collect();
    let r = Resolveur::new(lue);
    for (i, x) in joue.rules.iter().enumerate().filter(|x| x.1.on) {
        // Une VIP éteinte ne laisse rien passer : ce n'est pas un doute.
        if x.vide && x.flags.iter().any(|f| f.msg.ends_with("non reprise : désactivée dans la conf lue.")) {
            continue;
        }
        let c = de_regle(criteres, &x.id);
        if c.is_empty() && !x.vide {
            continue;
        }
        if x.pass && !x.vide {
            o.criteres.insert(i, Rc::new(c.to_vec()));
            continue;
        }
        let dur = c.iter().any(|c| c.cote.is_none());
        // Un blocage aux objets mal lus garde ses autres objets : cette part-là est sûre.
        if meme && !x.vide && dur {
            o.criteres.insert(i, Rc::new(c.iter().filter(|c| c.cote.is_none()).cloned().collect()));
            continue;
        }
        // Politique coupée faute de savoir écrire sa VIP : seule compte la définition de cette VIP, dans les deux confs.
        if x.pass && !meme && !(c.iter().any(|c| c.cle == "vip") && jumelles.contains(x.id.as_str())) {
            continue;
        }
        let Some(y) = (if meme { lue.rules.get(i) } else { par_id.get(x.id.as_str()).copied() }) else { continue };
        let cote = |l: &[String], neg: bool| { let c = r.cote(l, neg); if l.is_empty() || c.missing { r.un("any") } else { c } };
        o.flous.push(Flou { regle: i, pass: x.pass, s: cote(&y.src, y.src_neg), d: cote(&y.dst, y.dst_neg), v: if lue.svc_inconnu(&y.svc) { None } else { r.svcs(&y.svc) }, criteres: Rc::new(c.to_vec()), force: false });
    }
    o
}
/// Services d'administration ouverts ou fermés sur une interface. Vers Stormshield, ils ne sont pas écrits.
fn administration(a: &Vue, b: &Vue, p: &Ports, o: &mut Comparaison) {
    if !b.vers_fgt {
        return;
    }
    let vide = Iface::default();
    let sens = |de: &Vue, vers: &Vue, noms: &HashMap<String, String>| {
        let mut l = vec![];
        for i in vers.ir.ifaces.values() {
            let avant = noms.get(&i.name).and_then(|n| de.ir.ifaces.get(n)).unwrap_or(&vide);
            let plus: Vec<String> = i.acces.iter().filter(|x| !avant.acces.contains(x)).map(|x| clean(x)).collect();
            if !plus.is_empty() {
                l.push((format!("administration de l'équipement ({}) sur « {} »", plus.join(", "), citer(&i.name)), plus.len()));
            }
        }
        l
    };
    let un = |(ex, count): (String, usize), avant: &str, apres: &str| Acces { ex, count, avant: avant.into(), apres: apres.into(), ..Default::default() };
    o.ouverts.extend(sens(a, b, &p.de_b).into_iter().map(|x| un(x, "fermé", "ouvert")));
    o.fermes.extend(sens(b, a, &p.de_a).into_iter().map(|x| un(x, "ouvert", "fermé")));
}

/// Mots qui sont l'identifiant d'une règle déplacée, remplacés par l'ancien.
fn traduire(t: &str, ids: &HashMap<String, String>) -> String {
    if ids.is_empty() {
        return t.into();
    }
    let mut o = String::with_capacity(t.len());
    let mut mot = String::new();
    for c in t.chars().chain(['\0']) {
        if c.is_alphanumeric() || c == '-' || c == '_' {
            mot.push(c);
            continue;
        }
        o.push_str(ids.get(&mot).unwrap_or(&mot));
        mot.clear();
        if c != '\0' {
            o.push(c);
        }
    }
    o
}
/// Objets non convertis qui ont changé de nom sans changer de définition : nouveau nom, ancien nom.
fn renommes(a: &Vue, b: &Vue) -> Vec<(String, String)> {
    let (Some(x), Some(y)) = (&a.lu, &b.lu) else { return vec![] };
    let seuls = |de: &Ir, autre: &Ir| {
        let mut m: HashMap<(char, u64), Option<String>> = HashMap::new();
        de.definitions.iter().filter(|d| !autre.definitions.contains_key(d.0)).for_each(|(k, v)| { m.entry((k.0, *v)).and_modify(|n| *n = None).or_insert(Some(k.1.clone())); });
        m
    };
    let avant = seuls(x, y);
    let mut o: Vec<(String, String)> = seuls(y, x).into_iter().filter_map(|(k, n)| Some((n?, avant.get(&k)?.clone()?))).collect();
    // Le nom le plus long d'abord : l'un peut contenir l'autre.
    o.sort_by_key(|x| (std::cmp::Reverse(x.0.len()), x.0.clone()));
    o
}
/// Points d'attention et fichiers. `ids` : identifiant de la nouvelle conf, puis de l'ancienne, s'ils ont glissé.
fn suite(a: &Vue, b: &Vue, ids: &HashMap<String, String>, o: &mut Comparaison) {
    let mut m: HashMap<(String, String), Vec<usize>> = HashMap::new();
    a.points.iter().enumerate().for_each(|(i, p)| m.entry((p.lieu.clone(), p.msg.clone())).or_default().push(i));
    let mut vus = vec![false; a.points.len()];
    let mut neufs: Vec<&PointLu> = vec![];
    // Objet non converti seulement renommé : ses remarques ne sont pas nouvelles.
    let renommes = renommes(a, b);
    let ancien = |t: &str| renommes.iter().filter(|x| t.contains(x.0.as_str())).fold(t.to_string(), |t, (n, v)| t.replace(n.as_str(), v));
    let traduire = |t: &str, ids: &HashMap<String, String>| ancien(&traduire(t, ids));
    for p in &b.points {
        let essais = [(traduire(&p.lieu, ids), p.msg.clone()), (traduire(&p.lieu, ids), traduire(&p.msg, ids)), (p.lieu.clone(), p.msg.clone())];
        match essais[..if ids.is_empty() && renommes.is_empty() { 1 } else { 3 }].iter().find_map(|k| m.get_mut(k).and_then(Vec::pop)) {
            Some(i) => vus[i] = true,
            None => neufs.push(p),
        }
    }
    let grave_d_abord = |mut l: Vec<PointLu>| {
        l.sort_by_key(|p| (!p.risque, p.sev != "manual"));
        l
    };
    o.nouveaux = grave_d_abord(neufs.into_iter().cloned().collect());
    o.partis = grave_d_abord(a.points.iter().zip(vus).filter(|x| !x.1).map(|x| x.0.clone()).collect());
    let noms = uniq(a.fichiers.iter().chain(&b.fichiers).map(|f| f.0.to_string()));
    for n in noms {
        let t = |v: &Vue| v.fichiers.iter().find(|f| f.0 == n).map_or(String::new(), |f| f.1.clone());
        let (ajouts, retraits, diff, reste) = aligne::textes(&t(a), &t(b));
        if ajouts + retraits > 0 {
            if reste > 0 {
                o.notes.push(format!("{n} : {reste} ligne(s) changée(s) ne sont pas dans l'extrait, limité à {} lignes.", aligne::LIGNES));
            }
            o.fichiers.push(Fiche { vdom: String::new(), nom: n, ajouts, retraits, diff, reste });
        }
    }
}

/// Vérifie qu'un texte est celui d'une conf que l'on sait comparer, avant de le convertir.
pub fn reconnue(texte: &str, laquelle: &str) -> Result<bool, String> {
    if let Some(fgt) = crate::detecter(texte) {
        return Ok(fgt);
    }
    Err(format!("{laquelle} conf : ni conf FortiGate, ni conf Stormshield, ni sauvegarde pfSense ou OPNsense, ni configuration Palo Alto reconnue"))
}

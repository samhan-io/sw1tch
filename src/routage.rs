//! Routage dynamique (BGP, OSPF) : modèle commun, évaluation des filtres et enchaînement.
//!
//! Une session ne doit jamais annoncer ni accepter plus de routes que dans la conf lue. Ce qui n'est
//! pas compris éteint donc le voisin, avec des filtres qui refusent tout, et le rapport dit pourquoi.
//! Une annonce qu'on ne sait pas refaire est seulement omise : elle ne peut pas créer de fuite.

use crate::modele::*;
use crate::outils::*;

/// Réseau `net/len` et longueurs de préfixe admises, de `lo` à `hi`.
#[derive(Clone, Debug, PartialEq)]
pub struct Motif {
    pub net: i64,
    pub len: i64,
    pub lo: i64,
    pub hi: i64,
}
impl Motif {
    pub fn exact(net: i64, len: i64) -> Self {
        Motif { net, len, lo: len, hi: len }
    }
    pub fn est_exact(&self) -> bool {
        self.lo == self.len && self.hi == self.len
    }
    pub fn contient(&self, net: i64, len: i64) -> bool {
        len >= self.len && (self.lo..=self.hi).contains(&len) && net_start(net, self.len) == self.net
    }
}
/// D'où vient une route.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Src {
    Bgp,
    Raccordee,
    /// Statique du pare-feu, lue par BIRD dans le noyau.
    Noyau,
    /// Interne, inter-zones, externe 1, externe 2.
    Ospf(u8),
    /// Statique propre à BIRD.
    Bird,
}
#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    Preference(i64),
    Med(i64),
    /// Dans l'ordre où l'on lit le chemin.
    Prepend(Vec<i64>),
    Communautes { vider: bool, l: Vec<(i64, i64)> },
    Origine(&'static str),
    /// Métrique OSPF, et vrai pour le type 1.
    Metrique(i64, bool),
    Tag(i64),
}

/* ---------- filtres venus de FortiGate : listes nommées ---------- */

#[derive(Clone, Debug, Default)]
pub struct Liste {
    pub regles: Vec<(bool, Motif)>,
    pub refus: Option<String>,
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Chemin {
    Vide,
    Seul(i64),
    Contient(i64),
    Debut(i64),
    Fin(i64),
    Tout,
}
/// Liste sur le chemin d'AS (`Chemin`) ou sur les communautés, qui doivent être toutes présentes.
#[derive(Clone, Debug)]
pub struct Autre<T> {
    pub regles: Vec<(bool, T)>,
    pub refus: Option<String>,
}
#[derive(Clone, Debug, PartialEq)]
pub enum Critere {
    Prefixes(String),
    Acces(String),
    Chemin(String),
    Communaute(String),
    Med(i64),
    Origine(&'static str),
}
#[derive(Clone, Debug, Default)]
pub struct RegleMap {
    pub oui: bool,
    /// Tous exigés.
    pub si: Vec<Critere>,
    pub faire: Vec<Action>,
}
#[derive(Clone, Debug, Default)]
pub struct Map {
    pub regles: Vec<RegleMap>,
    pub refus: Option<String>,
}

/* ---------- filtres venus de BIRD : suite de décisions ---------- */

#[derive(Clone, Debug, PartialEq)]
pub enum Atome {
    Tout,
    Net(Vec<Motif>),
    Src(Vec<Src>),
}
/// `si` : une seule condition suffit. La première clause qui correspond décide ; sinon, refus.
#[derive(Clone, Debug, PartialEq)]
pub struct Clause {
    pub si: Vec<Atome>,
    pub oui: bool,
    pub faire: Vec<Action>,
}
impl Clause {
    pub fn tout(oui: bool) -> Self {
        Clause { si: vec![Atome::Tout], oui, faire: vec![] }
    }
    /// Ce que la clause vise pour une origine donnée : `None` pour tout, sinon des préfixes.
    pub fn pour(&self, s: Src) -> Option<Vec<Motif>> {
        let mut o = vec![];
        for a in &self.si {
            match a {
                Atome::Tout => return None,
                Atome::Src(l) if l.contains(&s) => return None,
                Atome::Src(_) => {}
                Atome::Net(l) => o.extend(l.clone()),
            }
        }
        Some(o)
    }
}
/// Rang de la clause qui décide du sort d'une route.
pub fn decide(l: &[Clause], net: i64, len: i64, s: Src) -> Option<usize> {
    l.iter().position(|c| c.pour(s).is_none_or(|m| m.iter().any(|x| x.contient(net, len))))
}
pub fn accepte(l: &[Clause], net: i64, len: i64, s: Src) -> bool {
    decide(l, net, len, s).is_some_and(|i| l[i].oui)
}

#[derive(Clone, Debug)]
pub enum Filtre {
    /// Listes FortiGate, toutes exigées, puis route-map.
    Listes(Vec<Critere>, Option<String>),
    Clauses(Vec<Clause>),
}
impl Default for Filtre {
    fn default() -> Self {
        Filtre::Listes(vec![], None)
    }
}

/* ---------- protocoles ---------- */

#[derive(Clone, Debug, PartialEq)]
pub enum Adresse {
    Iface(String),
    Ip(i64),
}
#[derive(Clone, Debug, Default)]
pub struct Voisin {
    pub nom: String,
    pub ip: i64,
    pub asn: i64,
    pub desc: String,
    /// Éteint dans la conf lue.
    pub off: bool,
    pub auth: bool,
    /// `Some(None)` : activé, sans nombre de sauts.
    pub multihop: Option<Option<i64>>,
    pub source: Option<Adresse>,
    pub keep: i64,
    pub hold: i64,
    pub relance: Option<i64>,
    pub nhs: bool,
    pub nhs_rr: bool,
    pub rr: bool,
    pub passif: bool,
    pub bfd: bool,
    pub gr: bool,
    pub as_local_admis: Option<i64>,
    /// Nombre de préfixes, et vrai pour un simple avertissement.
    pub max: Option<(i64, bool)>,
    /// Préférence BIRD : la plus grande gagne.
    pub pref: i64,
    /// `both`, `standard`, `extended` ou `disable`.
    pub communautes: String,
    pub entree: Filtre,
    pub sortie: Filtre,
    pub refus: Vec<String>,
    pub notes: Vec<Marque>,
}
impl Voisin {
    /// Aucune route ne viendra de lui une fois la conversion importée.
    pub fn coupe(&self) -> bool {
        self.off || self.auth || !self.refus.is_empty()
    }
    pub fn note(&mut self, sev: &'static str, msg: impl Into<String>) {
        marque(&mut self.notes, sev, msg);
    }
}
#[derive(Clone, Debug, Default)]
pub struct Redis {
    /// `connected`, `static`, `ospf` ou `bgp`.
    pub de: String,
    pub map: Option<String>,
    pub metrique: i64,
    pub type1: bool,
    pub tag: i64,
}
#[derive(Clone, Debug, Default)]
pub struct Bgp {
    pub asn: i64,
    pub id: Option<i64>,
    /// Distances externe et interne : la plus petite gagne.
    pub dist: (i64, i64),
    pub voisins: Vec<Voisin>,
    pub reseaux: Vec<(i64, i64)>,
    pub redis: Vec<Redis>,
    pub premier_as: bool,
    pub pref_locale: i64,
    pub grappe: Option<i64>,
    pub gr: Option<i64>,
    /// Raisons qui éteignent tous les voisins.
    pub refus: Vec<String>,
}
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum GenreAire {
    #[default]
    Normale,
    Stub,
    Nssa,
}
#[derive(Clone, Debug, Default)]
pub struct Aire {
    pub id: i64,
    pub genre: GenreAire,
    /// Résumés des autres zones annoncés dans une zone stub ou NSSA.
    pub resume: bool,
    pub cout: i64,
    /// Réseau, et vrai s'il est annoncé.
    pub plages: Vec<(i64, i64, bool)>,
    pub defaut_nssa: Option<(i64, bool)>,
    pub traducteur: bool,
}
#[derive(Clone, Debug, Default)]
pub struct IfOspf {
    pub ifc: String,
    pub net: (i64, i64),
    pub aire: i64,
    pub passif: bool,
    pub cout: Option<i64>,
    pub prio: i64,
    pub hello: i64,
    pub dead: i64,
    pub retrans: i64,
    pub delai: i64,
    /// Mot de FortiOS : `broadcast`, `point-to-point`…
    pub genre: String,
    /// Voisins déclarés, et vrai s'ils peuvent être élus.
    pub voisins: Vec<(i64, bool)>,
    pub poll: i64,
    pub bfd: bool,
    pub auth: bool,
    pub off: bool,
}
#[derive(Clone, Debug, Default)]
pub struct Ospf {
    pub id: Option<i64>,
    pub dist: i64,
    pub aires: Vec<Aire>,
    pub ifs: Vec<IfOspf>,
    /// FortiGate choisit les interfaces par leur adresse : réseau et zone.
    pub nets: Vec<(i64, i64, i64)>,
    pub passives: Vec<String>,
    pub voisins: Vec<(i64, i64, bool)>,
    pub redis: Vec<Redis>,
    /// Route par défaut annoncée : métrique, et vrai pour le type 1.
    pub defaut: Option<(i64, bool)>,
    pub export: Vec<Clause>,
    pub reference: i64,
    pub gr: Option<i64>,
    pub rfc1583: bool,
    pub auth: bool,
    pub off: bool,
    /// Sortira éteint de la conversion.
    pub eteint: bool,
    pub refus: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Dynamique {
    pub bgp: Option<Bgp>,
    pub ospf: Option<Ospf>,
    pub prefixes: Carte<Liste>,
    pub acces: Carte<Liste>,
    pub chemins: Carte<Autre<Chemin>>,
    pub communautes: Carte<Autre<Vec<(i64, i64)>>>,
    pub maps: Carte<Map>,
    /// Réseau de chaque interface de tunnel : le reste de l'outil ne garde pas son adresse.
    pub tunnels: Vec<(String, i64, i64)>,
    /// Débit fixé sur une interface, en Mbit/s.
    pub debits: Carte<i64>,
    /// Interfaces que `protocol direct` annonce à BIRD.
    pub raccordees: Vec<String>,
    /// Les statiques du pare-feu sont visibles dans BIRD (`learn`).
    pub apprend: bool,
}

impl Dynamique {
    pub fn present(&self) -> bool {
        self.bgp.is_some() || self.ospf.is_some()
    }
    fn liste(&self, c: &Critere) -> Option<&Liste> {
        match c {
            Critere::Prefixes(n) => self.prefixes.get(n),
            Critere::Acces(n) => self.acces.get(n),
            _ => None,
        }
    }
    /// `None` : cela dépend d'autre chose que du préfixe.
    fn critere(&self, c: &Critere, net: i64, len: i64) -> Option<bool> {
        let l = self.liste(c)?;
        Some(l.regles.iter().find(|r| r.1.contient(net, len)).is_some_and(|r| r.0))
    }
    pub fn par_map(&self, m: &str, net: i64, len: i64) -> Option<bool> {
        for r in &self.maps.get(m)?.regles {
            let v: Vec<Option<bool>> = r.si.iter().map(|c| self.critere(c, net, len)).collect();
            if v.contains(&Some(false)) {
                continue;
            }
            if v.contains(&None) {
                return None;
            }
            return Some(r.oui);
        }
        Some(false)
    }
    /// Une route BGP de ce préfixe passerait-elle ce filtre ?
    pub fn passe(&self, f: &Filtre, net: i64, len: i64) -> Option<bool> {
        match f {
            Filtre::Clauses(l) => Some(accepte(l, net, len, Src::Bgp)),
            Filtre::Listes(l, m) => {
                let mut v: Vec<Option<bool>> = l.iter().map(|c| self.critere(c, net, len)).collect();
                if let Some(m) = m {
                    v.push(self.par_map(m, net, len));
                }
                if v.contains(&Some(false)) { Some(false) } else if v.contains(&None) { None } else { Some(true) }
            }
        }
    }
    pub fn filtre_vide(f: &Filtre) -> bool {
        matches!(f, Filtre::Listes(l, None) if l.is_empty())
    }
    /// Vrai si le filtre d'entrée n'admet que des réseaux qu'il nomme, donc connus d'avance.
    pub fn borne(&self, f: &Filtre) -> bool {
        let sure = |c: &Critere| self.liste(c).is_some_and(|l| l.refus.is_none() && !l.regles.iter().any(|r| r.0 && r.1.len == 0));
        match f {
            Filtre::Clauses(l) => l.iter().filter(|c| c.oui).all(|c| c.pour(Src::Bgp).is_some_and(|m| m.iter().all(|x| x.len > 0))),
            Filtre::Listes(l, map) => l.iter().any(sure) || map.as_ref().and_then(|m| self.maps.get(m)).is_some_and(|m| m.refus.is_none() && m.regles.iter().filter(|r| r.oui).all(|r| r.si.iter().any(sure))),
        }
    }
    /// Réseaux nommés par le filtre d'entrée d'un voisin, hors route par défaut.
    pub fn nommes(&self, f: &Filtre) -> Vec<(i64, i64)> {
        let mut m: Vec<Motif> = vec![];
        match f {
            Filtre::Clauses(l) => l.iter().filter(|c| c.oui).for_each(|c| m.extend(c.pour(Src::Raccordee).unwrap_or_default())),
            Filtre::Listes(l, map) => {
                let suite = map.iter().filter_map(|n| self.maps.get(n)).flat_map(|x| &x.regles).filter(|r| r.oui).flat_map(|r| &r.si);
                for c in l.iter().chain(suite) {
                    m.extend(self.liste(c).into_iter().flat_map(|l| &l.regles).filter(|r| r.0).map(|r| r.1.clone()));
                }
            }
        }
        let mut o = vec![];
        for x in m.into_iter().filter(|x| x.len > 0) {
            if !o.contains(&(x.net, x.len)) {
                o.push((x.net, x.len));
            }
        }
        o
    }
}

/* ---------- questions posées par le reste de l'outil ---------- */

/// Interface par laquelle on joint une adresse : raccordée d'abord, puis statique.
pub fn joint_par(ir: &Ir, ip: i64) -> Option<String> {
    let dans = |n: i64, l: i64| net_start(ip, l) == net_start(n, l);
    let raccordes = ir.ifaces.values().filter(|i| i.genre != TypeIf::Tunnel).flat_map(|i| i.ip.iter().chain(&i.secondaires).map(move |x| (i.name.clone(), x.0, x.1)));
    raccordes.chain(ir.dynamique.tunnels.iter().cloned()).filter(|x| dans(x.1, x.2)).max_by_key(|x| x.2).map(|x| x.0)
        .or_else(|| ir.routes.iter().filter(|r| r.on && !r.blackhole && dans(r.net, r.len)).max_by_key(|r| r.len).and_then(|r| ir.route_if(r)))
}
/// Vrai si l'adresse est dans un réseau raccordé.
pub fn raccordee(ir: &Ir, ip: i64) -> bool {
    ir.ifaces.values().flat_map(|i| i.ip.iter().chain(&i.secondaires)).any(|&(a, l)| net_start(a, l) == net_start(ip, l))
}
pub fn adresse_de(ir: &Ir, n: &str) -> Option<i64> {
    ir.ifaces.get(n).and_then(|i| i.ip).map(|x| x.0)
}

fn voisins_par<'a>(ir: &'a Ir, tunnel: &'a str) -> impl Iterator<Item = &'a Voisin> {
    ir.dynamique.bgp.iter().flat_map(|b| &b.voisins).filter(move |v| !v.off && (v.source == Some(Adresse::Iface(tunnel.into())) || joint_par(ir, v.ip).as_deref() == Some(tunnel)))
}
/// Vrai si OSPF tourne sur l'interface de ce tunnel FortiGate.
fn ospf_par(ir: &Ir, tunnel: &str) -> bool {
    let d = &ir.dynamique;
    d.ospf.iter().any(|o| !o.off && !o.passives.iter().any(|p| p == tunnel) && d.tunnels.iter().any(|(n, a, _)| n == tunnel && o.nets.iter().any(|x| net_start(*a, x.1) == x.0)))
}
/// Vrai si des réseaux peuvent être appris par ce tunnel.
pub fn apprend_par(ir: &Ir, tunnel: &str) -> bool {
    ospf_par(ir, tunnel) || voisins_par(ir, tunnel).next().is_some()
}
/// Vrai si ces réseaux ne sont pas tous connus d'avance : OSPF n'a pas de filtre, BGP peut ne pas en avoir.
pub fn inconnus(ir: &Ir, tunnel: &str) -> bool {
    ospf_par(ir, tunnel) || voisins_par(ir, tunnel).any(|v| !ir.dynamique.borne(&v.entree))
}

/// Réseaux qu'un tunnel sans route lue peut recevoir du routage dynamique : ceux que ses voisins
/// ont le droit d'annoncer, et ceux que la conf garde déjà par une route « blackhole ».
pub fn appris(ir: &Ir, tunnel: &str) -> Vec<Iv> {
    let d = &ir.dynamique;
    if !d.present() {
        return vec![];
    }
    let mut l: Vec<(i64, i64)> = voisins_par(ir, tunnel).flat_map(|v| d.nommes(&v.entree)).collect();
    l.extend(ir.routes.iter().filter(|r| r.on && r.blackhole && r.len > 0).map(|r| (r.net, r.len)));
    merge(&l.into_iter().map(|(a, l)| (a, a + taille(l) - 1)).collect::<Vec<_>>())
}

/// Statique FortiGate de secours : sa distance la place derrière une route qui peut être apprise.
/// Sur Stormshield une statique gagne toujours, elle prendrait donc la place de la route apprise.
/// Une route « blackhole » de garde aussi : elle couperait le réseau.
pub fn secours(ir: &Ir, r: &Route) -> Option<&'static str> {
    rival(ir, r, false)
}
/// Secours à garder : ce qui devait passer avant sort éteint, il ne reste que cette route.
pub fn en_attente(ir: &Ir, r: &Route) -> Option<&'static str> {
    if secours(ir, r).is_some() { None } else { rival(ir, r, true) }
}
fn rival(ir: &Ir, r: &Route, meme_eteint: bool) -> Option<&'static str> {
    let d = &ir.dynamique;
    if !ir.fgt || !r.on {
        return None;
    }
    if let Some(b) = &d.bgp {
        let peut = |v: &&Voisin| r.distance > if v.asn == b.asn { b.dist.1 } else { b.dist.0 } && d.passe(&v.entree, r.net, r.len) != Some(false);
        if b.voisins.iter().filter(|v| !v.off && (meme_eteint || !v.coupe())).any(|v| peut(&v)) {
            return Some("BGP");
        }
    }
    d.ospf.as_ref().filter(|o| !o.off && (meme_eteint || !o.eteint) && r.distance > o.dist).map(|_| "OSPF")
}

/// Décide, avant d'écrire les routes, quels voisins et quel OSPF sortiront éteints vers Stormshield.
pub fn juger(ir: &mut Ir, sns: &str) {
    if !ir.fgt {
        return;
    }
    let v1 = bird_v1(sns).unwrap_or(false);
    let voisins = ir.dynamique.bgp.as_ref().map(|b| crate::routage_bird::juger_bgp(ir, b, v1));
    let eteint = ir.dynamique.ospf.as_ref().is_some_and(|o| crate::routage_bird::ospf_eteint(ir, o));
    if let (Some(b), Some(l)) = (&mut ir.dynamique.bgp, voisins) {
        b.voisins = l;
    }
    if let Some(o) = &mut ir.dynamique.ospf {
        o.eteint = eteint;
    }
}

/// Vrai pour BIRD v1, seul moteur avant SNS 4.8.1. `None` : version illisible.
pub fn bird_v1(version: &str) -> Option<bool> {
    if version.trim().is_empty() {
        return Some(false);
    }
    Some(version_sns(version)? < (4, 8, 1))
}
/// Numéro de version ; sans troisième nombre, la première version publiée de la branche.
pub fn version_sns(version: &str) -> Option<(i64, i64, i64)> {
    let v = version.trim();
    let v = v.trim_start_matches(|c: char| c.is_ascii_alphabetic() || c == ' ');
    let l: Vec<i64> = v.split('.').map(|x| num(&x.chars().take_while(char::is_ascii_digit).collect::<String>())).collect::<Option<_>>()?;
    let (a, b) = (*l.first()?, *l.get(1)?);
    // « 4.8 » seul : la branche 4.8 publiée commence à 4.8.1.
    Some((a, b, l.get(2).copied().unwrap_or(1)))
}

/// Fichiers de routage dynamique. Rien si la conf lue n'en a pas.
pub fn ecrire(ir: &Ir, sns: &str, slot: i64, points: &mut Vec<Point>) -> Vec<Fichier> {
    if !ir.dynamique.present() {
        return vec![];
    }
    if !ir.fgt {
        return vec![crate::routage_fgt::ecrire(ir, points)];
    }
    let v1 = bird_v1(sns).unwrap_or_else(|| {
        points.push(point("manual", "Version de SNS", format!("Version « {} » illisible (attendu : 4.3 ou 4.8.1 par exemple). Le fichier BIRD est écrit en syntaxe v2, pour SNS 4.8.1 et plus.", clean(&tronque(sns, 20)))));
        false
    });
    crate::routage_bird::ecrire(ir, v1, slot, points)
}
/// Texte sans accent ni retour à la ligne, pour un commentaire de fichier.
pub fn ascii(s: &str) -> String {
    let s: String = clean(s).chars().filter(|c| !matches!(c, '«' | '»' | '`')).filter_map(sans_accent).map(|c| match c {
        '’' => '\'',
        c if c.is_ascii() && !c.is_ascii_control() => c,
        _ => ' ',
    }).collect();
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}
/// Contenu entre guillemets : aucun caractère ne peut fermer la chaîne ni ajouter une directive.
pub fn libelle(s: &str) -> String {
    tronque(&remplace_suites(&ascii(s), |c| matches!(c, '"' | ';' | '{' | '}' | '#' | '\\' | '$' | '`'), ' '), 60).trim().to_string()
}

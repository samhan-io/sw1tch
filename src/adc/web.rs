//! Outils communs aux serveurs web qui servent de load balancer (nginx, Apache).
//!
//! Ces sources comparent un chemin normalisé (`%xx` décodé, `//` et `..` réduits) et un nom d'hôte sans
//! port : les tests produits ici le disent, pour qu'une cible ne laisse pas un détour ouvrir une protection.

use super::lit_haproxy::{entete_secret, ip_ou_reseau, reseau, url_secrete, valeur_entete_secrete, valeur_secrete};
use super::modele::*;
use std::cell::Cell;

pub const STATIQUE: &str = "Contenu servi par la source elle-même (fichiers, FastCGI, PHP…) : un load balancer ne sait pas le faire. Ces demandes sont refusées sur la cible. Les servir depuis un serveur web, puis ajouter la route.";
pub const REECRITURE: &str = "Réécriture interne du chemin non reprise : ces demandes sont refusées sur la cible, car l'ancien chemin pourrait en ouvrir un autre. À refaire à la main.";

/// Directive ou bloc, dans l'ordre du fichier.
#[derive(Clone, Debug)]
pub struct Dir {
    pub nom: String,
    pub args: Vec<String>,
    pub n: usize,
    /// Numéro du fichier.
    pub f: usize,
    pub enfants: Vec<Dir>,
}
impl Dir {
    pub fn arg(&self, i: usize) -> &str {
        self.args.get(i).map_or("", String::as_str)
    }
    pub fn fils<'a>(&'a self, nom: &'a str) -> impl DoubleEndedIterator<Item = &'a Dir> {
        self.enfants.iter().filter(move |d| d.nom == nom)
    }
}

// ---- Fichiers

pub struct Fichiers {
    pub noms: Vec<String>,
    textes: Vec<String>,
    pub inclus: Vec<Cell<bool>>,
    /// Inclusions déjà suivies : des fichiers qui s'incluent entre eux ne tournent pas sans fin.
    suivies: Cell<usize>,
    pub motifs: Vec<Motif>,
}
/// Une inclusion : son motif, son fichier, et si elle est au niveau général (hors d'un site ou d'une section).
pub struct Motif {
    pub texte: String,
    pub f: usize,
    pub general: bool,
}
/// Parts d'un chemin, sans les « . ».
fn parts(p: &str) -> Vec<&str> {
    p.split(['/', '\\']).filter(|x| !x.is_empty() && *x != ".").collect()
}
fn joker(m: &str) -> bool {
    m.contains(['*', '?'])
}
fn morceaux(p: &str) -> (Option<&str>, &str) {
    let mut m = p.trim_end_matches('/').rsplit('/');
    let f = m.next().unwrap_or("");
    (m.next().filter(|d| !d.is_empty() && *d != "."), f)
}
/// Motif de nom de fichier : `*` et `?` seulement.
fn glob(m: &[u8], s: &[u8]) -> bool {
    let (mut i, mut j, mut etoile) = (0, 0, None);
    while j < s.len() {
        if i < m.len() && m[i] == b'*' {
            etoile = Some((i, j));
            i += 1;
        } else if i < m.len() && (m[i] == b'?' || m[i] == s[j]) {
            i += 1;
            j += 1;
        } else if let Some((a, b)) = etoile {
            etoile = Some((a, b + 1));
            i = a + 1;
            j = b + 1;
        } else {
            return false;
        }
    }
    m[i..].iter().all(|c| *c == b'*')
}
impl Fichiers {
    pub fn new(l: &[(String, String)]) -> Self {
        Fichiers { noms: l.iter().map(|x| x.0.replace('\\', "/")).collect(), textes: l.iter().map(|x| x.1.clone()).collect(), inclus: l.iter().map(|_| Cell::new(false)).collect(), suivies: Cell::new(0), motifs: vec![] }
    }
    /// Nombre de parts communes, en partant du nom du fichier.
    fn accord(&self, i: usize, motif: &str) -> usize {
        let (m, f) = (parts(motif), parts(&self.noms[i]));
        m.iter().rev().zip(f.iter().rev()).take_while(|(a, b)| glob(a.as_bytes(), b.as_bytes())).count()
    }
    /// Même nom et même dossier.
    fn sur(&self, i: usize, motif: &str) -> bool {
        self.accord(i, motif) > 1
    }
    fn dossier(&self, i: usize) -> Vec<&str> {
        let mut d = parts(&self.noms[i]);
        d.pop();
        d
    }
    /// Une autre inclusion, d'un autre dossier, vise ce fichier aussi bien : rien ne dit à laquelle il répond.
    /// Au niveau général, peu importe laquelle le reprend.
    fn dispute(&self, i: usize, motif: &str, general: bool) -> bool {
        let dossier = |m: &str| parts(m).split_last().map_or(String::new(), |x| x.1.join("/"));
        let ici = self.accord(i, motif);
        self.motifs.iter().any(|m| self.accord(i, &m.texte) == ici && dossier(&m.texte) != dossier(motif) && !(general && m.general && !self.vise(m.f)))
    }
    /// Fichiers donnés qui répondent à une inclusion, dans l'ordre alphabétique, et le doute à signaler.
    /// `convient` : contenu plausible à cet endroit, quand seul le nom peut décider.
    pub fn trouver(&self, motif: &str, depuis: usize, general: bool, convient: &dyn Fn(usize) -> bool) -> (Vec<usize>, Option<String>) {
        self.suivies.set(self.suivies.get() + 1);
        if self.suivies.get() > 2000 {
            return (vec![], None);
        }
        let mut doute = None;
        // Un fichier qu'une autre inclusion désigne mieux est à elle.
        let mut l: Vec<usize> = (0..self.noms.len()).filter(|&i| {
            let n = self.accord(i, motif);
            i != depuis && n > 0 && (self.exact(i, motif, depuis) || !self.motifs.iter().any(|m| self.accord(i, &m.texte) > n))
        }).collect();
        if joker(motif) {
            if l.iter().any(|&i| self.sur(i, motif)) {
                l.retain(|&i| self.sur(i, motif));
            } else {
                l.retain(|&i| !self.inclus[i].get() && convient(i));
            }
            if l.iter().any(|&i| self.dispute(i, motif, general)) {
                doute = Some(format!("ACCÈS ÉLARGI possible : plusieurs inclusions visent le même fichier que « {} ». Vérifier que chacun est repris au bon endroit.", nom_sur(motif)));
            }
        } else {
            let rang = |i: usize| (self.exact(i, motif, depuis), self.accord(i, motif));
            let haut = l.iter().map(|&i| rang(i)).max();
            l.retain(|&i| Some(rang(i)) == haut);
            // Le même fichier donné deux fois ne compte qu'une fois.
            for k in (1..l.len()).rev() {
                if l[..k].iter().any(|&j| self.textes[j] == self.textes[l[k]]) {
                    self.inclus[l.remove(k)].set(true);
                }
            }
            if l.len() > 1 {
                doute = Some(format!("ACCÈS ÉLARGI possible : plusieurs fichiers « {} » donnés, rien ne dit lequel est inclus ici. Aucun n'est repris à cet endroit. Les donner avec leur dossier, en ligne de commande.", nom_sur(motif)));
                l.clear();
            } else if let Some(&i) = l.first() {
                let (n, d) = (self.accord(i, motif), self.dossier(i));
                // Le fichier est dans un autre dossier que celui demandé, et pas non plus à côté de la conf principale.
                let ailleurs = n == 1 && parts(motif).len() > 1 && !d.is_empty() && d != self.dossier(depuis) && d != self.dossier(0);
                if !self.exact(i, motif, depuis) && (ailleurs || self.dispute(i, motif, general)) {
                    doute = Some(format!("ACCÈS ÉLARGI possible : « {} » repris d'après son seul nom, sans certitude sur son dossier. Vérifier que c'est le bon fichier.", nom_sur(motif)));
                }
            }
        }
        l.sort_by_key(|&i| morceaux(&self.noms[i]).1.to_string());
        l.iter().for_each(|&i| self.inclus[i].set(true));
        (l, doute)
    }
    /// Chemin donné en entier, depuis le dossier du fichier qui inclut ou celui du premier fichier.
    fn exact(&self, i: usize, motif: &str, depuis: usize) -> bool {
        let (m, f) = (parts(motif), parts(&self.noms[i]));
        !joker(motif) && (m == f || [depuis, 0].iter().any(|&d| [self.dossier(d), m.clone()].concat() == f))
    }
    /// Vrai si une inclusion d'un autre fichier vise celui-ci par son nom.
    pub fn vise(&self, i: usize) -> bool {
        self.motifs.iter().any(|m| m.f != i && self.accord(i, &m.texte) > usize::from(joker(&m.texte)))
    }
    pub fn lieu(&self, f: usize, n: usize) -> String {
        if self.noms.len() > 1 { format!("{}, ligne {n}", self.court(f)) } else { format!("ligne {n}") }
    }
    /// Nom d'une règle, avec son fichier s'il y en a plusieurs.
    pub fn nom(&self, d: &Dir, nom: &str) -> String {
        if self.noms.len() > 1 { format!("{} : {nom}", self.court(d.f)) } else { nom.into() }
    }
    pub fn court(&self, f: usize) -> String {
        nom_sur(morceaux(&self.noms[f]).1)
    }
}
/// Nom de fichier montrable dans un message.
pub fn nom_sur(s: &str) -> String {
    let f = morceaux(s).1;
    if f.len() <= 60 && f.chars().all(|c| c.is_ascii_alphanumeric() || "-_.*?".contains(c)) && !super::lit_haproxy::valeur_secrete(f) { f.into() } else { "nom illisible".into() }
}

// ---- Conditions

pub fn et(l: Vec<Cond>) -> Cond {
    let mut o = vec![];
    for c in l {
        match c {
            Cond::Faux => return Cond::Faux,
            Cond::Vrai => {}
            Cond::Et(x) => o.extend(x),
            c => o.push(c),
        }
    }
    match o.len() {
        0 => Cond::Vrai,
        1 => o.remove(0),
        _ => Cond::Et(o),
    }
}
pub fn ou(l: Vec<Cond>) -> Cond {
    let mut o = vec![];
    for c in l {
        match c {
            Cond::Vrai => return Cond::Vrai,
            Cond::Faux => {}
            Cond::Ou(x) => o.extend(x),
            c => o.push(c),
        }
    }
    match o.len() {
        0 => Cond::Faux,
        1 => o.remove(0),
        _ => Cond::Ou(o),
    }
}
pub fn non(c: Cond) -> Cond {
    match c {
        Cond::Vrai => Cond::Faux,
        Cond::Faux => Cond::Vrai,
        Cond::Non(c) => *c,
        c => Cond::Non(Box::new(c)),
    }
}
pub fn inconnue(m: impl Into<String>) -> Cond {
    Cond::Inconnue(m.into())
}
pub fn test(critere: Critere, mode: Mode, valeurs: Vec<String>, sans_casse: bool) -> Cond {
    Cond::Test(Test { critere, mode, valeurs, sans_casse })
}
pub fn auth() -> Cond {
    test(Critere::Auth, Mode::Egal, vec![], false)
}
pub fn tls() -> Cond {
    test(Critere::Tls, Mode::Egal, vec![], false)
}
pub fn chemin(mode: Mode, v: &str) -> Cond {
    if mode == Mode::Debut && matches!(v, "" | "/") { Cond::Vrai } else { test(Critere::CheminNormal, mode, vec![v.into()], false) }
}
/// Chemin compris par segments entiers : `/a` vise `/a` et `/a/…`, pas `/ab`.
pub fn segment(p: &str) -> Cond {
    if p.ends_with('/') || p.is_empty() { chemin(Mode::Debut, p) } else { ou(vec![chemin(Mode::Egal, p), chemin(Mode::Debut, &format!("{p}/"))]) }
}
/// Adresse ou réseau du client.
pub fn source(l: &[String]) -> Cond {
    if l.is_empty() {
        return Cond::Faux;
    }
    if l.iter().any(|x| !ip_ou_reseau(x)) {
        return inconnue("adresse ou réseau illisible");
    }
    test(Critere::Source, Mode::Egal, l.iter().map(|x| reseau(x)).collect(), false)
}
/// `10.1` devient `10.1.0.0/16`.
pub fn ip_partielle(s: &str) -> Option<String> {
    let p: Vec<&str> = s.trim_end_matches('.').split('.').collect();
    let bon = p.len() < 4 && p.iter().all(|x| crate::outils::chiffres(x) && x.parse::<u8>().is_ok());
    bon.then(|| format!("{}{}/{}", p.join("."), ".0".repeat(4 - p.len()), 8 * p.len()))
}
/// `^10\.1\.` ou `^10\.1\.2\.3$` : les seules expressions sur une adresse qui sont exactement un réseau.
pub fn source_regex(r: &str) -> Cond {
    let perdu = || inconnue("adresse du client comparée par une expression régulière");
    let l: Option<Vec<String>> = match regex(&Critere::CheminNormal, r, false) {
        Cond::Test(Test { mode, valeurs, .. }) => valeurs.iter().map(|v| match mode {
            Mode::Egal if v.parse::<std::net::IpAddr>().is_ok() => Some(v.clone()),
            Mode::Debut if v.ends_with('.') => ip_partielle(v),
            _ => None,
        }).collect(),
        _ => None,
    };
    l.map_or_else(perdu, |l| source(&l))
}

// ---- Expressions régulières

const MAX_VALEURS: usize = 48;

/// Coupe aux `|` qui ne sont ni échappés, ni dans une parenthèse ou une classe.
fn branches(r: &str) -> Vec<&str> {
    let (mut o, mut d, mut niveau, mut classe, mut barre) = (vec![], 0, 0, false, false);
    for (i, c) in r.char_indices() {
        if std::mem::take(&mut barre) {
            continue;
        }
        match c {
            '\\' => barre = true,
            '[' => classe = true,
            ']' => classe = false,
            '(' if !classe => niveau += 1,
            ')' if !classe => niveau -= 1,
            '|' if !classe && niveau == 0 => {
                o.push(&r[d..i]);
                d = i + 1;
            }
            _ => {}
        }
    }
    o.push(&r[d..]);
    o
}
/// Contenu d'un groupe, sans `?:` ni nom de capture.
fn interieur(g: &str) -> Option<&str> {
    match g.strip_prefix('?') {
        None => Some(g),
        Some(x) => x.strip_prefix(':').or_else(|| x.strip_prefix("P<").or(x.strip_prefix('<')).filter(|x| !x.starts_with(['=', '!'])).and_then(|x| x.split_once('>')).map(|x| x.1)),
    }
}
/// Tous les textes que reconnaît l'expression, si elle n'en reconnaît que quelques-uns.
fn litteraux(r: &str) -> Option<Vec<String>> {
    let mut o = vec![String::new()];
    let c: Vec<(usize, char)> = r.char_indices().collect();
    let mut i = 0;
    while i < c.len() {
        let mut atome: Vec<String> = match c[i].1 {
            '\\' => {
                i += 1;
                let x = c.get(i)?.1;
                if x.is_ascii_alphanumeric() {
                    return None;
                }
                vec![x.to_string()]
            }
            '(' => {
                let d = i + 1;
                let (mut niveau, mut classe) = (1, false);
                while niveau > 0 {
                    i += 1;
                    match c.get(i)?.1 {
                        '\\' => i += 1,
                        '[' => classe = true,
                        ']' => classe = false,
                        '(' if !classe => niveau += 1,
                        ')' if !classe => niveau -= 1,
                        _ => {}
                    }
                }
                let g = interieur(&r[c[d].0..c[i].0])?;
                let mut l = vec![];
                for b in branches(g) {
                    l.extend(litteraux(b)?);
                }
                l
            }
            '[' => {
                let mut l = vec![];
                loop {
                    i += 1;
                    match c.get(i)?.1 {
                        ']' if !l.is_empty() => break,
                        x if x.is_ascii_alphanumeric() || matches!(x, '.' | '_' | '/') => l.push(x.to_string()),
                        _ => return None,
                    }
                }
                l
            }
            '.' | '^' | '$' | '|' | '*' | '+' | '?' | '{' | '}' | ')' | ']' => return None,
            x => vec![x.to_string()],
        };
        i += 1;
        match c.get(i).map(|x| x.1) {
            Some('?') => {
                atome.push(String::new());
                i += 1;
                // `??` et `?+` changent la capture, pas ce qui est reconnu, mais restent rares.
                if matches!(c.get(i).map(|x| x.1), Some('?' | '+')) {
                    return None;
                }
            }
            Some('*' | '+' | '{') => return None,
            _ => {}
        }
        if o.len() * atome.len() > MAX_VALEURS {
            return None;
        }
        o = o.iter().flat_map(|a| atome.iter().map(move |b| format!("{a}{b}"))).collect();
    }
    Some(crate::outils::uniq(o))
}
fn sans_fin<'a>(s: &'a str, f: &str) -> Option<&'a str> {
    s.strip_suffix(f).filter(|x| x.chars().rev().take_while(|c| *c == '\\').count() % 2 == 0)
}
/// Condition exacte équivalente à une expression régulière cherchée n'importe où dans le texte ;
/// à défaut, l'expression elle-même, que la cible saura écrire ou refusera.
pub fn regex(critere: &Critere, r: &str, sans_casse: bool) -> Cond {
    let (r, sans_casse) = r.strip_prefix("(?i)").map_or((r, sans_casse), |x| (x, true));
    let brute = || test(critere.clone(), Mode::Regex, vec![r.into()], sans_casse);
    let b = branches(r);
    if b.len() > 1 {
        let l: Vec<Cond> = b.iter().map(|x| regex(critere, x, sans_casse)).collect();
        return if l.iter().any(|c| matches!(c, Cond::Test(t) if t.mode == Mode::Regex)) { brute() } else { ou(l) };
    }
    let mut debut = r.starts_with('^');
    let mut s = r.strip_prefix('^').unwrap_or(r);
    // Un chemin commence toujours par « / ».
    let est_chemin = matches!(critere, Critere::Chemin | Critere::CheminNormal | Critere::Url);
    let mut segment = false;
    for f in ["(/.*)?$", "(?:/.*)?$", "(/|$)", "(?:/|$)", "($|/)", "(?:$|/)", "(/.*|$)", "(?:/.*|$)"] {
        if let (true, Some(x)) = (debut, sans_fin(s, f)) {
            (s, segment) = (x, true);
            break;
        }
    }
    let mut fin = false;
    if !segment {
        if let Some(x) = sans_fin(s, "$") {
            (s, fin) = (x, true);
        }
        for f in ["(.*)", ".*"] {
            if let Some(x) = sans_fin(s, f) {
                (s, fin) = (x, false);
                break;
            }
        }
        for f in ["(.*)", ".*"] {
            if let Some(x) = s.strip_prefix(f).filter(|x| !x.starts_with(['?', '+'])) {
                (s, debut) = (x, false);
                break;
            }
        }
    }
    let Some(mut l) = litteraux(s) else { return brute() };
    let sur = |mode, l| test(critere.clone(), mode, l, sans_casse);
    if segment {
        l.retain(|x| !x.is_empty());
        return if l.is_empty() { brute() } else { ou(vec![sur(Mode::Egal, l.clone()), sur(Mode::Debut, l.iter().map(|x| format!("{x}/")).collect())]) };
    }
    let mode = match (debut, fin) {
        (true, true) => Mode::Egal,
        (true, false) => Mode::Debut,
        (false, true) => Mode::Fin,
        _ => Mode::Contient,
    };
    if mode != Mode::Egal && l.iter().any(|x| x.is_empty() || est_chemin && mode != Mode::Fin && x == "/") {
        return Cond::Vrai;
    }
    l.retain(|x| !x.is_empty() || !est_chemin);
    if l.is_empty() { Cond::Faux } else { sur(mode, l) }
}
/// Méthodes enregistrées (https://www.iana.org/assignments/http-methods), plus PURGE (caches) et TRACK (anciens serveurs).
const METHODES: &[&str] = &[
    "ACL", "BASELINE-CONTROL", "BIND", "CHECKIN", "CHECKOUT", "CONNECT", "COPY", "DELETE", "GET", "HEAD", "LABEL", "LINK", "LOCK", "MERGE", "MKACTIVITY", "MKCALENDAR", "MKCOL", "MKREDIRECTREF", "MKWORKSPACE", "MOVE", "OPTIONS", "ORDERPATCH",
    "PATCH", "POST", "PROPFIND", "PROPPATCH", "PURGE", "PUT", "QUERY", "REBIND", "REPORT", "SEARCH", "TRACE", "TRACK", "UNBIND", "UNCHECKOUT", "UNLINK", "UNLOCK", "UPDATE", "UPDATEREDIRECTREF", "VERSION-CONTROL",
];
/// La cible ne compare que des méthodes entières : `^P` devient la liste des méthodes connues qui commencent par P.
pub fn regex_methode(r: &str, sans_casse: bool) -> Cond {
    fn entieres(c: Cond) -> Cond {
        match c {
            Cond::Ou(l) => reunir(l.into_iter().map(entieres).collect()),
            Cond::Test(t) if matches!(t.mode, Mode::Debut | Mode::Fin | Mode::Contient) => {
                let casse = |s: &str| if t.sans_casse { s.to_uppercase() } else { s.to_string() };
                let mut o = vec![];
                for v in &t.valeurs {
                    let v = casse(v);
                    let l: Vec<&&str> = METHODES.iter().filter(|m| match t.mode {
                        Mode::Debut => m.starts_with(&v),
                        Mode::Fin => m.ends_with(&v),
                        _ => m.contains(&v),
                    }).collect();
                    if l.is_empty() {
                        return inconnue("méthode comparée par une expression régulière");
                    }
                    o.extend(l.into_iter().map(|m| m.to_string()));
                }
                Cond::Test(Test { mode: Mode::Egal, valeurs: uniques(o), ..t })
            }
            c => c,
        }
    }
    entieres(regex(&Critere::Methode, r, sans_casse))
}

// ---- Ce que la cible ne compare pas pareil, et ce qui ne se recopie pas

/// Chemin ou adresse qui semble porter un jeton (`?token=…`, `/token=…`).
pub fn adresse_secrete(v: &str) -> bool {
    url_secrete(v) || v.contains('=') && (entete_secret(v) || valeur_secrete(v))
}
/// Variable dont le nom ou la valeur annonce un secret.
pub fn variable_secrete(nom: &str, v: &str) -> bool {
    v.len() > 3 && (entete_secret(nom) || valeur_entete_secrete(v))
}
/// Remplace par une condition inconnue un test qui citerait un secret, ou qui vise un en-tête vide.
fn tamiser(c: Cond, secrets: &[String]) -> Cond {
    let r = |l: Vec<Cond>| l.into_iter().map(|c| tamiser(c, secrets)).collect::<Vec<_>>();
    match c {
        Cond::Et(l) => et(r(l)),
        Cond::Ou(l) => ou(r(l)),
        Cond::Non(c) => non(tamiser(*c, secrets)),
        Cond::Test(t) => {
            let un = |f: &dyn Fn(&str) -> bool| t.valeurs.iter().any(|v| f(v));
            let cite = |v: &str| secrets.iter().any(|s| v.contains(s.as_str()));
            match &t.critere {
                // « ^$ » vise aussi l'en-tête absent : rien ne dit que la cible fait pareil.
                Critere::Entete(_) if un(&|v| v.is_empty()) => inconnue("en-tête vide ou absent"),
                Critere::Entete(n) if entete_secret(n) || un(&|v| valeur_entete_secrete(v) || cite(v)) => inconnue("en-tête qui peut porter un identifiant"),
                Critere::Url | Critere::Chemin | Critere::CheminNormal if un(&|v| adresse_secrete(v) || cite(v)) => inconnue("adresse qui peut porter un identifiant"),
                _ => Cond::Test(t),
            }
        }
        c => c,
    }
}
/// Dernier passage sur ce qui a été lu. `secrets` : valeurs de variables à ne pas recopier.
pub fn sans_secret(adc: &mut Adc, secrets: &[String]) {
    let cache = |v: &mut Valeur| {
        if matches!(v, Valeur::Connue(l) if l.iter().any(|m| matches!(m, Morceau::Texte(t) if secrets.iter().any(|s| t.contains(s.as_str()))))) {
            *v = Valeur::Perdue("elle peut contenir un secret".into());
        }
    };
    for r in adc.services.iter_mut().flat_map(|s| &mut s.regles).chain(adc.pools.iter_mut().flat_map(|p| &mut p.regles)) {
        r.cond = tamiser(std::mem::replace(&mut r.cond, Cond::Vrai), secrets);
        match &mut r.action {
            Action::Entete(e) => cache(&mut e.valeur),
            Action::Rediriger(Redirection { but: But::Prefixe(v) | But::Suite { vers: v, .. } | But::Lieu(v), .. }) => cache(v),
            _ => {}
        }
    }
}
/// Adresse d'un test de santé, sans ce qui peut être un jeton.
pub fn uri_sonde(u: String) -> (String, bool) {
    if adresse_secrete(&u) || valeur_secrete(u.split_once('?').map_or("", |x| x.1)) { ("/".into(), true) } else { (u, false) }
}
pub const SONDE_SECRETE: &str = "Test de santé : son adresse peut contenir un secret, elle est à remettre à la main.";
/// Directive qui protège, repérée par sa place en mémoire : plusieurs peuvent partager une ligne.
pub fn place(d: &Dir) -> usize {
    std::ptr::from_ref(d) as usize
}
/// `^/a/(.*)$` : le texte fixe `/a/` avant une seule capture de tout le reste.
pub fn prefixe_capture(r: &str) -> Option<String> {
    let s = sans_fin(r, "$").unwrap_or(r);
    let s = ["(.*)", "(.+)"].iter().find_map(|f| sans_fin(s, f))?;
    match s {
        "" | "^" => return Some(String::new()),
        // « /? » prend toujours la première barre.
        "^/?" => return Some("/".into()),
        _ => {}
    }
    let l = litteraux(s.strip_prefix('^')?)?;
    (l.len() == 1).then(|| l[0].clone())
}

// ---- Relations entre conditions simples

fn tests(c: &Cond) -> Option<Vec<&Test>> {
    match c {
        Cond::Test(t) if t.mode != Mode::Regex => Some(vec![t]),
        Cond::Ou(l) => l.iter().map(tests).collect::<Option<Vec<_>>>().map(|x| x.concat()),
        _ => None,
    }
}
fn valeurs<'a>(l: &[&'a Test]) -> Vec<(&'a Test, String, bool)> {
    l.iter().flat_map(|t| t.valeurs.iter().map(|v| (*t, if t.sans_casse { v.to_lowercase() } else { v.clone() }, t.sans_casse))).collect()
}
/// Faux seulement si aucune demande ne peut répondre aux deux.
pub fn croise(a: &Cond, b: &Cond) -> bool {
    if *a == Cond::Faux || *b == Cond::Faux {
        return false;
    }
    let (Some(x), Some(y)) = (tests(a), tests(b)) else { return true };
    valeurs(&x).iter().any(|(s, v, _)| valeurs(&y).iter().any(|(t, w, _)| {
        if s.critere != t.critere {
            return true;
        }
        let (v, w) = (v.to_lowercase(), w.to_lowercase());
        !match (s.mode, t.mode) {
            (Mode::Egal, Mode::Egal) => v != w,
            (Mode::Egal, Mode::Debut) => !v.starts_with(&w),
            (Mode::Debut, Mode::Egal) => !w.starts_with(&v),
            (Mode::Debut, Mode::Debut) => !v.starts_with(&w) && !w.starts_with(&v),
            (Mode::Egal, Mode::Fin) => !v.ends_with(&w),
            (Mode::Fin, Mode::Egal) => !w.ends_with(&v),
            (Mode::Fin, Mode::Fin) => !v.ends_with(&w) && !w.ends_with(&v),
            (Mode::Egal, Mode::Contient) => !v.contains(&w),
            (Mode::Contient, Mode::Egal) => !w.contains(&v),
            _ => false,
        }
    }))
}
/// Vrai seulement si toute demande visée par `b` l'est aussi par `a`.
pub fn couvre(a: &Cond, b: &Cond) -> bool {
    if *a == Cond::Vrai || *b == Cond::Faux || a == b {
        return true;
    }
    if let Cond::Et(l) = b {
        return l.iter().any(|x| couvre(a, x));
    }
    let (Some(x), Some(y)) = (tests(a), tests(b)) else { return false };
    valeurs(&y).iter().all(|(t, w, wi)| valeurs(&x).iter().any(|(s, v, vi)| {
        let w = if *vi { w.to_lowercase() } else { w.clone() };
        s.critere == t.critere && (*vi || !*wi) && match (s.mode, t.mode) {
            (Mode::Egal, Mode::Egal) => w == *v,
            (Mode::Debut, Mode::Egal | Mode::Debut) => w.starts_with(v.as_str()),
            (Mode::Fin, Mode::Egal | Mode::Fin) => w.ends_with(v.as_str()),
            (Mode::Contient, Mode::Egal | Mode::Debut | Mode::Fin | Mode::Contient) => w.contains(v.as_str()),
            _ => false,
        }
    }))
}

// ---- Choix du serveur par son nom

/// Noms rangés par priorité, avec le serveur qui les porte : des groupes à évaluer dans l'ordre.
/// Un nom rejoint le groupe déjà ouvert de son serveur si aucun nom intercalé ne peut répondre à la même demande.
pub fn groupes(noms: Vec<(usize, Cond)>) -> Vec<(usize, Cond)> {
    let mut o: Vec<(usize, Vec<Cond>)> = vec![];
    for (s, c) in noms {
        let g = o.iter().rposition(|x| x.0 == s);
        match g.filter(|&i| !o[i + 1..].iter().any(|x| x.1.iter().any(|d| croise(d, &c)))) {
            Some(i) => o[i].1.push(c),
            None => o.push((s, vec![c])),
        }
    }
    o.into_iter().map(|(s, l)| (s, reunir(l))).collect()
}
/// Un seul test quand seules les valeurs diffèrent.
pub fn reunir(l: Vec<Cond>) -> Cond {
    let mut o: Vec<Cond> = vec![];
    for c in l {
        if let Cond::Test(t) = &c {
            if let Some(Cond::Test(x)) = o.iter_mut().find(|x| matches!(x, Cond::Test(x) if x.critere == t.critere && x.mode == t.mode && x.sans_casse == t.sans_casse && x.mode != Mode::Regex)) {
                t.valeurs.iter().for_each(|v| if !x.valeurs.contains(v) { x.valeurs.push(v.clone()) });
                continue;
            }
        }
        o.push(c);
    }
    ou(o)
}

// ---- Redirections

/// Adresse suivie de ce qui reste du chemin après `de`.
pub fn vers_suite(de: &str, vers: Valeur) -> But {
    let Valeur::Connue(mut v) = vers else { return But::Suite { de: de.into(), vers } };
    let mut de = de.to_string();
    if let (true, Some(Morceau::Texte(t))) = (de.ends_with('/'), v.last_mut()) {
        if t.ends_with('/') {
            t.pop();
            de.pop();
        }
    }
    v.retain(|m| !matches!(m, Morceau::Texte(t) if t.is_empty()));
    if !de.is_empty() {
        return But::Suite { de, vers: Valeur::Connue(v) };
    }
    match &v[..] {
        [Morceau::Texte(t), Morceau::Hote] if t == "https://" || t == "http://" => But::Schema(t.trim_end_matches("://").into()),
        _ => But::Prefixe(Valeur::Connue(v)),
    }
}
/// Une adresse relative est complétée comme le fait la source.
pub fn absolue(v: Valeur, tls: bool) -> Valeur {
    match v {
        Valeur::Connue(l) if matches!(l.first(), Some(Morceau::Texte(t)) if t.starts_with('/')) || matches!(l.first(), Some(Morceau::Url | Morceau::Chemin)) => {
            let mut o = vec![Morceau::Texte(if tls { "https://" } else { "http://" }.into()), Morceau::Hote];
            o.extend(l);
            Valeur::Connue(o)
        }
        v => v,
    }
}
/// Texte et morceaux voisins réunis, ou valeur perdue si elle porte un secret.
pub fn assembler(l: Vec<Morceau>, brut: &str) -> Valeur {
    if url_secrete(brut) {
        return Valeur::Perdue("adresse qui porte un identifiant".into());
    }
    let mut o: Vec<Morceau> = vec![];
    for m in l {
        match (o.last_mut(), m) {
            (Some(Morceau::Texte(a)), Morceau::Texte(b)) => a.push_str(&b),
            (_, Morceau::Texte(b)) if b.is_empty() => {}
            (_, m) => o.push(m),
        }
    }
    if o.iter().any(|m| matches!(m, Morceau::Texte(t) if t.contains(char::is_control))) {
        return Valeur::Perdue("caractère de contrôle".into());
    }
    Valeur::Connue(if o.is_empty() { vec![Morceau::Texte(String::new())] } else { o })
}

// ---- Éléments du modèle

pub fn regle(d: &Dir, nom: impl Into<String>, cond: Cond, action: Action) -> Regle {
    Regle { ligne: d.n, nom: nom.into(), bloc: 0, cond, action, ecrite: false, marques: vec![] }
}
/// Refus posé à la place de ce que la cible ne sait pas faire.
pub fn coupe(d: &Dir, nom: impl Into<String>, cond: Cond, code: Option<u16>, sev: &'static str, msg: &str) -> Regle {
    Regle { marques: vec![Marque { sev, msg: msg.into() }], ..regle(d, nom, cond, Action::Refus(code)) }
}
/// Détection passive des pannes : une connexion TCP est ce qui s'en rapproche le plus.
pub fn sonde_passive(intervalle: u64, echecs: u64, m: &mut Vec<Marque>) -> Sonde {
    marque(m, "verify", format!("La source repère un serveur en panne d'après les demandes qui échouent. Remplacé par un test de connexion TCP toutes les {} s, à ajuster.", super::secondes(intervalle)));
    Sonde { http: None, intervalle, echecs, succes: 1, port: None, tls: false }
}
/// Serveur `hôte[:port]`, IPv6 entre crochets.
pub fn hote_port(s: &str, defaut: u16) -> Option<(String, u16)> {
    let (h, p) = match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') || h.ends_with(']') => (h, Some(p)),
        _ => (s, None),
    };
    let port = match p {
        Some(p) => p.parse().ok().filter(|p| *p > 0)?,
        None => defaut,
    };
    let h = h.trim_start_matches('[').trim_end_matches(']');
    (!h.is_empty()).then(|| (h.to_string(), port))
}
pub fn membre(nom: String, adresse: String, port: u16) -> Membre {
    Membre { nom, adresse, port: Some(port), decalage: None, poids: 1, secours: false, etat: Etat::Actif, teste: false, max_conn: None, tls: None, cookie: None, proxy: None }
}
/// Nom d'un certificat : le dossier quand le fichier a un nom passe-partout.
pub fn nom_certificat(p: &str) -> String {
    if p.starts_with("data:") || p.contains('$') || p.contains(':') && !p.contains(['/', '\\']) {
        return PLACE_A.into();
    }
    let b = super::lit_haproxy::base(p);
    let b = b.strip_suffix(".key").unwrap_or(&b).to_string();
    let commun = matches!(b.to_lowercase().as_str(), "fullchain" | "cert" | "chain" | "server" | "tls" | "ssl" | "certificate" | "bundle" | "ca" | "ca-bundle");
    match p.rsplit(['/', '\\']).nth(1) {
        Some(d) if commun && !matches!(d, "" | "ssl" | "certs" | "tls" | "pki" | "conf" | "nginx" | "apache2" | "httpd" | "private" | "." | "..") => format!("{d}{}", if b.starts_with("ca") { "_ca" } else { "" }),
        _ => b,
    }
}
pub const DOUBLE_V6: &str = "Écoute IPv6 en plus de l'IPv4 : un seul serveur virtuel est écrit. En ajouter un pour IPv6 si des clients s'en servent.";
pub fn pool_vide(nom: String, lieu: String, http: bool) -> Pool {
    Pool { nom, lieu, http, methode: Methode::Tour, membres: vec![], secours_ensemble: true, sonde: None, persistance: None, regles: vec![], xff: None, delais: Delais::default(), ip_client: false, chemin: None, propre: true, marques: vec![], vers: vec![] }
}
/// Ajoute un pool ; deux envois identiques partagent le même.
pub fn ranger_pool(adc: &mut Adc, faits: &mut std::collections::HashMap<String, String>, base: &str, mut p: Pool) -> String {
    // Les mêmes règles écrites à deux endroits ne font pas deux pools.
    let regles = p.regles.iter().map(|r| Regle { ligne: 0, ..r.clone() }).collect();
    let cle = format!("{}\0{:?}", base.to_lowercase(), Pool { lieu: String::new(), regles, ..p.clone() });
    if let Some(n) = faits.get(&cle) {
        return n.clone();
    }
    let (voulu, mut i) = (p.nom.clone(), 2);
    while adc.pools.iter().any(|x| x.nom == p.nom) {
        p.nom = format!("{voulu}_{i}");
        i += 1;
    }
    let nom = p.nom.clone();
    faits.insert(cle, nom.clone());
    adc.pools.push(p);
    nom
}
/// En-tête propre à un envoi.
pub fn entete(d: &Dir, nom: String, reponse: bool, op: Op, quoi: &str, valeur: Valeur) -> Regle {
    regle(d, nom, Cond::Vrai, Action::Entete(Entete { reponse, op, nom: quoi.into(), valeur }))
}
/// Pool qui reçoit tout ce que les autres règles n'ont pas pris.
pub fn defaut_final(l: &[Regle]) -> Option<String> {
    match l.last() {
        Some(Regle { cond: Cond::Vrai, action: Action::Pool(p), .. }) => Some(p.clone()),
        _ => None,
    }
}
/// Directive du niveau le plus proche ; la dernière du niveau compte.
pub fn proche<'a>(c: &[&'a [Dir]], nom: &str) -> Option<&'a Dir> {
    c.iter().rev().find_map(|l| l.iter().rev().find(|d| d.nom == nom))
}
/// Toutes les directives du niveau le plus proche qui en contient : un niveau remplace les précédents.
pub fn niveau<'a>(c: &[&'a [Dir]], noms: &[&str]) -> Vec<&'a Dir> {
    c.iter().rev().map(|l| l.iter().filter(|d| noms.contains(&d.nom.as_str())).collect::<Vec<_>>()).find(|l| !l.is_empty()).unwrap_or_default()
}
fn floue(c: &Cond) -> bool {
    match c {
        Cond::Inconnue(_) => true,
        Cond::Non(c) => floue(c),
        Cond::Et(l) | Cond::Ou(l) => l.iter().any(floue),
        _ => false,
    }
}
/// Changement interne du chemin : ce qu'il vise est refusé, sauf si l'on ne sait pas ce qu'il vise.
pub fn reecriture_perdue(d: &Dir, nom: String, cond: Cond) -> Regle {
    if !floue(&cond) {
        return coupe(d, nom, cond, None, "manual", REECRITURE);
    }
    let mut r = regle(d, nom, cond, Action::Autre { quoi: "réécriture du chemin".into(), acces: false });
    marque(&mut r.marques, "manual", "Réécriture interne du chemin sous une condition non reprise : elle n'a pas lieu sur la cible. Ces demandes suivent les règles de leur chemin d'origine, à vérifier avant d'ouvrir le service.");
    r
}
/// Sans doublon, dans l'ordre d'arrivée.
pub fn uniques<T: PartialEq>(l: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut o = vec![];
    for x in l {
        if !o.contains(&x) {
            o.push(x);
        }
    }
    o
}

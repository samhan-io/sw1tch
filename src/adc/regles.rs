//! Met à plat les règles d'un service : une suite d'étapes où la première qui correspond gagne.
//!
//! Les deux cibles raisonnent ainsi, alors qu'une source enchaîne plusieurs blocs, puis les règles
//! propres au pool choisi. Une condition inconnue n'est jamais devinée : l'étape est retirée et signalée.
//! Seule exception, l'authentification : ce qu'elle protégeait est bloqué, au besoin plus largement.

use super::modele::*;

/// Au-delà, les conditions croisées donneraient une conf illisible.
const MAX_TERMES: usize = 64;
const TROP_LONGUE: &str = "condition trop longue une fois développée";
const VARIABLE: &str = "variable posée après une authentification";

#[derive(Clone, Debug, PartialEq)]
pub enum Qui {
    Service(usize),
    Pool(String, usize),
    Defaut,
}
#[derive(Clone, Debug, PartialEq)]
pub enum Acte {
    Refus(Option<u16>),
    Rediriger(Redirection),
    Pool(String),
}
/// Critère accompagné de sa négation (`true` : ne doit pas correspondre).
pub type Lit = (bool, Test);
#[derive(Clone, Debug)]
pub struct Etape {
    /// Toutes ces conditions doivent être vraies ; vide : toujours.
    pub cond: Vec<Lit>,
    pub acte: Acte,
    pub entetes: Vec<Entete>,
    pub qui: Qui,
    /// Blocage posé à la place d'une authentification.
    pub auth: bool,
}
#[derive(Default)]
pub struct Plan {
    pub etapes: Vec<Etape>,
    pub marques: Vec<(Qui, &'static str, String)>,
    /// Règles prises en compte sans étape à elles : dispenses, en-têtes, règles déjà portées par le service.
    ecrites: Vec<Qui>,
    /// Règle d'où vient chaque en-tête.
    pub entetes: Vec<(Qui, Entete)>,
}
/// Règle à marquer quand un en-tête n'est pas repris ; à défaut, celle de l'étape.
pub fn origine(l: &[(Qui, Entete)], h: &Entete, etape: &Qui) -> Qui {
    l.iter().find(|x| x.1 == *h).map_or(etape, |x| &x.0).clone()
}
impl Plan {
    /// Pools joints par ce service, sans doublon.
    pub fn pools(&self) -> Vec<String> {
        crate::outils::uniq(self.etapes.iter().filter_map(|e| if let Acte::Pool(p) = &e.acte { Some(p.clone()) } else { None }))
    }
    pub fn poser(&self, adc: &mut Adc, service: usize) {
        for (q, sev, m) in &self.marques {
            let l = match q {
                Qui::Service(i) => &mut adc.services[service].regles[*i].marques,
                Qui::Pool(p, i) => match adc.pools.iter_mut().find(|x| x.nom == *p) {
                    Some(p) => &mut p.regles[*i].marques,
                    None => continue,
                },
                Qui::Defaut => &mut adc.services[service].marques,
            };
            marque(l, sev, m.clone());
        }
        for q in self.etapes.iter().map(|e| &e.qui).chain(&self.ecrites) {
            match q {
                Qui::Service(i) => adc.services[service].regles[*i].ecrite = true,
                Qui::Pool(p, i) => adc.pools.iter_mut().find(|x| x.nom == *p).into_iter().for_each(|p| p.regles[*i].ecrite = true),
                Qui::Defaut => {}
            }
        }
    }
}

enum L {
    Test(Lit),
    Inconnu(String),
}
type Termes = Vec<Vec<L>>;

fn non(c: Cond) -> Cond {
    match c {
        Cond::Vrai => Cond::Faux,
        Cond::Faux => Cond::Vrai,
        Cond::Non(c) => *c,
        c => Cond::Non(Box::new(c)),
    }
}
fn et(l: Vec<Cond>) -> Cond {
    if l.contains(&Cond::Faux) {
        return Cond::Faux;
    }
    let mut l: Vec<Cond> = l.into_iter().filter(|c| *c != Cond::Vrai).collect();
    match l.len() {
        0 => Cond::Vrai,
        1 => l.remove(0),
        _ => Cond::Et(l),
    }
}
fn ou(l: Vec<Cond>) -> Cond {
    non(et(l.into_iter().map(non).collect()))
}
fn port_dans(v: &str, p: u16) -> bool {
    let (a, b) = v.split_once(':').unwrap_or((v, v));
    matches!((a.parse::<u16>(), b.parse::<u16>()), (Ok(a), Ok(b)) if a <= p && p <= b)
}

/// Remplace ce que l'écoute permet de trancher, et écarte ce que la cible ne sait pas tester.
fn simplifier(c: &Cond, e: &Ecoute, refuse: &dyn Fn(&Test) -> Option<String>) -> Cond {
    let r = |l: &[Cond]| l.iter().map(|c| simplifier(c, e, refuse)).collect::<Vec<_>>();
    let bool = |b| if b { Cond::Vrai } else { Cond::Faux };
    match c {
        Cond::Et(l) => et(r(l)),
        Cond::Ou(l) => ou(r(l)),
        Cond::Non(c) => non(simplifier(c, e, refuse)),
        Cond::Test(t) => match t.critere {
            Critere::Tls => bool(e.tls.is_some()),
            Critere::Auth | Critere::AuthVariable => c.clone(),
            // Le vrai port est dans l'en-tête PROXY, que la cible ne lit pas.
            Critere::Port if e.proxy => Cond::Inconnue("port connu seulement par l'en-tête PROXY".into()),
            Critere::Port => bool(t.valeurs.iter().any(|v| port_dans(v, e.port))),
            Critere::Source if e.proxy => Cond::Inconnue("adresse du client connue seulement par l'en-tête PROXY".into()),
            _ => refuse(t).map_or_else(|| c.clone(), Cond::Inconnue),
        },
        c => c.clone(),
    }
}

/// Forme « ou de et » ; `None` si elle est trop grande.
fn termes(c: &Cond, neg: bool) -> Option<Termes> {
    match c {
        Cond::Vrai | Cond::Faux => Some(if (*c == Cond::Vrai) != neg { vec![vec![]] } else { vec![] }),
        Cond::Non(c) => termes(c, !neg),
        Cond::Test(t) => Some(vec![vec![L::Test((neg, t.clone()))]]),
        Cond::Inconnue(r) => Some(vec![vec![L::Inconnu(r.clone())]]),
        Cond::Et(l) | Cond::Ou(l) => {
            if matches!(c, Cond::Ou(_)) != neg {
                let mut o = vec![];
                for c in l {
                    o.extend(termes(c, neg)?);
                }
                return (o.len() <= MAX_TERMES).then_some(o);
            }
            let mut o: Termes = vec![vec![]];
            for c in l {
                let b = termes(c, neg)?;
                if o.len() * b.len() > MAX_TERMES {
                    return None;
                }
                o = o.iter().flat_map(|x| b.iter().map(move |y| x.iter().chain(y).map(copie).collect())).collect();
            }
            Some(o)
        }
    }
}
fn copie(l: &L) -> L {
    match l {
        L::Test(t) => L::Test(t.clone()),
        L::Inconnu(r) => L::Inconnu(r.clone()),
    }
}
/// Termes sans répétition ni contradiction, avec les raisons de ce qui n'est pas compris.
fn bruts(c: &Cond) -> Option<Vec<(Vec<Lit>, Vec<String>)>> {
    let mut o = vec![];
    for t in termes(c, false)? {
        let (mut l, mut raisons): (Vec<Lit>, Vec<String>) = (vec![], vec![]);
        for x in t {
            match x {
                // En-tête absent : la source le dit différent, la cible n'est pas connue.
                L::Test((true, Test { critere: Critere::Entete(_), .. })) => raisons.push("en-tête peut-être absent".into()),
                L::Test(x) if !l.contains(&x) => l.push(x),
                L::Test(_) => {}
                L::Inconnu(r) => raisons.push(r),
            }
        }
        if !l.iter().any(|(n, t)| l.contains(&(!n, t.clone()))) {
            o.push((l, raisons));
        }
    }
    Some(o)
}
fn est(l: &[Lit], neg: bool, c: Critere) -> bool {
    l.iter().any(|(n, t)| *n == neg && t.critere == c)
}
fn flou(l: &[Lit]) -> bool {
    est(l, true, Critere::AuthVariable) || est(l, false, Critere::AuthVariable)
}
fn sans_auth(l: Vec<Lit>) -> Vec<Lit> {
    l.into_iter().filter(|x| !matches!(x.1.critere, Critere::Auth | Critere::AuthVariable)).collect()
}
#[derive(Default)]
struct Tri {
    /// Termes entièrement connus ; `true` : le terme vise les demandes sans compte reconnu.
    bons: Vec<(Vec<Lit>, bool)>,
    perdus: Vec<String>,
    perdus_auth: Vec<String>,
    /// Un terme ne visait que les utilisateurs reconnus : il ne joue plus.
    reserve: bool,
}
impl Tri {
    fn tous(&self) -> Vec<Vec<Lit>> {
        self.bons.iter().map(|x| x.0.clone()).collect()
    }
    fn raisons(&self) -> String {
        crate::outils::uniq(self.perdus.iter().chain(&self.perdus_auth).cloned()).join(", ")
    }
}
fn trier(c: &Cond) -> Tri {
    let mut o = Tri::default();
    let Some(t) = bruts(c) else { return Tri { perdus: vec![TROP_LONGUE.into()], ..o } };
    for (l, mut raisons) in t {
        if est(&l, false, Critere::Auth) {
            o.reserve = true;
            continue;
        }
        let auth = est(&l, true, Critere::Auth) || flou(&l);
        if flou(&l) {
            raisons.push(VARIABLE.into());
        }
        let l = sans_auth(l);
        if !raisons.is_empty() {
            if auth { &mut o.perdus_auth } else { &mut o.perdus }.extend(raisons);
        } else if !o.bons.iter().any(|x| x.0 == l && x.1 == auth) {
            o.bons.push((l, auth));
        }
    }
    o.perdus = crate::outils::uniq(o.perdus);
    o
}
fn contient_auth(c: &Cond) -> bool {
    match c {
        Cond::Test(t) => matches!(t.critere, Critere::Auth | Critere::AuthVariable),
        Cond::Non(c) => contient_auth(c),
        Cond::Et(l) | Cond::Ou(l) => l.iter().any(contient_auth),
        _ => false,
    }
}
/// La même condition, vue par une demande sans compte : la seule possible sur la cible.
fn anonyme(c: &Cond) -> Cond {
    let r = |l: &[Cond]| l.iter().map(anonyme).collect::<Vec<_>>();
    match c {
        Cond::Test(t) if t.critere == Critere::Auth => Cond::Faux,
        Cond::Test(t) if t.critere == Critere::AuthVariable => Cond::Inconnue(VARIABLE.into()),
        Cond::Non(c) => non(anonyme(c)),
        Cond::Et(l) => et(r(l)),
        Cond::Ou(l) => ou(r(l)),
        c => c.clone(),
    }
}
fn incomprise(c: &Cond) -> bool {
    match c {
        Cond::Inconnue(_) => true,
        Cond::Non(c) => incomprise(c),
        Cond::Et(l) | Cond::Ou(l) => l.iter().any(incomprise),
        _ => false,
    }
}

/// Test plus large que la cible sait écrire ; `None` : il faut s'en passer.
fn elargir(t: &Test) -> Option<Test> {
    let refait = |mode, valeurs| Some(Test { mode, valeurs, ..t.clone() });
    match t.mode {
        Mode::Dossier | Mode::Domaine => refait(Mode::Contient, t.valeurs.iter().map(|v| v.trim_matches(['/', '?', '.', ':']).to_string()).collect()),
        // Le nom seul, quel que soit le port demandé.
        Mode::Egal if t.critere == Critere::Hote => refait(Mode::Egal, t.valeurs.iter().map(|v| v.split(':').next().filter(|x| !x.is_empty()).map(String::from)).collect::<Option<_>>()?),
        Mode::Regex => refait(Mode::Debut, t.valeurs.iter().map(|v| debut_fixe(v)).collect::<Option<_>>()?),
        _ => None,
    }
}
/// Texte par lequel commence forcément ce que reconnaît l'expression.
fn debut_fixe(r: &str) -> Option<String> {
    let mut it = r.strip_prefix('^')?.chars().peekable();
    // Un « ou » hors parenthèses rend le début facultatif.
    let (mut niveau, mut barre) = (0, false);
    for c in r.chars() {
        match c {
            _ if barre => {
                barre = false;
                continue;
            }
            '\\' => barre = true,
            '(' => niveau += 1,
            ')' => niveau -= 1,
            '|' if niveau <= 0 => return None,
            _ => {}
        }
    }
    let mut o = String::new();
    while let Some(c) = it.next() {
        let c = match c {
            '\\' => match it.next() {
                Some(x) if !x.is_ascii_alphanumeric() => x,
                _ => break,
            },
            '.' | '[' | '(' | ')' | '$' | '|' | '^' | '*' | '+' | '?' | '{' => break,
            c => c,
        };
        if matches!(it.peek(), Some('*' | '?' | '{')) {
            break;
        }
        o.push(c);
    }
    (!matches!(o.as_str(), "" | "/")).then_some(o)
}
/// Ce qu'une authentification couvrait, écrit avec ce que la cible sait tester : jamais moins large.
fn larges(c: &Cond, refuse: &dyn Fn(&Test) -> Option<String>, toutes: bool) -> Option<(Vec<Vec<Lit>>, Vec<String>)> {
    let (mut o, mut raisons): (Vec<Vec<Lit>>, _) = (vec![], vec![]);
    for (l, r) in bruts(c)? {
        if est(&l, false, Critere::Auth) || !(toutes || est(&l, true, Critere::Auth) || flou(&l)) {
            continue;
        }
        raisons.extend(r);
        let mut n: Vec<Lit> = vec![];
        for (neg, t) in sans_auth(l) {
            match refuse(&t) {
                None => n.push((neg, t)),
                Some(r) => {
                    raisons.push(r);
                    n.extend(elargir(&t).filter(|x| !neg && refuse(x).is_none()).map(|x| (false, x)));
                }
            }
        }
        o.push(n);
    }
    // Un terme déjà couvert par un autre n'apporte rien.
    let mut garde: Vec<Vec<Lit>> = vec![];
    for (i, l) in o.iter().enumerate() {
        let couvert = |(j, x): (usize, &Vec<Lit>)| j != i && x.iter().all(|y| l.contains(y)) && (x.len() < l.len() || j < i);
        if !o.iter().enumerate().any(couvert) {
            garde.push(l.clone());
        }
    }
    Some((garde, crate::outils::uniq(raisons)))
}

/// Trafic visé, pour le rapport. La valeur d'un en-tête peut être secrète : elle n'est pas citée.
fn decrire(l: &[Vec<Lit>]) -> String {
    let un = |(neg, t): &Lit| {
        let quoi = match &t.critere {
            Critere::Hote | Critere::Nom => "hôte",
            Critere::Chemin | Critere::CheminNormal => "chemin",
            Critere::Url => "URL",
            Critere::Methode => "méthode",
            Critere::Source => "adresse cliente",
            Critere::Sni => "nom SNI",
            Critere::Entete(n) => return format!("{}en-tête {n}", if *neg { "sauf " } else { "" }),
            _ => "condition",
        };
        let mode = match t.mode {
            Mode::Egal => "",
            Mode::Debut => "commençant par ",
            Mode::Fin => "finissant par ",
            Mode::Contient | Mode::Dossier | Mode::Domaine => "contenant ",
            Mode::Regex => "de la forme ",
        };
        // Une liste coupée sans le dire ferait croire que les autres valeurs ne sont pas visées.
        let reste = match t.valeurs.len().saturating_sub(4) {
            0 => String::new(),
            n => format!(" et {n} autre(s)"),
        };
        format!("{}{quoi} {mode}{}{reste}", if *neg { "sauf " } else { "" }, t.valeurs.iter().take(4).cloned().collect::<Vec<_>>().join(", "))
    };
    if l.iter().any(Vec::is_empty) {
        return "tout le service".into();
    }
    let reste = if l.len() > 4 { format!(" ; et {} autre(s) cas", l.len() - 4) } else { String::new() };
    l.iter().take(4).map(|x| x.iter().map(un).collect::<Vec<_>>().join(", ")).collect::<Vec<_>>().join(" ; ou ") + &reste
}
fn vers_cond(t: &[Vec<Lit>]) -> Cond {
    ou(t.iter().map(|l| et(l.iter().map(|(n, t)| if *n { non(Cond::Test(t.clone())) } else { Cond::Test(t.clone()) }).collect())).collect())
}

/// Ce que la cible sait faire.
pub struct Capacites<'a> {
    /// Raison pour laquelle un test ne peut pas être écrit.
    pub refuse: &'a dyn Fn(&Test) -> Option<String>,
    /// Chaque étape porte la négation des routes précédentes (la cible évalue refus et routes à part).
    pub explicite: bool,
    /// Un refus peut viser une partie du trafic ; sinon, tout le service est bloqué.
    pub refus_partiel: bool,
}

/// Vrai si aucune demande ne peut répondre aux deux critères.
fn disjoints(a: &Lit, b: &Lit) -> bool {
    let (x, y) = (&a.1, &b.1);
    if a.0 || b.0 || x.critere != y.critere || !matches!(x.critere, Critere::Hote | Critere::Nom | Critere::Chemin | Critere::CheminNormal | Critere::Sni | Critere::Methode) {
        return false;
    }
    x.valeurs.iter().all(|v| y.valeurs.iter().all(|w| {
        let (v, w) = (v.to_lowercase(), w.to_lowercase());
        match (x.mode, y.mode) {
            (Mode::Egal, Mode::Egal) => v != w,
            (Mode::Egal, Mode::Debut) => !v.starts_with(&w),
            (Mode::Debut, Mode::Egal) => !w.starts_with(&v),
            (Mode::Debut, Mode::Debut) => !v.starts_with(&w) && !w.starts_with(&v),
            (Mode::Egal, Mode::Fin) if x.critere == Critere::Nom => !v.ends_with(&w),
            (Mode::Fin, Mode::Egal) if x.critere == Critere::Nom => !w.ends_with(&v),
            _ => false,
        }
    }))
}
fn exclus(a: &Cond, b: &Cond) -> bool {
    let (Some(a), Some(b)) = (bruts(a), bruts(b)) else { return false };
    a.iter().all(|x| b.iter().all(|y| x.0.iter().any(|p| y.0.iter().any(|q| disjoints(p, q)))))
}
/// Aucune de ces routes. Rangé par hôte quand c'est possible : sinon le développement double à chaque route.
fn aucune(routes: &[&Cond]) -> Cond {
    let simple = || et(routes.iter().map(|c| non((*c).clone())).collect());
    let Some(l) = routes.iter().map(|c| bruts(c)).collect::<Option<Vec<_>>>() else { return simple() };
    let l: Vec<_> = l.into_iter().flatten().collect();
    if l.len() < 3 || l.iter().any(|x| !x.1.is_empty()) {
        return simple();
    }
    let mut par_hote: Vec<(Test, Vec<Lit>)> = vec![];
    let mut reste: Vec<Vec<Lit>> = vec![];
    for (t, _) in l {
        let (h, autres): (Vec<Lit>, Vec<Lit>) = t.iter().cloned().partition(|x| !x.0 && matches!(x.1.critere, Critere::Hote | Critere::Nom) && x.1.mode == Mode::Egal);
        match h.len() {
            1 => par_hote.push((h[0].1.clone(), autres)),
            _ => reste.push(t),
        }
    }
    if par_hote.len() < 3 || par_hote.iter().any(|x| (x.0.sans_casse, &x.0.critere) != (par_hote[0].0.sans_casse, &par_hote[0].0.critere)) {
        return simple();
    }
    let (sans_casse, critere) = (par_hote[0].0.sans_casse, par_hote[0].0.critere.clone());
    let propre = |v: &String| if sans_casse { v.to_lowercase() } else { v.clone() };
    let hotes = crate::outils::uniq(par_hote.iter().flat_map(|x| x.0.valeurs.iter().map(propre)));
    let test = |valeurs| Cond::Test(Test { critere: critere.clone(), mode: Mode::Egal, valeurs, sans_casse });
    let mut cas = vec![non(test(hotes.clone()))];
    for h in hotes {
        let siens = par_hote.iter().filter(|x| x.0.valeurs.iter().any(|v| propre(v) == h)).map(|x| non(vers_cond(std::slice::from_ref(&x.1))));
        cas.push(et([test(vec![h.clone()])].into_iter().chain(siens).collect()));
    }
    et([ou(cas)].into_iter().chain(reste.iter().map(|x| non(vers_cond(std::slice::from_ref(x))))).collect())
}
/// Critères que la source modifie elle-même : ensuite, ils ne disent plus ce que la cible voit.
fn modifie(a: &Action) -> Vec<Critere> {
    let entete = |n: &str| if n.eq_ignore_ascii_case("host") { Critere::Hote } else { Critere::Entete(n.to_lowercase()) };
    match a {
        Action::Entete(h) if !h.reponse => vec![entete(&h.nom)],
        Action::Autre { quoi, .. } if !quoi.starts_with("http-response") => {
            let mut m = quoi.split(' ').skip_while(|x| x.contains("-request") || matches!(*x, "connection" | "session" | "content"));
            match m.next().unwrap_or("") {
                "set-path" | "set-pathq" | "set-uri" | "set-query" | "replace-path" | "replace-pathq" | "replace-uri" => vec![Critere::Chemin, Critere::Url],
                "set-method" => vec![Critere::Methode],
                "set-src" => vec![Critere::Source],
                "set-dst-port" => vec![Critere::Port],
                // Retrait par motif : l'en-tête visé n'est pas connu.
                "del-header" | "set-headers" | "add-headers" => vec![Critere::Entete(String::new())],
                "replace-header" | "replace-value" => vec![entete(m.next().unwrap_or(""))],
                _ => vec![],
            }
        }
        _ => vec![],
    }
}
fn oublier(c: &Cond, change: &[Critere]) -> Cond {
    let r = |l: &[Cond]| l.iter().map(|c| oublier(c, change)).collect::<Vec<_>>();
    match c {
        Cond::Non(c) => non(oublier(c, change)),
        Cond::Et(l) => et(r(l)),
        Cond::Ou(l) => ou(r(l)),
        Cond::Test(t) if change.iter().any(|x| match (x, &t.critere) {
            (Critere::Entete(a), Critere::Entete(b)) => a.is_empty() || a.eq_ignore_ascii_case(b),
            (a, b) => a == b,
        }) => Cond::Inconnue("critère modifié avant par la source".into()),
        c => c.clone(),
    }
}

/// Une dispense, et sa forme quand la suivre à moitié couperait tout le service.
struct Dispense {
    bloc: u32,
    cond: Cond,
    /// Avec ce qui n'est pas compris : sert aux refus sans condition.
    entiere: Cond,
}
struct Suite<'a> {
    ecoute: &'a Ecoute,
    cible: &'a Capacites<'a>,
    service: &'a str,
    plan: Plan,
    dispenses: Vec<Dispense>,
    /// Routes déjà écrites, avec leur pool.
    routes: Vec<(String, Cond)>,
    change: Vec<Critere>,
    entetes: Vec<(Qui, Entete)>,
    /// Une étape sans condition a tout pris : la suite n'est jamais atteinte.
    fini: bool,
}
/// Condition qui mène au pool propriétaire d'une règle.
struct Base {
    /// Telle que la cible l'écrit.
    ecrite: Cond,
    /// Telle que la source la définit, y compris ce que la cible ne sait pas tester.
    source: Cond,
}
impl Suite<'_> {
    fn note(&mut self, q: &Qui, sev: &'static str, m: String) {
        if !self.plan.marques.iter().any(|(a, _, b)| a == q && *b == m) {
            self.plan.marques.push((q.clone(), sev, m));
        }
    }
    fn ecrite(&self, c: &Cond) -> Cond {
        simplifier(&oublier(c, &self.change), self.ecoute, self.cible.refuse)
    }
    fn source(&self, c: &Cond) -> Cond {
        simplifier(&oublier(c, &self.change), self.ecoute, &|_| None)
    }
    fn reserve(&mut self, qui: &Qui) {
        self.note(qui, "manual", "Règle réservée aux utilisateurs reconnus : sans effet tant que l'authentification n'est pas remise.".into());
    }
    /// Bloque ce qu'une authentification couvrait.
    fn bloquer(&mut self, qui: Qui, lieu: &str, mut l: Vec<Vec<Lit>>, raisons: Vec<String>) {
        if l.is_empty() {
            return;
        }
        if !self.cible.refus_partiel || l.iter().any(Vec::is_empty) {
            l = vec![vec![]];
        }
        let entier = l[0].is_empty();
        let large = match (entier && !self.cible.refus_partiel, raisons.is_empty()) {
            (true, _) => " Blocage peut-être plus large que dans la source : ce type de service ne permet pas d'en bloquer une partie.".into(),
            (_, false) => format!(" Blocage plus large que dans la source ({}).", raisons.join(", ")),
            _ => String::new(),
        };
        let suite = if entier { "Remettre l'authentification sur la cible, puis retirer ce blocage et rattacher le pool." } else { "Remettre l'authentification sur la cible, puis retirer ce blocage." };
        self.note(&qui, "manual", format!("{BLOQUE}. Service « {} », {} ({lieu}) : plus aucune demande n'y passe.{large} {suite}", self.service, decrire(&l)));
        if entier && !self.cible.refus_partiel {
            self.plan.etapes.clear();
        }
        self.fini |= entier;
        self.plan.etapes.extend(l.into_iter().map(|cond| Etape { cond, acte: Acte::Refus(None), entetes: vec![], qui: qui.clone(), auth: true }));
    }
    fn regle(&mut self, regles: &[Regle], i: usize, qui: Qui, base: &Base, entetes: &mut Vec<Entete>) {
        let r = &regles[i];
        // La page de statistiques n'existe pas sur la cible : seul son chemin d'origine compte.
        let change = if r.nom == "stats auth" { std::mem::take(&mut self.change) } else { vec![] };
        let (c, source) = (self.ecrite(&r.cond), self.source(&r.cond));
        self.change.extend(change);
        if source != Cond::Faux {
            self.change.extend(modifie(&r.action));
        }
        let terminal = matches!(r.action, Action::Refus(_) | Action::Rediriger(_) | Action::Auth);
        let mut hors: Vec<Cond> = self.dispenses.iter().filter(|d| d.bloc == r.bloc).map(|d| non(if source == Cond::Vrai { d.entiere.clone() } else { d.cond.clone() })).collect();
        // Une autre protection perdue (débit, liste…) ne devient pas une affaire de compte à cause d'une dispense placée avant.
        if r.action != Action::Auth && !contient_auth(&source) && incomprise(&source) {
            hors = hors.iter().map(anonyme).collect();
        }
        if self.cible.explicite && terminal {
            // Une route incompatible, ou qui mène au même pool et donc aux mêmes règles, ne change rien.
            let ici = et(vec![base.ecrite.clone(), c.clone()]);
            let gene = |x: &&(String, Cond)| !matches!(&qui, Qui::Pool(p, _) if *p == x.0) && !exclus(&ici, &x.1);
            let routes: Vec<&Cond> = self.routes.iter().filter(gene).map(|x| &x.1).collect();
            hors.push(aucune(&routes));
        }
        let plein = et([base.ecrite.clone(), c.clone()].into_iter().chain(hors.iter().cloned()).collect());
        if terminal {
            let large = et([base.source.clone(), source.clone()].into_iter().chain(hors).collect());
            let toutes = r.action == Action::Auth;
            let mut trop = false;
            if large != Cond::Faux && (toutes || contient_auth(&large)) {
                let essai = larges(&large, self.cible.refuse, toutes).or_else(|| {
                    // Trop de conditions croisées : en retirer élargit le blocage, jamais l'inverse.
                    trop = true;
                    let suite = [et(vec![base.source.clone(), source.clone()]), base.source.clone(), Cond::Vrai];
                    suite.iter().find_map(|c| larges(c, self.cible.refuse, true)).map(|(l, _)| (l, vec!["conditions trop nombreuses".into()]))
                });
                let (l, raisons) = essai.unwrap_or_default();
                match &r.action {
                    Action::Rediriger(d) => {
                        if !raisons.is_empty() && !l.is_empty() {
                            self.note(&qui, "manual", format!("Redirection des demandes sans compte plus large que dans la source ({}).", raisons.join(", ")));
                        }
                        self.fini |= l.iter().any(Vec::is_empty);
                        let acte = Acte::Rediriger(d.clone());
                        self.plan.etapes.extend(l.into_iter().map(|cond| Etape { cond, acte: acte.clone(), entetes: vec![], qui: qui.clone(), auth: false }));
                    }
                    _ => self.bloquer(qui.clone(), &format!("{}, ligne {}", r.nom, r.ligne), l, raisons),
                }
            }
            if toutes || trop || self.fini {
                return;
            }
        }
        if plein == Cond::Faux {
            return;
        }
        let t = trier(&plein);
        let (raison, partie) = (t.perdus.join(", "), if t.bons.is_empty() { "" } else { " en partie" });
        if t.reserve && !matches!(r.action, Action::Autoriser | Action::Autre { .. }) {
            self.reserve(&qui);
        }
        let acte = match &r.action {
            Action::Autoriser => {
                // Une dispense mal comprise est retirée : le service devient plus strict, jamais plus ouvert.
                let (mut gardes, mut perdus) = (vec![], vec![]);
                let b = bruts(&c);
                if b.is_none() {
                    perdus.push(TROP_LONGUE.to_string());
                    // Le lien avec un compte est gardé : la suite reste bloquée, jamais ouverte.
                    if contient_auth(&c) {
                        gardes.push(vec![(false, test_auth())]);
                    }
                }
                for (l, r) in b.unwrap_or_default() {
                    // Réservée aux utilisateurs reconnus, elle ne joue plus mais lie les refus suivants à l'authentification.
                    if r.is_empty() && !flou(&l) || est(&l, false, Critere::Auth) {
                        gardes.push(l);
                    } else if flou(&l) {
                        gardes.push(sans_auth(l).into_iter().chain([(false, test_auth())]).collect());
                    } else {
                        perdus.extend(r);
                    }
                }
                let suite = || regles[i + 1..].iter().filter(|x| x.bloc == r.bloc && x.action != Action::Autoriser);
                let coupante = |x: &&Regle| matches!(x.action, Action::Refus(_) | Action::Auth | Action::Rediriger(_)) && self.source(&x.cond) != Cond::Faux;
                // Suivi d'un refus de tout le reste, oublier la dispense couperait le service entier.
                let coupe = !perdus.is_empty() && suite().any(|x| matches!(x.action, Action::Refus(_)) && self.source(&x.cond) == Cond::Vrai);
                let cond = vers_cond(&gardes);
                let entiere = if coupe { ou(vec![cond.clone(), Cond::Inconnue(crate::outils::uniq(perdus.iter().cloned()).join(", "))]) } else { cond.clone() };
                if !perdus.is_empty() && suite().next().is_some() {
                    let ouvert = coupe && !contient_auth(&cond);
                    // Des demandes admises par la source sont coupées sur la cible : à régler, pas seulement à relire.
                    let bloque = suite().filter(coupante).any(|x| !ouvert || self.source(&x.cond) != Cond::Vrai);
                    let raison = crate::outils::uniq(perdus.iter().cloned()).join(", ");
                    let effet = match (ouvert, bloque) {
                        (true, true) => "le refus général qui suit n'est pas écrit, il couperait tout le service. Les autres refus s'appliquent aussi à ces demandes.",
                        (true, false) => "le refus général qui suit n'est pas écrit, il couperait tout le service.",
                        _ => "les règles suivantes s'appliquent aussi à ces demandes.",
                    };
                    self.note(&qui, if bloque { "manual" } else { "verify" }, format!("Dispense non reprise ({raison}) : {effet}"));
                }
                if perdus.is_empty() {
                    self.plan.ecrites.push(qui);
                }
                self.dispenses.push(Dispense { bloc: r.bloc, cond, entiere });
                return;
            }
            Action::Entete(h) => {
                if plein == base.ecrite || t.bons.iter().any(|x| x.0.is_empty()) {
                    entetes.push(h.clone());
                    self.entetes.push((qui, h.clone()));
                } else if !t.bons.is_empty() || !t.raisons().is_empty() {
                    // Un en-tête que la source retire ou remplace peut porter une identité : le client pourrait l'imposer.
                    let (sev, suite) = if h.op != Op::Ajouter && !h.reponse { ("manual", " En attendant, un client peut l'imposer lui-même.") } else { ("verify", "") };
                    self.note(&qui, sev, format!("En-tête {} modifié sous condition : à refaire à la main.{suite}", h.nom));
                }
                return;
            }
            Action::Autre { quoi, acces } => {
                if modifie(&r.action).contains(&Critere::Chemin) {
                    self.note(&qui, "manual", format!("« {quoi} » non repris : les serveurs reçoivent le chemin d'origine, et les règles suivantes sur le chemin ne peuvent pas être reprises."));
                    return;
                }
                let m = if *acces { format!("ACCÈS ÉLARGI : protection « {quoi} » sans équivalent. À refaire à la main avant d'ouvrir le service.") } else { format!("« {quoi} » non repris.") };
                self.note(&qui, if *acces { "manual" } else { "verify" }, m);
                return;
            }
            Action::Refus(c) => {
                if !t.perdus.is_empty() {
                    self.note(&qui, "manual", format!("ACCÈS ÉLARGI : refus non repris{partie} ({raison}). À refaire à la main."));
                }
                Acte::Refus(*c)
            }
            Action::Rediriger(d) => {
                if !t.perdus.is_empty() {
                    self.note(&qui, "manual", format!("Redirection non reprise{partie} ({raison})."));
                }
                Acte::Rediriger(d.clone())
            }
            Action::Pool(_) | Action::Auth => return,
        };
        // Les termes liés à un compte ont déjà été écrits plus haut.
        for cond in t.bons.into_iter().filter(|x| !x.1).map(|x| x.0) {
            self.fini |= cond.is_empty();
            self.plan.etapes.push(Etape { cond, acte: acte.clone(), entetes: vec![], qui: qui.clone(), auth: false });
        }
    }
    /// Une route vers un pool, précédée des règles propres à ce pool.
    fn route(&mut self, adc: &Adc, deja: &[usize], nom: &str, cond: &Cond, qui: Qui, communs: &[Entete]) {
        let ecrite = self.ecrite(cond);
        let t = trier(&ecrite);
        let bons = t.tous();
        if t.reserve {
            self.reserve(&qui);
        }
        if !t.raisons().is_empty() {
            let partie = if bons.is_empty() { "" } else { " en partie" };
            self.note(&qui, "manual", format!("Routage non repris{partie} ({}) : ces demandes suivent les règles suivantes, puis le pool par défaut.", t.raisons()));
        }
        let base = Base { ecrite: vers_cond(&bons), source: anonyme(&self.source(cond)) };
        let mut entetes = communs.to_vec();
        if let Some(p) = adc.pool(nom) {
            let (garde, avant) = (std::mem::take(&mut self.dispenses), self.change.len());
            for i in 0..p.regles.len() {
                // Déjà portée par le service ; une dispense vaut encore pour les règles propres au pool.
                if !p.propre && deja.contains(&p.regles[i].ligne) {
                    self.plan.ecrites.push(Qui::Pool(nom.into(), i));
                    if p.regles[i].action != Action::Autoriser {
                        continue;
                    }
                }
                // Même si la route est perdue, ce qu'une authentification du pool couvrait reste bloqué.
                if !self.fini && (!bons.is_empty() || matches!(p.regles[i].action, Action::Refus(_) | Action::Autoriser | Action::Auth)) {
                    self.regle(&p.regles, i, Qui::Pool(nom.into(), i), &base, &mut entetes);
                }
            }
            self.dispenses = garde;
            self.change.truncate(avant);
        }
        if self.fini || bons.is_empty() {
            return;
        }
        self.plan.etapes.extend(bons.into_iter().map(|cond| Etape { cond, acte: Acte::Pool(nom.into()), entetes: entetes.clone(), qui: qui.clone(), auth: false }));
        self.routes.push((nom.into(), base.ecrite));
    }
}
fn test_auth() -> Test {
    Test { critere: Critere::Auth, mode: Mode::Egal, valeurs: vec![], sans_casse: false }
}

pub fn plan(adc: &Adc, s: &Service, ecoute: &Ecoute, cible: &Capacites) -> Plan {
    let mut x = Suite { ecoute, cible, service: &s.nom, plan: Plan::default(), dispenses: vec![], routes: vec![], change: vec![], entetes: vec![], fini: false };
    let mut entetes = vec![];
    let toujours = Base { ecrite: Cond::Vrai, source: Cond::Vrai };
    // Certificat client exigé, mais autorité inconnue : personne ne peut être reconnu.
    if ecoute.tls.as_ref().is_some_and(|t| t.verif == VerifClient::Exigee && t.ca.as_ref().is_none_or(|c| c.contains(PLACE_A))) {
        x.bloquer(Qui::Defaut, &format!("bind verify required, {}", ecoute.lieu), vec![vec![]], vec![]);
    }
    // Une règle héritée à la fois par le service et par le pool n'est écrite qu'une fois.
    let deja: Vec<usize> = s.regles.iter().map(|r| r.ligne).collect();
    for (i, r) in s.regles.iter().enumerate() {
        if x.fini {
            break;
        }
        let Action::Pool(p) = &r.action else {
            x.regle(&s.regles, i, Qui::Service(i), &toujours, &mut entetes);
            continue;
        };
        let c = x.ecrite(&r.cond);
        if c == Cond::Faux {
            continue;
        }
        x.route(adc, &deja, p, &r.cond, Qui::Service(i), &entetes);
        x.fini |= c == Cond::Vrai;
    }
    if !x.fini {
        match &s.defaut {
            Some(p) => x.route(adc, &deja, p, &Cond::Vrai, Qui::Defaut, &entetes),
            None => {
                let c = if cible.explicite { aucune(&x.routes.iter().map(|r| &r.1).collect::<Vec<_>>()) } else { Cond::Vrai };
                let t = trier(&c);
                if !t.perdus.is_empty() {
                    x.note(&Qui::Defaut, "manual", "ACCÈS ÉLARGI : le refus des demandes sans route n'a pas pu être écrit.".into());
                }
                x.plan.etapes.extend(t.tous().into_iter().map(|cond| Etape { cond, acte: Acte::Refus(Some(503)), entetes: vec![], qui: Qui::Defaut, auth: false }));
            }
        }
    }
    let ecrit = |h: &Entete| x.plan.etapes.iter().any(|e| e.entetes.contains(h));
    let vus: Vec<Qui> = x.entetes.iter().filter(|e| ecrit(&e.1)).map(|e| e.0.clone()).collect();
    x.plan.ecrites.extend(vus);
    x.plan.entetes = x.entetes;
    x.plan
}

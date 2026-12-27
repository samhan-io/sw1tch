//! Routage dynamique Stormshield : lecture stricte et écriture de `bird.conf`.
//!
//! BIRD a un vrai langage de filtres. Seul un petit sous-ensemble est compris ; tout le reste éteint
//! le voisin. Le fichier lu contient des mots de passe en clair : aucun message ne cite une valeur.

use crate::modele::*;
use crate::outils::*;
use crate::routage::*;
use crate::routage_fgt::rendre_compte;

/* ---------- séparation du reste de la conf ---------- */

fn mots(l: &str) -> Vec<&str> {
    l.split_whitespace().collect()
}
fn protocole(l: &str) -> bool {
    let m = mots(l);
    m.len() > 1 && (m[0] == "protocol" || m[0] == "template") && ["bgp", "ospf", "device", "direct", "kernel", "static", "bfd", "rip", "pipe", "babel", "radv", "l3vpn", "aggregator", "mrt", "perf", "rpki"].contains(&m[1].trim_end_matches('{'))
}
pub fn est_bird(texte: &str) -> bool {
    texte.lines().any(protocole)
}
/// Sépare le contenu d'un `bird.conf` collé avec les autres fichiers.
pub fn separer(texte: &str) -> (String, String) {
    if !est_bird(texte) {
        return (texte.into(), String::new());
    }
    let debut = |l: &str| {
        let m = mots(l);
        let k = m.first().map_or("", |x| x.trim_end_matches(['{', ';']));
        protocole(l) || (["filter", "function", "define", "attribute"].contains(&k) && m.len() > 1 && !l.contains(','))
            || (["router", "log", "include", "sns_log", "timeformat", "debug", "table", "ipv4", "ipv6", "eval", "graceful", "listen", "watchdog", "mrtdump"].contains(&k) && (l.contains(';') || l.contains('{')) && !l.contains(','))
    };
    let ailleurs = |l: &str| {
        let bas = l.to_lowercase();
        l.starts_with("CONFIG ") || bas.contains("type_slot") || (l.starts_with('[') && l.ends_with(']') && crate::lit_sns::section_iface(&l[1..l.len() - 1]))
            || ["host,", "network,", "range,", "group,", "service,", "servicegroup,", "fqdn,"].iter().any(|p| bas.starts_with(p))
    };
    let (mut reste, mut bird, mut dans) = (String::new(), String::new(), false);
    for l in texte.lines() {
        let t = l.trim();
        dans = if dans { !ailleurs(t) } else { debut(t) };
        let o = if dans { &mut bird } else { &mut reste };
        o.push_str(l);
        o.push('\n');
    }
    (reste, bird)
}

/* ---------- découpage ---------- */

#[derive(Clone, Debug, PartialEq)]
enum Jeton {
    Mot(String),
    Texte(String),
    Num(i64),
    Ip(i64),
    /// Réseau et bornes de longueur ; faux si le motif est hors du sous-ensemble compris.
    Net(Motif, bool),
    Signe(&'static str),
    Bloc(Vec<Jeton>),
}
use Jeton::*;

/// Imbrication maximale : un fichier réel reste loin en dessous, et la lecture est récursive.
const PROFONDEUR: usize = 100;

fn decouper(s: &str) -> Result<Vec<Jeton>, String> {
    let c: Vec<char> = s.chars().collect();
    let (mut i, mut ligne) = (0, 1);
    let mut pile: Vec<Vec<Jeton>> = vec![vec![]];
    let mut parentheses = 0;
    while i < c.len() {
        let x = c[i];
        let ici = ligne;
        let faute = |m: &str| Err(format!("{m}, ligne {ici} du fichier BIRD"));
        if x == '\n' {
            ligne += 1;
            i += 1;
        } else if x.is_whitespace() {
            i += 1;
        } else if x == '#' {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if x == '/' && c.get(i + 1) == Some(&'*') {
            i += 2;
            while i < c.len() && !(c[i] == '*' && c.get(i + 1) == Some(&'/')) {
                ligne += usize::from(c[i] == '\n');
                i += 1;
            }
            if i >= c.len() {
                return Err("commentaire non fermé dans le fichier BIRD".into());
            }
            i += 2;
        } else if x == '"' {
            let d = i + 1;
            i = d;
            while i < c.len() && c[i] != '"' && c[i] != '\n' {
                i += 1;
            }
            // Une chaîne mal fermée pourrait faire prendre un secret pour un mot-clé.
            if c.get(i) != Some(&'"') {
                return faute("chaîne non fermée");
            }
            pile.last_mut().unwrap().push(Texte(c[d..i].iter().collect()));
            i += 1;
        } else if x == '\'' {
            let d = i + 1;
            i = d;
            while i < c.len() && (est_mot(c[i]) || matches!(c[i], '-' | '.' | ':')) {
                i += 1;
            }
            if c.get(i) != Some(&'\'') {
                return faute("nom non fermé");
            }
            pile.last_mut().unwrap().push(Mot(c[d..i].iter().collect()));
            i += 1;
        } else if x.is_ascii_digit() {
            let d = i;
            while i < c.len() && (c[i].is_ascii_alphanumeric() || c[i] == '.' || (c[i] == ':' && c.get(i + 1).is_some_and(|y| y.is_ascii_hexdigit() || *y == ':'))) {
                i += 1;
            }
            let t: String = c[d..i].iter().collect();
            let j = if let Some(ip) = ip2n(&t) {
                let mut e = i + 1;
                while c.get(i) == Some(&'/') && c.get(e).is_some_and(char::is_ascii_digit) {
                    e += 1;
                }
                if c.get(i) == Some(&'/') && e > i + 1 {
                    let l = num(&c[i + 1..e].iter().collect::<String>()).unwrap_or(99);
                    if l > 32 || net_start(ip, l) != ip {
                        return faute("préfixe invalide");
                    }
                    i = e;
                    let mut m = Motif::exact(ip, l);
                    let mut sur = true;
                    match c.get(i) {
                        Some('+') => {
                            m.hi = 32;
                            i += 1;
                        }
                        Some('-') => {
                            sur = false;
                            i += 1;
                        }
                        Some('{') => {
                            let Some(f) = c[i..].iter().position(|x| *x == '}') else { return faute("bornes de préfixe illisibles") };
                            let b: String = c[i + 1..i + f].iter().collect();
                            let Some((a, z)) = b.split_once(',').and_then(|(a, z)| Some((num(a)?, num(z)?))) else { return faute("bornes de préfixe illisibles") };
                            sur = a >= l && z >= a && z <= 32;
                            (m.lo, m.hi) = (a, z);
                            i += f + 1;
                        }
                        _ => {}
                    }
                    Net(m, sur)
                } else {
                    Ip(ip)
                }
            } else if let Some(n) = num(&t) {
                Num(n)
            } else {
                // Adresse IPv6, durée avec unité… : laissé à qui l'attend.
                Mot(t)
            };
            pile.last_mut().unwrap().push(j);
        } else if est_mot(x) {
            let d = i;
            while i < c.len() && est_mot(c[i]) {
                i += 1;
            }
            pile.last_mut().unwrap().push(Mot(c[d..i].iter().collect()));
        } else if x == '{' {
            if pile.len() > PROFONDEUR {
                return faute("trop d'accolades imbriquées");
            }
            pile.push(vec![]);
            i += 1;
        } else if x == '}' {
            let b = pile.pop().unwrap();
            let Some(p) = pile.last_mut() else { return faute("accolade en trop") };
            p.push(Bloc(b));
            i += 1;
        } else {
            let deux: String = c[i..(i + 2).min(c.len())].iter().collect();
            let Some(g) = ["||", "&&", "!=", "!~", "<=", ">=", "++", "::", "..", ";", ",", "=", "~", "!", "(", ")", "[", "]", "+", "-", "*", ".", "<", ">", "?", "%", ":", "/", "@", "|", "&"].into_iter().find(|g| deux.starts_with(g)) else {
                return faute("caractère inattendu");
            };
            match g {
                "(" => parentheses += 1,
                ")" => parentheses -= 1,
                ";" => parentheses = 0,
                _ => {}
            }
            if parentheses > PROFONDEUR as i64 {
                return faute("trop de parenthèses imbriquées");
            }
            pile.last_mut().unwrap().push(Signe(g));
            i += g.len();
        }
    }
    if pile.len() > 1 {
        return Err("accolades non fermées dans le fichier BIRD".into());
    }
    Ok(pile.pop().unwrap())
}

/// Instructions d'un bloc de configuration : jusqu'à `;`, ou jusqu'à un bloc.
fn instructions(l: &[Jeton]) -> Vec<Vec<Jeton>> {
    let (mut o, mut cur) = (vec![], vec![]);
    for j in l {
        if *j == Signe(";") {
            if !cur.is_empty() {
                o.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(j.clone());
            if matches!(j, Bloc(_)) {
                o.push(std::mem::take(&mut cur));
            }
        }
    }
    if !cur.is_empty() {
        o.push(cur);
    }
    o
}
/// Mots-clés du début, sans aucune valeur.
fn cle(l: &[Jeton]) -> String {
    let m: Vec<&str> = l.iter().map_while(|j| if let Mot(m) = j { Some(m.as_str()) } else { None }).take(3).collect();
    if m.is_empty() { "instruction illisible".into() } else { tronque(&m.join(" "), 40) }
}
/// Forme d'une instruction : les mots tels quels, les valeurs par leur nature.
fn forme(l: &[Jeton]) -> Vec<&str> {
    l.iter().map(|j| match j {
        Mot(m) => m.as_str(),
        Texte(_) => "TXT",
        Num(_) => "NUM",
        Ip(_) => "IP",
        Net(..) => "NET",
        Signe(s) => s,
        Bloc(_) => "BLOC",
    }).collect()
}
fn nombre(l: &[Jeton]) -> i64 {
    l.iter().find_map(|j| if let Num(n) = j { Some(*n) } else { None }).unwrap_or(-1)
}
fn adresse(l: &[Jeton]) -> i64 {
    l.iter().find_map(|j| if let Ip(n) = j { Some(*n) } else { None }).unwrap_or(-1)
}
fn vrai(f: &[&str]) -> Option<bool> {
    match f {
        [] | ["yes" | "on" | "true"] => Some(true),
        ["no" | "off" | "false"] => Some(false),
        _ => None,
    }
}

/* ---------- filtres ---------- */

struct Lecteur<'a> {
    l: &'a [Jeton],
    i: usize,
    prof: usize,
}
impl Lecteur<'_> {
    fn vu(&self) -> Option<&Jeton> {
        self.l.get(self.i)
    }
    fn mot(&mut self, m: &str) -> bool {
        let ok = matches!(self.vu(), Some(Mot(x)) if x == m);
        self.i += usize::from(ok);
        ok
    }
    fn signe(&mut self, m: &str) -> bool {
        let ok = matches!(self.vu(), Some(Signe(x)) if *x == m);
        self.i += usize::from(ok);
        ok
    }
    fn prendre(&mut self) -> Option<&Jeton> {
        self.i += 1;
        self.l.get(self.i - 1)
    }
    fn exige(&mut self, m: &str) -> Result<(), String> {
        if self.signe(m) { Ok(()) } else { Err(self.faute()) }
    }
    /// Nomme ce qui n'est pas compris, sans jamais citer une chaîne.
    fn faute(&self) -> String {
        match self.vu() {
            Some(Mot(m)) => format!("« {} » non compris", tronque(m, 40)),
            Some(Signe(s)) => format!("« {s} » non compris"),
            _ => "expression non comprise".into(),
        }
    }
    fn condition(&mut self) -> Result<Vec<Atome>, String> {
        let mut o = self.atome()?;
        while self.signe("||") {
            o.extend(self.atome()?);
        }
        Ok(o)
    }
    fn atome(&mut self) -> Result<Vec<Atome>, String> {
        if self.signe("(") {
            let o = self.condition()?;
            self.exige(")")?;
            return Ok(o);
        }
        if self.mot("true") {
            return Ok(vec![Atome::Tout]);
        }
        let reseau = match self.vu() {
            Some(Mot(m)) if m == "net" => true,
            Some(Mot(m)) if m == "source" => false,
            _ => return Err(self.faute()),
        };
        self.i += 1;
        let mut l = vec![];
        if self.signe("=") {
            l.push(self.prendre().cloned());
        } else {
            self.exige("~")?;
            self.exige("[")?;
            loop {
                l.push(self.prendre().cloned());
                if !self.signe(",") {
                    break;
                }
            }
            self.exige("]")?;
        }
        if reseau {
            let m: Option<Vec<Motif>> = l.into_iter().map(|j| if let Some(Net(m, true)) = j { Some(m) } else { None }).collect();
            return m.map(|m| vec![Atome::Net(m)]).ok_or("motif de réseau non compris".into());
        }
        let mut s = vec![];
        for j in l {
            s.push(match j {
                Some(Mot(m)) => match m.as_str() {
                    "RTS_BGP" => Src::Bgp,
                    "RTS_DEVICE" => Src::Raccordee,
                    "RTS_INHERIT" => Src::Noyau,
                    "RTS_STATIC" => Src::Bird,
                    "RTS_OSPF" => Src::Ospf(0),
                    "RTS_OSPF_IA" => Src::Ospf(1),
                    "RTS_OSPF_EXT1" => Src::Ospf(2),
                    "RTS_OSPF_EXT2" => Src::Ospf(3),
                    _ => return Err(format!("origine « {} » non comprise", tronque(&m, 40))),
                },
                _ => return Err("origine de route non comprise".into()),
            });
        }
        Ok(vec![Atome::Src(s)])
    }
    /// `if`, bloc, décision ou affectation. Ajoute des clauses ; vrai si tout est décidé.
    fn instruction(&mut self, faire: &mut Vec<Action>, o: &mut Vec<Clause>) -> Result<bool, String> {
        if self.signe(";") {
            return Ok(false);
        }
        self.prof += 1;
        if self.prof > PROFONDEUR {
            return Err("trop de conditions imbriquées".into());
        }
        if self.mot("if") {
            let si = self.condition()?;
            if !self.mot("then") {
                return Err(self.faute());
            }
            let (mut f, mut dedans) = (faire.clone(), vec![]);
            let prof = self.prof;
            let fini = self.instruction(&mut f, &mut dedans)?;
            self.prof = prof;
            if !fini || dedans.len() != 1 {
                return Err("« if » sans décision simple".into());
            }
            let tout = si.contains(&Atome::Tout);
            o.push(Clause { si, ..dedans.pop().unwrap() });
            if self.mot("else") {
                return Ok(self.instruction(faire, o)? || tout);
            }
            return Ok(tout);
        }
        if let Some(Bloc(b)) = self.vu() {
            let b = b.clone();
            self.i += 1;
            return suite(&b, faire, o, self.prof);
        }
        for (m, oui) in [("accept", true), ("reject", false)] {
            if self.mot(m) {
                self.exige(";")?;
                o.push(Clause { si: vec![Atome::Tout], oui, faire: if oui { std::mem::take(faire) } else { vec![] } });
                return Ok(true);
            }
        }
        let depart = self.i;
        while self.vu().is_some_and(|j| *j != Signe(";")) {
            self.i += 1;
        }
        let l = &self.l[depart..self.i];
        self.exige(";")?;
        let a = match forme(l).as_slice() {
            ["bgp_local_pref", "=", "NUM"] => Action::Preference(nombre(l)),
            ["bgp_med", "=", "NUM"] => Action::Med(nombre(l)),
            ["ospf_metric1", "=", "NUM"] => Action::Metrique(nombre(l), true),
            ["ospf_metric2", "=", "NUM"] => Action::Metrique(nombre(l), false),
            ["ospf_tag", "=", "NUM"] => Action::Tag(nombre(l)),
            ["bgp_origin", "=", "ORIGIN_IGP"] => Action::Origine("igp"),
            ["bgp_origin", "=", "ORIGIN_EGP"] => Action::Origine("egp"),
            ["bgp_origin", "=", "ORIGIN_INCOMPLETE"] => Action::Origine("incomplete"),
            ["bgp_path", ".", "prepend", "(", "NUM", ")"] => {
                let n = nombre(l);
                // Chaque appel ajoute en tête : le dernier écrit se lit en premier.
                if let Some(Action::Prepend(p)) = faire.iter_mut().find(|a| matches!(a, Action::Prepend(_))) {
                    p.insert(0, n);
                    return Ok(false);
                }
                Action::Prepend(vec![n])
            }
            ["bgp_community", ".", "empty"] => {
                faire.retain(|a| !matches!(a, Action::Communautes { .. }));
                Action::Communautes { vider: true, l: vec![] }
            }
            ["bgp_community", ".", "add", "(", "(", "NUM", ",", "NUM", ")", ")"] => {
                let n: Vec<i64> = l.iter().filter_map(|j| if let Num(n) = j { Some(*n) } else { None }).collect();
                if let Some(Action::Communautes { l, .. }) = faire.iter_mut().find(|a| matches!(a, Action::Communautes { .. })) {
                    l.push((n[0], n[1]));
                    return Ok(false);
                }
                Action::Communautes { vider: false, l: vec![(n[0], n[1])] }
            }
            _ => return Err(format!("« {} » non compris", cle(l))),
        };
        // Une seconde affectation remplace la première.
        faire.retain(|x| std::mem::discriminant(x) != std::mem::discriminant(&a));
        faire.push(a);
        Ok(false)
    }
}
fn suite(l: &[Jeton], faire: &mut Vec<Action>, o: &mut Vec<Clause>, prof: usize) -> Result<bool, String> {
    let mut r = Lecteur { l, i: 0, prof };
    while r.vu().is_some() {
        r.prof = prof;
        if r.instruction(faire, o)? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Default)]
struct Fichier2 {
    v2: bool,
    id: Option<i64>,
    filtres: Carte<Result<(Vec<Clause>, bool), String>>,
    /// Raisons valables pour tout le fichier.
    refus: Vec<String>,
}
impl Fichier2 {
    /// Clauses, et faux s'il manque une décision finale.
    fn filtre(&self, l: &[Jeton]) -> Result<(Vec<Clause>, bool), String> {
        let bloc = |b: &[Jeton]| {
            let mut o = vec![];
            let fini = suite(b, &mut vec![], &mut o, 0)?;
            if o.iter().any(|c| c.faire.contains(&Action::Communautes { vider: true, l: vec![] })) {
                return Err("communautés effacées sans être remplacées".to_string());
            }
            Ok((o, fini))
        };
        match l {
            [Mot(m)] if m == "all" => Ok((vec![Clause::tout(true)], true)),
            [Mot(m)] if m == "none" => Ok((vec![Clause::tout(false)], true)),
            [Mot(m), reste @ ..] if m == "where" => {
                let mut r = Lecteur { l: reste, i: 0, prof: 0 };
                let si = r.condition()?;
                if r.vu().is_some() { Err(r.faute()) } else { Ok((vec![Clause { si, oui: true, faire: vec![] }], true)) }
            }
            [Mot(m), Bloc(b)] if m == "filter" => bloc(b),
            [Mot(m), Mot(n)] if m == "filter" => self.filtres.get(n).cloned().unwrap_or_else(|| Err(format!("filtre « {} » absent du fichier", tronque(n, 40)))),
            _ => Err("filtre non compris".into()),
        }
    }
}

/// Interfaces visées par un motif BIRD. Un nom système inconnu est rendu à part.
fn interfaces(ir: &Ir, l: &[Jeton], inconnues: &mut Vec<String>) -> Vec<String> {
    let (mut o, mut decidees): (Vec<String>, Vec<String>) = (vec![], vec![]);
    for m in l.split(|j| *j == Signe(",")) {
        match m {
            [Net(p, _)] => o.extend(ir.ifaces.values().filter(|i| i.ip.is_some_and(|(a, _)| p.contient(a, 32) || net_start(a, p.len) == p.net)).map(|i| i.name.clone())),
            [Texte(s)] => {
                let (non, s) = s.strip_prefix('-').map_or((false, s.as_str()), |x| (true, x));
                let va = |n: &str| match s.strip_suffix('*') {
                    Some(p) => sans_prefixe(n, p).is_some(),
                    None => n.eq_ignore_ascii_case(s),
                };
                // Un nom vu seulement dans ce fichier n'a pas encore d'adresse : il reste à renseigner.
                let v: Vec<String> = ir.ifaces.values().filter(|i| (va(&i.name) || va(&i.alias)) && (i.adressee() || i.genre != TypeIf::Inconnu)).map(|i| i.name.clone()).filter(|n| !decidees.contains(n)).collect();
                if v.is_empty() && !non {
                    inconnues.push(s.to_string());
                }
                decidees.extend(v.iter().cloned());
                if !non {
                    o.extend(v);
                }
            }
            _ => inconnues.push("?".into()),
        }
    }
    uniq(o)
}

const TEXTES_SANS_EFFET: &[&str] = &["debug", "sns_log", "check link", "error wait time", "error forget time", "connect delay time", "startup hold time", "import keep filtered", "import table", "scan time", "vpn"];
fn sans_effet_bird(l: &[Jeton]) -> bool {
    let k = forme(l).join(" ");
    TEXTES_SANS_EFFET.iter().any(|t| k == *t || k.starts_with(&format!("{t} ")))
}

/// Suite de « local » ou « neighbor » : adresse, port, AS, `internal` ou `external`, dans n'importe quel ordre.
#[derive(Default)]
struct Extremite {
    ip: Option<i64>,
    port: Option<i64>,
    asn: Option<i64>,
    interne: bool,
}
fn extremite(l: &[Jeton]) -> Option<Extremite> {
    let mut e = Extremite::default();
    let mut r = l;
    while !r.is_empty() {
        r = match r {
            [Ip(a), s @ ..] if e.ip.is_none() => {
                e.ip = Some(*a);
                s
            }
            [Mot(k), Num(n), s @ ..] if k == "port" && e.port.is_none() => {
                e.port = Some(*n);
                s
            }
            [Mot(k), Num(n), s @ ..] if k == "as" && e.asn.is_none() => {
                e.asn = Some(*n);
                s
            }
            [Mot(k), s @ ..] if k == "internal" => {
                e.interne = true;
                s
            }
            [Mot(k), s @ ..] if k == "external" => s,
            _ => return None,
        };
    }
    Some(e)
}

fn lire_bgp(f: &Fichier2, nom: &str, corps: &[Jeton], v6: &mut usize, points: &mut Vec<Point>) -> Option<(Voisin, i64, Option<i64>)> {
    let mut v = Voisin { nom: nom.into(), hold: 240, keep: -1, pref: 100, communautes: "both".into(), ..Default::default() };
    let (mut local, mut grappe, mut direct) = (0, None, false);
    let (mut entree, mut sortie): (Option<Vec<Jeton>>, Option<Vec<Jeton>>) = (None, None);
    let (mut canal, mut canal6, mut voisin6) = (false, false, false);
    let mut interne = false;
    let mut suite: Vec<(Vec<Jeton>, bool)> = instructions(corps).into_iter().map(|i| (i, false)).collect();
    let mut k = 0;
    while k < suite.len() {
        let (l, dans) = suite[k].clone();
        k += 1;
        let fo = forme(&l);
        let mut non = false;
        match fo.as_slice() {
            ["ipv4", "BLOC"] if !dans => {
                canal = true;
                if let Some(Bloc(b)) = l.last() {
                    suite.extend(instructions(b).into_iter().map(|i| (i, true)));
                }
            }
            ["ipv4"] if !dans => canal = true,
            ["ipv6", ..] if !dans => canal6 = true,
            ["neighbor", m, ..] if m.len() > 2 && m.contains(':') => voisin6 = true,
            [k @ ("local" | "neighbor"), ..] => match extremite(&l[1..]) {
                Some(e) => {
                    if e.port.is_some_and(|p| p != 179) {
                        v.refus.push(format!("port BGP autre que 179 sur la ligne « {k} »"));
                    }
                    if *k == "local" {
                        local = e.asn.unwrap_or(local);
                        v.source = e.ip.map(Adresse::Ip).or(v.source.take());
                    } else {
                        (v.ip, v.asn, interne) = (e.ip.unwrap_or(0), e.asn.unwrap_or(0), e.interne);
                    }
                }
                None => non = true,
            },
            ["source", "address", "IP"] => v.source = Some(Adresse::Ip(adresse(&l))),
            ["multihop"] => v.multihop = Some(None),
            ["multihop", "NUM"] => v.multihop = Some(Some(nombre(&l))),
            ["direct"] => direct = true,
            ["hold", "time", "NUM"] => v.hold = nombre(&l),
            ["keepalive", "time", "NUM"] => v.keep = nombre(&l),
            ["connect", "retry", "time", "NUM"] => v.relance = Some(nombre(&l)),
            ["rr", "client"] => v.rr = true,
            ["rr", "cluster", "id", "IP"] => grappe = Some(adresse(&l)),
            ["allow", "local", "as", "NUM"] => v.as_local_admis = Some(nombre(&l)),
            ["enforce", "first", "as", ..] | ["graceful", "restart", "aware" | "off" | "no"] | ["graceful", "restart", "time", "NUM"] => {}
            ["graceful", "restart"] | ["graceful", "restart", "on" | "yes"] => {
                v.gr = true;
                v.note("verify", "Redémarrage sans coupure (graceful restart) : l'activer aussi au niveau général de BGP sur FortiGate, puis comparer les durées.");
            }
            ["bfd", ..] => {
                v.bfd = vrai(&fo[1..]) != Some(false);
                if v.bfd {
                    v.note("verify", "BFD : reprendre les temps d'émission et de réception dans l'interface FortiGate, ils ne sont pas repris.");
                }
            }
            ["disabled", x @ ..] if vrai(x).is_some() => v.off = vrai(x) == Some(true),
            ["passive", x @ ..] if vrai(x).is_some() => v.passif = vrai(x) == Some(true),
            ["description", "TXT"] => {
                if let Some(Texte(t)) = l.last() {
                    v.desc = t.clone();
                }
            }
            ["password", ..] => v.auth = true,
            ["authentication", "none"] => {}
            ["authentication", ..] => v.auth = true,
            ["router", "id", "IP"] => non = f.id.is_some_and(|i| i != adresse(&l)),
            ["default", "bgp_local_pref", "NUM"] => non = nombre(&l) != 100,
            ["default", "bgp_med", "NUM"] => non = nombre(&l) != 0,
            // Avant le canal, ces réglages sont la forme de BIRD v1.
            ["import", "limit", "NUM", r @ ..] | ["receive", "limit", "NUM", r @ ..] => match r {
                [] | ["action", "disable" | "restart"] => v.max = Some((nombre(&l), false)),
                ["action", "warn"] => v.max = Some((nombre(&l), true)),
                _ => non = true,
            },
            ["import", ..] if !sans_effet_bird(&l) => entree = Some(l[1..].to_vec()),
            ["export", "limit", ..] => non = true,
            ["export", ..] => sortie = Some(l[1..].to_vec()),
            ["preference", "NUM"] => v.pref = nombre(&l),
            ["next", "hop", "self", x @ ..] if vrai(x).is_some() => (v.nhs, v.nhs_rr) = (vrai(x) == Some(true), vrai(x) == Some(true)),
            ["next", "hop", "self", "ibgp"] => v.nhs_rr = true,
            ["next", "hop", "self", "ebgp"] => {
                v.nhs = true;
                v.note("verify", "« next hop self ebgp » : prochain saut réécrit pour les seules routes externes. Comparer les prochains sauts reçus.");
            }
            _ => non = !sans_effet_bird(&l),
        }
        if non {
            v.refus.push(format!("réglage « {} » non repris", cle(&l)));
        }
    }
    if voisin6 || (canal6 && !canal && f.v2) {
        *v6 += 1;
        return None;
    }
    *v6 += usize::from(canal6);
    if v.asn < 1 && interne {
        v.asn = local;
    }
    if v.asn < 1 || v.ip < 1 || local < 1 {
        let quoi = if v.ip < 1 { "ligne « neighbor » absente ou non comprise" } else if local < 1 { "AS local absent, ou ligne « local » non comprise" } else { "AS du voisin non précisé sur la ligne « neighbor »" };
        points.push(point("manual", format!("Voisin BGP {}", tronque(&clean(nom), 40)), format!("Non écrit : {quoi}. Le déclarer à la main.")));
        return None;
    }
    if direct && v.multihop.is_some() {
        v.refus.push("« direct » et « multihop » ensemble".into());
    }
    if v.keep < 0 {
        v.keep = v.hold / 3;
    }
    if v.multihop == Some(None) && v.asn != local {
        v.note("verify", "« multihop » sans nombre : le nombre de sauts maximal n'est pas écrit, FortiGate prend sa valeur par défaut.");
    }
    if v.rr {
        v.note("verify", "Réflecteur de routes : comparer les routes et les prochains sauts reçus par ce voisin.");
    }
    if v.max.is_some() {
        v.note("verify", "Limite du nombre de préfixes : vérifier si elle compte avant ou après le filtre d'entrée.");
    }
    let ibgp = v.asn == local;
    for (sens, l, x) in [("entrée", &entree, true), ("sortie", &sortie, false)] {
        let r = match l {
            Some(l) => f.filtre(l),
            // Sans filtre écrit : v1 et iBGP acceptent tout et n'annoncent rien ; en eBGP v2, c'est une erreur.
            None if !f.v2 || (ibgp && canal) => Ok((vec![Clause::tout(x)], true)),
            None => Err("absent".into()),
        };
        match r {
            Ok((c, fini)) => {
                if !fini {
                    v.note("verify", format!("Le filtre de {sens} ne finit pas par « accept » ou « reject » : ce qui reste est refusé."));
                }
                if x { v.entree = Filtre::Clauses(c) } else { v.sortie = Filtre::Clauses(c) }
            }
            Err(m) => v.refus.push(format!("filtre de {sens} : {m}")),
        }
    }
    if let Filtre::Clauses(c) = &v.entree {
        if c.iter().any(|c| c.faire.iter().any(|a| matches!(a, Action::Metrique(..) | Action::Tag(_)))) {
            v.refus.push("filtre d'entrée : attribut OSPF".into());
        }
    }
    Some((v, local, grappe))
}

fn lire_ospf(ir: &Ir, f: &Fichier2, corps: &[Jeton], points: &mut Vec<Point>) -> (Ospf, i64) {
    let mut o = Ospf { id: f.id, ..Default::default() };
    let mut pref = 150;
    let (mut entree, mut sortie) = (None, None);
    let mut suite: Vec<Vec<Jeton>> = instructions(corps);
    let mut k = 0;
    while k < suite.len() {
        let l = suite[k].clone();
        k += 1;
        let fo = forme(&l);
        let mut non = false;
        match fo.as_slice() {
            ["ipv4", "BLOC"] => {
                if let Some(Bloc(b)) = l.last() {
                    suite.extend(instructions(b));
                }
            }
            ["ipv4"] => {}
            ["ipv6", ..] => o.refus.push("OSPF en IPv6".into()),
            ["import", ..] if !sans_effet_bird(&l) => entree = Some(l[1..].to_vec()),
            ["export", ..] => sortie = Some(l[1..].to_vec()),
            ["preference", "NUM"] => pref = nombre(&l),
            ["router", "id", "IP"] => o.id = Some(adresse(&l)),
            ["rfc1583compat", x @ ..] if vrai(x).is_some() => o.rfc1583 = vrai(x) == Some(true),
            ["disabled", x @ ..] if vrai(x).is_some() => o.off = vrai(x) == Some(true),
            ["graceful", "restart", "aware" | "off" | "no"] | ["graceful", "restart", "time", "NUM"] => {}
            ["ecmp", ..] => points.push(point("verify", "OSPF", "Chemins de même coût (ecmp) : FortiGate les installe selon ses propres réglages.")),
            ["area", "IP" | "NUM", "BLOC"] => {
                let id = if let Ip(a) = l[1] { a } else { nombre(&l) };
                if let Some(Bloc(b)) = l.last() {
                    let mut a = Aire { id, cout: 1000, resume: false, ..Default::default() };
                    aire(ir, &mut o, &mut a, b, points);
                    a.resume |= a.genre == GenreAire::Normale;
                    o.aires.push(a);
                }
            }
            _ => non = !sans_effet_bird(&l),
        }
        if non {
            o.refus.push(format!("réglage « {} » non repris", cle(&l)));
        }
    }
    match entree.map(|l| f.filtre(&l)) {
        None => {}
        Some(Ok((c, _))) if c == [Clause::tout(true)] => {}
        _ => o.refus.push("filtre d'entrée autre que « all »".into()),
    }
    match sortie.map(|l| f.filtre(&l)) {
        None => {}
        Some(Ok((c, _))) => o.export = c,
        Some(Err(m)) => o.refus.push(format!("filtre de sortie : {m}")),
    }
    (o, pref)
}
fn aire(ir: &Ir, o: &mut Ospf, a: &mut Aire, corps: &[Jeton], points: &mut Vec<Point>) {
    for l in instructions(corps) {
        let fo = forme(&l);
        let mut non = false;
        match fo.as_slice() {
            ["stub", x @ ..] if vrai(x).is_some() => {
                if vrai(x) == Some(true) {
                    a.genre = GenreAire::Stub;
                }
            }
            ["nssa", x @ ..] if vrai(x).is_some() => {
                if vrai(x) == Some(true) {
                    a.genre = GenreAire::Nssa;
                }
            }
            ["summary", x @ ..] if vrai(x).is_some() => a.resume = vrai(x) == Some(true),
            ["translator", x @ ..] if vrai(x).is_some() => a.traducteur = vrai(x) == Some(true),
            ["default", "cost", "NUM"] => a.cout = nombre(&l),
            ["default", "cost2", "NUM"] => a.defaut_nssa = Some((nombre(&l), false)),
            ["default", "nssa", x @ ..] if vrai(x).is_some() => {
                if vrai(x) == Some(true) {
                    a.defaut_nssa.get_or_insert((1000, false));
                }
            }
            ["networks", "BLOC"] => {
                if let Some(Bloc(b)) = l.last() {
                    for r in instructions(b) {
                        match r.as_slice() {
                            [Net(m, true)] if m.est_exact() => a.plages.push((m.net, m.len, true)),
                            [Net(m, true), Mot(h)] if m.est_exact() && h == "hidden" => a.plages.push((m.net, m.len, false)),
                            _ => non = true,
                        }
                    }
                }
            }
            ["interface", ..] => {
                let (motifs, bloc) = match l.last() {
                    Some(Bloc(b)) => (&l[1..l.len() - 1], b.clone()),
                    _ => (&l[1..], vec![]),
                };
                let mut inconnues = vec![];
                let noms = interfaces(ir, motifs, &mut inconnues);
                for n in inconnues {
                    points.push(point("manual", "OSPF", format!("Interface « {} » non reconnue, laissée hors d'OSPF : donner son nom cible et son adresse dans le tableau des interfaces.", tronque(&clean(&n), 40))));
                }
                let mut m = IfOspf { aire: a.id, cout: Some(10), prio: 1, hello: 10, dead: 0, retrans: 5, delai: 1, genre: "broadcast".into(), poll: 20, ..Default::default() };
                let mut multiple = 4;
                for r in instructions(&bloc) {
                    let fr = forme(&r);
                    match fr.as_slice() {
                        ["cost", "NUM"] => m.cout = Some(nombre(&r)),
                        ["priority", "NUM"] => m.prio = nombre(&r),
                        ["hello", "NUM"] => m.hello = nombre(&r),
                        ["dead", "count", "NUM"] => multiple = nombre(&r),
                        ["dead", "NUM"] => m.dead = nombre(&r),
                        ["retransmit", "NUM"] => m.retrans = nombre(&r),
                        ["transmit", "delay", "NUM"] => m.delai = nombre(&r),
                        ["poll", "NUM"] => m.poll = nombre(&r),
                        ["stub", x @ ..] if vrai(x).is_some() => m.passif = vrai(x) == Some(true),
                        ["bfd", x @ ..] if vrai(x).is_some() => m.bfd = vrai(x) == Some(true),
                        ["type", "broadcast" | "bcast"] => {}
                        ["type", "pointopoint" | "ptp"] => m.genre = "point-to-point".into(),
                        ["type", "nonbroadcast" | "nbma"] => m.genre = "non-broadcast".into(),
                        ["type", "pointomultipoint" | "ptmp"] => {
                            m.genre = "point-to-multipoint".into();
                            points.push(point("verify", format!("OSPF, zone {}", n2ip(a.id)), "Type « point à multipoint » : comparer les voisins montés avant et après."));
                        }
                        ["neighbors", "BLOC"] => {
                            if let Some(Bloc(b)) = r.last() {
                                for v in instructions(b) {
                                    match v.as_slice() {
                                        [Ip(x)] => m.voisins.push((*x, false)),
                                        [Ip(x), Mot(e)] if e == "eligible" => m.voisins.push((*x, true)),
                                        _ => o.refus.push("voisin déclaré non compris".into()),
                                    }
                                }
                            }
                        }
                        ["authentication", "none"] => {}
                        ["authentication", ..] | ["password", ..] => m.auth = true,
                        _ if sans_effet_bird(&r) => {}
                        _ => o.refus.push(format!("réglage d'interface « {} » non repris", cle(&r))),
                    }
                }
                if m.dead == 0 {
                    m.dead = m.hello * multiple;
                }
                for n in noms {
                    let Some((ip, len)) = ir.ifaces.get(&n).and_then(|i| i.ip) else {
                        points.push(point("manual", "OSPF", format!("Interface « {} » sans adresse connue, laissée hors d'OSPF.", tronque(&clean(&n), 40))));
                        continue;
                    };
                    // La première déclaration qui correspond gagne.
                    if let Some(x) = o.ifs.iter().find(|x| x.ifc == n) {
                        if x.aire != a.id {
                            o.refus.push(format!("interface « {} » dans deux zones ({} et {})", tronque(&clean(&n), 40), n2ip(x.aire), n2ip(a.id)));
                        }
                    } else {
                        o.ifs.push(IfOspf { ifc: n, net: (net_start(ip, len), len), ..m.clone() });
                    }
                }
            }
            _ => non = true,
        }
        if non {
            o.refus.push(format!("zone {} : réglage « {} » non repris", n2ip(a.id), cle(&l)));
        }
    }
}

/// Le filtre du protocole `kernel` décide de ce qui entre dans le pare-feu. FortiGate n'en a pas :
/// il ne doit donc écarter que des réseaux que FortiGate garde déjà par une route statique.
/// Rend ces réseaux : FortiGate les installerait si sa route statique tombait.
fn noyau(ir: &Ir, c: &[Clause], s: Src) -> Result<Vec<Motif>, String> {
    let mut ecartes = vec![];
    for x in c {
        match (x.oui, x.pour(s)) {
            (true, None) => return Ok(ecartes),
            (true, Some(m)) if !m.is_empty() => return Err("le filtre du protocole « kernel » ne laisse entrer que certains réseaux dans le pare-feu".into()),
            (false, None) => break,
            (false, Some(m)) => {
                if let Some(m) = m.iter().find(|m| !(m.est_exact() && ir.routes.iter().any(|r| r.on && (r.net, r.len) == (m.net, m.len)))) {
                    return Err(format!("le filtre du protocole « kernel » écarte {}/{}, qui n'est pas une route statique lue", n2ip(m.net), m.len));
                }
                ecartes.extend(m);
            }
            _ => {}
        }
    }
    Err("le protocole « kernel » ne transmet pas ces routes au pare-feu".into())
}

pub fn lire(ir: &mut Ir, texte: &str) {
    if texte.trim().is_empty() {
        return;
    }
    let jetons = match decouper(texte) {
        Ok(j) => j,
        Err(m) => {
            ir.point("manual", "Routage dynamique", format!("Fichier BIRD illisible, rien n'est repris : {m}."));
            return;
        }
    };
    let tout = instructions(&jetons);
    let sous = |l: &[Jeton]| if let Some(Bloc(b)) = l.last() { instructions(b) } else { vec![] };
    let mut f = Fichier2 { v2: tout.iter().filter(|l| forme(l)[0] == "protocol").flat_map(|l| sous(l)).any(|i| ["ipv4", "ipv6"].contains(&forme(&i)[0])), ..Default::default() };
    let mut points = vec![];
    let mut d = Dynamique::default();
    // Les filtres d'abord : un protocole peut les citer.
    for l in &tout {
        match l.as_slice() {
            [Mot(k), Mot(n), Bloc(b)] if k == "filter" => {
                let r = f.filtre(&[Mot("filter".into()), Bloc(b.clone())]);
                f.filtres.set(n, r);
            }
            [Mot(a), Mot(b), Ip(ip)] if a == "router" && b == "id" => f.id = Some(*ip),
            [Mot(k), ..] if k == "include" || k == "eval" => f.refus.push(format!("instruction « {k} » : une partie de la conf est ailleurs")),
            _ => {}
        }
    }
    let (mut vers_pf, mut autres, mut v6) = (None, vec![], 0);
    let (mut protos_bgp, mut protos_ospf) = (vec![], vec![]);
    for l in tout.iter().filter(|l| matches!(&l[0], Mot(m) if m == "protocol")) {
        let fo = forme(l);
        let nom = if let Some(Mot(n)) = l.get(2) { n.clone() } else { String::new() };
        let Some(Bloc(corps)) = l.last() else { continue };
        match fo.as_slice() {
            ["protocol", "device" | "bfd", ..] => {}
            ["protocol", "direct", "BLOC"] | ["protocol", "direct", _, "BLOC"] => {
                let ins = instructions(corps);
                if ins.iter().any(|i| vrai(&forme(i)[1..]) == Some(true) && forme(i)[0] == "disabled") || (f.v2 && !ins.iter().any(|i| forme(i)[0] == "ipv4")) {
                    continue;
                }
                let motifs: Vec<&Vec<Jeton>> = ins.iter().filter(|i| forme(i)[0] == "interface").collect();
                let mut inconnues = vec![];
                if motifs.is_empty() {
                    d.raccordees = ir.ifaces.values().map(|i| i.name.clone()).collect();
                }
                for m in motifs {
                    d.raccordees.extend(interfaces(ir, &m[1..], &mut inconnues));
                }
                for n in inconnues {
                    points.push(point("manual", "Routage dynamique", format!("Interface « {} » de « protocol direct » non reconnue : son réseau n'est pas annoncé. Donner son nom cible et son adresse dans le tableau des interfaces.", tronque(&clean(&n), 40))));
                }
            }
            ["protocol", "kernel", "BLOC"] | ["protocol", "kernel", _, "BLOC"] => {
                let ins: Vec<Vec<Jeton>> = instructions(corps).into_iter().flat_map(|i| if forme(&i)[0] == "ipv4" { sous(&i) } else { vec![i] }).collect();
                let mut r = Err("absent".to_string());
                for i in &ins {
                    match forme(i).as_slice() {
                        ["learn", x @ ..] => d.apprend = vrai(x) != Some(false),
                        ["export", ..] => r = f.filtre(&i[1..]),
                        ["import", "none"] => d.apprend = false,
                        ["import", ..] | ["persist", ..] | ["preference", "NUM"] | ["ipv6", ..] => {}
                        ["merge", "paths", ..] => points.push(point("manual", "Routage dynamique", "Chemins multiples (merge paths) non repris : une seule route sera utilisée par réseau.")),
                        _ if sans_effet_bird(i) => {}
                        _ => f.refus.push(format!("protocole « kernel » : réglage « {} » non repris", cle(i))),
                    }
                }
                // Le canal IPv6 du noyau est un second protocole : garder celui de l'IPv4.
                if !(f.v2 && instructions(corps).iter().any(|i| forme(i)[0] == "ipv6")) {
                    vers_pf = Some(r);
                }
            }
            ["protocol", "bgp", _, "BLOC"] | ["protocol", "bgp", "BLOC"] => protos_bgp.push((nom, corps.clone())),
            ["protocol", "ospf", "BLOC"] | ["protocol", "ospf", _, "BLOC"] | ["protocol", "ospf", "v2", _, "BLOC"] => protos_ospf.push(corps.clone()),
            ["protocol", "ospf", "v3", ..] => ir.skipped.push(("OSPFv3 (IPv6)".into(), 1)),
            ["protocol", "bgp" | "ospf", ..] => points.push(point("manual", "Routage dynamique", format!("Protocole « {} » bâti sur un modèle (template) : non repris.", tronque(&fo[1..3.min(fo.len())].join(" "), 40)))),
            _ => autres.push(tronque(fo.get(1).unwrap_or(&"?"), 40)),
        }
    }
    let entree_pf = |ir: &Ir, refus: &mut Vec<String>, l: &[Src]| match &vers_pf {
        None => {
            refus.push("protocole « kernel » absent : les routes apprises n'entraient pas dans le pare-feu".into());
            vec![]
        }
        Some(Err(m)) => {
            refus.push(format!("filtre du protocole « kernel » : {m}"));
            vec![]
        }
        Some(Ok((c, _))) => {
            let mut o: Vec<Motif> = vec![];
            for s in l {
                match noyau(ir, c, *s) {
                    Ok(m) => m.into_iter().for_each(|m| if !o.contains(&m) { o.push(m) }),
                    Err(m) => {
                        refus.push(m);
                        break;
                    }
                }
            }
            o
        }
    };
    let cites = |l: &[Motif]| premiers(&l.iter().map(|m| format!("{}/{}", n2ip(m.net), m.len)).collect::<Vec<_>>(), 12);
    if !protos_bgp.is_empty() {
        let mut b = Bgp { id: f.id, pref_locale: 100, ..Default::default() };
        let mut prefs: [Vec<i64>; 2] = Default::default();
        for (nom, corps) in &protos_bgp {
            let Some((mut v, local, g)) = lire_bgp(&f, nom, corps, &mut v6, &mut points) else { continue };
            if b.asn == 0 && local > 0 {
                b.asn = local;
            } else if local != b.asn {
                v.refus.push("AS local différent des autres voisins : FortiGate n'en a qu'un".into());
            }
            if g.is_some() {
                if b.grappe.is_some() && b.grappe != g {
                    v.refus.push("« rr cluster id » différent selon les voisins".into());
                }
                b.grappe = b.grappe.or(g);
            }
            if let Some(x) = b.voisins.iter_mut().find(|x| x.ip == v.ip) {
                x.refus.push("déclaré deux fois".into());
                continue;
            }
            prefs[usize::from(v.asn == local)].push(v.pref);
            b.voisins.push(v);
        }
        if b.id.is_none() {
            b.refus.push("« router id » absent".into());
        }
        if prefs.iter().any(|l| l.iter().any(|p| *p != l[0])) {
            b.refus.push("préférences différentes selon les voisins".into());
        }
        let dist = |l: &[i64]| 255 - l.first().copied().unwrap_or(100);
        b.dist = (dist(&prefs[0]), dist(&prefs[1]));
        if [b.dist.0, b.dist.1].iter().any(|x| !(11..=254).contains(x)) {
            // À 10 et moins, une route apprise passerait devant les statiques.
            b.refus.push("préférence qui ferait passer les routes apprises avant les statiques".into());
            b.dist = (155, 155);
        }
        b.refus.extend(f.refus.clone());
        let ecartes = entree_pf(ir, &mut b.refus, &[Src::Bgp]);
        let mut dits: Vec<Motif> = vec![];
        for v in &mut b.voisins {
            if let Filtre::Clauses(c) = &mut v.entree {
                let l: Vec<Motif> = ecartes.iter().filter(|m| accepte(c, m.net, m.len, Src::Bgp)).cloned().collect();
                if !l.is_empty() {
                    dits.extend(l.iter().filter(|m| !dits.contains(m)).cloned().collect::<Vec<_>>());
                    c.insert(0, Clause { si: vec![Atome::Net(l)], oui: false, faire: vec![] });
                }
            }
        }
        if !dits.is_empty() {
            points.push(point("verify", "BGP", format!("Le filtre « kernel » empêchait ces réseaux appris d'entrer dans le pare-feu : {}. FortiGate n'a pas ce filtre, ils sont donc refusés dès l'entrée de chaque voisin, et ne sont plus réannoncés aux autres.", cites(&dits))));
        }
        if !b.voisins.is_empty() {
            d.bgp = Some(b);
        }
    }
    if let Some(corps) = protos_ospf.first() {
        let (mut o, pref) = lire_ospf(ir, &f, corps, &mut points);
        if protos_ospf.len() > 1 {
            o.refus.push("plusieurs instances OSPF".into());
        }
        o.dist = 255 - pref;
        if !(11..=254).contains(&o.dist) {
            o.refus.push("préférence qui ferait passer les routes apprises avant les statiques".into());
        }
        o.refus.extend(f.refus.clone());
        let ecartes = entree_pf(ir, &mut o.refus, &[Src::Ospf(0), Src::Ospf(1), Src::Ospf(2), Src::Ospf(3)]);
        if !ecartes.is_empty() {
            points.push(point("manual", "OSPF", format!("Le filtre « kernel » empêchait ces réseaux appris d'entrer dans le pare-feu : {}. Ce refus n'est pas repris : FortiGate utilisera la route OSPF si sa route statique tombe. Ajouter un filtre d'entrée OSPF si ce n'est pas voulu.", cites(&ecartes))));
        }
        d.ospf = Some(o);
    }
    if !autres.is_empty() {
        points.push(point("manual", "Routage dynamique", format!("Protocoles BIRD non repris : {}.", premiers(&uniq(autres), 8))));
    }
    if v6 > 0 {
        ir.skipped.push(("Voisins BGP en IPv6".into(), v6));
    }
    d.raccordees = uniq(d.raccordees);
    ir.dynamique = d;
    ir.issues.extend(points);
}
/// Noms d'interfaces cités par le fichier : l'utilisateur doit pouvoir les faire correspondre.
pub fn interfaces_citees(texte: &str) -> Vec<String> {
    fn rec(l: &[Jeton], o: &mut Vec<String>) {
        for i in instructions(l) {
            if forme(&i)[0] == "interface" {
                o.extend(i.iter().filter_map(|j| if let Texte(t) = j { Some(t.clone()) } else { None }).filter(|t| !t.is_empty() && t.chars().all(|c| est_mot(c) || c == '.')));
            }
            if let Some(Bloc(b)) = i.last() {
                rec(b, o);
            }
        }
    }
    let mut o = vec![];
    if let Ok(j) = decouper(texte) {
        rec(&j, &mut o);
    }
    uniq(o)
}

/* ---------- écriture ---------- */

#[derive(Default)]
struct Sortie2(Vec<String>);
impl Sortie2 {
    fn l(&mut self, n: usize, s: impl AsRef<str>) {
        self.0.push(format!("{}{}", "    ".repeat(n), s.as_ref()));
    }
}
fn net(a: i64, l: i64) -> String {
    format!("{}/{l}", n2ip(a))
}
fn motif(m: &Motif) -> String {
    let p = net(m.net, m.len);
    match (m.lo, m.hi) {
        _ if m.est_exact() => p,
        (0, 32) if m.len == 0 => format!("{p}+"),
        (a, b) => format!("{p}{{{a},{b}}}"),
    }
}
fn ensemble(l: &[(i64, i64)]) -> String {
    format!("[ {} ]", l.iter().map(|x| net(x.0, x.1)).collect::<Vec<_>>().join(", "))
}
/// Symboles BIRD : lettres, chiffres et « _ », sans doublon.
struct Noms(Carte<String>);
impl Noms {
    fn get(&mut self, genre: &str, n: &str) -> String {
        let k = format!("{genre}:{n}");
        if let Some(x) = self.0.get(&k) {
            return x.clone();
        }
        let base = format!("{genre}_{}", tronque(&n.chars().map(|c| if est_mot(c) { c } else { '_' }).collect::<String>(), 45));
        let (mut x, mut i) = (base.clone(), 2);
        while self.0.values().any(|v| v.eq_ignore_ascii_case(&x)) {
            x = format!("{base}_{i}");
            i += 1;
        }
        self.0.set(&k, x.clone());
        x
    }
}
struct Ecrivain<'a> {
    d: &'a Dynamique,
    noms: Noms,
    fonctions: Vec<String>,
    faites: Ens,
}
impl Ecrivain<'_> {
    /// Appel de la fonction qui traduit une liste, écrite à la première demande.
    fn critere(&mut self, c: &Critere) -> String {
        let d = self.d;
        let (genre, nom, regles): (&str, &str, Vec<(bool, String)>) = match c {
            Critere::Med(n) => return format!("(defined(bgp_med) && bgp_med = {n})"),
            Critere::Origine(o) => return format!("bgp_origin = ORIGIN_{}", o.to_uppercase()),
            Critere::Prefixes(n) | Critere::Acces(n) => {
                let (g, l) = if matches!(c, Critere::Prefixes(_)) { ("pl", d.prefixes.get(n)) } else { ("al", d.acces.get(n)) };
                (g, n, l.map_or(vec![], |l| l.regles.iter().map(|r| (r.0, format!("net ~ [ {} ]", motif(&r.1)))).collect()))
            }
            Critere::Chemin(n) => ("ap", n, d.chemins.get(n).map_or(vec![], |l| l.regles.iter().map(|r| (r.0, match r.1 {
                Chemin::Vide => "bgp_path.len = 0".into(),
                Chemin::Seul(n) => format!("bgp_path ~ [= {n} =]"),
                Chemin::Contient(n) => format!("bgp_path ~ [= * {n} * =]"),
                Chemin::Debut(n) => format!("bgp_path ~ [= {n} * =]"),
                Chemin::Fin(n) => format!("bgp_path ~ [= * {n} =]"),
                Chemin::Tout => "true".into(),
            })).collect())),
            Critere::Communaute(n) => ("cl", n, d.communautes.get(n).map_or(vec![], |l| l.regles.iter().map(|r| (r.0, r.1.iter().map(|(a, b)| format!("({a},{b}) ~ bgp_community")).collect::<Vec<_>>().join(" && "))).collect())),
        };
        let f = self.noms.get(genre, nom);
        if self.faites.add(&f) {
            self.fonctions.push(format!("function {f}() {{"));
            self.fonctions.extend(regles.into_iter().map(|(oui, e)| format!("    if {e} then return {oui};")));
            self.fonctions.extend(["    return false;".into(), "}".into()]);
        }
        format!("{f}()")
    }
    /// Route-map réduite à une réponse, pour une redistribution.
    fn map(&mut self, m: &str) -> String {
        let regles = self.d.maps.get(m).map_or(vec![], |x| x.regles.clone());
        let mut l = vec![];
        for r in &regles {
            let c: Vec<String> = r.si.iter().map(|c| self.critere(c)).collect();
            l.push(if c.is_empty() { format!("    return {};", r.oui) } else { format!("    if {} then return {};", c.join(" && "), r.oui) });
            if c.is_empty() {
                break;
            }
        }
        if regles.last().is_none_or(|r| !r.si.is_empty()) {
            l.push("    return false;".into());
        }
        let f = self.noms.get("rm", m);
        if self.faites.add(&f) {
            self.fonctions.push(format!("function {f}() {{"));
            self.fonctions.extend(l);
            self.fonctions.push("}".into());
        }
        format!("{f}()")
    }
    /// `garde` : seules routes à annoncer. `avant` : attributs des routes locales, posés avant tout test.
    fn filtre(&mut self, nom: &str, garde: Option<String>, avant: &[String], f: &Filtre, fin: &[&str]) -> Vec<String> {
        let Filtre::Listes(listes, map) = f else { return vec![] };
        let mut o = vec![format!("filter {nom} {{")];
        o.extend(garde.map(|g| format!("    if ! ({g}) then reject;")));
        o.extend(avant.iter().map(|x| format!("    {x}")));
        for c in listes {
            o.push(format!("    if ! {} then reject;", self.critere(c)));
        }
        let mut ouvert = true;
        for r in map.iter().filter_map(|m| self.d.maps.get(m)).flat_map(|m| m.regles.clone()) {
            let c: Vec<String> = r.si.iter().map(|c| self.critere(c)).collect();
            let mut corps: Vec<String> = if r.oui { r.faire.iter().flat_map(affecter).chain(fin.iter().map(|s| s.to_string())).collect() } else { vec![] };
            corps.push(if r.oui { "accept;".into() } else { "reject;".into() });
            if c.is_empty() {
                o.extend(corps.iter().map(|x| format!("    {x}")));
                ouvert = false;
                break;
            }
            if corps.len() == 1 {
                o.push(format!("    if {} then {}", c.join(" && "), corps[0]));
            } else {
                o.push(format!("    if {} then {{", c.join(" && ")));
                o.extend(corps.iter().map(|x| format!("        {x}")));
                o.push("    }".into());
            }
        }
        if map.is_none() {
            o.extend(fin.iter().map(|x| format!("    {x}")));
        }
        if ouvert {
            o.push(if map.is_none() { "    accept;".into() } else { "    reject;".into() });
        }
        o.push("}".into());
        o
    }
}
fn affecter(a: &Action) -> Vec<String> {
    match a {
        Action::Preference(n) => vec![format!("bgp_local_pref = {n};")],
        Action::Med(n) => vec![format!("bgp_med = {n};")],
        // Chaque appel ajoute en tête : commencer par la fin.
        Action::Prepend(l) => l.iter().rev().map(|n| format!("bgp_path.prepend({n});")).collect(),
        Action::Communautes { vider, l } => vider.then(|| "bgp_community.empty;".to_string()).into_iter().chain(l.iter().map(|(a, b)| format!("bgp_community.add(({a},{b}));"))).collect(),
        Action::Origine(o) => vec![format!("bgp_origin = ORIGIN_{};", o.to_uppercase())],
        Action::Metrique(n, un) => vec![format!("ospf_metric{} = {n};", if *un { 1 } else { 2 })],
        Action::Tag(n) => vec![format!("ospf_tag = {n};")],
    }
}

/// Attributs des routes locales : condition, origine, métrique.
fn origines(l: &[(String, &'static str, i64)], med: bool) -> Vec<String> {
    let mut o = vec!["if source != RTS_BGP then {".to_string()];
    for (k, (c, origine, m)) in l.iter().enumerate() {
        o.push(format!("    {}if {c} then {{", if k > 0 { "else " } else { "" }));
        o.push(format!("        bgp_origin = ORIGIN_{origine};"));
        if med || *m > 0 {
            o.push(format!("        bgp_med = {m};"));
        }
        o.push("    }".into());
    }
    o.push("}".into());
    o
}

const SRC_OSPF: &str = "source ~ [ RTS_OSPF, RTS_OSPF_IA, RTS_OSPF_EXT1, RTS_OSPF_EXT2 ]";

/// Réseaux raccordés de la conf, hors interfaces de tunnel.
fn raccordes(ir: &Ir) -> Vec<(i64, i64)> {
    let mut o = vec![];
    for (a, l) in ir.ifaces.values().filter(|i| !i.off && i.vrf == 0 && i.genre != TypeIf::Tunnel).flat_map(|i| i.ip.iter().chain(&i.secondaires)) {
        let x = (net_start(*a, *l), *l);
        if !o.contains(&x) {
            o.push(x);
        }
    }
    o
}
/// Statiques réellement écrites côté Stormshield, hors route par défaut.
fn statiques(ir: &Ir) -> Vec<(i64, i64)> {
    let mut o = vec![];
    for r in ir.routes.iter().filter(|r| r.on && r.len > 0 && !r.blackhole && secours(ir, r).is_none() && ir.tunnel(&r.ifc).is_none() && vrf(ir, &r.ifc) == 0) {
        if !o.contains(&(r.net, r.len)) {
            o.push((r.net, r.len));
        }
    }
    o
}

fn vrf(ir: &Ir, n: &str) -> i64 {
    ir.ifaces.get(n).map_or(0, |i| i.vrf)
}
/// Statiques de la conf lue que BIRD ne pourra pas annoncer, avec la raison.
fn non_annoncables(ir: &Ir, stat: &[(i64, i64)]) -> Vec<(i64, i64, String)> {
    let mut o: Vec<(i64, i64, String)> = vec![];
    for r in ir.routes.iter().filter(|r| r.on && r.len > 0 && !stat.contains(&(r.net, r.len))) {
        let raison = if r.blackhole { "route « blackhole »".to_string() } else if ir.tunnel(&r.ifc).is_some() { "joint par un tunnel IPsec, donc absent des routes Stormshield".into() } else if vrf(ir, &r.ifc) != 0 { format!("dans la VRF {}", vrf(ir, &r.ifc)) } else { "route de secours non reprise".into() };
        if !o.iter().any(|x| (x.0, x.1) == (r.net, r.len)) {
            o.push((r.net, r.len, raison));
        }
    }
    o
}

/// Interfaces OSPF : FortiGate les choisit par leur adresse, BIRD par leur réseau.
fn ifs_ospf(ir: &Ir, o: &Ospf, refus: &mut Vec<String>, points: &mut Vec<Point>) -> Vec<IfOspf> {
    let d = &ir.dynamique;
    let mut out: Vec<IfOspf> = vec![];
    let mut vus = Ens::new();
    for (n, a, l) in &d.tunnels {
        if o.nets.iter().any(|x| net_start(*a, x.1) == x.0) && vus.add(n) {
            points.push(point("manual", format!("OSPF, tunnel {}", clean(n)), format!("Interface de tunnel ({}) laissée hors d'OSPF : la conversion n'écrit pas d'interface IPsec virtuelle, et Stormshield ne documente pas OSPF dessus.", net(*a, *l))));
        }
    }
    for i in ir.ifaces.values().filter(|i| i.genre != TypeIf::Tunnel && !i.off) {
        if i.secondaires.iter().any(|s| o.nets.iter().any(|x| net_start(s.0, x.1) == x.0)) {
            points.push(point("manual", format!("OSPF, interface {}", clean(&i.name)), "Adresse secondaire laissée hors d'OSPF."));
        }
        let Some((ip, len)) = i.ip else { continue };
        let mut zones: Vec<i64> = o.nets.iter().filter(|x| net_start(ip, x.1) == x.0).map(|x| x.2).collect();
        zones.dedup();
        let Some(&aire) = zones.first() else { continue };
        if i.vrf != 0 {
            points.push(point("manual", format!("OSPF, interface {}", clean(&i.name)), format!("Laissée hors d'OSPF : elle est dans la VRF {}, une table de routage isolée sans équivalent.", i.vrf)));
            continue;
        }
        if zones.len() > 1 {
            refus.push(format!("l'interface « {} » est visée par plusieurs zones", clean(&i.name)));
        }
        let regl: Vec<&IfOspf> = o.ifs.iter().filter(|x| x.ifc == i.name || (x.ifc.is_empty() && x.net.0 == ip)).collect();
        if regl.len() > 1 {
            refus.push(format!("l'interface « {} » a deux réglages OSPF", clean(&i.name)));
        }
        let mut x = regl.first().map_or_else(|| IfOspf { prio: 1, retrans: 5, delai: 1, genre: "broadcast".into(), ..Default::default() }, |x| (*x).clone());
        if x.off {
            points.push(point("verify", format!("OSPF, interface {}", clean(&i.name)), "OSPF éteint sur cette interface dans la conf lue : elle n'est pas reprise."));
            continue;
        }
        (x.ifc, x.net, x.aire) = (i.name.clone(), (net_start(ip, len), len), aire);
        x.passif = o.passives.contains(&i.name) || i.genre == TypeIf::Boucle;
        let (h, m) = if x.genre == "non-broadcast" { (30, 120) } else { (10, 40) };
        if (x.hello == 0 || x.dead == 0) && !x.passif {
            points.push(point("verify", format!("OSPF, interface {}", clean(&i.name)), "Temporisations absentes de la conf, écrites avec les valeurs habituelles : elles doivent être égales chez les voisins."));
        }
        if x.hello == 0 {
            x.hello = h;
        }
        if x.dead == 0 {
            x.dead = if x.hello == h { m } else { x.hello * 4 };
        }
        if x.cout.is_none() {
            let porteur = if i.genre == TypeIf::Vlan { &i.parent } else { &i.name };
            match d.debits.get(porteur) {
                _ if i.genre == TypeIf::Boucle => x.cout = Some(1),
                Some(v) => {
                    x.cout = Some((o.reference / v).max(1));
                    points.push(point("verify", format!("OSPF, interface {}", clean(&i.name)), format!("Coût {} calculé pour {v} Mbit/s : vérifier avec « get router info ospf interface ».", x.cout.unwrap_or(1))));
                }
                None => refus.push(format!("coût de « {} » automatique et débit inconnu : le relever avec « get router info ospf interface », puis l'écrire", clean(&i.name))),
            }
        }
        if !["broadcast", "point-to-point", "non-broadcast", "point-to-multipoint"].contains(&x.genre.as_str()) {
            refus.push(format!("type de réseau « {} »", tronque(&clean(&x.genre), 40)));
        }
        x.voisins = o.voisins.iter().filter(|v| net_start(v.0, len) == x.net.0).map(|v| (v.0, v.2)).collect();
        x.poll = o.voisins.iter().find(|v| net_start(v.0, len) == x.net.0).map_or(10, |v| v.1);
        out.push(x);
    }
    out
}

/// Réécriture du prochain saut. Les routes réfléchies ne suivent « next-hop-self » qu'avec « next-hop-self-rr ».
fn saut(b: &Bgp, v: &Voisin) -> Option<&'static str> {
    let reflete = v.asn == b.asn && b.voisins.iter().any(|x| x.rr);
    match (v.nhs, v.nhs_rr) {
        (true, false) if reflete => Some("next hop self ebgp;"),
        (true, _) => Some("next hop self;"),
        (false, true) if reflete => Some("next hop self ibgp;"),
        _ => None,
    }
}
fn tunnel_de(ir: &Ir, v: &Voisin) -> Option<String> {
    match &v.source {
        Some(Adresse::Iface(n)) if ir.tunnel(n).is_some() => Some(n.clone()),
        _ => joint_par(ir, v.ip).filter(|n| ir.tunnel(n).is_some()),
    }
}
/// Voisins, avec toutes les raisons qui les éteignent.
pub fn juger_bgp(ir: &Ir, b: &Bgp, v1: bool) -> Vec<Voisin> {
    let mut communs = b.refus.clone();
    if b.id.is_none() {
        communs.push("« router-id » absent : les deux équipements ne le choisissent pas de la même façon".into());
    }
    let actifs = |ibgp: bool| b.voisins.iter().any(|v| !v.off && (v.asn == b.asn) == ibgp);
    for (la, x) in [(actifs(false), b.dist.0), (actifs(true), b.dist.1)] {
        // En deçà, la route apprise passerait devant les réseaux raccordés ; 255 veut dire « jamais installée ».
        if la && !(16..=254).contains(&x) {
            communs.push(format!("distance {x} sans équivalent"));
        }
    }
    if actifs(false) && actifs(true) && ir.dynamique.ospf.is_some() {
        communs.push("eBGP, iBGP et OSPF ensemble : BIRD ne peut pas garder l'ordre de préférence de FortiGate".into());
    }
    b.voisins.iter().map(|v| {
        let mut v = v.clone();
        v.refus.extend(communs.iter().cloned());
        let isolee = match &v.source {
            Some(Adresse::Iface(n)) if vrf(ir, n) != 0 => Some(n.clone()),
            _ => joint_par(ir, v.ip).filter(|n| vrf(ir, n) != 0),
        };
        if let Some(n) = isolee {
            v.refus.push(format!("interface « {} » dans la VRF {}, une table de routage isolée sans équivalent", clean(&n), vrf(ir, &n)));
        }
        if let Some(n) = tunnel_de(ir, &v) {
            v.refus.push(format!("voisin joint par le tunnel « {} » : créer d'abord des interfaces IPsec virtuelles, que la conversion n'écrit pas", clean(&n)));
        } else if matches!(&v.source, Some(Adresse::Iface(n)) if adresse_de(ir, n).is_none()) {
            v.refus.push("adresse source inconnue (update-source)".into());
        }
        if v1 && saut(b, &v).is_some_and(|s| s != "next hop self;") {
            v.refus.push("« next hop self ebgp » n'existe pas dans BIRD v1".into());
        }
        v
    }).collect()
}
fn ospf_juge(ir: &Ir, o: &Ospf, points: &mut Vec<Point>) -> (Vec<IfOspf>, Vec<String>, bool) {
    let mut refus = o.refus.clone();
    let ifs = ifs_ospf(ir, o, &mut refus, points);
    if ifs.is_empty() {
        refus.push("aucune interface dans les réseaux d'OSPF".into());
    }
    if o.id.is_none() {
        refus.push("« router-id » absent".into());
    }
    if !(16..=254).contains(&o.dist) {
        refus.push(format!("distance {} sans équivalent", o.dist));
    }
    let auth = o.auth || ifs.iter().any(|i| i.auth);
    (ifs, refus, auth)
}
pub fn ospf_eteint(ir: &Ir, o: &Ospf) -> bool {
    let (_, refus, auth) = ospf_juge(ir, o, &mut vec![]);
    auth || !refus.is_empty()
}

pub fn ecrire(ir: &Ir, v1: bool, slot: i64, points: &mut Vec<Point>) -> Vec<Fichier> {
    let d = &ir.dynamique;
    let mut e = Ecrivain { d, noms: Noms(Carte::new()), fonctions: vec![], faites: Ens::new() };
    let (racc, stat) = (raccordes(ir), statiques(ir));
    let defaut_statique = ir.routes.iter().any(|r| r.on && r.len == 0 && secours(ir, r).is_none());
    // Ce qu'une redistribution annonce : toujours une liste de réseaux connus, jamais « tout le noyau ».
    let redis = |e: &mut Ecrivain, r: &Redis, sauf: &[(i64, i64)]| -> Option<String> {
        let garde = |l: &[(i64, i64)]| l.iter().copied().filter(|x| !sauf.contains(x)).collect::<Vec<_>>();
        let base = match r.de.as_str() {
            "connected" => Some(garde(&racc)).filter(|l| !l.is_empty()).map(|l| format!("source = RTS_DEVICE && net ~ {}", ensemble(&l))),
            "static" => Some(garde(&stat)).filter(|l| !l.is_empty()).map(|l| format!("net ~ {}", ensemble(&l))),
            // Une route par défaut ne passe d'un protocole à l'autre que par une décision explicite.
            "ospf" => Some(format!("net != 0.0.0.0/0 && {SRC_OSPF}")),
            _ => Some("net != 0.0.0.0/0 && source = RTS_BGP".into()),
        }?;
        Some(match &r.map {
            Some(m) => format!("{base} && {}", e.map(m)),
            None => base,
        })
    };
    let defaut_redistribue = |l: &[Redis]| ir.routes.iter().any(|r| r.on && r.len == 0) && l.iter().any(|r| r.de == "static" && r.map.as_ref().is_none_or(|m| d.par_map(m, 0, 0) != Some(false)));

    let perdues = non_annoncables(ir, &stat);
    let dire_perdues = |points: &mut Vec<Point>, vers: &str, l: &[Redis]| {
        for r in l.iter().filter(|r| r.de == "static") {
            let p: Vec<String> = perdues.iter().filter(|x| r.map.as_ref().is_none_or(|m| d.par_map(m, x.0, x.1) != Some(false))).map(|x| format!("{} ({})", net(x.0, x.1), x.2)).collect();
            if !p.is_empty() {
                points.push(point("manual", format!("{vers}, redistribution"), format!("Routes statiques que FortiGate annonçait et que BIRD n'annonce pas : {}.", p.join(", "))));
            }
        }
    };
    let isolees: Vec<String> = ir.ifaces.values().filter(|i| i.vrf != 0).filter(|i| {
        let vue = |n: &Option<String>| n.as_deref() == Some(i.name.as_str());
        i.ip.is_some_and(|(a, l)| d.ospf.iter().flat_map(|o| &o.nets).any(|x| net_start(a, x.1) == x.0) || d.bgp.iter().flat_map(|b| &b.reseaux).any(|x| *x == (net_start(a, l), l)))
            || d.bgp.iter().flat_map(|b| &b.voisins).any(|v| v.source == Some(Adresse::Iface(i.name.clone())) || vue(&joint_par(ir, v.ip)))
    }).map(|i| format!("{} (VRF {})", clean(&i.name), i.vrf)).collect();
    if !isolees.is_empty() {
        points.push(point("manual", "Routage dynamique", format!("{RISQUE}interfaces dans une table de routage isolée (VRF), sans équivalent sur Stormshield : {}. Leur routage dynamique n'est pas repris. Vérifier que leurs réseaux restent séparés des autres avant d'importer.", isolees.join(", "))));
    }
    let (mut filtres, mut protos) = (vec![], Sortie2::default());
    let (mut objets, mut regles) = (vec![], vec![]);
    let nom_if = |n: &str| crate::ecrit_ifs::nom_sur(&ir.map_if(n));
    let mut regle = |src: String, sif: &str, dst: String, dif: &str, service: &str, com: String| {
        regles.push(format!("CONFIG FILTER RULE INSERT index={slot} position=1 type=filter state=on action=pass loglevel=log srctarget={src} srcif={sif} dsttarget={dst} dstif={dif} {service} comment=\"{com}\""));
    };
    let mut bfd = false;
    let mut defaut_appris = false;

    if let Some(b) = &d.bgp {
        let actifs: Vec<&Voisin> = b.voisins.iter().filter(|v| !v.off).collect();
        let (ext, int) = (actifs.iter().any(|v| v.asn != b.asn), actifs.iter().any(|v| v.asn == b.asn));
        if ext && int && d.ospf.is_none() {
            points.push(point("verify", "BGP", format!("eBGP et iBGP ensemble : même préférence {} pour tous les voisins, pour que BIRD compare d'abord les attributs BGP.", 255 - b.dist.0)));
        }
        let mut annonces: Vec<String> = vec!["source = RTS_BGP".into()];
        let mut locales: Vec<(String, &'static str, i64)> = vec![];
        let connu = |x: &(i64, i64)| racc.contains(x) || stat.contains(x);
        // Le réseau d'une VRF n'est pas annoncé avec ceux de la table commune.
        let isole = |x: &(i64, i64)| ir.ifaces.values().filter(|i| i.vrf != 0).flat_map(|i| i.ip.iter().chain(&i.secondaires)).any(|&(a, l)| (net_start(a, l), l) == *x);
        let (caches, reseaux): (Vec<_>, Vec<_>) = b.reseaux.iter().copied().partition(|x| !connu(x) && isole(x));
        for (a, l) in caches {
            points.push(point("manual", format!("BGP, réseau {}", net(a, l)), "Réseau non annoncé : il est dans une VRF, une table de routage isolée sans équivalent."));
        }
        if !reseaux.is_empty() {
            annonces.push(format!("net ~ {}", ensemble(&reseaux)));
            locales.push((format!("net ~ {}", ensemble(&reseaux)), "IGP", 0));
        }
        for x in reseaux.iter().filter(|x| !connu(x)) {
            if let Some((a, l, m)) = perdues.iter().find(|p| (p.0, p.1) == *x) {
                points.push(point("manual", format!("BGP, réseau {}", net(*a, *l)), format!("Réseau non annoncé : {m}. BIRD n'annonce que ce qu'il voit dans les routes du pare-feu.")));
            }
        }
        for r in &b.redis {
            match redis(&mut e, r, &[]) {
                Some(x) => {
                    locales.push((x.clone(), "INCOMPLETE", r.metrique));
                    annonces.push(if x.contains(" && ") { format!("({x})") } else { x });
                }
                None if r.de == "static" && !perdues.is_empty() => {}
                None => points.push(point("verify", "BGP", format!("Redistribution « {} » : aucun réseau connu à annoncer.", r.de))),
            }
            if r.de == "ospf" {
                points.push(point("verify", "BGP", "Routes OSPF annoncées en BGP : BIRD n'annonce que la meilleure route de chaque réseau, donc rien si BGP a gagné."));
                if r.map.as_ref().is_none_or(|m| d.par_map(m, 0, 0) != Some(false)) {
                    points.push(point("manual", "BGP", "« redistribute ospf » : la route par défaut apprise en OSPF n'est pas annoncée en BGP. L'ajouter au filtre de sortie seulement si c'est voulu."));
                }
            }
        }
        dire_perdues(points, "BGP", &b.redis);
        if defaut_redistribue(&b.redis) && actifs.iter().any(|v| d.passe(&v.sortie, 0, 0) != Some(false)) {
            points.push(point("manual", "BGP", "« redistribute static » annonçait aussi la route par défaut : elle n'est pas annoncée. L'ajouter au filtre de sortie seulement si c'est voulu."));
        }
        let ouverts = uniq(actifs.iter().filter(|v| v.asn != b.asn && Dynamique::filtre_vide(&v.sortie)).map(|v| v.asn.to_string()));
        if ouverts.len() > 1 {
            points.push(point("manual", "BGP", format!("Aucun filtre de sortie vers les AS {} : les routes de l'un sont annoncées à l'autre, comme dans la conf lue. Ce pare-feu peut servir de transit.", ouverts.join(", "))));
        }
        let rares = |n: &str| points_v1(v1, n);
        for v in &b.voisins {
            let mut v = v.clone();
            let ibgp = v.asn == b.asn;
            let par = joint_par(ir, v.ip);
            let tunnel = tunnel_de(ir, &v);
            let source = match &v.source {
                Some(Adresse::Iface(n)) => adresse_de(ir, n),
                Some(Adresse::Ip(a)) => Some(*a),
                None => None,
            };
            let direct = raccordee(ir, v.ip);
            if !ibgp && v.multihop.is_none() && !direct && tunnel.is_none() {
                v.note("verify", "Voisin externe hors des réseaux raccordés, sans « multihop » : la session ne peut pas monter ainsi.");
            }
            if par.as_ref().is_some_and(|n| ir.est_wan(n)) {
                v.note("verify", "Voisin côté Internet : ne pas ajouter les réseaux appris aux réseaux protégés (SupportProtAddrIPv4) sans réfléchir, ils seraient tenus pour internes.");
            }
            if v.rr {
                v.note("verify", "Réflecteur de routes : comparer les routes et les prochains sauts reçus par ce voisin.");
            }
            if v.bfd {
                v.note("verify", "BFD : les temps de FortiGate ne sont pas repris. Des temps différents provoquent des coupures.");
            }
            if v.max.is_some() {
                v.note("verify", "Limite du nombre de préfixes : BIRD compte ici avant le filtre d'entrée.");
            }
            if let Some(m) = rares(if v.as_local_admis.is_some() { "« allow local as » et " } else { "" }) {
                v.note("verify", m);
            }
            if v.communautes != "both" {
                v.note("verify", "Communautés BGP retirées des annonces par le filtre de sortie (send-community).");
            }
            let sur = !v.off && v.refus.is_empty() && !v.auth;
            if sur && !Dynamique::filtre_vide(&v.entree) && d.passe(&v.entree, 0, 0) == Some(true) {
                defaut_appris = true;
            }
            let nom = e.noms.get("bgp", &n2ip(v.ip));
            let fin: &[&str] = match v.communautes.as_str() {
                "standard" => &["bgp_ext_community.empty;"],
                "extended" => &["bgp_community.empty;"],
                "disable" => &["bgp_community.empty;", "bgp_ext_community.empty;"],
                _ => &[],
            };
            // Un filtre douteux n'est pas écrit du tout : personne ne doit pouvoir le rebrancher sans le relire.
            let ecrits = v.refus.is_empty();
            if ecrits {
                filtres.extend(e.filtre(&format!("{nom}_in"), None, &[], &v.entree, &[]));
                // FortiGate donne ses attributs à une route locale avant de la filtrer ; BIRD, seulement après.
                let teste = |x: fn(&Critere) -> bool| matches!(&v.sortie, Filtre::Listes(_, Some(m)) if d.maps.get(m).is_some_and(|m| m.regles.iter().flat_map(|r| &r.si).any(x)));
                let med = teste(|c| matches!(c, Critere::Med(_)));
                let avant = if med || teste(|c| matches!(c, Critere::Origine(_))) || locales.iter().any(|x| x.2 > 0) { origines(&locales, med) } else { vec![] };
                filtres.extend(e.filtre(&format!("{nom}_out"), Some(annonces.join(" || ")), &avant, &v.sortie, fin));
            }
            let coupe = !ecrits || v.auth;
            if v.auth {
                protos.l(0, "# Authentification presente dans la source : ressaisir \"password\", ajouter \"source address\", remettre les filtres, puis retirer \"disabled\".");
            }
            for m in uniq(v.refus.clone()) {
                protos.l(0, format!("# Eteint : {}", tronque(&ascii(&m), 200)));
            }
            protos.l(0, format!("protocol bgp {nom} {{"));
            if coupe || v.off {
                protos.l(1, "disabled yes;");
            }
            let desc = libelle(&v.desc);
            if !desc.is_empty() {
                protos.l(1, format!("description \"{desc}\";"));
            }
            if d.ospf.as_ref().is_some_and(|o| o.id != b.id) {
                if let Some(id) = b.id {
                    protos.l(1, format!("router id {};", n2ip(id)));
                }
            }
            protos.l(1, format!("local as {};", b.asn.max(1)));
            protos.l(1, format!("neighbor {} as {};", n2ip(v.ip), v.asn.max(1)));
            match v.multihop {
                _ if ibgp => protos.l(1, "multihop;"),
                Some(n) => protos.l(1, format!("multihop {};", n.unwrap_or(255))),
                None => protos.l(1, "direct;"),
            }
            // BIRD exige une adresse source avec un mot de passe.
            let source = source.or_else(|| if v.auth || ibgp || v.multihop.is_some() { par.as_ref().and_then(|n| adresse_de(ir, n)) } else { None });
            if let Some(a) = source {
                protos.l(1, format!("source address {};", n2ip(a)));
            }
            protos.l(1, format!("hold time {};", v.hold.max(0)));
            protos.l(1, format!("keepalive time {};", v.keep.max(0)));
            if let Some(n) = v.relance {
                protos.l(1, format!("connect retry time {n};"));
            }
            if v.gr {
                protos.l(1, "graceful restart on;");
                protos.l(1, format!("graceful restart time {};", b.gr.unwrap_or(120)));
            } else {
                protos.l(1, "graceful restart off;");
            }
            if !ibgp && b.premier_as && !v1 {
                protos.l(1, "enforce first as on;");
            }
            if b.pref_locale != 100 {
                protos.l(1, format!("default bgp_local_pref {};", b.pref_locale));
            }
            if v.rr {
                protos.l(1, "rr client;");
                if let Some(g) = b.grappe {
                    protos.l(1, format!("rr cluster id {};", n2ip(g)));
                }
            }
            if let Some(n) = v.as_local_admis {
                protos.l(1, format!("allow local as {n};"));
            }
            if v.passif {
                protos.l(1, "passive yes;");
            }
            if v.bfd {
                protos.l(1, "bfd on;");
                bfd |= sur;
            }
            let p = 255 - if ibgp && !ext { b.dist.1 } else { b.dist.0 };
            let mut canal = vec![format!("preference {};", p.clamp(1, 239))];
            canal.extend(saut(b, &v).map(String::from));
            if let Some((n, simple)) = v.max {
                canal.push(format!("receive limit {n} action {};", if simple { "warn" } else { "disable" }));
            }
            if coupe {
                if ecrits {
                    canal.push(format!("# Filtres traduits, a remettre : {nom}_in et {nom}_out."));
                }
                canal.extend(["import none;".into(), "export none;".into()]);
            } else {
                canal.extend([format!("import filter {nom}_in;"), format!("export filter {nom}_out;")]);
            }
            canal_ipv4(&mut protos, v1, canal);
            protos.l(0, "}");
            if sur {
                let (o, i) = (format!("BGP_{}", n2ip(v.ip).replace('.', "_")), par.as_ref().map_or("any".into(), |n| nom_if(n)));
                objets.push(format!("CONFIG OBJECT HOST NEW name={o} ip={} resolve=static", n2ip(v.ip)));
                let moi = match (&v.source, &par) {
                    (Some(Adresse::Iface(n)), _) | (_, Some(n)) => format!("Firewall_{}", nom_if(n)),
                    _ => "firewall_all".into(),
                };
                let mut services = vec![("dstport=bgp".to_string(), "BGP")];
                if v.bfd {
                    services.push((format!("dstport={}", if ibgp || v.multihop.is_some() { "BFD_MULTI" } else { "BFD" }), "BFD"));
                }
                for (s, t) in services {
                    regle(o.clone(), &i, moi.clone(), "any", &s, format!("{t} voisin {}", n2ip(v.ip)));
                    regle(moi.clone(), "any", o.clone(), &i, &s, format!("{t} vers voisin {}", n2ip(v.ip)));
                }
            }
            rendre_compte(points, &v, "« disabled » retiré et les filtres remis");
        }
    }

    if let Some(o) = &d.ospf {
        let (ifs, refus, auth) = ospf_juge(ir, o, points);
        let mut f = vec!["filter ospf_out {".to_string()];
        let mut annonce = |c: String, m: i64, un: bool, tag: i64| {
            f.push(format!("    if {c} then {{"));
            f.push(format!("        ospf_metric{} = {m};", if un { 1 } else { 2 }));
            if tag > 0 {
                f.push(format!("        ospf_tag = {tag};"));
            }
            f.extend(["        accept;".into(), "    }".into()]);
        };
        if let Some((m, un)) = o.defaut {
            annonce("net = 0.0.0.0/0".into(), m, un, 0);
            points.push(point("verify", "OSPF", "Route par défaut annoncée dans OSPF : vérifier l'adresse de passerelle que reçoivent les voisins."));
        }
        let siens: Vec<(i64, i64)> = ifs.iter().map(|i| i.net).collect();
        if let Some(r) = o.redis.iter().find(|r| r.de == "bgp").filter(|_| o.defaut.is_none()) {
            let apprise = d.bgp.iter().flat_map(|b| &b.voisins).any(|v| !v.off && d.passe(&v.entree, 0, 0) != Some(false));
            if apprise && r.map.as_ref().is_none_or(|m| d.par_map(m, 0, 0) != Some(false)) {
                points.push(point("manual", "OSPF", "« redistribute bgp » : la route par défaut (0.0.0.0/0) apprise en BGP n'est pas annoncée dans OSPF. L'ajouter au filtre « ospf_out » seulement si c'est voulu."));
            }
        }
        dire_perdues(points, "OSPF", &o.redis);
        for r in &o.redis {
            if let Some(c) = redis(&mut e, r, &siens) {
                annonce(c, r.metrique, r.type1, r.tag);
            }
            if r.de == "bgp" {
                points.push(point("manual", "OSPF", if r.map.is_none() { "Toutes les routes BGP sont annoncées dans OSPF, comme dans la conf lue. Avec une table complète d'Internet, la zone serait saturée : ajouter un filtre." } else { "Routes BGP annoncées dans OSPF : vérifier si FortiGate y mettait aussi les routes internes (iBGP), que BIRD annonce." }));
            }
        }
        if o.defaut.is_none() && defaut_redistribue(&o.redis) {
            points.push(point("info", "OSPF", "La route par défaut statique n'est pas annoncée dans OSPF par « redistribute static »."));
        }
        f.extend(["    reject;".into(), "}".into()]);
        filtres.extend(f);
        let refus = uniq(refus);
        let coupe = !refus.is_empty() || auth;
        if auth {
            protos.l(0, "# Authentification presente dans la source : ajouter \"authentication cryptographic\" et \"password\" sur chaque interface concernee, remettre les filtres, puis retirer \"disabled\".");
        }
        for m in &refus {
            protos.l(0, format!("# Eteint : {}", tronque(&ascii(m), 200)));
        }
        protos.l(0, if v1 { "protocol ospf ospf_1 {" } else { "protocol ospf v2 ospf_1 {" });
        if coupe {
            protos.l(1, "disabled yes;");
        }
        if let Some(id) = o.id.filter(|_| d.bgp.as_ref().is_some_and(|b| b.id.is_some() && b.id != o.id)) {
            protos.l(1, format!("router id {};", n2ip(id)));
        }
        if o.rfc1583 {
            protos.l(1, "rfc1583compat yes;");
        }
        if !v1 {
            match o.gr {
                Some(n) => {
                    protos.l(1, "graceful restart on;");
                    protos.l(1, format!("graceful restart time {n};"));
                }
                None => protos.l(1, "graceful restart off;"),
            }
        } else if o.gr.is_some() {
            points.push(point("verify", "OSPF", "Redémarrage sans coupure (graceful restart) non écrit : non vérifié pour BIRD v1."));
        }
        protos.l(1, "ecmp no;");
        points.push(point("verify", "OSPF", "« ecmp no » : une seule route par réseau. FortiGate utilise les chemins de même coût, mais Stormshield ne documente pas les routes multiples."));
        let mut canal = vec![format!("preference {};", (255 - o.dist).clamp(1, 239))];
        if coupe {
            canal.extend(["# Filtres traduits, a remettre : import all et ospf_out.".into(), "import none;".into(), "export none;".into()]);
        } else {
            canal.extend(["import all;".into(), "export filter ospf_out;".into()]);
        }
        canal_ipv4(&mut protos, v1, canal);
        for a in o.aires.iter().filter(|a| ifs.iter().any(|i| i.aire == a.id)) {
            protos.l(1, format!("area {} {{", n2ip(a.id)));
            if a.genre != GenreAire::Normale {
                protos.l(2, if a.genre == GenreAire::Stub { "stub yes;" } else { "nssa yes;" });
                // BIRD ne transmet pas les résumés par défaut : toujours l'écrire.
                protos.l(2, format!("summary {};", if a.resume { "yes" } else { "no" }));
                protos.l(2, format!("default cost {};", a.cout.max(1)));
            }
            if a.genre == GenreAire::Nssa {
                points.push(point("verify", format!("OSPF, zone {}", n2ip(a.id)), "Zone NSSA : comparer les routes externes reçues avant et après."));
                if let Some((m, un)) = a.defaut_nssa {
                    protos.l(2, "default nssa yes;");
                    protos.l(2, format!("default cost{} {m};", if un { "" } else { "2" }));
                }
                if a.traducteur {
                    protos.l(2, "translator yes;");
                }
            }
            if !a.plages.is_empty() {
                protos.l(2, "networks {");
                a.plages.iter().for_each(|(n, l, oui)| protos.l(3, format!("{}{};", net(*n, *l), if *oui { "" } else { " hidden" })));
                protos.l(2, "};");
            }
            for i in ifs.iter().filter(|i| i.aire == a.id) {
                let lieu = format!("OSPF, interface {}", clean(&i.ifc));
                protos.l(2, format!("interface {} {{", net(i.net.0, i.net.1)));
                if i.passif {
                    protos.l(3, "stub yes;");
                }
                if !i.passif {
                    protos.l(3, format!("type {};", match i.genre.as_str() { "point-to-point" => "pointopoint", "non-broadcast" => "nonbroadcast", "point-to-multipoint" => "pointomultipoint", _ => "broadcast" }));
                }
                match i.cout {
                    Some(n) => protos.l(3, format!("cost {n};")),
                    None => protos.l(3, "# cost : a ecrire, debit inconnu"),
                }
                if !i.passif {
                    for (k, n) in [("priority", i.prio), ("hello", i.hello), ("dead", i.dead), ("retransmit", i.retrans), ("transmit delay", i.delai)] {
                        protos.l(3, format!("{k} {n};"));
                    }
                    if i.genre == "non-broadcast" {
                        protos.l(3, format!("poll {};", i.poll.max(1)));
                    }
                    if !i.voisins.is_empty() && i.genre != "broadcast" && i.genre != "point-to-point" {
                        protos.l(3, "neighbors {");
                        i.voisins.iter().for_each(|(a, elu)| protos.l(4, format!("{}{};", n2ip(*a), if *elu { " eligible" } else { "" })));
                        protos.l(3, "};");
                    }
                    if i.bfd {
                        protos.l(3, "bfd yes;");
                        bfd |= !coupe;
                        points.push(point("verify", &lieu, "BFD : les temps de FortiGate ne sont pas repris. Des temps différents provoquent des coupures."));
                    }
                    if i.genre == "point-to-multipoint" {
                        points.push(point("verify", &lieu, "Type « point à multipoint » : comparer les voisins montés avant et après."));
                    }
                }
                protos.l(2, "};");
                if !coupe && !i.passif {
                    let n = nom_if(&i.ifc);
                    for (s, si, t, di, c) in [(format!("Network_{n}"), n.as_str(), format!("Firewall_{n},OSPF_GROUPES"), "any", "OSPF depuis"), (format!("Firewall_{n}"), "any", format!("Network_{n},OSPF_GROUPES"), n.as_str(), "OSPF vers")] {
                        regle(s.clone(), si, t.clone(), di, "ipproto=ospf dstport=any", format!("{c} {n}"));
                        if i.bfd {
                            regle(s, si, t.replace(",OSPF_GROUPES", ""), di, "dstport=BFD", format!("BFD, {c} {n}"));
                        }
                    }
                }
            }
            protos.l(1, "};");
        }
        protos.l(0, "}");
        if coupe {
            let mut l = refus;
            if auth {
                l.push("authentification présente, clé à ressaisir (garder le même identifiant de clé)".into());
            }
            points.push(point("manual", "OSPF", format!("Écrit éteint : {}. À régler, puis retirer « disabled » et remettre les filtres.", premiers(&l, 12))));
        } else {
            points.push(point("verify", "OSPF", "Interfaces OSPF désignées par leur réseau et non par leur nom système : forme documentée par BIRD, non vérifiée sur Stormshield."));
            objets.extend(["CONFIG OBJECT HOST NEW name=OSPF_TOUS ip=224.0.0.5 resolve=static".into(), "CONFIG OBJECT HOST NEW name=OSPF_DR ip=224.0.0.6 resolve=static".into(), "CONFIG OBJECT GROUP NEW name=OSPF_GROUPES comment=\"Groupes OSPF\"".into(),
                "CONFIG OBJECT GROUP ADDTO group=OSPF_GROUPES node=OSPF_TOUS".into(), "CONFIG OBJECT GROUP ADDTO group=OSPF_GROUPES node=OSPF_DR".into()]);
        }
    }
    if bfd {
        objets.extend(["CONFIG OBJECT SERVICE NEW name=BFD port=3784 proto=udp comment=\"BFD direct\"".into(), "CONFIG OBJECT SERVICE NEW name=BFD_MULTI port=4784 proto=udp comment=\"BFD multihop\"".into()]);
    }

    let mut t = Sortie2::default();
    t.l(0, format!("# Routage dynamique, syntaxe BIRD {}", if v1 { "v1 (SNS avant 4.8.1)" } else { "v2 (SNS 4.8.1 et plus)" }));
    t.l(0, "# A coller dans Configuration > Reseau > Routage dynamique, puis \"Verifier la configuration\".");
    t.l(0, "# Creer d'abord les regles de filtrage : aucune regle implicite n'autorise BGP ni OSPF.");
    if let Some(id) = d.bgp.as_ref().and_then(|b| b.id).or_else(|| d.ospf.as_ref().and_then(|o| o.id)) {
        t.l(0, format!("router id {};", n2ip(id)));
    }
    t.l(0, "protocol device {");
    t.l(1, "scan time 10;");
    t.l(0, "}");
    t.l(0, "protocol direct {");
    if !v1 {
        t.l(1, "ipv4;");
    }
    t.l(0, "}");
    // Une route « blackhole » écrite est un blocage : une route apprise ne doit pas la remplacer.
    let tunnels = crate::vpn::a_ne_pas_couper(ir);
    let noirs = ir.routes.iter().filter(|r| r.on && r.blackhole && r.len > 0 && secours(ir, r).is_none() && !stat.contains(&(r.net, r.len)) && crate::vpn::inter(&tunnels, &[(r.net, r.net + taille(r.len) - 1)]).is_empty()).map(|r| (r.net, r.len));
    let rejets: Vec<(i64, i64)> = (defaut_statique || !defaut_appris).then_some((0, 0)).into_iter().chain(stat.iter().copied()).chain(noirs).collect();
    t.l(0, "filter vers_noyau {");
    if rejets == [(0, 0)] {
        t.l(1, "if net = 0.0.0.0/0 then reject;");
    } else if !rejets.is_empty() {
        t.l(1, format!("if net ~ {} then reject;", ensemble(&rejets)));
    }
    t.l(1, "if source ~ [ RTS_BGP, RTS_OSPF, RTS_OSPF_IA, RTS_OSPF_EXT1, RTS_OSPF_EXT2 ] then accept;");
    t.l(1, "reject;");
    t.l(0, "}");
    t.l(0, "protocol kernel {");
    ["learn;", "persist;", "scan time 20;"].iter().for_each(|x| t.l(1, x));
    canal_ipv4(&mut t, v1, vec!["import all;".into(), "export filter vers_noyau;".into(), "preference 254;".into()]);
    t.l(0, "}");
    if bfd {
        t.l(0, "protocol bfd {");
        t.l(0, "}");
    }
    t.0.append(&mut e.fonctions);
    t.0.extend(filtres);
    t.0.extend(protos.0);
    if !defaut_statique {
        points.push(point("manual", "Routage dynamique", if defaut_appris { "La route par défaut peut être apprise d'un voisin, comme dans la conf lue : vérifier que c'est voulu." } else { "Aucune route par défaut statique dans la conf lue. Si elle était apprise d'un voisin, l'autoriser dans le filtre « vers_noyau » : elle y est refusée." }));
    }
    points.push(point("verify", "Routage dynamique", format!("Fichier « stormshield-bird.conf » écrit pour BIRD {}, d'après la documentation : aucun équipement ni BIRD ne l'a relu. Le coller dans l'interface et cliquer sur « Vérifier la configuration » avant de l'appliquer. Directives non vérifiées dans la version livrée par Stormshield : « enforce first as », « receive limit », « graceful restart off ». Version à choisir avec l'option « SNS visé ».", if v1 { "v1 (SNS avant 4.8.1)" } else { "v2 (SNS 4.8.1 et plus)" })));
    points.push(point("verify", "Routage dynamique", "Une fois tout réglé : cocher l'ajout des réseaux appris aux réseaux protégés (sauf voisin côté Internet), sinon fausses alertes d'usurpation. Couper d'abord le routage dynamique de l'ancien pare-feu."));
    let mut o = vec![Fichier { id: "bird", nom: "stormshield-bird.conf", label: "Routage dynamique (BIRD)", texte: t.0.join("\n") + "\n" }];
    let texte = if regles.is_empty() { String::new() } else {
        points.push(point("verify", "Routage dynamique", "Aucune règle implicite n'autorise BGP ni OSPF sur Stormshield : « stormshield-routage-regles.txt » ouvre ces flux, voisin par voisin, en tête de la politique. À importer après les règles. Le nom « ospf » pour ipproto n'a pas été vérifié."));
        [objets, vec!["CONFIG OBJECT ACTIVATE".into()], regles, vec!["CONFIG FILTER ACTIVATE".into()]].concat().join("\n") + "\n"
    };
    o.push(Fichier { id: "bird-regles", nom: "stormshield-routage-regles.txt", label: "Règles du routage dynamique", texte });
    if ir.dynamique.bgp.as_ref().is_some_and(|b| b.voisins.iter().any(|v| v.off || v.auth || !v.refus.is_empty())) {
        points.push(point("verify", "Routage dynamique", "Aucune règle de filtrage n'est écrite pour un voisin éteint : l'ajouter en même temps qu'on le rallume."));
    }
    o
}
fn points_v1(v1: bool, plus: &str) -> Option<String> {
    v1.then(|| format!("BIRD v1 : {plus}« receive limit » et « graceful restart off » non vérifiés en 1.6.8, et « enforce first as » n'est pas écrit."))
}
/// En v2 ces réglages sont dans le canal ; en v1, directement dans le protocole.
fn canal_ipv4(t: &mut Sortie2, v1: bool, l: Vec<String>) {
    if v1 {
        l.iter().for_each(|x| t.l(1, x));
    } else {
        t.l(1, "ipv4 {");
        l.iter().for_each(|x| t.l(2, x));
        t.l(1, "};");
    }
}

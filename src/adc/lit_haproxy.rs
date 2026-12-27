//! Lecture d'une conf HAProxy.
//!
//! Trois règles : une directive inconnue est toujours signalée avec sa ligne ; un message ne cite
//! que des mots-clés, jamais un argument (il peut contenir un secret) ; une condition qui n'est pas
//! comprise reste « inconnue » au lieu d'être devinée.

use super::modele::*;
use crate::outils::{chiffres, uniq};
use std::collections::HashSet;

/// Au-delà, une plage de ports n'est plus écrite port par port.
const MAX_PORTS: u16 = 32;

const SECTIONS: &[&str] = &["global", "defaults", "frontend", "backend", "listen"];
const AUTRES_SECTIONS: &[&str] = &[
    "userlist", "peers", "resolvers", "mailers", "cache", "program", "ring", "log-forward", "log-profile", "crt-store", "http-errors", "fcgi-app", "traces", "acme",
];

#[derive(Clone, Default)]
struct Ligne {
    n: usize,
    mots: Vec<String>,
    /// Une variable d'environnement n'a pas de valeur connue ici.
    var: bool,
}
struct Section {
    genre: String,
    nom: String,
    de: Option<String>,
    n: usize,
    lignes: Vec<Ligne>,
}
impl Section {
    fn lieu(&self) -> String {
        format!("ligne {}, {} {}", self.n, self.genre, self.nom).trim_end().into()
    }
}

/// Vrai si le texte ressemble à une conf HAProxy.
pub fn reconnait(t: &str) -> bool {
    t.lines().any(|l| {
        let mut m = l.split_whitespace();
        matches!(m.next(), Some("frontend" | "backend" | "listen")) && m.next().is_some_and(|n| n != "{" && !n.ends_with(';'))
    })
}

/// Découpe une ligne en mots. `Err` : guillemet ou séquence incomplète.
fn decouper(l: &str) -> Result<(Vec<String>, bool, bool), ()> {
    let (mut mots, mut mot, mut dans, mut var, mut defaut) = (vec![], String::new(), false, false, false);
    let mut it = l.chars().peekable();
    let mut guillemet = None;
    while let Some(c) = it.next() {
        match (guillemet, c) {
            (Some('\''), '\'') | (Some('"'), '"') => guillemet = None,
            (Some('\''), c) => mot.push(c),
            (None, '\'' | '"') => (guillemet, dans) = (Some(c), true),
            (None, '#') => break,
            (None, c) if c.is_whitespace() => {
                if dans {
                    mots.push(std::mem::take(&mut mot));
                }
                dans = false;
            }
            (_, '\\') => {
                dans = true;
                match it.next().ok_or(())? {
                    'n' => mot.push('\n'),
                    'r' => mot.push('\r'),
                    't' => mot.push('\t'),
                    'x' => {
                        let h: String = it.by_ref().take(2).collect();
                        mot.push(u8::from_str_radix(&h, 16).map_err(|_| ())? as char);
                    }
                    c if matches!(c, '"' | '\\' | '$') || guillemet.is_none() && matches!(c, ' ' | '#' | '\'') => mot.push(c),
                    // Une séquence inconnue garde sa barre : « \. » d'une expression régulière reste un point littéral.
                    c => mot.extend(['\\', c]),
                }
            }
            (Some(_), '$') => {
                let mut nom = String::new();
                if it.next_if_eq(&'{').is_some() {
                    nom.extend(std::iter::from_fn(|| it.next_if(|c| *c != '}')));
                    it.next().ok_or(())?;
                } else {
                    nom.extend(std::iter::from_fn(|| it.next_if(|c| c.is_ascii_alphanumeric() || *c == '_')));
                }
                // La valeur n'est jamais cherchée sur ce PC : ce n'est pas la machine d'origine.
                match nom.split_once('-') {
                    Some((_, d)) => (mot, defaut) = (mot + d, true),
                    None => (mot, var) = (mot + PLACE_A, true),
                }
            }
            (_, c) => {
                dans = true;
                mot.push(c);
            }
        }
    }
    if guillemet.is_some() {
        return Err(());
    }
    if dans {
        mots.push(mot);
    }
    Ok((mots, var, defaut))
}

fn port_fixe(s: &str) -> Option<u16> {
    if chiffres(s) { s.parse().ok() } else { None }
}
/// Vrai si la ligne demande un compte ou en dépend.
fn ligne_auth(l: &str) -> bool {
    let m: Vec<&str> = l.split_whitespace().collect();
    !l.trim_start().starts_with('#') && (l.contains("http_auth") || m.starts_with(&["http-request", "auth"]))
}
/// Une authentification laissée de côté avec ses conditions : tout ce que la section sert est bloqué.
fn garder_auth(o: &mut [Section], n: usize, l: &str) {
    let http = l.split_whitespace().next().is_some_and(|m| m.starts_with("http"));
    if let Some(s) = o.last_mut().filter(|s| s.genre != "global" && SECTIONS.contains(&s.genre.as_str())) {
        // En mode TCP, la source ignore http-request : une condition sur un compte y passe par tcp-request.
        let mots: &[&str] = if http { &["http-request", "auth"] } else { &["tcp-request", "content", "reject", "unless", "{", "http_auth", "}"] };
        s.lignes.push(Ligne { n, mots: mots.iter().map(|m| m.to_string()).collect(), var: false });
    }
}
/// Variables posées d'après un compte reconnu, directement ou par une ACL.
fn variables_auth(s: &[Section]) -> HashSet<String> {
    let (mut vars, mut acls): (HashSet<String>, HashSet<String>) = Default::default();
    let lignes: Vec<&Ligne> = s.iter().flat_map(|s| &s.lignes).collect();
    loop {
        let avant = vars.len() + acls.len();
        for l in &lignes {
            let liee = |m: &String| m.contains("http_auth") || acls.contains(m.trim_start_matches('!')) || vars.iter().any(|v| m.contains(&format!("var({v}")));
            if !l.mots.iter().skip(1).any(liee) {
                continue;
            }
            if l.mots[0] == "acl" {
                acls.extend(l.mots.get(1).cloned());
            }
            let pose = l.mots.iter().find_map(|m| m.strip_prefix("set-var(").or(m.strip_prefix("set-var-fmt(")));
            vars.extend(pose.map(|v| v.split([',', ')']).next().unwrap_or("").to_string()));
        }
        if vars.len() + acls.len() == avant {
            return vars;
        }
    }
}

/// Durée en millisecondes ; sans unité, c'est déjà des millisecondes.
pub fn duree(s: &str) -> Option<u64> {
    let i = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let n: u64 = s[..i].parse().ok()?;
    match &s[i..] {
        "us" => Some(n.div_ceil(1000)),
        "" | "ms" => Some(n),
        "s" => n.checked_mul(1000),
        "m" => n.checked_mul(60_000),
        "h" => n.checked_mul(3_600_000),
        "d" => n.checked_mul(86_400_000),
        _ => None,
    }
}
fn version(s: &str) -> Option<usize> {
    ["TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"].iter().position(|v| *v == s).or((s == "SSLv3").then_some(0))
}
/// Nom d'un fichier de certificat, sans chemin ni extension.
pub(super) fn base(s: &str) -> String {
    let f = s.rsplit(['/', '\\']).next().unwrap_or(s);
    [".pem", ".crt", ".cer"].iter().find_map(|e| f.strip_suffix(e)).unwrap_or(f).into()
}
/// Un mot-clé peut être cité dans un message ; tout le reste peut être une donnée.
pub(super) fn mot_cle(s: &str) -> &str {
    if !s.is_empty() && s.len() <= 40 && s.starts_with(|c: char| c.is_ascii_lowercase()) && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_.".contains(c)) { s } else { "directive illisible" }
}
/// En-têtes qui portent souvent un identifiant ou un jeton.
pub(super) fn entete_secret(n: &str) -> bool {
    let n = n.to_lowercase();
    ["auth", "cookie", "token", "key", "secret", "pass", "pwd", "jwt", "bearer", "session", "signature", "credential", "origin-verify"].iter().any(|m| n.contains(m))
}
/// Longue suite de lettres et de chiffres mêlés : sans doute un jeton.
pub(super) fn valeur_secrete(v: &str) -> bool {
    v.split(|c: char| !(c.is_ascii_alphanumeric() || "-_+/".contains(c))).any(|m| m.len() >= 20 && !m.contains("//") && m.chars().any(|c| c.is_ascii_digit()) && m.chars().any(|c| c.is_ascii_alphabetic()))
}
/// Une adresse ou un chemin peut porter un identifiant (`user:motdepasse@`, `?token=`).
pub(super) fn url_secrete(u: &str) -> bool {
    let hote = u.split_once("//").map_or("", |x| x.1).split(['/', '?']).next().unwrap_or("");
    hote.contains('@') || u.split_once('?').is_some_and(|(_, q)| entete_secret(q) || q.to_lowercase().contains("sig=") || valeur_secrete(q))
}
/// Une valeur d'en-tête peut porter un identifiant : jeton, `Basic …`, ou adresse avec mot de passe.
pub(super) fn valeur_entete_secrete(v: &str) -> bool {
    let mots: Vec<&str> = v.split_whitespace().collect();
    let schema = mots.len() > 1 && ["basic", "bearer", "digest", "negotiate", "ntlm", "token", "apikey"].iter().any(|s| mots[0].eq_ignore_ascii_case(s));
    let compte = |m: &&str| m.split_once('@').is_some_and(|(a, _)| a.contains(':'));
    schema || valeur_secrete(v) || mots.iter().any(|m| url_secrete(m) || compte(m))
}
pub(super) fn ip_ou_reseau(s: &str) -> bool {
    let (a, l) = s.split_once('/').map_or((s, None), |(a, l)| (a, Some(l)));
    let max = if a.parse::<std::net::Ipv4Addr>().is_ok() { 32 } else if a.parse::<std::net::Ipv6Addr>().is_ok() { 128 } else { return false };
    l.is_none_or(|l| chiffres(l) && l.parse::<u32>().is_ok_and(|n| n <= max) || max == 32 && crate::outils::mask2len(l).is_some())
}
/// `10.0.0.0/255.0.0.0` devient `10.0.0.0/8`, seule forme commune aux deux cibles.
pub(super) fn reseau(s: &str) -> String {
    match s.split_once('/') {
        Some((a, m)) if m.contains('.') => crate::outils::mask2len(m).map_or(s.into(), |l| reseau(&format!("{a}/{l}"))),
        Some((a, l)) if a.contains(':') => match (a.parse::<std::net::Ipv6Addr>(), l.parse::<u32>()) {
            (Ok(a), Ok(l)) if l < 128 => format!("{}/{l}", std::net::Ipv6Addr::from(u128::from(a) & !(u128::MAX >> l))),
            _ => s.into(),
        },
        // Une adresse de machine suivie d'un préfixe serait refusée par une cible stricte.
        Some((_, l)) if l != "32" => crate::outils::cidr(s).map_or(s.into(), |(a, l)| format!("{}/{l}", crate::outils::n2ip(crate::outils::net_start(a, l)))),
        _ => s.into(),
    }
}

/// Texte de log HAProxy : littéraux et quelques variables connues.
fn valeur(s: &str) -> Valeur {
    let (mut o, mut t, mut r) = (vec![], String::new(), s);
    let perdue = || Valeur::Perdue("valeur calculée par la source".into());
    while let Some(i) = r.find('%') {
        t.push_str(&r[..i]);
        r = &r[i + 1..];
        if let Some(x) = r.strip_prefix('%') {
            t.push('%');
            r = x;
            continue;
        }
        let (m, x) = if let Some(x) = r.strip_prefix("ci") {
            (Morceau::IpClient, x)
        } else {
            let Some((f, x)) = r.strip_prefix('[').and_then(|x| x.split_once(']')) else { return perdue() };
            (match f {
                "src" => Morceau::IpClient,
                "hdr(host)" | "req.hdr(host)" | "hdr(Host)" | "req.hdr(Host)" => Morceau::Hote,
                "path" => Morceau::Chemin,
                "url" | "pathq" | "capture.req.uri" => Morceau::Url,
                _ => return perdue(),
            }, x)
        };
        if !t.is_empty() {
            o.push(Morceau::Texte(std::mem::take(&mut t)));
        }
        o.push(m);
        r = x;
    }
    t.push_str(r);
    if !t.is_empty() || o.is_empty() {
        o.push(Morceau::Texte(t));
    }
    if o.iter().any(|m| matches!(m, Morceau::Texte(t) if t.contains(char::is_control))) {
        return Valeur::Perdue("caractère de contrôle".into());
    }
    Valeur::Connue(o)
}

/// Critère d'une ACL : `mots` commence par la méthode de lecture. Les valeurs ne sont jamais citées.
fn critere(mots: &[String], var: bool, vars: &HashSet<String>) -> Cond {
    let inconnue = |m: &str| Cond::Inconnue(m.into());
    let Some(tete) = mots.first() else { return inconnue("condition vide") };
    let mut parts = tete.split(',');
    let lecture = parts.next().unwrap_or("");
    let (nom, arg) = lecture.split_once('(').map_or((lecture, ""), |(n, a)| (n, a.trim_end_matches(')')));
    // Les comptes ne sont pas repris : tout ce qui en dépend est à part, quelle que soit la suite de la ligne.
    let auth = |critere| Cond::Test(Test { critere, mode: Mode::Egal, valeurs: vec![], sans_casse: false });
    if nom == "http_auth" {
        // « http_auth(liste) 0 » et « ,not » veulent dire le contraire.
        let inverse = mots.last().is_some_and(|m| mots.len() > 1 && (m == "0" || m == "false")) != tete.contains(",not");
        return if inverse { Cond::Non(Box::new(auth(Critere::Auth))) } else { auth(Critere::Auth) };
    }
    if nom.starts_with("http_auth") {
        return auth(Critere::Auth);
    }
    if nom == "var" && vars.contains(arg.split(',').next().unwrap_or("")) {
        return auth(Critere::AuthVariable);
    }
    if matches!(nom, "req.ssl_hello_type" | "req_ssl_hello_type") && mots.len() > 1 && mots.last().is_some_and(|m| m == "1") {
        return inconnue("contrôle que la connexion est en TLS");
    }
    let cite = format!("critère {}", mot_cle(nom));
    let (mut sans_casse, mut mode, mut i) = (false, None, 1);
    for c in parts {
        if c != "lower" {
            return inconnue(&format!("{cite} avec transformation"));
        }
        sans_casse = true;
    }
    while let Some(m) = mots.get(i) {
        match m.as_str() {
            "-i" => sans_casse = true,
            "-f" | "-M" => return inconnue(&format!("{cite}, liste dans un fichier non fourni")),
            "-m" => {
                i += 1;
                mode = mots.get(i).cloned();
            }
            "-n" => {}
            "-u" => i += 1,
            "--" => {
                i += 1;
                break;
            }
            _ => break,
        }
        i += 1;
    }
    if var {
        return inconnue(&format!("{cite}, variable d'environnement sans valeur"));
    }
    let mut valeurs: Vec<String> = mots.get(i..).unwrap_or(&[]).to_vec();
    match nom {
        "always_true" => return Cond::Vrai,
        "always_false" => return Cond::Faux,
        "ssl_fc" if valeurs.is_empty() => return Cond::Test(Test { critere: Critere::Tls, mode: Mode::Egal, valeurs, sans_casse }),
        _ => {}
    }
    let (racine, suffixe) = ["_beg", "_end", "_sub", "_dir", "_dom", "_reg", "_len"].iter().find_map(|s| nom.strip_suffix(s).map(|r| (r, &s[1..]))).unwrap_or((nom, ""));
    let genre = match mode.as_deref().unwrap_or(suffixe) {
        // Seule l'adresse du client se compare à un réseau sur les cibles.
        "ip" if racine != "src" => return inconnue(&format!("{cite}, comparé comme une adresse")),
        "" | "str" | "ip" => Mode::Egal,
        "beg" => Mode::Debut,
        "end" => Mode::Fin,
        "sub" => Mode::Contient,
        "dir" => Mode::Dossier,
        "dom" => Mode::Domaine,
        "reg" => Mode::Regex,
        _ => return inconnue(&format!("{cite}, comparaison particulière")),
    };
    let crit = match racine {
        "path" => Critere::Chemin,
        "url" | "pathq" => Critere::Url,
        "hdr" | "req.hdr" | "req.fhdr" | "fhdr" => {
            if arg.eq_ignore_ascii_case("host") {
                Critere::Hote
            } else if entete_secret(arg) {
                return inconnue("en-tête qui peut porter un identifiant");
            } else if arg.is_empty() || arg.contains(',') {
                return inconnue(&cite);
            } else if racine.ends_with("fhdr") || matches!(genre, Mode::Contient | Mode::Dossier | Mode::Domaine) && !valeurs.iter().any(|v| v.contains(',')) {
                Critere::Entete(arg.into())
            } else {
                // La source compare chaque valeur séparée par une virgule, la cible l'en-tête entier.
                return inconnue("en-tête comparé valeur par valeur");
            }
        }
        "method" => Critere::Methode,
        "src" => Critere::Source,
        "req.ssl_sni" | "req_ssl_sni" | "ssl_fc_sni" => Critere::Sni,
        "dst_port" | "fc_dst_port" => Critere::Port,
        _ => return inconnue(&cite),
    };
    if crit == Critere::Port {
        if valeurs.first().is_some_and(|v| v == "eq") {
            valeurs.remove(0);
        }
        valeurs = valeurs.into_iter().map(|v| v.replace('-', ":")).collect();
    }
    let bonne = |v: &String| match crit {
        Critere::Source => ip_ou_reseau(v),
        Critere::Port => v.split(':').all(chiffres),
        _ if matches!(genre, Mode::Dossier | Mode::Domaine) => !v.trim_matches(['/', '?', '.', ':']).is_empty() && !v.contains(char::is_control),
        _ => !v.is_empty() && !v.contains(char::is_control),
    };
    if valeurs.is_empty() || !valeurs.iter().all(bonne) || matches!(crit, Critere::Source | Critere::Port) && genre != Mode::Egal {
        return inconnue(&format!("{cite}, valeur absente ou non reconnue"));
    }
    if matches!(crit, Critere::Entete(_)) && valeurs.iter().any(|v| valeur_entete_secrete(v)) {
        return inconnue("en-tête qui peut porter un identifiant");
    }
    if crit == Critere::Source {
        valeurs = valeurs.iter().map(|v| reseau(v)).collect();
    }
    if matches!(crit, Critere::Url | Critere::Chemin) && valeurs.iter().any(|v| url_secrete(v) || v.contains('=') && (entete_secret(v) || valeur_secrete(v))) {
        return inconnue("adresse qui peut porter un identifiant");
    }
    Cond::Test(Test { critere: crit, mode: genre, valeurs: uniq(valeurs), sans_casse })
}

/// ACL toujours définies par la source.
fn predefinie(n: &str) -> Option<Cond> {
    let test = |critere, v: &[&str]| Some(Cond::Test(Test { critere, mode: Mode::Egal, valeurs: v.iter().map(|x| x.to_string()).collect(), sans_casse: false }));
    match n {
        // WAIT_END : vrai une fois le délai d'inspection passé.
        "TRUE" | "WAIT_END" => Some(Cond::Vrai),
        "FALSE" => Some(Cond::Faux),
        "LOCALHOST" => test(Critere::Source, &["127.0.0.0/8", "::1"]),
        // GET couvre aussi HEAD dans la définition d'origine.
        "METH_GET" => test(Critere::Methode, &["GET", "HEAD"]),
        _ => n.strip_prefix("METH_").and_then(|m| test(Critere::Methode, &[m])),
    }
}

/// Réunit les tests de même sorte : une liste d'adresses écrite ligne par ligne reste un seul test.
fn reunir(l: Vec<Cond>) -> Vec<Cond> {
    let mut o: Vec<Cond> = vec![];
    for c in l {
        if let Cond::Test(t) = &c {
            // La cible peut refuser une seule de ces valeurs : réunies, toutes seraient perdues avec elle.
            let seul = t.mode == Mode::Regex || t.critere == Critere::Hote && t.valeurs.iter().any(|v| v.contains(':'));
            let pareil = |x: &&mut Test| x.critere == t.critere && x.mode == t.mode && x.sans_casse == t.sans_casse && !(x.critere == Critere::Hote && x.valeurs.iter().any(|v| v.contains(':')));
            if let Some(x) = o.iter_mut().filter_map(|x| if let Cond::Test(x) = x { Some(x) } else { None }).find(pareil).filter(|_| !seul) {
                x.valeurs = uniq(x.valeurs.iter().chain(&t.valeurs).cloned());
                continue;
            }
        }
        o.push(c);
    }
    o
}

#[derive(Default)]
struct Acls(Vec<(String, Cond)>, HashSet<String>);
impl Acls {
    fn cherche(&self, n: &str) -> Cond {
        // Plusieurs lignes du même nom : l'une ou l'autre suffit.
        let l: Vec<Cond> = self.0.iter().filter(|a| a.0 == n).map(|a| a.1.clone()).collect();
        let l = reunir(l);
        match l.len() {
            0 => predefinie(n).unwrap_or_else(|| Cond::Inconnue(format!("ACL {} absente", mot_acl(n)))),
            1 => l[0].clone(),
            _ => Cond::Ou(l),
        }
    }
    /// `mots` : ce qui suit `if` ou `unless`.
    fn condition(&self, mots: &[String], var: bool) -> Cond {
        let (mut ou, mut et, mut neg, mut i) = (vec![], vec![], false, 0);
        while i < mots.len() {
            let mut m = mots[i].as_str();
            if matches!(m, "or" | "||") {
                ou.push(Cond::Et(std::mem::take(&mut et)));
                i += 1;
                continue;
            }
            while let Some(r) = m.strip_prefix('!') {
                neg = !neg;
                m = r;
            }
            if m.is_empty() {
                i += 1;
                continue;
            }
            let c = if m == "{" {
                let fin = mots[i..].iter().position(|x| x == "}").map_or(mots.len(), |k| i + k);
                let c = critere(&mots[i + 1..fin], var, &self.1);
                i = fin;
                c
            } else {
                self.cherche(m)
            };
            et.push(if std::mem::take(&mut neg) { Cond::Non(Box::new(c)) } else { c });
            i += 1;
        }
        ou.push(Cond::Et(et));
        Cond::Ou(ou)
    }
}
fn mot_acl(n: &str) -> String {
    n.chars().filter(|c| c.is_ascii_alphanumeric() || "-_.:".contains(*c)).take(60).collect()
}
/// Sépare une action de sa condition.
fn couper(mots: &[String]) -> (&[String], Option<(bool, &[String])>) {
    match mots.iter().position(|m| m == "if" || m == "unless") {
        Some(i) => (&mots[..i], Some((mots[i] == "unless", &mots[i + 1..]))),
        None => (mots, None),
    }
}

#[derive(Default)]
struct Global {
    sans_verif: bool,
    bind: Vec<String>,
    serveur: Vec<String>,
    dossier_crt: String,
    dossier_ca: String,
}

#[derive(Default)]
struct Lecteur {
    points: Vec<Point>,
    vus: HashSet<(usize, String)>,
    global: Global,
    /// Variables posées d'après un compte reconnu.
    vars: HashSet<String>,
    /// Fichiers de certificats : chemin complet, puis nom donné sur la cible.
    certs: Vec<(String, String)>,
}

/// Réglages d'un proxy, `defaults` compris.
#[derive(Default)]
struct Proxy {
    http: bool,
    mode_autre: bool,
    actif: bool,
    ecoutes: Vec<Ecoute>,
    /// Réglages qui attendent l'adresse du client dans un en-tête PROXY.
    entete_proxy: Vec<&'static str>,
    /// Destination des demandes qui n'a pas pu être reprise.
    perdue: Option<&'static str>,
    binds: usize,
    regles: Vec<Regle>,
    defaut: Option<String>,
    xff: Option<Xff>,
    delais: Delais,
    max_conn: Option<u64>,
    debit: Option<u64>,
    methode: Option<Methode>,
    httpchk: bool,
    /// Autre test de santé demandé : le dernier cité, `httpchk` compris, est le seul à servir.
    autre_chk: Option<String>,
    /// Dialogue décrit par des lignes `tcp-check`.
    dialogue: bool,
    sonde: Option<SondeHttp>,
    secours_ensemble: bool,
    cookie: Option<Persistance>,
    table: Option<u64>,
    stick_src: bool,
    ip_client: bool,
    defaut_serveur: Vec<String>,
    serveurs: Vec<(usize, Vec<String>, bool)>,
    stats: bool,
    /// Statistiques demandées par la section elle-même, pas seulement par `defaults`.
    stats_ici: bool,
    stats_uri: Option<String>,
    stats_auth: Option<usize>,
    marques: Vec<Marque>,
}

fn sonde_http() -> SondeHttp {
    SondeHttp { methode: "OPTIONS".into(), uri: "/".into(), http11: false, hote: None, attendu: Attendu::Succes }
}

impl Lecteur {
    fn dire(&mut self, n: usize, sev: &'static str, msg: impl Into<String>) {
        let msg = msg.into();
        // Une section `defaults` est relue pour chaque proxy qui en hérite.
        if self.vus.insert((n, msg.clone())) {
            self.points.push(point(sev, format!("ligne {n}"), msg));
        }
    }
    fn sections(&mut self, texte: &str) -> Vec<Section> {
        let mut o: Vec<Section> = vec![];
        // Blocs conditionnels : (ligne de départ, branche lue, décidable).
        let mut blocs: Vec<(usize, bool, bool, bool)> = vec![];
        // Une section ouverte dans un bloc laissé de côté n'est pas publiée : ses règles non plus.
        let mut section_perdue = false;
        // Section ouverte ou non selon la machine d'origine : la suite du bloc n'a pas de propriétaire connu.
        let (mut doute, mut dit) = (false, false);
        for (i, l) in texte.lines().enumerate() {
            let n = i + 1;
            let Ok((mots, var, defaut)) = decouper(l) else {
                self.dire(n, "manual", "Ligne illisible (guillemet ou séquence incomplète), non reprise.");
                if ligne_auth(l) {
                    garder_auth(&mut o, n, l);
                }
                continue;
            };
            let Some(m) = mots.first().map(String::as_str) else { continue };
            match m {
                ".if" => {
                    let v = match mots.get(1..).unwrap_or(&[]) {
                        [x] if x == "1" || x == "true" => Some(true),
                        [x] if x == "0" || x == "false" => Some(false),
                        _ => None,
                    };
                    if v.is_none() {
                        self.dire(n, "manual", "Bloc .if dont la condition dépend de la machine d'origine : toutes ses lignes sont laissées de côté. Garder la bonne branche, puis convertir à nouveau.");
                    }
                    blocs.push((n, v == Some(true), v.is_some(), v == Some(true)));
                    continue;
                }
                ".elif" | ".else" => {
                    if let Some(b) = blocs.last_mut() {
                        let suite = m == ".else" || mots.get(1).is_some_and(|x| x == "1" || x == "true");
                        let connue = m == ".else" || mots.get(1).is_some_and(|x| ["0", "1", "true", "false"].contains(&x.as_str())) && mots.len() == 2;
                        b.2 &= connue || b.3;
                        b.1 = b.2 && !b.3 && suite;
                        b.3 |= b.1;
                        if !b.2 {
                            let d = b.0;
                            self.dire(d, "manual", "Bloc .if dont la condition dépend de la machine d'origine : lignes laissées de côté. Garder la bonne branche, puis convertir à nouveau.");
                        }
                    }
                    continue;
                }
                ".endif" => {
                    blocs.pop();
                    continue;
                }
                ".diag" | ".notice" | ".warning" | ".alert" => continue,
                _ => {}
            }
            if blocs.iter().any(|b| !b.1) {
                if SECTIONS.contains(&m) || AUTRES_SECTIONS.contains(&m) {
                    section_perdue = true;
                    if blocs.iter().any(|b| !b.2) {
                        (doute, dit) = (true, false);
                    }
                }
                if blocs.iter().any(|b| !b.2) && !section_perdue && ligne_auth(l) {
                    garder_auth(&mut o, n, l);
                }
                continue;
            }
            section_perdue = false;
            if doute && !SECTIONS.contains(&m) && !AUTRES_SECTIONS.contains(&m) {
                if !std::mem::replace(&mut dit, true) {
                    self.dire(n, "manual", "Section ouverte dans un bloc .if dont la condition dépend de la machine d'origine : on ne sait pas à quelle section appartiennent les lignes qui suivent ce bloc. Elles sont laissées de côté jusqu'à la section suivante. Garder la bonne branche, puis convertir à nouveau.");
                }
                // Elles protègent peut-être la section d'avant.
                if ligne_auth(l) {
                    garder_auth(&mut o, n, l);
                }
                continue;
            }
            doute = false;
            if var {
                self.dire(n, "manual", format!("Variable d'environnement sans valeur connue : remplacée par {PLACE_A}, ou condition laissée de côté."));
            }
            if defaut {
                self.dire(n, "verify", "Variable d'environnement : la valeur par défaut écrite dans la conf est utilisée.");
            }
            if SECTIONS.contains(&m) || AUTRES_SECTIONS.contains(&m) {
                let de = mots.iter().position(|x| x == "from").and_then(|i| mots.get(i + 1)).cloned();
                let nom = mots.get(1).filter(|x| *x != "from").cloned().unwrap_or_default();
                let genre = m.to_string();
                match m {
                    "userlist" => self.dire(n, "verify", "Comptes (userlist) non repris : les recréer à la main."),
                    "peers" => self.dire(n, "verify", "Partage des tables entre répartiteurs (peers) non repris."),
                    x if AUTRES_SECTIONS.contains(&x) => self.dire(n, "verify", format!("Section {x} non reprise.")),
                    "frontend" | "listen" if mots.len() > 2 && de.is_none() => self.dire(n, "manual", "Adresse d'écoute sur la ligne de section : forme ancienne non reprise. La déplacer sur une ligne bind."),
                    _ => {}
                }
                o.push(Section { genre, nom, de, n, lignes: vec![] });
            } else if let Some(s) = o.last_mut() {
                // Le contenu d'une section ignorée (comptes, clés) n'est ni gardé ni cité.
                if SECTIONS.contains(&s.genre.as_str()) {
                    s.lignes.push(Ligne { n, mots, var });
                }
            } else {
                self.dire(n, "verify", format!("« {} » hors de toute section, non repris.", mot_cle(m)));
            }
        }
        for b in blocs {
            self.dire(b.0, "manual", "Bloc .if sans .endif : les lignes qui suivent ne sont pas lues.");
        }
        o
    }

    fn lire_global(&mut self, s: &Section) {
        for l in &s.lignes {
            match l.mots[0].as_str() {
                "ssl-server-verify" => {
                    self.global.sans_verif = l.mots.get(1).is_some_and(|x| x == "none");
                    if self.global.sans_verif {
                        self.dire(l.n, "verify", "La source ne vérifie pas les certificats des serveurs, sauf demande contraire : repris tel quel.");
                    }
                }
                "ssl-default-bind-options" => self.global.bind.extend(l.mots[1..].iter().cloned()),
                "ssl-default-server-options" => self.global.serveur.extend(l.mots[1..].iter().cloned()),
                "ssl-default-bind-ciphers" | "ssl-default-bind-ciphersuites" | "ssl-default-bind-curves" | "ssl-default-server-ciphers" | "ssl-default-server-ciphersuites" => {
                    self.dire(l.n, "verify", "Liste de chiffrements TLS non reprise : celle de la cible s'applique.")
                }
                // Les certificats sont cités par leur nom, jamais par leur chemin.
                "crt-base" => self.global.dossier_crt = l.mots.get(1).cloned().unwrap_or_default(),
                "ca-base" => self.global.dossier_ca = l.mots.get(1).cloned().unwrap_or_default(),
                "key-base" => {}
                "lua-load" | "lua-load-per-thread" => self.dire(l.n, "manual", "Script Lua non repris : vérifier s'il protège un service."),
                "setenv" | "presetenv" | "resetenv" | "unsetenv" => self.dire(l.n, "verify", "Variable d'environnement définie dans la conf : valeur non lue."),
                "maxconn" => self.dire(l.n, "info", "Limite globale de connexions sans objet sur la cible."),
                "log" | "log-tag" | "log-send-hostname" | "chroot" | "user" | "group" | "uid" | "gid" | "daemon" | "nbthread" | "nbproc" | "cpu-map" | "cpu-policy" | "pidfile" | "master-worker" | "node" | "description"
                | "spread-checks" | "ulimit-n" | "server-state-file" | "server-state-base" | "stats" | "hard-stop-after" | "ssl-dh-param-file" | "ssl-load-extra-files" | "expose-fd" | "default-path" | "localpeer"
                | "external-check" | "insecure-fork-wanted" | "zero-warning" | "h1-case-adjust" | "h1-case-adjust-file" => {
                    self.dire(l.n, "info", format!("« {} » : réglage de la machine d'origine, sans objet sur la cible.", l.mots[0]))
                }
                m if m.starts_with("tune.") => self.dire(l.n, "info", "« tune » : réglage de la machine d'origine, sans objet sur la cible."),
                m => {
                    let m = mot_cle(m).to_string();
                    self.dire(l.n, "verify", format!("« {m} » (global) non repris."))
                }
            }
        }
    }

    /// Nom d'un certificat sur la cible : deux fichiers de même nom dans deux dossiers restent distincts.
    fn certificat(&mut self, n: usize, chemin: &str, ca: bool) -> String {
        let b = base(chemin);
        if b == PLACE_A {
            return b;
        }
        let dossier = if ca { &self.global.dossier_ca } else { &self.global.dossier_crt };
        let entier = if dossier.is_empty() || chemin.starts_with(['/', '@']) { chemin.to_string() } else { format!("{}/{chemin}", dossier.trim_end_matches('/')) };
        if let Some(x) = self.certs.iter().find(|x| x.0 == entier) {
            return x.1.clone();
        }
        let propre = |s: &str| s.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' }).collect::<String>();
        let (mut nom, mut i) = (b.clone(), 2);
        while self.certs.iter().any(|x| propre(&x.1) == propre(&nom)) {
            nom = format!("{b}_{i}");
            i += 1;
        }
        if nom != b {
            self.dire(n, "verify", format!("Un autre fichier de certificat porte le même nom dans un autre dossier : celui de cette ligne devient « {} ». Importer le bon fichier sous ce nom.", mot_acl(&nom)));
        }
        self.certs.push((entier, nom.clone()));
        nom
    }
    fn versions_sures(&mut self, n: usize, opts: &[(String, String)]) -> Versions {
        let v = Self::versions(opts);
        if v.0.contains(&true) {
            return v;
        }
        self.dire(n, "manual", "Versions TLS contradictoires : la source n'en permet aucune. TLS 1.2 et 1.3 sont écrits, à vérifier.");
        Versions::entre(2, 3)
    }

    /// Versions TLS : `(minimum, maximum)` puis versions retirées une à une.
    fn versions(opts: &[(String, String)]) -> Versions {
        let (mut min, mut max, mut hors) = (2, 3, [false; 4]);
        for (k, v) in opts {
            match k.as_str() {
                "ssl-min-ver" => min = version(v).unwrap_or(min),
                "ssl-max-ver" => max = version(v).unwrap_or(max),
                _ => {
                    let i = match k.rsplit("tlsv1").next() {
                        Some("0") => 0,
                        Some("1") => 1,
                        Some("2") => 2,
                        Some("3") => 3,
                        _ => continue,
                    };
                    if k.starts_with("force-") {
                        (min, max) = (i, i);
                    } else if k.starts_with("no-") {
                        hors[i] = true;
                    }
                }
            }
        }
        let mut v = Versions::entre(min, max);
        for (v, h) in v.0.iter_mut().zip(hors) {
            *v &= !h;
        }
        v
    }

    fn bind(&mut self, p: &mut Proxy, l: &Ligne) {
        p.binds += 1;
        const AVEC: &[&str] = &[
            "alpn", "backlog", "curves", "ecdhe", "id", "interface", "level", "maxconn", "mss", "name", "namespace", "nice", "npn", "process", "proto", "thread", "shards", "tcp-ut", "tls-ticket-keys", "uid", "gid", "user",
            "group", "mode", "ca-sign-file", "ca-sign-pass", "crt-ignore-err", "ca-ignore-err", "ca-verify-file", "sigalgs", "client-sigalgs", "guid-prefix", "severity-output", "cc", "idle-ping", "label", "default-crt", "ocsp-update",
        ];
        const SANS: &[&str] = &["defer-accept", "expose-fd", "tfo", "transparent", "v4v6", "v6only", "generate-certificates", "prefer-client-ciphers", "allow-0rtt", "no-tls-tickets", "no-sslv3", "ssl", "strict-sni", "accept-proxy", "quic-force-retry", "no-alpn", "no-strict-sni", "tls-tickets"];
        let mut args: Vec<String> = self.global.bind.clone();
        args.extend(l.mots.iter().skip(2).cloned());
        let mut verif_inconnue = false;
        let (mut tls, mut proxy, mut certs, mut ca, mut verif, mut strict, mut vers, mut resync) = (false, false, vec![], None, VerifClient::Aucune, false, vec![], false);
        let mut i = 0;
        while i < args.len() {
            let (k, v) = (args[i].clone(), args.get(i + 1).cloned().unwrap_or_default());
            let mut deux = false;
            match k.as_str() {
                "ssl" => tls = true,
                "accept-proxy" => {
                    proxy = true;
                    p.entete_proxy.push("accept-proxy");
                }
                "accept-netscaler-cip" => {
                    (deux, proxy) = (true, true);
                    p.entete_proxy.push("accept-netscaler-cip");
                }
                "strict-sni" => strict = true,
                "no-strict-sni" => strict = false,
                "crt" | "default-crt" => {
                    deux = true;
                    if v.ends_with('/') {
                        self.dire(l.n, "manual", "Dossier de certificats : son contenu n'est pas connu. Ajouter chaque certificat et son nom à la main.");
                    } else {
                        if !v.contains('.') {
                            self.dire(l.n, "manual", "Certificat sans extension : si c'est un dossier, ajouter chaque certificat à la main.");
                        }
                        let c = self.certificat(l.n, &v, false);
                        if k == "default-crt" { certs.insert(0, c) } else { certs.push(c) }
                    }
                }
                "crt-list" => {
                    deux = true;
                    self.dire(l.n, "manual", "Liste de certificats (crt-list) non lue : ajouter chaque certificat, ses noms et ses options à la main.");
                }
                "ca-file" => (deux, ca) = (true, Some(self.certificat(l.n, &v, true))),
                "interface" | "namespace" => {
                    deux = true;
                    self.dire(l.n, "manual", format!("ACCÈS ÉLARGI : écoute limitée par « {k} » dans la source, non repris. Le service répond partout où son adresse est joignable."));
                }
                "crl-file" => {
                    deux = true;
                    self.dire(l.n, "manual", "ACCÈS ÉLARGI : liste de révocation (crl-file) non reprise, un certificat client révoqué serait accepté.");
                }
                "verify" => {
                    deux = true;
                    verif_inconnue = !matches!(v.as_str(), "none" | "optional" | "required");
                    verif = match v.as_str() {
                        "none" => VerifClient::Aucune,
                        "optional" => VerifClient::Optionnelle,
                        _ => VerifClient::Exigee,
                    };
                }
                "ciphers" | "ciphersuites" => {
                    deux = true;
                    self.dire(l.n, "verify", "Liste de chiffrements TLS non reprise : celle de la cible s'applique.");
                }
                "ssl-min-ver" | "ssl-max-ver" => {
                    deux = true;
                    vers.push((k.clone(), v.clone()));
                }
                "alpn" | "npn" => {
                    deux = true;
                    if v.contains("h2") {
                        self.dire(l.n, "verify", "HTTP/2 côté client non repris : le service répond en HTTP/1.1.");
                    }
                }
                "maxconn" => {
                    deux = true;
                    self.dire(l.n, "verify", "Limite de connexions propre à une écoute non reprise.");
                }
                "ca-ignore-err" | "crt-ignore-err" => {
                    deux = true;
                    self.dire(l.n, "verify", format!("« {k} » non repris : la cible refuse ces certificats clients."));
                }
                x if x.starts_with("no-tlsv1") || x.starts_with("force-tlsv1") => vers.push((k.clone(), String::new())),
                x if AVEC.contains(&x) => {
                    deux = true;
                    self.dire(l.n, "info", format!("bind : « {k} » non repris."));
                }
                x if SANS.contains(&x) => {
                    if !x.starts_with("no-") {
                        self.dire(l.n, "info", format!("bind : « {k} » non repris."));
                    }
                }
                // Après un mot inconnu, la suite peut être sa valeur : elle n'est pas citée.
                _ if !resync => {
                    resync = true;
                    self.dire(l.n, "verify", format!("bind : paramètre « {} » non repris.", mot_cle(&k)));
                }
                _ => {}
            }
            i += 1 + usize::from(deux);
        }
        if tls {
            if certs.is_empty() {
                certs.push(PLACE_A.into());
            }
            if verif_inconnue {
                // Sans autorité connue, le service est bloqué : un certificat était peut-être exigé.
                ca = None;
                self.dire(l.n, "manual", "Contrôle du certificat client (verify) de valeur inconnue : traité comme obligatoire.");
            } else if ca.is_none() && verif != VerifClient::Aucune {
                self.dire(l.n, "manual", "Certificat client vérifié, mais autorité (ca-file) absente de la ligne : à saisir.");
            }
        }
        let versions = self.versions_sures(l.n, if tls { &vers } else { &[] });
        let tls = tls.then_some(TlsClient { certs, versions, sni_strict: strict, verif, ca });
        for a in l.mots.get(1).map_or("", String::as_str).split(',') {
            if ["unix@", "abns@", "abnsx@", "fd@", "sockpair@", "quic4@", "quic6@", "udp@", "udp4@", "udp6@", "rhttp@", "mptcp"].iter().any(|x| a.starts_with(x)) || a.starts_with('/') {
                self.dire(l.n, "manual", "Écoute sur une socket locale, QUIC ou UDP : non reprise.");
                continue;
            }
            let a = a.trim_start_matches("ipv4@").trim_start_matches("ipv6@");
            let Some((ip, ports)) = a.rsplit_once(':') else {
                self.dire(l.n, "manual", "Écoute sans port : non reprise.");
                continue;
            };
            let ip = ip.trim_start_matches('[').trim_end_matches(']');
            let (d, f) = ports.split_once('-').unwrap_or((ports, ports));
            // « +10 » se lirait comme un nombre.
            let (Some(d), Some(f)) = (port_fixe(d), port_fixe(f)) else {
                self.dire(l.n, "manual", "Port d'écoute illisible : écoute non reprise.");
                continue;
            };
            if d == 0 || f < d || f - d >= MAX_PORTS {
                self.dire(l.n, "manual", format!("Plage de ports vide ou de plus de {MAX_PORTS} ports : écoute non reprise."));
                continue;
            }
            let adresse = match ip {
                "" | "*" | "0.0.0.0" | "::" => None,
                // Publier une écoute locale l'ouvrirait au réseau.
                x if x.starts_with("127.") || x == "::1" || x == "localhost" => {
                    self.dire(l.n, "verify", "Écoute réservée à la machine d'origine : non publiée.");
                    continue;
                }
                x if ip_ou_reseau(x) && !x.contains('/') => Some(x.to_string()),
                _ => Some(PLACE_A.into()),
            };
            if adresse.as_deref() == Some(PLACE_A) && !l.var {
                self.dire(l.n, "manual", format!("Adresse d'écoute donnée par un nom : à saisir à la place de {PLACE_A}."));
            }
            for port in d..=f {
                p.ecoutes.push(Ecoute { lieu: format!("ligne {}", l.n), adresse: adresse.clone(), port, tls: tls.clone(), proxy });
            }
        }
    }

    fn redirection(&mut self, n: usize, mots: &[String]) -> Action {
        let (mut but, mut code, mut sans_requete, mut i) = (None, 302, false, 0);
        while i < mots.len() {
            let v = mots.get(i + 1).cloned().unwrap_or_default();
            let mut deux = true;
            match mots[i].as_str() {
                "scheme" if v == "http" || v == "https" => but = Some(But::Schema(v)),
                "prefix" | "location" => {
                    let val = if url_secrete(&v) { Valeur::Perdue("adresse qui porte un identifiant".into()) } else { valeur(&v) };
                    but = Some(if mots[i] == "prefix" { But::Prefixe(val) } else { But::Lieu(val) });
                }
                "code" => code = v.parse().ok().filter(|c| [301, 302, 303, 307, 308].contains(c)).unwrap_or(302),
                "drop-query" => (deux, sans_requete) = (false, true),
                "set-cookie" | "set-cookie-fmt" | "clear-cookie" => self.dire(n, "verify", "Cookie posé par une redirection : non repris."),
                x => {
                    deux = false;
                    let x = mot_cle(x).to_string();
                    self.dire(n, "verify", format!("Redirection : « {x} » non repris."));
                }
            }
            i += 1 + usize::from(deux);
        }
        match but {
            Some(but) => Action::Rediriger(Redirection { but, code, sans_requete }),
            None => Action::Autre { quoi: "redirect".into(), acces: false },
        }
    }

    /// Règles `http-request`, `http-response` et `tcp-request`.
    fn regle(&mut self, acls: &Acls, l: &Ligne) -> Option<Regle> {
        let m = &l.mots;
        let famille = m[0].as_str();
        let (debut, bloc) = match (famille, m.get(1).map(String::as_str)) {
            ("tcp-request", Some("connection")) => (2, 0),
            ("tcp-request", Some("session")) => (2, 1),
            ("tcp-request", Some("content")) => (2, 2),
            ("tcp-request", Some("inspect-delay")) => {
                self.dire(l.n, "info", "Délai d'inspection (inspect-delay) sans objet sur la cible.");
                return None;
            }
            ("http-request", _) => (1, 4),
            ("http-response", _) => (1, 5),
            ("redirect", _) => (0, 7),
            _ => (1, 5),
        };
        let (act, cond) = couper(&m[debut.min(m.len())..]);
        let mot = act.first().map(String::as_str).unwrap_or("");
        let nom = if debut == 0 { "redirect".to_string() } else { format!("{} {}", m[..debut].join(" "), mot_cle(mot.split('(').next().unwrap_or(""))) };
        let reponse = matches!(famille, "http-response" | "http-after-response" | "tcp-response");
        let entete = |op| {
            let n = act.get(1).cloned().unwrap_or_default();
            let val = match valeur(act.get(2).map_or("", String::as_str)) {
                _ if op == Op::Supprimer => Valeur::Connue(vec![]),
                _ if l.var => Valeur::Perdue("variable d'environnement".into()),
                Valeur::Connue(v) if valeur_entete_secrete(act.get(2).map_or("", String::as_str)) || v.iter().any(|m| matches!(m, Morceau::Texte(_) if entete_secret(&n))) => Valeur::Perdue("elle peut contenir un secret".into()),
                v => v,
            };
            Action::Entete(Entete { reponse, op, nom: n, valeur: val })
        };
        let refus = |defaut| {
            let code = act.iter().position(|x| x == "status" || x == "deny_status").and_then(|i| act.get(i + 1)).and_then(|x| x.parse().ok());
            Action::Refus(code.or(defaut))
        };
        let autre = |acces| {
            let vise = act.get(1).filter(|x| matches!(mot, "replace-header" | "replace-value") && super::nom_entete(x)).map_or(String::new(), |x| format!(" {x}"));
            Action::Autre { quoi: format!("{nom}{vise}"), acces }
        };
        let action = match (reponse, mot) {
            (_, "redirect") => self.redirection(l.n, &act[1..]),
            (false, "auth") if famille == "http-request" => Action::Auth,
            (false, "deny") => refus(Some(403)),
            (false, "tarpit") => refus(Some(500)),
            (false, "reject" | "silent-drop") => Action::Refus(None),
            (_, "allow" | "accept") => Action::Autoriser,
            (false, "expect-proxy" | "expect-netscaler-cip") => autre(false),
            (_, "set-header") if famille != "http-after-response" => entete(Op::Remplacer),
            (_, "add-header") if famille != "http-after-response" => entete(Op::Ajouter),
            (_, "del-header") if famille != "http-after-response" && act.len() == 2 => entete(Op::Supprimer),
            (_, "set-var" | "set-var-fmt" | "unset-var" | "capture" | "set-log-level" | "set-nice" | "set-tos" | "set-mark" | "set-fc-tos" | "set-fc-mark" | "set-priority-class" | "set-priority-offset" | "cache-use" | "cache-store"
            | "early-hint" | "disable-l7-retry" | "do-log" | "set-timeout" | "set-bandwidth-limit" | "replace-header" | "replace-value" | "set-path" | "set-pathq" | "set-uri" | "set-query" | "replace-path" | "replace-pathq"
            | "replace-uri" | "set-method" | "set-status" | "set-map" | "del-map" | "set-header" | "add-header" | "del-header" | "do-resolve" | "set-dst" | "set-dst-port" | "send-spoe-group" | "add-headers" | "set-headers") => autre(mot == "send-spoe-group" || !reponse && matches!(mot, "del-header" | "replace-header" | "replace-value")),
            _ if debut == 0 => self.redirection(l.n, act),
            // Une action inconnue protège peut-être le service : elle est traitée comme telle.
            _ => autre(true),
        };
        let cond = match cond {
            None => Cond::Vrai,
            Some((non, c)) => {
                let c = acls.condition(c, l.var);
                if non { Cond::Non(Box::new(c)) } else { c }
            }
        };
        Some(Regle { ligne: l.n, nom, bloc, cond, action, ecrite: false, marques: vec![] })
    }

    fn option(&mut self, p: &mut Proxy, l: &Ligne, neg: bool) {
        let m = &l.mots;
        let o = m.get(1).map_or("", String::as_str);
        match o {
            "forwardfor" => {
                let mut x = Xff::default();
                let mut i = 2;
                while i < m.len() && !neg {
                    match m[i].as_str() {
                        "header" => x.entete = m.get(i + 1).cloned(),
                        "except" => self.dire(l.n, "verify", "option forwardfor : exception d'adresses non reprise, l'en-tête est toujours ajouté."),
                        "if-none" => {
                            self.dire(l.n, "verify", "option forwardfor if-none non repris : l'en-tête est toujours ajouté.");
                            i += 1;
                            continue;
                        }
                        _ => {}
                    }
                    i += 2;
                }
                p.xff = (!neg).then_some(x);
            }
            "httpchk" => {
                p.httpchk = !neg;
                if !neg {
                    p.autre_chk = None;
                }
                let a = &m[2..];
                if neg || a.is_empty() {
                    return;
                }
                let mut s = p.sonde.take().unwrap_or_else(sonde_http);
                match a {
                    [u] => s.uri = u.clone(),
                    [me, u, ..] => {
                        (s.methode, s.uri) = (me.clone(), u.clone());
                        s.http11 = a.get(2).is_some_and(|v| v.starts_with("HTTP/1.1"));
                    }
                    [] => {}
                }
                if a.len() > 3 || a.get(2).is_some_and(|v| v.contains('\n')) {
                    self.dire(l.n, "verify", "Test de santé : en-têtes ajoutés sur la ligne option httpchk non repris.");
                }
                self.uri_sonde(l.n, &mut s);
                p.sonde = Some(s);
            }
            "allbackups" => p.secours_ensemble = !neg,
            "mysql-check" | "pgsql-check" | "redis-check" | "smtpchk" | "ldap-check" | "ssl-hello-chk" | "external-check" | "tcp-check" | "spop-check" => {
                if !neg {
                    (p.httpchk, p.autre_chk) = (false, Some(o.into()));
                } else if p.autre_chk.as_deref() == Some(o) {
                    p.autre_chk = None;
                }
            }
            "transparent" | "http_proxy" if !neg => {
                p.perdue = Some(if o == "transparent" { "option transparent" } else { "option http_proxy" });
                self.dire(l.n, "manual", format!("« option {o} » non repris."))
            }
            "httplog" | "tcplog" | "httpslog" | "dontlognull" | "dontlog-normal" | "log-separate-errors" | "log-health-checks" | "logasap" | "clitcpka" | "srvtcpka" | "tcpka" | "splice-auto" | "splice-request" | "splice-response"
            | "contstats" | "socket-stats" | "tcp-smart-accept" | "tcp-smart-connect" | "http-keep-alive" | "http-server-close" | "httpclose" | "forceclose" | "http-no-delay" | "prefer-last-server" | "http-use-htx" | "nolinger" => {
                self.dire(l.n, "info", format!("« option {o} » non repris."))
            }
            x => {
                let x = mot_cle(x).to_string();
                self.dire(l.n, "verify", format!("« option {x} » non repris."))
            }
        }
    }
    fn uri_sonde(&mut self, n: usize, s: &mut SondeHttp) {
        if url_secrete(&s.uri) || s.uri.contains(char::is_control) {
            s.uri = s.uri.split(['?', '\r', '\n']).next().unwrap_or("/").into();
            self.dire(n, "manual", "Test de santé : la chaîne de requête peut contenir un secret, elle est à remettre à la main.");
        }
    }
    fn http_check(&mut self, p: &mut Proxy, l: &Ligne) {
        let m = &l.mots;
        let mut s = p.sonde.clone().unwrap_or_else(sonde_http);
        match m.get(1).map(String::as_str) {
            Some("send") => {
                let mut i = 2;
                while i < m.len() {
                    let v = m.get(i + 1).cloned().unwrap_or_default();
                    match m[i].as_str() {
                        "meth" => s.methode = v,
                        "uri" => s.uri = v,
                        "ver" => s.http11 = v.starts_with("HTTP/1.1"),
                        "hdr" => {
                            let x = m.get(i + 2).cloned().unwrap_or_default();
                            if v.eq_ignore_ascii_case("host") && !x.contains(|c: char| c.is_control() || c == '%') {
                                s.hote = Some(x);
                            } else {
                                self.dire(l.n, "manual", "Test de santé : en-tête ajouté non repris (il peut contenir un secret).");
                            }
                            i += 1;
                        }
                        _ => self.dire(l.n, "manual", "Test de santé : corps ou valeur calculée non repris."),
                    }
                    i += 2;
                }
                self.uri_sonde(l.n, &mut s);
            }
            Some("expect") => {
                let mut a: Vec<&str> = m[2..].iter().map(String::as_str).collect();
                while matches!(a.first(), Some(&"min-recv" | &"comment" | &"ok-status" | &"error-status" | &"tout-status" | &"on-success" | &"on-error" | &"status-code")) {
                    a.drain(..2.min(a.len()));
                }
                let bornes = |v: &str| v.split(',').map(|x| {
                    let (a, b) = x.split_once('-').unwrap_or((x, x));
                    Some((a.parse().ok()?, b.parse().ok()?))
                }).collect::<Option<Vec<(u16, u16)>>>();
                s.attendu = match a[..] {
                    ["status", v, ..] => bornes(v).map_or(Attendu::Perdu, Attendu::Statuts),
                    ["string", v, ..] if !v.contains(char::is_control) => Attendu::Texte(v.into()),
                    ["rstring", v, ..] if !v.contains(char::is_control) => Attendu::Motif(v.into()),
                    _ => Attendu::Perdu,
                };
                if s.attendu == Attendu::Perdu {
                    self.dire(l.n, "verify", "Test de santé : réponse attendue non reprise, toute réponse HTTP est acceptée.");
                }
            }
            _ => {
                self.dire(l.n, "verify", "Test de santé : étape http-check non reprise.");
                return;
            }
        }
        p.sonde = Some(s);
    }

    /// Applique une ligne de proxy. `front`, `back` : rôles de la section qui en hérite.
    fn appliquer(&mut self, p: &mut Proxy, l: &Ligne, acls: &Acls, front: bool, back: bool, noms: &HashSet<String>) {
        let mut m = l.mots.clone();
        let neg = m.len() > 1 && (m[0] == "no" || m[0] == "default");
        if neg {
            m.remove(0);
        }
        let l = &Ligne { n: l.n, mots: m, var: l.var };
        let m = &l.mots;
        let a = |i: usize| m.get(i).map_or("", String::as_str);
        match a(0) {
            "acl" => {}
            "mode" => {
                p.http = a(1) == "http";
                p.mode_autre = !matches!(a(1), "http" | "tcp");
            }
            "bind" if front => self.bind(p, l),
            "disabled" => p.actif = false,
            "enabled" => p.actif = true,
            // Ancienne forme de http-request deny, évaluée avant lui.
            "block" => {
                let mots = ["http-request", "deny"].iter().map(|x| x.to_string()).chain(m[1..].iter().cloned()).collect();
                let r = self.regle(acls, &Ligne { n: l.n, mots, var: l.var });
                p.regles.extend(r.map(|r| Regle { nom: "block".into(), bloc: 3, ..r }));
            }
            "use-server" => self.dire(l.n, "manual", "Choix d'un serveur par règle (use-server) non repris : ces demandes sont réparties entre tous les serveurs."),
            x if (x.starts_with("req") || x.starts_with("rsp")) && ["deny", "tarpit", "del", "rep", "add", "allow", "pass"].iter().any(|s| x.ends_with(s)) => {
                if x.ends_with("deny") || x.ends_with("tarpit") {
                    self.dire(l.n, "manual", format!("ACCÈS ÉLARGI : refus « {x} » (ancienne forme) non repris. À refaire à la main."));
                } else if x.starts_with("req") && (x.ends_with("del") || x.ends_with("rep")) {
                    self.dire(l.n, "manual", format!("« {x} » (ancienne forme) non repris : un client peut imposer lui-même l'en-tête ou l'adresse que la source corrigeait."));
                } else {
                    self.dire(l.n, "verify", format!("« {x} » (ancienne forme) non repris."));
                }
            }
            "http-request" | "http-response" | "tcp-request" | "redirect" | "http-after-response" | "tcp-response" => p.regles.extend(self.regle(acls, l)),
            "use_backend" if front => {
                let (act, cond) = couper(&m[1..]);
                let cond = match cond {
                    None => Cond::Vrai,
                    Some((non, c)) => {
                        let c = acls.condition(c, l.var);
                        if non { Cond::Non(Box::new(c)) } else { c }
                    }
                };
                let but = act.first().cloned().unwrap_or_default();
                let action = if noms.contains(&but) {
                    Action::Pool(but)
                } else {
                    self.dire(l.n, "manual", "use_backend vers un nom calculé ou absent de la conf : ces demandes suivent les règles suivantes, puis le pool par défaut.");
                    p.perdue = Some("use_backend");
                    Action::Autre { quoi: "use_backend".into(), acces: false }
                };
                p.regles.push(Regle { ligne: l.n, nom: "use_backend".into(), bloc: 8, cond, action, ecrite: false, marques: vec![] });
            }
            "default_backend" => {
                if front {
                    p.perdue = None;
                    if !noms.contains(a(1)) {
                        p.perdue = Some("default_backend");
                        self.dire(l.n, "manual", "default_backend absent de la conf : le service refuse les demandes sans route.");
                    }
                    p.defaut = noms.contains(a(1)).then(|| a(1).into());
                }
            }
            "timeout" => {
                let Some(v) = duree(a(2)) else {
                    self.dire(l.n, "verify", "Délai illisible, non repris.");
                    return;
                };
                let v = if v == 0 { SANS_LIMITE } else { v };
                let d = &mut p.delais;
                match a(1) {
                    "client" => d.client = Some(v),
                    "server" => d.serveur = Some(v),
                    "connect" => d.connexion = Some(v),
                    "queue" => d.file = Some(v),
                    "http-request" => d.demande = Some(v),
                    "http-keep-alive" => d.inactif = Some(v),
                    "tunnel" => self.dire(l.n, "verify", "Délai des connexions longues (timeout tunnel, WebSocket) non repris : l'allonger à la main si le service en dépend."),
                    x => {
                        let x = mot_cle(x).to_string();
                        self.dire(l.n, "info", format!("« timeout {x} » non repris."))
                    }
                }
            }
            "option" => self.option(p, l, neg),
            "http-check" => self.http_check(p, l),
            "tcp-check" => p.dialogue = true,
            "maxconn" => p.max_conn = a(1).parse().ok(),
            "rate-limit" if a(1) == "sessions" => p.debit = a(2).parse().ok(),
            "balance" => {
                p.methode = Some(match a(1).split('(').next().unwrap_or("") {
                    "roundrobin" | "static-rr" => Methode::Tour,
                    "leastconn" => Methode::MoinsDeConnexions,
                    "source" => Methode::Source,
                    "uri" => Methode::Url,
                    "hdr" if a(1).eq_ignore_ascii_case("hdr(host)") => Methode::Hote,
                    x => Methode::Autre(mot_cle(x).into()),
                })
            }
            "hash-type" | "hash-balance-factor" => self.dire(l.n, "verify", format!("« {} » non repris.", a(0))),
            "cookie" => {
                if neg {
                    p.cookie = None;
                    return;
                }
                let a: Vec<&str> = m[2.min(m.len())..].iter().map(String::as_str).collect();
                let a_mot = |x: &str| a.contains(&x);
                if a_mot("prefix") || !(a_mot("insert") || a_mot("rewrite")) {
                    p.cookie = None;
                    marque(&mut p.marques, "manual", "Persistance par cookie ajouté devant celui de l'application (prefix) : non reprise, un client peut changer de serveur.");
                    return;
                }
                if ["maxidle", "maxlife", "domain", "attr", "dynamic", "preserve", "postonly"].iter().any(|x| a_mot(x)) {
                    self.dire(l.n, "verify", "Cookie de persistance : durée, domaine et autres options non repris.");
                }
                p.cookie = Some(Persistance::Cookie { nom: m.get(1).cloned().unwrap_or_default(), httponly: a_mot("httponly"), secure: a_mot("secure"), reecrit: a_mot("rewrite") });
            }
            "stick-table" => {
                // Sans « expire », ou avec 0, une entrée ne vieillit pas.
                p.table = m.iter().position(|x| x == "expire").and_then(|i| duree(a(i + 1))).filter(|v| *v > 0).or(Some(SANS_LIMITE));
                if m.iter().any(|x| x == "store") {
                    self.dire(l.n, "verify", "Compteurs de table (stick-table store) non repris : voir les règles qui s'en servent.");
                }
            }
            "stick" => {
                if a(1) == "on" && a(2) == "src" && m.len() == 3 {
                    p.stick_src = true;
                } else {
                    marque(&mut p.marques, "manual", "Persistance « stick » sur autre chose que l'adresse du client : non reprise, un client peut changer de serveur.");
                }
            }
            "default-server" => p.defaut_serveur.extend(m[1..].iter().cloned()),
            "server" if back => {
                let mut x = p.defaut_serveur.clone();
                x.splice(0..0, m[1..3.min(m.len())].iter().cloned());
                x.extend(m.iter().skip(3).cloned());
                p.serveurs.push((l.n, x, l.var));
            }
            "dispatch" => {
                p.perdue = Some("dispatch");
                self.dire(l.n, "manual", "Adresse unique des serveurs (dispatch) non reprise : les demandes sans autre route sont refusées. Créer un pool avec cette adresse et le rattacher au service.");
            }
            "server-template" => {
                p.perdue = Some("server-template");
                self.dire(l.n, "manual", "server-template : serveurs découverts par DNS, à créer à la main.");
            }
            "source" => {
                if let Some(i) = m.iter().position(|x| x == "usesrc") {
                    if matches!(a(i + 1), "client" | "clientip") {
                        p.ip_client = true;
                    } else {
                        marque(&mut p.marques, "manual", "Adresse présentée aux serveurs tirée de la demande (usesrc) : non reprise, l'adresse du client est perdue pour eux.");
                    }
                } else {
                    self.dire(l.n, "verify", "Adresse de sortie vers les serveurs (source) non reprise : la cible prend la sienne.");
                }
            }
            "stats" => {
                p.stats |= matches!(a(1), "enable" | "uri" | "auth" | "admin");
                match (a(1), a(2)) {
                    // La chaîne de requête est laissée : le chemin seul couvre au moins autant.
                    ("uri", u) => p.stats_uri = Some(if l.var { String::new() } else { u.split('?').next().unwrap_or("").into() }),
                    ("auth", _) | ("http-request", "auth") => p.stats_auth = Some(l.n),
                    _ => {}
                }
                self.dire(l.n, "verify", "Page de statistiques non reprise, compte compris.");
            }
            "filter" if matches!(a(1), "trace" | "compression" | "cache" | "opentracing" | "opentelemetry") => self.dire(l.n, "verify", format!("Filtre « {} » non repris.", a(1))),
            "filter" => {
                let x = mot_cle(a(1)).to_string();
                self.dire(l.n, "manual", format!("ACCÈS ÉLARGI : filtre « {x} » non repris, il protège peut-être le service."));
            }
            "compression" => self.dire(l.n, "verify", "Compression des réponses non reprise."),
            "retries" | "retry-on" => self.dire(l.n, "verify", "Nouvel essai vers un autre serveur non repris."),
            "errorfile" | "errorfiles" | "errorloc" | "errorloc302" | "errorloc303" | "monitor-uri" | "monitor" => self.dire(l.n, "verify", format!("« {} » non repris.", a(0))),
            "log" | "log-format" | "log-format-sd" | "log-tag" | "capture" | "declare" | "description" | "id" | "guid" | "backlog" | "fullconn" | "unique-id-format" | "unique-id-header" | "load-server-state-from-file" | "error-log-format"
            | "max-keep-alive-queue" | "http-reuse" | "email-alert" | "bind-process" | "clitcpka-cnt" | "clitcpka-idle" | "clitcpka-intvl" => self.dire(l.n, "info", format!("« {} » non repris.", a(0))),
            // Écrit au mauvais endroit : la source elle-même l'ignore.
            "bind" | "use_backend" | "server" => self.dire(l.n, "info", format!("« {} » sans effet dans cette section.", a(0))),
            x => {
                let x = mot_cle(x).to_string();
                self.dire(l.n, "verify", format!("« {x} » non repris."))
            }
        }
    }

    fn serveur(&mut self, n: usize, mots: &[String], var: bool) -> Option<(Membre, Sonde)> {
        const AVEC: &[&str] = &[
            "agent-addr", "agent-inter", "agent-port", "agent-send", "alpn", "check-alpn", "check-proto", "curves", "error-limit", "id", "init-addr", "init-state", "log-bufsize", "log-proto", "max-reuse", "minconn", "maxqueue", "namespace",
            "npn", "observe", "on-error", "on-marked-up", "on-marked-down", "pool-conn-name", "pool-low-conn", "pool-max-conn", "pool-purge-delay", "proto", "proxy-v2-options", "redir", "resolve-net", "resolve-opts", "resolve-prefer",
            "resolvers", "shard", "socks4", "tcp-ut", "track", "ws", "guid", "sigalgs", "client-sigalgs", "hash-key", "fastinter", "downinter", "check-pool-conn-name", "cc",
        ];
        const SANS: &[&str] = &["agent-check", "allow-0rtt", "check-send-proxy", "check-via-socks4", "check-reuse-pool", "non-stick", "stick", "tfo", "ssl-reuse", "tls-tickets", "strict-maxconn", "enabled", "send-proxy-v2-ssl", "send-proxy-v2-ssl-cn"];
        let nom = mots.first()?.clone();
        let adr = mots.get(1).cloned().unwrap_or_default();
        if ["unix@", "abns@", "fd@", "sockpair@", "quic4@", "quic6@", "rhttp@", "udp@"].iter().any(|x| adr.starts_with(x)) || adr.starts_with('/') {
            self.dire(n, "manual", "Serveur joint par une socket locale ou QUIC : non repris.");
            return None;
        }
        let adr = adr.trim_start_matches("ipv4@").trim_start_matches("ipv6@");
        let (h, port) = match adr.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') || h.ends_with(']') || chiffres(p) && !adr.contains("::") => (h, p),
            Some((h, p)) if chiffres(p) && h.parse::<std::net::Ipv6Addr>().is_ok() => (h, p),
            _ => (adr, ""),
        };
        let h = h.trim_start_matches('[').trim_end_matches(']');
        if h.is_empty() || h == "*" || h == "0.0.0.0" || h == "::" {
            self.dire(n, "manual", "Serveur transparent (adresse choisie par le client) : non repris.");
            return None;
        }
        let (mut decalage, mut fixe) = (None, None);
        if port.starts_with(['+', '-']) && chiffres(&port[1..]) {
            decalage = port.parse::<i32>().ok().filter(|d| d.unsigned_abs() < 65_536);
        } else if !port.is_empty() && !(var && port.contains(PLACE_A)) {
            fixe = port_fixe(port).filter(|p| *p > 0);
        }
        if decalage.is_none() && fixe.is_none() && !port.is_empty() && !port.contains(PLACE_A) {
            self.dire(n, "manual", "Port de serveur illisible : serveur non repris.");
            return None;
        }
        let mut s = Membre { nom, adresse: h.into(), port: fixe, decalage, poids: 1, secours: false, etat: Etat::Actif, teste: false, max_conn: None, tls: None, cookie: None, proxy: None };
        let mut o = Sonde { http: None, intervalle: 2000, echecs: 3, succes: 2, port: None, tls: false };
        let (mut tls, mut verif, mut ca, mut nom_verif, mut sni, mut variable, mut cert, mut vers) = (false, !self.global.sans_verif, None, None, None, false, None, vec![]);
        let mut args = self.global.serveur.clone();
        args.extend(mots.iter().skip(2).cloned());
        let (mut i, mut resync) = (0, false);
        // Test envoyé ailleurs (`port`, `addr`), et chiffrement demandé pour lui seul.
        let (mut ailleurs, mut test_tls) = (false, None);
        while i < args.len() {
            let (k, v) = (args[i].clone(), args.get(i + 1).cloned().unwrap_or_default());
            let mut deux = true;
            match k.as_str() {
                "weight" => s.poids = v.parse().unwrap_or(1),
                "inter" => o.intervalle = duree(&v).filter(|x| *x > 0).unwrap_or(2000),
                "fall" => o.echecs = v.parse().unwrap_or(3),
                "rise" => o.succes = v.parse().unwrap_or(2),
                "port" => (o.port, ailleurs) = (v.parse().ok(), true),
                "addr" => {
                    ailleurs = true;
                    self.dire(n, "verify", "Test de santé vers une autre adresse que celle du serveur : non repris, le serveur lui-même est testé.");
                }
                "maxconn" => s.max_conn = v.parse().ok().filter(|x| *x > 0),
                "cookie" => s.cookie = Some(v),
                "slowstart" => self.dire(n, "verify", "Montée en charge progressive (slowstart) non reprise."),
                "verify" => verif = v != "none",
                "verifyhost" => nom_verif = Some(v),
                "ca-file" => ca = Some(if v == "@system-ca" { v } else { self.certificat(n, &v, true) }),
                "crt" => cert = Some(self.certificat(n, &v, false)),
                "sni" => match v.strip_prefix("str(").and_then(|x| x.strip_suffix(')')) {
                    Some(x) => (sni, variable) = (Some(x.trim_matches(['"', '\'']).to_string()), false),
                    None => (sni, variable) = (None, true),
                },
                "check-sni" => self.dire(n, "info", "server : « check-sni » non repris."),
                "crl-file" => self.dire(n, "manual", "Liste de révocation (crl-file) des certificats de serveurs non reprise : un certificat révoqué serait accepté."),
                "ciphers" | "ciphersuites" => self.dire(n, "verify", "Liste de chiffrements TLS non reprise : celle de la cible s'applique."),
                "ssl-min-ver" | "ssl-max-ver" => vers.push((k.clone(), v)),
                "source" => {
                    if args.get(i + 2).is_some_and(|x| x == "usesrc") {
                        self.dire(n, "manual", "Adresse du client présentée à ce serveur (usesrc) non reprise : il voit celle de la cible.");
                    } else {
                        self.dire(n, "verify", "Adresse de sortie vers ce serveur (source) non reprise.");
                    }
                    if args.get(i + 2).is_some_and(|x| x == "usesrc" || x == "interface") {
                        i += 2;
                    }
                }
                x if AVEC.contains(&x) => self.dire(n, if matches!(x, "minconn" | "maxqueue" | "track" | "alpn" | "proto" | "redir" | "on-marked-down") { "verify" } else { "info" }, format!("server : « {k} » non repris.")),
                x => {
                    deux = false;
                    match x {
                        "check" => s.teste = true,
                        "no-check" => s.teste = false,
                        "backup" => s.secours = true,
                        "no-backup" => s.secours = false,
                        "disabled" => s.etat = Etat::Coupe,
                        "enabled" => s.etat = Etat::Actif,
                        "ssl" => tls = true,
                        "no-ssl" => tls = false,
                        "check-ssl" => test_tls = Some(true),
                        "no-check-ssl" => test_tls = Some(false),
                        "no-verifyhost" => nom_verif = None,
                        "send-proxy" => s.proxy = Some(1),
                        "send-proxy-v2" | "send-proxy-v2-ssl" | "send-proxy-v2-ssl-cn" => s.proxy = Some(2),
                        "no-send-proxy" | "no-send-proxy-v2" => s.proxy = None,
                        x if x.starts_with("no-tlsv1") || x.starts_with("force-tlsv1") => vers.push((k.clone(), String::new())),
                        x if x.starts_with("no-") && (AVEC.contains(&&x[3..]) || SANS.contains(&&x[3..]) || x == "no-sslv3") => {}
                        x if SANS.contains(&x) => self.dire(n, if x == "agent-check" { "verify" } else { "info" }, format!("server : « {k} » non repris.")),
                        _ if !resync => {
                            resync = true;
                            self.dire(n, "verify", format!("server : paramètre « {} » non repris.", mot_cle(&k)));
                        }
                        _ => {}
                    }
                }
            }
            i += 1 + usize::from(deux);
        }
        if s.poids == 0 && s.etat == Etat::Actif {
            s.etat = Etat::Vidage;
        }
        if tls {
            // Sans `verifyhost`, le nom envoyé en SNI est aussi celui qui est contrôlé.
            let nom = nom_verif.or(sni.clone());
            let versions = self.versions_sures(n, &vers);
            s.tls = Some(TlsServeur { verif, ca, nom, sni, sni_variable: variable, cert, versions });
        }
        // Le test suit le chiffrement du serveur, sauf s'il vise un autre port ou une autre adresse.
        o.tls = test_tls.unwrap_or(tls && !ailleurs);
        Some((s, o))
    }
}

/// Sections `defaults` dont hérite un proxy, de la plus ancienne à la plus proche.
fn heritage<'a>(s: &[&'a Section], i: usize, l: &mut Lecteur) -> Vec<&'a Section> {
    let mut o: Vec<&Section> = vec![];
    let mut suivant = match &s[i].de {
        None => s[..i].iter().rev().find(|x| x.genre == "defaults").copied(),
        Some(n) => {
            let d = s.iter().find(|x| x.genre == "defaults" && x.nom == *n).copied();
            if d.is_none() {
                l.dire(s[i].n, "manual", "Section defaults citée par « from » absente : ses réglages et ses règles d'accès manquent.");
            }
            d
        }
    };
    while let Some(d) = suivant.filter(|d| !o.iter().any(|x| x.n == d.n)) {
        o.insert(0, d);
        suivant = d.de.as_ref().and_then(|n| s.iter().find(|x| x.genre == "defaults" && x.nom == *n).copied());
        if suivant.is_none() && d.de.is_some() {
            l.dire(d.n, "manual", "Section defaults citée par « from » absente : ses réglages et ses règles d'accès manquent.");
        }
    }
    o
}

pub fn lire(texte: &str) -> Result<Adc, String> {
    let mut l = Lecteur::default();
    let sections = l.sections(texte);
    l.vars = variables_auth(&sections);
    sections.iter().filter(|s| s.genre == "global").for_each(|s| l.lire_global(s));
    let sections: Vec<&Section> = sections.iter().filter(|s| SECTIONS.contains(&s.genre.as_str())).collect();
    doublon(&sections)?;
    let noms: HashSet<String> = sections.iter().filter(|s| matches!(s.genre.as_str(), "backend" | "listen")).map(|s| s.nom.clone()).collect();
    let mut adc = Adc::default();
    for (i, s) in sections.iter().enumerate().filter(|(_, s)| !matches!(s.genre.as_str(), "global" | "defaults")) {
        let (front, back) = (s.genre != "backend", s.genre != "frontend");
        let mut p = Proxy { actif: true, ..Default::default() };
        let mut chaine = heritage(&sections, i, &mut l);
        chaine.push(s);
        for x in chaine {
            // Les ACL d'une section `defaults` ne sont visibles que de ses propres règles.
            let mut acls = Acls(vec![], l.vars.clone());
            for x in x.lignes.iter().filter(|x| x.mots[0] == "acl") {
                acls.0.push((x.mots.get(1).cloned().unwrap_or_default(), critere(x.mots.get(2..).unwrap_or(&[]), x.var, &l.vars)));
            }
            let avant = std::mem::take(&mut p.stats);
            for x in &x.lignes {
                l.appliquer(&mut p, x, &acls, front, back, &noms);
            }
            p.stats_ici = p.stats;
            p.stats |= avant;
        }
        assembler(&mut l, &mut adc, s, p, front, back);
    }
    ignorer_http(&mut l, &mut adc);
    sans_pool(&mut adc);
    ports_decales(&mut adc);
    for i in 0..adc.services.len() {
        let s = &adc.services[i];
        let vers_http = s.regles.iter().filter_map(|r| if let Action::Pool(p) = &r.action { Some(p) } else { None }).chain(&s.defaut).any(|p| adc.pool(p).is_some_and(|p| p.http));
        if !s.http && vers_http {
            adc.services[i].http = true;
            marque(&mut adc.services[i].marques, "verify", "Service TCP relié à un pool HTTP : traité comme un service HTTP.");
        }
    }
    adc.points = l.points;
    Ok(adc)
}
/// Deux sections de même rôle et de même nom : rien ne dit laquelle est la bonne, et HAProxy, selon sa version, refuse de démarrer.
/// Un frontend et un backend peuvent partager un nom ; un « listen » est les deux à la fois.
fn doublon(sections: &[&Section]) -> Result<(), String> {
    for (i, s) in sections.iter().enumerate().filter(|(_, s)| !matches!(s.genre.as_str(), "global" | "defaults")) {
        let memes = |a: &str, b: &str| a == b || a == "listen" || b == "listen";
        if let Some(p) = sections[..i].iter().find(|p| !matches!(p.genre.as_str(), "global" | "defaults") && p.nom == s.nom && memes(&p.genre, &s.genre)) {
            return Err(format!("« {} » est déclaré deux fois ({} ligne {}, {} ligne {}). Nom ambigu : garder ou renommer la bonne section, puis convertir à nouveau", s.nom, p.genre, p.n, s.genre, s.n));
        }
    }
    Ok(())
}

/// En mode TCP, la source ignore les règles HTTP : les écrire couperait le service.
fn ignorer_http(l: &mut Lecteur, adc: &mut Adc) {
    let mene = |s: &Service, p: &str| s.defaut.as_deref() == Some(p) || s.regles.iter().any(|r| matches!(&r.action, Action::Pool(x) if x == p));
    let en_http: Vec<String> = adc.pools.iter().filter(|p| p.http || adc.services.iter().any(|s| s.http && mene(s, &p.nom))).map(|p| p.nom.clone()).collect();
    let mut oter = |nom: &str, regles: &mut Vec<Regle>| regles.retain(|r| {
        let http = r.nom.starts_with("http-") || matches!(r.nom.as_str(), "redirect" | "block");
        if http {
            l.dire(r.ligne, "info", format!("« {} » sans objet pour « {nom} », en mode TCP : la source ne l'applique pas non plus.", r.nom));
        }
        !http
    });
    adc.services.iter_mut().filter(|s| !s.http).for_each(|s| oter(&s.nom, &mut s.regles));
    adc.pools.iter_mut().filter(|p| !en_http.contains(&p.nom)).for_each(|p| oter(&p.nom, &mut p.regles));
}
/// Une route vers une section non reprise refuse la demande : ailleurs, elle atteindrait d'autres serveurs.
fn sans_pool(adc: &mut Adc) {
    let noms: HashSet<String> = adc.pools.iter().map(|p| p.nom.clone()).collect();
    for s in &mut adc.services {
        for r in &mut s.regles {
            if matches!(&r.action, Action::Pool(p) if !noms.contains(p)) {
                r.action = Action::Refus(Some(503));
                marque(&mut r.marques, "manual", "Route vers une section non reprise (statistiques, ou mode sans équivalent) : ces demandes sont refusées.");
            }
        }
        if s.defaut.as_ref().is_some_and(|p| !noms.contains(p)) {
            s.defaut = None;
            marque(&mut s.marques, "manual", "Pool par défaut non repris (statistiques, ou mode sans équivalent) : les demandes sans route sont refusées.");
        }
    }
}
/// « :+1000 » : le port de l'écoute, plus 1000.
fn ports_decales(adc: &mut Adc) {
    let Adc { services, pools, .. } = adc;
    for p in pools {
        let mut ports: Vec<u16> = services.iter().filter(|s| s.defaut.as_ref() == Some(&p.nom) || s.regles.iter().any(|r| matches!(&r.action, Action::Pool(x) if *x == p.nom))).flat_map(|s| s.ecoutes.iter().map(|e| e.port)).collect();
        ports.sort_unstable();
        ports.dedup();
        let marques = &mut p.marques;
        p.membres.retain_mut(|m| {
            let Some(d) = m.decalage.take() else { return true };
            m.port = match ports[..] {
                [x] => u16::try_from(i32::from(x) + d).ok().filter(|x| *x > 0),
                _ => None,
            };
            if m.port.is_none() {
                marque(marques, "manual", format!("Serveur {} : port décalé de {d:+} par rapport à l'écoute, impossible à calculer (plusieurs ports d'écoute, aucun, ou résultat hors limites). Il n'est pas créé : le faire à la main, un pool par port d'écoute.", m.nom));
            }
            m.port.is_some()
        });
    }
}

fn assembler(l: &mut Lecteur, adc: &mut Adc, s: &Section, mut p: Proxy, front: bool, back: bool) {
    if p.mode_autre {
        l.dire(s.n, "manual", "Mode de service (log, spop…) sans équivalent : section non reprise.");
        return;
    }
    let ordre: Vec<u32> = p.regles.iter().map(|r| r.bloc).filter(|b| *b != 5).collect();
    if !ordre.is_sorted() {
        l.dire(s.n, "verify", "Règles écrites dans un autre ordre que celui de leur évaluation : accès, puis redirections, puis choix du pool. Cet ordre est supposé, à vérifier.");
    }
    // Une règle de réponse écrite après un choix de pool vaut pour tous les pools.
    p.regles.sort_by_key(|r| r.bloc);
    if let Some(n) = p.stats_auth.filter(|_| p.http) {
        // La page n'existe pas sur la cible : sans blocage, son chemin mènerait aux serveurs sans compte.
        let uri = p.stats_uri.clone().unwrap_or("/haproxy".into());
        let cond = if uri.is_empty() { Cond::Inconnue("adresse de la page de statistiques inconnue".into()) } else { Cond::Test(Test { critere: Critere::Chemin, mode: Mode::Debut, valeurs: vec![uri], sans_casse: false }) };
        p.regles.push(Regle { ligne: n, nom: "stats auth".into(), bloc: 6, cond, action: Action::Auth, ecrite: false, marques: vec![] });
        p.regles.sort_by_key(|r| r.bloc);
    }
    let a_serveurs = back && !p.serveurs.is_empty();
    if back {
        let mut membres = vec![];
        let mut sondes: Vec<Sonde> = vec![];
        for (n, m, var) in std::mem::take(&mut p.serveurs) {
            if let Some((mut m, o)) = l.serveur(n, &m, var) {
                if m.teste {
                    sondes.push(o);
                }
                if !p.actif {
                    m.etat = Etat::Coupe;
                }
                membres.push(m);
            }
        }
        let reglage = |o: &Sonde| (o.intervalle, o.echecs, o.succes, o.port, o.tls);
        let http = p.httpchk.then(|| p.sonde.take().unwrap_or_else(sonde_http));
        let mut k = Pool {
            nom: s.nom.clone(), lieu: s.lieu(), http: p.http, methode: p.methode.take().unwrap_or(Methode::Tour), secours_ensemble: p.secours_ensemble,
            sonde: None, persistance: None, regles: p.regles.iter().filter(|r| !matches!(r.action, Action::Pool(_))).cloned().collect(),
            xff: p.xff.clone(), delais: p.delais.clone(), ip_client: p.ip_client, chemin: None, propre: false, marques: std::mem::take(&mut p.marques), vers: vec![], membres,
        };
        if let Some(o) = sondes.first() {
            if sondes.iter().any(|x| reglage(x) != reglage(o)) {
                marque(&mut k.marques, "verify", "Tests de santé réglés différemment d'un serveur à l'autre : les réglages du premier servent pour tous.");
            }
            k.sonde = Some(Sonde { http, ..o.clone() });
            match p.autre_chk.as_deref() {
                Some("tcp-check") if p.dialogue => marque(&mut k.marques, "verify", "Dialogue de test tcp-check remplacé par une simple connexion TCP : un serveur bloqué mais joignable reste en service."),
                None | Some("tcp-check") => {}
                Some(x) => marque(&mut k.marques, "verify", format!("Test de santé « {x} » remplacé par une simple connexion TCP : un serveur bloqué mais joignable reste en service.")),
            }
        } else if http.is_some() || p.autre_chk.is_some() {
            marque(&mut k.marques, "info", "Test de santé décrit mais demandé par aucun serveur : aucun test, comme dans la source.");
        }
        k.persistance = p.cookie.take().filter(|_| p.http).or(p.stick_src.then_some(Persistance::Source(p.table.or(Some(SANS_LIMITE)))));
        if matches!(k.persistance, Some(Persistance::Cookie { .. })) && k.membres.iter().any(|m| m.cookie.is_none()) {
            marque(&mut k.marques, "verify", "Certains serveurs n'ont pas de valeur de cookie : la cible y attache aussi les clients.");
        }
        if k.ip_client {
            marque(&mut k.marques, "manual", "Les serveurs voient l'adresse du client : leur route de retour doit passer par la cible.");
        }
        if k.membres.is_empty() && !p.stats_ici && p.perdue.is_none() && s.genre == "backend" {
            marque(&mut k.marques, "verify", "Aucun serveur : ce pool ne répond que par ses règles.");
        }
        adc.pools.push(k);
    }
    if !front {
        return;
    }
    let route = p.defaut.is_some() || a_serveurs || p.regles.iter().any(|r| matches!(r.action, Action::Pool(_)));
    let redirige = p.regles.iter().any(|r| matches!(r.action, Action::Rediriger(_)));
    if p.stats_ici && !route && !redirige && p.perdue.is_none() {
        adc.pools.retain(|k| k.nom != s.nom || !k.membres.is_empty());
        match p.stats_auth {
            Some(n) => l.dire(s.n, "manual", format!("{BLOQUE}. Service « {} », page de statistiques (stats auth, ligne {n}) : page non reprise et service non publié. Utiliser l'accès d'administration de la cible.", s.nom)),
            None => l.dire(s.n, "verify", "Service réservé aux statistiques : non publié."),
        }
        return;
    }
    if p.ecoutes.is_empty() {
        l.dire(s.n, if p.binds == 0 { "manual" } else { "verify" }, format!("{} {} : aucune écoute reprise, aucun serveur virtuel créé.", s.genre, s.nom));
        return;
    }
    for x in ["expect-proxy", "expect-netscaler-cip"] {
        if p.regles.iter().any(|r| matches!(&r.action, Action::Autre { quoi, .. } if quoi.ends_with(x))) {
            p.entete_proxy.push(x);
            p.ecoutes.iter_mut().for_each(|e| e.proxy = true);
        }
    }
    let mut v = Service {
        nom: s.nom.clone(), lieu: s.lieu(), actif: p.actif, http: p.http, defaut: p.defaut.or(a_serveurs.then(|| s.nom.clone())), regles: p.regles,
        xff: p.xff, delais: p.delais, max_conn: p.max_conn, debit: p.debit, ecoutes: p.ecoutes, marques: vec![], vers: vec![],
    };
    if v.ecoutes.iter().any(|e| e.adresse.is_none()) {
        marque(&mut v.marques, "manual", format!("La source écoute sur toutes ses adresses : saisir l'adresse du serveur virtuel à la place de {PLACE_A}."));
    }
    if v.ecoutes.iter().any(|e| e.proxy) {
        let par = uniq(p.entete_proxy.iter().map(|x| x.to_string())).join(", ");
        marque(&mut v.marques, "manual", format!("En-tête PROXY attendu du répartiteur placé devant ({par}) : sans équivalent. Sans lui, l'adresse du client est perdue et le service peut ne pas répondre."));
    }
    if v.defaut.is_none() {
        match p.perdue {
            Some(x) => marque(&mut v.marques, "verify", format!("Aucun pool par défaut (« {x} » non repris) : une demande sans route est refusée, alors que la source peut la transmettre.")),
            None => marque(&mut v.marques, "info", "Aucun pool par défaut : une demande sans route est refusée, comme dans la source (réponse 503)."),
        }
    }
    adc.services.push(v);
}

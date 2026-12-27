//! Lecture d'une conf Apache httpd (mandataire inverse et répartition de charge).
//!
//! Chaque écoute devient un service. Ses `VirtualHost` sont rangés dans l'ordre où Apache les choisit, chacun avec
//! ses règles : RewriteRule, Redirect, accès, puis envoi vers les serveurs. Pour l'accès, la dernière section qui
//! vise une demande remplace les précédentes. Ce qui n'est transmis à aucun serveur est refusé.
//!
//! Documentation : https://httpd.apache.org/docs/2.4/ (sections.html, vhosts/details.html, mod/mod_proxy.html,
//! mod/mod_authz_core.html, mod/mod_access_compat.html, mod/mod_rewrite.html, mod/mod_alias.html).

use super::lit_haproxy::{entete_secret, mot_cle, valeur_entete_secrete};
use super::modele::*;
use super::web::*;
use std::collections::{HashMap, HashSet};

const IDENTITE: &str = "identité donnée par une authentification";

// ---- Texte

/// Vrai si le texte ressemble à une conf Apache.
pub fn reconnait(t: &str) -> bool {
    t.lines().map(|l| l.trim_start().to_lowercase()).any(|l| {
        ["<virtualhost", "<location", "<proxy", "<ifmodule", "<directory", "<ifdefine"].iter().any(|s| l.starts_with(s))
            || ["proxypass ", "proxypassmatch ", "balancermember ", "loadmodule ", "serverroot "].iter().any(|s| l.starts_with(s))
    })
}
/// Mots d'une ligne ; `None` : guillemet non fermé.
fn mots(l: &str) -> Option<Vec<String>> {
    let (mut o, mut c) = (vec![], l.chars().peekable());
    loop {
        while c.next_if(|x| x.is_whitespace()).is_some() {}
        let Some(&x) = c.peek() else { return Some(o) };
        let mut m = String::new();
        if matches!(x, '"' | '\'') {
            c.next();
            loop {
                match c.next()? {
                    y if y == x => break,
                    '\\' => match c.next()? {
                        y if y == x || y == '\\' => m.push(y),
                        y => m.extend(['\\', y]),
                    },
                    y => m.push(y),
                }
            }
        } else {
            while let Some(y) = c.next_if(|y| !y.is_whitespace()) {
                m.push(y);
            }
        }
        o.push(m);
    }
}
/// `Err` : ligne où la lecture s'arrête. Rien du fichier n'est gardé : une conf à moitié lue serait trop ouverte.
fn analyser(t: &str, f: usize) -> Result<Vec<Dir>, usize> {
    let mut pile: Vec<Dir> = vec![Dir { nom: String::new(), args: vec![], n: 0, f, enfants: vec![] }];
    let mut it = t.trim_start_matches('\u{feff}').lines().enumerate();
    while let Some((i, l)) = it.next() {
        let (n, mut l) = (i + 1, l.to_string());
        while l.ends_with('\\') {
            l.pop();
            match it.next() {
                Some((_, s)) => l.push_str(s),
                None => break,
            }
        }
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some(fin) = l.strip_prefix("</") {
            let d = pile.pop().ok_or(n)?;
            if pile.is_empty() || d.nom != fin.trim_end_matches('>').trim().to_lowercase() {
                return Err(n);
            }
            pile.last_mut().ok_or(n)?.enfants.push(d);
            continue;
        }
        let section = l.strip_prefix('<');
        let corps = section.map_or(Some(l), |x| x.strip_suffix('>')).ok_or(n)?;
        let (nom, reste) = corps.split_at(corps.find(char::is_whitespace).unwrap_or(corps.len()));
        // Une expression garde ses guillemets : elle n'est pas découpée.
        let args = if matches!(nom.to_lowercase().as_str(), "if" | "elseif") { vec![reste.trim().to_string()] } else { mots(reste).ok_or(n)? };
        let d = Dir { nom: nom.to_lowercase(), args, n, f, enfants: vec![] };
        match section {
            Some(_) if pile.len() > 60 => return Err(n),
            Some(_) => pile.push(d),
            None => pile.last_mut().ok_or(n)?.enfants.push(d),
        }
    }
    match (pile.pop(), pile.is_empty()) {
        (Some(d), true) => Ok(d.enfants),
        (d, _) => Err(d.map_or(0, |d| d.n)),
    }
}
/// Durée en millisecondes ; sans unité, des secondes.
fn duree(s: &str) -> Option<u64> {
    let i = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let k = match &s[i..] {
        "" | "s" => 1000,
        "ms" => 1,
        "mi" | "min" => 60_000,
        "h" => 3_600_000,
        _ => return None,
    };
    s[..i].parse::<u64>().ok()?.checked_mul(k)
}

// ---- Structure

struct Hote<'a> {
    d: &'a Dir,
    /// `(adresse, port)` ; `None` : toutes les adresses, tous les ports.
    ou: Vec<(Option<String>, Option<u16>)>,
    noms: Vec<String>,
}
/// Un envoi, ou une exclusion (`!`).
#[derive(Clone)]
struct Envoi<'a> {
    d: &'a Dir,
    cond: Cond,
    /// Texte fixe remplacé, ou expression.
    chemin: Result<String, String>,
    /// Adresse et réglages ; `None` : exclusion.
    vers: Option<(String, Vec<String>)>,
    /// Section qui le porte.
    section: Option<usize>,
}
struct Zone<'a> {
    d: &'a Dir,
    cond: Cond,
    l: Vec<&'a Dir>,
    /// `<Proxy>` : ne vise que ce qui est transmis.
    proxy: bool,
}
/// Résultat d'une règle Require : accordé, refusé, ou sans avis.
struct Avis {
    ok: Cond,
    ko: Cond,
    /// Toujours accordé ou refusé.
    franc: bool,
}
/// Une exigence d'accès sur une zone. `refus` : demandes refusées.
struct Exigence<'a> {
    d: &'a Dir,
    zone: Cond,
    refus: Cond,
    /// S'ajoute aux exigences précédentes au lieu de les remplacer.
    cumul: bool,
}
struct Lecteur<'a> {
    fichiers: &'a Fichiers,
    adc: Adc,
    vars: HashMap<String, String>,
    dits: HashSet<(usize, usize, String)>,
    faits: HashMap<String, String>,
    /// L'adresse du client vient d'un en-tête (mod_remoteip).
    relais: bool,
    /// Directives qui protègent, déjà prises en compte (voir `web::place`).
    vus: HashSet<usize>,
    /// Valeurs de `Define` à ne pas recopier.
    secrets: Vec<String>,
    manque: bool,
    bloc: u32,
}

const REQUIS: &[&str] = &["require", "requireall", "requireany", "requirenone"];
const COMPAT: &[&str] = &["order", "allow", "deny"];
const SECTIONS: &[&str] = &["location", "locationmatch"];
fn protege(l: &[Dir]) -> bool {
    l.iter().any(|d| REQUIS.contains(&d.nom.as_str()) || COMPAT.contains(&d.nom.as_str()) || matches!(d.nom.as_str(), "sslverifyclient" | "sslrequiressl" | "sslrequire" | "satisfy") || protege(&d.enfants))
}
const SI: &[&str] = &["if", "elseif", "else"];
/// Code de réponse d'une redirection, s'il est écrit.
fn code_redirection(d: &Dir) -> Option<u16> {
    match d.arg(0) {
        "permanent" => Some(301),
        "temp" => Some(302),
        "seeother" => Some(303),
        "gone" => Some(410),
        x if x.len() == 3 => x.parse().ok(),
        _ => None,
    }
}
/// Refuse des demandes, ou demande une identité.
fn refuse(d: &Dir) -> bool {
    match d.nom.as_str() {
        "require" => !d.args.concat().eq_ignore_ascii_case("allgranted"),
        "deny" | "sslrequiressl" | "sslrequire" | "allowmethods" => true,
        "sslverifyclient" => matches!(d.arg(0).to_lowercase().as_str(), "require" | "optional"),
        "redirect" | "redirectmatch" => code_redirection(d).is_some_and(|c| !(300..400).contains(&c)),
        "rewriterule" => drapeaux(d.arg(2)).iter().any(|(k, v)| matches!(k.as_str(), "f" | "forbidden" | "g" | "gone") || matches!(k.as_str(), "r" | "redirect") && v.parse::<u16>().is_ok_and(|c| !(300..400).contains(&c))),
        _ => false,
    }
}
fn refuse_dedans(l: &[Dir]) -> bool {
    l.iter().any(|d| refuse(d) || refuse_dedans(&d.enfants))
}
/// Règles RewriteRule et leurs conditions ; une condition sans règle après elle ne compte pas.
fn reecritures(l: &[Dir]) -> Vec<&Dir> {
    let mut o: Vec<&Dir> = l.iter().filter(|d| matches!(d.nom.as_str(), "rewritecond" | "rewriterule")).collect();
    while o.last().is_some_and(|d| d.nom == "rewritecond") {
        o.pop();
    }
    o
}
/// Partie d'un envoi que vise un `<Proxy>` : Apache compare le début de l'adresse du serveur, chemin compris.
fn vise_envoi(e: &Envoi, u: &str) -> Option<Cond> {
    let url = &e.vers.as_ref()?.0;
    let i = url.find(['$', '%']).unwrap_or(url.len());
    let (v, variable) = (&url[..i], i < url.len());
    if v.starts_with(u) || !variable && format!("{v}/") == u {
        return Some(e.cond.clone());
    }
    // Plus étroit que l'envoi : ramené au chemin demandé.
    let reste = u.strip_prefix(v)?;
    let de = match &e.chemin {
        Ok(de) => Some(de.clone()),
        Err(r) if url.ends_with("$1") => prefixe_capture(r),
        Err(_) if !variable && e.d.nom == "proxypassmatch" || &url[i..] == "%{REQUEST_URI}" => Some(String::new()),
        Err(_) => None,
    };
    let ici = match de {
        Some(de) if de.ends_with('/') && !v.ends_with('/') => Some(format!("{}{reste}", de.trim_end_matches('/'))),
        // « ProxyPass /a http://h/ » envoie « http://h//x » : la correspondance n'est pas sûre.
        Some(de) if !de.is_empty() && !de.ends_with('/') && v.ends_with('/') => None,
        Some(de) => Some(format!("{de}{reste}")),
        None => None,
    }.filter(|p| p.starts_with('/'));
    Some(et(vec![e.cond.clone(), ici.map_or_else(|| inconnue("adresse de serveur visée en partie par <Proxy>"), |p| chemin(Mode::Debut, &p))]))
}
/// `general` : niveau où tout le fichier s'applique, hors d'un site ou d'une section.
fn motifs(l: &[Dir], general: bool, o: &mut Vec<Motif>) {
    for d in l {
        if d.nom.starts_with("include") {
            o.push(Motif { texte: d.arg(0).into(), f: d.f, general });
        }
        motifs(&d.enfants, general && matches!(d.nom.as_str(), "ifmodule" | "ifdefine" | "ifversion"), o);
    }
}
fn marche(c: &[&[Dir]], nom: &str) -> bool {
    proche(c, nom).is_some_and(|d| d.arg(0).eq_ignore_ascii_case("on"))
}
/// Motif de chemin (`*`, `?`) vers une expression.
fn motif_regex(v: &str) -> String {
    let mut o = String::from("^");
    for c in v.chars() {
        match c {
            '*' => o.push_str("[^/]*"),
            '?' => o.push_str("[^/]"),
            c if c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_') => o.push(c),
            c => o.extend(['\\', c]),
        }
    }
    o
}
/// Chemin visé par une section Location, et ce qui sert à remplacer ce chemin.
fn vise(d: &Dir) -> (Cond, Result<String, String>) {
    let (a, b) = (d.arg(0), d.arg(1));
    if d.nom == "locationmatch" || a == "~" {
        let r = if a == "~" { b } else { a };
        (regex(&Critere::CheminNormal, r, false), Err(r.into()))
    } else if a.contains(['*', '?', '[']) {
        (regex(&Critere::CheminNormal, &motif_regex(a), false), Err(motif_regex(a)))
    } else {
        (segment(a), Ok(a.into()))
    }
}

pub fn lire(l: &[(String, String)]) -> Adc {
    let mut f = Fichiers::new(l);
    let mut points = vec![];
    let mut arbres: Vec<Option<Vec<Dir>>> = vec![];
    for (i, t) in l.iter().enumerate() {
        arbres.push(match analyser(&t.1, i) {
            Ok(a) => Some(a),
            Err(n) => {
                points.push(point("manual", f.lieu(i, n), "Fichier illisible à partir d'ici (section ou guillemet non fermé) : rien n'en est repris."));
                None
            }
        });
    }
    let mut m = vec![];
    arbres.iter().flatten().for_each(|a| motifs(a, true, &mut m));
    f.motifs = m;
    let mut x = Lecteur { fichiers: &f, adc: Adc { points, ..Default::default() }, vars: HashMap::new(), dits: HashSet::new(), faits: HashMap::new(), relais: false, vus: HashSet::new(), secrets: vec![], manque: false, bloc: 10 };
    let racines: Vec<usize> = (0..arbres.len()).filter(|&i| arbres[i].is_some() && !f.vise(i)).collect();
    let mut tout = vec![];
    for &i in &racines {
        f.inclus[i].set(true);
        tout.extend(x.deplier(arbres[i].as_deref().unwrap_or(&[]), &arbres, "", 0));
    }
    for i in (0..arbres.len()).filter(|&i| arbres[i].is_some() && !f.inclus[i].get()) {
        x.adc.points.push(point("manual", f.court(i), "Fichier donné mais inclus par aucun autre : rien n'en est repris."));
    }
    x.tout(&tout);
    sans_secret(&mut x.adc, &x.secrets);
    x.adc
}

impl Lecteur<'_> {
    fn dire(&mut self, d: &Dir, sev: &'static str, msg: impl Into<String>) {
        let msg = msg.into();
        if self.dits.insert((d.f, d.n, msg.clone())) {
            self.adc.points.push(point(sev, self.fichiers.lieu(d.f, d.n), msg));
        }
    }
    fn une_fois(&mut self, sev: &'static str, msg: &str) {
        if !self.adc.points.iter().any(|p| p.msg == msg) {
            self.adc.points.push(point(sev, "Apache", msg));
        }
    }
    fn nom(&self, d: &Dir, nom: &str) -> String {
        self.fichiers.nom(d, nom)
    }
    fn vu(&mut self, d: &Dir) {
        self.vus.insert(place(d));
        d.enfants.iter().for_each(|x| self.vu(x));
    }
    /// Garde-fou : une directive qui protège n'est jamais oubliée en silence.
    fn garde(&mut self, l: &[Dir], section: bool) {
        for d in l {
            // Sans effet sur ce qui est transmis à un serveur.
            if matches!(d.nom.as_str(), "directory" | "directorymatch" | "files" | "filesmatch") {
                continue;
            }
            // Hors d'une section, le certificat client est réglé avec l'écoute.
            if refuse(d) && !self.vus.contains(&place(d)) && (section || d.nom != "sslverifyclient") {
                self.dire(d, "manual", format!("ACCÈS ÉLARGI possible : « {} » n'est ni repris ni expliqué ailleurs. À refaire à la main.", mot_cle(&d.nom)));
            }
            self.garde(&d.enfants, section || d.nom != "virtualhost");
        }
    }
    /// Blocs `<If>`, même imbriqués : une zone chacun pour ses règles d'accès, et le reste est signalé.
    fn conditionnels<'b>(&mut self, l: impl Iterator<Item = &'b Dir>, ici: &Cond, proxy: bool, zones: &mut Vec<Zone<'b>>) {
        for d in l.filter(|d| SI.contains(&d.nom.as_str())) {
            if protege(&d.enfants) {
                zones.push(Zone { d, cond: et(vec![ici.clone(), inconnue("expression <If>")]), l: d.enfants.iter().collect(), proxy });
            }
            let autres: Vec<&Dir> = d.enfants.iter().filter(|x| ["redirect", "rewriterule", "header", "requestheader", "proxypass", "sethandler"].iter().any(|n| x.nom.starts_with(n))).collect();
            if autres.iter().any(|x| refuse(x)) {
                self.dire(d, "manual", "ACCÈS ÉLARGI possible : ce bloc <If>, <ElseIf> ou <Else> refuse des demandes sous une condition non traduite. Il n'est pas repris, à refaire à la main.");
            } else if !autres.is_empty() {
                self.dire(d, "manual", "Bloc <If>, <ElseIf> ou <Else> non repris : ses redirections, réécritures ou en-têtes dépendent d'une condition non traduite.");
            } else if !protege(&d.enfants) && !d.enfants.iter().any(|x| SI.contains(&x.nom.as_str())) {
                self.dire(d, "verify", "Bloc <If>, <ElseIf> ou <Else> non repris.");
            }
            autres.iter().for_each(|x| self.vu(x));
            self.conditionnels(d.enfants.iter(), ici, proxy, zones);
        }
    }

    // ---- Inclusions, conditions et variables, dans l'ordre du fichier

    fn remplacer(&mut self, d: &Dir, s: &str) -> String {
        let (mut o, mut r) = (String::new(), s);
        while let Some(i) = r.find("${") {
            o.push_str(&r[..i]);
            let Some(j) = r[i..].find('}') else { break };
            match self.vars.get(&r[i + 2..i + j]) {
                Some(v) => o.push_str(v),
                None => {
                    o.push_str(&r[i..=i + j]);
                    self.dire(d, "manual", "Variable « ${…} » non définie dans les fichiers donnés : la directive qui s'en sert est à relire.");
                }
            }
            r = &r[i + j + 1..];
        }
        o + r
    }
    /// Un bloc écarté sans certitude ne doit pas emporter une protection en silence.
    fn ecarter(&mut self, d: &Dir, quoi: &str) {
        if protege(&d.enfants) {
            self.dire(d, "manual", format!("ACCÈS ÉLARGI possible : bloc {quoi} non repris, alors qu'il contient des règles d'accès. À vérifier."));
        } else {
            self.dire(d, "verify", format!("Bloc {quoi} non repris."));
        }
    }
    fn deplier(&mut self, l: &[Dir], arbres: &[Option<Vec<Dir>>], contexte: &str, niveau: usize) -> Vec<Dir> {
        let mut o = vec![];
        for d in l {
            let args: Vec<String> = d.args.iter().map(|a| self.remplacer(d, a)).collect();
            let garde = |x: &mut Self| x.deplier(&d.enfants, arbres, contexte, niveau);
            let neg = args.first().is_some_and(|a| a.starts_with('!'));
            match d.nom.as_str() {
                "define" => {
                    let (n, v) = (args.first().cloned().unwrap_or_default(), args.get(1).cloned().unwrap_or_default());
                    // Un mot court se retrouverait partout.
                    if v.len() >= 8 && variable_secrete(&n, &v) {
                        self.secrets.push(v.clone());
                    }
                    self.vars.insert(n, v);
                }
                "undefine" => {
                    self.vars.remove(args.first().map_or("", String::as_str));
                }
                "include" | "includeoptional" => o.extend(self.inclure(d, args.first().map_or("", String::as_str), arbres, contexte, niveau)),
                "ifmodule" if neg => {
                    // Repli pour une version 2.2 : son double suit presque toujours.
                    if !args[0].contains("authz_core") && !args[0].contains("mod_version") {
                        self.ecarter(d, "« IfModule !… » (module supposé présent)");
                    }
                }
                "ifmodule" => o.extend(garde(self)),
                "ifdefine" => {
                    let connu = self.vars.contains_key(args.first().map_or("", |a| a.trim_start_matches('!')));
                    if connu != neg {
                        o.extend(garde(self));
                    } else {
                        self.ecarter(d, "« IfDefine » (selon les variables définies dans les fichiers donnés)");
                    }
                }
                "ifversion" => {
                    // « 2.4 » et suivantes : seules les conditions simples sont tranchées.
                    let v: Vec<u32> = args.last().map_or("", String::as_str).split('.').filter_map(|x| x.parse().ok()).collect();
                    let op = if args.len() > 1 { args[0].trim_start_matches('!') } else { "=" };
                    let c = [2u32, 4].cmp(&[v.first().copied().unwrap_or(2), v.get(1).copied().unwrap_or(0)]);
                    let vrai = match op {
                        ">=" => c.is_ge(),
                        ">" => c.is_gt(),
                        "<" => c.is_lt(),
                        "<=" => c.is_le(),
                        _ => c.is_eq(),
                    };
                    if vrai != neg {
                        o.extend(garde(self));
                    }
                }
                "iffile" | "ifdirective" | "ifsection" => self.ecarter(d, "conditionnel (IfFile, IfDirective ou IfSection)"),
                "macro" | "use" => self.dire(d, "manual", "ACCÈS ÉLARGI possible : macro (mod_macro) non reprise. Donner la conf avec les macros déjà remplacées."),
                n => {
                    let enfants = self.deplier(&d.enfants, arbres, n, niveau);
                    o.push(Dir { args, enfants, ..d.clone() });
                }
            }
        }
        o
    }
    fn inclure(&mut self, d: &Dir, motif: &str, arbres: &[Option<Vec<Dir>>], contexte: &str, niveau: usize) -> Vec<Dir> {
        let convient = |i: usize| contexte.is_empty() && arbres[i].as_ref().is_some_and(|a| a.iter().any(|d| matches!(d.nom.as_str(), "virtualhost" | "ifmodule" | "listen" | "proxy")));
        let (trouves, doute) = if niveau < 10 { self.fichiers.trouver(motif, d.f, contexte.is_empty(), &convient) } else { (vec![], None) };
        let mut o = vec![];
        for &i in &trouves {
            match &arbres[i] {
                Some(a) => o.extend(self.deplier(a, arbres, contexte, niveau + 1)),
                None => self.dire(d, "manual", "ACCÈS ÉLARGI possible : le fichier inclus ici est illisible, ses règles manquent."),
            }
        }
        if let Some(m) = doute {
            self.manque |= contexte.is_empty() && trouves.is_empty();
            self.dire(d, "manual", m);
        } else if trouves.is_empty() {
            let f = nom_sur(motif);
            if motif.contains("mods-enabled") || motif.contains("conf.modules.d") {
                self.dire(d, "info", format!("Fichiers inclus « {f} » absents : réglages de modules, supposés sans effet sur l'accès."));
            } else if contexte.is_empty() {
                self.manque = true;
                self.dire(d, "manual", format!("Fichier inclus « {f} » absent : ce qu'il décrit manque. Donner ce fichier avec les autres."));
            } else {
                self.dire(d, "manual", format!("ACCÈS ÉLARGI possible : fichier inclus « {f} » absent. S'il contient un refus ou une authentification, ils manquent sur la cible. Donner ce fichier avec les autres."));
            }
        }
        o
    }

    // ---- Inventaire : ce qui n'a pas d'équivalent est nommé.

    fn inventaire(&mut self, l: &[Dir]) {
        for d in l {
            self.nommer(d);
            if !matches!(d.nom.as_str(), "directory" | "directorymatch" | "files" | "filesmatch") {
                self.inventaire(&d.enfants);
            }
        }
    }
    fn nommer(&mut self, d: &Dir) {
        const CONNU: &[&str] = &[
            // Traité ailleurs.
            "virtualhost", "location", "locationmatch", "proxy", "proxymatch", "if", "elseif", "else", "limit", "limitexcept", "listen", "servername", "serveralias", "proxypass", "proxypassmatch", "proxypassreverse", "balancermember", "proxyset",
            "proxypreservehost", "proxyaddheaders", "proxytimeout", "timeout", "keepalivetimeout", "require", "requireall", "requireany", "requirenone", "order", "allow", "deny", "satisfy", "rewriteengine", "rewritecond", "rewriterule", "requestheader",
            "header", "redirect", "redirectmatch", "redirectpermanent", "redirecttemp", "sslengine", "sslcertificatefile", "sslprotocol", "sslverifyclient", "sslcacertificatefile", "sslcacertificatepath", "sslcadnrequestfile", "sslstrictsnivhostcheck",
            "sslrequiressl", "sslrequire", "sslproxyengine", "sslproxyverify", "sslproxycheckpeername", "sslproxycheckpeercn", "sslproxycacertificatefile", "sslproxymachinecertificatefile", "sslproxyprotocol", "allowmethods", "remoteipheader",
            "remoteipinternalproxy", "remoteiptrustedproxy", "remoteipproxyprotocol", "proxyrequests",
            // Contenu servi par Apache : signalé avec les demandes que rien ne transmet.
            "directory", "directorymatch", "files", "filesmatch", "documentroot", "alias", "aliasmatch", "scriptalias", "scriptaliasmatch", "directoryindex", "options", "allowoverride", "indexoptions", "indexignore", "addicon", "defaulticon", "sethandler",
            "addhandler", "action", "fallbackresource", "userdir", "readmename", "headername",
            // Sans objet sur un load balancer.
            "loadmodule", "serverroot", "serveradmin", "servertokens", "serversignature", "user", "group", "pidfile", "mutex", "errorlog", "loglevel", "logformat", "customlog", "transferlog", "typesconfig", "addtype", "addencoding", "addlanguage",
            "addcharset", "adddefaultcharset", "mimemagicfile", "keepalive", "maxkeepaliverequests", "hostnamelookups", "usecanonicalname", "usecanonicalphysicalport", "namevirtualhost", "enablemmap", "enablesendfile", "startservers", "minspareservers",
            "maxspareservers", "maxrequestworkers", "maxclients", "serverlimit", "threadlimit", "threadsperchild", "minsparethreads", "maxsparethreads", "maxconnectionsperchild", "maxrequestsperchild", "coredumpdirectory", "extendedstatus", "proxyvia",
            "proxystatus", "proxyiobuffersize", "proxyreceivebuffersize", "sslcertificatekeyfile", "sslcertificatechainfile", "sslsessioncache", "sslsessioncachetimeout", "sslsessiontickets", "sslsessionticketkeyfile", "sslrandomseed", "sslpassphrasedialog",
            "sslhonorcipherorder", "sslcryptodevice", "ssloptions", "sslcompression", "sslusestapling", "sslstaplingcache", "sslverifydepth", "sslproxyverifydepth", "sslproxyciphersuite", "sslproxycheckpeerexpire", "sslopensslconfcmd", "traceenable", "setenvif",
            "setenvifnocase", "browsermatch", "browsermatchnocase", "setenv", "passenv", "unsetenv", "expiresactive", "expiresbytype", "expiresdefault", "filetag", "fileetag", "rewritelog", "rewriteloglevel", "acceptfilter", "protocol", "error", "warning",
            "addoutputfilterbytype", "deflatecompressionlevel", "proxybadheader", "gracefulshutdowntimeout", "scriptsock", "languagepriority", "forcelanguagepriority",
        ];
        const PERDU: &[(&str, &str)] = &[
            ("limitrequestbody", "Taille maximale d'une demande (LimitRequestBody) non reprise : à limiter sur la cible ou sur les serveurs."),
            ("errordocument", "Page d'erreur (ErrorDocument) non reprise : le client voit la réponse des serveurs ou de la cible."),
            ("proxyerroroverride", "Erreurs des serveurs remplacées par Apache (ProxyErrorOverride) : non repris."),
            ("proxypassreversecookiepath", "Chemin des cookies (ProxyPassReverseCookiePath) non corrigé sur la cible."),
            ("proxypassreversecookiedomain", "Domaine des cookies (ProxyPassReverseCookieDomain) non corrigé sur la cible."),
            ("sslciphersuite", "Liste de chiffrements TLS non reprise : celle de la cible s'applique."),
            ("protocols", "HTTP/2 côté client non repris : le service répond en HTTP/1.1."),
            ("setoutputfilter", "Contenu modifié à la volée (SetOutputFilter) non repris."),
            ("substitute", "Contenu modifié à la volée (Substitute) non repris."),
            ("rewritemap", "Table de réécriture (RewriteMap) non reprise."),
        ];
        const PROTEGE: &[&str] = &["sec", "dos", "qs_", "geoip", "maxmind", "sslcarevocation", "oidc", "mellon", "shib", "cas", "jk", "lua", "evasive", "block", "authz"];
        let n = d.nom.as_str();
        if n == "sethandler" && d.arg(0).starts_with("proxy:") {
            self.dire(d, "manual", "Envoi décrit par SetHandler (« proxy:… ») : non repris, ces demandes ne vont à aucun serveur par lui.");
        }
        if CONNU.contains(&n) || n.starts_with("auth") || matches!(d.arg(0).to_lowercase().as_str(), "off" | "none") {
            if n == "proxyrequests" && d.arg(0).eq_ignore_ascii_case("on") {
                self.dire(d, "manual", "Mandataire sortant (ProxyRequests On) : non repris, seuls les services publiés le sont.");
            }
            return;
        }
        let (sev, msg) = if let Some(p) = PERDU.iter().find(|p| p.0 == n) {
            ("verify", p.1.to_string())
        } else if n.starts_with("cache") {
            ("verify", format!("Cache des réponses (« {} ») non repris.", mot_cle(n)))
        } else if PROTEGE.iter().any(|m| n.starts_with(m)) {
            ("manual", format!("ACCÈS ÉLARGI : protection « {} » sans équivalent. À refaire à la main avant d'ouvrir le service.", mot_cle(n)))
        } else {
            ("verify", format!("Directive « {} » non reprise.", mot_cle(n)))
        };
        self.dire(d, sev, msg);
    }

    // ---- Écoutes et VirtualHost

    fn tout(&mut self, l: &[Dir]) {
        self.inventaire(l);
        self.relais = l.iter().any(|d| d.nom == "remoteipheader" || d.enfants.iter().any(|e| e.nom == "remoteipheader"));
        let mut hotes: Vec<Hote> = vec![];
        for d in l.iter().filter(|d| d.nom == "virtualhost") {
            let mut ou = vec![];
            for a in &d.args {
                let (h, p) = match a.rsplit_once(':') {
                    Some((h, p)) if !h.contains(':') || h.ends_with(']') => (h, p),
                    _ => (a.as_str(), "*"),
                };
                let h = h.trim_matches(['[', ']']);
                let port = p.parse().ok();
                if p != "*" && port.is_none() {
                    self.dire(d, "manual", "Port de VirtualHost illisible : non repris.");
                    continue;
                }
                ou.push((match h {
                    "*" | "_default_" | "" | "0.0.0.0" | "::" => None,
                    h if super::est_ip(h) => Some(h.to_string()),
                    _ => {
                        self.dire(d, "manual", format!("Adresse de VirtualHost donnée par un nom : à saisir à la place de {PLACE_A}."));
                        Some(PLACE_A.to_string())
                    }
                }, port));
            }
            let mut noms: Vec<String> = proche(&[&d.enfants], "servername").iter().map(|x| nom_seul(x.arg(0))).collect();
            if noms.is_empty() {
                noms.extend(proche(&[l], "servername").iter().map(|x| nom_seul(x.arg(0))));
                self.dire(d, "verify", "VirtualHost sans ServerName : Apache prend celui du serveur principal ou le nom de la machine. À vérifier.");
            }
            noms.extend(d.fils("serveralias").flat_map(|x| &x.args).map(|x| x.to_lowercase()));
            hotes.push(Hote { d, ou, noms });
        }
        // Le serveur principal ne compte que s'il transmet quelque chose.
        let principal = Dir { nom: String::new(), args: vec![], n: 1, f: 0, enfants: vec![] };
        let transmet = l.iter().any(|d| d.nom.starts_with("proxypass") && d.nom.len() <= 14 || SECTIONS.contains(&d.nom.as_str()) && d.enfants.iter().any(|x| x.nom == "proxypass"));

        // `(adresse, port, v6)` de chaque écoute.
        let mut ecoutes: Vec<(Option<String>, u16, bool, String)> = vec![];
        let mut dites = false;
        for d in l.iter().filter(|d| d.nom == "listen") {
            dites = true;
            let lu = if crate::outils::chiffres(d.arg(0)) { d.arg(0).parse().ok().map(|p| (String::new(), p)) } else { hote_port(d.arg(0), 0).filter(|x| x.1 > 0) };
            let Some((h, p)) = lu.filter(|x: &(String, u16)| x.1 > 0) else {
                self.dire(d, "manual", "Adresse ou port d'écoute illisible : écoute non reprise.");
                continue;
            };
            if h.starts_with("127.") || h == "::1" || h == "localhost" {
                self.dire(d, "verify", "Écoute réservée à la machine d'origine : non publiée.");
                continue;
            }
            let v6 = d.arg(0).starts_with('[');
            let a = Some(h).filter(|h| !matches!(h.as_str(), "" | "*" | "0.0.0.0" | "::"));
            if !ecoutes.iter().any(|e| e.0 == a && e.1 == p && e.2 == v6) {
                ecoutes.push((a, p, v6, self.fichiers.lieu(d.f, d.n)));
            }
        }
        let double = |e: &(Option<String>, u16, bool, String), l: &[(Option<String>, u16, bool, String)]| e.2 && e.0.is_none() && l.iter().any(|x| !x.2 && x.0.is_none() && x.1 == e.1);
        let (doubles, mut ecoutes): (Vec<_>, Vec<_>) = ecoutes.clone().into_iter().partition(|e| double(e, &ecoutes));
        for e in doubles {
            self.adc.points.push(point("verify", e.3, DOUBLE_V6));
        }
        // Des fichiers de sites donnés seuls : les ports sont ceux des VirtualHost.
        for h in &hotes {
            for (a, p) in &h.ou {
                let Some(p) = p else { continue };
                if ecoutes.iter().any(|e| e.1 == *p && (e.0.is_none() || a.is_none() || e.0 == *a)) {
                    continue;
                }
                if dites && !self.manque {
                    self.dire(h.d, "info", format!("Aucune écoute (Listen) sur le port {p} pour ce VirtualHost : Apache ne le sert pas, il n'est pas repris."));
                } else {
                    self.une_fois("info", "Directive Listen absente des fichiers donnés : les ports sont ceux des VirtualHost.");
                    ecoutes.push((None, *p, false, self.fichiers.lieu(h.d.f, h.d.n)));
                }
            }
        }
        if !dites && hotes.is_empty() && transmet {
            self.une_fois("verify", "Aucune écoute (Listen) dans les fichiers donnés : port 80 supposé.");
            ecoutes.push((None, 80, false, "Apache".into()));
        }
        let mut ports: Vec<u16> = uniques(ecoutes.iter().map(|e| e.1));
        ports.sort_unstable();
        for p in ports {
            let ici: Vec<_> = ecoutes.iter().filter(|e| e.1 == p).cloned().collect();
            let sur = |a: &Option<String>| hotes.iter().enumerate().filter(|(_, h)| h.ou.iter().any(|(x, q)| x == a && q.is_none_or(|q| q == p))).map(|x| x.0).collect::<Vec<usize>>();
            // Une adresse écrite dans un VirtualHost l'emporte sur « * ».
            let precises = uniques(hotes.iter().flat_map(|h| h.ou.iter().filter(|x| x.0.is_some() && x.1.is_none_or(|q| q == p)).map(|x| x.0.clone())));
            for a in &precises {
                let l2 = sur(a);
                if ici.iter().any(|e| e.0.is_none() || e.0 == *a) {
                    let lieu = self.fichiers.lieu(hotes[l2[0]].d.f, hotes[l2[0]].d.n);
                    self.service(l, &hotes, &principal, &l2, vec![(a.clone(), p, lieu)]);
                }
            }
            let reste: Vec<_> = ici.iter().filter(|e| e.0.is_none() || !precises.contains(&e.0)).map(|e| (e.0.clone(), e.1, e.3.clone())).collect();
            if reste.is_empty() {
                continue;
            }
            let g = sur(&None);
            if !g.is_empty() || transmet {
                self.service(l, &hotes, &principal, &g, reste);
            } else if precises.is_empty() {
                self.adc.points.push(point("info", reste[0].2.clone(), format!("Port {p} : aucun VirtualHost ni envoi vers un serveur, non repris.")));
            }
        }
        // Un VirtualHost sans écoute publiée n'ouvre rien : c'est déjà dit.
        for h in &hotes {
            if !self.vus.contains(&place(h.d)) {
                self.vu(h.d);
            }
        }
        for d in l.iter().chain(hotes.iter().flat_map(|h| &h.d.enfants)).filter(|d| matches!(d.nom.as_str(), "proxy" | "proxymatch") && refuse_dedans(&d.enfants) && !self.vus.contains(&place(d))).collect::<Vec<_>>() {
            self.dire(d, "manual", "ACCÈS ÉLARGI possible : ce <Proxy> contient des règles d'accès, mais ne correspond à aucun envoi repris. À vérifier.");
            self.vu(d);
        }
        for d in reecritures(l).into_iter().filter(|d| refuse(d) && !self.vus.contains(&place(d))).collect::<Vec<_>>() {
            self.dire(d, "verify", "RewriteRule du serveur principal : sans « RewriteOptions Inherit », Apache ne l'applique pas aux VirtualHost. Non reprise.");
            self.vu(d);
        }
        self.garde(l, false);
    }
    fn service(&mut self, main: &[Dir], hotes: &[Hote], principal: &Dir, l: &[usize], ecoutes: Vec<(Option<String>, u16, String)>) {
        let port = ecoutes[0].1;
        let vide = Hote { d: principal, ou: vec![], noms: vec![] };
        // Sans VirtualHost, le serveur principal répond.
        let h = |i: usize| hotes.get(i).unwrap_or(&vide);
        let membres: Vec<usize> = if l.is_empty() { vec![usize::MAX] } else { l.to_vec() };
        let defaut = membres[0];
        let titre = membres.iter().find_map(|i| h(*i).noms.iter().find(|n| super::nom_dns(n)).cloned()).unwrap_or("apache".into());
        let mut nom = format!("{titre}_{port}");
        if self.adc.services.iter().any(|s| s.nom == nom) {
            nom = format!("{nom}_{}", ecoutes[0].0.as_deref().unwrap_or("reste"));
        }
        let c0 = [main, &h(defaut).d.enfants[..]];
        let ms = |n: &str| proche(&c0, n).and_then(|d| duree(d.arg(0)));
        let mut s = Service { nom, lieu: ecoutes[0].2.clone(), actif: true, http: true, ..Default::default() };
        s.delais = Delais { client: ms("timeout"), inactif: ms("keepalivetimeout").filter(|x| *x > 0), ..Default::default() };
        let mut bloques = vec![];
        let chiffre = marche(&c0, "sslengine");
        let (tls, verifie) = if chiffre { let (t, v) = self.tls(main, &membres.iter().map(|i| h(*i).d).collect::<Vec<_>>(), &mut bloques); (Some(t), v) } else { (None, false) };
        for i in &membres {
            if marche(&[main, &h(*i).d.enfants], "sslengine") != chiffre {
                self.dire(h(*i).d, "manual", "VirtualHost avec et sans TLS sur la même écoute : le réglage du premier s'applique à tous.");
            }
        }
        let proxy = main.iter().any(|d| d.nom == "remoteipproxyprotocol" && d.arg(0).eq_ignore_ascii_case("on")) || marche(&c0, "remoteipproxyprotocol");
        s.ecoutes = ecoutes.into_iter().map(|(adresse, port, lieu)| Ecoute { lieu, adresse, port, tls: tls.clone(), proxy }).collect();

        let mut noms: Vec<(usize, Cond)> = vec![];
        for i in &membres {
            noms.extend(h(*i).noms.iter().map(|n| (*i, nom_cond(n))));
        }
        let garde = |k: usize, i: usize, x: &Cond| i != defaut || noms[k + 1..].iter().any(|(j, y)| *j != defaut && croise(x, y));
        let ordre: Vec<(usize, Cond)> = noms.iter().enumerate().filter(|(k, (i, x))| garde(*k, *i, x)).map(|x| x.1.clone()).collect();
        let mut o = vec![];
        for (i, hote) in groupes(ordre).into_iter().chain([(defaut, Cond::Vrai)]) {
            let v = h(i);
            if bloques.contains(&(v.d.f, v.d.n)) {
                let d = proche(&[main, &v.d.enfants], "sslverifyclient").unwrap_or(v.d);
                o.push(regle(d, self.nom(d, "SSLVerifyClient"), hote.clone(), Action::Auth));
            }
            self.hote(main, v, &hote, chiffre, verifie, &mut o);
        }
        s.defaut = defaut_final(&o);
        s.regles = o;
        self.adc.services.push(s);
    }
    /// Réglages TLS d'une écoute, et vrai si la cible vérifie elle-même le certificat du client.
    fn tls(&mut self, main: &[Dir], membres: &[&Dir], bloques: &mut Vec<(usize, usize)>) -> (TlsClient, bool) {
        let mut certs = vec![];
        let mut verifs = vec![];
        for (k, v) in membres.iter().enumerate() {
            let c = [main, &v.enfants[..]];
            let l = niveau(&c, &["sslcertificatefile"]);
            if l.len() > 1 {
                self.dire(l[1], "verify", "Deuxième certificat pour les mêmes noms (RSA et ECDSA) : seul le premier est repris.");
            }
            match l.first() {
                Some(d) => {
                    let n = nom_certificat(d.arg(0));
                    if !certs.contains(&n) {
                        certs.push(n);
                    }
                }
                None => self.dire(v, "manual", "Écoute TLS sans certificat dans la conf fournie : à indiquer sur la cible."),
            }
            if k > 0 && proche(&c, "sslprotocol").map(|d| &d.args) != proche(&[main, &membres[0].enfants], "sslprotocol").map(|d| &d.args) {
                self.dire(v, "verify", "Versions TLS différentes selon le VirtualHost d'une même écoute : celles du premier s'appliquent à tous.");
            }
            let ca = proche(&c, "sslcacertificatefile").map(|d| nom_certificat(d.arg(0)));
            let d = proche(&c, "sslverifyclient");
            verifs.push((*v, d.map_or("none".into(), |d| d.arg(0).to_lowercase()), ca, d));
        }
        if certs.is_empty() {
            certs.push(PLACE_A.into());
        }
        let c = [main, &membres[0].enfants[..]];
        let versions = self.versions(proche(&c, "sslprotocol"), membres[0]);
        let mut t = TlsClient { certs, versions, sni_strict: marche(&c, "sslstrictsnivhostcheck"), verif: VerifClient::Aucune, ca: None };
        let demande = |v: &str| !matches!(v, "none" | "optional_no_ca");
        if verifs.windows(2).all(|w| w[0].1 == w[1].1 && (w[0].2 == w[1].2 || !demande(&w[0].1))) {
            let (_, v, ca, d) = &verifs[0];
            t.ca = ca.clone();
            t.verif = match v.as_str() {
                "optional" => VerifClient::Optionnelle,
                x if !demande(x) => VerifClient::Aucune,
                _ => VerifClient::Exigee,
            };
            if let (Some(d), true) = (d, t.verif != VerifClient::Aucune && ca.is_none()) {
                self.dire(d, "manual", "Certificat client vérifié, mais autorité (SSLCACertificateFile) absente de la conf : à saisir.");
            }
        } else {
            for (h, v, _, d) in &verifs {
                match (v.as_str(), d) {
                    ("optional", Some(d)) => self.dire(d, "manual", "Certificat client facultatif pour une partie des noms de l'écoute : la cible ne le demande pas. À séparer en deux services."),
                    (v, _) if demande(v) => bloques.push((h.f, h.n)),
                    _ => {}
                }
            }
        }
        for (_, v, _, d) in &verifs {
            if let ("optional_no_ca", Some(d)) = (v.as_str(), d) {
                self.dire(d, "manual", "Certificat client demandé sans être vérifié (optional_no_ca), un autre service le contrôle : non repris, les serveurs ne le reçoivent plus.");
            }
        }
        let verifie = t.verif == VerifClient::Exigee && t.ca.as_ref().is_some_and(|c| !c.contains(PLACE_A));
        (t, verifie)
    }
    fn versions(&mut self, d: Option<&Dir>, v: &Dir) -> Versions {
        let mut o = [false; 4];
        let l: Vec<String> = d.map_or(vec!["all".into()], |d| d.args.iter().map(|a| a.to_lowercase()).collect());
        for a in &l {
            let (signe, n) = match a.strip_prefix(['+', '-']) {
                Some(x) => (a.as_bytes()[0], x),
                None => (b' ', a.as_str()),
            };
            let vise = match n {
                "all" => [true; 4],
                "tlsv1" => [true, false, false, false],
                "tlsv1.1" => [false, true, false, false],
                "tlsv1.2" => [false, false, true, false],
                "tlsv1.3" => [false, false, false, true],
                _ => [false; 4],
            };
            // Un nom sans signe remplace ce qui précède.
            if signe == b' ' && n != "sslv3" {
                o = vise;
            } else {
                (0..4).filter(|i| vise[*i]).for_each(|i| o[i] = signe != b'-');
            }
        }
        if o[0] || o[1] {
            self.dire(d.unwrap_or(v), "verify", "TLS 1.0 ou 1.1 encore admis, comme dans la source : à retirer si aucun client n'en a besoin.");
        }
        if o.contains(&true) { Versions(o) } else { Versions::entre(2, 3) }
    }

    // ---- Un VirtualHost

    fn hote(&mut self, main: &[Dir], h: &Hote, hote: &Cond, tls: bool, verifie: bool, o: &mut Vec<Regle>) {
        let vh = &h.d.enfants[..];
        self.vus.insert(place(h.d));
        // Le serveur principal n'est lu qu'une fois quand c'est lui qui répond.
        let c: Vec<&[Dir]> = vec![main, vh];
        let (sections, envois) = self.envois(&c);
        let avec = |k: Cond| et(vec![hote.clone(), k]);

        // 1. RewriteRule, avec celles du serveur principal si les options en font hériter.
        let mut par_reecriture = vec![];
        let seul = h.d.nom.is_empty();
        let regles = if seul { reecritures(main) } else { self.heritees(main, vh, h.d) };
        if regles.iter().any(|d| d.nom == "rewriterule") {
            // Le code d'Apache 2.4 fait hériter RewriteEngine d'un VirtualHost à l'autre, contre sa documentation.
            let moteur = proche(&c, "rewriteengine");
            if moteur.is_some_and(|d| d.arg(0).eq_ignore_ascii_case("on")) {
                if !seul && !vh.iter().any(|d| d.nom == "rewriteengine") {
                    self.dire(h.d, "verify", "« RewriteEngine On » vient du serveur principal : Apache 2.4 en fait hériter ce VirtualHost, même si sa documentation dit le contraire. Ses RewriteRule sont reprises.");
                }
                self.reecrire(&regles, hote, tls, verifie, o, &mut par_reecriture);
            } else {
                let grave = moteur.is_none() && regles.iter().any(|d| refuse(d));
                let (sev, msg) = if grave { ("manual", "ACCÈS ÉLARGI possible : RewriteRule qui refuse des demandes, sans « RewriteEngine On » dans les fichiers donnés. Non reprise. Si Apache l'applique, il manque un fichier.") } else { ("info", "RewriteRule sans « RewriteEngine On » : sans effet dans la source, non reprises.") };
                self.dire(regles.iter().find(|d| if grave { refuse(d) } else { d.nom == "rewriterule" }).copied().unwrap_or(h.d), sev, msg);
            }
        }
        for d in regles {
            self.vus.insert(place(d));
        }
        // 2. Redirect : ce qu'un ProxyPass prend n'y arrive pas.
        for d in vh.iter().chain(main).filter(|d| d.nom.starts_with("redirect")) {
            self.vus.insert(place(d));
            let Some((k, a)) = self.redirect(d, None, tls) else { continue };
            let (mut cond, mut pris) = (vec![k.clone()], false);
            for e in envois.iter().filter(|e| e.section.is_none() && croise(&e.cond, &k)) {
                if couvre(&e.cond, &k) {
                    pris = e.vers.is_some();
                    break;
                }
                if e.vers.is_some() {
                    cond.push(non(e.cond.clone()));
                }
            }
            if pris {
                self.dire(d, "verify", "Redirection non reprise : un ProxyPass prend ces demandes avant elle dans la source. À vérifier.");
                continue;
            }
            o.push(regle(d, self.nom(d, "Redirect"), avec(et(cond)), a));
        }
        // 3. Accès. Un <Proxy> vise aussi ce qu'envoie une RewriteRule.
        let par_regle = par_reecriture.iter().map(|(k, d, url)| Envoi { d, cond: k.clone(), chemin: Err(d.arg(0).into()), vers: Some((url.clone(), vec![])), section: None });
        let tous: Vec<Envoi> = par_regle.chain(envois.iter().cloned()).collect();
        self.acces(&c, &sections, &tous, hote, verifie, o);
        // 4. Redirect placé dans une section : après l'accès.
        for z in sections.iter().rev() {
            for d in z.enfants.iter().filter(|d| d.nom.starts_with("redirect")) {
                self.vus.insert(place(d));
                if let Some((k, a)) = self.redirect(d, Some(vise(z).0), tls) {
                    o.push(regle(d, self.nom(d, "Redirect"), avec(k), a));
                }
            }
            z.enfants.iter().filter(|d| d.nom == "rewriterule").for_each(|d| self.vu(d));
            if z.enfants.iter().any(|d| d.nom == "rewriterule") && !proche(&[&z.enfants], "rewriteengine").is_some_and(|d| d.arg(0).eq_ignore_ascii_case("off")) {
                self.dire(z, "manual", "ACCÈS ÉLARGI possible : RewriteRule placées dans une section Location, non reprises. À refaire à la main.");
            }
        }
        // 5. Envois.
        for (k, d, url) in par_reecriture {
            let e = Envoi { d, cond: k, chemin: Err(d.arg(0).into()), vers: Some((url, vec![])), section: None };
            self.envoyer(&c, &sections, &e, hote, tls, o);
        }
        for e in &envois {
            self.envoyer(&c, &sections, e, hote, tls, o);
        }
        if !envois.iter().any(|e| e.cond == Cond::Vrai) {
            let explicite = proche(&c, "documentroot").is_some();
            let (sev, msg) = if explicite { ("manual", STATIQUE) } else { ("info", "Chemins que rien ne transmet à un serveur : refusés.") };
            o.push(coupe(h.d, self.nom(h.d, "VirtualHost, sans ProxyPass"), hote.clone(), Some(404), sev, msg));
        }
    }
    /// RewriteRule d'un VirtualHost et celles dont il hérite, dans l'ordre où Apache les range (mod_rewrite.c, config_server_merge).
    fn heritees<'b>(&mut self, main: &'b [Dir], vh: &'b [Dir], d: &Dir) -> Vec<&'b Dir> {
        let options = |l: &[Dir]| l.iter().filter(|d| d.nom == "rewriteoptions").flat_map(|d| d.args.iter().map(|a| a.to_lowercase())).collect::<Vec<_>>();
        let (base, siennes) = (options(main), options(vh));
        let ici = if siennes.is_empty() { &base } else { &siennes };
        let a = |l: &[String], n: &str| l.iter().any(|x| x == n);
        let descend = |n: &str| a(&base, n) && !a(ici, "ignoreinherit");
        let (mut propres, communes) = (reecritures(vh), reecritures(main));
        let apres = a(ici, "inherit") || descend("inheritdown");
        if communes.is_empty() || !apres && !a(ici, "inheritbefore") && !descend("inheritdownbefore") {
            return propres;
        }
        if !vh.iter().any(|d| d.nom.starts_with("rewrite")) {
            self.dire(d, "verify", "RewriteRule du serveur principal reprises ici (InheritDown). Apache 2.4 ne les applique peut-être pas à un VirtualHost sans aucune directive Rewrite : la cible est alors plus stricte.");
        }
        if apres {
            propres.extend(communes);
            return propres;
        }
        communes.into_iter().chain(propres).collect()
    }
    /// Sections Location dans l'ordre de fusion, et envois dans l'ordre où le premier qui répond gagne.
    fn envois<'b>(&mut self, c: &[&'b [Dir]]) -> (Vec<&'b Dir>, Vec<Envoi<'b>>) {
        let sections: Vec<&Dir> = c.iter().flat_map(|l| l.iter()).filter(|d| SECTIONS.contains(&d.nom.as_str())).collect();
        let mut o = vec![];
        let vers = |a: &[String]| a.first().filter(|u| *u != "!").map(|u| (u.clone(), a[1..].to_vec()));
        // Dans une section, la dernière gagne, et elle passe avant les autres ProxyPass.
        for (i, z) in sections.iter().enumerate().rev() {
            if let Some(d) = z.enfants.iter().rfind(|d| matches!(d.nom.as_str(), "proxypass" | "proxypassmatch")) {
                let (cond, chemin) = vise(z);
                o.push(Envoi { d, cond, chemin, vers: vers(&d.args), section: Some(i) });
            }
        }
        for d in c.iter().flat_map(|l| l.iter()).filter(|d| d.args.len() > 1) {
            let a = d.arg(0);
            let (cond, chemin) = match d.nom.as_str() {
                "proxypass" => (segment(a), Ok(a.to_string())),
                "proxypassmatch" => (regex(&Critere::CheminNormal, a, false), Err(a.to_string())),
                _ => continue,
            };
            o.push(Envoi { d, cond, chemin, vers: vers(&d.args[1..]), section: None });
        }
        (sections, o)
    }

    // ---- Accès

    fn acces<'b>(&mut self, c: &[&'b [Dir]], sections: &[&'b Dir], envois: &[Envoi], hote: &Cond, verifie: bool, o: &mut Vec<Regle>) {
        let mut zones: Vec<Zone<'b>> = vec![];
        for d in c.iter().flat_map(|l| l.iter()).filter(|d| matches!(d.nom.as_str(), "proxy" | "proxymatch") && protege(&d.enfants)) {
            let u = d.arg(0);
            let cond = if u == "*" || d.nom == "proxymatch" && matches!(u, ".*" | "^.*$" | "^") {
                Cond::Vrai
            } else if d.nom == "proxymatch" || u == "~" || u.trim_end_matches('*').contains(['*', '?', '[']) {
                inconnue("adresse de serveur visée par une expression")
            } else {
                let u = u.trim_end_matches('*');
                ou(envois.iter().filter_map(|e| vise_envoi(e, u)).collect())
            };
            // Sans envoi visé ici, un autre VirtualHost peut en avoir un : à dire à la fin.
            if cond == Cond::Faux {
                continue;
            }
            self.vus.insert(place(d));
            zones.push(Zone { d, cond: cond.clone(), l: d.enfants.iter().collect(), proxy: true });
            self.conditionnels(d.enfants.iter(), &cond, true, &mut zones);
        }
        zones.extend(sections.iter().map(|d| Zone { d, cond: vise(d).0, l: d.enfants.iter().collect(), proxy: false }));
        // Un bloc <If> passe en dernier, sur une condition non traduite.
        for z in sections {
            self.conditionnels(z.enfants.iter(), &vise(z).0, false, &mut zones);
        }
        self.conditionnels(c.iter().flat_map(|l| l.iter()), &Cond::Vrai, false, &mut zones);
        // Tout ce que porte une zone est traité plus bas, sauf ce qui n'est pas une règle d'accès.
        for z in &zones {
            for d in z.l.iter().filter(|d| !SI.contains(&d.nom.as_str()) && !d.nom.starts_with("re") || REQUIS.contains(&d.nom.as_str())) {
                self.vu(d);
            }
        }
        // <Limit> et <LimitExcept> : une zone de plus, pour ces méthodes.
        let mut toutes: Vec<Zone> = vec![];
        for z in zones {
            let par: Vec<&Dir> = z.l.iter().copied().filter(|d| matches!(d.nom.as_str(), "limit" | "limitexcept")).collect();
            let (d, cond, proxy, dehors) = (z.d, z.cond.clone(), z.proxy, z.l.clone());
            toutes.push(z);
            for l in par {
                let mut m = l.args.clone();
                if m.iter().any(|x| x == "GET") && !m.iter().any(|x| x == "HEAD") {
                    m.push("HEAD".into());
                }
                let m = test(Critere::Methode, Mode::Egal, m, false);
                let m = if l.nom == "limit" { m } else { non(m) };
                self.dire(l, "verify", "Règles d'accès limitées à des méthodes : pour les autres, la cible garde celles des sections précédentes, la source peut être plus ouverte.");
                toutes.push(Zone { d, cond: et(vec![cond.clone(), m]), l: l.enfants.iter().chain(dehors.iter().copied()).collect(), proxy });
            }
        }
        let zones = toutes;

        let (mut requis, mut compat): (Vec<Exigence>, Vec<Exigence>) = Default::default();
        for (i, z) in zones.iter().enumerate() {
            let fusion = z.l.iter().rfind(|d| d.nom == "authmerging").map_or("off".to_string(), |d| d.arg(0).to_lowercase());
            if fusion == "or" {
                self.dire(z.d, "verify", "AuthMerging Or : la cible exige les règles des deux sections, elle est plus stricte.");
            }
            let accord = |s: &Self, z: &Zone| {
                let l: Vec<&Dir> = z.l.iter().copied().filter(|d| REQUIS.contains(&d.nom.as_str())).collect();
                (!l.is_empty()).then(|| s.tous(&l, "requireany", verifie).ok)
            };
            let refus = |s: &Self, z: &Zone| s.compat(&z.l);
            let any = z.l.iter().rfind(|d| d.nom == "satisfy").is_some_and(|d| d.arg(0).eq_ignore_ascii_case("any"));
            // Satisfy Any : l'une des deux règles suffit. Chacune vient de la dernière section qui couvre celle-ci.
            if any {
                let avant = || zones[..=i].iter().rev().filter(|x| couvre(&x.cond, &z.cond));
                let g = avant().find_map(|x| accord(self, x));
                let r = avant().find_map(|x| refus(self, x));
                if let (Some(g), Some(r)) = (g, r) {
                    requis.push(Exigence { d: z.d, zone: z.cond.clone(), refus: et(vec![r, non(g)]), cumul: false });
                    compat.push(Exigence { d: z.d, zone: z.cond.clone(), refus: Cond::Faux, cumul: false });
                    if zones[i + 1..].iter().any(|x| croise(&x.cond, &z.cond) && (accord(self, x).is_some() || refus(self, x).is_some()) && !x.l.iter().any(|d| d.nom == "satisfy")) {
                        self.dire(z.d, "verify", "« Satisfy Any » hérité par une section plus précise : la cible y exige les deux règles, elle est plus stricte.");
                    }
                    continue;
                }
            }
            if let Some(g) = accord(self, z) {
                requis.push(Exigence { d: z.d, zone: z.cond.clone(), refus: non(g), cumul: matches!(fusion.as_str(), "and" | "or") });
            }
            if let Some(r) = refus(self, z) {
                compat.push(Exigence { d: z.d, zone: z.cond.clone(), refus: r, cumul: false });
            }
        }
        for (l, quoi) in [(&requis, "Require"), (&compat, "Allow et Deny")] {
            for (i, e) in l.iter().enumerate() {
                let suivantes = || l[i + 1..].iter().filter(|x| !x.cumul);
                if e.refus == Cond::Faux || suivantes().any(|x| couvre(&x.zone, &e.zone)) {
                    continue;
                }
                self.bloc += 1;
                let bloc = self.bloc;
                for x in suivantes().filter(|x| croise(&x.zone, &e.zone)) {
                    o.push(Regle { bloc, ..regle(x.d, self.nom(x.d, &format!("{quoi}, section plus précise")), x.zone.clone(), Action::Autoriser) });
                }
                o.push(Regle { bloc, ..regle(e.d, self.nom(e.d, quoi), et(vec![hote.clone(), e.zone.clone(), e.refus.clone()]), Action::Refus(Some(403))) });
            }
        }
        // Exigences qui s'ajoutent toujours.
        for z in &zones {
            let ici = |k: Cond| et(vec![hote.clone(), z.cond.clone(), k]);
            for d in &z.l {
                let (nom, cond, action) = match d.nom.as_str() {
                    "sslrequiressl" => ("SSLRequireSSL", non(tls()), Action::Refus(Some(403))),
                    "sslverifyclient" if !verifie && matches!(d.arg(0).to_lowercase().as_str(), "require" | "optional") => ("SSLVerifyClient", Cond::Vrai, Action::Auth),
                    "sslrequire" if d.args.iter().any(|a| a.contains("SSL_CLIENT") || a.contains("REMOTE_USER")) => ("SSLRequire", Cond::Vrai, Action::Auth),
                    "sslrequire" => ("SSLRequire", inconnue("expression SSLRequire"), Action::Refus(Some(403))),
                    "allowmethods" if !d.args.iter().any(|a| a.eq_ignore_ascii_case("reset")) => {
                        let mut m: Vec<String> = d.args.iter().map(|x| x.to_uppercase()).collect();
                        if m.contains(&"GET".into()) && !m.contains(&"HEAD".into()) {
                            m.push("HEAD".into());
                        }
                        ("AllowMethods", non(test(Critere::Methode, Mode::Egal, m, false)), Action::Refus(Some(405)))
                    }
                    _ => continue,
                };
                o.push(regle(d, self.nom(d, nom), ici(cond), action));
            }
        }
    }
    fn tous(&self, l: &[&Dir], genre: &str, verifie: bool) -> Avis {
        let l: Vec<Avis> = l.iter().map(|d| match d.nom.as_str() {
            "require" => self.require(&d.args, verifie),
            g => self.tous(&d.enfants.iter().filter(|x| REQUIS.contains(&x.nom.as_str())).collect::<Vec<_>>(), g, verifie),
        }).collect();
        let franc = l.iter().any(|a| a.franc);
        match genre {
            "requireall" => {
                let mut k: Vec<Cond> = l.iter().map(|a| if a.franc { a.ok.clone() } else { non(a.ko.clone()) }).collect();
                if !franc {
                    k.push(ou(l.iter().map(|a| a.ok.clone()).collect()));
                }
                Avis { ok: et(k), ko: ou(l.into_iter().map(|a| a.ko).collect()), franc }
            }
            "requirenone" => Avis { ok: Cond::Faux, ko: ou(l.into_iter().map(|a| a.ok).collect()), franc: false },
            _ => {
                let ok = reunir(l.iter().map(|a| a.ok.clone()).collect());
                let ko = if franc { non(ok.clone()) } else { et(vec![non(ok.clone()), ou(l.into_iter().map(|a| a.ko).collect())]) };
                Avis { ok, ko, franc }
            }
        }
    }
    fn require(&self, a: &[String], verifie: bool) -> Avis {
        let (neg, a) = match a.first() {
            Some(n) if n.eq_ignore_ascii_case("not") => (true, &a[1..]),
            _ => (false, a),
        };
        let reste = a.get(1..).unwrap_or(&[]);
        let k = match a.first().map_or(String::new(), |x| x.to_lowercase()).as_str() {
            "all" => if reste.first().is_some_and(|x| x.eq_ignore_ascii_case("granted")) { Cond::Vrai } else { Cond::Faux },
            "ip" => self.adresses(reste),
            "local" => self.adresses(&["127.0.0.0/8".into(), "::1".into()]),
            "method" => test(Critere::Methode, Mode::Egal, reste.iter().flat_map(|m| if m == "GET" { vec![m.clone(), "HEAD".into()] } else { vec![m.clone()] }).collect(), false),
            "ssl" => tls(),
            "ssl-verify-client" => if verifie { Cond::Vrai } else { auth() },
            "host" | "forward-dns" => inconnue("nom de machine du client"),
            "env" => inconnue("variable posée par la source"),
            "expr" if !reste.iter().any(|x| ["REMOTE_USER", "SSL_CLIENT", "AUTH", "OIDC"].iter().any(|m| x.to_uppercase().contains(m))) => inconnue("expression Require expr"),
            // Compte, groupe, annuaire, ou un contrôle qu'on ne connaît pas : bloqué plutôt qu'ouvert.
            _ if neg => return Avis { ok: Cond::Faux, ko: non(auth()), franc: false },
            _ => auth(),
        };
        if neg { Avis { ok: Cond::Faux, ko: k, franc: false } } else { Avis { ok: k.clone(), ko: non(k), franc: true } }
    }
    fn adresses(&self, l: &[String]) -> Cond {
        if self.relais {
            return inconnue("adresse du client lue dans un en-tête");
        }
        source(&l.iter().map(|x| {
            // « 10.1.0.0/255.255.0.0 » et « 10.1 » s'écrivent en réseau avec préfixe.
            if let Some((r, m)) = x.split_once('/') {
                if let Ok(m) = m.parse::<std::net::Ipv4Addr>() {
                    let b = u32::from(m);
                    if b.leading_ones() + b.trailing_zeros() == 32 || b == 0 {
                        return format!("{r}/{}", b.leading_ones());
                    }
                }
            }
            ip_partielle(x).unwrap_or(x.clone())
        }).collect::<Vec<_>>())
    }
    /// Demandes refusées par Order, Allow et Deny ; `None` : aucune de ces directives.
    fn compat(&self, l: &[&Dir]) -> Option<Cond> {
        if !l.iter().any(|d| COMPAT.contains(&d.nom.as_str())) {
            return None;
        }
        let vises = |nom: &str| {
            reunir(l.iter().filter(|d| d.nom == nom).flat_map(|d| d.args.iter().filter(|a| !a.eq_ignore_ascii_case("from"))).map(|a| match a.to_lowercase().as_str() {
                "all" => Cond::Vrai,
                x if x.starts_with("env=") => inconnue("variable posée par la source"),
                // Un nom de machine n'est pas une adresse.
                x if x.contains(|c: char| c.is_ascii_alphabetic()) && !x.contains(':') => inconnue("nom de machine du client"),
                _ => self.adresses(std::slice::from_ref(a)),
            }).collect())
        };
        let (a, d) = (vises("allow"), vises("deny"));
        let ordre: String = l.iter().rfind(|d| d.nom == "order").map_or(String::new(), |d| d.args.concat().to_lowercase());
        Some(if ordre == "allow,deny" || ordre == "mutual-failure" { ou(vec![non(a), d]) } else { et(vec![d, non(a)]) })
    }

    // ---- Redirections

    fn redirect(&mut self, d: &Dir, section: Option<Cond>, tls: bool) -> Option<(Cond, Action)> {
        let mut a = d.args.clone();
        let mut code = match d.nom.as_str() {
            "redirectpermanent" => 301,
            _ => 302,
        };
        if matches!(d.nom.as_str(), "redirect" | "redirectmatch") {
            if let Some(c) = code_redirection(d) {
                code = c;
                a.remove(0);
            }
        }
        let motif = d.nom == "redirectmatch";
        let refus = !(300..400).contains(&code);
        // Dans une section, le chemin est celui de la section.
        let de = if section.is_some() && (a.len() == 1 || refus && a.is_empty()) { None } else if a.is_empty() { return None } else { Some(a.remove(0)) };
        let k = match &de {
            None => Cond::Vrai,
            Some(r) if motif => regex(&Critere::CheminNormal, r, false),
            Some(p) => segment(p),
        };
        let cond = et(vec![section.unwrap_or(Cond::Vrai), k]);
        if refus {
            return Some((cond, Action::Refus(Some(code))));
        }
        let Some(u) = a.first() else {
            self.dire(d, "manual", "Redirection sans adresse lisible : non reprise.");
            return None;
        };
        let texte = |u: &str| absolue(if u.contains("%{") || motif && u.contains('$') { Valeur::Perdue("adresse calculée par la source".into()) } else { assembler(vec![Morceau::Texte(u.into())], u) }, tls);
        let but = match &de {
            None => But::Lieu(texte(u)),
            Some(p) if !motif => vers_suite(p, texte(u)),
            Some(r) => match (prefixe_capture(r), u.strip_suffix("$1")) {
                (Some(p), Some(v)) => vers_suite(&p, if v.is_empty() { absolue(Valeur::Connue(vec![Morceau::Hote]), tls) } else { texte(v) }),
                _ => But::Lieu(texte(u)),
            },
        };
        Some((cond, Action::Rediriger(Redirection { but, code, sans_requete: false })))
    }
    /// RewriteRule d'un serveur, dans l'ordre. `envois` reçoit celles qui transmettent (drapeau P).
    fn reecrire<'b>(&mut self, l: &[&'b Dir], hote: &Cond, tls: bool, verifie: bool, o: &mut Vec<Regle>, envois: &mut Vec<(Cond, &'b Dir, String)>) {
        let mut conds: Vec<(Cond, bool)> = vec![];
        let mut sauts: Vec<(usize, Cond)> = vec![];
        let mut chaine: Option<Cond> = None;
        // Demandes dont le sort est déjà réglé.
        let mut finies: Vec<Cond> = vec![];
        for &d in l {
            if d.nom == "rewritecond" {
                let f = drapeaux(d.arg(2));
                conds.push((condition(d, &f, tls, verifie, self.relais), f.iter().any(|x| matches!(x.0.as_str(), "or" | "ornext"))));
                continue;
            }
            if d.nom != "rewriterule" {
                continue;
            }
            let f = drapeaux(d.arg(2));
            let a = |n: &[&str]| f.iter().find(|x| n.contains(&x.0.as_str())).map(|x| x.1.clone());
            let (neg, motif) = d.arg(0).strip_prefix('!').map_or((false, d.arg(0)), |x| (true, x));
            let vise = regex(&Critere::CheminNormal, motif, a(&["nc", "nocase"]).is_some());
            // « A [OR] B » puis C : (A ou B) et C.
            let (mut k, mut groupe) = (vec![if neg { non(vise) } else { vise }], vec![]);
            for (c, suite) in conds.drain(..) {
                groupe.push(c);
                if !suite {
                    k.push(reunir(std::mem::take(&mut groupe)));
                }
            }
            if !groupe.is_empty() {
                k.push(reunir(groupe));
            }
            k.extend(chaine.take());
            k.extend(sauts.iter().map(|s| non(s.1.clone())));
            sauts.retain_mut(|s| {
                s.0 -= 1;
                s.0 > 0
            });
            let k = et(k);
            if a(&["c", "chain"]).is_some() {
                chaine = Some(k.clone());
            }
            if let Some(n) = a(&["s", "skip"]).and_then(|n| n.parse::<usize>().ok()).filter(|n| *n > 0) {
                sauts.push((n, k.clone()));
            }
            let ici = et(vec![hote.clone(), k.clone()]);
            let nom = self.nom(d, "RewriteRule");
            let pose = |r: Regle| Regle { bloc: 1, ..r };
            let (vers, code) = (d.arg(1), a(&["r", "redirect"]));
            let absolu = ["http://", "https://", "ws://", "wss://"].iter().any(|p| vers.starts_with(p));
            let code_n = match code.as_deref() {
                Some("permanent") => 301,
                Some("seeother") => 303,
                Some(x) => x.parse().unwrap_or(302),
                None => 302,
            };
            if a(&["f", "forbidden"]).is_some() {
                o.push(pose(regle(d, nom, ici, Action::Refus(Some(403)))));
            } else if a(&["g", "gone"]).is_some() {
                o.push(pose(regle(d, nom, ici, Action::Refus(Some(410)))));
            } else if code.is_some() && !(300..400).contains(&code_n) {
                o.push(pose(regle(d, nom, ici, Action::Refus(Some(code_n)))));
            } else if a(&["p", "proxy"]).is_some() {
                // L'accès est contrôlé avant l'envoi : la route vient plus tard.
                o.push(pose(regle(d, self.nom(d, "RewriteRule, envoi"), ici, Action::Autoriser)));
                envois.push((et([k.clone()].into_iter().chain(finies.iter().map(|x| non(x.clone()))).collect()), d, vers.into()));
                finies.push(k);
            } else if vers == "-" {
                if a(&["l", "last", "end"]).is_some() {
                    o.push(pose(regle(d, self.nom(d, "RewriteRule, arrêt"), ici, Action::Autoriser)));
                    finies.push(k);
                } else if a(&["e", "env", "co", "cookie"]).is_some() {
                    self.dire(d, "verify", "RewriteRule qui pose une variable ou un cookie : non reprise.");
                }
            } else if code.is_some() || absolu {
                let (corps, requete) = match vers.split_once('?') {
                    Some((c, "")) => (c, true),
                    _ => (vers, a(&["qsd", "qsdiscard"]).is_some()),
                };
                let but = match (prefixe_capture(motif).filter(|_| !neg), corps.strip_suffix("$1")) {
                    (Some(p), Some(v)) => vers_suite(&p, if v.is_empty() { absolue(Valeur::Connue(vec![Morceau::Hote]), tls) } else { absolue(texte_variable(v, tls), tls) }),
                    _ => match absolue(texte_variable(corps, tls), tls) {
                        // La chaîne de requête suit d'elle-même.
                        Valeur::Connue(mut l) if l.last() == Some(&Morceau::Chemin) => {
                            l.pop();
                            vers_suite("", Valeur::Connue(l))
                        }
                        v => But::Lieu(v),
                    },
                };
                let mut r = regle(d, nom, ici, Action::Rediriger(Redirection { sans_requete: requete, code: code_n, but }));
                if matches!(&r.action, Action::Rediriger(Redirection { but: But::Lieu(_), .. })) && !requete && !corps.contains('?') {
                    marque(&mut r.marques, "verify", "Redirection : la chaîne de requête n'est plus ajoutée à la nouvelle adresse.");
                }
                o.push(pose(r));
            } else {
                o.push(pose(reecriture_perdue(d, nom, ici)));
            }
        }
    }

    // ---- Envoi vers les serveurs

    #[allow(clippy::too_many_arguments)]
    fn envoyer(&mut self, c: &[&[Dir]], sections: &[&Dir], e: &Envoi, hote: &Cond, tls: bool, o: &mut Vec<Regle>) {
        let d = e.d;
        let nom = self.nom(d, match d.nom.as_str() { "proxypassmatch" => "ProxyPassMatch", "rewriterule" => "RewriteRule, envoi", _ => "ProxyPass" });
        let cond = et(vec![hote.clone(), e.cond.clone()]);
        let Some((url, params)) = &e.vers else {
            o.push(coupe(d, self.nom(d, "ProxyPass !"), cond, Some(404), "manual", STATIQUE));
            return;
        };
        let refuse = |m: &str| coupe(d, nom.clone(), cond.clone(), Some(503), "manual", m);
        let Some((chiffre, hote_url, chemin_url, groupe)) = adresse(url) else {
            o.push(refuse("Protocole ou adresse de serveur non pris en charge (AJP, FastCGI, socket locale, variable, identifiant…) : ces demandes sont refusées sur la cible."));
            return;
        };
        let lieu = self.fichiers.lieu(d.f, d.n);
        let mut pool = pool_vide(if groupe { hote_url.clone() } else { hote_url.replace([':', '[', ']'], "_") }, lieu, true);
        let mut reglages: Vec<String> = params.clone();
        let mut base = String::new();
        if groupe {
            let Some(b) = self.groupe(c, &hote_url, &mut pool, &mut reglages) else {
                o.push(refuse("Aucun serveur utilisable dans ce groupe : ces demandes sont refusées sur la cible."));
                return;
            };
            base = b;
        } else if let Some((a, p)) = hote_port(&hote_url, if chiffre { 443 } else { 80 }) {
            let mut m = membre(a.clone(), a, p);
            m.tls = chiffre.then(|| self.tls_serveur(c, &m.adresse, &mut pool.marques));
            pool.membres.push(m);
        } else {
            o.push(refuse("Adresse de serveur illisible : ces demandes sont refusées sur la cible."));
            return;
        }
        let v = |n: &str| reglages.iter().rev().find_map(|p| p.split_once('=').filter(|x| x.0.eq_ignore_ascii_case(n)).map(|x| x.1.to_string()));
        let ms = |n: &str| proche(c, n).and_then(|d| duree(d.arg(0)));
        pool.delais = Delais { serveur: v("timeout").and_then(|x| duree(&x)).or(ms("proxytimeout")).or(ms("timeout")), connexion: v("connectiontimeout").and_then(|x| duree(&x)), ..Default::default() };
        if let Some(m) = v("lbmethod") {
            pool.methode = match m.as_str() {
                "byrequests" => Methode::Tour,
                "bybusyness" => Methode::MoinsDeConnexions,
                m => Methode::Autre(mot_cle(m).into()),
            };
        }
        if let Some(n) = v("stickysession") {
            let n = n.split('|').next().unwrap_or("").to_string();
            // Le cookie que pose Apache lui-même, ou celui d'une application.
            let pose = c.iter().flat_map(|l| l.iter()).any(|d| pose_route(d) && d.args.iter().any(|a| a.starts_with(&format!("{n}="))));
            if super::nom_entete(&n) {
                pool.persistance = Some(Persistance::Cookie { nom: if pose { n } else { format!("{n}_LB") }, httponly: false, secure: false, reecrit: false });
                if !pose {
                    marque(&mut pool.marques, "verify", "Persistance qui suivait le cookie de l'application : la cible pose le sien à côté, sans toucher à celui de l'application.");
                }
            } else {
                marque(&mut pool.marques, "manual", "Persistance au nom de cookie illisible : non reprise, un client peut changer de serveur.");
            }
        }
        // Chemin envoyé aux serveurs.
        let vers = format!("{}{chemin_url}", base.trim_end_matches('/'));
        let r = match &e.chemin {
            Ok(de) => Some(Reecriture { de: de.clone(), vers }),
            Err(r) => match (vers.strip_suffix("$1"), vers.contains(['$', '%'])) {
                (Some(v), _) if !v.contains(['$', '%']) => prefixe_capture(r).map(|de| Reecriture { de, vers: v.into() }),
                (_, false) if d.nom != "rewriterule" => Some(Reecriture { de: String::new(), vers: vers.trim_end_matches('/').into() }),
                _ if vers == "%{REQUEST_URI}" => Some(Reecriture { de: String::new(), vers: String::new() }),
                _ => None,
            },
        };
        let Some(r) = r else {
            o.push(refuse(REECRITURE));
            return;
        };
        if adresse_secrete(&r.vers) {
            o.push(refuse("Adresse de serveur qui peut porter un secret : ces demandes sont refusées sur la cible."));
            return;
        }
        // « ProxyPass / http://serveur » sans barre finale : l'intention ne fait pas de doute.
        if r.de != r.vers && !(r.de == "/" && r.vers.is_empty()) {
            if r.vers.is_empty() {
                marque(&mut pool.marques, "verify", "Le début du chemin est retiré avant l'envoi : une demande qui s'arrête à ce début part avec un chemin vide.");
            }
            marque(&mut pool.marques, "verify", "Chemin réécrit avant l'envoi : les redirections et cookies que renvoient les serveurs gardent leur propre chemin (ProxyPassReverse n'est pas repris).");
            pool.chemin = Some(r);
        }
        self.entetes(c, sections, e, &hote_url, groupe, tls, &mut pool);
        let n = ranger_pool(&mut self.adc, &mut self.faits, &hote_url, pool);
        o.push(regle(d, nom.clone(), cond.clone(), Action::Pool(n)));
    }
    /// Remplit un pool avec les BalancerMember ; rend le chemin commun à tous les serveurs.
    fn groupe(&mut self, c: &[&[Dir]], nom: &str, pool: &mut Pool, reglages: &mut Vec<String>) -> Option<String> {
        let vise = |u: &str| u.trim_end_matches(['/', '*']).strip_prefix("balancer://").is_some_and(|x| x.eq_ignore_ascii_case(nom));
        let mut l: Vec<(&Dir, &[String])> = vec![];
        let mut poses = vec![];
        for d in c.iter().flat_map(|l| l.iter()) {
            match d.nom.as_str() {
                "proxy" if vise(d.arg(0)) => {
                    pool.lieu = self.fichiers.lieu(d.f, d.n);
                    l.extend(d.fils("balancermember").map(|x| (x, &x.args[..])));
                    poses.extend(d.fils("proxyset").flat_map(|x| x.args.clone()));
                }
                "balancermember" if vise(d.arg(0)) => l.push((d, &d.args[1..])),
                "proxyset" if vise(d.arg(0)) => poses.extend(d.args[1..].to_vec()),
                _ => {}
            }
        }
        // Les réglages du ProxyPass l'emportent.
        poses.append(reglages);
        *reglages = poses;
        let mut chemins: Vec<String> = vec![];
        let (mut sonde, mut delai) = (None, None);
        for (d, a) in l {
            let lu = a.first().and_then(|u| adresse(u)).filter(|x| !x.3).and_then(|x| hote_port(&x.1, if x.0 { 443 } else { 80 }).map(|h| (x.0, h, x.2)));
            let Some((chiffre, (h, p), chemin)) = lu else {
                self.dire(d, "manual", "Serveur illisible ou joint par un protocole non pris en charge (AJP, FastCGI…) : non repris.");
                continue;
            };
            let mut m = Membre { teste: true, ..membre(format!("{h}_{p}"), h, p) };
            m.tls = chiffre.then(|| self.tls_serveur(c, &m.adresse, &mut pool.marques));
            chemins.push(chemin);
            let v = |n: &str| a.iter().rev().find_map(|p| p.split_once('=').filter(|x| x.0.eq_ignore_ascii_case(n)).map(|x| x.1.to_string()));
            for x in &a[1..] {
                let (k, val) = x.split_once('=').unwrap_or((x, ""));
                match k.to_lowercase().as_str() {
                    "loadfactor" => m.poids = val.parse::<f64>().map_or(1, |x| x.round().clamp(1.0, 100.0) as u64),
                    "status" => {
                        let mut retire = false;
                        for s in val.chars() {
                            match s.to_ascii_uppercase() {
                                '-' => retire = true,
                                '+' => retire = false,
                                _ if retire => {}
                                'D' | 'S' => m.etat = Etat::Coupe,
                                'N' => m.etat = Etat::Vidage,
                                'H' | 'R' => m.secours = true,
                                _ => {}
                            }
                        }
                    }
                    "retry" => delai = duree(val).filter(|x| *x > 0).or(delai),
                    "hcmethod" | "hcinterval" | "hcuri" | "hcpasses" | "hcfails" | "route" | "ping" | "keepalive" | "disablereuse" | "enablereuse" | "flushpackets" | "flushwait" | "acquire" | "ttl" | "min" | "smax" | "iobuffersize" | "receivebuffersize" => {}
                    "max" => {}
                    k => {
                        let k = mot_cle(k).to_string();
                        self.dire(d, "verify", format!("Serveur : paramètre « {k} » non repris."));
                    }
                }
            }
            if let (Some(g), None) = (v("hcmethod").map(|x| x.to_uppercase()).filter(|x| x != "NONE"), &sonde) {
                let n = |x: &str| v(x).and_then(|x| x.parse().ok()).unwrap_or(1);
                // GET11 et ses pareils : la même méthode en HTTP/1.1.
                let http11 = g.ends_with("11");
                let methode = g.trim_end_matches("11").to_string();
                let (uri, secrete) = uri_sonde(v("hcuri").unwrap_or("/".into()));
                if secrete {
                    self.dire(d, "manual", SONDE_SECRETE);
                }
                let http = matches!(methode.as_str(), "GET" | "HEAD" | "OPTIONS").then(|| SondeHttp { methode, uri, http11, hote: None, attendu: if v("hcexpr").is_some() { Attendu::Perdu } else { Attendu::Succes } });
                sonde = Some(Sonde { http, intervalle: v("hcinterval").and_then(|x| duree(&x)).unwrap_or(30_000), echecs: n("hcfails"), succes: n("hcpasses"), port: None, tls: chiffre });
            }
            pool.membres.push(m);
        }
        if pool.membres.is_empty() {
            return None;
        }
        if sonde.is_none() && pool.membres.len() > 1 {
            sonde = Some(sonde_passive(delai.unwrap_or(10_000).max(5000), 1, &mut pool.marques));
        }
        pool.sonde = sonde;
        if chemins.windows(2).any(|w| w[0].trim_end_matches('/') != w[1].trim_end_matches('/')) {
            marque(&mut pool.marques, "manual", "Chemin différent selon le serveur du groupe : celui du premier s'applique à tous. À séparer.");
        }
        Some(chemins[0].clone())
    }
    fn tls_serveur(&mut self, c: &[&[Dir]], hote: &str, m: &mut Vec<Marque>) -> TlsServeur {
        if !marche(c, "sslproxyengine") {
            marque(m, "verify", "Serveurs en HTTPS sans « SSLProxyEngine On » dans la conf fournie : Apache ne les joindrait pas. À vérifier.");
        }
        let verif = proche(c, "sslproxyverify").is_some_and(|d| d.arg(0).eq_ignore_ascii_case("require"));
        let nomme = !proche(c, "sslproxycheckpeername").is_some_and(|d| d.arg(0).eq_ignore_ascii_case("off"));
        let cert = |n: &str| proche(c, n).map(|d| nom_certificat(d.arg(0)));
        let versions = match proche(c, "sslproxyprotocol") {
            Some(d) => self.versions(Some(d), d),
            None => Versions::entre(2, 3),
        };
        let nom = Some(hote.to_string());
        TlsServeur { verif, ca: cert("sslproxycacertificatefile"), sni: nom.clone().filter(|n| !super::est_ip(n)), nom: nom.filter(|_| verif && nomme), sni_variable: false, cert: cert("sslproxymachinecertificatefile"), versions }
    }
    #[allow(clippy::too_many_arguments)]
    fn entetes(&mut self, c: &[&[Dir]], sections: &[&Dir], e: &Envoi, hote: &str, groupe: bool, tls: bool, pool: &mut Pool) {
        let d = e.d;
        let section: &[Dir] = e.section.map_or(&[], |i| &sections[i].enfants);
        let cs: Vec<&[Dir]> = c.iter().copied().chain([section]).collect();
        if !marche(&cs, "proxypreservehost") {
            let noms = if groupe { uniques(pool.membres.iter().map(|m| (m.adresse.clone(), m.port, m.tls.is_some()))) } else { vec![] };
            let valeur = match &noms[..] {
                [] => Some(hote.strip_suffix(if pool.membres[0].tls.is_some() { ":443" } else { ":80" }).unwrap_or(hote).to_string()),
                [(a, p, t)] => Some(if *p == Some(if *t { 443 } else { 80 }) { a.clone() } else { format!("{a}:{}", p.unwrap_or(80)) }),
                _ => None,
            };
            match valeur {
                Some(v) => {
                    let mut r = entete(d, self.nom(d, "Host envoyé par défaut"), false, Op::Remplacer, "Host", Valeur::Connue(vec![Morceau::Texte(v)]));
                    marque(&mut r.marques, "info", "Sans « ProxyPreserveHost On », Apache envoie aux serveurs le nom écrit dans ProxyPass.");
                    pool.regles.push(r);
                }
                None => marque(&mut pool.marques, "verify", "Sans « ProxyPreserveHost On », Apache envoie à chaque serveur son propre nom dans l'en-tête Host. La cible transmet celui demandé par le client."),
            }
        }
        if !proche(&cs, "proxyaddheaders").is_some_and(|d| d.arg(0).eq_ignore_ascii_case("off")) {
            pool.xff = Some(Xff::default());
            pool.regles.push(entete(d, self.nom(d, "X-Forwarded-Host ajouté par défaut"), false, Op::Ajouter, "X-Forwarded-Host", Valeur::Connue(vec![Morceau::Hote])));
        }
        // Serveur principal, VirtualHost, puis sections, dans l'ordre de fusion.
        let mut l: Vec<(&Dir, Cond)> = c.iter().flat_map(|l| l.iter()).map(|d| (d, Cond::Vrai)).collect();
        for z in sections {
            let k = vise(z).0;
            if croise(&k, &e.cond) {
                let k = if couvre(&k, &e.cond) { Cond::Vrai } else { k };
                l.extend(z.enfants.iter().map(|d| (d, k.clone())));
            }
        }
        for (d, k) in l.into_iter().filter(|x| matches!(x.0.nom.as_str(), "header" | "requestheader") && !pose_route(x.0)) {
            let reponse = d.nom == "header";
            let a = &d.args[usize::from(reponse && matches!(d.arg(0).to_lowercase().as_str(), "always" | "onsuccess"))..];
            let (Some(op), Some(n)) = (a.first().map(|x| x.to_lowercase()), a.get(1)) else { continue };
            let n = n.trim_end_matches(':');
            let v = a.get(2).map_or("", String::as_str);
            let (op, mut val) = match op.as_str() {
                "unset" => (Op::Supprimer, Valeur::Connue(vec![])),
                "set" => (Op::Remplacer, valeur_entete(n, v, tls)),
                "add" | "append" | "merge" | "setifempty" => (Op::Ajouter, valeur_entete(n, v, tls)),
                "edit" | "edit*" => (Op::Remplacer, Valeur::Perdue("en-tête modifié par une expression".into())),
                _ => continue,
            };
            let k = match a.get(3).map(String::as_str).filter(|x| op != Op::Supprimer && *x != "early").or(a.get(2).map(String::as_str).filter(|_| op == Op::Supprimer)) {
                Some(x) if x.starts_with("env=") || x.starts_with("expr=") => et(vec![k, inconnue("variable posée par la source")]),
                _ => k,
            };
            if self.relais && val == Valeur::Connue(vec![Morceau::IpClient]) {
                val = Valeur::Perdue("adresse du client lue dans un en-tête".into());
            }
            if d.args.iter().any(|a| a.contains("SSL_CLIENT") || a.contains("REMOTE_USER")) && op != Op::Supprimer {
                val = Valeur::Perdue(IDENTITE.into());
            }
            pool.regles.push(Regle { cond: k, ..entete(d, self.nom(d, if reponse { "Header" } else { "RequestHeader" }), reponse, op, n, val) });
        }
    }
}

// ---- Aides

/// `https://www.example.com:443` vers `www.example.com`.
fn nom_seul(s: &str) -> String {
    let s = s.split_once("://").map_or(s, |x| x.1);
    s.split(':').next().unwrap_or("").to_lowercase()
}
fn nom_cond(n: &str) -> Cond {
    let nom = |mode, v: &str| test(Critere::Nom, mode, vec![v.to_string()], true);
    let joker = |s: &str| s.contains(['*', '?']);
    match (n.strip_prefix('*'), n.strip_suffix('*')) {
        _ if !joker(n) => nom(Mode::Egal, n),
        (Some(""), _) => Cond::Vrai,
        (Some(x), _) if !joker(x) => nom(Mode::Fin, x),
        (_, Some(x)) if !joker(x) => nom(Mode::Debut, x),
        _ => test(Critere::Nom, Mode::Regex, vec![format!("^{}$", n.chars().map(|c| match c { '*' => ".*".into(), '?' => ".".into(), '.' => "\\.".into(), c => c.to_string() }).collect::<String>())], true),
    }
}
/// `(TLS, hôte[:port], chemin, groupe)` d'une adresse de serveur.
fn adresse(u: &str) -> Option<(bool, String, String, bool)> {
    let (genre, x) = u.split_once("://")?;
    let (tls, groupe) = match genre.to_lowercase().as_str() {
        "http" | "ws" => (false, false),
        "https" | "wss" => (true, false),
        "balancer" => (false, true),
        _ => return None,
    };
    let (h, c) = x.split_at(x.find(['/', '%', '$']).unwrap_or(x.len()));
    let bon = !h.is_empty() && !h.contains(['@', '|', '{']) && !u.starts_with("unix:") && !c.contains('?') && (c.is_empty() || c.starts_with('/') || matches!(c, "$1" | "%{REQUEST_URI}"));
    bon.then(|| (tls, h.to_string(), c.to_string(), groupe))
}
/// Cookie de persistance qu'Apache pose lui-même.
fn pose_route(d: &Dir) -> bool {
    d.nom == "header" && d.args.iter().any(|a| a.contains("BALANCER_WORKER_ROUTE"))
}
fn valeur_entete(n: &str, v: &str, tls: bool) -> Valeur {
    if entete_secret(n) && !v.is_empty() || valeur_entete_secrete(v) {
        return Valeur::Perdue("elle peut contenir un secret".into());
    }
    match v {
        "expr=%{REMOTE_ADDR}" | "%{REMOTE_ADDR}s" => return Valeur::Connue(vec![Morceau::IpClient]),
        "expr=%{HTTP_HOST}" => return Valeur::Connue(vec![Morceau::Hote]),
        "expr=%{REQUEST_SCHEME}" | "%{REQUEST_SCHEME}s" => return Valeur::Connue(vec![Morceau::Texte(if tls { "https" } else { "http" }.into())]),
        _ => {}
    }
    let nu = v.replace("%%", "");
    if v.starts_with("expr=") || nu.contains('%') {
        return Valeur::Perdue("valeur calculée par la source".into());
    }
    assembler(vec![Morceau::Texte(v.replace("%%", "%"))], v)
}
/// Drapeaux `[R=301,L]`, en minuscules.
fn drapeaux(s: &str) -> Vec<(String, String)> {
    s.trim_start_matches('[').trim_end_matches(']').split(',').filter(|x| !x.trim().is_empty()).map(|x| {
        let (a, b) = x.trim().split_once('=').unwrap_or((x.trim(), ""));
        (a.to_lowercase(), b.to_lowercase())
    }).collect()
}
/// Adresse de RewriteRule, avec ses variables.
fn texte_variable(s: &str, tls: bool) -> Valeur {
    let (mut o, mut r) = (vec![], s);
    while let Some(i) = r.find("%{") {
        let Some(j) = r[i..].find('}') else { break };
        o.push(Morceau::Texte(r[..i].into()));
        o.push(match &r[i + 2..i + j] {
            "HTTP_HOST" | "SERVER_NAME" => Morceau::Hote,
            "REQUEST_URI" => Morceau::Chemin,
            "REMOTE_ADDR" => Morceau::IpClient,
            "REQUEST_SCHEME" => Morceau::Texte(if tls { "https" } else { "http" }.into()),
            _ => return Valeur::Perdue("adresse calculée par la source".into()),
        });
        r = &r[i + j + 1..];
    }
    // « $1 » ou « %1 » ailleurs qu'à la fin n'est pas reproductible.
    if r.contains(['$', '%']) || o.iter().any(|m| matches!(m, Morceau::Texte(t) if t.contains(['$', '%']))) {
        return Valeur::Perdue("morceau repris d'une expression régulière".into());
    }
    o.push(Morceau::Texte(r.into()));
    assembler(o, s)
}
/// Condition d'un RewriteCond. Une valeur n'est jamais citée.
fn condition(d: &Dir, f: &[(String, String)], est_tls: bool, verifie: bool, relais: bool) -> Cond {
    let nc = f.iter().any(|x| matches!(x.0.as_str(), "nc" | "nocase"));
    let Some(v) = d.arg(0).strip_prefix("%{").and_then(|x| x.strip_suffix('}')).filter(|x| !x.contains('%')) else {
        return inconnue("valeur composée dans RewriteCond");
    };
    let v = v.to_uppercase();
    let (neg, m) = d.arg(1).strip_prefix('!').map_or((false, d.arg(1)), |x| (true, x));
    let perdue = || inconnue(format!("variable %{{{}}}", mot_cle(&v)));
    // Tests de fichier et comparaisons numériques.
    let special = m.starts_with(['<', '>']) || m.len() > 1 && m.starts_with('-') && m[1..].chars().all(|c| c.is_ascii_alphabetic());
    let egal = m.strip_prefix('=');
    let sur = |c: Critere, ci: bool| match egal {
        Some(x) => test(c, Mode::Egal, vec![x.trim_matches('"').into()], ci),
        None => regex(&c, m, ci),
    };
    let r = match v.as_str() {
        _ if v.starts_with("SSL:SSL_CLIENT_VERIFY") || v == "SSL_CLIENT_VERIFY" => {
            let ok = egal.unwrap_or(m).trim_matches(['^', '$']) == "SUCCESS";
            match (ok, verifie) {
                (true, true) => Cond::Vrai,
                (true, false) => auth(),
                _ => test(Critere::AuthVariable, Mode::Egal, vec![], false),
            }
        }
        // Le sens de la comparaison avec un compte n'est pas connu : la suite reste bloquée.
        "REMOTE_USER" | "AUTH_TYPE" => if matches!(m, "." | ".+" | "^.+$") { auth() } else if m == "^$" { non(auth()) } else { test(Critere::AuthVariable, Mode::Egal, vec![], false) },
        _ if v.contains("SSL_CLIENT") => test(Critere::AuthVariable, Mode::Egal, vec![], false),
        _ if special => perdue(),
        "HTTPS" => {
            let val = egal.unwrap_or(m).trim_matches(['^', '$']).to_lowercase();
            match val.as_str() {
                "on" => tls(),
                "off" => non(tls()),
                _ => perdue(),
            }
        }
        "REQUEST_SCHEME" => {
            let https = if est_tls { "https" } else { "http" };
            if egal.unwrap_or(m).trim_matches(['^', '$']) == https { Cond::Vrai } else { Cond::Faux }
        }
        "HTTP_HOST" => sur(Critere::Hote, nc),
        "SERVER_NAME" => sur(Critere::Nom, true),
        "REQUEST_URI" => sur(Critere::CheminNormal, nc),
        "REMOTE_ADDR" if relais => inconnue("adresse du client lue dans un en-tête"),
        "REMOTE_ADDR" => match egal {
            Some(x) => source(&[x.into()]),
            None => source_regex(m),
        },
        "REQUEST_METHOD" => if egal.is_some() { sur(Critere::Methode, false) } else { regex_methode(m, nc) },
        "SERVER_PORT" => {
            let p = egal.unwrap_or(m).trim_matches(['^', '$']);
            if crate::outils::chiffres(p) { test(Critere::Port, Mode::Egal, vec![p.into()], false) } else { perdue() }
        }
        "HTTP_USER_AGENT" => sur(Critere::Entete("User-Agent".into()), nc),
        "HTTP_REFERER" => sur(Critere::Entete("Referer".into()), nc),
        "HTTP_COOKIE" => sur(Critere::Entete("Cookie".into()), nc),
        _ => match v.strip_prefix("HTTP:") {
            Some(n) if super::nom_entete(n) => sur(Critere::Entete(n.into()), nc),
            _ => perdue(),
        },
    };
    if neg { non(r) } else { r }
}

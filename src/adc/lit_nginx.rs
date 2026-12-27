//! Lecture d'une conf nginx (http et stream).
//!
//! Chaque écoute devient un service. Ses `server` puis leurs `location` sont rangés dans l'ordre où nginx
//! les choisit, chacun avec ses règles : réécriture, puis accès, puis envoi vers les serveurs. Ce qui n'est
//! pas transmis à un serveur est refusé, jamais envoyé ailleurs.
//!
//! Documentation : https://nginx.org/en/docs/http/ngx_http_core_module.html (location, satisfy),
//! ngx_http_access_module.html, ngx_http_rewrite_module.html, ngx_http_proxy_module.html.

use super::lit_haproxy::{entete_secret, mot_cle, valeur_entete_secrete};
use super::modele::*;
use super::web::*;
use std::collections::{HashMap, HashSet};

const MAX_NIVEAUX: usize = 60;
const NOMS_TLS: [&str; 4] = ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];
/// Blocs dont le contenu est du code, pas des directives.
fn est_code(nom: &str) -> bool {
    nom.ends_with("_by_lua_block") || nom == "perl"
}

// ---- Texte

/// Vrai si le texte ressemble à une conf nginx.
pub fn reconnait(t: &str) -> bool {
    let l: Vec<&str> = t.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
    let bloc = l.iter().any(|l| {
        let m: Vec<&str> = l.split_whitespace().collect();
        let seul = |n: &str| m[0].strip_prefix(n).is_some_and(|x| x.starts_with('{') || x.is_empty() && m.get(1).is_none_or(|x| x.starts_with('{')));
        seul("server") || seul("http") || seul("stream") || matches!(m[0], "upstream" | "location") && l.contains('{')
    });
    bloc && l.iter().any(|l| l.contains(';')) && l.iter().any(|l| l.contains('{'))
}

struct Mots<'a> {
    c: std::iter::Peekable<std::str::Chars<'a>>,
    n: usize,
}
enum Mot {
    Texte(String),
    Fin,
    Ouvre,
    Ferme,
}
impl Mots<'_> {
    fn avance(&mut self) -> Option<char> {
        let c = self.c.next();
        if c == Some('\n') {
            self.n += 1;
        }
        c
    }
    fn suivant(&mut self) -> Result<Option<Mot>, ()> {
        loop {
            match self.c.peek() {
                None => return Ok(None),
                Some(c) if c.is_whitespace() => {
                    self.avance();
                }
                Some('#') => {
                    while !matches!(self.c.peek(), None | Some('\n')) {
                        self.avance();
                    }
                }
                _ => break,
            }
        }
        let premier = self.avance().unwrap_or(' ');
        let guillemet = match premier {
            ';' => return Ok(Some(Mot::Fin)),
            '{' => return Ok(Some(Mot::Ouvre)),
            '}' => return Ok(Some(Mot::Ferme)),
            '"' | '\'' => Some(premier),
            _ => None,
        };
        let mut o = String::new();
        let mut c = if guillemet.is_some() { self.avance() } else { Some(premier) };
        loop {
            match c {
                None => return if guillemet.is_some() { Err(()) } else { Ok(Some(Mot::Texte(o))) },
                Some(x) if Some(x) == guillemet => return Ok(Some(Mot::Texte(o))),
                Some('\\') => match self.avance().ok_or(())? {
                    x @ ('"' | '\'' | '\\') => o.push(x),
                    't' => o.push('\t'),
                    'r' => o.push('\r'),
                    'n' => o.push('\n'),
                    x => o.extend(['\\', x]),
                },
                Some(x) => {
                    o.push(x);
                    // L'accolade de « ${nom} » n'ouvre pas un bloc.
                    if x == '$' && self.c.peek() == Some(&'{') {
                        while let Some(y) = self.avance() {
                            o.push(y);
                            if y == '}' {
                                break;
                            }
                        }
                    }
                }
            }
            if guillemet.is_none() && self.c.peek().is_none_or(|x| x.is_whitespace() || matches!(x, ';' | '{')) {
                return Ok(Some(Mot::Texte(o)));
            }
            c = self.avance();
        }
    }
    /// Après un `[` déjà lu : longueur du crochet long de Lua (`[[`, `[=[`), sinon rien.
    fn crochet(&self) -> Option<usize> {
        let mut c = self.c.clone();
        let mut n = 0;
        loop {
            match c.next()? {
                '=' => n += 1,
                '[' => return Some(n),
                _ => return None,
            }
        }
    }
    /// Saute un texte de Lua entre crochets longs, jusqu'à `]=]` avec autant de `=`.
    fn long(&mut self, n: usize) {
        for _ in 0..=n {
            self.avance();
        }
        let mut vus = None;
        while let Some(c) = self.avance() {
            vus = match (c, vus) {
                (']', Some(k)) if k == n => return,
                (']', _) => Some(0),
                ('=', Some(k)) => Some(k + 1),
                _ => None,
            };
        }
    }
    /// Saute un bloc de code Lua, accolades comprises. Celles des textes et des commentaires ne comptent pas.
    fn sauter(&mut self) {
        let mut niveau = 1;
        while let Some(c) = self.avance() {
            niveau += match c {
                '"' | '\'' => {
                    while let Some(x) = self.avance().filter(|x| *x != c) {
                        if x == '\\' {
                            self.avance();
                        }
                    }
                    0
                }
                '-' if self.c.peek() == Some(&'-') => {
                    self.avance();
                    let mut suite = Mots { c: self.c.clone(), n: 0 };
                    match suite.avance().filter(|x| *x == '[').and_then(|_| suite.crochet()) {
                        Some(n) => {
                            self.avance();
                            self.long(n);
                        }
                        None => while !matches!(self.avance(), None | Some('\n')) {},
                    }
                    0
                }
                '[' => {
                    if let Some(n) = self.crochet() {
                        self.long(n);
                    }
                    0
                }
                '{' => 1,
                '}' => -1,
                _ => 0,
            };
            if niveau == 0 {
                return;
            }
        }
    }
}
/// `Err` : ligne où la lecture s'arrête. Rien du fichier n'est gardé : une conf à moitié lue serait trop ouverte.
fn analyser(m: &mut Mots, f: usize, niveau: usize) -> Result<Vec<Dir>, usize> {
    let (mut o, mut mots, mut n) = (vec![], Vec::<String>::new(), 0);
    if niveau > MAX_NIVEAUX {
        return Err(m.n);
    }
    loop {
        let x = m.suivant().map_err(|_| m.n)?;
        if mots.is_empty() {
            n = m.n;
        }
        match x {
            Some(Mot::Texte(t)) => mots.push(t),
            Some(Mot::Fin | Mot::Ouvre) if mots.is_empty() => return Err(m.n),
            Some(x @ (Mot::Fin | Mot::Ouvre)) => {
                let nom = mots.remove(0);
                let enfants = match x {
                    Mot::Ouvre if est_code(&nom) => {
                        m.sauter();
                        vec![]
                    }
                    Mot::Ouvre => analyser(m, f, niveau + 1)?,
                    _ => vec![],
                };
                o.push(Dir { nom, args: std::mem::take(&mut mots), n, f, enfants });
            }
            Some(Mot::Ferme) if niveau > 0 && mots.is_empty() => return Ok(o),
            None if niveau == 0 && mots.is_empty() => return Ok(o),
            _ => return Err(m.n),
        }
    }
}

/// Durée en millisecondes ; sans unité, des secondes.
pub fn duree(s: &str) -> Option<u64> {
    const UNITES: [(&str, u64); 8] = [("ms", 1), ("s", 1000), ("m", 60_000), ("h", 3_600_000), ("d", 86_400_000), ("w", 604_800_000), ("M", 2_592_000_000), ("y", 31_536_000_000)];
    let (mut total, mut r) = (0u64, s.trim());
    if r.is_empty() {
        return None;
    }
    while !r.is_empty() {
        let i = r.find(|c: char| !c.is_ascii_digit()).unwrap_or(r.len());
        let n: u64 = r[..i].parse().ok()?;
        r = &r[i..];
        let (k, l) = match UNITES.iter().find(|(u, _)| r.starts_with(u)) {
            Some((u, k)) => (*k, u.len()),
            None if r.is_empty() || r.starts_with(' ') => (1000, 0),
            None => return None,
        };
        total = total.checked_add(n.checked_mul(k)?)?;
        r = r[l..].trim_start();
    }
    Some(total)
}

// ---- Structure

#[derive(Clone, Debug, PartialEq)]
struct Listen {
    adresse: Option<String>,
    v6: bool,
    port: u16,
    ssl: bool,
    proxy: bool,
    defaut: bool,
    lieu: String,
}
struct Serveur<'a> {
    d: &'a Dir,
    noms: Vec<String>,
    ecoutes: Vec<Listen>,
}
type Chaine<'a> = Vec<&'a [Dir]>;

/// Ce que l'écoute et le `server` rendent connu.
#[derive(Clone, Default)]
struct Ctx {
    tls: bool,
    /// Le certificat client est exigé et vérifié par la cible.
    certificat: bool,
    /// L'adresse du client vient d'un en-tête (set_real_ip_from).
    relais: bool,
    nom: String,
}
#[derive(Clone, Copy, PartialEq)]
enum Genre {
    Exact,
    Prefixe,
    Autre,
}
/// Une issue possible dans un `server`.
enum Cas<'a> {
    Loc(Chaine<'a>, &'a Dir, Genre, String),
    /// Chemin sans sa barre finale : nginx renvoie vers le chemin complet.
    Barre(&'a Dir, String),
}
type Issues<'a> = Vec<(Cond, Cas<'a>)>;

struct Suite<'a> {
    /// Une réponse a été donnée sans condition : la suite n'est jamais atteinte.
    fini: bool,
    /// Blocs `if` qui ne répondent pas : le dernier qui est vrai choisit l'envoi, le sien ou celui de la location.
    si: Vec<(Cond, &'a Dir)>,
    chemin: Option<Reecriture>,
}
enum Issue {
    Suite,
    Fini,
    Chemin(Reecriture),
}

struct Lecteur<'a> {
    fichiers: &'a Fichiers,
    adc: Adc,
    amonts: HashMap<String, Dir>,
    maps: Vec<Dir>,
    /// Variables posées une seule fois, sans condition, avec un texte fixe, par le « server » ou la location en cours.
    constantes: HashMap<String, String>,
    /// Directives qui protègent, déjà prises en compte (voir `web::place`).
    vus: HashSet<usize>,
    /// Pools déjà faits, par contenu.
    faits: HashMap<String, String>,
    dits: HashSet<(usize, usize, String)>,
    http: bool,
}

const PASSE: &[&str] = &["proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass", "memcached_pass", "tunnel_pass"];
/// Demandent une identité.
const AUTH: &[&str] = &["auth_basic", "auth_request", "auth_jwt", "auth_oidc", "auth_digest", "auth_pam", "auth_ldap", "auth_gss", "auth_spnego"];
/// Accompagnent une authentification sans l'activer.
fn annexe_auth(n: &str) -> bool {
    !AUTH.contains(&n) && AUTH.iter().any(|a| n.strip_prefix(a).is_some_and(|x| x.starts_with('_'))) || matches!(n, "auth_delay" | "auth_http" | "auth_http_header")
}
fn est_auth(n: &str) -> bool {
    n.starts_with("auth_") && !annexe_auth(n)
}

fn active(c: &[&[Dir]], nom: &str) -> bool {
    proche(c, nom).is_some_and(|d| d.arg(0) == "on")
}
fn versions(d: Option<&Dir>) -> Versions {
    d.map(|d| Versions(NOMS_TLS.map(|v| d.args.iter().any(|a| a == v)))).filter(|v| v.0.contains(&true)).unwrap_or(Versions::entre(2, 3))
}
/// `general` : niveau où tout le fichier s'applique, hors d'un site ou d'une section.
fn motifs(l: &[Dir], general: bool, o: &mut Vec<Motif>) {
    for d in l {
        if d.nom == "include" {
            o.push(Motif { texte: d.arg(0).into(), f: d.f, general });
        }
        motifs(&d.enfants, general && matches!(d.nom.as_str(), "http" | "stream"), o);
    }
}
/// `$x` posée une seule fois à ce niveau, hors d'un `if`, par un texte sans variable.
fn poses(l: &[Dir], dans_if: bool, v: &mut HashMap<String, Option<String>>) {
    let mut sure = !dans_if;
    for d in l {
        match (d.nom.as_str(), d.arg(0).strip_prefix('$')) {
            ("set", Some(nom)) => {
                let val = (sure && !d.arg(1).contains('$')).then(|| d.arg(1).to_string());
                v.entry(nom.into()).and_modify(|x| *x = None).or_insert(val);
            }
            // Remplie plus tard par la réponse d'un autre service.
            ("auth_request_set", Some(nom)) => {
                v.insert(nom.into(), None);
            }
            ("if", _) => {
                poses(&d.enfants, true, v);
                sure &= !d.enfants.iter().any(|x| x.nom == "break" || x.arg(2) == "break");
            }
            // La suite n'est pas toujours lue.
            ("break" | "return", _) => sure = false,
            ("rewrite", _) if d.arg(2) == "break" => sure = false,
            _ => {}
        }
    }
}
/// Refuse des demandes, ou demande une identité.
fn refuse(d: &Dir) -> bool {
    match d.nom.as_str() {
        "deny" | "internal" => true,
        "return" => d.arg(0).parse::<u16>().is_ok_and(|c| c >= 400),
        n => est_auth(n) && d.arg(0) != "off",
    }
}

pub fn lire(l: &[(String, String)]) -> Adc {
    let mut f = Fichiers::new(l);
    let mut points = vec![];
    let mut arbres: Vec<Option<Vec<Dir>>> = vec![];
    for (i, t) in l.iter().enumerate() {
        arbres.push(match analyser(&mut Mots { c: t.1.trim_start_matches('\u{feff}').chars().peekable(), n: 1 }, i, 0) {
            Ok(a) => Some(a),
            Err(n) => {
                points.push(point("manual", f.lieu(i, n), "Fichier illisible à partir d'ici (guillemet, accolade ou point-virgule manquant) : rien n'en est repris."));
                None
            }
        });
    }
    let mut m = vec![];
    arbres.iter().flatten().for_each(|a| motifs(a, true, &mut m));
    f.motifs = m;
    let principal = |a: &Option<Vec<Dir>>| a.as_ref().is_some_and(|a| a.iter().any(|d| matches!(d.nom.as_str(), "http" | "stream" | "events")));
    let avec = arbres.iter().any(principal);
    let racines: Vec<usize> = (0..arbres.len()).filter(|&i| arbres[i].is_some() && if avec { principal(&arbres[i]) } else { !f.vise(i) }).collect();
    let mut x = Lecteur { fichiers: &f, adc: Adc { points, ..Default::default() }, amonts: HashMap::new(), maps: vec![], constantes: HashMap::new(), vus: HashSet::new(), faits: HashMap::new(), dits: HashSet::new(), http: true };
    let mut tout = vec![];
    for &i in &racines {
        f.inclus[i].set(true);
        tout.extend(x.inclure(arbres[i].as_deref().unwrap_or(&[]), &arbres, "", 0));
    }
    for i in (0..arbres.len()).filter(|&i| arbres[i].is_some() && !f.inclus[i].get()) {
        x.adc.points.push(point("manual", f.court(i), "Fichier donné mais inclus par aucun autre : rien n'en est repris."));
    }
    // Des fichiers de sites donnés seuls se lisent comme s'ils étaient dans http.
    const GENERAL: &[&str] = &[
        "user", "worker_processes", "worker_rlimit_nofile", "worker_cpu_affinity", "worker_priority", "worker_shutdown_timeout", "pid", "error_log", "load_module", "daemon", "master_process", "pcre_jit", "env", "thread_pool", "timer_resolution", "lock_file",
        "ssl_engine", "debug_points", "working_directory",
    ];
    let (blocs, libres): (Vec<Dir>, Vec<Dir>) = tout.into_iter().partition(|d| matches!(d.nom.as_str(), "http" | "stream" | "events" | "mail"));
    let contenu = |n: &str| blocs.iter().filter(|d| d.nom == n).flat_map(|d| d.enfants.clone()).collect::<Vec<Dir>>();
    let mut http = contenu("http");
    http.extend(libres.into_iter().filter(|d| !GENERAL.contains(&d.nom.as_str())));
    if let Some(d) = blocs.iter().find(|d| d.nom == "mail") {
        x.dire(d, "manual", "Bloc « mail » (mandataire de messagerie) : sans équivalent, non repris.");
    }
    x.tout_http(&http);
    x.http = false;
    x.tout_stream(&contenu("stream"));
    sans_secret(&mut x.adc, &[]);
    x.adc
}

impl Lecteur<'_> {
    fn dire(&mut self, d: &Dir, sev: &'static str, msg: impl Into<String>) {
        let msg = msg.into();
        if self.dits.insert((d.f, d.n, msg.clone())) {
            self.adc.points.push(point(sev, self.fichiers.lieu(d.f, d.n), msg));
        }
    }
    fn nom(&self, d: &Dir, nom: &str) -> String {
        self.fichiers.nom(d, nom)
    }
    fn inclure(&mut self, l: &[Dir], arbres: &[Option<Vec<Dir>>], contexte: &str, niveau: usize) -> Vec<Dir> {
        let mut o = vec![];
        for d in l {
            if d.nom != "include" {
                let enfants = self.inclure(&d.enfants, arbres, &d.nom, niveau);
                o.push(Dir { enfants, ..d.clone() });
                continue;
            }
            let global = matches!(contexte, "" | "http" | "stream");
            let convient = |i: usize| global && arbres[i].as_ref().is_some_and(|a| a.iter().any(|d| matches!(d.nom.as_str(), "server" | "upstream" | "map" | "geo")));
            let (trouves, doute) = if niveau < 10 { self.fichiers.trouver(d.arg(0), d.f, global, &convient) } else { (vec![], None) };
            let douteux = doute.is_some();
            if let Some(m) = doute {
                self.dire(d, "manual", m);
            }
            for &i in &trouves {
                match &arbres[i] {
                    Some(a) => o.extend(self.inclure(a, arbres, contexte, niveau + 1)),
                    None => self.dire(d, "manual", "ACCÈS ÉLARGI possible : le fichier inclus ici est illisible, ses règles manquent."),
                }
            }
            if trouves.is_empty() && !douteux {
                let f = nom_sur(d.arg(0));
                let neutre = matches!(f.as_str(), "mime.types" | "fastcgi_params" | "fastcgi.conf" | "uwsgi_params" | "scgi_params" | "koi-utf" | "koi-win" | "win-utf");
                if neutre || d.arg(0).contains("modules-enabled") || contexte == "types" {
                    self.dire(d, "info", format!("Fichier inclus « {f} » absent : sans effet sur la conversion."));
                } else if global {
                    self.dire(d, "manual", format!("Fichier inclus « {f} » absent : ce qu'il décrit manque. Donner ce fichier avec les autres."));
                } else {
                    self.dire(d, "manual", format!("ACCÈS ÉLARGI possible : fichier inclus « {f} » absent. S'il contient un refus ou une authentification, ils manquent sur la cible. Donner ce fichier avec les autres."));
                }
            }
        }
        o
    }

    // ---- Inventaire : ce qui n'a pas d'équivalent est nommé.

    fn inventaire(&mut self, l: &[Dir]) {
        for d in l {
            self.nommer(d);
            if matches!(d.nom.as_str(), "server" | "location" | "if" | "limit_except" | "upstream") {
                self.inventaire(&d.enfants);
            }
        }
    }
    fn nommer(&mut self, d: &Dir) {
        const TRAITE: &[&str] = &[
            "server", "location", "upstream", "listen", "server_name", "allow", "deny", "satisfy", "proxy_pass", "proxy_set_header", "add_header", "proxy_hide_header", "return", "rewrite", "if", "set", "break", "internal", "limit_except", "ssl",
            "ssl_certificate", "ssl_protocols", "ssl_verify_client", "ssl_client_certificate", "ssl_trusted_certificate", "ssl_reject_handshake", "try_files", "set_real_ip_from", "real_ip_header", "real_ip_recursive", "proxy_read_timeout",
            "proxy_connect_timeout", "proxy_timeout", "client_header_timeout", "keepalive_timeout", "send_timeout", "proxy_ssl", "proxy_ssl_verify", "proxy_ssl_trusted_certificate", "proxy_ssl_name", "proxy_ssl_server_name", "proxy_ssl_certificate",
            "proxy_ssl_protocols", "ssl_preread", "proxy_protocol", "least_conn", "ip_hash", "hash", "random", "least_time", "sticky", "health_check",
            // Contenu servi par nginx : signalé avec la location.
            "root", "alias", "index", "autoindex", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass", "memcached_pass", "tunnel_pass", "stub_status", "empty_gif",
            // Tables : signalées par la variable qui s'en sert.
            "map", "geo", "split_clients", "geoip_country", "geoip_city", "geoip2", "match",
        ];
        const SANS_OBJET: &[&str] = &[
            "sendfile", "tcp_nopush", "tcp_nodelay", "types", "default_type", "server_tokens", "access_log", "error_log", "log_format", "log_not_found", "log_subrequest", "open_file_cache", "open_file_cache_valid", "open_file_cache_min_uses", "open_file_cache_errors",
            "types_hash_max_size", "types_hash_bucket_size", "server_names_hash_max_size", "server_names_hash_bucket_size", "variables_hash_max_size", "variables_hash_bucket_size", "map_hash_max_size", "map_hash_bucket_size", "charset", "etag",
            "keepalive_requests", "keepalive", "keepalive_time", "zone", "client_body_buffer_size", "client_header_buffer_size", "large_client_header_buffers", "client_body_temp_path", "client_body_timeout", "reset_timedout_connection", "aio", "directio",
            "output_buffers", "postpone_output", "read_ahead", "resolver", "resolver_timeout", "ssl_certificate_key", "ssl_password_file", "ssl_session_cache", "ssl_session_timeout", "ssl_session_tickets", "ssl_session_ticket_key", "ssl_dhparam",
            "ssl_buffer_size", "ssl_prefer_server_ciphers", "ssl_ecdh_curve", "ssl_early_data", "ssl_certificate_cache", "server_name_in_redirect", "port_in_redirect", "absolute_redirect", "recursive_error_pages",
            "gzip_static", "gunzip", "connection_pool_size", "request_pool_size", "lingering_close", "lingering_time", "lingering_timeout", "chunked_transfer_encoding", "if_modified_since", "expires", "msie_padding", "state", "ntlm", "max_ranges",
            "proxy_http_version", "proxy_buffering", "proxy_buffer_size", "proxy_buffers", "proxy_busy_buffers_size", "proxy_request_buffering", "proxy_max_temp_file_size", "proxy_temp_path", "proxy_temp_file_write_size", "proxy_headers_hash_max_size",
            "proxy_headers_hash_bucket_size", "proxy_socket_keepalive", "proxy_send_timeout", "proxy_ssl_session_reuse", "proxy_ssl_certificate_key", "proxy_ssl_password_file", "proxy_ssl_ciphers", "proxy_ssl_verify_depth", "proxy_upload_rate", "proxy_download_rate",
            "proxy_responses", "proxy_requests", "limit_req_zone", "limit_conn_zone", "limit_req_status", "limit_conn_status", "limit_req_log_level", "limit_conn_log_level", "preread_timeout", "preread_buffer_size", "proxy_cache_path", "merge_slashes",
            "fastcgi_param", "fastcgi_index", "fastcgi_split_path_info", "fastcgi_buffers", "fastcgi_buffer_size", "fastcgi_read_timeout", "uwsgi_param", "scgi_param", "grpc_set_header", "http2_max_concurrent_streams", "proxy_pass_header",
        ];
        const PERDU: &[(&str, &str)] = &[
            ("client_max_body_size", "Taille maximale d'une demande (client_max_body_size) non reprise : à limiter sur la cible ou sur les serveurs."),
            ("error_page", "Page d'erreur (error_page) non reprise : le client voit la réponse des serveurs ou de la cible."),
            ("proxy_intercept_errors", "Erreurs des serveurs remplacées par nginx (proxy_intercept_errors) : non repris."),
            ("proxy_next_upstream", "Nouvel essai sur un autre serveur (proxy_next_upstream) non repris."),
            ("proxy_redirect", "Adresse des redirections renvoyées par les serveurs (proxy_redirect) non corrigée sur la cible."),
            ("proxy_cookie_path", "Chemin des cookies (proxy_cookie_path) non corrigé sur la cible."),
            ("proxy_cookie_domain", "Domaine des cookies (proxy_cookie_domain) non corrigé sur la cible."),
            ("proxy_cookie_flags", "Attributs des cookies (proxy_cookie_flags) non repris."),
            ("ssl_ciphers", "Liste de chiffrements TLS non reprise : celle de la cible s'applique."),
            ("http2", "HTTP/2 côté client non repris : le service répond en HTTP/1.1."),
            ("http3", "HTTP/3 non repris."),
            ("mirror", "Copie des demandes vers un autre serveur (mirror) non reprise."),
            ("sub_filter", "Contenu modifié à la volée (sub_filter) non repris."),
            ("limit_rate", "Débit limité par connexion (limit_rate) non repris."),
            ("limit_rate_after", "Débit limité par connexion (limit_rate_after) non repris."),
        ];
        const PROTEGE: &[&str] = &[
            "limit_", "modsecurity", "naxsi", "secrules", "access", "deny", "allow", "secur", "waf", "acl", "token", "jwt", "block", "lua", "js_", "perl", "oidc", "referer", "testcookie", "geoip", "ssl_crl", "basicrule", "checkrule", "app_protect",
        ];
        const PREPARE: &[&str] = &["lua_package_path", "lua_package_cpath", "lua_shared_dict", "js_import", "js_path", "js_set", "js_var", "js_shared_dict_zone", "modsecurity_rules_file", "modsecurity_rules"];
        let n = d.nom.as_str();
        if TRAITE.contains(&n) || SANS_OBJET.contains(&n) || n.starts_with("auth_") || ["gzip", "brotli", "ssl_ocsp", "ssl_stapling"].iter().any(|p| n.starts_with(p)) || d.arg(0).eq_ignore_ascii_case("off") {
            return;
        }
        let bas = n.to_lowercase();
        let (sev, msg) = if let Some(p) = PERDU.iter().find(|p| p.0 == n) {
            ("verify", p.1.to_string())
        } else if n.starts_with("proxy_cache") || matches!(n, "proxy_no_cache" | "proxy_store" | "slice") {
            ("verify", format!("Cache des réponses (« {} ») non repris.", mot_cle(n)))
        } else if PROTEGE.iter().any(|m| bas.contains(m)) && !PREPARE.contains(&n) && !n.starts_with("init_") && !n.starts_with("log_by") {
            ("manual", format!("ACCÈS ÉLARGI : protection « {} » sans équivalent. À refaire à la main avant d'ouvrir le service.", mot_cle(&bas)))
        } else {
            ("verify", format!("Directive « {} » non reprise.", mot_cle(n)))
        };
        self.dire(d, sev, msg);
    }

    // ---- http

    fn preparer(&mut self, l: &[Dir]) {
        self.amonts = l.iter().filter(|d| d.nom == "upstream").rev().map(|d| (d.arg(0).to_lowercase(), d.clone())).collect();
        self.maps = l.iter().filter(|d| d.nom == "map").cloned().collect();
    }
    /// Ajoute les variables d'un niveau. Rend celles d'avant, à remettre en sortant.
    fn poser(&mut self, l: &[Dir]) -> HashMap<String, String> {
        let avant = self.constantes.clone();
        let mut v = HashMap::new();
        poses(l, false, &mut v);
        for (k, v) in v {
            match v {
                Some(v) => self.constantes.insert(k, v),
                None => self.constantes.remove(&k),
            };
        }
        avant
    }
    fn vu(&mut self, l: &[Dir]) {
        for d in l {
            self.vus.insert(place(d));
            self.vu(&d.enfants);
        }
    }
    /// Ce niveau est réglé ; ses locations gardent leur propre sort.
    fn vu_ici(&mut self, l: &[Dir]) {
        for d in l.iter().filter(|d| d.nom != "location") {
            self.vu(std::slice::from_ref(d));
        }
    }
    /// Garde-fou : une directive qui protège n'est jamais oubliée en silence.
    fn garde(&mut self, l: &[Dir]) {
        for d in l {
            // Une location nommée n'est jointe que par un renvoi interne, signalé à part.
            if d.nom == "location" && d.arg(0).starts_with('@') {
                continue;
            }
            if refuse(d) && !self.vus.contains(&place(d)) {
                self.dire(d, "manual", format!("ACCÈS ÉLARGI possible : « {} » n'est ni repris ni expliqué ailleurs. À refaire à la main.", mot_cle(&d.nom)));
            }
            self.garde(&d.enfants);
        }
    }
    fn tout_http(&mut self, http: &[Dir]) {
        self.preparer(http);
        self.inventaire(http);
        let mut serveurs: Vec<Serveur> = vec![];
        for d in http.iter().filter(|d| d.nom == "server") {
            let mut ecoutes: Vec<Listen> = vec![];
            let ancien = active(&[http, &d.enfants], "ssl");
            for l in d.fils("listen") {
                ecoutes.extend(self.listen(l, false).map(|x| Listen { ssl: x.ssl || ancien, ..x }));
            }
            if d.fils("listen").next().is_none() {
                self.dire(d, "verify", "Aucune écoute dans ce « server » : port 80 supposé, celui de nginx quand il démarre en administrateur.");
                ecoutes.push(Listen { adresse: None, v6: false, port: 80, ssl: ancien, proxy: false, defaut: false, lieu: self.fichiers.lieu(d.f, d.n) });
            }
            let noms = d.fils("server_name").flat_map(|x| &x.args).filter(|n| !n.is_empty()).map(|n| if n.starts_with('~') { n.clone() } else { n.to_lowercase() }).collect();
            serveurs.push(Serveur { d, noms, ecoutes });
        }
        // Une écoute : la même adresse et le même port, avec tous ses « server ».
        let mut prises: Vec<(Listen, Vec<(usize, bool)>)> = vec![];
        for (i, s) in serveurs.iter().enumerate() {
            for l in &s.ecoutes {
                match prises.iter_mut().find(|p| (&p.0.adresse, p.0.v6, p.0.port) == (&l.adresse, l.v6, l.port)) {
                    Some(p) => {
                        p.0.ssl |= l.ssl;
                        p.0.proxy |= l.proxy;
                        match p.1.iter_mut().find(|x| x.0 == i) {
                            Some(x) => x.1 |= l.defaut,
                            None => p.1.push((i, l.defaut)),
                        }
                    }
                    None => prises.push((l.clone(), vec![(i, l.defaut)])),
                }
            }
        }
        // « [::]:80 » à côté de « 80 » : le même service, sur une adresse IPv6 à créer.
        let defaut = |m: &[(usize, bool)]| m.iter().find(|x| x.1).unwrap_or(&m[0]).0;
        let doubles: Vec<usize> = (0..prises.len()).filter(|&i| {
            let p = &prises[i];
            p.0.v6 && p.0.adresse.is_none() && prises.iter().any(|q| {
                !q.0.v6 && q.0.adresse.is_none() && q.0.port == p.0.port && q.0.ssl == p.0.ssl && defaut(&q.1) == defaut(&p.1) && q.1.iter().map(|x| x.0).eq(p.1.iter().map(|x| x.0))
            })
        }).collect();
        for i in doubles.into_iter().rev() {
            let (l, _) = prises.remove(i);
            self.adc.points.push(point("verify", l.lieu, DOUBLE_V6));
        }
        if !prises.is_empty() {
            self.adc.points.push(point("verify", "nginx", "Par défaut, nginx refuse une demande de plus de 1 Mo et écarte les en-têtes dont le nom contient « _ ». La cible laisse passer les deux."));
        }
        // Écoute non publiée : déjà dit, rien n'est ouvert.
        for (_, s) in serveurs.iter().enumerate().filter(|(i, _)| !prises.iter().any(|p| p.1.iter().any(|x| x.0 == *i))) {
            self.vu(&s.d.enfants);
        }
        for (l, membres) in prises {
            self.service(http, &serveurs, l, &membres);
        }
        self.garde(http);
        // Un groupe que rien n'utilise reste visible.
        let mut restes: Vec<Dir> = self.amonts.values().filter(|d| !self.faits.keys().any(|k| k.starts_with(&format!("{}\0", d.arg(0).to_lowercase())))).cloned().collect();
        restes.sort_by_key(|d| (d.f, d.n));
        for d in restes {
            self.dire(&d, "info", format!("Groupe de serveurs « {} » utilisé par aucun service : non repris.", nom_sur(d.arg(0))));
        }
    }
    fn listen(&mut self, d: &Dir, stream: bool) -> Option<Listen> {
        let a = d.arg(0);
        let mut l = Listen { adresse: None, v6: false, port: 80, ssl: false, proxy: false, defaut: false, lieu: self.fichiers.lieu(d.f, d.n) };
        for x in d.args.iter().skip(1) {
            match x.split('=').next().unwrap_or("") {
                "ssl" => l.ssl = true,
                "proxy_protocol" => l.proxy = true,
                "default_server" | "default" => l.defaut = true,
                "http2" | "spdy" => self.dire(d, "verify", "HTTP/2 côté client non repris : le service répond en HTTP/1.1."),
                "quic" => {
                    self.dire(d, "verify", "Écoute QUIC (HTTP/3) non reprise.");
                    return None;
                }
                "udp" => {
                    self.dire(d, "manual", "Écoute UDP non reprise.");
                    return None;
                }
                "backlog" | "reuseport" | "ipv6only" | "deferred" | "bind" | "so_keepalive" | "fastopen" | "rcvbuf" | "sndbuf" | "setfib" | "multipath" | "accept_filter" => {}
                x => {
                    let x = mot_cle(x).to_string();
                    self.dire(d, "verify", format!("listen : paramètre « {x} » non repris."));
                }
            }
        }
        if a.starts_with("unix:") {
            self.dire(d, "verify", "Écoute sur une socket locale : non reprise.");
            return None;
        }
        let lu = if crate::outils::chiffres(a) { a.parse().ok().filter(|p| *p > 0).map(|p| (String::new(), p)) } else { hote_port(a, 80).filter(|_| !stream || a.contains(':')) };
        let Some((hote, port)) = lu else {
            self.dire(d, "manual", "Adresse ou port d'écoute illisible : écoute non reprise.");
            return None;
        };
        l.port = port;
        l.v6 = a.starts_with('[');
        match hote.as_str() {
            "" | "*" | "0.0.0.0" | "::" => {}
            // Publier une écoute locale l'ouvrirait au réseau.
            x if x.starts_with("127.") || x == "::1" || x == "localhost" => {
                self.dire(d, "verify", "Écoute réservée à la machine d'origine : non publiée.");
                return None;
            }
            x if super::est_ip(x) => l.adresse = Some(x.into()),
            _ => {
                self.dire(d, "manual", format!("Adresse d'écoute donnée par un nom : à saisir à la place de {PLACE_A}."));
                l.adresse = Some(PLACE_A.into());
            }
        }
        Some(l)
    }

    /// Noms dans l'ordre de nginx : exact, `*.x` du plus long au plus court, `x.*` de même, puis expressions.
    fn noms(&self, serveurs: &[Serveur], membres: &[(usize, bool)]) -> Vec<(usize, Cond)> {
        let mut l: Vec<((usize, usize), usize, Cond)> = vec![];
        let mut vus = HashSet::new();
        let nom = |mode, v: &str| test(Critere::Nom, mode, vec![v.to_string()], true);
        // « $hostname » : le nom de la machine d'origine, que la conf ne dit pas.
        let machine = |n: &str| n.contains("$hostname");
        for &(i, _) in membres {
            for n in serveurs[i].noms.iter().filter(|n| *n != "_") {
                // Un nom déjà pris par un « server » précédent est ignoré par nginx.
                if !vus.insert(n.clone()) {
                    continue;
                }
                if machine(n) {
                    l.push(((0, 0), i, inconnue("nom de la machine d'origine ($hostname)")));
                } else if let Some(r) = n.strip_prefix('~') {
                    l.push(((3, 0), i, regex(&Critere::Nom, r, true)));
                } else if let Some(x) = n.strip_prefix("*.") {
                    l.push(((1, usize::MAX - x.len()), i, nom(Mode::Fin, &format!(".{x}"))));
                } else if let Some(x) = n.strip_suffix(".*") {
                    l.push(((2, usize::MAX - x.len()), i, nom(Mode::Debut, &format!("{x}."))));
                } else if let Some(x) = n.strip_prefix('.') {
                    l.push(((0, 0), i, nom(Mode::Egal, x)));
                    l.push(((1, usize::MAX - x.len()), i, nom(Mode::Fin, n)));
                } else {
                    l.push(((0, 0), i, nom(Mode::Egal, n)));
                }
            }
        }
        l.sort_by_key(|x| x.0);
        l.into_iter().map(|x| (x.1, x.2)).collect()
    }
    fn service(&mut self, http: &[Dir], serveurs: &[Serveur], l: Listen, membres: &[(usize, bool)]) {
        let defaut = membres.iter().find(|m| m.1).unwrap_or(&membres[0]).0;
        let sd = &serveurs[defaut];
        for d in membres.iter().filter(|_| membres.len() > 1).flat_map(|m| serveurs[m.0].d.fils("server_name")).filter(|d| d.args.iter().any(|a| a.contains("$hostname"))) {
            self.dire(d, "manual", "ACCÈS ÉLARGI possible : « server_name $hostname » désigne la machine d'origine. Les demandes à ce nom suivent un autre « server » sur la cible : écrire le vrai nom, puis convertir à nouveau.");
        }
        let titre = membres.iter().map(|m| &serveurs[m.0]).find_map(|s| s.noms.iter().find(|n| super::nom_dns(n) && *n != "_")).cloned();
        let titre = sd.noms.iter().find(|n| super::nom_dns(n) && *n != "_").cloned().or(titre).unwrap_or("nginx".into());
        let mut nom = format!("{titre}_{}", l.port);
        if self.adc.services.iter().any(|s| s.nom == nom) {
            nom = format!("{nom}_{}", l.adresse.as_deref().unwrap_or("ipv6"));
        }
        let mut s = Service { nom, lieu: l.lieu.clone(), actif: true, http: true, ..Default::default() };
        let c: Chaine = vec![http, &sd.d.enfants];
        let ms = |n: &str| proche(&c, n).and_then(|d| duree(d.arg(0)));
        s.delais = Delais { client: ms("send_timeout"), demande: ms("client_header_timeout"), inactif: ms("keepalive_timeout").filter(|x| *x > 0), ..Default::default() };

        let mut ctx = Ctx { tls: l.ssl, ..Default::default() };
        let mut bloques: Vec<usize> = vec![];
        let tls = l.ssl.then(|| self.tls(http, serveurs, defaut, membres, &mut ctx, &mut bloques));
        s.ecoutes.push(Ecoute { lieu: l.lieu.clone(), adresse: l.adresse.clone(), port: l.port, tls, proxy: l.proxy });

        // Le « server » par défaut prend tout ce que les autres n'ont pas : ses noms ne comptent que si un autre peut les prendre.
        let l = self.noms(serveurs, membres);
        let garde = |k: usize, i: usize, x: &Cond| i != defaut || l[k + 1..].iter().any(|(j, y)| *j != defaut && croise(x, y));
        let ordre: Vec<(usize, Cond)> = l.iter().enumerate().filter(|(k, (i, x))| garde(*k, *i, x)).map(|x| x.1.clone()).collect();
        for (i, _) in membres.iter().filter(|m| m.0 != defaut && !ordre.iter().any(|x| x.0 == m.0)) {
            self.vu(&serveurs[*i].d.enfants);
            self.dire(serveurs[*i].d, "info", "Ce « server » n'est jamais choisi : il n'a pas de nom utilisable et n'est pas celui par défaut.");
        }
        let mut regles = vec![];
        for (i, hote) in groupes(ordre).into_iter().chain([(defaut, Cond::Vrai)]) {
            let s = &serveurs[i];
            ctx.relais = proche(&[http, &s.d.enfants], "set_real_ip_from").is_some();
            ctx.nom = s.noms.iter().find(|n| super::nom_dns(n) && *n != "_").cloned().unwrap_or_default();
            if bloques.contains(&i) {
                let d = proche(&[http, &s.d.enfants], "ssl_verify_client").unwrap_or(s.d);
                regles.push(regle(d, self.nom(d, "ssl_verify_client"), hote.clone(), Action::Auth));
            }
            let avant = self.poser(&s.d.enfants);
            self.serveur(http, s, &hote, &ctx, &mut regles);
            self.constantes = avant;
        }
        s.defaut = defaut_final(&regles);
        s.regles = regles;
        self.adc.services.push(s);
    }
    fn tls(&mut self, http: &[Dir], serveurs: &[Serveur], defaut: usize, membres: &[(usize, bool)], ctx: &mut Ctx, bloques: &mut Vec<usize>) -> TlsClient {
        let mut certs = vec![];
        let rejette = |i: usize| active(&[http, &serveurs[i].d.enfants], "ssl_reject_handshake");
        let protocoles = proche(&[http, &serveurs[defaut].d.enfants], "ssl_protocols");
        let mut verifs = vec![];
        for i in [defaut].into_iter().chain(membres.iter().map(|m| m.0).filter(|i| *i != defaut)) {
            let c: Chaine = vec![http, &serveurs[i].d.enfants];
            if let Some(d) = proche(&c, "ssl_protocols").filter(|d| protocoles.is_none_or(|x| x.args != d.args)) {
                self.dire(d, "verify", "Versions TLS différentes selon le « server » d'une même écoute : celles du « server » par défaut s'appliquent à tous.");
            }
            if rejette(i) {
                continue;
            }
            let l = niveau(&c, &["ssl_certificate"]);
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
                None => self.dire(serveurs[i].d, "manual", "Écoute TLS sans certificat dans la conf fournie : à indiquer sur la cible."),
            }
            let ca = proche(&c, "ssl_client_certificate").or(proche(&c, "ssl_trusted_certificate")).map(|d| nom_certificat(d.arg(0)));
            let v = proche(&c, "ssl_verify_client");
            verifs.push((i, v.map_or("off", |d| d.arg(0)).to_string(), ca, v));
        }
        if certs.is_empty() {
            certs.push(PLACE_A.into());
        }
        let mut t = TlsClient { certs, versions: versions(protocoles), sni_strict: rejette(defaut), verif: VerifClient::Aucune, ca: None };
        let demande = |v: &str| !matches!(v, "off" | "optional_no_ca");
        let pareil = verifs.windows(2).all(|w| w[0].1 == w[1].1 && (w[0].2 == w[1].2 || !demande(&w[0].1)));
        if let (true, Some((_, v, ca, d))) = (pareil, verifs.first()) {
            t.ca = ca.clone();
            t.verif = match v.as_str() {
                "on" => VerifClient::Exigee,
                "optional" => VerifClient::Optionnelle,
                x if !demande(x) => VerifClient::Aucune,
                // Valeur inconnue : traitée comme obligatoire, sans autorité, donc bloquée.
                _ => {
                    t.ca = None;
                    VerifClient::Exigee
                }
            };
            ctx.certificat = t.verif == VerifClient::Exigee && t.ca.as_ref().is_some_and(|c| !c.contains(PLACE_A));
            if let (Some(d), true) = (d, t.verif != VerifClient::Aucune && t.ca.is_none()) {
                self.dire(d, "manual", "Certificat client vérifié, mais autorité (ssl_client_certificate) absente de la conf : à saisir.");
            }
        } else {
            for (i, v, _, d) in &verifs {
                match (v.as_str(), d) {
                    ("optional", Some(d)) => self.dire(d, "manual", "Certificat client facultatif pour une partie des noms de l'écoute : la cible ne le demande pas. À séparer en deux services."),
                    (v, _) if demande(v) => bloques.push(*i),
                    _ => {}
                }
            }
        }
        for (_, v, _, d) in &verifs {
            if let ("optional_no_ca", Some(d)) = (v.as_str(), d) {
                self.dire(d, "manual", "Certificat client demandé sans être vérifié (optional_no_ca), un autre service le contrôle : non repris, les serveurs ne le reçoivent plus.");
            }
        }
        t
    }

    fn serveur(&mut self, http: &[Dir], s: &Serveur, hote: &Cond, ctx: &Ctx, o: &mut Vec<Regle>) {
        let c: Chaine = vec![http, &s.d.enfants];
        if ctx.tls && active(&c, "ssl_reject_handshake") {
            o.push(regle(s.d, self.nom(s.d, "ssl_reject_handshake"), hote.clone(), Action::Refus(None)));
            self.vu(&s.d.enfants);
            return;
        }
        // Réécriture du « server », avant tout choix de location.
        if self.reecrire(&s.d.enfants, hote, ctx, None, o).fini {
            self.vu(&s.d.enfants);
            return;
        }
        let (sures, autres) = locations(&c, &s.d.enfants, true);
        for (cond, x) in sures.into_iter().chain(autres) {
            let cond = et(vec![hote.clone(), cond]);
            match x {
                Cas::Loc(c, d, genre, chemin) => self.emplacement(&c, d, (genre, &chemin), &cond, ctx, o, 0),
                Cas::Barre(d, p) => {
                    let but = But::Lieu(absolue(Valeur::Connue(vec![Morceau::Texte(p)]), ctx.tls));
                    let mut r = regle(d, self.nom(d, "location, barre finale ajoutée"), cond, Action::Rediriger(Redirection { but, code: 301, sans_requete: true }));
                    marque(&mut r.marques, "info", "Redirection que nginx fait de lui-même. La chaîne de requête n'est pas gardée.");
                    o.push(r);
                }
            }
        }
        // Ce qu'aucune location ne prend : le contenu du « server » lui-même.
        if !s.d.fils("location").any(|d| d.args == ["/"] || d.args == ["^~", "/"]) {
            self.acces(&c, hote, o);
            let explicite = ["root", "try_files", "index"].iter().any(|n| proche(&c, n).is_some());
            let (sev, msg) = if explicite { ("manual", STATIQUE) } else { ("info", "Chemins que rien ne transmet à un serveur : refusés.") };
            o.push(coupe(s.d, self.nom(s.d, "server, sans location"), hote.clone(), Some(404), sev, msg));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emplacement(&mut self, c: &Chaine, d: &Dir, ici: (Genre, &str), cond: &Cond, ctx: &Ctx, o: &mut Vec<Regle>, saut: usize) {
        // « internal » vaut aussi pour les locations imbriquées.
        let interne = c.iter().skip(2).rev().find_map(|l| l.iter().find(|x| x.nom == "internal"));
        if let (0, Some(i)) = (saut, interne) {
            self.vu_ici(&d.enfants);
            o.push(regle(i, self.nom(i, "internal"), cond.clone(), Action::Refus(Some(404))));
            return;
        }
        let avant = self.poser(&d.enfants);
        self.contenu(c, d, ici, cond, ctx, o, saut);
        self.constantes = avant;
    }
    #[allow(clippy::too_many_arguments)]
    fn contenu(&mut self, c: &Chaine, d: &Dir, ici: (Genre, &str), cond: &Cond, ctx: &Ctx, o: &mut Vec<Regle>, saut: usize) {
        let r = self.reecrire(&d.enfants, cond, ctx, Some(ici), o);
        if r.fini {
            self.vu_ici(&d.enfants);
            return;
        }
        // limit_except : ses règles d'accès valent pour les autres méthodes que celles citées.
        match d.fils("limit_except").next() {
            Some(l) => {
                let mut m = l.args.clone();
                if m.iter().any(|x| x == "GET") && !m.iter().any(|x| x == "HEAD") {
                    m.push("HEAD".into());
                }
                let m = test(Critere::Methode, Mode::Egal, m, false);
                let mut dedans = c.clone();
                dedans.push(&l.enfants);
                let autres = et(vec![cond.clone(), non(m.clone())]);
                self.acces(&dedans, &autres, o);
                self.acces(c, &et(vec![cond.clone(), m]), o);
                // Ces méthodes peuvent avoir leurs propres serveurs.
                if let Some(p) = l.fils("proxy_pass").next_back() {
                    self.envoyer(&dedans, p, (Genre::Autre, ""), None, &autres, ctx, o);
                }
            }
            None => self.acces(c, cond, o),
        }
        // Le dernier « if » vrai l'emporte ; sans envoi à lui, il reprend celui de la location.
        let propre = d.fils("proxy_pass").next_back();
        let premier = r.si.iter().position(|x| x.1.fils("proxy_pass").next().is_some()).unwrap_or(r.si.len());
        for (k, i) in r.si[premier..].iter().rev() {
            let mut dans = c.clone();
            dans.push(&i.enfants);
            match (i.fils("proxy_pass").next_back(), propre) {
                (Some(p), _) => self.envoyer(&dans, p, (Genre::Autre, ""), r.chemin.clone(), k, ctx, o),
                (None, Some(p)) => self.envoyer(c, p, ici, r.chemin.clone(), k, ctx, o),
                (None, None) => o.push(coupe(i, self.nom(i, "if, sans proxy_pass"), k.clone(), Some(404), "manual", STATIQUE)),
            }
        }
        if let Some(p) = propre {
            self.envoyer(c, p, ici, r.chemin, cond, ctx, o);
            return;
        }
        // try_files vers une location nommée : les fichiers ne sont plus servis, le reste suit.
        let essai = d.fils("try_files").next_back();
        let nommee = essai.and_then(|e| e.args.last()).filter(|n| n.starts_with('@'));
        let suite = nommee.and_then(|n| c.get(1).and_then(|s| s.iter().find(|x| x.nom == "location" && x.arg(0) == n)));
        if let (Some(e), Some(x), true) = (essai, suite, saut < 5) {
            self.dire(e, "manual", "Les fichiers que nginx servait lui-même (try_files) ne le sont plus : toutes ces demandes vont aux serveurs de la location nommée.");
            let nc: Chaine = vec![c[0], c[1], &x.enfants];
            self.emplacement(&nc, x, (Genre::Autre, ""), cond, ctx, o, saut + 1);
            return;
        }
        // Tout est déjà refusé par « deny all ».
        if o.last().is_some_and(|r| r.cond == *cond && matches!(r.action, Action::Refus(_))) {
            return;
        }
        let quoi = d.enfants.iter().find(|x| PASSE.contains(&x.nom.as_str())).or(essai);
        let nom = quoi.map_or("location", |q| q.nom.as_str());
        let quoi = quoi.unwrap_or(d);
        o.push(coupe(quoi, self.nom(quoi, nom), cond.clone(), Some(404), "manual", STATIQUE));
    }

    // ---- Accès

    /// `allow` et `deny` dans l'ordre, puis l'authentification ; `satisfy any` les combine.
    fn acces(&mut self, c: &Chaine, cond: &Cond, o: &mut Vec<Regle>) {
        // L'adresse testée est celle d'un en-tête : la cible ne voit que le relais.
        let relais = proche(c, "set_real_ip_from").is_some();
        // Lues ici, ou remplacées par un niveau plus proche.
        for d in c.iter().flat_map(|l| l.iter()).filter(|d| matches!(d.nom.as_str(), "allow" | "deny") || est_auth(&d.nom)) {
            self.vus.insert(place(d));
        }
        let src = |d: &Dir| match d.arg(0) {
            "all" => Cond::Vrai,
            "unix:" => Cond::Faux,
            _ if relais => inconnue("adresse du client lue dans un en-tête"),
            x => source(&[x.to_string()]),
        };
        let l = niveau(c, &["allow", "deny"]);
        let mut noms: Vec<&str> = vec![];
        for d in c.iter().flat_map(|x| x.iter()).filter(|d| est_auth(&d.nom)) {
            if !noms.contains(&d.nom.as_str()) {
                noms.push(&d.nom);
            }
        }
        let auths: Vec<&Dir> = noms.iter().filter_map(|n| proche(c, n)).filter(|d| d.arg(0) != "off").collect();
        let any = proche(c, "satisfy").is_some_and(|d| d.arg(0) == "any");
        if let (true, Some(d)) = (any, auths.first()) {
            // Admis sans compte : une adresse qui répond à un « allow » avant tout « deny ».
            let (mut admis, mut avant) = (vec![], vec![]);
            for d in &l {
                if d.nom == "deny" {
                    avant.push(non(src(d)));
                } else {
                    admis.push(et(avant.iter().cloned().chain([src(d)]).collect()));
                }
            }
            o.push(regle(d, self.nom(d, &format!("{} (satisfy any)", mot_cle(&d.nom))), et(vec![cond.clone(), non(reunir(admis))]), Action::Auth));
            return;
        }
        let mut admis: Vec<Cond> = vec![];
        let mut i = 0;
        while i < l.len() {
            let d = l[i];
            if d.nom == "allow" {
                admis.push(src(d));
                i += 1;
                continue;
            }
            // Des refus qui se suivent n'en font qu'un.
            let fin = (i..l.len()).find(|&k| l[k].nom == "allow").unwrap_or(l.len());
            let vises = reunir(l[i..fin].iter().map(|d| src(d)).collect());
            let k = et(vec![cond.clone(), vises, non(reunir(admis.clone()))]);
            if k != Cond::Faux {
                o.push(regle(d, self.nom(d, "deny"), k, Action::Refus(Some(403))));
            }
            i = fin;
        }
        if let Some(d) = auths.first() {
            o.push(regle(d, self.nom(d, mot_cle(&d.nom)), cond.clone(), Action::Auth));
        }
    }

    // ---- Réécriture

    fn reecrire<'b>(&mut self, l: &'b [Dir], cond: &Cond, ctx: &Ctx, loc: Option<(Genre, &str)>, o: &mut Vec<Regle>) -> Suite<'b> {
        let mut s = Suite { fini: false, si: vec![], chemin: None };
        let mut ici = cond.clone();
        let envoie = l.iter().any(|d| d.nom == "proxy_pass");
        // Chaque « return » est traité ici, ou n'est jamais atteint.
        for d in l.iter().filter(|d| matches!(d.nom.as_str(), "return" | "if")) {
            self.vu(std::slice::from_ref(d));
        }
        for d in l {
            match d.nom.as_str() {
                "return" => {
                    o.push(self.retour(d, ici.clone(), ctx));
                    s.fini = ici == *cond;
                    return s;
                }
                "break" => return s,
                "rewrite" => match self.rewrite(d, &ici, ctx, loc.filter(|_| envoie), o) {
                    Issue::Suite => {}
                    Issue::Fini => {
                        s.fini = ici == *cond;
                        return s;
                    }
                    Issue::Chemin(r) => {
                        s.chemin = Some(r);
                        return s;
                    }
                },
                "if" => {
                    let si = condition(d, ctx);
                    let k = et(vec![ici.clone(), si.clone()]);
                    if !d.enfants.iter().any(|x| x.nom == "return") {
                        s.si.push((k.clone(), d));
                    }
                    for x in &d.enfants {
                        match x.nom.as_str() {
                            "return" => {
                                o.push(self.retour(x, k.clone(), ctx));
                                break;
                            }
                            "break" => {
                                ici = et(vec![ici, non(si)]);
                                break;
                            }
                            "rewrite" => {
                                if !matches!(self.rewrite(x, &k, ctx, None, o), Issue::Suite) {
                                    break;
                                }
                            }
                            "proxy_pass" | "set" => {}
                            n => self.dire(x, "verify", format!("« {} » sous condition (if) : non repris.", mot_cle(n))),
                        }
                    }
                }
                _ => {}
            }
        }
        s
    }
    fn retour(&mut self, d: &Dir, cond: Cond, ctx: &Ctx) -> Regle {
        let nom = self.nom(d, "return");
        let (code, cible) = match d.arg(0).parse::<u16>() {
            Ok(c) => (c, d.args.get(1).cloned()),
            Err(_) => (302, Some(d.arg(0).to_string())),
        };
        match (code, cible) {
            (301 | 302 | 303 | 307 | 308, Some(u)) => {
                let but = match absolue(self.valeur(&u, ctx, None), ctx.tls) {
                    Valeur::Connue(mut l) if l.last() == Some(&Morceau::Url) => {
                        l.pop();
                        vers_suite("", Valeur::Connue(l))
                    }
                    v => But::Lieu(v),
                };
                regle(d, nom, cond, Action::Rediriger(Redirection { but, code, sans_requete: false }))
            }
            (444, _) => regle(d, nom, cond, Action::Refus(None)),
            (400.., _) => regle(d, nom, cond, Action::Refus(Some(code))),
            _ => coupe(d, nom, cond, Some(503), "manual", "Réponse fixe donnée par nginx (return) : sans équivalent, ces demandes sont refusées sur la cible."),
        }
    }
    fn rewrite(&mut self, d: &Dir, cond: &Cond, ctx: &Ctx, loc: Option<(Genre, &str)>, o: &mut Vec<Regle>) -> Issue {
        let (r, vers, option) = (d.arg(0), d.arg(1), d.arg(2));
        let de = prefixe_capture(r);
        let vise = de.as_ref().map_or_else(|| regex(&Critere::CheminNormal, r, false), |p| chemin(Mode::Debut, p));
        let k = et(vec![cond.clone(), vise.clone()]);
        let fin = if vise == Cond::Vrai { Issue::Fini } else { Issue::Suite };
        let (corps, sans_requete) = vers.strip_suffix('?').map_or((vers, false), |x| (x, true));
        // Le reste du chemin repris tel quel à la fin : la seule capture reproductible.
        let suite = de.and_then(|p| corps.strip_suffix("$1").map(|v| (p, v.to_string())));
        let nom = self.nom(d, "rewrite");
        if ["http://", "https://", "$scheme"].iter().any(|x| vers.starts_with(x)) || matches!(option, "redirect" | "permanent") {
            let but = match &suite {
                // « $1 » seul reprend tout le chemin : la même adresse, sur ce serveur.
                Some((p, v)) => vers_suite(p, if v.is_empty() { absolue(Valeur::Connue(vec![Morceau::Hote]), ctx.tls) } else { absolue(self.valeur(v, ctx, None), ctx.tls) }),
                None => But::Lieu(absolue(self.valeur(corps, ctx, None), ctx.tls)),
            };
            let mut g = regle(d, nom, k, Action::Rediriger(Redirection { sans_requete: sans_requete || suite.is_none(), but, code: if option == "permanent" { 301 } else { 302 } }));
            if suite.is_none() && !sans_requete {
                marque(&mut g.marques, "verify", "Redirection : la chaîne de requête n'est plus ajoutée à la nouvelle adresse.");
            }
            o.push(g);
            return fin;
        }
        if let (true, Some((p, v)), Some((genre, l)), false) = (option == "break", &suite, loc, vers.contains('?')) {
            // Toute la location est concernée : le changement devient celui de l'envoi.
            if genre != Genre::Autre && l.starts_with(p.as_str()) && v.starts_with('/') && !v.contains('$') {
                return Issue::Chemin(Reecriture { de: p.clone(), vers: v.clone() });
            }
        }
        o.push(reecriture_perdue(d, nom, k));
        fin
    }

    /// Texte avec variables. `amont` : ce que vaut `$proxy_host`.
    fn valeur(&self, s: &str, ctx: &Ctx, amont: Option<&str>) -> Valeur {
        let (mut o, mut r) = (vec![], s);
        let texte = |t: &str| Morceau::Texte(t.into());
        while let Some(i) = r.find('$') {
            o.push(texte(&r[..i]));
            r = &r[i + 1..];
            let nom = if let Some((n, x)) = r.strip_prefix('{').and_then(|x| x.split_once('}')) {
                r = x;
                n
            } else {
                let i = r.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(r.len());
                let n = &r[..i];
                r = &r[i..];
                n
            };
            o.push(match nom {
                "host" | "http_host" => Morceau::Hote,
                "request_uri" => Morceau::Url,
                "uri" | "document_uri" => match r.strip_prefix("$is_args$args").or(r.strip_prefix("$is_args$query_string")) {
                    Some(x) => {
                        r = x;
                        Morceau::Url
                    }
                    None => Morceau::Chemin,
                },
                "remote_addr" if ctx.relais => return Valeur::Perdue("adresse du client lue dans un en-tête".into()),
                "remote_addr" | "realip_remote_addr" => Morceau::IpClient,
                "scheme" => texte(if ctx.tls { "https" } else { "http" }),
                "https" => texte(if ctx.tls { "on" } else { "" }),
                "server_name" if !ctx.nom.is_empty() => texte(&ctx.nom),
                "proxy_host" if amont.is_some() => texte(amont.unwrap_or("")),
                n => match self.constantes.get(n) {
                    Some(v) if variable_secrete(n, v) => return Valeur::Perdue("elle peut contenir un secret".into()),
                    Some(v) => texte(v),
                    None if n.starts_with("ssl_client_") || n == "remote_user" || n.starts_with("upstream_http_") || n.starts_with("jwt_") => return Valeur::Perdue("identité donnée par une authentification".into()),
                    None if crate::outils::chiffres(n) => return Valeur::Perdue("morceau repris d'une expression régulière".into()),
                    None => return Valeur::Perdue(format!("variable ${} calculée par la source", mot_cle(n))),
                },
            });
        }
        o.push(texte(r));
        assembler(o, s)
    }

    // ---- Envoi vers les serveurs

    /// Remplace les variables constantes d'une adresse.
    fn resolu(&self, s: &str) -> String {
        let (mut o, mut r) = (String::new(), s);
        while let Some(i) = r.find('$') {
            o.push_str(&r[..i]);
            let x = &r[i + 1..];
            let (nom, suite) = match x.strip_prefix('{').and_then(|y| y.split_once('}')) {
                Some(p) => p,
                None => x.split_at(x.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(x.len())),
            };
            match self.constantes.get(nom) {
                Some(v) => o.push_str(v),
                None => {
                    o.push('$');
                    o.push_str(nom);
                }
            }
            r = suite;
        }
        o + r
    }
    #[allow(clippy::too_many_arguments)]
    fn envoyer(&mut self, c: &Chaine, p: &Dir, (genre, loc): (Genre, &str), reecrit: Option<Reecriture>, cond: &Cond, ctx: &Ctx, o: &mut Vec<Regle>) {
        let nom = self.nom(p, "proxy_pass");
        let coupee = |m: &str| coupe(p, nom.clone(), cond.clone(), Some(503), "manual", m);
        let u = self.resolu(p.arg(0));
        let variable = p.arg(0).contains('$');
        let (chiffre, reste) = match (u.strip_prefix("https://"), u.strip_prefix("http://")) {
            (Some(x), _) => (true, x),
            (_, Some(x)) => (false, x),
            _ => {
                o.push(coupee("Serveur choisi par une variable ou protocole non pris en charge (proxy_pass) : ces demandes sont refusées sur la cible."));
                return;
            }
        };
        if reste.starts_with("unix:") {
            o.push(coupee("Serveur joint par une socket locale : non repris, ces demandes sont refusées sur la cible."));
            return;
        }
        let i = reste.find(['/', '?']).unwrap_or(reste.len());
        // « http://app$request_uri » : la variable suit le nom sans barre.
        let i = reste.find("$request_uri").filter(|k| *k < i).unwrap_or(i);
        let (hote, uri) = reste.split_at(i);
        if hote.contains(['$', '@']) || hote.is_empty() {
            o.push(coupee("Serveur choisi par une variable ou adresse qui porte un identifiant (proxy_pass) : ces demandes sont refusées sur la cible."));
            return;
        }
        let chemin = match (reecrit, uri) {
            // Après « rewrite … break », l'adresse donnée ici ne compte plus.
            (Some(r), _) => Some(r),
            (None, "" | "$request_uri") => None,
            (None, _) if variable || uri.contains(['$', '?']) || genre == Genre::Autre => {
                o.push(coupee(REECRITURE));
                return;
            }
            (None, u) => Some(Reecriture { de: loc.into(), vers: u.into() }),
        }.filter(|r| r.de != r.vers);
        if chemin.as_ref().is_some_and(|r| adresse_secrete(&r.vers)) {
            o.push(coupee("Adresse de serveur qui peut porter un secret (proxy_pass) : ces demandes sont refusées sur la cible."));
            return;
        }
        let mut marques = vec![];
        if let Some(r) = &chemin {
            if !r.de.ends_with('/') && r.vers.ends_with('/') && genre != Genre::Exact {
                marque(&mut marques, "verify", "Chemin remplacé sans barre finale dans la location : dans nginx, « ../ » placé juste après permet de sortir du dossier visé. La cible refuse ces demandes.");
            }
            marque(&mut marques, "verify", "Chemin réécrit avant l'envoi : les redirections et cookies que renvoient les serveurs gardent leur propre chemin.");
        }
        let amont = self.amonts.get(&hote.to_lowercase()).cloned();
        let Some(mut pool) = self.pool(c, p, hote, amont.as_ref(), chiffre) else {
            o.push(coupee("Aucun serveur utilisable dans ce groupe : ces demandes sont refusées sur la cible."));
            return;
        };
        pool.marques.extend(marques);
        pool.chemin = chemin;
        self.entetes(c, p, hote, ctx, &mut pool);
        let ms = |n: &str| proche(c, n).and_then(|d| duree(d.arg(0)));
        pool.delais = Delais { serveur: ms("proxy_read_timeout"), connexion: ms("proxy_connect_timeout"), ..Default::default() };
        let n = ranger_pool(&mut self.adc, &mut self.faits, hote, pool);
        o.push(regle(p, nom.clone(), cond.clone(), Action::Pool(n)));
    }
    fn pool(&mut self, c: &Chaine, p: &Dir, hote: &str, amont: Option<&Dir>, chiffre: bool) -> Option<Pool> {
        let lieu = amont.unwrap_or(p);
        let mut o = pool_vide(amont.map_or(hote.replace([':', '[', ']'], "_"), |a| a.arg(0).to_string()), self.fichiers.lieu(lieu.f, lieu.n), self.http);
        let tls = chiffre.then(|| self.tls_serveur(c, p, hote, amont.is_some(), &mut o.marques));
        let Some(a) = amont else {
            let (h, port) = hote_port(hote, if !self.http { 0 } else if chiffre { 443 } else { 80 }).filter(|x| x.1 > 0)?;
            o.membres.push(Membre { tls, ..membre(h.clone(), h, port) });
            return Some(o);
        };
        let (mut echecs, mut delai) = (1, 10_000);
        for d in &a.enfants {
            match d.nom.as_str() {
                "server" => {
                    let Some((h, port)) = hote_port(d.arg(0), if self.http { 80 } else { 0 }).filter(|x| x.1 > 0 && !x.0.starts_with("unix") && !x.0.contains('$')) else {
                        self.dire(d, "manual", "Serveur sans port, illisible ou joint par une socket locale : non repris.");
                        continue;
                    };
                    let mut m = Membre { tls: tls.clone(), teste: true, ..membre(format!("{h}_{port}"), h, port) };
                    for x in d.args.iter().skip(1) {
                        let (k, v) = x.split_once('=').unwrap_or((x, ""));
                        match k {
                            "weight" => m.poids = v.parse().unwrap_or(1).max(1),
                            "max_conns" => m.max_conn = v.parse().ok().filter(|n| *n > 0),
                            "max_fails" => match v.parse::<u64>() {
                                Ok(0) => m.teste = false,
                                Ok(n) => echecs = echecs.max(n),
                                Err(_) => {}
                            },
                            "fail_timeout" => delai = duree(v).filter(|x| *x > 0).unwrap_or(delai),
                            "backup" => m.secours = true,
                            "down" => m.etat = Etat::Coupe,
                            "drain" => m.etat = Etat::Vidage,
                            "resolve" => {}
                            k => {
                                let k = mot_cle(k).to_string();
                                self.dire(d, "verify", format!("Serveur : paramètre « {k} » non repris."));
                            }
                        }
                    }
                    o.membres.push(m);
                }
                "least_conn" => o.methode = Methode::MoinsDeConnexions,
                "ip_hash" => {
                    o.methode = Methode::Source;
                    marque(&mut o.marques, "verify", "ip_hash garde ensemble les clients d'un même réseau /24, la cible les suit un par un.");
                }
                "hash" => o.methode = match d.arg(0) {
                    "$remote_addr" | "$binary_remote_addr" => Methode::Source,
                    "$request_uri" | "$uri" => Methode::Url,
                    "$host" | "$http_host" => Methode::Hote,
                    _ => Methode::Autre("hash".into()),
                },
                n @ ("random" | "least_time") => o.methode = Methode::Autre(n.into()),
                "sticky" if d.arg(0) == "cookie" && !d.arg(1).is_empty() => {
                    let a = |x: &str| d.args.iter().any(|y| y == x);
                    o.persistance = Some(Persistance::Cookie { nom: d.arg(1).into(), httponly: a("httponly"), secure: a("secure"), reecrit: false });
                    if d.args.iter().skip(2).any(|x| ["expires=", "domain=", "path=", "samesite="].iter().any(|p| x.starts_with(p))) {
                        marque(&mut o.marques, "verify", "Durée, domaine ou chemin du cookie de persistance non repris.");
                    }
                }
                "sticky" => marque(&mut o.marques, "manual", "Persistance « sticky » autre que par cookie : non reprise, un client peut changer de serveur."),
                _ => {}
            }
        }
        if o.membres.is_empty() {
            return None;
        }
        if let Some(d) = proche(c, "health_check") {
            o.sonde = Some(self.sonde(d, chiffre));
            o.membres.iter_mut().for_each(|m| m.teste = true);
        } else if o.membres.len() > 1 && o.membres.iter().any(|m| m.teste) {
            // Avec un seul serveur, nginx ne le met jamais de côté.
            o.sonde = Some(sonde_passive(delai, echecs, &mut o.marques));
        }
        Some(o)
    }
    fn sonde(&mut self, d: &Dir, tls: bool) -> Sonde {
        let v = |n: &str| d.args.iter().find_map(|a| a.strip_prefix(n).and_then(|x| x.strip_prefix('=')).map(str::to_string));
        if v("match").is_some() {
            self.dire(d, "verify", "Test de santé : critère de réponse (match) non repris, toute réponse HTTP est acceptée.");
        }
        let (uri, secrete) = uri_sonde(v("uri").unwrap_or("/".into()));
        if secrete {
            self.dire(d, "manual", SONDE_SECRETE);
        }
        let http = self.http.then(|| SondeHttp { methode: "GET".into(), uri, http11: false, hote: None, attendu: if v("match").is_some() { Attendu::Perdu } else { Attendu::Succes } });
        let n = |x: &str| v(x).and_then(|x| x.parse().ok()).unwrap_or(1);
        Sonde { http, intervalle: v("interval").and_then(|x| duree(&x)).filter(|x| *x > 0).unwrap_or(5000), echecs: n("fails"), succes: n("passes"), port: v("port").and_then(|x| x.parse().ok()), tls }
    }
    fn tls_serveur(&mut self, c: &Chaine, p: &Dir, hote: &str, groupe: bool, m: &mut Vec<Marque>) -> TlsServeur {
        let nu = hote_port(hote, 443).map_or(hote.to_string(), |x| x.0);
        let (nom, variable) = match proche(c, "proxy_ssl_name").map(|d| d.arg(0)) {
            None | Some("$proxy_host") => (Some(nu), false),
            Some(n) if !n.contains('$') => (Some(n.to_string()), false),
            _ => (None, true),
        };
        let (verif, sni) = (active(c, "proxy_ssl_verify"), active(c, "proxy_ssl_server_name"));
        if groupe && verif && proche(c, "proxy_ssl_name").is_none() {
            marque(m, "verify", "Le nom attendu dans le certificat des serveurs est celui du groupe, comme dans nginx.");
        }
        if proche(c, "proxy_ssl_crl").is_some() {
            self.dire(p, "verify", "Liste de révocation des certificats des serveurs (proxy_ssl_crl) non reprise.");
        }
        let cert = |n: &str| proche(c, n).map(|d| nom_certificat(d.arg(0)));
        TlsServeur { verif, ca: cert("proxy_ssl_trusted_certificate"), sni: nom.clone().filter(|n| sni && !super::est_ip(n)), nom: nom.filter(|_| verif), sni_variable: variable && (sni || verif), cert: cert("proxy_ssl_certificate"), versions: versions(proche(c, "proxy_ssl_protocols")) }
    }
    /// En-têtes d'un envoi. Un niveau qui en pose remplace tous ceux du dessus.
    fn entetes(&mut self, c: &Chaine, p: &Dir, hote: &str, ctx: &Ctx, pool: &mut Pool) {
        let sans_port = hote.strip_suffix(if p.arg(0).starts_with("https") { ":443" } else { ":80" }).unwrap_or(hote);
        let mut hote_pose = false;
        let secret = |x: Valeur, n: &str, v: &str| match x {
            Valeur::Connue(l) if valeur_entete_secrete(v) || l.iter().any(|m| matches!(m, Morceau::Texte(t) if valeur_entete_secrete(t) || entete_secret(n) && !t.is_empty())) => Valeur::Perdue("elle peut contenir un secret".into()),
            x => x,
        };
        for d in niveau(c, &["proxy_set_header"]) {
            let (n, v) = (d.arg(0), d.arg(1));
            let bas = n.to_lowercase();
            hote_pose |= bas == "host";
            match (bas.as_str(), v) {
                ("host", "$http_host") | ("connection" | "upgrade" | "content-length" | "te" | "transfer-encoding", _) => continue,
                ("host", "$host") => {
                    marque(&mut pool.marques, "info", "En-tête Host transmis tel que le client l'envoie, port compris.");
                    continue;
                }
                ("x-forwarded-for", "$proxy_add_x_forwarded_for") => {
                    pool.xff = Some(Xff::default());
                    continue;
                }
                // La valeur du client, déjà transmise.
                _ if v.strip_prefix("$http_").is_some_and(|x| x == bas.replace('-', "_")) => continue,
                _ => {}
            }
            let val = secret(self.valeur(v, ctx, Some(sans_port)), n, v);
            let (op, val) = if val == Valeur::Connue(vec![Morceau::Texte(String::new())]) { (Op::Supprimer, Valeur::Connue(vec![])) } else { (Op::Remplacer, val) };
            pool.regles.push(entete(d, self.nom(d, "proxy_set_header"), false, op, n, val));
        }
        if !hote_pose {
            let mut r = entete(p, self.nom(p, "Host envoyé par défaut"), false, Op::Remplacer, "Host", Valeur::Connue(vec![Morceau::Texte(sans_port.into())]));
            marque(&mut r.marques, "info", "Sans « proxy_set_header Host », nginx envoie aux serveurs le nom écrit dans proxy_pass.");
            pool.regles.push(r);
        }
        for d in niveau(c, &["proxy_hide_header"]) {
            pool.regles.push(entete(d, self.nom(d, "proxy_hide_header"), true, Op::Supprimer, d.arg(0), Valeur::Connue(vec![])));
        }
        for d in niveau(c, &["add_header"]).into_iter().filter(|d| !d.arg(1).is_empty()) {
            let val = secret(self.valeur(d.arg(1), ctx, None), d.arg(0), d.arg(1));
            if d.arg(2) != "always" {
                self.dire(d, "info", "En-tête que nginx ajoute aux seules réponses réussies ou redirections (sans « always ») : la cible l'ajoute à toutes.");
            }
            pool.regles.push(entete(d, self.nom(d, "add_header"), true, Op::Ajouter, d.arg(0), val));
        }
    }

    // ---- stream

    fn tout_stream(&mut self, l: &[Dir]) {
        self.preparer(l);
        self.inventaire(l);
        let mut pris: Vec<(Option<String>, bool, u16)> = vec![];
        for d in l.iter().filter(|d| d.nom == "server") {
            let c: Chaine = vec![l, &d.enfants];
            self.constantes.clear();
            self.poser(&d.enfants);
            for e in d.fils("listen") {
                let Some(e) = self.listen(e, true) else { continue };
                if pris.contains(&(e.adresse.clone(), e.v6, e.port)) {
                    self.dire(d, "manual", "Plusieurs « server » de stream sur la même écoute, choisis par leur nom : seul le premier est repris.");
                    continue;
                }
                if e.v6 && e.adresse.is_none() && d.fils("listen").any(|x| x.arg(0) == e.port.to_string()) {
                    self.dire(d, "verify", DOUBLE_V6);
                    continue;
                }
                pris.push((e.adresse.clone(), e.v6, e.port));
                let mut s = Service { nom: format!("tcp_{}", e.port), lieu: e.lieu.clone(), actif: true, http: false, ..Default::default() };
                if self.adc.services.iter().any(|x| x.nom == s.nom) {
                    s.nom = format!("{}_{}", s.nom, e.adresse.as_deref().unwrap_or("ipv6"));
                }
                s.delais.client = proche(&c, "proxy_timeout").and_then(|d| duree(d.arg(0)));
                let mut ctx = Ctx { tls: e.ssl, ..Default::default() };
                let serveurs = [Serveur { d, noms: vec![], ecoutes: vec![] }];
                let tls = e.ssl.then(|| self.tls(l, &serveurs, 0, &[(0, true)], &mut ctx, &mut vec![]));
                s.ecoutes.push(Ecoute { lieu: e.lieu.clone(), adresse: e.adresse, port: e.port, tls, proxy: e.proxy });
                let mut o = vec![];
                self.acces(&c, &Cond::Vrai, &mut o);
                match d.fils("proxy_pass").next_back() {
                    Some(p) => self.envoyer_tcp(&c, p, &mut o),
                    None => o.push(coupe(d, self.nom(d, "server"), Cond::Vrai, None, "manual", "Service TCP sans serveur (réponse faite par nginx) : non repris, les connexions sont refusées.")),
                }
                s.defaut = defaut_final(&o);
                s.regles = o;
                self.adc.services.push(s);
            }
        }
    }
    fn envoyer_tcp(&mut self, c: &Chaine, p: &Dir, o: &mut Vec<Regle>) {
        let v = p.arg(0);
        if !v.contains('$') {
            self.route_tcp(c, p, v, Cond::Vrai, o);
            return;
        }
        // Choix par le nom TLS demandé : le seul aiguillage que la cible sait faire sans déchiffrer.
        let Some(m) = self.maps.iter().find(|m| m.arg(1) == v && m.arg(0) == "$ssl_preread_server_name").cloned() else {
            o.push(coupe(p, self.nom(p, "proxy_pass"), Cond::Vrai, None, "manual", "Serveur choisi par une variable (proxy_pass) : connexions refusées sur la cible."));
            return;
        };
        let noms = m.fils("hostnames").next().is_some();
        let sni = |mode, v: &str| test(Critere::Sni, mode, vec![v.to_lowercase()], true);
        let (mut l, mut defaut) = (vec![], None);
        for d in m.enfants.iter().filter(|d| d.nom != "hostnames" && d.nom != "volatile") {
            let n = d.nom.as_str();
            let (rang, k) = match n {
                "default" => {
                    defaut = Some(d);
                    continue;
                }
                "" => (0, inconnue("connexion sans nom TLS")),
                _ if n.starts_with("~*") => (3, regex(&Critere::Sni, &n[2..], true)),
                _ if n.starts_with('~') => (3, regex(&Critere::Sni, &n[1..], false)),
                _ if noms && n.starts_with("*.") => (1, sni(Mode::Fin, &n[1..])),
                _ if noms && n.starts_with('.') => (1, ou(vec![sni(Mode::Egal, &n[1..]), sni(Mode::Fin, n)])),
                _ if noms && n.ends_with(".*") => (2, sni(Mode::Debut, &n[..n.len() - 1])),
                _ => (0, sni(Mode::Egal, n.strip_prefix('\\').unwrap_or(n))),
            };
            l.push(((rang, if rang == 3 { 0 } else { usize::MAX - n.len() }), k, d));
        }
        l.sort_by_key(|x| x.0);
        for (_, k, d) in l {
            self.route_tcp(c, p, d.arg(0), k, o);
        }
        match defaut {
            Some(d) => self.route_tcp(c, p, d.arg(0), Cond::Vrai, o),
            None => o.push(regle(p, self.nom(p, "proxy_pass, nom inconnu"), Cond::Vrai, Action::Refus(None))),
        }
    }
    fn route_tcp(&mut self, c: &Chaine, p: &Dir, hote: &str, cond: Cond, o: &mut Vec<Regle>) {
        let nom = self.nom(p, "proxy_pass");
        let amont = self.amonts.get(&hote.to_lowercase()).cloned();
        let pool = if hote.is_empty() || hote.contains('$') || hote.starts_with("unix:") { None } else { self.pool(c, p, hote, amont.as_ref(), active(c, "proxy_ssl")) };
        let Some(mut pool) = pool else {
            o.push(coupe(p, nom, cond, None, "manual", "Aucun serveur utilisable : connexions refusées sur la cible."));
            return;
        };
        let ms = |n: &str| proche(c, n).and_then(|d| duree(d.arg(0)));
        pool.delais = Delais { serveur: ms("proxy_timeout"), connexion: ms("proxy_connect_timeout"), ..Default::default() };
        if active(c, "proxy_protocol") {
            pool.membres.iter_mut().for_each(|m| m.proxy = Some(1));
        }
        let n = ranger_pool(&mut self.adc, &mut self.faits, hote, pool);
        o.push(regle(p, nom, cond, Action::Pool(n)));
    }
}

// ---- Choix de la location

/// Locations d'un niveau, dans l'ordre où la première qui répond est celle que nginx choisit : d'abord les choix
/// définitifs, puis les préfixes retenus tant qu'aucune expression d'un niveau supérieur ne répond.
fn locations<'b>(chaine: &Chaine<'b>, l: &'b [Dir], racine: bool) -> (Issues<'b>, Issues<'b>) {
    let (mut ok, mut forts, mut regs, mut encore): (Issues, Issues, Issues, Issues) = Default::default();
    let (mut exacts, mut prefixes, mut expr) = (vec![], vec![], vec![]);
    for d in l.iter().filter(|d| d.nom == "location") {
        let (signe, v) = match (d.arg(0), d.arg(1)) {
            (s @ ("=" | "~" | "~*" | "^~"), v) => (s, v),
            (a, _) if a.starts_with('@') => continue,
            // « location ~*\.php$ » : le signe peut être collé.
            (a, _) => ["^~", "~*", "~", "="].iter().find_map(|s| a.strip_prefix(s).map(|v| (*s, v))).unwrap_or(("", a)),
        };
        match signe {
            "=" => exacts.push((d, v)),
            "~" | "~*" => expr.push((d, regex(&Critere::CheminNormal, v, signe == "~*"), v)),
            _ if v.starts_with('$') => expr.push((d, inconnue("location choisie par une variable"), v)),
            _ => prefixes.push((d, v, signe == "^~")),
        }
    }
    let avec = |d: &'b Dir| {
        let mut c = chaine.clone();
        c.push(&d.enfants);
        c
    };
    for (d, v) in &exacts {
        ok.push((chemin(Mode::Egal, v), Cas::Loc(avec(d), d, Genre::Exact, v.to_string())));
    }
    for (d, v, _) in &prefixes {
        let nu = v.strip_suffix('/').unwrap_or("");
        let pris = exacts.iter().any(|x| x.1 == nu) || prefixes.iter().any(|x| x.1 == nu);
        if !nu.is_empty() && !pris && d.enfants.iter().any(|x| PASSE.contains(&x.nom.as_str())) {
            ok.push((chemin(Mode::Egal, nu), Cas::Barre(d, v.to_string())));
        }
    }
    prefixes.sort_by_key(|x| std::cmp::Reverse(x.1.len()));
    for (k, (d, v, fort)) in prefixes.iter().enumerate() {
        let base = chemin(Mode::Debut, v);
        // Déjà dans le préfixe : le répéter n'apporte rien.
        let dans = |c: Cond| if couvre(&base, &c) { c } else { et(vec![base.clone(), c]) };
        let plus_longs: Vec<Cond> = prefixes[..k].iter().filter(|x| x.1.starts_with(v) && x.1 != *v).map(|x| non(chemin(Mode::Debut, x.1))).collect();
        let seul = |c: Cond| et([dans(c)].into_iter().chain(plus_longs.iter().cloned()).collect());
        let ici = (base.clone(), Cas::Loc(avec(d), d, Genre::Prefixe, v.to_string()));
        let (a, b) = locations(&avec(d), &d.enfants, false);
        ok.extend(a.into_iter().map(|(c, x)| (seul(c), x)));
        if *fort {
            forts.extend(b.into_iter().chain([ici]).map(|(c, x)| (seul(c), x)));
        } else {
            encore.extend(b.into_iter().chain([ici]).map(|(c, x)| (dans(c), x)));
        }
    }
    for (d, c, v) in &expr {
        let (a, b) = locations(&avec(d), &d.enfants, false);
        regs.extend(a.into_iter().chain(b).map(|(x, y)| (et(vec![c.clone(), x]), y)));
        regs.push((c.clone(), Cas::Loc(avec(d), d, Genre::Autre, v.to_string())));
    }
    if racine {
        ok.extend(forts);
        ok.extend(regs);
    } else {
        // Une expression de ce niveau ne passe pas avant un « ^~ », qui reste pourtant soumis au niveau du dessus.
        let sauf: Vec<Cond> = forts.iter().map(|x| non(x.0.clone())).collect();
        ok.extend(regs.into_iter().map(|(c, x)| (et([c].into_iter().chain(sauf.iter().cloned()).collect()), x)));
        forts.extend(encore);
        encore = forts;
    }
    (ok, encore)
}

// ---- Conditions

/// Condition d'un `if`. Une valeur n'est jamais citée.
fn condition(d: &Dir, ctx: &Ctx) -> Cond {
    let mut a: Vec<String> = d.args.clone();
    if let Some(x) = a.first_mut() {
        *x = x.strip_prefix('(').unwrap_or(x).into();
    }
    if let Some(x) = a.last_mut() {
        *x = x.strip_suffix(')').unwrap_or(x).into();
    }
    // « ( $a = b ) » laisse des mots vides ; « $a = "" » en a un vrai, après l'opérateur.
    let op = a.iter().position(|x| matches!(x.as_str(), "=" | "!="));
    let mut k = 0;
    a.retain(|x| {
        k += 1;
        !x.is_empty() || op.is_some_and(|o| k == o + 2)
    });
    let Some(v) = a.first().and_then(|x| x.strip_prefix('$')) else {
        return inconnue("existence d'un fichier");
    };
    let perdue = || inconnue(format!("variable ${}", mot_cle(v)));
    let identite = v.starts_with("ssl_client_") || matches!(v, "remote_user" | "auth_status") || v.starts_with("jwt_");
    let (op, val) = match a.len() {
        1 => return if v == "https" { tls() } else if identite { if ctx.certificat && v.starts_with("ssl_client_") { Cond::Vrai } else { auth() } } else { perdue() },
        3 => (a[1].as_str(), a[2].as_str()),
        _ => return perdue(),
    };
    let (neg, op) = op.strip_prefix('!').map_or((false, op), |x| (true, x));
    let (reg, ci) = match op {
        "=" => (false, false),
        "~" => (true, false),
        "~*" => (true, true),
        _ => return perdue(),
    };
    if val.contains('$') && !reg {
        return perdue();
    }
    let sur = |crit: Critere, ci: bool| if reg { regex(&crit, val, ci) } else { test(crit, Mode::Egal, vec![val.into()], ci) };
    let verif = v == "ssl_client_verify";
    let nu = val.trim_matches(['^', '$']);
    let r = match v {
        // Un certificat vérifié par la cible vaut SUCCESS ; sinon, personne n'est reconnu.
        _ if verif && nu == "SUCCESS" => if ctx.certificat { Cond::Vrai } else { auth() },
        _ if verif && nu == "NONE" => if ctx.certificat { Cond::Faux } else { non(auth()) },
        _ if identite && nu.is_empty() => if ctx.certificat && v.starts_with("ssl_client_") { Cond::Faux } else { non(auth()) },
        // Un compte ou un certificat précis : la cible ne sait pas les distinguer, la suite reste bloquée.
        _ if identite => test(Critere::AuthVariable, Mode::Egal, vec![], false),
        "scheme" if !reg => match val {
            "https" => tls(),
            "http" => non(tls()),
            _ => Cond::Faux,
        },
        "https" if !reg => if val == "on" { tls() } else { non(tls()) },
        "host" => sur(Critere::Nom, true),
        "http_host" => sur(Critere::Hote, ci),
        "uri" | "document_uri" => sur(Critere::CheminNormal, ci),
        "request_uri" => sur(Critere::Url, ci),
        "request_method" => if reg { regex_methode(val, ci) } else { sur(Critere::Methode, false) },
        "server_port" if !reg => test(Critere::Port, Mode::Egal, vec![val.into()], false),
        "remote_addr" if ctx.relais => inconnue("adresse du client lue dans un en-tête"),
        "remote_addr" => if reg { source_regex(val) } else { source(&[val.into()]) },
        "server_name" if !reg => if ctx.nom.eq_ignore_ascii_case(val) { Cond::Vrai } else { Cond::Faux },
        x if x.starts_with("http_") && !val.is_empty() => sur(Critere::Entete(entete_de(x)), ci),
        _ => perdue(),
    };
    if neg { non(r) } else { r }
}
/// `http_x_forwarded_proto` vers `X-Forwarded-Proto`.
fn entete_de(v: &str) -> String {
    v["http_".len()..].split('_').map(|m| {
        let mut c = m.chars();
        c.next().map_or(String::new(), |x| x.to_uppercase().collect::<String>() + c.as_str())
    }).collect::<Vec<_>>().join("-")
}

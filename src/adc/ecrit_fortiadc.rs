//! Écriture vers FortiADC, en commandes CLI.
//!
//! La cible évalue à part les refus et redirections (content-rewriting) et le choix du pool
//! (content-routing) : chaque refus propre à un pool porte donc la condition qui mène à ce pool.

use super::modele::*;
use super::regles::{origine, plan, Acte, Capacites, Etape, Lit, Qui};
use super::{tls_strict, cite, est_ip, est_v6, nom_dns, ip_client_partielle, nom_entete, secondes, adresse_client, Adresse, Noms, XFF};
use std::collections::HashMap;
use std::fmt::Write;

/// Limite documentée d'en-têtes ajoutés par profil.
const MAX_ENTETES: usize = 4;

/// Bloc `config … / edit … / end`, indenté.
#[derive(Default)]
struct Bloc(String);
impl Bloc {
    fn set(&mut self, k: &str, v: impl std::fmt::Display) {
        let _ = writeln!(self.0, "    set {k} {v}");
    }
    fn table(&mut self, nom: &str, l: &[Bloc]) {
        if l.is_empty() {
            return;
        }
        let _ = writeln!(self.0, "    config {nom}");
        for (i, b) in l.iter().enumerate() {
            let _ = writeln!(self.0, "      edit {}", i + 1);
            b.0.lines().for_each(|x| {
                let _ = writeln!(self.0, "    {x}");
            });
            self.0.push_str("      next\n");
        }
        self.0.push_str("    end\n");
    }
}

struct Ecrit {
    t: String,
    noms: Noms,
    points: Vec<Point>,
    pools: HashMap<String, String>,
}
impl Ecrit {
    fn a_tester(&mut self, m: &str) {
        self.dire("verify", "Syntaxe non vérifiée sur un équipement", m);
    }
    fn dire(&mut self, sev: &'static str, lieu: &str, m: &str) {
        if !self.points.iter().any(|p| p.msg == m) {
            self.points.push(point(sev, lieu, m));
        }
    }
    fn ecrire(&mut self, genre: &str, nom: &str, b: &Bloc) {
        let _ = writeln!(self.t, "config {genre}\n  edit \"{nom}\"\n{}  next\nend", b.0);
    }
    fn objet(&mut self, genre: &str, prefixe: &str, nom: &str, b: &Bloc) -> String {
        let (n, neuf) = self.noms.objet(prefixe, nom, &b.0);
        if neuf {
            self.ecrire(genre, &n, b);
        }
        n
    }
    fn certificat(&mut self, n: &str) -> String {
        let n = self.noms.propre(n);
        self.dire("verify", "Certificats", &format!("Certificat « {n} » à importer avant la conf, avec sa clé : rien n'est recopié."));
        n
    }
    /// Objet de contrôle d'un certificat, à créer avec son autorité : sans lui l'import échoue.
    fn autorite(&mut self, ca: Option<&str>) -> String {
        let n = format!("verif_{}", self.noms.propre(ca.unwrap_or(PLACE_A).trim_start_matches('@')));
        self.dire("manual", "Certificats", &format!("Créer l'objet de contrôle « {n} » avec l'autorité (CA) voulue, avant d'importer : la conf y fait référence."));
        n
    }
}

fn oui(b: bool) -> &'static str {
    if b { "enable" } else { "disable" }
}
fn versions(v: Versions) -> String {
    ["tlsv1.0", "tlsv1.1", "tlsv1.2", "tlsv1.3"].iter().zip(v.0).filter(|x| x.1).map(|x| *x.0).collect::<Vec<_>>().join(" ")
}

fn refus(t: &Test, http: bool, tls: bool) -> Option<String> {
    let bon = match &t.critere {
        Critere::Hote | Critere::Nom | Critere::Chemin | Critere::CheminNormal | Critere::Url => http,
        Critere::Entete(n) => http && n.eq_ignore_ascii_case("referer"),
        Critere::Sni => http && tls,
        Critere::Source => true,
        _ => false,
    };
    if !bon {
        return Some("critère sans équivalent pour ce type de service".into());
    }
    (t.mode == Mode::Regex && !t.valeurs.iter().all(|v| regex_sure(v, &t.critere).is_some())).then(|| "expression régulière qui peut changer de sens sur la cible".into())
}
/// Expression au sens identique sur l'URL de la cible. `None` au moindre doute : `|` et ancres partielles
/// changent de portée, `?` ouvre l'aide de la ligne de commande.
fn regex_sure(v: &str, critere: &Critere) -> Option<String> {
    let chemin = matches!(critere, Critere::Chemin | Critere::CheminNormal);
    let nom = *critere == Critere::Nom;
    if v.contains(['|', '?']) {
        return None;
    }
    let corps = if chemin || nom { v.strip_prefix('^')?.strip_suffix('$')? } else { v };
    let (mut o, mut classe, mut avant) = (String::new(), false, None::<char>);
    let mut it = corps.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\\' => {
                let x = it.next().filter(|x| !x.is_ascii_alphanumeric())?;
                o.extend(['\\', x]);
            }
            '[' if classe => return None,
            '[' => {
                classe = true;
                o.push('[');
                if it.next_if_eq(&'^').is_some() {
                    // Sans cela, la chaîne de requête compterait comme une partie du chemin.
                    o.push_str(if chemin { "^\\x3f" } else { "^" });
                }
                if it.peek() == Some(&']') {
                    return None;
                }
            }
            ']' if classe => {
                classe = false;
                o.push(']');
            }
            '-' if classe => {
                let (a, b) = (avant?, *it.peek()?);
                let genre = |c: char| (c.is_ascii_digit(), c.is_ascii_lowercase(), c.is_ascii_uppercase());
                if b != ']' && (!a.is_ascii_alphanumeric() || genre(a) != genre(b)) {
                    return None;
                }
                o.push('-');
            }
            '.' if chemin && !classe => o.push_str("[^\\x3f]"),
            '^' | '$' if (chemin || nom) && !classe => return None,
            c => o.push(c),
        }
        avant = Some(c);
    }
    if classe {
        return None;
    }
    Some(if chemin { format!("^{o}{FIN}") } else if nom { format!("^{o}{FIN_NOM}") } else { o })
}
/// Fin d'un chemin : la chaîne de requête fait peut-être partie de l'URL comparée, un refus ne doit pas se contourner avec « ?x ».
const FIN: &str = "(\\x3f.*|)$";
/// Fin d'un nom d'hôte : ni un point final ni un port ne doivent contourner un refus.
const FIN_NOM: &str = "(\\.|)(:[0-9]*|)$";
/// `?` ouvre l'aide de la ligne de commande : il est écrit par son code.
fn litteral(s: &str) -> String {
    s.chars().map(|c| match c {
        '?' => "\\x3f".into(),
        '.' | '[' | ']' | '(' | ')' | '*' | '+' | '$' | '|' | '{' | '}' | '^' | '\\' => format!("\\{c}"),
        c => c.to_string(),
    }).collect()
}
/// Expression ancrée qui garde le sens exact de la comparaison d'origine.
fn motif(t: &Test) -> String {
    let chemin = matches!(t.critere, Critere::Chemin | Critere::CheminNormal);
    let (tout, fin) = if chemin { ("[^\\x3f]*", FIN) } else if t.critere == Critere::Nom { ("[^:]*", FIN_NOM) } else { (".*", "$") };
    let l: Vec<String> = t.valeurs.iter().map(|v| {
        let x = litteral(v);
        match t.mode {
            Mode::Egal => format!("^{x}{fin}"),
            Mode::Debut => format!("^{x}"),
            Mode::Fin => format!("^{tout}{x}{fin}"),
            Mode::Contient => format!("^{tout}{x}"),
            Mode::Dossier => format!("{}{}(/|\\x3f|$)", if chemin { "^([^\\x3f]*/|)" } else { "(^|/|\\x3f)" }, litteral(v.trim_matches(['/', '?']))),
            // Mêmes séparateurs que la source : une adresse complète contient aussi des « / ».
            Mode::Domaine => format!("{}{}([/.:\\x3f]|$)", if chemin { "^([^\\x3f]*[/.:]|)" } else { "(^|[/.:\\x3f])" }, litteral(v.trim_matches(['/', '?', '.', ':']))),
            Mode::Regex => regex_sure(v, &t.critere).unwrap_or_default(),
        }
    }).collect();
    if l.len() == 1 { l[0].clone() } else { format!("({})", l.join("|")) }
}
fn ligne(objet: &str, genre: &str, contenu: &str, sans_casse: bool, neg: bool) -> Bloc {
    let mut b = Bloc::default();
    b.set("object", objet);
    b.set("type", genre);
    b.set("content", cite(contenu));
    if genre != "string" {
        b.set("ignore-case", oui(sans_casse));
    }
    b.set("reverse", oui(neg));
    b
}
/// Une liste de conditions par règle à écrire : plusieurs réseaux admis donnent plusieurs règles.
fn conditions(e: &mut Ecrit, l: &[Lit]) -> Vec<Vec<Bloc>> {
    let mut o: Vec<Vec<Bloc>> = vec![vec![]];
    for (neg, t) in l {
        let objet = match &t.critere {
            Critere::Hote | Critere::Nom => "http-host-header",
            Critere::Entete(_) => "http-referer-header",
            Critere::Sni => "sni",
            Critere::Source => {
                e.a_tester("Conditions sur l'adresse du client (ip-source-address) : forme « réseau/préfixe » supposée.");
                let une = |v: &String| ligne("ip-source-address", "string", v, false, *neg);
                if *neg {
                    o.iter_mut().for_each(|x| x.extend(t.valeurs.iter().map(une)));
                } else {
                    o = o.iter().flat_map(|x| t.valeurs.iter().map(move |v| x.iter().map(|b| Bloc(b.0.clone())).chain([une(v)]).collect::<Vec<_>>()).collect::<Vec<_>>()).collect();
                }
                continue;
            }
            _ => "http-request-url",
        };
        e.a_tester("Expressions régulières : guillemets, parenthèses et barres obliques inverses dans la ligne de commande.");
        o.iter_mut().for_each(|x| x.push(ligne(objet, "regular-expression", &motif(t), t.sans_casse, *neg)));
    }
    o
}

/// Adresse de redirection et motif d'URL qui l'alimente ; `$0` est l'hôte, `$1` la suite du chemin.
fn redirection(r: &Redirection) -> Option<(String, String)> {
    const TOUT: &str = "^/(.*)$";
    const SANS: &str = "^/([^\\x3f]*)";
    let texte = |v: &Valeur| {
        let Valeur::Connue(l) = v else { return None };
        l.iter().map(|m| match m {
            Morceau::Texte(t) => (!t.contains(['$', '?'])).then_some(t.as_str()),
            Morceau::Hote => Some("$0"),
            Morceau::Url | Morceau::Chemin => Some("/$1"),
            Morceau::IpClient => None,
        }).collect::<Option<String>>()
    };
    let url = if r.sans_requete { SANS } else { TOUT };
    let (t, u) = match &r.but {
        But::Suite { de, vers: v } => {
            if matches!(v, Valeur::Connue(l) if l.iter().any(|m| matches!(m, Morceau::Url | Morceau::Chemin))) {
                return None;
            }
            let u = format!("^{}{}", litteral(de), if r.sans_requete { "([^\\x3f]*)" } else { "(.*)$" });
            let t = format!("{}$1", texte(v)?);
            return (t.starts_with("http://") || t.starts_with("https://")).then_some((t, u));
        }
        But::Schema(s) => (format!("{s}://$0/$1"), url),
        But::Prefixe(v) => (format!("{}/$1", texte(v)?.trim_end_matches('/')), url),
        But::Lieu(v) => (texte(v)?, if matches!(v, Valeur::Connue(l) if l.contains(&Morceau::Chemin)) { SANS } else { TOUT }),
    };
    (t.starts_with("http://") || t.starts_with("https://")).then_some((t, u.to_string()))
}

fn profil_serveur(e: &mut Ecrit, nom: &str, t: &TlsServeur, m: &mut Vec<Marque>) -> String {
    let mut b = Bloc::default();
    b.set("ssl", "enable");
    b.set("allow-ssl-versions", versions(t.versions));
    if t.verif {
        let v = e.autorite(t.ca.as_deref());
        b.set("server-cert-verify", v);
        if t.nom.is_some() || t.sni_variable {
            marque(m, "manual", "ACCÈS ÉLARGI : le nom inscrit dans le certificat du serveur n'est plus contrôlé (pas d'équivalent trouvé) : tout certificat de cette autorité est accepté.");
        } else {
            marque(m, "info", "Nom du certificat du serveur non contrôlé, comme dans la source.");
        }
    } else {
        marque(m, "verify", "Certificat du serveur non vérifié, comme dans la source.");
    }
    b.set("ssl-sni-forward", oui(t.sni_variable));
    if t.sni.is_some() {
        marque(m, "verify", "Nom fixe envoyé au serveur (SNI) non repris : le serveur peut présenter un autre certificat.");
    }
    if let Some(x) = &t.cert {
        let x = e.certificat(x);
        b.set("local-cert", x);
    }
    e.objet("load-balance real-server-ssl-profile", "rssl_", nom, &b)
}

fn sonde(e: &mut Ecrit, p: &Pool, o: &Sonde, m: &mut Vec<Marque>) -> String {
    let mut b = Bloc::default();
    b.set("type", match (&o.http, o.tls) { (Some(_), true) => "https", (Some(_), false) => "http", (None, true) => "tcpssl", _ => "tcp" });
    if let Some(x) = o.port {
        b.set("port", x);
    }
    let i = secondes(o.intervalle);
    if !o.intervalle.is_multiple_of(1000) {
        marque(m, "verify", format!("Intervalle de test arrondi à {i} s."));
    }
    b.set("interval", i);
    b.set("timeout", i);
    b.set("retry", o.echecs.max(1));
    b.set("up-retry", o.succes.max(1));
    if let Some(h) = &o.http {
        let tete = h.methode == "HEAD";
        if !matches!(h.methode.as_str(), "GET" | "HEAD") {
            marque(m, "verify", "Test de santé : méthode remplacée par GET, seule possible avec HEAD.");
        }
        b.set("method-type", if tete { "http_head" } else { "http_get" });
        if h.uri.contains('?') {
            marque(m, "manual", "Test de santé : la chaîne de requête (« ? ») ne peut pas être saisie en ligne de commande, elle est retirée. À remettre à la main.");
        }
        b.set("send-string", cite(h.uri.split('?').next().unwrap_or("/")));
        b.set("http-version", if h.http11 { "http_1.1" } else { "http_1.0" });
        if let Some(x) = &h.hote {
            b.set("hostname", cite(x));
        }
        let code = match &h.attendu {
            Attendu::Statuts(l) => match l[..] {
                [(a, z)] if a == z => Some(a),
                _ => None,
            },
            Attendu::Texte(t) if !t.contains('?') => {
                b.set("match-type", "match_string");
                b.set("receive-string", cite(t));
                return e.objet("system health-check", "hc_", &p.nom, &b);
            }
            _ => None,
        };
        b.set("match-type", "match_status");
        b.set("status-code", code.unwrap_or(200));
        if code.is_none() {
            marque(m, "verify", "Test de santé : la cible n'accepte qu'un seul statut, 200 ici. Un serveur qui répond autrement (redirection par exemple) serait mis hors service.");
        }
    }
    e.objet("system health-check", "hc_", &p.nom, &b)
}

fn pool(e: &mut Ecrit, p: &mut Pool) {
    let mut m = std::mem::take(&mut p.marques);
    let hc = p.sonde.clone().map(|o| sonde(e, p, &o, &mut m));
    let tls = tls_strict(&p.membres.iter().filter_map(|x| x.tls.as_ref()).collect::<Vec<_>>(), "pools", &mut m);
    let tls = tls.map(|t| profil_serveur(e, &p.nom, &t, &mut m));
    let mut l = vec![];
    for x in &p.membres {
        let ip = est_ip(&x.adresse);
        if !ip && !nom_dns(&x.adresse) || x.adresse == PLACE_A {
            marque(&mut m, "manual", format!("Serveur {} : adresse à saisir, il n'est pas créé.", x.nom));
            continue;
        }
        let mut b = Bloc::default();
        b.set("status", "enable");
        if ip {
            b.set("type", "ip");
            b.set(if est_v6(&x.adresse) { "ip6" } else { "ip" }, &x.adresse);
        } else {
            b.set("type", "fqdn");
            b.set("fqdn", cite(&x.adresse));
        }
        // Un même serveur sert souvent plusieurs pools : il n'est créé qu'une fois.
        let rs = e.objet("load-balance real-server", "rs_", &x.adresse, &b);
        let mut b = Bloc::default();
        b.set("real-server", format!("\"{rs}\""));
        b.set("pool_member_server_name", format!("\"{}\"", e.noms.propre(&x.nom)));
        b.set("pool_member_service_port", x.port.unwrap_or(0));
        if x.poids > 0 {
            b.set("pool_member_weight", x.poids.min(256));
        }
        if let Some(c) = &x.cookie {
            b.set("pool_member_cookie", cite(c));
        }
        if x.secours {
            b.set("backup", "enable");
        }
        if let Some(n) = x.max_conn {
            b.set("connection-limit", n);
            marque(&mut m, "verify", "Limite de connexions par serveur : au-delà, la source fait attendre, la cible peut refuser.");
        }
        if hc.is_some() && !x.teste {
            b.set("health-check-inherit", "disable");
            b.set("health-check-ctrl", "disable");
        }
        b.set("ssl", oui(x.tls.is_some()));
        b.set("status", match x.etat { Etat::Actif => "enable", Etat::Vidage => "maintain", Etat::Coupe => "disable" });
        l.push(b);
    }
    if p.membres.iter().filter(|x| x.secours).count() > 1 && !p.secours_ensemble {
        marque(&mut m, "verify", "Plusieurs serveurs de secours : la source n'en utilise qu'un à la fois, la cible les utilise peut-être ensemble.");
    }
    let mut b = Bloc::default();
    b.set("addr-type", if p.membres.iter().any(|x| est_v6(&x.adresse)) { "ipv6" } else { "ipv4" });
    b.set("health-check-ctrl", oui(hc.is_some()));
    if let Some(x) = hc {
        b.set("health-check-list", x);
    }
    if let Some(x) = tls {
        b.set("real-server-ssl-profile", x);
    }
    b.table("pool_member", &l);
    let nom = e.noms.donner("pool_", &p.nom);
    e.ecrire("load-balance pool", &nom, &b);
    e.pools.insert(p.nom.clone(), nom.clone());
    p.vers.push(nom);
    p.marques = m;
}

fn methode(p: &Pool, m: &mut Vec<Marque>) -> &'static str {
    match &p.methode {
        Methode::Tour | Methode::Source => "LB_METHOD_ROUND_ROBIN",
        Methode::MoinsDeConnexions => "LB_METHOD_LEAST_CONNECTION",
        Methode::Url => "LB_METHOD_URI",
        Methode::Hote => "LB_METHOD_HOST",
        Methode::Autre(x) => {
            marque(m, "verify", format!("Répartition « {x} » du pool {} sans équivalent : remplacée par un tour de rôle.", p.nom));
            "LB_METHOD_ROUND_ROBIN"
        }
    }
}
fn persistance(e: &mut Ecrit, p: &Pool, m: &mut Vec<Marque>) -> Option<String> {
    let mut b = Bloc::default();
    match &p.persistance {
        Some(Persistance::Cookie { nom, httponly, secure, reecrit }) => {
            b.set("type", if *reecrit { "rewrite-cookie" } else { "insert-cookie" });
            b.set("keyword", cite(nom));
            if !reecrit {
                b.set("cookie-httponly", oui(*httponly));
                b.set("cookie-secure", oui(*secure));
            }
            marque(m, "verify", "Persistance par cookie : la durée par défaut de la cible (300 s) s'applique, la source gardait le client jusqu'à la fermeture du navigateur.");
        }
        Some(Persistance::Source(t)) => {
            b.set("type", "source-address");
            if let Some(t) = t {
                b.set("timeout", secondes(*t).min(86_400));
                if secondes(*t) > 86_400 {
                    marque(m, "verify", "Durée de persistance ramenée à un jour, maximum de la cible.");
                }
            }
            b.set("ipv4-maskbits", 32);
            b.set("ipv6-maskbits", 128);
        }
        None if p.methode == Methode::Source => {
            b.set("type", "consistent-hash-ip");
            marque(m, "verify", "Répartition par adresse du client : le calcul diffère, les clients changeront de serveur une fois.");
        }
        None => return None,
    }
    Some(e.objet("load-balance persistence", "persist_", &p.nom, &b))
}

/// En-têtes communs à toutes les routes, seuls possibles dans un profil.
fn entetes(e: &mut Ecrit, etapes: &[Etape], sources: &[(Qui, Entete)], notes: &mut Vec<(Qui, &'static str, String)>) -> Bloc {
    let routes: Vec<&Etape> = etapes.iter().filter(|x| matches!(x.acte, Acte::Pool(_))).collect();
    let mut b = Bloc::default();
    let (mut ajouts, mut retraits): ([Vec<Bloc>; 2], [Vec<Bloc>; 2]) = Default::default();
    let mut vus: Vec<&Entete> = vec![];
    for x in &routes {
        for h in &x.entetes {
            let i = usize::from(h.reponse);
            let qui = origine(sources, h, &x.qui);
            let sev = if h.reponse { "verify" } else { "manual" };
            if !routes.iter().all(|y| y.entetes.contains(h)) {
                notes.push((qui.clone(), sev, format!("En-tête {} modifié pour certains pools seulement : non repris, un profil vaut pour tout le service.", h.nom)));
                continue;
            }
            if vus.contains(&h) {
                continue;
            }
            vus.push(h);
            if !nom_entete(&h.nom) {
                notes.push((qui.clone(), "manual", "En-tête au nom illisible : à refaire à la main.".into()));
                continue;
            }
            // Retirer d'abord : le client ne doit pas pouvoir imposer la valeur.
            if h.op != Op::Ajouter {
                let mut r = Bloc::default();
                r.set("string", cite(&h.nom));
                retraits[i].push(r);
            }
            if h.op == Op::Supprimer {
                continue;
            }
            let v = match &h.valeur {
                Valeur::Connue(l) => l.iter().map(|m| if let Morceau::Texte(t) = m { Some(t.as_str()) } else { None }).collect::<Option<String>>().ok_or("valeur variable".to_string()),
                Valeur::Perdue(r) => Err(r.clone()),
            };
            let v = v.and_then(|v| if v.contains('?') { Err("« ? » impossible à saisir en ligne de commande".into()) } else { Ok(v) });
            match v {
                Ok(v) if ajouts[i].len() < MAX_ENTETES => {
                    let mut r = Bloc::default();
                    r.set("type", "insert-always");
                    r.set("string", cite(&format!("{}:{v}", h.nom)));
                    ajouts[i].push(r);
                }
                Ok(_) => notes.push((qui.clone(), "manual", format!("En-tête {} non ajouté : la cible en accepte {MAX_ENTETES} par profil.", h.nom))),
                Err(r) => notes.push((qui.clone(), "manual", format!("En-tête {} : valeur non reprise ({r}), à remettre à la main.{}", h.nom, if h.op == Op::Remplacer { " Celle du client est retirée." } else { "" }))),
            }
        }
    }
    for (i, sens) in ["request", "response"].iter().enumerate() {
        if !ajouts[i].is_empty() || !retraits[i].is_empty() {
            e.a_tester("En-têtes ajoutés ou retirés par un profil : forme des tables « erase » et ordre entre retrait et ajout.");
        }
        b.table(&format!("client-{sens}-header-erase"), &retraits[i]);
        b.table(&format!("client-{sens}-header-insert"), &ajouts[i]);
    }
    b
}

fn reecriture(e: &mut Ecrit, nom: &str, x: &Etape, notes: &mut Vec<(Qui, &'static str, String)>) -> Vec<String> {
    let mut b = Bloc::default();
    b.set("action-type", "request");
    let mut debut = vec![];
    let but = if let Acte::Rediriger(r) = &x.acte { Some((r.code, redirection(r))) } else { None };
    match but {
        Some((code, Some((t, url)))) => {
            b.set("action", "redirect");
            b.set("redirect", cite(&t));
            debut.push(ligne("http-host-header", "regular-expression", "(.*)", true, false));
            debut.push(ligne("http-request-url", "regular-expression", &url, true, false));
            notes.push((x.qui.clone(), "verify", format!("Redirection : le code {code} de la source ne peut pas être choisi, vérifier celui de la cible.")));
            e.a_tester("Redirections : numérotation des morceaux repris ($0 pour l'hôte, $1 pour le chemin).");
        }
        Some((_, None)) => {
            b.set("action", "send-403-forbidden");
            notes.push((x.qui.clone(), "manual", "Redirection vers une adresse non reprise (relative, calculée ou avec identifiant) : ces demandes sont refusées (403) en attendant.".into()));
        }
        None => {
            b.set("action", "send-403-forbidden");
            match x.acte {
                _ if x.auth => {}
                Acte::Refus(Some(403)) => {}
                Acte::Refus(Some(c)) => notes.push((x.qui.clone(), "verify", format!("Refus répondu par un code 403 au lieu de {c}."))),
                _ => notes.push((x.qui.clone(), "verify", "Refus répondu par un code 403 au lieu d'une coupure.".into())),
            }
        }
    }
    conditions(e, &x.cond).into_iter().map(|c| {
        let mut b = Bloc(b.0.clone());
        b.table("match-condition", &debut.iter().map(|b| Bloc(b.0.clone())).chain(c).collect::<Vec<_>>());
        let n = e.noms.donner("cw_", nom);
        e.ecrire("load-balance content-rewriting", &n, &b);
        n
    }).collect()
}

fn service(e: &mut Ecrit, adc: &mut Adc, si: usize) {
    let s = adc.services[si].clone();
    let mut m = vec![];
    for x in &s.ecoutes {
        let mut plan = plan(adc, &s, x, &Capacites { refuse: &|t| refus(t, s.http, x.tls.is_some()), explicite: true, refus_partiel: s.http });
        let nom = if s.ecoutes.len() > 1 { format!("{}_{}", s.nom, x.port) } else { s.nom.clone() };
        let mut notes = vec![];
        let noms_pools = plan.pools();
        let pools: Vec<&Pool> = noms_pools.iter().filter_map(|p| adc.pool(p)).collect();
        let membres: Vec<&Membre> = pools.iter().flat_map(|p| &p.membres).collect();
        let l7 = s.http || x.tls.is_some() || membres.iter().any(|x| x.tls.is_some());
        ip_client_partielle(&pools, &mut m);
        let ip_client = !pools.is_empty() && pools.iter().all(|p| p.ip_client);

        // Refus et redirections.
        let mut cw = vec![];
        for y in plan.etapes.iter().filter(|y| !matches!(y.acte, Acte::Pool(_))) {
            if y.auth && noms_pools.is_empty() {
                e.a_tester("Service entièrement bloqué : serveur virtuel actif mais sans pool. Vérifier qu'aucune connexion n'aboutit.");
            }
            if s.http {
                cw.extend(reecriture(e, &nom, y, &mut notes));
            } else if y.auth {
                // Rien à écrire : le service n'a plus de pool.
            } else if y.qui == Qui::Defaut {
                let (sev, t) = if noms_pools.is_empty() { ("info", "Service sans pool : aucune connexion n'aboutit, comme dans la source.") } else { ("verify", "Aucun pool par défaut : le comportement de la cible pour une connexion sans route n'est pas documenté. Vérifier qu'elle est bien refusée.") };
                marque(&mut m, sev, t);
            } else {
                notes.push((y.qui.clone(), "manual", "ACCÈS ÉLARGI : refus de connexions TCP sans équivalent sur ce type de service. À refaire avec le pare-feu de la cible.".into()));
            }
        }
        if plan.etapes.iter().any(|y| matches!(y.acte, Acte::Refus(_)) && y.cond.iter().any(|l| l.1.critere == Critere::CheminNormal)) {
            marque(&mut m, "manual", "ACCÈS ÉLARGI possible : la source décode et réduit le chemin (« %xx », « // », « .. ») avant de le comparer. La cible compare peut-être le chemin reçu tel quel, et un détour échapperait alors aux refus. À essayer avant la mise en production.");
        }
        // Choix du pool.
        let routes: Vec<&Etape> = plan.etapes.iter().filter(|y| matches!(y.acte, Acte::Pool(_))).collect();
        let mut cr = vec![];
        let simple = matches!(routes[..], [y] if y.cond.is_empty());
        if !simple {
            for y in &routes {
                let Acte::Pool(p) = &y.acte else { continue };
                let k = pools.iter().find(|k| k.nom == *p).copied();
                let mut b = Bloc::default();
                b.set("type", if l7 { "l7-content-routing" } else { "l4-content-routing" });
                b.set("load-balance-pool", format!("\"{}\"", e.pools.get(p).cloned().unwrap_or_default()));
                if let Some(k) = k {
                    b.set("method-inherit", "disable");
                    b.set("load-balance-method", methode(k, &mut m));
                    b.set("persistence-inherit", "disable");
                    if let Some(x) = persistance(e, k, &mut m) {
                        b.set("load-balance-persistence", x);
                    }
                }
                for c in conditions(e, &y.cond) {
                    let mut b = Bloc(b.0.clone());
                    b.table("match-condition", &c);
                    let n = e.noms.donner("cr_", &format!("{nom}_{p}"));
                    e.ecrire("load-balance content-routing", &n, &b);
                    cr.push(n);
                }
            }
        }
        for y in &plan.etapes {
            for (_, t) in &y.cond {
                if t.mode == Mode::Regex {
                    notes.push((y.qui.clone(), "verify", "Expression régulière reprise telle quelle : à essayer.".into()));
                }
            }
        }

        // Profil d'application.
        let xff = match adresse_client(&s, &pools, &mut m) {
            Adresse::Commune(x) => x,
            Adresse::ParPool(l) => {
                // Un seul nom par profil : celui du pool par défaut, sinon le premier.
                let x = l.iter().find(|x| Some(&x.0) == s.defaut.as_ref()).and_then(|x| x.1.clone()).or(l.iter().find_map(|x| x.1.clone()));
                let nom = x.as_ref().and_then(|x| x.entete.as_deref()).filter(|n| nom_entete(n)).unwrap_or(XFF);
                marque(&mut m, "manual", format!("En-tête d'adresse du client différent selon le pool : la cible n'en accepte qu'un par service, « {nom} » est écrit partout. Les serveurs qui en lisent un autre ne l'auront plus, ou recevront celui que le client aura lui-même envoyé."));
                x
            }
        };
        let profil = if l7 {
            let mut b = Bloc::default();
            b.set("type", match (s.http, x.tls.is_some()) { (true, true) => "https", (true, false) => "http", _ => "tcps" });
            b.set("client-address", oui(ip_client));
            let max = |f: fn(&Delais) -> Option<u64>| pools.iter().filter_map(|p| f(&p.delais)).max();
            let mut d = vec![("client-timeout", s.delais.client), ("server-timeout", max(|d| d.serveur)), ("connect-timeout", max(|d| d.connexion))];
            if s.http {
                b.set("http-x-forwarded-for", oui(xff.is_some()));
                if let Some(n) = xff.as_ref().and_then(|x| x.entete.as_ref()).filter(|n| nom_entete(n)) {
                    b.set("http-x-forwarded-for-header", cite(n));
                    marque(&mut m, "verify", "Nom de l'en-tête d'adresse du client personnalisé : la documentation de la cible se contredit sur sa forme, à vérifier.");
                }
                d.extend([("queue-timeout", max(|d| d.file)), ("http-request-timeout", s.delais.demande), ("http-keepalive-timeout", s.delais.inactif)]);
            }
            if pools.iter().any(|p| p.delais.serveur != max(|d| d.serveur)) {
                marque(&mut m, "verify", "Délais serveur différents selon le pool : le plus long s'applique à tous.");
            }
            for (k, v) in d {
                match v {
                    Some(SANS_LIMITE) => marque(&mut m, "verify", "Délai sans limite dans la source, non repris : celui de la cible s'applique. L'allonger à la main si le service en dépend."),
                    Some(v) => b.set(k, secondes(v)),
                    None => {}
                }
            }
            if s.http {
                b.0 += &entetes(e, &plan.etapes, &plan.entetes, &mut notes).0;
            } else {
                e.a_tester("Profil TCPS : réglages de délais.");
            }
            e.objet("load-balance profile", "prof_", &nom, &b)
        } else {
            marque(&mut m, "verify", "Délais d'inactivité non repris pour un service TCP : ceux de la cible (100 s) s'appliquent. À allonger si la source en demande plus.");
            "LB_PROF_TCP".into()
        };

        let mut b = Bloc::default();
        b.set("type", if l7 { "l7-load-balance" } else { "l4-load-balance" });
        let vip = x.adresse.as_deref().unwrap_or(PLACE_A);
        b.set("addr-type", if est_v6(vip) { "ipv6" } else { "ipv4" });
        b.set("interface", PLACE_A);
        b.set("ip", vip);
        b.set("port", x.port);
        b.set("load-balance-profile", format!("\"{profil}\""));
        if let Some(t) = &x.tls {
            let mut l = vec![];
            for (i, c) in t.certs.iter().enumerate() {
                let mut b = Bloc::default();
                b.set("default", oui(i == 0));
                if c == PLACE_A {
                    marque(&mut m, "manual", format!("Certificat du service inconnu : le saisir à la place de {PLACE_A}."));
                    b.set("local-cert", PLACE_A);
                } else {
                    let c = e.certificat(c);
                    b.set("local-cert", format!("\"{c}\""));
                }
                l.push(b);
            }
            let mut g = Bloc::default();
            g.table("group_member", &l);
            let g = e.objet("system certificate local_cert_group", "certs_", &nom, &g);
            let mut p = Bloc::default();
            p.set("local-certificate-group", format!("\"{g}\""));
            p.set("ssl-allowed-versions", versions(t.versions));
            p.set("client-sni-required", oui(t.sni_strict));
            if t.verif != VerifClient::Aucune {
                let v = e.autorite(t.ca.as_deref());
                p.set("client-certificate-verify", v);
                p.set("client-certificate-verify-option", if t.verif == VerifClient::Exigee { "required" } else { "optional" });
            }
            let p = e.objet("load-balance client-ssl-profile", "cssl_", &nom, &p);
            b.set("client-ssl-profile", format!("\"{p}\""));
        }
        if !l7 {
            // Les serveurs voyaient l'adresse du répartiteur : sans cela, leurs réponses partiraient ailleurs.
            if ip_client {
                b.set("packet-forwarding-method", "NAT");
            } else {
                b.set("packet-forwarding-method", "FullNAT");
                b.set("ippool-list", PLACE_A);
                marque(&mut m, "manual", format!("Service TCP : saisir les adresses de sortie vers les serveurs (ippool) à la place de {PLACE_A}."));
            }
        }
        if simple {
            let Acte::Pool(p) = &routes[0].acte else { continue };
            b.set("load-balance-pool", format!("\"{}\"", e.pools.get(p).cloned().unwrap_or_default()));
            if let Some(k) = pools.first() {
                b.set("load-balance-method", methode(k, &mut m));
                if let Some(x) = persistance(e, k, &mut m) {
                    b.set("load-balance-persistence", x);
                }
            }
        } else if routes.is_empty() {
            marque(&mut m, "verify", "Service sans pool (redirection ou refus seulement) : vérifier que la cible l'accepte.");
        } else {
            b.set("content-routing", "enable");
            b.set("content-routing-list", cr.join(" "));
        }
        if !cw.is_empty() {
            b.set("content-rewriting", "enable");
            b.set("content-rewriting-list", cw.join(" "));
            if !routes.is_empty() {
                e.a_tester("Refus et redirections (content-rewriting) supposés évalués avant le choix du pool.");
            }
        }
        if let Some(n) = s.max_conn {
            b.set("connection-limit", n);
            marque(&mut m, "verify", "Limite de connexions : au-delà, la source fait attendre, la cible peut refuser.");
        }
        if let Some(n) = s.debit {
            b.set("trans-rate-limit", n);
            marque(&mut m, "verify", "Limite de nouvelles connexions par seconde : la cible compte peut-être des demandes, à vérifier.");
        }
        if membres.iter().any(|x| x.proxy.is_some()) {
            marque(&mut m, "manual", "En-tête PROXY attendu par des serveurs : aucun équivalent trouvé, il n'est pas envoyé. Ces serveurs risquent de ne pas répondre.");
        }
        b.set("status", oui(s.actif));
        let n = e.noms.donner("vs_", &nom);
        e.ecrire("load-balance virtual-server", &n, &b);
        plan.marques.extend(notes);
        plan.poser(adc, si);
        adc.services[si].vers.push(n);
    }
    m.into_iter().for_each(|x| marque(&mut adc.services[si].marques, x.sev, x.msg));
}

pub fn ecrire(adc: &mut Adc) -> Fichier {
    let mut e = Ecrit { t: String::new(), noms: Noms::new(false), points: vec![], pools: HashMap::new() };
    let mut pools = std::mem::take(&mut adc.pools);
    pools.iter_mut().for_each(|p| pool(&mut e, p));
    adc.pools = pools;
    // Changer le chemin sans perdre la suite n'est pas documenté : plutôt couper que d'ouvrir un autre chemin.
    let reecrits: Vec<String> = adc.pools.iter().filter(|p| p.chemin.is_some()).map(|p| p.nom.clone()).collect();
    for s in &mut adc.services {
        for r in &mut s.regles {
            if matches!(&r.action, Action::Pool(p) if reecrits.contains(p)) {
                r.action = Action::Refus(Some(503));
                marque(&mut r.marques, "manual", "Chemin remplacé avant l'envoi aux serveurs : aucun équivalent trouvé sur la cible. Ces demandes sont refusées. À refaire à la main, ou faire accepter le chemin d'origine par les serveurs.");
            }
        }
        s.defaut = s.defaut.take().filter(|p| !reecrits.contains(p));
    }
    for i in 0..adc.services.len() {
        service(&mut e, adc, i);
    }
    if !adc.services.is_empty() {
        e.dire("manual", "Interfaces", &format!("Saisir l'interface de chaque serveur virtuel à la place de {PLACE_A} : la source ne la donne pas."));
    }
    if e.t.contains('?') {
        e.dire("manual", "Conf cible", "Un « ? » reste dans la conf : collé en ligne de commande, il ouvre l'aide au lieu d'être saisi. À corriger à la main.");
    }
    e.a_tester("Conf écrite d'après la documentation (7.6), jamais chargée sur un FortiADC : essayer d'abord sur un équipement de test.");
    adc.points.extend(e.points);
    let tete = "# À relire avec rapport-migration.csv avant tout import.\n# Un serveur virtuel est actif dès sa création : compléter d'abord les valeurs A_COMPLETER.\n";
    Fichier { id: "fortiadc", nom: "fortiadc.conf", label: "Commandes CLI", texte: format!("{tete}{}", e.t) }
}

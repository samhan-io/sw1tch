//! Écriture vers F5 BIG-IP LTM, au format de `bigip.conf` (`load sys config merge`).
//!
//! Les défauts de la cible sont plus permissifs que ceux de la source (certificat du serveur non
//! vérifié, comparaison sans casse, TLS 1.3 coupé) : chaque valeur est donc écrite.

use super::modele::*;
use super::regles::{origine, plan, Acte, Capacites, Etape, Qui};
use super::{tls_strict, cite, est_ip, est_v6, nom_dns, ip_client_partielle, nom_entete, secondes, adresse_client, Adresse, Noms, XFF};
use std::collections::HashMap;
use std::fmt::Write;

const C: &str = "/Common/";

struct Ecrit {
    t: String,
    noms: Noms,
    points: Vec<Point>,
    pools: HashMap<String, String>,
    chemins: HashMap<String, Reecriture>,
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
    /// Écrit un objet une seule fois, même si plusieurs services en ont besoin.
    fn objet(&mut self, genre: &str, prefixe: &str, nom: &str, corps: &str) -> String {
        let (n, neuf) = self.noms.objet(prefixe, nom, corps);
        if neuf {
            let _ = writeln!(self.t, "ltm {genre} {C}{n} {{\n{corps}}}");
        }
        format!("{C}{n}")
    }
    fn certificat(&mut self, n: &str) -> String {
        let n = self.noms.propre(n);
        self.dire("verify", "Certificats", &format!("Certificat « {n} » à importer avant la conf, avec sa clé s'il sert à s'identifier : rien n'est recopié."));
        format!("{C}{n}")
    }
}

pub(crate) fn versions(v: Versions) -> String {
    let hors: Vec<&str> = ["no-tlsv1", "no-tlsv1.1", "no-tlsv1.2", "no-tlsv1.3"].into_iter().zip(v.0).filter(|x| !x.1).map(|x| x.0).collect();
    format!("    options {{ dont-insert-empty-fragments no-sslv3 {} }}\n", hors.join(" ")).replace("  }", " }")
}

/// Pourquoi une condition ne peut pas être écrite dans une policy.
fn refus(t: &Test, http: bool, tls: bool) -> Option<String> {
    let bon = match &t.critere {
        Critere::Hote | Critere::Nom | Critere::Chemin | Critere::CheminNormal | Critere::Url => http,
        Critere::Entete(n) => http && nom_entete(n),
        Critere::Methode => http && t.mode == Mode::Egal,
        Critere::Sni => !http && !tls,
        Critere::Source => true,
        Critere::Tls | Critere::Port | Critere::Auth | Critere::AuthVariable => false,
    };
    if !bon {
        return Some("critère sans équivalent pour ce type de service".into());
    }
    // La policy compare le nom sans le port : une valeur qui en porte un ne correspondrait jamais.
    if matches!(t.critere, Critere::Hote | Critere::Nom) && t.valeurs.iter().any(|v| v.contains(':')) {
        return Some("nom d'hôte donné avec son port".into());
    }
    matches!(t.mode, Mode::Regex | Mode::Dossier | Mode::Domaine).then(|| "expression régulière ou découpage sans équivalent dans une policy".into())
}
fn condition(neg: bool, t: &Test) -> String {
    let non = if neg { "not " } else { "" };
    // « nom. » désigne le même hôte que « nom » : sans lui, un point final contournerait un refus.
    let point = t.critere == Critere::Nom && matches!(t.mode, Mode::Egal | Mode::Fin);
    let v = t.valeurs.iter().flat_map(|v| if point { vec![cite(v), cite(&format!("{v}."))] } else if t.critere == Critere::Source { vec![v.clone()] } else { vec![cite(v)] }).collect::<Vec<_>>().join(" ");
    if t.critere == Critere::Source {
        return format!("tcp address {non}matches values {{ {v} }}");
    }
    let objet = match &t.critere {
        Critere::Hote | Critere::Nom => "http-host host".to_string(),
        Critere::Chemin | Critere::CheminNormal => "http-uri path".into(),
        Critere::Url => "http-uri all".into(),
        Critere::Entete(n) => format!("http-header name {n}"),
        Critere::Methode => "http-method".into(),
        _ => "ssl-extension ssl-client-hello server-name".into(),
    };
    let mode = match t.mode {
        Mode::Debut => "starts-with",
        Mode::Fin => "ends-with",
        Mode::Contient => "contains",
        _ => "equals",
    };
    // La cible ignore la casse par défaut : un refus ou une route changerait de sens.
    format!("{objet} {non}{mode} values {{ {v} }} {}{}", if t.sans_casse { "case-insensitive" } else { "case-sensitive" }, if t.critere == Critere::CheminNormal { " normalized true" } else { "" })
}

/// Texte pour la cible ; `None` si un caractère serait interprété.
fn tcl(l: &[Morceau]) -> Option<String> {
    let calcule = l.iter().any(|m| !matches!(m, Morceau::Texte(_)));
    let mut o = String::from(if calcule { "tcl:" } else { "" });
    for m in l {
        match m {
            Morceau::Texte(t) if calcule && t.contains(['[', ']', '$', '\\', '"', '{', '}', ';']) => return None,
            Morceau::Texte(t) => o.push_str(t),
            Morceau::IpClient => o.push_str("[IP::client_addr]"),
            Morceau::Hote => o.push_str("[HTTP::host]"),
            Morceau::Url => o.push_str("[HTTP::uri]"),
            Morceau::Chemin => o.push_str("[HTTP::path]"),
        }
    }
    (calcule || !o.starts_with("tcl:")).then_some(o)
}
/// Texte suivi de ce qui reste du chemin, ou de l'URL, après le début `de`.
fn tcl_suite(l: &[Morceau], quoi: &str, de: &str) -> Option<String> {
    // Un morceau calculé vide force la vérification des caractères interprétés.
    let l: Vec<Morceau> = l.iter().cloned().chain([Morceau::Chemin]).collect();
    let t = tcl(&l)?;
    Some(format!("{}[string range [HTTP::{quoi}] {} end]", t.strip_suffix("[HTTP::path]")?, de.len()))
}
fn redirection(r: &Redirection) -> Option<String> {
    if let But::Suite { de, vers: Valeur::Connue(v) } = &r.but {
        return tcl_suite(v, if r.sans_requete { "path" } else { "uri" }, de);
    }
    let suite = if r.sans_requete { Morceau::Chemin } else { Morceau::Url };
    let l = match &r.but {
        But::Schema(s) => vec![Morceau::Texte(format!("{s}://")), Morceau::Hote, suite],
        // « / » seul veut dire : garder le chemin tel quel.
        But::Prefixe(Valeur::Connue(v)) if v[..] == [Morceau::Texte("/".into())] => vec![suite],
        But::Prefixe(Valeur::Connue(v)) => v.iter().cloned().chain([suite]).collect(),
        But::Lieu(Valeur::Connue(v)) => v.clone(),
        _ => return None,
    };
    tcl(&l)
}
/// Actions d'en-tête, et marque quand la valeur est perdue.
fn entete(h: &Entete) -> (Option<String>, Option<(&'static str, String)>) {
    if !nom_entete(&h.nom) {
        return (None, Some(("manual", "En-tête au nom illisible : à refaire à la main.".into())));
    }
    let sens = if h.reponse { "response " } else { "" };
    let ote = format!("http-header {sens}remove name {}", h.nom);
    let v = match &h.valeur {
        Valeur::Connue(v) => tcl(v).ok_or("caractères interprétés par la cible".to_string()),
        Valeur::Perdue(r) => Err(r.clone()),
    };
    match (h.op, v) {
        (Op::Supprimer, _) => (Some(ote), None),
        (op, Ok(v)) => (Some(format!("http-header {sens}{} name {} value {}", if op == Op::Ajouter { "insert" } else { "replace" }, h.nom, cite(&v))), None),
        // Sans cette suppression, le client pourrait imposer lui-même la valeur au serveur.
        (Op::Remplacer, Err(r)) if !h.reponse => (Some(ote), Some(("manual", format!("En-tête {} : valeur non reprise ({r}). Il est retiré de la demande, valeur à remettre à la main.", h.nom)))),
        (_, Err(r)) => (None, Some(("manual", format!("En-tête {} non repris ({r}).", h.nom)))),
    }
}

/// Texte littéral dans une expression régulière.
fn litteral(s: &str) -> String {
    s.chars().map(|c| match c {
        '.' | '[' | '(' | ')' | '*' | '+' | '?' | '$' | '|' | '{' | '}' => format!("[{c}]"),
        '^' | '\\' | '"' => ".".into(),
        c => c.to_string(),
    }).collect()
}
fn statuts(l: &[(u16, u16)]) -> Option<String> {
    let mut o = vec![];
    for &(a, b) in l {
        if a % 100 == 0 && b % 100 == 99 && a < b {
            o.push(if a / 100 == b / 100 { format!("{}[0-9][0-9]", a / 100) } else { format!("[{}-{}][0-9][0-9]", a / 100, b / 100) });
        } else if a <= b && b - a < 20 {
            o.extend((a..=b).map(|x| x.to_string()));
        } else {
            return None;
        }
    }
    match o.len() {
        0 => None,
        1 => Some(format!("HTTP/1.[01] {}", o[0])),
        _ => Some(format!("HTTP/1.[01] ({})", o.join("|"))),
    }
}

fn profil_serveur(e: &mut Ecrit, nom: &str, t: &TlsServeur, marques: &mut Vec<Marque>) -> String {
    let mut c = format!("    defaults-from {C}serverssl\n");
    if t.verif {
        let ca = match t.ca.as_deref() {
            Some("@system-ca") => {
                marque(marques, "verify", "Autorités du système d'origine remplacées par celles de la cible (ca-bundle.crt) : vérifier que l'autorité des serveurs y est.");
                format!("{C}ca-bundle.crt")
            }
            Some(x) => e.certificat(x) + ".crt",
            None => {
                marque(marques, "manual", format!("Certificat du serveur vérifié, mais autorité absente de la source : la saisir à la place de {PLACE_A}."));
                format!("{C}{PLACE_A}.crt")
            }
        };
        let _ = write!(c, "    peer-cert-mode require\n    ca-file {ca}\n    expire-cert-response-control drop\n    untrusted-cert-response-control drop\n");
        match &t.nom {
            Some(n) if nom_dns(n) => {
                let _ = writeln!(c, "    authenticate-name {n}");
            }
            Some(_) => marque(marques, "manual", "ACCÈS ÉLARGI : nom attendu dans le certificat du serveur illisible, il n'est plus contrôlé."),
            None if t.sni_variable => marque(marques, "manual", "ACCÈS ÉLARGI : le nom du certificat du serveur suivait celui de la demande. Il n'est plus contrôlé : tout certificat de cette autorité est accepté."),
            None => marque(marques, "info", "Nom du certificat du serveur non contrôlé, comme dans la source."),
        }
    } else {
        c.push_str("    peer-cert-mode ignore\n");
        marque(marques, "verify", "Certificat du serveur non vérifié, comme dans la source.");
    }
    if let Some(n) = t.sni.as_ref().filter(|n| nom_dns(n)) {
        let _ = writeln!(c, "    server-name {n}");
    } else if t.sni_variable {
        marque(marques, "verify", "Nom envoyé au serveur (SNI) calculé par la source : non repris, le serveur peut présenter un autre certificat.");
    }
    if let Some(x) = &t.cert {
        let x = e.certificat(x);
        let _ = write!(c, "    cert {x}.crt\n    key {x}.key\n");
    }
    c += &versions(t.versions);
    e.objet("profile server-ssl", "sssl_", nom, &c)
}

fn moniteur(e: &mut Ecrit, p: &Pool, o: &Sonde, marques: &mut Vec<Marque>) -> String {
    let i = secondes(o.intervalle);
    if !o.intervalle.is_multiple_of(1000) {
        marque(marques, "verify", format!("Intervalle de test arrondi à {i} s."));
    }
    let genre = match (&o.http, o.tls) {
        (Some(_), true) => "https",
        (Some(_), false) => "http",
        _ => "tcp",
    };
    let mut c = format!("    defaults-from {C}{genre}\n    interval {i}\n    timeout {}\n    time-until-up {}\n", i.saturating_mul(o.echecs.max(1)).saturating_add(1), i.saturating_mul(o.succes.saturating_sub(1)));
    if let Some(x) = o.port {
        let _ = writeln!(c, "    destination *:{x}");
    }
    if let Some(h) = &o.http {
        let hote = h.hote.as_ref().filter(|x| !x.contains(char::is_whitespace));
        let suite = hote.map_or(String::new(), |x| format!("\\r\\nHost: {}", x.replace(['"', '\\'], "")));
        let propre = |s: &str| s.replace(['"', '\\', ' '], "");
        let _ = writeln!(c, "    send \"{} {} HTTP/1.{}{suite}{}\\r\\n\\r\\n\"", propre(&h.methode), propre(&h.uri), u8::from(h.http11), if h.http11 { "\\r\\nConnection: close" } else { "" });
        if h.http11 && hote.is_none() {
            marque(marques, "verify", "Test de santé en HTTP/1.1 sans en-tête Host : certains serveurs le refusent.");
        }
        let recv = match &h.attendu {
            Attendu::Succes => Some("HTTP/1.[01] [23]".into()),
            Attendu::Statuts(l) => statuts(l),
            Attendu::Texte(t) => Some(litteral(t)),
            Attendu::Motif(m) => {
                marque(marques, "verify", "Test de santé : expression régulière reprise telle quelle, à essayer.");
                Some(m.clone())
            }
            Attendu::Perdu => Some("HTTP/1.[01] ".into()),
        };
        let recv = recv.unwrap_or_else(|| {
            marque(marques, "verify", "Test de santé : plage de statuts non reprise, toute réponse HTTP est acceptée.");
            "HTTP/1.[01] ".into()
        });
        let _ = writeln!(c, "    recv {}", cite(&recv));
        e.a_tester("Moniteurs HTTP : échappement de « send » et expression régulière de « recv ».");
    } else if o.tls {
        marque(marques, "verify", "Test de santé chiffré remplacé par une simple connexion TCP.");
    }
    if genre == "https" {
        if let Some(t) = tls_strict(&p.membres.iter().filter_map(|m| m.tls.as_ref()).collect::<Vec<_>>(), "pools", marques) {
            let x = profil_serveur(e, &p.nom, &t, marques);
            let _ = writeln!(c, "    ssl-profile {x}");
        }
    }
    e.objet(&format!("monitor {genre}"), "mon_", &p.nom, &c)
}

fn pool(e: &mut Ecrit, p: &mut Pool) {
    let mut m = std::mem::take(&mut p.marques);
    let nom = e.noms.donner("pool_", &p.nom);
    // Une adresse et un port n'existent qu'une fois dans un pool : le serveur le plus actif est gardé.
    let mut gardes: Vec<Membre> = vec![];
    for x in std::mem::take(&mut p.membres) {
        let cle = |x: &Membre| (x.adresse.parse::<std::net::IpAddr>().map_or(x.adresse.to_lowercase(), |i| i.to_string()), x.port);
        let rang = |x: &Membre| (match x.etat { Etat::Actif => 2, Etat::Vidage => 1, Etat::Coupe => 0 }, !x.secours);
        let ecrit = est_ip(&x.adresse) || nom_dns(&x.adresse);
        match gardes.iter_mut().find(|y| ecrit && cle(y) == cle(&x)) {
            Some(y) => {
                let perdu = if rang(&x) > rang(y) { std::mem::replace(y, x) } else { x };
                marque(&mut m, "verify", format!("Serveur {} : même adresse et même port qu'un autre, écrit une seule fois.", perdu.nom));
            }
            None => gardes.push(x),
        }
    }
    p.membres = gardes;
    let sonde = p.sonde.clone().map(|o| moniteur(e, p, &o, &mut m));
    let tous = p.membres.iter().all(|x| x.teste);
    let poids: Vec<u64> = p.membres.iter().filter(|x| x.poids > 0).map(|x| x.poids).collect();
    let inegaux = poids.windows(2).any(|w| w[0] != w[1]);
    let mode = match (&p.methode, inegaux) {
        (Methode::MoinsDeConnexions, true) => "ratio-least-connections-member",
        (Methode::MoinsDeConnexions, false) => "least-connections-member",
        (_, true) => "ratio-member",
        _ => "round-robin",
    };
    match &p.methode {
        Methode::Tour | Methode::MoinsDeConnexions => {}
        Methode::Source => marque(&mut m, "verify", "Répartition par adresse du client (calcul) remplacée par une table de persistance."),
        Methode::Url => marque(&mut m, "verify", "Répartition par URL sans équivalent : remplacée par un tour de rôle."),
        Methode::Hote => marque(&mut m, "verify", "Répartition par nom d'hôte sans équivalent : remplacée par un tour de rôle."),
        Methode::Autre(x) => marque(&mut m, "verify", format!("Répartition « {x} » sans équivalent : remplacée par un tour de rôle.")),
    }
    let mut c = format!("    load-balancing-mode {mode}\n");
    if let (Some(x), true) = (&sonde, tous) {
        let _ = writeln!(c, "    monitor {x}");
    } else if sonde.is_some() {
        marque(&mut m, "verify", "Seuls les serveurs testés dans la source ont un moniteur, posé serveur par serveur.");
        e.a_tester("Moniteur posé sur un membre de pool.");
    }
    if p.membres.iter().any(|x| x.secours) {
        c.push_str("    min-active-members 1\n");
        e.a_tester("Serveurs de secours : le groupe de priorité le plus élevé est supposé servir en premier.");
    }
    let mut rang = 0;
    let mut l = String::new();
    for x in &p.membres {
        let ip = est_ip(&x.adresse);
        if !ip && !nom_dns(&x.adresse) || x.adresse == PLACE_A {
            marque(&mut m, "manual", format!("Serveur {} : adresse à saisir, il n'est pas créé.", x.nom));
            continue;
        }
        let noeud = if ip { x.adresse.clone() } else { format!("fqdn_{}", x.adresse) };
        let port = x.port.map_or("any".into(), |p| p.to_string());
        let cle = format!("{noeud}{}{port}", if ip && est_v6(&x.adresse) { '.' } else { ':' });
        let _ = writeln!(l, "        {C}{cle} {{");
        if ip {
            let _ = writeln!(l, "            address {}", x.adresse);
        } else {
            let _ = writeln!(l, "            fqdn {{\n                autopopulate disabled\n                name {}\n            }}", x.adresse);
            let corps = format!("    fqdn {{\n        autopopulate disabled\n        name {}\n    }}\n", x.adresse);
            if e.noms.objets.insert(("node".into(), x.adresse.clone()), noeud.clone()).is_none() {
                let _ = writeln!(e.t, "ltm node {C}{noeud} {{\n{corps}}}");
            }
            e.a_tester("Serveurs désignés par un nom DNS (fqdn) : la cible doit pouvoir résoudre ce nom.");
        }
        if inegaux && x.poids > 0 {
            let _ = writeln!(l, "            ratio {}", x.poids);
            if x.poids > 100 {
                marque(&mut m, "verify", "Poids supérieur à 100 : la cible peut le refuser, à réduire dans les mêmes proportions.");
            }
        }
        if p.membres.iter().any(|x| x.secours) {
            // Un seul secours à la fois : chacun a son groupe, dans l'ordre de la source.
            let g = if !x.secours { 1000 } else if p.secours_ensemble { 500 } else { rang += 1; 1000u32.saturating_sub(rang).max(1) };
            let _ = writeln!(l, "            priority-group {g}");
        }
        if let Some(n) = x.max_conn {
            let _ = writeln!(l, "            connection-limit {n}");
            marque(&mut m, "verify", "Limite de connexions par serveur : au-delà, la source fait attendre, la cible refuse.");
        }
        if let (Some(x), false, true) = (&sonde, tous, x.teste) {
            let _ = writeln!(l, "            monitor {x}");
        }
        match x.etat {
            Etat::Actif => {}
            Etat::Vidage => l.push_str("            session user-disabled\n"),
            Etat::Coupe => l.push_str("            session user-disabled\n            state user-down\n"),
        }
        l.push_str("        }\n");
    }
    if !l.is_empty() {
        let _ = write!(c, "    members {{\n{l}    }}\n");
    }
    let _ = writeln!(e.t, "ltm pool {C}{nom} {{\n{c}}}");
    e.pools.insert(p.nom.clone(), format!("{C}{nom}"));
    p.vers.push(nom);
    p.marques = m;
}

/// Secondes, ou « indefinite » pour une durée sans limite.
fn duree(e: &mut Ecrit, ms: u64) -> String {
    if ms == SANS_LIMITE {
        e.a_tester("Durée sans limite dans la source : écrite « indefinite ».");
        return "indefinite".into();
    }
    secondes(ms).to_string()
}
fn persistance(e: &mut Ecrit, p: &Pool) -> Option<String> {
    let source = |e: &mut Ecrit, t: Option<u64>| {
        let mut c = format!("    defaults-from {C}source_addr\n    mask 255.255.255.255\n");
        if let Some(t) = t {
            let _ = writeln!(c, "    timeout {}", duree(e, t));
        }
        e.objet("persistence source-addr", "persist_", &p.nom, &c)
    };
    match &p.persistance {
        Some(Persistance::Cookie { nom, httponly, secure, reecrit }) => {
            let oui = |b: &bool| if *b { "enabled" } else { "disabled" };
            let c = format!("    defaults-from {C}cookie\n    method {}\n    cookie-name {}\n    httponly {}\n    secure {}\n    expiration 0\n", if *reecrit { "rewrite" } else { "insert" }, cite(nom), oui(httponly), oui(secure));
            Some(e.objet("persistence cookie", "persist_", &p.nom, &c))
        }
        Some(Persistance::Source(t)) => Some(source(e, *t)),
        None if p.methode == Methode::Source => Some(source(e, None)),
        None => None,
    }
}

/// Devant un remplacement de chemin, coupe les demandes dont le chemin reçu, avant décodage, ne commence pas
/// par le texte remplacé ou remonte d'un dossier : le remplacement en ouvrirait un autre.
fn proteger(e: &mut Ecrit, etapes: Vec<Etape>) -> Vec<Etape> {
    let mut o = vec![];
    for x in etapes {
        let de = match &x.acte {
            Acte::Pool(p) => e.chemins.get(p).map(|r| r.de.clone()),
            Acte::Rediriger(Redirection { but: But::Suite { de, .. }, .. }) => Some(de.clone()),
            _ => None,
        };
        if let Some(de) = de {
            let brut = |mode, valeurs, sans_casse| Test { critere: Critere::Chemin, mode, valeurs, sans_casse };
            let mut l = vec![(false, brut(Mode::Contient, vec!["..".into(), "%2e".into()], true))];
            if !matches!(de.as_str(), "" | "/") {
                l.push((true, brut(Mode::Debut, vec![de], false)));
            }
            o.extend(l.into_iter().map(|t| Etape { cond: x.cond.iter().cloned().chain([t]).collect(), acte: Acte::Refus(None), entetes: vec![], qui: x.qui.clone(), auth: false }));
            e.a_tester("Chemin remplacé avant l'envoi (http-uri replace path) ou dans une redirection. Les demandes qui contiennent « .. » ou « %2e » y sont coupées.");
        }
        o.push(x);
    }
    o
}
fn policy(e: &mut Ecrit, nom: &str, http: bool, etapes: &[Etape], sources: &[(Qui, Entete)], notes: &mut Vec<(Qui, &'static str, String)>) -> String {
    let mut c = String::new();
    let sni = etapes.iter().flat_map(|x| &x.cond).any(|l| l.1.critere == Critere::Sni);
    for (i, x) in etapes.iter().enumerate() {
        let mut actes = vec![];
        match &x.acte {
            Acte::Pool(p) => {
                let envoi = format!("forward select pool {}", e.pools.get(p).cloned().unwrap_or_default());
                match e.chemins.get(p).map(|r| tcl_suite(&[Morceau::Texte(r.vers.clone())], "path", &r.de)) {
                    None => actes.push(envoi),
                    Some(Some(v)) => actes.extend([envoi, format!("http-uri replace path {}", cite(&v))]),
                    Some(None) => {
                        notes.push((x.qui.clone(), "manual", "Chemin à remplacer avant l'envoi non repris (caractère interprété par la cible) : ces demandes sont coupées en attendant.".into()));
                        actes.push("forward reset".into());
                    }
                }
            }
            Acte::Refus(code) => {
                actes.push("forward reset".into());
                if let Some(code) = code.filter(|_| x.qui != Qui::Defaut && !x.auth) {
                    notes.push((x.qui.clone(), "verify", format!("Refus repris par une coupure de connexion au lieu de la réponse {code}.")));
                }
            }
            Acte::Rediriger(r) => match redirection(r) {
                Some(l) => actes.push(format!("http-reply redirect location {} code {}", cite(&l), r.code)),
                None => {
                    // Laisser passer la demande la servirait en clair ou au mauvais endroit.
                    notes.push((x.qui.clone(), "manual", "Redirection vers une adresse non reprise (calcul, caractère interprété ou identifiant) : ces demandes sont coupées en attendant.".into()));
                    actes.push("forward reset".into());
                }
            },
        }
        for h in &x.entetes {
            let (a, m) = entete(h);
            actes.extend(a);
            if let Some((sev, m)) = m {
                notes.push((origine(sources, h, &x.qui), sev, m));
            }
        }
        if !x.entetes.is_empty() {
            e.a_tester("Modification d'en-têtes dans une policy, surtout côté réponse.");
        }
        let _ = write!(c, "        r{}_{} {{\n            actions {{\n", i + 1, match &x.acte { Acte::Pool(_) => "pool", Acte::Refus(_) => "refus", Acte::Rediriger(_) => "redirection" });
        for (k, a) in actes.iter().enumerate() {
            let _ = writeln!(c, "                {k} {{ {a} }}");
        }
        c.push_str("            }\n");
        if !x.cond.is_empty() {
            c.push_str("            conditions {\n");
            for (k, (n, t)) in x.cond.iter().enumerate() {
                let _ = writeln!(c, "                {k} {{ {} }}", condition(*n, t));
                match t.critere {
                    Critere::Source => e.a_tester("Condition « tcp address » d'une policy."),
                    Critere::Sni => e.a_tester("Choix du pool par le nom SNI, sans déchiffrer."),
                    Critere::CheminNormal => e.a_tester("Chemin comparé après décodage (« normalized true »), comme dans la source."),
                    Critere::Hote => notes.push((x.qui.clone(), "info", "Nom d'hôte comparé sans le port éventuel, contrairement à la source.".into())),
                    _ => {}
                }
            }
            c.push_str("            }\n");
        }
        let _ = writeln!(c, "            ordinal {}\n        }}", i + 1);
    }
    let requis = if http { "http" } else if sni { "ssl-persistence" } else { "tcp" };
    let n = e.noms.donner("pol_", nom);
    let _ = writeln!(e.t, "ltm policy {C}{n} {{\n    controls {{ forwarding }}\n    requires {{ {requis} }}\n    rules {{\n{c}    }}\n    strategy first-match\n}}");
    format!("{C}{n}")
}

fn service(e: &mut Ecrit, adc: &mut Adc, si: usize) {
    let s = adc.services[si].clone();
    let mut m = vec![];
    for x in &s.ecoutes {
        let tls = x.tls.is_some();
        let mut plan = plan(adc, &s, x, &Capacites { refuse: &|t| refus(t, s.http, tls), explicite: false, refus_partiel: true });
        plan.etapes = proteger(e, std::mem::take(&mut plan.etapes));
        let nom = if s.ecoutes.len() > 1 { format!("{}_{}", s.nom, x.port) } else { s.nom.clone() };
        let vip = x.adresse.clone().unwrap_or(PLACE_A.into());
        let v6 = est_v6(&vip);
        let mut c = format!("    destination {C}{vip}{}{}\n    ip-protocol tcp\n", if v6 { '.' } else { ':' }, x.port);
        let _ = writeln!(c, "    mask {}", if v6 { "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" } else { "255.255.255.255" });
        if !s.actif {
            c.push_str("    disabled\n");
        }
        // « Refuser tout sauf un réseau » se dit exactement sur le virtual.
        let mut source = if v6 { "::/0".to_string() } else { "0.0.0.0/0".into() };
        if let Some(Etape { cond, acte: Acte::Refus(_), qui, .. }) = plan.etapes.first() {
            if let ([(true, Test { critere: Critere::Source, valeurs, .. })], false) = (&cond[..], *qui == Qui::Defaut) {
                if valeurs.len() == 1 && est_v6(&valeurs[0]) == v6 {
                    source = if valeurs[0].contains('/') { valeurs[0].clone() } else { format!("{}/{}", valeurs[0], if v6 { 128 } else { 32 }) };
                    plan.marques.push((qui.clone(), "verify", "Refus repris par le réseau source du serveur virtuel : un client refusé n'a plus de réponse du tout.".into()));
                    plan.etapes.remove(0);
                }
            }
        }
        let _ = writeln!(c, "    source {source}");
        let noms_pools = plan.pools();
        let pools: Vec<&Pool> = noms_pools.iter().filter_map(|p| adc.pool(p)).collect();
        let membres: Vec<&Membre> = pools.iter().flat_map(|p| &p.membres).collect();

        let xff = adresse_client(&s, &pools, &mut m);
        for x in &mut plan.etapes {
            let Acte::Pool(p) = &x.acte else { continue };
            let nom = match &xff {
                Adresse::Commune(x) => x.as_ref().and_then(|x| x.entete.clone()),
                Adresse::ParPool(l) => l.iter().find(|y| y.0 == *p).and_then(|y| y.1.as_ref()).map(|x| x.entete.clone().unwrap_or(XFF.into())),
            };
            x.entetes.extend(nom.map(|nom| Entete { reponse: false, op: Op::Ajouter, nom, valeur: Valeur::Connue(vec![Morceau::IpClient]) }));
        }

        let simple = matches!(&plan.etapes[..], [Etape { cond, acte: Acte::Pool(p), entetes, .. }] if cond.is_empty() && entetes.is_empty() && !e.chemins.contains_key(p));
        // Sans pool, le serveur virtuel n'a nulle part où envoyer une connexion : pas besoin de policy en TCP.
        let coupe = matches!(&plan.etapes[..], [Etape { cond, acte: Acte::Refus(_), .. }] if cond.is_empty());
        if coupe && plan.etapes[0].auth {
            e.a_tester("Service entièrement bloqué : serveur virtuel actif mais sans pool. Vérifier qu'aucune connexion n'aboutit.");
        }
        if !simple && !plan.etapes.is_empty() && (s.http || !coupe) {
            let mut notes = vec![];
            let p = policy(e, &nom, s.http, &plan.etapes, &plan.entetes, &mut notes);
            plan.marques.extend(notes);
            let _ = writeln!(c, "    policies {{\n        {p} {{ }}\n    }}");
        }
        if let Some(Etape { acte: Acte::Pool(p), .. }) = plan.etapes.iter().rev().find(|x| x.cond.is_empty()) {
            let _ = writeln!(c, "    pool {}", e.pools.get(p).cloned().unwrap_or_default());
        }

        let mut profils: Vec<(String, &str)> = vec![];
        let serveur = pools.iter().map(|p| p.delais.serveur).max().flatten();
        if pools.iter().any(|p| p.delais.serveur != serveur) {
            marque(&mut m, "verify", "Délais serveur différents selon le pool : le plus long s'applique à tous.");
        }
        for (cote, d) in [("clientside", s.delais.client), ("serverside", serveur)] {
            let p = match d {
                Some(d) => {
                    let t = duree(e, d);
                    e.objet("profile tcp", "tcp_", &if d == SANS_LIMITE { "sans_limite".into() } else { format!("{t}s") }, &format!("    defaults-from {C}tcp\n    idle-timeout {t}\n"))
                }
                None => {
                    marque(&mut m, "info", "Délai d'inactivité absent de la source : celui de la cible s'applique.");
                    format!("{C}tcp")
                }
            };
            profils.push((p, cote));
        }
        if pools.iter().any(|p| p.delais.connexion.is_some()) {
            e.dire("info", "Délais", "Délais de connexion au serveur, de file d'attente et de demande HTTP non repris : pas d'équivalent trouvé.");
        }
        if s.http {
            let xff = matches!(&xff, Adresse::Commune(Some(x)) if x.entete.is_none());
            profils.push((if xff { e.objet("profile http", "http_", "xff", &format!("    defaults-from {C}http\n    insert-xforwarded-for enabled\n")) } else { format!("{C}http") }, ""));
        }
        if let Some(t) = &x.tls {
            for (i, cert) in t.certs.iter().enumerate() {
                let f = if cert == PLACE_A { format!("{C}{PLACE_A}") } else { e.certificat(cert) };
                let mut o = format!("    defaults-from {C}clientssl\n    cert-key-chain {{\n        c1 {{\n            cert {f}.crt\n            key {f}.key\n        }}\n    }}\n    sni-default {}\n    sni-require {}\n", i == 0, t.sni_strict);
                if cert == PLACE_A {
                    marque(&mut m, "manual", format!("Certificat du service inconnu : le saisir à la place de {PLACE_A}."));
                }
                if t.certs.len() > 1 {
                    // Le nom du fichier est le seul indice sur le nom servi par ce certificat.
                    if nom_dns(cert) && cert.contains('.') && !cert.contains('_') {
                        let _ = writeln!(o, "    server-name {cert}");
                        marque(&mut m, "verify", "Plusieurs certificats : le nom servi par chacun est déduit du nom de son fichier.");
                    } else {
                        marque(&mut m, "manual", format!("Plusieurs certificats : indiquer le nom (server-name) servi par « {} ».", e.noms.propre(cert)));
                    }
                }
                match t.verif {
                    VerifClient::Aucune => o.push_str("    peer-cert-mode ignore\n"),
                    v => {
                        let ca = t.ca.as_ref().map_or(format!("{C}{PLACE_A}"), |x| e.certificat(x));
                        let _ = write!(o, "    peer-cert-mode {}\n    ca-file {ca}.crt\n    client-cert-ca {ca}.crt\n", if v == VerifClient::Exigee { "require" } else { "request" });
                        if v == VerifClient::Optionnelle {
                            marque(&mut m, "manual", "ACCÈS ÉLARGI : certificat client facultatif. La source refuse un certificat présenté mais invalide, la cible le laisse passer.");
                        }
                    }
                }
                o += &versions(t.versions);
                profils.push((e.objet("profile client-ssl", "cssl_", cert, &o), "clientside"));
            }
            e.a_tester("Profils TLS : option « no-tlsv1.1 » et profils parents « clientssl » et « serverssl ».");
        }
        let chiffres: Vec<(&Pool, &TlsServeur)> = pools.iter().flat_map(|p| p.membres.iter().filter_map(move |x| x.tls.as_ref().map(|t| (*p, t)))).collect();
        if let Some((p, _)) = chiffres.first() {
            if chiffres.len() < membres.len() {
                marque(&mut m, "manual", "Serveurs chiffrés et serveurs en clair derrière le même service : la cible chiffre vers tous, les serveurs en clair ne répondront pas. À séparer en deux services.");
            }
            if let Some(t) = tls_strict(&chiffres.iter().map(|x| x.1).collect::<Vec<_>>(), "services", &mut m) {
                let x = profil_serveur(e, &p.nom, &t, &mut m);
                profils.push((x, "serverside"));
            }
        }
        c.push_str("    profiles {\n");
        // Le même profil des deux côtés s'écrit une seule fois, sans côté.
        if profils[0].0 == profils[1].0 {
            profils.remove(1);
            profils[0].1 = "";
        }
        let mut vus = std::collections::HashSet::new();
        for (p, cote) in profils.iter().filter(|p| vus.insert(p.0.clone())) {
            let _ = if cote.is_empty() { writeln!(c, "        {p} {{ }}") } else { writeln!(c, "        {p} {{\n            context {cote}\n        }}") };
        }
        c.push_str("    }\n");

        // La persistance vaut pour tout le service, pas pour un pool.
        let l: Vec<Option<String>> = pools.iter().map(|p| persistance(e, p)).collect();
        let defaut = s.defaut.as_ref().and_then(|d| noms_pools.iter().position(|p| p == d)).and_then(|i| l[i].clone());
        if let Some(x) = defaut.or_else(|| l.iter().flatten().next().cloned()) {
            let _ = writeln!(c, "    persist {{\n        {x} {{\n            default yes\n        }}\n    }}");
            if l.iter().flatten().any(|y| *y != x) {
                marque(&mut m, "manual", "Persistances différentes selon le pool : une seule peut être posée sur le service. À compléter à la main.");
            } else if l.iter().any(Option::is_none) {
                marque(&mut m, "verify", "La persistance d'un pool s'applique à tout le service, donc aussi aux autres pools.");
            }
            if l.iter().flatten().count() > 0 && pools.iter().any(|p| matches!(p.persistance, Some(Persistance::Cookie { .. }))) {
                marque(&mut m, "info", "La valeur du cookie de persistance change : les clients déjà attachés sont répartis à nouveau.");
            }
        }
        let proxy: Vec<Option<u8>> = membres.iter().map(|x| x.proxy).collect();
        if proxy.iter().any(Option::is_some) {
            if proxy.iter().all(|x| *x == Some(1)) && chiffres.is_empty() {
                let r = "when CLIENT_ACCEPTED {\n    set hdr \"PROXY TCP[IP::version] [IP::remote_addr] [IP::local_addr] [TCP::remote_port] [TCP::local_port]\\r\\n\"\n}\nwhen SERVER_CONNECTED {\n    TCP::respond $hdr\n}\n";
                let x = e.objet("rule", "ir_", "send_proxy_v1", r);
                let _ = writeln!(c, "    rules {{\n        {x}\n    }}");
                e.a_tester("Script qui envoie l'en-tête PROXY aux serveurs : à essayer avant la mise en production.");
            } else {
                marque(&mut m, "manual", "En-tête PROXY attendu par des serveurs (version 2, chiffré, ou par certains seulement) : non envoyé. Ces serveurs risquent de ne pas répondre.");
            }
        }
        if let Some(n) = s.max_conn {
            let _ = writeln!(c, "    connection-limit {n}");
            marque(&mut m, "verify", "Limite de connexions : au-delà, la source fait attendre, la cible refuse.");
        }
        if let Some(n) = s.debit {
            let _ = writeln!(c, "    rate-limit {n}");
            marque(&mut m, "verify", "Limite de nouvelles connexions par seconde : au-delà, la source fait attendre, la cible refuse.");
        }
        ip_client_partielle(&pools, &mut m);
        let snat = if !pools.is_empty() && pools.iter().all(|p| p.ip_client) { "none" } else { "automap" };
        let _ = writeln!(c, "    source-address-translation {{\n        type {snat}\n    }}\n    translate-address enabled");
        let sans_port = membres.iter().filter(|x| x.port.is_none()).count();
        if sans_port > 0 && sans_port < membres.len() {
            marque(&mut m, "manual", "Certains serveurs gardent le port demandé par le client, d'autres non : à séparer en deux services.");
        }
        let _ = writeln!(c, "    translate-port {}", if sans_port > 0 && sans_port == membres.len() { "disabled" } else { "enabled" });
        let n = e.noms.donner("vs_", &nom);
        let _ = writeln!(e.t, "ltm virtual {C}{n} {{\n{c}}}");
        plan.poser(adc, si);
        adc.services[si].vers.push(n);
    }
    m.into_iter().for_each(|x| marque(&mut adc.services[si].marques, x.sev, x.msg));
}

pub fn ecrire(adc: &mut Adc) -> Fichier {
    let mut e = Ecrit { t: String::new(), noms: Noms::new(true), points: vec![], pools: HashMap::new(), chemins: HashMap::new() };
    let mut pools = std::mem::take(&mut adc.pools);
    pools.iter_mut().for_each(|p| pool(&mut e, p));
    e.chemins = pools.iter().filter_map(|p| p.chemin.clone().map(|c| (p.nom.clone(), c))).collect();
    adc.pools = pools;
    for i in 0..adc.services.len() {
        service(&mut e, adc, i);
    }
    e.a_tester("Conf écrite d'après la documentation, jamais chargée sur un BIG-IP : essayer d'abord avec « verify ».");
    adc.points.extend(e.points);
    let tete = "# À relire avec rapport-migration.csv avant tout chargement.\n# Essai sans effet : load sys config verify merge file /var/tmp/f5-ltm.conf\n# Puis la même commande sans « verify ». Un objet du même nom déjà présent serait modifié.\n";
    Fichier { id: "f5", nom: "f5-ltm.conf", label: "Conf LTM", texte: format!("{tete}{}", e.t) }
}

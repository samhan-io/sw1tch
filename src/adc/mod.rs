//! Répartiteurs de charge et serveurs mandataires inverses.
//!
//! Une source est lue vers `modele::Adc`, une cible l'écrit et marque ce qu'elle ne sait pas faire.
//! Un service reste actif même si une protection n'a pas pu être traduite, mais le rapport le dit
//! en tête (« ACCÈS ÉLARGI ») et le code de retour vaut 2. Une authentification est à part : ce
//! qu'elle protégeait est bloqué sur la cible tant qu'elle n'est pas remise.

pub mod ecrit_f5;
pub mod ecrit_fortiadc;
pub mod lit_apache;
pub mod lit_haproxy;
pub mod lit_nginx;
pub mod modele;
pub mod regles;
mod web;

use crate::outils::{remplace_suites, sans_accent};
use modele::*;
use std::collections::{HashMap, HashSet};

/// Conf fictive pour la démonstration et les tests.
pub const EXEMPLE_HAPROXY: &str = include_str!("../../exemples/haproxy.cfg");
pub const EXEMPLE_NGINX: &str = include_str!("../../exemples/nginx.conf");
pub const EXEMPLE_APACHE: &str = include_str!("../../exemples/apache.conf");

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Cible {
    F5,
    FortiAdc,
}
impl Cible {
    pub fn lire(s: &str) -> Option<Self> {
        match s {
            "f5" => Some(Cible::F5),
            "fortiadc" => Some(Cible::FortiAdc),
            _ => None,
        }
    }
}

pub struct Resultat {
    pub adc: Adc,
    pub fichier: Fichier,
}

/// Texte à montrer : un nom lu dans la conf ne doit ni agir sur le terminal ni couper une ligne du rapport.
pub(crate) fn visible(s: &str) -> String {
    s.chars().filter(|c| !c.is_control() && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')).collect()
}

/// Rapport CSV, avec son en-tête.
pub(crate) fn csv(lignes: Vec<[String; 6]>) -> String {
    // Une cellule qui commence par = + - @ serait prise pour une formule.
    let c = |s: &str| {
        let s = visible(s);
        format!("\"{}{}\"", if s.starts_with(['=', '+', '-', '@']) { "'" } else { "" }, s.replace('"', "\"\""))
    };
    let mut l: Vec<[String; 6]> = vec![["Type", "Source", "Nom", "Résultat", "État", "Détail"].map(String::from)];
    l.extend(lignes);
    "\u{feff}".to_string() + &l.iter().map(|r| r.iter().map(|x| c(x)).collect::<Vec<_>>().join(";")).collect::<Vec<_>>().join("\r\n")
}

/// Un vrai bloc HAProxy : « listen 443 ssl; » de nginx et « Listen 80 » d'Apache commencent comme une section.
fn haproxy_sur(t: &str) -> bool {
    let l: Vec<&str> = t.lines().map(str::trim).filter(|l| !l.ends_with([';', '{'])).collect();
    lit_haproxy::reconnait(&l.join("\n")) && l.iter().any(|l| matches!(l.split_whitespace().next(), Some("bind" | "server" | "default_backend" | "use_backend" | "mode")))
}
/// Sources dont ce texte a la forme. `seul` : aucun autre fichier ne l'accompagne.
fn sources(t: &str, seul: bool) -> Vec<&'static str> {
    let mut o = vec![];
    if lit_nginx::reconnait(t) {
        o.push("nginx");
    }
    if lit_apache::reconnait(t) {
        o.push("Apache");
    }
    if if seul && o.is_empty() { lit_haproxy::reconnait(t) } else { haproxy_sur(t) } {
        o.insert(0, "HAProxy");
    }
    o
}
/// Sources reconnues dans ces fichiers `(nom, texte)` : aucune, une seule, ou plusieurs si la conf est ambiguë.
pub fn reconnues(l: &[(String, String)]) -> Vec<&'static str> {
    web::uniques(l.iter().flat_map(|f| sources(&f.1, l.len() == 1)))
}
/// Nom de la source reconnue dans ce texte ; rien si elle est inconnue ou ambiguë.
pub fn source(texte: &str) -> Option<&'static str> {
    match sources(texte, true)[..] {
        [s] => Some(s),
        _ => None,
    }
}

/// Ce que fait un point à régler : trafic coupé, accès trop ouvert, ou autre.
pub fn effet(msg: &str) -> &'static str {
    if msg.starts_with(BLOQUE) {
        BLOQUE
    } else if msg.contains("ACCÈS ÉLARGI") {
        "Accès élargi"
    } else {
        "À la main"
    }
}

/// Convertit une conf vers la cible demandée.
pub fn convertir(texte: &str, cible: Cible) -> Result<Resultat, String> {
    convertir_fichiers(&[(String::new(), texte.to_string())], cible)
}
/// Convertit une conf en plusieurs fichiers `(nom, texte)` : ceux qu'elle inclut sont lus à leur place.
pub fn convertir_fichiers(l: &[(String, String)], cible: Cible) -> Result<Resultat, String> {
    let vues = reconnues(l);
    let source = match vues[..] {
        [] => return Err("conf de load balancer non reconnue (sources acceptées : HAProxy, nginx, Apache)".into()),
        [s] => s,
        _ => return Err(format!("source ambiguë : cette conf ressemble à la fois à {}. Convertir chaque conf à part", vues.join(" et à "))),
    };
    let mut adc = match source {
        "nginx" => lit_nginx::lire(l),
        "Apache" => lit_apache::lire(l),
        _ if l.len() > 1 => return Err("une conf HAProxy se convertit un seul fichier à la fois".into()),
        _ => lit_haproxy::lire(&l[0].1).map_err(|m| visible(&m))?,
    };
    // Un serveur web qui ne transmet rien n'a pas sa place sur un load balancer.
    let vide = source != "HAProxy" && adc.pools.is_empty() && !adc.services.iter().flat_map(|s| &s.regles).any(|r| matches!(r.action, Action::Rediriger(_)));
    if vide || adc.services.is_empty() && adc.pools.is_empty() {
        return Err(adc.points.iter().find(|p| p.sev == "manual").map_or("aucun service ni pool reconnu".into(), |p| visible(&format!("aucun service ni pool reconnu. {} : {}", p.lieu, p.msg))));
    }
    let fichier = match cible {
        Cible::F5 => ecrit_f5::ecrire(&mut adc),
        Cible::FortiAdc => ecrit_fortiadc::ecrire(&mut adc),
    };
    for r in adc.services.iter_mut().flat_map(|s| &mut s.regles).chain(adc.pools.iter_mut().flat_map(|p| &mut p.regles)) {
        if !r.ecrite && !r.marques.iter().any(|m| m.sev != "info") {
            marque(&mut r.marques, "info", format!("{SANS_EFFET} : jamais atteinte, condition jamais vraie, ou rien à écrire."));
        }
    }
    Ok(Resultat { adc, fichier })
}

impl Resultat {
    /// `(type, source, nom, résultat, marques)` de chaque élément.
    fn lignes(&self) -> Vec<(&'static str, String, String, String, &[Marque])> {
        let mut o: Vec<(_, _, _, _, &[Marque])> = vec![];
        for s in &self.adc.services {
            o.push(("Service", s.lieu.clone(), s.nom.clone(), s.vers.join(", "), &s.marques));
        }
        for p in &self.adc.pools {
            o.push(("Pool", p.lieu.clone(), p.nom.clone(), p.vers.join(", "), &p.marques));
        }
        for s in &self.adc.services {
            for r in &s.regles {
                o.push(("Règle", format!("ligne {}, service {}", r.ligne, s.nom), r.nom.clone(), String::new(), &r.marques));
            }
        }
        for p in &self.adc.pools {
            // Une règle déjà portée par le service du même nom n'est montrée qu'une fois.
            let deja: HashSet<usize> = self.adc.services.iter().filter(|s| s.nom == p.nom && !p.propre).flat_map(|s| s.regles.iter().map(|r| r.ligne)).collect();
            for r in p.regles.iter().filter(|r| !deja.contains(&r.ligne) || !r.marques.is_empty()) {
                o.push(("Règle", format!("ligne {}, pool {}", r.ligne, p.nom), r.nom.clone(), String::new(), &r.marques));
            }
        }
        o
    }
    /// Ce qui doit être réglé avant la mise en production : `(emplacement, nom, message)`.
    pub fn a_regler(&self) -> Vec<(String, String, String)> {
        let mut o: Vec<(String, String, String)> = vec![];
        for (_, lieu, nom, _, m) in self.lignes() {
            o.extend(m.iter().filter(|m| m.sev == "manual").map(|m| (lieu.clone(), nom.clone(), m.msg.clone())));
        }
        o.extend(self.adc.points.iter().filter(|p| p.sev == "manual").map(|p| (p.lieu.clone(), String::new(), p.msg.clone())));
        // Ce qui est coupé, puis ce qui est trop ouvert, puis les fonctions perdues.
        o.sort_by_key(|x| if x.2.starts_with(BLOQUE) { 0 } else { 1 + u8::from(!x.2.contains("ACCÈS ÉLARGI")) });
        o.into_iter().map(|(a, b, c)| (visible(&a), visible(&b), visible(&c))).collect()
    }
    /// Nombre de trafics bloqués, d'accès élargis, puis d'autres points à régler.
    pub fn bilan(&self) -> [usize; 3] {
        let l = self.a_regler();
        let n = [l.iter().filter(|x| x.2.starts_with(BLOQUE)).count(), l.iter().filter(|x| !x.2.starts_with(BLOQUE) && x.2.contains("ACCÈS ÉLARGI")).count()];
        [n[0], n[1], l.len() - n[0] - n[1]]
    }
    pub fn a_verifier(&self) -> usize {
        self.lignes().iter().flat_map(|l| l.4).filter(|m| m.sev == "verify").count() + self.adc.points.iter().filter(|p| p.sev == "verify").count()
    }
    /// Le décompte, dit de la même façon en ligne de commande et dans l'interface.
    pub fn bilan_texte(&self) -> String {
        format!("{} service(s) et {} pool(s) repris, {} point(s) à vérifier.", self.adc.services.len(), self.adc.pools.len(), self.a_verifier())
    }
    /// Ce qu'il faut faire avant d'importer.
    pub fn alerte(&self) -> String {
        let [bloques, elargis, autres] = self.bilan();
        if bloques + elargis + autres == 0 {
            return "À relire, puis à essayer sur un équipement de test.".into();
        }
        format!("ATTENTION, avant la mise en production : {bloques} trafic(s) bloqué(s), {elargis} accès élargi(s), {autres} autre(s) point(s).")
    }
    /// Rapport CSV, mêmes colonnes que pour les pare-feu.
    pub fn rapport(&self) -> String {
        csv(self.cellules())
    }
    /// Lignes du rapport sans l'en-tête : type, source, nom, résultat, état, détail.
    pub fn cellules(&self) -> Vec<[String; 6]> {
        let mut l: Vec<[String; 6]> = vec![];
        let [bloques, elargis, autres] = self.bilan();
        if bloques + elargis + autres > 0 {
            let etat = if elargis > 0 { "Accès élargi" } else if bloques > 0 { BLOQUE } else { "À la main" };
            l.push(["Bilan".into(), String::new(), String::new(), String::new(), etat.into(), format!("{bloques} trafic(s) bloqué(s), {elargis} accès élargi(s), {autres} autre(s) point(s) à régler avant la mise en production.")]);
        }
        for (lieu, nom, m) in self.a_regler() {
            l.push(["À régler avant la mise en production".into(), lieu, nom, String::new(), effet(&m).into(), m]);
        }
        for (genre, lieu, nom, vers, m) in self.lignes() {
            let etat = if m.iter().any(|m| m.sev == "manual") {
                "À la main"
            } else if m.iter().any(|m| m.sev == "verify") {
                "À vérifier"
            } else if m.iter().any(|m| m.msg.starts_with(SANS_EFFET)) {
                "Sans effet"
            } else {
                "Reprise"
            };
            l.push([genre.into(), lieu, nom, vers, etat.into(), m.iter().map(|m| m.msg.as_str()).collect::<Vec<_>>().join(" | ")]);
        }
        for p in &self.adc.points {
            let etat = match p.sev {
                "manual" => "À la main",
                "verify" => "À vérifier",
                _ => "Info",
            };
            l.push(["Attention".into(), p.lieu.clone(), String::new(), String::new(), etat.into(), p.msg.clone()]);
        }
        l.iter().map(|r| r.each_ref().map(|x| visible(x))).collect()
    }
}

/// Longueur d'un nom d'objet. Aucune des deux documentations ne donne la limite : celle-ci est prudente.
const MAX_NOM: usize = 63;

/// Noms d'objets : caractères admis par la cible, jamais deux fois le même.
pub(crate) struct Noms {
    point: bool,
    pris: HashSet<String>,
    /// Objets déjà écrits, pour partager deux réglages identiques.
    objets: HashMap<(String, String), String>,
}
impl Noms {
    pub(crate) fn new(point: bool) -> Self {
        Noms { point, pris: HashSet::new(), objets: HashMap::new() }
    }
    /// Le préfixe évite un nom qui commence par un chiffre ou un mot réservé.
    pub(crate) fn propre(&self, s: &str) -> String {
        let s: String = s.chars().filter_map(sans_accent).collect();
        remplace_suites(&s, |c| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || self.point && c == '.'), '_')
    }
    pub(crate) fn donner(&mut self, prefixe: &str, nom: &str) -> String {
        let mut b = format!("{prefixe}{}", self.propre(nom));
        if b.len() > MAX_NOM {
            // La place d'un numéro est gardée : deux noms coupés au même endroit restent distincts.
            b.truncate(MAX_NOM - 8);
        }
        let mut n = b.clone();
        let mut i = 2;
        while !self.pris.insert(n.to_lowercase()) {
            n = format!("{b}_{i}");
            i += 1;
        }
        n
    }
    /// Nom d'un objet, et vrai s'il reste à écrire.
    fn objet(&mut self, prefixe: &str, nom: &str, corps: &str) -> (String, bool) {
        let cle = (prefixe.to_string(), corps.to_string());
        if let Some(n) = self.objets.get(&cle) {
            return (n.clone(), false);
        }
        let n = self.donner(prefixe, nom);
        self.objets.insert(cle, n.clone());
        (n, true)
    }
}
/// Valeur entre guillemets : aucun caractère ne peut en sortir.
pub(crate) fn cite(s: &str) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).collect();
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}
/// Millisecondes vers secondes, arrondies au-dessus.
fn secondes(ms: u64) -> u64 {
    ms.div_ceil(1000).max(1)
}
fn est_v6(s: &str) -> bool {
    s.contains(':')
}
pub(crate) fn est_ip(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}
pub(crate) fn nom_dns(s: &str) -> bool {
    !s.is_empty() && s != PLACE_A && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
}
/// Nom d'en-tête HTTP valide.
fn nom_entete(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}
/// Un seul réglage TLS possible pour plusieurs serveurs : le plus strict, pour ne jamais perdre un contrôle.
fn tls_strict(l: &[&TlsServeur], quoi: &str, m: &mut Vec<Marque>) -> Option<TlsServeur> {
    let premier = *l.first()?;
    if l.iter().all(|t| *t == premier) {
        return Some(premier.clone());
    }
    let rang = |t: &TlsServeur| (t.verif, t.verif && t.nom.is_some(), t.verif && t.sni_variable);
    let mut t = l.iter().rev().max_by_key(|t| rang(t)).map(|t| (*t).clone())?;
    let communes = Versions([0, 1, 2, 3].map(|i| l.iter().all(|t| t.versions.0[i])));
    if communes.0.contains(&true) {
        t.versions = communes;
    }
    marque(m, "manual", format!("Réglages TLS différents selon le serveur : le contrôle de certificat le plus strict s'applique à tous. Un serveur dont le certificat n'y répond pas ne sera plus joint. À séparer en deux {quoi}."));
    Some(t)
}
fn ip_client_partielle(pools: &[&Pool], m: &mut Vec<Marque>) {
    if pools.iter().any(|p| p.ip_client) && !pools.iter().all(|p| p.ip_client) {
        marque(m, "manual", "Adresse du client présentée aux serveurs de certains pools seulement (usesrc clientip) : le réglage vaut pour tout le service, elle est donc perdue pour eux.");
    }
}
/// En-tête d'adresse du client : le même pour tous les pools, ou un par pool.
enum Adresse {
    Commune(Option<Xff>),
    ParPool(Vec<(String, Option<Xff>)>),
}
const XFF: &str = "X-Forwarded-For";
/// Le nom demandé par le pool l'emporte sur celui du service.
fn adresse_client(s: &Service, pools: &[&Pool], m: &mut Vec<Marque>) -> Adresse {
    if !s.http {
        return Adresse::Commune(None);
    }
    if pools.is_empty() {
        return Adresse::Commune(s.xff.clone());
    }
    let par: Vec<(String, Option<Xff>)> = pools.iter().map(|p| (p.nom.clone(), p.xff.clone().or(s.xff.clone()))).collect();
    let avec: Vec<&Xff> = par.iter().filter_map(|x| x.1.as_ref()).collect();
    let nom = |x: &Xff| x.entete.as_deref().unwrap_or(XFF).to_lowercase();
    if avec.windows(2).any(|w| nom(w[0]) != nom(w[1])) {
        return Adresse::ParPool(par);
    }
    if !avec.is_empty() && avec.len() < pools.len() {
        marque(m, "verify", "Adresse du client ajoutée (X-Forwarded-For) pour tous les pools, alors que la source ne le fait que pour certains.");
    }
    Adresse::Commune(avec.first().map(|x| (*x).clone()))
}

//! Interface graphique : petit serveur HTTP limité à ce PC (127.0.0.1).
//!
//! Il ne garde rien en mémoire entre deux demandes et n'écrit rien sur le disque.

use crate::json::J;
use crate::modele::LigneIface;
use crate::{adc, apm, cible, convertir, detecter, exemples, lit_fgt, masque, modeles, Options};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::thread;
use std::time::{Duration, Instant};

const PAGE: &str = include_str!("../ui/index.html");
const MAX_CORPS: u64 = 200_000_000;
/// Les groupes imbriqués sont parcourus récursivement.
pub const PILE: usize = 256 << 20;

struct Reponse(u16, &'static str, String);
fn json(j: J) -> Reponse {
    Reponse(200, "application/json", j.ecrire())
}
fn texte_seul(t: &str) -> Reponse {
    json(J::O(vec![("text", J::T(t.into()))]))
}
fn erreur(code: u16, m: &str) -> Reponse {
    Reponse(code, "application/json", J::O(vec![("erreur", J::T(m.into()))]).ecrire())
}

pub fn ecouter(port: u16) -> io::Result<TcpListener> {
    TcpListener::bind(("127.0.0.1", port))
}
pub fn servir(l: TcpListener) -> io::Result<()> {
    let port = l.local_addr()?.port();
    for c in l.incoming().flatten() {
        // Si le thread ne démarre pas, la connexion est simplement fermée.
        let _ = thread::Builder::new().stack_size(PILE).spawn(move || traiter(c, port));
    }
    Ok(())
}

fn traiter(mut c: TcpStream, port: u16) {
    let _ = c.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = c.set_write_timeout(Some(Duration::from_secs(30)));
    let Ok(Reponse(code, genre, corps)) = repondre(&mut c, port) else { return };
    let texte = match code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Content Too Large",
        _ => "Internal Server Error",
    };
    let tete = format!(
        "HTTP/1.1 {code} {texte}\r\nContent-Type: {genre}; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        corps.len()
    );
    if c.write_all(tete.as_bytes()).is_ok() {
        let _ = c.write_all(corps.as_bytes());
    }
    vider(&mut c);
}

/// Fermer avec des données non lues coupe la connexion net, et le message de refus peut se perdre.
/// On annonce donc la fin de la réponse, puis on lit sans rien garder, pendant 5 secondes au plus.
fn vider(c: &mut TcpStream) {
    if c.shutdown(Shutdown::Write).is_err() || c.set_read_timeout(Some(Duration::from_secs(1))).is_err() {
        return;
    }
    let (debut, mut b) = (Instant::now(), [0; 65_536]);
    while debut.elapsed() < Duration::from_secs(5) && matches!(c.read(&mut b), Ok(n) if n > 0) {}
}

fn repondre(c: &mut TcpStream, port: u16) -> io::Result<Reponse> {
    let mut r = BufReader::new(c);
    let (mut ligne, mut tete) = (String::new(), (&mut r).take(32_768));
    tete.read_line(&mut ligne)?;
    let mut m = ligne.split_whitespace();
    let (methode, chemin) = (m.next().unwrap_or("").to_string(), m.next().unwrap_or("").to_string());
    let (mut hote, mut origine, mut genre, mut taille) = (String::new(), None, String::new(), 0u64);
    loop {
        let mut l = String::new();
        if tete.read_line(&mut l)? == 0 {
            return Ok(erreur(400, "Demande incomplète."));
        }
        let l = l.trim_end();
        if l.is_empty() {
            break;
        }
        let Some((k, v)) = l.split_once(':') else { continue };
        let v = v.trim();
        match k.to_ascii_lowercase().as_str() {
            "host" => hote = v.into(),
            "origin" => origine = Some(v.to_string()),
            "content-type" => genre = v.into(),
            "content-length" => taille = v.parse().unwrap_or(u64::MAX),
            _ => {}
        }
    }
    // Un site web ouvert à côté ne doit pas pouvoir appeler ce serveur.
    if hote != format!("127.0.0.1:{port}") && hote != format!("localhost:{port}") {
        return Ok(erreur(403, "Adresse refusée."));
    }
    if origine.is_some_and(|o| o != format!("http://{hote}")) {
        return Ok(erreur(403, "Origine refusée."));
    }
    match (methode.as_str(), chemin.as_str()) {
        ("GET", "/") => Ok(Reponse(200, "text/html", PAGE.into())),
        ("GET", "/api/exemple/sns") => Ok(json(exemple(exemples::STORMSHIELD, exemples::ifaces(false)))),
        ("GET", "/api/exemple/fgt") => Ok(json(exemple(exemples::FORTIGATE, exemples::ifaces(true)))),
        ("GET", "/api/exemple/pfsense") => Ok(json(exemple(exemples::PFSENSE, exemples::ifaces_pf(false)))),
        ("GET", "/api/exemple/opnsense") => Ok(json(exemple(exemples::OPNSENSE, exemples::ifaces_pf(true)))),
        ("GET", "/api/exemple/adc") => Ok(texte_seul(adc::EXEMPLE_HAPROXY)),
        ("GET", "/api/exemple/adc-nginx") => Ok(texte_seul(adc::EXEMPLE_NGINX)),
        ("GET", "/api/exemple/adc-apache") => Ok(texte_seul(adc::EXEMPLE_APACHE)),
        ("GET", "/api/exemple/apm") => Ok(texte_seul(apm::EXEMPLE)),
        ("GET", "/api/modeles") => Ok(json(J::O(vec![("fgt", liste_modeles(true)), ("sns", liste_modeles(false))]))),
        ("POST", "/api/convertir" | "/api/cible" | "/api/masquer" | "/api/adc" | "/api/apm") => {
            if !genre.starts_with("application/json") {
                return Ok(erreur(400, "Format inattendu."));
            }
            if taille > MAX_CORPS {
                return Ok(erreur(413, "Conf trop volumineuse."));
            }
            let mut b = vec![];
            r.take(taille).read_to_end(&mut b)?;
            let Some(q) = String::from_utf8(b).ok().and_then(|s| J::lire(&s)) else { return Ok(erreur(400, "Demande illisible.")) };
            let faire = || {
                let r = match chemin.as_str() {
                    "/api/cible" => lire_cible(&q),
                    "/api/masquer" => masquage(&q),
                    "/api/adc" => load_balancer(&q),
                    "/api/apm" => acces_distant(&q),
                    _ => conversion(&q),
                };
                r.map_or_else(|m| erreur(400, &m), json)
            };
            Ok(catch_unwind(AssertUnwindSafe(faire)).unwrap_or_else(|_| erreur(500, "erreur interne sur cette conf.")))
        }
        _ => Ok(erreur(404, "Page inconnue.")),
    }
}

fn nom(fgt: bool) -> J {
    J::T(if fgt { "fgt" } else { "sns" }.into())
}
fn exemple(texte: &str, ifaces: Vec<LigneIface>) -> J {
    let l = ifaces.into_iter().map(|i| J::O(vec![("src", J::T(i.src)), ("dst", J::T(i.dst)), ("ip", J::T(i.ip)), ("wan", J::B(i.wan))])).collect();
    J::O(vec![("text", J::T(texte.into())), ("ifaces", J::L(l))])
}
fn liste_modeles(fgt: bool) -> J {
    J::L(modeles::tous(fgt).into_iter().map(|m| J::O(vec![("ports", J::B(m.confirme)), ("name", J::T(m.nom)), ("range", J::T(m.gamme))])).collect())
}
/// Ports de la conf cible. `dir` est le produit de la source, comme pour une conversion.
fn lire_cible(q: &J) -> Result<J, String> {
    cible::lire(q.get("text").texte(), q.get("dir").texte() == "fgt").map(|c| c.json())
}
fn conversion(q: &J) -> Result<J, String> {
    let texte = q.get("text").texte();
    let reconnu = detecter(texte);
    if reconnu.is_none() {
        let vues = adc::reconnues(&[(String::new(), texte.to_string())]);
        if !vues.is_empty() {
            return Err(format!("Ceci est une conf de load balancer ({}), pas de pare-feu : utiliser l'écran « Load balancer ».", vues.join(" et ")));
        }
    }
    let fgt = reconnu.unwrap_or(q.get("dir").texte() == "fgt");
    let opt = Options {
        ifaces: q.get("ifaces").liste().iter().map(|i| LigneIface {
            src: i.get("src").texte().into(), dst: i.get("dst").texte().into(), ip: i.get("ip").texte().into(), wan: i.get("wan").vrai(),
        }).collect(),
        vdom: q.get("vdom").texte().into(),
        slot: if let J::N(n) = q.get("slot") { *n as i64 } else { 9 },
        garder: q.get("keep").vrai(),
        fortios: q.get("fortios").texte().into(),
        modele: q.get("model").texte().into(),
        cible: Some(q.get("target").texte()).filter(|t| !t.is_empty()).map(|t| cible::lire(t, fgt)).transpose()?,
        sns: q.get("sns").texte().into(),
    };
    let vdoms = if fgt { lit_fgt::vdoms(texte) } else { vec![] };
    Ok(J::O(vec![("dir", nom(fgt)), ("source", J::T(crate::lit_pf::produit(texte).unwrap_or("").into())), ("vdoms", J::L(vdoms.into_iter().map(J::T).collect())), ("res", convertir(texte, fgt, &opt).json())]))
}
/// Conversion d'un load balancer : un texte collé (`text`), ou des fichiers nommés (`files`).
/// La source est reconnue par la bibliothèque.
fn load_balancer(q: &J) -> Result<J, String> {
    let mut fichiers: Vec<(String, String)> = q.get("files").liste().iter().map(|f| (f.get("name").texte().into(), f.get("text").texte().into())).collect();
    if fichiers.is_empty() {
        fichiers.push((String::new(), q.get("text").texte().into()));
    }
    let vers = adc::Cible::lire(q.get("target").texte()).ok_or("Cible inconnue : f5 ou fortiadc.")?;
    let vues = adc::reconnues(&fichiers);
    if let (true, Some(fgt)) = (vues.is_empty(), fichiers.iter().find_map(|f| detecter(&f.1))) {
        return Err(format!("Ceci est une conf de pare-feu ({}), pas de load balancer : utiliser l'écran « Conf source ».", if fgt { "FortiGate" } else { "Stormshield" }));
    }
    let r = adc::convertir_fichiers(&fichiers, vers)?;
    let t = |s: &str| J::T(s.into());
    let [bloques, elargis, autres] = r.bilan();
    let todo = r.a_regler().into_iter().map(|(lieu, nom, m)| J::O(vec![("where", J::T(lieu)), ("name", J::T(nom)), ("effect", t(adc::effet(&m))), ("msg", J::T(m))]));
    // Le bilan et les points à régler ont leur propre affichage : le tableau montre le reste du rapport.
    let lignes = r.cellules().into_iter().filter(|c| c[0] != "Bilan" && c[0] != "À régler avant la mise en production").map(|c| {
        let [kind, from, name, to, state, detail] = c;
        let (blocked, widened) = (detail.contains(adc::modele::BLOQUE), detail.contains("ACCÈS ÉLARGI"));
        J::O(vec![("kind", J::T(kind)), ("from", J::T(from)), ("name", J::T(name)), ("to", J::T(to)), ("state", J::T(state)), ("detail", J::T(detail)), ("blocked", J::B(blocked)), ("widened", J::B(widened))])
    });
    let n = |x: usize| J::N(x as f64);
    Ok(J::O(vec![
        ("source", J::T(vues.join(", "))),
        ("files", n(fichiers.len())),
        ("summary", J::T(r.bilan_texte())),
        ("alert", J::T(r.alerte())),
        ("stats", J::O(vec![("services", n(r.adc.services.len())), ("pools", n(r.adc.pools.len())), ("verify", n(r.a_verifier())), ("blocked", n(bloques)), ("widened", n(elargis)), ("other", n(autres))])),
        ("todo", J::L(todo.collect())),
        ("rows", J::L(lignes.collect())),
        ("file", J::O(vec![("name", t(r.fichier.nom)), ("text", t(&r.fichier.texte))])),
        ("report", J::O(vec![("name", t("rapport-migration.csv")), ("text", J::T(r.rapport()))])),
    ]))
}
/// VPN SSL FortiGate vers F5 APM. Plusieurs fichiers sont les morceaux d'une même conf.
fn acces_distant(q: &J) -> Result<J, String> {
    let texte = q.get("text").texte();
    let r = apm::convertir(texte, q.get("vdom").texte())?;
    let t = |s: &str| J::T(s.into());
    let n = |x: usize| J::N(x as f64);
    let [bloques, elargis, autres] = r.bilan();
    let todo = r.a_regler().into_iter().map(|(lieu, nom, m)| J::O(vec![("where", J::T(lieu)), ("name", J::T(nom)), ("effect", t(apm::effet(&m))), ("msg", J::T(m))]));
    let lignes = r.cellules().into_iter().filter(|c| c[0] != "Bilan" && c[0] != "À régler avant la mise en production").map(|c| {
        let [kind, from, name, to, state, detail] = c;
        let (blocked, widened) = (detail.contains("BLOQUÉ"), detail.contains("ACCÈS ÉLARGI"));
        J::O(vec![("kind", J::T(kind)), ("from", J::T(from)), ("name", J::T(name)), ("to", J::T(to)), ("state", J::T(state)), ("detail", J::T(detail)), ("blocked", J::B(blocked)), ("widened", J::B(widened))])
    });
    Ok(J::O(vec![
        ("vdoms", J::L(lit_fgt::vdoms(texte).into_iter().map(J::T).collect())),
        ("summary", J::T(r.bilan_texte())),
        ("alert", J::T(r.alerte())),
        ("stats", J::O(vec![("policies", n(r.compte("Politique"))), ("portals", n(r.compte("Portail"))), ("servers", n(r.compte("Serveur"))), ("verify", n(r.a_verifier())), ("blocked", n(bloques)), ("widened", n(elargis)), ("other", n(autres))])),
        ("todo", J::L(todo.collect())),
        ("rows", J::L(lignes.collect())),
        ("files", J::L(r.fichiers.iter().map(|f| J::O(vec![("name", t(f.nom)), ("text", t(&f.texte))])).collect())),
        ("report", J::O(vec![("name", t("rapport-migration.csv")), ("text", J::T(r.rapport()))])),
    ]))
}
/// Copies masquées, sous un nom neutre : du nom d'origine, seule l'extension sert, et il n'est jamais rendu.
/// En cas de refus, aucune copie ni table. La table va avec ses copies : un second masquage en ferait d'autres.
fn masquage(q: &J) -> Result<J, String> {
    let fichiers = q.get("files").liste();
    let textes: Vec<String> = fichiers.iter().map(|f| f.get("text").texte().to_string()).collect();
    if textes.iter().all(|t| t.trim().is_empty()) {
        return Err("Rien à masquer.".into());
    }
    let prives = q.get("prives").vrai();
    let (masques, m) = masque::masquer_lot(&textes, prives);
    // Rang du fichier (à partir de 1) et ligne dans ce fichier ; 0 : tout le lot.
    let ici = |ligne: usize| {
        let (k, l) = masque::situer(&textes, ligne);
        vec![("file", J::N(if ligne > 0 { k as f64 + 1.0 } else { 0.0 })), ("line", J::N(l as f64))]
    };
    if !m.refus.is_empty() {
        let l = m.refus.iter().map(|r| {
            let mut o = ici(r.ligne);
            o.push(("why", J::T(r.motif.clone())));
            J::O(o)
        });
        return Ok(J::O(vec![("refus", J::L(l.collect()))]));
    }
    let copies = masques.into_iter().enumerate().map(|(k, t)| J::O(vec![("name", J::T(masque::nom_copie(k, fichiers[k].get("name").texte()))), ("text", J::T(t))]));
    let alertes = m.rapport.guillemets.iter().map(|&l| {
        let mut o = ici(l);
        o.push(("why", J::T(masque::AVERTIR_GUILLEMET.into())));
        J::O(o)
    });
    let table = J::O(vec![("name", J::T(masque::TABLE_NOM.into())), ("text", J::T(masque::table_csv(&m.table))), ("why", J::T(masque::AVERTIR_TABLE.into()))]);
    Ok(J::O(vec![
        ("refus", J::L(vec![])),
        ("copies", J::L(copies.collect())),
        ("alerts", J::L(alertes.collect())),
        ("summary", J::L(masque::bilan(&m.rapport, prives).into_iter().map(J::T).collect())),
        ("reread", J::T(masque::RELIRE.into())),
        ("table", table),
    ]))
}

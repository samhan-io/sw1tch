//! Aides communes aux tests de nginx et d'Apache : que devient une demande une fois la conf convertie ?
#![allow(dead_code)]

use sw1tch::adc::modele::*;
use sw1tch::adc::regles::{plan, Acte, Capacites, Etape};
use sw1tch::adc::{convertir, convertir_fichiers, Cible, Resultat};

pub const INTERNE: &str = "10.1.2.3";
pub const DEHORS: &str = "198.51.100.7";

pub fn f5(t: &str) -> Resultat {
    convertir(t, Cible::F5).expect("conf refusée")
}
pub fn forti(t: &str) -> Resultat {
    convertir(t, Cible::FortiAdc).expect("conf refusée")
}
pub fn fichiers(l: &[(&str, &str)]) -> Resultat {
    convertir_fichiers(&l.iter().map(|x| (x.0.to_string(), x.1.to_string())).collect::<Vec<_>>(), Cible::F5).expect("conf refusée")
}
#[track_caller]
pub fn contient(s: &str, l: &[&str]) {
    for x in l {
        assert!(s.contains(x), "« {x} » absent de :\n{s}");
    }
}
#[track_caller]
pub fn absent(s: &str, l: &[&str]) {
    for x in l {
        assert!(!s.contains(x), "« {x} » présent dans :\n{s}");
    }
}
#[track_caller]
pub fn a_regler(r: &Resultat, x: &str) {
    assert!(r.a_regler().iter().any(|p| p.2.contains(x)), "« {x} » absent de {:#?}", r.a_regler());
}
#[track_caller]
pub fn elargi(r: &Resultat, x: &str) {
    assert!(r.a_regler().iter().any(|p| p.2.contains("ACCÈS ÉLARGI") && p.2.contains(x)), "« {x} » absent de {:#?}", r.a_regler());
}
#[track_caller]
pub fn pas_elargi(r: &Resultat) {
    assert!(!r.a_regler().iter().any(|p| p.2.contains("ACCÈS ÉLARGI")), "{:#?}", r.a_regler());
}
/// Ni la conf, ni le rapport, ni la console ne portent ce texte.
#[track_caller]
pub fn jamais_dit(t: &str, secret: &str) {
    for r in [f5(t), forti(t)] {
        absent(&r.fichier.texte, &[secret]);
        absent(&r.rapport(), &[secret]);
        absent(&format!("{:?}", r.a_regler()), &[secret]);
    }
}

fn dans(ip: &str, reseau: &str) -> bool {
    let (r, n) = reseau.split_once('/').unwrap_or((reseau, "32"));
    let (Ok(a), Ok(b)) = (ip.parse::<std::net::Ipv4Addr>(), r.parse::<std::net::Ipv4Addr>()) else { return false };
    let n: u32 = n.parse().unwrap();
    n == 0 || (u32::from(a) ^ u32::from(b)) >> (32 - n) == 0
}
/// Chemin tel que la source le compare : décodé, sans `..` ni double barre.
fn normal(p: &str) -> String {
    let p = p.replace("%61", "a").replace("%2e", ".").replace("%2E", ".");
    let mut o: Vec<&str> = vec![];
    for m in p.split('/').filter(|m| !m.is_empty() && *m != ".") {
        if m == ".." { o.pop(); } else { o.push(m) }
    }
    format!("/{}{}", o.join("/"), if p.ends_with('/') && !o.is_empty() { "/" } else { "" })
}
#[derive(Clone)]
pub struct Demande<'a> {
    pub hote: &'a str,
    pub chemin: &'a str,
    pub ip: &'a str,
    pub methode: &'a str,
    pub entetes: &'a [(&'a str, &'a str)],
}
fn vrai(t: &Test, d: &Demande) -> bool {
    let v = match &t.critere {
        Critere::Nom | Critere::Hote | Critere::Sni => d.hote.to_string(),
        Critere::CheminNormal => normal(d.chemin),
        Critere::Chemin | Critere::Url => d.chemin.to_string(),
        Critere::Methode => d.methode.to_string(),
        // Un en-tête absent ne vérifie aucun test : la cible n'est pas supposée le voir comme vide.
        Critere::Entete(n) => match d.entetes.iter().find(|e| e.0.eq_ignore_ascii_case(n)) {
            Some(e) => e.1.to_string(),
            None => return false,
        },
        Critere::Source => return t.valeurs.iter().any(|r| dans(d.ip, r)),
        c => panic!("critère {c:?} non prévu par le test"),
    };
    let c = |s: &str| if t.sans_casse { s.to_lowercase() } else { s.to_string() };
    let v = c(&v);
    t.valeurs.iter().map(|x| c(x)).any(|x| match t.mode {
        Mode::Egal => v == x,
        Mode::Debut => v.starts_with(&x),
        Mode::Fin => v.ends_with(&x),
        Mode::Contient => v.contains(&x),
        m => panic!("mode {m:?} non prévu par le test"),
    })
}
/// Sort d'une demande sur ce port : `pool x`, `bloqué`, `refus 403`, `redirection 301`.
#[track_caller]
pub fn sort(r: &Resultat, port: u16, d: &Demande) -> String {
    let (s, e) = r.adc.services.iter().find_map(|s| s.ecoutes.iter().find(|e| e.port == port).map(|e| (s, e))).expect("aucun service sur ce port");
    let regex = |t: &Test| matches!(t.mode, Mode::Regex).then(|| "expression".to_string());
    let l = plan(&r.adc, s, e, &Capacites { refuse: &regex, explicite: false, refus_partiel: true }).etapes;
    let x: &Etape = l.iter().find(|x| x.cond.iter().all(|(n, t)| vrai(t, d) != *n)).expect("aucune étape ne prend cette demande");
    match &x.acte {
        _ if x.auth => "bloqué".into(),
        Acte::Pool(p) => format!("pool {p}"),
        Acte::Refus(c) => format!("refus {}", c.unwrap_or(0)),
        Acte::Rediriger(r) => format!("redirection {}", r.code),
    }
}
/// Demande GET sur le port 80.
#[track_caller]
pub fn va(r: &Resultat, hote: &str, chemin: &str, ip: &str) -> String {
    sort(r, 80, &Demande { hote, chemin, ip, methode: "GET", entetes: &[] })
}
/// `(chemin, adresse, sort attendu)` pour www.example.com.
#[track_caller]
pub fn sorts(t: &str, l: &[(&str, &str, &str)]) -> Resultat {
    let r = f5(t);
    for (c, ip, attendu) in l {
        assert_eq!(va(&r, "www.example.com", c, ip), *attendu, "{c} depuis {ip}");
    }
    r
}

// ---- Simulation depuis le texte de la source, sans passer par le lecteur

/// Méthode visée par une expression simple : `^P`, `T$`, `^(GET|HEAD)$`, `POST|PUT`.
pub fn methode_visee(r: &str, sans_casse: bool, m: &str) -> bool {
    let (r, m) = if sans_casse { (r.to_uppercase(), m.to_uppercase()) } else { (r.to_string(), m.to_string()) };
    let (debut, fin) = (r.starts_with('^'), r.ends_with('$'));
    r.trim_matches(['^', '$']).trim_matches(['(', ')']).split('|').any(|x| match (debut, fin) {
        (true, true) => m == x,
        (true, false) => m.starts_with(x),
        (false, true) => m.ends_with(x),
        _ => m.contains(x),
    })
}
/// La source refuse : la cible refuse ou bloque aussi, ou bien l'accès élargi est signalé. Sinon, même sort.
#[track_caller]
pub fn fidele(r: &Resultat, d: &Demande, attendu: &str, t: &str) {
    let vu = sort(r, 80, d);
    if attendu.starts_with("refus") {
        let signale = r.a_regler().iter().any(|p| p.2.contains("ACCÈS ÉLARGI"));
        assert!(vu.starts_with("refus") || vu == "bloqué" || signale, "{} {} : {vu} au lieu de {attendu}, sans rien signaler\n{t}", d.methode, d.chemin);
    } else {
        assert_eq!(vu, attendu, "{} {} {:?}\n{t}", d.methode, d.chemin, d.entetes);
    }
}

//! Ports des modèles cibles, d'après la documentation de chaque constructeur.
//!
//! Les deux tables (`modeles-fortigate.tsv`, `modeles-stormshield.tsv`) ont une ligne par modèle et une
//! ligne d'en-tête. Seul un modèle « confirmé » propose la liste de ses ports. Les autres restent en saisie
//! libre ; pour un Stormshield, les noms d'usage publiés (out, in…) sont donnés, à vérifier, sans nom système.

use crate::cible::{Cible, Port, ADMIN};
use crate::lit_sns::nom_usine;
use crate::modele::TypeIf;
use crate::outils::*;

const FORTIGATE: &str = include_str!("modeles-fortigate.tsv");
const STORMSHIELD: &str = include_str!("modeles-stormshield.tsv");

#[derive(Clone, Debug, Default)]
pub struct Modele {
    pub fgt: bool,
    pub nom: String,
    pub gamme: String,
    pub confirme: bool,
    pub ports: Vec<Port>,
    pub note: String,
}
const REGROUPES: &str = "Des regroupements d'usine (internal, lan, fortilink…) peuvent déjà contenir certains ports : le vérifier sur l'équipement, et libérer ces ports avant l'import.";

/// « port1-port16, wan1 » : chaque port, dans l'ordre. Un repère entre crochets n'est pas un nom.
fn etendre(s: &str) -> Vec<String> {
    let coupe = |x: &str| {
        let p = x.trim_end_matches(|c: char| c.is_ascii_digit()).to_string();
        Some((num(&x[p.len()..])?, p))
    };
    let mut o = vec![];
    for x in s.split([',', ';']).map(str::trim).filter(|x| !x.is_empty() && !x.contains(['[', ']'])) {
        match x.split_once('-').and_then(|(a, b)| Some((coupe(a.trim())?, coupe(b.trim())?))) {
            Some(((a, p), (b, q))) if p == q && a <= b && b - a < 512 => o.extend((a..=b).map(|k| format!("{p}{k}"))),
            _ => o.push(x.into()),
        }
    }
    uniq(o)
}
/// « a=x; b=y » ou « a: x; b: y ».
fn paires(s: &str) -> Vec<(String, String)> {
    s.split(';').filter_map(|x| x.split_once(['=', ':'])).map(|(a, b)| (a.trim().to_string(), b.trim().to_string())).filter(|x| !x.0.is_empty() && !x.1.is_empty()).collect()
}

/// Lit une table. Les colonnes sont retrouvées par leur nom, dans n'importe quel ordre.
pub fn lire(table: &str, fgt: bool) -> Vec<Modele> {
    let mut l = table.lines().filter(|l| !l.trim().is_empty() && !l.starts_with("# "));
    let tete: Vec<&str> = l.next().unwrap_or("").trim_start_matches(['\u{feff}', '#']).split('\t').map(str::trim).collect();
    let mut o = vec![];
    for x in l {
        let c: Vec<&str> = x.split('\t').map(str::trim).collect();
        let v = |k: &str| tete.iter().position(|t| *t == k).and_then(|i| c.get(i)).copied().unwrap_or("");
        let (wan, ha) = (etendre(v("wan")), etendre(v("ha_mgmt")));
        let noms = paires(v("noms_par_defaut"));
        let mut groupes: Vec<(String, Vec<String>)> = paires(v("regroupements_par_defaut")).into_iter().map(|(n, m)| (n, etendre(&m))).collect();
        if v("pont_usine").starts_with("tous les ports") {
            groupes.push(("pont d'usine".into(), etendre(v("ports"))));
        }
        // Le rôle FortiLink de ces ports est connu, pas leur regroupement d'usine.
        let fortilink: Vec<String> = groupes.iter().filter(|g| g.0 == "fortilink").flat_map(|g| g.1.clone()).collect();
        groupes.retain(|g| g.0 != "fortilink");
        let admin = |n: &str| ha.iter().any(|x| x == n) || (fgt && ["ha", "mgmt", "aux"].iter().any(|p| n.strip_prefix(p).is_some_and(|r| r.is_empty() || chiffres(r))));
        let de = |l: &[(String, String)], n: &str| l.iter().find(|p| p.0 == n).map(|p| p.1.clone());
        let mut ports: Vec<Port> = uniq(etendre(v("ports")).into_iter().chain(wan.iter().cloned()).chain(ha.iter().cloned())).into_iter().map(|sys| Port {
            nom: if fgt { sys.clone() } else { de(&noms, &sys).or_else(|| nom_usine(&sys)).unwrap_or(sys.clone()) },
            genre: TypeIf::Port, quoi: "Port".into(), wan: wan.contains(&sys),
            membre: groupes.iter().find(|g| g.1.contains(&sys)).map(|g| g.0.clone()),
            reserve: if admin(&sys) { Some(ADMIN) } else if fortilink.contains(&sys) { Some("souvent réservé à FortiLink") } else if fgt && sys == "wwan" { Some("modem cellulaire 3G/4G, pas un port réseau") } else { None },
            sys: if fgt { String::new() } else { sys }, ..Default::default()
        }).collect();
        ports.sort_by_key(|p| p.reserve == Some(ADMIN));
        if fgt {
            let l: Vec<Port> = groupes.iter().filter(|g| !ports.iter().any(|p| p.nom == g.0)).map(|g| {
                let quoi = format!("Regroupement d'usine : {}", g.1.join(", "));
                Port { nom: g.0.clone(), genre: TypeIf::Autre(quoi.clone()), quoi, ..Default::default() }
            }).collect();
            ports.extend(l);
        } else if ports.is_empty() {
            // Seul le repère en façade est connu : jamais de nom système supposé.
            ports.extend(noms.iter().filter(|(_, n)| n.chars().all(|c| c.is_ascii_alphanumeric())).map(|(repere, n)| {
                let ou = match repere.strip_prefix("port") {
                    Some(k) => format!("port {k} en façade"),
                    None if repere.contains(' ') => repere.clone(),
                    None => format!("« {repere} » en façade"),
                };
                Port { nom: n.clone(), genre: TypeIf::Port, quoi: "Port".into(), note: format!("{ou}, à vérifier sur l'équipement"), ..Default::default() }
            }));
        }
        let decale = !fgt && v("etiquettes").contains("MGMT") && !["", "aucun"].contains(&v("modules_option"));
        let note = if fgt { REGROUPES } else if decale { "Sur ce modèle, les modules d'extension et les ports MGMT décalent la numérotation ethernetN." } else { "" }.to_string();
        o.push(Modele { fgt, nom: v("modele").into(), gamme: [v("serie"), v("gamme")].concat(), confirme: v("confiance").to_lowercase().starts_with("confirm"), ports, note });
    }
    o.retain(|m| !m.nom.is_empty());
    o
}
/// Modèles connus pour ce produit.
pub fn tous(fgt: bool) -> Vec<Modele> {
    lire(if fgt { FORTIGATE } else { STORMSHIELD }, fgt)
}
/// « FortiGate-60F », « FG 60 F » et « 60F » désignent le même modèle. Une variante (60F-3G4G) en est un autre.
fn cle(m: &str) -> String {
    let m: String = m.to_uppercase().chars().filter(char::is_ascii_alphanumeric).collect::<String>().replace("SERIES", "").replace("FORTIWIFI", "FWF").replace("RUGGED", "R");
    ["FORTIGATE", "FGT", "FG", "STORMSHIELD"].iter().find_map(|p| m.strip_prefix(p)).unwrap_or(&m).to_string()
}
pub fn trouver<'a>(l: &'a [Modele], nom: &str) -> Option<&'a Modele> {
    let k = cle(nom);
    l.iter().find(|m| !k.is_empty() && cle(&m.nom) == k)
}
impl Modele {
    /// Liste à proposer : ports confirmés par la documentation, ou noms d'usage Stormshield à vérifier.
    pub fn cible(&self) -> Option<Cible> {
        ((self.confirme || !self.fgt) && !self.ports.is_empty()).then(|| Cible { fgt: self.fgt, ports: self.ports.clone(), zones: vec![], modele: Some(self.nom.clone()), incertain: !self.confirme, note: self.note.clone(), ..Default::default() })
    }
}

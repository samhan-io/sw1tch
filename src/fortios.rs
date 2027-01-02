//! Version de FortiOS visée. L'outil reste hors ligne : la table vient de la page de Fortinet
//! « Recommended Release for FortiOS », relue à la date `LU_LE`. À mettre à jour à chaque version de sw1tch.

use crate::modele::Point;

const PAGE: &str = "https://community.fortinet.com/fortigate-3/recommended-release-for-fortios-116639";
const LU_LE: &str = "01/01/2027";
/// Branche des commandes écrites, et version conseillée pour la plupart des modèles.
const COURANTE: &str = "7.6.8";
/// Modèles qui ne peuvent pas aller jusque-là, et fin du support technique atteinte ou non.
const ANCIENS: [(&str, bool, &[&str]); 6] = [
    ("7.4.13", false, &["60E", "80E", "81E", "90E", "140E"]),
    ("7.2.14", true, &["100E", "101E", "1500D", "1500DT"]),
    ("7.0.19", true, &["1200D", "3800D"]),
    ("6.4.16", true, &["5001D"]),
    ("6.2.17", true, &["30E", "35D", "50E", "51E", "52E"]),
    ("6.0.18", true, &["98D", "240D", "280D"]),
];
/// Aucun VPN SSL en 7.6, même sans client.
pub(crate) const SANS_VPN_WEB: [&str; 5] = ["40F", "60F", "61F", "90G", "91G"];

fn branche(v: &str) -> Option<(u32, u32)> {
    let i = v.find(|c: char| c.is_ascii_digit())?;
    let mut l = v[i..].trim().split('.');
    let mut n = || l.next()?.parse().ok();
    Some((n()?, n()?))
}
/// « FortiGate-100F », « FG 100 F », « FWF-60F-3G4G » : seuls le numéro et ses lettres comptent.
pub(crate) fn modele(m: &str) -> String {
    let m = m.to_uppercase();
    let m = &m[m.find(|c: char| c.is_ascii_digit()).unwrap_or(m.len())..];
    let n = m.find(|c: char| !c.is_ascii_digit()).unwrap_or(m.len());
    let lettres: String = m[n..].trim_start_matches([' ', '-', '_']).chars().take_while(char::is_ascii_alphabetic).collect();
    format!("{}{}", &m[..n], if lettres.len() <= 2 { &lettres } else { "" })
}

/// Branche visée : celle de la version donnée, sinon celle conseillée pour ce modèle.
pub(crate) fn visee(version: &str, nom: &str) -> (u32, u32) {
    let m = modele(nom);
    branche(version).or_else(|| branche(ANCIENS.iter().find(|a| a.2.contains(&m.as_str())).map_or(COURANTE, |a| a.0))).unwrap_or_default()
}
/// Version conseillée pour ce modèle.
pub(crate) fn recommandee(nom: &str) -> &'static str {
    let m = modele(nom);
    ANCIENS.iter().find(|a| a.2.contains(&m.as_str())).map_or(COURANTE, |a| a.0)
}
/// Points à lire avant toute conversion vers FortiGate, et vrai si la version visée n'est pas la bonne.
pub fn garde(version: &str, nom: &str) -> (Vec<Point>, bool) {
    let m = modele(nom);
    let b = branche(recommandee(nom)).unwrap_or_default();
    let (mut o, refus) = conseil(version, nom);
    let mut dire = |sev, msg: String| o.push(Point { sev, lieu: "Version de FortiOS".into(), msg });
    if Some(b) != branche(COURANTE) {
        dire("verify", format!("Les commandes sont écrites pour FortiOS {}. Sur la branche {}.{}, relire les messages d'erreur à l'import.", &COURANTE[..3], b.0, b.1));
    } else {
        dire("info", format!("VPN SSL : le mode tunnel n'existe plus à partir de FortiOS 7.6.3. Celui d'un Stormshield est converti en IPsec IKEv2 ; tout autre accès de postes nomades est à refaire en IPsec{}.", if SANS_VPN_WEB.contains(&m.as_str()) { " ; ce modèle n'a pas non plus le VPN sans client" } else { "" }));
    }
    (o, refus)
}
/// Ce que Fortinet recommande pour ce modèle, sans rien dire des commandes écrites.
pub(crate) fn conseil(version: &str, nom: &str) -> (Vec<Point>, bool) {
    let m = modele(nom);
    let (conseil, fini) = ANCIENS.iter().find(|a| a.2.contains(&m.as_str())).map_or((COURANTE, false), |a| (a.0, a.1));
    let (b, pour) = (branche(conseil).unwrap_or_default(), if m.is_empty() { "la plupart des modèles".into() } else { format!("le modèle {m}") });
    let mut o = vec![];
    let mut dire = |sev, msg: String| o.push(Point { sev, lieu: "Version de FortiOS".into(), msg });
    let mut refus = false;
    if !version.trim().is_empty() && branche(version) != Some(b) {
        refus = true;
        dire("manual", format!("FortiOS {} n'est pas dans la branche recommandée pour {pour} : {}.{}, version {conseil}. Mettre le FortiGate dans cette branche avant l'import.", version.trim(), b.0, b.1));
    } else {
        dire("verify", format!("Conversion prévue pour FortiOS {}.{} : version {conseil} recommandée par Fortinet pour {pour} (liste lue le {LU_LE}). Vérifier avec « get system status » avant l'import. {PAGE}", b.0, b.1));
    }
    if fini {
        dire("verify", format!("Le modèle {m} n'a plus de support technique de Fortinet : prévoir un modèle plus récent."));
    }
    (o, refus)
}

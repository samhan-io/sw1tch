//! Garde-fou : le site, le README et la feuille de route suivent ce que fait l'outil.

const LIB: &str = include_str!("../src/lib.rs");
const MAIN: &str = include_str!("../src/main.rs");
const SITE: &str = include_str!("../site/index.html");
const README: &str = include_str!("../README.md");
const FEUILLE: &str = include_str!("../FEUILLE-DE-ROUTE.md");

/// Fonctions visibles de l'utilisateur : module, puis mots à trouver dans les trois documents.
const VISIBLES: &[(&str, &[&str])] = &[
    ("adc", &["HAProxy", "nginx", "Apache", "F5 LTM", "FortiADC", "load balancer"]),
    ("lit_fgt", &["FortiGate"]),
    ("lit_pf", &["pfSense", "OPNsense"]),
    ("lit_sns", &["Stormshield"]),
    ("masque", &["masqu"]),
    ("routage", &["BGP", "OSPF"]),
    ("sdwan", &["SD-WAN"]),
    ("utilisateurs", &["LDAP", "RADIUS", "utilisateurs", "groupes"]),
    ("vpn", &["IPsec"]),
];
/// Rouages : rien à annoncer.
const INTERNES: &[&str] = &[
    "audit", "cible", "controle", "convertir", "ecrit_fgt", "ecrit_ifs", "ecrit_sns", "exemples", "fortios", "json", "modele", "modeles", "outils",
    "reseau", "routage_bird", "routage_fgt", "serveur", "verif",
];

fn documents() -> [(&'static str, String); 3] {
    [("site/index.html", SITE.to_lowercase()), ("README.md", README.to_lowercase()), ("FEUILLE-DE-ROUTE.md", FEUILLE.to_lowercase())]
}

#[test]
fn chaque_fonction_est_citee_partout() {
    for m in LIB.lines().filter_map(|l| l.strip_prefix("pub mod ")).filter_map(|l| l.split(';').next()) {
        let visible = VISIBLES.iter().find(|v| v.0 == m);
        assert!(visible.is_some() || INTERNES.contains(&m), "Module « {m} » : le ranger dans VISIBLES (et le citer sur le site, dans le README et la feuille de route) ou dans INTERNES.");
        for (nom, texte) in documents() {
            for mot in visible.map_or(&[][..], |v| v.1) {
                assert!(texte.contains(&mot.to_lowercase()), "{nom} ne parle pas de « {mot} », que l'outil sait pourtant traiter.");
            }
        }
    }
}

/// Une fonction disponible ne reste pas annoncée « En cours ».
#[test]
fn rien_de_disponible_dans_en_cours() {
    let site = SITE.split("<h3>En cours</h3>").nth(1).unwrap().split("<h3>").next().unwrap();
    let feuille = FEUILLE.split("## En cours").nth(1).unwrap().split("\n## ").next().unwrap();
    for (nom, texte) in [("site/index.html", site), ("FEUILLE-DE-ROUTE.md", feuille)] {
        for mot in ["HAProxy", "nginx", "Apache", "BGP", "OSPF", "IPsec", "LDAP"] {
            assert!(!texte.contains(mot), "{nom} annonce encore « {mot} » en cours.");
        }
    }
}

#[test]
fn chaque_commande_est_expliquee() {
    let aide = MAIN.split("const AIDE").nth(1).unwrap().split("\";").next().unwrap();
    for c in aide.lines().filter_map(|l| l.strip_prefix("  sw1tch ")).filter_map(|l| l.split_whitespace().next()).filter(|c| c.chars().all(|c| c.is_ascii_lowercase()) && *c != "ouvre") {
        assert!(README.contains(&format!("sw1tch {c}")) || README.contains(&format!("sw1tch.exe {c}")), "README.md n'explique pas la commande « sw1tch {c} ».");
    }
}

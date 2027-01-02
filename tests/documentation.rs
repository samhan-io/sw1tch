//! Garde-fou : le site, le README, la feuille de route et le manuel suivent ce que fait l'outil.

const LIB: &str = include_str!("../src/lib.rs");
const MAIN: &str = include_str!("../src/main.rs");
const SITE: &str = include_str!("../site/index.html");
const README: &str = include_str!("../README.md");
const FEUILLE: &str = include_str!("../FEUILLE-DE-ROUTE.md");

/// Fonctions visibles de l'utilisateur : module, puis mots à trouver dans les quatre documents.
const VISIBLES: &[(&str, &[&str])] = &[
    ("acces", &["VPN SSL", "Accès distant"]),
    ("adc", &["HAProxy", "nginx", "Apache", "F5 LTM", "FortiADC", "load balancer"]),
    ("apm", &["VPN SSL", "F5 APM", "accès distant", "BIG-IP", "à la main"]),
    ("compare", &["comparaison", "accès ouvert"]),
    ("lit_fgt", &["FortiGate"]),
    ("lit_panos", &["Palo Alto"]),
    ("lit_pf", &["pfSense", "OPNsense"]),
    ("lit_sns", &["Stormshield"]),
    ("masque", &["masqu"]),
    ("rapport_pdf", &["PDF"]),
    ("routage", &["BGP", "OSPF"]),
    ("sdwan", &["SD-WAN"]),
    ("utilisateurs", &["LDAP", "RADIUS", "utilisateurs", "groupes"]),
    ("vdom", &["VDOM"]),
    ("vpn", &["IPsec"]),
];
/// Rouages : rien à annoncer.
const INTERNES: &[&str] = &[
    "audit", "cible", "controle", "convertir", "ecrit_fgt", "ecrit_ifs", "ecrit_sns", "exemples", "fgt_fgt", "fortios", "json", "modele", "modeles", "outils", "pdf",
    "reseau", "retouche", "routage_bird", "routage_fgt", "serveur", "verif",
];

/// Toutes les pages du manuel, bout à bout.
fn manuel() -> String {
    fn lire(d: &std::path::Path, o: &mut String) {
        for e in std::fs::read_dir(d).expect("dossier manuel/pages").flatten() {
            let p = e.path();
            if p.is_dir() {
                lire(&p, o);
            } else if p.extension().is_some_and(|x| x == "md") {
                *o += &std::fs::read_to_string(&p).unwrap();
                o.push('\n');
            }
        }
    }
    let mut o = String::new();
    lire(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("manuel/pages"), &mut o);
    o
}
fn documents() -> [(&'static str, String); 4] {
    [("site/index.html", SITE.to_lowercase()), ("README.md", README.to_lowercase()), ("FEUILLE-DE-ROUTE.md", FEUILLE.to_lowercase()), ("Le manuel (manuel/pages)", manuel().to_lowercase())]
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

/// Chaque commande et chaque option de l'aide a son explication dans le manuel.
#[test]
fn le_manuel_explique_chaque_option() {
    let (aide, manuel) = (MAIN.split("const AIDE").nth(1).unwrap().split("\";").next().unwrap(), manuel());
    for l in aide.lines() {
        if let Some(c) = l.strip_prefix("  sw1tch ").and_then(|l| l.split_whitespace().next()).filter(|c| *c != "ouvre") {
            assert!(manuel.contains(&format!("sw1tch {c}")), "Le manuel n'explique pas la commande « sw1tch {c} ».");
        }
        for o in l.split_whitespace().filter(|o| o.starts_with("--")) {
            assert!(manuel.contains(&format!("`{o}")), "Le manuel n'explique pas l'option « {o} ».");
        }
    }
}

/// Le site suit l'outil : version, produits lus et écrits, sur l'accueil et dans le comparatif.
#[test]
fn le_site_est_a_jour() {
    let page = include_str!("../site/comparatif/index.html");
    let v = env!("CARGO_PKG_VERSION");
    assert!(SITE.contains("href=\"comparatif/\""), "L'accueil du site ne mène plus au comparatif.");
    assert!(SITE.contains(&format!("version {v}")), "site/index.html ne propose pas la version {v}.");
    let formats = SITE.split("<section id=\"formats\">").nth(1).unwrap().split("</table>").next().unwrap().to_lowercase();
    // Chaque tableau du comparatif a sa colonne sw1tch, la première.
    let tables: Vec<&str> = page.split("<table>").skip(1).collect();
    assert_eq!(tables.len(), 2, "Comparatif : deux tableaux attendus.");
    for t in tables {
        let ligne = |titre: &str| t.split(&format!("<th scope=\"row\">{titre}</th><td>")).nth(1).unwrap_or_else(|| panic!("Comparatif : ligne « {titre} » absente.")).split("</td>").next().unwrap().to_lowercase();
        assert!(ligne("État").starts_with(&format!("version {v},")), "Comparatif : la colonne sw1tch ne parle pas de la version {v}.");
        let (lit, tout) = (ligne("Lit"), format!("{} {} {}", ligne("Lit"), ligne("Écrit"), ligne("Load balancers")));
        for (module, mots) in VISIBLES.iter().filter(|m| m.0.starts_with("lit_") || m.0 == "adc") {
            for mot in mots.iter().map(|m| m.to_lowercase()).filter(|m| m != "load balancer") {
                assert!(if *module == "adc" && !["haproxy", "nginx", "apache"].contains(&mot.as_str()) { &tout } else { &lit }.contains(&mot), "Comparatif, colonne sw1tch : « {mot} » manque.");
                assert!(formats.contains(&mot), "site/index.html, tableau des formats : « {mot} » manque.");
            }
        }
    }
}

/// Tournures lourdes ou publicitaires, refusées dans tous les textes publics.
const SLOGANS: &[&str] = &[
    " — ", "à l'appui", "a son terrain", "afin de", "au cœur de", "au-delà de", "c'est là que", "clé en main", "crucial", "de surcroît", "en conclusion",
    "en outre", "en résumé", "en toute confiance", "en toute sérénité", "en toute simplicité", "en silence", "fini les", "force est de", "fort de", "il convient de",
    "il est essentiel", "il est important", "incontournable", "n'attendez plus", "n'hésitez pas", "non seulement", "par ailleurs", "ne prouve pas leur absence", "pas une preuve",
    "plongez", "que vous soyez", "révolution", "robuste", "sans effort", "sous la main ?", "tirer parti", "toute aide compte", "tout en garantissant", "un véritable", "une véritable", "vaut de l'or",
];

#[test]
fn pas_de_tournure_lourde() {
    let lire = |f: &str| std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(f)).unwrap().to_lowercase();
    let autres = ["site/comparatif/index.html", "NOUVEAUTES.md", "CONTRIBUTING.md", "docs/installer.md"].map(|f| (f, lire(f)));
    for (nom, texte) in documents().into_iter().chain(autres) {
        for l in texte.lines().filter(|l| !l.starts_with('|')) {
            for s in SLOGANS {
                assert!(!l.contains(s), "{nom} : « {s} » à réécrire plus simplement dans :\n{l}");
            }
        }
    }
}

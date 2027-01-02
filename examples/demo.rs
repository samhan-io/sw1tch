//! Écrit la démo du site : la vraie interface, avec les réponses du programme sur les confs d'exemple.
//!
//!     cargo run --release --example demo -- site/demo/index.html

use std::io::{Read, Write};
use std::net::TcpStream;
use sw1tch::{json::J, serveur};

fn demande(port: u16, methode: &str, chemin: &str, corps: &str) -> String {
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(c, "{methode} {chemin} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{corps}", corps.len()).unwrap();
    let mut s = String::new();
    c.read_to_string(&mut s).unwrap();
    let (tete, corps) = s.split_once("\r\n\r\n").unwrap();
    assert!(tete.starts_with("HTTP/1.1 200 "), "{methode} {chemin} : {corps}");
    corps.into()
}

/// Retouches d'exemple, tirées de la conversion : tous les doublons, et une règle dont la source devient « any ».
/// Chacune seule, puis les deux : la dernière liste est celle que la page charge.
fn retouches(conv: &J) -> Vec<String> {
    let t = |s: &str| J::T(s.into());
    let res = conv.get("res");
    let mut kinds: Vec<&str> = vec![];
    for d in res.get("duplicates").liste() {
        if !kinds.contains(&d.get("kind").texte()) {
            kinds.push(d.get("kind").texte());
        }
    }
    let mut ops = vec![];
    if !kinds.is_empty() {
        ops.push(J::O(vec![("op", t("fusionner-tout")), ("kinds", J::L(kinds.into_iter().map(t).collect()))]).ecrire());
    }
    let ouverte = |l: &J| l.liste().is_empty() || l.liste().iter().any(|x| x.texte() == "any");
    if let Some(r) = res.get("rules").liste().iter().find(|r| r.get("on").vrai() && r.get("pass").vrai() && r.get("locked").texte().is_empty() && !ouverte(r.get("src"))) {
        ops.push(J::O(vec![("op", t("regle")), ("id", t(r.get("id").texte())), ("set", J::O(vec![("src", J::L(vec![t("any")]))]))]).ecrire());
    }
    let mut listes: Vec<String> = ops.iter().map(|o| format!("[{o}]")).collect();
    if ops.len() > 1 {
        listes.push(format!("[{}]", ops.join(",")));
    }
    listes
}

fn main() {
    let sortie = std::env::args().nth(1).expect("chemin du fichier à écrire");
    let l = serveur::ecouter(0).unwrap();
    let p = l.local_addr().unwrap().port();
    std::thread::spawn(|| serveur::servir(l));

    let mut d = vec![format!("\"/api/modeles\":{}", demande(p, "GET", "/api/modeles", ""))];
    for origine in ["sns", "fgt", "pfsense", "opnsense", "panos"] {
        let dir = if origine == "fgt" { "fgt" } else { "sns" };
        let brut = demande(p, "GET", &format!("/api/exemple/{origine}"), "");
        let ex = J::lire(&brut).unwrap();
        let texte = J::T(ex.get("text").texte().into()).ecrire();
        // Les interfaces de l'exemple passent telles quelles, comme depuis la page.
        let ifaces = J::L(ex.get("ifaces").liste().iter().map(|i| {
            J::O(vec![("src", J::T(i.get("src").texte().into())), ("dst", J::T(i.get("dst").texte().into())), ("ip", J::T(i.get("ip").texte().into())), ("wan", J::B(i.get("wan").vrai()))])
        }).collect()).ecrire();
        let q = format!("\"text\":{texte},\"dir\":\"{dir}\",\"ifaces\":{ifaces},\"slot\":9");
        let conv = demande(p, "POST", "/api/convertir", &format!("{{{q}}}"));
        d.push(format!("\"/api/pdf/convertir/{origine}\":{}", demande(p, "POST", "/api/pdf", &format!("{{{q},\"kind\":\"convertir\"}}"))));
        // Les retouches et leur comparaison avec la conversion de départ, pour les deux sources principales.
        if origine == dir {
            let l = retouches(&J::lire(&conv).unwrap()).into_iter().map(|ops| {
                let b = format!("{{{q},\"edits_ops\":{ops}}}");
                let res = demande(p, "POST", "/api/convertir", &b);
                let diff = demande(p, "POST", "/api/comparer", &format!("{{\"a\":{{{q}}},\"b\":{b},\"meme\":false}}"));
                format!("{{\"ops\":{ops},\"res\":{res},\"diff\":{diff}}}")
            });
            d.push(format!("\"/retouches/{origine}\":[{}]", l.collect::<Vec<_>>().join(",")));
        }
        d.push(format!("\"/api/exemple/{origine}\":{brut},\"/api/convertir/{origine}\":{conv}"));
        // FortiGate vers un autre FortiGate, sans modèle ni conf cible.
        if origine == "fgt" {
            d.push(format!("\"/api/fgt-fgt\":{}", demande(p, "POST", "/api/fgt-fgt", &format!("{{\"text\":{texte}}}"))));
            d.push(format!("\"/api/pdf/fgt-fgt/fgt\":{}", demande(p, "POST", "/api/pdf", &format!("{{\"text\":{texte},\"kind\":\"fgt-fgt\"}}"))));
        }
        // Le masquage ne lit pas les fichiers XML.
        if origine != dir {
            continue;
        }
        for prives in [false, true] {
            let m = demande(p, "POST", "/api/masquer", &format!("{{\"files\":[{{\"name\":\"\",\"text\":{texte}}}],\"prives\":{prives}}}"));
            d.push(format!("\"/api/masquer/{dir}/{prives}\":{m}"));
        }
    }
    for ex in ["adc", "adc-nginx", "adc-apache"] {
        let brut = demande(p, "GET", &format!("/api/exemple/{ex}"), "");
        let texte = J::T(J::lire(&brut).unwrap().get("text").texte().into()).ecrire();
        d.push(format!("\"/api/exemple/{ex}\":{brut}"));
        for cible in ["f5", "fortiadc"] {
            let conv = demande(p, "POST", "/api/adc", &format!("{{\"files\":[{{\"name\":\"\",\"text\":{texte}}}],\"target\":\"{cible}\"}}"));
            d.push(format!("\"/api/{ex}/{cible}\":{conv}"));
        }
    }
    let brut = demande(p, "GET", "/api/exemple/apm", "");
    let texte = J::T(J::lire(&brut).unwrap().get("text").texte().into()).ecrire();
    d.push(format!("\"/api/exemple/apm\":{brut},\"/api/apm\":{}", demande(p, "POST", "/api/apm", &format!("{{\"text\":{texte},\"vdom\":\"\"}}"))));
    // Dans une balise script, « < » n'apparaît que dans les textes : on l'écrit autrement.
    let donnees = d.join(",").replace('<', "\\u003c");

    let mut page = include_str!("../ui/index.html").to_string();
    let mut remplace = |a: &str, b: &str| {
        assert_eq!(page.matches(a).count(), 1, "repère absent ou en double : {a}");
        page = page.replace(a, b);
    };
    remplace("connect-src 'self'", "connect-src 'none'");
    remplace("<title>", "<meta name=\"robots\" content=\"noindex\">\n<title>Démo de ");
    remplace("Aucune donnée ne quitte ce PC.", "Démo sur une conf fictive. Rien n'est envoyé.");
    remplace("</style>", &format!("{}</style>", include_str!("demo.css")));
    remplace("</body>", &format!("<script>\nconst DEMO = {{{donnees}}};\n{}</script>\n</body>", include_str!("demo.js")));
    // Les réponses doivent être prêtes avant le premier appel de la page.
    let (avant, apres) = page.split_once("<script>").unwrap();
    let page = format!("{avant}<script>\nwindow.fetch = (chemin, o) => window.reponseDemo(chemin, o);\n</script>\n<script>{apres}");

    if let Some(d) = std::path::Path::new(&sortie).parent() {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(&sortie, &page).unwrap();
    println!("{sortie} : {} Ko", page.len() / 1024);
}

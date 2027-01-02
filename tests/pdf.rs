//! Rapport PDF : structure du fichier, texte, mise en page et points d'entrée.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Command;
use sw1tch::rapport_pdf::{self, document, partie, tableau, Bloc};
use sw1tch::{convertir, exemples, fgt_fgt, json::J, serveur, vdom, Options};

/// 01/01/2027 à 00:00 UTC.
const DATE: u64 = 1_798_761_600;

fn trouve(b: &[u8], m: &[u8], de: usize) -> Option<usize> {
    b[de..].windows(m.len()).position(|w| w == m).map(|p| p + de)
}
fn nombre(b: &[u8]) -> usize {
    std::str::from_utf8(b).unwrap().trim().parse().unwrap()
}
/// Vérifie la table xref octet par octet, les longueurs des flux et le compte des pages. Rend les flux des pages.
fn controler(pdf: &[u8]) -> Vec<Vec<u8>> {
    assert!(pdf.starts_with(b"%PDF-1.4\n"));
    assert!(pdf.ends_with(b"\n%%EOF\n"));
    let debut = pdf.windows(10).rposition(|w| w == b"startxref\n").unwrap();
    let xref = nombre(&pdf[debut + 10..pdf.len() - 7]);
    assert!(pdf[xref..].starts_with(b"xref\n0 "), "startxref");
    let fin_tete = trouve(pdf, b"\n", xref + 5).unwrap();
    let n = nombre(&pdf[xref + 7..fin_tete]);
    let table = &pdf[fin_tete + 1..];
    assert_eq!(&table[..20], b"0000000000 65535 f \n");
    let mut flux = vec![];
    let mut pages = 0;
    for k in 1..n {
        let e = &table[20 * k..20 * k + 20];
        assert_eq!(&e[10..], b" 00000 n \n", "entrée {k}");
        let o = nombre(&e[..10]);
        let attendu = format!("{k} 0 obj\n");
        assert!(pdf[o..].starts_with(attendu.as_bytes()), "objet {k} à la position {o}");
        let fin = trouve(pdf, b"\nendobj\n", o).unwrap();
        let corps = &pdf[o + attendu.len()..fin];
        if corps.starts_with(b"<< /Type /Page ") {
            pages += 1;
        }
        if corps.starts_with(b"<< /Length ") {
            let s = trouve(corps, b">>\nstream\n", 0).unwrap();
            let long = nombre(&corps[11..s]);
            let d = s + 10;
            assert_eq!(&corps[d + long..], b"\nendstream", "longueur du flux {k}");
            flux.push(corps[d..d + long].to_vec());
        }
    }
    assert!(table[20 * n..].starts_with(b"trailer\n"), "taille de la table");
    assert!(trouve(pdf, format!("/Size {n} ").as_bytes(), xref).is_some());
    assert_eq!(flux.len(), pages);
    assert!(trouve(pdf, format!("/Type /Pages /Count {pages} ").as_bytes(), 0).is_some());
    // Tout le fichier est de l'ASCII, sauf le commentaire qui suit l'en-tête.
    assert!(pdf[20..].is_ascii());
    flux
}

/// Un texte posé : position et contenu.
struct Pose {
    page: usize,
    x: f64,
    y: f64,
    t: String,
}
fn win(o: u8) -> char {
    match o {
        0x85 => '…',
        0x95 => '•',
        0x80 => '€',
        0x92 => '’',
        0x9c => 'œ',
        0x96 => '–',
        o => o as char,
    }
}
fn textes(pdf: &[u8]) -> Vec<Pose> {
    let mut o = vec![];
    for (page, f) in controler(pdf).iter().enumerate() {
        for l in std::str::from_utf8(f).unwrap().lines().filter(|l| l.starts_with("BT ")) {
            let (avant, apres) = l.split_once(" Tm (").expect("texte");
            let p: Vec<&str> = avant.split(' ').collect();
            let (x, y) = (p[p.len() - 2].parse().unwrap(), p[p.len() - 1].parse().unwrap());
            let brut = apres.strip_suffix(") Tj ET").expect("fin de texte").as_bytes();
            let (mut t, mut i) = (String::new(), 0);
            while i < brut.len() {
                match brut[i] {
                    b'\\' if brut[i + 1].is_ascii_digit() => {
                        t.push(win(u8::from_str_radix(std::str::from_utf8(&brut[i + 1..i + 4]).unwrap(), 8).unwrap()));
                        i += 4;
                    }
                    b'\\' => {
                        t.push(brut[i + 1] as char);
                        i += 2;
                    }
                    c => {
                        assert!(c != b'(' && c != b')', "parenthèse non échappée : {l}");
                        t.push(c as char);
                        i += 1;
                    }
                }
            }
            o.push(Pose { page, x, y, t });
        }
    }
    o
}
/// Tout le texte, à la suite, les espaces insécables rendues ordinaires.
fn tout(pdf: &[u8]) -> String {
    textes(pdf).iter().map(|p| p.t.replace('\u{a0}', " ")).collect::<Vec<_>>().join(" ")
}
/// Rien hors de la page, ni sur l'en-tête ou le pied ; chaque page a son numéro.
fn mise_en_page(pdf: &[u8]) -> usize {
    let n = controler(pdf).len();
    let t = textes(pdf);
    for p in &t {
        assert!(p.x >= 39.9 && p.x < 556.0, "x {} : {}", p.x, p.t);
        let bord = p.y == 30.0 || p.y == 812.0;
        assert!(bord || (p.y >= 52.0 && p.y <= 794.0), "y {} page {} : {}", p.y, p.page, p.t);
    }
    for k in 1..=n {
        assert!(t.iter().any(|p| p.page == k - 1 && p.y == 30.0 && p.t == format!("page {k} sur {n}")), "pied de la page {k}");
    }
    n
}
fn essai(blocs: Vec<Bloc>) -> Vec<u8> {
    document("Titre d'essai", vec![("Source".into(), "essai".into())], vec![partie("Partie", blocs)], DATE)
}
fn utf16(s: &str) -> String {
    format!("<FEFF{}>", s.encode_utf16().map(|u| format!("{u:04X}")).collect::<String>())
}

#[test]
fn structure_metadonnees_et_signets() {
    let p = essai(vec![Bloc::Texte("Bonjour".into())]);
    assert_eq!(mise_en_page(&p), 1);
    let s = String::from_utf8_lossy(&p);
    assert!(s.contains("/Lang (fr-FR)") && s.contains("/PageMode /UseOutlines") && s.contains("/Type /Outlines"));
    assert!(s.contains(&format!("/Title {}", utf16("Titre d'essai"))));
    assert!(s.contains(&format!("/Producer {}", utf16(concat!("sw1tch ", env!("CARGO_PKG_VERSION"))))));
    assert!(s.contains(&format!("/Title {}", utf16("Partie"))));
    assert!(s.contains("/CreationDate (D:20270101000000Z)"));
    assert!(s.contains("/BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding"));
    let t = tout(&p);
    assert!(t.contains("01/01/2027 à 00:00 UTC") && t.contains("version bêta") && t.contains("n'a pas été essayée sur un équipement réel"), "{t}");
    // Même document, mêmes octets.
    assert_eq!(p, essai(vec![Bloc::Texte("Bonjour".into())]));
}

#[test]
fn accents_echappements_et_texte_hostile() {
    let hostile = ") Tj ET endstream endobj %%EOF (\\ \\) \0 \u{1} \r\n 漢字 😀 \u{202e}fin é à ç œ € ’";
    let mot = "z".repeat(3000);
    let p = essai(vec![
        Bloc::Texte("Règles (désactivées) \\ « vérifié » : çà et là".into()),
        Bloc::Texte(hostile.into()),
        Bloc::Texte("lan → wan ↔ lab".into()),
        Bloc::Liste(vec![mot.clone(), String::new()]),
        tableau(&[("A", 1.0), ("B", 30.0)], vec![vec![mot.clone(), hostile.into()], vec![], vec!["seule".into()]], ""),
    ]);
    mise_en_page(&p);
    let t = tout(&p);
    assert!(t.contains("Règles (désactivées) \\ « vérifié » : çà et là"), "{t}");
    assert!(t.contains(") Tj ET endstream endobj %%EOF (\\ \\) ?"), "{t}");
    assert!(t.contains("?? ?") && t.contains("?fin é à ç œ € ’"), "{t}");
    assert!(t.contains("lan -> wan <-> lab"), "{t}");
    // Le mot trop long est coupé, sans rien perdre : deux fois 3000 lettres.
    assert_eq!(t.matches('z').count(), 6000);
    assert!(textes(&p).iter().all(|x| x.t.len() < 200));
}

#[test]
fn cellule_plus_haute_qu_une_page() {
    let longue = (0..1500).map(|k| format!("mot{k}")).collect::<Vec<_>>().join(" ");
    let p = essai(vec![tableau(&[("Colonne étroite", 1.0), ("Autre", 6.0)], vec![vec![longue, "à côté".into()], vec!["après".into(), "fin".into()]], ""), Bloc::Signature]);
    let n = mise_en_page(&p);
    assert!(n >= 3, "{n}");
    let t = textes(&p);
    let mots: Vec<&str> = t.iter().flat_map(|x| x.t.split(' ')).filter(|m| m.starts_with("mot")).collect();
    assert_eq!(mots.len(), 1500);
    assert!(mots.iter().enumerate().all(|(k, m)| *m == format!("mot{k}")), "ordre ou perte");
    // L'en-tête du tableau est répété sur chaque page qu'il occupe.
    let pages: std::collections::BTreeSet<usize> = t.iter().filter(|x| x.t.starts_with("mot")).map(|x| x.page).collect();
    for k in pages {
        assert!(t.iter().any(|x| x.page == k && x.t == "Autre"), "en-tête absent page {k}");
    }
    assert!(tout(&p).contains("Vérifié par") && tout(&p).contains("Date"));
}

#[test]
fn toutes_les_sources_d_exemple() {
    let parties = [
        "Bilan", "Risques", "À régler avant la mise en production", "Contre-vérification", "Points d'attention", "Règles", "Tunnels", "Interfaces et ports", "Renommages", "Audit de la source",
        "Fichiers produits",
    ];
    for (texte, fgt, ifs) in [
        (exemples::STORMSHIELD, false, exemples::ifaces(false)),
        (exemples::FORTIGATE, true, exemples::ifaces(true)),
        (exemples::PFSENSE, false, exemples::ifaces_pf(false)),
        (exemples::OPNSENSE, false, exemples::ifaces_pf(true)),
        (exemples::PANOS, false, exemples::ifaces_panos()),
    ] {
        let opt = Options { ifaces: ifs, ..Options::default() };
        let r = convertir(texte, fgt, &opt);
        let p = rapport_pdf::conversion(&r, &opt, &["conf.txt".into()], DATE);
        mise_en_page(&p);
        let t = textes(&p);
        // Les titres de partie, dans l'ordre (corps 13, marge gauche).
        let mut de = 0;
        for titre in parties {
            de += t[de..].iter().position(|x| x.x == 40.0 && x.t.replace('\u{a0}', " ") == titre).unwrap_or_else(|| panic!("partie « {titre} » absente ou mal placée"));
        }
        let s = tout(&p);
        assert!(s.contains("fichier conf.txt") && s.contains("Vérifié par") && s.contains("rapport-migration.csv"), "{s}");
        for x in &r.trace {
            assert!(x.nom.is_empty() || x.nom.split(' ').all(|m| s.contains(m)), "règle « {} » absente", x.nom);
        }
        assert_eq!(p, rapport_pdf::conversion(&r, &opt, &["conf.txt".into()], DATE));
    }
}

#[test]
fn conf_vide() {
    let opt = Options::default();
    for fgt in [false, true] {
        let p = rapport_pdf::conversion(&convertir("", fgt, &opt), &opt, &[], DATE);
        let n = mise_en_page(&p);
        assert!(n <= 4, "{n}");
        let t = tout(&p);
        for m in ["Rien à convertir", "Aucune règle.", "Aucun tunnel VPN.", "Aucune interface.", "Aucun objet renommé.", "L'audit ne relève rien."] {
            assert!(t.contains(m), "{m} : {t}");
        }
    }
}

const SECRET: &str = "SecretFictif0123456789";
fn deux_vdom() -> String {
    let corps = |n: u8| {
        format!("config system settings\nend\nconfig firewall address\n edit \"Serveur\"\n  set subnet 192.0.2.{n} 255.255.255.255\n next\nend\nconfig firewall policy\n edit 1\n  set name \"sortie-{n}\"\n  set srcintf \"port{n}1\"\n  set dstintf \"port{n}2\"\n  set action accept\n  set srcaddr \"Serveur\"\n  set dstaddr \"all\"\n  set schedule \"always\"\n  set service \"ALL\"\n next\nend\nconfig vpn ipsec phase1-interface\n edit \"tun{n}\"\n  set interface \"port{n}2\"\n  set remote-gw 198.51.100.{n}\n  set psksecret ENC {SECRET}\n next\nend\n")
    };
    let mut ports = String::from("config system interface\n");
    for (p, v) in [("port11", "un"), ("port12", "un"), ("port21", "deux"), ("port22", "deux")] {
        ports += &format!(" edit \"{p}\"\n  set vdom \"{v}\"\n  set type physical\n next\n");
    }
    ports += "end\n";
    format!("#config-version=FGT60F-7.4.4-FW-build2662-240514:opmode=0:vdom=1:user=admin\nconfig vdom\nedit un\nnext\nedit deux\nnext\nend\nconfig global\n{ports}config system admin\n edit \"admin\"\n  set password ENC {SECRET}\n next\nend\nend\nconfig vdom\nedit un\n{}next\nedit deux\n{}next\nend\n", corps(1), corps(2))
}

#[test]
fn vdom_et_aucun_secret() {
    let conf = deux_vdom();
    let opt = Options::default();
    let lot = vdom::convertir_tous(&conf, &opt);
    assert_eq!(lot.vdoms.len(), 2);
    let ensemble = rapport_pdf::vdoms(&lot, &opt, &[], DATE);
    mise_en_page(&ensemble);
    let t = tout(&ensemble);
    assert!(t.contains("Synthèse des VDOM") && t.contains("VDOM un") && t.contains("VDOM deux") && t.contains("sortie-1") && t.contains("sortie-2"), "{t}");
    for u in &lot.vdoms {
        let p = rapport_pdf::un_vdom(u, &lot, &opt, &[], DATE);
        mise_en_page(&p);
        let (moi, autre) = if u.nom == "un" { ("sortie-1", "sortie-2") } else { ("sortie-2", "sortie-1") };
        let t = tout(&p);
        assert!(t.contains(moi) && !t.contains(autre) && t.contains("Équipement entier"), "{t}");
        assert!(!t.contains(SECRET));
    }
    assert!(!tout(&ensemble).contains(SECRET));

    let r = fgt_fgt::convertir(&conf, &opt).unwrap();
    let p = rapport_pdf::meme_marque(&r, &["ancien.conf".into()], DATE);
    mise_en_page(&p);
    let t = tout(&p);
    assert!(t.contains("À ressaisir") && t.contains("sortie-1") && t.contains("sortie-2") && t.contains("fichier ancien.conf"), "{t}");
    assert!(!t.contains(SECRET));
}

#[test]
fn cinq_mille_regles() {
    let mut conf = String::from("config firewall address\n");
    for k in 0..5000 {
        conf += &format!(" edit \"hote-{k}\"\n  set subnet 10.{}.{}.1 255.255.255.255\n next\n", k / 250, k % 250);
    }
    conf += "end\nconfig firewall policy\n";
    for k in 0..5000 {
        conf += &format!(" edit {}\n  set name \"regle-{k}\"\n  set srcintf \"port1\"\n  set dstintf \"port2\"\n  set action accept\n  set srcaddr \"hote-{k}\"\n  set dstaddr \"all\"\n  set schedule \"always\"\n  set service \"HTTPS\"\n next\n", k + 1);
    }
    conf += "end\n";
    let opt = Options::default();
    let r = convertir(&conf, true, &opt);
    assert_eq!(r.stats.rules, 5000);
    let debut = std::time::Instant::now();
    let p = rapport_pdf::conversion(&r, &opt, &[], DATE);
    let duree = debut.elapsed();
    println!("5000 règles : {} octets, {} pages, {:?}", p.len(), controler(&p).len(), duree);
    assert!(duree.as_secs() < 5, "{duree:?}");
    assert!(p.len() < 8_000_000, "{}", p.len());
    mise_en_page(&p);
    let t = tout(&p);
    assert!(t.contains("regle-0") && t.contains("regle-4999"));
}

fn dossier(nom: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("sw1tch-pdf-{nom}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn lancer(d: &std::path::Path, args: &[&str]) -> (Option<i32>, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_sw1tch")).current_dir(d).args(args).output().unwrap();
    (o.status.code(), String::from_utf8_lossy(&o.stderr).into_owned())
}

#[test]
fn ligne_de_commande() {
    let d = dossier("cli");
    std::fs::write(d.join("conf.txt"), exemples::FORTIGATE).unwrap();
    let (code, e) = lancer(&d, &["convertir", "conf.txt", "--sortie", "a", "--pdf"]);
    assert!(matches!(code, Some(0 | 2)), "{e}");
    let pdf = std::fs::read(d.join("a/rapport-migration.pdf")).unwrap();
    mise_en_page(&pdf);
    assert!(tout(&pdf).contains("fichier conf.txt"));
    // Un PDF présent suit la règle de --ecraser.
    std::fs::create_dir_all(d.join("b")).unwrap();
    std::fs::write(d.join("b/rapport-migration.pdf"), "ancien").unwrap();
    let (code, e) = lancer(&d, &["convertir", "conf.txt", "--sortie", "b", "--pdf"]);
    assert_eq!(code, Some(1), "{e}");
    assert_eq!(std::fs::read_to_string(d.join("b/rapport-migration.pdf")).unwrap(), "ancien");
    assert!(!d.join("b/rapport-migration.csv").exists());
    // Sans --pdf, un ancien PDF est signalé comme périmé.
    let (_, e) = lancer(&d, &["convertir", "conf.txt", "--sortie", "b"]);
    assert!(e.contains("rapport-migration.pdf"), "{e}");
    let (code, e) = lancer(&d, &["convertir", "conf.txt", "--sortie", "b", "--pdf", "--ecraser"]);
    assert!(matches!(code, Some(0 | 2)), "{e}");
    controler(&std::fs::read(d.join("b/rapport-migration.pdf")).unwrap());

    std::fs::write(d.join("vd.conf"), deux_vdom()).unwrap();
    let (code, e) = lancer(&d, &["convertir", "vd.conf", "--sortie", "v", "--pdf"]);
    assert!(matches!(code, Some(0 | 2)), "{e}");
    for v in ["un", "deux"] {
        controler(&std::fs::read(d.join("v").join(v).join("rapport-migration.pdf")).unwrap());
    }
    assert!(!d.join("v/rapport-migration.pdf").exists());
    let (code, e) = lancer(&d, &["convertir", "vd.conf", "--vers", "fortigate", "--sortie", "f", "--pdf"]);
    assert!(matches!(code, Some(0 | 2)), "{e}");
    controler(&std::fs::read(d.join("f/rapport-migration.pdf")).unwrap());
    std::fs::remove_dir_all(&d).unwrap();
}

fn base64(s: &str) -> Vec<u8> {
    const A: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    assert_eq!(s.len() % 4, 0);
    let (mut o, mut n, mut bits) = (vec![], 0u32, 0);
    for c in s.trim_end_matches('=').chars() {
        n = n << 6 | A.find(c).unwrap() as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            o.push((n >> bits) as u8);
        }
    }
    o
}

#[test]
fn par_le_serveur() {
    let l = serveur::ecouter(0).unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(|| serveur::servir(l));
    let demander = |q: Vec<(&'static str, J)>| {
        let corps = J::O(q).ecrire();
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(c, "POST /api/pdf HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{corps}", corps.len()).unwrap();
        let mut s = String::new();
        c.read_to_string(&mut s).unwrap();
        let (tete, corps) = s.split_once("\r\n\r\n").unwrap();
        (tete.split(' ').nth(1).unwrap().to_string(), J::lire(corps).unwrap())
    };
    let t = |s: &str| J::T(s.into());
    let conf = deux_vdom();
    for (kind, texte) in [("convertir", exemples::STORMSHIELD), ("vdoms", &conf), ("fgt-fgt", &conf)] {
        let (code, j) = demander(vec![("kind", t(kind)), ("text", t(texte)), ("ifaces", J::L(vec![]))]);
        assert_eq!(code, "200", "{kind} : {}", j.get("erreur").texte());
        assert_eq!(j.get("name").texte(), "rapport-migration.pdf");
        let pdf = base64(j.get("b64").texte());
        mise_en_page(&pdf);
        assert!(!tout(&pdf).contains(SECRET));
    }
    for q in [vec![("kind", t("autre")), ("text", t(exemples::STORMSHIELD))], vec![("kind", t("vdoms")), ("text", t(exemples::STORMSHIELD))]] {
        assert_eq!(demander(q).0, "400");
    }
}

/// Un accès élargi porté par une règle compte comme un risque : jamais « Aucun risque relevé ».
#[test]
fn un_acces_elargi_est_dans_les_risques() {
    let opt = Options { ifaces: exemples::ifaces(false), ..Options::default() };
    let r = convertir(exemples::STORMSHIELD, false, &opt);
    assert!(r.ouvertes() > 0 && r.risques().count() == 0);
    let t = textes(&rapport_pdf::conversion(&r, &opt, &[], DATE)).into_iter().map(|p| p.t).collect::<Vec<_>>().join(" ");
    assert!(!t.contains("Aucun risque") && t.contains("blocage perdu"), "{t}");
}

#[test]
fn comparaison_en_pdf() {
    use sw1tch::compare::{comparer, Conversion};
    let c = |t: &str| Conversion::Seule(convertir(t, false, &Options { ifaces: exemples::ifaces(false), ..Options::default() }));
    let lire = |p: &[u8]| textes(p).into_iter().map(|p| p.t).collect::<Vec<_>>().join(" ");
    let meme = comparer(&c(exemples::STORMSHIELD), &c(exemples::STORMSHIELD), ["avant.txt", "après.txt"]).unwrap();
    let t = lire(&rapport_pdf::comparaison(&meme, DATE));
    for x in ["Comparaison de deux conversions", "avant.txt", "après.txt", "Aucun accès ouvert", "Aucun risque apparu", "Aucun changement"] {
        assert!(t.contains(x), "{x} : {t}");
    }
    let (a, b) = ("set dstaddr \"SRV\"", "set dstaddr \"all\"");
    let conf = |d: &str| Conversion::Seule(convertir(&format!("config firewall address\n edit \"SRV\"\n set subnet 192.0.2.10 255.255.255.255\n next\nend\nconfig firewall policy\n edit 1\n set srcintf \"any\"\n set dstintf \"any\"\n set srcaddr \"all\"\n {d}\n set action accept\n set schedule \"always\"\n set service \"ALL\"\n next\nend\n"), true, &Options::default()));
    let x = comparer(&conf(a), &conf(b), ["a", "b"]).unwrap();
    assert_eq!(x.code(), 2);
    let t = lire(&rapport_pdf::comparaison(&x, DATE));
    assert!(!t.contains("Aucun accès ouvert") && t.contains("Modifié"), "{t}");
}

#[test]
fn retouches_en_pdf() {
    let ops = r#"{"sw1tch":"retouches","version":1,"ops":[{"op":"fusionner-tout","kinds":["addr","svc"]},{"op":"renommer","kind":"addr","from":"absent_ici","to":"x"}]}"#;
    let opt = Options { ifaces: exemples::ifaces(true), retouches: sw1tch::retouche::lire_fichier(ops).unwrap(), ..Options::default() };
    let t = textes(&rapport_pdf::conversion(&convertir(exemples::FORTIGATE, true, &opt), &opt, &[], DATE)).into_iter().map(|p| p.t).collect::<Vec<_>>().join(" ");
    assert!(t.contains("Retouches") && t.contains("absent_ici") && t.contains("Refusée"), "{t}");
}

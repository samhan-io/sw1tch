//! Le serveur local ne répond qu'à sa propre page.

use sw1tch::{json::J, serveur};
use std::io::{Read, Write};
use std::net::TcpStream;

fn demande(port: u16, tete: &str, corps: &str) -> String {
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(c, "{tete}\r\nContent-Length: {}\r\n\r\n{corps}", corps.len()).unwrap();
    let mut s = String::new();
    c.read_to_string(&mut s).unwrap();
    s
}

#[test]
fn acces() {
    let l = serveur::ecouter(0).unwrap();
    assert!(l.local_addr().unwrap().ip().is_loopback());
    let p = l.local_addr().unwrap().port();
    std::thread::spawn(|| serveur::servir(l));
    let ici = format!("Host: 127.0.0.1:{p}");
    let post = "POST /api/convertir HTTP/1.1";
    let genre = "Content-Type: application/json";
    let conf = r#"{"text":"service,x,tcp,8080,,\"é\"\n","dir":"fgt","ifaces":[],"slot":9}"#;

    assert!(demande(p, &format!("GET / HTTP/1.1\r\n{ici}"), "").contains("<title>sw1tch"));
    let r = demande(p, &format!("{post}\r\n{ici}\r\n{genre}\r\nOrigin: http://127.0.0.1:{p}"), conf);
    let j = J::lire(r.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(j.get("dir").texte(), "sns");

    // Autre site, autre nom d'hôte, formulaire simple, demande illisible.
    for (tete, code) in [
        (format!("{post}\r\n{ici}\r\n{genre}\r\nOrigin: https://example.com"), 403),
        (format!("GET / HTTP/1.1\r\nHost: example.com:{p}"), 403),
        ("GET / HTTP/1.1".into(), 403),
        (format!("{post}\r\n{ici}\r\nContent-Type: text/plain"), 400),
        (format!("GET /Cargo.toml HTTP/1.1\r\n{ici}"), 404),
    ] {
        assert!(demande(p, &tete, conf).starts_with(&format!("HTTP/1.1 {code} ")), "{tete}");
    }
    assert!(demande(p, &format!("{post}\r\n{ici}\r\n{genre}"), "{\"text\":").starts_with("HTTP/1.1 400 "));
}

/// Un refus doit arriver même quand le corps de la demande n'a pas été lu.
#[test]
fn refus_toujours_lisible() {
    let l = serveur::ecouter(0).unwrap();
    let p = l.local_addr().unwrap().port();
    std::thread::spawn(|| serveur::servir(l));
    let gros = "x".repeat(8_000_000);
    for _ in 0..5 {
        let r = demande(p, &format!("POST /api/convertir HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nOrigin: https://example.com"), &gros);
        assert!(r.starts_with("HTTP/1.1 403 ") && r.contains("Origine refusée."), "{r}");
    }
}

#[test]
fn json_aller_retour() {
    let s = "a\"\\\n\t\u{1}é😀";
    assert_eq!(J::lire(&J::T(s.into()).ecrire()).unwrap().texte(), s);
    assert_eq!(J::lire(r#""\ud83d\ude00\u00e9""#).unwrap().texte(), "😀é");
    for x in ["", "{", "[1,]", "\"a", "\"\\u12", "tru", "1 2", "{\"a\" 1}"] {
        assert!(J::lire(x).is_none(), "{x}");
    }
    assert!(J::lire(&"[".repeat(100_000)).is_none());
}

#[test]
fn masquage() {
    let l = serveur::ecouter(0).unwrap();
    let p = l.local_addr().unwrap().port();
    std::thread::spawn(|| serveur::servir(l));
    let ici = format!("Host: 127.0.0.1:{p}");
    let post = "POST /api/masquer HTTP/1.1";
    let genre = "Content-Type: application/json";
    let fgt = "config system admin\n edit \"chef-dupont\"\n  set password ENC SecretFictif0123456789\n next\nend\nconfig firewall address\n edit \"srv-dupont\"\n  set subnet 11.22.33.44 255.255.255.255\n next\nend\n";
    let fichier = |n: &str, t: &str| J::O(vec![("name", J::T(n.into())), ("text", J::T(t.into()))]);
    let demander = |f: Vec<J>| {
        let q = J::O(vec![("files", J::L(f)), ("prives", J::B(false))]).ecrire();
        let r = demande(p, &format!("{post}\r\n{ici}\r\n{genre}"), &q);
        for x in ["SecretFictif0123456789", "Client-Dupont", "secretdanslenom"] {
            assert!(!r.contains(x), "{x} : {r}");
        }
        r
    };
    let corps = |r: &str| J::lire(r.split("\r\n\r\n").nth(1).unwrap()).unwrap();

    let r = demander(vec![fichier("Client-Dupont.conf", fgt), fichier("Client-Dupont.secretdanslenom", fgt)]);
    assert!(r.starts_with("HTTP/1.1 200 "), "{r}");
    let j = corps(&r);
    let noms: Vec<&str> = j.get("copies").liste().iter().map(|c| c.get("name").texte()).collect();
    assert_eq!(noms, ["masque-1.conf", "masque-2.txt"]);
    assert!(j.get("refus").liste().is_empty());
    for c in j.get("copies").liste() {
        assert!(!c.get("text").texte().contains("dupont") && !c.get("text").texte().contains("11.22.33.44"));
    }
    assert!(j.get("summary").liste()[0].texte().starts_with("Retirés : "));
    assert_eq!(j.get("table").get("name").texte(), "table-A-NE-PAS-PARTAGER.csv");
    assert!(j.get("table").get("text").texte().contains("11.22.33.44"));

    // Refus : lignes et motifs, mais ni copie ni table.
    let autre = "CONFIG OBJECT HOST NEW name=srv-dupont ip=11.22.33.44\n";
    let r = demander(vec![fichier("Client-Dupont.conf", fgt), fichier("Client-Dupont.txt", autre)]);
    let j = corps(&r);
    assert!(matches!(j.get("refus").liste()[0].get("file"), J::N(n) if *n == 2.0), "{r}");
    assert!(j.get("copies").liste().is_empty() && j.get("table").get("text").texte().is_empty());
    assert!(!r.contains("11.22.33.44") && !r.contains("srv-dupont"), "{r}");

    assert!(demander(vec![]).starts_with("HTTP/1.1 400 "));
    let q = r#"{"files":[{"name":"a.conf","text":"x"}]}"#;
    for (tete, code) in [
        (format!("{post}\r\n{ici}\r\n{genre}\r\nOrigin: https://example.com"), 403),
        (format!("{post}\r\nHost: example.com:{p}\r\n{genre}"), 403),
        (format!("{post}\r\n{ici}\r\nContent-Type: text/plain"), 400),
        (format!("GET /api/masquer HTTP/1.1\r\n{ici}"), 404),
    ] {
        assert!(demande(p, &tete, q).starts_with(&format!("HTTP/1.1 {code} ")), "{tete}");
    }
    // Trop volumineux : refusé sur la taille annoncée, sans rien lire.
    let mut c = TcpStream::connect(("127.0.0.1", p)).unwrap();
    write!(c, "{post}\r\n{ici}\r\n{genre}\r\nContent-Length: 200000001\r\n\r\n").unwrap();
    let mut s = String::new();
    c.read_to_string(&mut s).unwrap();
    assert!(s.starts_with("HTTP/1.1 413 "), "{s}");
}

#[test]
fn load_balancer() {
    let l = serveur::ecouter(0).unwrap();
    let p = l.local_addr().unwrap().port();
    std::thread::spawn(|| serveur::servir(l));
    let ici = format!("Host: 127.0.0.1:{p}");
    let genre = "Content-Type: application/json";
    let demander = |chemin: &str, champs: Vec<(&'static str, J)>| demande(p, &format!("POST {chemin} HTTP/1.1\r\n{ici}\r\n{genre}"), &J::O(champs).ecrire());
    let lb = |texte: &str, cible: &str| demander("/api/adc", vec![("text", J::T(texte.into())), ("target", J::T(cible.into()))]);
    let corps = |r: &str| J::lire(r.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let ex = sw1tch::adc::EXEMPLE_HAPROXY;

    let r = demande(p, &format!("GET /api/exemple/adc HTTP/1.1\r\n{ici}"), "");
    assert_eq!(corps(&r).get("text").texte(), ex);
    // Chaque source du menu a son exemple, reconnu, et dont toutes les interfaces du tableau existent.
    for (o, nom) in [("pfsense", "pfSense"), ("opnsense", "OPNsense")] {
        let e = corps(&demande(p, &format!("GET /api/exemple/{o} HTTP/1.1\r\n{ici}"), ""));
        let champ = |i: &J, k: &'static str| (k, J::T(i.get(k).texte().into()));
        let l = e.get("ifaces").liste().iter().map(|i| J::O(vec![champ(i, "src"), champ(i, "dst"), champ(i, "ip"), ("wan", J::B(i.get("wan").vrai()))])).collect();
        let r = demander("/api/convertir", vec![("text", J::T(e.get("text").texte().into())), ("dir", J::T("sns".into())), ("ifaces", J::L(l))]);
        assert!(r.starts_with("HTTP/1.1 200 "), "{r}");
        let j = corps(&r);
        assert_eq!(j.get("source").texte(), nom);
        let vues: Vec<(String, String)> = j.get("res").get("ifaces").liste().iter().map(|i| (i.get("src").texte().to_string(), i.get("dst").texte().to_string())).collect();
        assert!(j.get("res").get("ifaces").liste().iter().all(|i| i.get("flags").liste().is_empty()), "{nom} : port cible à corriger dans l'exemple");
        for i in e.get("ifaces").liste() {
            assert!(vues.contains(&(i.get("src").texte().to_string(), i.get("dst").texte().to_string())), "{nom} : {vues:?}");
        }
    }
    for (cible, c) in [("f5", sw1tch::adc::Cible::F5), ("fortiadc", sw1tch::adc::Cible::FortiAdc)] {
        let r = lb(ex, cible);
        assert!(r.starts_with("HTTP/1.1 200 "), "{r}");
        let (j, attendu) = (corps(&r), sw1tch::adc::convertir(ex, c).unwrap());
        assert_eq!(j.get("source").texte(), "HAProxy");
        assert_eq!(j.get("file").get("text").texte(), attendu.fichier.texte);
        assert_eq!(j.get("report").get("text").texte(), attendu.rapport());
        assert_eq!(j.get("alert").texte(), attendu.alerte());
        assert_eq!(j.get("todo").liste().len(), attendu.a_regler().len());
        assert!(!j.get("rows").liste().is_empty());
    }

    // Accès élargi et trafic bloqué : en tête, et marqués.
    let risque = "defaults\n mode http\nfrontend f\n bind 192.0.2.1:80\n acl liste src -f /etc/liste\n http-request deny if !liste\n http-request auth unless { http_auth(comptes) }\n default_backend b\nbackend b\n server s 192.0.2.2:80\nuserlist comptes\n user a password $6$SecretFictif\n";
    let r = lb(risque, "f5");
    assert!(r.starts_with("HTTP/1.1 200 ") && !r.contains("SecretFictif"), "{r}");
    let j = corps(&r);
    for x in ["blocked", "widened"] {
        assert!(matches!(j.get("stats").get(x), J::N(n) if *n > 0.0), "{x} : {r}");
    }
    assert_eq!(j.get("todo").liste()[0].get("effect").texte(), sw1tch::adc::modele::BLOQUE);

    // Chaque écran renvoie vers l'autre.
    let r = lb(sw1tch::exemples::FORTIGATE, "f5");
    assert!(r.starts_with("HTTP/1.1 400 ") && r.contains("Conf source"), "{r}");
    let r = lb(sw1tch::exemples::STORMSHIELD, "fortiadc");
    assert!(r.starts_with("HTTP/1.1 400 ") && r.contains("Stormshield"), "{r}");
    let r = demander("/api/convertir", vec![("text", J::T(ex.into())), ("dir", J::T("fgt".into()))]);
    assert!(r.starts_with("HTTP/1.1 400 ") && r.contains("Load balancer"), "{r}");

    for (texte, cible) in [("", "f5"), ("bonjour", "f5"), (ex, "autre")] {
        assert!(lb(texte, cible).starts_with("HTTP/1.1 400 "), "{texte}/{cible}");
    }
    let q = r#"{"text":"x","target":"f5"}"#;
    let post = "POST /api/adc HTTP/1.1";
    for (tete, code) in [
        (format!("{post}\r\n{ici}\r\n{genre}\r\nOrigin: https://example.com"), 403),
        (format!("{post}\r\nHost: example.com:{p}\r\n{genre}"), 403),
        (format!("{post}\r\n{ici}\r\nContent-Type: text/plain"), 400),
        (format!("GET /api/adc HTTP/1.1\r\n{ici}"), 404),
    ] {
        assert!(demande(p, &tete, q).starts_with(&format!("HTTP/1.1 {code} ")), "{tete}");
    }
    let mut c = TcpStream::connect(("127.0.0.1", p)).unwrap();
    write!(c, "{post}\r\n{ici}\r\n{genre}\r\nContent-Length: 200000001\r\n\r\n").unwrap();
    let mut s = String::new();
    c.read_to_string(&mut s).unwrap();
    assert!(s.starts_with("HTTP/1.1 413 "), "{s}");
}

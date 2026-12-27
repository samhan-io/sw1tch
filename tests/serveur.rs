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

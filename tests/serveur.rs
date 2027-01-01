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
    for (o, nom) in [("pfsense", "pfSense"), ("opnsense", "OPNsense"), ("panos", "Palo Alto")] {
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

#[test]
fn load_balancer_fichiers() {
    let l = serveur::ecouter(0).unwrap();
    let p = l.local_addr().unwrap().port();
    std::thread::spawn(|| serveur::servir(l));
    let t = |s: &str| J::T(s.into());
    let poster = |chemin: &str, champs: Vec<(&'static str, J)>| {
        let r = demande(p, &format!("POST {chemin} HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Type: application/json"), &J::O(champs).ecrire());
        (r.starts_with("HTTP/1.1 200 "), J::lire(r.split("\r\n\r\n").nth(1).unwrap()).unwrap())
    };
    let lb = |f: &[(&str, &str)]| poster("/api/adc", vec![("files", J::L(f.iter().map(|(n, x)| J::O(vec![("name", t(n)), ("text", t(x))])).collect())), ("target", t("f5"))]);
    use sw1tch::adc::{convertir_fichiers, Cible, EXEMPLE_APACHE, EXEMPLE_HAPROXY, EXEMPLE_NGINX};

    // Les trois exemples : servis, reconnus et nommés ; l'écran du pare-feu renvoie vers le bon écran.
    for (id, source, texte) in [("adc", "HAProxy", EXEMPLE_HAPROXY), ("adc-nginx", "nginx", EXEMPLE_NGINX), ("adc-apache", "Apache", EXEMPLE_APACHE)] {
        let r = demande(p, &format!("GET /api/exemple/{id} HTTP/1.1\r\nHost: 127.0.0.1:{p}"), "");
        assert_eq!(J::lire(r.split("\r\n\r\n").nth(1).unwrap()).unwrap().get("text").texte(), texte);
        let (ok, j) = lb(&[("", texte)]);
        assert!(ok && j.get("source").texte() == source, "{}", j.ecrire());
        // Un texte collé passe aussi sans nom de fichier.
        assert!(poster("/api/adc", vec![("text", t(texte)), ("target", t("f5"))]).0);
        for dir in ["sns", "fgt"] {
            let (ok, j) = poster("/api/convertir", vec![("text", t(texte)), ("dir", t(dir))]);
            assert!(!ok && j.get("erreur").texte().contains(source) && j.get("erreur").texte().contains("« Load balancer »"), "{}", j.ecrire());
        }
    }

    // Une conf nginx et le fichier qu'elle inclut : même résultat que la bibliothèque, chaque fichier sous son nom.
    let (principal, site) = ("events {}\nhttp {\n  include conf.d/site.conf;\n}\n", "server {\n  listen 192.0.2.1:80;\n  server_name www.example.com;\n  location / {\n    proxy_pass http://198.51.100.1:8080;\n  }\n}\n");
    let (ok, j) = lb(&[("nginx.conf", principal), ("site.conf", site)]);
    let attendu = convertir_fichiers(&[("nginx.conf".into(), principal.into()), ("site.conf".into(), site.into())], Cible::F5).unwrap();
    assert!(ok, "{}", j.ecrire());
    assert_eq!(j.get("file").get("text").texte(), attendu.fichier.texte);
    assert!(matches!(j.get("files"), J::N(n) if *n == 2.0) && j.get("source").texte() == "nginx");
    assert!(attendu.fichier.texte.contains("198.51.100.1") && j.get("rows").liste().iter().any(|r| r.get("from").texte().contains("site.conf")), "{}", j.ecrire());

    // Refus clairs.
    for (f, mot) in [
        (&[("a.cfg", EXEMPLE_HAPROXY), ("b.cfg", EXEMPLE_HAPROXY)][..], "un seul fichier à la fois"),
        (&[("a.cfg", EXEMPLE_HAPROXY), ("nginx.conf", EXEMPLE_NGINX)][..], "ambiguë"),
        (&[("a", "bonjour"), ("b", "bonsoir")][..], "HAProxy, nginx, Apache"),
        (&[("a", "bonjour"), ("b", sw1tch::exemples::FORTIGATE)][..], "« Conf source »"),
        (&[("a", "")][..], "non reconnue"),
    ] {
        let (ok, j) = lb(f);
        assert!(!ok && j.get("erreur").texte().contains(mot), "{mot} : {}", j.ecrire());
    }
    let (ok, j) = poster("/api/convertir", vec![("text", t(&format!("{EXEMPLE_HAPROXY}\n{EXEMPLE_NGINX}"))), ("dir", t("sns"))]);
    assert!(!ok && j.get("erreur").texte().contains("« Load balancer »"), "{}", j.ecrire());
}

/// Conf FortiGate inventée : un VDOM par nom, chacun avec son interface, son objet et sa règle vers Internet.
fn conf_vdom(noms: &[&str]) -> String {
    let cite = |n: &str| n.replace('\\', "\\\\").replace('"', "\\\"");
    let mut s = String::from("config vdom\n");
    noms.iter().for_each(|n| s += &format!("edit \"{}\"\nnext\n", cite(n)));
    s += "end\nconfig global\nconfig system interface\n";
    for (k, n) in noms.iter().enumerate() {
        let n = cite(n);
        s += &format!("edit \"port{}\"\nset vdom \"{n}\"\nset ip 198.51.100.{} 255.255.255.252\nset role wan\nnext\n", 2 * k + 1, 4 * k + 1);
        s += &format!("edit \"port{}\"\nset vdom \"{n}\"\nset ip 192.0.2.{} 255.255.255.240\nset role lan\nnext\n", 2 * k + 2, 16 * k + 1);
    }
    s += "end\nend\n";
    for (k, n) in noms.iter().enumerate() {
        s += &format!("config vdom\nedit \"{}\"\nconfig firewall address\nedit \"poste-{k}\"\nset subnet 192.0.2.{} 255.255.255.255\nnext\nend\n", cite(n), 16 * k + 2);
        s += &format!("config firewall policy\nedit {}\nset name \"sortie-{k}\"\nset srcintf \"port{}\"\nset dstintf \"port{}\"\nset srcaddr \"poste-{k}\"\nset dstaddr \"all\"\nset action accept\nset schedule \"always\"\nset service \"HTTPS\"\nnext\nend\nend\n", k + 1, 2 * k + 2, 2 * k + 1);
    }
    s
}

#[test]
fn tous_les_vdom() {
    let l = serveur::ecouter(0).unwrap();
    let p = l.local_addr().unwrap().port();
    std::thread::spawn(|| serveur::servir(l));
    let t = |s: &str| J::T(s.into());
    let ici = format!("Host: 127.0.0.1:{p}");
    let genre = "Content-Type: application/json";
    let poster = |chemin: &str, champs: Vec<(&'static str, J)>| {
        let r = demande(p, &format!("POST {chemin} HTTP/1.1\r\n{ici}\r\n{genre}"), &J::O(champs).ecrire());
        (r.starts_with("HTTP/1.1 200 "), J::lire(r.split("\r\n\r\n").nth(1).unwrap()).unwrap())
    };
    let nombre = |j: &J, k: &str| if let J::N(n) = j.get("stats").get(k) { *n } else { panic!("{k} : {}", j.ecrire()) };
    let fichiers = |j: &J| j.get("files").liste().iter().map(|f| (f.get("name").texte().to_string(), f.get("text").texte().to_string())).collect::<Vec<_>>();

    let conf = conf_vdom(&["root", "invites", "dmz"]);
    let (ok, j) = poster("/api/vdoms", vec![("text", t(&conf)), ("dir", t("fgt"))]);
    assert!(ok, "{}", j.ecrire());
    let l = j.get("vdoms").liste();
    assert_eq!(l.iter().map(|v| v.get("name").texte()).collect::<Vec<_>>(), ["root", "invites", "dmz"]);
    assert_eq!(j.get("summary").get("name").texte(), "synthese-vdom.csv");
    assert!(["root", "invites", "dmz"].iter().all(|n| j.get("summary").get("text").texte().contains(n)));
    for (k, v) in l.iter().enumerate() {
        // Mêmes chiffres, fichiers et rapport que le VDOM converti seul.
        let (ok, seul) = poster("/api/convertir", vec![("text", t(&conf)), ("dir", t("fgt")), ("vdom", t(v.get("name").texte()))]);
        let seul = seul.get("res");
        assert!(ok && nombre(v, "rules") == 1.0, "{}", v.ecrire());
        for x in ["rules", "ok", "check", "manual", "tunnels"] {
            assert_eq!(nombre(v, x), nombre(seul, x), "{x}");
        }
        for x in ["todo", "widened", "unexplained", "lost", "risks", "ports", "gaps", "points", "verify"] {
            nombre(v, x);
        }
        assert_eq!(fichiers(v), fichiers(seul));
        // Converti seul, le rapport ajoute seulement que les autres VDOM ne le sont pas.
        let sans = |j: &J| j.texte().lines().filter(|l| !l.contains("Seul le VDOM")).map(str::to_string).collect::<Vec<_>>();
        assert_eq!(sans(v.get("report").get("text")), sans(seul.get("rapport")));
        assert!(["todo", "check", "ok", "empty"].contains(&v.get("state").texte()));
        // Rien d'un autre VDOM, et pas le détail par règle.
        let tout: String = fichiers(v).into_iter().map(|f| f.1).collect();
        assert!((0..3).all(|n| tout.contains(&format!("poste-{n}")) == (n == k)), "{tout}");
        assert!(matches!(v.get("trace"), J::Nul));
    }

    // Une interface corrigée dans un VDOM ne change que lui ; un nom inconnu est sans effet.
    let ligne = |src: &str, dst: &str| J::O(vec![("src", t(src)), ("dst", t(dst)), ("ip", t("")), ("wan", J::B(true))]);
    let edits = J::L(vec![J::O(vec![("name", t("invites")), ("ifaces", J::L(vec![ligne("port3", "sortie_invites")]))]), J::O(vec![("name", t("absent")), ("ifaces", J::L(vec![ligne("port1", "nom_absent")]))])]);
    let (ok, m) = poster("/api/vdoms", vec![("text", t(&conf)), ("dir", t("fgt")), ("edits", edits)]);
    assert!(ok && !m.ecrire().contains("nom_absent"));
    let m = m.get("vdoms").liste();
    assert!(fichiers(&m[1]).iter().any(|f| f.1.contains("sortie_invites")), "{}", m[1].ecrire());
    assert!(fichiers(&m[0]) == fichiers(&l[0]) && fichiers(&m[2]) == fichiers(&l[2]));
    // Les interfaces de la demande vont au seul VDOM affiché.
    let (_, m) = poster("/api/vdoms", vec![("text", t(&conf)), ("vdom", t("dmz")), ("ifaces", J::L(vec![ligne("port5", "sortie_dmz")]))]);
    let vus: Vec<bool> = m.get("vdoms").liste().iter().map(|v| v.ecrire().contains("sortie_dmz")).collect();
    assert_eq!(vus, [false, false, true]);
    // Une conf cible refusée nomme son VDOM.
    let edits = J::L(vec![J::O(vec![("name", t("dmz")), ("target", t("bonjour"))])]);
    let (ok, m) = poster("/api/vdoms", vec![("text", t(&conf)), ("edits", edits)]);
    assert!(!ok && m.get("erreur").texte().contains("« dmz »"), "{}", m.ecrire());

    // Noms hostiles : rendus tels quels, comme des textes.
    let long = "x".repeat(300);
    let noms = ["a\"b'c", "<script>alert(1)</script>", "..", "../../etc", "CON", &long];
    let (ok, m) = poster("/api/vdoms", vec![("text", t(&conf_vdom(&noms))), ("dir", t("fgt"))]);
    assert!(ok, "{}", m.ecrire());
    assert_eq!(m.get("vdoms").liste().iter().map(|v| v.get("name").texte()).collect::<Vec<_>>(), noms);

    // Zéro ou un VDOM, autre source : rien à lister. Load balancer : même renvoi que la conversion.
    for texte in [sw1tch::exemples::FORTIGATE, sw1tch::exemples::STORMSHIELD, sw1tch::exemples::PFSENSE, sw1tch::exemples::OPNSENSE, sw1tch::exemples::PANOS, &conf_vdom(&["root"]), ""] {
        let (ok, m) = poster("/api/vdoms", vec![("text", t(texte)), ("dir", t("fgt"))]);
        assert!(ok && m.get("vdoms").liste().is_empty(), "{}", m.ecrire());
    }
    let (ok, m) = poster("/api/vdoms", vec![("text", t(sw1tch::adc::EXEMPLE_HAPROXY)), ("dir", t("fgt"))]);
    assert!(!ok && m.get("erreur").texte().contains("« Load balancer »"));

    let post = "POST /api/vdoms HTTP/1.1";
    for (tete, code) in [
        (format!("{post}\r\n{ici}\r\n{genre}\r\nOrigin: https://example.com"), 403),
        (format!("{post}\r\nHost: example.com:{p}\r\n{genre}"), 403),
        (format!("{post}\r\n{ici}\r\nContent-Type: text/plain"), 400),
        (format!("GET /api/vdoms HTTP/1.1\r\n{ici}"), 404),
    ] {
        assert!(demande(p, &tete, "{}").starts_with(&format!("HTTP/1.1 {code} ")), "{tete}");
    }
    let mut c = TcpStream::connect(("127.0.0.1", p)).unwrap();
    write!(c, "{post}\r\n{ici}\r\n{genre}\r\nContent-Length: 200000001\r\n\r\n").unwrap();
    let mut s = String::new();
    c.read_to_string(&mut s).unwrap();
    assert!(s.starts_with("HTTP/1.1 413 "), "{s}");
}

/// FortiGate vers FortiGate, comme la page le demande.
#[test]
fn fortigate_vers_fortigate() {
    let l = serveur::ecouter(0).unwrap();
    let p = l.local_addr().unwrap().port();
    std::thread::spawn(|| serveur::servir(l));
    let t = |s: &str| J::T(s.into());
    let ici = format!("Host: 127.0.0.1:{p}");
    let genre = "Content-Type: application/json";
    let poster = |chemin: &str, champs: Vec<(&'static str, J)>| {
        let r = demande(p, &format!("POST {chemin} HTTP/1.1\r\n{ici}\r\n{genre}"), &J::O(champs).ecrire());
        (r.starts_with("HTTP/1.1 200 "), J::lire(r.split("\r\n\r\n").nth(1).unwrap()).unwrap())
    };
    let nombre = |j: &J, k: &str| if let J::N(n) = j.get("stats").get(k) { *n } else { panic!("{k} : {}", j.ecrire()) };

    let page = demande(p, &format!("GET / HTTP/1.1\r\n{ici}"), "");
    for x in ["id=\"v-fgt\"", "id=\"v-sns\" aria-pressed=\"true\"", "/api/fgt-fgt", "to: meme ? 'fgt' : undefined"] {
        assert!(page.contains(x), "« {x} » absent de la page");
    }

    let (ok, j) = poster("/api/fgt-fgt", vec![("text", t(sw1tch::exemples::FORTIGATE))]);
    assert!(ok, "{}", j.ecrire());
    assert_eq!(j.get("dir").texte(), "fgt-fgt");
    assert!(matches!(j.get("target"), J::Nul), "sans modèle ni conf cible, pas de ports");
    let f = j.get("files").liste();
    assert_eq!((f.len(), f[0].get("name").texte()), (1, "fortigate.conf"));
    assert!(f[0].get("text").texte().contains("config firewall policy"));
    assert_eq!(j.get("report").get("name").texte(), "rapport-migration.csv");
    // Le secret de l'exemple est listé, jamais recopié.
    assert!(nombre(&j, "secrets") >= 1.0 && !j.get("secrets").liste().is_empty());
    assert!(!j.ecrire().contains("ZmljdGlm"));

    // La conf cible est lue comme un FortiGate, et le port choisi est renommé partout.
    let cible = sw1tch::exemples::FORTIGATE.replace("\"wan1\"", "\"port9\"");
    let (ok, c) = poster("/api/cible", vec![("text", t(&cible)), ("dir", t("fgt")), ("to", t("fgt"))]);
    assert!(ok && c.get("dir").texte() == "fgt" && c.get("ports").liste().iter().any(|x| x.get("name").texte() == "port9"), "{}", c.ecrire());
    let ligne = J::O(vec![("src", t("wan1")), ("dst", t("port9")), ("ip", t("")), ("wan", J::B(true))]);
    let (ok, m) = poster("/api/fgt-fgt", vec![("text", t(sw1tch::exemples::FORTIGATE)), ("target", t(&cible)), ("ifaces", J::L(vec![ligne]))]);
    assert!(ok && !matches!(m.get("target"), J::Nul) && nombre(&m, "renamed") == 1.0, "{}", m.ecrire());
    assert!(m.get("files").liste()[0].get("text").texte().contains("port9"));

    // Plusieurs VDOM : un seul fichier, tous gardés.
    let (ok, m) = poster("/api/fgt-fgt", vec![("text", t(&conf_vdom(&["root", "invites"])))]);
    assert!(ok, "{}", m.ecrire());
    assert_eq!(m.get("vdoms").liste().iter().map(J::texte).collect::<Vec<_>>(), ["root", "invites"]);
    let f = m.get("files").liste();
    assert!(f.len() == 1 && ["poste-0", "poste-1"].iter().all(|x| f[0].get("text").texte().contains(x)));

    // Autre produit : le refus que la page reconnaît pour revenir à la conversion ordinaire.
    let (ok, m) = poster("/api/fgt-fgt", vec![("text", t(sw1tch::exemples::STORMSHIELD))]);
    assert!(!ok && m.get("erreur").texte().contains("pas celle d'un FortiGate"), "{}", m.ecrire());
    let post = "POST /api/fgt-fgt HTTP/1.1";
    for (tete, code) in [(format!("{post}\r\n{ici}\r\n{genre}\r\nOrigin: https://example.com"), 403), (format!("{post}\r\n{ici}\r\nContent-Type: text/plain"), 400)] {
        assert!(demande(p, &tete, "{}").starts_with(&format!("HTTP/1.1 {code} ")), "{tete}");
    }
}

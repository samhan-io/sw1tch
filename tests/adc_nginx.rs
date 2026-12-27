//! nginx vers F5 LTM et FortiADC : un piège par test, et jamais d'accès élargi en silence.

mod web;
use sw1tch::adc::{convertir, convertir_fichiers, source, Cible, Resultat, EXEMPLE_NGINX};
use web::*;

/// Un `server` sur le port 80 avec ces lignes, et des groupes a, b, c.
fn site(l: &str) -> String {
    format!("http {{\n{}server {{\nlisten 80;\nserver_name www.example.com;\n{l}\n}}\n}}\n", groupes())
}
fn groupes() -> String {
    ["a", "b", "c"].iter().enumerate().map(|(i, n)| format!("upstream {n} {{ server 10.0.{i}.1:8080; }}\n")).collect()
}

// ---- Choix de la location

#[test]
fn ordre_des_locations() {
    sorts(
        &site("location / { proxy_pass http://a; }\nlocation /doc/ { proxy_pass http://b; }\nlocation ^~ /img/ { proxy_pass http://c; }\nlocation ~* \\.(gif|jpg)$ { return 403; }\nlocation = /doc/x.gif { proxy_pass http://a; }\nlocation /doc/plus/ { proxy_pass http://c; }"),
        &[
            ("/", DEHORS, "pool a"),
            ("/doc/", DEHORS, "pool b"),
            ("/doc/plus/x", DEHORS, "pool c"),
            // Une expression passe avant un préfixe, sauf « ^~ » et « = ».
            ("/doc/y.GIF", DEHORS, "refus 403"),
            ("/img/y.gif", DEHORS, "pool c"),
            ("/doc/x.gif", DEHORS, "pool a"),
        ],
    );
}
#[test]
fn prefixe_fort_plus_court_ne_joue_pas() {
    // Le plus long préfixe est « /a/b/ », sans « ^~ » : les expressions sont donc essayées.
    sorts(&site("location ^~ /a/ { proxy_pass http://a; }\nlocation /a/b/ { proxy_pass http://b; }\nlocation ~ \\.php$ { deny all; }"), &[("/a/x.php", DEHORS, "pool a"), ("/a/b/x.php", DEHORS, "refus 403"), ("/a/b/x", DEHORS, "pool b")]);
}
#[test]
fn premiere_expression_gagne() {
    sorts(&site("location ~ ^/adm { return 403; }\nlocation ~ \\.html$ { proxy_pass http://b; }\nlocation / { proxy_pass http://a; }"), &[("/adm/x.html", DEHORS, "refus 403"), ("/x.html", DEHORS, "pool b")]);
}
#[test]
fn location_imbriquee() {
    sorts(&site("location /a/ { deny all; location /a/pub/ { allow all; proxy_pass http://b; } }\nlocation / { proxy_pass http://a; }"), &[("/a/pub/x", DEHORS, "pool b"), ("/a/x", DEHORS, "refus 403"), ("/x", DEHORS, "pool a")]);
}
#[test]
fn barre_finale_ajoutee() {
    sorts(&site("location /app/ { proxy_pass http://b; }\nlocation / { proxy_pass http://a; }"), &[("/app", DEHORS, "redirection 301"), ("/apple", DEHORS, "pool a")]);
}
#[test]
fn sans_location_rien_ne_passe() {
    let r = sorts(&site("root /var/www;\nlocation /api/ { proxy_pass http://a; }"), &[("/api/x", DEHORS, "pool a"), ("/x", DEHORS, "refus 404")]);
    a_regler(&r, "Contenu servi par la source elle-même");
}
#[test]
fn php_jamais_envoye_ailleurs() {
    let r = sorts(&site("location / { proxy_pass http://a; }\nlocation ~ \\.php$ { fastcgi_pass 127.0.0.1:9000; }"), &[("/x.php", DEHORS, "refus 404"), ("/x", DEHORS, "pool a")]);
    a_regler(&r, "Contenu servi par la source elle-même");
}

// ---- Accès

#[test]
fn allow_deny_dans_l_ordre() {
    sorts(&site("location / { deny 10.1.0.0/16; allow 10.0.0.0/8; deny all; proxy_pass http://a; }"), &[("/", INTERNE, "refus 403"), ("/", "10.2.0.1", "pool a"), ("/", DEHORS, "refus 403")]);
}
#[test]
fn allow_deny_herites_ou_remplaces() {
    // Un seul « allow » dans la location efface le « deny all » du server.
    sorts(&site("deny all;\nlocation / { proxy_pass http://a; }\nlocation /pub/ { allow 10.0.0.0/8; proxy_pass http://b; }"), &[("/x", DEHORS, "refus 403"), ("/pub/x", DEHORS, "pool b")]);
}
#[test]
fn location_plus_precise_garde_son_refus() {
    sorts(&site("location / { proxy_pass http://a; }\nlocation /admin/ { allow 10.0.0.0/8; deny all; proxy_pass http://a; }"), &[("/admin/x", DEHORS, "refus 403"), ("//admin/x", DEHORS, "refus 403"), ("/x/../admin/x", DEHORS, "refus 403"), ("/admin/x", INTERNE, "pool a"), ("/x", DEHORS, "pool a")]);
}
#[test]
fn authentification_bloquee() {
    let t = site("location / { proxy_pass http://a; }\nlocation /p/ { auth_basic \"Zone\"; auth_basic_user_file /etc/x; proxy_pass http://a; }\nlocation /q/ { auth_request /verif; proxy_pass http://a; }");
    let r = sorts(&t, &[("/p/x", INTERNE, "bloqué"), ("/q/x", INTERNE, "bloqué"), ("/x", DEHORS, "pool a")]);
    a_regler(&r, "Bloqué : authentification à remettre");
    a_regler(&forti(&t), "Bloqué : authentification à remettre");
}
#[test]
fn authentification_heritee_et_coupee() {
    sorts(&site("auth_basic \"Zone\";\nlocation / { proxy_pass http://a; }\nlocation /pub/ { auth_basic off; proxy_pass http://b; }"), &[("/x", DEHORS, "bloqué"), ("/pub/x", DEHORS, "pool b")]);
}
#[test]
fn satisfy_any() {
    let corps = "allow 10.0.0.0/8; deny all; auth_basic \"Zone\"; proxy_pass http://a;";
    // L'adresse suffit ; les autres auraient dû s'identifier.
    sorts(&site(&format!("location / {{ satisfy any; {corps} }}")), &[("/", INTERNE, "pool a"), ("/", DEHORS, "bloqué")]);
    // Sans « any », les deux sont exigés.
    sorts(&site(&format!("location / {{ {corps} }}")), &[("/", INTERNE, "bloqué"), ("/", DEHORS, "refus 403")]);
}
#[test]
fn satisfy_any_sans_refus_reste_bloque() {
    // Aucun « deny » : une adresse non citée n'est pas « autorisée » pour autant.
    sorts(&site("location / { satisfy any; allow 10.0.0.0/8; auth_basic \"Zone\"; proxy_pass http://a; }"), &[("/", DEHORS, "bloqué"), ("/", INTERNE, "pool a")]);
}
#[test]
fn adresse_lue_dans_un_en_tete() {
    let r = f5(&site("set_real_ip_from 192.0.2.1;\nreal_ip_header X-Forwarded-For;\nlocation / { allow 10.0.0.0/8; deny all; proxy_pass http://a; }"));
    elargi(&r, "adresse du client lue dans un en-tête");
}
#[test]
fn liste_illisible_reste_ouverte_et_signalee() {
    let r = sorts(&site("location / { allow reseau; deny all; proxy_pass http://a; }"), &[("/", DEHORS, "pool a")]);
    elargi(&r, "adresse ou réseau illisible");
}
#[test]
fn internal_et_methodes() {
    let r = f5(&site("location /i/ { internal; proxy_pass http://a; }\nlocation / { limit_except GET { deny all; } proxy_pass http://a; }"));
    let d = |chemin, methode| sort(&r, 80, &Demande { hote: "www.example.com", chemin, ip: DEHORS, methode, entetes: &[] });
    assert_eq!([d("/i/x", "GET"), d("/", "GET"), d("/", "HEAD"), d("/", "POST")], ["refus 404", "pool a", "pool a", "refus 403"]);
}
#[test]
fn deny_perdu_sur_une_expression_est_signale() {
    elargi(&f5(&site("location / { proxy_pass http://a; }\nlocation ~ ^/u/[a-z]+/prive { deny all; }")), "refus non repris");
}
#[test]
fn protections_sans_equivalent_nommees() {
    let r = f5(&site("limit_req zone=z burst=5;\nmodsecurity on;\nclient_max_body_size 5m;\nlocation / { proxy_pass http://a; }"));
    elargi(&r, "limit_req");
    elargi(&r, "modsecurity");
    contient(&r.rapport(), &["client_max_body_size", "plus de 1 Mo"]);
}

// ---- Réécriture

#[test]
fn proxy_pass_avec_et_sans_chemin() {
    let r = f5(&site("location /a/ { proxy_pass http://a; }\nlocation /b/ { proxy_pass http://b/v2/; }"));
    contient(&r.fichier.texte, &["http-uri replace path \"tcl:/v2/[string range [HTTP::path] 3 end]\""]);
    assert_eq!(r.fichier.texte.matches("replace path").count(), 1);
    // Sur FortiADC, couper plutôt qu'ouvrir un autre chemin.
    let f = forti(&site("location /a/ { proxy_pass http://a; }\nlocation /b/ { proxy_pass http://b/v2/; }"));
    a_regler(&f, "Chemin remplacé avant l'envoi");
    assert_eq!(va(&f, "www.example.com", "/b/x", DEHORS), "refus 503");
}
#[test]
fn reecriture_ne_sort_pas_du_dossier() {
    let r = f5(&site("location /b { proxy_pass http://b/v2/; }"));
    contient(&r.fichier.texte, &["http-uri path contains values { \"..\" \"%2e\" } case-insensitive", "http-uri path not starts-with values { \"/b\" } case-sensitive"]);
    contient(&r.rapport(), &["sans barre finale"]);
}
#[test]
fn rewrite_interne_refuse() {
    let r = sorts(&site("rewrite ^/public/(.*)$ /admin/$1 last;\nlocation / { proxy_pass http://a; }"), &[("/public/x", DEHORS, "refus 0"), ("/x", DEHORS, "pool a")]);
    a_regler(&r, "Réécriture interne du chemin non reprise");
}
#[test]
fn rewrite_break_devient_un_remplacement() {
    let r = f5(&site("location /app/ { rewrite ^/app/(.*)$ /$1 break; proxy_pass http://a; }"));
    contient(&r.fichier.texte, &["http-uri replace path \"tcl:/[string range [HTTP::path] 5 end]\""]);
}
#[test]
fn return_et_if() {
    sorts(
        &site("if ($request_method = POST) { return 405; }\nif ($host = old.example.com) { return 301 https://www.example.com$request_uri; }\nlocation / { proxy_pass http://a; }\nlocation /non/ { return 404; }"),
        &[("/", DEHORS, "pool a"), ("/non/x", DEHORS, "refus 404")],
    );
    let r = f5(&site("if ($http_x_cle != \"valeur-privee\") { return 403; }\nlocation / { proxy_pass http://a; }"));
    // Un en-tête absent ne se teste pas de la même façon : le refus est perdu, et dit.
    elargi(&r, "refus non repris");
    absent(&r.rapport(), &["valeur-privee"]);
}
#[test]
fn if_sur_le_certificat_client() {
    let t = "http {\nupstream a { server 10.0.0.1:80; }\nserver { listen 443 ssl; server_name www.example.com; ssl_certificate /x/w.pem; ssl_client_certificate /x/ca.pem; ssl_verify_client optional;\nif ($ssl_client_verify != SUCCESS) { return 403; }\nlocation / { proxy_pass http://a; } }\n}";
    assert_eq!(sort(&f5(t), 443, &Demande { hote: "www.example.com", chemin: "/", ip: DEHORS, methode: "GET", entetes: &[] }), "bloqué");
}

// ---- Choix du server

#[test]
fn choix_du_server() {
    let s = |n: &str, p: &str, d: &str| format!("server {{ listen 80{d}; server_name {n}; location / {{ proxy_pass http://{p}; }} }}\n");
    let t = format!("http {{\n{}{}{}{}}}", groupes(), s("~^(www|api)\\.example\\.com$", "c", ""), s("*.example.com", "b", ""), s("www.example.com", "a", " default_server"));
    let r = f5(&t);
    let v = |h| va(&r, h, "/", DEHORS);
    assert_eq!([v("www.example.com"), v("api.example.com"), v("autre.test"), v("example.com")], ["pool a", "pool b", "pool a", "pool a"]);
}
#[test]
fn nom_avec_port_ou_point_final_ne_contourne_rien() {
    let t = format!("http {{\n{}server {{ listen 80 default_server; server_name _; location / {{ proxy_pass http://a; }} }}\nserver {{ listen 80; server_name prive.example.com; allow 10.0.0.0/8; deny all; location / {{ proxy_pass http://b; }} }}\n}}", groupes());
    contient(&f5(&t).fichier.texte, &["\"prive.example.com\" \"prive.example.com.\""]);
    contient(&forti(&t).fichier.texte, &["^prive\\\\.example\\\\.com(\\\\.|)(:[0-9]*|)$"]);
}
#[test]
fn ecoutes() {
    let r = f5(&format!("http {{\n{}server {{ listen 80; listen [::]:80; listen 127.0.0.1:8081; listen 192.0.2.5:8080; location / {{ proxy_pass http://a; }} }}\n}}", groupes()));
    contient(&r.fichier.texte, &["A_COMPLETER:80", "192.0.2.5:8080"]);
    absent(&r.fichier.texte, &["8081"]);
    contient(&r.rapport(), &["Écoute réservée à la machine d'origine", "Écoute IPv6 en plus"]);
}
#[test]
fn certificat_client() {
    let s = |n: &str, x: &str| format!("server {{ listen 443 ssl; server_name {n}; ssl_certificate /x/{n}.pem; {x} location / {{ proxy_pass http://a; }} }}\n");
    let exige = "ssl_verify_client on; ssl_client_certificate /x/clients.pem;";
    let r = f5(&format!("http {{\n{}{}}}", groupes(), s("www.example.com", exige)));
    contient(&r.fichier.texte, &["peer-cert-mode require", "clients.crt"]);
    // Exigé par un seul nom de l'écoute : ce nom est bloqué, pas ouvert.
    let r = f5(&format!("http {{\n{}{}{}}}", groupes(), s("www.example.com", ""), s("prive.example.com", exige)));
    let d = |hote| sort(&r, 443, &Demande { hote, chemin: "/", ip: INTERNE, methode: "GET", entetes: &[] });
    assert_eq!([d("www.example.com"), d("prive.example.com")], ["pool a", "bloqué"]);
}

// ---- Serveurs

#[test]
fn upstream() {
    let r = f5("http {\nupstream u { least_conn; server 10.0.0.1:80 weight=5 max_conns=100; server 10.0.0.2:80 backup; server 10.0.0.3:80 down; }\nserver { listen 80; location / { proxy_pass http://u; } }\n}");
    contient(&r.fichier.texte, &["ratio-least-connections-member", "ratio 5", "connection-limit 100", "priority-group 500", "state user-down", "ltm monitor tcp"]);
    let r = f5("http {\nupstream u { ip_hash; server 10.0.0.1:80; server 10.0.0.2:80; }\nserver { listen 80; location / { proxy_pass https://u; } }\n}");
    contient(&r.fichier.texte, &["persistence source-addr", "peer-cert-mode ignore"]);
    contient(&r.rapport(), &["Certificat du serveur non vérifié"]);
}
#[test]
fn serveur_seul_jamais_mis_de_cote() {
    absent(&f5(&site("location / { proxy_pass http://a; }")).fichier.texte, &["ltm monitor"]);
}
#[test]
fn en_tetes_remplaces_par_niveau() {
    let r = f5(&site("proxy_set_header Host $host;\nproxy_set_header X-Role visiteur;\nlocation / { proxy_pass http://a; }\nlocation /b/ { proxy_set_header X-Autre 1; proxy_pass http://b; }"));
    // Dans /b/, X-Role n'est plus posé et Host redevient le nom du groupe.
    let regles = |p: &str| r.adc.pool(p).unwrap().regles.iter().map(|x| format!("{:?}", x.action)).collect::<String>();
    contient(&regles("a"), &["X-Role"]);
    absent(&regles("b"), &["X-Role"]);
    contient(&regles("b"), &["X-Autre", "Host"]);
}
#[test]
fn secrets_jamais_recopies() {
    jamais_dit(&site("location / { proxy_set_header Authorization \"Basic ZmljdGlmOmZpY3RpZg==\"; proxy_set_header X-Api-Key cle-fictive-123; proxy_pass http://a; }"), "ZmljdGlm");
    jamais_dit(&site("location / { proxy_set_header X-Api-Key cle-fictive-123; proxy_pass http://a; }"), "cle-fictive-123");
    // Même passé par une variable, ou porté par une adresse.
    jamais_dit(&site("set $jeton \"Bearer ZmljdGlm\";\nlocation / { proxy_set_header X-Suite $jeton; proxy_pass http://a; }"), "ZmljdGlm");
    jamais_dit(&site("location / { proxy_pass http://a; }\nlocation /s/ { return 302 https://fictif:motdepasse-fictif@www.example.com/; }"), "motdepasse-fictif");
}
#[test]
fn grande_conf_sans_refus_perdu() {
    let s: String = (0..12).map(|i| format!("server {{ listen 80; server_name s{i}.example.com;\nlocation / {{ proxy_pass http://a; }}\nlocation /admin/ {{ allow 10.0.0.0/8; deny all; proxy_pass http://b; }}\nlocation /p/ {{ auth_basic \"Zone\"; proxy_pass http://c; }}\nlocation ~ \\.(bak|old)$ {{ deny all; }}\n}}\n")).collect();
    let t = format!("http {{\n{}{s}}}", groupes());
    pas_elargi(&f5(&t));
    // Seule la remarque générale sur le chemin reste.
    assert_eq!(forti(&t).bilan()[1], 1, "{:#?}", forti(&t).a_regler());
}
#[test]
fn serveur_variable_refuse() {
    let r = sorts(&site("location / { proxy_pass http://$http_x_cible; }\nlocation /a/ { proxy_pass http://a; }"), &[("/", DEHORS, "refus 503"), ("/a/", DEHORS, "pool a")]);
    a_regler(&r, "choisi par une variable");
}

// ---- stream

#[test]
fn stream_tcp() {
    let r = f5("stream {\nupstream base { server 10.0.0.1:5432; server 10.0.0.2:5432 backup; }\nserver { listen 5432; deny 192.0.2.0/24; allow all; proxy_pass base; proxy_timeout 1h; }\nserver { listen 53 udp; proxy_pass 10.0.0.9:53; }\n}");
    assert_eq!(sort(&r, 5432, &Demande { hote: "", chemin: "", ip: "192.0.2.9", methode: "", entetes: &[] }), "refus 403");
    assert_eq!(sort(&r, 5432, &Demande { hote: "", chemin: "", ip: DEHORS, methode: "", entetes: &[] }), "pool base");
    a_regler(&r, "UDP");
}
#[test]
fn stream_par_nom_tls() {
    let r = f5("stream {\nmap $ssl_preread_server_name $cible { hostnames; www.example.com web; *.example.com autre; }\nupstream web { server 10.0.0.1:443; }\nupstream autre { server 10.0.0.2:443; }\nserver { listen 443; ssl_preread on; proxy_pass $cible; }\n}");
    let d = |hote| sort(&r, 443, &Demande { hote, chemin: "", ip: DEHORS, methode: "", entetes: &[] });
    assert_eq!([d("www.example.com"), d("x.example.com"), d("inconnu.test")], ["pool web", "pool autre", "refus 0"]);
}

// ---- Fichiers et reconnaissance

#[test]
fn include_absent_signale() {
    let r = f5(&site("include /etc/nginx/protection.conf;\nlocation / { proxy_pass http://a; }"));
    elargi(&r, "protection.conf");
}
#[test]
fn include_donne() {
    let principal = format!("events {{}}\nhttp {{\n{}include /etc/nginx/conf.d/*.conf;\n}}", groupes());
    let r = fichiers(&[
        ("etc/nginx/nginx.conf", &principal),
        ("etc/nginx/conf.d/site.conf", "server { listen 80; server_name www.example.com; include snippets/acces.conf; location / { proxy_pass http://a; } }"),
        ("etc/nginx/snippets/acces.conf", "allow 10.0.0.0/8;\ndeny all;\n"),
    ]);
    pas_elargi(&r);
    assert_eq!([va(&r, "www.example.com", "/", DEHORS), va(&r, "www.example.com", "/", INTERNE)], ["refus 403", "pool a"]);
    contient(&r.rapport(), &["ligne 2, service www.example.com_80\";\"acces.conf : deny"]);
}
#[test]
fn fichiers_inclus_de_meme_nom() {
    let conf = "events {}\nhttp {\nserver { listen 80; server_name p.example.com; include pub/acl.inc; location / { proxy_pass http://192.0.2.1; } }\nserver { listen 80; server_name q.example.com; include adm/acl.inc; location / { proxy_pass http://192.0.2.2; } }\n}";
    let (libre, prive) = ("allow all;", "allow 10.0.0.0/8; deny all;");
    let q = |r: &Resultat| sort(r, 80, &Demande { hote: "q.example.com", chemin: "/", ip: DEHORS, methode: "GET", entetes: &[] });
    // Avec leur dossier, chacun va à sa place, dans tous les ordres et sous toutes les racines.
    for l in [[("nginx.conf", conf), ("pub/acl.inc", libre), ("adm/acl.inc", prive)], [("C:\\essai\\adm\\acl.inc", prive), ("C:\\essai\\nginx.conf", conf), ("C:\\essai\\pub\\acl.inc", libre)]] {
        let r = fichiers(&l);
        assert_eq!(q(&r), "refus 403");
        assert!(r.a_regler().is_empty(), "{:#?}", r.a_regler());
    }
    // Sans dossier, avec un mauvais dossier, ou s'il en manque un : jamais en silence, quel que soit l'ordre.
    for l in [
        vec![("nginx.conf", conf), ("acl.inc", libre), ("acl.inc", prive)],
        vec![("nginx.conf", conf), ("acl.inc", prive), ("acl.inc", libre)],
        vec![("nginx.conf", conf), ("s1/acl.inc", libre), ("s2/acl.inc", prive)],
        vec![("nginx.conf", conf), ("acl.inc", libre)],
        vec![("nginx.conf", conf), ("s1/acl.inc", libre)],
        vec![("nginx.conf", conf), ("pub/acl.inc", libre)],
    ] {
        elargi(&fichiers(&l), "acl.inc");
    }
    // Un seul dossier cité : le nom suffit, et le même fichier donné deux fois ne gêne pas.
    let seul = conf.replace("pub/acl.inc", "adm/acl.inc").replace("adm/", "/etc/nginx/adm/");
    for l in [vec![("nginx.conf", &*seul), ("acl.inc", prive)], vec![("nginx.conf", &*seul), ("acl.inc", prive), ("acl.inc", prive)]] {
        let r = fichiers(&l);
        assert_eq!(q(&r), "refus 403");
        assert!(r.a_regler().is_empty(), "{:#?}", r.a_regler());
    }
    // Conf habituelle : deux dossiers de sites au même niveau, fichiers donnés sans dossier.
    let debian = "events {}\nhttp {\ninclude /etc/nginx/conf.d/*.conf;\ninclude /etc/nginx/sites-enabled/*;\n}";
    let r = fichiers(&[("nginx.conf", debian), ("site.conf", "server { listen 80; server_name q.example.com; location / { deny all; proxy_pass http://192.0.2.2; } location /a { proxy_pass http://192.0.2.2; } }")]);
    assert_eq!(q(&r), "refus 403");
    pas_elargi(&r);
}
#[test]
fn fichier_casse_signale() {
    let r = fichiers(&[("nginx.conf", &format!("events {{}}\nhttp {{\n{}include site.conf;\nserver {{ listen 80; location / {{ proxy_pass http://a; }} }}\n}}", groupes())), ("site.conf", "server { listen 81; location / { deny all;")]);
    a_regler(&r, "illisible");
}
#[test]
fn reconnaissance() {
    assert_eq!(source(EXEMPLE_NGINX), Some("nginx"));
    // « listen 443 ssl; » ne doit pas passer pour une section HAProxy.
    assert_eq!(source("server {\n listen 443 ssl;\n location / {\n proxy_pass http://10.0.0.1;\n }\n}\n"), Some("nginx"));
    assert_eq!(source("bonjour"), None);
    let mele = format!("{}\nfrontend f\n bind 192.0.2.1:80\n default_backend b\nbackend b\n server s 10.0.0.1:80\n", site("location / { proxy_pass http://a; }"));
    assert_eq!(source(&mele), None);
    assert!(convertir(&mele, Cible::F5).err().unwrap().contains("source ambiguë"));
    let l = [("a".to_string(), sw1tch::adc::EXEMPLE_HAPROXY.to_string()), ("b".to_string(), EXEMPLE_NGINX.to_string())];
    assert!(convertir_fichiers(&l, Cible::F5).err().unwrap().contains("source ambiguë"));
}
#[test]
fn site_statique_refuse() {
    assert!(convertir("server {\n listen 80;\n root /var/www;\n}\n", Cible::F5).is_err());
}
#[test]
fn exemple() {
    for c in [Cible::F5, Cible::FortiAdc] {
        let r = convertir(EXEMPLE_NGINX, c).unwrap();
        a_regler(&r, "Bloqué : authentification à remettre");
        elargi(&r, "limit_req");
        absent(&r.rapport(), &["Zone privée"]);
    }
    // La cible compare peut-être le chemin brut : c'est dit.
    elargi(&forti(EXEMPLE_NGINX), "décode et réduit le chemin");
}

#[test]
fn conf_abimee_sans_panique() {
    let l: Vec<&str> = EXEMPLE_NGINX.lines().collect();
    for i in 0..l.len() {
        let mut sans = l.clone();
        sans.remove(i);
        for t in [sans.join("\n"), l[..i].join("\n"), l[i..].join("\n")] {
            for c in [Cible::F5, Cible::FortiAdc] {
                let _ = convertir(&t, c);
            }
        }
    }
}

// ---- Relecture : ouvertures silencieuses

fn demande<'a>(chemin: &'a str, methode: &'a str, entetes: &'a [(&'a str, &'a str)]) -> Demande<'a> {
    Demande { hote: "www.example.com", chemin, ip: DEHORS, methode, entetes }
}
#[test]
fn adresse_client_derriere_un_relais() {
    for (test, ip, refuse) in [("= 198.51.100.7", DEHORS, true), ("!~ ^10\\.", DEHORS, true), ("~ ^198\\.51\\.100\\.", DEHORS, true), ("= 198.51.100.7", INTERNE, false)] {
        for (relais, ou) in [("", 0), ("set_real_ip_from 192.0.2.0/24;\nreal_ip_header X-Forwarded-For;\n", 0), ("set_real_ip_from 192.0.2.0/24;\n", 1)] {
            let s = site(&format!("{}if ($remote_addr {test}) {{ return 403; }}\nlocation / {{ proxy_pass http://a; }}", if ou == 0 { relais } else { "" }));
            let t = if ou == 1 { s.replacen("http {\n", &format!("http {{\n{relais}"), 1) } else { s };
            let r = f5(&t);
            if relais.is_empty() {
                assert_eq!(va(&r, "www.example.com", "/", ip), if refuse { "refus 403" } else { "pool a" }, "{t}");
            } else {
                // L'adresse vue par la cible est celle du relais : aucune règle, et c'est dit.
                assert_eq!(va(&r, "www.example.com", "/", ip), "pool a", "{t}");
                elargi(&r, "adresse du client lue dans un en-tête");
            }
        }
    }
}
#[test]
fn internal_herite_a_tous_les_niveaux() {
    for n in 0..8 {
        let i = |b: u32| if n & (1 << b) != 0 { "internal;" } else { "" };
        let t = site(&format!("location /a/ {{ {} proxy_pass http://a; location /a/b/ {{ {} proxy_pass http://b; location /a/b/c/ {{ {} proxy_pass http://c; }} }} }}\nlocation / {{ proxy_pass http://a; }}", i(0), i(1), i(2)));
        let r = f5(&t);
        for (niveau, chemin, pool) in [(0, "/a/x", "pool a"), (1, "/a/b/x", "pool b"), (2, "/a/b/c/x", "pool c")] {
            // Une location est interne si elle ou l'une de celles qui la contiennent l'est.
            let interne = (0..=niveau).any(|b| n & (1 << b) != 0);
            assert_eq!(va(&r, "www.example.com", chemin, DEHORS), if interne { "refus 404" } else { pool }, "{chemin}\n{t}");
        }
        assert_eq!(va(&r, "www.example.com", "/x", DEHORS), "pool a");
    }
}
const METHODES: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "PROPFIND", "PURGE", "TRACE", "TRACK", "CONNECT"];
#[test]
fn methode_par_expression() {
    for r in ["^P", "^(put|del)", "^(GET|HEAD)$", "T$", "POST|PUT", "^PUT$", "^(PUT|DELETE)", "OP", "^TR"] {
        for op in ["~", "~*", "!~", "!~*"] {
            let t = site(&format!("if ($request_method {op} \"{r}\") {{ return 405; }}\nlocation / {{ proxy_pass http://a; }}"));
            let x = f5(&t);
            for m in METHODES {
                let refuse = methode_visee(r, op.ends_with('*'), m) != op.starts_with('!');
                fidele(&x, &demande("/", m, &[]), if refuse { "refus 405" } else { "pool a" }, &t);
            }
        }
    }
    let r = f5(&site("if ($request_method ~ ^P) { return 405; }\nlocation / { proxy_pass http://a; }"));
    pas_elargi(&r);
    assert_eq!(sort(&r, 80, &demande("/", "PATCH", &[])), "refus 405");
}
#[test]
fn plusieurs_if_le_dernier_vrai_gagne() {
    // Relit la location ligne à ligne, comme nginx : « return » arrête, sinon le dernier « if » vrai choisit l'envoi.
    fn attendu(corps: &[(char, &str)], presents: &str) -> String {
        let mut envoi = "a";
        for (e, action) in corps {
            if presents.contains(*e) {
                match *action {
                    "refus" => return "refus 403".into(),
                    "rien" => envoi = "a",
                    p => envoi = p,
                }
            }
        }
        format!("pool {envoi}")
    }
    let actions = ["b", "c", "rien", "refus"];
    for n in 0..64usize {
        let corps: Vec<(char, &str)> = ['x', 'y', 'z'].iter().enumerate().map(|(i, e)| (*e, actions[n >> (2 * i) & 3])).collect();
        let texte: String = corps.iter().map(|(e, a)| format!("if ($http_x_{e} = \"1\") {{ {} }}\n", match *a { "refus" => "return 403;".into(), "rien" => "set $vu 1;".into(), p => format!("proxy_pass http://{p};") })).collect();
        let t = site(&format!("location / {{\n{texte}proxy_pass http://a;\n}}"));
        let r = f5(&t);
        for presents in ["", "x", "y", "z", "xy", "xz", "yz", "xyz"] {
            let noms: Vec<String> = presents.chars().map(|c| format!("x-{c}")).collect();
            let e: Vec<(&str, &str)> = noms.iter().map(|n| (n.as_str(), "1")).collect();
            assert_eq!(sort(&r, 80, &demande("/", "GET", &e)), attendu(&corps, presents), "en-têtes {presents}\n{t}");
        }
    }
}
#[test]
fn limit_except_avec_ses_serveurs() {
    let r = f5(&site("location / { limit_except GET { proxy_pass http://b; } proxy_pass http://a; }"));
    // « GET » autorise aussi HEAD.
    let l: Vec<String> = ["GET", "HEAD", "POST", "PUT"].iter().map(|m| sort(&r, 80, &demande("/", m, &[]))).collect();
    assert_eq!(l, ["pool a", "pool a", "pool b", "pool b"]);
}
#[test]
fn server_name_hostname() {
    let t = format!("http {{\n{}server {{ listen 80; server_name www.example.com; location / {{ proxy_pass http://a; }} }}\nserver {{ listen 80; server_name $hostname; location / {{ deny all; proxy_pass http://b; }} }}\n}}", groupes());
    let r = f5(&t);
    elargi(&r, "server_name $hostname");
    absent(&r.fichier.texte, &["hostname"]);
}

// ---- Relecture : secrets, en-tête vide, certificat, variables, Lua

#[test]
fn jetons_jamais_recopies() {
    for (l, secret) in [
        ("if ($request_uri ~ \"token=Zz9AbCd1234\") { return 403; }", "Zz9AbCd1234"),
        ("if ($http_authorization = \"Bearer Zz9AbCd1234\") { return 403; }", "Zz9AbCd1234"),
        ("if ($http_x_api_key = \"Zz9SecretKey77\") { return 403; }", "Zz9SecretKey77"),
        ("if ($http_x_origin_verify != \"Zz9OriginSecret\") { return 403; }", "Zz9OriginSecret"),
        ("if ($http_cookie ~ \"session=Zz9Sess6\") { return 403; }", "Zz9Sess6"),
        ("set $api_token \"Zz9Token4\";\nproxy_set_header X-Custom $api_token;", "Zz9Token4"),
        ("location /k { return 302 https://y.example.com/?token=Zz9Tok5; }", "Zz9Tok5"),
    ] {
        let t = site(&format!("{l}\nlocation / {{ proxy_pass http://a; }}"));
        jamais_dit(&t, secret);
        assert!(!f5(&t).a_regler().is_empty(), "rien de signalé :\n{t}");
    }
}
#[test]
fn entete_vide_ou_absent() {
    for x in ["= \"\"", "~ ^$", "~ ^-?$"] {
        let t = site(&format!("if ($http_user_agent {x}) {{ return 403; }}\nlocation / {{ proxy_pass http://a; }}"));
        elargi(&f5(&t), "");
        elargi(&forti(&t), "");
    }
}
#[test]
fn refus_sur_un_certificat_precis() {
    for verif in ["on", "optional"] {
        let t = format!("http {{\n{}server {{ listen 443 ssl; server_name www.example.com; ssl_certificate a.crt; ssl_certificate_key a.key; ssl_client_certificate ca.crt; ssl_verify_client {verif};\nif ($ssl_client_s_dn ~ \"CN=guest\") {{ return 403; }}\nlocation / {{ proxy_pass http://a; }} }}\n}}", groupes());
        let r = f5(&t);
        assert_eq!(sort(&r, 443, &demande("/", "GET", &[])), "bloqué", "{t}");
        a_regler(&r, "Bloqué : authentification à remettre");
    }
}
#[test]
fn variable_posee_ailleurs() {
    let r = sorts(&site("set $be a;\nlocation /x/ { proxy_pass http://$be; }\nlocation /y/ { set $be2 b; proxy_pass http://$be2; }\nlocation /z/ { proxy_pass http://$be2; }\nlocation / { proxy_pass http://a; }"), &[("/x/1", DEHORS, "pool a"), ("/y/1", DEHORS, "pool b"), ("/1", DEHORS, "pool a")]);
    assert!(va(&r, "www.example.com", "/z/1", DEHORS).starts_with("refus"));
}
#[test]
fn accolade_dans_du_lua() {
    for code in ["ngx.say(\"}\")", "ngx.say('\\'}')", "-- }\nx = 1", "--[[ } \n } ]] x = 1", "s = [==[ } ]] ]=] } ]==]", "t = { a = { 1 } } u = t[k[1]]", "x = \"{\""] {
        let r = sorts(&site(&format!("location /l/ {{ access_by_lua_block {{ {code} }} proxy_pass http://b; }}\nlocation / {{ proxy_pass http://a; }}")), &[("/l/1", DEHORS, "pool b"), ("/1", DEHORS, "pool a")]);
        elargi(&r, "access_by_lua_block");
    }
}
#[test]
fn aucun_refus_oublie() {
    // Chaque refus, à chaque endroit : la demande est refusée, bloquée, ou l'accès élargi est signalé.
    for refus in ["deny all;", "return 403;", "internal;", "auth_basic x; auth_basic_user_file f;", "auth_request /auth;", "if ($request_method = GET) { return 403; }", "limit_except POST { deny all; }"] {
        for (ou, chemin) in [("location /p/ { R proxy_pass http://b; }", "/p/x"), ("location /p/ { proxy_pass http://b; location /p/q/ { R proxy_pass http://b; } }", "/p/q/x"), ("location ~ ^/p/ { R proxy_pass http://b; }", "/p/x"), ("location = /p { R proxy_pass http://b; }", "/p")] {
            let t = site(&format!("{}\nlocation / {{ proxy_pass http://a; }}", ou.replace('R', refus)));
            fidele(&f5(&t), &demande(chemin, "GET", &[]), "refus", &t);
        }
    }
}

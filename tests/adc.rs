//! Répartiteurs de charge : un comportement par test, et jamais d'accès élargi en silence.

use sw1tch::adc::modele::BLOQUE;
use sw1tch::adc::{convertir, lit_haproxy, Cible, Resultat, EXEMPLE_HAPROXY};

fn f5(t: &str) -> Resultat {
    convertir(t, Cible::F5).expect("conf refusée")
}
fn forti(t: &str) -> Resultat {
    convertir(t, Cible::FortiAdc).expect("conf refusée")
}
fn deux(t: &str) -> [Resultat; 2] {
    [f5(t), forti(t)]
}
/// Service HTTP avec ces lignes, et un backend `b` à un serveur.
fn http(lignes: &str) -> String {
    format!("frontend f\n mode http\n bind 192.0.2.10:80\n{lignes}\n default_backend b\nbackend b\n mode http\n server s 10.0.0.1:8080\n")
}
/// Service TCP `l` avec ces lignes.
fn tcp(lignes: &str) -> String {
    format!("listen l\n bind 192.0.2.10:25\n{lignes}\n")
}
/// Service HTTPS avec ces paramètres de bind.
fn https(bind: &str) -> String {
    format!("frontend f\n mode http\n bind 192.0.2.10:443 ssl crt /etc/x/www.example.com.pem {bind}\n default_backend b\nbackend b\n mode http\n server s 10.0.0.1:8080\n")
}
#[track_caller]
fn contient(s: &str, l: &[&str]) {
    for x in l {
        assert!(s.contains(x), "« {x} » absent de :\n{s}");
    }
}
#[track_caller]
fn absent(s: &str, l: &[&str]) {
    for x in l {
        assert!(!s.contains(x), "« {x} » présent dans :\n{s}");
    }
}
/// Un point à régler avant la mise en production contient ce texte.
#[track_caller]
fn a_regler(r: &Resultat, x: &str) {
    assert!(r.a_regler().iter().any(|p| p.2.contains(x)), "« {x} » absent de {:#?}", r.a_regler());
}
#[track_caller]
fn elargi(r: &Resultat, x: &str) {
    assert!(r.a_regler().iter().any(|p| p.2.contains("ACCÈS ÉLARGI") && p.2.contains(x)), "« {x} » absent de {:#?}", r.a_regler());
    contient(&r.rapport(), &["À régler avant la mise en production"]);
}
fn bloc<'a>(r: &'a Resultat, debut: &str) -> &'a str {
    let t = &r.fichier.texte;
    let i = t.find(debut).unwrap_or_else(|| panic!("« {debut} » absent de :\n{t}"));
    let f = t[i..].find("\n}\n").or(t[i..].find("\nend\n")).unwrap_or(t.len() - i);
    &t[i..i + f]
}

// ---- Lecture

#[test]
fn durees_en_millisecondes() {
    let d = |x| lit_haproxy::duree(x);
    assert_eq!([d("2000"), d("2s"), d("5m"), d("1h"), d("250ms"), d("1x")], [Some(2000), Some(2000), Some(300_000), Some(3_600_000), Some(250), None]);
    contient(&f5(&http(" timeout client 30000")).fichier.texte, &["idle-timeout 30\n"]);
    contient(&forti(&http(" timeout client 30000")).fichier.texte, &["set client-timeout 30\n"]);
}
#[test]
fn directive_inconnue_signalee_avec_sa_ligne() {
    for r in deux(&http(" truc-bidule valeur-cachee")) {
        let p = r.adc.points.iter().find(|p| p.msg.contains("truc-bidule")).expect("non signalée");
        assert_eq!((p.lieu.as_str(), p.sev), ("ligne 4", "verify"));
        absent(&r.rapport(), &["valeur-cachee"]);
    }
}
#[test]
fn parametres_inconnus_signales() {
    let r = f5(&tcp(" server s 10.0.0.1:25 machin secret-xyz check"));
    contient(&r.rapport(), &["server : paramètre « machin »"]);
    absent(&r.rapport(), &["secret-xyz"]);
    assert!(r.adc.pools[0].membres[0].teste);
}
#[test]
fn guillemets_et_echappements() {
    let r = f5(&http(" http-request set-header X-A \"a b\\\"c\" # commentaire\n http-request set-header X-B 'd # e'"));
    contient(&r.fichier.texte, &["name X-A value \"a b\\\"c\"", "name X-B value \"d # e\""]);
    absent(&r.fichier.texte, &["commentaire"]);
}
#[test]
fn barre_d_une_expression_reguliere_gardee() {
    contient(&forti(&http(" http-request deny if { path_reg ^/a\\.php$ }")).fichier.texte, &["\"^/a\\\\.php("]);
}
#[test]
fn reseau_ramene_a_son_adresse() {
    contient(&f5(&http(" http-request deny if { src 10.1.2.3/8 172.16.5.1/255.255.0.0 192.0.2.7 }")).fichier.texte, &["{ 10.0.0.0/8 172.16.0.0/16 192.0.2.7 }"]);
}
#[test]
fn ligne_illisible_signalee() {
    a_regler(&f5(&http(" http-request deny if { path \"/x }")), "Ligne illisible");
}
#[test]
fn variable_d_environnement_jamais_resolue() {
    for r in deux(&http(" http-request deny if { path \"$PATH\" }")) {
        a_regler(&r, "Variable d'environnement");
        elargi(&r, "refus non repris");
    }
}
#[test]
fn bloc_conditionnel_indecidable_laisse_de_cote() {
    let r = f5(&http(".if defined(X)\n http-request deny if { path /a }\n.else\n http-request deny if { path /b }\n.endif\n.if 0\n http-request deny if { path /c }\n.else\n http-request deny if { path /d }\n.endif"));
    a_regler(&r, "Bloc .if");
    contient(&r.fichier.texte, &["\"/d\""]);
    absent(&r.fichier.texte, &["\"/a\"", "\"/b\"", "\"/c\""]);
}
#[test]
fn defaults_le_plus_proche_ou_nomme() {
    let t = "defaults a\n mode http\n timeout client 10s\ndefaults b\n mode tcp\n timeout client 20s\nlisten x\n bind 192.0.2.1:80\n server s 10.0.0.1:80\nlisten y from a\n bind 192.0.2.2:80\n server s 10.0.0.1:80\n";
    let s = f5(t).adc.services;
    assert_eq!((s[0].http, s[0].delais.client), (false, Some(20_000)));
    assert_eq!((s[1].http, s[1].delais.client), (true, Some(10_000)));
}
#[test]
fn regle_d_acces_heritee_de_defaults_nommee() {
    let t = "defaults d\n mode http\n acl m src 203.0.113.0/24\n http-request deny if m\nfrontend f from d\n bind 192.0.2.1:80\n default_backend b\nbackend b from d\n server s 10.0.0.1:80\n";
    contient(&f5(t).fichier.texte, &["tcp address matches values { 203.0.113.0/24 }", "forward reset"]);
    let r = forti(t);
    contient(&r.fichier.texte, &["send-403-forbidden", "203.0.113.0/24"]);
    // Héritée par le service et par le pool, elle n'est écrite qu'une fois.
    assert_eq!(r.fichier.texte.matches("203.0.113.0/24").count(), 1);
}
#[test]
fn acl_de_defaults_invisible_dans_le_proxy() {
    let t = "defaults d\n mode http\n acl m src 203.0.113.0/24\nfrontend f from d\n bind 192.0.2.1:80\n http-request deny if m\n default_backend b\nbackend b from d\n server s 10.0.0.1:80\n";
    elargi(&f5(t), "ACL m absente");
}
#[test]
fn defaults_absente_signalee() {
    a_regler(&f5("frontend f from rien\n mode http\n bind 192.0.2.1:80\n"), "Section defaults");
}
#[test]
fn conf_non_reconnue_refusee() {
    for t in ["", "server {\n listen 80;\n}\n", "config system global\nend\n"] {
        assert!(convertir(t, Cible::F5).is_err());
    }
}

// ---- Écoutes

#[test]
fn ecoute_sur_toutes_les_adresses_a_completer() {
    for r in deux(&http(" bind *:8080")) {
        contient(&r.fichier.texte, &["A_COMPLETER"]);
        absent(&r.fichier.texte, &["0.0.0.0:", "any:80", "set ip 0.0.0.0"]);
        a_regler(&r, "toutes ses adresses");
    }
}
#[test]
fn ecoute_locale_jamais_publiee() {
    for r in deux(&http(" bind 127.0.0.1:9000")) {
        absent(&r.fichier.texte, &["127.0.0.1", "9000"]);
        contient(&r.rapport(), &["non publiée"]);
    }
}
#[test]
fn plage_de_ports_jamais_elargie() {
    let r = f5(&http(" bind 192.0.2.11:8000-8002\n bind 192.0.2.12:1000-9000"));
    contient(&r.fichier.texte, &["192.0.2.11:8000", "192.0.2.11:8001", "192.0.2.11:8002"]);
    absent(&r.fichier.texte, &["192.0.2.12"]);
    a_regler(&r, "Plage de ports");
}
#[test]
fn ipv6() {
    let t = "listen l\n bind [2001:db8::1]:25\n server s [2001:db8::2]:25\n";
    contient(&f5(t).fichier.texte, &["destination /Common/2001:db8::1.25", "/Common/2001:db8::2.25 {", "source ::/0"]);
    contient(&forti(t).fichier.texte, &["set ip6 2001:db8::2", "set addr-type ipv6"]);
}
#[test]
fn en_tete_proxy_attendu_signale() {
    for r in deux("frontend f\n mode http\n bind 192.0.2.1:80 accept-proxy\n http-request deny unless { src 10.0.0.0/8 }\n default_backend b\nbackend b\n mode http\n server s 10.0.0.1:80\n") {
        a_regler(&r, "accept-proxy");
        elargi(&r, "refus non repris");
    }
}
#[test]
fn service_desactive_le_reste() {
    contient(bloc(&f5(&http(" disabled")), "ltm virtual"), &["\n    disabled\n"]);
    contient(bloc(&forti(&http(" disabled")), "config load-balance virtual-server"), &["set status disable"]);
    absent(bloc(&f5(&http("")), "ltm virtual"), &["\n    disabled\n"]);
}

// ---- Contrôle d'accès

#[test]
fn refus_sauf_un_reseau() {
    let t = http(" http-request deny unless { src 10.0.0.0/8 }");
    let r = f5(&t);
    contient(bloc(&r, "ltm virtual"), &["source 10.0.0.0/8"]);
    let r = forti(&t);
    contient(bloc(&r, "config load-balance content-rewriting"), &["send-403-forbidden", "\"10.0.0.0/8\"", "set reverse enable"]);
}
#[test]
fn refus_sauf_plusieurs_reseaux_garde_tout() {
    let t = http(" acl lan src 10.0.0.0/8\n acl lan src 192.168.0.0/255.255.0.0\n http-request deny if !lan");
    let r = f5(&t);
    contient(bloc(&r, "ltm policy"), &["not matches values { 10.0.0.0/8 192.168.0.0/16 }", "forward reset"]);
    contient(bloc(&r, "ltm virtual"), &["source 0.0.0.0/0"]);
    let b = forti(&t);
    let b = bloc(&b, "config load-balance content-rewriting");
    assert_eq!(b.matches("set reverse enable").count(), 2, "{b}");
}
#[test]
fn refus_non_traduisible_nomme() {
    for l in ["http-request deny if { sc_http_req_rate(0) gt 100 }", "http-request deny if { src -f /etc/liste }", "http-request deny if absente"] {
        for r in deux(&http(&format!(" {l}"))) {
            elargi(&r, "refus non repris");
            assert!(r.a_regler().iter().any(|p| p.0.contains("ligne 4") && p.1 == "http-request deny"), "{:?}", r.a_regler());
        }
    }
}
#[test]
fn debit_et_script_signales() {
    for r in deux(&http(" http-request track-sc0 src\n http-request lua.verif")) {
        for x in ["http-request track-sc0", "http-request lua.verif"] {
            elargi(&r, x);
        }
    }
}
#[test]
fn casse_respectee() {
    let t = http(" http-request deny if { path_beg /Admin }\n http-request deny if { path_beg -i /prive }");
    let r = f5(&t);
    contient(&r.fichier.texte, &["starts-with values { \"/Admin\" } case-sensitive", "starts-with values { \"/prive\" } case-insensitive"]);
    let r = forti(&t);
    contient(&r.fichier.texte, &["set content \"^/Admin\"\n        set ignore-case disable", "set content \"^/prive\"\n        set ignore-case enable"]);
}
#[test]
fn acl_de_meme_nom_ou_termes_et() {
    let r = f5(&http(" acl a path /x\n acl a path /y\n acl g method GET\n http-request deny if a g"));
    let b = bloc(&r, "ltm policy");
    // (x ou y) et GET : une règle de refus à deux conditions.
    assert_eq!(b.matches("forward reset").count(), 1, "{b}");
    contient(b, &["equals values { \"/x\" \"/y\" }", "equals values { \"GET\" }"]);
}
#[test]
fn refus_partiel_garde_ce_qui_est_compris() {
    let r = f5(&http(" http-request deny if { path /a } or { nbsrv(b) lt 1 }"));
    contient(&r.fichier.texte, &["\"/a\""]);
    elargi(&r, "refus non repris en partie");
}
#[test]
fn dispense_avant_refus() {
    let t = http(" http-request allow if { path /ok }\n http-request deny if { path_beg /o }");
    let r = f5(&t);
    let b = bloc(&r, "ltm policy");
    contient(b, &["starts-with values { \"/o\" }", "not equals values { \"/ok\" }"]);
    // Une dispense inconnue rend le service plus strict, jamais plus ouvert.
    let r = f5(&http(" http-request allow if { nbsrv(b) gt 1 }\n http-request deny if { path_beg /o }"));
    contient(bloc(&r, "ltm policy"), &["starts-with values { \"/o\" }", "forward reset"]);
    contient(&r.rapport(), &["Dispense non reprise"]);
}
#[test]
fn refus_propre_a_un_pool_limite_a_ce_pool() {
    let t = "frontend f\n mode http\n bind 192.0.2.1:80\n use_backend a if { path_beg /a }\n default_backend b\nbackend a\n mode http\n http-request deny if { src 203.0.113.0/24 }\n server s 10.0.0.1:80\nbackend b\n mode http\n http-request deny if { path_end z }\n server s 10.0.0.2:80\n";
    let r = f5(t);
    let b = bloc(&r, "ltm policy");
    let (refus, route) = (b.find("forward reset").unwrap(), b.find("pool_a").unwrap());
    assert!(refus < route);
    contient(&b[..route], &["\"/a\"", "203.0.113.0/24"]);
    // Côté FortiADC, le refus de b doit exclure les demandes déjà parties vers a.
    let r = forti(t);
    let i = r.fichier.texte.find("*z(").unwrap();
    contient(&r.fichier.texte[i..i + 300], &["\"^/a\"", "set reverse enable"]);
}
#[test]
fn refus_url_non_contournable_par_une_chaine_de_requete() {
    let r = forti(&http(" http-request deny if { path /admin } or { path_reg ^/prive$ } or { path_end .php }"));
    contient(&r.fichier.texte, &["\"^/admin(\\\\x3f.*|)$\"", "\"^/prive(\\\\x3f.*|)$\"", "\\\\.php(\\\\x3f.*|)$\""]);
}
#[test]
fn expression_reguliere_impossible_vers_f5() {
    elargi(&f5(&http(" http-request deny if { path_reg ^/a.*z }")), "expression régulière");
}
#[test]
fn refus_tcp() {
    let t = tcp(" tcp-request connection reject if { src 203.0.113.0/24 }\n server s 10.0.0.1:25");
    contient(&f5(&t).fichier.texte, &["requires { tcp }", "203.0.113.0/24", "forward reset"]);
    elargi(&forti(&t), "refus de connexions TCP");
}
#[test]
fn filtre_externe_signale() {
    elargi(&f5(&http(" filter spoe engine x config /etc/x")), "spoe");
}
#[test]
fn service_jamais_desactive_par_la_conversion() {
    for r in deux(&http(" http-request auth realm x")) {
        absent(&r.fichier.texte, &["    disabled\n", "set status disable"]);
    }
}

// ---- Authentification : bloquée tant qu'elle n'est pas remise

const VERS_B: &str = "backend b\n mode http\n server s 10.0.0.1:8080\n";
/// Morceaux de la conf qui coupent du trafic : règles de policy F5 ou content-rewriting.
fn blocages(r: &Resultat) -> Vec<&str> {
    let t = &r.fichier.texte;
    if r.fichier.id == "f5" {
        t.split("\n        r").filter(|b| b.contains("forward reset")).collect()
    } else {
        t.split("config load-balance content-rewriting").skip(1).map(|b| b.split("\nend\n").next().unwrap()).filter(|b| b.contains("send-403")).collect()
    }
}
#[track_caller]
fn bloque(r: &Resultat, l: &[&str]) {
    let p = r.a_regler();
    assert!(p[0].2.starts_with(BLOQUE), "{p:#?}");
    assert!(p.iter().any(|p| p.2.starts_with(BLOQUE) && l.iter().all(|x| p.2.contains(x))), "{l:?} absent de {p:#?}");
    let rapport = r.rapport();
    contient(rapport.lines().nth(2).unwrap(), &["À régler avant la mise en production", "\"Bloqué : authentification à remettre\""]);
}
/// Le service existe, reste actif et n'a plus aucun pool.
#[track_caller]
fn entierement_bloque(r: &Resultat) {
    if r.fichier.id == "f5" {
        absent(bloc(r, "ltm virtual"), &["\n    pool ", "\n    disabled\n"]);
        absent(&r.fichier.texte, &["forward select"]);
    } else {
        let v = bloc(r, "config load-balance virtual-server");
        absent(v, &["load-balance-pool", "content-routing"]);
        contient(v, &["set status enable"]);
    }
}
#[test]
fn auth_bloque_le_chemin_protege_et_lui_seul() {
    for regle in ["http-request auth realm x if { path_beg /admin } !{ http_auth(u) }", "http-request deny if { path_beg /admin } !{ http_auth(u) }", "http-request auth if { path_beg /admin } !{ http_auth_group(u) chefs }"] {
        for r in deux(&http(&format!(" {regle}"))) {
            bloque(&r, &["« f »", "/admin", "ligne 4"]);
            let b = blocages(&r);
            assert_eq!(b.len(), 1, "{b:?}");
            contient(b[0], &["/admin"]);
            // La page voisine garde son chemin vers les serveurs.
            contient(&r.fichier.texte, if r.fichier.id == "f5" { &["    pool /Common/pool_b"] } else { &["set load-balance-pool \"pool_b\""] });
        }
    }
}
#[test]
fn auth_sauf_reseau_interne() {
    for l in ["http-request auth unless { src 10.0.0.0/8 192.168.0.0/16 } or { http_auth(u) }", "http-request deny unless { src 10.0.0.0/8 192.168.0.0/16 } or { http_auth(u) }", "http-request allow if { src 10.0.0.0/8 192.168.0.0/16 }\n http-request auth unless { http_auth(u) }"] {
        let [a, b] = deux(&http(&format!(" {l}")));
        contient(blocages(&a)[0], &["not matches values { 10.0.0.0/8 192.168.0.0/16 }"]);
        assert_eq!(blocages(&b)[0].matches("set reverse enable").count(), 2);
        for r in [a, b] {
            bloque(&r, &["sauf adresse cliente 10.0.0.0/8, 192.168.0.0/16"]);
            contient(&r.fichier.texte, &["pool_b"]);
        }
    }
}
#[test]
fn auth_par_dispense_puis_refus() {
    for r in deux(&http(" acl ok http_auth(u)\n http-request allow if ok\n http-request deny if { path_beg /admin }")) {
        bloque(&r, &["/admin", "http-request deny, ligne 6"]);
        assert_eq!(blocages(&r).len(), 1);
    }
}
#[test]
fn auth_de_tout_un_service_http() {
    for r in deux(&http(" http-request auth realm x unless { http_auth(u) }")) {
        bloque(&r, &["tout le service"]);
        entierement_bloque(&r);
        assert_eq!(blocages(&r).len(), 1);
        contient(&r.rapport(), &["Vérifier qu'aucune connexion n'aboutit"]);
    }
}
#[test]
fn auth_dans_l_ordre_d_evaluation() {
    // Le refus placé avant reste avant, la redirection placée après reste après.
    let t = http(" http-request deny if { path /x }\n http-request auth if { path_beg /admin }\n http-request redirect location https://example.com/ if { path_beg /a }");
    let r = f5(&t);
    let i = |x: &str| r.fichier.texte.find(x).unwrap();
    assert!(i("\"/x\"") < i("\"/admin\"") && i("\"/admin\"") < i("\"/a\""));
    let r = forti(&t);
    contient(&r.fichier.texte, &["set content-rewriting-list cw_f cw_f_2 cw_f_3"]);
    contient(blocages(&r)[1], &["^/admin"]);
}
#[test]
fn auth_d_un_pool_partage_par_deux_services() {
    let t = "frontend f1\n mode http\n bind 192.0.2.1:80\n use_backend prive if { path_beg /p }\n default_backend b\nfrontend f2\n mode http\n bind 192.0.2.2:80\n use_backend prive if { hdr(host) p.example.com }\n default_backend b\nbackend prive\n mode http\n http-request auth unless { http_auth(u) }\n server s 10.0.0.9:80\n".to_string() + VERS_B;
    for r in deux(&t) {
        bloque(&r, &["« f1 »", "/p", "ligne 13"]);
        bloque(&r, &["« f2 »", "p.example.com", "ligne 13"]);
        let b = blocages(&r);
        assert_eq!(b.len(), 2, "{b:?}");
        contient(b[0], &["/p"]);
        contient(b[1], &["example"]);
        contient(&r.fichier.texte, &["pool_b"]);
    }
}
#[test]
fn auth_du_pool_par_defaut_laisse_les_autres_routes() {
    let t = "frontend f\n mode http\n bind 192.0.2.1:80\n use_backend b if { path_beg /public }\n default_backend prive\nbackend prive\n mode http\n http-request auth\n server s 10.0.0.9:80\n".to_string() + VERS_B;
    let r = f5(&t);
    bloque(&r, &["« f »"]);
    let p = bloc(&r, "ltm policy");
    assert!(p.find("pool_b").unwrap() < p.find("forward reset").unwrap(), "{p}");
    absent(p, &["pool_prive"]);
    let r = forti(&t);
    bloque(&r, &["sauf chemin commençant par /public"]);
    contient(blocages(&r)[0], &["^/public", "set reverse enable"]);
}
#[test]
fn auth_heritee_de_defaults() {
    let t = "defaults d\n mode http\n http-request auth if { path_beg /admin } !{ http_auth(u) }\nfrontend f from d\n bind 192.0.2.1:80\n default_backend b\nfrontend g from d\n bind 192.0.2.2:80\n default_backend b\nbackend b from d\n server s 10.0.0.1:80\n";
    for r in deux(t) {
        bloque(&r, &["« f »", "/admin", "ligne 3"]);
        bloque(&r, &["« g »", "/admin", "ligne 3"]);
        assert_eq!(blocages(&r).len(), 2);
    }
}
#[test]
fn auth_heritee_par_le_pool_seul() {
    let t = "defaults d\n mode http\n http-request auth\ndefaults\n mode http\nfrontend f\n bind 192.0.2.1:80\n default_backend b\nbackend b from d\n server s 10.0.0.1:80\n";
    for r in deux(t) {
        bloque(&r, &["« f »", "tout le service", "ligne 3"]);
        entierement_bloque(&r);
    }
}
#[test]
fn auth_a_condition_impossible_bloque_plus_large() {
    // F5 ne connaît pas les expressions régulières : le début fixe du chemin suffit à tout couvrir.
    let t = http(" http-request auth if { path_reg ^/admin/[a-z]+$ } !{ http_auth(u) }");
    let r = f5(&t);
    contient(blocages(&r)[0], &["starts-with values { \"/admin/\" }"]);
    bloque(&r, &["Blocage plus large"]);
    contient(blocages(&forti(&t))[0], &["^/admin/[a-z]+"]);
    // Rien de fixe dans le chemin : l'hôte entier.
    let r = f5(&http(" http-request auth if { hdr(host) a.example.com } { path_reg admin }"));
    contient(blocages(&r)[0], &["a.example.com"]);
    absent(blocages(&r)[0], &["admin\""]);
    // Rien du tout : le service entier.
    for l in ["http-request auth if { nbsrv(b) gt 1 }", "http-request auth unless { src -f /etc/internes }"] {
        for r in deux(&http(&format!(" {l}"))) {
            bloque(&r, &["tout le service", "Blocage plus large"]);
            entierement_bloque(&r);
        }
    }
    // Un « ou » dans l'expression : le premier début ne couvre pas tout.
    entierement_bloque(&f5(&http(" http-request auth if { path_reg ^/a|/admin }")));
}
#[test]
fn auth_derriere_une_route_perdue() {
    let t = "frontend f\n mode http\n bind 192.0.2.1:80\n use_backend prive if { path_reg ^/prive/x }\n default_backend b\nbackend prive\n mode http\n http-request auth\n server s 10.0.0.9:80\n".to_string() + VERS_B;
    let r = f5(&t);
    a_regler(&r, "Routage non repris");
    contient(blocages(&r)[0], &["starts-with values { \"/prive/x\" }"]);
}
#[test]
fn auth_trop_de_conditions_reste_bloquee() {
    let l: String = (0..8).map(|i| format!(" acl a{i} path /x{i}\n acl a{i} hdr(host) h{i}\n")).collect();
    let c = (0..8).map(|i| format!("a{i}")).collect::<Vec<_>>().join(" ");
    for r in deux(&http(&format!("{l} http-request auth if {c}"))) {
        bloque(&r, &["conditions trop nombreuses"]);
        entierement_bloque(&r);
    }
}
#[test]
fn auth_par_variable() {
    for l in ["http-request set-var(txn.ok) http_auth(u)\n http-request deny if { path_beg /admin } !{ var(txn.ok) -m bool }", "acl ok http_auth(u)\n http-request set-var(txn.non) bool(true) if !ok\n http-request deny if { path_beg /admin } { var(txn.non) -m bool }"] {
        for r in deux(&http(&format!(" {l}"))) {
            bloque(&r, &["/admin"]);
            contient(blocages(&r)[0], &["/admin"]);
        }
    }
}
#[test]
fn auth_en_sens_inverse() {
    for r in deux(&http(" http-request deny if { path_beg /a } { http_auth(u) 0 }")) {
        bloque(&r, &["/a"]);
    }
    // Un refus réservé à un groupe ne vise personne sans compte.
    for r in deux(&http(" http-request deny if { http_auth_group(u) bannis }")) {
        assert!(blocages(&r).is_empty());
        a_regler(&r, "réservée aux utilisateurs reconnus");
    }
}
#[test]
fn auth_dans_un_bloc_indecidable_ou_illisible() {
    for l in [".if defined(X)\n http-request auth\n.endif", "http-request auth realm \"x"] {
        for r in deux(&http(l)) {
            bloque(&r, &["tout le service"]);
            entierement_bloque(&r);
        }
    }
    absent(&f5(&http(".if 0\n http-request auth\n.endif")).rapport(), &[BLOQUE]);
}
#[test]
fn auth_d_un_service_tcp() {
    let t = tcp(" tcp-request content reject unless { http_auth(u) }\n server s 10.0.0.1:25");
    for r in deux(&t) {
        bloque(&r, &["« l »", "tout le service", "ligne 3"]);
        entierement_bloque(&r);
        contient(&r.rapport(), &["Vérifier qu'aucune connexion n'aboutit"]);
        absent(&r.fichier.texte, &["ltm policy"]);
    }
    // FortiADC ne sait pas refuser une partie d'un service TCP.
    let t = tcp(" tcp-request content reject if { src 203.0.113.0/24 } !{ http_auth(u) }\n server s 10.0.0.1:25");
    contient(blocages(&f5(&t))[0], &["203.0.113.0/24"]);
    let r = forti(&t);
    bloque(&r, &["Blocage peut-être plus large"]);
    entierement_bloque(&r);
}
#[test]
fn certificat_client_exige_sans_autorite() {
    for r in deux(&https("verify required")) {
        bloque(&r, &["« f »", "tout le service", "verify required"]);
        entierement_bloque(&r);
    }
    for r in deux(&https("verify required ca-file /etc/ca/clients.pem")) {
        absent(&r.rapport(), &[BLOQUE]);
        contient(&r.fichier.texte, &["pool_b"]);
    }
}
#[test]
fn statistiques_avec_compte() {
    // Sans blocage, le chemin de la page mènerait aux serveurs.
    for (l, x) in [(" stats uri /etat?x\n stats auth a:SECRETXYZ", "/etat"), (" stats auth a:SECRETXYZ", "/haproxy")] {
        for r in deux(&http(l)) {
            bloque(&r, &["« f »", x, "stats auth"]);
            contient(blocages(&r)[0], &[x]);
            contient(&r.fichier.texte, &["pool_b"]);
            absent(&(r.fichier.texte.clone() + &r.rapport()), &["SECRETXYZ"]);
        }
    }
    // Service réservé à la page : rien n'est publié. Service TCP : la source ignore ces lignes.
    let r = f5("listen s\n mode http\n bind 192.0.2.1:8404\n stats auth a:SECRETXYZ\nlisten l\n bind 192.0.2.1:25\n stats auth a:SECRETXYZ\n server a 10.0.0.1:25\n");
    bloque(&r, &["« s »", "non publié", "ligne 4"]);
    contient(bloc(&r, "ltm virtual"), &["192.0.2.1:25", "pool /Common/pool_l"]);
}
#[test]
fn autres_protections_perdues_restent_actives() {
    for l in ["http-request deny if { sc_http_req_rate(0) gt 100 }", "http-request lua.verif", "http-request deny if { src -f /x }", "http-request allow if { http_auth(u) }\n http-request deny if { src -f /x }"] {
        for r in deux(&http(&format!(" {l}"))) {
            elargi(&r, "");
            absent(&r.rapport(), &[BLOQUE]);
            contient(&r.fichier.texte, &["pool_b"]);
            assert!(blocages(&r).is_empty());
        }
    }
}
#[test]
fn redirection_vers_la_page_de_connexion() {
    let r = f5(&http(" http-request redirect location https://example.com/login if { path_beg /admin } !{ http_auth(u) }"));
    let p = bloc(&r, "ltm policy");
    assert!(p.find("https://example.com/login").unwrap() < p.find("pool_b").unwrap() && p.contains("\"/admin\""));
}

// ---- Routage, redirections, en-têtes

#[test]
fn sans_pool_par_defaut_refuse() {
    let t = "frontend f\n mode http\n bind 192.0.2.1:80\n use_backend a if { hdr(host) -i a.example.com }\nbackend a\n mode http\n server s 10.0.0.1:80\n";
    let r = f5(t);
    absent(bloc(&r, "ltm virtual"), &["\n    pool "]);
    assert!(bloc(&r, "ltm policy").trim_end().rfind("forward reset") > bloc(&r, "ltm policy").rfind("pool_a"));
    let r = forti(t);
    let b = bloc(&r, "config load-balance content-rewriting");
    contient(b, &["send-403-forbidden", "a\\\\.example\\\\.com", "set reverse enable"]);
}
#[test]
fn regle_finale_vers_le_pool_par_defaut() {
    let t = http(" use_backend c if { path_beg /c }") + "backend c\n mode http\n server s 10.0.0.3:80\n";
    let r = f5(&t);
    let b = bloc(&r, "ltm policy");
    assert!(b.rfind("pool_b").unwrap() > b.rfind("conditions").unwrap(), "{b}");
    contient(&forti(&t).fichier.texte, &["set content-routing-list cr_f_c cr_f_b"]);
}
#[test]
fn use_backend_dynamique_signale() {
    a_regler(&f5(&http(" use_backend %[req.hdr(host),lower]")), "use_backend vers un nom calculé");
}
#[test]
fn route_non_comprise_signalee() {
    let t = http(" use_backend c if { path_reg ^/c }") + "backend c\n mode http\n server s 10.0.0.3:80\n";
    a_regler(&f5(&t), "Routage non repris");
}
#[test]
fn redirection_https_selon_l_ecoute() {
    let t = "frontend f\n mode http\n bind 192.0.2.1:80\n bind 192.0.2.1:443 ssl crt /c/x.example.com.pem\n http-request redirect scheme https code 301 unless { ssl_fc }\n default_backend b\nbackend b\n mode http\n server s 10.0.0.1:80\n";
    let r = f5(t);
    assert_eq!(r.fichier.texte.matches("http-reply redirect location \"tcl:https://[HTTP::host][HTTP::uri]\" code 301").count(), 1);
    let v443 = r.fichier.texte.split("ltm virtual ").find(|b| b.contains("192.0.2.1:443")).unwrap();
    absent(v443, &["policies"]);
    let r = forti(t);
    assert_eq!(r.fichier.texte.matches("set redirect \"https://$0/$1\"").count(), 1);
}
#[test]
fn redirection_perdue_ne_laisse_pas_passer() {
    let t = http(" http-request redirect location https://u:motdepasse@example.com/");
    for r in deux(&t) {
        a_regler(&r, "Redirection vers une adresse non reprise");
        absent(&(r.fichier.texte.clone() + &r.rapport()), &["motdepasse"]);
    }
    contient(&f5(&t).fichier.texte, &["forward reset"]);
    contient(&forti(&t).fichier.texte, &["send-403-forbidden"]);
}
#[test]
fn en_tetes_repris() {
    let t = http(" http-request set-header X-Real-IP %[src]\n http-request del-header X-Admin\n http-response set-header X-Frame-Options DENY");
    contient(&f5(&t).fichier.texte, &["http-header replace name X-Real-IP value \"tcl:[IP::client_addr]\"", "http-header remove name X-Admin", "http-header response replace name X-Frame-Options value \"DENY\""]);
    let r = forti(&t);
    contient(&r.fichier.texte, &["config client-request-header-erase", "\"X-Admin\"", "\"X-Frame-Options:DENY\""]);
    a_regler(&r, "X-Real-IP");
}
#[test]
fn en_tete_client_retire_si_valeur_perdue() {
    // Sinon le client pourrait imposer lui-même la valeur attendue par le serveur.
    contient(&f5(&http(" http-request set-header X-Client-CN %{+Q}[ssl_c_s_dn(cn)]")).fichier.texte, &["http-header remove name X-Client-CN"]);
}
#[test]
fn texte_jamais_interprete_par_la_cible() {
    let r = f5(&http(" http-request set-header X-A \"%[src][exec rm]\""));
    absent(&r.fichier.texte, &["exec rm"]);
    a_regler(&r, "X-A");
    let r = f5(&http(" http-request set-header X-A \"a\\\"} evil\""));
    contient(&r.fichier.texte, &["value \"a\\\"} evil\""]);
}
#[test]
fn xff_seulement_si_demande() {
    absent(&f5(&http("")).fichier.texte, &["insert-xforwarded-for"]);
    contient(&f5(&http(" option forwardfor")).fichier.texte, &["insert-xforwarded-for enabled"]);
    contient(&forti(&http("")).fichier.texte, &["set http-x-forwarded-for disable"]);
    contient(&forti(&http(" option forwardfor")).fichier.texte, &["set http-x-forwarded-for enable"]);
}

// ---- TLS

#[test]
fn certificat_serveur_verifie_par_defaut() {
    let t = tcp(" server s 10.0.0.1:443 ssl ca-file /etc/ca/interne.pem verifyhost s.example.com");
    contient(&f5(&t).fichier.texte, &["peer-cert-mode require", "ca-file /Common/interne.crt", "authenticate-name s.example.com"]);
    let r = forti(&t);
    contient(&r.fichier.texte, &["set server-cert-verify verif_interne", "set ssl enable"]);
    elargi(&r, "nom inscrit dans le certificat");
}
#[test]
fn verification_coupee_par_global_ou_par_serveur() {
    let r = f5(&("global\n ssl-server-verify none\n".to_string() + &tcp(" server s 10.0.0.1:443 ssl")));
    contient(&r.fichier.texte, &["peer-cert-mode ignore"]);
    let r = forti(&tcp(" server s 10.0.0.1:443 ssl verify none"));
    absent(&r.fichier.texte, &["server-cert-verify"]);
    contient(&r.rapport(), &["Certificat du serveur non vérifié, comme dans la source"]);
}
#[test]
fn verification_sans_autorite_a_completer() {
    let r = f5(&tcp(" server s 10.0.0.1:443 ssl"));
    contient(&r.fichier.texte, &["peer-cert-mode require", "ca-file /Common/A_COMPLETER.crt"]);
    a_regler(&r, "autorité absente");
}
#[test]
fn nom_du_certificat_serveur() {
    // SNI fixe : c'est aussi le nom contrôlé.
    contient(&f5(&tcp(" server s 10.0.0.1:443 ssl ca-file c.pem sni str(a.example.com)")).fichier.texte, &["authenticate-name a.example.com", "server-name a.example.com"]);
    elargi(&f5(&http("").replace("10.0.0.1:8080", "10.0.0.1:443 ssl ca-file c.pem sni req.hdr(host)")), "nom du certificat");
    contient(&f5(&tcp(" server s 10.0.0.1:443 ssl ca-file c.pem")).rapport(), &["Nom du certificat du serveur non contrôlé, comme dans la source"]);
}
#[test]
fn tls_herite_de_default_server() {
    let r = f5(&tcp(" default-server ssl ca-file c.pem\n server s 10.0.0.1:443\n server t 10.0.0.2:443 no-ssl"));
    contient(bloc(&r, "ltm virtual"), &["sssl_l"]);
    a_regler(&r, "serveurs en clair");
}
#[test]
fn versions_tls_toujours_ecrites() {
    let t = https("");
    contient(&f5(&t).fichier.texte, &["options { dont-insert-empty-fragments no-sslv3 no-tlsv1 no-tlsv1.1 }"]);
    contient(&forti(&t).fichier.texte, &["set ssl-allowed-versions tlsv1.2 tlsv1.3"]);
    contient(&forti(&https("ssl-min-ver TLSv1.0 no-tlsv13")).fichier.texte, &["set ssl-allowed-versions tlsv1.0 tlsv1.1 tlsv1.2\n"]);
}
#[test]
fn certificat_client() {
    let r = f5(&https("verify required ca-file /etc/ca/clients.pem"));
    contient(&r.fichier.texte, &["peer-cert-mode require", "ca-file /Common/clients.crt"]);
    elargi(&f5(&https("verify optional ca-file /etc/ca/clients.pem")), "certificat client facultatif");
    contient(&forti(&https("verify required ca-file /etc/ca/clients.pem")).fichier.texte, &["client-certificate-verify verif_clients", "client-certificate-verify-option required"]);
    elargi(&f5(&https("verify required ca-file c.pem crl-file r.pem")), "révocation");
}
#[test]
fn sni_strict_garde() {
    contient(&f5(&https("strict-sni")).fichier.texte, &["sni-require true"]);
    contient(&forti(&https("strict-sni")).fichier.texte, &["set client-sni-required enable"]);
}
#[test]
fn passage_tls_sans_dechiffrer() {
    let t = "frontend f\n mode tcp\n bind 192.0.2.1:443\n tcp-request inspect-delay 5s\n tcp-request content accept if { req.ssl_hello_type 1 }\n use_backend a if { req.ssl_sni -i a.example.com }\n default_backend b\nbackend a\n server s 10.0.0.1:443\nbackend b\n server s 10.0.0.2:443\n";
    let r = f5(t);
    contient(&r.fichier.texte, &["ssl-extension ssl-client-hello server-name equals values { \"a.example.com\" }"]);
    absent(&r.fichier.texte, &["client-ssl", "server-ssl", "/Common/http "]);
    absent(&r.rapport(), &["Dispense non reprise"]);
    a_regler(&forti(t), "Routage non repris");
}

// ---- Pools

#[test]
fn un_seul_secours_a_la_fois() {
    let t = tcp(" server a 10.0.0.1:25\n server b 10.0.0.2:25 backup\n server c 10.0.0.3:25 backup");
    let r = f5(&t);
    contient(bloc(&r, "ltm pool"), &["min-active-members 1", "priority-group 1000", "priority-group 999", "priority-group 998"]);
    let r = f5(&(t.clone() + " option allbackups\n"));
    assert_eq!(r.fichier.texte.matches("priority-group 500").count(), 2);
    contient(&forti(&t).rapport(), &["Plusieurs serveurs de secours"]);
}
#[test]
fn poids_et_etat() {
    let t = tcp(" server a 10.0.0.1:25 weight 3\n server b 10.0.0.2:25\n server c 10.0.0.3:25 weight 0\n server d 10.0.0.4:25 disabled");
    let r = f5(&t);
    contient(bloc(&r, "ltm pool"), &["ratio-member", "ratio 3", "ratio 1", "session user-disabled\n        }", "state user-down"]);
    contient(&forti(&t).fichier.texte, &["set pool_member_weight 3", "set status maintain", "set status disable"]);
}
#[test]
fn test_de_sante_seulement_si_demande() {
    absent(&f5(&http("")).fichier.texte, &["ltm monitor", "monitor /"]);
    contient(&forti(&http("")).fichier.texte, &["set health-check-ctrl disable"]);
    let t = tcp(" server a 10.0.0.1:25 check inter 2000 fall 3\n server b 10.0.0.2:25");
    let r = f5(&t);
    contient(&r.fichier.texte, &["interval 2\n    timeout 7"]);
    assert_eq!(r.fichier.texte.matches("monitor /Common/mon_l").count(), 1);
    contient(&forti(&t).fichier.texte, &["set health-check-inherit disable"]);
}
#[test]
fn test_de_sante_http() {
    let t = "listen l\n mode http\n bind 192.0.2.1:80\n option httpchk\n http-check send meth GET uri /etat ver HTTP/1.1 hdr Host a.example.com hdr X-Api-Key SECRETXYZ\n http-check expect status 200-299\n server s 10.0.0.1:80 check\n";
    let r = f5(t);
    contient(&r.fichier.texte, &["send \"GET /etat HTTP/1.1\\r\\nHost: a.example.com\\r\\nConnection: close\\r\\n\\r\\n\"", "recv \"HTTP/1.[01] 2[0-9][0-9]\""]);
    absent(&(r.fichier.texte.clone() + &r.rapport()), &["SECRETXYZ"]);
    contient(&forti(t).rapport(), &["un seul statut"]);
    // Sans méthode, la source envoie OPTIONS et accepte 2xx et 3xx.
    contient(&f5("listen l\n mode http\n bind 192.0.2.1:80\n option httpchk\n server s 10.0.0.1:80 check\n").fichier.texte, &["OPTIONS / HTTP/1.0", "HTTP/1.[01] [23]"]);
}
#[test]
fn persistance_cookie_et_adresse() {
    let t = "listen l\n mode http\n bind 192.0.2.1:80\n cookie SRV insert httponly\n server s 10.0.0.1:80 cookie s1\n";
    contient(&f5(t).fichier.texte, &["cookie-name \"SRV\"", "httponly enabled", "secure disabled"]);
    contient(&forti(t).fichier.texte, &["set type insert-cookie", "set cookie-secure disable", "set pool_member_cookie \"s1\""]);
    let t = tcp(" stick-table type ip size 1m expire 30m\n stick on src\n server s 10.0.0.1:25");
    contient(&f5(&t).fichier.texte, &["mask 255.255.255.255", "timeout 1800"]);
    contient(&forti(&t).fichier.texte, &["set type source-address", "set timeout 1800"]);
}
#[test]
fn en_tete_proxy_vers_les_serveurs() {
    let t = tcp(" server s 10.0.0.1:25 send-proxy");
    contient(&f5(&t).fichier.texte, &["ltm rule /Common/ir_send_proxy_v1", "TCP::respond $hdr"]);
    a_regler(&forti(&t), "En-tête PROXY");
    a_regler(&f5(&tcp(" server s 10.0.0.1:25 send-proxy-v2")), "En-tête PROXY");
}
#[test]
fn adresse_du_repartiteur_vers_les_serveurs() {
    contient(&f5(&http("")).fichier.texte, &["type automap"]);
    contient(&forti(&http("")).fichier.texte, &["set client-address disable"]);
    let r = f5(&tcp(" source 0.0.0.0 usesrc clientip\n server s 10.0.0.1:25"));
    contient(&r.fichier.texte, &["type none"]);
    a_regler(&r, "adresse du client");
}
#[test]
fn noms_propres_et_uniques() {
    let t = "listen a:1\n bind 192.0.2.1:25\n server s 10.0.0.1:25\nlisten a_1\n bind 192.0.2.2:25\n server s 10.0.0.1:25\n";
    for r in deux(t) {
        let n: Vec<&String> = r.adc.services.iter().flat_map(|s| &s.vers).collect();
        assert_eq!(n, ["vs_a_1", "vs_a_1_2"]);
    }
}

// ---- Secrets, rapport, exemple

#[test]
fn aucun_secret_en_sortie() {
    let t = format!("userlist u\n user admin password $5$SECRETXYZ\n user b insecure-password SECRETXYZ\n{}", http(
        " stats enable\n stats auth admin:SECRETXYZ\n http-request set-header Authorization \"Basic SECRETXYZ\"\n http-request deny unless { req.hdr(X-Api-Key) SECRETXYZ }\n http-request deny if { urlp(token) SECRETXYZ }\n http-request auth realm SECRETXYZ if { path /a }\n mot-inconnu SECRETXYZ\n option httpchk GET /etat?token=SECRETXYZ\n setenv X SECRETXYZ",
    ));
    for r in deux(&t) {
        absent(&(r.fichier.texte.clone() + &r.rapport() + &format!("{:?}", r.a_regler())), &["SECRETXYZ", "$5$"]);
        elargi(&r, "refus non repris");
        a_regler(&r, "stats auth");
    }
}
#[test]
fn chemin_des_certificats_jamais_recopie() {
    for r in deux(&https("")) {
        absent(&r.fichier.texte, &["/etc/x", ".pem"]);
        contient(&r.rapport(), &["Certificat « www"]);
    }
}
#[test]
fn statistiques_non_publiees() {
    let r = f5("listen s\n mode http\n bind 192.0.2.1:8404\n stats enable\n stats uri /\nlisten l\n bind 192.0.2.1:25\n server a 10.0.0.1:25\n");
    absent(&r.fichier.texte, &["8404"]);
    contient(&r.rapport(), &["Service réservé aux statistiques"]);
}
#[test]
fn rapport_sans_formule() {
    assert!(f5(&http("")).rapport().starts_with("\u{feff}\"Type\";\"Source\""));
    contient(&f5("listen =x\n bind 192.0.2.1:25\n server a 10.0.0.1:25\n").rapport(), &["\"'=x\""]);
}
#[test]
fn acces_elargi_en_tete_du_rapport() {
    let r = f5(&http(" bind *:81\n http-request lua.verif\n http-request auth realm x if { path /a }"));
    let l = r.a_regler();
    assert!(l[0].2.starts_with(BLOQUE) && l[1].2.contains("ACCÈS ÉLARGI"), "{l:?}");
}
#[test]
fn conditions_trop_longues_signalees() {
    let l: String = (0..8).map(|i| format!(" acl a{i} path /x{i}\n acl a{i} hdr(host) h{i}\n")).collect();
    let r = f5(&http(&format!("{l} http-request deny if {}", (0..8).map(|i| format!("a{i}")).collect::<Vec<_>>().join(" "))));
    elargi(&r, "condition trop longue");
}
#[test]
fn exemple_complet() {
    let r = f5(EXEMPLE_HAPROXY);
    assert_eq!((r.adc.services.len(), r.adc.pools.len()), (3, 3));
    contient(&r.fichier.texte, &["ltm virtual /Common/vs_fe_https", "/Common/pol_fe_https", "peer-cert-mode require"]);
    assert_eq!(r.fichier.texte.matches('{').count(), r.fichier.texte.matches('}').count());
    absent(&(r.fichier.texte.clone() + &r.rapport()), &["8404", "/etc/haproxy"]);
    let r = forti(EXEMPLE_HAPROXY);
    let lignes = |x: &str| r.fichier.texte.lines().filter(|l| l.trim_start().starts_with(x)).count();
    assert_eq!(lignes("config "), lignes("end"));
    assert_eq!(lignes("edit "), lignes("next"));
}

// ---- Ligne de commande

fn lancer(nom: &str, args: &[&str]) -> (Option<i32>, std::path::PathBuf) {
    let d = std::env::temp_dir().join(format!("sw1tch-adc-{}-{nom}", std::process::id()));
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_sw1tch")).arg("adc").args(args).arg("--sortie").arg(&d).output().unwrap();
    (o.status.code(), d)
}
#[test]
fn ligne_de_commande() {
    let ex = concat!(env!("CARGO_MANIFEST_DIR"), "/exemples/haproxy.cfg");
    let (c, d) = lancer("ok", &[ex, "--vers", "f5"]);
    assert_eq!(c, Some(2));
    assert!(d.join("f5-ltm.conf").exists() && d.join("rapport-migration.csv").exists());
    // Un résultat déjà présent n'est jamais écrasé sans le demander.
    assert_eq!(lancer("ok", &[ex, "--vers", "f5"]).0, Some(1));
    assert_eq!(lancer("ok", &[ex, "--vers", "f5", "--ecraser"]).0, Some(2));
    std::fs::remove_dir_all(&d).unwrap();
    for a in [&[ex][..], &[ex, "--vers", "autre"], &["--vers", "f5"], &[ex, ex, "--vers", "f5"]] {
        assert_eq!(lancer("refus", a).0, Some(1), "{a:?}");
    }
}
#[test]
fn code_zero_si_rien_a_regler() {
    let f = std::env::temp_dir().join(format!("sw1tch-adc-{}.cfg", std::process::id()));
    std::fs::write(&f, tcp(" server s 10.0.0.1:25")).unwrap();
    let (c, d) = lancer("zero", &[f.to_str().unwrap(), "--vers", "f5"]);
    std::fs::remove_file(&f).unwrap();
    std::fs::remove_dir_all(&d).unwrap();
    assert_eq!(c, Some(0));
}

// ---- Relecture : accès qui s'élargissaient sans le dire

/// Services et pools du rapport qui ont ce début de ligne.
fn ligne<'a>(r: &'a str, x: &str) -> &'a str {
    r.lines().find(|l| l.contains(x)).unwrap_or_else(|| panic!("« {x} » absent de :\n{r}"))
}
#[test]
fn anciens_refus_et_filtres_inconnus() {
    for r in deux(&http(" acl adm path_beg /admin\n block if adm\n reqideny ^x\n rspdeny ^y\n reqitarpit ^z\n filter bwlim-in l default-limit 1m")) {
        assert_eq!(blocages(&r).len(), 1);
        contient(blocages(&r)[0], &["/admin"]);
        for x in ["reqideny", "rspdeny", "reqitarpit", "bwlim-in"] {
            elargi(&r, x);
        }
    }
    // Évalué avant http-request, donc hors de portée de ses dispenses.
    contient(blocages(&f5(&http(" http-request allow if { path /admin/ok }\n block if { path_beg /admin }")))[0], &["/admin"]);
    absent(&f5(&http(" http-request allow if { path /admin/ok }\n block if { path_beg /admin }")).fichier.texte, &["/admin/ok"]);
}
#[test]
fn adresse_dans_un_en_tete_jamais_comparee_comme_un_texte() {
    for r in deux(&http(" http-request deny if { hdr(X-Real-IP) -m ip 203.0.113.0/24 }")) {
        elargi(&r, "comparé comme une adresse");
        absent(&r.fichier.texte, &["203.0.113.0"]);
    }
    contient(&f5(&http(" http-request deny if { src -m ip 203.0.113.0/24 }")).fichier.texte, &["203.0.113.0/24"]);
}
#[test]
fn en_tete_a_plusieurs_valeurs() {
    for l in ["hdr(X-Forwarded-For) 203.0.113.5", "hdr_beg(X-Env) a", "hdr(X-Env) -m end a", "hdr_sub(X-Env) a,b"] {
        for r in deux(&http(&format!(" http-request deny if {{ {l} }}"))) {
            elargi(&r, "valeur par valeur");
        }
    }
    let r = f5(&http(" http-request deny if { req.fhdr(X-Env) test } or { hdr_sub(User-Agent) robot }"));
    contient(&r.fichier.texte, &["http-header name X-Env equals", "http-header name User-Agent contains"]);
    // En-tête absent : la source refuse, la cible n'est pas connue.
    elargi(&f5(&http(" http-request deny unless { hdr_sub(User-Agent) robot }")), "peut-être absent");
}
#[test]
fn nom_d_hote_avec_port() {
    for non in ["", "!"] {
        let t = http(&format!(" http-request deny if {non}{{ hdr(host) -i admin.example.com:8080 }}"));
        elargi(&f5(&t), "avec son port");
        contient(&forti(&t).fichier.texte, &["admin\\\\.example\\\\.com:8080"]);
    }
    // Pour une authentification, le nom seul couvre tous les ports.
    contient(blocages(&f5(&http(" http-request auth if { hdr(host) admin.example.com:8080 }")))[0], &["\"admin.example.com\""]);
}
#[test]
fn expression_reguliere_vers_fortiadc() {
    for l in ["^/admin$|^/login$", "(^/prive$)", "\\.jpg", "^/a/?$", "^/a", "^/[0-z]$", "^/\\d$"] {
        for non in ["", "!"] {
            let r = forti(&http(&format!(" http-request deny if {non}{{ path_reg {l} }}")));
            elargi(&r, "expression régulière");
            assert!(blocages(&r).is_empty(), "{l}");
        }
    }
    let r = forti(&http(" http-request deny if { path_reg ^/a/[^/]+/.*x$ }"));
    contient(blocages(&r)[0], &["\"^/a/[^\\\\x3f/]+/[^\\\\x3f]*x(\\\\x3f.*|)$\""]);
    contient(ligne(&r.rapport(), "\"http-request deny\""), &["À vérifier"]);
}
#[test]
fn domaine_dans_une_adresse_complete() {
    let r = forti(&http(" http-request deny if { hdr_dom(referer) -i bad.example.com }"));
    contient(blocages(&r)[0], &["(^|[/.:\\\\x3f])bad\\\\.example\\\\.com([/.:\\\\x3f]|$)"]);
    contient(blocages(&forti(&http(" http-request deny if { path_dom admin }")))[0], &["^([^\\\\x3f]*[/.:]|)admin"]);
}
#[test]
fn certificats_de_meme_nom_distincts() {
    let t = "global\n crt-base /le\nfrontend a\n mode http\n bind 192.0.2.10:443 ssl crt www/fullchain.pem ca-file /pki/public/ca.pem verify required\n default_backend b\nfrontend c\n mode http\n bind 192.0.2.11:443 ssl crt /le/api/fullchain.pem ca-file /pki/interne/ca.pem verify required\n bind 192.0.2.12:443 ssl crt /le/www/fullchain.pem\n default_backend b\n".to_string() + VERS_B;
    let r = f5(&t);
    contient(&r.fichier.texte, &["ca-file /Common/ca.crt", "ca-file /Common/ca_2.crt", "cert /Common/fullchain_2.crt"]);
    absent(&r.fichier.texte, &["/fullchain_3.crt"]);
    contient(&r.rapport(), &["« ca_2 »", "« fullchain_2 »"]);
    absent(&r.rapport(), &["/pki"]);
    contient(&forti(&t).fichier.texte, &["verif_ca\n", "verif_ca_2", "\"fullchain_2\""]);
}
#[test]
fn verification_des_serveurs_la_plus_stricte() {
    let t = "frontend f\n mode http\n bind 192.0.2.1:80\n use_backend a if { path_beg /a }\n default_backend b\nbackend a\n mode http\n server s 10.0.0.1:443 ssl verify none\nbackend b\n mode http\n server s 10.0.0.2:443 ssl verify required ca-file ca.pem verifyhost x.example.com\n server t 10.0.0.3:443 ssl verify none\n";
    let r = f5(t);
    contient(&r.fichier.texte, &["peer-cert-mode require", "authenticate-name x.example.com"]);
    absent(&r.fichier.texte, &["peer-cert-mode ignore"]);
    a_regler(&r, "le plus strict");
    absent(&r.rapport(), &["comme dans la source", "ceux du premier"]);
    let r = forti(t);
    assert_eq!(r.fichier.texte.matches("set server-cert-verify").count(), 1);
    a_regler(&r, "le plus strict");
}
#[test]
fn ecoute_limitee_a_une_interface() {
    for r in deux("listen l\n bind 192.0.2.10:25 interface eth1\n bind 192.0.2.11:25 namespace n1\n server s 10.0.0.1:25\n") {
        elargi(&r, "« interface »");
        elargi(&r, "« namespace »");
    }
}
#[test]
fn en_tete_d_identite_non_retire() {
    for r in deux(&http(" http-request del-header X-Auth- -m beg\n http-request set-header X-Remote-User anonyme if !{ src 10.0.0.0/8 }")) {
        elargi(&r, "del-header");
        a_regler(&r, "En-tête X-Remote-User modifié sous condition");
    }
    // Côté réponse, rien à protéger.
    assert!(f5(&http(" http-response set-header X-A b if { src 10.0.0.0/8 }")).a_regler().is_empty());
}

// ---- Relecture : services coupés

#[test]
fn regles_http_sans_objet_en_mode_tcp() {
    let t = "defaults\n mode http\n http-request redirect scheme https unless { ssl_fc }\n http-request auth\nfrontend sql\n mode tcp\n bind 192.0.2.10:3306\n http-request deny\n default_backend b\nbackend b\n mode tcp\n server s 10.0.0.1:3306\n";
    for r in deux(t) {
        assert!(blocages(&r).is_empty());
        contient(&r.fichier.texte, &["pool_b"]);
        absent(&r.fichier.texte, &["redirect"]);
        absent(&r.rapport(), &["ACCÈS ÉLARGI", BLOQUE]);
        contient(&r.rapport(), &["sans objet pour « sql », en mode TCP"]);
    }
    // Relié à un pool HTTP : ses propres règles restent ignorées, celles du pool comptent.
    let t = "frontend f\n mode tcp\n bind 192.0.2.10:80\n http-request deny\n default_backend b\nbackend b\n mode http\n http-request deny if { path /x }\n server s 10.0.0.1:80\n";
    for r in deux(t) {
        assert_eq!(blocages(&r).len(), 1);
        contient(blocages(&r)[0], &["/x"]);
    }
    // Une condition sur un compte perdue dans un bloc indécidable bloque aussi en TCP.
    entierement_bloque(&f5(&tcp(".if defined(X)\n tcp-request content reject unless { http_auth(u) }\n.endif\n server s 10.0.0.1:25")));
}
#[test]
fn delai_zero_sans_limite() {
    let t = "listen l\n mode http\n bind 192.0.2.10:80\n timeout client 0\n timeout server 0\n stick-table type ip size 1m expire 0\n stick on src\n server s 10.0.0.1:80 check inter 0\n";
    let r = f5(t);
    contient(&r.fichier.texte, &["idle-timeout indefinite", "timeout indefinite\n", "interval 2\n"]);
    contient(&r.rapport(), &["Durée sans limite"]);
    let r = forti(t);
    absent(&r.fichier.texte, &["client-timeout", "server-timeout"]);
    contient(&r.fichier.texte, &["set timeout 86400"]);
    contient(&r.rapport(), &["Délai sans limite", "maximum de la cible"]);
}
#[test]
fn route_vers_une_section_non_reprise() {
    let t = "frontend f\n mode http\n bind 192.0.2.10:80\n use_backend stats if { path_beg /stats }\n default_backend b\nlisten stats\n mode http\n bind 127.0.0.1:8404\n stats enable\n".to_string() + VERS_B;
    for r in deux(&t) {
        contient(blocages(&r)[0], &["/stats"]);
        a_regler(&r, "section non reprise");
        contient(&r.fichier.texte, &["pool_b"]);
    }
    for mode in ["\"${MODE}\"", "log", "spop"] {
        for r in deux(&format!("frontend f\n mode http\n bind 192.0.2.10:80\n default_backend b\nbackend b\n mode {mode}\n server s 10.0.0.1:80\n")) {
            a_regler(&r, "Pool par défaut non repris");
        }
    }
}
#[test]
fn port_de_serveur_decale() {
    for r in deux("listen a\n bind 192.0.2.10:8000\n server s 10.0.0.1:+1000\n server t 10.0.0.2:-80\n") {
        contient(&r.fichier.texte, &["9000", "7920"]);
        absent(&r.fichier.texte, &[":1000 ", "port 1000\n"]);
    }
    for r in deux("listen a\n bind 192.0.2.10:8000-8001\n server s 10.0.0.1:+1000\n") {
        a_regler(&r, "port décalé de +1000");
        absent(&r.fichier.texte, &["10.0.0.1"]);
    }
}
#[test]
fn redirection_publiee_malgre_des_statistiques_heritees() {
    let t = "defaults\n mode http\n stats uri /etat\nfrontend r\n bind 192.0.2.10:80\n http-request redirect scheme https code 301\n";
    contient(&f5(t).fichier.texte, &["192.0.2.10:80", "http-reply redirect"]);
    contient(&forti(t).fichier.texte, &["set ip 192.0.2.10", "set action redirect"]);
}
#[test]
fn controle_tls_puis_refus_ne_coupe_pas_le_service() {
    let t = "frontend f\n bind 192.0.2.10:443\n tcp-request inspect-delay 5s\n tcp-request content accept if { req.ssl_hello_type 1 }\n tcp-request content reject\n default_backend b\nbackend b\n server s 10.0.0.1:443\n";
    for r in deux(t) {
        contient(&r.fichier.texte, &["pool_b"]);
        assert!(blocages(&r).is_empty());
        elargi(&r, "contrôle que la connexion est en TLS");
    }
    // Un refus limité reste écrit, même après une dispense non comprise.
    let r = f5(&http(" http-request allow if { nbsrv(b) gt 1 }\n http-request deny if { path /x }\n http-request deny"));
    contient(blocages(&r)[0], &["/x"]);
    assert_eq!(blocages(&r).len(), 1);
}

// ---- Relecture : le reste

#[test]
fn secrets_dans_les_conditions_et_adresses() {
    let t = http(" http-request deny unless { url_sub token=S3CR3T1 }\n http-request redirect location https://www.example.com/?pwd=S3CR3T2 if { path /a }\n http-request set-header X-Jwt S3CR3T3\n http-request deny unless { path_beg /hook/?key=S3CR3T4 }\n http-request set-header X-Id a8f5f167f44f4964e6c998dee827110c\n http-request deny if { req.fhdr(X-Id) a8f5f167f44f4964e6c998dee827110c }") + " option httpchk GET /health?pwd=S3CR3T5\n server t 10.0.0.2:80 check\n";
    for r in deux(&t) {
        absent(&(r.fichier.texte.clone() + &r.rapport()), &["S3CR3T", "a8f5f1"]);
        for x in ["identifiant", "En-tête X-Jwt", "En-tête X-Id", "Test de santé"] {
            a_regler(&r, x);
        }
    }
    contient(&f5(&http(" http-response set-header Strict-Transport-Security \"max-age=31536000; includeSubDomains\"")).fichier.texte, &["max-age=31536000"]);
}
#[test]
fn port_lu_dans_l_en_tete_proxy() {
    for r in deux("frontend f\n mode http\n bind 192.0.2.10:8080 accept-proxy\n http-request deny unless { dst_port 443 }\n default_backend b\nbackend b\n mode http\n server s 10.0.0.1:80\n") {
        elargi(&r, "en-tête PROXY");
        assert!(blocages(&r).is_empty());
    }
}
#[test]
fn neuf_routes_par_hote_vers_fortiadc() {
    let routes: String = (1..10).map(|i| format!(" use_backend b{i} if {{ hdr(host) h{i}.example.com }} {{ path_beg /p{i} }}\n")).collect();
    let pools: String = (1..10).map(|i| format!("backend b{i}\n mode http\n http-request deny if {{ path_beg /p{i}/admin }}\n server s 10.0.0.{i}:80\n")).collect();
    let r = forti(&format!("frontend f\n mode http\n bind 192.0.2.10:80\n{routes}{pools}"));
    absent(&r.rapport(), &["ACCÈS ÉLARGI"]);
    let b = blocages(&r);
    // Un refus par pool, puis les demandes sans route : hôte inconnu, ou hôte connu et autre chemin.
    assert_eq!(b.len(), 9 + 10, "{b:#?}");
    for i in 1..10 {
        assert!(b.iter().any(|x| x.contains(&format!("^/p{i}/admin"))), "{i}");
    }
}
#[test]
fn dispense_heritee_vaut_aussi_pour_le_pool() {
    let t = "defaults\n mode http\n http-request allow if { path_beg /health }\nfrontend f\n bind 192.0.2.10:80\n default_backend b\nbackend b\n http-request deny if { path_beg /h }\n server s 10.0.0.1:80\n";
    for r in deux(t) {
        assert_eq!(blocages(&r).len(), 1);
        contient(blocages(&r)[0], &["/health"]);
    }
}
#[test]
fn versions_tls_contradictoires() {
    for r in deux(&https("ssl-min-ver TLSv1.3 ssl-max-ver TLSv1.2")) {
        a_regler(&r, "Versions TLS contradictoires");
        contient(&r.fichier.texte, if r.fichier.id == "f5" { &["no-tlsv1.1 }"] } else { &["ssl-allowed-versions tlsv1.2 tlsv1.3"] });
    }
}
#[test]
fn rapport_ne_dit_pas_reprise_a_tort() {
    let r = f5(&http(" http-request deny if { path /x }\n http-request redirect scheme https unless { ssl_fc }\n http-request deny if { path /y }"));
    contient(ligne(&r.rapport(), "ligne 6, service f"), &["Sans effet"]);
    // Un en-tête dont la valeur est perdue : la marque est sur sa règle, pas sur le service.
    for r in deux(&http(" http-request set-header X-Jwt abc")) {
        contient(ligne(&r.rapport(), "\"Règle\";\"ligne 4, service f"), &["À la main", "valeur non reprise"]);
    }
    let r = f5(&http(" http-request redirect scheme https if { ssl_fc }"));
    contient(ligne(&r.rapport(), "ligne 4, service f"), &["Sans effet"]);
}
#[test]
fn chemin_modifie_par_la_source() {
    for l in ["replace-path /pub/(.*) /\\1", "set-path /interne%[path]"] {
        for r in deux(&http(&format!(" http-request deny if {{ path /avant }}\n http-request {l}\n http-request deny if {{ path_beg /admin }}"))) {
            a_regler(&r, "chemin d'origine");
            elargi(&r, "critère modifié avant");
            assert_eq!(blocages(&r).len(), 1);
            contient(blocages(&r)[0], &["/avant"]);
        }
    }
    let r = f5(&http(" http-request set-src hdr(X-Real-IP)\n http-request deny unless { src 10.0.0.0/8 }"));
    absent(&r.fichier.texte, &["10.0.0.0/8"]);
    // Le compte protégeait un chemin qui n'est plus connu : tout est bloqué.
    entierement_bloque(&f5(&http(" http-request set-path /x%[path]\n http-request auth if { path_beg /x/admin }")));
}
#[test]
fn choix_d_un_serveur_par_regle() {
    let t = "listen l\n mode http\n bind 192.0.2.10:80\n use-server s if { path_beg /a }\n server s 10.0.0.1:80\n";
    deux(t).iter().for_each(|r| a_regler(r, "use-server"));
}
#[test]
fn adresse_du_client_perdue() {
    let t = "frontend f\n mode http\n bind 192.0.2.1:80\n use_backend a if { path_beg /a }\n default_backend b\nbackend a\n mode http\n source 0.0.0.0 usesrc clientip\n server s 10.0.0.1:80\nbackend b\n mode http\n source 0.0.0.0 usesrc hdr_ip(x)\n server s 10.0.0.2:80 source 0.0.0.0 usesrc clientip\n";
    for r in deux(t) {
        a_regler(&r, "perdue pour eux");
        a_regler(&r, "tirée de la demande");
        a_regler(&r, "il voit celle de la cible");
    }
}
#[test]
fn noms_longs_coupes_et_distincts() {
    let n = "service-metier-tres-long-".repeat(6);
    let t = format!("listen {n}a\n bind 192.0.2.10:25\n server s 10.0.0.1:25\nlisten {n}b\n bind 192.0.2.11:25\n server s 10.0.0.2:25\n");
    for r in deux(&t) {
        let v: Vec<&String> = r.adc.services.iter().flat_map(|s| &s.vers).chain(r.adc.pools.iter().flat_map(|p| &p.vers)).collect();
        assert_eq!(v.iter().collect::<std::collections::HashSet<_>>().len(), 4, "{v:?}");
        assert!(v.iter().all(|x| x.len() <= 63), "{v:?}");
    }
}
#[test]
fn point_d_interrogation_jamais_saisi_vers_fortiadc() {
    let r = forti(&(http(" http-response set-header X-A b?c") + " option httpchk GET /health?full=1\n server t 10.0.0.2:80 check\n"));
    absent(&r.fichier.texte, &["?"]);
    a_regler(&r, "chaîne de requête");
    a_regler(&r, "En-tête X-A");
    contient(&f5(&(http("") + " option httpchk GET /health?full=1\n server t 10.0.0.2:80 check\n")).fichier.texte, &["/health?full=1"]);
}
#[test]
fn nombres_enormes_sans_arret() {
    let n = u64::MAX;
    for r in deux(&tcp(&format!(" timeout client {n}\n maxconn {n}\n server s 10.0.0.1:25 check inter {n} fall {n} rise {n} weight {n} maxconn {n}"))) {
        contient(&r.fichier.texte, &["10.0.0.1"]);
    }
}
#[test]
fn bilan_en_premiere_ligne() {
    let r = forti(&http(" http-request lua.verif\n http-request auth if { path /a }"));
    let [bloques, elargis, autres] = r.bilan();
    assert_eq!((bloques, elargis, autres > 0), (1, 1, true));
    contient(r.rapport().lines().nth(1).unwrap(), &["\"Bilan\"", "1 trafic(s) bloqué(s), 1 accès élargi(s)"]);
    // Sur FortiADC, l'interface est toujours à saisir : cela ne se confond pas avec un accès élargi.
    let r = forti(&http(""));
    assert_eq!(r.bilan()[..2], [0, 0]);
    contient(r.rapport().lines().nth(1).unwrap(), &["À la main"]);
}

// ---- Deuxième relecture

/// Un message exact ou partiel, avec sa gravité, dans les règles, les services, les pools ou les points.
fn gravite(r: &Resultat, x: &str) -> Option<&'static str> {
    let s = r.adc.services.iter().flat_map(|s| s.marques.iter().chain(s.regles.iter().flat_map(|r| &r.marques)));
    let p = r.adc.pools.iter().flat_map(|p| p.marques.iter().chain(p.regles.iter().flat_map(|r| &r.marques)));
    s.chain(p).find(|m| m.msg.contains(x)).map(|m| m.sev).or(r.adc.points.iter().find(|p| p.msg.contains(x)).map(|p| p.sev))
}
#[test]
fn liste_de_70_lignes_gardee() {
    let ok: String = (1..=70).map(|i| format!(" acl ok src 198.51.100.{i}\n")).collect();
    let r = f5(&http(&format!("{ok} http-request allow if ok\n http-request deny")));
    contient(&r.fichier.texte, &["not matches values { 198.51.100.1 198.51.100.2 ", " 198.51.100.70 }"]);
    absent(&r.rapport(), &["ACCÈS ÉLARGI", "Dispense non reprise"]);
    let r = forti(&http(&format!("{ok} http-request allow if ok\n http-request deny")));
    assert_eq!(bloc(&r, "config load-balance content-rewriting").matches("set content \"198.51.100.").count(), 70);
    absent(&r.rapport(), &["ACCÈS ÉLARGI", "Dispense non reprise"]);
    // Refus de 70 adresses, écrit en entier.
    for r in deux(&http(&format!("{ok} http-request deny if ok"))) {
        contient(&r.fichier.texte, &["198.51.100.1", "198.51.100.70"]);
        absent(&r.rapport(), &["ACCÈS ÉLARGI"]);
    }
    // Deux listes croisées restent un seul terme.
    let croise: String = (1..=9).map(|i| format!(" acl part src 198.51.100.{i}\n acl api path_beg /api{i}/\n")).collect();
    for r in deux(&http(&format!("{croise} http-request allow if part api\n http-request auth unless {{ http_auth(u) }}"))) {
        absent(&r.rapport(), &["Dispense non reprise", "tout le service"]);
        contient(&blocages(&r).join("\n"), &["198.51.100.9", "/api9/"]);
        contient(&r.rapport(), &["198.51.100.4 et 5 autre(s)", "/api4/ et 5 autre(s)"]);
    }
}
#[test]
fn acl_reunie_ne_perd_pas_une_valeur_ecrite() {
    // Une valeur que la cible refuse n'emporte pas les autres lignes.
    let r = f5(&http(" acl a hdr(host) a.example\n acl a hdr(host) b.example:80\n http-request deny if a"));
    contient(blocages(&r)[0], &["\"a.example\""]);
    elargi(&r, "en partie");
    let r = forti(&http(" acl a path_reg ^/a$\n acl a path_reg ^/b|c$\n http-request deny if a"));
    contient(blocages(&r)[0], &["^/a("]);
    elargi(&r, "en partie");
}
#[test]
fn dispense_trop_longue_signalee() {
    // 9 sortes de critères croisées avec 9 : plus de 64 termes, impossibles à réunir.
    let l: String = (1..=9).map(|i| format!(" acl a req.fhdr(X-A{i}) v\n acl b req.fhdr(X-B{i}) v\n")).collect();
    for r in deux(&http(&format!("{l} http-request allow if a b\n http-request deny if {{ path /x }}"))) {
        a_regler(&r, "Dispense non reprise (condition trop longue");
        contient(blocages(&r)[0], &["/x"]);
    }
    for r in deux(&http(&format!("{l} http-request allow if a b\n http-request deny"))) {
        contient(&r.rapport(), &["Dispense non reprise (condition trop longue"]);
        elargi(&r, "condition trop longue");
        assert!(blocages(&r).is_empty());
    }
    // Le doute ne lève jamais une authentification.
    for suite in ["http-request auth", "http-request deny"] {
        for r in deux(&http(&format!("{l} http-request allow if a b {{ http_auth(u) }}\n {suite}"))) {
            entierement_bloque(&r);
        }
    }
}
#[test]
fn dernier_test_de_sante_seul_pris() {
    let t = "defaults\n mode tcp\n option httpchk GET /health\nlisten sql\n bind 192.0.2.1:3306\n option mysql-check user haproxy\n server d 192.0.2.21:3306 check\nlisten red\n bind 192.0.2.1:6379\n option tcp-check\n server r 192.0.2.22:6379 check\n";
    for r in deux(t) {
        absent(&r.fichier.texte, &["/health"]);
        assert!(r.adc.pools.iter().all(|p| p.sonde.as_ref().is_some_and(|s| s.http.is_none())));
        contient(ligne(&r.rapport(), "listen sql\";\"sql\";\"pool"), &["« mysql-check » remplacé"]);
        absent(ligne(&r.rapport(), "listen red\";\"red\";\"pool"), &["remplacé"]);
    }
    for o in ["redis-check", "smtpchk", "pgsql-check user u", "ldap-check", "ssl-hello-chk"] {
        absent(&f5(&t.replace("mysql-check user haproxy", o)).fichier.texte, &["/health"]);
    }
    // L'ordre inverse : httpchk revient, et l'ancien test n'est plus cité.
    let r = f5(&tcp(" option smtpchk\n option httpchk GET /etat\n server s 10.0.0.1:25 check"));
    contient(&r.fichier.texte, &["GET /etat"]);
    absent(&r.rapport(), &["smtpchk"]);
}
#[test]
fn test_de_sante_sur_un_autre_port_en_clair() {
    let t = |x: &str| format!("listen l\n mode http\n bind 192.0.2.1:80\n option httpchk GET /health\n server s 192.0.2.11:443 ssl verify none check {x}\n");
    for (x, tls) in [("port 8080", false), ("addr 192.0.2.99", false), ("port 8080 check-ssl", true), ("", true), ("no-check-ssl", false)] {
        contient(&f5(&t(x)).fichier.texte, &[if tls { "ltm monitor https " } else { "ltm monitor http " }]);
        let r = forti(&t(x));
        let hc = bloc(&r, "config system health-check");
        assert_eq!(hc.contains("set type https"), tls, "{x} : {hc}");
    }
}
#[test]
fn dispense_perdue_qui_coupe_a_regler() {
    for suite in ["deny unless { src 10.0.0.0/8 }", "auth unless { http_auth(u) }", "redirect location https://maint.example/"] {
        for r in deux(&http(&format!(" http-request allow if {{ path_reg ^/api/v[0-9]+/ }}\n http-request {suite}"))) {
            assert_eq!(gravite(&r, "Dispense non reprise"), Some("manual"), "{suite}");
        }
    }
    // Rien n'est coupé : à relire seulement.
    assert_eq!(gravite(&f5(&http(" http-request allow if { nbsrv(b) 1 }\n http-request set-header X-A b")), "Dispense non reprise"), Some("verify"));
    for r in deux(&http(" http-request allow if { nbsrv(b) 1 }")) {
        assert_eq!(gravite(&r, "Dispense non reprise"), None);
    }
}
#[test]
fn dispense_perdue_avant_un_refus_general() {
    // Liste blanche illisible : le service reste ouvert, et tout est dit.
    for r in deux(&http(" http-request allow if { src -f /etc/wl.lst }\n http-request deny if { path_beg /admin }\n http-request deny")) {
        assert_eq!(gravite(&r, "Dispense non reprise"), Some("manual"));
        a_regler(&r, "Les autres refus s'appliquent aussi à ces demandes");
        absent(ligne(&r.rapport(), "\"http-request allow\""), &["Sans effet"]);
        elargi(&r, "refus non repris");
        assert_eq!(blocages(&r).len(), 1);
        contient(blocages(&r)[0], &["/admin"]);
        contient(&r.fichier.texte, &["pool_b"]);
    }
    for r in deux(&http(" http-request allow if { src -f /etc/wl.lst }\n http-request deny")) {
        contient(ligne(&r.rapport(), "\"Règle\";\"ligne 4, service f"), &["À vérifier", "le refus général qui suit n'est pas écrit"]);
        elargi(&r, "refus non repris");
        assert!(blocages(&r).is_empty());
    }
}
#[test]
fn regles_de_reponse_apres_un_choix_de_pool() {
    let t = "frontend f\n mode http\n bind 192.0.2.1:80\n use_backend b2 if { path_beg /b2 }\n http-response set-header X-Duree 300\n http-response del-header Server\n default_backend b1\nbackend b1\n mode http\n server s 192.0.2.11:80\nbackend b2\n mode http\n server s 192.0.2.12:80\n";
    let r = f5(t);
    for x in ["response replace name X-Duree", "response remove name Server"] {
        assert_eq!(r.fichier.texte.matches(x).count(), 2, "{x}");
    }
    let r = forti(t);
    contient(&r.fichier.texte, &["\"X-Duree:300\"", "\"Server\""]);
    absent(&r.rapport(), &["certains pools seulement", "autre ordre"]);
}
#[test]
fn verify_de_valeur_inconnue_bloque() {
    for v in ["\"${VERIF}\"", "requis"] {
        for r in deux(&https(&format!("ca-file /etc/ca.pem verify {v}"))) {
            entierement_bloque(&r);
            a_regler(&r, "traité comme obligatoire");
            absent(&r.rapport(), &["absente de la ligne"]);
        }
    }
    deux(&https("ca-file /etc/ca.pem verify none")).iter().for_each(|r| assert!(blocages(r).is_empty()));
}
#[test]
fn en_tete_proxy_attendu_par_une_regle() {
    for x in ["expect-proxy layer4", "expect-netscaler-cip layer4"] {
        for r in deux(&http(&format!(" tcp-request connection {x} if {{ src 10.0.0.5 }}\n http-request deny unless {{ src 10.0.0.0/8 }}"))) {
            elargi(&r, "connue seulement par l'en-tête PROXY");
            a_regler(&r, &format!("placé devant ({})", x.split(' ').next().unwrap()));
            assert!(blocages(&r).is_empty());
            absent(&r.fichier.texte, &["10.0.0.0/8"]);
        }
    }
    a_regler(&f5(&http(" bind 192.0.2.11:80 accept-netscaler-cip 0x1234")), "placé devant (accept-netscaler-cip)");
}
#[test]
fn secrets_dans_les_valeurs_d_en_tetes() {
    for v in ["\"Basic Zm9v\"", "\"bearer court1\"", "\"Digest a\"", "\"Negotiate YQ\"", "https://bob:Mdp1@192.0.2.9/", "bob:Mdp1@192.0.2.9", "\"a https://x.example/?token=Mdp1\""] {
        for r in deux(&http(&format!(" http-request set-header X-Amont {v}"))) {
            absent(&(r.fichier.texte.clone() + &r.rapport()), &["Zm9v", "court1", "YQ", "Mdp1"]);
            a_regler(&r, "En-tête X-Amont : valeur non reprise (elle peut contenir un secret)");
        }
    }
    elargi(&f5(&http(" http-request deny unless { req.fhdr(X-Amont) \"Basic Zm9v\" }")), "identifiant");
    contient(&f5(&http(" http-request set-header X-Contact admin@example.com")).fichier.texte, &["admin@example.com"]);
}
#[test]
fn en_tetes_d_adresse_differents_selon_le_pool() {
    let t = "frontend f\n mode http\n bind 192.0.2.1:80\n option forwardfor\n use_backend b2 if { path_beg /b2 }\n default_backend b1\nbackend b1\n mode http\n server s 192.0.2.11:80\nbackend b2\n mode http\n option forwardfor header X-Real-IP\n server s 192.0.2.12:80\n";
    let r = f5(t);
    let (b2, b1) = (bloc(&r, "ltm policy").find("X-Real-IP").unwrap(), bloc(&r, "ltm policy").find("X-Forwarded-For").unwrap());
    assert!(b2 < b1);
    assert_eq!((r.fichier.texte.matches("X-Real-IP").count(), r.fichier.texte.matches("X-Forwarded-For").count()), (1, 1));
    absent(&r.fichier.texte, &["insert-xforwarded-for"]);
    a_regler(&forti(t), "différent selon le pool");
    // Un seul pool : son nom l'emporte sur celui du service.
    contient(&f5(&(http(" option forwardfor") + " option forwardfor header X-Real-IP\n")).fichier.texte, &["insert name X-Real-IP"]);
}
#[test]
fn doublon_de_serveur_le_plus_actif_garde() {
    for l in [" server ancien 10.0.0.1:25 disabled\n server neuf 10.0.0.1:25 check", " server neuf 10.0.0.1:25 check\n server ancien 10.0.0.1:25 disabled", " server ancien 10.0.0.1:25 weight 0\n server neuf 10.0.0.1:25 check"] {
        let r = f5(&tcp(l));
        assert_eq!(r.fichier.texte.matches("address 10.0.0.1").count(), 1);
        absent(&r.fichier.texte, &["user-down", "user-disabled"]);
        contient(&r.rapport(), &["Serveur ancien : même adresse"]);
    }
}
#[test]
fn dispatch_et_route_calculee() {
    let t = "listen l\n mode http\n bind 192.0.2.1:80\n dispatch 192.0.2.40:80\nfrontend g\n mode http\n bind 192.0.2.2:80\n stats enable\n use_backend %[path,field(2,/)]\nbackend b\n mode http\n server s 192.0.2.11:80\n";
    for r in deux(t) {
        a_regler(&r, "(dispatch) non reprise");
        contient(ligne(&r.rapport(), "listen l\";\"l\";\"vs_"), &["alors que la source peut la transmettre"]);
        contient(ligne(&r.rapport(), "frontend g\";\"g\";\"vs_"), &["« use_backend » non repris"]);
        absent(ligne(&r.rapport(), "listen l\";\"l\";\"vs_"), &["comme dans la source (réponse 503)"]);
        absent(&r.rapport(), &["réservé aux statistiques"]);
        assert_eq!(r.adc.services.len(), 2);
    }
}
#[test]
fn section_ouverte_dans_un_bloc_indecidable() {
    let t = |x: &str, suite: &str| format!("frontend f\n mode http\n bind 192.0.2.1:80\n default_backend b\n.if {x}\nfrontend g\n bind 192.0.2.2:80\n.endif\n{suite} default_backend b2\nbackend b\n mode http\n server s 192.0.2.11:80\nbackend b2\n mode http\n server s 192.0.2.12:80\n");
    for r in deux(&t("defined(PROD)", "")) {
        assert_eq!(r.adc.services[0].defaut.as_deref(), Some("b"));
        a_regler(&r, "on ne sait pas à quelle section");
        assert_eq!(r.adc.pools.len(), 2);
    }
    // La ligne protégeait peut-être la section d'avant.
    entierement_bloque(&f5(&t("defined(PROD)", " http-request auth\n")));
    // Condition connue : la suite revient bien à la section d'avant.
    let r = f5(&t("0", ""));
    assert_eq!(r.adc.services[0].defaut.as_deref(), Some("b2"));
    absent(&r.rapport(), &["on ne sait pas à quelle section"]);
}
#[test]
fn reseaux_normalises_et_noms_sans_controle() {
    contient(&f5(&http(" http-request deny if { path_beg /adm } !LOCALHOST")).fichier.texte, &["127.0.0.0/8"]);
    for r in deux(&http(" http-request deny if { src 2001:db8::5/64 2001:db8:1::7 127.0.0.1/8 }")) {
        contient(&r.fichier.texte, &["2001:db8::/64", "2001:db8:1::7", "127.0.0.0/8"]);
        absent(&r.fichier.texte, &["::5"]);
    }
    let t = "frontend \"\\t=f\\x1b[31m\\ng\"\n mode http\n bind 192.0.2.1:80\n http-request set-header \"X-A\\n\" v\n default_backend b\nbackend b\n mode http\n server \"s\\x1b1\" pas/une/adresse\n";
    for r in deux(t) {
        let vus = r.a_regler().iter().map(|x| format!("{}{}{}", x.0, x.1, x.2)).collect::<String>() + &r.rapport().replace("\r\n", "");
        assert!(!vus.contains(char::is_control), "{vus:?}");
        contient(&r.rapport(), &["\"'=f[31mg\""]);
    }
}

/// HAProxy refuse deux sections de même rôle et de même nom : pas de panique, et pas de choix à sa place.
#[test]
fn sections_de_meme_nom() {
    let front = "frontend f\n mode http\n bind 192.0.2.10:80\n default_backend b\n";
    let b = "backend b\n mode http\n http-request deny if { path_beg /h }\n server s 10.0.0.1:80\n";
    let court = "backend b\n mode http\n server s 10.0.0.1:8080\n";
    for (texte, lignes) in [
        (format!("{front}{b}{court}"), ["ligne 5", "ligne 9"]),
        (format!("{front}{court}{b}"), ["ligne 5", "ligne 8"]),
        (format!("{front}{b}listen b\n bind 192.0.2.11:80\n server s 10.0.0.2:80\n"), ["ligne 5", "ligne 9"]),
        (format!("{front}{front}{b}"), ["ligne 1", "ligne 5"]),
    ] {
        for c in [Cible::F5, Cible::FortiAdc] {
            let e = convertir(&texte, c).err().expect("conf refusée");
            assert!(e.contains("déclaré deux fois") && lignes.iter().all(|l| e.contains(l)), "{e}");
        }
    }
    // Un frontend et un backend peuvent partager un nom, et un bloc non retenu ne compte pas.
    for texte in [format!("{front}{b}").replace("frontend f", "frontend b"), format!("{front}{b}.if 0\n{court}.endif\n")] {
        for c in [Cible::F5, Cible::FortiAdc] {
            assert!(convertir(&texte, c).is_ok(), "{texte}");
        }
    }
}

//! Apache httpd vers F5 LTM et FortiADC : un piège par test, et jamais d'accès élargi en silence.

mod web;
use sw1tch::adc::{convertir, source, Cible, EXEMPLE_APACHE, EXEMPLE_HAPROXY};
use web::*;

const A: &str = "http://10.0.0.1:8080";
const B: &str = "http://10.0.1.1:8080";

/// Un VirtualHost sur le port 80 avec ces lignes. `{a}` et `{b}` : deux serveurs.
fn site(l: &str) -> String {
    let l = l.replace("{a}", A).replace("{b}", B);
    format!("Listen 80\n<VirtualHost *:80>\nServerName www.example.com\nProxyPreserveHost On\n{l}\n</VirtualHost>\n")
}
const PA: &str = "pool 10.0.0.1_8080";
const PB: &str = "pool 10.0.1.1_8080";

// ---- Choix de l'envoi

#[test]
fn premier_proxypass_gagne() {
    sorts(&site("ProxyPass /a/b {b}/a/b\nProxyPass /a {a}/a\nProxyPass /a/c {b}/a/c"), &[("/a/b/x", DEHORS, PB), ("/a/x", DEHORS, PA), ("/a/c/x", DEHORS, PA), ("/ab", DEHORS, "refus 404"), ("/a", DEHORS, PA)]);
}
#[test]
fn exclusion() {
    let r = sorts(&site("DocumentRoot /var/www\nProxyPass /img !\nProxyPass / {a}/"), &[("/img/x", DEHORS, "refus 404"), ("/x", DEHORS, PA)]);
    a_regler(&r, "Contenu servi par la source elle-même");
    // Placée après, l'exclusion ne sert à rien.
    sorts(&site("ProxyPass / {a}/\nProxyPass /img !"), &[("/img/x", DEHORS, PA)]);
}
#[test]
fn proxypass_dans_une_location() {
    // Dans une section, la dernière gagne, et elle passe avant les ProxyPass du serveur.
    sorts(&site("ProxyPass / {a}/\n<Location /x>\nProxyPass {a}/x\n</Location>\n<Location /x/y>\nProxyPass {b}/x/y\n</Location>"), &[("/x/y/z", DEHORS, PB), ("/x/z", DEHORS, PA)]);
}
#[test]
fn chemin_reecrit() {
    let t = site("ProxyPass /app/ {a}/v2/");
    contient(&f5(&t).fichier.texte, &["http-uri replace path \"tcl:/v2/[string range [HTTP::path] 5 end]\"", "values { \"..\" \"%2e\" }"]);
    a_regler(&forti(&t), "Chemin remplacé avant l'envoi");
}
#[test]
fn proxypassmatch() {
    let r = f5(&site("ProxyPassMatch ^/app/(.*)$ {a}/v2/$1"));
    contient(&r.fichier.texte, &["replace path \"tcl:/v2/[string range [HTTP::path] 5 end]\""]);
    let r = f5(&site("ProxyPassMatch ^/([a-z]+)/x/(.*)$ {a}/$2/$1\nProxyPass /b {b}/b"));
    a_regler(&r, "Réécriture interne du chemin non reprise");
}

// ---- Accès

#[test]
fn require_ip() {
    let r = sorts(&site("ProxyPass / {a}/\n<Location /admin>\nRequire ip 10.1 192.0.2.0/255.255.255.0\n</Location>"), &[("/admin", DEHORS, "refus 403"), ("/admin/x", INTERNE, PA), ("/admin/x", "192.0.2.8", PA), ("//admin/x", DEHORS, "refus 403"), ("/administration", DEHORS, PA)]);
    pas_elargi(&r);
}
#[test]
fn derniere_section_remplace_les_precedentes() {
    let t = "ProxyPass / {a}/\n<Location />\nRequire all denied\n</Location>\n<Location /pub>\nRequire all granted\n</Location>";
    sorts(&site(t), &[("/x", INTERNE, "refus 403"), ("/pub/x", DEHORS, PA)]);
    // Dans l'autre ordre, la section générale l'emporte partout.
    let t = "ProxyPass / {a}/\n<Location /pub>\nRequire all granted\n</Location>\n<Location />\nRequire all denied\n</Location>";
    sorts(&site(t), &[("/pub/x", DEHORS, "refus 403")]);
}
#[test]
fn section_generale_ouverte_efface_une_protection() {
    // Conf piégeuse : « / » vient après et rend /admin public. La cible fait pareil, sans rien inventer.
    sorts(&site("ProxyPass / {a}/\n<Location /admin>\nRequire ip 10\n</Location>\n<Location />\nRequire all granted\n</Location>"), &[("/admin/x", DEHORS, PA)]);
}
#[test]
fn authmerging_and() {
    sorts(&site("ProxyPass / {a}/\n<Location />\nRequire ip 10\n</Location>\n<Location /x>\nAuthMerging And\nRequire not ip 10.1\nRequire all granted\n</Location>"), &[("/x", DEHORS, "refus 403"), ("/y", INTERNE, PA)]);
}
#[test]
fn blocs_require() {
    let z = |l: &str| site(&format!("ProxyPass / {{a}}/\n<Location />\n{l}\n</Location>"));
    sorts(&z("<RequireAll>\nRequire ip 10\nRequire not ip 10.1\n</RequireAll>"), &[("/", INTERNE, "refus 403"), ("/", "10.2.0.1", PA), ("/", DEHORS, "refus 403")]);
    sorts(&z("Require ip 10\nRequire ip 192.0.2.1"), &[("/", INTERNE, PA), ("/", "192.0.2.1", PA), ("/", DEHORS, "refus 403")]);
    sorts(&z("<RequireAll>\nRequire all granted\n<RequireNone>\nRequire ip 10.1\n</RequireNone>\n</RequireAll>"), &[("/", INTERNE, "refus 403"), ("/", DEHORS, PA)]);
    // Compte et réseau exigés ensemble, puis l'un ou l'autre.
    sorts(&z("<RequireAll>\nRequire ip 10\nRequire valid-user\n</RequireAll>"), &[("/", INTERNE, "bloqué")]);
    sorts(&z("<RequireAny>\nRequire ip 10\nRequire valid-user\n</RequireAny>"), &[("/", INTERNE, PA), ("/", DEHORS, "bloqué")]);
}
#[test]
fn controle_inconnu_bloque() {
    let r = sorts(&site("ProxyPass / {a}/\n<Location /p>\nRequire ldap-group cn=equipe\n</Location>"), &[("/p", INTERNE, "bloqué"), ("/x", DEHORS, PA)]);
    a_regler(&r, "Bloqué : authentification à remettre");
}
#[test]
fn nom_de_machine_signale() {
    elargi(&f5(&site("ProxyPass / {a}/\n<Location />\nRequire host example.com\n</Location>")), "nom de machine du client");
    elargi(&f5(&site("ProxyPass / {a}/\n<Location />\nOrder deny,allow\nDeny from all\nAllow from example.com\n</Location>")), "nom de machine du client");
}
#[test]
fn order_allow_deny() {
    let z = |l: &str| site(&format!("ProxyPass / {{a}}/\n<Location />\n{l}\n</Location>"));
    sorts(&z("Order deny,allow\nDeny from all\nAllow from 10.1"), &[("/", INTERNE, PA), ("/", DEHORS, "refus 403")]);
    sorts(&z("Order allow,deny\nAllow from 10\nDeny from 10.1"), &[("/", INTERNE, "refus 403"), ("/", "10.2.0.1", PA), ("/", DEHORS, "refus 403")]);
    // Sans « Order », ce qui n'est pas cité passe.
    sorts(&z("Deny from 10.1"), &[("/", INTERNE, "refus 403"), ("/", DEHORS, PA)]);
}
#[test]
fn satisfy_any_et_all() {
    let z = |s: &str| site(&format!("ProxyPass / {{a}}/\n<Location />\nOrder deny,allow\nDeny from all\nAllow from 10\nAuthType Basic\nRequire valid-user\n{s}\n</Location>"));
    sorts(&z("Satisfy Any"), &[("/", INTERNE, PA), ("/", DEHORS, "bloqué")]);
    sorts(&z(""), &[("/", INTERNE, "bloqué")]);
}
#[test]
fn satisfy_any_herite_reste_strict() {
    let r = sorts(&site("ProxyPass / {a}/\n<Location />\nOrder deny,allow\nDeny from all\nAllow from 10\nRequire valid-user\nSatisfy Any\n</Location>\n<Location /x>\nRequire user fictif\n</Location>"), &[("/x", INTERNE, "bloqué"), ("/y", INTERNE, PA), ("/y", DEHORS, "bloqué")]);
    contient(&r.rapport(), &["Satisfy Any"]);
    absent(&r.rapport(), &["fictif"]);
}
#[test]
fn acces_dans_proxy() {
    sorts(&site("<Proxy *>\nRequire ip 10\n</Proxy>\nProxyPass / {a}/"), &[("/", DEHORS, "refus 403"), ("/", INTERNE, PA)]);
    sorts(&site("<Proxy \"{b}*\">\nRequire ip 10\n</Proxy>\nProxyPass /b {b}/b\nProxyPass / {a}/"), &[("/b/x", DEHORS, "refus 403"), ("/x", DEHORS, PA)]);
}
#[test]
fn directory_ne_protege_pas_ce_qui_est_transmis() {
    sorts(&format!("<Directory />\nRequire all denied\n</Directory>\n{}", site("ProxyPass / {a}/")), &[("/", DEHORS, PA)]);
}
#[test]
fn methodes() {
    let r = f5(&site("ProxyPass / {a}/\n<Location />\n<Limit POST PUT>\nRequire ip 10\n</Limit>\n</Location>"));
    let d = |methode, ip| sort(&r, 80, &Demande { hote: "www.example.com", chemin: "/", ip, methode, entetes: &[] });
    assert_eq!([d("POST", DEHORS), d("POST", INTERNE), d("GET", DEHORS)], ["refus 403", PA, PA]);
    let r = f5(&site("ProxyPass / {a}/\n<Location />\n<LimitExcept GET>\nRequire all denied\n</LimitExcept>\n</Location>"));
    let d = |methode| sort(&r, 80, &Demande { hote: "www.example.com", chemin: "/", ip: DEHORS, methode, entetes: &[] });
    assert_eq!([d("GET"), d("HEAD"), d("DELETE")], [PA, PA, "refus 403"]);
}
#[test]
fn adresse_lue_dans_un_en_tete() {
    elargi(&f5(&format!("RemoteIPHeader X-Forwarded-For\n{}", site("ProxyPass / {a}/\n<Location />\nRequire ip 10\n</Location>"))), "adresse du client lue dans un en-tête");
}
#[test]
fn if_et_expression() {
    elargi(&f5(&site("ProxyPass / {a}/\n<If \"%{HTTP_USER_AGENT} == 'x'\">\nRequire all denied\n</If>")), "expression <If>");
}

// ---- Certificat client et TLS

fn https(l: &str) -> String {
    format!("Listen 443\n<VirtualHost *:443>\nServerName www.example.com\nSSLEngine on\nSSLCertificateFile /x/www.example.com.pem\nProxyPass / {A}/\n{l}\n</VirtualHost>\n")
}
#[test]
fn certificat_client() {
    let d = |t: &str, chemin: &str| sort(&f5(t), 443, &Demande { hote: "www.example.com", chemin, ip: DEHORS, methode: "GET", entetes: &[] });
    contient(&f5(&https("SSLVerifyClient require\nSSLCACertificateFile /x/clients.pem")).fichier.texte, &["peer-cert-mode require", "clients.crt"]);
    // Exigé pour un seul chemin : la cible ne sait pas le faire, ce chemin est bloqué.
    let t = https("<Location /p>\nSSLVerifyClient require\n</Location>");
    assert_eq!([d(&t, "/p/x"), d(&t, "/x")], ["bloqué", PA]);
    let t = https("SSLVerifyClient optional\nSSLCACertificateFile /x/c.pem\nRewriteEngine On\nRewriteCond %{SSL:SSL_CLIENT_VERIFY} !=SUCCESS\nRewriteRule ^/p - [F]");
    assert_eq!([d(&t, "/p/x"), d(&t, "/x")], ["bloqué", PA]);
}
#[test]
fn autorite_absente_bloque() {
    a_regler(&f5(&https("SSLVerifyClient require")), "Bloqué");
}
#[test]
fn versions_tls() {
    contient(&f5(&https("SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1")).fichier.texte, &["no-tlsv1 no-tlsv1.1 }"]);
    contient(&f5(&https("SSLProtocol TLSv1.3")).fichier.texte, &["no-tlsv1 no-tlsv1.1 no-tlsv1.2 }"]);
    contient(&f5(&https("")).rapport(), &["TLS 1.0 ou 1.1 encore admis"]);
}

// ---- RewriteRule et Redirect

#[test]
fn rewrite_refus_et_conditions() {
    let t = site("RewriteEngine On\nRewriteCond %{REMOTE_ADDR} !^10\\.\nRewriteCond %{REQUEST_URI} ^/admin [OR]\nRewriteCond %{REQUEST_URI} ^/prive\nRewriteRule ^ - [F]\nProxyPass / {a}/");
    sorts(&t, &[("/admin/x", DEHORS, "refus 403"), ("/prive/x", DEHORS, "refus 403"), ("/admin/x", INTERNE, PA), ("/x", DEHORS, PA)]);
}
#[test]
fn rewrite_arret_dispense_de_la_suite() {
    sorts(&site("RewriteEngine On\nRewriteRule ^/pub/ - [L]\nRewriteRule ^/ - [F]\nProxyPass / {a}/"), &[("/pub/x", DEHORS, PA), ("/x", DEHORS, "refus 403")]);
}
#[test]
fn rewrite_vers_un_serveur_reste_controle() {
    // Le drapeau P envoie vers un serveur, mais l'accès est contrôlé avant.
    let t = site("RewriteEngine On\nRewriteRule ^/api/(.*)$ {b}/api/$1 [P]\nProxyPass / {a}/\n<Location /api>\nRequire ip 10\n</Location>");
    sorts(&t, &[("/api/x", DEHORS, "refus 403"), ("/api/x", INTERNE, PB), ("/x", DEHORS, PA)]);
}
#[test]
fn rewrite_interne_refuse() {
    let r = sorts(&site("RewriteEngine On\nRewriteRule ^/public/(.*)$ /admin/$1 [L]\nProxyPass / {a}/"), &[("/public/x", DEHORS, "refus 0"), ("/x", DEHORS, PA)]);
    a_regler(&r, "Réécriture interne du chemin non reprise");
    // Condition non comprise : rien n'est inventé, et c'est dit.
    a_regler(&f5(&site("RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ /index.php [L]\nProxyPass / {a}/")), "sous une condition non reprise");
}
#[test]
fn rewrite_sans_moteur_ni_heritage() {
    sorts(&site("RewriteRule ^/ - [F]\nProxyPass / {a}/"), &[("/", DEHORS, PA)]);
    // Les règles du serveur principal ne valent pas dans un VirtualHost.
    sorts(&format!("RewriteEngine On\nRewriteRule ^/ - [F]\n{}", site("ProxyPass / {a}/")), &[("/", DEHORS, PA)]);
}
#[test]
fn redirections() {
    let r = sorts(&site("Redirect permanent /old https://www.example.com/new\nRedirect gone /mort\nProxyPass /app {a}/app"), &[("/old/x", DEHORS, "redirection 301"), ("/older", DEHORS, "refus 404"), ("/mort", DEHORS, "refus 410"), ("/app", DEHORS, PA)]);
    contient(&r.fichier.texte, &["tcl:https://www.example.com/new[string range [HTTP::uri] 4 end]", "http-uri path not starts-with values { \"/old\" }"]);
    // Un ProxyPass prend la demande avant elle.
    sorts(&site("Redirect /old https://www.example.com/new\nProxyPass / {a}/"), &[("/old/x", DEHORS, PA)]);
    sorts(&site("Redirect /old https://www.example.com/new\nProxyPass /old !\nProxyPass / {a}/"), &[("/old/x", DEHORS, "redirection 302")]);
}

// ---- VirtualHost

#[test]
fn choix_du_virtualhost() {
    let v = |a: &str, n: &str, u: &str| format!("<VirtualHost {a}>\nServerName {n}\nProxyPreserveHost On\nProxyPass / {u}/\n</VirtualHost>\n");
    let t = format!("Listen 80\n{}{}{}", v("*:80", "www.example.com", A), v("*:80", "api.example.com\nServerAlias *.api.example.com", B), v("192.0.2.9:80", "seul.example.com", B));
    let r = f5(&t);
    let general = r.adc.services.iter().position(|s| s.ecoutes[0].adresse.is_none()).unwrap();
    let mut r2 = f5(&t);
    r2.adc.services = vec![r.adc.services[general].clone()];
    let d = |h| va(&r2, h, "/", DEHORS);
    // Le premier VirtualHost prend les noms inconnus.
    assert_eq!([d("api.example.com"), d("x.api.example.com"), d("inconnu.test")], [PB, PB, PA]);
    contient(&r.fichier.texte, &["192.0.2.9:80"]);
}
#[test]
fn port_sans_listen_non_publie() {
    let r = f5(&format!("{}<VirtualHost *:8443>\nServerName x.example.com\nProxyPass / {B}/\n</VirtualHost>\n", site("ProxyPass / {a}/")));
    absent(&r.fichier.texte, &["8443"]);
    contient(&r.rapport(), &["Aucune écoute (Listen) sur le port 8443"]);
}

// ---- Serveurs

#[test]
fn balancer() {
    let g = |x: &str| format!("<Proxy balancer://g>\nBalancerMember {A} loadfactor=4 route=s1 {x}\nBalancerMember {B} status=+H\n</Proxy>\n");
    let r = f5(&format!("{}{}", g(""), site("ProxyPass / balancer://g/ lbmethod=bybusyness stickysession=JSESSIONID|jsessionid")));
    // Le cookie de l'application n'est jamais écrasé.
    contient(&r.fichier.texte, &["ratio 4", "priority-group 500", "least-connections", "cookie-name \"JSESSIONID_LB\"", "ltm monitor tcp"]);
    let r = f5(&format!("{}{}", g("hcmethod=GET hcuri=/sante hcinterval=7"), site("ProxyPass / balancer://g/")));
    contient(&r.fichier.texte, &["GET /sante", "interval 7"]);
}
#[test]
fn ajp_refuse() {
    let r = sorts(&site("ProxyPass /j ajp://10.0.0.9:8009/j\nProxyPass / {a}/"), &[("/j/x", DEHORS, "refus 503"), ("/x", DEHORS, PA)]);
    a_regler(&r, "Protocole ou adresse de serveur non pris en charge");
}
#[test]
fn en_tetes_et_secrets() {
    let t = site("RequestHeader set X-Env prod\nRequestHeader unset X-User\nRequestHeader set X-Dn \"%{SSL_CLIENT_S_DN}s\"\nProxyPass / {a}/");
    let r = f5(&t);
    contient(&r.fichier.texte, &["http-header replace name X-Env value \"prod\"", "http-header remove name X-User", "http-header remove name X-Dn"]);
    a_regler(&r, "X-Dn");
    jamais_dit(&site("RequestHeader set Authorization \"Basic ZmljdGlmOmZpY3RpZg==\"\nProxyPass / {a}/"), "ZmljdGlm");
}
#[test]
fn identite_retiree_sous_condition_signalee() {
    a_regler(&f5(&site("ProxyPass / {a}/\n<Location /x>\nRequestHeader unset X-User\n</Location>")), "un client peut l'imposer lui-même");
}
#[test]
fn host_par_defaut() {
    let r = f5(&format!("Listen 80\n<VirtualHost *:80>\nServerName www.example.com\nProxyPass / {A}/\n</VirtualHost>\n"));
    contient(&r.fichier.texte, &["http-header replace name Host value \"10.0.0.1:8080\""]);
}

// ---- Fichiers, conditions et reconnaissance

#[test]
fn variables_et_blocs() {
    let t = format!("Define RESEAU 10.0.0.0/8\n<IfDefine RESEAU>\nDefine PORT 80\n</IfDefine>\nListen ${{PORT}}\n<VirtualHost *:${{PORT}}>\nServerName www.example.com\nProxyPreserveHost On\nProxyPass / {A}/\n<Location />\n<IfModule mod_authz_core.c>\nRequire ip ${{RESEAU}}\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nAllow from all\n</IfModule>\n</Location>\n</VirtualHost>\n");
    pas_elargi(&sorts(&t, &[("/", DEHORS, "refus 403"), ("/", INTERNE, PA)]));
    // Un bloc écarté qui protégeait est signalé.
    elargi(&f5(&site("ProxyPass / {a}/\n<Location />\n<IfDefine PROD>\nRequire ip 10\n</IfDefine>\n</Location>")), "IfDefine");
}
#[test]
fn includes() {
    elargi(&f5(&site("ProxyPass / {a}/\nInclude conf/acces.conf")), "acces.conf");
    let r = fichiers(&[("httpd.conf", "Listen 80\nIncludeOptional sites/*.conf\n"), ("sites/a.conf", &site("ProxyPass / {a}/\n<Location />\nInclude conf/acces.inc\n</Location>").replace("Listen 80\n", "")), ("conf/acces.inc", "Require ip 10\n")]);
    pas_elargi(&r);
    assert_eq!([va(&r, "www.example.com", "/", DEHORS), va(&r, "www.example.com", "/", INTERNE)], ["refus 403", PA]);
}
#[test]
fn include_d_un_autre_dossier_signale() {
    let conf = site("ProxyPass / {a}/\n<Location />\nInclude conf/adm/a.inc\n</Location>");
    pas_elargi(&fichiers(&[("httpd.conf", &conf), ("conf/adm/a.inc", "Require ip 10\n")]));
    pas_elargi(&fichiers(&[("httpd.conf", &conf), ("a.inc", "Require ip 10\n")]));
    elargi(&fichiers(&[("httpd.conf", &conf), ("s1/a.inc", "Require all granted\n")]), "a.inc");
    // Conf habituelle : deux dossiers au même niveau, fichier donné sans dossier.
    let r = fichiers(&[("apache2.conf", "Listen 80\nIncludeOptional conf-enabled/*.conf\n<IfModule mod_proxy.c>\nIncludeOptional sites-enabled/*.conf\n</IfModule>\n"), ("site.conf", &site("ProxyPass / {a}/").replace("Listen 80\n", ""))]);
    pas_elargi(&r);
    assert_eq!(va(&r, "www.example.com", "/", DEHORS), PA);
}
#[test]
fn protections_sans_equivalent_nommees() {
    let r = f5(&site("SecRuleEngine On\nDOSPageCount 5\nLimitRequestBody 1000\nProxyPass / {a}/"));
    elargi(&r, "secruleengine");
    elargi(&r, "dospagecount");
    contient(&r.rapport(), &["LimitRequestBody"]);
}
#[test]
fn section_non_fermee() {
    assert!(convertir("Listen 80\n<VirtualHost *:80>\nProxyPass / http://10.0.0.1/\n", Cible::F5).err().unwrap().contains("illisible"));
}
#[test]
fn reconnaissance() {
    assert_eq!(source(EXEMPLE_APACHE), Some("Apache"));
    assert_eq!(source(EXEMPLE_HAPROXY), Some("HAProxy"));
    assert_eq!(source(&site("ProxyPass / {a}/").to_lowercase()), Some("Apache"));
}
#[test]
fn exemple() {
    for c in [Cible::F5, Cible::FortiAdc] {
        let r = convertir(EXEMPLE_APACHE, c).unwrap();
        a_regler(&r, "Bloqué : authentification à remettre");
        absent(&r.rapport(), &["Zone privée"]);
    }
}

#[test]
fn conf_abimee_sans_panique() {
    let l: Vec<&str> = EXEMPLE_APACHE.lines().collect();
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

/// Des lignes hors du VirtualHost, puis le VirtualHost.
fn avec(main: &str, l: &str) -> String {
    format!("{main}\n{}", site(l)).replace("{a}", A).replace("{b}", B)
}
fn demande<'a>(chemin: &'a str, methode: &'a str) -> Demande<'a> {
    Demande { hote: "www.example.com", chemin, ip: DEHORS, methode, entetes: &[] }
}
#[test]
fn proxy_protege_atteint_par_une_reecriture() {
    let r = sorts(&avec("<Proxy \"{a}/*\">\nAuthType Basic\nRequire valid-user\n</Proxy>", "RewriteEngine On\nRewriteRule ^/r/(.*)$ {a}/$1 [P]\nProxyPass / {b}/"), &[("/r/x", DEHORS, "bloqué"), ("/x", DEHORS, PB)]);
    pas_elargi(&r);
}
#[test]
fn proxy_plus_etroit_que_l_envoi() {
    // Adresse envoyée au serveur, calculée depuis le texte : Apache remplace le préfixe, puis compare le début.
    for (de, vers) in [("/", "/"), ("/app/", "/"), ("/app/", "/v1/"), ("/app", "/v1"), ("/", "/v1/")] {
        for zone in ["/", "/admin/", "/v1/", "/v1/admin/", "/autre/"] {
            let t = avec(&format!("<Proxy \"{{a}}{zone}*\">\nRequire all denied\n</Proxy>"), &format!("ProxyPass {de} {{a}}{vers}\nProxyPass / {{b}}/"));
            let r = f5(&t);
            for chemin in ["/x", "/admin/x", "/app/x", "/app/admin/x", "/v1/admin/x", "/autre/x"] {
                let attendu = match chemin.strip_prefix(de) {
                    Some(reste) if format!("{vers}{reste}").starts_with(zone) => "refus 403",
                    Some(_) => PA,
                    None => PB,
                };
                fidele(&r, &demande(chemin, "GET"), attendu, &t);
            }
            // Un <Proxy> qui ne vise rien n'est jamais tu.
            if zone == "/autre/" && vers != "/" {
                elargi(&r, "ne correspond à aucun envoi");
            }
        }
    }
    let r = f5(&avec("<Proxy \"{a}/admin/*\">\nRequire all denied\n</Proxy>", "ProxyPass / {a}/"));
    pas_elargi(&r);
    assert_eq!(va(&r, "www.example.com", "/admin/x", DEHORS), "refus 403");
}
#[test]
fn adresse_client_derriere_un_relais() {
    let l = "RewriteEngine On\nRewriteCond %{REMOTE_ADDR} ^198\\.51\\.100\\.\nRewriteRule ^ - [F]\nProxyPass / {a}/";
    sorts(&site(l), &[("/", DEHORS, "refus 403"), ("/", INTERNE, PA)]);
    let r = f5(&avec("RemoteIPHeader X-Forwarded-For\nRemoteIPInternalProxy 192.0.2.0/24", l));
    elargi(&r, "adresse du client lue dans un en-tête");
    assert_eq!(va(&r, "www.example.com", "/", INTERNE), PA);
}
#[test]
fn methode_par_expression() {
    for (x, nc) in [("^P", false), ("^(put|del)", true), ("^(GET|HEAD)$", false), ("T$", false), ("POST|PUT", false)] {
        for non in ["", "!"] {
            let t = site(&format!("RewriteEngine On\nRewriteCond %{{REQUEST_METHOD}} {non}{x}{}\nRewriteRule ^ - [F]\nProxyPass / {{a}}/", if nc { " [NC]" } else { "" }));
            let r = f5(&t);
            for m in ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "PROPFIND", "PURGE"] {
                fidele(&r, &demande("/", m), if methode_visee(x, nc, m) == non.is_empty() { "refus 403" } else { PA }, &t);
            }
        }
    }
}
#[test]
fn blocs_if_jamais_tus() {
    for refus in ["Redirect 403 /", "Redirect gone /", "RewriteEngine On\nRewriteRule ^ - [F]", "Require all denied"] {
        for bloc in ["<If \"%{HTTP_USER_AGENT} == 'x'\">\nR\n</If>", "<If \"%{HTTP_USER_AGENT} == 'x'\">\nHeader set X-A 1\n</If>\n<ElseIf \"%{HTTP_HOST} == 'y'\">\nR\n</ElseIf>", "<If \"%{HTTP_USER_AGENT} == 'x'\">\nHeader set X-A 1\n</If>\n<Else>\nR\n</Else>", "<Location /p>\n<If \"%{HTTP_USER_AGENT} == 'x'\">\n<If \"%{HTTP_HOST} == 'y'\">\nR\n</If>\n</If>\n</Location>"] {
            let t = site(&format!("{}\nProxyPass / {{a}}/", bloc.replace("\nR\n", &format!("\n{refus}\n"))));
            assert!(f5(&t).a_regler().iter().any(|p| p.2.contains("ACCÈS ÉLARGI")), "rien de signalé :\n{t}");
        }
    }
    let r = f5(&site("<If \"%{HTTP_USER_AGENT} == 'x'\">\nRequestHeader set X-A 1\n</If>\nProxyPass / {a}/"));
    a_regler(&r, "Bloc <If>");
}
#[test]
fn moteur_de_reecriture_herite() {
    // mod_rewrite.c 2.4, config_server_merge : l'état du serveur principal vaut si le VirtualHost n'en donne pas.
    let l = "RewriteRule ^/secret - [F]\nProxyPass / {a}/";
    let r = sorts(&avec("RewriteEngine On", l), &[("/secret", DEHORS, "refus 403"), ("/x", DEHORS, PA)]);
    contient(&r.rapport(), &["RewriteEngine On"]);
    sorts(&avec("RewriteEngine On", &format!("RewriteEngine Off\n{l}")), &[("/secret", DEHORS, PA)]);
    // Aucun moteur dans les fichiers donnés : dit, car un fichier manque peut-être.
    elargi(&f5(&site(l)), "RewriteEngine On");
}
#[test]
fn regles_du_serveur_principal_heritees() {
    for (main, vh, refuse) in [
        ("RewriteOptions InheritDown", "", true),
        ("RewriteOptions InheritDownBefore", "", true),
        ("RewriteOptions InheritDown", "RewriteOptions IgnoreInherit", false),
        ("", "RewriteOptions Inherit", true),
        ("", "RewriteOptions InheritBefore", true),
        ("", "", false),
    ] {
        let t = avec(&format!("RewriteEngine On\n{main}\nRewriteRule ^/secret - [F]"), &format!("RewriteEngine On\n{vh}\nProxyPass / {{a}}/"));
        let r = f5(&t);
        assert_eq!(va(&r, "www.example.com", "/secret", DEHORS), if refuse { "refus 403" } else { PA }, "{t}");
        contient(&r.rapport(), &["RewriteRule"]);
    }
}
#[test]
fn jetons_jamais_recopies() {
    for (c, secret) in [
        ("%{HTTP:Authorization} \"=Basic Zz9kZGluOm9wZW4\"", "Zz9kZGluOm9wZW4"),
        ("%{REQUEST_URI} ^/dl/token=Zz9AbCd1234", "Zz9AbCd1234"),
        ("%{QUERY_STRING} token=Zz9AbCd1234", "Zz9AbCd1234"),
        ("%{HTTP:X-Api-Key} =Zz9SecretKey77", "Zz9SecretKey77"),
        ("%{HTTP_COOKIE} session=Zz9Sess6", "Zz9Sess6"),
    ] {
        let t = site(&format!("RewriteEngine On\nRewriteCond {c}\nRewriteRule ^ - [F]\nProxyPass / {{a}}/"));
        jamais_dit(&t, secret);
        assert!(!f5(&t).a_regler().is_empty(), "rien de signalé :\n{t}");
    }
}
#[test]
fn entete_vide_ou_absent() {
    for x in ["^$", "^-?$", "=\"\""] {
        let t = site(&format!("RewriteEngine On\nRewriteCond %{{HTTP_USER_AGENT}} {x}\nRewriteRule ^ - [F]\nProxyPass / {{a}}/"));
        elargi(&f5(&t), "");
        elargi(&forti(&t), "");
    }
}
#[test]
fn aucun_refus_oublie() {
    for refus in ["Require all denied", "Require valid-user\nAuthType Basic", "Order allow,deny\nDeny from all", "Redirect 403 /p", "<Limit GET>\nRequire all denied\n</Limit>", "<RequireAll>\nRequire all denied\n</RequireAll>", "AllowMethods POST"] {
        for ou in ["<Location /p>\nR\n</Location>", "<LocationMatch ^/p>\nR\n</LocationMatch>", "<Location ~ ^/p>\nR\n</Location>"] {
            let t = site(&format!("{}\nProxyPass / {{a}}/", ou.replace("\nR\n", &format!("\n{refus}\n"))));
            fidele(&f5(&t), &demande("/p", "GET"), "refus", &t);
        }
    }
}

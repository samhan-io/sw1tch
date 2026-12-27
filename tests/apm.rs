//! VPN SSL FortiGate vers F5 APM : rien ne s'ouvre de plus que dans la source, un piège par test.

use sw1tch::apm::{convertir, Resultat, EXEMPLE};

fn conf(r: &Resultat) -> &str {
    &r.fichiers[0].texte
}
fn etapes(r: &Resultat) -> &str {
    &r.fichiers[1].texte
}
fn lire(t: &str) -> Resultat {
    let r = convertir(t, "").unwrap();
    // Vrai pour toute conversion : le refus final est là, en dernier, et le rejeu ne trouve rien d'inattendu.
    let fin = conf(&r).rsplit("apm acl /Common/").next().unwrap().to_string();
    assert!(fin.starts_with("vpn_refus_final {") && fin.contains("action reject") && !fin.contains("subnet") && !fin.contains("protocol"), "{fin}");
    assert!(!r.rapport().contains("Ne pas charger le fichier"), "{}", r.rapport());
    assert!(!conf(&r).contains("ltm virtual") && !conf(&r).contains("profile access"), "{}", conf(&r));
    assert!(r.a_regler()[0].2.starts_with("BLOQUÉ : "), "{:?}", r.a_regler());
    r
}
fn change(a: &str, b: &str) -> Resultat {
    assert_eq!(EXEMPLE.matches(a).count(), 1, "repère absent ou en double : {a}");
    lire(&EXEMPLE.replace(a, b))
}
fn dit(r: &Resultat, effet: &str, mot: &str) {
    assert!(r.a_regler().iter().any(|x| sw1tch::apm::effet(&x.2) == effet && x.2.contains(mot)), "{effet} / {mot} : {:#?}", r.a_regler());
}
fn tait(r: &Resultat, mot: &str) {
    assert!(!r.rapport().contains(mot), "{mot} : {}", r.rapport());
}
/// Corps d'une ACL, sur une ligne.
fn acl(r: &Resultat, n: &str) -> String {
    conf(r).split(&format!("apm acl /Common/{n} {{")).nth(1).map_or(String::new(), |x| x.split("\n}").next().unwrap().split_whitespace().collect::<Vec<_>>().join(" "))
}
/// Politiques de l'exemple remplacées par celles-ci.
fn politiques(l: &str) -> String {
    format!("{}config firewall policy\n{l}end\n", EXEMPLE.split("config firewall policy").next().unwrap())
}
fn pol(id: u32, action: &str, dst: &str, svc: &str, suite: &str) -> String {
    format!("edit {id}\nset srcintf \"ssl.root\"\nset dstintf \"lan\"\nset action {action}\nset srcaddr \"all\"\nset dstaddr {dst}\nset schedule \"always\"\nset service {svc}\n{suite}\nnext\n")
}
const COMPTA: &str = "set groups \"g-compta\"";
const TOUS: &str = "set groups \"g-tous\"";
/// Lignes des étapes à partir d'un repère.
fn apres<'a>(r: &'a Resultat, a: &str) -> &'a str {
    etapes(r).split_once(a).unwrap_or_else(|| panic!("{a} : {}", etapes(r))).1
}

#[test]
fn exemple() {
    let r = lire(EXEMPLE);
    let c = conf(&r);
    assert_eq!(acl(&r, "vpn_p5"), "acl-order 1 entries { { action reject dst-subnet 10.20.0.40/32 log packet } } type static");
    assert_eq!(acl(&r, "vpn_p10"), "acl-order 2 entries { { action allow dst-subnet 10.20.0.0/24 dst-start-port 443 dst-end-port 443 protocol 6 log packet } } type static");
    for x in ["ltm profile client-ssl /Common/vpn_cssl {", "cert /Common/vpn-example.crt", "is-ldaps true", "peer-cert-mode require", "ca-file /Common/ca-interne.crt", "authenticate-name A_COMPLETER", "address 10.20.0.5", "address 10.20.0.6"] {
        assert!(c.contains(x), "{x} : {c}");
    }
    // Écriture non confirmée : le pool est une commande des étapes.
    assert!(!c.contains("leasepool") && etapes(&r).contains("tmsh create apm resource leasepool vpn_pool_portail-compta members add { 10.99.0.10-10.99.0.200 }"), "{}", etapes(&r));
    // Les serveurs virtuels viennent après la politique, avec la source et le port de la conf lue.
    let v = apres(&r, "EN DERNIER");
    let v = v.split_once("EN DERNIER").map_or(v, |x| x.1);
    assert!(v.contains("443 TCP") && v.contains("198.51.100.0/24") && v.contains("wan1") && v.contains("vpn_dtls"), "{v}");
    assert!(etapes(&r).contains("Inactivity Timeout           : 600") && etapes(&r).contains("28800"));
    dit(&r, "Accès élargi", "login-block-time");
    dit(&r, "Accès élargi", "extranet");
    assert_eq!(r.bilan().iter().sum::<usize>(), r.a_regler().len());
}

#[test]
fn politique_sans_groupe() {
    let r = lire(&politiques(&[pol(1, "accept", "\"lan-compta\"", "\"ALL\"", ""), pol(2, "accept", "\"srv-commun\"", "\"HTTPS\"", TOUS)].concat()));
    dit(&r, "Bloqué", "politique 1 sans groupe ni utilisateur");
    assert!(!conf(&r).contains("vpn_p1 ") && !etapes(&r).contains("vpn_p1 ") && conf(&r).contains("vpn_p2 "));
}

#[test]
fn deux_groupes_deux_droits() {
    let r = lire(EXEMPLE);
    let e = apres(&r, "LDAP Group Resource Assign");
    let ligne = |dn: &str| e.split_once(&format!("« {dn} »\n")).unwrap().1.lines().next().unwrap().trim().to_string();
    assert_eq!(ligne("cn=compta,ou=groupes,dc=example,dc=com"), "Static ACL : vpn_p10, vpn_p20");
    assert_eq!(ligne("cn=salaries,ou=groupes,dc=example,dc=com"), "Static ACL : vpn_p5, vpn_p20");
    // Le refus final est donné à tous, avant tout le reste.
    assert!(etapes(&r).contains("« ACL communes », une entrée sans condition :\n      Static ACL : vpn_refus_final\n"), "{}", etapes(&r));
}

#[test]
fn refus_avant_autorisation() {
    let r = lire(&politiques(&[pol(1, "deny", "\"srv-paie\"", "\"ALL\"", ""), pol(2, "accept", "\"lan-compta\"", "\"ALL\"", COMPTA)].concat()));
    assert!(acl(&r, "vpn_p1").starts_with("acl-order 1 ") && acl(&r, "vpn_p1").contains("action reject") && acl(&r, "vpn_p2").starts_with("acl-order 2 "));
    // Sans groupe, un refus vaut pour tout le monde.
    assert!(etapes(&r).contains("Static ACL : vpn_p1, vpn_refus_final"), "{}", etapes(&r));
    // Un refus posé sur toutes les interfaces vaut aussi pour le VPN ; une autorisation, non.
    let r = lire(&politiques(&[pol(1, "deny", "\"srv-paie\"", "\"ALL\"", ""), pol(3, "accept", "\"srv-commun\"", "\"ALL\"", ""), pol(2, "accept", "\"lan-compta\"", "\"ALL\"", COMPTA)].concat().replacen("ssl.root", "any", 2)));
    assert!(acl(&r, "vpn_p1").contains("action reject") && acl(&r, "vpn_p3").is_empty() && r.rapport().contains("Interface source « any »"));
}

#[test]
fn refus_pour_un_groupe_non_repris() {
    // Le refus vise des comptes locaux : personne ne doit croire qu'il est affecté.
    let r = lire(&politiques(&[pol(1, "deny", "\"srv-paie\"", "\"ALL\"", "set groups \"g-astreinte\""), pol(2, "accept", "\"lan-compta\"", "\"ALL\"", COMPTA)].concat()));
    dit(&r, "Accès élargi", "vpn_p1");
    assert!(etapes(&r).contains("[ ] Affecter vpn_p1 aux membres de groupe « g-astreinte »."), "{}", etapes(&r));
}

#[test]
fn negations() {
    let n = "set srcaddr \"poste\"\nset srcaddr-negate enable\nset dstaddr-negate enable\n";
    let t = politiques(&[pol(1, "accept", "\"lan-compta\"", "\"HTTPS\"", &format!("{n}{COMPTA}")), pol(2, "accept", "\"srv-paie\"", "\"ALL\"", COMPTA)].concat())
        .replace("config firewall address\n", "config firewall address\nedit \"poste\"\nset subnet 10.99.0.50 255.255.255.255\nnext\n");
    let r = lire(&t);
    // Une exclusion passe à la politique suivante : elle ne refuse ni n'ouvre rien.
    assert_eq!(acl(&r, "vpn_p1"), "acl-order 1 entries { { action continue src-subnet 10.99.0.50/32 log packet } { action continue dst-subnet 10.20.0.0/24 log packet } { action allow dst-subnet 10.20.0.0/24 dst-start-port 443 dst-end-port 443 protocol 6 log packet } { action allow dst-subnet 10.30.0.0/24 dst-start-port 443 dst-end-port 443 protocol 6 log packet } } type static");
    assert!(acl(&r, "vpn_p2").contains("action allow dst-subnet 10.20.0.40/32"));
    // Liste niée et illisible : ouvert et signalé pour une autorisation, jamais « tout refuser » pour un refus.
    let p = |action| politiques(&[pol(1, action, "\"extranet\"", "\"HTTPS\"", &format!("set dstaddr-negate enable\n{COMPTA}")), pol(2, "accept", "\"srv-paie\"", "\"ALL\"", COMPTA)].concat());
    let r = lire(&p("accept"));
    dit(&r, "Accès élargi", "destination illisible (extranet)");
    assert!(!acl(&r, "vpn_p1").contains("continue") && acl(&r, "vpn_p1").contains("allow"));
    let r = lire(&p("deny"));
    dit(&r, "Accès élargi", "refus non repris");
    assert!(acl(&r, "vpn_p1").is_empty() && !etapes(&r).contains("vpn_p1"));
    // Service nié.
    let r = lire(&politiques(&pol(1, "accept", "\"lan-compta\"", "\"SSH\"", &format!("set service-negate enable\n{COMPTA}"))));
    assert!(acl(&r, "vpn_p1").starts_with("acl-order 1 entries { { action continue dst-start-port 22 dst-end-port 22 protocol 6"), "{}", acl(&r, "vpn_p1"));
}

#[test]
fn adresses_illisibles() {
    let r = lire(&politiques(&[pol(1, "deny", "\"srv-paie\" \"inconnu\"", "\"ALL\"", COMPTA), pol(2, "accept", "\"lan-compta\" \"inconnu\"", "\"HTTPS\"", COMPTA)].concat()));
    dit(&r, "Accès élargi", "refus incomplet, destination illisible (inconnu)");
    dit(&r, "Accès élargi", "destination illisible (inconnu), laissé en « any »");
    assert!(acl(&r, "vpn_p1").contains("dst-subnet 10.20.0.40/32") && acl(&r, "vpn_p2").contains("dst-subnet 10.30.0.0/24 dst-start-port 443"));
    // « none » n'est pas un objet manquant : il ne vise rien.
    let r = lire(&politiques(&[pol(1, "accept", "\"none\"", "\"ALL\"", COMPTA), pol(2, "accept", "\"srv-paie\"", "\"ALL\"", COMPTA)].concat()));
    assert!(acl(&r, "vpn_p1").is_empty());
}

#[test]
fn service_hors_tcp_udp() {
    let r = lire(&politiques(&[pol(1, "deny", "\"srv-paie\"", "\"PING\"", COMPTA), pol(2, "accept", "\"lan-compta\"", "\"PING\" \"HTTPS\"", COMPTA), pol(3, "accept", "\"lan-compta\"", "\"ALL\"", COMPTA)].concat()));
    dit(&r, "Accès élargi", "refus de icmp_8 non écrit");
    dit(&r, "À la main", "icmp_8 : non écrit dans l'ACL, donc refusé");
    assert!(etapes(&r).contains("[ ] Politique 1 : ") && !conf(&r).contains("protocol 1\n"));
}

#[test]
fn portail_par_defaut_jamais_pour_tous() {
    let r = change("set default-portal \"portail-refus\"", "set default-portal \"portail-web\"");
    assert!(etapes(&r).contains("Ne jamais donner le portail par défaut à tout le monde") && !r.rapport().contains("portail par défaut « portail-web »"));
    // Groupe d'une politique, sans règle d'authentification : lui seul y a droit.
    let r = change("set groups \"g-compta\" \"g-tous\" \"g-astreinte\"", "set groups \"g-compta\" \"g-astreinte\"");
    let e = apres(&r, "Choix du portail");
    let g = e.split_once("groupe g-tous\n").unwrap().1;
    assert!(g.lines().nth(1).unwrap().contains("-> Deny (portail sans accès dans la source)"), "{g}");
    assert!(e.contains("fallback -> Deny."));
    // Un groupe de la règle, absent des politiques, n'entre pas.
    let r = lire(&politiques(&pol(1, "accept", "\"lan-compta\"", "\"ALL\"", COMPTA)));
    assert!(!etapes(&r).contains("salaries") && r.rapport().contains("« g-tous » n'est cité par aucune politique"));
}

#[test]
fn portail_inconnu() {
    let r = change("            set portal \"portail-compta\"", "            set portal \"perdu\"");
    dit(&r, "Bloqué", "portail « perdu » absent du fichier");
    assert!(apres(&r, "Choix du portail").contains("-> Deny (portail inconnu)"));
}

#[test]
fn vpn_eteint() {
    let r = change("    set servercert \"vpn-example\"", "    set status disable\n    set servercert \"vpn-example\"");
    dit(&r, "À la main", "éteint dans la source");
    assert!(etapes(&r).contains("NE PAS CRÉER sans décision"));
}

#[test]
fn second_facteur() {
    let r = change("    set servercert \"vpn-example\"", "    set force-two-factor-auth enable\n    set servercert \"vpn-example\"");
    dit(&r, "Bloqué", "force-two-factor-auth");
    // Compte d'annuaire avec jeton : son seul mot de passe ne suffit pas.
    let t = politiques(&pol(1, "accept", "\"lan-compta\"", "\"ALL\"", "set users \"carole\"\nset groups \"g-compta\""))
        .replace("config user local\n", "config user local\nedit \"carole\"\nset type ldap\nset ldap-server \"annuaire\"\nset two-factor fortitoken\nnext\n");
    let r = lire(&t);
    dit(&r, "Bloqué", "second facteur de « carole »");
    assert!(!apres(&r, "Choix du portail").contains("carole"));
    let r = lire(&t.replace("set two-factor fortitoken\n", ""));
    assert!(etapes(&r).contains("expr { [string tolower [mcget {session.logon.last.username}]] == \"carole\" }"), "{}", etapes(&r));
    // Un utilisateur nommé passe avant les groupes.
    assert!(apres(&r, "Choix du portail").contains("1. utilisateur carole"));
}

#[test]
fn comptes_locaux() {
    let r = lire(EXEMPLE);
    dit(&r, "Bloqué", "comptes locaux à recréer sur le BIG-IP (astreinte)");
    assert!(!apres(&r, "Comptes locaux").contains("vpn_p") && !apres(&r, "Choix du portail").contains(". groupe g-astreinte"));
}

#[test]
fn ldap_starttls_et_compte_anonyme() {
    for (a, b, mot) in [("set secure ldaps", "set secure starttls", "StartTLS"), ("set type regular", "set type simple", "aucun compte de lecture"), ("set port 636", "set two-factor fortitoken-cloud", "second facteur")] {
        let r = change(a, b);
        dit(&r, "Bloqué", mot);
        assert!(!conf(&r).contains("apm aaa ldap") && !etapes(&r).contains("memberOf}"), "{}", conf(&r));
    }
    let r = change("set secure ldaps", "set secure disable");
    assert!(conf(&r).contains("is-ldaps false") && r.rapport().contains("en clair, comme dans la source"));
}

#[test]
fn groupe_radius() {
    // Tout compte du serveur : permis. Un groupe renvoyé par le serveur : attribut inconnu, bloqué.
    let r = lire(EXEMPLE);
    let e = apres(&r, "RADIUS Auth sur");
    assert!(e.contains("session.radius.last.authresult") && e.contains("sans condition : tout compte authentifié par ce serveur"), "{e}");
    assert!(e.contains("Static ACL : vpn_p20, vpn_p30, vpn_refus_final"), "{e}");
    let r = change("        set member \"jetons\"\n", "        set member \"jetons\"\n        config match\n            edit 1\n                set server-name \"jetons\"\n                set group-name \"PRESTA\"\n            next\n        end\n");
    dit(&r, "Bloqué", "groupe renvoyé par le serveur RADIUS");
    assert!(!conf(&r).contains("apm aaa radius") && !etapes(&r).contains("RADIUS Auth"));
}

#[test]
fn portail_web_seul() {
    let r = lire(EXEMPLE);
    let e = etapes(&r);
    assert!(e.contains("vpn_portail-web_wt, pour le portail « portail-web » : type Full") && !e.contains("vpn_portail-web_na"), "{e}");
    assert!(e.contains("Portal Access « Intranet » : https://10.30.0.10, port 443"));
    // Le bureau distant visait une machine qu'aucune politique ne permet à ce portail.
    dit(&r, "À la main", "Aucune politique du portail n'autorise cette adresse");
    assert!(!e.contains("Bureau comptable"));
    // Sa place est gardée avant le refus final : 4 ACL, 1 signet, puis le refus.
    assert!(acl(&r, "vpn_refus_final").starts_with("acl-order 6 ") && e.contains("un numéro après 4 et avant 6"));
}

#[test]
fn signet_permis_a_un_seul_groupe() {
    // g-tous arrive sur le même portail sans droit sur 10.30.0.10 : le signet lui ouvrirait l'adresse.
    let t = EXEMPLE.replace("set portal \"portail-compta\"", "set portal \"portail-web\"").replace("set groups \"g-compta\" \"g-tous\" \"g-prestataires\" \"g-astreinte\"", "set groups \"g-compta\" \"g-prestataires\"");
    let t = t.replacen("        set groups \"g-prestataires\"\n    next\nend", "        set groups \"g-prestataires\" \"g-tous\"\n    next\nend", 1);
    let r = lire(&t);
    dit(&r, "À la main", "une partie seulement des groupes du portail");
    assert!(!etapes(&r).contains("Portal Access «"), "{}", etapes(&r));
    // Par nom, rien à comparer : signalé comme ouverture possible.
    let r = change("https://10.30.0.10/accueil", "https://intranet.example.com/accueil");
    dit(&r, "Accès élargi", "intranet.example.com");
}

#[test]
fn tunnel_partage_plus_large_que_les_politiques() {
    let r = change("        set split-tunneling enable\n", "        set split-tunneling enable\n        set split-tunneling-routing-address \"lan-compta\" \"srv-commun\" \"partenaires\"\n");
    assert!(etapes(&r).contains("198.51.100.0/24") && !conf(&r).contains("198.51.100.0"), "{}", conf(&r));
    assert!(r.rapport().contains("les ACL les refusent"));
    // Sans liste, ce sont les destinations des politiques ; un refus n'en fait pas partie.
    let r = lire(EXEMPLE);
    assert!(apres(&r, "Tunnel partagé  : oui").lines().nth(1).unwrap().trim() == "10.20.0.0/24  10.30.0.10/32");
    let r = change("        set split-tunneling enable\n", "        set split-tunneling disable\n");
    assert!(etapes(&r).contains("Tunnel partagé  : non"));
}

#[test]
fn ipv6() {
    let p = "edit 1\nset srcintf \"ssl.root\"\nset dstintf \"lan\"\nset action accept\nset srcaddr6 \"all\"\nset dstaddr6 \"all\"\nset schedule \"always\"\nset service \"ALL\"\nset groups \"g-compta\"\nnext\n";
    let r = lire(&politiques(&[p.to_string(), pol(2, "accept", "\"srv-paie\"", "\"ALL\"", COMPTA)].concat()));
    // Pas d'adresse IPv4 : surtout pas « any ».
    assert!(acl(&r, "vpn_p1").is_empty() && r.rapport().contains("Politique IPv6 seulement"));
    let r = change("    set tunnel-ip-pools \"pool-vpn\"", "    set tunnel-ip-pools \"pool-vpn\"\n    set tunnel-ipv6-pools \"pool6\"");
    assert!(r.rapport().contains("IPv6 non repris"));
}

#[test]
fn plusieurs_regles_d_authentification() {
    // La première règle du groupe a une condition de source ; elle suit la branche, pas le serveur virtuel.
    let regles = |suite: &str| EXEMPLE.replace("            set portal \"portail-compta\"\n", &format!("            set portal \"portail-compta\"\n{suite}"));
    let r = lire(&regles("            set source-address \"srv-commun\"\n"));
    assert!(apres(&r, "Choix du portail").contains("seulement depuis 10.30.0.10/32, sinon Deny"));
    let r = lire(&regles("            set source-address \"srv-commun\"\n            set source-address-negate enable\n"));
    assert!(apres(&r, "Choix du portail").contains("depuis 10.30.0.10/32 -> Deny"));
    let r = lire(&regles("            set client-cert enable\n"));
    dit(&r, "Bloqué", "certificat client exigé par la règle d'authentification 1");
    assert!(apres(&r, "Choix du portail").contains("-> Deny (certificat client à refaire)"));
    let r = lire(&regles("            set realm \"externe\"\n"));
    dit(&r, "Bloqué", "domaine (realm) « externe »");
    let r = lire(&regles("            set auth radius\n"));
    dit(&r, "Bloqué", "aucune règle d'authentification ne se reprend");
    // L'ordre des politiques choisit le portail, pas celui des règles : g-tous passe devant s'il est cité d'abord.
    let r = lire(&politiques(&[pol(1, "accept", "\"srv-commun\"", "\"ALL\"", TOUS), pol(2, "accept", "\"lan-compta\"", "\"ALL\"", COMPTA)].concat()));
    let e = apres(&r, "Choix du portail");
    assert!(e.find("groupe g-tous") < e.find("groupe g-compta"), "{e}");
}

#[test]
fn sources_du_service() {
    let a = "    set source-address \"partenaires\"\n";
    let r = change(a, "    set source-address \"extranet\"\n");
    dit(&r, "Accès élargi", "Adresses admises illisibles (extranet)");
    assert!(etapes(&r).contains("Source  : 0.0.0.0/0\n"));
    let r = change(a, "    set source-address \"extranet\"\n    set source-address-negate enable\n");
    dit(&r, "Accès élargi", "illisibles (tout sauf extranet)");
    let r = change(a, "    set source-address \"partenaires\"\n    set source-address-negate enable\n");
    assert!(etapes(&r).contains("liste refusée") && etapes(&r).contains("trouvé -> Deny") && !etapes(&r).contains("Source  : 198.51.100.0/24"));
    let r = change(a, "    set source-address \"partenaires\" \"srv-commun\"\n");
    let e = etapes(&r);
    assert!(e.find("IP Subnet Match, AVANT").unwrap() < e.find("Logon Page").unwrap() && e.contains("le filtre est au début de la politique"));
}

#[test]
fn controle_du_poste() {
    let r = change("        set split-tunneling enable\n", "        set split-tunneling enable\n        set host-check av\n");
    dit(&r, "Bloqué", "Ne pas ouvrir l'accès avant de l'avoir refait");
    assert!(etapes(&r).contains("[ ] portail « portail-compta », contrôle du poste") && etapes(&r).contains("CONTRÔLE DU POSTE À REFAIRE"));
}

#[test]
fn conditions_perdues() {
    let r = lire(&politiques(&[pol(1, "accept", "\"lan-compta\"", "\"ALL\"", &format!("set schedule \"bureau\"\nset ips-sensor \"defaut\"\n{COMPTA}")), pol(2, "deny", "\"all\"", "\"ALL\"", "set status disable")].concat()));
    dit(&r, "Accès élargi", "planning « bureau »");
    dit(&r, "Accès élargi", "inspection perdue");
    assert!(acl(&r, "vpn_p2").is_empty());
}

#[test]
fn secrets() {
    let t = EXEMPLE.replace("                        set url \"https://10.30.0.10/accueil\"", "                        set url \"https://jean:MotSecret1@10.30.0.10/accueil?jeton=MotSecret2\"\n                        set sso-password ENC MotSecret3");
    let r = lire(&t);
    let tout = [conf(&r), etapes(&r), &r.rapport(), &r.alerte(), &format!("{:?}", r.a_regler())].join("\n");
    for s in ["ZmljdGlm", "MotSecret", "jean", "ENC "] {
        assert!(!tout.contains(s), "{s} : {tout}");
    }
    assert!(!conf(&r).lines().any(|l| !l.starts_with('#') && (l.contains("password") || l.contains("secret"))));
}

#[test]
fn noms_pieges() {
    // Un nom ne doit ni fermer un bloc, ni ajouter une ligne, ni entrer dans une expression.
    let mal = "x\\\"\\napm acl /Common/libre { }\nltm virtual /Common/porte { }\n[exec rm] $a";
    let t = EXEMPLE.replace("\"annuaire\"", &format!("\"{mal}\"")).replace("\"portail-compta\"", &format!("\"p {mal}\"")).replace("\"g-compta\"", &format!("\"g {mal}\""))
        .replace("\"cn=compta,", "\"cn=co[exec rm]$x,").replace("\"vpn-example\"", "\"c } ltm virtual y {\"");
    let r = lire(&t);
    for x in [conf(&r), etapes(&r)] {
        assert!(!x.lines().any(|l| l.starts_with("ltm virtual") || l.starts_with("apm acl /Common/libre") || l.trim_start().starts_with("ltm virtual /Common/porte")), "{x}");
    }
    assert!(!conf(&r).contains("exec") || !conf(&r).contains('['), "{}", conf(&r));
    assert!(etapes(&r).lines().filter(|l| l.contains("expr {")).all(|l| !l.contains("exec") && !l.contains('$')), "{}", etapes(&r));
    dit(&r, "Bloqué", "caractère interprété dans une expression");
    // Toute ligne du fichier a une forme attendue, et les accolades se ferment.
    let c = conf(&r).lines().filter(|l| !l.starts_with('#')).collect::<Vec<_>>().join("\n");
    assert_eq!(c.matches('{').count(), c.matches('}').count(), "{c}");
}

#[test]
fn sources_refusees() {
    let e = |t: &str| convertir(t, "").err().unwrap_or_default();
    assert!(e("").contains("pas une conf FortiGate"));
    assert!(e(sw1tch::exemples::STORMSHIELD).contains("pas une conf FortiGate"));
    assert!(e(sw1tch::exemples::PFSENSE).contains("pas une conf FortiGate"));
    assert!(e(sw1tch::adc::EXEMPLE_HAPROXY).contains("load balancer"));
    assert!(e(sw1tch::exemples::FORTIGATE).contains("Aucun VPN SSL"));
    assert!(e("config vpn ssl settings\nset idle-timeout 300\nend\n").contains("Aucun VPN SSL"));
}

#[test]
fn vdom() {
    let t = format!("config vdom\nedit a\nconfig system settings\nend\nnext\nedit b\n{EXEMPLE}next\nend\n");
    assert!(convertir(&t, "a").is_err());
    let r = convertir(&t, "b").unwrap();
    assert_eq!(conf(&r).lines().skip_while(|l| l.starts_with('#')).collect::<Vec<_>>(), conf(&lire(EXEMPLE)).lines().skip_while(|l| l.starts_with('#')).collect::<Vec<_>>());
}

#[test]
fn commande() {
    let d = std::env::temp_dir().join(format!("sw1tch-apm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let ex = concat!(env!("CARGO_MANIFEST_DIR"), "/exemples/fortigate-vpn-ssl.txt");
    let go = |a: &[&str]| std::process::Command::new(env!("CARGO_BIN_EXE_sw1tch")).arg("apm").args(a).output().unwrap();
    let s = d.to_str().unwrap();
    let r = go(&[ex, "--sortie", s]);
    let tout = String::from_utf8_lossy(&[r.stdout, r.stderr].concat()).to_string();
    assert_eq!(r.status.code(), Some(2), "{tout}");
    assert!(tout.contains("l'accès reste fermé") && !tout.contains("ZmljdGlm"), "{tout}");
    for f in ["f5-apm.conf", "etapes-apm.txt", "rapport-migration.csv"] {
        assert!(!std::fs::read_to_string(d.join(f)).unwrap().contains("ZmljdGlm"), "{f}");
    }
    assert_eq!(go(&[ex, "--sortie", s]).status.code(), Some(1));
    assert_eq!(go(&[ex, "--sortie", s, "--ecraser"]).status.code(), Some(2));
    assert_eq!(go(&[concat!(env!("CARGO_MANIFEST_DIR"), "/exemples/haproxy.cfg"), "--sortie", s]).status.code(), Some(1));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn interface() {
    use std::io::{Read, Write};
    use sw1tch::{json::J, serveur};
    let l = serveur::ecouter(0).unwrap();
    let p = l.local_addr().unwrap().port();
    std::thread::spawn(|| serveur::servir(l));
    let poster = |methode: &str, chemin: &str, corps: &str| {
        let mut c = std::net::TcpStream::connect(("127.0.0.1", p)).unwrap();
        write!(c, "{methode} {chemin} HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{corps}", corps.len()).unwrap();
        let mut s = String::new();
        c.read_to_string(&mut s).unwrap();
        s
    };
    let corps = |r: &str| J::lire(r.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(corps(&poster("GET", "/api/exemple/apm", "")).get("text").texte(), EXEMPLE);
    let r = poster("POST", "/api/apm", &J::O(vec![("text", J::T(EXEMPLE.into()))]).ecrire());
    assert!(r.starts_with("HTTP/1.1 200 ") && !r.contains("ZmljdGlm"), "{r}");
    let (j, a) = (corps(&r), lire(EXEMPLE));
    assert_eq!(j.get("files").liste()[0].get("text").texte(), conf(&a));
    assert_eq!(j.get("files").liste()[1].get("text").texte(), etapes(&a));
    assert_eq!(j.get("report").get("text").texte(), a.rapport());
    assert_eq!(j.get("todo").liste()[0].get("effect").texte(), "Bloqué");
    let r = poster("POST", "/api/apm", "{\"text\":\"bonjour\"}");
    assert!(r.starts_with("HTTP/1.1 400 ") && r.contains("FortiGate"), "{r}");
    tait(&a, "Contrôle partiel");
}

/* ---------- défauts trouvés à la relecture ---------- */

/// Politique de l'exemple, avec une autre interface de sortie.
fn par(ifc: &str, p: String) -> String {
    p.replace("set dstintf \"lan\"", &format!("set dstintf {ifc}"))
}
/// La conf sans aucune route.
fn sans_route(t: &str) -> String {
    let (a, b) = t.split_once("config router static").unwrap();
    format!("{a}{}", b.split_once("\nend\n").unwrap().1)
}

#[test]
fn interface_de_sortie() {
    // Vers Internet : tout, sauf ce qui est derrière une autre interface.
    let r = lire(&politiques(&par("\"wan1\"", pol(1, "accept", "\"all\"", "\"ALL\"", COMPTA))));
    let a = acl(&r, "vpn_p1");
    for n in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
        assert!(a.contains(&format!("action continue dst-subnet {n}")), "{n} : {a}");
    }
    assert!(a.contains("{ action allow log packet }") && a.rfind("continue") < a.find("allow"), "{a}");
    tait(&r, "interface de sortie « wan1 », la conf");
    // Vers le réseau interne : lui, et ce que ses routes atteignent.
    let r = lire(&politiques(&pol(1, "accept", "\"all\"", "\"ALL\"", COMPTA)));
    let a = acl(&r, "vpn_p1");
    assert!(a.contains("allow dst-subnet 10.20.0.0/24") && a.contains("allow dst-subnet 10.30.0.0/24") && a.matches("allow").count() == 2, "{a}");
    // Rien de visé derrière cette interface : pas d'ACL.
    let r = lire(&politiques(&[par("\"wan1\"", pol(1, "accept", "\"srv-paie\"", "\"ALL\"", COMPTA)), pol(2, "accept", "\"srv-commun\"", "\"ALL\"", COMPTA)].concat()));
    assert!(acl(&r, "vpn_p1").is_empty() && r.rapport().contains("Aucune adresse visée ne se trouve derrière"));
    // Destination niée et interface de sortie ensemble.
    let r = lire(&politiques(&pol(1, "accept", "\"srv-paie\"", "\"ALL\"", &format!("set dstaddr-negate enable\n{COMPTA}"))));
    let a = acl(&r, "vpn_p1");
    assert!(a.contains("continue dst-subnet 10.20.0.40/32") && a.contains("allow dst-subnet 10.20.0.0/24") && !a.contains("allow log"), "{a}");
    // Toute interface, ou une zone.
    let r = lire(&politiques(&par("\"any\"", pol(1, "accept", "\"all\"", "\"ALL\"", COMPTA))));
    assert!(acl(&r, "vpn_p1").contains("{ action allow log packet }"));
    let z = politiques(&par("\"dedans\"", pol(1, "accept", "\"all\"", "\"ALL\"", COMPTA))).replacen("config firewall address\n", "config system zone\nedit \"dedans\"\nset interface \"lan\"\nnext\nend\nconfig firewall address\n", 1);
    assert_eq!(acl(&lire(&z), "vpn_p1").matches("allow").count(), 2);
}

#[test]
fn interface_de_sortie_douteuse() {
    // Interface dont la conf ne dit rien, conf sans route, routage dynamique : ouvert et signalé.
    let p = pol(1, "accept", "\"all\"", "\"ALL\"", COMPTA);
    let bgp = politiques(&p).replacen("config firewall address\n", "config router bgp\nset as 65001\nconfig neighbor\nedit \"10.20.0.9\"\nset remote-as 65002\nnext\nend\nend\nconfig firewall address\n", 1);
    for (t, i) in [(politiques(&par("\"dmz\"", p.clone())), "dmz"), (sans_route(&politiques(&p)), "lan"), (bgp, "lan")] {
        let r = lire(&t);
        dit(&r, "Accès élargi", &format!("interface de sortie « {i} », la conf ne dit pas tout"));
        assert!(acl(&r, "vpn_p1").contains("allow"));
    }
    // Un refus n'est ni étendu au réseau interne, ni perdu sans le dire.
    let r = lire(&politiques(&[par("\"wan1\"", pol(1, "deny", "\"all\"", "\"ALL\"", "")), pol(2, "accept", "\"lan-compta\"", "\"HTTPS\"", COMPTA)].concat()));
    let a = acl(&r, "vpn_p1");
    assert!(a.contains("continue dst-subnet 10.20.0.0/24") && a.contains("reject") && !acl(&r, "vpn_p2").is_empty(), "{a}");
    let r = lire(&politiques(&[par("\"dmz\"", pol(1, "deny", "\"all\"", "\"ALL\"", "")), pol(2, "accept", "\"lan-compta\"", "\"HTTPS\"", COMPTA)].concat()));
    dit(&r, "Accès élargi", "refus limité à l'interface de sortie « dmz »");
    // Écrit pour les réseaux privés que seule la route par défaut atteint, jamais pour un réseau connu.
    let a = acl(&r, "vpn_p1");
    assert!(["10.20.0.0/24", "10.30.0.0/24", "8.0.0.0/7"].iter().all(|n| a.contains(&format!("continue dst-subnet {n}"))) && !a.contains("continue dst-subnet 172.16.") && a.contains("reject"), "{a}");
}

/// Deux groupes, deux règles : g-tous entre sans condition, g-compta sous la condition donnée.
fn deux_regles(cond: &str) -> Resultat {
    let t = politiques(&[pol(1, "accept", "\"srv-commun\"", "\"HTTPS\"", TOUS), pol(2, "accept", "\"lan-compta\"", "\"HTTPS\"", COMPTA), pol(3, "deny", "\"srv-paie\"", "\"ALL\"", COMPTA)].concat());
    let t = t.replace("set groups \"g-compta\" \"g-tous\" \"g-astreinte\"\n            set portal \"portail-compta\"\n        next", &format!("set groups \"g-tous\"\n            set portal \"portail-compta\"\n        next\n        edit 9\n            set groups \"g-compta\"\n            set portal \"portail-compta\"\n            {cond}\n        next"));
    assert!(t.contains("edit 9"));
    lire(&t)
}

#[test]
fn droits_sans_condition_remplie() {
    // Un membre des deux groupes entre par g-tous : il ne reçoit pas les autorisations de g-compta.
    for cond in ["set realm \"compta\"", "set client-cert enable", "set auth peer", "set user-peer \"pp\"", "set source-address \"none\""] {
        let r = deux_regles(cond);
        assert!(!etapes(&r).split("Politique d'accès, dans").nth(1).unwrap().contains("vpn_p2"), "{cond} : {}", etapes(&r));
        // Son refus, lui, vaut toujours.
        assert!(apres(&r, "LDAP Group Resource Assign").contains("cn=compta,ou=groupes,dc=example,dc=com »\n        Static ACL : vpn_p3\n"), "{cond} : {}", etapes(&r));
    }
    // Condition vérifiable : l'autorisation vient de sa branche, après la vérification.
    let r = deux_regles("set source-address \"partenaires\"");
    let (avant, branches) = etapes(&r).split_once("Choix du portail").unwrap();
    assert!(!avant.split("Politique d'accès, dans").nth(1).unwrap().contains("vpn_p2"));
    let b = branches.split_once("groupe g-compta").unwrap().1;
    assert!(b.find("IP Subnet Match").unwrap() < b.find("Static ACL de cette branche seulement : vpn_p2").unwrap(), "{b}");
    // Deux groupes sous la même condition : chacun garde ses droits.
    let r = change("        set split-tunneling enable\n", "        set split-tunneling enable\n        set host-check av\n");
    assert!(apres(&r, "Choix du portail").contains("si le compte est aussi membre de « cn=salaries,ou=groupes,dc=example,dc=com »"), "{}", etapes(&r));
}

#[test]
fn refus_que_l_annuaire_peut_cacher() {
    let g = |dn: &str| politiques(&[pol(1, "deny", "\"srv-paie\"", "\"ALL\"", COMPTA), pol(2, "accept", "\"lan-compta\"", "\"HTTPS\"", TOUS)].concat()).replace("cn=compta,ou=groupes,dc=example,dc=com", dn);
    for dn in ["CN=Domain Users,CN=Users,DC=example,DC=com", "CN=Compta, OU=Groupes,DC=EXAMPLE,DC=com", "CN=Intérimaires,OU=groupes, DC=example,DC=com"] {
        let r = lire(&g(dn));
        dit(&r, "Accès élargi", "refus lié au groupe « g-compta »");
        assert!(etapes(&r).contains("[ ] Politique 1 : vérifier avec un compte du groupe « g-compta »"), "{}", etapes(&r));
        assert!(r.rapport().contains("s'il porte un refus, ils y échappent"));
        assert!(etapes(&r).contains(&format!("« {} »", dn.replace(", ", ","))), "{}", etapes(&r));
    }
    assert!(lire(&g("CN=Intérimaires,OU=groupes,DC=example,DC=com")).rapport().contains("les accents"));
}

#[test]
fn sections_non_reprises() {
    let ajout = "config firewall local-in-policy\nedit 7\nset intf \"wan1\"\nset srcaddr \"partenaires\"\nnext\nend\nconfig firewall security-policy\nedit 77\nset action deny\nnext\nend\nconfig firewall DoS-policy\nedit 3\nset interface \"wan1\"\nnext\nend\nconfig user setting\nset auth-lockout-threshold 3\nend\nconfig vpn ssl web user-group-bookmark\nedit \"g-compta\"\nnext\nend\nconfig wanopt inconnue\nset x 1\nend\n";
    let r = lire(&format!("{EXEMPLE}{ajout}"));
    for m in ["politiques de sécurité (mode NGFW)", "qui atteint le pare-feu", "déni de service", "auth-lockout"] {
        dit(&r, "Accès élargi", m);
    }
    assert!(r.rapport().contains("Signets de groupe non créés") && r.rapport().contains("wanopt inconnue"));
    // Rien à dire d'une règle éteinte.
    let r = lire(&format!("{EXEMPLE}config firewall local-in-policy\nedit 7\nset status disable\nnext\nend\n"));
    tait(&r, "qui atteint le pare-feu");
}

#[test]
fn second_facteur_d_un_membre() {
    let t = politiques(&pol(1, "accept", "\"lan-compta\"", "\"ALL\"", TOUS)).replace("config user local\n", "config user local\nedit \"Bob\"\nset type ldap\nset ldap-server \"annuaire\"\nset two-factor fortitoken\nnext\nedit \"1e3\"\nset two-factor email\nnext\nedit \"parti\"\nset status disable\nnext\n");
    let r = lire(&t);
    dit(&r, "Bloqué", "second facteur : Bob.");
    dit(&r, "Bloqué", "compte désactivé dans la source : parti.");
    dit(&r, "Accès élargi", "second facteur : 1e3.");
    assert!(etapes(&r).contains("[ ] second facteur : Bob."), "{}", etapes(&r));
    let e = apres(&r, "LDAP Query sur");
    // Avant toute ACL, quelle que soit la casse saisie.
    assert!(e.find("== \"bob\"").unwrap() < e.find("ACL communes").unwrap() && e.contains("session.ldap.last.attr.sAMAccountName") && e.contains("-> Deny"), "{e}");
}

#[test]
fn signets_sans_secret() {
    for (u, repris) in [
        ("https://user:S3C/R3T@10.30.0.10/a", false), ("https://user:S3CR3T?x@10.30.0.10/a", false), ("https://user:S3CR3T#x@10.30.0.10/a", false), ("https://user:8443/S3CR3T@10.30.0.10", false),
        ("https://10.30.0.10:S3CR3T/a", false), ("https://10.30.0.10/a;sid=S3CR3T/b", true), ("https://10.30.0.10/login/token/S3CR3T", true), ("https://10.30.0.10:443/?S3CR3T", true),
    ] {
        let r = change("https://10.30.0.10/accueil", u);
        let tout = [conf(&r), etapes(&r), &r.rapport()].join("\n");
        assert!(!tout.contains("S3C") && !tout.contains("R3T") && !tout.contains("user:"), "{u} : {tout}");
        assert_eq!(etapes(&r).contains("Portal Access « Intranet » : https://10.30.0.10, port 443"), repris, "{u} : {}", etapes(&r));
        if !repris {
            dit(&r, "À la main", "Adresse du signet douteuse");
        }
    }
}

#[test]
fn politique_jamais_active_partout() {
    // Planning « none » : ni ACL, ni signet, ni groupe repris par elle.
    let r = lire(&politiques(&[pol(1, "accept", "\"srv-commun\"", "\"ALL\"", "set groups \"g-prestataires\"\nset schedule \"none\""), pol(2, "accept", "\"srv-paie\"", "\"ALL\"", "set groups \"g-prestataires\"")].concat()));
    assert!(acl(&r, "vpn_p1").is_empty() && !etapes(&r).contains("Portal Access «"), "{}", etapes(&r));
    let r = lire(&politiques(&[pol(1, "deny", "\"srv-commun\"", "\"ALL\"", "set groups \"g-prestataires\"\nset schedule \"none\""), pol(2, "accept", "\"srv-paie\"", "\"ALL\"", COMPTA)].concat()));
    assert!(!conf(&r).contains("aaa radius"), "{}", conf(&r));
}

#[test]
fn politique_expiree() {
    let p = |action: &str, d: &str| lire(&politiques(&[pol(1, action, "\"srv-paie\"", "\"ALL\"", &format!("set policy-expiry enable\nset policy-expiry-date {d}\n{COMPTA}")), pol(2, "accept", "\"srv-commun\"", "\"ALL\"", COMPTA)].concat()));
    for a in ["accept", "deny"] {
        for d in ["\"2020-01-01 00:00:00\"", "2020-01-01 00:00:00"] {
            let r = p(a, d);
            assert!(acl(&r, "vpn_p1").is_empty() && r.rapport().contains("Expirée dans la source"), "{a} {d}");
        }
    }
    dit(&p("accept", "\"2999-02-03 00:00:00\""), "Accès élargi", "fin prévue le 03/02/2999");
    dit(&p("accept", "\"demain\""), "Accès élargi", "date illisible");
    assert!(p("deny", "\"2999-02-03 00:00:00\"").rapport().contains("ce refus restera ensuite"));
}

#[test]
fn reglages_tous_nommes() {
    let t = EXEMPLE.replace("        set port 636\n", "        set port 636\n        set account-key-filter \"x\"\n        set zorgldap 1\n")
        .replace("        set member \"jetons\"\n", "        set member \"jetons\"\n        set authtimeout 5\n        set auth-concurrent-value 1\n        set zorggrp 1\n")
        .replace("        set split-tunneling enable\n", "        set split-tunneling enable\n        set save-password enable\n        set user-bookmark disable\n        set host-check-interval 120\n        set wins-server1 10.9.9.9\n        set zorglub 1\n")
        .replace("            set portal \"portail-web\"\n", "            set portal \"portail-web\"\n            set cipher high\n            set source-address6 \"x6\"\n            set machin \"MotSecret\"\n");
    let r = lire(&t);
    for x in ["account-key-filter", "zorgldap", "zorggrp", "save-password", "user-bookmark", "host-check-interval", "zorglub", "cipher", "source-address6", "machin"] {
        assert!(r.rapport().contains(x), "{x} : {}", r.rapport());
    }
    tait(&r, "MotSecret");
    dit(&r, "Accès élargi", "limitée à 5 min (authtimeout)");
    dit(&r, "Accès élargi", "auth-concurrent-value");
    assert!(etapes(&r).contains("WINS            : 10.9.9.9"));
    // Adresses de NAT choisies.
    let r = lire(&politiques(&pol(1, "accept", "\"srv-commun\"", "\"ALL\"", &format!("set nat enable\nset ippool enable\nset poolname \"pp\"\n{COMPTA}"))).replace("config firewall address\n", "config firewall ippool\nedit \"pp\"\nset startip 10.20.0.250\nset endip 10.20.0.251\nnext\nend\nconfig firewall address\n"));
    assert!(etapes(&r).contains("à créer avec les adresses de pp (10.20.0.250-10.20.0.251)"), "{}", etapes(&r));
}

/// Une ligne abîmée peut mettre un secret à la place du nom d'un réglage.
#[test]
fn nom_de_reglage_douteux() {
    let r = change("config vpn ssl settings\n", "config vpn ssl settings\n    set \"S3CR3T\" x\n");
    tait(&r, "S3CR3T");
    assert!(r.rapport().contains("(réglage illisible)"));
}

#[test]
fn source_none_ferme() {
    let r = change("    set source-address \"partenaires\"\n", "    set source-address \"none\"\n");
    dit(&r, "À la main", "fermé à toutes les adresses");
    assert!(etapes(&r).contains("Source  : AUCUNE") && !etapes(&r).contains("0.0.0.0/0") && etapes(&r).contains("NE PAS CRÉER sans décision"));
}

#[test]
fn comptes_au_nom_numerique() {
    for n in ["1e3", "0x10", "1.0", "inf", "nan", "10", "-5"] {
        let t = politiques(&pol(1, "accept", "\"lan-compta\"", "\"ALL\"", &format!("set users \"{n}\"\n{COMPTA}"))).replace("config user local\n", &format!("config user local\nedit \"{n}\"\nset type ldap\nset ldap-server \"annuaire\"\nnext\n"));
        let r = lire(&t);
        dit(&r, "Bloqué", "impossible à écrire sans risque");
        assert!(!etapes(&r).contains(&format!("== \"{n}\"")), "{n}");
    }
}

#[test]
fn aucun_secret_factice() {
    // Une ligne « secret A_COMPLETER » se chargerait telle quelle : le secret serait connu de tous.
    let r = lire(EXEMPLE);
    for l in conf(&r).lines().filter(|l| !l.starts_with('#')) {
        assert!(!(l.contains("A_COMPLETER") && ["secret", "password", "pass"].iter().any(|x| l.contains(x))), "{l}");
    }
    assert!(etapes(&r).contains("le créer d'abord dans l'interface"));
}

#[test]
fn comptes_locaux_sans_acl() {
    let r = lire(EXEMPLE);
    let e = apres(&r, "Comptes locaux : aucune étape");
    assert!(!e.split("Appliquer la politique").next().unwrap().contains("vpn_p") && e.contains("[ ] groupe « g-astreinte »"));
}

#[test]
fn le_rejeu_dit_ce_qu_il_ne_couvre_pas() {
    let r = lire(EXEMPLE);
    assert!(r.rapport().contains("Non couverts : ce que l'annuaire répond vraiment"));
    assert!(r.rapport().contains("ACL et étapes relues"));
}

/* ---------- deuxième relecture ---------- */

const DEFAUT: &str = "edit 1\nset gateway 203.0.113.1\nset device \"wan1\"\nnext\n";
const VERS_30: &str = "edit 2\nset dst 10.30.0.0 255.255.255.0\nset gateway 10.20.0.254\nset device \"lan\"\nnext\n";

/// Politiques données, avec ces routes à la place de celles de l'exemple.
fn routes(r: &str, plus: &str, pol: &[String]) -> Resultat {
    let t = sans_route(&politiques(&pol.concat()));
    lire(&t.replacen("config firewall address\n", &format!("config router static\n{r}end\n{plus}config firewall address\nedit \"srv30\"\nset subnet 10.30.0.0 255.255.255.0\nnext\nedit \"pub\"\nset subnet 198.51.100.0 255.255.255.0\nnext\n"), 1))
}

#[test]
fn reseau_prive_par_la_route_par_defaut() {
    let tout_wan = par("\"wan1\"", pol(3, "accept", "\"all\"", "\"ALL\"", COMPTA));
    let refus = |d: &str| pol(2, "deny", d, "\"ALL\"", "");
    // Le refus vers l'intérieur est écrit, l'autorisation vers Internet ne l'ouvre pas.
    let r = routes(DEFAUT, "", &[refus("\"srv30\""), tout_wan.clone()]);
    assert!(acl(&r, "vpn_p2").contains("reject dst-subnet 10.30.0.0/24"), "{}", conf(&r));
    assert!(acl(&r, "vpn_p3").contains("continue dst-subnet 10.0.0.0/8") && acl(&r, "vpn_p3").contains("allow log"), "{}", conf(&r));
    dit(&r, "À la main", "Accès fermé par prudence vers 10.0.0.0/8 (hors réseaux des routes), 172.16.0.0/12, 192.168.0.0/16, dont 10.30.0.0/24");
    assert!(r.rapport().contains("Refus écrit aussi, par prudence, pour 10.30.0.0/24"));
    tait(&r, "ne servait pas, aucune ACL");
    // Route désactivée : même chose. Une adresse publique visée vers l'intérieur aussi.
    for (routes_, d, n) in [(format!("{DEFAUT}{}", VERS_30.replace("next", "set status disable\nnext")), "\"srv30\"", "10.30.0.0/24"), (DEFAUT.to_string(), "\"pub\"", "198.51.100.0/24")] {
        let r = routes(&routes_, "", &[refus(d), tout_wan.clone()]);
        assert!(acl(&r, "vpn_p2").contains(&format!("reject dst-subnet {n}")) && r.rapport().contains(n), "{n} : {}", conf(&r));
        if n.starts_with("198") {
            assert!(acl(&r, "vpn_p3").contains(&format!("continue dst-subnet {n}")), "{}", conf(&r));
        }
    }
    // SD-WAN, et refus suivi d'une sortie vers les deux interfaces.
    let sd = "config system sdwan\nset status enable\nconfig zone\nedit \"zw\"\nnext\nend\nconfig members\nedit 1\nset interface \"wan1\"\nset zone \"zw\"\nnext\nend\nend\n";
    let r = routes("edit 1\nset distance 1\nset sdwan-zone \"zw\"\nnext\n", sd, &[refus("\"srv30\""), par("\"lan\" \"wan1\"", pol(3, "accept", "\"all\"", "\"ALL\"", COMPTA))]);
    assert!(acl(&r, "vpn_p2").contains("reject dst-subnet 10.30.0.0/24"), "{}", conf(&r));
    assert!(acl(&r, "vpn_p3").contains("allow") && r.rapport().contains("Accès fermé par prudence"));
    // Route par défaut de secours par le réseau interne : il reste interne.
    for d in ["distance", "priority"] {
        let r = routes(&format!("{DEFAUT}edit 2\nset gateway 10.20.0.254\nset device \"lan\"\nset {d} 20\nnext\n"), "", &[refus("\"srv30\""), tout_wan.clone()]);
        assert!(acl(&r, "vpn_p2").contains("reject dst-subnet 10.30.0.0/24"), "{d} : {}", conf(&r));
    }
    // Une autorisation vers l'intérieur que la conf envoie vers Internet : fermée, et dite.
    let r = routes(DEFAUT, "", &[pol(1, "accept", "\"srv30\"", "\"HTTPS\"", COMPTA)]);
    assert!(acl(&r, "vpn_p1").is_empty());
    dit(&r, "À la main", "Accès fermé par prudence vers 10.30.0.0/24");
}

#[test]
fn route_nulle_de_secours() {
    let nulle = "edit 3\nset dst 10.30.0.0 255.255.255.0\nset blackhole enable\nset distance 254\nnext\n";
    let r = routes(&format!("{DEFAUT}{VERS_30}{nulle}"), "", &[pol(1, "deny", "\"srv30\"", "\"ALL\"", ""), pol(2, "accept", "\"all\"", "\"ALL\"", COMPTA)]);
    assert!(acl(&r, "vpn_p1").contains("reject dst-subnet 10.30.0.0/24") && acl(&r, "vpn_p2").contains("allow dst-subnet 10.30.0.0/24"), "{}", conf(&r));
    tait(&r, "la conf ne dit pas tout");
}

#[test]
fn route_nulle_et_toute_interface() {
    let nulle = "edit 3\nset dst 10.30.0.0 255.255.255.0\nset blackhole enable\nnext\n";
    let r = routes(&format!("{DEFAUT}{nulle}"), "", &[par("\"any\"", pol(1, "accept", "\"all\"", "\"ALL\"", COMPTA))]);
    assert!(acl(&r, "vpn_p1").contains("continue dst-subnet 10.30.0.0/24") && r.rapport().contains("route nulle (blackhole)"), "{}", conf(&r));
}

#[test]
fn route_de_politique() {
    let pbr = |plus: &str| format!("config router policy\nedit 1\nset input-device \"ssl.root\"\nset dst \"10.20.0.0/255.255.255.0\"\nset output-device \"wan1\"\n{plus}next\nend\n");
    let p = [par("\"wan1\"", pol(1, "deny", "\"lan-compta\"", "\"ALL\"", "")), pol(2, "deny", "\"srv-paie\"", "\"ALL\"", ""), par("\"any\"", pol(3, "accept", "\"all\"", "\"ALL\"", COMPTA))];
    let r = routes(DEFAUT, &pbr(""), &p);
    dit(&r, "Accès élargi", "refus limité à l'interface de sortie « wan1 »");
    assert!(etapes(&r).contains("[ ] Politique 1 : ACCÈS ÉLARGI"), "{}", etapes(&r));
    // Le refus le plus probable reste écrit.
    assert!(acl(&r, "vpn_p2").contains("reject dst-subnet 10.20.0.40/32"), "{}", conf(&r));
    tait(&routes(DEFAUT, &pbr("set status disable\n"), &p), "refus limité à l'interface");
}

#[test]
fn essai_de_deux_groupes_selon_leurs_conditions() {
    assert!(etapes(&deux_regles("")).contains("reçoit les ACL des deux."));
    let r = deux_regles("set source-address \"partenaires\"");
    assert!(!etapes(&r).contains("reçoit les ACL des deux.") && etapes(&r).contains("les autorisations des seuls groupes sans condition"));
}

#[test]
fn liste_longue_de_comptes() {
    let l: String = (0..60).map(|i| format!("edit \"agent{i:02}\"\nset type ldap\nset ldap-server \"annuaire\"\nset two-factor email\nnext\n")).collect();
    let r = lire(&EXEMPLE.replace("config user local\n", &format!("config user local\n{l}")));
    assert!(r.rapport().contains("agent29 et 30 autres. Refusés"), "{}", r.rapport());
    assert!(etapes(&r).contains("== \"agent59\"") && etapes(&r).contains("« string tolower », qui met"));
}

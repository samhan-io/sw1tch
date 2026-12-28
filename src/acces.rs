//! Accès distant des postes nomades (VPN SSL), tel que lu dans un FortiGate ou un Stormshield.
//!
//! Ce module ne fait que lire : ce qui est écrit sur la cible se décide dans `acces_cible`.
//! Un réglage inconnu est gardé par son nom dans `inconnus`, jamais oublié. Aucun mot de passe,
//! identifiant de favori ni nom de certificat n'entre dans le modèle : seule leur présence est notée.

use crate::lit_fgt::{Arbre, Noeud};
use crate::lit_sns::cles_valeurs;
use crate::modele::*;
use crate::outils::*;
use crate::vpn::{nom_de_reglage, non_lus};
use std::collections::HashMap;

/// Interface du VPN SSL d'un Stormshield, nom réservé par le constructeur.
pub const SNS: &str = "sslvpn";
/// Port d'usine du VPN SSL FortiGate.
pub const PORT_FGT: i64 = 10443;

#[derive(Clone, Debug, Default)]
pub struct Acces {
    pub fgt: Option<VpnSsl>,
    pub sns: Option<ServiceSns>,
    pub(crate) plan: crate::acces_cible::Plan,
}
impl Acces {
    pub fn vide(&self) -> bool {
        self.fgt.is_none() && self.sns.is_none()
    }
}

/* ---------- FortiGate ---------- */

/// `config vpn ssl settings`, avec les portails, les domaines et les politiques qui s'y rattachent.
#[derive(Clone, Debug, Default)]
pub struct VpnSsl {
    /// `status`. Sans interface d'écoute, le service ne sert à personne : voir `en_service`.
    pub actif: bool,
    pub port: i64,
    /// Interfaces d'écoute.
    pub interfaces: Vec<String>,
    pub sources: Sources,
    pub pools: Vec<String>,
    pub dns: Vec<i64>,
    pub suffixe: String,
    /// DTLS (UDP) accepté en plus de TLS.
    pub dtls: bool,
    /// Le certificat du serveur a été choisi : à importer sur la cible.
    pub certificat: bool,
    /// Un certificat client est exigé de tout le monde.
    pub certificat_client: bool,
    /// Portail de ceux qu'aucune règle d'authentification ne nomme.
    pub portail_defaut: String,
    /// Secondes, 0 : jamais.
    pub inactivite: i64,
    pub session: i64,
    /// Dans l'ordre : la première qui convient l'emporte.
    pub regles: Vec<RegleAuth>,
    pub portails: Vec<Portail>,
    pub royaumes: Vec<Royaume>,
    /// Politiques dont la source est l'interface du VPN SSL.
    pub politiques: Vec<Politique>,
    /// Contrôles du poste exigés par le service lui-même.
    pub controles: Vec<String>,
    pub ipv6: bool,
    /// Réglages connus, sans effet sur qui entre ni sur ce qui est joignable.
    pub confort: Vec<String>,
    /// Réglages non interprétés, à signaler.
    pub inconnus: Vec<String>,
}
/// Adresses publiques d'où la connexion est permise. Les noms sont ceux des objets de `Ir`.
#[derive(Clone, Debug, Default)]
pub struct Sources {
    pub noms: Vec<String>,
    /// Tout sauf ces adresses.
    pub inverse: bool,
    pub v6: Vec<String>,
    pub v6_inverse: bool,
}
impl Sources {
    fn toutes(l: &[String]) -> bool {
        l.is_empty() || l.iter().any(|n| n == "all")
    }
    /// Une restriction existe.
    pub fn limite(&self) -> bool {
        self.inverse || self.v6_inverse || !Self::toutes(&self.noms) || !Self::toutes(&self.v6)
    }
    /// « Tout sauf tout » : personne.
    pub fn personne(&self) -> bool {
        self.inverse && self.noms.iter().any(|n| n == "all")
    }
    pub fn texte(&self) -> String {
        let l = |i: bool, l: &[String]| (i || !Self::toutes(l)).then(|| format!("{}{}", if i { "tout sauf " } else { "" }, premiers(l, 5)));
        [l(self.inverse, &self.noms), l(self.v6_inverse, &self.v6)].into_iter().flatten().collect::<Vec<_>>().join(", ")
    }
}
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Identite {
    /// Groupe, sinon utilisateur.
    pub groupe: bool,
    pub nom: String,
}
/// Une entrée de `authentication-rule`.
#[derive(Clone, Debug, Default)]
pub struct RegleAuth {
    pub id: String,
    pub qui: Vec<Identite>,
    pub portail: String,
    pub royaume: String,
    /// Interfaces d'où la règle vaut. Vide : toutes celles du service.
    pub interfaces: Vec<String>,
    pub sources: Sources,
    pub certificat_client: bool,
    /// Méthode imposée (`local`, `ldap`…). `any` : toutes.
    pub methode: String,
    pub chiffrement: String,
}
#[derive(Clone, Debug, Default)]
pub struct Portail {
    pub nom: String,
    pub tunnel: bool,
    pub web: bool,
    /// Vide : les plages du service.
    pub pools: Vec<String>,
    /// `range`, `user-group` ou `dhcp`.
    pub attribution: String,
    pub dns: Vec<i64>,
    pub suffixe: String,
    /// Seuls certains réseaux passent par le tunnel.
    pub partage: bool,
    /// Vide avec `partage` : les destinations des politiques.
    pub reseaux: Vec<String>,
    /// Tout sauf ces réseaux.
    pub reseaux_inverses: bool,
    /// Contrôles du poste : antivirus, système, adresse MAC…
    pub controles: Vec<String>,
    /// Une seule session par utilisateur.
    pub une_session: bool,
    pub signets: Vec<Signet>,
    /// Domaines envoyés à un serveur DNS à part.
    pub dns_par_domaine: Vec<String>,
}
#[derive(Clone, Debug, Default)]
pub struct Signet {
    pub nom: String,
    /// `web`, `rdp`, `ssh`…
    pub genre: String,
    /// Adresse, sans identifiant ni paramètre.
    pub adresse: String,
    pub port: Option<i64>,
    /// Des identifiants y étaient enregistrés.
    pub secret: bool,
}
#[derive(Clone, Debug, Default)]
pub struct Royaume {
    pub nom: String,
    pub hote: String,
    pub max: i64,
    pub radius: bool,
}
#[derive(Clone, Debug, Default)]
pub struct Politique {
    pub id: String,
    pub on: bool,
    pub qui: Vec<Identite>,
}
/// Ce qu'une identité obtient en se connectant.
#[derive(Clone, Debug)]
pub struct Droit<'a> {
    pub qui: Identite,
    /// `None` : portail par défaut.
    pub regle: Option<&'a RegleAuth>,
    /// `None` : portail absent de la conf.
    pub portail: Option<&'a Portail>,
    pub nom_portail: &'a str,
}
impl VpnSsl {
    pub fn en_service(&self) -> bool {
        self.actif && !self.interfaces.is_empty() && !self.sources.personne()
    }
    pub fn portail(&self, n: &str) -> Option<&Portail> {
        self.portails.iter().find(|p| p.nom == n)
    }
    /// Droits dans l'ordre d'évaluation. Une identité déjà vue plus haut n'est pas répétée. Le portail par
    /// défaut ne vaut que pour les groupes des politiques : sans politique, personne n'entre.
    pub fn droits(&self) -> Vec<Droit<'_>> {
        let mut o: Vec<Droit> = vec![];
        let regles = self.regles.iter().flat_map(|r| r.qui.iter().map(move |q| (q, Some(r), r.portail.as_str())));
        let defaut = self.politiques.iter().filter(|p| p.on).flat_map(|p| &p.qui).map(|q| (q, None, self.portail_defaut.as_str()));
        for (q, regle, n) in regles.chain(defaut) {
            if !o.iter().any(|d| d.qui == *q) {
                o.push(Droit { qui: q.clone(), regle, portail: self.portail(n), nom_portail: n });
            }
        }
        o
    }
}

const REGLAGES: &[&str] = &[
    "status", "port", "source-interface", "source-address", "source-address-negate", "source-address6", "source-address6-negate", "tunnel-ip-pools", "tunnel-ipv6-pools",
    "dns-server1", "dns-server2", "dns-suffix", "default-portal", "idle-timeout", "auth-timeout", "reqclientcert", "user-peer", "force-two-factor-auth", "servercert", "dtls-tunnel", "ztna-trusted-client",
];
const CONFORT: &[&str] = &[
    "algorithm", "auth-session-check-source-ip", "auto-tunnel-static-route", "banned-cipher", "browser-language-detection", "check-referer", "ciphersuite", "client-sigalgs", "deflate-compression-level",
    "deflate-min-data-size", "dtls-heartbeat-fail-count", "dtls-heartbeat-idle-timeout", "dtls-heartbeat-interval", "dtls-hello-timeout", "dtls-max-proto-ver", "dtls-min-proto-ver", "dual-stack-mode",
    "encode-2f-sequence", "encrypt-and-store-password", "header-x-forwarded-for", "hsts-include-subdomains", "http-compression", "http-only-cookie", "http-request-body-timeout", "http-request-header-timeout",
    "https-redirect", "ipv6-dns-server1", "ipv6-dns-server2", "ipv6-wins-server1", "ipv6-wins-server2", "login-attempt-limit", "login-block-time", "login-timeout", "port-precedence", "saml-redirect-port",
    "server-hostname", "ssl-client-renegotiation", "ssl-insert-empty-fragment", "ssl-max-proto-ver", "ssl-min-proto-ver", "transform-backward-slashes", "tunnel-addr-assigned-method",
    "tunnel-connect-without-reauth", "tunnel-user-session-timeout", "unsafe-legacy-renegotiation", "url-obscuration", "wins-server1", "wins-server2", "x-content-type-options",
];
const REGLE: &[&str] = &["groups", "users", "portal", "realm", "source-interface", "source-address", "source-address-negate", "source-address6", "source-address6-negate", "client-cert", "user-peer", "auth", "cipher"];
const PORTAIL: &[&str] = &[
    "tunnel-mode", "web-mode", "ip-pools", "ip-mode", "dns-server1", "dns-server2", "dns-suffix", "split-tunneling", "split-tunneling-routing-address", "split-tunneling-routing-negate", "host-check",
    "host-check-policy", "os-check", "mac-addr-check", "limit-user-logins", "ipv6-tunnel-mode",
];
const PORTAIL_CONFORT: &[&str] = &[
    "allow-user-access", "auto-connect", "client-src-range", "clipboard", "custom-lang", "customize-forticlient-download-url", "default-protocol", "default-window-height", "default-window-width", "dhcp-ip-overlap",
    "dhcp-ra-giaddr", "dhcp6-ra-linkaddr", "display-bookmark", "display-connection-tools", "display-history", "display-status", "exclusive-routing", "focus-bookmark", "forticlient-download",
    "forticlient-download-method", "heading", "hide-sso-credential", "host-check-interval", "ipv6-dns-server1", "ipv6-dns-server2", "ipv6-exclusive-routing", "ipv6-pools", "ipv6-service-restriction",
    "ipv6-split-tunneling", "ipv6-split-tunneling-routing-address", "ipv6-split-tunneling-routing-negate", "ipv6-wins-server1", "ipv6-wins-server2", "keep-alive", "landing-page-mode", "mac-addr-action",
    "macos-forticlient-download-url", "prefer-ipv6-dns", "redir-url", "rewrite-ip-uri-ui", "save-password", "service-restriction", "skip-check-for-browser", "skip-check-for-unsupported-os", "smb-max-version",
    "smb-min-version", "smb-ntlmv1-auth", "smbv1", "theme", "use-sdwan", "user-bookmark", "user-group-bookmark", "windows-forticlient-download-url", "wins-server1", "wins-server2",
];
const PORTAIL_SECTIONS: &[&str] = &["bookmark-group", "split-dns", "mac-addr-check-rule", "os-check-list", "landing-page"];

fn autres(e: &Noeud, connus: &[&str]) -> Vec<String> {
    non_lus(e.sets.iter().map(|(k, v)| (k, v.join(" "))), connus)
}
fn dns(e: &Noeud) -> Vec<i64> {
    ["dns-server1", "dns-server2"].iter().filter_map(|k| ip2n(&e.ou(k, ""))).filter(|&a| a != 0).collect()
}
fn sources(e: &Noeud) -> Sources {
    Sources { noms: e.liste("source-address"), inverse: e.est("source-address-negate", "enable"), v6: e.liste("source-address6"), v6_inverse: e.est("source-address6-negate", "enable") }
}
fn identites(e: &Noeud) -> Vec<Identite> {
    let l = |k: &str, groupe: bool| e.liste(k).into_iter().map(move |nom| Identite { groupe, nom }).collect::<Vec<_>>();
    [l("groups", true), l("users", false)].concat()
}
/// Adresse d'un favori, sans compte, mot de passe ni paramètre. Vrai si quelque chose a été retiré.
/// Au moindre doute sur ce qui est l'hôte, rien n'est gardé.
fn adresse(s: &str) -> (String, bool) {
    let rien = (String::new(), !s.is_empty());
    let (schema, reste) = s.split_once("://").map_or(("", s), |(a, b)| (a, b));
    if schema.len() > 10 || !schema.chars().all(|c| c.is_ascii_alphanumeric()) {
        return rien;
    }
    let (autorite, suite) = reste.split_at(reste.find(['/', '?', '#', '\\']).unwrap_or(reste.len()));
    let hote = autorite.rsplit('@').next().unwrap_or("");
    // Un « @ » plus loin : un mot de passe contenait « / », « ? » ou « # ».
    if hote.is_empty() || suite.contains('@') {
        return rien;
    }
    let nu = match hote.strip_prefix('[').and_then(|x| x.split_once(']')) {
        Some((v6, port)) if v6.chars().all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.')) => port,
        _ => hote.find(':').map_or("", |i| &hote[i..]),
    };
    let port = nu.is_empty() || nu.strip_prefix(':').is_some_and(|p| !p.is_empty() && p.len() <= 5 && p.chars().all(|c| c.is_ascii_digit()));
    if !port || !hote.chars().all(|c| est_mot(c) || matches!(c, '-' | '.' | ':' | '[' | ']')) {
        return rien;
    }
    let chemin = suite.split(['?', '#']).next().unwrap_or("");
    // Un jeton se glisse aussi dans le chemin : seuls des mots ordinaires restent.
    let ordinaire = |m: &str| m.len() <= 32 && !crate::masque_listes::cle_secrete(m) && m.chars().all(|c| est_mot(c) || matches!(c, '-' | '.')) && !(m.chars().any(|c| c.is_ascii_digit()) && m.chars().any(|c| c.is_ascii_uppercase())) && m.chars().filter(char::is_ascii_digit).count() < 6;
    let chemin = if chemin.split('/').all(ordinaire) { chemin } else { "" };
    let garde = format!("{schema}{}{hote}{chemin}", if schema.is_empty() { "" } else { "://" });
    let retire = garde != s;
    (garde, retire)
}

pub(crate) fn lire_fgt(ir: &mut Ir, t: &Arbre, secs: &[&(String, usize)]) {
    let blocs = |p: &str| -> Vec<&Noeud> { secs.iter().filter(|c| c.0 == p).map(|c| &t.n[c.1]).collect() };
    let edits = |n: &Noeud| -> Vec<&Noeud> { n.edits.iter().map(|&e| &t.n[e]).collect() };
    let sous = |n: &Noeud, p: &str| -> Vec<&Noeud> { n.cfg.iter().filter(|c| c.0 == p).flat_map(|c| edits(&t.n[c.1])).collect() };
    let tetes = blocs("vpn ssl settings");
    let Some(e) = tetes.last() else { return };
    let mut v = VpnSsl {
        actif: !e.est("status", "disable"), port: num(&e.ou("port", "")).unwrap_or(PORT_FGT), interfaces: e.liste("source-interface"), sources: sources(e), pools: e.liste("tunnel-ip-pools"),
        dns: dns(e), suffixe: e.ou("dns-suffix", ""), dtls: !e.est("dtls-tunnel", "disable"), certificat: e.plein("servercert"), portail_defaut: e.ou("default-portal", ""),
        certificat_client: e.est("reqclientcert", "enable") || e.est("force-two-factor-auth", "enable") || e.plein("user-peer"),
        inactivite: num(&e.ou("idle-timeout", "")).unwrap_or(300), session: num(&e.ou("auth-timeout", "")).unwrap_or(28_800), ipv6: e.plein("tunnel-ipv6-pools"),
        ..Default::default()
    };
    if e.est("ztna-trusted-client", "enable") {
        v.controles.push("certificat de l'appareil (ZTNA)".into());
    }
    let tenus = [REGLAGES, CONFORT].concat();
    v.confort = autres(e, REGLAGES).into_iter().filter(|k| CONFORT.contains(&k.as_str())).collect();
    v.inconnus.extend(autres(e, &tenus).into_iter().map(|k| if k == "réglage illisible" { "réglage illisible (vpn ssl settings)".into() } else { k }));
    v.inconnus.extend(e.cfg.iter().filter(|c| c.0 != "authentication-rule").map(|c| format!("section « {} »", nom_de_reglage(&c.0))));
    for r in sous(e, "authentication-rule") {
        let id = r.nom.clone();
        v.inconnus.extend(autres(r, REGLE).into_iter().chain(r.cfg.iter().map(|c| nom_de_reglage(&c.0))).map(|k| format!("règle d'authentification {} : {k}", clean(&id))));
        v.regles.push(RegleAuth {
            id, qui: identites(r), portail: r.ou("portal", ""), royaume: r.ou("realm", ""), interfaces: r.liste("source-interface"), sources: sources(r),
            certificat_client: r.est("client-cert", "enable") || r.plein("user-peer"), methode: r.ou("auth", "any"), chiffrement: r.ou("cipher", "high"),
        });
    }
    for p in blocs("vpn ssl web portal").into_iter().flat_map(edits) {
        let mut x = Portail {
            nom: p.nom.clone(), tunnel: p.est("tunnel-mode", "enable"), web: p.est("web-mode", "enable"), pools: p.liste("ip-pools"), attribution: p.ou("ip-mode", "range"), dns: dns(p), suffixe: p.ou("dns-suffix", ""),
            partage: !p.est("split-tunneling", "disable"), reseaux: p.liste("split-tunneling-routing-address"), reseaux_inverses: p.est("split-tunneling-routing-negate", "enable"),
            une_session: p.est("limit-user-logins", "enable"), ..Default::default()
        };
        if p.plein("host-check") && !p.est("host-check", "none") {
            x.controles.push("antivirus ou pare-feu du poste (host-check)".into());
        }
        for (k, m) in [("os-check", "version du système (os-check)"), ("mac-addr-check", "adresse MAC (mac-addr-check)")] {
            if p.est(k, "enable") {
                x.controles.push(m.into());
            }
        }
        for s in sous(p, "bookmark-group").iter().flat_map(|g| sous(g, "bookmarks")) {
            let brut = if s.plein("url") { s.ou("url", "") } else { s.ou("host", "") };
            let (lien, retire) = adresse(&brut);
            x.signets.push(Signet {
                nom: s.nom.clone(), genre: s.ou("apptype", "web"), adresse: lien, port: num(&s.ou("port", "")).filter(|&p| p > 0),
                secret: retire || ["logon-password", "sso-password", "logon-user", "sso-username"].iter().any(|k| s.plein(k)) || s.cfg.iter().any(|c| c.0 == "form-data"),
            });
        }
        x.dns_par_domaine = sous(p, "split-dns").iter().map(|d| d.ou("domains", "")).filter(|d| !d.is_empty()).collect();
        v.ipv6 |= p.est("ipv6-tunnel-mode", "enable");
        v.inconnus.extend(
            autres(p, &[PORTAIL, PORTAIL_CONFORT].concat()).into_iter().chain(p.cfg.iter().filter(|c| !PORTAIL_SECTIONS.iter().any(|s| c.0.starts_with(s))).map(|c| nom_de_reglage(&c.0)))
                .map(|k| format!("portail « {} » : {k}", clean(&p.nom))),
        );
        v.portails.push(x);
    }
    for r in blocs("vpn ssl web realm").into_iter().flat_map(edits) {
        v.inconnus.extend(autres(r, &["login-page", "max-concurrent-user", "nas-ip", "radius-port", "radius-server", "url-path", "virtual-host", "virtual-host-only", "virtual-host-server-cert"]).into_iter().map(|k| format!("domaine « {} » : {k}", clean(&r.nom))));
        v.royaumes.push(Royaume { nom: r.nom.clone(), hote: r.ou("virtual-host", ""), max: num(&r.ou("max-concurrent-user", "")).unwrap_or(0), radius: r.plein("radius-server") });
    }
    let zones: Vec<String> = blocs("system zone").into_iter().flat_map(edits).filter(|z| z.liste("interface").iter().any(|n| n.starts_with("ssl."))).map(|z| z.nom.clone()).collect();
    for e in blocs("firewall policy").into_iter().flat_map(edits).filter(|e| e.est("action", "accept") && e.liste("srcintf").iter().any(|n| n.starts_with("ssl.") || zones.contains(n))) {
        v.politiques.push(Politique { id: e.nom.clone(), on: !e.est("status", "disable") && crate::lit_fgt::fin(e) != crate::lit_fgt::Fin::Passee, qui: identites(e) });
    }
    ir.acces.fgt = Some(v);
}

/* ---------- Stormshield ---------- */

/// Service VPN SSL d'un Stormshield : `CONFIG OPENVPN …` et les droits `USER ACCESS …`.
#[derive(Clone, Debug, Default)]
pub struct ServiceSns {
    /// `None` : le fichier ne le dit pas.
    pub actif: Option<bool>,
    pub pool_tcp: String,
    pub pool_udp: String,
    /// Objet, ou `any`. Vide : le fichier ne le dit pas.
    pub reseaux: String,
    pub dns: Vec<String>,
    pub suffixe: String,
    /// Adresse publique ou nom donné aux postes.
    pub adresse: String,
    /// Objet `Firewall_…` d'écoute.
    pub ecoute: String,
    /// Secondes, 0 : jamais.
    pub inactivite: Option<i64>,
    /// Droit de ceux qu'aucune ligne ne nomme.
    pub defaut: Option<bool>,
    /// Dans l'ordre : la première ligne qui convient l'emporte.
    pub droits: Vec<DroitSns>,
    /// Des lignes ont pu être changées par une commande non suivie.
    pub incertain: bool,
    /// Réglages lus, mais non repris.
    pub autres: Vec<String>,
    /// Ports publics, tels que lus : numéro ou objet service.
    pub ports: Vec<String>,
    /// Mot de passe à usage unique exigé de tous pour le VPN SSL.
    pub second_facteur: bool,
    /// Le fichier règle ce second facteur sans dire s'il est allumé.
    pub second_facteur_incertain: bool,
    /// Contrôles du poste exigés (`CONFIG HOSTCHECKING`).
    pub controles: Vec<String>,
    /// Un poste sans ce contrôle était quand même admis.
    pub controles_facultatifs: bool,
    /// Politique d'authentification, dans l'ordre.
    pub authentification: Vec<AuthSns>,
    /// Ce qui empêchait de s'authentifier ceux qu'aucune ligne ne nomme.
    pub authentification_defaut: Option<String>,
}
/// Une ligne `USER ACCESS INSERT`.
#[derive(Clone, Debug, Default)]
pub struct AuthSns {
    pub groupe: bool,
    pub nom: String,
    pub domaine: String,
    /// Interfaces ou objets d'où la ligne vaut. Vide : partout.
    pub sources: Vec<String>,
    /// Ce qu'un simple mot de passe ne remplace pas. `None` : mot de passe accepté.
    pub refus: Option<String>,
}
#[derive(Clone, Debug, Default)]
pub struct DroitSns {
    pub groupe: bool,
    pub nom: String,
    pub domaine: String,
    /// `None` : le droit par défaut.
    pub passe: Option<bool>,
}
/// Lignes du VPN SSL, relevées au fil du fichier.
#[derive(Default)]
pub struct Lecture {
    vu: bool,
    champs: HashMap<String, String>,
    totp: HashMap<String, String>,
    postes: HashMap<String, String>,
    /// Commande `… SHOW` dont la réponse est attendue, puis section en cours.
    attend: &'static str,
    section: Option<String>,
    s: ServiceSns,
}
/// Sections de `CONFIG HOSTCHECKING SHOW`.
const POSTES: &[&str] = &["global", "osversion", "clientversion", "antivirus", "machinedomain", "localfirewall", "localses", "userdomain", "blockadminuser"];
/// Interrupteur Stormshield, s'il est lisible.
fn bascule(o: &HashMap<String, String>, k: &str) -> Option<bool> {
    match o.get(k)?.to_lowercase().as_str() { "1" | "on" => Some(true), "0" | "off" => Some(false), _ => None }
}
impl Lecture {
    /// Commande qui n'est pas suivie : elle a pu tout changer.
    fn douter(&mut self, debut: &str, mot: &str) {
        self.s.incertain = true;
        let mot = if mot.len() <= 20 && mot.chars().all(|c| c.is_ascii_alphabetic()) { mot } else { "…" };
        self.s.autres.push(format!("commande « {debut} {mot} »"));
    }
    /// Suite d'une ligne `CONFIG …`.
    pub fn config(&mut self, c: &str) {
        (self.attend, self.section) = ("", None);
        let h: Vec<String> = c.split_whitespace().map(str::to_uppercase).collect();
        let mot = |i: usize| h.get(i).map_or("", String::as_str);
        match (mot(0), mot(1)) {
            ("OPENVPN", "UPDATE") => {
                self.vu = true;
                self.champs.extend(cles_valeurs(c));
            }
            ("OPENVPN", "DEFAULT") => {
                self.vu = true;
                self.champs.clear();
            }
            ("OPENVPN", "SHOW") => self.attend = if c.to_lowercase().contains("crypto=") { "" } else { "OPENVPN" },
            ("HOSTCHECKING", "UPDATE") => self.postes.extend(cles_valeurs(c)),
            ("HOSTCHECKING", "DEFAULT") => self.postes.clear(),
            ("HOSTCHECKING", "SHOW") => self.attend = "HOSTCHECKING",
            ("OPENVPN" | "HOSTCHECKING", "ACTIVATE") if mot(2) != "CANCEL" => {}
            ("OPENVPN", "DOWNLOAD" | "LIST") | ("HOSTCHECKING", "CHECK") => {}
            (x @ ("OPENVPN" | "HOSTCHECKING"), y) => self.douter(&format!("CONFIG {x}"), y),
            ("AUTH", "SHOW") => self.attend = "AUTH",
            ("AUTH", "TOTP") => match mot(2) {
                "UPDATE" => self.totp.extend(cles_valeurs(c)),
                "FLUSH" | "USERLIST" | "USERREMOVE" | "USERVERIFY" => {}
                y => self.douter("CONFIG AUTH TOTP", y),
            },
            _ => {}
        }
    }
    /// Autre ligne. Vrai si elle n'appartient qu'au VPN SSL.
    pub fn ligne(&mut self, l: &str) -> bool {
        if let Some(s) = l.strip_prefix('[').and_then(|x| x.strip_suffix(']')).map(str::to_lowercase) {
            self.section = None;
            let mienne = match self.attend {
                "OPENVPN" => s == "config",
                "HOSTCHECKING" => POSTES.contains(&s.as_str()),
                "AUTH" => s == "totp",
                _ => false,
            };
            if mienne {
                self.vu |= self.attend == "OPENVPN";
                self.section = Some(s);
            }
            return mienne;
        }
        let paire = l.split_once('=').filter(|(k, _)| !k.is_empty() && k.trim().chars().all(est_mot));
        if let (Some((k, v)), Some(s)) = (paire, &self.section) {
            let (k, v) = (k.trim().to_lowercase(), v.split(" :").next().unwrap_or("").trim().trim_matches('"').to_string());
            match self.attend {
                "OPENVPN" => self.champs.insert(k, v),
                "HOSTCHECKING" => self.postes.insert(if s == "global" { k } else { format!("{s}{k}") }, v),
                _ => self.totp.insert(k, v),
            };
            return true;
        }
        // Une réponse commence parfois par une ligne numérotée.
        if paire.is_none() && !l.starts_with(|c: char| c.is_ascii_digit()) {
            (self.attend, self.section) = ("", None);
        }
        let Some(c) = sans_prefixe(l, "USER ").map(str::trim_start).and_then(|c| sans_prefixe(c, "ACCESS")).filter(|c| c.is_empty() || c.starts_with(char::is_whitespace)) else { return false };
        let h: Vec<String> = c.split_whitespace().take(2).map(str::to_uppercase).collect();
        let mot = |i: usize| h.get(i).map_or("", String::as_str);
        let o = cles_valeurs(c);
        let v = |k: &str| o.get(k).map_or("", String::as_str);
        let droit = |s: &str| match s.to_lowercase().as_str() { "pass" => Some(true), "block" => Some(false), _ => None };
        let separateur = !v("separator").is_empty();
        let eteinte = ["off", "0"].contains(&v("state").to_lowercase().as_str());
        let groupe = !v("group").is_empty();
        let nom = v(if groupe { "group" } else { "user" }).to_string();
        // Méthodes qui ne se remplacent pas par un mot de passe.
        let methodes: Vec<String> = v("authmethod").split(',').map(|m| m.trim().to_lowercase()).filter(|m| !m.is_empty()).collect();
        let methode = (!methodes.is_empty() && !methodes.iter().any(|m| ["default", "plain", "radius"].contains(&m.as_str()))).then(|| format!("méthode d'authentification « {} »", crate::utilisateurs::mot(&methodes[0])));
        match (mot(0), mot(1)) {
            ("DEFAULT", "UPDATE") => {
                if !v("openvpn").is_empty() {
                    self.s.defaut = droit(v("openvpn"));
                }
                match droit(v("auth")) {
                    Some(false) => self.s.authentification_defaut = Some("aucune ligne ne lui permettait de s'authentifier".into()),
                    Some(true) => self.s.authentification_defaut = methode,
                    None if methode.is_some() => self.s.authentification_defaut = methode,
                    None => {}
                }
            }
            ("RIGHT", "INSERT") if separateur || eteinte => {}
            ("RIGHT", "INSERT") if nom.is_empty() => self.douter("USER ACCESS RIGHT", "INSERT"),
            ("RIGHT", "INSERT") => {
                self.s.incertain |= !v("position").is_empty();
                self.s.droits.push(DroitSns { groupe, nom, domaine: v("domainname").into(), passe: droit(v("openvpn")) });
            }
            ("ACTIVATE" | "LIST", _) | ("RIGHT", "LIST") | ("DEFAULT", "SHOW") if mot(1) != "CANCEL" => {}
            ("RIGHT" | "DEFAULT", y) => self.douter(&format!("USER ACCESS {}", mot(0)), y),
            _ if h.iter().any(|x| x == "INSERT") && (separateur || eteinte) => {}
            ("INSERT", _) => {
                self.s.incertain |= !v("position").is_empty();
                let refus = if ["1", "on"].contains(&v("totp").to_lowercase().as_str()) { Some("mot de passe à usage unique (TOTP)".into()) } else if droit(v("auth")) == Some(false) { Some("authentification interdite".into()) } else { methode };
                let sources = v("src").split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect::<Vec<_>>();
                let sources = if sources.iter().any(|x| x.eq_ignore_ascii_case("any")) { vec![] } else { sources };
                self.s.authentification.push(AuthSns { groupe, nom, domaine: v("domainname").into(), sources, refus });
            }
            (x, _) => self.douter("USER ACCESS", x),
        }
        false
    }
    pub fn finir(mut self, ir: &mut Ir) {
        if !self.vu && self.s.droits.is_empty() && self.s.defaut.is_none() && !self.s.incertain {
            return;
        }
        let mut prendre = |k: &str| self.champs.remove(k).unwrap_or_default();
        let s = &mut self.s;
        s.actif = match prendre("state").to_lowercase().as_str() { "1" | "on" => Some(true), "0" | "off" => Some(false), _ => None };
        (s.pool_tcp, s.pool_udp, s.reseaux) = (prendre("pool"), prendre("udppool"), prendre("route"));
        s.dns = [prendre("primarydns"), prendre("secondarydns")].into_iter().filter(|x| !x.is_empty()).collect();
        (s.suffixe, s.adresse) = (prendre("domainname"), prendre("serverpublicaddr"));
        s.ecoute = [prendre("bindaddr"), prendre("udpbindaddr")].into_iter().find(|x| !x.is_empty()).unwrap_or_default();
        s.inactivite = num(&prendre("inactive"));
        s.ports = ["port", "udpport"].iter().filter_map(|k| self.champs.get(*k)).filter(|x| !x.is_empty()).cloned().collect();
        s.second_facteur = !self.totp.is_empty() && bascule(&self.totp, "state") != Some(false) && bascule(&self.totp, "authsslvpn") != Some(false);
        s.second_facteur_incertain = s.second_facteur && bascule(&self.totp, "state").is_none();
        if !self.postes.is_empty() && bascule(&self.postes, "state") != Some(false) {
            s.controles = [("antivirus", "antivirus"), ("localfirewall", "pare-feu du poste"), ("localses", "logiciel de protection du poste"), ("osversion", "version du système"), ("clientversion", "version du client"), ("machinedomain", "domaine du poste"), ("userdomain", "domaine de l'utilisateur"), ("blockadminuser", "utilisateur sans droits d'administration")]
                .iter().filter(|x| self.postes.contains_key(&format!("{}state", x.0)) && bascule(&self.postes, &format!("{}state", x.0)) != Some(false)).map(|x| x.1.to_string()).collect();
            if s.controles.is_empty() {
                s.controles.push("critères absents du fichier".into());
            }
            s.controles_facultatifs = bascule(&self.postes, "optional") == Some(true);
        }
        let autres: Vec<String> = self.champs.iter().filter(|(_, v)| !v.is_empty()).map(|(k, _)| nom_de_reglage(k)).collect();
        s.autres.extend(autres);
        s.autres.sort();
        if self.vu {
            poser_interface(ir);
        }
        ir.acces.sns = Some(self.s);
    }
}
fn poser_interface(ir: &mut Ir) {
    let mut i = ir.ifaces.get(SNS).cloned().unwrap_or_default();
    (i.name, i.genre, i.wan) = (SNS.into(), TypeIf::Tunnel, false);
    ir.ifaces.set(SNS, i);
}
/// Provenance VPN SSL d'une règle : `via=sslvpn`, `srcif=sslvpn` ou `srcusermethod=openvpn`. Vrai si l'identité
/// est déjà tenue par le VPN : tout poste connecté est authentifié, « any » n'ajoute donc rien.
pub fn regle_sns(ir: &mut Ir, o: &HashMap<String, String>, r: &mut Regle) -> bool {
    let v = |k: &str| o.get(k).map_or(String::new(), |x| x.to_lowercase());
    for n in r.sif.iter_mut().chain(r.dif.iter_mut()).filter(|n| [SNS, "sslvpnd"].iter().any(|x| n.eq_ignore_ascii_case(x))) {
        *n = SNS.into();
    }
    if v("via") == SNS || v("srcusermethod") == "openvpn" {
        if !r.sif.is_empty() && !r.sif.iter().any(|n| n == SNS) {
            r.flag("manual", format!("Trafic du VPN SSL, mais interface d'entrée « {} » : cette règle ne servait à rien.", r.sif.join(", ")));
            r.vide = true;
        }
        r.sif = vec![SNS.into()];
    }
    if r.sif.iter().chain(&r.dif).any(|n| n == SNS) {
        poser_interface(ir);
    }
    let domaine = v("srcuserdomain");
    r.sif == [SNS] && v("srcuser") == "any" && ["", "any"].contains(&domaine.as_str()) && ["", "openvpn"].contains(&v("srcusermethod").as_str())
}

/* ---------- commun ---------- */

/// Après les politiques : l'interface du VPN SSL n'est pas un port, et une politique y exige une identité.
pub(crate) fn finir_fgt(ir: &mut Ir) {
    for i in ir.ifaces.values_mut().filter(|i| i.name.starts_with("ssl.") && i.genre == TypeIf::Inconnu) {
        i.genre = TypeIf::Tunnel;
    }
    let ssl: Vec<String> = ir.ifaces.keys().filter(|n| ir.est_ssl(n)).cloned().collect();
    for r in ir.rules.iter_mut().filter(|r| r.pass && !r.vide && r.qui.is_none() && r.sif.iter().any(|n| ssl.contains(n))) {
        r.flag("manual", "Politique du VPN SSL sans groupe ni utilisateur : elle vaudra pour tous ceux qui ouvrent le tunnel. Indiquer le groupe voulu.");
    }
}
impl Ir {
    pub fn est_ssl(&self, n: &str) -> bool {
        (if self.fgt { n.starts_with("ssl.") } else { n == SNS }) && self.ifaces.get(n).is_some_and(|i| i.genre == TypeIf::Tunnel) && self.tunnel(n).is_none()
    }
    /// Adresses données aux postes nomades par le VPN SSL lu.
    pub fn plages_ssl(&self) -> Vec<Iv> {
        let noms: Vec<&String> = match (&self.acces.fgt, &self.acces.sns) {
            (Some(v), _) => v.pools.iter().chain(v.portails.iter().filter(|p| p.tunnel).flat_map(|p| &p.pools)).collect(),
            (_, Some(s)) => vec![&s.pool_tcp, &s.pool_udp],
            _ => vec![],
        };
        merge(&noms.into_iter().flat_map(|n| crate::vpn::plages(self, n)).filter(|v| *v != (0, MAX)).collect::<Vec<_>>())
    }
    /// Les mêmes, en réseaux routés vers l'interface du VPN.
    pub fn routes_ssl(&self) -> Vec<(i64, i64, String)> {
        if self.acces.plan.ferme() && !self.fgt {
            return vec![];
        }
        let Some(i) = self.ifaces.keys().find(|n| self.est_ssl(n)).cloned() else { return vec![] };
        self.plages_ssl().into_iter().flat_map(crate::vpn::reseaux).map(|(a, l)| (a, l, i.clone())).collect()
    }
}

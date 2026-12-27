//! Ce que le lecteur commun ne garde pas et dont l'accès distant a besoin : politiques qui refusent,
//! valeurs de quelques réglages, seconds facteurs. Aucun secret n'est lu.

use crate::acces::Identite;
use crate::lit_fgt::{Arbre, Noeud};
use crate::modele::Ir;
use crate::outils::*;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Sens {
    Accepte,
    Refuse,
    Autre,
}
/// Une politique qui voit passer le trafic du VPN SSL, dans l'ordre de la source.
#[derive(Clone, Debug)]
pub struct Politique {
    pub id: String,
    pub on: bool,
    pub sens: Sens,
    /// `srcintf any` : le VPN SSL n'est pas nommé.
    pub toutes: bool,
    pub qui: Vec<Identite>,
    /// Groupes FSSO, sans équivalent pour un poste nomade.
    pub fsso: bool,
    pub src: Vec<String>,
    pub dst: Vec<String>,
    pub svc: Vec<String>,
    pub src_neg: bool,
    pub dst_neg: bool,
    pub svc_neg: bool,
    pub horaire: String,
    pub nat: bool,
    /// Interfaces de sortie, telles que lues.
    pub sortie: Vec<String>,
    pub fin: Fin,
    /// Plages d'adresses de traduction (ippool).
    pub nat_pools: Vec<String>,
    pub ipv6: bool,
    /// Rien n'est dit de l'IPv4 : la politique ne vise que l'IPv6.
    pub ipv6_seul: bool,
}
impl Politique {
    /// La politique compte pour le trafic du VPN SSL. Seule façon de le demander, partout.
    pub fn active(&self) -> bool {
        self.on && self.sens != Sens::Autre && !(self.toutes && self.sens == Sens::Accepte) && !self.ipv6_seul && self.horaire != "none" && self.fin != Fin::Passee
    }
    pub fn accepte(&self) -> bool {
        self.active() && self.sens == Sens::Accepte
    }
    /// Refus sans groupe : il vaut pour tout le monde.
    pub fn refuse_tous(&self) -> bool {
        self.active() && self.sens == Sens::Refuse && self.qui.is_empty() && !self.fsso
    }
}
/// Date de fin d'une politique (`policy-expiry`).
#[derive(Clone, Debug, PartialEq)]
pub enum Fin {
    Aucune,
    Passee,
    /// À venir, ou illisible.
    Reste(String),
}
/// Adresse d'un signet réduite à ce qui ne peut pas porter de secret.
#[derive(Clone, Debug, PartialEq)]
pub struct Cible {
    pub schema: &'static str,
    pub hote: String,
    pub port: i64,
}
#[derive(Clone, Debug, Default)]
pub struct Ldap {
    pub ca: String,
    pub nom_controle: bool,
    pub double: bool,
}
#[derive(Clone, Debug)]
pub struct Brut {
    pub tls: (usize, usize),
    pub chiffrements: bool,
    pub essais: i64,
    pub blocage: i64,
    pub connexion: i64,
    pub meme_adresse: bool,
    pub certificat: String,
    pub certificat_client: bool,
    pub sujet: bool,
    pub double: bool,
    pub wins: Vec<String>,
    pub redirection: bool,
    pub politiques: Vec<Politique>,
    pub ldap: HashMap<String, Ldap>,
    /// Comptes protégés par un second facteur.
    pub doubles: HashSet<String>,
    /// Serveurs RADIUS qui exigent l'attribut Message-Authenticator.
    pub signes: HashSet<String>,
    /// Comptes désactivés dans la source.
    pub eteints: HashSet<String>,
    /// Presse-papiers interdit, serveurs WINS du portail.
    pub portails: HashMap<String, (bool, Vec<String>)>,
    /// Adresse de chaque signet, par portail et nom. `None` : douteuse, rien n'en est montré.
    pub signets: HashMap<(String, String), Option<Cible>>,
    /// Réglages lus mais non repris : (section, nom de l'entrée, réglages).
    pub restes: Vec<(&'static str, String, Vec<String>)>,
    /// Limites de session posées sur un groupe : (groupe, texte).
    pub limites: Vec<(String, String)>,
    /// Sections de la conf que rien ne reprend : (gravité, nom, message).
    pub sections: Vec<(&'static str, String, String)>,
    /// Adresses de chaque plage de NAT.
    pub ippools: HashMap<String, String>,
    /// Interfaces de chaque zone, SD-WAN compris. Vide : rien n'y passe.
    pub zones: HashMap<String, Vec<String>>,
    /// La table de routage de la conf ne dit pas tout.
    pub routage_partiel: bool,
    /// Une route de politique active passe avant toute autre, réseaux raccordés compris.
    pub routage_force: bool,
    /// Rôle écrit dans la conf pour chaque interface (`wan`, `lan`, `dmz`).
    pub roles: HashMap<String, String>,
}
/// Entrées d'une section, même répétées : la dernière valeur l'emporte, la place reste la première.
fn fondre<'a>(l: impl Iterator<Item = &'a Noeud>) -> Vec<Noeud> {
    let mut o: Vec<Noeud> = vec![];
    for n in l {
        let k = o.iter().position(|x| x.nom == n.nom).unwrap_or_else(|| {
            o.push(Noeud { nom: n.nom.clone(), ..Default::default() });
            o.len() - 1
        });
        o[k].sets.extend(n.sets.iter().map(|(a, b)| (a.clone(), b.clone())));
        o[k].cfg.extend(n.cfg.iter().cloned());
        o[k].edits.extend(&n.edits);
    }
    o
}
/// Nom d'un réglage inconnu, s'il en a la forme : une ligne abîmée peut porter un secret à cette place.
pub fn reglage(k: &str) -> String {
    let bon = k.len() <= 50 && !k.is_empty() && k.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if bon { k.into() } else { "(réglage illisible)".into() }
}
/// Réglages d'une entrée absents de la liste. Un nom qui n'a pas la forme d'un réglage n'est pas montré.
fn restes(e: &Noeud, lus: &[&str]) -> Vec<String> {
    let mut l: Vec<String> = e.sets.keys().filter(|k| !lus.contains(&k.as_str()))
        .map(|k| reglage(k)).collect();
    l.sort();
    uniq(l)
}
/// Hôte et port d'une adresse de signet. Au moindre doute, rien : un mot de passe peut s'y cacher.
fn cible(brut: &str, genre: &str, port: &str) -> Option<Cible> {
    let brut = brut.trim();
    if brut.contains('@') || brut.contains('\\') {
        return None;
    }
    let (schema, reste) = match brut.split_once("://") {
        None => ("", brut),
        Some((s, r)) if s.eq_ignore_ascii_case("https") => ("https", r),
        Some((s, r)) if s.eq_ignore_ascii_case("http") => ("http", r),
        _ => return None,
    };
    let h = reste.split(['/', '?', '#', ';']).next().unwrap_or("");
    let port_ok = |p: &str| num(p).filter(|p| (1..=65535).contains(p));
    let (hote, p) = match h.split_once(':') {
        None => (h, None),
        Some((h, p)) => (h, Some(port_ok(p)?)),
    };
    if !crate::adc::nom_dns(hote) {
        return None;
    }
    let schema = if genre == "rdp" { "" } else if schema.is_empty() { "https" } else { schema };
    Some(Cible { schema, hote: hote.into(), port: port_ok(port).or(p).unwrap_or(if genre == "rdp" { 3389 } else if schema == "http" { 80 } else { 443 }) })
}
/// Jours depuis le 1er janvier 1970.
fn jours(a: i64, m: i64, j: i64) -> i64 {
    let a = a - i64::from(m <= 2);
    let (e, m) = (a.div_euclid(400), (m + 9) % 12);
    let an = a - e * 400;
    e * 146_097 + an * 365 + an / 4 - an / 100 + (153 * m + 2) / 5 + j - 1 - 719_468
}
fn fin(e: &Noeud) -> Fin {
    if !e.est("policy-expiry", "enable") {
        return Fin::Aucune;
    }
    let brut = ["policy-expiry-date-utc", "policy-expiry-date"].iter().map(|k| e.ou(k, "")).find(|x| !x.is_empty()).unwrap_or_default();
    let n: Vec<i64> = brut.split([' ', '-', ':']).filter_map(num).collect();
    let maintenant = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    match n[..] {
        [a, m, j, h, mi, s] if (1970..=9999).contains(&a) && (1..=12).contains(&m) && (1..=31).contains(&j) && h < 24 && mi < 60 && s < 61 => {
            // Fuseau horaire inconnu : un jour de marge avant de la dire passée.
            if jours(a, m, j) * 86_400 + h * 3600 + mi * 60 + s + 86_400 < maintenant { Fin::Passee } else { Fin::Reste(format!("le {j:02}/{m:02}/{a}")) }
        }
        _ => Fin::Reste("à une date illisible".into()),
    }
}
/// Sections lues ailleurs, ou sans rapport avec l'accès distant une fois dites.
const LUES: &[&str] = &[
    "vpn ssl settings", "vpn ssl web portal", "vpn ssl web realm", "user local", "user group", "user ldap", "user radius", "firewall address", "firewall addrgrp", "firewall service custom", "firewall service group",
    "firewall service category", "firewall policy", "system interface", "system zone", "router static",
];
/// Sections qui touchent l'accès distant : (nom, gravité, ce que leur perte change).
const TOUCHENT: &[(&str, &str, &str)] = &[
    ("firewall local-in-policy", "manual", "ACCÈS ÉLARGI : ces règles limitent qui atteint le pare-feu, donc le portail. Les refaire avec la source ou les VLAN du serveur virtuel."),
    ("firewall security-policy", "manual", "ACCÈS ÉLARGI : politiques de sécurité (mode NGFW) non reprises, refus compris. Les refaire en ACL à la main."),
    ("firewall DoS-policy", "manual", "ACCÈS ÉLARGI : protection contre les attaques par déni de service non reprise. À refaire sur le BIG-IP."),
    ("firewall interface-policy", "manual", "ACCÈS ÉLARGI : inspection posée sur les interfaces non reprise."),
    ("user quarantine", "manual", "ACCÈS ÉLARGI : mise en quarantaine non reprise."),
    ("vpn ssl web user-group-bookmark", "verify", "Signets de groupe non créés : à ajouter à la main si les politiques les permettent."),
    ("vpn ssl web user-bookmark", "verify", "Signets personnels non créés."),
    ("vpn ssl web host-check-software", "verify", "Logiciels contrôlés sur le poste : à refaire avec le contrôle du poste."),
    ("router policy", "verify", "Routage par politique : il peut changer l'interface de sortie, les destinations sont à relire."),
    ("firewall central-snat-map", "verify", "Table de NAT source : à refaire avec le réglage SNAT de la ressource réseau."),
    ("firewall ippool", "verify", "Plages de NAT source : à recréer en « SNAT Pool » si une politique du VPN s'en sert."),
];
fn sections_perdues(secs: &[(&str, &Noeud)], t: &Arbre) -> Vec<(&'static str, String, String)> {
    let plein = |n: &Noeud| !n.sets.is_empty() || !n.cfg.is_empty() || n.edits.iter().any(|&e| !t.n[e].est("status", "disable"));
    let vues: Vec<(&str, &Noeud)> = secs.iter().filter(|c| plein(c.1)).copied().collect();
    let mut o = vec![];
    for (nom, sev, msg) in TOUCHENT {
        // Les variantes IPv6 portent le même nom, suivi de 6.
        let l: Vec<&str> = uniq(vues.iter().filter(|c| c.0.strip_suffix('6').unwrap_or(c.0) == *nom).map(|c| c.0.to_string())).iter().map(|n| if n.ends_with('6') { "6" } else { "" }).collect();
        for x in l {
            o.push((*sev, format!("{nom}{x}"), msg.to_string()));
        }
    }
    let verrou = vues.iter().filter(|c| c.0 == "user setting").flat_map(|c| c.1.sets.keys()).any(|k| k.starts_with("auth-lockout"));
    if verrou {
        o.push(("manual", "user setting".into(), "ACCÈS ÉLARGI : blocage d'un compte après des échecs (auth-lockout) non repris. À refaire dans l'annuaire ou sur le BIG-IP.".into()));
    }
    let connue = |n: &str| LUES.contains(&n) || TOUCHENT.iter().any(|x| x.0 == n.strip_suffix('6').unwrap_or(n));
    let autres = uniq(vues.iter().filter(|c| !connue(c.0) && !(verrou && c.0 == "user setting")).map(|c| super::nom(c.0)));
    if !autres.is_empty() {
        o.push(("verify", "Autres sections".into(), format!("{} section(s) de la conf non reprises, à relire si elles touchent l'accès distant : {}.", autres.len(), autres.join(", "))));
    }
    o
}

fn sections<'a>(t: &'a Arbre, vdom: &str) -> Vec<(&'a str, &'a Noeud)> {
    let tous = |k: usize| t.n[k].cfg.iter().map(|c| (c.0.as_str(), &t.n[c.1])).collect::<Vec<_>>();
    let vd = t.vdoms();
    let Some(premier) = vd.first() else { return tous(0) };
    let voulu = if vd.iter().any(|v| v == vdom) { vdom } else { premier };
    let mut o = vec![];
    for c in &t.n[0].cfg {
        match c.0.as_str() {
            "global" => o.extend(tous(c.1)),
            "vdom" => t.n[c.1].edits.iter().filter(|&&e| t.n[e].nom == voulu).for_each(|&e| o.extend(tous(e))),
            _ => {}
        }
    }
    o
}
fn version(s: &str, defaut: usize) -> usize {
    match s {
        "tls1-0" => 0,
        "tls1-1" => 1,
        "tls1-2" => 2,
        "tls1-3" => 3,
        _ => defaut,
    }
}

pub fn lire(texte: &str, vdom: &str) -> Brut {
    let t = Arbre::lire(texte);
    let secs = sections(&t, vdom);
    let edits = |p: &str| -> Vec<Noeud> { fondre(secs.iter().filter(|c| c.0 == p).flat_map(|c| &c.1.edits).map(|&e| &t.n[e])) };
    let sous = |n: &Noeud, p: &str| -> Vec<Noeud> { fondre(n.cfg.iter().filter(|c| c.0 == p).flat_map(|c| &t.n[c.1].edits).map(|&e| &t.n[e])) };
    let tete = fondre(secs.iter().filter(|c| c.0 == "vpn ssl settings").map(|c| c.1));
    let vide = Noeud::default();
    let s = tete.first().unwrap_or(&vide);
    let n = |k: &str, d: i64| num(&s.ou(k, "")).unwrap_or(d);
    let double = |e: &Noeud| e.plein("two-factor") && !e.est("two-factor", "disable");
    let mut membres: HashMap<String, Vec<String>> = edits("system zone").into_iter().map(|z| (z.nom.clone(), z.liste("interface"))).collect();
    for n in fondre(secs.iter().filter(|c| c.0 == "system sdwan").map(|c| c.1)) {
        sous(&n, "zone").iter().for_each(|z| { membres.entry(z.nom.clone()).or_default(); });
        for m in sous(&n, "members") {
            let z = membres.entry(m.ou("zone", "virtual-wan-link")).or_default();
            if n.est("status", "enable") && !m.est("status", "disable") {
                z.extend(m.liste("interface"));
            }
        }
    }
    let zones: Vec<String> = edits("system zone").into_iter().filter(|z| z.liste("interface").iter().any(|n| n.starts_with("ssl."))).map(|z| z.nom).collect();
    let mut politiques = vec![];
    for e in edits("firewall policy") {
        let ifs = e.liste("srcintf");
        let nommee = ifs.iter().any(|n| n.starts_with("ssl.") || zones.contains(n));
        let toutes = !nommee && ifs.iter().any(|n| n == "any");
        if !nommee && !toutes {
            continue;
        }
        let l = |k: &str, groupe: bool| e.liste(k).into_iter().map(move |nom| Identite { groupe, nom }).collect::<Vec<_>>();
        let ipv6 = e.plein("srcaddr6") || e.plein("dstaddr6");
        politiques.push(Politique {
            id: e.nom.clone(), on: !e.est("status", "disable"), toutes, qui: [l("groups", true), l("users", false)].concat(), fsso: e.plein("fsso-groups"),
            sens: match e.ou("action", "deny").as_str() { "accept" => Sens::Accepte, "deny" => Sens::Refuse, _ => Sens::Autre },
            src: e.liste("srcaddr"), dst: e.liste("dstaddr"), svc: e.liste("service"), src_neg: e.est("srcaddr-negate", "enable"), dst_neg: e.est("dstaddr-negate", "enable"),
            svc_neg: e.est("service-negate", "enable"), horaire: e.ou("schedule", "always"), nat: e.est("nat", "enable"), sortie: e.liste("dstintf"), fin: fin(&e), nat_pools: if e.est("ippool", "enable") { e.liste("poolname") } else { vec![] }, ipv6, ipv6_seul: ipv6 && !e.plein("srcaddr") && !e.plein("dstaddr"),
        });
    }
    let locaux = edits("user local");
    let (groupes, ldap, radius, portails) = (edits("user group"), edits("user ldap"), edits("user radius"), edits("vpn ssl web portal"));
    let mut perdus: Vec<(&'static str, String, Vec<String>)> = vec![];
    let mut dire = |quoi, e: &Noeud, lus: &[&str]| {
        let l = restes(e, lus);
        if !l.is_empty() {
            perdus.push((quoi, e.nom.clone(), l));
        }
    };
    groupes.iter().for_each(|e| dire("Groupe", e, &["group-type", "member", "authtimeout", "auth-concurrent-override", "auth-concurrent-value"]));
    ldap.iter().for_each(|e| dire("user ldap", e, &["server", "secondary-server", "tertiary-server", "cnid", "dn", "type", "username", "password", "secure", "ca-cert", "port", "server-identity-check", "search-type", "group-filter", "group-member-check", "member-attr", "two-factor", "client-cert-auth"]));
    radius.iter().for_each(|e| dire("user radius", e, &["server", "secondary-server", "tertiary-server", "secret", "radius-port", "transport-protocol", "rsso", "auth-type", "all-usergroup", "require-message-authenticator"]));
    portails.iter().for_each(|e| dire("Portail", e, &["tunnel-mode", "web-mode", "ip-pools", "ip-mode", "dns-server1", "dns-server2", "dns-suffix", "split-tunneling", "split-tunneling-routing-address", "split-tunneling-routing-negate", "host-check", "os-check", "mac-addr-check", "limit-user-logins", "ipv6-tunnel-mode", "wins-server1", "wins-server2"]));
    sous(s, "authentication-rule").iter().for_each(|e| dire("Règle d'authentification", e, &["groups", "users", "portal", "realm", "source-interface", "source-address", "source-address-negate", "client-cert", "user-peer", "auth"]));
    let limites = groupes.iter().flat_map(|e| {
        let v = |k: &str| num(&e.ou(k, "0")).filter(|&n| n > 0);
        let a = v("authtimeout").map(|n| format!("durée de session du groupe limitée à {n} min (authtimeout)"));
        let b = v("auth-concurrent-value").filter(|_| !e.est("auth-concurrent-override", "disable")).map(|n| format!("connexions simultanées par compte limitées à {n} (auth-concurrent-value)"));
        [a, b].into_iter().flatten().map(|x| (e.nom.clone(), x)).collect::<Vec<_>>()
    }).collect();
    let wins = |e: &Noeud| ["wins-server1", "wins-server2"].iter().filter_map(|k| ip2n(&e.ou(k, ""))).filter(|&a| a != 0).map(n2ip).collect::<Vec<_>>();
    let mut signets = HashMap::new();
    for p in &portails {
        for g in sous(p, "bookmark-group") {
            for x in sous(&g, "bookmarks") {
                let brut = if x.plein("url") { x.ou("url", "") } else { x.ou("host", "") };
                signets.insert((p.nom.clone(), x.nom.clone()), cible(&brut, &x.ou("apptype", "web"), &x.ou("port", "")));
            }
        }
    }
    let sections = sections_perdues(&secs, &t);
    Brut {
        tls: (version(&s.ou("ssl-min-proto-ver", ""), 2), version(&s.ou("ssl-max-proto-ver", ""), 3)),
        chiffrements: ["ciphersuite", "banned-cipher", "algorithm"].iter().any(|k| s.plein(k)),
        essais: n("login-attempt-limit", 2), blocage: n("login-block-time", 60), connexion: n("login-timeout", 30), meme_adresse: !s.est("auth-session-check-source-ip", "disable"),
        certificat: s.ou("servercert", ""), certificat_client: s.est("reqclientcert", "enable"), sujet: s.plein("user-peer"), double: s.est("force-two-factor-auth", "enable"),
        wins: wins(s),
        redirection: s.est("https-redirect", "enable"), politiques,
        ldap: ldap.iter().map(|e| (e.nom.clone(), Ldap { ca: e.ou("ca-cert", ""), nom_controle: !e.est("server-identity-check", "disable"), double: double(e) })).collect(),
        eteints: locaux.iter().filter(|e| e.est("status", "disable")).map(|e| e.nom.clone()).collect(),
        doubles: locaux.iter().filter(|e| double(e)).map(|e| e.nom.clone()).collect(),
        signes: radius.iter().filter(|e| e.est("require-message-authenticator", "enable")).map(|e| e.nom.clone()).collect(),
        portails: portails.iter().map(|e| (e.nom.clone(), (e.est("clipboard", "disable"), wins(e)))).collect(),
        signets, zones: membres,
        ippools: edits("firewall ippool").iter().filter_map(|e| Some((e.nom.clone(), format!("{}-{}", n2ip(ip2n(&e.ou("startip", ""))?), n2ip(ip2n(&e.ou("endip", ""))?))))).collect(),
        restes: perdus, limites, sections, routage_partiel: secs.iter().any(|c| (c.0.starts_with("router ") && !["router static", "router policy"].contains(&c.0) && (!c.1.edits.is_empty() || !c.1.cfg.is_empty())) || c.0 == "system vxlan"),
        roles: edits("system interface").iter().filter(|e| e.plein("role") && !e.est("role", "undefined")).map(|e| (e.nom.clone(), e.ou("role", ""))).collect(),
        routage_force: edits("router policy").iter().any(|e| !e.est("status", "disable")),
    }
}

/// Intervalles d'une liste d'adresses, et objets illisibles.
pub fn adresses(ir: &Ir, noms: &[String]) -> (Vec<Iv>, Vec<String>) {
    fn rec(ir: &Ir, n: &str, vus: &mut HashSet<String>, o: &mut Vec<Iv>, bad: &mut Vec<String>) {
        if n == "all" || n == "none" {
            if n == "all" {
                o.push((0, MAX));
            }
        } else if let Some(g) = ir.agrp.get(n) {
            if vus.insert(n.into()) {
                g.members.iter().for_each(|m| rec(ir, m, vus, o, bad));
            }
        } else {
            match ir.addr.get(n).and_then(|a| a.ip()) {
                Some(v) => o.push(v),
                None => bad.push(n.into()),
            }
        }
    }
    let (mut o, mut bad, mut vus) = (vec![], vec![], HashSet::new());
    noms.iter().for_each(|n| rec(ir, n, &mut vus, &mut o, &mut bad));
    (merge(&o), uniq(bad))
}
/// Services d'une liste (`None` : tous), et objets illisibles.
pub fn services(ir: &Ir, noms: &[String]) -> (Option<Vec<crate::modele::Atom>>, Vec<String>) {
    use crate::modele::Atom;
    fn rec(ir: &Ir, n: &str, vus: &mut HashSet<String>, o: &mut Vec<Atom>, bad: &mut Vec<String>) -> bool {
        if n == "ALL" || n == "any" {
            return true;
        }
        if n == "NONE" {
            return false;
        }
        if let Some(g) = ir.sgrp.get(n) {
            let mut tout = false;
            if vus.insert(n.into()) {
                // Tous les membres sont lus, même après un « ALL » : les illisibles doivent se voir.
                g.members.iter().for_each(|m| tout |= rec(ir, m, vus, o, bad));
            }
            return tout;
        }
        match ir.svc.get(n) {
            Some(s) if s.why.is_none() => match &s.atoms {
                None => return true,
                Some(a) => o.extend(a),
            },
            _ => bad.push(n.into()),
        }
        false
    }
    let (mut o, mut bad, mut vus) = (vec![], vec![], HashSet::new());
    let mut tout = false;
    noms.iter().for_each(|n| tout |= rec(ir, n, &mut vus, &mut o, &mut bad));
    let mut l: Vec<Atom> = vec![];
    for p in uniq(o.iter().map(|a| a.p.to_string())).iter().filter_map(|p| num(p)) {
        l.extend(merge(&o.iter().filter(|a| a.p == p).map(|a| (a.a, a.b)).collect::<Vec<_>>()).into_iter().map(|(a, b)| Atom::new(p, a, b)));
    }
    (if tout { None } else { Some(l) }, uniq(bad))
}

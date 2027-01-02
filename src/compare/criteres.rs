//! Ce que les flux d'essai ne savent pas juger : horaire, pays, Internet Service, étiquette ZTNA, profil de sécurité,
//! et de FortiGate vers FortiGate les sections qui filtrent sans être des règles « firewall policy ».
//! Ces critères sont comparés champ par champ, avec la définition des objets qu'ils citent.

use crate::lit_fgt::{Arbre, Noeud};
use crate::modele::*;
use crate::outils::*;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

type Noms = HashMap<String, String>;
fn mot(l: &str, k: &str) -> bool {
    l.split_whitespace().any(|x| x == k)
}
fn nul(l: &[String]) -> bool {
    l.iter().all(|v| ["", "0", "0x0", "0x00", "disable", "none"].contains(&v.as_str()))
}

/* ---------- FortiGate vers FortiGate ---------- */

/// Réglages jugés par les flux d'essai ou comparés ailleurs.
const JUGES: &str = "name action srcintf dstintf srcaddr dstaddr srcaddr-negate dstaddr-negate service service-negate status groups users fsso-groups nat ippool poolname fixedport permit-any-host-nat policy-expiry policy-expiry-date policy-expiry-date-utc srcaddr6 dstaddr6 srcaddr6-negate dstaddr6-negate internet-service-negate internet-service-src-negate";
/// Réglages sans effet sur ce que la politique laisse passer.
const SANS_EFFET: &str = "uuid comment comments label global-label logtraffic logtraffic-start capture-packet custom-log-fields auto-asic-offload np-acceleration traffic-shaper traffic-shaper-reverse per-ip-shaper class-id session-ttl schedule-timeout tcp-mss-sender tcp-mss-receiver send-deny-packet block-notification diffserv-copy diffserv-forward diffserv-reverse diffservcode-forward diffservcode-rev vlan-cos-fwd vlan-cos-rev vlan-filter wccp timeout-send-rst delay-tcp-npu-session ssl-mirror ssl-mirror-intf replacemsg-override-group inspection-mode profile-type profile-protocol-options ip-version-type poolname6 natip natinbound natoutbound inbound outbound vpntunnel port-preserve port-random webcache webcache-https wanopt wanopt-detection wanopt-passive-opt wanopt-peer wanopt-profile cgn-eif cgn-eim cgn-log-server-grp cgn-resource-quota cgn-session-quota color fec email-collect";
/// Ce qui inspecte un flux autorisé. Sans objet sur un blocage.
const PROFILS: &str = "utm-status ssl-ssh-profile av-profile webfilter-profile ips-sensor application-list dnsfilter-profile emailfilter-profile file-filter-profile waf-profile profile-group icap-profile voip-profile ips-voip-filter virtual-patch-profile casb-profile dlp-profile dlp-sensor videofilter-profile sctp-filter-profile ssh-filter-profile cifs-profile webproxy-profile diameter-filter-profile telemetry-profile dsri";
/// Critères dont chaque valeur suffit : en retirer une resserre la règle.
const OU: &str = "internet-service-name internet-service-id internet-service-group internet-service-custom internet-service-custom-group internet-service-src-name internet-service-src-id internet-service-src-group internet-service-src-custom internet-service-src-custom-group network-service-dynamic network-service-src-dynamic src-vendor-mac";
/// Autres critères connus : les poser resserre la règle.
const CONNUS: &str = "schedule internet-service internet-service-src reputation-minimum reputation-direction sgt sgt-check tos tos-mask tos-negate ztna-status ztna-ems-tag ztna-ems-tag-secondary ztna-ems-tag-negate ztna-geo-tag ztna-tags-match-logic ztna-device-ownership device-ownership disclaimer auth-cert auth-path auth-redirect-addr";
/// Valeurs et secrets sans effet sur le trafic.
const TUS: &str = "uuid comment comments description color visibility tagging label global-label logtraffic logtraffic-start log log-all log-packet extended-log alias snmp-index fabric-object q_origin_key passwd password passwd-time password-expire psksecret psksecret-remote secret secondary-secret tertiary-secret key ppk-secret last-modified gui-dashboard replacemsg-group";

/// Réglages qui ne citent jamais un objet, même si l'un porte le nom de leur valeur.
const TEXTES: &str = "country type sub-type fqdn wildcard-fqdn macaddr subnet start-ip end-ip start end day filter tcp-portrange udp-portrange protocol action status";

/// Où chercher un objet cité par un réglage. Vide : partout.
fn sections_de(cle: &str) -> &'static [&'static str] {
    match cle {
        "srcaddr" | "dstaddr" | "source-address" | "member-address" => &["firewall address", "firewall addrgrp", "firewall vip", "firewall vipgrp", "firewall wildcard-fqdn", "firewall proxy-addr", "firewall multicast-address", "firewall access-proxy", "system external-resource"],
        "srcaddr6" | "dstaddr6" | "source-address6" => &["firewall address6", "firewall addrgrp6", "firewall vip6", "firewall vipgrp6", "firewall multicast-address6", "system external-resource"],
        "service" | "app-service" => &["firewall service "],
        "schedule" => &["firewall schedule "],
        "groups" => &["user group"],
        "users" => &["user local", "user peer"],
        "fsso-groups" => &["user adgrp"],
        "ssl-ssh-profile" => &["firewall ssl-ssh-profile"],
        "profile-group" => &["firewall profile-group"],
        "av-profile" => &["antivirus profile"],
        "webfilter-profile" => &["webfilter profile"],
        "dnsfilter-profile" => &["dnsfilter profile"],
        "emailfilter-profile" => &["emailfilter profile"],
        "ips-sensor" => &["ips sensor"],
        "application-list" => &["application list"],
        "file-filter-profile" => &["file-filter profile"],
        "waf-profile" => &["waf profile"],
        "icap-profile" => &["icap profile"],
        "voip-profile" | "ips-voip-filter" => &["voip profile"],
        "virtual-patch-profile" => &["virtual-patch profile"],
        "casb-profile" => &["casb profile"],
        "dlp-profile" => &["dlp profile"],
        "dlp-sensor" => &["dlp sensor"],
        "videofilter-profile" => &["videofilter profile"],
        "sctp-filter-profile" => &["sctp-filter profile"],
        "ssh-filter-profile" => &["ssh-filter profile"],
        _ => &[],
    }
}
const OBJETS: &[&str] = &["firewall ", "user ", "antivirus ", "webfilter ", "dnsfilter ", "emailfilter ", "ips ", "application ", "file-filter ", "waf ", "icap ", "voip ", "virtual-patch ", "casb ", "dlp ", "videofilter ", "sctp-filter ", "ssh-filter ", "authentication scheme", "system external-resource", "system accprofile", "vpn ssl web portal"];

/// Sections d'un VDOM et réglages globaux, pour retrouver ce que citent les règles.
pub struct Lecture<'t> {
    t: &'t Arbre,
    /// Sections propres au VDOM, puis celles de l'équipement.
    secs: Vec<(&'t str, usize)>,
    globales: Vec<(&'t str, usize)>,
    objets: HashMap<&'t str, Vec<(&'t str, usize)>>,
    /// Interfaces sous leur nom de l'autre conf.
    ports: &'t Noms,
    vus: RefCell<HashMap<usize, u64>>,
    /// Comptes éteints par l'outil, faute de mot de passe ou de jeton : ils étaient actifs dans la conf lue.
    pub actifs: HashSet<String>,
}
const EQUIPEMENT: &str = "|system admin|system api-user|system global|system interface|";
impl<'t> Lecture<'t> {
    pub fn new(t: &'t Arbre, vdom: &str, ports: &'t Noms) -> Self {
        let vers = |l: &'t [(String, usize)]| l.iter().map(|c| (c.0.as_str(), c.1));
        let (mut secs, mut globales) = (vec![], vec![]);
        if t.vdoms().is_empty() {
            (globales, secs) = vers(&t.n[0].cfg).partition(|c| EQUIPEMENT.contains(&format!("|{}|", c.0)));
        } else {
            for c in &t.n[0].cfg {
                if c.0 == "global" {
                    globales.extend(vers(&t.n[c.1].cfg));
                } else if c.0 == "vdom" {
                    t.n[c.1].edits.iter().filter(|&&e| t.n[e].nom == vdom).for_each(|&e| secs.extend(vers(&t.n[e].cfg)));
                }
            }
        }
        let mut objets: HashMap<&str, Vec<(&str, usize)>> = HashMap::new();
        for &(n, k) in secs.iter().chain(&globales).filter(|c| OBJETS.iter().any(|p| c.0.starts_with(p)) && !filtrante(c.0) && c.0 != "firewall policy") {
            t.n[k].edits.iter().for_each(|&e| objets.entry(t.n[e].nom.as_str()).or_default().push((n, e)));
        }
        Lecture { t, secs, globales, objets, ports, vus: RefCell::default(), actifs: HashSet::new() }
    }
    fn entrees(&self, sec: &str) -> impl Iterator<Item = &'t Noeud> + '_ {
        let (t, sec) = (self.t, sec.to_string());
        self.secs.iter().chain(&self.globales).filter(move |c| c.0 == sec).flat_map(move |c| &t.n[c.1].edits).map(move |&e| &t.n[e])
    }
    /// Une valeur : la définition de l'objet qu'elle cite, sinon son texte.
    fn valeur(&self, cle: &str, v: &str) -> u64 {
        if mot(TEXTES, cle) {
            return empreinte(v);
        }
        let ou = sections_de(cle);
        let l: Vec<u64> = self.objets.get(v).into_iter().flatten().filter(|o| if ou.is_empty() { !chiffres(v) && !["default", "enable", "disable"].contains(&v) } else { ou.iter().any(|s| if s.ends_with(' ') { o.0.starts_with(s) } else { o.0 == *s || o.0.strip_prefix(s).is_some_and(|r| r.starts_with(' ') || r == "rp" || r == "ess") }) }).map(|o| self.noeud(o.1)).collect();
        // Un réglage dont on ne sait pas s'il cite un objet garde aussi son texte : le pays « FR » n'est pas l'objet « FR ».
        let texte = self.ports.get(v).map_or(v, String::as_str);
        if l.is_empty() {
            empreinte(texte)
        } else if ou.is_empty() && cle != "member" {
            empreinte((texte, l))
        } else {
            empreinte(l)
        }
    }
    fn valeurs(&self, cle: &str, l: &[String]) -> Vec<String> {
        let mut o: Vec<String> = l.iter().map(|v| format!("{:x}", self.valeur(cle, v))).collect();
        o.sort();
        o.dedup();
        o
    }
    /// Contenu d'une entrée, sans son nom ni ce qui ne touche pas au trafic.
    fn noeud(&self, k: usize) -> u64 {
        if let Some(x) = self.vus.borrow().get(&k) {
            return *x;
        }
        // Deux groupes qui se citent l'un l'autre : la boucle s'arrête ici.
        self.vus.borrow_mut().insert(k, 0);
        let x = self.contenu(k, None);
        self.vus.borrow_mut().insert(k, x);
        x
    }
    fn contenu(&self, k: usize, seuls: Option<&str>) -> u64 {
        let n = &self.t.n[k];
        let garde = |c: &str| !mot(TUS, c) && seuls.is_none_or(|s| s.split_whitespace().any(|x| x.strip_suffix('*').map_or(x == c, |p| c.starts_with(p))));
        let mut l: Vec<(&String, Vec<String>)> = n.sets.iter().filter(|s| garde(s.0) && !(nul(s.1) && s.0 != "status")).map(|(c, v)| (c, self.valeurs(c, v))).collect();
        l.sort();
        let sous: Vec<(&String, u64)> = n.cfg.iter().map(|c| (&c.0, self.contenu(c.1, seuls))).filter(|x| x.1 != 0).collect();
        let entrees: Vec<(&String, u64)> = n.edits.iter().map(|&e| (&self.t.n[e].nom, self.contenu(e, seuls))).collect();
        if l.is_empty() && sous.is_empty() && (entrees.is_empty() || (seuls.is_some() && entrees.iter().all(|e| e.1 == 0))) { 0 } else { empreinte((l, sous, entrees)) }
    }
    fn objet(&self, sec: &str, nom: &str) -> Option<usize> {
        self.objets.get(nom)?.iter().find(|o| o.0 == sec).map(|o| o.1)
    }
    /// Empreinte de chaque compte actif qu'une politique admet. Jamais un mot de passe : `TUS` les écarte.
    fn comptes(&self, e: &Noeud) -> Vec<String> {
        // Un compte éteint n'admet personne. Cette valeur toujours présente garde la comparaison possible quand il ne reste personne.
        let mut o = vec!["personne".to_string()];
        let mut poser = |reste: u64, x: u64| o.push(format!("{:x}", if reste == 0 { x } else { empreinte((reste, x)) }));
        // Rien : éteint. Le nom compte, deux comptes ont souvent les mêmes réglages.
        let compte = |u: &String| -> Vec<u64> { match self.objet("user local", u) {
            Some(k) => {
                let x = empreinte((u, self.sets(k, "status email-to sms-phone sms-server sms-custom-server workstation auth-concurrent-override auth-concurrent-value passwd-policy")));
                if self.t.n[k].est("status", "disable") && !self.actifs.contains(u) { vec![] } else { vec![x] }
            }
            None => vec![empreinte((u, self.valeur("member", u)))],
        } };
        e.liste("users").iter().flat_map(compte).for_each(|x| poser(0, x));
        e.liste("fsso-groups").iter().for_each(|g| poser(0, self.valeur("fsso-groups", g)));
        for g in e.liste("groups") {
            let Some(k) = self.objet("user group", &g) else { poser(0, empreinte(("absent", &g))); continue };
            let (n, reste) = (&self.t.n[k], self.sets(k, "member group-type id authtimeout auth-concurrent-override auth-concurrent-value http-digest-realm"));
            if n.liste("member").is_empty() {
                poser(0, self.noeud(k));
            }
            let filtres: Vec<&Noeud> = n.cfg.iter().filter(|c| c.0 == "match").flat_map(|c| &self.t.n[c.1].edits).map(|&x| &self.t.n[x]).collect();
            for m in n.liste("member") {
                // Un annuaire sans filtre admet tous ses comptes.
                let siens: Vec<String> = filtres.iter().filter(|f| f.est("server-name", &m)).map(|f| f.ou("group-name", "")).collect();
                for x in compte(&m) {
                    if siens.is_empty() { poser(reste, x) } else { siens.iter().for_each(|f| poser(reste, empreinte((x, f)))) }
                }
            }
        }
        o.sort();
        o.dedup();
        o
    }
    /// Réglages d'une entrée, sans ceux de `sauf` ; 0 s'il n'y en a pas.
    fn sets(&self, k: usize, sauf: &str) -> u64 {
        let mut l: Vec<(&String, Vec<String>)> = self.t.n[k].sets.iter().filter(|s| !mot(TUS, s.0) && !mot(sauf, s.0) && !nul(s.1)).map(|(c, v)| (c, self.valeurs(c, v))).collect();
        l.sort();
        if l.is_empty() { 0 } else { empreinte(l) }
    }
}

/// Réglages de politique que ce module ne connaît pas.
pub fn inconnus(l: &Lecture) -> HashSet<String> {
    // « match-vip » est jugé sur un blocage, pas sur une autorisation.
    l.entrees("firewall policy").flat_map(|e| e.sets.keys().filter(|k| *k != "match-vip" || e.est("action", "accept"))).filter(|k| ![JUGES, SANS_EFFET, PROFILS, OU, CONNUS].iter().any(|t| mot(t, k))).cloned().collect()
}
/// Critères de chaque politique, par identifiant.
pub fn politiques(l: &Lecture, inconnus: &HashSet<String>) -> HashMap<String, Vec<Condition>> {
    let mut o = HashMap::new();
    for e in l.entrees("firewall policy") {
        let pass = !e.est("action", "deny") && e.plein("action");
        let mut c: Vec<Condition> = vec![];
        let nie = |k: &str| match k {
            k if k.starts_with("internet-service-src") => e.est("internet-service-src-negate", "enable"),
            k if k.starts_with("internet-service") => e.est("internet-service-negate", "enable"),
            _ => false,
        };
        let mut cles: Vec<&String> = e.sets.keys().collect();
        cles.sort();
        for k in cles {
            let v = e.liste(k);
            let ecarte = (!pass && k == "match-vip") || mot(JUGES, k) || mot(SANS_EFFET, k) || inconnus.contains(k) || nul(&v) || (!pass && mot(PROFILS, k)) || (k == "schedule" && e.est(k, "always")) || (k == "ssl-ssh-profile" && e.est(k, "no-inspection"))
                || (k.starts_with("tos") && nul(&e.liste("tos-mask")));
            if ecarte {
                continue;
            }
            let non = nie(k);
            let quoi = if k == "schedule" { "horaire" } else { k };
            c.push(Condition { cle: format!("{k}{}", if non { "!" } else { "" }), vals: l.valeurs(k, &v), ou: mot(OU, k) && !non, dit: if [PROFILS, OU, CONNUS].iter().any(|t| mot(t, k)) { format!("{quoi} {}{}", if non { "sauf " } else { "" }, clean(&premiers(&v, 4))) } else { format!("réglage {k}") }, cote: None });
        }
        // Un réglage inconnu peut resserrer ou ouvrir : son absence compte aussi.
        let mut autres: Vec<&String> = inconnus.iter().filter(|k| pass || (*k != "match-vip" && e.sets.contains_key(*k))).collect();
        autres.sort();
        for k in autres {
            let v = e.liste(k);
            c.push(Condition { cle: k.clone(), vals: l.valeurs(k, &v), ou: false, dit: if v.is_empty() { String::new() } else { format!("réglage {k}") }, cote: None });
        }
        if let crate::lit_fgt::Fin::Reste(q) = crate::lit_fgt::fin(e) {
            c.push(Condition { cle: "fin".into(), vals: vec![q.clone()], ou: false, dit: format!("fin prévue {q}"), cote: None });
        }
        // Les comptes admis, pas seulement le nom des groupes : un compte ajouté ou rallumé ouvre un accès.
        let noms: Vec<String> = ["groups", "users", "fsso-groups"].iter().flat_map(|k| e.liste(k)).collect();
        if !noms.is_empty() {
            c.push(Condition { cle: "identite".into(), vals: l.comptes(e), ou: true, dit: format!("utilisateurs {}", clean(&premiers(&noms, 4))), cote: None });
        }
        for (i, (k, neg)) in [("srcaddr", "srcaddr-negate"), ("dstaddr", "dstaddr-negate"), ("service", "service-negate")].into_iter().enumerate() {
            let (v, neg) = (e.liste(k), e.est(neg, "enable"));
            let quoi = ["source", "destination", "service"][i];
            c.push(Condition { cle: format!("objet {quoi}{}", if neg { "!" } else { "" }), vals: l.valeurs(k, &v), ou: !neg, dit: format!("{quoi} {}{}", if neg { "sauf " } else { "" }, clean(&premiers(&v, 4))), cote: Some(i) });
        }
        o.insert(e.nom.clone(), c);
    }
    o
}

/// Sections qui filtrent elles-mêmes. Le second texte limite la lecture à quelques réglages.
const FILTRES: &[(&str, &str)] = &[
    ("firewall policy6", ""), ("firewall policy46", ""), ("firewall policy64", ""), ("firewall consolidated policy", ""), ("firewall security-policy", ""), ("firewall proxy-policy", ""),
    ("firewall local-in-policy", ""), ("firewall local-in-policy6", ""), ("firewall interface-policy", ""), ("firewall interface-policy6", ""), ("firewall DoS-policy", ""), ("firewall DoS-policy6", ""),
    ("firewall multicast-policy", ""), ("firewall multicast-policy6", ""), ("firewall acl", ""), ("firewall acl6", ""), ("firewall ttl-policy", ""), ("firewall access-proxy", ""), ("firewall access-proxy6", ""),
    ("firewall ipmacbinding setting", ""), ("firewall ipmacbinding table", ""), ("authentication rule", ""), ("authentication setting", ""), ("user nac-policy", ""), ("router policy", ""), ("router policy6", ""),
    ("vpn ssl settings", ""), ("vpn ipsec phase1", ""), ("vpn ipsec phase2", ""), ("vpn ipsec manualkey", ""), ("vpn ipsec manualkey-interface", ""), ("vpn l2tp", ""), ("vpn pptp", ""),
    ("vpn ipsec phase1-interface", "type peertype peerid peer peergrp usrgrp authusrgrp xauthtype eap eap-identity authmethod authmethod-remote mode-cfg"),
    ("web-proxy explicit", ""), ("ftp-proxy explicit", ""), ("switch-controller security-policy 802-1X", ""), ("switch-controller security-policy captive-portal", ""),
    ("wireless-controller vap", "security usergroup radius-server mac-filter* auth captive-portal* local-standalone security-exempt-list"),
    ("system settings", "central-nat opmode ngfw-mode asymroute* strict-src-check tcp-session-without-syn deny-tcp-with-icmp block-land-attack implicit-allow-dns allow-subnet-overlap"),
    ("system admin", "trusthost* ip6-trusthost* accprofile* remote-* wildcard peer-* two-factor* vdom"), ("system api-user", "trusthost* accprofile peer-* vdom type ipv4-trusthost ipv6-trusthost"),
    ("system global", "anti-replay check-protocol-header allow-traffic-redirect admin-restrict-local"),
    ("system interface", "security-mode security-groups security-exempt-list security-external-web src-check explicit-web-proxy explicit-ftp-proxy trust-ip* ip6-allowaccess"),
];
fn filtrante(n: &str) -> bool {
    FILTRES.iter().any(|f| f.0 == n)
}
/// Sections qui filtrent et qui ont changé. `globales` : celles de l'équipement, sinon celles du VDOM.
pub fn sections(a: &Lecture, b: &Lecture, globales: bool) -> Vec<String> {
    let lire = |l: &Lecture, sec: &str, seuls: &str| -> Vec<u64> {
        let seuls = Some(seuls).filter(|s| !s.is_empty());
        let mut o = vec![];
        for &(_, k) in if globales { &l.globales } else { &l.secs }.iter().filter(|c| c.0 == sec) {
            let n = &l.t.n[k];
            o.extend(n.edits.iter().filter(|&&e| !l.t.n[e].est("status", "disable")).map(|&e| {
                // Le nom d'un port ou d'un compte dit de quoi il s'agit ; celui d'une règle n'est qu'un numéro.
                let c = l.contenu(e, seuls);
                if c == 0 || chiffres(&l.t.n[e].nom) { c } else if sec == "system interface" { empreinte((l.ports.get(&l.t.n[e].nom).unwrap_or(&l.t.n[e].nom), c)) } else { c }
            }));
            if n.edits.is_empty() && !n.est("status", "disable") {
                o.push(l.contenu(k, seuls));
            }
        }
        o.retain(|x| *x != 0);
        // Hors des listes de règles, l'ordre ne compte pas.
        if !sec.contains("policy") && !sec.contains("acl") && sec != "authentication rule" {
            o.sort_unstable();
        }
        o
    };
    let mut o: Vec<String> = FILTRES.iter().filter(|(s, seuls)| lire(a, s, seuls) != lire(b, s, seuls)).map(|x| x.0.to_string()).collect();
    if !globales && ipv6(a) != ipv6(b) {
        o.push("firewall policy, partie IPv6".into());
    }
    o
}
/// Part IPv6 des politiques actives, dans l'ordre.
fn ipv6(l: &Lecture) -> Vec<u64> {
    l.entrees("firewall policy").filter(|e| !e.est("status", "disable") && (e.plein("srcaddr6") || e.plein("dstaddr6"))).map(|e| {
        let v = |k: &str| l.valeurs(k, &e.liste(k));
        empreinte(["action", "srcintf", "dstintf", "srcaddr6", "dstaddr6", "srcaddr6-negate", "dstaddr6-negate", "service", "service-negate", "schedule", "groups", "users"].map(v))
    }).collect()
}

/* ---------- autres conversions ---------- */

/// Garde, pour chaque politique et chaque objet, la définition de ce que la conversion ne reprend pas.
pub fn definitions_fgt(t: &Arbre, vdom: &str, ir: &mut Ir) {
    let ports = Noms::new();
    let l = Lecture::new(t, vdom, &ports);
    for (sorte, cle) in [('a', "srcaddr"), ('s', "service")] {
        let ou = sections_de(cle);
        let noms: Vec<&str> = l.objets.iter().filter(|(_, o)| o.iter().any(|o| ou.iter().any(|s| o.0.starts_with(s) && !o.0.ends_with('6')))).map(|o| *o.0).collect();
        for n in noms {
            let convertie = if sorte == 'a' { ir.agrp.has(n) || ir.addr.get(n).is_some_and(|a| !a.bad()) } else { ir.sgrp.has(n) || ir.svc.get(n).is_some_and(|s| s.why.is_none()) };
            if !convertie {
                ir.definir(sorte, n, l.valeur(cle, n));
            }
        }
    }
    let defaut = t.version.map(|v| v >= (7, 2, 4));
    let vise: HashMap<&str, Option<bool>> = l.entrees("firewall policy").filter(|e| !e.est("action", "accept")).map(|e| (e.nom.as_str(), if e.plein("match-vip") { Some(e.est("match-vip", "enable")) } else { defaut })).collect();
    for r in ir.rules.iter_mut().filter(|r| !r.pass) {
        r.vise_vip = vise.get(r.id.as_str()).or_else(|| vise.get(r.id.trim_end_matches(|c: char| c.is_ascii_lowercase()))).copied().unwrap_or(Some(false));
    }
    // NAT central : toutes les VIP s'appliquent, sans qu'aucune politique les cite.
    if l.secs.iter().any(|c| c.0 == "system settings" && t.n[c.1].est("central-nat", "enable")) {
        // Une VIP et une VIP IPv6 peuvent porter le même nom.
        for (sec, suite) in [("firewall vip", ""), ("firewall vip6", " (IPv6)")] {
            for &e in l.secs.iter().filter(|c| c.0 == sec).flat_map(|c| &t.n[c.1].edits).filter(|&&e| !t.n[e].est("status", "disable")) {
                ir.definir('v', &format!("{}{suite}", t.n[e].nom), l.noeud(e));
            }
        }
    }
    let admis: HashMap<&str, Vec<String>> = l.entrees("firewall policy").map(|e| (e.nom.as_str(), ["groups", "users", "fsso-groups"].iter().flat_map(|k| e.liste(k).into_iter().map(move |n| format!("{k} {n}"))).collect())).collect();
    for r in &mut ir.rules {
        r.admis = admis.get(r.id.as_str()).or_else(|| admis.get(r.id.trim_end_matches(|c: char| c.is_ascii_lowercase()))).cloned().unwrap_or_default();
    }
    let mut m = politiques(&l, &HashSet::new());
    for c in m.values_mut() {
        c.retain(|c| !c.vals.is_empty());
    }
    for r in &mut ir.rules {
        let Some(c) = m.get(&r.id).or_else(|| m.get(r.id.trim_end_matches(|c: char| c.is_ascii_lowercase()))) else { continue };
        r.criteres.extend(c.iter().filter_map(|c| match c.cote {
            None => Some(c.clone()),
            // Sans VIP à écrire, la règle n'a plus de destination ; sans négation de service, plus de service.
            Some(1) if r.pass && r.vide => Some(Condition { cle: "vip".into(), cote: None, ..c.clone() }),
            Some(2) if c.cle.ends_with('!') => Some(Condition { cote: None, ..c.clone() }),
            _ => None,
        }));
    }
}

/// Débuts des remarques de lecture qui disent une condition perdue sans être « à la main ».
const PERDUS: &[&str] = &["Profils de sécurité à recréer", "Déchiffrement SSL", "Réglages non interprétés", "Inspections à recréer", "Limites de connexions", "Application (", "Fin prévue", "Portail captif", "Partie IPv6"];
const INSPECTIONS: &[&str] = &["Profils de sécurité à recréer", "Déchiffrement SSL", "Inspections à recréer", "Limites de connexions", "Portail captif"];

/// Critères de chaque règle, d'après la conf lue avant que « any » ne remplace ce qui ne se traduit pas.
pub fn lus(ir: &Ir) -> HashMap<String, Vec<Condition>> {
    let ids: HashSet<&str> = ir.rules.iter().chain(&ir.nats).map(|r| r.id.as_str()).collect();
    let mut o: HashMap<String, Vec<Condition>> = HashMap::new();
    for r in &ir.rules {
        let mut c = r.criteres.clone();
        // Ces remarques disent la même chose que les critères gardés, avec moins de détail.
        let repris: &[&str] = match ir.source {
            _ if ir.fgt => &["Critère non repris", "Planning", "Profils de sécurité", "Déchiffrement SSL", "Réglages non interprétés", "Fin prévue"],
            "Palo Alto" => &["Condition non reprise", "Application non reprise", "Application ("],
            "pfSense" | "OPNsense" => &["Planning", "Limites de connexions", "Critère non repris : port source"],
            _ if c.iter().any(|c| c.cle == "schedule") => &["Planning"],
            _ => &[],
        };
        for f in r.flags.iter().filter(|f| !repris.iter().any(|p| f.msg.starts_with(p))).filter(|f| !["Objet non résolu", "Service non résolu", "Source ou destination vide", "Objet « "].iter().any(|p| f.msg.starts_with(p))) {
            if !(f.sev == "manual" || PERDUS.iter().any(|p| f.msg.starts_with(p))) || (!r.pass && INSPECTIONS.iter().any(|p| f.msg.starts_with(p))) {
                continue;
            }
            let dit = f.msg.trim_end_matches('.').to_string();
            // Une remarque qui cite une autre règle par son rang ne change pas quand ce rang glisse.
            let stable = if ["Critère", "Planning", "Condition", "Fin "].iter().any(|p| dit.starts_with(p)) { dit.clone() } else { dit.split(' ').map(|m| if ids.contains(m.trim_end_matches([',', ':', '.'])) { "#" } else { m }).collect::<Vec<_>>().join(" ") };
            let liste = stable.strip_suffix(')').and_then(|t| t.split_once(" (")).filter(|t| t.0.starts_with("Critère non repris : Internet Service"));
            let (cle, vals) = liste.map_or((stable.split([':', '(', '«']).next().unwrap_or("").to_string(), vec![stable.clone()]), |(k, l)| (k.to_string(), tri(l.split(", ").map(str::to_string).collect())));
            c.push(Condition { cle, vals, ou: liste.is_some(), dit, cote: None });
        }
        for (i, (l, neg)) in [(&r.src, r.src_neg), (&r.dst, r.dst_neg), (&r.svc, false)].into_iter().enumerate() {
            let mut mauvais = vec![];
            l.iter().for_each(|n| illisibles(ir, n, i == 2, &mut HashSet::new(), &mut mauvais));
            if !mauvais.is_empty() {
                let quoi = ["source", "destination", "service"][i];
                let noms = tri(mauvais.iter().map(|x| x.0.clone()).collect());
                let vals = tri(mauvais.into_iter().map(|x| x.1).collect());
                c.push(Condition { cle: format!("objet {quoi}{}", if neg { "!" } else { "" }), dit: format!("{quoi} {}{}", if neg { "sauf " } else { "" }, clean(&premiers(&noms, 3))), vals, ou: !neg, cote: Some(i) });
            }
        }
        if !c.is_empty() {
            o.insert(r.id.clone(), c);
        }
    }
    o
}
fn tri(mut l: Vec<String>) -> Vec<String> {
    l.sort();
    l.dedup();
    l
}
fn illisibles(ir: &Ir, n: &str, svc: bool, vus: &mut HashSet<String>, o: &mut Vec<(String, String)>) {
    if n == "any" || (n == "internet" && !svc) {
        return;
    }
    if let Some(g) = if svc { ir.sgrp.get(n) } else { ir.agrp.get(n) } {
        if vus.insert(n.into()) {
            g.members.iter().for_each(|m| illisibles(ir, m, svc, vus, o));
        }
        return;
    }
    let raison = if svc { ir.svc.get(n).map(|s| s.why.clone()) } else { ir.addr.get(n).map(|a| if let Genre::Bad(w) = &a.genre { Some(w.clone()) } else { None }) };
    let dit = match raison {
        None => format!("{n} (absent)"),
        Some(Some(w)) => format!("{n} ({w})"),
        _ => return,
    };
    // Sa définition le désigne mieux que son nom.
    let valeur = ir.definition(if svc { 's' } else { 'a' }, n).map_or(dit.clone(), |v| format!("{v:x}"));
    o.push((dit, valeur));
}

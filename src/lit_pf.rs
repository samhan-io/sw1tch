//! Lecture d'une sauvegarde `config.xml` de pfSense ou d'OPNsense.
//!
//! Écrit d'après le code source public des deux produits, sans vrai export : à confirmer.
//!
//! pf redirige AVANT de filtrer : une règle y vise le serveur interne. Le modèle raisonne avant NAT.
//! Chaque redirection forme donc une classe de flux à part, décidée en tête : les règles qui visent sa
//! cible y sont réécrites vers l'adresse publique, dans leur ordre. Le reste des règles suit tel quel.
//!
//! Aucun mot de passe, clé ou certificat n'est lu : seuls les champs nommés ici sont consultés.

use crate::modele::*;
use crate::outils::*;
use crate::six::Famille;
use crate::vpn::inter;
use crate::xml::{self, Noeud};
use std::collections::{HashMap, HashSet};

mod dhcp;
mod ipsec;
mod six;

/// Produit qui a écrit ce texte. Une sauvegarde chiffrée compte aussi, pour pouvoir la refuser clairement.
pub fn produit(t: &str) -> Option<&'static str> {
    t.lines().map(|l| l.trim_start_matches('\u{feff}').trim_start()).find_map(|l| {
        // Tout peut tenir sur une ligne, après l'en-tête XML.
        let l = if l.starts_with("<?xml") { l.split_once("?>").map_or("", |x| x.1).trim_start() } else { l };
        let racine = |n: &str| sans_prefixe(l, n).is_some_and(|r| r.starts_with(['>', '/']) || r.starts_with(char::is_whitespace));
        if racine("<pfsense") {
            Some("pfSense")
        } else if racine("<opnsense") {
            Some("OPNsense")
        } else {
            l.starts_with("---- BEGIN config.xml").then_some("pfSense ou OPNsense")
        }
    })
}
fn chiffree(t: &str) -> bool {
    t.lines().any(|l| l.trim_start_matches('\u{feff}').trim_start().starts_with("---- BEGIN config.xml"))
}

/// Types ICMP par leur nom dans pf, avec les numéros de l'IANA.
const ICMP: [(&str, i64); 25] = [
    ("echorep", 0), ("unreach", 3), ("squench", 4), ("redir", 5), ("althost", 6), ("echoreq", 8), ("routeradv", 9), ("routersol", 10), ("timex", 11), ("paramprob", 12),
    ("timereq", 13), ("timerep", 14), ("inforeq", 15), ("inforep", 16), ("maskreq", 17), ("maskrep", 18), ("trace", 30), ("dataconv", 31), ("mobredir", 32), ("ipv6-where", 33),
    ("ipv6-here", 34), ("mobregreq", 35), ("mobregrep", 36), ("skip", 39), ("photuris", 40),
];
/// Ports qu'OPNsense accepte par leur nom.
const PORTS: [(&str, i64); 50] = [
    ("afs3-fileserver", 7000), ("aol", 5190), ("auth", 113), ("avt-profile-1", 5004), ("cvsup", 5999), ("domain", 53), ("domain-s", 853), ("ftp", 21), ("hbci", 3000), ("http", 80),
    ("https", 443), ("igmpv3lite", 465), ("imap", 143), ("imaps", 993), ("ipsec-msft", 10000), ("ipsec-nat-t", 4500), ("isakmp", 500), ("l2f", 1701), ("ldap", 389), ("ldaps", 636),
    ("microsoft-ds", 445), ("ms-streaming", 1755), ("ms-wbt-server", 3389), ("msnp", 1863), ("nat-stun-port", 3478), ("netbios-dgm", 138), ("netbios-ns", 137), ("netbios-ssn", 139), ("nntp", 119), ("ntp", 123),
    ("openvpn", 1194), ("pop3", 110), ("pop3s", 995), ("pptp", 1723), ("radius", 1812), ("radius-acct", 1813), ("rfb", 5900), ("sip", 5060), ("sip-tls", 5061), ("smtp", 25),
    ("snmp", 161), ("snmptrap", 162), ("ssh", 22), ("submission", 587), ("submissions", 465), ("telnet", 23), ("teredo", 3544), ("tftp", 69), ("urd", 465), ("wins", 1512),
];
/// Alias que pfSense fournit lui-même (globals.inc, add_reserved_table), sans le « 4_ » ou « 46_ » final.
const RESERVES: [(&str, &[&str]); 5] = [
    ("_loopback", &["127.0.0.0/8"]), ("_linklocal", &["169.254.0.0/16"]), ("_private", &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]), ("_multicast", &["224.0.0.0/4"]),
    ("_reserved", &["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
        "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32"]),
];
/// Tables que le système remplit en marche : leur contenu n'est pas dans la sauvegarde.
const TABLES: [&str; 8] = ["bogons", "virusprot", "sshguard", "sshlockout", "snort2c", "vpn_networks", "negate_networks", "tonatsubnets"];
/// Interfaces des tunnels : aucune carte derrière.
const VPNS: [&str; 7] = ["enc0", "ipsec", "openvpn", "l2tp", "pppoe", "wireguard", "pptp"];

/// Adresse citée par une règle, une fois comprise.
enum Cible {
    Tout,
    Objet(String),
    /// Adresse du pare-feu lui-même, reçue de l'opérateur : objet illisible à ce nom.
    Mobile(String),
    /// Adresse de l'autre famille.
    Autre,
    /// Existe, mais ne contient aucune adresse : rien ne lui correspond, et sa négation est « tout ».
    Vide(String),
    /// Interface éteinte : le produit écarte la règle, négation comprise.
    Eteinte(String),
    /// Nom que rien n'explique ici.
    Absente(String),
}
/// Pourquoi un élément de règle n'est pas repris.
#[derive(Debug)]
struct Refus {
    sorte: Sorte,
    msg: String,
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Sorte {
    /// Le produit lui-même n'en fait rien, d'après son code source.
    SansEffet,
    /// Il existe, mais son contenu n'est pas dans la sauvegarde.
    Illisible,
    /// Pas compris ici : ce peut être une erreur de la conf, ou un cas que sw1tch ignore.
    Inconnu,
}
impl From<Refus> for String {
    fn from(r: Refus) -> String {
        r.msg
    }
}
fn echec<T>(sorte: Sorte, msg: impl Into<String>) -> Result<T, Refus> {
    Err(Refus { sorte, msg: msg.into() })
}
/// Protocoles et ports publics d'une redirection. `None` : tous.
fn atomes_publics(ps: &Option<Vec<i64>>, ports: &Option<Ports>) -> Option<Vec<Atom>> {
    match (ps, ports) {
        (None, None) => None,
        (None, Some(p)) => Some(p.iter().map(|x| Atom::new(6, x.0, x.1)).collect()),
        (Some(l), p) => {
            let p = p.clone().unwrap_or(vec![(1, 65535)]);
            Some(l.iter().flat_map(|q| if [6, 17, 132].contains(q) { p.iter().map(|x| Atom::new(*q, x.0, x.1)).collect() } else { vec![Atom::new(*q, 0, if *q == 1 { 255 } else { 65535 })] }).collect())
        }
    }
}
/// Source ou destination d'une règle.
#[derive(Clone, Default)]
struct Bout {
    noms: Vec<String>,
    neg: bool,
    mobiles: Vec<String>,
    /// Éléments d'une liste laissés de côté : sans effet à l'origine, puis inconnus.
    oublis: Vec<String>,
    inconnus: Vec<String>,
    /// Éléments d'une exclusion qui ne retirent personne : alias vide, adresse de l'autre famille.
    sans: Vec<String>,
    /// L'un d'eux est vide : pour pf, « tout sauf » cet élément vise déjà tout le monde.
    creuse: bool,
    /// Exclusion dont l'effet d'origine n'est pas connu : une autorisation n'est pas ouverte sur ce doute.
    doute: bool,
}
/// Interfaces actives, interfaces de VPN, noms inconnus.
type Ifs = (Vec<String>, Vec<String>, Vec<String>);
type Ports = Vec<(i64, i64)>;
/// Exemption de redirection : interfaces, destination, sa négation, service.
type Exemption = (Vec<String>, Vec<String>, bool, Option<Vec<Atom>>);

/// Règle lue, avant sa mise en ordre.
struct Lue {
    r: Regle,
    prio: i64,
    quick: bool,
    entre: bool,
    sort: bool,
    /// Créée par une redirection : elle ne sert qu'à elle.
    liee: bool,
    /// La règle dit elle-même viser IPv6.
    six: bool,
}
/// Redirection de port, ou NAT un pour un.
struct Fwd {
    id: String,
    nom: String,
    on: bool,
    sif: Vec<String>,
    src: Vec<String>,
    src_neg: bool,
    ext: Vec<String>,
    ext_neg: bool,
    /// Ports publics, et ports internes de même rang.
    pub_: Option<Vec<Atom>>,
    loc: Option<Vec<Atom>>,
    cible: String,
    /// Passe sans règle de filtrage.
    passe: bool,
    un_pour_un: bool,
    /// Adresse publique inconnue ici.
    mobile: bool,
    flags: Vec<Marque>,
    log: bool,
    comment: String,
}

struct Pf<'a> {
    x: &'a Noeud,
    opn: bool,
    ir: Ir,
    /// Clé (`lan`, `opt1`) vers nom affiché, pour les interfaces actives.
    noms: HashMap<String, String>,
    eteintes: HashSet<String>,
    /// Carte (`igb0`, `igb0.10`) vers nom.
    cartes: HashMap<String, String>,
    /// Interfaces qui ont une passerelle, donc externes pour pf.
    externes: Vec<String>,
    /// Groupes d'interfaces : clé, membres, rang.
    groupes: Vec<(String, Vec<String>, i64)>,
    ports: HashMap<String, Result<Ports, String>>,
    vides: HashMap<String, String>,
    /// Alias de ports désactivés d'OPNsense : ils ne correspondent à aucun port.
    ports_eteints: HashSet<String>,
    plannings: HashSet<String>,
    v6: Vec<String>,
    /// Éléments de `v6` que la partie IPv6 reprend, s'il y en a une.
    v6_repris: HashSet<String>,
    /// Partie IPv6 en cours de lecture, et vrai pendant la lecture de ses règles.
    six: crate::six::Ir6,
    mode6: bool,
    /// La règle en cours n'écrit pas sa famille d'adresses.
    sans_famille: bool,
    /// Alias sans contenu en IPv6.
    vides6: HashMap<String, String>,
    /// Règles non écrites : lieu, raison, et si le produit n'en faisait rien non plus.
    omises: Vec<(String, String, bool)>,
    dhcp_tenus: Vec<dhcp::Tenu>,
    /// Interfaces des tunnels IPsec routés repris, et si le filtrage se fait sur elles plutôt que sur enc0.
    vti: HashSet<String>,
    filtre_vti: bool,
    /// Réglages contradictoires : les deux filtrent peut-être.
    filtre_doute: bool,
}

pub(crate) fn refus(m: String) -> Ir {
    let mut ir = Ir::default();
    ir.point("manual", "Fichier", m);
    ir
}

pub fn lire(texte: &str, ifaces: &[LigneIface]) -> Ir {
    if chiffree(texte) {
        return refus("Sauvegarde pfSense ou OPNsense chiffrée : illisible ici. Refaire la sauvegarde sans cocher le chiffrement.".into());
    }
    let opn = produit(texte) == Some("OPNsense");
    let x = match xml::lire(texte, !opn) {
        Ok(x) if x.nom == if opn { "opnsense" } else { "pfsense" } => x,
        Ok(_) => return refus("Sauvegarde config.xml illisible : la première balise n'est pas celle attendue. Rien n'a été converti.".into()),
        Err(m) => return refus(format!("Sauvegarde config.xml illisible : {m}. Rien n'a été converti.")),
    };
    let ir = Ir { source: if opn { "OPNsense" } else { "pfSense" }, ..Default::default() };
    let mut p = Pf {
        x: &x, opn, ir, noms: HashMap::new(), eteintes: HashSet::new(), cartes: HashMap::new(), externes: vec![], groupes: vec![], ports: HashMap::new(),
        vides: HashMap::new(), ports_eteints: HashSet::new(), plannings: HashSet::new(), v6: vec![], v6_repris: HashSet::new(), six: Default::default(), mode6: false, sans_famille: false, vides6: HashMap::new(), omises: vec![], dhcp_tenus: vec![], vti: HashSet::new(), filtre_vti: false, filtre_doute: false,
    };
    p.interfaces();
    p.ir.appliquer_ifaces(ifaces);
    p.adresses_propres();
    p.alias();
    p.routes();
    p.tunnels();
    let (fwds, liees) = p.redirections();
    let mut lues = p.regles();
    lues.extend(liees);
    p.ordonner(lues, fwds);
    p.nat_sortant();
    p.dhcp();
    p.six();
    p.bilan();
    p.ir.verifier_refs();
    p.ir
}

/// Règle dans les messages du rapport.
fn lieu(id: &str, com: &str) -> String {
    if com.is_empty() { id.into() } else { format!("{id} « {} »", tronque(com, 60)) }
}
const DOUBLE: &str = "Règle IPv4 et IPv6 : seule la partie IPv4 est reprise.";
/// Garde un nom sans conflit avec les mots réservés du modèle.
pub(crate) fn nom_objet(n: &str) -> String {
    if ["any", "internet"].contains(&n.to_lowercase().as_str()) || implicite(n) { format!("alias_{n}") } else { n.into() }
}
pub(crate) fn plage(s: &str) -> Option<Iv> {
    if let Some((a, b)) = s.split_once('-') {
        return ip2n(a).zip(ip2n(b)).filter(|(a, b)| a <= b);
    }
    cidr(s).map(|(a, l)| (net_start(a, l), net_start(a, l) + taille(l) - 1))
}
pub(crate) fn nom_plage((a, b): Iv) -> String {
    match span_len(a, b) {
        Some(32) => n2ip(a),
        Some(l) => format!("{}_{l}", n2ip(a)),
        None => format!("{}-{}", n2ip(a), n2ip(b)),
    }
}
/// Valeur brute citée au rapport. Une adresse de page peut porter un mot de passe : elle n'est jamais recopiée.
pub(crate) fn dit(s: &str) -> String {
    let c = clean(s);
    let sur = c.chars().count() <= 64 && !c.contains("//") && c.chars().all(|x| x.is_alphanumeric() || " _-./:,()<>".contains(x));
    if sur { c } else { "valeur illisible".into() }
}
pub(crate) fn est_v6(s: &str) -> bool {
    s.contains(':') && s.split('/').next().is_some_and(|a| a.parse::<std::net::Ipv6Addr>().is_ok())
}
fn est_dns(s: &str) -> bool {
    s.contains('.') && !s.starts_with('.') && s.chars().all(|c| est_mot(c) || matches!(c, '-' | '.')) && s.chars().any(|c| c.is_ascii_alphabetic())
}
pub(crate) fn commun(a: &[Atom], b: &[Atom]) -> Vec<Atom> {
    a.iter().flat_map(|x| b.iter().filter(move |y| x.p == y.p && x.a <= y.b && y.a <= x.b).map(move |y| Atom::new(x.p, x.a.max(y.a), x.b.min(y.b)))).collect()
}
/// Interfaces communes ; vide veut dire « toutes ». `None` : aucune.
fn sif_commun(a: &[String], b: &[String]) -> Option<Vec<String>> {
    if a.is_empty() || b.is_empty() {
        return Some(if a.is_empty() { b } else { a }.to_vec());
    }
    let l: Vec<String> = a.iter().filter(|x| b.contains(x)).cloned().collect();
    (!l.is_empty()).then_some(l)
}

impl<'a> Pf<'a> {
    /// pfSense : un réglage est actif dès que sa balise existe. OPNsense : si elle n'est ni vide ni à 0.
    fn vrai(&self, n: &Noeud, c: &str) -> bool {
        n.enfant(c).is_some_and(|e| !self.opn || !matches!(e.texte.trim(), "" | "0"))
    }
    fn un(&self, c: &str) -> Option<&'a Noeud> {
        self.x.chemin(c).into_iter().next()
    }
    fn omettre(&mut self, id: &str, motif: impl Into<String>) {
        self.omises.push((id.into(), motif.into(), true));
    }
    /// Règle dont un élément n'est pas repris. Vrai si elle reste à écrire : un blocage actif n'est jamais
    /// passé sous silence, sauf si le produit lui-même n'en faisait rien.
    fn perdue(&mut self, lieu: &str, r: &mut Regle, e: Refus) -> bool {
        if e.sorte == Sorte::SansEffet || r.pass || !r.on {
            self.omises.push((lieu.into(), e.msg, e.sorte == Sorte::SansEffet || !r.on));
            return false;
        }
        let n = self.illisible(&e.msg);
        (r.dst, r.dst_neg) = (vec![n], false);
        true
    }
    /// Objet au contenu inconnu, sous un nom neutre.
    fn illisible(&mut self, motif: &str) -> String {
        let deja = self.ir.addr.values().find(|a| a.name.starts_with("Element_illisible_") && matches!(&a.genre, Genre::Bad(m) if m == motif)).map(|a| a.name.clone());
        deja.unwrap_or_else(|| {
            let n = format!("Element_illisible_{}", self.ir.addr.keys().filter(|k| k.starts_with("Element_illisible_")).count() + 1);
            self.ir.addr.set(&n, Addr::new(&n, Genre::Bad(motif.into()), ""));
            self.ir.definir('a', &n, empreinte(motif));
            n
        })
    }

    /* ---------- interfaces ---------- */

    fn interfaces(&mut self) {
        let x = self.x;
        let Some(l) = x.enfant("interfaces") else { return };
        let l: Vec<&Noeud> = l.enfants.iter().filter(|i| !(i.t("type") == "group" || i.t("virtual") == "1" || i.nom == "lo0")).collect();
        let mut pris: HashSet<String> = HashSet::new();
        // Noms d'abord : un VLAN ou un pont peut citer une interface placée plus bas.
        for i in &l {
            let d = clean(i.t("descr"));
            let bon = !d.is_empty() && d.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ' ')) && !["any", "all", "none"].contains(&d.to_lowercase().as_str());
            let mut n = if bon { d } else { i.nom.to_uppercase() };
            if !pris.insert(n.to_lowercase()) {
                n = format!("{n}_{}", i.nom);
                pris.insert(n.to_lowercase());
            }
            self.noms.insert(i.nom.clone(), n.clone());
            self.cartes.entry(self.porteuse(i.t("if"))).or_insert(n);
        }
        for i in &l {
            let n = self.noms[&i.nom].clone();
            let dev = i.t("if").to_string();
            let on = self.vrai(i, "enable");
            let (ip, base) = (i.t("ipaddr"), self.porteuse(&dev));
            let mut o = Iface { name: n.clone(), alias: i.nom.clone(), off: !on, comment: format!("{dev} ({})", i.nom), mtu: num(i.t("mtu")).filter(|m| *m != 1500), ..Default::default() };
            o.ip = cidr(&format!("{ip}/{}", i.t("subnet"))).filter(|_| ip2n(ip).is_some() && !i.t("subnet").is_empty());
            o.dhcp = ip == "dhcp";
            o.ipv6 = !matches!(i.t("ipaddrv6"), "" | "none");
            if ip == "pppoe" || base != dev {
                o.pppoe = Some(String::new());
            } else if !matches!(ip, "" | "none" | "dhcp") && o.ip.is_none() {
                o.notes.push(format!("adresse de type « {} » non reprise", dit(ip)));
            }
            self.habiller(&mut o, &base);
            let passerelle = !matches!(i.t("gateway"), "" | "none") || matches!(ip, "dhcp" | "pppoe" | "pptp" | "l2tp" | "ppp");
            if passerelle && on {
                self.externes.push(n.clone());
            }
            o.wan = passerelle || i.nom == "wan";
            if !on {
                self.eteintes.insert(i.nom.clone());
            }
            self.ir.ifaces.set(&n, o);
        }
        for v in x.chemin("virtualip/vip") {
            let (ip, m) = (v.t("subnet"), v.t("mode"));
            let Some(n) = self.noms.get(v.t("interface")).cloned() else {
                if !est_v6(ip) {
                    self.ir.point("manual", format!("Adresse virtuelle {}", dit(ip)), "Portée par une interface inconnue : non reprise.");
                }
                continue;
            };
            let Some(a) = cidr(&format!("{ip}/{}", v.t("subnet_bits"))) else {
                if est_v6(ip) {
                    self.v6.push(format!("adresse virtuelle de {n}"));
                }
                continue;
            };
            match m {
                "ipalias" | "carp" => {
                    if m == "carp" {
                        self.ir.point("verify", format!("Interface {n}"), format!("Adresse partagée {ip} (CARP) écrite en adresse secondaire. La haute disponibilité est à refaire avec le mécanisme du FortiGate."));
                    }
                    self.ir.ifaces.get_mut(&n).unwrap().secondaires.push(a);
                }
                _ => self.ir.point("info", format!("Interface {n}"), format!("Adresse virtuelle {ip} ({}) : elle ne sert qu'au NAT, une VIP ou un pool y répond sur le FortiGate.", dit(m))),
            }
        }
        for (k, g) in x.chemin("ifgroups/ifgroupentry").into_iter().enumerate() {
            let m = g.t("members").split([' ', ',']).filter(|m| !m.is_empty()).map(str::to_lowercase).collect();
            self.groupes.push((g.t("ifname").to_lowercase(), m, if self.opn { num(g.t("sequence")).unwrap_or(0) } else { k as i64 }));
        }
        let portails: Vec<String> = if self.opn {
            x.chemin("opnsense/captiveportal/zones/zone").into_iter().filter(|z| self.vrai(z, "enabled")).map(|z| z.t("interfaces").to_string()).collect()
        } else {
            x.enfant("captiveportal").map_or(vec![], |c| c.enfants.iter().filter(|z| z.a("enable")).map(|z| z.t("interface").to_string()).collect())
        };
        for k in portails.iter().flat_map(|l| l.split(',')) {
            if let Some(i) = self.noms.get(&k.trim().to_lowercase()).and_then(|n| self.ir.ifaces.get_mut(n)) {
                i.portail = true;
            }
        }
    }
    /// Carte sous une connexion PPPoE ; la carte elle-même sinon.
    fn porteuse(&self, dev: &str) -> String {
        self.x.chemin("ppps/ppp").into_iter().find(|p| p.t("if") == dev && p.t("type") == "pppoe").and_then(|p| p.t("ports").split(',').next()).filter(|p| !p.is_empty()).unwrap_or(dev).to_string()
    }
    /// Nature d'une interface d'après sa carte.
    fn habiller(&mut self, o: &mut Iface, dev: &str) {
        let x = self.x;
        let par = |c: &str, k: &str| x.chemin(c).into_iter().find(|v| !dev.is_empty() && v.t(k) == dev);
        if let Some(v) = par("vlans/vlan", "vlanif") {
            o.genre = TypeIf::Vlan;
            o.tag = num(v.t("tag")).unwrap_or(0);
            o.parent = self.nom_carte(v.t("if"));
        } else if let Some(g) = par("laggs/lagg", "laggif") {
            o.genre = TypeIf::Agregat;
            o.mode = match g.t("proto") { "loadbalance" | "fec" => "static", m => m }.to_string();
            o.membres = g.t("members").split(',').map(str::trim).filter(|m| !m.is_empty()).map(|m| self.nom_carte(m)).collect();
        } else if let Some(b) = par("bridges/bridged", "bridgeif") {
            o.genre = TypeIf::Pont;
            // pf filtre entre les ports du pont.
            o.mode = "explicit".into();
            o.membres = b.t("members").split(',').filter_map(|m| self.noms.get(&m.trim().to_lowercase()).cloned()).collect();
            self.ir.point("verify", format!("Interface {}", o.name), "Pont : par défaut, pf filtre sur ses ports et non sur le pont. Vérifier les réglages net.link.bridge de l'équipement d'origine.");
        } else {
            let t = [("ovpn", "Tunnel OpenVPN"), ("ipsec", "Tunnel IPsec routé"), ("wg", "Tunnel WireGuard"), ("tun_wg", "Tunnel WireGuard"), ("gif", "Tunnel GIF"), ("gre", "Tunnel GRE"), ("vxlan", "VXLAN"), ("l2tp", "L2TP"), ("pptp", "PPTP"), ("pppoe", "PPPoE"), ("ppp", "Modem"), ("qinq", "QinQ")];
            o.genre = match t.iter().find(|x| dev.starts_with(x.0)) {
                Some(t) => TypeIf::Autre(t.1.into()),
                None if dev.contains("_wlan") => TypeIf::Autre("Wi-Fi".into()),
                None => TypeIf::Port,
            };
        }
    }
    /// Nom de l'interface posée sur cette carte. Une carte sans rôle propre est créée, pour être mise en correspondance.
    fn nom_carte(&mut self, dev: &str) -> String {
        if let Some(n) = self.cartes.get(dev) {
            return n.clone();
        }
        if dev.is_empty() {
            return String::new();
        }
        self.cartes.insert(dev.into(), dev.into());
        let mut o = Iface { name: dev.into(), alias: dev.into(), ..Default::default() };
        self.habiller(&mut o, dev);
        self.ir.ifaces.set(dev, o);
        dev.into()
    }

    /// `Firewall_X` et `Network_X`, plus le groupe de toutes les adresses du pare-feu.
    fn adresses_propres(&mut self) {
        let l: Vec<Iface> = self.noms.values().filter_map(|n| self.ir.ifaces.get(n)).cloned().collect();
        // L'ordre du fichier, pour un résultat toujours identique.
        let l: Vec<Iface> = self.ir.ifaces.keys().filter_map(|n| l.iter().find(|i| i.name == *n)).cloned().collect();
        let mut siennes = vec![];
        let net = |(a, n): (i64, i64)| (net_start(a, n), net_start(a, n) + taille(n) - 1);
        for i in l {
            let (f, r) = (format!("Firewall_{}", i.name), format!("Network_{}", i.name));
            let Some(ip) = i.ip else {
                let m = |q: &str| Genre::Bad(format!("{q} de l'interface, reçu de l'opérateur ou absent"));
                self.ir.addr.set(&f, Addr { fw: true, ..Addr::new(&f, m("adresse"), "") });
                self.ir.addr.set(&r, Addr::new(&r, m("réseau"), ""));
                continue;
            };
            self.ir.addr.set(&f, Addr { fw: true, ..Addr::new(&f, Genre::Ip(ip.0, ip.0), "Adresse du pare-feu") });
            siennes.push(f);
            let mut nets = uniq(i.secondaires.iter().filter(|s| net(**s) != net(ip)).map(|s| self.ir.nouvelle_addr(&nom_plage(net(*s)), net(*s).0, net(*s).1)).collect::<Vec<_>>());
            for s in &i.secondaires {
                let n = format!("Firewall_{}_{}", i.name, n2ip(s.0));
                self.ir.addr.set(&n, Addr { fw: true, ..Addr::new(&n, Genre::Ip(s.0, s.0), "Adresse du pare-feu") });
                siennes.push(n);
            }
            let principal = Addr::new(&r, Genre::Ip(net(ip).0, net(ip).1), &format!("Réseau de l'interface {}", i.name));
            if nets.is_empty() {
                self.ir.addr.set(&r, principal);
            } else {
                let n = format!("{r}_1");
                self.ir.addr.set(&n, Addr { name: n.clone(), ..principal });
                nets.insert(0, n);
                self.ir.agrp.set(&r, Groupe { members: nets, comment: format!("Réseaux de l'interface {}", i.name) });
            }
        }
        if !siennes.is_empty() {
            self.ir.agrp.set("Firewall_all", Groupe { members: siennes, comment: "Adresses du pare-feu".into() });
        }
    }

    /* ---------- alias ---------- */

    fn alias(&mut self) {
        let x = self.x;
        let anciens = x.chemin("aliases/alias");
        let mut l = if self.opn { x.chemin("opnsense/firewall/alias/aliases/alias") } else { vec![] };
        if l.is_empty() {
            l = anciens;
        } else if !anciens.is_empty() {
            self.ir.point("verify", "Alias", format!("{} alias restent aussi à l'ancien emplacement : OPNsense ne les utilise plus, ils ne sont pas repris.", anciens.len()));
        }
        let noms: HashSet<&str> = l.iter().map(|a| a.t("name")).collect();
        let genre: HashMap<&str, &str> = l.iter().map(|a| (a.t("name"), a.t("type"))).collect();
        let elements = |a: &Noeud| -> Vec<String> { a.t(if a.a("content") { "content" } else { "address" }).split(char::is_whitespace).filter(|e| !e.is_empty()).map(str::to_string).collect() };
        // Définition de chaque alias, avec celle des alias qu'il cite. Ni compte, ni date, ni commentaire.
        fn definition(l: &HashMap<&str, &Noeud>, el: &dyn Fn(&Noeud) -> Vec<String>, n: &str, faits: &mut HashMap<String, u64>) -> u64 {
            let Some(a) = l.get(n) else { return empreinte(n) };
            if let Some(v) = faits.get(n) {
                return *v;
            }
            faits.insert(n.into(), 0);
            let mut e: Vec<u64> = el(a).iter().map(|e| definition(l, el, e, faits)).collect();
            e.sort_unstable();
            let source: Vec<u64> = ["url", "aliasurl"].iter().flat_map(|k| a.enfants.iter().filter(move |e| e.nom == *k)).map(|e| empreinte(e.texte.trim())).collect();
            let v = empreinte((["type", "proto", "interface", "path_expression", "expire"].map(|k| a.t(k)), e, source));
            faits.insert(n.into(), v);
            v
        }
        let (par_nom, mut faits): (HashMap<&str, &Noeud>, _) = (l.iter().map(|a| (a.t("name"), *a)).collect(), HashMap::new());
        for n in noms.iter().filter(|n| !n.is_empty()) {
            let v = definition(&par_nom, &elements, n, &mut faits);
            self.ir.definir('a', &nom_objet(n), v);
            self.ir.definir('p', n, v);
            // Une liste de ports illisible devient un service de ce nom.
            self.ir.definir('s', &format!("liste téléchargée « {n} »"), v);
        }
        for s in x.chemin("schedules/schedule") {
            self.ir.definir('h', s.t("name"), empreinte_xml(s, &["name", "descr", "description", "rangedescr", "schedlabel"]));
        }
        let actif = |a: &Noeud| !self.opn || !a.a("enabled") || self.vrai(a, "enabled");
        // Ports : pas de protocole ici, la règle le donne.
        fn ports(l: &[&Noeud], el: &dyn Fn(&Noeud) -> Vec<String>, n: &str, vus: &mut HashSet<String>) -> Result<Ports, String> {
            if !vus.insert(n.into()) {
                return Ok(vec![]);
            }
            let Some(a) = l.iter().find(|a| a.t("name") == n) else { return Err(format!("« {n} » absent")) };
            let mut o = vec![];
            for e in el(a) {
                if l.iter().any(|a| a.t("name") == e) {
                    o.extend(ports(l, el, &e, vus)?);
                } else {
                    o.push(un_port(&e).ok_or(format!("« {} » illisible dans « {n} »", dit(&e)))?);
                }
            }
            Ok(o)
        }
        let (mut faits, mut ports_eteints) = (vec![], HashSet::new());
        for a in &l {
            let n = a.t("name");
            match a.t("type") {
                "port" | "url_ports" if actif(a) => {
                    let p = ports(&l, &elements, n, &mut HashSet::new());
                    let vide = a.t("type") == "url_ports" && p.as_ref().is_ok_and(|p| p.is_empty());
                    faits.push((n.to_string(), if vide { Err(format!("liste téléchargée « {n} »")) } else { p }));
                }
                "port" | "url_ports" => {
                    ports_eteints.insert(n.to_string());
                    faits.push((n.to_string(), Ok(vec![])));
                }
                "urltable_ports" => faits.push((n.to_string(), Err(format!("liste téléchargée « {n} »")))),
                _ => {}
            }
        }
        let inactifs: HashSet<&str> = l.iter().filter(|a| !actif(a)).map(|a| a.t("name")).collect();
        let mut v6 = vec![];
        for a in &l {
            let (n, t) = (a.t("name"), a.t("type"));
            if n.is_empty() || ["port", "url_ports", "urltable_ports"].contains(&t) {
                continue;
            }
            let (nom, com) = (nom_objet(n), clean(a.t("descr")));
            let com = if com.is_empty() { clean(a.t("description")) } else { com };
            if inactifs.contains(n) {
                self.vides.insert(n.into(), format!("l'alias « {n} » est désactivé"));
                continue;
            }
            let el = elements(a);
            // pfSense garde dans la sauvegarde les adresses d'une liste « url » ; OPNsense, seulement sa source.
            let compris = |e: &String| noms.contains(e.as_str()) || plage(e).is_some() || est_v6(e) || est_dns(e);
            let lisible = ["host", "network", "networkgroup"].contains(&t) || (t == "url" && !self.opn && !el.is_empty() && el.iter().all(compris));
            // Par nature sans IPv4 : ni illisible, ni « any ».
            if t.eq_ignore_ascii_case("dynipv6host") {
                v6.push(format!("alias « {n} »"));
                self.vides.insert(n.into(), format!("l'alias « {n} » n'a que des adresses IPv6"));
                continue;
            }
            if !lisible {
                self.ir.addr.set(&nom, Addr::new(&nom, Genre::Bad(format!("liste « {} », dont le contenu n'est pas dans la sauvegarde", dit(t))), &com));
                continue;
            }
            if t == "url" {
                self.ir.point("verify", format!("Alias {n}"), "Liste téléchargée : reprise telle qu'au jour de la sauvegarde, elle ne se mettra plus à jour.");
            }
            if el.iter().any(|e| e.starts_with('!')) {
                self.ir.addr.set(&nom, Addr::new(&nom, Genre::Bad("alias avec exclusions".into()), &com));
                continue;
            }
            let mut m = vec![];
            let mut autres = 0;
            for e in &el {
                if let Some(c) = self.systeme(e) {
                    match c {
                        Cible::Objet(k) => m.push(k),
                        _ => autres += 1,
                    }
                } else if noms.contains(e.as_str()) {
                    if ["port", "url_ports", "urltable_ports"].contains(genre.get(e.as_str()).unwrap_or(&"")) || inactifs.contains(e.as_str()) {
                        continue;
                    }
                    m.push(nom_objet(e));
                } else if let Some(v) = plage(e) {
                    m.push(self.ir.nouvelle_addr(&nom_plage(v), v.0, v.1));
                } else if est_v6(e) || e.split('-').next().is_some_and(est_v6) {
                    autres += 1;
                } else if est_dns(e) {
                    let k = nom_objet(e);
                    if !self.ir.addr.has(&k) {
                        self.ir.addr.set(&k, Addr::new(&k, Genre::Fqdn(e.clone()), ""));
                    }
                    m.push(k);
                } else {
                    let k = self.illisible(&format!("élément de l'alias « {n} » non compris"));
                    self.ir.definitions.insert(('a', k.clone()), self.ir.valeur('p', n));
                    m.push(k);
                }
            }
            if autres > 0 {
                v6.push(format!("{autres} dans l'alias « {n} »"));
            }
            if m.is_empty() {
                self.vides.insert(n.into(), if autres > 0 { format!("l'alias « {n} » n'a que des adresses IPv6") } else { format!("l'alias « {n} » est vide") });
            }
            // Un alias d'une seule adresse devient un objet simple.
            let seul = el.len() == 1 && !noms.contains(el[0].as_str()) && !el[0].starts_with('_');
            match m.first().and_then(|k| self.ir.addr.get(k)).filter(|_| seul).cloned() {
                Some(o) => self.ir.addr.set(&nom, Addr { name: nom.clone(), comment: com, ..o }),
                None if !m.is_empty() => self.ir.agrp.set(&nom, Groupe { members: m, comment: com }),
                None => {}
            }
        }
        // Un alias qui ne contient que des alias vides est vide lui aussi.
        loop {
            let creux: Vec<String> = self.ir.agrp.iter().filter(|(n, g)| !self.vides.contains_key(*n) && !g.members.is_empty() && g.members.iter().all(|m| self.vides.contains_key(m))).map(|x| x.0.clone()).collect();
            if creux.is_empty() {
                break;
            }
            for n in creux {
                let six = self.ir.agrp.get(&n).is_some_and(|g| g.members.iter().any(|m| self.vides[m].ends_with("IPv6")));
                self.vides.insert(n.clone(), format!("l'alias « {n} » {}", if six { "n'a que des adresses IPv6" } else { "est vide" }));
            }
        }
        let vides: HashSet<String> = self.vides.keys().map(|n| nom_objet(n)).collect();
        self.ir.agrp.values_mut().for_each(|g| g.members.retain(|m| !vides.contains(m)));
        v6.into_iter().for_each(|m| self.v6_lu(m));
        (self.ports, self.ports_eteints) = (faits.into_iter().collect(), ports_eteints);
        self.plannings = x.chemin("schedules/schedule").into_iter().map(|s| s.t("name").to_string()).collect();
        // Une adresse du pare-feu citée autrement reste la sienne.
        let siennes: HashSet<i64> = self.ir.addr.values().filter(|o| o.fw).filter_map(|o| o.ip()).map(|v| v.0).collect();
        self.ir.addr.values_mut().filter(|o| o.ip().is_some_and(|(a, b)| a == b && siennes.contains(&a))).for_each(|o| o.fw = true);
    }

    /* ---------- morceaux de règle ---------- */

    /// Alias que le produit fournit sans l'écrire dans la sauvegarde. Il prime sur un alias du même nom.
    fn systeme(&mut self, t: &str) -> Option<Cible> {
        let bad = |p: &mut Self, m: &str| {
            p.ir.addr.set(t, Addr::new(t, Genre::Bad(m.into()), ""));
            Some(Cible::Objet(t.into()))
        };
        if TABLES.contains(&t) {
            return bad(self, "table remplie par le système, absente de la sauvegarde");
        }
        let six = || Some(Cible::Vide(format!("l'alias système « {t} » n'a que des adresses IPv6")));
        if t == "bogonsv6" {
            return six();
        }
        if self.opn {
            // Voir InterfaceNetworkAliases.php et CaptivePortalAliases.php.
            if t.starts_with("__captiveportal_zone_") {
                return bad(self, "clients connectés au portail captif");
            }
            let k = t.strip_prefix("__")?.strip_suffix("_network")?.to_lowercase();
            let n = self.noms.get(&k)?;
            return if self.eteintes.contains(&k) { bad(self, "réseau d'une interface éteinte") } else { Some(Cible::Objet(format!("Network_{n}"))) };
        }
        if t == "_nat64reserved_" {
            return six();
        }
        let (nets, fin) = RESERVES.iter().find_map(|(d, l)| Some((*l, t.strip_prefix(d)?)))?;
        match fin {
            "6_" => six(),
            "4_" | "46_" => {
                if !self.ir.agrp.has(t) {
                    let m = nets.iter().filter_map(|c| plage(c)).map(|v| self.ir.nouvelle_addr(&nom_plage(v), v.0, v.1)).collect();
                    self.ir.agrp.set(t, Groupe { members: m, comment: "Alias fourni par pfSense".into() });
                }
                Some(Cible::Objet(t.into()))
            }
            _ => None,
        }
    }
    fn adresse(&mut self, t: &str) -> Cible {
        if self.mode6 {
            return self.adresse6(t);
        }
        let b = t.to_lowercase();
        if b == "any" {
            return Cible::Tout;
        }
        if b == "(self)" || b == "self" {
            return Cible::Objet("Firewall_all".into());
        }
        if let Some(c) = self.systeme(t) {
            return c;
        }
        // Un alias prime : pf n'accepte pas qu'il porte le nom d'une interface.
        if let Some(m) = self.vides.get(t) {
            return Cible::Vide(m.clone());
        }
        let n = nom_objet(t);
        if self.ir.agrp.has(&n) || self.ir.addr.has(&n) {
            return Cible::Objet(n);
        }
        let iface = |p: &Self, k: &str| p.noms.get(k).filter(|_| !p.eteintes.contains(k)).cloned();
        if let Some(i) = iface(self, &b) {
            return Cible::Objet(format!("Network_{i}"));
        }
        if let Some(i) = b.strip_suffix("ip").and_then(|k| iface(self, k)) {
            let n = format!("Firewall_{i}");
            return if self.ir.addr.get(&n).is_some_and(Addr::bad) { Cible::Mobile(n) } else { Cible::Objet(n) };
        }
        if let Some(g) = self.groupes.iter().find(|g| g.0 == b).cloned() {
            let m: Vec<String> = g.1.iter().filter_map(|k| iface(self, k)).map(|i| format!("Network_{i}")).collect();
            if m.is_empty() {
                return Cible::Absente(format!("le groupe d'interfaces « {} » est vide", dit(t)));
            }
            let n = format!("Network_{}", dit(t));
            self.ir.agrp.set(&n, Groupe { members: m, comment: format!("Réseaux du groupe {}", dit(t)) });
            return Cible::Objet(n);
        }
        if let Some(v) = plage(t) {
            return Cible::Objet(self.ir.nouvelle_addr(&nom_plage(v), v.0, v.1));
        }
        if est_v6(t) {
            return Cible::Autre;
        }
        if VPNS.contains(&b.as_str()) {
            let n = format!("Postes_{b}");
            self.ir.addr.set(&n, Addr::new(&n, Genre::Bad("adresses distribuées par le VPN".into()), ""));
            return Cible::Objet(n);
        }
        if self.eteintes.contains(b.strip_suffix("ip").unwrap_or(&b)) {
            return Cible::Eteinte(format!("l'interface « {} » est éteinte", dit(t)));
        }
        Cible::Absente(format!("« {} » n'existe pas dans la sauvegarde", dit(t)))
    }
    /// Source ou destination. Dans une liste, un élément inutilisable ne fait pas perdre les autres.
    fn bout(&mut self, l: &str, neg: bool) -> Result<Bout, Refus> {
        let (mut o, tout) = (Bout { neg, ..Default::default() }, Bout { noms: vec!["any".into()], ..Default::default() });
        let mut lus = 0;
        let (mut autres, mut doute) = (false, false);
        let seul = l.split(',').filter(|x| !x.trim().is_empty()).count() == 1;
        for x in l.split(',').map(str::trim).filter(|x| !x.is_empty()) {
            match self.adresse(x) {
                // Les deux produits ignorent la négation de « any ».
                Cible::Tout if !neg || seul => return Ok(tout),
                Cible::Tout => {
                    o.creuse = true;
                    o.sans.push("« any »".into());
                }
                Cible::Objet(n) => {
                    lus += 1;
                    if n == "Firewall_all" {
                        if self.mode6 {
                            o.mobiles.extend(self.six.addr.values().filter(|a| a.fw && a.bad()).map(|a| a.name.clone()));
                        } else {
                            o.mobiles.extend(self.ir.addr.values().filter(|a| a.fw && a.bad()).map(|a| a.name.clone()));
                        }
                        if !(if self.mode6 { &self.six.agrp } else { &self.ir.agrp }).has(&n) {
                            continue;
                        }
                    }
                    o.noms.push(n);
                }
                Cible::Mobile(n) => {
                    lus += 1;
                    o.mobiles.push(n);
                }
                // « Tout sauf rien » vise tout le monde. L'effet à l'origine n'est pas sûr pour le réseau d'une interface
                // sans IPv6, ni pour un alias d'une seule famille dans une règle qui n'écrit pas la sienne.
                Cible::Vide(m) if neg => {
                    o.creuse = true;
                    doute |= (self.sans_famille && (self.mode6 || m.ends_with("n'a que des adresses IPv6"))) || m.ends_with("pas d'adresse IPv6");
                    o.sans.push(m);
                }
                // Une adresse exclue de l'autre famille : pf n'a pas de règle pour celle-ci.
                Cible::Autre if neg => {
                    autres = true;
                    o.sans.push(format!("{} « {} »", if self.mode6 { "adresse IPv4" } else { "adresse IPv6" }, dit(x)));
                }
                Cible::Autre => o.oublis.push(if self.mode6 { "adresse IPv4" } else { "adresse IPv6" }.into()),
                Cible::Vide(m) | Cible::Eteinte(m) => o.oublis.push(m),
                Cible::Absente(m) => o.inconnus.push(m),
            }
        }
        if lus == 0 && !o.sans.is_empty() && o.inconnus.is_empty() {
            return Ok(Bout { doute: doute || autres, oublis: o.oublis, sans: o.sans, creuse: o.creuse, ..tout });
        }
        if lus == 0 || (neg && !o.inconnus.is_empty()) {
            return match (o.inconnus.is_empty(), o.oublis.is_empty()) {
                (false, _) => echec(Sorte::Inconnu, o.inconnus.join(", ")),
                (_, false) => echec(Sorte::SansEffet, o.oublis.join(", ")),
                // pfSense écarte une règle sans adresse ; la lecture d'OPNsense met « any » avant d'arriver ici.
                _ => echec(Sorte::SansEffet, "adresse vide"),
            };
        }
        if neg && lus > 1 {
            let n = "Exclusion_multiple".to_string();
            self.ir.addr.set(&n, Addr::new(&n, Genre::Bad("négation de plusieurs adresses".into()), ""));
            o = Bout { noms: vec![n], neg: false, mobiles: vec![], ..o };
        }
        Ok(o)
    }
    /// Même lecture pour le NAT, où une exclusion incertaine ne doit rien publier.
    fn bout_sur(&mut self, l: &str, neg: bool) -> Result<Bout, Refus> {
        match self.bout(l, neg)? {
            b if b.doute => echec(Sorte::Inconnu, format!("{}, exclue dans une règle IPv4", b.sans.join(", "))),
            b => Ok(b),
        }
    }
    /// Remarque sur une exclusion dont une partie, ou le tout, ne retire personne. `None` : rien à dire.
    fn exclusion(b: &Bout) -> Option<String> {
        let suite = if b.neg || b.noms != ["any"] { "le reste de l'exclusion est gardé" } else { "personne n'est donc exclu" };
        (!b.sans.is_empty()).then(|| format!("Exclusion sans effet : {} ; {suite}.", b.sans.join(", ")))
    }
    /// Champ d'adresse d'un élément `source` ou `destination`.
    fn champ(&self, n: Option<&Noeud>) -> (String, bool, String) {
        let Some(n) = n else { return (if self.opn { "any" } else { "" }.into(), false, String::new()) };
        let a = if n.a("any") { "any" } else { [n.t("network"), n.t("address")].into_iter().find(|x| !x.is_empty()).unwrap_or(if self.opn { "any" } else { "" }) };
        (a.into(), self.vrai(n, "not"), n.t("port").into())
    }
    /// `Ok(None)` : tous les ports.
    fn ports_de(&self, t: &str) -> Result<Option<Ports>, Refus> {
        let t = t.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("any") {
            return Ok(None);
        }
        let (mut o, mut eteints) = (vec![], true);
        for x in t.split(',').map(str::trim) {
            eteints &= self.ports_eteints.contains(x);
            match self.ports.get(x) {
                Some(Ok(p)) => o.extend(p.iter().copied()),
                Some(Err(m)) => return echec(Sorte::Illisible, m.clone()),
                None => match un_port(x) {
                    Some(p) => o.push(p),
                    None => return echec(Sorte::Inconnu, format!("le port « {} » n'existe pas dans la sauvegarde", dit(x))),
                },
            }
        }
        if o.is_empty() {
            return if eteints { echec(Sorte::SansEffet, format!("l'alias de ports « {} » est désactivé", dit(t))) } else { echec(Sorte::Inconnu, format!("l'alias de ports « {} » est vide", dit(t))) };
        }
        Ok(Some(o).filter(|o| !o.iter().any(|p| p.0 <= 1 && p.1 >= 65535)))
    }
    /// Protocoles d'une règle ; `None` : tous.
    fn protocoles(p: &str) -> Result<Option<Vec<i64>>, String> {
        let p = p.trim().to_lowercase();
        Ok(Some(match p.as_str() {
            "" | "any" => return Ok(None),
            "tcp/udp" => vec![6, 17],
            "ipv6" => vec![41],
            "ipv6-icmp" | "icmp6" | "icmpv6" => vec![58],
            "ipencap" => vec![4],
            "etherip" => vec![97],
            "pim" => vec![103],
            "carp" => vec![112],
            "pfsync" => vec![240],
            x => vec![proto(x).or_else(|| num(x).filter(|n| *n < 256)).ok_or(format!("protocole « {} » inconnu", dit(x)))?],
        }))
    }
    fn service(&mut self, nom: &str, atomes: Vec<Atom>) -> String {
        let n = match atomes.as_slice() {
            [a] if a.p == 1 && (a.a, a.b) == (0, 255) => "icmp_all".into(),
            [a] if a.avec_ports() && a.a <= 1 && a.b >= 65535 => format!("{}_all", pname(a.p).unwrap_or("")),
            [a] if !a.avec_ports() && a.p != 1 && a.p != 132 => format!("proto_{}", pname(a.p).map_or(a.p.to_string(), str::to_string)),
            [a] => a.nom(),
            _ => nom.to_string(),
        };
        self.ir.nouveau_svc(&n, atomes)
    }
    /// Un service par protocole et par suite de ports.
    fn services(&mut self, atomes: &[Atom], alias: &str) -> Vec<String> {
        if self.ports.contains_key(alias) && atomes.len() > 1 {
            let ps = uniq(atomes.iter().map(|a| pname(a.p).unwrap_or("ip").to_string())).join("_");
            return vec![self.service(&format!("{alias}_{ps}"), atomes.to_vec())];
        }
        uniq(atomes.iter().map(|a| self.service("", vec![*a])).collect::<Vec<_>>())
    }
    /// Interfaces citées. `Err` : aucune active. Le second élément nomme les interfaces de VPN.
    fn ifs(&self, l: &str) -> Result<Ifs, Refus> {
        let (mut o, mut vpn, mut mortes, mut absentes) = (vec![], vec![], vec![], vec![]);
        for k in l.split(',').map(|x| x.trim().to_lowercase()).filter(|x| !x.is_empty()) {
            if k == "any" {
                return Ok(Default::default());
            }
            let cles = self.groupes.iter().find(|g| g.0 == k).map_or(vec![k.clone()], |g| g.1.clone());
            for c in cles {
                match self.noms.get(&c) {
                    Some(_) if self.eteintes.contains(&c) => mortes.push(c),
                    Some(n) => o.push(n.clone()),
                    None if VPNS.contains(&c.as_str()) => vpn.push(c),
                    None => absentes.push(dit(&c)),
                }
            }
        }
        if o.is_empty() && vpn.is_empty() && !absentes.is_empty() {
            return echec(Sorte::Inconnu, format!("interface absente de la sauvegarde ({})", absentes.join(", ")));
        }
        if o.is_empty() && vpn.is_empty() && !mortes.is_empty() {
            return echec(Sorte::SansEffet, format!("interface éteinte ({})", dit(&mortes.join(", "))));
        }
        Ok((uniq(o), vpn, absentes))
    }

    /* ---------- règles ---------- */

    fn regles(&mut self) -> Vec<Lue> {
        let x = self.x;
        let mut l = vec![];
        if self.opn {
            // Le modèle récent passe avant les anciennes règles de même rang.
            let mut m: Vec<(i64, &Noeud)> = x.chemin("opnsense/firewall/filter/rules/rule").into_iter().map(|n| (num(n.t("sequence")).unwrap_or(0), n)).collect();
            m.sort_by_key(|m| m.0);
            for (k, (_, n)) in m.into_iter().enumerate() {
                l.extend(self.regle(n, format!("M{}", k + 1), true));
            }
        }
        for (k, n) in x.chemin("filter/rule").into_iter().enumerate() {
            l.extend(self.regle(n, (k + 1).to_string(), false));
        }
        // Une règle écartée en chemin a pu le laisser : le NAT se lit ensuite.
        self.sans_famille = false;
        l
    }
    fn regle(&mut self, n: &Noeud, id: String, mvc: bool) -> Option<Lue> {
        let com = clean(n.t(if mvc { "description" } else { "descr" }));
        let on = if mvc { !n.a("enabled") || self.vrai(n, "enabled") } else { !self.vrai(n, "disabled") };
        let lieu = lieu(&id, &com);
        let famille = self.famille(n);
        self.sans_famille = self.opn && n.t("ipprotocol").is_empty();
        if self.mode6 {
            if famille == Famille::V4 {
                return None;
            }
        } else if famille == Famille::V6 {
            self.v6_lu(format!("règle {lieu}"));
            return None;
        }
        let mut r = Regle { id, name: tronque(&com, 60), comment: com, on, log: self.vrai(n, "log"), ..Default::default() };
        match n.t(if mvc { "action" } else { "type" }) {
            "block" => r.pass = false,
            "reject" => (r.pass, r.reset) = (false, true),
            "match" => {
                self.omettre(&lieu, "action « match » : elle ne laisse passer ni ne bloque rien");
                return None;
            }
            _ => {}
        }
        let cles = n.t("interface").to_lowercase();
        let citees = cles.split(',').filter(|x| !x.trim().is_empty()).count();
        let flottante = if mvc { self.vrai(n, "interfacenot") || citees != 1 } else { n.a("floating") };
        let (mut sif, mut vpn, absentes) = match self.ifs(&cles) {
            Ok(x) => x,
            Err(e) => {
                if !self.perdue(&lieu, &mut r, e) {
                    return None;
                }
                Default::default()
            }
        };
        if !absentes.is_empty() {
            r.flag("verify", format!("Interface absente de la sauvegarde, laissée de côté : {}.", absentes.join(", ")));
        }
        // OPNsense applique partout une règle sans interface.
        if !flottante && cles.is_empty() && !self.opn {
            self.omettre(&lieu, "aucune interface");
            return None;
        }
        if self.vrai(n, "interfacenot") && citees > 0 {
            if citees > 1 {
                // Une règle par interface, chacune « sauf elle » : ensemble, elles couvrent tout.
                sif = vec![];
                r.flag(if r.pass { "manual" } else { "verify" }, "Elle exclut plusieurs interfaces à la fois, ce qu'OPNsense refuse à la saisie : son moteur l'applique alors à toutes.");
            } else {
                sif = self.actives().into_iter().filter(|i| !sif.contains(i)).collect();
                if sif.is_empty() {
                    self.omettre(&lieu, "elle exclut la seule interface active");
                    return None;
                }
                // « Toutes sauf une » comprend aussi les tunnels.
                vpn = if vpn.is_empty() && !self.ir.tunnels.is_empty() { vec!["enc0".into()] } else { vec![] };
            }
        }
        // Un seul des deux filtre : l'interface commune de l'IPsec, ou celle de chaque tunnel routé.
        if !(sif.is_empty() && vpn.is_empty()) {
            if self.filtre_vti {
                vpn.retain(|v| v != "enc0" && v != "ipsec");
            } else if r.pass || !self.filtre_doute {
                sif.retain(|i| !self.est_vti(i));
            }
            if sif.is_empty() && vpn.is_empty() {
                self.omettre(&lieu, if self.filtre_vti { "posée sur l'interface IPsec commune, alors que le filtrage se fait sur l'interface de chaque tunnel" } else { "posée sur l'interface d'un tunnel routé, alors que le filtrage se fait sur l'interface IPsec commune" });
                return None;
            }
        }
        let prio = match self.groupes.iter().find(|g| g.0 == cles) {
            _ if flottante => 200_000,
            Some(g) => 300_000 + g.2,
            None if !self.opn && VPNS.contains(&cles.as_str()) => 399_999,
            None => 400_000,
        };
        let ((s, sn, sp), (d, dn, dp)) = if mvc {
            let c = |k: &str| Some(n.t(k)).filter(|x| !x.is_empty()).unwrap_or("any").to_string();
            ((c("source_net"), self.vrai(n, "source_not"), n.t("source_port").to_string()), (c("destination_net"), self.vrai(n, "destination_not"), n.t("destination_port").to_string()))
        } else {
            (self.champ(n.enfant("source")), self.champ(n.enfant("destination")))
        };
        for (champ, sauf, quoi) in [(&s, sn, "source"), (&d, dn, "destination")] {
            // Plusieurs exclusions : leur objet porte toujours le même nom.
            let l: Vec<&str> = champ.split(',').map(str::trim).filter(|x| !x.is_empty()).collect();
            if sauf && l.len() > 1 {
                r.critere(&format!("exclusion {quoi}"), false, l.iter().map(|n| self.ir.valeur('p', n)).collect(), format!("{quoi} sauf {}", premiers(&l.iter().map(|x| dit(x)).collect::<Vec<_>>(), 4)));
            }
        }
        let bouts = self.bout(&s, sn).and_then(|a| Ok((a, self.bout(&d, dn)?)));
        self.sans_famille = false;
        match bouts {
            // Un objet illisible posé plus haut reste : le blocage est déjà compté comme perdu.
            Ok((s, d)) if r.dst == ["any"] => self.poser(&mut r, s, d),
            Ok(_) => {}
            Err(e) => {
                if !self.perdue(&lieu, &mut r, e) {
                    return None;
                }
            }
        }

        // Service. Les ports ne comptent qu'avec un protocole qui en a ; seul pfSense suppose TCP sans protocole.
        let texte = n.t("protocol").to_lowercase();
        let (sp, dp) = if !mvc && !["tcp", "udp", "tcp/udp", "sctp"].contains(&texte.as_str()) && (self.opn || !texte.is_empty()) { Default::default() } else { (sp, dp) };
        let mut ps = Self::protocoles(&texte);
        if matches!(ps, Ok(None)) && !(sp.is_empty() && dp.is_empty()) {
            ps = Ok(Some(vec![6]));
        }
        match ps {
            Err(m) => {
                self.ir.svc.set(&m, Svc { why: Some("non reconnu".into()), ..Svc::new(&m, vec![], "") });
                r.svc = vec![m];
            }
            Ok(None) => {}
            Ok(Some(ps)) if ps.iter().all(|p| [6, 17, 132].contains(p)) => {
                match self.ports_de(&dp) {
                    Err(Refus { sorte: Sorte::Illisible, msg: m }) => {
                        self.ir.svc.set(&m, Svc { why: Some("contenu absent de la sauvegarde".into()), ..Svc::new(&m, vec![], "") });
                        r.svc = vec![m];
                    }
                    Err(e) => {
                        if !self.perdue(&lieu, &mut r, e) {
                            return None;
                        }
                    }
                    Ok(p) => {
                        let p = p.unwrap_or(vec![(1, 65535)]);
                        let a: Vec<Atom> = ps.iter().flat_map(|q| p.iter().map(|x| Atom::new(*q, x.0, x.1))).collect();
                        r.svc = self.services(&a, dp.trim());
                    }
                }
                match self.ports_de(&sp) {
                    Ok(None) => {}
                    Err(e) if e.sorte != Sorte::Illisible => {
                        if !self.perdue(&lieu, &mut r, e) {
                            return None;
                        }
                    }
                    _ => {
                        r.critere("port source", true, sp.split(',').map(|x| self.ir.valeur('p', x.trim())).collect(), format!("port source {}", dit(&sp)));
                        r.flag("manual", format!("Critère non repris : port source ({}).", dit(&sp)));
                    }
                }
            }
            Ok(Some(ps)) if self.mode6 && (ps == [1] || ps == [58]) => self.icmp6(&mut r, n),
            Ok(Some(ps)) if ps == [1] => {
                let mut a = vec![];
                for t in n.t("icmptype").split(',').map(str::trim).filter(|t| !t.is_empty() && *t != "any") {
                    match ICMP.iter().find(|x| x.0 == t).map(|x| x.1).or_else(|| num(t).filter(|x| *x < 256)) {
                        Some(k) => a.push(Atom::new(1, k, k)),
                        None => r.flag("manual", format!("Type ICMP « {} » non reconnu.", dit(t))),
                    }
                }
                if a.is_empty() {
                    a.push(Atom::new(1, 0, 255));
                }
                r.svc = self.services(&a, "");
            }
            Ok(Some(ps)) => r.svc = ps.iter().map(|p| self.service("", vec![Atom::new(*p, 0, 65535)])).collect(),
        }
        self.conditions(&mut r, n);
        if self.mode6 && r.pass && famille == Famille::Deux && n.t("ipprotocol").is_empty() {
            r.flag("verify", "Règle sans famille d'adresses : elle est écrite pour IPv4 et pour IPv6, comme pf la comprend d'après sa documentation. La retirer en IPv6 si elle ne visait que l'IPv4.");
        }
        if n.t("ipprotocol") == "inet46" && !self.mode6 {
            r.flag("info", DOUBLE);
        }
        // OPNsense lit sens et « quick » sur toute règle (FilterRule.php) ; pfSense, sur les flottantes seulement.
        let sens = if flottante || self.opn { n.t("direction") } else { "in" };
        // Sans direction, pf applique une règle de pfSense dans les deux sens ; OPNsense écrit « in ».
        let (entre, sort) = match sens { "in" => (true, false), "out" => (false, true), "" if self.opn => (true, false), _ => (true, true) };
        let (ipsec, autres): (Vec<String>, Vec<String>) = vpn.into_iter().partition(|v| v == "enc0" || v == "ipsec");
        let mut perdus = autres;
        // Aucun tunnel n'est repris en IPv6.
        if self.mode6 {
            perdus.extend(ipsec);
        } else if !ipsec.is_empty() {
            let vises = self.tunnels_vises(&r, entre, sort);
            if vises.is_empty() && !self.ir.tunnels.is_empty() {
                r.flag(if sif.is_empty() { "manual" } else { "verify" }, "Règle de l'interface IPsec : aucun tunnel lu ne porte ces adresses, elle n'est donc ouverte sur aucun.");
                r.vide |= sif.is_empty() && perdus.is_empty();
            } else if vises.is_empty() {
                perdus.extend(ipsec);
            }
            sif.extend(vises);
        }
        if !perdus.is_empty() {
            if !sif.is_empty() {
                r.flag("verify", format!("Elle servait aussi au trafic sorti d'un VPN ({}), non repris : elle est limitée aux autres interfaces.", perdus.join(", ")));
            } else {
                r.flag("manual", format!("Règle du trafic sorti d'un VPN ({}), non repris : son flux est coupé tant que ce VPN n'est pas refait.", perdus.join(", ")));
                r.vide = true;
            }
        }
        let portails: Vec<&str> = self.ir.ifaces.values().filter(|i| i.portail && (sif.is_empty() || sif.contains(&i.name))).map(|i| i.name.as_str()).collect();
        if r.pass && !portails.is_empty() {
            let m = format!("Portail captif sur {} : l'authentification n'est pas reprise", portails.join(", "));
            r.flag("manual", format!("{m}."));
        }
        // La passerelle s'impose même vers un réseau raccordé en direct : rien n'arrivait ailleurs que de son côté.
        let g = n.t("gateway");
        if r.pass && !g.is_empty() && g != "default" {
            match self.sorties(g) {
                Some(l) => {
                    r.flag("verify", format!("Passerelle imposée « {} » : règle limitée à la sortie {}. Routage par politique à recréer (router policy) si ce n'est pas la route normale.", dit(g), l.join(", ")));
                    r.dif = l;
                }
                None => r.flag("manual", format!("Passerelle imposée « {} », non trouvée dans la sauvegarde : la sortie de cette règle n'est pas limitée.", dit(g))),
            }
        }
        r.sif = sif;
        let quick = if self.opn && n.a("quick") { self.vrai(n, "quick") } else if mvc { true } else { !flottante || n.a("quick") && !self.opn };
        let ass = n.t("associated-rule-id");
        let liee = !mvc && !ass.is_empty() && self.x.chemin("nat/rule").iter().any(|f| f.t("associated-rule-id") == ass);
        if self.mode6 && liee {
            self.sans_redirection6(&mut r, ass);
        }
        let six = famille == Famille::V6 || (self.mode6 && six::icmpv6(&texte));
        Some(Lue { r, prio, quick, entre, sort, liee, six })
    }
    /// Interfaces vers lesquelles mène une passerelle ou un groupe de passerelles.
    fn sorties(&self, nom: &str) -> Option<Vec<String>> {
        let x = self.x;
        let item = |g: &str| {
            let l = x.chemin("opnsense/gateways/gateway_item").into_iter().chain(x.chemin("gateways/gateway_item"));
            l.filter(|i| i.t("name") == g).map(|i| i.t("interface").to_lowercase()).next().or_else(|| {
                let b = g.to_lowercase();
                let n = ["_dhcp", "_pppoe", "_ppp"].iter().find_map(|s| b.strip_suffix(s))?;
                self.noms.iter().find(|v| v.1.to_lowercase() == n).map(|v| v.0.clone())
            }).filter(|k| !self.eteintes.contains(k)).and_then(|k| self.noms.get(&k).cloned())
        };
        let groupe = x.chemin("gateways/gateway_group").into_iter().find(|g| g.t("name") == nom);
        match groupe {
            Some(g) => {
                let l: Option<Vec<String>> = g.enfants.iter().filter(|e| e.nom == "item").flat_map(|e| e.texte.split(',')).map(|e| item(e.trim().split('|').next()?)).collect();
                l.map(uniq).filter(|l| !l.is_empty())
            }
            None => item(nom).map(|i| vec![i]),
        }
    }
    fn actives(&self) -> Vec<String> {
        self.ir.ifaces.values().filter(|i| self.noms.iter().any(|(k, n)| *n == i.name && !self.eteintes.contains(k))).map(|i| i.name.clone()).collect()
    }
    /// Place source et destination, avec le cas des adresses du pare-feu qui ne sont pas fixes.
    fn poser(&mut self, r: &mut Regle, s: Bout, d: Bout) {
        let f = if self.mode6 { "IPv6" } else { "IPv4" };
        for (b, dst) in [(s, false), (d, true)] {
            let mut noms = b.noms.clone();
            if b.doute && r.pass {
                r.flag("manual", format!("« Tout sauf » un élément qui n'existe pas en {f} ({}) : effet incertain à l'origine, cette autorisation n'est pas ouverte en {f}.", b.sans.join(", ")));
                r.vide = true;
            } else if b.creuse && !r.pass && noms != ["any"] {
                // Un blocage ne rétrécit pas : pour pf, il valait déjà pour tous.
                r.flag("verify", format!("Exclusion sans effet : {}. Le blocage vise donc tout le monde, même les autres adresses exclues.", b.sans.join(", ")));
                if dst { (r.dst, r.dst_neg) = (vec!["any".into()], false) } else { (r.src, r.src_neg) = (vec!["any".into()], false) }
                continue;
            } else if let Some(m) = Self::exclusion(&b) {
                r.flag("verify", m);
            }
            if !b.oublis.is_empty() {
                r.flag("info", format!("Élément sans effet à l'origine, laissé de côté : {}.", b.oublis.join(", ")));
            }
            if !b.inconnus.is_empty() {
                if r.pass {
                    r.flag("verify", format!("Élément non trouvé, laissé de côté : {}.", b.inconnus.join(", ")));
                } else {
                    noms.push(self.illisible(&b.inconnus.join(", ")));
                }
            }
            if !b.mobiles.is_empty() {
                let quoi = b.mobiles.join(", ");
                if b.neg {
                    r.flag("manual", format!("Adresse du pare-feu non fixe ({quoi}) : son exclusion n'est pas reprise."));
                } else if !r.pass {
                    noms.extend(b.mobiles);
                } else if noms.is_empty() {
                    noms.extend(b.mobiles);
                    r.flag("manual", format!("Trafic {} le pare-feu lui-même ({quoi}), dont l'adresse n'est pas fixe : à régler avec allowaccess ou une local-in-policy.", if dst { "vers" } else { "depuis" }));
                    r.vide = true;
                } else {
                    r.flag("verify", format!("Adresse du pare-feu non fixe ({quoi}) : retirée, le reste de la règle est gardé."));
                }
                if noms.is_empty() {
                    noms.push("any".into());
                }
            }
            let neg = b.neg && noms != ["any"];
            if dst { (r.dst, r.dst_neg) = (noms, neg) } else { (r.src, r.src_neg) = (noms, neg) }
        }
    }
    /// Conditions sans équivalent dans le modèle : jamais oubliées en silence.
    fn conditions(&self, r: &mut Regle, n: &Noeud) {
        let v = |k: &str| dit(n.t(k));
        for (k, l) in [("os", "système du poste"), ("tagged", "marque de paquet"), ("dscp", "champ DSCP"), ("tos", "champ DSCP"), ("vlanprio", "priorité de VLAN"), ("prio", "priorité de VLAN"), ("received-on", "interface de réception"), ("divert-to", "détournement vers un service")] {
            if !v(k).is_empty() && v(k) != "any" {
                r.flag("manual", format!("Critère non repris : {l} ({}{}).", if k == "tagged" && self.vrai(n, "nottagged") || k == "received-on" && self.vrai(n, "received-on-not") { "sauf " } else { "" }, v(k)));
            }
        }
        let drapeaux = [v("tcpflags1"), v("tcpflags2")];
        if drapeaux.iter().any(|x| !x.is_empty()) && !(drapeaux[0] == "syn" && matches!(drapeaux[1].as_str(), "syn,ack" | "ack,syn")) {
            r.flag("manual", format!("Critère non repris : drapeaux TCP ({} parmi {}).", drapeaux[0], drapeaux[1]));
        }
        let s = v("sched");
        if !s.is_empty() && s != "none" {
            if self.plannings.contains(n.t("sched")) || self.opn {
                r.flag("manual", format!("Planning « {s} » à recréer."));
                r.critere("schedule", true, vec![self.ir.valeur('h', n.t("sched"))], format!("horaire {s}"));
            } else {
                r.flag("info", format!("Planning « {s} » absent de la sauvegarde : pfSense tenait la règle pour toujours active."));
            }
        }
        let limites: Vec<&str> = ["max", "max-src-nodes", "max-src-conn", "max-src-states", "max-src-conn-rate", "max-pkt-rate-number", "statetimeout", "overload"].into_iter().filter(|k| !v(k).is_empty()).collect();
        let permet = r.pass;
        if !limites.is_empty() {
            for k in limites.iter().filter(|_| permet) {
                r.critere(k, false, vec![empreinte(v(k))], format!("limite {k} {}", v(k)));
            }
            r.flag("verify", format!("Limites de connexions non reprises ({}) : à refaire avec une politique DoS ou un traffic shaper.", limites.join(", ")));
        }
        let etat = v("statetype");
        if etat.starts_with("none") {
            r.flag("verify", "Règle sans suivi d'état : un FortiGate suit toujours les sessions, et laisse donc passer les réponses.");
        } else if etat.starts_with("sloppy") || etat.starts_with("synproxy") {
            r.flag("info", format!("Suivi d'état particulier non repris ({etat})."));
        }
        if ["dnpipe", "ackqueue", "defaultqueue", "shaper1"].iter().any(|k| !v(k).is_empty()) {
            r.flag("info", "QoS non reprise.");
        }
        if !v("tag").is_empty() {
            r.flag("verify", format!("Marque posée sur les paquets non reprise ({}) : d'autres réglages pouvaient en dépendre.", v("tag")));
        }
    }

    /* ---------- NAT entrant ---------- */

    /// Vrai si une partie de ces adresses n'est pas connue : liste téléchargée, nom DNS, exclusions.
    fn floue(&self, noms: &[String]) -> bool {
        let c = Resolveur::new(&self.ir).cote(noms, false);
        c.missing || !c.op.is_empty()
    }
    /// Destination d'une exception de redirection, et sa négation. Dès qu'une partie est illisible, elle vaut pour tout,
    /// sauf l'adresse non fixe du pare-feu, seule : ce n'est pas celle d'une autre redirection.
    fn exemptee(&self, b: Bout) -> (Vec<String>, bool) {
        if b.noms.is_empty() && !b.mobiles.is_empty() && b.inconnus.is_empty() && !b.creuse {
            return (b.mobiles, b.neg);
        }
        if b.noms.is_empty() || !b.mobiles.is_empty() || !b.inconnus.is_empty() || b.creuse || self.floue(&b.noms) {
            return (vec!["any".into()], false);
        }
        (b.noms, b.neg)
    }
    /// Redirections et NAT un pour un, dans l'ordre d'évaluation, plus les règles qu'OPNsense crée pour elles.
    fn redirections(&mut self) -> (Vec<Fwd>, Vec<Lue>) {
        let x = self.x;
        let (mut o, mut regles): (Vec<Fwd>, Vec<Lue>) = (vec![], vec![]);
        let mut sans: Vec<Exemption> = vec![];
        let mut l: Vec<(usize, &Noeud)> = x.chemin("nat/rule").into_iter().enumerate().collect();
        if self.opn {
            l.sort_by_key(|(_, n)| num(n.t("sequence")).unwrap_or(0));
        }
        let mut reflexion = vec![];
        for (k, n) in l {
            let id = format!("NAT{}", k + 1);
            let com = clean(n.t("descr"));
            let lieu = format!("Redirection {id}{}", if com.is_empty() { String::new() } else { format!(" « {com} »") });
            if n.t("ipprotocol") == "inet6" {
                self.v6.push(lieu.to_lowercase());
                continue;
            }
            let on = !self.vrai(n, "disabled");
            let cle = if n.t("interface").is_empty() && !self.opn { "wan" } else { n.t("interface") };
            let (s, d) = (self.champ(n.enfant("source")), self.champ(n.enfant("destination")));
            let lu = (|| -> Result<_, Refus> {
                let (sif, vpn, _) = self.ifs(cle)?;
                if sif.is_empty() && !vpn.is_empty() {
                    return echec(Sorte::SansEffet, format!("elle vise le trafic d'un VPN ({}), non repris", vpn.join(", ")));
                }
                if !self.filtre_vti && !sif.is_empty() && sif.iter().all(|i| self.est_vti(i)) {
                    return echec(Sorte::SansEffet, "elle est posée sur un tunnel IPsec routé, où pf n'agit pas avec ce réglage");
                }
                Ok((sif, self.bout_sur(if s.0.is_empty() { "any" } else { &s.0 }, s.1)?, self.bout_sur(&d.0, d.1)?, Self::protocoles(n.t("protocol")).or_else(|m| echec(Sorte::Inconnu, m))?, self.ports_de(&s.2)?, self.ports_de(&d.2)?))
            })();
            let (sif, src, dst, ps, sport, ports) = match lu {
                Ok(x) => x,
                Err(e) => {
                    // Une exception illisible vaut pour tout ce qui n'a pas pu être lu.
                    if on && self.vrai(n, "nordr") && e.sorte != Sorte::SansEffet {
                        let sif = self.ifs(cle).map_or(vec![], |x| x.0);
                        let (ext, neg) = self.bout_sur(&d.0, d.1).map_or((vec!["any".into()], false), |b| self.exemptee(b));
                        let at = Self::protocoles(n.t("protocol")).ok().zip(self.ports_de(&d.2).ok()).and_then(|(ps, ports)| atomes_publics(&ps, &ports));
                        sans.push((sif, ext, neg, at));
                    }
                    self.ir.point(if on { "manual" } else { "info" }, lieu, format!("Non reprise : {}.", e.msg));
                    continue;
                }
            };
            let mut flags = vec![];
            if sport.is_some() {
                marque(&mut flags, "manual", "Limitée à un port source, ce qu'une VIP ne sait pas faire.");
            }
            if !src.mobiles.is_empty() {
                marque(&mut flags, "manual", "Limitée à une adresse non fixe du pare-feu.");
            }
            let publics = atomes_publics(&ps, &ports);
            for m in src.inconnus.iter().chain(&dst.inconnus) {
                marque(&mut flags, "verify", format!("Élément non trouvé, laissé de côté : {m}."));
            }
            for m in [&src, &dst].into_iter().filter_map(Self::exclusion) {
                marque(&mut flags, "verify", m);
            }
            // Une exception ne rétrécit pas : elle écarte les redirections qu'elle recoupe.
            if self.vrai(n, "nordr") {
                if on {
                    self.ir.point("verify", lieu, "Exception de redirection : un FortiGate n'en a pas. Les redirections qui la recoupent ne sont pas converties.");
                    let (ext, neg) = self.exemptee(dst);
                    sans.push((sif, ext, neg, publics));
                }
                continue;
            }
            let mobile = dst.noms.is_empty();
            let ext = if mobile { dst.mobiles.clone() } else { dst.noms.clone() };
            // Ports internes : même rang et même étendue que les ports publics.
            let lp = n.t("local-port");
            let loc = match self.ports_de(lp) {
                Ok(None) => publics.clone(),
                Ok(Some(l)) if lp == d.2 || ports.as_ref() == Some(&l) => publics.clone(),
                Ok(Some(l)) if ports.as_ref().is_some_and(|p| p.len() == 1) && !l.is_empty() => {
                    let p = ports.as_ref().unwrap()[0];
                    if l.len() > 1 || l[0].0 + p.1 - p.0 > 65535 {
                        marque(&mut flags, "manual", "Ports internes sans correspondance simple avec les ports publics.");
                    }
                    publics.as_ref().map(|v| v.iter().map(|a| Atom::new(a.p, l[0].0, (l[0].0 + a.b - a.a).min(65535))).collect())
                }
                _ => {
                    marque(&mut flags, "manual", "Ports internes sans correspondance simple avec les ports publics.");
                    publics.clone()
                }
            };
            let t = self.adresse(n.t("target"));
            let cible = match t {
                Cible::Objet(c) => c,
                Cible::Absente(m) | Cible::Vide(m) | Cible::Eteinte(m) => {
                    self.ir.point(if on { "manual" } else { "info" }, lieu, format!("Non reprise : cible introuvable, {m}."));
                    continue;
                }
                Cible::Autre => {
                    self.v6.push(lieu.to_lowercase());
                    continue;
                }
                Cible::Mobile(c) => c,
                Cible::Tout => {
                    self.ir.point("manual", lieu, "Non reprise : aucune cible.");
                    continue;
                }
            };
            let recoupe = |p: &Self, si: &[String], de: &[String], neg: bool, at: &Option<Vec<Atom>>| {
                let r = Resolveur::new(&p.ir);
                if_over(si, &sif) && overlaps(&r.cote(de, neg), &r.cote(&ext, dst.neg)) && s_over(at.as_deref(), publics.as_deref())
            };
            // Destination au contenu illisible : toute exception posée sur les mêmes ports peut la toucher.
            let floue = !mobile && self.floue(&ext);
            if on && sans.iter().any(|(a, b, c, e)| recoupe(self, a, b, *c, e) || (floue && if_over(a, &sif) && s_over(e.as_deref(), publics.as_deref()))) {
                marque(&mut flags, "manual", "Une exception de redirection placée avant en retire une partie.");
            }
            if on {
                // Une redirection placée avant l'emporte sur les mêmes flux.
                let mut morte = false;
                for f in o.iter().filter(|f| f.on) {
                    if recoupe(self, &f.sif, &f.ext, f.ext_neg, &f.pub_) {
                        let r = Resolveur::new(&self.ir);
                        let entier = !f.mobile && if_cov(&f.sif, &sif) && covers(&r.cote(&f.ext, f.ext_neg), &r.cote(&ext, dst.neg)) && s_cov(f.pub_.as_deref(), publics.as_deref()) && r.cote(&f.src, f.src_neg).all;
                        morte |= entier;
                        if !entier && overlaps(&r.cote(&f.src, f.src_neg), &r.cote(&src.noms, src.neg)) {
                            marque(&mut flags, "manual", format!("La redirection {} placée avant en prend une partie.", f.id));
                        }
                    }
                }
                if morte {
                    self.ir.point("info", lieu, "Jamais atteinte : une redirection placée avant prend tous ses flux. Non écrite.");
                    continue;
                }
            }
            let refl = n.t("natreflection");
            let coupee = if self.opn { self.un("opnsense/firewall/filter/settings/nat/reflection_dnat").map_or_else(|| self.un("system").is_some_and(|s| self.vrai(s, "disablenatreflection")), |x| x.texte.trim() == "0") } else { self.un("system").is_some_and(|s| s.a("disablenatreflection")) };
            if on && (matches!(refl, "enable" | "purenat") || (refl.is_empty() && !coupee)) {
                reflexion.push(id.clone());
            }
            if !n.t("poolopts").is_empty() {
                marque(&mut flags, "info", "Mode de partage entre plusieurs cibles non repris.");
            }
            let (passe, auto) = if self.opn { (n.t("pass") == "pass" || n.t("associated-rule-id") == "pass", n.t("pass") == "rule") } else { (n.t("associated-rule-id") == "pass", false) };
            let log = self.vrai(n, "log");
            if auto {
                // OPNsense place cette règle à la toute fin.
                let svc = loc.as_ref().map_or(vec!["any".to_string()], |a| self.services(a, ""));
                let r = Regle { id: format!("{id}R"), name: tronque(&com, 60), comment: com.clone(), on, src: src.noms.clone(), src_neg: src.neg, dst: vec![cible.clone()], svc, sif: sif.clone(), log, ..Default::default() };
                regles.push(Lue { r, prio: 500_000, quick: true, entre: true, sort: false, liee: true, six: false });
            }
            // Plusieurs adresses publiques vers une même cible : une redirection chacune.
            let r = Resolveur::new(&self.ir);
            let c = r.cote(&ext, dst.neg);
            let une_cible = r.un(&cible).iv.iter().map(|v| v.1 - v.0 + 1).sum::<i64>() == 1;
            let eclate = !mobile && !dst.neg && !c.all && !c.missing && c.op.is_empty() && une_cible && c.iv.iter().map(|v| v.1 - v.0 + 1).sum::<i64>() <= 32 && c.iv.iter().any(|v| c.iv.len() > 1 || v.1 > v.0);
            let exts: Vec<Vec<String>> = if eclate { c.iv.iter().flat_map(|v| v.0..=v.1).map(|a| vec![self.ir.nouvelle_addr(&n2ip(a), a, a)]).collect() } else { vec![ext] };
            for (j, ext) in exts.into_iter().enumerate() {
                let id = if j == 0 { id.clone() } else { format!("{id}.{}", j + 1) };
                o.push(Fwd { id, nom: com.clone(), on, sif: sif.clone(), src: if src.noms.is_empty() { vec!["any".into()] } else { src.noms.clone() }, src_neg: src.neg, ext, ext_neg: dst.neg, pub_: publics.clone(), loc: loc.clone(), cible: cible.clone(), passe, un_pour_un: false, mobile, flags: flags.clone(), log, comment: com.clone() });
            }
        }
        if !reflexion.is_empty() {
            self.ir.point("verify", "Redirections", format!("Accès aux serveurs par leur adresse publique depuis l'intérieur (réflexion NAT), non repris : {}. À refaire au besoin : passer « extintf » de la VIP à « any », ajouter l'interface interne à son « srcintf-filter », puis une politique depuis cette interface.", premiers(&reflexion, 10)));
        }
        self.un_pour_un(&mut o);
        (o, regles)
    }
    fn un_pour_un(&mut self, o: &mut Vec<Fwd>) {
        let x = self.x;
        let mut l: Vec<(bool, &Noeud)> = vec![];
        if self.opn {
            let mut m = x.chemin("opnsense/firewall/filter/onetoone/rule");
            m.sort_by_key(|n| num(n.t("sequence")).unwrap_or(0));
            l.extend(m.into_iter().map(|n| (true, n)));
        }
        l.extend(x.chemin("nat/onetoone").into_iter().map(|n| (false, n)));
        let mut exemptes = false;
        for (k, (mvc, n)) in l.into_iter().enumerate() {
            let id = format!("1:1-{}", k + 1);
            let com = clean(n.t(if mvc { "description" } else { "descr" }));
            let lieu = format!("NAT {id}{}", if com.is_empty() { String::new() } else { format!(" « {com} »") });
            let on = if mvc { !n.a("enabled") || self.vrai(n, "enabled") } else { !self.vrai(n, "disabled") };
            if n.t("ipprotocol") == "inet6" || est_v6(n.t("external")) {
                self.v6.push(lieu);
                continue;
            }
            if self.vrai(n, "nobinat") {
                exemptes |= on;
                self.ir.point(if on { "manual" } else { "info" }, lieu, "Exception au NAT un pour un, sans équivalent : les NAT un pour un qui suivent ne sont pas convertis.");
                continue;
            }
            let (s, d) = if mvc {
                ((n.t("source_net").to_string(), self.vrai(n, "source_not"), String::new()), (n.t("destination_net").to_string(), self.vrai(n, "destination_not"), String::new()))
            } else {
                (self.champ(n.enfant("source")), self.champ(n.enfant("destination")))
            };
            let cle = if n.t("interface").is_empty() { "wan" } else { n.t("interface") };
            let interne = plage(&s.0).or_else(|| self.ir.addr.get(&nom_objet(&s.0)).and_then(Addr::ip)).filter(|_| !s.1);
            let debut = n.t("external").split('/').next().and_then(ip2n);
            let (Ok((sif, ..)), Some(i), Some(a)) = (self.ifs(cle), interne, debut) else {
                self.ir.point(if on { "manual" } else { "info" }, lieu, "Non repris : interface, adresse interne ou adresse externe illisible.");
                continue;
            };
            let large = i.1 - i.0 + 1;
            // L'adresse externe prend la taille du réseau interne.
            let e = a / large * large;
            if span_len(i.0, i.1).is_none() || e + large - 1 > MAX {
                self.ir.point(if on { "manual" } else { "info" }, lieu, "Non repris : l'adresse interne n'est pas un réseau entier.");
                continue;
            }
            let vers = match self.bout_sur(if d.0.is_empty() { "any" } else { &d.0 }, d.1) {
                Ok(b) if b.mobiles.is_empty() => b,
                _ => {
                    self.ir.point(if on { "manual" } else { "info" }, lieu, "Non repris : destination illisible.");
                    continue;
                }
            };
            let ext = self.ir.nouvelle_addr(&nom_plage((e, e + large - 1)), e, e + large - 1);
            let cible = self.ir.nouvelle_addr(&nom_plage(i), i.0, i.1);
            let mut flags = vec![];
            if exemptes {
                marque(&mut flags, "manual", "Une exception au NAT un pour un, placée avant, peut en retirer une partie.");
            }
            if let Some(m) = Self::exclusion(&vers) {
                marque(&mut flags, "verify", m);
            }
            if large > 1 {
                marque(&mut flags, "verify", "NAT un pour un d'un réseau entier : en sortie, vérifier que chaque machine garde bien son adresse.");
            }
            let seulement_sortie = mvc && n.t("type") == "nat";
            // La sortie passe avant le NAT sortant ordinaire.
            self.ir.nats.push(Regle { id: id.clone(), name: com.clone(), comment: com.clone(), on, src: vec![cible.clone()], dst: vers.noms.clone(), dst_neg: vers.neg, dif: sif.clone(), to_src: Some(ext.clone()), flags: flags.clone(), ..Default::default() });
            if seulement_sortie {
                continue;
            }
            o.push(Fwd { id, nom: com.clone(), on, sif, src: vers.noms, src_neg: vers.neg, ext: vec![ext], ext_neg: false, pub_: None, loc: None, cible, passe: false, un_pour_un: true, mobile: false, flags, log: false, comment: com });
        }
    }

    /* ---------- ordre des règles, et passage avant NAT ---------- */

    /// Source commune à une règle et à une redirection. Le booléen dit qu'elle n'a pas pu être calculée.
    fn source_commune(&mut self, r: &Regle, f: &Fwd) -> Option<(Vec<String>, bool, bool)> {
        let (cr, cf) = {
            let z = Resolveur::new(&self.ir);
            (z.cote(&r.src, r.src_neg), z.cote(&f.src, f.src_neg))
        };
        if cf.all || (!cr.missing && !cf.missing && covers(&cf, &cr)) {
            return Some((r.src.clone(), r.src_neg, false));
        }
        if cr.all || (!cr.missing && !cf.missing && covers(&cr, &cf)) {
            return Some((f.src.clone(), f.src_neg, false));
        }
        if cr.missing || cf.missing || !cr.op.is_empty() || !cf.op.is_empty() {
            return Some((f.src.clone(), f.src_neg, true));
        }
        let iv = inter(&cr.iv, &cf.iv);
        if iv.is_empty() {
            return None;
        }
        Some((iv.into_iter().map(|v| self.ir.nouvelle_addr(&nom_plage(v), v.0, v.1)).collect(), false, false))
    }
    /// La règle vue avant NAT pour les flux d'une redirection. `None` : elle ne les concerne pas.
    fn avant_nat(&mut self, r: &Regle, f: &Fwd) -> Option<Regle> {
        let sif = sif_commun(&r.sif, &f.sif)?;
        let (cd, ct, sr) = {
            let z = Resolveur::new(&self.ir);
            (z.cote(&r.dst, r.dst_neg), z.un(&f.cible), z.svcs(&r.svc).map(|a| a.to_vec()))
        };
        let illisible = r.svc.iter().any(|n| self.ir.svc.get(n).is_some_and(|s| s.why.is_some()));
        if !cd.missing && !overlaps(&cd, &ct) {
            return None;
        }
        let svc = match (&sr, &f.loc, &f.pub_) {
            _ if illisible => r.svc.clone(),
            (None, _, None) => vec!["any".into()],
            (None, _, Some(p)) => self.services(p, ""),
            (Some(_), _, None) | (Some(_), None, _) => r.svc.clone(),
            (Some(a), Some(l), Some(p)) => {
                // Partie autorisée des ports internes, ramenée aux ports publics.
                let v: Vec<Atom> = l.iter().zip(p).flat_map(|(l, p)| commun(std::slice::from_ref(l), a).into_iter().map(|x| Atom::new(p.p, x.a - l.a + p.a, x.b - l.a + p.a)).collect::<Vec<_>>()).collect();
                if v.is_empty() {
                    return None;
                }
                self.services(&v, "")
            }
        };
        let (src, src_neg, flou) = self.source_commune(r, f)?;
        let mut o = Regle { sif, src, src_neg, dst: f.ext.clone(), dst_neg: f.ext_neg, svc, lien: crate::modele::Lien::Vip(f.id.clone()), ..r.clone() };
        if flou {
            o.flag("manual", "La source de la règle et celle de la redirection ne se comparent pas ici : seule celle de la redirection est gardée.");
        }
        if r.pass && !r.dif.is_empty() {
            o.flag("manual", format!("Sa passerelle imposée détournait le flux de {} de son serveur.", f.id));
            o.vide = true;
        }
        if cd.missing || !covers(&cd, &ct) {
            o.flag("manual", format!("Elle ne visait qu'une partie de la cible de {}, ou une cible illisible.", f.id));
            o.vide = true;
        }
        if f.mobile {
            o.flag("manual", format!("Serveur publié sur une adresse non fixe ({}) : donner l'adresse de l'interface dans le tableau, ou créer la VIP à la main.", f.ext.join(", ")));
            o.vide = true;
        } else {
            o.flag("info", format!("Vise l'adresse publique de {} : pf filtrait après la redirection.", f.id));
        }
        Some(o)
    }

    fn ordonner(&mut self, mut lues: Vec<Lue>, fwds: Vec<Fwd>) {
        lues.sort_by_key(|l| l.prio);
        let mut sortie: Vec<Regle> = vec![];
        // Sorties : pf laisse tout sortir par défaut, seuls les blocages comptent.
        for (k, l) in lues.iter().enumerate().filter(|(_, l)| l.sort) {
            if l.r.pass {
                if !l.entre {
                    self.omettre(&l.r.id, format!("autorise en sortie ({}), ce que pf fait déjà par défaut", if l.r.name.is_empty() { "sans nom" } else { &l.r.name }));
                }
                continue;
            }
            let mut r = Regle { sif: vec![], dif: l.r.sif.clone(), ..l.r.clone() };
            let gagne = {
                let z = Resolveur::new(&self.ir);
                let cote = |x: &Regle| (z.cote(&x.src, x.src_neg), z.cote(&x.dst, x.dst_neg), z.svcs(&x.svc));
                let (s, d, v) = cote(&r);
                lues.iter().enumerate().any(|(j, y)| {
                    // En sortie, qui l'emporte : la première « quick », sinon la dernière.
                    let devant = if l.quick { y.quick && j < k } else { y.quick || j > k };
                    let (ys, yd, yv) = cote(&y.r);
                    y.sort && y.r.pass && y.r.on && devant && if_over(&y.r.sif, &l.r.sif) && (ys.missing || s.missing || overlaps(&ys, &s)) && (yd.missing || d.missing || overlaps(&yd, &d)) && s_over(sl(&yv), sl(&v))
                })
            };
            if gagne {
                r.flag("manual", "Blocage en sortie qu'une autre règle lève en partie : ce partage n'est pas repris.");
            }
            let propre = r.src.iter().any(|n| n == "Firewall_all" || self.ir.addr.get(n).is_some_and(|a| a.fw));
            if propre {
                r.flag("manual", "Blocage en sortie d'une adresse du pare-feu : à l'origine il voyait aussi le trafic déjà traduit par le NAT.");
            } else if r.src != ["any"] {
                r.flag("verify", "Blocage en sortie limité à une source : à l'origine il voyait l'adresse déjà traduite par le NAT, ici l'adresse d'avant.");
            }
            for f in fwds.iter().filter(|f| f.on && !f.mobile) {
                if let Some(x) = self.avant_nat(&r, f) {
                    sortie.push(x);
                }
            }
            sortie.push(r);
        }
        // Redirections qui passent sans filtrage.
        for f in fwds.iter().filter(|f| f.passe) {
            let svc = f.pub_.as_ref().map_or(vec!["any".to_string()], |a| self.services(a, ""));
            let mut r = Regle { id: f.id.clone(), name: f.nom.clone(), comment: f.comment.clone(), on: f.on, src: f.src.clone(), src_neg: f.src_neg, dst: f.ext.clone(), dst_neg: f.ext_neg, svc, sif: f.sif.clone(), log: f.log, lien: crate::modele::Lien::Vip(f.id.clone()), ..Default::default() };
            r.flag("info", "Redirection en « pass » : elle n'avait pas besoin de règle de filtrage.");
            if f.mobile {
                r.flag("manual", format!("Serveur publié sur une adresse non fixe ({}) : donner l'adresse de l'interface dans le tableau, ou créer la VIP à la main.", f.ext.join(", ")));
                r.vide = true;
            }
            sortie.push(r);
        }
        let expose: Vec<String> = uniq(lues.iter().filter(|l| l.entre && l.r.pass && l.r.on).flat_map(|l| if l.r.sif.is_empty() { self.actives() } else { l.r.sif.clone() }).collect::<Vec<_>>());
        sortie.extend(self.automatiques(&expose));

        // En entrée : les « quick » dans l'ordre, puis les autres à l'envers, car la dernière l'emporte.
        let (rapides, lentes): (Vec<Lue>, Vec<Lue>) = lues.into_iter().filter(|l| l.entre).partition(|l| l.quick);
        let ordre: Vec<Lue> = rapides.into_iter().chain(lentes.into_iter().rev()).collect();
        let mut fins = vec![];
        for f in fwds.iter().filter(|f| f.on) {
            let mut vues = 0;
            for l in ordre.iter() {
                if let Some(x) = self.avant_nat(&l.r, f) {
                    vues += usize::from(x.on && x.pass);
                    sortie.push(x);
                }
            }
            if vues == 0 && !f.passe {
                self.ir.point("info", format!("Redirection {}", f.id), "Aucune règle ne l'autorisait : elle reste sans politique.");
            }
            // Sans ce blocage, une règle vers l'adresse publique laisserait passer ce que pf jetait après redirection.
            let z = Resolveur::new(&self.ir);
            let (fs, fd) = (z.cote(&f.src, f.src_neg), z.cote(&f.ext, f.ext_neg));
            let rattrape = !f.mobile && !f.passe && ordre.iter().any(|l| {
                let r = &l.r;
                let (s, d) = (z.cote(&r.src, r.src_neg), z.cote(&r.dst, r.dst_neg));
                !l.liee && r.on && r.pass && !r.vide && if_over(&r.sif, &f.sif) && (d.missing || overlaps(&d, &fd)) && (s.missing || overlaps(&s, &fs)) && s_over(sl(&z.svcs(&r.svc)), f.pub_.as_deref())
            });
            if rattrape {
                fins.push(sortie.len());
                let svc = f.pub_.as_ref().map_or(vec!["any".to_string()], |a| self.services(a, ""));
                let mut r = Regle { id: format!("{}F", f.id), name: format!("Fin {}", f.id), comment: "Fin de la redirection : le reste était refusé".into(), pass: false, src: f.src.clone(), src_neg: f.src_neg, dst: f.ext.clone(), dst_neg: f.ext_neg, svc, sif: f.sif.clone(), lien: crate::modele::Lien::Vip(f.id.clone()), ..Default::default() };
                r.flag("info", format!("Ajoutée : pf redirigeait ces flux avant de filtrer, une règle plus bas vers l'adresse publique ne doit pas les reprendre ({}).", f.id));
                sortie.push(r);
            }
        }
        let mut reste: Vec<Regle> = vec![];
        for l in ordre {
            let sert = l.liee && fwds.iter().any(|f| (f.on || !l.r.on) && sortie.iter().any(|x| x.id == l.r.id && x.dst == f.ext));
            if sert {
                continue;
            }
            reste.push(l.r);
        }
        // Un flux envoyé vers une passerelle n'allait nulle part ailleurs, même si une règle plus bas le permet.
        for (k, r) in reste.iter().enumerate() {
            sortie.push(r.clone());
            if !(r.on && r.pass && !r.vide && !r.dif.is_empty()) || manuel(&r.flags) {
                continue;
            }
            let z = Resolveur::new(&self.ir);
            let (s, d, v) = (z.cote(&r.src, r.src_neg), z.cote(&r.dst, r.dst_neg), z.svcs(&r.svc));
            let suite = reste[k + 1..].iter().any(|y| {
                let (ys, yd) = (z.cote(&y.src, y.src_neg), z.cote(&y.dst, y.dst_neg));
                y.on && y.pass && !y.vide && if_over(&y.sif, &r.sif) && (ys.missing || overlaps(&ys, &s)) && (yd.missing || overlaps(&yd, &d)) && s_over(sl(&z.svcs(&y.svc)), sl(&v))
            });
            if suite {
                let mut b = Regle { id: format!("{}G", r.id), name: format!("Fin {}", r.id), comment: "Fin de la règle à passerelle imposée".into(), pass: false, src: r.src.clone(), src_neg: r.src_neg, dst: r.dst.clone(), dst_neg: r.dst_neg, svc: r.svc.clone(), sif: r.sif.clone(), ..Default::default() };
                b.flag("info", format!("Ajoutée : la règle {} envoyait tout ce flux vers sa passerelle, une règle plus bas ne doit pas l'ouvrir ailleurs.", r.id));
                sortie.push(b);
            }
        }
        // Le NAT entrant d'abord, comme pf.
        let mut nats: Vec<Regle> = vec![];
        for f in fwds {
            let svc = f.pub_.as_ref().map_or(vec!["any".to_string()], |a| self.services(a, ""));
            let port = match (&f.pub_, &f.loc) {
                (Some(p), Some(l)) if p != l => Some(self.service(&format!("ports_{}", f.id), l.clone())),
                _ => None,
            };
            let mut n = Regle { id: f.id, name: f.nom, comment: f.comment, on: f.on, sif: f.sif, src: f.src, src_neg: f.src_neg, dst: f.ext, dst_neg: f.ext_neg, svc, to_dst: Some(f.cible), to_dst_port: port, flags: f.flags, ..Default::default() };
            if f.mobile {
                n.flag("manual", "Adresse publique non fixe.");
            }
            if f.un_pour_un {
                n.flag("info", "NAT un pour un.");
            }
            nats.push(n);
        }
        nats.append(&mut self.ir.nats);
        self.ir.nats = nats;
        self.ir.rules = sortie;
    }

    /// Règles que le système ajoute lui-même et qui changent le trafic traversant ou l'administration.
    fn automatiques(&mut self, exposees: &[String]) -> Vec<Regle> {
        let x = self.x;
        let mut o = vec![];
        let prives: &[&str] = if self.opn { &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"] } else { &["10.0.0.0/8", "127.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] };
        for i in x.enfant("interfaces").map_or(&[][..], |l| &l.enfants) {
            let Some(n) = self.noms.get(&i.nom).filter(|n| !self.eteintes.contains(&i.nom) && (self.filtre_vti || self.filtre_doute || !self.est_vti(n))).cloned() else { continue };
            if self.vrai(i, "blockpriv") {
                let src = prives.iter().filter_map(|c| plage(c)).map(|v| self.ir.nouvelle_addr(&nom_plage(v), v.0, v.1)).collect();
                o.push(Regle { id: format!("auto-prives-{}", i.nom), name: format!("Reseaux prives {n}"), comment: "Règle automatique : bloquer les réseaux privés".into(), pass: false, src, sif: vec![n.clone()], ..Default::default() });
            }
            if self.vrai(i, "blockbogons") {
                if exposees.contains(&n) {
                    let b = "bogons".to_string();
                    self.ir.addr.set(&b, Addr::new(&b, Genre::Bad("liste téléchargée, absente de la sauvegarde".into()), ""));
                    o.push(Regle { id: format!("auto-bogons-{}", i.nom), name: format!("Bogons {n}"), comment: "Règle automatique : bloquer les adresses non attribuées".into(), pass: false, src: vec![b], sif: vec![n], ..Default::default() });
                } else {
                    self.ir.point("info", format!("Interface {n}"), "Blocage des adresses non attribuées (bogons) non repris : aucune règle n'ouvre cette interface.");
                }
            }
        }
        // Accès d'administration gardé ouvert par le système.
        let g = self.un("system/webgui");
        let vide = Noeud::default();
        let g = g.unwrap_or(&vide);
        let reglage = |k: &str| self.un("opnsense/firewall/filter/settings/filter").is_some_and(|f| self.vrai(f, k));
        if g.a("noantilockout") || reglage("no_antilockout") {
            return o;
        }
        let premiere = x.enfant("interfaces").into_iter().flat_map(|l| &l.enfants).map(|i| i.nom.clone()).find(|k| k != "wan" && self.opn && self.noms.contains_key(k) && !self.eteintes.contains(k));
        let cle = ["lan".to_string()].into_iter().find(|k| self.noms.contains_key(k) && !self.eteintes.contains(k)).or(premiere).unwrap_or("wan".into());
        let Some(n) = self.noms.get(&cle).filter(|_| !self.eteintes.contains(&cle)).cloned() else { return o };
        let https = g.t("protocol") == "https";
        let port = num(g.t("port")).unwrap_or(if https { 443 } else { 80 });
        let mut ports = vec![port];
        if https && port != 80 && !g.a("disablehttpredirect") {
            ports.push(80);
        }
        if let Some(s) = self.un("system/ssh").filter(|s| s.a(if self.opn { "enabled" } else { "enable" })) {
            ports.push(num(s.t("port")).unwrap_or(22));
        }
        let f = format!("Firewall_{n}");
        let fixe = self.ir.addr.get(&f).is_some_and(|a| !a.bad());
        if !fixe {
            self.ir.point("info", format!("Interface {n}"), "Accès d'administration automatique sur une adresse non fixe : non repris.");
            return o;
        }
        let a: Vec<Atom> = ports.into_iter().map(|p| Atom::new(6, p, p)).collect();
        let svc = self.services(&a, "");
        o.push(Regle { id: "auto-admin".into(), name: "Administration".into(), comment: "Règle automatique : garder l'accès d'administration".into(), dst: vec![f], svc, sif: vec![n], ..Default::default() });
        o
    }

    /* ---------- NAT sortant, routes, tunnels ---------- */

    fn nat_sortant(&mut self) {
        let x = self.x;
        let mode = self.un("nat/outbound/mode").map_or("", |m| m.texte.trim()).to_string();
        if mode == "disabled" {
            return;
        }
        let mut n = 0;
        if mode == "advanced" || mode == "hybrid" {
            let mut m = if self.opn { x.chemin("opnsense/firewall/filter/snatrules/rule") } else { vec![] };
            m.sort_by_key(|r| num(r.t("sequence")).unwrap_or(0));
            let l: Vec<(bool, &Noeud)> = m.into_iter().map(|r| (true, r)).chain(x.chemin("nat/outbound/rule").into_iter().map(|r| (false, r))).collect();
            for (mvc, r) in l {
                n += 1;
                self.nat_manuel(r, mvc, format!("SNAT{n}"));
            }
        }
        if mode == "advanced" {
            return;
        }
        // Mode automatique : les réseaux des interfaces sans passerelle sortent avec l'adresse du WAN.
        let sources: Vec<String> = {
            let sans = |k: &str| x.enfant("interfaces").and_then(|l| l.enfant(k)).is_some_and(|i| self.vrai(i, "nonat"));
            let cles: HashMap<&String, &String> = self.noms.iter().map(|(k, n)| (n, k)).collect();
            self.ir.ifaces.values().filter(|i| i.ip.is_some() && !self.externes.contains(&i.name) && cles.get(&i.name).is_some_and(|k| !self.eteintes.contains(*k) && !sans(k))).map(|i| format!("Network_{}", i.name)).collect()
        };
        let mut sources = sources;
        for r in self.ir.routes.clone().iter().filter(|r| r.on && r.len > 0 && !r.blackhole && !self.externes.contains(&r.ifc)) {
            if crate::reseau::privee(r.net) {
                let v = (r.net, r.net + taille(r.len) - 1);
                sources.push(self.ir.nouvelle_addr(&nom_plage(v), v.0, v.1));
            }
        }
        // Les réseaux joints par un tunnel routé l'étaient par une route statique.
        for v in self.ir.tunnels.iter().filter(|t| t.routee.is_some() && t.actif()).flat_map(|t| t.portes()).filter(|v| crate::reseau::privee(v.0)).collect::<Vec<_>>() {
            sources.push(self.ir.nouvelle_addr(&nom_plage(v), v.0, v.1));
        }
        if sources.is_empty() || self.externes.is_empty() {
            if self.externes.is_empty() && !self.noms.is_empty() {
                self.ir.point("verify", "NAT sortant", "Mode automatique, mais aucune interface n'a de passerelle dans la sauvegarde : aucun NAT écrit.");
            }
            return;
        }
        let g = "Reseaux_internes_NAT".to_string();
        self.ir.agrp.set(&g, Groupe { members: uniq(sources), comment: "Sources du NAT automatique".into() });
        for w in self.externes.clone() {
            if self.ir.ifaces.get(&w).is_some_and(|i| matches!(&i.genre, TypeIf::Autre(t) if t.contains("OpenVPN") || t.contains("IPsec"))) {
                continue;
            }
            self.ir.nats.push(Regle { id: format!("SNAT-auto-{w}"), name: format!("NAT automatique {w}"), src: vec![g.clone()], dif: vec![w.clone()], to_src: Some(format!("@if:{w}")), ..Default::default() });
        }
    }
    fn nat_manuel(&mut self, n: &Noeud, mvc: bool, id: String) {
        let com = clean(n.t(if mvc { "description" } else { "descr" }));
        let lieu = format!("NAT sortant {id}{}", if com.is_empty() { String::new() } else { format!(" « {com} »") });
        let on = if mvc { !n.a("enabled") || self.vrai(n, "enabled") } else { !self.vrai(n, "disabled") };
        if n.t("ipprotocol") == "inet6" {
            self.v6.push(lieu);
            return;
        }
        let ou_any = |s: &str| if s.is_empty() { "any".to_string() } else { s.to_string() };
        let (s, d, sp, dp) = if mvc {
            ((ou_any(n.t("source_net")), self.vrai(n, "source_not")), (ou_any(n.t("destination_net")), self.vrai(n, "destination_not")), n.t("source_port"), n.t("destination_port"))
        } else {
            let (s, d) = (self.champ(n.enfant("source")), self.champ(n.enfant("destination")));
            ((ou_any(&s.0), s.1), (ou_any(&d.0), d.1), n.t("sourceport"), n.t("dstport"))
        };
        let lu = (|| Ok::<_, String>((self.ifs(n.t("interface"))?, self.bout_sur(&s.0, s.1)?, self.bout_sur(&d.0, d.1)?, Self::protocoles(n.t("protocol"))?, self.ports_de(dp)?, self.ports_de(sp)?)))();
        let ((dif, vpn, _), src, dst, ps, ports, sports) = match lu {
            Ok(x) => x,
            Err(m) => {
                self.ir.point(if on { "manual" } else { "info" }, lieu, format!("Non repris : {}.", m));
                return;
            }
        };
        if dif.is_empty() && !vpn.is_empty() {
            self.ir.point("manual", lieu, format!("Non repris : il vise le trafic d'un VPN ({}).", vpn.join(", ")));
            return;
        }
        if !dif.is_empty() && dif.iter().all(|i| self.est_vti(i)) {
            let agit = on && (self.filtre_vti || self.filtre_doute) && !self.vrai(n, "nonat");
            self.ir.point(if agit { "manual" } else { "info" }, lieu, if agit { "Non repris : NAT sur un tunnel IPsec routé. Le tunnel reste arrêté, car l'autre côté verrait les adresses d'origine." } else { "Non repris : posé sur un tunnel IPsec routé, sans effet à l'origine." });
            for t in self.ir.tunnels.iter_mut().filter(|t| agit && dif.contains(&t.nom)) {
                t.flag("manual", "NAT sur l'interface du tunnel, non repris : le refaire avec une politique avant de l'activer.");
            }
            return;
        }
        let mut r = Regle { id, name: com.clone(), comment: com, on, dif: dif.clone(), keep: self.vrai(n, "nonat"), ..Default::default() };
        // Source ou destination entièrement mobile (le pare-feu lui-même) : son propre trafic, sans politique.
        if (src.noms.is_empty() && !src.neg) || (dst.noms.is_empty() && !dst.neg) {
            self.ir.point("info", lieu, "Concerne le trafic du pare-feu lui-même, dont l'adresse n'est pas fixe : non repris.");
            return;
        }
        if !(src.mobiles.is_empty() && dst.mobiles.is_empty()) {
            r.flag("verify", "Une adresse non fixe du pare-feu y était citée : elle est laissée de côté.");
        }
        for m in src.inconnus.iter().chain(&dst.inconnus) {
            r.flag("verify", format!("Élément non trouvé, laissé de côté : {m}."));
        }
        for m in [&src, &dst].into_iter().filter_map(Self::exclusion) {
            r.flag("verify", m);
        }
        let any = |b: Bout| if b.noms.is_empty() { (vec!["any".to_string()], false) } else { (b.noms, b.neg) };
        (r.src, r.src_neg) = any(src);
        (r.dst, r.dst_neg) = any(dst);
        if ps.is_some() || ports.is_some() {
            let p = ports.unwrap_or(vec![(1, 65535)]);
            let a: Vec<Atom> = ps.unwrap_or(vec![6, 17]).into_iter().flat_map(|q| match q {
                6 | 17 | 132 => p.iter().map(|x| Atom::new(q, x.0, x.1)).collect(),
                q => vec![Atom::new(q, 0, if q == 1 { 255 } else { 65535 })],
            }).collect();
            r.svc = self.services(&a, dp);
        }
        if sports.is_some() {
            r.flag("manual", "Limité à un port source.");
        }
        if !n.t("tagged").is_empty() {
            r.flag("manual", "Limité aux paquets qui portent une marque.");
        }
        if !r.keep {
            if self.vrai(n, "staticnatport") {
                r.flag("verify", "Port source gardé à l'origine : ajouter « fixedport » sur les politiques concernées si l'application l'exige.");
            }
            if !n.t(if mvc { "target_port" } else { "natport" }).is_empty() {
                r.flag("verify", "Port source traduit imposé, non repris.");
            }
            let t = n.t("target");
            let t = if t == "other-subnet" { format!("{}/{}", n.t("targetip"), n.t("targetip_subnet")) } else { t.to_string() };
            let sous = n.t("target_subnet");
            let t = if ip2n(&t).is_some() && !sous.is_empty() { format!("{t}/{sous}") } else { t };
            let propre = t.to_lowercase().strip_suffix("ip").and_then(|k| self.noms.get(k)).cloned();
            r.to_src = match (t.as_str(), dif.as_slice(), propre) {
                (_, _, Some(i)) => Some(format!("@if:{i}")),
                ("", [i], _) => Some(format!("@if:{i}")),
                ("", _, _) => {
                    // L'adresse de chaque interface de sortie : une règle chacune.
                    let l = if dif.is_empty() { self.externes.clone() } else { dif };
                    for i in l {
                        self.ir.nats.push(Regle { dif: vec![i.clone()], to_src: Some(format!("@if:{i}")), ..r.clone() });
                    }
                    return;
                }
                _ => match self.adresse(&t) {
                    Cible::Objet(o) => Some(o),
                    _ => {
                        self.ir.point(if on { "manual" } else { "info" }, lieu, "Non repris : adresse de sortie illisible.");
                        return;
                    }
                },
            };
        }
        self.ir.nats.push(r);
    }

    fn routes(&mut self) {
        let x = self.x;
        let mut gws: Vec<&Noeud> = if self.opn { x.chemin("opnsense/gateways/gateway_item") } else { vec![] };
        if gws.is_empty() {
            gws = x.chemin("gateways/gateway_item");
        }
        gws.retain(|g| g.t("ipprotocol") != "inet6" && !est_v6(g.t("gateway")));
        // Passerelle : adresse, si elle est fixe, et interface.
        let trouve = |p: &Self, n: &str| gws.iter().find(|g| g.t("name") == n).map(|g| (ip2n(g.t("gateway")), p.noms.get(&g.t("interface").to_lowercase()).cloned().unwrap_or_default(), p.vrai(g, "disabled")));
        // « WAN_DHCP » : passerelle reçue, créée par le système sans être écrite.
        let recue = |p: &Self, n: &str| { let b = n.to_lowercase(); ["_dhcp", "_pppoe", "_ppp"].iter().find_map(|s| b.strip_suffix(s)).and_then(|k| p.noms.values().find(|v| v.to_lowercase() == k).cloned()) };
        let mut n = 0;
        for r in x.chemin("staticroutes/route") {
            n += 1;
            let (dest, g) = (r.t("network"), r.t("gateway"));
            if est_v6(dest) {
                self.v6_lu(format!("route {n}"));
                continue;
            }
            let on = !self.vrai(r, "disabled") && (!r.a("enabled") || self.vrai(r, "enabled"));
            let nom = nom_objet(dest);
            let cotes = plage(dest).map(|v| vec![v]).unwrap_or_else(|| if self.ir.agrp.has(&nom) || self.ir.addr.has(&nom) { let c = Resolveur::new(&self.ir).un(&nom); if c.missing || !c.op.is_empty() { vec![] } else { c.iv } } else { vec![] });
            let lieu = format!("Route {}", if dest.is_empty() { n.to_string() } else { dit(dest) });
            if cotes.is_empty() && self.vides.get(dest).is_some_and(|m| m.ends_with("n'a que des adresses IPv6")) {
                self.v6_lu(format!("route {n}"));
                continue;
            }
            if cotes.is_empty() {
                self.ir.point("manual", lieu, "Destination non résolue (alias absent, vide ou par nom DNS).");
                continue;
            }
            let noir = g.starts_with("Null4");
            let (gw, ifc, morte) = match trouve(self, g).or_else(|| recue(self, g).map(|i| (None, i, false))) {
                Some(v) => v,
                None if noir => (None, String::new(), false),
                // La part IPv6 d'un alias mixte : lue à part.
                None if plage(dest).is_none() && x.chemin("gateways/gateway_item").into_iter().chain(x.chemin("opnsense/gateways/gateway_item")).any(|i| i.t("name") == g && six::passerelle6(i)) => {
                    self.v6_lu(format!("route {n}"));
                    continue;
                }
                None => {
                    self.ir.point("manual", lieu, format!("Passerelle « {} » absente ou groupe de passerelles : route à refaire à la main.", dit(g)));
                    continue;
                }
            };
            for (net, len) in cotes.into_iter().flat_map(crate::vpn::reseaux) {
                self.ir.routes.push(Route { on: on && !morte, net, len, gw, ifc: ifc.clone(), comment: clean(r.t("descr")), blackhole: noir, distance: 10 });
            }
        }
        // Route par défaut.
        let voulue = self.un("gateways/defaultgw4").map_or("", |g| g.texte.trim()).to_string();
        let choisie: Option<String> = if self.opn {
            let mut l: Vec<&&Noeud> = gws.iter().filter(|g| !self.vrai(g, "disabled") && !self.vrai(g, "force_down")).collect();
            l.sort_by_key(|g| (!self.vrai(g, "defaultgw"), num(g.t("priority")).unwrap_or(255)));
            l.first().map(|g| g.t("name").to_string())
        } else if !voulue.is_empty() {
            Some(voulue.clone())
        } else {
            gws.iter().find(|g| !g.a("disabled") && g.a("defaultgw")).or(if gws.len() == 1 { gws.first() } else { None }).map(|g| g.t("name").to_string())
        };
        match choisie.as_deref().map(|c| (c, trouve(self, c))) {
            Some((_, Some((Some(gw), ifc, false)))) => {
                self.ir.routes.push(Route { on: true, net: 0, len: 0, gw: Some(gw), ifc, comment: "Passerelle par défaut".into(), blackhole: false, distance: 10 });
                if gws.len() > 1 {
                    self.ir.point("verify", "Route par défaut", "Plusieurs passerelles : seule celle par défaut est écrite, sans bascule de secours.");
                }
            }
            Some((c, None)) if recue(self, c).is_none() => self.ir.point("manual", "Route par défaut", format!("Passerelle « {} » absente ou groupe de passerelles : à refaire à la main.", dit(c))),
            None if gws.len() > 1 => self.ir.point("manual", "Route par défaut", "Plusieurs passerelles sans choix écrit dans la sauvegarde : route par défaut à refaire à la main."),
            None if gws.is_empty() && !self.noms.is_empty() && !self.ir.ifaces.values().any(|i| i.dhcp || i.pppoe.is_some()) => self.ir.point("verify", "Route par défaut", "Aucune passerelle dans la sauvegarde."),
            _ => self.ir.point("info", "Route par défaut", "Reçue de l'opérateur (DHCP ou PPPoE) : rien à écrire."),
        }
    }

    /// Tunnels IPsec, puis réseaux des autres VPN : non repris, rien ne doit partir en clair à leur place.
    fn tunnels(&mut self) {
        let x = self.x;
        let pools = self.ipsec();
        // Réseaux joints par OpenVPN : sans lui, ils partiraient par la route par défaut.
        let mut nets = pools;
        for n in ["openvpn/openvpn-server", "openvpn/openvpn-client"].into_iter().flat_map(|c| x.chemin(c)).chain(x.chemin("opnsense/openvpn/instances/instance")) {
            if self.vrai(n, "disable") || (n.a("enabled") && !self.vrai(n, "enabled")) {
                continue;
            }
            nets.extend(n.t(if n.a("route") { "route" } else { "remote_network" }).split(',').filter_map(|v| plage(v.trim())).filter(|v| *v != (0, MAX)));
        }
        nets.extend(x.chemin("opnsense/wireguard/client/clients/client").into_iter().filter(|c| self.vrai(c, "enabled")).flat_map(|c| c.t("tunneladdress").split(',').filter_map(|v| plage(v.trim()))).filter(|v| *v != (0, MAX)));
        let nets = merge(&nets);
        // Route posée sur une interface de tunnel : sans elle, le flux prendrait la route par défaut.
        let mut par = vec![];
        for r in self.ir.routes.iter_mut().filter(|r| r.on && r.len > 0 && !r.blackhole) {
            if self.vti.contains(&r.ifc) || self.ir.ifaces.get(&r.ifc).is_some_and(|i| matches!(&i.genre, TypeIf::Autre(t) if t.starts_with("Tunnel"))) {
                par.push(format!("{}/{} ({})", n2ip(r.net), r.len, r.ifc));
                (r.blackhole, r.gw, r.ifc) = (true, None, String::new());
                r.comment = "VPN non repris : rien ne doit partir en clair".into();
            }
        }
        if !par.is_empty() {
            self.ir.point("manual", "VPN", format!("Routes par un tunnel non repris : {}. Écrites en « blackhole » pour que rien ne parte en clair, à refaire avec le tunnel.", premiers(&par, 10)));
        }
        for (net, len) in nets.iter().flat_map(|v| crate::vpn::reseaux(*v)) {
            // Un réseau raccordé en direct reste joint en direct.
            if self.ir.routes.iter().any(|r| r.on && (r.net, r.len) == (net, len)) || self.ir.ifaces.values().any(|i| i.ip.is_some_and(|(a, l)| (net_start(a, l), l) == (net, len))) {
                continue;
            }
            self.ir.routes.push(Route { on: true, net, len, gw: None, ifc: String::new(), comment: "VPN non repris : rien ne doit partir en clair".into(), blackhole: true, distance: 10 });
        }
        if !nets.is_empty() {
            self.ir.point("manual", "VPN", format!("Réseaux joints par OpenVPN, WireGuard ou des postes nomades IPsec, non repris : {}. Des routes « blackhole » les bloquent tant que ce VPN n'est pas refait, puis à retirer.", premiers(&nets.iter().map(|v| nom_plage(*v)).collect::<Vec<_>>(), 10)));
        }
    }

    /// Tout ce qui n'est pas repris est nommé.
    fn bilan(&mut self) {
        let x = self.x;
        let src = self.ir.source;
        for (id, m, sans_effet) in std::mem::take(&mut self.omises) {
            if sans_effet {
                self.ir.point("verify", format!("Règle {id}"), format!("Non écrite, car sans effet sur {src} : {m}."));
            } else {
                self.ir.point("manual", format!("Règle {id}"), format!("Autorisation non écrite, faute de la comprendre : {m}. Son flux est coupé."));
            }
        }
        let v6 = uniq(std::mem::take(&mut self.v6));
        if !v6.is_empty() {
            let reste = v6.len().saturating_sub(12);
            self.ir.point("manual", "IPv6", format!("Non repris : {}{}.", premiers(&v6, 12), if reste > 0 { format!(", et {reste} autre(s)") } else { String::new() }));
        }
        let arrete = if self.opn { self.un("opnsense/firewall/filter/settings/filter").is_some_and(|f| self.vrai(f, "disabled")) || self.un("system").is_some_and(|s| self.vrai(s, "disablefilter")) } else { self.un("system").is_some_and(|s| s.a("disablefilter")) };
        if arrete {
            self.ir.point("manual", "Filtrage", format!("Le filtrage et le NAT étaient arrêtés sur {src} : la conf produite, elle, filtre."));
        }
        let detour = if self.opn { self.un("opnsense/firewall/filter/settings/filter").is_some_and(|f| self.vrai(f, "bypass_static_routes")) || self.un("filter").is_some_and(|f| self.vrai(f, "bypassstaticroutes")) } else { self.un("filter").is_some_and(|f| f.a("bypassstaticroutes")) };
        if detour {
            self.ir.point("verify", "Routes statiques", "Trafic entre réseaux routés d'une même interface laissé libre à l'origine : une règle est à ajouter si c'est encore utile.");
        }
        for (c, quoi) in [
            ("dhcpdv6", "Serveurs DHCP IPv6"), ("dhcrelay6", "Relais DHCP IPv6"), ("opnsense/kea/dhcp6/subnets/subnet6", "Serveurs DHCP IPv6"), ("dnsmasq", "Service DNS dnsmasq"), ("unbound", "Service DNS"), ("opnsense/unboundplus", "Service DNS"),
            ("openvpn/openvpn-server", "Serveurs OpenVPN"), ("openvpn/openvpn-client", "Clients OpenVPN"), ("opnsense/openvpn/instances/instance", "Instances OpenVPN"), ("opnsense/wireguard/server/servers/server", "Tunnels WireGuard"),
            ("captiveportal", "Portails captifs"), ("opnsense/captiveportal/zones/zone", "Portails captifs"), ("nat/npt", "Traductions de préfixe IPv6"), ("opnsense/firewall/filter/npt/rule", "Traductions de préfixe IPv6"),
            ("gateways/gateway_group", "Groupes de passerelles"), ("shaper", "QoS"), ("opnsense/trafficshaper", "QoS"), ("schedules/schedule", "Plannings"), ("load_balancer", "Load balancer"), ("installedpackages/package", "Extensions installées"),
            ("opnsense/ids", "Détection d'intrusion"), ("system/user", "Comptes"), ("ca", "Autorités de certification"), ("cert", "Certificats"),
        ] {
            let k = x.chemin(c).iter().filter(|n| !n.enfants.is_empty()).count();
            if k > 0 {
                self.ir.skipped.push((quoi.into(), k));
            }
        }
        // Le reste, section par section : rien d'oublié en silence.
        fn rempli(n: &Noeud) -> bool {
            n.enfants.iter().any(|e| !e.texte.trim().is_empty() || rempli(e))
        }
        const CONNUES: &str = " version lastchange revision theme widgets system interfaces vlans laggs bridges ppps ifgroups virtualip gateways staticroutes aliases nat filter schedules ipsec openvpn dhcpd dhcpdv6 dhcrelay dhcrelay6 dnsmasq unbound captiveportal shaper load_balancer ca cert opnsense \
            firewall swanctl kea unboundplus trafficshaper ids wireguard ";
        let l: Vec<String> = x.enfants.iter().chain(x.chemin("opnsense").into_iter().flat_map(|o| &o.enfants)).filter(|n| !CONNUES.contains(&format!(" {} ", n.nom)) && rempli(n)).map(|n| format!("Section « {} »", clean(&n.nom))).collect();
        uniq(l).into_iter().for_each(|n| self.ir.skipped.push((n, 1)));
        self.ir.point("verify", "Fichier", format!("Lecture de {src} codée d'après son code source public, à confirmer avec un vrai export : relire chaque règle. Les règles posées par le système (DHCP, IPsec, UPnP, extensions) ne sont pas dans la sauvegarde et ne sont pas reprises."));
    }
}

/// `80`, `80:90`, `80-90`, ou un nom connu d'OPNsense.
fn un_port(s: &str) -> Option<(i64, i64)> {
    let (a, b) = s.split_once(['-', ':']).unwrap_or((s, s));
    let un = |t: &str, defaut: i64| {
        let t = t.trim().to_lowercase();
        if t == "any" { Some(defaut) } else { num(&t).or_else(|| PORTS.iter().find(|p| p.0 == t).map(|p| p.1)).filter(|p| (1..=65535).contains(p)) }
    };
    let (a, b) = if num(s).is_none() && PORTS.iter().any(|p| p.0 == s.to_lowercase()) { (s, s) } else { (a, b) };
    let (x, y) = (un(a, 1)?, un(b, 65535)?);
    Some((x.min(y), x.max(y)))
}

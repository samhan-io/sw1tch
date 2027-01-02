//! Modèle commun aux deux constructeurs, et résolution des objets.

use crate::outils::*;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

/// La partie IPv6 du modèle, pour qui utilise la bibliothèque.
pub mod six {
    pub use crate::six::*;
}

pub const PLACE_A: &str = "A_COMPLETER";
pub const PLACE_S: &str = "A_COMPLETER_SVC";
/// Début d'un point du rapport qui annonce un accès ouvert, un blocage perdu ou du trafic en clair : la commande rend alors 2.
pub const RISQUE: &str = "RISQUE : ";

pub fn proto(n: &str) -> Option<i64> {
    Some(match n {
        "icmp" => 1,
        "igmp" => 2,
        "tcp" => 6,
        "udp" => 17,
        "gre" => 47,
        "esp" => 50,
        "ah" => 51,
        "ospf" => 89,
        "vrrp" => 112,
        "sctp" => 132,
        _ => return None,
    })
}
pub fn pname(p: i64) -> Option<&'static str> {
    Some(match p {
        1 => "icmp",
        2 => "igmp",
        6 => "tcp",
        17 => "udp",
        47 => "gre",
        50 => "esp",
        51 => "ah",
        89 => "ospf",
        112 => "vrrp",
        132 => "sctp",
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Atom {
    pub p: i64,
    pub a: i64,
    pub b: i64,
}
impl Atom {
    pub fn new(p: i64, a: i64, b: i64) -> Self {
        Atom { p, a, b }
    }
    pub fn ports(&self) -> String {
        if self.a == self.b { self.a.to_string() } else { format!("{}-{}", self.a, self.b) }
    }
    /// Nom d'objet service : `tcp_443`, `udp_1000-2000`.
    pub fn nom(&self) -> String {
        let p = pname(self.p).map_or(format!("ip{}", self.p), str::to_string);
        if self.b > self.a { format!("{p}_{}-{}", self.a, self.b) } else { format!("{p}_{}", self.a) }
    }
    pub fn avec_ports(&self) -> bool {
        self.p == 6 || self.p == 17
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Genre {
    Ip(i64, i64),
    Fqdn(String),
    /// Objet non convertible, avec la raison.
    Bad(String),
}
#[derive(Clone, Debug)]
pub struct Addr {
    pub name: String,
    pub genre: Genre,
    pub comment: String,
    pub dynamique: bool,
    pub fw: bool,
}
impl Addr {
    pub fn new(name: &str, genre: Genre, comment: &str) -> Self {
        Addr { name: name.into(), genre, comment: comment.into(), dynamique: false, fw: false }
    }
    pub fn ip(&self) -> Option<Iv> {
        if let Genre::Ip(a, b) = self.genre { Some((a, b)) } else { None }
    }
    pub fn bad(&self) -> bool {
        matches!(self.genre, Genre::Bad(_))
    }
}
#[derive(Clone, Debug)]
pub struct Groupe {
    pub members: Vec<String>,
    pub comment: String,
}
/// Seule cause de `Svc::why` où les ports de destination sont justes et complets.
pub const PORT_SOURCE: &str = "port source imposé";
#[derive(Clone, Debug)]
pub struct Svc {
    pub name: String,
    /// `None` : tous les services.
    pub atoms: Option<Vec<Atom>>,
    pub comment: String,
    pub why: Option<String>,
    /// Service usuel, absent de la conf lue.
    pub auto: bool,
}
impl Svc {
    pub fn new(name: &str, atoms: Vec<Atom>, comment: &str) -> Self {
        Svc { name: name.into(), atoms: Some(atoms), comment: comment.into(), why: None, auto: false }
    }
    pub fn vide(&self) -> bool {
        self.atoms.as_ref().is_some_and(|a| a.is_empty())
    }
}
#[derive(Clone, Debug, Default, PartialEq)]
pub enum TypeIf {
    /// Nom vu dans une règle, sans définition dans la conf lue.
    #[default]
    Inconnu,
    Port,
    Vlan,
    Agregat,
    Boucle,
    /// Commutateur FortiGate ou pont Stormshield, avec ses ports dans `membres`.
    Pont,
    /// Modem PPPoE Stormshield, porté par `parent`.
    Modem,
    /// Tunnel IPsec lu dans la conf, écrit dans le fichier VPN.
    Tunnel,
    /// Non repris (pont, wifi…), avec sa nature.
    Autre(String),
}
#[derive(Clone, Debug, Default)]
pub struct Iface {
    pub name: String,
    pub alias: String,
    pub wan: bool,
    pub ip: Option<(i64, i64)>,
    pub to: String,
    pub genre: TypeIf,
    /// VLAN : interface qui le porte, et numéro.
    pub parent: String,
    pub tag: i64,
    /// Agrégat : ports membres et mode (`lacp`, `failover`, `static`, `broadcast`).
    pub membres: Vec<String>,
    pub mode: String,
    pub secondaires: Vec<(i64, i64)>,
    pub dhcp: bool,
    /// Route par défaut demandée au DHCP ou au PPPoE. `None` : la conf lue ne le dit pas.
    pub defaut_recu: Option<bool>,
    pub off: bool,
    pub mtu: Option<i64>,
    /// Une adresse IPv6 existe dans la conf lue : elle n'est pas reprise.
    pub ipv6: bool,
    /// Authentification exigée sur l'interface (portail captif).
    pub portail: bool,
    /// Réglages lus mais non repris, à signaler.
    pub notes: Vec<String>,
    pub comment: String,
    /// Raison qui empêche de la recréer fidèlement.
    pub refus: Option<String>,
    /// Services d'administration ouverts sur l'interface (`https`, `ping`…).
    pub acces: Vec<String>,
    /// Connexion PPPoE, avec le nom de service demandé. Les identifiants ne sont jamais lus.
    pub pppoe: Option<String>,
    /// Serveurs du relais DHCP.
    pub relais: Vec<i64>,
    /// Table de routage isolée (0 : table commune).
    pub vrf: i64,
    /// La conf lue ne dit pas si l'interface est interne ou externe.
    pub cote_absent: bool,
    /// Pont interne dont un port est externe : ses propres réseaux restent internes.
    pub mixte: bool,
    /// Port remplacé par son pont dans les règles et les routes.
    pub dans_pont: bool,
}
impl Iface {
    pub fn a_creer(&self) -> bool {
        matches!(self.genre, TypeIf::Vlan | TypeIf::Agregat | TypeIf::Boucle | TypeIf::Pont | TypeIf::Modem)
    }
    pub fn adressee(&self) -> bool {
        self.ip.is_some() || self.dhcp || self.pppoe.is_some() || !self.secondaires.is_empty()
    }
    pub fn libelle(&self) -> String {
        match &self.genre {
            TypeIf::Inconnu => String::new(),
            TypeIf::Port => "Port".into(),
            TypeIf::Vlan => format!("VLAN {} sur {}", self.tag, self.parent),
            TypeIf::Agregat => format!("Agrégat : {}", self.membres.join(", ")),
            TypeIf::Boucle => "Loopback".into(),
            TypeIf::Pont => format!("Pont : {}", self.membres.join(", ")),
            TypeIf::Modem => format!("PPPoE sur {}", self.parent),
            TypeIf::Tunnel => "Tunnel IPsec".into(),
            TypeIf::Autre(t) => format!("{t} (non repris)"),
        }
    }
}
#[derive(Clone, Debug)]
pub struct Route {
    pub on: bool,
    pub net: i64,
    pub len: i64,
    pub gw: Option<i64>,
    pub ifc: String,
    pub comment: String,
    pub blackhole: bool,
    /// Distance administrative de FortiGate : la plus petite gagne. Sans effet côté Stormshield.
    pub distance: i64,
}

/// Gravité : `manual` (à régler avant la mise en production), `verify` ou `info`.
#[derive(Clone, Debug, PartialEq)]
pub struct Marque {
    pub sev: &'static str,
    pub msg: String,
}
pub fn marque(l: &mut Vec<Marque>, sev: &'static str, msg: impl Into<String>) {
    let msg = msg.into();
    if !l.iter().any(|f| f.msg == msg) {
        l.push(Marque { sev, msg });
    }
}
pub fn manuel(l: &[Marque]) -> bool {
    l.iter().any(|f| f.sev == "manual")
}

/// Traduction qui vaut pour les flux d'une règle, connue dès la lecture (Palo Alto, pfSense, OPNsense).
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Lien {
    #[default]
    Libre,
    /// Règle propre à une redirection, donnée par son identifiant : elle seule vise la VIP.
    Vip(String),
    /// NAT source à appliquer. `None` : aucun.
    Source(Option<String>),
}
/// Règle de filtrage ou de NAT.
#[derive(Clone, Debug)]
pub struct Regle {
    pub id: String,
    pub name: String,
    pub on: bool,
    pub pass: bool,
    pub reset: bool,
    pub src: Vec<String>,
    pub dst: Vec<String>,
    pub svc: Vec<String>,
    pub src_neg: bool,
    pub dst_neg: bool,
    pub sif: Vec<String>,
    pub dif: Vec<String>,
    pub log: bool,
    pub comment: String,
    pub flags: Vec<Marque>,
    /// Règle active, mais avec une adresse provisoire qui ne laisse rien passer.
    pub vide: bool,
    /// Ce que la conversion change pour le trafic, quand la règle est à régler.
    pub effet: &'static str,
    /// Flux d'origine, avant remplacement par « any ».
    pub origine: String,
    // NAT seulement
    pub keep: bool,
    /// Objet, ou `@if:nom` pour l'adresse d'une interface.
    pub to_src: Option<String>,
    pub to_dst: Option<String>,
    pub to_dst_port: Option<String>,
    /// Politique FortiGate qui porte ce NAT.
    pub regle: Option<usize>,
    /// Règle Stormshield limitée au trafic qui sort d'un tunnel (`via=ipsec`).
    pub via_ipsec: bool,
    /// NAT appliqué avant chiffrement (`beforevpn=on`).
    pub avant_vpn: bool,
    /// Stormshield : objet routeur imposé par la règle (`route=`).
    pub route: Option<String>,
    /// Vers Stormshield : parts de la règle qui passent par un objet routeur.
    pub chemins: Vec<crate::sdwan::Chemin>,
    /// Condition sur l'utilisateur ou le groupe.
    pub qui: Option<crate::utilisateurs::Qui>,
    pub lien: Lien,
    /// FortiGate : groupes et comptes cités. Ce qu'ils contiennent est dans `criteres`.
    pub admis: Vec<String>,
    /// FortiGate : ce blocage vise-t-il aussi le trafic redirigé par une VIP (`match-vip`) ? `None` : la version ne le dit pas.
    pub vise_vip: Option<bool>,
    /// Conditions non converties, avec la définition de ce qu'elles citent. Pour la comparaison seulement.
    pub criteres: Vec<Condition>,
}
impl Default for Regle {
    fn default() -> Self {
        let any = || vec!["any".to_string()];
        Regle {
            id: String::new(), name: String::new(), on: true, pass: true, reset: false, src: any(), dst: any(), svc: any(),
            src_neg: false, dst_neg: false, sif: vec![], dif: vec![], log: false, comment: String::new(), flags: vec![], vide: false, effet: "", origine: String::new(),
            keep: false, to_src: None, to_dst: None, to_dst_port: None, regle: None, via_ipsec: false, avant_vpn: false, route: None, chemins: vec![], qui: None, lien: Lien::Libre, admis: vec![], vise_vip: Some(false), criteres: vec![],
        }
    }
}
impl Regle {
    pub fn flag(&mut self, sev: &'static str, msg: impl Into<String>) {
        marque(&mut self.flags, sev, msg);
    }
    /// Garde une condition non convertie. `vals` : empreintes de ce qu'elle cite. `dit` : des noms, jamais une valeur sensible.
    pub fn critere(&mut self, cle: &str, ou: bool, mut vals: Vec<u64>, dit: String) {
        vals.sort_unstable();
        vals.dedup();
        self.criteres.push(Condition { cle: cle.into(), vals: vals.iter().map(|v| format!("{v:x}")).collect(), ou, dit, cote: None });
    }
}

/// Condition d'une règle que les flux d'essai ne savent pas juger.
#[derive(Clone, Debug, Default)]
pub struct Condition {
    pub cle: String,
    /// Valeurs, sous une forme qui ne dépend pas des noms quand c'est possible.
    pub vals: Vec<String>,
    /// Une seule des valeurs suffit : en retirer resserre la règle.
    pub ou: bool,
    /// Ce que l'utilisateur en lit.
    pub dit: String,
    /// Objet illisible en source (0), en destination (1) ou en service (2).
    pub cote: Option<usize>,
}
impl Condition {
    pub fn egal(&self, x: &Condition) -> bool {
        self.cle == x.cle && self.vals == x.vals
    }
    /// Qui remplit `x` remplit aussi cette condition.
    pub fn vaut_pour(&self, x: &Condition) -> bool {
        self.cle == x.cle && (self.vals == x.vals || (self.ou && x.ou && !x.vals.is_empty() && x.vals.iter().all(|v| self.vals.contains(v))))
    }
}
/// Résumé d'une définition : il dit si elle a changé, pas ce qu'elle contient.
pub fn empreinte(x: impl std::hash::Hash) -> u64 {
    use std::hash::Hasher;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    x.hash(&mut h);
    h.finish()
}
/// Empreinte d'un élément XML, sans son nom propre ni les champs de `sauf`. L'ordre des champs ne compte pas.
pub(crate) fn empreinte_xml(n: &crate::xml::Noeud, sauf: &[&str]) -> u64 {
    let mut l: Vec<(&str, &str, u64)> = n.enfants.iter().filter(|e| !sauf.contains(&e.nom.as_str())).map(|e| (e.nom.as_str(), e.cle.as_str(), empreinte_xml(e, sauf))).collect();
    l.sort();
    empreinte((n.texte.trim(), l))
}

#[derive(Clone, Debug)]
pub struct Point {
    pub sev: &'static str,
    pub lieu: String,
    pub msg: String,
}
pub fn point(sev: &'static str, lieu: impl Into<String>, msg: impl Into<String>) -> Point {
    Point { sev, lieu: lieu.into(), msg: msg.into() }
}

#[derive(Clone, Debug, Default)]
pub struct Ir {
    pub fgt: bool,
    /// Produit lu, quand ce n'est ni un Stormshield ni un FortiGate : « pfSense », « OPNsense » ou « Palo Alto ».
    pub source: &'static str,
    pub addr: Carte<Addr>,
    pub agrp: Carte<Groupe>,
    pub svc: Carte<Svc>,
    pub sgrp: Carte<Groupe>,
    pub ifaces: Carte<Iface>,
    pub routes: Vec<Route>,
    /// Routes lues mais non écrites (SD-WAN, VRF) : elles disent encore par où passait le trafic.
    pub routes_perdues: Vec<Route>,
    pub rules: Vec<Regle>,
    pub nats: Vec<Regle>,
    pub issues: Vec<Point>,
    pub skipped: Vec<(String, usize)>,
    pub tunnels: Vec<crate::vpn::Tunnel>,
    /// La conf lue a aussi des tunnels pour postes nomades.
    pub nomades: bool,
    pub dhcp: Vec<crate::reseau::Dhcp>,
    pub routeurs: Vec<crate::sdwan::Routeur>,
    pub sdwan: crate::sdwan::Sdwan,
    pub multicast: Vec<crate::reseau::Multi>,
    /// Adresses MAC des objets machine Stormshield, pour les réservations DHCP.
    pub macs: Carte<String>,
    /// Machines autorisées à administrer le Stormshield.
    pub admins: Vec<String>,
    /// FortiGate : (« zone » ou « commutateur », nom, interfaces).
    pub groupes: Vec<(&'static str, String, Vec<String>)>,
    /// Ports de l'équipement cible, s'il est connu : nom en minuscules, puis nom système.
    pub ports_cible: std::collections::HashMap<String, String>,
    /// BGP et OSPF lus dans la conf.
    pub dynamique: crate::routage::Dynamique,
    /// Utilisateurs, groupes et serveurs d'authentification.
    pub ident: crate::utilisateurs::Identites,
    /// Accès distant des postes nomades (VPN SSL).
    pub acces: crate::acces::Acces,
    /// Règles modifiées par l'utilisateur, par identifiant.
    pub touches: Carte<crate::retouche::Touche>,
    /// Empreinte de la définition des objets lus, pour voir changer ceux qui ne se convertissent pas.
    /// Sorte : `a` adresse, `s` service, `h` horaire, `p` liste de ports.
    pub definitions: std::collections::HashMap<(char, String), u64>,
    /// Partie IPv6. `None` : rien à convertir en IPv6, et rien ne change en IPv4.
    pub six: Option<Box<crate::six::Ir6>>,
}
impl Ir {
    /// Plusieurs lignes peuvent définir le même objet : toutes comptent.
    pub fn definir(&mut self, sorte: char, nom: &str, valeur: u64) {
        self.definitions.entry((sorte, nom.into())).and_modify(|v| *v = empreinte((*v, valeur))).or_insert(valeur);
    }
    /// Empreinte de la définition ; à défaut, du nom.
    pub fn valeur(&self, sorte: char, nom: &str) -> u64 {
        self.definition(sorte, nom).unwrap_or_else(|| empreinte(nom))
    }
    pub fn definition(&self, sorte: char, nom: &str) -> Option<u64> {
        self.definitions.get(&(sorte, nom.to_string())).copied()
    }
}

/// Ligne du tableau des interfaces saisi par l'utilisateur.
#[derive(Clone, Debug, Default)]
pub struct LigneIface {
    pub src: String,
    pub dst: String,
    pub ip: String,
    pub wan: bool,
}

impl Ir {
    pub fn point(&mut self, sev: &'static str, lieu: impl Into<String>, msg: impl Into<String>) {
        self.issues.push(point(sev, lieu, msg));
    }
    pub fn ok_a(&self, n: &str) -> bool {
        self.agrp.has(n) || self.addr.get(n).is_some_and(|o| !o.bad())
    }
    pub fn map_if(&self, n: &str) -> String {
        match self.ifaces.get(n) {
            Some(i) if !i.to.is_empty() => i.to.clone(),
            _ => n.to_string(),
        }
    }
    /// Interfaces en service dont l'adresse est inconnue, ou citées par les règles sans être décrites.
    /// Un port qui ne fait que porter des VLAN, un agrégat ou un pont n'a pas d'adresse : rien ne manque.
    pub fn sans_adresse(&self) -> Vec<String> {
        let porte = |n: &str| self.ifaces.values().any(|i| i.parent == n || i.membres.iter().any(|m| m == n));
        let lues = self.ifaces.values().filter(|i| !i.off && !i.dhcp && i.ip.is_none() && !porte(&i.name)).map(|i| i.name.clone());
        let citees = self.rules.iter().chain(&self.nats).filter(|r| r.on).flat_map(|r| r.sif.iter().chain(&r.dif));
        uniq(lues.chain(citees.filter(|n| *n != "any" && !self.ifaces.has(n) && self.tunnel(n).is_none()).cloned()).collect::<Vec<_>>())
    }
    pub fn est_wan(&self, n: &str) -> bool {
        self.ifaces.get(n).is_some_and(|i| i.wan)
    }
    pub fn wans(&self) -> Vec<String> {
        self.ifaces.values().filter(|i| (i.wan || i.mixte) && !i.dans_pont).map(|i| i.name.clone()).collect()
    }
    pub fn appliquer_ifaces(&mut self, t: &[LigneIface]) {
        for l in t.iter().filter(|l| !l.src.is_empty()) {
            // Côté Stormshield, le nom système (ethernet1) désigne aussi l'interface.
            let sys = if self.fgt || self.ifaces.has(&l.src) { None } else { self.ifaces.values().find(|i| i.alias.eq_ignore_ascii_case(&l.src)).map(|i| i.name.clone()) };
            let n = sys.unwrap_or(l.src.clone());
            if !self.ifaces.has(&n) {
                self.ifaces.set(&n, Iface { name: n.clone(), ..Default::default() });
            }
            let i = self.ifaces.get_mut(&n).unwrap();
            if i.genre == TypeIf::Tunnel {
                i.to = l.dst.clone();
                continue;
            }
            i.wan = l.wan;
            i.ip = cidr(&l.ip).filter(|c| c.0 != 0);
            i.dhcp &= i.ip.is_none();
            i.to = l.dst.clone();
        }
    }
    /// Ajoute les ports cités par un VLAN ou un agrégat sans être définis, pour qu'on puisse les faire correspondre.
    pub fn voir_porteurs(&mut self) {
        let l: Vec<String> = self.ifaces.values().filter(|i| i.a_creer()).flat_map(|i| i.membres.iter().chain([&i.parent])).filter(|n| !n.is_empty()).cloned().collect();
        for n in l {
            if !self.ifaces.has(&n) {
                self.ifaces.set(&n, Iface { name: n.clone(), ..Default::default() });
            }
        }
    }
    /// Toutes les routes lues, écrites ou non.
    pub fn routes_lues(&self) -> impl Iterator<Item = &Route> {
        self.routes.iter().chain(&self.routes_perdues)
    }
    pub fn route_if(&self, r: &Route) -> Option<String> {
        if !r.ifc.is_empty() {
            return Some(r.ifc.clone());
        }
        let g = r.gw?;
        self.ifaces.values().find(|i| i.ip.is_some_and(|(a, l)| net_start(a, l) == net_start(g, l))).map(|i| i.name.clone())
    }
    /// Réseaux derrière les interfaces internes, adresses secondaires comprises. Voir aussi `internes_inconnus`.
    pub fn internes(&self) -> Vec<Iv> {
        let mut o = vec![];
        let mut inn = HashSet::new();
        let mut secondaires = vec![];
        for i in self.ifaces.values().filter(|i| !i.wan) {
            let plage = |(a, l): (i64, i64)| (net_start(a, l), net_start(a, l) + taille(l) - 1);
            // Une adresse reçue du réseau n'est pas connue, mais l'interface est bien interne.
            if i.ip.is_some() || (i.adressee() && i.genre != TypeIf::Tunnel) {
                inn.insert(i.name.clone());
            }
            o.extend(i.ip.map(plage));
            secondaires.extend(i.secondaires.iter().copied().map(plage));
        }
        o.extend(&secondaires);
        if o.is_empty() {
            return o;
        }
        for r in self.routes_lues().filter(|r| r.on && r.len > 0) {
            if self.route_if(r).map_or_else(|| r.gw.is_some_and(|g| secondaires.iter().any(|v| v.0 <= g && g <= v.1)), |i| inn.contains(&i)) {
                o.push((r.net, r.net + taille(r.len) - 1));
            }
        }
        o
    }
    /// Interfaces internes dont le réseau IPv4 n'est pas connu : « internet » est défini sans elles. Un port sans aucune
    /// adresse dans la conf lue n'en est pas une, sauf s'il n'est cité que par les règles.
    pub(crate) fn internes_inconnus(&self) -> Vec<String> {
        let porte = |n: &str| self.ifaces.values().any(|i| i.parent == n || i.membres.iter().any(|m| m == n));
        let citee = |n: &String| self.rules.iter().any(|r| r.on && (r.sif.contains(n) || r.dif.contains(n)));
        self.ifaces.values().filter(|i| !i.wan && !i.off && !i.dans_pont && i.ip.is_none() && i.genre != TypeIf::Tunnel && self.tunnel(&i.name).is_none())
            .filter(|i| i.dhcp || i.pppoe.is_some() || i.notes.iter().any(|m| m.contains("sans masque")) || (i.genre == TypeIf::Inconnu && !tunnel_sns(&i.name) && citee(&i.name) && !porte(&i.name)))
            .map(|i| i.name.clone()).collect()
    }
    /// Une liste cite-t-elle « internet », seul ou dans un groupe ?
    pub(crate) fn cite_internet(&self, noms: &[String]) -> bool {
        let (r, mut o) = (Resolveur::new(self), vec![]);
        noms.iter().for_each(|n| r.feuilles(n, &mut HashSet::new(), &mut o));
        o.iter().any(|n| n == "internet")
    }
    /// « internet » n'est pas un objet de FortiGate : un groupe ne peut pas le contenir. Chaque règle qui vise un tel groupe
    /// reçoit sa propre liste, de même sens. Le groupe lui-même ne change pas.
    fn deplier_internet(&mut self) -> Deplies {
        let mut o = Deplies::default();
        if self.fgt || !self.source.is_empty() || self.addr.has("internet") || !self.agrp.keys().any(|n| self.cite_internet(std::slice::from_ref(n))) {
            return o;
        }
        let internes = merge(&self.internes());
        let (mut regles, mut nats) = (std::mem::take(&mut self.rules), std::mem::take(&mut self.nats));
        let publiees: Vec<Cote> = { let res = Resolveur::new(self); nats.iter().filter(|n| n.on && n.to_dst.is_some()).map(|n| res.cote(&n.dst, n.dst_neg)).collect() };
        // « Network_internals » vaut tous les réseaux internes, connus ou non : avec « internet », c'est tout.
        fn internes_dedans(ir: &Ir, n: &str, vus: &mut HashSet<String>) -> bool {
            n == "Network_internals" || (vus.insert(n.into()) && ir.agrp.get(n).is_some_and(|g| g.members.iter().any(|m| internes_dedans(ir, m, vus))))
        }
        let mut ecrits: HashMap<Vec<Iv>, Vec<String>> = HashMap::new();
        let mut nommer = |ir: &mut Ir, base: &str, l: Vec<Iv>| -> Vec<String> {
            ecrits.entry(l).or_insert_with_key(|l| l.iter().enumerate().map(|(i, v)| ir.nouvelle_addr(&format!("{base}_{}", i + 1), v.0, v.1)).collect()).clone()
        };
        let n = regles.len();
        for (k, r) in regles.iter_mut().chain(nats.iter_mut()).enumerate() {
            let nat = k >= n;
            let flux = Trace::flux(r);
            for dest in [false, true] {
                let (l, neg) = if dest { (r.dst.clone(), r.dst_neg) } else { (r.src.clone(), r.src_neg) };
                if l.iter().all(|n| n == "internet") || !self.cite_internet(&l) {
                    continue;
                }
                let (autres, c) = {
                    let res = Resolveur::new(self);
                    let mut f = vec![];
                    // Un groupe sans « internet » garde son nom.
                    l.iter().for_each(|n| if self.cite_internet(std::slice::from_ref(n)) { res.feuilles(n, &mut HashSet::new(), &mut f) } else { f.push(n.clone()) });
                    f.retain(|n| n != "internet");
                    let f = uniq(f);
                    let c = res.liste(&f);
                    (f, c)
                };
                let seul = || vec!["internet".to_string()];
                // Un élément illisible est dit ailleurs : l'autorisation devient « any », et un blocage nié est perdu.
                let perdu = c.missing && (r.pass || neg);
                let total = !perdu && (c.all || l.iter().any(|n| internes_dedans(self, n, &mut HashSet::new())));
                // Une négation ne vise aucune VIP : le blocage la raterait, et l'accès au serveur publié serait coupé.
                let vip = dest && publiees.iter().any(|p| !r.pass || (!neg && overlaps(p, &c)));
                let (liste, nie) = if total {
                    (vec!["any".into()], neg)
                } else if (autres.is_empty() && !(vip && !neg)) || internes.is_empty() || perdu || (nat && !neg) {
                    (seul().into_iter().chain(autres).collect(), neg)
                } else {
                    // Réseaux internes que la liste ne vise pas : « internet » et le reste, c'est tout sauf eux.
                    let reste = crate::vpn::inter(&internes, &invert(&c.iv));
                    if neg {
                        o.nies.push((k, dest));
                    } else {
                        o.ouverts.push((k, dest));
                    }
                    // Un nom DNS ne se retranche pas, et la politique d'une VIP a besoin d'une liste d'adresses.
                    let entier = !c.op.is_empty() || c.missing || (neg && reste.is_empty()) || vip;
                    if entier {
                        // La plage qui commence à 0.0.0.0 est écrite en réseaux.
                        let dehors: Vec<Iv> = invert(&internes).into_iter().flat_map(|v| if v.0 == 0 { crate::vpn::reseaux(v).into_iter().map(|(a, l)| (a, a + taille(l) - 1)).collect() } else { vec![v] }).collect();
                        let noms = nommer(self, "Hors_interne", dehors);
                        (uniq(noms.into_iter().chain(autres)), neg)
                    } else if reste.is_empty() {
                        (vec!["any".into()], neg)
                    } else {
                        (nommer(self, "Reseau_interne", reste), !neg)
                    }
                };
                r.origine = flux.clone();
                r.flag("info", format!("« internet » fait partie d'un groupe en {} : la liste est écrite sans ce groupe, avec le même sens.", if dest { "destination" } else { "source" }));
                *(if dest { &mut r.dst } else { &mut r.src }) = liste;
                *(if dest { &mut r.dst_neg } else { &mut r.src_neg }) = nie;
            }
        }
        (self.rules, self.nats) = (regles, nats);
        o.ouverts.retain(|x| x.0 < n);
        o
    }
    /// « Tout sauf internet » est devenu la liste des réseaux internes connus. Dit ce qui manque derrière les interfaces
    /// au réseau inconnu, quand cela change quelque chose. Dit aussi les listes avec « internet » qui ouvrent ces réseaux.
    fn sans_les_inconnus(&mut self, listes: &Deplies) {
        let inconnus = self.internes_inconnus();
        if inconnus.is_empty() {
            return;
        }
        let n = self.rules.len();
        let cote = |dest: bool| if dest { "destination" } else { "source" };
        let derriere = |r: &Regle, dest: bool| { let ifs = if dest { &r.dif } else { &r.sif }; inconnus.iter().filter(|n| ifs.is_empty() || ifs.contains(n)).cloned().collect::<Vec<_>>() };
        for &(k, dest) in &listes.ouverts {
            let r = &mut self.rules[k];
            let l = derriere(r, dest);
            if r.pass && !r.vide && !l.is_empty() {
                r.flag("manual", format!("ACCÈS ÉLARGI : « internet » en {} compte comme externe le réseau de {}, dont l'adresse n'est pas connue. La règle ouvre donc ce réseau interne. À restreindre, ou donner cette adresse dans le tableau des interfaces, puis convertir à nouveau.", cote(dest), premiers(&l, 5)));
                r.effet = "Accès élargi";
            }
        }
        // Une règle de NAT n'ouvre rien : seule la traduction peut changer.
        for &(k, dest) in listes.nies.iter().filter(|x| x.0 >= n) {
            let r = &self.nats[k - n];
            let (l, lieu) = (derriere(r, dest), format!("Règle {}", r.id));
            if r.on && !l.is_empty() {
                self.point("verify", lieu, format!("« Tout sauf internet » en {} ne couvre pas le réseau de {}, dont l'adresse n'est pas connue : vérifier la traduction d'adresse de ce trafic.", cote(dest), premiers(&l, 5)));
            }
        }
        let nies: Vec<(usize, bool)> = listes.nies.iter().copied().filter(|x| x.0 < n).collect();
        let mut dits = vec![];
        {
            let (res, rt) = (Resolveur::new(self), Routage::new(self));
            let ailleurs = invert(&merge(&self.internes().into_iter().chain(self.ifaces.values().filter(|i| i.wan).filter_map(|i| i.ip).map(|(a, l)| (net_start(a, l), net_start(a, l) + taille(l) - 1))).collect::<Vec<_>>()));
            let par = |r: &Regle, dest: bool| if dest { r.dif.clone() } else { r.sif.clone() };
            let bout = |r: &Regle, dest: bool| if dest { res.cote(&r.dst, r.dst_neg) } else { res.cote(&r.src, r.src_neg) };
            // Une autorisation mène-t-elle à un réseau inconnu derrière `n` ? « internet » n'y mène pas.
            let mene = |p: &Regle, dest: bool, n: &String| {
                let (l, nie) = if dest { (&p.dst, p.dst_neg) } else { (&p.src, p.src_neg) };
                let hors: Vec<String> = l.iter().filter(|n| *n != "internet").cloned().collect();
                let mut ifs = par(p, dest);
                if ifs.is_empty() {
                    ifs = rt.deduire(self, &res, l, nie);
                }
                let c = if nie { res.cote(l, true) } else { res.cote(&hors, false) };
                (ifs.is_empty() || ifs.contains(n)) && (c.missing || !c.op.is_empty() || !crate::vpn::inter(&c.iv, &ailleurs).is_empty())
            };
            // Autorisations qui mènent à un réseau inconnu, avec leurs interfaces : calculées une fois par côté.
            struct Suivante<'a> {
                k: usize,
                p: &'a Regle,
                vers: Vec<&'a String>,
                autre: Cote,
                svc: Services,
            }
            let suivantes = [false, true].map(|dest| {
                if !nies.iter().any(|x| x.1 == dest) {
                    return vec![];
                }
                self.rules.iter().enumerate().filter(|(_, p)| p.on && p.pass && !p.vide).filter_map(|(k, p)| {
                    let vers: Vec<&String> = inconnus.iter().filter(|n| mene(p, dest, n)).collect();
                    (!vers.is_empty()).then(|| Suivante { k, p, vers, autre: bout(p, !dest), svc: res.svcs(&p.svc) })
                }).collect::<Vec<_>>()
            });
            for (k, dest) in nies {
                let r = &self.rules[k];
                let ifs = par(r, dest);
                let (autre, svc) = (bout(r, !dest), res.svcs(&r.svc));
                let ici = |r: &'_ Regle| par(r, !dest);
                let suivie = |n: &String| suivantes[usize::from(dest)].iter().any(|x| x.k > k && x.vers.contains(&n) && s_over(sl(&svc), sl(&x.svc)) && overlaps(&autre, &x.autre) && if_over(&ici(r), &ici(x.p)));
                let l: Vec<String> = inconnus.iter().filter(|n| (ifs.is_empty() || ifs.contains(n)) && (r.pass || suivie(n))).cloned().collect();
                if !r.vide && !l.is_empty() {
                    dits.push((k, if dest { "destination" } else { "source" }, premiers(&l, 5)));
                }
            }
        }
        for (k, nom, l) in dits {
            let r = &mut self.rules[k];
            let m = format!("« tout sauf internet » en {nom} ne couvre pas le réseau de {l}, dont l'adresse n'est pas connue");
            if r.pass {
                r.flag("verify", format!("Accès coupé en partie : {m}. Donner cette adresse dans le tableau des interfaces, puis convertir à nouveau."));
            } else {
                r.flag("manual", format!("Blocage incomplet : {m}. Une règle placée plus bas peut laisser passer ce trafic. Donner cette adresse dans le tableau des interfaces, puis convertir à nouveau."));
                r.effet = "Blocage incomplet";
            }
        }
    }
    /// Ce qu'une règle cite et que la conf ne définit pas, ou que rien ne traduit.
    pub(crate) fn refs(&self, r: &Regle) -> Vec<String> {
        fn feuilles_a(ir: &Ir, n: &str, vus: &mut HashSet<String>, o: &mut Vec<String>) {
            if n == "any" || n == "internet" {
                return;
            }
            if let Some(g) = ir.agrp.get(n) {
                if vus.insert(n.into()) {
                    g.members.iter().for_each(|m| feuilles_a(ir, m, vus, o));
                }
                return;
            }
            match ir.addr.get(n) {
                None => o.push(format!("{n} (absent)")),
                Some(Addr { genre: Genre::Bad(w), .. }) => o.push(format!("{n} ({w})")),
                _ => {}
            }
        }
        fn feuilles_s(ir: &Ir, n: &str, vus: &mut HashSet<String>, o: &mut Vec<String>) {
            if n == "any" {
                return;
            }
            if let Some(g) = ir.sgrp.get(n) {
                if vus.insert(n.into()) {
                    g.members.iter().for_each(|m| feuilles_s(ir, m, vus, o));
                }
                return;
            }
            match ir.svc.get(n) {
                None => o.push(format!("{n} (absent)")),
                Some(Svc { why: Some(w), .. }) => o.push(format!("{n} ({w})")),
                _ => {}
            }
        }
        let ir = self;
        let mut f = vec![];
        let mut bad = vec![];
        for n in r.src.iter().chain(&r.dst) {
            feuilles_a(ir, n, &mut HashSet::new(), &mut bad);
        }
        let bad = uniq(bad);
        if !bad.is_empty() {
            f.push(format!("Objet non résolu : {}.", premiers(&bad, 5)));
        }
        // Un Internet Service remplace l'adresse et le service : son absence est déjà dite, une fois suffit.
        let dit = r.flags.iter().any(|x| x.msg.starts_with("Critère non repris : Internet Service"));
        if (r.src.is_empty() || r.dst.is_empty()) && !dit {
            f.push("Source ou destination vide.".into());
        }
        let mut bs = vec![];
        for n in &r.svc {
            feuilles_s(ir, n, &mut HashSet::new(), &mut bs);
        }
        let bs = uniq(bs);
        if !bs.is_empty() || (r.svc.is_empty() && !dit) {
            f.push(format!("Service non résolu : {}.", if bs.is_empty() { "vide".into() } else { premiers(&bs, 5) }));
        }
        f
    }
    pub fn verifier_refs(&mut self) {
        let fr: Vec<_> = self.rules.iter().map(|r| self.refs(r)).collect();
        // Le NAT d'une politique FortiGate suit le sort de sa politique.
        let fnat: Vec<_> = self.nats.iter().map(|r| if r.regle.is_some() { vec![] } else { self.refs(r) }).collect();
        for (r, f) in self.rules.iter_mut().zip(fr).chain(self.nats.iter_mut().zip(fnat)) {
            f.into_iter().for_each(|m| r.flag("manual", m));
        }
    }
    /// Garde actives les règles non traduisibles. Une règle qui autorise reçoit « any » à la place de ce qui manque.
    /// Un blocage n'est jamais élargi : il couperait tout le trafic.
    pub fn completer(&mut self) {
        // Remarques posées par `verifier_refs` : l'élément en cause devient « any ». Les autres visent une condition perdue.
        const REFS: [&str; 4] = ["Objet non résolu", "Service non résolu", "Source ou destination vide", "Objet « "];
        fn feuilles(ir: &Ir, n: &str, svc: bool, vus: &mut HashSet<String>) -> (usize, usize) {
            if n == "any" || (n == "internet" && !svc) {
                return (1, 0);
            }
            if let Some(g) = if svc { ir.sgrp.get(n) } else { ir.agrp.get(n) } {
                if !vus.insert(n.into()) {
                    return (0, 0);
                }
                return g.members.iter().map(|m| feuilles(ir, m, svc, vus)).fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
            }
            let bon = if svc { ir.svc.get(n).is_some_and(|s| s.why.is_none()) } else { ir.addr.get(n).is_some_and(|o| !o.bad()) };
            if bon { (1, 0) } else { (0, 1) }
        }
        fn lisibles(ir: &Ir, n: &str, vus: &mut HashSet<String>) -> Vec<String> {
            match ir.sgrp.get(n) {
                Some(g) if vus.insert(n.into()) => g.members.iter().flat_map(|m| lisibles(ir, m, vus)).collect(),
                Some(_) => vec![],
                None if n == "any" || ir.svc.get(n).is_some_and(|s| s.why.is_none()) => vec![n.into()],
                None => vec![],
            }
        }
        let etat = |ir: &Ir, l: &[String], svc: bool| {
            let v: Vec<(usize, usize)> = l.iter().map(|n| feuilles(ir, n, svc, &mut HashSet::new())).collect();
            let bons: Vec<String> = l.iter().zip(&v).filter(|(_, v)| v.0 > 0).map(|(n, _)| n.clone()).collect();
            (l.is_empty() || v.iter().any(|v| v.1 > 0), bons)
        };
        let mut listes = self.deplier_internet();
        // « Tout sauf internet » : ce sont les réseaux internes, quand ils sont connus.
        let internes = merge(&self.internes());
        let nie = |l: &[String], neg: bool| neg && l.len() == 1 && l[0] == "internet";
        if !internes.is_empty() && self.rules.iter().chain(&self.nats).any(|r| nie(&r.src, r.src_neg) || nie(&r.dst, r.dst_neg)) {
            let noms: Vec<String> = internes.iter().enumerate().map(|(i, v)| self.nouvelle_addr(&format!("Reseau_interne_{}", i + 1), v.0, v.1)).collect();
            listes.nies.extend(self.rules.iter().chain(&self.nats).enumerate().flat_map(|(k, r)| [(nie(&r.src, r.src_neg), (k, false)), (nie(&r.dst, r.dst_neg), (k, true))]).filter(|x| x.0).map(|x| x.1));
            for r in self.rules.iter_mut().chain(self.nats.iter_mut()) {
                if nie(&r.src, r.src_neg) || nie(&r.dst, r.dst_neg) {
                    r.origine = Trace::flux(r);
                    r.flag("info", "« Tout sauf internet » remplacé par les réseaux internes connus.");
                }
                if nie(&r.src, r.src_neg) {
                    (r.src, r.src_neg) = (noms.clone(), false);
                }
                if nie(&r.dst, r.dst_neg) {
                    (r.dst, r.dst_neg) = (noms.clone(), false);
                }
            }
        }
        let mut regles = std::mem::take(&mut self.rules);
        for r in regles.iter_mut().filter(|r| manuel(&r.flags)) {
            r.origine = Trace::flux(r);
            let ((ms, bs), (md, bd), (mv, bv)) = (etat(self, &r.src, false), etat(self, &r.dst, false), etat(self, &r.svc, true));
            let condition = r.flags.iter().any(|f| f.sev == "manual" && !REFS.iter().any(|x| f.msg.starts_with(x)));
            if r.pass && !r.vide {
                let any = || vec!["any".to_string()];
                let mut l = vec![];
                if ms {
                    (r.src, r.src_neg) = (any(), false);
                    l.push("source");
                }
                if md {
                    (r.dst, r.dst_neg) = (any(), false);
                    l.push("destination");
                }
                if mv {
                    if let Some(s) = self.sans_port_source(&r.svc) {
                        r.svc = s;
                        r.flag("manual", "ACCÈS ÉLARGI : le port source n'est plus imposé. Les ports de destination, eux, sont gardés.");
                    } else {
                        r.svc = any();
                        l.push("service");
                    }
                }
                if !l.is_empty() {
                    r.flag("manual", format!("ACCÈS ÉLARGI : {} en « any », faute de traduction. À restreindre.", l.join(", ")));
                }
                if condition {
                    r.flag("manual", if r.on { "ACCÈS ÉLARGI : la règle reste active sans cette condition." } else { "ACCÈS ÉLARGI si la règle est réactivée : elle a perdu cette condition." });
                }
                r.effet = "Accès élargi";
            } else if !r.pass && !r.vide && !condition && !(bs.is_empty() || bd.is_empty() || bv.is_empty() || (ms && r.src_neg) || (md && r.dst_neg)) {
                // Un groupe gardé entier bloquerait aussi pour ses services mal traduits : seuls les autres restent.
                (r.src, r.dst, r.svc) = (bs, bd, if mv { uniq(bv.iter().flat_map(|n| lisibles(self, n, &mut HashSet::new())).collect::<Vec<_>>()) } else { bv });
                r.flag("manual", "Blocage incomplet : les éléments non traduits sont laissés de côté.");
                r.effet = "Blocage incomplet";
            } else {
                r.vider();
            }
        }
        // Le NAT d'une politique suit ce que sa politique est devenue.
        for n in self.nats.iter_mut() {
            if let Some(r) = n.regle.and_then(|i| regles.get(i)).filter(|r| !r.vide && r.effet == "Accès élargi") {
                (n.src, n.src_neg) = (r.src.clone(), r.src_neg);
                if n.to_dst.is_none() {
                    (n.dst, n.dst_neg) = (r.dst.clone(), r.dst_neg);
                }
                if n.to_dst.is_none() || n.to_dst_port.is_none() {
                    n.svc = r.svc.clone();
                }
            }
        }
        self.rules = regles;
        self.sans_les_inconnus(&listes);
    }
    /// Les mêmes services sans leur port source, si c'est la seule chose qui manque : bien plus étroit que « any ».
    pub(crate) fn sans_port_source(&mut self, noms: &[String]) -> Option<Vec<String>> {
        fn rec(ir: &Ir, n: &str, vus: &mut HashSet<String>, o: &mut Vec<Atom>) -> Option<()> {
            if let Some(g) = ir.sgrp.get(n) {
                return if vus.insert(n.into()) { g.members.iter().try_for_each(|m| rec(ir, m, vus, o)) } else { Some(()) };
            }
            let s = ir.svc.get(n).filter(|s| s.why.as_deref().is_none_or(|w| w == PORT_SOURCE) && !s.vide())?;
            o.extend(s.atoms.as_ref()?.iter().cloned());
            Some(())
        }
        let mut l = vec![];
        for n in noms {
            if !self.svc_inconnu(std::slice::from_ref(n)) {
                l.push(n.clone());
                continue;
            }
            let mut a = vec![];
            rec(self, n, &mut HashSet::new(), &mut a)?;
            a.sort_by_key(|x| (x.p, x.a, x.b));
            let mut ports: Vec<Atom> = vec![];
            for x in a {
                match ports.last_mut().filter(|d| **d == x || ([6, 17, 132].contains(&d.p) && d.p == x.p && x.a <= d.b + 1)) {
                    Some(d) => d.b = d.b.max(x.b),
                    None => ports.push(x),
                }
            }
            // Le nom peut déjà servir dans la conf lue : jamais un autre service à sa place.
            let (base, mut nom, mut k) = (format!("{n}_tout_port_source"), format!("{n}_tout_port_source"), 2);
            let memes = |s: &Svc| s.atoms.as_ref().is_some_and(|l| l.len() == ports.len() && l.iter().zip(&ports).all(|(x, y)| (x.p, x.a, x.b) == (y.p, y.a, y.b)));
            while self.sgrp.has(&nom) || self.svc.get(&nom).is_some_and(|s| s.why.is_some() || !memes(s)) {
                nom = format!("{base}_{k}");
                k += 1;
            }
            l.push(self.nouveau_svc(&nom, ports));
        }
        (!l.is_empty()).then_some(l)
    }
    /// Vrai si un de ces services est absent ou illisible.
    pub fn svc_inconnu(&self, noms: &[String]) -> bool {
        fn rec(ir: &Ir, n: &str, vus: &mut HashSet<String>) -> bool {
            match ir.sgrp.get(n) {
                Some(g) => vus.insert(n.into()) && g.members.iter().any(|m| rec(ir, m, vus)),
                None => n != "any" && ir.svc.get(n).is_none_or(|s| s.why.is_some()),
            }
        }
        noms.is_empty() || noms.iter().any(|n| rec(self, n, &mut HashSet::new()))
    }
    /// Adresse déjà connue pour cet intervalle, sinon nouvel objet.
    pub fn nouvelle_addr(&mut self, base: &str, a: i64, b: i64) -> String {
        if let Some(o) = self.addr.values().find(|o| o.genre == Genre::Ip(a, b)) {
            return o.name.clone();
        }
        let (mut n, mut i) = (base.to_string(), 2);
        while self.addr.has(&n) || self.agrp.has(&n) {
            n = format!("{base}_{i}");
            i += 1;
        }
        self.addr.set(&n, Addr::new(&n, Genre::Ip(a, b), ""));
        n
    }
    pub fn nouveau_svc(&mut self, nom: &str, atoms: Vec<Atom>) -> String {
        // Un service de l'utilisateur peut porter ce nom avec une autre valeur : il ne sert pas à sa place.
        let (mut n, mut i) = (nom.to_string(), 2);
        while self.sgrp.has(&n) || self.svc.get(&n).is_some_and(|s| s.why.is_some() || s.atoms.as_ref() != Some(&atoms)) {
            n = format!("{nom}_{i}");
            i += 1;
        }
        if !self.svc.has(&n) {
            self.svc.set(&n, Svc::new(&n, atoms, ""));
        }
        n
    }
}

/* ---------- ensembles d'adresses et de services ---------- */

#[derive(Clone, Debug, Default)]
pub struct Cote {
    pub iv: Vec<Iv>,
    /// Éléments sans adresse connue : `fqdn:nom`, `internet`.
    pub op: Vec<String>,
    pub all: bool,
    /// « internet » : un FQDN est présumé joignable de ce côté.
    pub ext: bool,
    pub missing: bool,
}
impl Cote {
    pub fn de(iv: Iv) -> Self {
        Cote { iv: vec![iv], ..Default::default() }
    }
    fn fqdn(&self) -> bool {
        self.op.iter().any(|t| t.starts_with("fqdn:"))
    }
}
pub fn covers(a: &Cote, b: &Cote) -> bool {
    b.iv.iter().all(|y| a.iv.iter().any(|x| x.0 <= y.0 && x.1 >= y.1)) && (a.all || b.op.iter().all(|t| a.op.contains(t)))
}
pub fn overlaps(a: &Cote, b: &Cote) -> bool {
    a.iv.iter().any(|x| b.iv.iter().any(|y| x.0 <= y.1 && y.0 <= x.1))
        || (a.all && !b.op.is_empty())
        || (b.all && !a.op.is_empty())
        || (a.ext && b.fqdn())
        || (b.ext && a.fqdn())
        || a.op.iter().any(|t| b.op.contains(t))
}
pub type Services = Option<Rc<Vec<Atom>>>;
pub fn s_cov(a: Option<&[Atom]>, b: Option<&[Atom]>) -> bool {
    match (a, b) {
        (None, _) => true,
        (_, None) => false,
        (Some(a), Some(b)) => b.iter().all(|s| a.iter().any(|t| t.p == s.p && t.a <= s.a && t.b >= s.b)),
    }
}
pub fn s_over(a: Option<&[Atom]>, b: Option<&[Atom]>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.iter().any(|s| b.iter().any(|t| t.p == s.p && t.a <= s.b && s.a <= t.b)),
        _ => true,
    }
}
pub fn sl(s: &Services) -> Option<&[Atom]> {
    s.as_ref().map(|v| v.as_slice())
}
pub fn if_cov(a: &[String], b: &[String]) -> bool {
    a.is_empty() || (!b.is_empty() && b.iter().all(|x| a.contains(x)))
}
pub fn if_over(a: &[String], b: &[String]) -> bool {
    a.is_empty() || b.is_empty() || a.iter().any(|x| b.contains(x))
}

/// Listes où « internet » a été remplacé : rang de la règle, NAT compris à la suite, et vrai pour la destination.
#[derive(Default)]
struct Deplies {
    nies: Vec<(usize, bool)>,
    ouverts: Vec<(usize, bool)>,
}

pub struct Resolveur<'a> {
    ir: &'a Ir,
    ca: RefCell<HashMap<String, Rc<Cote>>>,
    cs: RefCell<HashMap<String, Services>>,
}
impl<'a> Resolveur<'a> {
    pub fn new(ir: &'a Ir) -> Self {
        Resolveur { ir, ca: Default::default(), cs: Default::default() }
    }
    fn addr(&self, n: &str) -> Rc<Cote> {
        if n == "any" {
            return Rc::new(Cote { iv: vec![(0, MAX)], all: true, ..Default::default() });
        }
        if let Some(r) = self.ca.borrow().get(n) {
            return r.clone();
        }
        let mut r = Cote::default();
        if n == "internet" {
            let i = self.ir.internes();
            if i.is_empty() { r.op.push("internet".into()) } else { r.iv = invert(&i) }
            r.ext = true;
        } else if self.ir.agrp.has(n) {
            // Un seul parcours par groupe : juste même si deux groupes se contiennent l'un l'autre.
            let mut feuilles = vec![];
            self.feuilles(n, &mut HashSet::new(), &mut feuilles);
            r = self.liste(&feuilles);
        } else {
            match self.ir.addr.get(n).map(|o| &o.genre) {
                None | Some(Genre::Bad(_)) => r.missing = true,
                Some(Genre::Fqdn(f)) => r.op.push(format!("fqdn:{}", f.to_lowercase())),
                Some(Genre::Ip(a, b)) => r.iv.push((*a, *b)),
            }
        }
        let r = Rc::new(r);
        self.ca.borrow_mut().insert(n.into(), r.clone());
        r
    }
    fn feuilles(&self, n: &str, vus: &mut HashSet<String>, o: &mut Vec<String>) {
        if vus.insert(n.into()) {
            match self.ir.agrp.get(n) {
                Some(g) => g.members.iter().for_each(|m| self.feuilles(m, vus, o)),
                None => o.push(n.into()),
            }
        }
    }
    fn liste(&self, noms: &[String]) -> Cote {
        let mut r = Cote::default();
        for n in noms {
            let x = self.addr(n);
            r.iv.extend(&x.iv);
            for t in &x.op {
                if !r.op.contains(t) {
                    r.op.push(t.clone());
                }
            }
            r.all |= x.all;
            r.ext |= x.ext;
            r.missing |= x.missing;
        }
        r.iv = merge(&r.iv);
        r
    }
    pub fn cote(&self, noms: &[String], neg: bool) -> Cote {
        let r = self.liste(noms);
        if !neg {
            return r;
        }
        let op = if r.op.is_empty() { vec![] } else { vec![format!("!{}", r.op.join(","))] };
        Cote { iv: invert(&r.iv), op, missing: r.missing, ..Default::default() }
    }
    pub fn un(&self, n: &str) -> Cote {
        self.cote(&[n.to_string()], false)
    }
    pub fn svcs(&self, noms: &[String]) -> Services {
        fn rec(ir: &Ir, noms: &[String], vus: &mut HashSet<String>) -> Option<Vec<Atom>> {
            if noms.iter().any(|n| n == "any") {
                return None;
            }
            let mut o = vec![];
            for n in noms {
                if let Some(g) = ir.sgrp.get(n) {
                    if vus.insert(n.clone()) {
                        o.extend(rec(ir, &g.members, vus)?);
                    }
                } else if let Some(s) = ir.svc.get(n) {
                    o.extend(s.atoms.as_ref()?);
                }
            }
            Some(o)
        }
        let k = noms.join("\0");
        if let Some(r) = self.cs.borrow().get(&k) {
            return r.clone();
        }
        let r = rec(self.ir, noms, &mut HashSet::new()).map(Rc::new);
        self.cs.borrow_mut().insert(k, r.clone());
        r
    }
}

impl Regle {
    /// Garde la règle active sans rien laisser passer ni bloquer : « any » serait dangereux ou inutile ici.
    pub fn vider(&mut self) {
        self.vide = true;
        self.effet = sans_effet(self.pass);
        marque(&mut self.flags, "manual", VIDE);
    }
}
pub const VIDE: &str = "Règle active, mais avec l'adresse provisoire A_COMPLETER : à remplacer par la bonne destination.";
pub fn sans_effet(pass: bool) -> &'static str {
    if pass { "Flux coupé" } else { "Blocage absent" }
}

/// Table de routage déduite des interfaces et des routes.
pub struct Routage(Vec<(i64, i64, String)>);
impl Routage {
    pub fn new(ir: &Ir) -> Self {
        let mut t = vec![];
        for i in ir.ifaces.values() {
            if let Some((a, l)) = i.ip {
                t.push((net_start(a, l), l, i.name.clone()));
            }
        }
        for r in ir.routes_lues().filter(|r| r.on && !r.blackhole) {
            if let Some(i) = ir.route_if(r) {
                t.push((r.net, r.len, i));
            }
        }
        // Adresses des postes du VPN SSL : elles sont derrière lui, quoi que dise la route par défaut.
        t.extend(ir.routes_ssl());
        if !t.is_empty() && !t.iter().any(|x| x.1 == 0) {
            if let Some([w]) = Some(ir.wans().as_slice()).filter(|l| l.iter().all(|w| ir.ifaces.get(w).is_none_or(|i| i.defaut_recu != Some(false)))) {
                t.push((0, 0, w.clone()));
            }
        }
        // Côté Stormshield, la politique IPsec passe avant les routes (pas celle d'un tunnel routé), mais pas avant les réseaux
        // directement raccordés. Un tunnel non créé reste visible : ses flux ne doivent pas passer ailleurs.
        if !ir.fgt {
            let tun: Vec<(i64, i64, String)> = ir.tunnels.iter().filter(|x| !x.par_route()).flat_map(|x| x.prefixes().into_iter().map(|(a, l)| (a, l, x.nom.clone()))).collect();
            let raccordes = ir.ifaces.values().filter(|i| i.ip.is_some()).count();
            for x in t.iter_mut().skip(raccordes) {
                if let Some(y) = tun.iter().filter(|y| y.1 <= x.1 && net_start(x.0, y.1) == y.0).max_by_key(|y| y.1) {
                    x.2 = y.2.clone();
                }
            }
            // Un tunnel routé n'a que la priorité de ses routes.
            let routes = ir.tunnels.iter().filter(|x| x.routee.is_some()).flat_map(|x| x.prefixes().into_iter().map(|(a, l)| (a, l, x.nom.clone())));
            t.splice(0..0, tun.into_iter().chain(routes));
        }
        t.sort_by_key(|x| -x.1);
        Routage(t)
    }
    /// Interface derrière laquelle se trouve un intervalle. `None` : indécidable.
    pub fn iface(&self, a: i64, b: i64) -> Option<String> {
        for (s, l, i) in &self.0 {
            let e = s + taille(*l) - 1;
            if a >= *s && b <= e {
                return Some(i.clone());
            }
            if a <= e && b >= *s {
                return None; // à cheval sur plusieurs réseaux
            }
        }
        None
    }
    /// Un réseau raccordé ou une route, autre que celle par défaut, mène-t-il à cette adresse ?
    pub fn precis(&self, n: i64) -> bool {
        self.0.iter().any(|(s, l, _)| *l > 0 && n >= *s && n < s + taille(*l))
    }
    /// La déduction peut-elle se tromper, parce que l'adresse de certaines interfaces est inconnue ?
    /// Une adresse qui ne suit que la route par défaut est peut-être derrière l'une d'elles ; avec une route plus large aussi.
    pub fn doute(&self, r: &Resolveur, noms: &[String], sans_adresse: &[String]) -> bool {
        if noms.iter().any(|n| n == "any" || n == "internet") {
            return false;
        }
        let c = r.cote(noms, false);
        !sans_adresse.is_empty() || c.iv.iter().any(|&(a, b)| !self.precis(a) || !self.precis(b))
    }
    pub fn deduire(&self, ir: &Ir, r: &Resolveur, noms: &[String], neg: bool) -> Vec<String> {
        if neg || noms.iter().any(|n| n == "any") {
            return vec![];
        }
        if noms.len() == 1 && noms[0] == "internet" {
            return ir.wans();
        }
        let s = r.cote(noms, false);
        if !s.op.is_empty() || s.missing || s.iv.is_empty() {
            return vec![];
        }
        let l = s.iv.iter().map(|&(a, b)| self.iface(a, b)).collect::<Option<Vec<_>>>().map_or(vec![], uniq);
        // Un tunnel pfSense ou OPNsense éteint n'avait pas de route : son flux suit la table, et un blocage doit le voir partout.
        if matches!(ir.source, "pfSense" | "OPNsense") && l.iter().any(|n| ir.tunnel(n).is_some_and(|t| t.arret)) { vec![] } else { l }
    }
}

/* ---------- aides communes à l'écriture ---------- */

/// Objets et services utilisés par les règles et le NAT.
pub fn utilises(ir: &Ir, tout: bool) -> (Ens, Ens) {
    fn rec(g: &Carte<Groupe>, e: &mut Ens, n: &str) {
        if e.add(n) {
            if let Some(x) = g.get(n) {
                x.members.iter().for_each(|m| rec(g, e, m));
            }
        }
    }
    let (mut a, mut s) = (Ens::new(), Ens::new());
    for r in ir.rules.iter().chain(&ir.nats) {
        r.src.iter().chain(&r.dst).for_each(|n| rec(&ir.agrp, &mut a, n));
        r.svc.iter().for_each(|n| rec(&ir.sgrp, &mut s, n));
        if let Some(n) = &r.to_dst {
            rec(&ir.agrp, &mut a, n);
        }
        if let Some(n) = r.to_src.as_ref().filter(|n| !n.starts_with('@')) {
            rec(&ir.agrp, &mut a, n);
        }
        if let Some(n) = &r.to_dst_port {
            rec(&ir.sgrp, &mut s, n);
        }
    }
    for c in ir.rules.iter().flat_map(|r| &r.chemins) {
        c.src.0.iter().chain(&c.dst.0).for_each(|n| rec(&ir.agrp, &mut a, n));
        c.svc.iter().for_each(|n| rec(&ir.sgrp, &mut s, n));
    }
    ir.sdwan.extras.iter().for_each(|n| {
        a.add(n);
    });
    // Communs aux deux familles : les noms DNS, et les services autres qu'ICMPv6.
    for r in ir.six.iter().flat_map(|x| &x.rules) {
        r.src.iter().chain(&r.dst).filter(|n| ir.addr.get(n).is_some_and(|o| matches!(o.genre, Genre::Fqdn(_)))).for_each(|n| rec(&ir.agrp, &mut a, n));
        r.base.svc.iter().filter(|n| ir.svc.has(n) || ir.sgrp.has(n)).for_each(|n| rec(&ir.sgrp, &mut s, n));
    }
    if tout {
        ir.addr.keys().filter(|n| !implicite(n)).for_each(|n| {
            a.add(n);
        });
        ir.agrp.keys().for_each(|n| rec(&ir.agrp, &mut a, n));
        ir.svc.iter().filter(|(_, o)| !o.auto).for_each(|(n, _)| {
            s.add(n);
        });
        ir.sgrp.keys().for_each(|n| rec(&ir.sgrp, &mut s, n));
    }
    (a, s)
}
/// Groupes dans l'ordre où ils peuvent être créés : les sous-groupes d'abord.
pub fn topo(g: &Carte<Groupe>, noms: &Ens) -> Vec<String> {
    fn rec(g: &Carte<Groupe>, vus: &mut HashSet<String>, o: &mut Vec<String>, n: &str) {
        if let Some(x) = g.get(n) {
            if vus.insert(n.into()) {
                x.members.iter().for_each(|m| rec(g, vus, o, m));
                o.push(n.into());
            }
        }
    }
    let (mut vus, mut o) = (HashSet::new(), vec![]);
    noms.iter().for_each(|n| rec(g, &mut vus, &mut o, n));
    o
}

/// Noms de services probablement déjà présents sur un SNS : on préfixe pour ne rien écraser.
const SNS_RESERVES: &str = " http https ssh telnet ftp smtp smtps pop3 pop3s imap imaps ldap ldaps dns dns_udp dns_tcp ntp snmp syslog microsoft-ds microsoft-ts firewall_srv http_proxy any internet broadcast ephemeral_fw none all all_v4 all_v6 sip mysql mssql bgp rdp smb dhcp tftp ike radius kerberos nfs rtsp pptp l2tp samba socks squid winrm ping traceroute vnc h323 irc nntp rip whois finger gopher talk uucp rlogin rsh rexec ";

/// Attribue des noms valides et uniques pour l'équipement cible.
pub struct Nommeur {
    max: usize,
    sns: bool,
    pris: HashSet<String>,
    pub map: Carte<String>,
}
impl Nommeur {
    pub fn new(max: usize, sns: bool) -> Self {
        Nommeur { max, sns, pris: HashSet::new(), map: Carte::new() }
    }
    pub fn get(&mut self, cle: &str, voulu: &str) -> String {
        if let Some(n) = self.map.get(cle) {
            return n.clone();
        }
        let mut b = if self.sns {
            let s: String = voulu.chars().filter_map(sans_accent).collect();
            remplace_suites(&s, |c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')), '_')
        } else {
            remplace_suites(voulu, |c| matches!(c, '"' | '\'' | '\\' | '<' | '>' | '(' | ')' | '#' | '\r' | '\n'), '_')
        };
        if self.sns && (SNS_RESERVES.contains(&format!(" {} ", b.to_lowercase())) || a_prefixe(&b, &["Firewall_", "Network_"])) {
            b = format!("FGT_{b}");
        }
        if !self.sns && matches!(b.to_lowercase().as_str(), "all" | "none" | "always") {
            b = format!("SNS_{b}");
        }
        b = tronque(&b, self.max);
        if b.is_empty() {
            b = "objet".into();
        }
        let (mut n, mut i) = (b.clone(), 2);
        while self.pris.contains(&n.to_lowercase()) {
            let s = format!("_{i}");
            n = tronque(&b, self.max - s.len()) + &s;
            i += 1;
        }
        self.pris.insert(n.to_lowercase());
        self.map.set(cle, n.clone());
        n
    }
}

/// Devenir d'une règle source.
#[derive(Clone, Debug)]
pub struct Trace {
    pub de: String,
    pub nom: String,
    pub on: bool,
    pub vers: String,
    pub flags: Vec<Marque>,
    pub off: bool,
    pub pass: bool,
    /// Ce que la conversion change pour le trafic.
    pub effet: &'static str,
    /// Flux visé, pour savoir ce qui serait coupé.
    pub flux: String,
}
impl Trace {
    pub fn flux(x: &Regle) -> String {
        if !x.origine.is_empty() {
            return x.origine.clone();
        }
        let l = |neg: bool, v: &[String]| format!("{}{}", if neg { "tout sauf " } else { "" }, if v.is_empty() { "?".into() } else { premiers(v, 3) });
        format!("{} → {}, {}", l(x.src_neg, &x.src), l(x.dst_neg, &x.dst), l(false, &x.svc))
    }
    pub fn tunnel(&self) -> bool {
        self.de.starts_with("VPN ")
    }
    /// Élément actif à l'origine qui n'a pas pu être traduit fidèlement.
    pub fn a_regler(&self) -> bool {
        self.on && self.off
    }
}
#[derive(Clone, Debug)]
pub struct Fichier {
    pub id: &'static str,
    pub nom: &'static str,
    pub label: &'static str,
    pub texte: String,
}
pub struct Sortie {
    pub fichiers: Vec<Fichier>,
    pub trace: Vec<Trace>,
    pub renommes: Vec<(String, String)>,
    pub points: Vec<Point>,
    pub noms: Noms,
}
/// Noms déjà donnés sur la cible, pour écrire la suite sans conflit.
pub struct Noms {
    pub addr: Nommeur,
    pub svc: Nommeur,
    /// Politiques FortiGate. Sans usage vers Stormshield.
    pub regles: Nommeur,
}

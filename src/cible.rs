//! Équipement cible : ses vrais ports, lus dans sa conf ou, à défaut, dans la table des modèles.
//!
//! Seules les interfaces en sont gardées, pour les proposer et relever les erreurs de saisie.
//! Règles et objets de la cible ne servent qu'à savoir si un port est déjà utilisé : rien n'en est
//! converti ni écrit.

use crate::ecrit_ifs::port_sns;
use crate::json::J;
use crate::modele::*;
use crate::outils::*;
use crate::{detecter, lit_fgt, lit_sns};
use std::collections::{HashMap, HashSet};

/// Interface présente sur la cible.
#[derive(Clone, Debug, Default)]
pub struct Port {
    /// Nom attendu dans « Nom cible » : celui que citent les règles.
    pub nom: String,
    /// Stormshield : nom système (`ethernet1`), celui des commandes d'interfaces.
    pub sys: String,
    pub genre: TypeIf,
    /// Nature lisible, avec le VLAN ou les ports membres.
    pub quoi: String,
    pub adresses: Vec<(i64, i64)>,
    /// Adresse reçue par DHCP ou PPPoE.
    pub dynamique: bool,
    pub off: bool,
    pub wan: bool,
    /// Agrégat, pont ou commutateur dont il fait partie.
    pub membre: Option<String>,
    pub zone: Option<String>,
    /// Porte un VLAN.
    pub porte: bool,
    /// Cité par une règle, une route ou un tunnel de la cible.
    pub cite: bool,
    /// Renseigné quand la cible a plusieurs VDOM.
    pub vdom: String,
    /// Alias ou repère en façade.
    pub note: String,
    /// Modèle : usage habituel de ce port, qui le rend peu sûr pour du trafic.
    pub reserve: Option<&'static str>,
}
impl Port {
    pub fn utilise(&self) -> bool {
        self.reserve.is_some() || self.membre.is_some() || !self.adresses.is_empty() || self.dynamique || self.cite
    }
    pub fn description(&self) -> String {
        let mut l = vec![self.quoi.clone()];
        if !self.sys.is_empty() && self.sys != self.nom {
            l.push(self.sys.clone());
        }
        l.push(clean(&self.note));
        l.extend(self.adresses.iter().map(|&x| adresse(x)));
        for (oui, t) in [(self.dynamique, "adresse par DHCP ou PPPoE"), (self.wan, "WAN"), (self.off, "désactivé"), (self.porte, "porte un VLAN"), (self.cite, "déjà cité par une règle, une route ou un tunnel")] {
            if oui {
                l.push(t.into());
            }
        }
        l.extend(self.reserve.iter().map(|r| r.to_string()));
        l.extend(self.membre.iter().map(|m| format!("déjà membre de « {m} »")));
        l.extend(self.zone.iter().map(|z| format!("zone « {z} »")));
        if !self.vdom.is_empty() {
            l.push(format!("VDOM {}", self.vdom));
        }
        l.retain(|x| !x.is_empty());
        l.join(", ")
    }
}
#[derive(Clone, Debug, Default)]
pub struct Cible {
    pub fgt: bool,
    pub ports: Vec<Port>,
    pub zones: Vec<(String, Vec<String>)>,
    /// Modèle dont vient la liste, quand aucune conf cible n'est chargée.
    pub modele: Option<String>,
    /// Modèle dont seuls quelques noms d'usage sont publiés, sans leur nom système.
    pub incertain: bool,
    /// Mise en garde propre au modèle.
    pub note: String,
    /// Modèle et version lus dans l'en-tête de la conf cible. Vides s'ils n'y sont pas.
    pub equipement: String,
    pub version: String,
}

pub const ADMIN: &str = "port d'administration ou HA, à vérifier";

/// Remarque sur une ligne du tableau des interfaces.
#[derive(Clone, Debug)]
pub struct Avis {
    pub iface: String,
    pub sev: &'static str,
    pub msg: String,
    /// Port physique absent de la cible, ou donné deux fois : code de retour 2.
    pub bloquant: bool,
    /// À reprendre dans le rapport (faux si une autre ligne le dit déjà).
    pub point: bool,
}
/// Port proposé, jamais appliqué sans l'accord de l'utilisateur.
#[derive(Clone, Debug)]
pub struct Proposition {
    pub iface: String,
    pub port: String,
    pub raison: String,
}

fn adresse((a, l): (i64, i64)) -> String {
    format!("{}/{l}", n2ip(a))
}
fn produit(fgt: bool) -> &'static str {
    if fgt { "FortiGate" } else { "Stormshield" }
}

/// Modèle et version annoncés par « #config-version=FGT60F-7.4.4-… ». `3H0E` est un 300E, `1K5D` un 1500D.
fn entete(texte: &str) -> (String, String) {
    let Some(r) = texte.lines().take(20).find_map(|l| l.trim().trim_start_matches('\u{feff}').strip_prefix("#config-version=")) else { return Default::default() };
    let mut m = r.split([':', '-']);
    let code = m.next().unwrap_or("");
    let n = code.trim_start_matches(|c: char| !c.is_ascii_digit());
    let c: Vec<char> = n.chars().collect();
    let modele = match c[..] {
        _ if code.contains("VM") => String::new(),
        [a, 'H', b, ..] if b.is_ascii_digit() => format!("{a}0{b}{}", &n[3..]),
        [a, 'K', b, ..] if b.is_ascii_digit() => format!("{a}{b}00{}", &n[3..]),
        _ => n.to_string(),
    };
    let v = m.next().filter(|v| v.split('.').count() == 3 && v.split('.').all(chiffres)).unwrap_or("");
    (modele, v.into())
}

/// Lit la conf de la cible. `source_fgt` : la source est un FortiGate, la cible doit donc être un Stormshield.
pub fn lire(texte: &str, source_fgt: bool) -> Result<Cible, String> {
    let (voulu, trouve) = (produit(!source_fgt), detecter(texte));
    if texte.contains('\0') {
        return Err(format!("conf cible illisible : fichier binaire ou chiffré. Charger une conf {voulu} en texte."));
    }
    match trouve {
        None => return Err(format!("conf cible non reconnue. Charger la conf du {voulu} cible, même presque vide.")),
        Some(f) if f == source_fgt => return Err(format!("cette conf cible est celle d'un {}, comme la source. Charger celle du {voulu} cible.", produit(f))),
        _ => {}
    }
    let (equipement, version) = if source_fgt { Default::default() } else { entete(texte) };
    let mut c = Cible { fgt: !source_fgt, equipement, version, ..Default::default() };
    if c.fgt {
        let vd = lit_fgt::vdoms(texte);
        if vd.is_empty() {
            c.ajouter(&lit_fgt::lire(texte, ""), "");
        }
        for v in &vd {
            c.ajouter(&lit_fgt::lire(texte, v), if vd.len() > 1 { v } else { "" });
        }
    } else {
        c.ajouter(&lit_sns::lire(texte, &[]), "");
    }
    if c.ports.is_empty() {
        let aide = if c.fgt { "Il faut la section « config system interface »." } else { "Ajouter le résultat de CONFIG NETWORK INTERFACE SHOW." };
        return Err(format!("aucune interface dans la conf cible. {aide}"));
    }
    Ok(c)
}

impl Cible {
    fn ajouter(&mut self, ir: &Ir, vdom: &str) {
        let mut membre: HashMap<&str, &str> = HashMap::new();
        for i in ir.ifaces.values() {
            i.membres.iter().for_each(|m| { membre.insert(m, &i.name); });
        }
        for (_, n, l) in ir.groupes.iter().filter(|g| g.0 == "commutateur") {
            l.iter().for_each(|m| { membre.insert(m, n); });
        }
        let zone = |n: &str| ir.groupes.iter().find(|g| g.0 == "zone" && g.2.iter().any(|x| x == n)).map(|g| g.1.clone());
        let mut cites = cites(ir);
        // Un PPPoE lu côté FortiGate est rangé dans un modem à part : il revient à son port.
        let modems: HashSet<&str> = ir.ifaces.values().filter(|i| i.genre == TypeIf::Modem).map(|i| i.parent.as_str()).collect();
        let par_modem: Vec<String> = ir.ifaces.values().filter(|i| i.genre == TypeIf::Modem && cites.contains(&i.name)).map(|i| i.parent.clone()).collect();
        cites.extend(par_modem);
        let porteurs: HashSet<&str> = ir.ifaces.values().filter(|i| i.genre == TypeIf::Vlan).map(|i| i.parent.as_str()).collect();
        for i in ir.ifaces.values().filter(|i| i.genre != TypeIf::Modem) {
            let n = i.name.as_str();
            // Un nom vu seulement dans une règle n'est pas un port de la cible.
            if i.genre == TypeIf::Inconnu && !membre.contains_key(n) {
                continue;
            }
            if let Some(p) = self.ports.iter_mut().find(|p| p.nom == n) {
                p.cite |= cites.contains(n);
                continue;
            }
            let genre = if i.genre == TypeIf::Inconnu { TypeIf::Port } else { i.genre.clone() };
            self.ports.push(Port {
                nom: n.into(), sys: if ir.fgt { String::new() } else { i.alias.clone() }, quoi: match &genre { TypeIf::Port => "Port".into(), TypeIf::Autre(t) => t.clone(), _ => i.libelle() }, genre,
                adresses: i.ip.into_iter().chain(i.secondaires.iter().copied()).collect(), dynamique: i.dhcp || i.pppoe.is_some() || modems.contains(n), off: i.off, wan: i.wan,
                membre: membre.get(n).map(|m| m.to_string()), zone: zone(n), porte: porteurs.contains(n), cite: cites.contains(n), vdom: vdom.into(), note: if ir.fgt { i.alias.clone() } else { String::new() }, reserve: None,
            });
        }
        for (_, n, l) in ir.groupes.iter().filter(|g| g.0 == "zone" && !g.2.is_empty()) {
            if !self.zones.iter().any(|z| z.0 == *n) {
                self.zones.push((n.clone(), l.clone()));
            }
        }
    }
    /// Un nom Stormshield ne tient pas compte de la casse, un nom FortiGate si.
    pub fn port(&self, n: &str) -> Option<&Port> {
        self.ports.iter().find(|p| p.nom == n).or_else(|| self.ports.iter().find(|p| !self.fgt && p.nom.eq_ignore_ascii_case(n)))
    }
    /// Ports physiques que l'écriture peut régler : nom attendu, en minuscules, et nom système.
    pub fn physiques(&self) -> HashMap<String, String> {
        let sys = |s: &str| s.strip_prefix("ethernet").is_some_and(chiffres);
        self.ports.iter().filter_map(|p| match p.genre {
            TypeIf::Port | TypeIf::Pont | TypeIf::Agregat if self.fgt => Some((p.nom.to_lowercase(), p.nom.clone())),
            TypeIf::Port if sys(&p.sys) => Some((p.nom.to_lowercase(), p.sys.clone())),
            _ => None,
        }).collect()
    }
    pub fn json(&self) -> J {
        let t = |s: &str| J::T(s.into());
        J::O(vec![
            ("dir", t(if self.fgt { "fgt" } else { "sns" })),
            ("model", t(self.modele.as_deref().unwrap_or(""))),
            ("sure", J::B(!self.incertain)),
            ("note", t(&self.note)),
            ("ports", J::L(self.ports.iter().filter(|p| p.genre != TypeIf::Tunnel).map(|p| J::O(vec![
                ("name", t(&p.nom)), ("text", t(&p.description())), ("port", J::B(p.genre == TypeIf::Port)), ("used", J::B(p.utilise())), ("admin", J::B(p.reserve == Some(ADMIN))),
            ])).collect())),
            ("zones", J::L(self.zones.iter().map(|(n, l)| J::O(vec![("name", t(n)), ("text", t(&l.join(", ")))])).collect())),
        ])
    }
}

/// Interfaces citées par une règle, un NAT, une route ou un tunnel.
fn cites(ir: &Ir) -> HashSet<String> {
    let mut o = HashSet::new();
    let mut voir = |n: &str| {
        let n = n.trim_start_matches('!');
        if !n.is_empty() {
            o.insert(n.to_string());
        }
    };
    for r in ir.rules.iter().chain(&ir.nats).chain(ir.six.iter().flat_map(|x| &x.rules).map(|r| &r.base)) {
        r.sif.iter().chain(&r.dif).for_each(|n| voir(n));
        r.to_src.iter().filter_map(|t| t.strip_prefix("@if:")).for_each(&mut voir);
    }
    ir.routes_lues().for_each(|r| voir(&r.ifc));
    ir.six.iter().flat_map(|x| &x.routes).for_each(|r| voir(&r.ifc));
    ir.tunnels.iter().for_each(|t| voir(&t.ifc));
    ir.sdwan.membres.iter().for_each(|m| voir(&m.ifc));
    o
}
/// Port physique de la source, ou nom vu dans une règle, qui doit exister sur la cible.
fn attendu(i: &Iface) -> bool {
    matches!(i.genre, TypeIf::Port | TypeIf::Inconnu)
}

/// Contrôle les noms cibles choisis. Sans cible, seul un port donné deux fois est relevé.
pub fn verifier(ir: &Ir, cible: Option<&Cible>) -> (Vec<Avis>, Vec<Proposition>) {
    let cites = cites(ir);
    let porteurs: HashSet<&str> = ir.ifaces.values().filter(|i| i.a_creer()).flat_map(|i| i.membres.iter().chain([&i.parent])).map(String::as_str).collect();
    let choisi = |i: &Iface| !i.to.is_empty() && i.to != i.name;
    let compte = |i: &Iface| choisi(i) || i.adressee() || cites.contains(&i.name) || porteurs.contains(i.name.as_str());
    let l: Vec<&Iface> = ir.ifaces.values().filter(|i| (attendu(i) && compte(i)) || i.a_creer()).collect();
    let mut o: Vec<Avis> = vec![];
    let mut dire = |i: &Iface, sev, msg: String, bloquant, point| o.push(Avis { iface: i.name.clone(), sev, msg, bloquant, point });

    let mut par: HashMap<String, Vec<&Iface>> = HashMap::new();
    l.iter().for_each(|i| par.entry(ir.map_if(&i.name).to_lowercase()).or_default().push(i));
    let mut dits: HashSet<String> = HashSet::new();
    for i in l.iter().filter(|i| attendu(i)) {
        let n = ir.map_if(&i.name);
        let autres: Vec<&str> = par[&n.to_lowercase()].iter().map(|x| x.name.as_str()).filter(|x| !x.eq_ignore_ascii_case(&i.name)).collect();
        if !autres.is_empty() {
            let deja = ir.issues.iter().any(|p| p.msg.contains("plusieurs interfaces") && p.msg.contains(&format!("« {n} »")));
            dire(i, "manual", format!("Port cible « {n} » donné aussi à : {}. Chaque interface doit avoir son propre port.", autres.join(", ")), true, dits.insert(n.to_lowercase()) && !deja);
        }
    }
    let Some(c) = cible else { return (o, vec![]) };
    let mut propositions = vec![];
    for i in l {
        let n = ir.map_if(&i.name);
        let zone = c.zones.iter().any(|z| z.0 == n);
        if i.a_creer() {
            // Une interface à créer ne doit pas en écraser une qui existe.
            if let Some(p) = c.port(&n) {
                let physique = p.genre == TypeIf::Port;
                dire(i, if physique { "manual" } else { "verify" }, format!("« {n} » existe déjà sur la cible ({}) : {}.", p.description(), if physique { "changer le nom cible" } else { "vérifier que c'est la même interface, ou changer le nom cible" }), false, true);
            } else if zone {
                dire(i, "manual", format!("« {n} » est déjà le nom d'une zone de la cible : changer le nom cible."), false, true);
            }
            continue;
        }
        let Some(p) = c.port(&n) else {
            if zone {
                dire(i, "verify", format!("« {n} » est une zone de la cible, pas un port : elle convient aux règles, pas à un réglage d'interface."), false, true);
                continue;
            }
            if c.incertain {
                continue;
            }
            let autre = c.ports.iter().find(|p| p.nom.eq_ignore_ascii_case(&n) || (!p.sys.is_empty() && p.sys.eq_ignore_ascii_case(&n)) || (!c.fgt && port_sns(&n).is_some_and(|s| s == p.sys)));
            let aide = autre.map_or(String::new(), |p| if p.sys.eq_ignore_ascii_case(&n) { format!(" « {n} » est son nom système : indiquer « {} ».", p.nom) } else { format!(" Le nom à indiquer est sans doute « {} ».", p.nom) });
            match &c.modele {
                Some(m) => dire(i, "verify", format!("« {n} » n'est pas un port du modèle {m}. Choisir un port de la liste, sauf si cette interface a été créée sur la cible.{aide}"), false, true),
                None if choisi(i) => dire(i, "manual", format!("Port « {n} » absent de la conf cible.{aide}"), true, true),
                None => dire(i, "manual", format!("Aucun port cible choisi, et « {n} » n'existe pas dans la conf cible.{aide}"), true, true),
            }
            if let Some(ip) = i.ip {
                let mut l = c.ports.iter().filter(|p| p.adresses.contains(&ip) && p.wan == i.wan && p.membre.is_none() && !matches!(p.genre, TypeIf::Tunnel | TypeIf::Autre(_)) && !par.contains_key(&p.nom.to_lowercase()));
                if let (Some(p), None) = (l.next(), l.next()) {
                    propositions.push(Proposition { iface: i.name.clone(), port: p.nom.clone(), raison: format!("même adresse {}, même côté {}", adresse(ip), if i.wan { "WAN" } else { "interne" }) });
                }
            }
            continue;
        };
        if i.genre == TypeIf::Port && !(p.genre == TypeIf::Port || (c.fgt && matches!(p.genre, TypeIf::Agregat | TypeIf::Pont))) {
            dire(i, "verify", format!("« {n} » n'est pas un port physique sur la cible ({}).", p.description()), false, true);
        }
        let hote = ir.ifaces.values().find(|x| matches!(x.genre, TypeIf::Agregat | TypeIf::Pont) && x.membres.contains(&i.name));
        if let Some(m) = p.membre.as_ref().filter(|m| !hote.is_some_and(|h| ir.map_if(&h.name) == **m)) {
            dire(i, "manual", if c.modele.is_some() {
                format!("Port « {n} » : membre de « {m} » en sortie d'usine. Le libérer avant l'import.")
            } else {
                format!("Port « {n} » déjà membre de « {m} » sur la cible : le libérer avant l'import, ou choisir un autre port.")
            }, false, true);
        }
        if let Some(m) = p.reserve {
            dire(i, "verify", format!("Port « {n} » : {m}. Vérifier qu'il est libre sur l'équipement, ou le libérer avant l'import."), false, true);
        }
        let porte = if p.dynamique { "reçoit déjà son adresse par DHCP ou PPPoE".into() } else { format!("porte déjà {}", p.adresses.iter().map(|&x| adresse(x)).collect::<Vec<_>>().join(", ")) };
        if p.dynamique || !p.adresses.is_empty() {
            if hote.is_some() {
                dire(i, "verify", format!("Port « {n} » : {porte} sur la cible. Un membre d'agrégat ou de pont ne doit avoir aucune adresse."), false, true);
            } else if let Some(ip) = i.ip.filter(|ip| p.dynamique || p.adresses[0] != *ip) {
                dire(i, "verify", format!("Port « {n} » : {porte} sur la cible, la source demande {}. Vérifier que c'est le bon port, pour ne pas perdre l'accès.", adresse(ip)), false, true);
            } else if (i.dhcp || i.pppoe.is_some()) && !p.dynamique {
                dire(i, "verify", format!("Port « {n} » : {porte} sur la cible, la source demande une adresse par DHCP ou PPPoE."), false, true);
            }
        }
        if hote.is_some() && p.cite {
            dire(i, "verify", format!("Port « {n} » cité par une règle, une route ou un tunnel de la cible : l'en retirer avant de le mettre dans un agrégat ou un pont."), false, true);
        }
        if p.wan && !i.wan && i.adressee() {
            dire(i, "verify", format!("Port « {n} » : côté WAN sur la cible, interne dans la source."), false, true);
        }
        if !p.vdom.is_empty() && p.vdom != "root" {
            dire(i, "verify", format!("Port « {n} » dans le VDOM « {} » de la cible, alors que les commandes sont écrites pour « root ».", p.vdom), false, true);
        }
    }
    (o, propositions)
}

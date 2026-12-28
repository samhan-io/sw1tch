//! Serveurs et relais DHCP de pfSense et d'OPNsense : ISC, Kea et dnsmasq.
//!
//! Seul le service en marche est repris, et une interface n'a jamais deux serveurs. L'écriture est celle de
//! `reseau`, avec ses garde-fous. Les clés (OMAPI, mises à jour DNS) ne sont jamais lues.

use super::*;
use crate::reseau::{mac_valide, Dhcp};
use crate::vpn::inter;

/// Réglages sans équivalent sûr, nommés au rapport sans leur valeur.
const NOMS: [(&str, &str); 26] = [
    ("domainsearchlist", "domaines de recherche"), ("domain_search", "domaines de recherche"), ("tftp", "serveur TFTP (option 66)"), ("tftp_server_name", "serveur TFTP (option 66)"),
    ("bootfilename", "fichier de démarrage (option 67)"), ("ldap", "serveur LDAP (option 95)"), ("interface_mtu", "MTU"), ("minsecs", "délai de réponse"), ("custom_kea_config", "réglages Kea libres"),
    ("maxleasetime", "durée maximale de bail"), ("filename32", "démarrage UEFI"), ("filename64", "démarrage UEFI"), ("filename32arm", "démarrage UEFI"), ("filename64arm", "démarrage UEFI"),
    ("uefihttpboot", "démarrage UEFI"), ("filenameipxe", "démarrage iPXE"), ("rootpath", "démarrage réseau (racine)"), ("static_routes", "routes distribuées"), ("classless_static_route", "routes distribuées"),
    ("time_servers", "serveur de temps (option 4)"), ("v6_only_preferred", "option 108"), ("v4_dnr", "option 162"), ("server_hostname", "nom du serveur de démarrage"), ("gateway", "passerelle"), ("dnsserver", "DNS"), ("numberoptions", "options DHCP libres"),
];
/// Réglages actifs par leur seule présence, sur pfSense comme dans l'ancien serveur d'OPNsense.
const DRAPEAUX: [(&str, &str); 8] = [
    ("ddnsupdate", "mises à jour DNS"), ("ignorebootp", "BOOTP ignoré"), ("nonak", "refus silencieux"), ("ignoreclientuids", "identifiants clients ignorés"), ("ignoreuids", "identifiants clients ignorés"),
    ("wpad", "adresse de proxy (WPAD)"), ("omapi", "OMAPI"), ("disableauthoritative", "serveur non prioritaire"),
];
/// Lus ailleurs, sans effet sur les postes, ou secrets.
const TUS: &str = " enable range pool gateway dnsserver domain defaultleasetime staticmap winsserver ntpserver denyunknown mac_allow mac_deny failover_peerip failover_split netboot nextserver filename numberoptions staticarp \
    descr description statsgraph disablepingcheck dhcpleaseinlocaltime ddnsdomain ddnsdomainprimary ddnsdomainsecondary ddnsdomainkeyname ddnsdomainkey ddnsdomainkeyalgorithm ddnsdomainalgorithm ddnsclientupdates ddnsforcehostname \
    omapiport omapi_port omapikey omapi_key omapialgorithm omapi_key_algorithm alwaysbroadcast mac cid ipaddr hostname arp_table_static_entry dnsreg earlydnsregpolicy ";

fn mac(s: &str) -> String {
    s.trim().to_lowercase().replace('-', ":")
}
fn liste(s: &str) -> impl Iterator<Item = &str> {
    s.split([',', ' ', '\n', ';']).map(str::trim).filter(|x| !x.is_empty())
}
/// Adresses IPv4 d'une liste, dans l'ordre et sans doublon. `soi` remplace 0.0.0.0.
fn adresses<'a>(l: impl IntoIterator<Item = &'a str>, soi: Option<i64>) -> Vec<i64> {
    let mut o = vec![];
    for a in l.into_iter().flat_map(liste).filter_map(ip2n).filter_map(|a| if a == 0 { soi } else { Some(a) }) {
        if !o.contains(&a) {
            o.push(a);
        }
    }
    o
}
fn textes<'a>(n: &'a Noeud, c: &str) -> Vec<&'a str> {
    n.chemin(c).into_iter().map(|e| e.texte.trim()).collect()
}
/// Durée en secondes ; démesurée, elle vaut le maximum.
fn duree(s: &str) -> Option<i64> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().unwrap_or(i64::MAX))
}
fn va(v: Iv) -> String {
    format!("{} à {}", n2ip(v.0), n2ip(v.1))
}
/// Nom de fichier sans risque dans une commande.
fn fichier_sur(f: &str) -> bool {
    f.len() <= 127 && f.chars().all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c))
}

/// Plage de dnsmasq, avec son mode « static ».
type PlageDm<'a> = (&'a Noeud, Iv, bool);

/// Qui peut recevoir une adresse d'une plage ISC.
struct Acces {
    plage: Iv,
    /// Machines connues exigées ; `Some(true)` : déclarées sur cette interface seulement.
    connues: Option<bool>,
    permis: Vec<String>,
    refus: Vec<String>,
}
impl Acces {
    fn restreint(&self) -> bool {
        self.connues.is_some() || !self.permis.is_empty()
    }
    /// Une MAC partielle vise toutes les machines qui commencent ainsi.
    fn refuse(&self, m: &str) -> bool {
        self.refus.iter().any(|p| m.starts_with(p.as_str()))
    }
    fn admet(&self, m: &str, ici: &HashSet<String>, partout: &HashSet<String>, kea: bool) -> bool {
        let listee = self.permis.iter().any(|p| m.starts_with(p.as_str()));
        let (libre, ici) = (self.permis.is_empty(), ici.contains(m));
        !self.refuse(m) && match self.connues {
            None => libre || listee,
            Some(false) => partout.contains(m) && (libre || listee),
            // ISC : déclarée ici, ou bien listée et déclarée ailleurs. Kea : déclarée ici, et listée s'il y a une liste.
            Some(true) if kea => ici && (libre || listee),
            Some(true) => partout.contains(m) && (ici || listee),
        }
    }
}

/// Interface tenue par un service DHCP activé, que son serveur soit écrit ou non.
#[derive(Clone)]
pub(super) struct Tenu {
    ifc: String,
    service: &'static str,
    /// Il avait une plage, une réservation ou une restriction.
    plein: bool,
    /// Pourquoi il n'est pas écrit, s'il ne l'est pas.
    raison: &'static str,
}

impl<'a> Pf<'a> {
    pub(super) fn dhcp(&mut self) {
        // Le plus récent d'abord : l'ancien serveur ISC peut rester écrit sans être encore installé.
        if self.opn {
            self.dhcp_kea();
            self.dhcp_dnsmasq();
        }
        self.dhcp_isc();
        self.relais();
    }

    /* ---------- commun ---------- */

    fn reseaux_de(&self, n: &str) -> Vec<Iv> {
        self.ir.ifaces.get(n).map_or(vec![], |i| i.ip.into_iter().chain(i.secondaires.iter().copied()).map(|(a, l)| (net_start(a, l), net_start(a, l) + taille(l) - 1)).collect())
    }
    fn adresse_de(&self, n: &str) -> Option<i64> {
        self.ir.ifaces.get(n).and_then(|i| i.ip).map(|x| x.0)
    }
    /// Adresse du pare-feu, sur cette interface, dans ce réseau.
    fn soi(&self, n: &str, net: Iv) -> Option<i64> {
        self.ir.ifaces.get(n).and_then(|i| i.ip.into_iter().chain(i.secondaires.iter().copied()).map(|x| x.0).find(|a| net.0 <= *a && *a <= net.1))
    }
    /// Interface active dont le réseau contient cette adresse : clé et nom.
    fn iface_de(&self, a: i64) -> Option<(String, String)> {
        let mut l: Vec<_> = self.noms.iter().filter(|(k, n)| !self.eteintes.contains(*k) && self.reseaux_de(n).iter().any(|r| r.0 <= a && a <= r.1)).collect();
        l.sort();
        l.first().map(|(k, n)| (k.to_string(), n.to_string()))
    }
    fn domaine_systeme(&self) -> String {
        self.un("system").map_or("", |s| s.t("domain")).to_string()
    }
    /// Bail accepté par le FortiGate : hors de ses limites, la plus proche est écrite.
    fn bail(&mut self, ifc: &str, v: i64) -> Option<i64> {
        let b = if v == 0 { 0 } else { v.clamp(300, 8_640_000) };
        if b != v {
            self.ir.point("verify", format!("Serveur DHCP {ifc}"), format!("Le bail d'origine{} est hors des limites du FortiGate (300 à 8640000 secondes) : {b} secondes sont écrites.", if v == i64::MAX { String::new() } else { format!(" ({v} secondes)") }));
        }
        Some(b)
    }
    /// Retire des plages et des réservations les adresses du pare-feu, de réseau et de diffusion : aucun poste ne doit les recevoir.
    fn degager(&mut self, d: &mut Dhcp) {
        let Some(i) = self.ir.ifaces.get(&d.ifc) else { return };
        let mut hors = vec![];
        for (a, l) in i.ip.into_iter().chain(i.secondaires.iter().copied()) {
            hors.push((a, a));
            if l < 31 {
                let (debut, fin) = (net_start(a, l), net_start(a, l) + taille(l) - 1);
                hors.extend([(debut, debut), (fin, fin)]);
            }
        }
        let lieu = format!("Serveur DHCP {}", d.ifc);
        // Deux plages qui se chevauchent n'en font qu'une.
        d.plages = merge(&d.plages);
        let retirees = inter(&d.plages, &hors);
        if !retirees.is_empty() {
            d.plages = inter(&d.plages, &invert(&hors));
            self.ir.point("verify", lieu.clone(), format!("La plage contenait des adresses du pare-feu, de réseau ou de diffusion ({}) : elles sont retirées.", retirees.iter().map(|v| if v.0 == v.1 { n2ip(v.0) } else { va(*v) }).collect::<Vec<_>>().join(", ")));
        }
        let (bonnes, prises): (Vec<_>, Vec<_>) = std::mem::take(&mut d.reserves).into_iter().partition(|r| !hors.iter().any(|h| h.0 == r.0));
        d.reserves = bonnes;
        for (a, m, _) in prises {
            self.ir.point("manual", lieu.clone(), format!("Réservation de {} pour {m} non reprise : adresse du pare-feu, de réseau ou de diffusion.", n2ip(a)));
        }
    }
    fn tenir(&mut self, ifc: &str, service: &'static str, plein: bool, raison: &'static str) {
        self.dhcp_tenus.push(Tenu { ifc: ifc.into(), service, plein, raison });
    }
    /// Tient les interfaces de ces clés ; sans aucune clé, toutes les interfaces actives.
    fn tenir_cles(&mut self, cles: &[String], service: &'static str, raison: &'static str) {
        let l: Vec<String> = self.noms.iter().filter(|(k, _)| !self.eteintes.contains(*k) && (cles.is_empty() || cles.contains(k))).map(|x| x.1.clone()).collect();
        for n in l {
            self.tenir(&n, service, true, raison);
        }
    }
    /// Ajoute un serveur, sauf si un autre service tient déjà cette interface. `plein` : il servait ou refusait quelqu'un.
    fn poser_serveur(&mut self, mut d: Dhcp, service: &'static str, plein: bool) {
        self.degager(&mut d);
        let reseaux = self.reseaux_de(&d.ifc);
        let tenus: Vec<Tenu> = self.dhcp_tenus.iter().filter(|t| t.ifc == d.ifc && t.service != service).cloned().collect();
        let ecrit = |t: &Tenu| self.ir.dhcp.iter().any(|x| x.ifc == t.ifc && x.id == t.service && !x.plages.is_empty() && x.plages.iter().all(|v| reseaux.iter().any(|r| r.0 <= v.0 && v.1 <= r.1)));
        // Seul un service qui ne servait rien cède la place : l'autre ouvrirait sinon un accès qui était fermé.
        let bloque = tenus.iter().filter(|t| t.plein || !plein).max_by_key(|t| ecrit(t));
        let quoi = format!("{}, {} réservation(s)", if d.plages.is_empty() { "aucune plage utilisable".into() } else { d.plages.iter().map(|v| va(*v)).collect::<Vec<_>>().join(", ") }, d.reserves.len());
        let message = match (bloque, tenus.first()) {
            (Some(t), _) if ecrit(t) => format!("Deux services DHCP étaient activés sur cette interface : celui de {} est repris, celui de {service} ne l'est pas ({quoi}). Vérifier lequel répondait.", t.service),
            (Some(t), _) => format!("Deux services DHCP étaient activés sur cette interface : {} et {service}. Celui de {} n'est pas écrit ({}), et celui de {service} ne prend pas sa place ({quoi}) : il pourrait servir des machines qui étaient refusées. Vérifier lequel répondait, puis refaire ce serveur à la main.", t.service, t.service, t.raison),
            (None, Some(t)) => format!("Deux services DHCP étaient activés sur cette interface : celui de {service} est repris, celui de {} ne l'est pas ({}). Vérifier lequel répondait.", t.service, t.raison),
            (None, None) => String::new(),
        };
        let bloque = bloque.is_some();
        if !message.is_empty() {
            self.ir.point("manual", format!("Serveur DHCP {}", d.ifc), message);
        }
        if bloque {
            return;
        }
        self.ir.dhcp.retain(|x| x.ifc != d.ifc || x.id == service);
        self.dhcp_tenus.retain(|t| t.ifc != d.ifc || t.service == service);
        self.tenir(&d.ifc, service, plein, if d.plages.is_empty() { "aucune plage utilisable" } else { "plage hors du réseau de l'interface" });
        if d.dns.len() > 4 {
            d.notes.push(format!("DNS au-delà du quatrième ({})", d.dns.split_off(4).into_iter().map(n2ip).collect::<Vec<_>>().join(", ")));
        }
        for (l, n, quoi) in [(&mut d.ntp, 3, "serveurs de temps"), (&mut d.wins, 2, "serveurs WINS")] {
            if l.len() > n {
                d.notes.push(format!("{quoi} en trop ({})", l.split_off(n).into_iter().map(n2ip).collect::<Vec<_>>().join(", ")));
            }
        }
        d.id = service.into();
        d.on = true;
        d.notes = uniq(std::mem::take(&mut d.notes));
        for l in [&mut d.admis, &mut d.refuses] {
            l.sort();
            l.dedup_by(|a, b| a.0 == b.0);
        }
        self.ir.dhcp.push(d);
    }
    /// Noms des réglages remplis que la conversion laisse de côté.
    fn restes(n: &Noeud, tus: &str) -> Vec<String> {
        let mut o = vec![];
        for e in &n.enfants {
            if let Some(d) = DRAPEAUX.iter().find(|d| d.0 == e.nom) {
                o.push(d.1.to_string());
            } else if !tus.contains(&format!(" {} ", e.nom)) && (!e.texte.trim().is_empty() || !e.enfants.is_empty()) {
                o.push(NOMS.iter().find(|x| x.0 == e.nom).map_or(format!("« {} »", clean(&e.nom)), |x| x.1.to_string()));
            }
        }
        uniq(o)
    }

    /* ---------- ISC, et Kea de pfSense qui lit les mêmes réglages ---------- */

    /// DNS annoncé quand aucun n'est écrit : le pare-feu s'il répond au DNS, sinon les serveurs du système.
    fn dns_defaut(&self, ip: Option<i64>) -> Vec<i64> {
        let actif = |c: &str| self.un(c).is_some_and(|s| self.vrai(s, "enable"));
        let port = |n: Option<&Noeud>| n.map_or("", |n| n.t("port")).to_string();
        let local = if self.opn {
            let plus = self.un("opnsense/unboundplus/general").filter(|g| g.a("enabled"));
            let unbound = plus.map_or(actif("unbound"), |g| self.vrai(g, "enabled")) && matches!(port(plus).as_str(), "" | "53");
            unbound || (actif("dnsmasq") && matches!(port(self.un("dnsmasq")).as_str(), "" | "53"))
        } else {
            actif("dnsmasq") || actif("unbound")
        };
        match ip {
            Some(a) if local => vec![a],
            _ => adresses(textes(self.x, "system/dnsserver"), None),
        }
    }
    fn dhcp_isc(&mut self) {
        let x = self.x;
        let kea = !self.opn && x.t("dhcpbackend") == "kea";
        let service = if kea { "Kea" } else { "ISC" };
        // La présence de la balise suffit, même vide et même sur OPNsense.
        let l: Vec<&Noeud> = x.chemin("dhcpd").into_iter().flat_map(|d| &d.enfants).filter(|s| !s.enfants.is_empty()).collect();
        let machines = |s: &Noeud| -> Vec<String> { s.chemin("staticmap").iter().map(|m| mac(m.t("mac"))).filter(|m| mac_valide(m)).collect() };
        // Le produit saute un bloc dont l'interface est éteinte, absente ou sans adresse : ses machines ne sont pas connues.
        let vivante = |s: &Noeud| !self.eteintes.contains(&s.nom) && self.noms.get(&s.nom).is_some_and(|n| self.adresse_de(n).is_some());
        let (connus, morts): (Vec<&Noeud>, Vec<&Noeud>) = l.iter().copied().filter(|s| s.a("enable")).partition(|s| vivante(s));
        let partout: HashSet<String> = connus.into_iter().flat_map(machines).collect();
        let oubliees: Vec<String> = uniq(morts.into_iter().flat_map(machines).filter(|m| !partout.contains(m)));
        let passerelle_possible = self.opn || !self.externes.is_empty() || x.chemin("gateways/gateway_item").iter().any(|g| g.t("ipprotocol") != "inet6");
        for s in &l {
            let Some(ifc) = self.noms.get(&s.nom).cloned() else {
                if s.a("enable") {
                    self.ir.point("info", format!("Serveur DHCP {}", clean(&s.nom)), "Son interface n'existe plus : déjà sans effet à l'origine.");
                }
                continue;
            };
            let lieu = format!("Serveur DHCP {ifc}");
            let eteinte = self.eteintes.contains(&s.nom);
            if s.a("staticarp") && !eteinte {
                self.ir.point("manual", lieu.clone(), format!("{RISQUE}ACCÈS ÉLARGI : « Static ARP » interdisait tout échange aux machines sans réservation. Le FortiGate n'a pas ce réglage ici : toute machine de ce réseau pourra lui parler."));
            }
            let fixes = s.chemin("staticmap");
            if !s.a("enable") || eteinte {
                if s.enfant("range").is_some_and(|r| !r.t("from").is_empty()) || !fixes.is_empty() {
                    self.ir.point("info", lieu, format!("{} à l'origine : non repris ({} réservation(s)).", if eteinte { "Interface éteinte" } else { "Désactivé" }, fixes.len()));
                }
                continue;
            }
            let ip = self.adresse_de(&ifc);
            // Ces deux serveurs ne connaissent que le réseau principal de l'interface.
            let reseau = self.reseaux_de(&ifc).first().copied();
            let mut d = Dhcp { ifc: ifc.clone(), ..Default::default() };
            d.notes = Self::restes(s, TUS);
            let pools: Vec<&Noeud> = std::iter::once(*s).chain(s.chemin("pool")).collect();
            let mut acces = vec![];
            for (k, p) in pools.iter().enumerate() {
                let r = p.enfant("range");
                let borne = |c: &str| r.and_then(|r| ip2n(r.t(c)));
                let Some(plage) = borne("from").zip(borne("to")).filter(|(a, b)| a <= b) else {
                    if k > 0 || r.is_some_and(|r| !r.enfants.is_empty()) {
                        self.ir.point("manual", lieu.clone(), format!("Plage {} illisible : non reprise.", k + 1));
                    }
                    continue;
                };
                if reseau.is_some_and(|n| plage.0 < n.0 || plage.1 > n.1) {
                    self.ir.point("manual", lieu.clone(), format!("Plage {} hors du réseau de l'interface : non reprise.", va(plage)));
                    continue;
                }
                let connues = p.enfant("denyunknown").filter(|e| self.opn || e.texte.trim() != "disabled").map(|e| !self.opn && e.texte.trim() == "class");
                let macs = |c: &str| -> Vec<String> { p.t(c).split(',').map(mac).filter(|m| !m.is_empty()).collect() };
                acces.push(Acces { plage, connues, permis: macs("mac_allow"), refus: macs("mac_deny") });
                if k > 0 {
                    let propres: Vec<&str> = [("gateway", "passerelle"), ("dnsserver", "DNS"), ("domain", "domaine"), ("defaultleasetime", "bail"), ("winsserver", "WINS"), ("ntpserver", "serveur de temps"), ("netboot", "démarrage réseau"), ("numberoptions", "options DHCP")]
                        .into_iter().filter(|(c, _)| { let n = p.t(c); (!n.is_empty() && n != s.t(c)) || (n.is_empty() && p.enfant(c).is_some_and(|e| *c == "netboot" || !e.enfants.is_empty())) }).map(|x| x.1).collect();
                    let propres: Vec<String> = propres.into_iter().map(str::to_string).chain(Self::restes(p, TUS)).collect();
                    if !propres.is_empty() {
                        d.notes.push(format!("réglages propres à la plage {} ({}), qui reçoit ceux de l'interface", va(plage), propres.join(", ")));
                    }
                }
            }
            // Un FortiGate a une seule liste de machines par serveur.
            if acces.iter().any(Acces::restreint) && !acces.iter().all(Acces::restreint) {
                let (ecartees, gardees): (Vec<_>, Vec<_>) = acces.into_iter().partition(Acces::restreint);
                self.ir.point("manual", lieu.clone(), format!("Plage réservée à certaines machines non reprise : {}. Une autre plage de la même interface est ouverte à tous, et le FortiGate n'a qu'une liste de machines par serveur.", ecartees.iter().map(|a| va(a.plage)).collect::<Vec<_>>().join(", ")));
                acces = gardees;
            }
            d.ferme = !acces.is_empty() && acces.iter().all(Acces::restreint);
            let ici: HashSet<String> = machines(s).into_iter().collect();
            let mut noms: HashMap<String, String> = HashMap::new();
            let (mut sans_mac, mut propres) = (0, vec![]);
            for m in &fixes {
                let nom = [m.t("hostname"), m.t("descr")].into_iter().find(|n| !n.is_empty()).map_or(String::new(), clean);
                propres.extend(m.enfants.iter().filter(|e| ["gateway", "dnsserver", "domain", "defaultleasetime", "winsserver", "ntpserver", "filename", "netboot", "numberoptions", "arp_table_static_entry"].contains(&e.nom.as_str()) && (!e.texte.trim().is_empty() || !e.enfants.is_empty() || matches!(e.nom.as_str(), "netboot" | "arp_table_static_entry"))).map(|e| match e.nom.as_str() { "arp_table_static_entry" => "ARP fixe".into(), n => NOMS.iter().find(|x| x.0 == n).map_or(n.to_string(), |x| x.1.to_string()) }));
                propres.extend(Self::restes(m, TUS));
                let a = mac(m.t("mac"));
                if !mac_valide(&a) {
                    sans_mac += 1;
                    continue;
                }
                noms.insert(a.clone(), nom.clone());
                match ip2n(m.t("ipaddr")) {
                    Some(v) if v != 0 => d.reserves.push((v, a, nom)),
                    _ => {}
                }
            }
            if sans_mac > 0 {
                d.notes.push(format!("{sans_mac} réservation(s) par identifiant client, sans adresse MAC"));
            }
            if !propres.is_empty() {
                d.notes.push(format!("réglages propres à des réservations ({})", uniq(propres).join(", ")));
            }
            let nomme = |m: &String| (m.clone(), noms.get(m).cloned().unwrap_or_default());
            let entieres = |f: fn(&Acces) -> &Vec<String>| -> Vec<String> { uniq(acces.iter().flat_map(|a| f(a).clone()).filter(|m| mac_valide(m))) };
            let partielles = |f: fn(&Acces) -> &Vec<String>| -> Vec<String> { uniq(acces.iter().flat_map(|a| f(a).clone()).filter(|m| !mac_valide(m)).map(|m| dit(&m))) };
            // Avec « class », seules les machines de la liste étaient attendues.
            let oubliees: Vec<String> = oubliees.iter().filter(|m| acces.iter().any(|a| a.connues == Some(false) || (a.connues == Some(true) && a.permis.iter().any(|p| m.starts_with(p.as_str()))))).cloned().collect();
            if d.ferme && !oubliees.is_empty() {
                self.ir.point("verify", lieu.clone(), format!("Machines déclarées seulement sur une interface éteinte, absente ou sans adresse fixe, donc non admises : {}{}.", premiers(&oubliees, 10), if oubliees.len() > 10 { format!(", et {} autre(s)", oubliees.len() - 10) } else { String::new() }));
            }
            if d.ferme {
                let mut l: Vec<String> = partout.iter().chain(&ici).cloned().chain(entieres(|a| &a.permis)).collect();
                l.retain(|m| acces.iter().any(|a| a.admet(m, &ici, &partout, kea)));
                d.admis = l.iter().map(nomme).collect();
                // Une seule liste par serveur : chaque machine admise peut recevoir une adresse de toutes les plages.
                let admises = |a: &Acces| l.iter().filter(|m| a.admet(m, &ici, &partout, kea)).collect::<Vec<_>>();
                if acces.iter().any(|a| admises(a) != admises(&acces[0]) || a.permis != acces[0].permis || a.refus != acces[0].refus) {
                    self.ir.point("manual", lieu.clone(), "Chaque plage avait sa propre liste de machines, et le FortiGate n'en a qu'une par serveur : une machine admise sur une plage peut recevoir une adresse d'une autre. Le vérifier si des règles dépendent de ces adresses.");
                }
                let p = partielles(|a| &a.permis);
                if !p.is_empty() && acces.iter().all(|a| a.connues.is_some()) {
                    self.ir.point("verify", lieu.clone(), format!("Machines admises par un début d'adresse MAC ({}) : seules celles déjà déclarées sont écrites, comme à l'origine.", premiers(&p, 10)));
                } else if !p.is_empty() {
                    self.ir.point("manual", lieu.clone(), format!("Machines admises par un début d'adresse MAC ({}) : le FortiGate veut des adresses entières. Elles sont refusées tant qu'elles ne sont pas ajoutées une par une.", premiers(&p, 10)));
                }
            } else if !acces.is_empty() {
                // Adresses entières ou débuts d'adresse : refusés sur toutes les plages, ou sur une partie seulement.
                let trier = |l: Vec<String>| -> (Vec<String>, Vec<String>) { l.into_iter().partition(|m| acces.iter().all(|a| a.refuse(m))) };
                let (refusees, mut en_partie) = trier(entieres(|a| &a.refus));
                let (p, reste) = trier(uniq(acces.iter().flat_map(|a| a.refus.clone()).filter(|m| !mac_valide(m))));
                let p: Vec<String> = p.iter().map(|m| dit(m)).collect();
                en_partie.extend(reste.iter().map(|m| dit(m)));
                d.refuses = refusees.iter().map(nomme).collect();
                if !en_partie.is_empty() {
                    self.ir.point("manual", lieu.clone(), format!("Machines refusées sur une partie des plages seulement ({}) : le FortiGate n'a qu'une liste par serveur, elles peuvent recevoir une adresse de toutes les plages. À vérifier si des règles dépendent de ces adresses.", premiers(&en_partie, 10)));
                }
                if !p.is_empty() {
                    self.ir.point("manual", lieu.clone(), format!("{RISQUE}ACCÈS ÉLARGI : machines refusées par un début d'adresse MAC ({}). Le FortiGate veut des adresses entières : elles recevront une adresse tant qu'elles ne sont pas ajoutées une par une.", premiers(&p, 10)));
                }
            }
            d.plages = acces.iter().map(|a| a.plage).collect();
            d.passerelle = match s.t("gateway") {
                "" => ip.filter(|_| passerelle_possible),
                "none" => None,
                g => {
                    let a = ip2n(g);
                    if a.is_none() {
                        d.notes.push("passerelle illisible".into());
                    }
                    a
                }
            };
            d.dns = adresses(textes(s, "dnsserver"), None);
            if d.dns.is_empty() {
                d.dns = self.dns_defaut(ip);
            }
            d.domaine = Some(s.t("domain").to_string()).filter(|x| !x.is_empty()).unwrap_or_else(|| self.domaine_systeme());
            d.bail = self.bail(&ifc, duree(s.t("defaultleasetime")).filter(|b| *b > 0).unwrap_or(7200));
            d.ntp = adresses(textes(s, "ntpserver"), None);
            d.wins = adresses(textes(s, "winsserver"), None);
            if s.a("netboot") {
                self.amorcer(&mut d, s.t("nextserver"), s.t("filename"));
            }
            let options: Vec<String> = s.chemin("numberoptions/item").iter().map(|i| dit(i.t("number"))).collect();
            if !options.is_empty() {
                d.notes.push(format!("options DHCP {}", premiers(&uniq(options), 12)));
            }
            if !s.t("failover_peerip").is_empty() || (kea && self.un("kea/ha").is_some_and(|h| h.a("enable"))) {
                d.notes.push("second serveur DHCP de secours, à refaire avec la haute disponibilité du FortiGate".into());
            }
            if kea && self.un("kea").is_some_and(|k| !k.t("custom_kea_config").is_empty()) {
                d.notes.push("réglages Kea libres".into());
            }
            let plein = !d.plages.is_empty() || !fixes.is_empty();
            self.poser_serveur(d, service, plein);
        }
    }
    fn amorcer(&self, d: &mut Dhcp, serveur: &str, f: &str) {
        match ip2n(serveur) {
            Some(a) if fichier_sur(f) => d.amorce = Some((a, f.into())),
            _ if serveur.is_empty() && f.is_empty() => {}
            _ => d.notes.push("démarrage réseau".into()),
        }
    }

    /* ---------- Kea d'OPNsense ---------- */

    fn dhcp_kea(&mut self) {
        let x = self.x;
        let sous = x.chemin("opnsense/kea/dhcp4/subnets/subnet4");
        let general = self.un("opnsense/kea/dhcp4/general");
        let actif = general.is_some_and(|g| self.vrai(g, "enabled") && !g.t("interfaces").is_empty());
        if !actif {
            if !sous.is_empty() {
                self.ir.point("info", "Serveur DHCP Kea", format!("Désactivé à l'origine : non repris ({} réseau(x)).", sous.len()));
            }
            return;
        }
        let g = general.unwrap();
        let ecoute: Vec<String> = liste(g.t("interfaces")).map(str::to_lowercase).collect();
        if self.vrai(g, "manual_config") {
            self.tenir_cles(&ecoute, "Kea", "réglé à la main dans un fichier absent de la sauvegarde");
            self.ir.point("manual", "Serveur DHCP Kea", "Réglé à la main dans un fichier absent de la sauvegarde : non repris, à refaire.");
            return;
        }
        let secours = self.un("opnsense/kea/dhcp4/ha").is_some_and(|h| self.vrai(h, "enabled"));
        for s in sous {
            let lieu = format!("Serveur DHCP Kea {}", dit(s.t("subnet")));
            let Some(net) = plage(s.t("subnet")) else {
                self.ir.point("manual", lieu, "Réseau illisible : non repris.");
                let voulue = s.t("interface").to_lowercase();
                let cles: Vec<String> = ecoute.iter().filter(|c| voulue.is_empty() || **c == voulue).cloned().collect();
                if !cles.is_empty() {
                    self.tenir_cles(&cles, "Kea", "réseau illisible");
                }
                continue;
            };
            let voulue = s.t("interface").to_lowercase();
            let trouvee = if voulue.is_empty() { self.noms.iter().filter(|(k, n)| !self.eteintes.contains(*k) && self.soi(n, net).is_some()).map(|(k, n)| (k.clone(), n.clone())).min() } else { self.noms.get(&voulue).filter(|_| !self.eteintes.contains(&voulue)).map(|n| (voulue.clone(), n.clone())) };
            let Some((cle, ifc)) = trouvee else {
                self.ir.point("manual", lieu, "Aucune interface active ne porte ce réseau : sans doute servi à travers un relais. Non repris.");
                continue;
            };
            if !ecoute.contains(&cle) {
                self.ir.point("info", lieu, format!("Kea n'écoutait pas sur « {ifc} » : déjà sans effet à l'origine."));
                continue;
            }
            if !s.t("match_code").is_empty() {
                self.ir.point("manual", lieu, "Réservé aux postes qui envoient une option DHCP précise, ce qui n'est pas repris : serveur non écrit, il aurait servi tout le monde.");
                self.tenir(&ifc, "Kea", true, "réservé aux postes qui envoient une option DHCP précise");
                continue;
            }
            let mut d = Dhcp { ifc: ifc.clone(), ..Default::default() };
            for p in s.t("pools").split(['\n', ',']).map(str::trim).filter(|p| !p.is_empty()) {
                match plage(&p.replace(' ', "")) {
                    Some(v) if net.0 <= v.0 && v.1 <= net.1 => d.plages.push(v),
                    _ => self.ir.point("manual", lieu.clone(), format!("Plage « {} » illisible ou hors du réseau : non reprise.", dit(p))),
                }
            }
            let soi = self.soi(&ifc, net);
            let o = s.enfant("option_data");
            let auto = self.vrai(s, "option_data_autocollect");
            // Kea n'annonce rien de lui-même : une option vide n'est pas envoyée.
            let lu = |c: &str| -> Vec<i64> {
                let l = o.map_or(vec![], |o| adresses([o.t(c)], None));
                if l.is_empty() && auto { soi.into_iter().collect() } else { l }
            };
            let routeurs = lu("routers");
            d.passerelle = routeurs.first().copied();
            if routeurs.len() > 1 {
                d.notes.push(format!("autres passerelles ({})", routeurs[1..].iter().map(|a| n2ip(*a)).collect::<Vec<_>>().join(", ")));
            }
            (d.dns, d.ntp) = (lu("domain_name_servers"), lu("ntp_servers"));
            d.domaine = o.map_or("", |o| o.t("domain_name")).to_string();
            if d.domaine.is_empty() && auto {
                d.domaine = self.domaine_systeme();
            }
            d.bail = self.bail(&ifc, duree(s.t("valid_lifetime")).or(duree(g.t("valid_lifetime"))).filter(|b| *b > 0).unwrap_or(4000));
            self.amorcer(&mut d, s.t("next_server"), s.t("boot_file_name"));
            const LUS: &str = " routers domain_name_servers ntp_servers domain_name ";
            d.notes.extend(o.map_or(vec![], |o| Self::restes(o, LUS)));
            if !s.t("server_hostname").is_empty() {
                d.notes.push("nom du serveur de démarrage".into());
            }
            if !s.t("option").is_empty() {
                d.notes.push("options DHCP libres".into());
            }
            if !s.t("allocator").is_empty() {
                d.notes.push("ordre d'attribution des adresses (allocator)".into());
            }
            if self.vrai(s, "ping_check") {
                d.notes.push("essai de chaque adresse avant de la donner (ping_check)".into());
            }
            if !s.t("ddns_dns_server").is_empty() {
                d.notes.push("mises à jour DNS".into());
            }
            if secours {
                d.notes.push("second serveur DHCP de secours, à refaire avec la haute disponibilité du FortiGate".into());
            }
            let (mut sans_mac, mut propres, mut reservees) = (0, vec![], 0);
            for r in x.chemin("opnsense/kea/dhcp4/reservations/reservation").into_iter().filter(|r| r.t("subnet") == s.uuid && !s.uuid.is_empty()) {
                reservees += 1;
                let a = mac(r.t("hw_address"));
                let nom = [r.t("hostname"), r.t("description")].into_iter().find(|n| !n.is_empty()).map_or(String::new(), clean);
                propres.extend(r.enfant("option_data").map_or(vec![], |o| Self::restes(o, " ")));
                propres.extend(["next_server", "server_hostname", "boot_file_name", "option"].iter().filter(|c| !r.t(c).is_empty()).map(|c| if *c == "option" { "options DHCP libres".to_string() } else { "démarrage réseau".into() }));
                match ip2n(r.t("ip_address")) {
                    _ if !mac_valide(&a) => sans_mac += 1,
                    Some(v) => d.reserves.push((v, a, nom)),
                    None => {}
                }
            }
            if sans_mac > 0 {
                d.notes.push(format!("{sans_mac} réservation(s) par identifiant client, sans adresse MAC"));
            }
            if !propres.is_empty() {
                d.notes.push(format!("réglages propres à des réservations ({})", uniq(propres).join(", ")));
            }
            // D'après l'origine : une plage illisible ou retirée compte aussi.
            let plein = !s.t("pools").is_empty() || reservees > 0;
            self.poser_serveur(d, "Kea", plein);
        }
    }

    /* ---------- dnsmasq d'OPNsense ---------- */

    fn dhcp_dnsmasq(&mut self) {
        let Some(m) = self.un("dnsmasq") else { return };
        let v4: Vec<&Noeud> = m.chemin("dhcp_ranges").into_iter().filter(|r| !r.t("start_addr").contains(':')).collect();
        if m.chemin("dhcp_ranges").len() > v4.len() && self.vrai(m, "enable") {
            self.v6.push("plages DHCP de dnsmasq".into());
        }
        if v4.is_empty() {
            return;
        }
        if !self.vrai(m, "enable") {
            self.ir.point("info", "Serveur DHCP dnsmasq", format!("Désactivé à l'origine : non repris ({} plage(s)).", v4.len()));
            return;
        }
        let general = m.enfant("dhcp");
        let ecoute: Vec<String> = liste(m.t("interface")).map(str::to_lowercase).collect();
        let sauf: Vec<String> = general.map_or(vec![], |g| liste(g.t("no_interface")).map(str::to_lowercase).collect());
        // Clé, nom, plage, et mode « static » : rien n'est distribué hors des réservations.
        let mut par: Vec<(String, String, Vec<PlageDm>)> = vec![];
        for r in v4 {
            let lieu = format!("Serveur DHCP dnsmasq {}", dit(r.t("start_addr")));
            let fixe = r.t("mode").split(',').any(|v| v.trim() == "static");
            let voulue = r.t("interface").to_lowercase();
            // Sans fin écrite, dnsmasq ne distribue que cette adresse.
            let bornes = ip2n(r.t("start_addr")).and_then(|a| if r.t("end_addr").is_empty() { Some((a, a)) } else { ip2n(r.t("end_addr")).filter(|f| *f >= a).map(|f| (a, f)) });
            let Some((debut, fin)) = bornes else {
                self.ir.point("manual", lieu, "Plage illisible : non reprise.");
                let sert = |c: &String| (ecoute.is_empty() || ecoute.contains(c)) && !sauf.contains(c) && (voulue.is_empty() || *c == voulue);
                let cles: Vec<String> = self.noms.keys().filter(|c| sert(c)).cloned().collect();
                if !cles.is_empty() {
                    self.tenir_cles(&cles, "dnsmasq", "plage illisible");
                }
                continue;
            };
            let trouvee = if voulue.is_empty() { self.iface_de(debut) } else { self.noms.get(&voulue).filter(|_| !self.eteintes.contains(&voulue)).map(|n| (voulue.clone(), n.clone())) };
            let Some((cle, ifc)) = trouvee else {
                self.ir.point("manual", lieu, "Aucune interface active ne porte ce réseau : sans doute servi à travers un relais. Non reprise.");
                continue;
            };
            if (!ecoute.is_empty() && !ecoute.contains(&cle)) || sauf.contains(&cle) {
                self.ir.point("info", lieu, format!("dnsmasq ne distribuait pas d'adresses sur « {ifc} » : déjà sans effet à l'origine."));
                continue;
            }
            match par.iter_mut().find(|p| p.0 == cle) {
                Some(p) => p.2.push((r, (debut, fin), fixe)),
                None => par.push((cle, ifc, vec![(r, (debut, fin), fixe)])),
            }
        }
        for (cle, ifc, plages) in par {
            let mut d = Dhcp { ifc: ifc.clone(), ..Default::default() };
            let (premiere, debut) = (plages[0].0, plages[0].1 .0);
            let reseaux = self.reseaux_de(&ifc);
            let soi = reseaux.iter().find(|r| r.0 <= debut && debut <= r.1).and_then(|r| self.soi(&ifc, *r));
            // Que des réservations : les autres machines sont déjà refusées.
            let fixe = plages.iter().all(|p| p.2);
            let (mut autres, mut propres) = (0, false);
            for h in m.chemin("hosts") {
                let (l, illisibles): (Vec<String>, Vec<String>) = liste(h.t("hwaddr")).map(mac).partition(|a| mac_valide(a));
                let nom = [h.t("host"), h.t("descr")].into_iter().find(|n| !n.is_empty()).map_or(String::new(), clean);
                let ip = liste(h.t("ip")).filter_map(ip2n).find(|a| reseaux.iter().any(|r| r.0 <= *a && *a <= r.1));
                let refusee = self.vrai(h, "ignore");
                if !illisibles.is_empty() {
                    let quoi = illisibles.iter().map(|m| dit(m)).collect::<Vec<_>>().join(", ");
                    if refusee && !fixe {
                        self.ir.point("manual", format!("Serveur DHCP {ifc}"), format!("{RISQUE}ACCÈS ÉLARGI : machines refusées par une adresse MAC incomplète ou illisible ({quoi}). Le FortiGate veut des adresses entières : elles recevront une adresse tant qu'elles ne sont pas ajoutées une par une."));
                    } else if !refusee && ip.is_some() {
                        d.notes.push(format!("réservation pour une adresse MAC incomplète ou illisible ({quoi})"));
                    }
                }
                if l.is_empty() {
                    let id = !matches!(h.t("client_id"), "" | "*");
                    autres += usize::from(id && (refusee || ip.is_some()));
                    if id && refusee && !fixe {
                        self.ir.point("manual", format!("Serveur DHCP {ifc}"), format!("{RISQUE}ACCÈS ÉLARGI : la machine « {} » était refusée d'après son identifiant client, ce que le FortiGate ne sait pas faire. La refuser par son adresse MAC.", dit(&nom)));
                    }
                    continue;
                }
                propres |= (ip.is_some() || refusee) && !(h.t("set_tag").is_empty() && h.t("lease_time").is_empty());
                for a in l {
                    if refusee {
                        d.refuses.push((a, nom.clone()));
                    } else if let Some(v) = ip {
                        d.reserves.push((v, a, nom.clone()));
                    }
                }
            }
            // Refusée et réservée à la fois : le refus l'emporte.
            let refusees: HashSet<String> = d.refuses.iter().map(|r| r.0.clone()).collect();
            let doubles: Vec<String> = uniq(d.reserves.iter().filter(|r| refusees.contains(&r.1)).map(|r| r.1.clone()));
            if !doubles.is_empty() {
                d.reserves.retain(|r| !refusees.contains(&r.1));
                self.ir.point("verify", format!("Serveur DHCP {ifc}"), format!("Machines à la fois refusées et réservées : le refus l'emporte, leur réservation n'est pas écrite ({}).", premiers(&doubles, 10)));
            }
            if autres > 0 {
                d.notes.push(format!("{autres} machine(s) reconnue(s) par identifiant client, sans adresse MAC"));
            }
            if propres {
                d.notes.push("bail ou étiquette propre à des réservations".into());
            }
            d.plages = plages.iter().filter(|p| !p.2).map(|p| p.1).collect();
            if d.plages.is_empty() {
                // Rien que les réservations : la plage écrite se limite à leurs adresses.
                d.ferme = true;
                d.plages = merge(&d.reserves.iter().map(|r| (r.0, r.0)).collect::<Vec<_>>());
                d.refuses.clear();
            }
            // Options : la plus précise l'emporte, puis la dernière écrite.
            let etiquette = premiere.t("set_tag");
            let meme = !etiquette.is_empty() && plages.iter().all(|p| p.0.t("set_tag") == etiquette);
            let (mut vues, mut limitees): (HashMap<String, (bool, &str)>, Vec<String>) = (HashMap::new(), vec![]);
            for o in m.chemin("dhcp_options").into_iter().filter(|o| o.t("option6").is_empty()) {
                let (i, n) = (o.t("interface").to_lowercase(), o.t("option"));
                if o.t("type") == "match" {
                    limitees.push(format!("reconnaissance par l'option {}", dit(n)));
                    continue;
                }
                if !i.is_empty() && i != cle {
                    continue;
                }
                let tags: Vec<&str> = liste(o.t("tag")).collect();
                if tags.iter().any(|t| !meme || *t != etiquette) {
                    limitees.push(format!("option {} limitée à certaines machines", dit(n)));
                    continue;
                }
                let precise = !i.is_empty() || !tags.is_empty();
                if precise || !vues.get(n).is_some_and(|v| v.0) {
                    vues.insert(n.to_string(), (precise, o.t("value")));
                }
            }
            d.notes.extend(limitees);
            let mut ips = |n: &str| vues.remove(n).map(|v| adresses([v.1], soi));
            let routeurs = ips("3").unwrap_or(soi.into_iter().collect());
            d.passerelle = routeurs.first().copied();
            // Le modèle d'OPNsense annonce toujours le pare-feu lui-même.
            d.dns = ips("6").unwrap_or(soi.into_iter().collect());
            d.ntp = ips("42").unwrap_or_default();
            d.wins = ips("44").unwrap_or_default();
            let fqdn = general.is_none_or(|g| !g.a("fqdn") || self.vrai(g, "fqdn"));
            let commun = general.map_or("", |g| g.t("domain")).to_string();
            d.domaine = match (vues.remove("15"), premiere.t("domain")) {
                (Some(v), _) => v.1.to_string(),
                (None, p) if !p.is_empty() => p.to_string(),
                _ if !fqdn => String::new(),
                _ if !commun.is_empty() => commun,
                _ => self.domaine_systeme(),
            };
            let mut reste: Vec<String> = vues.keys().map(|n| format!("option DHCP {}", dit(n))).collect();
            reste.sort();
            d.notes.extend(reste);
            if m.chemin("dhcp_boot").iter().any(|b| b.t("interface").is_empty() || b.t("interface").eq_ignore_ascii_case(&cle)) {
                d.notes.push("démarrage réseau".into());
            }
            if general.is_some_and(|g| !matches!(g.t("reply_delay"), "" | "0")) {
                d.notes.push("délai de réponse (reply_delay)".into());
            }
            if general.is_some_and(|g| !g.t("lease_max").is_empty()) {
                d.notes.push("nombre de baux limité".into());
            }
            if let Some((_, l)) = self.ir.ifaces.get(&ifc).and_then(|i| i.ip) {
                if plages.iter().any(|p| !p.0.t("subnet_mask").is_empty() && p.0.t("subnet_mask") != n2ip(len2mask(l))) {
                    d.notes.push("masque distribué différent de celui de l'interface".into());
                }
            }
            if plages.iter().any(|p| p.0.t("lease_time") != premiere.t("lease_time") || p.0.t("domain") != premiere.t("domain")) {
                d.notes.push("bail ou domaine propre à une plage : ceux de la première sont écrits".into());
            }
            d.bail = self.bail(&ifc, duree(premiere.t("lease_time")).unwrap_or(86400));
            if d.plages.is_empty() {
                self.ir.point("info", format!("Serveur DHCP {ifc}"), "dnsmasq n'y servait que des réservations, et aucune n'est lue : rien à écrire.");
                self.tenir(&ifc, "dnsmasq", true, "il ne servait que des réservations, et aucune n'est lue");
                continue;
            }
            self.poser_serveur(d, "dnsmasq", true);
        }
    }

    /* ---------- relais ---------- */

    fn relais(&mut self) {
        let x = self.x;
        // Interface, serveurs, option 82, et dépendance à une adresse partagée.
        let mut l: Vec<(String, String, bool, bool)> = vec![];
        let mut arretes = 0;
        let nouveaux = if self.opn { x.chemin("opnsense/dhcrelay/relays") } else { vec![] };
        for r in &nouveaux {
            if !self.vrai(r, "enabled") {
                arretes += 1;
                continue;
            }
            let k = r.t("destination");
            let cible = x.chemin("opnsense/dhcrelay/destinations").into_iter().find(|d| !k.is_empty() && d.uuid == k).map_or("", |d| d.t("server"));
            l.push((r.t("interface").into(), cible.into(), self.vrai(r, "agent_info"), !r.t("carp_depend_on").is_empty()));
        }
        // L'ancien emplacement ne sert plus dès que le nouveau existe.
        for r in x.chemin("dhcrelay").into_iter().filter(|r| nouveaux.is_empty() && !r.t("interface").is_empty()) {
            if !self.vrai(r, "enable") {
                arretes += 1;
                continue;
            }
            l.extend(liste(r.t("interface")).map(|i| (i.to_string(), r.t("server").to_string(), self.vrai(r, "agentoption"), !matches!(r.t("carpstatusvip"), "" | "none"))));
        }
        if arretes > 0 {
            self.ir.point("info", "Relais DHCP", "Désactivé à l'origine : non repris.");
        }
        for (cle, serveurs, option82, partagee) in l {
            let cle = cle.to_lowercase();
            let Some(ifc) = self.noms.get(&cle).filter(|_| !self.eteintes.contains(&cle)).cloned() else {
                self.ir.point("info", format!("Relais DHCP {}", dit(&cle)), "Son interface est absente ou éteinte : déjà sans effet à l'origine.");
                continue;
            };
            let lieu = format!("Relais DHCP {ifc}");
            if liste(&serveurs).any(est_v6) {
                self.v6.push(format!("relais DHCP de {ifc}"));
            }
            let lus = adresses([serveurs.as_str()], None);
            if lus.is_empty() {
                if !liste(&serveurs).any(est_v6) {
                    self.ir.point("manual", lieu, "Aucun serveur lisible : non repris.");
                }
                continue;
            }
            let reseaux = self.reseaux_de(&ifc);
            let (proches, lointains): (Vec<i64>, Vec<i64>) = lus.into_iter().partition(|a| !inter(&reseaux, &[(*a, *a)]).is_empty());
            if !proches.is_empty() {
                self.ir.point("verify", lieu.clone(), format!("Serveur {} déjà dans le réseau de l'interface : il répond aux postes sans relais, rien n'est écrit pour lui.", proches.iter().map(|a| n2ip(*a)).collect::<Vec<_>>().join(", ")));
            }
            if lointains.is_empty() {
                continue;
            }
            let i = self.ir.ifaces.get_mut(&ifc).unwrap();
            for a in &lointains {
                if !i.relais.contains(a) {
                    i.relais.push(*a);
                }
            }
            let vers = lointains.iter().map(|a| n2ip(*a)).collect::<Vec<_>>().join(", ");
            self.ir.point("verify", lieu.clone(), format!("Vers {vers}. L'option 82 {} à l'origine ; le FortiGate l'ajoute par défaut (dhcp-relay-agent-option).", if option82 { "était ajoutée" } else { "n'était pas ajoutée" }));
            if partagee {
                self.ir.point("verify", lieu, "Ne marchait que sur le nœud actif (CARP) : à refaire avec la haute disponibilité du FortiGate.");
            }
        }
    }
}

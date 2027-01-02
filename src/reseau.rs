//! Fonctions attachées aux interfaces : accès d'administration, DHCP, PPPoE, ponts, zones,
//! SD-WAN, multicast, VRF, VRRP et Wi-Fi.
//!
//! Ce qui n'a pas d'équivalent sûr n'est jamais écrit : chaque objet est nommé dans le rapport.
//! Aucun secret (PPPoE, Wi-Fi, VRRP) n'est lu ni recopié, il faut le ressaisir.

use crate::lit_fgt::{Arbre, Noeud};
use crate::modele::*;
use crate::outils::*;
use crate::vpn::{inter, non_lus};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, Default)]
pub struct Dhcp {
    pub id: String,
    pub ifc: String,
    pub on: bool,
    pub plages: Vec<Iv>,
    pub passerelle: Option<i64>,
    pub dns: Vec<i64>,
    pub domaine: String,
    /// Adresse, MAC et nom de chaque réservation.
    pub reserves: Vec<(i64, String, String)>,
    pub notes: Vec<String>,
    /// Durée du bail en secondes, 0 pour un bail sans fin ; `None` si elle n'est pas lue.
    pub bail: Option<i64>,
    pub wins: Vec<i64>,
    pub ntp: Vec<i64>,
    /// Démarrage réseau : serveur et fichier.
    pub amorce: Option<(i64, String)>,
    /// Seules les machines citées (réservées ou admises) reçoivent une adresse.
    pub ferme: bool,
    /// MAC et nom : machines admises sans adresse réservée, puis machines refusées.
    pub admis: Vec<(String, String)>,
    pub refuses: Vec<(String, String)>,
}
#[derive(Clone, Debug, Default)]
pub struct Multi {
    pub id: String,
    pub de: String,
    pub vers: String,
    pub groupe: Iv,
}

/* ---------- lecture FortiGate ---------- */

/// Conf FortiGate et sections retenues (VDOM choisi).
pub(crate) struct Fgt<'a> {
    pub t: &'a Arbre,
    pub secs: &'a [&'a (String, usize)],
}
impl<'a> Fgt<'a> {
    fn corps(&self, p: &str) -> Vec<&'a Noeud> {
        self.secs.iter().filter(|c| c.0 == p).map(|c| &self.t.n[c.1]).collect()
    }
    fn edits(&self, p: &str) -> Vec<&'a Noeud> {
        self.corps(p).iter().flat_map(|n| &n.edits).map(|&e| &self.t.n[e]).collect()
    }
}
pub(crate) fn sous<'a>(t: &'a Arbre, n: &Noeud, p: &str) -> Vec<&'a Noeud> {
    n.cfg.iter().filter(|c| c.0 == p).flat_map(|c| &t.n[c.1].edits).map(|&e| &t.n[e]).collect()
}
pub(crate) fn adresse(e: &Noeud, k: &str) -> Option<i64> {
    ip2n(&e.ou(k, "")).filter(|&a| a != 0)
}
pub(crate) fn ou_rien(l: &[String]) -> String {
    if l.is_empty() { "aucune".into() } else { l.join(", ") }
}

/// Réglages d'interface traités, ou sans effet sur ce que l'interface laisse passer.
const INTERFACE: &[&str] = &[
    "vdom", "type", "interface", "vlanid", "vlan-protocol", "member", "ip", "mode", "alias", "role", "status", "description", "allowaccess", "mtu", "mtu-override", "secondary-IP", "lacp-mode", "fortilink",
    "security-mode", "username", "password", "service-name", "ac-name", "vrf", "dhcp-relay-service", "dhcp-relay-ip", "dhcp-relay-type", "snmp-index", "device-identification", "device-user-identification",
    "lldp-transmission", "lldp-reception", "monitor-bandwidth", "estimated-upstream-bandwidth", "estimated-downstream-bandwidth", "defaultgw", "color", "uuid", "devindex", "macaddr", "physical", "remote-ip",
];
/// Valeurs d'usine données par « show full-configuration » : les citer noierait les vrais réglages.
const USINE: &[(&str, &str)] = &[
    ("arpforward", "enable"), ("ndiscforward", "enable"), ("icmp-send-redirect", "enable"), ("icmp-accept-redirect", "enable"), ("src-check", "enable"), ("dns-server-override", "enable"), ("stpforward-mode", "rpl-all-ext-id"),
    ("substitute-dst-mac", "00:00:00:00:00:00"), ("sample-rate", "2000"), ("polling-interval", "20"), ("sample-direction", "both"), ("bfd", "global"), ("detectprotocol", "ping"), ("dhcp-relay-agent-option", "enable"),
    ("algorithm", "L4"), ("min-links", "1"), ("min-links-down", "operational"), ("lacp-speed", "slow"), ("lacp-ha-secondary", "enable"), ("lacp-ha-slave", "enable"), ("priority", "1"), ("distance", "5"),
    ("padt-retry-timeout", "1"), ("disc-retry-timeout", "1"), ("lcp-echo-interval", "5"), ("lcp-max-echo-fails", "3"), ("pppoe-unnumbered-negotiate", "enable"), ("dns-server-protocol", "cleartext"), ("default-purdue-level", "3"),
];

/// Complète une interface déjà lue avec ce qui lui est attaché, et signale le reste.
pub(crate) fn interface_fgt(ir: &mut Ir, t: &Arbre, e: &Noeud) {
    let Some(i) = ir.ifaces.get_mut(&e.nom) else { return };
    let lieu = format!("Interface {}", e.nom);
    let mut p: Vec<Point> = vec![];
    let mut dire = |sev, m: String| p.push(point(sev, lieu.clone(), m));

    i.acces = uniq(e.liste("allowaccess"));
    let sec = sous(t, e, "secondaryip");
    for s in &sec {
        i.acces = uniq(i.acces.iter().cloned().chain(s.liste("allowaccess")));
        if e.est("secondary-IP", "enable") && cidr(&s.ou("ip", "")).is_none() {
            dire("manual", format!("Adresse secondaire {} illisible, non reprise.", s.nom));
        }
        let l = non_lus(s.sets.iter().map(|(k, v)| (k, v.join(" "))), &["ip", "allowaccess"]);
        if !l.is_empty() {
            dire("verify", format!("Adresse secondaire {} : réglages non repris : {}.", s.nom, l.join(", ")));
        }
    }
    if !sec.is_empty() && !e.est("secondary-IP", "enable") {
        dire("info", "Adresses secondaires inactives dans la conf lue (secondary-IP non activé) : non reprises.".into());
    }
    let v6 = e.cfg.iter().filter(|c| c.0 == "ipv6").flat_map(|c| t.n[c.1].liste("ip6-allowaccess"));
    let v6 = uniq(v6);
    if !v6.is_empty() {
        dire("verify", format!("Accès d'administration en IPv6 non repris : {}.", v6.join(", ")));
    }

    let relais = e.liste("dhcp-relay-ip");
    if e.est("dhcp-relay-service", "enable") {
        i.relais = relais.iter().filter_map(|x| ip2n(x)).filter(|&a| a != 0).collect();
        if e.est("dhcp-relay-type", "ipsec") {
            i.relais.clear();
            dire("manual", "Relais DHCP de type « ipsec » sans équivalent : non repris.".into());
        } else if i.relais.is_empty() || i.relais.len() < relais.len() {
            dire("manual", "Relais DHCP : adresse de serveur absente ou illisible.".into());
        }
    } else if !relais.is_empty() {
        dire("info", "Relais DHCP désactivé dans la conf lue : non repris.".into());
    }

    if e.est("mode", "pppoe") {
        i.pppoe = Some(clean(&e.ou("service-name", "")));
        if e.plein("ac-name") {
            dire("manual", "PPPoE : concentrateur imposé (ac-name) sans équivalent, non repris.".into());
        }
    }
    i.vrf = num(&e.ou("vrf", "0")).unwrap_or(0);
    if i.vrf != 0 {
        // Tout mettre dans la même table ferait communiquer des réseaux isolés.
        i.refus = Some(format!("VRF {} sans équivalent, ses réseaux doivent rester isolés (pare-feu séparé, par exemple)", i.vrf));
    }
    for v in sous(t, e, "vrrp") {
        dire("manual", format!("VRRP sans équivalent, non repris : groupe {}, adresse virtuelle {}, priorité {}. Ne pas ajouter cette adresse en alias tant que l'autre routeur est actif : conflit d'adresses.", v.nom, v.ou("vrip", "absente"), v.ou("priority", "100")));
    }

    let regle = e.sets.iter().filter(|(k, v)| !USINE.iter().any(|(a, b)| k == a && v.join(" ") == *b)).map(|(k, v)| (k, v.join(" ")));
    let mut l = non_lus(regle, INTERFACE);
    l.extend(uniq(e.cfg.iter().map(|c| c.0.clone()).filter(|n| !["ipv6", "secondaryip", "vrrp"].contains(&n.as_str()))).iter().map(|n| format!("bloc {}", clean(n))));
    if !l.is_empty() {
        dire("verify", format!("Réglages non repris, à comparer à la main : {}{}.", premiers(&l, 15), if l.len() > 15 { "…" } else { "" }));
    }
    ir.issues.extend(p);
}

/// Commutateurs logiciels et matériels : leurs ports viennent d'une autre section.
pub(crate) fn ponts_fgt(ir: &mut Ir, f: &Fgt) {
    let logiciels = f.edits("system switch-interface").into_iter().map(|e| (e, e.liste("member")));
    let materiels = f.edits("system virtual-switch").into_iter().map(|e| (e, sous(f.t, e, "port").iter().map(|p| p.nom.clone()).collect()));
    let l: Vec<(&Noeud, Vec<String>)> = logiciels.chain(materiels).collect();
    for (e, membres) in l {
        ir.groupes.push(("commutateur", e.nom.clone(), membres.clone()));
        // Sans son interface, le commutateur est défini ailleurs (autre VDOM) ou inutilisé.
        let Some(i) = ir.ifaces.get_mut(&e.nom) else {
            ir.point("verify", format!("Commutateur {}", e.nom), format!("Interface absente de la conf lue : non repris (ports : {}).", ou_rien(&membres)));
            continue;
        };
        let note = |x: &str| x.starts_with("commutateur matériel");
        if membres.len() < 2 {
            if !i.notes.iter().any(|x| note(x)) {
                i.notes.push(format!("commutateur avec moins de deux ports ({}) : pas de pont possible", ou_rien(&membres)));
            }
            continue;
        }
        i.notes.retain(|x| !note(x));
        i.genre = TypeIf::Pont;
        i.membres = uniq(membres);
        i.mode = if e.est("intra-switch-policy", "explicit") { "explicit" } else { "implicit" }.into();
        if e.est("type", "hub") {
            i.notes.push("mode « hub » non repris".into());
        }
        let l = non_lus(e.sets.iter().map(|(k, v)| (k, v.join(" "))), &["vdom", "member", "type", "intra-switch-policy", "physical-switch", "mac-ttl"]);
        if !l.is_empty() {
            i.notes.push(format!("réglages du commutateur non repris ({})", l.join(", ")));
        }
    }
}

/// Zones et zones SD-WAN avec leurs interfaces. Une zone sans interface garde une liste vide : jamais « any ».
pub(crate) fn zones_fgt(ir: &mut Ir, f: &Fgt) -> HashMap<String, Vec<String>> {
    let mut z = HashMap::new();
    for e in f.edits("system zone") {
        let l = e.liste("interface");
        ir.point("info", format!("Zone {}", e.nom), format!("Pas de zone sur Stormshield : remplacée dans les règles par ses interfaces ({}).", ou_rien(&l)));
        z.insert(e.nom.clone(), l);
    }
    ir.groupes.extend(f.edits("system zone").iter().map(|e| ("zone", e.nom.clone(), e.liste("interface"))));
    let sd = f.corps("system sdwan");
    let actif = sd.iter().any(|n| n.est("status", "enable"));
    for n in sd {
        let membres = sous(f.t, n, "members");
        let zones = uniq(sous(f.t, n, "zone").iter().map(|e| e.nom.clone()).chain(membres.iter().map(|m| m.ou("zone", "virtual-wan-link"))));
        if membres.is_empty() && !actif {
            zones.iter().for_each(|x| { z.entry(x.clone()).or_default(); });
            continue;
        }
        for x in zones {
            let l: Vec<&&Noeud> = membres.iter().filter(|m| m.ou("zone", "virtual-wan-link") == x && !m.est("status", "disable")).collect();
            let ifs = uniq(l.iter().map(|m| m.ou("interface", "")).filter(|i| !i.is_empty()));
            let zone = z.entry(x.clone()).or_default();
            if !actif || ifs.is_empty() {
                // Rien ne passait par cette zone : ouvrir ses interfaces élargirait les règles qui la citent.
                ir.point("verify", format!("SD-WAN {x}"), format!("Zone {} : non reprise (interfaces : {}). Rien n'y passait : les règles qui la citent n'ouvrent pas ces interfaces.", if actif { "sans interface active" } else { "d'un SD-WAN désactivé" }, ou_rien(&ifs)));
                continue;
            }
            zone.extend(ifs.iter().cloned());
            for i in &ifs {
                if let Some(i) = ir.ifaces.get_mut(i).filter(|i| matches!(i.genre, TypeIf::Port | TypeIf::Vlan | TypeIf::Agregat)) {
                    i.wan = true;
                }
            }
        }
        if !actif {
            continue;
        }
        crate::sdwan::lire_fgt(ir, f.t, n);
        let autres: Vec<String> = n.cfg.iter().map(|c| c.0.clone()).filter(|c| !["zone", "members", "health-check", "service"].contains(&c.as_str())).collect();
        if !autres.is_empty() {
            ir.point("manual", "SD-WAN", format!("Blocs non repris : {}.", autres.join(", ")));
        }
    }
    z
}

/// Route qu'on ne peut pas reprendre à plat : passage par le SD-WAN, ou table de routage isolée.
/// Elle n'est pas écrite, mais reste connue : elle dit quels réseaux passaient par un tunnel.
pub(crate) fn route_ecartee(ir: &mut Ir, e: &Noeud, r: &Route, zones: &HashMap<String, Vec<String>>) -> bool {
    let vrf = ir.ifaces.get(&r.ifc).map_or(0, |i| i.vrf).max(num(&e.ou("vrf", "0")).unwrap_or(0));
    let mut zone = e.liste("sdwan-zone");
    let dest = format!("{}/{}", n2ip(r.net), r.len);
    let m = if vrf != 0 {
        ir.routes_perdues.push(r.clone());
        format!("Vers {dest}, dans la VRF {vrf} : non reprise, pour ne pas mélanger des réseaux isolés.")
    } else if !zone.is_empty() || e.est("sdwan", "enable") {
        if zone.is_empty() {
            zone.push("virtual-wan-link".into());
        }
        let l = uniq(zone.iter().filter_map(|z| zones.get(z)).flatten().cloned());
        if l.is_empty() {
            format!("Vers {dest}, par la zone SD-WAN « {} », sans lien actif : non reprise.", zone.join(", "))
        } else {
            ir.routes_perdues.extend(l.into_iter().map(|ifc| Route { ifc, gw: None, ..r.clone() }));
            crate::sdwan::voie_fgt(ir, e, r, zone);
            return true;
        }
    } else {
        return false;
    };
    ir.point("manual", format!("Route {}", e.nom), m);
    true
}

/// À lancer après les règles : DHCP, multicast, Wi-Fi, trafic entre membres d'une zone, modems PPPoE.
pub(crate) fn finir_fgt(ir: &mut Ir, f: &Fgt) {
    f.edits("system dhcp server").into_iter().for_each(|e| dhcp_fgt(ir, f.t, e));
    multicast_fgt(ir, f);
    f.edits("wireless-controller vap").into_iter().for_each(|e| wifi_fgt(ir, e));
    for e in f.edits("system zone").into_iter().filter(|e| e.est("intrazone", "allow")) {
        let l = e.liste("interface");
        if l.len() < 2 {
            continue;
        }
        for n in l.iter().filter(|n| !ir.ifaces.has(n)).cloned().collect::<Vec<_>>() {
            ir.ifaces.set(&n, Iface { name: n.clone(), ..Default::default() });
        }
        // Placée en dernier : un blocage écrit par l'administrateur garde la priorité.
        let mut r = Regle { id: format!("zone {}", e.nom), name: format!("Entre interfaces de {}", e.nom), sif: l.clone(), dif: l, comment: "intrazone allow".into(), ..Default::default() };
        r.flag("verify", format!("Règle ajoutée : la zone « {} » laissait passer le trafic entre ses interfaces (intrazone allow).", e.nom));
        // « Jamais atteinte » ne se dit que d'un blocage de tout, sur toutes ces interfaces.
        let (mut total, mut partiel) = (None, vec![]);
        {
            let res = Resolveur::new(ir);
            for y in ir.rules.iter().filter(|y| y.on && !y.pass && !y.vide && if_over(&y.sif, &r.sif) && if_over(&y.dif, &r.dif)) {
                let entier = if_cov(&y.sif, &r.sif) && if_cov(&y.dif, &r.dif) && !y.src_neg && !y.dst_neg && !manuel(&y.flags) && res.cote(&y.src, false).all && res.cote(&y.dst, false).all && res.svcs(&y.svc).is_none();
                if entier && total.is_none() {
                    total = Some(y.id.clone());
                }
                partiel.push(y.id.clone());
            }
        }
        if let Some(n) = total {
            r.flag("verify", format!("Jamais atteinte : la règle {n}, placée avant, bloque déjà tout ce trafic, que la zone laissait passer. Remonter cette règle si ces interfaces doivent communiquer."));
        } else if !partiel.is_empty() {
            r.flag("verify", format!("Coupée en partie par des blocages placés avant : règle(s) {}.", premiers(&partiel, 8)));
        }
        ir.rules.push(r);
    }
    modems_fgt(ir);
}

fn dhcp_fgt(ir: &mut Ir, t: &Arbre, e: &Noeud) {
    let ifc = e.ou("interface", "");
    let lieu = format!("Serveur DHCP {}", if ifc.is_empty() { &e.nom } else { &ifc });
    if e.est("status", "disable") {
        ir.point("info", lieu, "Désactivé dans la conf lue : non repris.");
        return;
    }
    let mut d = Dhcp { id: e.nom.clone(), ifc, on: true, passerelle: adresse(e, "default-gateway"), domaine: e.ou("domain", ""), ..Default::default() };
    let bornes = |n: &Noeud| adresse(n, "start-ip").zip(adresse(n, "end-ip")).filter(|(a, b)| a <= b);
    let mut lues = vec![];
    for p in sous(t, e, "ip-range") {
        match bornes(p) {
            Some(v) => lues.push(v),
            None => d.notes.push(format!("plage {} illisible", p.nom)),
        }
    }
    let mut exclues = vec![];
    for p in sous(t, e, "exclude-range") {
        match bornes(p) {
            Some(v) => exclues.push(v),
            // Sans connaître l'exclusion, distribuer ces adresses créerait des conflits.
            None => {
                ir.point("manual", lieu, format!("Exclusion {} illisible : serveur non repris, il pourrait distribuer des adresses réservées.", p.nom));
                return;
            }
        }
    }
    d.plages = if exclues.is_empty() { merge(&lues) } else { inter(&merge(&lues), &invert(&exclues)) };
    let ip = ir.ifaces.get(&d.ifc).and_then(|i| i.ip);
    match e.ou("dns-service", "specify").as_str() {
        "local" => match ip {
            Some((a, _)) => d.dns.push(a),
            None => d.notes.push("DNS « adresse de l'interface » inconnue".into()),
        },
        "default" => d.notes.push("DNS du FortiGate distribué aux postes, à indiquer".into()),
        _ => d.dns = (1..=4).filter_map(|k| adresse(e, &format!("dns-server{k}"))).collect(),
    }
    if ip.zip(mask2len(&e.ou("netmask", ""))).is_some_and(|((_, l), m)| l != m) {
        d.notes.push(format!("masque distribué {} différent de celui de l'interface", e.ou("netmask", "")));
    }
    d.notes.push(match e.ou("lease-time", "604800").as_str() {
        "0" => "bail illimité".into(),
        x => format!("durée de bail {} s", clean(x)),
    });
    for r in sous(t, e, "reserved-address") {
        let (ip, mac) = (adresse(r, "ip"), r.ou("mac", ""));
        if r.est("type", "option82") {
            d.notes.push(format!("réservation {} par option 82", r.nom));
        } else if r.est("action", "block") {
            // Écrite comme réservation, elle donnerait l'accès à une machine refusée.
            d.notes.push(format!("machine {} refusée par le serveur (block)", clean(&mac)));
        } else if r.est("action", "assign") {
            d.notes.push(format!("machine {} sans adresse réservée (assign)", clean(&mac)));
        } else if let Some(ip) = ip.filter(|_| mac_valide(&mac)) {
            d.reserves.push((ip, mac.to_lowercase(), r.ou("description", "")));
        } else {
            d.notes.push(format!("réservation {} illisible", r.nom));
        }
    }
    let usine = [("ntp-service", "specify"), ("conflicted-ip-timeout", "1800"), ("auto-configuration", "enable"), ("timezone-option", "disable"), ("ip-mode", "range"), ("server-type", "regular"), ("wifi-ac-service", "specify"), ("ddns-ttl", "300"), ("ddns-auth", "disable")];
    let connus = ["status", "interface", "netmask", "default-gateway", "lease-time", "dns-service", "dns-server1", "dns-server2", "dns-server3", "dns-server4", "domain", "ddns-key"];
    let mut l = non_lus(e.sets.iter().filter(|(k, v)| !usine.iter().any(|u| *k == u.0 && v.join(" ") == u.1)).map(|(k, v)| (k, v.join(" "))), &connus);
    l.extend(e.cfg.iter().map(|c| c.0.clone()).filter(|c| !["ip-range", "exclude-range", "reserved-address"].contains(&c.as_str())));
    if !l.is_empty() {
        d.notes.push(format!("réglages {}", premiers(&l, 12)));
    }
    ir.dhcp.push(d);
}
pub(crate) fn mac_valide(m: &str) -> bool {
    let l: Vec<&str> = m.split(':').collect();
    l.len() == 6 && l.iter().all(|x| x.len() == 2 && x.chars().all(|c| c.is_ascii_hexdigit()))
}

fn wifi_fgt(ir: &mut Ir, e: &Noeud) {
    let (ssid, sec) = (clean(&e.ou("ssid", "fortinet")), e.ou("security", "wpa2-only-personal"));
    let n = ssid.chars().count();
    let mut pb = vec![];
    if !["wpa-personal", "wpa2-only-personal", "wpa-only-personal"].contains(&sec.as_str()) {
        pb.push(format!("sécurité « {} » sans équivalent (ne pas la remplacer par une plus faible)", clean(&sec)));
    }
    if !(5..=31).contains(&n) {
        pb.push("nom du réseau hors des 5 à 31 caractères admis".into());
    }
    if num(&e.ou("vlanid", "0")) != Some(0) {
        pb.push(format!("VLAN {} propre au SSID", clean(&e.ou("vlanid", ""))));
    }
    if e.est("broadcast-ssid", "disable") {
        pb.push("SSID caché".into());
    }
    let isole = if e.est("intra-vap-privacy", "enable") { " Isoler les postes entre eux (ApIsolate=1)." } else { "" };
    let suite = if pb.is_empty() { format!("à régler à la main sur un modèle Stormshield avec Wi-Fi intégré (2 réseaux au plus).{isole}") } else { format!("{}.{isole}", pb.join(", ")) };
    ir.point("manual", format!("Wi-Fi {}", e.nom), format!("SSID « {ssid} » ({}) non créé : {suite} Clé à ressaisir, elle n'est jamais recopiée.", clean(&sec)));
}

fn multicast_fgt(ir: &mut Ir, f: &Fgt) {
    let adr: HashMap<String, Option<Iv>> = f.edits("firewall multicast-address").iter().map(|e| {
        let v = adresse(e, "start-ip").zip(adresse(e, "end-ip")).filter(|(a, b)| a <= b && *a >= 224 << 24 && *b < 240 << 24);
        (e.nom.clone(), v.filter(|_| !e.est("type", "broadcastmask")))
    }).collect();
    for e in f.edits("firewall multicast-policy") {
        let (s, d, g, src) = (e.liste("srcintf"), e.liste("dstintf"), e.liste("dstaddr"), e.liste("srcaddr"));
        let mut pb = vec![];
        if e.est("status", "disable") {
            pb.push("désactivée dans la conf lue");
        }
        if e.est("action", "deny") {
            pb.push("blocage, à vérifier dans le filtrage");
        }
        if e.est("snat", "enable") || (e.plein("dnat") && !e.est("dnat", "0.0.0.0")) {
            pb.push("translation d'adresse multicast sans équivalent");
        }
        if (e.plein("protocol") && !e.est("protocol", "0")) || (e.plein("start-port") && !e.est("start-port", "1")) || (e.plein("end-port") && !e.est("end-port", "65535")) {
            pb.push("limite de protocole ou de port perdue");
        }
        if !src.iter().all(|x| x == "all") {
            pb.push("limite sur la source perdue");
        }
        let vrai = |l: &[String]| l.len() == 1 && ir.ifaces.has(&l[0]);
        if !(vrai(&s) && vrai(&d)) {
            pb.push("il faut une seule interface d'entrée et de sortie");
        }
        let iv: Option<Vec<Iv>> = g.iter().map(|n| adr.get(n).copied().flatten()).collect();
        let iv = iv.filter(|l| !l.is_empty());
        if iv.is_none() {
            pb.push("groupe multicast non traduisible");
        }
        match iv.filter(|_| pb.is_empty()) {
            Some(l) => ir.multicast.extend(l.into_iter().map(|groupe| Multi { id: e.nom.clone(), de: s[0].clone(), vers: d[0].clone(), groupe })),
            None => ir.point("manual", format!("Politique multicast {}", e.nom), format!("Non reprise ({} vers {}, groupe {}) : {}.", ou_rien(&s), ou_rien(&d), ou_rien(&g), pb.join(", "))),
        }
    }
    for n in f.corps("router multicast") {
        let l = sous(f.t, n, "interface");
        if n.est("multicast-routing", "enable") || !l.is_empty() {
            ir.point("manual", "Routage multicast (PIM)", format!("Non repris, à refaire à la main. Interfaces : {}.", ou_rien(&l.iter().map(|e| format!("{} ({})", e.nom, e.ou("pim-mode", "sparse-mode"))).collect::<Vec<_>>())));
        }
    }
}

/// Stormshield porte le PPPoE sur une interface à part (modem) : règles, NAT et routes doivent la viser.
fn modems_fgt(ir: &mut Ir) {
    let l: Vec<Iface> = ir.ifaces.values().filter(|i| i.pppoe.is_some() && matches!(i.genre, TypeIf::Port | TypeIf::Vlan | TypeIf::Agregat | TypeIf::Pont)).cloned().collect();
    for p in l {
        let (mut n, mut k) = (format!("{}_pppoe", p.name), 2);
        while ir.ifaces.has(&n) {
            n = format!("{}_pppoe{k}", p.name);
            k += 1;
        }
        let porteur = ir.ifaces.get_mut(&p.name).unwrap();
        (porteur.pppoe, porteur.mtu) = (None, None);
        porteur.secondaires.clear();
        porteur.acces.clear();
        let mut m = Iface { name: n.clone(), genre: TypeIf::Modem, parent: p.name.clone(), wan: true, off: p.off, pppoe: p.pppoe.clone(), acces: p.acces.clone(), refus: p.refus.clone(), portail: p.portail, comment: p.comment.clone(), ..Default::default() };
        if let Some(x) = p.mtu {
            m.notes.push(format!("MTU {x} à régler sur le modem PPPoE"));
        }
        if !p.secondaires.is_empty() {
            m.notes.push("adresses secondaires non reprises".into());
        }
        ir.ifaces.set(&n, m);
        remplacer_iface(ir, &p.name, &n);
        ir.point("info", format!("Interface {}", p.name), format!("PPPoE porté par un modem à part, « {n} » : règles, NAT et routes le visent à la place du port."));
    }
}
fn remplacer_iface(ir: &mut Ir, de: &str, vers: &str) {
    let change = |x: &mut String| {
        if x == de {
            *x = vers.into();
        }
    };
    for r in ir.rules.iter_mut().chain(ir.nats.iter_mut()).chain(ir.six.iter_mut().flat_map(|x| x.rules.iter_mut()).map(|r| &mut r.base)) {
        r.sif.iter_mut().chain(r.dif.iter_mut()).for_each(change);
        if r.to_src.as_deref().and_then(|t| t.strip_prefix("@if:")) == Some(de) {
            r.to_src = Some(format!("@if:{vers}"));
        }
    }
    ir.routes.iter_mut().chain(&mut ir.routes_perdues).for_each(|r| change(&mut r.ifc));
    if let Some(six) = &mut ir.six {
        six.routes.iter_mut().for_each(|r| change(&mut r.ifc));
        let mut l = Carte::new();
        for (n, i) in six.ifaces.iter() {
            l.set(if n == de { vers } else { n }, i.clone());
        }
        six.ifaces = l;
    }
    ir.tunnels.iter_mut().for_each(|t| change(&mut t.ifc));
    ir.multicast.iter_mut().for_each(|m| { change(&mut m.de); change(&mut m.vers); });
    ir.sdwan.renommer(change);
}

/* ---------- lecture Stormshield ---------- */

type Champs = HashMap<String, String>;
fn val<'a>(o: &'a Champs, k: &str) -> &'a str {
    o.get(k).map_or("", String::as_str)
}

/// Commandes de services réseau, gardées jusqu'à ce que les objets et les interfaces soient connus.
#[derive(Default)]
pub struct Sns {
    plages: Vec<Champs>,
    hotes: Vec<Champs>,
    dhcp: Option<bool>,
    relais: Option<bool>,
    serveur: String,
    relayees: Vec<String>,
    admins: Vec<String>,
    pub routeurs: crate::sdwan::Lus,
}
impl Sns {
    /// Vrai si la commande est traitée ou signalée ici.
    pub fn commande(&mut self, ir: &mut Ir, h: &str, brut: &str, o: &Champs) -> bool {
        let actif = |s: &str| ["1", "ON"].contains(&s.trim());
        match h {
            "DHCP RANGE ADD" => self.plages.push(o.clone()),
            "DHCP HOST ADD" => self.hotes.push(o.clone()),
            "DHCP RELAY SERVER" => self.serveur = val(o, "name").into(),
            "DHCP RELAY INTERFACE ADD" => self.relayees.push(val(o, "name").into()),
            "OBJECT ROUTER NEW" => self.routeurs.nouveau(o),
            "OBJECT ROUTER GATEWAY ADD" => {
                if !self.routeurs.passerelle(o) {
                    ir.point("manual", format!("Objet routeur {}", val(o, "name")), format!("Passerelle « {} » d'un objet routeur absent du fichier : non reprise.", clean(val(o, "host"))));
                }
            }
            _ if h.starts_with("OBJECT ROUTER ") && !["SHOW", "LIST", "CHECK"].iter().any(|x| h.ends_with(x)) => ir.point("manual", format!("Objet routeur {}", val(o, "name")), "Modification après création non prise en compte : comparer cet objet à l'original."),
            "MULTICASTROUTING STATIC ROUTE ADD" => ir.point("manual", "Routage multicast", format!("Route non reprise : {} de {} vers {}. À refaire avec une politique multicast.", clean(val(o, "mgroup")), clean(val(o, "srcif")), clean(val(o, "dstif")))),
            "SSH UPDATE" => ir.point("verify", "Accès SSH", format!("Réglage global du SSH non repris (port {}, état {}).", if val(o, "port").is_empty() { "non précisé" } else { val(o, "port") }, if val(o, "state").is_empty() { "non précisé" } else { val(o, "state") })),
            _ => {
                if let Some(x) = h.strip_prefix("DHCP STATE") {
                    self.dhcp = Some(actif(x) || actif(&val(o, "state").to_uppercase()));
                } else if let Some(x) = h.strip_prefix("DHCP RELAY STATE") {
                    self.relais = Some(actif(x) || actif(&val(o, "state").to_uppercase()));
                } else if h.starts_with("WEBADMIN ACCESS ADD") {
                    self.admins.extend(brut.split_whitespace().nth(3).map(|x| x.rsplit('=').next().unwrap_or(x).trim_matches('"').to_string()));
                } else if h.starts_with("MULTICASTROUTING ") {
                    ir.point("manual", "Routage multicast", format!("Commande non reprise : {}.", clean(h)));
                } else if h.starts_with("WIFI ") {
                    ir.point("manual", "Wi-Fi", "Réglages radio non repris : à refaire sur les bornes du FortiGate.");
                } else {
                    return false;
                }
            }
        }
        true
    }

    /// À lancer une fois objets, routes et interfaces lus.
    pub fn finir(mut self, ir: &mut Ir) {
        std::mem::take(&mut self.routeurs).finir(ir);
        let hote = |ir: &Ir, n: &str| ip2n(n).or_else(|| ir.addr.get(n).and_then(Addr::ip).filter(|v| v.0 == v.1).map(|v| v.0));
        let trouve = |ir: &Ir, v: Iv| ir.ifaces.values().find_map(|i| Some((i.name.clone(), reseau_de(i, v)?)));
        for o in &self.plages {
            let n = val(o, "name");
            let lieu = format!("Plage DHCP {n}");
            let Some(v) = ir.addr.get(n).and_then(Addr::ip) else {
                ir.point("manual", lieu, "Objet absent ou illisible : plage non reprise.");
                continue;
            };
            let Some((ifc, net)) = trouve(ir, v) else {
                ir.point("manual", lieu, format!("Aucune interface avec ce réseau ({} à {}) : plage non reprise.", n2ip(v.0), n2ip(v.1)));
                continue;
            };
            let (gate, domaine) = (val(o, "gate"), val(o, "domain").to_string());
            let passerelle = hote(ir, gate);
            let mut notes = vec![];
            let mut dns = vec![];
            for k in ["dns1", "dns2"].iter().filter(|k| !val(o, k).is_empty()) {
                match hote(ir, val(o, k)) {
                    Some(a) => dns.push(a),
                    None => notes.push(format!("serveur DNS « {} » sans adresse connue", clean(val(o, k)))),
                }
            }
            if !gate.is_empty() && passerelle.is_none() {
                notes.push(format!("passerelle « {} » sans adresse connue", clean(gate)));
            }
            let l = non_lus(o.iter().map(|(k, v)| (k, v.clone())), &["name", "gate", "dns1", "dns2", "domain"]);
            if !l.is_empty() {
                notes.push(format!("réglages {}", l.join(", ")));
            }
            let on = self.dhcp == Some(true);
            match ir.dhcp.iter_mut().find(|d| d.ifc == ifc && inter(&d.plages, &[net]) == merge(&d.plages)) {
                // Un seul serveur par réseau : deux réglages différents ne se fusionnent pas.
                Some(d) if (d.passerelle, &d.dns, &d.domaine) == (passerelle, &dns, &domaine) => {
                    d.plages.push(v);
                    d.notes = uniq(d.notes.iter().cloned().chain(notes));
                }
                Some(_) => ir.point("manual", lieu, format!("Passerelle, DNS ou domaine différents d'une autre plage de « {ifc} » : plage non reprise.")),
                None => ir.dhcp.push(Dhcp { id: n.into(), ifc, on, plages: vec![v], passerelle, dns, domaine, notes, ..Default::default() }),
            }
        }
        for o in &self.hotes {
            let n = val(o, "name");
            let (ip, mac) = (hote(ir, n), ir.macs.get(n).cloned().unwrap_or_default());
            let d = ip.and_then(|a| trouve(ir, (a, a))).and_then(|(i, net)| ir.dhcp.iter_mut().find(|d| d.ifc == i && inter(&d.plages, &[net]) == merge(&d.plages)));
            match (ip, d) {
                (Some(a), Some(d)) if mac_valide(&mac) => d.reserves.push((a, mac.to_lowercase(), n.into())),
                _ => ir.point("manual", format!("Réservation DHCP {n}"), "Adresse, adresse MAC ou serveur de la même interface introuvable : non reprise."),
            }
        }
        if self.dhcp == Some(false) && !self.plages.is_empty() {
            ir.point("info", "Serveur DHCP", "Désactivé dans la conf lue : écrit désactivé.");
        } else if self.dhcp.is_none() && !self.plages.is_empty() {
            // Un second serveur DHCP actif perturberait tout le réseau.
            ir.point("manual", "Serveur DHCP", "La conf lue ne dit pas s'il est actif : écrit désactivé. L'activer (set status enable) s'il servait.");
        }

        let serveurs: Vec<i64> = match ir.agrp.get(&self.serveur) {
            Some(g) => g.members.iter().filter_map(|m| hote(ir, m)).collect(),
            None => hote(ir, &self.serveur).into_iter().collect(),
        };
        let parle = !self.serveur.is_empty() || !self.relayees.is_empty();
        if parle && self.relais == Some(false) {
            ir.point("info", "Relais DHCP", format!("Désactivé dans la conf lue : non repris (interfaces : {}).", ou_rien(&self.relayees)));
        } else if parle && (serveurs.is_empty() || self.relayees.is_empty()) {
            ir.point("manual", "Relais DHCP", format!("Serveur « {} » sans adresse connue, ou aucune interface : non repris (interfaces : {}).", clean(&self.serveur), ou_rien(&self.relayees)));
        } else {
            if parle && self.relais.is_none() {
                ir.point("verify", "Relais DHCP", "La conf lue ne dit pas s'il est actif : écrit actif, le retirer s'il ne servait pas.");
            }
            for n in &self.relayees {
                let nom = ir.ifaces.values().find(|i| i.name.eq_ignore_ascii_case(n) || i.alias.eq_ignore_ascii_case(n)).map(|i| i.name.clone());
                match nom.and_then(|x| ir.ifaces.get_mut(&x)) {
                    Some(i) => i.relais = serveurs.clone(),
                    None => ir.point("manual", "Relais DHCP", format!("Interface « {} » absente de la conf lue : relais non repris.", clean(n))),
                }
            }
        }
        if !self.admins.is_empty() {
            ir.point("verify", "Administration web", format!("Machines autorisées à administrer le pare-feu : {}. À reporter dans les trusthost de chaque compte FortiGate.", premiers(&self.admins, 10)));
        }
        ir.admins = self.admins;
    }
}

/// Interface Wi-Fi Stormshield : rien n'est créé, mais le réseau est nommé.
pub fn wifi_sns(ir: &mut Ir, nom: &str, c: &Champs) {
    if !val(c, "ssid").is_empty() {
        let wpa = if val(c, "wpa").is_empty() { "non précisée" } else { val(c, "wpa") };
        ir.point("manual", format!("Wi-Fi {nom}"), format!("SSID « {} » (WPA : {}) à recréer sur le FortiGate. Clé à ressaisir, elle n'est jamais recopiée.", clean(val(c, "ssid")), clean(wpa)));
    }
}

/* ---------- entre la lecture et l'écriture ---------- */

/// Dernières mises en place, une fois le tableau des interfaces appliqué.
pub fn adapter(ir: &mut Ir) {
    for i in ir.ifaces.values().filter(|i| i.dhcp && !i.secondaires.is_empty()).map(|i| i.name.clone()).collect::<Vec<_>>() {
        ir.point("verify", format!("Interface {i}"), "Adresse principale en DHCP : adresses secondaires non reprises.");
    }
    let mut doutes = vec![];
    for i in ir.ifaces.values().filter(|i| !i.dhcp) {
        // Les deux équipements traitent différemment un alias du même réseau que l'adresse principale.
        if let Some((a, l)) = i.ip {
            doutes.extend(i.secondaires.iter().filter(|s| net_start(s.0, l) == net_start(a, l)).map(|s| (i.name.clone(), n2ip(s.0))));
        }
    }
    for (n, a) in doutes {
        ir.point("verify", format!("Interface {n}"), format!("Adresse secondaire {a} dans le même réseau que l'adresse principale : vérifier son masque sur la cible."));
    }
    if ir.fgt {
        let unique: Vec<String> = ir.ifaces.values().filter(|i| i.genre == TypeIf::Pont && crate::ecrit_ifs::systeme(ir, &i.to).is_some()).map(|i| i.name.clone()).collect();
        for i in ir.ifaces.values_mut().filter(|i| unique.contains(&i.name)) {
            // L'utilisateur a choisi un port unique à la place du commutateur.
            i.genre = TypeIf::Port;
            i.notes.push(format!("commutateur réduit à un seul port : {} ne sont pas repris", i.membres.join(", ")));
            i.membres.clear();
        }
        acces_perdus(ir);
    } else {
        ports_en_pont(ir);
        acces_depuis_regles(ir);
    }
}

fn acces_perdus(ir: &mut Ir) {
    const CONNUS: [&str; 5] = ["https", "http", "ssh", "telnet", "ping"];
    let mut p = vec![];
    for i in ir.ifaces.values().filter(|i| !i.acces.is_empty()) {
        let sans: Vec<String> = i.acces.iter().filter(|a| !CONNUS.contains(&a.as_str()) && *a != "snmp").map(|a| clean(a)).collect();
        let l: Vec<String> = i.acces.iter().map(|a| clean(a)).collect();
        let mut m = format!("Accès d'administration à refaire : {}. Stormshield n'a pas ce réglage par interface, et rien n'a été ouvert.", l.join(", "));
        if !sans.is_empty() {
            m += &format!(" Sans équivalent connu : {}.", sans.join(", "));
        }
        if i.wan {
            m += " Côté externe : ne le rouvrir que pour des adresses précises.";
        }
        p.push(point("verify", format!("Interface {}", i.name), m));
    }
    let nus: Vec<String> = ir.ifaces.values().filter(|i| !i.wan && i.adressee() && i.genre != TypeIf::Tunnel && !i.acces.iter().any(|a| a == "https" || a == "ssh")).map(|i| i.name.clone()).collect();
    if !nus.is_empty() && ir.ifaces.values().any(|i| !i.acces.is_empty()) {
        p.push(point("verify", "Interfaces", format!("Administration fermée dans la conf lue sur : {}. Stormshield l'ouvre par ses règles implicites depuis toute interface protégée : les revoir après l'import.", nus.join(", "))));
    }
    ir.issues.extend(p);
}

/// Réseau de l'interface qui contient cet intervalle.
fn reseau_de(i: &Iface, v: Iv) -> Option<Iv> {
    i.ip.into_iter().chain(i.secondaires.iter().copied()).map(|(a, l)| (net_start(a, l), net_start(a, l) + taille(l) - 1)).find(|n| n.0 <= v.0 && v.1 <= n.1)
}
pub(crate) fn privee(a: i64) -> bool {
    [(10 << 24, 8), (0xAC10 << 16, 12), (0xC0A8 << 16, 16)].iter().any(|&(r, n)| net_start(a, n) == r)
}
/// Raison de tenir une interface pour externe : on n'y distribue ni ne relaie d'adresses.
pub fn externe(ir: &Ir, n: &str) -> Option<&'static str> {
    let i = ir.ifaces.get(n)?;
    let porte = |r: &Route| {
        let par_ip = r.gw.is_some_and(|g| i.ip.into_iter().chain(i.secondaires.iter().copied()).any(|(a, l)| net_start(a, l) == net_start(g, l)));
        // 0.0.0.0/1 et 128.0.0.0/1 valent une route par défaut.
        r.on && !r.blackhole && r.len <= 1 && (r.ifc == i.name || (r.ifc.is_empty() && par_ip))
    };
    if i.wan {
        Some("interface externe")
    } else if i.genre == TypeIf::Pont && i.membres.iter().any(|m| ir.est_wan(m)) {
        Some("un port externe fait partie de ce pont")
    } else if ir.routes_lues().any(porte) {
        Some("elle porte la route par défaut, donc sans doute externe")
    } else if i.dhcp || i.pppoe.is_some() {
        Some("adresse reçue par DHCP ou PPPoE, donc sans doute externe")
    } else {
        None
    }
}
/// L'administration demande plus de certitude : adresses privées et côté interne écrit dans la conf.
pub fn admin_refusee(ir: &Ir, n: &str) -> Option<&'static str> {
    externe(ir, n).or_else(|| {
        let i = ir.ifaces.get(n)?;
        if i.ip.iter().chain(&i.secondaires).any(|x| !privee(x.0)) {
            Some("adresse publique")
        } else if i.cote_absent {
            Some("la conf lue ne dit pas si l'interface est interne (protected absent)")
        } else {
            None
        }
    })
}

/// Un FortiGate ne connaît que le commutateur, pas ses ports : une règle limitée à un port vise alors tout le pont.
fn ports_en_pont(ir: &mut Ir) {
    // Un pont qui ne sera pas créé ne remplace rien. Son nom peut encore changer à l'écriture.
    let prevues = {
        let mut c = ir.clone();
        crate::ecrit_ifs::nommer(&mut c, true);
        crate::ecrit_ifs::reprises(&c, true)
    };
    let ponts: Vec<(String, Vec<String>)> = ir.ifaces.values().filter(|i| i.genre == TypeIf::Pont && prevues.contains(&i.name)).map(|i| (i.name.clone(), i.membres.clone())).collect();
    for (pont, membres) in &ponts {
        let externes: Vec<String> = membres.iter().filter(|m| ir.est_wan(m)).cloned().collect();
        // Un NAT signalé « manual » serait abandonné : il reste, avec un avertissement.
        for (r, sev) in ir.rules.iter_mut().map(|r| (r, "manual")).chain(ir.nats.iter_mut().map(|r| (r, "verify"))).chain(ir.six.iter_mut().flat_map(|x| x.rules.iter_mut()).map(|r| &mut r.base).map(|r| (r, "manual"))) {
            for l in [&mut r.sif, &mut r.dif] {
                let vus: Vec<String> = l.iter().filter(|n| membres.contains(n)).cloned().collect();
                if vus.is_empty() {
                    continue;
                }
                l.retain(|n| !vus.contains(n));
                if !l.contains(pont) {
                    l.push(pont.clone());
                }
                if vus.len() < membres.len() {
                    marque(&mut r.flags, sev, format!("Limite au port {} perdue : il fait partie du pont « {pont} », visé en entier.", vus.join(", ")));
                } else {
                    marque(&mut r.flags, "info", format!("Ports {} remplacés par leur pont « {pont} ».", vus.join(", ")));
                }
            }
            if let Some(m) = r.to_src.as_deref().and_then(|t| t.strip_prefix("@if:")).filter(|m| membres.iter().any(|x| x == m)).map(str::to_string) {
                r.to_src = Some(format!("@if:{pont}"));
                marque(&mut r.flags, "verify", format!("NAT avec l'adresse du port « {m} » : c'est celle de son pont « {pont} » qui sert."));
            }
        }
        let mut p = vec![];
        for r in ir.routes.iter_mut().filter(|r| membres.contains(&r.ifc)) {
            p.push(point("verify", format!("Route {}/{}", n2ip(r.net), r.len), format!("Le port « {} » fait partie du pont « {pont} » : la route sort par ce pont.", r.ifc)));
            r.ifc = pont.clone();
        }
        for r in ir.six.iter_mut().flat_map(|x| x.routes.iter_mut()).filter(|r| membres.contains(&r.ifc)) {
            p.push(point("verify", format!("Route {}/{}", crate::six::texte6(r.net), r.len), format!("Le port « {} » fait partie du pont « {pont} » : la route sort par ce pont.", r.ifc)));
            r.ifc = pont.clone();
        }
        for t in ir.tunnels.iter_mut().filter(|t| membres.contains(&t.ifc)) {
            t.flag("verify", format!("Le port « {} » fait partie du pont « {pont} » : le tunnel sort par ce pont.", t.ifc));
            t.ifc = pont.clone();
        }
        let mut relais = vec![];
        for m in membres {
            let i = ir.ifaces.get_mut(m).unwrap();
            i.dans_pont = true;
            relais.append(&mut i.relais);
        }
        let i = ir.ifaces.get_mut(pont).unwrap();
        if !relais.is_empty() {
            relais.retain(|a| !i.relais.contains(a));
            relais.sort();
            relais.dedup();
            i.relais.append(&mut relais);
            p.push(point("verify", format!("Relais DHCP {pont}"), "Demandé sur un port de ce pont : il vaut pour le pont entier."));
        }
        i.mixte = !i.wan && !externes.is_empty();
        if i.mixte {
            p.push(point("verify", format!("Interface {pont}"), format!("Ce pont contient un port externe ({}) : internet et des machines internes sont derrière la même interface. Règles et routes visent le pont entier.", externes.join(", "))));
        }
        ir.issues.extend(p);
    }
    // Objets nécessaires pour exclure les réseaux internes d'une règle vers « internet » par un tel pont.
    if ir.ifaces.values().any(|i| i.mixte) {
        for (k, v) in merge(&ir.internes()).into_iter().enumerate() {
            ir.nouvelle_addr(&format!("Reseau_interne_{}", k + 1), v.0, v.1);
        }
    }
}

/// Signale sur chaque règle les interfaces que la cible n'aura pas. À lancer une fois les noms choisis.
pub fn absentes(ir: &mut Ir, fgt: bool) {
    // Sans aucune interface lue (règles seules), il n'y a rien à comparer.
    if !ir.ifaces.values().any(|i| !matches!(i.genre, TypeIf::Inconnu | TypeIf::Tunnel)) {
        return;
    }
    let la = crate::ecrit_ifs::reprises(ir, fgt);
    let manque: HashMap<String, &str> = ir.ifaces.values().filter(|i| !la.contains(&i.name)).filter_map(|i| {
        let choisie = !i.to.is_empty() && i.to != i.name;
        let m = match i.genre {
            TypeIf::Inconnu if !choisie && !i.dans_pont => "absente de la conf lue",
            TypeIf::Autre(_) if !choisie => "non reprise",
            TypeIf::Vlan | TypeIf::Agregat | TypeIf::Boucle | TypeIf::Pont | TypeIf::Modem => "non créée sur la cible",
            _ => return None,
        };
        Some((i.name.clone(), m))
    }).collect();
    if manque.is_empty() {
        return;
    }
    for r in ir.rules.iter_mut().chain(&mut ir.nats).chain(ir.six.iter_mut().flat_map(|x| x.rules.iter_mut()).map(|r| &mut r.base)) {
        for n in uniq(r.sif.iter().chain(&r.dif).filter(|n| manque.contains_key(*n)).cloned()) {
            let m = format!("Interface « {n} » {} : la créer ou la corriger avant l'import, sinon cette règle sera refusée.", manque[&n]);
            // Refusé à l'import, un blocage laisse passer ce qu'il arrêtait.
            let bloque = !r.pass && r.on && !r.vide;
            marque(&mut r.flags, if bloque { "manual" } else { "verify" }, m);
            if bloque && r.effet.is_empty() {
                r.effet = "Blocage incomplet";
            }
        }
    }
    let mut p = vec![];
    for r in ir.routes.iter().filter(|r| !r.blackhole) {
        if let Some((n, m)) = ir.route_if(r).and_then(|n| manque.get_key_value(&n)) {
            p.push(point("manual", format!("Route {}/{}", n2ip(r.net), r.len), format!("Sort par « {n} », interface {m} : la corriger avant l'import.")));
        }
    }
    for r in ir.six.iter().flat_map(|x| &x.routes).filter(|r| !r.blackhole) {
        if let Some((n, m)) = manque.get_key_value(&r.ifc) {
            p.push(point("manual", format!("Route {}/{}", crate::six::texte6(r.net), r.len), format!("Sort par « {n} », interface {m} : la corriger avant l'import.")));
        }
    }
    ir.issues.extend(p);
}

/// `allowaccess` n'est écrit que si une règle active ouvrait ce service à tous, depuis cette interface interne.
fn acces_depuis_regles(ir: &mut Ir) {
    const SERVICES: [(&str, i64, i64); 4] = [("https", 6, 443), ("ssh", 6, 22), ("ping", 1, 8), ("snmp", 17, 161)];
    let (mut ouvrir, mut p): (Vec<(String, &str)>, Vec<Point>) = (vec![], vec![]);
    let restreint = !ir.admins.is_empty() && !ir.admins.iter().any(|a| a.eq_ignore_ascii_case("any"));
    {
        let r = Resolveur::new(ir);
        for (k, x) in ir.rules.iter().enumerate().filter(|(_, x)| x.on && x.pass && !x.vide && !manuel(&x.flags) && !x.dst_neg) {
            for i in x.dst.iter().filter_map(|n| sans_prefixe(n, "Firewall_")).filter_map(|n| ir.ifaces.get(n)) {
                let svc = r.svcs(&x.svc);
                let atome = |s: &(&str, i64, i64)| [Atom::new(s.1, s.2, s.2)];
                let l: Vec<_> = SERVICES.iter().filter(|s| s_cov(sl(&svc), Some(&atome(s)))).collect();
                if l.is_empty() {
                    continue;
                }
                // Dans le doute (objet, service ou interface illisible), un blocage est tenu pour visé.
                let bloque = |s: &(&str, i64, i64)| ir.rules[..k].iter().any(|y| {
                    let d = r.cote(&y.dst, y.dst_neg);
                    let ifs = if_over(&y.sif, std::slice::from_ref(&i.name)) || y.sif.iter().any(|n| n.starts_with('!') || !ir.ifaces.has(n));
                    y.on && !y.pass && ifs && (ir.svc_inconnu(&y.svc) || s_over(sl(&r.svcs(&y.svc)), Some(&atome(s)))) && (d.missing || overlaps(&d, &r.un(&format!("Firewall_{}", i.name))))
                });
                let raison = if let Some(m) = admin_refusee(ir, &i.name) {
                    Some(m)
                } else if !x.dif.is_empty() && !x.dif.contains(&i.name) {
                    Some("la règle vise une autre interface de sortie")
                } else if !x.sif.contains(&i.name) {
                    Some("interface d'entrée non précisée par la règle")
                } else if svc.is_none() {
                    Some("la règle ouvre tous les services")
                } else if x.src_neg || !r.cote(&x.src, false).all {
                    Some("la règle limite les sources, pas allowaccess : ajouter des trusthost ou une local-in-policy")
                } else if l.iter().any(|s| bloque(s)) {
                    Some("une règle placée avant bloque une partie de cet accès")
                } else {
                    None
                };
                let noms = l.iter().map(|s| s.0).collect::<Vec<_>>().join(", ");
                if let Some(m) = raison {
                    p.push(point("verify", format!("Règle {}", x.id), format!("Accès d'administration ({noms}) sur « {} » non écrit dans allowaccess : {m}.", i.name)));
                    continue;
                }
                for s in l {
                    if s.0 == "https" && restreint {
                        p.push(point("verify", format!("Règle {}", x.id), format!("Accès https sur « {} » non écrit dans allowaccess : il était réservé à certaines machines d'administration.", i.name)));
                    } else {
                        ouvrir.push((i.name.clone(), s.0));
                    }
                }
            }
        }
    }
    for (i, s) in ouvrir {
        let i = ir.ifaces.get_mut(&i).unwrap();
        i.acces = uniq(i.acces.iter().cloned().chain([s.to_string()]));
    }
    ir.issues.extend(p);
}

/* ---------- écriture ---------- */

fn nom_ip(p: &str, a: i64) -> String {
    format!("{p}_{}", n2ip(a).replace('.', "_"))
}
/// Seuls les caractères d'un nom de domaine : rien ne doit pouvoir couper la commande.
fn domaine(d: &str) -> String {
    d.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-')).collect()
}
/// Domaine à écrire tel quel. Raccourci ou changé, il serait faux : il est alors nommé, pas écrit.
fn domaine_juste(d: &Dhcp, max: usize, points: &mut Vec<Point>) -> Option<String> {
    let (lu, net) = (d.domaine.trim(), domaine(&d.domaine));
    if lu.is_empty() {
        return None;
    }
    let motif = if net != lu {
        "il contient des caractères non repris".to_string()
    } else if net.len() > max {
        format!("il dépasse {max} caractères, la limite de la cible")
    } else {
        return Some(net);
    };
    points.push(point("manual", format!("Serveur DHCP {}", d.ifc), format!("Domaine « {} » non écrit : {motif}.", tronque(&clean(lu), 80))));
    None
}

/// Commandes de création d'objets, sans doublon.
#[derive(Default)]
struct Objets {
    l: Vec<String>,
    /// Nom voulu et nom écrit.
    vus: HashMap<String, String>,
    /// Noms déjà pris par les objets de la conf, en minuscules.
    pris: HashSet<String>,
}
impl Objets {
    fn ajouter(&mut self, n: String, def: String) -> String {
        if let Some(x) = self.vus.get(&n) {
            return x.clone();
        }
        let (mut x, mut k) = (n.clone(), 2);
        while !self.pris.insert(x.to_lowercase()) {
            x = format!("{n}_{k}");
            k += 1;
        }
        self.l.push(format!("CONFIG OBJECT HOST NEW name={x} {def}"));
        self.vus.insert(n, x.clone());
        x
    }
    fn hote(&mut self, a: i64) -> String {
        self.ajouter(nom_ip("NET", a), format!("ip={} resolve=static", n2ip(a)))
    }
    fn plage(&mut self, p: &str, (a, b): Iv) -> String {
        if a == b {
            return self.hote(a);
        }
        self.ajouter(format!("{}_{}", nom_ip(p, a), n2ip(b).replace('.', "_")), format!("begin={} end={}", n2ip(a), n2ip(b)))
    }
}

/// Serveurs DHCP qui peuvent être écrits ; les autres sont expliqués.
fn dhcp_utiles<'a>(ir: &'a Ir, reprises: &HashSet<String>, points: &mut Vec<Point>) -> Vec<&'a Dhcp> {
    let mut o: Vec<&Dhcp> = vec![];
    for d in &ir.dhcp {
        let lieu = format!("Serveur DHCP {}", if d.ifc.is_empty() { &d.id } else { &d.ifc });
        let i = ir.ifaces.get(&d.ifc);
        let dedans = |v: &Iv| i.is_some_and(|i| i.ip.into_iter().chain(i.secondaires.iter().copied()).any(|(a, l)| net_start(a, l) <= v.0 && v.1 < net_start(a, l) + taille(l)));
        let refus = if !reprises.contains(&d.ifc) {
            Some("son interface n'est pas reprise")
        } else if let Some(m) = externe(ir, &d.ifc) {
            Some(m)
        } else if d.plages.is_empty() {
            Some("aucune plage d'adresses utilisable")
        } else if !d.plages.iter().all(dedans) {
            Some("plage hors du réseau de l'interface")
        } else if o.iter().any(|x| x.plages.iter().any(|v| !inter(&d.plages, &[*v]).is_empty())) {
            Some("plage déjà distribuée par un autre serveur")
        } else {
            None
        };
        match refus {
            Some(m) => points.push(point("manual", lieu, format!("Non repris : {m} ({} plage(s), {} réservation(s)).", d.plages.len(), d.reserves.len()))),
            None => {
                if !d.notes.is_empty() {
                    points.push(point("verify", lieu, format!("Non repris, à régler à la main : {}.", d.notes.join(" ; "))));
                }
                o.push(d);
            }
        }
    }
    o
}

/// Réservations à écrire. Deux machines ne peuvent pas avoir la même adresse, ni une adresse d'un autre réseau.
fn reserves_utiles<'a>(ir: &Ir, d: &'a Dhcp, points: &mut Vec<Point>) -> Vec<&'a (i64, String, String)> {
    let mut o: Vec<&(i64, String, String)> = vec![];
    for r in &d.reserves {
        let m = if let Some(x) = o.iter().find(|x| x.0 == r.0) {
            format!("adresse déjà réservée à {}", x.1)
        } else if let Some(x) = o.iter().find(|x| x.1 == r.1) {
            format!("cette machine a déjà {}", n2ip(x.0))
        } else if ir.ifaces.get(&d.ifc).and_then(|i| reseau_de(i, (r.0, r.0))).is_none() {
            "adresse hors du réseau de l'interface".into()
        } else {
            o.push(r);
            continue;
        };
        points.push(point("manual", format!("Serveur DHCP {}", d.ifc), format!("Réservation de {} pour {} non reprise : {m}.", n2ip(r.0), r.1)));
    }
    o
}

/// `regles` : le fichier des objets et des règles, dont les noms ne doivent pas être repris.
pub fn stormshield(ir: &Ir, regles: &str, points: &mut Vec<Point>) -> Option<Fichier> {
    let reprises = crate::ecrit_ifs::reprises(ir, false);
    let (mut obj, mut c) = (Objets::default(), vec![]);
    let ecrits = regles.lines().filter(|l| l.starts_with("CONFIG OBJECT ")).filter_map(|l| l.split(" name=").nth(1)?.split(' ').next());
    obj.pris = ecrits.map(str::to_lowercase).chain(ir.addr.keys().chain(ir.agrp.keys()).map(|n| n.to_lowercase())).collect();

    let l = dhcp_utiles(ir, &reprises, points);
    for d in &l {
        let gate = d.passerelle.map_or(String::new(), |g| format!(" gate={}", obj.hote(g)));
        let mut suite = gate.clone();
        for (k, a) in d.dns.iter().take(2).enumerate() {
            suite += &format!(" dns{}={}", k + 1, obj.hote(*a));
        }
        if d.dns.len() > 2 {
            points.push(point("verify", format!("Serveur DHCP {}", d.ifc), format!("Deux serveurs DNS au plus : non repris : {}.", d.dns[2..].iter().map(|a| n2ip(*a)).collect::<Vec<_>>().join(", "))));
        }
        if let Some(n) = domaine_juste(d, usize::MAX, points) {
            suite += &format!(" domain={n}");
        }
        for v in &d.plages {
            let n = obj.plage("DHCP", *v);
            c.push(format!("CONFIG DHCP RANGE ADD name={n}{suite}"));
        }
        for (ip, mac, nom) in reserves_utiles(ir, d, points) {
            let n = obj.ajouter(nom_ip("DHCP", *ip), format!("ip={} resolve=static mac={mac} comment=\"{}\"", n2ip(*ip), tronque(&clean(nom), 200)));
            c.push(format!("CONFIG DHCP HOST ADD name={n}{gate}"));
        }
    }
    if !l.is_empty() {
        c.push("CONFIG DHCP STATE On".into());
        points.push(point("verify", "Serveur DHCP", "Commandes tirées de la documentation, non essayées : vérifier après import que le service est actif et que chaque plage est sur la bonne interface."));
    }

    // Un seul réglage de serveur pour tout le relais Stormshield.
    let relais: Vec<&Iface> = ir.ifaces.values().filter(|i| !i.relais.is_empty()).collect();
    let mut serveurs: Option<&Vec<i64>> = None;
    for i in relais {
        let lieu = format!("Relais DHCP {}", i.name);
        let vers = i.relais.iter().map(|a| n2ip(*a)).collect::<Vec<_>>().join(", ");
        if !reprises.contains(&i.name) || externe(ir, &i.name).is_some() {
            points.push(point("manual", lieu, format!("Non repris (vers {vers}) : {}.", externe(ir, &i.name).unwrap_or("son interface n'est pas reprise"))));
        } else if serveurs.is_some_and(|s| *s != i.relais) {
            points.push(point("manual", lieu, format!("Non repris (vers {vers}) : Stormshield n'accepte qu'un réglage de serveur pour toutes les interfaces.")));
        } else {
            if serveurs.is_none() {
                let mut n = obj.hote(i.relais[0]);
                if i.relais.len() > 1 {
                    let m: Vec<String> = i.relais.iter().map(|a| obj.hote(*a)).collect();
                    n = "DHCP_RELAIS".into();
                    while !obj.pris.insert(n.to_lowercase()) {
                        n.push('_');
                    }
                    obj.l.push(format!("CONFIG OBJECT GROUP NEW name={n} comment=\"Serveurs DHCP\""));
                    obj.l.extend(m.iter().map(|m| format!("CONFIG OBJECT GROUP ADDTO group={n} node={m}")));
                    points.push(point("verify", lieu, format!("Plusieurs serveurs ({vers}) réunis dans le groupe {n} : non vérifié, contrôler que le relais accepte un groupe.")));
                }
                c.push(format!("CONFIG DHCP RELAY SERVER name={n}"));
                serveurs = Some(&i.relais);
            }
            c.push(format!("CONFIG DHCP RELAY INTERFACE ADD name={}", ir.map_if(&i.name)));
        }
    }
    if serveurs.is_some() {
        c.push("CONFIG DHCP RELAY STATE On".into());
        points.push(point("verify", "Relais DHCP", "Commandes tirées de la documentation, non essayées : vérifier après import que le relais est actif."));
        if !l.is_empty() {
            points.push(point("verify", "Relais DHCP", "Serveur et relais DHCP sont utilisés ensemble : non vérifié sur Stormshield, contrôler que les deux peuvent être actifs."));
        }
    }

    for m in &ir.multicast {
        let lieu = format!("Politique multicast {}", m.id);
        if !reprises.contains(&m.de) || !reprises.contains(&m.vers) {
            points.push(point("manual", lieu, format!("Non reprise : « {} » ou « {} » n'est pas reprise.", m.de, m.vers)));
            continue;
        }
        let g = obj.plage("MC", m.groupe);
        c.push(format!("CONFIG MULTICASTROUTING STATIC ROUTE ADD state=off srcif={} mgroup={g} dstif={}", ir.map_if(&m.de), ir.map_if(&m.vers)));
        points.push(point("manual", lieu, "Écrite comme route multicast arrêtée : ce routage passe avant tous les autres. La relire, l'activer, puis lancer CONFIG MULTICASTROUTING UPDATE state=static. Effet du filtrage sur ce flux non vérifié."));
    }

    if c.is_empty() {
        return None;
    }
    if !obj.l.is_empty() {
        obj.l.push("CONFIG OBJECT ACTIVATE".into());
    }
    Some(Fichier { id: "reseau", nom: "stormshield-reseau.txt", label: "Services réseau", texte: [obj.l, c].concat().join("\n") + "\n" })
}

/// Ce que le serveur annonce suppose que le FortiGate rende le même service que l'équipement d'origine.
fn services_locaux(ir: &Ir, d: &Dhcp, points: &mut Vec<Point>) {
    let siennes: HashSet<i64> = ir.ifaces.values().flat_map(|i| i.ip.iter().chain(&i.secondaires)).map(|x| x.0).collect();
    let lieu = format!("Serveur DHCP {}", d.ifc);
    if let Some(a) = d.dns.iter().find(|a| siennes.contains(a)) {
        points.push(point("manual", lieu.clone(), format!("Les postes reçoivent le pare-feu comme serveur DNS ({}), comme sur {}. Le FortiGate doit donc répondre au DNS sur « {} » : l'activer (config system dns-server), sinon aucun nom ne sera résolu.", n2ip(*a), ir.source, ir.map_if(&d.ifc))));
    }
    if let Some(a) = d.ntp.iter().find(|a| siennes.contains(a)) {
        points.push(point("verify", lieu.clone(), format!("Les postes reçoivent le pare-feu comme serveur de temps ({}) : le FortiGate doit rendre ce service.", n2ip(*a))));
    }
    if d.ferme {
        points.push(point("verify", lieu.clone(), "Réservé aux machines citées, comme à l'origine : toute autre machine est refusée (mac-acl-default-action block). Le vérifier avec un poste inconnu."));
    }
    if d.reserves.iter().any(|r| !d.plages.iter().any(|p| p.0 <= r.0 && r.0 <= p.1)) {
        points.push(point("verify", lieu, "Des réservations sont hors de la plage distribuée, comme à l'origine : vérifier que le FortiGate les accepte, et que chaque poste reçoit bien son adresse."));
    }
}

pub fn fortigate(ir: &Ir, points: &mut Vec<Point>) -> Option<Fichier> {
    let reprises = crate::ecrit_ifs::reprises(ir, true);
    let mut relayees = vec![];
    for i in ir.ifaces.values().filter(|i| !i.relais.is_empty()) {
        let raison = if reprises.contains(&i.name) { externe(ir, &i.name) } else { Some("son interface n'est pas reprise") };
        match raison {
            Some(m) => points.push(point("manual", format!("Relais DHCP {}", i.name), format!("Non repris (vers {}) : {m}.", i.relais.iter().map(|a| n2ip(*a)).collect::<Vec<_>>().join(", ")))),
            None => relayees.push(i.name.as_str()),
        }
    }
    for i in ir.ifaces.values().filter(|i| !i.acces.is_empty()) {
        let l = i.acces.join(", ");
        points.push(point("verify", format!("Interface {}", i.name), if reprises.contains(&i.name) {
            format!("allowaccess écrit d'après les règles vers le pare-feu : {l}. Limiter les sources avec les trusthost des comptes.")
        } else {
            format!("Accès d'administration non écrit ({l}) : l'interface n'est pas reprise.")
        }));
    }
    // Un FortiGate n'a qu'un serveur DHCP par interface : celui de l'adresse principale passe d'abord.
    let mut tous = dhcp_utiles(ir, &reprises, points);
    let principal = |d: &Dhcp| ir.ifaces.get(&d.ifc).and_then(|i| i.ip).is_some_and(|(a, n)| net_start(a, n) == net_start(d.plages[0].0, n));
    tous.sort_by_key(|d| !principal(d));
    let mut l: Vec<&Dhcp> = vec![];
    for d in tous {
        if l.iter().any(|x| x.ifc == d.ifc) {
            let p = d.plages.iter().map(|v| format!("{} à {}", n2ip(v.0), n2ip(v.1))).collect::<Vec<_>>().join(", ");
            points.push(point("manual", format!("Serveur DHCP {}", d.ifc), format!("Second réseau de la même interface non repris ({p}, {} réservation(s)) : un seul serveur écrit par interface.", d.reserves.len())));
            continue;
        }
        if relayees.contains(&d.ifc.as_str()) {
            points.push(point("manual", format!("Serveur DHCP {}", d.ifc), "Serveur et relais DHCP écrits sur la même interface : n'en garder qu'un, leur usage ensemble n'est pas vérifié."));
        }
        l.push(d);
    }
    if l.is_empty() {
        return None;
    }
    let mut o = vec!["config system dhcp server".to_string()];
    for d in l {
        let mut set = |s: String| o.push(format!("        {s}"));
        let i = ir.ifaces.get(&d.ifc).unwrap();
        let masque = i.ip.into_iter().chain(i.secondaires.iter().copied()).find(|(a, l)| net_start(*a, *l) == net_start(d.plages[0].0, *l)).map_or(24, |x| x.1);
        // « edit 0 » : numéro libre, pour ne pas écraser un serveur existant.
        set("edit 0".into());
        if !d.on {
            set("    set status disable".into());
        }
        set(format!("    set interface \"{}\"", ir.map_if(&d.ifc)));
        set(format!("    set netmask {}", n2ip(len2mask(masque))));
        if let Some(g) = d.passerelle {
            set(format!("    set default-gateway {}", n2ip(g)));
        }
        for (k, a) in d.dns.iter().enumerate() {
            set(format!("    set dns-server{} {}", k + 1, n2ip(*a)));
        }
        if let Some(n) = domaine_juste(d, 35, points) {
            set(format!("    set domain \"{n}\""));
        }
        for (k, a) in d.ntp.iter().take(3).enumerate() {
            set(format!("    set ntp-server{} {}", k + 1, n2ip(*a)));
        }
        for (k, a) in d.wins.iter().take(2).enumerate() {
            set(format!("    set wins-server{} {}", k + 1, n2ip(*a)));
        }
        if let Some((a, f)) = &d.amorce {
            set(format!("    set next-server {}", n2ip(*a)));
            if !f.is_empty() {
                set(format!("    set filename \"{}\"", clean(f)));
            }
        }
        if let Some(b) = d.bail {
            set(format!("    set lease-time {b}"));
        }
        if d.ferme {
            set("    set mac-acl-default-action block".into());
        }
        set("    config ip-range".into());
        for (k, (a, b)) in d.plages.iter().enumerate() {
            set(format!("        edit {}", k + 1));
            set(format!("            set start-ip {}", n2ip(*a)));
            set(format!("            set end-ip {}", n2ip(*b)));
            set("        next".into());
        }
        set("    end".into());
        let reserves = reserves_utiles(ir, d, points);
        // Une machine réservée le reste : elle n'est ni admise deux fois, ni refusée.
        let reservees: HashSet<&str> = reserves.iter().map(|r| r.1.as_str()).collect();
        let autres = d.admis.iter().map(|x| (x, "assign")).chain(d.refuses.iter().map(|x| (x, "block"))).filter(|(x, _)| !reservees.contains(x.0.as_str())).map(|((mac, nom), a)| (None, mac, nom, Some(a)));
        let machines: Vec<_> = reserves.iter().map(|(ip, mac, nom)| (Some(*ip), mac, nom, None)).chain(autres).collect();
        if machines.len() > 200 {
            points.push(point("verify", format!("Serveur DHCP {}", d.ifc), format!("{} machines dans la liste du serveur : un FortiGate en accepte un nombre limité, 10 à 200 selon le modèle en FortiOS 6.0. Vérifier la limite du modèle avant l'import.", machines.len())));
        }
        if !machines.is_empty() {
            set("    config reserved-address".into());
            for (k, (ip, mac, nom, action)) in machines.into_iter().enumerate() {
                set(format!("        edit {}", k + 1));
                if let Some(ip) = ip {
                    set(format!("            set ip {}", n2ip(ip)));
                }
                set(format!("            set mac {mac}"));
                if let Some(a) = action {
                    set(format!("            set action {a}"));
                }
                if !clean(nom).is_empty() {
                    set(format!("            set description \"{}\"", tronque(&clean(nom), 200)));
                }
                set("        next".into());
            }
            set("    end".into());
        }
        set("next".into());
        let bail = match d.bail {
            None => "Durée de bail non lue : celle du FortiGate (7 jours) s'applique.".to_string(),
            Some(0) => "Bail sans fin.".into(),
            Some(b) => format!("Bail de {b} secondes."),
        };
        if !ir.source.is_empty() {
            services_locaux(ir, d, points);
        }
        points.push(point("verify", format!("Serveur DHCP {}", d.ifc), format!("Écrit{}. {bail}{} Vérifier qu'aucun serveur n'existe déjà sur ce port.", if d.on { "" } else { " désactivé" }, if d.dns.is_empty() { " Aucun DNS connu : à compléter." } else { "" })));
    }
    o.extend(["end".into(), String::new()]);
    // Le serveur est au premier niveau de la section.
    let texte = o.iter().map(|l| l.strip_prefix("    ").unwrap_or(l)).collect::<Vec<_>>().join("\n");
    Some(Fichier { id: "reseau", nom: "fortigate-reseau.conf", label: "Services réseau", texte })
}

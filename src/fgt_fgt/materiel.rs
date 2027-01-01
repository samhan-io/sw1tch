//! Ce qui tient à l'ancien équipement : grappe, processeurs, numéros de série, licences, objets d'usine.

use super::arbre::*;
use super::{endroit, Journal};
use crate::modele::RISQUE;
use crate::outils::premiers;

/// Sections non reprises : nom (ou début, avec `*`), gravité, raison.
const OTEES: &[(&str, &str, &str)] = &[
    ("system ha", "manual", "La grappe (HA) n'est pas reprise : ses ports, ses priorités et son mot de passe sont propres aux équipements. La refaire une fois la conf en place, avant de brancher le second membre."),
    ("system standalone-cluster", "manual", "Synchronisation de sessions entre équipements non reprise : à refaire avec les adresses et les ports du nouveau."),
    ("system cluster-sync", "manual", "Synchronisation de sessions entre équipements non reprise : à refaire avec les adresses et les ports du nouveau."),
    ("system virtual-switch", "manual", "Commutateur matériel non repris : sa composition dépend du modèle. Le refaire sur le nouvel équipement avant l'import, ou donner un port au nom qu'il portait."),
    ("system physical-switch", "info", "Réglage du commutateur interne, propre au modèle."),
    ("system npu", "verify", "Réglages du processeur réseau, propres au modèle : non repris."),
    ("system np*", "verify", "Réglages du processeur réseau, propres au modèle : non repris."),
    ("hardware *", "verify", "Réglages du processeur réseau, propres au modèle : non repris."),
    ("dpdk *", "verify", "Accélération DPDK, propre à une machine virtuelle : non reprise."),
    ("system affinity-interrupt", "verify", "Répartition sur les cœurs du processeur, propre au modèle : non reprise."),
    ("system affinity-packet-redistribution", "verify", "Répartition sur les cœurs du processeur, propre au modèle : non reprise."),
    ("system storage", "info", "Disques de l'ancien équipement : non repris."),
    ("system lte-modem", "manual", "Modem intégré, absent ou différent sur un autre modèle : à refaire."),
    ("system 3g-modem custom", "manual", "Modem intégré, absent ou différent sur un autre modèle : à refaire."),
    ("system modem", "verify", "Modem de l'ancien équipement : non repris."),
    ("system bypass", "manual", "Ports de dérivation (bypass), propres au modèle : à refaire."),
    ("system csf", "manual", "Security Fabric : les membres sont reconnus par leur numéro de série. À refaire sur le nouvel équipement."),
    ("system federated-upgrade", "info", "Mise à jour programmée de l'ancien équipement : non reprise."),
    ("user fortitoken", "manual", "FortiToken liés au numéro de série de l'ancien équipement : non repris. Les transférer ou en enregistrer de nouveaux."),
    ("switch-controller managed-switch", "manual", "FortiSwitch gérés, reconnus par leur numéro de série : non repris. Les rattacher au nouvel équipement, puis refaire leurs ports."),
    ("switch-controller switch-group", "manual", "Groupes de FortiSwitch, faits de numéros de série : non repris."),
    ("wireless-controller wtp", "manual", "Points d'accès gérés, reconnus par leur numéro de série : non repris. Les rattacher au nouvel équipement."),
    ("wireless-controller wtp-group", "manual", "Groupes de points d'accès, faits de numéros de série : non repris."),
    ("extender-controller extender", "manual", "FortiExtender gérés, reconnus par leur numéro de série : non repris."),
    ("extension-controller extender", "manual", "FortiExtender gérés, reconnus par leur numéro de série : non repris."),
    ("extension-controller fortigate", "manual", "FortiGate gérés, reconnus par leur numéro de série : non repris."),
    ("firewall internet-service-definition", "verify", "Base FortiGuard, fournie avec l'équipement : non reprise."),
    ("firewall internet-service-fortiguard", "verify", "Base FortiGuard, fournie avec l'équipement : non reprise."),
];
fn omise(sec: &str) -> Option<&'static (&'static str, &'static str, &'static str)> {
    OTEES.iter().find(|x| x.0.strip_suffix('*').map_or(x.0 == sec, |d| sec.starts_with(d)))
}

pub(crate) fn retirer(c: &mut Conf, j: &mut Journal) {
    for p in &mut c.portees {
        let vdom = p.nom.clone();
        let (mut vides, mut services) = (0, 0);
        p.secs.retain_mut(|s| {
            if s.fils.is_empty() {
                vides += 1;
                return false;
            }
            if let Some(&(_, sev, msg)) = omise(&s.nom) {
                let noms: Vec<String> = s.entrees().map(|e| e.nom.clone()).collect();
                j.retire(&vdom, &s.nom, "*");
                s.entrees().for_each(|e| j.omis.push((vdom.clone(), s.nom.clone(), e.nom.clone())));
                let detail = match s.nom.as_str() {
                    "system ha" => {
                        let ports = |k: &str| s.get(k).map_or(String::new(), |r| r.vals.iter().map(|v| v.0.clone()).filter(|v| v.parse::<i64>().is_err()).collect::<Vec<_>>().join(", "));
                        format!(" Dans la conf lue : mode « {} », liens HA sur {}, ports surveillés {}.", s.val("mode"), ou_aucun(ports("hbdev")), ou_aucun(ports("monitor")))
                    }
                    "system virtual-switch" => s.entrees().map(|e| format!(" « {} » : {}.", e.nom, ou_aucun(e.blocs().flat_map(|b| b.entrees()).map(|x| x.nom.clone()).collect::<Vec<_>>().join(", ")))).collect(),
                    n if n.contains("controller") || n == "user fortitoken" => format!(" Nombre : {}.", noms.len()),
                    _ => String::new(),
                };
                let active = s.nom == "system ha" && s.get("mode").is_some_and(|r| !r.a("standalone"));
                j.point(sev, endroit(&vdom, &s.nom, ""), format!("{}{msg}{detail}", if active { RISQUE } else { "" }));
                return false;
            }
            if s.nom == "firewall internet-service-name" {
                s.fils.retain(|e| {
                    let Elt::B(b) = e else { return true };
                    let usine = b.get("internet-service-id").is_some() && !b.est("type", "location") && b.reglages().all(|r| ["internet-service-id", "type"].contains(&r.cle.as_str()));
                    if usine {
                        services += 1;
                        j.retire(&vdom, &format!("{}|{}", s.nom, b.nom), "*");
                    }
                    !usine
                });
                return !s.fils.is_empty();
            }
            true
        });
        if vides > 0 {
            j.point("info", endroit(&vdom, "Sections vides", ""), format!("{vides} section(s) sans aucun réglage, non écrites."));
        }
        if services > 0 {
            j.point("info", endroit(&vdom, "firewall internet-service-name", ""), format!("{services} service(s) Internet fournis par FortiGuard, non recopiés : le nouvel équipement a sa propre base. Une règle qui cite un service absent de cette base est refusée à l'import."));
        }
    }
    for (vdom, s) in c.sections_mut() {
        match s.nom.as_str() {
            "system global" => {
                if s.get("private-data-encryption").is_some() {
                    s.oter("private-data-encryption");
                    j.retire(&vdom, "system global", "private-data-encryption");
                    j.point("manual", endroit(&vdom, "system global", ""), "Chiffrement des données privées (private-data-encryption) non repris : sa clé est propre à l'équipement. L'activer à la main après l'import.");
                }
            }
            "system interface" => {
                let mut n = 0;
                let mut a_voir: Vec<String> = vec![];
                let mut macs: Vec<String> = vec![];
                for e in s.entrees_mut() {
                    let chemin = format!("system interface|{}", e.nom);
                    if e.get("snmp-index").is_some() {
                        e.oter("snmp-index");
                        j.retire(&vdom, &chemin, "snmp-index");
                        n += 1;
                    }
                    if ["speed", "mediatype", "forward-error-correction", "duplex"].iter().any(|k| e.get(k).is_some_and(|r| !r.a("auto"))) {
                        a_voir.push(e.nom.clone());
                    }
                    if e.get("macaddr").is_some_and(|r| !r.a("00:00:00:00:00:00")) {
                        macs.push(e.nom.clone());
                    }
                }
                if n > 0 {
                    j.point("info", endroit(&vdom, "Interfaces", ""), "Numéros SNMP des interfaces (snmp-index) non repris : l'équipement donne les siens. Refaire la découverte dans l'outil de supervision.");
                }
                if !a_voir.is_empty() {
                    j.point("verify", endroit(&vdom, "Interfaces", ""), format!("Vitesse ou type de connecteur imposé, à comparer avec les ports du nouvel équipement : {}.", premiers(&a_voir, 12)));
                }
                if !macs.is_empty() {
                    j.point("verify", endroit(&vdom, "Interfaces", ""), format!("Adresse MAC imposée (macaddr), gardée : {}. Ne pas brancher l'ancien et le nouvel équipement ensemble sur le même réseau.", premiers(&macs, 12)));
                }
            }
            _ => {}
        }
    }
    j.point("info", "Licences", "Les licences et abonnements FortiGuard suivent le numéro de série, pas la conf : les enregistrer sur le nouvel équipement.");
}
fn ou_aucun(s: String) -> String {
    if s.is_empty() { "aucun".into() } else { s }
}

/// Droits d'accès : ce qui peut couper l'administrateur pendant ou après l'import.
pub(crate) fn acces(c: &Conf, rendu: &impl Fn(&str) -> String, j: &mut Journal) {
    let mut l = vec![];
    for (_, e) in c.nommees("system interface").flat_map(|(v, s)| s.entrees().map(move |e| (v, e))) {
        let admin: Vec<String> = e.get("allowaccess").map_or(vec![], |r| r.vals.iter().map(|v| v.0.clone()).filter(|v| ["https", "ssh", "http", "telnet", "fgfm"].contains(&v.as_str())).collect());
        if !admin.is_empty() {
            let ip = crate::outils::cidr(&e.val("ip")).filter(|x| x.0 != 0).map_or_else(|| if e.est("mode", "dhcp") { "adresse par DHCP".into() } else { "sans adresse".into() }, |(a, n)| format!("{}/{n}", crate::outils::n2ip(a)));
            l.push(format!("{} ({ip} : {})", rendu(&e.nom), admin.join(", ")));
        }
    }
    let reglage = |k: &str| c.nommees("system global").find_map(|(_, s)| s.get(k).map(|r| r.texte()));
    let ports: Vec<String> = [("admin-sport", "HTTPS"), ("admin-port", "HTTP"), ("admin-ssh-port", "SSH")].iter().filter_map(|(k, n)| reglage(k).map(|v| format!("{n} sur le port {v}"))).collect();
    let mut m = "L'import change les adresses et les accès d'administration : le lancer depuis la console, ou depuis un port que le fichier ne modifie pas.".to_string();
    m += &if l.is_empty() { " Aucune interface du fichier n'accepte l'administration : en ouvrir une avant de fermer la session.".into() } else { format!(" Interfaces qui acceptent l'administration ensuite : {}.", premiers(&l, 12)) };
    if !ports.is_empty() {
        m += &format!(" Ports d'administration changés : {}.", ports.join(", "));
    }
    if c.nommees("firewall local-in-policy").any(|(_, s)| !s.fils.is_empty()) {
        m += " Des règles local-in-policy filtrent aussi ces accès : vérifier qu'elles laissent passer le poste d'administration.";
    }
    j.point(if l.is_empty() { "manual" } else { "verify" }, "Accès à l'équipement", m);
    if c.avec_vdom {
        j.point("manual", "VDOM", "Conf à plusieurs VDOM : activer d'abord le mode multi-VDOM sur le nouvel équipement, et vérifier que sa licence en permet autant.");
    }
    if c.nommees("system settings").any(|(_, s)| s.est("ngfw-mode", "policy-based")) {
        j.point("verify", "Mode NGFW", "Mode « policy-based » gardé. Le changer de mode efface les règles de l'équipement : n'importer que sur un équipement vide.");
    }
}

/// Aucune entrée à demi lue : ce qui n'a pas été compris est dit, avec le risque.
pub(crate) fn lecture(c: &Conf, j: &mut Journal) {
    if !c.doutes.is_empty() {
        j.point("manual", "Fichier", format!("{RISQUE}conf lue avec un doute : {}. Repartir d'une sauvegarde complète de l'équipement si possible.", premiers(&c.doutes, 12)));
    }
}

//! Changements de commandes entre versions de FortiOS, d'après les notes de version de Fortinet
//! (« Changes in CLI » et « Changes in default behavior », docs.fortinet.com, lues le 01/01/2027).
//!
//! Une commande dont le remplacement est documenté est réécrite. Les autres sont gardées et signalées.

use super::arbre::*;
use super::{endroit, lister, Journal};
use crate::modele::RISQUE;

type V = (u32, u32, u32);

enum Faire {
    Oter,
    Vers(&'static str),
    Garder,
}
use Faire::*;
struct Change {
    /// Première version qui a changé.
    v: V,
    /// Sections, séparées par `|`.
    sec: &'static str,
    cle: &'static str,
    /// Seulement pour cette valeur. Vide : toutes.
    val: &'static str,
    faire: Faire,
    sev: &'static str,
    /// Une protection est perdue : le dire comme un risque.
    risque: bool,
    msg: &'static str,
}
/// `sev` : gravité, et vrai si une protection est perdue.
const fn ch(v: V, sec: &'static str, cle: &'static str, val: &'static str, faire: Faire, sev: (&'static str, bool), msg: &'static str) -> Change {
    Change { v, sec, cle, val, faire, sev: sev.0, risque: sev.1, msg }
}
const POLITIQUES: &str = "firewall policy|firewall policy6|firewall consolidated policy|firewall security-policy|firewall proxy-policy";
/// Anciennes places de « scan-botnet-connections ». Dans « ips sensor », il est à sa place.
const ROBOTS: &str = "system interface|firewall policy|firewall policy6|firewall consolidated policy|firewall security-policy|firewall proxy-policy|firewall interface-policy|firewall interface-policy6|firewall sniffer";
const CHANGES: &[Change] = &[
    ch((6, 2, 0), POLITIQUES, "spamfilter-profile", "", Vers("emailfilter-profile"), ("info", false), "« spamfilter-profile » s'appelle « emailfilter-profile »."),
    ch((6, 2, 0), POLITIQUES, "utm-inspection-mode", "", Vers("inspection-mode"), ("info", false), "« utm-inspection-mode » s'appelle « inspection-mode »."),
    ch((6, 2, 0), ROBOTS, "scan-botnet-connections", "block", Oter, ("manual", true), "le blocage des réseaux de robots (scan-botnet-connections) est passé dans le profil IPS : l'y remettre."),
    ch((6, 2, 0), ROBOTS, "scan-botnet-connections", "", Oter, ("verify", false), "« scan-botnet-connections » est passé dans le profil IPS."),
    ch((6, 2, 0), POLITIQUES, "devices", "", Oter, ("manual", true), "la condition sur le type d'appareil (devices) n'existe plus : la règle vaut maintenant pour tous les appareils. La restreindre autrement."),
    ch((6, 2, 0), "system interface", "device-access-list", "", Oter, ("manual", true), "le filtrage par appareil (device-access-list) n'existe plus : à remplacer."),
    ch((6, 2, 0), "system interface", "device-identification-active-scan", "", Oter, ("info", false), "« device-identification-active-scan » n'existe plus."),
    ch((6, 2, 0), "system virtual-wan-link/service|system sdwan/service", "internet-service-ctrl", "", Vers("internet-service-app-ctrl"), ("info", false), "« internet-service-ctrl » s'appelle « internet-service-app-ctrl »."),
    ch((6, 2, 0), "system virtual-wan-link/service|system sdwan/service", "internet-service-ctrl-group", "", Vers("internet-service-app-ctrl-group"), ("info", false), "« internet-service-ctrl-group » s'appelle « internet-service-app-ctrl-group »."),
    ch((6, 4, 0), "system sdwan/service", "sla-compare-method", "", Oter, ("verify", false), "« sla-compare-method » n'existe plus."),
    ch((6, 4, 0), "system sdwan/service", "members", "", Vers("priority-members"), ("info", false), "les membres d'une règle SD-WAN s'écrivent « priority-members »."),
    ch((6, 4, 0), POLITIQUES, "internet-service-id", "", Garder, ("manual", true), "service Internet donné par numéro : il faut maintenant son nom (internet-service-name). L'import refuse cette règle en l'état."),
    ch((6, 4, 0), POLITIQUES, "internet-service-src-id", "", Garder, ("manual", true), "service Internet source donné par numéro : il faut maintenant son nom (internet-service-src-name). L'import refuse cette règle en l'état."),
    ch((6, 4, 0), "firewall address|firewall address6|firewall addrgrp|firewall addrgrp6", "visibility", "", Oter, ("info", false), "« visibility » n'existe plus sur les adresses."),
    ch((6, 4, 0), "log setting", "log-policy-name", "", Oter, ("info", false), "« log-policy-name » n'existe plus."),
    ch((6, 4, 0), "system settings", "consolidated-firewall-mode", "", Oter, ("info", false), "« consolidated-firewall-mode » n'existe plus."),
    ch((6, 4, 0), "antivirus settings", "default-db", "", Oter, ("info", false), "« default-db » n'existe plus."),
    ch((7, 0, 0), "password-policy|system password-policy", "change-4-characters", "disable", Oter, ("info", false), "« change-4-characters » n'existe plus."),
    ch((7, 0, 0), "vpn ipsec phase1-interface", "tunnel-search", "", Oter, ("info", false), "« tunnel-search » n'existe plus."),
    ch((7, 0, 0), "system dns", "dns-over-tls", "", Garder, ("manual", false), "« dns-over-tls » est remplacé par « protocol » (cleartext, dot, doh) : choisir la valeur."),
    ch((7, 0, 1), "user local", "username-case-sensitivity", "", Vers("username-sensitivity"), ("info", false), "« username-case-sensitivity » s'appelle « username-sensitivity »."),
    ch((7, 0, 1), "videofilter profile", "youtube-restrict", "", Garder, ("manual", true), "la restriction YouTube est passée dans le profil webfilter : l'y remettre."),
    ch((7, 2, 0), POLITIQUES, "dlp-sensor", "", Garder, ("manual", true), "le contrôle des fuites (dlp-sensor) se fait maintenant par « dlp-profile » : le refaire, sinon il ne s'applique plus."),
    ch((7, 2, 4), "application list", "options", "allow-quic", Garder, ("verify", false), "l'option « allow-quic » est retirée, et QUIC n'est plus bloqué par défaut : le bloquer dans la liste si c'est voulu."),
    ch((7, 4, 0), "log setting", "log-invalid-packet", "", Vers("extended-log"), ("info", false), "« log-invalid-packet » s'appelle « extended-log »."),
    ch((7, 4, 2), "user saml", "auth-url", "", Garder, ("manual", false), "« auth-url » est remplacé par « user external-identity-provider » : les groupes de ce service ne sont plus lus d'ici là."),
    ch((7, 4, 4), "system global", "ssh-enc-algo", "", Garder, ("manual", false), "les algorithmes SSH se règlent maintenant dans « config system ssh-config » : les y remettre."),
    ch((7, 4, 4), "system global", "ssh-kex-algo", "", Garder, ("manual", false), "les algorithmes SSH se règlent maintenant dans « config system ssh-config » : les y remettre."),
    ch((7, 4, 4), "system global", "ssh-mac-algo", "", Garder, ("manual", false), "les algorithmes SSH se règlent maintenant dans « config system ssh-config » : les y remettre."),
    ch((7, 4, 4), "system global", "ssh-hsk-algo", "", Garder, ("manual", false), "les algorithmes SSH se règlent maintenant dans « config system ssh-config » : les y remettre."),
    ch((7, 6, 0), "system global", "security-rating-result-submission", "", Oter, ("info", false), "« security-rating-result-submission » n'existe plus."),
    ch((7, 6, 1), "firewall access-proxy", "client-cert", "enable", Garder, ("manual", true), "l'exigence d'un certificat client est passée dans la VIP (type access-proxy) : l'y remettre, sinon elle ne s'applique plus."),
    ch((7, 6, 3), "web-proxy global", "policy-category-deep-inspect", "", Garder, ("manual", true), "« policy-category-deep-inspect » est remplacé par « https-sub-category » dans chaque proxy-policy : vérifier ce qui est déchiffré."),
    ch((7, 6, 3), "system password-policy", "login-lockout-upon-downgrade", "", Vers("login-lockout-upon-weaker-encryption"), ("info", false), "« login-lockout-upon-downgrade » s'appelle « login-lockout-upon-weaker-encryption »."),
];
/// Sections et sous-sections renommées : version, ancien nom, nouveau.
const SECTIONS: &[(V, &str, &str)] = &[
    ((6, 2, 0), "spamfilter bwl", "emailfilter bwl"),
    ((6, 2, 0), "spamfilter profile", "emailfilter profile"),
    ((6, 4, 0), "system virtual-wan-link", "system sdwan"),
    ((7, 6, 3), "firewall ippool_grp", "firewall ippool-grp"),
];
/// Séries à 2 Go de mémoire : ni proxy à partir de 7.4.4, ni VPN SSL à partir de 7.6.0.
const PETITS: [&str; 9] = ["40F", "60E", "61E", "60F", "61F", "80E", "81E", "90E", "91E"];
const ZONE: &str = "virtual-wan-link";

pub(crate) fn petit(modele: &str) -> bool {
    let m = crate::fortios::modele(modele);
    PETITS.contains(&m.as_str())
}
/// Mots d'un réglage, comme la contre-vérification les compare.
fn mots(r: Option<&Reglage>) -> String {
    r.map_or(String::new(), |r| r.vals.iter().map(|v| v.0.as_str()).collect::<Vec<_>>().join("\u{1}"))
}
fn dite(v: V) -> String {
    format!("{}.{}{}", v.0, v.1, if v.2 == 99 { String::new() } else { format!(".{}", v.2) })
}

/// Adapte la conf à la version visée.
pub(crate) fn adapter(c: &mut Conf, vers: V, modele: &str, j: &mut Journal) {
    let de = c.version;
    // Un défaut qui a changé ne compte que si la version lue est connue et plus ancienne.
    let passe = |v: V| de.is_some_and(|d| d < v) && vers >= v;
    match de {
        None => j.point("verify", "Version de FortiOS", "Version de la conf lue inconnue (ligne « #config-version » absente) : les réglages laissés par défaut, qui ne sont pas dans la conf, peuvent valoir autre chose sur le nouvel équipement."),
        Some(d) if (vers.0, vers.1) < (d.0, d.1) || (vers.2 != 99 && vers < d) => j.point("manual", "Version de FortiOS", format!("{RISQUE}retour en arrière, de {} vers {} : des commandes récentes seront refusées à l'import, règles comprises. Mettre le nouvel équipement au moins dans la version de l'ancien.", dite(d), dite(vers))),
        Some(d) if (vers.0, vers.1) > (d.0, d.1) => j.point("verify", "Version de FortiOS", format!("Passage de {} à {} : les changements de commandes connus sont appliqués. Après l'import, lire « diagnose debug config-error-log read ».", dite(d), dite(vers))),
        _ => {}
    }
    for &(v, ancien, neuf) in SECTIONS.iter().filter(|x| vers >= x.0) {
        for p in &mut c.portees {
            let vdom = p.nom.clone();
            for s in p.secs.iter_mut().filter(|s| s.nom == ancien) {
                s.renommer(neuf);
                j.deplace(&vdom, ancien, neuf);
                j.point("info", endroit(&vdom, neuf, ""), format!("« {ancien} » s'appelle « {neuf} » à partir de FortiOS {}.{}.", v.0, v.1));
            }
        }
    }
    if vers >= (7, 2, 0) {
        for (vdom, s) in c.sections_mut().filter(|x| x.1.nom == "router bgp") {
            for b in s.blocs_mut().filter(|b| b.nom == "vrf-leak" || b.nom == "vrf-leak6") {
                let n = if b.nom == "vrf-leak" { "vrf" } else { "vrf6" };
                j.deplace(&vdom, &format!("router bgp|{}", b.nom), &format!("router bgp|{n}"));
                let de = b.nom.clone();
                b.renommer(n);
                for e in b.entrees_mut() {
                    let nom = e.nom.clone();
                    for t in e.blocs_mut().filter(|t| t.nom == "target") {
                        t.renommer("leak-target");
                        j.deplace(&vdom, &format!("router bgp|{de}|{nom}|target"), &format!("router bgp|{n}|{nom}|leak-target"));
                    }
                }
            }
        }
    }
    sdwan(c, vers, j);
    inspection(c, vers, de, j);
    for x in CHANGES.iter().filter(|x| vers >= x.v) {
        let mut lieux = vec![];
        for (vdom, s) in c.sections_mut() {
            visiter_mut(s, &Lieu::racine(&vdom), &mut |l, b| {
                if !(x.sec.split('|').any(|s| s == l.sec)) || !b.get(x.cle).is_some_and(|r| x.val.is_empty() || r.a(x.val)) {
                    return;
                }
                lieux.push(l.clone());
                match x.faire {
                    Garder => {}
                    Oter => {
                        b.oter(x.cle);
                        j.retire(&l.vdom, &l.chemin, x.cle);
                    }
                    Vers(n) => {
                        j.retire(&l.vdom, &l.chemin, x.cle);
                        j.change(&l.vdom, &l.chemin, n, &mots(b.get(x.cle)));
                        b.reglages_mut().filter(|r| r.cle == x.cle).for_each(|r| r.cle = n.into());
                    }
                }
                if x.sev == "manual" {
                    j.marquer(l, "manual", x.msg);
                }
            });
        }
        if !lieux.is_empty() {
            j.point(x.sev, format!("FortiOS {}", dite(x.v)), format!("{}{} Concerne : {}.", if x.risque { RISQUE } else { "" }, x.msg, lister(&lieux)));
        }
    }
    interfaces(c, vers, j);
    regles6(c, vers, j);
    negation6(c, vers, j);
    nat64(c, vers, j);
    defauts(c, &passe, de, vers, j);
    divers(c, vers, modele, j);
    vpn_ssl(c, vers, modele, j);
}

/// Un seul objet SD-WAN à partir de 6.4, avec des zones.
fn sdwan(c: &mut Conf, vers: V, j: &mut Journal) {
    if vers < (6, 4, 0) {
        return;
    }
    for (vdom, s) in c.sections_mut() {
        if s.nom == "system sdwan" && !s.blocs().any(|b| b.nom == "zone") && s.blocs().any(|b| b.nom == "members") {
            let i = s.fils.iter().position(|e| matches!(e, Elt::B(_))).unwrap_or(0);
            s.fils.insert(i, Elt::B(Bloc::config("zone", vec![Elt::B(Bloc::entree(ZONE))])));
            j.change(&vdom, &format!("system sdwan|zone|{ZONE}"), "*", "");
        }
        if ["router static", "router static6"].contains(&s.nom.as_str()) {
            let nom = s.nom.clone();
            for e in s.entrees_mut() {
                let chemin = format!("{nom}|{}", e.nom);
                for k in ["virtual-wan-link", "sdwan"] {
                    if !e.est(k, "enable") || (k == "sdwan" && vers < (7, 0, 0)) {
                        continue;
                    }
                    e.oter(k);
                    j.retire(&vdom, &chemin, k);
                    let (cle, r) = if vers < (7, 0, 0) { ("sdwan", Reglage::neuf("sdwan", &["enable"], false)) } else { ("sdwan-zone", Reglage::neuf("sdwan-zone", &[ZONE], true)) };
                    j.change(&vdom, &chemin, cle, &mots(Some(&r)));
                    e.poser(r);
                    j.point("verify", endroit(&vdom, &nom, &e.nom), format!("Route par le SD-WAN, réécrite avec « {cle} » : vérifier sa sortie."));
                }
            }
        }
    }
}

/// Le mode d'inspection est passé du VDOM à chaque règle en 6.2.
fn inspection(c: &mut Conf, vers: V, de: Option<V>, j: &mut Journal) {
    if vers < (6, 2, 0) {
        return;
    }
    for p in &mut c.portees {
        let vdom = p.nom.clone();
        let mut mode = None;
        for s in p.secs.iter_mut().filter(|s| s.nom == "system settings") {
            if let Some(r) = s.get("inspection-mode") {
                mode = Some(r.texte());
                s.oter("inspection-mode");
                j.retire(&vdom, "system settings", "inspection-mode");
            }
        }
        let a_des_regles = p.secs.iter().any(|s| s.nom == "firewall policy" && !s.fils.is_empty());
        match mode.as_deref() {
            Some("proxy") => {
                for s in p.secs.iter_mut().filter(|s| ["firewall policy", "firewall policy6"].contains(&s.nom.as_str())) {
                    let nom = s.nom.clone();
                    for e in s.entrees_mut().filter(|e| e.get("utm-inspection-mode").is_none() && e.get("inspection-mode").is_none()) {
                        e.poser(Reglage::neuf("inspection-mode", &["proxy"], false));
                        j.change(&vdom, &format!("{nom}|{}", e.nom), "inspection-mode", "proxy");
                    }
                }
                j.point("verify", endroit(&vdom, "Mode d'inspection", ""), "Le mode proxy était réglé pour tout le VDOM : il est maintenant écrit dans chaque règle.");
            }
            Some(_) => j.point("info", endroit(&vdom, "Mode d'inspection", ""), "Le mode d'inspection se règle maintenant dans chaque règle, et « flow » est sa valeur par défaut."),
            None if a_des_regles && de.is_some_and(|d| d < (6, 2, 0)) => j.point("verify", endroit(&vdom, "Mode d'inspection", ""), "La conf lue ne dit pas le mode d'inspection du VDOM (flow ou proxy). Le contrôler sur l'ancien équipement : il se règle maintenant dans chaque règle, « flow » par défaut."),
            None => {}
        }
    }
}

fn interfaces(c: &mut Conf, vers: V, j: &mut Journal) {
    for (vdom, s) in c.sections_mut().filter(|x| x.1.nom == "system interface") {
        for e in s.entrees_mut() {
            let chemin = format!("system interface|{}", e.nom);
            let nom = e.nom.clone();
            let fortilink = e.est("fortilink", "enable");
            if let Some(r) = e.reglages_mut().find(|r| r.cle == "allowaccess") {
                if vers >= (6, 4, 0) && (r.a("fortitelemetry") || r.a("capwap")) {
                    let mut l = r.vals.clone();
                    l.iter_mut().filter(|v| ["fortitelemetry", "capwap"].contains(&v.0.as_str())).for_each(|v| v.0 = "fabric".into());
                    let mut vus = std::collections::HashSet::new();
                    l.retain(|v| vus.insert(v.0.clone()));
                    r.remplacer(l);
                    j.change(&vdom, &chemin, "allowaccess", &mots(Some(r)));
                    j.point("info", endroit(&vdom, "system interface", &nom), "« fortitelemetry » et « capwap » s'appellent « fabric » à partir de FortiOS 6.4.");
                }
                if vers >= (7, 4, 0) && fortilink && nom != "fortilink" && r.vals.iter().any(|v| !["ping", "fabric"].contains(&v.0.as_str())) {
                    let l = r.vals.iter().filter(|v| ["ping", "fabric"].contains(&v.0.as_str())).cloned().collect();
                    r.remplacer(l);
                    j.change(&vdom, &chemin, "allowaccess", &mots(Some(r)));
                    j.point("manual", endroit(&vdom, "system interface", &nom), format!("{RISQUE}une interface FortiLink n'accepte plus que « ping » et « fabric » à partir de FortiOS 7.4 : les autres accès d'administration en sont retirés. Administrer l'équipement par une autre interface."));
                }
            }
            if vers >= (7, 6, 0) {
                for b in e.blocs_mut().filter(|b| b.nom == "vrrp") {
                    for x in b.entrees_mut() {
                        let sec = x.val("adv-interval").parse::<u32>().ok().filter(|n| (1..=255).contains(n));
                        // 250 à 255 : déjà en millisecondes si la conf vient de 7.6.
                        if let Some(n) = sec.filter(|&n| n < 250) {
                            x.poser(Reglage::neuf("adv-interval", &[&(n * 1000).to_string()], false));
                            j.change(&vdom, &format!("{chemin}|vrrp|{}", x.nom), "adv-interval", &(n * 1000).to_string());
                            j.point("info", endroit(&vdom, "system interface", &nom), format!("VRRP : l'intervalle d'annonce se compte en millisecondes à partir de FortiOS 7.6, {n} s devient {}.", n * 1000));
                        }
                    }
                }
            }
        }
    }
}

/// Les règles IPv6 rejoignent la table commune en 6.4, avec des réglages à elles.
fn regles6(c: &mut Conf, vers: V, j: &mut Journal) {
    if vers < (6, 4, 0) {
        return;
    }
    for p in &mut c.portees {
        let vdom = p.nom.clone();
        if p.secs.iter().any(|s| s.nom == "firewall consolidated policy") {
            j.point("manual", endroit(&vdom, "firewall consolidated policy", ""), format!("{RISQUE}ces règles sont gardées telles quelles, mais FortiOS 6.4 et plus ne connaît plus cette section : les refaire dans « firewall policy », sinon elles manquent, refus compris."));
        }
        let max = p.secs.iter().filter(|s| s.nom == "firewall policy").flat_map(|s| s.entrees()).filter_map(|e| e.nom.parse::<u64>().ok()).max().unwrap_or(0);
        let Some(i) = p.secs.iter().position(|s| s.nom == "firewall policy6") else { continue };
        let mut neuves = vec![];
        let mut noms: std::collections::HashSet<String> = p.secs.iter().filter(|s| s.nom == "firewall policy").flat_map(|s| s.entrees()).map(|e| e.val("name")).collect();
        for s in p.secs.iter().filter(|s| s.nom == "firewall policy6") {
            for e in s.entrees() {
                let mut e = e.clone();
                let (ancien, n) = (format!("firewall policy6|{}", e.nom), max + 1 + neuves.len() as u64);
                for r in e.reglages_mut() {
                    let neuf = match r.cle.as_str() { "srcaddr" => "srcaddr6", "dstaddr" => "dstaddr6", "poolname" => "poolname6", _ => continue };
                    j.retire(&vdom, &ancien, &r.nom());
                    r.cle = neuf.into();
                    j.change(&vdom, &ancien, neuf, &mots(Some(r)));
                }
                // Deux règles d'une même table ne peuvent pas porter le même nom.
                let lu = e.val("name");
                if !lu.is_empty() && !noms.insert(lu.clone()) {
                    let court: String = lu.chars().take(26).collect();
                    let autre = (1..).map(|k| if k == 1 { format!("{court} IPv6") } else { format!("{court} IPv6 {k}") }).find(|x| !noms.contains(x)).unwrap_or_default();
                    noms.insert(autre.clone());
                    e.poser(Reglage::neuf("name", &[&autre], true));
                    j.change(&vdom, &ancien, "name", &autre);
                    j.point("verify", endroit(&vdom, "règle", &n.to_string()), format!("Cette règle IPv6 portait le même nom qu'une autre règle, ce qu'une table commune refuse : « {} » devient « {} ».", crate::outils::clean(&lu), crate::outils::clean(&autre)));
                }
                j.deplace(&vdom, &ancien, &format!("firewall policy|{n}"));
                e.renommer(&n.to_string());
                neuves.push(Elt::B(e));
            }
        }
        if neuves.is_empty() {
            continue;
        }
        j.point("verify", endroit(&vdom, "firewall policy6", ""), format!("{} règle(s) IPv6 passée(s) à la suite des règles IPv4, avec srcaddr6 et dstaddr6 : numéros {} à {}. Leur ordre entre elles est gardé.", neuves.len(), max + 1, max + neuves.len() as u64));
        let t = p.secs.iter().rposition(|s| s.nom == "firewall policy");
        match t {
            Some(t) => p.secs[t].fils.extend(neuves),
            None => p.secs[i] = Bloc::config("firewall policy", neuves),
        }
        p.secs.retain(|s| s.nom != "firewall policy6");
    }
}

/// Une seule option inversait les adresses IPv4 et IPv6 (références des commandes 6.4.12, 7.0.0 et 7.0.4) ; les adresses IPv6 ont ensuite la leur
/// (référence 7.2.2 pour « firewall policy », notes de version 7.2.4 pour « firewall security-policy »). Entre les deux, rien ne le dit.
fn negation6(c: &mut Conf, vers: V, j: &mut Journal) {
    let de = c.version;
    let (mut ecrites, mut doutes) = (vec![], vec![]);
    for (vdom, s) in c.sections_mut() {
        let neuf = match s.nom.as_str() { "firewall policy" => (7, 2, 2), "firewall security-policy" => (7, 2, 4), _ => continue };
        let haut = Lieu::racine(&vdom).dans(&Bloc::config(&s.nom, vec![]));
        for e in s.entrees_mut() {
            let l = haut.dans(e);
            for (a, b) in [("srcaddr", "srcaddr6"), ("dstaddr", "dstaddr6")] {
                let (na, nb) = (format!("{a}-negate"), format!("{b}-negate"));
                if !e.est(&na, "enable") || e.get(b).is_none() || e.get(&nb).is_some() || de.is_some_and(|d| d >= neuf) {
                    continue;
                }
                if vers < neuf {
                    if vers > (7, 0, 4) {
                        doutes.push(l.clone());
                    }
                    continue;
                }
                e.poser(Reglage::neuf(&nb, &["enable"], false));
                j.change(&vdom, &l.chemin, &nb, "enable");
                if e.get(a).is_none() {
                    e.oter(&na);
                    j.retire(&vdom, &l.chemin, &na);
                }
                if de.is_some_and(|d| d <= (7, 0, 4)) { ecrites.push(l.clone()) } else { doutes.push(l.clone()) }
            }
        }
    }
    if !ecrites.is_empty() {
        j.point("verify", "Adresses IPv6 inversées", format!("« Toutes les adresses sauf celles-ci » a maintenant son propre réglage pour IPv6 (srcaddr6-negate, dstaddr6-negate) : il est écrit. Concerne : {}.", lister(&ecrites)));
    }
    if !doutes.is_empty() {
        doutes.iter().for_each(|l| j.marquer(l, "manual", "Adresses IPv6 inversées (negate) : à contrôler."));
        j.point("manual", "Adresses IPv6 inversées", format!("{RISQUE}la documentation ne dit pas si « srcaddr-negate » et « dstaddr-negate » valent aussi pour IPv6 dans une des deux versions. Si ce n'est pas le cas, la règle vise les adresses au lieu de les exclure. La contrôler après l'import : {}.", lister(&doutes)));
    }
}

/// NAT46 et NAT64 ont changé de forme en 7.0.1. La mise à niveau de Fortinet efface ces sections (notes de version 7.0.1).
fn nat64(c: &mut Conf, vers: V, j: &mut Journal) {
    const SECS: [&str; 7] = ["firewall policy46", "firewall policy64", "firewall vip46", "firewall vip64", "firewall vipgrp46", "firewall vipgrp64", "system nat64"];
    if vers < (7, 0, 1) {
        return;
    }
    let (mut regles, mut autres) = (vec![], vec![]);
    for (v, s) in c.sections().filter(|x| SECS.contains(&x.1.nom.as_str()) && !x.1.fils.is_empty()) {
        let haut = Lieu::racine(v).dans(&Bloc::config(&s.nom, vec![]));
        if super::refs::de_regles(&s.nom) { regles.extend(s.entrees().map(|e| haut.dans(e))) } else if s.entrees().next().is_none() { autres.push(haut) } else { autres.extend(s.entrees().map(|e| haut.dans(e))) }
    }
    if regles.is_empty() && autres.iter().all(|l| l.sec == "system nat64" && !c.sections().any(|(_, s)| s.nom == l.sec && s.est("status", "enable"))) {
        return;
    }
    regles.iter().for_each(|l| j.marquer(l, "manual", "Règle NAT46 ou NAT64 : cette table n'existe plus, la refaire dans « firewall policy »."));
    let quoi = [("Règles", &regles), ("Objets", &autres)].iter().filter(|x| !x.1.is_empty()).map(|(n, l)| format!(" {n} : {}.", lister(l))).collect::<String>();
    j.point("manual", "FortiOS 7.0.1", format!("{RISQUE}NAT46 et NAT64 se règlent maintenant dans « firewall policy », avec des VIP et des plages ordinaires. Les anciennes sections sont gardées dans le fichier, mais l'import les refuse : sans correction, ce trafic ne passe plus, et les refus manquent aussi.{quoi}"));
}

/// Valeurs par défaut qui ont changé : absentes de la conf lue, elles sont écrites pour garder le même comportement.
fn defauts(c: &mut Conf, passe: &impl Fn(V) -> bool, de: Option<V>, vers: V, j: &mut Journal) {
    let (mut dh, mut vip, mut accept) = (vec![], vec![], vec![]);
    for (vdom, s) in c.sections_mut() {
        let nom = s.nom.clone();
        let phase = nom.starts_with("vpn ipsec phase");
        if !phase && nom != "firewall policy" {
            continue;
        }
        let haut = Lieu::racine(&vdom).dans(&Bloc::config(&nom, vec![]));
        for e in s.entrees_mut() {
            let l = haut.dans(e);
            if phase && passe((7, 6, 5)) && e.get("dhgrp").is_none() && !e.est("pfs", "disable") {
                e.poser(Reglage::neuf("dhgrp", &["14", "5"], false));
                j.change(&vdom, &l.chemin, "dhgrp", "14\u{1}5");
                dh.push(l);
            } else if nom == "firewall policy" && !e.est("action", "accept") && e.get("match-vip").is_none() && passe((7, 2, 4)) {
                e.poser(Reglage::neuf("match-vip", &["disable"], false));
                j.change(&vdom, &l.chemin, "match-vip", "disable");
                vip.push(l);
            } else if nom == "firewall policy" && e.est("action", "accept") && e.est("match-vip", "enable") && vers >= (7, 0, 0) {
                e.oter("match-vip");
                j.retire(&vdom, &l.chemin, "match-vip");
                accept.push(l);
            }
        }
    }
    // Sans la version lue, rien ne dit si l'ancien défaut était déjà le nouveau.
    if de.is_none() && vers >= (7, 6, 5) {
        let l: Vec<Lieu> = c.sections().filter(|x| x.1.nom.starts_with("vpn ipsec phase")).flat_map(|(v, s)| { let h = Lieu::racine(v).dans(&Bloc::config(&s.nom, vec![])); s.entrees().filter(|e| e.get("dhgrp").is_none() && !e.est("pfs", "disable")).map(move |e| h.dans(e)).collect::<Vec<_>>() }).collect();
        if !l.is_empty() {
            j.point("manual", "FortiOS 7.6.5", format!("{RISQUE}groupes Diffie-Hellman absents de la conf lue, et leur valeur par défaut a changé en 7.6.5 (14 et 5 avant). La version lue étant inconnue, rien n'est écrit : régler « dhgrp » comme sur l'autre bout, sinon le tunnel ne monte pas. Concerne : {}.", lister(&l)));
        }
    }
    if passe((7, 6, 0)) {
        let l: Vec<Lieu> = c.nommees("firewall ssl-ssh-profile").flat_map(|(v, s)| { let h = Lieu::racine(v).dans(&Bloc::config(&s.nom, vec![])); s.entrees().filter(|e| e.blocs().any(|b| b.get("cert-probe-failure").is_none() && b.get("status").is_some_and(|r| !r.a("disable")))).map(move |e| h.dans(e)).collect::<Vec<_>>() }).collect();
        if !l.is_empty() {
            j.point("verify", "FortiOS 7.6.0", format!("Quand le certificat d'un site ne peut pas être contrôlé (cert-probe-failure), la connexion est maintenant acceptée par défaut. La conf lue ne dit rien de ce réglage : le mettre à « block » si c'est voulu. Concerne : {}.", lister(&l)));
        }
    }
    if !dh.is_empty() {
        j.point("verify", "FortiOS 7.6.5", format!("Groupes Diffie-Hellman par défaut changés : les anciens (14 et 5) sont écrits, pour que les tunnels montent encore. Concerne : {}.", lister(&dh)));
    }
    if !vip.is_empty() {
        j.point("verify", "FortiOS 7.2.4", format!("Une règle de blocage vise maintenant aussi les VIP par défaut : « match-vip disable » est écrit pour garder l'ancien effet. Ces règles n'arrêtent pas le trafic d'une VIP, comme avant : {}.", lister(&vip)));
    }
    if !accept.is_empty() {
        j.point("verify", "FortiOS 7.0", format!("« match-vip » est refusé sur une règle qui autorise : retiré. Vérifier l'accès aux VIP : {}.", lister(&accept)));
    }
    if passe((6, 4, 0)) {
        let l: Vec<Lieu> = regles(c).filter(|(_, e)| e.est("inspection-mode", "proxy")).map(|x| x.0).collect();
        if !l.is_empty() {
            j.point("manual", "FortiOS 6.4", format!("{RISQUE}un profil de sécurité dit maintenant son mode (feature-set). Une règle en mode proxy n'accepte que des profils « feature-set proxy » : les régler, sinon la protection manque. Concerne : {}.", lister(&l)));
        }
    }
    if passe((7, 6, 5)) {
        j.point("verify", "FortiOS 7.6.5", "Le trafic qui entre et ressort par la même interface n'est plus accepté sans règle (allow-traffic-redirect). Ajouter une règle si des machines en dépendent.");
    }
    if passe((7, 6, 1)) && c.sections().any(|(_, s)| s.nom.starts_with("vpn ipsec phase1") && s.entrees().any(|e| e.est("transport", "tcp") || e.est("transport", "auto"))) && !c.sections().any(|(_, s)| s.get("ike-tcp-port").is_some()) {
        j.point("manual", "FortiOS 7.6.1", "Port TCP par défaut d'IPsec passé de 4500 à 443 : le régler (ike-tcp-port) pour que les tunnels en TCP montent encore.");
    }
    if let Some(d) = de.filter(|_| passe((7, 4, 4))) {
        let l: Vec<Lieu> = c.nommees("user ldap").flat_map(|(v, s)| s.entrees().filter(|e| e.est("secure", "ldaps") && e.get("ca-cert").is_none()).map(move |e| Lieu { vdom: v.into(), sec: s.nom.clone(), chemin: format!("{}|{}", s.nom, e.nom) })).collect();
        if !l.is_empty() {
            j.point("verify", "FortiOS 7.4.4", format!("Le certificat d'un serveur LDAPS doit maintenant être approuvé, ce que FortiOS {} n'exigeait pas : importer son autorité. Concerne : {}.", dite(d), lister(&l)));
        }
    }
}
fn regles(c: &Conf) -> impl Iterator<Item = (Lieu, &Bloc)> {
    c.nommees("firewall policy").flat_map(|(v, s)| s.entrees().map(move |e| (Lieu { vdom: v.into(), sec: s.nom.clone(), chemin: format!("{}|{}", s.nom, e.nom) }, e)))
}

fn divers(c: &mut Conf, vers: V, modele: &str, j: &mut Journal) {
    for (vdom, s) in c.sections_mut() {
        let nom = s.nom.clone();
        if vers >= (7, 0, 0) && nom == "system password-policy" && s.est("change-4-characters", "enable") {
            s.oter("change-4-characters");
            s.poser(Reglage::neuf("min-change-characters", &["4"], false));
            j.retire(&vdom, &nom, "change-4-characters");
            j.change(&vdom, &nom, "min-change-characters", "4");
        }
        if vers >= (7, 4, 1) && nom == "ips global" && s.est("exclude-signatures", "industrial") {
            s.poser(Reglage::neuf("exclude-signatures", &["ot"], false));
            j.change(&vdom, &nom, "exclude-signatures", "ot");
        }
        if vers >= (7, 6, 0) && nom == "system central-management" {
            for b in s.blocs_mut().filter(|b| b.nom == "server-list") {
                for e in b.entrees_mut() {
                    let chemin = format!("{nom}|server-list|{}", e.nom);
                    for r in e.reglages_mut().filter(|r| r.cle == "server-type" && r.a("iot-query")) {
                        r.changer(|v| (v == "iot-query").then(|| "vpatch-query".into()));
                        j.change(&vdom, &chemin, "server-type", &mots(Some(r)));
                    }
                }
            }
        }
        if vers >= (7, 0, 0) && nom == "firewall address" {
            for e in s.entrees_mut().filter(|e| e.get("start-mac").is_some()) {
                let (a, b) = (e.val("start-mac"), e.val("end-mac"));
                let chemin = format!("{nom}|{}", e.nom);
                for k in ["start-mac", "end-mac"] {
                    e.oter(k);
                    j.retire(&vdom, &chemin, k);
                }
                let v = if b.is_empty() || a == b { a } else { format!("{a}-{b}") };
                e.poser(Reglage::neuf("macaddr", &[&v], true));
                j.change(&vdom, &chemin, "macaddr", &v);
                j.point("verify", endroit(&vdom, &nom, &e.nom), "Adresse MAC réécrite avec « macaddr », la forme de FortiOS 7.0 et plus.");
            }
        }
    }
    if vers >= (7, 4, 4) {
        let l: Vec<Lieu> = c.nommees("wireless-controller vap").flat_map(|(v, s)| s.entrees().filter(|e| e.val("security").contains("captive-portal")).map(move |e| Lieu { vdom: v.into(), sec: s.nom.clone(), chemin: format!("{}|{}", s.nom, e.nom) })).collect();
        if !l.is_empty() {
            j.point("manual", "FortiOS 7.4.4", format!("{RISQUE}le portail captif d'un réseau Wi-Fi se règle maintenant à part du mode de sécurité : le refaire avant d'ouvrir ces réseaux : {}.", lister(&l)));
        }
    }
    if vers >= (7, 0, 2) && c.nommees("firewall access-proxy").any(|(_, s)| !s.fils.is_empty()) {
        j.point("verify", "FortiOS 7.0.2", "ZTNA : l'accès se règle dans « proxy-policy » seulement. Une règle « firewall policy » vers une VIP de type access-proxy ne sert plus.");
    }
    if vers >= (7, 6, 1) {
        let membres: Vec<(String, String)> = c.nommees("system sdwan").flat_map(|(v, s)| s.blocs().filter(|b| b.nom == "members").flat_map(|b| b.entrees()).map(move |e| (v.to_string(), e.val("interface")))).collect();
        let membres = &membres;
        let l: Vec<Lieu> = c.nommees("firewall central-snat-map").flat_map(|(v, s)| s.entrees().filter(move |e| e.get("dstintf").is_some_and(|r| membres.iter().any(|m| m.0 == v && r.a(&m.1)))).map(move |e| Lieu { vdom: v.into(), sec: s.nom.clone(), chemin: format!("{}|{}", s.nom, e.nom) })).collect();
        if !l.is_empty() {
            l.iter().for_each(|x| j.marquer(x, "manual", "Sortie par un membre du SD-WAN, refusée à partir de FortiOS 7.6.1 : mettre la zone."));
            j.point("manual", "FortiOS 7.6.1", format!("{RISQUE}une règle de NAT central ne peut plus viser un membre du SD-WAN, seulement sa zone : sans correction, ce trafic sort sans traduction. Mettre la zone dans « dstintf », et lier l'adresse de sortie au membre (ippool, associated-interface). Concerne : {}.", lister(&l)));
        }
    }
    if c.sections().any(|(_, s)| s.nom == "system settings" && s.est("central-nat", "enable")) {
        j.point("verify", "NAT central", "Le mode central-nat est gardé, avec sa table. Il doit être actif sur le nouvel équipement avant l'import des règles : vérifier la traduction de chaque sortie.");
    }
    if petit(modele) && vers >= (7, 4, 4) {
        let l: Vec<Lieu> = regles(c).filter(|(_, e)| e.est("inspection-mode", "proxy") || ["waf-profile", "icap-profile", "videofilter-profile", "casb-profile", "ztna-ems-tag", "ssh-filter-profile"].iter().any(|k| e.get(k).is_some())).map(|x| x.0).collect();
        if !l.is_empty() {
            l.iter().for_each(|x| j.marquer(x, "manual", "Fonctions proxy absentes de ce modèle : protection à refaire en mode flow."));
            j.point("manual", "Modèle", format!("{RISQUE}ce modèle (2 Go de mémoire) n'a plus les fonctions proxy à partir de FortiOS 7.4.4 : inspection proxy, WAF, ICAP, ZTNA et filtrage vidéo y manquent. Protection à refaire en mode flow : {}.", lister(&l)));
        }
    }
}

/// Le mode tunnel du VPN SSL n'existe plus à partir de 7.6.3 : il n'est jamais écrit.
fn vpn_ssl(c: &mut Conf, vers: V, modele: &str, j: &mut Journal) {
    let absent = vers >= (7, 6, 3) || (petit(modele) && vers >= (7, 6, 0));
    for p in &mut c.portees {
        let vdom = p.nom.clone();
        let est = |s: &Bloc| s.nom == "vpn ssl settings" || s.nom == "vpn ssl client" || s.nom.starts_with("vpn ssl web ");
        if !p.secs.iter().any(est) {
            continue;
        }
        let utile = p.secs.iter().any(|s| s.nom == "vpn ssl settings" && !s.est("status", "disable") && (s.get("source-interface").is_some() || s.blocs().any(|b| b.entrees().next().is_some()))) || p.secs.iter().any(|s| s.nom == "vpn ssl client" && !s.fils.is_empty());
        let mut l = vec![];
        for s in p.secs.iter().filter(|s| super::refs::de_regles(&s.nom)) {
            for e in s.entrees().filter(|e| e.reglages().any(|r| ["srcintf", "dstintf"].contains(&r.cle.as_str()) && r.vals.iter().any(|v| v.0.starts_with("ssl.")))) {
                l.push(Lieu { vdom: vdom.clone(), sec: s.nom.clone(), chemin: format!("{}|{}", s.nom, e.nom) });
            }
        }
        if !absent {
            if utile && vers >= (7, 4, 1) {
                j.point("verify", endroit(&vdom, "VPN SSL", ""), "Le VPN SSL est masqué et éteint par défaut sur un équipement neuf à partir de FortiOS 7.4.1 : l'activer avant l'import. Son mode tunnel disparaît en 7.6.3 : prévoir IPsec.");
            }
            continue;
        }
        // Le mode web (portail sans client) est une autre perte que le mode tunnel.
        let web: Vec<String> = p.secs.iter().filter(|s| s.nom == "vpn ssl web portal").flat_map(|s| s.entrees()).filter(|e| e.est("web-mode", "enable")).map(|e| crate::outils::clean(&e.nom)).collect();
        for s in p.secs.iter().filter(|s| est(s)) {
            j.retire(&vdom, &s.nom, "*");
        }
        p.secs.retain(|s| !est(s));
        if utile || !l.is_empty() {
            l.iter().for_each(|x| j.marquer(x, "manual", "Règle du VPN SSL : gardée, mais plus aucun poste n'arrive par là."));
            let regles = if l.is_empty() { String::new() } else { format!(" Règles gardées, mais sans effet tant que l'accès n'est pas refait : {}.", lister(&l)) };
            j.point("manual", endroit(&vdom, "VPN SSL", ""), format!("{RISQUE}le mode tunnel du VPN SSL n'existe plus sur l'équipement visé : ses réglages et ses portails ne sont pas écrits. Refaire l'accès des postes nomades en IPsec, avec les mêmes groupes.{regles}"));
            if !web.is_empty() {
                let court = crate::fortios::modele(modele);
                let suite = if vers < (7, 6, 3) || crate::fortios::SANS_VPN_WEB.contains(&court.as_str()) || petit(modele) {
                    "Ce modèle n'a plus de VPN SSL, même sans client : trouver un autre accès.".to_string()
                } else {
                    format!("Ce mode s'appelle maintenant « Agentless VPN » et il est éteint par défaut : « set sslvpn-web-mode enable » dans « config system global », puis refaire les portails.{}", if court.is_empty() { " Les séries 40F, 60F et 90G ne l'ont pas." } else { "" })
                };
                j.point("manual", endroit(&vdom, "VPN SSL, mode web", ""), format!("{RISQUE}portails sans client non écrits : {}. {suite}", crate::outils::premiers(&web, 12)));
            }
        } else {
            j.point("info", endroit(&vdom, "VPN SSL", ""), "VPN SSL inutilisé dans la conf lue : ses réglages d'usine ne sont pas écrits, le mode tunnel n'existe plus sur l'équipement visé.");
        }
    }
}

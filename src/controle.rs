//! Contrôle croisé des interfaces : la conf lue est reparcourue à part, puis comparée à ce qui est écrit.
//!
//! La contre-vérification par flux part du modèle déjà adapté : une zone, un pont ou un modem mal
//! remplacé y serait invisible. Ici, tout repart du texte d'origine.

use crate::lit_fgt::{Arbre, Noeud};
use crate::modele::*;
use crate::reseau::{admin_refusee, externe};
use crate::six::Regle6;
use crate::verif::Ecart;
use std::collections::HashMap;

pub(crate) fn ecart(id: impl Into<String>, ex: String) -> Ecart {
    Ecart { id: id.into(), de: "block".into(), vers: "pass".into(), count: 1, ex, elargi: true, attendu: false }
}

/// Accès élargis par les interfaces. `lu` : modèle tel que lu, avant toute adaptation. `ir` : modèle écrit.
pub fn controler(texte: &str, vdom: &str, lu: &Ir, ir: &Ir, fichiers: &[Fichier]) -> Vec<Ecart> {
    controler_lu(texte, None, vdom, lu, ir, fichiers)
}
/// `arbre` : la même conf FortiGate, déjà découpée.
pub(crate) fn controler_lu(texte: &str, arbre: Option<&Arbre>, vdom: &str, lu: &Ir, ir: &Ir, fichiers: &[Fichier]) -> Vec<Ecart> {
    let mut o = if lu.fgt { arbre.map_or_else(|| regles_fgt(&Arbre::lire(texte), vdom, ir), |t| regles_fgt(t, vdom, ir)) } else { regles_sns(texte, ir) };
    o.extend(tunnels(lu, ir, fichiers));
    if !lu.fgt {
        o.extend(cote_externe(lu, ir, fichiers));
    }
    o
}

/// `allowaccess`, relais et serveur DHCP écrits sur une interface externe d'après la conf lue.
fn cote_externe(lu: &Ir, ir: &Ir, fichiers: &[Fichier]) -> Vec<Ecart> {
    let mut o = vec![];
    let cite = |l: &str| l.split('"').nth(1).unwrap_or_default().to_string();
    let source = |cible: &str| lu.ifaces.keys().find(|n| ir.map_if(n) == cible).cloned().unwrap_or(cible.to_string());
    // La route par défaut peut passer par un port du pont.
    let membres = |n: &str| lu.ifaces.get(n).filter(|i| i.genre == TypeIf::Pont).map_or(vec![], |i| i.membres.clone());
    let mut ifc = String::new();
    for l in fichiers.iter().filter(|f| f.id == "ifs" || f.id == "reseau").flat_map(|f| f.texte.lines()).map(str::trim) {
        if l.starts_with("edit \"") {
            ifc = source(&cite(l));
        } else if l.contains(" allowaccess ") {
            if let Some(m) = admin_refusee(lu, &ifc).or_else(|| membres(&ifc).iter().find_map(|m| externe(lu, m))) {
                o.push(ecart(format!("Interface {ifc}"), format!("administration ouverte : {m}")));
            }
            let ouverte = lu.rules.iter().any(|r| r.on && r.pass && r.sif.iter().chain(&membres(&ifc)).any(|s| *s == ifc || membres(&ifc).contains(s)) && r.dst.iter().any(|d| d.eq_ignore_ascii_case(&format!("Firewall_{ifc}"))));
            if !ouverte {
                o.push(ecart(format!("Interface {ifc}"), "administration ouverte sans règle d'origine".into()));
            }
        } else if l.starts_with("set dhcp-relay-ip") || l.starts_with("set interface \"") && !l.contains("vlan") {
            let (n, quoi) = if l.starts_with("set interface") { (source(&cite(l)), "serveur") } else { (ifc.clone(), "relais") };
            if quoi == "serveur" && ir.ifaces.get(&ifc).is_some_and(|i| i.genre == TypeIf::Vlan) {
                continue; // port qui porte un VLAN
            }
            if let Some(m) = externe(lu, &n).or_else(|| membres(&n).iter().find_map(|m| externe(lu, m))) {
                o.push(ecart(format!("Interface {n}"), format!("{quoi} DHCP : {m}")));
            }
        }
    }
    o
}

/// Tunnel écrit alors que lui, ou son interface de sortie, était dans une VRF.
fn tunnels(lu: &Ir, ir: &Ir, fichiers: &[Fichier]) -> Vec<Ecart> {
    let vpn = fichiers.iter().find(|f| f.id == "vpn").map_or("", |f| f.texte.as_str());
    let vrf = |n: &str| lu.ifaces.get(n).map_or(0, |i| i.vrf);
    let ecrit = |t: &crate::vpn::Tunnel| {
        let n = ir.map_if(&t.nom);
        vpn.lines().any(|l| l.contains(&format!(" peer={n} ")) && l.contains(" state=on ")) || vpn.lines().any(|l| l.trim() == format!("edit \"{n}\""))
    };
    lu.tunnels.iter().filter(|t| vrf(&t.nom).max(vrf(&t.ifc)) != 0 && ecrit(t)).map(|t| ecart(format!("VPN {}", t.nom), format!("tunnel de la VRF {} ouvert à la table commune", vrf(&t.nom).max(vrf(&t.ifc))))).collect()
}

/// Interfaces de la règle écrite, comparées à celles que la règle lue permettait.
fn comparer(o: &mut Vec<Ecart>, r: &Regle, bout: &str, ecrites: &[String], permise: impl Fn(&str) -> bool) {
    if r.vide {
        return;
    }
    if ecrites.is_empty() {
        o.push(ecart(r.id.clone(), format!("{bout} : interface précise devenue « any »")));
    } else if let Some(n) = ecrites.iter().find(|n| !permise(n)) {
        o.push(ecart(r.id.clone(), format!("{bout} : « {n} » n'était pas dans la règle d'origine")));
    }
}

fn regles_fgt(t: &Arbre, vdom: &str, ir: &Ir) -> Vec<Ecart> {
    let vd = t.vdoms();
    let voulu = if vd.iter().any(|v| v == vdom) { vdom } else { vd.first().map_or("", String::as_str) };
    let mut secs: Vec<&(String, usize)> = t.n[0].cfg.iter().collect();
    if !vd.is_empty() {
        let global = t.n[0].cfg.iter().filter(|c| c.0 == "global").flat_map(|c| &t.n[c.1].cfg);
        let choisi = t.n[0].cfg.iter().filter(|c| c.0 == "vdom").flat_map(|c| &t.n[c.1].edits).filter(|&&e| t.n[e].nom == voulu).flat_map(|&e| &t.n[e].cfg);
        secs = global.chain(choisi).collect();
    }
    let edits = |n: &Noeud| -> Vec<&Noeud> { n.edits.iter().map(|&e| &t.n[e]).collect() };
    let corps = |p: &str| -> Vec<&Noeud> { secs.iter().filter(|c| c.0 == p).map(|c| &t.n[c.1]).collect() };
    let mut zones: HashMap<String, Vec<String>> = HashMap::new();
    for z in corps("system zone").into_iter().flat_map(edits) {
        zones.insert(z.nom.clone(), z.liste("interface"));
    }
    for s in corps("system sdwan") {
        let sous = |p: &str| -> Vec<&Noeud> { s.cfg.iter().filter(|c| c.0 == p).flat_map(|c| edits(&t.n[c.1])).collect() };
        sous("zone").iter().for_each(|z| { zones.entry(z.nom.clone()).or_default(); });
        for m in sous("members") {
            let z = zones.entry(m.ou("zone", "virtual-wan-link")).or_default();
            if s.est("status", "enable") && !m.est("status", "disable") {
                z.push(m.ou("interface", ""));
            }
        }
    }
    let vips: Vec<String> = ["firewall vip", "firewall vipgrp"].iter().flat_map(|p| corps(p)).flat_map(edits).map(|v| v.nom.clone()).collect();
    let mut o = vec![];
    for e in corps("firewall policy").into_iter().flat_map(edits) {
        // Une politique vers plusieurs VIP donne plusieurs règles : 3a, 3b…
        let issue = |r: &Regle| r.id.strip_prefix(e.nom.as_str()).is_some_and(|s| s.is_empty() || (s.len() <= 2 && s.bytes().all(|c| c.is_ascii_lowercase())));
        for (rang, (k, r)) in ir.rules.iter().enumerate().filter(|x| issue(x.1)).flat_map(|(n, r)| [(n, ("srcintf", r)), (n, ("dstintf", r))]) {
            let ecrites = if k == "srcintf" { &r.sif } else { &r.dif };
            // La règle d'une VIP vise l'adresse publiée : l'interface du serveur n'y a plus de sens.
            if k == "dstintf" && ecrites.is_empty() && (ir.nats.iter().any(|n| n.regle == Some(rang) && n.to_dst.is_some()) || (!r.pass && e.liste("dstaddr").iter().any(|n| vips.contains(n)))) {
                continue;
            }
            // Vers les postes du VPN SSL, Stormshield n'a pas d'interface de sortie : leurs adresses en tiennent lieu.
            if k == "dstintf" && ecrites.is_empty() && e.liste(k).iter().any(|n| n.starts_with("ssl.") || zones.get(n).is_some_and(|z| z.iter().any(|i| i.starts_with("ssl.")))) && crate::acces_cible::vers_les_postes(ir, r) {
                continue;
            }
            // Interfaces choisies par l'utilisateur : ce sont elles qui comptent, plus celles du texte.
            let choisies = ir.touches.get(&r.id).and_then(|t| if k == "srcintf" { t.sif.clone() } else { t.dif.clone() });
            let change = choisies.is_some();
            let noms = choisies.unwrap_or_else(|| e.liste(k));
            if noms.is_empty() || noms.iter().any(|n| n == "any") {
                continue;
            }
            let l: Vec<String> = noms.iter().flat_map(|n| zones.get(n).filter(|_| !change).cloned().unwrap_or_else(|| vec![n.clone()])).collect();
            // Le PPPoE est porté par un modem à part, posé sur l'interface d'origine.
            let modem = |n: &str| ir.ifaces.get(n).is_some_and(|i| i.genre == TypeIf::Modem && l.contains(&i.parent));
            comparer(&mut o, r, k, ecrites, |n| l.iter().any(|x| x == n) || modem(n));
        }
    }
    if let Some(six) = &ir.six {
        let vips6: Vec<String> = ["firewall vip6", "firewall vipgrp6"].iter().flat_map(|p| corps(p)).flat_map(edits).map(|v| v.nom.clone()).collect();
        for r in &six.rules {
            let base = Regle { id: r.id(), ..r.base.clone() };
            let modem = |l: &[String], n: &str| ir.ifaces.get(n).is_some_and(|i| i.genre == TypeIf::Modem && l.contains(&i.parent));
            // Règle ajoutée à la lecture pour une zone qui laisse passer le trafic entre ses interfaces. Le texte doit le dire.
            let zone = r.base.id.strip_prefix("zone ").and_then(|n| corps("system zone").into_iter().flat_map(edits).find(|z| z.nom == n && z.est("intrazone", "allow")));
            if let Some(z) = zone {
                let l = z.liste("interface");
                for (k, ecrites) in [("srcintf", &r.base.sif), ("dstintf", &r.base.dif)] {
                    comparer(&mut o, &base, k, ecrites, |n| l.iter().any(|x| x == n) || modem(&l, n));
                }
                continue;
            }
            // L'ancienne table « policy6 » a ses propres numéros.
            let (sections, id): (&[&str], &str) = match r.base.id.strip_suffix("(policy6)") {
                Some(n) => (&["firewall policy6"], n.trim_end()),
                None => (&["firewall policy", "firewall consolidated policy"], &r.base.id),
            };
            let source = sections.iter().flat_map(|p| corps(p)).flat_map(edits).find(|e| id.strip_prefix(e.nom.as_str()).is_some_and(|s| s.is_empty() || (s.len() <= 2 && s.bytes().all(|c| c.is_ascii_lowercase()))));
            let Some(e) = source else {
                o.push(ecart(r.id(), "règle IPv6 absente de la conf lue".into()));
                continue;
            };
            let ancienne = sections.len() == 1;
            let sans_adresse = !ancienne && !["srcaddr6", "dstaddr6"].iter().any(|k| e.plein(k)) && !e.sets.keys().any(|k| k.starts_with("internet-service6"));
            accord(&mut o, r, e.est("action", "accept"), !e.est("status", "disable"), sans_adresse);
            for (k, ecrites) in [("srcintf", &r.base.sif), ("dstintf", &r.base.dif)] {
                // Vers une adresse publiée, l'interface du serveur n'a plus de sens.
                if k == "dstintf" && ecrites.is_empty() && e.liste(if ancienne { "dstaddr" } else { "dstaddr6" }).iter().any(|n| vips6.contains(n)) {
                    continue;
                }
                let noms = e.liste(k);
                if noms.is_empty() || noms.iter().any(|n| n == "any") {
                    continue;
                }
                let l: Vec<String> = noms.iter().flat_map(|n| zones.get(n).cloned().unwrap_or_else(|| vec![n.clone()])).collect();
                comparer(&mut o, &base, k, ecrites, |n| l.iter().any(|x| x == n) || modem(&l, n));
            }
        }
    }
    o
}
/// Une règle IPv6 n'autorise que si la règle lue autorisait, était allumée et visait bien IPv6. Les retouches n'y changent rien.
fn accord(o: &mut Vec<Ecart>, r: &Regle6, permise: bool, allumee: bool, sans_adresse: bool) {
    if !r.base.pass || !r.base.on || r.base.vide {
        return;
    }
    if !permise {
        o.push(ecart(r.id(), "blocage devenu une autorisation IPv6".into()));
    } else if !allumee {
        o.push(ecart(r.id(), "règle éteinte devenue une autorisation IPv6 active".into()));
    } else if sans_adresse {
        o.push(ecart(r.id(), "règle sans adresse IPv6 devenue une autorisation IPv6".into()));
    }
}

fn regles_sns(texte: &str, ir: &Ir) -> Vec<Ecart> {
    let lignes: Vec<HashMap<String, String>> = texte.lines().map(str::trim).filter(|l| l.starts_with("CONFIG FILTER RULE INSERT")).map(crate::lit_sns::cles_valeurs).collect();
    let val = |c: &HashMap<String, String>, k: &str| c.get(k).cloned().unwrap_or_default();
    let filtres: Vec<_> = lignes.into_iter().filter(|c| !(val(c, "type").to_lowercase().contains("nat") || val(c, "action") == "nat")).collect();
    // Règles lues en partie dans un tableau CSV : l'ordre ne permet plus de les rapprocher.
    // La part d'une règle qui concerne le VPN SSL (« 3v ») vient de la même ligne.
    let rang = |r: &Regle| r.id.trim_end_matches('v').parse::<usize>().ok().and_then(|n| n.checked_sub(1));
    // Une règle qui ne vaut que pour IPv6 n'est pas dans `ir.rules` : chaque règle garde son rang dans la conf lue.
    if filtres.len() != ir.six.as_ref().map_or_else(|| ir.rules.iter().filter(|r| !r.id.ends_with('v')).count(), |s| s.lues) {
        return vec![];
    }
    // Modems PPPoE : noms, et port qui les porte.
    let mut modems: Vec<(Vec<String>, String)> = vec![];
    let mut dans = false;
    for l in texte.lines().map(str::trim) {
        if let Some(s) = l.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            dans = s.to_lowercase().starts_with("dialup");
            if dans {
                modems.push((vec![s.into()], String::new()));
            }
        } else if let Some((k, v)) = l.split_once('=').filter(|_| dans && !l.starts_with("CONFIG")) {
            let m = modems.last_mut().unwrap();
            match k.to_lowercase().as_str() {
                "name" => m.0.push(v.trim().into()),
                "dialinterface" => m.1 = v.trim().into(),
                _ => {}
            }
        }
    }
    let meme = |n: &str, brut: &str| n.eq_ignore_ascii_case(brut) || ir.ifaces.get(n).is_some_and(|i| i.alias.eq_ignore_ascii_case(brut));
    let direct = |n: &str, brut: &str| meme(n, brut) || modems.iter().any(|m| m.0.iter().any(|x| x.eq_ignore_ascii_case(brut)) && meme(n, &m.1));
    let mut o = vec![];
    let mut regles: Vec<(&HashMap<String, String>, Regle, bool)> = ir.rules.iter().filter_map(|r| Some((filtres.get(rang(r)?)?, r.clone(), false))).collect();
    for r in ir.six.iter().flat_map(|s| &s.rules) {
        let Some(c) = rang(&r.base).and_then(|k| filtres.get(k)) else { continue };
        let vaut = |k: &str, l: &[&str]| l.iter().any(|x| val(c, k).eq_ignore_ascii_case(x));
        accord(&mut o, r, vaut("action", &["", "pass", "decrypt"]), !vaut("state", &["off", "0", "disable", "disabled", "false"]), false);
        regles.push((c, Regle { id: r.id(), ..r.base.clone() }, true));
    }
    for (c, r, v6) in &regles {
        // « via » remplace l'interface d'entrée par les tunnels.
        for (k, ecrites) in [("srcif", &r.sif), ("dstif", &r.dif)].into_iter().filter(|x| x.0 == "dstif" || val(c, "via").is_empty()) {
            let choisies = ir.touches.get(&r.id).filter(|_| !*v6).and_then(|t| if k == "srcif" { t.sif.as_ref() } else { t.dif.as_ref() });
            let l: Vec<String> = choisies.map_or_else(|| val(c, k), |l| l.join(",")).split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
            if l.is_empty() || l.iter().any(|x| x.eq_ignore_ascii_case("any")) {
                continue;
            }
            comparer(&mut o, r, k, ecrites, |n| {
                l.iter().any(|b| direct(n, b)) || ir.ifaces.get(n).is_some_and(|i| {
                    // Un pont vise plus large qu'un seul de ses ports : la règle doit le dire.
                    let vus = i.membres.iter().filter(|m| l.iter().any(|b| direct(m, b))).count();
                    i.genre == TypeIf::Pont && vus > 0 && (vus == i.membres.len() || manuel(&r.flags))
                })
            });
        }
    }
    o
}

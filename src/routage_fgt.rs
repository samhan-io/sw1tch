//! Routage dynamique FortiGate : lecture de `config router …` et écriture depuis le modèle commun.
//!
//! Un réglage inconnu n'est toléré que s'il a sa valeur par défaut. Les défauts marqués « † » dans
//! `DEFAUTS` viennent d'une documentation plus ancienne que la 7.6 ; ils n'ont pas été recontrôlés.

use crate::lit_fgt::{Arbre, Noeud};
use crate::modele::*;
use crate::outils::*;
use crate::routage::*;

/* ---------- lecture ---------- */

/// Valeurs par défaut qui ne sont ni vides, ni nulles, ni « disable ».
const DEFAUTS: &[(&str, &str)] = &[
    // † BGP, niveau global
    ("client-to-client-reflection", "enable"), ("fast-external-failover", "enable"), ("distance-local", "200"), ("cluster-id", "0.0.0.0"), ("scan-time", "60"), ("dampening-reachability-half-life", "15"),
    ("dampening-reuse", "750"), ("dampening-suppress", "2000"), ("dampening-max-suppress-time", "60"), ("dampening-unreachability-half-life", "15"), ("graceful-stalepath-time", "360"),
    ("graceful-update-delay", "120"), ("log-neighbour-changes", "enable"), ("additional-path-select", "2"), ("tag-resolve-mode", "disable"),
    // Voisin
    ("capability-route-refresh", "enable"), ("maximum-prefix-threshold", "75"), ("weight", "4294967295"), ("allowas-in", "3"), ("adv-additional-path", "2"), ("restart-time", "0"),
    // Route-map
    ("set-aspath-action", "prepend"), ("set-metric-type", "external-type2"), ("set-origin", "none"), ("match-origin", "none"),
    // OSPF
    ("abr-type", "standard"), ("database-overflow-max-lsas", "10000"), ("database-overflow-time-to-recover", "300"), ("spf-timers", "5 10"), ("restart-period", "120"), ("lsa-refresh-interval", "5"),
    ("nssa-translator-role", "candidate"), ("nssa-redistribution", "enable"), ("nssa-default-information-originate-metric", "10"), ("nssa-default-information-originate-metric-type", "2"),
    ("shortcut", "disable"), ("mtu", "0"), ("resync-timeout", "40"), ("restart-on-topology-change", "disable"),
];
/// Sans effet sur les routes échangées : à ignorer quelle que soit la valeur.
const SANS_EFFET: &[&str] = &["log-neighbour-changes", "log-neighbor-changes", "scan-time", "fast-external-failover", "capability-route-refresh", "soft-reconfiguration", "distance-local", "graceful-stalepath-time", "graceful-update-delay", "ignore-optional-capability", "flags", "match-flags", "set-flags", "comments", "advertisement-interval", "spf-timers", "lsa-refresh-interval", "uuid", "link-down-failover"];

fn neutre(k: &str, v: &str) -> bool {
    match DEFAUTS.iter().find(|d| d.0 == k) {
        Some(d) => v == d.1 || v.is_empty(),
        None => ["", "0", "disable", "none", "0.0.0.0", "0.0.0.0 0.0.0.0", "::", "::/0"].contains(&v),
    }
}
/// Autres familles d'adresses : hors périmètre, et sans effet sur l'IPv4.
fn autre_famille(k: &str) -> bool {
    k.ends_with('6') || ["-evpn", "-vpnv4", "-vpnv6"].iter().any(|x| k.ends_with(x))
}
fn sur(s: &str) -> String {
    tronque(&clean(s), 40)
}
/// Réglages et sous-sections qui changent quelque chose et que personne n'interprète. Jamais leur valeur : elle peut être secrète.
fn inconnus(t: &Arbre, n: &Noeud, connus: &[&str], sections: &[&str]) -> Vec<String> {
    let mut o: Vec<String> = n.sets.iter().filter(|(k, v)| {
        let k = k.as_str();
        !connus.contains(&k) && !SANS_EFFET.contains(&k) && !autre_famille(k) && !neutre(k, v.join(" ").trim())
    }).map(|(k, _)| format!("réglage « {} » non repris", sur(k))).collect();
    let plein = |i: usize| !t.n[i].edits.is_empty() || t.n[i].sets.iter().any(|(k, v)| !neutre(k, v.join(" ").trim()));
    o.extend(n.cfg.iter().filter(|c| !sections.contains(&c.0.as_str()) && !autre_famille(&c.0) && plein(c.1)).map(|c| format!("section « {} » non reprise", sur(&c.0))));
    o.sort();
    o
}
fn ordonnes<'a>(t: &'a Arbre, n: &Noeud, section: &str) -> Vec<&'a Noeud> {
    let mut l: Vec<&Noeud> = n.cfg.iter().filter(|c| c.0 == section).flat_map(|c| &t.n[c.1].edits).map(|&e| &t.n[e]).collect();
    // FortiOS évalue par numéro, pas dans l'ordre du fichier.
    l.sort_by_key(|x| num(&x.nom).unwrap_or(i64::MAX));
    l
}
fn entier(n: &Noeud, k: &str, d: i64) -> i64 {
    n.un(k).filter(|x| !x.is_empty()).map_or(d, |x| num(&x).unwrap_or(-1))
}
fn oui(n: &Noeud, k: &str) -> bool {
    n.est(k, "enable")
}
fn action(n: &Noeud) -> Option<bool> {
    match n.ou("action", "").as_str() {
        "permit" => Some(true),
        "deny" => Some(false),
        _ => None,
    }
}

fn liste(t: &Arbre, e: &Noeud, acces: bool) -> Liste {
    let mut o = Liste::default();
    let mut non = |m: String| {
        o.refus.get_or_insert(m);
    };
    let mut regles = vec![];
    for r in ordonnes(t, e, "rule") {
        if let Some(m) = inconnus(t, r, &["action", "prefix", "ge", "le", "exact-match"], &[]).first() {
            non(format!("règle {} : {m}", sur(&r.nom)));
        }
        let v = r.ou("prefix", "");
        let any = v == "any";
        let Some((a, l)) = (if any { Some((0, 0)) } else { cidr(&v).filter(|_| v.contains([' ', '/'])) }) else {
            non(format!("règle {} : préfixe absent ou illisible", sur(&r.nom)));
            continue;
        };
        let (ge, le) = (r.un("ge").filter(|x| !x.is_empty()).map(|x| num(&x).unwrap_or(-1)), r.un("le").filter(|x| !x.is_empty()).map(|x| num(&x).unwrap_or(-1)));
        let (lo, hi) = if acces { (l, if oui(r, "exact-match") && !any { l } else { 32 }) } else { (ge.unwrap_or(l), le.unwrap_or(if any || ge.is_some() { 32 } else { l })) };
        if !(l..=32).contains(&lo) || !(lo..=32).contains(&hi) {
            non(format!("règle {} : longueurs « ge » et « le » incohérentes", sur(&r.nom)));
            continue;
        }
        // L'action « permit » est le défaut, et n'apparaît pas dans « show ».
        regles.push((!r.est("action", "deny"), Motif { net: net_start(a, l), len: l, lo, hi }));
    }
    if regles.is_empty() {
        non("liste vide : FortiGate pourrait tout laisser passer".into());
    }
    o.regles = regles;
    o
}
/// Seules les expressions dont le sens est sûr. `^65020` sans `_` couvrirait aussi 650201 : refusé.
fn chemin(r: &str) -> Option<Chemin> {
    let r = r.trim();
    match r {
        "^$" => return Some(Chemin::Vide),
        ".*" => return Some(Chemin::Tout),
        _ => {}
    }
    let n = num(r.trim_matches(|c| matches!(c, '^' | '$' | '_'))).filter(|n| *n > 0)?;
    [(format!("^{n}$"), Chemin::Seul(n)), (format!("_{n}_"), Chemin::Contient(n)), (format!("^{n}_"), Chemin::Debut(n)), (format!("_{n}$"), Chemin::Fin(n))].into_iter().find(|x| x.0 == r).map(|x| x.1)
}
fn communaute(s: &str) -> Option<(i64, i64)> {
    match s {
        "no-export" => return Some((65535, 65281)),
        "no-advertise" => return Some((65535, 65282)),
        "local-AS" => return Some((65535, 65283)),
        _ => {}
    }
    let (a, b) = s.split_once(':')?;
    Some((num(a)?, num(b)?)).filter(|x| x.0 <= 65535 && x.1 <= 65535)
}
fn communautes(l: &[String]) -> Option<Vec<(i64, i64)>> {
    let l: Vec<&str> = l.iter().flat_map(|x| x.split_whitespace()).collect();
    if l.is_empty() { None } else { l.into_iter().map(communaute).collect() }
}
fn autre<T>(t: &Arbre, e: &Noeud, valeur: impl Fn(&Noeud) -> Option<T>) -> Autre<T> {
    let mut o = Autre { regles: vec![], refus: None };
    if e.plein("type") && !e.est("type", "standard") {
        o.refus = Some(format!("type « {} »", sur(&e.ou("type", ""))));
        return o;
    }
    for r in ordonnes(t, e, "rule") {
        // Le défaut de « action » n'est pas documenté pour ces listes : ne pas le deviner.
        match (action(r), valeur(r)) {
            (Some(a), Some(v)) => o.regles.push((a, v)),
            (None, _) => o.refus = Some(format!("règle {} sans « action »", sur(&r.nom))),
            _ => o.refus = Some(format!("règle {} : valeur sans équivalent sûr", sur(&r.nom))),
        }
    }
    if o.regles.is_empty() && o.refus.is_none() {
        o.refus = Some("liste vide".into());
    }
    o
}
fn origine(s: &str) -> Option<&'static str> {
    ["igp", "egp", "incomplete"].into_iter().find(|x| *x == s)
}
fn carte(t: &Arbre, e: &Noeud, d: &Dynamique) -> Map {
    let mut o = Map::default();
    let mut non = |m: String| {
        o.refus.get_or_insert(m);
    };
    let mut regles = vec![];
    for r in ordonnes(t, e, "rule") {
        let mut x = RegleMap { oui: !r.est("action", "deny"), ..Default::default() };
        const CONNUS: [&str; 12] = ["action", "match-ip-address", "match-as-path", "match-community", "match-metric", "match-origin", "set-local-preference", "set-metric", "set-aspath", "set-community", "set-community-additive", "set-origin"];
        if let Some(m) = inconnus(t, r, &CONNUS, &[]).first() {
            non(format!("règle {} : {m}", sur(&r.nom)));
        }
        if r.plein("match-ip-address") {
            let n = r.ou("match-ip-address", "");
            match (d.prefixes.has(&n), d.acces.has(&n)) {
                (true, true) => non(format!("règle {} : « {} » désigne deux listes", sur(&r.nom), sur(&n))),
                (false, true) => x.si.push(Critere::Acces(n)),
                _ => x.si.push(Critere::Prefixes(n)),
            }
        }
        if r.plein("match-as-path") {
            x.si.push(Critere::Chemin(r.ou("match-as-path", "")));
        }
        if r.plein("match-community") {
            x.si.push(Critere::Communaute(r.ou("match-community", "")));
        }
        for k in ["match-origin", "set-origin"] {
            if r.plein(k) && !r.est(k, "none") {
                match origine(&r.ou(k, "")) {
                    Some(v) if k == "match-origin" => x.si.push(Critere::Origine(v)),
                    Some(v) => x.faire.push(Action::Origine(v)),
                    None => non(format!("règle {} : « {k} » illisible", sur(&r.nom))),
                }
            }
        }
        for k in ["match-metric", "set-local-preference", "set-metric"] {
            if r.plein(k) {
                match (k, entier(r, k, -1)) {
                    (_, n) if n < 0 => non(format!("règle {} : « {k} » illisible", sur(&r.nom))),
                    ("match-metric", n) => x.si.push(Critere::Med(n)),
                    ("set-metric", n) => x.faire.push(Action::Med(n)),
                    (_, n) => x.faire.push(Action::Preference(n)),
                }
            }
        }
        if r.plein("set-aspath") {
            match r.ou("set-aspath", "").split_whitespace().map(num).collect::<Option<Vec<i64>>>() {
                Some(l) => x.faire.push(Action::Prepend(l)),
                None => non(format!("règle {} : « set-aspath » illisible", sur(&r.nom))),
            }
        }
        if r.plein("set-community") {
            match communautes(&r.liste("set-community")) {
                Some(l) => x.faire.push(Action::Communautes { vider: !oui(r, "set-community-additive"), l }),
                None => non(format!("règle {} : « set-community » sans équivalent sûr", sur(&r.nom))),
            }
        }
        regles.push(x);
    }
    if regles.is_empty() {
        non("route-map vide".into());
    }
    o.regles = regles;
    o
}

/// Raisons de ne pas faire confiance à un filtre : liste absente, vide ou non comprise.
fn douteux(d: &Dynamique, l: &[Critere], map: Option<&String>) -> Vec<String> {
    let mut o = vec![];
    let etat = |r: Option<&Option<String>>, quoi: &str, n: &str| match r {
        None => Some(format!("{quoi} « {} » absente de la conf", sur(n))),
        Some(Some(m)) => Some(format!("{quoi} « {} » non traduisible ({m})", sur(n))),
        Some(None) => None,
    };
    let mut un = |c: &Critere| o.extend(match c {
        Critere::Prefixes(n) => etat(d.prefixes.get(n).map(|x| &x.refus), "prefix-list", n),
        Critere::Acces(n) => etat(d.acces.get(n).map(|x| &x.refus), "access-list", n),
        Critere::Chemin(n) => etat(d.chemins.get(n).map(|x| &x.refus), "aspath-list", n),
        Critere::Communaute(n) => etat(d.communautes.get(n).map(|x| &x.refus), "community-list", n),
        _ => None,
    });
    l.iter().for_each(&mut un);
    if let Some(m) = map {
        if let Some(x) = d.maps.get(m) {
            x.regles.iter().flat_map(|r| &r.si).for_each(&mut un);
        }
        o.extend(etat(d.maps.get(m).map(|x| &x.refus), "route-map", m));
    }
    uniq(o)
}

fn redistribution(t: &Arbre, n: &Noeud, defaut: i64, d: &Dynamique, vers: &str, points: &mut Vec<Point>) -> Vec<Redis> {
    let mut o = vec![];
    for c in n.cfg.iter().filter(|c| c.0.starts_with("redistribute ")) {
        let (de, r) = (c.0["redistribute ".len()..].to_string(), &t.n[c.1]);
        if !oui(r, "status") {
            continue;
        }
        let cle = if vers == "OSPF" { "routemap" } else { "route-map" };
        let map = Some(r.ou(cle, "")).filter(|x| !x.is_empty());
        let mut non = inconnus(t, r, &["status", "metric", "metric-type", "tag", cle], &[]);
        if !["connected", "static", if vers == "OSPF" { "bgp" } else { "ospf" }].contains(&de.as_str()) {
            non.push("origine sans équivalent".into());
        }
        non.extend(douteux(d, &[], map.as_ref()));
        if map.as_ref().and_then(|m| d.maps.get(m)).is_some_and(|m| m.regles.iter().any(|r| r.oui && !r.faire.is_empty())) {
            non.push("la route-map change des attributs".into());
        }
        // Une route locale n'a pas encore d'attribut BGP au moment de la redistribution.
        if de != "bgp" && map.as_ref().and_then(|m| d.maps.get(m)).is_some_and(|m| m.regles.iter().flat_map(|r| &r.si).any(|c| !matches!(c, Critere::Prefixes(_) | Critere::Acces(_)))) {
            non.push("la route-map teste un attribut BGP".into());
        }
        let (m, ty, tag) = (entier(r, "metric", 0), entier(r, "metric-type", 2), entier(r, "tag", 0));
        if m < 0 || tag < 0 || !(1..=2).contains(&ty) {
            non.push("métrique illisible".into());
        }
        if non.is_empty() {
            o.push(Redis { de, map, metrique: if m > 0 { m } else { defaut }, type1: ty == 1, tag });
        } else {
            points.push(point("manual", format!("{vers}, redistribution"), format!("Routes « {} » non annoncées : {}.", sur(&de), premiers(&non, 6))));
        }
    }
    o
}

fn voisin(t: &Arbre, e: &Noeud, ip: i64, g: &Noeud, d: &Dynamique) -> Voisin {
    const CONNUS: &[&str] = &[
        "remote-as", "activate", "shutdown", "description", "password", "prefix-list-in", "prefix-list-out", "route-map-in", "route-map-out", "filter-list-in", "filter-list-out", "distribute-list-in", "distribute-list-out",
        "update-source", "interface", "ebgp-enforce-multihop", "ebgp-multihop-ttl", "keep-alive-timer", "holdtime-timer", "connect-timer", "next-hop-self", "next-hop-self-rr", "route-reflector-client", "allowas-in-enable",
        "allowas-in", "maximum-prefix", "maximum-prefix-warning-only", "capability-graceful-restart", "bfd", "passive", "send-community", "maximum-prefix-threshold",
    ];
    let texte = |k: &str| Some(e.ou(k, "")).filter(|x| !x.is_empty());
    // Au-delà de 65535, FortiOS note « non réglé ».
    let temps = |k: &str, kg: &str, def: i64| Some(entier(e, k, -1)).filter(|x| (0..=65535).contains(x)).unwrap_or_else(|| entier(g, kg, def));
    let mut v = Voisin {
        nom: e.nom.clone(), ip, asn: entier(e, "remote-as", 0), desc: e.ou("description", ""), off: oui(e, "shutdown") || e.est("activate", "disable"), auth: e.plein("password"),
        multihop: oui(e, "ebgp-enforce-multihop").then(|| Some(entier(e, "ebgp-multihop-ttl", 255))), source: texte("update-source").or_else(|| texte("interface")).map(Adresse::Iface),
        keep: temps("keep-alive-timer", "keepalive-timer", 60), hold: temps("holdtime-timer", "holdtime-timer", 180), relance: Some(entier(e, "connect-timer", -1)).filter(|x| (1..=65535).contains(x)),
        nhs: oui(e, "next-hop-self"), nhs_rr: oui(e, "next-hop-self-rr"), rr: oui(e, "route-reflector-client"), passif: oui(e, "passive"), bfd: oui(e, "bfd"),
        gr: oui(e, "capability-graceful-restart") && oui(g, "graceful-restart"), as_local_admis: oui(e, "allowas-in-enable").then(|| entier(e, "allowas-in", 3)),
        max: Some(entier(e, "maximum-prefix", 0)).filter(|x| *x != 0).map(|n| (n, oui(e, "maximum-prefix-warning-only"))), communautes: e.ou("send-community", "both"), ..Default::default()
    };
    let filtre = |s: &str| {
        let mut l = vec![];
        for (k, f) in [("prefix-list", Critere::Prefixes as fn(String) -> Critere), ("distribute-list", Critere::Acces), ("filter-list", Critere::Chemin)] {
            l.extend(texte(&format!("{k}-{s}")).map(f));
        }
        Filtre::Listes(l, texte(&format!("route-map-{s}")))
    };
    (v.entree, v.sortie) = (filtre("in"), filtre("out"));
    v.refus = inconnus(t, e, CONNUS, &[]);
    for f in [&v.entree, &v.sortie] {
        if let Filtre::Listes(l, m) = f {
            v.refus.extend(douteux(d, l, m.as_ref()));
        }
    }
    if let Filtre::Listes(l, Some(m)) = &v.sortie {
        let prepend = d.maps.get(m).is_some_and(|m| m.regles.iter().any(|r| r.faire.iter().any(|a| matches!(a, Action::Prepend(_)))));
        if prepend && l.iter().any(|c| matches!(c, Critere::Chemin(_))) {
            v.refus.push("« set-aspath » et « filter-list-out » ensemble : leur ordre d'application n'est pas documenté".into());
        }
    }
    if !(1..=MAX).contains(&v.asn) {
        v.refus.push("numéro d'AS absent ou illisible".into());
        v.asn = 0;
    }
    if v.keep < 0 || v.hold < 0 || v.max.is_some_and(|m| m.0 < 0) || v.as_local_admis.is_some_and(|x| x < 1) || v.multihop.flatten().is_some_and(|x| !(1..=255).contains(&x)) {
        v.refus.push("valeur numérique illisible".into());
    }
    if !["both", "standard", "extended", "disable"].contains(&v.communautes.as_str()) {
        v.refus.push("« send-community » illisible".into());
    }
    if e.plein("advertisement-interval") && !e.est("advertisement-interval", "30") {
        v.note("verify", "Délai entre deux annonces (advertisement-interval) sans équivalent dans BIRD.");
    }
    if oui(e, "capability-graceful-restart") != oui(g, "graceful-restart") {
        v.note("verify", "Redémarrage sans coupure (graceful restart) réglé d'un seul côté dans la conf lue : écrit inactif.");
    }
    if !v.off && e.plein("maximum-prefix-threshold") && v.max.is_some() {
        v.note("info", "Seuil d'alerte du nombre de préfixes non repris.");
    }
    v
}

fn bgp(ir: &mut Ir, t: &Arbre, g: &Noeud, d: &Dynamique) -> Option<Bgp> {
    const CONNUS: &[&str] = &["as", "router-id", "keepalive-timer", "holdtime-timer", "distance-external", "distance-internal", "default-local-preference", "ebgp-multipath", "ibgp-multipath", "enforce-first-as", "graceful-restart", "graceful-restart-time", "cluster-id", "network-import-check"];
    const SECTIONS: &[&str] = &["neighbor", "neighbor-group", "neighbor-range", "network", "aggregate-address", "redistribute connected", "redistribute static", "redistribute ospf", "redistribute rip", "redistribute isis"];
    let asn = entier(g, "as", 0);
    let voisins = ordonnes(t, g, "neighbor");
    // Une conf complète contient toujours un bloc BGP, même inutilisé.
    if asn == 0 && voisins.is_empty() {
        return None;
    }
    let mut points = vec![];
    let mut b = Bgp {
        asn, id: ip2n(&g.ou("router-id", "")).filter(|x| *x != 0), dist: (entier(g, "distance-external", 20), entier(g, "distance-internal", 200)), premier_as: !g.est("enforce-first-as", "disable"),
        pref_locale: entier(g, "default-local-preference", 100), grappe: ip2n(&g.ou("cluster-id", "")).filter(|x| *x != 0), gr: oui(g, "graceful-restart").then(|| entier(g, "graceful-restart-time", 120)),
        refus: inconnus(t, g, CONNUS, SECTIONS), ..Default::default()
    };
    if !(1..=MAX).contains(&b.asn) {
        b.refus.push("numéro d'AS local absent ou illisible".into());
        b.asn = 0;
    }
    if b.pref_locale < 0 || b.gr.is_some_and(|x| x < 0) {
        b.refus.push("valeur numérique illisible".into());
    }
    if oui(g, "ebgp-multipath") || oui(g, "ibgp-multipath") {
        points.push(point("manual", "BGP", "Chemins multiples (multipath) non repris : une seule route sera utilisée par réseau. Stormshield ne documente pas les routes multiples avec BIRD."));
    }
    let mut v6 = 0;
    for e in voisins {
        match ip2n(&e.nom) {
            Some(ip) => b.voisins.push(voisin(t, e, ip, g, d)),
            None => v6 += 1,
        }
    }
    if v6 > 0 {
        ir.skipped.push(("Voisins BGP en IPv6".into(), v6));
    }
    for (s, m) in [("neighbor-range", "Voisins BGP créés à la demande (neighbor-range) non repris : déclarer chaque voisin."), ("neighbor-group", "Groupes de voisins BGP (neighbor-group) non repris.")] {
        if !ordonnes(t, g, s).is_empty() {
            points.push(point("manual", "BGP", m));
        }
    }
    for e in ordonnes(t, g, "network") {
        let mut non = inconnus(t, e, &["prefix", "network-import-check"], &[]);
        let sans = |n: &Noeud| n.est("network-import-check", "disable");
        if sans(e) || (sans(g) && !oui(e, "network-import-check")) {
            non.push("annonce sans condition (network-import-check désactivé)".into());
        }
        match cidr(&e.ou("prefix", "")).map(|(a, l)| (net_start(a, l), l)) {
            Some((_, 0)) => non.push("route par défaut : à annoncer par une décision explicite".into()),
            Some(x) if non.is_empty() => b.reseaux.push(x),
            Some(_) => {}
            None => non.push("préfixe illisible".into()),
        }
        if !non.is_empty() {
            points.push(point("manual", format!("BGP, réseau {}", sur(&e.ou("prefix", ""))), format!("Réseau non annoncé : {}.", premiers(&non, 4))));
        }
    }
    for e in ordonnes(t, g, "aggregate-address") {
        let p = sur(&e.ou("prefix", ""));
        if oui(e, "summary-only") {
            // Sans l'agrégat, les réseaux qu'il masquait seraient annoncés.
            b.refus.push(format!("agrégat « {p} » avec « summary-only », qui masque des réseaux plus précis"));
        } else {
            points.push(point("manual", format!("BGP, agrégat {p}"), "Agrégat non annoncé : BIRD le ferait en permanence, même sans route plus précise."));
        }
    }
    b.redis = redistribution(t, g, 0, d, "BGP", &mut points);
    for i in 1..b.voisins.len() {
        if b.voisins[..i].iter().any(|x| x.ip == b.voisins[i].ip) {
            b.refus.push(format!("voisin {} déclaré deux fois", n2ip(b.voisins[i].ip)));
        }
    }
    let absents: Vec<String> = ["holdtime-timer", "distance-external", "distance-internal", "default-local-preference", "enforce-first-as"].iter().filter(|k| !g.plein(k)).map(|k| k.to_string()).collect();
    if !absents.is_empty() {
        points.push(point("verify", "BGP", format!("Valeurs absentes de la conf, prises aux défauts documentés d'une version antérieure à FortiOS 7.6 : {}. Contrôler avec « show full-configuration router bgp ».", absents.join(", "))));
    }
    let cites: Vec<Critere> = b.voisins.iter().flat_map(|v| [&v.entree, &v.sortie]).flat_map(|f| match f {
        Filtre::Listes(l, m) => l.iter().cloned().chain(m.iter().filter_map(|m| d.maps.get(m)).flat_map(|m| &m.regles).flat_map(|r| r.si.clone())).collect(),
        _ => vec![],
    }).collect();
    if cites.iter().any(|c| matches!(c, Critere::Acces(_))) {
        points.push(point("verify", "BGP", "Filtre par access-list : sans « exact-match », les réseaux plus précis sont acceptés aussi. Comportement non vérifié, comparer les routes reçues et annoncées."));
    }
    if cites.iter().any(|c| matches!(c, Critere::Communaute(_))) {
        points.push(point("verify", "BGP", "Filtre par communautés : toutes celles d'une même règle sont exigées. Comportement non vérifié, comparer les routes reçues et annoncées."));
    }
    ir.issues.extend(points);
    Some(b)
}

fn ospf(ir: &mut Ir, t: &Arbre, g: &Noeud, d: &Dynamique) -> Option<Ospf> {
    const CONNUS: &[&str] = &["router-id", "auto-cost-ref-bandwidth", "distance", "distance-external", "distance-inter-area", "distance-intra-area", "default-metric", "default-information-originate", "default-information-metric", "default-information-metric-type", "restart-mode", "restart-period", "bfd", "rfc1583-compatible", "passive-interface", "log-neighbour-changes"];
    const SECTIONS: &[&str] = &["area", "ospf-interface", "network", "neighbor", "redistribute connected", "redistribute static", "redistribute bgp", "redistribute rip", "redistribute isis"];
    let nets = ordonnes(t, g, "network");
    if nets.is_empty() {
        return None;
    }
    let id_aire = |s: &str| ip2n(s).or_else(|| num(s).filter(|x| *x <= MAX));
    let mut points = vec![];
    let defaut = entier(g, "default-metric", 10);
    let mut o = Ospf {
        id: ip2n(&g.ou("router-id", "")).filter(|x| *x != 0), dist: entier(g, "distance", 110), passives: g.liste("passive-interface"), reference: entier(g, "auto-cost-ref-bandwidth", 1000), rfc1583: oui(g, "rfc1583-compatible"),
        gr: g.est("restart-mode", "graceful-restart").then(|| entier(g, "restart-period", 120)), refus: inconnus(t, g, CONNUS, SECTIONS), ..Default::default()
    };
    if ["distance-external", "distance-inter-area", "distance-intra-area"].iter().any(|k| entier(g, k, o.dist) != o.dist) {
        o.refus.push("distances différentes selon l'origine de la route".into());
    }
    if g.est("restart-mode", "lls") {
        o.refus.push("redémarrage « lls » sans équivalent".into());
    }
    match g.ou("default-information-originate", "disable").as_str() {
        "disable" => {}
        "enable" => o.defaut = Some((entier(g, "default-information-metric", 10), entier(g, "default-information-metric-type", 2) == 1)),
        _ => points.push(point("manual", "OSPF", "Route par défaut annoncée sans condition (always) : non reprise. L'ajouter au filtre « ospf_out » par une décision explicite.")),
    }
    for e in nets {
        match (cidr(&e.ou("prefix", "")), id_aire(&e.ou("area", "0.0.0.0"))) {
            (Some((a, l)), Some(z)) => o.nets.push((net_start(a, l), l, z)),
            _ => o.refus.push(format!("réseau {} illisible", sur(&e.nom))),
        }
        o.refus.extend(inconnus(t, e, &["prefix", "area"], &[]));
    }
    for e in ordonnes(t, g, "area") {
        let Some(id) = id_aire(&e.nom) else {
            o.refus.push(format!("zone « {} » illisible", sur(&e.nom)));
            continue;
        };
        let mut a = Aire { id, cout: entier(e, "default-cost", 10), resume: !e.est("stub-type", "no-summary"), ..Default::default() };
        let mut non = inconnus(t, e, &["type", "stub-type", "default-cost", "authentication", "nssa-translator-role", "nssa-default-information-originate", "nssa-default-information-originate-metric", "nssa-default-information-originate-metric-type"], &["range"]);
        a.genre = match e.ou("type", "regular").as_str() {
            "regular" => GenreAire::Normale,
            "stub" => GenreAire::Stub,
            "nssa" => GenreAire::Nssa,
            x => {
                non.push(format!("type « {} »", sur(x)));
                GenreAire::Normale
            }
        };
        o.auth |= e.plein("authentication") && !e.est("authentication", "none");
        if a.genre == GenreAire::Nssa {
            match e.ou("nssa-translator-role", "candidate").as_str() {
                "candidate" => {}
                "always" => a.traducteur = true,
                _ => non.push("rôle de traducteur NSSA sans équivalent".into()),
            }
            match e.ou("nssa-default-information-originate", "disable").as_str() {
                "disable" => {}
                "enable" => a.defaut_nssa = Some((entier(e, "nssa-default-information-originate-metric", 10), entier(e, "nssa-default-information-originate-metric-type", 2) == 1)),
                _ => non.push("route par défaut NSSA annoncée sans condition".into()),
            }
        }
        for r in ordonnes(t, e, "range") {
            non.extend(inconnus(t, r, &["prefix", "advertise"], &[]));
            match cidr(&r.ou("prefix", "")) {
                Some((n, l)) => a.plages.push((net_start(n, l), l, !r.est("advertise", "disable"))),
                None => non.push("plage illisible".into()),
            }
        }
        o.refus.extend(non.into_iter().map(|m| format!("zone {} : {m}", n2ip(id))));
        o.aires.push(a);
    }
    for z in o.nets.iter().map(|x| x.2).collect::<Vec<_>>() {
        if !o.aires.iter().any(|a| a.id == z) {
            o.aires.push(Aire { id: z, cout: 10, resume: true, ..Default::default() });
        }
    }
    for e in ordonnes(t, g, "ospf-interface") {
        let mut non = inconnus(t, e, &["interface", "ip", "cost", "priority", "hello-interval", "dead-interval", "retransmit-interval", "transmit-delay", "network-type", "mtu-ignore", "bfd", "authentication", "authentication-key", "keychain", "md5-keychain", "status", "comments"], &["md5-keys"]);
        // « bfd global » suit le réglage général.
        let bfd = oui(e, "bfd") || (oui(g, "bfd") && !e.est("bfd", "disable"));
        let i = IfOspf {
            ifc: e.ou("interface", ""), net: ip2n(&e.ou("ip", "")).filter(|x| *x != 0).map_or((0, 0), |x| (x, 32)), cout: Some(entier(e, "cost", 0)).filter(|x| *x != 0), prio: entier(e, "priority", 1), hello: entier(e, "hello-interval", 0),
            dead: entier(e, "dead-interval", 0), retrans: entier(e, "retransmit-interval", 5), delai: entier(e, "transmit-delay", 1), genre: e.ou("network-type", "broadcast"), bfd, off: e.est("status", "disable"),
            auth: (e.plein("authentication") && !e.est("authentication", "none")) || ["authentication-key", "keychain", "md5-keychain"].iter().any(|k| e.plein(k)) || !ordonnes(t, e, "md5-keys").is_empty(), ..Default::default()
        };
        if [i.cout.unwrap_or(1), i.prio, i.hello, i.dead, i.retrans, i.delai].iter().any(|x| *x < 0) {
            non.push("valeur numérique illisible".into());
        }
        if oui(e, "mtu-ignore") {
            points.push(point("verify", format!("OSPF, interface {}", sur(&i.ifc)), "« mtu-ignore » n'a pas d'équivalent dans BIRD : mettre le même MTU des deux côtés."));
        }
        o.refus.extend(non.into_iter().map(|m| format!("interface « {} » : {m}", sur(&e.nom))));
        o.auth |= i.auth;
        o.ifs.push(i);
    }
    for e in ordonnes(t, g, "neighbor") {
        o.refus.extend(inconnus(t, e, &["ip", "poll-interval", "priority"], &[]));
        match ip2n(&e.ou("ip", "")) {
            Some(ip) => o.voisins.push((ip, entier(e, "poll-interval", 10), entier(e, "priority", 1) > 0)),
            None => o.refus.push("voisin déclaré sans adresse".into()),
        }
    }
    if !(1..=254).contains(&o.dist) || defaut < 0 || o.reference < 1 {
        o.refus.push("valeur numérique illisible".into());
    }
    o.redis = redistribution(t, g, defaut, d, "OSPF", &mut points);
    ir.issues.extend(points);
    Some(o)
}

pub(crate) fn lire(ir: &mut Ir, t: &Arbre, secs: &[&(String, usize)]) {
    let noeuds = |p: &str| -> Vec<&Noeud> { secs.iter().filter(|c| c.0 == p).map(|c| &t.n[c.1]).collect() };
    let edits = |p: &str| -> Vec<&Noeud> { noeuds(p).into_iter().flat_map(|n| &n.edits).map(|&e| &t.n[e]).collect() };
    let mut d = Dynamique::default();
    // Un objet défini deux fois serait fusionné par FortiGate : ne pas choisir l'un des deux.
    let double = || Some("définie deux fois dans la conf".to_string());
    for e in edits("router prefix-list") {
        let mut l = liste(t, e, false);
        l.refus = if d.prefixes.has(&e.nom) { double() } else { l.refus };
        d.prefixes.set(&e.nom, l);
    }
    for e in edits("router access-list") {
        let mut l = liste(t, e, true);
        l.refus = if d.acces.has(&e.nom) { double() } else { l.refus };
        d.acces.set(&e.nom, l);
    }
    for e in edits("router aspath-list") {
        let mut l = autre(t, e, |r| chemin(&r.ou("regexp", "")));
        l.refus = if d.chemins.has(&e.nom) { double() } else { l.refus };
        d.chemins.set(&e.nom, l);
    }
    for e in edits("router community-list") {
        let mut l = autre(t, e, |r| communautes(&r.liste("match")));
        l.refus = if d.communautes.has(&e.nom) { double() } else { l.refus };
        d.communautes.set(&e.nom, l);
    }
    for e in edits("router route-map") {
        let mut m = carte(t, e, &d);
        m.refus = if d.maps.has(&e.nom) { double() } else { m.refus };
        d.maps.set(&e.nom, m);
    }
    for e in edits("system interface") {
        if ir.tunnel(&e.nom).is_some() {
            for k in ["remote-ip", "ip"] {
                if let Some((a, l)) = cidr(&e.ou(k, "")).filter(|x| x.0 != 0) {
                    d.tunnels.push((e.nom.clone(), net_start(a, l), l));
                }
            }
        }
        // « 1000full », « 10000auto » : le débit sert au coût OSPF.
        let v = e.ou("speed", "");
        if let Some(n) = num(&v.chars().take_while(char::is_ascii_digit).collect::<String>()).filter(|n| *n > 0) {
            d.debits.set(&e.nom, n);
        }
    }
    // Deux blocs du même protocole : le second complète le premier, ou le contredit.
    let blocs = |p: &str| -> Vec<&Noeud> { noeuds(p).into_iter().filter(|n| !n.sets.is_empty() || !n.cfg.is_empty()).collect() };
    let b = blocs("router bgp");
    d.bgp = b.iter().find_map(|g| bgp(ir, t, g, &d));
    if let Some(x) = d.bgp.as_mut().filter(|_| b.len() > 1) {
        x.refus.push("deux blocs « config router bgp » dans la conf".into());
    }
    let o = blocs("router ospf");
    d.ospf = o.iter().find_map(|g| ospf(ir, t, g, &d));
    if let Some(x) = d.ospf.as_mut().filter(|_| o.len() > 1) {
        x.refus.push("deux blocs « config router ospf » dans la conf".into());
    }
    ir.dynamique = d;
}

/* ---------- écriture ---------- */

fn q(s: &str) -> String {
    format!("\"{}\"", clean(s).replace('"', ""))
}
#[derive(Default)]
struct Texte(Vec<String>);
impl Texte {
    fn l(&mut self, n: usize, s: impl AsRef<str>) {
        self.0.push(format!("{}{}", "    ".repeat(n), s.as_ref()));
    }
    fn fin(&mut self) {
        self.0.push("end".into());
    }
}
const REFUS: &str = "REFUS_TOUT";
/// Règles d'une prefix-list : autorise ou refuse, et motif.
type Regles = Vec<(bool, Motif)>;
/// Règles d'une route-map : autorise ou refuse, prefix-list visée, attributs posés.
type ReglesMap = Vec<(bool, String, Vec<Action>)>;
/// Voisin, interface de sa source, et réseaux locaux qu'on lui annonce.
type Fait = (Voisin, Option<String>, Vec<(i64, i64)>);
/// Origine redistribuée, avec métrique, type 1 et tag, et réseaux visés.
type Classe<'a> = (&'a str, (i64, bool, i64), Regles);
/// Listes et route-maps à écrire avant les protocoles qui les citent.
struct Objets {
    noms: Nommeur,
    listes: Vec<(String, Regles)>,
    maps: Vec<(String, ReglesMap)>,
    refus: bool,
}
impl Objets {
    fn nom(&mut self, base: &str) -> String {
        self.noms.get(&format!("{base}{}", self.noms.map.len()), base)
    }
    fn refuser(&mut self) -> String {
        self.refus = true;
        REFUS.into()
    }
    fn liste(&mut self, base: &str, l: Vec<(bool, Motif)>) -> String {
        let n = self.nom(base);
        self.listes.push((n.clone(), l));
        n
    }
}
const TOUT: Motif = Motif { net: 0, len: 0, lo: 0, hi: 32 };

/// Ce qu'un filtre BIRD devient : prefix-list, route-map, ou rien s'il accepte tout.
/// `miens` et `tous` : réseaux locaux annoncés à ce voisin, et ceux annoncés par la conf entière.
fn filtre(ob: &mut Objets, base: &str, c: &[Clause], tous: &[(i64, i64)], source: impl Fn(i64, i64) -> Src) -> Vec<(&'static str, String)> {
    let rang = |g: &(i64, i64)| decide(c, g.0, g.1, source(g.0, g.1));
    if c.iter().any(|x| x.oui && !x.faire.is_empty()) {
        let nom = ob.nom(base);
        let mut regles = vec![];
        for (i, x) in c.iter().enumerate() {
            // Un réseau local suit la clause qui le visait, même si une autre vise le même préfixe appris.
            let mut l: Vec<(bool, Motif)> = tous.iter().map(|g| (rang(g) == Some(i), Motif::exact(g.0, g.1))).collect();
            match x.pour(Src::Bgp) {
                None => l.push((true, TOUT)),
                Some(m) => l.extend(m.into_iter().map(|m| (true, m))),
            }
            if l.iter().any(|r| r.0) {
                let n = ob.liste(&format!("{base}_{}", i + 1), reduire(l));
                regles.push((x.oui, n, if x.oui { x.faire.clone() } else { vec![] }));
            }
        }
        ob.maps.push((nom.clone(), regles));
        return vec![("route-map", nom)];
    }
    let mut l: Vec<(bool, Motif)> = tous.iter().map(|g| (rang(g).is_some_and(|i| c[i].oui), Motif::exact(g.0, g.1))).collect();
    for x in c {
        match x.pour(Src::Bgp) {
            None => {
                l.push((x.oui, TOUT));
                break;
            }
            Some(m) => l.extend(m.into_iter().map(|m| (x.oui, m))),
        }
    }
    let l = reduire(l);
    if !l.iter().any(|r| r.0) {
        return vec![("prefix-list", ob.refuser())];
    }
    if l.iter().all(|r| r.0) && l.last().is_some_and(|r| r.1 == TOUT) {
        return vec![];
    }
    vec![("prefix-list", ob.liste(base, l))]
}
/// Retire les doublons, ce qui suit un « tout », et les refus finaux que la liste contient déjà implicitement.
fn reduire(l: Vec<(bool, Motif)>) -> Vec<(bool, Motif)> {
    let mut o: Vec<(bool, Motif)> = vec![];
    for r in l {
        if o.last().is_some_and(|x| x.1 == TOUT) {
            break;
        }
        if !o.iter().any(|x| x.1 == r.1) {
            o.push(r);
        }
    }
    while o.len() > 1 && o.last().is_some_and(|r| !r.0) {
        o.pop();
    }
    o
}

/// Réseaux locaux que BIRD peut annoncer, avec leur origine.
fn locaux(ir: &Ir) -> Vec<(i64, i64, Src)> {
    let d = &ir.dynamique;
    let mut o = vec![];
    for i in d.raccordees.iter().filter_map(|n| ir.ifaces.get(n)).filter(|i| !i.off) {
        o.extend(i.ip.iter().chain(&i.secondaires).map(|&(a, l)| (net_start(a, l), l, Src::Raccordee)));
    }
    if d.apprend {
        o.extend(ir.routes.iter().filter(|r| r.on).map(|r| (r.net, r.len, Src::Noyau)));
    }
    let mut vus = vec![];
    o.retain(|x| {
        let neuf = !vus.contains(&(x.0, x.1));
        vus.push((x.0, x.1));
        neuf
    });
    o
}
fn exacts(c: &[Clause]) -> Vec<(i64, i64)> {
    c.iter().filter(|x| x.oui).flat_map(|x| &x.si).filter_map(|a| if let Atome::Net(l) = a { Some(l) } else { None }).flatten().filter(|m| m.est_exact()).map(|m| (m.net, m.len)).collect()
}
/// Une interface de tunnel ou un pont Stormshield n'existe sur le FortiGate que si l'utilisateur l'a nommée.
fn existe(ir: &Ir, n: &str) -> bool {
    ir.ifaces.get(n).is_some_and(|i| !matches!(i.genre, TypeIf::Autre(_)) || (!i.to.is_empty() && i.to != i.name)) && ir.ifaces.get(n).is_some_and(|i| i.refus.is_none())
}
fn est_tunnel(ir: &Ir, n: &str) -> bool {
    ir.ifaces.get(n).is_some_and(|i| i.genre == TypeIf::Tunnel || i.genre == TypeIf::Autre("Tunnel IPsec".into()))
}

fn ecrire_bgp(ir: &Ir, b: &Bgp, ob: &mut Objets, points: &mut Vec<Point>, gardes: &mut Vec<(i64, i64)>) -> Texte {
    let mut t = Texte::default();
    let loc = locaux(ir);
    let source = |n: i64, l: i64| loc.iter().find(|x| (x.0, x.1) == (n, l)).map_or(Src::Noyau, |x| x.2);
    let mut faits: Vec<Fait> = vec![];
    for v in &b.voisins {
        let mut v = v.clone();
        v.refus.extend(b.refus.iter().cloned());
        let ifc = match &v.source {
            Some(Adresse::Ip(a)) => {
                let n = ir.ifaces.values().find(|i| i.ip.iter().chain(&i.secondaires).any(|x| x.0 == *a)).map(|i| i.name.clone());
                match &n {
                    None => v.refus.push(format!("adresse source {} portée par aucune interface connue", n2ip(*a))),
                    Some(n) if !existe(ir, n) => v.refus.push(format!("interface « {} » non créée sur le FortiGate : la créer, puis donner son nom dans le tableau des interfaces", sur(n))),
                    _ => {}
                }
                n
            }
            _ => None,
        };
        let par = ifc.clone().filter(|n| est_tunnel(ir, n)).or_else(|| joint_par(ir, v.ip));
        if ifc.is_none() {
            if let Some(n) = par.as_ref().filter(|n| !existe(ir, n)) {
                v.refus.push(format!("voisin joint par l'interface « {} », non créée sur le FortiGate", sur(n)));
            }
        }
        let mut miens = vec![];
        if let Filtre::Clauses(c) = &v.sortie.clone() {
            let mut non = vec![];
            for x in c.iter().filter(|x| x.oui) {
                if x.si.contains(&Atome::Tout) {
                    non.push("le filtre de sortie accepte toute la table : statiques, route par défaut et OSPF compris");
                }
                for a in &x.si {
                    if let Atome::Src(l) = a {
                        if l.contains(&Src::Noyau) || l.contains(&Src::Bird) {
                            non.push("le filtre de sortie annonce toutes les routes statiques, route par défaut comprise");
                        }
                        if l.iter().any(|s| matches!(s, Src::Ospf(_))) {
                            non.push("le filtre de sortie annonce les routes OSPF");
                        }
                    }
                }
                if x.faire.iter().any(|a| matches!(a, Action::Metrique(..) | Action::Tag(_))) {
                    non.push("un attribut OSPF est posé dans un filtre BGP");
                }
            }
            if accepte(c, 0, 0, Src::Noyau) {
                non.push("la route par défaut est annoncée : à refaire par une décision explicite");
            }
            v.refus.extend(uniq(non.into_iter().map(str::to_string)));
            miens = loc.iter().filter(|x| x.1 > 0 && accepte(c, x.0, x.1, x.2)).map(|x| (x.0, x.1)).collect();
            // Un réseau seulement appris n'est pas à nous : le déclarer le ferait annoncer comme venant d'ici.
            let appris: Vec<String> = exacts(c).into_iter().filter(|g| g.1 > 0 && !loc.iter().any(|x| (x.0, x.1) == *g)).map(|g| format!("{}/{}", n2ip(g.0), g.1)).collect();
            if !appris.is_empty() {
                v.note("verify", format!("Réseaux du filtre de sortie ni raccordés ni statiques, annoncés seulement s'ils sont appris d'un autre voisin : {}.", premiers(&uniq(appris), 12)));
            }
            if c.iter().any(|x| x.oui && x.si.iter().any(|a| matches!(a, Atome::Net(l) if l.iter().any(|m| !m.est_exact())))) {
                v.note("verify", "Le filtre de sortie vise une plage de réseaux : seuls les réseaux raccordés et statiques connus de la conf y sont annoncés.");
            }
        }
        // Valeurs admises par BIRD, refusées ou sans effet connu sur FortiGate.
        if (1..3).contains(&v.hold) {
            v.note("verify", format!("Délai « hold time {} » trop court pour FortiGate : 3 secondes écrites.", v.hold));
            (v.hold, v.keep) = (3, 1);
        } else if v.hold == 0 {
            v.note("verify", "« hold time 0 » : ce voisin n'est jamais déclaré perdu faute de messages. Vérifier que FortiGate accepte la valeur 0.");
        }
        match v.as_local_admis {
            Some(n) if n > 10 => {
                v.note("verify", format!("« allow local as {n} » : FortiGate s'arrête à 10, valeur écrite."));
                v.as_local_admis = Some(10);
            }
            Some(n) if n < 1 => v.as_local_admis = None,
            _ => {}
        }
        if v.refus.is_empty() {
            if let Some(n) = par.as_ref().filter(|n| est_tunnel(ir, n)) {
                let l = ir.dynamique.nommes(&v.entree);
                if !ir.dynamique.borne(&v.entree) {
                    v.note("manual", format!("{RISQUE}réseaux appris par le tunnel « {} » non connus à l'avance : si la session tombe, leur trafic suit la route par défaut, en clair. Ajouter une route « blackhole » de distance 254 pour chacun.", sur(n)));
                } else {
                    v.note("verify", "Réseaux appris par un tunnel : une route « blackhole » de distance 254 garde ceux que nomme le filtre d'entrée.");
                }
                if !l.is_empty() {
                    l.into_iter().filter(|x| !gardes.contains(x)).collect::<Vec<_>>().into_iter().for_each(|x| gardes.push(x));
                }
            }
        } else {
            miens.clear();
        }
        faits.push((v, ifc, miens));
    }
    let mut tous: Vec<(i64, i64)> = vec![];
    for x in faits.iter().flat_map(|f| &f.2) {
        if !tous.contains(x) {
            tous.push(*x);
        }
    }
    if faits.iter().any(|f| f.0.auth) {
        t.l(0, "# Authentification presente dans la source : ressaisir \"password\" sur chaque voisin concerne, puis \"set shutdown disable\".");
    }
    t.l(0, "config router bgp");
    t.l(1, format!("set as {}", b.asn));
    if let Some(id) = b.id {
        t.l(1, format!("set router-id {}", n2ip(id)));
    }
    t.l(1, format!("set distance-external {}", b.dist.0));
    t.l(1, format!("set distance-internal {}", b.dist.1));
    if b.pref_locale != 100 {
        t.l(1, format!("set default-local-preference {}", b.pref_locale));
    }
    if let Some(g) = b.grappe {
        t.l(1, format!("set cluster-id {}", n2ip(g)));
    }
    if let Some(g) = b.gr {
        t.l(1, "set graceful-restart enable");
        t.l(1, format!("set graceful-restart-time {g}"));
    }
    t.l(1, "config neighbor");
    for (v, ifc, _) in &faits {
        let ibgp = v.asn == b.asn;
        let coupe = !v.refus.is_empty();
        t.l(2, format!("edit \"{}\"", n2ip(v.ip)));
        let mut set = |s: String| t.l(3, format!("set {s}"));
        let desc = libelle(if v.desc.is_empty() { &v.nom } else { &v.desc });
        if !desc.is_empty() {
            set(format!("description {}", q(&desc)));
        }
        set(format!("remote-as {}", v.asn));
        if coupe || v.auth || v.off {
            set("shutdown enable".into());
        }
        if let (Some(n), false) = (v.multihop, ibgp) {
            set("ebgp-enforce-multihop enable".into());
            if let Some(n) = n {
                set(format!("ebgp-multihop-ttl {n}"));
            }
        }
        if let Some(n) = ifc.as_ref().filter(|n| existe(ir, n)) {
            set(format!("update-source {}", q(&ir.map_if(n))));
        }
        set(format!("keep-alive-timer {}", v.keep));
        set(format!("holdtime-timer {}", v.hold));
        if let Some(n) = v.relance {
            set(format!("connect-timer {n}"));
        }
        for (k, x) in [("passive", v.passif), ("bfd", v.bfd), ("next-hop-self", v.nhs), ("next-hop-self-rr", ibgp && v.nhs_rr && b.voisins.iter().any(|x| x.rr)), ("route-reflector-client", v.rr), ("capability-graceful-restart", v.gr)] {
            if x {
                set(format!("{k} enable"));
            }
        }
        if let Some(n) = v.as_local_admis {
            set("allowas-in-enable enable".into());
            set(format!("allowas-in {n}"));
        }
        if let Some((n, simple)) = v.max {
            set(format!("maximum-prefix {n}"));
            if simple {
                set("maximum-prefix-warning-only enable".into());
            }
        }
        let mut poser = |sens: &str, l: Vec<(&'static str, String)>| l.into_iter().for_each(|(k, n)| set(format!("{k}-{sens} {}", q(&n))));
        if coupe {
            poser("in", vec![("prefix-list", ob.refuser())]);
            poser("out", vec![("prefix-list", ob.refuser())]);
        } else if let (Filtre::Clauses(e), Filtre::Clauses(s)) = (&v.entree, &v.sortie) {
            poser("in", filtre(ob, &format!("BIRD_{}_IN", v.nom), e, &[], |_, _| Src::Bgp));
            poser("out", filtre(ob, &format!("BIRD_{}_OUT", v.nom), s, &tous, source));
        }
        t.l(2, "next");
        rendre_compte(points, v, "« set shutdown disable »");
    }
    t.l(1, "end");
    if !tous.is_empty() {
        t.l(1, "config network");
        for (k, (a, l)) in tous.iter().enumerate() {
            t.l(2, format!("edit {}", k + 1));
            t.l(3, format!("set prefix {} {}", n2ip(*a), n2ip(len2mask(*l))));
            t.l(2, "next");
        }
        t.l(1, "end");
    }
    t.fin();
    points.push(point("verify", "BGP", format!("Distances {} (externe) et {} (interne), tirées des préférences BIRD : l'ordre entre BGP et OSPF est gardé, mais les défauts de FortiGate (20 et 200) sont remplacés.", b.dist.0, b.dist.1)));
    if ob.listes.iter().any(|l| l.1.iter().any(|r| r.1.lo == r.1.len && !r.1.est_exact() && r.1 != TOUT)) {
        points.push(point("verify", "BGP", "Des prefix-lists ont un « ge » égal à la longueur du réseau : si FortiGate le refuse, retirer cette ligne « set ge » en gardant « set le »."));
    }
    points.push(point("verify", "BGP", "FortiGate exige par défaut que le premier AS du chemin soit celui du voisin (enforce-first-as). BIRD ne le fait que s'il est réglé ainsi."));
    points.push(point("verify", "BGP", "FortiGate écoute sur le port TCP 179 sans règle à écrire : pour garder la limite aux seuls voisins, ajouter une « local-in-policy » qui les accepte, puis une qui refuse les autres."));
    t
}

/// Une ligne de rapport par voisin éteint, et ses remarques.
pub fn rendre_compte(points: &mut Vec<Point>, v: &Voisin, rallumer: &str) {
    let lieu = format!("Voisin BGP {}", n2ip(v.ip));
    let mut l = v.refus.clone();
    if v.auth {
        l.push("authentification présente, mot de passe à ressaisir des deux côtés".into());
    }
    let l = uniq(l);
    if !l.is_empty() {
        points.push(point("manual", &lieu, format!("Écrit éteint : {}. À régler, puis rallumer avec {rallumer}.", premiers(&l, 12))));
    } else if v.off {
        points.push(point("info", &lieu, "Éteint dans la conf lue, et gardé éteint."));
    }
    points.extend(v.notes.iter().map(|m| point(m.sev, &lieu, &m.msg)));
}

fn ecrire_ospf(ir: &Ir, o: &Ospf, ob: &mut Objets, points: &mut Vec<Point>) -> Option<Texte> {
    let d = &ir.dynamique;
    let mut refus = o.refus.clone();
    let mut ifs = vec![];
    for i in &o.ifs {
        if existe(ir, &i.ifc) { ifs.push(i) } else { points.push(point("manual", format!("OSPF, interface {}", sur(&i.ifc)), "Interface non créée sur le FortiGate : laissée hors d'OSPF. Donner son nom cible dans le tableau des interfaces.")) }
    }
    let mut non = |m: &str| refus.push(m.into());
    for x in o.export.iter().filter(|x| x.oui) {
        if x.si.contains(&Atome::Tout) {
            non("le filtre de sortie accepte toute la table");
        }
        if x.si.iter().any(|a| matches!(a, Atome::Src(l) if l.contains(&Src::Bird))) {
            non("le filtre de sortie annonce des routes propres à BIRD");
        }
        if x.faire.iter().any(|a| !matches!(a, Action::Metrique(..) | Action::Tag(_))) {
            non("un attribut BGP est posé dans un filtre OSPF");
        }
    }
    // BIRD annonce en type 2, métrique 10000, quand rien n'est précisé.
    let attributs = |c: &Clause| {
        let mut r = (10_000, false, 0);
        for a in &c.faire {
            match a {
                Action::Metrique(n, un) => (r.0, r.1) = (*n, *un),
                Action::Tag(n) => r.2 = *n,
                _ => {}
            }
        }
        r
    };
    let mut classes: Vec<Classe> = vec![];
    let loc = locaux(ir);
    for (nom, s) in [("connected", Src::Raccordee), ("static", Src::Noyau)] {
        let l: Vec<(&(i64, i64, Src), usize)> = loc.iter().filter(|x| x.2 == s && x.1 > 0 && !ifs.iter().any(|i| i.net == (x.0, x.1))).filter_map(|x| decide(&o.export, x.0, x.1, s).filter(|i| o.export[*i].oui).map(|i| (x, i))).collect();
        if let Some(a) = l.first().map(|x| attributs(&o.export[x.1])) {
            if l.iter().any(|x| attributs(&o.export[x.1]) != a) {
                non("les métriques annoncées diffèrent selon le réseau");
            }
            classes.push((nom, a, l.iter().map(|x| (true, Motif::exact(x.0.0, x.0.1))).collect()));
        }
    }
    if d.bgp.is_some() {
        let (mut l, mut at) = (vec![], None);
        for x in &o.export {
            if x.oui && x.pour(Src::Bgp).is_none_or(|m| !m.is_empty()) {
                if at.is_some_and(|a| a != attributs(x)) {
                    non("les métriques annoncées diffèrent selon le réseau");
                }
                at = Some(attributs(x));
            }
            match x.pour(Src::Bgp) {
                None => {
                    l.push((x.oui, TOUT));
                    break;
                }
                Some(m) => l.extend(m.into_iter().map(|m| (x.oui, m))),
            }
        }
        if let Some(a) = at {
            if l.iter().all(|r| r.0) && l.last().is_some_and(|r| r.1 == TOUT) {
                points.push(point("manual", "OSPF", "Toutes les routes BGP sont annoncées dans OSPF, comme dans la conf lue. Avec une table complète d'Internet, la zone serait saturée : ajouter une route-map."));
            }
            classes.push(("bgp", a, reduire(l)));
        }
    }
    let defaut = decide(&o.export, 0, 0, Src::Noyau).filter(|i| o.export[*i].oui).map(|i| attributs(&o.export[i]));
    if ifs.is_empty() {
        non("aucune interface OSPF utilisable");
    }
    if o.id.is_none() {
        non("« router id » absent");
    }
    if !refus.is_empty() {
        points.push(point("manual", "OSPF", format!("OSPF n'est pas écrit : {}. À refaire à la main.", premiers(&uniq(refus), 12))));
        return None;
    }
    if o.off {
        points.push(point("info", "OSPF", "OSPF est éteint dans la conf lue : il n'est pas écrit."));
        return None;
    }
    for i in ifs.iter().filter(|i| !i.passif && est_tunnel(ir, &i.ifc)) {
        points.push(point("manual", format!("OSPF, tunnel {}", sur(&i.ifc)), format!("{RISQUE}réseaux appris par ce tunnel non connus à l'avance : si le tunnel ou OSPF tombe, leur trafic suit la route par défaut, en clair. Ajouter une route « blackhole » de distance 254 pour chacun.")));
    }
    let mut t = Texte::default();
    if ifs.iter().any(|i| i.auth) {
        t.l(0, "# Authentification presente dans la source : ressaisir la cle sur chaque interface concernee, puis \"set status enable\", puis ajouter son reseau dans \"config network\" :");
        ifs.iter().filter(|i| i.auth).for_each(|i| t.l(0, format!("#   {}/{} area {}", n2ip(i.net.0), i.net.1, n2ip(i.aire))));
    }
    t.l(0, "config router ospf");
    t.l(1, format!("set router-id {}", n2ip(o.id?)));
    for k in ["distance", "distance-intra-area", "distance-inter-area", "distance-external"] {
        t.l(1, format!("set {k} {}", o.dist));
    }
    if o.rfc1583 {
        t.l(1, "set rfc1583-compatible enable");
    }
    if let Some(n) = o.gr {
        t.l(1, "set restart-mode graceful-restart");
        t.l(1, format!("set restart-period {n}"));
    }
    if let Some((m, un, _)) = defaut {
        t.l(1, "set default-information-originate enable");
        t.l(1, format!("set default-information-metric {m}"));
        t.l(1, format!("set default-information-metric-type {}", if un { 1 } else { 2 }));
        points.push(point("verify", "OSPF", "Route par défaut annoncée dans OSPF : vérifier l'adresse de passerelle que reçoivent les voisins."));
    }
    let passives: Vec<String> = ifs.iter().filter(|i| i.passif).map(|i| q(&ir.map_if(&i.ifc))).collect();
    if !passives.is_empty() {
        t.l(1, format!("set passive-interface {}", passives.join(" ")));
    }
    t.l(1, "config area");
    for a in &o.aires {
        t.l(2, format!("edit {}", n2ip(a.id)));
        if a.genre != GenreAire::Normale {
            t.l(3, format!("set type {}", if a.genre == GenreAire::Stub { "stub" } else { "nssa" }));
            t.l(3, format!("set stub-type {}", if a.resume { "summary" } else { "no-summary" }));
            t.l(3, format!("set default-cost {}", a.cout));
        }
        if a.genre == GenreAire::Nssa {
            points.push(point("verify", format!("OSPF, zone {}", n2ip(a.id)), "Zone NSSA : comparer les routes externes reçues avant et après."));
            if a.traducteur {
                t.l(3, "set nssa-translator-role always");
            }
            if let Some((m, un)) = a.defaut_nssa {
                t.l(3, "set nssa-default-information-originate enable");
                t.l(3, format!("set nssa-default-information-originate-metric {m}"));
                t.l(3, format!("set nssa-default-information-originate-metric-type {}", if un { 1 } else { 2 }));
            }
        }
        if !a.plages.is_empty() {
            t.l(3, "config range");
            for (k, (n, l, oui)) in a.plages.iter().enumerate() {
                t.l(4, format!("edit {}", k + 1));
                t.l(5, format!("set prefix {} {}", n2ip(*n), n2ip(len2mask(*l))));
                if !oui {
                    t.l(5, "set advertise disable");
                }
                t.l(4, "next");
            }
            t.l(3, "end");
        }
        t.l(2, "next");
    }
    t.l(1, "end");
    t.l(1, "config ospf-interface");
    for i in &ifs {
        t.l(2, format!("edit {}", q(&tronque(&ir.map_if(&i.ifc), 35))));
        let mut set = |s: String| t.l(3, format!("set {s}"));
        set(format!("interface {}", q(&ir.map_if(&i.ifc))));
        if i.auth {
            set("status disable".into());
        }
        set(format!("network-type {}", i.genre));
        set(format!("cost {}", i.cout.unwrap_or(10)));
        set(format!("priority {}", i.prio));
        set(format!("hello-interval {}", i.hello));
        set(format!("dead-interval {}", i.dead));
        set(format!("retransmit-interval {}", i.retrans));
        set(format!("transmit-delay {}", i.delai));
        if i.bfd {
            set("bfd enable".into());
        }
        t.l(2, "next");
        if i.auth {
            points.push(point("manual", format!("OSPF, interface {}", sur(&i.ifc)), "Écrite éteinte, et son réseau laissé hors d'OSPF : authentification présente, clé à ressaisir. Sans clé, n'importe quel voisin du segment serait accepté."));
        }
    }
    t.l(1, "end");
    t.l(1, "config network");
    // Sans son réseau, une interface ne parle pas OSPF : elle ne peut pas démarrer sans sa clé.
    for (k, i) in ifs.iter().filter(|i| !i.auth).enumerate() {
        t.l(2, format!("edit {}", k + 1));
        t.l(3, format!("set prefix {} {}", n2ip(i.net.0), n2ip(len2mask(i.net.1))));
        t.l(3, format!("set area {}", n2ip(i.aire)));
        t.l(2, "next");
    }
    t.l(1, "end");
    let voisins: Vec<(i64, i64, bool)> = ifs.iter().filter(|i| !i.passif).flat_map(|i| i.voisins.iter().map(|v| (v.0, i.poll, v.1))).collect();
    if !voisins.is_empty() {
        t.l(1, "config neighbor");
        for (k, (ip, poll, elu)) in voisins.iter().enumerate() {
            t.l(2, format!("edit {}", k + 1));
            t.l(3, format!("set ip {}", n2ip(*ip)));
            t.l(3, format!("set poll-interval {poll}"));
            t.l(3, format!("set priority {}", u8::from(*elu)));
            t.l(2, "next");
        }
        t.l(1, "end");
    }
    for (nom, (m, un, tag), l) in classes {
        let map = if l.last().is_some_and(|r| r.1 == TOUT) && l.iter().all(|r| r.0) { None } else {
            let base = format!("BIRD_OSPF_{}", nom.to_uppercase());
            let (n, liste) = (ob.nom(&format!("{base}_MAP")), ob.liste(&base, l));
            ob.maps.push((n.clone(), vec![(true, liste, vec![])]));
            Some(n)
        };
        t.l(1, format!("config redistribute \"{nom}\""));
        t.l(2, "set status enable");
        t.l(2, format!("set metric {m}"));
        t.l(2, format!("set metric-type {}", if un { 1 } else { 2 }));
        if tag > 0 {
            t.l(2, format!("set tag {tag}"));
        }
        if let Some(n) = map {
            t.l(2, format!("set routemap {}", q(&n)));
        }
        t.l(1, "end");
    }
    t.fin();
    points.push(point("verify", "OSPF", format!("Distance {} tirée de la préférence BIRD. Après l'import, contrôler les voisins avec « get router info ospf neighbor » : une « local-in-policy » peut être nécessaire.", o.dist)));
    points.push(point("verify", "OSPF", "Coûts et temporisations écrits en toutes lettres, y compris les défauts de BIRD (coût 10, dead à 4 fois hello) : ils doivent être égaux chez les voisins."));
    Some(t)
}

pub fn ecrire(ir: &Ir, points: &mut Vec<Point>) -> Fichier {
    let d = &ir.dynamique;
    let mut ob = Objets { noms: Nommeur::new(35, false), listes: vec![], maps: vec![], refus: false };
    let mut gardes = vec![];
    let b = d.bgp.as_ref().map(|b| ecrire_bgp(ir, b, &mut ob, points, &mut gardes));
    let o = d.ospf.as_ref().and_then(|o| ecrire_ospf(ir, o, &mut ob, points));
    if ob.refus {
        ob.listes.insert(0, (REFUS.into(), vec![(false, TOUT)]));
    }
    let mut t = Texte::default();
    if !ob.listes.is_empty() {
        t.l(0, "config router prefix-list");
        for (n, l) in &ob.listes {
            t.l(1, format!("edit {}", q(n)));
            t.l(2, "config rule");
            for (k, (oui, m)) in l.iter().enumerate() {
                t.l(3, format!("edit {}", k + 1));
                if !oui {
                    t.l(4, "set action deny");
                }
                t.l(4, if *m == TOUT { "set prefix any".into() } else { format!("set prefix {} {}", n2ip(m.net), n2ip(len2mask(m.len))) });
                // Bornes toujours écrites, sauf pour un préfixe exact ou « tout ».
                if m.est_exact() || *m == TOUT {
                    t.l(4, "unset ge");
                    t.l(4, "unset le");
                } else {
                    t.l(4, format!("set ge {}", m.lo));
                    t.l(4, format!("set le {}", m.hi));
                }
                t.l(3, "next");
            }
            t.l(2, "end");
            t.l(1, "next");
        }
        t.fin();
    }
    if !ob.maps.is_empty() {
        t.l(0, "config router route-map");
        for (n, l) in &ob.maps {
            t.l(1, format!("edit {}", q(n)));
            t.l(2, "config rule");
            for (k, (oui, liste, faire)) in l.iter().enumerate() {
                t.l(3, format!("edit {}", k + 1));
                t.l(4, format!("set action {}", if *oui { "permit" } else { "deny" }));
                t.l(4, format!("set match-ip-address {}", q(liste)));
                for a in faire {
                    match a {
                        Action::Preference(n) => t.l(4, format!("set set-local-preference {n}")),
                        Action::Med(n) => t.l(4, format!("set set-metric {n}")),
                        Action::Prepend(l) => t.l(4, format!("set set-aspath \"{}\"", l.iter().map(i64::to_string).collect::<Vec<_>>().join(" "))),
                        Action::Communautes { vider, l } => {
                            t.l(4, format!("set set-community {}", l.iter().map(|(a, b)| format!("\"{a}:{b}\"")).collect::<Vec<_>>().join(" ")));
                            if !vider {
                                t.l(4, "set set-community-additive enable");
                            }
                        }
                        Action::Origine(o) => t.l(4, format!("set set-origin {o}")),
                        Action::Metrique(..) | Action::Tag(_) => {}
                    }
                }
                t.l(3, "next");
            }
            t.l(2, "end");
            t.l(1, "next");
        }
        t.fin();
    }
    b.into_iter().chain(o).for_each(|x| t.0.extend(x.0));
    // Le reste de l'outil écrit déjà la garde des réseaux de ses propres tunnels.
    let deja: Vec<Iv> = merge(&ir.tunnels.iter().filter(|x| x.actif()).flat_map(|x| x.portes()).collect::<Vec<_>>());
    let gardes: Vec<(i64, i64)> = gardes.into_iter().filter(|&(a, l)| crate::vpn::inter(&deja, &[(a, a + taille(l) - 1)]) != [(a, a + taille(l) - 1)]).collect();
    if !gardes.is_empty() {
        t.l(0, "config router static");
        for (a, l) in gardes {
            t.l(1, "edit 0");
            t.l(2, format!("set dst {} {}", n2ip(a), n2ip(len2mask(l))));
            t.l(2, "set blackhole enable");
            t.l(2, "set distance 254");
            t.l(2, "set comment \"Garde : rien en clair si le tunnel tombe\"");
            t.l(1, "next");
        }
        t.fin();
    }
    points.push(point("verify", "Routage dynamique", "Fichier « fortigate-routage.conf » à importer en dernier. Couper le routage dynamique de l'ancien pare-feu avant : deux équipements avec le même « router-id » se gênent."));
    let texte = if t.0.is_empty() { String::new() } else { t.0.join("\n") + "\n" };
    Fichier { id: "routage", nom: "fortigate-routage.conf", label: "Routage dynamique", texte }
}

//! Écriture d'une conf FortiGate : VIP, NAT source et interfaces déduites.

use crate::modele::*;
use crate::outils::*;

struct Vip {
    nom: String,
    ext: Iv,
    map: Iv,
    /// Port public et port interne.
    ports: Option<(Atom, Atom)>,
    sif: Vec<String>,
    nat: usize,
}
#[derive(Clone)]
struct Pol<'a> {
    r: &'a Regle,
    src: Vec<String>,
    dst: Vec<String>,
    svc: Vec<String>,
    sif: Vec<String>,
    dif: Vec<String>,
    vip: Option<usize>,
    flags: Vec<Marque>,
    nat: Option<String>,
    pool: Option<String>,
    /// Tunnels à servir par une politique à part, sans NAT.
    apart: Vec<String>,
    vide: bool,
    effet: &'static str,
    /// Négation de la source et de la destination.
    neg: (bool, bool),
    /// Copie, avec l'adresse simple, d'une règle qui a aussi sa politique de VIP.
    copie: bool,
}
impl Pol<'_> {
    /// Condition perdue : on garde l'accès ouvert, mais jamais un blocage plus large que l'original.
    fn perdue(&mut self, m: &str) {
        marque(&mut self.flags, "manual", m);
        if self.r.pass {
            marque(&mut self.flags, "manual", "ACCÈS ÉLARGI : la règle reste active sans cette condition.");
            self.effet = "Accès élargi";
        } else {
            self.vide = true;
        }
    }
}

pub(crate) fn q(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}
pub(crate) fn cites(l: &[String]) -> String {
    l.iter().map(|s| q(s)).collect::<Vec<_>>().join(" ")
}
pub(crate) fn commentaire(k: &str, c: &str) -> Option<String> {
    let c = clean(c);
    (!c.is_empty()).then(|| format!("{k} {}", q(&tronque(&c, 250))))
}
/// Une seule ligne `groups` et une seule ligne `users` : la seconde remplacerait la première.
pub(crate) fn condition(l: &[String]) -> Vec<String> {
    ["groups ", "users "].iter().filter_map(|k| {
        let v: Vec<&str> = l.iter().filter_map(|x| x.strip_prefix(k)).collect();
        (!v.is_empty()).then(|| format!("{k}{}", v.join(" ")))
    }).collect()
}
fn plage(v: Iv) -> String {
    if v.0 == v.1 { n2ip(v.0) } else { format!("{}-{}", n2ip(v.0), n2ip(v.1)) }
}
pub(crate) fn bloc(out: &mut Vec<String>, titre: &str, items: Vec<(String, Vec<String>)>) {
    if items.is_empty() {
        return;
    }
    out.push(format!("config {titre}"));
    for (n, l) in items {
        out.push(format!("    edit {n}"));
        out.extend(l.iter().map(|x| format!("        set {x}")));
        out.push("    next".into());
    }
    out.extend(["end".into(), String::new()]);
}
pub(crate) fn def_svc(atoms: &[Atom]) -> Option<Vec<String>> {
    if atoms.iter().all(|a| [6, 17, 132].contains(&a.p)) {
        return Some([(6, "tcp"), (17, "udp"), (132, "sctp")].iter().filter_map(|(p, k)| {
            let l: Vec<String> = atoms.iter().filter(|a| a.p == *p).map(Atom::ports).collect();
            (!l.is_empty()).then(|| format!("{k}-portrange {}", l.join(" ")))
        }).collect());
    }
    match atoms {
        [a] if a.p == 1 => {
            let mut l = vec!["protocol ICMP".to_string()];
            if a.a == a.b {
                l.push(format!("icmptype {}", a.a));
            }
            Some(l)
        }
        [a] => Some(vec!["protocol IP".into(), format!("protocol-number {}", a.p)]),
        _ => None,
    }
}

/// Redirection non convertie : adresses publiées, services et interfaces d'entrée.
type Perdue<'a> = (Cote, Services, &'a [String]);

/// Redirections (DNAT) vers VIP, et celles qui n'ont pas pu être converties.
fn redirections<'a>(ir: &'a Ir, r: &Resolveur, points: &mut Vec<Point>) -> (Vec<Vip>, Vec<Perdue<'a>>) {
    let mut noms = Nommeur::new(79, false);
    let (mut vips, mut perdues) = (vec![], vec![]);
    for (i, n) in ir.nats.iter().enumerate().filter(|(_, n)| n.on) {
        let Some(vers) = &n.to_dst else { continue };
        let lieu = format!("Règle {}", n.id);
        if let Some(y) = ir.nats[..i].iter().find(|y| ir.source.is_empty() && masque(r, y, n)) {
            points.push(point("info", lieu, format!("Redirection jamais atteinte : la règle {} prend avant elle tous ses flux. VIP non écrite.", y.id)));
            continue;
        }
        let (e, t, at) = (r.cote(&n.dst, n.dst_neg), r.un(vers), r.svcs(&n.svc));
        // Port « any » : port inchangé.
        let pt = n.to_dst_port.as_ref().and_then(|p| r.svcs(std::slice::from_ref(p))).map(|v| v.to_vec());
        let vise = |a: &Atom| pt.as_ref().and_then(|l| l.iter().find(|z| z.p == a.p).or(l.first()).copied());
        let refus = if manuel(&n.flags) {
            Some(n.flags.iter().filter(|f| f.sev == "manual").map(|f| f.msg.clone()).collect::<Vec<_>>().join(" "))
        } else if !e.op.is_empty() || e.all || n.dst.iter().any(|x| x == "internet") || n.dst_neg || e.iv.len() != 1 {
            Some("la destination d'origine doit être une adresse unique.".into())
        } else if !t.op.is_empty() || t.iv.len() != 1 || t.iv[0].1 - t.iv[0].0 != e.iv[0].1 - e.iv[0].0 {
            Some("adresses publique et interne de tailles différentes.".into())
        } else if at.as_ref().is_some_and(|l| l.iter().any(|a| !a.avec_ports())) {
            Some("seuls TCP et UDP peuvent être redirigés par port.".into())
        } else if pt.is_some() && at.as_ref().is_none_or(|l| l.iter().any(|a| vise(a).is_none_or(|x| x.b - x.a != a.b - a.a))) {
            Some("les ports publics et internes ne se correspondent pas un pour un.".into())
        } else {
            None
        };
        if let Some(m) = refus {
            points.push(point("manual", lieu, format!("Redirection non convertie : {m}")));
            if e.op.is_empty() && !e.all && !n.dst_neg && !n.dst.iter().any(|x| x == "internet") {
                perdues.push((e, at, n.sif.as_slice()));
            }
            continue;
        }
        if !r.cote(&n.src, n.src_neg).all {
            points.push(point("verify", lieu, "La redirection était limitée à certaines sources ; sur FortiGate cette limite est portée par la politique associée."));
        }
        let base = if n.name.is_empty() { vers } else { &n.name };
        let mut ajoute = |k: usize, a: Option<Atom>| {
            let suffixe = a.map_or(String::new(), |a| format!("_{}_{}", pname(a.p).unwrap_or(""), a.a));
            let ports = a.map(|a| (a, vise(&a).map_or(a, |x| Atom::new(a.p, x.a, x.a + a.b - a.a))));
            vips.push(Vip { nom: noms.get(&format!("{}:{k}", n.id), &format!("VIP_{base}{suffixe}")), ext: e.iv[0], map: t.iv[0], ports, sif: n.sif.clone(), nat: i });
        };
        match &at {
            None => ajoute(0, None),
            Some(l) => l.iter().enumerate().for_each(|(k, a)| ajoute(k, Some(*a))),
        }
    }
    (vips, perdues)
}

/// Stormshield : la première règle de NAT qui correspond l'emporte, une plus bas sur les mêmes flux ne sert jamais.
fn masque(r: &Resolveur, y: &Regle, n: &Regle) -> bool {
    y.on && (y.to_dst.is_some() || y.dif.is_empty()) && if_cov(&y.sif, &n.sif) && r.cote(&y.src, y.src_neg).all
        && covers(&r.cote(&y.dst, y.dst_neg), &r.cote(&n.dst, n.dst_neg)) && s_cov(sl(&r.svcs(&y.svc)), sl(&r.svcs(&n.svc)))
}

/// Interfaces à écrire dans « srcintf-filter », seul réglage qui limite une VIP. Vide : aucune limite écrite.
/// Aucune page de Fortinet ne dit si un lien SD-WAN peut y figurer : pas de limite dans ce cas.
fn filtre<'a>(ir: &Ir, v: &'a Vip) -> &'a [String] {
    let lien = |n: &String| ir.sdwan.plan.as_ref().is_some_and(|p| p.zone(n).is_some());
    if v.sif.iter().any(lien) { &[] } else { &v.sif }
}
/// Une règle vise-t-elle, pour cette adresse, un flux qu'aucune VIP ne prend ? Il lui faut alors aussi une politique ordinaire.
/// `sif` : ses interfaces d'entrée, vide pour toutes. Un blocage doit garder tous ses ports ; pour le reste, seules les interfaces comptent.
fn deborde(vips: &[&Vip], pass: bool, sif: &[String], at: Option<&[Atom]>) -> bool {
    let couvre = |l: Vec<&&Vip>| l.iter().any(|v| v.sif.is_empty()) || (!l.is_empty() && !sif.is_empty() && sif.iter().all(|i| l.iter().any(|v| v.sif.contains(i))));
    if pass {
        return !couvre(vips.iter().collect());
    }
    match at {
        None => !couvre(vips.iter().filter(|v| v.ports.is_none()).collect()),
        Some(l) => l.iter().any(|a| !couvre(vips.iter().filter(|v| s_cov(v.ports.as_ref().map(|p| std::slice::from_ref(&p.0)), Some(&[*a]))).collect())),
    }
}

/// VIP qui se disputent les mêmes flux : FortiGate n'en choisit qu'une, sans regarder la source.
fn conflits(ir: &Ir, r: &Resolveur, vips: &[Vip], points: &mut Vec<Point>) {
    for (k, v) in vips.iter().enumerate() {
        let ports = |v: &Vip| v.ports.map(|p| vec![p.0]);
        if let Some(w) = vips[..k].iter().find(|w| w.nat != v.nat && w.ext.0 <= v.ext.1 && v.ext.0 <= w.ext.1 && if_over(filtre(ir, w), filtre(ir, v)) && s_over(ports(w).as_deref(), ports(v).as_deref())) {
            let n = &ir.nats[w.nat];
            // La première prend ses ports à tout le monde : la seconde ne garde que les autres. Un filtre n'y changerait rien.
            let ports_seuls = r.cote(&n.src, n.src_neg).all && if_cov(filtre(ir, w), filtre(ir, v)) && w.ports.is_some() && !s_cov(ports(w).as_deref(), ports(v).as_deref());
            let remede = if ports_seuls {
                format!("À séparer : limiter « {} » aux ports que « {} » ne prend pas (« portforward », « extport » et « mappedport »).", v.nom, w.nom)
            } else {
                "À séparer, avec « src-filter » pour des sources différentes ou « srcintf-filter » pour des interfaces différentes.".into()
            };
            points.push(point("manual", format!("Règle {}", ir.nats[v.nat].id), format!("{RISQUE}les VIP « {} » et « {} » publient la même adresse et les mêmes ports sur des interfaces communes : FortiGate peut envoyer un flux au mauvais serveur. {remede}", w.nom, v.nom)));
        }
    }
}

/// Tunnels créés qui transportent une partie de ce flux.
fn atteints(ir: &Ir, s: &Cote, d: &Cote) -> Vec<String> {
    ir.tunnels.iter().filter(|t| t.refus.is_empty() && t.liens.iter().any(|l| l.on && !crate::vpn::inter(&s.iv, &l.local).is_empty() && !crate::vpn::inter(&d.iv, &l.portes()).is_empty())).map(|t| t.nom.clone()).collect()
}

/// Tout, sauf les réseaux raccordés au pare-feu.
fn hors_raccordes(ir: &Ir) -> Vec<Iv> {
    invert(&merge(&ir.ifaces.values().flat_map(|i| i.ip.into_iter().chain(i.secondaires.iter().copied())).map(|(a, l)| (net_start(a, l), net_start(a, l) + taille(l) - 1)).collect::<Vec<_>>()))
}

/// Flux des tunnels coupés qu'une autre route, au moins aussi précise que la leur, emmènerait en clair : `(sources, destinations)`.
fn fuites(ir: &Ir) -> Vec<(Vec<Iv>, Vec<Iv>)> {
    let vivants = merge(&ir.tunnels.iter().filter(|t| !t.coupe()).flat_map(|t| t.portes()).collect::<Vec<_>>());
    let libres = crate::vpn::inter(&hors_raccordes(ir), &invert(&vivants));
    ir.tunnels.iter().filter(|t| t.routes.is_none() && t.actif() && t.off() && t.portes() != [(0, MAX)]).filter_map(|t| {
        let portes = t.portes();
        let nets: Vec<(i64, i64)> = portes.iter().flat_map(|v| crate::vpn::reseaux(*v)).collect();
        let autre = t.routee.is_none() && ir.routes.iter().any(|r| r.on && !r.blackhole && r.len > 0 && nets.iter().any(|&(a, m)| r.len >= m && net_start(r.net, m) == a));
        let d = crate::vpn::inter(&portes, &libres);
        (autre && !d.is_empty()).then(|| (t.reseaux(false), d))
    }).collect()
}

/// Une route par défaut reçue par DHCP ou PPPoE (distance 5 sur FortiGate) passe devant celle de la conf lue, ou à égalité.
/// `ifs` : le fichier des interfaces, seul à pouvoir porter « defaultgw disable ».
pub(crate) fn defaut_double(ir: &Ir, ifs: &str, points: &mut Vec<Point>) {
    if ir.sdwan.plan.as_ref().is_some_and(|p| p.defaut) {
        return;
    }
    let coupe = |i: &Iface| ifs.split("\n    edit ").any(|b| b.starts_with(&format!("\"{}\"\n", ir.map_if(&i.name))) && b.contains("set defaultgw disable"));
    let recu = |autre: Option<&String>| -> Vec<String> { ir.ifaces.values().filter(|i| (i.dhcp || i.pppoe.is_some()) && !i.off && !coupe(i) && Some(&i.name) != autre).map(|i| ir.map_if(&i.name)).collect() };
    let remede = "Avant la mise en service : « set defaultgw disable » sur cette interface, ou « set distance » au-dessus de celle de l'autre route.";
    let defauts: Vec<&Route> = ir.routes.iter().filter(|r| r.on && r.len == 0).collect();
    let l = recu(None);
    if let Some(t) = ir.tunnels.iter().find(|t| t.par_defaut()).filter(|_| !l.is_empty()) {
        points.push(point("manual", "Route par défaut", format!("{RISQUE}elle mène au tunnel « {} », mais {} peut en recevoir une autre de l'opérateur (DHCP ou PPPoE) : du trafic peut partir en clair. {remede}", ir.map_if(&t.nom), premiers(&l, 6))));
    } else if defauts.iter().any(|r| r.blackhole) && !l.is_empty() {
        points.push(point("manual", "Route par défaut", format!("{RISQUE}elle est écrite en « blackhole », mais {} peut en recevoir une autre de l'opérateur (DHCP ou PPPoE), qui passe devant. {remede}", premiers(&l, 6))));
    } else if let [r] = defauts.as_slice() {
        if let Some((i, l)) = ir.route_if(r).map(|i| (i.clone(), recu(Some(&i)))).filter(|x| !x.1.is_empty()) {
            points.push(point("manual", "Route par défaut", format!("Elle passe par « {} », mais {} peut en recevoir une autre de l'opérateur (DHCP ou PPPoE), de distance 5 : FortiGate préférerait celle-ci. {remede}", ir.map_if(&i), premiers(&l, 6))));
        }
    }
}

/// Rattache une politique aux tunnels qui portaient ses flux côté Stormshield.
fn par_tunnel<'a>(ir: &Ir, r: &Resolveur, rt: &Routage, mut p: Pol<'a>) -> Vec<Pol<'a>> {
    if ir.tunnels.is_empty() {
        return vec![p];
    }
    let x = p.r;
    let (cs, cd) = (r.cote(&p.src, x.src_neg), r.cote(&p.dst, x.dst_neg));
    let deduits = (rt.deduire(ir, r, &p.src, x.src_neg), rt.deduire(ir, r, &p.dst, x.dst_neg));
    let est = |l: &[String]| !l.is_empty() && l.iter().any(|n| ir.tunnel(n).is_some());
    // L'interface donnée par la règle prime, mais un tunnel non créé ne doit pas être contourné.
    let lies: Vec<String> = [(&p.sif, &deduits.0), (&p.dif, &deduits.1)].iter().flat_map(|(l, d)| if l.is_empty() || !est(l) { (*d).clone() } else { vec![] }).filter(|n| ir.tunnel(n).is_some()).collect();
    // Interface indéductible, mais adresses toutes derrière un tunnel non créé : même risque.
    // Les réseaux raccordés restent joints en direct, même s'ils sont compris dans le distant.
    let raccordes = hors_raccordes(ir);
    let dans = |c: &Cote, d: &[Iv]| {
        let reste = crate::vpn::inter(&c.iv, &raccordes);
        // Un tunnel qui porte tout porte aussi les noms DNS et « internet », dont l'adresse est inconnue ici.
        let nom = !c.op.is_empty() && d == [(0, MAX)];
        !c.missing && (nom || (c.op.is_empty() && !reste.is_empty() && crate::vpn::inter(&reste, d) == reste))
    };
    // Tunnel routé : ses routes « blackhole » suffisent, sauf pour une règle qui ne vise que lui.
    let vise = |c: &Cote, t: &crate::vpn::Tunnel| {
        let portes = t.portes();
        if t.par_route() { !c.missing && c.op.is_empty() && !c.iv.is_empty() && crate::vpn::inter(&c.iv, &portes) == merge(&c.iv) } else { dans(c, &portes) }
    };
    let touche = |c: &Cote, l: &[Iv]| !crate::vpn::inter(&c.iv, l).is_empty();
    let derriere = |t: &&crate::vpn::Tunnel| t.actif() && ((vise(&cd, t) && touche(&cs, &t.reseaux(false))) || (vise(&cs, t) && touche(&cd, &t.reseaux(false))));
    if let Some(t) = lies.iter().filter_map(|n| ir.tunnel(n)).filter(|t| !t.par_route() || vise(&cd, t) || vise(&cs, t)).chain(ir.tunnels.iter().filter(derriere)).find(|t| !t.refus.is_empty()) {
        if x.pass {
            marque(&mut p.flags, "manual", format!("Tunnel IPsec « {} » non créé. La règle reste active, mais son flux est coupé tant que le tunnel n'existe pas.", t.nom));
            p.effet = "Flux coupé";
            // Les routes « blackhole » du tunnel retiennent ce flux, sauf si une route plus précise l'emmène ailleurs.
            let portes = t.portes();
            let autre = ir.routes.iter().any(|r| r.on && r.len > 0 && !crate::vpn::inter(&[(r.net, r.net + taille(r.len) - 1)], &portes).is_empty());
            p.vide |= !t.actif() || portes == [(0, MAX)] || autre || !dans(&cd, &portes);
        } else {
            marque(&mut p.flags, "verify", format!("Le tunnel IPsec « {} » n'a pas pu être créé : blocage gardé, sans interface de tunnel.", t.nom));
        }
    } else if let Some(t) = ir.tunnels.iter().find(|t| t.routes.is_none() && x.pass && t.actif() && t.off() && t.portes() == [(0, MAX)] && (p.sif.is_empty() || !p.sif.iter().all(|n| ir.tunnel(n).is_some())) && dans(&cd, &t.portes()) && touche(&cs, &t.reseaux(false))) {
        // Ce tunnel portait tout, sans route propre : arrêté, son flux suivrait la route par défaut, en clair.
        marque(&mut p.flags, "manual", format!("Tunnel IPsec « {} » écrit arrêté : il portait tout le trafic de cette source. La règle reste active, mais son flux est coupé pour ne pas partir en clair.", t.nom));
        (p.effet, p.vide) = ("Flux coupé", true);
    } else if let Some(n) = lies.iter().find(|n| (!p.sif.is_empty() && deduits.0.contains(n)) || (!p.dif.is_empty() && deduits.1.contains(n))) {
        marque(&mut p.flags, "verify", format!("L'interface de cette règle n'est pas le tunnel « {} », qui porte pourtant ces adresses : à corriger si le flux passe par le tunnel.", n));
    }
    let garde = |l: Vec<String>| l.into_iter().filter(|n| ir.tunnel(n).is_none_or(|t| t.refus.is_empty())).collect::<Vec<_>>();
    if p.sif.is_empty() {
        p.sif = garde(deduits.0);
    }
    if p.dif.is_empty() && p.vip.is_none() {
        p.dif = garde(deduits.1);
        // Le tunnel dépend aussi de la source, pas seulement de la destination. Un tunnel routé ne dépend que des routes.
        let route = |n: &String| ir.tunnel(n).is_some_and(|t| t.par_route());
        if p.dif.iter().any(|n| ir.tunnel(n).is_some() && !route(n)) && cs.op.is_empty() {
            let mut bons = atteints(ir, &cs, &cd);
            bons.retain(|n| !route(n));
            let hors: Vec<String> = p.dif.iter().filter(|n| ir.tunnel(n).is_some() && !route(n) && !bons.contains(n)).cloned().collect();
            if bons.is_empty() {
                marque(&mut p.flags, "verify", "La source ne fait pas partie des réseaux du tunnel IPsec de destination : ce flux ne passera pas.");
            } else if !hors.is_empty() {
                // Un blocage garde aussi le tunnel de la route : il ne doit rien laisser passer par là.
                if x.pass {
                    p.dif.retain(|n| !hors.contains(n));
                }
                p.dif = uniq([std::mem::take(&mut p.dif), bons].concat());
            }
        }
        // « internet » couvre tout ce qui n'est pas interne, donc aussi les sites distants.
        if p.dst.len() == 1 && p.dst[0] == "internet" && !x.dst_neg && !p.vide {
            let sites = atteints(ir, &cs, &Cote::de((0, MAX)));
            if !sites.is_empty() {
                let mut t = Pol { dst: vec!["any".into()], dif: sites, ..p.clone() };
                marque(&mut t.flags, "info", "« internet » couvrait aussi les sites distants : politique ajoutée vers les tunnels IPsec.");
                return vec![t, p];
            }
        }
    }
    vec![p]
}

pub fn ecrire(ir: &Ir, garder: bool) -> Sortie {
    let r = Resolveur::new(ir);
    let rt = Routage::new(ir);
    let mut points = vec![];
    let (vips, perdues) = redirections(ir, &r, &mut points);
    let wans = ir.wans();
    let mixte = |n: &String| ir.ifaces.get(n).is_some_and(|i| i.mixte);
    let inconnus = ir.internes_inconnus();
    let internes: Vec<String> = merge(&ir.internes()).iter().filter_map(|v| ir.addr.values().find(|o| o.genre == Genre::Ip(v.0, v.1)).map(|o| o.name.clone())).collect();
    let mut ports_vip: Carte<Atom> = Carte::new();
    let panos = ir.source == crate::lit_panos::NOM;
    // Stormshield filtre avant le NAT. Pour les autres sources, la lecture a déjà donné à chaque redirection ses propres règles.
    let avant_nat = ir.source.is_empty();
    conflits(ir, &r, &vips, &mut points);
    let prives = merge(&ir.internes());

    // Règles vers politiques
    let mut pol: Vec<Pol> = vec![];
    for x in &ir.rules {
        let at = r.svcs(&x.svc);
        // Interfaces d'entrée de la règle, ou celles derrière ses sources. Vide : toutes.
        let entrees = if x.sif.is_empty() { rt.deduire(ir, &r, &x.src, x.src_neg) } else { x.sif.clone() };
        let touche = |v: &Vip| {
            let e = Cote::de(v.ext);
            // Un blocage large s'écrit « all » avec match-vip, mais FortiGate le compare au port et à l'interface d'après NAT.
            let echappe = |n: &str| avant_nat && !x.pass && match n {
                "any" => (!x.dif.is_empty() && rt.iface(v.ext.0, v.ext.1).is_none_or(|i| x.dif.contains(&i))) || (x.dif.is_empty() && at.is_some() && v.ports.is_some_and(|(e, m)| e.a != m.a)),
                _ => !overlaps(&Cote { iv: prives.clone(), ..Default::default() }, &e),
            };
            x.dst.iter().any(|n| if n == "any" || n == "internet" { echappe(n) } else { covers(&r.un(n), &e) })
                && s_over(sl(&at), v.ports.as_ref().map(|p| std::slice::from_ref(&p.0)))
                && if_over(&entrees, &v.sif)
                && (avant_nat || x.lien == Lien::Vip(ir.nats[v.nat].id.clone()))
        };
        let hits: Vec<usize> = if x.dst_neg || x.vide { vec![] } else { (0..vips.len()).filter(|&i| touche(&vips[i])).collect() };
        // Sans la redirection, l'adresse publiée ne mène plus au serveur.
        let sans_vip = |n: &String| {
            let c = r.un(n);
            n != "any" && n != "internet" && perdues.iter().any(|(e, v, i)| if_over(&x.sif, i) && s_over(sl(&at), sl(v)) && (covers(e, &c) || covers(&c, e)))
        };
        let coupes = x.pass && !x.vide && !x.dst_neg && hits.is_empty() && x.dst.iter().any(sans_vip);
        let base = || Pol { r: x, src: x.src.clone(), dst: x.dst.clone(), svc: x.svc.clone(), sif: x.sif.clone(), dif: x.dif.clone(), vip: None, flags: vec![], nat: None, pool: None, apart: vec![], vide: x.vide, effet: x.effet, neg: (x.src_neg, x.dst_neg), copie: false };
        for &i in &hits {
            let v = &vips[i];
            let mut p = Pol { vip: Some(i), dif: vec![], ..base() };
            // Une VIP ne vaut que pour les interfaces de sa redirection.
            if !if_cov(&v.sif, &entrees) {
                p.sif = if entrees.is_empty() { v.sif.clone() } else { entrees.iter().filter(|n| v.sif.contains(n)).cloned().collect() };
            }
            if let Some((ep, mp)) = v.ports {
                let cle = format!("\u{1}{}", mp.nom());
                if !ports_vip.has(&cle) {
                    ports_vip.set(&cle, mp);
                }
                p.svc = vec![cle];
                if !s_cov(sl(&at), Some(&[ep])) {
                    p.perdue("Le service ne couvre qu'une partie de la redirection.");
                }
            }
            let n = &ir.nats[v.nat];
            let (ns, rs) = (r.cote(&n.src, n.src_neg), r.cote(&x.src, x.src_neg));
            if !covers(&ns, &rs) {
                if !n.src_neg && !x.src_neg && covers(&rs, &ns) {
                    p.src = n.src.clone();
                    marque(&mut p.flags, "verify", "La redirection était limitée à certaines sources : la politique est restreinte à ces sources.");
                } else {
                    p.perdue("Les sources de la règle et de la redirection ne se recouvrent qu'en partie.");
                }
            }
            p.dif.extend(rt.iface(v.map.0, v.map.1));
            pol.push(p);
        }
        // Les adresses publiées ont leur politique VIP ; le reste garde une politique ordinaire, au même rang :
        // autres destinations, interfaces où la VIP ne vaut pas, ports qu'un blocage visait en plus.
        let reste: Vec<String> = x.dst.iter().filter(|n| {
            let siennes: Vec<&Vip> = hits.iter().map(|&i| &vips[i]).filter(|v| ir.addr.get(n).and_then(Addr::ip) == Some(v.ext)).collect();
            siennes.is_empty() || (x.lien == Lien::Libre && deborde(&siennes, x.pass, &entrees, sl(&at)))
        }).cloned().collect();
        if hits.is_empty() || !reste.is_empty() {
            let mut p = Pol { dst: if hits.is_empty() { x.dst.clone() } else { reste }, copie: !hits.is_empty(), ..base() };
            if coupes {
                marque(&mut p.flags, "manual", "La redirection (DNAT) de cette destination n'a pas pu être convertie : le serveur publié n'est plus joignable par cette règle.");
                p.effet = "Flux coupé";
                p.vide = x.dst.iter().all(sans_vip);
            }
            pol.push(p);
        }
    }

    // Interfaces, objets spéciaux et NAT source
    for n in ir.nats.iter().filter(|n| n.on && n.to_dst.is_none() && manuel(&n.flags)) {
        points.push(point("manual", format!("Règle {}", n.id), format!("NAT non repris : {}", n.flags.iter().filter(|f| f.sev == "manual").map(|f| f.msg.clone()).collect::<Vec<_>>().join(" "))));
    }
    let pol = pol.into_iter().flat_map(|p| par_tunnel(ir, &r, &rt, p)).collect::<Vec<_>>();
    let mut pol = pol;
    let nats: Vec<_> = ir.nats.iter().filter(|n| n.on && !manuel(&n.flags)).map(|n| (n, r.cote(&n.src, n.src_neg), r.cote(&n.dst, n.dst_neg), r.svcs(&n.svc))).collect();
    // Un tunnel non créé n'est pas une interface de la cible.
    let creees = |l: Vec<String>| l.into_iter().filter(|n| ir.tunnel(n).is_none_or(|t| t.refus.is_empty())).collect::<Vec<_>>();
    let mut noms_pool = Nommeur::new(35, false);
    let mut pools: Carte<(String, Iv)> = Carte::new();
    let sans_adresse = ir.sans_adresse();
    for p in pol.iter_mut() {
        let x = p.r;
        // Dans le doute, un blocage écrit sans interface le reste : sur la mauvaise interface, il ne jouerait pas.
        let sur = |noms: &[String]| x.pass || !rt.doute(&r, noms, &sans_adresse);
        if p.sif.is_empty() && sur(&p.src) {
            p.sif = creees(rt.deduire(ir, &r, &p.src, x.src_neg));
        } else if let (true, Some(i)) = (p.sif.is_empty(), p.vip) {
            // Une VIP ne vaut que pour ses interfaces : une politique plus large serait refusée à l'import.
            p.sif = vips[i].sif.clone();
        }
        if p.dif.is_empty() && p.vip.is_none() && sur(&p.dst) {
            p.dif = creees(rt.deduire(ir, &r, &p.dst, x.dst_neg));
            // La sortie elle-même sans adresse (WAN) ne fait douter de rien.
            let autres: Vec<String> = sans_adresse.iter().filter(|n| !p.dif.contains(n)).take(6).map(|n| format!("« {n} »")).collect();
            if x.pass && !p.dif.is_empty() && !autres.is_empty() && rt.doute(&r, &p.dst, &[]) && !p.dif.iter().any(|n| ir.tunnel(n).is_some()) {
                marque(&mut p.flags, "verify", format!("Sortie « {} » déduite de la route par défaut, mais l'adresse de {} est inconnue. Si la destination est derrière, le flux est coupé : donner son adresse dans le tableau des interfaces, puis convertir à nouveau.", p.dif.join(", "), autres.join(", ")));
            }
        }
        for (l, i, neg, nom) in [(&mut p.src, &p.sif, &mut p.neg.0, "source"), (&mut p.dst, &p.dif, &mut p.neg.1, "destination")] {
            if !l.iter().any(|n| n == "internet") {
                continue;
            }
            if l.len() == 1 && !*neg && wans.is_empty() && x.pass {
                // Interface WAN inconnue : ne pas couper le flux, mais le dire.
                *l = vec!["any".into()];
                p.effet = "Accès élargi";
                marque(&mut p.flags, "manual", format!("ACCÈS ÉLARGI : « internet » en {nom} devient « all », réseaux internes compris, car aucune interface WAN n'est connue. Cocher WAN dans le tableau des interfaces, puis convertir à nouveau."));
                continue;
            }
            if l.len() > 1 || *neg || wans.is_empty() || i.is_empty() || !i.iter().all(|n| wans.contains(n)) || (internes.is_empty() && i.iter().any(mixte)) {
                marque(&mut p.flags, "manual", format!("« internet » en {nom} : indiquer l'interface WAN dans le tableau des interfaces."));
                if x.pass {
                    marque(&mut p.flags, "manual", format!("ACCÈS ÉLARGI : {nom} en « any », faute de traduction. À restreindre."));
                    (*l, *neg, p.effet) = (vec!["any".into()], false, "Accès élargi");
                } else {
                    p.vide = true;
                }
            } else if i.iter().any(mixte) {
                // « all » ouvrirait aussi les machines internes branchées sur ce pont.
                (*l, *neg) = (internes.clone(), true);
                marque(&mut p.flags, "verify", format!("« internet » en {nom} passe par un pont qui a aussi des ports internes ({}) : traduit par « tout sauf les réseaux internes ».", i.join(", ")));
                // Les autres interfaces au réseau inconnu restent fermées : la politique ne vaut que pour ce pont.
                let flous: Vec<String> = i.iter().filter(|n| mixte(n) && inconnus.contains(n)).cloned().collect();
                if !flous.is_empty() {
                    let m = format!("le réseau interne du pont {} n'est pas connu", flous.join(", "));
                    if x.pass {
                        p.effet = "Accès élargi";
                        marque(&mut p.flags, "manual", format!("ACCÈS ÉLARGI : {m}, et « internet » en {nom} l'ouvre aussi. À restreindre, ou donner l'adresse du pont dans le tableau des interfaces, puis convertir à nouveau."));
                    } else {
                        marque(&mut p.flags, "verify", format!("Pour ce blocage, {m} : la règle le bloque aussi."));
                    }
                }
            } else {
                *l = vec!["any".into()];
                marque(&mut p.flags, "info", format!("« internet » en {nom} traduit par « all » limité à l'interface WAN."));
            }
        }
        for (vide, nom) in [(p.sif.is_empty(), "source"), (p.dif.is_empty() && p.vip.is_none(), "destination")] {
            if vide {
                marque(&mut p.flags, "info", format!("Interface de {nom} non précisée dans la conf et non déduite : « any »."));
            }
        }
        if p.vip.is_none() && !p.dst.is_empty() && p.dst.iter().all(|n| n == "Firewall_all" || ir.addr.get(n).is_some_and(|o| o.fw)) {
            // Copie d'une règle dont la redirection est bien écrite : il ne manque que l'accès au pare-feu, à signaler sans plus.
            let sev = if p.copie && x.pass { "verify" } else { "manual" };
            marque(&mut p.flags, sev, "Trafic vers le pare-feu lui-même : à régler avec allowaccess ou une local-in-policy, pas une politique.");
        }
        if !x.pass {
            continue;
        }
        let svc = r.svcs(&x.svc);
        // Palo Alto : la lecture a déjà donné à chaque redirection ses propres règles.
        if !panos && p.vip.is_none() && !p.vide && (p.neg.1 || p.dst.iter().any(|n| n == "any")) && vips.iter().any(|v| if_over(&v.sif, &p.sif) && s_over(sl(&svc), v.ports.as_ref().map(|z| std::slice::from_ref(&z.0)))) {
            marque(&mut p.flags, "verify", "Cette règle large autorisait aussi l'accès aux serveurs publiés ; sur FortiGate, « all » ne couvre pas les VIP : ajouter une politique dédiée si c'est voulu.");
        }
        if let Some(i) = p.vip {
            p.nat = ir.nats[vips[i].nat].to_src.clone();
        } else if let Lien::Source(n) = &x.lien {
            p.nat = n.as_ref().and_then(|n| ir.nats.iter().find(|z| z.id == *n)).and_then(|n| n.to_src.clone());
            // Un tunnel routé reçoit le trafic déjà traduit, comme à l'origine.
            let vises: Vec<String> = p.dif.iter().filter(|d| ir.tunnel(d).is_some()).cloned().collect();
            match &p.nat {
                Some(n) if !vises.is_empty() && !n.starts_with('@') => marque(&mut p.flags, "verify", "NAT source gardé vers le tunnel IPsec, comme à l'origine : vérifier que l'adresse traduite fait partie des réseaux du tunnel."),
                Some(_) if !vises.is_empty() => {
                    marque(&mut p.flags, "manual", "NAT source vers un tunnel IPsec, avec une adresse inconnue : non appliqué au trafic du tunnel. Créer un pool avec la bonne adresse.");
                    if vises.len() == p.dif.len() {
                        p.nat = None;
                    } else {
                        p.dif.retain(|d| !vises.contains(d));
                        p.apart = vises;
                    }
                }
                _ => {}
            }
        } else {
            let (ps, pd) = (r.cote(&p.src, p.neg.0), r.cote(&p.dst, p.neg.1));
            let (mut partiel, mut avant_vpn) = (false, false);
            for (n, ns, nd, nv) in &nats {
                if n.to_dst.is_some() || !if_over(&n.sif, &p.sif) || !if_over(&n.dif, &p.dif) || !s_over(sl(nv), sl(&svc)) || !overlaps(ns, &ps) || !overlaps(nd, &pd) {
                    continue;
                }
                let vers_wan = n.dst.first().is_some_and(|d| d == "internet") && !p.dif.is_empty() && p.dif.iter().all(|i| wans.contains(i));
                let complet = covers(ns, &ps) && (covers(nd, &pd) || vers_wan) && s_cov(sl(nv), sl(&svc)) && if_cov(&n.sif, &p.sif) && if_cov(&n.dif, &p.dif);
                if n.keep {
                    if complet {
                        break;
                    }
                    partiel = true;
                    continue;
                }
                p.nat = n.to_src.clone();
                avant_vpn = n.avant_vpn;
                partiel |= !complet;
                break;
            }
            if partiel {
                marque(&mut p.flags, "verify", if p.nat.is_some() { "Le NAT ne concernait qu'une partie de ce flux ; ici il s'applique à toute la politique." } else { "Une exception de NAT recouvre partiellement cette politique." });
            }
            if p.nat.is_some() {
                let vises: Vec<String> = if p.dif.is_empty() { atteints(ir, &ps, &pd) } else { p.dif.iter().filter(|d| ir.tunnel(d).is_some()).cloned().collect() };
                if !vises.is_empty() && avant_vpn {
                    marque(&mut p.flags, "verify", "NAT avant chiffrement (beforevpn) gardé vers le tunnel IPsec : vérifier que l'adresse traduite fait partie des réseaux du tunnel.");
                } else if !vises.is_empty() {
                    // Une adresse traduite ne correspondrait plus aux réseaux du tunnel.
                    marque(&mut p.flags, "verify", "Le NAT n'est pas appliqué au trafic du tunnel IPsec, faute de « beforevpn=on » dans la conf lue.");
                    if !p.dif.is_empty() && p.dif.iter().all(|d| vises.contains(d)) {
                        p.nat = None;
                    } else {
                        p.dif.retain(|d| !vises.contains(d));
                        p.apart = vises;
                    }
                }
            }
            if let Some(i) = p.nat.as_ref().and_then(|n| n.strip_prefix("@if:")) {
                if !p.dif.is_empty() && !p.dif.iter().any(|d| d == i) {
                    marque(&mut p.flags, "verify", "L'interface de NAT diffère de l'interface de sortie.");
                }
            }
        }
        if let Some(n) = p.nat.clone().filter(|n| !n.starts_with('@')) {
            let o = r.un(&n);
            if o.iv.len() == 1 && o.op.is_empty() {
                if !pools.has(&n) {
                    pools.set(&n, (noms_pool.get(&n, &format!("POOL_{n}")), o.iv[0]));
                }
                p.pool = pools.get(&n).map(|x| x.0.clone());
            } else {
                marque(&mut p.flags, "manual", format!("Adresse de NAT « {n} » non résolue."));
            }
        }
    }

    // La politique du tunnel, sans NAT, passe avant celle dont elle est tirée.
    let pol: Vec<Pol> = pol.into_iter().flat_map(|p| {
        let t = (!p.apart.is_empty()).then(|| Pol { dif: p.apart.clone(), nat: None, pool: None, apart: vec![], ..p.clone() });
        t.into_iter().chain([p])
    }).collect();

    // Écriture
    let (mut ua, us) = utilises(ir, garder);
    pol.iter().flat_map(|p| p.src.iter().chain(&p.dst)).filter(|n| internes.contains(n)).for_each(|n| {
        ua.add(n);
    });
    let (mut na, mut ns, mut nr) = (Nommeur::new(79, false), Nommeur::new(79, false), Nommeur::new(35, false));
    let (mut place, mut place_s) = (false, false);
    fn a_nom(na: &mut Nommeur, n: &str) -> String {
        if n == "any" { "all".into() } else { na.get(n, n) }
    }
    let s_nom = |ns: &mut Nommeur, n: &str| if n == "any" { "ALL".to_string() } else { ns.get(n, n.strip_prefix('\u{1}').unwrap_or(n)) };
    let svc_ok = |n: &str| ir.svc.get(n).is_some_and(|s| !s.vide());
    let svc_defini = |n: &str| ir.svc.get(n).is_some_and(|s| s.atoms.as_ref().is_some_and(|a| !a.is_empty()));

    let mut adresses: Vec<(String, Vec<String>)> = vec![];
    for o in ua.iter().filter_map(|n| ir.addr.get(n)) {
        let n = &o.name;
        let mut l = match &o.genre {
            Genre::Bad(_) => continue,
            Genre::Fqdn(f) => vec!["type fqdn".into(), format!("fqdn {}", q(f))],
            Genre::Ip(a, b) => match span_len(*a, *b) {
                Some(l) => vec![format!("subnet {} {}", n2ip(*a), n2ip(len2mask(l)))],
                None => vec!["type iprange".into(), format!("start-ip {}", n2ip(*a)), format!("end-ip {}", n2ip(*b))],
            },
        };
        l.extend(commentaire("comment", &o.comment));
        adresses.push((q(&a_nom(&mut na, n)), l));
    }
    let groupes: Vec<(String, Vec<String>)> = topo(&ir.agrp, &ua).into_iter().map(|n| {
        let tous = uniq(ir.agrp.get(&n).unwrap().members.clone());
        let m: Vec<String> = tous.iter().filter(|x| ir.ok_a(x)).cloned().collect();
        if m.len() < tous.len() || m.is_empty() {
            points.push(point("verify", format!("Groupe {n}"), "Des membres non convertibles ont été retirés."));
        }
        place |= m.is_empty();
        (n, m)
    }).collect();

    // Un lien SD-WAN ne se cite pas dans une politique : sa zone le remplace.
    let zone = |n: &str| ir.sdwan.plan.as_ref().and_then(|p| p.zone(n));
    let mut trace = vec![];
    let mut politiques = vec![];
    for (k, p) in pol.iter().enumerate() {
        let x = p.r;
        let mut fl = x.flags.clone();
        fl.extend(p.flags.iter().cloned());
        if p.vide {
            marque(&mut fl, "manual", VIDE);
        }
        let man = manuel(&fl);
        let mut services: Vec<String> = uniq(p.svc.iter().filter(|n| *n == "any" || n.starts_with('\u{1}') || ir.sgrp.has(n) || svc_ok(n)).map(|n| {
            if ir.svc.get(n).is_some_and(|s| s.atoms.is_none()) { "ALL".into() } else { s_nom(&mut ns, n) }
        }).collect::<Vec<_>>());
        if services.is_empty() {
            place_s = true;
            services.push(PLACE_S.into());
        }
        let mut cible = |na: &mut Nommeur, l: &[String]| {
            let mut o = uniq(l.iter().filter(|n| *n == "any" || ir.ok_a(n)).map(|n| a_nom(na, n)).collect::<Vec<_>>());
            if o.is_empty() {
                place = true;
                o.push(PLACE_A.into());
            }
            cites(&o)
        };
        let ifs = |l: &[String]| if l.is_empty() { "\"any\"".into() } else { cites(&uniq(l.iter().map(|n| zone(n).map_or_else(|| ir.map_if(n), |z| z.0.to_string())))) };
        let voulu = [x.name.clone(), tronque(&clean(&x.comment), 28)].into_iter().find(|s| !s.is_empty()).unwrap_or(format!("Regle_{}", x.id));
        let mut l = vec![
            format!("name {}", q(&nr.get(&format!("p{k}"), &voulu))),
            format!("srcintf {}", ifs(&p.sif)),
            format!("dstintf {}", ifs(&p.dif)),
            format!("action {}", if x.pass { "accept" } else { "deny" }),
            format!("srcaddr {}", cible(&mut na, &p.src)),
            format!("dstaddr {}", match p.vip.filter(|_| !p.vide) {
                _ if p.vide => cible(&mut na, &[]), Some(i) => q(&vips[i].nom), None => cible(&mut na, &p.dst) }),
            "schedule \"always\"".into(),
            format!("service {}", cites(&services)),
        ];
        let mut si = |c: bool, t: &str| if c { l.push(t.into()) };
        for c in x.qui.iter().flat_map(|q| condition(&q.cible)) {
            si(true, &c);
        }
        si(p.neg.0, "srcaddr-negate enable");
        si(p.neg.1 && !p.vide, "dstaddr-negate enable");
        si(x.log, "logtraffic all");
        si(x.pass && !x.log, "logtraffic utm");
        si(x.reset, "send-deny-packet enable");
        si(!x.pass && p.vip.is_none(), "match-vip enable");
        si(p.nat.is_some(), "nat enable");
        if let Some(n) = &p.pool {
            l.extend(["ippool enable".into(), format!("poolname {}", q(n))]);
        }
        if !x.on {
            l.push("status disable".into());
        }
        let com = if x.comment.is_empty() { String::new() } else { format!(" - {}", x.comment) };
        l.extend(commentaire("comments", &format!("{}{} regle {}{com}", if man { "[A VERIFIER] " } else { "" }, if ir.source.is_empty() { "SNS" } else { ir.source }, x.id)));
        politiques.push(((k + 1).to_string(), l));
        trace.push(Trace { de: x.id.clone(), nom: x.name.clone(), on: x.on, vers: format!("Politique {}", k + 1), flags: fl, off: man, pass: x.pass, effet: if p.vide { sans_effet(x.pass) } else if p.effet.is_empty() { "À compléter" } else { p.effet }, flux: Trace::flux(x) });
    }

    // Blocage en tête, sans décaler les numéros annoncés dans le rapport.
    for (i, (s, d)) in fuites(ir).into_iter().enumerate().rev() {
        let mut noms = |na: &mut Nommeur, l: Vec<Iv>, c: &str| {
            if l.is_empty() || l == [(0, MAX)] {
                return "\"all\"".to_string();
            }
            cites(&l.into_iter().enumerate().map(|(k, (a, b))| {
                let n = na.get(&format!("\u{1}{c}{i}:{k}"), &format!("TUN_COUPE_{c}_{}_{}", i + 1, k + 1));
                adresses.push((q(&n), vec!["type iprange".into(), format!("start-ip {}", n2ip(a)), format!("end-ip {}", n2ip(b))]));
                n
            }).collect::<Vec<_>>())
        };
        let (s, d) = (noms(&mut na, s, "SRC"), noms(&mut na, d, "DST"));
        let id = politiques.len() + 1;
        politiques.insert(0, (id.to_string(), vec![
            format!("name {}", q(&nr.get(&format!("coupe{i}"), "Tunnel IPsec coupe"))), "srcintf \"any\"".into(), "dstintf \"any\"".into(), "action deny".into(),
            format!("srcaddr {s}"), format!("dstaddr {d}"), "schedule \"always\"".into(), "service \"ALL\"".into(), "logtraffic all".into(),
            "comments \"[A VERIFIER] A retirer une fois le tunnel IPsec actif\"".into(),
        ]));
        points.push(point("verify", "Tunnels IPsec", format!("Politique {id} ajoutée en tête : elle bloque les réseaux d'un tunnel non créé ou arrêté, qu'une autre route enverrait en clair. La retirer une fois ce tunnel actif.")));
    }

    let defs: Vec<_> = us.iter().filter(|n| svc_defini(n)).map(|n| {
        let s = ir.svc.get(n).unwrap();
        (n, def_svc(s.atoms.as_ref().unwrap()), &s.comment)
    }).collect();
    for (n, _, _) in defs.iter().filter(|d| d.1.is_none()) {
        points.push(point("manual", format!("Service {n}"), "Mélange de protocoles à recréer en groupe."));
    }
    if place {
        adresses.push((q(PLACE_A), vec!["subnet 192.0.2.1 255.255.255.255".into(), "comment \"Objet provisoire : a remplacer\"".into()]));
    }
    let mut out = vec![];
    bloc(&mut out, "firewall address", adresses);
    let g = groupes.iter().map(|(n, m)| {
        let nom = q(&a_nom(&mut na, n));
        let l = if m.is_empty() { q(PLACE_A) } else { cites(&m.iter().map(|x| a_nom(&mut na, x)).collect::<Vec<_>>()) };
        (nom, [format!("member {l}")].into_iter().chain(commentaire("comment", &ir.agrp.get(n).unwrap().comment)).collect())
    }).collect();
    bloc(&mut out, "firewall addrgrp", g);
    let mut s: Vec<(String, Vec<String>)> = vec![];
    for (n, d, c) in defs {
        if let Some(mut d) = d {
            d.extend(commentaire("comment", c));
            s.push((q(&s_nom(&mut ns, n)), d));
        }
    }
    for (n, a) in ports_vip.iter() {
        s.push((q(&s_nom(&mut ns, n)), def_svc(&[*a]).unwrap()));
    }
    if place_s {
        s.push((q(PLACE_S), vec!["tcp-portrange 1".into(), "comment \"Service provisoire : a remplacer\"".into()]));
    }
    bloc(&mut out, "firewall service custom", s);
    let g = topo(&ir.sgrp, &us).iter().map(|n| {
        let m = uniq(ir.sgrp.get(n).unwrap().members.iter().filter(|x| ir.sgrp.has(x) || svc_defini(x)).cloned());
        let nom = q(&s_nom(&mut ns, n));
        (nom, m.iter().map(|x| s_nom(&mut ns, x)).collect::<Vec<_>>())
    }).filter(|x| !x.1.is_empty()).map(|(n, m)| (n, vec![format!("member {}", cites(&m))])).collect();
    bloc(&mut out, "firewall service group", g);
    bloc(&mut out, "firewall ippool", pools.values().map(|(n, v)| (q(n), vec![format!("startip {}", n2ip(v.0)), format!("endip {}", n2ip(v.1))])).collect());
    out.extend(crate::sdwan::ecrire_fgt(ir, |n| a_nom(&mut na, n)));
    let mut liens_vip: Vec<String> = vec![];
    bloc(&mut out, "firewall vip", vips.iter().map(|v| {
        let limite = filtre(ir, v);
        if limite.len() < v.sif.len() {
            liens_vip.push(v.nom.clone());
        }
        let ext = if let [i] = limite { q(&ir.map_if(i)) } else { "\"any\"".into() };
        let mut l = vec![format!("extip {}", plage(v.ext)), format!("mappedip {}", q(&plage(v.map))), format!("extintf {ext}")];
        // extintf ne limite pas la VIP : srcintf-filter le fait.
        if !limite.is_empty() {
            l.push(format!("srcintf-filter {}", cites(&limite.iter().map(|i| ir.map_if(i)).collect::<Vec<_>>())));
        }
        if let Some((e, m)) = v.ports {
            l.extend(["portforward enable".into(), format!("protocol {}", pname(e.p).unwrap_or("")), format!("extport {}", e.ports()), format!("mappedport {}", m.ports())]);
        }
        (q(&v.nom), l)
    }).collect());
    bloc(&mut out, "firewall policy", politiques);
    if !liens_vip.is_empty() {
        points.push(point("verify", "SD-WAN", format!("VIP écrites sur toutes les interfaces, car un lien SD-WAN ne s'y cite pas de façon documentée : {}. Les politiques gardent la limite à la zone du lien.", premiers(&liens_vip, 12))));
    }

    let mut routes = vec![];
    // « edit 0 » : numéro libre, pour ne pas écraser les routes des tunnels.
    let mut l = ir.routes.iter().filter(|x| x.len == 0 || x.gw.is_some() || !x.ifc.is_empty() || x.blackhole).filter(|x| {
        // La route par défaut passe par les zones SD-WAN.
        let defaut = x.on && x.len == 0 && ir.sdwan.plan.as_ref().is_some_and(|p| p.defaut);
        if let Some((z, g)) = ir.route_if(x).filter(|_| !defaut).and_then(|i| zone(&i)) {
            if x.gw.is_some_and(|a| a != 0 && Some(a) != g) {
                let plan = ir.sdwan.plan.as_ref();
                let couvre = |net: i64, len: i64| len < x.len && net_start(net, len) == net_start(x.net, len);
                let ouverte = x.on && (plan.is_some_and(|p| p.defaut || p.routes.iter().any(|r| couvre(r.0.net, r.0.len))) || ir.routes.iter().any(|r| r.on && !r.blackhole && couvre(r.net, r.len)));
                points.push(point("manual", format!("Route {}/{}", n2ip(x.net), x.len), format!("{}Passerelle {} différente de celle du lien SD-WAN « {z} » : non reprise.{}", if ouverte { RISQUE } else { "" }, x.gw.map_or(String::new(), n2ip), if ouverte { " Ce trafic suivrait une route plus large, par une autre passerelle. Le bloquer, ou refaire cette route avant la mise en service." } else { "" })));
                return false;
            }
        }
        !defaut
    }).collect::<Vec<_>>().into_iter().map(|x| {
        let i = ir.route_if(x);
        if i.is_none() && !x.blackhole {
            points.push(point("verify", format!("Route {}/{}", n2ip(x.net), x.len), "Interface de sortie inconnue : compléter « device »."));
        }
        let mut l = vec![format!("dst {} {}", n2ip(x.net), n2ip(len2mask(x.len)))];
        if x.blackhole {
            l.push("blackhole enable".into());
        } else {
            match i.as_deref().and_then(zone) {
                Some((z, _)) => l.push(format!("sdwan-zone {}", q(z))),
                None => {
                    l.extend(x.gw.filter(|&g| g != 0).map(|g| format!("gateway {}", n2ip(g))));
                    l.extend(i.map(|i| format!("device {}", q(&ir.map_if(&i)))));
                }
            }
        }
        if !x.on {
            l.push("status disable".into());
        }
        l.extend(commentaire("comment", &x.comment));
        ("0".to_string(), l)
    }).collect::<Vec<_>>();
    if let Some(p) = &ir.sdwan.plan {
        let vers = |net: &str, z: &[String], c: &str| ("0".to_string(), [format!("dst {net}"), format!("sdwan-zone {}", cites(z)), "distance 1".into()].into_iter().chain(commentaire("comment", c)).collect::<Vec<_>>());
        if p.defaut {
            l.insert(0, vers("0.0.0.0 0.0.0.0", &p.zones(), "SD-WAN"));
        }
        l.extend(p.routes.iter().map(|(r, z)| vers(&format!("{} {}", n2ip(r.net), n2ip(len2mask(r.len))), z, &r.comment)));
    }
    bloc(&mut routes, "router static", l);
    Sortie {
        fichiers: vec![
            Fichier { id: "conf", nom: "fortigate-regles.conf", label: "Objets et règles", texte: out.join("\n") },
            Fichier { id: "routes", nom: "fortigate-routes.conf", label: "Routes", texte: routes.join("\n") },
        ],
        trace,
        renommes: na.map.iter().chain(ns.map.iter()).filter(|(a, b)| a != b && !a.starts_with('\u{1}')).map(|(a, b)| (a.clone(), b.clone())).collect(),
        points,
        noms: Noms { addr: na, svc: ns, regles: nr },
    }
}

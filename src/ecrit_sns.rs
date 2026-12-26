//! Écriture d'une conf Stormshield : commandes CLI et CSV d'objets.

use crate::modele::*;
use crate::outils::*;
use std::collections::{HashMap, HashSet};

fn q(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| est_mot(c) || matches!(c, '.' | '-' | ',' | '!' | ':')) { s.into() } else { format!("\"{}\"", clean(s)) }
}
fn com(s: &str) -> String {
    format!("\"{}\"", tronque(&clean(s), 200))
}

/// Une règle Stormshield par famille de protocole.
#[derive(Clone, Default)]
struct Famille {
    ipproto: Option<String>,
    port: Option<String>,
    icmp: Option<i64>,
}
impl Famille {
    fn proto(&self) -> String {
        let mut s = self.ipproto.as_ref().map_or(String::new(), |p| format!(" ipproto={p}"));
        if let Some(t) = self.icmp {
            s += &format!(" icmptype={t}");
        }
        s
    }
}

/// Un objet service Stormshield = un port ou une plage. Au-delà, on crée un groupe.
struct Services<'a> {
    ir: &'a Ir,
    noms: Nommeur,
    /// Ports de chaque service source.
    parts: HashMap<String, Vec<String>>,
    faits: HashMap<String, String>,
    groupes: HashMap<String, String>,
    protos: HashMap<i64, String>,
    cli: Vec<String>,
    csv: Vec<String>,
}
fn complet(a: &Atom) -> bool {
    a.avec_ports() && a.a <= 1 && a.b >= 65535
}
impl Services<'_> {
    fn port(&mut self, voulu: &str, a: Atom, c: &str) -> String {
        let k = format!("@{}:{}-{}", a.p, a.a, a.b);
        if let Some(n) = self.faits.get(&k) {
            return n.clone();
        }
        let n = self.noms.get(&k, voulu);
        let fin = if a.b > a.a { a.b.to_string() } else { String::new() };
        let to = if fin.is_empty() { String::new() } else { format!("toport={fin} ") };
        let p = pname(a.p).unwrap_or("");
        self.cli.push(format!("CONFIG OBJECT SERVICE NEW name={n} port={} {to}proto={p} comment={}", a.a, com(c)));
        self.csv.push(format!("service,{n},{p},{},{fin},{}", a.a, com(c)));
        self.faits.insert(k, n.clone());
        n
    }
    fn groupe(&mut self, nom: &str, membres: &[String], c: &str) -> String {
        if let Some(n) = self.groupes.get(nom) {
            return n.clone();
        }
        let n = self.noms.get(&format!("g:{nom}"), nom);
        self.cli.push(format!("CONFIG OBJECT SERVICEGROUP NEW name={n} comment={}", com(c)));
        self.cli.extend(membres.iter().map(|x| format!("CONFIG OBJECT SERVICEGROUP ADDTO group={n} node={x}")));
        self.csv.push(format!("servicegroup,{n},\"{}\",{}", membres.join(","), com(c)));
        self.groupes.insert(nom.into(), n.clone());
        n
    }
    fn protocole(&mut self, p: i64) -> String {
        if let Some(n) = self.protos.get(&p) {
            return n.clone();
        }
        let n = self.noms.get(&format!("proto{p}"), &format!("proto_{p}"));
        self.cli.push(format!("CONFIG OBJECT PROTOCOL NEW name={n} protonumber={p}"));
        self.protos.insert(p, n.clone());
        n
    }
    fn declarer(&mut self, n: &str) {
        let Some(s) = self.ir.svc.get(n) else { return };
        let Some(atoms) = &s.atoms else { return };
        let t: Vec<Atom> = atoms.iter().filter(|a| a.avec_ports() && !complet(a)).copied().collect();
        let l = t.iter().map(|a| {
            let voulu = if t.len() == 1 { n.to_string() } else { format!("{n}_{}_{}{}", pname(a.p).unwrap_or(""), a.a, if a.b > a.a { format!("-{}", a.b) } else { String::new() }) };
            self.port(&voulu, *a, &s.comment)
        }).collect();
        self.parts.insert(n.into(), l);
    }
    fn feuilles(ir: &Ir, n: &str, vus: &mut HashSet<String>, o: &mut Vec<String>) {
        match ir.sgrp.get(n) {
            Some(g) => {
                if vus.insert(n.into()) {
                    g.members.iter().for_each(|m| Self::feuilles(ir, m, vus, o));
                }
            }
            None if ir.svc.has(n) => o.push(n.into()),
            None => {}
        }
    }
    fn familles(&mut self, r: &Resolveur, svc: &[String]) -> Vec<Famille> {
        if r.svcs(svc).is_none() {
            return vec![Famille::default()];
        }
        let (mut ports, mut o, mut vus) = (vec![], vec![], HashSet::new());
        let ir = self.ir;
        for n in svc {
            let mut l = vec![];
            Self::feuilles(ir, n, &mut HashSet::new(), &mut l);
            let pp = uniq(l.iter().flat_map(|x| self.parts.get(x).cloned().unwrap_or_default()));
            if pp.len() > 1 {
                let c = ir.sgrp.get(n).map(|g| &g.comment).or(ir.svc.get(n).map(|s| &s.comment)).map_or("", String::as_str);
                ports.push(self.groupe(n, &pp, c));
            } else {
                ports.extend(pp);
            }
            for a in l.iter().filter_map(|x| ir.svc.get(x)?.atoms.as_ref()).flatten() {
                if (a.avec_ports() && !complet(a)) || !vus.insert((a.p, a.a, a.b)) {
                    continue;
                }
                o.push(if a.p == 1 {
                    Famille { ipproto: Some("icmp".into()), icmp: (a.a == a.b).then_some(a.a), port: None }
                } else {
                    Famille { ipproto: Some(pname(a.p).map_or_else(|| self.protocole(a.p), str::to_string)), ..Default::default() }
                });
            }
        }
        if !ports.is_empty() {
            o.insert(0, Famille { port: Some(uniq(ports).join(",")), ..Default::default() });
        }
        o
    }
}

/// Commande de création et ligne CSV d'une adresse.
fn objet(n: &str, a: i64, b: i64, c: &str) -> (String, String) {
    let c = com(c);
    if a == b {
        let i = n2ip(a);
        return (format!("CONFIG OBJECT HOST NEW name={n} ip={i} resolve=static comment={c}"), format!("host,{n},{i},,static,,{c}"));
    }
    match span_len(a, b) {
        Some(l) => {
            let (i, m) = (n2ip(a), n2ip(len2mask(l)));
            (format!("CONFIG OBJECT NETWORK NEW name={n} ip={i} mask={m} comment={c}"), format!("network,{n},{i},{m},{l},,,{c}"))
        }
        None => {
            let (x, y) = (n2ip(a), n2ip(b));
            (format!("CONFIG OBJECT HOST NEW name={n} begin={x} end={y} comment={c}"), format!("range,{n},{x},{y},,,{c}"))
        }
    }
}

pub fn ecrire(ir: &Ir, garder: bool, slot: i64) -> Sortie {
    let r = Resolveur::new(ir);
    let (ua, us) = utilises(ir, garder);
    let mut na = Nommeur::new(60, true);
    let (mut cli, mut csv, mut points): (Vec<String>, Vec<String>, Vec<Point>) = (vec![], vec![], vec![]);
    let mut place = false;
    let tout = |n: &str| ir.addr.get(n).is_some_and(|o| o.genre == Genre::Ip(0, MAX));
    fn nom(na: &mut Nommeur, n: &str) -> String {
        if n == "any" { "any".into() } else { na.get(n, n) }
    }
    for n in ua.iter() {
        let Some(o) = ir.addr.get(n) else { continue };
        match &o.genre {
            Genre::Bad(_) => {}
            Genre::Fqdn(f) => {
                let f = na.get(n, f);
                cli.push(format!("CONFIG OBJECT FQDN NEW name={f} ip=192.0.2.1 comment={}", com(&o.comment)));
                csv.push(format!("fqdn,{f},192.0.2.1,,{}", com(&o.comment)));
                points.push(point("verify", format!("Objet {n}"), "Stormshield exige une IP initiale pour un FQDN : 192.0.2.1 est provisoire, à remplacer par l'IP réelle."));
            }
            Genre::Ip(0, MAX) => {}
            Genre::Ip(a, b) => {
                let (x, y) = objet(&nom(&mut na, n), *a, *b, &o.comment);
                cli.push(x);
                csv.push(y);
            }
        }
    }
    // Un groupe Stormshield refuse deux sous-groupes ayant un élément commun : on aplatit dans ce cas.
    fn feuilles(ir: &Ir, n: &str, vus: &mut HashSet<String>, o: &mut Vec<String>) {
        match ir.agrp.get(n) {
            Some(g) => {
                if vus.insert(n.into()) {
                    g.members.iter().for_each(|m| feuilles(ir, m, vus, o));
                }
            }
            None => o.push(n.into()),
        }
    }
    for n in topo(&ir.agrp, &ua) {
        let g = ir.agrp.get(&n).unwrap();
        let membres = uniq(g.members.clone());
        let mut l = vec![];
        for m in &membres {
            feuilles(ir, m, &mut HashSet::from([n.clone()]), &mut l);
        }
        let plat = uniq(l.clone());
        let commun = plat.len() < l.len();
        let m: Vec<String> = if commun { plat } else { membres }.into_iter().filter(|x| ir.ok_a(x) && !tout(x)).collect();
        let gn = nom(&mut na, &n);
        cli.push(format!("CONFIG OBJECT GROUP NEW name={gn} comment={}", com(&g.comment)));
        let m: Vec<String> = m.iter().map(|x| nom(&mut na, x)).collect();
        cli.extend(m.iter().map(|x| format!("CONFIG OBJECT GROUP ADDTO group={gn} node={x}")));
        csv.push(format!("group,{gn},\"{}\",{}", m.join(","), com(&g.comment)));
        if commun {
            points.push(point("info", format!("Groupe {n}"), "Sous-groupes avec éléments communs : groupe aplati."));
        }
    }
    let mut sv = Services { ir, noms: Nommeur::new(60, true), parts: HashMap::new(), faits: HashMap::new(), groupes: HashMap::new(), protos: HashMap::new(), cli: vec![], csv: vec![] };
    us.iter().for_each(|n| sv.declarer(n));

    let mut cible = |na: &mut Nommeur, l: &[String], neg: bool| {
        if l.iter().any(|n| n == "any") {
            return "any".to_string();
        }
        let mut o = uniq(l.iter().filter(|n| ir.ok_a(n)).map(|n| na.get(n, n)).collect::<Vec<_>>());
        if o.is_empty() {
            place = true;
            o.push(PLACE_A.into());
        }
        format!("{}{}", if neg { "!" } else { "" }, o.join(","))
    };
    let ifs = |l: &[String]| if l.is_empty() { vec!["any".to_string()] } else { uniq(l.iter().map(|n| ir.map_if(n))) };
    let (mut regles, mut trace, mut nats) = (vec![], vec![], vec![]);
    let mut place_s = false;
    for x in &ir.rules {
        let man = manuel(&x.flags);
        let mut flags = x.flags.clone();
        let mut fam = sv.familles(&r, &x.svc);
        if fam.is_empty() {
            place_s = true;
            fam.push(Famille { port: Some(PLACE_S.into()), ..Default::default() });
        }
        if (x.src_neg && x.src.len() > 1) || (x.dst_neg && x.dst.len() > 1) {
            marque(&mut flags, "verify", "Négation sur plusieurs objets : vérifier la règle, ou regrouper les objets.");
        }
        let premier = regles.len() + 1;
        for s in ifs(&x.sif) {
            for d in ifs(&x.dif) {
                for f in &fam {
                    let titre = if x.name.is_empty() { String::new() } else { format!(" rulename={}", com(&x.name)) };
                    let suite = if x.comment.is_empty() { String::new() } else { format!(" - {}", x.comment) };
                    regles.push(format!(
                        "CONFIG FILTER RULE INSERT index={slot} type=filter state={} action={} loglevel={} srctarget={} srcif={} dsttarget={} dstif={}{} dstport={}{titre} comment={}",
                        if x.on && !man { "on" } else { "off" }, if x.pass { "pass" } else { "block" }, if x.log { "log" } else { "none" },
                        cible(&mut na, &x.src, x.src_neg), q(&s), cible(&mut na, &x.dst, x.dst_neg), q(&d), f.proto(), f.port.as_deref().unwrap_or("any"),
                        com(&format!("{}FGT politique {}{suite}", if man { "[A VERIFIER] " } else { "" }, x.id)),
                    ));
                }
            }
        }
        let vers = if premier == regles.len() { format!("Règle {premier}") } else { format!("Règles {premier} à {}", regles.len()) };
        trace.push(Trace { de: x.id.clone(), nom: x.name.clone(), on: x.on, vers, flags, off: man, pass: x.pass, flux: Trace::flux(x) });
    }
    for n in &ir.nats {
        let fam = sv.familles(&r, &n.svc);
        if n.regle.is_some_and(|i| manuel(&ir.rules[i].flags)) {
            continue;
        }
        let bruts = |l: &[String]| if l.is_empty() { vec!["any".to_string()] } else { l.iter().map(|i| ir.map_if(i)).collect() };
        for s in bruts(&n.sif) {
            for d in bruts(&n.dif) {
                for f in &fam {
                    let ts = match &n.to_src {
                        None => "original".into(),
                        Some(t) => t.strip_prefix("@if:").map_or_else(|| nom(&mut na, t), |i| format!("Firewall_{}", ir.map_if(i))),
                    };
                    let tp = n.to_dst_port.as_ref().and_then(|p| sv.familles(&r, std::slice::from_ref(p)).first().and_then(|f| f.port.clone()));
                    let (src, dst) = (cible(&mut na, &n.src, n.src_neg), cible(&mut na, &n.dst, n.dst_neg));
                    let td = n.to_dst.as_ref().map_or("original".into(), |t| nom(&mut na, t));
                    nats.push(format!(
                        "CONFIG FILTER RULE INSERT index={slot} type=nat state={} action=nat srctarget={src} srcif={} dsttarget={dst} dstif={}{} dstport={} natsrctarget={ts}{} natdsttarget={td}{} comment={}",
                        if n.on { "on" } else { "off" }, q(&s), q(&d), f.proto(), f.port.as_deref().unwrap_or("any"),
                        if n.to_src.is_some() { " natsrcport=ephemeral_fw" } else { "" }, tp.map_or(String::new(), |p| format!(" natdstport={p}")),
                        com(&format!("FGT politique {}{}", n.id, if n.keep { " (sans NAT)" } else { "" })),
                    ));
                }
            }
        }
    }
    csv.append(&mut sv.csv);
    if place {
        let (x, y) = objet(PLACE_A, 3_221_225_985, 3_221_225_985, "Objet provisoire : a remplacer");
        cli.push(x);
        csv.push(y);
    }
    if place_s {
        sv.cli.push(format!("CONFIG OBJECT SERVICE NEW name={PLACE_S} port=1 proto=tcp comment=\"Service provisoire : a remplacer\""));
        csv.push(format!("service,{PLACE_S},tcp,1,,\"Service provisoire : a remplacer\""));
    }
    let routes = routes(ir, &mut points);
    let conf = [cli, sv.cli, vec!["CONFIG OBJECT ACTIVATE".into()], regles, nats, vec!["CONFIG FILTER ACTIVATE".into()]].concat().join("\n") + "\n";
    Sortie {
        fichiers: vec![
            Fichier { id: "conf", nom: "stormshield-regles.txt", label: "Objets et règles", texte: conf },
            Fichier { id: "routes", nom: "stormshield-routes.txt", label: "Routes", texte: routes },
            Fichier { id: "csv", nom: "stormshield-objets.csv", label: "Objets (CSV)", texte: csv.join("\n") + "\n" },
        ],
        trace,
        renommes: na.map.iter().chain(sv.noms.map.iter()).filter(|(a, b)| a != b && !a.starts_with('@') && !a.starts_with("g:") && !a.starts_with("proto")).map(|(a, b)| (a.clone(), b.clone())).collect(),
        points,
    }
}

fn routes(ir: &Ir, points: &mut Vec<Point>) -> String {
    let (mut objets, mut l, mut vus) = (vec![], vec![], HashSet::new());
    let mut hote = |objets: &mut Vec<String>, ip: i64| {
        let n = format!("GW_{}", n2ip(ip).replace('.', "_"));
        if vus.insert(n.clone()) {
            objets.push(format!("CONFIG OBJECT HOST NEW name={n} ip={} resolve=static", n2ip(ip)));
        }
        n
    };
    let defaut: Vec<&Route> = ir.routes.iter().filter(|r| r.len == 0 && r.on).collect();
    if defaut.len() > 1 {
        points.push(point("verify", "Routes", format!("{} routes par défaut : seule la première est reprise, créer un objet routeur pour le multi-WAN.", defaut.len())));
    }
    if let Some(d) = defaut.first() {
        match d.gw.filter(|&g| g != 0) {
            Some(g) => l.push(format!("CONFIG NETWORK DEFAULTROUTE SET type=ipv4 name={}", hote(&mut objets, g))),
            None => points.push(point("verify", "Routes", "Route par défaut sans passerelle (DHCP/PPPoE ou tunnel) : à configurer.")),
        }
    }
    let mut reseaux = HashSet::new();
    for r in ir.routes.iter().filter(|r| r.len > 0) {
        let ip = n2ip(r.net);
        let n = format!("RT_{}_{}", ip.replace('.', "_"), r.len);
        if reseaux.insert(n.clone()) {
            objets.push(if r.len == 32 { format!("CONFIG OBJECT HOST NEW name={n} ip={ip} resolve=static") } else { format!("CONFIG OBJECT NETWORK NEW name={n} ip={ip} mask={}", n2ip(len2mask(r.len))) });
        }
        let mut s = format!("CONFIG NETWORK ROUTE ADD remote={n}");
        if r.blackhole {
            s += " gateway=blackhole";
        } else {
            if let Some(g) = r.gw.filter(|&g| g != 0) {
                s += &format!(" gateway={}", hote(&mut objets, g));
            }
            if !r.ifc.is_empty() {
                s += &format!(" interface={}", q(&ir.map_if(&r.ifc)));
            }
        }
        l.push(s + &format!(" state={} comment={}", u8::from(r.on), com(&r.comment)));
    }
    if !objets.is_empty() {
        objets.push("CONFIG OBJECT ACTIVATE".into());
    }
    let fin = if l.is_empty() { "" } else { "\n" };
    [objets, l].concat().join("\n") + fin
}

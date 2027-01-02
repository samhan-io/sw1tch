//! Écriture d'une conf Stormshield : commandes CLI et CSV d'objets.

use crate::modele::*;
use crate::outils::*;
use std::collections::{HashMap, HashSet};

pub(crate) fn q(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| est_mot(c) || matches!(c, '.' | '-' | ',' | '!' | ':')) { s.into() } else { format!("\"{}\"", clean(s)) }
}
pub(crate) fn com(s: &str) -> String {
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
pub(crate) struct Services<'a> {
    ir: &'a Ir,
    pub(crate) noms: Nommeur,
    /// Ports de chaque service source.
    pub(crate) parts: HashMap<String, Vec<String>>,
    faits: HashMap<String, String>,
    groupes: HashMap<String, String>,
    protos: HashMap<i64, String>,
    pub(crate) cli: Vec<String>,
    pub(crate) csv: Vec<String>,
}
pub(crate) fn complet(a: &Atom) -> bool {
    a.avec_ports() && a.a <= 1 && a.b >= 65535
}
impl<'a> Services<'a> {
    fn new(ir: &'a Ir) -> Self {
        Services { ir, noms: Nommeur::new(60, true), parts: HashMap::new(), faits: HashMap::new(), groupes: HashMap::new(), protos: HashMap::new(), cli: vec![], csv: vec![] }
    }
    /// Reprend les noms d'une écriture finie : ce qui existe déjà est réutilisé, et `cli` ne reçoit que le neuf.
    pub(crate) fn reprendre(ir: &'a Ir, noms: Nommeur) -> Self {
        let mut s = Services::new(ir);
        for (k, n) in noms.map.iter() {
            if let Some(g) = k.strip_prefix("g:") {
                s.groupes.insert(g.into(), n.clone());
            } else if let Some(p) = k.strip_prefix("proto").and_then(num) {
                s.protos.insert(p, n.clone());
            } else if k.starts_with('@') && !k.starts_with("@sonde:") {
                s.faits.insert(k.clone(), n.clone());
            }
        }
        Services { noms, ..s }
    }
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
    pub(crate) fn groupe(&mut self, nom: &str, membres: &[String], c: &str) -> String {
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
    pub(crate) fn protocole(&mut self, p: i64) -> String {
        if let Some(n) = self.protos.get(&p) {
            return n.clone();
        }
        let n = self.noms.get(&format!("proto{p}"), &format!("proto_{p}"));
        self.cli.push(format!("CONFIG OBJECT PROTOCOL NEW name={n} protonumber={p}"));
        self.protos.insert(p, n.clone());
        n
    }
    pub(crate) fn declarer(&mut self, n: &str) {
        let Some(s) = self.ir.svc.get(n) else { return };
        let Some(atoms) = &s.atoms else { return };
        let t: Vec<Atom> = atoms.iter().filter(|a| a.avec_ports() && !complet(a)).copied().collect();
        let l = t.iter().map(|a| {
            let voulu = if t.len() == 1 { n.to_string() } else { format!("{n}_{}_{}{}", pname(a.p).unwrap_or(""), a.a, if a.b > a.a { format!("-{}", a.b) } else { String::new() }) };
            self.port(&voulu, *a, &s.comment)
        }).collect();
        self.parts.insert(n.into(), l);
    }
    pub(crate) fn feuilles(ir: &Ir, n: &str, vus: &mut HashSet<String>, o: &mut Vec<String>) {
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

/// Interfaces d'une règle : une ligne par interface, et une seule pour l'ensemble des tunnels.
fn cotes(ir: &Ir, l: &[String]) -> Vec<(String, Vec<String>)> {
    if l.is_empty() {
        return vec![("any".into(), vec![])];
    }
    let (tun, ifs): (Vec<String>, Vec<String>) = l.iter().cloned().partition(|n| ir.tunnel(n).is_some());
    let mut o: Vec<_> = uniq(ifs.iter().map(|n| ir.map_if(n))).into_iter().map(|n| (n, vec![])).collect();
    if !tun.is_empty() {
        o.push(("any".into(), tun));
    }
    o
}
/// Interface d'entrée d'une règle. Le VPN SSL n'en est pas une : c'est une provenance.
pub(crate) fn entree_par(n: &str) -> String {
    if n == crate::acces::SNS { "any via=sslvpn".into() } else { q(n) }
}
type Limites = (Option<Vec<Iv>>, Option<Vec<Iv>>);
/// Règle qui sort par des tunnels. Stormshield n'a pas d'interface de tunnel : elle est limitée, couple
/// par couple, aux réseaux que chaque tunnel transporte. Le reste partirait en clair.
fn vers_tunnels(ir: &Ir, r: &Resolveur, x: &Regle, tun: &[&crate::vpn::Tunnel]) -> Result<Vec<Limites>, String> {
    let (cs, cd) = (r.cote(&x.src, x.src_neg), r.cote(&x.dst, x.dst_neg));
    if cs.missing || cd.missing {
        return Ok(vec![(None, None)]);
    }
    // Un nom DNS ou « internet » : tout ce que le tunnel transporte.
    let tout = |c: &Cote| if c.op.is_empty() { c.iv.clone() } else { vec![(0, MAX)] };
    let (is, id) = (tout(&cs), tout(&cd));
    let svc = r.svcs(&x.svc);
    let mut par: Vec<(Vec<Iv>, Vec<Iv>)> = vec![];
    for t in tun {
        let routes = crate::vpn::routes_par(ir, t);
        for l in t.liens.iter().filter(|l| l.on) {
            // Un blocage plus large que le tunnel ne change rien : le reste n'y passait pas.
            if x.pass && l.proto != 0 && !sl(&svc).is_some_and(|v| v.iter().all(|a| a.p == l.proto)) {
                return Err(format!("Le tunnel « {} » ne transporte que le protocole {} : limiter la règle à ce protocole.", t.nom, pname(l.proto).map_or(l.proto.to_string(), str::to_string)));
            }
            let distant = crate::vpn::inter(&l.distant, &routes);
            let (a, b) = (crate::vpn::inter(&is, &l.local), crate::vpn::inter(&id, &distant));
            if a.is_empty() || b.is_empty() {
                continue;
            }
            match par.iter_mut().find(|p| p.0 == a) {
                Some(p) => p.1 = merge(&[p.1.clone(), b].concat()),
                None => par.push((a, b)),
            }
        }
    }
    if par.is_empty() {
        return Err("Aucune adresse de cette règle ne fait partie des réseaux de son tunnel IPsec.".into());
    }
    let (ts, td) = (if cs.op.is_empty() { merge(&cs.iv) } else { vec![] }, if cd.op.is_empty() { merge(&cd.iv) } else { vec![] });
    Ok(par.into_iter().map(|(a, b)| ((a != ts).then_some(a), (b != td).then_some(b))).collect())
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
    let mut sv = Services::new(ir);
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
    let mut reseaux_tunnel: Carte<(String, String)> = Carte::new();
    let mut borne = |l: &[Iv]| {
        l.iter().map(|&(a, b)| {
            let n = match span_len(a, b) {
                Some(32) => format!("TUN_{}", n2ip(a)),
                Some(m) => format!("TUN_{}_{m}", n2ip(a)),
                None => format!("TUN_{}-{}", n2ip(a), n2ip(b)),
            }.replace('.', "_");
            if !reseaux_tunnel.has(&n) {
                reseaux_tunnel.set(&n, objet(&n, a, b, "Limite d'un tunnel IPsec"));
            }
            n
        }).collect::<Vec<_>>().join(",")
    };
    let (mut regles, mut trace, mut nats) = (vec![], vec![], vec![]);
    let mut place_s = false;
    let bloques = crate::vpn::a_bloquer(ir);
    if !bloques.is_empty() {
        regles.push(format!("CONFIG FILTER RULE INSERT index={slot} type=filter state=on action=block loglevel=log srctarget=any srcif=any dsttarget={} dstif=any dstport=any comment=\"Tunnel IPsec coupe : a retirer une fois le tunnel actif\"", borne(&bloques)));
        points.push(point("verify", "Tunnels IPsec", "Règle 1 ajoutée : elle bloque les réseaux des tunnels non créés ou désactivés, pour que rien ne parte en clair. La retirer une fois ces tunnels actifs."));
    }
    let fuites = crate::vpn::fuites(ir);
    if !fuites.tunnels.is_empty() {
        let suite = if fuites.restent.is_empty() { String::new() } else { format!(" Règles vers Internet qui le laisseraient sortir : {}.", premiers(&fuites.restent.iter().map(|&k| ir.rules[k].id.clone()).collect::<Vec<_>>(), 12)) };
        points.push(point("manual", "Tunnels IPsec", format!("{RISQUE}réseaux inconnus derrière {} : ils étaient appris par routage dynamique (BGP ou OSPF). Tant que le tunnel n'est pas monté, leur trafic suit la route par défaut et partirait en clair.{suite} Relever ces réseaux avec « get router info routing-table all », puis les bloquer en tête de la politique.", fuites.tunnels.iter().map(|n| format!("« {} »", clean(n))).collect::<Vec<_>>().join(", "))));
    }
    // Ce que les tunnels actifs transportent : une règle vers une autre interface ne doit pas l'ouvrir.
    let portes = merge(&ir.tunnels.iter().filter(|t| !t.coupe()).flat_map(|t| crate::vpn::routes_par(ir, t)).collect::<Vec<_>>());
    let sans_route = crate::vpn::sans_route_lue(ir);
    let mut groupe_tunnels: Option<String> = None;
    let mut vides: HashSet<usize> = HashSet::new();
    for (rang, x) in ir.rules.iter().enumerate() {
        let mut flags = x.flags.clone();
        let (mut vide, mut effet) = (x.vide, x.effet);
        let tunnels = |l: &[String]| l.iter().filter_map(|n| ir.tunnel(n)).collect::<Vec<_>>();
        let hors = |l: &[String]| l.iter().filter(|n| ir.tunnel(n).is_none()).cloned().collect::<Vec<_>>();
        if ir.nats.iter().any(|n| n.regle == Some(rang) && !n.keep && !(tunnels(&n.sif).is_empty() && tunnels(&n.dif).is_empty())) {
            let seul = hors(&x.sif).is_empty() || hors(&x.dif).is_empty();
            marque(&mut flags, if seul { "manual" } else { "verify" }, "NAT à l'intérieur d'un tunnel IPsec : non repris, à refaire avec l'option de NAT avant chiffrement (beforevpn).");
        }
        if !vide && fuites.fermer.contains(&rang) {
            marque(&mut flags, "manual", format!("Cette règle menait aussi à un tunnel IPsec coupé ({}), dont les réseaux sont inconnus : ouverte, elle laisserait leur trafic partir en clair. Mettre les destinations voulues.", premiers(&fuites.tunnels, 5)));
            vide = true;
        }
        // Une règle dont le tunnel est coupé reste active : la règle 1 bloque ses réseaux, rien ne part en clair.
        let mut coupee = false;
        let (mut sif, mut dif) = (x.sif.clone(), x.dif.clone());
        for l in [&mut sif, &mut dif] {
            let coupes: Vec<String> = tunnels(l).iter().filter(|t| t.coupe()).map(|t| t.nom.clone()).collect();
            // Un blocage reste actif : il ne laisse rien passer.
            if coupes.is_empty() || !x.pass {
                continue;
            }
            if coupes.len() == l.len() {
                marque(&mut flags, "manual", format!("Tunnel IPsec non créé ou désactivé : {}. La règle reste active, mais son flux est coupé tant que le tunnel ne l'est pas.", coupes.join(", ")));
                coupee = true;
            } else {
                marque(&mut flags, "verify", format!("Tunnel IPsec non créé ou désactivé : {}. La règle ne couvre que ses autres interfaces.", coupes.join(", ")));
                l.retain(|n| !coupes.contains(n));
            }
        }
        let mut sorties: Vec<Limites> = vec![(None, None)];
        let mut entree = None;
        if !vide {
            let (ts, td) = (tunnels(&sif), tunnels(&dif));
            if !ts.is_empty() {
                let c = r.cote(&x.src, x.src_neg);
                let d = merge(&ts.iter().flat_map(|t| t.reseaux(true)).collect::<Vec<_>>());
                let i = crate::vpn::inter(&c.iv, &d);
                if c.op.is_empty() && !c.missing {
                    if i.is_empty() {
                        marque(&mut flags, "manual", "Aucune adresse de cette règle ne fait partie des réseaux de son tunnel IPsec.");
                        vide = true;
                    } else if i != merge(&c.iv) {
                        marque(&mut flags, "info", "Source limitée aux réseaux du tunnel IPsec, seuls à pouvoir en venir.");
                        entree = Some(i);
                    }
                }
            }
            if !td.is_empty() {
                match vers_tunnels(ir, &r, x, &td) {
                    Ok(l) => {
                        if l.iter().any(|x| x.0.is_some() || x.1.is_some()) {
                            marque(&mut flags, "info", "Source et destination limitées aux réseaux du tunnel IPsec, seuls à pouvoir y passer.");
                        }
                        let (cs, cd) = (r.cote(&x.src, x.src_neg), r.cote(&x.dst, x.dst_neg));
                        if !(cs.op.is_empty() && cd.op.is_empty()) {
                            marque(&mut flags, "manual", if x.pass { "ACCÈS ÉLARGI : nom DNS ou « internet » vers un tunnel IPsec, remplacé par tous les réseaux du tunnel." } else { "Blocage d'un nom DNS ou de « internet » vers un tunnel IPsec : à refaire avec les adresses voulues." });
                            if x.pass { effet = "Accès élargi" } else { vide = true }
                        }
                        // Tunnel coupé : la règle ne reste ouverte que si la règle 1 couvre bien tout ce qu'elle vise.
                        if td.iter().any(|t| t.coupe()) && x.pass {
                            let vises = merge(&l.iter().flat_map(|x| x.1.clone().unwrap_or_else(|| cd.iv.clone())).collect::<Vec<_>>());
                            vide |= vises.is_empty() || crate::vpn::inter(&vises, &bloques) != vises;
                        }
                        sorties = l;
                    }
                    Err(m) => {
                        marque(&mut flags, "manual", m);
                        vide = true;
                    }
                }
                marque(&mut flags, "verify", "Sortie par un tunnel IPsec : Stormshield choisit le tunnel d'après les adresses, l'interface de sortie devient « any ».");
            }
        }
        // Destination des lignes qui sortent par une autre interface qu'un tunnel.
        let mut directe: Option<String> = None;
        let mut sans_directe = false;
        if x.pass && !hors(&dif).is_empty() && !portes.is_empty() && !vide {
            let c = r.cote(&x.dst, x.dst_neg);
            // Avec un nom DNS dans la destination, l'exclusion ne s'écrit pas : le dire.
            if !c.op.is_empty() && !crate::vpn::inter(&c.iv, &portes).is_empty() {
                marque(&mut flags, "manual", "ACCÈS ÉLARGI : la destination mêle un nom DNS et des réseaux joints par un tunnel IPsec. Sur Stormshield, cette règle ouvre aussi le tunnel. Séparer le nom et les réseaux en deux règles.");
                if effet.is_empty() {
                    effet = "Accès élargi";
                }
            } else if c.op.is_empty() && !c.missing && !crate::vpn::inter(&c.iv, &portes).is_empty() {
                if merge(&c.iv) == [(0, MAX)] {
                    groupe_tunnels.get_or_insert_with(|| borne(&portes));
                    directe = Some("!TUN_RESEAUX".into());
                } else {
                    let reste = crate::vpn::inter(&c.iv, &invert(&portes));
                    if reste.is_empty() { sans_directe = true } else { directe = Some(borne(&reste)) }
                }
                if !crate::vpn::inter(&c.iv, &sans_route).is_empty() {
                    marque(&mut flags, "verify", "Réseaux d'un tunnel IPsec exclus de la destination, mais aucune route vers ce tunnel n'a été lue : vérifier que ces réseaux passent bien par lui.");
                } else if !sans_directe {
                    marque(&mut flags, "info", "Réseaux des tunnels IPsec exclus de la destination : sur Stormshield, cette règle les aurait ouverts aussi.");
                }
                if sans_directe && tunnels(&dif).is_empty() {
                    marque(&mut flags, "manual", "Destination entièrement derrière un tunnel IPsec, mais règle vers une autre interface : elle ne servait pas, et ouvrirait le tunnel sur Stormshield.");
                    vide = true;
                }
            }
        }
        if vide {
            marque(&mut flags, "manual", VIDE);
            (sorties, entree, directe) = (vec![(None, None)], None, None);
            effet = sans_effet(x.pass);
        } else if coupee {
            effet = sans_effet(true);
        }
        let man = manuel(&flags);
        let mut fam = sv.familles(&r, &x.svc);
        if fam.is_empty() {
            place_s = true;
            fam.push(Famille { port: Some(PLACE_S.into()), ..Default::default() });
        }
        if (x.src_neg && x.src.len() > 1) || (x.dst_neg && x.dst.len() > 1) {
            marque(&mut flags, "verify", "Négation sur plusieurs objets : vérifier la règle, ou regrouper les objets.");
        }
        let premier = regles.len() + 1;
        let titre = if x.name.is_empty() { String::new() } else { format!(" rulename={}", com(&x.name)) };
        // Trafic dont le SD-WAN choisissait le lien : mêmes accès que la règle, avec un objet routeur en plus.
        let sortes: Vec<String> = if dif.is_empty() { vec!["any".into()] } else { uniq(dif.iter().filter(|n| ir.tunnel(n).is_none()).map(|n| ir.map_if(n))) };
        for c in x.chemins.iter().filter(|c| !c.total && !vide) {
            // Une entrée réduite à rien n'est pas « toutes les interfaces » : cette part ne s'écrit pas.
            let entrees: Vec<String> = if c.sif.is_empty() { sif.clone() } else { c.sif.iter().filter(|i| sif.is_empty() || sif.contains(i)).cloned().collect() };
            if entrees.is_empty() && !(c.sif.is_empty() && sif.is_empty()) {
                continue;
            }
            for (s, ts) in cotes(ir, &entrees) {
                let bloque = c.routeur.is_empty();
                let wans: Vec<String> = uniq(crate::sdwan::sorties_wan(ir, &ir.sdwan.membres, &dif).iter().map(|w| ir.map_if(w)));
                for d in if bloque { &wans } else { &sortes } {
                    for f in sv.familles(&r, &c.svc) {
                        let (src, dst) = (cible(&mut na, &c.src.0, c.src.1), cible(&mut na, &c.dst.0, c.dst.1));
                        regles.push(format!(
                            "CONFIG FILTER RULE INSERT index={slot} type=filter state={} action={} loglevel={} srctarget={src} srcif={}{} dsttarget={dst} dstif={}{} dstport={}{}{titre} comment={}",
                            if x.on { "on" } else { "off" }, if bloque { "block" } else { "pass" }, if x.log || bloque { "log" } else { "none" }, entree_par(&s), if ts.is_empty() { "" } else { " via=ipsec" }, q(d), f.proto(), f.port.as_deref().unwrap_or("any"),
                            if bloque { String::new() } else { format!(" route={}", c.routeur) },
                            com(&format!("{}FGT politique {} ({})", if man || bloque { "[A VERIFIER] " } else { "" }, x.id, if bloque { c.motif } else { "choix du lien" })),
                        ));
                    }
                }
            }
        }
        let par_routeur = x.chemins.iter().find(|c| c.total).map_or(String::new(), |c| format!(" route={}", c.routeur));
        let seule = [(None, None)];
        // Une seule identité par règle Stormshield : une ligne pour chacune.
        let qui = x.qui.as_ref().map(|q| q.cible.clone()).filter(|l| !l.is_empty()).unwrap_or(vec![String::new()]);
        for (s, ts) in cotes(ir, &sif) {
            for ((d, td), (ls, ld)) in cotes(ir, &dif).into_iter().flat_map(|c| { let l = if c.1.is_empty() { &seule[..] } else { &sorties[..] }; l.iter().map(move |x| (c.clone(), x)) }) {
                if sans_directe && td.is_empty() && !vide {
                    continue;
                }
                for (f, u) in fam.iter().flat_map(|f| qui.iter().map(move |u| (f, u))) {
                    let src = ls.as_ref().or(entree.as_ref().filter(|_| !ts.is_empty())).map_or_else(|| cible(&mut na, &x.src, x.src_neg), |b| borne(b));
                    let dst = match (ld, &directe) {
                        _ if vide => cible(&mut na, &[], false),
                        (Some(b), _) => borne(b),
                        (None, Some(t)) if td.is_empty() => t.clone(),
                        _ => cible(&mut na, &x.dst, x.dst_neg),
                    };
                    let suite = if x.comment.is_empty() { String::new() } else { format!(" - {}", x.comment) };
                    regles.push(format!(
                        "CONFIG FILTER RULE INSERT index={slot} type=filter state={} action={} loglevel={}{u} srctarget={src} srcif={}{} dsttarget={dst} dstif={}{} dstport={}{}{titre} comment={}",
                        if x.on { "on" } else { "off" }, if x.pass { "pass" } else { "block" }, if x.log { "log" } else { "none" },
                        entree_par(&s), if ts.is_empty() { "" } else { " via=ipsec" }, q(&d), f.proto(), f.port.as_deref().unwrap_or("any"), if td.is_empty() && !vide { par_routeur.as_str() } else { "" },
                        com(&format!("{}FGT politique {}{suite}", if man { "[A VERIFIER] " } else { "" }, x.id)),
                    ));
                }
            }
        }
        let vers = if premier == regles.len() { format!("Règle {premier}") } else { format!("Règles {premier} à {}", regles.len()) };
        if vide {
            vides.insert(rang);
        }
        trace.push(Trace { de: x.id.clone(), nom: x.name.clone(), on: x.on, vers, flags, off: man, pass: x.pass, effet: if effet.is_empty() { "À compléter" } else { effet }, flux: Trace::flux(x) });
    }
    for n in &ir.nats {
        let fam = sv.familles(&r, &n.svc);
        if n.regle.is_some_and(|i| vides.contains(&i)) {
            continue;
        }
        // Le NAT dans un tunnel est signalé sur sa règle, jamais écrit.
        let sans = |l: &[String]| l.iter().filter(|i| ir.tunnel(i).is_none()).cloned().collect::<Vec<_>>();
        let (sif, dif) = (sans(&n.sif), sans(&n.dif));
        if (sif.is_empty() && !n.sif.is_empty()) || (dif.is_empty() && !n.dif.is_empty()) {
            continue;
        }
        let bruts = |l: &[String]| if l.is_empty() { vec!["any".to_string()] } else { l.iter().map(|i| ir.map_if(i)).collect() };
        for s in bruts(&sif) {
            for d in bruts(&dif) {
                for f in &fam {
                    let ts = match &n.to_src {
                        None => "original".into(),
                        Some(t) => t.strip_prefix("@if:").map_or_else(|| nom(&mut na, t), |i| format!("Firewall_{}", crate::ecrit_ifs::nom_sur(&ir.map_if(i)))),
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
    for (x, y) in reseaux_tunnel.values() {
        cli.push(x.clone());
        csv.push(y.clone());
    }
    if let Some(l) = &groupe_tunnels {
        cli.push("CONFIG OBJECT GROUP NEW name=TUN_RESEAUX comment=\"Reseaux joints par un tunnel IPsec\"".into());
        cli.extend(l.split(',').map(|n| format!("CONFIG OBJECT GROUP ADDTO group=TUN_RESEAUX node={n}")));
        csv.push(format!("group,TUN_RESEAUX,\"{l}\",\"Reseaux joints par un tunnel IPsec\""));
    }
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
    let routeurs = crate::sdwan::ecrire_sns(ir, |n| na.get(n, n), |n| sv.noms.get(&format!("@sonde:{n}"), n));
    if !routeurs.is_empty() {
        points.push(point("info", "SD-WAN", "Objets routeur écrits dans le fichier des objets et règles, absents du fichier CSV : importer ce fichier avant celui des routes."));
    }
    let conf = [cli, sv.cli, routeurs, vec!["CONFIG OBJECT ACTIVATE".into()], regles, nats, vec!["CONFIG FILTER ACTIVATE".into()]].concat().join("\n") + "\n";
    Sortie {
        fichiers: vec![
            Fichier { id: "conf", nom: "stormshield-regles.txt", label: "Objets et règles", texte: conf },
            Fichier { id: "routes", nom: "stormshield-routes.txt", label: "Routes", texte: routes },
            Fichier { id: "csv", nom: "stormshield-objets.csv", label: "Objets (CSV)", texte: csv.join("\n") + "\n" },
        ],
        trace,
        renommes: na.map.iter().chain(sv.noms.map.iter()).filter(|(a, b)| a != b && !a.starts_with('@') && !a.starts_with("g:") && !a.starts_with("proto")).map(|(a, b)| (a.clone(), b.clone())).collect(),
        points,
        noms: Noms { addr: na, svc: sv.noms, regles: Nommeur::new(60, true) },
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
    let defaut: Vec<&Route> = ir.routes.iter().filter(|r| r.len == 0 && r.on && crate::routage::secours(ir, r).is_none()).collect();
    if let Some(n) = &ir.sdwan.defaut {
        l.push(format!("CONFIG NETWORK DEFAULTROUTE SET type=ipv4 name={n}"));
    } else if defaut.len() > 1 {
        points.push(point("verify", "Routes", format!("{} routes par défaut : seule la première est reprise, créer un objet routeur pour le multi-WAN.", defaut.len())));
    }
    if let Some(d) = defaut.first().filter(|_| ir.sdwan.defaut.is_none()) {
        match d.gw.filter(|&g| g != 0) {
            Some(g) => l.push(format!("CONFIG NETWORK DEFAULTROUTE SET type=ipv4 name={}", hote(&mut objets, g))),
            None => points.push(point("verify", "Routes", "Route par défaut sans passerelle (DHCP/PPPoE ou tunnel) : à configurer.")),
        }
    }
    let attente = |points: &mut Vec<Point>, r: &Route| {
        if let Some(p) = crate::routage::en_attente(ir, r) {
            points.push(point("manual", format!("Route {}/{}", n2ip(r.net), r.len), format!("Route de secours (distance {}) écrite, car {p} sort éteint et rien d'autre ne joint ce réseau. Avant de rallumer {p}, la retirer ici et dans le filtre « vers_noyau » du fichier BIRD : elle passerait avant la route apprise.", r.distance)));
        }
    };
    defaut.iter().take(1).for_each(|r| attente(points, r));
    if let Some((r, p)) = ir.routes.iter().filter(|r| r.len == 0).find_map(|r| Some((r, crate::routage::secours(ir, r)?))) {
        points.push(point("manual", "Routes", format!("Route par défaut de secours (distance {}) : sur Stormshield elle passerait avant la route {p}. Non reprise.", r.distance)));
    }
    let mut reseaux = HashSet::new();
    let tunnels = crate::vpn::a_ne_pas_couper(ir);
    // Une route « blackhole » garde un réseau de tunnel quand le tunnel tombe ; ici elle le couperait en permanence.
    let mut liste: Vec<Route> = vec![];
    for r in ir.routes.iter().filter(|r| r.len > 0) {
        let v = (r.net, r.net + taille(r.len) - 1);
        let lieu = format!("Route {}/{}", n2ip(r.net), r.len);
        // Un réseau de tunnel a déjà sa propre garde, plus bas.
        let garde = r.blackhole && crate::vpn::inter(&[v], &tunnels) == [v];
        if let Some(p) = crate::routage::secours(ir, r).filter(|_| !garde) {
            points.push(if r.blackhole {
                point("manual", lieu, format!("{RISQUE}route « blackhole » de secours (distance {}) non reprise : sur Stormshield elle passerait avant la route {p} et couperait ce réseau. Si {p} tombe, ce trafic suit la route par défaut, en clair : ajouter une règle qui le bloque vers Internet.", r.distance))
            } else {
                point("manual", lieu, format!("Route de secours (distance {}) : sur Stormshield elle passerait avant la route {p}. Non reprise.", r.distance))
            });
            continue;
        }
        attente(points, r);
        if !r.blackhole || !r.on || crate::vpn::inter(&[v], &tunnels).is_empty() {
            liste.push(r.clone());
            continue;
        }
        let reste: Vec<(i64, i64)> = crate::vpn::inter(&[v], &invert(&tunnels)).into_iter().flat_map(crate::vpn::reseaux).collect();
        if reste.is_empty() {
            points.push(point("verify", lieu, "Route « blackhole » de garde d'un réseau de tunnel non reprise : sur Stormshield elle couperait le tunnel. Vérifier que ce trafic ne part pas en clair si le tunnel est désactivé."));
        } else if reste.len() > 64 {
            points.push(point("manual", lieu, "Route « blackhole » non reprise : elle contient trop de réseaux de tunnels pour être découpée. La refaire à la main."));
        } else {
            points.push(point("verify", lieu, format!("Route « blackhole » découpée en {} routes, pour laisser passer les réseaux joints par un tunnel.", reste.len())));
            liste.extend(reste.into_iter().map(|(net, len)| Route { net, len, ..r.clone() }));
        }
    }
    for r in &liste {
        // Route de secours FortiGate (distance plus grande) : la distance n'existe pas ici, elle couperait le réseau.
        if r.blackhole && r.on && ir.routes.iter().any(|x| x.on && !x.blackhole && x.net == r.net && x.len == r.len) {
            points.push(point("verify", format!("Route {}/{}", n2ip(r.net), r.len), "Route « blackhole » de secours non reprise : vérifier ce que devient ce trafic si le chemin principal tombe."));
            continue;
        }
        if let Some(t) = ir.tunnel(&r.ifc) {
            let v = (r.net, r.net + taille(r.len) - 1);
            if crate::vpn::inter(&t.reseaux(true), &[v]) != [v] {
                points.push(point("manual", format!("Route {}/{}", n2ip(r.net), r.len), format!("Passe par le tunnel « {} », dont la phase 2 ne couvre pas tout ce réseau : non reprise.", t.nom)));
            }
            continue;
        }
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
    for (r, n) in &ir.sdwan.statiques {
        let ip = n2ip(r.net);
        let o = format!("RT_{}_{}", ip.replace('.', "_"), r.len);
        if reseaux.insert(o.clone()) {
            objets.push(if r.len == 32 { format!("CONFIG OBJECT HOST NEW name={o} ip={ip} resolve=static") } else { format!("CONFIG OBJECT NETWORK NEW name={o} ip={ip} mask={}", n2ip(len2mask(r.len))) });
        }
        l.push(format!("CONFIG NETWORK ROUTE ADD remote={o} gateway={n} state=1 comment={}", com(&r.comment)));
    }
    if !objets.is_empty() {
        objets.push("CONFIG OBJECT ACTIVATE".into());
    }
    let fin = if l.is_empty() { "" } else { "\n" };
    [objets, l].concat().join("\n") + fin
}

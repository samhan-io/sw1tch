//! Contre-vérification : la conf produite est relue, et des flux d'essai sont rejoués des deux côtés.

use crate::modele::*;
use crate::outils::*;
use crate::{lit_fgt, lit_sns};
use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct Ecart {
    pub id: String,
    pub de: String,
    pub vers: String,
    pub count: usize,
    pub ex: String,
    /// Accès élargi (filtrage).
    pub elargi: bool,
    /// Règle marquée « à régler », ou écart de NAT déjà signalé sur la règle.
    pub attendu: bool,
}
#[derive(Clone, Debug, Default)]
pub struct Verif {
    pub n: usize,
    pub same: usize,
    pub diffs: Vec<Ecart>,
    pub nat_n: usize,
    pub nat_same: usize,
    pub nat_diffs: Vec<Ecart>,
    /// Aucune adresse d'interface connue.
    pub aveugle: bool,
}

pub(crate) struct Ligne<'a> {
    pub(crate) r: &'a Regle,
    pub(crate) i: usize,
    pub(crate) s: Cote,
    pub(crate) d: Cote,
    pub(crate) v: Services,
    /// Adresse source traduite, sous une forme comparable des deux côtés.
    ts: String,
    td: Option<Iv>,
    tp: Option<Vec<Atom>>,
}
pub(crate) struct Cible<'a> {
    pub(crate) ir: &'a Ir,
    pub(crate) rules: Vec<Ligne<'a>>,
    pub(crate) nats: Vec<Ligne<'a>>,
    /// Renommage des interfaces à appliquer au flux.
    rev: Option<&'a HashMap<String, String>>,
}
/// Point d'un flux : une adresse, ou un nom sans adresse connue.
#[derive(Clone, Debug)]
pub(crate) enum Bout {
    Ip(i64),
    Nom(String),
}
impl Bout {
    fn texte(&self) -> String {
        match self {
            Bout::Ip(n) => n2ip(*n),
            Bout::Nom(t) => t.clone(),
        }
    }
}
pub(crate) struct Flux {
    pub(crate) s: Bout,
    pub(crate) d: Bout,
    pub(crate) p: i64,
    pub(crate) port: i64,
    pub(crate) si: Option<String>,
    pub(crate) di: Option<String>,
}
impl Flux {
    pub(crate) fn exemple(&self) -> String {
        let p = pname(self.p).map_or(format!("IP {}", self.p), str::to_string);
        let port = if self.p == 6 || self.p == 17 { format!("/{}", self.port) } else { String::new() };
        format!("{} vers {}, {p}{port}", self.s.texte(), self.d.texte())
    }
}

pub(crate) fn compiler<'a>(ir: &'a Ir, rev: Option<&'a HashMap<String, String>>, noms: &HashMap<String, String>) -> Cible<'a> {
    let r = Resolveur::new(ir);
    // « Tout sauf ces réseaux » couvre aussi un nom DNS, dont l'adresse n'est pas connue ici.
    let cote = |l: &[String], neg: bool| {
        let c = r.cote(l, neg);
        let ext = c.ext || (neg && c.op.is_empty() && !c.missing && !c.iv.is_empty());
        Cote { ext, ..c }
    };
    let base = |i: usize, x: &'a Regle| Ligne { r: x, i, s: cote(&x.src, x.src_neg), d: cote(&x.dst, x.dst_neg), v: r.svcs(&x.svc), ts: String::new(), td: None, tp: None };
    let source = |t: &str| match t.strip_prefix("@if:") {
        Some(n) => match ir.ifaces.get(n).and_then(|i| i.ip) {
            Some((a, _)) => n2ip(a),
            None => format!("interface {}", noms.get(n).map_or(n, String::as_str)),
        },
        None => match r.un(t).iv.first() {
            Some(&(a, b)) if b > a => format!("{}-{}", n2ip(a), n2ip(b)),
            Some(&(a, _)) => n2ip(a),
            None => t.into(),
        },
    };
    let nats = ir.nats.iter().enumerate().map(|(i, x)| Ligne {
        ts: x.to_src.as_ref().map_or(String::new(), |t| source(t)),
        td: x.to_dst.as_ref().and_then(|t| r.un(t).iv.first().copied()),
        tp: x.to_dst_port.as_ref().and_then(|t| r.svcs(std::slice::from_ref(t))).map(|v| v.to_vec()),
        ..base(i, x)
    }).collect();
    Cible { ir, rules: ir.rules.iter().enumerate().map(|(i, x)| base(i, x)).collect(), nats, rev }
}

impl Cible<'_> {
    fn ifaces<'b>(&'b self, k: &'b Flux) -> (Option<&'b str>, Option<&'b str>) {
        let f = |i: &'b Option<String>| i.as_ref().map(|i| self.rev.and_then(|m| m.get(i)).unwrap_or(i).as_str());
        (f(&k.si), f(&k.di))
    }
    fn touche(&self, c: &Cote, x: &Bout, i: Option<&str>) -> bool {
        c.all || match x {
            Bout::Nom(t) => c.op.contains(t) || (c.ext && t.starts_with("fqdn:")),
            // « internet » sans réseau interne connu : c'est ce qui passe par une interface WAN.
            Bout::Ip(n) => c.iv.iter().any(|v| *n >= v.0 && *n <= v.1) || (i.is_some_and(|i| self.ir.est_wan(i)) && c.op.iter().any(|t| t == "internet")),
        }
    }
    fn correspond(&self, c: &Ligne, k: &Flux, (i1, i2): (Option<&str>, Option<&str>)) -> bool {
        let par = |l: &[String], i: Option<&str>| i.is_none_or(|i| l.is_empty() || l.iter().any(|x| x == i));
        c.r.on && par(&c.r.sif, i1) && par(&c.r.dif, i2)
            && c.v.as_ref().is_none_or(|v| v.iter().any(|a| a.p == k.p && k.port >= a.a && k.port <= a.b))
            && self.touche(&c.s, &k.s, i1) && self.touche(&c.d, &k.d, i2)
    }
    pub(crate) fn decider(&self, k: &Flux) -> Option<&Ligne<'_>> {
        let i = self.ifaces(k);
        self.rules.iter().find(|c| self.correspond(c, k, i))
    }
    /// Translation subie par un flux autorisé. FortiGate : celle de la politique retenue ;
    /// Stormshield : première règle de NAT qui correspond.
    pub(crate) fn traduire(&self, h: &Ligne, k: &Flux) -> String {
        let i = self.ifaces(k);
        let Some(x) = self.nats.iter().find(|c| (!self.ir.fgt || c.r.regle == Some(h.i)) && self.correspond(c, k, i)).filter(|x| !x.r.keep) else { return "aucune".into() };
        let mut o = vec![];
        if !x.ts.is_empty() {
            o.push(format!("source {}", x.ts));
        }
        if let Some((a, b)) = x.td {
            let e = if let Bout::Ip(d) = k.d { x.d.iv.iter().find(|v| d >= v.0 && d <= v.1).filter(|v| v.1 - v.0 == b - a).map(|v| a + d - v.0) } else { None };
            let vers = e.map_or_else(|| if b > a { format!("{}-{}", n2ip(a), n2ip(b)) } else { n2ip(a) }, n2ip);
            let mut port = k.port;
            if let Some(t) = x.tp.as_ref().and_then(|l| l.iter().find(|z| z.p == k.p).or(l.first())) {
                let de = x.v.as_ref().and_then(|v| v.iter().find(|z| z.p == k.p && k.port >= z.a && k.port <= z.b));
                port = match de {
                    Some(de) if t.a != t.b => t.a + k.port - de.a,
                    _ => t.a,
                };
            }
            o.push(format!("destination {vers}{}", if k.p == 6 || k.p == 17 { format!(":{port}") } else { String::new() }));
        }
        if o.is_empty() { "aucune".into() } else { o.join(", ") }
    }
}

/// Tirage reproductible : une même conf donne toujours les mêmes flux.
pub(crate) struct Hasard(pub(crate) f64);
impl Hasard {
    pub(crate) fn n(&mut self, n: i64) -> i64 {
        self.0 = (self.0 * 1103515245.0 + 12345.0) % 2147483648.0;
        (self.0 / 2147483648.0 * n as f64).floor() as i64
    }
    pub(crate) fn dans<'a, T>(&mut self, l: &'a [T]) -> &'a T {
        &l[self.n(l.len() as i64) as usize]
    }
    pub(crate) fn un(&mut self, l: &[String]) -> Option<String> {
        if l.is_empty() { None } else { Some(self.dans(l).clone()) }
    }
    pub(crate) fn bout(&mut self, c: &Cote, nets: &[(i64, i64)]) -> Option<Bout> {
        // Pour « any », viser aussi les réseaux connus : un flux doit pouvoir venir d'une interface que la règle exclut.
        if c.all && !nets.is_empty() && self.n(3) == 0 {
            let (a, l) = *self.dans(nets);
            return Some(Bout::Ip(a + self.n(taille(l))));
        }
        let mut l = vec![];
        for &(a, b) in &c.iv {
            l.extend([Bout::Ip(a), Bout::Ip(b), Bout::Ip(a + self.n(b - a + 1))]);
        }
        l.extend(c.op.iter().map(|t| Bout::Nom(t.clone())));
        if l.is_empty() { None } else { Some(self.dans(&l).clone()) }
    }
    /// Adresse juste à côté d'un intervalle.
    pub(crate) fn voisin(&mut self, c: &Cote) -> Option<Bout> {
        let i = self.n(c.iv.len().max(1) as i64) as usize;
        let v = c.iv.get(i)?;
        let n = if self.n(2) == 1 { v.0 - 1 } else { v.1 + 1 };
        (0..=MAX).contains(&n).then_some(Bout::Ip(n))
    }
}

fn noter(l: &mut Carte<Ecart>, cle: &str, e: impl FnOnce() -> Ecart) {
    if !l.has(cle) {
        l.set(cle, e());
    }
    l.get_mut(cle).unwrap().count += 1;
}

fn inverse(tbl: &[LigneIface]) -> Vec<LigneIface> {
    tbl.iter().map(|t| LigneIface { src: if t.dst.is_empty() { t.src.clone() } else { t.dst.clone() }, dst: t.src.clone(), ip: t.ip.clone(), wan: t.wan }).collect()
}
pub fn verifier(src: &Ir, texte: &str, vers_fgt: bool, tbl: &[LigneIface]) -> Verif {
    verifier_lu(src, if vers_fgt { lit_fgt::lire(texte, "") } else { lit_sns::lire(texte, &inverse(tbl)) }, vers_fgt, tbl)
}
/// Conf produite, lue comme une conf d'origine. Ses interfaces portent leur nom sur la cible.
/// `branche` : version de FortiOS visée, que le texte ne dit pas et dont dépend le sens de certains réglages.
pub(crate) fn relire(texte: &str, vers_fgt: bool, branche: (u32, u32), tbl: &[LigneIface]) -> Ir {
    let retour = inverse(tbl);
    if !vers_fgt {
        return lit_sns::lire(texte, &retour);
    }
    let mut ir = lit_fgt::lire(&format!("{}{}.{}\n{texte}", crate::fgt_fgt::arbre::MARQUE, branche.0, branche.1), "");
    ir.appliquer_ifaces(&retour);
    ir
}
/// Comme `verifier`, sur une conf produite déjà relue.
pub(crate) fn verifier_lu(src: &Ir, mut dst: Ir, vers_fgt: bool, tbl: &[LigneIface]) -> Verif {
    let retour = inverse(tbl);
    if vers_fgt {
        dst.appliquer_ifaces(&retour);
    }
    dst.routes = src.routes.iter().map(|r| Route { ifc: if r.ifc.is_empty() { String::new() } else { src.map_if(&r.ifc) }, ..r.clone() }).collect();
    let mut rev: HashMap<String, String> = tbl.iter().zip(&retour).map(|(t, r)| (t.src.clone(), r.src.clone())).collect();
    if !vers_fgt {
        // Côté Stormshield, un tunnel n'est pas une interface : seule la provenance se teste.
        rev.extend(src.tunnels.iter().map(|t| (t.nom.clone(), "@ipsec".to_string())));
        dst.rules.iter_mut().filter(|r| r.via_ipsec).for_each(|r| r.sif = vec!["@ipsec".into()]);
    }
    // Un tunnel ne transporte que ses propres couples de réseaux. `None` : pas de tunnel de ce côté.
    let transporte = |i: &Option<String>, distant: &Bout, local: &Bout| {
        let t = i.as_ref().and_then(|i| src.tunnel(i))?;
        let (Bout::Ip(d), Bout::Ip(l)) = (distant, local) else { return Some((true, true)) };
        let dans = |v: &[Iv], n: &i64| v.iter().any(|x| n >= &x.0 && n <= &x.1);
        Some((dans(&t.reseaux(true), d), t.liens.iter().any(|x| x.on && dans(&x.local, l) && dans(&x.portes(), d))))
    };
    let a = compiler(src, None, &rev);
    let b = compiler(&dst, Some(&rev), &HashMap::new());
    let rt = Routage::new(src);
    let incertains = if src.fgt { crate::vpn::sans_route_lue(src) } else { vec![] };
    let nets: Vec<(i64, i64)> = src.ifaces.values().filter_map(|i| i.ip).filter(|x| x.1 < 32).map(|(a, l)| (net_start(a, l), l))
        .chain(src.tunnels.iter().flat_map(|t| [true, false].into_iter().flat_map(|d| t.reseaux(d))).filter(|v| *v != (0, MAX)).flat_map(crate::vpn::reseaux)).collect();
    let noms: Vec<String> = src.ifaces.keys().cloned().collect();
    let wans = src.wans();
    let sorties = src.sdwan.plan.as_ref().map_or(vec![], |p| p.sorties());
    const PORTS: [(i64, i64); 8] = [(6, 80), (6, 443), (6, 22), (17, 53), (1, 8), (6, 3389), (17, 40000), (47, 0)];
    let par = (6000 / a.rules.len().max(1)).clamp(6, 60);
    let mut h = Hasard(7.0);
    let mut o = Verif { aveugle: !src.ifaces.values().any(|i| i.ip.is_some()), ..Default::default() };
    let (mut ecarts, mut ecarts_nat): (Carte<Ecart>, Carte<Ecart>) = (Carte::new(), Carte::new());
    // Les lignes écrites sont visées aussi : une ligne ajoutée, plus étroite que la règle lue, échapperait sinon au tirage.
    let ecrites = (3000 / b.rules.len().max(1)).clamp(6, 40);
    let origine = |l: &[String]| -> Vec<String> {
        l.iter().flat_map(|i| if i == "@ipsec" { src.tunnels.iter().map(|t| t.nom.clone()).collect() } else { retour.iter().filter(|t| t.src == *i).map(|t| t.dst.clone()).collect::<Vec<_>>() }).collect()
    };
    let lues = a.rules.iter().chain(a.nats.iter().filter(|x| x.r.on && !x.r.keep)).map(|c| (c, par, c.r.sif.clone(), c.r.dif.clone()));
    let relues = b.rules.iter().filter(|c| c.r.on && c.r.pass).map(|c| (c, ecrites, origine(&c.r.sif), origine(&c.r.dif)));
    for (c, par, sif, dif) in lues.chain(relues) {
        for i in 0..par {
            let s = if i % 5 == 3 { h.voisin(&c.s) } else { None }.or_else(|| h.bout(&c.s, &nets));
            let d = if i % 5 == 4 { h.voisin(&c.d) } else { None }.or_else(|| h.bout(&c.d, &nets));
            let (Some(s), Some(d)) = (s, d) else { continue };
            let (p, port) = match sl(&c.v) {
                Some(v) if !v.is_empty() && i % 6 != 5 => {
                    let x = *h.dans(v);
                    let l = [x.a, x.b, x.a + h.n(x.b - x.a + 1)];
                    (x.p, *h.dans(&l))
                }
                _ => *h.dans(&PORTS),
            };
            // Les interfaces suivent le routage ; à défaut celles de la règle testée (deux fois sur trois), le WAN pour un nom, ou une interface au hasard.
            let mut iface = |x: &Bout, l: &[String]| {
                if let Bout::Ip(n) = x {
                    if let Some(i) = rt.iface(*n, *n) {
                        return Some(i);
                    }
                    if let Some(i) = h.un(&sorties) {
                        return Some(i);
                    }
                }
                let de_regle = if h.n(3) != 0 { h.un(l) } else { None };
                de_regle.or_else(|| if matches!(x, Bout::Nom(_)) { h.un(&wans) } else { None }).or_else(|| h.un(&noms))
            };
            let (si, di) = (iface(&s, &sif), iface(&d, &dif));
            // Un tunnel ne transporte que ses propres réseaux.
            let (entre, sort) = (transporte(&si, &s, &d), transporte(&di, &d, &s));
            if entre.is_some_and(|x| !x.1) || sort.is_some_and(|x| !x.0) {
                continue;
            }
            let perdu = sort.is_some_and(|x| !x.1);
            let k = Flux { s, d, p, port, si, di };
            let (x, y) = (a.decider(&k), b.decider(&k));
            // FortiGate jette ce qu'aucune phase 2 ne transporte ; côté Stormshield ce flux prend une autre route.
            if perdu && (!src.fgt || !x.is_some_and(|x| x.r.dif.iter().any(|i| src.tunnel(i).is_some()))) {
                continue;
            }
            let (px, py) = (!perdu && x.is_some_and(|x| x.r.pass), y.is_some_and(|y| y.r.pass));
            // Aucune route lue vers ce tunnel : la source laissait peut-être ce flux au WAN. L'exclure est prudent
            // et signalé dans le rapport ; un accès ouvert en plus reste, lui, une alerte.
            if px && !py && matches!(k.d, Bout::Ip(n) if incertains.iter().any(|v| n >= v.0 && n <= v.1)) {
                continue;
            }
            o.n += 1;
            let mot = |p: bool| if p { "pass" } else { "block" }.to_string();
            if px != py {
                let id = x.map_or("refus implicite".into(), |x| x.r.id.clone());
                // Règle déjà marquée par la conversion : l'écart est annoncé en tête du rapport.
                let dit = y.is_some_and(|y| y.r.comment.starts_with("[A VERIFIER]"));
                noter(&mut ecarts, &format!("{id}{px}{dit}"), || Ecart { id, de: mot(px), vers: mot(py), count: 0, ex: k.exemple(), elargi: py, attendu: dit });
                continue;
            }
            o.same += 1;
            let (Some(x), Some(y), true) = (x, y, px) else { continue };
            let (tx, ty) = (a.traduire(x, &k), b.traduire(y, &k));
            o.nat_n += 1;
            if tx == ty {
                o.nat_same += 1;
                continue;
            }
            let gabarit = |s: &str| s.chars().filter(|c| !(c.is_ascii_digit() || *c == '.' || *c == ':')).collect::<String>();
            let id = x.r.id.clone();
            noter(&mut ecarts_nat, &format!("{id}{}>{}", gabarit(&tx), gabarit(&ty)), || Ecart { id, de: tx.clone(), vers: ty.clone(), count: 0, ex: k.exemple(), elargi: false, attendu: false });
        }
    }
    o.diffs = ecarts.values().cloned().collect();
    o.nat_diffs = ecarts_nat.values().cloned().collect();
    o
}

/* ---------- « internet » et réseaux internes inconnus ---------- */

fn cite(ir: &Ir, n: &str, vus: &mut Vec<String>) -> bool {
    if n == "internet" || vus.iter().any(|v| v == n) {
        return n == "internet";
    }
    vus.push(n.into());
    ir.agrp.get(n).is_some_and(|g| g.members.iter().any(|m| cite(ir, m, vus)))
}
/// Règles qui peuvent toucher une adresse donnée derrière une interface donnée, d'un côté du flux. Celles qui ne visent de
/// l'autre côté que quelques adresses sont rangées par adresse : la première règle se trouve sans les relire toutes.
struct Tri {
    precises: HashMap<i64, Vec<u32>>,
    larges: Vec<u32>,
}
impl Tri {
    fn new(c: &Cible, dest: bool, y: &Bout, iface: &str) -> Self {
        let i = c.rev.and_then(|m| m.get(iface)).map_or(iface, String::as_str);
        let mut o = Tri { precises: HashMap::new(), larges: vec![] };
        for (k, r) in c.rules.iter().enumerate().filter(|x| x.1.r.on) {
            let (ici, ifs, autre) = if dest { (&r.d, &r.r.dif, &r.s) } else { (&r.s, &r.r.sif, &r.d) };
            if !(ifs.is_empty() || ifs.iter().any(|x| x == i)) || !c.touche(ici, y, Some(i)) {
                continue;
            }
            if !autre.all && !autre.ext && autre.op.is_empty() && autre.iv.len() <= 8 && autre.iv.iter().all(|v| v.0 == v.1) {
                autre.iv.iter().for_each(|v| o.precises.entry(v.0).or_default().push(k as u32));
            } else {
                o.larges.push(k as u32);
            }
        }
        o
    }
    /// Même réponse que `Cible::decider`.
    fn decider<'a>(&self, c: &'a Cible, dest: bool, k: &Flux) -> Option<&'a Ligne<'a>> {
        let i = c.ifaces(k);
        let premiere = |l: &[u32]| l.iter().copied().find(|&n| c.correspond(&c.rules[n as usize], k, i));
        let precise = match if dest { &k.s } else { &k.d } {
            Bout::Ip(n) => self.precises.get(n).and_then(|l| premiere(l)),
            Bout::Nom(_) => None,
        };
        let large = premiere(&self.larges);
        precise.into_iter().chain(large).min().map(|n| &c.rules[n as usize])
    }
}
/// Les règles écrites, avec leurs listes d'origine là où la conversion a remplacé « internet ». `quand` : choisit les listes lues à reprendre.
fn sens_lu(lu: &Ir, ir: &Ir, quand: impl Fn(&[String]) -> bool) -> Ir {
    let mut o = ir.clone();
    let lues: HashMap<&str, &Regle> = lu.rules.iter().chain(&lu.nats).rev().map(|x| (x.id.as_str(), x)).collect();
    for r in o.rules.iter_mut().chain(&mut o.nats) {
        let Some(x) = lues.get(r.id.as_str()) else { continue };
        for (l, nie, la, na) in [(&mut r.src, &mut r.src_neg, &x.src, x.src_neg), (&mut r.dst, &mut r.dst_neg, &x.dst, x.dst_neg)] {
            if quand(la) && la.iter().any(|n| cite(lu, n, &mut vec![])) {
                (*l, *nie) = (la.clone(), na);
            }
        }
    }
    o
}
/// Comme `verifier`, mais un groupe qui contient « internet » garde le sens de la conf lue (`lu`), pas celui de sa réécriture.
pub(crate) fn verifier_origine(lu: &Ir, ir: &Ir, texte: &str, vers_fgt: bool, tbl: &[LigneIface]) -> Verif {
    let groupe = |l: &[String]| l.iter().any(|n| n != "internet" && cite(lu, n, &mut vec![]));
    if !vers_fgt || !lu.rules.iter().chain(&lu.nats).any(|r| groupe(&r.src) || groupe(&r.dst)) {
        return verifier(ir, texte, vers_fgt, tbl);
    }
    verifier(&sens_lu(lu, ir, groupe), texte, vers_fgt, tbl)
}
/// Accès ouverts vers une interface interne dont le réseau n'est pas connu, ou depuis elle. Son réseau n'est pas « internet »,
/// mais les deux modèles le croient : `verifier` n'y voit donc rien. Ici, chaque règle est lue dans `lu`, la conf d'avant toute
/// adaptation, et jugée avec l'interface. `ir` : modèle écrit. `texte` : conf FortiGate produite.
pub fn internet_inconnu(lu: &Ir, ir: &Ir, texte: &str, tbl: &[LigneIface]) -> Vec<Ecart> {
    fn feuilles(ir: &Ir, n: &str, vus: &mut Vec<String>, o: &mut Vec<String>) {
        match ir.agrp.get(n) {
            Some(_) if vus.iter().any(|v| v == n) => {}
            Some(g) => {
                vus.push(n.into());
                g.members.iter().for_each(|m| feuilles(ir, m, vus, o));
            }
            None => o.push(n.into()),
        }
    }
    let cites = |ir: &Ir, r: &Regle| r.src.iter().chain(&r.dst).any(|n| cite(ir, n, &mut vec![]));
    let porteur = |n: &str| ir.ifaces.values().any(|i| i.parent == n || i.membres.iter().any(|m| m == n));
    let flou = |i: &Iface| {
        let recue = i.dhcp || i.pppoe.is_some() || i.notes.iter().any(|m| m.starts_with("adresse ") && m.contains("sans masque"));
        !i.wan && !i.off && !i.dans_pont && i.ip.is_none() && (recue || (i.genre == TypeIf::Inconnu && !tunnel_sns(&i.name) && lu.rules.iter().any(|r| r.on && r.sif.iter().chain(&r.dif).any(|n| *n == i.name)) && !porteur(&i.name)))
    };
    let flous: Vec<&String> = ir.ifaces.iter().filter(|(n, i)| flou(i) && ir.tunnel(n).is_none()).map(|x| x.0).collect();
    if flous.is_empty() || !lu.rules.iter().any(|r| r.on && cites(lu, r)) {
        return vec![];
    }
    let origine = sens_lu(lu, ir, |_| true);
    let citees: Vec<bool> = origine.rules.iter().map(|r| cites(&origine, r)).collect();
    // D'un côté du flux, l'interface au réseau inconnu : là, « internet » ne vise rien et « tout sauf internet » vise tout.
    let sans = |dest: bool| {
        let mut o = origine.clone();
        for r in &mut o.rules {
            let (l, nie) = if dest { (&mut r.dst, &mut r.dst_neg) } else { (&mut r.src, &mut r.src_neg) };
            if !l.iter().any(|n| cite(&origine, n, &mut vec![])) {
                continue;
            }
            let mut f = vec![];
            let mut vus = vec![];
            l.iter().for_each(|n| feuilles(&origine, n, &mut vus, &mut f));
            f.retain(|n| n != "internet");
            // Tous les réseaux internes, celui-ci compris.
            if vus.iter().any(|n| n == "Network_internals") {
                f = vec!["any".into()];
            }
            if f.is_empty() {
                r.on &= *nie;
                (f, *nie) = (vec!["any".into()], false);
            }
            *l = f;
        }
        o
    };
    let retour = inverse(tbl);
    let mut dst = lit_fgt::lire(texte, "");
    dst.appliquer_ifaces(&retour);
    let rev: HashMap<String, String> = tbl.iter().zip(&retour).map(|(t, r)| (t.src.clone(), r.src.clone())).collect();
    let (ecrite, croyance, rt) = (compiler(&dst, Some(&rev), &HashMap::new()), compiler(ir, None, &rev), Routage::new(ir));
    let connus: Vec<(i64, i64)> = ir.ifaces.values().flat_map(|i| i.ip.iter().chain(&i.secondaires)).map(|&(a, l)| (net_start(a, l), l)).chain(ir.routes_lues().filter(|r| r.len > 0).map(|r| (r.net, r.len))).collect();
    let libre = |n: &i64| !connus.iter().any(|&(a, l)| *n >= a && *n < a + taille(l));
    let noms: Vec<String> = ir.ifaces.values().filter(|i| !i.off && !i.dans_pont).map(|i| i.name.clone()).collect();
    const PORTS: [(i64, i64); 6] = [(6, 80), (6, 443), (6, 22), (17, 53), (1, 8), (47, 0)];
    let mut h = Hasard(11.0);
    let mut o: Carte<Ecart> = Carte::new();
    for dest in [false, true] {
        let modele = sans(dest);
        let vraie = compiler(&modele, None, &rev);
        // Adresses possibles du réseau inconnu : rien de connu, et celles que les règles nomment.
        let cote = |c: &Ligne| if dest { c.d.iv.clone() } else { c.s.iv.clone() };
        let mut la: Vec<i64> = ["10.77.77.10", "172.27.77.10", "192.168.77.10", "100.77.77.10"].iter().filter_map(|t| ip2n(t)).filter(libre).take(2).collect();
        la.extend(vraie.rules.iter().flat_map(&cote).map(|v| v.0).filter(|n| *n > 0 && libre(n)).take(20));
        let mut tris: HashMap<(i64, &String), [Tri; 3]> = HashMap::new();
        for c in vraie.rules.iter().chain(&ecrite.rules).filter(|c| c.r.on) {
            // Une règle limitée à une interface se joue avec une adresse de cette interface.
            let (autre, ici, la_bas) = if dest { (&c.s, &c.r.sif, &c.r.dif) } else { (&c.d, &c.r.dif, &c.r.sif) };
            let vise: Vec<&String> = flous.iter().copied().filter(|n| la_bas.contains(n)).collect();
            let vise = if vise.is_empty() { &flous } else { &vise };
            for essai in 0..10 {
                let reseau = ir.ifaces.get(ici.get(essai % ici.len().max(1)).map_or("", String::as_str)).and_then(|i| i.ip).filter(|_| autre.all && essai % 3 != 2);
                let Some(x) = reseau.map(|(a, l)| Bout::Ip(net_start(a, l) + h.n(taille(l)))).or_else(|| h.bout(autre, &connus)) else { continue };
                let (p, port) = match sl(&c.v) {
                    Some(v) if !v.is_empty() => { let a = h.dans(v); (a.p, if essai % 2 == 0 { a.a } else { a.b }) }
                    _ => *h.dans(&PORTS),
                };
                let ix = if let Bout::Ip(n) = x { rt.iface(n, n) } else { None }.or_else(|| h.un(ici)).or_else(|| h.un(&noms));
                if la.is_empty() {
                    continue;
                }
                let (ny, fy) = (*h.dans(&la), *h.dans(vise));
                let (y, iy) = (Bout::Ip(ny), Some(fy.clone()));
                let [ta, tc, te] = tris.entry((ny, fy)).or_insert_with(|| [&vraie, &croyance, &ecrite].map(|c| Tri::new(c, dest, &y, fy)));
                let k = if dest { Flux { s: x, d: y, p, port, si: ix, di: iy } } else { Flux { s: y, d: x, p, port, si: iy, di: ix } };
                let passe = |x: Option<&Ligne>| x.is_some_and(|x| x.r.pass);
                let (avant, cru) = (ta.decider(&vraie, dest, &k), tc.decider(&croyance, dest, &k));
                // Un écart que `verifier` peut voir n'est pas répété.
                if passe(avant) || !passe(cru) || !passe(te.decider(&ecrite, dest, &k)) {
                    continue;
                }
                let Some(r) = avant.filter(|x| citees[x.i]).or(cru) else { continue };
                let id = r.r.id.clone();
                noter(&mut o, &id.clone(), || Ecart { id, de: "block".into(), vers: "pass".into(), count: 0, ex: format!("{} (réseau interne inconnu)", k.exemple()), elargi: true, attendu: false });
            }
        }
    }
    o.values().cloned().collect()
}

#[cfg(test)]
mod essais {
    use super::*;

    /// Le tri ne change aucune décision, quel que soit le côté.
    #[test]
    fn regles_triees_meme_decision() {
        let mut t = String::from("[ethernet0]\nname=out\nstate=1\nprotected=0\naddress=203.0.113.2\nmask=255.255.255.0\n[ethernet1]\nname=in\nstate=1\nprotected=1\naddress=10.0.2.1\nmask=255.255.255.0\n[ethernet2]\nname=dmz1\nstate=1\nprotected=1\naddress=DHCP\nCONFIG OBJECT FQDN NEW name=www.example.com ip=198.51.100.7\n");
        (1..7).for_each(|k| t += &format!("CONFIG OBJECT HOST NEW name=h{k} ip=10.{}.2.{k} resolve=static\n", 7 * (k % 2)));
        let mut h = Hasard(3.0);
        let bouts = ["any", "h1", "h2", "h3", "h4", "h5,h6", "!h1", "internet", "!internet", "Network_in", "www.example.com", "!www.example.com"];
        for _ in 0..300 {
            let (a, s, d, p, i) = (*h.dans(&["pass", "block"]), *h.dans(&bouts), *h.dans(&bouts), *h.dans(&["ssh", "http", "any"]), *h.dans(&["", " srcif=in", " dstif=dmz1", " dstif=in,out", " srcif=dmz1"]));
            t += &format!("CONFIG FILTER RULE INSERT index=9 type=filter position=end state={} action={a} srctarget={s} dsttarget={d} dstport={p}{i}\n", h.dans(&["on", "on", "off"]));
        }
        let ir = lit_sns::lire(&t, &[]);
        assert_eq!(ir.rules.len(), 300);
        let c = compiler(&ir, None, &HashMap::new());
        let ips: Vec<i64> = ["10.7.2.1", "10.0.2.2", "10.7.2.3", "10.0.2.4", "10.7.2.5", "10.0.2.6", "10.0.2.77", "10.77.77.10", "8.8.8.8"].iter().filter_map(|t| ip2n(t)).collect();
        let mut vues = std::collections::HashSet::new();
        for dest in [false, true] {
            for &y in &ips {
                for f in ["in", "out", "dmz1"] {
                    let tri = Tri::new(&c, dest, &Bout::Ip(y), f);
                    for x in ips.iter().map(|&n| Bout::Ip(n)).chain([Bout::Nom("fqdn:www.example.com".into())]) {
                        for (port, autre) in [(22, Some("in")), (80, Some("dmz1")), (9, None), (80, Some("out"))] {
                            let (y, iy, ix) = (Bout::Ip(y), Some(f.to_string()), autre.map(str::to_string));
                            let k = if dest { Flux { s: x.clone(), d: y, p: 6, port, si: ix, di: iy } } else { Flux { s: y, d: x.clone(), p: 6, port, si: iy, di: ix } };
                            let (a, b) = (c.decider(&k).map(|l| l.i), tri.decider(&c, dest, &k).map(|l| l.i));
                            assert_eq!(a, b, "{} {:?} {:?}", k.exemple(), k.si, k.di);
                            vues.insert(a);
                        }
                    }
                }
            }
        }
        assert!(vues.len() > 15, "{}", vues.len());
    }
}

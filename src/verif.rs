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

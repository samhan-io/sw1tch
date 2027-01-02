//! Flux d'essai rejoués sur deux conversions : accès ouverts et accès fermés.
//!
//! Les flux visent d'abord ce qui a changé : bornes des règles ajoutées, retirées ou modifiées, et juste à côté.
//! Chaque conversion juge le flux avec ses propres routes, interfaces, tunnels et redirections.

use super::exact::{self, Cite, Doutes};
use crate::modele::*;
use crate::outils::*;
use crate::vpn::inter;
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

/// Accès qui n'a pas le même sort des deux côtés.
#[derive(Clone, Debug, Default)]
pub struct Acces {
    pub vdom: String,
    pub ex: String,
    pub count: usize,
    /// Règle en cause : celle qui laisse passer, ou celle qui bloque maintenant.
    pub regle: String,
    pub avant: String,
    pub apres: String,
}
#[derive(Default)]
pub struct Bilan {
    pub n: usize,
    pub same: usize,
    pub ouverts: Vec<Acces>,
    pub fermes: Vec<Acces>,
    /// Accès que seul un critère non jugé décide : exemple, règle changée, et critères des règles en cause.
    pub peut_etre: Vec<(String, (usize, usize), Vec<Cite>)>,
    /// Règles dont la recherche d'accès ouverts, puis fermés, s'est arrêtée avant la fin.
    pub coupes: [usize; 2],
    /// Règles dont tous les exemples ne sont pas donnés.
    pub abreges: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Bout {
    Ip(i64),
    /// `fqdn:nom`, `internet`, ou une exclusion.
    Nom(String),
}
impl Bout {
    fn texte(&self) -> String {
        match self {
            Bout::Ip(n) => n2ip(*n),
            Bout::Nom(t) => match t.strip_prefix('!') {
                Some(x) => format!("tout sauf {}", x.replace("fqdn:", "")),
                None => t.trim_start_matches("fqdn:").into(),
            },
        }
    }
}
struct Flux<'f> {
    s: &'f Bout,
    d: &'f Bout,
    p: i64,
    port: i64,
    /// Identité de l'utilisateur ; `None` : personne n'est authentifié.
    qui: Option<&'f str>,
}

#[derive(Clone)]
pub struct Ligne<'a> {
    pub r: &'a Regle,
    pub actif: bool,
    pub s: Rc<Cote>,
    pub d: Rc<Cote>,
    pub v: Services,
    pub sif: Vec<String>,
    /// Identités admises.
    pub qui: Option<Vec<String>>,
    /// Blocage face aux redirections d'un FortiGate ; `None` : il ne les croise pas.
    pub devant: Option<Rc<Devant>>,
}
/// Ce qu'un blocage FortiGate vise quand des VIP existent. Le trafic redirigé se compare à l'interface et au port d'après NAT.
pub struct Devant {
    /// Destinations hors de toute VIP.
    pub base: Cote,
    /// Adresses publiées, sur les ports qu'aucune VIP ne redirige.
    pub reste: Vec<(Vec<Iv>, Services)>,
    pub parts: Vec<Part>,
    /// Les mêmes, réunies en un pavé quand rien d'autre n'autorise vers ces adresses : `reste` et `parts` sont alors inutiles.
    pub reunies: Option<[Part; 1]>,
}
/// Trafic redirigé que ce blocage arrête. `sur` : faux si la conf ne permet pas de le dire.
pub struct Part {
    pub iv: Vec<Iv>,
    pub v: Services,
    pub sur: bool,
}
/// Redirection d'une VIP : adresses publiques, service public, adresses et ports internes.
#[derive(Clone)]
struct Publie {
    ext: Iv,
    v: Services,
    map: Iv,
    ports: Option<Vec<Atom>>,
}
/// VIP que les politiques de cette conf utilisent.
fn publies(ir: &Ir) -> Vec<Publie> {
    let (r, mut o) = (Resolveur::new(ir), Vec::<Publie>::new());
    for n in ir.nats.iter().filter(|n| ir.fgt && n.on && !n.vide && !n.keep) {
        let d = r.cote(&n.dst, n.dst_neg);
        let (Some(map), [ext]) = (n.to_dst.as_ref().and_then(|t| r.un(t).iv.first().copied()), d.iv.as_slice()) else { continue };
        let p = Publie { ext: *ext, v: r.svcs(&n.svc), map, ports: n.to_dst_port.as_ref().and_then(|t| r.svcs(std::slice::from_ref(t))).map(|v| v.to_vec()) };
        if *ext != (0, MAX) && !o.iter().any(|x| (x.ext, x.map, &x.ports, sl(&x.v)) == (p.ext, p.map, &p.ports, sl(&p.v))) {
            o.push(p);
        }
    }
    o
}
fn communs(a: &[Atom], b: &[Atom]) -> Vec<Atom> {
    a.iter().flat_map(|x| b.iter().filter(|y| y.p == x.p && y.a <= x.b && x.a <= y.b).map(|y| Atom::new(x.p, x.a.max(y.a), x.b.min(y.b)))).collect()
}
/// Tous les services sauf ceux-là.
fn sauf_svc(l: &[Atom]) -> Vec<Atom> {
    (0..=255).flat_map(|p| {
        let fin = match p { 6 | 17 | 132 => 65535, 1 => 255, _ => 0 };
        inter(&invert(&merge(&l.iter().filter(|x| x.p == p).map(|x| (x.a.max(0), x.b.max(0))).collect::<Vec<_>>())), &[(0, fin)]).into_iter().map(move |v| Atom::new(p, v.0, v.1))
    }).collect()
}

/* ---------- état du réseau ---------- */

/// Interfaces d'une seule des deux confs qui ne laissent rien passer, et réseaux qui étaient derrière.
#[derive(Default)]
pub struct Eteint {
    noms: HashSet<String>,
    nets: Vec<Iv>,
    publies: Vec<Publie>,
}
fn etendue(net: i64, len: i64) -> Iv {
    (net_start(net, len), net_start(net, len) + taille(len) - 1)
}
/// Interfaces éteintes, avec les VLAN et les tunnels qu'elles portent.
fn eteintes(ir: &Ir) -> HashSet<String> {
    let mut o: HashSet<String> = ir.ifaces.values().filter(|i| i.off).map(|i| i.name.clone()).collect();
    loop {
        let suite: Vec<String> = ir.ifaces.values().filter(|i| o.contains(&i.parent) || (!i.membres.is_empty() && i.membres.iter().all(|m| o.contains(m)))).map(|i| &i.name)
            .chain(ir.tunnels.iter().filter(|t| o.contains(&t.ifc)).map(|t| &t.nom)).filter(|n| !o.contains(*n)).cloned().collect();
        if suite.is_empty() {
            return o;
        }
        o.extend(suite);
    }
}
/// Les deux confs comme elles routent : adresses secondaires comprises, sans ce qui passe par une interface éteinte.
/// Éteinte des deux côtés, elle est gardée : ce qui change derrière elle se verra au rallumage.
pub fn preparer<'x>(irs: [&'x Ir; 2], noms: [&HashMap<String, String>; 2]) -> [(Cow<'x, Ir>, Eteint); 2] {
    let (off, vips) = (irs.map(eteintes), irs.map(publies));
    [0, 1].map(|n| {
        let (ir, autre) = (irs[n], &off[1 - n]);
        let noms: HashSet<String> = off[n].iter().filter(|x| !autre.contains(noms[n].get(*x).unwrap_or(x))).cloned().collect();
        // Une VIP que seule l'autre conf utilise compte aussi, sinon tous les blocages paraîtraient changés.
        let mut publies = vips[n].clone();
        publies.extend(vips[1 - n].iter().filter(|x| ir.fgt && !vips[n].iter().any(|y| x.ext.0 <= y.ext.1 && y.ext.0 <= x.ext.1 && s_over(sl(&x.v), sl(&y.v)))).cloned());
        let mut e = Eteint { noms, nets: vec![], publies };
        if e.noms.is_empty() && ir.ifaces.values().all(|i| i.secondaires.is_empty()) {
            return (Cow::Borrowed(ir), e);
        }
        let mut o = ir.clone();
        let par: Vec<Option<String>> = o.routes.iter().chain(&o.routes_perdues).map(|r| ir.route_if(r)).collect();
        for (r, i) in o.routes.iter_mut().chain(&mut o.routes_perdues).zip(par) {
            if r.on && !r.blackhole && i.is_some_and(|i| e.noms.contains(&i)) {
                r.on = false;
                e.nets.extend((r.len > 0).then(|| etendue(r.net, r.len)));
            }
        }
        for i in ir.ifaces.values() {
            if e.noms.contains(&i.name) {
                e.nets.extend(i.ip.iter().chain(&i.secondaires).map(|&(a, l)| etendue(a, l)));
                let x = o.ifaces.get_mut(&i.name).unwrap();
                (x.ip, x.off) = (None, true);
            } else {
                o.routes.extend(i.secondaires.iter().map(|&(a, len)| Route { on: true, net: net_start(a, len), len, gw: None, ifc: i.name.clone(), comment: String::new(), blackhole: false, distance: 0 }));
            }
        }
        (Cow::Owned(o), e)
    })
}

/// Règles candidates pour une adresse, trouvées sans parcourir toute la liste.
pub struct Index {
    bornes: Vec<i64>,
    mots: usize,
    bits: Vec<u64>,
    /// Règles visées par « internet », dont la portée dépend de l'interface.
    libres: Vec<u64>,
    /// Règles qui peuvent viser un nom.
    noms: Vec<u64>,
}
impl Index {
    /// Au-delà, l'index prendrait trop de mémoire.
    const PLEIN: usize = 8_000_000;
    fn new<'c>(l: impl Iterator<Item = &'c Cote> + Clone, n: usize) -> Option<Index> {
        let mots = n.div_ceil(64).max(1);
        let mut bornes: Vec<i64> = l.clone().flat_map(|c| &c.iv).flat_map(|v| [v.0, v.1 + 1]).chain([0]).collect();
        bornes.sort_unstable();
        bornes.dedup();
        if bornes.len().saturating_mul(mots) > Self::PLEIN {
            return None;
        }
        let mut x = Index { bits: vec![0; bornes.len() * mots], bornes, mots, libres: vec![0; mots], noms: vec![0; mots] };
        for (i, c) in l.enumerate() {
            let (m, b) = (i / 64, 1u64 << (i % 64));
            for v in &c.iv {
                let (d, f) = (x.bornes.partition_point(|y| *y < v.0), x.bornes.partition_point(|y| *y <= v.1));
                (d..f).for_each(|k| x.bits[k * mots + m] |= b);
            }
            if c.op.iter().any(|t| t == "internet") {
                x.libres[m] |= b;
            }
            if c.all || c.ext || !c.op.is_empty() {
                x.noms[m] |= b;
            }
        }
        Some(x)
    }
    fn mot(&self, b: &Bout, k: usize) -> u64 {
        match b {
            Bout::Nom(_) => self.noms[k],
            Bout::Ip(n) => self.bits[(self.bornes.partition_point(|y| y <= n).max(1) - 1) * self.mots + k] | self.libres[k],
        }
    }
}
pub struct Table<'a> {
    pub l: Vec<Ligne<'a>>,
    idx: Option<(Index, Index)>,
}
impl<'a> Table<'a> {
    fn new(l: Vec<Ligne<'a>>) -> Self {
        let idx = Index::new(l.iter().map(|x| &*x.s), l.len()).zip(Index::new(l.iter().map(|x| &*x.d), l.len()));
        Table { l, idx }
    }
    /// Première ligne qui convient.
    fn premiere(&self, k: &Flux, ok: impl Fn(&Ligne) -> bool) -> Option<usize> {
        let Some((s, d)) = &self.idx else { return self.l.iter().position(ok) };
        for m in 0..s.mots {
            let mut b = s.mot(k.s, m) & d.mot(k.d, m);
            while b != 0 {
                let i = m * 64 + b.trailing_zeros() as usize;
                if i < self.l.len() && ok(&self.l[i]) {
                    return Some(i);
                }
                b &= b - 1;
            }
        }
        None
    }
}

/// Réseaux d'un tunnel : ce qu'il transporte, puis ses couples local et distant.
pub type Porte = (Vec<Iv>, Vec<(Vec<Iv>, Vec<Iv>)>);

/// Une conversion, prête à juger des flux.
pub struct Juge<'a> {
    pub ir: &'a Ir,
    pub regles: Table<'a>,
    pub nats: Table<'a>,
    /// Redirections d'une politique FortiGate, par rang de règle.
    par_regle: HashMap<usize, Vec<usize>>,
    rediriges: bool,
    pub vers: Vec<(Option<Iv>, Option<Vec<Atom>>)>,
    publies: Vec<Publie>,
    pub eteintes: HashSet<String>,
    /// Réseaux qu'aucune route active n'atteint, et ceux qu'une route de rejet arrête.
    pub morts: Vec<Iv>,
    pub trous: Vec<Iv>,
    routage: Routage,
    /// Interface d'une adresse, et si une route précise y mène.
    chemins: RefCell<HashMap<i64, (Option<String>, bool)>>,
    pub tunnels: HashMap<String, Porte>,
    nets: Vec<(i64, i64)>,
    wans: Vec<String>,
    pub noms: Vec<String>,
}
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Sort {
    passe: bool,
    regle: Option<usize>,
    redirige: String,
    /// Ce qui arrête un flux qu'une règle autorise.
    arret: String,
}

pub fn identite(t: &crate::utilisateurs::Terme) -> String {
    format!("{t:?}")
}

/// Identités qu'on ne sait pas lire : chaque nom cité compte pour une, pour qu'un nom retiré resserre la règle.
fn illisibles(texte: &str) -> Vec<String> {
    let l: Vec<String> = texte.split("), ").filter_map(|p| p.trim_end_matches(')').split_once(" (")).flat_map(|(quoi, l)| l.split(", ").map(move |n| format!("?{quoi} {n}"))).collect();
    if l.is_empty() { vec![format!("?{texte}")] } else { l }
}

impl<'a> Juge<'a> {
    pub fn new(ir: &'a Ir, eteint: &Eteint) -> Self {
        let r = Resolveur::new(ir);
        // Une même liste d'objets n'est résolue qu'une fois.
        let mut vus: HashMap<(Vec<String>, bool), Rc<Cote>> = HashMap::new();
        let mut cote = |l: &[String], neg: bool| {
            vus.entry((l.to_vec(), neg)).or_insert_with(|| {
                let c = r.cote(l, neg);
                // « Tout sauf ces réseaux » couvre aussi un nom, dont l'adresse n'est pas connue ici.
                let ext = c.ext || (neg && c.op.is_empty() && !c.missing && !c.iv.is_empty());
                Rc::new(Cote { ext, ..c })
            }).clone()
        };
        let mut ligne = |x: &'a Regle| Ligne {
            actif: x.on && !x.vide, s: cote(&x.src, x.src_neg), d: cote(&x.dst, x.dst_neg), v: r.svcs(&x.svc), r: x,
            sif: if x.via_ipsec && x.sif.is_empty() { vec!["@ipsec".into()] } else { x.sif.clone() },
            qui: match &x.qui {
                // Coupée faute de compte actif, la règle ne visait que ces comptes-là.
                q if !x.admis.is_empty() && (q.is_some() || x.vide) => Some(x.admis.clone()),
                q => q.as_ref().map(|q| q.termes.as_ref().map_or_else(|_| illisibles(&q.texte), |l| l.iter().map(identite).collect())),
            },
            devant: None,
        };
        let mut lignes: Vec<Ligne> = ir.rules.iter().map(&mut ligne).collect();
        let nats = Table::new(ir.nats.iter().map(&mut ligne).collect());
        let mut par_regle: HashMap<usize, Vec<usize>> = HashMap::new();
        ir.nats.iter().enumerate().filter_map(|(i, n)| n.regle.map(|r| (r, i))).for_each(|(r, i)| par_regle.entry(r).or_default().push(i));
        let vers: Vec<(Option<Iv>, Option<Vec<Atom>>)> = ir.nats.iter().map(|x| (x.to_dst.as_ref().and_then(|t| r.un(t).iv.first().copied()), x.to_dst_port.as_ref().and_then(|t| r.svcs(std::slice::from_ref(t))).map(|v| v.to_vec()))).collect();
        let tunnels = ir.tunnels.iter().map(|t| (t.nom.clone(), (t.reseaux(true), t.liens.iter().filter(|l| l.on).map(|l| (merge(&l.local), l.portes())).collect()))).collect();
        let nets = ir.ifaces.values().filter_map(|i| i.ip).filter(|x| x.1 < 32).map(|(a, l)| (net_start(a, l), l))
            .chain(ir.tunnels.iter().flat_map(|t| t.reseaux(true)).filter(|v| *v != (0, MAX)).flat_map(crate::vpn::reseaux)).collect();
        let noms = uniq(ir.ifaces.keys().cloned().chain(ir.rules.iter().flat_map(|r| r.sif.iter().chain(&r.dif)).filter(|n| *n != "any").cloned()));
        let routage = Routage::new(ir);
        let publies = eteint.publies.clone();
        if !publies.is_empty() {
            devant(&mut lignes, &publies, &r, &routage);
        }
        let regles = Table::new(lignes);
        Juge { ir, publies, eteintes: eteint.noms.clone(), morts: vec![], trous: vec![], regles, nats, par_regle, rediriges: ir.nats.iter().any(|n| n.to_dst.is_some()), vers, routage, chemins: RefCell::default(), tunnels, nets, wans: ir.wans(), noms }
    }
    /// Réseaux sans issue ici : derrière une interface éteinte, sous une route de rejet, ou sans route alors que l'autre conf en a une.
    pub fn sans_issue(&self, eteint: &Eteint, autre: &Juge) -> (Vec<Iv>, Vec<Iv>) {
        let long = |v: &Iv| v.1 - v.0;
        // Réseaux joignables, avec la distance de leur route.
        let vifs = |ir: &Ir| -> Vec<(Iv, i64)> {
            let mut o: Vec<(Iv, i64)> = ir.ifaces.values().filter_map(|i| i.ip).map(|(a, l)| (etendue(a, l), 0)).collect();
            o.extend(ir.routes_lues().filter(|r| r.on && !r.blackhole && r.len > 0).map(|r| (etendue(r.net, r.len), r.distance)));
            o.extend(ir.routes_ssl().into_iter().map(|(a, l, _)| (etendue(a, l), 0)));
            o.extend(ir.tunnels.iter().filter(|t| !t.par_route()).flat_map(|t| t.prefixes()).map(|(a, l)| (etendue(a, l), 0)));
            o
        };
        let sans = |v: Iv, l: Vec<Iv>| if l.is_empty() { vec![v] } else { inter(&[v], &invert(&merge(&l))) };
        let rejets = |ir: &Ir| -> Vec<Iv> {
            let vifs = vifs(ir);
            // Hors FortiGate, un tunnel passe avant les routes, même plus précises.
            let tunnels: Vec<Iv> = ir.tunnels.iter().filter(|t| !t.par_route()).flat_map(|t| t.portes()).collect();
            merge(&ir.routes_lues().filter(|r| r.on && r.blackhole).flat_map(|r| {
                let v = etendue(r.net, r.len);
                sans(v, vifs.iter().filter(|x| long(&x.0) < long(&v) || (x.0 == v && x.1 <= r.distance)).map(|x| x.0).chain(tunnels.clone()).filter(|x| x.0 <= v.1 && v.0 <= x.1).collect())
            }).collect::<Vec<_>>())
        };
        let (miens, mut trous) = (vifs(self.ir), rejets(self.ir));
        // Une route apprise par BGP ou OSPF peut passer devant le rejet, sans être dans la conf.
        if [self.ir, autre.ir].iter().any(|i| i.dynamique.present()) {
            trous = inter(&trous, &invert(&rejets(autre.ir)));
        }
        // Une adresse publique derrière une interface éteinte reste joignable par la route par défaut.
        let mut morts: Vec<Iv> = eteint.nets.iter().filter(|v| crate::reseau::privee(v.0)).flat_map(|&v| sans(v, miens.iter().map(|x| x.0).filter(|x| x.0 <= v.1 && v.0 <= x.1).collect())).collect();
        // Un réseau privé que seul l'autre conf sait joindre ne l'est pas par Internet.
        let internet = |n: i64| !self.routage.precis(n) && self.routage.iface(n, n).and_then(|i| self.ir.ifaces.get(&i)).is_some_and(|i| i.wan && i.ip.is_some_and(|x| !crate::reseau::privee(x.0)));
        morts.extend(vifs(autre.ir).into_iter().map(|x| x.0).filter(|v| crate::reseau::privee(v.0)).flat_map(|v| sans(v, miens.iter().map(|x| x.0).filter(|x| x.0 <= v.1 && v.0 <= x.1).collect())).filter(|v| internet(v.0)));
        // Aucune route ici, une route là-bas. Il faut être sûr que la conf dit toutes ses routes.
        let ir = self.ir;
        let complete = !self.aveugle() && ir.sans_adresse().is_empty() && !ir.ifaces.values().any(|i| !i.off && i.ip.is_none() && (i.dhcp || i.pppoe.is_some())) && !ir.dynamique.present()
            && ir.sdwan.membres.is_empty() && ir.routeurs.is_empty() && !ir.routes_lues().any(|r| r.on && r.len == 0);
        if complete {
            morts.extend(vifs(autre.ir).into_iter().map(|x| x.0).filter(|v| self.routage.iface(v.0, v.0).is_none() && self.routage.iface(v.1, v.1).is_none() && !miens.iter().any(|x| x.0 .0 <= v.1 && v.0 <= x.0 .1)));
        }
        // L'adresse publique d'une redirection n'est pas routée : c'est le serveur qui doit être joignable.
        let coupes = merge(&[trous.clone(), morts.clone()].concat());
        let vers: Vec<(Iv, bool)> = self.nats.l.iter().zip(&self.vers).filter(|x| x.0.actif).filter_map(|(l, v)| Some((l, v.0?))).flat_map(|(l, m)| {
            let mort = !coupes.is_empty() && inter(&[m], &invert(&coupes)).is_empty() || self.routage.iface(m.0, m.1).is_some_and(|i| self.eteintes.contains(&i));
            l.d.iv.iter().filter(|v| **v != (0, MAX)).map(move |v| (*v, mort)).collect::<Vec<_>>()
        }).collect();
        let publics = invert(&merge(&vers.iter().map(|x| x.0).collect::<Vec<_>>()));
        (morts, trous) = (inter(&merge(&morts), &publics), inter(&trous, &publics));
        trous.extend(vers.iter().filter(|x| x.1 && !vers.iter().any(|y| !y.1 && y.0 .0 <= x.0 .1 && x.0 .0 <= y.0 .1)).map(|x| x.0));
        (morts, merge(&trous))
    }
    /// Ce flux est-il redirigé par une VIP de FortiGate ?
    fn publie(&self, k: &Flux) -> bool {
        matches!(k.d, Bout::Ip(d) if self.publies.iter().any(|p| *d >= p.ext.0 && *d <= p.ext.1 && sert(&p.v, k)))
    }
    fn ligne(&self, i: Option<usize>, nat: bool) -> Option<Ligne<'a>> {
        i.map(|i| if nat { self.nats.l[i].clone() } else { self.regles.l[i].clone() })
    }
    /// Aucune interface n'a d'adresse connue : le chemin d'un flux est supposé.
    pub fn aveugle(&self) -> bool {
        !self.ir.rules.is_empty() && !self.ir.ifaces.values().any(|i| i.ip.is_some())
    }
    pub fn lent(&self) -> bool {
        self.regles.idx.is_none() || self.nats.idx.is_none()
    }
    pub fn chemin(&self, n: i64) -> (Option<String>, bool) {
        self.chemins.borrow_mut().entry(n).or_insert_with(|| (self.routage.iface(n, n), self.routage.precis(n))).clone()
    }
    fn touche(&self, c: &Cote, x: &Bout, i: Option<&str>) -> bool {
        c.all || match x {
            Bout::Nom(t) => c.op.contains(t) || (c.ext && t.starts_with("fqdn:")),
            Bout::Ip(n) => dans(&c.iv, *n) || (c.op.iter().any(|t| t == "internet") && i.is_some_and(|i| self.ir.est_wan(i))),
        }
    }
    fn correspond(&self, c: &Ligne, k: &Flux, i1: Option<&str>, i2: Option<&str>, publie: bool) -> bool {
        let par = |l: &[String], i: Option<&str>| i.is_none_or(|i| l.is_empty() || l.iter().any(|x| x == i || x == "any"));
        let devant = c.devant.as_ref().filter(|_| publie);
        c.actif && par(&c.sif, i1)
            && match (devant, k.d) {
                (Some(v), Bout::Ip(d)) => v.parts.iter().any(|p| p.sur && sert(&p.v, k) && dans(&p.iv, *d)),
                _ => par(&c.r.dif, i2) && sert(&c.v, k) && self.touche(&c.d, k.d, i2),
            }
            && c.qui.as_ref().is_none_or(|l| k.qui.is_some_and(|q| l.iter().any(|x| x == q)))
            && self.touche(&c.s, k.s, i1)
    }
    fn juger(&self, k: &Flux, i1: Option<&str>, i2: Option<&str>) -> Sort {
        let publie = self.publie(k);
        let regle = self.regles.premiere(k, |c| self.correspond(c, k, i1, i2, publie));
        let mut o = Sort { passe: regle.is_some_and(|i| self.ir.rules[i].pass), regle, redirige: String::new(), arret: String::new() };
        if !o.passe {
            return o;
        }
        if let Some(i) = [i1, i2].into_iter().flatten().find(|i| self.eteintes.contains(*i)) {
            (o.passe, o.arret) = (false, format!("interface « {} » éteinte", clean(i)));
            return o;
        }
        let parmi = |l: &[Iv], x: &Bout| matches!(x, Bout::Ip(n) if dans(l, *n));
        if parmi(&self.morts, k.s) || parmi(&self.morts, k.d) || parmi(&self.trous, k.d) {
            (o.passe, o.arret) = (false, if parmi(&self.trous, k.d) { "arrêté par une route de rejet".into() } else { "réseau sans route active".into() });
            return o;
        }
        // Un tunnel ne transporte que ses propres couples de réseaux.
        if let (Bout::Ip(s), Bout::Ip(d)) = (k.s, k.d) {
            let porte = |i: Option<&str>, distant: i64, local: i64| i.and_then(|i| self.tunnels.get(i).map(|t| (i, t))).filter(|(_, t)| !t.1.iter().any(|x| dans(&x.0, local) && dans(&x.1, distant))).map(|x| x.0.to_string());
            if let Some(t) = porte(i1, *s, *d).or_else(|| porte(i2, *d, *s)) {
                (o.passe, o.arret) = (false, format!("hors des réseaux du tunnel « {t} »"));
                return o;
            }
        }
        if self.rediriges {
            o.redirige = self.rediriger(k, regle.unwrap(), i1, i2);
        }
        o
    }
    /// Adresse et port atteints après redirection ; vide s'il n'y en a pas.
    fn rediriger(&self, k: &Flux, regle: usize, i1: Option<&str>, i2: Option<&str>) -> String {
        let ok = |c: &Ligne| self.correspond(c, k, i1, i2, false);
        let n = if self.ir.fgt { self.par_regle.get(&regle).and_then(|l| l.iter().copied().find(|&i| ok(&self.nats.l[i]))) } else { self.nats.premiere(k, ok) };
        let Some((n, x)) = n.map(|n| (n, &self.nats.l[n])).filter(|x| !x.1.r.keep) else { return String::new() };
        let (Some((a, b)), ports) = &self.vers[n] else { return String::new() };
        let egal = if let Bout::Ip(d) = k.d { x.d.iv.iter().find(|v| *d >= v.0 && *d <= v.1).filter(|v| v.1 - v.0 == b - a).map(|v| a + d - v.0) } else { None };
        let ou = egal.map_or_else(|| if b > a { format!("{}-{}", n2ip(*a), n2ip(*b)) } else { n2ip(*a) }, n2ip);
        let mut port = k.port;
        if let Some(t) = ports.as_ref().and_then(|l| l.iter().find(|z| z.p == k.p).or(l.first())) {
            let de = x.v.as_ref().and_then(|v| v.iter().find(|z| z.p == k.p && k.port >= z.a && k.port <= z.b));
            port = match de {
                Some(de) if t.a != t.b => t.a + k.port - de.a,
                _ => t.a,
            };
        }
        if k.p == 6 || k.p == 17 { format!("{ou}:{port}") } else { ou }
    }
    fn dire(&self, s: &Sort) -> String {
        let id = s.regle.map(|i| self.ir.rules[i].id.clone());
        match (&id, s.passe) {
            _ if !s.arret.is_empty() => s.arret.clone(),
            (None, _) => "bloqué, aucune règle ne l'autorise".into(),
            (Some(i), false) => format!("bloqué par la règle {i}"),
            (Some(i), true) if s.redirige.is_empty() => format!("autorisé par la règle {i}"),
            (Some(i), true) => format!("autorisé par la règle {i}, redirigé vers {}", s.redirige),
        }
    }
}
fn sert(v: &Services, k: &Flux) -> bool {
    v.as_ref().is_none_or(|v| v.iter().any(|a| a.p == k.p && k.port >= a.a && k.port <= a.b))
}
/// Pose sur chaque blocage ce qu'il arrête du trafic redirigé.
fn devant(lignes: &mut [Ligne], publies: &[Publie], r: &Resolveur, routage: &Routage) {
    // Ports publiés de chaque adresse, toutes VIP réunies.
    let mut par_ports: Vec<(Vec<Atom>, Vec<Iv>)> = vec![];
    for p in publies {
        let memes: Vec<&Publie> = publies.iter().filter(|x| x.ext.0 <= p.ext.1 && p.ext.0 <= x.ext.1).collect();
        if memes.iter().all(|x| x.v.is_some()) {
            let mut l: Vec<Atom> = memes.iter().filter_map(|x| sl(&x.v)).flatten().copied().collect();
            l.sort_by_key(|x| (x.p, x.a, x.b));
            l.dedup();
            match par_ports.iter_mut().find(|x| x.0 == l) {
                Some(x) => x.1.push(p.ext),
                None => par_ports.push((l, vec![p.ext])),
            }
        }
    }
    let libres: Vec<(Vec<Atom>, Vec<Iv>)> = par_ports.into_iter().map(|(l, v)| (sauf_svc(&l), merge(&v))).collect();
    let (hors, sorties) = (invert(&merge(&publies.iter().map(|p| p.ext).collect::<Vec<_>>())), publies.iter().map(|p| routage.iface(p.map.0, p.map.1)).collect::<Vec<_>>());
    // Autorisations vers ces adresses sans passer par une VIP : interfaces d'entrée, quand la sortie convient.
    let nomme = |l: &Ligne| !l.r.dst_neg && l.r.dst.iter().all(|n| n != "any" && publies.iter().any(|p| r.un(n).iv == [p.ext]));
    let routes: Vec<Option<String>> = publies.iter().map(|p| routage.iface(p.ext.0, p.ext.1)).collect();
    let larges: Vec<Vec<String>> = lignes.iter().filter(|l| l.actif && l.r.pass && !nomme(l)).filter(|l| publies.iter().zip(&routes).any(|(p, i)| (l.r.dif.is_empty() || i.as_ref().is_none_or(|i| l.r.dif.contains(i))) && (l.d.all || l.d.iv.iter().any(|v| v.0 <= p.ext.1 && p.ext.0 <= v.1)))).map(|l| l.sif.clone()).collect();
    // Beaucoup de blocages visent la même destination : un seul calcul pour tous.
    type Cle = (*const Cote, Vec<String>, Vec<String>, Option<bool>, bool);
    let mut faits: HashMap<Cle, Option<Rc<Devant>>> = HashMap::new();
    for l in lignes.iter_mut().filter(|l| l.actif && !l.r.pass) {
        let seul = !larges.iter().any(|x| if_over(&l.sif, x));
        let cle = (Rc::as_ptr(&l.d), l.r.svc.clone(), l.r.dif.clone(), l.r.vise_vip, seul);
        if let Some(x) = faits.get(&cle) {
            l.devant = x.clone();
            continue;
        }
        let nommee = nomme(l);
        let touche = |v: Iv| inter(&l.d.iv, &[v]);
        let concerne = l.d.all || publies.iter().any(|p| !touche(p.ext).is_empty() || !touche(p.map).is_empty());
        let x = (!nommee && concerne).then(|| {
            let (mut parts, mut exclue): (Vec<Part>, bool) = (vec![], false);
            for (p, sortie) in publies.iter().zip(&sorties).filter(|_| l.r.vise_vip != Some(false)) {
                let (pe, pm) = (touche(p.ext), !touche(p.map).is_empty());
                let (iv, mut sur) = if l.d.all { (vec![p.ext], true) } else if pe.is_empty() { (if pm { vec![p.ext] } else { continue }, false) } else { (pe, pm) };
                sur &= l.r.vise_vip == Some(true);
                match sortie {
                    _ if l.r.dif.is_empty() => {}
                    Some(i) if l.r.dif.contains(i) => {}
                    Some(_) => {
                        exclue = true;
                        continue;
                    }
                    None => sur = false,
                }
                // Le service se compare au port interne, et se dit ici en port public.
                let v: Services = match (sl(&l.v), &p.ports) {
                    (None, _) => p.v.clone(),
                    (Some(s), None) => Some(Rc::new(sl(&p.v).map_or(s.to_vec(), |v| communs(s, v)))),
                    (Some(s), Some(m)) => Some(Rc::new(sl(&p.v).unwrap_or(&[]).iter().flat_map(|e| m.iter().filter(move |m| m.p == e.p).flat_map(move |m| communs(s, &[*m]).into_iter().map(move |x| if m.a == m.b { *e } else { Atom::new(e.p, e.a + x.a - m.a, e.a + x.b - m.a) }))).collect())),
                };
                if sl(&v).is_some_and(|v| v.is_empty()) {
                    continue;
                }
                match parts.iter_mut().find(|x| x.sur == sur && sl(&x.v) == sl(&v)) {
                    Some(x) => x.iv.extend(iv),
                    None => parts.push(Part { iv, v, sur }),
                }
            }
            parts.iter_mut().for_each(|p| p.iv = merge(&p.iv));
            let reste = libres.iter().filter_map(|(v, ext)| {
                let (iv, v) = (if l.d.all { ext.clone() } else { inter(&l.d.iv, ext) }, sl(&l.v).map_or_else(|| v.clone(), |s| communs(s, v)));
                (!iv.is_empty() && !v.is_empty()).then(|| (iv, Some(Rc::new(v))))
            }).collect();
            // Tous les services, et aucune adresse publiée qui échappe en partie au blocage.
            let prises = merge(&parts.iter().flat_map(|p| p.iv.clone()).collect::<Vec<_>>());
            let entiere = seul && l.v.is_none() && !parts.is_empty() && parts.iter().all(|p| p.sur == parts[0].sur) && !exclue && publies.iter().all(|p| { let x = inter(&prises, &[p.ext]); x.is_empty() || x == [p.ext] });
            let reunies = entiere.then(|| [Part { iv: prises, v: None, sur: parts[0].sur }]);
            Rc::new(Devant { reunies, base: Cote { iv: if l.d.all { hors.clone() } else { inter(&l.d.iv, &hors) }, ..(*l.d).clone() }, reste, parts })
        });
        faits.insert(cle, x.clone());
        l.devant = x;
    }
}
/// `l` est triée et sans recouvrement quand elle est longue.
fn dans(l: &[Iv], n: i64) -> bool {
    if l.len() < 16 {
        return l.iter().any(|v| n >= v.0 && n <= v.1);
    }
    let k = l.partition_point(|v| v.0 <= n);
    k > 0 && n <= l[k - 1].1
}

/// Tirage reproductible.
struct Hasard(u64);
impl Hasard {
    fn n(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        ((self.0 >> 33) % n.max(1) as u64) as usize
    }
    fn entre(&mut self, a: i64, b: i64) -> i64 {
        a + self.n((b - a + 1).max(1) as usize) as i64
    }
    /// Jusqu'à `n` éléments de `l`, tous s'il y en a moins.
    fn quelques<T: Clone>(&mut self, l: &[T], n: usize) -> Vec<T> {
        if l.len() <= n { l.to_vec() } else { (0..n).map(|_| l[self.n(l.len())].clone()).collect() }
    }
}

/// Une règle à viser : son rang avant, son rang après, et si elle a changé.
pub struct Visee {
    pub a: Option<usize>,
    pub b: Option<usize>,
    pub change: bool,
}
const PORTS: [(i64, i64); 8] = [(6, 80), (6, 443), (6, 22), (17, 53), (1, 8), (6, 3389), (17, 40000), (47, 0)];

struct Tireur {
    h: Hasard,
    nets: Vec<(i64, i64)>,
    bornes: Vec<i64>,
    ports: Vec<(i64, i64)>,
}
impl Tireur {
    fn adresses(&mut self, c: &Cote, cible: &[Iv], o: &mut Vec<Bout>) {
        for (a, b) in self.h.quelques(cible, 6) {
            o.extend([self.h.entre(a, b), a, b].map(Bout::Ip));
        }
        for (a, b) in self.h.quelques(&c.iv, 5) {
            if (a, b) != (0, MAX) {
                o.extend([self.h.entre(a, b), a, b].map(Bout::Ip));
                o.extend([a - 1, b + 1].into_iter().filter(|n| (0..=MAX).contains(n)).map(Bout::Ip));
            } else {
                for (r, l) in self.h.quelques(&self.nets.clone(), 4) {
                    o.push(Bout::Ip(r + self.h.n(taille(l) as usize) as i64));
                }
                o.push(Bout::Ip(self.h.entre(0x0100_0000, 0xdfff_ffff)));
            }
            // Bornes des autres règles, à l'intérieur de celle-ci.
            let (d, f) = (self.bornes.partition_point(|n| *n < a), self.bornes.partition_point(|n| *n <= b));
            for _ in 0..if f > d { 3 } else { 0 } {
                o.push(Bout::Ip(self.bornes[d + self.h.n(f - d)]));
            }
        }
        o.extend(self.h.quelques(&c.op, 4).into_iter().map(Bout::Nom));
    }
    fn services(&mut self, v: &Services, cible: &[Atom], o: &mut Vec<(i64, i64)>) {
        for x in self.h.quelques(cible, 6) {
            o.extend([(x.p, x.a), (x.p, x.b), (x.p, self.h.entre(x.a, x.b))]);
        }
        match sl(v) {
            None => {
                o.extend(self.h.quelques(&PORTS, 5));
                o.extend(self.h.quelques(&self.ports.clone(), 4));
            }
            Some(l) => for x in self.h.quelques(l, 5) {
                o.extend([(x.p, x.a), (x.p, x.b), (x.p, self.h.entre(x.a, x.b))]);
                if x.avec_ports() {
                    o.extend([x.a - 1, x.b + 1].into_iter().filter(|n| (1..=65535).contains(n)).map(|n| (x.p, n)));
                }
            },
        }
    }
}
/// Ce que couvre un côté et pas l'autre.
fn ecart(a: &Cote, b: &Cote) -> Vec<Iv> {
    if a.iv == b.iv {
        return vec![];
    }
    [inter(&a.iv, &invert(&b.iv)), inter(&b.iv, &invert(&a.iv))].concat()
}
pub fn ecart_svc(a: &Services, b: &Services) -> Vec<Atom> {
    let (Some(a), Some(b)) = (sl(a), sl(b)) else { return vec![] };
    let un = |a: &[Atom], b: &[Atom]| {
        let mut o = vec![];
        for p in a.iter().map(|x| x.p).collect::<HashSet<_>>() {
            let l = |x: &[Atom]| merge(&x.iter().filter(|x| x.p == p).map(|x| (x.a, x.b)).collect::<Vec<_>>());
            o.extend(inter(&l(a), &invert(&l(b))).into_iter().map(|v| Atom::new(p, v.0, v.1)));
        }
        o
    };
    let mut o = [un(a, b), un(b, a)].concat();
    o.sort_by_key(|x| (x.p, x.a));
    o
}

/// Réseaux dont le chemin change : interface ou route d'un seul côté, ou réseau qu'un tunnel ne transporte plus.
/// Les règles peuvent être les mêmes, et l'accès non.
fn mouvants(a: &Juge, b: &Juge, vers_b: &HashMap<String, String>) -> Vec<Iv> {
    let chemins = |j: &Juge, noms: Option<&HashMap<String, String>>| -> HashSet<(i64, i64, String)> {
        let directs = j.ir.ifaces.values().filter_map(|i| i.ip.map(|(x, l)| (net_start(x, l), l, i.name.clone())));
        let routes = j.ir.routes_lues().filter(|r| r.on).map(|r| (r.net, r.len, if r.blackhole { "rejet".into() } else { j.ir.route_if(r).unwrap_or_default() }));
        directs.chain(routes).filter(|x| x.1 > 0).map(|(x, l, n)| (x, l, noms.and_then(|m| m.get(&n).cloned()).unwrap_or(n))).collect()
    };
    let (x, y) = (chemins(a, Some(vers_b)), chemins(b, None));
    let mut o: Vec<Iv> = x.symmetric_difference(&y).map(|(n, l, _)| (*n, *n + taille(*l) - 1)).collect();
    let tunnels = |j: &Juge, distant: bool| merge(&j.ir.tunnels.iter().flat_map(|t| t.reseaux(distant)).collect::<Vec<_>>());
    for d in [true, false] {
        let (x, y) = (tunnels(a, d), tunnels(b, d));
        o.extend([inter(&x, &invert(&y)), inter(&y, &invert(&x))].concat());
    }
    o.sort_unstable();
    o.dedup();
    o
}

/// `noms` : interface d'un côté, puis son nom de l'autre (dans les deux sens, par côté).
pub fn rejouer(a: &Juge, b: &Juge, noms: [&HashMap<String, String>; 2], regles: &[Visee], nats: &[Visee], doutes: [&Doutes; 2]) -> Bilan {
    let mut bornes: Vec<i64> = [a, b].iter().flat_map(|j| j.regles.l.iter().flat_map(|l| l.s.iv.iter().chain(&l.d.iv))).flat_map(|v| [v.0, v.1, v.1 + 1]).filter(|n| *n > 0 && *n < MAX).collect();
    bornes.sort_unstable();
    bornes.dedup();
    let mut ports: Vec<(i64, i64)> = [a, b].iter().flat_map(|j| j.regles.l.iter().filter_map(|l| sl(&l.v)).flatten()).flat_map(|x| [(x.p, x.a), (x.p, x.b)]).collect();
    ports.sort_unstable();
    ports.dedup();
    let mut nets = [a.nets.clone(), b.nets.clone()].concat();
    nets.sort_unstable();
    nets.dedup();
    let mut t = Tireur { h: Hasard(7), nets, bornes, ports };
    let (changees, stables) = (regles.iter().chain(nats).filter(|v| v.change).count(), regles.iter().chain(nats).filter(|v| !v.change).count());
    // Sans index, chaque flux parcourt toute la liste : moins de flux.
    let frein = if a.lent() || b.lent() { 10 } else { 1 };
    let (beaucoup, peu) = ((60_000 / frein / changees.max(1)).clamp(6, 300), (40_000 / frein / stables.max(1)).clamp(3, 40));
    let mouvants = mouvants(a, b, noms[0]);
    let mut o = Bilan::default();
    let mut ecarts = Groupes::new();
    let mut l: Vec<(bool, Acces)> = vec![];
    for (v, nat) in regles.iter().map(|v| (v, false)).chain(nats.iter().map(|v| (v, true))) {
        let (x, y) = (a.ligne(v.a, nat), b.ligne(v.b, nat));
        if [&x, &y].iter().all(|z| z.as_ref().is_none_or(|z| !z.r.on)) {
            continue;
        }
        let (mut ps, mut pd, mut pv) = (vec![], vec![], vec![]);
        if let (Some(x), Some(y), true) = (&x, &y, v.change) {
            t.adresses(&x.s, &ecart(&x.s, &y.s), &mut ps);
            t.adresses(&x.d, &ecart(&x.d, &y.d), &mut pd);
            t.services(&x.v, &ecart_svc(&x.v, &y.v), &mut pv);
        } else if let Some(z) = x.as_ref().or(y.as_ref()) {
            t.adresses(&z.s, &[], &mut ps);
            t.adresses(&z.d, &[], &mut pd);
            t.services(&z.v, &[], &mut pv);
        }
        if let (Some(_), Some(y), true) = (&x, &y, v.change) {
            t.adresses(&y.s, &[], &mut ps);
            t.adresses(&y.d, &[], &mut pd);
            t.services(&y.v, &[], &mut pv);
        }
        if ps.is_empty() || pd.is_empty() || pv.is_empty() {
            continue;
        }
        // Interfaces de la règle, sous leurs deux noms.
        let indices = |f: for<'l> fn(&'l Ligne) -> &'l Vec<String>| -> Vec<(String, String)> {
            let de_a = x.iter().flat_map(f).filter(|n| *n != "any").map(|n| (n.clone(), noms[0].get(n).unwrap_or(n).clone()));
            let de_b = y.iter().flat_map(f).filter(|n| *n != "any").map(|n| (noms[1].get(n).unwrap_or(n).clone(), n.clone()));
            let mut l: Vec<_> = de_a.chain(de_b).collect();
            l.sort_unstable();
            l.dedup();
            l
        };
        let (sifs, difs) = (indices(|z| &z.sif), indices(|z| &z.r.dif));
        let mut qui: Vec<Option<String>> = [&x, &y].iter().filter_map(|z| z.as_ref()?.qui.as_ref()).flat_map(|l| l.iter().take(3).cloned().map(Some)).collect();
        qui.dedup();
        qui.insert(0, None);
        // Adresses de la règle dont le chemin change, essayées à part.
        for (source, c) in x.iter().map(|z| (true, &z.s)).chain(x.iter().map(|z| (false, &z.d))).take(if nat { 0 } else { 2 }) {
            let vises: Vec<Iv> = t.h.quelques(&mouvants, 200).into_iter().filter_map(|m| super::recoupe(&c.iv, &[m])).collect();
            for (i, (d, f)) in t.h.quelques(&vises, 4).into_iter().enumerate() {
                for j in 0..3 {
                    let m = Bout::Ip(t.h.entre(d, f));
                    let (s, d) = (if source { &m } else { &ps[t.h.n(ps.len())] }, if source { &pd[t.h.n(pd.len())] } else { &m });
                    let (p, port) = pv[(i + j) % pv.len()];
                    essayer(a, b, noms, &mut t.h, &Flux { s, d, p, port, qui: qui[j % qui.len()].as_deref() }, (&sifs, &difs), 1, &mut o, &mut ecarts, &mut l);
                }
            }
        }
        let n = if v.change { beaucoup } else { peu };
        for i in 0..n {
            // Chaque point est essayé au moins une fois, puis au hasard.
            let (is, id, iv) = match i {
                i if i < ps.len() => (i, t.h.n(pd.len()), t.h.n(pv.len())),
                i if i - ps.len() < pd.len() => (t.h.n(ps.len()), i - ps.len(), t.h.n(pv.len())),
                i if i - ps.len() - pd.len() < pv.len() => (t.h.n(ps.len()), t.h.n(pd.len()), i - ps.len() - pd.len()),
                _ => (t.h.n(ps.len()), t.h.n(pd.len()), t.h.n(pv.len())),
            };
            let k = Flux { s: &ps[is], d: &pd[id], p: pv[iv].0, port: pv[iv].1, qui: qui[i % qui.len()].as_deref() };
            essayer(a, b, noms, &mut t.h, &k, (&sifs, &difs), i, &mut o, &mut ecarts, &mut l);
        }
    }
    // Recherche exacte : ce que le tirage a manqué.
    let trouve = exact::tout(a, b, noms, doutes, |ouvre, t| {
        let k = Flux { s: &t.s, d: &t.d, p: t.p, port: t.port, qui: t.qui.as_deref() };
        let (x, y) = (a.juger(&k, t.entree.0.as_deref(), t.sortie.0.as_deref()), b.juger(&k, t.entree.1.as_deref(), t.sortie.1.as_deref()));
        let [ouvert, ferme] = ecart_de(&x, &y);
        if if ouvre { ouvert } else { ferme } {
            o.n += 1;
            noter(ouvre, (a, &x), (b, &y), &k, &mut ecarts, &mut l);
            return true;
        }
        false
    });
    let [ouvertures, fermetures] = trouve;
    o.peut_etre = ouvertures.peut_etre.into_iter().map(|x| (format!("{} vers {}, {}", x.t.s.texte(), x.t.d.texte(), service(x.t.p, x.t.port)), x.change, x.criteres)).collect();
    (o.coupes, o.abreges) = ([ouvertures.coupes, fermetures.coupes], ouvertures.abreges + fermetures.abreges);
    l.sort_by_key(|x| std::cmp::Reverse(x.1.count));
    for (ouvert, x) in l {
        if ouvert { &mut o.ouverts } else { &mut o.fermes }.push(x);
    }
    o
}

type Couples<'c> = &'c [(String, String)];
#[allow(clippy::too_many_arguments)]
fn essayer(a: &Juge, b: &Juge, noms: [&HashMap<String, String>; 2], h: &mut Hasard, k: &Flux, regle: (Couples, Couples), tour: usize, o: &mut Bilan, ecarts: &mut Groupes, l: &mut Vec<(bool, Acces)>) {
    // Chaque conversion suit ses routes. Une adresse que seule la route par défaut atteint peut être derrière
    // l'interface de la règle ; sans route, c'est elle qui est prise, sinon une interface au hasard, la même des deux côtés.
    let mut ifaces = |x: &Bout, de_regle: Couples| -> (Option<String>, Option<String>) {
        let (ra, rb) = if let Bout::Ip(n) = x { (a.chemin(*n), b.chemin(*n)) } else { ((None, false), (None, false)) };
        let indice = if de_regle.is_empty() { None } else { Some(de_regle[h.n(de_regle.len())].clone()) };
        if let Some((x, y)) = indice.as_ref().filter(|_| !ra.1 && !rb.1 && tour.is_multiple_of(2)) {
            return (Some(x.clone()), Some(y.clone()));
        }
        if let ((Some(x), _), (Some(y), _)) = (&ra, &rb) {
            return (Some(x.clone()), Some(y.clone()));
        }
        let autre = |h: &mut Hasard, j: &Juge, m: &HashMap<String, String>| {
            let l = if matches!(x, Bout::Nom(_)) && !j.wans.is_empty() { &j.wans } else { &j.noms };
            (!l.is_empty()).then(|| { let n = l[h.n(l.len())].clone(); let p = m.get(&n).unwrap_or(&n).clone(); (n, p) })
        };
        let suppose = indice.or_else(|| autre(h, a, noms[0])).or_else(|| autre(h, b, noms[1]).map(|(x, y)| (y, x)));
        (ra.0.or_else(|| suppose.as_ref().map(|x| x.0.clone())), rb.0.or_else(|| suppose.map(|x| x.1)))
    };
    let (sa, sb) = ifaces(k.s, regle.0);
    let (da, db) = ifaces(k.d, regle.1);
    let (x, y) = (a.juger(k, sa.as_deref(), da.as_deref()), b.juger(k, sb.as_deref(), db.as_deref()));
    o.n += 1;
    if (x.passe, &x.redirige) == (y.passe, &y.redirige) {
        o.same += 1;
        return;
    }
    // Redirigé ailleurs : un autre serveur est atteint, et l'ancien ne l'est plus.
    for (ouvert, oui) in [true, false].into_iter().zip(ecart_de(&x, &y)) {
        if oui {
            noter(ouvert, (a, &x), (b, &y), k, ecarts, l);
        }
    }
}
/// Le flux s'ouvre, le flux se ferme.
fn ecart_de(x: &Sort, y: &Sort) -> [bool; 2] {
    let autre = (x.passe, &x.redirige) != (y.passe, &y.redirige);
    [autre && y.passe && (!x.passe || !y.redirige.is_empty()), autre && x.passe && (!y.passe || !x.redirige.is_empty())]
}
fn service(p: i64, port: i64) -> String {
    let nom = pname(p).map_or(format!("IP {p}"), str::to_string);
    if p == 6 || p == 17 { format!("{nom}/{port}") } else { nom }
}
type Groupes = HashMap<(bool, Sort, Sort), usize>;
fn noter(ouvert: bool, (a, x): (&Juge, &Sort), (b, y): (&Juge, &Sort), k: &Flux, ecarts: &mut Groupes, l: &mut Vec<(bool, Acces)>) {
    // Les flux d'un même couple de règles sont réunis ; l'adresse atteinte peut varier avec le port.
    let sans_port = |s: &Sort| Sort { redirige: s.redirige.split(':').next().unwrap_or("").into(), ..s.clone() };
    let rang = *ecarts.entry((ouvert, sans_port(x), sans_port(y))).or_insert_with(|| {
        let (j, i) = if y.regle.is_some() { (b, y.regle) } else { (a, x.regle) };
        // L'utilisateur est nommé comme dans la règle.
        let pour = k.qui.and(j.ir.rules.get(i.unwrap_or(usize::MAX))).and_then(|r| r.qui.as_ref()).map_or(String::new(), |q| format!(", pour {}", tronque(&q.texte, 80)));
        l.push((ouvert, Acces { ex: format!("{} vers {}, {}{pour}", k.s.texte(), k.d.texte(), service(k.p, k.port)), regle: i.map_or(String::new(), |i| j.ir.rules[i].id.clone()), avant: a.dire(x), apres: b.dire(y), ..Default::default() }));
        l.len() - 1
    });
    l[rang].1.count += 1;
}

//! Lecture directe d'une conf FortiGate écrite, pour suivre un flux jusqu'au serveur : VIP (interfaces, ports), puis
//! politiques avec leurs deux interfaces, sans passer par le modèle, qui ne voit ni l'une ni l'autre.
//!
//! [`controler`] s'en sert pour pfSense, OPNsense et Stormshield : chaque adresse publiée est essayée depuis chaque
//! réseau, et le résultat est comparé aux règles et au NAT lus. Palo Alto a son propre contrôle (`juge_panos`).

use crate::modele::*;
use crate::outils::*;
use crate::verif::Ecart;
use std::collections::HashSet;

#[derive(Clone, Copy, PartialEq, PartialOrd)]
pub(crate) enum Sur {
    Non,
    Peut,
    Oui,
}
use Sur::*;
impl Sur {
    pub fn si(b: bool) -> Sur {
        if b { Oui } else { Non }
    }
    pub fn et(self, x: Sur) -> Sur {
        if x < self { x } else { self }
    }
}
/// Flux essayé : adresses, protocole et port d'avant NAT.
pub(crate) struct Flux {
    pub s: i64,
    pub d: i64,
    pub p: i64,
    pub port: i64,
}

/// VIP écrite : adresses, ports publics et premier port interne, interfaces d'entrée (vide : toutes).
struct V {
    nom: String,
    ext: Iv,
    serveur: i64,
    ports: Option<(i64, i64, i64, i64)>,
    ifs: Vec<String>,
    /// « extintf » : interface annoncée, qui ne limite pas toujours la VIP. « any » : toutes.
    annoncee: String,
}
/// Politique écrite.
pub(crate) struct P {
    sif: Vec<String>,
    dif: Vec<String>,
    src: Cote,
    dst: Cote,
    vips: Vec<String>,
    svc: Services,
    pass: bool,
    match_vip: bool,
    dit: bool,
}
/// VIP et politiques actives de la conf écrite. `f` : la même conf relue, pour ses adresses et ses services.
fn ecrites(ecrit: &str, f: &Ir) -> (Vec<V>, Vec<String>, Vec<P>) {
    let t = crate::lit_fgt::Arbre::lire(ecrit);
    let sec = |p: &str| -> Vec<&crate::lit_fgt::Noeud> { t.n[0].cfg.iter().filter(|c| c.0 == p).flat_map(|c| &t.n[c.1].edits).map(|&e| &t.n[e]).collect() };
    let iv = |s: &str| -> Option<Iv> {
        let (a, b) = s.split_once('-').unwrap_or((s, s));
        ip2n(a).zip(ip2n(b))
    };
    let port = |s: &str| -> Option<Iv> {
        let (a, b) = s.split_once('-').unwrap_or((s, s));
        a.parse().ok().zip(b.parse().ok())
    };
    let sans = |l: Vec<String>, mot: &str| if l.iter().any(|x| x == mot) { vec![] } else { l };
    let mut illisibles = vec![];
    let lue = |e: &crate::lit_fgt::Noeud| -> Option<V> {
        let ports = if e.est("portforward", "enable") {
            let (x, m) = (port(&e.ou("extport", ""))?, port(&e.ou("mappedport", ""))?);
            Some((proto(&e.ou("protocol", "tcp"))?, x.0, x.1, m.0))
        } else {
            None
        };
        // D'après Fortinet (7.4), « extintf » ne limite pas une VIP, seul « srcintf-filter » le fait.
        Some(V { nom: e.nom.clone(), ext: iv(&e.ou("extip", ""))?, serveur: iv(&e.ou("mappedip", ""))?.0, ports, ifs: e.liste("srcintf-filter"), annoncee: e.ou("extintf", "any") })
    };
    let vips: Vec<V> = sec("firewall vip").into_iter().filter_map(|e| {
        let v = lue(e);
        if v.is_none() {
            illisibles.push(e.nom.clone());
        }
        v
    }).collect();
    let z = Resolveur::new(f);
    let pol = sec("firewall policy").into_iter().filter(|e| !e.est("status", "disable")).map(|e| {
        let noms = |k: &str, tout: &str| -> Vec<String> { e.liste(k).into_iter().map(|n| if n == tout { "any".into() } else { n }).collect() };
        let (v, d): (Vec<String>, Vec<String>) = noms("dstaddr", "all").into_iter().partition(|n| vips.iter().any(|v| v.nom == *n));
        let dst = if d.is_empty() { Cote::default() } else { z.cote(&d, e.est("dstaddr-negate", "enable")) };
        P {
            sif: sans(e.liste("srcintf"), "any"), dif: sans(e.liste("dstintf"), "any"), src: z.cote(&noms("srcaddr", "all"), e.est("srcaddr-negate", "enable")), dst, vips: v,
            svc: z.svcs(&noms("service", "ALL")), pass: e.est("action", "accept"), match_vip: e.est("match-vip", "enable"), dit: e.ou("comments", "").starts_with("[A VERIFIER]"),
        }
    }).collect();
    (vips, illisibles, pol)
}

/// Interface d'entrée essayée quand la conf n'en décrit aucune.
const AUTRE: &str = "(autre interface)";
const LIEU: &str = "Contrôle des serveurs publiés";

/// Où mène un flux, côté conf lue.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Cible {
    /// Aucune redirection.
    Aucune,
    Vers(i64, i64),
    /// Redirigé, mais vers une adresse ou un port que rien ne permet de lire.
    Illisible,
}
impl Cible {
    /// Le flux, autorisé des deux côtés, arrive-t-il ailleurs que prévu ?
    pub fn ailleurs(self, k: &Flux, but: (i64, i64)) -> bool {
        but != match self { Cible::Vers(a, p) => (a, p), _ => (k.d, k.port) }
    }
    pub fn dit(self, k: &Flux, port: impl Fn(i64) -> String) -> String {
        match self {
            Cible::Vers(a, p) => format!("{}{}", n2ip(a), port(p)),
            Cible::Aucune => format!("{}{}", n2ip(k.d), port(k.port)),
            Cible::Illisible => "un serveur illisible dans la conf d'origine".into(),
        }
    }
}

/// Issue sur FortiGate : autorisé, règle annoncée à vérifier, adresse et port atteints.
pub(crate) type Issue = (bool, bool, (i64, i64));

/// Conf écrite, prête à recevoir des flux.
pub(crate) struct Ecrite<'a> {
    ir: &'a Ir,
    rt: Routage,
    vips: Vec<V>,
    /// VIP que cette relecture ne comprend pas : elles ne sont pas contrôlées.
    illisibles: Vec<String>,
    /// Interfaces par où un flux peut entrer, tunnels à part, qu'une adresse soit connue ou non.
    pub entrees: Vec<String>,
    pub politiques: Vec<P>,
}
fn a(c: &Cote, n: i64) -> bool {
    c.all || c.iv.iter().any(|v| n >= v.0 && n <= v.1)
}
impl<'a> Ecrite<'a> {
    pub fn lire(ecrit: &str, ir: &'a Ir, tbl: &[LigneIface]) -> Self {
        let retour: Vec<LigneIface> = tbl.iter().map(|t| LigneIface { src: if t.dst.is_empty() { t.src.clone() } else { t.dst.clone() }, dst: t.src.clone(), ip: t.ip.clone(), wan: t.wan }).collect();
        let mut f = crate::lit_fgt::lire(ecrit, "");
        f.appliquer_ifaces(&retour);
        let (vips, illisibles, politiques) = ecrites(ecrit, &f);
        let citees = ir.rules.iter().chain(&ir.nats).filter(|x| x.on).flat_map(|x| x.sif.iter().chain(&x.dif));
        let mut entrees: Vec<String> = ir.ifaces.keys().chain(citees).filter(|i| ir.tunnel(i).is_none()).cloned().collect();
        entrees.sort();
        entrees.dedup();
        // Rien n'est connu des interfaces : il en existe sans doute une que la conf ne cite pas.
        if ir.ifaces.values().all(|i| i.ip.is_none()) {
            entrees.push(AUTRE.into());
        }
        Ecrite { ir, rt: Routage::new(ir), vips, illisibles, entrees, politiques }
    }
    /// Par où cette source peut entrer. Une interface sans adresse connue peut toujours la porter, sauf si une
    /// route précise la place ailleurs.
    pub fn par_ou(&self, s: i64) -> Vec<String> {
        match self.ou(s) {
            Some(i) if self.rt.precis(s) => vec![i],
            Some(i) => {
                let mut l: Vec<String> = self.sans_adresse();
                l.retain(|x| *x != i);
                l.insert(0, i);
                l
            }
            None => self.entrees.clone(),
        }
    }
    /// Une VIP écrite porte-t-elle cette adresse ?
    pub fn publie(&self, d: i64) -> bool {
        self.vips.iter().any(|v| d >= v.ext.0 && d <= v.ext.1)
    }
    /// Entrées dont la conf ne donne pas l'adresse.
    pub fn sans_adresse(&self) -> Vec<String> {
        self.entrees.iter().filter(|i| self.ir.ifaces.get(i).is_none_or(|x| x.ip.is_none())).cloned().collect()
    }
    /// Ce que cette relecture laisse de côté, en clair. `tunnels` : une redirection peut servir aussi à leurs flux.
    pub fn limites(&self, tunnels: bool) -> Vec<Point> {
        let mut o = vec![];
        if !self.illisibles.is_empty() {
            o.push(point("manual", LIEU, format!("{RISQUE}VIP non relue(s), donc non contrôlée(s) : {}. Vérifier à la main leurs politiques.", premiers(&self.illisibles, 6))));
        }
        let t: Vec<String> = self.ir.tunnels.iter().filter(|t| t.actif()).map(|t| t.nom.clone()).collect();
        if tunnels && !t.is_empty() && !self.vips.is_empty() {
            o.push(point("verify", LIEU, format!("Les flux qui arrivent par un tunnel ({}) vers une adresse publiée ne sont pas essayés : vérifier les politiques de ces VIP pour eux.", premiers(&t, 6))));
        }
        o
    }
    /// Adresses dont le contrôle n'a pas pu conclure, faute de savoir où mènent les routes.
    pub fn indecis(&self, l: &[i64]) -> Option<Point> {
        let mut manque: Vec<String> = self.sans_adresse();
        manque.retain(|i| i != AUTRE);
        let qui = if manque.is_empty() { "aucune interface n'est donnée par la conf".into() } else { format!("adresse inconnue pour {}", premiers(&manque, 6)) };
        (!l.is_empty()).then(|| point("manual", LIEU, format!("{RISQUE}contrôle impossible pour {} ({qui}) : un accès en trop ou un mauvais serveur peut ne pas être vu. Donner l'adresse de ces interfaces dans le tableau des interfaces, puis convertir à nouveau.", premiers(&l.iter().map(|n| n2ip(*n)).collect::<Vec<_>>(), 6))))
    }
    /// Interface derrière laquelle se trouve une adresse, sous son nom d'origine.
    pub fn ou(&self, n: i64) -> Option<String> {
        self.rt.iface(n, n)
    }
    /// Cette interface figure-t-elle dans la liste ? Un lien SD-WAN y est cité par sa zone.
    fn parmi(&self, l: &[String], i: &str) -> bool {
        let zone = self.ir.sdwan.plan.as_ref().and_then(|p| p.zone(i));
        let port = self.ir.map_if(i);
        l.is_empty() || l.iter().any(|x| *x == port || zone.is_some_and(|z| z.0 == x))
    }
    /// Politiques qui peuvent viser cette adresse, directement ou par une de ses VIP.
    pub fn visent(&self, d: i64) -> Vec<&P> {
        let noms: Vec<&String> = self.vips.iter().filter(|v| d >= v.ext.0 && d <= v.ext.1).map(|v| &v.nom).collect();
        self.politiques.iter().filter(|r| a(&r.dst, d) || r.vips.iter().any(|v| noms.contains(&v))).collect()
    }
    /// Parmi elles, celles qui acceptent cette source et cette interface d'entrée.
    pub fn depuis<'b>(&self, l: &[&'b P], s: i64, si: &str) -> Vec<&'b P> {
        l.iter().filter(|r| a(&r.src, s) && self.parmi(&r.sif, si)).copied().collect()
    }
    /// Ports où la décision peut changer pour cette adresse : bornes des VIP, et des politiques, ramenées au port public.
    pub fn ports(&self, d: i64, l: &[&P], o: &mut Vec<(i64, i64)>) {
        let services = || l.iter().filter_map(|r| r.svc.as_ref()).flat_map(|s| s.iter()).filter(|x| x.avec_ports());
        o.extend(services().flat_map(|x| seuils(x.p, x.a, x.b)));
        for (p, a, b, m) in self.vips.iter().filter(|v| d >= v.ext.0 && d <= v.ext.1).filter_map(|v| v.ports) {
            o.extend(seuils(p, a, b));
            o.extend(services().filter(|x| x.p == p).flat_map(|x| seuils(p, x.a - m + a, x.b - m + a)).filter(|q| q.1 >= a && q.1 <= b));
        }
    }
    fn suit(&self, k: &Flux, v: Option<&V>, politiques: &[&P]) -> Vec<Issue> {
        let but = v.map_or((k.d, k.port), |v| (v.serveur + k.d - v.ext.0, v.ports.map_or(k.port, |p| p.3 + k.port - p.1)));
        let sortie = self.ou(but.0);
        let mut o = vec![];
        for r in politiques {
            // « all » ou l'adresse publique ne couvrent pas une VIP, sauf dans un refus (match-vip).
            let vise = match v {
                Some(v) => r.vips.contains(&v.nom) || (r.match_vip && a(&r.dst, k.d)),
                None => a(&r.dst, k.d),
            };
            let sert = r.svc.as_ref().is_none_or(|l| l.iter().any(|x| x.p == k.p && but.1 >= x.a && but.1 <= x.b));
            if vise && sert && sortie.as_ref().is_none_or(|i| self.parmi(&r.dif, i)) {
                o.push((r.pass, r.dit, but));
                // Sortie inconnue : un refus limité à une sortie s'applique ou non, la suite compte aussi.
                if sortie.is_some() || r.dif.is_empty() || r.pass {
                    return o;
                }
            }
        }
        o.push((false, false, but));
        o
    }
    /// Issues possibles. Plusieurs VIP : rien ne dit laquelle FortiGate prend, chacune doit convenir.
    /// `politiques` : celles que donne [`Self::depuis`] pour ce flux.
    pub fn issues(&self, k: &Flux, si: &str, politiques: &[&P]) -> Vec<Issue> {
        let port = self.ir.map_if(si);
        let l: Vec<&V> = self.vips.iter().filter(|v| k.d >= v.ext.0 && k.d <= v.ext.1 && (v.ifs.is_empty() || v.ifs.contains(&port)) && v.ports.is_none_or(|p| p.0 == k.p && k.port >= p.1 && k.port <= p.2)).collect();
        // Sans filtre, une VIP annoncée sur une autre interface s'applique ou non selon la version : les deux doivent convenir.
        let sure = l.iter().any(|v| !v.ifs.is_empty() || v.annoncee == "any" || v.annoncee == port);
        let sans = (!sure).then(|| self.suit(k, None, politiques));
        l.into_iter().flat_map(|v| self.suit(k, Some(v), politiques)).chain(sans.into_iter().flatten()).collect()
    }
}

/// Ports à essayer autour d'une plage : ses deux bouts, et le premier port qui la suit.
pub(crate) fn seuils(p: i64, a: i64, b: i64) -> impl Iterator<Item = (i64, i64)> {
    [a, b, b + 1].into_iter().filter(|x| (0..=65535).contains(x)).map(move |x| (p, x))
}
/// Adresses à essayer autour de celles citées : bouts, milieu, et la première qui suit.
pub(crate) fn bornes(l: &[Iv]) -> impl Iterator<Item = i64> + '_ {
    l.iter().filter(|v| **v != (0, MAX)).flat_map(|v| [v.0, v.1, v.0 + (v.1 - v.0) / 2, v.1 + 1]).filter(|n| (0..=MAX).contains(n))
}
pub(crate) fn sans_double<T: Copy + Eq + std::hash::Hash>(l: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut vus = HashSet::new();
    l.into_iter().filter(|n| vus.insert(*n)).collect()
}

/// Travail permis au premier passage, en lignes comparées : de l'ordre de la seconde. Le second en a le quart.
pub(crate) const TRAVAIL: usize = 250_000_000;

/// Essaie chaque adresse publiée en deux passages : d'abord une source par réseau, pour toutes ; puis toutes les
/// sources citées. Chaque adresse a sa part du travail, rendue aux suivantes si elle ne sert pas : une grosse
/// redirection n'en prive aucune autre.
/// `essai` : adresse, second passage ou non, travail restant. Faux s'il n'a pas pu finir.
pub(crate) fn parcourir(adresses: &[i64], travail: usize, mut essai: impl FnMut(i64, bool, &mut usize) -> bool) -> Vec<Point> {
    let mut passage = |large: bool| {
        let (mut reste, mut l) = (if large { travail / 4 } else { travail }, adresses.to_vec());
        // Un second tour donne aux inachevées ce que les autres n'ont pas pris.
        for _ in 0..2 {
            let n = l.len();
            l = l.iter().enumerate().filter(|(i, d)| {
                let part = reste / (n - i);
                let mut libre = part;
                let fini = essai(**d, large, &mut libre);
                reste -= part - libre;
                !fini
            }).map(|x| *x.1).collect();
        }
        l
    };
    let dites = |l: &[i64]| format!("{} adresse(s) publiée(s) sur {} ({})", l.len(), adresses.len(), premiers(&l.iter().map(|n| n2ip(*n)).collect::<Vec<_>>(), 6));
    let court = passage(false);
    let long: Vec<i64> = passage(true).into_iter().filter(|d| !court.contains(d)).collect();
    let mut o = vec![];
    if !court.is_empty() {
        o.push(point("manual", LIEU, format!("{RISQUE}conf trop grosse, contrôle non terminé : {} n'ont pas été essayées depuis chaque réseau. Un accès en trop ou un mauvais serveur peut ne pas être signalé. Relire à la main les politiques de ces VIP, ou convertir en plusieurs parties.", dites(&court))));
    }
    if !long.is_empty() {
        o.push(point("verify", LIEU, format!("Conf très grosse : {} ont été essayées depuis chaque réseau, mais pas depuis toutes les sources citées par les règles. Un accès propre à une de ces sources peut ne pas être signalé.", dites(&long))));
    }
    o
}

/// Ligne lue, règle ou NAT, avec ses adresses et ses services.
struct L<'a> {
    r: &'a Regle,
    s: Cote,
    d: Cote,
    v: Services,
    /// Critère que rien ne traduit : la ligne correspond peut-être.
    flou: bool,
}
fn cote(c: &Cote, n: i64) -> Sur {
    if a(c, n) { Oui } else if c.missing || !c.op.is_empty() { Peut } else { Non }
}
impl L<'_> {
    /// Un tunnel n'est pas une interface : ses flux ne sont pas essayés ici.
    fn entre(&self, si: &str) -> bool {
        !self.r.via_ipsec && (self.r.sif.is_empty() || self.r.sif.iter().any(|i| i == si))
    }
    fn vise(&self, k: &Flux, si: &str) -> Sur {
        Sur::si(self.entre(si))
            .et(cote(&self.s, k.s)).et(cote(&self.d, k.d))
            .et(Sur::si(self.v.as_ref().is_none_or(|l| l.iter().any(|x| x.p == k.p && k.port >= x.a && k.port <= x.b))))
            .et(if self.flou { Peut } else { Oui })
    }
}

/// Écarts sur les adresses publiées entre la conf lue, `ir`, et `ecrit`, la conf FortiGate produite.
pub(crate) fn controler(ir: &Ir, ecrit: &str, tbl: &[LigneIface], trace: &[Trace]) -> (Vec<Ecart>, Vec<Point>) {
    juger(ir, ecrit, tbl, trace, TRAVAIL)
}
fn juger(ir: &Ir, ecrit: &str, tbl: &[LigneIface], trace: &[Trace], travail: usize) -> (Vec<Ecart>, Vec<Point>) {
    if !ir.nats.iter().any(|n| n.on && n.to_dst.is_some()) {
        return Default::default();
    }
    let z = Resolveur::new(ir);
    let ligne = |r| -> L { let x: &Regle = r; L { r: x, s: z.cote(&x.src, x.src_neg), d: z.cote(&x.dst, x.dst_neg), v: z.svcs(&x.svc), flou: manuel(&x.flags) || x.vide || x.qui.is_some() || ir.svc_inconnu(&x.svc) } };
    let regles: Vec<L> = ir.rules.iter().filter(|x| x.on).map(ligne).collect();
    // pf traite le NAT sortant à part ; Stormshield s'arrête à la première règle de NAT qui correspond, quelle qu'elle soit.
    let sns = ir.source.is_empty();
    let nats: Vec<L> = ir.nats.iter().filter(|x| x.on && (sns || x.to_dst.is_some())).map(ligne).collect();
    let f = Ecrite::lire(ecrit, ir, tbl);

    let wans = ir.wans();
    let siennes: HashSet<i64> = ir.addr.values().filter(|o| o.fw).filter_map(|o| o.ip()).map(|v| v.0).collect();
    // Sans route connue vers l'adresse publiée : côté internet, là où la conf laisse entrer tout le monde vers elle.
    let publique = |n: &L| n.r.to_dst.is_some();
    let ouvertes: HashSet<&String> = regles.iter().filter(|r| r.r.pass && nats.iter().any(|n| publique(n) && overlaps(&r.d, &n.d))).chain(nats.iter().filter(|n| publique(n))).filter(|x| x.s.all).flat_map(|x| &x.r.sif).collect();
    /// Décision lue : autorise possible, refuse possible, règle citée, cibles possibles, et parmi elles celle qui ne
    /// tient qu'à une interface inconnue.
    type Lu = (bool, bool, String, Vec<Cible>, Option<Cible>);
    let lu = |k: &Flux, si: &str, nats: &[&L], regles: &[&L]| -> Lu {
        let (mut cibles, mut inconnue, mut fini) = (vec![], None, false);
        for n in nats {
            let siens = n.r.dif.iter().any(|i| i == si) || wans.iter().any(|w| w == si) || siennes.contains(&k.d);
            let (sortie, doute) = match f.ou(k.d) {
                _ if n.r.to_dst.is_some() || n.r.dif.is_empty() => (Oui, false),
                Some(i) if !n.r.dif.contains(&i) => (Non, false),
                // Depuis l'intérieur, un NAT de sortie placé avant la redirection l'emporte sur elle. Depuis un WAN, rien ne l'assure.
                _ if siens => (Peut, false),
                Some(_) => (Oui, false),
                None if n.r.dif.iter().all(|i| wans.contains(i) || ouvertes.contains(i)) => (Oui, false),
                None => (Peut, true),
            };
            let m = n.vise(k, si).et(sortie);
            if m == Non {
                continue;
            }
            let cible = n.r.to_dst.as_ref().map_or(Cible::Aucune, |t| {
                let serveur = || {
                    let t = z.un(t).iv.first().copied()?;
                    let rang = n.d.iv.iter().find(|v| k.d >= v.0 && k.d <= v.1).filter(|v| v.1 - v.0 == t.1 - t.0).map_or(0, |v| k.d - v.0);
                    // Port interne : même rang que le port public.
                    let vers = match &n.r.to_dst_port {
                        None => k.port,
                        Some(p) => {
                            let l = z.svcs(std::slice::from_ref(p))?;
                            let m = l.iter().find(|x| x.p == k.p).or(l.first())?;
                            let de = n.v.as_ref().and_then(|v| v.iter().find(|x| x.p == k.p && k.port >= x.a && k.port <= x.b));
                            de.filter(|_| m.a != m.b).map_or(m.a, |x| m.a + k.port - x.a)
                        }
                    };
                    Some(Cible::Vers(t.0 + rang, vers))
                };
                serveur().unwrap_or(Cible::Illisible)
            });
            cibles.push(cible);
            if doute {
                inconnue.get_or_insert(cible);
            }
            if m == Oui {
                fini = true;
                break;
            }
        }
        if !fini {
            cibles.push(Cible::Aucune);
        }
        let (mut oui, mut non) = (false, false);
        for r in regles {
            // L'interface de sortie d'un flux redirigé n'est pas comparable d'un produit à l'autre.
            let m = r.vise(k, si).et(if r.r.dif.is_empty() { Oui } else { Peut });
            if m != Non {
                oui |= r.r.pass;
                non |= !r.r.pass;
            }
            if m == Oui {
                return (oui, non, r.r.id.clone(), cibles, inconnue);
            }
        }
        (oui, true, "refus implicite".into(), cibles, inconnue)
    };

    let publies: Vec<&L> = nats.iter().filter(|n| n.r.to_dst.is_some()).collect();
    // Un poste de chaque réseau, un d'internet, puis les sources citées par le NAT et par les règles.
    let mut vives: Vec<i64> = ir.ifaces.values().filter_map(|i| i.ip).map(|(a, l)| if l >= 31 { a } else { net_start(a, l) + taille(l) / 2 + 1 }).collect();
    vives.extend(ir.routes_ssl().iter().map(|r| r.0 + 1));
    vives.extend(ip2n("203.0.113.250"));
    vives.extend(ip2n("8.8.8.8"));
    let vives = sans_double(vives);
    let mut ecarts: Carte<Ecart> = Carte::new();
    let mut indecis: Vec<i64> = vec![];
    let mut comparer = |k: &Flux, si: &str, nats: &[&L], regles: &[&L], politiques: &[&P]| {
        let (oui, non, id, cibles, inconnue) = lu(k, si, nats, regles);
        for (passe, dit, but) in f.issues(k, si, politiques) {
            // Ni redirigé ni tenu par une machine : couper ce flux ne change rien, l'envoyer à un serveur si.
            let faux = |c: Cible| (passe && oui && c.ailleurs(k, but)) || if passe { !oui } else { !non && matches!(c, Cible::Vers(..)) };
            // Plusieurs cibles possibles : une seule qui convient suffit, sauf si l'autre ne tient qu'à une interface inconnue.
            if !cibles.iter().all(|c| faux(*c)) {
                if passe && inconnue.is_some_and(faux) && !indecis.contains(&k.d) {
                    indecis.push(k.d);
                }
                continue;
            }
            let voulu = cibles[0];
            let ailleurs = passe && oui;
            let cle = format!("{id}{passe}{dit}{ailleurs}");
            if !ecarts.has(&cle) {
                let mot = |p: bool| if p { "pass" } else { "block" }.to_string();
                let suite = match passe && but != (k.d, k.port) {
                    true if ailleurs => format!(", arrive à {}/{} au lieu de {}", n2ip(but.0), but.1, voulu.dit(k, |p| format!("/{p}"))),
                    true => format!(", arrive à {}/{}", n2ip(but.0), but.1),
                    false => String::new(),
                };
                let ex = format!("{} vers {}, {}/{}, entrée {si}{suite} (relecture des VIP)", n2ip(k.s), n2ip(k.d), pname(k.p).unwrap_or(""), k.port);
                let attendu = !ailleurs && (dit || (!passe && trace.iter().any(|t| t.off && t.de == id)));
                ecarts.set(&cle, Ecart { id: id.clone(), de: mot(oui), vers: mot(passe), count: 0, ex, elargi: passe, attendu });
            }
            ecarts.get_mut(&cle).unwrap().count += 1;
        }
    };
    // Adresses : bouts de chaque redirection, et celles que les règles y distinguent.
    let adresses = sans_double(publies.iter().filter(|n| !n.d.all && n.d.op.is_empty()).flat_map(|n| {
        let citees = regles.iter().filter(|r| overlaps(&r.d, &n.d)).flat_map(|r| bornes(&r.d.iv));
        bornes(&n.d.iv).chain(citees).filter(|d| a(&n.d, *d)).collect::<Vec<_>>()
    }));
    let aveugle = !f.sans_adresse().is_empty();
    let mut points = parcourir(&adresses, travail, |d, large, reste| {
        // Seules comptent les lignes qui peuvent viser cette adresse, puis celles qui acceptent cette source.
        fn visent<'b>(l: &'b [L<'b>], d: i64) -> Vec<&'b L<'b>> {
            l.iter().filter(|x| cote(&x.d, d) != Non).collect()
        }
        let (dn, dr, dp) = (visent(&nats, d), visent(&regles, d), f.visent(d));
        let mut ports: Vec<(i64, i64)> = vec![(6, 443), (6, 22), (17, 53)];
        ports.extend(dn.iter().chain(&dr).filter_map(|x| x.v.as_ref()).flat_map(|v| v.iter()).filter(|x| x.avec_ports()).flat_map(|x| seuils(x.p, x.a, x.b)));
        f.ports(d, &dp, &mut ports);
        ports.sort_unstable();
        ports.dedup();
        let citees = || dn.iter().chain(&dr).flat_map(|x| bornes(&x.s.iv));
        // Un réseau sans adresse connue n'a pas de poste à lui : les sources citées le remplacent dès le premier passage.
        let sources = if large { sans_double(citees()) } else if aveugle { sans_double(vives.iter().copied().chain(citees())) } else { vives.clone() };
        for s in sources {
            for si in f.par_ou(s).iter().filter(|i| ir.tunnel(i).is_none()) {
                let par = |l: &[&'_ L]| -> Vec<usize> { (0..l.len()).filter(|&i| l[i].entre(si) && cote(&l[i].s, s) != Non).collect() };
                let sn: Vec<&L> = par(&dn).into_iter().map(|i| dn[i]).collect();
                let sr: Vec<&L> = par(&dr).into_iter().map(|i| dr[i]).collect();
                let sp = f.depuis(&dp, s, si);
                let cout = dn.len() + dr.len() + dp.len() + ports.len() * (8 + sn.len() + sr.len() + sp.len());
                if *reste < cout {
                    return false;
                }
                *reste -= cout;
                for &(p, port) in &ports {
                    comparer(&Flux { s, d, p, port }, si, &sn, &sr, &sp);
                }
            }
        }
        true
    });
    points.extend(f.indecis(&indecis));
    points.extend(f.limites(publies.iter().any(|n| n.r.sif.is_empty() || n.r.sif.iter().any(|i| ir.tunnel(i).is_some()))));
    (ecarts.values().cloned().collect(), points)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::convertir::{convertir, Options, Resultat};

    fn conf(lignes: &str) -> String {
        format!("[ethernet0]\nname=out\nstate=1\nprotected=0\nAddress=203.0.113.2\nMask=255.255.255.0\n[ethernet1]\nname=in\nstate=1\nprotected=1\nAddress=10.0.0.1\nMask=255.255.255.0\n[ethernet2]\nname=dmz1\nstate=1\nprotected=1\nAddress=172.16.10.1\nMask=255.255.255.0\n\
            host,pub,203.0.113.10,,static,,\"\"\nhost,web,172.16.10.10,,static,,\"\"\nhost,web2,172.16.10.11,,static,,\"\"\nhost,gw,203.0.113.1,,static,,\"\"\nservice,https,tcp,443,,\"\"\nservice,alt,tcp,8443,,\"\"\n\
            #type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,schedule,antivirus,urlfiltering,natsrctarget,natsrcport,natdsttarget,natdstport,rulename,comment\n{lignes}CONFIG NETWORK DEFAULTROUTE SET type=ipv4 name=gw\n")
    }
    fn nat(sif: &str, vers: &str, port: &str) -> String {
        format!("nat,on,nat,,any,{sif},pub,,,https,,,,,original,,{vers},{port},,\n")
    }
    fn filtre(act: &str, sif: &str) -> String {
        format!("filter,on,{act},,any,{sif},pub,,,https,,,,,,,,,,\n")
    }
    fn ecarts(r: &Resultat, ecrit: &str) -> Vec<Ecart> {
        let tbl: Vec<LigneIface> = r.ifaces.iter().map(|x| x.0.clone()).collect();
        controler(&r.ir, ecrit, &tbl, &r.trace).0.into_iter().filter(|e| !e.attendu).collect()
    }
    /// Conversion juste, puis la même abîmée comme l'écrivaient les versions 0.2.1 et antérieures.
    #[track_caller]
    fn vu(lignes: &str, defaut: impl Fn(&str) -> String, dit: &str) {
        let r = convertir(&conf(lignes), false, &Options::default());
        let bon = &r.fichiers[0].texte;
        assert!(ecarts(&r, bon).is_empty(), "{:#?}\n{bon}", ecarts(&r, bon));
        let faux = defaut(bon);
        assert_ne!(&faux, bon);
        let l = ecarts(&r, &faux);
        assert!(l.iter().any(|e| e.elargi && e.ex.contains(dit)), "{l:#?}\n{faux}");
    }
    fn sans_filtre(t: &str) -> String {
        t.lines().filter(|l| !l.contains("srcintf-filter")).map(|l| format!("{l}\n")).collect()
    }

    #[test]
    fn une_grosse_redirection_ne_prive_pas_les_suivantes() {
        // La première prendrait tout, à chaque passage : les autres sont quand même essayées.
        let mut vues = vec![];
        let points = parcourir(&[1, 2, 3], 100, |d, large, reste| {
            let cout = if d == 1 { 1000 } else { 5 };
            if *reste < cout {
                return false;
            }
            *reste -= cout;
            vues.push((d, large));
            true
        });
        assert_eq!(vues, [(2, false), (3, false), (2, true), (3, true)]);
        assert!(points.len() == 1 && points[0].msg.starts_with(RISQUE) && points[0].msg.contains("1 adresse(s) publiée(s) sur 3 (0.0.0.1)"), "{points:?}");
        // Seul le second passage est réduit : une phrase, sans risque.
        let points = parcourir(&[1, 2], 100, |_, large, _| !large);
        assert!(points.len() == 1 && !points[0].msg.contains(RISQUE) && points[0].sev == "verify", "{points:?}");
        assert!(parcourir(&[1, 2], 100, |_, _, _| true).is_empty());
    }
    #[test]
    fn controle_interrompu_toujours_dit() {
        let r = convertir(&conf(&(filtre("pass", "out") + &nat("out", "web", ""))), false, &Options::default());
        let tbl: Vec<LigneIface> = r.ifaces.iter().map(|x| x.0.clone()).collect();
        let dit = |travail| juger(&r.ir, &r.fichiers[0].texte, &tbl, &r.trace, travail).1;
        assert!(dit(10).iter().any(|p| p.msg.starts_with(RISQUE)));
        assert!(dit(TRAVAIL).is_empty());
    }
    #[test]
    fn vip_non_relue_toujours_dite() {
        let r = convertir(&conf(&(filtre("pass", "out") + &nat("out", "web", ""))), false, &Options::default());
        let tbl: Vec<LigneIface> = r.ifaces.iter().map(|x| x.0.clone()).collect();
        let dit = |t: &str| controler(&r.ir, t, &tbl, &r.trace).1;
        let bon = &r.fichiers[0].texte;
        assert!(dit(bon).is_empty(), "{:?}", dit(bon));
        let l = dit(&bon.replace("set mappedip \"172.16.10.10\"", "set mappedip \"web.example.com\""));
        assert!(l.iter().any(|p| p.msg.starts_with(RISQUE) && p.msg.contains("VIP_")), "{l:?}");
    }
    #[test]
    fn voit_un_serveur_ouvert_au_wan() {
        vu(&(filtre("pass", "") + &nat("in", "web", "")), |t| sans_filtre(t).replacen("set srcintf \"in\"", "set srcintf \"any\"", 1), "arrive à 172.16.10.10/443");
    }
    #[test]
    fn voit_le_mauvais_serveur() {
        vu(&(filtre("pass", "") + &nat("out", "web", "") + &nat("in", "web2", "")), |t| sans_filtre(t).replace("set srcintf \"in\"", "set srcintf \"any\"").replace("set srcintf \"out\"", "set srcintf \"any\""), "au lieu de");
    }
    #[test]
    fn voit_le_mauvais_port() {
        vu(&(filtre("pass", "out") + &nat("out", "web", "alt")), |t| t.replace("set mappedport 8443", "set mappedport 22").replace("set service \"tcp_8443\"", "set service \"ALL\""), "au lieu de 172.16.10.10/8443");
    }
    #[test]
    fn voit_un_refus_perdu() {
        // Le refus ne vise plus que la VIP : depuis le réseau interne, la règle large passe.
        vu(&(filtre("block", "") + "filter,on,pass,,any,in,any,,,any,,,,,,,,,,\n" + &nat("out", "web", "")), |t| {
            let i = t.find("    edit 2\n").unwrap();
            let j = i + t[i..].find("    next\n").unwrap() + 9;
            format!("{}{}", &t[..i], &t[j..])
        }, "10.0.0.");
    }
}

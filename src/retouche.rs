//! Retouches demandées par l'utilisateur : noms, doublons et règles.
//!
//! Le texte produit n'est jamais modifié. Chaque opération est rejouée sur la conf lue, avant toute adaptation :
//! l'écriture et les contrôles travaillent ensuite sur le résultat, comme sur une conf ordinaire.
//!
//! Pendant le jeu des opérations, les citations gardent les noms d'origine. Les nouveaux noms et les fusions ne sont
//! posés qu'à la fin, en un seul passage : un échange de noms ou une chaîne ne peut donc rien mélanger.

use crate::json::J;
use crate::modele::*;
use crate::outils::*;
use crate::retouche_flux::{mesurer, Mesure, Vu};
use crate::six;
use std::collections::{BTreeMap, HashMap, HashSet};

const MAX_OPS: usize = 5000;
/// Opérations en lot : chacune parcourt toute la conf.
const MAX_LOTS: usize = 200;
const MAX_TEXTE: usize = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Sorte {
    Addr,
    Agrp,
    Svc,
    Sgrp,
    Regle,
}
impl Sorte {
    fn lire(s: &str) -> Option<Sorte> {
        [Sorte::Addr, Sorte::Agrp, Sorte::Svc, Sorte::Sgrp, Sorte::Regle].into_iter().find(|x| x.cle() == s)
    }
    pub fn cle(self) -> &'static str {
        match self {
            Sorte::Addr => "addr",
            Sorte::Agrp => "agrp",
            Sorte::Svc => "svc",
            Sorte::Sgrp => "sgrp",
            Sorte::Regle => "rule",
        }
    }
    fn mot(self) -> &'static str {
        match self {
            Sorte::Addr => "l'adresse",
            Sorte::Agrp => "le groupe d'adresses",
            Sorte::Svc => "le service",
            Sorte::Sgrp => "le groupe de services",
            Sorte::Regle => "la règle",
        }
    }
    /// Services et adresses n'ont pas les mêmes noms en commun ; un objet et un groupe, si.
    fn service(self) -> bool {
        matches!(self, Sorte::Svc | Sorte::Sgrp)
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Casse {
    #[default]
    Gardee,
    Haut,
    Bas,
}
/// Champs d'une règle à changer. `None` : inchangé.
#[derive(Clone, Debug, Default)]
pub struct Champs {
    pub on: Option<bool>,
    pub pass: Option<bool>,
    pub log: Option<bool>,
    pub nom: Option<String>,
    pub commentaire: Option<String>,
    pub src: Option<Vec<String>>,
    pub dst: Option<Vec<String>>,
    pub svc: Option<Vec<String>>,
    pub sif: Option<Vec<String>>,
    pub dif: Option<Vec<String>>,
}
#[derive(Clone, Debug)]
pub enum Quoi {
    Fusionner { sorte: Sorte, garde: String, retire: Vec<String> },
    FusionnerTout { sortes: Vec<Sorte> },
    Renommer { sorte: Sorte, de: String, vers: String },
    RenommerLot { sortes: Vec<Sorte>, cherche: String, remplace: String, prefixe: String, suffixe: String, casse: Casse, seuls: Option<Vec<String>> },
    Regle { id: String, champs: Box<Champs> },
}
#[derive(Clone, Debug)]
pub struct Op {
    /// `None` : partout où l'opération s'applique.
    pub vdom: Option<String>,
    pub quoi: Quoi,
}
impl Op {
    fn dire(&self) -> String {
        let noms = |l: &[Sorte]| l.iter().map(|s| s.cle()).collect::<Vec<_>>().join(", ");
        let t = match &self.quoi {
            Quoi::Fusionner { garde, retire, .. } => format!("fusionner {} dans {garde}", premiers(retire, 5)),
            Quoi::FusionnerTout { sortes } => format!("fusionner les doublons ({})", noms(sortes)),
            Quoi::Renommer { de, vers, .. } => format!("renommer {de} en {vers}"),
            Quoi::RenommerLot { sortes, .. } => format!("renommer en lot ({})", noms(sortes)),
            Quoi::Regle { id, .. } => format!("modifier la règle {id}"),
        };
        tronque(&clean(&t), 200)
    }
}

/* ---------- lecture de la liste ---------- */

/// Fichier de retouches, tel que l'interface l'exporte.
pub fn lire_fichier(t: &str) -> Result<Vec<Op>, String> {
    let j = J::lire(t).ok_or("retouches illisibles : ce fichier n'est pas du JSON valide")?;
    let l = cles(&j, &["sw1tch", "version", "ops"], "fichier de retouches")?;
    if j.get("sw1tch").texte() != "retouches" {
        return Err("ce fichier n'est pas une liste de retouches (« sw1tch » doit valoir « retouches »)".into());
    }
    if !matches!(j.get("version"), J::N(n) if *n == 1.0) {
        return Err("version de retouches inconnue : ce sw1tch lit la version 1".into());
    }
    if !l.iter().any(|x| x.0 == "ops") {
        return Err("fichier de retouches sans liste « ops »".into());
    }
    lire_ops(j.get("ops"))
}
/// Liste d'opérations. Absente (`null`) : aucune.
pub fn lire_ops(j: &J) -> Result<Vec<Op>, String> {
    let l = match j {
        J::Nul => return Ok(vec![]),
        J::L(l) => l,
        _ => return Err("les retouches doivent être une liste".into()),
    };
    if l.len() > MAX_OPS {
        return Err(format!("trop de retouches : {}, pour {MAX_OPS} au plus", l.len()));
    }
    let o = l.iter().enumerate().map(|(i, x)| lire_op(x).map_err(|m| format!("retouche {} : {m}", i + 1))).collect::<Result<Vec<_>, _>>()?;
    if o.iter().filter(|x| matches!(x.quoi, Quoi::FusionnerTout { .. } | Quoi::RenommerLot { .. })).count() > MAX_LOTS {
        return Err(format!("trop de retouches en lot : {MAX_LOTS} au plus"));
    }
    Ok(o)
}
fn cite(s: &str) -> String {
    tronque(&clean(s), 60)
}
fn cles<'a>(j: &'a J, connus: &[&str], quoi: &str) -> Result<&'a [(String, J)], String> {
    let J::D(l) = j else { return Err(format!("{quoi} : un objet JSON est attendu")) };
    let mut vus = HashSet::new();
    for (k, _) in l {
        if !connus.contains(&k.as_str()) {
            return Err(format!("{quoi} : champ inconnu « {} »", cite(k)));
        }
        if !vus.insert(k) {
            return Err(format!("{quoi} : champ « {k} » donné deux fois"));
        }
    }
    Ok(l)
}
fn texte(j: &J, k: &str) -> Result<Option<String>, String> {
    match j.get(k) {
        J::Nul => Ok(None),
        J::T(s) if s.chars().count() > MAX_TEXTE => Err(format!("« {k} » dépasse {MAX_TEXTE} caractères")),
        J::T(s) => Ok(Some(s.clone())),
        _ => Err(format!("« {k} » doit être un texte")),
    }
}
fn exige(j: &J, k: &str) -> Result<String, String> {
    texte(j, k)?.filter(|s| !s.is_empty()).ok_or(format!("« {k} » manque"))
}
fn booleen(j: &J, k: &str) -> Result<Option<bool>, String> {
    match j.get(k) {
        J::Nul => Ok(None),
        J::B(b) => Ok(Some(*b)),
        _ => Err(format!("« {k} » doit valoir true ou false")),
    }
}
fn liste(j: &J, k: &str) -> Result<Option<Vec<String>>, String> {
    match j.get(k) {
        J::Nul => Ok(None),
        J::L(l) => l.iter().map(|x| match x {
            J::T(s) if s.chars().count() <= MAX_TEXTE => Ok(s.clone()),
            _ => Err(format!("« {k} » doit être une liste de noms")),
        }).collect::<Result<_, _>>().map(Some),
        _ => Err(format!("« {k} » doit être une liste de noms")),
    }
}
fn sorte(s: &str) -> Result<Sorte, String> {
    Sorte::lire(s).ok_or(format!("sorte d'objet inconnue « {} »", cite(s)))
}
fn sortes(j: &J) -> Result<Vec<Sorte>, String> {
    let l = liste(j, "kinds")?.filter(|l| !l.is_empty()).ok_or("« kinds » manque")?;
    uniq(l).iter().map(|s| sorte(s)).collect()
}
fn sans_regle(l: &[Sorte]) -> Result<(), String> {
    if l.contains(&Sorte::Regle) { Err("une règle ne se fusionne pas".into()) } else { Ok(()) }
}
fn lire_op(j: &J) -> Result<Op, String> {
    let J::D(_) = j else { return Err("un objet JSON est attendu".into()) };
    let op = exige(j, "op")?;
    let connus: &[&str] = match op.as_str() {
        "fusionner" => &["op", "vdom", "kind", "keep", "drop"],
        "fusionner-tout" => &["op", "vdom", "kinds"],
        "renommer" => &["op", "vdom", "kind", "from", "to"],
        "renommer-lot" => &["op", "vdom", "kinds", "find", "replace", "prefix", "suffix", "case", "only"],
        "regle" => &["op", "vdom", "id", "set"],
        x => return Err(format!("opération inconnue « {} »", cite(x))),
    };
    cles(j, connus, &op)?;
    let quoi = match op.as_str() {
        "fusionner" => {
            let s = sorte(&exige(j, "kind")?)?;
            sans_regle(&[s])?;
            Quoi::Fusionner { sorte: s, garde: exige(j, "keep")?, retire: liste(j, "drop")?.filter(|l| !l.is_empty()).ok_or("« drop » manque")? }
        }
        "fusionner-tout" => {
            let l = sortes(j)?;
            sans_regle(&l)?;
            Quoi::FusionnerTout { sortes: l }
        }
        "renommer" => Quoi::Renommer { sorte: sorte(&exige(j, "kind")?)?, de: exige(j, "from")?, vers: exige(j, "to")? },
        "renommer-lot" => {
            let t = |k: &str| texte(j, k).map(Option::unwrap_or_default);
            let casse = match t("case")?.as_str() {
                "" => Casse::Gardee,
                "upper" => Casse::Haut,
                "lower" => Casse::Bas,
                x => return Err(format!("« case » vaut upper, lower ou rien, pas « {} »", cite(x))),
            };
            Quoi::RenommerLot { sortes: sortes(j)?, cherche: t("find")?, remplace: t("replace")?, prefixe: t("prefix")?, suffixe: t("suffix")?, casse, seuls: liste(j, "only")? }
        }
        _ => {
            let s = j.get("set");
            if cles(s, &["on", "pass", "log", "name", "comment", "src", "dst", "svc", "sif", "dif"], "set")?.is_empty() {
                return Err("« set » est vide : rien à changer".into());
            }
            Quoi::Regle { id: exige(j, "id")?, champs: Box::new(Champs {
                on: booleen(s, "on")?, pass: booleen(s, "pass")?, log: booleen(s, "log")?, nom: texte(s, "name")?, commentaire: texte(s, "comment")?,
                src: liste(s, "src")?, dst: liste(s, "dst")?, svc: liste(s, "svc")?, sif: liste(s, "sif")?, dif: liste(s, "dif")?,
            }) }
        }
    };
    Ok(Op { vdom: texte(j, "vdom")?.filter(|v| !v.is_empty()), quoi })
}

/* ---------- résultat ---------- */

/// Devenir d'une opération.
#[derive(Clone, Debug)]
pub struct Etat {
    pub i: usize,
    pub quoi: String,
    /// `ok`, `partial` ou `refused`.
    pub etat: &'static str,
    pub msg: String,
    pub change: usize,
    /// Refusée seulement parce que l'objet ou la règle n'existe pas ici.
    pub absent: bool,
    /// L'opération nomme son VDOM.
    pub nommee: bool,
}
#[derive(Clone, Debug, Default)]
pub struct Bilan {
    pub ops: Vec<Etat>,
    pub renommes: Vec<(Sorte, String, String)>,
    pub fusions: Vec<(Sorte, String, Vec<String>)>,
    pub flux: Mesure,
}
pub(crate) fn lieu(i: usize) -> String {
    format!("Retouche {}", i + 1)
}
impl Bilan {
    /// Opérations refusées, en tout ou partie.
    pub fn refusees(&self) -> usize {
        self.ops.iter().filter(|o| o.etat != "ok").count()
    }
    /// Lignes du rapport : type, source, nom, résultat, état, détail.
    pub(crate) fn lignes(&self) -> Vec<[String; 6]> {
        self.ops.iter().map(|o| {
            let (r, e) = match o.etat {
                "ok" => (if o.change > 0 { "Faite" } else { "Sans effet" }, "Info"),
                "partial" => ("Faite en partie", "À la main"),
                _ => ("Refusée", "À la main"),
            };
            ["Retouche".into(), (o.i + 1).to_string(), o.quoi.clone(), r.into(), e.into(), o.msg.clone()]
        }).collect()
    }
    pub fn json(&self) -> J {
        let t = |s: &str| J::T(s.into());
        let n = |x: usize| J::N(x as f64);
        let vus = |l: &[Vu]| J::L(l.iter().map(|v| J::O(vec![("rule", t(&v.regle)), ("ex", t(&v.ex)), ("count", n(v.n))])).collect());
        J::O(vec![
            ("ops", J::L(self.ops.iter().map(|o| J::O(vec![("i", n(o.i)), ("state", t(o.etat)), ("msg", t(&o.msg)), ("changed", n(o.change))])).collect())),
            ("renamed", J::L(self.renommes.iter().map(|(s, a, b)| J::O(vec![("kind", t(s.cle())), ("from", t(a)), ("to", t(b))])).collect())),
            ("merged", J::L(self.fusions.iter().map(|(s, k, d)| J::O(vec![("kind", t(s.cle())), ("keep", t(k)), ("drop", J::L(d.iter().map(|x| t(x)).collect()))])).collect())),
            ("flows", J::O(vec![("n", n(self.flux.n)), ("same", n(self.flux.same)), ("opened", vus(&self.flux.ouverts)), ("closed", vus(&self.flux.fermes))])),
        ])
    }
}
/// Ce qu'une règle modifiée doit laisser passer. Sert aux contrôles qui relisent le texte d'origine.
#[derive(Clone, Debug, Default)]
pub struct Touche {
    pub on: Option<bool>,
    pub pass: Option<bool>,
    pub src: Option<Cote>,
    pub dst: Option<Cote>,
    /// `Some(None)` : tous les services.
    pub svc: Option<Option<Vec<Atom>>>,
    pub sif: Option<Vec<String>>,
    pub dif: Option<Vec<String>>,
}

/// Une opération qui nomme un VDOM n'est pas perdue parce qu'un autre VDOM n'a pas cet objet.
pub(crate) fn accorder(l: &mut [&mut crate::Resultat]) {
    let faites: HashSet<usize> = l.iter().flat_map(|r| &r.retouche.ops).filter(|o| !o.nommee && o.etat != "refused").map(|o| o.i).collect();
    for r in l.iter_mut() {
        for o in r.retouche.ops.iter_mut().filter(|o| o.absent && o.etat == "refused" && faites.contains(&o.i)) {
            (o.etat, o.msg) = ("ok", "Rien à changer dans ce VDOM.".into());
            r.ir.issues.retain(|p| p.lieu != lieu(o.i));
        }
    }
}

/* ---------- noms et citations ---------- */

/// Passe sur chaque nom d'objet encore cité après la lecture. Vrai : service.
fn citer(ir: &mut Ir, mut liste: impl FnMut(bool, &mut Vec<String>), mut un: impl FnMut(bool, &mut String)) {
    let ports: HashSet<String> = ir.ifaces.iter().flat_map(|(k, i)| [k.to_lowercase(), i.alias.to_lowercase()]).collect();
    for r in ir.rules.iter_mut().chain(ir.nats.iter_mut()) {
        liste(false, &mut r.src);
        liste(false, &mut r.dst);
        liste(true, &mut r.svc);
        if let Some(n) = r.to_src.as_mut().filter(|n| !n.starts_with('@')) {
            un(false, n);
        }
        if let Some(n) = r.to_dst.as_mut() {
            un(false, n);
        }
        if let Some(n) = r.to_dst_port.as_mut() {
            un(true, n);
        }
        for c in r.chemins.iter_mut() {
            liste(false, &mut c.src.0);
            liste(false, &mut c.dst.0);
            liste(true, &mut c.svc);
        }
    }
    ir.agrp.values_mut().for_each(|g| liste(false, &mut g.members));
    ir.sgrp.values_mut().for_each(|g| liste(true, &mut g.members));
    ir.sdwan.objets(|l| liste(false, l));
    if let Some(v) = ir.acces.fgt.as_mut() {
        liste(false, &mut v.sources.noms);
        liste(false, &mut v.pools);
        v.regles.iter_mut().for_each(|r| liste(false, &mut r.sources.noms));
        for p in v.portails.iter_mut() {
            liste(false, &mut p.pools);
            liste(false, &mut p.reseaux);
        }
    }
    if let Some(s) = ir.acces.sns.as_mut() {
        [&mut s.pool_tcp, &mut s.pool_udp, &mut s.reseaux, &mut s.ecoute].into_iter().for_each(|n| un(false, n));
        liste(false, &mut s.dns);
        s.ports.iter_mut().for_each(|n| un(true, n));
        // Une source peut aussi être une interface : elle garde son nom.
        s.authentification.iter_mut().flat_map(|a| &mut a.sources).filter(|n| !ports.contains(&n.to_lowercase())).for_each(|n| un(false, n));
    }
}
type Cle = (bool, String);
/// Objet à créer : une adresse (`Ok`) ou un service (`Err`).
type Neuf = (Cle, Result<Iv, Atom>);
fn usages(ir: &Ir, canon: impl Fn(bool, &str) -> String) -> HashMap<Cle, usize> {
    let o = std::cell::RefCell::new(HashMap::new());
    let plus = |s: bool, n: &str| *o.borrow_mut().entry((s, canon(s, n))).or_insert(0) += 1;
    citer(&mut ir.clone(), |s, l| l.iter().for_each(|n| plus(s, n)), |s, n| plus(s, n));
    for r in ir.six.iter().flat_map(|x| &x.rules) {
        r.src.iter().chain(&r.dst).for_each(|n| plus(false, n));
        r.base.svc.iter().for_each(|n| plus(true, n));
    }
    o.into_inner()
}

const RESERVES: [&str; 8] = ["any", "all", "all_v4", "all_v6", "none", "internet", "always", "broadcast"];
/// Noms que FortiOS donne lui-même : en réutiliser un changerait l'objet d'usine, cité ailleurs.
const USINE_SVC: &str = " all all_tcp all_udp all_icmp all_icmp6 gre gtp ah esp aol bgp dhcp dhcp6 dns finger ftp ftp_get ftp_put gopher h323 http https ike imap imaps internet-locator-service irc l2tp ldap ldap_udp netmeeting nfs nntp ntp ospf pc-anywhere ping ping6 timestamp info_request info_address onc-rpc dce-rpc pop3 pop3s pptp quake raudio rexec rip rlogin rsh sccp sip sip-msnmessenger samba smtp smtps snmp ssh syslog talk telnet tftp mgcp uucp vdolive wais winframe x-windows ms-sql mysql rdp vnc squid socks wins radius radius-old cvspserver afs3 traceroute rtsp mms kerberos smb none webproxy ";
const USINE_GRP: [&str; 4] = ["email access", "web access", "windows ad", "exchange server"];
const USINE_ADDR: [&str; 8] = ["fabric_device", "firewall_auth_portal_address", "sslvpn_tunnel_addr1", "ems_all_unknown_clients", "gmail.com", "wildcard.google.com", "g suite", "microsoft office 365"];

fn reserve(n: &str) -> bool {
    RESERVES.iter().any(|r| n.eq_ignore_ascii_case(r)) || a_prefixe(n, &["Firewall_", "Network_"])
}
fn max_nom(s: Sorte, vers_fgt: bool) -> usize {
    match (s, vers_fgt) {
        (Sorte::Regle, true) => 35,
        (Sorte::Regle, false) => 200,
        (_, true) => 79,
        (_, false) => 60,
    }
}
/// Nom tel que la cible l'écrira s'il est seul.
fn ecrit(s: Sorte, vers_fgt: bool, n: &str) -> String {
    if s == Sorte::Regle && !vers_fgt {
        return tronque(&clean(n), 200);
    }
    Nommeur::new(max_nom(s, vers_fgt), !vers_fgt).get("x", n)
}
/// Un nom est accepté s'il s'écrit tel quel sur la cible.
fn valide(s: Sorte, vers_fgt: bool, de: &str, n: &str) -> Result<(), String> {
    let cible = if vers_fgt { "FortiGate" } else { "Stormshield" };
    let max = max_nom(s, vers_fgt);
    let c = cite(n);
    if n.trim().is_empty() {
        return Err("nom vide".into());
    }
    if n.trim() != n || n.chars().any(char::is_control) {
        return Err(format!("« {c} » : espace au début ou à la fin, ou caractère invisible"));
    }
    if n.chars().count() > max {
        return Err(format!("« {c} » : {} caractères, {cible} en accepte {max}", n.chars().count()));
    }
    if s != Sorte::Regle {
        let bas = n.to_lowercase();
        let generes: &[&str] = match (vers_fgt, s.service()) {
            (true, false) => &["VIP_", "POOL_", "TUN_COUPE_"],
            (false, false) => &["TUN_", "GW_", "RT_"],
            (true, true) => &[],
            (false, true) => &["proto_"],
        };
        if reserve(n) || [PLACE_A, PLACE_S].iter().any(|p| n.eq_ignore_ascii_case(p)) || n.starts_with('@') || a_prefixe(n, generes) {
            return Err(format!("« {c} » est un nom réservé"));
        }
        let usine = vers_fgt && !de.eq_ignore_ascii_case(n) && if s.service() { USINE_SVC.contains(&format!(" {bas} ")) || USINE_GRP.contains(&bas.as_str()) } else { USINE_ADDR.contains(&bas.as_str()) };
        if usine {
            return Err(format!("« {c} » existe déjà d'usine sur un FortiGate"));
        }
    }
    let e = ecrit(s, vers_fgt, n);
    if e != n {
        return Err(format!("« {c} » : caractère refusé, ou nom réservé sur {cible}, qui l'écrirait « {} »", cite(&e)));
    }
    Ok(())
}

/// Adresse écrite à la main. `Err` : elle en a la forme, mais ne se lit pas.
fn adresse(s: &str) -> Option<Result<Iv, String>> {
    let forme = |x: &str| !x.is_empty() && x.contains('.') && x.chars().all(|c| c.is_ascii_digit() || c == '.');
    let tout = |v: Iv| if v == (0, MAX) { Err("toutes les adresses : écrire « any »".to_string()) } else { Ok(v) };
    let faux = || Err(format!("adresse illisible « {} »", cite(s)));
    if let Some((a, b)) = s.split_once('-').filter(|(a, b)| forme(a.trim()) && forme(b.trim())) {
        return Some(match (ip2n(a), ip2n(b)) {
            (Some(a), Some(b)) if a <= b => tout((a, b)),
            _ => faux(),
        });
    }
    if let Some((a, l)) = s.split_once('/').filter(|x| forme(x.0)) {
        return Some(match ip2n(a).zip(num(l).filter(|l| *l <= 32)) {
            Some((a, l)) if net_start(a, l) == a => tout((a, a + taille(l) - 1)),
            Some((a, l)) => Err(format!("« {} » n'est pas une adresse de réseau : {}/{l} ?", cite(s), n2ip(net_start(a, l)))),
            None => faux(),
        });
    }
    forme(s).then(|| ip2n(s).map_or_else(faux, |a| Ok((a, a))))
}
/// Service écrit `tcp/443` ou `udp/1000-2000`.
fn port(s: &str) -> Option<Result<Atom, String>> {
    let (p, l) = s.split_once('/')?;
    let p = match p.to_ascii_lowercase().as_str() {
        "tcp" => 6,
        "udp" => 17,
        _ => return None,
    };
    let (a, b) = l.split_once('-').unwrap_or((l, l));
    let n = |x: &str| num(x).filter(|n| (1..=65535).contains(n));
    Some(match n(a).zip(n(b)) {
        Some((a, b)) if a <= b => Ok(Atom::new(p, a, b)),
        _ => Err(format!("service illisible « {} »", cite(s))),
    })
}
fn nom_adresse(v: Iv) -> String {
    match span_len(v.0, v.1) {
        Some(32) => format!("IP_{}", n2ip(v.0)),
        Some(l) => format!("NET_{}_{l}", n2ip(v.0)),
        None => format!("PLAGE_{}-{}", n2ip(v.0), n2ip(v.1)),
    }
}
fn tri(l: &[Atom]) -> Vec<(i64, i64, i64)> {
    let mut o: Vec<_> = l.iter().map(|a| (a.p, a.a, a.b)).collect();
    o.sort_unstable();
    o.dedup();
    o
}
fn texte_svc(s: &Svc) -> String {
    match &s.atoms {
        _ if s.why.is_some() => format!("illisible : {}", s.why.as_deref().unwrap_or("")),
        None => "tous les services".into(),
        Some(l) => tri(l).into_iter().map(|(p, a, b)| match p {
            1 if a == b => format!("icmp/{a}"),
            1 => "icmp".into(),
            _ => match pname(p) {
                Some(n) if matches!(p, 6 | 17 | 132) => format!("{n}/{}", Atom::new(p, a, b).ports()),
                Some(n) => n.into(),
                None => format!("IP {p}"),
            },
        }).collect::<Vec<_>>().join(", "),
    }
}
fn texte_addr(a: &Addr) -> String {
    match &a.genre {
        Genre::Ip(a, b) => match span_len(*a, *b) {
            Some(32) => n2ip(*a),
            Some(l) => format!("{}/{l}", n2ip(*a)),
            None => format!("{}-{}", n2ip(*a), n2ip(*b)),
        },
        Genre::Fqdn(f) => f.clone(),
        Genre::Bad(w) => format!("illisible : {w}"),
    }
}

/* ---------- ce qui ne se modifie pas ---------- */

const SURS: &[&str] = &["name", "comment", "log"];
const SURS_ETAT: &[&str] = &["name", "comment", "log", "on"];
const SAUF_IF: &[&str] = &["name", "comment", "log", "on", "pass", "src", "dst", "svc"];
const DOUBLE: &[&str] = &["name", "comment", "log", "src", "dst"];
const REGLE_DOUBLE: &str = "Cette règle vaut aussi en IPv6 : son état, son action, ses services et ses interfaces sont communs aux deux parties, et la partie IPv6 ne se retouche pas.";
const CITE_V6: &str = "la partie IPv6 de la conf s'en sert, et elle ne se retouche pas";
struct Verrous {
    nat: HashSet<usize>,
    ids: HashMap<String, usize>,
    /// Règles qui ont aussi une partie IPv6.
    doubles: HashSet<usize>,
}
/// Noms que la partie IPv6 définit ou cite, groupes ouverts, en minuscules. Vrai : service.
fn cites_v6(ir: &Ir) -> HashSet<Cle> {
    fn rec(ir: &Ir, x: &six::Ir6, svc: bool, n: &str, o: &mut HashSet<Cle>) {
        if !o.insert((svc, n.to_lowercase())) {
            return;
        }
        let g = if svc { [&x.sgrp, &ir.sgrp] } else { [&x.agrp, &ir.agrp] };
        g.iter().filter_map(|g| g.get(n)).flat_map(|g| &g.members).for_each(|m| rec(ir, x, svc, m, o));
    }
    let mut o = HashSet::new();
    let Some(x) = ir.six.as_deref() else { return o };
    for r in &x.rules {
        r.src.iter().chain(&r.dst).for_each(|n| rec(ir, x, false, n, &mut o));
        r.base.svc.iter().for_each(|n| rec(ir, x, true, n, &mut o));
    }
    x.addr.keys().chain(x.agrp.keys()).for_each(|n| rec(ir, x, false, n, &mut o));
    x.svc.keys().chain(x.sgrp.keys()).for_each(|n| rec(ir, x, true, n, &mut o));
    o
}
impl Verrous {
    fn new(ir: &Ir) -> Self {
        let mut ids = HashMap::new();
        ir.rules.iter().for_each(|r| *ids.entry(r.id.clone()).or_insert(0) += 1);
        let six: HashSet<&str> = ir.six.iter().flat_map(|x| &x.rules).map(|r| r.base.id.as_str()).collect();
        // Une politique FortiGate découpée (« 3a », « 3b ») n'a qu'une partie IPv6, « 3 ».
        let double = |id: &str| !six.is_empty() && (six.contains(id) || (ir.fgt && six.contains(id.trim_end_matches(|c: char| c.is_ascii_lowercase()))));
        Verrous { doubles: ir.rules.iter().enumerate().filter(|x| double(&x.1.id)).map(|x| x.0).collect(), nat: ir.nats.iter().filter(|n| !n.keep).filter_map(|n| n.regle).collect(), ids }
    }
    /// Champs encore permis, et pourquoi pas les autres. `None` : tout se modifie.
    fn de(&self, ir: &Ir, k: usize) -> Option<(&'static [&'static str], &'static str)> {
        let l = self.en_v4(ir, k);
        if !self.doubles.contains(&k) {
            return l;
        }
        Some(match l {
            Some((SURS, m)) => (SURS, m),
            Some((l, _)) if !l.contains(&"src") => (SURS, REGLE_DOUBLE),
            _ => (DOUBLE, REGLE_DOUBLE),
        })
    }
    fn en_v4(&self, ir: &Ir, k: usize) -> Option<(&'static [&'static str], &'static str)> {
        let r = &ir.rules[k];
        let id = r.id.as_str();
        let part_fgt = ir.fgt && id.ends_with(|c: char| c.is_ascii_lowercase()) && chiffres(&id[..id.len() - 1]);
        let part_sns = !ir.fgt && ir.source.is_empty() && (id.ends_with('v') || self.ids.contains_key(&format!("{id}v")));
        let part_pan = ir.source == crate::lit_panos::NOM && id.contains('.');
        // Palo Alto, flux sans traduction : vrai si une règle de NAT vise les mêmes interfaces de sortie.
        let mut nats = ir.nats.iter().filter(|n| n.on && !n.keep && n.to_src.is_some()).peekable();
        let sans_nat = (r.lien == Lien::Source(None) && nats.peek().is_some()).then(|| nats.any(|n| if_over(&n.dif, &r.dif)));
        Some(if r.flags.iter().any(|f| f.msg.starts_with("Ajoutée : ") || f.msg.starts_with("Règle ajoutée : ")) || id.starts_with("auto-") || id.contains("zone-default") {
            (SURS, "Règle ajoutée à la lecture, absente de la conf d'origine.")
        } else if r.sif.iter().chain(&r.dif).any(|n| ir.est_ssl(n)) {
            (SURS, "Règle du VPN SSL : elle dépend des droits des utilisateurs.")
        } else if matches!(r.lien, Lien::Vip(_)) || self.ids.get(id).is_some_and(|n| *n > 1) || part_fgt || part_sns || part_pan {
            (SURS, "Règle liée à une redirection, ou découpée en plusieurs parties à la lecture.")
        } else if self.nat.contains(&k) || matches!(r.lien, Lien::Source(Some(_))) || sans_nat == Some(true) {
            (SURS_ETAT, "Règle avec NAT : la traduction dépend de ses adresses et de ses services.")
        } else if r.qui.is_some() {
            (SURS_ETAT, "Règle limitée à des utilisateurs ou à des groupes.")
        } else if r.route.is_some() || !r.chemins.is_empty() || self.ids.contains_key(&format!("{id}G")) {
            (SURS_ETAT, "Règle qui impose une passerelle ou un lien SD-WAN.")
        } else if r.vide {
            (SURS_ETAT, "Règle sans traduction fidèle : à refaire à la main.")
        } else if sans_nat.is_some() {
            (SAUF_IF, "Règle sans NAT : ses interfaces décident de la traduction, elles ne se modifient pas.")
        } else if r.via_ipsec {
            (SAUF_IF, "Règle limitée aux tunnels IPsec : ses interfaces ne se modifient pas.")
        } else {
            return None;
        })
    }
}

/* ---------- jeu des opérations ---------- */

struct Refus {
    msg: String,
    absent: bool,
}
impl From<String> for Refus {
    fn from(msg: String) -> Self {
        Refus { msg, absent: false }
    }
}
impl From<&str> for Refus {
    fn from(msg: &str) -> Self {
        msg.to_string().into()
    }
}
fn absent(s: Sorte, n: &str) -> Refus {
    Refus { msg: format!("« {} » : {} n'existe pas dans cette conf", cite(n), s.mot()), absent: true }
}
/// Ce qu'une opération a changé, et ce qu'elle n'a pas pu changer.
#[derive(Default)]
struct Fait {
    change: usize,
    msg: String,
    refus: Vec<String>,
    absent: bool,
}

struct Moteur {
    ir: Ir,
    vers_fgt: bool,
    /// Nom actuel des objets renommés, par nom d'origine.
    noms: HashMap<Cle, String>,
    par_nom: HashMap<Cle, (Sorte, String)>,
    /// Noms écrits, en minuscules, et ceux qui les portent.
    pris: HashMap<Cle, Vec<String>>,
    /// Portés à la fois par un objet et par un groupe.
    doubles: HashSet<Cle>,
    vers: HashMap<Cle, String>,
    fusions: Vec<(Sorte, String, Vec<String>)>,
    regles_renommees: BTreeMap<usize, String>,
    touchees: BTreeMap<usize, Vec<&'static str>>,
    crees: HashSet<Cle>,
    /// Noms cités sans être définis : les donner à un objet changerait ce que ces citations visent.
    perdus: HashSet<Cle>,
    /// Noms de la partie IPv6, en minuscules.
    six: HashSet<Cle>,
    verrous: Verrous,
}
impl Moteur {
    fn new(ir: Ir, vers_fgt: bool) -> Self {
        let cites = usages(&ir, |_, k| k.to_string());
        let mut m = Moteur { perdus: HashSet::new(), six: cites_v6(&ir), verrous: Verrous::new(&ir), ir, vers_fgt, noms: HashMap::new(), par_nom: HashMap::new(), pris: HashMap::new(), doubles: HashSet::new(), vers: HashMap::new(), fusions: vec![], regles_renommees: BTreeMap::new(), touchees: BTreeMap::new(), crees: HashSet::new() };
        for s in [Sorte::Addr, Sorte::Agrp, Sorte::Svc, Sorte::Sgrp] {
            for k in m.cles(s) {
                let c = (s.service(), k.clone());
                if m.par_nom.insert(c.clone(), (s, k.clone())).is_some() {
                    m.doubles.insert(c);
                }
                m.occuper(s, &k);
            }
        }
        m.perdus = cites.into_keys().filter(|c| !m.par_nom.contains_key(c)).collect();
        m
    }
    fn cles(&self, s: Sorte) -> Vec<String> {
        match s {
            Sorte::Addr => self.ir.addr.keys().cloned().collect(),
            Sorte::Agrp => self.ir.agrp.keys().cloned().collect(),
            Sorte::Svc => self.ir.svc.keys().cloned().collect(),
            Sorte::Sgrp => self.ir.sgrp.keys().cloned().collect(),
            Sorte::Regle => vec![],
        }
    }
    fn vivantes(&self, s: Sorte) -> Vec<String> {
        self.cles(s).into_iter().filter(|k| !self.vers.contains_key(&(s.service(), k.clone()))).collect()
    }
    fn nom(&self, svc: bool, k: &str) -> String {
        self.noms.get(&(svc, k.to_string())).cloned().unwrap_or(k.to_string())
    }
    /// Nom écrit sur la cible, en minuscules : deux objets ne peuvent pas l'avoir en commun.
    fn place(&self, s: Sorte, k: &str, nom: &str) -> Cle {
        let n = match self.ir.addr.get(k).map(|a| &a.genre) {
            Some(Genre::Fqdn(f)) if s == Sorte::Addr && !self.vers_fgt => f.clone(),
            _ => nom.to_string(),
        };
        (s.service(), ecrit(s, self.vers_fgt, &n).to_lowercase())
    }
    fn occuper(&mut self, s: Sorte, k: &str) {
        let c = self.place(s, k, &self.nom(s.service(), k));
        self.pris.entry(c).or_default().push(k.into());
    }
    fn liberer(&mut self, s: Sorte, k: &str) {
        let n = self.nom(s.service(), k);
        let c = self.place(s, k, &n);
        if let Some(l) = self.pris.get_mut(&c) {
            l.retain(|x| x != k);
        }
        self.par_nom.remove(&(s.service(), n));
    }
    fn canon(&self, svc: bool, k: &str) -> String {
        let mut c = (svc, k.to_string());
        while let Some(x) = self.vers.get(&c) {
            c.1 = x.clone();
        }
        c.1
    }
    fn trouver(&self, s: Sorte, n: &str) -> Result<String, Refus> {
        let c = (s.service(), n.to_string());
        self.par_nom.get(&c).filter(|x| x.0 == s || self.doubles.contains(&c)).map(|x| x.1.clone()).ok_or_else(|| absent(s, n))
    }
    /// Objet qui n'est pas à l'utilisateur : ni nouveau nom, ni fusion.
    fn intouchable(&self, s: Sorte, k: &str) -> Option<&'static str> {
        if self.doubles.contains(&(s.service(), k.to_string())) {
            return Some("ce nom désigne à la fois un objet et un groupe");
        }
        if reserve(k) {
            return Some("nom réservé, ou objet de l'équipement");
        }
        if self.six.contains(&(s.service(), k.to_lowercase())) {
            return Some(CITE_V6);
        }
        match s {
            Sorte::Addr => self.ir.addr.get(k).and_then(|a| if a.fw { Some("objet de l'équipement") } else if a.bad() { Some("objet illisible, il n'est pas écrit") } else { None }),
            Sorte::Svc => self.ir.svc.get(k).and_then(|x| if x.auto { Some("service usuel, absent de la conf lue") } else if x.why.is_some() { Some("service illisible, il n'est pas écrit") } else { None }),
            _ => None,
        }
    }
    fn nommable(&self, s: Sorte, k: &str) -> Result<(), String> {
        if let Some(m) = self.intouchable(s, k) {
            return Err(format!("« {} » : {m}", cite(&self.nom(s.service(), k))));
        }
        if s == Sorte::Addr && !self.vers_fgt && matches!(self.ir.addr.get(k).map(|a| &a.genre), Some(Genre::Fqdn(_))) {
            return Err(format!("« {} » : Stormshield nomme cet objet d'après son nom DNS", cite(&self.nom(false, k))));
        }
        Ok(())
    }
    /// Un nom qui ressemble à une adresse ou à un port doit dire vrai.
    fn sincere(&self, s: Sorte, k: &str, n: &str) -> Result<(), String> {
        let faux = match s.service() {
            false => adresse(n).is_some_and(|v| s != Sorte::Addr || v.ok() != self.ir.addr.get(k).and_then(Addr::ip)),
            true => port(n).is_some_and(|v| s != Sorte::Svc || v.ok().map(|a| vec![a]) != self.ir.svc.get(k).and_then(|x| x.atoms.clone())),
        };
        if faux { Err(format!("« {} » annonce une autre valeur que celle de l'objet", cite(n))) } else { Ok(()) }
    }

    fn inconnu(&self, s: Sorte, n: &str) -> Result<(), String> {
        if self.perdus.contains(&(s.service(), n.to_string())) { Err(format!("« {} » est déjà cité dans la conf, sans y être défini", cite(n))) } else if self.six.contains(&(s.service(), n.to_lowercase())) { Err(format!("« {} » est déjà un nom de la partie IPv6", cite(n))) } else { Ok(()) }
    }

    /* ----- renommer ----- */

    fn poser_noms(&mut self, l: &[(Sorte, String, String)]) {
        l.iter().for_each(|(s, k, _)| self.liberer(*s, k));
        for (s, k, n) in l {
            self.noms.insert((s.service(), k.clone()), n.clone());
            self.par_nom.insert((s.service(), n.clone()), (*s, k.clone()));
            self.occuper(*s, k);
        }
    }
    /// Renomme ensemble des objets de même espace de noms : un échange est donc possible.
    fn renommer(&mut self, l: &[(Sorte, &str, &str)]) -> Result<Vec<usize>, Refus> {
        if l.iter().any(|x| x.0 == Sorte::Regle) {
            return self.renommer_regles(l);
        }
        let mut faits = vec![];
        for (s, de, vers) in l {
            let k = self.trouver(*s, de)?;
            self.nommable(*s, &k)?;
            if de != vers {
                valide(*s, self.vers_fgt, de, vers)?;
                self.sincere(*s, &k, vers)?;
                self.inconnu(*s, vers)?;
            }
            faits.push((*s, k, vers.to_string()));
        }
        let mut vus = HashSet::new();
        for (s, k, n) in &faits {
            let c = self.place(*s, k, n);
            let autre = self.pris.get(&c).is_some_and(|p| p.iter().any(|x| !faits.iter().any(|f| f.1 == *x)))
                || self.par_nom.get(&(s.service(), n.clone())).is_some_and(|p| !faits.iter().any(|f| f.1 == p.1));
            if autre || !vus.insert(c) {
                return Err(format!("« {} » est déjà pris", cite(n)).into());
            }
        }
        let change = l.iter().map(|x| usize::from(x.1 != x.2)).collect();
        faits.retain(|(s, k, n)| self.nom(s.service(), k) != *n);
        self.poser_noms(&faits);
        Ok(change)
    }
    /// Règles qui portent ce nom ; à défaut, celles qui ont cet identifiant.
    fn regles(&self, n: &str) -> Vec<usize> {
        let par = |f: &dyn Fn(&Regle) -> bool| (0..self.ir.rules.len()).filter(|&k| f(&self.ir.rules[k])).collect::<Vec<_>>();
        let l = par(&|r| !n.is_empty() && r.name == n);
        if l.is_empty() { par(&|r| r.id == n) } else { l }
    }
    fn nom_regle_pris(&self, n: &str, sauf: &HashSet<usize>) -> bool {
        let e = |n: &str| ecrit(Sorte::Regle, self.vers_fgt, n).to_lowercase();
        let v = e(n);
        self.ir.rules.iter().enumerate().any(|(k, r)| !sauf.contains(&k) && !r.name.is_empty() && e(&r.name) == v)
            || self.ir.six.iter().flat_map(|x| &x.rules).any(|r| !r.base.name.is_empty() && e(&r.base.name) == v && !sauf.iter().any(|&k| self.jumelle(&self.ir.rules[k].id, &r.base.id)))
    }
    /// La règle IPv6 `six` est-elle l'autre partie de la règle `id` ?
    fn jumelle(&self, id: &str, six: &str) -> bool {
        id == six || (self.ir.fgt && id.trim_end_matches(|c: char| c.is_ascii_lowercase()) == six)
    }
    /// Nom, commentaire et journal de la partie IPv6 : ils suivent, et ne changent aucun flux.
    fn suivre(&mut self, k: usize) {
        let Some(mut x) = self.ir.six.take() else { return };
        let r = &self.ir.rules[k];
        for s in x.rules.iter_mut().map(|s| &mut s.base).filter(|s| self.jumelle(&r.id, &s.id)) {
            (s.name, s.comment, s.log) = (r.name.clone(), r.comment.clone(), r.log);
        }
        self.ir.six = Some(x);
    }
    fn nommer_regle(&mut self, k: usize, n: &str) {
        self.regles_renommees.entry(k).or_insert(self.ir.rules[k].name.clone());
        self.ir.rules[k].name = n.into();
        self.suivre(k);
    }
    fn renommer_regles(&mut self, l: &[(Sorte, &str, &str)]) -> Result<Vec<usize>, Refus> {
        let mut faits = vec![];
        for (_, de, vers) in l {
            let r = self.regles(de);
            if r.is_empty() {
                return Err(absent(Sorte::Regle, de));
            }
            valide(Sorte::Regle, self.vers_fgt, de, vers)?;
            faits.push((r, *vers));
        }
        let tous: HashSet<usize> = faits.iter().flat_map(|f| f.0.clone()).collect();
        let mut vus = HashSet::new();
        for (_, n) in &faits {
            if self.nom_regle_pris(n, &tous) || !vus.insert(n.to_lowercase()) {
                return Err(format!("« {} » est déjà le nom d'une autre règle", cite(n)).into());
            }
        }
        let mut o = vec![];
        for (r, n) in faits {
            o.push(r.iter().filter(|k| self.ir.rules[**k].name != n).count());
            r.into_iter().for_each(|k| self.nommer_regle(k, n));
        }
        Ok(o)
    }
    fn lot(&mut self, sortes: &[Sorte], nouveau: impl Fn(&str) -> String, seuls: Option<&[String]>) -> Fait {
        let voulu: Option<HashSet<&str>> = seuls.map(|l| l.iter().map(String::as_str).collect());
        let pris = |n: &str| voulu.as_ref().is_none_or(|v| v.contains(n));
        let mut f = Fait::default();
        let mut vus: HashSet<String> = HashSet::new();
        // Objets : sorte, nom d'origine, nouveau nom.
        let mut plan: Vec<(Sorte, String, String)> = vec![];
        let mut laisses = 0;
        for s in sortes.iter().copied().filter(|s| *s != Sorte::Regle) {
            for k in self.vivantes(s) {
                let n = self.nom(s.service(), &k);
                if !pris(&n) {
                    continue;
                }
                vus.insert(n.clone());
                let v = nouveau(&n);
                if v == n {
                    continue;
                }
                if let Err(m) = self.nommable(s, &k) {
                    if voulu.is_some() { f.refus.push(m) } else { laisses += 1 }
                } else if let Err(m) = valide(s, self.vers_fgt, &n, &v).and_then(|_| self.sincere(s, &k, &v)).and_then(|_| self.inconnu(s, &v)) {
                    f.refus.push(format!("{} ({m})", cite(&n)));
                } else {
                    plan.push((s, k, v));
                }
            }
        }
        // Un nom écarté reprend sa place, ce qui peut en gêner un autre : jusqu'à ce que plus rien ne bouge.
        loop {
            let du_plan: HashSet<(bool, &str)> = plan.iter().map(|x| (x.0.service(), x.1.as_str())).collect();
            let places: Vec<Cle> = plan.iter().map(|(s, k, n)| self.place(*s, k, n)).collect();
            let mut nb: HashMap<&Cle, usize> = HashMap::new();
            places.iter().for_each(|c| *nb.entry(c).or_insert(0) += 1);
            let gene: Vec<bool> = places.iter().zip(&plan).map(|(c, (_, _, n))| {
                nb[c] > 1 || self.pris.get(c).is_some_and(|p| p.iter().any(|x| !du_plan.contains(&(c.0, x.as_str()))))
                    || self.par_nom.get(&(c.0, n.clone())).is_some_and(|p| !du_plan.contains(&(c.0, p.1.as_str())))
            }).collect();
            if !gene.contains(&true) {
                break;
            }
            let mut g = gene.into_iter();
            plan.retain(|(s, k, n)| {
                let garde = !g.next().unwrap();
                if !garde {
                    f.refus.push(format!("{} (« {} » est déjà pris)", cite(&self.nom(s.service(), k)), cite(n)));
                }
                garde
            });
        }
        f.change = plan.len();
        self.poser_noms(&plan);
        if sortes.contains(&Sorte::Regle) {
            f.change += self.lot_regles(&nouveau, &pris, &mut vus, &mut f.refus);
        }
        if let Some(v) = seuls {
            let manque: Vec<String> = v.iter().filter(|n| !vus.contains(*n)).cloned().collect();
            f.absent = !v.is_empty() && manque.len() == v.len();
            f.refus.extend(manque.iter().map(|n| format!("{} (absent de la conf)", cite(n))));
        }
        f.msg = format!("{} nom(s) changé(s).", f.change);
        if laisses > 0 {
            f.msg += &format!(" {laisses} objet(s) de l'équipement{} ou illisible(s) laissé(s) tels quels.", if self.ir.six.is_some() { ", cité(s) en IPv6" } else { "" });
        }
        f
    }
    fn lot_regles(&mut self, nouveau: &impl Fn(&str) -> String, pris: &impl Fn(&str) -> bool, vus: &mut HashSet<String>, refus: &mut Vec<String>) -> usize {
        let e = |n: &str| ecrit(Sorte::Regle, self.vers_fgt, n).to_lowercase();
        let noms = uniq(self.ir.rules.iter().map(|r| r.name.clone()).filter(|n| !n.is_empty()));
        let mut plan: Vec<(String, String)> = vec![];
        for n in noms.iter().filter(|n| pris(n)) {
            vus.insert(n.clone());
            let v = nouveau(n);
            if v == *n {
                continue;
            }
            match valide(Sorte::Regle, self.vers_fgt, n, &v) {
                Ok(()) => plan.push((n.clone(), v)),
                Err(m) => refus.push(format!("règle {} ({m})", cite(n))),
            }
        }
        loop {
            let partis: HashSet<&String> = plan.iter().map(|x| &x.0).collect();
            let mut nb: HashMap<String, usize> = HashMap::new();
            noms.iter().filter(|n| !partis.contains(n)).map(|n| e(n)).chain(plan.iter().map(|x| e(&x.1))).for_each(|c| *nb.entry(c).or_insert(0) += 1);
            let avant = plan.len();
            plan.retain(|(n, v)| {
                let garde = nb[&e(v)] == 1;
                if !garde {
                    refus.push(format!("règle {} (« {} » est déjà pris)", cite(n), cite(v)));
                }
                garde
            });
            if plan.len() == avant {
                break;
            }
        }
        let plan: HashMap<String, String> = plan.into_iter().collect();
        let l: Vec<(usize, String)> = self.ir.rules.iter().enumerate().filter_map(|(k, r)| Some((k, plan.get(&r.name)?.clone()))).collect();
        l.iter().for_each(|(k, n)| self.nommer_regle(*k, n));
        l.len()
    }

    /* ----- fusionner ----- */

    /// Contenu exact d'un objet, sous une forme comparable. `Err` : il ne se fusionne pas.
    fn contenu(&self, s: Sorte, k: &str) -> Result<String, &'static str> {
        if let Some(m) = self.intouchable(s, k) {
            return Err(m);
        }
        match s {
            Sorte::Addr => {
                let a = self.ir.addr.get(k).ok_or("objet absent")?;
                let mac = self.ir.macs.get(k).map_or("", String::as_str).to_lowercase();
                match &a.genre {
                    _ if a.dynamique => Err("adresse dynamique"),
                    Genre::Ip(x, y) => Ok(format!("{x}-{y} {mac}")),
                    Genre::Fqdn(f) => Ok(format!("fqdn {} {mac}", f.to_lowercase())),
                    Genre::Bad(_) => Err("objet illisible"),
                }
            }
            Sorte::Svc => match &self.ir.svc.get(k).ok_or("service absent")?.atoms {
                None => Ok("tous".into()),
                Some(l) if l.is_empty() => Err("service vide"),
                Some(l) => Ok(format!("{:?}", tri(l))),
            },
            _ => {
                let svc = s.service();
                let g = if svc { &self.ir.sgrp } else { &self.ir.agrp };
                self.lisible(svc, k)?;
                let mut l: Vec<String> = g.get(k).ok_or("groupe absent")?.members.iter().map(|m| self.canon(svc, m)).collect();
                l.sort();
                l.dedup();
                if l.is_empty() { Err("groupe vide") } else { Ok(l.join("\u{1}")) }
            }
        }
    }
    /// Chaque membre, à tous les niveaux, a une valeur fixe et connue, sans boucle.
    fn lisible(&self, svc: bool, k: &str) -> Result<(), &'static str> {
        self.lisible_dans(svc, k, &mut vec![], &mut HashSet::new())
    }
    /// `vus` : déjà lus jusqu'au bout. Un groupe partagé ne se relit pas, sinon le temps double à chaque niveau.
    fn lisible_dans(&self, svc: bool, k: &str, pile: &mut Vec<String>, vus: &mut HashSet<String>) -> Result<(), &'static str> {
        if vus.contains(k) {
            return Ok(());
        }
        if pile.iter().any(|p| p == k) {
            return Err("groupe qui se contient lui-même");
        }
        if let Some(g) = if svc { self.ir.sgrp.get(k) } else { self.ir.agrp.get(k) } {
            if pile.len() > 60 {
                return Err("groupes trop imbriqués");
            }
            pile.push(k.into());
            g.members.iter().try_for_each(|m| self.lisible_dans(svc, m, pile, vus))?;
            pile.pop();
            vus.insert(k.into());
            return Ok(());
        }
        let bon = k == "any" || if svc { self.ir.svc.get(k).is_some_and(|x| x.why.is_none() && !x.vide()) } else { self.ir.addr.get(k).is_some_and(|a| !a.bad() && !a.dynamique) };
        if bon { Ok(()) } else { Err("un de ses membres est illisible ou dynamique") }
    }
    fn commentaire(&self, s: Sorte, k: &str) -> String {
        match s {
            Sorte::Addr => self.ir.addr.get(k).map(|x| &x.comment),
            Sorte::Agrp => self.ir.agrp.get(k).map(|x| &x.comment),
            Sorte::Svc => self.ir.svc.get(k).map(|x| &x.comment),
            Sorte::Sgrp => self.ir.sgrp.get(k).map(|x| &x.comment),
            Sorte::Regle => None,
        }.cloned().unwrap_or_default()
    }
    /// Rend les noms dont le commentaire, différent, est perdu.
    fn unir(&mut self, s: Sorte, garde: &str, retire: &[String]) -> Vec<String> {
        let c = self.commentaire(s, garde);
        let perdus = retire.iter().filter(|k| { let x = self.commentaire(s, k); !x.is_empty() && x != c }).map(|k| self.nom(s.service(), k)).collect();
        for k in retire {
            self.liberer(s, k);
            self.vers.insert((s.service(), k.clone()), garde.into());
        }
        // Ce qui avait déjà été fusionné dans l'un d'eux suit.
        let mut l: Vec<String> = vec![];
        self.fusions.retain_mut(|f| {
            let suit = f.0 == s && (f.1 == garde || retire.contains(&f.1));
            if suit {
                l.append(&mut f.2);
            }
            !suit
        });
        l.extend(retire.iter().cloned());
        self.fusions.push((s, garde.into(), l));
        perdus
    }
    fn fusionner(&mut self, s: Sorte, garde: &str, retire: &[String]) -> Result<Fait, Refus> {
        let g = self.trouver(s, garde)?;
        let non = |n: &str, m: &str| Refus::from(format!("« {} » ne se fusionne pas : {m}", cite(n)));
        let v = self.contenu(s, &g).map_err(|m| non(garde, m))?;
        let mut l = vec![];
        for n in uniq(retire.iter().cloned()) {
            let k = self.trouver(s, &n)?;
            if k == g {
                return Err(non(&n, "c'est le nom à garder"));
            }
            if self.contenu(s, &k).map_err(|m| non(&n, m))? != v {
                return Err(non(&n, &format!("contenu différent de celui de « {} »", cite(garde))));
            }
            l.push(k);
        }
        let p = self.unir(s, &g, &l);
        Ok(Fait { change: l.len(), msg: format!("{} nom(s) remplacé(s) par « {} ».{}", l.len(), cite(garde), perdus(&p)), ..Default::default() })
    }
    /// Doublons stricts, dans l'ordre de la conf. Le nom le plus cité d'abord.
    fn doublons(&self, s: Sorte, nb: &HashMap<Cle, usize>) -> Vec<Vec<String>> {
        let mut c: Carte<Vec<String>> = Carte::new();
        for k in self.vivantes(s) {
            if let Ok(v) = self.contenu(s, &k) {
                match c.get_mut(&v) {
                    Some(l) => l.push(k),
                    None => c.set(&v, vec![k]),
                }
            }
        }
        c.values().filter(|l| l.len() > 1).map(|l| {
            let mut l = l.clone();
            l.sort_by_key(|k| std::cmp::Reverse(nb.get(&(s.service(), k.clone())).copied().unwrap_or(0)));
            l
        }).collect()
    }
    fn fusionner_tout(&mut self, sortes: &[Sorte]) -> Fait {
        let (mut f, mut p) = (Fait::default(), vec![]);
        for s in [Sorte::Addr, Sorte::Svc, Sorte::Agrp, Sorte::Sgrp].into_iter().filter(|s| sortes.contains(s)) {
            // Des sous-groupes fusionnés peuvent rendre deux groupes égaux.
            loop {
                let nb = usages(&self.ir, |svc, k| self.canon(svc, k));
                let l = self.doublons(s, &nb);
                if l.is_empty() {
                    break;
                }
                for d in l {
                    f.change += d.len() - 1;
                    p.extend(self.unir(s, &d[0], &d[1..]));
                }
            }
        }
        f.msg = format!("{} nom(s) en trop fusionné(s).{}", f.change, perdus(&p));
        if self.ir.six.is_some() {
            f.msg += " Les objets et services cités en IPv6 sont laissés tels quels.";
        }
        f
    }

    /* ----- modifier une règle ----- */

    fn objets(&self, svc: bool, voulus: &[String], actuels: &[String], neufs: &mut Vec<Neuf>) -> Result<Vec<String>, Refus> {
        let quoi = if svc { "service" } else { "adresse" };
        if voulus.is_empty() {
            return Err(format!("{quoi} : liste vide, mettre « any » pour tout").into());
        }
        if voulus.iter().any(|n| n.trim().eq_ignore_ascii_case("any")) {
            return if voulus.len() == 1 { Ok(vec!["any".into()]) } else { Err(format!("{quoi} : « any » se met seul").into()) };
        }
        let mut o = vec![];
        for n in voulus {
            let n = n.as_str();
            let c = cite(n);
            if let Some(k) = actuels.iter().find(|k| self.nom(svc, &self.canon(svc, k)) == n) {
                o.push(k.clone());
                continue;
            }
            if n == "internet" && !svc && !self.ir.fgt && self.ir.source.is_empty() {
                o.push(n.into());
                continue;
            }
            if let Some((s, k)) = self.par_nom.get(&(svc, n.to_string())) {
                let mauvais = match s {
                    Sorte::Addr => self.ir.addr.get(k).is_some_and(Addr::bad),
                    Sorte::Svc => self.ir.svc.get(k).is_some_and(|x| x.why.is_some() || x.vide()),
                    _ => self.lisible(svc, k).is_err(),
                };
                if mauvais {
                    return Err(format!("« {c} » est illisible ou dynamique : il ne peut pas être ajouté à une règle").into());
                }
                self.sincere(*s, k, n)?;
                o.push(k.clone());
                continue;
            }
            let t = n.trim();
            let (base, valeur) = match (svc, adresse(t), port(t)) {
                (false, Some(v), _) => { let v = v?; (nom_adresse(v), Ok(v)) }
                (true, _, Some(a)) => { let a = a?; (a.nom(), Err(a)) }
                _ => return Err(format!("« {c} » : ni un objet de la conf, ni {} lisible", if svc { "un service" } else { "une adresse" }).into()),
            };
            o.push(self.reprendre(&valeur).unwrap_or_else(|| {
                if let Some(x) = neufs.iter().find(|x| x.1 == valeur) {
                    return x.0.1.clone();
                }
                let (mut nom, mut i) = (base.clone(), 2);
                let s = if svc { Sorte::Svc } else { Sorte::Addr };
                let libre = |n: &str| !self.six.contains(&(svc, n.to_lowercase())) && !self.par_nom.contains_key(&(svc, n.to_string())) && !self.perdus.contains(&(svc, n.to_string())) && self.pris.get(&self.place(s, "", n)).is_none_or(|l| l.is_empty())
                    && !if svc { self.ir.svc.has(n) || self.ir.sgrp.has(n) } else { self.ir.addr.has(n) || self.ir.agrp.has(n) };
                while !libre(&nom) {
                    nom = format!("{base}_{i}");
                    i += 1;
                }
                neufs.push(((svc, nom.clone()), valeur));
                nom
            }));
        }
        Ok(uniq(o))
    }
    /// Objet de la conf qui a déjà cette valeur. Celui de l'équipement en dernier.
    fn reprendre(&self, v: &Result<Iv, Atom>) -> Option<String> {
        match v {
            Ok(v) => {
                let l: Vec<String> = self.vivantes(Sorte::Addr).into_iter().filter(|k| self.ir.addr.get(k).is_some_and(|a| a.ip() == Some(*v) && !a.dynamique) && !self.doubles.contains(&(false, k.clone()))).collect();
                l.iter().find(|k| !reserve(k) && !self.ir.addr.get(k).is_some_and(|a| a.fw)).or(l.first()).cloned()
            }
            Err(a) => {
                let l: Vec<String> = self.vivantes(Sorte::Svc).into_iter().filter(|k| self.ir.svc.get(k).is_some_and(|s| s.why.is_none() && s.atoms.as_deref() == Some(&[*a])) && !self.doubles.contains(&(true, k.clone()))).collect();
                l.iter().find(|k| !self.ir.svc.get(k).is_some_and(|s| s.auto)).or(l.first()).cloned()
            }
        }
    }
    fn interfaces(&self, voulues: &[String], actuelles: &[String]) -> Result<Vec<String>, Refus> {
        if voulues.is_empty() || voulues.iter().any(|n| n.trim().eq_ignore_ascii_case("any")) {
            return if voulues.len() < 2 { Ok(vec![]) } else { Err("interface : « any » se met seul".into()) };
        }
        for n in voulues.iter().filter(|n| !actuelles.contains(n)) {
            let c = cite(n);
            match self.ir.ifaces.get(n) {
                None => return Err(format!("interface « {c} » absente de la conf").into()),
                Some(i) if i.dans_pont => return Err(format!("interface « {c} » : elle fait partie d'un pont, choisir le pont").into()),
                Some(_) if self.ir.est_ssl(n) => return Err(format!("interface « {c} » : le VPN SSL dépend des droits des utilisateurs").into()),
                _ => {}
            }
        }
        Ok(uniq(voulues.iter().cloned()))
    }
    fn regle(&mut self, id: &str, c: &Champs) -> Result<Fait, Refus> {
        let rangs: Vec<usize> = (0..self.ir.rules.len()).filter(|&k| self.ir.rules[k].id == id).collect();
        let Some(&k) = rangs.first() else {
            // Une règle qui ne vaut que pour IPv6 existe bien, mais pas ici.
            let seule = self.ir.six.iter().flat_map(|x| &x.rules).any(|r| r.base.id == id || r.id() == id);
            return Err(if seule { format!("la règle « {} » ne se retouche pas en IPv6", cite(id)).into() } else { absent(Sorte::Regle, id) });
        };
        let avant = &self.ir.rules[k];
        let mut r = avant.clone();
        let (mut neufs, mut champs): (Vec<Neuf>, Vec<&'static str>) = (vec![], vec![]);
        let memes = |a: &[String], b: &[String]| a.len() == b.len() && a.iter().all(|x| b.contains(x));
        // Un champ rendu tel quel n'est pas une modification.
        for (cle, v, x) in [("on", c.on, &mut r.on), ("pass", c.pass, &mut r.pass), ("log", c.log, &mut r.log)] {
            if let Some(v) = v.filter(|v| v != x) {
                *x = v;
                champs.push(cle);
            }
        }
        if let Some(n) = c.nom.as_ref().filter(|n| **n != r.name) {
            if !n.is_empty() {
                valide(Sorte::Regle, self.vers_fgt, &r.name, n)?;
                if self.nom_regle_pris(n, &rangs.iter().copied().collect()) {
                    return Err(format!("« {} » est déjà le nom d'une autre règle", cite(n)).into());
                }
            }
            r.name = n.clone();
            champs.push("name");
        }
        if let Some(t) = c.commentaire.as_ref().map(|t| clean(t)).filter(|t| *t != r.comment) {
            r.comment = t;
            champs.push("comment");
        }
        for (cle, v, l, neg) in [("src", &c.src, &mut r.src, &mut r.src_neg), ("dst", &c.dst, &mut r.dst, &mut r.dst_neg)] {
            if let Some(v) = v {
                let n = self.objets(false, v, l, &mut neufs)?;
                if !memes(&n, l) {
                    *neg &= n != ["any"];
                    *l = n;
                    champs.push(cle);
                }
            }
        }
        if let Some(v) = &c.svc {
            let n = self.objets(true, v, &r.svc, &mut neufs)?;
            if !memes(&n, &r.svc) {
                r.svc = n;
                champs.push("svc");
            }
        }
        for (cle, v, l) in [("sif", &c.sif, &mut r.sif), ("dif", &c.dif, &mut r.dif)] {
            if let Some(v) = v {
                let n = self.interfaces(v, l)?;
                if !memes(&n, l) {
                    *l = n;
                    champs.push(cle);
                }
            }
        }
        if champs.is_empty() {
            return Ok(Fait { msg: "Rien à changer : la règle a déjà ces valeurs.".into(), ..Default::default() });
        }
        if let Some((permis, pourquoi)) = self.verrous.de(&self.ir, k) {
            let non: Vec<String> = champs.iter().filter(|c| !permis.contains(c)).map(|c| mot(c).to_string()).collect();
            if !non.is_empty() {
                return Err(format!("{pourquoi} Champ(s) non modifiable(s) ici : {}", non.join(", ")).into());
            }
        }
        // Ces lectures donnent à chaque redirection ses propres règles, d'après les règles allumées.
        let decoupe = !self.ir.fgt && !self.ir.source.is_empty() && self.ir.nats.iter().any(|n| n.to_dst.is_some());
        if champs.contains(&"on") && r.on && decoupe && !self.touchees.get(&k).is_some_and(|t| t.contains(&"on")) {
            return Err("règle éteinte dans une conf qui a des redirections : la rallumer sur l'équipement d'origine, puis reprendre l'export".into());
        }
        // Tout est accepté : rien n'est encore écrit avant cette ligne.
        let mut msg = format!("Changé : {}.", champs.iter().map(|c| mot(c)).collect::<Vec<_>>().join(", "));
        for (f, neg, n) in [("src", r.src_neg, "source"), ("dst", r.dst_neg, "destination")] {
            if champs.contains(&f) && neg {
                msg += &format!(" La négation de la {n} est gardée : « tout sauf » ces objets.");
            }
        }
        let double = self.verrous.doubles.contains(&k);
        if double && (champs.contains(&"src") || champs.contains(&"dst")) {
            msg += " Partie IPv6 inchangée : seule la partie IPv4 de la règle change.";
        }
        let vieux = self.ir.refs(avant);
        for ((svc, n), v) in neufs {
            msg += &format!(" Objet créé : {n}.");
            match v {
                Ok((a, b)) => {
                    let fw = a == b && self.ir.ifaces.values().any(|i| i.ip.is_some_and(|x| x.0 == a));
                    self.ir.addr.set(&n, Addr { fw, ..Addr::new(&n, Genre::Ip(a, b), "") });
                }
                Err(a) => self.ir.svc.set(&n, Svc::new(&n, vec![a], "")),
            }
            let s = if svc { Sorte::Svc } else { Sorte::Addr };
            self.par_nom.insert((svc, n.clone()), (s, n.clone()));
            self.occuper(s, &n);
            self.crees.insert((svc, n));
        }
        // Les remarques sur un objet ou un service illisible se recalculent. Les autres restent.
        r.flags.retain(|f| f.sev != "manual" || !vieux.contains(&f.msg));
        self.ir.refs(&r).into_iter().for_each(|m| r.flag("manual", m));
        r.reset &= !r.pass;
        for &i in &rangs {
            let x = &mut self.ir.rules[i];
            if i == k {
                *x = r.clone();
            } else {
                (x.name, x.comment, x.log) = (r.name.clone(), r.comment.clone(), r.log);
            }
            x.flag("info", format!("Retouchée : {}.", champs.iter().map(|c| mot(c)).collect::<Vec<_>>().join(", ")));
            let t = self.touchees.entry(i).or_default();
            champs.iter().for_each(|c| if !t.contains(c) { t.push(c) });
        }
        self.suivre(k);
        if champs.contains(&"on") {
            self.ir.nats.iter_mut().filter(|n| n.regle == Some(k)).for_each(|n| n.on = r.on);
        }
        Ok(Fait { change: rangs.len(), msg, ..Default::default() })
    }

    /* ----- fin ----- */

    /// La conf avec ses nouveaux noms et sans ses doublons.
    fn poser(&self) -> Ir {
        let mut ir = self.ir.clone();
        if self.noms.is_empty() && self.vers.is_empty() {
            return ir;
        }
        let final_de = |svc: bool, n: &str| self.nom(svc, &self.canon(svc, n));
        citer(&mut ir, |svc, l| {
            let fondu = l.iter().any(|n| self.vers.contains_key(&(svc, n.clone())));
            l.iter_mut().for_each(|n| *n = final_de(svc, n));
            if fondu {
                *l = uniq(std::mem::take(l));
            }
        }, |svc, n| *n = final_de(svc, n));
        let vit = |svc: bool, k: &str| !self.vers.contains_key(&(svc, k.to_string()));
        fn refaire<V: Clone>(c: &Carte<V>, vit: impl Fn(&str) -> bool, nom: impl Fn(&str) -> String, mut pose: impl FnMut(&mut V, &str)) -> Carte<V> {
            let mut o = Carte::new();
            for (k, v) in c.iter().filter(|x| vit(x.0)) {
                let (n, mut v) = (nom(k), v.clone());
                pose(&mut v, &n);
                o.set(&n, v);
            }
            o
        }
        ir.addr = refaire(&ir.addr, |k| vit(false, k), |k| self.nom(false, k), |a, n| a.name = n.into());
        ir.agrp = refaire(&ir.agrp, |k| vit(false, k), |k| self.nom(false, k), |_, _| {});
        ir.svc = refaire(&ir.svc, |k| vit(true, k), |k| self.nom(true, k), |s, n| s.name = n.into());
        ir.sgrp = refaire(&ir.sgrp, |k| vit(true, k), |k| self.nom(true, k), |_, _| {});
        ir.macs = refaire(&ir.macs, |k| vit(false, k), |k| self.nom(false, k), |_, _| {});
        ir
    }
    fn jouer(&mut self, ops: &[Op], vdoms: &[String], choisi: &str, sans_noms: bool) -> Vec<Etat> {
        let mut o: Vec<Etat> = vec![];
        let mut i = 0;
        while i < ops.len() {
            let op = &ops[i];
            let etat = |i: usize, r: Result<Fait, Refus>| {
                let (etat, msg, change, absent) = match r {
                    Ok(f) if f.refus.is_empty() => ("ok", f.msg, f.change, false),
                    Ok(f) => {
                        let m = format!("{} Non changés : {}{}.", f.msg, premiers(&f.refus, 8), if f.refus.len() > 8 { format!(", et {} autre(s)", f.refus.len() - 8) } else { String::new() });
                        (if f.change > 0 { "partial" } else { "refused" }, m, f.change, f.absent)
                    }
                    Err(r) => ("refused", format!("Refusée : {}.", r.msg), 0, r.absent),
                };
                Etat { i, quoi: ops[i].dire(), etat, msg, change, absent, nommee: ops[i].vdom.is_some() }
            };
            if let Some(v) = op.vdom.as_ref().filter(|v| *v != choisi) {
                o.push(etat(i, if vdoms.contains(v) { Ok(Fait { msg: format!("Concerne le VDOM « {} ».", cite(v)), ..Default::default() }) } else { Err(format!("VDOM « {} » absent de la conf", cite(v)).into()) }));
                i += 1;
                continue;
            }
            let noms = matches!(op.quoi, Quoi::Fusionner { .. } | Quoi::FusionnerTout { .. } | Quoi::Renommer { .. } | Quoi::RenommerLot { .. });
            if sans_noms && noms {
                o.push(etat(i, Err("le résultat aurait changé le trafic".into())));
                i += 1;
                continue;
            }
            let r = match &op.quoi {
                Quoi::Renommer { sorte, de, vers } => {
                    let n = self.cycle(&ops[i..], *sorte);
                    let l: Vec<(Sorte, &str, &str)> = ops[i..i + n].iter().filter_map(|x| if let Quoi::Renommer { sorte, de, vers } = &x.quoi { Some((*sorte, de.as_str(), vers.as_str())) } else { None }).collect();
                    match self.renommer(&l) {
                        Ok(c) if n > 1 => {
                            o.extend(c.iter().enumerate().map(|(j, c)| etat(i + j, Ok(Fait { change: *c, msg: "Noms échangés.".into(), ..Default::default() }))));
                            i += n;
                            continue;
                        }
                        r => r.map(|c| Fait { change: c[0], msg: if de == vers { "Rien à changer : c'est déjà son nom.".into() } else { format!("« {} » s'appelle maintenant « {} ».", cite(de), cite(vers)) }, ..Default::default() }),
                    }
                }
                Quoi::RenommerLot { sortes, cherche, remplace, prefixe, suffixe, casse, seuls } => {
                    let nouveau = |n: &str| {
                        let m = if cherche.is_empty() { n.to_string() } else { n.replace(cherche.as_str(), remplace) };
                        let m = format!("{prefixe}{m}{suffixe}");
                        match casse { Casse::Gardee => m, Casse::Haut => m.to_uppercase(), Casse::Bas => m.to_lowercase() }
                    };
                    Ok(self.lot(sortes, nouveau, seuls.as_deref()))
                }
                Quoi::Fusionner { sorte, garde, retire } => self.fusionner(*sorte, garde, retire),
                Quoi::FusionnerTout { sortes } => Ok(self.fusionner_tout(sortes)),
                Quoi::Regle { id, champs } => self.regle(id, champs),
            };
            o.push(etat(i, r));
            i += 1;
        }
        o
    }
    /// Longueur d'un échange (A en B, B en A) qui commence ici. 1 : un simple changement de nom.
    fn cycle(&self, ops: &[Op], s: Sorte) -> usize {
        let meme = |x: Sorte| (x == Sorte::Regle) == (s == Sorte::Regle) && x.service() == s.service();
        let (mut de, mut vers): (HashSet<&str>, HashSet<&str>) = (HashSet::new(), HashSet::new());
        // Nombre de noms d'arrivée qui ne sont pas encore des noms de départ.
        let mut ouverts = 0;
        for (n, x) in ops.iter().enumerate() {
            let Quoi::Renommer { sorte, de: a, vers: b } = &x.quoi else { break };
            if !meme(*sorte) || x.vdom != ops[0].vdom || a == b || !de.insert(a) {
                break;
            }
            ouverts -= i32::from(vers.contains(a.as_str()));
            if !vers.insert(b) {
                break;
            }
            ouverts += i32::from(!de.contains(b.as_str()));
            if ouverts == 0 {
                return if de.len() == vers.len() { n + 1 } else { 1 };
            }
            // Le nom visé est libre : rien à attendre de la suite.
            let pris = if s == Sorte::Regle { !self.regles(b).is_empty() } else { self.par_nom.contains_key(&(s.service(), b.clone())) };
            if !pris {
                break;
            }
        }
        1
    }
}
fn perdus(l: &[String]) -> String {
    if l.is_empty() { String::new() } else { format!(" Commentaire différent non gardé : {}{}.", premiers(l, 8), if l.len() > 8 { "…" } else { "" }) }
}
fn mot(c: &str) -> &'static str {
    match c {
        "on" => "état",
        "pass" => "action",
        "log" => "journal",
        "name" => "nom",
        "comment" => "commentaire",
        "src" => "source",
        "dst" => "destination",
        "svc" => "service",
        "sif" => "interface d'entrée",
        _ => "interface de sortie",
    }
}

/// Chaque règle et chaque NAT visent-ils exactement les mêmes adresses et services ?
fn memes(a: &Ir, b: &Ir) -> bool {
    let (x, y) = (Resolveur::new(a), Resolveur::new(b));
    let cote = |r: &Resolveur, l: &[String], neg: bool| {
        let mut c = r.cote(l, neg);
        c.op.sort();
        (c.iv, c.op, c.all, c.ext, c.missing)
    };
    let svc = |r: &Resolveur, l: &[String]| r.svcs(l).map(|v| tri(&v));
    let un = |n: &Option<String>| n.iter().cloned().collect::<Vec<_>>();
    let face = |ir: &Ir, r: &Resolveur, z: &Regle| {
        let pool = z.to_src.as_ref().filter(|t| t.starts_with('@')).cloned();
        let src = if pool.is_some() { vec![] } else { un(&z.to_src) };
        ((cote(r, &z.src, z.src_neg), cote(r, &z.dst, z.dst_neg), svc(r, &z.svc), ir.svc_inconnu(&z.svc)), (cote(r, &src, false), cote(r, &un(&z.to_dst), false), svc(r, &un(&z.to_dst_port)), pool), (z.sif.clone(), z.dif.clone(), z.on, z.pass))
    };
    let lignes = |ir: &Ir, r: &Resolveur| ir.rules.iter().chain(&ir.nats).map(|z| face(ir, r, z)).collect::<Vec<_>>();
    lignes(a, &x) == lignes(b, &y)
}

/// Rejoue les opérations sur la conf lue. `vdoms` : ceux du fichier ; `choisi` : celui qui est converti.
pub fn appliquer(ir: &mut Ir, ops: &[Op], vers_fgt: bool, vdoms: &[String], choisi: &str) -> Bilan {
    if ops.is_empty() {
        return Bilan::default();
    }
    let avant = ir.clone();
    let mut m = Moteur::new(avant.clone(), vers_fgt);
    let mut etats = m.jouer(ops, vdoms, choisi, false);
    let mut apres = m.poser();
    if !memes(&m.ir, &apres) || !six::compare::memes(&avant, &apres) {
        m = Moteur::new(avant.clone(), vers_fgt);
        etats = m.jouer(ops, vdoms, choisi, true);
        apres = m.poser();
    }
    const TRAFIC: [&str; 7] = ["on", "pass", "src", "dst", "svc", "sif", "dif"];
    let touchees: BTreeMap<usize, Vec<&'static str>> = m.touchees.iter().map(|(k, l)| (*k, l.iter().copied().filter(|c| TRAFIC.contains(c)).collect::<Vec<_>>())).filter(|x| !x.1.is_empty()).collect();
    if apres.fgt && !touchees.is_empty() {
        crate::lit_fgt::refaire_exceptions(&mut apres, &touchees.keys().copied().collect());
    }
    for (k, l) in &touchees {
        let t = {
            let (r, x) = (Resolveur::new(&apres), &apres.rules[*k]);
            let si = |c: &str| l.contains(&c);
            Touche {
                on: si("on").then_some(x.on), pass: si("pass").then_some(x.pass),
                src: si("src").then(|| r.cote(&x.src, x.src_neg)), dst: si("dst").then(|| r.cote(&x.dst, x.dst_neg)),
                svc: si("svc").then(|| r.svcs(&x.svc).map(|v| v.to_vec())), sif: si("sif").then(|| x.sif.clone()), dif: si("dif").then(|| x.dif.clone()),
            }
        };
        let id = apres.rules[*k].id.clone();
        apres.touches.set(&id, t);
    }
    let mut points = vec![];
    // Garde-fou : rien ci-dessus ne doit toucher à la partie IPv6.
    if !six::compare::memes(&avant, &apres) {
        points.push(point("manual", "Retouches", format!("{RISQUE}une retouche a changé la partie IPv6 de la conf. Reprendre la conversion sans elle.")));
    }
    for (k, _) in touchees.iter().filter(|x| m.verrous.doubles.contains(x.0)) {
        points.push(point("verify", format!("Règle {}", apres.rules[*k].id), "Retouche : seule la partie IPv4 de cette règle change. Sa partie IPv6 garde sa source et sa destination d'origine."));
    }
    for e in etats.iter().filter(|e| e.etat != "ok") {
        points.push(point("manual", lieu(e.i), format!("{} : {}", e.quoi, e.msg)));
    }
    // Objet ou service illisible à l'origine : la comparaison des flux ne sait pas ce qu'il laissait passer.
    let mut flous: HashSet<usize> = HashSet::new();
    {
        let (ra, rb) = (Resolveur::new(&avant), Resolveur::new(&apres));
        for (k, l) in &touchees {
            let (x, y) = (&avant.rules[*k], &apres.rules[*k]);
            let adr = |r: &Regle, d: bool| { let (n, neg) = if d { (&r.dst, r.dst_neg) } else { (&r.src, r.src_neg) }; n.is_empty() || ra.cote(n, neg).missing };
            for c in l.iter().filter(|c| match **c { "src" => adr(x, false), "dst" => adr(x, true), "svc" => avant.svc_inconnu(&x.svc), _ => false }) {
                flous.insert(*k);
                let large = match *c { "src" => rb.cote(&y.src, y.src_neg).all, "dst" => rb.cote(&y.dst, y.dst_neg).all, _ => rb.svcs(&y.svc).is_none() };
                let m = format!("Retouche : {} illisible dans la conf lue, remplacé(e) par votre choix.", mot(c));
                let libre = y.pass && y.on && !y.vide;
                points.push(if large && y.pass { point("manual", format!("Règle {}", y.id), format!("{RISQUE}{m} C'est « any » : l'accès est plus large que l'original.")) } else if libre { point("manual", format!("Règle {}", y.id), format!("{RISQUE}{m} Rien ne permet de comparer les deux : l'accès est peut-être plus large que l'original.")) } else { point("verify", format!("Règle {}", y.id), format!("{m} Rien ne permet de comparer les deux.")) });
            }
        }
    }
    let flux = mesurer(&avant, &apres, &touchees.keys().copied().collect::<Vec<_>>(), &flous);
    let phrase = |v: &Vu| format!("{} ({} flux d'essai)", v.ex, v.n);
    for v in &flux.ouverts {
        points.push(point("manual", format!("Règle {}", v.regle), if v.montre {
            format!("{RISQUE}Retouche : accès ouvert. Bloqué dans la conf lue : {}.", phrase(v))
        } else {
            format!("{RISQUE}Retouche : accès peut-être ouvert. Le calcul ne démontre pas que cette modification n'ouvre rien ({}).", v.ex)
        }));
    }
    for v in &flux.fermes {
        points.push(point("verify", format!("Règle {}", v.regle), format!("Retouche : accès fermé. Permis dans la conf lue : {}.", phrase(v))));
    }
    for v in &flux.nat {
        points.push(point("verify", format!("Règle {}", v.regle), format!("Retouche : traduction d'adresse changée : {}.", phrase(v))));
    }
    for id in &flux.larges {
        points.push(point("verify", format!("Règle {id}"), "Retouche : règle plus large que dans la conf lue, ou blocage plus étroit, sans accès en plus : comparée à toutes les autres règles, elle n'ouvre rien."));
    }
    for (id, ex) in &flux.exclus {
        points.push(point("verify", format!("Règle {id}"), format!("Retouche : rien ne s'ouvre par les chemins que permet le routage lu. Un chemin qu'il exclut s'ouvre peut-être{} : interface rallumée, routage changé ou adresse usurpée.", ex.as_ref().map_or(String::new(), |e| format!(", comme {e}")))));
    }
    apres.issues.extend(points);
    *ir = apres;
    let mut renommes: Vec<(Sorte, String, String)> = vec![];
    for s in [Sorte::Addr, Sorte::Agrp, Sorte::Svc, Sorte::Sgrp] {
        renommes.extend(m.vivantes(s).into_iter().filter(|k| !m.crees.contains(&(s.service(), k.clone()))).map(|k| (s, m.nom(s.service(), &k), k)).filter(|x| x.1 != x.2).map(|(s, n, k)| (s, k, n)));
    }
    renommes.extend(m.regles_renommees.iter().map(|(k, n)| (Sorte::Regle, if n.is_empty() { m.ir.rules[*k].id.clone() } else { n.clone() }, m.ir.rules[*k].name.clone())).filter(|x| x.1 != x.2));
    let fusions = m.fusions.iter().map(|(s, k, d)| (*s, m.nom(s.service(), k), d.clone())).collect();
    Bilan { ops: etats, renommes, fusions, flux }
}

/// Après l'écriture : un nom voulu que la cible n'a pas pu garder est signalé.
pub(crate) fn relire(b: &Bilan, ir: &Ir, conf: &str, vers_fgt: bool, garder: bool) -> Vec<Point> {
    if b.renommes.is_empty() {
        return vec![];
    }
    let mut vus: HashSet<(bool, String)> = HashSet::new();
    for l in conf.lines().map(str::trim) {
        if vers_fgt {
            if let Some(n) = l.strip_prefix("edit \"").or(l.strip_prefix("set name \"")).and_then(|x| x.strip_suffix('"')) {
                vus.insert((l.starts_with("set"), n.replace("\\\"", "\"").replace("\\\\", "\\")));
            }
        } else if let Some(n) = l.split(" rulename=\"").nth(1).and_then(|x| x.split('"').next()) {
            vus.insert((true, n.into()));
        } else if let Some(n) = l.split(" name=").nth(1).and_then(|x| x.split(' ').next()) {
            vus.insert((false, n.into()));
        }
    }
    let (a, s) = utilises(ir, garder);
    let sert = |x: Sorte, n: &str| x == Sorte::Regle || if x.service() { s.has(n) } else { a.has(n) };
    let l: Vec<String> = b.renommes.iter().filter(|(x, _, n)| sert(*x, n) && !vus.contains(&(*x == Sorte::Regle, n.clone()))).map(|x| x.2.clone()).collect();
    if l.is_empty() {
        return vec![];
    }
    vec![point("info", "Retouches", format!("Noms absents de la conf écrite, car la cible range ces objets autrement (un seul objet par port sur Stormshield, par exemple) : {}{}.", premiers(&l, 12), if l.len() > 12 { "…" } else { "" }))]
}

/* ---------- pour l'interface ---------- */

/// `objects`, `rules` et `duplicates` de la conf lue et retouchée.
pub(crate) fn inventaire(lu: &Ir, vers_fgt: bool) -> [(&'static str, J); 3] {
    let t = |s: &str| J::T(s.into());
    let noms = |l: &[String]| J::L(l.iter().map(|x| J::T(x.clone())).collect());
    let nb = usages(lu, |_, k| k.to_string());
    let m = Moteur::new(lu.clone(), vers_fgt);
    let combien = |s: Sorte, k: &str| nb.get(&(s.service(), k.to_string())).copied().unwrap_or(0);
    let mut objets = vec![];
    let mut ajoute = |s: Sorte, k: &str, valeur: String, auto: bool, membres: &[String]| {
        let n = combien(s, k);
        if !auto || n > 0 {
            objets.push(J::O(vec![("kind", t(s.cle())), ("name", t(k)), ("value", J::T(valeur)), ("uses", J::N(n as f64)), ("auto", J::B(auto)), ("members", noms(membres))]));
        }
    };
    let taille = |g: &Groupe| format!("{} membre(s)", g.members.len());
    lu.addr.iter().for_each(|(k, a)| ajoute(Sorte::Addr, k, texte_addr(a), a.fw || reserve(k), &[]));
    lu.agrp.iter().for_each(|(k, g)| ajoute(Sorte::Agrp, k, taille(g), reserve(k), &g.members));
    lu.svc.iter().for_each(|(k, s)| ajoute(Sorte::Svc, k, texte_svc(s), s.auto || reserve(k), &[]));
    lu.sgrp.iter().for_each(|(k, g)| ajoute(Sorte::Sgrp, k, taille(g), reserve(k), &g.members));
    let v = Verrous::new(lu);
    let regles = lu.rules.iter().enumerate().map(|(k, r)| J::O(vec![
        ("id", t(&r.id)), ("name", t(&r.name)), ("on", J::B(r.on)), ("pass", J::B(r.pass)), ("log", J::B(r.log)), ("src", noms(&r.src)), ("dst", noms(&r.dst)), ("svc", noms(&r.svc)), ("sif", noms(&r.sif)), ("dif", noms(&r.dif)),
        ("srcNeg", J::B(r.src_neg)), ("dstNeg", J::B(r.dst_neg)), ("comment", t(&r.comment)), ("edited", J::B(r.flags.iter().any(|f| f.msg.starts_with("Retouchée : ")))), ("locked", t(v.de(lu, k).map_or("", |x| x.1))),
        // Champs de `set` encore permis, quand la règle est verrouillée en partie.
        ("free", J::L(v.de(lu, k).map_or(&[][..], |x| x.0).iter().map(|c| t(c)).collect())),
    ])).collect();
    let mut doubles = vec![];
    for s in [Sorte::Addr, Sorte::Agrp, Sorte::Svc, Sorte::Sgrp] {
        for l in m.doublons(s, &nb) {
            let k = &l[0];
            let valeur = match s {
                Sorte::Addr => lu.addr.get(k).map_or(String::new(), texte_addr),
                Sorte::Svc => lu.svc.get(k).map_or(String::new(), texte_svc),
                Sorte::Agrp => lu.agrp.get(k).map_or(String::new(), |g| premiers(&g.members, 8)),
                _ => lu.sgrp.get(k).map_or(String::new(), |g| premiers(&g.members, 8)),
            };
            doubles.push(J::O(vec![("kind", t(s.cle())), ("value", J::T(valeur)), ("names", noms(&l)), ("keep", t(k))]));
        }
    }
    [("objects", J::L(objets)), ("rules", J::L(regles)), ("duplicates", J::L(doubles))]
}

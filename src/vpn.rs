//! Tunnels IPsec site à site : modèle commun, jugement et écriture.
//!
//! Trois règles : une clé n'est jamais recopiée ; chaque valeur est écrite, même quand elle
//! vaut le défaut de la source, car les défauts des deux équipements diffèrent ; un réglage sans
//! équivalent n'est jamais remplacé par un plus faible, le tunnel sort désactivé ou non créé.

use crate::modele::*;
use crate::outils::*;
use std::collections::HashSet;

/// Proposition de phase 1. `auth` est vide pour un chiffrement authentifié (GCM).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PropIke {
    pub enc: String,
    pub auth: String,
    pub prf: String,
    pub dh: i64,
}
/// Couple de réseaux échangés (phase 2).
#[derive(Clone, Debug, Default)]
pub struct Lien {
    pub nom: String,
    pub local: Vec<Iv>,
    pub distant: Vec<Iv>,
    /// Réseaux du distant que la conf lue garde hors du tunnel (`peer=none`).
    pub hors: Vec<Iv>,
    pub proto: i64,
    /// Ports local et distant ; 0 : tous.
    pub ports: (i64, i64),
    /// Chiffrement et intégrité, dans l'ordre de préférence.
    pub props: Vec<(String, String)>,
    /// Groupes PFS ; vide : pas de PFS.
    pub pfs: Vec<i64>,
    pub vie: i64,
    pub antirejeu: bool,
    /// Tunnel monté sans attendre de trafic.
    pub permanent: bool,
    pub on: bool,
}
impl Lien {
    /// Réseaux distants réellement envoyés dans le tunnel.
    pub fn portes(&self) -> Vec<Iv> {
        if self.hors.is_empty() { merge(&self.distant) } else { inter(&self.distant, &invert(&merge(&self.hors))) }
    }
}
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Dpd {
    Passif,
    Lent,
    #[default]
    Rapide,
    /// Nombre d'essais et délai en secondes, donnés par la conf lue.
    Precis(i64, i64),
}
/// Tunnel routé : l'interface porte une adresse, et les routes choisissent ce qui y passe.
#[derive(Clone, Debug, Default)]
pub struct Routee {
    /// Adresse locale, adresse de l'autre côté et longueur du masque, si elles sont lues.
    pub adresse: Option<(i64, i64, i64)>,
    /// Réseaux distants négociés en phase 2. Ceux de `Lien::distant` viennent des routes.
    pub negocie: Vec<Iv>,
}
#[derive(Clone, Debug, Default)]
pub struct Tunnel {
    pub nom: String,
    /// Interface de sortie, nom source ; vide si inconnue.
    pub ifc: String,
    pub local_gw: Option<i64>,
    pub passerelle: Option<i64>,
    /// Correspondant désigné par un nom DNS.
    pub dns: String,
    pub ike: i64,
    pub agressif: bool,
    pub certificat: bool,
    pub id_local: String,
    pub id_distant: String,
    pub dpd: Dpd,
    pub natt_force: bool,
    pub reauth: bool,
    pub props: Vec<PropIke>,
    pub vie: i64,
    pub liens: Vec<Lien>,
    /// Tunnel routé : réseaux que les routes lues y envoient, écrits tels quels. `None` : les réseaux échangés font les routes.
    pub routes: Option<Vec<(i64, i64)>>,
    /// Interface du tunnel arrêtée dans la conf lue.
    pub arret: bool,
    /// Présent pour un tunnel routé, absent pour un tunnel par politique.
    pub routee: Option<Routee>,
    /// Une phase 2 active n'a pas pu être reprise : le tunnel est à régler, même s'il ne lui en reste aucune.
    pub ampute: bool,
    pub comment: String,
    pub flags: Vec<Marque>,
    /// Raisons qui empêchent d'écrire le tunnel.
    pub refus: Vec<String>,
}
impl Tunnel {
    pub fn flag(&mut self, sev: &'static str, msg: impl Into<String>) {
        marque(&mut self.flags, sev, msg);
    }
    pub fn refuse(&mut self, msg: impl Into<String>) {
        let m = msg.into();
        if !self.refus.contains(&m) {
            self.refus.push(m);
        }
    }
    pub fn off(&self) -> bool {
        !self.refus.is_empty() || manuel(&self.flags)
    }
    pub fn actif(&self) -> bool {
        !self.arret && self.liens.iter().any(|l| l.on)
    }
    /// Rien ne passera par ce tunnel une fois la conversion importée.
    pub fn coupe(&self) -> bool {
        self.off() || !self.actif()
    }
    /// Réseaux distants (ou locaux) que le tunnel peut transporter.
    pub fn reseaux(&self, distant: bool) -> Vec<Iv> {
        merge(&self.liens.iter().filter(|l| l.on).flat_map(|l| if distant { &l.distant } else { &l.local }).copied().collect::<Vec<_>>())
    }
}
impl Tunnel {
    /// Les routes seules choisissent ce tunnel, jamais ses réseaux de phase 2.
    pub fn par_route(&self) -> bool {
        self.routes.is_some() || self.routee.is_some()
    }
    /// Ce tunnel reçoit-il tout ce qu'aucune autre route ne prend ?
    pub fn par_defaut(&self) -> bool {
        self.routes.as_ref().map_or(self.routee.is_some() && self.portes() == [TOUT], |l| l.contains(&(0, 0)))
    }
    /// Réseaux distants réellement envoyés dans le tunnel, exceptions déduites.
    pub fn portes(&self) -> Vec<Iv> {
        merge(&self.liens.iter().filter(|l| l.on).flat_map(Lien::portes).collect::<Vec<_>>())
    }
    /// Préfixes que ses routes lui envoient, sans la route par défaut. Ceux d'un tunnel routé restent tels
    /// qu'écrits : fondus dans un plus large, ils perdraient contre une route de longueur intermédiaire.
    pub fn prefixes(&self) -> Vec<(i64, i64)> {
        let l = if self.routee.is_some() { self.liens.iter().filter(|l| l.on).flat_map(|l| l.distant.clone()).collect() } else { self.portes() };
        let mut o: Vec<(i64, i64)> = l.into_iter().filter(|v| *v != TOUT).flat_map(reseaux).collect();
        let mut vus = HashSet::new();
        o.retain(|x| vus.insert(*x));
        o
    }
}
/// Fonctions attendues sur `Ir` par les règles.
impl Ir {
    pub fn tunnel(&self, n: &str) -> Option<&Tunnel> {
        self.tunnels.iter().find(|t| t.nom == n)
    }
    /// Déclare l'interface du tunnel, visible dans les règles et le tableau des interfaces.
    pub fn ajouter_tunnel(&mut self, mut t: Tunnel) {
        let pris = |ir: &Ir, n: &str| ir.tunnel(n).is_some() || ir.ifaces.get(n).is_some_and(|i| !ir.fgt && i.genre != TypeIf::Inconnu);
        let (base, mut k) = (t.nom.clone(), 1);
        while pris(self, &t.nom) {
            t.nom = if k == 1 { format!("vpn_{base}") } else { format!("vpn_{base}_{k}") };
            k += 1;
        }
        let mut i = self.ifaces.get(&t.nom).cloned().unwrap_or_default();
        i.name = t.nom.clone();
        i.genre = TypeIf::Tunnel;
        i.wan = false;
        if i.off {
            t.arret = true;
            t.flag("info", "Tunnel arrêté dans la conf lue : écrit arrêté.");
        }
        if i.ip.is_some_and(|x| x.0 != 0) {
            t.flag("verify", "Adresse IP de l'interface du tunnel non reprise : elle sert au routage dynamique ou à la supervision.");
        }
        i.ip = None;
        self.ifaces.set(&t.nom, i);
        self.tunnels.push(t);
    }
}

pub fn inter(a: &[Iv], b: &[Iv]) -> Vec<Iv> {
    if a.is_empty() || b.is_empty() {
        return vec![];
    }
    invert(&merge(&[invert(a), invert(b)].concat()))
}
/// Plages d'un objet ou d'un groupe, sans fusionner les réseaux voisins : chaque membre est
/// négocié séparément. Vide si un membre n'a pas d'adresse fixe.
pub fn plages(ir: &Ir, n: &str) -> Vec<Iv> {
    fn rec(ir: &Ir, n: &str, vus: &mut HashSet<String>, o: &mut Vec<Iv>) -> bool {
        if ["any", "all", "all_v4"].iter().any(|x| n.eq_ignore_ascii_case(x)) {
            o.push(TOUT);
            return true;
        }
        if let Some(g) = ir.agrp.get(n) {
            return !vus.insert(n.into()) || g.members.iter().all(|m| rec(ir, m, vus, o));
        }
        match ir.addr.get(n).and_then(Addr::ip) {
            Some(v) => {
                if !o.contains(&v) {
                    o.push(v);
                }
                true
            }
            None => false,
        }
    }
    let mut o = vec![];
    if rec(ir, n, &mut HashSet::new(), &mut o) { o } else { vec![] }
}
/// Réseaux CIDR qui composent exactement un intervalle.
pub fn reseaux(v: Iv) -> Vec<(i64, i64)> {
    let (mut a, b, mut o) = (v.0, v.1, vec![]);
    while a <= b {
        let l = (0..=32).find(|&l| net_start(a, l) == a && a + taille(l) - 1 <= b).unwrap_or(32);
        o.push((a, l));
        a += taille(l);
    }
    o
}
fn plage(v: Iv) -> String {
    match span_len(v.0, v.1) {
        Some(32) => n2ip(v.0),
        Some(l) => format!("{}/{l}", n2ip(v.0)),
        None => format!("{}-{}", n2ip(v.0), n2ip(v.1)),
    }
}
const TOUT: Iv = (0, MAX);
/// Au-delà, un tunnel n'est plus site à site mais une erreur de groupe : ne pas écrire des milliers de lignes.
const MAX_COUPLES: usize = 256;

/// Nom d'un réglage inconnu, s'il a bien la forme d'un mot-clé. Sur une ligne abîmée, ce peut être un secret égaré.
pub(crate) fn nom_de_reglage(k: &str) -> String {
    let forme = |m: &str| {
        let chiffres = m.split(|c: char| !c.is_ascii_digit()).filter(|x| !x.is_empty()).count();
        m.len() <= 24 && m.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) && chiffres < 2 && !(chiffres > 0 && (m.len() > 12 || crate::masque_listes::cle_tres_secrete(m)))
    };
    let ok = k.len() <= 50 && k.starts_with(|c: char| c.is_ascii_lowercase()) && k.split(['-', '_']).all(forme);
    if ok { k.into() } else { "réglage illisible".into() }
}
/// Réglages présents dans la conf lue que personne n'interprète.
pub fn non_lus<'a>(l: impl Iterator<Item = (&'a String, String)>, connus: &[&str]) -> Vec<String> {
    let mut o: Vec<String> = l.filter(|(k, v)| {
        !connus.contains(&k.as_str()) && !["", "0", "disable", "none", "auto", "any", "never", "0.0.0.0", "::", "0.0.0.0 0.0.0.0", "::/0"].contains(&v.trim().to_lowercase().as_str())
    }).map(|(k, _)| nom_de_reglage(k)).collect();
    o.sort();
    o.dedup();
    o
}

/// Réseaux que les routes FortiGate envoient vraiment dans ce tunnel. Sans aucune route lue
/// (routage dynamique, par exemple), tout son distant.
pub fn routes_par(ir: &Ir, t: &Tunnel) -> Vec<Iv> {
    routes_de(ir, t, &t.reseaux(true))
}
/// Réseaux des tunnels actifs dont aucune route n'a été lue : peut-être appris par routage dynamique.
pub fn sans_route_lue(ir: &Ir) -> Vec<Iv> {
    merge(&ir.tunnels.iter().filter(|t| !t.coupe() && routes_vers(ir, t).is_empty()).flat_map(|t| t.portes()).collect::<Vec<_>>())
}
fn routes_vers(ir: &Ir, t: &Tunnel) -> Vec<Iv> {
    ir.routes_lues().filter(|r| r.on && !r.blackhole && ir.route_if(r).as_deref() == Some(t.nom.as_str())).map(|r| (r.net, r.net + taille(r.len) - 1)).collect()
}
fn routes_de(ir: &Ir, t: &Tunnel, distant: &[Iv]) -> Vec<Iv> {
    let l = routes_vers(ir, t);
    let l = if l.is_empty() { distant.to_vec() } else { inter(distant, &l) };
    let exc = exceptions_de(ir, t, distant);
    if exc.is_empty() { l } else { inter(&l, &invert(&exc)) }
}

/// Réseaux compris dans le distant d'un tunnel FortiGate mais que ses routes envoient ailleurs.
/// Stormshield consulte la politique IPsec avant les routes : ils doivent en être exclus.
pub fn exceptions(ir: &Ir, t: &Tunnel) -> Vec<Iv> {
    exceptions_de(ir, t, &t.reseaux(true))
}
/// Réseaux joints par un tunnel, actif ou à rallumer : une route « blackhole » Stormshield les couperait.
pub fn a_ne_pas_couper(ir: &Ir) -> Vec<Iv> {
    merge(&ir.tunnels.iter().filter(|t| !t.arret).flat_map(|t| {
        let (vers, distant) = (merge(&routes_vers(ir, t)), t.reseaux(true));
        let tout = distant.is_empty() || distant == [TOUT];
        match (vers.is_empty(), tout) {
            (_, true) if vers.is_empty() || crate::routage::apprend_par(ir, &t.nom) => [vers, crate::routage::appris(ir, &t.nom)].concat(),
            (true, false) => distant,
            (_, true) => vers,
            (false, false) => inter(&vers, &distant),
        }
    }).collect::<Vec<_>>())
}
/// Réseaux qu'aucun tunnel actif ne porte plus sur Stormshield : à y bloquer, pour que rien ne parte en clair.
pub fn a_bloquer(ir: &Ir) -> Vec<Iv> {
    let actifs: Vec<Iv> = ir.tunnels.iter().filter(|t| !t.coupe()).flat_map(|t| routes_par(ir, t)).collect();
    let mut o = vec![];
    for t in ir.tunnels.iter().filter(|t| t.coupe() && !t.arret) {
        let (mut vers, lus) = (merge(&routes_vers(ir, t)), t.reseaux(true));
        // Une route vers le seul voisin BGP ne dit pas ce que ce voisin annonce.
        if crate::routage::apprend_par(ir, &t.nom) && (lus.is_empty() || lus == [TOUT]) {
            vers = merge(&[vers, crate::routage::appris(ir, &t.nom)].concat());
            let exc = exceptions_de(ir, t, &vers);
            o.extend(if vers.is_empty() || vers == [TOUT] { vec![] } else if exc.is_empty() { vers } else { inter(&vers, &invert(&exc)) });
            continue;
        }
        if vers.is_empty() {
            vers = crate::routage::appris(ir, &t.nom);
        }
        // Phase 2 illisible ou « tout » : les routes disent ce qui passait par ce tunnel.
        let l = if lus.is_empty() || lus == [TOUT] { vers } else { lus };
        if !l.is_empty() && l != [TOUT] {
            o.extend(routes_de(ir, t, &l));
        }
    }
    if actifs.is_empty() { merge(&o) } else { inter(&o, &invert(&merge(&actifs))) }
}
/// Tunnels coupés dont les réseaux, appris par routage dynamique, ne sont pas connus d'avance :
/// rien ne peut les bloquer par leur adresse, et la route par défaut les enverrait en clair.
#[derive(Default)]
pub struct Fuites {
    pub tunnels: Vec<String>,
    /// Règles qui menaient à ces tunnels et en même temps à une autre interface : à fermer.
    pub fermer: HashSet<usize>,
    /// Règles vers Internet seul, laissées ouvertes : elles laisseraient sortir ce trafic.
    pub restent: Vec<usize>,
}
pub fn fuites(ir: &Ir) -> Fuites {
    let l: Vec<&Tunnel> = ir.tunnels.iter().filter(|t| {
        let lus = t.reseaux(true);
        t.coupe() && !t.arret && (lus.is_empty() || lus == [TOUT]) && crate::routage::inconnus(ir, &t.nom)
    }).collect();
    let mut o = Fuites { tunnels: l.iter().map(|t| t.nom.clone()).collect(), ..Default::default() };
    if l.is_empty() {
        return o;
    }
    let connus = ir.ifaces.values().filter(|i| i.genre != TypeIf::Tunnel).flat_map(|i| i.ip.iter().chain(&i.secondaires).copied()).chain(ir.routes.iter().filter(|r| r.on && r.len > 0).map(|r| (r.net, r.len)));
    let connus: Vec<Iv> = connus.map(|(a, n)| (net_start(a, n), net_start(a, n) + taille(n) - 1)).chain(a_bloquer(ir)).collect();
    let inconnu = invert(&merge(&connus));
    let locaux = merge(&l.iter().flat_map(|t| { let v = t.reseaux(false); if v.is_empty() { vec![TOUT] } else { v } }).collect::<Vec<_>>());
    let r = Resolveur::new(ir);
    let touche = |c: Cote, v: &[Iv]| !c.op.is_empty() || !inter(&c.iv, v).is_empty();
    for (k, x) in ir.rules.iter().enumerate().filter(|(_, x)| x.on && x.pass && !x.vide) {
        // Ce qui arrive d'un tunnel ou d'Internet n'est pas du trafic interne qui part en clair.
        if !x.sif.is_empty() && x.sif.iter().all(|i| ir.tunnel(i).is_some() || ir.est_wan(i)) {
            continue;
        }
        if !touche(r.cote(&x.src, x.src_neg), &locaux) || !touche(r.cote(&x.dst, x.dst_neg), &inconnu) {
            continue;
        }
        if x.dif.is_empty() || x.dif.iter().any(|i| o.tunnels.contains(i)) {
            o.fermer.insert(k);
        } else if x.dif.iter().any(|i| ir.est_wan(i)) {
            o.restent.push(k);
        }
    }
    o
}
fn exceptions_de(ir: &Ir, t: &Tunnel, distant: &[Iv]) -> Vec<Iv> {
    let mut table: Vec<(i64, i64, bool)> = ir.ifaces.values().flat_map(|i| i.ip.into_iter().chain(i.secondaires.iter().copied())).map(|(a, l)| (net_start(a, l), l, false)).collect();
    table.extend(ir.routes_lues().filter(|r| r.on && !r.blackhole && r.len > 0).map(|r| (r.net, r.len, ir.route_if(r).is_some_and(|i| ir.tunnel(&i).is_some()))));
    // Un autre tunnel sans route lue (routage dynamique) garde ses réseaux.
    for u in ir.tunnels.iter().filter(|u| u.nom != t.nom && !u.coupe() && routes_vers(ir, u).is_empty()) {
        table.extend(u.liens.iter().filter(|l| l.on).flat_map(|l| l.distant.iter().flat_map(|v| reseaux(*v))).map(|(a, l)| (a, l, true)));
    }
    // À préfixe égal, un réseau raccordé ou une route hors tunnel ne prime pas : tri stable, tunnel d'abord.
    table.sort_by_key(|x| (-x.1, !x.2));
    let (mut vus, mut o): (Vec<Iv>, Vec<Iv>) = (vec![], vec![]);
    for (a, l, tunnel) in table {
        let v = (a, a + taille(l) - 1);
        let dedans = inter(distant, &[v]);
        if dedans.is_empty() || dedans == distant {
            continue;
        }
        if !tunnel {
            o.extend(if vus.is_empty() { dedans.clone() } else { inter(&dedans, &invert(&vus)) });
        }
        vus.extend(dedans);
    }
    merge(&o)
}

/// Plus grand produit A × B, dans l'ordre, qui n'ajoute aucune combinaison absente de la source.
pub(crate) fn produit<A: Clone + PartialEq, B: Clone + PartialEq>(l: &[(A, B)]) -> (Vec<A>, Vec<B>) {
    let (mut a, mut b): (Vec<A>, Vec<B>) = (vec![], vec![]);
    for (x, y) in l {
        let (mut a2, mut b2) = (a.clone(), b.clone());
        if !a2.contains(x) {
            a2.push(x.clone());
        }
        if !b2.contains(y) {
            b2.push(y.clone());
        }
        if a2.iter().all(|i| b2.iter().all(|j| l.iter().any(|(p, q)| p == i && q == j))) {
            (a, b) = (a2, b2);
        }
    }
    (a, b)
}

fn enc_connu(e: &str, fgt: bool) -> bool {
    ["des", "3des", "aes128", "aes192", "aes256", "aes128gcm", "aes256gcm"].contains(&e) || (fgt && e == "chacha20poly1305") || (!fgt && ["aes128ctr", "aes192ctr", "aes256ctr", "aes192gcm"].contains(&e))
}
fn auth_connue(a: &str) -> bool {
    ["md5", "sha1", "sha256", "sha384", "sha512"].contains(&a)
}
fn gcm(e: &str) -> bool {
    e.ends_with("gcm") || e == "chacha20poly1305"
}
const DH: [i64; 13] = [1, 2, 5, 14, 15, 16, 17, 18, 19, 20, 21, 28, 0];
fn dh_connu(d: i64, fgt: bool) -> bool {
    d > 0 && (DH.contains(&d) || (fgt && [27, 29, 30, 31, 32].contains(&d)))
}
/// Trop faible pour être remis en service sans décision.
fn interdit(e: &str, a: &str, dh: i64) -> bool {
    e == "des" || a == "md5" || dh == 1
}
fn faible(e: &str, a: &str, dh: i64) -> bool {
    e == "3des" || a == "sha1" || dh == 2 || dh == 5
}
fn nom_prop(e: &str, a: &str, dh: i64) -> String {
    format!("{e}{}{a}{}", if a.is_empty() { "" } else { "-" }, if dh > 0 { format!(" (DH {dh})") } else { String::new() })
}

/// Décide, pour l'équipement cible, ce qui peut être écrit.
pub fn juger(ir: &mut Ir, fgt: bool) {
    let raccordes: Vec<(String, Iv)> = ir.ifaces.values().filter_map(|i| i.ip.map(|(a, l)| (i.name.clone(), (net_start(a, l), net_start(a, l) + taille(l) - 1)))).collect();
    let mut noms: HashSet<String> = ir.ifaces.values().filter(|i| i.genre != TypeIf::Tunnel).map(|i| ir.map_if(&i.name).to_lowercase()).collect();
    let cibles: Vec<String> = ir.tunnels.iter().map(|t| ir.map_if(&t.nom)).collect();
    for (t, cible) in ir.tunnels.iter_mut().zip(cibles) {
        if fgt && !crate::ecrit_ifs::nom_libre(&cible, true) {
            t.refuse(format!("nom cible « {cible} » refusé par l'équipement (15 caractères au plus)"));
        } else if fgt && !noms.insert(cible.to_lowercase()) {
            t.refuse(format!("nom cible « {cible} » déjà pris"));
        }
        if t.ifc.is_empty() {
            t.refuse("interface de sortie inconnue : cocher WAN sur la bonne interface, puis convertir à nouveau");
        }
        if t.passerelle.is_none() && (t.dns.is_empty() || !fgt) {
            t.refuse(if t.dns.is_empty() { "correspondant sans adresse fixe (postes nomades ou site à adresse dynamique)".to_string() } else { format!("correspondant désigné par le nom DNS « {} » : créer d'abord l'objet et le correspondant", t.dns) });
        }
        for v in [&t.id_local, &t.id_distant] {
            if v.chars().count() > 200 || clean(v) != *v {
                t.flags.push(Marque { sev: "manual", msg: "Identité IKE trop longue ou avec des caractères spéciaux : elle serait modifiée. La saisir à la main.".into() });
            }
        }
        if t.liens.iter().filter(|l| l.on).map(|l| l.local.len().saturating_mul(l.distant.len())).fold(0usize, usize::saturating_add) > MAX_COUPLES {
            t.refuse(format!("plus de {MAX_COUPLES} couples de réseaux : regrouper les réseaux avant de convertir"));
            t.liens.iter_mut().for_each(|l| {
                l.local = merge(&l.local);
                l.distant = merge(&l.distant);
            });
        }
        if t.routes.is_none() && t.actif() && t.liens.iter().filter(|l| l.on).all(|l| l.local != [TOUT] && l.distant != [TOUT]) && [false, true].iter().any(|&d| t.reseaux(d) == [TOUT]) {
            t.flag("manual", "Les réseaux de ce tunnel, mis ensemble, couvrent toutes les adresses : il capterait tout le trafic. Préciser les réseaux avant de l'activer.");
        }
        if fgt {
            let l: Vec<String> = raccordes.iter().filter(|(_, v)| t.reseaux(true).iter().any(|d| d.0 <= v.0 && d.1 >= v.1 && *d != TOUT)).map(|x| x.0.clone()).collect();
            if !l.is_empty() {
                t.flag("verify", format!("Les réseaux distants englobent ceux de : {}. Sur FortiGate, ces réseaux raccordés restent joints en direct.", premiers(&l, 6)));
            }
        }
        if t.ike == 1 {
            t.flag("verify", "IKEv1 : protocole ancien, repris tel quel. Passer les deux côtés en IKEv2 si possible.");
            if t.agressif && !t.certificat {
                t.flag("manual", "Mode agressif avec clé partagée : la clé peut être attaquée hors ligne.");
            }
        }
        if t.certificat {
            t.flag("manual", "Authentification par certificat : importer le certificat et l'autorité sur la cible, puis les choisir dans le tunnel.");
        }

        // Phase 1
        let (mut gardees, mut faibles, mut absentes) = (vec![], vec![], vec![]);
        for p in std::mem::take(&mut t.props) {
            let n = nom_prop(&p.enc, &p.auth, p.dh);
            let prf_ok = auth_connue(&p.prf) && (gcm(&p.enc) || !fgt || t.ike == 1 || p.prf == p.auth);
            // GCM n'est défini en phase 1 que pour IKEv2.
            if !enc_connu(&p.enc, fgt) || (t.ike == 1 && gcm(&p.enc)) || !(gcm(&p.enc) || auth_connue(&p.auth)) || !prf_ok || !dh_connu(p.dh, fgt) {
                absentes.push(n);
            } else if interdit(&p.enc, if p.auth.is_empty() { &p.prf } else { &p.auth }, p.dh) {
                faibles.push((n, p));
            } else {
                gardees.push(p);
            }
        }
        if gardees.is_empty() && !faibles.is_empty() {
            t.flag("manual", format!("Chiffrement cassé, à changer des deux côtés avant de l'activer : {}.", premiers(&faibles.iter().map(|x| x.0.clone()).collect::<Vec<_>>(), 4)));
            gardees = faibles.into_iter().map(|x| x.1).collect();
        } else {
            absentes.extend(faibles.into_iter().map(|x| x.0));
        }
        if fgt {
            let (a, b) = produit(&gardees.iter().map(|p| ((p.enc.clone(), p.auth.clone(), p.prf.clone()), p.dh)).collect::<Vec<_>>());
            gardees.retain(|p| {
                let ok = a.contains(&(p.enc.clone(), p.auth.clone(), p.prf.clone())) && b.contains(&p.dh);
                if !ok {
                    absentes.push(nom_prop(&p.enc, &p.auth, p.dh));
                }
                ok
            });
        }
        if gardees.is_empty() {
            t.refuse(if absentes.is_empty() { "propositions de phase 1 absentes de la conf lue".to_string() } else { format!("aucune proposition de phase 1 n'a d'équivalent ({})", premiers(&absentes, 4)) });
        } else if !absentes.is_empty() {
            t.flag("verify", format!("Phase 1 : propositions non reprises : {}. Vérifier que l'autre côté accepte une des propositions gardées.", premiers(&absentes, 6)));
        }
        if gardees.iter().any(|p| faible(&p.enc, if p.auth.is_empty() { &p.prf } else { &p.auth }, p.dh)) {
            t.flag("verify", "Phase 1 : algorithme ou groupe DH ancien (3DES, SHA-1, DH 2 ou 5), repris tel quel.");
        }
        t.props = gardees;

        // Phase 2
        let mut liens = std::mem::take(&mut t.liens);
        if liens.is_empty() {
            t.refuse("aucun réseau à échanger (phase 2) dans la conf lue");
        }
        for l in liens.iter_mut().filter(|l| l.on) {
            if l.local.is_empty() || l.distant.is_empty() {
                t.refuse(format!("phase 2 « {} » : réseaux illisibles ou objet absent", l.nom));
            }
            if fgt && t.routes.is_some() {
                // Les routes et les règles limitent déjà ce qui entre dans un tunnel routé.
                if l.local == [TOUT] && l.distant == [TOUT] {
                    t.flag("info", format!("Phase 2 « {} » : 0.0.0.0/0 des deux côtés, comme à l'origine. Ses routes et les règles limitent le trafic.", l.nom));
                }
            } else if (t.routee.is_none() && merge(&l.local) == [TOUT]) || merge(&l.distant) == [TOUT] {
                t.flag("manual", if fgt {
                    format!("Phase 2 « {} » : « tous les réseaux » d'un côté au moins. Préciser les réseaux, ou régler les routes à la main, avant de l'activer.", l.nom)
                } else {
                    format!("Phase 2 « {} » : tunnel routé (0.0.0.0/0). Écrit tel quel côté Stormshield, il capterait tout le trafic. Choisir les réseaux avec l'autre côté, ou monter une interface de tunnel.", l.nom)
                });
            }
            if ![0, 1, 6, 17, 47].contains(&l.proto) {
                t.refuse(format!("phase 2 « {} » limitée au protocole {}, sans équivalent", l.nom, l.proto));
            }
            let (mut ok, mut casses, mut perdues) = (vec![], vec![], vec![]);
            for (e, a) in std::mem::take(&mut l.props) {
                let n = nom_prop(&e, &a, 0);
                if !enc_connu(&e, fgt) || !(gcm(&e) || auth_connue(&a)) {
                    perdues.push(n);
                } else if interdit(&e, &a, 0) {
                    casses.push((n, (e, a)));
                } else {
                    ok.push((e, a));
                }
            }
            if ok.is_empty() && !casses.is_empty() {
                t.flag("manual", format!("Chiffrement cassé, à changer des deux côtés avant de l'activer : {}.", premiers(&casses.iter().map(|x| x.0.clone()).collect::<Vec<_>>(), 4)));
                ok = casses.into_iter().map(|x| x.1).collect();
            } else {
                perdues.extend(casses.into_iter().map(|x| x.0));
            }
            if !fgt {
                let (a, b) = produit(&ok.iter().filter(|p| !gcm(&p.0)).cloned().collect::<Vec<_>>());
                ok.retain(|p| {
                    let garde = gcm(&p.0) || (a.contains(&p.0) && b.contains(&p.1));
                    if !garde {
                        perdues.push(nom_prop(&p.0, &p.1, 0));
                    }
                    garde
                });
            }
            if ok.is_empty() {
                t.refuse(format!("phase 2 « {} » : aucune proposition n'a d'équivalent{}", l.nom, if perdues.is_empty() { String::new() } else { format!(" ({})", premiers(&perdues, 4)) }));
            } else if !perdues.is_empty() {
                t.flag("verify", format!("Phase 2 « {} » : propositions non reprises : {}. Vérifier que l'autre côté accepte une des propositions gardées.", l.nom, premiers(&perdues, 6)));
            }
            if ok.iter().any(|p| faible(&p.0, &p.1, 0)) || l.pfs.iter().any(|d| faible("", "", *d)) {
                t.flag("verify", format!("Phase 2 « {} » : algorithme ou groupe DH ancien, repris tel quel.", l.nom));
            }
            l.props = ok;
            if l.pfs.is_empty() {
                t.flag("verify", format!("Phase 2 « {} » : pas de PFS dans la conf lue, donc pas de PFS sur la cible. L'activer des deux côtés si possible.", l.nom));
            } else {
                let avant = l.pfs.clone();
                l.pfs.retain(|&d| dh_connu(d, fgt) && d != 1);
                if l.pfs.is_empty() {
                    // Surtout ne pas laisser croire à une absence de PFS.
                    t.refuse(format!("phase 2 « {} » : groupe PFS {} sans équivalent ou cassé", l.nom, avant.iter().map(i64::to_string).collect::<Vec<_>>().join(", ")));
                    l.pfs = avant;
                } else if !fgt && avant.len() > 1 {
                    l.pfs.truncate(1);
                    t.flag("verify", format!("Phase 2 « {} » : un seul groupe PFS possible, DH {} gardé.", l.nom, l.pfs[0]));
                } else if l.pfs.len() < avant.len() {
                    t.flag("verify", format!("Phase 2 « {} » : certains groupes PFS n'ont pas d'équivalent.", l.nom));
                }
            }
            if !(120..=172_800).contains(&l.vie) {
                t.refuse(format!("phase 2 « {} » : durée de vie de {} s hors limites", l.nom, l.vie));
            }
            if !l.antirejeu {
                t.flag("verify", format!("Phase 2 « {} » : protection anti-rejeu désactivée dans la conf lue, et gardée ainsi.", l.nom));
            }
        }
        if !(120..=172_800).contains(&t.vie) {
            t.refuse(format!("durée de vie de phase 1 de {} s hors limites", t.vie));
        }
        t.liens = liens;
    }
    // Deux tunnels vers les mêmes réseaux : seul le premier recevrait le trafic.
    {
        // Phase 2 par phase 2 : un tunnel peut porter un réseau commun parmi d'autres.
        type Couples = Vec<(Vec<Iv>, Vec<Iv>)>;
        let vus: Vec<(String, Couples)> = ir.tunnels.iter().filter(|t| t.refus.is_empty() && !(fgt && t.routes.is_some()) && !t.reseaux(false).contains(&TOUT) && !t.reseaux(true).contains(&TOUT)).map(|t| (t.nom.clone(), t.liens.iter().filter(|l| l.on).map(|l| (l.local.clone(), [l.portes(), if l.hors.is_empty() { l.distant.clone() } else { vec![] }].concat())).collect())).collect();
        for (k, (_, c)) in vus.iter().enumerate() {
            let double = |c2: &Couples| c.iter().any(|(l, d)| c2.iter().any(|(l2, d2)| (fgt || !inter(l, l2).is_empty()) && d.iter().any(|x| d2.contains(x))));
            if let Some((autre, _)) = vus[..k].iter().find(|x| double(&x.1)) {
                let m = if fgt {
                    format!("Mêmes réseaux distants que le tunnel « {autre} ». FortiGate choisit le tunnel par la route, pas par la source : ajouter des routes par politique (policy routes) avant de l'activer.")
                } else {
                    format!("Mêmes réseaux que le tunnel « {autre} » : côté Stormshield, seule la première ligne qui correspond est utilisée (tunnel de secours à refaire).")
                };
                let n = vus[k].0.clone();
                ir.tunnels.iter_mut().filter(|t| t.nom == n).for_each(|t| t.flag("manual", m.clone()));
            }
        }
    }
    // Une règle qui nomme un tunnel non créé n'a plus d'interface valable.
    if fgt {
        let perdus: Vec<String> = ir.tunnels.iter().filter(|t| !t.refus.is_empty()).map(|t| t.nom.clone()).collect();
        for r in ir.rules.iter_mut().chain(ir.nats.iter_mut()) {
            for source in [true, false] {
                let l = if source { &mut r.sif } else { &mut r.dif };
                let n = l.len();
                l.retain(|i| !perdus.contains(i));
                if n > 0 && l.is_empty() {
                    r.flag("manual", "Règle liée à un tunnel IPsec qui n'a pas pu être créé.");
                    r.vider();
                } else if l.len() < n {
                    r.flag("verify", "Un tunnel IPsec de cette règle n'a pas pu être créé : elle ne couvre que ses autres interfaces.");
                }
            }
        }
    }
}

/// Devenir de chaque tunnel, dans le même tableau que les règles.
fn trace(t: &Tunnel, vers: String) -> Trace {
    let mut flags = t.flags.clone();
    for m in t.refus.iter().rev() {
        flags.insert(0, Marque { sev: "manual", msg: format!("Tunnel non créé : {m}.") });
    }
    let l = |d: bool| premiers(&t.reseaux(d).into_iter().map(plage).collect::<Vec<_>>(), 3);
    Trace {
        de: format!("VPN {}", t.nom), nom: if t.dns.is_empty() { t.passerelle.map_or(String::new(), n2ip) } else { t.dns.clone() }, on: t.actif() || (t.ampute && !t.arret),
        vers: if t.refus.is_empty() { vers } else { "Non créé".into() }, flags, off: t.off(), pass: true, effet: "Flux coupé", flux: format!("{} ↔ {}", l(false), l(true)),
    }
}
fn q(s: &str) -> String {
    format!("\"{}\"", clean(s).replace('\\', "\\\\").replace('"', "\\\""))
}
fn cle_a_saisir(points: &mut Vec<Point>, l: &[String], ou: &str) {
    if !l.is_empty() {
        points.push(point("manual", "Clés des tunnels", format!("Aucune clé n'est recopiée. Saisir celle de chaque tunnel à la fin de la ligne {ou}, avant d'importer : {}. Sans clé, l'équipement refuse le tunnel.", l.join(", "))));
    }
}

fn hachage(a: &str) -> i64 {
    a.strip_prefix("sha").and_then(num).unwrap_or(0)
}

pub fn fortigate(ir: &Ir, points: &mut Vec<Point>) -> (Fichier, Vec<Trace>) {
    let [mut p1, mut bas, mut p2, mut routes, mut cles]: [Vec<String>; 5] = Default::default();
    let mut traces = vec![];
    let mut noms = Nommeur::new(35, false);
    let mut nets: HashSet<(i64, i64)> = HashSet::new();
    for t in &ir.tunnels {
        let n = ir.map_if(&t.nom);
        let mut suivi = t.clone();
        if t.refus.is_empty() {
            p1.push(format!("    edit {}", q(&n)));
            let mut set = |s: String| p1.push(format!("        set {s}"));
            match t.passerelle {
                Some(_) => set("type static".into()),
                None => set("type ddns".into()),
            }
            set(format!("interface {}", q(&ir.map_if(&t.ifc))));
            set(format!("ike-version {}", t.ike));
            if t.ike == 1 {
                set(format!("mode {}", if t.agressif { "aggressive" } else { "main" }));
            }
            if let Some(g) = t.local_gw {
                set(format!("local-gw {}", n2ip(g)));
            }
            match t.passerelle {
                Some(g) => set(format!("remote-gw {}", n2ip(g))),
                None => set(format!("remotegw-ddns {}", q(&t.dns))),
            }
            if t.id_distant.is_empty() {
                set("peertype any".into());
                suivi.flag("info", "Identité du correspondant non vérifiée (aucune dans la conf lue) : son adresse et la clé l'authentifient.");
            } else {
                set("peertype one".into());
                set(format!("peerid {}", q(&t.id_distant)));
            }
            if !t.id_local.is_empty() {
                set(format!("localid-type {}", if ip2n(&t.id_local).is_some() { "address" } else if t.id_local.contains('=') { "asn1dn" } else if t.id_local.contains('@') { "user-fqdn" } else { "fqdn" }));
                set(format!("localid {}", q(&t.id_local)));
            }
            let props = uniq(t.props.iter().map(|p| if gcm(&p.enc) { format!("{}-prf{}", p.enc, p.prf) } else { format!("{}-{}", p.enc, p.auth) }));
            set(format!("proposal {}", props.join(" ")));
            set(format!("dhgrp {}", uniq(t.props.iter().map(|p| p.dh.to_string())).join(" ")));
            set(format!("keylife {}", t.vie));
            if t.ike == 2 {
                set(format!("reauth {}", if t.reauth { "enable" } else { "disable" }));
            }
            match t.dpd {
                Dpd::Passif => set("dpd disable".into()),
                Dpd::Lent => ["dpd on-idle", "dpd-retrycount 5", "dpd-retryinterval 10"].iter().for_each(|s| set(s.to_string())),
                Dpd::Rapide => ["dpd on-idle", "dpd-retrycount 3", "dpd-retryinterval 5"].iter().for_each(|s| set(s.to_string())),
                Dpd::Precis(n, d) => ["dpd on-idle".to_string(), format!("dpd-retrycount {n}"), format!("dpd-retryinterval {d}")].into_iter().for_each(&mut set),
            }
            set(format!("nattraversal {}", if t.natt_force { "forced" } else { "enable" }));
            if !clean(&t.comment).is_empty() {
                set(format!("comments {}", q(&tronque(&clean(&t.comment), 200))));
            }
            if t.certificat {
                set("authmethod signature".into());
                set("certificate ".into());
            } else {
                set("authmethod psk".into());
                set("psksecret ".into());
                cles.push(n.clone());
            }
            p1.push("    next".into());
            let adresse = t.routee.as_ref().and_then(|r| r.adresse);
            if t.off() || !t.actif() || adresse.is_some() {
                bas.push(format!("    edit {}", q(&n)));
                if let Some((a, b, m)) = adresse {
                    bas.extend([format!("        set ip {} 255.255.255.255", n2ip(a)), format!("        set remote-ip {} {}", n2ip(b), n2ip(len2mask(m)))]);
                }
                bas.extend([format!("        set status {}", if t.off() || !t.actif() { "down" } else { "up" }), "    next".into()]);
            }
            let mut k = 0;
            for l in t.liens.iter().filter(|l| l.on) {
                for a in &l.local {
                    for b in t.routee.as_ref().map_or(&l.distant, |r| &r.negocie) {
                        k += 1;
                        p2.push(format!("    edit {}", q(&noms.get(&format!("{n}:{k}"), &format!("{n}_p2_{k}")))));
                        let mut set = |s: String| p2.push(format!("        set {s}"));
                        set(format!("phase1name {}", q(&n)));
                        set(format!("proposal {}", uniq(l.props.iter().map(|(e, a)| if gcm(e) { e.clone() } else { format!("{e}-{a}") })).join(" ")));
                        if l.pfs.is_empty() {
                            set("pfs disable".into());
                        } else {
                            set("pfs enable".into());
                            set(format!("dhgrp {}", l.pfs.iter().map(i64::to_string).collect::<Vec<_>>().join(" ")));
                        }
                        set("keylife-type seconds".into());
                        set(format!("keylifeseconds {}", l.vie));
                        set(format!("replay {}", if l.antirejeu { "enable" } else { "disable" }));
                        set(format!("auto-negotiate {}", if l.permanent { "enable" } else { "disable" }));
                        set(format!("protocol {}", l.proto));
                        for (c, p) in [("src", l.ports.0), ("dst", l.ports.1)].iter().filter(|x| x.1 != 0) {
                            set(format!("{c}-port {p}"));
                        }
                        for (c, v) in [("src", *a), ("dst", *b)] {
                            match span_len(v.0, v.1) {
                                Some(m) => {
                                    set(format!("{c}-addr-type subnet"));
                                    set(format!("{c}-subnet {} {}", n2ip(v.0), n2ip(len2mask(m))));
                                }
                                None => {
                                    set(format!("{c}-addr-type range"));
                                    set(format!("{c}-start-ip {}", n2ip(v.0)));
                                    set(format!("{c}-end-ip {}", n2ip(v.1)));
                                }
                            }
                        }
                        p2.push("    next".into());
                    }
                }
            }
            if t.routee.is_none() && t.reseaux(true).len() * t.reseaux(false).len() > 1 {
                suivi.flag("info", "Une phase 2 est écrite par couple de réseaux.");
            }
        }
        // Un tunnel non créé garde ses routes « blackhole » : ses flux ne doivent pas partir en clair.
        if let Some(l) = &t.routes {
            // Tunnel routé : ses routes, même arrêté, pour que la table dise la même chose qu'à l'origine.
            for &(a, m) in l {
                let dst = format!("        set dst {} {}", n2ip(a), n2ip(len2mask(m)));
                if t.refus.is_empty() {
                    routes.extend(["    edit 0".into(), dst.clone(), format!("        set device {}", q(&n)), "        set distance 5".into(), "    next".into()]);
                }
                if nets.insert((a, m)) {
                    routes.extend(["    edit 0".into(), dst, "        set blackhole enable".into(), "        set distance 254".into(), "    next".into()]);
                }
            }
        } else if t.actif() {
            let mut cibles = t.prefixes();
            // Une route plus précise l'emporterait sur le tunnel, alors que Stormshield consulte l'IPsec d'abord.
            // Un tunnel routé suit la table de routage : là, elle doit l'emporter.
            let precises: Vec<&Route> = ir.routes.iter().filter(|r| t.routee.is_none() && r.on && r.len > 0 && cibles.iter().any(|&(a, m)| r.len >= m && net_start(r.net, m) == a)).collect();
            for r in precises {
                let suite = if t.off() { "une politique placée en tête bloque ces réseaux tant que le tunnel n'est pas actif." } else { "celle du tunnel est écrite prioritaire (distance 5), comme sur Stormshield. À confirmer." };
                suivi.flag("verify", format!("Une route existe vers {}/{}{}, dans les réseaux du tunnel : {suite}", n2ip(r.net), r.len, if r.ifc.is_empty() { String::new() } else { format!(" par {}", ir.map_if(&r.ifc)) }));
                if !cibles.contains(&(r.net, r.len)) {
                    cibles.push((r.net, r.len));
                }
            }
            for (a, m) in cibles {
                let dst = format!("        set dst {} {}", n2ip(a), n2ip(len2mask(m)));
                if t.refus.is_empty() {
                    routes.extend(["    edit 0".into(), dst.clone(), format!("        set device {}", q(&n)), "        set distance 5".into(), "    next".into()]);
                }
                if nets.insert((a, m)) {
                    routes.extend(["    edit 0".into(), dst, "        set blackhole enable".into(), "        set distance 254".into(), "    next".into()]);
                }
            }
        }
        traces.push(trace(&suivi, format!("Tunnel {n}")));
    }
    let mut o = vec![];
    for (titre, l) in [("vpn ipsec phase1-interface", p1), ("system interface", bas), ("vpn ipsec phase2-interface", p2), ("router static", routes)] {
        if !l.is_empty() {
            o.push(format!("config {titre}"));
            o.extend(l);
            o.extend(["end".into(), String::new()]);
        }
    }
    cle_a_saisir(points, &cles, "« set psksecret »");
    if !cles.is_empty() {
        points.push(point("verify", "Tunnels IPsec", "Importer ce fichier après les interfaces, et avant les routes et les règles. Il ajoute les routes vers les réseaux distants."));
    }
    (Fichier { id: "vpn", nom: "fortigate-vpn.conf", label: "VPN IPsec", texte: o.join("\n") }, traces)
}

fn enc_sns(e: &str) -> String {
    let t = |s: &str| e.strip_prefix("aes").and_then(|x| x.strip_suffix(s)).filter(|x| chiffres(x)).map(str::to_string);
    match e {
        "des" => "des/64".into(),
        "3des" => "3des".into(),
        _ => t("gcm").map(|n| format!("aes_gcm_16/{n}")).or_else(|| t("ctr").map(|n| format!("aes_ctr/{n}"))).or_else(|| t("").map(|n| format!("aes/{n}"))).unwrap_or_default(),
    }
}
fn auth_sns(a: &str, phase2: bool) -> String {
    match (a, phase2) {
        ("md5", _) => "md5".into(),
        ("sha1", false) => "sha1".into(),
        (_, true) => format!("hmac_{a}"),
        _ => format!("sha2_{}", hachage(a)),
    }
}

pub fn stormshield(ir: &Ir, slot: i64, points: &mut Vec<Point>) -> (Fichier, Vec<Trace>) {
    let [mut objets, mut profils, mut pairs, mut cles]: [Vec<String>; 4] = Default::default();
    let mut lignes: Vec<(i64, String)> = vec![];
    let mut traces = vec![];
    let fuites = fuites(ir);
    let (mut noms, mut vus) = (Nommeur::new(24, true), HashSet::new());
    let mut objet = |v: Iv| {
        let ip = |x: i64| n2ip(x).replace('.', "_");
        let n = match span_len(v.0, v.1) {
            Some(0) => return "all".to_string(),
            Some(32) => format!("VPN_{}", ip(v.0)),
            Some(l) => format!("VPN_{}_{l}", ip(v.0)),
            None => format!("VPN_{}-{}", ip(v.0), ip(v.1)),
        };
        if vus.insert(n.clone()) {
            objets.push(match span_len(v.0, v.1) {
                Some(32) => format!("CONFIG OBJECT HOST NEW name={n} ip={} resolve=static", n2ip(v.0)),
                Some(l) => format!("CONFIG OBJECT NETWORK NEW name={n} ip={} mask={}", n2ip(v.0), n2ip(len2mask(l))),
                None => format!("CONFIG OBJECT HOST NEW name={n} begin={} end={}", n2ip(v.0), n2ip(v.1)),
            });
        }
        n
    };
    let mut hors: Vec<String> = vec![];
    for t in &ir.tunnels {
        let n = noms.get(&t.nom, &ir.map_if(&t.nom));
        let mut suivi = t.clone();
        if let (true, Some(g)) = (t.refus.is_empty(), t.passerelle) {
            for (k, p) in t.props.iter().enumerate() {
                let auth = auth_sns(if p.auth.is_empty() { &p.prf } else { &p.auth }, false);
                let prf = if t.ike == 2 { format!(" prf={}", p.prf.to_uppercase()) } else { String::new() };
                profils.push(if k == 0 {
                    format!("CONFIG IPSEC PROFILE PHASE1 NEW name=P1_{n} defaultdh={} lifetime={} enc={} auth={auth} dh={}{prf}", p.dh, t.vie, enc_sns(&p.enc), p.dh)
                } else {
                    format!("CONFIG IPSEC PROFILE PHASE1 PROPOSALS ADD name=P1_{n} enc={} auth={auth} dh={}{prf}", enc_sns(&p.enc), p.dh)
                });
            }
            let src = t.local_gw.map_or_else(|| format!("Firewall_{}", crate::ecrit_ifs::nom_sur(&ir.map_if(&t.ifc))), |x| objet((x, x)));
            let mut s = format!("CONFIG IPSEC PEER NEW name={n} dst={} src={src} conf=P1_{n} ikeversion={} dpd_mode={} method={} natt={}", objet((g, g)), t.ike,
                match t.dpd { Dpd::Passif => "passive", Dpd::Lent => "low", Dpd::Rapide | Dpd::Precis(..) => "high" }, if t.certificat { "pki" } else { "psk" }, if t.natt_force { "force" } else { "auto" });
            if t.ike == 1 {
                s += if t.agressif { " mode=aggressive" } else { " mode=main" };
            } else {
                s += &format!(" reauth={}", u8::from(t.reauth));
            }
            for (k, v) in [("identifier", &t.id_local), ("peeridentifier", &t.id_distant)] {
                if !v.is_empty() {
                    s += &format!(" {k}={}", texte(v));
                }
            }
            if !clean(&t.comment).is_empty() {
                s += &format!(" comment={}", texte(&t.comment));
            }
            if t.certificat {
                s += " cert=";
            } else {
                s += " psk=";
                cles.push(n.clone());
            }
            pairs.push(s);
            let mut faits: Vec<String> = vec![];
            let mut nb = 0;
            let exc = exceptions(ir, t);
            let sans_route = inter(&t.reseaux(true), &invert(&merge(&[routes_par(ir, t), exc.clone()].concat())));
            if !sans_route.is_empty() {
                suivi.flag("verify", format!("Réseaux distants sans route vers ce tunnel sur FortiGate : {}. Sur Stormshield le tunnel les capterait ; les règles sont limitées aux réseaux routés.", premiers(&sans_route.iter().map(|v| plage(*v)).collect::<Vec<_>>(), 4)));
            }
            if !exc.is_empty() {
                suivi.flag("verify", format!("Réseaux compris dans le distant mais joints par un autre chemin : {}. Des lignes d'exception (peer=none) les gardent hors du tunnel.", premiers(&exc.iter().map(|v| plage(*v)).collect::<Vec<_>>(), 6)));
                if !t.coupe() {
                    for a in t.reseaux(false) {
                        for &(b, m) in exc.iter().flat_map(|v| reseaux(*v)).collect::<Vec<_>>().iter() {
                            let l = format!("CONFIG IPSEC POLICY GATEWAY ADD slot={slot} state=on local={} remote={} peer=none comment=\"Hors tunnel {n}\"", objet(a), objet((b, b + taille(m) - 1)));
                            if !hors.contains(&l) {
                                hors.push(l);
                            }
                        }
                    }
                }
            }
            for l in t.liens.iter().filter(|l| l.on) {
                let auth = uniq(l.props.iter().filter(|p| !gcm(&p.0)).map(|p| auth_sns(&p.1, true)));
                let auth = if auth.is_empty() { "hmac_sha256".to_string() } else { auth.join(",") };
                let corps = format!("enc={} auth={auth}{} lifetime={}{}", uniq(l.props.iter().map(|p| enc_sns(&p.0))).join(","), l.pfs.first().map_or(String::new(), |d| format!(" pfs={d}")), l.vie, if l.antirejeu { "" } else { " replaywsize=0" });
                let k = faits.iter().position(|c| *c == corps).unwrap_or_else(|| {
                    faits.push(corps.clone());
                    profils.push(format!("CONFIG IPSEC PROFILE PHASE2 NEW name=P2_{n}_{} {corps}", faits.len()));
                    faits.len() - 1
                }) + 1;
                for a in &l.local {
                    for b in &l.distant {
                        nb += 1;
                        let proto = match l.proto { 1 => " proto=icmp", 6 => " proto=tcp", 17 => " proto=udp", 47 => " proto=gre", _ => " proto=any" };
                        lignes.push((b.1 - b.0, format!("CONFIG IPSEC POLICY GATEWAY ADD slot={slot} state={} local={} remote={} peer={n} conf=P2_{n}_{k}{proto} keepalive={} comment={}",
                            if t.coupe() { "off" } else { "on" }, objet(*a), objet(*b), if l.permanent { 30 } else { 0 }, texte(&format!("{}FGT {}", if t.off() { "[A VERIFIER] " } else { "" }, l.nom)))));
                    }
                }
            }
            if nb > 1 {
                suivi.flag("info", format!("{nb} lignes de politique IPsec, une par couple de réseaux."));
            }
        }
        let mut x = trace(&suivi, format!("Correspondant {n}"));
        if fuites.tunnels.contains(&t.nom) && !fuites.restent.is_empty() {
            x.effet = "Trafic en clair possible";
        }
        traces.push(x);
    }
    let mut o = objets;
    if !pairs.is_empty() {
        o.push("CONFIG OBJECT ACTIVATE".into());
        // La première ligne qui correspond gagne : exceptions, puis du plus précis au plus large.
        lignes.sort_by_key(|x| x.0);
        o.extend([profils, pairs, hors, lignes.into_iter().map(|x| x.1).collect()].concat());
        o.extend(["CONFIG IPSEC ACTIVATE".into(), String::new()]);
        points.push(point("verify", "Tunnels IPsec", format!("Écrits dans la politique VPN n° {slot}, qu'elle soit vide ou non : la choisir vide, puis l'activer dans l'interface Stormshield. Vérifier les noms d'algorithmes après l'import : la documentation publique n'en donne pas la liste complète pour la ligne de commande.")));
        points.push(point("verify", "Tunnels IPsec", "Vérifier que les règles de NAT de sortie ne s'appliquent pas au trafic qui part dans les tunnels."));
    }
    cle_a_saisir(points, &cles, "CONFIG IPSEC PEER NEW (« psk= »)");
    (Fichier { id: "vpn", nom: "stormshield-vpn.txt", label: "VPN IPsec", texte: o.join("\n") }, traces)
}
fn texte(s: &str) -> String {
    format!("\"{}\"", tronque(&clean(s).replace('"', "'"), 200))
}

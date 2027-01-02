//! Écriture de la partie IPv6 pour un FortiGate, et noms des objets IPv6 pour les deux cibles.

use super::*;
use crate::ecrit_fgt::{bloc, cites, commentaire, condition, def_svc, q};
use crate::outils::tronque;

/// Première branche de FortiOS où une politique porte les deux familles. Avant, rien n'est écrit en IPv6.
pub const DEPUIS: (u32, u32) = (6, 4);
/// Objet provisoire : une adresse du réseau de rebut (RFC 6666), que rien n'utilise.
pub(super) const PLACE_6: &str = "A_COMPLETER_v6";
pub(super) const REBUT: u128 = 0x0100 << 112 | 1;

/* ---------- objets, pour les deux cibles ---------- */

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Forme {
    Iv(Iv6),
    Fqdn(String),
}
pub(super) struct Objet {
    pub nom: String,
    pub forme: Forme,
    pub comment: String,
}
/// Source ou destination prête à écrire.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Bout {
    pub tout: bool,
    pub noms: Vec<String>,
    /// Intervalles à ajouter aux noms.
    pub plages: Vec<Iv6>,
    /// Tout sauf cela.
    pub nie: bool,
    /// « internet », sans réseau interne connu pour le définir.
    pub internet: bool,
    /// Ne vise rien, avec la raison.
    pub rien: Option<&'static str>,
    /// Nom des objets créés pour `plages`.
    pub base: String,
}
/// Objets IPv6 écrits, avec leur nom sur la cible.
pub(super) struct Objets<'a> {
    pub ir: &'a Ir,
    pub six: &'a Ir6,
    pub res: Resolveur6<'a>,
    sns: bool,
    pub na: &'a mut Nommeur,
    faits: HashMap<String, Option<String>>,
    ensembles: Vec<(Vec<Iv6>, String)>,
    tout: Option<String>,
    place: bool,
    pub objets: Vec<Objet>,
    /// Nom, membres, commentaire. Un sous-groupe vient avant le groupe qui le contient.
    pub groupes: Vec<(String, Vec<String>, String)>,
    pub points: Vec<Point>,
    pub renommes: Vec<(String, String)>,
}
impl<'a> Objets<'a> {
    pub fn new(ir: &'a Ir, six: &'a Ir6, sns: bool, na: &'a mut Nommeur) -> Self {
        Objets { ir, six, res: Resolveur6::new(ir, six), sns, na, faits: HashMap::new(), ensembles: vec![], tout: None, place: false, objets: vec![], groupes: vec![], points: vec![], renommes: vec![] }
    }
    fn groupe(&self, n: &str) -> Option<&'a Groupe> {
        // Le même ordre que pour la résolution des noms.
        self.six.agrp.get(n).or_else(|| self.ir.agrp.get(n).filter(|_| !self.six.addr.has(n)))
    }
    /// Éléments d'un nom, groupes ouverts.
    pub fn feuilles(&self, n: &str) -> Vec<String> {
        fn rec(x: &Objets, n: &str, vus: &mut HashSet<String>, o: &mut Vec<String>) {
            match x.groupe(n) {
                Some(g) => {
                    if vus.insert(n.into()) {
                        g.members.iter().for_each(|m| rec(x, m, vus, o));
                    }
                }
                None => o.push(n.into()),
            }
        }
        let mut o = vec![];
        rec(self, n, &mut HashSet::new(), &mut o);
        o
    }
    fn dns(&self, n: &str) -> Option<&'a str> {
        match (self.six.addr.get(n).map(|o| &o.genre), self.ir.addr.get(n).map(|o| &o.genre)) {
            (Some(Genre6::Fqdn(f)), _) | (None, Some(Genre::Fqdn(f))) => Some(f),
            _ => None,
        }
    }
    /// Un nom déjà pris par un objet IPv4 reçoit « _v6 » : la base d'objets d'un Stormshield est commune aux deux familles.
    fn nom(&mut self, n: &str) -> String {
        let pris = self.ir.agrp.has(n) || self.ir.addr.get(n).is_some_and(|o| !o.bad());
        let voulu = if pris { format!("{}_v6", tronque(n, if self.sns { 57 } else { 76 })) } else { n.to_string() };
        let o = self.na.get(&format!("\u{6}{n}"), &voulu);
        if o != n {
            self.renommes.push((n.into(), o.clone()));
        }
        o
    }
    fn neuf(&mut self, nom: &str, forme: Forme, comment: &str) -> String {
        let n = self.na.get(&format!("\u{6}\u{6}{nom}"), nom);
        self.objets.push(Objet { nom: n.clone(), forme, comment: comment.into() });
        n
    }
    /// Tout IPv6. Sur Stormshield, deux moitiés : un réseau /0 y est refusé, et « any » vaudrait aussi pour IPv4.
    pub fn tout(&mut self) -> String {
        if !self.sns {
            return "all".into();
        }
        if let Some(n) = &self.tout {
            return n.clone();
        }
        let l = ["Tout_IPv6_bas", "Tout_IPv6_haut"].iter().zip([(0, MAX6 >> 1), (1 << 127, MAX6)]).map(|(n, v)| self.neuf(n, Forme::Iv(v), "Une moitie des adresses IPv6")).collect();
        let n = self.na.get("\u{6}\u{6}tout", "Tout_IPv6");
        self.groupes.push((n.clone(), l, "Toutes les adresses IPv6, et elles seules".into()));
        self.tout = Some(n.clone());
        n
    }
    pub fn place(&mut self) -> String {
        if !self.place {
            self.place = true;
            return self.neuf(PLACE_6, Forme::Iv((REBUT, REBUT)), "Objet provisoire : a remplacer");
        }
        self.na.get(&format!("\u{6}\u{6}{PLACE_6}"), PLACE_6)
    }
    /// Nom écrit d'un objet ou d'un groupe, créé au besoin. `None` : rien d'écrit pour lui en IPv6.
    pub fn objet(&mut self, n: &str) -> Option<String> {
        if let Some(o) = self.faits.get(n) {
            return o.clone();
        }
        // Un groupe qui se contient lui-même ne s'ajoute pas.
        self.faits.insert(n.into(), None);
        let o = self.creer(n);
        self.faits.insert(n.into(), o.clone());
        o
    }
    fn creer(&mut self, n: &str) -> Option<String> {
        if n == "any" {
            return Some(self.tout());
        }
        let Some(g) = self.groupe(n) else {
            if let Some(f) = self.dns(n) {
                return Some(self.fqdn(n, f));
            }
            let o = self.six.addr.get(n)?;
            let &Genre6::Ip(a, b) = &o.genre else { return None };
            if self.sns && (a, b) == (0, MAX6) {
                return Some(self.tout());
            }
            let nom = self.nom(n);
            self.objets.push(Objet { nom: nom.clone(), forme: Forme::Iv((a, b)), comment: o.comment.clone() });
            return Some(nom);
        };
        if self.sns && self.res.cote(&[n.to_string()], false).all {
            return Some(self.tout());
        }
        let feuilles = self.feuilles(n);
        if feuilles.iter().any(|x| self.six.addr.get(x).is_some_and(Addr6::bad) || (!self.six.addr.has(x) && !self.ir.addr.has(x) && x != "any")) {
            self.points.push(point("verify", format!("Groupe {n} (IPv6)"), "Des membres non convertibles ont été retirés."));
        }
        // Un groupe Stormshield refuse deux sous-groupes ayant un élément commun : on aplatit dans ce cas.
        let commun = self.sns && { let par: Vec<String> = uniq(g.members.clone()).iter().flat_map(|m| uniq(self.feuilles(m))).collect(); uniq(par.clone()).len() < par.len() };
        let membres = if commun { feuilles } else { g.members.clone() };
        let l: Vec<String> = uniq(membres.iter().filter_map(|m| self.objet(m)).collect::<Vec<_>>());
        if l.is_empty() {
            return None;
        }
        let nom = self.nom(n);
        self.groupes.push((nom.clone(), l, g.comment.clone()));
        Some(nom)
    }
    fn fqdn(&mut self, n: &str, f: &str) -> String {
        let comment = self.six.addr.get(n).map(|o| &o.comment).or(self.ir.addr.get(n).map(|o| &o.comment)).cloned().unwrap_or_default();
        if !self.sns {
            let nom = self.nom(n);
            self.objets.push(Objet { nom: nom.clone(), forme: Forme::Fqdn(f.into()), comment });
            return nom;
        }
        // Stormshield : l'objet porte le nom DNS lui-même, un seul sert donc aux deux familles.
        let lieu = format!("Objet {n}");
        let deja = self.ir.addr.iter().filter(|(_, o)| matches!(&o.genre, Genre::Fqdn(x) if x.eq_ignore_ascii_case(f))).find_map(|(k, _)| self.na.map.get(k).cloned())
            .or_else(|| self.objets.iter().find(|o| matches!(&o.forme, Forme::Fqdn(x) if x.eq_ignore_ascii_case(f))).map(|o| o.nom.clone()));
        if let Some(nom) = deja {
            self.points.push(point("verify", lieu, format!("Nom DNS « {nom} » utilisé aussi en IPv6 : vérifier que l'objet reçoit bien ses adresses IPv6.")));
            return nom;
        }
        let nom = self.na.get(&format!("\u{6}{n}"), f);
        if !nom.eq_ignore_ascii_case(f) {
            self.points.push(point("manual", lieu.clone(), format!("Nom DNS « {} » écrit « {nom} », car ce nom est déjà pris ou refusé : Stormshield chercherait un autre nom. À corriger.", clean(f))));
        }
        self.points.push(point("verify", lieu, format!("Stormshield exige une adresse initiale pour un nom DNS : {} est provisoire, à remplacer par l'adresse IPv6 réelle.", texte6(REBUT))));
        self.objets.push(Objet { nom: nom.clone(), forme: Forme::Fqdn(f.into()), comment });
        nom
    }
    /// Objet, ou groupe d'objets, qui couvre exactement ces intervalles.
    fn ensemble(&mut self, base: &str, iv: &[Iv6]) -> String {
        if let Some(e) = self.ensembles.iter().find(|e| e.0 == iv) {
            return e.1.clone();
        }
        let base = (2..).map(|k| if k == 2 { base.to_string() } else { format!("{base}_{}", k - 1) }).find(|b| !self.na.map.has(&format!("\u{6}\u{6}{b}"))).unwrap();
        let nom = if let [v] = iv {
            self.neuf(&base, Forme::Iv(*v), "")
        } else {
            let l = iv.iter().enumerate().map(|(k, v)| self.neuf(&format!("{}_p{}", tronque(&base, 50), k + 1), Forme::Iv(*v), "")).collect();
            let n = self.na.get(&format!("\u{6}\u{6}{base}"), &base);
            self.groupes.push((n.clone(), l, String::new()));
            n
        };
        self.ensembles.push((iv.to_vec(), nom.clone()));
        nom
    }
    /// Groupe de noms déjà écrits.
    pub fn grouper(&mut self, base: &str, l: Vec<String>) -> String {
        if let Some(g) = self.groupes.iter().find(|g| g.1 == l) {
            return g.0.clone();
        }
        let n = self.na.get(&format!("\u{6}\u{6}{}", l.join(",")), base);
        self.groupes.push((n.clone(), l, String::new()));
        n
    }
    /// Prépare une liste. `negation` : la cible sait écrire « tout sauf ». Sinon, c'est le complément qui est rendu,
    /// sauf avec un nom DNS, dont les adresses sont inconnues.
    pub fn bout(&self, noms: &[String], neg: bool, negation: bool) -> Bout {
        let c = self.res.cote(noms, false);
        let base = format!("{}{}", if neg { "Sauf_" } else { "" }, tronque(noms.first().map_or("", String::as_str), 40)).replace("internet", "Internet_v6");
        let vide = |rien| Bout { rien: Some(rien), ..Default::default() };
        if c.all || c.iv == [(0, MAX6)] {
            return if neg { vide("« tout sauf tout » ne vise rien") } else { Bout { tout: true, ..Default::default() } };
        }
        if noms.is_empty() || (neg && c.missing) {
            return vide("liste vide ou illisible");
        }
        if c.noms.iter().any(|n| n == "internet") {
            return Bout { internet: true, nie: neg, ..Default::default() };
        }
        // « internet » n'est pas un objet de la cible : ses adresses le remplacent.
        let (larges, mut simples): (Vec<String>, Vec<String>) = noms.iter().cloned().partition(|n| self.feuilles(n).iter().any(|f| f == "internet"));
        simples.extend(larges.iter().flat_map(|n| self.feuilles(n)).filter(|f| self.dns(f).is_some()));
        let plages = self.res.cote(&larges, false).iv;
        if !neg {
            return if c.iv.is_empty() && c.noms.is_empty() { vide("aucune adresse IPv6") } else { Bout { noms: simples, plages, base, ..Default::default() } };
        }
        if c.iv.is_empty() && c.noms.is_empty() {
            return Bout { tout: true, ..Default::default() };
        }
        if !c.noms.is_empty() || (negation && larges.is_empty()) {
            return Bout { noms: simples, plages, nie: true, base, ..Default::default() };
        }
        Bout { plages: invert6(&c.iv), base, ..Default::default() }
    }
    /// Noms à écrire pour un bout. Vide : il ne vise rien.
    pub fn noms(&mut self, b: &Bout) -> Vec<String> {
        if b.tout {
            return vec![self.tout()];
        }
        let mut l: Vec<String> = b.noms.iter().filter_map(|n| self.objet(n)).collect();
        if !b.plages.is_empty() {
            l.push(self.ensemble(&b.base, &b.plages));
        }
        uniq(l)
    }
    /// « internet » est-il dans cette liste, groupes ouverts ?
    pub fn cite_internet(&self, noms: &[String]) -> bool {
        noms.iter().flat_map(|n| self.feuilles(n)).any(|n| n == "internet")
    }
    /// Écrit aussi ce que rien n'utilise.
    pub fn garder(&mut self) {
        let l: Vec<String> = self.six.addr.iter().filter(|x| !x.1.bad()).map(|x| x.0).chain(self.six.agrp.keys()).cloned().collect();
        l.iter().for_each(|n| {
            self.objet(n);
        });
    }
}
/// Une règle dont plus rien ne reste ne laisse rien passer : adresse provisoire, jamais « any ».
pub(super) fn vider(r: &mut Regle6, raison: &str) {
    if !r.base.vide {
        r.base.flag("manual", format!("Partie IPv6 sans adresse utilisable : {raison}."));
        if r.base.origine.is_empty() {
            r.base.origine = r.flux();
        }
    }
    r.base.vider();
}
pub(super) fn elargir(r: &mut Regle6, m: String) {
    r.base.flag("manual", format!("ACCÈS ÉLARGI : {m}"));
    r.base.effet = "Accès élargi";
}
/// Interface où mène une route : la sienne, ou celle qui joint la passerelle.
pub(super) fn sortie_de(six: &Ir6, r: &Route6) -> Option<String> {
    if !r.ifc.is_empty() {
        return Some(r.ifc.clone());
    }
    let g = r.gw.filter(|g| g >> 118 != 0xfe80 >> 6)?;
    six.ifaces.iter().find(|x| x.1.adresses.iter().any(|&(a, l)| a >> 118 != 0xfe80 >> 6 && reseau6(a, l) == reseau6(g, l))).map(|x| x.0.clone())
}
/// Une autre route, plus large, emmènerait-elle ce trafic ailleurs ?
pub(super) fn reprise_par(six: &Ir6, r: &Route6) -> bool {
    r.on && six.routes.iter().any(|x| x.on && !x.blackhole && x.len < r.len && reseau6(r.net, x.len) == reseau6(x.net, x.len))
}
pub(super) fn lieu_route(r: &Route6) -> String {
    format!("Route {}/{}", texte6(r.net), r.len)
}
pub(super) fn ajouter(t: &mut String, suite: &str) {
    if !t.is_empty() && !t.ends_with('\n') {
        t.push('\n');
    }
    t.push_str(suite);
}

/* ---------- services ---------- */

struct Svcs<'a> {
    ir: &'a Ir,
    six: &'a Ir6,
    ns: &'a mut Nommeur,
    /// Services écrits pour IPv4.
    ecrits: HashSet<String>,
    faits: HashMap<String, Vec<String>>,
    defs: Vec<(String, Vec<String>)>,
    groupes: Vec<(String, Vec<String>)>,
    renommes: Vec<(String, String)>,
}
impl Svcs<'_> {
    fn groupe(&self, n: &str) -> Option<&Groupe> {
        self.six.sgrp.get(n).or_else(|| self.ir.sgrp.get(n).filter(|_| !self.six.svc.has(n)))
    }
    fn feuilles(&self, n: &str, vus: &mut HashSet<String>, o: &mut Vec<String>) {
        match self.groupe(n) {
            Some(g) => {
                if vus.insert(n.into()) {
                    g.members.iter().for_each(|m| self.feuilles(m, vus, o));
                }
            }
            None => o.push(n.into()),
        }
    }
    /// Le service écrit pour IPv4 convient-il tel quel ?
    fn commun(&self, n: &str, atoms: &[Atom]) -> bool {
        fn bons(ir: &Ir, n: &str, vus: &mut HashSet<String>) -> bool {
            match ir.sgrp.get(n) {
                Some(g) => !vus.insert(n.into()) || g.members.iter().all(|m| bons(ir, m, vus)),
                None => ir.svc.get(n).is_some_and(|s| s.why.is_none() && s.atoms.as_ref().is_some_and(|a| !a.is_empty() && a.iter().all(|a| a.p != 1 && a.p != ICMP6) && def_svc(a).is_some())),
            }
        }
        let quatre = Resolveur::new(self.ir).svcs(&[n.to_string()]);
        bons(self.ir, n, &mut HashSet::new()) && quatre.is_some_and(|q| q.iter().all(|a| atoms.contains(a)) && atoms.iter().all(|a| q.contains(a)))
    }
    fn neuf(&mut self, cle: &str, voulu: &str, def: Vec<String>) -> String {
        let cle = format!("\u{6}{cle}");
        let connu = self.ns.map.has(&cle);
        let n = self.ns.get(&cle, voulu);
        if !connu {
            self.defs.push((n.clone(), def));
        }
        n
    }
    fn voulu(&self, n: &str) -> String {
        let pris = self.ir.sgrp.has(n) || self.ir.svc.get(n).is_some_and(|s| s.why.is_none());
        if pris { format!("{}_v6", tronque(n, 76)) } else { n.into() }
    }
    /// Noms écrits pour un service. Vide : rien d'utilisable en IPv6.
    fn noms(&mut self, n: &str) -> Vec<String> {
        if n == "any" {
            return vec!["ALL".into()];
        }
        if let Some(l) = self.faits.get(n) {
            return l.clone();
        }
        let l = match Resolveur6::new(self.ir, self.six).svcs(&[n.to_string()]) {
            None => vec!["ALL".into()],
            Some(a) if a.is_empty() => vec![],
            Some(a) if self.commun(n, &a) && self.ns.map.get(n).is_some_and(|x| self.ecrits.contains(&q(x))) => vec![self.ns.get(n, n)],
            Some(a) => self.separer(n, &a),
        };
        self.faits.insert(n.into(), l.clone());
        l
    }
    fn separer(&mut self, n: &str, atoms: &[Atom]) -> Vec<String> {
        let mut l = vec![];
        if self.groupe(n).is_some() {
            let mut f = vec![];
            self.feuilles(n, &mut HashSet::new(), &mut f);
            l = f.iter().flat_map(|x| self.noms(x)).collect();
        } else {
            let ports: Vec<Atom> = atoms.iter().filter(|a| [6, 17, 132].contains(&a.p)).copied().collect();
            if !ports.is_empty() {
                let v = self.voulu(n);
                l.push(self.neuf(&format!("{n}\u{6}ports"), &if ports.len() < atoms.len() { format!("{}_ports", tronque(&v, 70)) } else { v }, def_svc(&ports).unwrap()));
            }
            for a in atoms.iter().filter(|a| ![6, 17, 132].contains(&a.p)) {
                if a.p != ICMP6 {
                    l.push(self.neuf(&format!("ip{}", a.p), &format!("ip{}", a.p), vec!["protocol IP".into(), format!("protocol-number {}", a.p)]));
                } else if a.a <= 0 && a.b >= 255 {
                    l.push(self.neuf("icmp6", "ICMPv6_tout", vec!["protocol ICMP6".into()]));
                } else {
                    // Un objet par type : sans type, tout ICMPv6 passerait.
                    for t in a.a.max(0)..=a.b.min(255) {
                        let nom = if atoms.len() == 1 && a.a == a.b { self.voulu(n) } else { format!("ICMPv6_type_{t}") };
                        l.push(self.neuf(&format!("icmp6:{t}"), &nom, vec!["protocol ICMP6".into(), format!("icmptype {t}")]));
                    }
                }
            }
        }
        let l = uniq(l);
        if l.len() < 2 {
            return l;
        }
        let g = self.ns.get(&format!("\u{6}g:{n}"), &self.voulu(n));
        if g != n {
            self.renommes.push((n.into(), g.clone()));
        }
        self.groupes.push((g.clone(), l));
        vec![g]
    }
}

/// Noms, entre guillemets, des services et groupes de services d'une conf écrite.
fn ecrits_v4(t: &str) -> HashSet<String> {
    let (mut o, mut dans) = (HashSet::new(), false);
    for l in t.lines() {
        if let Some(c) = l.strip_prefix("config ") {
            dans = c.starts_with("firewall service ");
        } else if let Some(n) = l.strip_prefix("    edit ").filter(|_| dans) {
            o.insert(n.into());
        }
    }
    o
}

/* ---------- FortiGate ---------- */

/// Ajoute la partie IPv6 à ce que `ecrit_fgt::ecrire` vient d'écrire. Appelée seulement si `ir.six` existe.
///
/// `s.fichiers[0]` a les objets et les politiques, `s.fichiers[1]` les routes. Les politiques IPv6 vont à la suite :
/// les numéros des autres ne bougent pas. `s.noms` : noms déjà donnés aux services et aux politiques. Chaque règle a sa
/// ligne dans `s.trace`, avec `Regle6::trace`. `garder` : écrire aussi les objets inutilisés.
///
/// `branche` : version de FortiOS visée. Avant 6.4, rien n'est écrit en IPv6, et chaque règle perdue est signalée.
pub fn ecrire(ir: &Ir, s: &mut Sortie, garder: bool, branche: (u32, u32)) {
    let Some(six) = ir.six.as_deref() else { return };
    if branche < DEPUIS {
        return trop_ancien(six, s, branche);
    }
    let Sortie { fichiers, trace, renommes, points, noms } = s;
    // Avant 7.4, l'option qui inverse les adresses IPv6 change de nom d'une version à l'autre (7.2.2), et la mauvaise
    // viserait les adresses au lieu de les exclure : le complément est écrit, sans option.
    let negation = branche >= (7, 4);
    let mut ob = Objets::new(ir, six, false, &mut noms.addr);
    let mut sv = Svcs { ir, six, ns: &mut noms.svc, ecrits: ecrits_v4(&fichiers[0].texte), faits: HashMap::new(), defs: vec![], groupes: vec![], renommes: vec![] };
    let rt = Routage6::new(six);
    let wans = ir.wans();
    let inconnus = internes_inconnus(ir, six);
    // Une interface dont l'adresse n'est pas connue peut porter un réseau plus précis que la route trouvée.
    let sur = inconnus.is_empty() && six.ifaces.iter().all(|(n, i)| i.auto.is_none() || ir.ifaces.get(n).is_some_and(|i| i.off));
    let mixte = |n: &String| ir.ifaces.get(n).is_some_and(|i| i.mixte);
    let zone = |n: &str| ir.sdwan.plan.as_ref().and_then(|p| p.zone(n));
    let ifs = |l: &[String]| if l.is_empty() { "\"any\"".into() } else { cites(&uniq(l.iter().map(|n| zone(n).map_or_else(|| ir.map_if(n), |z| z.0.to_string())))) };
    // Après le dernier numéro du bloc des politiques : aucune ne doit être remplacée.
    let pris = fichiers[0].texte.rsplit("config firewall policy\n").next().filter(|_| fichiers[0].texte.contains("config firewall policy\n"));
    let mut id = pris.map_or(0, |t| t.lines().filter_map(|l| l.strip_prefix("    edit ")?.parse::<usize>().ok()).max().unwrap_or(0));
    let premier = id + 1;
    let mut place_s = false;
    let mut politiques = vec![];
    for (k, x) in six.rules.iter().enumerate() {
        let mut r = x.clone();
        let (mut sif, mut dif) = (r.base.sif.clone(), r.base.dif.clone());
        let (mut ecrits, mut nies) = (vec![], [false, false]);
        for i in [0, 1] {
            let (l, neg, nom) = if i == 0 { (r.src.clone(), r.src_neg, "source") } else { (r.dst.clone(), r.dst_neg, "destination") };
            let par = if i == 0 { &mut sif } else { &mut dif };
            let seul = !neg && l.len() == 1 && l[0] == "internet";
            let mut b = if r.base.vide && i == 1 { Bout { rien: Some(""), ..Default::default() } } else { ob.bout(&l, neg, negation) };
            if b.internet {
                let vues = if par.is_empty() { &wans } else { &*par };
                if seul && !vues.is_empty() && vues.iter().all(|n| wans.contains(n) && !mixte(n)) {
                    *par = vues.clone();
                    r.base.flag("info", format!("« internet » en {nom} traduit par « all » limité à l'interface WAN."));
                } else if r.base.pass {
                    elargir(&mut r, format!("« internet » en {nom} devient « all » en IPv6, réseaux internes compris, car ils ne sont pas connus. À restreindre."));
                } else {
                    vider(&mut r, &format!("« internet » en {nom}, sans réseau interne ni interface WAN pour le définir"));
                }
                b = Bout { tout: true, ..Default::default() };
            } else if !b.tout && b.rien.is_none() && ob.cite_internet(&l) {
                if seul && r.base.pass && par.is_empty() {
                    *par = wans.clone();
                }
                r.base.flag("info", format!("« internet » en {nom} traduit par tout IPv6 sauf les réseaux internes connus."));
                let bornee = !par.is_empty() && par.iter().all(|n| wans.contains(n) && !mixte(n));
                douter(&mut r, nom, neg, bornee, &inconnus);
            }
            if let Some(m) = b.rien.filter(|_| !r.base.vide) {
                vider(&mut r, &format!("{nom}, {m}"));
            }
            nies[i] = b.nie;
            ecrits.push(ob.noms(&b));
        }
        // Un nom gardé par la règle, mais sans objet écrit.
        if ecrits.iter().any(Vec::is_empty) && !r.base.vide {
            vider(&mut r, "aucun objet à écrire");
        }
        if r.base.vide {
            (ecrits[1], nies[1]) = (vec![ob.place()], false);
        }
        if ecrits[0].is_empty() {
            (ecrits[0], nies[0]) = (vec![ob.place()], false);
        }
        for i in [0, 1] {
            if nies[i] && !negation && branche >= (7, 2) {
                r.base.flag("manual", "« Tout sauf » un nom DNS en IPv6 : l'option écrite (srcaddr6-negate ou dstaddr6-negate) n'existe qu'à partir de FortiOS 7.2.2. Si elle est refusée à l'import, la règle vise ce nom au lieu de l'exclure.");
                if r.base.effet.is_empty() {
                    r.base.effet = if r.base.pass { "Accès élargi" } else { "Blocage incomplet" };
                }
            }
        }
        // Sans interface dans la conf lue, un blocage reste partout : sur la mauvaise, il ne jouerait pas.
        if r.base.pass && !r.base.vide {
            for (l, noms, neg, nom) in [(&mut sif, r.src.clone(), r.src_neg, "source"), (&mut dif, r.dst.clone(), r.dst_neg, "destination")] {
                if !l.is_empty() {
                    continue;
                }
                let vues = rt.deduire(&ob.res.cote(&noms, neg));
                let hors: Vec<String> = vues.iter().filter(|n| ir.tunnel(n).is_none() && !ir.est_ssl(n)).cloned().collect();
                if hors.is_empty() && !vues.is_empty() {
                    r.base.flag("manual", format!("Partie IPv6 d'un tunnel, non reprise : {}. La règle ne sert pas tant que ce tunnel ne transporte pas IPv6.", premiers(&vues, 5)));
                    r.base.vider();
                    (ecrits[1], nies[1]) = (vec![ob.place()], false);
                    break;
                }
                if sur {
                    *l = hors;
                }
                if l.is_empty() {
                    r.base.flag("info", format!("Interface de {nom} non précisée dans la conf et non déduite : « any »."));
                }
            }
        }
        let au_pare_feu = |n: &String| ob.six.addr.get(n).is_some_and(|o| o.fw);
        if !r.dst.is_empty() && !r.dst_neg && r.dst.iter().flat_map(|n| ob.feuilles(n)).all(|n| au_pare_feu(&n)) {
            r.base.flag("manual", "Trafic IPv6 vers le pare-feu lui-même : à régler avec ip6-allowaccess ou une local-in-policy6, pas une politique.");
        }
        let mut services: Vec<String> = uniq(r.base.svc.iter().flat_map(|n| sv.noms(n)).collect::<Vec<_>>());
        if services.iter().any(|n| n == "ALL") {
            services = vec!["ALL".into()];
        }
        if services.is_empty() {
            if !r.base.vide {
                vider(&mut r, "aucun service");
                (ecrits[1], nies[1]) = (vec![ob.place()], false);
            }
            place_s = true;
            services.push(PLACE_S.into());
        }
        id += 1;
        let b = &r.base;
        let man = manuel(&b.flags);
        let voulu = [b.name.clone(), tronque(&clean(&b.comment), 28)].into_iter().find(|s| !s.is_empty()).unwrap_or(format!("Regle_{}", b.id));
        let mut l = vec![
            format!("name {}", q(&noms.regles.get(&format!("\u{6}p{k}"), &format!("{}_v6", tronque(&voulu, 32))))),
            format!("srcintf {}", ifs(&sif)),
            format!("dstintf {}", ifs(&dif)),
            format!("action {}", if b.pass { "accept" } else { "deny" }),
            format!("srcaddr6 {}", cites(&ecrits[0])),
            format!("dstaddr6 {}", cites(&ecrits[1])),
            "schedule \"always\"".into(),
            format!("service {}", cites(&services)),
        ];
        l.extend(b.qui.iter().flat_map(|q| condition(&q.cible)));
        for (i, c) in ["srcaddr", "dstaddr"].iter().enumerate().filter(|x| nies[x.0]) {
            // Avant 7.2, une seule option inverse les deux familles.
            l.push(format!("{c}{}-negate enable", if branche >= (7, 2) { "6" } else { "" }));
            debug_assert!(!ecrits[i].is_empty());
        }
        let mut si = |c: bool, t: &str| if c { l.push(t.into()) };
        si(b.log, "logtraffic all");
        si(b.pass && !b.log, "logtraffic utm");
        si(b.reset, "send-deny-packet enable");
        si(!b.on, "status disable");
        let com = if b.comment.is_empty() { String::new() } else { format!(" - {}", b.comment) };
        l.extend(commentaire("comments", &format!("{}{} regle {}{com}", if man { "[A VERIFIER] " } else { "" }, if ir.source.is_empty() { "SNS" } else { ir.source }, r.id())));
        politiques.push((id.to_string(), l));
        trace.push(r.trace(format!("Politique {id}")));
    }
    if garder {
        ob.garder();
        for n in six.svc.keys().chain(six.sgrp.keys()) {
            sv.noms(n);
        }
    }
    let mut out = vec![];
    bloc(&mut out, "firewall address6", ob.objets.iter().map(|o| {
        let mut l = match &o.forme {
            Forme::Fqdn(f) => vec!["type fqdn".into(), format!("fqdn {}", q(f))],
            Forme::Iv(v) => match longueur6(*v) {
                Some(l) => vec![format!("ip6 {}/{l}", texte6(v.0))],
                None => vec!["type iprange".into(), format!("start-ip {}", texte6(v.0)), format!("end-ip {}", texte6(v.1))],
            },
        };
        l.extend(commentaire("comment", &o.comment));
        (q(&o.nom), l)
    }).collect());
    bloc(&mut out, "firewall addrgrp6", ob.groupes.iter().map(|(n, m, c)| (q(n), [format!("member {}", cites(m))].into_iter().chain(commentaire("comment", c)).collect())).collect());
    if place_s && !fichiers[0].texte.contains(&format!("    edit \"{PLACE_S}\"\n")) {
        sv.defs.push((PLACE_S.into(), vec!["tcp-portrange 1".into(), "comment \"Service provisoire : a remplacer\"".into()]));
    }
    bloc(&mut out, "firewall service custom", sv.defs.iter().map(|(n, l)| (q(n), l.clone())).collect());
    bloc(&mut out, "firewall service group", sv.groupes.iter().map(|(n, m)| (q(n), vec![format!("member {}", cites(m))])).collect());
    if !politiques.is_empty() {
        points.push(point("info", "IPv6", format!("{} règle(s) IPv6 dans des politiques à part, à la suite des autres : {}. Pour les voir dans l'interface web : « config system global », « set gui-ipv6 enable ».", politiques.len(), if premier == id { format!("politique {id}") } else { format!("politiques {premier} à {id}") })));
    }
    bloc(&mut out, "firewall policy", politiques);
    if !out.is_empty() {
        ajouter(&mut fichiers[0].texte, &out.join("\n"));
    }
    points.append(&mut ob.points);
    renommes.append(&mut ob.renommes);
    renommes.append(&mut sv.renommes);
    let mut out = vec![];
    bloc(&mut out, "router static6", routes(ir, six, points));
    if !out.is_empty() {
        ajouter(&mut fichiers[1].texte, &out.join("\n"));
    }
}
fn trop_ancien(six: &Ir6, s: &mut Sortie, b: (u32, u32)) {
    for x in &six.rules {
        let mut r = x.clone();
        r.base.flag("manual", format!("Règle IPv6 non écrite : sur FortiOS {}.{}, les règles IPv6 sont dans une table à part, que cet outil n'écrit pas.", b.0, b.1));
        (r.base.vide, r.base.effet) = (true, sans_effet(r.base.pass));
        s.trace.push(r.trace("Non écrite"));
    }
    let mut perdu = vec![];
    if !six.rules.is_empty() {
        perdu.push(format!("{} règle(s)", six.rules.len()));
    }
    if !six.routes.is_empty() {
        perdu.push(format!("{} route(s) ({})", six.routes.len(), premiers(&six.routes.iter().map(|r| format!("{}/{}", texte6(r.net), r.len)).collect::<Vec<_>>(), 12)));
    }
    let suite = if perdu.is_empty() { String::new() } else { format!(" Non repris : {}.", perdu.join(", ")) };
    s.points.push(point("manual", "IPv6", format!("Rien n'est écrit en IPv6 pour FortiOS {}.{} : il faut la branche 6.4 ou plus récente.{suite} Les règles déjà présentes sur la cible dans « firewall policy6 » restent en place : les contrôler.", b.0, b.1)));
}
fn routes(ir: &Ir, six: &Ir6, points: &mut Vec<Point>) -> Vec<(String, Vec<String>)> {
    let mut o = vec![];
    for r in &six.routes {
        let (lieu, ifc) = (lieu_route(r), sortie_de(six, r));
        let ailleurs = if reprise_par(six, r) { (RISQUE, " Ce trafic suivrait une route plus large, par un autre chemin : le bloquer, ou refaire cette route avant la mise en service.") } else { ("", "") };
        let mut l = vec![format!("dst {}/{}", texte6(r.net), r.len)];
        let tunnel = ifc.as_deref().filter(|n| !r.blackhole && (ir.tunnel(n).is_some() || ir.est_ssl(n)));
        if let Some(t) = tunnel {
            // La partie IPv6 du tunnel n'existe pas : sans cette garde, ses réseaux partiraient en clair.
            points.push(point("manual", lieu.clone(), format!("Passe par le tunnel « {} », dont la partie IPv6 n'est pas reprise. Écrite en « blackhole », pour que ce trafic ne parte pas en clair. À refaire une fois le tunnel prêt.", clean(t))));
        } else if let Some((z, _)) = ifc.as_deref().filter(|_| !r.blackhole).and_then(|i| ir.sdwan.plan.as_ref()?.zone(i)) {
            points.push(point("manual", lieu, format!("{}Route par le lien SD-WAN « {z} », dont la partie IPv6 n'est pas reprise : non écrite.{}", ailleurs.0, ailleurs.1)));
            continue;
        }
        if r.blackhole || tunnel.is_some() {
            l.push("blackhole enable".into());
        } else {
            if ifc.is_none() {
                points.push(point("verify", lieu, "Interface de sortie inconnue : compléter « device »."));
            }
            l.extend(r.gw.filter(|&g| g != 0).map(|g| format!("gateway {}", texte6(g))));
            l.extend(ifc.map(|i| format!("device {}", q(&ir.map_if(&i)))));
        }
        if (1..=255).contains(&r.distance) && r.distance != 10 {
            l.push(format!("distance {}", r.distance));
        }
        if !r.on {
            l.push("status disable".into());
        }
        l.extend(commentaire("comment", &r.comment));
        o.push(("0".to_string(), l));
    }
    o
}

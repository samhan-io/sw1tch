//! Conf FortiGate à plusieurs VDOM : chacun devient un Stormshield à part, jamais une fusion.
//! Fusionner appliquerait les règles « any » d'un VDOM au trafic des autres.
//!
//! Ce qui n'est vrai qu'entre VDOM (liens internes, port partagé, VDOM désactivé…) est relevé ici.

use crate::cible::Cible;
use crate::convertir::{completer_ligne, convertir_lu, csv, niveau};
use crate::lit_fgt::{self, Arbre, Noeud};
use crate::modele::*;
use crate::outils::*;
use crate::{Options, Resultat};
use std::collections::{HashMap, HashSet};

/// Un VDOM converti.
pub struct Un {
    pub nom: String,
    /// Dossier de ses fichiers : unique, valable sous Windows, Linux et macOS.
    pub dossier: String,
    pub r: Resultat,
}
#[derive(Default)]
pub struct Lot {
    pub vdoms: Vec<Un>,
    /// Ce qui concerne l'équipement entier, ou plusieurs VDOM. Repris aussi dans le rapport de chaque VDOM concerné.
    pub points: Vec<Point>,
}

/// Interfaces et conf cible choisies pour un seul VDOM.
pub struct Propre {
    pub nom: String,
    pub ifaces: Vec<LigneIface>,
    pub cible: Option<Cible>,
}

/// Convertit chaque VDOM. Vide si la conf n'en a pas au moins deux.
/// `opt.ifaces` vaut pour tout l'équipement : chaque VDOM ne prend que ses lignes. `opt.vdom` est ignoré.
pub fn convertir_tous(texte: &str, opt: &Options) -> Lot {
    convertir_avec(texte, opt, vec![])
}
/// Comme `convertir_tous`. Ce qui est propre à un VDOM y remplace les réglages communs, et ne touche aucun autre.
pub fn convertir_avec(texte: &str, opt: &Options, mut propres: Vec<Propre>) -> Lot {
    let t = Arbre::lire(texte);
    let noms = t.vdoms();
    if noms.len() < 2 || texte.contains('\0') {
        return Lot::default();
    }
    let app = Appareil::new(&t, &noms);
    let (tables, inconnues) = repartir(&t, &noms, &opt.ifaces);
    let mut constats = app.constats();
    if !inconnues.is_empty() {
        constats.push((vec![], point("verify", "Tableau des interfaces", format!("Dans aucun VDOM, donc sans effet : {}. Vérifier l'orthographe.", inconnues.join(", ")))));
    }
    if opt.cible.is_some() {
        constats.push((vec![], point("verify", "Équipement cible", "Une seule conf cible pour plusieurs VDOM, donc plusieurs équipements : les ports proposés supposent des équipements identiques.")));
    }
    let mut vdoms: Vec<Un> = noms.iter().zip(dossiers(&noms)).zip(tables).map(|((nom, dossier), ifaces)| {
        let mut o = Options { vdom: nom.clone(), ifaces, ..opt.clone() };
        if let Some(p) = propres.iter_mut().find(|p| p.nom == *nom) {
            if !p.ifaces.is_empty() {
                o.ifaces = std::mem::take(&mut p.ifaces);
            }
            o.cible = p.cible.take().or(o.cible);
        }
        let mut r = convertir_lu(texte, true, &o, Some(&t));
        // Tous sont convertis. Le commutateur d'un autre VDOM n'est pas une interface manquante de celui-ci.
        let ailleurs = |n: &str| app.proprio(n).is_some_and(|v| v != nom);
        r.ir.issues.retain(|p| p.lieu != "VDOM" && !p.lieu.strip_prefix("Commutateur ").is_some_and(ailleurs));
        r.ir.groupes.retain(|g| g.0 != "commutateur" || !ailleurs(&g.1));
        r.ir.issues.splice(0..0, constats.iter().filter(|c| c.0.contains(nom)).map(|c| c.1.clone()));
        Un { nom: nom.clone(), dossier, r }
    }).collect();
    crate::retouche::accorder(&mut vdoms.iter_mut().map(|u| &mut u.r).collect::<Vec<_>>());
    Lot { vdoms, points: constats.into_iter().map(|c| c.1).collect() }
}

/// Ce que la conf dit de l'équipement et qui touche ce VDOM (le premier si `voulu` est vide). Sans VDOM : le mode de fonctionnement.
pub(crate) fn constats_de(t: &Arbre, voulu: &str) -> Vec<Point> {
    let noms = t.vdoms();
    let Some(nom) = noms.iter().find(|n| *n == voulu).or(noms.first()).cloned() else {
        let seul = [String::new()];
        let mut o = vec![];
        Appareil { t, vd: &seul, ports: vec![], rang: HashMap::new(), poses: HashMap::new() }.reglages(&mut o);
        return o.into_iter().map(|c| c.1).collect();
    };
    let app = Appareil::new(t, &noms);
    let l = if noms.len() < 2 {
        // Un seul VDOM rempli : les autres, vides ou absents, sont nommés dans son rapport.
        let mut o = vec![];
        app.reglages(&mut o);
        let mut v = vec![];
        app.vides(&mut v);
        o.extend(v.into_iter().map(|c| (noms.clone(), c.1)));
        o
    } else {
        app.constats()
    };
    l.into_iter().filter(|c| c.0.contains(&nom)).map(|c| c.1).collect()
}

/// Lignes du tableau des interfaces, complétées avec ce que dit le VDOM qui possède chaque interface.
pub fn completer_tous(texte: &str, lignes: &[(LigneIface, Option<bool>)]) -> Vec<LigneIface> {
    let t = Arbre::lire(texte);
    let irs: Vec<Ir> = if lignes.is_empty() { vec![] } else { t.vdoms().iter().map(|v| lit_fgt::lire_arbre(&t, v)).collect() };
    lignes.iter().map(|(l, wan)| completer_ligne(irs.iter().filter_map(|ir| ir.ifaces.get(&l.src)).find(|i| i.genre != TypeIf::Inconnu), l, *wan)).collect()
}

/// Partage le tableau des interfaces entre les VDOM. Rend aussi les noms qui n'existent dans aucun.
fn repartir(t: &Arbre, noms: &[String], lignes: &[LigneIface]) -> (Vec<Vec<LigneIface>>, Vec<String>) {
    if lignes.is_empty() {
        return (vec![vec![]; noms.len()], vec![]);
    }
    let irs: Vec<Ir> = noms.iter().map(|v| lit_fgt::lire_arbre(t, v)).collect();
    let defini = |ir: &Ir, n: &str| ir.ifaces.get(n).is_some_and(|i| i.genre != TypeIf::Inconnu);
    let tables = irs.iter().map(|ir| lignes.iter().filter(|l| ir.ifaces.has(&l.src)).map(|l| {
        // Port d'un autre VDOM, seulement cité ici : son nom cible sert, pas son adresse ni son côté.
        if !defini(ir, &l.src) && irs.iter().any(|x| defini(x, &l.src)) {
            LigneIface { src: l.src.clone(), dst: l.dst.clone(), ..Default::default() }
        } else {
            l.clone()
        }
    }).collect()).collect();
    let inconnues = uniq(lignes.iter().map(|l| l.src.clone()).filter(|n| !n.is_empty() && !irs.iter().any(|ir| ir.ifaces.has(n))));
    (tables, inconnues)
}

/// Noms de dossiers : lettres, chiffres, « - » et « _ » seulement, donc ni point, ni chemin, ni nom réservé
/// de Windows. Deux noms qui ne diffèrent que par la casse donnent deux dossiers.
pub fn dossiers(noms: &[String]) -> Vec<String> {
    let mut pris = HashSet::new();
    noms.iter().map(|n| {
        let s: String = n.trim().chars().filter_map(sans_accent).collect();
        let mut b = tronque(&remplace_suites(&s, |c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'), '_'), 60);
        let bas = b.to_lowercase();
        let port = ["com", "lpt"].iter().any(|p| bas.strip_prefix(p).is_some_and(|x| x.len() == 1 && chiffres(x)));
        if port || ["con", "prn", "aux", "nul"].contains(&bas.as_str()) || b.starts_with('-') || !b.chars().any(|c| c.is_ascii_alphanumeric()) {
            b = format!("vdom_{}", b.trim_matches(['-', '_']));
        }
        let (mut d, mut k) = (b.clone(), 2);
        while !pris.insert(d.to_lowercase()) {
            d = format!("{b}_{k}");
            k += 1;
        }
        d
    }).collect()
}

impl Lot {
    /// Synthèse CSV : une ligne par VDOM, puis ce qui concerne l'équipement entier.
    pub fn synthese(&self) -> String {
        let mut l: Vec<Vec<String>> = vec!["Type;Nom;Dossier;Règles;À vérifier;À la main;Accès élargis;Blocages perdus;Risques;État;Détail".split(';').map(str::to_string).collect()];
        for u in &self.vdoms {
            let (s, r) = (&u.r.stats, &u.r);
            let (elargis, risques) = (r.ouvertes() + r.elargis(), r.risques().count());
            let etat = match r.etat() {
                "todo" => "À régler avant la mise en production",
                "empty" => "Rien à convertir",
                _ => "À relire",
            };
            let mains = r.ir.issues.iter().filter(|p| p.sev == "manual").count();
            let detail = [(mains, "point(s) d'attention à traiter à la main"), (r.ports_fautifs(), "interface(s) sans port valable")].iter().filter(|x| x.0 > 0).map(|x| format!("{} {}", x.0, x.1)).collect::<Vec<_>>().join(", ");
            let mut x = vec!["VDOM".into(), u.nom.clone(), u.dossier.clone()];
            x.extend([s.rules, s.check, s.manual, elargis, r.blocages_perdus(), risques].map(|n| n.to_string()));
            x.extend([etat.into(), detail]);
            l.push(x);
        }
        for p in &self.points {
            let mut x = vec!["Attention".to_string(), p.lieu.clone()];
            x.resize(9, String::new());
            x.extend([niveau(p.sev).into(), p.msg.clone()]);
            l.push(x);
        }
        csv(&l)
    }
}

/// VDOM concernés, puis ce qu'il faut en dire.
type Constat = (Vec<String>, Point);

struct Port<'a> {
    e: &'a Noeud,
    vdom: Option<String>,
}
impl Port<'_> {
    fn nom(&self) -> &str {
        &self.e.nom
    }
    fn de(&self) -> &str {
        self.vdom.as_deref().unwrap_or("?")
    }
    fn vlan(&self) -> Option<i64> {
        num(&self.e.ou("vlanid", "")).filter(|&n| n != 0)
    }
    fn ip(&self) -> Option<(i64, i64)> {
        cidr(&self.e.ou("ip", "")).filter(|x| x.0 != 0)
    }
    fn adresse(&self) -> String {
        self.ip().map_or("sans adresse".into(), |(a, l)| format!("{}/{l}", n2ip(a)))
    }
    fn dynamique(&self) -> bool {
        self.e.est("mode", "dhcp") || self.e.est("mode", "pppoe")
    }
    /// Interfaces qui le portent, ou ses membres.
    fn dessous(&self) -> Vec<String> {
        [self.e.liste("interface"), self.e.liste("member")].concat()
    }
}

/// L'équipement entier, avant tout découpage.
struct Appareil<'a> {
    t: &'a Arbre,
    vd: &'a [String],
    ports: Vec<Port<'a>>,
    /// Rang de chaque port, et rangs de ceux posés dessus.
    rang: HashMap<&'a str, usize>,
    poses: HashMap<String, Vec<usize>>,
}
impl<'a> Appareil<'a> {
    fn new(t: &'a Arbre, vd: &'a [String]) -> Self {
        let mut a = Appareil { t, vd, ports: vec![], rang: HashMap::new(), poses: HashMap::new() };
        let mut sections: Vec<(Option<String>, &'a Noeud)> = a.globales("system interface").into_iter().map(|n| (None, n)).collect();
        for v in vd {
            sections.extend(a.sections(v, "system interface").into_iter().map(|n| (Some(v.clone()), n)));
        }
        for (v, n) in sections {
            for e in a.edits(n) {
                a.ports.push(Port { e, vdom: e.un("vdom").filter(|x| !x.is_empty()).or(v.clone()) });
            }
        }
        for (k, p) in a.ports.iter().enumerate() {
            a.rang.entry(p.e.nom.as_str()).or_insert(k);
            uniq(p.dessous()).into_iter().for_each(|d| a.poses.entry(d).or_default().push(k));
        }
        a
    }
    /// Ports posés sur celui-ci : VLAN, agrégat ou commutateur dont il est membre.
    fn sur(&self, n: &str) -> impl Iterator<Item = &Port<'a>> {
        self.poses.get(n).into_iter().flatten().map(|&k| &self.ports[k])
    }
    fn edits(&self, n: &Noeud) -> Vec<&'a Noeud> {
        let t = self.t;
        n.edits.iter().map(|&e| &t.n[e]).collect()
    }
    fn blocs(&self, nom: &'static str) -> impl Iterator<Item = &'a Noeud> {
        let t = self.t;
        t.n[0].cfg.iter().filter(move |c| c.0 == nom).map(move |c| &t.n[c.1])
    }
    fn dans(&self, n: &'a Noeud, p: &str) -> Vec<&'a Noeud> {
        let t = self.t;
        n.cfg.iter().filter(|c| c.0 == p).map(|c| &t.n[c.1]).collect()
    }
    fn globales(&self, p: &str) -> Vec<&'a Noeud> {
        self.blocs("global").flat_map(|n| self.dans(n, p)).collect()
    }
    /// Une section d'un VDOM. Nom vide : conf sans VDOM, tout est à la racine.
    fn sections(&self, v: &str, p: &str) -> Vec<&'a Noeud> {
        if v.is_empty() {
            let t = self.t;
            return self.dans(&t.n[0], p);
        }
        self.blocs("vdom").flat_map(|n| self.edits(n)).filter(|e| e.nom == v).flat_map(|e| self.dans(e, p)).collect()
    }
    fn port(&self, n: &str) -> Option<&Port<'a>> {
        self.rang.get(n).map(|&k| &self.ports[k])
    }
    /// VDOM qui possède cette interface ou ce commutateur.
    fn proprio(&self, n: &str) -> Option<&str> {
        self.port(n).and_then(|p| p.vdom.as_deref())
    }
    fn connus(&self, l: impl IntoIterator<Item = String>) -> Vec<String> {
        uniq(l).into_iter().filter(|v| self.vd.contains(v)).collect()
    }

    fn constats(&self) -> Vec<Constat> {
        let mut o = vec![];
        self.reglages(&mut o);
        self.liens(&mut o);
        self.partages(&mut o);
        self.sans_vdom(&mut o);
        self.vides(&mut o);
        self.globaux(&mut o);
        o
    }

    /// VDOM désactivé, transparent, d'administration, ou filtré par des politiques de sécurité.
    fn reglages(&self, o: &mut Vec<Constat>) {
        for v in self.vd {
            let s = self.sections(v, "system settings");
            let est = |k: &str, x: &str| s.iter().any(|n| n.est(k, x));
            let mut dire = |sev, m: String| o.push((vec![v.clone()], point(sev, if v.is_empty() { "Mode de fonctionnement".into() } else { format!("VDOM {v}") }, m)));
            if est("status", "disable") {
                dire("manual", format!("{RISQUE}VDOM désactivé dans la conf lue (status disable). Ses règles sont converties actives : importées, elles ouvriraient des accès que le FortiGate n'appliquait pas. Ne pas importer ce dossier, sauf pour remettre ce VDOM en service."));
            }
            if est("opmode", "transparent") {
                dire("manual", "Mode transparent : les interfaces relient un même réseau, sans adresse ni route. Les mettre à la main dans un pont (bridge) sur le Stormshield. Les règles, elles, sont converties.".into());
            }
            if est("ngfw-mode", "policy-based") {
                let n: usize = self.sections(v, "firewall security-policy").iter().map(|x| x.edits.len()).sum();
                dire("manual", format!("{RISQUE}mode NGFW « policy-based » : le filtrage est dans {n} politique(s) de sécurité (security-policy), non reprises, refus compris. Les règles converties ne disent pas ce que le FortiGate laissait passer : refaire le filtrage à la main."));
            }
            match s.iter().find_map(|n| n.un("vdom-type")).as_deref() {
                None | Some("" | "traffic") => {}
                Some("admin") => dire("verify", "VDOM d'administration (vdom-type admin) : il ne laissait passer aucun trafic, il servait à gérer le FortiGate. Un équipement à part est sans doute inutile.".into()),
                Some(x) => dire("manual", format!("VDOM de type « {} », sans équivalent : à refaire à la main.", clean(x))),
            }
        }
    }

    /// L'autre bout d'un lien entre VDOM : `lien0` et `lien1`, ou `npu0_vlink0` et `npu0_vlink1`.
    fn autre_bout(&self, n: &str) -> Option<String> {
        let (base, bout) = n.strip_suffix('0').map(|b| (b, '1')).or_else(|| n.strip_suffix('1').map(|b| (b, '0')))?;
        let declare = self.globales("system vdom-link").iter().any(|s| self.edits(s).iter().any(|e| e.nom == base));
        let materiel = base.starts_with("np") && base.ends_with("vlink");
        (declare || materiel || self.port(n).is_some_and(|p| p.e.est("type", "vdom-link"))).then(|| format!("{base}{bout}"))
    }
    fn liens(&self, o: &mut Vec<Constat>) {
        let mut vus: HashSet<&str> = HashSet::new();
        for a in &self.ports {
            let parent = a.e.ou("interface", "");
            let (b, vlan) = match (self.autre_bout(a.nom()), a.vlan(), self.autre_bout(&parent)) {
                (Some(x), None, _) => (self.port(&x), false),
                (_, Some(t), Some(x)) => (self.sur(&x).find(|p| p.vlan() == Some(t) && p.e.est("interface", &x)), true),
                _ => continue,
            };
            // Paire interne au même VDOM, ou qui ne fait que porter des VLAN : rien à recâbler pour elle-même.
            let porte = |p: &Port| p.ip().is_none() && self.sur(p.nom()).any(|x| x.vlan().is_some() && x.e.est("interface", p.nom()));
            if vus.contains(a.nom()) || b.is_some_and(|b| b.vdom == a.vdom || (!vlan && porte(a) && porte(b))) {
                continue;
            }
            let Some(b) = b else {
                // Sans l'autre bout, un lien matériel non utilisé ne mène nulle part.
                if vlan || a.ip().is_some() || a.e.est("type", "vdom-link") {
                    o.push((self.connus(a.vdom.clone()), point("manual", format!("Lien entre VDOM {}", a.nom()), format!("« {} » (VDOM {}, {}) relie deux VDOM, mais son autre bout est absent de la conf lue. À recréer avec un câble ou un VLAN entre les deux équipements.", a.nom(), a.de(), a.adresse()))));
                }
                continue;
            };
            vus.insert(b.nom());
            let sans = [(a, b), (b, a)].iter().filter_map(|(x, y)| {
                let n = self.sections(x.vdom.as_deref()?, "router static").iter().flat_map(|s| self.edits(s)).filter(|e| e.est("device", x.nom()) && ip2n(&e.ou("gateway", "")).is_none_or(|g| g == 0) && !e.est("blackhole", "enable")).count();
                (n > 0).then(|| format!(" Dans {}, {n} route(s) sans passerelle passent par ce lien : leur donner {}.", x.de(), y.ip().map_or("l'adresse de l'autre bout".into(), |i| n2ip(i.0))))
            }).collect::<String>();
            let adresses = if a.ip().is_some() && b.ip().is_some() { "en gardant ces deux adresses" } else { "avec deux adresses d'un même réseau" };
            let main = if [a, b].iter().any(|p| p.e.est("type", "vdom-link")) { " L'adresse d'un vdom-link n'est pas écrite : la mettre à la main sur ce port." } else { "" };
            let nom = if vlan { format!("{} et {}", a.nom(), b.nom()) } else { a.nom()[..a.nom().len() - 1].to_string() };
            o.push((self.connus([a, b].into_iter().filter_map(|p| p.vdom.clone())), point("manual", format!("Lien entre VDOM {nom}"), format!(
                "« {} » (VDOM {}, {}) et « {} » (VDOM {}, {}) se parlaient à l'intérieur du FortiGate. Ce sont maintenant deux équipements : les relier par un câble ou un VLAN, {adresses}. Dans le tableau des interfaces, donner à chaque bout son port réel.{main}{sans}",
                a.nom(), a.de(), a.adresse(), b.nom(), b.de(), b.adresse()
            ))));
        }
    }

    /// Port, agrégat ou commutateur d'un VDOM qui porte les VLAN d'un autre.
    fn partages(&self, o: &mut Vec<Constat>) {
        for p in self.ports.iter().filter(|p| p.vdom.is_some() && self.autre_bout(p.nom()).is_none()) {
            let portes: Vec<&Port> = self.sur(p.nom()).filter(|x| x.vdom.is_some() && !x.e.est("type", "tunnel")).collect();
            let (siens, autres): (Vec<&Port>, Vec<&Port>) = portes.into_iter().partition(|x| x.vdom == p.vdom);
            if autres.is_empty() {
                continue;
            }
            let ty = p.e.ou("type", "");
            let nature = match ty.as_str() {
                _ if p.vlan().is_some() => format!(" C'est lui-même un VLAN (étiquette externe {}), sans équivalent : ne pas créer ceux qu'il porte sur un port simple, cette étiquette serait perdue.", p.vlan().unwrap_or(0)),
                "aggregate" | "redundant" => format!(" C'est un agrégat ({}) : hors du VDOM {}, il n'est pas recréé et ses VLAN iraient sur un seul port. Le refaire à la main s'il est voulu.", ou_rien(&p.e.liste("member")), p.de()),
                "hard-switch" | "switch" => format!(" C'est un commutateur : hors du VDOM {}, ses ports ne sont pas repris.", p.de()),
                _ => String::new(),
            };
            let users = uniq(autres.iter().map(|x| x.de().to_string()));
            let propre = p.ip().is_some() || p.dynamique() || !siens.is_empty();
            let eteint = if p.e.est("status", "down") { " Il était éteint dans la conf lue, donc ce qu'il porte aussi." } else { "" };
            let l = autres.iter().map(|x| format!("{} (VDOM {})", x.nom(), x.de())).collect::<Vec<_>>().join(", ");
            let suite = if propre || users.len() > 1 {
                "Ce sont maintenant des équipements séparés : chacun a besoin de son propre port, raccordé au même réseau. L'indiquer pour chacun dans le tableau des interfaces."
            } else {
                "Seul ce VDOM s'en sert : il lui faut un port sur son équipement, à indiquer dans le tableau des interfaces."
            };
            let sev = if propre || users.len() > 1 || !nature.is_empty() || !eteint.is_empty() { "manual" } else { "verify" };
            o.push((self.connus(p.vdom.iter().cloned().chain(users)), point(sev, format!("Port partagé {}", p.nom()), format!("« {} » appartient au VDOM {}, mais porte {l}. {suite}{nature}{eteint}", p.nom(), p.de()))));
        }
    }

    fn sans_vdom(&self, o: &mut Vec<Constat>) {
        let l: Vec<String> = self.ports.iter().filter(|p| p.vdom.is_none() && !lit_fgt::interne(p.e)).map(|p| p.nom().to_string()).collect();
        if !l.is_empty() {
            o.push((self.vd.to_vec(), point("manual", "Interfaces sans VDOM", format!("La conf ne dit pas à quel VDOM elles appartiennent : {}. Elles sont reprises dans chaque dossier : les garder sur un seul équipement, sinon la même adresse existera plusieurs fois.", l.join(", ")))));
        }
    }

    /// VDOM annoncés sans contenu, et interfaces d'un VDOM absent : rien n'en est converti.
    fn vides(&self, o: &mut Vec<Constat>) {
        let a = |v: &str| self.ports.iter().filter(|p| p.vdom.as_deref() == Some(v)).map(|p| p.nom().to_string()).collect::<Vec<_>>();
        let annonces = uniq(self.blocs("vdom").flat_map(|n| self.edits(n)).map(|e| e.nom.clone()).filter(|n| !self.vd.contains(n)));
        for v in &annonces {
            let l = a(v);
            let suite = if l.is_empty() { String::new() } else { format!(" Ses interfaces ne sont reprises nulle part : {}.", l.join(", ")) };
            o.push((vec![], point("verify", format!("VDOM {v}"), format!("VDOM vide dans la conf lue : rien à convertir, aucun dossier.{suite}"))));
        }
        for v in uniq(self.ports.iter().filter_map(|p| p.vdom.clone())).iter().filter(|v| !self.vd.contains(v) && !annonces.contains(v)) {
            o.push((vec![], point("manual", format!("VDOM {v}"), format!("VDOM absent de la conf lue, mais cité par des interfaces : {}. Elles ne sont reprises nulle part. La sauvegarde est peut-être incomplète.", a(v).join(", ")))));
        }
        let dehors = uniq(self.t.n[0].cfg.iter().map(|c| c.0.clone()).filter(|c| c != "global" && c != "vdom"));
        if !dehors.is_empty() {
            o.push((vec![], point("manual", "Fichier", format!("Sections hors de « config global » et de « config vdom », donc non lues : {}.", premiers(&dehors, 12)))));
        }
    }

    /// Réglages globaux dont dépendent les VDOM.
    fn globaux(&self, o: &mut Vec<Constat>) {
        let l = uniq(self.globales("system vdom-exception").iter().flat_map(|n| self.edits(n)).map(|e| e.ou("object", "")).filter(|x| !x.is_empty()));
        if !l.is_empty() {
            o.push((vec![], point("verify", "Exceptions (vdom-exception)", format!("Réglages qui pouvaient différer d'un membre du cluster HA à l'autre : {}. Seule la conf de ce membre est lue : comparer avec celle de l'autre.", premiers(&l, 12)))));
        }
        for v in self.vd {
            let locaux: HashSet<&str> = self.blocs("vdom").flat_map(|n| self.edits(n)).filter(|e| e.nom == *v).flat_map(|e| &e.cfg).flat_map(|c| self.edits(&self.t.n[c.1])).map(|e| e.nom.as_str()).collect();
            let mut l = uniq(self.sections(v, "firewall policy").iter().flat_map(|n| self.edits(n)).flat_map(|e| e.sets.iter()).filter(|s| !["name", "comments", "label", "global-label"].contains(&s.0.as_str())).flat_map(|s| s.1.clone()).filter(|x| x.starts_with("g-") && !locaux.contains(x.as_str())));
            l.sort();
            if !l.is_empty() {
                o.push((vec![v.clone()], point("verify", format!("VDOM {v}"), format!("Objets globaux du FortiGate (nom en « g- »), communs à tous les VDOM : {}. À recréer sur chaque équipement qui s'en sert.", premiers(&l, 12)))));
            }
        }
    }
}
fn ou_rien(l: &[String]) -> String {
    if l.is_empty() { "aucun port".into() } else { l.join(", ") }
}

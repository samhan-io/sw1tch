//! Enchaînement complet : lecture, audit, écriture, contre-vérification et rapport.

use crate::audit::{auditer, Constat};
use crate::cible::{self, Avis, Cible, Proposition};
use crate::json::J;
use crate::modele::*;
use crate::outils::*;
use crate::verif::{Ecart, Verif};
use crate::{acces_cible, controle, ecrit_fgt, ecrit_ifs, ecrit_sns, fortios, juge_panos, juge_vip, lit_fgt, lit_panos, lit_pf, lit_sns, modeles, reseau, routage, sdwan, six, utilisateurs, vpn};
use std::collections::HashSet;

#[derive(Clone, Debug)]
pub struct Options {
    pub ifaces: Vec<LigneIface>,
    pub vdom: String,
    /// Politique de filtrage Stormshield à remplir (1 à 10).
    pub slot: i64,
    pub garder: bool,
    /// Version de FortiOS visée ; vide : version recommandée.
    pub fortios: String,
    /// Modèle de l'équipement cible, FortiGate ou Stormshield.
    pub modele: String,
    /// Conf de l'équipement cible, pour contrôler le choix des ports. Elle passe avant le modèle.
    pub cible: Option<Cible>,
    /// Version de SNS visée : elle décide de la syntaxe de BIRD. Vide : récente.
    pub sns: String,
    /// Retouches demandées, rejouées dans l'ordre sur la conf lue.
    pub retouches: Vec<crate::retouche::Op>,
}
impl Default for Options {
    fn default() -> Self {
        Options { ifaces: vec![], vdom: String::new(), slot: 9, garder: false, fortios: String::new(), modele: String::new(), cible: None, sns: String::new(), retouches: vec![] }
    }
}
#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub rules: usize,
    pub ok: usize,
    pub check: usize,
    pub manual: usize,
    pub addr: usize,
    pub svc: usize,
    pub nats: usize,
    pub routes: usize,
    pub ifaces: usize,
    pub tunnels: usize,
    /// Parmi `rules`, celles qui ne valent que pour IPv6.
    pub rules6: usize,
    /// Écarts trouvés par le contrôle IPv6.
    pub ecarts6: usize,
}
pub struct Resultat {
    pub ir: Ir,
    /// `(ligne, nature)` de chaque interface.
    pub ifaces: Vec<(LigneIface, String)>,
    pub fichiers: Vec<Fichier>,
    pub trace: Vec<Trace>,
    pub renommes: Vec<(String, String)>,
    pub audit: Vec<Constat>,
    pub verif: Option<Verif>,
    pub stats: Stats,
    /// Le FortiGate visé n'est pas dans la branche recommandée.
    pub hors_branche: bool,
    /// Ports de la cible, lus dans sa conf ou tirés de son modèle.
    pub cible: Option<Cible>,
    /// Remarques sur les noms cibles, ligne par ligne.
    pub avis: Vec<Avis>,
    pub propositions: Vec<Proposition>,
    /// Conf lue et retouchée, avant toute adaptation à la cible.
    pub lu: Ir,
    pub retouche: crate::retouche::Bilan,
}

/// `Some(true)` pour FortiGate, `Some(false)` pour Stormshield.
pub fn detecter(t: &str) -> Option<bool> {
    // En premier : une description peut contenir une ligne d'un autre produit.
    if lit_panos::produit(t).is_some() {
        return Some(false);
    }
    // pfSense et OPNsense vont vers FortiGate, comme un Stormshield.
    if lit_pf::produit(t).is_some() {
        return Some(false);
    }
    let section = |l: &str| {
        l.trim_start().strip_prefix("config ").is_some_and(|r| {
            ["system", "firewall", "vdom", "global", "router", "vpn", "user"].iter().any(|s| r.strip_prefix(s).is_some_and(|f| !f.chars().next().is_some_and(est_mot)))
        })
    };
    if t.lines().any(section) {
        return Some(true);
    }
    if crate::routage_bird::est_bird(t) {
        return Some(false);
    }
    let bas = t.to_lowercase();
    let sns = bas.contains("type_slot") || bas.contains("srctarget")
        || t.lines().any(|l| l.trim_start().strip_prefix("CONFIG ").is_some_and(|r| ["OBJECT ", "FILTER ", "NETWORK ", "IPSEC ", "OPENVPN "].iter().any(|s| r.starts_with(s))))
        || bas.lines().any(|l| ["host,", "network,", "service,", "range,", "group,"].iter().any(|s| l.starts_with(s)))
        || t.lines().any(|l| l.trim().strip_prefix('[').and_then(|l| l.strip_suffix(']')).is_some_and(lit_sns::section_iface));
    sns.then_some(false)
}

/// Conf lue, dans le sens donné. Le tableau des interfaces d'un FortiGate s'applique après.
fn lire(texte: &str, de_fgt: bool, vdom: &str, ifaces: &[LigneIface]) -> Ir {
    if de_fgt {
        lit_fgt::lire(texte, vdom)
    } else if lit_panos::produit(texte).is_some() {
        lit_panos::lire(texte, vdom, ifaces)
    } else if lit_pf::produit(texte).is_some() {
        lit_pf::lire(texte, ifaces)
    } else {
        lit_sns::lire(texte, ifaces)
    }
}

/// Complète les lignes de correspondance dont l'adresse ou le côté n'est pas précisé
/// (`None`) avec ce que dit la conf : un oubli ne doit pas changer une interface.
pub fn completer(texte: &str, de_fgt: bool, vdom: &str, lignes: &[(LigneIface, Option<bool>)]) -> Vec<LigneIface> {
    let ir = lire(texte, de_fgt, vdom, &[]);
    let mut o = vec![];
    for (l, wan) in lignes {
        o.push(completer_ligne(ir.ifaces.get(&l.src), l, *wan));
    }
    o
}
pub(crate) fn completer_ligne(lue: Option<&Iface>, l: &LigneIface, wan: Option<bool>) -> LigneIface {
    let ip = if l.ip.is_empty() { lue.and_then(|i| i.ip).map_or(String::new(), |(a, n)| format!("{}/{n}", n2ip(a))) } else { l.ip.clone() };
    LigneIface { ip, wan: wan.unwrap_or(lue.is_some_and(|i| i.wan)), ..l.clone() }
}

pub fn convertir(texte: &str, de_fgt: bool, opt: &Options) -> Resultat {
    if !de_fgt || texte.contains('\0') {
        return convertir_lu(texte, de_fgt, opt, None);
    }
    let t = lit_fgt::Arbre::lire(texte);
    let mut r = convertir_lu(texte, true, opt, Some(&t));
    r.ir.issues.splice(0..0, crate::vdom::constats_de(&t, &opt.vdom));
    // « #global_vdom=0:vd_name=root/root » : la sauvegarde d'un seul VDOM.
    let entete = texte.lines().take(20).find_map(|l| l.trim().strip_prefix("#global_vdom=0:vd_name="));
    if let Some(v) = entete.map(|v| v.split('/').next().unwrap_or(v)) {
        r.ir.issues.insert(0, point("verify", "VDOM", format!("Sauvegarde du seul VDOM « {} » : si le FortiGate en a d'autres, ils n'y sont pas. Faire la sauvegarde depuis « Global » pour les convertir ensemble.", clean(v))));
    }
    r
}
/// `arbre` : la même conf FortiGate, déjà découpée.
pub(crate) fn convertir_lu(texte: &str, de_fgt: bool, opt: &Options, arbre: Option<&lit_fgt::Arbre>) -> Resultat {
    let mut ir = arbre.map_or_else(|| lire(texte, de_fgt, &opt.vdom, &opt.ifaces), |t| lit_fgt::lire_arbre(t, &opt.vdom));
    if de_fgt {
        ir.appliquer_ifaces(&opt.ifaces);
    }
    let audit = auditer(&ir);
    let mut cible = opt.cible.clone();
    if cible.is_none() && !opt.modele.trim().is_empty() {
        let l = modeles::tous(!de_fgt);
        let m = modeles::trouver(&l, &opt.modele);
        cible = m.and_then(|m| m.cible());
        if m.is_none() {
            ir.point("verify", "Modèle de la cible", format!("Modèle « {} » inconnu, donc ignoré : les noms de ports ne sont pas contrôlés.", clean(opt.modele.trim())));
        }
        if let Some(m) = m.filter(|_| cible.is_none()) {
            ir.point("info", "Modèle de la cible", format!("Noms des ports du modèle {} non confirmés par la documentation : aucune liste proposée, à saisir à la main.", m.nom));
        }
        if let Some(c) = cible.as_ref().filter(|c| c.incertain || !c.note.is_empty()) {
            let doute = if c.incertain { "Noms système des ports non publiés pour ce modèle. " } else { "" };
            ir.point("verify", format!("Modèle {}", c.modele.as_deref().unwrap_or("")), format!("{doute}{}{}Plus sûr : charger la conf de l'équipement cible.", c.note, if c.note.is_empty() { "" } else { " " }));
        }
    }
    ir.ports_cible = cible.as_ref().map(Cible::physiques).unwrap_or_default();
    let retouche = if opt.retouches.is_empty() { Default::default() } else {
        let vdoms = if de_fgt { arbre.map_or_else(|| lit_fgt::vdoms(texte), lit_fgt::Arbre::vdoms) } else { lit_panos::vsys(texte) };
        let choisi = vdoms.iter().find(|v| **v == opt.vdom).or(vdoms.first()).cloned().unwrap_or_default();
        crate::retouche::appliquer(&mut ir, &opt.retouches, !de_fgt, &vdoms, &choisi)
    };
    let lu = ir.clone();
    if let Some(x) = ir.six.as_mut().filter(|_| !de_fgt) {
        x.sans_ecriture = fortios::visee(&opt.fortios, &opt.modele) < six::ecrit_fgt::DEPUIS;
    }
    reseau::adapter(&mut ir);
    acces_cible::juger(&mut ir, !de_fgt, &opt.sns);
    six::avec_bases(&mut ir, |ir| utilisateurs::juger(ir, !de_fgt));
    acces_cible::verrouiller(&mut ir, !de_fgt);
    ir.completer();
    six::completer6(&mut ir);
    ecrit_ifs::nommer(&mut ir, !de_fgt);
    reseau::absentes(&mut ir, !de_fgt);
    vpn::juger(&mut ir, !de_fgt);
    routage::juger(&mut ir, &opt.sns);
    if de_fgt { sdwan::juger_sns(&mut ir) } else { sdwan::juger_fgt(&mut ir) }
    if de_fgt {
        sdwan::juger_version(&mut ir, &opt.sns);
    }
    let mut s = if de_fgt { ecrit_sns::ecrire(&ir, opt.garder, opt.slot.clamp(1, 10)) } else { ecrit_fgt::ecrire(&ir, opt.garder) };
    if ir.six.is_some() {
        if de_fgt { six::ecrit_sns::ecrire(&ir, &mut s, opt.garder, opt.slot.clamp(1, 10)) } else { six::ecrit_fgt::ecrire(&ir, &mut s, opt.garder, fortios::visee(&opt.fortios, &opt.modele)) }
    }
    s.fichiers.push(if de_fgt { ecrit_ifs::stormshield(&ir, &mut s.points) } else { ecrit_ifs::fortigate(&ir, fortios::visee(&opt.fortios, &opt.modele) >= six::ecrit_fgt::DEPUIS, &mut s.points) });
    if !de_fgt {
        ecrit_fgt::defaut_double(&ir, &s.fichiers.last().unwrap().texte, &mut s.points);
    }
    s.fichiers.extend(if de_fgt { reseau::stormshield(&ir, &s.fichiers[0].texte, &mut s.points) } else { reseau::fortigate(&ir, &mut s.points) });
    if !ir.tunnels.is_empty() {
        let (f, t) = if de_fgt { vpn::stormshield(&ir, opt.slot.clamp(1, 10), &mut s.points) } else { vpn::fortigate(&ir, &mut s.points) };
        s.fichiers.push(f);
        s.trace.extend(t);
    }
    s.fichiers.extend(routage::ecrire(&ir, &opt.sns, opt.slot.clamp(1, 10), &mut s.points));
    if de_fgt && ir.six.is_some() {
        six::ecrit_sns::apres_le_bloc(&mut s.fichiers);
    }
    s.fichiers.extend(if de_fgt { utilisateurs::stormshield(&ir, &mut s.points) } else { utilisateurs::fortigate(&ir, &mut s.points) });
    let (f, t) = if de_fgt { acces_cible::stormshield(&ir) } else { acces_cible::fortigate(&ir, &mut s.points) };
    s.fichiers.extend(f);
    s.trace.extend(t);
    let mut hors_branche = false;
    if !de_fgt {
        let (p, h) = fortios::garde(&opt.fortios, &opt.modele);
        s.points.splice(0..0, p);
        hors_branche = h;
        let b = fortios::visee(&opt.fortios, &opt.modele);
        if b < (7, 4) && s.fichiers[0].texte.contains("\n        set srcintf-filter ") {
            s.points.push(point("manual", "VIP", format!("{RISQUE}des redirections ne valent que pour certaines interfaces, limite portée par « srcintf-filter ». Son effet n'est confirmé par Fortinet qu'à partir de FortiOS 7.4, et avant 7.2 deux VIP de même adresse et de mêmes ports sont refusées. Sur la branche {}.{}, contrôler chaque VIP avant la mise en service.", b.0, b.1)));
        }
    }
    ir.issues.extend(s.points);
    ir.issues.extend(crate::retouche::relire(&retouche, &ir, &s.fichiers[0].texte, !de_fgt, opt.garder));
    let (avis, propositions) = cible::verifier(&ir, cible.as_ref());
    ir.issues.extend(avis.iter().filter(|a| a.point).map(|a| point(a.sev, format!("Interface {}", a.iface), a.msg.clone())));
    ir.issues.extend(propositions.iter().map(|p| point("info", format!("Interface {}", p.iface), format!("Port proposé : « {} » ({}). Rien n'est appliqué : l'indiquer dans « Nom cible » s'il convient.", p.port, p.raison))));
    let ifaces: Vec<(LigneIface, String)> = ir.ifaces.values().map(|i| (
        LigneIface { src: i.name.clone(), dst: ir.map_if(&i.name), ip: i.ip.map_or(String::new(), |(a, l)| format!("{}/{l}", n2ip(a))), wan: i.wan },
        if ir.est_ssl(&i.name) { "VPN SSL".into() } else { i.libelle() },
    )).collect();
    let tbl: Vec<LigneIface> = ifaces.iter().map(|x| x.0.clone()).collect();
    let mut verif = (!ir.rules.is_empty()).then(|| {
        let mut v = crate::verif::verifier_origine(&lu, &ir, &s.fichiers[0].texte, !de_fgt, &tbl);
        if !de_fgt {
            v.diffs.extend(crate::verif::internet_inconnu(&lu, &ir, &s.fichiers[0].texte, &tbl));
        }
        let off: HashSet<&str> = s.trace.iter().filter(|t| t.off).map(|t| t.de.as_str()).collect();
        // Un blocage qui laisse passer n'est annoncé que si le rapport le dit.
        let muets: HashSet<&str> = s.trace.iter().filter(|t| t.off && !t.pass && !t.effet.starts_with("Blocage")).map(|t| t.de.as_str()).collect();
        v.diffs.iter_mut().for_each(|d| d.attendu |= off.contains(d.id.as_str()) && !(d.elargi && muets.contains(d.id.as_str())));
        let parle_nat = |m: &str| ["NAT", "VIP", "redirection"].iter().any(|x| m.contains(x));
        v.nat_diffs.iter_mut().for_each(|d| d.attendu = s.trace.iter().any(|t| t.de == d.id && t.flags.iter().any(|f| f.sev != "info" && parle_nat(&f.msg))));
        v
    });
    let mut croises = controle::controler_lu(texte, arbre, &opt.vdom, &lu, &ir, &s.fichiers);
    croises.extend(utilisateurs::controler(&ir, &s.fichiers));
    croises.extend(acces_cible::controler(&ir, &s.fichiers));
    if !de_fgt {
        let conf = &s.fichiers[0].texte;
        let (ecarts, points) = if ir.source == lit_panos::NOM { juge_panos::controler(texte, &opt.vdom, &ir, conf, &tbl, &s.trace) } else { juge_vip::controler(&ir, conf, &tbl, &s.trace) };
        croises.extend(ecarts);
        ir.issues.extend(points);
    }
    if !croises.is_empty() {
        verif.get_or_insert_default().diffs.extend(croises);
    }
    let mut ecarts6 = 0;
    if ir.six.is_some() {
        let p = six::verif::verifier(&ir, &crate::verif::relire(&s.fichiers[0].texte, !de_fgt, fortios::visee(&opt.fortios, &opt.modele), &tbl), &s.trace, &s.fichiers);
        ecarts6 = p.len();
        ir.issues.extend(p);
    }
    let mut par: Carte<usize> = Carte::new();
    for t in s.trace.iter().filter(|t| !t.tunnel()) {
        let w = if t.off { 2 } else { usize::from(t.flags.iter().any(|f| f.sev == "verify")) };
        let w = w.max(par.get(&t.de).copied().unwrap_or(0));
        par.set(&t.de, w);
    }
    let nb = |k: usize| par.values().filter(|&&w| w == k).count();
    let ids6: HashSet<String> = ir.six.iter().flat_map(|x| &x.rules).map(six::Regle6::id).collect();
    let stats = Stats {
        rules: par.len(), ok: nb(0), check: nb(1), manual: nb(2),
        addr: ir.addr.len() + ir.agrp.len(), svc: ir.svc.values().filter(|s| !s.auto).count() + ir.sgrp.len(),
        nats: ir.nats.iter().filter(|x| !x.keep).count(), routes: ir.routes.len(), ifaces: ir.ifaces.values().filter(|i| !matches!(i.genre, TypeIf::Inconnu | TypeIf::Tunnel)).count(), tunnels: ir.tunnels.len(),
        ecarts6,
        rules6: par.keys().filter(|k| ids6.contains(*k)).count(),
    };
    Resultat { ir, ifaces, fichiers: s.fichiers, trace: s.trace, renommes: s.renommes, audit, verif, stats, hors_branche, cible, avis, propositions, lu, retouche }
}

fn etat(t: &Trace) -> &'static str {
    if t.off {
        "À la main"
    } else if t.flags.iter().any(|f| f.sev == "verify") {
        "À vérifier"
    } else {
        "Reprise"
    }
}
pub(crate) fn niveau(s: &str) -> &'static str {
    match s {
        "manual" => "À la main",
        "verify" => "À vérifier",
        "high" => "Haute",
        "medium" => "Moyenne",
        _ => "Info",
    }
}

/// Tableau CSV, lisible dans un tableur. Une cellule qui commence par = + - @ serait prise pour une formule.
pub(crate) fn csv(l: &[Vec<String>]) -> String {
    let c = |s: &str| format!("\"{}{}\"", if s.starts_with(['=', '+', '-', '@', '\t']) { "'" } else { "" }, s.replace('"', "\"\""));
    "\u{feff}".to_string() + &l.iter().map(|r| r.iter().map(|x| c(x)).collect::<Vec<_>>().join(";")).collect::<Vec<_>>().join("\r\n")
}

impl Resultat {
    /// Accès élargis que rien n'explique dans le rapport.
    pub fn elargis(&self) -> usize {
        self.verif.as_ref().map_or(0, |v| v.diffs.iter().filter(|d| d.elargi && !d.attendu).count())
    }
    /// Règles gardées actives avec « any » ou sans une condition.
    pub fn ouvertes(&self) -> usize {
        self.trace.iter().filter(|t| t.a_regler() && t.effet == "Accès élargi").count()
    }
    /// Blocages perdus, en tout ou partie : une règle placée plus bas peut laisser passer leur trafic.
    pub fn blocages_perdus(&self) -> usize {
        self.trace.iter().filter(|t| t.a_regler() && t.effet.starts_with("Blocage")).count()
    }
    /// Points du rapport où du trafic pourrait passer en clair ou sans contrôle.
    pub fn risques(&self) -> impl Iterator<Item = &Point> {
        self.ir.issues.iter().filter(|p| p.msg.starts_with(RISQUE))
    }
    /// Écarts non expliqués, hors accès élargis.
    pub fn ecarts(&self) -> usize {
        self.verif.as_ref().map_or(0, |v| v.diffs.iter().filter(|d| !d.elargi && !d.attendu).count() + v.nat_diffs.iter().filter(|d| !d.attendu).count())
    }
    /// Ports physiques absents de la cible, ou donnés à plusieurs interfaces.
    pub fn ports_fautifs(&self) -> usize {
        self.avis.iter().filter(|a| a.bloquant).map(|a| &a.iface).collect::<HashSet<_>>().len()
    }
    /// `todo`, `check`, `ok` ou `empty`. Le moindre point à traiter à la main suffit pour `todo`.
    pub fn etat(&self) -> &'static str {
        let points = |sev: &str| self.ir.issues.iter().filter(|p| p.sev == sev).count();
        let s = &self.stats;
        if self.trace.iter().filter(|t| t.a_regler()).count() + points("manual") + self.elargis() + self.ouvertes() + self.blocages_perdus() + self.risques().count() + self.ports_fautifs() > 0 {
            "todo"
        } else if self.vide() {
            "empty"
        } else if s.check + s.manual + points("verify") + self.ecarts() > 0 {
            "check"
        } else {
            "ok"
        }
    }
    pub fn vide(&self) -> bool {
        let s = &self.stats;
        s.rules + s.addr + s.svc + s.routes + s.ifaces + s.tunnels == 0 && !self.ir.dynamique.present() && self.ir.ident.vide() && self.ir.acces.vide() && self.ir.six.is_none()
    }
    /// Rapport CSV, lisible dans un tableur.
    pub fn rapport(&self) -> String {
        let mut l = vec!["Type;Source;Nom;Résultat;État;Détail".split(';').map(str::to_string).collect::<Vec<_>>()];
        let mut ligne = |x: [&str; 6]| l.push(x.map(str::to_string).into());
        for t in self.trace.iter().filter(|t| t.a_regler()) {
            ligne(["À régler avant la mise en production", &t.de, &t.nom, &t.vers, t.effet, &t.flux]);
        }
        self.retouche.lignes().iter().for_each(|x| ligne(x.each_ref().map(String::as_str)));
        for t in &self.trace {
            ligne([if t.tunnel() { "Tunnel VPN" } else { "Règle" }, &t.de, &t.nom, &t.vers, etat(t), &t.flags.iter().map(|f| f.msg.clone()).collect::<Vec<_>>().join(" | ")]);
        }
        self.ir.issues.iter().for_each(|i| ligne(["Attention", &i.lieu, "", "", niveau(i.sev), &i.msg]));
        self.ir.skipped.iter().for_each(|(s, n)| ligne(["Non repris", s, "", "", "", &n.to_string()]));
        self.audit.iter().for_each(|a| ligne(["Audit", &a.id, a.genre, "", niveau(a.sev), &a.msg]));
        csv(&l)
    }
    pub fn json(&self) -> J {
        let t = |s: &str| J::T(s.into());
        let n = |x: usize| J::N(x as f64);
        let ecarts = |l: &[Ecart], cle: &'static str| J::L(l.iter().map(|d| J::O(vec![
            ("id", t(&d.id)), ("from", t(&d.de)), ("to", t(&d.vers)), ("count", n(d.count)), ("ex", t(&d.ex)), ("wider", J::B(d.elargi)), (cle, J::B(d.attendu)),
        ])).collect());
        let marques = |l: &[Marque]| J::L(l.iter().map(|f| J::O(vec![("sev", t(f.sev)), ("msg", t(&f.msg))])).collect());
        let s = &self.stats;
        let avis = |n: &str| J::L(self.avis.iter().filter(|a| a.iface == n).map(|a| J::O(vec![("sev", t(a.sev)), ("msg", t(&a.msg))])).collect());
        let offre = |n: &str| self.propositions.iter().find(|p| p.iface == n).map_or(J::Nul, |p| J::O(vec![("port", t(&p.port)), ("why", t(&p.raison))]));
        let [objets, regles, doubles] = crate::retouche::inventaire(&self.lu, !self.lu.fgt);
        let mut stats = vec![
            ("rules", n(s.rules)), ("ok", n(s.ok)), ("check", n(s.check)), ("manual", n(s.manual)), ("addr", n(s.addr)), ("svc", n(s.svc)), ("nats", n(s.nats)), ("routes", n(s.routes)), ("ifaces", n(s.ifaces)), ("tunnels", n(s.tunnels)),
        ];
        // Une clé de plus, même nulle, changerait le JSON des confs sans IPv6.
        if self.ir.six.is_some() {
            stats.push(("rules6", n(s.rules6)));
        }
        J::O(vec![
            objets, regles, doubles, ("edits", self.retouche.json()),
            ("target", self.cible.as_ref().map_or(J::Nul, Cible::json)),
            ("ifaces", J::L(self.ifaces.iter().map(|(i, a)| J::O(vec![("flags", avis(&i.src)), ("offer", offre(&i.src)), ("src", t(&i.src)), ("kind", t(a)), ("dst", t(&i.dst)), ("ip", t(&i.ip)), ("wan", J::B(i.wan))])).collect())),
            ("files", J::L(self.fichiers.iter().map(|f| J::O(vec![("id", t(f.id)), ("name", t(f.nom)), ("label", t(f.label)), ("text", t(&f.texte))])).collect())),
            ("trace", J::L(self.trace.iter().map(|x| J::O(vec![("from", t(&x.de)), ("name", t(&x.nom)), ("on", J::B(x.on)), ("to", t(&x.vers)), ("flags", marques(&x.flags)), ("off", J::B(x.off)), ("todo", J::B(x.a_regler())), ("effect", t(x.effet)), ("flow", t(&x.flux))])).collect())),
            ("renamed", J::L(self.renommes.iter().map(|(a, b)| J::L(vec![t(a), t(b)])).collect())),
            ("audit", J::L(self.audit.iter().map(|a| J::O(vec![("type", t(a.genre)), ("sev", t(a.sev)), ("id", t(&a.id)), ("msg", t(&a.msg))])).collect())),
            ("issues", J::L(self.ir.issues.iter().map(|i| J::O(vec![("sev", t(i.sev)), ("where", t(&i.lieu)), ("msg", t(&i.msg))])).collect())),
            ("skipped", J::L(self.ir.skipped.iter().map(|(w, k)| J::O(vec![("what", t(w)), ("count", n(*k))])).collect())),
            ("verify", self.verif.as_ref().map_or(J::Nul, |v| J::O(vec![
                ("n", n(v.n)), ("same", n(v.same)), ("diffs", ecarts(&v.diffs, "expected")), ("blind", J::B(v.aveugle)),
                ("nat", J::O(vec![("n", n(v.nat_n)), ("same", n(v.nat_same)), ("diffs", ecarts(&v.nat_diffs, "known"))])),
            ]))),
            ("stats", J::O(stats)),
            ("rapport", t(&self.rapport())),
        ])
    }
}

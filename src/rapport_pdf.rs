//! Rapport PDF à joindre au dossier de migration. Il ne contient que ce que contiennent déjà
//! le rapport CSV et les noms de fichiers : ni le texte des confs, ni aucun secret.
//!
//! `document` sert à tout rapport fait d'un titre, de parties et de tableaux.

use crate::convertir::niveau;
use crate::modele::*;
use crate::pdf::{self, date_lisible};
use crate::{compare, fgt_fgt, fortios, vdom, Options, Resultat};
use std::collections::HashSet;

pub use crate::pdf::{Bloc, Partie};

pub const NOM: &str = "rapport-migration.pdf";
pub const NOM_COMPARAISON: &str = "comparaison.pdf";
const BETA: &str = "sw1tch est en version bêta. Cette conversion n'a pas été essayée sur un équipement réel : tout relire et l'essayer sur un équipement de test avant la production.";

pub fn partie(titre: impl Into<String>, blocs: Vec<Bloc>) -> Partie {
    Partie { titre: titre.into(), sous: false, saut: false, blocs }
}
/// Tableau à colonnes `(titre, largeur relative)`. Sans ligne : la phrase `vide`.
pub fn tableau(colonnes: &[(&str, f64)], lignes: Vec<Vec<String>>, vide: &str) -> Bloc {
    if lignes.is_empty() {
        Bloc::Texte(vide.into())
    } else {
        Bloc::Tableau { colonnes: colonnes.iter().map(|c| (c.0.into(), c.1)).collect(), lignes }
    }
}
/// Le PDF : page de titre (`infos`, puis l'avertissement de version bêta) et les parties dans l'ordre.
/// `date` : secondes depuis 1970, UTC.
pub fn document(titre: &str, mut infos: Vec<(String, String)>, parties: Vec<Partie>, date: u64) -> Vec<u8> {
    infos.push(("Version de sw1tch".into(), env!("CARGO_PKG_VERSION").into()));
    infos.push(("Date".into(), date_lisible(date)));
    pdf::ecrire(&pdf::Document {
        titre: titre.into(),
        producteur: format!("sw1tch {}", env!("CARGO_PKG_VERSION")),
        infos,
        avertissements: vec![BETA.into()],
        parties,
        date,
    })
}

fn l<const N: usize>(x: [&str; N]) -> Vec<String> {
    x.map(str::to_string).into()
}
fn info(k: &str, v: impl Into<String>) -> (String, String) {
    (k.into(), v.into())
}
fn avec_fichiers(produit: &str, fichiers: &[String]) -> String {
    match fichiers {
        [] => produit.into(),
        f => format!("{produit}, fichier {}", f.join(", ")),
    }
}
fn ou<'a>(s: &'a str, defaut: &'a str) -> &'a str {
    if s.is_empty() { defaut } else { s }
}

/// Source, cible et VDOM d'une conversion par le modèle commun.
fn en_tete(r: &Resultat, opt: &Options, fichiers: &[String], vdom: &str) -> Vec<(String, String)> {
    let source = ou(r.ir.source, if r.ir.fgt { "FortiGate" } else { "Stormshield SNS" });
    let modele = if opt.modele.trim().is_empty() { String::new() } else { format!(", modèle {}", opt.modele.trim()) };
    let cible = if r.ir.fgt {
        format!("Stormshield SNS, {}{modele}", if opt.sns.is_empty() { "version non précisée".into() } else { format!("version {}", opt.sns) })
    } else {
        let v = fortios::visee(&opt.fortios, &opt.modele);
        format!("FortiGate, FortiOS {}.{}{modele}", v.0, v.1)
    };
    vec![info("Source", avec_fichiers(source, fichiers)), info("Cible", cible), info("VDOM", ou(vdom, "Non précisé"))]
}

fn etat(s: &str) -> &'static str {
    match s {
        "todo" => "À régler avant la mise en production",
        "check" => "À relire",
        "empty" => "Rien à convertir",
        _ => "Aucun point à régler",
    }
}

fn mesures(l: &[(&str, usize)]) -> Bloc {
    tableau(&[("Mesure", 3.0), ("Nombre", 1.0)], l.iter().map(|x| vec![x.0.to_string(), x.1.to_string()]).collect(), "")
}

fn risques<'a>(points: impl Iterator<Item = &'a Point>) -> Partie {
    let lignes = points.map(|p| l([&p.lieu, p.msg.trim_start_matches(RISQUE)])).collect();
    partie("Risques", vec![tableau(&[("Où", 1.0), ("Risque", 3.4)], lignes, "Aucun risque relevé.")])
}

fn fichiers_produits(l_: &[Fichier], csv: &str) -> Partie {
    let lignes = l_.iter().filter(|f| !f.texte.trim().is_empty()).map(|f| (f.nom, f.label, f.texte.as_str())).chain([("rapport-migration.csv", "Rapport en tableau", csv)])
        .map(|(nom, label, t)| l([nom, label, &t.len().to_string(), &t.lines().count().to_string()])).collect();
    partie("Fichiers produits", vec![tableau(&[("Fichier", 2.4), ("Contenu", 2.6), ("Taille (octets)", 1.1), ("Lignes", 0.8)], lignes, "Aucun fichier produit.")])
}

/// Parties d'une conversion, dans l'ordre du rapport.
fn parties(r: &Resultat) -> Vec<Partie> {
    let s = &r.stats;
    let points = |sev: &str| r.ir.issues.iter().filter(|p| p.sev == sev && !p.msg.starts_with(RISQUE)).count();
    let a_regler: Vec<&Trace> = r.trace.iter().filter(|t| t.a_regler()).collect();
    let mut o = vec![];

    let mut nombres = vec![("Règles", s.rules)];
    if r.ir.six.is_some() {
        nombres.push(("Dont règles IPv6", s.rules6));
    }
    nombres.extend([
        ("Règles reprises", s.ok), ("Règles à vérifier", s.check), ("Règles à traiter à la main", s.manual),
        ("Adresses et groupes", s.addr), ("Services et groupes", s.svc), ("Règles de NAT", s.nats), ("Routes", s.routes), ("Interfaces", s.ifaces), ("Tunnels VPN", s.tunnels),
        ("Risques", r.risques().count()), ("À régler avant la mise en production", a_regler.len()), ("Règles actives avec un accès élargi", r.ouvertes()),
        ("Accès élargis sans explication", r.elargis()), ("Blocages perdus", r.blocages_perdus()), ("Interfaces sans port valable", r.ports_fautifs()),
        ("Écarts de contre-vérification sans explication", r.ecarts()), ("Points d'attention à traiter à la main", points("manual")), ("Points d'attention à vérifier", points("verify")),
    ]);
    o.push(Partie { saut: true, ..partie("Bilan", vec![Bloc::Texte(format!("État : {}.", etat(r.etat()))), mesures(&nombres)]) });

    // Un accès élargi ou un blocage perdu est un risque, même quand il est porté par une règle.
    let mut dangers = risques(r.risques());
    let perdus: Vec<Vec<String>> = a_regler.iter().filter(|t| t.effet == "Accès élargi" || t.effet.starts_with("Blocage")).map(|t| l([&t.de, &t.nom, t.effet, &t.flux])).collect();
    if !perdus.is_empty() || r.elargis() > 0 {
        if r.risques().count() == 0 {
            dangers.blocs.clear();
        }
        if !perdus.is_empty() {
            dangers.blocs.extend([Bloc::SousTitre("Règles avec un accès élargi ou un blocage perdu".into()), tableau(&[("Règle", 0.9), ("Nom", 1.3), ("Effet", 1.2), ("Flux concerné", 3.0)], perdus, "")]);
        }
        if r.elargis() > 0 {
            dangers.blocs.push(Bloc::Alerte(format!("{} accès élargi(s) sans explication : ne pas importer avant d'avoir lu la contre-vérification.", r.elargis())));
        }
    }
    o.push(dangers);

    let mut regler = vec![tableau(
        &[("Élément", 0.9), ("Nom", 1.3), ("Devient", 1.1), ("Effet", 1.0), ("Flux concerné", 3.0)],
        a_regler.iter().map(|t| l([&t.de, &t.nom, &t.vers, t.effet, &t.flux])).collect(),
        "Aucune règle ni tunnel sans traduction fidèle.",
    )];
    let ports: Vec<String> = r.avis.iter().filter(|a| a.bloquant).map(|a| format!("Interface {} : {}", a.iface, a.msg)).collect();
    if !ports.is_empty() {
        regler.extend([Bloc::SousTitre("Ports de la cible".into()), Bloc::Liste(ports)]);
    }
    if r.elargis() > 0 {
        regler.push(Bloc::Texte(format!("{} accès élargi(s) sans explication : voir la contre-vérification.", r.elargis())));
    }
    if points("manual") > 0 {
        regler.push(Bloc::Texte(format!("{} point(s) d'attention sont aussi à traiter à la main : voir les points d'attention.", points("manual"))));
    }
    regler.push(Bloc::Signature);
    o.push(partie("À régler avant la mise en production", regler));

    if !r.retouche.ops.is_empty() {
        let lignes = r.retouche.lignes().into_iter().map(|[_, n, quoi, fait, _, detail]| vec![n, quoi, fait, detail]).collect();
        let m = &r.retouche.flux;
        o.push(partie("Retouches", vec![
            Bloc::Texte("Changements demandés sur la conf lue, rejoués dans cet ordre avant la conversion.".into()),
            tableau(&[("N°", 0.4), ("Retouche", 2.6), ("Résultat", 1.0), ("Détail", 3.0)], lignes, ""),
            Bloc::Texte(format!("{} flux d'essai comparés avec et sans les retouches, {} de même issue. {} accès ouvert(s), {} accès fermé(s).", m.n, m.same, m.ouverts.len(), m.fermes.len())),
        ]));
    }

    o.push(partie("Contre-vérification", match &r.verif {
        None if r.ir.six.is_some() => vec![Bloc::Texte("Aucune règle IPv4 : aucun flux d'essai IPv4 rejoué.".into())],
        None => vec![Bloc::Texte("Aucune règle : aucun flux d'essai rejoué.".into())],
        Some(v) => {
            let mut b = vec![Bloc::Texte(format!("La conf produite a été relue. {} flux d'essai ont été rejoués des deux côtés, {} ont la même issue. Pour le NAT : {} flux, {} de même issue. Ces essais ne couvrent pas tous les cas.", v.n, v.same, v.nat_n, v.nat_same))];
            if v.aveugle {
                b.push(Bloc::Alerte("Aucune adresse d'interface connue : la contre-vérification voit moins de choses.".into()));
            }
            for (titre, ecarts, vide) in [("Filtrage", &v.diffs, "Aucun écart de filtrage."), ("NAT", &v.nat_diffs, "Aucun écart de NAT.")] {
                b.push(Bloc::SousTitre(titre.into()));
                let lignes = ecarts.iter().map(|d| l([
                    &d.id, &d.de, &d.vers, &d.count.to_string(), &d.ex,
                    if d.elargi { "Élargi" } else { "Autre" },
                    if d.attendu { "Oui" } else { "Non" },
                ])).collect();
                b.push(tableau(&[("Règle", 0.9), ("Conf lue", 1.1), ("Conf produite", 1.1), ("Flux", 0.5), ("Exemple", 2.6), ("Accès", 0.7), ("Expliqué", 0.8)], lignes, vide));
            }
            b
        }
    }));
    if let (Some(six), Some(p)) = (&r.ir.six, o.last_mut()) {
        // Un écart annoncé n'est pas recompté par le contrôle : il se lit ici.
        let ids: HashSet<String> = six.rules.iter().map(crate::six::Regle6::id).collect();
        let lignes: Vec<&Trace> = r.trace.iter().filter(|t| ids.contains(&t.de)).collect();
        let nb = |f: &dyn Fn(&Trace) -> bool| lignes.iter().filter(|t| f(t)).count();
        let absente = |t: &Trace| t.vers == "Non écrite";
        let non_ecrites = nb(&absente);
        let pertes: Vec<String> = [
            ("non écrites", non_ecrites), ("avec un accès élargi", nb(&|t| t.off && !absente(t) && t.effet == "Accès élargi")), ("dont le blocage est absent ou incomplet", nb(&|t| t.off && !absente(t) && t.effet.starts_with("Blocage"))), ("écrites mais coupées", nb(&|t| t.off && !absente(t) && t.effet == "Flux coupé")),
        ].iter().filter(|x| x.1 > 0).map(|(m, n)| format!("Règles IPv6 {m} : {n}.")).collect();
        let n = s.ecarts6;
        let rejeu = if n > 0 {
            format!("La partie IPv6 a été contrôlée à part : {n} écart(s) que rien n'annonce, à lire dans les risques et les points d'attention.")
        } else if non_ecrites > 0 && non_ecrites == lignes.len() {
            "Aucune règle IPv6 n'est écrite : il n'y a rien à rejouer.".into()
        } else if pertes.is_empty() {
            "Les règles IPv6 ont été rejouées à part : aucun écart.".into()
        } else {
            "Les règles IPv6 ont été rejouées à part : aucun autre écart que ceux annoncés ci-dessous.".into()
        };
        p.blocs.extend([Bloc::SousTitre("IPv6".into()), Bloc::Texte(rejeu)]);
        p.blocs.extend(pertes.into_iter().map(Bloc::Texte));
    }

    let mut autres: Vec<&Point> = r.ir.issues.iter().filter(|p| !p.msg.starts_with(RISQUE)).collect();
    autres.sort_by_key(|p| match p.sev { "manual" => 0, "verify" => 1, _ => 2 });
    let mut b = vec![tableau(&[("Niveau", 0.9), ("Où", 1.3), ("Point", 4.2)], autres.iter().map(|p| l([niveau(p.sev), &p.lieu, &p.msg])).collect(), "Aucun autre point d'attention.")];
    if !r.ir.skipped.is_empty() {
        b.extend([Bloc::SousTitre("Non repris".into()), tableau(&[("Section ou élément", 4.0), ("Nombre", 1.0)], r.ir.skipped.iter().map(|(s, n)| l([s, &n.to_string()])).collect(), "")]);
    }
    o.push(partie("Points d'attention", b));

    let colonnes = [("Élément", 0.9), ("Nom", 1.5), ("Devient", 1.1), ("État", 0.9), ("Remarques", 3.6)];
    let traces = |tunnel: bool| r.trace.iter().filter(|t| t.tunnel() == tunnel).map(|t| {
        let etat = if t.off { "À la main" } else if t.flags.iter().any(|f| f.sev == "verify") { "À vérifier" } else { "Reprise" };
        let nom = if t.on { t.nom.clone() } else { format!("{} (désactivée)", t.nom).trim().to_string() };
        l([&t.de, &nom, &t.vers, etat, &t.flags.iter().map(|f| f.msg.as_str()).collect::<Vec<_>>().join(" | ")])
    }).collect::<Vec<_>>();
    o.push(partie("Règles", vec![tableau(&colonnes, traces(false), "Aucune règle.")]));
    o.push(partie("Tunnels", vec![tableau(&colonnes, traces(true), "Aucun tunnel VPN.")]));

    let mut b = vec![tableau(
        &[("Source", 1.4), ("Nature", 1.6), ("Cible", 1.4), ("Adresse", 1.5), ("Côté", 0.5)],
        r.ifaces.iter().map(|(i, k)| l([&i.src, ou(k, "Non précisée"), &i.dst, &i.ip, if i.wan { "WAN" } else { "LAN" }])).collect(),
        "Aucune interface.",
    )];
    let avis: Vec<String> = r.avis.iter().map(|a| format!("{} : {}", a.iface, a.msg)).collect();
    if !avis.is_empty() {
        b.extend([Bloc::SousTitre("Remarques sur les ports".into()), Bloc::Liste(avis)]);
    }
    o.push(partie("Interfaces et ports", b));

    o.push(partie("Renommages", vec![tableau(&[("Nom lu", 1.0), ("Nom écrit", 1.0)], r.renommes.iter().map(|(a, b)| l([a, b])).collect(), "Aucun objet renommé.")]));
    o.push(partie("Audit de la source", vec![tableau(
        &[("Niveau", 0.8), ("Constat", 1.2), ("Règle", 0.8), ("Détail", 3.6)],
        r.audit.iter().map(|a| l([niveau(a.sev), a.genre, &a.id, &a.msg])).collect(),
        "L'audit ne relève rien.",
    )]));
    o.push(fichiers_produits(&r.fichiers, &r.rapport()));
    o
}

/// Rapport d'une conversion. `fichiers` : noms des fichiers lus, sans dossier.
pub fn conversion(r: &Resultat, opt: &Options, fichiers: &[String], date: u64) -> Vec<u8> {
    document("Rapport de migration", en_tete(r, opt, fichiers, &opt.vdom), parties(r), date)
}

fn equipement(points: &[&Point]) -> Partie {
    let lignes = points.iter().map(|p| l([niveau(p.sev), &p.lieu, p.msg.trim_start_matches(RISQUE)])).collect();
    partie("Équipement entier (tous les VDOM)", vec![tableau(&[("Niveau", 0.9), ("Où", 1.3), ("Point", 4.2)], lignes, "Rien d'autre à signaler pour l'équipement entier.")])
}

/// Rapport d'un seul VDOM, avec ce qui concerne l'équipement entier et n'est pas déjà dans le sien.
pub fn un_vdom(u: &vdom::Un, lot: &vdom::Lot, opt: &Options, fichiers: &[String], date: u64) -> Vec<u8> {
    let mut p = parties(&u.r);
    let reste: Vec<&Point> = lot.points.iter().filter(|x| !u.r.ir.issues.iter().any(|y| y.lieu == x.lieu && y.msg == x.msg)).collect();
    p.push(equipement(&reste));
    document(&format!("Rapport de migration, VDOM {}", u.nom), en_tete(&u.r, opt, fichiers, &u.nom), p, date)
}

/// Un seul PDF pour tous les VDOM : la synthèse, puis le rapport de chacun.
pub fn vdoms(lot: &vdom::Lot, opt: &Options, fichiers: &[String], date: u64) -> Vec<u8> {
    let noms: Vec<&str> = lot.vdoms.iter().map(|u| u.nom.as_str()).collect();
    let synthese = lot.vdoms.iter().map(|u| {
        let (s, r) = (&u.r.stats, &u.r);
        l([&u.nom, &u.dossier, &s.rules.to_string(), &s.check.to_string(), &s.manual.to_string(), &(r.ouvertes() + r.elargis()).to_string(), &r.risques().count().to_string(), etat(r.etat())])
    }).collect();
    let mut p = vec![
        Partie { saut: true, ..partie("Synthèse des VDOM", vec![
            Bloc::Texte("Chaque VDOM est converti pour son propre Stormshield. Ne pas réunir leurs fichiers sur un seul équipement.".into()),
            tableau(&[("VDOM", 1.3), ("Dossier", 1.3), ("Règles", 0.7), ("À vérifier", 0.8), ("À la main", 0.8), ("Accès élargis", 0.8), ("Risques", 0.7), ("État", 2.0)], synthese, "Aucun VDOM."),
        ]) },
        equipement(&lot.points.iter().collect::<Vec<_>>()),
    ];
    for u in &lot.vdoms {
        p.push(Partie { saut: true, ..partie(format!("VDOM {}", u.nom), vec![Bloc::Texte(format!("Fichiers dans le dossier « {} ».", u.dossier))]) });
        p.extend(parties(&u.r).into_iter().map(|x| Partie { sous: true, saut: false, ..x }));
    }
    let en_tete = lot.vdoms.first().map_or_else(Vec::new, |u| en_tete(&u.r, opt, fichiers, &noms.join(", ")));
    document("Rapport de migration", en_tete, p, date)
}

/// Rapport d'une conversion FortiGate vers FortiGate.
pub fn meme_marque(r: &fgt_fgt::Resultat, fichiers: &[String], date: u64) -> Vec<u8> {
    let s = &r.stats;
    let source = if r.de.is_empty() { "FortiGate, version non lue".into() } else { format!("FortiGate, FortiOS {}", r.de) };
    let modele = r.cible.as_ref().and_then(|c| c.modele.as_deref()).map_or(String::new(), |m| format!(", modèle {m}"));
    let infos = vec![
        info("Source", avec_fichiers(&source, fichiers)),
        info("Cible", format!("FortiGate, FortiOS {}{modele}", r.vers)),
        info("VDOM", if r.vdoms.is_empty() { "Aucun".into() } else { r.vdoms.join(", ") }),
    ];
    let endroit = |v: &str, s: &str| if v.is_empty() || v == "global" { s.to_string() } else { format!("VDOM {v}, {s}") };
    let mut p = vec![
        Partie { saut: true, ..partie("Bilan", vec![
            Bloc::Texte(format!("État : {}.", etat(r.etat()))),
            mesures(&[
                ("Règles", s.regles), ("Règles reprises", s.reprises), ("Règles à vérifier", s.a_verifier), ("Règles à traiter à la main", s.a_la_main),
                ("Sections", s.sections), ("Interfaces", s.interfaces), ("Interfaces renommées", s.renommees), ("Secrets à ressaisir", s.secrets), ("Sections inconnues", s.inconnues),
                ("Risques", r.risques().count()), ("Interfaces sans port valable", r.ports_fautifs()),
            ]),
        ]) },
        risques(r.risques()),
    ];

    let mains = r.regles.iter().filter(|x| x.etat() == "À la main").map(|x| l([&endroit(&x.vdom, &x.section), &x.de, &x.nom, &x.marques.iter().map(|m| m.msg.as_str()).collect::<Vec<_>>().join(" | ")])).collect();
    p.push(partie("À régler avant la mise en production", vec![
        Bloc::SousTitre("Secrets à ressaisir".into()),
        tableau(&[("Où", 2.0), ("À faire", 3.6)], r.ressaisies().map(|(a, b)| vec![a, b]).collect(), "Aucun secret à ressaisir."),
        Bloc::SousTitre("Règles à traiter à la main".into()),
        tableau(&[("Section", 1.4), ("N°", 0.6), ("Nom", 1.4), ("Remarques", 3.6)], mains, "Aucune règle à traiter à la main."),
        Bloc::Signature,
    ]));
    p.push(partie("Contre-vérification", vec![Bloc::Texte(format!(
        "{} réglages et entrées comparés, {} trouvés justes, {} différence(s) inexpliquée(s). {} flux d'essai, {} de même issue. Ces essais ne couvrent pas tous les cas.",
        s.compares, s.pareils, s.ecarts, s.flux, s.flux_pareils
    ))]));
    p.push(partie("Points d'attention", vec![tableau(
        &[("Niveau", 0.9), ("Où", 1.3), ("Point", 4.2)],
        r.points.iter().filter(|x| !x.msg.starts_with(RISQUE)).map(|x| l([niveau(x.sev), &x.lieu, &x.msg])).collect(),
        "Aucun autre point d'attention.",
    )]));
    p.push(partie("Règles", vec![tableau(
        &[("Section", 1.4), ("N°", 0.6), ("Nom", 1.4), ("Devient", 0.7), ("État", 0.9), ("Remarques", 2.6)],
        r.regles.iter().map(|x| l([&endroit(&x.vdom, &x.section), &x.de, &x.nom, &x.vers, x.etat(), &x.marques.iter().map(|m| m.msg.as_str()).collect::<Vec<_>>().join(" | ")])).collect(),
        "Aucune règle.",
    )]));
    p.push(partie("Tunnels", vec![Bloc::Texte("Pas de liste à part : les tunnels restent dans la conf produite, leurs clés sont dans les secrets à ressaisir.".into())]));
    // Sans VDOM, la colonne resterait vide.
    let de = usize::from(r.vdoms.is_empty());
    let mut b = vec![tableau(
        &[("VDOM", 1.0), ("Source", 1.3), ("Nature", 1.5), ("Cible", 1.3), ("Adresse", 1.5)][de..],
        r.ifaces.iter().map(|(v, i, k)| l([v, &i.src, k, &i.dst, &i.ip])[de..].to_vec()).collect(),
        "Aucune interface.",
    )];
    let avis: Vec<String> = r.avis.iter().map(|a| format!("{} : {}", a.iface, a.msg)).collect();
    if !avis.is_empty() {
        b.extend([Bloc::SousTitre("Remarques sur les ports".into()), Bloc::Liste(avis)]);
    }
    p.push(partie("Interfaces et ports", b));
    p.push(partie("Renommages", vec![tableau(
        &[("Port lu", 1.0), ("Port écrit", 1.0)],
        r.ifaces.iter().filter(|x| x.1.src != x.1.dst && !x.1.dst.is_empty()).map(|x| l([&x.1.src, &x.1.dst])).collect(),
        "Aucun port renommé.",
    )]));
    p.push(partie("Audit de la source", vec![Bloc::Texte("Pas d'audit de la source pour une conversion FortiGate vers FortiGate.".into())]));
    p.push(fichiers_produits(&r.fichiers, &r.rapport()));
    document("Rapport de migration", infos, p, date)
}

/// Rapport d'une comparaison : les accès d'abord, puis les risques, les points et les changements.
pub fn comparaison(c: &compare::Comparaison, date: u64) -> Vec<u8> {
    let regle = |r: &str| if r.is_empty() { String::new() } else { format!("Règle {r}") };
    let acces = |x: &[compare::Acces], vide: &str| tableau(
        &[("VDOM", 0.7), ("Règle", 0.9), ("Exemple", 2.6), ("Flux", 0.5), ("Avant", 1.5), ("Après", 1.5)],
        x.iter().map(|x| l([&x.vdom, &regle(&x.regle), &x.ex, &x.count.to_string(), &x.avant, &x.apres])).collect(), vide,
    );
    let points = |x: &[compare::PointLu], risque: bool, vide: &str| tableau(
        &[("VDOM", 0.7), ("Niveau", 0.9), ("Où", 1.3), ("Point", 4.0)],
        x.iter().filter(|p| !risque || p.risque).map(|p| l([&p.vdom, niveau(p.sev), &p.lieu, p.msg.trim_start_matches(RISQUE)])).collect(), vide,
    );
    let mut bilan = vec![Bloc::Texte(c.bilan()), Bloc::Texte("Ces essais ne couvrent pas tous les cas.".into())];
    if c.aveugle {
        bilan.push(Bloc::Alerte("Des adresses d'interface manquent : le chemin des flux est supposé.".into()));
    }
    let vdoms: Vec<String> = c.vdoms.iter().filter(|v| v.1 == "added" || v.1 == "removed").map(|(n, e)| format!("VDOM {n} {}", if *e == "added" { "ajouté" } else { "retiré" })).collect();
    bilan.extend([vdoms, c.notes.clone()].into_iter().filter(|l| !l.is_empty()).map(Bloc::Liste));
    let changes = c.elements.iter().flat_map(|x| {
        let (quoi, change) = (compare::partie(x.cat), compare::changement(x.change));
        let seul = x.champs.is_empty().then(|| l([&x.vdom, quoi, change, &x.nom, "", &x.avant, &x.apres]));
        seul.into_iter().chain(x.champs.iter().map(move |f| l([&x.vdom, quoi, change, &x.nom, f.nom, &f.avant, &f.apres])))
    }).collect();
    let mut parties = vec![
        Partie { saut: true, ..partie("Bilan", bilan) },
        partie("Accès ouverts", vec![acces(&c.ouverts, "Aucun accès ouvert dans les flux d'essai.")]),
        partie("Risques apparus", vec![points(&c.nouveaux, true, "Aucun risque apparu.")]),
        partie("Accès fermés", vec![acces(&c.fermes, "Aucun accès fermé dans les flux d'essai.")]),
        partie("Changements", vec![tableau(&[("VDOM", 0.7), ("Partie", 0.9), ("Changement", 0.9), ("Nom", 1.2), ("Détail", 0.9), ("Avant", 1.6), ("Après", 1.6)], changes, "Aucun changement.")]),
        partie("Points d'attention apparus", vec![points(&c.nouveaux, false, "Aucun.")]),
        partie("Points d'attention disparus", vec![points(&c.partis, false, "Aucun.")]),
        partie("Fichiers", vec![tableau(&[("VDOM", 1.0), ("Fichier", 2.5), ("Lignes ajoutées", 1.0), ("Lignes retirées", 1.0)], c.fichiers.iter().map(|f| l([&f.vdom, &f.nom, &f.ajouts.to_string(), &f.retraits.to_string()])).collect(), "Aucun fichier modifié.")]),
    ];
    // Sans VDOM, la première colonne resterait vide.
    if c.vdoms.is_empty() {
        for b in parties.iter_mut().flat_map(|p| &mut p.blocs) {
            if let Bloc::Tableau { colonnes, lignes } = b {
                colonnes.remove(0);
                lignes.iter_mut().for_each(|l| drop(l.remove(0)));
            }
        }
    }
    document("Comparaison de deux conversions", vec![info("Avant", &c.a.label), info("Après", &c.b.label)], parties, date)
}

//! Écriture de la partie IPv6 pour un Stormshield.
//!
//! Une règle Stormshield n'a pas de version d'IP : sa famille vient de ses objets, et rien ne dit que « any » se limite
//! à IPv4. Deux conséquences. Chaque règle IPv6 a au moins un côté fait d'adresses IPv6 seulement, sinon elle vaudrait
//! aussi pour IPv4. Et le bloc IPv6 se ferme par deux blocages, sinon un « any » IPv4, plus bas, ouvrirait IPv6.

use super::ecrit_fgt::{ajouter, elargir, lieu_route, reprise_par, sortie_de, vider, Bout, Forme, Objets, REBUT};
use super::*;
use crate::ecrit_sns::{com, complet, entree_par, q, Services as Svcs};
use crate::ecrit_ifs::nom_sur;

const FERMETURE: &str = "Fermeture du bloc IPv6 : a garder avant les regles IPv4";

/// Une ligne de règle par famille de protocole.
#[derive(Clone, Default)]
struct Ligne {
    /// « ipproto=… », précédé d'une espace.
    proto: String,
    port: Option<String>,
}

/// Ajoute la partie IPv6 à ce que `ecrit_sns::ecrire` vient d'écrire. Appelée seulement si `ir.six` existe.
///
/// `s.fichiers[0]` a les objets et les règles, `s.fichiers[1]` les routes, `s.fichiers[2]` les objets en CSV. Le bloc IPv6
/// et ses deux blocages de fermeture vont en tête de la politique `slot`, même sans règle IPv6. À cet instant, `s.trace`
/// et `s.points` ne viennent que de la partie IPv4 : les numéros de règle qu'ils citent sont à décaler ici.
/// `s.noms` : noms déjà donnés, communs aux deux familles. `garder` : écrire aussi les objets inutilisés.
pub fn ecrire(ir: &Ir, s: &mut Sortie, garder: bool, slot: i64) {
    let Some(six) = ir.six.as_deref() else { return };
    let Sortie { fichiers, trace, renommes, points, noms } = s;
    let mut sv = Svcs::reprendre(ir, std::mem::replace(&mut noms.svc, Nommeur::new(60, true)));
    let mut ob = Objets::new(ir, six, true, &mut noms.addr);
    let tout = ob.tout();
    let (mut regles, mut traces, mut neufs): (Vec<String>, Vec<Trace>, Vec<Point>) = (vec![], vec![], vec![]);
    let mut place_s = false;
    let bloque = |src: &str, dst: &str, log: &str, c: &str| format!("CONFIG FILTER RULE INSERT index={slot} type=filter state=on action=block loglevel={log} srctarget={src} srcif=any dsttarget={dst} dstif=any dstport=any comment=\"{c}\"");

    // Réseaux joints par un tunnel, dont la partie IPv6 n'est pas reprise : rien ne doit partir en clair.
    let coupes = par_tunnel(ir, six);
    if !coupes.is_empty() {
        let b = Bout { plages: coupes, base: "TUN_v6".into(), ..Default::default() };
        let dst = ob.noms(&b).join(",");
        regles.push(bloque(&tout, &dst, "log", "Partie IPv6 d'un tunnel IPsec, non reprise : a retirer une fois le tunnel actif"));
        neufs.push(point("verify", "Tunnels IPsec", "Règle 1 ajoutée : elle bloque les réseaux IPv6 joints par un tunnel, dont la partie IPv6 n'est pas reprise. Ce trafic partirait en clair. La retirer une fois le tunnel refait."));
    }
    let mut typees = false;
    let (wans, inconnus) = (ir.wans(), internes_inconnus(ir, six));
    for x in &six.rules {
        let mut r = x.clone();
        let mut bouts = [ob.bout(&r.src, r.src_neg, false), if r.base.vide { Bout::default() } else { ob.bout(&r.dst, r.dst_neg, false) }];
        for (i, nom) in ["source", "destination"].iter().enumerate() {
            if bouts[i].internet {
                if r.base.pass {
                    elargir(&mut r, format!("« internet » en {nom} devient tout IPv6, réseaux internes compris, car ils ne sont pas connus. À restreindre."));
                } else {
                    vider(&mut r, &format!("« internet » en {nom}, sans réseau interne pour le définir"));
                }
                bouts[i] = Bout { tout: true, ..Default::default() };
            } else if !bouts[i].tout && bouts[i].rien.is_none() && !r.base.vide {
                let (l, neg, par) = if i == 0 { (&r.src, r.src_neg, &r.base.sif) } else { (&r.dst, r.dst_neg, &r.base.dif) };
                let bornee = !par.is_empty() && par.iter().all(|n| wans.contains(n) && !ir.ifaces.get(n).is_some_and(|i| i.mixte));
                if ob.cite_internet(l) {
                    douter(&mut r, nom, neg, bornee, &inconnus);
                }
            }
            if let Some(m) = bouts[i].rien.filter(|_| !r.base.vide) {
                vider(&mut r, &format!("{nom}, {m}"));
            }
        }
        // Un nom DNS vaut pour les deux familles, et « tout sauf lui » aussi.
        let double = |b: &Bout| !b.tout && (b.nie || b.noms.iter().flat_map(|n| ob.feuilles(n)).any(|n| ob.res.cote(&[n], false).noms.iter().any(|x| x.starts_with("fqdn:"))));
        if !r.base.vide && double(&bouts[0]) && double(&bouts[1]) {
            if r.base.pass {
                if r.base.origine.is_empty() {
                    r.base.origine = r.flux();
                }
                elargir(&mut r, "source remplacée par toutes les adresses IPv6. Avec un nom DNS des deux côtés, la règle vaudrait aussi pour IPv4. À restreindre.".into());
                bouts[0] = Bout { tout: true, ..Default::default() };
            } else {
                vider(&mut r, "un nom DNS des deux côtés vaudrait aussi pour IPv4");
            }
        }
        let mut cites = vec![];
        for b in &bouts {
            let l = ob.noms(b);
            // « ! » devant une liste ne nie que son premier élément : un groupe lève le doute.
            cites.push(if b.nie && l.len() > 1 { format!("!{}", ob.grouper(&b.base, l)) } else { format!("{}{}", if b.nie { "!" } else { "" }, l.join(",")) });
        }
        if cites.iter().any(|c| c.is_empty() || c == "!") && !r.base.vide {
            vider(&mut r, "aucun objet à écrire");
        }
        let mut lignes = familles(ir, six, &mut sv, &mut r, &mut typees);
        if lignes.is_empty() {
            if !r.base.vide {
                vider(&mut r, "aucun service");
            }
            place_s = true;
            lignes.push(Ligne { port: Some(PLACE_S.into()), ..Default::default() });
        }
        if r.base.vide {
            cites[1] = ob.place();
        }
        if cites[0].is_empty() || cites[0] == "!" {
            cites[0] = ob.place();
        }
        let b = &r.base;
        let man = manuel(&b.flags);
        let titre = if b.name.is_empty() { String::new() } else { format!(" rulename={}", com(&b.name)) };
        let suite = if b.comment.is_empty() { String::new() } else { format!(" - {}", b.comment) };
        let ifs = |l: &[String]| if l.is_empty() { vec!["any".to_string()] } else { uniq(l.iter().map(|n| ir.map_if(n))) };
        let qui = b.qui.as_ref().map(|q| q.cible.clone()).filter(|l| !l.is_empty()).unwrap_or(vec![String::new()]);
        let premier = regles.len() + 1;
        for si in ifs(&b.sif) {
            for di in ifs(&b.dif) {
                for f in &lignes {
                    for u in &qui {
                        regles.push(format!(
                            "CONFIG FILTER RULE INSERT index={slot} type=filter state={} action={} loglevel={}{u} srctarget={} srcif={} dsttarget={} dstif={}{} dstport={}{titre} comment={}",
                            if b.on { "on" } else { "off" }, if b.pass { "pass" } else { "block" }, if b.log { "log" } else { "none" },
                            cites[0], entree_par(&si), cites[1], q(&di), f.proto, f.port.as_deref().unwrap_or("any"),
                            com(&format!("{}FGT politique {}{suite}", if man { "[A VERIFIER] " } else { "" }, r.id())),
                        ));
                    }
                }
            }
        }
        traces.push(r.trace(numeros(premier, regles.len())));
    }
    let k = regles.len() + 2;
    regles.extend([bloque(&tout, "any", "none", FERMETURE), bloque("any", &tout, "none", FERMETURE)]);
    if garder {
        ob.garder();
    }

    // Les objets avant leur activation, les règles avant toutes les autres.
    let (mut cli, mut csv) = (vec![], vec![]);
    for o in &ob.objets {
        let (x, y) = objet(&o.nom, &o.forme, &o.comment);
        cli.push(x);
        csv.push(y);
    }
    for (n, m, c) in &ob.groupes {
        cli.push(format!("CONFIG OBJECT GROUP NEW name={n} comment={}", com(c)));
        cli.extend(m.iter().map(|x| format!("CONFIG OBJECT GROUP ADDTO group={n} node={x}")));
        csv.push(format!("group,{n},\"{}\",{}", m.join(","), com(c)));
    }
    let mut lignes: Vec<String> = fichiers[0].texte.lines().map(str::to_string).collect();
    if place_s && !lignes.iter().any(|l| l.starts_with(&format!("CONFIG OBJECT SERVICE NEW name={PLACE_S} "))) {
        sv.cli.push(format!("CONFIG OBJECT SERVICE NEW name={PLACE_S} port=1 proto=tcp comment=\"Service provisoire : a remplacer\""));
        sv.csv.push(format!("service,{PLACE_S},tcp,1,,\"Service provisoire : a remplacer\""));
    }
    cli.append(&mut sv.cli);
    csv.append(&mut sv.csv);
    let debut = lignes.iter().position(|l| l.starts_with("CONFIG FILTER ")).unwrap_or(lignes.len());
    let active = lignes[..debut].iter().rposition(|l| l == "CONFIG OBJECT ACTIVATE").unwrap_or(debut);
    lignes.splice(debut..debut, regles);
    lignes.splice(active..active, cli);
    fichiers[0].texte = lignes.join("\n") + "\n";
    if let Some(f) = fichiers.iter_mut().find(|f| f.id == "csv") {
        // Sans objet IPv4, ce fichier n'a qu'une ligne vide.
        if f.texte.trim().is_empty() {
            f.texte.clear();
        }
        ajouter(&mut f.texte, &(csv.join("\n") + "\n"));
    }

    // Les numéros annoncés pour les règles IPv4.
    for t in trace.iter_mut() {
        t.vers = decaler(&t.vers, k);
    }
    for p in points.iter_mut() {
        if let Some(suite) = p.msg.strip_prefix("Règle 1 ajoutée") {
            p.msg = format!("Règle {} ajoutée{suite}", k + 1);
        }
    }
    trace.append(&mut traces);

    points.push(point("manual", "IPv6", "Avant l'import, activer IPv6 sur le Stormshield (Configuration, Réseau, onglet des paramètres réseau) : aucune commande ne le fait ici. L'interface web présente ce choix comme irréversible, sauf retour à la configuration d'usine : faire une sauvegarde avant. Si IPv6 est activé après l'import, importer à nouveau : des objets ou des règles IPv6 ont pu être refusés, dont les deux blocages de fermeture."));
    points.push(point("verify", "IPv6", format!("La politique commence par {k} règle(s) pour IPv6. Les deux dernières, {} et {k}, bloquent tout autre trafic IPv6 : sans elles, un « any » écrit pour IPv4 pourrait l'ouvrir. Les garder à cette place. Les règles IPv4 commencent au numéro {}.", k - 1, k + 1)));
    if typees {
        points.push(point("verify", "IPv6", "ICMPv6 est écrit par son numéro de protocole (58), avec « icmptype ». Le manuel de Stormshield ne dit pas si ce type est accepté hors d'ICMP : relire les messages d'erreur à l'import. Si l'équipement ignore ce type, la règle laisse passer tout ICMPv6."));
    }
    points.append(&mut neufs);
    points.append(&mut ob.points);
    renommes.append(&mut ob.renommes);
    let r = routes(ir, six, ob.na, points);
    if !r.is_empty() {
        ajouter(&mut fichiers[1].texte, &(r.join("\n") + "\n"));
    }
    noms.svc = sv.noms;
}
fn numeros(a: usize, b: usize) -> String {
    if a == b { format!("Règle {a}") } else { format!("Règles {a} à {b}") }
}
/// « Règle 3 » ou « Règles 3 à 5 », `k` rangs plus bas.
fn decaler(t: &str, k: usize) -> String {
    let n = |s: &str| s.parse::<usize>().ok().map(|n| n + k);
    if let Some(a) = t.strip_prefix("Règle ").and_then(n) {
        return format!("Règle {a}");
    }
    match t.strip_prefix("Règles ").and_then(|x| x.split_once(" à ")).and_then(|(a, b)| n(a).zip(n(b))) {
        Some((a, b)) => format!("Règles {a} à {b}"),
        None => t.into(),
    }
}
/// Les règles du routage dynamique s'ajoutent en tête, avec « position=1 ». Leurs objets `Network_x` et `Firewall_x`
/// valent aussi pour IPv6 : elles passent après le bloc IPv6, et toujours avant les autres règles.
pub fn apres_le_bloc(fichiers: &mut [Fichier]) {
    let k = fichiers.first().map_or(0, |f| f.texte.lines().filter(|l| l.starts_with("CONFIG FILTER RULE INSERT ")).enumerate().filter(|x| x.1.ends_with(&format!("comment=\"{FERMETURE}\""))).map(|x| x.0 + 1).last().unwrap_or(0));
    for f in fichiers.iter_mut().filter(|f| f.id == "bird-regles") {
        f.texte = f.texte.replace(" position=1 type=filter ", &format!(" position={} type=filter ", k + 1));
    }
}

/// Commande de création et ligne CSV.
fn objet(n: &str, f: &Forme, c: &str) -> (String, String) {
    let c = com(c);
    match f {
        Forme::Fqdn(_) => (format!("CONFIG OBJECT FQDN NEW name={n} ipv6={} comment={c}", texte6(REBUT)), format!("fqdn,{n},,{},{c}", texte6(REBUT))),
        Forme::Iv((a, b)) if a == b => (format!("CONFIG OBJECT HOST NEW name={n} ipv6={0} resolve=static comment={c}", texte6(*a)), format!("host,{n},,{},static,,{c}", texte6(*a))),
        Forme::Iv(v) => match longueur6(*v) {
            Some(l) => (format!("CONFIG OBJECT NETWORK NEW name={n} ipv6={} prefixlenv6={l} comment={c}", texte6(v.0)), format!("network,{n},,,,{},{l},{c}", texte6(v.0))),
            None => (format!("CONFIG OBJECT HOST NEW name={n} beginv6={} endv6={} comment={c}", texte6(v.0), texte6(v.1)), format!("range,{n},,,{},{},{c}", texte6(v.0), texte6(v.1))),
        },
    }
}
/// Services d'une règle. Vide : aucun ne s'écrit.
fn familles(ir: &Ir, six: &Ir6, sv: &mut Svcs, r: &mut Regle6, typees: &mut bool) -> Vec<Ligne> {
    let res = Resolveur6::new(ir, six);
    let Some(atoms) = res.svcs(&r.base.svc) else { return vec![Ligne::default()] };
    let (mut ports, mut o): (Vec<String>, Vec<Ligne>) = (vec![], vec![]);
    for n in &r.base.svc {
        // Les ports viennent des services communs aux deux familles.
        let mut l = vec![];
        feuilles(ir, six, n, &mut HashSet::new(), &mut l);
        l.retain(|x| ir.svc.get(x).is_some_and(|s| s.why.is_none()));
        l.iter().filter(|x| !sv.parts.contains_key(*x)).cloned().collect::<Vec<_>>().iter().for_each(|x| sv.declarer(x));
        let pp = uniq(l.iter().flat_map(|x| sv.parts.get(x).cloned().unwrap_or_default()));
        if pp.len() < 2 {
            ports.extend(pp);
            continue;
        }
        // Le groupe écrit pour IPv4 sert aussi, s'il a les mêmes ports.
        let mut l4 = vec![];
        Svcs::feuilles(ir, n, &mut HashSet::new(), &mut l4);
        l4.iter().filter(|x| !sv.parts.contains_key(*x)).cloned().collect::<Vec<_>>().iter().for_each(|x| sv.declarer(x));
        let p4 = uniq(l4.iter().flat_map(|x| sv.parts.get(x).cloned().unwrap_or_default()));
        let nom = if p4 == pp { n.clone() } else { format!("{n}\u{6}v6") };
        ports.push(sv.groupe(&nom, &pp, ir.sgrp.get(n).map(|g| &g.comment).or(ir.svc.get(n).map(|s| &s.comment)).map_or("", String::as_str)));
    }
    if !ports.is_empty() {
        o.push(Ligne { port: Some(uniq(ports).join(",")), ..Default::default() });
    }
    for a in atoms.iter().filter(|a| !a.avec_ports() || complet(a)) {
        if a.p == ICMP6 && !(a.a <= 0 && a.b >= 255) {
            *typees = true;
            let p = sv.protocole(a.p);
            o.extend((a.a.max(0)..=a.b.min(255)).map(|t| Ligne { proto: format!(" ipproto={p} icmptype={t}"), port: None }));
            if !r.base.pass {
                r.base.flag("manual", "Blocage d'un type ICMPv6 précis : si la commande est refusée à l'import, ce trafic n'est plus bloqué. À contrôler.");
                if r.base.effet.is_empty() {
                    r.base.effet = "Blocage incomplet";
                }
            }
            continue;
        }
        if a.p == 132 && !(a.a <= 1 && a.b >= 65535) {
            // Pas de port SCTP dans ces commandes : un blocage de tout SCTP couperait autre chose.
            if !r.base.pass {
                r.base.flag("manual", "Blocage incomplet : port SCTP non repris.");
                r.base.effet = "Blocage incomplet";
                continue;
            }
            elargir(r, "port SCTP non repris, tout SCTP passe.".into());
        }
        let p = pname(a.p).map_or_else(|| sv.protocole(a.p), str::to_string);
        o.push(Ligne { proto: format!(" ipproto={p}"), port: None });
    }
    let mut vus = HashSet::new();
    o.retain(|l| vus.insert((l.proto.clone(), l.port.clone())));
    o
}
fn feuilles(ir: &Ir, six: &Ir6, n: &str, vus: &mut HashSet<String>, o: &mut Vec<String>) {
    match six.sgrp.get(n).or_else(|| ir.sgrp.get(n).filter(|_| !six.svc.has(n))) {
        Some(g) => {
            if vus.insert(n.into()) {
                g.members.iter().for_each(|m| feuilles(ir, six, m, vus, o));
            }
        }
        None => o.push(n.into()),
    }
}
/// Réseaux qu'une route menait à un tunnel, sans ceux qu'une route plus précise ou un réseau raccordé menait ailleurs.
fn par_tunnel(ir: &Ir, six: &Ir6) -> Vec<Iv6> {
    let au_tunnel = |r: &Route6| !r.blackhole && sortie_de(six, r).is_some_and(|i| ir.tunnel(&i).is_some() || ir.est_ssl(&i));
    let mut o = vec![];
    for r in six.routes.iter().filter(|r| r.on && r.len > 0 && au_tunnel(r)) {
        let ailleurs = six.routes.iter().filter(|x| x.on && x.len > r.len && !au_tunnel(x) && !x.blackhole).map(|x| reseau6(x.net, x.len))
            .chain(six.ifaces.iter().filter(|x| ir.tunnel(x.0).is_none()).flat_map(|x| &x.1.adresses).filter(|a| a.1 > r.len).map(|a| reseau6(a.0, a.1)));
        // Ce qui est dans `r` et pas ailleurs : l'inverse de « hors de r, ou ailleurs ».
        o.extend(invert6(&invert6(&[reseau6(r.net, r.len)]).into_iter().chain(ailleurs).collect::<Vec<_>>()));
    }
    merge6(&o)
}
fn routes(ir: &Ir, six: &Ir6, na: &mut Nommeur, points: &mut Vec<Point>) -> Vec<String> {
    let (mut objets, mut l) = (vec![], vec![]);
    let mut nomme = |n: u128, len: u8, pre: &str| {
        let voulu = format!("{pre}_{}{}", texte6(n).replace(':', "_"), if len < 128 { format!("_{len}") } else { String::new() });
        let cle = format!("\u{6}r{voulu}");
        let connu = na.map.has(&cle);
        let nom = na.get(&cle, &voulu);
        if !connu {
            objets.push(if len == 128 { format!("CONFIG OBJECT HOST NEW name={nom} ipv6={} resolve=static", texte6(n)) } else { format!("CONFIG OBJECT NETWORK NEW name={nom} ipv6={} prefixlenv6={len}", texte6(n)) });
        }
        nom
    };
    // Stormshield n'a pas de distance : pour un même réseau, seule la meilleure route reste.
    let mut rang: Vec<&Route6> = six.routes.iter().collect();
    rang.sort_by_key(|r| (!r.on, r.distance));
    let meilleure = |r: &Route6| rang.iter().find(|x| x.on && (x.net, x.len) == (r.net, r.len)).is_some_and(|x| std::ptr::eq(*x, r));
    for r in &six.routes {
        let (lieu, ifc) = (lieu_route(r), sortie_de(six, r));
        let ailleurs = if reprise_par(six, r) { (RISQUE, " Ce trafic suivrait une route plus large, par un autre chemin : le bloquer, ou refaire cette route avant la mise en service.") } else { ("", "") };
        let mut perdue = |m: &str| points.push(point("manual", lieu.clone(), format!("{}{}{}", ailleurs.0, if ailleurs.0.is_empty() { m.to_string() } else { m[..1].to_lowercase() + &m[1..] }, ailleurs.1)));
        if !r.on {
            points.push(point("verify", lieu, "Route IPv6 éteinte dans la conf lue : non écrite."));
            continue;
        }
        if !meilleure(r) {
            points.push(point("manual", lieu, format!("Autre route IPv6 vers le même réseau (distance {}), non reprise : sur Stormshield elle ne resterait pas en attente. Refaire la bascule à la main.", r.distance)));
            continue;
        }
        if let Some(t) = ifc.as_deref().filter(|i| !r.blackhole && (ir.tunnel(i).is_some() || ir.est_ssl(i))) {
            if r.len > 0 {
                points.push(point("manual", lieu, format!("Passe par le tunnel « {} », dont la partie IPv6 n'est pas reprise : route non écrite. Une règle en tête bloque ce réseau.", clean(t))));
            } else {
                points.push(point("manual", lieu, format!("{RISQUE}route IPv6 par défaut par le tunnel « {} », dont la partie IPv6 n'est pas reprise : non écrite. Si la cible reçoit une autre route par défaut, ce trafic partira en clair.", clean(t))));
            }
            continue;
        }
        let gw = r.gw.filter(|&g| g != 0 && !r.blackhole);
        let locale = gw.is_some_and(|g| g >> 118 == 0xfe80 >> 6);
        if r.len == 0 {
            match gw {
                Some(g) if !locale => l.push(format!("CONFIG NETWORK DEFAULTROUTE SET name={} type=ipv6", nomme(g, 128, "GW6"))),
                Some(g) => points.push(point("manual", lieu, format!("Route IPv6 par défaut par une passerelle de lien local ({}) : la commande ne dit pas l'interface. À configurer à la main.", texte6(g)))),
                None => points.push(point("manual", lieu, "Route IPv6 par défaut sans passerelle : à configurer à la main.")),
            }
            continue;
        }
        if (gw.is_none() && ifc.is_none() && !r.blackhole) || (locale && ifc.is_none()) {
            perdue("Ni passerelle utilisable ni interface de sortie : route IPv6 non écrite.");
            continue;
        }
        let mut c = format!("CONFIG NETWORK ROUTE IPV6 ADD remote={}", nomme(r.net, r.len, "RT6"));
        if r.blackhole {
            c += " gateway=blackhole";
            perdue("Route « blackhole » IPv6 : cette forme n'est pas confirmée par le manuel de Stormshield. Si la commande est refusée, bloquer ce réseau par une règle.");
        } else {
            if let Some(i) = ifc {
                c += &format!(" interface={}", nom_sur(&ir.map_if(&i)));
            }
            if let Some(g) = gw {
                c += &format!(" gateway={}", nomme(g, 128, "GW6"));
            }
        }
        l.push(c);
    }
    if !objets.is_empty() {
        objets.push("CONFIG OBJECT ACTIVATE".into());
    }
    [objets, l].concat()
}

//! Lecture de la partie IPv6 d'un Stormshield.

use super::*;
use crate::lit_sns::{cles_valeurs, commande, csv_ligne, separateur};
use crate::outils::num;

type Champs = HashMap<String, String>;
fn champ<'a>(o: &'a Champs, k: &str) -> &'a str {
    o.get(k).map_or("", |v| v.trim())
}
/// Raison provisoire d'un objet sans adresse lisible, le temps du tri : il n'est pas « IPv6 seul », il est illisible.
const ILLISIBLE: &str = "adresse illisible";
const IGNOREES: &str = "Commandes CLI hors objets, règles, routes et interfaces";

/// Ce qu'une définition d'objet dit d'IPv6.
struct Def {
    genre: Option<Genre6>,
    comment: String,
    /// Aucune adresse IPv4 n'est écrite.
    sans_quatre: bool,
    dynamique: bool,
}
impl Def {
    /// Un champ d'IPv4 peut contenir une adresse IPv6. `v6` : texte des champs propres à IPv6, sinon vide.
    fn new(quatre: [&str; 2], six: [&str; 2], lire: impl Fn([&str; 2]) -> Result<Iv6, String>, comment: &str) -> Def {
        let egare = quatre[0].contains(':');
        let l = if six[0].is_empty() && egare { quatre } else { six };
        // « :: » à côté d'une adresse IPv4 : champ IPv6 laissé vide.
        let vide = l == ["", ""] || (l[0] == "::" && ["", "::"].contains(&l[1]) && !quatre[0].is_empty());
        let genre = (!vide).then(|| lire(l).map_or_else(Genre6::Bad, |v| Genre6::Ip(v.0, v.1)));
        Def { genre, comment: comment.into(), sans_quatre: egare || quatre[0].is_empty(), dynamique: false }
    }
}
fn machine(l: [&str; 2]) -> Result<Iv6, String> {
    ip6(l[0]).map(|a| (a, a)).ok_or_else(|| "adresse IPv6 illisible".into())
}
fn plage(l: [&str; 2]) -> Result<Iv6, String> {
    let (a, b) = ip6(l[0]).zip(ip6(l[1])).ok_or("plage IPv6 illisible")?;
    if a <= b { Ok((a, b)) } else { Err("plage IPv6 inversée".into()) }
}
/// Longueur de préfixe : `64`, `/64` ou `ffff:ffff:ffff:ffff::`.
fn longueur(s: &str) -> Option<u8> {
    let s = s.trim().trim_start_matches('/');
    if s.contains(':') {
        let m = ip6(s)?;
        return Some(m.leading_ones() as u8).filter(|&l| reseau6(MAX6, l).0 == m);
    }
    num(s).and_then(|l| u8::try_from(l).ok()).filter(|&l| l <= 128)
}
/// Adresse et longueur, écrites ensemble ou à part.
fn avec_longueur(a: &str, l: &str) -> Option<(u128, u8)> {
    if a.contains('/') { cidr6(a) } else { ip6(a).zip(longueur(l)) }
}
/// Adresse écrite en entier dans la conf, et qui désigne une seule interface.
pub(crate) fn fixe(a: &str, l: &str, eui64: bool) -> bool {
    !eui64 && avec_longueur(a.trim(), l).is_some_and(|x| !locale(x.0))
}
fn reseau(l: [&str; 2]) -> Result<Iv6, String> {
    avec_longueur(l[0], l[1]).map(|(a, l)| reseau6(a, l)).ok_or_else(|| "réseau IPv6 illisible ou sans longueur".into())
}

fn objet_cli(h: &str, o: &Champs) -> Option<Def> {
    let v = |k: &str| champ(o, k);
    let com = v("comment");
    Some(match h {
        "OBJECT HOST NEW" if !v("begin").is_empty() || !v("beginv6").is_empty() => Def::new([v("begin"), v("end")], [v("beginv6"), v("endv6")], plage, com),
        "OBJECT HOST NEW" => Def { dynamique: v("resolve").eq_ignore_ascii_case("dynamic"), ..Def::new([v("ip"), ""], [v("ipv6"), ""], machine, com) },
        "OBJECT NETWORK NEW" => Def::new([v("ip"), v("prefixlen")], [v("ipv6"), v("prefixlenv6")], reseau, com),
        _ => return None,
    })
}
fn objet_csv(l: &str) -> Option<(String, Def)> {
    let f = csv_ligne(l, separateur(l));
    let c = |i: usize| f.get(i).map_or("", |s| s.trim());
    // Sans le nom ni le commentaire.
    let fin = f.len().saturating_sub(1).max(2);
    let com = f.last().map_or("", String::as_str);
    let def = match c(0).to_lowercase().as_str() {
        "host" => Def { dynamique: c(4).to_lowercase().contains("dynamic"), ..Def::new([c(2), ""], [if fin > 3 { c(3) } else { "" }, ""], machine, com) },
        "range" => Def::new([c(2), c(3)], if fin > 4 { [c(4), if fin > 5 { c(5) } else { "" }] } else { ["", ""] }, plage, com),
        // Le nombre de champs avant l'adresse IPv6 varie : elle est reconnue à ses deux-points.
        "network" => {
            let k = (3..fin).find(|&k| c(k).contains(':'));
            Def::new([c(2), c(3)], k.map_or(["", ""], |k| [c(k), if k + 1 < fin { c(k + 1) } else { "" }]), reseau, com)
        }
        _ => return None,
    };
    Some((c(1).to_string(), def))
}

/// Interface citée par son nom d'usage ou par son nom système.
fn trouver(ir: &Ir, n: &str) -> Option<String> {
    let l = || ir.ifaces.values();
    l().find(|i| i.name.eq_ignore_ascii_case(n)).or_else(|| l().find(|i| !i.alias.is_empty() && i.alias.eq_ignore_ascii_case(n))).map(|i| i.name.clone())
}
struct Adresses<'a> {
    ir: &'a mut Ir,
    ifaces: Carte<Iface6>,
}
impl Adresses<'_> {
    fn iface(&mut self, n: &str) -> &mut Iface6 {
        let nom = trouver(self.ir, n).unwrap_or_else(|| {
            self.ir.voir_iface(n);
            n.to_string()
        });
        if !self.ifaces.has(&nom) {
            self.ifaces.set(&nom, Iface6::default());
        }
        self.ifaces.get_mut(&nom).unwrap()
    }
    fn ajouter(&mut self, ifc: &str, a: &str, l: &str, eui64: bool) {
        if a.is_empty() || ifc.is_empty() {
            return;
        }
        let auto = [("dhcp", "DHCPv6"), ("slaac", "SLAAC")].into_iter().find(|x| a.eq_ignore_ascii_case(x.0)).map(|x| x.1);
        let i = self.iface(ifc);
        if let Some(x) = auto {
            i.auto = Some(x.into());
            return;
        }
        match avec_longueur(a, l) {
            Some((n, _)) if locale(n) => i.notes.push(format!("adresse de lien local {a} non reprise")),
            // La fin de l'adresse vient de l'adresse MAC : elle n'est pas dans la conf.
            Some(_) if eui64 => i.auto = Some("EUI-64".into()),
            Some(x) if !i.adresses.contains(&x) => i.adresses.push(x),
            Some(_) => {}
            None => self.ir.point("manual", format!("Interface {ifc}"), format!("Adresse IPv6 « {} » illisible ou sans longueur de préfixe, non reprise.", clean(a))),
        }
    }
}

/// Objets `Firewall_x`, `Network_x` et `Network_internals`, tels que le pare-feu les étend à IPv6.
/// Rend les noms dont l'adresse n'est pas fixe.
fn implicites(ir: &mut Ir, six: &mut Ir6) -> Vec<String> {
    let (mut flottants, mut internes, mut sans) = (vec![], vec![], vec![]);
    let l: Vec<(String, Iface6)> = six.ifaces.iter().map(|(n, i)| (n.clone(), i.clone())).collect();
    for (n, i) in l.iter().filter(|x| !x.1.adresses.is_empty() || x.1.auto.is_some()) {
        let interne = ir.ifaces.get(n).is_some_and(|i| !i.wan);
        for (fw, nom, base, com) in [(true, format!("Firewall_{n}"), format!("Adresse_{n}_v6"), "Adresse IPv6 du pare-feu"), (false, format!("Network_{n}"), format!("Reseau_{n}_v6"), "Réseau IPv6 de l'interface")] {
            if six.addr.has(&nom) || ir.agrp.has(&nom) {
                continue;
            }
            let v: Vec<Iv6> = i.adresses.iter().map(|&(a, l)| if fw { (a, a) } else { reseau6(a, l) }).collect();
            let objet = |n: &str, v: Iv6| Addr6 { fw, ..Addr6::new(n, Genre6::Ip(v.0, v.1), com) };
            match merge6(&v)[..] {
                [] => {
                    six.addr.set(&nom, Addr6 { fw, ..Addr6::new(&nom, Genre6::Bad("adresse IPv6 reçue, non fixe".into()), com) });
                    flottants.push(nom);
                }
                _ if v.len() == 1 => six.addr.set(&nom, objet(&nom, v[0])),
                _ => {
                    let noms: Vec<String> = (1..=v.len()).map(|k| format!("{base}_{k}")).collect();
                    noms.iter().zip(&v).for_each(|(n, &v)| six.addr.set(n, objet(n, v)));
                    six.agrp.set(&nom, Groupe { members: noms, comment: com.into() });
                }
            }
        }
        if interne && i.adresses.is_empty() {
            sans.push(n.clone());
        } else if interne {
            internes.push(format!("Network_{n}"));
        }
    }
    const INTERNES: &str = "Network_internals";
    // Un groupe de ce nom défini dans le fichier passe devant.
    if !six.addr.has(INTERNES) && ir.agrp.get(INTERNES).is_none_or(|g| g.comment == "Réseaux internes" && g.members.iter().all(|m| m.starts_with("Network_"))) {
        if !internes.is_empty() {
            six.agrp.set(INTERNES, Groupe { members: internes, comment: "Réseaux internes".into() });
        }
        let cite = |r: &&Regle| r.on && !r.pass && [&r.src, &r.dst].into_iter().flatten().any(|n| contient(ir, n, INTERNES, &mut HashSet::new()));
        let blocages: Vec<String> = ir.rules.iter().filter(cite).map(|r| r.id.clone()).collect();
        if !sans.is_empty() {
            let (r, suite) = if blocages.is_empty() { ("", String::new()) } else { (RISQUE, format!(" Blocages incomplets en IPv6 : {}.", premiers(&blocages, 12))) };
            ir.point("manual", "IPv6", format!("{r}adresse IPv6 non fixe sur {} : ce réseau manque à « {INTERNES} » dans les règles IPv6.{suite}", sans.join(", ")));
        }
    }
    flottants
}
fn contient(ir: &Ir, n: &str, cherche: &str, vus: &mut HashSet<String>) -> bool {
    n == cherche || (vus.insert(n.into()) && ir.agrp.get(n).is_some_and(|g| g.members.iter().any(|m| contient(ir, m, cherche, vus))))
}
/// Une autorisation vers une adresse non fixe du pare-feu ne doit pas devenir « any ». Un blocage, lui, sera dit incomplet.
fn sans_flottants(six: &mut Ir6, flottants: &[String]) {
    for r in six.rules.iter_mut().filter(|r| r.base.pass) {
        for (l, nie, bout) in [(&mut r.src, r.src_neg, "source"), (&mut r.dst, r.dst_neg, "destination")] {
            let noms: Vec<String> = l.iter().filter(|n| flottants.contains(n)).cloned().collect();
            if noms.is_empty() || nie {
                continue;
            }
            let m = format!("Adresse IPv6 non fixe du pare-feu ou de son réseau ({})", noms.join(", "));
            if noms.len() == l.len() {
                r.base.flag("manual", format!("{m} : règle à refaire à la main."));
                r.base.vide = true;
            } else {
                l.retain(|n| !noms.contains(n));
                r.base.flag("verify", format!("{m} : retirée de la {bout}, le reste de la règle est gardé."));
            }
        }
    }
}

fn route(ir: &mut Ir, six: &mut Ir6, o: &Champs) {
    let (dest, passe, ifc) = (champ(o, "remote"), champ(o, "gateway"), champ(o, "interface"));
    let objet = |n: &str| six.addr.get(n).and_then(|o| if let Genre6::Ip(a, b) = o.genre { Some((a, b)) } else { None });
    let net = if dest.eq_ignore_ascii_case("any") { Some((0, 0)) } else { cidr6(dest).map(|(a, l)| (reseau6(a, l).0, l)).or_else(|| objet(dest).and_then(|v| Some((v.0, longueur6(v)?)))) };
    let blackhole = passe.contains("blackhole") || ifc.contains("blackhole");
    let gw = if blackhole { None } else { ip6(passe).or_else(|| objet(passe).filter(|v| v.0 == v.1).map(|v| v.0)) };
    let Some((net, len)) = net.filter(|_| blackhole || gw.is_some() || (passe.is_empty() && !ifc.is_empty())) else {
        ir.point("manual", format!("Route IPv6 {}", clean(dest)), "Destination ou passerelle non résolue en IPv6 (groupe, routeur ou objet absent).");
        return;
    };
    let ifc = if ifc.is_empty() || blackhole { String::new() } else {
        trouver(ir, ifc).unwrap_or_else(|| {
            ir.voir_iface(ifc);
            ifc.into()
        })
    };
    let on = !["0", "off"].contains(&champ(o, "state").to_lowercase().as_str());
    six.routes.push(Route6 { on, net, len, gw, ifc, blackhole, distance: 10, comment: champ(o, "comment").into() });
}

/// Règles ICMP : rien ne dit si « icmp » vaut aussi pour ICMPv6. Seul ICMP d'IPv4 est retenu.
fn dire_icmp(ir: &Ir, six: &Ir6) -> Vec<Point> {
    let mut o = vec![];
    if six.etat == Etat6::Inactif {
        return o;
    }
    let (mut perdus, mut autres) = (vec![], vec![]);
    for r in ir.rules.iter().filter(|r| r.on && projeter_svc(ir, six, &r.svc, true) == Part::Absente) {
        let part = |v6| projeter(ir, six, &r.src, r.src_neg, v6) != Part::Absente && projeter(ir, six, &r.dst, r.dst_neg, v6) != Part::Absente;
        if part(true) {
            if !r.pass && !part(false) { &mut perdus } else { &mut autres }.push(r.id.clone());
        }
    }
    if !perdus.is_empty() {
        o.push(point("manual", "IPv6", format!("{RISQUE}ces règles bloquent « icmp » entre des adresses IPv6, où ce protocole n'existe pas : blocages non écrits. S'ils visaient ICMPv6, les ajouter à la main : {}.", premiers(&perdus, 20))));
    }
    if !autres.is_empty() {
        o.push(point("verify", "IPv6", format!("« icmp » est tenu pour ICMP d'IPv4 : ces règles n'ont pas de partie ICMPv6 : {}.", premiers(&autres, 20))));
    }
    o
}

/// Remplit un `Ir6` (état, objets, interfaces, routes), puis appelle `six::separer`, qui partage groupes et règles.
///
/// `cli` : commandes, sans leur « CONFIG ». `csv` : lignes du tableau CSV des objets. `ifaces` : nom de chaque interface
/// dans `Ir::ifaces`, puis ses champs du fichier réseau, en minuscules (`ipv6address`…).
///
/// Appelée après la lecture des règles, avant `Ir::verifier_refs`. Un objet qui n'a qu'une adresse IPv6 reste
/// dans `Ir::addr` avec la raison `six::ADRESSE_V6`.
pub(crate) fn lire(ir: &mut Ir, cli: &[&str], csv: &[&str], ifaces: &[(String, HashMap<String, String>)]) {
    let mut defs: Carte<Def> = Carte::new();
    for (n, d) in csv.iter().filter_map(|l| objet_csv(l)) {
        defs.set(&n, d);
    }
    let (mut etat, mut routes, mut defaut, mut comprises): (Option<bool>, Vec<Champs>, Option<Champs>, usize) = (None, vec![], None, 0);
    let mut lues = Adresses { ir, ifaces: Carte::new() };
    for (n, c) in ifaces {
        for k in std::iter::once(String::new()).chain((1..64).map(|k| k.to_string())) {
            let (a, l) = (champ(c, &format!("ipv6address{k}")), champ(c, &format!("ipv6mask{k}")));
            if a.is_empty() {
                continue;
            }
            if trouver(lues.ir, n).is_none() {
                lues.ir.point("manual", format!("Interface {n}"), "Adresse IPv6 non reprise : cette interface est remplacée par le port qui la porte.");
                break;
            }
            lues.ajouter(n, a, l, champ(c, "eui64") == "1");
        }
    }
    for c in cli {
        let (h, o) = (commande(c), cles_valeurs(c));
        if let Some(d) = objet_cli(&h, &o) {
            defs.set(champ(&o, "name"), d);
            continue;
        }
        let v = |k: &str| champ(&o, k);
        match h.as_str() {
            h if h.starts_with("NETWORK IPV6 STATE") => {
                let dit = if v("state").is_empty() { h["NETWORK IPV6 STATE".len()..].trim().to_string() } else { v("state").to_uppercase() };
                etat = match dit.as_str() { "ON" | "1" => Some(true), "OFF" | "0" => Some(false), _ => etat };
            }
            "NETWORK INTERFACE IPV6 ADDRESS ADD" => lues.ajouter(v("ifname"), v("address"), v("mask"), v("eui64") == "1"),
            "NETWORK INTERFACE IPV6 ROUTERADV CONFIG" if !v("ifname").is_empty() => {
                if !["", "off", "0"].contains(&v("state").to_lowercase().as_str()) {
                    lues.iface(v("ifname")).notes.push("annonces de routeur (RA) non reprises".into());
                }
            }
            "NETWORK ROUTE IPV6 ADD" => routes.push(o),
            // Une nouvelle route par défaut remplace l'ancienne. Comprise, et déjà comptée comme telle.
            "NETWORK DEFAULTROUTE SET" if v("type").eq_ignore_ascii_case("ipv6") => {
                defaut = (!v("name").is_empty()).then(|| [("remote", "any"), ("gateway", v("name")), ("interface", v("interface"))].map(|(a, b)| (a.to_string(), b.to_string())).into());
                continue;
            }
            _ => continue,
        }
        comprises += 1;
    }
    let mut six = Ir6 { ifaces: lues.ifaces, ..Default::default() };

    // Objets. Ceux qui n'ont d'adresse lisible dans aucune famille ne sont pas « IPv6 seuls » : une règle qui les cite ne disparaît pas.
    for (n, d) in defs.iter() {
        if let Some(g) = &d.genre {
            six.addr.set(n, Addr6::new(n, g.clone(), &d.comment));
        }
    }
    let mut illisibles = vec![];
    for (n, o) in ir.addr.iter().filter(|x| x.1.genre == Genre::Bad(ADRESSE_V6.into())) {
        if !defs.get(n).is_some_and(|d| d.genre.is_some() && d.sans_quatre) {
            illisibles.push((n.clone(), o.genre.clone()));
        }
    }
    illisibles.iter().for_each(|(n, _)| ir.addr.get_mut(n).unwrap().genre = Genre::Bad(ILLISIBLE.into()));

    let flottants = implicites(ir, &mut six);
    routes.iter().chain(&defaut).for_each(|o| route(ir, &mut six, o));
    let est_icmp6 = |s: &Svc| s.atoms.as_ref().is_some_and(|a| !a.is_empty() && a.iter().all(|a| a.p == ICMP6));
    for (n, s) in ir.svc.iter().filter(|x| est_icmp6(x.1)) {
        let mut s = s.clone();
        s.atoms.iter_mut().flatten().for_each(|a| a.b = a.b.min(255));
        six.svc.set(n, s);
    }

    let active = six.ifaces.iter().find(|(n, i)| (!i.adresses.is_empty() || i.auto.is_some()) && ir.ifaces.get(n).is_some_and(|i| !i.off)).map(|x| x.0.clone());
    (six.etat, six.pourquoi) = match (etat, active) {
        (Some(false), _) => (Etat6::Inactif, "IPv6 désactivé dans la conf".into()),
        (_, Some(n)) => (Etat6::Actif, format!("adresse IPv6 sur {n}")),
        (Some(true), None) => (Etat6::Doute, "IPv6 activé, mais aucune adresse IPv6 lue sur une interface en service".into()),
        (None, None) => (Etat6::Doute, "aucune adresse IPv6 lue sur une interface en service".into()),
    };
    // Une interface sans adresse, citée pour ses seules annonces, ne suffit pas à rendre la conf IPv6.
    if six.ifaces.values().all(|i| i.adresses.is_empty() && i.auto.is_none()) {
        six.ifaces = Carte::new();
    }
    let icmp = dire_icmp(ir, &six);
    separer(ir, six, |_| Famille::Deux);
    let Some(mut six) = ir.six.take() else {
        // Rien à convertir en IPv6 : les raisons restent celles d'avant.
        for (n, g) in illisibles {
            ir.addr.get_mut(&n).unwrap().genre = g;
        }
        if etat == Some(true) {
            ir.point("verify", "IPv6", "IPv6 est activé sur ce pare-feu, mais le fichier n'a ni adresse, ni route, ni règle propre à IPv6 : tout est écrit pour IPv4 seulement.");
        }
        return;
    };
    ir.issues.extend(icmp);
    sans_flottants(&mut six, &flottants);
    ir.six = Some(six);
    finir(ir, &defs, comprises);
}
/// Ce qui ne se dit que si une partie IPv6 est convertie.
fn finir(ir: &mut Ir, defs: &Carte<Def>, comprises: usize) {
    let Some(six) = ir.six.take() else { return };
    // Les services ICMPv6 ne valent pas en IPv4.
    let mut svc = Carte::new();
    ir.svc.iter().filter(|x| !six.svc.has(x.0)).for_each(|(n, s)| svc.set(n, s.clone()));
    ir.svc = svc;
    for (n, _) in six.ifaces.iter().filter(|x| !x.1.adresses.is_empty() || x.1.auto.is_some()) {
        if let Some(i) = ir.ifaces.get_mut(n) {
            i.ipv6 = true;
        }
    }
    for (n, d) in defs.iter().filter(|x| x.1.dynamique && matches!(x.1.genre, Some(Genre6::Ip(..)))) {
        if d.sans_quatre {
            ir.point("info", format!("Objet {n}"), "Résolution DNS dynamique : converti avec son adresse IPv6 actuelle.");
        }
    }
    if let Some(x) = ir.skipped.iter_mut().find(|x| x.0 == IGNOREES) {
        x.1 = x.1.saturating_sub(comprises);
    }
    ir.skipped.retain(|x| x.1 > 0);
    ir.six = Some(six);
}

//! Second contrôle des confs Palo Alto : le XML est relu à part, et des flux y sont décidés comme le fait PAN-OS
//! (NAT cherché sur l'adresse d'origine, règle cherchée avec la zone d'après NAT), puis comparés à la conf écrite.
//!
//! La conf écrite est relue telle quelle, sans passer par le modèle : VIP (interfaces, ports), puis politiques avec
//! leurs deux interfaces. Sont comparés la décision, et pour un flux permis l'adresse et le port atteints.
//!
//! La contre-vérification ordinaire part du modèle : une redirection mal rangée à la lecture y serait invisible.
//! Un critère que rien ne traduit (App-ID, utilisateur, liste externe) rend le résultat incertain : les deux
//! réponses sont alors admises, et c'est la règle elle-même qui porte l'avertissement.

use crate::juge_vip::{bornes, seuils, Cible, Ecrite, P, Flux, Sur::{self, *}};
use crate::modele::*;
use crate::outils::*;
use crate::verif::Ecart;
use crate::xml::{self, Noeud};
use std::collections::{HashMap, HashSet};

/// Adresses : intervalles connus, et `flou` si un élément reste illisible.
#[derive(Default)]
struct Adr {
    iv: Vec<Iv>,
    flou: bool,
    neg: bool,
}
impl Adr {
    fn a(&self, n: i64) -> Sur {
        match (self.iv.iter().any(|v| n >= v.0 && n <= v.1), self.flou) {
            (true, _) => Sur::si(!self.neg),
            (false, true) => Peut,
            (false, false) => Sur::si(self.neg),
        }
    }
}
/// Protocole et ports ; `None` : tous.
type Ports = Option<Vec<(i64, i64, i64)>>;
struct R {
    id: String,
    de: Option<Vec<String>>,
    vers: Option<Vec<String>>,
    sorte: String,
    src: Adr,
    dst: Adr,
    svc: Ports,
    flou: bool,
    /// Seul le service est illisible.
    flou_svc: bool,
    pass: bool,
    /// Interfaces choisies par une retouche, à la place des zones.
    sif: Option<Vec<String>>,
    dif: Option<Vec<String>>,
}
struct N {
    de: Option<Vec<String>>,
    vers: Option<Vec<String>>,
    src: Adr,
    dst: Adr,
    svc: Ports,
    flou: bool,
    /// Adresse du serveur. `Err` : illisible.
    cible: Option<Result<Iv, ()>>,
    /// Port du serveur, s'il change.
    port: Option<i64>,
}
struct Conf<'a> {
    portees: Vec<&'a Noeud>,
}
fn textes(n: &Noeud, c: &str) -> Vec<String> {
    n.chemin(&format!("{c}/member")).iter().map(|m| m.texte.trim().to_string()).collect()
}
fn zones(n: &Noeud, c: &str) -> Option<Vec<String>> {
    let l = textes(n, c);
    (!l.iter().any(|z| z == "any")).then_some(l)
}
fn ports(p: i64, s: &str) -> Option<Vec<(i64, i64, i64)>> {
    s.split(',').map(|x| {
        let (a, b) = x.trim().split_once('-').unwrap_or((x.trim(), x.trim()));
        Some((p, a.trim().parse().ok()?, b.trim().parse().ok()?))
    }).collect()
}
impl Conf<'_> {
    fn objet(&self, sections: &[&str], n: &str) -> Option<(&Noeud, String)> {
        self.portees.iter().find_map(|p| sections.iter().find_map(|s| p.chemin(&format!("{s}/entry")).into_iter().find(|e| e.cle == n).map(|e| (e, s.to_string()))))
    }
    fn valeur(s: &str) -> Option<Iv> {
        if let Some((a, b)) = s.split_once('-') {
            return ip2n(a.trim()).zip(ip2n(b.trim()));
        }
        cidr(s).map(|(a, l)| (net_start(a, l), net_start(a, l) + taille(l) - 1))
    }
    fn ajoute(&self, n: &str, o: &mut Adr, vus: &mut HashSet<String>) {
        if n == "any" {
            return o.iv.push((0, MAX));
        }
        if !vus.insert(n.into()) {
            return;
        }
        let v6 = |s: &str| s.contains(':');
        match self.objet(&["address", "address-group"], n) {
            Some((e, s)) if s == "address" => {
                let t = if e.a("ip-netmask") { e.t("ip-netmask") } else { e.t("ip-range") };
                match Self::valeur(t) {
                    Some(v) => o.iv.push(v),
                    None => o.flou |= !v6(t) || crate::six::lit_panos::attrape_v4(t),
                }
            }
            Some((e, _)) if e.a("static") => textes(e, "static").iter().for_each(|m| self.ajoute(m, o, vus)),
            Some(_) => o.flou = true,
            None => match Self::valeur(n) {
                Some(v) => o.iv.push(v),
                None => o.flou |= !v6(n) || crate::six::lit_panos::attrape_v4(n),
            },
        }
    }
    fn adresses(&self, l: &[String], neg: bool) -> Adr {
        let mut o = Adr { neg, ..Default::default() };
        l.iter().for_each(|n| self.ajoute(n, &mut o, &mut HashSet::new()));
        o
    }
    /// Ports d'un service, et vrai si une partie est illisible.
    fn service(&self, n: &str, vus: &mut HashSet<String>) -> (Ports, bool) {
        if n == "any" {
            return (None, false);
        }
        if !vus.insert(n.into()) {
            return (Some(vec![]), false);
        }
        match self.objet(&["service", "service-group"], n) {
            Some((e, s)) if s == "service" => {
                let (mut l, mut flou) = (vec![], false);
                for p in e.enfant("protocol").map_or(&[][..], |p| &p.enfants) {
                    match proto(&p.nom).and_then(|k| ports(k, p.t("port"))) {
                        Some(x) => l.extend(x),
                        None => return (None, true),
                    }
                    flou |= !p.t("source-port").is_empty();
                }
                (Some(l), flou)
            }
            Some((e, _)) => self.services(&textes(e, "members"), vus),
            None if n == "service-http" => (Some(vec![(6, 80, 80), (6, 8080, 8080)]), false),
            None if n == "service-https" => (Some(vec![(6, 443, 443)]), false),
            None => (None, true),
        }
    }
    fn services(&self, l: &[String], vus: &mut HashSet<String>) -> (Ports, bool) {
        let (mut o, mut flou) = (vec![], false);
        for n in l {
            let (p, f) = self.service(n, vus);
            flou |= f;
            match p {
                Some(p) => o.extend(p),
                None => return (None, flou),
            }
        }
        (Some(o), flou)
    }
    fn regle(&self, k: usize, e: &Noeud) -> R {
        let l = textes(e, "service");
        let defaut = l.iter().any(|s| s == "application-default");
        let (svc, flou_svc) = if defaut { (None, true) } else { self.services(&l, &mut HashSet::new()) };
        let applis = textes(e, "application");
        let mut flou = !applis.is_empty() && !applis.iter().any(|x| x == "any");
        flou |= !crate::lit_panos::criteres_perdus(e).is_empty();
        R {
            id: (k + 1).to_string(), de: zones(e, "from"), vers: zones(e, "to"), sorte: e.t("rule-type").into(), src: self.adresses(&textes(e, "source"), e.t("negate-source") == "yes"),
            dst: self.adresses(&textes(e, "destination"), e.t("negate-destination") == "yes"), svc, flou: flou || flou_svc, flou_svc: flou_svc && !flou, pass: e.t("action") == "allow", sif: None, dif: None,
        }
    }
    fn nat(&self, e: &Noeud) -> Vec<N> {
        let (svc, flou) = self.service(if e.t("service").is_empty() { "any" } else { e.t("service") }, &mut HashSet::new());
        let hote = |s: &str| -> Result<Iv, ()> {
            if self.objet(&["address", "address-group"], s).is_none() {
                if let Some((a, _)) = cidr(s) {
                    return Ok((a, a));
                }
            }
            match self.adresses(&[s.to_string()], false) { Adr { iv, flou: false, .. } if iv.len() == 1 => Ok(iv[0]), _ => Err(()) }
        };
        let t = e.enfant("destination-translation").or(e.enfant("dynamic-destination-translation"));
        let mut o = vec![N {
            de: zones(e, "from"), vers: zones(e, "to"), src: self.adresses(&textes(e, "source"), false), dst: self.adresses(&textes(e, "destination"), false), svc: svc.clone(), flou,
            cible: t.map(|t| hote(t.t("translated-address"))), port: t.and_then(|t| t.t("translated-port").parse().ok()),
        }];
        if let Some(s) = e.chemin("source-translation/static-ip").into_iter().find(|s| s.t("bi-directional") == "yes") {
            let publique = hote(s.t("translated-address"));
            let prive = self.adresses(&textes(e, "source"), false);
            o.push(N {
                de: None, vers: zones(e, "to"), src: Adr { iv: vec![(0, MAX)], ..Default::default() },
                dst: Adr { iv: publique.iter().copied().collect(), flou: publique.is_err(), neg: false }, svc, flou,
                cible: Some(if prive.iv.len() == 1 && !prive.flou { Ok(prive.iv[0]) } else { Err(()) }), port: None,
            });
        }
        o
    }
}

fn vise(svc: &Ports, k: &Flux) -> Sur {
    Sur::si(svc.as_ref().is_none_or(|l| l.iter().any(|x| x.0 == k.p && k.port >= x.1 && k.port <= x.2)))
}
fn dans(l: &Option<Vec<String>>, z: &str) -> Sur {
    Sur::si(l.as_ref().is_none_or(|l| l.iter().any(|x| x == z)))
}

/// Écarts entre la conf lue et `ecrit`, la conf FortiGate produite.
pub(crate) fn controler(texte: &str, choix: &str, ir: &Ir, ecrit: &str, tbl: &[LigneIface], trace: &[Trace]) -> (Vec<Ecart>, Vec<Point>) {
    // La conf vient d'être lue une première fois : ces trois sorties ne devraient jamais servir.
    let illisible = || (vec![], if ir.nats.iter().any(|n| n.on && n.to_dst.is_some()) { vec![point("manual", "Contrôle des serveurs publiés", format!("{RISQUE}second contrôle impossible : fichier d'origine non relu."))] } else { vec![] });
    let Ok(mut x) = xml::lire(texte, false) else { return illisible() };
    while x.nom != "config" {
        match x.enfants.iter().position(|e| matches!(e.nom.as_str(), "result" | "config")) {
            Some(i) => x = x.enfants.swap_remove(i),
            None => return illisible(),
        }
    }
    let l = x.chemin("devices/entry/vsys/entry");
    let Some(v) = l.iter().find(|v| v.cle == choix).or(l.first()).copied() else { return illisible() };
    let c = Conf { portees: [Some(v), x.enfant("shared")].into_iter().flatten().collect() };
    let mut zone: HashMap<String, String> = HashMap::new();
    for z in v.chemin("zone/entry") {
        z.chemin("network").iter().flat_map(|n| &n.enfants).flat_map(|t| &t.enfants).for_each(|m| {
            zone.entry(m.texte.trim().into()).or_insert(z.cle.clone());
        });
    }
    let actives = |e: &&Noeud| e.t("disabled") != "yes";
    // Une règle modifiée par l'utilisateur est jugée sur ce qu'il a demandé. Le reste vient toujours du texte.
    let allumee = |k: usize, e: &&Noeud| ir.touches.get(&(k + 1).to_string()).and_then(|t| t.on).unwrap_or_else(|| actives(e));
    let regles: Vec<R> = v.chemin("rulebase/security/rules/entry").into_iter().enumerate().filter(|x| allumee(x.0, &x.1)).map(|(k, e)| {
        let mut r = c.regle(k, e);
        if let Some(t) = ir.touches.get(&r.id) {
            let adr = |c: &Cote| Adr { iv: c.iv.clone(), flou: c.missing || !c.op.is_empty(), neg: false };
            r.pass = t.pass.unwrap_or(r.pass);
            r.src = t.src.as_ref().map_or(r.src, adr);
            r.dst = t.dst.as_ref().map_or(r.dst, adr);
            if let Some(s) = &t.svc {
                r.svc = s.as_ref().map(|l| l.iter().map(|a| (a.p, a.a, a.b)).collect());
                r.flou &= !r.flou_svc;
            }
            (r.sif, r.dif) = (t.sif.clone(), t.dif.clone());
        }
        r
    }).collect();
    let nats: Vec<N> = v.chemin("rulebase/nat/rules/entry").into_iter().filter(actives).filter(|e| matches!(e.t("nat-type"), "" | "ipv4")).flat_map(|e| c.nat(e)).collect();
    let defaut = |n: &str, usine: bool| v.chemin("rulebase/default-security-rules/rules/entry").into_iter().find(|e| e.cle == n).map(|e| e.t("action")).filter(|a| !a.is_empty()).map_or(usine, |a| a == "allow");
    let (intra, inter) = (defaut("intrazone-default", true), defaut("interzone-default", false));

    let f = Ecrite::lire(ecrit, ir, tbl);
    let ou = |n: i64| f.ou(n);
    /// Décision de PAN-OS : autorise possible, refuse possible, règle citée, cible, et si elle tient à une interface inconnue.
    type Verdict = (bool, bool, String, Cible, bool);
    // Sans route vers une adresse publiée, sa zone est celle que donnent ses redirections.
    let deduite = |d: i64| nats.iter().filter(|n| n.cible.is_some() && n.dst.a(d) == Oui).find_map(|n| n.vers.as_ref().filter(|l| l.len() == 1).map(|l| l[0].clone()));
    let panos = |k: &Flux, si: &str, di: Option<&str>, nats: &[&N], regles: &[&R]| -> Vec<Verdict> {
        // Une interface sans zone ne laisse rien passer.
        let Some(zs) = zone.get(si) else { return vec![(false, true, "interface sans zone".into(), Cible::Aucune, false)] };
        let zd = di.and_then(|i| zone.get(i).cloned()).or_else(|| deduite(k.d));
        // Plusieurs cibles si une ligne de NAT correspond peut-être ; vrai : faute de connaître une interface.
        let (mut cibles, mut fini) = (vec![], false);
        for n in nats {
            let sur = dans(&n.de, zs).et(n.src.a(k.s)).et(n.dst.a(k.d)).et(vise(&n.svc, k)).et(if n.flou { Peut } else { Oui });
            let vers = zd.as_ref().map_or(if n.vers.is_none() { Oui } else { Peut }, |z| dans(&n.vers, z));
            if sur.et(vers) == Non {
                continue;
            }
            let cible = match &n.cible {
                None => Cible::Aucune,
                Some(Err(())) => Cible::Illisible,
                Some(Ok(t)) => {
                    let rang = n.dst.iv.iter().find(|v| k.d >= v.0 && k.d <= v.1).filter(|v| v.1 - v.0 == t.1 - t.0).map_or(0, |v| k.d - v.0);
                    Cible::Vers(t.0 + rang, n.port.filter(|_| k.p != 1).unwrap_or(k.port))
                }
            };
            cibles.push((cible, vers == Peut));
            if sur.et(vers) == Oui {
                fini = true;
                break;
            }
        }
        if !fini {
            cibles.push((Cible::Aucune, false));
        }
        cibles.into_iter().map(|(cible, doute)| {
            let zf = match cible { Cible::Vers(t, _) => ou(t).and_then(|i| zone.get(&i).cloned()), Cible::Aucune => zd.clone(), Cible::Illisible => None };
            let meme = zf.as_ref().map_or(Peut, |z| Sur::si(z == zs));
            let autre = match meme { Oui => Non, Non => Oui, Peut => Peut };
            let sortie = match cible { Cible::Vers(t, _) => ou(t), Cible::Aucune => di.map(str::to_string), Cible::Illisible => None };
            let choisie = |l: &[String], i: Option<&str>| if l.is_empty() { Oui } else { i.map_or(Peut, |i| Sur::si(l.iter().any(|x| x == i))) };
            let vers = |r: &R| if let Some(l) = &r.dif { choisie(l, sortie.as_deref()) } else { zf.as_ref().map_or(if r.vers.is_none() { Oui } else { Peut }, |z| dans(&r.vers, z)) };
            let (mut oui, mut non) = (false, false);
            for r in regles {
                let sorte = match if r.dif.is_some() { "" } else { r.sorte.as_str() } { "intrazone" => meme, "interzone" => vers(r).et(autre), _ => vers(r) };
                let m = r.sif.as_ref().map_or_else(|| dans(&r.de, zs), |l| choisie(l, Some(si))).et(sorte).et(r.src.a(k.s)).et(r.dst.a(k.d)).et(vise(&r.svc, k)).et(if r.flou { Peut } else { Oui });
                if m != Non {
                    oui |= r.pass;
                    non |= !r.pass;
                }
                if m == Oui {
                    return (oui, non, r.id.clone(), cible, doute);
                }
            }
            // Zone du serveur inconnue et décision partagée : rien ne permet de conclure.
            let doute = doute || (zf.is_none() && cible != Cible::Aucune && oui);
            let fin = [(meme, intra), (autre, inter)];
            let (o, n) = (fin.iter().any(|x| x.0 != Non && x.1), fin.iter().any(|x| x.0 != Non && !x.1));
            (oui | o, non | n, if meme == Oui { "intrazone-default" } else { "interzone-default" }.into(), cible, doute)
        }).collect()
    };
    // Adresses d'essai : bornes des objets, réseaux raccordés, un hôte d'internet, adresses publiées.
    let mut vives: Vec<i64> = ir.ifaces.values().filter_map(|i| i.ip).map(|(a, l)| if l >= 31 { a } else { net_start(a, l) + (taille(l) / 2) + 1 }).collect();
    vives.push(ip2n("203.0.113.250").unwrap_or(1));
    let publiees: Vec<i64> = nats.iter().filter(|n| n.cible.is_some()).flat_map(|n| n.dst.iv.iter().map(|v| v.0)).filter(|a| *a > 0).collect();
    let mut graine: u64 = 11;
    let mut tire = |n: usize| {
        graine = graine.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        ((graine >> 33) as usize) % n.max(1)
    };
    let mut ecarts: Carte<Ecart> = Carte::new();
    let mut indecis: Vec<i64> = vec![];
    let mut juger = |k: Flux, si: &str, di: Option<&str>, nats: &[&N], regles: &[&R], politiques: &[&P]| {
        let verdicts = panos(&k, si, di, nats, regles);
        // Adresse publiée que rien ne redirige pour ce flux : elle ne mène à aucune machine.
        let publiee = nats.iter().any(|n| n.cible.is_some() && n.dst.a(k.d) == Oui && n.dst.iv != [(0, MAX)]);
        for (passe, dit, but) in f.issues(&k, si, politiques) {
            let faux = |v: &Verdict| {
                let perdue = match v.3 { Cible::Aucune => publiee, Cible::Illisible => true, Cible::Vers(..) => false };
                (passe && v.0 && v.3.ailleurs(&k, but)) || if passe { !v.0 } else { !v.1 && !perdue }
            };
            // Plusieurs lectures possibles : une seule qui convient suffit, sauf si l'autre ne tient qu'à une interface inconnue.
            if !verdicts.iter().all(faux) {
                let vague = |v: &Verdict| v.4 && (faux(v) || (v.1 && ou(but.0).is_none()));
                if passe && but.0 != k.d && verdicts.iter().any(vague) && !indecis.contains(&k.d) {
                    indecis.push(k.d);
                }
                continue;
            }
            let (oui, _, id, voulu, _) = verdicts[0].clone();
            let ailleurs = passe && oui;
            let regle = trace.iter().any(|t| t.off && (t.de == id || t.de.strip_prefix(id.as_str()).is_some_and(|r| r.starts_with('.'))));
            let cle = format!("{id}{passe}{dit}{ailleurs}");
            if !ecarts.has(&cle) {
                let mot = |p: bool| if p { "pass" } else { "block" }.to_string();
                let port = |p: i64| if k.p == 1 { String::new() } else { format!("/{p}") };
                let suite = if ailleurs { format!(", arrive à {}{} au lieu de {}", n2ip(but.0), port(but.1), voulu.dit(&k, port)) } else { String::new() };
                let ex = format!("{} vers {}, {}{}{suite} (relecture du XML)", n2ip(k.s), n2ip(k.d), pname(k.p).unwrap_or(""), port(k.port));
                ecarts.set(&cle, Ecart { id: id.clone(), de: mot(oui), vers: mot(passe), count: 0, ex, elargi: passe, attendu: !ailleurs && (dit || (!passe && regle)) });
            }
            ecarts.get_mut(&cle).unwrap().count += 1;
        }
    };
    let (tous_nats, toutes): (Vec<&N>, Vec<&R>) = (nats.iter().collect(), regles.iter().collect());
    let ecrites: Vec<&P> = f.politiques.iter().collect();
    let essais = (2_000_000 / (regles.len() + 1).pow(2)).clamp(6, 80);
    let cotes = regles.iter().map(|r| (&r.src, &r.dst, &r.svc)).chain(nats.iter().map(|n| (&n.src, &n.dst, &n.svc)));
    for (s, d, svc) in cotes {
        let (mut ls, mut ld): (Vec<i64>, Vec<i64>) = (bornes(&s.iv).collect(), bornes(&d.iv).collect());
        ls.extend(&vives);
        ld.extend(vives.iter().chain(&publiees));
        let mut lp: Vec<(i64, i64)> = vec![(6, 443), (6, 22), (17, 53), (1, 8), (6, 40000)];
        lp.extend(svc.iter().flatten().flat_map(|x| [(x.0, x.1), (x.0, x.2)]));
        for _ in 0..essais {
            let (p, port) = lp[tire(lp.len())];
            let k = Flux { s: ls[tire(ls.len())], d: ld[tire(ld.len())], p, port };
            let l = f.par_ou(k.s);
            let l: Vec<&String> = l.iter().filter(|i| ir.ifaces.has(i)).collect();
            // Conf sans aucune interface : les adresses publiées ont leur propre message plus bas.
            if l.is_empty() {
                continue;
            }
            let si = l[tire(l.len())].clone();
            let di = ou(k.d);
            let politiques = f.depuis(&ecrites, k.s, &si);
            juger(k, &si, di.as_deref(), &tous_nats, &toutes, &politiques);
        }
    }
    // Chaque adresse publiée, depuis chaque réseau : c'est là qu'une VIP mal rattachée ouvre ou coupe.
    let adresses = crate::juge_vip::sans_double(nats.iter().filter(|n| n.cible.is_some()).flat_map(|n| {
        let dedans = |d: &i64| n.dst.iv.iter().any(|v| *v != (0, MAX) && *d >= v.0 && *d <= v.1);
        bornes(&n.dst.iv).chain(regles.iter().flat_map(|r| bornes(&r.dst.iv))).filter(|d| *d > 0 && dedans(d)).collect::<Vec<_>>()
    }));
    let vives = crate::juge_vip::sans_double(vives);
    let aveugle = !f.sans_adresse().is_empty();
    let mut vides: Vec<i64> = vec![];
    let mut points = crate::juge_vip::parcourir(&adresses, crate::juge_vip::TRAVAIL, |d, large, reste| {
        let (dn, dr): (Vec<&N>, Vec<&R>) = (nats.iter().filter(|n| n.dst.a(d) != Non).collect(), regles.iter().filter(|r| r.dst.a(d) != Non).collect());
        let (dp, di) = (f.visent(d), ou(d));
        let mut ports: Vec<(i64, i64)> = vec![(6, 443), (6, 22), (17, 53)];
        ports.extend(dn.iter().map(|n| &n.svc).chain(dr.iter().map(|r| &r.svc)).flatten().flatten().flat_map(|x| seuils(x.0, x.1, x.2)));
        f.ports(d, &dp, &mut ports);
        ports.sort_unstable();
        ports.dedup();
        let citees = || dn.iter().map(|n| &n.src).chain(dr.iter().map(|r| &r.src)).flat_map(|a| bornes(&a.iv));
        let sources = if large { crate::juge_vip::sans_double(citees()) } else if aveugle { crate::juge_vip::sans_double(vives.iter().copied().chain(citees())) } else { vives.clone() };
        let mut essaye = false;
        for s in sources {
            let sn: Vec<&N> = dn.iter().filter(|n| n.src.a(s) != Non).copied().collect();
            let sr: Vec<&R> = dr.iter().filter(|r| r.src.a(s) != Non).copied().collect();
            for si in f.par_ou(s).iter().filter(|i| ir.ifaces.has(i)) {
                essaye = true;
                let sp = f.depuis(&dp, s, si);
                let cout = dn.len() + dr.len() + dp.len() + ports.len() * (8 + sn.len() + sr.len() + sp.len());
                if *reste < cout {
                    return false;
                }
                *reste -= cout;
                for &(p, port) in &ports {
                    juger(Flux { s, d, p, port }, si, di.as_deref(), &sn, &sr, &sp);
                }
            }
        }
        if !large && !essaye && f.publie(d) {
            vides.push(d);
        }
        true
    });
    indecis.extend(vides);
    points.extend(f.indecis(&indecis));
    points.extend(f.limites(false));
    (ecarts.values().cloned().collect(), points)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::convertir::{convertir, Options, Resultat};

    /// Zone trust sur deux ports ; `nats` : zone d'entrée et serveur ; `regles` : zones d'entrée, zone de sortie, action.
    fn conf(nats: &[(&str, &str)], regles: &[(&str, &str, &str, &str)]) -> String {
        let m = |l: &str| l.split(',').map(|x| format!("<member>{x}</member>")).collect::<String>();
        let ifs: String = [("1", "203.0.113.2/24"), ("2", "10.1.0.1/16"), ("3", "172.16.10.1/24"), ("4", "10.2.0.1/16")].iter().map(|(n, a)| format!("<entry name=\"ethernet1/{n}\"><layer3><ip><entry name=\"{a}\"/></ip></layer3></entry>")).collect();
        let zones: String = [("untrust", "ethernet1/1"), ("trust", "ethernet1/2,ethernet1/4"), ("dmz", "ethernet1/3")].iter().map(|(z, i)| format!("<entry name=\"{z}\"><network><layer3>{}</layer3></network></entry>", m(i))).collect();
        let nats: String = nats.iter().enumerate().map(|(k, (de, vers))| format!("<entry name=\"n{k}\"><from>{}</from><to><member>untrust</member></to><source><member>any</member></source><destination><member>203.0.113.10</member></destination><service>any</service><destination-translation><translated-address>{vers}</translated-address></destination-translation></entry>", m(de))).collect();
        let regles: String = regles.iter().enumerate().map(|(k, (de, vers, dst, act))| format!("<entry name=\"r{k}\"><from>{}</from><to>{}</to><source><member>any</member></source><destination>{}</destination><application><member>any</member></application><service><member>any</member></service><action>{act}</action></entry>", m(de), m(vers), m(dst))).collect();
        format!("<config urldb=\"paloaltonetworks\"><devices><entry name=\"l\"><network><interface><ethernet>{ifs}</ethernet></interface><virtual-router><entry name=\"d\"><interface>{}</interface><routing-table><ip><static-route><entry name=\"d\"><nexthop><ip-address>203.0.113.1</ip-address></nexthop><interface>ethernet1/1</interface><destination>0.0.0.0/0</destination></entry></static-route></ip></routing-table></entry></virtual-router></network><vsys><entry name=\"vsys1\"><zone>{zones}</zone><rulebase><security><rules>{regles}</rules></security><nat><rules>{nats}</rules></nat></rulebase></entry></vsys></entry></devices></config>", m("ethernet1/1,ethernet1/2,ethernet1/3,ethernet1/4"))
    }
    fn ecarts(t: &str, r: &Resultat, ecrit: &str) -> Vec<Ecart> {
        let tbl: Vec<LigneIface> = r.ifaces.iter().map(|x| x.0.clone()).collect();
        controler(t, "", &r.ir, ecrit, &tbl, &r.trace).0.into_iter().filter(|e| !e.attendu).collect()
    }
    /// Conversion juste, puis la même conf écrite avec un ancien défaut : le contrôle doit le voir.
    #[track_caller]
    fn vu(t: &str, defaut: impl Fn(String) -> String, elargi: bool) {
        let r = convertir(t, false, &Options::default());
        let bon = &r.fichiers[0].texte;
        assert!(ecarts(t, &r, bon).is_empty(), "{:#?}\n{bon}", ecarts(t, &r, bon));
        let faux = defaut(bon.clone());
        assert_ne!(&faux, bon);
        assert!(ecarts(t, &r, &faux).iter().any(|e| e.elargi == elargi), "{:#?}\n{faux}", ecarts(t, &r, &faux));
    }
    fn sans_filtre(t: String) -> String {
        t.lines().filter(|l| !l.contains("srcintf-filter")).map(|l| format!("{l}\n")).collect()
    }
    /// Rattache à la VIP la politique qui vise l'adresse publiée.
    fn rattachee(t: String) -> String {
        t.replace("set dstintf \"ethernet1/1\"\n", "set dstintf \"ethernet1/3\"\n").replace("set dstaddr \"203.0.113.10\"", "set dstaddr \"VIP_n0\"")
    }

    #[test]
    fn voit_un_serveur_interne_ouvert_a_internet() {
        let t = conf(&[("trust", "172.16.10.10")], &[("trust,untrust", "untrust", "203.0.113.10", "allow")]);
        vu(&t, |x| rattachee(sans_filtre(x)), true);
    }
    fn points(t: &str, r: &Resultat, ecrit: &str) -> Vec<Point> {
        let tbl: Vec<LigneIface> = r.ifaces.iter().map(|x| x.0.clone()).collect();
        controler(t, "", &r.ir, ecrit, &tbl, &r.trace).1
    }
    fn sans_ip(t: &str, n: &str, a: &str) -> String {
        let (de, vers) = (format!("<entry name=\"ethernet1/{n}\"><layer3><ip><entry name=\"{a}\"/></ip></layer3></entry>"), format!("<entry name=\"ethernet1/{n}\"><layer3><dhcp-client><enable>yes</enable></dhcp-client></layer3></entry>"));
        assert!(t.contains(&de));
        t.replace(&de, &vers)
    }
    #[test]
    fn interface_sans_adresse_essayee_ou_dite() {
        // Réseaux internes en DHCP : l'accès depuis Internet se voit encore.
        let t = conf(&[("trust", "172.16.10.10")], &[("trust,untrust", "untrust", "203.0.113.10", "allow")]);
        let t = sans_ip(&sans_ip(&t, "2", "10.1.0.1/16"), "4", "10.2.0.1/16");
        vu(&t, |x| rattachee(sans_filtre(x)), true);
        // Aucune adresse : la zone du serveur est inconnue, le contrôle le dit au lieu de se taire.
        let t = conf(&[("untrust", "172.16.10.10")], &[("untrust", "dmz", "203.0.113.10", "allow")]);
        let r = convertir(&t, false, &Options::default());
        assert!(points(&t, &r, &r.fichiers[0].texte).is_empty());
        let t = sans_ip(&sans_ip(&sans_ip(&sans_ip(&t, "1", "203.0.113.2/24"), "2", "10.1.0.1/16"), "3", "172.16.10.1/24"), "4", "10.2.0.1/16").replace("<destination>0.0.0.0/0</destination>", "<destination>192.0.2.0/24</destination>");
        let r = convertir(&t, false, &Options::default());
        let texte = &r.fichiers[0].texte;
        assert!(texte.contains("config firewall vip"), "{texte}");
        assert!(r.risques().any(|p| p.msg.contains("ethernet1/3") && p.msg.contains("203.0.113.10")), "{:#?}\n{texte}", r.ir.issues);
    }
    #[test]
    fn voit_le_defaut_dans_une_grosse_conf() {
        // `n` autres redirections, chacune avec ses règles ; la fautive est la première, au milieu ou la dernière.
        for (n, regles) in [(3, 2), (60, 10)] {
            for rang in [0, n / 2, n] {
                let t = conf(&[("trust", "172.16.10.10")], &[("trust,untrust", "untrust", "203.0.113.10", "allow")]);
                let nat = |i: usize| format!("<entry name=\"x{i}\"><from><member>untrust</member></from><to><member>untrust</member></to><source><member>any</member></source><destination><member>203.0.113.{}</member></destination><service>any</service><destination-translation><translated-address>172.16.10.{}</translated-address></destination-translation></entry>", 20 + i, 20 + i);
                let regle = |i: usize, k: usize| format!("<entry name=\"x{i}_{k}\"><from><member>untrust</member></from><to><member>dmz</member></to><source><member>198.51.100.{}</member></source><destination><member>203.0.113.{}</member></destination><application><member>any</member></application><service><member>any</member></service><action>allow</action></entry>", 1 + k, 20 + i);
                let (avant, apres): (String, String) = ((0..rang).map(nat).collect(), (rang..n).map(nat).collect());
                let plus: String = (0..n).flat_map(|i| (0..regles).map(move |k| (i, k))).map(|(i, k)| regle(i, k)).collect();
                let t = t.replace("<nat><rules>", &format!("<nat><rules>{avant}")).replace("</rules></nat>", &format!("{apres}</rules></nat>")).replace("</rules></security>", &format!("{plus}</rules></security>"));
                vu(&t, |x| rattachee(sans_filtre(x)), true);
            }
        }
    }
    #[test]
    fn voit_un_refus_perdu() {
        let t = conf(&[("untrust", "172.16.10.10")], &[("trust,untrust", "any", "203.0.113.10", "deny"), ("trust", "untrust", "any", "allow")]);
        vu(&t, |x| {
            let i = x.find("edit 1\n").unwrap();
            let j = x[i..].find("Palo Alto regle 2").map_or(x.len(), |j| i + j);
            // Seul le refus est rattaché, pas la sortie qui le suit.
            let k = x[i..j].rfind("    edit ").map_or(j, |k| i + k);
            format!("{}{}{}", &x[..i], rattachee(x[i..k].to_string()), &x[k..])
        }, true);
    }
    #[test]
    fn voit_le_mauvais_serveur() {
        let t = conf(&[("untrust", "172.16.10.10"), ("trust", "172.16.10.11")], &[("trust,untrust", "dmz", "203.0.113.10", "allow")]);
        vu(&t, sans_filtre, false);
    }
}

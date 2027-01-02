//! Lecture de la partie IPv6 d'un FortiGate.

use super::*;
use crate::lit_fgt::{commun, cotes, Arbre, Noeud};
use crate::outils::num;

/// Sections lues ici. Sans IPv6 à convertir, elles restent dans la liste de ce qui n'est pas repris.
pub(crate) const SECTIONS: [&str; 5] = ["firewall address6", "firewall addrgrp6", "router static6", "firewall policy6", "firewall consolidated policy"];
/// Réglages du bloc `ipv6` d'une interface déjà traités, déjà signalés ailleurs, ou sans effet à signaler.
const INTERFACE6: &[&str] = &[
    "ip6-address", "ip6-mode", "ip6-allowaccess", "ip6-send-adv", "autoconf", "dhcp6-relay-service", "dhcp6-relay-type", "dhcp6-relay-ip", "nd-mode", "ip6-manage-flag", "ip6-other-flag", "ip6-max-interval",
    "ip6-min-interval", "ip6-default-life", "ip6-hop-limit", "ip6-link-mtu", "ip6-reachable-time", "ip6-retrans-time", "ip6-dns-server-override", "interface-identifier", "unique-autoconf-addr", "ra-send-mtu",
];

/// Services ICMPv6 présents sur tout FortiGate, pour une conf partielle qui les cite sans les définir.
pub(crate) fn usuels(ir: &Ir, six: &mut Ir6) {
    for (n, a, b) in [("PING6", 128, 128), ("ALL_ICMP6", 0, 255)] {
        if !six.svc.has(n) && !ir.svc.has(n) && !ir.sgrp.has(n) {
            six.svc.set(n, Svc { auto: true, ..Svc::new(n, vec![Atom::new(ICMP6, a, b)], "") });
        }
    }
}
/// Service de protocole `ICMP6`.
pub(crate) fn service(e: &Noeud) -> Svc {
    let lu = e.un("icmptype").filter(|t| !t.is_empty()).map(|t| num(&t).filter(|t| (0..=255).contains(t)));
    let (a, b) = match lu {
        None => (0, 255),
        Some(t) => (t.unwrap_or(0), t.unwrap_or(0)),
    };
    let mut s = Svc::new(&e.nom, vec![Atom::new(ICMP6, a, b)], &e.ou("comment", ""));
    if lu == Some(None) {
        s.why = Some("type ICMPv6 illisible".into());
    } else if e.plein("icmpcode") {
        s.why = Some("code ICMPv6 précis".into());
    }
    s
}
/// Services ICMPv6 que citent ces noms, groupes ouverts.
pub(crate) fn icmp6_cites(six: &Ir6, noms: &[String]) -> Vec<String> {
    let (mut vus, mut o, mut pile) = (Ens::new(), vec![], noms.to_vec());
    while let Some(n) = pile.pop() {
        if !vus.add(&n) {
            continue;
        }
        match six.sgrp.get(&n) {
            Some(g) => pile.extend(g.members.iter().cloned()),
            None if six.svc.has(&n) => o.push(n),
            None => {}
        }
    }
    o.sort();
    o
}

/// « any » et « internet » ont un sens à part dans le modèle : un objet de ce nom en change.
fn nom(n: &str) -> String {
    if ["any", "internet"].contains(&n) { format!("{n}_v6") } else { n.into() }
}
fn noms(e: &Noeud, k: &str) -> Vec<String> {
    e.liste(k).iter().filter(|n| !n.is_empty()).map(|n| nom(n)).collect()
}
fn plage(s: &str) -> Option<Iv6> {
    let (a, b) = s.split_once('-').unwrap_or((s, s));
    Some((ip6(a)?, ip6(b)?)).filter(|v| v.0 <= v.1)
}
fn adresse(e: &Noeud) -> Genre6 {
    let ty = e.ou("type", "ipprefix");
    let lu = match ty.as_str() {
        // Sans `ip6`, c'est tout IPv6.
        "ipprefix" => cidr6(&e.ou("ip6", "::/0")).map(|(a, l)| reseau6(a, l)).ok_or("adresse illisible".to_string()),
        "iprange" => ip6(&e.ou("start-ip", "::")).zip(ip6(&e.ou("end-ip", "::"))).filter(|v| v.0 <= v.1).ok_or("plage illisible".to_string()),
        "fqdn" if e.ou("fqdn", "").contains('*') => Err("FQDN générique (*)".into()),
        "fqdn" if e.plein("fqdn") => return Genre6::Fqdn(e.ou("fqdn", "")),
        _ => Err(format!("type « {ty} »")),
    };
    lu.map_or_else(Genre6::Bad, |v| Genre6::Ip(v.0, v.1))
}
/// Objet pour cet intervalle : celui qui existe déjà, sinon un nouveau.
fn objet(six: &mut Ir6, base: &str, v: Iv6, comment: &str) -> String {
    if let Some(o) = six.addr.values().find(|o| o.genre == Genre6::Ip(v.0, v.1)) {
        return o.name.clone();
    }
    let (mut n, mut i) = (base.to_string(), 2);
    while six.addr.has(&n) || six.agrp.has(&n) {
        n = format!("{base}_{i}");
        i += 1;
    }
    six.addr.set(&n, Addr6::new(&n, Genre6::Ip(v.0, v.1), comment));
    n
}
/// Un nom absent des objets IPv6 est illisible, même si un objet IPv4 le porte : les deux tables sont séparées.
fn connaitre(six: &mut Ir6, l: &[String]) {
    for n in l {
        if !six.addr.has(n) && !six.agrp.has(n) {
            six.addr.set(n, Addr6::new(n, Genre6::Bad("absent des objets IPv6".into()), ""));
        }
    }
}

/// Table des politiques, selon la version de FortiOS.
#[derive(Clone, Copy, PartialEq)]
enum Table {
    Commune,
    Consolidee,
    Policy6,
}
/// Les adresses IPv6 sont-elles inversées ? `None` : la version ne permet pas de le dire.
/// Une seule option valait pour les deux familles jusqu'à la 7.2.0 ; chacune a la sienne depuis la 7.2.2.
fn inversee(e: &Noeud, cle: &str, table: Table, version: Option<(u32, u32, u32)>, separees: bool) -> Option<bool> {
    let (propre, commune) = (format!("{cle}6-negate"), e.est(&format!("{cle}-negate"), "enable"));
    if table != Table::Policy6 && e.plein(&propre) {
        return Some(e.est(&propre, "enable"));
    }
    if !commune || table != Table::Commune {
        return Some(commune);
    }
    match version {
        _ if separees => Some(false),
        Some(v) if v < (7, 2, 1) => Some(true),
        Some(v) if v >= (7, 2, 2) => Some(false),
        _ => None,
    }
}

struct Vip6 {
    /// Adresse publique. L'adresse interne n'est jamais ouverte.
    ext: Result<Iv6, String>,
    filtre: bool,
    /// Réglages de la traduction, pour comparer deux confs.
    sens: u64,
}
struct Lecture<'a> {
    zones: &'a HashMap<String, Vec<String>>,
    version: Option<(u32, u32, u32)>,
    /// Un réglage `srcaddr6-negate` ou `dstaddr6-negate` existe dans la conf.
    separees: bool,
    profonds: Vec<String>,
    vips: Carte<Vip6>,
    vgrp: HashMap<String, Vec<String>>,
    /// Règles sans aucun service IPv6, traductions de source perdues, redirections perdues.
    nulles: Vec<String>,
    nat66: Vec<String>,
    rediriges: Vec<String>,
}
impl Lecture<'_> {
    fn politique(&mut self, ir: &mut Ir, six: &mut Ir6, e: &Noeud, table: Table) {
        let (ks, kd) = if table == Table::Policy6 { ("srcaddr", "dstaddr") } else { ("srcaddr6", "dstaddr6") };
        if !(if table == Table::Policy6 { [e.plein(ks), e.plein(kd)] } else { cotes(e, true) }).contains(&true) {
            return;
        }
        let id = if table == Table::Policy6 { format!("{} (policy6)", e.nom) } else { e.nom.clone() };
        let Some(mut r) = commun(ir, six, e, self.zones, &self.profonds, true) else {
            // Une politique commune peut encore avoir sa partie IPv4 : `lit_fgt` nomme celles qui n'ont rien.
            if table != Table::Commune {
                self.nulles.push(id);
            }
            return;
        };
        r.id = id.clone();
        let (src, dst) = (noms(e, ks), noms(e, kd));
        let dst: Vec<String> = uniq(dst.into_iter().flat_map(|n| self.vgrp.get(&n).cloned().unwrap_or_else(|| vec![n])));
        let (publics, mut dst): (Vec<String>, Vec<String>) = dst.into_iter().partition(|n| self.vips.has(n));
        connaitre(six, &src);
        connaitre(six, &dst);
        let nies = ["srcaddr", "dstaddr"].map(|k| inversee(e, k, table, self.version, self.separees));
        if nies.contains(&None) {
            r.flag("manual", "Adresses inversées (negate) : selon la version de FortiOS, ce réglage vaut ou non pour IPv6. La règle n'est pas traduite en IPv6.");
            r.vide = true;
        }
        let [src_neg, dst_neg] = nies.map(|x| x == Some(true));
        let traduit = ["nat64", "nat46"].iter().any(|k| e.est(k, "enable"));
        if r.pass && traduit && (publics.is_empty() || e.est("nat46", "enable")) {
            // La règle ne laisse passer que du trafic traduit : l'écrire telle quelle ouvrirait IPv6 de bout en bout.
            r.flag("manual", "Traduction entre IPv4 et IPv6 (NAT64 ou NAT46) non reprise. La règle ne vaut que pour ce trafic : rien n'est ouvert en IPv6.");
            r.vide = true;
        } else if r.pass && e.est("nat", "enable") {
            r.flag("verify", "NAT IPv6 (NAT66) non repris : l'adresse source n'est plus traduite.");
            self.nat66.push(id.clone());
        }
        if !publics.is_empty() && dst_neg {
            r.flag("manual", "Négation combinée à une VIP IPv6.");
            r.vide = true;
        } else if !publics.is_empty() {
            self.redirections(six, &mut r, &publics, &mut dst);
            if r.pass {
                self.rediriges.push(id);
            }
        }
        let tout = |l: Vec<String>| if l.iter().any(|n| n == "all" || six.addr.get(n).is_some_and(|o| o.genre == Genre6::Ip(0, MAX6))) { vec!["any".to_string()] } else { l };
        let (src, dst) = (tout(src), tout(dst));
        six.rules.push(Regle6::new(r, (src, src_neg), (dst, dst_neg)));
    }
    /// Une redirection n'est pas traduite : la règle vise l'adresse publiée, jamais l'adresse interne.
    fn redirections(&self, six: &mut Ir6, r: &mut Regle, publics: &[String], dst: &mut Vec<String>) {
        if dst.is_empty() {
            r.dif = vec![];
        }
        // La traduction n'est pas reprise, mais deux confs qui publient autre chose ne se valent pas.
        r.critere("vip6", false, publics.iter().map(|n| self.vips.get(n).unwrap().sens).collect(), format!("redirection IPv6 {}", clean(&premiers(publics, 4))));
        for n in publics {
            let v = self.vips.get(n).unwrap();
            match &v.ext {
                Ok(x) => {
                    dst.push(objet(six, &format!("PUB_{n}"), *x, "Adresse publique d'une VIP IPv6"));
                    r.flag("verify", format!("Redirection (VIP IPv6 « {n} ») non reprise : la règle vise l'adresse publiée, l'adresse interne n'est pas ouverte.{}", if v.filtre { " Son filtre sur la source n'est pas repris." } else { "" }));
                }
                // Un blocage garde le nom illisible : `completer6` dira qu'il est incomplet.
                Err(_) if !r.pass => {
                    connaitre(six, std::slice::from_ref(n));
                    dst.push(n.clone());
                }
                Err(w) => r.flag("verify", format!("VIP IPv6 « {n} » retirée de la règle : {w}.")),
            }
        }
        if dst.is_empty() {
            r.flag("manual", "Aucune des redirections IPv6 de la règle ne se lit.");
            r.vide = true;
        }
    }
}

/// Réglages d'une entrée et de ses blocs, sans ceux qui ne changent rien : couleur, commentaire, valeurs d'usine.
fn reglages(t: &Arbre, e: &Noeud) -> String {
    const SANS_EFFET: &[&str] = &["comment", "color", "uuid", "id"];
    const USINE: &[(&str, &str)] = &[("type", "static-nat"), ("portforward", "disable"), ("nat66", "enable"), ("nat64", "disable"), ("protocol", "tcp"), ("status", "enable")];
    let mut l: Vec<String> = e.sets.iter().filter(|(k, v)| !SANS_EFFET.contains(&k.as_str()) && !v.iter().all(String::is_empty) && !USINE.contains(&(k.as_str(), v.join(" ").as_str()))).map(|(k, v)| format!("{k}={v:?}")).collect();
    l.sort();
    l.extend(e.cfg.iter().map(|c| format!("{}[{}]", c.0, reglages(t, &t.n[c.1]))));
    l.extend(e.edits.iter().map(|&k| format!("({}:{})", t.n[k].nom, reglages(t, &t.n[k]))));
    l.join(";")
}

/// Adresses du bloc `ipv6` d'une interface.
fn interface(t: &Arbre, e: &Noeud) -> Iface6 {
    let mut i = Iface6::default();
    for n in e.cfg.iter().filter(|c| c.0 == "ipv6").map(|c| &t.n[c.1]) {
        let edits = |p: &str| -> Vec<&Noeud> { n.cfg.iter().filter(|c| c.0 == p).flat_map(|c| &t.n[c.1].edits).map(|&k| &t.n[k]).collect() };
        let mode = n.ou("ip6-mode", "static");
        i.auto = match mode.as_str() {
            "static" if n.est("autoconf", "enable") => Some("SLAAC".into()),
            "static" => i.auto,
            "dhcp" => Some("DHCPv6".into()),
            "pppoe" => Some("PPPoE".into()),
            "delegated" => Some("préfixe délégué".into()),
            x => Some(format!("mode « {} »", clean(x))),
        };
        let principale = (mode == "static").then(|| n.ou("ip6-address", ""));
        for s in principale.into_iter().chain(edits("ip6-extra-addr").iter().map(|x| x.nom.clone())).filter(|s| !s.is_empty() && s != "::/0") {
            match cidr6(&s) {
                Some((a, _)) if locale(a) => i.notes.push(format!("adresse de lien local {s} non reprise")),
                Some(x) if !i.adresses.contains(&x) => i.adresses.push(x),
                Some(_) => {}
                None => i.notes.push(format!("adresse IPv6 « {} » illisible", clean(&s))),
            }
        }
        for (oui, m) in [
            (n.est("ip6-send-adv", "enable"), "annonces de routeur (RA) non reprises"), (n.est("dhcp6-relay-service", "enable"), "relais DHCPv6 non repris"),
            (!edits("ip6-delegated-prefix-list").is_empty(), "préfixes délégués non repris"), (!edits("vrrp6").is_empty(), "VRRP en IPv6 non repris"),
        ] {
            if oui {
                i.notes.push(m.into());
            }
        }
        let autres = crate::vpn::non_lus(n.sets.iter().map(|(k, v)| (k, v.join(" "))), INTERFACE6);
        if !autres.is_empty() {
            i.notes.push(format!("réglages IPv6 non repris : {}", premiers(&autres, 12)));
        }
    }
    i
}

fn routes(ir: &mut Ir, six: &mut Ir6, l: &[&Noeud]) {
    let mut lues: Vec<(Route6, (i64, i64))> = vec![];
    for e in l {
        let lieu = format!("Route IPv6 {}", e.nom);
        let objet = noms(e, "dstaddr");
        let dst = if let Some(n) = objet.first() {
            six.addr.get(n).and_then(|o| if let Genre6::Ip(a, b) = o.genre { Some((a, longueur6((a, b))?)) } else { None })
        } else {
            cidr6(&e.ou("dst", "::/0")).map(|(a, l)| (reseau6(a, l).0, l))
        };
        let Some((net, len)) = dst else {
            ir.point("manual", lieu, "Destination de route non prise en charge.");
            continue;
        };
        let (passe, ifc) = (e.ou("gateway", ""), e.ou("device", ""));
        let (gw, dest) = (ip6(&passe).filter(|&g| g != 0), format!("{}/{len}", texte6(net)));
        let vrf = ir.ifaces.get(&ifc).map_or(0, |i| i.vrf).max(num(&e.ou("vrf", "0")).unwrap_or(0));
        let zone = e.liste("sdwan-zone");
        let refus = if vrf != 0 {
            format!("Vers {dest}, dans la VRF {vrf} : non reprise, pour ne pas mélanger des réseaux isolés.")
        } else if zone.iter().any(|z| !z.is_empty()) || ["sdwan", "virtual-wan-link"].iter().any(|k| e.est(k, "enable")) {
            format!("Vers {dest}, par le SD-WAN : non reprise en IPv6. À refaire à la main.")
        } else if !passe.is_empty() && passe != "::" && gw.is_none() {
            format!("Vers {dest} : passerelle « {} » illisible, route non reprise.", clean(&passe))
        } else {
            String::new()
        };
        if !refus.is_empty() {
            ir.point("manual", lieu, refus);
            continue;
        }
        let mut r = Route6 { on: !e.est("status", "disable"), net, len, gw, ifc, blackhole: e.est("blackhole", "enable"), distance: num(&e.ou("distance", "")).unwrap_or(10), comment: e.ou("comment", "") };
        if r.on && r.distance >= 255 {
            r.on = false;
            ir.point("verify", format!("Route {dest}"), "Distance 255 : FortiGate n'utilise jamais cette route. Elle est écrite éteinte.");
        }
        if r.on && e.est("dynamic-gateway", "enable") {
            ir.point("verify", format!("Route {dest}"), "Passerelle apprise automatiquement (dynamic-gateway) : à compléter sur la cible.");
        }
        let priorite = num(&e.ou("priority", "")).unwrap_or(1).max(1);
        let rang = (r.distance, priorite);
        lues.push((r, rang));
    }
    // Même choix qu'en IPv4 : une route de secours passerait devant, ou à égalité.
    for (k, (r, rang)) in lues.iter().enumerate() {
        let memes = || lues.iter().enumerate().filter(|(j, x)| *j != k && x.0.on && (x.0.net, x.0.len) == (r.net, r.len));
        let lieu = format!("Route {}/{}", texte6(r.net), r.len);
        let par = r.gw.map_or_else(|| clean(&r.ifc), texte6);
        if r.on && !r.blackhole && memes().any(|x| x.1 .1 < *rang) {
            ir.point("manual", lieu, format!("Route de secours (distance {}, priorité {}) par {par} non reprise : sur Stormshield elle ne resterait pas en attente.", rang.0, rang.1));
            continue;
        }
        if r.on && !r.blackhole && memes().any(|(j, x)| j < k && !x.0.blackhole && x.1 == *rang) {
            ir.point("verify", lieu, "Plusieurs routes de même distance vers ce réseau : partage de charge à refaire à la main.");
        }
        six.routes.push(r.clone());
    }
}

/// Remplit `ir.six` : `address6`, `addrgrp6`, services ICMPv6, `static6`, bloc `ipv6` des interfaces, `srcaddr6` et
/// `dstaddr6` des politiques, `policy6`. Laisse `None` s'il n'y a ni adresse d'interface, ni route, ni règle IPv6.
///
/// `secs` : sections du VDOM choisi et de la partie globale, comme dans `lit_fgt::lire_arbre`. `zones` : interfaces
/// de chaque zone. Appelée juste après la lecture des politiques : `ir.rules` a déjà leur partie IPv4, pas encore
/// les remarques sur les objets non résolus. `ir.six` a déjà les services ICMPv6 et la part IPv6 des groupes de services.
pub(crate) fn lire(ir: &mut Ir, t: &Arbre, secs: &[&(String, usize)], zones: &HashMap<String, Vec<String>>) {
    let mut six = ir.six.take().map_or_else(Ir6::default, |x| *x);
    let sec = |p: &str| -> Vec<&Noeud> { secs.iter().filter(|c| c.0 == p).flat_map(|c| &t.n[c.1].edits).map(|&e| &t.n[e]).collect() };

    // Pas de doute possible : `srcaddr6` dit ce qui vaut pour IPv6.
    six.etat = Etat6::Actif;
    for (n, v) in [("all", (0, MAX6)), ("none", (0, 0))] {
        six.addr.set(n, Addr6::new(n, Genre6::Ip(v.0, v.1), ""));
    }
    for e in sec("firewall address6") {
        let n = nom(&e.nom);
        six.addr.set(&n, Addr6::new(&n, adresse(e), &e.ou("comment", "")));
    }
    for e in sec("firewall addrgrp6") {
        let n = nom(&e.nom);
        if e.est("exclude", "enable") {
            six.addr.set(&n, Addr6::new(&n, Genre6::Bad("groupe avec exclusions".into()), ""));
        } else {
            six.agrp.set(&n, Groupe { members: noms(e, "member"), comment: e.ou("comment", "") });
        }
    }
    let membres: Vec<String> = six.agrp.values().flat_map(|g| g.members.clone()).collect();
    connaitre(&mut six, &membres);

    // Une interface citée par une règle sans être définie ici appartient peut-être à un autre VDOM.
    let definies: Vec<&Noeud> = sec("system interface").into_iter().filter(|e| ir.ifaces.get(&e.nom).is_some_and(|i| i.genre != TypeIf::Inconnu)).collect();
    for e in definies {
        let i = interface(t, e);
        if !i.adresses.is_empty() || i.auto.is_some() || !i.notes.is_empty() {
            six.ifaces.set(&e.nom, i);
        }
    }
    routes(ir, &mut six, &sec("router static6"));

    let (communes, consolidees, anciennes) = (sec("firewall policy"), sec("firewall consolidated policy"), sec("firewall policy6"));
    six.lues = communes.len() + consolidees.len() + anciennes.len();
    let tables = [(Table::Commune, &communes), (Table::Consolidee, &consolidees), (Table::Policy6, &anciennes)];
    let toutes = || tables.iter().flat_map(|x| x.1.iter().copied());
    let profils = sec("firewall ssl-ssh-profile");
    let mut l = Lecture {
        zones, version: t.version, separees: toutes().any(|e| e.plein("srcaddr6-negate") || e.plein("dstaddr6-negate")),
        profonds: uniq(toutes().map(|e| e.ou("ssl-ssh-profile", "")).filter(|p| !p.is_empty() && crate::lit_fgt::dechiffre(t, &profils, p))),
        vips: Carte::new(), vgrp: sec("firewall vipgrp6").iter().map(|e| (nom(&e.nom), noms(e, "member"))).collect(), nulles: vec![], nat66: vec![], rediriges: vec![],
    };
    for e in sec("firewall vip6") {
        let ext = if e.est("status", "disable") { Err("désactivée dans la conf lue".into()) } else { plage(&e.ou("extip", "")).filter(|v| v.1 != 0).ok_or("adresse publiée illisible".to_string()) };
        l.vips.set(&nom(&e.nom), Vip6 { ext, filtre: e.plein("src-filter"), sens: crate::modele::empreinte(reglages(t, e)) });
    }
    for (table, entrees) in tables {
        entrees.iter().for_each(|e| l.politique(ir, &mut six, e, table));
    }
    if !l.nulles.is_empty() {
        ir.point("verify", "IPv6", format!("Règles non écrites, car aucun de leurs services ne vaut en IPv6 : {}.", premiers(&l.nulles, 20)));
    }
    if six.rules.is_empty() && six.routes.is_empty() && six.ifaces.values().all(|i| i.adresses.is_empty() && i.auto.is_none()) {
        return;
    }
    for e in sec("system zone").into_iter().filter(|e| e.est("intrazone", "allow") && e.liste("interface").len() > 1) {
        // Comme en IPv4 : placée en dernier, un blocage de l'administrateur garde la priorité.
        let l = e.liste("interface");
        let mut r = Regle { id: format!("zone {}", e.nom), name: format!("Entre interfaces de {}", e.nom), sif: l.clone(), dif: l, comment: "intrazone allow".into(), ..Default::default() };
        r.flag("verify", format!("Règle ajoutée : la zone « {} » laissait passer le trafic entre ses interfaces (intrazone allow).", e.nom));
        six.rules.push(Regle6::new(r, (vec!["any".into()], false), (vec!["any".into()], false)));
    }
    let suite = |l: &[String]| format!("{}{}", premiers(l, 20), if l.len() > 20 { format!(" et {} autre(s)", l.len() - 20) } else { String::new() });
    if !l.rediriges.is_empty() {
        ir.point("manual", "NAT IPv6", format!("Redirections IPv6 (VIP) non reprises, à refaire à la main : règle(s) {}. Ces règles visent l'adresse publiée, les serveurs internes ne sont pas ouverts.", suite(&l.rediriges)));
    }
    if !l.nat66.is_empty() {
        ir.point("manual", "NAT IPv6", format!("Traduction de l'adresse source (NAT66) non reprise, à refaire à la main si les adresses internes ne sont pas publiques : règle(s) {}.", suite(&l.nat66)));
    }
    let quatre: Vec<String> = communes.iter().filter(|e| e.est("action", "accept") && !e.est("status", "disable") && e.est("nat64", "enable") && cotes(e, true).contains(&true) && !cotes(e, false).contains(&false)).map(|e| e.nom.clone()).collect();
    if !quatre.is_empty() {
        ir.point("manual", "NAT64", format!("{RISQUE}les adresses IPv4 de ces politiques servent à une traduction NAT64, non reprise, et leur partie IPv4 est écrite telle quelle. Elle ouvre peut-être plus que l'original. À restreindre ou à éteindre : {}.", suite(&quatre)));
    }
    let perdues: Vec<String> = consolidees.iter().filter(|e| e.plein("srcaddr4") || e.plein("dstaddr4")).map(|e| e.nom.clone()).collect();
    if !perdues.is_empty() {
        ir.point("manual", "Politiques consolidées", format!("Partie IPv4 des politiques de « firewall consolidated policy » non reprise : {}. Seule leur partie IPv6 est convertie.", suite(&perdues)));
    }
    ir.six = Some(Box::new(six));
}

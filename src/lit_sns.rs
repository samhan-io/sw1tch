//! Lecture d'une conf Stormshield : CSV d'objets, CSV de règles et commandes CLI.

use crate::modele::*;
use crate::outils::*;
use crate::reseau;
use crate::vpn::{Dpd, Lien, PropIke, Tunnel};
use std::collections::HashMap;

type Champs = HashMap<String, String>;

/// Champs d'une ligne CSV.
pub(crate) fn csv_ligne(l: &str, d: char) -> Vec<String> {
    let (mut o, mut c, mut q) = (vec![], String::new(), false);
    let mut it = l.chars().peekable();
    while let Some(x) = it.next() {
        if q {
            if x == '"' {
                if it.peek() == Some(&'"') {
                    c.push('"');
                    it.next();
                } else {
                    q = false;
                }
            } else {
                c.push(x);
            }
        } else if x == '"' {
            q = true;
        } else if x == d {
            o.push(std::mem::take(&mut c));
        } else {
            c.push(x);
        }
    }
    o.push(c);
    o
}
pub(crate) fn separateur(l: &str) -> char {
    if l.matches(';').count() > l.matches(',').count() { ';' } else { ',' }
}
/// Paires `cle=valeur` ou `cle="valeur"`.
pub(crate) fn cles_valeurs(s: &str) -> Champs {
    let c: Vec<char> = s.chars().collect();
    let (mut o, mut i) = (Champs::new(), 0);
    while i < c.len() {
        let mut j = i;
        while j < c.len() && est_mot(c[j]) {
            j += 1;
        }
        if !c[i].is_ascii_alphabetic() || c.get(j) != Some(&'=') {
            i += 1;
            continue;
        }
        let k: String = c[i..j].iter().collect::<String>().to_lowercase();
        let d = j + 1;
        let fin = (c.get(d) == Some(&'"')).then(|| c[d + 1..].iter().position(|&x| x == '"')).flatten();
        let (v, n) = match fin {
            Some(p) => (d + 1..d + 1 + p, d + p + 2),
            None => {
                let e = c[d..].iter().position(|x| x.is_whitespace()).map_or(c.len(), |p| d + p);
                (d..e, e)
            }
        };
        o.insert(k, c[v].iter().collect());
        i = n;
    }
    o
}
/// Commande CLI sans ses paramètres : `OBJECT HOST NEW`.
pub(crate) fn commande(s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    let mut fin = c.len();
    for i in 0..c.len() {
        if c[i].is_whitespace() {
            let a = (i..c.len()).find(|&k| !c[k].is_whitespace()).unwrap_or(c.len());
            let b = (a..c.len()).find(|&k| !est_mot(c[k])).unwrap_or(c.len());
            if b > a && c.get(b) == Some(&'=') {
                fin = i;
                break;
            }
        }
    }
    c[..fin].iter().collect::<String>().to_uppercase().trim().to_string()
}
pub(crate) fn colonne(h: &str) -> String {
    let h = h.trim();
    let h = remplace_suites(&h.strip_prefix('#').unwrap_or(h).to_lowercase(), |c| c.is_whitespace() || c == '-', '_');
    match h.as_str() {
        "type_slot" | "slot" => "type",
        "name" | "rule_name" => "rulename",
        "from" | "src" | "source" => "srctarget",
        "to" | "dst" | "destination" => "dsttarget",
        "port" | "dst_port" => "dstport",
        "src_port" => "srcport",
        "protocol" => "ipproto",
        "status" => "state",
        "log" | "log_level" => "loglevel",
        "comments" | "description" => "comment",
        "src_if" => "srcif",
        "dst_if" => "dstif",
        "nat_src" => "natsrctarget",
        "nat_dst" => "natdsttarget",
        "nat_src_port" => "natsrcport",
        "nat_dst_port" => "natdstport",
        _ => return h,
    }
    .to_string()
}
pub(crate) const COLONNES: &str = " type state action loglevel noconnlog count rate synproxy settos qosid ackqosid qosfairness route inspection antivirus sandboxing antispam ftpfiltering urlfiltering mailfiltering sslfiltering fwservice webportalexcept inbound schedule securityinspection tos ipstate ipproto icmptype icmpcode proto etherproto srcuser srcusertype srcuserdomain srcusermethod srctarget srcportop srcport srcif srcgeo srciprep srchostrep srchostrepop via dsttarget dstportop dstport dstif dstgeo dstiprep dsthostrep dsthostrepop natsrctarget natsrclb natsrcarp natsrcportop natsrcport natsrcportlb natdsttarget natdstlb natdstarp natdstportop natdstport natdstportlb beforevpn enforceipsecforward enforceipsecreverse comment rulename nohasync index position global output ruleid rankid folder smc_folder_prio ";

fn usuels() -> Vec<(&'static str, Vec<Atom>)> {
    let t = |x| Atom::new(6, x, x);
    let u = |x| Atom::new(17, x, x);
    vec![
        ("http", vec![t(80)]), ("https", vec![t(443)]), ("ssh", vec![t(22)]), ("telnet", vec![t(23)]), ("ftp", vec![t(21)]), ("smtp", vec![t(25)]),
        ("smtps", vec![t(465)]), ("pop3", vec![t(110)]), ("pop3s", vec![t(995)]), ("imap", vec![t(143)]), ("imaps", vec![t(993)]), ("ldap", vec![t(389)]),
        ("ldaps", vec![t(636)]), ("dns", vec![t(53), u(53)]), ("dns_udp", vec![u(53)]), ("dns_tcp", vec![t(53)]), ("ntp", vec![u(123)]), ("snmp", vec![u(161)]),
        ("syslog", vec![u(514)]), ("microsoft-ds", vec![t(445)]), ("microsoft-ts", vec![t(3389)]), ("firewall_srv", vec![t(1300)]), ("http_proxy", vec![t(8080)]),
    ]
}

impl Ir {
    fn ip_v6(&mut self, n: &str) {
        self.addr.set(n, Addr::new(n, Genre::Bad(crate::six::ADRESSE_V6.into()), ""));
    }
    fn plage(&mut self, n: &str, iv: Option<Iv>, comment: &str, dynamique: bool) {
        match iv {
            Some((a, b)) if a > b => self.addr.set(n, Addr::new(n, Genre::Bad("plage inversée".into()), comment)),
            Some((a, b)) => self.addr.set(n, Addr { dynamique, ..Addr::new(n, Genre::Ip(a, b), comment) }),
            None => self.ip_v6(n),
        }
    }
    fn reseau(&mut self, n: &str, ip: &str, masque: &str, comment: &str) {
        let iv = cidr(&format!("{ip}/{masque}")).map(|(ip, l)| (net_start(ip, l), net_start(ip, l) + taille(l) - 1));
        self.plage(n, iv, comment, false);
    }
    fn service(&mut self, n: &str, pr: &str, a: &str, b: &str, comment: &str) {
        let ps = if pr.to_lowercase().contains("any") { vec![6, 17] } else { proto(&pr.to_lowercase()).into_iter().collect() };
        let bornes = num(a).zip(num(if b.is_empty() { a } else { b }));
        let s = match bornes {
            Some((a, b)) if !ps.is_empty() => Svc::new(n, ps.into_iter().map(|p| Atom::new(p, a, b)).collect(), comment),
            _ => Svc { why: Some("définition illisible".into()), ..Svc::new(n, vec![], "") },
        };
        self.svc.set(n, s);
    }
    fn protocole(&mut self, n: &str, p: &str, comment: &str) {
        let s = match num(p) {
            Some(p) => Svc::new(n, vec![Atom::new(p, 0, if p == 1 { 255 } else { 65535 })], comment),
            None => Svc { why: Some("définition illisible".into()), ..Svc::new(n, vec![], "") },
        };
        self.svc.set(n, s);
    }
    pub(crate) fn voir_iface(&mut self, n: &str) {
        if !n.is_empty() && !n.eq_ignore_ascii_case("any") && !n.eq_ignore_ascii_case("all") && !self.ifaces.has(n) {
            self.ifaces.set(n, Iface { name: n.into(), wan: a_prefixe(n, &["out", "wan", "internet"]), ..Default::default() });
        }
    }
}

fn liste(v: Option<&String>) -> Vec<String> {
    let v = v.map(String::as_str).filter(|v| !v.is_empty()).unwrap_or("any");
    v.split([',', '|', ';']).map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()
}
fn champ<'a>(o: &'a Champs, k: &str) -> &'a str {
    o.get(k).map_or("", String::as_str)
}
/// Nom d'interface dans `Firewall_x`.
fn iface_fw(n: &str) -> Option<&str> {
    sans_prefixe(n, "Firewall_").filter(|x| !x.is_empty())
}
pub fn section_iface(s: &str) -> bool {
    ["ethernet", "vlan", "bridge", "agg", "wifi", "gretun", "gretap", "ipsec", "loopback", "dialup", "usbethernet"]
        .iter().any(|p| sans_prefixe(s, p).is_some_and(|r| r.chars().all(est_mot)))
}
/// Valeur d'une ligne `Cle=valeur` : guillemets ôtés, commentaire `# …` ignoré.
fn valeur_ini(v: &str) -> String {
    let v = v.trim();
    if let Some((x, _)) = v.strip_prefix('"').and_then(|x| x.split_once('"')) {
        return x.into();
    }
    let fin = v.char_indices().find(|&(i, c)| c == '#' && (i == 0 || v[..i].ends_with(char::is_whitespace))).map_or(v.len(), |x| x.0);
    v[..fin].trim().into()
}
/// Section d'interface désignée par son nom système (`ethernet1`) ou par son nom d'usage (`in`).
fn trouver(ini: &[(String, Champs)], n: &str) -> Option<usize> {
    let meme = |a: &str| a.eq_ignore_ascii_case(n);
    ini.iter().position(|(s, _)| meme(s)).or_else(|| ini.iter().position(|(_, c)| meme(champ(c, "name"))))
}
fn section<'a>(ini: &'a mut Vec<(String, Champs)>, n: &str) -> &'a mut Champs {
    let k = trouver(ini, n).unwrap_or_else(|| {
        ini.push((n.into(), Champs::from([("state".to_string(), "1".to_string())])));
        ini.len() - 1
    });
    &mut ini[k].1
}
fn nom_usage(ini: &[(String, Champs)], k: usize) -> String {
    let (s, c) = &ini[k];
    if champ(c, "name").is_empty() { usine(ini, s) } else { champ(c, "name").into() }
}
/// Nom d'usine d'un port sans nom : ethernet0 = out, ethernet1 = in, ethernet2 = dmz1…
fn usine(ini: &[(String, Champs)], s: &str) -> String {
    let Some(n) = nom_usine(s) else { return s.into() };
    if ini.iter().any(|(_, c)| champ(c, "name").eq_ignore_ascii_case(&n)) { s.into() } else { n }
}
pub(crate) fn nom_usine(s: &str) -> Option<String> {
    Some(match s.to_lowercase().strip_prefix("ethernet").and_then(num)? {
        0 => "out".into(),
        1 => "in".into(),
        k => format!("dmz{}", k - 1),
    })
}
fn interface(ini: &[(String, Champs)], k: usize) -> Iface {
    let (s, c) = &ini[k];
    let n = nom_usage(ini, k);
    let v = |x: &str| champ(c, x);
    // Address/Mask, puis Address1/Mask1, etc.
    let ip = |x: String| cidr(&format!("{}/{}", v(&format!("address{x}")), v(&format!("mask{x}")))).filter(|_| !v(&format!("mask{x}")).is_empty());
    let nom = |x: &str| trouver(ini, x).map_or_else(|| usine(ini, x), |k| nom_usage(ini, k));
    let mut i = Iface {
        name: n.clone(), alias: s.clone(), cote_absent: v("protected").is_empty(), wan: v("protected") == "0" || (v("protected").is_empty() && a_prefixe(&n, &["out", "wan"])), ip: ip(String::new()),
        secondaires: (1..64).filter_map(|k| ip(k.to_string())).collect(), dhcp: v("address").eq_ignore_ascii_case("dhcp"),
        ipv6: !v("ipv6address").is_empty(), off: v("state") != "1", mtu: num(v("mtu")).filter(|&m| m != 1500), comment: v("comment").into(), ..Default::default()
    };
    if i.ip.is_none() && !i.secondaires.is_empty() && !i.dhcp {
        i.ip = Some(i.secondaires.remove(0));
    }
    if !v("gateway").is_empty() {
        i.notes.push(format!("passerelle « {} » non reprise", v("gateway")));
    }
    if v("mask").is_empty() && ip2n(v("address")).is_some() {
        i.notes.push(format!("adresse {} sans masque, non reprise", v("address")));
    }
    let est = |p| a_prefixe(s, &[p]);
    if est("ethernet") {
        i.genre = TypeIf::Port;
    } else if est("vlan") {
        i.genre = TypeIf::Vlan;
        i.parent = nom(v("physical"));
        i.tag = num(v("tag")).unwrap_or(0);
        if !v("bridge").is_empty() {
            i.refus = Some("membre d'un pont (bridge)".into());
        }
    } else if est("agg") {
        i.genre = TypeIf::Agregat;
        i.mode = if v("laggmode").is_empty() { "lacp".into() } else { v("laggmode").to_lowercase() };
        let cites = v("interfaces").split(',').map(str::trim).filter(|x| !x.is_empty()).map(nom);
        let lies = (0..ini.len()).filter(|&k| { let a = champ(&ini[k].1, "agg"); !a.is_empty() && (a.eq_ignore_ascii_case(s) || a.eq_ignore_ascii_case(&n)) }).map(|k| nom_usage(ini, k));
        i.membres = uniq(cites.chain(lies));
        if !v("bridge").is_empty() {
            i.refus = Some("membre d'un pont (bridge)".into());
        }
    } else if est("loopback") {
        i.genre = TypeIf::Boucle;
    } else if est("bridge") && ponts(ini, k).len() > 1 {
        i.genre = TypeIf::Pont;
        i.membres = ponts(ini, k);
        // Stormshield filtre entre les ports du pont : le FortiGate doit le faire aussi.
        i.mode = "explicit".into();
    } else {
        let t = [("bridge", "Pont"), ("wifi", "Wi-Fi"), ("dialup", "Modem ou PPPoE"), ("ipsec", "Tunnel IPsec"), ("gre", "Tunnel GRE"), ("usb", "Modem USB")];
        i.genre = TypeIf::Autre(t.iter().find(|x| est(x.0)).map_or("Autre", |x| x.1).into());
    }
    i
}
/// Ports d'un pont : cités par lui, ou rattachés par leur propre section.
fn ponts(ini: &[(String, Champs)], k: usize) -> Vec<String> {
    let (s, c) = &ini[k];
    let cites = champ(c, "interfaces").split(',').map(str::trim).filter(|x| !x.is_empty()).map(|x| trouver(ini, x).map_or_else(|| usine(ini, x), |k| nom_usage(ini, k)));
    let lies = (0..ini.len()).filter(|&j| {
        let b = champ(&ini[j].1, "bridge");
        !b.is_empty() && (b.eq_ignore_ascii_case(s) || b.eq_ignore_ascii_case(champ(c, "name")))
    });
    uniq(cites.chain(lies.map(|j| nom_usage(ini, j))))
}
/// PPPoE : le FortiGate le règle sur le port lui-même. Renvoie le port, ou `None` si ce n'est pas possible.
fn porteur_pppoe(ir: &mut Ir, ini: &[(String, Champs)], k: usize) -> Option<String> {
    let c = &ini[k].1;
    let n = nom_usage(ini, k);
    let d = champ(c, "dialinterface");
    if !a_prefixe(&ini[k].0, &["dialup"]) || !champ(c, "dialtype").eq_ignore_ascii_case("pppoe") || d.is_empty() {
        return None;
    }
    let p = trouver(ini, d).map_or_else(|| usine(ini, d), |k| nom_usage(ini, k));
    if !ir.ifaces.has(&p) {
        ir.ifaces.set(&p, Iface { name: p.clone(), alias: d.into(), genre: TypeIf::Port, ..Default::default() });
    }
    let i = ir.ifaces.get_mut(&p)?;
    if i.adressee() || !matches!(i.genre, TypeIf::Port | TypeIf::Vlan) {
        ir.point("manual", format!("Interface {n}"), format!("PPPoE non repris : « {p} » a déjà une adresse ou n'est ni un port ni un VLAN."));
        return None;
    }
    i.pppoe = Some(clean(champ(c, "dialservice")));
    i.wan = champ(c, "protected") != "1";
    i.cote_absent = champ(c, "protected").is_empty();
    if champ(c, "state") == "0" {
        i.notes.push("modem PPPoE désactivé dans la conf lue".into());
    }
    if champ(c, "dialmode").eq_ignore_ascii_case("auto") {
        i.notes.push("connexion PPPoE à la demande non reprise".into());
    }
    if !champ(c, "mtu").is_empty() {
        i.notes.push(format!("MTU {} du modem PPPoE non reprise", clean(champ(c, "mtu"))));
    }
    ir.point("info", format!("Interface {n}"), format!("Le PPPoE du FortiGate se règle sur le port : « {n} » devient « {p} » dans les règles, le NAT et les routes."));
    Some(p)
}
/// `action=` précédé d'un début de mot.
pub(crate) fn a_cle(l: &str, k: &str) -> bool {
    l.match_indices(k).any(|(i, _)| l[i + k.len()..].starts_with('=') && !l[..i].chars().next_back().is_some_and(est_mot))
}

pub fn lire(texte: &str, ifaces: &[LigneIface]) -> Ir {
    let mut ir = Ir::default();
    if texte.contains('\0') {
        ir.point("manual", "Fichier", "Fichier binaire : une sauvegarde .na ne peut pas être lue ici. Exporter plutôt les objets et les règles en CSV.");
        return ir;
    }
    let texte = texte.strip_prefix('\u{feff}').unwrap_or(texte);
    let (texte, bird) = crate::routage_bird::separer(texte);
    let texte = texte.as_str();
    for (n, a) in usuels() {
        ir.svc.set(n, Svc { auto: true, ..Svc::new(n, a, "") });
    }
    let (mut regles, mut csv, mut cli): (Vec<Champs>, Vec<&str>, Vec<&str>) = (vec![], vec![], vec![]);
    let mut entete: Option<Vec<String>> = None;
    let (mut delim, mut ignorees, mut inconnues) = (',', 0, Ens::new());
    let mut ini: Vec<(String, Champs)> = vec![];
    let mut dans_ini = false;
    // État d'IPv6 dans le fichier réseau, rendu comme la commande qui le règle.
    let mut etat_six = None;
    let mut comptes = crate::utilisateurs::Lecture::default();
    let mut distant = crate::acces::Lecture::default();
    for ligne in texte.split('\n') {
        let l = ligne.trim();
        if l.is_empty() {
            continue;
        }
        if let Some(c) = sans_prefixe(l, "CONFIG").filter(|c| c.starts_with(char::is_whitespace)) {
            cli.push(c.trim_start());
            comptes.config(c.trim_start());
            distant.config(c.trim_start());
            entete = None;
            continue;
        }
        if distant.ligne(l) || comptes.ligne(l) {
            (entete, dans_ini) = (None, false);
            continue;
        }
        let objet = ["host", "range", "fqdn", "network", "service", "protocol", "group", "servicegroup", "router", "time"]
            .iter().any(|p| sans_prefixe(l, p).is_some_and(|r| r.starts_with([',', ';'])));
        // Avec une colonne type en tête, une règle commence par filter ou nat.
        if objet && !entete.as_ref().is_some_and(|h| h[0] != "type" && h.len() > 12) {
            csv.push(l);
            continue;
        }
        let bas = l.to_lowercase();
        if (bas.contains("type_slot") || bas.contains("srctarget")) && !l.contains('=') {
            delim = separateur(l);
            let h: Vec<String> = csv_ligne(l, delim).iter().map(|x| colonne(x)).collect();
            h.iter().filter(|x| !COLONNES.contains(&format!(" {x} "))).for_each(|x| {
                inconnues.add(x);
            });
            entete = Some(h);
            continue;
        }
        let sans_diese = bas.strip_prefix('#').unwrap_or(&bas);
        if sans_diese.starts_with("type,name") || sans_diese.starts_with("type,#name") {
            continue;
        }
        if a_cle(l, "action") && ["srctarget", "dsttarget", "position"].iter().any(|k| a_cle(l, k)) {
            regles.push(cles_valeurs(l));
            continue;
        }
        if let Some(s) = l.strip_prefix('[').and_then(|x| x.strip_suffix(']')).filter(|x| !x.is_empty()) {
            dans_ini = section_iface(s);
            if dans_ini {
                ini.push((s.into(), Champs::new()));
            }
            entete = None;
            continue;
        }
        if dans_ini {
            if let Some((k, v)) = l.split_once('=').filter(|(k, _)| !k.is_empty() && k.chars().all(est_mot)) {
                ini.last_mut().unwrap().1.insert(k.to_lowercase(), valeur_ini(v));
                continue;
            }
        }
        if let Some((_, v)) = l.split_once('=').filter(|(k, _)| k.trim().eq_ignore_ascii_case("ipv6state")) {
            etat_six = Some(if ["0", "off"].contains(&valeur_ini(v).to_lowercase().as_str()) { "NETWORK IPV6 STATE OFF" } else { "NETWORK IPV6 STATE ON" });
        }
        if let Some(h) = &entete {
            let o: Champs = h.iter().cloned().zip(csv_ligne(l, delim)).filter(|(_, v)| !v.is_empty()).map(|(k, v)| (k, v.trim().to_string())).collect();
            if !champ(&o, "action").is_empty() || !champ(&o, "srctarget").is_empty() {
                regles.push(o);
                continue;
            }
        }
        if !l.starts_with('#') {
            // Un objet d'un type inconnu, cité par une règle : au moins, on verra s'il change.
            let f = csv_ligne(l, separateur(l));
            if f.len() > 2 && f[0].chars().all(est_mot) {
                ir.definir('a', &f[1], empreinte(&f[2..f.len().max(4) - 1]));
            }
            ignorees += 1;
        }
    }
    if ignorees > 0 {
        ir.point("verify", "Fichier", format!("{ignorees} ligne(s) non reconnue(s), ignorée(s)."));
    }
    if !inconnues.is_empty() {
        let l: Vec<_> = inconnues.iter().cloned().collect();
        ir.point("verify", "CSV de règles", format!("Colonnes inconnues, non prises en compte : {}.", l.join(", ")));
    }
    csv.iter().for_each(|l| objet_csv(&mut ir, l));

    let mut slots = Ens::new();
    let (mut routes, mut ignorees_cli, mut position): (Vec<Champs>, usize, bool) = (vec![], 0, false);
    let mut ipsec = Ipsec::default();
    // Interfaces qui ont une adresse IPv6, et si elle est fixe.
    let mut seizes: Vec<(String, bool)> = vec![];
    let mut services = reseau::Sns::default();
    for &c in &cli {
        let o = cles_valeurs(c);
        let v = |k| champ(&o, k);
        let (n, com) = (v("name"), v("comment"));
        if !v("mac").is_empty() {
            ir.macs.set(n, v("mac").into());
        }
        if let Some(quoi) = commande(c).strip_prefix("OBJECT ") {
            // Un horaire ou un groupe de pays s'écrit en plusieurs commandes, qui le citent par un de ces champs.
            let nom = ["group", "name", "time", "object"].into_iter().map(v).find(|n| !n.is_empty()).unwrap_or("");
            let mut l: Vec<(&String, &String)> = o.iter().filter(|(k, _)| !["comment", "update"].contains(&k.as_str())).collect();
            l.sort();
            ir.definir(if quoi.starts_with("SERVICE ") || quoi.starts_with("PROTOCOL ") { 's' } else { 'a' }, nom, empreinte((quoi, l)));
        }
        match commande(c).as_str() {
            h if h.starts_with("IPSEC ") => ipsec.commande(&h[6..], &o),
            "OBJECT HOST NEW" if !v("begin").is_empty() => ir.plage(n, ip2n(v("begin")).zip(ip2n(v("end"))), com, false),
            "OBJECT HOST NEW" => ir.plage(n, ip2n(v("ip")).map(|a| (a, a)), com, v("resolve") == "dynamic"),
            "OBJECT NETWORK NEW" => ir.reseau(n, v("ip"), if v("mask").is_empty() { v("prefixlen") } else { v("mask") }, com),
            "OBJECT FQDN NEW" => ir.addr.set(n, Addr::new(n, Genre::Fqdn(n.into()), com)),
            "OBJECT SERVICE NEW" => ir.service(n, if v("proto").is_empty() { "any" } else { v("proto") }, v("port"), v("toport"), com),
            "OBJECT PROTOCOL NEW" => ir.protocole(n, v("protonumber"), com),
            "OBJECT GROUP NEW" => ir.agrp.set(n, Groupe { members: vec![], comment: com.into() }),
            "OBJECT SERVICEGROUP NEW" => ir.sgrp.set(n, Groupe { members: vec![], comment: com.into() }),
            "OBJECT GROUP ADDTO" => {
                if let Some(g) = ir.agrp.get_mut(v("group")) {
                    g.members.push(v("node").into());
                }
            }
            "OBJECT SERVICEGROUP ADDTO" => {
                if let Some(g) = ir.sgrp.get_mut(v("group")) {
                    g.members.push(v("node").into());
                }
            }
            "FILTER RULE INSERT" => {
                slots.add(v("index"));
                position |= !v("position").is_empty() && v("position") != "end";
                regles.push(o);
            }
            "NETWORK ROUTE ADD" => routes.push(o),
            "NETWORK DEFAULTROUTE SET" => {
                if !v("type").eq_ignore_ascii_case("ipv6") && !n.is_empty() {
                    routes.push([("remote", "any"), ("gateway", n)].map(|(a, b)| (a.to_string(), b.to_string())).into());
                }
            }
            "NETWORK INTERFACE IPV6 ADDRESS ADD" if !v("ifname").is_empty() => {
                seizes.push((v("ifname").into(), crate::six::lit_sns::fixe(v("address"), v("mask"), v("eui64") == "1")));
                ignorees_cli += 1;
            }
            h @ ("NETWORK INTERFACE CREATE" | "NETWORK INTERFACE UPDATE") if !v("ifname").is_empty() => {
                // UPDATE ne change pas les adresses : c'est ADDRESS ADD.
                let garde = h.ends_with("CREATE") || a_prefixe(v("ifname"), &["loopback", "ipsec", "gretun"]);
                section(&mut ini, v("ifname")).extend(o.iter().filter(|(k, _)| garde || !(k.starts_with("address") || k.starts_with("mask"))).map(|(k, v)| (k.clone(), v.clone())));
            }
            "NETWORK INTERFACE ADDRESS ADD" if !v("ifname").is_empty() => {
                let c = section(&mut ini, v("ifname"));
                let libre = if champ(c, "address").is_empty() || v("address").eq_ignore_ascii_case("dhcp") { String::new() } else { (1..64).map(|k| k.to_string()).find(|k| !c.contains_key(&format!("address{k}"))).unwrap_or_default() };
                c.insert(format!("address{libre}"), v("address").into());
                c.insert(format!("mask{libre}"), v("mask").into());
            }
            "NETWORK INTERFACE RENAME" if !v("ifname").is_empty() => {
                section(&mut ini, v("ifname")).insert("name".into(), n.into());
            }
            h if crate::utilisateurs::commande_connue(h) || h.starts_with("OPENVPN ") => {}
            h if services.commande(&mut ir, h, c, &o) => {}
            h if ["ACTIVATE", "ADDSEP", "FILTER EXPLICIT", "FILTER EXPORT"].iter().any(|x| h.contains(x)) => {}
            _ => ignorees_cli += 1,
        }
    }
    if ignorees_cli > 0 {
        ir.skipped.push(("Commandes CLI hors objets, règles, routes et interfaces".into(), ignorees_cli));
    }
    if slots.len() > 1 {
        ir.point("verify", "Règles", "Plusieurs politiques (index) dans le fichier : elles sont mises bout à bout.");
    }
    if position {
        ir.point("verify", "Règles", "Des commandes INSERT utilisent position= : l'ordre repris est celui du fichier.");
    }

    // Interfaces : fichier réseau (au mieux), noms vus dans les règles, puis saisie de l'utilisateur.
    let mut modems: Vec<(String, String)> = vec![];
    for k in 0..ini.len() {
        let i = interface(&ini, k);
        if a_prefixe(&ini[k].0, &["wifi"]) {
            reseau::wifi_sns(&mut ir, &i.name, &ini[k].1);
        }
        if a_prefixe(&ini[k].0, &["dialup"]) {
            continue;
        }
        ir.ifaces.set(&i.name.clone(), i);
    }
    // Après les autres, pour connaître le port qui porte chaque modem.
    for k in (0..ini.len()).filter(|&k| a_prefixe(&ini[k].0, &["dialup"])) {
        match porteur_pppoe(&mut ir, &ini, k) {
            Some(p) => modems.extend([(ini[k].0.clone(), p.clone()), (nom_usage(&ini, k), p)]),
            None => {
                let i = interface(&ini, k);
                ir.ifaces.set(&i.name.clone(), i);
            }
        }
    }
    // Une règle peut citer une interface dans une autre casse ou par son nom système.
    let noms: Vec<(String, String)> = modems.iter().cloned().chain((0..ini.len()).map(|k| (ini[k].0.clone(), nom_usage(&ini, k))).filter(|x| !modems.iter().any(|m| m.0 == x.0))).collect();
    let sans_modem = |x: &str| {
        let (neg, n) = x.trim().strip_prefix('!').map_or(("", x.trim()), |n| ("!", n));
        let vers = ["Firewall_", "Network_"].iter().find_map(|p| modems.iter().find(|m| sans_prefixe(n, p).is_some_and(|i| i.eq_ignore_ascii_case(&m.0))).map(|m| format!("{p}{}", m.1)));
        vers.map_or(x.to_string(), |t| format!("{neg}{t}"))
    };
    // Un tunnel ou un groupe peut aussi citer l'adresse du modem.
    for (o, k) in ipsec.pairs.iter_mut().map(|o| (o, &["src"][..])).chain(ipsec.lignes.iter_mut().map(|o| (o, &["local", "remote"][..]))) {
        for k in k {
            if let Some(v) = o.get_mut(*k) {
                *v = sans_modem(v);
            }
        }
    }
    ir.agrp.values_mut().flat_map(|g| g.members.iter_mut()).for_each(|m| *m = sans_modem(m));
    for o in regles.iter_mut().chain(routes.iter_mut()) {
        for k in ["srctarget", "dsttarget", "natsrctarget", "natdsttarget"] {
            if let Some(v) = o.get_mut(k).filter(|_| !modems.is_empty()) {
                *v = v.split(',').map(sans_modem).collect::<Vec<_>>().join(",");
            }
        }
        for k in ["srcif", "dstif", "interface"] {
            if let Some(v) = o.get_mut(k) {
                *v = v.split(',').map(|x| {
                    let n = x.trim();
                    noms.iter().find(|(_, u)| u.eq_ignore_ascii_case(n)).or_else(|| noms.iter().find(|(s, _)| s.eq_ignore_ascii_case(n))).map_or(x, |y| &y.1)
                }).collect::<Vec<_>>().join(",");
            }
        }
    }
    for o in &regles {
        liste(o.get("srcif")).iter().chain(&liste(o.get("dstif"))).for_each(|n| ir.voir_iface(n));
        for k in ["srctarget", "dsttarget", "natsrctarget", "natdsttarget"] {
            for n in liste(o.get(k)) {
                let n = n.strip_prefix('!').unwrap_or(&n);
                if let Some(i) = iface_fw(n).or_else(|| sans_prefixe(n, "Network_").filter(|x| !x.is_empty())) {
                    if !["all", "internals", "bridge"].iter().any(|x| i.eq_ignore_ascii_case(x)) && !ir.addr.has(n) {
                        ir.voir_iface(i);
                    }
                }
            }
        }
    }
    routes.iter().for_each(|o| ir.voir_iface(champ(o, "interface")));
    for (n, _) in seizes.iter_mut() {
        *n = noms.iter().find(|(_, u)| u.eq_ignore_ascii_case(n)).or_else(|| noms.iter().find(|(s, _)| s.eq_ignore_ascii_case(n))).map_or(n.clone(), |x| x.1.clone());
        ir.voir_iface(n);
    }
    for (k, (_, c)) in ini.iter().enumerate() {
        let fixe = |x: String| crate::six::lit_sns::fixe(champ(c, &format!("ipv6address{x}")), champ(c, &format!("ipv6mask{x}")), champ(c, "eui64") == "1");
        seizes.push((nom_usage(&ini, k), fixe(String::new()) || (1..64).any(|x| fixe(x.to_string()))));
    }
    // BIRD cite les noms système : les montrer pour que l'utilisateur donne leur équivalent.
    for n in crate::routage_bird::interfaces_citees(&bird) {
        if !ir.ifaces.values().any(|i| i.name.eq_ignore_ascii_case(&n) || i.alias.eq_ignore_ascii_case(&n)) {
            ir.voir_iface(&n);
        }
    }
    ir.voir_porteurs();
    for i in ir.ifaces.values_mut().filter(|i| i.alias.is_empty()) {
        i.alias = crate::ecrit_ifs::port_sns(&i.name).unwrap_or_default();
    }
    ir.appliquer_ifaces(ifaces);
    for i in ir.ifaces.values().cloned().collect::<Vec<_>>() {
        let Some((ip, l)) = i.ip else { continue };
        let (f, n) = (format!("Firewall_{}", i.name), format!("Network_{}", i.name));
        if !ir.addr.has(&f) {
            ir.plage(&f, Some((ip, ip)), "Adresse du pare-feu", false);
        }
        if !ir.addr.has(&n) {
            let s = net_start(ip, l);
            ir.plage(&n, Some((s, s + taille(l) - 1)), &format!("Réseau de l'interface {}", i.name), false);
        }
    }
    ir.addr.values_mut().filter(|o| a_prefixe(&o.name, &["Firewall_"])).for_each(|o| o.fw = true);
    for o in &routes {
        let (dest, passe, ifc) = (champ(o, "remote"), champ(o, "gateway"), champ(o, "interface"));
        let a = if dest == "any" { Some((0, MAX)) } else { ir.addr.get(dest).and_then(Addr::ip) };
        let l = a.and_then(|(a, b)| Some((a, span_len(a, b)?)));
        let bh = passe.contains("blackhole") || ifc.contains("blackhole");
        let gw = if passe.is_empty() || bh { None } else { ip2n(passe).or_else(|| ir.addr.get(passe).and_then(Addr::ip).filter(|(a, b)| a == b).map(|x| x.0)) };
        match l {
            Some((net, len)) if passe.is_empty() || bh || gw.is_some() => ir.routes.push(Route {
                on: champ(o, "state") != "0", net, len, gw, ifc: if bh { String::new() } else { ifc.into() }, comment: champ(o, "comment").into(), blackhole: bh, distance: 10,
            }),
            Some((net, len)) if services.routeurs.connait(passe) => {
                let r = Route { on: champ(o, "state") != "0", net, len, gw: None, ifc: String::new(), comment: champ(o, "comment").into(), blackhole: false, distance: 10 };
                crate::sdwan::voie_sns(&mut ir, dest, r, passe);
            }
            _ => ir.point("manual", format!("Route {dest}"), "Destination ou passerelle non résolue (groupe, routeur ou objet absent)."),
        }
    }
    let ints: Vec<String> = ir.ifaces.values().filter(|i| !i.wan && i.ip.is_some()).map(|i| format!("Network_{}", i.name)).collect();
    if !ints.is_empty() && !ir.agrp.has("Network_internals") {
        ir.agrp.set("Network_internals", Groupe { members: ints, comment: "Réseaux internes".into() });
    }
    ipsec.tunnels(&mut ir);
    services.finir(&mut ir);
    comptes.finir(&mut ir);
    distant.finir(&mut ir);
    crate::routage_bird::lire(&mut ir, &bird);
    // Sans aucune adresse IPv4, l'adresse du pare-feu sur ces interfaces est connue, en IPv6.
    let seules: Vec<String> = seizes.into_iter().filter(|x| x.1).map(|x| x.0).filter(|n| ir.ifaces.get(n).is_some_and(|i| i.ip.is_none() && !i.dhcp && i.pppoe.is_none())).collect();
    for o in &regles {
        regle(&mut ir, o, &seules);
    }
    let ifaces: Vec<(String, Champs)> = (0..ini.len()).map(|k| (nom_usage(&ini, k), ini[k].1.clone())).collect();
    let commandes: Vec<&str> = etat_six.into_iter().chain(cli.iter().copied()).collect();
    crate::six::lit_sns::lire(&mut ir, &commandes, &csv, &ifaces);
    let dy: Vec<String> = ir.addr.values().filter(|o| o.dynamique && !o.bad()).map(|o| o.name.clone()).collect();
    for n in dy {
        ir.point("info", format!("Objet {n}"), "Résolution DNS dynamique : converti avec son adresse IP actuelle.");
    }
    ir.verifier_refs();
    ir
}

fn objet_csv(ir: &mut Ir, l: &str) {
    let f = csv_ligne(l, separateur(l));
    let c = |i: usize| f.get(i).map_or("", String::as_str);
    let (n, dernier) = (c(1), f.last().map_or("", String::as_str));
    // Sans le nom ni le commentaire.
    let valeur = empreinte(f.get(2..f.len().max(3) - 1).unwrap_or_default());
    ir.definir(if ["service", "protocol"].contains(&c(0).to_lowercase().as_str()) { 's' } else { 'a' }, n, valeur);
    let membres = || c(2).split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect::<Vec<_>>();
    match c(0).to_lowercase().as_str() {
        "host" => {
            if !c(5).is_empty() && f.len() > 6 {
                ir.macs.set(n, c(5).into());
            }
            ir.plage(n, ip2n(c(2)).map(|a| (a, a)), dernier, c(4).to_lowercase().contains("dynamic"));
        }
        "range" => ir.plage(n, ip2n(c(2)).zip(ip2n(c(3))), dernier, false),
        "fqdn" => ir.addr.set(n, Addr::new(n, Genre::Fqdn(n.into()), dernier)),
        "network" => ir.reseau(n, c(2), if c(3).is_empty() { c(4) } else { c(3) }, dernier),
        "service" => {
            let p: Vec<&String> = f[..f.len() - 1].iter().skip(3).filter(|x| chiffres(x)).collect();
            let b = |i: usize| p.get(i).map_or("", |s| s.as_str());
            ir.service(n, c(2), b(0), b(1), dernier);
        }
        "protocol" => ir.protocole(n, c(2), dernier),
        "group" => ir.agrp.set(n, Groupe { members: membres(), comment: c(3).into() }),
        "servicegroup" => ir.sgrp.set(n, Groupe { members: membres(), comment: c(3).into() }),
        t => ir.addr.set(n, Addr::new(n, Genre::Bad(if t == "router" { "objet routeur" } else { "objet temps" }.into()), "")),
    }
}

/// Commandes `CONFIG IPSEC` lues, avant leur mise en relation.
#[derive(Default)]
struct Ipsec {
    /// Profils : champs, puis propositions ajoutées.
    ph1: Vec<(Champs, Vec<Champs>)>,
    ph2: Vec<(Champs, Vec<Champs>)>,
    pairs: Vec<Champs>,
    lignes: Vec<Champs>,
    inconnues: Vec<String>,
}
fn meme(o: &Champs, n: &str) -> bool {
    champ(o, "name").eq_ignore_ascii_case(n)
}
/// Algorithme Stormshield (`aes/256`, `aes_gcm_16/256`, `hmac_sha256`) en nom commun.
fn algo(s: &str) -> String {
    let s = s.trim().to_lowercase();
    let (n, t) = s.split_once('/').unwrap_or((&s, ""));
    match n {
        "des" | "3des" => n.into(),
        "aes" if !t.is_empty() => format!("aes{t}"),
        "aes_gcm_16" if !t.is_empty() => format!("aes{t}gcm"),
        "aes_ctr" if !t.is_empty() => format!("aes{t}ctr"),
        "aes" | "aes_gcm_16" | "aes_ctr" => format!("{n} sans taille de clé"),
        _ => {
            let a = n.strip_prefix("hmac_").unwrap_or(n);
            a.strip_prefix("sha2_").map_or_else(|| if a == "sha" { "sha1".into() } else if a == "sha2" { format!("sha{t}") } else { a.to_string() }, |x| format!("sha{x}"))
        }
    }
}
impl Ipsec {
    fn commande(&mut self, h: &str, o: &Champs) {
        let n = champ(o, "name");
        let profil = |l: &mut Vec<(Champs, Vec<Champs>)>, ajout: bool| {
            if let Some(p) = l.iter_mut().find(|p| meme(&p.0, n)) {
                if ajout { p.1.push(o.clone()) } else { p.0.extend(o.clone()) }
                return true;
            }
            false
        };
        let ok = match h {
            "PROFILE PHASE1 NEW" => { self.ph1.push((o.clone(), vec![])); true }
            "PROFILE PHASE2 NEW" => { self.ph2.push((o.clone(), vec![])); true }
            "PROFILE PHASE1 UPDATE" => profil(&mut self.ph1, false),
            "PROFILE PHASE2 UPDATE" => profil(&mut self.ph2, false),
            "PROFILE PHASE1 PROPOSALS ADD" => profil(&mut self.ph1, true),
            "PROFILE PHASE2 PROPOSALS ENCRYPTION ADD" | "PROFILE PHASE2 PROPOSALS AUTHENTICATION ADD" => {
                let c: Champs = [(if h.contains("ENC") { "enc" } else { "auth" }.to_string(), champ(o, "algo").to_string())].into();
                self.ph2.iter_mut().find(|p| meme(&p.0, n)).map(|p| p.1.push(c)).is_some()
            }
            "PEER NEW" => { self.pairs.push(o.clone()); true }
            "PEER UPDATE" => self.pairs.iter_mut().find(|p| meme(p, n)).map(|p| p.extend(o.clone())).is_some(),
            "POLICY GATEWAY ADD" => { self.lignes.push(o.clone()); true }
            // Les clés ne sont ni lues ni recopiées.
            "PSK ADD" | "ACTIVATE" | "RELOAD" | "POLICY GATEWAY ADDSEP" | "POLICY GATEWAY COLLAPSE" => true,
            _ => ["SHOW", "LIST", "CHECK", "GETDEFAULT", "PROPERTY"].iter().any(|x| h.ends_with(x)),
        };
        // Seuls les mots de commande connus sont affichés : la suite de la ligne peut contenir une clé.
        const MOTS: &str = " PEER PROFILE PHASE1 PHASE2 PROPOSALS ENCRYPTION AUTHENTICATION KEM POLICY GATEWAY MOBILE RBT PSK PPK CA ADD NEW UPDATE REMOVE RENAME MOVE SETDEFAULT SETPEER GETPEER CRL OCSP PROPERTY ";
        let h = h.split_whitespace().take_while(|m| MOTS.contains(&format!(" {m} "))).collect::<Vec<_>>().join(" ");
        let h = if h.is_empty() { "IPSEC (autre)".to_string() } else { h };
        if !ok && !h.starts_with("PSK") && !self.inconnues.contains(&h) {
            self.inconnues.push(h);
        }
    }

    fn tunnels(self, ir: &mut Ir) {
        let mut slots: Vec<String> = vec![];
        for l in &self.lignes {
            let s = champ(l, "slot").trim_start_matches('0').to_string();
            if !slots.contains(&s) {
                slots.push(s);
            }
        }
        let garde = slots.first().cloned().unwrap_or_default();
        if slots.len() > 1 {
            ir.point("manual", "Tunnels IPsec", format!("Plusieurs politiques VPN dans le fichier ({}) alors qu'une seule est active à la fois : seule la n° {garde} est reprise. Retirer les autres si ce n'est pas la bonne.", slots.join(", ")));
        }
        let lignes: Vec<&Champs> = self.lignes.iter().filter(|l| champ(l, "slot").trim_start_matches('0') == garde).collect();
        let sans = lignes.iter().filter(|l| champ(l, "peer").eq_ignore_ascii_case("none")).count();
        if sans > 0 {
            ir.point("manual", "Tunnels IPsec", format!("{sans} ligne(s) d'exception (peer=none) : leurs réseaux sont laissés hors des routes du tunnel. Vérifier par où ils passent sur la cible."));
        }
        if !self.inconnues.is_empty() {
            ir.point("manual", "Tunnels IPsec", format!("Commandes non prises en compte : {}.", self.inconnues.join(", ")));
        }
        ir.nomades = self.inconnues.iter().any(|c| c.contains("MOBILE"));
        // Une commande qui retouche ce qui a été lu rend le résultat incertain.
        let retouche: Vec<&String> = self.inconnues.iter().filter(|c| !c.contains("MOBILE") && !c.contains(" RBT ") && !c.starts_with("CA ") && !c.starts_with("PPK ")).collect();
        for p in &self.pairs {
            let siennes: Vec<&&Champs> = lignes.iter().filter(|l| champ(l, "peer").eq_ignore_ascii_case(champ(p, "name"))).collect();
            let mut t = self.un(ir, p, &siennes);
            if !retouche.is_empty() {
                t.flag("manual", "Des commandes de modification n'ont pas été comprises : comparer ce tunnel à l'original avant de l'activer.");
            }
            ir.ajouter_tunnel(t);
        }
        // Correspondant absent : le tunnel n'est pas créé, mais ses réseaux restent connus pour que rien ne parte en clair.
        for p in uniq(lignes.iter().map(|l| champ(l, "peer").to_string())) {
            if p.eq_ignore_ascii_case("none") || self.pairs.iter().any(|x| meme(x, &p)) {
                continue;
            }
            let o: Champs = [("name".to_string(), if p.is_empty() { "sans_nom".into() } else { p.clone() })].into();
            let siennes: Vec<&&Champs> = lignes.iter().filter(|l| champ(l, "peer").eq_ignore_ascii_case(&p)).collect();
            let mut t = self.un(ir, &o, &siennes);
            t.flags.clear();
            t.refus = vec!["correspondant absent du fichier lu".into()];
            ir.ajouter_tunnel(t);
        }
    }

    fn un(&self, ir: &Ir, p: &Champs, lignes: &[&&Champs]) -> Tunnel {
        let v = |k: &str| champ(p, k);
        let mut t = Tunnel { nom: v("name").into(), id_local: v("identifier").into(), id_distant: v("peeridentifier").into(), comment: v("comment").into(), natt_force: v("natt") == "force", reauth: v("reauth") != "0", ..Default::default() };
        t.agressif = v("mode").eq_ignore_ascii_case("aggressive");
        let absents: Vec<&str> = [("mode", v("ikeversion") == "1"), ("natt", true), ("reauth", v("ikeversion") == "2")].iter().filter(|x| x.1 && v(x.0).is_empty()).map(|x| x.0).collect();
        if !absents.is_empty() {
            t.flag("info", format!("Absents du fichier lu, valeurs habituelles supposées : {}.", absents.join(", ")));
        }
        if !v("peercert").is_empty() {
            t.flag("manual", "Certificat imposé au correspondant (peercert) : à recréer sur la cible.");
        }
        let l = crate::vpn::non_lus(p.iter().map(|(k, x)| (k, x.clone())), &[
            "name", "dst", "src", "conf", "comment", "global", "force", "ikeversion", "dpd_mode", "useclone", "method", "type", "mode", "responderonly", "natt", "reauth", "inactivity", "mobike",
            "groups", "psk", "identifier", "peeridentifier", "cert", "peercert", "ppk_id", "ppk_secret", "ppk_required", "ike_frag",
        ]);
        if !l.is_empty() {
            t.flag("verify", format!("Réglages du correspondant non interprétés, à comparer à la main : {}.", premiers(&l, 12)));
        }
        t.ike = num(v("ikeversion")).unwrap_or(0);
        if ![1, 2].contains(&t.ike) {
            t.ike = 2;
            t.flag("manual", "Version IKE absente du fichier lu : IKEv2 écrit, à vérifier avec l'original.");
        }
        match v("method").to_lowercase().as_str() {
            "psk" => {}
            "pki" => t.certificat = true,
            "" => t.flag("verify", "Méthode d'authentification absente : clé partagée supposée."),
            m => t.refuse(format!("authentification « {m} », hors d'un tunnel site à site")),
        }
        t.dpd = match v("dpd_mode") { "passive" => Dpd::Passif, "low" => Dpd::Lent, _ => Dpd::Rapide };
        t.flag("info", if v("dpd_mode").is_empty() { "Détection de coupure (DPD) absente du fichier lu : profil rapide écrit." } else { "Détection de coupure (DPD) : réglages les plus proches, le fonctionnement diffère un peu." });
        if v("reauth") == "2" {
            t.flag("verify", "Réauthentification côté initiateur seulement : écrite des deux côtés.");
        }
        for (k, vide, m) in [("responderonly", "0", "tunnel en réponse seulement"), ("natt", "auto", "traversée de NAT désactivée"), ("inactivity", "0", "coupure après inactivité"), ("mobike", "0", "MOBIKE")] {
            if !v(k).is_empty() && v(k) != vide && v(k) != "force" {
                t.flag("verify", format!("Réglage non repris : {m}."));
            }
        }
        if ["ppk_id", "ppk_secret", "ppk_required", "groups"].iter().any(|k| !v(k).is_empty() && v(k) != "0") {
            t.flag("manual", "Réglage non repris : clé post-quantique (PPK) ou groupes d'utilisateurs.");
        }

        // Correspondant et interface de sortie
        match ir.addr.get(v("dst")) {
            Some(o) => match &o.genre {
                Genre::Ip(a, b) if a == b => {
                    t.passerelle = Some(*a);
                    if o.dynamique {
                        t.flag("verify", "L'adresse du correspondant vient d'une résolution DNS : adresse actuelle reprise.");
                    }
                }
                Genre::Fqdn(f) => t.dns = f.clone(),
                _ => {}
            },
            None => t.passerelle = ip2n(v("dst")),
        }
        if t.passerelle.is_none() && t.dns.is_empty() && !v("dst").is_empty() && !v("dst").eq_ignore_ascii_case("any") {
            t.refuse(format!("adresse du correspondant « {} » absente du fichier lu", v("dst")));
        }
        let src = v("src");
        if let Some(i) = iface_fw(src).and_then(|n| ir.ifaces.keys().find(|k| k.eq_ignore_ascii_case(n))) {
            t.ifc = i.clone();
        } else if let Some(a) = ir.addr.get(src).and_then(Addr::ip).filter(|x| x.0 == x.1).map(|x| x.0) {
            t.local_gw = Some(a);
            t.ifc = ir.ifaces.values().find(|i| i.ip.iter().chain(&i.secondaires).any(|&(x, l)| net_start(x, l) == net_start(a, l))).map_or(String::new(), |i| i.name.clone());
        } else if src.is_empty() || src.eq_ignore_ascii_case("any") {
            if let [w] = ir.wans().as_slice() {
                t.ifc = w.clone();
                t.flag("verify", format!("Interface de sortie non précisée dans la conf lue : {w}, la seule interface WAN."));
            }
        }

        // Profil de phase 1
        t.vie = 21_600;
        match self.ph1.iter().find(|x| meme(&x.0, v("conf"))) {
            None => t.refuse(format!("profil de phase 1 « {} » absent du fichier lu", v("conf"))),
            Some((o, l)) => {
                match num(champ(o, "lifetime")) {
                    Some(x) => t.vie = x,
                    None => t.flag("verify", "Durée de vie de phase 1 absente : 21600 s, la valeur documentée."),
                }
                for x in std::iter::once(o).chain(l) {
                    let c = |k: &str, d: &str| if champ(x, k).is_empty() { champ(o, d).to_string() } else { champ(x, k).to_string() };
                    if champ(x, "enc").is_empty() {
                        continue;
                    }
                    let (enc, a) = (algo(champ(x, "enc")), algo(champ(x, "auth")));
                    let prf = algo(&c("prf", "defaultprf"));
                    let sans_prf = prf.is_empty();
                    if sans_prf && enc.ends_with("gcm") {
                        t.flag("verify", format!("Fonction PRF absente pour {enc} : {a} supposée, à vérifier avec l'original."));
                    }
                    t.props.push(PropIke { auth: if enc.ends_with("gcm") { String::new() } else { a.clone() }, prf: if sans_prf { a } else { prf }, enc, dh: num(&c("dh", "defaultdh")).unwrap_or(0) });
                }
            }
        }

        // Lignes de politique et profils de phase 2
        let garde = lignes.first().map_or("", |l| champ(l, "slot").trim_start_matches('0'));
        for (k, l) in lignes.iter().enumerate() {
            let w = |k: &str| champ(l, k);
            let nom = [w("rulename"), w("comment")].into_iter().find(|s| !s.is_empty()).map_or(format!("ligne {}", k + 1), str::to_string);
            let on = !w("state").eq_ignore_ascii_case("off");
            let mut x = Lien { on, permanent: num(w("keepalive")).unwrap_or(0) > 0, antirejeu: true, vie: 3_600, ..Default::default() };
            x.proto = match w("proto").to_lowercase().as_str() { "" | "any" => 0, p => proto(p).unwrap_or(-1) };
            if !on {
                t.flag("info", format!("Ligne « {nom} » désactivée dans la conf lue : non écrite."));
                x.nom = nom;
                t.liens.push(x);
                continue;
            }
            if !w("position").is_empty() {
                t.flag("verify", format!("Ligne « {nom} » : position imposée, l'ordre repris est celui du fichier."));
            }
            if !["", "0"].contains(&w("tfc")) {
                t.flag("verify", format!("Ligne « {nom} » : réglage non repris, bourrage du trafic (tfc)."));
            }
            x.local = crate::vpn::plages(ir, w("local"));
            x.distant = crate::vpn::plages(ir, w("remote"));
            // La première ligne qui correspond gagne : seules les exceptions placées avant comptent.
            let avant = self.lignes.iter().take_while(|y| !std::ptr::eq(*y, **l)).filter(|y| champ(y, "peer").eq_ignore_ascii_case("none") && champ(y, "slot").trim_start_matches('0') == garde && !champ(y, "state").eq_ignore_ascii_case("off"));
            for y in avant {
                let (a, b) = (crate::vpn::plages(ir, champ(y, "local")), crate::vpn::plages(ir, champ(y, "remote")));
                if a.is_empty() || b.is_empty() {
                    t.flag("manual", format!("Ligne « {nom} » : une exception (peer=none) placée avant est illisible."));
                } else if crate::vpn::inter(&a, &x.local).is_empty() || crate::vpn::inter(&b, &x.distant).is_empty() {
                    continue;
                } else if crate::vpn::inter(&a, &x.local) != merge(&x.local) || !["", "any"].contains(&champ(y, "proto").to_lowercase().as_str()) {
                    t.flag("manual", format!("Ligne « {nom} » : une exception (peer=none) ne vise qu'une partie des flux locaux. FortiGate route selon la destination : à refaire avec des routes par politique."));
                } else {
                    x.hors.extend(b);
                }
            }
            if a_prefixe(w("local"), &["Firewall_"]) {
                t.flag("manual", format!("Ligne « {nom} » : tunnel routé entre deux adresses de tunnel. Les réseaux transportés viennent des routes : les ajouter en phase 2 et dans les routes de la cible."));
            }
            match self.ph2.iter().find(|y| meme(&y.0, w("conf"))) {
                None => t.refuse(format!("profil de phase 2 « {} » absent du fichier lu", w("conf"))),
                Some((o, plus)) => {
                    let tous = |k: &str| -> Vec<String> { std::iter::once(o).chain(plus).flat_map(|c| champ(c, k).split(',')).filter(|s| !s.trim().is_empty()).map(algo).collect() };
                    for e in uniq(tous("enc")) {
                        if e.ends_with("gcm") {
                            x.props.push((e, String::new()));
                        } else {
                            x.props.extend(uniq(tous("auth")).into_iter().map(|a| (e.clone(), a)));
                        }
                    }
                    let pfs = champ(o, "pfs");
                    x.pfs = pfs.split(',').filter_map(|d| num(d.trim())).filter(|&d| d > 0).collect();
                    if x.pfs.is_empty() && !["", "0", "none"].contains(&pfs) {
                        t.refuse(format!("groupe PFS « {pfs} » illisible"));
                    }
                    if pfs.is_empty() {
                        t.flag("verify", format!("Phase 2 « {nom} » : PFS absent du fichier lu, tenu pour désactivé. À comparer avec l'original."));
                    }
                    match num(champ(o, "lifetime")) {
                        Some(s) => x.vie = s,
                        None => t.flag("verify", "Durée de vie de phase 2 absente : 3600 s, la valeur documentée."),
                    }
                    x.antirejeu = champ(o, "replaywsize") != "0";
                    if !champ(o, "kem").is_empty() {
                        t.flag("manual", "Réglage non repris : échange de clés post-quantique (KEM).");
                    }
                }
            }
            x.nom = nom;
            t.liens.push(x);
        }
        t
    }
}

/// Adresse du pare-feu reçue de l'opérateur (DHCP, PPPoE) : inconnue ici, elle ne doit jamais devenir « any ».
fn adresse_dynamique(ir: &Ir, r: &mut Regle, seules: &[String]) {
    let absente = |n: &String| !ir.addr.has(n) && !ir.agrp.has(n) && iface_fw(n).filter(|i| !seules.iter().any(|s| s == i)).is_some_and(|i| i.eq_ignore_ascii_case("all") || ir.ifaces.get(i).is_some_and(|i| i.ip.is_none()));
    for (l, neg, quoi, bout) in [(&mut r.dst, r.dst_neg, "vers", "destination"), (&mut r.src, r.src_neg, "depuis", "source")] {
        let noms: Vec<String> = l.iter().filter(|n| absente(n)).cloned().collect();
        if noms.is_empty() || neg || !r.pass {
            continue;
        }
        let m = format!("Trafic {quoi} le pare-feu lui-même ({}), dont l'adresse n'est pas fixe : administration ou trafic local, à régler avec allowaccess ou une local-in-policy", noms.join(", "));
        if noms.len() == l.len() {
            marque(&mut r.flags, "manual", m + " (avec une VIP si c'est un serveur publié).");
            r.vide = true;
        } else {
            l.retain(|n| !noms.contains(n));
            marque(&mut r.flags, "verify", format!("{m}. Retiré de la {bout}, le reste de la règle est gardé."));
        }
    }
}

fn regle(ir: &mut Ir, o: &Champs, seules: &[String]) {
    let v = |k: &str| champ(o, k);
    let nat = v("type").to_lowercase().contains("nat") || v("action") == "nat";
    let mut r = Regle { name: v("rulename").into(), comment: v("comment").into(), ..Default::default() };
    r.id = if nat { format!("NAT {}", ir.nats.len() + 1) } else { (ir.rules.len() + 1).to_string() };
    r.on = !["off", "0", "disable", "disabled", "false"].contains(&v("state").to_lowercase().as_str());
    let act = if v("action").is_empty() { "pass".into() } else { v("action").to_lowercase() };
    r.pass = act == "pass";
    r.reset = act == "reset";
    let cible = |r: &mut Regle, k: &str| {
        let mut l = liste(o.get(k));
        let neg = l.iter().any(|x| x.starts_with('!'));
        if neg {
            if l.len() > 1 {
                r.flag("verify", "Négation sur plusieurs objets : appliquée à toute la liste.");
            }
            l.iter_mut().for_each(|x| *x = x.strip_prefix('!').unwrap_or(x).to_string());
        }
        for x in l.iter_mut() {
            let b = x.to_lowercase();
            if b == "any" || b == "all" {
                *x = "any".into();
            } else if b == "internet" {
                *x = b;
            }
        }
        if l.iter().any(|x| x == "any") {
            l = vec!["any".into()];
        }
        (l, neg)
    };
    (r.src, r.src_neg) = cible(&mut r, "srctarget");
    (r.dst, r.dst_neg) = cible(&mut r, "dsttarget");
    r.sif = liste(o.get("srcif")).into_iter().filter(|x| x != "any").collect();
    r.dif = liste(o.get("dstif")).into_iter().filter(|x| x != "any").collect();
    let admis = crate::acces::regle_sns(ir, o, &mut r);
    let ssl = r.sif.iter().any(|n| n == crate::acces::SNS);
    r.log = ["log", "minor", "major"].contains(&v("loglevel"));

    let pr = if v("ipproto").is_empty() { "any".into() } else { v("ipproto").to_lowercase() };
    let icmp6 = ["icmpv6", "ipv6-icmp", "icmp6", "58"].contains(&pr.as_str());
    let pn = icmp6.then_some(crate::six::ICMP6).or_else(|| proto(&pr)).or_else(|| ir.svc.get(&pr).and_then(|s| s.atoms.as_ref()).filter(|a| a.len() == 1).map(|a| a[0].p)).filter(|&p| p != 0);
    let op = if v("dstportop").is_empty() { "eq".into() } else { v("dstportop").to_lowercase() };
    r.svc = liste(o.get("dstport"));
    if r.svc.iter().any(|x| x.eq_ignore_ascii_case("any")) {
        r.svc = vec!["any".into()];
    }
    let tous = r.svc.first().is_some_and(|x| x == "any");
    if tous && pr != "any" {
        match pn {
            None => r.flag("manual", format!("Protocole IP « {pr} » inconnu.")),
            Some(p @ (1 | crate::six::ICMP6)) => {
                let (court, dit) = if p == 1 { ("icmp", "ICMP") } else { ("icmp6", "ICMPv6") };
                let t = v("icmptype");
                let x = num(t).filter(|&x| x >= 0);
                if !t.is_empty() && x.is_none() {
                    r.flag("manual", format!("Type {dit} « {t} » non reconnu : tout {dit}."));
                }
                r.svc = vec![match x {
                    Some(x) => ir.nouveau_svc(&format!("{court}_type_{t}"), vec![Atom::new(p, x, x)]),
                    None => ir.nouveau_svc(&format!("{court}_all"), vec![Atom::new(p, 0, 255)]),
                }];
                if !v("icmpcode").is_empty() {
                    r.flag("manual", format!("Code {dit} précis non repris."));
                }
            }
            Some(p @ (6 | 17)) => r.svc = vec![ir.nouveau_svc(&format!("{pr}_all"), vec![Atom::new(p, 1, 65535)])],
            Some(p) => r.svc = vec![ir.nouveau_svc(&format!("proto_{pr}"), vec![Atom::new(p, 0, 65535)])],
        }
    } else if let (false, Some(p @ (6 | 17))) = (tous, pn) {
        let at = Resolveur::new(ir).svcs(&r.svc).map_or(vec![], |a| a.to_vec());
        let garde: Vec<Atom> = at.iter().filter(|x| x.p == p).copied().collect();
        if !garde.is_empty() && garde.len() < at.len() {
            r.svc = garde.iter().map(|x| ir.nouveau_svc(&format!("{pr}_{}", x.ports()), vec![*x])).collect();
        }
    }
    if op != "eq" && r.svc.first().is_some_and(|x| x != "any") {
        let at = Resolveur::new(ir).svcs(&r.svc).map_or(vec![], |a| a.to_vec());
        let debuts = uniq(at.iter().map(|x| x.a.to_string())).len();
        if at.is_empty() {
            r.flag("manual", format!("Opérateur de port « {op} » non repris."));
            r.svc = vec![];
        } else if at.len() > 2 || (op == "ne" && debuts > 1) {
            r.flag("manual", format!("Opérateur de port « {op} » sur plusieurs services."));
            r.svc = vec![];
        } else {
            let mut l = vec![];
            for x in at {
                let plages = match op.as_str() {
                    "gt" => vec![(x.b + 1, 65535)],
                    "lt" => vec![(1, x.a - 1)],
                    _ => vec![(1, x.a - 1), (x.b + 1, 65535)],
                };
                for (a, b) in plages.into_iter().filter(|(a, b)| a <= b) {
                    l.push(ir.nouveau_svc(&format!("{}_{a}-{b}", pname(x.p).unwrap_or("ip")), vec![Atom::new(x.p, a, b)]));
                }
            }
            r.svc = l;
        }
    }
    let pose = |k: &str| !["", "any", "auto", "none", "0", "off"].contains(&v(k).to_lowercase().as_str());
    if nat {
        let t = |k| if v(k) == "original" { "" } else { v(k) };
        let (s, d) = (t("natsrctarget"), t("natdsttarget"));
        if !s.is_empty() {
            r.to_src = Some(iface_fw(s).filter(|i| ir.ifaces.has(i)).map_or(s.to_string(), |i| format!("@if:{i}")));
        }
        if !d.is_empty() {
            r.to_dst = Some(d.into());
            let p = t("natdstport");
            if !p.is_empty() {
                let (a, b) = p.split_once('-').unwrap_or((p, p));
                r.to_dst_port = Some(match num(a).zip(num(b)) {
                    Some((a, b)) => ir.nouveau_svc(&format!("port_{p}"), vec![Atom::new(6, a, b), Atom::new(17, a, b)]),
                    None => p.into(),
                });
            }
        }
        r.keep = s.is_empty() && d.is_empty();
        if s.contains(',') || d.contains(',') || pose("natdstlb") || (pose("natsrclb") && v("natsrclb") != "random") {
            r.flag("manual", "Répartition de charge NAT non reprise.");
        }
        r.avant_vpn = v("beforevpn").eq_ignore_ascii_case("on");
        if pose("via") && !ssl {
            r.flag("manual", format!("NAT limité à une provenance (via {}) : non repris, il s'appliquerait à tout le trafic.", v("via")));
        }
        if !["", "any", "none"].contains(&v("srcuser").to_lowercase().as_str()) {
            ir.point("verify", format!("Règle {}", r.id), format!("Translation limitée à un utilisateur ({}) : condition non reprise sur le NAT. Le filtrage, lui, la garde ou la signale.", v("srcuser")));
        }
        ir.nats.push(r);
        return;
    }
    if !["pass", "block", "reset"].contains(&act.as_str()) {
        r.flag("manual", format!("Action « {act} » sans équivalent direct."));
        // Le déchiffrement laisse passer. Les autres (log, count…) ne décident rien.
        (r.pass, r.vide) = (act == "decrypt", act != "decrypt");
    }
    for (k, l) in [
        ("srcgeo", "géolocalisation source"), ("dstgeo", "géolocalisation destination"), ("srciprep", "réputation source"),
        ("dstiprep", "réputation destination"), ("srchostrep", "score de la machine source"), ("dsthostrep", "score de la machine destination"),
        ("tos", "champ DSCP"), ("fwservice", "redirection vers un service du pare-feu"), ("srcport", "port source"), ("etherproto", "protocole Ethernet"),
    ] {
        if pose(k) {
            r.flag("manual", format!("Critère non repris : {l} ({}).", v(k)));
        }
    }
    if !admis {
        crate::utilisateurs::regle_sns(ir, o, &mut r);
    }
    if pose("via") && !ssl {
        let tunnels: Vec<String> = ir.tunnels.iter().map(|t| t.nom.clone()).collect();
        r.via_ipsec = v("via").eq_ignore_ascii_case("ipsec") && r.sif.is_empty();
        if r.via_ipsec && !tunnels.is_empty() {
            r.sif = tunnels;
            if ir.nomades {
                r.flag("verify", "Cette règle servait aussi aux postes nomades, dont les tunnels ne sont pas repris : ils n'auront plus cet accès.");
            }
        } else {
            r.flag("manual", format!("Critère non repris : provenance (via) ({}).", v("via")));
            r.vide = true; // ce flux sort d'un tunnel absent de la cible : « any » l'ouvrirait à tous
        }
    }
    if !["", "anytime", "any"].contains(&v("schedule").to_lowercase().as_str()) {
        r.flag("manual", format!("Planning « {} » à recréer.", v("schedule")));
    }
    for (k, dit) in [("schedule", "horaire"), ("srcgeo", "géolocalisation source"), ("dstgeo", "géolocalisation destination"), ("srciprep", "réputation source"), ("dstiprep", "réputation destination"), ("srchostrep", "score de la machine source"), ("dsthostrep", "score de la machine destination"), ("fwservice", "service du pare-feu")] {
        let l = liste(o.get(k));
        // Sans définition dans le fichier, la remarque posée plus haut suffit.
        if pose(k) && !v(k).eq_ignore_ascii_case("anytime") && l.iter().any(|n| ir.definition('a', n.trim_start_matches('!')).is_some()) {
            let vals = l.iter().map(|n| n.strip_prefix('!').map_or_else(|| ir.valeur('a', n), |n| empreinte(("sauf", ir.valeur('a', n))))).collect();
            r.critere(k, !l.iter().any(|n| n.starts_with('!')), vals, format!("{dit} {}", clean(&premiers(&l, 4))));
        }
    }
    for k in ["urlfiltering", "mailfiltering", "sslfiltering", "securityinspection"] {
        if r.pass && pose(k) {
            r.critere(k, false, vec![empreinte(v(k))], format!("profil {k} {}", clean(v(k))));
        }
    }
    if pose("proto") {
        // Sans port précis, ou pour un blocage, oublier le protocole étendrait la règle à d'autres flux.
        let large = !r.pass || r.svc.iter().any(|s| s == "any");
        r.flag(if large { "manual" } else { "verify" }, format!("Critère non repris : protocole applicatif « {} », à reproduire avec le contrôle applicatif.{}", v("proto"), if large { "" } else { " Sans lui, tout protocole passe sur ces ports." }));
    }
    if pose("route") {
        r.route = Some(v("route").into());
    }
    let utm: Vec<&str> = ["antivirus", "sandboxing", "antispam", "ftpfiltering"].into_iter().filter(|k| v(k) == "on")
        .chain(["urlfiltering", "mailfiltering", "sslfiltering"].into_iter().filter(|k| !v(k).is_empty())).collect();
    if !utm.is_empty() {
        r.flag("verify", format!("Inspections à recréer en profils FortiGate : {}.", utm.join(", ")));
    }
    if v("inspection") == "firewall" || v("inspection") == "ids" {
        r.flag("info", format!("Niveau d'inspection Stormshield : {}.", v("inspection")));
    }
    if pose("qosid") {
        r.flag("info", "QoS non reprise.");
    }
    adresse_dynamique(ir, &mut r, seules);
    ir.rules.push(r);
}

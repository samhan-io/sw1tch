//! Partie IPv6 de pfSense et OPNsense.
//!
//! Les règles sont relues une seconde fois, pour IPv6 seulement : même lecture, même tri, mais les adresses
//! se cherchent dans `Ir6`. La partie IPv4, déjà prête, ne change pas.
//!
//! Le NAT IPv6 n'est pas repris : une règle propre à une redirection IPv6 ne doit pas ouvrir le serveur interne.

use super::*;
use crate::six::lit_pf::{cite6, etat, joindre, nouvelle6, plage6, reseaux6, services_icmp6, type_icmp6};
use crate::six::{cidr6, ip6, projeter_svc, reseau6, texte6, Addr6, Cote6, Etat6, Famille, Genre6, Iface6, Part, Resolveur6, Route6};

/// Alias fournis par pfSense dont le contenu découle de leur nom.
const RESERVES6: [(&str, &str); 4] = [("_loopback", "::1/128"), ("_linklocal", "fe80::/10"), ("_private", "fc00::/7"), ("_multicast", "ff00::/8")];

pub(super) fn icmpv6(p: &str) -> bool {
    matches!(p.trim().to_lowercase().as_str(), "ipv6-icmp" | "icmp6" | "icmpv6")
}
/// Une adresse de lien local existe derrière chaque interface : elle n'en décrit aucune.
fn lien_local(n: u128) -> bool {
    n >> 118 == 0xfe80 >> 6
}
/// Deux côtés peuvent-ils viser la même adresse ? Dans le doute, oui.
fn touche(a: &Cote6, b: &Cote6) -> bool {
    a.missing || b.missing || !a.noms.is_empty() || !b.noms.is_empty() || a.iv.iter().any(|x| b.iv.iter().any(|y| x.0 <= y.1 && y.0 <= x.1))
}

/// Alias lu : nom, éléments IPv6, alias cités, nombre d'éléments écrits, commentaire.
type Alias6<'a> = (&'a str, Vec<String>, Vec<&'a str>, usize, String);

impl<'a> Pf<'a> {
    /// Famille des adresses écrites en clair d'un côté d'une règle, niées ou non. `None` : aucune, ou les deux, ou un nom.
    fn famille_ecrite(&self, l: &str) -> Option<Famille> {
        let une = |x: &str| if plage(x).is_some() { Some(Famille::V4) } else if plage6(x).is_some() { Some(Famille::V6) } else { None };
        let mut l = l.split(',').map(str::trim).filter(|x| !x.is_empty()).map(une);
        let f = l.next()??;
        l.all(|x| x == Some(f)).then_some(f)
    }
    /// Familles d'une règle. Sans `ipprotocol`, pfSense écrit `inet` ; OPNsense n'écrit rien, et pf suit le reste de la règle.
    pub(super) fn famille(&self, n: &Noeud) -> Famille {
        match n.t("ipprotocol") {
            "inet6" => Famille::V6,
            "inet46" => Famille::Deux,
            "" if self.opn => {
                let g = self.passerelles().into_iter().find(|g| !n.t("gateway").is_empty() && g.t("name") == n.t("gateway"));
                let cote = |recent: &str, ancien: &str| {
                    let t = n.t(recent);
                    self.famille_ecrite(if t.is_empty() { self.champ(n.enfant(ancien)).0 } else { t.to_string() }.as_str())
                };
                // Une famille différente de chaque côté : aucune ne convient, la lecture des adresses le dira.
                let ecrite = match (cote("source_net", "source"), cote("destination_net", "destination")) {
                    (Some(a), Some(b)) if a != b => Some(Famille::Deux),
                    (a, b) => a.or(b),
                };
                match g.map(passerelle6) {
                    Some(true) => Famille::V6,
                    Some(false) => Famille::V4,
                    None if ecrite.is_some() => ecrite.unwrap(),
                    None if n.t("protocol").eq_ignore_ascii_case("icmp") => Famille::V4,
                    None => Famille::Deux,
                }
            }
            _ => Famille::V4,
        }
    }
    fn passerelles(&self) -> Vec<&'a Noeud> {
        let l = if self.opn { self.x.chemin("opnsense/gateways/gateway_item") } else { vec![] };
        if l.is_empty() { self.x.chemin("gateways/gateway_item") } else { l }
    }
    /// Élément IPv6 laissé de côté par la lecture IPv4, et repris ici.
    pub(super) fn v6_lu(&mut self, m: String) {
        self.v6_repris.insert(m.clone());
        self.v6.push(m);
    }

    /// Remplit `ir.six`. À appeler quand `ir.rules` est dans l'ordre d'application.
    pub(super) fn six(&mut self) {
        let x = self.x;
        self.interfaces6();
        let regles = x.chemin("filter/rule").into_iter().chain(x.chemin("opnsense/firewall/filter/rules/rule"));
        let (mut lues, mut possible) = (0, !self.six.ifaces.is_empty() || x.chemin("staticroutes/route").iter().any(|r| r.t("network").contains(':')));
        for n in regles {
            lues += 1;
            possible |= self.famille(n) != Famille::V4;
        }
        if !possible {
            return;
        }
        // Rien ne doit rester de cette lecture si la conf n'a finalement pas d'IPv6.
        let (avant, omises) = (self.ir.clone(), std::mem::take(&mut self.omises));
        self.adresses_propres6();
        self.alias6();
        self.routes6();
        self.mode6 = true;
        let l = self.regles();
        self.mode6 = false;
        let omises6 = std::mem::replace(&mut self.omises, omises);
        if self.six.ifaces.is_empty() && self.six.routes.is_empty() && !l.iter().any(|l| l.six || l.r.src.iter().chain(&l.r.dst).any(|n| cite6(&self.six, n))) {
            self.ir = avant;
            self.six = Default::default();
            return;
        }
        let (e, pourquoi, inconnu) = etat(x, self.opn, !self.six.ifaces.is_empty());
        (self.six.etat, self.six.pourquoi, self.six.lues) = (e, pourquoi, lues);
        let permises: Vec<String> = l.iter().filter(|l| l.r.pass).map(|l| format!("règle {}", lieu(&l.r.id, &l.r.comment))).collect();
        let risque: Vec<String> = l.iter().filter(|l| inconnu && l.entre && l.r.pass && l.r.on && (l.r.svc.iter().any(|n| self.six.svc.has(n)) || l.r.src.iter().chain(&l.r.dst).any(|n| cite6(&self.six, n)))).map(|l| l.r.id.clone()).collect();
        let omises4 = std::mem::take(&mut self.omises);
        let sortie = self.ordonner6(l);
        // Ce qu'aucune famille n'écrit est dit une fois ; ce que l'autre famille écrit n'est pas « non écrit ».
        let ids = |l: &[Regle]| l.iter().map(|r| r.id.clone()).collect::<HashSet<String>>();
        let (ecrites4, ecrites6) = (ids(&self.ir.rules), ids(&sortie));
        let de = |l: &str| l.split(' ').next().unwrap_or("").to_string();
        let mut omises = vec![];
        for (l, autres, part) in [(omises4, &ecrites6, "IPv4"), (omises6.into_iter().chain(std::mem::take(&mut self.omises)).collect(), &ecrites4, "IPv6")] {
            for (lieu, motif, sans_effet) in l {
                let ecrite = autres.contains(&de(&lieu));
                if (ecrite && sans_effet) || omises.iter().any(|o: &(String, String, bool)| o.0 == lieu && o.1 == motif) {
                    continue;
                }
                omises.push((lieu, if ecrite { format!("{motif} (partie {part})") } else { motif }, sans_effet));
            }
        }
        self.omises = omises;
        // ICMPv6 n'existe pas en IPv4. « any » n'y serait pas non plus à sa place.
        let (ir, six) = (&self.ir, &self.six);
        let garde: Vec<bool> = ir.rules.iter().map(|r| !r.svc.iter().all(|n| ir.svc.get(n).and_then(|s| s.atoms.as_ref()).is_some_and(|a| !a.is_empty() && a.iter().all(|a| a.p == crate::six::ICMP6)))).collect();
        debug_assert!(sortie.iter().all(|r| r.vide || projeter_svc(ir, six, &r.svc, true) != Part::Absente));
        let perdues: Vec<String> = ir.rules.iter().zip(&garde).filter(|(r, g)| !**g && !ecrites6.contains(&r.id)).map(|(r, _)| r.id.clone()).collect();
        let mut g = garde.iter();
        self.ir.rules.retain(|_| *g.next().unwrap());
        if !perdues.is_empty() {
            self.ir.point("verify", "IPv6", format!("Règles non écrites, car elles ne visent aucun trafic (ICMPv6 dans une règle IPv4) : {}.", premiers(&perdues, 12)));
        }
        let inactif = e == Etat6::Inactif;
        // IPv6 coupé : seuls les blocages sont écrits dans les deux familles.
        for r in self.ir.rules.iter_mut().filter(|r| ecrites6.contains(&r.id) && !(inactif && r.pass)) {
            r.flags.retain(|f| f.msg != DOUBLE);
        }
        let repris = std::mem::take(&mut self.v6_repris);
        self.v6.retain(|m| !repris.contains(m) || (inactif && permises.contains(m)));
        self.avertir6(&risque);
        joindre(&mut self.ir, std::mem::take(&mut self.six), sortie);
    }
    /// Ce que le système fait en IPv6 sans l'écrire dans la sauvegarde.
    fn avertir6(&mut self, risque: &[String]) {
        let x = self.x;
        let src = self.ir.source;
        if !risque.is_empty() {
            self.ir.point("manual", "IPv6", format!("{RISQUE}la sauvegarde ne dit pas si {src} laissait passer IPv6, et une ancienne version le bloquait dans ce cas. Ces autorisations citent IPv6 et sont écrites : {}. Les retirer si IPv6 était coupé.", premiers(risque, 20)));
        }
        if self.six.etat == Etat6::Inactif {
            return;
        }
        let (partout, local) = if self.opn { ("1, 2, 3, 4, 135 et 136", "les autres (128, 129, 133 et 134)") } else { ("1, 2, 135 et 136", "les types 128, 129, 133 et 134") };
        self.ir.point("verify", "ICMPv6", format!("{src} laissait passer des messages ICMPv6 sans règle écrite, même devant une règle qui bloque tout : les types {partout} depuis et vers toute adresse, {local} seulement en lien local et en multicast. Ces règles automatiques ne sont pas écrites. Le type 2 (paquet trop grand) est nécessaire aux connexions qui traversent le pare-feu : vérifier qu'il passe."));
        if self.six.ifaces.values().any(|i| i.auto.is_some()) {
            self.ir.point("verify", "IPv6", format!("{src} ouvrait lui-même ce qu'il faut pour recevoir ses adresses IPv6 (DHCPv6, annonces de routeur) : non repris, à régler sur l'interface."));
        }
        if self.antiblocage() {
            self.ir.point("verify", "IPv6", "Accès d'administration automatique : il valait aussi en IPv6, et n'est repris qu'en IPv4.");
        }
        let npt = ["nat/npt", "opnsense/firewall/filter/npt/rule"].iter().flat_map(|c| x.chemin(c)).filter(|n| !n.enfants.is_empty() && !self.vrai(n, "disabled") && (!n.a("enabled") || self.vrai(n, "enabled"))).count();
        if npt > 0 {
            self.ir.point("manual", "IPv6", format!("{npt} traduction(s) de préfixe IPv6 non reprise(s) : les règles sont écrites telles quelles, avec l'adresse interne. À refaire avant de s'y fier."));
        }
    }
    fn antiblocage(&self) -> bool {
        !self.un("system/webgui").is_some_and(|g| g.a("noantilockout")) && !self.un("opnsense/firewall/filter/settings/filter").is_some_and(|f| self.vrai(f, "no_antilockout"))
    }

    /* ---------- interfaces, adresses du pare-feu, alias ---------- */

    fn interfaces6(&mut self) {
        let x = self.x;
        for i in x.enfant("interfaces").map_or(&[][..], |l| &l.enfants) {
            let (ip, Some(n)) = (i.t("ipaddrv6"), self.noms.get(&i.nom).cloned()) else { continue };
            if matches!(ip, "" | "none") {
                continue;
            }
            if self.eteintes.contains(&i.nom) {
                self.v6.push(format!("adresse de {n}, interface éteinte"));
                continue;
            }
            let mut o = Iface6::default();
            match (ip, ip6(ip), cidr6(&format!("{ip}/{}", i.t("subnetv6")))) {
                (_, Some(a), _) if lien_local(a) => self.v6.push(format!("adresse de lien local de {n}")),
                (_, Some(_), Some(c)) => o.adresses.push(c),
                ("linklocal", ..) => self.v6.push(format!("adresse de lien local de {n}")),
                ("dhcp6", ..) => o.auto = Some("DHCPv6".into()),
                ("slaac", ..) => o.auto = Some("SLAAC".into()),
                ("track6" | "idassoc6", ..) => o.auto = Some("préfixe délégué".into()),
                ("pppoev6", ..) => o.auto = Some("PPPoE".into()),
                ("6rd" | "6to4", ..) => o.auto = Some(format!("tunnel {ip}")),
                _ => {
                    o.auto = Some("adresse illisible".into());
                    o.notes.push(format!("adresse IPv6 « {} » non comprise", dit(ip)));
                }
            }
            if o.auto.is_some() || !o.adresses.is_empty() {
                self.six.ifaces.set(&n, o);
            }
        }
        for v in x.chemin("virtualip/vip") {
            let (ip, m) = (v.t("subnet"), v.t("mode"));
            let Some(n) = self.noms.get(v.t("interface")).filter(|_| ip.contains(':') && !self.eteintes.contains(v.t("interface"))).cloned() else { continue };
            let Some(a) = ip6(ip).and_then(|_| cidr6(&format!("{ip}/{}", v.t("subnet_bits")))) else { continue };
            if !matches!(m, "ipalias" | "carp") || lien_local(a.0) {
                self.v6.push(format!("adresse virtuelle {ip} de {n}"));
                continue;
            }
            self.v6_repris.insert(format!("adresse virtuelle de {n}"));
            if !self.six.ifaces.has(&n) {
                self.six.ifaces.set(&n, Iface6::default());
            }
            let i = self.six.ifaces.get_mut(&n).unwrap();
            i.adresses.push(a);
            if m == "carp" {
                i.notes.push(format!("adresse partagée {ip} (CARP) écrite en adresse ordinaire, haute disponibilité à refaire"));
            }
        }
    }
    /// Les mêmes noms qu'en IPv4 : `Firewall_X`, `Network_X` et `Firewall_all`.
    fn adresses_propres6(&mut self) {
        let mut siennes = vec![];
        let l: Vec<(String, Iface6)> = self.six.ifaces.iter().map(|(n, i)| (n.clone(), i.clone())).collect();
        for (n, i) in l {
            let (f, r) = (format!("Firewall_{n}"), format!("Network_{n}"));
            let fw = |n: &str, g: Genre6| Addr6 { fw: true, ..Addr6::new(n, g, "Adresse du pare-feu") };
            let mut nets: Vec<String> = vec![];
            if let Some(a) = &i.auto {
                let m = |q: &str| Genre6::Bad(format!("{q} IPv6 de l'interface, reçu de l'opérateur ({a})"));
                self.six.addr.set(&f, fw(&f, m("adresse")));
                let recu = if i.adresses.is_empty() { r.clone() } else { format!("{r}_recu") };
                self.six.addr.set(&recu, Addr6::new(&recu, m("réseau"), ""));
                nets.push(recu);
            }
            for (k, &(a, l)) in i.adresses.iter().enumerate() {
                let nom = if k == 0 && i.auto.is_none() { f.clone() } else { format!("{f}_{}", texte6(a)) };
                self.six.addr.set(&nom, fw(&nom, Genre6::Ip(a, a)));
                siennes.push(nom);
                let v = reseau6(a, l);
                // Un objet à part : celui du réseau garde son nom, même si une adresse du pare-feu a la même valeur.
                let nom = if i.adresses.len() == 1 && i.auto.is_none() { r.clone() } else { format!("{r}_{}", k + 1) };
                if !nets.iter().any(|n| self.six.addr.get(n).is_some_and(|o| o.genre == Genre6::Ip(v.0, v.1))) {
                    self.six.addr.set(&nom, Addr6::new(&nom, Genre6::Ip(v.0, v.1), &format!("Réseau de l'interface {n}")));
                    nets.push(nom);
                }
            }
            if nets != [r.clone()] {
                self.six.agrp.set(&r, Groupe { members: nets, comment: format!("Réseaux de l'interface {n}") });
            }
        }
        if !siennes.is_empty() {
            self.six.agrp.set("Firewall_all", Groupe { members: siennes, comment: "Adresses du pare-feu".into() });
        }
    }
    fn alias6(&mut self) {
        let x = self.x;
        let mut l = if self.opn { x.chemin("opnsense/firewall/alias/aliases/alias") } else { vec![] };
        if l.is_empty() {
            l = x.chemin("aliases/alias");
        }
        const PORTS: [&str; 3] = ["port", "url_ports", "urltable_ports"];
        let genre: HashMap<&str, &str> = l.iter().map(|a| (a.t("name"), a.t("type"))).collect();
        let eteints: HashSet<&str> = l.iter().filter(|a| self.opn && a.a("enabled") && !self.vrai(a, "enabled")).map(|a| a.t("name")).collect();
        // Éléments utiles en IPv6, puis alias cités.
        let mut lus: Vec<Alias6> = vec![];
        let mut pleins: HashSet<&str> = HashSet::new();
        for a in &l {
            let (n, t) = (a.t("name"), a.t("type"));
            if n.is_empty() || PORTS.contains(&t) {
                continue;
            }
            if eteints.contains(n) {
                self.vides6.insert(n.into(), format!("l'alias « {n} » est désactivé"));
                continue;
            }
            let nom = nom_objet(n);
            let com = [a.t("descr"), a.t("description")].into_iter().map(clean).find(|c| !c.is_empty()).unwrap_or_default();
            if t.eq_ignore_ascii_case("dynipv6host") {
                self.six.addr.set(&nom, Addr6::new(&nom, Genre6::Bad("adresse IPv6 qui suit un préfixe reçu".into()), &com));
                pleins.insert(n);
                continue;
            }
            // Contenu absent de la sauvegarde, ou exclusions : illisible dans les deux familles.
            if self.ir.addr.get(&nom).is_some_and(Addr::bad) {
                pleins.insert(n);
                continue;
            }
            let el: Vec<&str> = a.t(if a.a("content") { "content" } else { "address" }).split_whitespace().collect();
            let (mut m, mut cites) = (vec![], vec![]);
            for e in &el {
                if let Some(c) = self.systeme6(e) {
                    if let Cible::Objet(k) = c {
                        m.push(k);
                    }
                } else if let Some((k, t)) = genre.get_key_value(e) {
                    if !PORTS.contains(t) && !eteints.contains(e) {
                        cites.push(*k);
                    }
                } else if plage(e).is_some() {
                } else if let Some(v) = plage6(e) {
                    m.push(nouvelle6(&self.ir, &mut self.six, v));
                } else if est_dns(e) {
                    m.push(nom_objet(e));
                } else {
                    m.push(self.illisible(&format!("élément de l'alias « {n} » non compris")));
                }
            }
            if !m.is_empty() {
                pleins.insert(n);
            }
            // Un alias d'une seule adresse devient un objet simple, comme en IPv4.
            match m.first().and_then(|k| self.six.addr.get(k)).filter(|_| el.len() == 1 && !el[0].starts_with('_')).cloned() {
                Some(o) => self.six.addr.set(&nom, Addr6 { name: nom.clone(), comment: com, fw: o.fw, ..o }),
                None => lus.push((n, m, cites, el.len(), com)),
            }
        }
        loop {
            let avant = pleins.len();
            pleins.extend(lus.iter().filter(|a| a.2.iter().any(|c| pleins.contains(c))).map(|a| a.0).collect::<Vec<_>>());
            if pleins.len() == avant {
                break;
            }
        }
        for (n, mut m, cites, taille, comment) in lus {
            if !pleins.contains(n) {
                let m = if taille > 0 && !self.vides.contains_key(n) { "n'a que des adresses IPv4" } else { "est vide" };
                self.vides6.insert(n.into(), format!("l'alias « {n} » {m}"));
                continue;
            }
            // Un seul nom DNS : l'objet commun aux deux familles suffit.
            if self.ir.addr.get(&nom_objet(n)).is_some_and(|o| matches!(o.genre, Genre::Fqdn(_))) {
                continue;
            }
            m.extend(cites.into_iter().filter(|c| pleins.contains(c)).map(nom_objet));
            self.six.agrp.set(&nom_objet(n), Groupe { members: uniq(m), comment });
        }
        let siennes: HashSet<u128> = self.six.addr.values().filter(|o| o.fw).filter_map(|o| if let Genre6::Ip(a, _) = o.genre { Some(a) } else { None }).collect();
        self.six.addr.values_mut().filter(|o| matches!(o.genre, Genre6::Ip(a, b) if a == b && siennes.contains(&a))).for_each(|o| o.fw = true);
    }
    /// Alias que le produit fournit sans l'écrire.
    fn systeme6(&mut self, t: &str) -> Option<Cible> {
        // Illisible en IPv6 seulement, ou dans les deux familles : dans ce cas l'objet est commun.
        let bad = |p: &mut Self, m: &str| {
            p.six.addr.set(t, Addr6::new(t, Genre6::Bad(m.into()), ""));
            Some(Cible::Objet(t.into()))
        };
        let commun = |p: &mut Self, m: &str| {
            p.ir.addr.set(t, Addr::new(t, Genre::Bad(m.into()), ""));
            Some(Cible::Objet(t.into()))
        };
        if t == "bogons" {
            return Some(Cible::Vide("la table système « bogons » n'a que des adresses IPv4".into()));
        }
        if TABLES.contains(&t) {
            return commun(self, "table remplie par le système, absente de la sauvegarde");
        }
        if t == "bogonsv6" {
            return bad(self, "table remplie par le système, absente de la sauvegarde");
        }
        if self.opn {
            if t.starts_with("__captiveportal_zone_") {
                return commun(self, "clients connectés au portail captif");
            }
            let k = t.strip_prefix("__")?.strip_suffix("_network")?.to_lowercase();
            let n = self.noms.get(&k)?.clone();
            return if self.eteintes.contains(&k) { commun(self, "réseau d'une interface éteinte") } else { Some(self.reseau6_de(&n)) };
        }
        if t == "_nat64reserved_" {
            return bad(self, "alias fourni par pfSense, contenu absent de la sauvegarde");
        }
        let (d, fin) = RESERVES.iter().find_map(|(d, _)| Some((*d, t.strip_prefix(d)?)))?;
        match fin {
            "4_" => Some(Cible::Vide(format!("l'alias système « {t} » n'a que des adresses IPv4"))),
            "6_" | "46_" => match RESERVES6.iter().find(|r| r.0 == d).and_then(|r| plage6(r.1)) {
                Some(v) => Some(Cible::Objet(nouvelle6(&self.ir, &mut self.six, v))),
                None => bad(self, "alias fourni par pfSense, contenu absent de la sauvegarde"),
            },
            _ => None,
        }
    }
    fn reseau6_de(&self, i: &str) -> Cible {
        let n = format!("Network_{i}");
        if self.six.addr.has(&n) || self.six.agrp.has(&n) { Cible::Objet(n) } else { Cible::Vide(format!("l'interface « {i} » n'a pas d'adresse IPv6")) }
    }
    /// Même ordre de recherche que `adresse`.
    pub(super) fn adresse6(&mut self, t: &str) -> Cible {
        let b = t.to_lowercase();
        if b == "any" {
            return Cible::Tout;
        }
        if b == "(self)" || b == "self" {
            let connue = self.six.agrp.has("Firewall_all") || self.six.addr.values().any(|a| a.fw);
            return if connue { Cible::Objet("Firewall_all".into()) } else { Cible::Vide("le pare-feu n'a pas d'adresse IPv6".into()) };
        }
        if let Some(c) = self.systeme6(t) {
            return c;
        }
        if let Some(m) = self.vides6.get(t) {
            return Cible::Vide(m.clone());
        }
        let n = nom_objet(t);
        if self.six.agrp.has(&n) || self.six.addr.has(&n) || self.ir.addr.get(&n).is_some_and(|o| !matches!(o.genre, Genre::Ip(..)) && !o.fw && !n.starts_with("Network_")) {
            return Cible::Objet(n);
        }
        let iface = |p: &Self, k: &str| p.noms.get(k).filter(|_| !p.eteintes.contains(k)).cloned();
        if let Some(i) = iface(self, &b) {
            return self.reseau6_de(&i);
        }
        if let Some(i) = b.strip_suffix("ip").and_then(|k| iface(self, k)) {
            let n = format!("Firewall_{i}");
            return match self.six.addr.get(&n) {
                Some(a) if a.bad() => Cible::Mobile(n),
                Some(_) => Cible::Objet(n),
                None => Cible::Vide(format!("l'interface « {i} » n'a pas d'adresse IPv6")),
            };
        }
        if let Some(g) = self.groupes.iter().find(|g| g.0 == b).cloned() {
            let actives: Vec<String> = g.1.iter().filter_map(|k| iface(self, k)).collect();
            if actives.is_empty() {
                return Cible::Absente(format!("le groupe d'interfaces « {} » est vide", dit(t)));
            }
            let members: Vec<String> = actives.iter().filter_map(|i| if let Cible::Objet(n) = self.reseau6_de(i) { Some(n) } else { None }).collect();
            if members.is_empty() {
                return Cible::Vide(format!("le groupe d'interfaces « {} » n'a pas d'adresse IPv6", dit(t)));
            }
            let n = format!("Network_{}", dit(t));
            self.six.agrp.set(&n, Groupe { members, comment: format!("Réseaux du groupe {}", dit(t)) });
            return Cible::Objet(n);
        }
        if plage(t).is_some() {
            return Cible::Autre;
        }
        if let Some(v) = plage6(t) {
            return Cible::Objet(nouvelle6(&self.ir, &mut self.six, v));
        }
        if est_v6(t) || t.split('%').next().is_some_and(est_v6) {
            return Cible::Objet(self.illisible(&format!("adresse IPv6 « {} » non comprise", dit(t))));
        }
        if VPNS.contains(&b.as_str()) {
            let n = format!("Postes_{b}");
            self.ir.addr.set(&n, Addr::new(&n, Genre::Bad("adresses distribuées par le VPN".into()), ""));
            return Cible::Objet(n);
        }
        if self.eteintes.contains(b.strip_suffix("ip").unwrap_or(&b)) {
            return Cible::Eteinte(format!("l'interface « {} » est éteinte", dit(t)));
        }
        Cible::Absente(format!("« {} » n'existe pas dans la sauvegarde", dit(t)))
    }

    /* ---------- règles ---------- */

    /// Types ICMPv6 d'une règle. Le protocole s'écrit « icmp » dans les deux familles.
    pub(super) fn icmp6(&mut self, r: &mut Regle, n: &Noeud) {
        let champ = ["icmp6-type", "icmp6type", "icmptype"].into_iter().map(|c| n.t(c)).find(|t| !t.is_empty()).unwrap_or("");
        let mut a = vec![];
        for t in champ.split(',').map(str::trim).filter(|t| !t.is_empty() && *t != "any") {
            match type_icmp6(t) {
                Some(k) => a.push((k, k)),
                None => r.flag("manual", format!("Type ICMPv6 « {} » non reconnu.", dit(t))),
            }
        }
        if a.is_empty() {
            a.push((0, 255));
        }
        r.svc = services_icmp6(&self.ir, &mut self.six, &a);
    }
    /// Règle propre à une redirection IPv6, qui n'est pas reprise : elle viserait le serveur interne sans sa traduction.
    pub(super) fn sans_redirection6(&mut self, r: &mut Regle, ass: &str) {
        let x = self.x;
        let Some((k, f)) = x.chemin("nat/rule").into_iter().enumerate().find(|(_, f)| f.t("associated-rule-id") == ass) else { return };
        let d = self.champ(f.enfant("destination"));
        let publique = self.bout_sur(&d.0, d.1).ok().filter(|b| !b.noms.is_empty());
        (r.dst, r.dst_neg) = publique.map_or((vec![self.illisible("adresse publiée en IPv6, non fixe ou illisible")], false), |b| (b.noms, b.neg));
        r.flag("manual", format!("Redirection IPv6 NAT{} non reprise : le serveur n'est pas ouvert, et son service est coupé tant qu'elle n'est pas refaite.", k + 1));
        r.vide = true;
    }
    /// Même ordre que `ordonner`, sans redirection : blocages en sortie, blocages automatiques, règles « quick »,
    /// puis les autres à l'envers, car la dernière l'emporte.
    fn ordonner6(&mut self, mut lues: Vec<Lue>) -> Vec<Regle> {
        lues.sort_by_key(|l| l.prio);
        let mut sortie: Vec<Regle> = vec![];
        for (k, l) in lues.iter().enumerate().filter(|(_, l)| l.sort) {
            if l.r.pass {
                if !l.entre {
                    self.omettre(&l.r.id, format!("autorise en sortie ({}), ce que pf fait déjà par défaut", if l.r.name.is_empty() { "sans nom" } else { &l.r.name }));
                }
                continue;
            }
            let mut r = Regle { sif: vec![], dif: l.r.sif.clone(), ..l.r.clone() };
            let gagne = lues.iter().enumerate().any(|(j, y)| {
                let devant = if l.quick { y.quick && j < k } else { y.quick || j > k };
                y.sort && y.r.pass && y.r.on && devant && if_over(&y.r.sif, &l.r.sif) && self.croise6(&y.r, &r)
            });
            if gagne {
                r.flag("manual", "Blocage en sortie qu'une autre règle lève en partie : ce partage n'est pas repris.");
            }
            sortie.push(r);
        }
        let expose: Vec<String> = uniq(lues.iter().filter(|l| l.entre && l.r.pass && l.r.on).flat_map(|l| if l.r.sif.is_empty() { self.actives() } else { l.r.sif.clone() }).collect::<Vec<_>>());
        sortie.extend(self.automatiques6(&expose));
        let (rapides, lentes): (Vec<Lue>, Vec<Lue>) = lues.into_iter().filter(|l| l.entre).partition(|l| l.quick);
        let reste: Vec<Regle> = rapides.into_iter().chain(lentes.into_iter().rev()).map(|l| l.r).collect();
        for (k, r) in reste.iter().enumerate() {
            sortie.push(r.clone());
            // Un flux envoyé vers une passerelle n'allait nulle part ailleurs.
            if !(r.on && r.pass && !r.vide && !r.dif.is_empty()) || manuel(&r.flags) {
                continue;
            }
            if reste[k + 1..].iter().any(|y| y.on && y.pass && !y.vide && if_over(&y.sif, &r.sif) && self.croise6(y, r)) {
                let mut b = Regle { id: format!("{}G", r.id), name: format!("Fin {}", r.id), comment: "Fin de la règle à passerelle imposée".into(), pass: false, src: r.src.clone(), src_neg: r.src_neg, dst: r.dst.clone(), dst_neg: r.dst_neg, svc: r.svc.clone(), sif: r.sif.clone(), ..Default::default() };
                b.flag("info", format!("Ajoutée : la règle {} envoyait tout ce flux vers sa passerelle, une règle plus bas ne doit pas l'ouvrir ailleurs.", r.id));
                sortie.push(b);
            }
        }
        sortie
    }
    /// Deux règles peuvent-elles viser un même flux, interfaces à part ? Dans le doute, oui.
    fn croise6(&self, a: &Regle, b: &Regle) -> bool {
        let z = Resolveur6::new(&self.ir, &self.six);
        let svc = |r: &Regle| if matches!(projeter_svc(&self.ir, &self.six, &r.svc, true), Part::Illisible(_)) { None } else { z.svcs(&r.svc) };
        touche(&z.cote(&a.src, a.src_neg), &z.cote(&b.src, b.src_neg)) && touche(&z.cote(&a.dst, a.dst_neg), &z.cote(&b.dst, b.dst_neg)) && s_over(svc(a).as_deref(), svc(b).as_deref())
    }
    /// Blocages que le système pose lui-même en IPv6.
    fn automatiques6(&mut self, exposees: &[String]) -> Vec<Regle> {
        let x = self.x;
        let mut o = vec![];
        for i in x.enfant("interfaces").map_or(&[][..], |l| &l.enfants) {
            let Some(n) = self.noms.get(&i.nom).filter(|n| !self.eteintes.contains(&i.nom) && (self.filtre_vti || self.filtre_doute || !self.est_vti(n))).cloned() else { continue };
            if self.vrai(i, "blockpriv") {
                let src = plage6("fc00::/7").map(|v| nouvelle6(&self.ir, &mut self.six, v)).into_iter().collect();
                o.push(Regle { id: format!("auto-prives-{}", i.nom), name: format!("Reseaux prives {n}"), comment: "Règle automatique : bloquer les réseaux privés".into(), pass: false, src, sif: vec![n.clone()], ..Default::default() });
            }
            if self.vrai(i, "blockbogons") && exposees.contains(&n) {
                let b = "bogonsv6".to_string();
                self.six.addr.set(&b, Addr6::new(&b, Genre6::Bad("liste téléchargée, absente de la sauvegarde".into()), ""));
                o.push(Regle { id: format!("auto-bogons-{}", i.nom), name: format!("Bogons {n}"), comment: "Règle automatique : bloquer les adresses non attribuées".into(), pass: false, src: vec![b], sif: vec![n], ..Default::default() });
            }
        }
        o
    }

    /* ---------- routes ---------- */

    fn routes6(&mut self) {
        let x = self.x;
        let gws: Vec<&Noeud> = self.passerelles().into_iter().filter(|g| passerelle6(g)).collect();
        // « fe80::1%igb0 » : l'interface est déjà donnée par la passerelle.
        let trouve = |p: &Self, n: &str| gws.iter().find(|g| g.t("name") == n).map(|g| (g.t("gateway").split('%').next().and_then(ip6), p.noms.get(&g.t("interface").to_lowercase()).cloned().unwrap_or_default(), p.vrai(g, "disabled")));
        let recue = |p: &Self, n: &str| { let b = n.to_lowercase(); ["_dhcp6", "_slaac", "_track6", "_pppoev6", "_pppoe6", "_6rd", "_6to4"].iter().find_map(|s| b.strip_suffix(s)).and_then(|k| p.noms.values().find(|v| v.to_lowercase() == k).cloned()) };
        for (k, r) in x.chemin("staticroutes/route").into_iter().enumerate() {
            let (dest, g) = (r.t("network"), r.t("gateway"));
            let nom = nom_objet(dest);
            let alias = !dest.contains(':') && (self.six.agrp.has(&nom) || self.six.addr.has(&nom));
            if !(dest.contains(':') || alias) {
                continue;
            }
            self.v6_repris.insert(format!("route {}", k + 1));
            let on = !self.vrai(r, "disabled") && (!r.a("enabled") || self.vrai(r, "enabled"));
            let lieu = format!("Route {}", dit(dest));
            let ivs = if alias {
                let c = Resolveur6::new(&self.ir, &self.six).cote(&[nom], false);
                if c.missing || !c.noms.is_empty() { vec![] } else { c.iv }
            } else { plage6(dest).into_iter().collect() };
            if ivs.is_empty() {
                self.ir.point("manual", lieu, "Destination IPv6 non résolue (alias par nom DNS, ou adresse illisible).");
                continue;
            }
            let noir = g.starts_with("Null6");
            let (gw, ifc, morte) = match trouve(self, g).or_else(|| recue(self, g).map(|i| (None, i, false))) {
                Some(v) => v,
                None if noir => (None, String::new(), false),
                // Alias mixte derrière une passerelle IPv4 : sa part IPv6 n'a jamais eu de route.
                None if alias && self.passerelles().iter().any(|p| p.t("name") == g) => continue,
                None => {
                    self.ir.point("manual", lieu, format!("Passerelle IPv6 « {} » absente ou groupe de passerelles : route à refaire à la main.", dit(g)));
                    continue;
                }
            };
            for (net, len) in ivs.into_iter().flat_map(reseaux6) {
                self.six.routes.push(Route6 { on: on && !morte, net, len, gw, ifc: ifc.clone(), blackhole: noir, distance: 10, comment: clean(r.t("descr")) });
            }
        }
        self.defaut6(&gws, |p, n| trouve(p, n), |p, n| recue(p, n).is_some());
        if !(self.six.ifaces.is_empty() && self.six.routes.is_empty()) {
            self.sans_clair6();
        }
    }
    fn defaut6(&mut self, gws: &[&Noeud], trouve: impl Fn(&Self, &str) -> Option<(Option<u128>, String, bool)>, recue: impl Fn(&Self, &str) -> bool) {
        let lieu = "Route par défaut IPv6";
        let voulue = self.un("gateways/defaultgw6").map_or("", |g| g.texte.trim()).to_string();
        let choisie: Option<String> = if self.opn {
            let mut l: Vec<&&Noeud> = gws.iter().filter(|g| !self.vrai(g, "disabled") && !self.vrai(g, "force_down")).collect();
            l.sort_by_key(|g| (!self.vrai(g, "defaultgw"), num(g.t("priority")).unwrap_or(255)));
            l.first().map(|g| g.t("name").to_string())
        } else if !voulue.is_empty() {
            Some(voulue)
        } else {
            gws.iter().find(|g| !g.a("disabled") && g.a("defaultgw")).or(if gws.len() == 1 { gws.first() } else { None }).map(|g| g.t("name").to_string())
        };
        // « - » : pfSense sans route par défaut, choisi par l'utilisateur.
        if choisie.as_deref() == Some("-") {
            return;
        }
        match choisie.as_deref().map(|c| (c, trouve(self, c))) {
            Some((_, Some((Some(gw), ifc, false)))) => {
                self.six.routes.push(Route6 { on: true, net: 0, len: 0, gw: Some(gw), ifc, blackhole: false, distance: 10, comment: "Passerelle par défaut".into() });
                if gws.len() > 1 {
                    self.ir.point("verify", lieu, "Plusieurs passerelles IPv6 : seule celle par défaut est écrite, sans bascule de secours.");
                }
            }
            Some((c, None)) if !recue(self, c) => self.ir.point("manual", lieu, format!("Passerelle « {} » absente ou groupe de passerelles : à refaire à la main.", dit(c))),
            None if gws.len() > 1 => self.ir.point("manual", lieu, "Plusieurs passerelles IPv6 sans choix écrit dans la sauvegarde : route par défaut à refaire à la main."),
            None if self.six.ifaces.is_empty() => {}
            None if !self.six.ifaces.values().any(|i| i.auto.is_some()) => self.ir.point("verify", lieu, "Aucune passerelle IPv6 dans la sauvegarde."),
            _ => self.ir.point("info", lieu, "Reçue de l'opérateur (DHCPv6 ou annonce de routeur) : rien à écrire."),
        }
    }
    /// Réseaux IPv6 joints par un VPN non repris : rien ne doit partir en clair à leur place.
    fn sans_clair6(&mut self) {
        let x = self.x;
        let tunnel = |p: &Self, i: &str| p.vti.contains(i) || p.ir.ifaces.get(i).is_some_and(|i| i.genre == TypeIf::Tunnel || matches!(&i.genre, TypeIf::Autre(t) if t.starts_with("Tunnel")));
        let garde = "VPN non repris : rien ne doit partir en clair";
        let mut par: Vec<String> = vec![];
        for k in 0..self.six.routes.len() {
            let r = &self.six.routes[k];
            if r.on && r.len > 0 && !r.blackhole && tunnel(self, &r.ifc) {
                par.push(format!("{}/{}", texte6(r.net), r.len));
                self.six.routes[k] = Route6 { blackhole: true, gw: None, ifc: String::new(), comment: garde.into(), ..r.clone() };
            }
        }
        let actif = |p: &Self, n: &Noeud| !p.vrai(n, "disable") && !p.vrai(n, "disabled") && (!n.a("enabled") || p.vrai(n, "enabled"));
        let mut nets: Vec<(u128, u8)> = vec![];
        for (c, champs) in [
            ("openvpn/openvpn-server", &["remote_networkv6"][..]), ("openvpn/openvpn-client", &["remote_networkv6"]), ("opnsense/openvpn/instances/instance", &["route"]),
            ("opnsense/wireguard/client/clients/client", &["tunneladdress"]), ("opnsense/swanctl/children/child", &["remote_ts"]),
        ] {
            for n in x.chemin(c).into_iter().filter(|n| actif(self, n)) {
                nets.extend(champs.iter().flat_map(|k| n.t(k).split(',')).filter_map(|v| cidr6(v.trim())));
            }
        }
        for p in x.chemin("ipsec/phase2").into_iter().filter(|p| p.t("mode") == "tunnel6" && actif(self, p)) {
            nets.extend(p.enfant("remoteid").and_then(|r| cidr6(&if r.t("netbits").is_empty() { r.t("address").to_string() } else { format!("{}/{}", r.t("address"), r.t("netbits")) })));
        }
        nets.extend(self.six.ifaces.iter().filter(|(n, _)| tunnel(self, n)).flat_map(|(_, i)| i.adresses.clone()));
        for (net, len) in nets.into_iter().filter(|n| n.1 > 0).map(|(a, l)| (reseau6(a, l).0, l)) {
            let direct = self.six.ifaces.iter().any(|(n, i)| !tunnel(self, n) && i.adresses.iter().any(|&(a, l)| (reseau6(a, l).0, l) == (net, len)));
            if direct || self.six.routes.iter().any(|r| r.on && (r.net, r.len) == (net, len)) {
                continue;
            }
            par.push(format!("{}/{len}", texte6(net)));
            self.six.routes.push(Route6 { on: true, net, len, gw: None, ifc: String::new(), blackhole: true, distance: 10, comment: garde.into() });
        }
        if !par.is_empty() {
            self.ir.point("manual", "VPN", format!("Réseaux IPv6 joints par un VPN, non repris : {}. Des routes « blackhole » les bloquent tant que ce VPN n'est pas refait, puis à retirer.", premiers(&par, 10)));
        }
    }
}
/// Passerelle d'IPv6, d'après sa famille ou, à défaut, son adresse.
pub(super) fn passerelle6(g: &Noeud) -> bool {
    g.t("ipprotocol") == "inet6" || g.t("gateway").contains(':')
}

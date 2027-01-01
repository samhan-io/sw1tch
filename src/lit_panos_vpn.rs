//! Tunnels IPsec site à site d'une conf Palo Alto.
//!
//! Un tunnel PAN-OS est routé : son interface `tunnel.N` est dans une zone et des routes y mènent. Le tunnel garde
//! donc ce nom dans le modèle, et les règles comme les routes le trouvent sans traduction.
//!
//! Aucune clé n'est lue : les nœuds `key` ne sont jamais consultés, seul leur contenant est reconnu.

use crate::lit_pf::{dit, est_v6};
use crate::modele::*;
use crate::outils::*;
use crate::vpn::{nom_de_reglage, Dpd, Lien, PropIke, Tunnel};
use crate::xml::{self, Noeud};
use std::collections::{HashMap, HashSet};

/// Profils livrés avec PAN-OS, tels que l'éditeur les publie dans ses fichiers d'amorçage. Une conf peut les citer sans les écrire.
const USINE: &str = "<u><ike-crypto-profiles><entry name=\"default\"><encryption><member>aes-128-cbc</member><member>3des</member></encryption><hash><member>sha1</member></hash><dh-group><member>group2</member></dh-group><lifetime><hours>8</hours></lifetime></entry></ike-crypto-profiles>\
<ipsec-crypto-profiles><entry name=\"default\"><esp><encryption><member>aes-128-cbc</member><member>3des</member></encryption><authentication><member>sha1</member></authentication></esp><dh-group>group2</dh-group><lifetime><hours>1</hours></lifetime></entry></ipsec-crypto-profiles></u>";
const TOUT: Iv = (0, MAX);
const PARTAGE: &str = "FortiGate demande une interface par tunnel";

fn oui(n: &Noeud, c: &str) -> bool {
    n.t(c) == "yes"
}
fn membres(n: &Noeud, c: &str) -> Vec<String> {
    n.chemin(&format!("{c}/member")).iter().map(|m| m.texte.trim().to_string()).filter(|m| !m.is_empty()).collect()
}
/// Réglages remplis que personne n'interprète ici. Ce qui est éteint ne compte pas.
fn non_lus(n: &Noeud, connus: &[&str]) -> Vec<String> {
    let eteint = |e: &Noeud| matches!(e.texte.trim(), "no" | "none") || e.t("enable") == "no" || (e.texte.trim().is_empty() && e.enfants.is_empty());
    uniq(n.enfants.iter().filter(|e| !connus.contains(&e.nom.as_str()) && !eteint(e)).map(|e| nom_de_reglage(&e.nom)).collect::<Vec<_>>())
}
/// `aes-256-cbc` en nom commun.
fn chiffre(s: &str) -> String {
    let s = s.to_lowercase();
    let t = s.strip_prefix("aes-").map(|x| format!("aes{}", x.replace("-cbc", "").replace('-', "")));
    dit(&t.unwrap_or(s))
}
/// Durée en secondes. `None` : absente ; `Err` : illisible.
fn duree(n: &Noeud) -> Result<Option<i64>, ()> {
    let Some(d) = n.enfant("lifetime") else { return Ok(None) };
    let l = [("seconds", 1), ("minutes", 60), ("hours", 3_600), ("days", 86_400)];
    l.iter().find(|u| d.a(u.0)).and_then(|u| num(d.t(u.0))?.checked_mul(u.1)).map(Some).ok_or(())
}
fn groupe(s: &str) -> i64 {
    s.strip_prefix("group").and_then(num).unwrap_or(-1)
}

struct Lecture<'a> {
    x: &'a Noeud,
    dev: &'a Noeud,
    v: &'a Noeud,
    usine: Noeud,
}
impl Lecture<'_> {
    /// Valeur écrite, ou celle de l'objet adresse du même nom.
    fn valeur(&self, s: &str) -> String {
        let o = self.v.chemin("address/entry").into_iter().chain(self.x.chemin("shared/address/entry")).find(|e| e.cle == s);
        o.and_then(|e| ["ip-netmask", "fqdn", "ip-range"].into_iter().find(|c| e.a(c)).map(|c| e.t(c))).unwrap_or(s).to_string()
    }
    /// Profil cité, et vrai s'il vient des valeurs d'usine.
    fn profil(&self, famille: &str, nom: &str) -> Option<(&Noeud, bool)> {
        let l = self.dev.chemin(&format!("network/ike/crypto-profiles/{famille}/entry")).into_iter().map(|e| (e, false));
        l.chain(self.usine.chemin(&format!("{famille}/entry")).into_iter().map(|e| (e, true))).find(|e| e.0.cle == nom)
    }

    fn un(&self, ir: &Ir, e: &Noeud, ifc: &str) -> Tunnel {
        let com = clean(e.t("comment"));
        let mut t = Tunnel { nom: ifc.into(), comment: if com.is_empty() { clean(&e.cle) } else { format!("{} - {com}", clean(&e.cle)) }, routes: Some(vec![]), ike: 2, ..Default::default() };
        t.flag("info", format!("Tunnel « {} » de la conf lue.", dit(&e.cle)));
        for (c, m) in [("manual-key", "clés saisies à la main (manual-key)"), ("global-protect-satellite", "satellite GlobalProtect, hors d'un tunnel site à site")] {
            if e.a(c) {
                t.refuse(m);
                return t;
            }
        }
        if e.t("ipsec-mode") == "transport" {
            t.refuse("mode transport");
        }
        if oui(e, "enable-gre-encapsulation") {
            t.refuse("encapsulation GRE");
        }
        let vide = Noeud::default();
        let auto = e.enfant("auto-key").unwrap_or(&vide);
        let perdus = [non_lus(e, &["auto-key", "tunnel-interface", "anti-replay", "anti-replay-window", "copy-tos", "copy-flow-label", "tunnel-monitor", "disabled", "comment", "ipv6", "ipsec-mode", "enable-gre-encapsulation"]),
            non_lus(auto, &["ike-gateway", "ipsec-crypto-profile", "proxy-id", "proxy-id-v6"])].concat();
        if !perdus.is_empty() {
            t.flag("manual", format!("Réglages du tunnel non repris : {}.", premiers(&perdus, 8)));
        }
        if oui(e, "copy-tos") {
            t.flag("info", "Copie du champ TOS non reprise.");
        }
        let veille = e.enfant("tunnel-monitor").is_some_and(|m| oui(m, "enable"));
        if veille {
            t.flag("verify", "Surveillance du tunnel (tunnel-monitor) non reprise : à refaire avec un link-monitor, surtout si un autre chemin prend le relais.");
        }

        // Correspondant
        let noms: Vec<String> = auto.chemin("ike-gateway/entry").iter().map(|g| g.cle.clone()).filter(|n| !n.is_empty()).collect();
        if noms.len() > 1 {
            t.flag("manual", format!("Plusieurs passerelles IKE ({}) : seule la première est reprise. Faire un tunnel par passerelle.", premiers(&noms.iter().map(|n| dit(n)).collect::<Vec<_>>(), 6)));
        }
        let passerelles = self.dev.chemin("network/ike/gateway/entry");
        match noms.first().map(|n| (n, passerelles.iter().find(|g| g.cle == *n))) {
            None => t.refuse("aucune passerelle IKE dans la conf lue"),
            Some((n, None)) => t.refuse(format!("passerelle IKE « {} » absente du fichier lu", dit(n))),
            Some((_, Some(g))) => self.passerelle(ir, &mut t, g),
        }
        let passive = t.flags.iter().any(|f| f.msg == PASSIF);
        self.phase2(&mut t, e, auto, veille && !passive);
        t
    }

    fn passerelle(&self, ir: &Ir, t: &mut Tunnel, g: &Noeud) {
        let vide = Noeud::default();
        let sous = |n: &str| g.enfant(n).unwrap_or(&vide);
        let (proto, commun) = (sous("protocol"), sous("protocol-common"));
        if oui(g, "disabled") {
            t.arret = true;
            t.flag("info", "Passerelle IKE désactivée dans la conf lue : tunnel écrit arrêté.");
        }
        let v = proto.t("version");
        t.ike = if matches!(v, "" | "ikev1") { 1 } else { 2 };
        match v {
            "" => t.flag("info", "Version IKE absente de la conf : IKEv1, le défaut de PAN-OS."),
            "ikev1" | "ikev2" => {}
            "ikev2-preferred" => t.flag("verify", "IKEv2 préféré dans la conf lue, avec repli possible en IKEv1. FortiGate n'a pas ce repli : IKEv2 seul est écrit. Si l'autre côté ne parle qu'IKEv1, le tunnel ne monte pas."),
            _ => t.refuse(format!("version IKE « {} » inconnue", dit(v))),
        }
        let p = proto.enfant(if t.ike == 1 { "ikev1" } else { "ikev2" }).unwrap_or(&vide);
        let mut perdus = [non_lus(g, &["authentication", "protocol", "protocol-common", "local-address", "peer-address", "local-id", "peer-id", "disabled", "comment", "ipv6"]),
            non_lus(proto, &["version", "ikev1", "ikev2"]), non_lus(commun, &["passive-mode", "nat-traversal", "fragmentation"]),
            non_lus(p, &["exchange-mode", "ike-crypto-profile", "dpd", "commit-bit", "initial-contact", "require-cookie", "send-peer-id"])].concat();
        if oui(g, "ipv6") {
            t.refuse("tunnel IPv6");
        }

        // Adresses
        let pair = sous("peer-address");
        let ip = |s: &str| cidr(s).map(|c| c.0).filter(|a| *a != 0);
        if pair.a("ip") || pair.a("fqdn") {
            let brut = self.valeur(if pair.a("ip") { pair.t("ip") } else { pair.t("fqdn") });
            t.passerelle = ip(&brut);
            if t.passerelle.is_none() {
                let nom = !brut.is_empty() && brut.contains('.') && brut.chars().any(char::is_alphabetic) && brut.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'));
                if nom && pair.a("fqdn") { t.dns = brut } else { t.refuse(if est_v6(&brut) { "correspondant en IPv6" } else { "adresse du correspondant illisible ou absente du fichier lu" }) }
            }
        }
        let local = sous("local-address");
        t.ifc = clean(local.t("interface"));
        match ir.ifaces.get(&t.ifc).map(|i| &i.genre) {
            None if !t.ifc.is_empty() => t.refuse(format!("interface de sortie « {} » hors de ce système virtuel ou absente du fichier", dit(&t.ifc))),
            Some(TypeIf::Autre(x)) => t.refuse(format!("interface de sortie « {} » non reprise ({x})", dit(&t.ifc))),
            _ => {}
        }
        if let Some(a) = ["ip", "floating-ip"].iter().map(|c| local.t(c)).find(|a| !a.is_empty()) {
            t.local_gw = ip(&self.valeur(a));
            if t.local_gw.is_none() {
                t.refuse("adresse locale du tunnel illisible ou en IPv6");
            }
            if local.a("floating-ip") {
                t.flag("verify", "L'adresse locale était une adresse flottante de haute disponibilité : vérifier que la cible la porte.");
            }
        }

        // Authentification et identités
        let auth = sous("authentication");
        t.certificat = auth.a("certificate");
        if !t.certificat && !auth.a("pre-shared-key") {
            t.flag("manual", "Méthode d'authentification absente ou inconnue : clé partagée écrite, à vérifier avec l'original.");
        }
        t.id_local = identite(t, sous("local-id"), "locale");
        t.id_distant = identite(t, sous("peer-id"), "du correspondant");
        if sous("peer-id").t("matching") == "wildcard" {
            t.flag("manual", "Identité du correspondant comparée en partie seulement (wildcard) : à refaire sur la cible.");
        }
        if t.id_distant.is_empty() && !t.certificat {
            t.flag("verify", "PAN-OS attendait l'adresse du correspondant comme identité. FortiGate n'accepte que cette adresse (remote-gw), mais ne compare pas l'identité annoncée.");
        }

        // Réglages
        if t.ike == 1 {
            match p.t("exchange-mode") {
                "aggressive" => t.agressif = true,
                "main" => {}
                _ => t.flag("info", "Mode d'échange automatique dans la conf lue : mode principal écrit, le plus sûr."),
            }
        }
        let dpd = p.enfant("dpd");
        if t.ike == 1 && dpd.is_some_and(|d| d.t("enable") == "no") {
            t.dpd = Dpd::Passif;
        } else {
            let n = |c: &str| dpd.and_then(|d| num(d.t(c)));
            let (essais, delai) = (n("retry"), n("interval").unwrap_or(5));
            // IKEv2 n'a pas de nombre d'essais dans PAN-OS : 3, le défaut de la cible.
            t.dpd = Dpd::Precis(essais.unwrap_or(if t.ike == 1 { 5 } else { 3 }).clamp(1, 10), delai.clamp(1, 3600));
            if essais.is_some_and(|e| e > 10) {
                t.flag("verify", "Détection de coupure (DPD) : 10 essais écrits, le maximum de FortiGate.");
            }
            if n("interval").is_none() || (t.ike == 1 && essais.is_none()) {
                t.flag("verify", "Détection de coupure (DPD) : délai ou nombre d'essais absent de la conf lue, 5 écrit. À comparer avec l'original.");
            }
        }
        if oui(commun, "passive-mode") {
            t.flag("verify", PASSIF);
        }
        if !commun.enfant("nat-traversal").is_some_and(|n| oui(n, "enable")) {
            t.flag("info", "Traversée de NAT désactivée ou absente dans la conf lue ; elle est automatique sur la cible.");
        }
        if oui(p, "require-cookie") {
            t.flag("info", "Cookie IKEv2 imposé : non repris, FortiGate le demande de lui-même en cas de charge.");
        }

        // Profil de phase 1
        let nom = Some(p.t("ike-crypto-profile")).filter(|n| !n.is_empty()).unwrap_or("default");
        t.vie = 28_800;
        match self.profil("ike-crypto-profiles", nom) {
            None => t.refuse(format!("profil de phase 1 « {} » absent du fichier lu", dit(nom))),
            Some((q, usine)) => {
                if usine {
                    t.flag("verify", "Profil de phase 1 « default » absent du fichier : valeurs d'usine publiées par l'éditeur. À comparer avec l'original.");
                }
                perdus.extend(non_lus(q, &["encryption", "hash", "dh-group", "lifetime", "authentication-multiple"]));
                match duree(q) {
                    Ok(Some(s)) => t.vie = s,
                    Ok(None) => t.flag("verify", "Durée de vie de phase 1 absente : 8 heures, la valeur documentée."),
                    Err(()) => t.refuse("durée de vie de phase 1 illisible"),
                }
                match num(q.t("authentication-multiple")).unwrap_or(0) {
                    0 => {}
                    n => {
                        t.reauth = t.ike == 2;
                        if n > 1 {
                            t.flag("verify", format!("Réauthentification IKEv2 tous les {n} renouvellements : faite à chaque renouvellement sur la cible."));
                        }
                    }
                }
                let hachages = membres(q, "hash");
                for dh in membres(q, "dh-group").iter().map(|d| groupe(d)) {
                    for enc in membres(q, "encryption").iter().map(|e| chiffre(e)) {
                        if enc.ends_with("gcm") {
                            // L'éditeur donne le hachage que PAN-OS associe alors au groupe DH.
                            let prf = match dh { 1..=19 => "sha256", 20 => "sha384", _ => "" };
                            t.props.push(PropIke { enc, auth: String::new(), prf: prf.into(), dh });
                            continue;
                        }
                        t.props.extend(hachages.iter().map(|h| PropIke { enc: enc.clone(), auth: dit(h), prf: dit(h), dh }));
                    }
                }
            }
        }
        if !perdus.is_empty() {
            t.flag("manual", format!("Réglages IKE non repris : {}.", premiers(&uniq(perdus), 8)));
        }
    }

    fn phase2(&self, t: &mut Tunnel, e: &Noeud, auto: &Noeud, permanent: bool) {
        let mut l = Lien { nom: "tous".into(), local: vec![TOUT], distant: vec![TOUT], vie: 3_600, antirejeu: e.t("anti-replay") != "no", permanent, on: true, ..Default::default() };
        let nom = Some(auto.t("ipsec-crypto-profile")).filter(|n| !n.is_empty()).unwrap_or("default");
        match self.profil("ipsec-crypto-profiles", nom) {
            None => t.refuse(format!("profil de phase 2 « {} » absent du fichier lu", dit(nom))),
            Some((q, usine)) => {
                if usine {
                    t.flag("verify", "Profil de phase 2 « default » absent du fichier : valeurs d'usine publiées par l'éditeur. À comparer avec l'original.");
                }
                let perdus = non_lus(q, &["esp", "ah", "dh-group", "lifetime", "lifesize"]);
                if !perdus.is_empty() {
                    t.flag("manual", format!("Réglages de phase 2 non repris : {}.", premiers(&perdus, 8)));
                }
                if q.a("ah") {
                    t.refuse("phase 2 en AH, sans chiffrement");
                }
                for enc in membres(q, "esp/encryption").iter().map(|e| chiffre(e)) {
                    if enc.ends_with("gcm") {
                        l.props.push((enc, String::new()));
                    } else {
                        l.props.extend(membres(q, "esp/authentication").iter().map(|a| (enc.clone(), dit(a))));
                    }
                }
                l.pfs = match q.t("dh-group") {
                    "no-pfs" => vec![],
                    "" => {
                        t.flag("verify", "Groupe PFS absent de la conf lue : groupe 2, la valeur documentée.");
                        vec![2]
                    }
                    g => vec![groupe(g)],
                };
                match duree(q) {
                    Ok(Some(s)) => l.vie = s,
                    Ok(None) => t.flag("verify", "Durée de vie de phase 2 absente : 1 heure, la valeur documentée."),
                    Err(()) => t.refuse("durée de vie de phase 2 illisible"),
                }
                if q.a("lifesize") {
                    t.flag("verify", "Renouvellement de clé selon le volume non repris, seule la durée l'est.");
                }
            }
        }
        let six = auto.chemin("proxy-id-v6/entry").len();
        let quatre = auto.chemin("proxy-id/entry");
        if six > 0 {
            t.flag("manual", format!("{six} proxy-ID en IPv6 non repris."));
            if quatre.is_empty() {
                t.refuse("phase 2 en IPv6 seulement");
            }
        }
        if quatre.is_empty() {
            t.liens.push(l);
            return;
        }
        for p in quatre {
            let reseau = |c: &str| match p.t(c) {
                "" => vec![TOUT],
                s => cidr(&self.valeur(s)).map(|(a, n)| (net_start(a, n), net_start(a, n) + taille(n) - 1)).into_iter().collect(),
            };
            let mut x = Lien { nom: dit(&p.cle), local: reseau("local"), distant: reseau("remote"), ..l.clone() };
            let port = |n: &Noeud, c: &str| if n.t(c).is_empty() { Some(0) } else { num(n.t(c)).filter(|k| (0..=65535).contains(k)) };
            match p.enfant("protocol").map_or(&[][..], |n| &n.enfants) {
                [] => {}
                [n] if n.nom == "any" => {}
                [n] if n.nom == "number" => x.proto = num(&n.texte).unwrap_or(-1),
                [n] if matches!(n.nom.as_str(), "tcp" | "udp") => {
                    x.proto = if n.nom == "tcp" { 6 } else { 17 };
                    match (port(n, "local-port"), port(n, "remote-port")) {
                        (Some(a), Some(b)) => x.ports = (a, b),
                        _ => t.refuse(format!("proxy-ID « {} » : port illisible", x.nom)),
                    }
                }
                _ => x.proto = -1,
            }
            t.liens.push(x);
        }
    }
}
const PASSIF: &str = "Réglage non repris : tunnel en réponse seulement (passive-mode).";

const PARTAGEE: &str = "il partage l'interface";
const SANS_ROUTE: &str = "Aucune route écrite ne mène à ce tunnel :";

/// Identité IKE, si FortiGate peut la porter avec le même type.
fn identite(t: &mut Tunnel, n: &Noeud, qui: &str) -> String {
    let (genre, id) = (n.t("type"), n.t("id"));
    if genre.is_empty() && id.is_empty() {
        return String::new();
    }
    // L'écriture déduit le type de la forme : les deux doivent concorder.
    let juste = !id.is_empty() && match genre {
        "ipaddr" => ip2n(id).is_some(),
        "ufqdn" => id.contains('@') && !id.contains('='),
        "fqdn" => ip2n(id).is_none() && !id.contains(['@', '=']),
        "dn" => id.contains('='),
        _ => false,
    };
    if !juste {
        t.flag("manual", format!("Identité {qui} de type « {} » non reprise : à saisir à la main, des deux côtés s'il le faut.", dit(genre)));
        return String::new();
    }
    id.into()
}

/// Ajoute les tunnels au modèle, et rend l'adresse des interfaces `tunnel.N` : le modèle ne la garde pas.
pub(crate) fn lire(ir: &mut Ir, x: &Noeud, dev: &Noeud, v: &Noeud, plusieurs: bool) -> HashMap<String, (i64, i64)> {
    let entrees = dev.chemin("network/tunnel/ipsec/entry");
    let mut ips = HashMap::new();
    if entrees.is_empty() {
        return ips;
    }
    let c = Lecture { x, dev, v, usine: xml::lire(USINE, false).unwrap_or_default() };
    let mut par: Carte<Vec<&Noeud>> = Carte::new();
    let (mut ailleurs, mut sans) = (vec![], vec![]);
    let importees: Vec<String> = membres(v, "import/network/interface").iter().map(|i| clean(i)).collect();
    for e in entrees {
        let i = clean(e.t("tunnel-interface"));
        if i.is_empty() {
            sans.push(dit(&e.cle));
        } else if plusieurs && !importees.contains(&i) {
            ailleurs.push(dit(&e.cle));
        } else {
            let mut l = par.get(&i).cloned().unwrap_or_default();
            l.push(e);
            par.set(&i, l);
        }
    }
    if !sans.is_empty() {
        ir.point("manual", "VPN", format!("Tunnels IPsec sans interface de tunnel, donc sans trafic à l'origine, non repris : {}.", premiers(&sans, 12)));
    }
    if !ailleurs.is_empty() {
        ir.point("manual", "VPN", format!("Tunnels IPsec d'un autre système virtuel, non repris ici : {}.", premiers(&ailleurs, 12)));
    }
    let satellites: Vec<String> = par.values().flatten().filter(|e| e.a("global-protect-satellite") && !oui(e, "disabled")).map(|e| dit(&e.cle)).collect();
    if !satellites.is_empty() {
        ir.point("manual", "VPN", format!("{RISQUE}satellite GlobalProtect non repris : {}. Ses réseaux sont donnés par l'autre côté, absents du fichier : sans lui, leur trafic suivrait la route par défaut, en clair. Les bloquer avant la mise en service.", premiers(&satellites, 8)));
    }
    for (i, l) in par.iter() {
        let mut o = ir.ifaces.get(i).cloned().unwrap_or(Iface { name: i.clone(), ..Default::default() });
        if let Some(a) = o.ip.filter(|a| a.0 != 0) {
            ips.insert(i.clone(), a);
        }
        // Un tunnel dont la passerelle est éteinte ne sert pas plus qu'un tunnel éteint.
        let lus: Vec<(&&Noeud, Tunnel)> = l.iter().map(|e| (e, c.un(ir, e, i))).collect();
        let vif = |x: &(&&Noeud, Tunnel)| !oui(x.0, "disabled") && !x.1.arret;
        let actifs = lus.iter().filter(|x| vif(x)).count();
        let principal = lus.iter().position(vif).or_else(|| lus.iter().position(|x| !oui(x.0, "disabled"))).unwrap_or(0);
        for (k, (e, mut t)) in lus.into_iter().enumerate() {
            let arret = oui(e, "disabled") || t.arret;
            if k == principal {
                if let Some(m) = o.mtu {
                    t.flag("verify", format!("MTU {m} de l'interface du tunnel non reprise : la cible la calcule elle-même."));
                }
                if actifs > 1 {
                    t.flag("manual", format!("{actifs} tunnels partagent l'interface « {i} » dans la conf lue. {PARTAGE} : seul celui-ci garde les routes et les règles. À répartir à la main."));
                }
                // `ajouter_tunnel` ne garde le nom que si l'interface est libre.
                o.genre = TypeIf::Inconnu;
                o.off |= oui(e, "disabled");
                ir.ifaces.set(i, o.clone());
            } else {
                t.nom = clean(&e.cle);
                t.arret = arret;
                t.refuse(format!("{PARTAGEE} « {i} » avec un autre tunnel, et {PARTAGE}"));
            }
            ir.ajouter_tunnel(t);
        }
    }
    // Deux phases 1 vers le même correspondant : FortiGate ne sait pas les distinguer.
    let locales: HashMap<String, i64> = ir.ifaces.values().filter_map(|i| Some((i.name.clone(), i.ip?.0))).collect();
    type Pair = (String, String, Option<i64>);
    let mut vus: Vec<(Pair, Option<i64>, String)> = vec![];
    for t in ir.tunnels.iter_mut().filter(|t| t.refus.is_empty() && !t.arret && (t.passerelle.is_some() || !t.dns.is_empty())) {
        // Sans adresse écrite, c'est celle de l'interface ; inconnue, elle peut être la même.
        let ici = t.local_gw.or(locales.get(&t.ifc).copied());
        let pair = (t.ifc.clone(), t.dns.clone(), t.passerelle);
        let meme = vus.iter().find(|v| v.0 == pair && (v.1 == ici || v.1.is_none() || ici.is_none())).map(|v| v.2.clone());
        match meme {
            Some(autre) => t.flag("manual", format!("Même correspondant et même interface que le tunnel « {autre} » : sur FortiGate, réunir leurs réseaux dans une seule phase 1.")),
            None => vus.push((pair, ici, t.nom.clone())),
        }
    }
    ips
}

/// Interface dont un réseau, adresses secondaires comprises, contient cette passerelle : le plus précis l'emporte.
pub(crate) fn raccorde(ir: &Ir, ips: &HashMap<String, (i64, i64)>, g: i64) -> Option<String> {
    let tous = ir.ifaces.values().flat_map(|i| ips.get(&i.name).into_iter().chain(&i.ip).chain(&i.secondaires).map(move |x| (x, &i.name)));
    // À égalité, la première interface lue.
    tous.filter(|((a, l), _)| *l < 32 && net_start(*a, *l) == net_start(g, *l)).fold(None, |m: Option<(i64, &String)>, ((_, l), n)| if m.is_some_and(|m| m.0 >= *l) { m } else { Some((*l, n)) }).map(|m| m.1.clone())
}
/// Tunnel par où passe une route.
pub(crate) fn par_tunnel(ir: &Ir, r: &Route) -> Option<String> {
    ir.tunnel(&r.ifc).filter(|_| !r.blackhole).map(|t| t.nom.clone())
}

/// Donne à chaque tunnel les routes qui y mènent : elles sont écrites avec lui, doublées d'un « blackhole ».
/// `ailleurs` : tunnels dont la table de routage n'est pas celle qui est écrite. `secours` : tunnels d'une route de secours.
pub(crate) fn router(ir: &mut Ir, ips: &HashMap<String, (i64, i64)>, ailleurs: &HashSet<String>, secours: &HashSet<String>) {
    let (mut reste, mut statiques) = (vec![], HashSet::new());
    for r in std::mem::take(&mut ir.routes) {
        let Some(n) = par_tunnel(ir, &r) else {
            reste.push(r);
            continue;
        };
        if let Some(l) = ir.tunnels.iter_mut().find(|t| t.nom == n).and_then(|t| t.routes.as_mut()) {
            l.push((r.net, r.len));
        }
        statiques.insert(n.clone());
        // Gardée pour savoir par où passent les flux.
        ir.routes_perdues.push(Route { ifc: n, gw: None, ..r });
    }
    ir.routes = reste;
    let mut perdues = vec![];
    for t in ir.tunnels.iter_mut() {
        // Le réseau de l'interface elle-même est joint par le tunnel.
        if let Some(&(a, len)) = ips.get(&t.nom).filter(|i| i.1 < 32 && !ailleurs.contains(&t.nom)) {
            let net = net_start(a, len);
            let autres = ir.ifaces.get(&t.nom).map_or(vec![], |i| i.secondaires.iter().filter(|s| s.1 < 32).map(|s| (net_start(s.0, s.1), s.1)).collect());
            for (net, len) in [vec![(net, len)], autres].concat() {
                if let Some(l) = t.routes.as_mut().filter(|l| !l.contains(&(net, len))) {
                    l.push((net, len));
                    perdues.push(Route { on: true, net, len, gw: None, ifc: t.nom.clone(), comment: "Réseau du tunnel".into(), blackhole: false, distance: 0 });
                }
            }
        }
    }
    // Ce que chaque route envoie vraiment dans le tunnel : les routes plus précises et les réseaux raccordés en sortent.
    let plage = |a: i64, n: i64| (net_start(a, n), net_start(a, n) + taille(n) - 1);
    let mut toutes: Vec<(i64, Iv, Option<String>)> = ir.routes.iter().filter(|r| r.on).map(|r| (r.len, plage(r.net, r.len), None)).collect();
    toutes.extend(ir.tunnels.iter().flat_map(|t| t.routes.iter().flatten().map(|&(a, n)| (n, plage(a, n), Some(t.nom.clone())))));
    // À longueur égale, un réseau raccordé passe devant une route.
    let raccordes: Vec<(i64, Iv)> = ir.ifaces.values().filter(|i| i.genre != TypeIf::Tunnel && !i.off).flat_map(|i| i.ip.iter().chain(&i.secondaires)).map(|&(a, n)| (n, plage(a, n))).collect();
    for t in ir.tunnels.iter_mut() {
        let l: Vec<Iv> = merge(&t.routes.iter().flatten().flat_map(|&(a, n)| {
            let autres: Vec<Iv> = toutes.iter().filter(|o| o.0 > n && o.2.as_ref() != Some(&t.nom)).map(|o| o.1).chain(raccordes.iter().filter(|o| o.0 >= n).map(|o| o.1)).collect();
            crate::vpn::inter(&[plage(a, n)], &invert(&merge(&autres)))
        }).collect::<Vec<_>>());
        let hors = invert(&l);
        t.liens.iter_mut().for_each(|x| x.hors = hors.clone());
        if ailleurs.contains(&t.nom) {
            t.flag("manual", "Ses routes sont dans une autre table de routage que celle qui est écrite : elles ne sont pas reprises.");
        } else if !statiques.contains(&t.nom) && !t.arret && !t.refus.iter().any(|r| r.starts_with(PARTAGEE)) {
            t.flag("verify", format!("{} rien n'y part, et FortiGate refuse ce qui en arrive. Cas d'un tunnel de secours, d'une règle PBF ou de routes apprises : à refaire à la main.", if secours.contains(&t.nom) { "Aucune route écrite ne mène à ce tunnel de secours :" } else { SANS_ROUTE }));
        }
        let seuls = crate::vpn::inter(&l, &invert(&t.reseaux(true)));
        if !seuls.is_empty() && !t.liens.is_empty() {
            let noms: Vec<String> = seuls.iter().map(|v| crate::lit_pf::nom_plage(*v)).collect();
            t.flag("verify", format!("Réseaux routés vers ce tunnel, mais absents de ses proxy-ID : {}. Ils n'y passeront pas.", premiers(&noms, 6)));
        }
    }
    ir.routes_perdues.extend(perdues);
}

/// Risques que les routes statiques ne montrent pas : réseaux appris, et règles PBF qui menaient à un tunnel.
pub(crate) fn risques(ir: &mut Ir, dev: &Noeud, v: &Noeud) {
    fn cite(n: &Noeud, i: &str) -> bool {
        n.cle == i || n.texte.trim() == i || n.enfants.iter().any(|e| cite(e, i))
    }
    // Un BGP sans « enable », mais avec des voisins, est tenu pour actif.
    let actif = |p: &Noeud| match p.t("enable") { "yes" => true, "" => p.nom != "bgp" || !p.chemin("peer-group/entry").is_empty(), _ => false };
    let vifs: Vec<String> = ir.tunnels.iter().filter(|t| !t.arret).map(|t| t.nom.clone()).collect();
    let mut appris = vec![];
    for t in dev.chemin("network/virtual-router/entry").into_iter().chain(dev.chemin("network/logical-router/entry/vrf/entry")) {
        let siennes = membres(t, "interface");
        for p in t.enfants.iter().flat_map(|n| if n.nom == "protocol" { n.enfants.iter().collect() } else { vec![n] }).filter(|p| actif(p)) {
            let pris = vifs.iter().filter(|i| match p.nom.as_str() { "bgp" => siennes.contains(i), "ospf" | "rip" => cite(p, i), _ => false });
            appris.extend(pris.cloned());
        }
    }
    if !appris.is_empty() {
        ir.point("manual", "Routage dynamique", format!("{RISQUE}des réseaux pouvaient être appris par BGP, OSPF ou RIP derrière {}, et ne sont pas dans le fichier. Sans ces routes, leur trafic suivrait la route par défaut, en clair. Refaire le routage dynamique, ou bloquer ces réseaux, avant la mise en service.", premiers(&uniq(appris.clone()), 8)));
    }
    let regles: Vec<&Noeud> = v.chemin("rulebase/pbf/rules/entry").into_iter().filter(|e| !oui(e, "disabled")).collect();
    let jettent: Vec<String> = regles.iter().filter(|e| !e.chemin("action/discard").is_empty()).map(|e| dit(&e.cle)).collect();
    if !jettent.is_empty() {
        ir.point("manual", "Routage par règle", format!("{RISQUE}règles PBF qui jetaient du trafic, non reprises : {}. Ce trafic passerait, si une règle de sécurité l'autorise. Ajouter une règle de blocage ou une « policy route » avant la mise en service.", premiers(&jettent, 8)));
    }
    let pbf: Vec<String> = regles.iter().filter(|e| e.chemin("action/forward/egress-interface").iter().any(|i| vifs.iter().any(|t| t == i.texte.trim()))).map(|e| dit(&e.cle)).collect();
    if !pbf.is_empty() {
        ir.point("manual", "Routage par règle", format!("{RISQUE}règles PBF qui envoyaient du trafic dans un tunnel, non reprises : {}. Ce trafic suivrait la table de routage, peut-être en clair. Les refaire en « policy route » avant la mise en service.", premiers(&pbf, 8)));
    }
    // Rien ne dit ce qui passait par ce tunnel : ni route, ni routage dynamique, ni PBF.
    let par_pbf = |n: &String| regles.iter().any(|e| e.chemin("action/forward/egress-interface").iter().any(|i| i.texte.trim() == n));
    let perdus: Vec<String> = ir.tunnels.iter().filter(|t| !t.arret && t.routes.is_some() && vifs.contains(&t.nom) && !appris.contains(&t.nom) && !par_pbf(&t.nom) && t.flags.iter().any(|f| f.msg.starts_with(SANS_ROUTE))).map(|t| t.nom.clone()).collect();
    if !perdus.is_empty() {
        ir.tunnels.iter_mut().filter(|t| perdus.contains(&t.nom)).flat_map(|t| &mut t.flags).filter(|f| f.msg.starts_with(SANS_ROUTE)).for_each(|f| f.sev = "manual");
        ir.point("manual", "VPN", format!("{RISQUE}aucune route lue ne mène à ces tunnels actifs : {}. Le trafic prévu pour eux suivrait une autre route, peut-être en clair. Retrouver leurs réseaux et les router, ou les bloquer, avant la mise en service.", premiers(&perdus, 8)));
    }
}

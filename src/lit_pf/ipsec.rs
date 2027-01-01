//! Tunnels IPsec site à site de pfSense et d'OPNsense : `ipsec/phase1` et `phase2`, puis `OPNsense/Swanctl`.
//!
//! Les clés ne sont jamais lues. Un réglage sans équivalent est nommé, et le tunnel sort arrêté ou non créé.
//! Les deux produits filtrent tout l'IPsec sur une seule interface (enc0) : chaque règle y est ramenée aux
//! tunnels dont les réseaux correspondent. Un tunnel routé (VTI) garde le nom de son interface.

use super::*;
use crate::vpn::{inter, non_lus, Dpd, Lien, PropIke, Routee, Tunnel};

const TOUT: Iv = (0, MAX);
const APPRIS: &str = "un routage dynamique est actif (FRR, Quagga, BGP ou OSPF), et il n'est pas repris";
/// Durée de vie, avec la marge de 10 % que strongSwan ajoute au renouvellement.
fn avec_marge(s: i64) -> i64 {
    s.saturating_mul(11) / 10
}
/// Champs de phase 1 et 2 lus plus bas, ou sans effet sur le tunnel.
const LUS: &[&str] = &[
    "ikeid", "iketype", "mode", "protocol", "interface", "remote-gateway", "authentication_method", "myid_type", "myid_data", "peerid_type", "peerid_data", "pre-shared-key", "private-key", "certref", "caref", "pkcs11certref", "pkcs11pin", "descr",
    "lifetime", "rekey_time", "reauth_time", "rand_time", "over_time", "margintime", "rekeyfuzz", "dpd_delay", "dpd_maxfail", "dpd_action", "nat_traversal", "mobike", "startaction", "closeaction", "disabled", "mobile", "splitconn", "tunnel_isolation", "auto",
    "gw_duplicates", "prfselect_enable", "ikeport", "nattport", "reauth_enable", "rekey_enable", "rightallowany", "sha256_96", "noinstallpolicy", "hash-algorithm", "dhgroup", "local-kpref", "peer-kpref", "unique", "keyingtries", "inactivity_timeout", "tfc_enable", "tfc_bytes",
    "uniqid", "reqid", "hash-algorithm-option", "pfsgroup", "pinghost", "keepalive", "tunnel_local", "tunnel_remote", "spd", "encryption", "created", "updated",
];

/// Chiffrement sous le nom du modèle. Un nom inconnu reste tel quel : il sera refusé et nommé.
fn chiffrement(nom: &str, long: &str) -> Vec<String> {
    let (n, l) = (nom.trim().to_lowercase(), long.trim().to_lowercase());
    if let Some((base, icv)) = n.split_once("gcm") {
        // Seul le contrôle sur 128 bits existe côté FortiGate.
        let icv = if icv.is_empty() { l.as_str() } else { icv };
        return vec![if matches!(icv, "" | "auto" | "128" | "16") { format!("{base}gcm") } else { format!("{base}gcm{icv}") }];
    }
    match (n.as_str(), l.as_str()) {
        ("aes", "" | "auto") => ["aes256", "aes192", "aes128"].map(String::from).to_vec(),
        ("3des" | "des" | "chacha20poly1305", _) => vec![n],
        (_, "auto") => vec![n],
        _ if n.ends_with(&l) => vec![n],
        _ => vec![format!("{n}{l}")],
    }
}
fn hachage(s: &str) -> String {
    s.trim().to_lowercase().trim_start_matches("hmac_").to_string()
}
fn aead(e: &str) -> bool {
    e.contains("gcm") || e == "chacha20poly1305"
}
/// Groupe de Diffie-Hellman d'après le mot-clé de strongSwan.
fn groupe(m: &str) -> Option<i64> {
    const DH: [(&str, i64); 23] = [
        ("modp768", 1), ("modp1024", 2), ("modp1536", 5), ("modp2048", 14), ("modp3072", 15), ("modp4096", 16), ("modp6144", 17), ("modp8192", 18), ("ecp256", 19), ("ecp384", 20), ("ecp521", 21), ("modp1024s160", 22), ("modp2048s224", 23),
        ("modp2048s256", 24), ("ecp192", 25), ("ecp224", 26), ("ecp224bp", 27), ("ecp256bp", 28), ("ecp384bp", 29), ("ecp512bp", 30), ("x25519", 31), ("curve25519", 31), ("x448", 32),
    ];
    DH.iter().find(|x| x.0 == m).map(|x| x.1)
}
/// Proposition strongSwan (`aes256-sha256-modp2048`) : chiffrement, intégrité, PRF, groupes. `None` : un mot n'est pas compris.
fn proposition(s: &str) -> Option<(String, String, String, Vec<i64>)> {
    let mut mots = Some(s.trim()).filter(|s| *s != "default")?.split('-');
    let enc = chiffrement(mots.next()?, "").pop()?;
    let (mut auth, mut prf, mut dh) = (String::new(), String::new(), vec![]);
    for m in mots {
        if let Some(g) = groupe(m) {
            dh.push(g);
        } else if let Some(p) = m.strip_prefix("prf") {
            prf = p.into();
        } else if ["md5", "sha1", "sha256", "sha384", "sha512"].contains(&m) && auth.is_empty() {
            auth = m.into();
        } else {
            return None;
        }
    }
    if prf.is_empty() {
        prf = auth.clone();
    }
    Some((enc.clone(), if aead(&enc) { String::new() } else { auth }, prf, dh))
}

/// Identité IKE. FortiGate reçoit la valeur, et son type est déduit d'elle : un type déclaré autrement est signalé.
fn identite(t: &mut Tunnel, genre: &str, valeur: &str, local: bool) -> String {
    let (qui, mut g, mut v) = (if local { "locale" } else { "du correspondant" }, genre.trim().to_lowercase(), clean(valeur));
    if ["any", "none"].contains(&g.as_str()) || v == "%any" {
        return String::new();
    }
    if g == "auto" || g.is_empty() {
        // Voir identification_create_from_string de strongSwan.
        let prefixe = v.split_once(':').filter(|x| x.0.chars().all(|c| c.is_ascii_alphanumeric()) && !v.contains('=') && !est_v6(&v)).map(|(a, b)| (a.to_lowercase(), b.to_string()));
        (g, v) = match prefixe {
            Some((p, b)) => (p, b),
            None if v.starts_with("@#") || v.starts_with("@@") || v.starts_with('#') => ("keyid".into(), v),
            None if v.starts_with('@') => ("fqdn".into(), v[1..].to_string()),
            None => (String::new(), v),
        };
    }
    let deduit = if ip2n(&v).is_some() { "ip" } else if v.contains('=') { "dn" } else if v.contains('@') { "email" } else { "fqdn" };
    let voulu = match g.as_str() {
        "address" | "ipv4" | "ip" => "ip",
        "fqdn" | "dns" | "dyn_dns" => "fqdn",
        "user_fqdn" | "userfqdn" | "rfc822" | "email" => "email",
        "asn1dn" => "dn",
        "" => deduit,
        _ => "autre",
    };
    if v.is_empty() {
        t.flag("manual", format!("Identité {qui} vide dans la sauvegarde : la saisir à la main."));
    } else if voulu != deduit || v.starts_with('#') {
        t.flag("manual", format!("Identité {qui} de type « {} » : FortiGate la prendrait pour un autre type. Choisir le type à la main avant d'activer le tunnel.", dit(&g)));
    } else if !local && v.contains(['*', '%']) {
        t.flag("manual", "Identité du correspondant avec un caractère joker : FortiGate compare le texte entier. À préciser.");
    } else if local && v.chars().count() > 63 {
        t.flag("manual", "Identité locale de plus de 63 caractères, le maximum de FortiGate. En choisir une autre avec l'autre côté.");
    }
    v
}

/// Tunnel lu, avec la carte (`ipsec1`) de son interface s'il est routé.
struct Lu {
    t: Tunnel,
    carte: Option<String>,
}

impl<'a> Pf<'a> {
    /// Lit et déclare les tunnels. Renvoie les adresses données aux postes nomades : sans tunnel, elles partiraient en clair.
    pub(super) fn ipsec(&mut self) -> Vec<Iv> {
        let x = self.x;
        self.filtre_vti = if self.opn {
            let s = |k: &str| x.chemin("sysctl/item").into_iter().find(|i| i.t("tunable") == k).map_or("", |i| i.t("value"));
            let (tunnel, commune) = (s("net.inet.ipsec.filtertunnel") == "1", s("net.enc.in.ipsec_filter_mask") != "0");
            self.filtre_doute = tunnel == commune;
            tunnel && !commune
        } else {
            x.chemin("ipsec/filtermode").first().is_some_and(|m| m.texte.trim() == "if_ipsec")
        };
        let (mut lus, mut nomades, mut vus): (Vec<Lu>, Vec<String>, Vec<(String, bool)>) = Default::default();
        // Réseaux joints par une connexion de postes nomades : non reprise, elle ne doit pas les laisser partir en clair.
        let mut nets: Vec<Iv> = vec![];
        // `<ipsec><enable>` commande les deux formats. `OPNsense/IPsec/general/enabled` n'en est que le reflet, toujours vide dans une sauvegarde.
        // pfSense ne l'écrit plus depuis le format 12.9 ; avant, son absence voulait dire arrêté.
        let avant_12_9 = || {
            let mut v = x.t("version").trim().splitn(2, '.').map(|n| n.parse::<u32>().ok());
            v.next().flatten().is_some_and(|a| (a, v.next().flatten().unwrap_or(0)) < (12, 9))
        };
        let eteint = (self.opn || avant_12_9()) && !self.un("ipsec").is_some_and(|i| self.vrai(i, "enable"));
        let douteux = |t: &mut Tunnel| if eteint && !t.arret {
            t.flag("manual", "Interrupteur général d'IPsec absent ou vide dans la conf lue : ce tunnel actif était sans doute arrêté. Écrit arrêté, et ses réseaux bloqués : vérifier s'il servait.");
        };
        for p in x.chemin("ipsec/phase1") {
            let nom = [clean(p.t("descr")), format!("ipsec{}", p.t("ikeid"))].into_iter().find(|n| !n.is_empty()).unwrap();
            let m = p.t("authentication_method").to_lowercase();
            if p.a("mobile") || ["xauth", "eap", "hybrid"].iter().any(|k| m.contains(k)) {
                if !self.vrai(p, "disabled") {
                    nets.extend(x.chemin("ipsec/phase2").into_iter().filter(|e| e.t("ikeid") == p.t("ikeid") && !self.vrai(e, "disabled")).filter_map(|e| self.cote_p2(e.enfant("remoteid"))));
                }
                nomades.push(nom);
                continue;
            }
            let mut l = self.ancien(p, nom);
            douteux(&mut l.t);
            lus.push(l);
        }
        for c in x.chemin("opnsense/swanctl/connections/connection") {
            let nom = Some(clean(c.t("description"))).filter(|n| !n.is_empty()).unwrap_or("ipsec".into());
            let distants = self.siens("remotes/remote", c);
            if !c.t("pools").is_empty() || distants.iter().any(|r| r.t("auth").starts_with("eap") || r.t("auth").starts_with("xauth")) {
                if !c.a("enabled") || self.vrai(c, "enabled") {
                    nets.extend(self.siens("children/child", c).into_iter().flat_map(|e| e.t("remote_ts").split(',')).filter_map(|s| plage(s.trim())));
                }
                nomades.push(nom);
                continue;
            }
            let mut l = self.swanctl(c, nom, &distants);
            douteux(&mut l.t);
            lus.push(l);
        }
        let mut prets: Vec<Tunnel> = vec![];
        for mut l in lus {
            // Deux tunnels vers la même adresse : pfSense n'en monte qu'un sans réglage contraire, FortiGate les confond.
            let vers = l.t.passerelle.map_or(l.t.dns.clone(), n2ip);
            if !vers.is_empty() && vus.iter().any(|v| v.0 == vers && (v.1 || l.t.arret)) {
                l.t.flag("manual", format!("Un autre tunnel va déjà vers {vers} : FortiGate ne les distingue que par leurs identités. N'en garder qu'un, ou régler les identités."));
            }
            vus.push((vers, !l.t.arret));
            let politique = l.t.routee.is_none() && l.t.liens.iter().any(|l| l.on);
            if self.filtre_doute && l.carte.is_some() && l.t.actif() {
                l.t.flag("manual", "Filtrage des tunnels routés réglé à moitié (« net.inet.ipsec.filtertunnel » et « net.enc.in.ipsec_filter_mask ») : l'interface du tunnel et l'interface IPsec commune filtraient peut-être toutes les deux. Les blocages des deux sont gardés. Comparer les règles avant de l'activer.");
            }
            if self.filtre_vti && politique {
                l.t.flag("manual", "Le filtrage était réglé sur les interfaces des tunnels routés : ce tunnel par politique n'était pas filtré normalement. Vérifier ses règles avant de l'activer.");
            }
            if let Some(carte) = l.carte.take() {
                self.router(&mut l.t, &carte);
            }
            if l.t.arret {
                l.t.flag("info", "Tunnel arrêté dans la conf lue : écrit arrêté, sans ses routes.");
            }
            if !l.t.arret && l.t.liens.is_empty() {
                self.ir.point("manual", format!("VPN {}", l.t.nom), "Tunnel actif sans phase 2 reprise : non créé, à refaire à la main.");
            }
            prets.push(l.t);
        }
        Self::communs(&mut prets);
        // Même défaut avec une connexion non reprise : son trafic entrerait dans le tunnel d'un autre site.
        for t in prets.iter_mut().filter(|t| t.actif()) {
            let large: Vec<Iv> = nets.iter().filter(|v| **v != TOUT).copied().collect();
            let pris = inter(&t.prefixes().iter().map(|&(a, l)| (a, a + taille(l) - 1)).collect::<Vec<_>>(), &large);
            if !pris.is_empty() {
                t.flag("manual", format!("Réseaux communs avec une connexion de postes nomades non reprise ({}) : ce tunnel recevrait son trafic. Dire lequel doit les porter avant de l'activer.", premiers(&pris.iter().map(|v| nom_plage(*v)).collect::<Vec<_>>(), 4)));
            }
        }
        prets.into_iter().for_each(|t| self.ir.ajouter_tunnel(t));
        // La politique IPsec passait avant la table de routage : une route vers ces réseaux les enverrait en clair.
        let mut par = vec![];
        for r in self.ir.routes.iter_mut().filter(|r| r.on && r.len > 0 && !r.blackhole && nets.iter().any(|v| *v != TOUT && v.0 <= r.net && r.net + taille(r.len) - 1 <= v.1)) {
            par.push(format!("{}/{} ({})", n2ip(r.net), r.len, r.ifc));
            (r.blackhole, r.gw, r.ifc) = (true, None, String::new());
            r.comment = "VPN non repris : rien ne doit partir en clair".into();
        }
        if !par.is_empty() {
            self.ir.point("manual", "VPN", format!("Routes vers des réseaux joints par des postes nomades : {}. Écrites en « blackhole » pour que rien ne parte en clair, à remettre si d'autres réseaux locaux s'en servaient.", premiers(&par, 10)));
        }
        nets.extend(self.a_cote(&nomades));
        nets.retain(|v| *v != TOUT);
        nets
    }
    /// Un tunnel par politique passait avant les routes, donc avant un tunnel routé. FortiGate, lui, ne suit que les routes.
    fn communs(l: &mut [Tunnel]) {
        for i in 0..l.len() {
            for k in 0..i {
                let (a, b) = (&l[i], &l[k]);
                if !(a.actif() && b.actif()) || a.routee.is_none() && b.routee.is_none() {
                    continue;
                }
                let (pa, pb) = (a.prefixes(), b.prefixes());
                // Entre deux tunnels routés, la route la plus précise l'emporte des deux côtés : seul un préfixe identique est ambigu.
                let commun = if a.routee.is_some() && b.routee.is_some() {
                    pa.iter().find(|x| pb.contains(x)).copied()
                } else {
                    pa.iter().flat_map(|x| pb.iter().map(move |y| if x.1 >= y.1 { (*x, *y) } else { (*y, *x) })).find(|(fin, large)| net_start(fin.0, large.1) == large.0).map(|c| c.0)
                };
                let Some((n, m)) = commun else { continue };
                for (x, y) in [(i, k), (k, i)] {
                    let autre = l[y].nom.clone();
                    l[x].flag("manual", format!("Réseaux communs avec le tunnel « {autre} » ({}/{m}) : l'un est routé, et FortiGate choisit par la route la plus précise, pas par la phase 2. Dire lequel doit les porter avant d'activer les deux.", n2ip(n)));
                }
            }
        }
    }
    /// Routage dynamique actif : il peut apprendre des réseaux que la conf ne nomme pas.
    fn dynamique(&self) -> bool {
        fn rempli(n: &Noeud) -> bool {
            !n.texte.trim().is_empty() || n.enfants.iter().any(rempli)
        }
        if self.opn {
            return self.un("opnsense/quagga/general").is_some_and(|g| self.vrai(g, "enabled"));
        }
        if let Some(c) = self.un("installedpackages/frr/config") {
            return c.t("enable") == "on";
        }
        self.un("installedpackages").is_some_and(|p| p.enfants.iter().any(|e| ["frr", "quagga", "openbgpd", "routed"].iter().any(|k| e.nom.starts_with(k)) && rempli(e)))
    }
    /// Une règle active envoie-t-elle son flux vers la passerelle de cette interface ?
    fn vise_par_regle(&self, n: &str) -> bool {
        self.x.chemin("filter/rule").into_iter().filter(|r| !self.vrai(r, "disabled")).chain(self.x.chemin("opnsense/firewall/filter/rules/rule").into_iter().filter(|r| !r.a("enabled") || self.vrai(r, "enabled")))
            .any(|r| !r.t("gateway").is_empty() && self.sorties(r.t("gateway")).is_some_and(|l| l.iter().any(|i| i == n)))
    }

    /// Réglages IPsec qui ne sont pas des tunnels : nommés, jamais repris.
    fn a_cote(&mut self, nomades: &[String]) -> Vec<Iv> {
        let x = self.x;
        let mut pools = vec![];
        if !nomades.is_empty() {
            self.ir.nomades = true;
            let l = premiers(&nomades.iter().map(|n| dit(n)).collect::<Vec<_>>(), 10);
            self.ir.point("manual", "Tunnels IPsec", format!("Accès IPsec de postes nomades, jamais créés ici : {l}. À refaire à la main. Leurs règles ne s'ouvrent pas."));
            if let Some(c) = self.un("ipsec/client") {
                pools.extend(plage(&format!("{}/{}", c.t("pool_address"), c.t("pool_netbits"))));
            }
            pools.extend(x.chemin("opnsense/swanctl/pools/pool").into_iter().filter_map(|p| plage(p.t("addrs"))));
        }
        let mut hors: Vec<String> = if self.un("ipsec").is_some_and(|i| self.vrai(i, "ipsecbypass")) { x.chemin("ipsec/bypassrules/rule").iter().map(|r| format!("{}/{} vers {}/{}", r.t("source"), r.t("srcmask"), r.t("destination"), r.t("dstmask"))).collect() } else { vec![] };
        hors.extend(self.un("opnsense/ipsec/general/passthrough_networks").into_iter().flat_map(|n| n.texte.split(',')).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
        if !hors.is_empty() {
            self.ir.point("verify", "Tunnels IPsec", format!("Réseaux gardés hors des tunnels, non repris : {}. Vérifier leurs routes sur la cible.", premiers(&hors.iter().map(|h| dit(h)).collect::<Vec<_>>(), 10)));
        }
        if x.chemin("opnsense/swanctl/vtis/vti").into_iter().any(|v| self.vrai(v, "enabled") && self.vrai(v, "skip_fw")) {
            self.ir.point(if self.filtre_vti { "manual" } else { "info" }, "Tunnels IPsec", "Un tunnel routé échappait au filtrage de son interface (« skip firewall rules ») : sur la cible, il lui faut des règles.");
        }
        pools
    }

    /// Éléments actifs de Swanctl rattachés à une connexion.
    fn siens(&self, chemin: &str, c: &Noeud) -> Vec<&'a Noeud> {
        self.x.chemin(&format!("opnsense/swanctl/{chemin}")).into_iter().filter(|e| e.t("connection") == c.uuid && (!e.a("enabled") || self.vrai(e, "enabled"))).collect()
    }

    /// Interface de sortie. Une adresse virtuelle devient `local-gw` sur l'interface qui la porte.
    fn sortie_ike(&self, t: &mut Tunnel, cle: &str) {
        let mut k = if cle.trim().is_empty() { "wan".to_string() } else { cle.trim().to_lowercase() };
        for _ in 0..4 {
            if self.eteintes.contains(&k) {
                t.ifc = self.noms.get(&k).cloned().unwrap_or_default();
                t.refuse("son interface de sortie est éteinte");
                return;
            }
            if let Some(n) = self.noms.get(&k) {
                t.ifc = n.clone();
                return;
            }
            let adr = ip2n(&k);
            let vip = self.x.chemin("virtualip/vip").into_iter().find(|v| match adr {
                Some(a) => ip2n(v.t("subnet")) == Some(a),
                None => format!("_vip{}", v.t("uniqid").to_lowercase()) == k && !v.t("uniqid").is_empty() || !v.t("vhid").is_empty() && format!("{}_vip{}", v.t("interface").to_lowercase(), v.t("vhid")) == k,
            });
            if let Some(v) = vip {
                t.local_gw = t.local_gw.or(ip2n(v.t("subnet")));
                k = v.t("interface").to_lowercase();
                continue;
            }
            if let Some(a) = adr {
                match self.ir.ifaces.values().find(|i| i.ip.is_some_and(|x| x.0 == a)) {
                    Some(i) => (t.ifc, t.local_gw) = (i.name.clone(), Some(a)),
                    None => t.refuse(format!("adresse locale {} absente des interfaces lues", n2ip(a))),
                }
                return;
            }
            break;
        }
        if let Some(l) = self.sorties(cle) {
            t.ifc = l[0].clone();
            t.flag("manual", format!("Sortie par le groupe de passerelles « {} » : tunnel posé sur {} seulement, sans bascule. À refaire avec un tunnel par lien.", dit(cle), l[0]));
            return;
        }
        t.refuse(format!("interface de sortie « {} » introuvable, ou « toutes »", dit(cle)));
    }
    fn correspondant(&self, t: &mut Tunnel, g: &str) {
        let g = g.trim();
        if let Some(a) = ip2n(g) {
            t.passerelle = Some(a).filter(|a| *a != 0);
        } else if est_v6(g) {
            t.refuse("correspondant en IPv6, non repris");
        } else if est_dns(g) {
            t.dns = g.into();
        } else if !g.is_empty() && g != "%any" {
            t.refuse("adresse du correspondant illisible");
        }
    }
    fn adresse_locale(&self, t: &Tunnel) -> Option<i64> {
        t.local_gw.or_else(|| self.ir.ifaces.get(&t.ifc).and_then(|i| i.ip).map(|x| x.0))
    }
    /// Surveillance du correspondant, aux valeurs de la source.
    fn surveillance(t: &mut Tunnel, delai: Option<i64>, essais: Option<i64>) {
        t.dpd = match (delai.filter(|d| *d > 0), essais.filter(|e| *e > 0)) {
            (Some(d), Some(e)) => {
                if e > 10 {
                    t.flag("verify", format!("Surveillance du correspondant (DPD) : {e} essais à l'origine, 10 au plus sur FortiGate."));
                }
                if d > 3600 {
                    t.flag("verify", format!("Surveillance du correspondant (DPD) : {d} s entre deux essais à l'origine, 3600 au plus sur FortiGate."));
                }
                Dpd::Precis(e.min(10), d.min(3600))
            }
            _ => Dpd::Passif,
        };
    }
    fn demarrage(t: &mut Tunnel, mode: &str) -> bool {
        if mode == "none" {
            t.flag("verify", "Ce tunnel attendait que l'autre côté l'ouvre. FortiGate peut aussi l'ouvrir lui-même, dès qu'un flux le demande.");
        }
        mode.contains("start")
    }

    /* ---------- ipsec/phase1 et phase2 ---------- */

    fn ancien(&mut self, p: &'a Noeud, nom: String) -> Lu {
        let x = self.x;
        let (opn, ike) = (self.opn, p.t("iketype").to_lowercase());
        let mut t = Tunnel { comment: nom.clone(), nom, arret: self.vrai(p, "disabled"), ike: if ["ikev2", "auto"].contains(&ike.as_str()) && !(opn && ike == "auto") { 2 } else { 1 }, agressif: p.t("mode") == "aggressive", natt_force: p.t("nat_traversal") == "force", ..Default::default() };
        if ike == "auto" && !opn {
            t.flag("verify", "IKEv1 et IKEv2 étaient acceptés : seul IKEv2 est écrit. Vérifier que l'autre côté le parle.");
        }
        self.sortie_ike(&mut t, p.t("interface"));
        self.correspondant(&mut t, p.t("remote-gateway"));
        match p.t("protocol") {
            "inet6" => t.refuse("tunnel monté en IPv6, non repris"),
            "both" | "inet46" => t.flag("info", "Tunnel permis en IPv4 et IPv6 : seul IPv4 est repris."),
            _ => {}
        }
        match p.t("authentication_method") {
            "pre_shared_key" => {}
            "cert" | "rsasig" | "pkcs11" => t.certificat = true,
            "pubkey" => t.refuse("authentification par clé publique seule, sans certificat : FortiGate ne la connaît pas"),
            m => t.refuse(if m.is_empty() { "méthode d'authentification absente de la sauvegarde".to_string() } else { format!("authentification « {} » non reprise", dit(m)) }),
        }

        // Identités
        let ici = self.adresse_locale(&t).map(n2ip);
        t.id_local = match (p.t("myid_type"), ici) {
            ("myaddress" | "", Some(a)) => a,
            ("myaddress" | "", None) => {
                t.flag("info", "L'identité locale était l'adresse de l'interface, non fixe : non écrite, FortiGate présente la sienne.");
                String::new()
            }
            (g, _) => identite(&mut t, g, p.t("myid_data"), true),
        };
        t.id_distant = match (p.t("peerid_type"), t.passerelle) {
            ("peeraddress", Some(a)) => n2ip(a),
            ("peeraddress", None) => {
                t.flag("verify", "L'identité attendue était l'adresse du correspondant, connue par son nom DNS : elle n'est pas contrôlée par FortiGate. Donner une identité fixe des deux côtés.");
                String::new()
            }
            ("", _) => String::new(),
            (g, _) => identite(&mut t, g, p.t("peerid_data"), false),
        };

        // Phase 1
        let mut props = vec![];
        // OPNsense et les anciennes versions de pfSense posent les algorithmes dans la phase 1 elle-même.
        let item = Some(p.chemin("encryption/item")).filter(|l| !l.is_empty()).unwrap_or(vec![p]);
        for n in item {
            let Some(e) = n.enfant("encryption-algorithm") else { continue };
            for h in n.t("hash-algorithm").split(',').map(hachage).filter(|h| !h.is_empty()) {
                let choisi = p.t("prfselect_enable") == "yes" && !n.t("prf-algorithm").is_empty();
                let prf = if choisi { hachage(n.t("prf-algorithm")) } else { h.clone() };
                for dh in n.t("dhgroup").split(',').filter_map(num) {
                    for enc in chiffrement(e.t("name"), e.t("keylen")) {
                        props.push(PropIke { auth: if aead(&enc) { String::new() } else { h.clone() }, enc, prf: prf.clone(), dh });
                    }
                }
            }
        }
        for q in props {
            if !t.props.contains(&q) {
                t.props.push(q);
            }
        }
        let n = |k: &str| num(p.t(k)).filter(|v| *v > 0);
        t.vie = match n("lifetime") {
            Some(v) => v,
            None => {
                let v = n("rekey_time").max(n("reauth_time")).unwrap_or(14_400);
                // Les 10 % de marge de ipsec_get_life_time.
                let v = if opn { avec_marge(v) } else { v.saturating_mul(10) / 9 };
                t.flag("verify", format!("Phase 1 : durée de vie non donnée, {v} s écrites d'après le renouvellement de la source. À comparer avec l'autre côté."));
                v
            }
        };
        t.reauth = if opn { !p.a("reauth_enable") && !p.a("rekey_enable") && n("lifetime").is_some() && n("margintime").is_some() } else { n("reauth_time").is_some() };
        if opn && p.a("rekey_enable") {
            t.flag("verify", "Renouvellement des clés désactivé à l'origine : FortiGate les renouvelle à la fin de la durée de vie.");
        }
        Self::surveillance(&mut t, n("dpd_delay"), n("dpd_maxfail"));
        let demarre = match p.t(if opn { "auto" } else { "startaction" }) {
            "add" => "none",
            "" if opn && self.un("ipsec").is_some_and(|i| self.vrai(i, "auto_routes_disable")) => "start",
            m => m,
        };
        let permanent = Self::demarrage(&mut t, demarre);
        if p.a("ikeport") || p.a("nattport") {
            t.flag("manual", "Port IKE ou NAT-T particulier chez le correspondant : FortiGate n'a qu'un réglage pour tout l'équipement (« config system settings », « ike-port »).");
        }
        if self.vrai(p, "rightallowany") {
            t.flag("manual", "Le correspondant pouvait se présenter depuis n'importe quelle adresse : FortiGate n'acceptera que celle qui est écrite.");
        }
        if p.a("sha256_96") {
            t.refuse("SHA-256 tronqué à 96 bits, sans équivalent");
        }
        let mut sans: Vec<&str> = [("closeaction", "action à la fermeture"), ("tfc_enable", "bourrage TFC"), ("inactivity_timeout", "délai d'inactivité"), ("keyingtries", "nombre d'essais"), ("unique", "unicité des sessions")].into_iter().filter(|(k, _)| p.a(k) && !["", "none"].contains(&p.t(k)) || *k == "tfc_enable" && p.a(k)).map(|x| x.1).collect();
        if p.t("mobike") == "on" {
            sans.push("MOBIKE");
        }

        // Phase 2
        let siennes: Vec<&Noeud> = x.chemin("ipsec/phase2").into_iter().filter(|e| e.t("ikeid") == p.t("ikeid") && !e.a("mobile")).collect();
        let separe = t.ike == 1 || p.a("splitconn") || p.a("tunnel_isolation");
        let mut vti: Vec<(&Noeud, bool)> = vec![];
        let mut muettes: Vec<String> = vec![];
        for e in &siennes {
            let on = !self.vrai(e, "disabled");
            let com = [clean(e.t("descr")), format!("n° {}", dit(e.t("reqid")))].into_iter().find(|c| !c.is_empty()).unwrap();
            let quoi = format!("Phase 2 « {com} »");
            match e.t("mode") {
                "tunnel6" => {
                    t.ampute |= on;
                    self.v6.push(format!("phase 2 IPv6 de « {} »", dit(&t.nom)));
                    continue;
                }
                "transport" => {
                    if on {
                        t.ampute = true;
                        t.flag("manual", format!("{quoi} en mode transport (souvent pour GRE ou L2TP) : non reprise."));
                    }
                    continue;
                }
                "vti" | "route-based" => vti.push((e, on)),
                "tunnel" => {}
                _ if !on => {
                    muettes.push(com);
                    continue;
                }
                m => t.refuse(format!("phase 2 de mode « {} » inconnu", dit(m))),
            }
            let route = ["vti", "route-based"].contains(&e.t("mode"));
            if !on && !route && (self.cote_p2(e.enfant("localid")).is_none() || self.cote_p2(e.enfant("remoteid")).is_none()) {
                muettes.push(com);
                continue;
            }
            let mut l = Lien { nom: com, on, antirejeu: true, permanent, ..Default::default() };
            if route {
                (l.local, l.distant) = (vec![TOUT], vec![]);
                l.permanent |= p.t("startaction") != "none" && demarre != "none";
            } else {
                match self.cote_p2(e.enfant("localid")) {
                    Some(v) => l.local = vec![v],
                    // « tout » en local : aucun flux vers le distant ne doit partir en clair.
                    None => {
                        l.local = vec![TOUT];
                        t.refuse(format!("{} : réseau local illisible ou sans adresse fixe", minuscule(&quoi)));
                    }
                }
                l.distant.extend(self.cote_p2(e.enfant("remoteid")));
                if l.distant.is_empty() {
                    t.refuse(format!("{} : réseau distant illisible", minuscule(&quoi)));
                }
            }
            let nat = e.enfant("natlocalid").filter(|n| !["", "none"].contains(&n.t("type")));
            if on && (nat.is_some() || !e.t("spd").is_empty()) {
                let (vrai, vu) = (l.local.first().map_or(String::new(), |v| nom_plage(*v)), nat.and_then(|n| self.cote_p2(Some(n))).map_or(dit(e.t("spd")), nom_plage));
                t.refuse(format!("{} : NAT dans le tunnel ({vrai} présenté comme {vu}), non repris. À refaire avec un pool d'adresses et une politique avec NAT", minuscule(&quoi)));
            }
            match e.t("protocol") {
                "esp" => {}
                "ah" if on => t.refuse(format!("{} en AH, sans chiffrement : FortiGate n'écrit que de l'ESP", minuscule(&quoi))),
                _ if on => t.refuse(format!("{} sans protocole lisible", minuscule(&quoi))),
                _ => {}
            }
            // pfSense propose d'abord les chiffrements authentifiés, en ordre inverse.
            let algos: Vec<(&str, &str)> = e.enfants.iter().filter(|n| n.nom == "encryption-algorithm-option").map(|n| (n.t("name"), n.t("keylen"))).collect();
            let (mut a, b): (Vec<_>, Vec<_>) = algos.into_iter().partition(|x| !opn && x.0.contains("gcm"));
            a.reverse();
            let h: Vec<String> = e.enfants.iter().filter(|n| n.nom == "hash-algorithm-option").map(|n| hachage(&n.texte)).filter(|h| !h.is_empty()).collect();
            for enc in a.into_iter().chain(b).flat_map(|(n, k)| chiffrement(n, k)) {
                let l2: Vec<(String, String)> = if aead(&enc) || h.is_empty() { vec![(enc, String::new())] } else { h.iter().map(|h| (enc.clone(), h.clone())).collect() };
                l.props.extend(l2.into_iter().filter(|q| !l.props.contains(q)).collect::<Vec<_>>());
            }
            l.pfs = e.t("pfsgroup").split(',').filter_map(num).filter(|g| *g > 0).collect();
            l.vie = num(e.t("lifetime")).filter(|v| *v > 0).unwrap_or_else(|| {
                if on {
                    t.flag("verify", format!("{quoi} : durée de vie non donnée, 3960 s écrites (défaut de strongSwan). À comparer avec l'autre côté."));
                }
                3960
            });
            if on && (!e.t("pinghost").is_empty() || !matches!(e.t("keepalive"), "" | "disabled" | "0")) {
                l.permanent = true;
                t.flag("info", "Un ping gardait le tunnel ouvert : il est écrit en ouverture permanente (auto-negotiate).");
            }
            t.liens.push(l);
        }
        let inconnus = uniq([p].into_iter().chain(siennes.iter().copied().filter(|e| !self.vrai(e, "disabled"))).flat_map(|n| non_lus(n.enfants.iter().filter(|e| e.enfants.is_empty()).map(|e| (&e.nom, e.texte.clone())), LUS)).collect::<Vec<_>>());
        if !inconnus.is_empty() {
            t.flag("manual", format!("Réglages non compris : {}. Comparer avec l'original avant d'activer le tunnel.", premiers(&inconnus, 8)));
        }
        if !sans.is_empty() {
            t.flag("info", format!("Réglages sans équivalent direct, non repris : {}.", sans.join(", ")));
        }
        if !separe {
            Self::croises(&mut t);
        }

        Self::ecartees(&mut t, &muettes);

        // Tunnel routé. Les phases 2 désactivées de l'autre sorte sont écartées : elles ne portaient rien.
        let route = |l: &Lien| l.local == [TOUT] && l.distant.is_empty();
        let (par_route, par_pol) = (vti.iter().any(|v| v.1), t.liens.iter().any(|l| l.on && !route(l)));
        if !vti.is_empty() && par_route != par_pol {
            let hors: Vec<String> = t.liens.iter().filter(|l| route(l) != par_route).map(|l| l.nom.clone()).collect();
            t.liens.retain(|l| route(l) == par_route);
            if par_pol {
                vti.clear();
            }
            Self::ecartees(&mut t, &hors);
        }
        let actives: Vec<&Noeud> = vti.iter().filter(|v| v.1).map(|v| v.0).collect();
        let Some(&v) = actives.first().or(vti.first().map(|v| &v.0)) else { return Lu { t, carte: None } };
        if par_route && par_pol {
            t.refuse("phases 2 routées et par politique dans le même tunnel : à séparer");
        }
        let adr = |k: &str, id: &str| if opn { cidr(v.t(k)) } else { v.enfant(id).and_then(|n| cidr(&format!("{}/{}", n.t("address"), if n.t("type") == "network" { n.t("netbits") } else { "30" }))) };
        let (ici, la) = (adr("tunnel_local", "localid"), adr("tunnel_remote", "remoteid"));
        t.routee = Some(Routee { adresse: ici.zip(la).map(|(a, b)| (a.0, b.0, if opn { 32 } else { a.1 })), negocie: vec![TOUT] });
        if actives.len() > 1 {
            t.flag(if separe { "manual" } else { "verify" }, if separe {
                "Plusieurs phases 2 routées, chacune avec son interface : seule la première est reprise, un tunnel FortiGate n'a qu'une interface."
            } else {
                "Plusieurs adresses sur l'interface du tunnel : seule la première est écrite."
            });
        }
        let garde = t.liens.iter().position(|l| l.on).unwrap_or(0);
        if t.refus.iter().all(|r| !r.contains("même tunnel")) {
            t.liens = vec![t.liens.swap_remove(garde)];
        }
        let ids = || siennes.iter().filter(|e| !self.vrai(e, "disabled")).map(|e| e.t("reqid"));
        let reqid = if separe { Some(v.t("reqid")) } else if opn { ids().filter_map(num).min().map(|_| ids().min_by_key(|r| num(r).unwrap_or(i64::MAX)).unwrap()) } else { siennes.first().map(|e| e.t("reqid")) };
        // Avant la version 2.5, pfSense nommait l'interface d'après le tunnel : ipsec1000.
        let noms = [reqid.filter(|r| !r.is_empty()).map(|r| format!("ipsec{r}")), num(p.t("ikeid")).map(|k| format!("ipsec{}", k * 1000))];
        let carte = noms.iter().flatten().find(|c| self.cartes.contains_key(*c)).or(noms[0].as_ref()).cloned();
        Lu { t, carte: Some(carte.unwrap_or_default()) }
    }
    /// Phases 2 désactivées et non écrites.
    fn ecartees(t: &mut Tunnel, l: &[String]) {
        if !l.is_empty() {
            t.flag("info", format!("Phases 2 désactivées, non reprises : {}.", premiers(&l.iter().map(|n| dit(n)).collect::<Vec<_>>(), 6)));
        }
    }
    fn cote_p2(&self, n: Option<&Noeud>) -> Option<Iv> {
        let n = n?;
        match n.t("type") {
            "address" => ip2n(n.t("address")).map(|a| (a, a)),
            "network" => plage(&format!("{}/{}", n.t("address"), n.t("netbits"))),
            "none" | "mobile" => Some(TOUT),
            "" => None,
            k => self.noms.get(&k.to_lowercase()).and_then(|i| self.ir.ifaces.get(i)).and_then(|i| i.ip).map(|(a, l)| (net_start(a, l), net_start(a, l) + taille(l) - 1)),
        }
    }
    /// Une seule phase 2 portait tous les réseaux : les couples croisés passaient aussi.
    fn croises(t: &mut Tunnel) {
        let l: Vec<&Lien> = t.liens.iter().filter(|l| l.on && !l.distant.is_empty()).collect();
        if l.iter().any(|a| l.iter().any(|b| a.local != b.local && a.distant != b.distant)) {
            t.flag("verify", "Les phases 2 étaient fusionnées : chaque réseau local pouvait joindre chaque réseau distant. Seuls les couples configurés sont écrits, ajouter les autres s'ils servent.");
        }
    }

    /* ---------- OPNsense/Swanctl ---------- */

    fn swanctl(&mut self, c: &'a Noeud, nom: String, distants: &[&'a Noeud]) -> Lu {
        let x = self.x;
        let mut t = Tunnel { comment: nom.clone(), nom, arret: c.a("enabled") && !self.vrai(c, "enabled"), ike: if c.t("version") == "1" { 1 } else { 2 }, agressif: self.vrai(c, "aggressive"), natt_force: self.vrai(c, "encap"), ..Default::default() };
        if matches!(c.t("version"), "" | "0") {
            t.flag("verify", "IKEv1 et IKEv2 étaient acceptés : seul IKEv2 est écrit. Vérifier que l'autre côté le parle.");
        }
        let liste = |s: &str| -> Vec<String> { s.split(',').map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).collect() };
        let (ici, la) = (liste(c.t("local_addrs")), liste(c.t("remote_addrs")));
        match ici.as_slice() {
            [] => match self.externes.as_slice() {
                [w] => {
                    t.ifc = w.clone();
                    t.flag("verify", format!("Aucune adresse locale dans la conf lue : tunnel posé sur {w}, la seule interface avec une passerelle."));
                }
                _ => t.refuse("aucune adresse locale dans la conf lue, et plusieurs sorties possibles"),
            },
            [a] if ip2n(a).is_some() => self.sortie_ike(&mut t, a),
            _ => t.refuse("adresse locale en IPv6, multiple ou par nom : non reprise"),
        }
        match la.as_slice() {
            [] => {}
            [a] if a.contains('/') => t.refuse("correspondant désigné par un réseau entier, sans adresse fixe"),
            [a] => self.correspondant(&mut t, a),
            _ => t.refuse("plusieurs adresses de correspondant : FortiGate n'en a qu'une par tunnel"),
        }
        let locaux = self.siens("locals/local", c);
        match (locaux.as_slice(), distants) {
            ([l], [r]) => {
                match (l.t("auth"), r.t("auth")) {
                    ("psk", "psk") => {}
                    ("pubkey", "pubkey") if !l.t("certs").is_empty() && l.t("pubkeys").is_empty() && r.t("pubkeys").is_empty() => t.certificat = true,
                    ("pubkey", "pubkey") => t.refuse("authentification par clé publique seule, sans certificat : FortiGate ne la connaît pas"),
                    (a, b) => t.refuse(format!("authentification « {} » et « {} » non reprise", dit(a), dit(b))),
                }
                if !l.t("id").is_empty() {
                    t.id_local = identite(&mut t, "auto", l.t("id"), true);
                } else if t.certificat {
                    t.flag("manual", "Identité locale tirée du certificat : la saisir à la main.");
                } else {
                    t.id_local = self.adresse_locale(&t).map_or(String::new(), n2ip);
                }
                if !r.t("id").is_empty() {
                    t.id_distant = identite(&mut t, "auto", r.t("id"), false);
                }
            }
            ([], _) | (_, []) => t.refuse("authentification locale ou distante absente de la conf lue"),
            _ => t.refuse("authentification en plusieurs tours, sans équivalent"),
        }

        let mut perdues = vec![];
        for s in liste(c.t("proposals")) {
            match proposition(&s) {
                Some((enc, auth, prf, dh)) if !dh.is_empty() => t.props.extend(dh.into_iter().map(|dh| PropIke { enc: enc.clone(), auth: auth.clone(), prf: prf.clone(), dh })),
                _ => perdues.push(dit(&s)),
            }
        }
        Self::non_lisibles(&mut t, "phase 1", &perdues, c.t("proposals"));
        let n = |e: &Noeud, k: &str| num(e.t(k));
        // IKEv2 : 4 heures, le défaut de strongSwan, si rien n'est donné.
        let base = n(c, "rekey_time").max(n(c, "reauth_time")).filter(|v| *v > 0);
        t.vie = base.map_or(15_840, |b| n(c, "over_time").map_or(avec_marge(b), |o| b.saturating_add(o)));
        if base.is_none() {
            t.flag("verify", "Phase 1 : durée de vie non donnée, 15840 s écrites (défaut de strongSwan). À comparer avec l'autre côté.");
        }
        t.reauth = n(c, "reauth_time").is_some_and(|v| v > 0);
        let delai = n(c, "dpd_delay").filter(|d| *d > 0);
        // Sans délai total, strongSwan garde ses propres essais : trois, comme le défaut de FortiGate.
        Self::surveillance(&mut t, delai, delai.map(|d| n(c, "dpd_timeout").filter(|v| *v > 0).map_or(3, |v| (v / d).max(1))));
        if !c.t("local_port").is_empty() || !c.t("remote_port").is_empty() {
            t.flag("verify", "Port 4500 imposé dès le premier échange : FortiGate commence sur le port 500, à laisser ouvert entre les deux.");
        }
        let sans: Vec<&str> = [("mobike", "MOBIKE"), ("unique", "unicité des sessions"), ("keyingtries", "nombre d'essais"), ("send_cert", "envoi du certificat")].into_iter().filter(|(k, _)| !matches!(c.t(k), "" | "0" | "no" | "ifasked")).map(|x| x.1).collect();
        if !sans.is_empty() {
            t.flag("info", format!("Réglages sans équivalent direct, non repris : {}.", sans.join(", ")));
        }

        // Phases 2
        let enfants: Vec<&Noeud> = x.chemin("opnsense/swanctl/children/child").into_iter().filter(|e| e.t("connection") == c.uuid).collect();
        let vtis: Vec<&Noeud> = x.chemin("opnsense/swanctl/vtis/vti").into_iter().filter(|v| !v.a("enabled") || self.vrai(v, "enabled")).collect();
        let (mut routes, mut muettes) = (vec![], vec![]);
        for e in &enfants {
            let on = !e.a("enabled") || self.vrai(e, "enabled");
            let com = [clean(e.t("description")), "sans nom".into()].into_iter().find(|c| !c.is_empty()).unwrap();
            let quoi = format!("phase 2 « {com} »");
            match e.t("mode") {
                "transport" | "pass" | "drop" => {
                    if on {
                        t.ampute = true;
                        t.flag("manual", format!("Phase 2 « {com} » de mode « {} » : non reprise.", e.t("mode")));
                    }
                    continue;
                }
                _ => {}
            }
            let vti = vtis.iter().find(|v| !e.t("reqid").is_empty() && v.t("reqid") == e.t("reqid")).copied();
            let cotes = |k: &str| -> Option<Vec<Iv>> { liste(e.t(k)).iter().filter(|s| !est_v6(s)).map(|s| plage(s)).collect() };
            let six = liste(e.t("local_ts")).iter().chain(&liste(e.t("remote_ts"))).any(|s| est_v6(s));
            if six && on {
                self.v6.push(format!("phase 2 « {} »", dit(&com)));
            }
            let mut l = Lien { nom: com.clone(), on, antirejeu: e.t("replay_window") != "0", ..Default::default() };
            (l.local, l.distant) = (cotes("local_ts").unwrap_or_default(), cotes("remote_ts").unwrap_or_default());
            if !on && (l.local.is_empty() || l.distant.is_empty()) {
                muettes.push(com);
                continue;
            }
            l.permanent = on && Self::demarrage(&mut t, if e.t("start_action").is_empty() { "trap" } else { e.t("start_action") });
            if l.local.is_empty() {
                l.local = vec![TOUT];
                t.refuse(format!("{quoi} : réseau local vide, en IPv6 ou illisible"));
            }
            if l.distant.is_empty() {
                t.refuse(format!("{quoi} : réseau distant vide, en IPv6 ou illisible"));
            }
            if let Some(v) = vti.filter(|_| on) {
                routes.push((v, t.liens.len()));
            } else if on && e.a("policies") && !self.vrai(e, "policies") {
                t.refuse(format!("{quoi} : sans politique installée ni interface de tunnel, son usage n'est pas compris"));
            }
            let nat = x.chemin("opnsense/swanctl/spds/spd").into_iter().any(|s| (!s.a("enabled") || self.vrai(s, "enabled")) && (s.t("connection_child") == e.uuid && !e.uuid.is_empty() || !s.t("reqid").is_empty() && s.t("reqid") == e.t("reqid")));
            if nat && on {
                t.refuse(format!("{quoi} : NAT dans le tunnel (Security Policy Database), non repris. À refaire avec un pool d'adresses et une politique avec NAT"));
            }
            if on && self.vrai(e, "sha256_96") {
                t.refuse("SHA-256 tronqué à 96 bits, sans équivalent");
            }
            let (mut lues, mut perdues) = (vec![], vec![]);
            for s in liste(e.t("esp_proposals")) {
                match proposition(&s) {
                    Some((enc, auth, _, dh)) => lues.extend(if dh.is_empty() { vec![((enc, auth), 0)] } else { dh.into_iter().map(|g| ((enc.clone(), auth.clone()), g)).collect::<Vec<_>>() }),
                    None => perdues.push(dit(&s)),
                }
            }
            if on {
                Self::non_lisibles(&mut t, &quoi, &perdues, e.t("esp_proposals"));
            }
            // Avec et sans PFS mélangés : on garde le plus fort.
            if lues.iter().any(|q| q.1 > 0) && lues.iter().any(|q| q.1 == 0) {
                lues.retain(|q| q.1 > 0);
                t.flag("verify", format!("Phase 2 « {com} » : des propositions sans PFS étaient acceptées, seules celles avec PFS sont écrites."));
            }
            let (algos, pfs) = crate::vpn::produit(&lues);
            if lues.iter().any(|q| !algos.contains(&q.0) || !pfs.contains(&q.1)) {
                t.flag("verify", format!("Phase 2 « {com} » : certains couples d'algorithme et de groupe PFS ne sont pas repris. Vérifier que l'autre côté accepte ceux qui sont écrits."));
            }
            (l.props, l.pfs) = (algos, pfs.into_iter().filter(|g| *g > 0).collect());
            l.vie = avec_marge(num(e.t("rekey_time")).unwrap_or(3600));
            let inconnus = non_lus(e.enfants.iter().map(|k| (&k.nom, k.texte.clone())), &["enabled", "connection", "reqid", "esp_proposals", "sha256_96", "start_action", "close_action", "dpd_action", "mode", "policies", "local_ts", "remote_ts", "rekey_time", "replay_window", "description"]);
            if on && !inconnus.is_empty() {
                t.flag("manual", format!("Réglages non compris : {}. Comparer avec l'original avant d'activer le tunnel.", premiers(&inconnus, 8)));
            }
            t.liens.push(l);
        }
        Self::ecartees(&mut t, &muettes);
        let inconnus = non_lus(c.enfants.iter().map(|k| (&k.nom, k.texte.clone())), &[
            "enabled", "proposals", "unique", "aggressive", "version", "mobike", "local_addrs", "local_port", "remote_addrs", "remote_port", "encap", "reauth_time", "rekey_time", "over_time", "dpd_delay", "dpd_timeout", "pools", "send_certreq", "send_cert", "keyingtries", "description",
        ]);
        if !inconnus.is_empty() {
            t.flag("manual", format!("Réglages non compris : {}. Comparer avec l'original avant d'activer le tunnel.", premiers(&inconnus, 8)));
        }
        let Some(&(v, k)) = routes.first() else { return Lu { t, carte: None } };
        if t.liens.iter().filter(|l| l.on).count() > 1 {
            t.refuse("une phase 2 routée à côté d'autres phases 2 : à séparer");
            // Le « tout » d'une phase 2 routée cacherait les réseaux des autres, qui doivent rester bloqués.
            let cachent = |k: usize, l: &Lien| !l.on || l.distant == [TOUT] && routes.iter().any(|r| r.1 == k);
            if t.liens.iter().enumerate().any(|(k, l)| !cachent(k, l)) {
                t.liens = std::mem::take(&mut t.liens).into_iter().enumerate().filter(|(k, l)| !cachent(*k, l)).map(|x| x.1).collect();
            }
            return Lu { t, carte: Some(format!("ipsec{}", v.t("reqid"))) };
        }
        let l = t.liens.swap_remove(k);
        t.routee = Some(Routee { adresse: ip2n(v.t("tunnel_local")).zip(ip2n(v.t("tunnel_remote"))).map(|(a, b)| (a, b, 32)), negocie: l.distant.clone() });
        t.liens = vec![Lien { distant: vec![], ..l }];
        if !v.t("tunnel_local2").is_empty() {
            t.flag("verify", "Plusieurs adresses sur l'interface du tunnel : seule la première est écrite.");
        }
        Lu { t, carte: Some(format!("ipsec{}", v.t("reqid"))) }
    }
    /// « default » laisse le choix à strongSwan : la sauvegarde ne dit pas quels algorithmes servent.
    fn non_lisibles(t: &mut Tunnel, quoi: &str, perdues: &[String], texte: &str) {
        let vide = texte.trim().is_empty();
        if vide || perdues.len() == texte.split(',').filter(|s| !s.trim().is_empty()).count() {
            t.refuse(if vide || perdues.iter().all(|p| p == "default") {
                format!("{quoi} : algorithmes laissés au choix de strongSwan (« default »), la sauvegarde ne les donne pas. Les choisir dans OPNsense, puis refaire la sauvegarde")
            } else {
                format!("{quoi} : aucune proposition n'a d'équivalent ({})", premiers(perdues, 4))
            });
        } else if !perdues.is_empty() {
            t.flag("verify", format!("Propositions non reprises ({quoi}) : {}. Vérifier que l'autre côté accepte une des propositions gardées.", premiers(perdues, 6)));
        }
    }

    /* ---------- tunnels routés ---------- */

    /// Donne au tunnel l'interface posée sur sa carte, et les réseaux que les routes lues lui envoient.
    fn router(&mut self, t: &mut Tunnel, carte: &str) {
        let adresse = t.routee.as_ref().and_then(|r| r.adresse);
        if t.routee.is_some() && adresse.is_none() {
            t.flag("verify", "Adresses de l'interface du tunnel absentes ou en IPv6 : non écrites.");
        }
        // Refusé parce qu'une phase 2 routée en côtoie d'autres : ses routes restent, `tunnels` les bloquera.
        let repris = t.routee.is_some();
        // L'autre bout du tunnel est toujours joint par lui.
        let mut nets: Vec<Iv> = adresse.map(|a| (a.1, a.1)).into_iter().collect();
        if let Some(n) = self.cartes.get(carte).cloned() {
            t.nom = n.clone();
            if self.noms.iter().any(|(k, v)| *v == n && self.eteintes.contains(k)) {
                t.arret = true;
            }
            self.externes.retain(|e| *e != n);
            self.vti.insert(n.clone());
            if let Some(i) = self.ir.ifaces.get_mut(&n) {
                // Le genre est posé par `ajouter_tunnel`, qui garderait sinon deux interfaces du même nom.
                (i.genre, i.ip, i.wan, i.dhcp) = (TypeIf::Inconnu, None, false, false);
            }
            if !t.arret && t.liens.iter().any(|l| l.on) {
                let mut defaut = false;
                self.ir.routes.retain_mut(|r| {
                    if r.ifc != n || r.blackhole || !repris && r.len > 0 {
                        return true;
                    }
                    r.gw = None;
                    if r.on {
                        nets.push((r.net, r.net + taille(r.len) - 1));
                    }
                    defaut |= r.on && r.len == 0;
                    !r.on || r.len == 0
                });
                if defaut {
                    t.flag("manual", "La route par défaut passe par ce tunnel : vérifier qu'une route précise mène au correspondant avant de l'activer.");
                }
            }
        }
        let appris = self.dynamique();
        if !repris {
            if appris && t.actif() {
                self.inconnus(t, APPRIS);
            }
            return;
        }
        if nets.is_empty() {
            t.refuse("aucune route lue ne passe par ce tunnel routé, et ses adresses manquent");
        }
        for l in t.liens.iter_mut().filter(|l| l.distant.is_empty()) {
            l.distant = nets.clone();
        }
        if !t.actif() {
            return;
        }
        let seul = nets.len() == usize::from(adresse.is_some());
        if seul && !appris && self.vise_par_regle(&t.nom) {
            t.flag("verify", "Aucune route statique ne passe par ce tunnel, seulement des règles avec sa passerelle : routage par politique à recréer.");
        } else if seul || appris {
            self.inconnus(t, if appris { APPRIS } else { "aucune route statique ni règle avec passerelle ne mène à ce tunnel" });
        }
    }
    /// Réseaux qu'aucune route ne peut bloquer, faute de les connaître.
    fn inconnus(&mut self, t: &mut Tunnel, cause: &str) {
        t.flag("manual", format!("Réseaux distants inconnus : {cause}. Ajouter les routes de ces réseaux avant d'activer le tunnel."));
        self.ir.point("manual", format!("VPN {}", t.nom), format!("{RISQUE}réseaux inconnus derrière ce tunnel : {cause}. Leur trafic suivrait la route par défaut et partirait en clair. Relever ces réseaux sur l'équipement d'origine, puis ajouter leurs routes par le tunnel et une route « blackhole » de secours."));
    }
    /// Interface d'un tunnel routé, repris ou non.
    pub(super) fn est_vti(&self, n: &str) -> bool {
        self.vti.contains(n) || self.ir.ifaces.get(n).is_some_and(|i| matches!(&i.genre, TypeIf::Autre(t) if t.starts_with("Tunnel IPsec")))
    }

    /* ---------- règles de l'interface IPsec ---------- */

    /// Tunnels visés par une règle d'enc0, d'après les réseaux qu'ils portent. Un blocage vaut pour tous.
    pub(super) fn tunnels_vises(&self, r: &Regle, entre: bool, sort: bool) -> Vec<String> {
        let z = Resolveur::new(&self.ir);
        let (s, d) = (z.cote(&r.src, r.src_neg), z.cote(&r.dst, r.dst_neg));
        let touche = |c: &Cote, l: &[Iv]| c.missing || !c.op.is_empty() || !inter(&c.iv, l).is_empty();
        let vise = |t: &&Tunnel| !r.pass || t.liens.iter().any(|l| {
            let loin = l.portes();
            entre && touche(&s, &loin) && touche(&d, &l.local) || sort && touche(&d, &loin) && touche(&s, &l.local)
        });
        self.ir.tunnels.iter().filter(vise).map(|t| t.nom.clone()).collect()
    }
}
/// « Phase 2 … » au milieu d'une phrase.
fn minuscule(s: &str) -> String {
    s.replacen("Phase", "phase", 1)
}

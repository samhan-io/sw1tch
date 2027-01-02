//! Lecture d'un `running-config.xml` de Palo Alto (PAN-OS).
//!
//! PAN-OS filtre sur les adresses et les ports d'ORIGINE, mais avec la zone de destination d'APRÈS NAT.
//! Le modèle raisonne avant NAT, interfaces comprises. Chaque redirection forme donc une classe de flux à
//! part, décidée en tête : les règles qui l'atteignent y sont réécrites vers l'adresse publiée, dans leur ordre,
//! puis les règles par défaut la ferment. Le reste des règles suit tel quel.
//!
//! App-ID, utilisateur, catégorie d'URL, HIP et planning n'ont pas de place dans le modèle : une autorisation
//! reste active sans eux et le rapport le dit, un blocage n'est jamais élargi.
//!
//! Aucun mot de passe, empreinte, clé ou certificat n'est lu : seuls les champs nommés ici sont consultés.

use crate::lit_panos_vpn;
use crate::lit_pf::{commun, dit, est_v6, nom_objet, nom_plage, plage, refus};
use crate::modele::*;
use crate::outils::*;
use crate::six::lit_panos::{attrape_v4, APPLIS_V4, APPLIS_V6};
use crate::six::lit_pf::{cite6, joindre, plage6, services_icmp6};
use crate::six::{Addr6, Etat6, Genre6, Ir6};
use crate::xml::{self, Noeud};
use std::collections::{HashMap, HashSet};

pub const NOM: &str = "Palo Alto";

/// Ports par défaut des applications les plus courantes. Les autres ne sont pas devinées.
/// web-browsing et ssl : pages « application-default » et « policy objects » de l'éditeur ; les autres : leur port normalisé.
const APPLIS: [(&str, &[(i64, i64)]); 6] = [
    ("web-browsing", &[(6, 80)]), ("ssl", &[(6, 443)]), ("dns", &[(17, 53), (6, 53)]), ("ssh", &[(6, 22)]), ("ntp", &[(17, 123)]), ("ping", &[(1, 8)]),
];
/// Services fournis par PAN-OS, absents de la conf.
const SERVICES: [(&str, &[i64]); 2] = [("service-http", &[80, 8080]), ("service-https", &[443])];

/// Champs d'une règle qui ne limitent pas le trafic, ou traités à part. Tout autre champ rempli est un critère perdu.
const CONNUS: [&str; 24] = [
    "from", "to", "source", "destination", "negate-source", "negate-destination", "application", "service", "action", "rule-type", "disabled", "description", "tag", "group-tag", "log-start", "log-end", "log-setting",
    "profile-setting", "icmp-unreachable", "option", "qos", "uuid", "target", "schedule",
];
/// Critères d'une règle que rien ne traduit : nom du champ et valeurs.
pub(crate) fn criteres_perdus(e: &Noeud) -> Vec<(String, Vec<String>)> {
    fn valeurs(n: &Noeud, o: &mut Vec<String>) {
        if n.nom == "entry" && !n.cle.is_empty() {
            o.push(n.cle.clone());
        }
        if !n.texte.trim().is_empty() {
            o.push(n.texte.trim().into());
        }
        n.enfants.iter().for_each(|x| valeurs(x, o));
    }
    let mut perdus = vec![];
    for c in &e.enfants {
        let mut l = vec![];
        if c.nom == "target" {
            // « negate » seul ne vise personne.
            c.enfants.iter().filter(|x| x.nom != "negate").for_each(|x| valeurs(x, &mut l));
        } else if c.nom == "schedule" || !CONNUS.contains(&c.nom.as_str()) {
            valeurs(c, &mut l);
        }
        if !l.is_empty() && (c.nom == "schedule" || !l.iter().any(|v| v == "any")) {
            perdus.push((c.nom.clone(), l));
        }
    }
    perdus
}
/// Groupes qui se contiennent eux-mêmes, directement ou non, et ceux qui en dépendent.
fn cycliques(l: &[(String, Vec<String>, String)]) -> HashSet<String> {
    let rang: HashMap<&str, usize> = l.iter().enumerate().map(|(k, g)| (g.0.as_str(), k)).collect();
    let (mut attend, mut parents) = (vec![0; l.len()], vec![vec![]; l.len()]);
    for (k, g) in l.iter().enumerate() {
        for m in g.1.iter().filter_map(|m| rang.get(m.as_str())) {
            attend[k] += 1;
            parents[*m].push(k);
        }
    }
    let mut pile: Vec<usize> = (0..l.len()).filter(|k| attend[*k] == 0).collect();
    while let Some(k) = pile.pop() {
        for &p in &parents[k] {
            attend[p] -= 1;
            if attend[p] == 0 {
                pile.push(p);
            }
        }
    }
    l.iter().zip(&attend).filter(|(_, a)| **a > 0).map(|(g, _)| g.0.clone()).collect()
}
/// Au-delà, une règle n'est plus découpée.
const PARTS: usize = 8;
enum Champ {
    Entier,
    Noms(Vec<String>),
    Iv(Vec<Iv>),
}
/// Part commune d'un champ. `Err` : indécidable ; `Ok(None)` : rien en commun.
fn part(rs: &Cote, neg: bool, ns: &Cote, noms: &[String]) -> Result<Option<Champ>, ()> {
    if ns.all {
        return Ok(Some(Champ::Entier));
    }
    if rs.missing || ns.missing || !ns.op.is_empty() || (neg && !rs.op.is_empty()) {
        return Err(());
    }
    let commun = crate::vpn::inter(&rs.iv, &ns.iv);
    Ok(if rs.op.is_empty() && covers(ns, rs) {
        Some(Champ::Entier)
    } else if commun.is_empty() {
        None
    } else if commun == merge(&ns.iv) {
        Some(Champ::Noms(noms.to_vec()))
    } else if commun.len() <= PARTS {
        Some(Champ::Iv(commun))
    } else {
        return Err(());
    })
}
pub(crate) const CYCLE: &str = "groupe qui se contient lui-même";

/* ---------- reconnaissance ---------- */

/// Vrai pour un export en commandes `set`.
fn format_set(t: &str) -> bool {
    const DEBUTS: [&str; 11] = [
        "set deviceconfig ", "set mgt-config ", "set rulebase ", "set shared ", "set network interface ethernet ", "set network virtual-router ", "set network profiles ", "set profiles ", "set device-group ", "set template ", "set vsys vsys",
    ];
    // Une conf FortiGate a aussi des lignes « set », mais toujours dans un bloc « config ».
    t.lines().any(|l| DEBUTS.iter().any(|d| l.starts_with(d))) && !t.lines().any(|l| l.trim_start().starts_with("config "))
}
/// Le texte sans l'en-tête XML ni les commentaires placés avant la première balise.
fn racine(t: &str) -> &str {
    let mut r = t.trim_start_matches('\u{feff}').trim_start();
    loop {
        let fin = if r.starts_with("<?") { "?>" } else if r.starts_with("<!--") { "-->" } else { return r };
        let Some(i) = r.find(fin) else { return "" };
        r = r[i + fin.len()..].trim_start();
    }
}
const SIGNES: [&str; 8] = ["urldb=\"paloaltonetworks\"", "<deviceconfig>", "<mgt-config>", "<device-group>", "<rulebase>", "<pre-rulebase>", "<vsys>", "<virtual-router>"];

/// Configuration PAN-OS, même refusée ensuite (Panorama, commandes `set`, modèle à trous).
pub fn produit(t: &str) -> Option<&'static str> {
    let r = racine(t);
    let balise = |n: &str| sans_prefixe(r, n).is_some_and(|x| x.starts_with(['>', '/']) || x.starts_with(char::is_whitespace));
    let xml = (balise("<config") || (balise("<response") && r.contains("<config"))) && SIGNES.iter().any(|s| r.contains(s));
    (xml || format_set(t)).then_some(NOM)
}
/// Plus large que `produit` : un simple extrait suffit, car il peut porter des empreintes ou des clés.
pub fn trace_de_panos(t: &str) -> bool {
    produit(t).is_some() || SIGNES.iter().chain(&["<phash>", "<pre-shared-key>", "<post-rulebase>"]).any(|s| t.contains(s)) || t.lines().any(|l| l.starts_with("set mgt-config ") || l.starts_with("set deviceconfig ") || l.starts_with("set network ike "))
}

fn ouvrir(texte: &str) -> Result<Noeud, String> {
    if format_set(texte) && !racine(texte).starts_with('<') {
        return Err("Configuration Palo Alto en commandes « set » : ce format n'est pas lu. Exporter running-config.xml (Device, Setup, Operations, Export named configuration snapshot). Rien n'a été converti.".into());
    }
    let mut x = xml::lire(texte, false).map_err(|m| format!("Configuration Palo Alto illisible : {m}. Un modèle dont les valeurs restent à remplir ne se lit pas : exporter la configuration d'un équipement. Rien n'a été converti."))?;
    // Réponse de l'API : la conf est dans response/result.
    for _ in 0..2 {
        if matches!(x.nom.as_str(), "response" | "result") {
            if let Some(i) = x.enfants.iter().position(|e| matches!(e.nom.as_str(), "result" | "config")) {
                x = x.enfants.swap_remove(i);
            }
        }
    }
    if x.nom != "config" {
        return Err("Configuration Palo Alto illisible : la balise « config » est absente. Rien n'a été converti.".into());
    }
    let panorama = ["devices/entry/device-group", "devices/entry/template", "devices/entry/template-stack", "devices/entry/log-collector-group", "shared/pre-rulebase", "shared/post-rulebase"].iter().any(|c| !x.chemin(c).is_empty());
    if panorama {
        return Err("Configuration de Panorama : elle décrit plusieurs équipements par modèles et groupes, ce qui n'est pas lu. Exporter la configuration complète depuis le pare-feu lui-même. Rien n'a été converti.".into());
    }
    if x.chemin("devices/entry/vsys/entry").is_empty() {
        return Err("Configuration Palo Alto sans système virtuel (vsys) : ce n'est qu'un extrait. Exporter running-config.xml en entier. Rien n'a été converti.".into());
    }
    Ok(x)
}
/// Systèmes virtuels de la conf ; vide si ce n'est pas une conf PAN-OS lisible.
pub fn vsys(texte: &str) -> Vec<String> {
    if produit(texte).is_none() {
        return vec![];
    }
    ouvrir(texte).map_or(vec![], |x| x.chemin("devices/entry/vsys/entry").iter().map(|v| v.cle.clone()).collect())
}

/* ---------- modèle de lecture ---------- */

struct Zone {
    nom: String,
    ifs: Vec<String>,
}
/// Zones citées par une règle. `None` : toutes.
type Zones = Option<Vec<usize>>;
#[derive(Clone, Copy, PartialEq)]
enum Sorte {
    Universelle,
    Intra,
    Inter,
}
struct Lue {
    r: Regle,
    de: Zones,
    vers: Zones,
    sorte: Sorte,
}
impl Lue {
    /// Vrai si la règle vaut pour ce couple de zones. `None` : la zone de destination est inconnue.
    fn vaut(&self, de: usize, vers: Option<usize>) -> Option<bool> {
        if self.de.as_ref().is_some_and(|l| !l.contains(&de)) {
            return Some(false);
        }
        let Some(v) = vers else { return if self.vers.is_none() && self.sorte == Sorte::Universelle { Some(true) } else { None } };
        Some(match self.sorte {
            Sorte::Intra => v == de,
            s => self.vers.as_ref().is_none_or(|l| l.contains(&v)) && !(s == Sorte::Inter && v == de),
        })
    }
}
/// Flux pris par un NAT placé plus haut : zones, ses sources, leur part commune avec la redirection, services.
type Prise = (Vec<usize>, Vec<String>, Option<Champ>, Option<Vec<Atom>>);
/// Redirection, une par adresse publiée.
struct Dnat {
    n: Regle,
    de: Vec<usize>,
    partout: bool,
    ext: Iv,
    /// Flux qu'une règle de NAT placée plus haut prend sans les rediriger : ils ne vont pas au serveur.
    avant: Vec<Regle>,
    /// Zone du serveur, donc celle que voient les règles.
    zone: Option<usize>,
}
/// Source ou destination. `v6` : il n'y restait que de l'IPv6.
struct Bout {
    noms: Vec<String>,
    neg: bool,
    v6: bool,
}

struct Pan<'a> {
    x: &'a Noeud,
    dev: &'a Noeud,
    v: &'a Noeud,
    ir: Ir,
    zones: Vec<Zone>,
    /// Une interface n'est dans aucune zone : « any » doit nommer les autres.
    hors_zone: bool,
    /// Noms définis dans le vsys, puis dans `shared` : `a:` adresses, `s:` services.
    locaux: HashSet<String>,
    communs: HashSet<String>,
    v6: HashSet<String>,
    vues_v6: Vec<String>,
    port_source: HashSet<String>,
    applis: HashMap<String, Vec<String>>,
    listes: HashSet<String>,
    /// Ce que les règles citent sans que le modèle le garde : par famille et par nom, le vsys avant `shared`.
    cites: HashMap<(&'static str, String), &'a Noeud>,
    /// Adresses des interfaces `tunnel.N`.
    ips_tunnel: HashMap<String, (i64, i64)>,
    /// Partie IPv6 en cours de lecture : objets, puis règles, et vrai si l'une d'elles cite IPv6.
    six: Ir6,
    lues6: Vec<Lue>,
    cite6: bool,
    /// Objets et groupes dont un préfixe attrape aussi l'IPv4.
    larges: HashSet<String>,
    /// Table de routage dont les routes sont écrites, et les autres.
    table: Option<&'a Noeud>,
    autres_tables: Vec<&'a Noeud>,
    /// Redirections sans VIP possible : l'écriture marque les règles qui les visaient.
    perdues: Vec<Regle>,
}

fn oui(n: &Noeud, c: &str) -> bool {
    n.t(c) == "yes"
}
/// Textes des `member` d'un champ.
fn membres(n: &Noeud, c: &str) -> Vec<String> {
    n.enfant(c).map_or(vec![], |e| e.enfants.iter().filter(|m| m.nom == "member").map(|m| m.texte.trim().to_string()).filter(|m| !m.is_empty()).collect())
}
/// Tous les textes d'un élément.
fn feuilles<'n>(n: &'n Noeud, o: &mut Vec<&'n str>) {
    if !n.texte.trim().is_empty() {
        o.push(n.texte.trim());
    }
    n.enfants.iter().for_each(|e| feuilles(e, o));
}
fn libre(l: &[String]) -> bool {
    l.is_empty() || l.iter().any(|m| m == "any")
}
fn seul(s: &str) -> Vec<String> {
    vec![s.to_string()]
}

pub fn lire(texte: &str, choix: &str, ifaces: &[LigneIface]) -> Ir {
    let x = match ouvrir(texte) {
        Ok(x) => x,
        Err(m) => return refus(m),
    };
    let couples: Vec<(&Noeud, &Noeud)> = x.chemin("devices/entry").into_iter().flat_map(|d| d.chemin("vsys/entry").into_iter().map(move |v| (d, v))).collect();
    let (dev, v) = couples.iter().copied().find(|(_, v)| v.cle == choix).unwrap_or(couples[0]);
    let ir = Ir { source: NOM, ..Default::default() };
    let mut p = Pan {
        x: &x, dev, v, ir, zones: vec![], hors_zone: false, locaux: HashSet::new(), communs: HashSet::new(), v6: HashSet::new(), vues_v6: vec![],
        port_source: HashSet::new(), applis: HashMap::new(), listes: HashSet::new(), cites: HashMap::new(), ips_tunnel: HashMap::new(), perdues: vec![], six: Ir6::default(), lues6: vec![], cite6: false, larges: HashSet::new(), table: None, autres_tables: vec![],
    };
    if couples.len() > 1 {
        let autres: Vec<String> = couples.iter().filter(|c| !std::ptr::eq(c.1, v)).map(|c| dit(&c.1.cle)).collect();
        p.ir.point("manual", "Systèmes virtuels", format!("Seul « {} » est converti. Non repris : {}. Les convertir un par un en ligne de commande, avec --vdom NOM.", dit(&v.cle), premiers(&autres, 12)));
    }
    p.interfaces(couples.len() > 1);
    p.ir.appliquer_ifaces(ifaces);
    p.ips_tunnel = lit_panos_vpn::lire(&mut p.ir, &x, dev, v, couples.len() > 1);
    p.lire_zones();
    p.objets();
    p.routes();
    let lues = p.regles();
    let dnats = p.traductions();
    p.ordonner(lues, dnats);
    p.six();
    p.bilan();
    let siennes: HashSet<i64> = p.ir.ifaces.values().flat_map(|i| i.ip.iter().chain(&i.secondaires)).map(|a| a.0).collect();
    p.ir.addr.values_mut().filter(|o| o.ip().is_some_and(|(a, b)| a == b && siennes.contains(&a))).for_each(|o| o.fw = true);
    p.ir.verifier_refs();
    p.ir
}

/// Familles d'objets sans équivalent, et leur place dans la conf.
const FAMILLES: [(&str, &[&str]); 7] = [
    ("horaire", &["schedule"]), ("liste", &["external-list"]), ("catégorie", &["profiles/custom-url-category"]), ("région", &["region"]), ("application", &["application", "application-filter"]),
    ("poste", &["profiles/hip-profiles", "profiles/hip-objects"]),
    ("profil", &["profile-group", "profiles/virus", "profiles/spyware", "profiles/vulnerability", "profiles/url-filtering", "profiles/file-blocking", "profiles/wildfire-analysis", "profiles/data-filtering", "profiles/gtp", "profiles/sctp"]),
];
/// Champs sans effet sur le trafic, ou secrets.
const TUS: [&str; 7] = ["description", "disable-override", "auth", "certificate-profile", "color", "tag", "comments"];

impl<'a> Pan<'a> {
    fn lire_cites(&mut self) {
        let (v, x) = (self.v, self.x);
        for p in [Some(v), x.enfant("shared")].into_iter().flatten() {
            for (f, l) in FAMILLES {
                for e in l.iter().flat_map(|c| p.chemin(&format!("{c}/entry"))) {
                    self.cites.entry((f, e.cle.clone())).or_insert(e);
                }
            }
        }
    }
    /// Empreinte de ce que `n` désigne dans ces familles ; à défaut, de son nom.
    fn valeur(&self, familles: &[&'static str], n: &str) -> u64 {
        self.cite(familles, n, 0).unwrap_or_else(|| empreinte(n))
    }
    fn cite(&self, familles: &[&'static str], n: &str, prof: usize) -> Option<u64> {
        let l: Vec<u64> = familles.iter().filter_map(|f| self.cites.get(&(*f, n.to_string())).map(|e| (*f, e))).map(|(f, e)| {
            // Un profil ou un groupe en cite d'autres, parfois au milieu d'une expression.
            let liees: &[&str] = match f { "poste" => &["poste"], "profil" => &["profil", "catégorie", "liste"], "catégorie" => &["catégorie", "liste"], _ => &[] };
            let (mut textes, mut suite) = (vec![], vec![]);
            if prof < 8 && !liees.is_empty() {
                feuilles(e, &mut textes);
                let mots = textes.iter().flat_map(|t| std::iter::once(*t).chain(t.split(['"', '\'']).map(str::trim)).chain(t.split_whitespace()));
                suite = uniq(mots.filter(|t| !t.is_empty() && *t != n).map(str::to_string)).iter().filter_map(|t| self.cite(liees, t, prof + 1)).collect();
            }
            // La fréquence de mise à jour d'une liste ne compte pas ; celle d'un horaire, si.
            let sauf: Vec<&str> = TUS.into_iter().chain((f == "liste").then_some("recurring")).collect();
            empreinte((empreinte_xml(e, &sauf), suite))
        }).collect();
        (!l.is_empty()).then(|| empreinte(l))
    }
    /* ---------- interfaces et zones ---------- */

    fn interfaces(&mut self, plusieurs: bool) {
        let Some(net) = self.dev.chemin("network/interface").into_iter().next() else {
            self.ir.point("manual", "Interfaces", "Aucune interface dans ce fichier.");
            return;
        };
        let voulues: HashSet<String> = self.v.chemin("import/network/interface").into_iter().flat_map(|n| &n.enfants).map(|m| m.texte.trim().to_string()).collect();
        let garde = |n: &str| !plusieurs || voulues.contains(n);
        let mut agregats: HashMap<String, Vec<String>> = HashMap::new();
        for (genre, sous) in [("ethernet", false), ("aggregate-ethernet", false), ("loopback", true), ("tunnel", true), ("vlan", true)] {
            for e in net.chemin(&format!("{genre}/{}", if sous { "units/entry" } else { "entry" })) {
                let n = clean(&e.cle);
                if n.is_empty() {
                    continue;
                }
                let mut o = Iface { name: n.clone(), comment: clean(e.t("comment")), off: e.t("link-state") == "down", ..Default::default() };
                if sous {
                    o.genre = match genre { "loopback" => TypeIf::Boucle, "tunnel" => TypeIf::Autre("Tunnel".into()), _ => TypeIf::Autre("Interface VLAN".into()) };
                    if garde(&n) {
                        self.adresser(&mut o, e);
                        self.ir.ifaces.set(&n, o);
                    }
                    continue;
                }
                let g = e.t("aggregate-group");
                if !g.is_empty() {
                    agregats.entry(clean(g)).or_default().push(n.clone());
                }
                if genre == "aggregate-ethernet" {
                    o.genre = TypeIf::Agregat;
                    o.mode = if ["layer3", "layer2"].iter().any(|c| e.chemin(&format!("{c}/lacp")).iter().any(|l| oui(l, "enable"))) { "lacp" } else { "static" }.into();
                } else {
                    let autre = [("layer2", "Port en couche 2"), ("virtual-wire", "Virtual wire"), ("tap", "Port d'écoute (tap)"), ("ha", "Port de haute disponibilité"), ("decrypt-mirror", "Copie du trafic déchiffré")];
                    o.genre = autre.iter().find(|c| e.a(c.0)).map_or(TypeIf::Port, |c| TypeIf::Autre(c.1.into()));
                }
                let vide = Noeud::default();
                let l3 = e.enfant("layer3").unwrap_or(&vide);
                self.adresser(&mut o, l3);
                let mut utile = garde(&n);
                for u in l3.chemin("units/entry").into_iter().chain(e.chemin("layer2/units/entry")).filter(|u| garde(&clean(&u.cle)) && !u.cle.is_empty()) {
                    let nu = clean(&u.cle);
                    let mut s = Iface { name: nu.clone(), comment: clean(u.t("comment")), genre: TypeIf::Vlan, parent: n.clone(), tag: num(u.t("tag")).unwrap_or(0), ..Default::default() };
                    self.adresser(&mut s, u);
                    self.ir.ifaces.set(&nu, s);
                    utile = true;
                }
                if utile || !g.is_empty() {
                    self.ir.ifaces.set(&n, o);
                }
            }
        }
        for (g, l) in agregats {
            if let Some(i) = self.ir.ifaces.get_mut(&g) {
                i.membres = l;
            }
        }
    }
    /// Adresses d'une interface de couche 3. Les identifiants PPPoE et de DNS dynamique ne sont pas lus.
    fn adresser(&mut self, o: &mut Iface, e: &Noeud) {
        let mut l = vec![];
        for a in e.chemin("ip/entry") {
            // Une adresse peut être donnée par un objet.
            let brut = self.adresse_brute(&a.cle).unwrap_or(a.cle.clone());
            match cidr(&brut).filter(|c| c.0 != 0) {
                Some(c) => l.push(c),
                None => o.notes.push(format!("adresse illisible, non reprise ({})", dit(&a.cle))),
            }
        }
        // Le réseau de l'interface prime sur une adresse isolée citée avant lui.
        if o.genre != TypeIf::Boucle && l.first().is_some_and(|c| c.1 == 32) {
            if let Some(i) = l.iter().position(|c| c.1 < 32) {
                l.swap(0, i);
            }
        }
        o.ip = l.first().copied();
        o.secondaires = l.into_iter().skip(1).collect();
        if let Some(d) = e.enfant("dhcp-client").filter(|d| d.t("enable") != "no") {
            o.dhcp = true;
            o.defaut_recu = Some(d.t("create-default-route") != "no");
            o.wan = o.defaut_recu == Some(true);
        }
        if let Some(p) = e.enfant("pppoe").filter(|p| p.t("enable") != "no") {
            o.defaut_recu = Some(p.t("create-default-route") != "no");
            o.pppoe = Some(String::new());
            o.wan = true;
        }
        o.mtu = num(e.t("mtu")).filter(|m| *m != 1500);
        if let Some(i) = crate::six::lit_panos::interface(e, |n| self.adresse_brute(n)) {
            self.six.ifaces.set(&o.name, i);
        }
        o.ipv6 = e.enfant("ipv6").is_some_and(|v| oui(v, "enabled") || !v.chemin("address/entry").is_empty());
    }
    /// Valeur d'un objet adresse, avant que les objets ne soient lus.
    fn adresse_brute(&self, n: &str) -> Option<String> {
        self.v.chemin("address/entry").into_iter().chain(self.x.chemin("shared/address/entry")).find(|e| e.cle == n).map(|e| e.t("ip-netmask").to_string())
    }
    fn lire_zones(&mut self) {
        for z in self.v.chemin("zone/entry") {
            let mut o = Zone { nom: clean(&z.cle), ifs: vec![] };
            for t in z.chemin("network").into_iter().flat_map(|n| &n.enfants) {
                let l: Vec<String> = t.enfants.iter().filter(|m| m.nom == "member").map(|m| clean(&m.texte)).filter(|m| !m.is_empty()).collect();
                if t.nom == "external" {
                    self.ir.point("manual", format!("Zone {}", o.nom), "Zone de passage entre systèmes virtuels : à refaire avec un lien entre VDOM.");
                } else if t.nom != "layer3" && !l.is_empty() {
                    self.ir.point("manual", format!("Zone {}", o.nom), format!("Zone de type « {} », hors routage : ses ports ({}) et leur mode sont à refaire à la main.", dit(&t.nom), premiers(&l, 8)));
                }
                o.ifs.extend(l);
            }
            o.ifs = uniq(o.ifs);
            for i in &o.ifs {
                if !self.ir.ifaces.has(i) {
                    self.ir.ifaces.set(i, Iface { name: i.clone(), ..Default::default() });
                }
            }
            self.zones.push(o);
        }
        let seules: Vec<String> = self.ir.ifaces.values().filter(|i| (i.adressee() || i.genre == TypeIf::Tunnel) && !self.zones.iter().any(|z| z.ifs.contains(&i.name))).map(|i| i.name.clone()).collect();
        self.hors_zone = !seules.is_empty() && self.zones.iter().any(|z| !z.ifs.is_empty());
        if !seules.is_empty() {
            self.ir.point("verify", "Interfaces", format!("Dans aucune zone, donc sans trafic à l'origine : {}. Les règles « any » n'y sont pas étendues.", premiers(&seules, 12)));
        }
    }
    fn zone_de(&self, i: &str) -> Option<usize> {
        self.zones.iter().position(|z| z.ifs.iter().any(|x| x == i))
    }
    /// Zones qui ont au moins une interface.
    fn actives(&self) -> Vec<usize> {
        (0..self.zones.len()).filter(|&k| !self.zones[k].ifs.is_empty()).collect()
    }
    /// Interfaces de ces zones. Vide veut dire « toutes » : seul `None` peut le donner.
    fn ifs(&self, z: &Zones) -> Vec<String> {
        match z {
            None if !self.hors_zone => vec![],
            None => uniq(self.zones.iter().flat_map(|z| z.ifs.clone())),
            Some(l) => uniq(l.iter().flat_map(|&k| self.zones[k].ifs.clone())),
        }
    }
    /// Zones d'un champ, et celles qui n'existent pas ou n'ont pas d'interface.
    fn zones_de(&self, n: &Noeud, c: &str) -> (Zones, Vec<String>) {
        let l = membres(n, c);
        if l.iter().any(|m| m == "any") {
            return (None, vec![]);
        }
        let (mut o, mut perdues) = (vec![], vec![]);
        for m in l {
            match self.zones.iter().position(|z| z.nom == clean(&m) && !z.ifs.is_empty()) {
                Some(k) => o.push(k),
                None => perdues.push(dit(&m)),
            }
        }
        (Some(o), perdues)
    }

    /* ---------- objets ---------- */

    /// Nom dans le modèle. Un objet commun masqué par celui du vsys garde un nom à lui.
    fn nom(&self, k: char, n: &str, commun: bool) -> String {
        let mut b = nom_objet(&clean(n));
        // Nom de l'adresse provisoire que l'outil écrit lui-même.
        if [PLACE_A, PLACE_S].iter().any(|p| b.eq_ignore_ascii_case(p)) {
            b.push_str("_objet");
        }
        if commun && self.locaux.contains(&format!("{k}:{n}")) { format!("{b}_commun") } else { b }
    }
    /// Objet que ce nom désigne. `commun` : vu depuis `shared`, qui ignore le vsys.
    fn designe(&self, k: char, n: &str, commun: bool) -> Option<String> {
        let c = format!("{k}:{n}");
        if !commun && self.locaux.contains(&c) {
            Some(self.nom(k, n, false))
        } else {
            self.communs.contains(&c).then(|| self.nom(k, n, true))
        }
    }
    fn objets(&mut self) {
        self.lire_cites();
        let vide = Noeud::default();
        let partage = self.x.enfant("shared").unwrap_or(&vide);
        let portees = [(self.v, false), (partage, true)];
        for (n, commun) in portees {
            let l = [("address", 'a'), ("address-group", 'a'), ("service", 's'), ("service-group", 's')].iter().flat_map(|(c, k)| n.chemin(&format!("{c}/entry")).into_iter().map(move |e| format!("{k}:{}", e.cle))).collect();
            if commun { self.communs = l } else { self.locaux = l }
            self.listes.extend(n.chemin("external-list/entry").iter().map(|e| e.cle.clone()));
            for g in n.chemin("application-group/entry") {
                self.applis.entry(g.cle.clone()).or_insert(membres(g, "members"));
            }
        }
        let mut groupes: Vec<(String, Vec<String>, String)> = vec![];
        for (n, commun) in portees {
            for e in n.chemin("address/entry") {
                let nom = self.nom('a', &e.cle, commun);
                self.ir.definir('a', &nom, empreinte_xml(e, &TUS));
                let genre = if let Some(v) = e.enfant("ip-netmask").or(e.enfant("ip-range")) {
                    let v = v.texte.trim();
                    if v.split('-').next().is_some_and(est_v6) {
                        self.v6.insert(nom.clone());
                        self.vues_v6.push(format!("adresse {nom}"));
                        self.objet6(&nom, v, &clean(e.t("description")));
                        continue;
                    }
                    plage(v).map_or_else(|| Genre::Bad(format!("adresse « {} » illisible", dit(v))), |(a, b)| Genre::Ip(a, b))
                } else if let Some(f) = e.enfant("fqdn") {
                    let f = f.texte.trim();
                    let bon = !f.is_empty() && f.chars().all(|c| est_mot(c) || matches!(c, '-' | '.'));
                    if bon { Genre::Fqdn(f.into()) } else { Genre::Bad("nom DNS illisible".into()) }
                } else if e.a("ip-wildcard") {
                    Genre::Bad("masque générique (wildcard)".into())
                } else {
                    Genre::Bad("adresse sans valeur lisible".into())
                };
                self.ir.addr.set(&nom, Addr::new(&nom, genre, &clean(e.t("description"))));
            }
            for e in n.chemin("address-group/entry") {
                let nom = self.nom('a', &e.cle, commun);
                if self.ir.addr.has(&nom) || self.v6.contains(&nom) {
                    self.v6.remove(&nom);
                    if self.six.addr.has(&nom) {
                        self.six.addr.set(&nom, Addr6::new(&nom, Genre6::Bad("même nom pour une adresse et un groupe".into()), ""));
                    }
                    self.ir.addr.set(&nom, Addr::new(&nom, Genre::Bad("même nom pour une adresse et un groupe".into()), ""));
                    continue;
                }
                let l = membres(e, "static");
                // Un groupe dynamique dépend aussi des étiquettes posées sur les adresses du fichier.
                let filtre = e.enfant("dynamic").map_or("", |d| d.t("filter"));
                let mut tenues: Vec<(u64, Vec<String>)> = if filtre.is_empty() { vec![] } else {
                    portees.iter().flat_map(|p| p.0.chemin("address/entry")).map(|a| (empreinte_xml(a, &TUS), membres(a, "tag").into_iter().filter(|t| filtre.contains(t.as_str())).collect::<Vec<_>>())).filter(|x| !x.1.is_empty()).collect()
                };
                tenues.sort();
                self.ir.definir('a', &nom, empreinte((filtre, &l, tenues)));
                if e.a("dynamic") || l.is_empty() {
                    let m = if e.a("dynamic") { "groupe dynamique par étiquettes, contenu connu du seul équipement" } else { "groupe vide" };
                    self.ir.addr.set(&nom, Addr::new(&nom, Genre::Bad(m.into()), ""));
                    continue;
                }
                let l = l.iter().map(|m| self.membre(m, commun)).collect();
                groupes.push((nom, l, clean(e.t("description"))));
            }
        }
        self.groupes6(&groupes);
        // Un groupe qui ne contient que de l'IPv6 est traité comme une adresse IPv6, de proche en proche.
        loop {
            let avant = groupes.len();
            for g in groupes.iter_mut() {
                g.1.retain(|m| !self.v6.contains(m));
            }
            groupes.retain(|g| {
                if g.1.is_empty() {
                    self.v6.insert(g.0.clone());
                }
                !g.1.is_empty()
            });
            if groupes.len() == avant {
                break;
            }
        }
        let boucles = cycliques(&groupes);
        for (n, members, comment) in groupes {
            if boucles.contains(&n) {
                self.ir.addr.set(&n, Addr::new(&n, Genre::Bad(CYCLE.into()), ""));
                continue;
            }
            self.ir.agrp.set(&n, Groupe { members, comment });
        }
        let mut groupes: Vec<(String, Vec<String>, String)> = vec![];
        for (n, commun) in portees {
            for e in n.chemin("service/entry") {
                let nom = self.nom('s', &e.cle, commun);
                self.ir.definir('s', &nom, empreinte_xml(e, &TUS));
                let mut s = Svc::new(&nom, vec![], &clean(e.t("description")));
                for p in e.enfant("protocol").map_or(&[][..], |p| &p.enfants) {
                    if !p.t("source-port").is_empty() {
                        self.port_source.insert(nom.clone());
                    }
                    match (proto(&p.nom).filter(|p| [6, 17, 132].contains(p)), liste_ports(p.t("port"))) {
                        (Some(n), Some(l)) => s.atoms.as_mut().unwrap().extend(l.into_iter().map(|(a, b)| Atom::new(n, a, b))),
                        _ => s.why = Some("protocole ou port illisible".into()),
                    }
                }
                if s.vide() && s.why.is_none() {
                    s.why = Some("service sans port".into());
                }
                self.ir.svc.set(&nom, s);
            }
            for e in n.chemin("service-group/entry") {
                let nom = self.nom('s', &e.cle, commun);
                let members = membres(e, "members").iter().map(|m| self.service(m, commun)).collect();
                groupes.push((nom, members, String::new()));
            }
        }
        let boucles = cycliques(&groupes);
        for (n, members, comment) in groupes {
            if boucles.contains(&n) {
                let mut s = Svc::new(&n, vec![], "");
                s.why = Some(CYCLE.into());
                self.ir.svc.set(&n, s);
            } else {
                self.ir.sgrp.set(&n, Groupe { members, comment });
            }
        }
    }
    /// Objet IPv6, du même nom qu'en IPv4.
    fn objet6(&mut self, nom: &str, v: &str, com: &str) {
        let genre = plage6(v).map_or_else(|| Genre6::Bad(format!("adresse « {} » illisible", dit(v))), |(a, b)| Genre6::Ip(a, b));
        self.six.addr.set(nom, Addr6::new(nom, genre, com));
        if attrape_v4(v) {
            self.larges.insert(nom.into());
        }
    }
    /// Groupes tels qu'écrits : chacun ne garde en IPv6 que ce qui peut y servir. Un groupe IPv4 seul n'y existe pas.
    fn groupes6(&mut self, l: &[(String, Vec<String>, String)]) {
        let noms: HashSet<&String> = l.iter().map(|g| &g.0).collect();
        let boucles = cycliques(l);
        // Un nom DNS vaut dans les deux familles, un élément illisible ou absent aussi.
        let utile = |p: &Self, m: &String| p.six.addr.has(m) || (!noms.contains(m) && !p.ir.addr.get(m).is_some_and(|o| matches!(o.genre, Genre::Ip(..))));
        let mut pleins: HashSet<&String> = HashSet::new();
        loop {
            let avant = (pleins.len(), self.larges.len());
            for (n, m, _) in l {
                if m.iter().any(|m| utile(self, m) || pleins.contains(m)) {
                    pleins.insert(n);
                }
                if m.iter().any(|m| self.larges.contains(m)) {
                    self.larges.insert(n.clone());
                }
            }
            if (pleins.len(), self.larges.len()) == avant {
                break;
            }
        }
        for (n, m, comment) in l.iter().filter(|g| pleins.contains(&g.0)) {
            if boucles.contains(n) {
                self.six.addr.set(n, Addr6::new(n, Genre6::Bad(CYCLE.into()), ""));
                continue;
            }
            let members = m.iter().filter(|m| utile(self, m) || pleins.contains(m)).cloned().collect();
            self.six.agrp.set(n, Groupe { members, comment: comment.clone() });
        }
    }
    /// Objet du modèle pour un nom cité, une adresse littérale, une région ou une liste.
    fn membre(&mut self, n: &str, commun: bool) -> String {
        if n == "any" {
            return n.into();
        }
        if let Some(o) = self.designe('a', n, commun) {
            return o;
        }
        if let Some(v) = plage(n) {
            return self.ir.nouvelle_addr(&nom_plage(v), v.0, v.1);
        }
        let o = nom_objet(&clean(n));
        if n.split('-').next().is_some_and(est_v6) {
            self.vues_v6.push(format!("adresse {o}"));
            self.v6.insert(o.clone());
            self.objet6(&o, n, "");
            return o;
        }
        let motif = if self.listes.contains(n) {
            "liste externe téléchargée, absente du fichier"
        } else if n.starts_with("panw-") {
            "liste fournie par l'éditeur, absente du fichier"
        } else if (n.len() == 2 && n.bytes().all(|c| c.is_ascii_uppercase())) || self.region(n) {
            "région géographique"
        } else {
            return o; // signalé comme absent par `verifier_refs`
        };
        self.ir.addr.set(&o, Addr::new(&o, Genre::Bad(motif.into()), ""));
        let v = self.valeur(&["liste", "région"], n);
        self.ir.definitions.insert(('a', o.clone()), v);
        o
    }
    fn region(&self, n: &str) -> bool {
        self.v.chemin("region/entry").into_iter().chain(self.x.chemin("shared/region/entry")).any(|e| e.cle == n)
    }
    fn service(&mut self, n: &str, commun: bool) -> String {
        if n == "any" {
            return n.into();
        }
        if let Some(o) = self.designe('s', n, commun) {
            return o;
        }
        if let Some((_, l)) = SERVICES.iter().find(|s| s.0 == n) {
            if !self.ir.svc.has(n) {
                self.ir.svc.set(n, Svc::new(n, l.iter().map(|p| Atom::new(6, *p, *p)).collect(), "Service fourni par PAN-OS"));
            }
        }
        nom_objet(&clean(n))
    }
    /// Un service par protocole et par plage : FortiGate ne mélange pas ICMP et ports.
    fn services(&mut self, l: &[Atom]) -> Vec<String> {
        uniq(l.iter().map(|a| {
            let (b, mut k) = (a.nom(), 1);
            let mut n = b.clone();
            while self.ir.sgrp.has(&n) || self.ir.svc.get(&n).is_some_and(|s| s.why.is_some() || s.atoms.as_deref() != Some(&[*a])) {
                k += 1;
                n = format!("{b}_{k}");
            }
            self.ir.nouveau_svc(&n, vec![*a])
        }).collect::<Vec<_>>())
    }
    fn bout(&mut self, r: &Noeud, champ: &str, negation: &str) -> Bout {
        let l: Vec<String> = membres(r, champ).iter().map(|m| self.membre(m, false)).collect();
        let neg = !negation.is_empty() && oui(r, negation);
        if l.iter().any(|m| m == "any") {
            // « Tout sauf tout » : la règle ne correspond à rien.
            return Bout { noms: seul("any"), neg: false, v6: neg };
        }
        let n = l.len();
        let noms: Vec<String> = uniq(l.into_iter().filter(|m| !self.v6.contains(m)));
        let vide = noms.is_empty() && n > 0;
        if vide && neg { Bout { noms: seul("any"), neg: false, v6: false } } else { Bout { noms, neg, v6: vide } }
    }

    /// Le même côté de la règle, en IPv6. `None` : elle n'y vise rien.
    fn bout6(&mut self, r: &Noeud, champ: &str, negation: &str) -> Option<(Vec<String>, bool)> {
        let l: Vec<String> = uniq(membres(r, champ).iter().map(|m| self.membre(m, false)));
        let neg = oui(r, negation);
        if neg && l.iter().any(|m| m == "any") {
            return None;
        }
        self.cite6 |= l.iter().any(|n| cite6(&self.six, n));
        // « Sauf ::/0 » ne laisse personne.
        let c = crate::six::Resolveur6::new(&self.ir, &self.six).cote(&l, neg);
        if neg && !c.missing && c.noms.is_empty() && c.iv.is_empty() {
            return None;
        }
        crate::six::projeter(&self.ir, &self.six, &l, neg, true).cote(neg)
    }
    /// « ::/0 » attrape aussi l'IPv4. Un blocage vaut donc pour tout l'IPv4 ; une autorisation n'y est pas ouverte, et le
    /// rapport le dit ; niée, la liste ne laisse rien en IPv4. Vrai si une part IPv4 n'est pas reprise.
    fn large(&self, e: &Noeud, pass: bool, s: &mut Bout, d: &mut Bout) -> bool {
        let mut perdue = false;
        for (b, champ, nie) in [(s, "source", "negate-source"), (d, "destination", "negate-destination")] {
            if !membres(e, champ).iter().any(|m| self.larges.contains(&self.designe('a', m, false).unwrap_or_else(|| nom_objet(&clean(m))))) {
                continue;
            }
            if oui(e, nie) {
                *b = Bout { noms: seul("any"), neg: false, v6: true };
            } else if pass {
                perdue = true;
            } else {
                *b = Bout { noms: seul("any"), neg: false, v6: false };
            }
        }
        perdue
    }

    /* ---------- règles ---------- */

    fn regles(&mut self) -> Vec<Lue> {
        let l = self.v.chemin("rulebase/security/rules/entry");
        if l.is_empty() {
            self.ir.point("manual", "Règles", "Aucune règle de sécurité dans ce fichier.");
        }
        let (mut o, mut profils, mut six, mut inertes) = (vec![], vec![], vec![], vec![]);
        let (mut seules6, mut larges) = (vec![], vec![]);
        self.six.lues = l.len();
        for (k, e) in l.into_iter().enumerate() {
            let id = (k + 1).to_string();
            let mut r = Regle { id: id.clone(), name: clean(&e.cle), on: !oui(e, "disabled"), comment: clean(e.t("description")), log: oui(e, "log-start") || e.t("log-end") != "no", ..Default::default() };
            let action = e.t("action");
            r.pass = action == "allow";
            r.reset = action.starts_with("reset-");
            if !["allow", "deny", "drop", "reset-client", "reset-server", "reset-both"].contains(&action) {
                r.flag("verify", format!("Action « {} » inconnue : traitée comme un refus.", dit(action)));
            }
            let (mut s, mut d) = (self.bout(e, "source", "negate-source"), self.bout(e, "destination", "negate-destination"));
            if self.large(e, r.pass, &mut s, &mut d) {
                larges.push(format!("{id} ({})", r.name));
            }
            let (s6, d6) = (self.bout6(e, "source", "negate-source"), self.bout6(e, "destination", "negate-destination"));
            let sorte = match e.t("rule-type") { "intrazone" => Sorte::Intra, "interzone" => Sorte::Inter, _ => Sorte::Universelle };
            let ((de, mut pd), (vers, pv)) = (self.zones_de(e, "from"), if sorte == Sorte::Intra { (None, vec![]) } else { self.zones_de(e, "to") });
            pd.extend(pv);
            if !pd.is_empty() {
                r.flag("info", format!("Zone inconnue ou sans interface, laissée de côté : {}.", premiers(&uniq(pd), 6)));
            }
            let mut r6 = s6.zip(d6).map(|((src, src_neg), (dst, dst_neg))| Regle { src, src_neg, dst, dst_neg, ..r.clone() });
            // IPv4 d'abord : sans IPv6, l'ordre des services créés ne change pas.
            let quatre = !(s.v6 || d.v6) && self.criteres(e, &mut r, false);
            if let Some(mut r) = r6.take() {
                if self.criteres(e, &mut r, true) {
                    r6 = Some(r);
                }
            }
            (r.src, r.src_neg, r.dst, r.dst_neg) = (s.noms, s.neg, d.noms, d.neg);
            if !quatre {
                let nom = format!("{id} ({})", r.name);
                if r6.is_some() { seules6.push((r.pass, nom)) } else { six.push(nom) }
            }
            if let Some(r) = r6 {
                let l = Lue { r, de: de.clone(), vers: vers.clone(), sorte };
                if !quatre && self.couples(&l).is_empty() {
                    inertes.push(id.clone());
                }
                self.lues6.push(l);
            }
            if !quatre {
                continue;
            }
            if !e.chemin("profile-setting/profiles").iter().all(|p| p.enfants.is_empty()) || !e.chemin("profile-setting/group/member").is_empty() {
                profils.push(id.clone());
            }
            let l = Lue { r, de, vers, sorte };
            if self.couples(&l).is_empty() {
                inertes.push(id);
            }
            o.push(l);
        }
        // Coupé sur le pare-feu lu : une autorisation IPv6 n'est pas écrite, un blocage le reste.
        let coupe = !self.a_six() || self.etat6().0 == Etat6::Inactif;
        let (perdues, ecrites): (Vec<_>, Vec<_>) = seules6.into_iter().partition(|x| coupe && (x.0 || !self.a_six()));
        six.extend(perdues.into_iter().map(|x| x.1));
        if !ecrites.is_empty() {
            self.ir.point("info", "IPv6", format!("Règles qui ne valent que pour l'IPv6, sans partie IPv4 : {}.", premiers(&ecrites.into_iter().map(|x| x.1).collect::<Vec<_>>(), 20)));
        }
        if !larges.is_empty() {
            self.ir.point("manual", "IPv6", format!("Autorisations qui citent « ::/0 » ou un préfixe de « ::/8 » à « ::/96 » : d'après l'éditeur, elles laissaient aussi passer l'IPv4. Cette part IPv4 n'est pas ouverte, à ajouter si elle servait : {}.", premiers(&larges, 20)));
        }
        if !six.is_empty() {
            self.ir.point("manual", "IPv6", format!("Règles limitées à l'IPv6, ou sans adresse possible, non écrites : {}.", premiers(&six, 20)));
        }
        if !profils.is_empty() {
            self.ir.point("verify", "Profils de sécurité", format!("Antivirus, IPS, filtrage d'URL et autres profils non repris : le trafic autorisé n'est plus inspecté. À remettre sur les règles {}.", premiers(&profils, 60)));
        }
        if !inertes.is_empty() {
            self.ir.point("verify", "Règles", format!("Aucune interface dans leurs zones, donc sans effet à l'origine : {}. Écrites avec une adresse provisoire qui ne laisse rien passer.", premiers(&inertes, 40)));
        }
        o
    }
    /// Application, service et critères sans équivalent. Faux : les applications n'existent que dans l'autre famille.
    fn criteres(&mut self, e: &Noeud, r: &mut Regle, v6: bool) -> bool {
        let mut perdus = vec![];
        for (c, l) in criteres_perdus(e) {
            let quoi = match c.as_str() {
                "source-user" => "utilisateur".into(),
                "category" => "catégorie d'URL".into(),
                "hip-profiles" | "source-hip" | "destination-hip" => "état du poste (HIP)".into(),
                "saas-user-list" => "utilisateurs SaaS".into(),
                "saas-tenant-list" => "comptes SaaS".into(),
                "schedule" => "planning".into(),
                "target" => "équipements visés par Panorama".into(),
                c => format!("critère « {} »", dit(c)),
            };
            let familles: &[&'static str] = match c.as_str() {
                "schedule" => &["horaire"],
                "category" => &["catégorie", "liste"],
                c if c.contains("hip") => &["poste"],
                _ => &[],
            };
            // « Tous sauf » : en retirer un n'est pas plus strict.
            let sauf = c == "target" && e.enfant("target").is_some_and(|t| oui(t, "negate"));
            r.critere(&format!("{c}{}", if sauf { "!" } else { "" }), !familles.is_empty() || ["source-user", "saas-user-list", "saas-tenant-list"].contains(&c.as_str()) || (c == "target" && !sauf), l.iter().map(|n| self.valeur(familles, n)).collect(), format!("{quoi} {}", premiers(&l.iter().map(|m| dit(m)).collect::<Vec<_>>(), 4)));
            perdus.push(format!("{quoi} : {}", premiers(&l.iter().map(|m| dit(m)).collect::<Vec<_>>(), 4)));
        }
        if !perdus.is_empty() {
            r.flag("manual", format!("Condition non reprise, {}.", perdus.join(" ; ")));
        }
        if r.pass {
            for p in e.chemin("profile-setting/group").into_iter().chain(e.chemin("profile-setting/profiles").into_iter().flat_map(|p| &p.enfants)) {
                let l: Vec<String> = p.enfants.iter().map(|m| m.texte.trim().to_string()).filter(|m| !m.is_empty()).collect();
                if !l.is_empty() {
                    r.critere(&format!("profil {}", p.nom), false, l.iter().map(|n| self.valeur(&["profil"], n)).collect(), format!("profil de sécurité {}", premiers(&l.iter().map(|m| dit(m)).collect::<Vec<_>>(), 4)));
                }
            }
        }
        let svc = membres(e, "service");
        let defaut = svc.iter().any(|s| s == "application-default");
        r.svc = if defaut || svc.iter().any(|s| s == "any") { seul("any") } else { svc.iter().map(|s| self.service(s, false)).collect() };
        if self.avec_port_source(&r.svc) {
            r.flag("manual", "Port source exigé par le service, non repris.");
        }
        let citees = membres(e, "application");
        if libre(&citees) {
            if defaut {
                r.flag("manual", "Service « application-default » avec toute application : les ports permis dépendent d'App-ID, sans équivalent ici.");
            }
            return true;
        }
        let toutes = self.applications(&citees);
        let propre6 = |a: &String| APPLIS_V6.iter().any(|x| x.0 == a);
        self.cite6 |= toutes.iter().any(propre6);
        let applis: Vec<String> = toutes.iter().filter(|a| if v6 { !APPLIS_V4.contains(&a.as_str()) } else { !propre6(a) }).cloned().collect();
        if applis.is_empty() && !toutes.is_empty() {
            return false;
        }
        // Le protocole ICMPv6 dit tout de ces applications : rien n'est perdu.
        if v6 && applis.iter().all(propre6) && !applis.is_empty() {
            let libre_ou_defaut = r.svc == ["any"];
            r.critere("application", true, applis.iter().map(|a| self.valeur(&["application"], a)).collect(), format!("application {}", premiers(&applis, 6)));
            if !libre_ou_defaut {
                r.flag("manual", "ICMPv6 avec un service TCP ou UDP : la règle ne correspondait à rien.");
                r.vide = true;
                return true;
            }
            let l: Vec<(i64, i64)> = APPLIS_V6.iter().filter(|x| applis.iter().any(|a| a == x.0)).map(|x| x.1).collect();
            r.svc = services_icmp6(&self.ir, &mut self.six, &l);
            return true;
        }
        // Mélange d'ICMPv6 et d'autres applications : chacune garde son service.
        let (icmp6, autres): (Vec<String>, Vec<String>) = applis.iter().cloned().partition(propre6);
        let noms = premiers(&applis.iter().map(|a| dit(a)).collect::<Vec<_>>(), 6);
        r.critere("application", true, applis.iter().map(|a| self.valeur(&["application"], a)).collect(), format!("application {noms}"));
        let connues: Option<Vec<Atom>> = if autres.is_empty() { None } else { autres.iter().map(|a| APPLIS.iter().find(|x| x.0 == a)).collect::<Option<Vec<_>>>().map(|l| l.iter().flat_map(|x| x.1).map(|&(p, n)| Atom::new(p, n, n)).collect()) };
        // PAN-OS ne refusait que l'application ; ici, c'est le port qui est refusé.
        let large = if r.pass { "" } else { " BLOCAGE ÉLARGI : le port est refusé en entier, même pour une autre application." };
        let ports = |l: &[Atom]| l.iter().map(|a| if a.p == 1 { "ICMP echo".into() } else { format!("{} {}", pname(a.p).unwrap_or(""), a.ports()) }).collect::<Vec<_>>().join(", ");
        match connues {
            Some(l) if defaut => {
                r.svc = self.services(&l);
                let types: Vec<(i64, i64)> = APPLIS_V6.iter().filter(|x| icmp6.iter().any(|a| a == x.0)).map(|x| x.1).collect();
                r.svc.extend(services_icmp6(&self.ir, &mut self.six, &types));
                r.flag("verify", format!("Application ({noms}) remplacée par son port par défaut : {}. Son contenu n'est plus contrôlé.{large}", ports(&l)));
            }
            Some(l) if !libre(&r.svc) && !self.ir.svc_inconnu(&r.svc) && s_cov(Some(&l), sl(&Resolveur::new(&self.ir).svcs(&r.svc))) => {
                r.flag("verify", format!("Application ({noms}) non reprise : le service de la règle, limité à son port par défaut, est gardé. Son contenu n'est plus contrôlé.{large}"));
            }
            Some(l) => r.flag("manual", format!("Application non reprise : {noms}. Port par défaut : {}.", ports(&l))),
            None => r.flag("manual", format!("Application non reprise : {noms}.")),
        }
        true
    }
    fn avec_port_source(&self, l: &[String]) -> bool {
        fn rec(p: &Pan, n: &str, vus: &mut HashSet<String>) -> bool {
            p.port_source.contains(n) || (vus.insert(n.into()) && p.ir.sgrp.get(n).is_some_and(|g| g.members.iter().any(|m| rec(p, m, vus))))
        }
        l.iter().any(|n| rec(self, n, &mut HashSet::new()))
    }
    /// Applications une fois les groupes ouverts.
    fn applications(&self, l: &[String]) -> Vec<String> {
        let (mut o, mut pile, mut vus) = (vec![], l.iter().rev().cloned().collect::<Vec<_>>(), HashSet::new());
        while let Some(n) = pile.pop() {
            if vus.insert(n.clone()) {
                match self.applis.get(&n) {
                    Some(g) if !g.is_empty() => pile.extend(g.iter().rev().cloned()),
                    _ => o.push(n),
                }
            }
        }
        o
    }
    /// Couples d'interfaces d'entrée et de sortie. Vide : aucun trafic possible.
    fn couples(&self, l: &Lue) -> Vec<(Vec<String>, Vec<String>)> {
        let creuse = |z: &Zones| z.as_ref().is_some_and(|l| l.is_empty());
        if creuse(&l.de) || creuse(&l.vers) || self.actives().is_empty() {
            return vec![];
        }
        let toutes = |z: &Zones| z.clone().unwrap_or_else(|| self.actives());
        let communes = l.de.is_none() || l.vers.is_none() || toutes(&l.de).iter().any(|k| toutes(&l.vers).contains(k));
        match l.sorte {
            Sorte::Intra => toutes(&l.de).into_iter().map(|k| (self.zones[k].ifs.clone(), self.zones[k].ifs.clone())).collect(),
            Sorte::Inter if communes => toutes(&l.de).into_iter().filter_map(|k| {
                let v: Vec<usize> = toutes(&l.vers).into_iter().filter(|x| *x != k).collect();
                (!v.is_empty()).then(|| (self.zones[k].ifs.clone(), self.ifs(&Some(v))))
            }).collect(),
            _ => vec![(self.ifs(&l.de), self.ifs(&l.vers))],
        }
    }

    /* ---------- NAT ---------- */

    /// Remplit le NAT du modèle et rend les redirections actives.
    fn traductions(&mut self) -> Vec<Dnat> {
        let rt = Routage::new(&self.ir);
        let (mut sources, mut dnats): (Vec<Regle>, Vec<Dnat>) = (vec![], vec![]);
        // Règles déjà vues : zones, zones de sortie, flux. La première qui correspond l'emporte.
        let mut vues: Vec<(Zones, Zones, Regle)> = vec![];
        for (k, e) in self.v.chemin("rulebase/nat/rules/entry").into_iter().enumerate() {
            let id = format!("N{}", k + 1);
            let lieu = format!("Règle {id}");
            let mut n = Regle { id: id.clone(), name: clean(&e.cle), on: !oui(e, "disabled"), comment: clean(e.t("description")), ..Default::default() };
            if !matches!(e.t("nat-type"), "" | "ipv4") {
                self.ir.point("manual", lieu, format!("NAT de type « {} », pour l'IPv6 : non repris.", dit(e.t("nat-type"))));
                continue;
            }
            let (s, d) = (self.bout(e, "source", ""), self.bout(e, "destination", ""));
            if s.v6 || d.v6 {
                self.ir.point("manual", lieu, "NAT limité à des adresses IPv6 : non repris.");
                continue;
            }
            (n.src, n.dst) = (s.noms, d.noms);
            n.svc = vec![match e.t("service") { "" => "any".into(), s => self.service(s, false) }];
            // Une seule valeur d'après l'éditeur ; une liste n'est jamais prise pour « any ».
            let liste = membres(e, "service");
            if !liste.is_empty() {
                n.svc = liste.iter().map(|s| self.service(s, false)).collect();
            }
            if self.avec_port_source(&n.svc) {
                n.flag("manual", "Port source exigé par le service, non repris.");
            }
            let ((de, _), (vers, _)) = (self.zones_de(e, "from"), self.zones_de(e, "to"));
            if de.as_ref().is_some_and(|l| l.is_empty()) || vers.as_ref().is_some_and(|l| l.is_empty()) {
                self.ir.point("verify", lieu, "NAT non écrit : aucune interface dans ses zones, il ne servait à rien.");
                continue;
            }
            n.sif = self.ifs(&de);
            n.dif = self.ifs(&vers);
            let sortie = clean(e.t("to-interface"));
            if !matches!(sortie.as_str(), "" | "any") {
                n.dif = vec![sortie];
            }
            let (vient, va) = (self.source_traduite(e, &mut n), e.enfant("destination-translation").or(e.enfant("dynamic-destination-translation")));
            n.to_src = vient.clone();
            let inverse = e.chemin("source-translation/static-ip").iter().any(|s| oui(s, "bi-directional"));
            let mut a_publier = vec![];
            if let Some(t) = va {
                let port = num(t.t("translated-port"));
                let cible = self.traduite(t.t("translated-address"));
                a_publier.push((Regle { to_dst: Some(cible), ..n.clone() }, port, de.clone(), vers.clone()));
            } else {
                n.keep = vient.is_none() && !e.a("source-translation");
                if vient.is_some() || n.keep {
                    sources.push(n.clone());
                }
            }
            if inverse {
                // Le sens inverse vaut depuis toutes les zones, vers l'adresse publique.
                match (vient, n.src.as_slice()) {
                    (Some(p), [prive]) if prive != "any" && !p.starts_with('@') => {
                        a_publier.push((Regle { id: format!("{id}B"), src: seul("any"), dst: vec![p], svc: n.svc.clone(), sif: self.ifs(&None), to_src: None, to_dst: Some(prive.clone()), ..n.clone() }, None, None, vers.clone()));
                    }
                    _ => self.ir.point("manual", lieu.clone(), "Sens entrant du NAT statique non repris : il faut une seule adresse interne et une seule adresse publique."),
                }
            }
            if va.is_some() {
                n.to_dst = Some(String::new());
            }
            let mut n = n.on.then_some(n);
            for (r, port, d, v) in a_publier {
                // Le sens inverse d'un NAT statique passe après le sens direct.
                if r.id.ends_with('B') {
                    vues.extend(n.take().map(|n| (de.clone(), vers.clone(), n)));
                }
                self.publier(r, port, &d, &v, &rt, &vues, &mut dnats);
            }
            vues.extend(n.map(|n| (de, vers, n)));
        }
        for d in &dnats {
            self.ir.nats.push(Regle { dif: vec![], ..d.n.clone() });
        }
        self.ir.nats.append(&mut self.perdues);
        self.ir.nats.extend(sources);
        dnats.retain(|d| d.n.on);
        dnats
    }
    /// Adresse de traduction : objet, ou adresse d'hôte même écrite avec un masque.
    fn traduite(&mut self, t: &str) -> String {
        if self.designe('a', t, false).is_none() {
            if let Some((a, _)) = cidr(t).filter(|_| !t.contains('-')) {
                return self.ir.nouvelle_addr(&n2ip(a), a, a);
            }
        }
        self.membre(t, false)
    }
    fn source_traduite(&mut self, e: &Noeud, n: &mut Regle) -> Option<String> {
        let t = e.enfant("source-translation")?;
        let lieu = format!("Règle {}", n.id);
        if let Some(s) = t.enfant("static-ip") {
            let o = self.traduite(s.t("translated-address"));
            if !self.ir.addr.get(&o).and_then(Addr::ip).is_some_and(|(a, b)| a == b) {
                self.ir.point("verify", lieu, "NAT statique d'un réseau : en sortie, un pool FortiGate ne garde pas forcément l'adresse de même rang. À vérifier.");
            }
            return Some(o);
        }
        let d = t.enfant("dynamic-ip-and-port").or(t.enfant("dynamic-ip"))?;
        if t.a("dynamic-ip") {
            self.ir.point("verify", lieu.clone(), "NAT par pool sans changement de port : écrit en pool ordinaire, qui peut changer le port source.");
        }
        if let Some(i) = d.enfant("interface-address") {
            let nom = clean(i.t("interface"));
            let voulue = i.t("ip");
            let brut = self.adresse_brute(voulue).unwrap_or(voulue.into());
            // « L'adresse de l'interface de sortie » n'est pas celle-ci quand la sortie est un tunnel : la nommer.
            let par_tunnel = self.ir.tunnel(&nom).is_some() || if n.dif.is_empty() { !self.ir.tunnels.is_empty() } else { n.dif.iter().any(|d| self.ir.tunnel(d).is_some()) };
            let connue = cidr(&brut).or_else(|| self.ips_tunnel.get(&nom).copied()).or_else(|| self.ir.ifaces.get(&nom).and_then(|i| i.ip));
            if let (true, Some((a, _))) = (par_tunnel, connue) {
                return Some(self.ir.nouvelle_addr(&n2ip(a), a, a));
            }
            return Some(match cidr(&brut) {
                Some((a, _)) if self.ir.ifaces.get(&nom).and_then(|i| i.ip).is_none_or(|x| x.0 != a) => self.ir.nouvelle_addr(&n2ip(a), a, a),
                _ => format!("@if:{nom}"),
            });
        }
        let l: Vec<String> = membres(d, "translated-address").iter().map(|m| self.traduite(m)).collect();
        if l.len() > 1 {
            self.ir.point("manual", lieu, format!("Plusieurs adresses de traduction : seule « {} » est reprise.", l[0]));
        }
        if l.is_empty() {
            n.flag("manual", "Adresse de traduction illisible.");
            return Some("Adresse_de_NAT_absente".into());
        }
        l.into_iter().next()
    }
    #[allow(clippy::too_many_arguments)]
    fn publier(&mut self, r: Regle, port: Option<i64>, de: &Zones, vers: &Zones, rt: &Routage, vues: &[(Zones, Zones, Regle)], o: &mut Vec<Dnat>) {
        let lieu = format!("Règle {}", r.id);
        let cible = r.to_dst.clone().unwrap_or_default();
        let (ivs, reste, atomes, tiv) = {
            let z = Resolveur::new(&self.ir);
            let (c, t) = (z.cote(&r.dst, false), z.un(&cible));
            (c.iv.clone(), c.all || c.missing || !c.op.is_empty(), z.svcs(&r.svc), if t.op.is_empty() && !t.missing { t.iv.first().copied() } else { None })
        };
        if reste || ivs.is_empty() || tiv.is_none() || self.ir.svc_inconnu(&r.svc) {
            let m = if tiv.is_none() { "l'adresse du serveur n'est pas une adresse fixe connue ici" } else if reste || ivs.is_empty() { "l'adresse publiée n'est pas fixe (« any », nom DNS ou objet illisible). Donner l'adresse publique, puis la refaire en VIP" } else { "son service est illisible" };
            let m = format!("{m}. Le serveur publié n'est plus joignable par elle.");
            if reste || ivs.is_empty() {
                self.ir.point("manual", lieu, format!("Redirection non convertie : {m}"));
            } else {
                let mut n = Regle { dif: vec![], ..r };
                n.flag("manual", m);
                self.perdues.push(n);
            }
            return;
        }
        let plusieurs = ivs.len() > 1;
        for (k, ext) in ivs.into_iter().enumerate() {
            let mut n = Regle { dst: vec![self.ir.nouvelle_addr(&nom_plage(ext), ext.0, ext.1)], ..r.clone() };
            if plusieurs {
                n.id = format!("{}.{}", r.id, k + 1);
            }
            if let Some(p) = port {
                let l: Vec<Atom> = [6, 17].into_iter().filter(|x| atomes.as_ref().is_none_or(|l| l.iter().any(|a| a.p == *x))).map(|x| Atom::new(x, p, p)).collect();
                let l = self.services(&l);
                n.to_dst_port = Some(if l.len() == 1 { l[0].clone() } else {
                    let g = format!("ports_{}", n.id);
                    self.ir.sgrp.set(&g, Groupe { members: l, comment: String::new() });
                    g
                });
            }
            let publique = rt.iface(ext.0, ext.1).and_then(|i| self.zone_de(&i));
            if let (Some(z), Some(l)) = (publique, vers) {
                if !l.contains(&z) {
                    self.ir.point("verify", lieu.clone(), format!("Redirection non écrite : d'après les routes, {} est dans la zone « {} », que cette règle ne vise pas. Elle ne servait donc à rien.", nom_plage(ext), self.zones[z].nom));
                    continue;
                }
            }
            // Une règle de NAT placée plus haut garde ses flux.
            let mut zones = de.clone().unwrap_or_else(|| self.actives());
            let mut prises: Vec<Prise> = vec![];
            {
                let z = Resolveur::new(&self.ir);
                let (s, d) = (z.cote(&n.src, false), Cote::de(ext));
                for (vd, vv, v) in vues.iter().filter(|_| n.on) {
                    if vv.as_ref().zip(publique).is_some_and(|(l, p)| !l.contains(&p)) {
                        continue;
                    }
                    let (vs, vt, vx) = (z.cote(&v.src, false), z.cote(&v.dst, false), z.svcs(&v.svc));
                    if !(overlaps(&vs, &s) && overlaps(&vt, &d) && s_over(sl(&vx), sl(&atomes))) {
                        continue;
                    }
                    let entier = publique.is_some() && covers(&vs, &s) && covers(&vt, &d) && s_cov(sl(&vx), sl(&atomes));
                    let touchee = |f: &usize| vd.as_ref().is_none_or(|l| l.contains(f));
                    if entier {
                        zones.retain(|f| !touchee(f));
                    } else if v.to_dst.is_none() {
                        let l: Vec<usize> = zones.iter().copied().filter(|f| touchee(f)).collect();
                        let svc = match (sl(&vx), sl(&atomes)) {
                            (Some(a), Some(b)) => Some(commun(a, b)),
                            (a, b) => a.or(b).map(<[Atom]>::to_vec),
                        };
                        prises.push((l, v.src.clone(), part(&vs, false, &s, &n.src).ok().flatten(), svc));
                    }
                }
            }
            if zones.is_empty() {
                self.ir.point("verify", lieu.clone(), "Redirection non écrite : une règle de NAT placée plus haut prend déjà tous ses flux.");
                continue;
            }
            let partout = de.is_none() && zones.len() == self.actives().len();
            n.sif = if partout { self.ifs(&None) } else { self.ifs(&Some(zones.clone())) };
            let zone = tiv.and_then(|t| rt.iface(t.0, t.1)).and_then(|i| self.zone_de(&i));
            if zone.is_none() {
                self.ir.point("manual", lieu.clone(), "Zone du serveur inconnue, faute de route vers lui : les règles qui l'autorisaient ne se retrouvent pas toutes sûrement.");
            }
            if n.to_src.as_ref().is_some_and(|t| t.starts_with('@')) {
                self.ir.point("verify", lieu.clone(), "Source et destination traduites ensemble : la source prend l'adresse de l'interface qui mène au serveur. À vérifier.");
            }
            let mut avant = vec![];
            for (l, src, commune, svc) in prises {
                let l: Vec<usize> = l.into_iter().filter(|f| zones.contains(f)).collect();
                if l.is_empty() {
                    continue;
                }
                let svc = svc.map_or(seul("any"), |a| self.services(&a));
                let src = self.objets_de(commune).unwrap_or(src);
                let mut r = Regle { id: format!("{}A", n.id), name: format!("Avant {}", n.id), pass: false, sif: self.ifs(&Some(l)), src, dst: n.dst.clone(), svc, comment: "NAT placé plus haut : pas de redirection".into(), lien: Lien::Vip(n.id.clone()), ..Default::default() };
                r.flag("info", format!("Ajoutée : une règle de NAT placée avant {} prenait ces flux sans les rediriger, ils n'atteignaient pas le serveur.", n.id));
                avant.push(r);
            }
            o.push(Dnat { n, de: zones, partout, ext, avant, zone });
        }
    }

    /* ---------- mise en ordre ---------- */

    /// Objets d'une part commune ; `None` : le champ reste tel quel.
    fn objets_de(&mut self, c: Option<Champ>) -> Option<Vec<String>> {
        match c? {
            Champ::Entier => None,
            Champ::Noms(l) => Some(l),
            Champ::Iv(l) => Some(l.into_iter().map(|v| self.ir.nouvelle_addr(&nom_plage(v), v.0, v.1)).collect()),
        }
    }
    /// Règle ordinaire, vue par les flux d'une redirection.
    fn dans_la_classe(&mut self, l: &Lue, d: &Dnat) -> Option<Regle> {
        let (mut sures, mut douteuses) = (vec![], false);
        for &f in &d.de {
            match l.vaut(f, d.zone) {
                Some(false) => {}
                Some(true) => sures.push(f),
                None => {
                    sures.push(f);
                    douteuses = true;
                }
            }
        }
        if sures.is_empty() {
            return None;
        }
        let mut r = l.r.clone();
        r.sif = if d.partout && sures.len() == d.de.len() { d.n.sif.clone() } else { self.ifs(&Some(sures)) };
        let (doute, atomes, inconnu, src) = {
            let z = Resolveur::new(&self.ir);
            let (s, ns) = (z.cote(&r.src, r.src_neg), z.cote(&d.n.src, false));
            if !s.missing && !overlaps(&s, &ns) {
                return None;
            }
            let (c, e) = (z.cote(&r.dst, r.dst_neg), Cote::de(d.ext));
            let doute = if covers(&c, &e) {
                None
            } else if c.missing || !c.op.is_empty() {
                Some("destination illisible ou donnée par un nom : elle ne dit pas si l'adresse publiée en fait partie")
            } else if overlaps(&c, &e) {
                Some("la règle ne visait qu'une partie des adresses publiées")
            } else {
                return None;
            };
            let inconnu = self.ir.svc_inconnu(&r.svc);
            let (a, b) = (if inconnu { None } else { z.svcs(&r.svc) }, z.svcs(&d.n.svc));
            let atomes = match (sl(&a), sl(&b)) {
                (Some(a), Some(b)) => Some(commun(a, b)),
                (a, b) => a.or(b).map(<[Atom]>::to_vec),
            };
            // Une VIP ne regarde pas la source : la règle se limite à celles que la redirection acceptait.
            (doute, atomes, inconnu, part(&s, r.src_neg, &ns, &d.n.src))
        };
        if atomes.as_ref().is_some_and(|l| l.is_empty()) {
            return None;
        }
        // Part indécidable : l'écriture le signale.
        if let Some(l) = self.objets_de(src.ok().flatten()) {
            (r.src, r.src_neg) = (l, false);
        }
        (r.dst, r.dst_neg) = (d.n.dst.clone(), false);
        r.lien = Lien::Vip(d.n.id.clone());
        r.svc = atomes.map_or(seul("any"), |l| self.services(&l));
        if let Some(m) = doute {
            r.flag("manual", format!("Redirection {} : {m}.", d.n.id));
        }
        if douteuses {
            r.flag("manual", format!("Redirection {} : zone du serveur inconnue, la règle ne s'y appliquait peut-être pas.", d.n.id));
        }
        if inconnu {
            r.flag("manual", format!("Redirection {} : service de la règle illisible, tous ses ports sont visés.", d.n.id));
        }
        r.flag("info", format!("Écrite vers l'adresse publiée par la redirection {}.", d.n.id));
        Some(r)
    }
    /// Règles par défaut : (autorise, journalise) dans une même zone, puis entre zones.
    fn defauts(&self) -> ((bool, bool), (bool, bool)) {
        let lit = |n: &str, usine: bool| {
            let l: Vec<&Noeud> = self.v.chemin("rulebase/default-security-rules/rules/entry").into_iter().filter(|e| e.cle == n).collect();
            l.first().map_or((usine, false), |e| (match e.t("action") { "" => usine, a => a == "allow" }, oui(e, "log-end") || oui(e, "log-start")))
        };
        (lit("intrazone-default", true), lit("interzone-default", false))
    }
    /// Une autorisation dont le NAT source change selon le flux : une part par règle de NAT, dans leur ordre, puis le
    /// reste. Les parts se suivent et autorisent toutes : ce qui passe ne change pas.
    fn decouper(&mut self, r: Regle, rt: &Routage) -> Vec<Regle> {
        if !r.pass {
            return vec![r];
        }
        let toutes = self.ifs(&Some(self.actives()));
        type Part = (String, Option<Vec<String>>, Option<Vec<String>>, Champ, Champ, Option<Vec<Atom>>);
        let (mut parts, mut complet): (Vec<Part>, bool) = (vec![], false);
        {
            let z = Resolveur::new(&self.ir);
            let plein = |l: &[String]| if l.is_empty() { toutes.clone() } else { l.to_vec() };
            // Interfaces que les routes rendent possibles pour ces adresses.
            let utiles = |l: &[String], noms: &[String], neg: bool| {
                let (l, d) = (plein(l), rt.deduire(&self.ir, &z, noms, neg));
                let i: Vec<String> = l.iter().filter(|x| d.contains(x)).cloned().collect();
                if i.is_empty() { l } else { i }
            };
            let (si, di) = (utiles(&r.sif, &r.src, r.src_neg), utiles(&r.dif, &r.dst, r.dst_neg));
            let (rs, rd, rv) = (z.cote(&r.src, r.src_neg), z.cote(&r.dst, r.dst_neg), z.svcs(&r.svc));
            for n in self.ir.nats.iter().filter(|n| n.on && n.to_dst.is_none() && !manuel(&n.flags)) {
                let communes = |a: &[String], b: &[String]| {
                    let b = plein(b);
                    let l: Vec<String> = a.iter().filter(|x| b.contains(x)).cloned().collect();
                    (l.len() == a.len(), l)
                };
                let ((ts, ls), (td, ld)) = (communes(&si, &n.sif), communes(&di, &n.dif));
                if ls.is_empty() || ld.is_empty() {
                    continue;
                }
                let (Ok(s), Ok(d)) = (part(&rs, r.src_neg, &z.cote(&n.src, false), &n.src), part(&rd, r.dst_neg, &z.cote(&n.dst, false), &n.dst)) else { return vec![r] };
                let (Some(s), Some(d)) = (s, d) else { continue };
                let nv = z.svcs(&n.svc);
                if sl(&nv).is_some() && self.ir.svc_inconnu(&r.svc) {
                    return vec![r];
                }
                let v = if s_cov(sl(&nv), sl(&rv)) { None } else { Some(match (sl(&nv), sl(&rv)) { (Some(a), Some(b)) => commun(a, b), (a, b) => a.or(b).map_or(vec![], <[Atom]>::to_vec) }) };
                if v.as_ref().is_some_and(|l| l.is_empty()) {
                    continue;
                }
                complet = ts && td && matches!((&s, &d), (Champ::Entier, Champ::Entier)) && v.is_none();
                parts.push((n.id.clone(), (!ts).then_some(ls), (!td).then_some(ld), s, d, v));
                if complet {
                    break;
                }
                if parts.len() > PARTS {
                    return vec![r];
                }
            }
        }
        let mut o = vec![];
        for (id, sif, dif, s, d, v) in parts {
            let mut x = Regle { lien: Lien::Source(Some(id)), ..r.clone() };
            x.sif = sif.unwrap_or(x.sif);
            x.dif = dif.unwrap_or(x.dif);
            for (c, noms, neg) in [(s, &mut x.src, &mut x.src_neg), (d, &mut x.dst, &mut x.dst_neg)] {
                if let Some(l) = self.objets_de(Some(c)) {
                    (*noms, *neg) = (l, false);
                }
            }
            if let Some(v) = v {
                x.svc = self.services(&v);
            }
            o.push(x);
        }
        if !complet {
            o.push(Regle { lien: Lien::Source(None), ..r });
        }
        if o.len() > 1 {
            o.iter_mut().for_each(|x| x.flag("info", "Découpée : son NAT source change selon le flux."));
        }
        o
    }
    fn ordonner(&mut self, lues: Vec<Lue>, dnats: Vec<Dnat>) {
        let ((intra, li), (inter, le)) = self.defauts();
        let defaut = |id: &str, pass: bool, log: bool, sif: Vec<String>, dif: Vec<String>| Regle { id: id.into(), name: id.into(), pass, log, sif, dif, comment: "Règle par défaut de PAN-OS".into(), ..Default::default() };
        let mut sortie: Vec<Regle> = vec![];
        for d in &dnats {
            sortie.extend(d.avant.iter().cloned());
            let mut vues = 0;
            for l in &lues {
                if let Some(r) = self.dans_la_classe(l, d) {
                    vues += usize::from(r.on && r.pass);
                    sortie.push(r);
                }
            }
            if vues == 0 {
                self.ir.point("info", format!("Redirection {}", d.n.id), "Aucune règle ne l'autorisait.");
            }
            let base = |id: String, pass: bool, log: bool, sif: Vec<String>| {
                let mut r = Regle { src: d.n.src.clone(), dst: d.n.dst.clone(), svc: d.n.svc.clone(), lien: Lien::Vip(d.n.id.clone()), ..defaut(&id, pass, log, sif, vec![]) };
                r.flag("info", format!("Ajoutée : fin de la redirection {}, d'après les règles par défaut.", d.n.id));
                r
            };
            if let Some(z) = d.zone.filter(|z| d.de.contains(z) && intra != inter) {
                sortie.push(base(format!("{}Z", d.n.id), intra, li, self.zones[z].ifs.clone()));
            }
            sortie.push(base(format!("{}F", d.n.id), inter, le, d.n.sif.clone()));
        }
        // Adresses publiées dont la zone, avant traduction, est connue.
        let rt = Routage::new(&self.ir);
        let publiees: Vec<(Iv, usize)> = dnats.iter().filter_map(|d| Some((d.ext, self.zone_de(&rt.iface(d.ext.0, d.ext.1)?)?))).collect();
        for l in &lues {
            let mut r = l.r.clone();
            let c = self.couples(l);
            if c.is_empty() {
                r.flag("info", "Aucune interface dans ses zones : elle ne correspondait à aucun trafic.");
                r.vider();
                sortie.push(r);
                continue;
            }
            // Sans traduction, cette adresse mène à une autre zone que celle de la règle : elle n'y sert à rien.
            if let (Some(v), false) = (&l.vers, r.dst_neg) {
                let hors = Cote { iv: merge(&publiees.iter().filter(|(_, z)| !v.contains(z)).map(|x| x.0).collect::<Vec<_>>()), ..Default::default() };
                let z = Resolveur::new(&self.ir);
                // Groupes et plages compris, s'ils ne contiennent que de telles adresses.
                let ailleurs = |n: &String| {
                    let c = z.un(n);
                    !c.missing && c.op.is_empty() && !c.iv.is_empty() && covers(&hors, &c)
                };
                let reste: Vec<String> = r.dst.iter().filter(|n| !ailleurs(n)).cloned().collect();
                if reste.is_empty() && !r.dst.is_empty() && sortie.iter().any(|x| x.id == r.id) {
                    continue;
                }
                if !reste.is_empty() {
                    r.dst = reste;
                }
            }
            let parts: Vec<Regle> = c.into_iter().flat_map(|(sif, dif)| self.decouper(Regle { sif, dif, ..r.clone() }, &rt)).collect();
            let plusieurs = parts.len() > 1;
            for (k, x) in parts.into_iter().enumerate() {
                let id = if plusieurs { format!("{}.{}", r.id, k + 1) } else { r.id.clone() };
                sortie.push(Regle { id, ..x });
            }
        }
        if intra != inter {
            for k in self.actives() {
                let z = &self.zones[k];
                let mut r = defaut("intrazone-default", intra, li, z.ifs.clone(), z.ifs.clone());
                r.name = format!("intrazone {}", z.nom);
                sortie.extend(self.decouper(r, &rt));
            }
        }
        // Le refus implicite du FortiGate suffit sinon.
        if inter || le {
            let t = self.ifs(&None);
            sortie.extend(self.decouper(defaut("interzone-default", inter, le, t.clone(), t), &rt));
        }
        if inter {
            self.ir.point("verify", "Règles par défaut", "La règle interzone-default avait été passée en « allow » : tout ce qu'aucune règle ne refuse reste ouvert, comme à l'origine.");
        }
        self.ir.rules = sortie;
    }

    /* ---------- IPv6 ---------- */

    /// Y a-t-il une interface, une route ou une règle IPv6 à convertir ?
    fn a_six(&self) -> bool {
        self.cite6 || !self.six.ifaces.is_empty() || !self.six.routes.is_empty()
    }
    fn etat6(&self) -> (Etat6, String) {
        let active = |n: &String| self.ir.ifaces.get(n).is_some_and(|i| !i.off);
        crate::six::lit_panos::etat(self.dev, self.six.ifaces.iter().any(|(n, i)| active(n) && !i.notes.iter().any(|m| m.starts_with("IPv6 non activé"))))
    }
    /// Routes de la table retenue. Appelée par `routes`.
    fn routes6(&mut self) {
        // Une interface d'un autre système virtuel n'a rien à faire ici.
        let (ir, mut l) = (&self.ir, Carte::new());
        self.six.ifaces.iter().filter(|x| ir.ifaces.has(x.0)).for_each(|(n, i)| l.set(n, i.clone()));
        self.six.ifaces = l;
        let (v, x) = (self.v, self.x);
        let brut = move |n: &str| v.chemin("address/entry").into_iter().chain(x.chemin("shared/address/entry")).find(|e| e.cle == n).map(|e| e.t("ip-netmask").to_string());
        if let Some(t) = self.table {
            crate::six::lit_panos::routes(&mut self.ir, &mut self.six, t, brut);
        }
        let autres = self.autres_tables.iter().filter(|t| !t.chemin("routing-table/ipv6/static-route/entry").is_empty()).count();
        if autres > 0 {
            self.ir.point("manual", "Routes", format!("{RISQUE}routes IPv6 de {autres} autre(s) table(s) de routage non écrites : à refaire en VRF ou en VDOM."));
        }
        crate::six::lit_panos::sans_clair(&mut self.ir, &mut self.six);
    }
    /// Remplit `ir.six`. Le NAT IPv6 n'est pas repris, donc une règle ne se découpe pas. L'ordre est celui d'origine.
    fn six(&mut self) {
        if !self.a_six() {
            return;
        }
        (self.six.etat, self.six.pourquoi) = self.etat6();
        let mut sortie = vec![];
        for l in std::mem::take(&mut self.lues6) {
            let c = self.couples(&l);
            if c.is_empty() {
                let mut r = l.r;
                r.flag("info", "Aucune interface dans ses zones : elle ne correspondait à aucun trafic.");
                r.vider();
                sortie.push(r);
                continue;
            }
            let plusieurs = c.len() > 1;
            for (k, (sif, dif)) in c.into_iter().enumerate() {
                let id = if plusieurs { format!("{}.{}", l.r.id, k + 1) } else { l.r.id.clone() };
                sortie.push(Regle { id, sif, dif, ..l.r.clone() });
            }
        }
        let ((intra, li), (inter, le)) = self.defauts();
        let defaut = |id: &str, pass: bool, log: bool, sif: Vec<String>, dif: Vec<String>| Regle { id: id.into(), name: id.into(), pass, log, sif, dif, comment: "Règle par défaut de PAN-OS".into(), ..Default::default() };
        if intra != inter {
            for k in self.actives() {
                let z = &self.zones[k];
                sortie.push(Regle { name: format!("intrazone {}", z.nom), ..defaut("intrazone-default", intra, li, z.ifs.clone(), z.ifs.clone()) });
            }
        }
        if inter || le {
            let t = self.ifs(&None);
            sortie.push(defaut("interzone-default", inter, le, t.clone(), t));
        }
        let siennes: HashSet<u128> = self.six.ifaces.values().flat_map(|i| &i.adresses).map(|a| a.0).collect();
        self.six.addr.values_mut().filter(|o| matches!(o.genre, Genre6::Ip(a, b) if a == b && siennes.contains(&a))).for_each(|o| o.fw = true);
        // Seules les routes IPv6 rangées dans la table IPv4 restent à dire.
        if self.six.etat != Etat6::Inactif {
            self.vues_v6.retain(|m| m.starts_with("route "));
            self.v6.clear();
        }
        joindre(&mut self.ir, std::mem::take(&mut self.six), sortie);
    }

    /* ---------- routes ---------- */

    fn routes(&mut self) {
        let mut tables: Vec<(String, &Noeud)> = self.dev.chemin("network/virtual-router/entry").into_iter().map(|e| (clean(&e.cle), e)).collect();
        for l in self.dev.chemin("network/logical-router/entry") {
            tables.extend(l.chemin("vrf/entry").into_iter().map(|e| (format!("{}/{}", clean(&l.cle), clean(&e.cle)), e)));
        }
        let siennes = |e: &Noeud| membres(e, "interface").iter().filter(|i| self.ir.ifaces.has(i)).count();
        let poids: Vec<usize> = tables.iter().map(|t| siennes(t.1)).collect();
        let max = poids.iter().copied().max().unwrap_or(0);
        // Table du système virtuel : celle qui porte le plus de ses interfaces, puis celle qu'il importe.
        let importees: Vec<String> = ["virtual-router", "logical-router"].iter().flat_map(|c| self.v.chemin(&format!("import/network/{c}/member"))).map(|m| clean(&m.texte)).collect();
        let importee = |k: &usize| tables.get(*k).is_some_and(|t| importees.iter().any(|i| Some(i.as_str()) == t.0.split('/').next()));
        let au_mieux = || (0..tables.len()).filter(|&k| poids[k] == max);
        let plusieurs = self.x.chemin("devices/entry/vsys/entry").len() > 1;
        let principal = au_mieux().find(importee).or_else(|| au_mieux().next()).unwrap_or(0);
        // Une table qui ne porte rien d'ici est celle d'un autre système virtuel.
        let sienne = max > 0 || !plusieurs || importee(&principal);
        if !sienne {
            self.ir.point("manual", "Routes", "Aucune table de routage ne porte une interface de ce système virtuel : aucune route écrite, même par défaut.");
        }
        self.table = tables.get(principal).filter(|_| sienne).map(|t| t.1);
        let utiles: Vec<usize> = (0..tables.len()).filter(|&k| (k == principal && sienne) || poids[k] > 0).collect();
        if utiles.len() > 1 {
            let autres: Vec<String> = utiles.iter().filter(|k| **k != principal).map(|k| tables[*k].0.clone()).collect();
            self.ir.point("manual", "Routes", format!("{RISQUE}{} tables de routage séparées : seules les routes de « {} » sont écrites. À refaire en VRF ou en VDOM : {}. Leurs réseaux, isolés à l'origine, se retrouvent dans la table commune.", utiles.len(), tables[principal].0, premiers(&autres, 8)));
        }
        self.autres_tables = utiles.iter().filter(|k| **k != principal).map(|k| tables[*k].1).collect();
        let ailleurs: HashSet<String> = utiles.iter().filter(|k| **k != principal).flat_map(|k| membres(tables[*k].1, "interface")).filter(|i| self.ir.tunnel(i).is_some()).collect();
        let (mut surveillees, mut secours) = (vec![], HashSet::new());
        for k in utiles {
            let (table, e) = &tables[k];
            let mut l: Vec<(Route, i64)> = vec![];
            for r in e.chemin("routing-table/ip/static-route/entry") {
                let lieu = format!("Route {}", clean(&r.cle));
                let dest = self.adresse_brute(r.t("destination")).unwrap_or(r.t("destination").into());
                let Some((net, len)) = cidr(&dest).map(|(a, l)| (net_start(a, l), l)) else {
                    if est_v6(&dest) {
                        self.vues_v6.push(format!("route {}", dit(&dest)));
                        continue;
                    }
                    self.ir.point("manual", lieu, format!("{RISQUE}destination « {} » illisible : route non reprise, ce trafic suivrait une route plus large.", dit(&dest)));
                    continue;
                };
                // Une route gardée hors de la table active ne sert à aucun trafic ordinaire.
                let inerte = if !r.chemin("route-table/no-install").is_empty() || oui(r, "no-install") || r.chemin("option/no-install").iter().any(|n| n.texte.trim() != "no") { "non installée (no-install)" } else if !r.chemin("route-table/multicast").is_empty() { "réservée au multicast" } else { "" };
                if !inerte.is_empty() {
                    self.ir.point("verify", lieu, format!("Route vers {}/{len} {inerte} : sans effet sur le trafic ordinaire, non écrite.", n2ip(net)));
                    continue;
                }
                let suite = if len > 0 { "Ce trafic suivrait une route plus large, souvent la route par défaut." } else { "Il n'y a plus de route par défaut par là." };
                let vide = Noeud::default();
                let saut = r.enfant("nexthop").unwrap_or(&vide);
                let brut = self.adresse_brute(saut.t("ip-address")).unwrap_or(saut.t("ip-address").into());
                let gw = cidr(&brut).map(|c| c.0);
                let mut ifc = clean(r.t("interface"));
                let noire = saut.a("discard");
                if !noire && gw.is_none() && (ifc.is_empty() || !saut.enfants.iter().all(|n| n.nom == "none")) {
                    let m = if saut.enfants.iter().any(|n| matches!(n.nom.as_str(), "next-vr" | "next-lr")) { "elle passe par une autre table de routage" } else { "passerelle illisible" };
                    self.ir.point("manual", lieu, format!("{RISQUE}route vers {}/{len} non reprise : {m}. {suite}", n2ip(net)));
                    continue;
                }
                if !ifc.is_empty() && !self.ir.ifaces.has(&ifc) {
                    self.ir.point("manual", lieu, format!("{}route vers {}/{len} non reprise : son interface « {} » ne fait pas partie de ce système virtuel. {suite}", if len > 0 { RISQUE } else { "" }, n2ip(net), dit(&ifc)));
                    continue;
                }
                if let (true, false, Some(i)) = (ifc.is_empty(), noire, gw.and_then(|g| lit_panos_vpn::raccorde(&self.ir, &self.ips_tunnel, g))) {
                    ifc = i;
                }
                if r.enfant("path-monitor").is_some_and(|p| oui(p, "enable")) {
                    surveillees.push(format!("{}/{len}", n2ip(net)));
                }
                let distance = num(r.t("admin-dist")).unwrap_or(10);
                l.push((Route { on: true, net, len, gw, ifc, comment: clean(&r.cle), blackhole: noire, distance }, num(r.t("metric")).unwrap_or(10)));
            }
            // À destination égale, la plus petite distance puis la plus petite métrique servait seule.
            let rang = |x: &(Route, i64)| (x.0.distance, x.1);
            for (i, x) in l.iter().enumerate() {
                let devant = l.iter().enumerate().find(|(j, y)| (y.0.net, y.0.len) == (x.0.net, x.0.len) && (rang(y) < rang(x) || (rang(y) == rang(x) && *j < i)));
                let tunnel = |r: &Route| lit_panos_vpn::par_tunnel(&self.ir, r);
                if let Some(n) = devant.filter(|_| k == principal).and_then(|_| tunnel(&x.0)) {
                    secours.insert(n);
                }
                if let Some(n) = devant.filter(|d| k == principal && !d.1.0.blackhole && tunnel(&d.1.0).is_none()).and_then(|_| tunnel(&x.0)) {
                    self.ir.point("manual", format!("Route {}", x.0.comment), format!("{RISQUE}route de secours vers {}/{} par le tunnel « {n} » non écrite : si la route principale tombe, ce trafic suivrait une route plus large, peut-être en clair. À refaire avec distance et priorité.", n2ip(x.0.net), x.0.len));
                } else if devant.is_some() {
                    self.ir.point("verify", format!("Route {}", x.0.comment), format!("Route de secours vers {}/{} non écrite : FortiGate l'aurait utilisée en même temps que la principale. À refaire avec distance et priorité.", n2ip(x.0.net), x.0.len));
                } else if k == principal {
                    self.ir.routes.push(x.0.clone());
                } else {
                    self.ir.routes_perdues.push(Route { comment: format!("{table} {}", x.0.comment), ..x.0.clone() });
                }
            }
        }
        if !surveillees.is_empty() {
            self.ir.point("verify", "Routes", format!("Surveillance de chemin (path-monitor) non reprise pour {} : à refaire avec un link-monitor.", premiers(&surveillees, 10)));
        }
        // Un réseau d'adresse secondaire est raccordé lui aussi.
        let mut raccordes = vec![];
        for i in self.ir.ifaces.values() {
            raccordes.extend(i.secondaires.iter().map(|&(a, len)| Route { on: true, net: net_start(a, len), len, gw: None, ifc: i.name.clone(), comment: "Adresse secondaire".into(), blackhole: false, distance: 0 }));
        }
        self.ir.routes_perdues.extend(raccordes);
        // La route par défaut dit quel côté est externe.
        let par_defaut: Vec<String> = self.ir.routes_lues().filter(|r| r.len == 0 && !r.blackhole).filter_map(|r| self.ir.route_if(r)).collect();
        for n in par_defaut {
            if let Some(i) = self.ir.ifaces.get_mut(&n).filter(|i| !matches!(i.genre, TypeIf::Autre(_) | TypeIf::Boucle | TypeIf::Tunnel)) {
                i.wan = true;
            }
        }
        lit_panos_vpn::router(&mut self.ir, &self.ips_tunnel, &ailleurs, &secours);
        // Le tunnel n'existe pas sur la cible : sans ce trou noir, son trafic partirait en clair par la route par défaut.
        let (mut perdues, mut par) = (vec![], vec![]);
        for k in 0..self.ir.routes.len() {
            let r = &self.ir.routes[k];
            let i = if r.blackhole { None } else { self.ir.route_if(r) };
            if i.and_then(|i| self.ir.ifaces.get(&i)).is_some_and(|i| i.genre == TypeIf::Autre("Tunnel".into())) {
                let r = &mut self.ir.routes[k];
                perdues.push(r.clone());
                par.push(format!("{}/{} par {}", n2ip(r.net), r.len, r.ifc));
                (r.blackhole, r.gw, r.ifc) = (true, None, String::new());
            }
        }
        if !par.is_empty() {
            self.ir.point("manual", "VPN", format!("Routes par un tunnel non repris : {}. Écrites en « blackhole » pour que rien ne parte en clair, à refaire avec le tunnel.", premiers(&par, 10)));
        }
        // Son propre réseau était joint par lui : même garde.
        let siens = tables.get(principal).filter(|_| sienne).map_or(vec![], |t| membres(t.1, "interface"));
        let nus: Vec<(String, i64, i64)> = self.ir.ifaces.values().filter(|i| i.genre == TypeIf::Autre("Tunnel".into()) && siens.contains(&i.name)).flat_map(|i| i.ip.iter().chain(&i.secondaires).map(|&(a, l)| (i.name.clone(), net_start(a, l), l))).collect();
        for (i, net, len) in nus {
            let pris = self.ir.routes.iter().any(|r| (r.net, r.len) == (net, len)) || self.ir.tunnels.iter().any(|t| t.routes.iter().flatten().any(|r| *r == (net, len)));
            if !pris {
                self.ir.routes.push(Route { on: true, net, len, gw: None, ifc: String::new(), comment: format!("Réseau de {i}"), blackhole: true, distance: 0 });
                self.ir.point("verify", "VPN", format!("Réseau {}/{len} de l'interface « {i} », non reprise : écrit en « blackhole » pour que rien ne parte en clair.", n2ip(net)));
            }
        }
        self.ir.routes_perdues.extend(perdues);
        self.routes6();
    }

    /* ---------- ce qui n'est pas repris ---------- */

    fn bilan(&mut self) {
        let (x, dev, v) = (self.x, self.dev, self.v);
        let nb = |n: &Noeud, c: &str| n.chemin(c).len();
        // Règles poussées par Panorama : visibles ici, ou seulement annoncées.
        let poussees = ["pre-rulebase", "post-rulebase"].iter().any(|c| v.a(c)) || !x.chemin("panorama/vsys/entry").is_empty() || dev.a("template-config") || x.a("template-config");
        let serveur = ["deviceconfig/system/panorama-server", "deviceconfig/system/panorama/local-panorama/panorama-server", "deviceconfig/system/panorama/cloud-service"].iter().any(|c| nb(dev, c) > 0);
        if poussees || serveur {
            self.ir.point("manual", "Panorama", format!("{RISQUE}cet équipement est géré par Panorama. Les règles, objets et réseaux qu'il pousse {} : des blocages peuvent manquer. Exporter la configuration fusionnée du pare-feu, puis comparer avec Policies à l'écran.", if poussees { "sont en partie dans le fichier, mais ne sont pas lus" } else { "ne sont pas dans ce fichier" }));
        }
        for (c, quoi) in [("network/ike/gateway/entry", "Passerelles IKE"), ("network/tunnel/gre/entry", "Tunnels GRE"), ("network/tunnel/global-protect-gateway/entry", "GlobalProtect")] {
            // Une passerelle citée par un tunnel est traitée avec lui.
            let l: Vec<String> = dev.chemin(c).iter().filter(|e| c != "network/ike/gateway/entry" || !dev.chemin("network/tunnel/ipsec/entry/auto-key/ike-gateway/entry").iter().any(|g| g.cle == e.cle)).map(|e| dit(&e.cle)).collect();
            if !l.is_empty() {
                self.ir.point("manual", "VPN", format!("{quoi} non repris : {}. À refaire à la main, clés comprises.", premiers(&l, 12)));
            }
        }
        for c in ["portal", "gateway"].into_iter().filter(|c| nb(v, &format!("global-protect/global-protect-{c}/entry")) > 0) {
            self.ir.point("manual", "VPN", format!("GlobalProtect ({}) non repris : l'accès des postes nomades est à refaire.", if c == "portal" { "portail" } else { "passerelle" }));
        }
        if dev.chemin("deviceconfig/high-availability").iter().any(|h| oui(h, "enabled")) {
            self.ir.point("manual", "Haute disponibilité", "Non reprise : à refaire avec le mécanisme du FortiGate.");
        }
        let mut dyna = vec![];
        for t in dev.chemin("network/virtual-router/entry/protocol").into_iter().chain(dev.chemin("network/logical-router/entry/vrf/entry")) {
            for (c, quoi) in [("bgp", "BGP"), ("ospf", "OSPF"), ("ospfv3", "OSPFv3"), ("rip", "RIP"), ("multicast", "multicast")] {
                if t.enfant(c).is_some_and(|p| oui(p, "enable")) {
                    dyna.push(quoi.to_string());
                }
            }
        }
        if !dyna.is_empty() {
            self.ir.point("manual", "Routage dynamique", format!("Non repris : {}. Les réseaux appris manquent, et les interfaces déduites des routes sont à vérifier.", premiers(&uniq(dyna), 6)));
        }
        lit_panos_vpn::risques(&mut self.ir, dev, v);
        let pbf = v.chemin("rulebase/pbf/rules/entry").iter().filter(|e| !oui(e, "disabled")).count();
        if pbf > 0 {
            self.ir.point("manual", "Routage par règle", format!("{pbf} règle(s) PBF non reprise(s) : leur trafic suit la table de routage. À refaire en « policy route »."));
        }
        for (c, quoi) in [("network/dhcp/interface/entry", "Serveurs et relais DHCP"), ("network/dns-proxy/entry", "Mandataires DNS"), ("network/qos/interface/entry", "QoS"), ("network/sdwan-interface-profile/entry", "SD-WAN"), ("network/profiles/zone-protection-profile/entry", "Protections de zone"), ("network/profiles/interface-management-profile/entry", "Profils d'accès d'administration")] {
            if nb(dev, c) > 0 {
                self.ir.skipped.push((quoi.into(), nb(dev, c)));
            }
        }
        for (c, quoi) in [("decryption", "Règles de déchiffrement TLS"), ("application-override", "Règles d'application imposée"), ("authentication", "Règles d'authentification"), ("captive-portal", "Règles de portail captif"), ("qos", "Règles de QoS"), ("dos", "Règles de protection DoS"), ("sdwan", "Règles SD-WAN"), ("tunnel-inspect", "Règles d'inspection de tunnel"), ("network-packet-broker", "Règles de renvoi de paquets")] {
            let k = nb(v, &format!("rulebase/{c}/rules/entry"));
            if k > 0 {
                self.ir.skipped.push((quoi.into(), k));
            }
        }
        for (c, quoi) in [("application", "Applications personnalisées"), ("application-filter", "Filtres d'applications"), ("external-list", "Listes externes"), ("schedule", "Plannings"), ("profiles", "Profils de sécurité"), ("profile-group", "Groupes de profils"), ("log-settings", "Envoi des journaux"), ("certificate", "Certificats"), ("authentication-profile", "Profils d'authentification"), ("server-profile", "Serveurs d'authentification et de journaux")] {
            let k = [Some(v), x.enfant("shared")].into_iter().flatten().flat_map(|n| n.chemin(c)).map(|n| n.enfants.iter().map(|e| if e.nom == "entry" { 1 } else { e.enfants.len() }).sum::<usize>()).sum();
            if k > 0 {
                self.ir.skipped.push((quoi.into(), k));
            }
        }
        if nb(x, "mgt-config/users/entry") > 0 {
            self.ir.skipped.push(("Comptes d'administration".into(), nb(x, "mgt-config/users/entry")));
        }
        if self.v6.iter().next().is_some() || !self.vues_v6.is_empty() {
            let l = uniq(std::mem::take(&mut self.vues_v6));
            self.ir.point("manual", "IPv6", format!("Non repris, et retiré des règles et des groupes : {}.", premiers(&l, 12)));
        }
        self.ir.point("verify", "Fichier", "Lecture de Palo Alto codée d'après la documentation et des exemples publiés par l'éditeur, à confirmer avec un vrai export : relire chaque règle. App-ID, utilisateurs et profils d'inspection n'ont pas été repris.");
    }
}

/// `443`, `80,443` ou `1000-2000,8080`.
fn liste_ports(s: &str) -> Option<Vec<(i64, i64)>> {
    let l: Option<Vec<(i64, i64)>> = s.split(',').map(str::trim).filter(|p| !p.is_empty()).map(|p| {
        let (a, b) = p.split_once('-').unwrap_or((p, p));
        num(a.trim()).zip(num(b.trim())).filter(|(a, b)| a <= b && (0..=65535).contains(a) && *b <= 65535)
    }).collect();
    l.filter(|l| !l.is_empty())
}

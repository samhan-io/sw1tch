//! Accès distant : VPN SSL FortiGate vers F5 BIG-IP APM.
//!
//! Aucune documentation ne décrit l'écriture d'une politique d'accès complète en texte. La conversion
//! produit donc un fichier `tmsh` avec les objets indépendants (profils SSL, ACL, serveurs LDAP et RADIUS),
//! et des étapes ordonnées pour le reste. L'accès reste fermé tant que ces étapes ne sont pas faites.
//!
//! Une authentification ou un contrôle de poste non repris bloque (« BLOQUÉ ») ; une restriction réseau
//! perdue laisse ouvert et se signale (« ACCÈS ÉLARGI »).

mod acl;
mod etapes;
mod lit;
mod rejeu;
mod voies;

use crate::acces::{Identite, Portail, RegleAuth, Signet, VpnSsl};
use crate::adc::ecrit_f5::versions;
use crate::adc::modele::Versions;
use crate::adc::{cite, csv, est_ip, nom_dns, visible, Noms};
use crate::modele::{marque, point, Fichier, Ir, Marque, Point, PLACE_A};
use crate::outils::*;
use crate::utilisateurs::{sur, termes_acces, Annuaire, Canal, Terme};
use acl::{Acl, Acte, Entree, Flux, Origine, FINALE};
use lit::{adresses, Brut, Cible, Politique, Sens};
use crate::lit_fgt::Fin;
use voies::Voies;
use std::fmt::Write;

/// Conf fictive pour la démonstration et les tests.
pub const EXEMPLE: &str = include_str!("../../exemples/fortigate-vpn-ssl.txt");
pub const CONF: &str = "f5-apm.conf";
pub const ETAPES: &str = "etapes-apm.txt";
const BLOQUE: &str = "BLOQUÉ : ";
const ELARGI: &str = "ACCÈS ÉLARGI";
const C: &str = "/Common/";

/// Nom lu dans la source, sans identifiant ni caractère de contrôle : il ne peut pas ajouter une ligne.
fn nom(s: &str) -> String {
    tronque(&visible(&sur(s)), 120)
}
/// Valeur recopiée entre guillemets, sauf si elle porte un identifiant.
fn valeur(s: &str) -> String {
    if sur(s) == "(valeur masquée)" { PLACE_A.into() } else { cite(s) }
}
/// Texte qui peut entrer dans une expression sans être interprété.
fn inerte(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || matches!(c, ' ' | '=' | ',' | '.' | '-' | '_' | '@' | '\''))
}

/// Nom que la cible pourrait comparer comme un nombre : `1e3`, `0x10`, `1.0`, `inf`… vaudraient d'autres comptes.
fn numerique(s: &str) -> bool {
    let t = s.trim().trim_start_matches(['+', '-']).to_lowercase();
    t.parse::<f64>().is_ok() || ["0x", "0b", "0o", "0d"].iter().any(|p| t.strip_prefix(p).is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_hexdigit() || c == '_')))
}
/// Compte dont le refus s'écrit sans risque : « 10 » viserait aussi « 010 », ce qui ne fait que refuser plus.
fn ecrivable(n: &str) -> bool {
    inerte(n) && (!numerique(n) || chiffres(n))
}
/// DN sans espace autour des virgules ni des « = », comme l'annuaire le renvoie.
fn dn_net(dn: &str) -> String {
    if dn.contains('\\') || dn.contains('"') {
        return dn.into();
    }
    dn.split(',').map(|p| p.split_once('=').map_or(p.trim().to_string(), |(a, b)| format!("{}={}", a.trim(), b.trim()))).collect::<Vec<_>>().join(",")
}

/// Début d'une liste, et combien il en manque.
fn premiers(l: &[String], n: usize) -> String {
    let plus = l.len().saturating_sub(n);
    format!("{}{}", crate::outils::premiers(l, n), if plus > 0 { format!(" et {plus} autre{}", if plus > 1 { "s" } else { "" }) } else { String::new() })
}

/// Un élément de la source, et ce qu'il devient.
pub struct Element {
    pub genre: &'static str,
    pub lieu: String,
    pub nom: String,
    pub vers: String,
    pub marques: Vec<Marque>,
}
pub struct Resultat {
    /// Texte pour la cible, puis étapes à faire à la main.
    pub fichiers: [Fichier; 2],
    pub elements: Vec<Element>,
    pub points: Vec<Point>,
}

/* ---------- plan ---------- */

/// Serveur d'authentification cité par une politique, utilisable sur la cible.
struct Serveur {
    /// Nom dans la source.
    source: String,
    objet: String,
    ldap: Option<Annuaire>,
    /// Comptes à refuser avant tout : leur seul mot de passe ne suffit pas.
    refuses: Vec<String>,
    /// Portails, dans l'ordre où la source les choisit. La première branche vraie l'emporte.
    branches: Vec<Branche>,
}
enum Issue {
    Portail(usize),
    Refus(String),
}
struct Branche {
    qui: String,
    terme: Terme,
    /// Réseaux d'où la connexion est admise, contrôles à refaire.
    conditions: Vec<String>,
    issue: Issue,
    /// ACL que seule cette branche donne, avec le groupe en plus qui y donne droit.
    acl: Vec<(Option<Terme>, Vec<String>)>,
}
/// Ce qu'il faut remplir pour recevoir les ACL qui autorisent une identité.
#[derive(Clone, PartialEq)]
enum Statut {
    /// Être membre, rien de plus.
    Libre,
    /// Passer par une branche qui vérifie ces conditions.
    Conditions(Vec<String>),
    /// La cible ne sait pas les vérifier : personne ne les reçoit.
    Jamais,
}
struct PlanPortail {
    portail: Portail,
    /// Nom court, pour les objets de la cible.
    objet: String,
    /// Plages d'adresses ; vide : pas de tunnel.
    pool: Option<String>,
    plages: Vec<Iv>,
    /// `None` : tout passe par le tunnel.
    partage: Option<Vec<Iv>>,
    /// Les politiques traduisaient l'adresse du poste : toutes, aucune, ou certaines.
    nat: (bool, bool),
    nat_pools: Vec<String>,
    signets: Vec<(Signet, Cible)>,
}
struct Droit {
    acl: String,
    qui: Identite,
    refus: bool,
}
struct Plan<'a> {
    ir: &'a Ir,
    v: &'a VpnSsl,
    b: &'a Brut,
    voies: Voies,
    noms: Noms,
    serveurs: Vec<Serveur>,
    portails: Vec<PlanPortail>,
    acls: Vec<Acl>,
    /// ACL et identités à qui l'affecter.
    droits: Vec<Droit>,
    statuts: Vec<(Identite, Terme, Statut)>,
    /// ACL pour toutes les sessions.
    communes: Vec<String>,
    /// Ne pas ouvrir avant d'avoir réglé ceci.
    blocages: Vec<String>,
    a_completer: Vec<String>,
    /// À ajouter à la main dans les ACL avant l'ouverture.
    complements: Vec<String>,
    source: Source,
    /// Comptes locaux à recréer, et groupes qui les contiennent.
    locaux: Vec<String>,
}
/// D'où la connexion est permise.
enum Source {
    Libre,
    /// Aucune adresse : fermé dans la source.
    Personne,
    Reseau(String),
    Seulement(Vec<String>),
    ToutSauf(Vec<String>),
}
fn prefixes(l: &[Iv]) -> Vec<String> {
    l.iter().flat_map(|&v| crate::vpn::reseaux(v)).map(|(a, l)| format!("{}/{l}", n2ip(a))).collect()
}

/// Ce qu'une identité devient : termes utilisables, et raisons pour les autres.
fn termes(ir: &Ir, b: &Brut, q: &Identite) -> (Vec<Terme>, Vec<String>) {
    let l = match termes_acces(ir, q.groupe, &q.nom, "") {
        Ok(l) => l,
        Err(m) => return (vec![], vec![visible(&m)]),
    };
    let (mut o, mut refus) = (vec![], vec![]);
    for mut t in l {
        if let Terme::Groupe { dn, .. } = &mut t {
            *dn = dn_net(dn);
        }
        match refus_terme(ir, b, &t) {
            None => if !o.iter().any(|x| meme(x, &t)) { o.push(t) },
            Some(m) => refus.push(m),
        }
    }
    (o, uniq(refus))
}
fn refus_terme(ir: &Ir, b: &Brut, t: &Terme) -> Option<String> {
    let annuaire = |n: &str| match ir.ident.annuaires.iter().find(|a| a.nom == n) {
        None => Some(format!("annuaire « {} » absent du fichier", nom(n))),
        Some(a) => refus_annuaire(b, a),
    };
    match t {
        Terme::Groupe { annuaire: a, membres, .. } if a.is_empty() => Some(format!("comptes locaux à recréer sur le BIG-IP ({}), mots de passe jamais recopiés", premiers(&membres.iter().map(|x| nom(x)).collect::<Vec<_>>(), 8))),
        Terme::Utilisateur { annuaire: a, nom: n } if a.is_empty() => Some(format!("compte local « {} » à recréer sur le BIG-IP, mot de passe jamais recopié", nom(n))),
        Terme::Utilisateur { annuaire: a, nom: n } => {
            if b.doubles.contains(n) {
                Some(format!("second facteur de « {} » non repris", nom(n)))
            } else if !inerte(n) || numerique(n) {
                Some(format!("nom de compte « {} » impossible à écrire sans risque dans une expression", nom(n)))
            } else {
                annuaire(a)
            }
        }
        Terme::Groupe { annuaire: a, dn, .. } => annuaire(a).or_else(|| {
            if !inerte(dn) {
                return Some(format!("groupe « {} » : caractère interprété dans une expression, à écrire à la main", nom(dn)));
            }
            let autre = ir.ident.annuaires.iter().find(|x| x.nom == *a).is_some_and(|x| x.notes.iter().any(|n| n.starts_with("autre méthode") || n.starts_with("groupes lus")));
            autre.then(|| format!("groupes de l'annuaire « {} » lus autrement que par l'attribut memberOf", nom(a)))
        }),
        Terme::Tous { annuaire: a } => annuaire(a),
        Terme::TousRadius { serveur } => match ir.ident.radius.iter().find(|r| r.nom == *serveur) {
            None => Some(format!("serveur RADIUS « {} » absent du fichier", nom(serveur))),
            Some(r) if r.eteint => Some(format!("serveur RADIUS « {} » désactivé", nom(serveur))),
            Some(r) => r.refus.as_ref().map(|m| format!("serveur RADIUS « {} » : {}", nom(serveur), visible(m))),
        },
    }
}
fn refus_annuaire(b: &Brut, a: &Annuaire) -> Option<String> {
    let m = if a.eteint {
        "désactivé".to_string()
    } else if let Some(m) = &a.refus {
        visible(m)
    } else if a.canal == Canal::StartTls {
        "StartTLS sans équivalent trouvé, jamais remplacé par du LDAP en clair. Passer l'annuaire en LDAPS (port 636)".into()
    } else if a.compte.is_empty() {
        "aucun compte de lecture dans la source, or la cible en exige un. En créer un dans l'annuaire".into()
    } else if a.filtre {
        "filtre de groupes (group-filter) non repris".into()
    } else if a.notes.iter().any(|n| n == "certificat client") {
        "certificat client exigé par l'annuaire, non repris".into()
    } else if b.ldap.get(&a.nom).is_some_and(|l| l.double) {
        "second facteur non repris".into()
    } else if !inerte(&a.cle) || a.cle.contains([' ', '=', ',']) {
        "attribut d'identifiant (cnid) illisible".into()
    } else {
        return None;
    };
    Some(format!("annuaire « {} » : {m}", nom(&a.nom)))
}
fn serveur_de(t: &Terme) -> (&str, bool) {
    match t {
        Terme::Groupe { annuaire, .. } | Terme::Utilisateur { annuaire, .. } | Terme::Tous { annuaire } => (annuaire, true),
        Terme::TousRadius { serveur } => (serveur, false),
    }
}
/// La méthode imposée par la règle admet-elle ce compte ?
fn methode(r: &RegleAuth, t: &Terme) -> bool {
    match r.methode.as_str() {
        "any" | "" => true,
        "ldap" => serveur_de(t).1,
        "radius" => !serveur_de(t).1,
        _ => false,
    }
}
/// Même groupe ou même compte, à la casse près.
fn meme(a: &Terme, b: &Terme) -> bool {
    match (a, b) {
        (Terme::Groupe { annuaire: x, dn: d, .. }, Terme::Groupe { annuaire: y, dn: e, .. }) => x == y && d.to_lowercase() == e.to_lowercase(),
        (Terme::Utilisateur { annuaire: x, nom: d }, Terme::Utilisateur { annuaire: y, nom: e }) => x == y && d.to_lowercase() == e.to_lowercase(),
        _ => a == b,
    }
}
/// Un compte qui porte `a` porte forcément `b`.
fn implique(a: &Terme, b: &Terme) -> bool {
    meme(a, b) || matches!(b, Terme::Tous { annuaire } if serveur_de(a) == (annuaire.as_str(), true))
}

/// Convertit le VPN SSL d'une conf FortiGate.
pub fn convertir(texte: &str, vdom: &str) -> Result<Resultat, String> {
    let vus = crate::adc::reconnues(&[(String::new(), texte.to_string())]);
    match crate::detecter(texte) {
        Some(true) => {}
        None if !vus.is_empty() => return Err(format!("Ceci est une conf de load balancer ({}), pas de FortiGate : utiliser l'écran « Load balancer ».", vus.join(" et "))),
        _ => return Err("Ceci n'est pas une conf FortiGate. L'accès distant vers F5 APM se convertit seulement depuis le VPN SSL d'un FortiGate.".into()),
    }
    let ir = crate::lit_fgt::lire(texte, vdom);
    let v = match &ir.acces.fgt {
        Some(v) if !(v.interfaces.is_empty() && v.regles.is_empty() && v.politiques.is_empty()) => v,
        _ => return Err("Aucun VPN SSL dans cette conf FortiGate : rien à convertir (section « config vpn ssl settings » absente ou vide). Avec plusieurs VDOM, choisir celui qui porte le VPN.".into()),
    };
    let b = lit::lire(texte, vdom);
    let mut r = Resultat { fichiers: [Fichier { id: "apm", nom: CONF, label: "Conf APM", texte: String::new() }, Fichier { id: "etapes", nom: ETAPES, label: "Étapes", texte: String::new() }], elements: vec![], points: vec![] };
    r.points.extend(ir.issues.iter().filter(|i| i.lieu == "Fichier" || i.lieu == "VDOM").cloned());
    let mut p = Plan {
        ir: &ir, v, b: &b, voies: Voies::new(&ir, &b), statuts: vec![], noms: Noms::new(true), serveurs: vec![], portails: vec![], acls: vec![], droits: vec![], communes: vec![], blocages: vec![], a_completer: vec![], complements: vec![],
        source: Source::Libre, locaux: vec![],
    };
    let conf = p.reglages(&mut r);
    p.politiques(&mut r);
    p.identites(&mut r);
    p.portails();
    p.branches(&mut r);
    p.comptes_refuses(&mut r);
    let serveurs = p.ecrire_serveurs(&mut r);
    p.numeroter();
    let acls: String = p.acls.iter().map(acl::ecrire).collect();
    let tete = format!("# F5 BIG-IP APM : objets de l'accès distant. À lire avec {ETAPES} et rapport-migration.csv.\n# L'ACCÈS RESTE FERMÉ : ni politique d'accès, ni serveur virtuel ici. Ils se font à la main, dans l'ordre des étapes.\n# Mots de passe et secrets partagés absents : à saisir dans l'interface, voir les étapes.\n# Le module APM doit être activé (provisionné) sur l'équipement avant le chargement.\n# Remplacer d'abord chaque {PLACE_A}. Essai sans effet : load sys config verify merge file /var/tmp/{CONF}\n# Puis la même commande sans « verify ». Un objet du même nom déjà présent serait modifié.\n");
    r.fichiers[0].texte = format!("{tete}{conf}{serveurs}{acls}");
    r.fichiers[1].texte = etapes::ecrire(&p);
    p.rejouer(&mut r);
    p.generalites(&mut r);
    Ok(r)
}

impl Plan<'_> {
    fn bloquer(&mut self, m: &mut Vec<Marque>, quoi: &str) {
        marque(m, "manual", format!("{BLOQUE}{quoi}."));
        if !self.blocages.iter().any(|x| x == quoi) {
            self.blocages.push(quoi.into());
        }
    }

    /// Réglages généraux, et profil SSL présenté aux postes.
    fn reglages(&mut self, r: &mut Resultat) -> String {
        let (v, b, mut m) = (self.v, self.b, vec![]);
        self.source = self.sources(&v.sources, "Adresses admises", &mut m);
        if !self.ouvert() {
            let raison = if !v.actif { "éteint dans la source (status disable)" } else if v.interfaces.is_empty() { "sans interface d'écoute dans la source" } else { "fermé à toutes les adresses dans la source" };
            marque(&mut m, "manual", format!("VPN SSL {raison} : il ne servait pas. Ne pas créer les serveurs virtuels sans décision."));
        }
        marque(&mut m, "manual", format!("{BLOQUE}accès distant fermé tant que la politique d'accès et les serveurs virtuels ne sont pas créés à la main, dans l'ordre du fichier {ETAPES}."));
        for (oui, quoi) in [
            (b.double, "second facteur exigé de tous (force-two-factor-auth) : à refaire avant d'ouvrir"),
            (b.sujet, "contrôle du titulaire du certificat client (user-peer) : à refaire avant d'ouvrir"),
            (b.certificat_client, "certificat client exigé (reqclientcert) : indiquer l'autorité et ajouter l'étape « Client Cert Inspection » en mode « Require »"),
        ] {
            if oui {
                self.bloquer(&mut m, quoi);
            }
        }
        for c in &v.controles {
            self.bloquer(&mut m, &format!("contrôle du poste non repris, {}", visible(c)));
        }
        if !v.sources.v6.is_empty() {
            marque(&mut m, "info", "Adresses IPv6 admises non reprises : aucun serveur virtuel IPv6 n'est prévu.");
        }
        if b.blocage > 0 {
            marque(&mut m, "manual", format!("{ELARGI} : après des échecs répétés, la source bloque l'adresse pendant {} s (login-block-time). Aucun équivalent trouvé.", b.blocage));
        }
        if b.essais == 0 || b.essais > 5 {
            marque(&mut m, "verify", "Nombre d'essais de connexion ramené à 5, le maximum de la cible.");
        }
        if b.chiffrements {
            marque(&mut m, "verify", "Suites de chiffrement (ciphersuite, banned-cipher, algorithm) : à comparer à la main, celles de la cible s'appliquent.");
        }
        if v.ipv6 {
            marque(&mut m, "verify", "IPv6 non repris : le tunnel est en IPv4 seulement.");
        }
        if b.redirection {
            marque(&mut m, "info", "Redirection du port 80 vers HTTPS : à refaire avec un serveur virtuel à part.");
        }
        if !v.confort.is_empty() {
            marque(&mut m, "info", format!("Réglages secondaires, repris dans les étapes ou laissés aux valeurs de la cible : {}.", premiers(&v.confort, 30)));
        }
        if !v.inconnus.is_empty() {
            marque(&mut m, "verify", format!("Réglages non interprétés, à comparer à la main : {}.", premiers(&uniq(v.inconnus.iter().map(|x| lit::reglage(x))), 12)));
        }
        let cert = if b.certificat.is_empty() { PLACE_A.to_string() } else { self.noms.propre(&b.certificat) };
        self.a_completer.push(if cert == PLACE_A { format!("Certificat et clé du portail : absents de la source, les importer puis remplacer {PLACE_A} dans le profil client-ssl.") } else { format!("Certificat « {cert} » et sa clé, à importer sous ce nom (.crt et .key) : rien n'est recopié. Un certificat d'usine FortiGate ne s'exporte pas, en prendre un autre.") });
        let mut t = format!("    defaults-from {C}clientssl\n    cert-key-chain {{\n        c1 {{\n            cert {C}{cert}.crt\n            key {C}{cert}.key\n        }}\n    }}\n");
        if b.certificat_client || b.sujet {
            let _ = write!(t, "    peer-cert-mode require\n    ca-file {C}{PLACE_A}_CA_CLIENTS.crt\n    client-cert-ca {C}{PLACE_A}_CA_CLIENTS.crt\n");
            self.a_completer.push(format!("Autorité des certificats clients : la source ne la nomme pas. L'importer et remplacer {PLACE_A}_CA_CLIENTS."));
        } else {
            t.push_str("    peer-cert-mode ignore\n");
        }
        t += &versions(Versions::entre(b.tls.0.min(b.tls.1), b.tls.1));
        r.elements.push(Element { genre: "Service", lieu: "vpn ssl settings".into(), nom: "VPN SSL".into(), vers: "vpn_cssl, vpn_ap".into(), marques: m });
        format!("ltm profile client-ssl {C}vpn_cssl {{\n{t}}}\n")
    }

    /// Le service servait à quelqu'un dans la source.
    fn ouvert(&self) -> bool {
        self.v.en_service() && !matches!(self.source, Source::Personne)
    }
    fn sources(&self, s: &crate::acces::Sources, quoi: &str, m: &mut Vec<Marque>) -> Source {
        if s.noms.is_empty() || (!s.inverse && s.noms.iter().any(|n| n == "all")) {
            return Source::Libre;
        }
        if s.noms.iter().all(|n| n == "none") {
            return if s.inverse { Source::Libre } else { Source::Personne };
        }
        let (l, bad) = adresses(self.ir, &s.noms);
        if !bad.is_empty() || (l.is_empty() && !s.inverse) {
            marque(m, "manual", format!("{ELARGI} : {quoi} illisibles ({}{}), connexion laissée possible de partout. L'authentification reste exigée. À restreindre.", if s.inverse { "tout sauf " } else { "" }, premiers(&bad.iter().map(|x| nom(x)).collect::<Vec<_>>(), 5)));
            return Source::Libre;
        }
        if s.inverse && invert(&l).is_empty() {
            return Source::Personne;
        }
        let p = prefixes(&l);
        match (s.inverse, p.len()) {
            (true, _) => Source::ToutSauf(p),
            (false, 1) => Source::Reseau(p[0].clone()),
            _ => Source::Seulement(p),
        }
    }

    /// Une ACL par politique, dans l'ordre de la source.
    fn politiques(&mut self, r: &mut Resultat) {
        let pools = self.ir.plages_ssl();
        for (k, p) in self.b.politiques.iter().enumerate() {
            let id = if chiffres(&p.id) { p.id.clone() } else { self.noms.propre(&p.id) };
            let (mut m, mut vers) = (vec![], String::new());
            let sens = match p.sens { Sens::Accepte => "accept", Sens::Refuse => "deny", Sens::Autre => "autre" };
            if !p.on {
                marque(&mut m, "info", "Désactivée dans la source : aucune ACL.");
            } else if p.sens == Sens::Autre {
                marque(&mut m, "manual", "Action de politique sans équivalent : non reprise, ce trafic est refusé.");
            } else if p.toutes && p.sens == Sens::Accepte {
                marque(&mut m, "verify", "Interface source « any », sans nommer le VPN SSL : non reprise, ce trafic est refusé sur la cible. À ajouter si les postes nomades s'en servaient.");
            } else if p.ipv6_seul {
                marque(&mut m, "verify", "Politique IPv6 seulement : non reprise, le tunnel est en IPv4.");
            } else if p.horaire == "none" {
                marque(&mut m, "info", "Planning « none » : jamais active dans la source, aucune ACL.");
            } else if p.fin == Fin::Passee {
                marque(&mut m, "info", "Expirée dans la source (policy-expiry) : plus active, aucune ACL.");
            } else if !p.active() {
                marque(&mut m, "verify", "Politique sans effet sur le VPN SSL : aucune ACL.");
            } else if p.sens == Sens::Accepte && p.qui.is_empty() {
                self.bloquer(&mut m, &format!("politique {id} sans groupe ni utilisateur{} : son accès n'est donné à personne. Choisir le groupe voulu", if p.fsso { " (groupes FSSO seulement)" } else { "" }));
            } else {
                self.conditions(p, &mut m);
                if p.ipv6 {
                    marque(&mut m, "verify", "Partie IPv6 non reprise : le tunnel est en IPv4.");
                }
                let e = acl::traduire(self.ir, p, &self.voies, &pools, &mut m);
                if !e.is_empty() {
                    let n = self.noms.donner("vpn_p", &id);
                    self.acls.push(Acl { nom: n.clone(), ordre: k as i64, entrees: e });
                    if p.refuse_tous() {
                        self.communes.push(n.clone());
                    }
                    self.refus_incertain(p, &id, &n, &mut m);
                    if p.fsso && p.sens == Sens::Refuse {
                        marque(&mut m, "manual", format!("{ELARGI} : refus lié à un groupe FSSO, non affecté. L'affecter à la main aux comptes visés."));
                        self.complements.push(format!("Affecter l'ACL {n} aux comptes du groupe FSSO de la politique {id}."));
                    }
                    self.droits.extend(p.qui.iter().map(|q| Droit { acl: n.clone(), qui: q.clone(), refus: p.sens == Sens::Refuse }));
                    vers = n;
                }
                for x in m.iter().filter(|x| ["à la main", "À compléter", "À restreindre"].iter().any(|y| x.msg.contains(y)) && x.sev == "manual") {
                    self.complements.push(format!("Politique {id} : {}", x.msg));
                }
            }
            r.elements.push(Element { genre: "Politique", lieu: format!("politique {id}"), nom: sens.into(), vers, marques: m });
        }
    }
    /// Un refus par groupe ne vaut que si l'annuaire renvoie ce groupe, écrit pareil.
    fn refus_incertain(&mut self, p: &Politique, id: &str, acl: &str, m: &mut Vec<Marque>) {
        if p.sens != Sens::Refuse {
            return;
        }
        for q in &p.qui {
            for t in termes(self.ir, self.b, q).0 {
                let (quoi, risque) = match &t {
                    Terme::Groupe { dn, .. } => (format!("groupe « {} »", nom(&q.nom)), format!("memberOf ne montre pas le groupe principal d'un compte, ni un groupe imbriqué si l'option n'est pas activée, et la casse{} compte peut-être", if dn.is_ascii() { "" } else { " ou les accents" })),
                    Terme::Utilisateur { nom: n, .. } => (format!("utilisateur « {} »", nom(n)), "un nom saisi autrement (domaine devant ou derrière) y échappe peut-être, tout comme un groupe absent de memberOf".into()),
                    _ => continue,
                };
                marque(m, "manual", format!("{ELARGI} possible : refus lié au {quoi}. S'il n'est pas reconnu, le refus ne s'applique pas : {risque}. Essayer avec un compte visé avant d'ouvrir."));
                self.complements.push(format!("Politique {id} : vérifier avec un compte du {quoi} qu'il reçoit bien l'ACL {acl}, qui refuse (rapport de session). Sinon l'accès lui est ouvert."));
            }
        }
    }
    /// Conditions que l'ACL ne sait pas porter, relevées par le lecteur commun.
    fn conditions(&self, p: &Politique, m: &mut Vec<Marque>) {
        let permet = p.sens == Sens::Accepte;
        if p.horaire != "always" {
            marque(m, "manual", if permet { format!("{ELARGI} : planning « {} » non repris, accès ouvert en permanence.", nom(&p.horaire)) } else { format!("Planning « {} » non repris : ce refus s'applique en permanence.", nom(&p.horaire)) });
        }
        if let Fin::Reste(t) = &p.fin {
            marque(m, "manual", if permet { format!("{ELARGI} : fin prévue {t} (policy-expiry) non reprise, accès ouvert sans limite. À retirer à la main.") } else { format!("Fin prévue {t} (policy-expiry) non reprise : ce refus restera ensuite. À retirer à la main.") });
        }
        let suite = |x: &str| x.strip_prefix(p.id.as_str()).is_some_and(|s| s.is_empty() || (s.len() == 1 && s.chars().all(|c| c.is_ascii_lowercase())));
        for f in self.ir.rules.iter().filter(|x| suite(&x.id)).flat_map(|x| &x.flags) {
            let t = visible(&f.msg);
            if f.msg.starts_with("Critère non repris") {
                marque(m, "manual", if permet { format!("{ELARGI} : {}", minuscule(&t)) } else { format!("Refus plus large que dans la source : {}", minuscule(&t)) });
            } else if permet && (f.msg.starts_with("Profils de sécurité") || f.msg.starts_with("Déchiffrement SSL")) {
                marque(m, "manual", format!("{ELARGI} : inspection perdue, APM ne la fait pas. {t}"));
            } else if f.msg.starts_with("Réglages non interprétés") {
                let l = f.msg.split_once(" : ").map_or("", |x| x.1).trim_end_matches('.').split(", ");
                marque(m, "verify", format!("Réglages non interprétés, à comparer à la main : {}.", uniq(l.map(lit::reglage)).join(", ")));
            }
        }
    }

    /// Identités citées par les politiques actives, et serveurs qui les authentifient.
    fn identites(&mut self, r: &mut Resultat) {
        let mut vues: Vec<Identite> = vec![];
        for p in self.b.politiques.iter().filter(|p| p.active()) {
            for q in &p.qui {
                if vues.contains(q) {
                    continue;
                }
                vues.push(q.clone());
                let (bons, refus) = termes(self.ir, self.b, q);
                let mut m = vec![];
                let sujet = format!("{} « {} »", if q.groupe { "groupe" } else { "utilisateur" }, nom(&q.nom));
                for x in &refus {
                    self.bloquer(&mut m, &format!("{sujet}, {x}"));
                    if x.contains("à recréer sur le BIG-IP") {
                        self.locaux.push(format!("{sujet} : {x}"));
                    }
                }
                let perdus: Vec<String> = if refus.is_empty() { vec![] } else { self.droits.iter().filter(|d| d.refus && d.qui == *q).map(|d| d.acl.clone()).collect() };
                if !perdus.is_empty() {
                    let l = perdus.join(", ");
                    marque(&mut m, "manual", format!("{ELARGI} : des refus visent ce {} ({l}), et il n'est pas entièrement repris. Affecter ces ACL à la main à ses membres avant d'ouvrir l'accès.", if q.groupe { "groupe" } else { "compte" }));
                    self.complements.push(format!("Affecter {l} aux membres de {sujet}."));
                }
                if let Some((_, l)) = self.b.limites.iter().find(|x| q.groupe && x.0 == q.nom) {
                    let l: Vec<&str> = self.b.limites.iter().filter(|x| x.0 == q.nom).map(|x| x.1.as_str()).chain(l.is_empty().then_some("")).collect();
                    marque(&mut m, "manual", format!("{ELARGI} : {}, non repris pour ce groupe. À régler dans le profil d'accès, pour tous.", l.join(", ")));
                }
                if bons.iter().any(|t| matches!(t, Terme::Groupe { dn, .. } if !dn.is_ascii())) {
                    marque(&mut m, "verify", "Accents dans le nom du groupe : reprendre l'écriture exacte de l'annuaire, sinon il n'est pas reconnu.");
                }
                if bons.is_empty() && refus.is_empty() {
                    marque(&mut m, "info", "Aucun membre actif : personne n'entrait par lui.");
                }
                for t in &bons {
                    let (n, ldap) = serveur_de(t);
                    if !self.serveurs.iter().any(|s| s.source == n && s.ldap.is_some() == ldap) {
                        let objet = self.noms.donner(if ldap { "vpn_ldap_" } else { "vpn_radius_" }, n);
                        self.serveurs.push(Serveur { source: n.into(), objet, ldap: if ldap { self.ir.ident.annuaires.iter().find(|a| a.nom == n).cloned() } else { None }, refuses: vec![], branches: vec![] });
                    }
                }
                let vers = uniq(bons.iter().map(|t| { let (n, l) = serveur_de(t); self.serveurs.iter().find(|s| s.source == n && s.ldap.is_some() == l).map_or(String::new(), |s| s.objet.clone()) }));
                r.elements.push(Element { genre: if q.groupe { "Groupe" } else { "Utilisateur" }, lieu: "politiques du VPN SSL".into(), nom: nom(&q.nom), vers: vers.join(", "), marques: m });
            }
        }
        // LDAP d'abord : la source les interroge tous à la fois, la cible l'un après l'autre.
        self.serveurs.sort_by_key(|s| s.ldap.is_none());
        for q in uniq(self.v.regles.iter().flat_map(|x| &x.qui).filter(|q| !vues.contains(q)).map(|q| nom(&q.nom))) {
            r.points.push(point("info", "Règles d'authentification", format!("« {q} » n'est cité par aucune politique active du VPN SSL : il n'entrait pas, il n'entre pas.")));
        }
    }

    fn portails(&mut self) {
        for x in &self.v.portails {
            if self.portails.iter().any(|p| p.portail.nom == x.nom) {
                continue;
            }
            let objet = self.noms.donner("vpn_", &x.nom);
            self.portails.push(PlanPortail { portail: x.clone(), objet, pool: None, plages: vec![], partage: None, nat: (false, false), nat_pools: vec![], signets: vec![] });
        }
    }

    /// Portail de chaque identité, dans l'ordre des politiques : utilisateurs cités, puis groupes.
    fn branches(&mut self, r: &mut Resultat) {
        let acceptees: Vec<&Politique> = self.b.politiques.iter().filter(|p| p.accepte()).collect();
        let mut ordre: Vec<&Identite> = vec![];
        for groupe in [false, true] {
            for q in acceptees.iter().flat_map(|p| &p.qui).filter(|q| q.groupe == groupe) {
                if !ordre.contains(&q) {
                    ordre.push(q);
                }
            }
        }
        let mut marques: Vec<(usize, Marque)> = vec![];
        let mut servis: Vec<(usize, Identite)> = vec![];
        for q in ordre {
            for t in termes(self.ir, self.b, q).0 {
                let mut m = vec![];
                let (conditions, issue) = self.portail_de(q, &t, &mut m);
                let statut = match &issue {
                    Issue::Refus(_) => Statut::Jamais,
                    _ if conditions.is_empty() => Statut::Libre,
                    _ => Statut::Conditions(conditions.clone()),
                };
                let a = self.droits.iter().any(|d| !d.refus && d.qui == *q);
                match statut {
                    Statut::Jamais if a => marque(&mut m, "verify", "Ses autorisations ne sont données à personne, même à un compte entré par un autre groupe : ses conditions d'entrée ne se vérifient pas ici."),
                    Statut::Conditions(_) if a => marque(&mut m, "verify", "Ses autorisations viennent seulement de sa propre branche, après ses vérifications. Un compte entré par un autre groupe ne les reçoit pas."),
                    _ => {}
                }
                self.statuts.push((q.clone(), t.clone(), statut));
                let k = r.elements.iter().position(|e| (e.genre == "Groupe") == q.groupe && ["Groupe", "Utilisateur"].contains(&e.genre) && e.nom == nom(&q.nom));
                if let Some(k) = k {
                    marques.extend(m.into_iter().map(|x| (k, x)));
                }
                let (n, ldap) = serveur_de(&t);
                let Some(s) = self.serveurs.iter_mut().find(|s| s.source == n && s.ldap.is_some() == ldap) else { continue };
                // Une branche déjà vraie pour ces comptes rend celle-ci inutile.
                if s.branches.iter().any(|b| implique(&t, &b.terme)) {
                    continue;
                }
                if let Issue::Portail(i) = &issue {
                    servis.push((*i, q.clone()));
                }
                s.branches.push(Branche { qui: format!("{} {}", if q.groupe { "groupe" } else { "utilisateur" }, nom(&q.nom)), terme: t, conditions, issue, acl: vec![] });
            }
        }
        for (k, x) in marques {
            marque(&mut r.elements[k].marques, x.sev, x.msg);
        }
        // Droits propres à une branche : ceux des identités aux mêmes conditions, vérifiées juste avant.
        for i in 0..self.serveurs.len() {
            for k in 0..self.serveurs[i].branches.len() {
                let b = &self.serveurs[i].branches[k];
                if b.conditions.is_empty() || !matches!(b.issue, Issue::Portail(_)) {
                    continue;
                }
                let mut l: Vec<(Option<Terme>, Vec<String>)> = vec![(None, vec![])];
                for (q, t, s) in self.statuts.iter().filter(|x| serveur_de(&x.1) == serveur_de(&b.terme) && x.2 == Statut::Conditions(b.conditions.clone())) {
                    let _ = s;
                    let siennes = self.droits.iter().filter(|d| !d.refus && d.qui == *q).map(|d| d.acl.clone());
                    let cle = if implique(&b.terme, t) { None } else { Some(t.clone()) };
                    match l.iter_mut().find(|x| match (&x.0, &cle) { (None, None) => true, (Some(a), Some(b)) => meme(a, b), _ => false }) {
                        Some(x) => x.1.extend(siennes),
                        None => l.push((cle, siennes.collect())),
                    }
                }
                for x in &mut l {
                    x.1 = self.ranger(std::mem::take(&mut x.1));
                }
                l.retain(|x| !x.1.is_empty());
                self.serveurs[i].branches[k].acl = l;
            }
        }
        for i in 0..self.portails.len() {
            let qui: Vec<Identite> = servis.iter().filter(|s| s.0 == i).map(|s| s.1.clone()).collect();
            let siennes: Vec<&Politique> = acceptees.iter().filter(|p| p.qui.iter().any(|q| qui.contains(q))).copied().collect();
            let e = self.portail(i, &siennes, &qui);
            r.elements.push(e.0);
            r.elements.extend(e.1);
        }
        if self.serveurs.iter().any(|s| s.ldap.is_some()) && self.serveurs.len() > 1 {
            r.points.push(point("verify", "Authentification", "Plusieurs serveurs : la source les interroge tous à la fois, la cible l'un après l'autre. Un même nom présent dans deux annuaires peut recevoir les droits de l'autre compte : à essayer."));
        }
    }
    /// Second facteur, ou compte désactivé : la source refusait un simple mot de passe, la cible aussi.
    fn comptes_refuses(&mut self, r: &mut Resultat) {
        for (l, quoi, suite) in [(&self.b.doubles, "second facteur", "Refaire leur second facteur avant de les laisser entrer"), (&self.b.eteints, "compte désactivé dans la source", "Le vérifier dans l'annuaire")] {
            if l.is_empty() || self.serveurs.is_empty() {
                continue;
            }
            let mut l: Vec<String> = l.iter().cloned().collect();
            l.sort();
            let (bons, durs): (Vec<String>, Vec<String>) = l.into_iter().partition(|n| ecrivable(n));
            let mut m = vec![];
            if !bons.is_empty() {
                let q = format!("{quoi} : {}. Refusés par une première branche sur chaque serveur, à créer. {suite}", premiers(&bons.iter().map(|x| nom(x)).collect::<Vec<_>>(), 30));
                self.bloquer(&mut m, &q);
            }
            if !durs.is_empty() {
                let q = format!("{quoi} : {}. Nom impossible à écrire sans risque dans une expression : écrire leur refus à la main, sinon ils entrent avec leur seul mot de passe d'annuaire", premiers(&durs.iter().map(|x| nom(x)).collect::<Vec<_>>(), 30));
                marque(&mut m, "manual", format!("{ELARGI} possible, {q}."));
                self.bloquer(&mut m, &q);
            }
            for s in &mut self.serveurs {
                s.refuses.extend(bons.iter().cloned());
                s.refuses = uniq(std::mem::take(&mut s.refuses));
            }
            r.elements.push(Element { genre: "Comptes", lieu: "user local".into(), nom: quoi.into(), vers: String::new(), marques: m });
        }
    }
    fn portail_de(&mut self, q: &Identite, t: &Terme, m: &mut Vec<Marque>) -> (Vec<String>, Issue) {
        let sujet = format!("{} « {} »", if q.groupe { "groupe" } else { "utilisateur" }, nom(&q.nom));
        let siennes: Vec<&RegleAuth> = self.v.regles.iter().filter(|r| r.qui.contains(q)).collect();
        let (mut cond, mut choisi) = (vec![], None);
        for x in &siennes {
            let id = nom(&x.id);
            if !x.royaume.is_empty() {
                self.bloquer(m, &format!("{sujet}, connexion par le domaine (realm) « {} » de la règle d'authentification {id}, à refaire avec un profil et un serveur virtuel à part", nom(&x.royaume)));
                continue;
            }
            if !methode(x, t) {
                if !["any", "", "ldap", "radius", "local"].contains(&x.methode.as_str()) {
                    self.bloquer(m, &format!("{sujet}, méthode « {} » imposée par la règle d'authentification {id}", nom(&x.methode)));
                }
                continue;
            }
            if x.certificat_client {
                self.bloquer(m, &format!("{sujet}, certificat client exigé par la règle d'authentification {id}, à refaire avant d'ouvrir"));
                return (vec![], Issue::Refus("certificat client à refaire".into()));
            }
            match self.sources(&x.sources, &format!("Adresses de la règle d'authentification {id}"), m) {
                Source::Libre => {}
                Source::Personne => {
                    marque(m, "verify", format!("Règle d'authentification {id} : aucune adresse admise, elle ne sert à personne."));
                    continue;
                }
                Source::Reseau(p) => cond.push(format!("Étape « IP Subnet Match » : seulement depuis {p}, sinon Deny.")),
                Source::Seulement(l) => cond.push(format!("Étape « IP Subnet Match » : seulement depuis {}, sinon Deny.", l.join(", "))),
                Source::ToutSauf(l) => cond.push(format!("Étape « IP Subnet Match » : depuis {} -> Deny, sinon continuer.", l.join(", "))),
            }
            if !x.interfaces.is_empty() && !self.v.interfaces.iter().all(|i| x.interfaces.contains(i)) {
                marque(m, "manual", format!("{ELARGI} : règle d'authentification {id} limitée à l'interface {}, condition non reprise.", premiers(&x.interfaces.iter().map(|i| nom(i)).collect::<Vec<_>>(), 5)));
            }
            if !cond.is_empty() && siennes.len() > 1 {
                marque(m, "verify", format!("Depuis une autre adresse que celles de la règle d'authentification {id}, la source essaie la règle suivante ; la cible refuse."));
            }
            choisi = Some(x.portail.clone());
            break;
        }
        let voulu = match (choisi, siennes.is_empty()) {
            (Some(p), _) => p,
            (None, true) => {
                marque(m, "verify", format!("Nommé par aucune règle d'authentification : portail par défaut « {} », comme dans la source, et pour ce {} seulement.", nom(&self.v.portail_defaut), if q.groupe { "groupe" } else { "compte" }));
                self.v.portail_defaut.clone()
            }
            (None, false) => {
                self.bloquer(m, &format!("{sujet}, aucune règle d'authentification ne se reprend pour lui"));
                return (vec![], Issue::Refus("aucune règle reprise".into()));
            }
        };
        let Some(i) = self.portails.iter().position(|p| p.portail.nom == voulu) else {
            self.bloquer(m, &format!("{sujet}, portail « {} » {}", nom(&voulu), if voulu.is_empty() { "non indiqué" } else { "absent du fichier" }));
            return (vec![], Issue::Refus("portail inconnu".into()));
        };
        let p = self.portails[i].portail.clone();
        if !p.tunnel && !p.web {
            marque(m, "info", format!("Portail « {} » sans tunnel ni mode web : refusé, comme dans la source.", nom(&p.nom)));
            return (vec![], Issue::Refus("portail sans accès dans la source".into()));
        }
        for c in &p.controles {
            cond.push(format!("CONTRÔLE DU POSTE À REFAIRE : {}. Tant qu'il n'existe pas, cette branche va à Deny.", visible(c)));
        }
        (cond, Issue::Portail(i))
    }

    fn portail(&mut self, i: usize, siennes: &[&Politique], qui: &[Identite]) -> (Element, Vec<Element>) {
        let libre = qui.is_empty();
        let (p, objet) = (self.portails[i].portail.clone(), self.portails[i].objet.clone());
        let (mut m, mut signets) = (vec![], vec![]);
        let fini = |m, signets| (Element { genre: "Portail", lieu: "vpn ssl web portal".into(), nom: nom(&p.nom), vers: if libre { String::new() } else { objet.clone() }, marques: m }, signets);
        if libre {
            marque(&mut m, "info", "Aucune identité reprise ne mène à ce portail : rien à créer.");
            return fini(m, signets);
        }
        for c in &p.controles {
            self.bloquer(&mut m, &format!("portail « {} », contrôle du poste non repris : {}. Ne pas ouvrir l'accès avant de l'avoir refait", nom(&p.nom), visible(c)));
        }
        if p.tunnel {
            let noms = if p.pools.is_empty() { &self.v.pools } else { &p.pools };
            let (l, bad) = adresses(self.ir, noms);
            if p.attribution != "range" {
                self.bloquer(&mut m, &format!("portail « {} », adresses données par « {} » et non par une plage : tunnel à refaire", nom(&p.nom), nom(&p.attribution)));
            } else if l.is_empty() || !bad.is_empty() || l.contains(&(0, MAX)) {
                self.bloquer(&mut m, &format!("portail « {} », plage d'adresses des postes absente ou illisible : tunnel à refaire", nom(&p.nom)));
            } else {
                let deja = self.portails.iter().find(|x| x.plages == l).and_then(|x| x.pool.clone());
                let n = deja.unwrap_or_else(|| self.noms.donner("vpn_pool_", &p.nom));
                (self.portails[i].pool, self.portails[i].plages) = (Some(n), l);
            }
            self.portails[i].partage = self.partage(&p, siennes, &mut m);
            self.portails[i].nat_pools = uniq(siennes.iter().filter(|x| x.nat).flat_map(|x| x.nat_pools.clone()));
            if !self.portails[i].nat_pools.is_empty() {
                marque(&mut m, "verify", format!("Adresses de NAT choisies (ippool {}) : créer un « SNAT Pool », voir les étapes.", premiers(&self.portails[i].nat_pools.iter().map(|x| nom(x)).collect::<Vec<_>>(), 5)));
            }
            self.portails[i].nat = (siennes.iter().any(|x| x.nat), siennes.iter().any(|x| !x.nat));
            if self.portails[i].nat == (true, true) {
                marque(&mut m, "verify", "NAT demandé par certaines politiques seulement : sur la cible, il vaut pour toute la ressource réseau. Choisir dans les étapes.");
            }
            if !p.dns.is_empty() && !self.v.dns.is_empty() && p.dns != self.v.dns {
                marque(&mut m, "verify", "DNS du portail repris à la place de celui du service : priorité à confirmer.");
            }
            if !p.dns_par_domaine.is_empty() {
                marque(&mut m, "verify", "DNS par domaine (split-dns) : les domaines sont dans les étapes, un serveur DNS par domaine n'a pas d'équivalent trouvé.");
            }
        }
        if p.une_session {
            marque(&mut m, "verify", "Une seule session par utilisateur : réglage de tout le profil d'accès sur la cible, il vaudra aussi pour les autres portails.");
        }
        if self.b.portails.get(&p.nom).is_some_and(|x| x.0) && p.signets.iter().any(|s| s.genre == "rdp") {
            marque(&mut m, "manual", format!("{ELARGI} : presse-papiers interdit dans la source, non repris pour les bureaux distants (RDP)."));
        }
        if p.web {
            for s in &p.signets {
                let mut n = vec![];
                let garde = self.signet(&p.nom, s, qui, &mut n);
                if let Some(c) = &garde {
                    self.portails[i].signets.push((s.clone(), c.clone()));
                }
                signets.push(Element { genre: "Signet", lieu: format!("portail {}", nom(&p.nom)), nom: nom(&s.nom), vers: if garde.is_some() { "à créer, voir les étapes".into() } else { String::new() }, marques: n });
            }
        } else if !p.signets.is_empty() {
            marque(&mut m, "info", "Signets sans effet : le mode web est éteint dans la source.");
        }
        fini(m, signets)
    }
    /// Un signet ouvre une ACL automatique sur la cible : il n'est repris que si les politiques le permettent.
    fn signet(&self, portail: &str, s: &Signet, qui: &[Identite], m: &mut Vec<Marque>) -> Option<Cible> {
        if s.secret {
            marque(m, "verify", "Identifiants enregistrés dans le signet : jamais recopiés.");
        }
        if s.genre != "web" && s.genre != "rdp" {
            marque(m, "manual", format!("Signet de type « {} » : pas d'équivalent établi, non créé.", nom(&s.genre)));
            return None;
        }
        let Some(c) = self.b.signets.get(&(portail.to_string(), s.nom.clone())).cloned().flatten() else {
            marque(m, "manual", "Adresse du signet douteuse : un mot de passe peut s'y cacher. Rien n'en est recopié, signet non créé.");
            return None;
        };
        if s.genre == "web" {
            marque(m, "info", "Seuls l'hôte et le port sont repris : le chemin de la page est à ressaisir, il peut porter un jeton.");
        }
        let Some(a) = ip2n(&c.hote) else {
            marque(m, "manual", format!("{ELARGI} possible : la cible ouvre d'elle-même l'accès à l'hôte d'un signet, et « {} » est un nom, impossible à comparer aux politiques. Vérifier qu'elles le permettent à chaque groupe du portail, sinon ne pas créer le signet.", c.hote));
            return Some(c);
        };
        let f = Flux { src: self.ir.plages_ssl().first().map_or(0, |v| v.0), dst: a, p: 6, port: c.port };
        // Le signet vaut pour tout le portail : chaque identité doit y avoir droit, refus compris.
        let permis = |q: &Identite| {
            let siens = self.b.politiques.iter().filter(|p| p.active() && (p.qui.contains(q) || p.refuse_tous()));
            siens.map(|p| (p.sens == Sens::Accepte, Origine::new(self.ir, p, &self.voies).vise(&f))).find(|x| x.1.unwrap_or(!x.0)).is_some_and(|x| x.0)
        };
        let n = qui.iter().filter(|q| permis(q)).count();
        if n == 0 {
            marque(m, "manual", "Aucune politique du portail n'autorise cette adresse : signet non créé, il aurait ouvert un accès refusé dans la source.");
        } else if n < qui.len() {
            marque(m, "manual", "Adresse permise à une partie seulement des groupes du portail : signet non créé, il l'aurait ouverte aux autres.");
        }
        (n > 0 && n == qui.len()).then_some(c)
    }
    /// Réseaux envoyés dans le tunnel. `None` : tout. Ce n'est jamais un filtre.
    fn partage(&self, p: &Portail, siennes: &[&Politique], m: &mut Vec<Marque>) -> Option<Vec<Iv>> {
        if !p.partage {
            return None;
        }
        let mut tout = |raison: &str| {
            marque(m, "verify", format!("Tunnel partagé remplacé par un tunnel complet : {raison}. Les ACL limitent toujours l'accès."));
            None
        };
        if p.reseaux_inverses {
            return tout("la source envoie tout sauf une liste");
        }
        let politiques = p.reseaux.is_empty();
        if politiques && siennes.iter().any(|x| x.dst_neg) {
            return tout("une politique vise « tout sauf » une liste");
        }
        let noms: Vec<String> = if politiques { siennes.iter().flat_map(|x| x.dst.clone()).collect() } else { p.reseaux.clone() };
        let (l, bad) = adresses(self.ir, &noms);
        if !bad.is_empty() || l.is_empty() {
            return tout("liste des réseaux illisible ou vide");
        }
        if l == [(0, MAX)] {
            return if politiques { tout("une politique vise toutes les destinations") } else { None };
        }
        let permis = adresses(self.ir, &siennes.iter().filter(|x| !x.dst_neg).flat_map(|x| x.dst.clone()).collect::<Vec<_>>());
        if !politiques && permis.1.is_empty() && !siennes.iter().any(|x| x.dst_neg) && l.iter().any(|v| !permis.0.iter().any(|w| w.0 <= v.0 && w.1 >= v.1)) {
            marque(m, "info", "Des réseaux passent par le tunnel sans être permis par une politique : les ACL les refusent, comme dans la source.");
        }
        Some(l)
    }

    fn ecrire_serveurs(&mut self, r: &mut Resultat) -> String {
        let mut t = String::new();
        for i in 0..self.serveurs.len() {
            let (objet, source, ldap) = (self.serveurs[i].objet.clone(), self.serveurs[i].source.clone(), self.serveurs[i].ldap.clone());
            let mut m = vec![];
            let mut adresse = |s: &mut Self, l: &[String]| {
                if l.len() > 1 {
                    marque(&mut m, "verify", format!("Serveurs de secours non repris ({}) : à ajouter avec un pool.", premiers(&l[1..].iter().map(|x| nom(x)).collect::<Vec<_>>(), 3)));
                }
                match l.first().filter(|a| est_ip(a)) {
                    Some(a) => a.clone(),
                    None => {
                        s.a_completer.push(format!("Adresse IP du serveur {objet} : la source donne le nom « {} », la cible veut une adresse.", l.first().map_or(String::new(), |x| nom(x))));
                        PLACE_A.into()
                    }
                }
            };
            if let Some(a) = ldap {
                let ip = adresse(self, &a.serveurs);
                let mut c = format!("    address {ip}\n    port {}\n    base-dn {}\n    admin-dn {}\n    use-pool disabled\n", a.port.unwrap_or(if a.canal == Canal::Ssl { 636 } else { 389 }), valeur(&a.base), valeur(&a.compte));
                self.a_completer.push(format!("Mot de passe du compte de lecture de {objet} (« {} ») : jamais recopié, et absent du fichier. Le saisir dans l'interface (Access > Authentication > LDAP). La documentation le dit obligatoire : si l'essai refuse {objet}, le créer d'abord dans l'interface sous ce nom, avec son mot de passe, puis charger.", nom(&a.compte)));
                if a.canal == Canal::Ssl {
                    let b = self.b.ldap.get(&a.nom).cloned().unwrap_or_default();
                    let mut s = format!("    defaults-from {C}serverssl\n");
                    if a.verifie {
                        let ca = if b.ca.is_empty() { format!("{PLACE_A}_CA_LDAP") } else { self.noms.propre(&b.ca) };
                        self.a_completer.push(format!("Autorité du certificat de l'annuaire {objet} : l'importer sous le nom {ca}.crt."));
                        let _ = write!(s, "    peer-cert-mode require\n    ca-file {C}{ca}.crt\n    expire-cert-response-control drop\n    untrusted-cert-response-control drop\n");
                        if b.nom_controle {
                            let n = a.serveurs.first().filter(|n| nom_dns(n) && !est_ip(n)).cloned().unwrap_or_else(|| {
                                self.a_completer.push(format!("Nom DNS inscrit dans le certificat de l'annuaire {objet} (authenticate-name) : la source ne donne qu'une adresse."));
                                PLACE_A.into()
                            });
                            let _ = writeln!(s, "    authenticate-name {n}");
                        } else {
                            marque(&mut m, "info", "Nom du certificat de l'annuaire non contrôlé, comme dans la source.");
                        }
                    } else {
                        s.push_str("    peer-cert-mode ignore\n");
                        marque(&mut m, "verify", "Certificat de l'annuaire non vérifié, comme dans la source.");
                    }
                    let _ = write!(t, "ltm profile server-ssl {C}{objet}_ssl {{\n{s}}}\n");
                    marque(&mut m, "verify", format!("Profil SSL propre à cet annuaire ({objet}_ssl) : la page de F5 ne cite que ses profils d'usine pour « serverssl-profile ». À confirmer par l'essai ; s'il est refusé, choisir le profil dans l'interface, sans revenir à un profil qui ne vérifie pas le certificat."));
                    let _ = write!(c, "    is-ldaps true\n    serverssl-profile {C}{objet}_ssl\n");
                } else {
                    c.push_str("    is-ldaps false\n");
                    marque(&mut m, "verify", "Annuaire interrogé en clair, comme dans la source : les mots de passe circulent sans chiffrement.");
                }
                if a.imbriques {
                    marque(&mut m, "verify", "Groupes imbriqués : à activer dans l'étape LDAP Query, sinon leurs membres sont refusés.");
                }
                marque(&mut m, "verify", "Le groupe principal d'un compte Active Directory n'est pas dans memberOf : s'il donne un droit, ses membres ne l'ont pas ; s'il porte un refus, ils y échappent.");
                let _ = write!(t, "apm aaa ldap {C}{objet} {{\n{c}}}\n");
                r.elements.push(Element { genre: "Serveur", lieu: "user ldap".into(), nom: nom(&source), vers: objet, marques: m });
            } else {
                let Some(x) = self.ir.ident.radius.iter().find(|x| x.nom == source).cloned() else { continue };
                let ip = adresse(self, &x.serveurs);
                let _ = write!(t, "apm aaa radius {C}{objet} {{\n    address {ip}\n    auth-port {}\n    mode auth\n    use-pool disabled\n}}\n", x.port.unwrap_or(1812));
                self.a_completer.push(format!("Secret partagé de {objet} : jamais recopié, et absent du fichier. Le saisir dans l'interface (Access > Authentication > RADIUS). Si l'essai refuse {objet} sans secret, le créer d'abord dans l'interface sous ce nom, puis charger. Penser à déclarer le BIG-IP comme client sur le serveur."));
                for n in &x.notes {
                    marque(&mut m, "verify", format!("{}.", visible(n)));
                }
                if self.b.signes.contains(&source) {
                    marque(&mut m, "verify", "Attribut Message-Authenticator exigé dans la source : aucun réglage trouvé sur la cible.");
                }
                r.elements.push(Element { genre: "Serveur", lieu: "user radius".into(), nom: nom(&source), vers: objet, marques: m });
            }
        }
        t
    }

    /// Numéros qui se suivent ; la place des ACL automatiques des signets est gardée avant le refus final.
    fn numeroter(&mut self) {
        for (k, a) in self.acls.iter_mut().enumerate() {
            a.ordre = k as i64 + 1;
        }
        let n = (self.acls.len() + self.portails.iter().map(|p| p.signets.len()).sum::<usize>()) as i64 + 1;
        self.acls.push(Acl { nom: FINALE.into(), ordre: n, entrees: vec![Entree { acte: Acte::Rejette, src: None, dst: None, svc: None }] });
        self.communes.push(FINALE.into());
    }
    fn ranger(&self, l: Vec<String>) -> Vec<String> {
        let mut o = uniq(l);
        o.sort_by_key(|n| self.acls.iter().position(|a| a.nom == *n));
        o
    }
    /// ACL d'un compte qui porte ces termes, quelle que soit sa branche : communes, refus de ses groupes, et
    /// autorisations sans autre condition que d'en être membre.
    fn siennes(&self, l: &[&Terme]) -> Vec<String> {
        let a = |d: &&Droit| termes(self.ir, self.b, &d.qui).0.iter().any(|t| {
            l.iter().any(|x| implique(x, t)) && (d.refus || self.statuts.iter().any(|s| s.0 == d.qui && s.1 == *t && s.2 == Statut::Libre))
        });
        self.ranger(self.communes.iter().cloned().chain(self.droits.iter().filter(a).map(|d| d.acl.clone())).collect())
    }

    /// Relit les deux fichiers et compare des flux d'essai avec les politiques de la source.
    fn rejouer(&self, r: &mut Resultat) {
        // Le contrôle suppose un annuaire qui répond comme prévu : ce doute-là n'explique aucun écart.
        let signale = |e: &Element| e.marques.iter().any(|m| m.msg.contains(ELARGI) && !m.msg.contains("memberOf"));
        let sorties: Vec<(String, bool)> = r.elements.iter().filter(|e| e.genre == "Politique").map(|e| (e.vers.clone(), signale(e))).collect();
        let serveurs: Vec<(String, bool, String)> = self.serveurs.iter().map(|s| (s.source.clone(), s.ldap.is_some(), s.objet.clone())).collect();
        let (n, marques) = rejeu::essayer(self.ir, self.v, self.b, [&r.fichiers[0].texte, &r.fichiers[1].texte], &self.acls, &sorties, &serveurs);
        r.elements.push(Element { genre: "Contrôle", lieu: "ACL et étapes relues".into(), nom: "Flux d'essai".into(), vers: format!("{n} essais"), marques });
    }

    fn generalites(&self, r: &mut Resultat) {
        for (l, m) in [
            ("Essai", "Écrit d'après la documentation de F5, jamais chargé sur un vrai BIG-IP : essayer d'abord avec « verify », puis sur un équipement de test."),
            ("ACL", "Un autre serveur virtuel du même BIG-IP qui capte le trafic du tunnel contourne les ACL (article K08200035 de F5) : le vérifier avant d'ouvrir."),
            ("ACL", "Numéros d'ordre à garder libres : une ACL déjà présente avec le même numéro peut passer avant."),
            ("ACL", "Écriture des ports et des entrées d'ACL à confirmer par « verify »."),
            ("Routage", "L'interface de sortie d'une politique n'existe pas en ACL : elle est remplacée par les réseaux qui sont derrière, d'après les routes de la conf. Un réseau privé que seule la route par défaut atteint est fermé par prudence, et signalé : relire les ACL. Sans NAT, prévoir la route de retour vers les adresses des postes."),
            ("Postes", "FortiClient ne se connecte pas à APM : prévoir le client de F5 sur chaque poste."),
        ] {
            r.points.push(point("verify", l, m));
        }
        r.points.extend(self.b.sections.iter().map(|(s, l, m)| point(s, l.as_str(), m.as_str())));
        r.points.extend(self.b.restes.iter().map(|(quoi, n, l)| point("verify", format!("{quoi} {}", nom(n)), format!("Réglages non repris, à comparer à la main : {}.", l.join(", ")))));
        r.points.extend(self.a_completer.iter().map(|x| point("verify", "À compléter", x.as_str())));
    }
}
fn minuscule(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or(String::new(), |a| a.to_lowercase().chain(c).collect())
}
fn texte_terme(t: &Terme) -> String {
    match t {
        Terme::Groupe { nom: n, .. } => format!("un membre de « {} »", nom(n)),
        Terme::Utilisateur { nom: n, .. } => format!("« {} »", nom(n)),
        Terme::Tous { annuaire } => format!("tout compte de « {} »", nom(annuaire)),
        Terme::TousRadius { serveur } => format!("tout compte RADIUS de « {} »", nom(serveur)),
    }
}
/* ---------- rapport ---------- */

/// Ce que fait un point à régler : accès fermé, trop ouvert, ou autre.
pub fn effet(msg: &str) -> &'static str {
    if msg.starts_with(BLOQUE) {
        "Bloqué"
    } else if msg.contains(ELARGI) {
        "Accès élargi"
    } else {
        "À la main"
    }
}
impl Resultat {
    /// À régler avant l'ouverture : `(emplacement, nom, message)`. Ce qui est fermé, puis trop ouvert, puis le reste.
    pub fn a_regler(&self) -> Vec<(String, String, String)> {
        let mut o: Vec<(String, String, String)> = self.elements.iter().flat_map(|e| e.marques.iter().filter(|m| m.sev == "manual").map(|m| (e.lieu.clone(), e.nom.clone(), m.msg.clone()))).collect();
        o.extend(self.points.iter().filter(|p| p.sev == "manual").map(|p| (p.lieu.clone(), String::new(), p.msg.clone())));
        o.sort_by_key(|x| ["Bloqué", "Accès élargi", "À la main"].iter().position(|e| *e == effet(&x.2)));
        o.into_iter().map(|(a, b, c)| (visible(&a), visible(&b), visible(&c))).collect()
    }
    /// Accès bloqués, accès élargis, puis autres points à régler.
    pub fn bilan(&self) -> [usize; 3] {
        let l = self.a_regler();
        ["Bloqué", "Accès élargi", "À la main"].map(|e| l.iter().filter(|x| effet(&x.2) == e).count())
    }
    pub fn a_verifier(&self) -> usize {
        self.elements.iter().flat_map(|e| &e.marques).filter(|m| m.sev == "verify").count() + self.points.iter().filter(|p| p.sev == "verify").count()
    }
    pub fn compte(&self, genre: &str) -> usize {
        self.elements.iter().filter(|e| e.genre == genre && !e.vers.is_empty()).count()
    }
    pub fn bilan_texte(&self) -> String {
        format!("{} politique(s), {} portail(s) et {} serveur(s) d'authentification repris, {} point(s) à vérifier.", self.compte("Politique"), self.compte("Portail"), self.compte("Serveur"), self.a_verifier())
    }
    pub fn alerte(&self) -> String {
        let [b, e, a] = self.bilan();
        format!("ATTENTION, l'accès reste fermé tant que les étapes ne sont pas faites à la main : {b} accès bloqué(s), {e} accès élargi(s), {a} autre(s) point(s) à régler avant d'ouvrir.")
    }
    pub fn rapport(&self) -> String {
        csv(self.cellules())
    }
    /// Lignes du rapport sans l'en-tête : type, source, nom, résultat, état, détail.
    pub fn cellules(&self) -> Vec<[String; 6]> {
        let mut l: Vec<[String; 6]> = vec![];
        let [_, elargis, _] = self.bilan();
        l.push(["Bilan".into(), String::new(), String::new(), String::new(), if elargis > 0 { "Accès élargi" } else { "Bloqué" }.into(), self.alerte()]);
        for (lieu, nom, m) in self.a_regler() {
            l.push(["À régler avant la mise en production".into(), lieu, nom, String::new(), effet(&m).into(), m]);
        }
        let etat = |s: &[&'static str], sinon: &'static str| if s.contains(&"manual") { "À la main" } else if s.contains(&"verify") { "À vérifier" } else { sinon };
        for e in &self.elements {
            let s: Vec<&'static str> = e.marques.iter().map(|m| m.sev).collect();
            l.push([e.genre.into(), e.lieu.clone(), e.nom.clone(), e.vers.clone(), etat(&s, if e.vers.is_empty() { "Sans effet" } else { "Reprise" }).into(), e.marques.iter().map(|m| m.msg.as_str()).collect::<Vec<_>>().join(" | ")]);
        }
        for p in &self.points {
            l.push(["Attention".into(), p.lieu.clone(), String::new(), String::new(), etat(&[p.sev], "Info").into(), p.msg.clone()]);
        }
        l.iter().map(|r| r.each_ref().map(|x| visible(x))).collect()
    }
}

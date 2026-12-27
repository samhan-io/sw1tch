//! Utilisateurs, groupes et serveurs d'authentification, et leur usage dans les règles.
//!
//! Une condition d'identité est reprise entière ou pas du tout : un groupe dont un seul membre n'a pas
//! d'équivalent n'est jamais remplacé par un groupe plus petit, plus grand ou vide. Aucun secret n'est
//! gardé en mémoire : seule sa présence est notée.

use crate::controle::ecart;
use crate::lit_fgt::{Arbre, Noeud};
use crate::lit_sns::cles_valeurs;
use crate::modele::*;
use crate::outils::*;
use crate::verif::Ecart;
use std::collections::HashMap;

/// Nom donné à l'annuaire interne Stormshield, que le FortiGate ne nomme pas.
pub const INTERNE: &str = "annuaire.interne";
const RADIUS: &str = "RADIUS";
/// Annuaires externes acceptés par un Stormshield, en plus de l'annuaire interne.
const EXTERNES: usize = 4;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Canal {
    #[default]
    Clair,
    StartTls,
    Ssl,
}
#[derive(Clone, Debug, Default)]
pub struct Annuaire {
    pub nom: String,
    pub base: String,
    pub serveurs: Vec<String>,
    pub port: Option<i64>,
    pub canal: Canal,
    /// Le certificat du serveur était contrôlé.
    pub verifie: bool,
    /// Compte de lecture, en DN complet. Son mot de passe n'est jamais lu.
    pub compte: String,
    /// Attribut qui porte l'identifiant de connexion.
    pub cle: String,
    pub imbriques: bool,
    /// Un filtre réduit les comptes acceptés.
    pub filtre: bool,
    pub refus: Option<String>,
    /// Désactivé dans la source : personne ne s'y authentifie.
    pub eteint: bool,
    pub notes: Vec<String>,
    /// Nom sur la cible.
    pub cible: String,
}
#[derive(Clone, Debug, Default)]
pub struct ServeurRadius {
    pub nom: String,
    pub serveurs: Vec<String>,
    pub port: Option<i64>,
    pub refus: Option<String>,
    /// Désactivé dans la source : personne ne s'y authentifie.
    pub eteint: bool,
    /// Ajouté d'office à tous les groupes (`all-usergroup`).
    pub partout: bool,
    pub notes: Vec<String>,
}
/// Compte local, sans son mot de passe.
#[derive(Clone, Debug, Default)]
pub struct Local {
    pub nom: String,
    /// Nom affiché, pour retrouver un membre cité par son DN.
    pub cn: String,
    pub double: bool,
}
/// Une identité. `annuaire` vide : comptes locaux, ou annuaire interne.
#[derive(Clone, Debug, PartialEq)]
pub enum Terme {
    Groupe { annuaire: String, nom: String, dn: String, membres: Vec<String> },
    Utilisateur { annuaire: String, nom: String },
    /// Tous les comptes d'un annuaire.
    Tous { annuaire: String },
    /// Tous les comptes d'un serveur RADIUS.
    TousRadius { serveur: String },
}
pub type Termes = Result<Vec<Terme>, String>;

/// Condition d'identité d'une règle.
#[derive(Clone, Debug)]
pub struct Qui {
    pub texte: String,
    pub termes: Termes,
    /// Condition écrite sur la cible. Vide : non reprise.
    pub cible: Vec<String>,
}
#[derive(Clone, Debug, Default)]
pub struct Identites {
    pub annuaires: Vec<Annuaire>,
    pub radius: Vec<ServeurRadius>,
    pub locaux: Vec<Local>,
    pub groupes: Vec<(String, Termes)>,
    /// Comptes d'un FortiGate, par nom.
    comptes: HashMap<String, Termes>,
    /// Noms sensibles à la casse : ceux d'un FortiGate.
    exact: bool,
    /// Annuaire, nom et DN de chaque groupe cité par la conf FortiGate, même dans un groupe refusé.
    dn_cites: Vec<(String, String, Vec<String>)>,
    sns: Connus,
    /// Identités à créer sur la cible, avec leur nom.
    ecrits: Vec<(Terme, String)>,
}
impl Identites {
    pub fn vide(&self) -> bool {
        self.annuaires.is_empty() && self.radius.is_empty() && self.locaux.is_empty() && self.groupes.is_empty()
    }
    fn annuaire(&self, n: &str) -> Option<&Annuaire> {
        self.annuaires.iter().find(|a| if self.exact { a.nom == n } else { a.nom.eq_ignore_ascii_case(n) })
    }
}

/* ---------- valeurs citées dans le rapport ---------- */

/// Nom lu dans la source. Une adresse avec identifiant (`compte:motdepasse@serveur`, `?cle=…`) n'est jamais recopiée.
pub(crate) fn sur(s: &str) -> String {
    let c = clean(s);
    if c.contains("://") || c.split_once('?').is_some_and(|x| x.1.contains('=')) || c.split_once(':').is_some_and(|x| x.1.contains('@')) { "(valeur masquée)".into() } else { c }
}
/// Mot-clé d'un réglage : affiché seulement s'il a la forme d'un mot-clé.
pub(crate) fn mot(s: &str) -> String {
    if !s.is_empty() && s.len() <= 40 && s.chars().all(|c| est_mot(c) || matches!(c, '-' | '+' | '.')) { s.into() } else { "(valeur illisible)".into() }
}
/// Serveur introuvable : son nom n'est affiché que s'il en est un.
fn serveur_absent(s: &str) -> String {
    if hote_ok(s) { format!("serveur « {s} » absent du fichier lu") } else { "adresse de serveur illisible, non recopiée".into() }
}

/* ---------- noms distinctifs ---------- */

/// Parties d'un DN, sans tenir compte des virgules échappées.
fn parties(dn: &str) -> Vec<String> {
    let (mut o, mut c, mut echap) = (vec![], String::new(), false);
    for x in dn.chars() {
        if x == ',' && !echap {
            o.push(std::mem::take(&mut c).trim().to_string());
            continue;
        }
        echap = x == '\\' && !echap;
        c.push(x);
    }
    o.push(c.trim().to_string());
    o.retain(|x| !x.is_empty());
    o
}
fn norme(dn: &str) -> Vec<String> {
    parties(dn).iter().map(|p| p.split_once('=').map_or(p.to_lowercase(), |(k, v)| format!("{}={}", k.trim().to_lowercase(), v.trim().to_lowercase()))).collect()
}
/// Vrai si `dn` se trouve sous `base`.
fn sous(dn: &str, base: &str) -> bool {
    let (d, b) = (norme(dn), norme(base));
    !b.is_empty() && d.len() > b.len() && d.ends_with(&b)
}
/// Nom (`cn`) d'un DN, s'il s'écrit sans échappement.
fn cn(dn: &str) -> Option<String> {
    let p = parties(dn);
    let (k, v) = p.first()?.split_once('=')?;
    let v = v.trim();
    (k.trim().eq_ignore_ascii_case("cn") && p.len() > 1 && !v.is_empty() && !v.contains(['\\', '"', '+'])).then(|| v.to_string())
}
/// `dc=example,dc=com` donne `example.com`.
fn domaine(base: &str) -> String {
    norme(base).iter().filter_map(|p| p.strip_prefix("dc=")).collect::<Vec<_>>().join(".")
}
fn hote_ok(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| est_mot(c) || matches!(c, '.' | '-'))
}

/* ---------- lecture FortiGate ---------- */

/// Réglage présent, avec une autre valeur que son défaut.
fn autre_que(e: &Noeud, k: &str, v: &str) -> bool {
    e.plein(k) && !e.est(k, v)
}

pub(crate) fn lire_fgt(ir: &mut Ir, t: &Arbre, secs: &[&(String, usize)]) {
    let sec = |p: &str| -> Vec<&Noeud> { secs.iter().filter(|c| c.0 == p).flat_map(|c| &t.n[c.1].edits).map(|&e| &t.n[e]).collect() };
    let serveurs = |e: &Noeud| ["server", "secondary-server", "tertiary-server"].iter().filter(|k| e.plein(k)).map(|k| e.ou(k, "")).collect::<Vec<_>>();
    let mut id = Identites { exact: true, ..Default::default() };
    for e in sec("user ldap") {
        let mut a = Annuaire { nom: e.nom.clone(), base: e.ou("dn", ""), serveurs: serveurs(e), port: num(&e.ou("port", "")), cle: e.ou("cnid", "cn"), imbriques: e.liste("search-type").iter().any(|x| x == "recursive"), ..Default::default() };
        a.canal = match e.ou("secure", "disable").as_str() { "ldaps" => Canal::Ssl, "starttls" => Canal::StartTls, _ => Canal::Clair };
        a.verifie = a.canal != Canal::Clair && (e.plein("ca-cert") || !e.est("server-identity-check", "disable"));
        if e.est("type", "regular") {
            a.compte = e.ou("username", "");
        }
        a.filtre = e.plein("group-filter");
        if autre_que(e, "member-attr", "memberOf") {
            a.notes.push(format!("groupes lus dans l'attribut « {} »", mot(&e.ou("member-attr", ""))));
        }
        for (k, v, m) in [("group-member-check", "user-attr", "autre méthode de contrôle des groupes"), ("client-cert-auth", "disable", "certificat client")] {
            if autre_que(e, k, v) {
                a.notes.push(m.into());
            }
        }
        if autre_que(e, "two-factor", "disable") {
            ir.point("manual", format!("Annuaire {}", sur(&a.nom)), format!("{RISQUE}second facteur non repris : à refaire avant d'ouvrir l'accès."));
        }
        if a.serveurs.is_empty() || a.base.is_empty() {
            a.refus = Some("serveur ou base DN absent de la conf".into());
        }
        id.annuaires.push(a);
    }
    for e in sec("user radius") {
        let mut r = ServeurRadius { nom: e.nom.clone(), serveurs: serveurs(e), port: num(&e.ou("radius-port", "")).filter(|&p| p > 0), ..Default::default() };
        if r.serveurs.is_empty() {
            r.refus = Some("adresse du serveur absente de la conf".into());
        }
        if autre_que(e, "transport-protocol", "udp") {
            r.refus = Some(format!("transport « {} » : seul UDP est décrit sur la cible", mot(&e.ou("transport-protocol", ""))));
        }
        if e.est("rsso", "enable") {
            r.refus = Some("RADIUS SSO (RSSO), sans équivalent".into());
        }
        if autre_que(e, "auth-type", "auto") {
            r.notes.push(format!("protocole « {} » imposé, non réglable sur la cible", mot(&e.ou("auth-type", ""))));
        }
        r.partout = e.est("all-usergroup", "enable");
        if r.partout {
            ir.point("verify", format!("Serveur RADIUS {}", sur(&r.nom)), "Ajouté d'office à tous les groupes (all-usergroup) : chaque règle limitée à un groupe accepte aussi tous les comptes de ce serveur, comme dans la conf lue.");
        }
        id.radius.push(r);
    }
    let mut locaux: HashMap<String, Termes> = HashMap::new();
    for e in sec("user local") {
        let n = e.nom.clone();
        let double = autre_que(e, "two-factor", "disable");
        let eteint = e.est("status", "disable");
        let vu = match e.ou("type", "password").as_str() {
            _ if eteint => Ok(vec![]),
            "password" => Ok(vec![Terme::Utilisateur { annuaire: String::new(), nom: n.clone() }]),
            "ldap" if id.annuaire(&e.ou("ldap-server", "")).is_some() => Ok(vec![Terme::Utilisateur { annuaire: e.ou("ldap-server", ""), nom: n.clone() }]),
            x => Err(format!("utilisateur « {} » authentifié par « {} », sans équivalent", sur(&n), mot(x))),
        };
        if eteint {
            ir.point("info", format!("Utilisateur {}", sur(&n)), "Compte désactivé dans la conf lue : non repris.");
        } else if double {
            ir.point("manual", format!("Utilisateur {}", sur(&n)), format!("{RISQUE}second facteur (FortiToken, e-mail ou SMS) non repris : à refaire avec les mots de passe à usage unique (TOTP) de Stormshield avant d'ouvrir l'accès."));
        }
        match &vu {
            Ok(l) if l.iter().any(|t| matches!(t, Terme::Utilisateur { annuaire, .. } if annuaire.is_empty())) => id.locaux.push(Local { nom: n.clone(), cn: n.clone(), double }),
            Err(m) => ir.point("manual", format!("Utilisateur {}", sur(&n)), format!("Non repris : {m}.")),
            _ => {}
        }
        locaux.insert(n, vu);
    }
    // Tous les DN de la conf, avant de juger : un groupe refusé ou cité par une seule règle compte aussi.
    let mut cites: Vec<(String, String)> = vec![];
    for e in sec("user group") {
        for m in e.cfg.iter().filter(|c| c.0 == "match").flat_map(|c| &t.n[c.1].edits).map(|&k| &t.n[k]) {
            cites.push((m.ou("server-name", ""), m.ou("group-name", "")));
        }
        if e.est("group-type", "fsso-service") {
            cites.extend(e.liste("member").into_iter().map(|d| (String::new(), d)));
        }
    }
    for e in sec("firewall policy") {
        cites.extend(e.liste("fsso-groups").into_iter().map(|d| (String::new(), d)));
    }
    for (serveur, dn) in cites {
        let a = if serveur.is_empty() { fsso(&id, &dn).ok().and_then(|t| match t { Terme::Groupe { annuaire, .. } => Some(annuaire), _ => None }) } else { Some(serveur) };
        if let (Some(a), Some(n)) = (a, cn(&dn)) {
            let x = (a, n.to_lowercase(), norme(&dn));
            if !id.dn_cites.contains(&x) {
                id.dn_cites.push(x);
            }
        }
    }
    for e in sec("user group") {
        let g = groupe_fgt(&id, &locaux, t, e);
        id.groupes.push((e.nom.clone(), g));
    }
    id.comptes = locaux;
    for (p, m) in [
        ("user tacacs+", "Serveurs TACACS+ : Stormshield n'en décrit aucun équivalent. À remplacer par LDAP ou RADIUS."),
        ("user saml", "SAML : aucun équivalent documenté sur Stormshield. SNS 5 propose OpenID Connect, un autre protocole : à refaire côté fournisseur d'identité."),
        ("user fsso", "FSSO : l'agent n'est pas le même. Installer l'agent SSO de Stormshield, puis le déclarer dans Utilisateurs > Authentification avec une nouvelle clé."),
        ("user fsso-polling", "FSSO sans agent : à refaire avec l'agent SSO de Stormshield."),
        ("user krb-keytab", "Kerberos : fichier de clés à régénérer pour la cible."),
        ("user peer", "Utilisateurs par certificat : à refaire avec la méthode « Certificat (SSL) »."),
    ] {
        let l = sec(p);
        if !l.is_empty() {
            ir.point("manual", "Authentification", format!("{m} Non repris : {}.", premiers(&l.iter().map(|e| sur(&e.nom)).collect::<Vec<_>>(), 6)));
        }
    }
    ir.ident = id;
}

/// Groupe d'annuaire remonté par FSSO : son DN doit se trouver sous un annuaire lu.
fn fsso(id: &Identites, dn: &str) -> Result<Terme, String> {
    let a = id.annuaires.iter().filter(|a| sous(dn, &a.base)).max_by_key(|a| parties(&a.base).len());
    match (a, cn(dn)) {
        (Some(a), Some(nom)) => Ok(Terme::Groupe { annuaire: a.nom.clone(), nom, dn: dn.into(), membres: vec![] }),
        _ => Err(format!("groupe FSSO « {} » hors des annuaires LDAP de la conf", sur(dn))),
    }
}

fn groupe_fgt(id: &Identites, locaux: &HashMap<String, Termes>, t: &Arbre, e: &Noeud) -> Termes {
    let membres = e.liste("member");
    match e.ou("group-type", "firewall").as_str() {
        "firewall" => {}
        "fsso-service" => return membres.iter().map(|m| fsso(id, m)).collect(),
        x => return Err(format!("groupe de type « {} », sans équivalent", mot(x))),
    }
    let regles: Vec<&Noeud> = e.cfg.iter().filter(|c| c.0 == "match").flat_map(|c| &t.n[c.1].edits).map(|&k| &t.n[k]).collect();
    if let Some(r) = regles.iter().find(|r| !membres.contains(&r.ou("server-name", ""))) {
        return Err(format!("correspondance avec le serveur « {} », qui n'est pas membre du groupe", sur(&r.ou("server-name", ""))));
    }
    let (mut o, mut internes) = (vec![], vec![]);
    for m in &membres {
        let siennes: Vec<String> = regles.iter().filter(|r| r.est("server-name", m)).map(|r| r.ou("group-name", "")).collect();
        let (l, a, r) = (locaux.get(m), id.annuaire(m).filter(|a| a.nom == *m), id.radius.iter().find(|r| r.nom == *m));
        match (l, a, r) {
            (Some(Ok(l)), None, None) => l.iter().for_each(|t| match t {
                Terme::Utilisateur { annuaire, nom } if annuaire.is_empty() => internes.push(nom.clone()),
                t => o.push(t.clone()),
            }),
            (Some(Err(m)), None, None) => return Err(m.clone()),
            // Sans correspondance, tous les comptes du serveur sont membres.
            (None, Some(a), None) if siennes.is_empty() => o.push(Terme::Tous { annuaire: a.nom.clone() }),
            (None, Some(a), None) => {
                for dn in siennes {
                    if a.notes.iter().any(|n| n.starts_with("groupes lus")) {
                        return Err(format!("annuaire « {} » : groupes lus dans un attribut particulier", sur(m)));
                    }
                    let Some(nom) = cn(&dn) else { return Err(format!("« {} » n'est pas le DN d'un groupe", sur(&dn))) };
                    if !sous(&dn, &a.base) {
                        return Err(format!("groupe « {} » hors de la base DN de l'annuaire « {} »", sur(&nom), sur(m)));
                    }
                    o.push(Terme::Groupe { annuaire: a.nom.clone(), nom, dn, membres: vec![] });
                }
            }
            (None, None, Some(r)) if siennes.is_empty() => o.push(Terme::TousRadius { serveur: r.nom.clone() }),
            (None, None, Some(_)) => return Err(format!("groupe renvoyé par le serveur RADIUS « {} » : l'attribut attendu par la cible n'est pas documenté", sur(m))),
            (None, None, None) => return Err(format!("membre « {} » absent de la conf, ou d'un type sans équivalent", sur(m))),
            _ => return Err(format!("le nom « {} » désigne à la fois un utilisateur et un serveur", sur(m))),
        }
    }
    o.extend(id.radius.iter().filter(|r| r.partout && !membres.contains(&r.nom)).map(|r| Terme::TousRadius { serveur: r.nom.clone() }));
    if !internes.is_empty() {
        o.push(Terme::Groupe { annuaire: String::new(), nom: e.nom.clone(), dn: String::new(), membres: uniq(internes) });
    }
    Ok(o)
}

/// Critères `groups`, `users` et `fsso-groups` d'une politique.
pub(crate) fn regle_fgt(ir: &Ir, e: &Noeud, r: &mut Regle) {
    let (mut noms, mut textes, mut termes): (usize, Vec<String>, Termes) = (0, vec![], Ok(vec![]));
    for (k, quoi) in [("groups", "groupes d'utilisateurs"), ("users", "utilisateurs"), ("fsso-groups", "groupes FSSO")] {
        let Some(l) = e.sets.get(k) else { continue };
        noms += 1;
        textes.push(format!("{quoi} ({})", premiers(&l.iter().map(|x| sur(x)).collect::<Vec<_>>(), 4)));
        for n in l {
            let t = match k {
                "groups" => ir.ident.groupes.iter().find(|g| g.0 == *n).map_or_else(|| Err(format!("groupe « {} » absent de la conf", sur(n))), |g| g.1.clone()),
                "users" => utilisateur_fgt(ir, n),
                _ => fsso(&ir.ident, n).map(|t| vec![t]),
            };
            match (&mut termes, t) {
                (Ok(o), Ok(t)) => o.extend(t),
                (Ok(_), Err(m)) => termes = Err(m),
                _ => {}
            }
        }
        if l.is_empty() {
            termes = Err("valeur vide".into());
        }
    }
    if noms > 0 {
        poser(r, textes.join(", "), termes);
    }
}
fn utilisateur_fgt(ir: &Ir, n: &str) -> Termes {
    ir.ident.comptes.get(n).cloned().unwrap_or_else(|| Err(format!("utilisateur « {} » absent de la conf", sur(n))))
}
/// Comptes que désigne un groupe ou un utilisateur admis dans le VPN SSL.
pub fn termes_acces(ir: &Ir, groupe: bool, nom: &str, domaine: &str) -> Termes {
    match (ir.fgt, groupe) {
        (true, true) => ir.ident.groupes.iter().find(|g| g.0 == nom).map_or_else(|| Err(format!("groupe « {} » absent de la conf", sur(nom))), |g| g.1.clone()),
        (true, false) => utilisateur_fgt(ir, nom),
        _ => ir.ident.termes_sns(nom, if groupe { "group" } else { "user" }, domaine, ""),
    }
}
/// La même identité dans un droit d'accès Stormshield (`USER ACCESS RIGHT`).
pub(crate) fn droit_sns(id: &Identites, t: &Terme) -> Result<String, String> {
    if matches!(t, Terme::Tous { .. } | Terme::TousRadius { .. }) {
        return Err("« tous les comptes » d'un serveur ne se désigne pas dans un droit d'accès".into());
    }
    let c = cles_valeurs(&condition_sns(id, t)?);
    Ok(format!("{}={} DomainName={}", champ(&c, "srcusertype"), q(champ(&c, "srcuser")), champ(&c, "srcuserdomain")))
}
impl Identites {
    /// Identité créée sur le FortiGate sous ce nom.
    pub(crate) fn ecrit_sous(&self, nom: &str) -> Option<&Terme> {
        self.ecrits.iter().find(|x| clean(&x.1) == nom).map(|x| &x.0)
    }
}
/// Rattache la condition à la règle. Personne ne pouvait la remplir : la règle ne laissait rien passer.
fn poser(r: &mut Regle, texte: String, termes: Termes) {
    if termes.as_ref().is_ok_and(|t| t.is_empty()) {
        r.flag("manual", format!("Condition sur l'identité sans aucun membre actif : {texte}. Groupe vide, compte ou serveur désactivé : la règle ne visait personne, elle ne doit pas viser tout le monde."));
        r.vide = true;
        return;
    }
    r.qui = Some(Qui { texte, termes, cible: vec![] });
}

/* ---------- lecture Stormshield ---------- */

type Champs = HashMap<String, String>;
fn champ<'a>(o: &'a Champs, k: &str) -> &'a str {
    o.get(k).map_or("", String::as_str)
}
/// Commandes et sorties de commandes lues au fil du fichier.
#[derive(Default)]
pub struct Lecture {
    section: String,
    domaine: String,
    liste: bool,
    annuaires: Vec<Champs>,
    attributs: Vec<Champs>,
    interne: Option<String>,
    /// Réglages de l'annuaire interne : état, groupes imbriqués.
    reglages: Champs,
    defaut: String,
    radius: Champs,
    agents: usize,
    comptes: Vec<Champs>,
    groupes: Vec<ActeGroupe>,
    /// Annuaires touchés par une commande non suivie. `*` : tous.
    douteux: Vec<String>,
    /// Domaine et DN, d'après `USER GROUP LIST`.
    dns: Vec<(String, String)>,
    acces: Vec<Champs>,
    /// Une commande a pu retirer ou changer des comptes sans être suivie.
    incertain: bool,
}
/// Ce qu'une commande ou une réponse dit d'un groupe.
struct ActeGroupe {
    domaine: String,
    nom: String,
    membres: Vec<String>,
    /// Ajout à un groupe existant, et non contenu entier.
    ajout: bool,
}
/// Un secret ne doit même pas entrer en mémoire.
fn sans_secret(o: Champs) -> Champs {
    o.into_iter().filter(|(k, _)| !["pass", "key", "secret", "psk"].iter().any(|x| k.contains(x))).collect()
}
pub fn commande_connue(h: &str) -> bool {
    ["LDAP ", "AUTH "].iter().any(|p| h.starts_with(p))
}
impl Lecture {
    fn mots(l: &str) -> String {
        l.split_whitespace().take_while(|m| !m.contains('=') && !m.starts_with('"')).collect::<Vec<_>>().join(" ").to_uppercase()
    }
    fn fusion(l: &mut Vec<Champs>, o: Champs) {
        match l.iter_mut().find(|a| champ(a, "domainname").eq_ignore_ascii_case(champ(&o, "domainname"))) {
            Some(a) => a.extend(o),
            None => l.push(o),
        }
    }
    /// Suite d'une ligne `CONFIG …`.
    pub fn config(&mut self, c: &str) {
        (self.section, self.liste) = (String::new(), false);
        let h = Self::mots(c);
        if !commande_connue(&h) {
            return;
        }
        let mut o = sans_secret(cles_valeurs(c));
        // Le guide écrit aussi « domain= ».
        if let Some(d) = o.remove("domain") {
            o.entry("domainname".into()).or_insert(d);
        }
        let d = champ(&o, "domainname").to_string();
        let v = |k: &str| champ(&o, k).to_string();
        let interne = |x: &Self, d: &str| x.interne.as_ref().is_some_and(|i| i.eq_ignore_ascii_case(d));
        let mots: Vec<&str> = h.split(' ').collect();
        match (mots[0], mots[1]) {
            ("LDAP", "EXTERNAL") => {
                // Nouvelle déclaration : rien ne reste de la précédente.
                self.annuaires.retain(|a| !champ(a, "domainname").eq_ignore_ascii_case(&d));
                if interne(self, &d) {
                    self.interne = None;
                }
                self.annuaires.push(o);
            }
            ("LDAP", "INITIALIZE") => self.interne = Some(d),
            ("LDAP", "DEFAULT") => if !d.is_empty() { self.defaut = d },
            ("LDAP", "SHOW") => self.domaine = d,
            // Sans argument, ces commandes ne font que lire.
            ("LDAP", "STATE") if v("state").is_empty() => {}
            ("LDAP", "UPDATE" | "SETMAP" | "STATE") => {
                let Some(d) = self.vise(&d) else { return self.douteux.push("*".into()) };
                o.insert("domainname".into(), d.clone());
                if mots[1] == "SETMAP" {
                    Self::fusion(&mut self.attributs, o);
                } else if interne(self, &d) {
                    self.reglages.extend(o);
                } else {
                    Self::fusion(&mut self.annuaires, o);
                }
            }
            ("LDAP", "REMOVE") => self.renommer(&d, None),
            ("LDAP", "RENAME") => {
                let n = v("newname");
                if n.is_empty() || interne(self, &n) || self.annuaires.iter().any(|a| champ(a, "domainname").eq_ignore_ascii_case(&n)) {
                    self.douteux.push("*".into());
                } else {
                    self.renommer(&d, Some(&n));
                }
            }
            ("LDAP", "ACTIVATE" | "CHECK" | "COUNT" | "LIST" | "USAGE" | "PASSWORD" | "PUBLIC") if !h.contains("CANCEL") => {}
            ("LDAP", _) => {
                let d = if h.contains("CANCEL") { None } else { self.vise(&d) };
                self.douteux.push(d.unwrap_or("*".into()));
            }
            ("AUTH", "RADIUS") => self.radius.extend(o),
            ("AUTH", "AGENT") => self.agents += 1,
            _ => {}
        }
    }
    /// Annuaire visé par une commande : le sien, sinon celui par défaut, sinon le seul connu.
    fn vise(&self, d: &str) -> Option<String> {
        if !d.is_empty() || !self.defaut.is_empty() {
            return Some(if d.is_empty() { self.defaut.clone() } else { d.into() });
        }
        match (&self.interne, self.annuaires.as_slice()) {
            (Some(i), []) => Some(i.clone()),
            (None, [a]) => Some(champ(a, "domainname").into()),
            _ => None,
        }
    }
    /// Renomme un annuaire et tout ce qui le cite. `None` : le retire.
    fn renommer(&mut self, d: &str, n: Option<&str>) {
        if d.is_empty() {
            return self.douteux.push("*".into());
        }
        let vise = |x: &str| x.eq_ignore_ascii_case(d);
        // Sans nom d'annuaire, une ligne lue plus haut pouvait viser celui-ci.
        if n.is_none() && (self.groupes.iter().any(|g| g.domaine.is_empty()) || self.comptes.iter().any(|c| champ(c, "domainname").is_empty())) {
            self.incertain = true;
        }
        for l in [&mut self.annuaires, &mut self.attributs, &mut self.comptes] {
            l.retain(|a| n.is_some() || !vise(champ(a, "domainname")));
            for a in l.iter_mut().filter(|a| vise(champ(a, "domainname"))) {
                a.insert("domainname".into(), n.unwrap_or("").into());
            }
        }
        self.groupes.retain(|g| n.is_some() || !vise(&g.domaine));
        self.dns.retain(|x| n.is_some() || !vise(&x.0));
        self.douteux.retain(|x| n.is_some() || !vise(x));
        if n.is_none() && self.interne.as_deref().is_some_and(vise) {
            (self.interne, self.reglages) = (None, Champs::new());
        }
        let noms = self.groupes.iter_mut().map(|g| &mut g.domaine).chain(self.dns.iter_mut().map(|x| &mut x.0)).chain(self.douteux.iter_mut()).chain(self.interne.as_mut()).chain([&mut self.defaut]);
        for x in noms.filter(|x| vise(x)) {
            *x = n.unwrap_or("").into();
        }
    }
    /// Lignes `USER …`, et sorties de `CONFIG LDAP SHOW`, `CONFIG AUTH SHOW`, `USER GROUP LIST`… Vrai si la ligne est comprise.
    pub fn ligne(&mut self, l: &str) -> bool {
        if let Some(c) = sans_prefixe(l, "USER ") {
            let h = Self::mots(c);
            // Suivies : créations en arguments nommés. Le reste peut avoir retiré un membre.
            let suivie = ["CREATE", "GROUP NEW", "GROUP ADDTO", "GROUP LIST", "GROUP SHOW", "GROUP CHECK", "PASSWORD", "LIST", "SHOW"].contains(&h.as_str());
            let lecture = ["ACCESS", "LIST", "SHOW", "PASSWORD", "GROUP LIST", "GROUP SHOW", "GROUP CHECK"].iter().any(|x| h.starts_with(x));
            self.incertain |= !suivie && !lecture;
            if !["CREATE", "GROUP", "ACCESS", "LIST", "SHOW", "PASSWORD", "UPDATE"].iter().any(|x| h == *x || h.starts_with(&format!("{x} "))) {
                return false;
            }
            (self.section, self.liste) = (String::new(), h.starts_with("GROUP LIST"));
            let o = sans_secret(cles_valeurs(c));
            let v = |k: &str| champ(&o, k).to_string();
            self.domaine = v("domainname");
            match h.as_str() {
                "CREATE" => self.comptes.push(o),
                "GROUP NEW" => self.groupes.push(ActeGroupe { domaine: v("domainname"), nom: v("name"), membres: vec![v("member")], ajout: false }),
                "GROUP ADDTO" => self.groupes.push(ActeGroupe { domaine: v("domainname"), nom: v("group"), membres: vec![v("member")], ajout: true }),
                "ACCESS INSERT" => self.acces.push(o),
                _ => {}
            }
            return true;
        }
        if let Some(s) = l.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            let s = s.to_lowercase();
            self.liste = false;
            self.section = if ["ext_ldap", "ldap", "radius", "user", "group"].contains(&s.as_str()) { s } else { String::new() };
            let o: Champs = [("domainname".to_string(), self.domaine.clone())].into();
            match self.section.as_str() {
                "ext_ldap" => self.annuaires.push(o),
                "ldap" => self.interne = Some(self.domaine.clone()),
                "user" => self.comptes.push(o),
                "group" => self.groupes.push(ActeGroupe { domaine: self.domaine.clone(), nom: String::new(), membres: vec![], ajout: false }),
                _ => {}
            }
            return !self.section.is_empty();
        }
        if self.liste && a_prefixe(l, &["cn="]) {
            // Plusieurs DN peuvent tenir sur une ligne.
            let bas = l.to_ascii_lowercase();
            let mut debut = 0;
            for fin in bas.match_indices(" cn=").map(|x| x.0).chain([l.len()]) {
                self.dns.push((self.domaine.clone(), l[debut..fin].trim().trim_matches('"').into()));
                debut = fin;
            }
            return true;
        }
        let Some((k, v)) = l.split_once('=').filter(|(k, _)| !self.section.is_empty() && !k.is_empty() && k.trim().chars().all(est_mot)) else {
            self.section.clear();
            return false;
        };
        let (k, v) = (k.trim().to_lowercase(), v.trim().trim_matches('"').to_string());
        let Some((k, v)) = sans_secret([(k, v)].into()).into_iter().next() else { return true };
        match self.section.as_str() {
            "ext_ldap" => { self.annuaires.last_mut().unwrap().insert(k, v); }
            "ldap" => { self.reglages.insert(k, v); }
            "radius" => { self.radius.insert(k, v); }
            "user" => { self.comptes.last_mut().unwrap().insert(k, v); }
            "group" => {
                let g = self.groupes.last_mut().unwrap();
                if k == "cn" { g.nom = v } else if k == "member" || k.starts_with("member_") { g.membres.push(v) }
            }
            _ => {}
        }
        true
    }

    /// Une fois les objets connus.
    pub fn finir(mut self, ir: &mut Ir) {
        let hote = |ir: &Ir, n: &str| match ir.addr.get(n).map(|o| &o.genre) {
            Some(Genre::Ip(a, b)) if a == b => Some(n2ip(*a)),
            Some(Genre::Fqdn(f)) => Some(f.clone()),
            Some(_) => None,
            // Un nom sans point est un objet absent du fichier.
            None => (hote_ok(n) && n.contains('.')).then(|| n.to_string()),
        };
        let port = |ir: &Ir, p: &str| num(p).or_else(|| ir.svc.get(p).and_then(|s| s.atoms.as_ref()).and_then(|a| a.first()).filter(|a| a.a == a.b).map(|a| a.a));
        let mut id = Identites::default();
        for o in &self.annuaires {
            let v = |k: &str| champ(o, k);
            let base = v("basedn").to_string();
            let mut a = Annuaire { nom: if v("domainname").is_empty() { domaine(&base) } else { v("domainname").into() }, port: port(ir, v("port")), imbriques: v("nestedgroups") == "1", base, ..Default::default() };
            if a_prefixe(v("auth"), &["ssl", "ldaps"]) {
                a.canal = Canal::Ssl;
            }
            a.verifie = !v("cacert").is_empty() || !v("fwca").is_empty();
            if !v("user").is_empty() {
                // Relatif à la base, sauf demande contraire.
                a.compte = if v("fulladmindn") == "1" || sous(v("user"), &a.base) { v("user").into() } else { format!("{},{}", v("user"), a.base) };
            }
            a.cle = self.attributs.iter().find(|x| champ(x, "domainname").eq_ignore_ascii_case(v("domainname"))).map_or(String::new(), |x| champ(x, "uid").into());
            a.filtre = !v("usersfilter").is_empty();
            if !v("groupsfilter").is_empty() {
                a.notes.push("filtre sur les groupes".into());
            }
            if v("groupschema").eq_ignore_ascii_case("posixgroup") {
                a.notes.push("groupes POSIX : régler group-member-check".into());
            }
            for k in ["host", "backuphost"].into_iter().filter(|k| !v(k).is_empty()) {
                match hote(ir, v(k)) {
                    Some(h) => a.serveurs.push(h),
                    None => a.refus = Some(serveur_absent(v(k))),
                }
            }
            if a.serveurs.is_empty() || a.base.is_empty() || a.nom.is_empty() {
                a.refus.get_or_insert("serveur, base DN ou nom de domaine absent du fichier lu".into());
            }
            if ["0", "off"].contains(&v("state").to_lowercase().as_str()) {
                (a.refus, a.eteint) = (Some("désactivé dans la conf lue".into()), true);
            }
            if self.douteux.iter().any(|d| d == "*" || d.eq_ignore_ascii_case(&a.nom)) {
                (a.refus, a.eteint) = (Some("une commande « CONFIG LDAP … » non suivie a pu le changer. Donner la réponse de « CONFIG LDAP SHOW »".into()), false);
            }
            if id.annuaire(&a.nom).is_none() {
                id.annuaires.push(a);
            }
        }
        if !champ(&self.radius, "host").is_empty() {
            let v = |k: &str| champ(&self.radius, k);
            let mut r = ServeurRadius { nom: RADIUS.into(), port: port(ir, v("port")).filter(|&p| p != 1812), ..Default::default() };
            for k in ["host", "bhost"].into_iter().filter(|k| !v(k).is_empty()) {
                match hote(ir, v(k)) {
                    Some(h) => r.serveurs.push(h),
                    None => r.refus = Some(serveur_absent(v(k))),
                }
            }
            if ["0", "off"].contains(&v("state").to_lowercase().as_str()) {
                (r.refus, r.eteint) = (Some("désactivé dans la conf lue".into()), true);
            }
            if !v("bport").is_empty() && v("bport") != v("port") {
                r.notes.push("le serveur de secours avait un autre port".into());
            }
            id.radius.push(r);
        }
        // Domaine d'un compte ou d'un groupe : celui de la commande, sinon l'annuaire par défaut.
        let interne = self.interne.clone();
        self.incertain |= interne.as_ref().is_some_and(|i| self.douteux.iter().any(|d| d == "*" || d.eq_ignore_ascii_case(i)));
        let seul = match (&interne, id.annuaires.as_slice()) { (Some(i), []) => i.clone(), (None, [a]) => a.nom.clone(), _ => String::new() };
        let defaut = if self.defaut.is_empty() { seul } else { self.defaut.clone() };
        let chez = |d: &str| -> Option<String> {
            let d = if d.is_empty() { defaut.as_str() } else { d };
            if interne.as_ref().is_some_and(|i| i.eq_ignore_ascii_case(d)) {
                return Some(String::new());
            }
            id.annuaires.iter().find(|a| a.nom.eq_ignore_ascii_case(d)).map(|a| a.nom.clone())
        };
        let mut sans_domaine = 0;
        let mut comptes: Vec<(String, Local)> = vec![];
        for o in &self.comptes {
            let v = |k: &str| champ(o, k);
            let cn = if v("cn").is_empty() { format!("{} {}", v("gname"), v("name")).trim().to_string() } else { v("cn").into() };
            match chez(v("domainname")).filter(|_| !v("uid").is_empty()) {
                Some(d) => comptes.push((d, Local { nom: v("uid").into(), cn, double: false })),
                None => sans_domaine += 1,
            }
        }
        // Fusion une fois l'annuaire connu : une ligne peut le nommer, et la suivante non.
        let mut groupes: Vec<(String, String, Vec<String>)> = vec![];
        let mut partiels: Vec<String> = vec![];
        for g in std::mem::take(&mut self.groupes).into_iter().filter(|g| !g.nom.is_empty()) {
            let Some(d) = chez(&g.domaine) else {
                sans_domaine += 1;
                partiels.push(g.nom.to_lowercase());
                continue;
            };
            match (groupes.iter_mut().find(|x| x.0 == d && x.1.eq_ignore_ascii_case(&g.nom)), g.ajout) {
                (Some(x), true) => x.2.extend(g.membres),
                (Some(x), false) => x.2 = g.membres,
                (None, ajout) => {
                    // Ajouts sans la création : le début du groupe est inconnu.
                    if ajout && d.is_empty() {
                        partiels.push(g.nom.to_lowercase());
                    }
                    groupes.push((d, g.nom, g.membres));
                }
            }
        }
        for d in self.dns.iter_mut() {
            d.0 = chez(&d.0).unwrap_or("\0".into());
        }
        if sans_domaine > 0 {
            ir.point("verify", "Utilisateurs", format!("{sans_domaine} compte(s) ou groupe(s) sans annuaire connu : non repris. Donner aussi la sortie de « CONFIG LDAP SHOW domainname=… »."));
        }
        id.locaux = comptes.iter().filter(|c| c.0.is_empty()).map(|c| c.1.clone()).collect();
        let interne_eteint = ["0", "off"].contains(&champ(&self.reglages, "state").to_lowercase().as_str());
        if (self.incertain || interne_eteint) && !id.locaux.is_empty() {
            ir.point("manual", "Utilisateurs locaux", format!("Non repris ({}) : {}. Créer à la main ceux qui existent encore.",
                if interne_eteint { "annuaire interne désactivé" } else { "une commande non suivie a pu les retirer ou les changer" }, premiers(&id.locaux.iter().map(|l| sur(&l.nom)).collect::<Vec<_>>(), 8)));
            id.locaux.clear();
        }
        let imbriques = champ(&self.reglages, "nestedgroups").to_string();
        if imbriques.is_empty() {
            let est_groupe = |m: &String| { let c = cn(m).unwrap_or(m.clone()); groupes.iter().any(|g| g.0.is_empty() && g.1.eq_ignore_ascii_case(&c)) };
            let l: Vec<String> = groupes.iter().filter(|g| g.0.is_empty() && g.2.iter().any(est_groupe)).map(|g| sur(&g.1)).collect();
            if !l.is_empty() {
                ir.point("verify", "Groupes imbriqués", format!("Le fichier ne dit pas si les sous-groupes étaient admis (nestedgroups). Leurs membres sont comptés dans : {}. Comparer avec l'équipement.", premiers(&l, 8)));
            }
        }
        let bases: HashMap<String, String> = self.annuaires.iter().map(|a| (champ(a, "domainname").to_lowercase(), champ(a, "groupsdn").to_string())).collect();
        id.sns = Connus { incertain: self.incertain, interne, interne_eteint, sans_imbriques: imbriques == "0", partiels, defaut, comptes, groupes, dns: std::mem::take(&mut self.dns), bases };
        let l: Vec<(String, String)> = id.sns.groupes.iter().filter(|g| !g.1.is_empty()).map(|g| (g.0.clone(), g.1.clone())).collect();
        id.groupes = l.into_iter().map(|(d, n)| { let t = id.groupe_sns(&d, &n); (n, t) }).collect();
        if self.agents > 0 {
            ir.point("manual", "Authentification", "Agent SSO Stormshield : le FortiGate utilise un autre agent (FSSO). L'installer, le déclarer avec un nouveau mot de passe, puis ajouter ses groupes aux politiques. D'ici là, l'utilisateur devra s'identifier.");
        }
        let actif = |o: &&Champs| champ(o, "state") != "off";
        let (bloques, totp) = (self.acces.iter().filter(actif).filter(|o| champ(o, "auth") == "block").count(), self.acces.iter().filter(actif).filter(|o| champ(o, "totp") == "1").count());
        if bloques > 0 {
            ir.point("manual", "Politique d'authentification", format!("{RISQUE}{bloques} règle(s) interdisaient à des utilisateurs de s'authentifier. Le FortiGate n'a pas cette étape : ces comptes pourraient passer les politiques de leurs groupes. Les retirer de ces groupes, ou les désactiver."));
        }
        if totp > 0 {
            ir.point("manual", "Politique d'authentification", format!("{RISQUE}{totp} règle(s) exigeaient un mot de passe à usage unique (TOTP) : second facteur perdu, à refaire avec FortiToken avant d'ouvrir l'accès."));
        }
        if self.acces.len() > bloques {
            ir.point("verify", "Politique d'authentification", "Non reprise : sur FortiGate, ce sont les groupes des politiques qui demandent l'authentification. Comparer les sources et les méthodes autorisées.");
        }
        ir.ident = id;
    }
}
/// Ce que le fichier Stormshield dit des comptes. Domaine vide : annuaire interne.
#[derive(Clone, Debug, Default)]
pub struct Connus {
    incertain: bool,
    interne: Option<String>,
    interne_eteint: bool,
    /// `nestedgroups=0` : l'effet sur un sous-groupe déjà présent n'est pas documenté.
    sans_imbriques: bool,
    /// Groupes, en minuscules, dont une partie des membres est inconnue.
    partiels: Vec<String>,
    defaut: String,
    comptes: Vec<(String, Local)>,
    groupes: Vec<(String, String, Vec<String>)>,
    dns: Vec<(String, String)>,
    bases: HashMap<String, String>,
}
impl Identites {
    /// Vrai si le DN vient de `groupsdn`, sans avoir été lu.
    fn dn_suppose(&self, t: &Terme) -> bool {
        matches!(t, Terme::Groupe { annuaire, dn, .. } if !self.exact && !annuaire.is_empty() && !self.sns.dns.iter().any(|x| x.0 == *annuaire && x.1 == *dn))
    }
    fn connu_groupe(&self, d: &str, n: &str) -> bool {
        let c = &self.sns;
        c.groupes.iter().any(|g| g.0 == d && g.1.eq_ignore_ascii_case(n)) || c.dns.iter().any(|x| x.0 == d && cn(&x.1).is_some_and(|c| c.eq_ignore_ascii_case(n)))
    }
    fn groupe_sns(&self, d: &str, n: &str) -> Termes {
        let c = &self.sns;
        if !d.is_empty() {
            let a = self.annuaire(d).unwrap();
            if a.eteint {
                return Ok(vec![]);
            }
            let mut l = uniq(c.dns.iter().filter(|x| x.0 == d && sous(&x.1, &a.base) && cn(&x.1).is_some_and(|c| c.eq_ignore_ascii_case(n))).map(|x| x.1.clone()));
            if l.is_empty() && !n.contains([',', '+', '"', '\\', '<', '>', ';', '=']) {
                let base = &a.base;
                l.extend(c.bases.get(&d.to_lowercase()).filter(|b| sous(b, base) || norme(b) == norme(base)).map(|b| format!("cn={n},{b}")));
            }
            return match l.as_slice() {
                [dn] => Ok(vec![Terme::Groupe { annuaire: d.into(), nom: n.into(), dn: dn.clone(), membres: vec![] }]),
                [] => Err(format!("DN du groupe « {} » inconnu. Ajouter au fichier la commande « USER GROUP LIST domainname={} » et sa réponse", sur(n), sur(d))),
                _ => Err(format!("plusieurs groupes « {} » dans l'annuaire « {} »", sur(n), sur(d))),
            };
        }
        if c.interne_eteint {
            return Ok(vec![]);
        }
        if c.incertain {
            return Err(format!("des commandes non suivies ont pu changer le groupe « {} ». Les retirer du fichier et donner la réponse de « USER GROUP SHOW »", sur(n)));
        }
        let mut membres = vec![];
        self.deplier(n, &mut vec![], &mut membres)?;
        if membres.is_empty() {
            return Ok(vec![]);
        }
        Ok(vec![Terme::Groupe { annuaire: String::new(), nom: n.into(), dn: String::new(), membres: uniq(membres) }])
    }
    /// Comptes d'un groupe interne, sous-groupes compris. Un membre inconnu rend tout le groupe inconnu.
    fn deplier(&self, n: &str, vus: &mut Vec<String>, o: &mut Vec<String>) -> Result<(), String> {
        let trouve = |n: &str| self.sns.groupes.iter().find(|g| g.0.is_empty() && g.1.eq_ignore_ascii_case(n));
        let Some(g) = trouve(n) else { return Err(format!("membres du groupe « {} » absents du fichier lu", sur(n))) };
        if vus.contains(&g.1) {
            return Ok(());
        }
        vus.push(g.1.clone());
        if self.sns.partiels.contains(&n.to_lowercase()) {
            return Err(format!("une partie des membres du groupe « {} » est inconnue. Donner la réponse de « USER GROUP SHOW »", sur(n)));
        }
        for m in &g.2 {
            let court = cn(m).unwrap_or(m.clone());
            // Un nom affiché porté par deux comptes ne désigne personne avec certitude.
            let l: Vec<&Local> = self.locaux.iter().filter(|l| l.nom.eq_ignore_ascii_case(m) || (court != *m && l.cn.eq_ignore_ascii_case(&court))).collect();
            match (l.as_slice(), trouve(&court)) {
                ([l], None) => o.push(l.nom.clone()),
                ([], Some(_)) if self.sns.sans_imbriques => return Err(format!("groupe « {} » placé dans « {} » alors que les groupes imbriqués sont refusés (nestedgroups=0) : effet non documenté", sur(&court), sur(n))),
                ([], Some(_)) => self.deplier(&court, vus, o)?,
                _ => return Err(format!("membre « {} » du groupe « {} » absent du fichier lu, ou en double", sur(m), sur(n))),
            }
        }
        Ok(())
    }
    /// Comptes de l'annuaire interne. Inconnu ne veut pas dire vide.
    fn tous_internes(&self) -> Termes {
        if self.sns.interne.is_none() || self.sns.interne_eteint {
            return Ok(vec![]);
        }
        if self.sns.incertain {
            return Err("des commandes non suivies ont pu changer les comptes de l'annuaire interne".into());
        }
        if self.locaux.is_empty() {
            return Err("comptes de l'annuaire interne absents du fichier lu".into());
        }
        let l: Vec<String> = self.locaux.iter().map(|l| l.nom.clone()).collect();
        Ok(vec![Terme::Groupe { annuaire: String::new(), nom: "Utilisateurs_internes".into(), dn: String::new(), membres: l }])
    }
    fn termes_sns(&self, qui: &str, genre: &str, dom: &str, methode: &str) -> Termes {
        if qui.starts_with('!') {
            return Err("négation d'un utilisateur, sans équivalent".into());
        }
        if qui.eq_ignore_ascii_case("unknown") || a_prefixe(qui, &["unknown@"]) {
            return Err("utilisateurs non authentifiés, sans équivalent".into());
        }
        // Un export écrit aussi « nom@annuaire ».
        let (nom, d) = if dom.is_empty() { qui.rsplit_once('@').unwrap_or((qui, "")) } else { (qui, dom) };
        let tous = nom.eq_ignore_ascii_case("any");
        if tous && (d.is_empty() || d.eq_ignore_ascii_case("any")) {
            // Un serveur éteint n'authentifie personne : il ne compte pas. Un serveur inconnu, si.
            let radius = self.radius.iter().filter(|r| !r.eteint).map(|r| Terme::TousRadius { serveur: r.nom.clone() });
            if methode == "radius" {
                return if self.radius.is_empty() { Err("aucun serveur RADIUS dans le fichier lu".into()) } else { Ok(radius.collect()) };
            }
            if self.annuaires.is_empty() && self.radius.is_empty() && self.sns.interne.is_none() {
                return Err("aucun annuaire ni serveur dans le fichier lu".into());
            }
            return Ok(self.annuaires.iter().filter(|a| !a.eteint).map(|a| Terme::Tous { annuaire: a.nom.clone() }).chain(self.tous_internes()?).chain(radius).collect());
        }
        let d = if d.is_empty() { self.sns.defaut.as_str() } else { d };
        let ou = if self.sns.interne.as_ref().is_some_and(|i| i.eq_ignore_ascii_case(d)) { String::new() } else {
            self.annuaire(d).map(|a| a.nom.clone()).ok_or_else(|| format!("annuaire « {} » absent du fichier lu", if d.is_empty() { "par défaut".into() } else { sur(d) }))?
        };
        if if ou.is_empty() { self.sns.interne_eteint } else { self.annuaire(&ou).is_some_and(|a| a.eteint) } {
            return Ok(vec![]);
        }
        if tous {
            return if ou.is_empty() { self.tous_internes() } else { Ok(vec![Terme::Tous { annuaire: ou }]) };
        }
        let compte = self.sns.comptes.iter().find(|c| c.0 == ou && c.1.nom.eq_ignore_ascii_case(nom)).map(|c| c.1.nom.clone());
        let groupe = match genre.to_lowercase().as_str() {
            "group" => true,
            "user" => false,
            _ => match (self.connu_groupe(&ou, nom), &compte) {
                (true, None) => true,
                (false, Some(_)) => false,
                _ => return Err(format!("« {} » : utilisateur ou groupe, le fichier lu ne le dit pas", sur(nom))),
            },
        };
        if groupe {
            return self.groupe_sns(&ou, nom);
        }
        match compte {
            Some(_) if ou.is_empty() && self.sns.incertain => Err(format!("des commandes non suivies ont pu retirer ou changer l'utilisateur « {} »", sur(nom))),
            Some(nom) => Ok(vec![Terme::Utilisateur { annuaire: ou, nom }]),
            None if !ou.is_empty() => Ok(vec![Terme::Utilisateur { annuaire: ou, nom: nom.into() }]),
            None => Err(format!("utilisateur « {} » absent du fichier lu", sur(nom))),
        }
    }
}

/// Critère `srcuser` d'une règle de filtrage.
pub fn regle_sns(ir: &Ir, o: &Champs, r: &mut Regle) {
    let v = |k: &str| champ(o, k);
    if ["", "none"].contains(&v("srcuser").to_lowercase().as_str()) {
        return;
    }
    let methode = v("srcusermethod").to_lowercase();
    let qui = v("srcuser");
    let termes = ir.ident.termes_sns(qui, v("srcusertype"), v("srcuserdomain"), &methode);
    let par_radius = methode == "radius" && termes.as_ref().is_ok_and(|l| l.iter().all(|t| matches!(t, Terme::TousRadius { .. })));
    if termes.is_ok() && !par_radius && !["", "plain", "agent", "agent-ad", "openvpn"].contains(&methode.as_str()) {
        r.flag("manual", format!("Critère non repris : méthode d'authentification « {} ». L'identité reste exigée, mais par une autre méthode.", mot(&methode)));
    }
    for t in termes.iter().flatten().filter(|t| ir.ident.dn_suppose(t)) {
        if let Terme::Groupe { nom, dn, .. } = t {
            r.flag("verify", format!("Groupe « {} » : son DN n'est pas dans le fichier, il est supposé d'après « groupsdn » ({}). À comparer avec l'annuaire.", sur(nom), sur(dn)));
        }
    }
    let texte = format!("utilisateur ({}{})", sur(qui), if v("srcuserdomain").is_empty() { String::new() } else { format!(", {}", sur(v("srcuserdomain"))) });
    poser(r, texte, termes);
}

/* ---------- choix sur la cible ---------- */

fn uid_ok(n: &str) -> Result<(), String> {
    let mauvais = n.is_empty() || clean(n) != *n || n.starts_with('!') || n.contains([',', '@']) || ["any", "unknown", "none"].iter().any(|x| n.eq_ignore_ascii_case(x));
    if mauvais { Err(format!("nom « {} » impossible à écrire dans une règle Stormshield", sur(n))) } else { Ok(()) }
}
fn condition_sns(id: &Identites, t: &Terme) -> Result<String, String> {
    let annuaire = |n: &str| {
        let a = id.annuaire(n).ok_or(format!("annuaire « {} » absent", sur(n)))?;
        a.refus.as_ref().map_or(Ok(a), |m| Err(format!("annuaire « {} » non repris : {}", sur(n), m)))
    };
    let compte = |n: &str| if id.locaux.iter().any(|l| l.nom != n && l.nom.eq_ignore_ascii_case(n)) {
        // L'identifiant d'un annuaire LDAP ne distingue pas les majuscules.
        Err(format!("plusieurs comptes « {} », à la casse près", sur(n)))
    } else if ["admin", "ha"].iter().any(|x| n.eq_ignore_ascii_case(x)) { Err(format!("identifiant « {} » interdit sur Stormshield", sur(n))) } else { uid_ok(n) };
    let ecrire = |n: &str, g: &str, d: &str| format!(" srcuser=\"{n}\" srcusertype={g} srcuserdomain={d}");
    match t {
        Terme::Groupe { annuaire: d, nom, membres, .. } if d.is_empty() => {
            uid_ok(nom)?;
            membres.iter().try_for_each(|m| compte(m))?;
            if id.groupes.iter().filter(|g| g.0.eq_ignore_ascii_case(nom)).count() > 1 {
                return Err(format!("plusieurs groupes « {} », à la casse près", sur(nom)));
            }
            Ok(ecrire(nom, "group", INTERNE))
        }
        Terme::Groupe { annuaire: d, nom, dn, .. } => {
            uid_ok(nom)?;
            // Stormshield désigne un groupe par son nom seul : deux DN de même nom se confondraient.
            if id.dn_cites.iter().any(|x| x.0 == *d && x.1 == nom.to_lowercase() && x.2 != norme(dn)) {
                return Err(format!("plusieurs groupes « {} » dans l'annuaire « {} »", sur(nom), sur(d)));
            }
            Ok(ecrire(nom, "group", &annuaire(d)?.cible))
        }
        Terme::Utilisateur { annuaire: d, nom } => {
            compte(nom)?;
            Ok(ecrire(nom, "user", if d.is_empty() { INTERNE } else { &annuaire(d)?.cible }))
        }
        Terme::Tous { annuaire: d } => {
            let a = annuaire(d)?;
            if a.filtre { Err(format!("annuaire « {} » limité par un filtre : tous ses comptes seraient admis", sur(d))) } else { Ok(format!(" srcuser=any srcuserdomain={}", a.cible)) }
        }
        Terme::TousRadius { serveur } => {
            let r = id.radius.iter().find(|r| r.nom == *serveur).ok_or("serveur RADIUS absent")?;
            match &r.refus { Some(m) => Err(format!("serveur RADIUS « {} » non repris : {}", sur(serveur), m)), None => Ok(" srcuser=any srcusermethod=radius".into()) }
        }
    }
}
/// `groups "X"` ou `users "X"`, et la création de l'identité si elle est nouvelle.
fn condition_fgt(id: &mut Identites, noms: &mut Nommeur, t: &Terme) -> Result<String, String> {
    let sain = |d: &str| {
        let a = id.annuaire(d).ok_or(format!("annuaire « {} » absent", sur(d)))?;
        a.refus.as_ref().map_or(Ok(a), |m| Err(format!("annuaire « {} » non repris : {}", sur(d), m)))
    };
    let mut login = |n: &str, d: &str| {
        let e = noms.get(&format!("u:{d}\0{n}"), n);
        // Renommer un compte changerait l'identifiant à taper.
        if e != n || n.eq_ignore_ascii_case("guest") { Err(format!("identifiant « {} » déjà pris, trop long ou refusé sur le FortiGate", sur(n))) } else { Ok(e) }
    };
    let cle = format!("g:{t:?}");
    let nom = match t {
        Terme::Utilisateur { annuaire, nom } => {
            if !annuaire.is_empty() {
                sain(annuaire)?;
            }
            let n = login(nom, annuaire)?;
            if !id.ecrits.iter().any(|x| x.0 == *t) {
                id.ecrits.push((t.clone(), n.clone()));
            }
            return Ok(format!("users {}", q(&n)));
        }
        Terme::Groupe { annuaire, nom, dn, membres } => {
            if annuaire.is_empty() {
                membres.iter().try_for_each(|m| login(m, "").map(|_| ()))?;
            } else {
                sain(annuaire)?;
                if dn.chars().count() > 511 || clean(dn) != *dn {
                    return Err(format!("DN du groupe « {} » trop long ou avec des caractères refusés", sur(nom)));
                }
            }
            nom.clone()
        }
        Terme::Tous { annuaire } => {
            if sain(annuaire)?.filtre {
                return Err(format!("annuaire « {} » limité par un filtre : tous ses comptes seraient admis", sur(annuaire)));
            }
            format!("Tous_{annuaire}")
        }
        Terme::TousRadius { serveur } => {
            let r = id.radius.iter().find(|r| r.nom == *serveur).ok_or("serveur RADIUS absent")?;
            if let Some(m) = &r.refus {
                return Err(format!("serveur RADIUS non repris : {m}"));
            }
            "Tous_RADIUS".into()
        }
    };
    // Groupes d'usine du FortiGate : ne pas les écraser.
    let usine = USINE.iter().any(|x| nom.eq_ignore_ascii_case(x));
    let n = noms.get(&cle, &if usine { format!("SNS_{nom}") } else { nom });
    if !id.ecrits.iter().any(|x| x.0 == *t) {
        id.ecrits.push((t.clone(), n.clone()));
    }
    Ok(format!("groups {}", q(&n)))
}
fn q(s: &str) -> String {
    format!("\"{}\"", clean(s))
}

/// Compte et groupes présents d'usine sur un FortiGate.
const USINE: [&str; 3] = ["Guest-group", "SSO_Guest_Users", "guest"];

/// Décide de ce qui est repris, avant que les conditions perdues ne deviennent « any ».
pub fn juger(ir: &mut Ir, vers_fgt: bool) {
    let mut id = std::mem::take(&mut ir.ident);
    let utiles: Vec<Terme> = ir.rules.iter().filter_map(|r| r.qui.as_ref()?.termes.as_ref().ok()).flatten().chain(ir.acces.admis()).cloned().collect();
    let mut noms = Nommeur::new(35, false);
    if vers_fgt {
        id.annuaires.iter_mut().for_each(|a| a.cible = noms.get(&format!("s:{}", a.nom), &a.nom));
        noms.get("s:radius", RADIUS);
    } else {
        domaines(&mut id, &utiles);
        un_seul_radius(&mut id, &utiles);
    }
    let mut un = |id: &mut Identites, t: &Terme| if vers_fgt { condition_fgt(id, &mut noms, t) } else { condition_sns(id, t) };
    let mut repris = false;
    for r in ir.rules.iter_mut() {
        let (pass, Some(qui)) = (r.pass, &mut r.qui) else { continue };
        let x = match &qui.termes {
            Err(m) => Err(m.clone()),
            Ok(_) if vers_fgt && !pass => Err("blocage selon l'utilisateur, non décrit pour une politique FortiGate".into()),
            Ok(l) => l.iter().map(|t| un(&mut id, t)).collect::<Result<Vec<_>, _>>(),
        };
        let texte = qui.texte.clone();
        match x {
            Ok(l) => {
                qui.cible = uniq(l);
                repris = true;
                r.flag("verify", format!("Condition sur l'identité gardée : {texte}. Authentification à finir à la main avant usage (voir « Utilisateurs »)."));
                if !pass {
                    r.flag("verify", "Ce blocage ne vaut que pour un utilisateur déjà authentifié.");
                }
            }
            Err(m) => r.flag("manual", format!("Critère non repris : {texte}. Raison : {m}.")),
        }
    }
    // Groupes et comptes que les règles ne citent pas : repris aussi, s'ils ont un équivalent.
    for (n, t) in id.groupes.clone() {
        let x = t.and_then(|l| if l.is_empty() { Err("aucun membre actif".into()) } else { l.iter().map(|t| un(&mut id, t)).collect::<Result<Vec<_>, _>>() });
        if let Some(m) = x.err().filter(|_| !USINE.contains(&n.as_str())) {
            ir.point("manual", format!("Groupe {}", sur(&n)), format!("Non repris : {m}."));
        }
    }
    for l in id.locaux.clone().iter().filter(|l| l.nom != "guest") {
        if let Err(m) = un(&mut id, &Terme::Utilisateur { annuaire: String::new(), nom: l.nom.clone() }) {
            ir.point("manual", format!("Utilisateur {}", sur(&l.nom)), format!("Non repris : {m}."));
        }
    }
    if repris {
        ir.point("manual", "Authentification", if vers_fgt {
            "Des politiques exigent un utilisateur ou un groupe. Importer le fichier « Utilisateurs » avant les règles, saisir les secrets, puis tester chaque serveur et une connexion réelle. Tant que ce n'est pas fait, ces politiques ne laissent passer personne. Ne pas retirer le groupe pour les débloquer."
        } else {
            "Des règles exigent un utilisateur ou un groupe : sur Stormshield, il faut aussi une politique d'authentification (Utilisateurs > Authentification). Celle du fichier « Utilisateurs » sort éteinte : choisir la méthode et les sources, activer le portail captif sur les interfaces voulues (inutile avec l'agent SSO), puis l'allumer. Le renvoi automatique vers le portail demande en plus une règle de filtrage sur « Unknown users ». Tant que ce n'est pas fait, ces règles ne laissent passer personne."
        });
    }
    ir.ident = id;
}
/// Un annuaire Stormshield porte un nom de domaine, tiré de sa base DN.
fn domaines(id: &mut Identites, utiles: &[Terme]) {
    let cite = |a: &Annuaire| utiles.iter().any(|t| matches!(t, Terme::Groupe { annuaire, .. } | Terme::Utilisateur { annuaire, .. } | Terme::Tous { annuaire } if *annuaire == a.nom));
    let mut ordre: Vec<usize> = (0..id.annuaires.len()).collect();
    ordre.sort_by_key(|&k| !cite(&id.annuaires[k]));
    let mut pris: Vec<String> = vec![INTERNE.into()];
    let mut nb = 0;
    for k in ordre {
        let a = &mut id.annuaires[k];
        let d = domaine(&a.base);
        let net = |s: &str| remplace_suites(&s.to_lowercase(), |c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-')), '-');
        let b = if d.is_empty() { net(&a.nom) } else { net(&d) };
        let mut n = b.clone();
        let mut i = 2;
        while pris.contains(&n) {
            n = format!("{b}-{i}");
            i += 1;
        }
        pris.push(n.clone());
        a.cible = n;
        if a.refus.is_none() {
            a.refus = if !a.serveurs.iter().take(2).all(|s| hote_ok(s)) { Some("adresse de serveur illisible ou IPv6".into()) }
                else if clean(&a.base) != a.base || clean(&a.compte) != a.compte { Some("DN avec des caractères refusés".into()) }
                else if !a.cle.chars().all(|c| est_mot(c) || c == '-') { Some("attribut d'identifiant illisible".into()) }
                else if nb == EXTERNES { Some(format!("un Stormshield accepte {EXTERNES} annuaires externes")) } else { None };
        }
        nb += usize::from(a.refus.is_none());
    }
}
/// Un Stormshield n'a qu'un serveur RADIUS et son secours.
fn un_seul_radius(id: &mut Identites, utiles: &[Terme]) {
    let cite = |r: &ServeurRadius| utiles.iter().any(|t| matches!(t, Terme::TousRadius { serveur } if *serveur == r.nom));
    for r in id.radius.iter_mut().filter(|r| r.refus.is_none() && !r.serveurs.iter().take(2).all(|s| hote_ok(s))) {
        r.refus = Some("adresse de serveur illisible ou IPv6".into());
    }
    let garde = id.radius.iter().position(|r| r.refus.is_none() && cite(r)).or(id.radius.iter().position(|r| r.refus.is_none()));
    for (k, r) in id.radius.iter_mut().enumerate().filter(|(_, r)| r.refus.is_none()) {
        if Some(k) != garde {
            r.refus = Some("un Stormshield n'accepte qu'un serveur RADIUS et son secours".into());
        }
    }
}

/* ---------- écriture ---------- */

/// Points communs aux deux sens : canal en clair, réglages perdus, serveurs non repris.
fn signaler(id: &Identites, points: &mut Vec<Point>, vers_fgt: bool) {
    for a in &id.annuaires {
        let lieu = format!("Annuaire {}", sur(&a.nom));
        if let Some(m) = &a.refus {
            points.push(point("manual", lieu, format!("Non repris : {m}.")));
            continue;
        }
        match a.canal {
            Canal::Clair => points.push(point("manual", lieu.clone(), format!("{RISQUE}LDAP sans chiffrement, comme dans la conf d'origine : les mots de passe passent en clair sur le réseau. Passer en LDAPS (port 636)."))),
            Canal::StartTls => points.push(point("manual", lieu.clone(), "StartTLS n'existe pas sur Stormshield : écrit en LDAPS, sur le port 636. Vérifier que le serveur l'accepte.")),
            Canal::Ssl => {}
        }
        if a.canal != Canal::Clair && (a.verifie || vers_fgt) {
            points.push(point("manual", lieu.clone(), if vers_fgt {
                "Importer l'autorité de certification du serveur, puis la choisir avec « set ca-cert ». Le FortiGate contrôle aussi le nom du serveur : l'indiquer par son nom DNS si son certificat ne porte pas d'adresse IP."
            } else {
                "Le certificat du serveur était contrôlé. Importer son autorité de certification, puis la choisir dans la fiche de l'annuaire : sans elle, un faux serveur ne serait pas détecté. Le serveur doit être indiqué par le nom DNS que porte son certificat."
            }));
        }
        if a.compte.is_empty() {
            points.push(point("verify", lieu.clone(), "Aucun compte de lecture : l'annuaire est interrogé de façon anonyme, ce que beaucoup de serveurs refusent. Prévoir un compte dédié, en lecture seule."));
        } else if !a.compte.contains('=') {
            points.push(point("manual", lieu.clone(), "Le compte de lecture n'est pas un DN complet : le remplacer par son DN."));
        }
        if a.filtre {
            points.push(point("manual", lieu.clone(), "Filtre sur les comptes ou les groupes non repris : le refaire sur la cible."));
        }
        if a.serveurs.len() > 2 && !vers_fgt {
            points.push(point("verify", lieu.clone(), "Troisième serveur non repris : Stormshield n'accepte qu'un secours."));
        }
        if !a.notes.is_empty() {
            points.push(point("verify", lieu.clone(), format!("À refaire à la main : {}.", a.notes.join(", "))));
        }
        points.push(point("verify", lieu, if vers_fgt {
            "Vérifier l'attribut d'identifiant (cnid : « sAMAccountName » pour Active Directory, « uid » souvent ailleurs) et la recherche des groupes (group-member-check), puis tester un compte de chaque groupe."
        } else {
            "Active Directory : dans l'onglet Structure de l'annuaire, appliquer le modèle « Microsoft Active Directory », puis vérifier l'attribut d'identifiant. Stormshield désigne un groupe par son nom seul : s'assurer qu'il est unique dans l'annuaire."
        }));
    }
    for r in &id.radius {
        let lieu = format!("Serveur RADIUS {}", sur(&r.nom));
        if let Some(m) = &r.refus {
            points.push(point("manual", lieu, format!("Non repris : {m}.")));
            continue;
        }
        if r.serveurs.len() > 2 && !vers_fgt {
            points.push(point("verify", lieu.clone(), "Troisième serveur non repris : Stormshield n'accepte qu'un secours."));
        }
        if !r.notes.is_empty() {
            points.push(point("verify", lieu.clone(), format!("À vérifier : {}.", r.notes.join(", "))));
        }
        points.push(point("verify", lieu, if vers_fgt {
            "Délais et nombre d'essais non repris. Le FortiGate exige par défaut l'attribut Message-Authenticator : vérifier que le serveur l'envoie."
        } else {
            "Écrit éteint. Délais non repris. À partir de SNS 5, exiger l'attribut Message-Authenticator (MsgAuthenticatorRequired=1)."
        }));
    }
}

pub fn stormshield(ir: &Ir, points: &mut Vec<Point>) -> Option<Fichier> {
    let id = &ir.ident;
    if id.vide() {
        return None;
    }
    signaler(id, points, false);
    let (mut l, mut secrets) = (vec![], vec![]);
    let bons: Vec<&Annuaire> = id.annuaires.iter().filter(|a| a.refus.is_none()).collect();
    for a in &bons {
        let d = &a.cible;
        let ssl = a.canal != Canal::Clair;
        // Le port de StartTLS n'est pas celui de LDAPS.
        let port = a.port.filter(|&p| a.canal != Canal::StartTls && p != if ssl { 636 } else { 389 });
        let p = |k: &str| port.map_or(String::new(), |p| format!(" {k}={p}"));
        let mut s = format!("CONFIG LDAP EXTERNAL domainname={d} basedn={} host={}{}", q(&a.base), a.serveurs[0], p("port"));
        if let Some(b) = a.serveurs.get(1) {
            s += &format!(" backuphost={b}{}", p("backupport"));
        }
        s += &format!(" auth={} readonly=1", if ssl { "SSL" } else { "Simple" });
        if !a.compte.is_empty() {
            s += &format!(" FullAdminDN=1 user={} password=", q(&a.compte));
            secrets.push(format!("annuaire {d} (« password= »)"));
        }
        l.push(s);
        l.push(format!("CONFIG LDAP UPDATE domainname={d} nestedgroups={}", u8::from(a.imbriques)));
        if !a.cle.eq_ignore_ascii_case("uid") {
            l.push(format!("CONFIG LDAP SETMAP domainname={d} uid={}", a.cle));
        }
    }
    if !bons.is_empty() {
        l.push("CONFIG LDAP ACTIVATE".into());
    }
    // Compte et groupes d'usine du FortiGate : écrits seulement si une règle reprise les cite.
    let cites: Vec<&Terme> = ir.rules.iter().filter_map(|r| r.qui.as_ref().filter(|q| !q.cible.is_empty())).flat_map(|q| q.termes.iter().flatten()).chain(ir.acces.admis()).collect();
    let garde = |n: &str| !USINE.contains(&n) || cites.iter().any(|t| match t {
        Terme::Groupe { annuaire, nom, membres, .. } => annuaire.is_empty() && (nom == n || membres.iter().any(|m| m == n)),
        Terme::Utilisateur { annuaire, nom } => annuaire.is_empty() && nom == n,
        _ => false,
    });
    // Un autre groupe repris peut contenir « guest ».
    let membre = |n: &str| id.groupes.iter().filter(|g| garde(&g.0)).filter_map(|g| g.1.as_ref().ok()).flatten().any(|t| matches!(t, Terme::Groupe { annuaire, membres, .. } if annuaire.is_empty() && membres.iter().any(|m| m == n)));
    let comptes: Vec<&Local> = id.locaux.iter().filter(|u| condition_sns(id, &Terme::Utilisateur { annuaire: String::new(), nom: u.nom.clone() }).is_ok() && (garde(&u.nom) || membre(&u.nom))).collect();
    if !comptes.is_empty() {
        l.extend(comptes.iter().map(|u| format!("USER CREATE uid={} name={} domainname={INTERNE}", q(&u.nom), q(&u.nom))));
        points.push(point("manual", "Utilisateurs locaux", format!("Écrits sans mot de passe dans l'annuaire interne « {INTERNE} » : {}. Créer d'abord cet annuaire sous ce nom (Utilisateurs > Configuration des annuaires), ou remplacer ce nom par celui de l'annuaire existant, ici et dans les règles. Donner ensuite un nouveau mot de passe à chacun.", premiers(&comptes.iter().map(|u| u.nom.clone()).collect::<Vec<_>>(), 8))));
    }
    for t in id.groupes.iter().filter_map(|g| g.1.as_ref().ok()).flatten() {
        let Terme::Groupe { annuaire, nom, membres, .. } = t else { continue };
        if !annuaire.is_empty() || !garde(nom) || condition_sns(id, t).is_err() {
            continue;
        }
        for (k, m) in membres.iter().enumerate() {
            l.push(if k == 0 { format!("USER GROUP NEW name={} member={} domainname={INTERNE}", q(nom), q(m)) } else { format!("USER GROUP ADDTO group={} member={} domainName={INTERNE}", q(nom), q(m)) });
        }
    }
    if let Some(r) = id.radius.iter().find(|r| r.refus.is_none()) {
        // Le port se donne par un objet service ; sans lui, c'est l'objet « radius » (1812).
        let port = r.port.filter(|&p| p != 1812);
        if let Some(p) = port {
            l.push(format!("CONFIG OBJECT SERVICE NEW name=RADIUS_{p} port={p} proto=udp comment=\"Port du serveur RADIUS\""));
            l.push("CONFIG OBJECT ACTIVATE".into());
        }
        let p = |k: &str| port.map_or(String::new(), |p| format!(" {k}=RADIUS_{p}"));
        l.push(format!("CONFIG AUTH RADIUS state=0 host={}{} key=", r.serveurs[0], p("port")));
        secrets.push("serveur RADIUS (« key= »)".into());
        if let Some(b) = r.serveurs.get(1) {
            l.push(format!("CONFIG AUTH RADIUS bhost={b}{} bkey=", p("bport")));
            secrets.push("serveur RADIUS de secours (« bkey= »)".into());
        }
        l.push("CONFIG AUTH ACTIVATE".into());
        points.push(point("manual", "Serveur RADIUS", format!("Le Stormshield n'en a qu'un, avec son secours : l'import remplace celui de la cible. Ici « {} ». L'allumer (state=1) une fois la clé saisie.", sur(&r.nom))));
    }
    // Politique d'authentification : une ligne par identité citée par une règle.
    let mut acces = vec![];
    let mut generaux = false;
    for l in ir.rules.iter().filter_map(|r| r.qui.as_ref().filter(|x| !x.cible.is_empty())).map(|q| q.termes.iter().flatten().collect::<Vec<_>>()).chain([ir.acces.admis().filter(|t| droit_sns(id, t).is_ok()).collect()]) {
        for t in l {
            let (k, annuaire, nom) = match t {
                Terme::Groupe { annuaire, nom, .. } => ("group", annuaire, nom),
                Terme::Utilisateur { annuaire, nom } => ("user", annuaire, nom),
                _ => { generaux = true; continue }
            };
            let d = if annuaire.is_empty() { INTERNE } else { id.annuaire(annuaire).map_or("", |a| &a.cible) };
            acces.push(format!("USER ACCESS INSERT state=off {k}={} auth=pass authmethod=default src=any domainName={d}", q(nom)));
        }
    }
    if !acces.is_empty() {
        l.extend(uniq(acces));
        l.push("USER ACCESS ACTIVATE".into());
    }
    if generaux {
        points.push(point("manual", "Politique d'authentification", "Des règles acceptent tous les comptes d'un annuaire ou du serveur RADIUS : ajouter à la main la ligne correspondante dans la politique d'authentification, avec la bonne méthode."));
    }
    if !bons.is_empty() {
        l.splice(0..0, ["# RISQUE : declarer un annuaire externe peut detruire l'annuaire interne de la cible, avec ses comptes.", "# Sauvegarder avant. N'importer que sur un equipement de test.", ""].map(String::from));
        points.push(point("manual", "Annuaires", format!("{RISQUE}d'après la documentation, déclarer un annuaire externe en ligne de commande peut détruire l'annuaire interne de la cible, avec ses comptes. Sauvegarder avant, et n'importer que sur un équipement de test.{}", if comptes.is_empty() { "" } else { " Importer d'abord les lignes « CONFIG LDAP », créer ensuite l'annuaire interne, puis importer le reste." })));
    }
    a_saisir(points, &secrets);
    Some(Fichier { id: "utilisateurs", nom: "stormshield-utilisateurs.txt", label: "Utilisateurs", texte: fin(l) })
}
fn fin(l: Vec<String>) -> String {
    if l.is_empty() { String::new() } else { l.join("\n") + "\n" }
}
fn a_saisir(points: &mut Vec<Point>, l: &[String]) {
    if !l.is_empty() {
        points.push(point("manual", "Secrets d'authentification", format!("Aucun mot de passe ni secret n'est recopié. Les saisir à l'emplacement vide, en fin de ligne, avant d'importer : {}. Ne rien mettre en service avec un secret vide.", l.join(", "))));
    }
}

pub fn fortigate(ir: &Ir, points: &mut Vec<Point>) -> Option<Fichier> {
    let id = &ir.ident;
    if id.vide() {
        return None;
    }
    signaler(id, points, true);
    let supposes = uniq(id.ecrits.iter().filter(|x| id.dn_suppose(&x.0)).map(|x| sur(&x.1)));
    if !supposes.is_empty() {
        points.push(point("verify", "Groupes d'annuaire", format!("DN supposé d'après « groupsdn », jamais lu : {}. Si le DN est faux, le groupe n'a aucun membre. Le comparer avec l'annuaire, ou ajouter la réponse de « USER GROUP LIST ».", premiers(&supposes, 8))));
    }
    if id.ecrits.iter().any(|x| matches!(&x.0, Terme::Groupe { annuaire, nom, .. } if annuaire.is_empty() && nom == "Utilisateurs_internes")) {
        points.push(point("verify", "Utilisateurs_internes", "Ce groupe remplace « tous les utilisateurs » de l'annuaire interne : il ne contient que les comptes présents dans le fichier lu. Ajouter ceux qui manquent."));
    }
    let (mut o, mut secrets): (Vec<String>, Vec<String>) = (vec![], vec![]);
    let bloc = |o: &mut Vec<String>, titre: &str, l: Vec<(String, Vec<String>)>| {
        if l.is_empty() {
            return;
        }
        o.push(format!("config {titre}"));
        for (n, l) in l {
            o.push(format!("    edit {}", q(&n)));
            o.extend(l.into_iter().map(|x| format!("        {x}")));
            o.push("    next".into());
        }
        o.extend(["end".into(), String::new()]);
    };
    let mut l = vec![];
    for a in id.annuaires.iter().filter(|a| a.refus.is_none()) {
        let mut x = vec![format!("set server {}", q(&a.serveurs[0]))];
        x.extend(a.serveurs.get(1).map(|s| format!("set secondary-server {}", q(s))));
        x.push(format!("set cnid {}", q(if a.cle.is_empty() { "uid" } else { &a.cle })));
        x.push(format!("set dn {}", q(&a.base)));
        if a.canal == Canal::Clair {
            x.push("set secure disable".into());
        } else {
            x.push("set secure ldaps".into());
            x.push("set ca-cert ".into());
            secrets.push(format!("autorité de certification de {} (« set ca-cert »)", a.cible));
        }
        x.push(format!("set port {}", a.port.unwrap_or(if a.canal == Canal::Clair { 389 } else { 636 })));
        if a.imbriques {
            x.push("set search-type recursive".into());
        }
        if a.compte.is_empty() {
            x.push("set type anonymous".into());
        } else {
            x.extend(["set type regular".into(), format!("set username {}", q(&a.compte)), "set password ".into()]);
            secrets.push(format!("annuaire {} (« set password »)", a.cible));
        }
        l.push((a.cible.clone(), x));
    }
    bloc(&mut o, "user ldap", l);
    let mut l = vec![];
    for r in id.radius.iter().filter(|r| r.refus.is_none()) {
        let mut x = vec![format!("set server {}", q(&r.serveurs[0])), "set secret ".into()];
        secrets.push("serveur RADIUS (« set secret »)".into());
        if let Some(b) = r.serveurs.get(1) {
            x.extend([format!("set secondary-server {}", q(b)), "set secondary-secret ".into()]);
            secrets.push("serveur RADIUS de secours (« set secondary-secret »)".into());
        }
        x.extend(r.port.map(|p| format!("set radius-port {p}")));
        l.push((RADIUS.into(), x));
    }
    bloc(&mut o, "user radius", l);
    let serveur = |d: &str| id.annuaire(d).map_or(String::new(), |a| a.cible.clone());
    let local = || vec!["set type password".to_string(), "set passwd ".into(), "set status disable".into()];
    let mut comptes: Carte<Vec<String>> = Carte::new();
    for (t, n) in &id.ecrits {
        match t {
            Terme::Utilisateur { annuaire, .. } if annuaire.is_empty() => comptes.set(n, local()),
            Terme::Utilisateur { annuaire, .. } => comptes.set(n, vec!["set type ldap".into(), format!("set ldap-server {}", q(&serveur(annuaire)))]),
            Terme::Groupe { membres, .. } => membres.iter().for_each(|m| comptes.set(m, local())),
            _ => {}
        }
    }
    let internes: Vec<String> = comptes.iter().filter(|c| c.1[0] == "set type password").map(|c| c.0.clone()).collect();
    if !internes.is_empty() {
        points.push(point("manual", "Utilisateurs locaux", format!("Écrits sans mot de passe et désactivés : {}. Donner un nouveau mot de passe à chacun, puis « set status enable ».", premiers(&internes, 8))));
        secrets.push("utilisateurs locaux (« set passwd »)".into());
    }
    bloc(&mut o, "user local", comptes.iter().map(|(n, l)| (n.clone(), l.clone())).collect());
    let groupes = id.ecrits.iter().filter_map(|(t, n)| {
        let x = match t {
            Terme::Utilisateur { .. } => return None,
            Terme::Groupe { annuaire, membres, .. } if annuaire.is_empty() => vec![format!("set member {}", membres.iter().map(|m| q(m)).collect::<Vec<_>>().join(" "))],
            Terme::Groupe { annuaire, dn, .. } => {
                let s = q(&serveur(annuaire));
                vec![format!("set member {s}"), "config match".into(), "    edit 1".into(), format!("        set server-name {s}"), format!("        set group-name {}", q(dn)), "    next".into(), "end".into()]
            }
            Terme::Tous { annuaire } => vec![format!("set member {}", q(&serveur(annuaire)))],
            Terme::TousRadius { .. } => vec![format!("set member {}", q(RADIUS))],
        };
        Some((n.clone(), x))
    }).collect();
    bloc(&mut o, "user group", groupes);
    a_saisir(points, &secrets);
    Some(Fichier { id: "utilisateurs", nom: "fortigate-utilisateurs.conf", label: "Utilisateurs", texte: o.join("\n") })
}

/* ---------- contrôle croisé ---------- */

/// Chaque règle à identité reprise est cherchée dans le texte produit : sa condition doit y être, et désigner un groupe non vide.
pub fn controler(ir: &Ir, fichiers: &[Fichier]) -> Vec<Ecart> {
    let texte = |id: &str| fichiers.iter().find(|f| f.id == id).map_or("", |f| f.texte.as_str());
    let (conf, comptes) = (texte("conf"), texte("utilisateurs"));
    let concernees: Vec<(&Regle, &Qui)> = ir.rules.iter().filter(|r| !r.vide).filter_map(|r| Some((r, r.qui.as_ref().filter(|x| !x.cible.is_empty())?))).collect();
    if concernees.is_empty() {
        return vec![];
    }
    let numero = |t: &str, debut: &str| t.split_once(debut).map(|x| x.1.chars().take_while(char::is_ascii_alphanumeric).collect::<String>());
    let cle = |c: &Champs| ["srcuser", "srcusertype", "srcuserdomain", "srcusermethod"].map(|k| champ(c, k).to_string());
    let mut lignes: HashMap<String, Vec<[String; 4]>> = HashMap::new();
    let mut blocs: HashMap<String, Vec<Vec<&str>>> = HashMap::new();
    if ir.fgt {
        for c in conf.lines().filter(|l| l.contains(" type=filter ")).map(cles_valeurs).filter(|c| champ(c, "dsttarget") != PLACE_A) {
            if let Some(n) = numero(champ(&c, "comment"), "FGT politique ") {
                lignes.entry(n).or_default().push(cle(&c));
            }
        }
    } else {
        for b in conf.split("\n    edit ").filter(|b| b.contains("set srcintf ")) {
            let l: Vec<&str> = b.lines().map(str::trim).filter_map(|l| l.strip_prefix("set ")).collect();
            if let Some(n) = l.iter().find(|l| l.starts_with("comments ")).and_then(|l| numero(l, "SNS regle ")) {
                blocs.entry(n).or_default().push(l.into_iter().filter(|l| l.starts_with("groups ") || l.starts_with("users ")).collect());
            }
        }
    }
    let mut vus: HashMap<&str, bool> = HashMap::new();
    let mut o = vec![];
    for (r, qui) in concernees {
        let id: String = r.id.chars().take_while(char::is_ascii_alphanumeric).collect();
        let voulus: Vec<_> = qui.cible.iter().map(|x| cle(&cles_valeurs(x))).collect();
        if lignes.get(&id).is_some_and(|l| l.iter().any(|c| c[0].is_empty() || !voulus.contains(c))) {
            o.push(ecart(r.id.clone(), format!("{} : condition absente de la règle écrite", qui.texte)));
        }
        let voulus = crate::ecrit_fgt::condition(&qui.cible);
        for l in blocs.get(&id).into_iter().flatten() {
            let bons = l.len() == voulus.len() && l.iter().all(|x| voulus.iter().any(|v| v == x) && *vus.entry(x).or_insert_with(|| x.split('"').skip(1).step_by(2).all(|n| defini(comptes, x.starts_with("groups "), n))));
            if !bons {
                o.push(ecart(r.id.clone(), format!("{} : condition absente de la politique écrite, ou groupe non défini", qui.texte)));
            }
        }
    }
    o
}
/// Vrai si l'utilisateur ou le groupe existe dans le fichier, avec au moins un membre pour un groupe.
fn defini(t: &str, groupe: bool, n: &str) -> bool {
    let titre = if groupe { "config user group" } else { "config user local" };
    let Some(s) = t.split(titre).nth(1).and_then(|s| s.split("\nend").next()) else { return false };
    s.split_once(&format!("\n    edit {}\n", q(n))).is_some_and(|x| !groupe || x.1.lines().next().is_some_and(|l| l.trim().starts_with("set member \"")))
}

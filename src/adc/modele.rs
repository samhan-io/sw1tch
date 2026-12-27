//! Modèle commun des répartiteurs de charge et des serveurs mandataires inverses.
//!
//! Il ne dépend ni de la source ni de la cible : une source range ses règles dans l'ordre où
//! elles sont réellement évaluées, une cible écrit ce qu'elle sait faire et marque le reste.
//! Tous les temps sont en millisecondes.

pub use crate::modele::{marque, point, Fichier, Marque, Point, PLACE_A};

/// Début du message d'un trafic coupé parce que son authentification n'a pas pu être reprise.
pub const BLOQUE: &str = "Bloqué : authentification à remettre";

/// Début du message d'une règle qui n'apparaît pas dans la conf cible.
pub const SANS_EFFET: &str = "Sans effet sur cette cible";
/// Durée infinie : 0 dans la source.
pub const SANS_LIMITE: u64 = u64::MAX;

#[derive(Clone, Debug, Default)]
pub struct Adc {
    pub services: Vec<Service>,
    pub pools: Vec<Pool>,
    pub points: Vec<Point>,
}
impl Adc {
    pub fn pool(&self, nom: &str) -> Option<&Pool> {
        self.pools.iter().find(|p| p.nom == nom)
    }
}

/// Serveur virtuel : une ou plusieurs écoutes qui partagent les mêmes règles.
#[derive(Clone, Debug, Default)]
pub struct Service {
    pub nom: String,
    /// Emplacement dans la source, sans extrait de la conf.
    pub lieu: String,
    pub actif: bool,
    pub http: bool,
    pub ecoutes: Vec<Ecoute>,
    /// Dans l'ordre d'évaluation.
    pub regles: Vec<Regle>,
    /// Pool pris quand aucune règle ne correspond ; `None` : la demande est refusée.
    pub defaut: Option<String>,
    pub xff: Option<Xff>,
    pub delais: Delais,
    pub max_conn: Option<u64>,
    /// Nouvelles connexions par seconde.
    pub debit: Option<u64>,
    pub marques: Vec<Marque>,
    /// Noms écrits dans la conf cible.
    pub vers: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Ecoute {
    pub lieu: String,
    /// `None` : toutes les adresses, donc une adresse à saisir côté cible.
    pub adresse: Option<String>,
    pub port: u16,
    pub tls: Option<TlsClient>,
    /// L'en-tête PROXY est attendu : l'adresse vue par la cible n'est pas celle du client.
    pub proxy: bool,
}

/// Versions TLS admises, de 1.0 à 1.3.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Versions(pub [bool; 4]);
impl Versions {
    pub fn entre(min: usize, max: usize) -> Self {
        Versions([0, 1, 2, 3].map(|i| i >= min && i <= max))
    }
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum VerifClient {
    Aucune,
    Optionnelle,
    Exigee,
}
#[derive(Clone, Debug)]
pub struct TlsClient {
    /// Noms des certificats, sans chemin ; le premier sert par défaut.
    pub certs: Vec<String>,
    pub versions: Versions,
    pub sni_strict: bool,
    pub verif: VerifClient,
    pub ca: Option<String>,
}
#[derive(Clone, Debug, PartialEq)]
pub struct TlsServeur {
    pub verif: bool,
    pub ca: Option<String>,
    /// Nom exigé dans le certificat du serveur.
    pub nom: Option<String>,
    pub sni: Option<String>,
    /// Le nom dépend de la demande : aucune des deux cibles ne sait l'écrire simplement.
    pub sni_variable: bool,
    pub cert: Option<String>,
    pub versions: Versions,
}

#[derive(Clone, Debug, Default)]
pub struct Xff {
    /// `None` : `X-Forwarded-For`.
    pub entete: Option<String>,
}
#[derive(Clone, Debug, Default)]
pub struct Delais {
    pub client: Option<u64>,
    pub serveur: Option<u64>,
    pub connexion: Option<u64>,
    pub file: Option<u64>,
    pub demande: Option<u64>,
    pub inactif: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode {
    Egal,
    Debut,
    Fin,
    Contient,
    /// Élément complet entre deux `/`.
    Dossier,
    /// Élément complet entre deux points.
    Domaine,
    Regex,
}
#[derive(Clone, Debug, PartialEq)]
pub enum Critere {
    Hote,
    /// Nom demandé, que la source compare sans le port.
    Nom,
    /// Chemin sans la chaîne de requête.
    Chemin,
    /// Chemin que la source décode et réduit (`%xx`, `//`, `..`) avant de le comparer.
    CheminNormal,
    /// Chemin avec la chaîne de requête.
    Url,
    Entete(String),
    Methode,
    Source,
    Sni,
    /// Vrai si le client est arrivé en TLS : connu dès la conversion, écoute par écoute.
    Tls,
    Port,
    /// Compte reconnu par la source. Les comptes ne sont pas repris : jamais vrai sur la cible.
    Auth,
    /// Variable posée après une authentification : on ne sait pas dans quel sens elle joue.
    AuthVariable,
}
/// Vrai si l'une des valeurs correspond.
#[derive(Clone, Debug, PartialEq)]
pub struct Test {
    pub critere: Critere,
    pub mode: Mode,
    pub valeurs: Vec<String>,
    pub sans_casse: bool,
}
#[derive(Clone, Debug, PartialEq)]
pub enum Cond {
    Vrai,
    Faux,
    Et(Vec<Cond>),
    Ou(Vec<Cond>),
    Non(Box<Cond>),
    Test(Test),
    /// Condition non traduite, avec la raison. Jamais de valeur : elle peut être secrète.
    Inconnue(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Morceau {
    Texte(String),
    IpClient,
    Hote,
    /// Chemin et chaîne de requête.
    Url,
    Chemin,
}
#[derive(Clone, Debug, PartialEq)]
pub enum Valeur {
    Connue(Vec<Morceau>),
    /// Valeur non reprise, avec la raison (calcul propre à la source, ou secret).
    Perdue(String),
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Op {
    Ajouter,
    Remplacer,
    Supprimer,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Entete {
    pub reponse: bool,
    pub op: Op,
    pub nom: String,
    pub valeur: Valeur,
}
#[derive(Clone, Debug, PartialEq)]
pub enum But {
    /// Même hôte et même chemin, autre protocole.
    Schema(String),
    /// Adresse placée devant le chemin d'origine.
    Prefixe(Valeur),
    /// Adresse suivie de ce qui reste du chemin après `de`.
    Suite { de: String, vers: Valeur },
    Lieu(Valeur),
}
/// Début du chemin remplacé avant l'envoi aux serveurs.
#[derive(Clone, Debug, PartialEq)]
pub struct Reecriture {
    pub de: String,
    pub vers: String,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Redirection {
    pub but: But,
    pub code: u16,
    pub sans_requete: bool,
}
#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    Pool(String),
    /// Refus, avec le code de réponse s'il y en a un.
    Refus(Option<u16>),
    /// Demande un compte : sans lui, la demande n'entre pas.
    Auth,
    /// Dispense des règles suivantes du même bloc.
    Autoriser,
    Rediriger(Redirection),
    Entete(Entete),
    /// Action sans équivalent. `acces` : elle protège le service.
    Autre { quoi: String, acces: bool },
}
#[derive(Clone, Debug)]
pub struct Regle {
    pub ligne: usize,
    pub nom: String,
    /// Les règles d'un même bloc s'enchaînent ; `Autoriser` ne vaut que pour son bloc.
    pub bloc: u32,
    pub cond: Cond,
    pub action: Action,
    /// La règle a produit quelque chose dans la conf cible.
    pub ecrite: bool,
    pub marques: Vec<Marque>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Methode {
    Tour,
    MoinsDeConnexions,
    Source,
    Url,
    Hote,
    Autre(String),
}
#[derive(Clone, Debug, PartialEq)]
pub enum Persistance {
    /// Cookie posé par le répartiteur.
    Cookie { nom: String, httponly: bool, secure: bool, reecrit: bool },
    /// Table des adresses clientes, avec sa durée.
    Source(Option<u64>),
}
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Etat {
    #[default]
    Actif,
    /// Plus de nouveau client, sauf ceux déjà attachés.
    Vidage,
    Coupe,
}
#[derive(Clone, Debug, PartialEq)]
pub enum Attendu {
    /// Réponse 2xx ou 3xx.
    Succes,
    Statuts(Vec<(u16, u16)>),
    Texte(String),
    Motif(String),
    /// Critère non repris.
    Perdu,
}
#[derive(Clone, Debug)]
pub struct SondeHttp {
    pub methode: String,
    pub uri: String,
    pub http11: bool,
    pub hote: Option<String>,
    pub attendu: Attendu,
}
/// Test de santé ; sans `http`, une simple connexion TCP.
#[derive(Clone, Debug, Default)]
pub struct Sonde {
    pub http: Option<SondeHttp>,
    pub intervalle: u64,
    pub echecs: u64,
    pub succes: u64,
    pub port: Option<u16>,
    pub tls: bool,
}
#[derive(Clone, Debug)]
pub struct Membre {
    pub nom: String,
    pub adresse: String,
    /// `None` : le port demandé par le client.
    pub port: Option<u16>,
    /// Port du serveur donné par rapport à celui de l'écoute ; vide une fois calculé.
    pub decalage: Option<i32>,
    pub poids: u64,
    pub secours: bool,
    pub etat: Etat,
    pub teste: bool,
    pub max_conn: Option<u64>,
    pub tls: Option<TlsServeur>,
    pub cookie: Option<String>,
    /// Version de l'en-tête PROXY envoyé au serveur.
    pub proxy: Option<u8>,
}
#[derive(Clone, Debug)]
pub struct Pool {
    pub nom: String,
    pub lieu: String,
    pub http: bool,
    pub methode: Methode,
    pub membres: Vec<Membre>,
    /// Tous les serveurs de secours servent ensemble ; sinon un seul à la fois.
    pub secours_ensemble: bool,
    pub sonde: Option<Sonde>,
    pub persistance: Option<Persistance>,
    /// Règles propres au pool, évaluées une fois le pool choisi.
    pub regles: Vec<Regle>,
    pub xff: Option<Xff>,
    pub delais: Delais,
    /// Les serveurs voient l'adresse du client au lieu de celle du répartiteur.
    pub ip_client: bool,
    pub chemin: Option<Reecriture>,
    /// Aucune de ses règles n'est aussi portée par le service.
    pub propre: bool,
    pub marques: Vec<Marque>,
    pub vers: Vec<String>,
}

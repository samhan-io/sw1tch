//! Masquage d'une conf, pour pouvoir la partager ou s'en servir comme essai.
//!
//! Le texte est relu avec les mêmes règles que les lecteurs, puis réécrit ligne pour ligne.
//! Principe : une valeur, un nom de réglage ou de section ne reste que s'il figure dans les listes
//! fermées de `masque_listes`. Tout le reste est masqué, sauf les adresses privées. Les noms, adresses
//! publiques et domaines reçoivent un remplaçant, le même partout ; les secrets sont retirés.
//!
//! Deux passages : le premier relève les réseaux et les noms, le second écrit.
//! Le résultat est ensuite relu par `controler`, qui refait le découpage et ne suppose rien du
//! masquage : s'il reste un mot hors des listes, aucun texte n'est rendu.

use crate::lit_fgt::guillemet_ouvert;
use crate::lit_sns::{a_cle, colonne, section_iface, separateur, COLONNES};
use crate::masque_listes::{Classe::*, *};
use crate::outils::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::net::Ipv6Addr;

/// Raison de ne pas rendre le texte. La ligne est la même dans l'original et dans le texte masqué ; 0 : tout le fichier.
#[derive(Clone, Debug, PartialEq)]
pub struct Refus {
    pub ligne: usize,
    pub motif: String,
}
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Rapport {
    /// Valeurs retirées : mots de passe, clés, jetons, communautés SNMP.
    pub secrets: usize,
    pub certificats: usize,
    /// Valeurs différentes remplacées.
    pub adresses: usize,
    pub macs: usize,
    pub noms: usize,
    pub domaines: usize,
    pub commentaires: usize,
    /// Valeurs de réglages inconnus, retirées par prudence.
    pub inconnus: usize,
    /// Lignes hors de la syntaxe lue, retirées.
    pub lignes: usize,
    /// Bornes de très grandes plages laissées telles quelles (elles ne désignent personne).
    pub bornes_gardees: usize,
    /// Bornes de très grandes plages arrondies : la plage a un peu changé.
    pub bornes_arrondies: usize,
    /// Adresses privées qui n'ont pas pu changer, avec `prives`.
    pub privees_gardees: usize,
    /// Lignes où un guillemet jamais refermé a pris la suite de la conf : elle est effacée.
    pub guillemets: Vec<usize>,
}
#[derive(Clone, Debug, Default)]
pub struct Masque {
    /// Vide s'il y a un refus.
    pub texte: String,
    /// Original vers masqué, pour les yeux de l'utilisateur seulement. Aucun secret n'y figure.
    pub table: Vec<(String, String)>,
    pub rapport: Rapport,
    pub refus: Vec<Refus>,
}

/// Masque une conf en gardant les adresses privées.
pub fn masquer(texte: &str) -> Masque {
    masquer_avec(texte, false)
}
/// `prives` : masquer aussi les adresses privées, qui restent privées.
pub fn masquer_avec(texte: &str, prives: bool) -> Masque {
    masquer_lot(&[texte.to_string()], prives).1
}
/// Plusieurs fichiers d'une même conf : les remplaçants sont communs, mais chacun est reconnu, lu et
/// contrôlé à part. Rend un texte par fichier.
pub fn masquer_lot(textes: &[String], prives: bool) -> (Vec<String>, Masque) {
    let seul = textes.len() == 1;
    let refus = |ligne: usize, motif: &str| (vec![], Masque { refus: vec![Refus { ligne: if seul { 0 } else { ligne }, motif: motif.into() }], ..Default::default() });
    let textes: Vec<&str> = textes.iter().map(|t| t.strip_prefix('\u{feff}').unwrap_or(t)).collect();
    // Première ligne de chaque fichier dans le lot.
    let debuts: Vec<usize> = textes.iter().scan(1, |n, t| { let d = *n; *n += t.matches('\n').count() + 1; Some(d) }).collect();
    let mut format = None;
    for (t, &d) in textes.iter().zip(&debuts) {
        if t.contains('\0') {
            return refus(d, "fichier binaire, illisible ici");
        }
        if t.trim().is_empty() {
            continue;
        }
        if crate::lit_pf::produit(t).is_some() {
            return refus(d, "sauvegarde pfSense ou OPNsense : le masquage de config.xml n'est pas encore possible");
        }
        if crate::lit_panos::trace_de_panos(t) {
            return refus(d, "configuration Palo Alto : son masquage n'est pas encore possible");
        }
        let f = match crate::detecter(t) {
            Some(f) => f,
            None if t.lines().any(|l| l.trim_start().starts_with("config ")) => true,
            None if t.lines().any(|l| sans_prefixe(l.trim_start(), "CONFIG ").is_some()) => false,
            None => return refus(d, "ni conf FortiGate ni conf Stormshield reconnue"),
        };
        if format.is_some_and(|x| x != f) {
            return refus(d, "FortiGate et Stormshield mélangés : masquer chaque marque à part");
        }
        format = Some(f);
    }
    let Some(fgt) = format else {
        let o: Vec<String> = textes.iter().map(|t| t.to_string()).collect();
        let texte = o.join("\n");
        return (o, Masque { texte, ..Default::default() });
    };
    let mut m = Masqueur { prives, releve: true, ..Default::default() };
    let passe = |m: &mut Masqueur| textes.iter().zip(&debuts).map(|(t, &d)| if fgt { m.fgt(t, d) } else { m.sns(t) }).collect::<Vec<_>>();
    passe(&mut m);
    if !m.preparer() {
        return refus(1, "trop de réseaux publics différents pour les remplacer");
    }
    m.releve = false;
    let sorties = passe(&mut m);
    m.rapport.privees_gardees = m.intactes.len();
    let gardees: HashSet<i64> = m.fixes.values().copied().collect();
    let refus: Vec<Refus> = sorties.iter().zip(&debuts).flat_map(|(t, &d)| {
        controler(t, Some(fgt), &m.interdits, &gardees).into_iter().map(move |r| Refus { ligne: r.ligne + d - 1, ..r })
    }).collect();
    let bon = refus.is_empty();
    // Un nom ou un commentaire d'origine peut reprendre un mot de passe : la table ne le recopie pas.
    let secrets = Motifs::new(std::mem::take(&mut m.secrets).into_iter().filter(|s| !mot_de_l_outil(s)).map(|s| (s.to_ascii_lowercase(), 0)));
    let table = m.table.iter().map(|(a, b)| {
        let note = b.to_lowercase().starts_with(COMM);
        let tu = secrets.contient(&a.to_ascii_lowercase()) || !formes_de_jeton(a).is_empty() || porte_secret(a, note, false) || (note && annonce_secret(a));
        (if tu { TU.to_string() } else { a.clone() }, b.clone())
    }).collect();
    let texte = if bon { sorties.join("\n") } else { String::new() };
    (if bon { sorties } else { vec![] }, Masque { texte, table, rapport: m.rapport, refus })
}
/// Rang du fichier et ligne dans ce fichier, pour un refus sur un lot.
pub fn situer(textes: &[String], ligne: usize) -> (usize, usize) {
    let mut n = ligne;
    for (k, t) in textes.iter().enumerate() {
        let c = t.matches('\n').count() + 1;
        if n <= c {
            return (k, n);
        }
        n -= c;
    }
    (0, 0)
}

/* ---------- ce que la ligne de commande et l'interface disent et écrivent pareil ---------- */

pub const TABLE_NOM: &str = "table-A-NE-PAS-PARTAGER.csv";
/// Mis à la place d'un original qui contient un mot de passe, ou qui en parle.
pub const TU: &str = "(non recopié : contient ou annonce un mot de passe)";
pub const AVERTIR_TABLE: &str = "la table permet de retrouver les vrais noms et adresses. Ne jamais la partager ni la joindre à un ticket.";
pub const AVERTIR_GUILLEMET: &str = "guillemet jamais refermé, la suite est effacée jusqu'au guillemet suivant. Corriger le fichier puis recommencer.";
pub const RELIRE: &str = "Relire les copies avant de les partager.";

/// Nom neutre d'une copie : celui de l'original contient souvent le nom du client.
/// Seule une extension courante en est reprise.
pub fn nom_copie(rang: usize, original: &str) -> String {
    let ext = std::path::Path::new(original).extension().and_then(|e| e.to_str()).filter(|e| ["conf", "txt", "csv", "ini", "log"].contains(e)).unwrap_or("txt");
    format!("masque-{}.{ext}", rang + 1)
}
/// Table de correspondance, en CSV.
pub fn table_csv(table: &[(String, String)]) -> String {
    // Une cellule qui commence par = + - @ serait prise pour une formule.
    let c = |s: &str| format!("\"{}{}\"", if s.starts_with(['=', '+', '-', '@', '\t']) { "'" } else { "" }, s.replace('"', "\"\""));
    let l: String = table.iter().map(|(a, b)| format!("{};{}\r\n", c(a), c(b))).collect();
    format!("\u{feff}NE PAS PARTAGER : ce fichier permet de retrouver les vrais noms et adresses.\r\nOriginal;Masqué\r\n{l}")
}
/// Comptes du masquage, une phrase par ligne.
pub fn bilan(r: &Rapport, prives: bool) -> Vec<String> {
    let mut o = vec![
        format!("Retirés : {} secret(s), {} certificat(s) ou clé(s), {} valeur(s) de réglages inconnus, {} ligne(s) non reconnue(s).", r.secrets, r.certificats, r.inconnus, r.lignes),
        format!("Remplacés : {} adresse(s) IP, {} adresse(s) MAC, {} nom(s), {} domaine(s) ou e-mail(s), {} commentaire(s).", r.adresses, r.macs, r.noms, r.domaines, r.commentaires),
    ];
    if r.bornes_gardees > 0 {
        o.push(format!("{} borne(s) de très grandes plages gardée(s) telles quelles.", r.bornes_gardees));
    }
    if r.bornes_arrondies > 0 {
        o.push(format!("{} borne(s) de très grandes plages arrondie(s) : la conversion peut différer un peu de l'original.", r.bornes_arrondies));
    }
    if prives {
        o.push(format!("{} adresse(s) privée(s) inchangée(s).", r.privees_gardees));
    }
    o
}

/* ---------- formes d'adresses et de noms ---------- */

/// Adresses qui ne désignent personne sur Internet : privées, réservées, masques, documentation.
const SPECIALES: [(i64, i64); 14] = [
    (0, 8), (10 << 24, 8), (0x6440_0000, 10), (127 << 24, 8), (0x8000_0000, 32), (0xA9FE_0000, 16), (0xAC10_0000, 12), (0xC000_0000, 24),
    (0xC000_0200, 24), (0xC0A8_0000, 16), (0xC612_0000, 15), (0xC633_6400, 24), (0xCB00_7100, 24), (0xE000_0000, 3),
];
const PRIVEES: [(i64, i64); 4] = [(10 << 24, 8), (0x6440_0000, 10), (0xAC10_0000, 12), (0xC0A8_0000, 16)];
/// Plages de remplacement : documentation, puis essais (198.18.0.0/15), puis réservée (240.0.0.0/4).
const DOC: [i64; 3] = [0xC000_0200, 0xC633_6400, 0xCB00_7100];
const ESSAIS: Iv = (0xC612_0000, 0xC613_FFFF);
const RESERVE: Iv = (0xF000_0000, 0xFEFF_FFFF);

fn publique(n: i64) -> bool {
    !SPECIALES.iter().any(|&(s, l)| net_start(n, l) == s)
}
/// Longueur du plus petit réseau qui contient les deux adresses.
fn couverture(a: i64, b: i64) -> i64 {
    32 - (64 - (a ^ b).leading_zeros() as i64)
}
fn publique6(a: &Ipv6Addr) -> bool {
    let s = a.segments();
    let locale = s[..7].iter().all(|&x| x == 0) && s[7] <= 1;
    !(locale || s[0] & 0xffc0 == 0xfe80 || s[0] & 0xfe00 == 0xfc00 || s[0] & 0xff00 == 0xff00 || (s[0] == 0x2001 && s[1] == 0xdb8))
}
fn est_domaine(v: &str) -> bool {
    let v = v.strip_prefix("*.").unwrap_or(v);
    let l: Vec<&str> = v.split('.').collect();
    let fin = l[l.len() - 1];
    l.len() > 1 && l.iter().all(|x| !x.is_empty() && x.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '_'))
        && ((fin.chars().count() > 1 && fin.chars().all(char::is_alphabetic)) || fin.starts_with("xn--"))
}
/// Domaines réservés à la documentation.
fn domaine_exemple(v: &str) -> bool {
    let v = v.to_lowercase();
    ["example.com", "example.net", "example.org"].iter().any(|d| v.strip_suffix(d).is_some_and(|r| r.is_empty() || r.ends_with(['.', '@'])))
}
fn est_mail(v: &str) -> bool {
    v.split_once('@').is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !v.contains(char::is_whitespace))
}
/// Chiffres d'une adresse MAC, et son séparateur.
fn lire_mac(v: &str) -> Option<(String, char)> {
    let (sep, n, t) = if v.contains(':') { (':', 6, 2) } else if v.contains('-') { ('-', 6, 2) } else { ('.', 3, 4) };
    let l: Vec<&str> = v.split(sep).collect();
    (l.len() == n && l.iter().all(|x| x.len() == t && x.bytes().all(|b| b.is_ascii_hexdigit()))).then(|| (l.concat().to_lowercase(), sep))
}

/* ---------- remplacement ---------- */

/// Compteur du rapport où ranger un remplacement.
#[derive(Clone, Copy)]
enum Quoi {
    Adresse,
    Mac,
    Nom,
}

#[derive(Default)]
struct Masqueur {
    prives: bool,
    /// Premier passage : relever sans écrire.
    releve: bool,
    /// Tiré au hasard à chaque lancement : le masquage ne se rejoue pas.
    cle: RandomState,
    plages: Vec<Iv>,
    isolees: HashSet<i64>,
    /// Début d'un réseau public : longueur, et début de son remplaçant.
    blocs: BTreeMap<i64, (i64, i64)>,
    /// Endroits de l'arbre des adresses où l'ordre doit être gardé : `(profondeur, préfixe)`.
    epingles: HashSet<(i64, i64)>,
    /// Bornes des plages privées entières (10.0.0.0/8…) : elles restent, sans rien figer autour.
    entieres: HashSet<i64>,
    /// Réseaux et plages dont les bornes sont écrites chacune dans son champ.
    separees: Vec<Iv>,
    /// Bornes de très grandes plages.
    fixes: HashMap<i64, i64>,
    /// Nom en minuscules : remplaçant, et écritures rencontrées.
    noms: HashMap<String, (String, Vec<String>)>,
    compteurs: HashMap<String, usize>,
    declares: HashSet<String>,
    v6: HashMap<[u16; 3], u16>,
    /// Quatrième bloc IPv6, propre à chaque site.
    reseaux6: HashMap<[u16; 4], u16>,
    machines6: HashMap<u64, u64>,
    macs: HashMap<String, usize>,
    /// Valeurs du bloc en cours, pour rapprocher début et fin, adresse et masque.
    couples: HashMap<String, String>,
    table: Carte<String>,
    interdits: HashSet<String>,
    /// Secrets d'origine, entiers : la table ne doit en montrer aucun.
    secrets: HashSet<String>,
    /// Noms de réglages et de sections hors des listes.
    etiquettes: HashMap<(&'static str, String), usize>,
    /// Adresses privées qui auraient dû changer et ne le peuvent pas.
    intactes: HashSet<i64>,
    rapport: Rapport,
}

impl Masqueur {
    fn noter(&mut self, a: &str, b: &str, quoi: Quoi) {
        // Une valeur sur plusieurs lignes a pu avaler un mot de passe : jamais dans la table.
        if self.releve || a == b || a.contains('\n') || self.table.has(a) {
            return;
        }
        self.table.set(a, b.into());
        match quoi {
            Quoi::Adresse => self.rapport.adresses += 1,
            Quoi::Mac => self.rapport.macs += 1,
            Quoi::Nom if b.contains("hote-") || b.contains('@') => self.rapport.domaines += 1,
            Quoi::Nom if b.to_lowercase().starts_with(COMM) => self.rapport.commentaires += 1,
            Quoi::Nom => self.rapport.noms += 1,
        }
    }
    fn suivant(&mut self, base: &str) -> usize {
        let n = self.compteurs.entry(base.into()).or_default();
        *n += 1;
        *n
    }

    /* adresses IPv4 */

    /// Trop grand pour être déplacé, ou mêlé à des adresses privées qui doivent le rester.
    fn vaste(a: i64, b: i64) -> bool {
        let l = couverture(a, b);
        let (s, l) = (net_start(a, l), l.min(24));
        l < 8 || PRIVEES.iter().any(|&(x, n)| net_start(x, l) == s || net_start(s, n) == x)
    }
    /// Tout entier dans une plage qui ne désigne personne.
    fn speciale(a: i64, b: i64) -> bool {
        SPECIALES.iter().any(|&(s, l)| net_start(a, l) == s && net_start(b, l) == s)
    }
    fn voir_ip(&mut self, n: i64) {
        if self.releve {
            self.isolees.insert(n);
        }
    }
    /// `separe` : l'adresse et le masque sont dans deux champs.
    fn voir_net(&mut self, ip: i64, l: i64, separe: bool) {
        if !self.releve {
            return;
        }
        let a = net_start(ip, l);
        let b = a + taille(l) - 1;
        self.plages.push((a, b));
        if separe {
            self.separees.push((a, b));
        }
        if ip == a && publique(ip) && Self::vaste(a, b) {
            self.fixes.insert(ip, ip);
        } else if Self::speciale(a, b) || Self::vaste(a, b) {
            self.isolees.insert(ip);
        }
    }
    fn voir_plage(&mut self, a: i64, b: i64, separe: bool) {
        if !self.releve {
            return;
        }
        if a > b {
            self.isolees.extend([a, b]);
            return;
        }
        if Self::speciale(a, b) || !Self::vaste(a, b) || !(publique(a) || publique(b)) {
            self.plages.push((a, b));
            if separe || span_len(a, b).is_none() {
                self.separees.push((a, b));
            }
            if Self::speciale(a, b) || Self::vaste(a, b) {
                self.isolees.extend([a, b]);
            }
            return;
        }
        // Une borne ronde ou collée à une plage réservée ne dit rien ; une autre est arrondie vers l'extérieur.
        let m = taille(8);
        for (x, ronde, arrondie) in [(a, a % m == 0 || !publique(a - 1), a / m * m), (b, (b + 1) % m == 0 || !publique(b + 1), a.max(b) / m * m + m - 1)] {
            if publique(x) {
                self.fixes.insert(x, if ronde { x } else { arrondie });
            } else {
                self.isolees.insert(x);
            }
        }
    }
    /// Choisit les remplaçants, une fois toutes les adresses connues. Faux s'il n'y a plus de place.
    fn preparer(&mut self) -> bool {
        self.rapport = Rapport { bornes_gardees: self.fixes.iter().filter(|(a, b)| a == b).count(), bornes_arrondies: self.fixes.iter().filter(|(a, b)| a != b).count(), ..Default::default() };
        let mut l: Vec<(i64, i64)> = vec![];
        let mut pris: Vec<Iv> = vec![];
        for &(a, b) in &self.plages {
            let c = couverture(a, b);
            if Self::speciale(a, b) {
                if a >= ESSAIS.0 && b - a < taille(8) {
                    pris.push((a, b));
                }
            } else if !Self::vaste(a, b) {
                l.push((net_start(a, c.min(24)), c.min(24)));
            }
        }
        // Seules les bornes écrites à part figent des chiffres : ailleurs, le début et la fin d'un réseau se recalculent.
        let privee = |a: i64, b: i64| PRIVEES.iter().any(|&(s, l)| (a, b) == (s, s + taille(l) - 1));
        let bornes: HashSet<i64> = self.separees.iter().filter(|x| !privee(x.0, x.1)).flat_map(|x| [x.0, x.1]).collect();
        for &(a, b) in &self.separees {
            for x in [a, b] {
                if privee(a, b) && !bornes.contains(&x) {
                    self.entieres.insert(x);
                } else {
                    self.epingles.extend((couverture(a, b).max(8)..24).map(|d| (d, x >> (32 - d))));
                }
            }
        }
        for &n in &self.isolees {
            let a = net_start(n, 24);
            if publique(n) { l.push((a, 24)) } else { pris.push((a, a + 255)) }
        }
        l.sort_unstable();
        let mut fin = -1;
        l.retain(|&(a, n)| {
            let garde = a > fin;
            if garde {
                fin = a + taille(n) - 1;
            }
            garde
        });
        // Les plus grands d'abord, puis au hasard : le rang ne dit rien de l'adresse d'origine.
        l.sort_by_key(|&(a, n)| (n, self.cle.hash_one(a)));
        let pris = merge(&pris);
        let mut doc: Vec<i64> = DOC.iter().copied().filter(|&d| !pris.iter().any(|x| x.0 <= d && x.1 >= d)).rev().collect();
        let (mut essais, mut reserve) = (ESSAIS.0, RESERVE.0);
        let place = |curseur: &mut i64, fin: i64, t: i64| {
            let mut a = (*curseur + t - 1) / t * t;
            while let Some(x) = pris.get(pris.partition_point(|x| x.1 < a)).filter(|x| x.0 < a + t) {
                a = (x.1 + t) / t * t;
            }
            (a + t - 1 <= fin).then(|| {
                *curseur = a + t;
                a
            })
        };
        for (a, n) in l {
            let libre = if n == 24 { doc.pop() } else { None };
            let Some(v) = libre.or_else(|| place(&mut essais, ESSAIS.1, taille(n))).or_else(|| place(&mut reserve, RESERVE.1, taille(n))) else { return false };
            self.blocs.insert(a, (n, v));
        }
        true
    }
    /// Change les chiffres du réseau, de la profondeur donnée jusqu'au troisième nombre : deux adresses
    /// qui partagent un préfixe en partagent toujours un de même longueur.
    fn retourner(&self, n: i64, depuis: i64) -> i64 {
        (depuis..24).fold(n, |o, d| {
            let noeud = (d, n >> (32 - d));
            if !self.epingles.contains(&noeud) && self.cle.hash_one(noeud) & 1 == 1 { o ^ (1 << (31 - d)) } else { o }
        })
    }
    fn deplacer(&self, n: i64) -> i64 {
        match self.blocs.range(..=n).next_back() {
            Some((&a, &(l, v))) if n < a + taille(l) => v + self.retourner(n, l) - a,
            _ if publique(n) => n, // jamais vu au premier passage : le contrôle final refusera
            _ => PRIVEES.iter().find(|&&(s, l)| self.prives && net_start(n, l) == s).map_or(n, |&(_, l)| self.retourner(n, l)),
        }
    }
    fn ip(&mut self, n: i64) -> String {
        self.voir_ip(n);
        let v = if self.releve || self.entieres.contains(&n) { n } else { self.fixes.get(&n).copied().unwrap_or_else(|| self.deplacer(n)) };
        self.ecrire_ip(n, v)
    }
    fn ecrire_ip(&mut self, n: i64, v: i64) -> String {
        if !self.releve && self.prives && n == v && !self.entieres.contains(&n) && PRIVEES.iter().any(|&(s, l)| net_start(n, l) == s && n != s) {
            self.intactes.insert(n);
        }
        let (a, b) = (n2ip(n), n2ip(v));
        self.noter(&a, &b, Quoi::Adresse);
        b
    }
    /// Adresse écrite avec son masque : un début de réseau le reste.
    fn ip_de_reseau(&mut self, n: i64, l: i64) -> String {
        self.voir_net(n, l, false);
        if self.releve {
            return n2ip(n);
        }
        let a = net_start(n, l);
        if a != n || l == 32 {
            return self.ip(n);
        }
        let b = a + taille(l) - 1;
        let v = if !Self::speciale(a, b) && Self::vaste(a, b) { self.fixes.get(&n).copied().unwrap_or(n) } else { net_start(self.deplacer(n), l) };
        self.ecrire_ip(n, v)
    }
    /// Les deux bornes d'une plage écrites ensemble.
    fn plage(&mut self, a: i64, b: i64) -> (String, String) {
        self.voir_plage(a, b, false);
        if self.releve {
            return (n2ip(a), n2ip(b));
        }
        match span_len(a, b).filter(|_| Self::speciale(a, b) || !Self::vaste(a, b)) {
            Some(l) if l < 32 => {
                let v = net_start(self.deplacer(a), l);
                (self.ecrire_ip(a, v), self.ecrire_ip(b, v + taille(l) - 1))
            }
            _ => (self.ip(a), self.ip(b)),
        }
    }

    /* IPv6 et MAC */

    fn ip6(&mut self, a: Ipv6Addr) -> Ipv6Addr {
        let s = a.segments();
        let publique = publique6(&a);
        let unique = s[0] & 0xfe00 == 0xfc00;
        if self.releve || !(publique || unique || s[0] & 0xffc0 == 0xfe80) {
            return a;
        }
        let mut o = s;
        if publique || (unique && self.prives) {
            let k = self.v6.len() as u16;
            let r = 0x1000u16.wrapping_add(*self.v6.entry([s[0], s[1], s[2]]).or_insert(k));
            (o[0], o[1], o[2]) = if publique { (0x2001, 0xdb8, r) } else { (0xfd00, 0, r) };
            // Le quatrième bloc numérote les réseaux du site : il identifie autant que les trois premiers.
            if s[3] != 0 {
                let k = self.reseaux6.len() as u16;
                o[3] = 0x1000u16.wrapping_add(*self.reseaux6.entry([s[0], s[1], s[2], s[3]]).or_insert(k));
            }
        }
        // Le bas de l'adresse contient souvent l'adresse MAC.
        let bas = a.to_bits() as u64;
        if bas > 0xffff {
            let k = self.machines6.len() as u64 + 0x1_0000;
            let r = *self.machines6.entry(bas).or_insert(k);
            (4..8).for_each(|i| o[i] = (r >> (16 * (7 - i))) as u16);
        }
        let b = Ipv6Addr::from(o);
        self.noter(&a.to_string(), &b.to_string(), Quoi::Adresse);
        b
    }
    fn mac(&mut self, v: &str) -> Option<String> {
        let (h, sep) = lire_mac(v)?;
        if self.releve || h.bytes().all(|b| b == b'0') || h.bytes().all(|b| b == b'f') {
            return Some(v.into());
        }
        let k = self.macs.len();
        let n = *self.macs.entry(h).or_insert(k);
        let r = if n < 256 { format!("00005e0053{n:02x}") } else { format!("020000{n:06x}") };
        let t = if sep == '.' { 4 } else { 2 };
        let o = (0..12).step_by(t).map(|i| &r[i..i + t]).collect::<Vec<_>>().join(&sep.to_string());
        self.noter(v, &o, Quoi::Mac);
        Some(o)
    }
    /// Valeur qui a la forme d'une adresse : IPv4, réseau, plage, adresse et port, IPv6, MAC.
    fn forme(&mut self, v: &str) -> Option<String> {
        let t = v.trim();
        if !t.starts_with(|c: char| c.is_ascii_hexdigit() || c == ':') {
            return None;
        }
        if let Some(n) = ip2n(t) {
            return Some(self.ip(n));
        }
        if let Some(n) = t.strip_suffix('/').and_then(ip2n) {
            return Some(self.ip(n) + "/");
        }
        if let Some((a, b)) = t.split_once('/') {
            if let (Some(n), Some((_, l))) = (ip2n(a), cidr(t)) {
                return Some(format!("{}/{b}", self.ip_de_reseau(n, l)));
            }
            if let (Ok(x), Some(_)) = (a.parse::<Ipv6Addr>(), num(b).filter(|&l| l <= 128)) {
                let y = self.ip6(x);
                return Some(if x == y { t.into() } else { format!("{y}/{b}") });
            }
        }
        if let Some((a, b)) = t.split_once('-').and_then(|(a, b)| Some((ip2n(a)?, ip2n(b)?))) {
            let (a, b) = self.plage(a, b);
            return Some(format!("{a}-{b}"));
        }
        if let Some((n, p)) = t.rsplit_once(':').and_then(|(a, p)| Some((ip2n(a)?, num(p).filter(|&p| p <= 65_535)?))) {
            return Some(format!("{}:{p}", self.ip(n)));
        }
        if let Ok(x) = t.parse::<Ipv6Addr>() {
            let y = self.ip6(x);
            return Some(if x == y { t.into() } else { y.to_string() });
        }
        self.mac(t)
    }
    /// Rapproche les bornes et les masques écrits dans des champs séparés.
    fn fermer_couples(&mut self) {
        let c = std::mem::take(&mut self.couples);
        for (k, v) in &c {
            let Some(a) = ip2n(v) else { continue };
            for (de, vers) in [("start", "end"), ("begin", "end")] {
                if let Some(b) = Some(k).filter(|k| k.contains(de)).and_then(|k| c.get(&k.replace(de, vers))).and_then(|b| ip2n(b)) {
                    self.voir_plage(a, b, true);
                }
            }
            for (de, vers) in [("ip", "mask"), ("ip", "prefixlen"), ("address", "mask")] {
                if let Some((_, l)) = k.strip_prefix(de).and_then(|r| c.get(&format!("{vers}{r}"))).and_then(|m| cidr(&format!("{v}/{m}"))) {
                    self.voir_net(a, l, true);
                }
            }
        }
    }
    fn retenir(&mut self, k: &str, v: &str) {
        if self.releve && !v.is_empty() {
            self.couples.insert(k.into(), v.trim().trim_end_matches('/').into());
        }
    }

    /* noms et secrets */

    fn pseudo(&mut self, v: &str, genre: &'static str) -> String {
        if self.releve && genre != IFACE && genre != VDOM {
            if genre != COMM {
                self.declares.insert(v.into());
            }
            return v.into();
        }
        let bas = v.to_ascii_lowercase();
        if !self.noms.contains_key(&bas) {
            let b = self.remplacant(v, &bas, genre);
            self.noms.insert(bas.clone(), (b, vec![bas.clone()]));
        }
        // Deux noms qui ne diffèrent que par la casse gardent cette relation : objet_1, Objet_1, oBjet_1…
        let (base, formes) = self.noms.get_mut(&bas).unwrap();
        let k = formes.iter().position(|f| f == v).unwrap_or_else(|| {
            formes.push(v.into());
            formes.len() - 1
        });
        let mut rang = 0;
        let mut o: String = base.chars().map(|c| {
            if !c.is_ascii_alphabetic() {
                return c;
            }
            rang += 1;
            if rang <= 16 && (k >> (rang - 1)) & 1 == 1 { c.to_ascii_uppercase() } else { c }
        }).collect();
        let max = 1usize << rang.min(16);
        if k >= max {
            o.push_str(&format!("_v{k}"));
        }
        self.noter(v, &o, Quoi::Nom);
        o
    }
    fn remplacant(&mut self, v: &str, bas: &str, genre: &'static str) -> String {
        match genre {
            IFACE => {
                return match DEBUTS.iter().find(|p| bas.starts_with(**p)) {
                    Some(p) => format!("{p}_m{}", self.suivant(p)),
                    None => format!("{IFACE}_{}", self.suivant(IFACE)),
                };
            }
            COMM | VDOM => return format!("{genre}_{}", self.suivant(genre)),
            _ => {}
        }
        if est_mail(v) || est_domaine(v) || v.contains('*') {
            if !domaine_exemple(v) && v.len() >= 6 {
                self.interdits.insert(v.trim_start_matches("*.").into());
            }
            return if est_mail(v) {
                format!("utilisateur-{}@example.net", self.suivant("utilisateur"))
            } else {
                format!("{}hote-{}.example.net", if v.contains('*') { "*." } else { "" }, self.suivant("hote"))
            };
        }
        // Le convertisseur cherche ces mots dans certains noms.
        let p = ["blackhole", "deep"].into_iter().find(|p| bas.contains(p)).unwrap_or(genre);
        format!("{p}_{}", self.suivant(p))
    }
    fn nom(&mut self, v: &str, genre: &'static str) -> String {
        if v.trim().is_empty() {
            return v.into();
        }
        if let Some(r) = v.strip_prefix('!') {
            return format!("!{}", self.nom(r, genre));
        }
        if let Some(f) = self.forme(v) {
            return f;
        }
        // « " any" », avec une espace, est lu comme « any ».
        if integre(v.trim()) || generique(v.trim()) {
            return v.into();
        }
        for p in ["Firewall_", "Network_"] {
            if let Some(r) = sans_prefixe(v, p).filter(|r| !r.is_empty()) {
                return v[..p.len()].to_string() + &self.nom(r, IFACE);
            }
        }
        for p in ["ssl.", "naf.", "l2t."] {
            if let Some(r) = v.strip_prefix(p).filter(|r| !r.is_empty()) {
                return p.to_string() + &self.nom(r, VDOM);
            }
        }
        self.pseudo(v, genre)
    }
    /// Nom de réglage ou de section hors des listes : un numéro, le même partout. Absent de la table,
    /// car un morceau de clé mal coupée peut se trouver là.
    fn etiquette(&mut self, v: &str, genre: &'static str) -> String {
        let k = (genre, v.to_lowercase());
        let n = match self.etiquettes.get(&k) {
            Some(&n) => n,
            None => {
                let n = self.suivant(genre);
                self.etiquettes.insert(k, n);
                n
            }
        };
        format!("{genre}_{n}")
    }
    fn secret(&mut self, v: &str) -> String {
        if v.trim().is_empty() {
            return String::new();
        }
        let certificat = v.contains("-----BEGIN");
        if certificat { self.rapport.certificats += 1 } else { self.rapport.secrets += 1 }
        if !certificat {
            self.secrets.extend(std::iter::once(v.trim()).chain(v.split_whitespace().filter(|w| !w.eq_ignore_ascii_case("ENC"))).filter(|w| w.len() >= 4 && *w != MASQUE).map(str::to_string));
        }
        // Sur plusieurs lignes, un guillemet oublié peut avoir pris des mots ordinaires de la conf.
        let min = if certificat || v.contains('\n') { 17 } else { 6 };
        self.interdits.extend(v.split_whitespace().filter(|w| w.len() >= min && *w != MASQUE).map(str::to_string));
        MASQUE.into()
    }
    fn inconnu(&mut self, v: &str) -> String {
        let t = v.trim();
        if t.is_empty() || accepte("", t) {
            return v.into();
        }
        if let Some(f) = self.forme(t) {
            return f;
        }
        if t.contains(',') {
            return t.split(',').map(|x| self.inconnu(x)).collect::<Vec<_>>().join(",");
        }
        if !integre(t) && (self.declares.contains(t) || self.noms.contains_key(&t.to_ascii_lowercase())) {
            return self.nom(t, OBJET);
        }
        self.rapport.inconnus += 1;
        MASQUE.into()
    }
    /// `k` : nom du réglage, pour savoir si une valeur refusée peut être un secret.
    fn valeur(&mut self, v: &str, classe: Classe, k: &str) -> String {
        if v.trim().is_empty() {
            return v.into();
        }
        if v.contains("-----BEGIN") {
            return self.secret(v);
        }
        match classe {
            Commentaire => self.pseudo(v, COMM),
            Secret => self.secret(v),
            // Un guillemet oublié a pris les lignes suivantes : rien de sûr là-dedans.
            _ if v.contains('\n') => {
                self.rapport.inconnus += 1;
                MASQUE.into()
            }
            Nom(g) => self.nom(v, g),
            Liste("ports") => decouper(v, &[',', '|', ';'], |x| if accepte("@ports", x.trim_start_matches('!')) { x.into() } else { self.nom(x, OBJET) }),
            Liste(g) => decouper(v, &[',', '|', ';'], |x| self.nom(x, g)),
            Adresse if accepte("dhcp", v.trim()) => v.into(),
            Clos(s) | ClosOuNom(s) if v.split(',').all(|x| accepte(s, x.trim())) => v.into(),
            ClosOuNom(_) => self.nom(v, OBJET),
            Inconnu if accepte("", v.trim()) && !cle_tres_secrete(k) => v.into(),
            _ if cle_secrete(k) && self.forme(v).is_none() => self.secret(v),
            Clos(s) => decouper(v, &[','], |x| if accepte(s, x) { x.into() } else { self.inconnu(x) }),
            Adresse | Inconnu => self.inconnu(v),
        }
    }
}
/// Applique `f` à chaque élément d'une liste, sans toucher aux séparateurs ni aux espaces.
fn decouper(v: &str, seps: &[char], mut f: impl FnMut(&str) -> String) -> String {
    v.split_inclusive(seps).map(|x| {
        let (x, sep) = match x.chars().next_back() {
            Some(c) if seps.contains(&c) => (&x[..x.len() - c.len_utf8()], &x[x.len() - c.len_utf8()..]),
            _ => (x, ""),
        };
        let t = x.trim();
        if t.is_empty() {
            return format!("{x}{sep}");
        }
        let d = x.len() - x.trim_start().len();
        format!("{}{}{}{sep}", &x[..d], f(t), &x[d + t.len()..])
    }).collect()
}

/* ---------- FortiGate ---------- */

/// Secrets reconnaissables à leur seule forme : « Bearer … », « Basic … », jeton `eyJ….….…`, empreinte `SH2…`, adresse d'appel Slack, et `#clé=valeur` au bout d'une adresse.
pub(crate) fn formes_de_jeton(v: &str) -> Vec<String> {
    let coupe = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`' | ',' | ';' | '\\');
    let mots: Vec<&str> = v.split(coupe).filter(|m| !m.is_empty()).collect();
    let acces = v.to_ascii_lowercase().contains("authorization");
    let base64 = |c: char| c.is_ascii_alphanumeric() || "+/=._-".contains(c);
    let mut o: Vec<&str> = vec![];
    for (i, m) in mots.iter().enumerate() {
        let nu = m.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        let fin = nu.rsplit([':', '=']).next().unwrap_or("");
        if ["bearer", "basic"].iter().any(|x| fin.eq_ignore_ascii_case(x)) {
            o.extend(mots.get(i + 1).filter(|s| acces || secret_fort(s) || s.ends_with('=')));
        }
        for (d, _) in m.match_indices("eyJ").filter(|x| !m[..x.0].ends_with(|c: char| c.is_ascii_alphanumeric())) {
            let j = m[d..].split(|c: char| !base64(c)).next().unwrap_or("");
            if j.len() >= 20 && j.split('.').filter(|p| p.len() >= 4).count() >= 2 {
                o.push(j);
            }
        }
        for (d, _) in m.match_indices("SH2").chain(m.match_indices("AK1")).filter(|x| !m[..x.0].ends_with(|c: char| c.is_ascii_alphanumeric())) {
            let j = m[d..].split(|c: char| !base64(c)).next().unwrap_or("");
            if j.len() >= 20 && !j.contains(['_', '-', '.']) {
                o.push(j);
            }
        }
        let bas = m.to_ascii_lowercase();
        if let Some((d, x)) = bas.match_indices("hooks.slack.com/").next() {
            let r = m[d + x.len()..].trim_end_matches('/');
            if r.contains('/') {
                o.push(r);
                o.extend(r.split('/').filter(|p| p.len() >= 8));
            }
        }
        if let Some((_, f)) = m.split_once('#').filter(|x| x.0.contains(['/', '.'])) {
            o.extend(f.split('&').filter_map(|p| p.split_once('=')).map(|p| p.1).filter(|x| !x.is_empty()));
        }
    }
    o.retain(|x| !x.contains("masque_"));
    uniq(o.into_iter().map(str::to_string))
}

/// Mots d'une ligne, avec leur mise entre guillemets. Même découpage que le lecteur.
pub(crate) fn jetons(l: &str) -> Vec<(String, bool)> {
    let c: Vec<char> = l.chars().collect();
    let (mut o, mut i) = (vec![], 0);
    while i < c.len() {
        if c[i].is_whitespace() {
            i += 1;
        } else if c[i] == '"' {
            let (mut s, mut j) = (String::new(), i + 1);
            while j < c.len() && c[j] != '"' {
                if c[j] == '\\' {
                    j += 1;
                }
                s.extend(c.get(j));
                j += 1;
            }
            // Guillemet jamais refermé : il est ignoré.
            i = if j < c.len() {
                o.push((s, true));
                j + 1
            } else {
                i + 1
            };
        } else {
            let d = i;
            while i < c.len() && !c[i].is_whitespace() && c[i] != '"' {
                i += 1;
            }
            o.push((c[d..i].iter().collect(), false));
        }
    }
    o
}
pub(crate) fn ecrire_jeton(v: &str, guillemets: bool) -> String {
    if guillemets || v.is_empty() || v.contains(|c: char| c.is_whitespace() || c == '"' || c == '\\') {
        format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        v.into()
    }
}
/// Numéro d'un `edit` que l'équipement a choisi, dans une section numérotée.
fn numero(section: &str, n: &str) -> bool {
    numerotee(section) && chiffres(n) && n.len() <= if section == "firewall policy" { 10 } else { 6 }
}
fn joindre(l: &[(String, bool)]) -> String {
    l.iter().map(|x| x.0.as_str()).collect::<Vec<_>>().join(" ")
}
/// Lignes d'en-tête : modèle et version gardés s'ils ont la forme attendue, compte et clés retirés.
fn entete_fgt(l: &str) -> String {
    const MODELES: [&str; 12] = ["FGT", "FWF", "FGVM", "FGR", "FFW", "FFM", "FG", "FW", "FOS", "FGTVM", "FPM", "FIM"];
    if let Some(r) = l.strip_prefix("#config-version=") {
        let mut m = r.split(':');
        let mut p = m.next().unwrap_or("").split('-');
        let modele = p.next().filter(|x| {
            let r = MODELES.iter().filter_map(|p| x.strip_prefix(p)).min_by_key(|r| r.len());
            r.is_some_and(|r| { let n = r.trim_end_matches(|c: char| c.is_ascii_uppercase()); r.len() - n.len() <= 2 && n.len() <= 4 && (n.is_empty() || chiffres(n)) })
        }).unwrap_or("FGT");
        let version = p.next().filter(|x| x.split('.').count() == 3 && x.split('.').all(|n| chiffres(n) && n.len() <= 2));
        let suite: Vec<&str> = p.collect();
        let sure = suite.iter().enumerate().all(|(i, x)| match i {
            0 => *x == "FW",
            1 => x.strip_prefix("build").is_some_and(|n| chiffres(n) && n.len() <= 5),
            2 => chiffres(x) && x.len() == 6,
            _ => false,
        });
        if let Some(v) = version {
            let suite = if sure { suite.iter().map(|x| format!("-{x}")).collect::<String>() } else { String::new() };
            let reste = m.filter(|x| ["opmode=", "vdom="].iter().any(|p| x.strip_prefix(p).is_some_and(|n| chiffres(n) && n.len() < 2))).map(|x| format!(":{x}")).collect::<String>();
            return format!("#config-version={modele}-{v}{suite}{reste}:user=masque");
        }
    }
    let garde = [("#buildno=", 5), ("#global_vdom=", 1)].iter().any(|(p, k)| l.strip_prefix(p).is_some_and(|n| chiffres(n) && n.len() <= *k));
    if garde { l.into() } else { "#".into() }
}

impl Masqueur {
    /// `premiere` : numéro de sa première ligne dans le lot.
    fn fgt(&mut self, texte: &str, premiere: usize) -> String {
        let lignes: Vec<(&str, &str)> = texte.split('\n').map(|l| l.strip_suffix('\r').map_or((l, ""), |x| (x, "\r"))).collect();
        let mut o: Vec<String> = Vec::with_capacity(lignes.len());
        let mut sections: Vec<String> = vec![];
        let mut i = 0;
        while i < lignes.len() {
            let (l, cr) = lignes[i];
            let mut ln = l.trim().to_string();
            i += 1;
            if ln.is_empty() {
                o.push(format!("{l}{cr}"));
                continue;
            }
            let debut = i;
            if !ln.starts_with('#') && guillemet_ouvert(&ln) {
                while i < lignes.len() {
                    ln.push('\n');
                    ln.push_str(lignes[i].0);
                    i += 1;
                    if guillemet_ouvert(lignes[i - 1].0) {
                        break;
                    }
                }
            }
            let conf = |x: &str| ["set", "edit", "config", "next", "end"].contains(&x.split_whitespace().next().unwrap_or(""));
            if !self.releve && lignes[debut..i].iter().any(|x| conf(x.0)) {
                self.rapport.guillemets.push(premiere + debut - 1);
            }
            let marge = &l[..l.len() - l.trim_start().len()];
            let n = self.ligne_fgt(&ln, &mut sections);
            o.push(format!("{marge}{n}{cr}"));
            // Une valeur sur plusieurs lignes tient sur la première ; les autres restent, vides.
            o.extend(lignes[debut..i].iter().map(|x| x.1.to_string()));
        }
        self.fermer_couples();
        o.join("\n")
    }
    fn ligne_fgt(&mut self, ln: &str, sections: &mut Vec<String>) -> String {
        if ln.starts_with('#') {
            return entete_fgt(ln);
        }
        let tk = jetons(ln);
        let Some((mot, reste)) = tk.split_first() else { return "#".into() };
        match mot.0.as_str() {
            "config" => {
                self.fermer_couples();
                sections.push(joindre(reste));
                let l: Vec<String> = reste.iter().map(|x| if mot_de_section(&x.0) { x.0.clone() } else { self.etiquette(&x.0, SECTION) }).collect();
                format!("config {}", l.join(" ")).trim_end().into()
            }
            "edit" => {
                self.fermer_couples();
                let n = joindre(reste);
                let s = sections.last().map_or("", String::as_str);
                let v = match s {
                    _ if n.contains('\n') => MASQUE.into(),
                    _ if numero(s, &n) => n.clone(),
                    "system interface" | "system zone" | "vpn ipsec phase1-interface" => self.nom(&n, IFACE),
                    "vdom" => self.nom(&n, VDOM),
                    // Un remplaçant par entrée : deux communautés ne se confondent pas.
                    _ if s.ends_with("community") => {
                        self.secret(&n);
                        let suivant = self.etiquettes.get(&(CLE, n.clone())).copied();
                        let k = suivant.unwrap_or_else(|| self.suivant(CLE));
                        self.etiquettes.insert((CLE, n.clone()), k);
                        format!("{CLE}_{k}")
                    }
                    _ => self.nom(&n, OBJET),
                };
                if reste.is_empty() { "edit".into() } else { format!("edit {}", ecrire_jeton(&v, reste.iter().any(|x| x.1))) }
            }
            "next" => {
                self.fermer_couples();
                "next".into()
            }
            "end" => {
                self.fermer_couples();
                sections.pop();
                "end".into()
            }
            m @ ("set" | "append" | "select" | "unset") => {
                let Some((k, vals)) = reste.split_first() else { return m.into() };
                let classe = classe_fgt(sections.last().map_or("", String::as_str), &k.0);
                let cle = if classe == Inconnu { self.etiquette(&k.0, REGLAGE) } else { k.0.clone() };
                // Au-delà de la première ligne, tout peut venir d'un guillemet oublié.
                let sures = ln.split_once('\n').map_or(usize::MAX, |x| jetons(x.0).len().saturating_sub(2));
                let l = self.valeurs_fgt(&k.0, classe, vals, sures);
                std::iter::once(format!("{m} {cle}")).chain(l.iter().map(|x| ecrire_jeton(&x.0, x.1))).collect::<Vec<_>>().join(" ")
            }
            // Invite de commande, sortie de « get », texte collé : rien de tout cela n'est lu.
            _ => {
                self.rapport.lignes += 1;
                "#".into()
            }
        }
    }
    fn valeurs_fgt(&mut self, k: &str, classe: Classe, vals: &[(String, bool)], sures: usize) -> Vec<(String, bool)> {
        if vals.is_empty() {
            return vec![];
        }
        // Le saut de ligne ajouté tient la valeur hors de la table.
        let tout = joindre(vals) + if sures < usize::MAX { "\n" } else { "" };
        let guillemets = vals.iter().any(|x| x.1);
        let classe = if classe != Commentaire && (tout.contains("-----BEGIN") || vals[0] == ("ENC".to_string(), false)) { Secret } else { classe };
        if matches!(classe, Secret | Commentaire) {
            return vec![(self.valeur(&tout, classe, k), guillemets)];
        }
        if let [(v, _)] = vals {
            self.retenir(k, v);
        }
        let (mut o, mut i) = (vec![], 0);
        while i < vals.len() {
            let (v, g) = &vals[i];
            if i >= sures || v.contains('\n') {
                self.rapport.inconnus += 1;
                o.extend(vals[i..].iter().map(|x| (MASQUE.to_string(), x.1)));
                break;
            }
            if let (Some(a), Some(m)) = (ip2n(v), vals.get(i + 1)) {
                if let Some(l) = mask2len(&m.0) {
                    o.extend([(self.ip_de_reseau(a, l), *g), m.clone()]);
                    i += 2;
                    continue;
                }
            }
            o.push((self.valeur(v, classe, k), *g));
            i += 1;
        }
        o
    }
}

/* ---------- Stormshield ---------- */

/// Cellules d'une ligne CSV, avec leur mise entre guillemets.
fn cellules(l: &str, d: char) -> Vec<(String, bool)> {
    let (mut o, mut c, mut g, mut dedans) = (vec![], String::new(), false, false);
    let mut it = l.chars().peekable();
    while let Some(x) = it.next() {
        match x {
            '"' if dedans && it.peek() == Some(&'"') => {
                c.push('"');
                it.next();
            }
            '"' => (dedans, g) = (!dedans, true),
            _ if x == d && !dedans => {
                o.push((std::mem::take(&mut c), g));
                g = false;
            }
            _ => c.push(x),
        }
    }
    o.push((c, g));
    o
}
fn ecrire_cellules(l: Vec<(String, bool)>, d: char) -> String {
    l.into_iter().map(|(v, g)| if g || v.contains([d, '"']) { format!("\"{}\"", v.replace('"', "\"\"")) } else { v }).collect::<Vec<_>>().join(&d.to_string())
}
const OBJETS: [&str; 10] = ["host", "range", "fqdn", "network", "service", "protocol", "group", "servicegroup", "router", "time"];
fn ligne_objet(l: &str) -> bool {
    OBJETS.iter().any(|p| sans_prefixe(l, p).is_some_and(|r| r.starts_with([',', ';'])))
}
fn entete_objets(l: &str) -> bool {
    let l = l.strip_prefix('#').unwrap_or(l);
    ["type,name", "type,#name"].iter().any(|p| sans_prefixe(l, p).is_some())
}

#[derive(Default)]
struct EtatSns {
    entete: Option<Vec<String>>,
    delim: char,
    dans_ini: bool,
}

impl Masqueur {
    fn sns(&mut self, texte: &str) -> String {
        let mut e = EtatSns { delim: ',', ..Default::default() };
        let o: Vec<String> = texte.split('\n').map(|ligne| {
            let l = ligne.trim();
            if l.is_empty() {
                return ligne.to_string();
            }
            let d = ligne.len() - ligne.trim_start().len();
            format!("{}{}{}", &ligne[..d], self.ligne_sns(l, &mut e), &ligne[d + l.len()..])
        }).collect();
        self.fermer_couples();
        o.join("\n")
    }
    /// Les cas sont dans le même ordre que dans `lit_sns::lire`.
    fn ligne_sns(&mut self, l: &str, e: &mut EtatSns) -> String {
        if !e.dans_ini {
            self.fermer_couples();
        }
        if let Some(c) = sans_prefixe(l, "CONFIG").filter(|c| c.starts_with(char::is_whitespace)) {
            e.entete = None;
            self.fermer_couples();
            let d = l.len() - c.trim_start().len();
            let s = l[..d].to_string() + &self.commande(c.trim_start());
            self.fermer_couples();
            return s;
        }
        if ligne_objet(l) && !e.entete.as_ref().is_some_and(|h| h[0] != "type" && h.len() > 12) {
            return self.objet_csv(l);
        }
        let bas = l.to_lowercase();
        if (bas.contains("type_slot") || bas.contains("srctarget")) && !l.contains('=') {
            e.delim = separateur(l);
            let c = cellules(l, e.delim);
            e.entete = Some(c.iter().map(|x| colonne(&x.0)).collect());
            return self.entete_sns(c, e.delim);
        }
        if entete_objets(l) {
            let c = cellules(l, ',').into_iter().enumerate().map(|(i, (v, g))| {
                let connue = ENTETE_OBJETS.contains(&format!(" {} ", v.trim().trim_start_matches('#').to_ascii_lowercase()));
                (if connue || v.is_empty() { v } else { format!("colonne_{}", i + 1) }, g)
            }).collect();
            return ecrire_cellules(c, ',');
        }
        if a_cle(l, "action") && ["srctarget", "dsttarget", "position"].iter().any(|k| a_cle(l, k)) {
            return self.paires(l, false);
        }
        if let Some(s) = l.strip_prefix('[').and_then(|x| x.strip_suffix(']')).filter(|x| !x.is_empty()) {
            self.fermer_couples();
            e.dans_ini = section_iface(s);
            e.entete = None;
            let n = if e.dans_ini { self.nom(s, IFACE) } else if section_sns(s) { s.into() } else { self.etiquette(s, SECTION) };
            return format!("[{n}]");
        }
        let paire = l.split_once('=').filter(|(k, _)| !k.is_empty() && k.chars().all(est_mot));
        if let Some((k, v)) = paire.filter(|_| e.dans_ini) {
            return self.ligne_ini(k, v);
        }
        if let Some(h) = e.entete.clone() {
            let c = cellules(l, e.delim);
            let plein = |k: &str| h.iter().zip(&c).any(|(x, v)| x == k && !v.0.is_empty());
            if plein("action") || plein("srctarget") {
                return self.regle_csv(&h, c, e.delim);
            }
        }
        if l.starts_with('#') {
            return "#".into();
        }
        if let Some((k, v)) = paire {
            return self.ligne_ini(k, v);
        }
        self.rapport.lignes += 1;
        INCONNUE.into()
    }
    fn entete_sns(&mut self, c: Vec<(String, bool)>, d: char) -> String {
        let l = c.into_iter().enumerate().map(|(i, (v, g))| {
            let connue = v.trim().is_empty() || COLONNES.contains(&format!(" {} ", colonne(&v)));
            (if connue { v } else { format!("colonne_{}", i + 1) }, g)
        }).collect();
        ecrire_cellules(l, d)
    }
    fn regle_csv(&mut self, h: &[String], c: Vec<(String, bool)>, d: char) -> String {
        let l = c.into_iter().enumerate().map(|(i, (v, g))| {
            let k = h.get(i).map_or("", String::as_str);
            (self.valeur(&v, classe_sns(k, false), k), g)
        }).collect();
        ecrire_cellules(l, d)
    }
    fn objet_csv(&mut self, l: &str) -> String {
        let d = separateur(l);
        let mut c = cellules(l, d);
        let genre = c[0].0.to_lowercase();
        let ip = |c: &[(String, bool)], i: usize| c.get(i).and_then(|x: &(String, bool)| ip2n(&x.0));
        // Réseaux et plages d'abord, tant que leurs deux champs sont lisibles.
        let mut faites = vec![];
        if genre == "range" {
            if let (Some(a), Some(b)) = (ip(&c, 2), ip(&c, 3)) {
                let (a, b) = self.plage(a, b);
                faites = vec![(2, a), (3, b)];
            }
        } else if genre == "network" {
            let m = [3, 4].iter().filter_map(|&i| c.get(i)).find(|x| !x.0.is_empty()).map_or("", |x| x.0.as_str());
            if let Some((a, n)) = cidr(&format!("{}/{m}", c.get(2).map_or("", |x| x.0.as_str()))).filter(|_| ip(&c, 2).is_some()) {
                faites = vec![(2, self.ip_de_reseau(a, n))];
            }
        }
        let dernier = c.len() - 1;
        for (i, x) in c.iter_mut().enumerate().skip(1) {
            let v = std::mem::take(&mut x.0);
            let classe = classe_objet(&genre, i);
            // La dernière cellule est un commentaire, sauf si la ligne est coupée avant.
            let prevue = match classe {
                Nom(_) | Liste(_) => true,
                Clos(s) | ClosOuNom(s) => accepte(s, &v),
                Adresse => ip2n(&v).is_some() || v.parse::<Ipv6Addr>().is_ok() || lire_mac(&v).is_some(),
                _ => false,
            };
            x.0 = match faites.iter().find(|f| f.0 == i) {
                Some(f) => f.1.clone(),
                None if i == dernier && i > 1 && !prevue => self.valeur(&v, Commentaire, ""),
                None => self.valeur(&v, classe, ""),
            };
        }
        ecrire_cellules(c, d)
    }
    fn cle_sns(&mut self, k: &str, classe: Classe) -> String {
        if classe == Inconnu { self.etiquette(k, CLE) } else { k.into() }
    }
    /// Ligne `Cle=valeur` : guillemets et commentaire de fin lus comme `valeur_ini`.
    fn ligne_ini(&mut self, k: &str, v: &str) -> String {
        let bas = k.to_lowercase();
        let v = v.trim();
        let entre = v.strip_prefix('"').and_then(|x| x.split_once('"')).map(|x| x.0);
        let lu = entre.unwrap_or_else(|| {
            let fin = v.char_indices().find(|&(i, c)| c == '#' && (i == 0 || v[..i].ends_with(char::is_whitespace))).map_or(v.len(), |x| x.0);
            v[..fin].trim()
        });
        self.retenir(&bas, lu);
        let classe = classe_sns(&bas, true);
        let cle = self.cle_sns(k, classe);
        let n = self.champ(lu, classe, &bas);
        if entre.is_some() { format!("{cle}=\"{n}\"") } else { format!("{cle}={n}") }
    }
    fn champ(&mut self, v: &str, classe: Classe, k: &str) -> String {
        // Un guillemet resté dans la valeur changerait la lecture de la suite.
        self.valeur(v, classe, k).replace('"', "")
    }
    fn commande(&mut self, s: &str) -> String {
        // Fin des mots de commande : le premier espace suivi de « mot= ».
        let fin = s.char_indices().find(|&(i, c)| c.is_whitespace() && {
            let r = s[i..].trim_start();
            let m = r.find(|c| !est_mot(c)).unwrap_or(r.len());
            m > 0 && r[m..].starts_with('=')
        }).map_or(s.len(), |x| x.0);
        // Les espaces restent : deux espaces de suite empêchent le lecteur de reconnaître la commande.
        let (acces, mut rang) = (sans_prefixe(s, "WEBADMIN ACCESS ADD ").is_some(), 0);
        let mots: String = s[..fin].split_inclusive(char::is_whitespace).map(|x| {
            let m = x.trim_end();
            rang += usize::from(!m.is_empty());
            if m.is_empty() || mot_de_commande(m) {
                x.to_string()
            } else if acces && rang == 4 {
                // Seule commande lue dont l'argument n'a pas de clé : un objet autorisé à administrer.
                self.nom(m.trim_matches('"'), OBJET) + &x[m.len()..]
            } else {
                MASQUE.to_string() + &x[m.len()..]
            }
        }).collect();
        let iface = sans_prefixe(&mots, "NETWORK INTERFACE ").is_some();
        mots + &self.paires(&s[fin..], iface)
    }
    /// Paires `cle=valeur`, lues comme `cles_valeurs`. Entre elles, seuls les espaces et la ponctuation restent.
    fn paires(&mut self, s: &str, iface: bool) -> String {
        let c: Vec<char> = s.chars().collect();
        let (mut o, mut i) = (String::new(), 0);
        while i < c.len() {
            let mut j = i;
            while j < c.len() && est_mot(c[j]) {
                j += 1;
            }
            if !c[i].is_ascii_alphabetic() || c.get(j) != Some(&'=') {
                if c[i].is_whitespace() || (c[i].is_ascii_punctuation() && c[i] != '_') {
                    o.push(c[i]);
                }
                i += 1;
                continue;
            }
            let k: String = c[i..j].iter().collect();
            let d = j + 1;
            let fin = (c.get(d) == Some(&'"')).then(|| c[d + 1..].iter().position(|&x| x == '"')).flatten();
            let (v, n) = match fin {
                Some(p) => (d + 1..d + 1 + p, d + p + 2),
                None => {
                    let e = c[d..].iter().position(|x| x.is_whitespace()).map_or(c.len(), |p| d + p);
                    (d..e, e)
                }
            };
            let (v, bas): (String, String) = (c[v].iter().collect(), k.to_lowercase());
            self.retenir(&bas, &v);
            let classe = classe_sns(&bas, iface);
            let cle = self.cle_sns(&k, classe);
            let x = self.champ(&v, classe, &bas);
            o.push_str(&if fin.is_some() { format!("{cle}=\"{x}\"") } else { format!("{cle}={x}") });
            i = n;
        }
        o
    }
}

/* ---------- contrôle final ---------- */

fn adresse_permise(v: &str) -> bool {
    let v4 = |x: &str| ip2n(x).is_some();
    let v6 = |x: &str| x.parse::<Ipv6Addr>().is_ok_and(|a| !publique6(&a));
    let mac = lire_mac(v).is_some_and(|(h, _)| h.starts_with("00005e0053") || h.starts_with("020000") || ["0", "f"].iter().any(|c| h == c.repeat(12)));
    // Les adresses publiques sont cherchées partout, plus loin.
    v4(v.strip_suffix('/').unwrap_or(v)) || v6(v) || mac
        || v.split_once('/').is_some_and(|(a, b)| (v4(a) && cidr(v).is_some()) || (v6(a) && num(b).is_some_and(|l| l <= 128)))
        || v.split_once('-').is_some_and(|(a, b)| v4(a) && v4(b))
        || v.rsplit_once(':').is_some_and(|(a, p)| v4(a) && num(p).is_some_and(|p| p <= 65_535))
}
fn nom_permis(v: &str) -> bool {
    let v = v.strip_prefix('!').unwrap_or(v);
    let suite = ["Firewall_", "Network_", "ssl.", "naf.", "l2t."].iter().find_map(|p| sans_prefixe(v, p)).unwrap_or(v);
    [v, suite].iter().any(|v| v.is_empty() || *v == MASQUE || integre(v) || generique(v) || remplacant(v) || adresse_permise(v))
}
/// Vrai si la valeur est à sa place dans un texte masqué, d'après les listes seulement.
fn permise(v: &str, classe: Classe) -> bool {
    let v = v.trim();
    if v.is_empty() || v == MASQUE {
        return true;
    }
    let tous = |f: &dyn Fn(&str) -> bool| v.split([',', '|', ';']).map(str::trim).all(|x| x.is_empty() || x == MASQUE || f(x));
    match classe {
        Secret => false,
        Commentaire => remplacant(v),
        Nom(_) => nom_permis(v),
        Liste("ports") => tous(&|x| accepte("@ports", x.trim_start_matches('!')) || nom_permis(x)),
        Liste(_) => tous(&nom_permis),
        Adresse => tous(&|x| accepte("dhcp", x) || adresse_permise(x) || remplacant(x)),
        Clos(s) => tous(&|x| accepte(s, x) || adresse_permise(x) || remplacant(x)),
        ClosOuNom(s) => tous(&|x| accepte(s, x) || nom_permis(x)),
        Inconnu => tous(&|x| accepte("", x) || adresse_permise(x) || remplacant(x)),
    }
}
/// Relit la structure d'une conf FortiGate masquée. Rend les lignes où un mot n'est pas dans les listes.
fn relire_fgt(texte: &str) -> Vec<usize> {
    let mut sections: Vec<String> = vec![];
    let bonne = |l: &str, sections: &mut Vec<String>| {
        if l.is_empty() || l.starts_with('#') {
            return l.is_empty() || l == entete_fgt(l);
        }
        let mots = jetons(l);
        let v: Vec<&str> = mots.iter().map(|x| x.0.as_str()).collect();
        let s = sections.last().cloned().unwrap_or_default();
        match v[..] {
            ["next"] => true,
            ["end"] => {
                sections.pop();
                true
            }
            ["config", ref r @ ..] => {
                sections.push(r.join(" "));
                r.iter().all(|m| mot_de_section(m) || remplacant(m))
            }
            ["edit"] => true,
            ["edit", n] => numero(&s, n) || nom_permis(n),
            ["set" | "append" | "select" | "unset"] => true,
            ["set" | "append" | "select" | "unset", k, ref r @ ..] => {
                let c = classe_fgt(&s, k);
                (c != Inconnu || remplacant(k)) && r.iter().all(|x| permise(x, c))
            }
            _ => false,
        }
    };
    texte.split('\n').enumerate().filter(|(_, l)| !bonne(l.trim(), &mut sections)).map(|x| x.0 + 1).collect()
}
/// La même chose pour Stormshield. Une ligne est bonne si une des écritures connues l'explique entièrement.
fn relire_sns(texte: &str) -> Vec<usize> {
    let mut entete: Vec<String> = vec![];
    let cle = |k: &str, v: &str, iface: bool| {
        let c = classe_sns(&k.to_lowercase(), iface);
        (c != Inconnu || remplacant(k)) && permise(v, c)
    };
    // Paires séparées par des espaces ou de la ponctuation, sans aucun mot isolé.
    let paires = |s: &str| {
        let mut r = s;
        while let Some(i) = r.find(est_mot) {
            r = &r[i..];
            let Some((k, v)) = r.split_once('=').filter(|x| x.0.chars().all(est_mot)) else { return false };
            let (v, n) = match v.strip_prefix('"').and_then(|x| x.split_once('"')) {
                Some(x) => x,
                None => v.split_at(v.find(char::is_whitespace).unwrap_or(v.len())),
            };
            if !cle(k, v, false) && !cle(k, v, true) {
                return false;
            }
            r = n;
        }
        r.chars().all(|c| c.is_whitespace() || c.is_ascii_punctuation())
    };
    let commande = |s: &str| {
        let mots = s.split_inclusive(char::is_whitespace).take_while(|m| !m.contains('='));
        let n: usize = mots.clone().map(str::len).sum();
        mots.map(str::trim).all(|m| m.is_empty() || mot_de_commande(m) || m == MASQUE || remplacant(m) || nom_permis(m)) && paires(&s[n..])
    };
    let mut bonne = |l: &str| {
        if l.is_empty() || l == "#" || l == INCONNUE {
            return true;
        }
        if let Some(c) = sans_prefixe(l, "CONFIG").filter(|c| c.starts_with(char::is_whitespace)) {
            return commande(c);
        }
        if let Some(s) = l.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            return section_sns(s) || nom_permis(s);
        }
        let d = separateur(l);
        let c = cellules(l, d);
        if entete_objets(l) {
            return c.iter().all(|x| x.0.is_empty() || remplacant(&x.0) || ENTETE_OBJETS.contains(&format!(" {} ", x.0.trim().trim_start_matches('#').to_ascii_lowercase())));
        }
        if c.iter().any(|x| ["type", "srctarget"].contains(&colonne(&x.0).as_str())) && !l.contains('=') {
            entete = c.iter().map(|x| colonne(&x.0)).collect();
            return entete.iter().all(|x| x.is_empty() || remplacant(x) || COLONNES.contains(&format!(" {x} ")));
        }
        let genre = c[0].0.to_lowercase();
        let objet = ligne_objet(l) && c.iter().enumerate().skip(1).all(|(i, x)| permise(&x.0, classe_objet(&genre, i)) || permise(&x.0, Commentaire));
        let regle = !entete.is_empty() && c.iter().enumerate().all(|(i, x)| permise(&x.0, entete.get(i).map_or(Inconnu, |k| classe_sns(k, false))));
        let ini = l.split_once('=').is_some_and(|(k, v)| k.chars().all(est_mot) && cle(k, v.trim_matches('"'), true));
        // En-tête dont toutes les colonnes étaient inconnues.
        let remplacee = c.iter().all(|x| x.0.is_empty() || remplacant(&x.0));
        remplacee || objet || regle || ini || (l.contains('=') && paires(l))
    };
    texte.split('\n').enumerate().filter(|(_, l)| !bonne(l.trim())).map(|x| x.0 + 1).collect()
}

/// Relit un texte masqué et signale tout ce qui n'aurait pas dû y rester.
/// `fgt` : format, pour vérifier que chaque mot, nombre et réglage gardé figure dans les listes ;
/// `interdits` : secrets et domaines d'origine ; `gardees` : bornes publiques laissées exprès.
pub fn controler(texte: &str, fgt: Option<bool>, interdits: &HashSet<String>, gardees: &HashSet<i64>) -> Vec<Refus> {
    const N: usize = 6;
    let mut index: HashMap<&[u8], Vec<&str>> = HashMap::new();
    for s in interdits.iter().filter(|s| s.len() >= N) {
        index.entry(&s.as_bytes()[..N]).or_default().push(s);
    }
    let mut o: Vec<Refus> = fgt.map_or(vec![], |f| if f { relire_fgt(texte) } else { relire_sns(texte) }).into_iter().take(50).map(|ligne| Refus { ligne, motif: "mot, nombre ou réglage hors des listes".into() }).collect();
    for (k, l) in texte.split('\n').enumerate() {
        if o.len() >= 50 {
            break;
        }
        let mut dire = |motif: String| {
            let r = Refus { ligne: k + 1, motif };
            if !o.contains(&r) {
                o.push(r);
            }
        };
        if l.contains("-----BEGIN") {
            dire("certificat ou clé privée".into());
        }
        if l.split("ENC ").skip(1).any(|r| r.chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')).count() >= 8) {
            dire("valeur chiffrée (ENC)".into());
        }
        for m in l.split(|c: char| !(c.is_ascii_digit() || c == '.')).filter(|m| m.len() > 6) {
            let p: Vec<&str> = m.split('.').collect();
            for n in p.windows(4).filter_map(|w| ip2n(&w.join("."))).filter(|n| publique(*n) && !gardees.contains(n)) {
                dire(format!("adresse publique {}", n2ip(n)));
            }
        }
        for m in l.split(|c: char| !(c.is_ascii_hexdigit() || c == ':' || c == '.')).filter(|m| m.matches(':').count() > 1) {
            let a = m.parse::<Ipv6Addr>().or_else(|_| m.trim_end_matches([':', '.']).parse());
            if a.is_ok_and(|a| publique6(&a)) {
                dire("adresse IPv6 publique".into());
            }
        }
        for m in l.split(|c: char| !(c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | '@'))) {
            let m = m.trim_matches(['.', '-', '_']);
            let interne = ["ssl.", "naf.", "l2t."].iter().any(|p| m.starts_with(p));
            if (est_mail(m) || (est_domaine(m) && !interne)) && !domaine_exemple(m) {
                dire("e-mail ou nom de domaine".into());
            }
        }
        if index.is_empty() {
            continue;
        }
        let b = l.as_bytes();
        for (i, f) in b.windows(N).enumerate() {
            let Some(s) = index.get(f).and_then(|c| c.iter().find(|s| b[i..].starts_with(s.as_bytes()))) else { continue };
            let mot = |x: &u8| x.is_ascii_alphanumeric() || *x == b'_' || *x == b'-';
            let d = i - b[..i].iter().rev().take_while(|x| mot(x)).count();
            let e = i + s.len() + b[i + s.len()..].iter().take_while(|x| mot(x)).count();
            let entier = std::str::from_utf8(&b[d..e]).unwrap_or("");
            // Un secret court ne compte que s'il forme un mot entier.
            if (s.len() >= 8 || e - d == s.len()) && !mot_de_l_outil(entier) {
                dire("secret ou nom de domaine d'origine".into());
            }
        }
    }
    o
}

//! Petit lecteur XML pour les sauvegardes `config.xml`.
//!
//! Éléments, texte, CDATA, commentaires et entités de caractères seulement. Une DTD est refusée, donc
//! aucune entité externe ni en cascade. Un fichier coupé ou mal fermé est refusé en entier : lire la
//! moitié d'une conf en ferait perdre des blocages sans le dire.

#[derive(Debug, Default)]
pub(crate) struct Noeud {
    /// En minuscules.
    pub nom: String,
    pub texte: String,
    /// Attribut `uuid`.
    pub uuid: String,
    /// Attribut `name` des éléments `entry` de PAN-OS.
    pub cle: String,
    pub enfants: Vec<Noeud>,
}
const PROFONDEUR: usize = 64;
const NOEUDS: usize = 3_000_000;
const TAILLE: usize = 200_000_000;

impl Noeud {
    pub fn a(&self, n: &str) -> bool {
        self.enfant(n).is_some()
    }
    pub fn enfant(&self, n: &str) -> Option<&Noeud> {
        self.enfants.iter().find(|e| e.nom == n)
    }
    /// Texte d'un enfant, sans blancs autour ; vide s'il est absent.
    pub fn t(&self, n: &str) -> &str {
        self.enfant(n).map_or("", |e| e.texte.trim())
    }
    /// Nœuds au bout d'un chemin `a/b/c`, à travers tous les éléments de même nom.
    pub fn chemin(&self, c: &str) -> Vec<&Noeud> {
        c.split('/').fold(vec![self], |l, n| l.into_iter().flat_map(|x| x.enfants.iter().filter(move |e| e.nom == n)).collect())
    }
}

/// Entités prévues par XML, et lettres accentuées que PHP écrit par leur nom.
fn entite(n: &str) -> Option<char> {
    if let Some(d) = n.strip_prefix('#') {
        let v = match d.strip_prefix(['x', 'X']) {
            Some(h) => u32::from_str_radix(h, 16).ok()?,
            None => d.parse().ok()?,
        };
        return char::from_u32(v).filter(|c| *c != '\0');
    }
    const L: [(&str, char); 33] = [
        ("amp", '&'), ("lt", '<'), ("gt", '>'), ("quot", '"'), ("apos", '\''), ("nbsp", ' '), ("agrave", 'à'), ("acirc", 'â'), ("auml", 'ä'), ("ccedil", 'ç'),
        ("eacute", 'é'), ("egrave", 'è'), ("ecirc", 'ê'), ("euml", 'ë'), ("icirc", 'î'), ("iuml", 'ï'), ("ocirc", 'ô'), ("ouml", 'ö'), ("ugrave", 'ù'), ("ucirc", 'û'),
        ("uuml", 'ü'), ("Agrave", 'À'), ("Ccedil", 'Ç'), ("Eacute", 'É'), ("Egrave", 'È'), ("Ecirc", 'Ê'), ("ntilde", 'ñ'), ("szlig", 'ß'), ("oelig", 'œ'), ("rsquo", '’'),
        ("euro", '€'), ("deg", '°'), ("ndash", '–'),
    ];
    L.iter().find(|x| x.0 == n).map(|x| x.1)
}
/// Remplace les entités connues. Une entité inconnue reste écrite telle quelle.
fn decoder(s: &str) -> String {
    let (mut o, mut r) = (String::with_capacity(s.len()), s);
    while let Some(i) = r.find('&') {
        o.push_str(&r[..i]);
        r = &r[i..];
        let fin = r.bytes().take(12).position(|b| b == b';');
        match fin.and_then(|f| Some((f, entite(&r[1..f])?))) {
            Some((f, c)) => {
                o.push(c);
                r = &r[f + 1..];
            }
            None => {
                o.push('&');
                r = &r[1..];
            }
        }
    }
    o.push_str(r);
    o
}

/// Valeur de l'attribut `name`, entre guillemets simples ou doubles.
fn attribut_name(corps: &str) -> String {
    let mut r = corps;
    // Attribut par attribut : une valeur qui contient « name= » ne trompe pas la lecture.
    while let Some((avant, apres)) = r.split_once('=') {
        let apres = apres.trim_start();
        let Some(q) = apres.chars().next().filter(|c| matches!(c, '"' | '\'')) else { break };
        let Some((v, suite)) = apres[1..].split_once(q) else { break };
        if avant.split_whitespace().last() == Some("name") {
            return decoder(v);
        }
        r = suite;
    }
    String::new()
}

/// Lit un document entier. `cdata` : décoder aussi les entités placées dans un CDATA, comme les écrit pfSense.
pub(crate) fn lire(texte: &str, cdata: bool) -> Result<Noeud, String> {
    if texte.len() > TAILLE {
        return Err("fichier trop gros".into());
    }
    let mut pile = vec![Noeud::default()];
    let (mut r, mut vus) = (texte.trim_start_matches('\u{feff}'), 0);
    let apres = |r: &str, debut: usize, fin: &str| r[debut..].find(fin).map(|i| debut + i);
    while !r.is_empty() {
        let Some(i) = r.find('<') else {
            if pile.len() > 1 || !r.trim().is_empty() {
                return Err("le fichier est coupé ou contient autre chose que la sauvegarde".into());
            }
            break;
        };
        if i > 0 {
            if pile.len() > 1 {
                let t = decoder(&r[..i]);
                pile.last_mut().unwrap().texte.push_str(&t);
            } else if !r[..i].trim().is_empty() {
                return Err("du texte se trouve hors de la sauvegarde".into());
            }
            r = &r[i..];
        }
        if r.starts_with("<!--") {
            r = &r[apres(r, 4, "-->").ok_or("commentaire jamais fermé")? + 3..];
        } else if r.starts_with("<![CDATA[") {
            let f = apres(r, 9, "]]>").ok_or("bloc CDATA jamais fermé")?;
            if pile.len() < 2 {
                return Err("du texte se trouve hors de la sauvegarde".into());
            }
            let t = if cdata { decoder(&r[9..f]) } else { r[9..f].to_string() };
            pile.last_mut().unwrap().texte.push_str(&t);
            r = &r[f + 3..];
        } else if r.starts_with("<?") {
            r = &r[apres(r, 2, "?>").ok_or("instruction jamais fermée")? + 2..];
        } else if r.starts_with("<!") {
            return Err("une DTD ou une entité y est déclarée, ce qu'une sauvegarde ne fait jamais".into());
        } else if let Some(x) = r.strip_prefix("</") {
            let f = x.find('>').ok_or("balise jamais fermée")?;
            let n = x[..f].trim().to_lowercase();
            if pile.len() < 2 || pile.last().unwrap().nom != n {
                return Err("les balises sont mal fermées".into());
            }
            let e = pile.pop().unwrap();
            pile.last_mut().unwrap().enfants.push(e);
            r = &x[f + 1..];
        } else {
            // Le « > » d'une valeur entre guillemets ne ferme pas la balise.
            let mut g = None;
            let f = r.char_indices().find(|&(_, c)| {
                match g {
                    Some(q) if q == c => g = None,
                    None if c == '"' || c == '\'' => g = Some(c),
                    _ => {}
                }
                c == '>' && g.is_none()
            }).ok_or("balise jamais fermée")?.0;
            let (corps, vide) = match r[1..f].strip_suffix('/') {
                Some(c) => (c, true),
                None => (&r[1..f], false),
            };
            let nom = corps.split(char::is_whitespace).next().unwrap_or("").to_lowercase();
            if nom.is_empty() || !nom.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')) {
                return Err("nom de balise illisible".into());
            }
            if pile.len() == 1 && !pile[0].enfants.is_empty() {
                return Err("plusieurs sauvegardes dans le même texte : les convertir une par une".into());
            }
            vus += 1;
            if vus > NOEUDS || pile.len() > PROFONDEUR {
                return Err("structure trop grande ou trop profonde".into());
            }
            let uuid = corps.split_once("uuid=\"").and_then(|(_, x)| x.split_once('"')).map_or("", |x| x.0).to_string();
            let e = Noeud { nom, uuid, cle: attribut_name(corps), ..Default::default() };
            if vide {
                pile.last_mut().unwrap().enfants.push(e);
            } else {
                pile.push(e);
            }
            r = &r[f + 1..];
        }
    }
    if pile.len() != 1 {
        return Err("le fichier est coupé : des balises restent ouvertes".into());
    }
    pile.pop().and_then(|mut d| d.enfants.pop()).ok_or("aucun contenu".into())
}

//! Petit générateur PDF 1.4, sans dépendance : A4, polices standard Helvetica (WinAnsiEncoding),
//! titres, paragraphes, listes, tableaux, en-tête, pied de page et signets.
//!
//! La sortie ne dépend que du document : la date est donnée par l'appelant.

use std::fmt::Write;

const LARGEUR: f64 = 595.28;
const HAUTEUR: f64 = 841.89;
const MARGE: f64 = 40.0;
const UTILE: f64 = LARGEUR - 2.0 * MARGE;
/// Haut et bas de la zone de texte.
const HAUT: f64 = 794.0;
const BAS: f64 = 52.0;

const ENCRE: &str = "0.12 0.12 0.14";
const GRIS: &str = "0.40 0.42 0.45";
const ACCENT: &str = "0.09 0.22 0.40";
const FOND: &str = "0.91 0.93 0.96";
const TRAIT: &str = "0.78 0.80 0.84";

pub enum Bloc {
    Texte(String),
    /// Paragraphe encadré, pour un avertissement.
    Alerte(String),
    SousTitre(String),
    Liste(Vec<String>),
    /// Colonnes : titre et largeur relative. Une ligne trop courte laisse ses dernières cases vides.
    Tableau { colonnes: Vec<(String, f64)>, lignes: Vec<Vec<String>> },
    /// Cases « Vérifié par » et « Date », à remplir à la main.
    Signature,
}

pub struct Partie {
    pub titre: String,
    /// Signet rangé sous la partie précédente.
    pub sous: bool,
    /// Commence sur une nouvelle page.
    pub saut: bool,
    pub blocs: Vec<Bloc>,
}

pub struct Document {
    pub titre: String,
    pub producteur: String,
    /// Lignes de la page de titre : libellé, valeur.
    pub infos: Vec<(String, String)>,
    pub avertissements: Vec<String>,
    pub parties: Vec<Partie>,
    /// Secondes depuis 1970, UTC.
    pub date: u64,
}

/// (année, mois, jour, heure, minute, seconde) UTC.
fn calendrier(s: u64) -> (u64, u64, u64, u64, u64, u64) {
    // Bornée à l'an 9999 : la date s'écrit sur quatre chiffres.
    let s = s.min(253_402_300_799);
    let (jours, reste) = (s / 86_400, s % 86_400);
    let z = jours + 719_468;
    let ere = z / 146_097;
    let j = z - ere * 146_097;
    let a = (j - j / 1460 + j / 36_524 - j / 146_096) / 365;
    let d = j - (365 * a + a / 4 - a / 100);
    let m = (5 * d + 2) / 153;
    let mois = if m < 10 { m + 3 } else { m - 9 };
    (a + ere * 400 + u64::from(mois <= 2), mois, d - (153 * m + 2) / 5 + 1, reste / 3600, reste / 60 % 60, reste % 60)
}

/// « 01/01/2027 à 14:05 UTC ».
pub fn date_lisible(s: u64) -> String {
    let (a, m, j, h, mn, _) = calendrier(s);
    format!("{j:02}/{m:02}/{a} à {h:02}:{mn:02} UTC")
}

/// Un caractère en WinAnsiEncoding. Absent du jeu : « ? ».
fn octet(c: char) -> u8 {
    const HAUTS: [char; 32] = [
        '€', '\0', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\0', 'Ž', '\0', '\0', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\0', 'ž', 'Ÿ',
    ];
    match c {
        ' '..='~' | '\u{a0}'..='\u{ff}' => c as u32 as u8,
        '\u{202f}' => 0xa0,
        '\0' => b'?',
        c if c.is_control() => b' ',
        c => HAUTS.iter().position(|&x| x == c).map_or(b'?', |k| 0x80 + k as u8),
    }
}

/* Largeurs des métriques publiques AFM d'Adobe, en millièmes du corps : codes 32 à 126, puis 128 à 255. */
const NORMAL: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
    1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
    333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];
const GRAS: [u16; 95] = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611,
    975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556,
    333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
];
const NORMAL_HAUT: [u16; 128] = [
    556, 350, 222, 556, 333, 1000, 556, 556, 333, 1000, 667, 333, 1000, 350, 611, 350, 350, 222, 222, 333, 333, 350, 556, 1000, 333, 1000, 500, 333, 944, 350, 500, 667,
    278, 333, 556, 556, 556, 556, 260, 556, 333, 737, 370, 556, 584, 333, 737, 333, 400, 584, 333, 333, 333, 556, 537, 278, 333, 333, 365, 556, 834, 834, 834, 611,
    667, 667, 667, 667, 667, 667, 1000, 722, 667, 667, 667, 667, 278, 278, 278, 278, 722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667, 667, 611,
    556, 556, 556, 556, 556, 556, 889, 500, 556, 556, 556, 556, 278, 278, 278, 278, 556, 556, 556, 556, 556, 556, 556, 584, 611, 556, 556, 556, 556, 500, 556, 500,
];
const GRAS_HAUT: [u16; 128] = [
    556, 350, 278, 556, 500, 1000, 556, 556, 333, 1000, 667, 333, 1000, 350, 611, 350, 350, 278, 278, 500, 500, 350, 556, 1000, 333, 1000, 556, 333, 944, 350, 500, 667,
    278, 333, 556, 556, 556, 556, 280, 556, 333, 737, 370, 556, 584, 333, 737, 333, 400, 584, 333, 333, 333, 611, 556, 278, 333, 333, 365, 556, 834, 834, 834, 611,
    722, 722, 722, 722, 722, 722, 1000, 722, 667, 667, 667, 667, 278, 278, 278, 278, 722, 722, 778, 778, 778, 778, 778, 584, 778, 722, 722, 722, 722, 667, 667, 611,
    556, 556, 556, 556, 556, 556, 889, 556, 556, 556, 556, 556, 278, 278, 278, 278, 611, 611, 611, 611, 611, 611, 611, 584, 611, 611, 611, 611, 611, 556, 611, 556,
];

fn chasse(o: u8, gras: bool) -> f64 {
    let (bas, haut) = if gras { (&GRAS, &GRAS_HAUT) } else { (&NORMAL, &NORMAL_HAUT) };
    f64::from(match o {
        32..=126 => bas[usize::from(o - 32)],
        128..=255 => haut[usize::from(o - 128)],
        _ => 350,
    })
}
fn mesure(l: &[u8], gras: bool, corps: f64) -> f64 {
    l.iter().map(|&o| chasse(o, gras)).sum::<f64>() * corps / 1000.0
}

/// Découpe en lignes qui tiennent dans `large`. Un mot plus large est coupé.
fn couper(texte: &str, gras: bool, corps: f64, large: f64) -> Vec<Vec<u8>> {
    let max = large * 1000.0 / corps;
    let mut o = vec![];
    for para in texte.split('\n') {
        // La ponctuation double ne passe pas seule à la ligne.
        // Les flèches, absentes du jeu, s'écrivent avec des signes ordinaires.
        let mut p = para.replace('→', "->").replace('↔', "<->");
        for s in [":", ";", "!", "?", "»"] {
            p = p.replace(&format!(" {s}"), &format!("\u{a0}{s}"));
        }
        let p = p.replace("« ", "«\u{a0}");
        let (mut l, mut w): (Vec<u8>, f64) = (vec![], 0.0);
        for mot in p.split([' ', '\t', '\r']).filter(|m| !m.is_empty()) {
            let m: Vec<u8> = mot.chars().map(octet).collect();
            let wm: f64 = m.iter().map(|&x| chasse(x, gras)).sum();
            let espace = if l.is_empty() { 0.0 } else { chasse(b' ', gras) };
            if w + espace + wm <= max {
                if !l.is_empty() {
                    l.push(b' ');
                }
                l.extend(&m);
                w += espace + wm;
                continue;
            }
            if !l.is_empty() {
                o.push(std::mem::take(&mut l));
                w = 0.0;
            }
            for x in m {
                let c = chasse(x, gras);
                if w + c > max && !l.is_empty() {
                    o.push(std::mem::take(&mut l));
                    w = 0.0;
                }
                l.push(x);
                w += c;
            }
        }
        o.push(l);
    }
    o
}

/// Chaîne littérale, toute en ASCII.
fn litterale(l: &[u8]) -> String {
    let mut s = String::from("(");
    for &o in l {
        match o {
            b'(' | b')' | b'\\' => {
                s.push('\\');
                s.push(char::from(o));
            }
            32..=126 => s.push(char::from(o)),
            _ => {
                let _ = write!(s, "\\{o:03o}");
            }
        }
    }
    s.push(')');
    s
}
/// Texte des métadonnées et des signets : UTF-16.
fn unicode(t: &str) -> String {
    let mut s = String::from("<FEFF");
    for u in t.encode_utf16() {
        let _ = write!(s, "{u:04X}");
    }
    s.push('>');
    s
}

struct Signet {
    titre: String,
    sous: bool,
    page: usize,
    y: f64,
}
struct Mise {
    pages: Vec<String>,
    /// Bas de ce qui est déjà posé sur la page.
    y: f64,
    signets: Vec<Signet>,
}
impl Mise {
    fn nouvelle(&mut self) {
        self.pages.push(String::new());
        self.y = HAUT;
    }
    fn page(&mut self) -> &mut String {
        self.pages.last_mut().expect("au moins une page")
    }
    fn libre(&self) -> f64 {
        self.y - BAS
    }
    /// Nouvelle page s'il reste moins de `h`.
    fn besoin(&mut self, h: f64) {
        if self.libre() < h && self.y < HAUT {
            self.nouvelle();
        }
    }
    fn texte(&mut self, x: f64, y: f64, l: &[u8], gras: bool, corps: f64, couleur: &str) {
        if !l.is_empty() {
            let s = litterale(l);
            let _ = writeln!(self.page(), "BT /F{} {corps} Tf {couleur} rg 1 0 0 1 {x:.2} {y:.2} Tm {s} Tj ET", if gras { 2 } else { 1 });
        }
    }
    fn fond(&mut self, x: f64, y: f64, w: f64, h: f64, couleur: &str) {
        let _ = writeln!(self.page(), "{couleur} rg {x:.2} {y:.2} {w:.2} {h:.2} re f");
    }
    fn trait_(&mut self, x1: f64, y1: f64, x2: f64, y2: f64, couleur: &str, epais: f64) {
        let _ = writeln!(self.page(), "{couleur} RG {epais} w {x1:.2} {y1:.2} m {x2:.2} {y2:.2} l S");
    }
    /// Lignes déjà découpées, réparties sur les pages.
    fn lignes(&mut self, l: &[Vec<u8>], x: f64, gras: bool, corps: f64, couleur: &str) {
        let pas = corps * 1.35;
        for ligne in l {
            self.besoin(pas);
            self.y -= pas;
            let y = self.y + corps * 0.28;
            self.texte(x, y, ligne, gras, corps, couleur);
        }
    }
    fn paragraphe(&mut self, t: &str, gras: bool, corps: f64, couleur: &str) {
        self.lignes(&couper(t, gras, corps, UTILE), MARGE, gras, corps, couleur);
        self.y -= 5.0;
    }
    fn alerte(&mut self, t: &str) {
        let l = couper(t, true, 10.0, UTILE - 24.0);
        let pas = 13.5;
        let mut reste = &l[..];
        while !reste.is_empty() {
            self.besoin(pas * reste.len().min(3) as f64 + 14.0);
            let n = (((self.libre() - 14.0) / pas) as usize).clamp(1, reste.len());
            let h = pas * n as f64 + 12.0;
            let y = self.y - h;
            self.fond(MARGE, y, UTILE, h, FOND);
            self.fond(MARGE, y, 3.0, h, ACCENT);
            self.y -= 6.0;
            self.lignes(&reste[..n], MARGE + 14.0, true, 10.0, ENCRE);
            self.y -= 6.0;
            reste = &reste[n..];
        }
        self.y -= 8.0;
    }
    fn liste(&mut self, l: &[String]) {
        for e in l {
            let c = couper(e, false, 9.5, UTILE - 14.0);
            self.besoin(9.5 * 1.35);
            let y = self.y - 9.5 * 1.35 + 9.5 * 0.28;
            self.texte(MARGE + 2.0, y, &[0x95], false, 9.5, ACCENT);
            self.lignes(&c, MARGE + 14.0, false, 9.5, ENCRE);
            self.y -= 2.0;
        }
        self.y -= 4.0;
    }
    fn tableau(&mut self, colonnes: &[(String, f64)], lignes: &[Vec<String>]) {
        const CORPS: f64 = 8.0;
        const PAS: f64 = 10.0;
        const BORD: f64 = 3.0;
        let total: f64 = colonnes.iter().map(|c| c.1).sum();
        if total <= 0.0 {
            return;
        }
        let larges: Vec<f64> = colonnes.iter().map(|c| c.1 * UTILE / total).collect();
        let cellules = |r: &[&str], gras: bool| -> Vec<Vec<Vec<u8>>> { larges.iter().enumerate().map(|(k, w)| couper(r.get(k).copied().unwrap_or(""), gras, CORPS, w - 2.0 * BORD - 1.0)).collect() };
        let hautes = |c: &[Vec<Vec<u8>>]| c.iter().map(Vec::len).max().unwrap_or(1);
        let tete = cellules(&colonnes.iter().map(|c| c.0.as_str()).collect::<Vec<_>>(), true);
        let h_tete = hautes(&tete) as f64 * PAS + 2.0 * BORD;
        // `n` lignes de texte à partir de la ligne `de`.
        let rangee = |m: &mut Mise, c: &[Vec<Vec<u8>>], de: usize, n: usize, gras: bool| {
            let h = n as f64 * PAS + 2.0 * BORD;
            if gras {
                m.fond(MARGE, m.y - h, UTILE, h, FOND);
            }
            let mut x = MARGE;
            for (cellule, w) in c.iter().zip(&larges) {
                for (k, l) in cellule.iter().skip(de).take(n).enumerate() {
                    let y = m.y - BORD - (k as f64 + 1.0) * PAS + CORPS * 0.3;
                    m.texte(x + BORD, y, l, gras, CORPS, if gras { ACCENT } else { ENCRE });
                }
                x += w;
            }
            m.y -= h;
            let y = m.y;
            m.trait_(MARGE, y, MARGE + UTILE, y, TRAIT, 0.4);
        };
        let entete = |m: &mut Mise| rangee(m, &tete, 0, hautes(&tete), true);
        let mut posee = false;
        for l in lignes {
            let c = cellules(&l.iter().map(String::as_str).collect::<Vec<_>>(), false);
            let n = hautes(&c);
            let h = n as f64 * PAS + 2.0 * BORD;
            let entiere = h <= HAUT - BAS - h_tete;
            // Place au moins nécessaire ici : la rangée entière, ou son début si elle dépasse une page.
            let mini = if entiere { h } else { 3.0 * PAS + 2.0 * BORD };
            if !posee {
                self.besoin(h_tete + mini);
                entete(self);
                posee = true;
            } else if self.libre() < mini {
                self.nouvelle();
                entete(self);
            }
            let mut de = 0;
            while de < n {
                let tient = (((self.libre() - 2.0 * BORD) / PAS).max(1.0) as usize).min(n - de);
                rangee(self, &c, de, tient, false);
                de += tient;
                if de < n {
                    self.nouvelle();
                    entete(self);
                }
            }
        }
        if !posee {
            self.besoin(h_tete);
            entete(self);
        }
        self.y -= 10.0;
    }
    fn signature(&mut self) {
        self.besoin(62.0);
        self.y -= 8.0;
        let (y, h) = (self.y - 44.0, 44.0);
        for (x, w, t) in [(MARGE, UTILE * 0.65, "Vérifié par"), (MARGE + UTILE * 0.65, UTILE * 0.35, "Date")] {
            let _ = writeln!(self.page(), "{TRAIT} RG 0.8 w {x:.2} {y:.2} {w:.2} {h:.2} re S");
            self.texte(x + 6.0, y + h - 12.0, &t.chars().map(octet).collect::<Vec<_>>(), true, 8.5, GRIS);
        }
        self.y = y - 10.0;
    }
    fn partie(&mut self, p: &Partie) {
        if p.saut {
            if self.y < HAUT {
                self.nouvelle();
            }
        } else {
            // Un titre ne reste pas seul en bas de page.
            self.besoin(110.0);
        }
        if self.y < HAUT {
            self.y -= 10.0;
        }
        self.signets.push(Signet { titre: p.titre.clone(), sous: p.sous, page: self.pages.len() - 1, y: (self.y + 6.0).min(HAUTEUR) });
        self.lignes(&couper(&p.titre, true, 13.0, UTILE), MARGE, true, 13.0, ACCENT);
        self.y -= 3.0;
        let y = self.y;
        self.trait_(MARGE, y, MARGE + UTILE, y, ACCENT, 0.8);
        self.y -= 8.0;
        for b in &p.blocs {
            match b {
                Bloc::Texte(t) => self.paragraphe(t, false, 9.5, ENCRE),
                Bloc::Alerte(t) => self.alerte(t),
                Bloc::SousTitre(t) => {
                    self.besoin(60.0);
                    self.y -= 4.0;
                    self.paragraphe(t, true, 10.5, ACCENT);
                }
                Bloc::Liste(l) => self.liste(l),
                Bloc::Tableau { colonnes, lignes } => self.tableau(colonnes, lignes),
                Bloc::Signature => self.signature(),
            }
        }
    }
}

/// Texte raccourci pour tenir sur une ligne.
fn une_ligne(t: &str, gras: bool, corps: f64, large: f64) -> Vec<u8> {
    let mut l = couper(&t.replace('\n', " "), gras, corps, large);
    let coupe = l.len() > 1;
    let mut o = l.swap_remove(0);
    if coupe {
        while !o.is_empty() && mesure(&o, gras, corps) + mesure(&[0x85], gras, corps) > large {
            o.pop();
        }
        o.push(0x85);
    }
    o
}

fn composer(d: &Document) -> Mise {
    let mut m = Mise { pages: vec![String::new()], y: HAUT, signets: vec![] };
    m.fond(MARGE, HAUT - 6.0, 60.0, 6.0, ACCENT);
    m.y -= 40.0;
    m.lignes(&couper(&d.titre, true, 22.0, UTILE), MARGE, true, 22.0, ACCENT);
    m.y -= 22.0;
    for (k, v) in &d.infos {
        let l = couper(v, false, 10.5, UTILE - 140.0);
        m.besoin(10.5 * 1.35 + 8.0);
        let y = m.y - 10.5 * 1.35 + 10.5 * 0.28;
        m.texte(MARGE, y, &une_ligne(k, true, 10.5, 130.0), true, 10.5, GRIS);
        m.lignes(&l, MARGE + 140.0, false, 10.5, ENCRE);
        m.y -= 4.0;
        let y = m.y;
        m.trait_(MARGE, y, MARGE + UTILE, y, TRAIT, 0.4);
        m.y -= 4.0;
    }
    m.y -= 22.0;
    for a in &d.avertissements {
        m.alerte(a);
    }
    for p in &d.parties {
        m.partie(p);
    }
    m
}

/// Le fichier PDF. Il n'est fait que de texte : de l'ASCII, sauf le commentaire de la deuxième ligne.
pub fn ecrire(d: &Document) -> Vec<u8> {
    let mut m = composer(d);
    let n = m.pages.len();
    let pied = date_lisible(d.date);
    for (k, flux) in std::mem::take(&mut m.pages).into_iter().enumerate() {
        let mut p = Mise { pages: vec![flux], y: 0.0, signets: vec![] };
        if k > 0 {
            let droite = une_ligne(&d.producteur, false, 8.0, 130.0);
            p.texte(MARGE, 812.0, &une_ligne(&d.titre, false, 8.0, UTILE - 150.0), false, 8.0, GRIS);
            p.texte(MARGE + UTILE - mesure(&droite, false, 8.0), 812.0, &droite, false, 8.0, GRIS);
            p.trait_(MARGE, 805.0, MARGE + UTILE, 805.0, TRAIT, 0.4);
        }
        let num: Vec<u8> = format!("page {} sur {n}", k + 1).chars().map(octet).collect();
        p.trait_(MARGE, 42.0, MARGE + UTILE, 42.0, TRAIT, 0.4);
        p.texte(MARGE, 30.0, &pied.chars().map(octet).collect::<Vec<_>>(), false, 8.0, GRIS);
        p.texte(MARGE + UTILE - mesure(&num, false, 8.0), 30.0, &num, false, 8.0, GRIS);
        m.pages.append(&mut p.pages);
    }

    // Objets : 1 catalogue, 2 pages, 3 et 4 polices, 5 informations, deux par page, puis les signets.
    let racine = 6 + 2 * n;
    let s = &m.signets;
    let mut objets = vec![
        format!("<< /Type /Catalog /Pages 2 0 R /Lang (fr-FR) /ViewerPreferences << /DisplayDocTitle true >>{} >>", if s.is_empty() { String::new() } else { format!(" /Outlines {racine} 0 R /PageMode /UseOutlines") }),
        format!("<< /Type /Pages /Count {n} /Kids [{}] >>", (0..n).map(|k| format!("{} 0 R", 6 + 2 * k)).collect::<Vec<_>>().join(" ")),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".into(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>".into(),
    ];
    let (a, mo, j, h, mn, sec) = calendrier(d.date);
    objets.push(format!("<< /Title {} /Producer {} /CreationDate (D:{a:04}{mo:02}{j:02}{h:02}{mn:02}{sec:02}Z) >>", unicode(&d.titre), unicode(&d.producteur)));
    for (k, flux) in m.pages.iter().enumerate() {
        objets.push(format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {LARGEUR} {HAUTEUR}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {} 0 R >>", 7 + 2 * k));
        objets.push(format!("<< /Length {} >>\nstream\n{flux}\nendstream", flux.len()));
    }
    if !s.is_empty() {
        // Deux niveaux : un signet `sous` se range sous le dernier qui ne l'est pas.
        let mut parents = vec![None; s.len()];
        let mut dernier = None;
        for (i, x) in s.iter().enumerate() {
            if x.sous {
                parents[i] = dernier;
            } else {
                dernier = Some(i);
            }
        }
        let numero = |i: usize| racine + 1 + i;
        let mut fils: Vec<Vec<usize>> = vec![vec![]; s.len()];
        let mut hauts = vec![];
        for (i, p) in parents.iter().enumerate() {
            match p {
                Some(p) => fils[*p].push(i),
                None => hauts.push(i),
            }
        }
        objets.push(format!("<< /Type /Outlines /First {} 0 R /Last {} 0 R /Count {} >>", numero(hauts[0]), numero(*hauts.last().expect("un signet")), s.len()));
        let mut voisins = vec![(None, None); s.len()];
        for l in std::iter::once(&hauts).chain(&fils) {
            for (r, &i) in l.iter().enumerate() {
                voisins[i] = (r.checked_sub(1).map(|r| l[r]), l.get(r + 1).copied());
            }
        }
        for (i, x) in s.iter().enumerate() {
            let mut o = format!("<< /Title {} /Parent {} 0 R /Dest [{} 0 R /XYZ 0 {:.2} 0]", unicode(&x.titre), parents[i].map_or(racine, numero), 6 + 2 * x.page, x.y);
            for (cle, v) in [("Prev", voisins[i].0), ("Next", voisins[i].1)] {
                if let Some(v) = v {
                    let _ = write!(o, " /{cle} {} 0 R", numero(v));
                }
            }
            if let (Some(&a), Some(&b)) = (fils[i].first(), fils[i].last()) {
                let _ = write!(o, " /First {} 0 R /Last {} 0 R /Count {}", numero(a), numero(b), fils[i].len());
            }
            o.push_str(" >>");
            objets.push(o);
        }
    }

    // Les octets accentués du commentaire disent aux logiciels que le fichier n'est pas à traiter en texte.
    let mut o = String::from("%PDF-1.4\n%éèàç\n");
    let mut places = vec![];
    for (k, x) in objets.iter().enumerate() {
        places.push(o.len());
        let _ = write!(o, "{} 0 obj\n{x}\nendobj\n", k + 1);
    }
    let xref = o.len();
    let _ = write!(o, "xref\n0 {}\n0000000000 65535 f \n", objets.len() + 1);
    for p in places {
        let _ = writeln!(o, "{p:010} 00000 n ");
    }
    let _ = write!(o, "trailer\n<< /Size {} /Root 1 0 R /Info 5 0 R >>\nstartxref\n{xref}\n%%EOF\n", objets.len() + 1);
    o.into_bytes()
}

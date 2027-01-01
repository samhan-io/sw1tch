//! Découpage fidèle d'une conf FortiGate : chaque bloc et chaque valeur gardent leur texte d'origine et leur ordre.

use crate::lit_fgt::guillemet_ouvert;
use crate::masque::{ecrire_jeton, jetons};

#[derive(Clone, Debug)]
pub(crate) struct Reglage {
    /// `set`, `unset`, `append`, ou commande de table (`move`, `delete`…).
    pub verbe: String,
    pub cle: String,
    pub vals: Vec<(String, bool)>,
    /// Valeurs telles que lues ; absentes si elles ont changé.
    brut: Option<String>,
}
impl Reglage {
    pub fn neuf(cle: &str, vals: &[&str], guillemets: bool) -> Self {
        Reglage { verbe: "set".into(), cle: cle.into(), vals: vals.iter().map(|v| (v.to_string(), guillemets)).collect(), brut: None }
    }
    /// Change les valeurs, et oublie alors le texte d'origine.
    pub fn changer(&mut self, mut f: impl FnMut(&str) -> Option<String>) {
        for v in &mut self.vals {
            if let Some(n) = f(&v.0).filter(|n| *n != v.0) {
                v.0 = n;
                self.brut = None;
            }
        }
    }
    pub fn remplacer(&mut self, vals: Vec<(String, bool)>) {
        self.vals = vals;
        self.brut = None;
    }
    pub fn a(&self, v: &str) -> bool {
        self.vals.iter().any(|x| x.0 == v)
    }
    /// Valeur telle que le lecteur la voit.
    pub fn texte(&self) -> String {
        self.vals.iter().map(|x| x.0.as_str()).collect::<Vec<_>>().join(" ")
    }
    /// Nom du réglage dans les comparaisons : `options`, ou `unset options`.
    pub fn nom(&self) -> String {
        if self.verbe == "set" { self.cle.clone() } else { format!("{} {}", self.verbe, self.cle) }
    }
}
#[derive(Clone, Debug)]
pub(crate) enum Elt {
    R(Reglage),
    B(Bloc),
}
#[derive(Clone, Debug, Default)]
pub(crate) struct Bloc {
    pub edit: bool,
    pub nom: String,
    brut: Option<String>,
    pub fils: Vec<Elt>,
}
impl Bloc {
    pub fn config(nom: &str, fils: Vec<Elt>) -> Self {
        Bloc { edit: false, nom: nom.into(), brut: None, fils }
    }
    pub fn entree(nom: &str) -> Self {
        Bloc { edit: true, nom: nom.into(), brut: None, fils: vec![] }
    }
    pub fn renommer(&mut self, n: &str) {
        if self.nom != n {
            self.nom = n.into();
            self.brut = None;
        }
    }
    pub fn blocs(&self) -> impl Iterator<Item = &Bloc> {
        self.fils.iter().filter_map(|e| if let Elt::B(b) = e { Some(b) } else { None })
    }
    pub fn blocs_mut(&mut self) -> impl Iterator<Item = &mut Bloc> {
        self.fils.iter_mut().filter_map(|e| if let Elt::B(b) = e { Some(b) } else { None })
    }
    pub fn entrees(&self) -> impl Iterator<Item = &Bloc> {
        self.blocs().filter(|b| b.edit)
    }
    pub fn entrees_mut(&mut self) -> impl Iterator<Item = &mut Bloc> {
        self.blocs_mut().filter(|b| b.edit)
    }
    pub fn reglages(&self) -> impl Iterator<Item = &Reglage> {
        self.fils.iter().filter_map(|e| if let Elt::R(r) = e { Some(r) } else { None })
    }
    pub fn reglages_mut(&mut self) -> impl Iterator<Item = &mut Reglage> {
        self.fils.iter_mut().filter_map(|e| if let Elt::R(r) = e { Some(r) } else { None })
    }
    /// Dernière valeur donnée par « set ».
    pub fn get(&self, k: &str) -> Option<&Reglage> {
        self.fils.iter().rev().find_map(|e| if let Elt::R(r) = e { (r.verbe == "set" && r.cle == k).then_some(r) } else { None })
    }
    pub fn val(&self, k: &str) -> String {
        self.get(k).map_or(String::new(), Reglage::texte)
    }
    pub fn est(&self, k: &str, v: &str) -> bool {
        self.get(k).is_some_and(|r| r.texte() == v)
    }
    /// Ajoute un réglage avant le premier sous-bloc, ou remplace celui du même nom.
    pub fn poser(&mut self, r: Reglage) {
        if let Some(x) = self.reglages_mut().find(|x| x.verbe == "set" && x.cle == r.cle) {
            return *x = r;
        }
        let i = self.fils.iter().position(|e| matches!(e, Elt::B(_))).unwrap_or(self.fils.len());
        self.fils.insert(i, Elt::R(r));
    }
    pub fn oter(&mut self, k: &str) {
        self.fils.retain(|e| !matches!(e, Elt::R(r) if r.cle == k));
    }
    fn ecrire(&self, o: &mut String, marge: usize) {
        let p = " ".repeat(marge * 4);
        let nom = self.brut.clone().unwrap_or_else(|| if self.edit { ecrire_jeton(&self.nom, !self.nom.bytes().all(|b| b.is_ascii_digit())) } else { self.nom.clone() });
        *o += &format!("{p}{} {nom}\n", if self.edit { "edit" } else { "config" });
        for e in &self.fils {
            match e {
                Elt::B(b) => b.ecrire(o, marge + 1),
                Elt::R(r) => {
                    let v = r.brut.clone().unwrap_or_else(|| r.vals.iter().map(|x| ecrire_jeton(&x.0, x.1)).collect::<Vec<_>>().join(" "));
                    *o += &format!("{p}    {} {}{}{v}\n", r.verbe, r.cle, if v.is_empty() { "" } else { " " });
                }
            }
        }
        *o += &format!("{p}{}\n", if self.edit { "next" } else { "end" });
    }
}

/// Sections d'un VDOM, des réglages globaux, ou de toute la conf s'il n'y a pas de VDOM (`nom` vide).
#[derive(Clone, Debug, Default)]
pub(crate) struct Portee {
    pub nom: String,
    pub global: bool,
    pub secs: Vec<Bloc>,
}
#[derive(Clone, Debug, Default)]
pub(crate) struct Conf {
    /// Version annoncée par l'en-tête, et code du modèle.
    pub version: Option<(u32, u32, u32)>,
    pub modele: String,
    pub avec_vdom: bool,
    /// VDOM dans l'ordre où la conf les déclare.
    pub vdoms: Vec<String>,
    pub portees: Vec<Portee>,
    /// Sections globales à écrire après les VDOM.
    pub fin: Vec<Bloc>,
    /// Ce qui rend la lecture incertaine. Seuls des numéros de ligne y figurent, jamais le contenu.
    pub doutes: Vec<String>,
    /// Ce qui interdit de convertir : un guillemet perdu a pu mettre un mot de passe n'importe où.
    pub refus: Option<String>,
    /// Réglages lus hors de toute section, non repris.
    pub perdus: Vec<Reglage>,
    /// Sections au nom impossible, non reprises : VDOM et nom.
    pub impossibles: Vec<(String, String)>,
}

/// « 7.4.4 », « v7.6 » : trois nombres. Un troisième nombre absent vaut 99, la dernière version de la branche.
pub(crate) fn version(v: &str) -> Option<(u32, u32, u32)> {
    let mut l = v.trim().trim_start_matches(['v', 'V']).split('.').map(|x| x.parse::<u32>().ok());
    Some((l.next()??, l.next()??, l.next().flatten().unwrap_or(99)))
}
pub(crate) const MARQUE: &str = "# Syntaxe : FortiOS ";

/// Bien plus que ce qu'écrit un équipement.
pub(crate) const PROFONDEUR: usize = 64;

/// Guillemets d'une ligne, sans ceux qui sont échappés.
fn guillemets(l: &str) -> usize {
    let mut echap = false;
    l.chars().filter(|&c| { let g = c == '"' && !echap; echap = c == '\\' && !echap; g }).count()
}
/// Les deux premiers mots d'une section viennent de FortiOS, et ne mêlent pas majuscules, minuscules et chiffres (« DoS-policy6 » mis à part).
/// La suite peut être un nom : `rule iotd "Produit.V2"`.
fn nom_de_section(n: &str) -> bool {
    let melange = |m: &str| m.contains(|c: char| c.is_ascii_uppercase()) && m.contains(|c: char| c.is_ascii_lowercase()) && m.contains(|c: char| c.is_ascii_digit());
    !n.is_empty() && !n.contains('\n') && n.replace("DoS-policy", "").split(' ').take(2).all(|m| !melange(m) && m.chars().all(|c| c.is_ascii_alphanumeric() || "-_+./".contains(c)))
}

struct Lu {
    bloc: Bloc,
    ligne: usize,
}
impl Conf {
    pub fn lire(texte: &str) -> Conf {
        let mut c = Conf::default();
        let crlf = texte.lines().next().is_some() && texte.split('\n').next().is_some_and(|l| l.ends_with('\r'));
        let lignes: Vec<&str> = texte.split('\n').map(|l| if crlf { l.strip_suffix('\r').unwrap_or(l) } else { l }).collect();
        let mut tetes: Vec<Bloc> = vec![];
        let mut pile: Vec<Lu> = vec![];
        let mut i = 0;
        let mut entetes = 0;
        while i < lignes.len() {
            let n = i + 1;
            let mut ln = lignes[i].trim().to_string();
            i += 1;
            if ln.is_empty() {
                continue;
            }
            if let Some(v) = ln.strip_prefix(MARQUE) {
                c.version = c.version.or_else(|| version(v));
                continue;
            }
            if ln.starts_with('#') {
                if let Some(r) = ln.strip_prefix("#config-version=") {
                    entetes += 1;
                    let mut m = r.split([':', '-']);
                    c.modele = m.next().unwrap_or("").into();
                    c.version = m.next().and_then(version).or(c.version);
                }
                continue;
            }
            if guillemet_ouvert(&ln) {
                let mut ferme = false;
                // La fin de ligne d'une valeur lui appartient : rien n'en est coupé.
                ln = lignes[i - 1].trim_start().to_string();
                let mut commandes = false;
                while i < lignes.len() && !ferme {
                    ln.push('\n');
                    ln.push_str(lignes[i]);
                    ferme = guillemet_ouvert(lignes[i]);
                    // Dans une valeur, un guillemet est toujours échappé : sinon, c'est celui d'un autre réglage.
                    if !ferme && guillemets(lignes[i]) > 0 {
                        break;
                    }
                    let l = lignes[i].trim_start();
                    commandes |= ["set ", "config ", "edit "].iter().any(|p| l.starts_with(p));
                    i += 1;
                }
                ln.truncate(ln.trim_end().len());
                // Un nom tient toujours sur une ligne.
                if !ferme || ln.starts_with("edit") || ln.starts_with("config") {
                    c.refus = Some(format!("ligne {n} : un guillemet s'ouvre et n'est pas refermé. La suite de la conf ne peut pas être lue sans risque, mots de passe compris : rien n'est écrit. Corriger cette ligne, ou repartir d'une sauvegarde de l'équipement."));
                    return c;
                }
                if commandes && !["buffer", "script", "command"].iter().any(|k| ln.strip_prefix("set ").is_some_and(|r| r.starts_with(k))) {
                    c.doutes.push(format!("ligne {n} : valeur sur plusieurs lignes qui contient des commandes, sans doute un guillemet perdu"));
                }
            }
            let (mot, reste) = ln.split_once(char::is_whitespace).map_or((ln.as_str(), ""), |(a, b)| (a, b.trim_start()));
            let dans_edit = pile.last().is_some_and(|p| p.bloc.edit);
            if pile.len() > PROFONDEUR {
                c.refus = Some(format!("ligne {n} : plus de {PROFONDEUR} sections ou entrées ouvertes l'une dans l'autre. Ce n'est pas une conf FortiGate complète : rien n'est écrit."));
                return c;
            }
            match mot {
                "config" | "edit" => {
                    let edit = mot == "edit";
                    if edit && dans_edit {
                        c.doutes.push(format!("ligne {n} : « next » manquant avant cette ligne"));
                        fermer(&mut pile, &mut tetes);
                    }
                    if edit && pile.is_empty() {
                        c.doutes.push(format!("ligne {n} : entrée « edit » hors de toute section, non reprise"));
                        continue;
                    }
                    // Dans une conf à VDOM, un nouveau bloc « vdom » ou « global » ferme ce qui ne l'a pas été.
                    if !edit && ["vdom", "global"].contains(&reste) && !pile.is_empty() && (!lignes[n - 1].starts_with([' ', '\t']) || (pile.len() < 3 && ["vdom", "global"].contains(&pile[0].bloc.nom.as_str()))) {
                        c.doutes.push(format!("ligne {n} : « end » manquant avant cette ligne"));
                        while !pile.is_empty() {
                            fermer(&mut pile, &mut tetes);
                        }
                    }
                    let nom = jetons(reste).iter().map(|x| x.0.as_str()).collect::<Vec<_>>().join(" ");
                    pile.push(Lu { bloc: Bloc { edit, nom, brut: Some(reste.into()), fils: vec![] }, ligne: n });
                }
                "next" if dans_edit => fermer(&mut pile, &mut tetes),
                "end" if !pile.is_empty() => {
                    if dans_edit {
                        fermer(&mut pile, &mut tetes);
                    }
                    fermer(&mut pile, &mut tetes);
                }
                "next" | "end" => c.doutes.push(format!("ligne {n} : « {mot} » en trop")),
                "set" | "append" if pile.is_empty() => {
                    c.doutes.push(format!("ligne {n} : réglage hors de toute section, non repris"));
                    let mut j = jetons(reste).into_iter();
                    c.perdus.push(Reglage { verbe: mot.into(), cle: j.next().map_or(String::new(), |x| x.0), vals: j.collect(), brut: None });
                }
                "set" | "unset" | "append" | "select" | "unselect" | "delete" | "move" | "rename" | "purge" | "clone" if !pile.is_empty() => {
                    let table = !["set", "unset", "append", "select", "unselect"].contains(&mot);
                    if table {
                        c.doutes.push(format!("ligne {n} : commande « {mot} », reprise telle quelle sans être suivie"));
                    }
                    let j = jetons(reste);
                    // La clé est toujours un mot simple.
                    let fin = reste.find(char::is_whitespace).unwrap_or(reste.len());
                    let (cle, brut, vals) = if table { (String::new(), reste, j) } else { (j.first().map_or(String::new(), |x| x.0.clone()), reste[fin..].trim_start(), j.into_iter().skip(1).collect()) };
                    pile.last_mut().unwrap().bloc.fils.push(Elt::R(Reglage { verbe: mot.into(), cle, vals, brut: Some(brut.into()) }));
                }
                _ => c.doutes.push(format!("ligne {n} : non reconnue, non reprise")),
            }
        }
        if let Some(p) = pile.first() {
            c.doutes.push(format!("ligne {} : section jamais refermée, la conf est peut-être tronquée", p.ligne));
        }
        while !pile.is_empty() {
            fermer(&mut pile, &mut tetes);
        }
        if entetes > 1 {
            c.doutes.push("plusieurs sauvegardes complètes dans le même fichier (« #config-version »)".into());
        }
        c.ranger(tetes);
        // Une section au nom impossible n'existe pas sur l'équipement : elle n'est ni écrite ni citée.
        c.impossibles = c.sections().filter(|(_, s)| !nom_de_section(&s.nom)).map(|(v, s)| (v.to_string(), s.nom.clone())).collect();
        if !c.impossibles.is_empty() {
            c.portees.iter_mut().for_each(|p| p.secs.retain(|s| nom_de_section(&s.nom)));
            c.doutes.push(format!("{} section(s) au nom impossible, non reprise(s)", c.impossibles.len()));
        }
        c
    }
    /// Range les sections par VDOM.
    fn ranger(&mut self, tetes: Vec<Bloc>) {
        self.avec_vdom = tetes.iter().any(|b| b.nom == "global" || (b.nom == "vdom" && b.entrees().any(|e| e.blocs().next().is_some())));
        for b in tetes {
            if !self.avec_vdom {
                // « config vdom » seul ne fait que déclarer des noms.
                self.portee("", false).secs.push(b);
            } else if b.nom == "global" {
                let l = b.fils.into_iter().filter_map(|e| if let Elt::B(b) = e { Some(b) } else { None });
                self.portee("global", true).secs.extend(l);
            } else if b.nom == "vdom" {
                for e in b.fils {
                    let Elt::B(e) = e else { continue };
                    if !self.vdoms.contains(&e.nom) {
                        self.vdoms.push(e.nom.clone());
                    }
                    let l: Vec<Bloc> = e.fils.into_iter().filter_map(|x| if let Elt::B(b) = x { Some(b) } else { None }).collect();
                    if !l.is_empty() {
                        self.portee(&e.nom, false).secs.extend(l);
                    }
                }
            } else {
                self.doutes.push("une section hors de « config global » et de « config vdom », rangée dans les réglages globaux".into());
                self.portee("global", true).secs.push(b);
            }
        }
    }
    pub fn portee(&mut self, nom: &str, global: bool) -> &mut Portee {
        let k = self.portees.iter().position(|p| p.nom == nom && p.global == global).unwrap_or_else(|| {
            self.portees.push(Portee { nom: nom.into(), global, secs: vec![] });
            self.portees.len() - 1
        });
        &mut self.portees[k]
    }
    pub fn ecrire(&self, entete: &str) -> String {
        let mut o = entete.to_string();
        let secs = |o: &mut String, l: &[Bloc]| l.iter().for_each(|b| b.ecrire(o, 0));
        if !self.avec_vdom {
            self.portees.iter().for_each(|p| secs(&mut o, &p.secs));
            return o;
        }
        if !self.vdoms.is_empty() {
            o += "config vdom\n";
            self.vdoms.iter().for_each(|v| o += &format!("edit {}\nnext\n", ecrire_jeton(v, false)));
            o += "end\n";
        }
        for p in self.portees.iter().filter(|p| p.global) {
            o += "\nconfig global\n";
            secs(&mut o, &p.secs);
            o += "end\n";
        }
        for p in self.portees.iter().filter(|p| !p.global) {
            o += &format!("\nconfig vdom\nedit {}\n", ecrire_jeton(&p.nom, false));
            secs(&mut o, &p.secs);
            o += "end\n";
        }
        if !self.fin.is_empty() {
            o += "\nconfig global\n";
            secs(&mut o, &self.fin);
            o += "end\n";
        }
        o
    }
    /// Toutes les sections, avec le nom de leur VDOM.
    pub fn sections(&self) -> impl Iterator<Item = (&str, &Bloc)> {
        self.portees.iter().flat_map(|p| p.secs.iter().map(move |b| (p.nom.as_str(), b)))
    }
    pub fn sections_mut(&mut self) -> impl Iterator<Item = (String, &mut Bloc)> {
        self.portees.iter_mut().flat_map(|p| { let n = p.nom.clone(); p.secs.iter_mut().map(move |b| (n.clone(), b)) })
    }
    pub fn nommees<'a>(&'a self, nom: &'a str) -> impl Iterator<Item = (&'a str, &'a Bloc)> {
        self.sections().filter(move |x| x.1.nom == nom)
    }
}
fn fermer(pile: &mut Vec<Lu>, tetes: &mut Vec<Bloc>) {
    let Some(b) = pile.pop() else { return };
    match pile.last_mut() {
        Some(p) => p.bloc.fils.push(Elt::B(b.bloc)),
        None => tetes.push(b.bloc),
    }
}

/// Endroit de la conf : VDOM, chemin des sections (`system sdwan/members`), et chemin complet avec les entrées.
#[derive(Clone, Debug, Default)]
pub(crate) struct Lieu {
    pub vdom: String,
    pub sec: String,
    pub chemin: String,
}
impl Lieu {
    pub fn racine(vdom: &str) -> Self {
        Lieu { vdom: vdom.into(), ..Default::default() }
    }
    pub fn dans(&self, b: &Bloc) -> Lieu {
        let sep = |s: &str, c: char| if s.is_empty() { String::new() } else { format!("{s}{c}") };
        Lieu { vdom: self.vdom.clone(), sec: if b.edit { self.sec.clone() } else { sep(&self.sec, '/') + &b.nom }, chemin: sep(&self.chemin, '|') + &b.nom }
    }
    /// Première entrée du chemin : règle, objet, interface.
    pub fn entree(&self) -> &str {
        self.chemin.split('|').nth(1).unwrap_or("")
    }
}
/// Visite chaque bloc puis ses réglages.
pub(crate) fn visiter<'a>(b: &'a Bloc, haut: &Lieu, f: &mut impl FnMut(&Lieu, &'a Bloc)) {
    let l = haut.dans(b);
    f(&l, b);
    b.blocs().for_each(|x| visiter(x, &l, f));
}
pub(crate) fn visiter_mut(b: &mut Bloc, haut: &Lieu, f: &mut impl FnMut(&Lieu, &mut Bloc)) {
    let l = haut.dans(b);
    f(&l, b);
    b.blocs_mut().for_each(|x| visiter_mut(x, &l, f));
}

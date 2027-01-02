//! Modèle de la partie IPv6 d'une conf : des objets et des règles à part, à côté de ceux d'IPv4.

use super::outils::*;
use crate::modele::{manuel, sans_effet, Groupe, Regle, Svc, Trace};
use crate::outils::Carte;

/// Le pare-feu lu laisse-t-il passer IPv6 ?
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Etat6 {
    Actif,
    Inactif,
    /// La conf ne permet pas de le dire.
    #[default]
    Doute,
}
#[derive(Clone, Debug, PartialEq)]
pub enum Genre6 {
    Ip(u128, u128),
    Fqdn(String),
    /// Objet non convertible, avec la raison.
    Bad(String),
}
#[derive(Clone, Debug)]
pub struct Addr6 {
    pub name: String,
    pub genre: Genre6,
    pub comment: String,
    /// Adresse du pare-feu lui-même.
    pub fw: bool,
}
impl Addr6 {
    pub fn new(name: &str, genre: Genre6, comment: &str) -> Self {
        Addr6 { name: name.into(), genre, comment: comment.into(), fw: false }
    }
    pub fn bad(&self) -> bool {
        matches!(self.genre, Genre6::Bad(_))
    }
}
/// Adresses IPv6 d'une interface. Le reste (côté, type, nom cible) est dans `Ir::ifaces`, sous le même nom.
#[derive(Clone, Debug, Default)]
pub struct Iface6 {
    pub adresses: Vec<(u128, u8)>,
    /// Adresse reçue et non écrite dans la conf : « DHCPv6 », « SLAAC », « préfixe délégué »…
    pub auto: Option<String>,
    /// Réglages lus mais non repris, à signaler.
    pub notes: Vec<String>,
}
#[derive(Clone, Debug)]
pub struct Route6 {
    pub on: bool,
    pub net: u128,
    pub len: u8,
    pub gw: Option<u128>,
    /// Interface de sortie. Vide : celle qui joint la passerelle.
    pub ifc: String,
    pub blackhole: bool,
    pub distance: i64,
    pub comment: String,
}
/// Règle de filtrage pour IPv6 seulement.
#[derive(Clone, Debug)]
pub struct Regle6 {
    /// Identifiant, nom, action, services, interfaces, drapeaux. `base.src` et `base.dst` restent vides :
    /// un `Regle` égaré dans le code IPv4 ne doit rien ouvrir.
    pub base: Regle,
    pub src: Vec<String>,
    pub dst: Vec<String>,
    pub src_neg: bool,
    pub dst_neg: bool,
}
impl Regle6 {
    /// Seule façon de construire une règle : les adresses de `base` sont effacées.
    pub fn new(base: Regle, src: (Vec<String>, bool), dst: (Vec<String>, bool)) -> Self {
        let base = Regle { src: vec![], dst: vec![], src_neg: false, dst_neg: false, ..base };
        Regle6 { base, src: src.0, src_neg: src.1, dst: dst.0, dst_neg: dst.1 }
    }
    /// Identifiant affiché, différent de celui de la partie IPv4 : « 12 (IPv6) ». « 12 (policy6) » le dit déjà.
    pub fn id(&self) -> String {
        if self.base.id.contains("(policy6)") { self.base.id.clone() } else { format!("{} (IPv6)", self.base.id) }
    }
    /// Flux visé, comme `Trace::flux`.
    pub fn flux(&self) -> String {
        Trace::flux(&Regle { src: self.src.clone(), dst: self.dst.clone(), src_neg: self.src_neg, dst_neg: self.dst_neg, ..self.base.clone() })
    }
    /// Ligne du rapport. `vers` : où la règle est écrite. L'écriture pose ses remarques dans `base.flags` avant.
    pub fn trace(&self, vers: impl Into<String>) -> Trace {
        let b = &self.base;
        let effet = if b.vide { sans_effet(b.pass) } else if b.effet.is_empty() { "À compléter" } else { b.effet };
        Trace { de: self.id(), nom: b.name.clone(), on: b.on, vers: vers.into(), flags: b.flags.clone(), off: manuel(&b.flags), pass: b.pass, effet, flux: self.flux() }
    }
}
/// Partie IPv6 d'une conf. Absente de `Ir` quand il n'y a rien à convertir.
#[derive(Clone, Debug, Default)]
pub struct Ir6 {
    pub etat: Etat6,
    /// Ce qui permet de dire l'état, pour le rapport.
    pub pourquoi: String,
    pub addr: Carte<Addr6>,
    pub agrp: Carte<Groupe>,
    /// Services propres à IPv6 (protocole 58). Les autres sont dans `Ir::svc`.
    pub svc: Carte<Svc>,
    pub sgrp: Carte<Groupe>,
    pub ifaces: Carte<Iface6>,
    pub routes: Vec<Route6>,
    pub rules: Vec<Regle6>,
    /// Règles de filtrage de la conf lue, toutes familles, pour le contrôle par rang.
    pub lues: usize,
    /// La version visée ne reçoit rien en IPv6 : un port qui n'a que de l'IPv6 n'est pas écrit.
    pub sans_ecriture: bool,
}
/// Source ou destination, objets résolus.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Cote6 {
    pub all: bool,
    /// Un élément est absent ou illisible : `iv` est incomplet.
    pub missing: bool,
    /// Éléments sans adresse connue : `fqdn:nom`, `internet`. Précédés de « ! » s'ils sont niés.
    pub noms: Vec<String>,
    pub iv: Vec<Iv6>,
}

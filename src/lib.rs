//! Convertisseur de confs : pare-feu Stormshield SNS <-> FortiGate, load balancers HAProxy, nginx et Apache -> F5 LTM et FortiADC (`adc`), VPN SSL FortiGate -> F5 APM (`apm`).
//!
//! Chaque conf est lue vers un modèle commun, puis écrite dans l'autre syntaxe.
//! Le modèle raisonne AVANT NAT, comme Stormshield : une règle qui publie un serveur
//! vise l'adresse publique, et la translation est décrite à part dans `Ir::nats`.
//!
//! Principe : ne jamais élargir un accès en silence. Une règle qui ne peut pas être
//! traduite fidèlement reste ACTIVE, avec « any » à la place de ce qui manque, et elle est
//! signalée (sévérité `manual`). Voir `Ir::completer` pour les cas où « any » est exclu.

pub mod acces;
pub(crate) mod acces_cible;
pub mod adc;
pub mod apm;
pub mod audit;
pub mod cible;
pub mod compare;
pub mod controle;
pub mod convertir;
pub mod ecrit_fgt;
pub mod ecrit_ifs;
pub mod ecrit_sns;
pub mod exemples;
pub mod fgt_fgt;
pub mod fortios;
pub mod json;
pub(crate) mod juge_panos;
mod juge_vip;
pub mod lit_fgt;
pub mod lit_panos;
mod lit_panos_vpn;
pub mod lit_pf;
pub mod lit_sns;
pub mod masque;
pub(crate) mod masque_listes;
pub mod modele;
pub mod modeles;
pub mod outils;
pub mod pdf;
pub mod rapport_pdf;
pub mod reseau;
pub mod retouche;
pub(crate) mod retouche_flux;
pub mod routage;
pub mod routage_bird;
pub mod routage_fgt;
pub mod sdwan;
pub mod serveur;
pub(crate) mod six;
pub mod utilisateurs;
pub mod vdom;
pub mod verif;
pub mod vpn;
pub(crate) mod xml;

pub use convertir::{completer, convertir, detecter, Options, Resultat};
pub use modele::{LigneIface, Marque};

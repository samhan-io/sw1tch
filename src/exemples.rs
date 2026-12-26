//! Confs fictives (adresses de documentation) pour la démonstration et les tests.

use crate::modele::LigneIface;

pub const STORMSHIELD: &str = include_str!("../exemples/stormshield.txt");
pub const FORTIGATE: &str = include_str!("../exemples/fortigate.txt");

fn table(l: &[(&str, &str, &str, bool)]) -> Vec<LigneIface> {
    l.iter().map(|x| LigneIface { src: x.0.into(), dst: x.1.into(), ip: x.2.into(), wan: x.3 }).collect()
}
pub fn ifaces(fgt: bool) -> Vec<LigneIface> {
    if fgt {
        table(IFS_FGT)
    } else {
        table(&[("out", "wan1", "203.0.113.2/29", true), ("in", "internal", "10.10.0.1/16", false), ("dmz", "dmz", "172.16.10.1/24", false)])
    }
}
const IFS_FGT: &[(&str, &str, &str, bool)] = &[("wan1", "out", "203.0.113.2/29", true), ("internal", "in", "10.10.0.1/16", false), ("dmz", "dmz", "172.16.10.1/24", false)];

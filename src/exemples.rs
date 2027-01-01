//! Confs fictives (adresses de documentation) pour la démonstration et les tests.

use crate::modele::LigneIface;

pub const STORMSHIELD: &str = include_str!("../exemples/stormshield.txt");
pub const FORTIGATE: &str = include_str!("../exemples/fortigate.txt");
pub const PFSENSE: &str = include_str!("../exemples/pfsense.xml");
pub const OPNSENSE: &str = include_str!("../exemples/opnsense.xml");
pub const PANOS: &str = include_str!("../exemples/palo-alto.xml");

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
/// Interfaces des exemples pfSense et OPNsense ; adresses et côtés viennent du fichier.
pub fn ifaces_pf(opnsense: bool) -> Vec<LigneIface> {
    let mut l = table(&[("WAN", "wan1", "203.0.113.2/29", true), ("LAN", "internal", "10.10.0.1/16", false)]);
    // Sur l'exemple pfSense, la DMZ est un VLAN porté par igb2.
    l.extend(if opnsense { table(&[("DMZ", "dmz", "172.16.10.1/24", false)]) } else { table(&[("igb2", "dmz", "", false), ("DMZ", "vlan20", "172.16.10.1/24", false)]) });
    l
}
/// Interfaces de l'exemple Palo Alto.
pub fn ifaces_panos() -> Vec<LigneIface> {
    table(&[("ethernet1/1", "wan1", "203.0.113.2/29", true), ("ethernet1/2", "internal", "10.10.0.1/16", false), ("ethernet1/3", "dmz", "", false), ("ethernet1/3.20", "vlan20", "172.16.10.1/24", false)])
}
const IFS_FGT: &[(&str, &str, &str, bool)] = &[("wan1", "out", "203.0.113.2/29", true), ("internal", "in", "10.10.0.1/16", false), ("dmz", "dmz", "172.16.10.1/24", false)];

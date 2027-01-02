//! Adresses IPv6 et intervalles, sur 128 bits.

use std::net::Ipv6Addr;

/// Intervalle d'adresses, bornes comprises.
pub type Iv6 = (u128, u128);
pub const MAX6: u128 = u128::MAX;

/// Une adresse IPv4 écrite en IPv6 (`::ffff:0:0/96`).
fn v4_cachee(n: u128) -> bool {
    n >> 32 == 0xffff
}
fn brute(s: &str) -> Option<u128> {
    // Avec un point, c'est une adresse IPv4 dans une adresse IPv6 : laquelle des deux familles serait filtrée ?
    if s.contains('.') { None } else { s.parse::<Ipv6Addr>().ok().map(u128::from) }
}
/// Adresse seule. Refusées : une zone (`fe80::1%port1`), et une adresse IPv4 écrite en IPv6, sous toutes ses formes.
pub fn ip6(s: &str) -> Option<u128> {
    brute(s.trim()).filter(|&n| !v4_cachee(n))
}
/// Forme courte, toujours relue par `ip6` ou `cidr6`.
pub fn texte6(n: u128) -> String {
    if v4_cachee(n) { format!("::ffff:{:x}:{:x}", (n >> 16) & 0xffff, n & 0xffff) } else { Ipv6Addr::from(n).to_string() }
}
/// `2001:db8::1` ou `2001:db8::1/64`, de 0 à 128. L'adresse est rendue telle quelle : `reseau6` donne le réseau.
pub fn cidr6(s: &str) -> Option<(u128, u8)> {
    let (a, l) = s.trim().split_once('/').unwrap_or((s.trim(), "128"));
    if !crate::outils::chiffres(l) || l.len() > 3 {
        return None;
    }
    let (n, l) = (brute(a)?, l.parse::<u8>().ok().filter(|&l| l <= 128)?);
    // `::ffff:0:0/96` en entier se lit : des listes de réseaux à bloquer le citent.
    (!v4_cachee(n) || l <= 96).then_some((n, l))
}
/// Réseau de longueur `l` qui contient `n`.
pub fn reseau6(n: u128, l: u8) -> Iv6 {
    // Un décalage de 128 déborde.
    let hote = MAX6.checked_shr(u32::from(l)).unwrap_or(0);
    (n & !hote, n | hote)
}
/// Longueur du réseau. `None` si l'intervalle n'en est pas un.
pub fn longueur6((a, b): Iv6) -> Option<u8> {
    let hote = b.checked_sub(a)?;
    (hote & hote.wrapping_add(1) == 0 && a & hote == 0).then(|| hote.leading_zeros() as u8)
}
/// Intervalles triés, sans recouvrement ni contact.
pub fn merge6(v: &[Iv6]) -> Vec<Iv6> {
    let mut s: Vec<Iv6> = v.iter().copied().filter(|x| x.0 <= x.1).collect();
    s.sort_unstable();
    let mut o: Vec<Iv6> = vec![];
    for (a, b) in s {
        match o.last_mut() {
            // Après la dernière adresse, il n'y a rien : tout ce qui suit la touche.
            Some(d) if d.1.checked_add(1).is_none_or(|x| a <= x) => d.1 = d.1.max(b),
            _ => o.push((a, b)),
        }
    }
    o
}
/// Tout ce qui n'est pas dans ces intervalles.
pub fn invert6(v: &[Iv6]) -> Vec<Iv6> {
    let (mut o, mut debut) = (vec![], Some(0));
    for (a, b) in merge6(v) {
        if let Some(c) = debut.filter(|&c| a > c) {
            o.push((c, a - 1));
        }
        debut = b.checked_add(1);
    }
    o.extend(debut.map(|c| (c, MAX6)));
    o
}

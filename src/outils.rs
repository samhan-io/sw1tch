//! Adresses, intervalles et textes.

use std::collections::HashMap;

pub const MAX: i64 = 4_294_967_295;
pub type Iv = (i64, i64);

/// Dictionnaire qui garde l'ordre d'insertion : l'ordre des objets et des règles compte.
#[derive(Clone, Debug)]
pub struct Carte<V> {
    idx: HashMap<String, usize>,
    items: Vec<(String, V)>,
}
impl<V> Default for Carte<V> {
    fn default() -> Self {
        Carte { idx: HashMap::new(), items: Vec::new() }
    }
}
impl<V> Carte<V> {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn set(&mut self, k: &str, v: V) {
        match self.idx.get(k) {
            Some(&i) => self.items[i].1 = v,
            None => {
                self.idx.insert(k.to_string(), self.items.len());
                self.items.push((k.to_string(), v));
            }
        }
    }
    pub fn get(&self, k: &str) -> Option<&V> {
        self.idx.get(k).map(|&i| &self.items[i].1)
    }
    pub fn get_mut(&mut self, k: &str) -> Option<&mut V> {
        self.idx.get(k).map(|&i| &mut self.items[i].1)
    }
    pub fn has(&self, k: &str) -> bool {
        self.idx.contains_key(k)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&String, &V)> {
        self.items.iter().map(|(k, v)| (k, v))
    }
    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.items.iter().map(|(k, _)| k)
    }
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.items.iter().map(|(_, v)| v)
    }
    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.items.iter_mut().map(|(_, v)| v)
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// Ensemble ordonné.
#[derive(Clone, Debug, Default)]
pub struct Ens(Carte<()>);
impl Ens {
    pub fn new() -> Self {
        Self::default()
    }
    /// Vrai si l'élément est nouveau.
    pub fn add(&mut self, k: &str) -> bool {
        let neuf = !self.0.has(k);
        if neuf {
            self.0.set(k, ());
        }
        neuf
    }
    pub fn has(&self, k: &str) -> bool {
        self.0.has(k)
    }
    pub fn iter(&self) -> impl Iterator<Item = &String> {
        self.0.keys()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

pub fn chiffres(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}
/// Entier positif ; `None` si le texte n'est pas un nombre raisonnable.
pub fn num(s: &str) -> Option<i64> {
    let s = s.trim();
    if chiffres(s) && s.len() <= 12 { s.parse().ok() } else { None }
}

pub fn ip2n(s: &str) -> Option<i64> {
    let mut n = 0;
    let mut k = 0;
    for p in s.trim().split('.') {
        if !chiffres(p) || p.len() > 3 {
            return None;
        }
        let v: i64 = p.parse().ok()?;
        if v > 255 {
            return None;
        }
        n = n * 256 + v;
        k += 1;
    }
    (k == 4).then_some(n)
}
pub fn n2ip(n: i64) -> String {
    format!("{}.{}.{}.{}", (n >> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255)
}
pub fn taille(len: i64) -> i64 {
    1i64 << (32 - len)
}
pub fn len2mask(l: i64) -> i64 {
    if l <= 0 { 0 } else { MAX - (taille(l) - 1) }
}
pub fn mask2len(m: &str) -> Option<i64> {
    let n = ip2n(m)?;
    (0..=32).find(|&l| len2mask(l) == n)
}
pub fn net_start(n: i64, l: i64) -> i64 {
    n / taille(l) * taille(l)
}
/// `10.0.0.1`, `10.0.0.1/24` ou `10.0.0.1 255.255.255.0`.
pub fn cidr(s: &str) -> Option<(i64, i64)> {
    let s = s.trim();
    let sep = |c| c == '/' || c == ' ';
    let (a, b) = match s.find(sep) {
        None => (s, None),
        Some(i) => (&s[..i], Some(s[i..].trim_start_matches(sep))),
    };
    let ip = ip2n(a)?;
    let l = match b {
        None => 32,
        Some(m) if m.contains('.') => mask2len(m)?,
        Some(m) => num(m)?,
    };
    (l <= 32).then_some((ip, l))
}
pub fn span_len(a: i64, b: i64) -> Option<i64> {
    let t = b - a + 1;
    if t <= 0 || t & (t - 1) != 0 {
        return None;
    }
    let l = 32 - t.trailing_zeros() as i64;
    (l >= 0 && net_start(a, l) == a).then_some(l)
}

pub fn merge(iv: &[Iv]) -> Vec<Iv> {
    let mut s = iv.to_vec();
    s.sort_by_key(|x| x.0);
    let mut o: Vec<Iv> = Vec::new();
    for (a, b) in s {
        match o.last_mut() {
            Some(l) if a <= l.1 + 1 => l.1 = l.1.max(b),
            _ => o.push((a, b)),
        }
    }
    o
}
pub fn invert(iv: &[Iv]) -> Vec<Iv> {
    let mut c = 0;
    let mut o = Vec::new();
    for (a, b) in merge(iv) {
        if a > c {
            o.push((c, a - 1));
        }
        c = b + 1;
    }
    if c <= MAX {
        o.push((c, MAX));
    }
    o
}

pub fn uniq<I: IntoIterator<Item = String>>(l: I) -> Vec<String> {
    let mut e = Ens::new();
    for x in l {
        e.add(&x);
    }
    e.iter().cloned().collect()
}
pub fn tronque(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}
/// Remplace chaque suite de caractères refusés par un seul `par`.
pub fn remplace_suites(s: &str, refuse: impl Fn(char) -> bool, par: char) -> String {
    let mut o = String::with_capacity(s.len());
    let mut dans = false;
    for c in s.chars() {
        if refuse(c) {
            if !dans {
                o.push(par);
            }
            dans = true;
        } else {
            o.push(c);
            dans = false;
        }
    }
    o
}
pub fn clean(s: &str) -> String {
    remplace_suites(s, |c| matches!(c, '"' | '\r' | '\n' | '\\'), ' ').trim().to_string()
}
pub fn premiers(l: &[String], n: usize) -> String {
    l.iter().take(n).cloned().collect::<Vec<_>>().join(", ")
}
pub fn est_mot(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}
/// Préfixe sans tenir compte de la casse ASCII.
pub fn sans_prefixe<'a>(s: &'a str, p: &str) -> Option<&'a str> {
    let t = s.get(..p.len())?;
    t.eq_ignore_ascii_case(p).then(|| &s[p.len()..])
}
pub fn a_prefixe(s: &str, l: &[&str]) -> bool {
    l.iter().any(|p| sans_prefixe(s, p).is_some())
}
/// Interface de tunnel ou de modem chez Stormshield : ce qu'il y a derrière n'est pas un réseau interne raccordé.
pub fn tunnel_sns(n: &str) -> bool {
    a_prefixe(n, &["ipsec", "sslvpn", "gretun", "gretap", "dialup", "usbethernet"])
}
/// Objets propres à Stormshield : `Firewall_x`, `Network_x`.
pub fn implicite(n: &str) -> bool {
    n.starts_with("Firewall_") || n.starts_with("Network_")
}

/// Lettre latine sans accent ; `None` pour un signe combinant à supprimer.
pub fn sans_accent(c: char) -> Option<char> {
    const T: [(&str, char); 46] = [
        ("ÀÁÂÃÄÅĀĂĄ", 'A'), ("ÇĆĈĊČ", 'C'), ("Ď", 'D'), ("ÈÉÊËĒĔĖĘĚ", 'E'), ("ĜĞĠĢ", 'G'), ("Ĥ", 'H'), ("ÌÍÎÏĨĪĬĮİ", 'I'),
        ("Ĵ", 'J'), ("Ķ", 'K'), ("ĹĻĽ", 'L'), ("ÑŃŅŇ", 'N'), ("ÒÓÔÕÖŌŎŐ", 'O'), ("ŔŖŘ", 'R'), ("ŚŜŞŠȘ", 'S'), ("ŢŤȚ", 'T'),
        ("ÙÚÛÜŨŪŬŮŰŲ", 'U'), ("Ŵ", 'W'), ("ÝŶŸ", 'Y'), ("ŹŻŽ", 'Z'),
        ("àáâãäåāăą", 'a'), ("çćĉċč", 'c'), ("ď", 'd'), ("èéêëēĕėęě", 'e'), ("ĝğġģ", 'g'), ("ĥ", 'h'), ("ìíîïĩīĭį", 'i'),
        ("ĵ", 'j'), ("ķ", 'k'), ("ĺļľ", 'l'), ("ñńņň", 'n'), ("òóôõöōŏő", 'o'), ("ŕŗř", 'r'), ("śŝşšș", 's'), ("ţťț", 't'),
        ("ùúûüũūŭůűų", 'u'), ("ŵ", 'w'), ("ýŷÿ", 'y'), ("źżž", 'z'),
        ("ƠỌỎỐỒỔỖỘỚỜỞỠỢ", 'O'), ("ơọỏốồổỗộớờởỡợ", 'o'), ("ẠẢẤẦẨẪẬẮẰẲẴẶ", 'A'), ("ạảấầẩẫậắằẳẵặ", 'a'), ("ẸẺẼẾỀỂỄỆ", 'E'), ("ẹẻẽếềểễệ", 'e'),
        ("ƯỤỦỨỪỬỮỰ", 'U'), ("ưụủứừửữự", 'u'),
    ];
    if c.is_ascii() {
        return Some(c);
    }
    if ('\u{300}'..='\u{36f}').contains(&c) {
        return None;
    }
    Some(T.iter().find(|(l, _)| l.contains(c)).map_or(c, |x| x.1))
}

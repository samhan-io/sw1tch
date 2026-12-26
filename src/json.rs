//! JSON minimal, pour les échanges avec l'interface.

use std::fmt::Write;

#[derive(Clone, Debug)]
pub enum J {
    Nul,
    B(bool),
    N(f64),
    T(String),
    L(Vec<J>),
    O(Vec<(&'static str, J)>),
    /// Objet lu, avec des clés quelconques.
    D(Vec<(String, J)>),
}
impl J {
    pub fn get(&self, k: &str) -> &J {
        match self {
            J::D(l) => l.iter().find(|x| x.0 == k).map_or(&J::Nul, |x| &x.1),
            _ => &J::Nul,
        }
    }
    pub fn texte(&self) -> &str {
        if let J::T(s) = self { s } else { "" }
    }
    pub fn vrai(&self) -> bool {
        matches!(self, J::B(true))
    }
    pub fn liste(&self) -> &[J] {
        if let J::L(l) = self { l } else { &[] }
    }
    pub fn ecrire(&self) -> String {
        let mut o = String::new();
        self.vers(&mut o);
        o
    }
    fn vers(&self, o: &mut String) {
        fn txt(o: &mut String, s: &str) {
            o.push('"');
            for c in s.chars() {
                match c {
                    '"' => o.push_str("\\\""),
                    '\\' => o.push_str("\\\\"),
                    '\n' => o.push_str("\\n"),
                    '\r' => o.push_str("\\r"),
                    '\t' => o.push_str("\\t"),
                    c if (c as u32) < 32 => write!(o, "\\u{:04x}", c as u32).unwrap(),
                    c => o.push(c),
                }
            }
            o.push('"');
        }
        fn suite<T>(o: &mut String, b: [char; 2], l: &[T], mut f: impl FnMut(&mut String, &T)) {
            o.push(b[0]);
            for (i, x) in l.iter().enumerate() {
                if i > 0 {
                    o.push(',');
                }
                f(o, x);
            }
            o.push(b[1]);
        }
        match self {
            J::Nul => o.push_str("null"),
            J::B(b) => o.push_str(if *b { "true" } else { "false" }),
            J::N(n) => write!(o, "{n}").unwrap(),
            J::T(s) => txt(o, s),
            J::L(l) => suite(o, ['[', ']'], l, |o, x| x.vers(o)),
            J::O(l) => suite(o, ['{', '}'], l, |o, x| {
                txt(o, x.0);
                o.push(':');
                x.1.vers(o)
            }),
            J::D(l) => suite(o, ['{', '}'], l, |o, x| {
                txt(o, &x.0);
                o.push(':');
                x.1.vers(o)
            }),
        }
    }
    pub fn lire(s: &str) -> Option<J> {
        let mut l = Lecteur { s, i: 0 };
        let v = l.valeur(0)?;
        l.blancs();
        (l.i == s.len()).then_some(v)
    }
}

struct Lecteur<'a> {
    s: &'a str,
    i: usize,
}
impl Lecteur<'_> {
    fn voir(&self) -> Option<u8> {
        self.s.as_bytes().get(self.i).copied()
    }
    fn blancs(&mut self) {
        while self.voir().is_some_and(|b| b.is_ascii_whitespace()) {
            self.i += 1;
        }
    }
    fn prendre(&mut self, b: u8) -> Option<()> {
        self.blancs();
        (self.voir()? == b).then(|| self.i += 1)
    }
    fn mot(&mut self, m: &str, v: J) -> Option<J> {
        self.s[self.i..].starts_with(m).then(|| {
            self.i += m.len();
            v
        })
    }
    fn valeur(&mut self, prof: usize) -> Option<J> {
        if prof > 32 {
            return None;
        }
        self.blancs();
        match self.voir()? {
            b'"' => self.chaine().map(J::T),
            b'n' => self.mot("null", J::Nul),
            b't' => self.mot("true", J::B(true)),
            b'f' => self.mot("false", J::B(false)),
            b'[' => {
                self.i += 1;
                let mut l = vec![];
                if self.prendre(b']').is_some() {
                    return Some(J::L(l));
                }
                loop {
                    l.push(self.valeur(prof + 1)?);
                    if self.prendre(b',').is_none() {
                        self.prendre(b']')?;
                        return Some(J::L(l));
                    }
                }
            }
            b'{' => {
                self.i += 1;
                let mut l = vec![];
                if self.prendre(b'}').is_some() {
                    return Some(J::D(l));
                }
                loop {
                    self.blancs();
                    let k = self.chaine()?;
                    self.prendre(b':')?;
                    l.push((k, self.valeur(prof + 1)?));
                    if self.prendre(b',').is_none() {
                        self.prendre(b'}')?;
                        return Some(J::D(l));
                    }
                }
            }
            _ => {
                let d = self.i;
                while self.voir().is_some_and(|b| b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E')) {
                    self.i += 1;
                }
                self.s[d..self.i].parse().ok().map(J::N)
            }
        }
    }
    fn hexa(&mut self) -> Option<u32> {
        let v = u32::from_str_radix(self.s.get(self.i..self.i + 4)?, 16).ok()?;
        self.i += 4;
        Some(v)
    }
    fn chaine(&mut self) -> Option<String> {
        if self.voir()? != b'"' {
            return None;
        }
        self.i += 1;
        let mut o = String::new();
        loop {
            let d = self.i;
            while !matches!(self.voir()?, b'"' | b'\\') {
                self.i += 1;
            }
            o.push_str(&self.s[d..self.i]);
            self.i += 1;
            if self.s.as_bytes()[self.i - 1] == b'"' {
                return Some(o);
            }
            let e = self.voir()?;
            self.i += 1;
            o.push(match e {
                b'n' => '\n',
                b'r' => '\r',
                b't' => '\t',
                b'b' => '\u{8}',
                b'f' => '\u{c}',
                b'u' => {
                    let mut c = self.hexa()?;
                    if (0xd800..0xdc00).contains(&c) && self.s[self.i..].starts_with("\\u") {
                        self.i += 2;
                        let b = self.hexa()?;
                        c = if (0xdc00..0xe000).contains(&b) { 0x10000 + ((c - 0xd800) << 10) + (b - 0xdc00) } else { 0xfffd };
                    }
                    char::from_u32(c).unwrap_or('\u{fffd}')
                }
                b'"' | b'\\' | b'/' => e as char,
                _ => return None,
            });
        }
    }
}

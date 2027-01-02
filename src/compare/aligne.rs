//! Alignement de deux suites : éléments communs gardés dans l'ordre, pour les règles comme pour les lignes d'un fichier.

use std::collections::HashMap;
use std::fmt::Write;
use std::hash::Hash;

/// Numérote les éléments de deux suites : même contenu, même numéro.
pub fn numeros<T: Hash + Eq>(a: impl Iterator<Item = T>, b: impl Iterator<Item = T>) -> (Vec<u32>, Vec<u32>) {
    let mut m = HashMap::new();
    let mut n = |x: T| {
        let k = m.len() as u32;
        *m.entry(x).or_insert(k)
    };
    (a.map(&mut n).collect(), b.map(&mut n).collect())
}

/// Rangs, dans `l`, d'une plus longue suite croissante.
pub fn croissante(l: &[usize]) -> Vec<usize> {
    let (mut tetes, mut avant): (Vec<usize>, Vec<Option<usize>>) = (vec![], vec![]);
    for (i, v) in l.iter().enumerate() {
        let k = tetes.partition_point(|&t| l[t] < *v);
        avant.push(k.checked_sub(1).map(|k| tetes[k]));
        if k == tetes.len() { tetes.push(i) } else { tetes[k] = i }
    }
    let (mut o, mut i) = (vec![], tetes.last().copied());
    while let Some(k) = i {
        o.push(k);
        i = avant[k];
    }
    o.reverse();
    o
}

/// Au-delà, un bloc sans élément unique n'est plus comparé case par case.
const CASES: usize = 1_000_000;

/// Couples d'éléments égaux, dans l'ordre des deux côtés. Les éléments uniques servent de repères,
/// puis chaque intervalle entre deux repères est repris de la même façon.
pub fn aligner(a: &[u32], b: &[u32]) -> Vec<(usize, usize)> {
    let mut o = vec![];
    let mut pile = vec![(0, a.len(), 0, b.len())];
    while let Some((mut a0, mut a1, mut b0, mut b1)) = pile.pop() {
        while a0 < a1 && b0 < b1 && a[a0] == b[b0] {
            o.push((a0, b0));
            (a0, b0) = (a0 + 1, b0 + 1);
        }
        while a0 < a1 && b0 < b1 && a[a1 - 1] == b[b1 - 1] {
            (a1, b1) = (a1 - 1, b1 - 1);
            o.push((a1, b1));
        }
        if a0 == a1 || b0 == b1 {
            continue;
        }
        // Par numéro : nombre et dernier rang de chaque côté.
        let mut vus: HashMap<u32, [usize; 4]> = HashMap::new();
        for (i, x) in (a0..).zip(&a[a0..a1]) {
            let v = vus.entry(*x).or_default();
            (v[0], v[1]) = (v[0] + 1, i);
        }
        for (j, x) in (b0..).zip(&b[b0..b1]) {
            if let Some(v) = vus.get_mut(x) {
                (v[2], v[3]) = (v[2] + 1, j);
            }
        }
        let mut reperes: Vec<(usize, usize)> = vus.values().filter(|v| v[0] == 1 && v[2] == 1).map(|v| (v[1], v[3])).collect();
        if reperes.is_empty() {
            if (a1 - a0).saturating_mul(b1 - b0) <= CASES {
                commune(&a[a0..a1], &b[b0..b1], |i, j| o.push((a0 + i, b0 + j)));
                continue;
            }
            // Trop grand et sans repère : la n-ième apparition d'un côté répond à la n-ième de l'autre.
            let mut file: HashMap<u32, (usize, Vec<usize>)> = HashMap::new();
            (b0..b1).for_each(|j| file.entry(b[j]).or_default().1.push(j));
            for (i, x) in (a0..).zip(&a[a0..a1]) {
                if let Some((n, j)) = file.get_mut(x).and_then(|f| { f.0 += 1; f.1.get(f.0 - 1).map(|j| (i, *j)) }) {
                    reperes.push((n, j));
                }
            }
        }
        reperes.sort_unstable();
        let suite = croissante(&reperes.iter().map(|x| x.1).collect::<Vec<_>>());
        if suite.is_empty() {
            continue;
        }
        let (mut i0, mut j0) = (a0, b0);
        for (i, j) in suite.into_iter().map(|k| reperes[k]) {
            o.push((i, j));
            pile.push((i0, i, j0, j));
            (i0, j0) = (i + 1, j + 1);
        }
        pile.push((i0, a1, j0, b1));
    }
    o.sort_unstable();
    o
}
/// Plus longue suite commune, par tableau.
fn commune(a: &[u32], b: &[u32], mut f: impl FnMut(usize, usize)) {
    let l = b.len() + 1;
    let mut t = vec![0u32; (a.len() + 1) * l];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            t[i * l + j] = if a[i] == b[j] { t[(i + 1) * l + j + 1] + 1 } else { t[(i + 1) * l + j].max(t[i * l + j + 1]) };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        if a[i] == b[j] {
            f(i, j);
            (i, j) = (i + 1, j + 1);
        } else if t[(i + 1) * l + j] >= t[i * l + j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
}

/// Lignes de contexte autour d'un changement.
const CONTEXTE: usize = 2;
/// Taille d'un extrait de différences : lignes, puis caractères par ligne.
pub const LIGNES: usize = 400;
const LARGEUR: usize = 300;

/// Lignes ajoutées, lignes retirées et extrait, avec le nombre de lignes laissées hors de l'extrait.
pub fn textes(a: &str, b: &str) -> (usize, usize, String, usize) {
    let (la, lb): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
    let (na, nb) = numeros(la.iter(), lb.iter());
    let paires = aligner(&na, &nb);
    let (plus, moins) = (lb.len() - paires.len(), la.len() - paires.len());
    if plus + moins == 0 {
        return (0, 0, String::new(), 0);
    }
    // Suite de lignes : « - », « + » ou commune, avec ses rangs.
    let mut l: Vec<(char, &str, usize, usize)> = Vec::with_capacity(la.len() + lb.len());
    let (mut i, mut j) = (0, 0);
    for (pi, pj) in paires.into_iter().chain([(la.len(), lb.len())]) {
        while i < pi {
            l.push(('-', la[i], i, j));
            i += 1;
        }
        while j < pj {
            l.push(('+', lb[j], i, j));
            j += 1;
        }
        if i < la.len() {
            l.push((' ', la[i], i, j));
        }
        (i, j) = (i + 1, j + 1);
    }
    let mut garde = vec![false; l.len()];
    for (k, _) in l.iter().enumerate().filter(|x| x.1.0 != ' ') {
        garde[k.saturating_sub(CONTEXTE)..(k + CONTEXTE + 1).min(l.len())].fill(true);
    }
    let (mut o, mut n, mut reste) = (String::new(), 0, 0);
    for (k, (s, t, i, j)) in l.iter().enumerate().filter(|x| garde[x.0]) {
        if n >= LIGNES {
            reste += usize::from(*s != ' ');
            continue;
        }
        if k == 0 || !garde[k - 1] {
            let _ = writeln!(o, "@@ ligne {} puis {} @@", i + 1, j + 1);
        }
        let court: String = t.chars().take(LARGEUR).collect();
        let _ = writeln!(o, "{s}{court}{}", if court.len() < t.len() { "…" } else { "" });
        n += 1;
    }
    (plus, moins, o, reste)
}

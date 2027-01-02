//! Audit de la conf d'origine : règles masquées, accès trop larges, objets inutiles.

use crate::modele::*;
use crate::outils::*;

#[derive(Clone, Debug)]
pub struct Constat {
    pub genre: &'static str,
    /// `high`, `medium` ou `info`.
    pub sev: &'static str,
    pub id: String,
    pub msg: String,
}
const RISQUES: [(i64, &str); 7] = [(22, "SSH"), (23, "Telnet"), (445, "SMB"), (1433, "MSSQL"), (3306, "MySQL"), (3389, "RDP"), (5900, "VNC")];

pub fn auditer(ir: &Ir) -> Vec<Constat> {
    let r = Resolveur::new(ir);
    let mut f: Vec<Constat> = vec![];
    let mut dire = |genre, sev, id: &str, msg: String| f.push(Constat { genre, sev, id: id.into(), msg });
    let m: Vec<_> = ir.rules.iter().filter(|x| x.on && x.qui.is_none() && !manuel(&x.flags)).map(|x| (x, r.cote(&x.src, x.src_neg), r.cote(&x.dst, x.dst_neg), r.svcs(&x.svc))).collect();
    // Palo Alto : la part d'une règle propre à une redirection ne dit rien de la règle entière.
    let entiere = |x: &Regle| ir.source != crate::lit_panos::NOM || !matches!(x.lien, Lien::Vip(_));
    for (j, (x, s, d, v)) in m.iter().enumerate() {
        let avant = m[..j].iter().find(|(y, ys, yd, yv)| entiere(x) && entiere(y) && if_cov(&y.sif, &x.sif) && if_cov(&y.dif, &x.dif) && s_cov(sl(yv), sl(v)) && covers(ys, s) && covers(yd, d));
        if let Some((y, ..)) = avant {
            if y.pass == x.pass {
                dire("Redondante", "info", &x.id, format!("Déjà couverte par la règle {}.", y.id));
            } else {
                dire("Masquée", "high", &x.id, format!("Jamais atteinte : la règle {} décide l'inverse avant elle.", y.id));
            }
        }
        if !x.pass {
            continue;
        }
        match v {
            None if s.all && d.all => dire("Any vers any", "high", &x.id, "Autorise tout, de partout vers partout.".into()),
            None if d.all => dire("Trop large", "medium", &x.id, "Tous les services vers toutes les destinations.".into()),
            None => dire("Trop large", "medium", &x.id, "Tous les services sont autorisés.".into()),
            Some(v) => {
                let depuis_net = (s.all && (x.sif.is_empty() || x.sif.iter().any(|i| ir.est_wan(i)))) || x.src.iter().any(|n| n == "internet");
                let h: Vec<&str> = RISQUES.iter().filter(|(p, _)| v.iter().any(|a| a.p == 6 && a.a <= *p && a.b >= *p)).map(|x| x.1).collect();
                if depuis_net && !h.is_empty() {
                    dire("Service exposé", "high", &x.id, format!("{} ouvert à toutes les sources.", h.join(", ")));
                }
            }
        }
        if !x.log {
            dire("Sans log", "info", &x.id, "Trafic autorisé non journalisé.".into());
        }
    }
    for x in ir.rules.iter().filter(|x| !x.on) {
        dire("Désactivée", "info", &x.id, "Règle déjà désactivée dans la conf d'origine.".into());
    }
    let (mut ua, us) = utilises(ir, false);
    // Un objet cité par une règle IPv6 sert, même s'il n'a pas de partie IPv4.
    let mut pile: Vec<&String> = ir.six.iter().flat_map(|x| &x.rules).flat_map(|r| r.src.iter().chain(&r.dst)).collect();
    while let Some(n) = pile.pop() {
        if ua.add(n) {
            pile.extend(ir.agrp.get(n).iter().chain(&ir.six.as_ref().and_then(|x| x.agrp.get(n))).flat_map(|g| &g.members));
        }
    }
    let inutiles: Vec<String> = ir.addr.keys().chain(ir.agrp.keys()).filter(|n| !ua.has(n) && !implicite(n) && *n != "all")
        .chain(ir.svc.values().filter(|s| !s.auto && !us.has(&s.name) && s.name != "ALL").map(|s| &s.name))
        .chain(ir.sgrp.keys().filter(|n| !us.has(n))).cloned().collect();
    if !inutiles.is_empty() {
        dire("Inutilisés", "info", "", format!("{} objet(s) jamais utilisé(s) : {}{}", inutiles.len(), premiers(&inutiles, 15), if inutiles.len() > 15 { "…" } else { "" }));
    }
    let mut dup: Carte<Vec<String>> = Carte::new();
    for o in ir.addr.values() {
        if let Some((a, b)) = o.ip() {
            let k = format!("{a}-{b}");
            match dup.get_mut(&k) {
                Some(l) => l.push(o.name.clone()),
                None => dup.set(&k, vec![o.name.clone()]),
            }
        }
    }
    for l in dup.values().filter(|l| l.len() > 1 && !l.iter().any(|n| implicite(n))) {
        dire("Doublon", "info", "", format!("Même adresse sous plusieurs noms : {}.", l.join(", ")));
    }
    f.sort_by_key(|c| match c.sev {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    });
    f
}

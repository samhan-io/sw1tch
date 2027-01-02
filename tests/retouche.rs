//! Retouches : noms, doublons et règles. Renommer et fusionner ne changent aucun flux ; une règle modifiée le dit toujours.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::Command;
use sw1tch::json::J;
use sw1tch::modele::RISQUE;
use sw1tch::retouche::{lire_fichier, lire_ops, Op};
use sw1tch::{convertir, exemples, lit_fgt, lit_sns, LigneIface, Options, Resultat};

struct Source {
    nom: &'static str,
    texte: &'static str,
    fgt: bool,
    ifaces: Vec<LigneIface>,
}
fn sources() -> Vec<Source> {
    let s = |nom, texte, fgt, ifaces| Source { nom, texte, fgt, ifaces };
    vec![
        s("Stormshield", exemples::STORMSHIELD, false, exemples::ifaces(false)),
        s("FortiGate", exemples::FORTIGATE, true, exemples::ifaces(true)),
        s("pfSense", exemples::PFSENSE, false, exemples::ifaces_pf(false)),
        s("OPNsense", exemples::OPNSENSE, false, exemples::ifaces_pf(true)),
        s("Palo Alto", exemples::PANOS, false, exemples::ifaces_panos()),
        s("FortiGate VPN SSL", include_str!("../exemples/fortigate-vpn-ssl.txt"), true, vec![]),
    ]
}
fn ops(t: &str) -> Vec<Op> {
    lire_ops(&J::lire(t).unwrap_or_else(|| panic!("JSON : {t}"))).unwrap()
}
fn avec(texte: &str, fgt: bool, ifaces: &[LigneIface], t: &str, garder: bool) -> Resultat {
    convertir(texte, fgt, &Options { ifaces: ifaces.to_vec(), retouches: ops(t), garder, ..Default::default() })
}
fn sns(t: &str) -> Resultat {
    avec(exemples::STORMSHIELD, false, &exemples::ifaces(false), t, false)
}
fn fgt(t: &str) -> Resultat {
    avec(exemples::FORTIGATE, true, &exemples::ifaces(true), t, false)
}
fn etats(r: &Resultat) -> Vec<&str> {
    r.retouche.ops.iter().map(|o| o.etat).collect()
}
#[track_caller]
fn faites(r: &Resultat) {
    assert!(r.retouche.ops.iter().all(|o| o.etat == "ok" && o.change > 0), "{:#?}", r.retouche.ops);
}
#[track_caller]
fn refusee(r: &Resultat, mot: &str) {
    let o = r.retouche.ops.last().unwrap();
    assert!(o.etat == "refused" && o.change == 0 && o.msg.contains(mot), "« {mot} » attendu : {o:#?}");
    assert!(r.ir.issues.iter().any(|p| p.sev == "manual" && p.lieu == format!("Retouche {}", o.i + 1)), "refus absent du rapport");
    assert_eq!(r.etat(), "todo");
}
fn conf(r: &Resultat) -> &str {
    &r.fichiers[0].texte
}
fn textes(r: &Resultat) -> Vec<(&str, &str)> {
    r.fichiers.iter().map(|f| (f.nom, f.texte.as_str())).collect()
}
fn risques(r: &Resultat) -> Vec<String> {
    r.risques().map(|p| p.msg.clone()).collect()
}
/// Écarts inexpliqués des contrôles existants.
fn ecarts(r: &Resultat) -> Vec<String> {
    r.verif.iter().flat_map(|v| v.diffs.iter().chain(&v.nat_diffs)).filter(|d| !d.attendu).map(|d| format!("{} {} {}", d.id, d.de, d.vers)).collect()
}
/// Noms cités sans être définis dans la conf écrite.
fn orphelins(r: &Resultat, source_fgt: bool) -> Vec<String> {
    let ir = if source_fgt { lit_sns::lire(conf(r), &[]) } else { lit_fgt::lire(conf(r), "") };
    ir.rules.iter().chain(&ir.nats).flat_map(|x| &x.flags).filter(|f| f.msg.contains("(absent)")).map(|f| f.msg.clone()).collect()
}
#[track_caller]
fn memes_flux(r: &Resultat) {
    let f = &r.retouche.flux;
    assert!(f.ouverts.is_empty() && f.fermes.is_empty() && f.nat.is_empty() && f.same == f.n, "{f:#?}");
}

#[test]
fn liste_vide_ne_change_rien() {
    for s in sources() {
        let o = Options { ifaces: s.ifaces.clone(), ..Default::default() };
        let a = convertir(s.texte, s.fgt, &o);
        let vide = lire_fichier(r#"{"sw1tch":"retouches","version":1,"ops":[]}"#).unwrap();
        let b = convertir(s.texte, s.fgt, &Options { retouches: vide, ..o });
        assert_eq!(textes(&a), textes(&b), "{}", s.nom);
        assert_eq!(a.rapport(), b.rapport(), "{}", s.nom);
        assert!(!a.rapport().contains("Retouche"));
    }
}

/// Tout renommer avec un préfixe, puis l'enlever du résultat : on retrouve la conf d'origine, caractère pour caractère.
#[test]
fn tout_renommer_ne_change_que_les_noms() {
    for s in sources() {
        for garder in [false, true] {
            let nu = avec(s.texte, s.fgt, &s.ifaces, "[]", garder);
            let r = avec(s.texte, s.fgt, &s.ifaces, if s.fgt { r#"[{"op":"renommer-lot","kinds":["addr","agrp","svc","sgrp"],"find":" ","replace":"_","prefix":"zz-"}]"# } else { r#"[{"op":"renommer-lot","kinds":["addr","agrp","svc","sgrp"],"prefix":"zz-"}]"# }, garder);
            // TCP_8443 et tcp_8443 sont un seul nom pour un Stormshield : ces deux-là restent.
            let refus = r.retouche.ops[0].msg.matches("est déjà pris").count();
            assert!(etats(&r) == ["ok"] || (s.nom == "FortiGate" && refus == 2 && !r.retouche.ops[0].msg.contains("caractère refusé")), "{} : {:#?}", s.nom, r.retouche.ops);
            assert!(r.retouche.ops[0].change > 3 && r.retouche.renommes.len() == r.retouche.ops[0].change, "{}", s.nom);
            // Un nom réservé recevait un préfixe ; avec son nouveau nom, il n'en a plus besoin.
            let brut = |t: &str| t.replace("zz-", "").replace("FGT_", "").replace("SNS_", "").replace("_2\"", "\"");
            for (a, b) in nu.fichiers.iter().zip(&r.fichiers) {
                if a.texte != b.texte {
                    for (x, y) in brut(&a.texte).lines().zip(brut(&b.texte).lines()) {
                        assert_eq!(x, y, "{}, {}", s.nom, a.nom);
                    }
                }
                assert_eq!(brut(&a.texte).lines().count(), brut(&b.texte).lines().count(), "{}, {}", s.nom, a.nom);
            }
            memes_flux(&r);
            assert_eq!(risques(&nu).len(), risques(&r).len(), "{}", s.nom);
            assert_eq!(ecarts(&nu), ecarts(&r), "{}", s.nom);
            assert_eq!(orphelins(&nu, s.fgt), orphelins(&r, s.fgt), "{}", s.nom);
            // Plus aucune citation de l'ancien nom, dans aucun fichier. Les commentaires, eux, restent.
            for (_, de, vers) in &r.retouche.renommes {
                assert_eq!(vers, &format!("zz-{}", if s.fgt { de.replace(' ', "_") } else { de.clone() }));
                if de.chars().all(|c| c.is_ascii_digit() || c == '.') {
                    continue; // nommé comme sa valeur, qui reste écrite
                }
                if de.starts_with("tcp_") || de.starts_with("udp_") {
                    continue; // l'écriture crée elle-même ces services pour les ports des redirections
                }
                for f in &r.fichiers {
                    for l in f.texte.lines().filter(|l| !["comment", "set fqdn", "set name"].iter().any(|m| l.contains(m))) {
                        let l = l.replace(vers.as_str(), "");
                        assert!(!l.contains(&format!("\"{de}\"")) && !l.contains(&format!("={de} ")) && !l.contains(&format!(",{de},")), "{}, {} : {de} encore cité : {l}", s.nom, f.nom);
                    }
                }
            }
        }
    }
}

struct Tirage(u64);
impl Tirage {
    fn n(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) as usize % n.max(1)
    }
}

/// Renommages et fusions tirés au hasard : aucun flux ne change, aucun nom n'est perdu.
#[test]
fn hasard() {
    let mut h = Tirage(5);
    let debut = std::time::Instant::now();
    let (mut tours, mut faits) = (0, 0);
    while tours < 600 && debut.elapsed().as_secs() < 45 {
        tours += 1;
        for s in sources() {
            let nu = avec(s.texte, s.fgt, &s.ifaces, "[]", tours % 2 == 0);
            let noms: Vec<(&str, String)> = nu.ir.addr.keys().map(|k| ("addr", k.clone())).chain(nu.ir.agrp.keys().map(|k| ("agrp", k.clone()))).chain(nu.ir.svc.keys().map(|k| ("svc", k.clone()))).chain(nu.ir.sgrp.keys().map(|k| ("sgrp", k.clone()))).collect();
            let mut l = vec![];
            for _ in 0..12 {
                let (kind, de) = noms[h.n(noms.len())].clone();
                let (_, autre) = &noms[h.n(noms.len())];
                let t = |x: &str| J::T(x.into()).ecrire();
                l.push(match h.n(6) {
                    0 => r#"{"op":"fusionner-tout","kinds":["addr","agrp","svc","sgrp"]}"#.to_string(),
                    1 => format!(r#"{{"op":"fusionner","kind":"{kind}","keep":{},"drop":[{}]}}"#, t(&de), t(autre)),
                    2 => format!(r#"{{"op":"renommer","kind":"{kind}","from":{},"to":{}}},{{"op":"renommer","kind":"{kind}","from":{},"to":{}}}"#, t(&de), t(autre), t(autre), t(&de)),
                    3 => format!(r#"{{"op":"renommer-lot","kinds":["{kind}"],"find":"{}","replace":"{}","case":"{}"}}"#, ["a", "_", "e"][h.n(3)], ["", "x", "aa"][h.n(3)], ["", "upper", "lower"][h.n(3)]),
                    _ => format!(r#"{{"op":"renommer","kind":"{kind}","from":{},"to":"N{}"}}"#, t(&de), h.n(20)),
                });
            }
            let t = format!("[{}]", l.join(","));
            let r = avec(s.texte, s.fgt, &s.ifaces, &t, tours % 2 == 0);
            faits += r.retouche.ops.iter().filter(|o| o.change > 0).count();
            assert!(!r.retouche.ops.iter().any(|o| o.msg.contains("changé le trafic")), "{} : {t}", s.nom);
            memes_flux(&r);
            assert_eq!(ecarts(&nu), ecarts(&r), "{} : {t}", s.nom);
            assert_eq!(risques(&nu).len(), risques(&r).len(), "{} : {t}", s.nom);
            assert_eq!(orphelins(&nu, s.fgt).len(), orphelins(&r, s.fgt).len(), "{} : {t}", s.nom);
            // Chaque règle écrite vise les mêmes adresses et les mêmes services qu'avant.
            let lue = |r: &Resultat| {
                let ir = if s.fgt { lit_sns::lire(conf(r), &[]) } else { lit_fgt::lire(conf(r), "") };
                let z = sw1tch::modele::Resolveur::new(&ir);
                ir.rules.iter().map(|x| {
                    let mut v: Vec<_> = z.svcs(&x.svc).iter().flat_map(|l| l.iter().map(|a| (a.p, a.a, a.b)).collect::<Vec<_>>()).collect();
                    v.sort();
                    v.dedup();
                    (z.cote(&x.src, x.src_neg).iv, z.cote(&x.dst, x.dst_neg).iv, v, x.on, x.pass)
                }).collect::<Vec<_>>()
            };
            assert_eq!(lue(&nu), lue(&r), "{} : {t}", s.nom);
        }
    }
    assert!(tours > 2 && faits > 100, "{tours} tours, {faits} opérations");
}

/// Règles modifiées au hasard. Les contrôles existants, qui relisent pour certains le texte d'origine, n'y voient aucun
/// écart inexpliqué ; une règle qui s'ouvre est toujours annoncée.
#[test]
fn regles_au_hasard() {
    let (d, f) = (exemples::PANOS.find("<nat>").unwrap(), exemples::PANOS.find("</nat>").unwrap() + 6);
    let sans_nat = format!("{}{}", &exemples::PANOS[..d], &exemples::PANOS[f..]);
    let mut l: Vec<(&str, String, bool, Vec<LigneIface>)> = sources().into_iter().map(|s| (s.nom, s.texte.to_string(), s.fgt, s.ifaces)).collect();
    l.push(("Palo Alto sans NAT", sans_nat, false, exemples::ifaces_panos()));
    let mut h = Tirage(11);
    let (mut faits, mut ouvertes, mut mauvais) = (0, 0, vec![]);
    for (nom, texte, de_fgt, ifaces) in &l {
        let nu = avec(texte, *de_fgt, ifaces, "[]", false);
        let j = J::lire(&nu.json().ecrire()).unwrap();
        let noms = |k: [&str; 2]| j.get("objects").liste().iter().filter(|o| k.contains(&o.get("kind").texte())).map(|o| o.get("name").texte().to_string()).collect::<Vec<_>>();
        let (mut a, mut s) = (noms(["addr", "agrp"]), noms(["svc", "sgrp"]));
        a.extend(["any", "192.0.2.7", "198.51.100.0/24", "172.16.10.20-172.16.10.30"].map(String::from));
        s.extend(["any", "tcp/8081", "udp/5000-5010"].map(String::from));
        let mut i: Vec<String> = nu.lu.ifaces.values().map(|i| i.name.clone()).collect();
        i.push("any".into());
        for _ in 0..150 {
            let mut o = vec![];
            for _ in 0..1 + h.n(3) {
                let r = &nu.lu.rules[h.n(nu.lu.rules.len())];
                let mut tire = |l: &[String]| J::T(l[h.n(l.len())].clone()).ecrire();
                let (v, w, x, y) = (tire(&a), tire(&a), tire(&s), tire(&i));
                // Une interface de sortie contraire à une adresse publiée donne un vrai écart, déjà signalé sans retouche.
                let set = match h.n(8) {
                    5 | 6 if *nom != "Palo Alto sans NAT" && !nom.starts_with("FortiGate") => format!(r#""src":[{v}]"#),
                    0 => format!(r#""on":{}"#, !r.on),
                    1 => format!(r#""pass":{}"#, !r.pass),
                    2 => format!(r#""src":[{v}]"#),
                    3 => format!(r#""dst":[{v}]"#),
                    4 => format!(r#""svc":[{x}]"#),
                    5 => format!(r#""sif":[{y}]"#),
                    6 => format!(r#""dif":[{y}]"#),
                    _ => format!(r#""src":[{v}],"dst":[{w}],"svc":[{x}]"#),
                };
                o.push(format!(r#"{{"op":"regle","id":{},"set":{{{set}}}}}"#, J::T(r.id.clone()).ecrire()));
            }
            let t = format!("[{}]", o.join(","));
            let r = avec(texte, *de_fgt, ifaces, &t, false);
            faits += r.retouche.ops.iter().filter(|o| o.change > 0).count();
            ouvertes += usize::from(!r.retouche.flux.ouverts.is_empty());
            assert_eq!(r.risques().filter(|p| p.msg.contains("Retouche : accès ouvert") || p.msg.contains("Retouche : accès peut-être")).count(), r.retouche.flux.ouverts.len());
            let avant = ecarts(&nu);
            let neufs: Vec<String> = ecarts(&r).into_iter().filter(|e| !avant.contains(e))
                // Stormshield : « any » couvrait les adresses publiées, pas sur FortiGate. Le même texte sans retouche donne cet écart.
                .filter(|e| *nom != "Stormshield" || !e.ends_with(" pass block")).collect();
            if !neufs.is_empty() {
                mauvais.push(format!("{nom} : {t}\n{neufs:?}"));
            }
        }
    }
    assert!(mauvais.is_empty(), "{} cas\n{}", mauvais.len(), mauvais.iter().take(14).cloned().collect::<Vec<_>>().join("\n"));
    assert!(faits > 200 && ouvertes > 30, "{faits} {ouvertes}");
}

#[test]
fn renommer_chaque_sorte() {
    let r = sns(r#"[{"op":"renommer","kind":"addr","from":"srv_mail","to":"Messagerie"},{"op":"renommer","kind":"agrp","from":"g_internes","to":"Réseaux internes"},
        {"op":"renommer","kind":"svc","from":"appli_metier","to":"ERP"},{"op":"renommer","kind":"sgrp","from":"web","to":"Navigation_web"},{"op":"renommer","kind":"rule","from":"Mail entrant","to":"Courrier"}]"#);
    faites(&r);
    let c = conf(&r);
    for x in ["edit \"Messagerie\"", "edit \"Réseaux internes\"", "edit \"ERP\"", "edit \"Navigation_web\"", "set name \"Courrier\"", "set srcaddr \"Réseaux internes\""] {
        assert!(c.contains(x), "{x}\n{c}");
    }
    for x in ["\"srv_mail\"", "\"g_internes\"", "\"appli_metier\"", "\"web\""] {
        assert!(!c.contains(x), "{x}");
    }
    memes_flux(&r);
    let j = r.json();
    let t = J::lire(&j.ecrire()).unwrap();
    assert_eq!(t.get("edits").get("renamed").liste().len(), 5);
    assert_eq!(t.get("edits").get("ops").liste()[0].get("state").texte(), "ok");
    assert!(r.rapport().contains("\"Retouche\";\"1\";\"renommer srv_mail en Messagerie\";\"Faite\""));
    // Par l'identifiant, quand la règle n'a pas ce nom.
    let r = sns(r#"[{"op":"renommer","kind":"rule","from":"4","to":"Site"}]"#);
    faites(&r);
    assert!(conf(&r).contains("set name \"Site\""));
}

#[test]
fn chaines_et_echanges() {
    let attendu = |r: &Resultat| {
        faites(r);
        memes_flux(r);
        let c = conf(r);
        assert!(c.contains("edit \"lan_users\"\n        set subnet 10.10.30.0") && c.contains("edit \"lan_admin\"\n        set subnet 10.10.20.0"), "{c}");
    };
    let un = |a: &str, b: &str| format!(r#"{{"op":"renommer","kind":"addr","from":"{a}","to":"{b}"}}"#);
    let suite = |l: &[(&str, &str)]| format!("[{}]", l.iter().map(|x| un(x.0, x.1)).collect::<Vec<_>>().join(","));
    attendu(&sns(&suite(&[("lan_users", "lan_admin"), ("lan_admin", "lan_users")])));
    attendu(&sns(&suite(&[("lan_users", "tmp"), ("lan_admin", "lan_users"), ("tmp", "lan_admin")])));
    // À trois.
    let r = sns(&suite(&[("lan_users", "lan_admin"), ("lan_admin", "srv_ad"), ("srv_ad", "lan_users")]));
    faites(&r);
    memes_flux(&r);
    assert_eq!(r.retouche.renommes.len(), 3);
    // Aller et retour : plus rien de changé.
    let r = sns(&suite(&[("lan_users", "B1"), ("B1", "C1"), ("C1", "lan_users")]));
    assert_eq!(etats(&r), ["ok"; 3]);
    assert!(r.retouche.renommes.is_empty());
    assert_eq!(textes(&r), textes(&sns("[]")));
    // L'échange n'est pas complet : le nom est pris.
    refusee(&sns(&suite(&[("lan_users", "lan_admin")])), "déjà pris");
    let r = sns(&suite(&[("lan_users", "lan_admin"), ("lan_admin", "srv_ad")]));
    assert_eq!(etats(&r), ["refused", "refused"]);
    // Noms de règles.
    let r = sns(r#"[{"op":"renommer","kind":"rule","from":"AD","to":"Mises a jour"},{"op":"renommer","kind":"rule","from":"Mises a jour","to":"AD"}]"#);
    faites(&r);
    assert!(r.lu.rules.iter().any(|x| x.id == "3" && x.name == "Mises a jour") && r.lu.rules.iter().any(|x| x.id == "8" && x.name == "AD"));
}

#[test]
fn renommages_refuses() {
    let un = |k: &str, a: &str, b: &str| format!(r#"[{{"op":"renommer","kind":"{k}","from":"{a}","to":{}}}]"#, J::T(b.into()).ecrire());
    for (k, a, b, m) in [
        ("addr", "inconnu", "x", "n'existe pas"), ("agrp", "lan_users", "x", "n'existe pas"), ("addr", "lan_users", "SRV_WEB", "déjà pris"), ("addr", "lan_users", "G_Internes", "déjà pris"),
        ("addr", "lan_users", "any", "réservé"), ("addr", "lan_users", "ALL", "réservé"), ("addr", "lan_users", "internet", "réservé"), ("addr", "lan_users", "Firewall_out", "réservé"), ("addr", "lan_users", "network_x", "réservé"),
        ("addr", "lan_users", "A_COMPLETER", "réservé"), ("addr", "lan_users", "VIP_x", "réservé"), ("addr", "lan_users", "@if:out", "réservé"), ("addr", "lan_users", "FABRIC_DEVICE", "usine"),
        ("addr", "lan_users", " x", "espace"), ("addr", "lan_users", "a\nb", "invisible"), ("addr", "lan_users", "a\"b", "refusé"), ("addr", "lan_users", "a<b", "refusé"), ("addr", "lan_users", "192.0.2.1", "autre valeur"),
        ("svc", "web_alt", "HTTPS", "usine"), ("svc", "web_alt", "Appli_Metier", "déjà pris"), ("svc", "web_alt", "RDP", "usine"), ("svc", "web_alt", "tcp/22", "autre valeur"), ("svc", "ssh", "admin", "usuel"), ("addr", "Firewall_out", "x", "réservé"),
        ("rule", "AD", "Navigation web", "autre règle"), ("rule", "99", "x", "n'existe pas"),
    ] {
        refusee(&sns(&un(k, a, b)), m);
    }
    refusee(&sns(&un("addr", "lan_users", &"x".repeat(80))), "80 caractères");
    refusee(&sns(&un("rule", "AD", &"x".repeat(36))), "36 caractères");
    faites(&sns(&un("addr", "lan_users", &"x".repeat(79))));
    faites(&sns(&un("addr", "srv_ad", "10.10.1.5")));
    // Vers Stormshield : ses caractères, sa longueur et ses noms.
    for (k, a, b, m) in [("addr", "LAN Users", "LAN 2", "refusé"), ("addr", "LAN Users", "Réseau", "refusé"), ("svc", "TCP_8443", "https", "réservé"), ("addr", "LAN Users", "TUN_x", "réservé"), ("addr", "Portail fournisseur", "portail", "nom DNS"), ("addr", "Pays-FR", "fr", "illisible"), ("agrp", "Reseaux internes", "srv-web", "déjà pris"), ("addr", "LAN Users", "Portail fournisseur", "refusé"), ("addr", "LAN_Users2", "x", "n'existe pas")] {
        refusee(&fgt(&un(k, a, b)), m);
    }
    refusee(&fgt(&un("addr", "LAN Users", &"x".repeat(61))), "61 caractères");
}

#[test]
fn lots() {
    // Trouver puis remplacer, préfixe et suffixe, casse du nom entier.
    let r = sns(r#"[{"op":"renommer-lot","kinds":["addr"],"find":"srv_","replace":"s-","prefix":"p_","suffix":"_z","case":"upper","only":["srv_web","srv_mail"]}]"#);
    faites(&r);
    assert!(conf(&r).contains("\"P_S-WEB_Z\"") && conf(&r).contains("\"P_S-MAIL_Z\"") && !conf(&r).contains("\"srv_web\""));
    // Deux noms qui deviennent le même : aucun des deux ne change, les autres si.
    let r = sns(r#"[{"op":"renommer-lot","kinds":["addr"],"find":"_bis","replace":""}]"#);
    assert_eq!(etats(&r), ["refused"]);
    assert!(r.retouche.ops[0].msg.contains("srv_ad_bis"));
    let r = sns(r#"[{"op":"renommer-lot","kinds":["addr"],"find":"lan_users","replace":"lan_admin"},{"op":"renommer-lot","kinds":["addr"],"find":"lan_","replace":"srv_"}]"#);
    assert_eq!(etats(&r), ["refused", "ok"]);
    let r = sns(r#"[{"op":"renommer-lot","kinds":["addr"],"prefix":"x","only":["lan_users","absent"]}]"#);
    assert_eq!(etats(&r), ["partial"]);
    assert!(r.retouche.ops[0].msg.contains("absent de la conf") && r.etat() == "todo");
    // Décalage complet : chaque nom prend la place du suivant.
    let r = avec("host,a,192.0.2.1,,static,,\nhost,aa,192.0.2.2,,static,,\nhost,aaa,192.0.2.3,,static,,\n#type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,schedule,antivirus,urlfiltering,natsrctarget,natsrcport,natdsttarget,natdstport,rulename,comment\nfilter,on,pass,,a,,aa,,,ssh,,,,,,,,,R1,\nfilter,on,pass,,aaa,,aa,,,ssh,,,,,,,,,R2,\n", false, &[], r#"[{"op":"renommer-lot","kinds":["addr"],"suffix":"a"}]"#, false);
    faites(&r);
    assert!(conf(&r).contains("edit \"aaaa\"\n        set subnet 192.0.2.3") && conf(&r).contains("edit \"aa\"\n        set subnet 192.0.2.1"), "{}", conf(&r));
    memes_flux(&r);
    // Rien à changer : ni refus ni remarque.
    let r = sns(r#"[{"op":"renommer-lot","kinds":["addr","rule"],"find":"introuvable"}]"#);
    assert_eq!((etats(&r), r.retouche.ops[0].change), (vec!["ok"], 0));
    // Règles.
    let r = sns(r#"[{"op":"renommer-lot","kinds":["rule"],"case":"upper"}]"#);
    faites(&r);
    assert!(conf(&r).contains("set name \"NAVIGATION WEB\""));
}

#[test]
fn fusions() {
    let r = sns(r#"[{"op":"fusionner","kind":"addr","keep":"srv_ad_bis","drop":["srv_ad"]}]"#);
    faites(&r);
    memes_flux(&r);
    assert!(!conf(&r).contains("\"srv_ad\"") && conf(&r).contains("set dstaddr \"srv_ad_bis\""));
    assert!(r.retouche.ops[0].msg.contains("Commentaire différent non gardé : srv_ad"), "{:?}", r.retouche.ops);
    assert!(conf(&r).contains("Ancien nom") && !conf(&r).contains("Controleur de domaine"));
    assert_eq!(r.retouche.fusions.len(), 1);
    // L'audit reste celui de la conf lue.
    assert!(r.audit.iter().any(|a| a.genre == "Doublon"));

    for (t, m) in [
        (r#"{"op":"fusionner","kind":"addr","keep":"srv_ad","drop":["srv_web"]}"#, "contenu différent"), (r#"{"op":"fusionner","kind":"addr","keep":"srv_ad","drop":["srv_ad_bis","srv_web"]}"#, "contenu différent"),
        (r#"{"op":"fusionner","kind":"addr","keep":"srv_ad","drop":["srv_ad"]}"#, "nom à garder"), (r#"{"op":"fusionner","kind":"addr","keep":"srv_ad","drop":["x"]}"#, "n'existe pas"),
        (r#"{"op":"fusionner","kind":"addr","keep":"Firewall_out","drop":["srv_ad"]}"#, "équipement"), (r#"{"op":"fusionner","kind":"svc","keep":"https","drop":["http"]}"#, "contenu différent"),
        (r#"{"op":"fusionner","kind":"agrp","keep":"g_internes","drop":["lan_users"]}"#, "n'existe pas"),
    ] {
        let r = sns(&format!("[{t}]"));
        refusee(&r, m);
        // Jamais à moitié.
        assert_eq!(textes(&r)[0], textes(&sns("[]"))[0]);
    }
    // Même adresse, mais deux cartes réseau : deux machines.
    let base = "CONFIG OBJECT HOST NEW name=pc1 ip=192.0.2.10 mac=00:00:5e:00:53:01 resolve=static\nCONFIG OBJECT HOST NEW name=pc2 ip=192.0.2.10 mac=00:00:5e:00:53:02 resolve=static\nCONFIG OBJECT HOST NEW name=dyn ip=192.0.2.10 resolve=dynamic\nCONFIG FILTER RULE INSERT type=filter state=on action=pass srctarget=pc1,pc2,dyn dsttarget=any dstport=any\n";
    for (k, d) in [("pc1", "pc2"), ("pc1", "dyn"), ("dyn", "pc1")] {
        let r = avec(base, false, &[], &format!(r#"[{{"op":"fusionner","kind":"addr","keep":"{k}","drop":["{d}"]}}]"#), false);
        refusee(&r, if k == "dyn" || d == "dyn" { "dynamique" } else { "contenu différent" });
    }
}

#[test]
fn tout_fusionner() {
    // Objets, services, puis groupes devenus égaux, à deux niveaux.
    let t = "host,a1,192.0.2.1,,static,,\"un\"\nhost,a2,192.0.2.1,,static,,\"un\"\nhost,b,192.0.2.2,,static,,\ngroup,g1,\"a1,b\",\ngroup,g2,\"b,a2\",\ngroup,h1,\"g1\",\ngroup,h2,\"g2\",\nservice,s1,tcp,8000,,\nservice,s2,tcp,8000,,\nservicegroup,t1,\"s1\",\nservicegroup,t2,\"s2\",\n#type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,schedule,antivirus,urlfiltering,natsrctarget,natsrcport,natdsttarget,natdstport,rulename,comment\nfilter,on,pass,,h1,,a2,,,t2,,,,,,,,,R1,\nfilter,on,pass,,\"h2,g1,g2\",,a2,,,\"s1,s2\",,,,,,,,,R2,\n";
    let r = avec(t, false, &[], r#"[{"op":"fusionner-tout","kinds":["sgrp","agrp","svc","addr"]}]"#, false);
    faites(&r);
    assert_eq!(r.retouche.ops[0].change, 5, "{:#?}", r.retouche.fusions);
    memes_flux(&r);
    let c = conf(&r);
    // a2, le plus cité, est gardé. Une liste ne cite pas deux fois le même objet.
    assert!(c.contains("\"a2\"") && !c.contains("\"a1\"") && !c.contains("\"g2\"") && !c.contains("\"h2\""), "{c}");
    assert!(c.contains("set srcaddr \"h1\" \"g1\"\n") && c.contains("set service \"s1\"\n"), "{c}");
    assert!(orphelins(&r, false).is_empty());
    // Plus aucun doublon ensuite.
    let j = J::lire(&r.json().ecrire()).unwrap();
    assert!(j.get("duplicates").liste().is_empty());
    let j = J::lire(&avec(t, false, &[], "[]", false).json().ecrire()).unwrap();
    assert!(j.get("duplicates").liste().iter().any(|d| d.get("kind").texte() == "addr" && d.get("keep").texte() == "a2" && d.get("value").texte() == "192.0.2.1"));
    // Groupe qui se contient lui-même : laissé, sans boucle.
    let r = avec("group,g1,\"g2\",\ngroup,g2,\"g1\",\nhost,x,192.0.2.1,,static,,\n#type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,schedule,antivirus,urlfiltering,natsrctarget,natsrcport,natdsttarget,natdstport,rulename,comment\nfilter,on,pass,,g1,,g2,,,ssh,,,,,,,,,R1,\n", false, &[], r#"[{"op":"fusionner-tout","kinds":["agrp"]},{"op":"renommer","kind":"agrp","from":"g1","to":"g3"}]"#, false);
    assert_eq!(etats(&r), ["ok", "ok"]);
}

/// Une règle retouchée donne la même conf que le fichier d'origine modifié à la main.
#[test]
fn regle_comme_dans_le_texte_fortigate() {
    let bloc = |t: &str, id: u32, f: &dyn Fn(String) -> String| {
        let d = t.find(&format!("    edit {id}\n        set name")).unwrap();
        let f0 = d + t[d..].find("    next\n").unwrap();
        format!("{}{}{}", &t[..d], f(t[d..f0].to_string()), &t[f0..])
    };
    let eteint = |b: String| b + "        set status disable\n";
    let change = |a: &'static str, b: &'static str| move |t: String| { assert!(t.contains(a), "{a}"); t.replace(a, b) };
    // Règle, retouche, même changement dans le texte, effet attendu.
    type Cas = (u32, &'static str, Box<dyn Fn(String) -> String>, &'static str);
    let cas: Vec<Cas> = vec![
        (1, r#"{"on":false}"#, Box::new(eteint), "fermes"),
        (2, r#"{"on":false}"#, Box::new(eteint), "fermes"),
        (4, r#"{"on":false}"#, Box::new(eteint), "fermes"),
        (4, r#"{"svc":["ERP","HTTPS"]}"#, Box::new(change("service \"ERP\"", "service \"ERP\" \"HTTPS\"")), "ouverts"),
        (4, r#"{"src":["LAN Users"]}"#, Box::new(change("\"Reseaux internes\"", "\"LAN Users\"")), "fermes"),
        (4, r#"{"svc":["HTTPS"]}"#, Box::new(change("service \"ERP\"", "service \"HTTPS\"")), "ouverts"),
        (4, r#"{"dif":["wan1"],"dst":["any"]}"#, Box::new(move |t: String| t.replace("dstintf \"dmz\"", "dstintf \"wan1\"").replace("dstaddr \"SRV-WEB\"", "dstaddr \"all\"")), "ouverts"),
        (4, r#"{"pass":false}"#, Box::new(change("        set action accept\n", "")), "fermes"),
        (4, r#"{"log":true}"#, Box::new(|t: String| t + "        set logtraffic all\n"), ""),
        (6, r#"{"on":false}"#, Box::new(eteint), ""),
    ];
    for (id, set, f, effet) in cas {
        let a = fgt(&format!(r#"[{{"op":"regle","id":"{id}","set":{set}}}]"#));
        faites(&a);
        let t = bloc(exemples::FORTIGATE, id, f.as_ref());
        let b = convertir(&t, true, &Options { ifaces: exemples::ifaces(true), ..Default::default() });
        assert_eq!(conf(&a), conf(&b), "règle {id}, {set}");
        assert_eq!(ecarts(&a), ecarts(&b), "règle {id}, {set}");
        let fl = &a.retouche.flux;
        assert_eq!(fl.ouverts.is_empty(), effet != "ouverts", "règle {id}, {set} : {fl:#?}");
        assert!(effet != "fermes" || !fl.fermes.is_empty(), "règle {id}, {set} : {fl:#?}");
        assert_eq!(effet == "ouverts", a.risques().any(|p| p.msg.starts_with(&format!("{RISQUE}Retouche : accès ouvert"))));
    }
}

#[test]
fn regle_comme_dans_le_texte_stormshield() {
    for (id, set, de, vers) in [
        ("3", r#"{"src":["lan_admin"]}"#, "lan_users,,srv_ad,,,\"dns,ldap,ldaps\"", "lan_admin,,srv_ad,,,\"dns,ldap,ldaps\""),
        ("3", r#"{"svc":["https"],"dst":["srv_web","srv_ad"]}"#, "lan_users,,srv_ad,,,\"dns,ldap,ldaps\"", "lan_users,,\"srv_web,srv_ad\",,,https"),
        ("4", r#"{"dst":["any"]}"#, "any,out,Firewall_out,,,https,,,,,,,,,Publication", "any,out,any,,,https,,,,,,,,,Publication"),
        ("6", r#"{"on":false}"#, "filter,on,block,log,lan_users,,srv_mail", "filter,off,block,log,lan_users,,srv_mail"),
        ("6", r#"{"pass":true}"#, "filter,on,block,log,lan_users,,srv_mail", "filter,on,pass,log,lan_users,,srv_mail"),
        ("12", r#"{"on":true}"#, "filter,off,pass,,any", "filter,on,pass,,any"),
        ("5", r#"{"sif":["dmz"]}"#, "filter,on,pass,log,any,out,pub_mail", "filter,on,pass,log,any,dmz,pub_mail"),
    ] {
        let a = sns(&format!(r#"[{{"op":"regle","id":"{id}","set":{set}}}]"#));
        faites(&a);
        assert!(exemples::STORMSHIELD.contains(de), "{de}");
        let b = convertir(&exemples::STORMSHIELD.replace(de, vers), false, &Options { ifaces: exemples::ifaces(false), ..Default::default() });
        assert_eq!(conf(&a), conf(&b), "règle {id}, {set}");
        assert_eq!(ecarts(&a), ecarts(&b));
    }
}

/// Le XML est relu à part : ce que l'utilisateur a demandé n'est pas un écart, le reste est toujours contrôlé.
#[test]
fn regle_palo_alto_et_relecture() {
    // Sans ses NAT : dans l'exemple complet, chaque règle touche à une redirection ou à une traduction.
    let (d, f) = (exemples::PANOS.find("<nat>").unwrap(), exemples::PANOS.find("</nat>").unwrap() + 6);
    let sans = format!("{}{}", &exemples::PANOS[..d], &exemples::PANOS[f..]);
    let pan = |t: &str| avec(&sans, false, &exemples::ifaces_panos(), t, false);
    let nu = pan("[]");
    let libres: Vec<String> = J::lire(&nu.json().ecrire()).unwrap().get("rules").liste().iter().filter(|r| r.get("locked").texte().is_empty()).map(|r| r.get("id").texte().to_string()).collect();
    assert!(libres.len() > 2, "{libres:?}");
    for id in &libres {
        for set in [r#"{"on":false}"#, r#"{"src":["LAN_Atelier"]}"#, r#"{"dst":["192.0.2.77"]}"#, r#"{"svc":["tcp/8081"]}"#, r#"{"pass":false}"#, r#"{"pass":true,"dst":["SRV_Mail"]}"#, r#"{"sif":["any"]}"#, r#"{"sif":["ethernet1/1"],"dif":["ethernet1/3.20"]}"#] {
            let r = pan(&format!(r#"[{{"op":"regle","id":"{id}","set":{set}}}]"#));
            assert_eq!(etats(&r), ["ok"], "{id} {set} {:?}", r.retouche.ops);
            assert_eq!(ecarts(&r), ecarts(&nu), "règle {id}, {set}\n{}", conf(&r));
        }
    }
}

/// Avec ses NAT, une règle Palo Alto ne se modifie que là où la traduction ne peut pas changer.
#[test]
fn palo_alto_et_nat() {
    let j = J::lire(&pan_complet("[]").json().ecrire()).unwrap();
    let verrou = |id: &str| j.get("rules").liste().iter().find(|r| r.get("id").texte() == id).unwrap().get("locked").texte().to_string();
    assert!(verrou("4").contains("NAT") && verrou("1").contains("redirection") && verrou("intrazone-default").contains("ajoutée"));
    refusee(&pan_complet(r#"[{"op":"regle","id":"4","set":{"dst":["SRV_Web"]}}]"#), "NAT");
    faites(&pan_complet(r#"[{"op":"regle","id":"4","set":{"on":false}},{"op":"regle","id":"4","set":{"on":true}}]"#));
    // Éteinte à l'origine, avec des redirections : ses parts n'ont pas été lues.
    let t = exemples::PANOS.replace("<entry name=\"Navigation\">", "<entry name=\"Navigation\"><disabled>yes</disabled>");
    refusee(&avec(&t, false, &exemples::ifaces_panos(), r#"[{"op":"regle","id":"4","set":{"on":true}}]"#, false), "éteinte");
}
fn pan_complet(t: &str) -> Resultat {
    avec(exemples::PANOS, false, &exemples::ifaces_panos(), t, false)
}

#[test]
fn regle_pfsense_opnsense() {
    for (s, opn) in [(exemples::PFSENSE, false), (exemples::OPNSENSE, true)] {
        let ifs = exemples::ifaces_pf(opn);
        let nu = avec(s, false, &ifs, "[]", false);
        let j = J::lire(&nu.json().ecrire()).unwrap();
        let libres: Vec<&J> = j.get("rules").liste().iter().filter(|r| r.get("locked").texte().is_empty()).collect();
        assert!(!libres.is_empty());
        for l in &libres {
            let id = l.get("id").texte();
            let r = avec(s, false, &ifs, &format!(r#"[{{"op":"regle","id":"{id}","set":{{"dst":["198.51.100.9"],"svc":["udp/5000-5010"],"name":"Essai","comment":"vu"}}}}]"#), false);
            faites(&r);
            assert!(conf(&r).contains("IP_198.51.100.9") && conf(&r).contains("udp_5000-5010") && conf(&r).contains("\"Essai\""));
            assert_eq!(ecarts(&r), ecarts(&nu));
        }
        // Une règle liée à une redirection garde ses adresses.
        let liee = j.get("rules").liste().iter().find(|r| r.get("locked").texte().contains("redirection")).unwrap().get("id").texte().to_string();
        refusee(&avec(s, false, &ifs, &format!(r#"[{{"op":"regle","id":"{liee}","set":{{"src":["192.0.2.1"]}}}}]"#), false), "redirection");
    }
}

#[test]
fn regles_refusees() {
    let un = |id: &str, set: &str| format!(r#"[{{"op":"regle","id":"{id}","set":{set}}}]"#);
    for (id, set, m) in [
        ("77", r#"{"on":true}"#, "n'existe pas"), ("3", r#"{"src":[]}"#, "liste vide"), ("3", r#"{"src":["inconnu"]}"#, "ni un objet"), ("3", r#"{"src":["any","lan_users"]}"#, "se met seul"),
        ("3", r#"{"src":["300.1.1.1"]}"#, "illisible"), ("3", r#"{"src":["192.0.2.5/24"]}"#, "192.0.2.0/24"), ("3", r#"{"src":["192.0.2.9-192.0.2.1"]}"#, "illisible"), ("3", r#"{"src":["0.0.0.0/0"]}"#, "any"),
        ("3", r#"{"src":["192.0.2.0/33"]}"#, "illisible"), ("3", r#"{"svc":["tcp/0"]}"#, "illisible"), ("3", r#"{"svc":["tcp/70000"]}"#, "illisible"), ("3", r#"{"svc":["udp/20-10"]}"#, "illisible"), ("3", r#"{"svc":["icmp/8"]}"#, "ni un objet"),
        ("3", r#"{"svc":["lan_users"]}"#, "ni un objet"), ("3", r#"{"sif":["eth9"]}"#, "absente"), ("3", r#"{"dif":["any","in"]}"#, "se met seul"), ("3", r#"{"name":"Navigation web"}"#, "autre règle"), ("3", r#"{"name":"a\"b"}"#, "refusé"),
        // Une valeur juste et une fausse : rien n'est changé.
        ("3", r#"{"on":false,"comment":"x","src":["192.0.2.1"],"dst":["inconnu"]}"#, "ni un objet"),
        ("9", r#"{"src":["lan_users"]}"#, "utilisateurs"),
    ] {
        let r = sns(&un(id, set));
        refusee(&r, m);
        assert_eq!(textes(&r), textes(&sns("[]")), "{set}");
    }
    for (id, set, m) in [("1", r#"{"dst":["SRV-WEB"]}"#, "NAT"), ("3", r#"{"svc":["any"]}"#, "NAT"), ("1", r#"{"pass":false}"#, "NAT"), ("4", r#"{"src":["Pays-FR"]}"#, "illisible")] {
        refusee(&fgt(&un(id, set)), m);
    }
    // Nom, commentaire et journal restent permis.
    faites(&fgt(&un("1", r#"{"name":"Web","comment":"vu le 1er","log":false}"#)));
    // Valeurs déjà en place : ni changement ni refus, même sur une règle verrouillée.
    let r = fgt(&un("1", r#"{"on":true,"dst":["any"],"src":["Reseaux internes"],"sif":["internal"]}"#));
    assert_eq!((etats(&r), r.retouche.ops[0].change), (vec!["ok"], 0));
    assert_eq!(textes(&r), textes(&fgt("[]")));
}

#[test]
fn objets_ecrits_a_la_main() {
    // Une valeur déjà dans la conf reprend son objet.
    let r = sns(r#"[{"op":"regle","id":"3","set":{"src":["10.10.30.0/24","192.0.2.0/28","192.0.2.40-192.0.2.50"],"svc":["tcp/8443","udp/1000-2000","tcp/443"]}}]"#);
    faites(&r);
    let c = conf(&r);
    assert!(c.contains("set srcaddr \"lan_admin\" \"NET_192.0.2.0_28\" \"PLAGE_192.0.2.40-192.0.2.50\"") && c.contains("set service \"web_alt\" \"udp_1000-2000\" \"https\""), "{c}");
    // Le même objet créé sert deux fois, et il peut ensuite être renommé.
    let r = sns(r#"[{"op":"regle","id":"3","set":{"src":["192.0.2.1"]}},{"op":"regle","id":"8","set":{"src":["192.0.2.1"]}},{"op":"renommer","kind":"addr","from":"IP_192.0.2.1","to":"poste"}]"#);
    faites(&r);
    assert_eq!(conf(&r).matches("set srcaddr \"poste\"").count(), 2);
    assert!(r.retouche.renommes.is_empty(), "un objet créé n'a pas d'ancien nom");
    // Un nom renommé se cite par son nouveau nom, plus par l'ancien.
    let suite = |n: &str| sns(&format!(r#"[{{"op":"renommer","kind":"addr","from":"lan_admin","to":"Equipe"}},{{"op":"regle","id":"3","set":{{"src":["{n}"]}}}}]"#));
    faites(&suite("Equipe"));
    refusee(&suite("lan_admin"), "ni un objet");
    // Nom déjà pris par un objet d'une autre valeur.
    let r = avec("host,IP_192.0.2.1,198.51.100.1,,static,,\nhost,x,192.0.2.3,,static,,\n#type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,schedule,antivirus,urlfiltering,natsrctarget,natsrcport,natdsttarget,natdstport,rulename,comment\nfilter,on,pass,,x,,IP_192.0.2.1,,,ssh,,,,,,,,,R1,\n", false, &[], r#"[{"op":"regle","id":"1","set":{"src":["192.0.2.1"]}}]"#, false);
    faites(&r);
    assert!(conf(&r).contains("set srcaddr \"IP_192.0.2.1_2\""), "{}", conf(&r));
}

/// Une alerte d'accès élargi reste tant que sa cause reste.
#[test]
fn remarques_gardees_ou_retirees() {
    let t = "host,a,192.0.2.1,,static,,\nhost,b,192.0.2.2,,static,,\nservice,s,tcp,8000,,\n#type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,schedule,antivirus,urlfiltering,natsrctarget,natsrcport,natdsttarget,natdstport,rulename,comment\nfilter,on,pass,,perdu,in,b,,,s,,,,,,,,,R1,\nfilter,on,pass,,perdu,in,b,,,inconnu,,,,,,,,,R2,\n";
    let ifs = exemples::ifaces(false);
    let go = |ops: &str| avec(t, false, &ifs, ops, false);
    let elargies = |r: &Resultat| r.trace.iter().filter(|t| t.effet == "Accès élargi").map(|t| t.de.clone()).collect::<Vec<_>>();
    assert_eq!(elargies(&go("[]")), ["1", "2"]);
    // L'objet absent est remplacé : l'alerte n'a plus lieu d'être, et le rapport dit que la comparaison est impossible.
    let r = go(r#"[{"op":"regle","id":"1","set":{"src":["a"]}}]"#);
    assert_eq!(elargies(&r), ["2"]);
    assert!(r.ir.issues.iter().any(|p| p.sev == "manual" && p.lieu == "Règle 1" && p.msg.contains("peut-être plus large")));
    assert!(r.retouche.flux.ouverts.is_empty(), "{:#?}", r.retouche.flux);
    // Par « any » : aussi large que l'alerte perdue, donc un risque annoncé.
    let r = go(r#"[{"op":"regle","id":"1","set":{"src":["any"]}}]"#);
    assert!(r.risques().any(|p| p.lieu == "Règle 1" && p.msg.contains("plus large")), "{:#?}", r.ir.issues);
    // Une partie seulement est corrigée : l'alerte reste.
    assert_eq!(elargies(&go(r#"[{"op":"regle","id":"2","set":{"src":["a"]}}]"#)), ["1", "2"]);
    // Le nom et le journal n'y changent rien.
    let r = go(r#"[{"op":"regle","id":"1","set":{"name":"X","log":true}}]"#);
    assert_eq!(elargies(&r), ["1", "2"]);
    // L'élément absent peut rester cité, mais pas être ajouté ailleurs.
    assert_eq!(elargies(&go(r#"[{"op":"regle","id":"1","set":{"src":["perdu","a"]}}]"#)), ["1", "2"]);
    refusee(&go(r#"[{"op":"regle","id":"1","set":{"dst":["perdu"]}}]"#), "ni un objet");
}

#[test]
fn acces_ouvert_ou_ferme_dit() {
    // Un seul port de plus, puis un seul de moins.
    let r = sns(r#"[{"op":"regle","id":"8","set":{"svc":["tcp/443-444"]}}]"#);
    let o = &r.retouche.flux.ouverts;
    assert!(o.len() == 1 && o[0].regle == "8" && o[0].ex.contains("tcp/444"), "{o:#?}");
    // Une adresse de plus, au bord d'une plage.
    let r = avec("range,p,192.0.2.10,192.0.2.20,,,\nhost,d,198.51.100.1,,static,,\n#type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,schedule,antivirus,urlfiltering,natsrctarget,natsrcport,natdsttarget,natdstport,rulename,comment\nfilter,on,pass,,p,,d,,,ssh,,,,,,,,,R1,\n", false, &[], r#"[{"op":"regle","id":"1","set":{"src":["192.0.2.10-192.0.2.21"]}}]"#, false);
    assert!(r.retouche.flux.ouverts[0].ex.contains("192.0.2.21 vers 198.51.100.1, tcp/22"), "{:#?}", r.retouche.flux);
    let r = avec("range,p,192.0.2.10,192.0.2.20,,,\nhost,d,198.51.100.1,,static,,\n#type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,schedule,antivirus,urlfiltering,natsrctarget,natsrcport,natdsttarget,natdstport,rulename,comment\nfilter,on,pass,,p,,d,,,ssh,,,,,,,,,R1,\n", false, &[], r#"[{"op":"regle","id":"1","set":{"src":["192.0.2.10-192.0.2.19"]}}]"#, false);
    assert!(r.retouche.flux.ouverts.is_empty() && r.retouche.flux.fermes[0].ex.contains("192.0.2.20"), "{:#?}", r.retouche.flux);
    assert!(r.ir.issues.iter().any(|p| p.sev == "verify" && p.msg.starts_with("Retouche : accès fermé")));
    assert_eq!(r.risques().count(), 0);
    // Éteindre un blocage ouvre ce qu'une règle plus bas permettait.
    let r = sns(r#"[{"op":"regle","id":"6","set":{"on":false}}]"#);
    assert!(!r.retouche.flux.ouverts.is_empty() && r.risques().any(|p| p.lieu == "Règle 6"), "{:#?}", r.retouche.flux);
    // Plus large, mais déjà permis par une autre règle : dit aussi.
    let t = "host,a,192.0.2.1,,static,,\nhost,b,192.0.2.2,,static,,\n#type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,schedule,antivirus,urlfiltering,natsrctarget,natsrcport,natdsttarget,natdstport,rulename,comment\nfilter,on,pass,,any,,any,,,any,,,,,,,,,R1,\nfilter,on,pass,,a,,b,,,ssh,,,,,,,,,R2,\n";
    let r = avec(t, false, &[], r#"[{"op":"regle","id":"2","set":{"svc":["any"]}}]"#, false);
    assert!(r.retouche.flux.ouverts.is_empty() && r.ir.issues.iter().any(|p| p.msg.contains("règle plus large que dans la conf lue")), "{:#?}", r.ir.issues);
    // Une règle avant l'autre : seul le passage laissé libre s'ouvre, et il est trouvé.
    let t = "host,d,198.51.100.1,,static,,\nrange,p,192.0.2.0,192.0.2.199,,,\nhost,x,203.0.113.9,,static,,\n#type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,schedule,antivirus,urlfiltering,natsrctarget,natsrcport,natdsttarget,natdstport,rulename,comment\nfilter,on,block,,p,,d,,,any,,,,,,,,,R1,\nfilter,on,pass,,x,,d,,,ssh,,,,,,,,,R2,\n";
    let r = avec(t, false, &[], r#"[{"op":"regle","id":"2","set":{"src":["x","192.0.2.0/24"]}}]"#, false);
    assert!(r.retouche.flux.ouverts.iter().any(|v| v.regle == "2"), "{:#?}", r.retouche.flux);
}

#[test]
fn fichiers_hostiles() {
    let f = |ops: &str| format!(r#"{{"sw1tch":"retouches","version":1,"ops":{ops}}}"#);
    for (t, m) in [
        (String::new(), "JSON"), ("[]".into(), "objet JSON"), ("{}".into(), "« sw1tch »"), (r#"{"sw1tch":"retouches","version":2,"ops":[]}"#.into(), "version"), (r#"{"sw1tch":"retouches","version":1}"#.into(), "« ops »"),
        (r#"{"sw1tch":"retouches","version":1,"ops":[],"autre":1}"#.into(), "champ inconnu « autre »"), (f("{}"), "liste"), (f("[1]"), "retouche 1"), (f("[{}]"), "« op » manque"), (f(r#"[{"op":"effacer"}]"#), "inconnue « effacer »"),
        (f(r#"[{"op":"renommer","kind":"addr","from":"a","to":"b","plus":1}]"#), "champ inconnu « plus »"), (f(r#"[{"op":"renommer","kind":"nat","from":"a","to":"b"}]"#), "sorte"), (f(r#"[{"op":"renommer","kind":"addr","from":"a"}]"#), "« to » manque"),
        (f(r#"[{"op":"renommer","kind":"addr","from":"a","from":"c","to":"b"}]"#), "deux fois"), (f(r#"[{"op":"renommer","kind":"addr","from":["a"],"to":"b"}]"#), "texte"), (f(r#"[{"op":"fusionner","kind":"rule","keep":"a","drop":["b"]}]"#), "ne se fusionne pas"),
        (f(r#"[{"op":"fusionner","kind":"addr","keep":"a","drop":[]}]"#), "« drop »"), (f(r#"[{"op":"fusionner-tout"}]"#), "« kinds »"), (f(r#"[{"op":"renommer-lot","kinds":["addr"],"case":"Title"}]"#), "upper"),
        (f(r#"[{"op":"regle","id":"1","set":{}}]"#), "vide"), (f(r#"[{"op":"regle","id":"1","set":{"on":"oui"}}]"#), "true ou false"), (f(r#"[{"op":"regle","id":"1","set":{"src":"a"}}]"#), "liste de noms"), (f(r#"[{"op":"regle","id":"1","set":{"src":[1]}}]"#), "liste de noms"),
        (f(r#"[{"op":"regle","id":"1","set":{"rang":1}}]"#), "champ inconnu « rang »"), (f(r#"[{"op":"regle","id":"1"}]"#), "objet JSON"), (f(&format!(r#"[{{"op":"renommer","kind":"addr","from":"a","to":"{}"}}]"#, "x".repeat(2000))), "dépasse"),
        (f(&format!("[{}]", vec!["{}"; 5001].join(","))), "trop de retouches"), (f(&format!("[{}]", vec![r#"{"op":"fusionner-tout","kinds":["addr"]}"#; 201].join(","))), "en lot"),
    ] {
        let e = lire_fichier(&t).expect_err(&t);
        assert!(e.contains(m), "« {m} » attendu : {e}");
    }
    // Lisibles, mais absurdes : refusées une par une, sans panique, et la conf ne change pas.
    let mauvais = ["", "\u{0}", "\u{202e}x", "é", "💥", "v", "9v", "-", "1.1.1.1/", "/", "tcp/", "1.1.1.1-", "..", "a,b", "\r\nend\r\nconfig system admin"];
    for s in sources() {
        let nu = avec(s.texte, s.fgt, &s.ifaces, "[]", false);
        let t = |x: &str| J::T(x.into()).ecrire();
        let mut l = vec![];
        for m in mauvais.iter().filter(|m| !m.is_empty()) {
            l.push(format!(r#"{{"op":"renommer","kind":"addr","from":{},"to":{}}}"#, t(m), t(m)));
            l.push(format!(r#"{{"op":"regle","id":{},"set":{{"on":false}}}}"#, t(m)));
            l.push(format!(r#"{{"op":"regle","id":"1","set":{{"src":[{}],"svc":[{}]}}}}"#, t(m), t(m)));
            l.push(format!(r#"{{"op":"fusionner","kind":"svc","keep":{},"drop":[{}]}}"#, t(m), t(m)));
        }
        let r = avec(s.texte, s.fgt, &s.ifaces, &format!("[{}]", l.join(",")), false);
        assert!(etats(&r).iter().all(|e| *e == "refused"), "{}", s.nom);
        assert_eq!(textes(&nu), textes(&r), "{}", s.nom);
    }
    // Un commentaire ne sort pas de sa ligne.
    let r = sns(r#"[{"op":"regle","id":"3","set":{"comment":"a\"\nend\nconfig system admin\n"}}]"#);
    faites(&r);
    assert!(!conf(&r).lines().any(|l| l.trim() == "config system admin"));
}

#[test]
fn json_de_l_interface() {
    let r = sns(r#"[{"op":"regle","id":"3","set":{"log":true}},{"op":"renommer","kind":"addr","from":"srv_web","to":"Site"}]"#);
    let j = J::lire(&r.json().ecrire()).unwrap();
    let o = j.get("objects").liste().iter().find(|o| o.get("name").texte() == "Site").unwrap();
    assert!(o.get("kind").texte() == "addr" && o.get("value").texte() == "172.16.10.10" && matches!(o.get("uses"), J::N(n) if *n >= 2.0) && !o.get("auto").vrai());
    assert!(j.get("objects").liste().iter().any(|o| o.get("name").texte() == "ssh" && o.get("auto").vrai()));
    let g = j.get("objects").liste().iter().find(|o| o.get("name").texte() == "g_internes").unwrap();
    assert_eq!(g.get("members").liste().len(), 2);
    let regle = |id: &str| j.get("rules").liste().iter().find(|r| r.get("id").texte() == id).unwrap();
    assert!(regle("3").get("edited").vrai() && regle("3").get("log").vrai() && !regle("2").get("edited").vrai());
    assert!(regle("9").get("locked").texte().contains("utilisateurs") && regle("3").get("locked").texte().is_empty());
    assert!(regle("9").get("free").liste().iter().any(|x| x.texte() == "on") && regle("3").get("free").liste().is_empty());
    assert!(matches!(j.get("edits").get("flows").get("n"), J::N(n) if *n > 50.0));
}

/// Un nom cité sans être défini ne peut pas être donné à un autre objet.
#[test]
fn citation_perdue() {
    let t = "host,a,192.0.2.1,,static,,\nhost,b,192.0.2.2,,static,,\n#type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport\nfilter,on,pass,,perdu,,b,,,ssh\nfilter,on,pass,,IP_192.0.2.7,,b,,,ssh\nfilter,on,pass,,a,,b,,,ssh\n";
    let go = |o: &str| avec(t, false, &[], o, false);
    refusee(&go(r#"[{"op":"renommer","kind":"addr","from":"a","to":"perdu"}]"#), "sans y être défini");
    refusee(&go(r#"[{"op":"renommer-lot","kinds":["addr"],"find":"a","replace":"perdu","only":["a"]}]"#), "sans y être défini");
    let r = go(r#"[{"op":"regle","id":"3","set":{"src":["192.0.2.7"]}}]"#);
    faites(&r);
    assert!(conf(&r).contains("set srcaddr \"IP_192.0.2.7_2\""), "{}", conf(&r));
}

/// Groupes partagés sur quarante niveaux, puis beaucoup de règles : la réponse reste rapide.
#[test]
fn grosses_confs() {
    let mut t = String::from("host,a,192.0.2.1,,static,,\n");
    for i in 0..40 {
        let s = |x: &str| if i == 39 { "a".to_string() } else { format!("g{}{x}", i + 1) };
        for c in ["x", "y"] {
            t += &format!("group,g{i}{c},\"{},{}\",\n", s("x"), s("y"));
        }
    }
    t += "#type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport\n";
    for i in 0..1500 {
        t += &format!("filter,on,pass,,g0x,,any,,,{}\n", if i % 2 == 0 { "ssh" } else { "https" });
    }
    let d = std::time::Instant::now();
    let r = avec(&t, false, &[], r#"[{"op":"fusionner-tout","kinds":["agrp"]},{"op":"regle","id":"700","set":{"src":["a"]}}]"#, false);
    faites(&r);
    assert!(d.elapsed().as_secs() < 30, "{:?}", d.elapsed());
}

/// Un service de l'utilisateur nommé comme un service créé d'office garde sa valeur, et l'autre la sienne.
#[test]
fn nom_de_service_trompeur() {
    let mut ir = sw1tch::modele::Ir::default();
    let a = |p| vec![sw1tch::modele::Atom::new(6, p, p)];
    ir.svc.set("tcp_443", sw1tch::modele::Svc::new("tcp_443", a(53), ""));
    assert_eq!(ir.nouveau_svc("tcp_443", a(443)), "tcp_443_2");
    assert_eq!(ir.nouveau_svc("tcp_443", a(443)), "tcp_443_2");
    assert_eq!(ir.nouveau_svc("tcp_443", a(53)), "tcp_443");
}

/* ---------- VDOM, serveur et commande ---------- */

fn deux_vdoms() -> String {
    let corps = |n: usize, plus: &str| format!("config firewall address\n    edit \"Serveur\"\n        set subnet 192.0.2.{n} 255.255.255.255\n    next\n    edit \"Seul_{n}\"\n        set subnet 198.51.100.{n} 255.255.255.255\n    next\nend\nconfig firewall policy\n    edit 1\n        set name \"regle-{n}\"\n        set srcintf \"any\"\n        set dstintf \"any\"\n        set action accept\n        set srcaddr \"Serveur\"\n        set dstaddr \"Seul_{n}\"\n        set schedule \"always\"\n        set service \"HTTPS\"\n    next\nend\n{plus}");
    format!("config vdom\nedit root\nnext\nedit client\nnext\nend\nconfig global\nconfig system global\n    set hostname \"FW\"\nend\nend\nconfig vdom\nedit root\n{}end\nconfig vdom\nedit client\n{}end\n", corps(1, ""), corps(2, ""))
}

#[test]
fn plusieurs_vdoms() {
    let t = deux_vdoms();
    let lot = |o: &str| sw1tch::vdom::convertir_tous(&t, &Options { retouches: ops(o), ..Default::default() });
    let l = lot(r#"[{"op":"renommer","kind":"addr","from":"Serveur","to":"srv"},{"op":"renommer","kind":"addr","from":"Seul_2","to":"deux"},{"op":"regle","id":"1","vdom":"client","set":{"on":false}},{"op":"renommer","kind":"addr","from":"Nulle","to":"x"},{"op":"renommer","kind":"addr","vdom":"autre","from":"Serveur","to":"x"},{"op":"renommer","kind":"addr","vdom":"root","from":"Seul_2","to":"x"}]"#);
    let (a, b) = (&l.vdoms[0].r, &l.vdoms[1].r);
    assert_eq!((l.vdoms[0].nom.as_str(), l.vdoms[1].nom.as_str()), ("root", "client"));
    // Seul_2 n'existe que dans « client », Nulle nulle part ; le dernier VDOM nommé n'existe pas.
    assert_eq!(etats(a), ["ok", "ok", "ok", "refused", "refused", "refused"], "{:#?}", a.retouche.ops);
    assert_eq!(etats(b), ["ok", "ok", "ok", "refused", "refused", "ok"], "{:#?}", b.retouche.ops);
    assert!(conf(a).contains("name=srv ") && conf(b).contains("name=srv ") && conf(b).contains("name=deux "));
    assert!(conf(a).contains("state=on") && !conf(b).contains("state=on"));
    assert!(!a.ir.issues.iter().any(|p| p.lieu == "Retouche 2") && a.ir.issues.iter().any(|p| p.lieu == "Retouche 4"));
    // Un seul VDOM converti : celui de l'option, ou le premier.
    let r = convertir(&t, true, &Options { vdom: "client".into(), retouches: ops(r#"[{"op":"regle","id":"1","vdom":"client","set":{"on":false}},{"op":"regle","id":"1","vdom":"root","set":{"on":false}}]"#), ..Default::default() });
    assert_eq!((etats(&r), r.retouche.ops[1].change), (vec!["ok", "ok"], 0));
}

fn demande(port: u16, chemin: &str, corps: &str) -> (String, J) {
    let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(c, "POST {chemin} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{corps}", corps.len()).unwrap();
    let mut s = String::new();
    c.read_to_string(&mut s).unwrap();
    let (t, c) = s.split_once("\r\n\r\n").unwrap();
    (t.lines().next().unwrap().into(), J::lire(c).unwrap())
}

#[test]
fn api() {
    let l = sw1tch::serveur::ecouter(0).unwrap();
    let p = l.local_addr().unwrap().port();
    std::thread::spawn(|| sw1tch::serveur::servir(l));
    let corps = |t: &str, o: &str| format!(r#"{{"text":{},"dir":"fgt","ifaces":[],"edits_ops":{o}}}"#, J::T(t.into()).ecrire());
    let op = r#"[{"op":"renommer","kind":"addr","from":"Serveur","to":"srv"}]"#;
    let (c, j) = demande(p, "/api/convertir", &corps(&deux_vdoms(), op));
    assert!(c.contains("200") && j.get("res").get("edits").get("renamed").liste()[0].get("to").texte() == "srv");
    let (c, j) = demande(p, "/api/vdoms", &corps(&deux_vdoms(), op));
    assert!(c.contains("200"));
    for v in j.get("vdoms").liste() {
        assert_eq!(v.get("edits").get("ops").liste()[0].get("state").texte(), "ok");
        assert!(!v.get("objects").liste().is_empty() && !v.get("rules").liste().is_empty());
    }
    // Une liste mal écrite, ou là où elle ne sert pas : une erreur, pas un oubli.
    for (chemin, o) in [("/api/convertir", r#"[{"op":"x"}]"#), ("/api/vdoms", r#"{"op":"x"}"#), ("/api/fgt-fgt", op), ("/api/adc", op), ("/api/apm", op)] {
        let (c, j) = demande(p, chemin, &corps(exemples::FORTIGATE, o));
        assert!(c.contains("400") && j.get("erreur").texte().len() + j.get("error").texte().len() > 10, "{chemin} : {c} {j:?}");
    }
}

struct Dossier(PathBuf);
impl Drop for Dossier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
#[test]
fn commande() {
    let d = Dossier(std::env::temp_dir().join(format!("sw1tch-retouche-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&d.0);
    std::fs::create_dir_all(&d.0).unwrap();
    let ecrit = |n: &str, t: &str| std::fs::write(d.0.join(n), t).unwrap();
    ecrit("conf.txt", "host,a,192.0.2.1,,static,,\nhost,b,192.0.2.2,,static,,\n#type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,schedule,antivirus,urlfiltering,natsrctarget,natsrcport,natdsttarget,natdstport,rulename,comment\nfilter,on,pass,log,a,,b,,,ssh,,,,,,,,,R1,\n");
    ecrit("fgt.txt", exemples::FORTIGATE);
    ecrit("vdoms.txt", &deux_vdoms());
    let f = |o: &str| format!(r#"{{"sw1tch":"retouches","version":1,"ops":[{o}]}}"#);
    ecrit("nom.json", &f(r#"{"op":"renommer","kind":"addr","from":"a","to":"poste"}"#));
    ecrit("refus.json", &f(r#"{"op":"renommer","kind":"addr","from":"zzz","to":"poste"}"#));
    ecrit("large.json", &f(r#"{"op":"regle","id":"1","set":{"src":["any"]}}"#));
    ecrit("faux.json", r#"{"sw1tch":"retouches","version":9,"ops":[]}"#);
    ecrit("serveur.json", &f(r#"{"op":"renommer","kind":"addr","from":"Serveur","to":"srv"}"#));
    let go = |args: &str| {
        let o = Command::new(env!("CARGO_BIN_EXE_sw1tch")).current_dir(&d.0).args(args.split(' ')).output().unwrap();
        (o.status.code().unwrap(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
    };
    let lu = |n: &str| std::fs::read_to_string(d.0.join(n)).unwrap();
    let (c0, _) = go("convertir conf.txt --sortie s0");
    let (c, m) = go("convertir conf.txt --retouches nom.json --sortie s1");
    assert_eq!(c, c0, "{m}");
    assert!(lu("s1/rapport-migration.csv").contains("\"Retouche\""));
    let noms: HashSet<String> = std::fs::read_dir(d.0.join("s1")).unwrap().flatten().map(|e| std::fs::read_to_string(e.path()).unwrap()).collect();
    assert!(noms.iter().any(|t| t.contains("edit \"poste\"")));
    let (c, m) = go("convertir conf.txt --retouches refus.json --sortie s2");
    assert!(c == 2 && m.contains("retouche(s) refusée(s)") && m.contains("zzz"), "{c} {m}");
    let (c, m) = go("convertir conf.txt --retouches large.json --sortie s3");
    assert!(c == 2 && m.contains("accès ouvert"), "{c} {m}");
    let (c, m) = go("convertir conf.txt --retouches faux.json --sortie s4");
    assert!(c == 1 && m.contains("faux.json") && m.contains("version") && !d.0.join("s4").exists(), "{c} {m}");
    assert_eq!(go("convertir conf.txt --retouches").0, 1);
    let (c, m) = go("convertir fgt.txt --vers fortigate --retouches nom.json --sortie s5");
    assert!(c == 1 && m.contains("pas encore possible"), "{c} {m}");
    // Le même fichier pour tous les VDOM.
    go("convertir vdoms.txt --retouches serveur.json --sortie s6");
    for v in ["root", "client"] {
        assert!(std::fs::read_dir(d.0.join("s6").join(v)).unwrap().flatten().any(|e| std::fs::read_to_string(e.path()).unwrap().contains("name=srv ")), "{v}");
    }
}

/* ---------- accès ouverts : rien ne doit échapper ---------- */

/// Juge indépendant : règles simples, rejouées point par point sur toutes les bornes, avec toutes les interfaces.
mod juge {
    pub const IFS: [&str; 3] = ["out", "in", "dmz"];
    pub const TOUS: u32 = u32::MAX;
    const fn ip(a: u32, b: u32, c: u32, d: u32) -> u32 {
        a << 24 | b << 16 | c << 8 | d
    }
    /// Nom, première et dernière adresse. Tous sont des réseaux ou des hôtes, pour s'écrire chez chacun.
    pub const OBJ: [(&str, u32, u32); 9] = [
        ("LANU", ip(10, 10, 20, 0), 24), ("LANA", ip(10, 10, 30, 0), 24), ("PC", ip(10, 10, 20, 9), 32), ("SRV", ip(172, 16, 10, 77), 32), ("SRV2", ip(172, 16, 10, 80), 32),
        ("ZDMZ", ip(172, 16, 10, 0), 24), ("BAD", ip(198, 51, 100, 0), 24), ("BAD1", ip(198, 51, 100, 7), 32), ("PRIV", ip(10, 0, 0, 0), 8),
    ];
    pub const SVC: [(&str, u32, u32, u32); 4] = [("WEBS", 6, 443, 443), ("APP", 6, 8123, 8123), ("RNG", 6, 8000, 8200), ("DNSU", 17, 53, 53)];
    /// Adresse et préfixe de chaque interface.
    const RES: [(u32, u32); 3] = [(ip(203, 0, 113, 2), 29), (ip(10, 10, 0, 1), 16), (ip(172, 16, 10, 1), 24)];
    #[derive(Clone, Debug, PartialEq)]
    pub struct R {
        pub id: String,
        pub on: bool,
        pub pass: bool,
        /// Interface ; 9 : toutes.
        pub si: usize,
        pub di: usize,
        /// Objets ; vide : tout.
        pub src: Vec<usize>,
        pub dst: Vec<usize>,
        pub nie: bool,
        pub svc: Vec<usize>,
    }
    pub fn plage(a: u32, l: u32) -> (u32, u32) {
        (a, (a as u64 + (1u64 << (32 - l)) - 1) as u32)
    }
    fn dans(l: &[usize], n: u32) -> bool {
        l.is_empty() || l.iter().any(|i| { let (a, b) = plage(OBJ[*i].1, OBJ[*i].2); n >= a && n <= b })
    }
    fn decide(l: &[R], defaut: bool, (s, si): (u32, usize), (d, di): (u32, usize), (p, n): (u32, u32)) -> bool {
        l.iter().find(|r| {
            r.on && (r.si == 9 || r.si == si) && (r.di == 9 || r.di == di) && dans(&r.src, s) != r.nie && dans(&r.dst, d) && (r.svc.is_empty() || r.svc.iter().any(|i| SVC[*i].1 == p && n >= SVC[*i].2 && n <= SVC[*i].3))
        }).map_or(defaut && si == di, |r| r.pass)
    }
    fn direct(s: u32, d: u32, i: usize) -> bool {
        let (a, l) = RES[i];
        let m = TOUS << (32 - l);
        s & m == a & m && d & m == a & m && d != a
    }
    /// Un réseau interne raccordé n'est joint que par son interface. En source, il peut aussi arriver par la route par défaut.
    fn chemin(n: u32, i: usize, source: bool) -> bool {
        source && i == 0 || (1..RES.len()).all(|k| { let m = TOUS << (32 - RES[k].1); n & m != RES[k].0 & m || i == k })
    }
    /// Un flux bloqué avant et permis après, s'il en existe un. `interne` : les flux d'une zone à elle-même passent par défaut.
    pub fn ouvert(a: &[R], b: &[R], interne: bool) -> Option<String> {
        let mut pts: Vec<u32> = OBJ.iter().flat_map(|o| { let (x, y) = plage(o.1, o.2); [x, y, y + 1] }).chain([ip(10, 10, 0, 1), ip(10, 10, 0, 2), ip(172, 16, 10, 1), ip(203, 0, 113, 2), ip(203, 0, 113, 3), ip(8, 8, 8, 8), ip(9, 9, 9, 9)]).collect();
        pts.sort();
        pts.dedup();
        let ports: Vec<(u32, u32)> = SVC.iter().flat_map(|s| [(s.1, s.2), (s.1, s.3), (s.1, s.3 + 1)]).chain([(6, 22), (17, 40000), (1, 8)]).collect();
        for &s in &pts {
            for &d in &pts {
                for si in 0..3 {
                    for di in 0..3 {
                        if !chemin(s, si, true) || !chemin(d, di, false) || si == di && direct(s, d, si) {
                            continue;
                        }
                        for &p in &ports {
                            if !decide(a, interne, (s, si), (d, di), p) && decide(b, interne, (s, si), (d, di), p) {
                                return Some(format!("{s:x} vers {d:x}, {p:?}, {si} {di}"));
                            }
                        }
                    }
                }
            }
        }
        None
    }
}
use juge::{IFS, OBJ, R, SVC};

const ENTETE_FGT: &str = "#config-version=FGT60F-7.4.4-FW-build2662-240514:opmode=0:vdom=0:user=admin\n";
fn ecrire_fgt(l: &[R]) -> String {
    let mut t = format!("{ENTETE_FGT}config system interface\n edit \"out\"\n  set ip 203.0.113.2 255.255.255.248\n  set role wan\n next\n edit \"in\"\n  set ip 10.10.0.1 255.255.0.0\n  set role lan\n next\n edit \"dmz\"\n  set ip 172.16.10.1 255.255.255.0\n  set role dmz\n next\nend\nconfig router static\n edit 1\n  set gateway 203.0.113.1\n  set device \"out\"\n next\nend\nconfig firewall address\n");
    for (n, a, l) in OBJ {
        t += &format!(" edit \"{n}\"\n  set subnet {}/{l}\n next\n", std::net::Ipv4Addr::from(a));
    }
    t += "end\nconfig firewall service custom\n";
    for (n, p, a, b) in SVC {
        t += &format!(" edit \"{n}\"\n  set {}-portrange {a}-{b}\n next\n", if p == 6 { "tcp" } else { "udp" });
    }
    t += "end\nconfig firewall policy\n";
    let noms = |l: &[usize], f: &dyn Fn(usize) -> &'static str, tout: &str| if l.is_empty() { format!("\"{tout}\"") } else { l.iter().map(|i| format!("\"{}\"", f(*i))).collect::<Vec<_>>().join(" ") };
    for r in l {
        let i = |n: usize| IFS.get(n).copied().unwrap_or("any");
        t += &format!(" edit {}\n  set srcintf \"{}\"\n  set dstintf \"{}\"\n  set srcaddr {}\n  set dstaddr {}\n  set schedule \"always\"\n  set service {}\n{}{}{} next\n",
            r.id, i(r.si), i(r.di), noms(&r.src, &|i| OBJ[i].0, "all"), noms(&r.dst, &|i| OBJ[i].0, "all"), noms(&r.svc, &|i| SVC[i].0, "ALL"),
            if r.pass { "  set action accept\n" } else { "" }, if r.on { "" } else { "  set status disable\n" }, if r.nie { "  set srcaddr-negate enable\n" } else { "" });
    }
    t + "end\n"
}
fn ecrire_sns(l: &[R]) -> String {
    let mut t = String::new();
    for (n, a, l) in OBJ {
        let ip = std::net::Ipv4Addr::from(a);
        t += &if l == 32 { format!("host,{n},{ip},,static,,\n") } else { format!("network,{n},{ip},{},{l},,,\n", std::net::Ipv4Addr::from(u32::MAX << (32 - l))) };
    }
    for (n, p, a, b) in SVC {
        t += &format!("service,{n},{},{a},{},\n", if p == 6 { "tcp" } else { "udp" }, if a == b { String::new() } else { b.to_string() });
    }
    t += "#type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport\n";
    let noms = |l: &[usize]| if l.is_empty() { "any".to_string() } else { format!("\"{}\"", l.iter().map(|i| OBJ[*i].0).collect::<Vec<_>>().join(",")) };
    for r in l {
        let i = |n: usize| IFS.get(n).copied().unwrap_or("");
        t += &format!("filter,{},{},,{}{},{},{},{},,{}\n", if r.on { "on" } else { "off" }, if r.pass { "pass" } else { "block" }, if r.nie { "!" } else { "" }, noms(&r.src), i(r.si), noms(&r.dst), i(r.di),
            if r.svc.is_empty() { "any".to_string() } else { format!("\"{}\"", r.svc.iter().map(|i| SVC[*i].0).collect::<Vec<_>>().join(",")) });
    }
    t
}
fn ecrire_panos(l: &[R]) -> String {
    let zone = |n: usize| ["untrust", "trust", "dmz"].get(n).copied().unwrap_or("any");
    let membres = |t: &str, l: Vec<&str>| format!("<{t}>{}</{t}>", if l.is_empty() { "<member>any</member>".to_string() } else { l.iter().map(|x| format!("<member>{x}</member>")).collect() });
    let (d, f) = (exemples::PANOS.find("<nat>").unwrap(), exemples::PANOS.find("</nat>").unwrap() + 6);
    let t = format!("{}{}", &exemples::PANOS[..d], &exemples::PANOS[f..]);
    let remplace = |t: String, a: &str, b: &str, par: String| { let (i, j) = (t.find(a).unwrap() + a.len(), t.rfind(b).unwrap()); format!("{}{par}{}", &t[..i], &t[j..]) };
    let regles = l.iter().map(|r| format!("<entry name=\"r{}\">{}{}{}{}{}{}<application><member>any</member></application><action>{}</action>{}</entry>", r.id,
        membres("from", if r.si == 9 { vec![] } else { vec![zone(r.si)] }), membres("to", if r.di == 9 { vec![] } else { vec![zone(r.di)] }), membres("source", r.src.iter().map(|i| OBJ[*i].0).collect()), membres("destination", r.dst.iter().map(|i| OBJ[*i].0).collect()),
        membres("service", r.svc.iter().map(|i| SVC[*i].0).collect()), if r.nie { "<negate-source>yes</negate-source>" } else { "" }, if r.pass { "allow" } else { "deny" }, if r.on { "" } else { "<disabled>yes</disabled>" })).collect::<String>();
    let t = remplace(t, "<security><rules>", "</rules></security>", regles);
    let (v, objets) = (t.find("<vsys>").unwrap(), OBJ.iter().map(|(n, a, l)| format!("<entry name=\"{n}\"><ip-netmask>{}/{l}</ip-netmask></entry>", std::net::Ipv4Addr::from(*a))).collect::<String>());
    let services = SVC.iter().map(|(n, p, a, b)| { let p = if *p == 6 { "tcp" } else { "udp" }; format!("<entry name=\"{n}\"><protocol><{p}><port>{a}-{b}</port></{p}></protocol></entry>") }).collect::<String>();
    let (tete, corps) = t.split_at(v);
    format!("{tete}{}", corps.replacen("<address>", &format!("<address>{objets}"), 1).replacen("<service>", &format!("<service>{services}"), 1))
}
fn ecrire_pf(l: &[R]) -> String {
    let mut t = String::from("<?xml version=\"1.0\"?><pfsense><version>22.9</version><system><hostname>x</hostname></system><interfaces><wan><enable/><if>em0</if><ipaddr>203.0.113.2</ipaddr><subnet>29</subnet></wan><lan><enable/><if>em1</if><ipaddr>10.10.0.1</ipaddr><subnet>16</subnet></lan><opt1><enable/><descr>DMZ</descr><if>em2</if><ipaddr>172.16.10.1</ipaddr><subnet>24</subnet></opt1></interfaces><aliases>");
    for (n, a, l) in OBJ {
        t += &format!("<alias><name>{n}</name><type>network</type><address>{}/{l}</address></alias>", std::net::Ipv4Addr::from(a));
    }
    t += "</aliases><filter>";
    for r in l {
        let adr = |l: &[usize]| l.first().map_or("<any/>".to_string(), |i| format!("<address>{}</address>", OBJ[*i].0));
        let (proto, port) = r.svc.first().map_or((String::new(), String::new()), |i| (format!("<protocol>{}</protocol>", if SVC[*i].1 == 6 { "tcp" } else { "udp" }), format!("<port>{}-{}</port>", SVC[*i].2, SVC[*i].3)));
        t += &format!("<rule><type>{}</type><interface>{}</interface><ipprotocol>inet</ipprotocol>{proto}<source>{}{}</source><destination>{}{port}</destination><descr>r{}</descr>{}</rule>",
            if r.pass { "pass" } else { "block" }, ["wan", "lan", "opt1"][r.si], adr(&r.src), if r.nie { "<not/>" } else { "" }, adr(&r.dst), r.id, if r.on { "" } else { "<disabled/>" });
    }
    t + "</filter></pfsense>"
}
fn alerte(r: &Resultat) -> Vec<String> {
    r.risques().filter(|p| p.msg.contains("Retouche : ")).map(|p| format!("{} {}", p.lieu, p.msg)).collect()
}
#[derive(Clone, Copy, PartialEq, Debug)]
enum Genre {
    Fgt,
    Sns,
    Pf,
    Panos,
}
impl Genre {
    fn ecrire(self, l: &[R]) -> String {
        match self {
            Genre::Fgt => ecrire_fgt(l),
            Genre::Sns => ecrire_sns(l),
            Genre::Pf => ecrire_pf(l),
            Genre::Panos => ecrire_panos(l),
        }
    }
    fn lire(self, l: &[R], ops: &str) -> Resultat {
        let ifs = match self { Genre::Sns => exemples::ifaces(false), Genre::Panos => exemples::ifaces_panos(), _ => vec![] };
        avec(&self.ecrire(l), self == Genre::Fgt, &ifs, ops, false)
    }
    fn iface(self, n: usize) -> &'static str {
        match self {
            Genre::Panos => ["ethernet1/1", "ethernet1/2", "ethernet1/3.20"].get(n).copied().unwrap_or("any"),
            _ => IFS.get(n).copied().unwrap_or("any"),
        }
    }
}
/// Blocage vers tout, autorisation plus bas, règles sans rapport autour, puis un champ changé. Le moteur doit alerter quand
/// le juge trouve un flux ouvert, et se taire quand il n'y en a aucun.
fn tirage(genre: Genre, graine: u64, tours: usize) {
    let mut h = Tirage(graine);
    let (mut ouverts, mut muets, mut rates, mut faux, mut refus) = (0, 0, vec![], vec![], 0);
    for tour in 0..tours {
        let liste = |h: &mut Tirage, tout: usize, n: usize| if h.n(10) < tout { vec![] } else { let mut l = vec![h.n(n)]; if genre != Genre::Pf && h.n(4) == 0 { let x = h.n(n); if x != l[0] { l.push(x) } } l };
        let regle = |h: &mut Tirage, id: usize| {
            let si = if genre == Genre::Pf { h.n(3) } else { [9, 0, 1, 2][h.n(4)] };
            let di = if genre == Genre::Pf { 9 } else { [9, 0, 1, 2][h.n(4)] };
            let src = liste(h, 3, OBJ.len());
            R { id: id.to_string(), on: h.n(8) > 0, pass: h.n(2) == 0, si, di, nie: !src.is_empty() && h.n(10) == 0, src, dst: liste(h, 3, OBJ.len()), svc: liste(h, 4, SVC.len()) }
        };
        let n = [2, 3, 5, 9][h.n(4)];
        let mut a: Vec<R> = (1..=n).map(|i| regle(&mut h, i)).collect();
        let k = h.n(n - 1);
        if h.n(3) > 0 {
            // Le cas visé : un blocage vers tout, une autorisation large plus bas.
            (a[k].pass, a[k].dst, a[k].on) = (false, vec![], h.n(6) > 0);
            let j = k + 1 + h.n(n - k - 1);
            (a[j].pass, a[j].src, a[j].nie, a[j].on) = (true, vec![], false, true);
        }
        let premiere = if h.n(4) > 0 { k } else { h.n(n) };
        let autre = h.n(n);
        // Une fois sur trois, deux règles changent ensemble.
        let changees = if h.n(3) == 0 && autre != premiere { vec![premiere, autre] } else { vec![premiere] };
        let mut b = a.clone();
        let mut liste_ops = vec![];
        for q in changees {
            let neuf = regle(&mut h, 0);
            let noms = |l: &[usize], f: &dyn Fn(usize) -> &'static str| if l.is_empty() { "\"any\"".to_string() } else { l.iter().map(|i| format!("\"{}\"", f(*i))).collect::<Vec<_>>().join(",") };
            let set = match h.n(if genre == Genre::Pf { 6 } else { 8 }) {
                0 | 1 => { b[q].on = !a[q].on; format!("\"on\":{}", b[q].on) }
                2 => { b[q].pass = !a[q].pass; format!("\"pass\":{}", b[q].pass) }
                3 => { b[q].src = neuf.src; b[q].nie &= !b[q].src.is_empty(); format!("\"src\":[{}]", noms(&b[q].src, &|i| OBJ[i].0)) }
                4 => { b[q].dst = neuf.dst; format!("\"dst\":[{}]", noms(&b[q].dst, &|i| OBJ[i].0)) }
                5 => { b[q].svc = neuf.svc; format!("\"svc\":[{}]", noms(&b[q].svc, &|i| if genre == Genre::Pf { ["tcp/443", "tcp/8123", "tcp/8000-8200", "udp/53"][i] } else { SVC[i].0 })) }
                6 => { b[q].si = neuf.si; format!("\"sif\":[\"{}\"]", genre.iface(neuf.si)) }
                _ => { b[q].di = neuf.di; format!("\"dif\":[\"{}\"]", genre.iface(neuf.di)) }
            };
            liste_ops.push(format!(r#"{{"op":"regle","id":"{}","set":{{{set}}}}}"#, if genre == Genre::Pf { id_pf(&a, q) } else { a[q].id.clone() }));
        }
        let op = format!("[{}]", liste_ops.join(","));
        let r = genre.lire(&a, &op);
        if r.retouche.refusees() > 0 {
            refus += 1;
            continue;
        }
        let (vrai, dit) = (juge::ouvert(&a, &b, genre == Genre::Panos), alerte(&r));
        match &vrai {
            Some(x) if dit.is_empty() => rates.push(format!("tour {tour}, {x} : {op}\n{a:#?}")),
            None if !dit.is_empty() => faux.push(format!("tour {tour} : {op} {dit:?}\n{a:#?}")),
            Some(_) => ouverts += 1,
            None => muets += 1,
        }
    }
    println!("{genre:?} : {ouverts} ouvertures vues, {} manquées, {muets} sans effet, {} fausses alertes, {refus} refus", rates.len(), faux.len());
    assert!(rates.is_empty(), "{} manquées\n{}", rates.len(), rates[0]);
    assert!(faux.is_empty(), "{} fausses\n{}", faux.len(), faux[0]);
    assert!(ouverts > tours / 10 && muets > tours / 10, "{ouverts} {muets} {refus}");
}
/// Identifiant donné par la lecture pfSense à la règle de rang `q`.
fn id_pf(l: &[R], q: usize) -> String {
    let r = Genre::Pf.lire(l, "[]");
    let nom = format!("r{}", l[q].id);
    r.lu.rules.iter().find(|x| x.name == nom || x.comment == nom).unwrap_or_else(|| panic!("{nom} absente : {:?}", r.lu.rules.iter().map(|x| (&x.id, &x.name, &x.comment)).collect::<Vec<_>>())).id.clone()
}
#[test]
fn ouvertures_fortigate() {
    tirage(Genre::Fgt, 21, 1500);
}
#[test]
fn ouvertures_stormshield() {
    tirage(Genre::Sns, 22, 1500);
}
#[test]
fn ouvertures_pfsense() {
    tirage(Genre::Pf, 23, 1500);
}
#[test]
fn ouvertures_palo_alto() {
    tirage(Genre::Panos, 24, 1500);
}

fn simple(id: usize, pass: bool, si: usize, di: usize, src: &[usize], dst: &[usize], svc: &[usize]) -> R {
    R { id: id.to_string(), on: true, pass, si, di, src: src.to_vec(), dst: dst.to_vec(), nie: false, svc: svc.to_vec() }
}
/// Blocage éteint, réduit ou changé en autorisation, avec ou sans cent règles sans rapport, sur les quatre sources.
#[test]
fn blocage_leve() {
    let (srv, bad, lanu) = (3, 6, 0);
    for genre in [Genre::Fgt, Genre::Sns, Genre::Pf, Genre::Panos] {
        for plus in [0, 100] {
            let di = if genre == Genre::Pf { 9 } else { 2 };
            let mut l = vec![simple(1, false, 0, di, &[bad], &[], &[]), simple(2, true, 0, di, &[], &[srv], &[0])];
            l.extend((0..plus).map(|i| simple(3 + i, true, 1, di, &[lanu], &[4], &[1])));
            let id = if genre == Genre::Pf { id_pf(&l, 0) } else { "1".into() };
            let go = |set: &str| genre.lire(&l, &format!(r#"[{{"op":"regle","id":"{id}","set":{set}}}]"#));
            for set in [r#"{"on":false}"#, r#"{"pass":true}"#, r#"{"src":["BAD1"]}"#, r#"{"dst":["SRV2"]}"#, r#"{"svc":["tcp/8123"]}"#] {
                let r = go(set);
                faites(&r);
                assert!(alerte(&r).iter().any(|m| m.contains("accès ouvert")), "{genre:?}, {plus}, {set} : {:?}", r.retouche.flux);
                assert_eq!(r.etat(), "todo");
                assert!(!r.ir.issues.iter().any(|p| p.msg.contains("sans accès en plus")), "{genre:?} {set}");
            }
            for set in [r#"{"name":"x"}"#, r#"{"comment":"x"}"#, r#"{"log":true}"#, r#"{"src":["any"]}"#] {
                assert!(alerte(&go(set)).is_empty(), "{genre:?}, {set}");
            }
        }
    }
}
/// Second accès internet : l'interface que la règle cite compte, même si la route en désigne une autre.
#[test]
fn second_acces_internet() {
    let conf = |ip: &str, un: &str, deux: &str| {
        let t = ecrire_fgt(&[]).replace(" edit \"dmz\"\n  set ip", &format!(" edit \"wan2\"\n  {ip}\n  set role wan\n next\n edit \"dmz\"\n  set ip"));
        t.replace("config firewall policy\nend", &format!("config firewall policy\n{un}{deux}end"))
    };
    let p = |id: u32, si: &str, di: &str, src: &str, dst: &str, plus: &str| format!(" edit {id}\n  set srcintf \"{si}\"\n  set dstintf \"{di}\"\n  set srcaddr \"{src}\"\n  set dstaddr \"{dst}\"\n  set schedule \"always\"\n  set service \"WEBS\"\n  set action accept\n{plus} next\n");
    let fixe = "set ip 192.0.2.2 255.255.255.248";
    let go = |t: &str, o: &str| avec(t, true, &[], &format!("[{o}]"), false);
    let vu = |r: &Resultat, i: &str| { faites(r); assert!(r.retouche.flux.ouverts.iter().any(|v| v.montre && v.ex.contains(i)), "{:#?}", r.retouche.flux) };
    // Règle éteinte rallumée, source que la route par défaut place derrière l'autre accès.
    let t = conf(fixe, &p(1, "wan2", "dmz", "BAD", "SRV", "  set status disable\n"), &p(2, "in", "dmz", "BAD", "SRV", ""));
    vu(&go(&t, r#"{"op":"regle","id":"1","set":{"on":true}}"#), "de wan2 vers dmz");
    vu(&go(&t, r#"{"op":"regle","id":"2","set":{"sif":["wan2"]}}"#), "de wan2 vers dmz");
    // Adresse de l'interface donnée par DHCP.
    for ip in [fixe, "set mode dhcp"] {
        let r = go(&conf(ip, &p(1, "in", "dmz", "all", "SRV", ""), ""), r#"{"op":"regle","id":"1","set":{"sif":["wan2"]}}"#);
        vu(&r, "de wan2 vers dmz");
        // L'exemple cite une adresse qu'un poste peut porter.
        assert!(r.retouche.flux.ouverts.iter().all(|v| !["0.", "127.", "224.", "255."].iter().any(|d| v.ex.starts_with(d))), "{:#?}", r.retouche.flux);
        // Même défaut à la sortie.
        vu(&go(&conf(ip, &p(1, "in", "out", "LANU", "BAD", ""), ""), r#"{"op":"regle","id":"1","set":{"dif":["wan2"]}}"#), "de in vers wan2");
    }
}
/// Une adresse raccordée ou routée n'arrive que par ses interfaces. Dès que le routage laisse un doute, l'alerte reste.
#[test]
fn chemins_que_le_routage_exclut() {
    // `si` vers `di`, de `src` vers `dst` : politique éteinte, puis rallumée.
    let go = |si: &str, di: &str, src: &str, dst: &str, ifs: &str, routes: &str, plus: &str| {
        let t = ecrire_fgt(&[]).replace("\nend\nconfig router static\n", &format!("\n{ifs}end\nconfig router static\n{routes}"))
            .replace("config firewall address\n", &format!("{plus}config firewall address\n edit \"LOIN\"\n  set subnet 10.30.0.0/16\n next\n edit \"SEC\"\n  set subnet 10.77.0.0/24\n next\n"))
            .replace("config firewall policy\nend", &format!("config firewall policy\n edit 1\n  set status disable\n  set srcintf \"{si}\"\n  set dstintf \"{di}\"\n  set srcaddr \"{src}\"\n  set dstaddr \"{dst}\"\n  set schedule \"always\"\n  set service \"WEBS\"\n  set action accept\n next\nend"));
        let r = avec(&t, true, &[], r#"[{"op":"regle","id":"1","set":{"on":true}}]"#, false);
        faites(&r);
        let (ouvre, dit) = (!alerte(&r).is_empty(), r.ir.issues.iter().any(|p| p.sev == "verify" && p.msg.contains("Un chemin qu'il exclut s'ouvre peut-être")));
        assert!(ouvre != dit, "{si} {di} {src} {dst} {ifs}{routes}{plus} : {ouvre} {dit}\n{:#?}", r.retouche.flux);
        ouvre
    };
    let route = |k: u32, net: &str, suite: &str| format!(" edit {k}\n  set dst {net}\n  {suite}\n next\n");
    // Réseau raccordé, en source puis en destination.
    assert!(!go("in", "in", "ZDMZ", "BAD", "", "", "") && go("dmz", "in", "ZDMZ", "BAD", "", "", ""));
    assert!(!go("out", "in", "BAD", "SRV", "", "", "") && go("out", "dmz", "ZDMZ", "SRV", "", "", "") && go("out", "dmz", "BAD", "SRV", "", "", ""));
    // Rien ne dit d'où vient internet : l'interface citée reste possible.
    assert!(go("in", "dmz", "BAD", "SRV", "", "", ""));
    // Adresse secondaire.
    let sec = " edit \"dmz\"\n  set ip 172.16.10.1 255.255.255.0\n  set secondary-IP enable\n  config secondaryip\n   edit 1\n    set ip 10.77.0.1 255.255.255.0\n   next\n  end\n next\n";
    assert!(go("in", "out", "SEC", "BAD", "", "", "") && !go("in", "out", "SEC", "BAD", sec, "", "") && go("dmz", "out", "SEC", "BAD", sec, "", ""));
    // Route précise, puis deux routes vers deux interfaces.
    let (r1, r2) = (route(5, "10.30.0.0 255.255.0.0", "set gateway 172.16.10.9\n  set device \"dmz\""), route(6, "10.30.0.0 255.255.0.0", "set gateway 10.10.0.9\n  set distance 20\n  set device \"in\""));
    assert!(!go("in", "out", "LOIN", "BAD", "", &r1, "") && go("dmz", "out", "LOIN", "BAD", "", &r1, ""));
    let deux = format!("{r1}{r2}");
    assert!(go("in", "out", "LOIN", "BAD", "", &deux, "") && go("dmz", "out", "LOIN", "BAD", "", &deux, "") && go("out", "in", "BAD", "LOIN", "", &deux, ""));
    // Route plus large par une autre interface, et route vers un accès internet.
    assert!(go("in", "out", "LOIN", "BAD", "", &format!("{r1}{}", route(7, "10.0.0.0 255.0.0.0", "set gateway 10.10.0.9\n  set device \"in\"")), ""));
    assert!(go("in", "dmz", "LOIN", "SRV", "", &route(5, "10.30.0.0 255.255.0.0", "set gateway 203.0.113.1\n  set device \"out\""), ""));
    // Interface en DHCP : son réseau peut être dans celui de la route, et elle peut recevoir une route par défaut.
    // Un réseau raccordé ailleurs n'est donc exclu qu'en destination.
    let dhcp = " edit \"bis\"\n  set mode dhcp\n  set role lan\n next\n";
    assert!(go("bis", "out", "LOIN", "BAD", dhcp, &r1, "") && go("bis", "out", "ZDMZ", "BAD", dhcp, &r1, "") && !go("in", "bis", "LANU", "SRV", dhcp, &r1, "") && go("in", "bis", "LANU", "LOIN", dhcp, &r1, ""));
    // Route de rejet, seule puis doublée d'une vraie route.
    let trou = route(8, "10.30.0.0 255.255.0.0", "set blackhole enable\n  set distance 254");
    assert!(go("in", "out", "LANU", "LOIN", "", "", "") && !go("in", "out", "LANU", "LOIN", "", &trou, "") && !go("in", "dmz", "LANU", "LOIN", "", &trou, ""));
    assert!(go("in", "dmz", "LANU", "LOIN", "", &format!("{r1}{trou}"), ""));
    // Interface éteinte.
    let bas = " edit \"bis\"\n  set ip 192.0.2.1 255.255.255.0\n  set status down\n next\n";
    assert!(!go("bis", "dmz", "BAD", "SRV", bas, "", "") && !go("in", "bis", "LANU", "BAD", bas, "", "") && go("bis", "dmz", "BAD", "SRV", &bas.replace("  set status down\n", ""), "", ""));
    // Routage que la table ne dit pas en entier : l'alerte reste.
    for plus in [
        "config router policy\n edit 1\n  set input-device \"in\"\n  set output-device \"dmz\"\n next\nend\n",
        "config system sdwan\n set status enable\n config zone\n  edit \"virtual-wan-link\"\n  next\n end\n config members\n  edit 1\n   set interface \"out\"\n   set gateway 203.0.113.1\n  next\n end\nend\n",
        "config router ospf\n set router-id 192.0.2.9\n config area\n  edit 0.0.0.0\n  next\n end\n config network\n  edit 1\n   set prefix 10.10.0.0 255.255.0.0\n  next\n end\nend\n",
        "config router rip\n config network\n  edit 1\n   set prefix 10.10.0.0 255.255.0.0\n  next\n end\nend\n",
        "config router isis\n config isis-interface\n  edit \"in\"\n   set status enable\n  next\n end\nend\n",
        "config router bgp\n set as 65001\n config neighbor\n  edit \"10.10.0.9\"\n   set remote-as 65002\n  next\n end\nend\n",
    ] {
        assert!(go("in", "in", "ZDMZ", "BAD", "", "", plus), "{plus}");
    }
    // Sections vides d'une sauvegarde complète : ni RIP ni IS-IS n'est actif.
    assert!(!go("in", "in", "ZDMZ", "BAD", "", "", "config router rip\n config redistribute \"connected\"\n end\nend\nconfig router isis\n config redistribute \"bgp\"\n end\nend\n"));
    // Table isolée, pont, zone.
    assert!(go("in", "in", "ZDMZ", "BAD", " edit \"bis\"\n  set vrf 5\n  set ip 172.16.10.1 255.255.255.0\n next\n", "", ""));
    assert!(go("in", "in", "SEC", "BAD", " edit \"sw\"\n  set ip 10.77.0.1 255.255.255.0\n next\n", "", "config system switch-interface\n edit \"sw\"\n  set member \"p1\" \"p2\"\n next\nend\n"));
    let zone = "config system zone\n edit \"Z\"\n  set interface \"dmz\"\n next\nend\n";
    assert!(go("Z", "out", "ZDMZ", "BAD", "", "", zone) && !go("in", "out", "ZDMZ", "BAD", "", "", zone));
}
/// Blocage d'adresses internes venant d'internet : un FortiGate accepte une telle source là où passe une route par défaut.
#[test]
fn blocage_d_usurpation_leve() {
    let go = |entree: &str, citee: &str, wan2: &str, routes: &str| {
        let p = |id: u32, src: &str, dst: &str, fin: &str| format!(" edit {id}\n  set srcintf \"{citee}\"\n  set dstintf \"dmz\"\n  set srcaddr \"{src}\"\n  set dstaddr \"{dst}\"\n  set schedule \"always\"\n  set service \"WEBS\"\n{fin} next\n");
        let t = ecrire_fgt(&[]).replace("\nend\nconfig router static\n", &format!("\n edit \"wan2\"\n  {wan2}\n  set role wan\n next\nend\nconfig router static\n{routes}"))
            .replace("config firewall policy\nend", &format!("config firewall policy\n{}{}end", p(1, "LANU", "all", ""), p(2, "all", "SRV", "  set action accept\n")));
        let r = avec(&t, true, &[], r#"[{"op":"regle","id":"1","set":{"on":false}}]"#, false);
        faites(&r);
        let l = alerte(&r);
        assert!(l.iter().all(|m| m.contains("accès ouvert")), "{l:#?}");
        (l.iter().any(|m| m.contains(&format!("adresse interne arrivant par {entree}"))), !l.is_empty())
    };
    let fixe = "set ip 192.0.2.2 255.255.255.248";
    assert_eq!(go("out", "out", fixe, ""), (true, true));
    // Accès sans route par défaut, puis avec une route de secours, puis en DHCP et en PPPoE.
    assert_eq!(go("wan2", "wan2", fixe, ""), (false, false));
    assert_eq!(go("wan2", "wan2", fixe, " edit 9\n  set gateway 192.0.2.1\n  set distance 20\n  set device \"wan2\"\n next\n"), (true, true));
    assert_eq!(go("wan2", "wan2", fixe, " edit 9\n  set gateway 192.0.2.1\n  set priority 20\n  set device \"wan2\"\n next\n"), (true, true));
    assert_eq!(go("wan2", "wan2", "set mode dhcp", ""), (true, true));
    assert_eq!(go("wan2", "wan2", "set mode pppoe", ""), (true, true));
    // Règle valable partout : l'exemple est le chemin ordinaire, depuis le réseau interne.
    assert_eq!(go("out", "any", fixe, ""), (false, true));
    // Une interface interne ne porte pas de route par défaut.
    assert_eq!(go("dmz", "dmz", fixe, ""), (false, false));
}
/// Ce que le calcul ne voit pas entièrement n'est jamais dit sans effet.
#[test]
fn rien_n_est_affirme_sans_preuve() {
    let base = ecrire_fgt(&[simple(1, false, 0, 2, &[6], &[], &[]), simple(2, true, 0, 2, &[], &[3], &[0]), simple(3, true, 0, 2, &[6], &[3], &[0])]);
    let go = |t: &str, o: &str| avec(t, true, &[], &format!("[{o}]"), false);
    let eteint = r#"{"op":"regle","id":"1","set":{"on":false}}"#;
    // Autorisation limitée à des heures : elle s'ouvre aussi, même si un flux d'essai ne sait pas quand.
    let t = base.replacen("set srcaddr \"all\"\n  set dstaddr \"SRV\"\n  set schedule \"always\"", "set srcaddr \"all\"\n  set dstaddr \"SRV\"\n  set schedule \"nuit\"", 1);
    assert_ne!(t, base);
    assert!(!alerte(&go(&t, eteint)).is_empty());
    // Règle rallumée derrière une autorisation limitée à des heures : hors de ces heures, elle ouvre.
    let t = base.replace("edit 1\n  set srcintf", "edit 1\n  set status disable\n  set srcintf").replacen("set dstaddr \"SRV\"\n  set schedule \"always\"", "set dstaddr \"SRV\"\n  set schedule \"nuit\"", 1).replace("edit 3\n", "edit 3\n  set status disable\n");
    let r = go(&t, r#"{"op":"regle","id":"3","set":{"on":true}}"#);
    assert!(!alerte(&r).is_empty(), "{:#?}", r.retouche.flux);
    // Nom DNS bloqué, puis plage ouverte : le nom peut y être.
    let t = base.replace("config firewall address\n", "config firewall address\n edit \"site\"\n  set type fqdn\n  set fqdn \"site.example.com\"\n next\n").replace("set srcaddr \"BAD\"\n  set dstaddr \"all\"", "set srcaddr \"all\"\n  set dstaddr \"site\"");
    let r = go(&t, eteint);
    assert!(alerte(&r).iter().any(|m| m.contains("peut-être ouvert")), "{:#?}", r.retouche.flux);
    assert!(r.retouche.flux.ouverts.iter().all(|v| !v.montre));
    let j = J::lire(&r.json().ecrire()).unwrap();
    assert!(!j.get("edits").get("flows").get("opened").liste().is_empty(), "l'interface ne doit pas dire qu'aucun accès ne s'ouvre");
    // Objet absent dans un blocage : ce qu'il arrêtait n'est pas connu.
    let t = base.replace("set srcaddr \"BAD\"\n  set dstaddr \"all\"", "set srcaddr \"perdu\"\n  set dstaddr \"all\"");
    for o in [eteint, r#"{"op":"regle","id":"1","set":{"src":["LANU"]}}"#, r#"{"op":"regle","id":"1","set":{"svc":["APP"]}}"#] {
        assert!(!alerte(&go(&t, o)).is_empty(), "{o}");
    }
    assert!(alerte(&go(&t, r#"{"op":"regle","id":"1","set":{"log":true}}"#)).is_empty());
    // Blocage éteint alors qu'un blocage identique suit : rien ne s'ouvre, et c'est démontré.
    let t = ecrire_fgt(&[simple(1, false, 0, 2, &[6], &[], &[]), simple(2, false, 0, 2, &[6], &[3, 5], &[]), simple(3, true, 0, 2, &[], &[3], &[0])]);
    let r = go(&t, eteint);
    assert!(alerte(&r).is_empty() && r.ir.issues.iter().any(|p| p.msg.contains("sans accès en plus")), "{:#?}", r.retouche.flux);
}
/// Redirections et VDOM : un blocage levé devant une adresse publiée se voit aussi.
#[test]
fn blocage_leve_vip_et_vdom() {
    let vip = "config firewall vip\n edit \"pub\"\n  set extip 203.0.113.3\n  set mappedip \"172.16.10.77\"\n  set extintf \"out\"\n next\nend\nconfig firewall policy\n";
    let t = ecrire_fgt(&[simple(1, false, 0, 2, &[6], &[], &[]), simple(2, true, 0, 2, &[], &[3], &[0])]).replace("config firewall policy\n", vip).replace("set dstaddr \"SRV\"", "set dstaddr \"pub\"");
    let eteint = r#"{"op":"regle","id":"1","set":{"on":false}}"#;
    let r = avec(&t, true, &[], &format!("[{eteint}]"), false);
    assert!(alerte(&r).iter().any(|m| m.contains("203.0.113.3")), "{:#?}", r.retouche.flux);
    // Politique vers une VIP rallumée derrière un blocage vers « all » : sur FortiGate, ce blocage ne la couvre pas toujours.
    let t2 = t.replace("set srcaddr \"BAD\"", "set srcaddr \"all\"").replace("edit 2\n", "edit 2\n  set status disable\n");
    assert!(!alerte(&avec(&t2, true, &[], r#"[{"op":"regle","id":"2","set":{"on":true}}]"#, false)).is_empty());
    // Deux VDOM, un seul retouché.
    let v = deux_vdoms();
    let bloc = "config firewall policy\n    edit 9\n        set name \"non\"\n        set srcintf \"any\"\n        set dstintf \"any\"\n        set srcaddr \"Serveur\"\n        set dstaddr \"all\"\n        set schedule \"always\"\n        set service \"ALL\"\n    next\n";
    let v = v.replace("config firewall policy\n", bloc);
    let l = sw1tch::vdom::convertir_tous(&v, &Options { retouches: ops(r#"[{"op":"regle","vdom":"client","id":"9","set":{"on":false}}]"#), ..Default::default() });
    assert!(alerte(&l.vdoms[0].r).is_empty() && !alerte(&l.vdoms[1].r).is_empty());
}
/// Mille cinq cents règles, blocages compris : réponse rapide, et l'ouverture est vue où qu'elle soit.
#[test]
fn grosse_conf_et_blocage() {
    let mut l = vec![simple(1, false, 0, 2, &[6], &[], &[])];
    l.extend((0..1498).map(|i| simple(i + 2, i % 3 > 0, 1, 2, &[i % 3], &[3 + i % 3], &[i % 4])));
    l.push(simple(1500, true, 0, 2, &[], &[3], &[0]));
    let d = std::time::Instant::now();
    let r = Genre::Fgt.lire(&l, r#"[{"op":"regle","id":"1","set":{"on":false}}]"#);
    assert!(alerte(&r).iter().any(|m| m.contains("accès ouvert")));
    let r = Genre::Fgt.lire(&l, r#"[{"op":"regle","id":"1","set":{"svc":["APP"],"src":["any"]}},{"op":"regle","id":"700","set":{"on":false}},{"op":"regle","id":"900","set":{"src":["any"]}}]"#);
    assert!(!alerte(&r).is_empty());
    println!("deux conversions de 1500 règles : {:?}", d.elapsed());
    assert!(d.elapsed().as_secs() < 30, "{:?}", d.elapsed());
}

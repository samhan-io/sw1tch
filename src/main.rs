use sw1tch::modele::RISQUE;
use sw1tch::outils::{chiffres, cidr};
use sw1tch::compare::{self, Conversion};
use sw1tch::{adc, apm, cible, completer, convertir, detecter, fgt_fgt, masque, rapport_pdf, retouche, serveur, vdom, LigneIface, Options, Resultat};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const AIDE: &str = "sw1tch : convertisseur Stormshield <-> FortiGate, et pfSense, OPNsense, Palo Alto ou FortiGate -> FortiGate, en local.

  sw1tch                               ouvre l'interface dans le navigateur
      --port N                         port local à utiliser (libre par défaut)
      --sans-navigateur                affiche seulement l'adresse

  sw1tch convertir FICHIER...          convertit sans interface ; le sens est reconnu tout seul
      --sortie DOSSIER                 où écrire le résultat (dossier courant par défaut)
      --vers CIBLE                     fortigate ou stormshield. Utile pour une conf FortiGate, convertie vers
                                       Stormshield sans cette option. Avec fortigate : nouveau modèle ou nouvelle
                                       version, tous les VDOM dans un seul fichier, secrets à ressaisir
      --interfaces FICHIER             une interface par ligne : source;cible;adresse/préfixe;wan ou lan
                                       (adresse et côté vides : ceux de la conf)
      --cible FICHIER                  conf de l'équipement cible, même presque vide : contrôle les noms
                                       de ports. À répéter s'il y a plusieurs fichiers. Rien n'en est converti.
      --vdom NOM                       un seul VDOM, écrit directement dans le dossier de sortie. Sans cette
                                       option, tous sont convertis, chacun dans son dossier : un par équipement.
                                       Palo Alto : le vsys à convertir (le premier par défaut)
      --politique N                    politique Stormshield à remplir, 1 à 10 (9 par défaut)
      --fortios VERSION                version du FortiGate visé, 7.6 par exemple (celle recommandée par défaut)
      --modele NOM                     modèle de l'équipement visé, 100F par exemple : contrôle les noms
                                       de ports s'il est connu et que --cible est absent
      --sns VERSION                    version du Stormshield visé, 4.3 par exemple : syntaxe de BIRD
                                       (4.8.1 et plus par défaut)
      --garder                         garde les objets inutilisés
      --pdf                            écrit aussi le rapport en PDF, rapport-migration.pdf (un par VDOM)
      --retouches FICHIER              rejoue les retouches exportées par l'interface : noms, doublons, règles.
                                       Pas encore avec --vers fortigate sur une conf FortiGate
      --ecraser                        remplace les fichiers déjà présents

  sw1tch comparer ANCIENNE NOUVELLE    convertit deux confs et dit ce qui a changé : accès ouverts ou fermés,
                                       règles, objets, NAT, routes, interfaces, tunnels. Les options de
                                       « convertir » valent pour les deux confs
      --sortie DOSSIER                 où écrire comparaison.csv (dossier courant par défaut)
      --pdf                            écrit aussi comparaison.pdf
                                       Code de retour : 2 si un accès s'ouvre ou si un risque apparaît

  sw1tch masquer FICHIER...            retire secrets, noms et adresses publiques, pour partager une conf
      --sortie DOSSIER                 où écrire les copies masquées (dossier courant par défaut)
      --prives                         masque aussi les adresses privées
      --table                          écrit aussi la table de correspondance, à NE PAS partager

  sw1tch adc FICHIER... --vers CIBLE   convertit une conf HAProxy, nginx ou Apache vers f5 (BIG-IP LTM) ou fortiadc
      --sortie DOSSIER                 où écrire le résultat (dossier courant par défaut)
      --ecraser                        remplace les fichiers déjà présents

  sw1tch apm FICHIER...                convertit le VPN SSL d'un FortiGate vers F5 BIG-IP APM : objets en texte,
                                       et étapes à faire à la main. L'accès reste fermé en attendant.
      --sortie DOSSIER                 où écrire le résultat (dossier courant par défaut)
      --vdom NOM                       VDOM qui porte le VPN (le premier par défaut)
      --ecraser                        remplace les fichiers déjà présents

  Code de retour : 0 terminé, 1 erreur, 2 accès élargi, blocage perdu, port cible absent
                   ou donné deux fois, retouche refusée, version de FortiOS non recommandée
                   (à lire avant tout import).";

fn main() -> ExitCode {
    // Une pile large : les groupes imbriqués sont parcourus récursivement.
    let t = std::thread::Builder::new().stack_size(serveur::PILE).spawn(|| lancer(&std::env::args().skip(1).collect::<Vec<_>>()));
    match t.map(|t| t.join()) {
        Ok(Ok(Ok(c))) => ExitCode::from(c),
        Ok(Ok(Err(m))) => {
            eprintln!("Erreur : {m}");
            ExitCode::from(1)
        }
        _ => ExitCode::from(1),
    }
}
fn lancer(args: &[String]) -> Result<u8, String> {
    match args.first().map(String::as_str) {
        Some("convertir") => ligne_de_commande(&args[1..]),
        Some("comparer") => comparer(&args[1..]),
        Some("masquer") => masquer(&args[1..]),
        Some("adc") => repartiteur(&args[1..]),
        Some("apm") => acces_distant(&args[1..]),
        Some("--aide" | "-h" | "--help" | "/?") => {
            println!("{AIDE}");
            Ok(0)
        }
        Some("--version" | "-V") => {
            println!("sw1tch {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        _ => interface(args),
    }
}

fn interface(args: &[String]) -> Result<u8, String> {
    let (mut port, mut ouvrir, mut it) = (0, true, args.iter());
    while let Some(a) = it.next() {
        match a.as_str() {
            "--port" => port = it.next().and_then(|p| p.parse().ok()).ok_or("--port attend un nombre")?,
            "--sans-navigateur" => ouvrir = false,
            _ => return Err(format!("option inconnue « {a} ». Voir sw1tch --aide")),
        }
    }
    let l = serveur::ecouter(port).map_err(|e| format!("port local indisponible : {e}"))?;
    let url = format!("http://{}/", l.local_addr().map_err(|e| e.to_string())?);
    // Le message d'une panique peut citer la conf, secrets compris : seul l'endroit du code est affiché.
    std::panic::set_hook(Box::new(|p| eprintln!("Erreur interne{}", p.location().map_or(String::new(), |l| format!(" ({}, ligne {})", l.file(), l.line())))));
    println!("sw1tch est ouvert sur {url}\nAccessible depuis ce PC seulement. Fermer cette fenêtre pour quitter.");
    if ouvrir && navigateur(&url).is_err() {
        println!("Le navigateur ne s'est pas ouvert : copier l'adresse ci-dessus.");
    }
    serveur::servir(l).map_err(|e| e.to_string())?;
    Ok(0)
}
fn navigateur(url: &str) -> std::io::Result<()> {
    let mut c = if cfg!(windows) {
        let mut c = Command::new("rundll32");
        c.arg("url.dll,FileProtocolHandler");
        c
    } else {
        Command::new(if cfg!(target_os = "macos") { "open" } else { "xdg-open" })
    };
    c.arg(url).spawn().map(|_| ())
}

/// UTF-8, sinon Windows-1252.
fn decoder(b: &[u8]) -> String {
    let b = b.strip_prefix(b"\xef\xbb\xbf").unwrap_or(b);
    const HAUT: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š',
        '›', 'œ', '\u{9d}', 'ž', 'Ÿ',
    ];
    match std::str::from_utf8(b) {
        Ok(s) => s.into(),
        Err(_) => b.iter().map(|&x| if (0x80..0xa0).contains(&x) { HAUT[x as usize - 0x80] } else { x as char }).collect(),
    }
}
fn lire(f: &Path) -> Result<String, String> {
    std::fs::read(f).map(|b| decoder(&b)).map_err(|e| format!("{} : {e}", f.display()))
}
fn interfaces(f: &Path) -> Result<Vec<(LigneIface, Option<bool>)>, String> {
    let mut o = vec![];
    for (n, l) in lire(f)?.lines().enumerate().filter(|(_, l)| !l.trim().is_empty() && !l.starts_with('#')) {
        let c: Vec<&str> = l.split(';').map(str::trim).collect();
        let v = |i: usize| c.get(i).copied().unwrap_or("").to_string();
        let ici = |m: &str| format!("{}, ligne {} : {m}", f.display(), n + 1);
        if v(0).is_empty() || c.len() > 4 {
            return Err(ici("format attendu source;cible;adresse/préfixe;wan"));
        }
        if !v(2).is_empty() && (!v(2).contains('/') || cidr(&v(2)).is_none()) {
            return Err(ici(&format!("adresse invalide « {} »", v(2))));
        }
        let wan = match v(3).to_lowercase().as_str() {
            "" => None,
            "non" | "0" | "lan" => Some(false),
            "wan" | "oui" | "1" => Some(true),
            x => return Err(ici(&format!("dernière colonne : wan, lan ou rien, pas « {x} »"))),
        };
        o.push((LigneIface { src: v(0), dst: v(1), ip: v(2), wan: false }, wan));
    }
    Ok(o)
}

/// Options de « convertir », communes à « comparer ».
struct Demande {
    opt: Options,
    sortie: PathBuf,
    ecraser: bool,
    fichiers: Vec<PathBuf>,
    lignes: Vec<(LigneIface, Option<bool>)>,
    cibles: Vec<String>,
    vers: Option<bool>,
    pdf: bool,
}
fn options(args: &[String]) -> Result<Demande, String> {
    let (mut opt, mut sortie, mut ecraser, mut fichiers, mut lignes, mut cibles, mut vers, mut it) = (Options::default(), PathBuf::from("."), false, vec![], vec![], vec![], None, args.iter());
    let mut pdf = false;
    while let Some(a) = it.next() {
        let mut v = || it.next().cloned().ok_or(format!("{a} attend une valeur"));
        match a.as_str() {
            "--sortie" => sortie = v()?.into(),
            "--interfaces" => lignes = interfaces(Path::new(&v()?))?,
            "--cible" => cibles.push(lire(Path::new(&v()?))?),
            "--vers" => vers = Some(match v()?.to_lowercase().as_str() {
                "fortigate" => true,
                "stormshield" => false,
                x => return Err(format!("--vers attend fortigate ou stormshield, pas « {x} »")),
            }),
            "--vdom" => opt.vdom = v()?,
            "--politique" => opt.slot = Some(v()?).filter(|x| chiffres(x)).and_then(|x| x.parse().ok()).filter(|n| (1..=10).contains(n)).ok_or("--politique attend un nombre de 1 à 10")?,
            "--fortios" => opt.fortios = v()?,
            "--modele" => opt.modele = v()?,
            "--sns" => {
                opt.sns = v()?;
                sw1tch::routage::bird_v1(&opt.sns).ok_or("--sns attend une version, 4.3 ou 4.8.1 par exemple")?;
            }
            "--garder" => opt.garder = true,
            "--pdf" => pdf = true,
            "--retouches" => {
                let f = v()?;
                opt.retouches.extend(retouche::lire_fichier(&lire(Path::new(&f))?).map_err(|m| format!("{f} : {m}"))?);
            }
            "--ecraser" => ecraser = true,
            x if x.starts_with("--") => return Err(format!("option inconnue « {x} ». Voir sw1tch --aide")),
            x => fichiers.push(PathBuf::from(x)),
        }
    }
    Ok(Demande { opt, sortie, ecraser, fichiers, lignes, cibles, vers, pdf })
}
/// Deux confs converties avec les mêmes options, puis comparées.
fn comparer(args: &[String]) -> Result<u8, String> {
    let d = options(args)?;
    let [ancienne, nouvelle] = d.fichiers.as_slice() else { return Err("comparer attend deux fichiers : l'ancienne conf, puis la nouvelle. Voir sw1tch --aide".into()) };
    let c = compare::comparer(&a_comparer(ancienne, &d, "Ancienne")?, &a_comparer(nouvelle, &d, "Nouvelle")?, [&ancienne.display().to_string(), &nouvelle.display().to_string()])?;
    let mut ecrits = vec![(d.sortie.join(compare::RAPPORT), c.rapport())];
    if d.pdf {
        ecrits.push((d.sortie.join(rapport_pdf::NOM_COMPARAISON), en_texte(rapport_pdf::comparaison(&c, maintenant()))));
    }
    ecrire(&d.sortie, &ecrits, d.ecraser)?;
    println!("{}", c.bilan());
    c.vdoms.iter().filter(|v| v.1 == "added" || v.1 == "removed").for_each(|(n, e)| println!("VDOM {n} {}.", if *e == "added" { "ajouté" } else { "retiré" }));
    c.notes.iter().for_each(|n| println!("{n}"));
    const LUS: usize = 20;
    let ou = |v: &str| if v.is_empty() { String::new() } else { format!("[{v}] ") };
    if !c.ouverts.is_empty() {
        eprintln!("ATTENTION : accès ouverts par la nouvelle conversion :");
        c.ouverts.iter().take(LUS).for_each(|x| eprintln!("  {}{} : {}, avant {}", ou(&x.vdom), x.ex, x.apres, x.avant));
    }
    if c.risques().count() > 0 {
        eprintln!("ATTENTION : risques apparus :");
        c.risques().take(LUS).for_each(|p| eprintln!("  {}{} : {}", ou(&p.vdom), p.lieu, p.msg.trim_start_matches(RISQUE)));
    }
    if c.ouverts.len().max(c.risques().count()) > LUS {
        eprintln!("La suite est dans {}.", compare::RAPPORT);
    }
    Ok(c.code())
}
fn a_comparer(f: &Path, d: &Demande, laquelle: &str) -> Result<Conversion, String> {
    let (texte, mut opt) = (lire(f)?, d.opt.clone());
    let fgt = compare::reconnue(&texte, laquelle)?;
    let cible = |fgt: bool| if d.cibles.is_empty() { Ok(None) } else { cible::lire(&d.cibles.join("\n"), fgt).map(Some) };
    match (fgt, d.vers) {
        (true, Some(true)) if !opt.retouches.is_empty() => return Err("--retouches n'est pas encore possible de FortiGate vers FortiGate".into()),
        (true, Some(true)) => {
            if !opt.vdom.is_empty() {
                return Err("--vdom ne sert pas avec --vers fortigate : tous les VDOM sont gardés dans la même conf".into());
            }
            opt.ifaces = d.lignes.iter().map(|l| l.0.clone()).collect();
            opt.cible = cible(false)?;
            return fgt_fgt::convertir(&texte, &opt).map(Conversion::Meme);
        }
        (false, Some(false)) => return Err(format!("{laquelle} conf : elle se convertit vers FortiGate seulement")),
        _ => {}
    }
    let vsys = sw1tch::lit_panos::vsys(&texte);
    let vd = if vsys.is_empty() { sw1tch::lit_fgt::vdoms(&texte) } else { vsys };
    if !opt.vdom.is_empty() && !vd.contains(&opt.vdom) {
        return Err(format!("{laquelle} conf : VDOM « {} » absent. Présents : {}.", opt.vdom, if vd.is_empty() { "aucun".into() } else { vd.join(", ") }));
    }
    if fgt && opt.vdom.is_empty() && vd.len() > 1 {
        if !d.cibles.is_empty() {
            return Err("--cible décrit un seul équipement, et cette conf en donne un par VDOM. Comparer un VDOM à la fois, avec --vdom NOM".into());
        }
        opt.ifaces = vdom::completer_tous(&texte, &d.lignes);
        return Ok(Conversion::Lot(vdom::convertir_tous(&texte, &opt)));
    }
    opt.ifaces = completer(&texte, fgt, &opt.vdom, &d.lignes);
    opt.cible = cible(fgt)?;
    Ok(Conversion::Seule(convertir(&texte, fgt, &opt)))
}

fn ligne_de_commande(args: &[String]) -> Result<u8, String> {
    let Demande { mut opt, sortie, ecraser, fichiers, lignes, cibles, vers, pdf } = options(args)?;
    if fichiers.is_empty() {
        return Err("aucun fichier à convertir. Voir sw1tch --aide".into());
    }
    let texte = fichiers.iter().map(|f| lire(f)).collect::<Result<Vec<_>, _>>()?.join("\n");
    // Pour le PDF : les noms seuls, sans leur dossier, et la date du rapport.
    let pdf: Option<Pdf> = pdf.then(|| Pdf {
        noms: fichiers.iter().filter_map(|f| f.file_name()).map(|n| n.to_string_lossy().into_owned()).collect(),
        date: maintenant(),
    });
    let vsys = sw1tch::lit_panos::vsys(&texte);
    let vd = if vsys.is_empty() { sw1tch::lit_fgt::vdoms(&texte) } else { vsys };
    if !opt.vdom.is_empty() && !vd.contains(&opt.vdom) {
        return Err(format!("VDOM « {} » absent. Présents : {}.", opt.vdom, if vd.is_empty() { "aucun".into() } else { vd.join(", ") }));
    }
    let fgt = detecter(&texte).ok_or("ni conf FortiGate, ni conf Stormshield, ni sauvegarde pfSense ou OPNsense, ni configuration Palo Alto reconnue")?;
    match (fgt, vers) {
        (true, Some(true)) if !opt.retouches.is_empty() => return Err("--retouches n'est pas encore possible de FortiGate vers FortiGate".into()),
        (true, Some(true)) => return meme_marque(&texte, opt, &lignes, &cibles, &sortie, ecraser, pdf),
        (false, Some(false)) => return Err("cette conf se convertit vers FortiGate seulement : --vers fortigate, ou rien".into()),
        _ => {}
    }
    if fgt && opt.vdom.is_empty() && vd.len() > 1 {
        if !cibles.is_empty() {
            return Err(format!("--cible décrit un seul équipement, et cette conf en donne {} (un par VDOM : {}). Convertir un VDOM à la fois, avec --vdom NOM", vd.len(), vd.join(", ")));
        }
        opt.ifaces = vdom::completer_tous(&texte, &lignes);
        return tous_les_vdoms(&vdom::convertir_tous(&texte, &opt), &opt, &sortie, ecraser, pdf);
    }
    opt.ifaces = completer(&texte, fgt, &opt.vdom, &lignes);
    if !cibles.is_empty() {
        opt.cible = Some(cible::lire(&cibles.join("\n"), fgt)?);
    }
    let r = convertir(&texte, fgt, &opt);
    if r.vide() {
        return Err(r.ir.issues.first().map_or("aucun objet ni règle reconnu".into(), |i| i.msg.clone()));
    }
    let mut ecrits = a_ecrire(&r, &sortie);
    if let Some(p) = &pdf {
        ecrits.push(en_fichier(&sortie, rapport_pdf::conversion(&r, &opt, &p.noms, p.date)));
    }
    ecrire(&sortie, &ecrits, ecraser)?;
    Ok(bilan(&r, ""))
}

/// Rapport PDF demandé : noms des fichiers lus et date.
struct Pdf {
    noms: Vec<String>,
    date: u64,
}
/// Le PDF n'est fait que de texte : il s'écrit comme les autres fichiers.
fn en_fichier(dossier: &Path, pdf: Vec<u8>) -> (PathBuf, String) {
    (dossier.join(rapport_pdf::NOM), en_texte(pdf))
}
fn en_texte(pdf: Vec<u8>) -> String {
    String::from_utf8_lossy(&pdf).into_owned()
}
/// Secondes depuis 1970, UTC.
fn maintenant() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// FortiGate vers FortiGate : une seule conf, tous VDOM compris.
fn meme_marque(texte: &str, mut opt: Options, lignes: &[(LigneIface, Option<bool>)], cibles: &[String], sortie: &Path, ecraser: bool, pdf: Option<Pdf>) -> Result<u8, String> {
    if !opt.vdom.is_empty() {
        return Err("--vdom ne sert pas avec --vers fortigate : tous les VDOM sont gardés dans la même conf".into());
    }
    opt.ifaces = lignes.iter().map(|l| l.0.clone()).collect();
    if !cibles.is_empty() {
        opt.cible = Some(cible::lire(&cibles.join("\n"), false)?);
    }
    let r = fgt_fgt::convertir(texte, &opt)?;
    if r.vide() {
        return Err("aucune section reconnue dans cette conf".into());
    }
    let mut ecrits: Vec<(PathBuf, String)> = r.fichiers.iter().filter(|f| !f.texte.is_empty()).map(|f| (sortie.join(f.nom), f.texte.clone())).collect();
    ecrits.push((sortie.join("rapport-migration.csv"), r.rapport()));
    if let Some(p) = &pdf {
        ecrits.push(en_fichier(sortie, rapport_pdf::meme_marque(&r, &p.noms, p.date)));
    }
    ecrire(sortie, &ecrits, ecraser)?;
    let s = &r.stats;
    println!("{} règles reprises, {} à vérifier, {} à traiter à la main.", s.reprises, s.a_verifier, s.a_la_main);
    println!("{} section(s), {} interface(s) dont {} renommée(s).", s.sections, s.interfaces, s.renommees);
    if s.secrets > 0 {
        println!("{} secret(s) à ressaisir. Liste dans le rapport.", s.secrets);
    }
    let points = r.points.iter().filter(|i| i.sev != "info").count();
    println!("{points} point(s) d'attention : voir le rapport.");
    if r.hors_branche {
        eprintln!("ATTENTION : {}", r.points.iter().find(|i| i.lieu == "Version de FortiOS" && i.msg.contains("branche recommandée")).map_or("", |i| &i.msg));
    }
    if r.risques().count() > 0 {
        eprintln!("ATTENTION : à régler avant tout import :");
        r.risques().for_each(|p| eprintln!("  {} : {}", p.lieu, p.msg.trim_start_matches(RISQUE)));
    }
    if r.code() == 0 {
        println!("À relire, puis à essayer sur un équipement de test.");
    }
    Ok(r.code())
}

/// Fichiers d'une conversion, rapport compris.
fn a_ecrire(r: &Resultat, sortie: &Path) -> Vec<(PathBuf, String)> {
    let mut o: Vec<(PathBuf, String)> = r.fichiers.iter().filter(|f| !f.texte.trim().is_empty()).map(|f| (sortie.join(f.nom), f.texte.clone())).collect();
    o.push((sortie.join("rapport-migration.csv"), r.rapport()));
    o
}
/// Un dossier par VDOM. Rien n'est écrit si un seul des fichiers existe déjà.
fn tous_les_vdoms(lot: &vdom::Lot, opt: &Options, sortie: &Path, ecraser: bool, pdf: Option<Pdf>) -> Result<u8, String> {
    if lot.vdoms.iter().all(|u| u.r.vide()) {
        return Err("aucun objet ni règle reconnu, dans aucun VDOM".into());
    }
    // La synthèse d'abord : si l'écriture s'arrête en route, l'ancienne ne décrit pas les nouveaux dossiers.
    let mut ecrits = vec![(sortie.join("synthese-vdom.csv"), lot.synthese())];
    ecrits.extend(lot.vdoms.iter().flat_map(|u| a_ecrire(&u.r, &sortie.join(&u.dossier))));
    if let Some(p) = &pdf {
        ecrits.extend(lot.vdoms.iter().map(|u| en_fichier(&sortie.join(&u.dossier), rapport_pdf::un_vdom(u, lot, opt, &p.noms, p.date))));
    }
    if let Some(d) = lot.vdoms.iter().map(|u| sortie.join(&u.dossier)).find(|d| d.exists() && !d.is_dir()) {
        return Err(format!("{} existe déjà et n'est pas un dossier. Choisir un autre dossier avec --sortie", d.display()));
    }
    ecrire(sortie, &ecrits, ecraser)?;
    println!("\n{} VDOM convertis, chacun pour son propre Stormshield. Ne pas réunir leurs fichiers sur un seul équipement.", lot.vdoms.len());
    let mut code = 0;
    for u in &lot.vdoms {
        println!("\nVDOM {}, dossier {}", u.nom, u.dossier);
        code = code.max(if u.r.vide() && u.r.risques().count() == 0 {
            println!("Rien à convertir.");
            0
        } else {
            bilan(&u.r, &format!("[{}] ", u.nom))
        });
    }
    if !lot.points.is_empty() {
        println!("\nPour l'équipement entier (synthese-vdom.csv) :");
        lot.points.iter().filter(|p| p.sev != "info").for_each(|p| println!("  {} : {}", p.lieu, p.msg));
    }
    Ok(code)
}

/// Affiche les chiffres et les alertes d'une conversion, et rend le code de retour. `qui` précède chaque alerte.
fn bilan(r: &Resultat, qui: &str) -> u8 {
    let s = &r.stats;
    println!("{} règles reprises, {} à vérifier, {} à traiter à la main.", s.ok, s.check, s.manual);
    let couper = r.trace.iter().filter(|t| t.a_regler()).count();
    if couper > 0 {
        println!("À RÉGLER AVANT LA MISE EN PRODUCTION : {couper} règle(s) ou tunnel(s) sans traduction fidèle, en tête du rapport.");
    }
    let points = r.ir.issues.iter().filter(|i| i.sev != "info").count();
    if points > 0 {
        println!("{points} point(s) d'attention sur le reste de la conf : voir le rapport.");
    }
    if r.ecarts() > 0 {
        println!("{} écart(s) à vérifier. L'interface en donne le détail.", r.ecarts());
    }
    if r.ports_fautifs() > 0 {
        eprintln!("{qui}ATTENTION : {} interface(s) sans port valable sur la cible (absent, ou donné deux fois) :", r.ports_fautifs());
        for a in r.avis.iter().filter(|a| a.bloquant) {
            eprintln!("  {} : {}", a.iface, a.msg);
        }
    }
    if r.elargis() > 0 {
        eprintln!("{qui}ATTENTION : accès peut-être élargi sur {} règle(s). Ne pas importer sans vérifier :", r.elargis());
        for d in r.verif.iter().flat_map(|v| &v.diffs).filter(|d| d.elargi && !d.attendu) {
            eprintln!("  règle {} : {}", d.id, d.ex);
        }
    }
    if r.hors_branche {
        eprintln!("{qui}ATTENTION : {}", r.ir.issues.iter().find(|i| i.lieu == "Version de FortiOS").map_or("", |i| &i.msg));
    }
    if r.blocages_perdus() > 0 {
        eprintln!("{qui}ATTENTION : {} blocage(s) absent(s) ou incomplet(s) : une règle placée plus bas peut laisser passer ce trafic.", r.blocages_perdus());
    }
    if r.ouvertes() > 0 {
        eprintln!("{qui}ATTENTION : {} règle(s) laissée(s) active(s) avec un accès élargi (« any » ou condition perdue). À restreindre avant la mise en production.", r.ouvertes());
    }
    if r.risques().count() > 0 {
        eprintln!("{qui}ATTENTION : à régler avant tout import, sinon du trafic peut passer en clair ou sans contrôle :");
        r.risques().for_each(|p| eprintln!("  {} : {}", p.lieu, p.msg.trim_start_matches(RISQUE)));
    }
    let refusees = r.retouche.refusees();
    if refusees > 0 {
        eprintln!("{qui}ATTENTION : {refusees} retouche(s) refusée(s) ou faite(s) en partie :");
        r.retouche.ops.iter().filter(|o| o.etat != "ok").for_each(|o| eprintln!("  retouche {}, {} : {}", o.i + 1, o.quoi, o.msg));
    }
    if refusees > 0 || r.hors_branche || r.elargis() + r.blocages_perdus() + r.ouvertes() + r.ports_fautifs() + r.risques().count() > 0 {
        return 2;
    }
    println!("À relire, puis à essayer sur un équipement de test.");
    0
}

/// Tout ou rien : à la première erreur, les fichiers déjà écrits sont retirés. Aucun fichier existant n'est touché.
fn ecrire_tout(l: &[(PathBuf, String)]) -> Result<(), String> {
    for (k, (f, t)) in l.iter().enumerate() {
        let mut cree = false;
        let r = std::fs::File::create_new(f).and_then(|mut h| {
            cree = true;
            h.write_all(t.as_bytes())
        });
        if let Err(e) = r {
            l[..k + usize::from(cree)].iter().for_each(|x| { let _ = std::fs::remove_file(&x.0); });
            return Err(format!("{} : {e}. Rien n'a été gardé", f.display()));
        }
    }
    Ok(())
}

/// Copies masquées. Leur nom est neutre : celui de l'original contient souvent le nom du client.
fn masquer(args: &[String]) -> Result<u8, String> {
    let (mut sortie, mut prives, mut table, mut fichiers, mut it) = (PathBuf::from("."), false, false, vec![], args.iter());
    while let Some(a) = it.next() {
        match a.as_str() {
            "--sortie" => sortie = it.next().ok_or("--sortie attend une valeur")?.into(),
            "--prives" => prives = true,
            "--table" => table = true,
            x if x.starts_with("--") => return Err(format!("option inconnue « {x} ». Voir sw1tch --aide")),
            x => fichiers.push(PathBuf::from(x)),
        }
    }
    if fichiers.is_empty() {
        return Err("aucun fichier à masquer. Voir sw1tch --aide".into());
    }
    let textes = fichiers.iter().map(|f| lire(f)).collect::<Result<Vec<_>, _>>()?;
    let (masques, m) = masque::masquer_lot(&textes, prives);
    if !m.refus.is_empty() {
        for r in &m.refus {
            let (k, l) = masque::situer(&textes, r.ligne);
            eprintln!("  {}{} : {}", fichiers[k].display(), if r.ligne > 0 { format!(", ligne {l}") } else { String::new() }, r.motif);
        }
        return Err("masquage refusé, rien n'a été écrit".into());
    }
    let mut ecrits: Vec<(PathBuf, String)> = masques.into_iter().enumerate().map(|(k, t)| (sortie.join(masque::nom_copie(k, &fichiers[k].to_string_lossy())), t)).collect();
    if table {
        ecrits.push((sortie.join(masque::TABLE_NOM), masque::table_csv(&m.table)));
    }
    if let Some((f, _)) = ecrits.iter().find(|(f, _)| f.exists()) {
        return Err(format!("{} existe déjà. Choisir un autre dossier avec --sortie", f.display()));
    }
    std::fs::create_dir_all(&sortie).map_err(|e| format!("{} : {e}", sortie.display()))?;
    ecrire_tout(&ecrits)?;
    ecrits.iter().for_each(|(f, _)| println!("Écrit : {}", f.display()));
    for &l in &m.rapport.guillemets {
        let (k, l) = masque::situer(&textes, l);
        eprintln!("ATTENTION : {}, ligne {l} : {}", fichiers[k].display(), masque::AVERTIR_GUILLEMET);
    }
    masque::bilan(&m.rapport, prives).iter().for_each(|l| println!("{l}"));
    if table {
        eprintln!("ATTENTION : {}", masque::AVERTIR_TABLE);
    }
    println!("{}", masque::RELIRE);
    Ok(0)
}

fn ecrire(sortie: &Path, ecrits: &[(PathBuf, String)], ecraser: bool) -> Result<(), String> {
    if let Some((f, _)) = ecrits.iter().find(|(f, _)| !ecraser && f.exists()) {
        return Err(format!("{} existe déjà. Choisir un autre dossier avec --sortie, ou ajouter --ecraser", f.display()));
    }
    for d in std::iter::once(sortie).chain(ecrits.iter().filter_map(|(f, _)| f.parent())) {
        std::fs::create_dir_all(d).map_err(|e| format!("{} : {e}", d.display()))?;
    }
    for (f, t) in ecrits {
        std::fs::write(f, t).map_err(|e| format!("{} : {e}", f.display()))?;
        println!("Écrit : {}", f.display());
    }
    let vieux = perimes(sortie, ecrits);
    if !vieux.is_empty() {
        eprintln!("ATTENTION : fichiers d'une conversion précédente, non remplacés. Ne pas les importer avec les nouveaux :");
        vieux.iter().for_each(|f| eprintln!("  {}", f.display()));
    }
    Ok(())
}
/// Fichiers de conversion laissés par un essai précédent, à côté des nouveaux ou dans le dossier d'un VDOM disparu.
fn perimes(sortie: &Path, ecrits: &[(PathBuf, String)]) -> Vec<PathBuf> {
    let dans = |d: &Path| std::fs::read_dir(d).into_iter().flatten().flatten().map(|e| e.path()).collect::<Vec<_>>();
    let mut dossiers: Vec<PathBuf> = ecrits.iter().filter_map(|(f, _)| f.parent()).map(Path::to_path_buf).collect();
    if dossiers.iter().any(|d| d != sortie) {
        dossiers.extend(dans(sortie).into_iter().filter(|d| d.join("rapport-migration.csv").is_file()));
    }
    dossiers.sort();
    dossiers.dedup();
    let ancien = |f: &PathBuf| f.is_file() && f.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("stormshield-") || n.starts_with("fortigate-") || n == "rapport-migration.csv" || n == rapport_pdf::NOM);
    // Chemins réels : Windows ne distingue pas « Root » de « root », Linux si.
    let vrai = |f: &Path| f.canonicalize().unwrap_or_else(|_| f.to_path_buf());
    let neufs: std::collections::HashSet<PathBuf> = ecrits.iter().map(|x| vrai(&x.0)).collect();
    let mut l: Vec<PathBuf> = dossiers.iter().flat_map(|d| dans(d)).filter(ancien).filter(|f| !neufs.contains(&vrai(f))).collect();
    l.sort();
    l
}
/// `sw1tch apm` : VPN SSL FortiGate vers F5 BIG-IP APM.
fn acces_distant(args: &[String]) -> Result<u8, String> {
    let (mut vdom, mut sortie, mut ecraser, mut fichiers, mut it) = (String::new(), PathBuf::from("."), false, vec![], args.iter());
    while let Some(a) = it.next() {
        let mut v = || it.next().cloned().ok_or(format!("{a} attend une valeur"));
        match a.as_str() {
            "--vdom" => vdom = v()?,
            "--sortie" => sortie = v()?.into(),
            "--ecraser" => ecraser = true,
            x if x.starts_with("--") => return Err(format!("option inconnue « {x} ». Voir sw1tch --aide")),
            x => fichiers.push(lire(Path::new(x))?),
        }
    }
    if fichiers.is_empty() {
        return Err("aucun fichier à convertir. Voir sw1tch --aide".into());
    }
    let r = apm::convertir(&fichiers.join("\n"), &vdom)?;
    let mut ecrits: Vec<(PathBuf, String)> = r.fichiers.iter().map(|f| (sortie.join(f.nom), f.texte.clone())).collect();
    ecrits.push((sortie.join("rapport-migration.csv"), r.rapport()));
    ecrire(&sortie, &ecrits, ecraser)?;
    println!("{}", r.bilan_texte());
    eprintln!("{} Détail en tête du rapport :", r.alerte());
    for (lieu, nom, m) in &r.a_regler() {
        eprintln!("  {lieu}{}{nom} : {m}", if nom.is_empty() { "" } else { ", " });
    }
    Ok(2)
}

/// `sw1tch adc` : répartiteurs de charge.
fn repartiteur(args: &[String]) -> Result<u8, String> {
    let (mut cible, mut sortie, mut ecraser, mut fichiers, mut it) = (None, PathBuf::from("."), false, vec![], args.iter());
    while let Some(a) = it.next() {
        let mut v = || it.next().cloned().ok_or(format!("{a} attend une valeur"));
        match a.as_str() {
            "--vers" => cible = Some(adc::Cible::lire(&v()?).ok_or("--vers attend f5 ou fortiadc")?),
            "--sortie" => sortie = v()?.into(),
            "--ecraser" => ecraser = true,
            x if x.starts_with("--") => return Err(format!("option inconnue « {x} ». Voir sw1tch --aide")),
            x => fichiers.push((x.to_string(), lire(Path::new(x))?)),
        }
    }
    if fichiers.is_empty() {
        return Err("aucun fichier à convertir. Voir sw1tch --aide".into());
    }
    let r = adc::convertir_fichiers(&fichiers, cible.ok_or("--vers est obligatoire : f5 ou fortiadc")?)?;
    let ecrits = [(sortie.join(r.fichier.nom), r.fichier.texte.clone()), (sortie.join("rapport-migration.csv"), r.rapport())];
    ecrire(&sortie, &ecrits, ecraser)?;
    println!("{}", r.bilan_texte());
    let l = r.a_regler();
    if l.is_empty() {
        println!("{}", r.alerte());
        return Ok(0);
    }
    eprintln!("{} Détail en tête du rapport :", r.alerte());
    for (lieu, nom, m) in &l {
        eprintln!("  {lieu}{}{nom} : {m}", if nom.is_empty() { "" } else { ", " });
    }
    Ok(2)
}

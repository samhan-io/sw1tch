//! Secrets : aucun ne sort. Le réglage est retiré, et une entrée qui s'ouvrirait sans lui est désactivée ou non écrite.

use super::arbre::*;
use super::refs::{cite_iface, cite_objet, de_regles};
use super::Journal;
use crate::lit_fgt::guillemet_ouvert;
use crate::masque::{formes_de_jeton, jetons};
use crate::masque_listes::{annonce_secret, classe_fgt, cle_tres_secrete, formes_secretes, porte_secret, proche_secret, secret_fort, Classe, Motifs};
use crate::outils::uniq;
use std::cell::RefCell;
use std::collections::HashMap;

/// Morceaux de noms de réglages qui ressemblent à un secret sans en être un.
const FAUX: [&str; 34] = [
    "key-exchange", "keylife", "key-chain", "keychain", "public-key", "hostkey", "keyword", "key-id", "key-type", "set-community", "match-community", "send-community", "community-type", "passwd-time", "passwd-policy",
    "password-expire", "password-policy", "password-renewal", "fortitoken", "passive", "bypass", "passthrough", "pass-through", "passthru", "expired-password", "password-attr", "password-delimiter",
    "set-extcommunity", "password-encoding", "sso-attribute-key", "reuse-password", "client-rekey", "gtk-rekey", "ptk-rekey",
];
/// Réglages dont le nom ne dit rien mais qui portent un secret, ou peuvent en contenir un.
const AUTRES: &[(&str, &str)] = &[
    ("router rip/interface", "auth-string"),
    ("router ripng/interface", "auth-string"),
    ("vpn ipsec manualkey", "authkey enckey"),
    ("vpn ipsec manualkey-interface", "auth-key enc-key"),
    ("user fortitoken", "seed activation-code license"),
    ("user krb-keytab", "keytab"),
    ("system automation-action", "uri headers http-body script"),
    ("system automation-action/http-headers", "value"),
    ("system auto-script", "script"),
    ("system alias", "command"),
    ("vpn ssl web portal/bookmark-group/bookmarks/form-data", "value"),
    ("vpn ssl web user-bookmark/bookmarks/form-data", "value"),
    ("vpn ssl web user-group-bookmark/bookmarks/form-data", "value"),
];
/// Filtres d'adresses et signatures : un paramètre y est un motif à reconnaître, pas un jeton.
const MOTIFS: [&str; 6] = ["webfilter urlfilter", "ips custom", "application custom", "firewall proxy-address", "videofilter", "waf"];
const LIBRES: [&str; 8] = ["comment", "comments", "description", "alias", "label", "global-label", "buffer", "message"];

fn porte(sec: &str, k: &str, v: &str) -> bool {
    let identite = v.split_once("://").is_some_and(|(_, r)| r.split('/').next().unwrap_or("").contains('@'));
    identite || !formes_de_jeton(v).is_empty() || porte_secret(v, LIBRES.contains(&k), MOTIFS.iter().any(|m| sec.starts_with(m)))
}
/// Ce réglage porte un secret. Dans le doute, oui.
pub(crate) fn est_secret(sec: &str, r: &Reglage) -> bool {
    if r.vals.iter().all(|v| v.0.trim().is_empty()) {
        return false;
    }
    let (k, v) = (r.cle.as_str(), r.texte());
    let bascule = ["enable", "disable"].contains(&v.as_str());
    if porte(sec, k, &v) || (!bascule && ["webhook", "http-body"].iter().any(|x| k.contains(x))) {
        return true;
    }
    if AUTRES.iter().any(|(s, l)| *s == sec && l.split(' ').any(|x| x == k)) {
        return true;
    }
    if sec.contains("gui-dashboard") || (sec == "authentication scheme" && k == "kerberos-keytab") {
        return false;
    }
    match classe_fgt(sec, k) {
        Classe::Secret => true,
        Classe::Inconnu => {
            let nu = FAUX.iter().fold(k.to_lowercase(), |s, f| s.replace(f, ""));
            !bascule && (cle_tres_secrete(&nu) || nu.contains("auth-pass") || nu.contains("keytab") || (nu == k && proche_secret(k)))
        }
        _ => false,
    }
}

/// Ce que devient l'entrée privée de son secret, et ce qu'il faut en dire.
enum Suite {
    /// Gardée telle quelle : elle ne marche pas, ou est refusée à l'import, tant que le secret manque.
    Garde(&'static str),
    /// Gardée, mais éteinte par ce réglage.
    Eteint(&'static str, &'static str, &'static str),
    /// Non écrite.
    Omise(&'static str),
}
fn suite(sec: &str) -> Suite {
    use Suite::*;
    match sec {
        "system admin" => Omise("Compte d'administration non écrit : sans mot de passe, il s'ouvrirait à tous. Le recréer sur l'équipement, avec ses adresses autorisées (trusthost)."),
        "system api-user" => Omise("Compte d'API non écrit : le recréer, puis générer une nouvelle clé."),
        "system snmp community" => Omise("Communauté SNMP non écrite : la recréer. La supervision ne répond pas d'ici là."),
        "system snmp user" => Omise("Utilisateur SNMP non écrit : le recréer avec ses deux mots de passe. La supervision ne répond pas d'ici là."),
        "user local" => Eteint("status", "disable", "Compte écrit désactivé : saisir le mot de passe, puis le réactiver (set status enable). Il ne peut pas se connecter d'ici là."),
        "user peer" => Omise("Pair non écrit : sans son mot de passe, le certificat seul suffirait. Le recréer."),
        "user group" => Omise("Comptes invités non écrits : les recréer."),
        "vpn certificate local" => Omise("Certificat non écrit : sa clé privée n'est pas reprise. L'importer avec sa clé avant le reste, sous le même nom. Ce qui le cite est refusé d'ici là."),
        "firewall ssh local-key" | "firewall ssh local-ca" => Omise("Clé SSH non écrite : l'importer ou en créer une nouvelle."),
        "system acme" => Omise("Comptes ACME non écrits : ils sont recréés à la prochaine demande de certificat."),
        "wireless-controller vap" => Omise("Réseau Wi-Fi non écrit, pour ne jamais l'ouvrir sans clé : le recréer. Ce qui le cite est refusé d'ici là."),
        "wireless-controller mpsk-profile" => Omise("Clés Wi-Fi non écrites : les recréer."),
        "vpn ipsec phase1" | "vpn ipsec phase1-interface" => Garde("Sans ce secret, le tunnel est refusé à l'import, avec les règles et les routes qui le citent : l'ajouter dans le fichier juste avant l'import, ou créer le tunnel à la main d'abord."),
        "vpn ipsec manualkey" | "vpn ipsec manualkey-interface" => Garde("Tunnel à clé manuelle refusé à l'import tant que les clés manquent."),
        "user radius" | "user tacacs+" | "user ldap" | "user fsso" | "user fsso-polling" | "user domain-controller" | "user krb-keytab" => Garde("Aucune connexion par ce serveur tant que le secret manque, et l'équipement peut refuser l'entrée, avec les groupes qui la citent : l'ajouter dans le fichier juste avant l'import."),
        "router bgp/neighbor" | "router bgp/neighbor-group" => Eteint("shutdown", "enable", "Voisin BGP écrit éteint, pour ne pas ouvrir une session sans authentification : saisir le mot de passe, puis « set shutdown disable »."),
        "system sdn-connector" => Eteint("status", "disable", "Connecteur écrit désactivé : saisir le secret, puis le réactiver."),
        "system interface" => Garde("La connexion (PPPoE) ne monte pas tant que le mot de passe manque."),
        "system automation-action" => Garde("Adresse, en-têtes, corps et script d'une action peuvent contenir un jeton : les remettre à la main. L'action ne marche pas d'ici là."),
        "system auto-script" => Garde("Un script peut contenir un mot de passe : le remettre à la main."),
        "system email-server" => Garde("Aucun e-mail envoyé tant que le mot de passe manque."),
        "router key-chain" | "router ospf" | "router ospf6" | "router rip" | "router ripng" | "router isis" => Garde("Les voisins qui exigent cette clé ne répondent pas tant qu'elle manque."),
        "system ntp" => Garde("Serveur de temps authentifié : il est ignoré tant que la clé manque."),
        "log fortianalyzer setting" => Garde("Aucun journal envoyé tant que le secret manque."),
        _ => Garde("Cette fonction ne marche pas tant que le secret manque."),
    }
}

/// Un secret à ressaisir : jamais sa valeur.
#[derive(Clone, Debug)]
pub struct Ressaisir {
    pub vdom: String,
    pub section: String,
    pub entree: String,
    pub attributs: Vec<String>,
    pub effet: String,
}

fn usine(sec: &str, nom: &str) -> bool {
    nom.starts_with("Fortinet_") && ["vpn certificate local", "firewall ssh local-key", "firewall ssh local-ca"].contains(&sec)
}
/// Secrets relevés dans la conf lue, pour qu'aucun ne reparaisse ailleurs : dans un nom, un commentaire, le rapport.
#[derive(Default)]
pub(crate) struct Connus {
    forts: Motifs,
    /// Longueur de chaque valeur de `forts`, par numéro.
    tailles: Vec<usize>,
    faibles: Motifs,
    /// Numéro donné à chaque écriture rencontrée : deux noms différents le restent, même si seule la casse change.
    numeros: RefCell<HashMap<String, usize>>,
    /// Début du nom mis à la place d'un secret. Absent de la conf lue.
    debut: String,
}
impl Connus {
    pub fn relever(c: &Conf, texte: &str) -> Connus {
        let (mut surs, mut formes): (Vec<String>, Vec<String>) = (vec![], vec![]);
        let mut voir = |sec: &str, r: &Reglage| {
            let v = r.texte();
            let libre = LIBRES.contains(&r.cle.as_str());
            formes.extend(formes_secretes(&v, libre, MOTIFS.iter().any(|m| sec.starts_with(m))));
            formes.extend(formes_de_jeton(&v));
            if !est_secret(sec, r) || libre || porte(sec, &r.cle, &v) && classe_fgt(sec, &r.cle) != Classe::Secret && !v.contains("PRIVATE KEY") {
                return;
            }
            if AUTRES.iter().any(|(s, l)| *s == sec && l.split(' ').any(|x| x == r.cle)) && ["uri", "headers", "http-body", "script", "command", "value"].contains(&r.cle.as_str()) {
                if !["script", "command"].contains(&r.cle.as_str()) {
                    formes.extend(v.split(|c: char| c.is_whitespace() || "/?&=\":,;".contains(c)).filter(|x| x.len() >= 8 && x.chars().any(|c| c.is_ascii_digit()) && x.chars().any(char::is_alphabetic)).map(str::to_string));
                }
                return;
            }
            // Une clé sur plusieurs lignes peut être recopiée en partie.
            surs.extend(r.vals.iter().flat_map(|x| x.0.split('\n')).map(|x| x.trim().to_string()).filter(|x| !x.starts_with("-----")));
        };
        c.perdus.iter().for_each(|r| voir("", r));
        for (v, b) in c.sections() {
            visiter(b, &Lieu::racine(v), &mut |l, b| b.reglages().for_each(|r| voir(&l.sec, r)));
        }
        let courant = |v: &str| ["public", "private", "fortinet", "password", "fortinetpasswordmask", "enable", "disable"].contains(&v.to_lowercase().as_str());
        // Un secret égal à un mot de la syntaxe ne peut pas être remplacé partout.
        let mut mots: std::collections::HashSet<String> = c.sections().flat_map(|(_, s)| s.nom.split(' ').take(2)).map(str::to_string).collect();
        for (v, b) in c.sections() {
            visiter(b, &Lieu::racine(v), &mut |_, b| mots.extend(b.reglages().filter(|r| !r.cle.contains(char::is_uppercase)).map(|r| r.cle.clone())));
        }
        let mots = mots.into_iter().collect::<Vec<_>>().join(" ").to_ascii_lowercase();
        let ordinaire = |s: &str| !secret_fort(s) || mots.contains(&s.to_ascii_lowercase());
        let (forts, faibles): (Vec<String>, Vec<String>) = uniq(surs.into_iter().filter(|v| v.len() >= 4 && !courant(v))).into_iter().partition(|s| !ordinaire(s));
        let forts = uniq(forts.into_iter().chain(formes.into_iter().filter(|s| !courant(s) && !ordinaire(s))));
        let mut debut = "masque_".to_string();
        while texte.contains(&debut) {
            debut.insert(0, 'x');
        }
        // Dans la conf, un guillemet et une barre oblique inverse sont échappés.
        let forts = uniq(forts.into_iter().map(|s| s.to_ascii_lowercase()).flat_map(|s| [s.replace('\\', "\\\\").replace('"', "\\\""), s]));
        let tailles = forts.iter().map(String::len).collect();
        let motifs = |l: Vec<String>| Motifs::new(l.into_iter().enumerate().map(|(n, s)| (s.to_ascii_lowercase(), n)));
        Connus { forts: motifs(forts), tailles, faibles: motifs(faibles), debut, ..Default::default() }
    }
    /// Endroits d'un texte où se trouve un secret, sans tenir compte de la casse.
    fn places(&self, t: &str) -> Vec<(usize, usize)> {
        const ICI: char = '\u{1}';
        let bas = t.to_ascii_lowercase().replace(ICI, " ");
        let marque = self.forts.remplacer(&bas, "\u{1}");
        let (mut o, mut lu) = (vec![], 0);
        for (i, m) in marque.split(ICI).enumerate() {
            let mut reste = m;
            if i > 0 {
                let n = m.find(|c: char| !c.is_ascii_digit()).unwrap_or(m.len());
                let fin = lu + m[..n].parse::<usize>().ok().and_then(|n| self.tailles.get(n)).copied().unwrap_or(0);
                o.push((lu, fin));
                lu = fin;
                // Le séparateur ajouté devant un chiffre n'est pas dans le texte.
                reste = &m[n + usize::from(t[lu..].starts_with(|c: char| c.is_ascii_digit()))..];
            }
            lu += reste.len();
        }
        o
    }
    /// `brut` : texte de la conf, où guillemets et barres obliques inverses sont échappés.
    /// Le remplacement se défait sans ambiguïté : deux textes différents ne donnent jamais le même.
    fn remplacer(&self, t: &str, brut: bool) -> String {
        let (mut o, mut i) = (String::new(), 0);
        for (d, f) in self.places(t) {
            let vu = &t[d..f];
            let vu = if brut { jetons(&format!("\"{vu}\"")).first().map_or(vu.to_string(), |x| x.0.clone()) } else { vu.to_string() };
            let mut l = self.numeros.borrow_mut();
            let suivant = l.len() + 1;
            let n = *l.entry(vu).or_insert(suivant);
            o += &format!("{}{}{n}", &t[i..d], self.debut);
            if t[f..].starts_with(|c: char| c.is_ascii_digit() || c == '_') {
                o.push('_');
            }
            i = f;
        }
        o + &t[i..]
    }
    pub fn cacher(&self, t: &str) -> String {
        self.remplacer(t, false)
    }
    pub fn reste(&self, t: &str) -> bool {
        self.forts.contient(&t.to_ascii_lowercase())
    }
    fn marque(&self, t: &str) -> bool {
        t.contains(&self.debut)
    }
    /// La conf lue, où chaque secret recopié dans un nom est remplacé partout par le même mot : les noms et ce qui les cite restent d'accord.
    /// Les noms de sections et de réglages ne changent pas.
    pub fn nettoyer(&self, texte: &str) -> String {
        let mut dedans = false;
        texte.split_inclusive('\n').map(|l| {
            let suite = dedans;
            dedans ^= guillemet_ouvert(l);
            if suite {
                return self.remplacer(l, true);
            }
            let t = l.trim_start();
            if t.starts_with('#') || t.starts_with("config ") {
                return l.to_string();
            }
            let mot = |t: &str| t.find(char::is_whitespace).map_or(t.len(), |i| i + t[i..].len() - t[i..].trim_start().len());
            let mut d = l.len() - t.len() + mot(t);
            if ["set", "unset", "append", "select", "unselect"].iter().any(|m| t.strip_prefix(m).is_some_and(|r| r.starts_with(char::is_whitespace))) {
                d += l[d..].find(|c: char| c.is_whitespace() || c == '"').unwrap_or(l.len() - d);
            }
            format!("{}{}", &l[..d], self.remplacer(&l[d..], true))
        }).collect()
    }
    /// Noms touchés, et commentaires qui parlent d'un mot de passe : à relire.
    pub fn dire(&self, c: &Conf, j: &mut Journal) {
        let (mut noms, mut notes): (Vec<Lieu>, Vec<Lieu>) = (vec![], vec![]);
        for (v, b) in c.sections() {
            visiter(b, &Lieu::racine(v), &mut |l, b| {
                if (b.edit && self.marque(&b.nom)) || b.reglages().any(|r| r.cle == "name" && self.marque(&r.texte())) {
                    noms.push(l.clone());
                }
                if b.reglages().any(|r| LIBRES.contains(&r.cle.as_str()) && r.cle != "buffer" && annonce_secret(&r.texte())) {
                    notes.push(l.clone());
                }
            });
        }
        if !noms.is_empty() {
            j.point("manual", "Noms", format!("Un mot de passe de la conf était repris dans {} nom(s). Il y est remplacé par « {}… », au même endroit partout où ce nom est cité : {}. Changer ce mot de passe, puis renommer.", noms.len(), self.debut, super::lister(&noms)));
        }
        if !notes.is_empty() {
            j.point("verify", "Commentaires", format!("{} commentaire(s) parlent d'un mot de passe ou d'une clé. Ils sont gardés : vérifier qu'ils n'en donnent aucun avant de transmettre le fichier. Endroits : {}.", notes.len(), super::lister(&notes)));
        }
    }
}

/// Retire tous les secrets d'une conf.
pub(crate) fn retirer(c: &mut Conf, connus: &Connus, j: &mut Journal) {
    let mut usines = 0;
    for (vdom, sec) in c.sections_mut() {
        let haut = Lieu::racine(&vdom);
        // Entrées fournies avec l'équipement, liées à lui.
        let nom = sec.nom.clone();
        sec.fils.retain(|e| {
            let Elt::B(b) = e else { return true };
            if !usine(&nom, &b.nom) {
                return true;
            }
            usines += 1;
            j.retire(&vdom, &format!("{nom}|{}", b.nom), "*");
            false
        });
        nettoyer(sec, &haut, connus, j);
    }
    if usines > 0 {
        j.point("info", "Certificats d'usine", format!("{usines} certificat(s) et clé(s) « Fortinet_ » non repris : ils sont propres à chaque équipement, et le nouveau a les siens. Si les postes font confiance à l'autorité de l'ancien pour le déchiffrement TLS, leur installer la nouvelle."));
    }
}
/// Retire les secrets d'un bloc et de ses sous-blocs. Faux si le bloc lui-même ne doit pas être écrit.
fn nettoyer(b: &mut Bloc, haut: &Lieu, connus: &Connus, j: &mut Journal) -> bool {
    let l = haut.dans(b);
    let mut ote: Vec<String> = vec![];
    b.fils.retain(|e| {
        let Elt::R(r) = e else { return true };
        // Un secret recopié ailleurs : dans un texte libre, ou dans un réglage que rien ne relie à un objet.
        // Un nom et ce qui le cite le gardent, sous son remplaçant ; une règle aussi, pour ne perdre aucune condition.
        let libre = LIBRES.contains(&r.cle.as_str());
        let nom = || r.cle == "name" || cite_objet(&l.sec, &r.cle).is_some() || cite_iface(&l.sec, &r.cle) || de_regles(&l.sec);
        let recopie = || { let t = r.texte(); if libre { connus.marque(&t) || connus.faibles.contient(&t.to_ascii_lowercase()) } else { connus.marque(&t) && !nom() } };
        // Ôter d'une règle ou d'un groupe ce qu'il cite l'élargirait : la référence reste, avec son remplaçant.
        let cite = !libre && classe_fgt(&l.sec, &r.cle) != Classe::Secret && (cite_objet(&l.sec, &r.cle).is_some() || cite_iface(&l.sec, &r.cle));
        let garde = !((est_secret(&l.sec, r) && !cite && !(r.cle == "name" && connus.marque(&r.texte()) && classe_fgt(&l.sec, "name") != Classe::Secret)) || recopie());
        if !garde {
            ote.push(r.cle.clone());
            j.retire(&l.vdom, &l.chemin, &r.nom());
        }
        garde
    });
    let ote = uniq(ote);
    let mut garder = true;
    let noter = |ote: Vec<String>, effet: &str, j: &mut Journal| {
        let mut p = l.chemin.split('|');
        let section = p.next().unwrap_or("").to_string();
        j.secrets.push(Ressaisir { vdom: l.vdom.clone(), section, entree: p.collect::<Vec<_>>().join(", "), attributs: ote, effet: effet.into() });
    };
    if !ote.is_empty() {
        let s = match suite(&l.sec) {
            Suite::Garde("Cette fonction ne marche pas tant que le secret manque.") => suite(l.sec.split('/').next().unwrap_or("")),
            s => s,
        };
        match s {
            Suite::Garde(m) => noter(ote, m, j),
            Suite::Eteint(k, v, m) if b.edit => {
                let deja = b.est(k, v);
                if !deja {
                    j.change(&l.vdom, &l.chemin, k, v);
                    b.poser(Reglage::neuf(k, &[v], false));
                }
                // Une entrée déjà éteinte doit le rester : ne pas dire de la rallumer.
                noter(ote, if deja { "Déjà désactivé dans la conf lue : il le reste, même avec son secret ressaisi." } else { m }, j);
            }
            Suite::Eteint(_, _, m) => noter(ote, m, j),
            Suite::Omise(m) => {
                noter(ote, m, j);
                garder = !b.edit;
            }
        }
    }
    b.fils.retain_mut(|e| {
        let Elt::B(x) = e else { return true };
        let ok = nettoyer(x, &l, connus, j);
        if !ok {
            j.omettre(&l.dans(x));
        }
        ok
    });
    garder
}

/// Ce qui perd sa protection quand un jeton ou un compte n'est pas repris.
pub(crate) fn second_facteur(c: &mut Conf, j: &mut Journal) {
    for (vdom, sec) in c.sections_mut().filter(|x| x.1.nom == "user local") {
        let nom = sec.nom.clone();
        for e in sec.entrees_mut().filter(|e| e.get("fortitoken").is_some()) {
            let chemin = format!("{nom}|{}", e.nom);
            for k in ["fortitoken", "two-factor"] {
                if e.get(k).is_some() {
                    e.oter(k);
                    j.retire(&vdom, &chemin, k);
                }
            }
            if !e.est("status", "disable") {
                e.poser(Reglage::neuf("status", &["disable"], false));
                j.change(&vdom, &chemin, "status", "disable");
            }
            j.point("manual", super::endroit(&vdom, &nom, &e.nom), "Le FortiToken est lié au numéro de série de l'ancien équipement : il n'est pas repris. Compte écrit désactivé, pour ne pas ouvrir un accès sans second facteur. Affecter un nouveau jeton, puis le réactiver.");
        }
    }
    // Sauvegarde déjà expurgée : le compte n'a plus de mot de passe, et rien ne dit que l'équipement le refuserait.
    for (vdom, sec) in c.sections_mut().filter(|x| x.1.nom == "user local") {
        for e in sec.entrees_mut() {
            let ailleurs = ["ldap-server", "radius-server", "tacacs+-server"].iter().any(|k| e.get(k).is_some());
            if !(e.est("type", "password") || (e.get("type").is_none() && !ailleurs)) || e.get("passwd").is_some() || e.est("status", "disable") {
                continue;
            }
            e.poser(Reglage::neuf("status", &["disable"], false));
            j.change(&vdom, &format!("user local|{}", e.nom), "status", "disable");
            j.point("manual", super::endroit(&vdom, "user local", &e.nom), "La conf lue n'a pas le mot de passe de ce compte. Compte écrit désactivé, pour ne pas l'ouvrir sans mot de passe : le saisir, puis le réactiver (set status enable).");
        }
    }
    // Un administrateur dont le mot de passe vit ailleurs est gardé, sauf s'il peut aussi entrer sans rien.
    for (vdom, sec) in c.sections_mut().filter(|x| x.1.nom == "system admin") {
        sec.fils.retain(|e| {
            let Elt::B(b) = e else { return true };
            let sur = (b.est("remote-auth", "enable") || b.est("peer-auth", "enable")) && b.get("fortitoken").is_none();
            if !sur {
                let l = Lieu::racine(&vdom).dans(&Bloc::config("system admin", vec![])).dans(b);
                j.omettre(&l);
                if !j.secrets.iter().any(|s| s.section == "system admin" && s.entree == b.nom) {
                    j.point("manual", super::endroit(&vdom, "system admin", &b.nom), "Compte d'administration non écrit : la conf lue n'a pas son mot de passe, ou il dépend d'un FortiToken lié à l'ancien équipement. Le recréer à la main.");
                }
                return false;
            }
            true
        });
    }
}

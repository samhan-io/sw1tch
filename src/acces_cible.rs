//! Écriture de l'accès distant sur la cible, et relecture de ce qui est écrit.
//!
//! FortiGate vers Stormshield : VPN SSL (OpenVPN), droit par défaut bloqué, un droit par groupe.
//! Stormshield vers FortiGate : le mode tunnel du VPN SSL n'existe plus à partir de FortiOS 7.6.3. L'accès
//! devient un tunnel IPsec IKEv2 pour postes nomades, avec les groupes dans les politiques.
//! Une authentification qui ne se traduit pas bloque l'accès ; une source ou un contrôle de poste perdu l'élargit.

use crate::acces::*;
use crate::controle::ecart;
use crate::modele::*;
use crate::outils::*;
use crate::routage::version_sns;
use crate::utilisateurs::{droit_sns, sur, termes_acces, Qui, Terme, Termes};
use crate::verif::Ecart;
use crate::vpn::{inter, plages, reseaux};

const LIEU: &str = "VPN SSL";
const NOM: &str = "VPN_NOMADES";
const POOL: &str = "NOMADES_POOL";
const RESEAU: &str = "NOMADES_RESEAU";
const PHASE1: &str = "aes128-sha256 aes256-sha256 aes128gcm-prfsha256 aes256gcm-prfsha384 chacha20poly1305-prfsha256";
const PHASE2: &str = "aes128-sha256 aes256-sha256 aes128gcm aes256gcm chacha20poly1305";
/// Identifiant et URL jamais recopiés : voir `utilisateurs::sur`.
fn noms(l: &[String], n: usize) -> String {
    premiers(&l.iter().map(|x| sur(x)).collect::<Vec<_>>(), n)
}

/// Nom libre (favori, portail, domaine) : masqué s'il ressemble à un secret.
fn propre(s: &str) -> String {
    if s.contains(['=', '@']) || s.contains("://") || (crate::masque_listes::cle_tres_secrete(s) && s.contains(|c: char| c.is_ascii_digit())) { "(nom masqué)".into() } else { sur(s) }
}
/// Type d'un favori, s'il est connu.
fn genre_favori(s: &str) -> &str {
    if ["citrix", "ftp", "http", "https", "portforward", "rdp", "rdpnative", "sftp", "smb", "ssh", "telnet", "vnc", "web"].contains(&s) { s } else { "type inconnu" }
}

/// Ce qui sera écrit, décidé avant l'écriture des règles.
#[derive(Clone, Debug, Default)]
pub(crate) struct Plan {
    /// Le VPN SSL lu servait.
    on: bool,
    ecrire: bool,
    /// Service allumé, ou tunnel créé.
    actif: bool,
    /// Raisons qui laissent l'accès fermé.
    refus: Vec<String>,
    elargi: bool,
    nom: String,
    pools: Vec<(&'static str, Iv)>,
    /// Tout le trafic du poste passe par le tunnel.
    tout: bool,
    nets: Vec<Iv>,
    dns: Vec<i64>,
    suffixe: String,
    port: Option<i64>,
    inactivite: Option<i64>,
    /// Adresse publique, ou interface de sortie côté FortiGate.
    sortie: String,
    voulus: Vec<(bool, Terme)>,
    droits: Vec<(bool, String)>,
    /// Refus qui ne s'écrivent pas, avec leur rang parmi `voulus`.
    refus_perdus: Vec<(usize, String)>,
    /// Interface d'écoute du service, à imposer aussi sur la cible.
    ecoute: String,
    /// Les adresses des postes recouvrent un réseau connu : elles ne désignent pas le VPN.
    chevauche: bool,
    flags: Vec<Marque>,
}
impl Plan {
    /// Décidé, et laissé fermé.
    pub(crate) fn ferme(&self) -> bool {
        self.ecrire && !self.actif
    }
    fn dire(&mut self, sev: &'static str, m: impl Into<String>) {
        marque(&mut self.flags, sev, m);
    }
    fn refuser(&mut self, m: impl Into<String>) {
        let m = m.into();
        self.dire("manual", format!("Accès laissé fermé : {m}."));
        self.refus.push(m);
    }
    fn elargir(&mut self, m: impl Into<String>) {
        self.elargi = true;
        self.dire("manual", format!("ACCÈS ÉLARGI : {}", m.into()));
    }
}
impl Acces {
    /// Identités admises dans le tunnel, à créer aussi sur la cible.
    pub(crate) fn admis(&self) -> impl Iterator<Item = &Terme> {
        self.plan.voulus.iter().filter(|x| x.0).map(|x| &x.1)
    }
}

/// Réseau raccordé ou route qui recouvre les adresses des postes.
fn recouvre(ir: &Ir, l: &[Iv]) -> Option<String> {
    let touche = |a: i64, n: i64| !inter(l, &[(net_start(a, n), net_start(a, n) + taille(n) - 1)]).is_empty();
    let i = ir.ifaces.values().filter(|i| i.genre != TypeIf::Tunnel).find_map(|i| i.ip.iter().chain(&i.secondaires).find(|x| touche(x.0, x.1)).map(|x| format!("le réseau de l'interface « {} » ({}/{})", i.name, n2ip(net_start(x.0, x.1)), x.1)));
    i.or_else(|| ir.routes_lues().find(|r| r.on && r.len > 0 && !ir.est_ssl(&r.ifc) && touche(r.net, r.len)).map(|r| format!("la route vers {}/{}", n2ip(r.net), r.len)))
        .or_else(|| ir.tunnels.iter().find(|t| t.actif() && t.reseaux(true).iter().any(|v| *v != (0, MAX) && !inter(l, &[*v]).is_empty())).map(|t| format!("le tunnel IPsec « {} »", t.nom)))
}
/// La règle ne vise que des adresses données aux postes nomades.
pub(crate) fn vers_les_postes(ir: &Ir, r: &Regle) -> bool {
    let c = Resolveur::new(ir).cote(&r.dst, r.dst_neg);
    !r.dst_neg && c.op.is_empty() && !c.missing && dans(&c.iv, &ir.plages_ssl())
}
fn dans(a: &[Iv], b: &[Iv]) -> bool {
    !a.is_empty() && inter(a, b) == merge(a)
}
fn texte_iv(l: &[Iv]) -> String {
    premiers(&l.iter().map(|v| match span_len(v.0, v.1) { Some(m) => format!("{}/{m}", n2ip(v.0)), None => format!("{}-{}", n2ip(v.0), n2ip(v.1)) }).collect::<Vec<_>>(), 5)
}

/// Avant les identités : ce que l'accès distant demande, et les règles qui en dépendent.
pub(crate) fn juger(ir: &mut Ir, vers_fgt: bool, sns: &str) {
    let ssl: Vec<String> = ir.ifaces.keys().filter(|n| ir.est_ssl(n)).cloned().collect();
    if vers_fgt { juger_fgt(ir, !ssl.is_empty()) } else { juger_sns(ir, &ssl, version_sns(sns)) }
}

/* ---------- vers Stormshield ---------- */

fn juger_sns(ir: &mut Ir, ssl: &[String], version: Option<(i64, i64, i64)>) {
    let v = ir.acces.fgt.clone();
    if v.is_none() && ssl.is_empty() {
        return;
    }
    let bandes = ir.plages_ssl();
    if !ssl.is_empty() {
        ir.ifaces.values_mut().filter(|i| ssl.contains(&i.name)).for_each(|i| i.to = SNS.into());
        regles_sns(ir, ssl, &bandes);
    }
    let Some(v) = v else {
        ir.point("manual", LIEU, "Des politiques visent les postes du VPN SSL, mais ses réglages (« config vpn ssl settings ») ne sont pas dans le fichier : service à créer à la main. Les règles sont écrites et limitées au trafic du VPN SSL.");
        return;
    };
    inventaire(ir, &v);
    if v.interfaces.is_empty() && v.regles.is_empty() && v.politiques.is_empty() {
        return;
    }
    let mut p = Plan { on: v.en_service(), nom: "VPN SSL".into(), port: Some(v.port), suffixe: v.suffixe.split([',', ';', ' ']).next().unwrap_or("").into(), ..Default::default() };
    if !v.en_service() {
        p.dire("info", if !v.actif { "VPN SSL désactivé dans la conf lue : il reste éteint." } else if v.interfaces.is_empty() { "Aucune interface d'écoute dans la conf lue : le VPN SSL ne servait pas, il reste éteint." } else { "Sources « tout sauf all » : personne ne pouvait se connecter. Il reste éteint." });
    }
    if v.certificat_client {
        p.dire("manual", "Un certificat client était exigé de tout le monde (reqclientcert, user-peer ou force-two-factor-auth). Aucun équivalent documenté dans le VPN SSL Stormshield : aucun droit n'est donné, l'accès est BLOQUÉ. Choisir une autre authentification forte (TOTP) avant d'ouvrir.");
    }
    // Droits, dans l'ordre d'évaluation.
    let politiques = identites_politiques(ir, &v);
    let mut utiles: Vec<&Portail> = vec![];
    for d in v.droits() {
        let quoi = format!("{} « {} »", if d.qui.groupe { "groupe" } else { "utilisateur" }, sur(&d.qui.nom));
        let origine = d.regle.map_or("portail par défaut".to_string(), |r| format!("règle d'authentification {}", clean(&r.id)));
        let mut passe = !v.certificat_client;
        match d.portail {
            None => {
                p.dire("manual", format!("Portail « {} » absent de la conf ({origine}) : accès BLOQUÉ pour le {quoi}.", sur(d.nom_portail)));
                passe = false;
            }
            Some(x) if !x.tunnel => {
                p.dire(if x.web { "manual" } else { "info" }, format!("Portail « {} » sans mode tunnel ({origine}) : le {quoi} n'avait {} et n'obtient aucun droit de tunnel.", propre(&x.nom), if x.web { "que l'accès web, sans équivalent," } else { "aucun accès" }));
                passe = false;
            }
            _ => {}
        }
        if let Some(r) = d.regle.filter(|_| passe) {
            if r.certificat_client {
                p.dire("manual", format!("Règle d'authentification {} : certificat client exigé, sans équivalent. Accès BLOQUÉ pour le {quoi}.", clean(&r.id)));
                passe = false;
            } else if r.sources.personne() {
                p.dire("info", format!("Règle d'authentification {} : sources « tout sauf all », elle n'admettait personne.", clean(&r.id)));
                passe = false;
            }
        }
        match termes_acces(ir, d.qui.groupe, &d.qui.nom, "") {
            Ok(l) if l.is_empty() => p.dire("verify", format!("Le {quoi} n'a aucun membre actif : aucun droit écrit.")),
            Ok(l) => {
                let l = if passe && d.regle.is_some() { accordes(l, politiques.as_deref()) } else { l };
                if l.is_empty() {
                    p.dire("manual", format!("Le {quoi} a une règle d'authentification, mais aucune politique active du VPN SSL ne le cite : il n'avait aucun accès. Aucun droit écrit."));
                    continue;
                }
                for t in l.into_iter().filter(|t| !p.voulus.iter().any(|x| x.1 == *t)).collect::<Vec<_>>() {
                    p.voulus.push((passe, t));
                }
                if let Some(x) = d.portail.filter(|x| passe && !utiles.iter().any(|y| y.nom == x.nom)) {
                    utiles.push(x);
                }
            }
            Err(m) if passe => p.dire("manual", format!("Accès BLOQUÉ pour le {quoi} : {m}.")),
            Err(m) => {
                p.refus_perdus.push((p.voulus.len(), quoi.clone()));
                p.dire("manual", format!("Le {quoi} ne doit pas avoir de tunnel, mais ne peut pas être nommé sur la cible ({m})."));
            }
        }
        if d.regle.is_none() && passe {
            p.dire("verify", format!("Le {quoi} n'a pas de règle d'authentification : il entrait par le portail par défaut « {} ». Seul ce groupe est repris, jamais « tous les utilisateurs ».", sur(d.nom_portail)));
        }
    }
    let sans_nom: Vec<String> = v.regles.iter().filter(|r| r.qui.is_empty()).map(|r| clean(&r.id)).collect();
    if !sans_nom.is_empty() {
        p.dire("manual", format!("Règle(s) d'authentification sans groupe ni utilisateur : {}. Aucun droit donné, plutôt que « tout le monde ».", premiers(&sans_nom, 8)));
    }
    // Restrictions perdues.
    if v.sources.limite() {
        p.elargir(format!("le VPN SSL n'acceptait que ces adresses publiques : {}. Stormshield répond à toutes. Désactiver la règle implicite du VPN SSL et la remplacer par des règles limitées à ces sources.", noms(&[v.sources.texte()], 1)));
    }
    let passantes: Vec<&RegleAuth> = v.regles.iter().filter(|r| !r.certificat_client && !r.sources.personne() && v.portail(&r.portail).is_some_and(|x| x.tunnel)).collect();
    for r in &passantes {
        let id = clean(&r.id);
        if r.sources.limite() {
            p.elargir(format!("la règle d'authentification {id} n'admettait que ces adresses publiques : {}. Restriction perdue.", noms(&[r.sources.texte()], 1)));
        }
        if !r.interfaces.is_empty() && v.interfaces.iter().any(|i| !r.interfaces.contains(i)) {
            p.elargir(format!("la règle d'authentification {id} ne valait que depuis {}. Restriction perdue.", noms(&r.interfaces, 5)));
        }
        if !["any", ""].contains(&r.methode.as_str()) {
            p.dire("verify", format!("Règle d'authentification {id} : méthode « {} » imposée. Choisir la même dans la politique d'authentification.", noms(std::slice::from_ref(&r.methode), 1)));
        }
        if r.chiffrement != "high" {
            p.dire("verify", format!("Règle d'authentification {id} : niveau de chiffrement « {} » non repris (cipher). Vérifier celui du service.", noms(std::slice::from_ref(&r.chiffrement), 1)));
        }
        if !r.royaume.is_empty() {
            p.dire("manual", format!("Règle d'authentification {id} : domaine (realm) « {} » sans équivalent. Ses groupes se connectent comme les autres.", sur(&r.royaume)));
        }
    }
    for x in v.controles.iter().map(|c| format!("contrôle du poste perdu : {c}")).chain(utiles.iter().filter(|x| !x.controles.is_empty()).map(|x| format!("contrôle du poste perdu sur le portail « {} » : {}", propre(&x.nom), x.controles.join(", ")))) {
        p.elargir(format!("{x}. À refaire dans « Vérification du poste client (ZTNA) », à partir de SNS 4.8."));
    }
    for x in utiles.iter().filter(|x| x.une_session) {
        p.dire("verify", format!("Portail « {} » : une seule session par utilisateur, limite non reprise.", propre(&x.nom)));
    }
    if !p.voulus.iter().any(|x| x.0) {
        p.refuser("aucune identité admise ne se traduit");
    }
    // Adresses des postes.
    let mut noms_pool: Vec<String> = vec![];
    for x in &utiles {
        if x.attribution != "range" {
            p.refuser(format!("portail « {} » : adresses données par {}, sans équivalent", propre(&x.nom), if x.attribution == "dhcp" { "un serveur DHCP" } else { "l'annuaire ou le serveur RADIUS" }));
        }
        noms_pool.extend(if x.pools.is_empty() { &v.pools } else { &x.pools }.iter().cloned());
    }
    let noms_pool = uniq(noms_pool);
    let lues: Vec<Vec<Iv>> = noms_pool.iter().map(|n| plages(ir, n)).collect();
    let pool = merge(&lues.concat());
    if !utiles.is_empty() {
        let net = match pool.as_slice() { [(a, b)] => span_len(*a, *b).map(|m| (*a, *b, m)), _ => None };
        if noms_pool.is_empty() || lues.iter().any(Vec::is_empty) {
            p.refuser(format!("plage d'adresses des postes illisible ou absente ({})", if noms_pool.is_empty() { "tunnel-ip-pools vide".into() } else { noms(&noms_pool, 5) }));
        } else if let Some(m) = recouvre(ir, &pool) {
            p.refuser(format!("les adresses des postes ({}) recouvrent {m}. Stormshield bloquerait ce trafic comme une usurpation : choisir un autre réseau", texte_iv(&pool)));
        } else {
            match net {
                // Quatre adresses par poste, /28 au minimum pour chaque service.
                Some((a, b, m)) if m <= 27 && v.dtls => {
                    let moitie = a + (b - a) / 2;
                    p.pools = vec![("udppool", (a, moitie)), ("pool", (moitie + 1, b))];
                    p.dire("verify", format!("Réseau des postes {}/{m} partagé en deux : une moitié pour UDP, l'autre pour TCP. En SNS 4, chaque poste y prend 4 adresses : vérifier que le nombre de postes suffit.", n2ip(a)));
                }
                Some((a, b, m)) if m <= 28 => {
                    p.pools = vec![("pool", (a, b))];
                    p.dire("verify", format!("Réseau des postes {}/{m} donné au seul service TCP. En SNS 4, chaque poste y prend 4 adresses.", n2ip(a)));
                }
                _ => p.refuser(format!("Stormshield exige un réseau entier d'au moins /28 pour les postes, et la conf lue donne {}. Choisir un réseau libre, puis l'indiquer dans « pool » et « udppool »", texte_iv(&pool))),
            }
        }
        let distincts = uniq(utiles.iter().map(|x| { let mut l = if x.pools.is_empty() { v.pools.clone() } else { x.pools.clone() }; l.sort(); l.join(", ") }));
        if distincts.len() > 1 {
            p.dire("manual", format!("Chaque portail donnait ses propres adresses ({}) : Stormshield n'a qu'un réseau pour tous. Une règle qui reconnaît un groupe à son adresse source ne le distingue plus : y ajouter le groupe.", noms(&distincts, 4)));
        }
    }
    // Réseaux joignables.
    let complets = utiles.iter().filter(|x| !x.partage).count();
    let mut nets: Vec<Iv> = vec![];
    let mut ensembles: Vec<Vec<Iv>> = vec![];
    for x in utiles.iter().filter(|x| x.partage) {
        let mut l: Vec<Iv> = vec![];
        if x.reseaux_inverses {
            p.dire("manual", format!("Portail « {} » : « tout sauf {} » ne s'écrit pas. Remplacé par les destinations des règles.", propre(&x.nom), noms(&x.reseaux, 5)));
        }
        if x.reseaux.is_empty() || x.reseaux_inverses {
            let (dst, flous) = destinations(ir, ssl);
            l.extend(dst);
            if flous {
                p.dire("verify", format!("Portail « {} » : des destinations sans adresse fixe (nom DNS, négation, objet illisible) ne sont pas annoncées aux postes.", propre(&x.nom)));
            }
        } else {
            for n in &x.reseaux {
                let o = plages(ir, n);
                if o.is_empty() {
                    p.dire("manual", format!("Portail « {} » : « {} » n'a pas d'adresse fixe, les postes n'auront pas de route vers lui.", propre(&x.nom), sur(n)));
                }
                l.extend(o);
            }
        }
        let l = merge(&l);
        nets.extend(&l);
        if !ensembles.contains(&l) {
            ensembles.push(l);
        }
    }
    p.nets = merge(&nets);
    p.tout = !utiles.is_empty() && (complets == utiles.len() || p.nets == [(0, MAX)]);
    if complets > 0 && !p.tout {
        p.dire("manual", "Certains portails envoyaient tout le trafic du poste dans le tunnel, d'autres non. Stormshield n'a qu'un réglage : tunnel partagé pour tous. Le trafic Internet des postes concernés ne passe plus par le pare-feu.");
    }
    if ensembles.len() > 1 {
        p.dire("verify", "Les portails n'annonçaient pas les mêmes réseaux : tous les postes reçoivent maintenant les routes de tous. Les règles de filtrage, elles, gardent la limite de chaque groupe.");
    }
    if !utiles.is_empty() && !p.tout && p.nets.is_empty() {
        p.refuser("aucun réseau joignable n'a pu être établi");
    }
    // DNS.
    let propres: Vec<Vec<i64>> = utiles.iter().map(|x| if x.dns.is_empty() { v.dns.clone() } else { x.dns.clone() }).collect();
    p.dns = propres.first().cloned().unwrap_or_default();
    if propres.iter().any(|d| *d != p.dns) {
        p.dire("verify", format!("Les portails donnaient des serveurs DNS différents : tous les postes reçoivent {}.", premiers(&p.dns.iter().map(|&a| n2ip(a)).collect::<Vec<_>>(), 2)));
    }
    if let Some(x) = utiles.iter().find(|x| !x.suffixe.is_empty()).filter(|_| p.suffixe.is_empty()) {
        p.suffixe = x.suffixe.split([',', ';', ' ']).next().unwrap_or("").into();
    }
    for x in utiles.iter().filter(|x| !x.dns_par_domaine.is_empty()) {
        p.dire("manual", format!("Portail « {} » : serveurs DNS par domaine ({}) sans équivalent.", propre(&x.nom), noms(&x.dns_par_domaine, 5)));
    }
    if p.dns.is_empty() && !utiles.is_empty() {
        p.dire("info", "Aucun serveur DNS propre au VPN dans la conf lue : aucun n'est envoyé aux postes.");
    }
    if v.port < 1024 && v.port != 443 {
        p.dire("manual", format!("Port {} refusé par Stormshield (443 est le seul permis sous 1024) : port non écrit.", v.port));
        p.port = None;
    }
    p.inactivite = (1..=3600).contains(&v.inactivite).then_some(v.inactivite);
    p.dire(if p.inactivite.is_some() { "info" } else { "verify" }, format!("Durée maximale de session ({} s) sans équivalent.{}", v.session, if p.inactivite.is_some() { "" } else { " Le délai d'inactivité dépasse 3600 s, ou était sans limite : non repris." }));
    p.sortie = match v.interfaces.as_slice() { [i] => ir.ifaces.get(i).and_then(|i| i.ip).filter(|x| x.0 != 0).map_or(String::new(), |x| n2ip(x.0)), _ => String::new() };
    if p.sortie.is_empty() {
        p.dire("manual", "Adresse publique à donner aux postes : inconnue ou multiple. La saisir dans « serverPublicAddr ».");
    }
    let toutes = v.interfaces.iter().any(|i| i == "any") || ir.ifaces.values().filter(|i| i.genre != TypeIf::Tunnel && i.adressee()).all(|i| v.interfaces.contains(&i.name));
    if !toutes && !v.interfaces.is_empty() {
        let l = noms(&v.interfaces, 5);
        match v.interfaces.as_slice() {
            // Avec le port du portail captif, « BindAddr » est sans effet.
            [i] if p.port.is_some_and(|n| n != 443) && !p.sortie.is_empty() && version.is_none_or(|v| v >= (4, 7, 0)) => {
                p.ecoute = i.clone();
                p.dire("verify", format!("Le service n'écoutait que sur {l} : écoute limitée à l'adresse de cette interface (BindAddr et udpBindAddr, SNS 4.7 ou plus récent). Le port ne doit pas être celui du portail captif, sinon cette limite est sans effet."));
            }
            _ => p.elargir(format!("le service n'écoutait que sur {l}. Cette limite ne se traduit pas à coup sûr : Stormshield répond sur toutes ses interfaces. Désactiver la règle implicite du VPN SSL et la remplacer par des règles limitées à ces interfaces.")),
        }
    }
    if version.is_some_and(|v| v < (3, 2, 0)) {
        p.refuser("avant SNS 3.2, le VPN SSL n'a pas de réseau pour UDP (udppool) : la commande serait refusée");
    }
    if !v.suffixe.is_empty() && !suffixe_ok(&p.suffixe) || utiles.iter().any(|x| !x.suffixe.is_empty() && !suffixe_ok(x.suffixe.split([',', ';', ' ']).next().unwrap_or(""))) {
        p.dire("manual", "Suffixe DNS illisible, non repris : le saisir dans « domainName ».");
    }
    if !p.pools.is_empty() || p.refus.iter().any(|m| m.contains("adresses des postes") || m.contains("réseau entier")) {
        p.dire("info", "Si les adresses des postes changent, changer aussi celles des règles qui les visent.");
    }
    p.dire("manual", "À finir à la main : certificats du serveur et du client OpenVPN, politique d'authentification (écrite éteinte dans « Utilisateurs »), portail captif sur l'interface externe. Chaque poste doit passer au client VPN SSL de Stormshield.");
    p.ecrire = !utiles.is_empty();
    ir.acces.plan = p;
}

fn suffixe_ok(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| est_mot(c) || matches!(c, '.' | '-'))
}
/// Identités des politiques actives du VPN. `None` : l'une d'elles n'en nomme aucune, elle vaut pour toutes.
fn identites_politiques(ir: &Ir, v: &VpnSsl) -> Option<Vec<Terme>> {
    let l: Vec<&Politique> = v.politiques.iter().filter(|p| p.on).collect();
    (!l.iter().any(|p| p.qui.is_empty())).then(|| l.iter().flat_map(|p| &p.qui).flat_map(|q| termes_acces(ir, q.groupe, &q.nom, "").unwrap_or_default()).collect())
}
/// Une règle d'authentification ne sert qu'aux identités qu'une politique cite.
fn accordes(l: Vec<Terme>, politiques: Option<&[Terme]>) -> Vec<Terme> {
    let Some(pol) = politiques else { return l };
    l.into_iter().flat_map(|t| if compris(&t, pol) { vec![t] } else { pol.iter().filter(|x| compris(x, std::slice::from_ref(&t))).cloned().collect() }).collect()
}
/// Destinations des règles du VPN. Vrai si certaines n'ont pas d'adresse fixe.
fn destinations(ir: &Ir, ssl: &[String]) -> (Vec<Iv>, bool) {
    let (mut o, mut flous) = (vec![], false);
    for r in ir.rules.iter().filter(|r| r.on && r.pass && !r.vide && r.sif.iter().any(|i| ssl.contains(i))) {
        for n in &r.dst {
            let l = if r.dst_neg || n == "internet" { vec![] } else { plages(ir, n) };
            flous |= l.is_empty();
            o.extend(l);
        }
    }
    (o, flous)
}

/// Portails, favoris et domaines : nommés un par un, qu'ils servent encore ou non.
fn inventaire(ir: &mut Ir, v: &VpnSsl) {
    let sert = v.en_service();
    let cites: Vec<&str> = v.droits().iter().map(|d| d.nom_portail).collect();
    let mut libres = vec![];
    for x in &v.portails {
        let cite = cites.contains(&x.nom.as_str());
        let sev = if sert && cite { "manual" } else { "info" };
        let lieu = format!("{LIEU}, portail {}", propre(&x.nom));
        if !cite {
            libres.push(if x.controles.is_empty() { propre(&x.nom) } else { format!("{} (contrôle du poste : {})", propre(&x.nom), x.controles.join(", ")) });
        } else if x.web {
            ir.point(sev, &lieu, "Mode web (accès par le navigateur, sans client) : aucun équivalent sur un Stormshield récent. Les utilisateurs passent au tunnel, ou perdent cet accès.");
        }
        for s in &x.signets {
            ir.point(sev, &lieu, format!("Favori « {} » ({}) non repris.{}", propre(&s.nom), genre_favori(&s.genre), if s.secret { " Il contenait des identifiants, qui ne sont pas recopiés." } else { "" }));
        }
        if !sert && cite && !x.controles.is_empty() {
            ir.point("info", &lieu, format!("Contrôle du poste non repris : {}.", x.controles.join(", ")));
        }
    }
    if !libres.is_empty() {
        ir.point("info", LIEU, format!("Portails qu'aucune identité n'utilisait, non repris : {}.", premiers(&libres, 20)));
    }
    let sev = if sert { "manual" } else { "info" };
    for r in &v.royaumes {
        ir.point(sev, LIEU, format!("Domaine (realm) « {} » non repris : pas d'équivalent.{}{}", propre(&r.nom), if r.max > 0 { format!(" Il limitait à {} connexions.", r.max) } else { String::new() }, if r.radius { " Il avait son propre serveur RADIUS." } else { "" }));
    }
    let sev = if sert { "verify" } else { "info" };
    if v.ipv6 {
        ir.point(sev, LIEU, "Partie IPv6 du VPN SSL non convertie.");
    }
    if !v.confort.is_empty() {
        ir.point(sev, LIEU, format!("Réglages propres au FortiGate, non repris : {}.", premiers(&v.confort, 20)));
    }
    if !v.inconnus.is_empty() {
        ir.point("manual", LIEU, format!("Réglages non interprétés, à comparer à la main : {}.", premiers(&v.inconnus, 20)));
    }
}

/// Remplace chaque règle par une ou deux, au même rang. Le NAT d'une politique suit sa règle.
fn dedoubler(ir: &mut Ir, mut f: impl FnMut(&mut Ir, Regle) -> (Regle, Option<Regle>)) {
    let (mut rangs, mut o) = (vec![], vec![]);
    for r in std::mem::take(&mut ir.rules) {
        rangs.push(o.len());
        let (a, b) = f(ir, r);
        o.push(a);
        o.extend(b);
    }
    ir.rules = o;
    for n in ir.nats.iter_mut() {
        n.regle = n.regle.and_then(|k| rangs.get(k).copied());
    }
}
/// La part d'une règle qui concerne les postes nomades, dans une règle à part.
fn part_vpn(r: &Regle) -> Regle {
    let mut b = r.clone();
    b.id += "v";
    b.flag("info", format!("Part de la règle {} qui concerne les postes nomades, dans une règle à part.", r.id));
    b
}
/// Part d'une liste d'adresses qui tombe dans `bandes`. `None` : elle ne se calcule pas.
fn part(ir: &mut Ir, noms: &[String], neg: bool, bandes: &[Iv], base: &str) -> Option<Vec<String>> {
    let c = Resolveur::new(ir).cote(noms, neg);
    if c.missing || !c.op.is_empty() || bandes.is_empty() {
        return None;
    }
    if !neg && dans(&c.iv, bandes) {
        return Some(noms.to_vec());
    }
    Some(inter(&merge(&c.iv), bandes).into_iter().enumerate().map(|(k, v)| ir.nouvelle_addr(&format!("{base}_{}", k + 1), v.0, v.1)).collect())
}

/// Règles et NAT du VPN SSL. Stormshield sait reconnaître sa provenance (`via=sslvpn`), mais pas l'avoir pour sortie :
/// vers les postes, la destination est donc limitée à leurs adresses.
fn regles_sns(ir: &mut Ir, ssl: &[String], bandes: &[Iv]) {
    let est = |n: &String| ssl.contains(n);
    // Un blocage doit couvrir toutes les adresses des postes, même celles qui ne se lisent pas.
    let complet = ir.acces.fgt.as_ref().is_some_and(|v| v.pools.iter().chain(v.portails.iter().filter(|p| p.tunnel).flat_map(|p| &p.pools)).all(|n| !plages(ir, n).is_empty()));
    dedoubler(ir, |ir, mut r| {
        if !r.dif.iter().any(est) {
            return (r, None);
        }
        let l = part(ir, &r.dst, r.dst_neg, bandes, "POSTES_VPN").filter(|_| r.pass || complet);
        let seule = r.dif.iter().all(est);
        if !seule && l.as_ref().is_some_and(Vec::is_empty) {
            // Aucune adresse de poste dans la destination : rien à garder de ce côté.
            r.dif.retain(|n| !est(n));
            return (r, None);
        }
        let mut b = if seule { r.clone() } else { part_vpn(&r) };
        b.dif.clear();
        match l {
            Some(l) if !l.is_empty() => {
                (b.dst, b.dst_neg) = (l, false);
                b.flag("info", "Destination limitée aux adresses des postes du VPN SSL : Stormshield ne désigne pas ce VPN comme sortie.");
            }
            _ => {
                b.flag("manual", if r.pass { "Règle vers les postes du VPN SSL, dont les adresses sont inconnues ou ne correspondent pas : elle ne laisse rien passer." } else { "Blocage vers les postes du VPN SSL, dont les adresses sont inconnues ou ne correspondent pas : il ne bloque rien, à refaire à la main." });
                b.vide = true;
            }
        }
        if seule {
            return (b, None);
        }
        r.dif.retain(|n| !est(n));
        (r, Some(b))
    });
    let n = std::mem::take(&mut ir.nats);
    let mut perdus = vec![];
    for mut x in n {
        if x.dif.iter().any(est) {
            perdus.push(x.id.clone());
            if x.dif.iter().all(est) {
                continue;
            }
            x.dif.retain(|n| !est(n));
        }
        if x.sif.iter().any(est) {
            let mut y = x.clone();
            match part(ir, &y.src, y.src_neg, bandes, "POSTES_VPN").filter(|l| !l.is_empty()) {
                Some(l) => {
                    (y.src, y.src_neg) = (l, false);
                    y.sif.clear();
                    ir.nats.push(y);
                }
                None => perdus.push(x.id.clone()),
            }
            x.sif.retain(|n| !est(n));
            if x.sif.is_empty() {
                continue;
            }
        }
        ir.nats.push(x);
    }
    if !perdus.is_empty() {
        ir.point("manual", LIEU, format!("NAT des postes du VPN SSL non repris, à refaire à la main : politiques {}.", premiers(&uniq(perdus), 12)));
    }
    let avant = ir.routes.len();
    ir.routes.retain(|r| !est(&r.ifc));
    if ir.routes.len() < avant {
        ir.point("verify", LIEU, "Route vers l'interface du VPN SSL non reprise : Stormshield la crée lui-même, et une route en double ferait bloquer les postes.");
    }
}
/// Règles ouvertes sans interface d'entrée ni identité : elles valent aussi pour les postes nomades.
fn larges(ir: &mut Ir) {
    let bandes = &ir.plages_ssl();
    let l: Vec<String> = {
        let r = Resolveur::new(ir);
        ir.rules.iter().filter(|x| x.on && x.pass && !x.vide && x.sif.is_empty() && !x.qui.as_ref().is_some_and(|q| !q.cible.is_empty()) && !inter(&r.cote(&x.src, x.src_neg).iv, bandes).is_empty()).map(|x| x.id.clone()).collect()
    };
    if !l.is_empty() {
        ir.point("verify", LIEU, format!("Règles sans interface d'entrée précise, qui valent aussi pour les postes nomades, sans condition de groupe : {}. Les limiter si ce n'est pas voulu.", premiers(&l, 15)));
    }
}

/* ---------- vers FortiGate ---------- */

/// Vrai si l'identité entre dans ce que désigne une ligne de droits.
fn compris(t: &Terme, l: &[Terme]) -> bool {
    l.contains(t) || match t {
        Terme::Utilisateur { annuaire, nom } if annuaire.is_empty() => l.iter().any(|x| matches!(x, Terme::Groupe { annuaire, membres, .. } if annuaire.is_empty() && membres.contains(nom))),
        _ => false,
    }
}

fn juger_fgt(ir: &mut Ir, cite: bool) {
    let s = ir.acces.sns.clone();
    if s.is_none() && !cite {
        return;
    }
    let present = s.is_some();
    let s = s.unwrap_or_default();
    if !cite && s.actif.is_none() && s.pool_tcp.is_empty() && s.pool_udp.is_empty() {
        return;
    }
    let mut pris: Vec<String> = ir.ifaces.keys().filter(|n| *n != SNS).flat_map(|n| [ir.map_if(n).to_lowercase(), n.to_lowercase()]).collect();
    pris.extend(ir.ports_cible.keys().cloned());
    let demande = ir.ifaces.get(SNS).map(|i| i.to.clone()).filter(|t| !t.is_empty() && t != SNS);
    let voulu = demande.clone().filter(|t| crate::ecrit_ifs::nom_libre(t, true) && !pris.contains(&t.to_lowercase()));
    let refuse = demande.is_some() && voulu.is_none();
    let nom = voulu.unwrap_or_else(|| [NOM.to_string()].into_iter().chain((2..).map(|k| format!("{NOM}_{k}"))).find(|n| !pris.contains(&n.to_lowercase())).unwrap());
    if let Some(i) = ir.ifaces.get_mut(SNS) {
        i.to = nom.clone();
    }
    let mut p = Plan { on: s.actif != Some(false), nom, ..Default::default() };
    if refuse {
        p.dire("verify", format!("Le nom demandé pour le tunnel est refusé par le FortiGate, ou déjà celui d'une interface : remplacé par « {} ».", p.nom));
    }
    // Service.
    if !present || (s.actif.is_none() && s.pool_tcp.is_empty() && s.pool_udp.is_empty()) {
        p.refuser("les réglages du VPN SSL ne sont pas dans le fichier. Y ajouter la commande « CONFIG OPENVPN SHOW » et sa réponse");
    } else if s.actif == Some(false) {
        p.refus.push("VPN SSL éteint dans la conf lue".into());
        p.dire("info", "VPN SSL éteint dans la conf lue : aucun tunnel n'est créé.");
    } else if s.actif.is_none() {
        p.refuser("le fichier ne dit pas si le VPN SSL était allumé (state)");
    }
    if s.incertain {
        p.refuser("des commandes « USER ACCESS » ou « CONFIG » non suivies ont pu changer les droits. Ne garder que les lignes INSERT et UPDATE en vigueur");
    }
    if s.second_facteur {
        p.refuser(if s.second_facteur_incertain {
            "un mot de passe à usage unique (TOTP) était peut-être exigé pour le VPN SSL : le fichier ne dit pas s'il était allumé. Y ajouter la réponse de « CONFIG AUTH SHOW »"
        } else {
            "un mot de passe à usage unique (TOTP) était exigé pour le VPN SSL, et ce second facteur ne se traduit pas. Le refaire avec FortiToken avant d'ouvrir l'accès"
        });
    }
    if !s.controles.is_empty() {
        let l = s.controles.join(", ");
        if s.controles_facultatifs {
            p.dire("verify", format!("Contrôle du poste non repris : {l}. Il était facultatif : un poste sans ce contrôle était déjà admis."));
        } else {
            p.elargir(format!("contrôle du poste perdu ({l}). À refaire avec FortiClient EMS (ZTNA) avant d'ouvrir l'accès."));
        }
    }
    // Adresses des postes : la première et la dernière du réseau restent libres.
    let mut pools: Vec<Iv> = vec![];
    for n in [&s.pool_udp, &s.pool_tcp].into_iter().filter(|n| !n.is_empty()) {
        match plages(ir, n).as_slice() {
            [(a, b)] if b - a > 2 && (*a, *b) != (0, MAX) => pools.push((*a, *b)),
            _ => p.refuser(format!("réseau des postes « {} » illisible ou absent du fichier", sur(n))),
        }
    }
    let bandes = merge(&pools);
    pools.dedup();
    if present && s.pool_tcp.is_empty() && s.pool_udp.is_empty() {
        p.refuser("réseau des postes (pool, udppool) absent du fichier");
    } else if let Some(m) = recouvre(ir, &bandes) {
        p.chevauche = true;
        p.refuser(format!("les adresses des postes ({}) recouvrent {m} : choisir un autre réseau", texte_iv(&bandes)));
    }
    p.pools = pools.iter().map(|&(a, b)| ("", (a + 1, b - 1))).collect();
    // Réseaux joignables.
    if s.reseaux.eq_ignore_ascii_case("any") {
        p.tout = true;
        p.dire("verify", "Tout le trafic des postes passe par le tunnel, comme dans la conf lue (route=any) : Internet compris, si une politique l'autorise.");
    } else {
        p.nets = merge(&plages(ir, &s.reseaux));
        if p.nets == [(0, MAX)] {
            p.tout = true;
        } else if p.nets.is_empty() && present {
            // Sans liste, le FortiGate enverrait tout dans le tunnel.
            p.refuser(format!("réseaux joignables {} : sans eux, tout le trafic des postes passerait par le tunnel", if s.reseaux.is_empty() { "absents du fichier (route)".into() } else { format!("« {} » illisibles ou sans adresse fixe", sur(&s.reseaux)) }));
        }
    }
    for n in &s.dns {
        match plages(ir, n).as_slice() {
            [(a, b)] if a == b => p.dns.push(*a),
            _ => p.dire("manual", format!("Serveur DNS « {} » sans adresse connue : non repris.", sur(n))),
        }
    }
    if !s.suffixe.is_empty() {
        p.dire("manual", format!("Nom de domaine « {} » envoyé aux postes : en IKEv2, le FortiGate n'envoie pas de suffixe DNS. À régler dans FortiClient.", sur(&s.suffixe)));
    }
    p.inactivite = s.inactivite.filter(|&x| x > 0).map(|x| ((x + 59) / 60).clamp(5, 43_200));
    if !s.autres.is_empty() {
        p.dire("verify", format!("Réglages OpenVPN sans objet en IPsec, non repris : {}.", premiers(&s.autres, 20)));
    }
    p.sortie = interface_sortie(ir, &s);
    if p.sortie.is_empty() {
        p.dire("manual", "Interface externe du tunnel inconnue : la saisir dans « set interface ». Vide, le FortiGate refuse le tunnel.");
    }
    droits_fgt(ir, &s, &mut p);
    sources_limitees(ir, &s, &mut p);
    if p.refus.is_empty() {
        regles_fgt(ir, &s, &p, &bandes);
    }
    p.dire("manual", "VPN SSL remplacé par un tunnel IPsec IKEv2 : le mode tunnel du VPN SSL n'existe plus à partir de FortiOS 7.6.3. LE CLIENT EST À CHANGER SUR CHAQUE PC : installer FortiClient avec un profil IPsec IKEv2, la clé prépartagée et l'authentification EAP. Ouvrir UDP 500 et 4500 sur le chemin.");
    p.dire("verify", "Authentification par EAP. Avec un annuaire LDAP, Fortinet demande EAP-TTLS et FortiClient 7.4.3 ou plus récent. Avec RADIUS, le serveur doit accepter EAP. Essayer un compte de chaque groupe, et un compte sans droit.");
    p.ecrire = true;
    ir.acces.plan = p;
}

fn interface_sortie(ir: &Ir, s: &ServiceSns) -> String {
    let par_nom = sans_prefixe(&s.ecoute, "Firewall_").and_then(|n| ir.ifaces.values().find(|i| i.name.eq_ignore_ascii_case(n)));
    let par_ip = || ip2n(&s.adresse).and_then(|a| ir.ifaces.values().find(|i| i.ip.is_some_and(|x| x.0 == a)));
    let defaut = || ir.routes.iter().find(|r| r.on && r.len == 0).and_then(|r| ir.route_if(r)).filter(|n| ir.tunnel(n).is_none());
    par_nom.or_else(par_ip).map(|i| i.name.clone()).or_else(defaut).or_else(|| match ir.wans().as_slice() { [w] => Some(w.clone()), _ => None }).map_or(String::new(), |n| ir.map_if(&n))
}

/// Des règles limitaient-elles les adresses publiques qui atteignaient le service ?
fn sources_limitees(ir: &Ir, s: &ServiceSns, p: &mut Plan) {
    let publiques: Vec<i64> = ip2n(&s.adresse).into_iter().chain(ir.ifaces.values().filter(|i| !p.sortie.is_empty() && ir.map_if(&i.name) == p.sortie).flat_map(|i| i.ip.iter().chain(&i.secondaires).map(|x| x.0))).filter(|&a| a != 0).collect();
    let l: Vec<String> = {
        let r = Resolveur::new(ir);
        let mut ports = vec![Atom::new(6, 443, 443), Atom::new(17, 443, 443)];
        for x in &s.ports {
            match num(x) {
                Some(n) => ports.extend([Atom::new(6, n, n), Atom::new(17, n, n)]),
                None => ports.extend(r.svcs(std::slice::from_ref(x)).iter().flat_map(|l| l.iter().copied())),
            }
        }
        ir.rules.iter().filter(|x| x.on && !x.pass && !x.dst_neg).filter(|x| {
            let c = r.cote(&x.dst, false);
            // Un blocage général ne vise pas le service.
            c.iv.iter().map(|v| v.1 - v.0 + 1).sum::<i64>() < 65_536 && c.iv.iter().any(|v| publiques.iter().any(|a| v.0 <= *a && *a <= v.1)) && s_over(sl(&r.svcs(&x.svc)), Some(&ports))
        }).map(|x| x.id.clone()).collect()
    };
    if l.is_empty() {
        p.dire("verify", "Le tunnel répond à toutes les adresses sur l'interface externe (UDP 500 et 4500). Pour le limiter, ajouter une politique locale (local-in-policy).");
    } else {
        p.elargir(format!("la conf lue limitait les adresses qui atteignaient le VPN SSL (règles {}). IKE (UDP 500 et 4500) s'ouvre à toutes sur l'interface externe : le limiter par une politique locale (local-in-policy).", premiers(&l, 8)));
    }
}

/// Ce qu'un simple mot de passe ouvrirait de trop à une identité.
#[derive(Default)]
struct Perte {
    /// Toute l'identité est concernée : elle n'a plus aucun droit.
    refus: Option<String>,
    /// Une partie seulement, et pourquoi : le compte s'il est connu, et son nom.
    membres: Vec<(Option<Terme>, String)>,
    /// L'authentification n'était permise que depuis certaines adresses.
    sources: bool,
}
fn annuaire(t: &Terme) -> Option<&str> {
    match t {
        Terme::Groupe { annuaire, .. } | Terme::Utilisateur { annuaire, .. } | Terme::Tous { annuaire } => Some(annuaire),
        Terme::TousRadius { .. } => None,
    }
}
/// Politique d'authentification appliquée à une identité, dans l'ordre. Un groupe interne est jugé membre par membre,
/// sous-groupes compris : une ligne peut n'en nommer qu'un.
fn authentification_perdue(ir: &Ir, s: &ServiceSns, t: &Terme) -> Perte {
    let interne = |n: &String| ir.ifaces.values().any(|i| !i.wan && i.name != SNS && (i.name.eq_ignore_ascii_case(n) || i.alias.eq_ignore_ascii_case(n)));
    // Une ligne limitée aux interfaces internes ne concerne pas un poste nomade.
    let lignes: Vec<(&AuthSns, bool, Termes)> = s.authentification.iter().filter(|a| a.sources.is_empty() || !a.sources.iter().all(interne)).map(|a| {
        let tous = (a.nom.is_empty() || a.nom.eq_ignore_ascii_case("any")) && (a.domaine.is_empty() || a.domaine.eq_ignore_ascii_case("any"));
        (a, tous, termes_acces(ir, a.groupe, &a.nom, &a.domaine))
    }).collect();
    let juger = |t: &Terme| -> Perte {
        let mut p = Perte::default();
        for (a, tous, l) in &lignes {
            let memes = |x: &Terme| annuaire(x).is_some() && annuaire(x) == annuaire(t);
            if *tous || l.as_ref().is_ok_and(|l| compris(t, l) || l.iter().any(|x| matches!(x, Terme::Tous { .. }) && memes(x))) {
                match &a.refus {
                    Some(m) => return Perte { refus: Some(m.clone()), ..p },
                    None if a.sources.is_empty() => return Perte { sources: false, ..p },
                    // Ailleurs que depuis ces sources, c'est une ligne suivante qui vaut.
                    None => p.sources = true,
                }
            } else if let Some(m) = &a.refus {
                // Qui est dans ce groupe, ou ce qu'est ce nom : le fichier ne le dit pas.
                let deux_comptes = |x: &Terme| matches!((x, t), (Terme::Utilisateur { .. }, Terme::Utilisateur { .. }));
                if l.as_ref().map_or(true, |l| l.iter().any(|x| memes(x) && annuaire(x) != Some("") && !deux_comptes(x))) {
                    p.membres.push((l.as_ref().ok().and_then(|l| l.first()).cloned(), format!("« {} » ({m})", sur(&a.nom))));
                }
            }
        }
        p.refus = s.authentification_defaut.clone();
        p
    };
    let Terme::Groupe { annuaire, membres, .. } = t else { return juger(t) };
    if !annuaire.is_empty() || membres.is_empty() {
        return juger(t);
    }
    let l: Vec<(Terme, Perte)> = membres.iter().map(|m| Terme::Utilisateur { annuaire: String::new(), nom: m.clone() }).map(|u| (u.clone(), juger(&u))).collect();
    if l.iter().all(|x| x.1.refus.is_some()) {
        return Perte { refus: l[0].1.refus.clone(), ..Default::default() };
    }
    let mut p = Perte { sources: l.iter().any(|x| x.1.refus.is_none() && x.1.sources), ..Default::default() };
    for (u, x) in l {
        if let Some(m) = x.refus {
            p.membres.push((Some(u.clone()), format!("« {} » ({m})", sur(&nom_terme(&u)))));
        } else {
            p.membres.extend(x.membres);
        }
    }
    p
}
/// Droits lus, dans l'ordre. Une identité dont l'authentification ne se traduit pas n'en a aucun.
fn droits_lus(ir: &Ir, s: &ServiceSns) -> Vec<(bool, Terme)> {
    let mut o: Vec<(bool, Terme)> = vec![];
    for d in &s.droits {
        for t in termes_acces(ir, d.groupe, &d.nom, &d.domaine).unwrap_or_default() {
            if o.iter().any(|x| x.1 == t) {
                continue;
            }
            let mut passe = d.passe.or(s.defaut) == Some(true);
            if passe {
                let perte = authentification_perdue(ir, s, &t);
                passe = perte.refus.is_none();
                // Ces comptes ne sont jamais cités seuls sur le tunnel.
                for u in perte.membres.into_iter().filter_map(|x| x.0) {
                    if u != t && !o.iter().any(|x| x.1 == u) {
                        o.push((false, u));
                    }
                }
            }
            o.push((passe, t));
        }
    }
    o
}
/// L'identité avait-elle, à coup sûr, le droit d'ouvrir le VPN SSL ?
fn admise(droits: &[(bool, Terme)], defaut: Option<bool>, t: &Terme) -> bool {
    droits.iter().find(|x| compris(t, std::slice::from_ref(&x.1))).map_or(defaut == Some(true), |x| x.0)
}

/// Identités admises, et ce que les droits interdisaient.
fn droits_fgt(ir: &mut Ir, s: &ServiceSns, p: &mut Plan) {
    if s.defaut.is_none() && p.refus.is_empty() {
        p.dire("manual", "Droit VPN SSL par défaut absent du fichier : seules les identités nommées par « USER ACCESS RIGHT INSERT … openvpn=pass » sont admises. Ajouter « USER ACCESS DEFAULT UPDATE openvpn=pass » ou « block », selon « USER ACCESS DEFAULT SHOW ».");
    }
    p.voulus = droits_lus(ir, s);
    let (mut interdits, mut forts, mut limites) = (vec![], vec![], vec![]);
    let admet = |d: &DroitSns| d.passe.or(s.defaut) == Some(true);
    for (k, d) in s.droits.iter().enumerate() {
        let quoi = format!("{} « {} »", if d.groupe { "groupe" } else { "utilisateur" }, sur(&d.nom));
        let mut passe = admet(d);
        match termes_acces(ir, d.groupe, &d.nom, &d.domaine) {
            Err(m) if passe => p.dire("manual", format!("Accès BLOQUÉ pour le {quoi} : {m}.")),
            Ok(l) if passe => for x in l.iter().map(|t| authentification_perdue(ir, s, t)) {
                if let Some(m) = x.refus {
                    p.dire("manual", format!("Accès BLOQUÉ pour le {quoi} : {m}, ce qu'un simple mot de passe ne remplace pas."));
                    passe = false;
                } else {
                    forts.extend(x.membres.into_iter().map(|m| m.1));
                    if x.sources {
                        limites.push(quoi.clone());
                    }
                }
            },
            _ => {}
        }
        // Seul un refus placé avant un droit, explicite ou par défaut, retire quelqu'un.
        if !passe && (s.defaut == Some(true) || s.droits[k + 1..].iter().any(admet)) {
            interdits.push(quoi);
        }
    }
    // Tous les comptes admis : une authentification plus forte ne peut pas être exigée de quelques-uns seulement.
    if s.defaut == Some(true) && (s.authentification_defaut.is_some() || s.authentification.iter().any(|a| a.refus.is_some())) {
        p.refuser("tous les comptes avaient le droit VPN SSL, mais certains devaient s'authentifier autrement que par un mot de passe, ou ne le pouvaient pas");
    }
    if !limites.is_empty() && p.refus.is_empty() {
        p.elargir(format!("l'authentification de {} n'était permise que depuis certaines adresses, et cette limite ne se traduit pas. La refaire par une politique locale (local-in-policy).", premiers(&uniq(limites), 8)));
    }
    if !forts.is_empty() && p.refus.is_empty() {
        ir.point("manual", LIEU, format!("{RISQUE}ACCÈS ÉLARGI : authentification plus forte, ou interdite, perdue pour {}. Le tunnel n'exige qu'un mot de passe : retirer ces comptes des groupes admis avant l'import, ou leur donner un second facteur.", premiers(&uniq(forts), 8)));
    }
    // Un groupe ne sait pas retrancher un de ses membres.
    if !interdits.is_empty() && p.refus.is_empty() {
        ir.point("manual", LIEU, format!("{RISQUE}ACCÈS ÉLARGI : le VPN SSL était interdit à {}. Le FortiGate ne sait pas retrancher un membre d'un groupe admis : les retirer des groupes cités par les politiques du tunnel.", premiers(&interdits, 8)));
    }
}

/// Retire le tunnel d'une règle. S'il était sa seule entrée, elle ne laisse plus rien passer et ne cite plus
/// personne : un groupe nommé par une politique du tunnel suffirait à l'ouvrir.
fn couper(r: &mut Regle) {
    r.sif.retain(|n| n != SNS);
    if r.sif.is_empty() {
        (r.src, r.src_neg, r.qui, r.vide) = (vec![], false, None, true);
    }
}
/// Règles venues du VPN SSL : elles exigent toutes un groupe admis, sinon elles sont coupées.
fn regles_fgt(ir: &mut Ir, s: &ServiceSns, p: &Plan, bandes: &[Iv]) {
    let tous: Termes = if s.defaut == Some(true) {
        termes_acces(ir, false, "any", "")
    } else {
        let l: Vec<Terme> = p.voulus.iter().filter(|x| x.0).map(|x| x.1.clone()).collect();
        if l.is_empty() { Err("aucune identité admise dans le fichier".into()) } else { Ok(l) }
    };
    let routage = Routage::new(ir);
    let exiger = |r: &mut Regle| {
        if !r.sif.iter().any(|n| n == SNS) || !r.pass {
            return;
        }
        if r.vide {
            return couper(r);
        }
        match &r.qui {
            None => match &tous {
                Ok(l) => r.qui = Some(Qui { texte: "utilisateurs admis au VPN".into(), termes: Ok(l.clone()), cible: vec![] }),
                Err(m) => {
                    r.flag("manual", format!("Accès des postes nomades BLOQUÉ : {m}."));
                    couper(r);
                }
            },
            Some(q) => if let Some(n) = q.termes.iter().flatten().find(|t| !admise(&p.voulus, s.defaut, t)).map(nom_terme) {
                let seule = r.sif.len() == 1;
                r.flag(if seule { "manual" } else { "verify" }, format!("{} : « {} » n'avait pas, ou pas à coup sûr, le droit d'ouvrir le VPN SSL. Le citer dans une politique du tunnel le lui donnerait.", if seule { "Accès des postes nomades BLOQUÉ" } else { "Part du VPN SSL retirée" }, sur(&n)));
                couper(r);
            },
        }
    };
    dedoubler(ir, |ir, mut r| {
        let mut suite = None;
        if r.sif.is_empty() && !r.vide && !r.src_neg {
            let (iv, vient) = {
                let res = Resolveur::new(ir);
                let c = res.cote(&r.src, false);
                let net = c.op.is_empty() && !c.missing;
                (if net { c.iv } else { vec![] }, r.pass && routage.deduire(ir, &res, &r.src, false).iter().any(|n| n == SNS))
            };
            if dans(&iv, bandes) {
                r.sif = vec![SNS.into()];
                r.flag("info", "Source entière dans les adresses des postes nomades : règle rattachée à leur tunnel.");
            } else if vient {
                let mut b = part_vpn(&r);
                b.sif = vec![SNS.into()];
                b.src = part(ir, &r.src, false, bandes, "POSTES_VPN").unwrap_or_default();
                r.src = part(ir, &r.src, false, &invert(bandes), "HORS_VPN").unwrap_or_default();
                suite = Some(b);
            }
        } else if r.pass && !r.vide && r.qui.is_none() && r.sif.len() > 1 && r.sif.iter().any(|n| n == SNS) {
            let mut b = part_vpn(&r);
            b.sif = vec![SNS.into()];
            r.sif.retain(|n| n != SNS);
            suite = Some(b);
        }
        exiger(suite.as_mut().unwrap_or(&mut r));
        (r, suite)
    });
}
fn nom_terme(t: &Terme) -> String {
    match t {
        Terme::Groupe { nom, .. } | Terme::Utilisateur { nom, .. } => nom.clone(),
        Terme::Tous { annuaire } => format!("tous les comptes de {annuaire}"),
        Terme::TousRadius { .. } => "tous les comptes RADIUS".into(),
    }
}

/* ---------- après les identités ---------- */

/// Une fois les identités traduites : sans elles, l'accès reste fermé.
pub(crate) fn verrouiller(ir: &mut Ir, vers_fgt: bool) {
    if !vers_fgt && ir.ifaces.keys().any(|n| ir.est_ssl(n)) {
        larges(ir);
    }
    let mut p = std::mem::take(&mut ir.acces.plan);
    if !p.ecrire {
        ir.acces.plan = p;
        return;
    }
    if !vers_fgt {
        let mut ecrits = vec![];
        for (k, (passe, t)) in p.voulus.clone().iter().enumerate() {
            match droit_sns(&ir.ident, t) {
                Ok(d) => {
                    if *passe {
                        ecrits.push(k);
                    }
                    p.droits.push((*passe, d));
                }
                Err(m) if *passe => p.dire("manual", format!("Accès BLOQUÉ pour « {} » : {m}.", sur(&nom_terme(t)))),
                Err(m) => {
                    p.refus_perdus.push((k, format!("« {} »", sur(&nom_terme(t)))));
                    p.dire("manual", format!("« {} » ne doit pas avoir de tunnel, et ne peut pas être nommé sur la cible ({m}).", sur(&nom_terme(t))));
                }
            }
        }
        // Un refus placé avant un droit retirait ses membres des groupes admis plus bas.
        let perdus: Vec<String> = p.refus_perdus.iter().filter(|x| ecrits.iter().any(|&k| k >= x.0)).map(|x| x.1.clone()).collect();
        if !perdus.is_empty() {
            ir.point("manual", LIEU, format!("{RISQUE}ACCÈS ÉLARGI : le tunnel était refusé à {} avant d'être ouvert à d'autres groupes, et ce refus ne s'écrit pas. Retirer ces personnes des groupes admis avant d'allumer le service.", premiers(&uniq(perdus), 8)));
        }
        if !p.droits.iter().any(|x| x.0) && p.refus.is_empty() {
            p.refuser("aucune identité admise ne se traduit");
        }
        p.actif = p.on && p.refus.is_empty();
        ir.acces.plan = p;
        return;
    }
    let vers = |r: &Regle| r.sif.iter().any(|n| n == SNS);
    for r in ir.rules.iter_mut().filter(|r| vers(r) && r.pass && !r.vide && !r.qui.as_ref().is_some_and(|q| !q.cible.is_empty())) {
        r.flag("manual", "Accès des postes nomades BLOQUÉ : l'authentification de cette règle ne se traduit pas.");
        couper(r);
    }
    let servie = ir.rules.iter().any(|r| r.on && r.pass && !r.vide && vers(r));
    if !servie && p.refus.is_empty() {
        p.refuser("aucune règle ne permet à une identité reprise d'entrer par le VPN");
    }
    p.actif = p.refus.is_empty();
    if p.actif {
        ecarter_groupes(ir, &p);
        larges(ir);
        ir.acces.plan = p;
        return;
    }
    let mut regles = std::mem::take(&mut ir.rules);
    for r in regles.iter_mut() {
        let (entree, sortie) = (vers(r), r.dif.iter().any(|n| n == SNS));
        // Ces adresses n'existent plus que derrière le tunnel, sauf si un réseau connu les porte aussi.
        let vers_postes = !sortie && r.pass && !p.chevauche && vers_les_postes(ir, r);
        if !entree && !sortie && !vers_postes {
            continue;
        }
        let avant = r.vide;
        if entree {
            couper(r);
        }
        r.dif.retain(|n| n != SNS);
        r.vide |= vers_postes || (sortie && r.dif.is_empty());
        let pourquoi = p.refus.join(" ; ");
        if r.vide && !avant {
            r.flag("manual", format!("VPN des postes nomades non créé : {pourquoi}. La règle reste active, mais elle ne sert plus."));
        } else if !r.vide {
            r.flag("verify", format!("VPN des postes nomades non créé : {pourquoi}. La règle ne garde que ses autres interfaces."));
        }
    }
    ir.rules = regles;
    let vide = |l: &mut Vec<String>| {
        let cite = l.iter().any(|x| x == SNS);
        l.retain(|x| x != SNS);
        cite && l.is_empty()
    };
    ir.nats.retain_mut(|n| !(vide(&mut n.sif) | vide(&mut n.dif)));
    ir.acces.plan = p;
}

/// Une politique « any » vaut aussi pour le tunnel : un groupe sans droit VPN n'y est cité que sur les autres interfaces.
fn ecarter_groupes(ir: &mut Ir, p: &Plan) {
    let defaut = ir.acces.sns.as_ref().and_then(|s| s.defaut);
    let autres: Vec<String> = ir.ifaces.values().filter(|i| i.name != SNS && !i.dans_pont && (i.adressee() || ir.tunnel(&i.name).is_some())).map(|i| i.name.clone()).collect();
    for r in ir.rules.iter_mut().filter(|r| r.pass && !r.vide && r.sif.is_empty()) {
        let Some(n) = r.qui.as_ref().filter(|q| !q.cible.is_empty()).and_then(|q| q.termes.iter().flatten().find(|t| !admise(&p.voulus, defaut, t)).map(nom_terme)) else { continue };
        r.flag(if autres.is_empty() { "manual" } else { "verify" }, format!("« {} » n'avait pas le droit d'ouvrir le VPN SSL : règle limitée aux autres interfaces, car « any » comprend le tunnel des postes nomades.", sur(&n)));
        r.sif = autres.clone();
        if autres.is_empty() {
            couper(r);
        }
    }
}

/* ---------- écriture ---------- */

fn q(s: &str) -> String {
    format!("\"{}\"", clean(s).replace(['\\', '"'], "_"))
}
/// Devenir de l'accès distant, dans le même tableau que les tunnels.
fn trace(p: &Plan, vers: String) -> Trace {
    let pools: Vec<Iv> = p.pools.iter().map(|x| x.1).collect();
    Trace {
        de: "VPN SSL".into(), nom: "Accès distant".into(), on: p.on, vers, off: manuel(&p.flags), pass: true,
        effet: if !p.actif { "Flux coupé" } else if p.elargi { "Accès élargi" } else { "À compléter" }, flags: p.flags.clone(),
        flux: format!("{} → {}", if pools.is_empty() { "postes nomades".into() } else { texte_iv(&pools) }, if p.tout { "tout".into() } else if p.nets.is_empty() { "?".into() } else { texte_iv(&p.nets) }),
    }
}
/// Base de nom qu'aucun objet de la conf ne porte déjà.
fn libre(ir: &Ir, base: &str) -> String {
    let pris = |b: &str| ir.addr.keys().chain(ir.agrp.keys()).any(|n| a_prefixe(n, &[b]));
    if pris(base) { (2..).map(|k| format!("{base}{k}")).find(|b| !pris(b)).unwrap() } else { base.into() }
}

pub(crate) fn stormshield(ir: &Ir) -> (Option<Fichier>, Option<Trace>) {
    let p = &ir.acces.plan;
    if p.flags.is_empty() {
        return (None, None);
    }
    if !p.ecrire {
        return (None, Some(trace(p, "Non créé".into())));
    }
    let (bp, br, bd) = (libre(ir, POOL), libre(ir, RESEAU), libre(ir, "NOMADES_DNS"));
    let mut l: Vec<String> = vec!["# Acces distant : VPN SSL. A importer apres « Utilisateurs ».".into()];
    let objet = |n: &str, a: i64, m: i64, c: &str| if m == 32 { format!("CONFIG OBJECT HOST NEW name={n} ip={} resolve=static comment=\"{c}\"", n2ip(a)) } else { format!("CONFIG OBJECT NETWORK NEW name={n} ip={} mask={} comment=\"{c}\"", n2ip(a), n2ip(len2mask(m))) };
    let mut service = format!("CONFIG OPENVPN UPDATE state={}", u8::from(p.actif));
    for (k, v) in &p.pools {
        let n = format!("{bp}_{}", if *k == "pool" { "TCP" } else { "UDP" });
        l.push(objet(&n, v.0, span_len(v.0, v.1).unwrap_or(32), "Adresses des postes du VPN SSL"));
        service += &format!(" {k}={n}");
    }
    if p.pools.is_empty() {
        l.push("# A COMPLETER : pool= et udppool= avec deux reseaux libres d'au moins /28, puis state=1".into());
    }
    if p.tout {
        service += " route=any";
    } else if !p.nets.is_empty() {
        let mut membres = vec![];
        for (k, (a, m)) in p.nets.iter().flat_map(|v| reseaux(*v)).enumerate() {
            membres.push(format!("{br}_{}", k + 1));
            l.push(objet(&membres[k], a, m, "Joignable par le VPN SSL"));
        }
        if let [n] = membres.as_slice() {
            service += &format!(" route={n}");
        } else {
            l.push(format!("CONFIG OBJECT GROUP NEW name={br} comment=\"Joignable par le VPN SSL\""));
            l.extend(membres.iter().map(|n| format!("CONFIG OBJECT GROUP ADDTO group={br} node={n}")));
            service += &format!(" route={br}");
        }
    }
    for (k, (a, c)) in p.dns.iter().zip(["primaryDns", "secondaryDns"]).enumerate() {
        l.push(objet(&format!("{bd}_{}", k + 1), *a, 32, "DNS des postes du VPN SSL"));
        service += &format!(" {c}={bd}_{}", k + 1);
    }
    if suffixe_ok(&p.suffixe) {
        service += &format!(" domainName={}", p.suffixe);
    }
    if !p.sortie.is_empty() {
        service += &format!(" serverPublicAddr={}", p.sortie);
    }
    if !p.ecoute.is_empty() {
        // Dans la même commande que « state » : si l'objet manque, le service ne s'allume pas.
        let o = crate::ecrit_ifs::nom_sur(&ir.map_if(&p.ecoute));
        service += &format!(" BindAddr=Firewall_{o} udpBindAddr=Firewall_{o}");
    }
    if let Some(s) = p.inactivite {
        service += &format!(" Inactive={s}");
    }
    l.push("CONFIG OBJECT ACTIVATE".into());
    // Le blocage par défaut d'abord : si la suite échoue, personne n'entre.
    l.push("USER ACCESS DEFAULT UPDATE openvpn=block".into());
    l.extend(p.droits.iter().map(|(passe, d)| format!("USER ACCESS RIGHT INSERT state=on {d} sponsoring=default ipsec=default openvpn={}", if *passe { "pass" } else { "block" })));
    l.push("USER ACCESS ACTIVATE".into());
    if let Some(n) = p.port {
        l.push(format!("CONFIG OPENVPN UPDATE port={n} udpport={n}"));
    }
    l.extend([service, "CONFIG OPENVPN ACTIVATE".into()]);
    (Some(Fichier { id: "acces", nom: "stormshield-acces-distant.txt", label: "Accès distant (VPN SSL)", texte: l.join("\n") + "\n" }), Some(trace(p, if p.actif { "VPN SSL".into() } else { "VPN SSL éteint".into() })))
}

pub(crate) fn fortigate(ir: &Ir, points: &mut Vec<Point>) -> (Option<Fichier>, Option<Trace>) {
    let p = &ir.acces.plan;
    if !p.ecrire {
        return (None, None);
    }
    if !p.actif {
        return (None, Some(trace(p, "Non créé".into())));
    }
    let (bp, br) = (libre(ir, POOL), libre(ir, RESEAU));
    let (mut adresses, mut groupes): (Vec<String>, Vec<String>) = (vec![], vec![]);
    let mut ensemble = |base: &str, l: Vec<Vec<String>>| {
        let noms: Vec<String> = (1..=l.len()).map(|k| format!("{base}_{k}")).collect();
        for (n, x) in noms.iter().zip(l) {
            adresses.push(format!("    edit {}", q(n)));
            adresses.extend(x.into_iter().map(|s| format!("        set {s}")));
            adresses.push("    next".into());
        }
        if let [n] = noms.as_slice() {
            return n.clone();
        }
        groupes.extend([format!("    edit {}", q(base)), format!("        set member {}", noms.iter().map(|n| q(n)).collect::<Vec<_>>().join(" ")), "    next".into()]);
        base.to_string()
    };
    let pool = ensemble(&bp, p.pools.iter().map(|(_, v)| vec!["type iprange".into(), format!("start-ip {}", n2ip(v.0)), format!("end-ip {}", n2ip(v.1))]).collect());
    let nets = (!p.tout).then(|| ensemble(&br, p.nets.iter().flat_map(|v| reseaux(*v)).map(|(a, m)| vec![format!("subnet {} {}", n2ip(a), n2ip(len2mask(m)))]).collect()));
    let mut o = vec!["config firewall address".to_string()];
    o.extend(adresses);
    o.push("end".into());
    if !groupes.is_empty() {
        o.push("config firewall addrgrp".into());
        o.extend(groupes);
        o.push("end".into());
    }
    let mut set = vec![
        "type dynamic".to_string(), if p.sortie.is_empty() { "interface ".into() } else { format!("interface {}", q(&p.sortie)) }, "ike-version 2".into(), "authmethod psk".into(), "peertype any".into(), "net-device disable".into(),
        "mode-cfg enable".into(), format!("proposal {PHASE1}"), "eap enable".into(), "eap-identity send-request".into(), "assign-ip-from name".into(), format!("ipv4-name {}", q(&pool)),
    ];
    set.extend(nets.map(|n| format!("ipv4-split-include {}", q(&n))));
    set.extend(p.dns.iter().take(3).enumerate().map(|(k, a)| format!("ipv4-dns-server{} {}", k + 1, n2ip(*a))));
    if let Some(m) = p.inactivite {
        set.extend(["idle-timeout enable".into(), format!("idle-timeoutinterval {m}")]);
    }
    set.extend(["comments \"Remplace le VPN SSL Stormshield\"".into(), "psksecret ".into()]);
    o.extend(["config vpn ipsec phase1-interface".into(), format!("    edit {}", q(&p.nom))]);
    o.extend(set.into_iter().map(|s| format!("        set {s}")));
    o.extend(["    next".into(), "end".into(), "config vpn ipsec phase2-interface".into(), format!("    edit {}", q(&p.nom)), format!("        set phase1name {}", q(&p.nom)), format!("        set proposal {PHASE2}"), "    next".into(), "end".into()]);
    points.push(point("manual", LIEU, "Clé prépartagée du tunnel des postes nomades à saisir à la fin de la ligne « set psksecret », avant l'import. Importer ce fichier après « Utilisateurs » et avant les règles. Les groupes sont dans les politiques : ne pas les ajouter aussi au tunnel (authusrgrp), Fortinet indique que le trafic ne passerait plus."));
    (Some(Fichier { id: "acces", nom: "fortigate-acces-distant.conf", label: "Accès distant (IPsec)", texte: o.join("\n") + "\n" }), Some(trace(p, format!("Tunnel {}", p.nom))))
}

/* ---------- relecture ---------- */

/// Relit les fichiers écrits et les compare à la conf d'origine, sans rien reprendre du plan.
pub(crate) fn controler(ir: &Ir, fichiers: &[Fichier]) -> Vec<Ecart> {
    let texte = |id: &str| fichiers.iter().find(|f| f.id == id).map_or("", |f| f.texte.as_str());
    let (conf, acces) = (texte("conf"), texte("acces"));
    if ir.fgt { relire_sns(ir, acces) } else { relire_fgt(ir, conf, acces, fichiers) }
}
fn relire_sns(ir: &Ir, t: &str) -> Vec<Ecart> {
    let Some(v) = ir.acces.fgt.as_ref().filter(|_| !t.is_empty()) else { return vec![] };
    let mut o = vec![];
    let mut faute = |m: String| o.push(ecart(LIEU, m));
    let lu = crate::lit_sns::lire(t, &[]);
    let s = lu.acces.sns.clone().unwrap_or_default();
    if s.actif != Some(false) && !v.en_service() {
        faute("service allumé, alors qu'il était éteint".into());
    }
    if s.defaut != Some(false) {
        faute("droit par défaut non bloqué".into());
    }
    let politiques = identites_politiques(ir, v);
    let admis: Vec<String> = v.droits().iter().filter(|d| !v.certificat_client && d.portail.is_some_and(|x| x.tunnel) && !d.regle.is_some_and(|r| r.certificat_client)).flat_map(|d| accordes(termes_acces(ir, d.qui.groupe, &d.qui.nom, "").unwrap_or_default(), politiques.as_deref())).map(|t| nom_terme(&t)).collect();
    for d in s.droits.iter().filter(|d| d.passe != Some(false) && !admis.contains(&d.nom)) {
        faute(format!("droit de tunnel donné à « {} »", sur(&d.nom)));
    }
    let postes = lu.plages_ssl();
    if !postes.is_empty() && !dans(&postes, &ir.plages_ssl()) {
        faute(format!("adresses des postes hors de la plage d'origine : {}", texte_iv(&postes)));
    }
    if plages(&lu, &s.reseaux).contains(&(0, MAX)) && !v.portails.iter().any(|x| x.tunnel && (!x.partage || x.reseaux.is_empty() || x.reseaux.iter().any(|n| plages(ir, n).contains(&(0, MAX))))) {
        faute("tunnel partagé devenu complet".into());
    }
    o
}
fn relire_fgt(ir: &Ir, conf: &str, acces: &str, fichiers: &[Fichier]) -> Vec<Ecart> {
    let mut o = vec![];
    let mut faute = |id: &str, m: &str| o.push(ecart(id, m.into()));
    if fichiers.iter().any(|f| f.texte.contains("config vpn ssl")) {
        faute(LIEU, "VPN SSL écrit pour le FortiGate");
    }
    if ir.acces.sns.is_none() && !ir.ifaces.has(SNS) {
        return o;
    }
    let nom = q(&ir.map_if(SNS));
    let cites = |l: &str| l.split('"').skip(1).step_by(2).map(str::to_string).collect::<Vec<_>>();
    let s = ir.acces.sns.clone().unwrap_or_default();
    let droits = droits_lus(ir, &s);
    for b in conf.split("\n    edit ").filter(|b| b.contains("set srcintf ")) {
        let l: Vec<&str> = b.lines().map(str::trim).collect();
        let a = |p: &str| l.iter().filter(|x| x.starts_with(p)).flat_map(|x| cites(x)).collect::<Vec<_>>();
        if !l.contains(&"set action accept") {
            continue;
        }
        let ifs = a("set srcintf ");
        let tunnel = ifs.iter().any(|n| q(n) == nom);
        if !tunnel && (acces.is_empty() || !ifs.iter().any(|n| n == "any")) {
            continue;
        }
        let qui = [a("set groups "), a("set users ")].concat();
        let id = l.iter().find_map(|x| x.strip_prefix("set comments ")?.split("regle ").nth(1)).map_or(LIEU.to_string(), |x| x.chars().take_while(char::is_ascii_alphanumeric).collect());
        if tunnel && qui.is_empty() {
            faute(&id, "politique du tunnel des postes nomades sans groupe");
        }
        if let Some(n) = qui.iter().find(|n| !ir.ident.ecrit_sous(n).is_some_and(|t| admise(&droits, s.defaut, t))) {
            faute(&id, &format!("« {} » cité sur le tunnel des postes nomades sans en avoir le droit", sur(n)));
        }
    }
    if acces.is_empty() {
        return o;
    }
    let bloc = acces.split("config vpn ipsec phase1-interface").nth(1).and_then(|x| x.split("\nend").next()).unwrap_or("");
    let ligne = |x: &str| bloc.lines().any(|l| l.trim_start() == format!("set {x}"));
    if s.actif != Some(true) || s.incertain || s.second_facteur {
        faute(LIEU, "tunnel écrit, alors que le service était éteint, inconnu ou protégé par un second facteur");
    }
    if !(ligne("type dynamic") && ligne("ike-version 2") && ligne("eap enable")) {
        faute(LIEU, "tunnel sans authentification de l'utilisateur");
    }
    if !ligne("psksecret ") {
        faute(LIEU, "clé prépartagée écrite, ou absente");
    }
    let lu = crate::lit_fgt::lire(acces, "");
    let vise = |k: &str| bloc.lines().find_map(|l| l.trim_start().strip_prefix(&format!("set {k} "))).map(|n| plages(&lu, n.trim_matches('"')));
    if !vise("ipv4-name").is_some_and(|l| dans(&l, &ir.plages_ssl())) {
        faute(LIEU, "adresses des postes hors de la plage d'origine");
    }
    let origine = if s.reseaux.eq_ignore_ascii_case("any") { vec![(0, MAX)] } else { plages(ir, &s.reseaux) };
    match vise("ipv4-split-include") {
        None if origine != [(0, MAX)] => faute(LIEU, "tunnel partagé devenu complet"),
        Some(l) if !dans(&l, &origine) => faute(LIEU, "réseaux joignables plus larges qu'à l'origine"),
        _ => {}
    }
    o
}

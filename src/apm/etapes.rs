//! Étapes à faire à la main sur le BIG-IP, dans l'ordre. Les serveurs virtuels viennent en dernier.

use super::*;

struct Page {
    t: String,
    n: usize,
}
impl Page {
    /// Chaque ligne passe ici : un nom de la source ne peut pas en ajouter une.
    fn l(&mut self, marge: usize, s: impl AsRef<str>) {
        let s = visible(s.as_ref());
        let _ = writeln!(self.t, "{}{}", " ".repeat(marge), s.trim_end());
    }
    fn titre(&mut self, s: &str) {
        self.n += 1;
        let s = format!("{}. {s}", self.n);
        let _ = write!(self.t, "\n{s}\n{}\n", "-".repeat(s.chars().count()));
    }
}
fn delai(s: i64) -> String {
    if s == 0 { "0 (sans limite, comme dans la source)".into() } else { format!("{s} secondes") }
}
/// Condition d'une branche. `None` : tout compte authentifié par ce serveur.
fn expression(t: &Terme) -> Option<String> {
    match t {
        Terme::Groupe { dn, .. } => Some(format!("expr {{ [mcget {{session.ldap.last.attr.memberOf}}] contains \"{dn}\" }}")),
        Terme::Utilisateur { nom, .. } => Some(format!("expr {{ [string tolower [mcget {{session.logon.last.username}}]] == \"{}\" }}", nom.to_lowercase())),
        _ => None,
    }
}

pub(super) fn ecrire(p: &Plan) -> String {
    let (v, b) = (p.v, p.b);
    let mut o = Page { t: String::new(), n: 0 };
    o.l(0, "ACCÈS DISTANT : VPN SSL FORTIGATE VERS F5 BIG-IP APM, ÉTAPES À FAIRE À LA MAIN");
    o.l(0, "=============================================================================");
    o.l(0, "");
    o.l(0, "L'ACCÈS RESTE FERMÉ tant que ces étapes ne sont pas faites. Les suivre dans l'ordre :");
    o.l(0, "les serveurs virtuels, qui ouvrent l'accès, viennent en dernier.");
    o.l(0, "Écrit d'après la documentation de F5, jamais essayé sur un vrai BIG-IP.");
    o.l(0, "Une ligne « (à confirmer) » décrit un comportement que la documentation ne précise pas.");
    if !p.ouvert() {
        o.l(0, "");
        o.l(0, "ATTENTION : ce VPN SSL était éteint dans la source. Ne pas l'ouvrir sans décision.");
    }
    if !p.blocages.is_empty() {
        o.l(0, "");
        o.l(0, "NE PAS OUVRIR L'ACCÈS avant d'avoir réglé ou écarté chaque point :");
        p.blocages.iter().for_each(|x| o.l(2, format!("[ ] {x}")));
    }

    o.titre("Avant de commencer");
    o.l(2, "- Activer (provisionner) le module APM : System > Resource Provisioning.");
    o.l(2, "- FortiClient ne se connecte pas à APM : prévoir le client de F5 sur les postes.");
    o.l(2, format!("- Réunir ce que la source ne donne pas, et remplacer chaque {PLACE_A} de {CONF} :"));
    p.a_completer.iter().for_each(|x| o.l(4, format!("[ ] {x}")));

    o.titre("Charger le fichier texte");
    o.l(2, format!("Copier {CONF} dans /var/tmp, essayer sans effet, puis charger :"));
    o.l(4, format!("tmsh load sys config verify merge file /var/tmp/{CONF}"));
    o.l(4, format!("tmsh load sys config merge file /var/tmp/{CONF}"));
    o.l(2, format!("ACL, dans l'ordre : {}.", p.acls.iter().map(|a| format!("{} ({})", a.nom, a.ordre)).collect::<Vec<_>>().join(", ")));
    o.l(2, format!("La dernière, {FINALE}, refuse tout le reste. Sur APM, sans elle, ce qu'aucune entrée ne vise est AUTORISÉ."));
    o.l(2, "Aucune autre ACL du BIG-IP ne doit porter un de ces numéros.");
    if !p.complements.is_empty() {
        o.l(2, "À faire à la main avant d'ouvrir :");
        p.complements.iter().for_each(|x| o.l(4, format!("[ ] {x}")));
    }

    let utiles: Vec<&PlanPortail> = p.portails.iter().enumerate().filter(|(i, _)| p.serveurs.iter().flat_map(|s| &s.branches).any(|b| matches!(b.issue, Issue::Portail(k) if k == *i))).map(|x| x.1).collect();
    let tunnels: Vec<&&PlanPortail> = utiles.iter().filter(|x| x.pool.is_some()).collect();
    if !tunnels.is_empty() {
        o.titre("Plages d'adresses des postes");
        let mut vus = vec![];
        for x in &tunnels {
            let n = x.pool.clone().unwrap_or_default();
            if vus.contains(&n) {
                continue;
            }
            o.l(4, format!("tmsh create apm resource leasepool {n} members add {{ {} }}", x.plages.iter().map(|v| format!("{}-{}", n2ip(v.0), n2ip(v.1))).collect::<Vec<_>>().join(" ")));
            vus.push(n);
        }
        o.l(2, "Ou dans l'interface, avec les mêmes plages. Commande à confirmer.");
        o.titre("Profil de connectivité");
        o.l(2, "Créer « vpn_cp », profil parent « connectivity ».");
        o.titre("Ressources réseau (Network Access)");
        for x in &tunnels {
            reseau(&mut o, p, x);
        }
    }

    o.titre("Webtop et signets");
    for x in &utiles {
        let q = &x.portail;
        o.l(2, format!("{}_wt, pour le portail « {} » : type {}.", x.objet, nom(&q.nom), if q.web { "Full" } else { "Network Access" }));
        if q.web {
            o.l(4, "Décocher la saisie libre d'une adresse web : sinon toute destination web est ouverte.");
        }
        for (s, c) in &x.signets {
            let (h, port) = (&c.hote, c.port);
            if s.genre == "rdp" {
                o.l(4, format!("- Remote Desktop RDP « {} » : hôte {h}, port {port}, connexion automatique désactivée.", nom(&s.nom)));
            } else {
                o.l(4, format!("- Portal Access « {} » : {}://{h}, port {port}, publié sur le webtop. Un seul hôte dans la ressource : {h}. Chemin de la page à ressaisir.", nom(&s.nom), c.schema));
            }
        }
    }
    if let (Some(f), true) = (p.acls.last(), p.portails.iter().any(|x| !x.signets.is_empty())) {
        o.l(2, format!("Chaque signet crée une ACL qui autorise son hôte. Lui donner un numéro après {} et avant {} :", p.acls.len() - 1, f.ordre));
        o.l(2, "ainsi les refus de la source passent avant, et le refus final après.");
    }

    o.titre("Profil d'accès");
    o.l(2, "Créer « vpn_ap », type SSL-VPN, puis régler :");
    o.l(4, format!("Inactivity Timeout           : {}", delai(v.inactivite)));
    o.l(4, format!("Maximum Session Timeout      : {}", delai(v.session)));
    o.l(4, format!("Access Policy Timeout        : 300 secondes (la source laissait {} s pour la seule page de connexion)", b.connexion));
    o.l(4, format!("Restrict to Single Client IP : {}", if b.meme_adresse { "coché" } else { "décoché, comme dans la source" }));
    if utiles.iter().any(|x| x.portail.une_session) {
        o.l(4, "Max Sessions Per User        : 1 (vaut pour tous les portails)");
    }
    o.l(2, "Laisser la politique par défaut : elle refuse tout le monde.");

    o.titre("Politique d'accès, dans l'éditeur visuel (VPE)");
    politique(&mut o, p);

    o.titre("Appliquer la politique");
    o.l(2, "« Apply Access Policy » dans l'interface, ou :");
    o.l(4, format!("tmsh modify apm profile access {C}vpn_ap generation-action increment"));
    o.l(2, "Sans cela, l'ancienne politique reste en service. À refaire après chaque modification.");

    o.titre("Serveurs virtuels, EN DERNIER : ils ouvrent l'accès");
    if !p.blocages.is_empty() {
        o.l(2, "NE PAS CRÉER tant qu'une case du haut de ce fichier n'est pas réglée.");
    }
    if !p.ouvert() {
        o.l(2, "NE PAS CRÉER sans décision : le service était éteint dans la source.");
    }
    o.l(2, "Commencer par une adresse de test, puis faire les essais du point suivant.");
    let ou: Vec<String> = v.interfaces.iter().map(|i| format!("{}{}", nom(i), p.ir.ifaces.get(i).and_then(|x| x.ip).map_or(String::new(), |x| format!(" ({})", n2ip(x.0))))).collect();
    let commun = |o: &mut Page| {
        o.l(4, format!("VLAN    : « Enabled on », seulement ceux qui remplacent {}. Sinon l'accès écoute partout.", if ou.is_empty() { "l'interface d'écoute voulue".into() } else { ou.join(", ") }));
        o.l(4, match &p.source {
            Source::Reseau(r) => format!("Source  : {r}"),
            Source::Libre => "Source  : 0.0.0.0/0".into(),
            Source::Personne => "Source  : AUCUNE, la source n'admettait aucune adresse. Ne pas créer ce serveur virtuel".into(),
            _ => "Source  : 0.0.0.0/0, le filtre est au début de la politique d'accès".into(),
        });
    };
    o.l(2, "HTTPS, serveur virtuel « vpn_https » :");
    o.l(4, format!("Adresse : à choisir. Port : {} TCP", v.port));
    commun(&mut o);
    o.l(4, format!("Profils : http, client-ssl vpn_cssl, accès vpn_ap{}", if tunnels.is_empty() { "" } else { ", connectivité vpn_cp" }));
    o.l(4, "Sans le profil vpn_ap, rien n'authentifie : ne jamais l'oublier.");
    if v.dtls && !tunnels.is_empty() {
        o.l(2, "DTLS, serveur virtuel « vpn_dtls » :");
        o.l(4, "Adresse : la même. Port : 4433 UDP, à ouvrir aussi sur les équipements en amont");
        commun(&mut o);
        o.l(4, "Profils : client-ssl vpn_cssl, connectivité vpn_cp");
    }

    o.titre("Essais avant la mise en production");
    for x in [
        "Un compte sans groupe admis est refusé.",
        "Un compte de chaque groupe reçoit le bon portail, et seulement ses ACL (rapport de session).",
        if p.statuts.iter().all(|s| s.2 == Statut::Libre) {
            "Un compte membre de deux groupes reçoit les ACL des deux."
        } else {
            "Un compte membre de deux groupes reçoit les refus des deux, et les autorisations des seuls groupes sans condition ou dont sa branche a vérifié les conditions (étape 8)."
        },
        "Une adresse interne hors des ACL ne répond pas, en HTTPS comme en DTLS.",
        "Aucun autre serveur virtuel du BIG-IP ne capte le trafic du tunnel : il contournerait les ACL.",
        "La déconnexion pour inactivité fonctionne, tunnel ouvert et silencieux.",
    ] {
        o.l(2, format!("[ ] {x}"));
    }
    o.t
}

fn reseau(o: &mut Page, p: &Plan, x: &PlanPortail) {
    let (q, v, oui) = (&x.portail, p.v, |b: bool| if b { "oui" } else { "non" });
    o.l(2, format!("{}_na, pour le portail « {} » :", x.objet, nom(&q.nom)));
    o.l(4, format!("IPv4 Lease Pool : {}, IPv4 seulement", x.pool.as_deref().unwrap_or("")));
    match &x.partage {
        None => o.l(4, "Tunnel partagé  : non, tout le trafic passe par le tunnel"),
        Some(l) => {
            o.l(4, "Tunnel partagé  : oui, avec ces réseaux (ce n'est pas un filtre, les ACL le sont) :");
            prefixes(l).chunks(4).for_each(|c| o.l(6, c.join("  ")));
        }
    }
    let pools: Vec<String> = x.nat_pools.iter().map(|n| format!("{}{}", nom(n), p.b.ippools.get(n).map_or(String::new(), |r| format!(" ({r})")))).collect();
    o.l(4, match x.nat {
        (true, _) if !pools.is_empty() => format!("SNAT Pool       : à créer avec les adresses de {}, la source traduisait par elles", pools.join(", ")),
        (true, false) => "SNAT Pool       : Auto Map, la source traduisait l'adresse du poste".to_string(),
        (true, true) => "SNAT Pool       : à choisir, certaines politiques traduisaient l'adresse du poste, d'autres non".into(),
        _ => "SNAT Pool       : None. Attention, la valeur par défaut est Auto Map. Prévoir la route de retour vers les postes".into(),
    });
    let dns = if q.dns.is_empty() { &v.dns } else { &q.dns };
    if !dns.is_empty() {
        o.l(4, format!("DNS             : {}", dns.iter().map(|d| n2ip(*d)).collect::<Vec<_>>().join(", ")));
    }
    let suffixe = if q.suffixe.is_empty() { &v.suffixe } else { &q.suffixe };
    if !suffixe.is_empty() {
        o.l(4, format!("Suffixe DNS     : {}", nom(suffixe)));
    }
    let wins = p.b.portails.get(&q.nom).map(|x| &x.1).filter(|l| !l.is_empty()).unwrap_or(&p.b.wins);
    if !wins.is_empty() {
        o.l(4, format!("WINS            : {}", wins.join(", ")));
    }
    if !q.dns_par_domaine.is_empty() {
        o.l(4, format!("Domaines DNS envoyés dans le tunnel : {}", premiers(&q.dns_par_domaine.iter().map(|d| nom(d)).collect::<Vec<_>>(), 20)));
    }
    o.l(4, format!("DTLS            : {}{}", oui(v.dtls), if v.dtls { ", port 4433" } else { "" }));
    if v.inactivite > 0 {
        o.l(4, "Seuil et fenêtre d'inactivité (Idle Timeout Threshold, Window) : les régler. À 0, un tunnel ouvert ne se ferme jamais.");
    }
}

fn politique(o: &mut Page, p: &Plan) {
    let essais = if p.b.essais == 0 { 5 } else { p.b.essais.clamp(1, 5) };
    o.l(2, "Règle générale : toute branche non citée, et chaque « fallback », va à Deny.");
    o.l(2, "Toute branche qui mène à Allow passe par l'affectation des ACL communes.");
    let mut e = 0;
    let mut etape = |o: &mut Page, s: &str| {
        e += 1;
        o.l(2, format!("{}) {s}", char::from(b'a' + (e - 1).min(25) as u8)));
    };
    match &p.source {
        Source::Seulement(l) => {
            etape(o, "IP Subnet Match, AVANT la page de connexion :");
            l.chunks(4).for_each(|c| o.l(6, c.join("  ")));
            o.l(6, "trouvé -> continuer ; fallback -> Deny");
        }
        Source::ToutSauf(l) => {
            etape(o, "IP Subnet Match, AVANT la page de connexion (liste refusée) :");
            l.chunks(4).for_each(|c| o.l(6, c.join("  ")));
            o.l(6, "trouvé -> Deny ; fallback -> continuer");
        }
        _ => {}
    }
    if p.b.certificat_client || p.b.sujet {
        etape(o, "Client Cert Inspection. Garder la branche « Successful » créée par l'éditeur ; fallback -> Deny.");
        if p.b.sujet {
            o.l(6, "Ajouter le contrôle du titulaire (user-peer de la source), à écrire à la main.");
        }
    }
    if p.serveurs.is_empty() {
        etape(o, "Aucun serveur d'authentification repris : ne rien créer d'autre. Tout reste à Deny.");
    } else {
        etape(o, "Logon Page : champ 1 « text » username, champ 2 « password » password, champs 3 à 5 « none ».");
    }
    for (i, s) in p.serveurs.iter().enumerate() {
        let echec = p.serveurs.get(i + 1).map_or("Deny".to_string(), |n| format!("étape suivante, serveur {}", n.objet));
        o.l(0, "");
        // Un essai manqué sur un serveur passe au suivant : un seul essai avant le dernier.
        let n = if i + 1 < p.serveurs.len() { 1 } else { essais };
        if let Some(a) = &s.ldap {
            let filtre = format!("({}=%{{session.logon.last.username}})", a.cle);
            etape(o, &format!("LDAP Auth sur {} (annuaire « {} ») :", s.objet, nom(&s.source)));
            o.l(6, format!("SearchDN     : {}", nom(&a.base)));
            o.l(6, format!("SearchFilter : {filtre}"));
            o.l(6, format!("Essais permis : {n}"));
            o.l(6, "Successful : expr { [mcget {session.ldap.last.authresult}] == 1 }");
            o.l(6, format!("fallback -> {echec}"));
            etape(o, &format!("LDAP Query sur {}, même SearchDN, même filtre, attributs memberOf et {} demandés{} :", s.objet, a.cle, if a.imbriques { ", groupes imbriqués activés" } else { "" }));
            o.l(6, "Successful : expr { [mcget {session.ldap.last.queryresult}] == 1 }");
            o.l(6, "fallback -> Deny");
        } else {
            etape(o, &format!("RADIUS Auth sur {} (serveur « {} »), essais permis : {n} :", s.objet, nom(&s.source)));
            o.l(6, "Successful : expr { [mcget {session.radius.last.authresult}] == 1 }");
            o.l(6, format!("fallback -> {echec}"));
        }
        if !s.refuses.is_empty() {
            etape(o, "Refuser d'abord ces comptes, avant toute ACL : leur seul mot de passe ne suffit pas dans la source.");
            for l in s.refuses.chunks(8) {
                let mut e: Vec<String> = l.iter().map(|n| format!("[string tolower [mcget {{session.logon.last.username}}]] == \"{}\"", n.to_lowercase())).collect();
                if let Some(a) = &s.ldap {
                    e.extend(l.iter().map(|n| format!("[string tolower [mcget {{session.ldap.last.attr.{}}}]] == \"{}\"", a.cle, n.to_lowercase())));
                }
                o.l(6, format!("expr {{ {} }} -> Deny", e.join(" || ")));
            }
            o.l(6, "fallback -> continuer. Essayer avec un de ces comptes, écrit en minuscules puis en majuscules.");
            o.l(6, "« string tolower », qui met le nom en minuscules, n'est pas cité dans les pages de F5 lues (à confirmer).");
        }
        droits(o, p, s, &mut etape);
        portails(o, p, s, &mut etape);
    }
    if !p.locaux.is_empty() {
        o.l(0, "");
        o.l(2, "Comptes locaux : aucune étape n'est fournie, ils n'entrent pas et ne reçoivent aucune ACL.");
        o.l(2, "Le plus sûr est de les créer dans l'annuaire, dans un groupe déjà repris. Les recréer dans la base du BIG-IP");
        o.l(2, "demande une page de connexion ou une branche à part, avec leurs propres ACL, refus final compris.");
        for x in &p.locaux {
            o.l(4, format!("[ ] {x}"));
        }
    }
}

type Etape<'a> = &'a mut dyn FnMut(&mut Page, &str);
fn droits(o: &mut Page, p: &Plan, s: &Serveur, etape: Etape) {
    let ici = |t: &Terme| { let (n, l) = serveur_de(t); n == s.source && l == s.ldap.is_some() };
    let tous = if s.ldap.is_some() { Terme::Tous { annuaire: s.source.clone() } } else { Terme::TousRadius { serveur: s.source.clone() } };
    let base = p.siennes(&[&tous]);
    etape(o, "Advanced Resource Assign « ACL communes », une entrée sans condition :");
    o.l(6, format!("Static ACL : {}", base.join(", ")));
    let mut l: Vec<Terme> = vec![];
    for t in p.droits.iter().flat_map(|d| termes(p.ir, p.b, &d.qui).0).filter(|t| ici(t) && *t != tous) {
        if !l.iter().any(|x| meme(x, &t)) {
            l.push(t);
        }
    }
    let propres = |t: &Terme| p.siennes(&[t]).into_iter().filter(|a| !base.contains(a)).collect::<Vec<_>>();
    let l: Vec<(Terme, Vec<String>)> = l.into_iter().map(|t| { let a = propres(&t); (t, a) }).filter(|x| !x.1.is_empty()).collect();
    if l.iter().any(|x| matches!(x.0, Terme::Groupe { .. })) {
        etape(o, "LDAP Group Resource Assign, une entrée par groupe (un compte reçoit les ACL de tous ses groupes) :");
        o.l(6, "Écrire le groupe comme dans l'attribut memberOf, ou le choisir dans la liste importée de l'annuaire.");
        for (t, a) in &l {
            if let Terme::Groupe { dn, .. } = t {
                o.l(6, format!("« {dn} »"));
                o.l(8, format!("Static ACL : {}", a.join(", ")));
            }
        }
    }
    for (t, a) in &l {
        if let Terme::Utilisateur { nom: n, .. } = t {
            etape(o, &format!("Advanced Resource Assign pour « {} », une seule entrée avec cette condition :", nom(n)));
            o.l(6, expression(t).unwrap_or_default());
            o.l(6, format!("Static ACL : {}", a.join(", ")));
            o.l(6, "(à confirmer : casse du nom, et ACL ajoutées à celles déjà affectées)");
        }
    }
}
fn portails(o: &mut Page, p: &Plan, s: &Serveur, etape: Etape) {
    etape(o, "Choix du portail : une branche par ligne, DANS CET ORDRE, la première vraie l'emporte :");
    for (k, b) in s.branches.iter().enumerate() {
        let vers = match &b.issue {
            Issue::Refus(m) => format!("Deny ({m})"),
            Issue::Portail(i) => {
                let x = &p.portails[*i];
                let mut l = vec![format!("webtop {}_wt", x.objet)];
                if x.pool.is_some() {
                    l.insert(0, format!("réseau {}_na", x.objet));
                }
                if !x.signets.is_empty() {
                    l.push("signets de ce portail".into());
                }
                if x.pool.is_none() && !x.portail.web {
                    "Deny (tunnel à refaire)".into()
                } else {
                    format!("Advanced Resource Assign : {}, puis Allow", l.join(", "))
                }
            }
        };
        o.l(6, format!("{}. {}", k + 1, b.qui));
        o.l(9, expression(&b.terme).unwrap_or("sans condition : tout compte authentifié par ce serveur".into()));
        b.conditions.iter().for_each(|c| o.l(9, c));
        for (t, l) in &b.acl {
            let a = match t {
                Some(Terme::Groupe { dn, .. }) => format!(", si le compte est aussi membre de « {dn} » (LDAP Group Resource Assign placé ici)"),
                Some(Terme::Utilisateur { nom, .. }) => format!(", si le compte est aussi « {nom} » (condition à ajouter)"),
                _ => String::new(),
            };
            o.l(9, format!("Static ACL de cette branche seulement{a} : {}", l.join(", ")));
        }
        o.l(9, format!("-> {vers}"));
    }
    if s.branches.iter().any(|b| !b.acl.is_empty()) {
        o.l(6, "Les ACL d'une branche se donnent après ses vérifications, jamais avant : un compte entré par une autre branche n'y a pas droit.");
    }
    o.l(6, "fallback -> Deny. Ne jamais donner le portail par défaut à tout le monde.");
    if s.branches.iter().any(|b| matches!(b.terme, Terme::Utilisateur { .. })) {
        o.l(6, "« string tolower », qui met le nom en minuscules, n'est pas cité dans les pages de F5 lues (à confirmer). S'il est refusé, le compte n'entre pas.");
    }
    if s.branches.iter().any(|b| matches!(b.terme, Terme::Groupe { .. })) {
        o.l(6, "« contains » cherche un morceau de texte : garder le DN complet, avec la casse renvoyée par l'annuaire (à confirmer).");
    }
}

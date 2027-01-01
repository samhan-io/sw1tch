//! Masquage : rien ne doit fuir, et la conf masquée doit se convertir comme l'original.

use std::collections::HashSet;
use sw1tch::masque::{controler, masquer, masquer_avec, masquer_lot, situer, Masque};
use sw1tch::outils::{cidr, ip2n, net_start};
use sw1tch::{convertir, detecter, exemples, Options, Resultat};

/* ---------- aides ---------- */

#[track_caller]
fn bon(t: &str) -> Masque {
    let m = masquer(t);
    assert!(m.refus.is_empty(), "{:?}", m.refus);
    assert_eq!(m.texte.matches('\n').count(), t.matches('\n').count(), "nombre de lignes changé");
    m
}
#[track_caller]
fn absent(m: &Masque, l: &[&str]) {
    for x in l {
        assert!(!m.texte.to_lowercase().contains(&x.to_lowercase()), "« {x} » a fui :\n{}", m.texte);
    }
}
#[track_caller]
fn present(m: &Masque, l: &[&str]) {
    for x in l {
        assert!(m.texte.contains(x), "« {x} » absent de :\n{}", m.texte);
    }
}
fn vers<'a>(m: &'a Masque, a: &str) -> &'a str {
    m.table.iter().find(|x| x.0 == a).map_or_else(|| panic!("« {a} » absent de la table : {:?}", m.table), |x| &x.1)
}
fn conv(t: &str) -> Resultat {
    convertir(t, detecter(t).expect("format non reconnu"), &Options { garder: true, ..Default::default() })
}
/// Ce qui ne dépend pas des noms : nombres, états, actions, services, gravités, verdicts.
fn empreinte(t: &str) -> Vec<String> {
    let r = conv(t);
    let mut o = vec![format!("{:?} {} {} {} {}", r.stats, r.elargis(), r.ouvertes(), r.ecarts(), r.hors_branche)];
    o.extend(r.trace.iter().map(|t| {
        let mut f: Vec<&str> = t.flags.iter().map(|f| f.sev).collect();
        f.sort_unstable();
        format!("trace {} on={} off={} pass={} effet={} {f:?}", if t.tunnel() { "tunnel" } else { &t.de }, t.on, t.off, t.pass, t.effet)
    }));
    for x in r.ir.rules.iter().chain(&r.ir.nats) {
        let at = sw1tch::modele::Resolveur::new(&r.ir).svcs(&x.svc);
        o.push(format!("règle {} on={} pass={} reset={} log={} vide={} keep={} neg={}{} nb={}/{}/{}/{} nat={}{} {:?}", x.id, x.on, x.pass, x.reset, x.log, x.vide, x.keep, x.src_neg, x.dst_neg, x.src.len(), x.dst.len(), x.sif.len(), x.dif.len(), x.to_src.is_some(), x.to_dst.is_some(), at));
    }
    o.extend(r.ir.ifaces.values().map(|i| format!("iface wan={} {:?} tag={} dhcp={} off={} mtu={:?} membres={} l={:?}", i.wan, std::mem::discriminant(&i.genre), i.tag, i.dhcp, i.off, i.mtu, i.membres.len(), i.ip.map(|x| x.1))));
    o.extend(r.ir.tunnels.iter().map(|t| format!("tunnel ike={} vie={} props={:?} liens={} refus={} id={}{}", t.ike, t.vie, t.props, t.liens.len(), t.refus.len(), t.id_local.is_empty(), t.id_distant.is_empty())));
    if let Some(v) = &r.verif {
        o.push(format!("vérif écarts={} élargis={} nat={}", v.diffs.len(), v.diffs.iter().filter(|d| d.elargi).count(), v.nat_diffs.len()));
    }
    o.extend(r.audit.iter().map(|a| format!("audit {} {} {}", a.genre, a.sev, a.id)));
    o.push(format!("{:?}", r.ir.skipped.iter().map(|x| x.1).collect::<Vec<_>>()));
    o
}
#[track_caller]
fn meme_conversion(t: &str) -> Masque {
    let a = empreinte(t);
    let m = bon(t);
    assert_eq!(a, empreinte(&m.texte), "\n{}", m.texte);
    // Le tirage est aléatoire : un second essai couvre d'autres remplaçants. Les privées aussi.
    let p = masquer_avec(t, true);
    assert!(p.refus.is_empty(), "{:?}", p.refus);
    assert_eq!(a, empreinte(&p.texte), "\n{}", p.texte);
    m
}

const FGT: &str = r#"#config-version=FGT60F-7.4.4-FW-build2662-240514:opmode=0:vdom=0:user=jdupont
#private-encryption-key=QUJDREVGR0hJSktM
config system global
    set hostname "PAR-FW-ACME"
    set admin-server-cert "acme-cert"
    set unknown-token "jeton-tres-secret"
    set timezone 28
end
config system admin
    edit "jdupont"
        set accprofile "super_admin"
        set password ENC SH2abcdefghijklmnop==
        set email-to "jean.dupont@acme.fr"
    next
end
config system interface
    edit "wan1"
        set ip 82.64.12.2 255.255.255.248
        set role wan
        set macaddr 00:09:0f:aa:bb:cc
    next
    edit "wan_orange"
        set ip 90.12.0.2 255.255.0.0
        set alias "Fibre ACME"
    next
    edit "compta"
        set vdom "root"
        set type vlan
        set interface "internal"
        set vlanid 20
        set ip 10.20.0.1 255.255.255.0
        set description "Paul \"le chef\" 01 02 03 04 05
suite du commentaire de Paul"
        config ipv6
            set ip6-address 2a01:e0a:12:3400::1/64
        end
    next
    edit "internal"
        set ip 10.10.0.1 255.255.0.0
        set role lan
    next
end
config firewall address
    edit "all"
    next
    edit "srv_82.64.12.3"
        set subnet 82.64.12.3 255.255.255.255
        set comment "Serveur de Jean"
    next
    edit "Bloc Paris"
        set subnet 82.64.0.0 255.255.0.0
    next
    edit "partenaire"
        set type iprange
        set start-ip 51.15.3.10
        set end-ip 51.15.4.200
    next
    edit "extranet.acme.fr"
        set type fqdn
        set fqdn "extranet.acme.fr"
    next
    edit "Compta-Serveur"
        set subnet 10.20.0.10 255.255.255.255
    next
    edit "compta-serveur"
        set subnet 10.20.0.11 255.255.255.255
    next
end
config firewall addrgrp
    edit "g acme"
        set member "Compta-Serveur" "compta-serveur"
    next
end
config firewall service custom
    edit "TCP_8443"
        set tcp-portrange 8443
    next
    edit "ERP-Acme"
        set tcp-portrange 9000-9010:1024-65535 9443
    next
end
config firewall ippool
    edit "sortie-acme"
        set startip 82.64.12.5
        set endip 82.64.12.6
    next
end
config firewall vip
    edit "vip-acme"
        set extip 82.64.12.4
        set mappedip "10.20.0.10"
        set extintf "wan1"
        set portforward enable
        set extport 443
        set mappedport 8443
    next
end
config vpn certificate local
    edit "acme-cert"
        set password ENC AbCdEfGhIjKl==
        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFHDBOBgkqhkiG9w0BBQ0wQTApBgkqhkiG9w0BBQww
HAQIJkzO8nX4b2sCAggAMAwGCCqGSIb3DQIJBQAwFAYI
-----END ENCRYPTED PRIVATE KEY-----"
        set certificate "-----BEGIN CERTIFICATE-----
MIIDdzCCAl+gAwIBAgIEAgAAuTANBgkqhkiG9w0BAQUF
-----END CERTIFICATE-----"
    next
end
config system snmp community
    edit 1
        set name "acmepublic"
    next
end
config vpn ipsec phase1-interface
    edit "vers-lyon"
        set interface "wan1"
        set ike-version 2
        set peertype any
        set proposal aes256-sha256
        set dhgrp 20
        set remote-gw 51.15.3.77
        set psksecret ENC c2VjcmV0QmxvYg==
        set reglage-inconnu "valeur parlante"
        set localid "fw.acme.fr"
    next
end
config vpn ipsec phase2-interface
    edit "vers-lyon-1"
        set phase1name "vers-lyon"
        set proposal aes256-sha256
        set dhgrp 20
        set src-subnet 10.10.0.0 255.255.0.0
        set dst-subnet 10.69.0.0 255.255.255.0
    next
end
config firewall policy
    edit 1
        set name "Acces ACME"
        set srcintf "internal"
        set dstintf "wan1"
        set action accept
        set srcaddr "g acme"
        set dstaddr "Bloc Paris" "partenaire"
        set schedule "always"
        set service "TCP_8443" "ERP-Acme" "HTTPS"
        set logtraffic all
        set nat enable
        set ippool enable
        set poolname "sortie-acme"
        set ssl-ssh-profile "acme-deep"
        set comments "Demande de Marie"
    next
    edit 2
        set srcintf "wan1"
        set dstintf "compta"
        set action accept
        set srcaddr "extranet.acme.fr"
        set dstaddr "vip-acme"
        set schedule "always"
        set service "TCP_8443"
    next
    edit 3
        set srcintf "any"
        set dstintf "any"
        set srcaddr "all"
        set dstaddr "absent-acme"
        set schedule "heures-acme"
        set service "ALL"
    next
    edit 4
        set srcintf "internal"
        set dstintf "vers-lyon"
        set action accept
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "PING"
        set groups "grp-acme"
    next
end
config router static
    edit 1
        set gateway 82.64.12.1
        set device "wan1"
    next
    edit 2
        set dst 10.69.0.0 255.255.255.0
        set device "vers-lyon"
    next
end
"#;
const FUITES_FGT: &[&str] = &[
    "acme", "jdupont", "dupont", "paul", "marie", "jean", "orange", "compta", "lyon", "paris", "partenaire", "82.64", "90.12", "51.15", "2a01", "aa:bb:cc", "ENC", "BEGIN", "MIIFH", "MIIDd", "HAQIJ", "c2Vj", "QUJD", "jeton", "parlante", "suite du",
];

const SNS: &str = "[ethernet0]\nName=out\nState=1\nAddress=82.64.12.2\nMask=255.255.255.248\nProtected=0\n\
[ethernet1]\nName=in\nState=1\nAddress=10.10.0.1\nMask=255.255.0.0\nProtected=1\nComment=\"Réseau ACME\" # note\nMacAddr=00:0d:b4:11:22:33\nInconnu=valeur-parlante\n\
[vlan3]\nName=compta_acme\nPhysical=in\nTag=30\nState=1\nAddress=10.30.0.1\nMask=255.255.255.0\nProtected=1\n\
host,srv_82.64.12.3,82.64.12.3,,static,,\"Serveur de \"\"Jean\"\", Paris\"\n\
host,srv_acme,10.10.1.5,,static,00:0d:b4:11:22:34,\"\"\nhost,SRV_acme,10.10.1.6,,static,,\"\"\nhost,gw_fai,82.64.12.1,,static,,\"\"\nhost,peer_lyon,51.15.3.77,,static,,\"\"\n\
network,bloc_paris,82.64.0.0,255.255.0.0,16,,,\"Bloc\"\nnetwork,lyon,10.69.0.0,255.255.255.0,24,,,\"\"\n\
range,partenaire,51.15.3.10,51.15.4.200,,,\"\"\nfqdn,extranet.acme.fr,82.64.12.9,,\"\"\nservice,erp_acme,tcp,9000,9010,\"ERP\"\nservice,tcp_8443,tcp,8443,,\"\"\n\
group,g_acme,\"srv_acme,SRV_acme\",\"Groupe de Marie\"\nservicegroup,sg_acme,\"erp_acme,tcp_8443\",\"\"\n\
CONFIG OBJECT HOST NEW name=\"plage acme\" begin=10.10.2.10 end=10.10.2.20 comment=\"Paul\"\n\
CONFIG IPSEC PROFILE PHASE1 NEW name=p1_acme defaultdh=14 defaultprf=SHA256 lifetime=21600 enc=aes/256 auth=sha2_256\n\
CONFIG IPSEC PROFILE PHASE2 NEW name=p2_acme enc=aes_gcm_16/256,aes/256 auth=hmac_sha256 pfs=14 lifetime=3600\n\
CONFIG IPSEC PEER NEW name=site_lyon dst=peer_lyon src=Firewall_out conf=p1_acme ikeversion=2 method=psk psk=MotDePasseSecret dpd_mode=high reglage_x=parlant\n\
CONFIG IPSEC PSK ADD identifier=lyon@acme.fr psk=0x4142434445\n\
CONFIG IPSEC POLICY GATEWAY ADD slot=01 state=on local=Network_in remote=lyon peer=SITE_lyon conf=p2_acme\n\
CONFIG SYSTEM PASSWD jdupont hunter2hunter2\n\
CONFIG NETWORK DEFAULTROUTE SET type=ipv4 name=gw_fai\n\
#type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,natsrctarget,natdsttarget,natdstport,rulename,comment\n\
filter,on,pass,log,g_acme,,\"bloc_paris,partenaire\",,,\"sg_acme,https\",,,,,Acces ACME,Demande de Marie\n\
filter,on,pass,,Network_compta_acme,,!srv_acme,,,erp_acme,jean.dupont@acme.fr,,,,,\n\
filter,on,block,,any,out,Firewall_compta_acme,,,http,,,,,Refus Paul,\n\
filter,on,pass,,any,wan_orange,extranet.acme.fr,,,https,,,,,,\n\
filter,off,pass,,absent_acme,,any,,,any,,,,,,\n\
filter,on,pass,,plage acme,,internet,,,web_inconnu,,,,,,\n\
nat,on,nat,,any,out,Firewall_out,,,https,,original,srv_acme,tcp_8443,Publication ACME,\n\
nat,on,nat,,Network_in,,internet,out,,any,,Firewall_out,original,,,\n\
ligne perdue de jdupont 82.64.12.77\n";
const FUITES_SNS: &[&str] = &["acme", "dupont", "paul", "marie", "jean", "orange", "lyon", "paris", "partenaire", "82.64", "51.15", "b4:11", "motdepasse", "4142", "hunter", "parlant", "perdue"];

/* ---------- la conversion ne change pas ---------- */

#[test]
fn exemples_livres() {
    for t in [exemples::FORTIGATE, exemples::STORMSHIELD] {
        let m = meme_conversion(t);
        absent(&m, &["ZmljdGlm", "agence", "imprimantes", "stagiaire", "prestataire", "SRV-WEB", "srv_web", "portail", "Equipe"]);
    }
}
#[test]
fn fgt_conversion_identique_et_rien_ne_fuit() {
    let m = meme_conversion(FGT);
    absent(&m, FUITES_FGT);
    present(&m, &["#config-version=FGT60F-7.4.4-FW-build2662-240514:opmode=0:vdom=0:user=masque", "edit \"wan1\"", "edit \"TCP_8443\"", "set psksecret MASQUE", "set timezone MASQUE", "10.20.0.1 255.255.255.0"]);
    assert_eq!(m.rapport.certificats, 2);
    assert!(m.rapport.secrets >= 5 && m.rapport.inconnus >= 2, "{:?}", m.rapport);
}
#[test]
fn sns_conversion_identique_et_rien_ne_fuit() {
    let m = meme_conversion(SNS);
    absent(&m, FUITES_SNS);
    present(&m, &["Name=out", "psk=MASQUE", "Tag=30", "method=psk", "CONFIG NETWORK DEFAULTROUTE SET type=ipv4 name=objet_", "ligne_masquee"]);
}
#[test]
fn fins_de_ligne_windows() {
    for t in [FGT, SNS] {
        let w = t.replace('\n', "\r\n");
        let m = meme_conversion(&w);
        assert_eq!(m.texte.matches("\r\n").count(), w.matches("\r\n").count());
        assert_eq!(empreinte(t), empreinte(&m.texte));
    }
}
#[test]
fn vdom_masque_mais_convertible() {
    let t = "config vdom\nedit root\nnext\nedit client-dupont\nnext\nend\nconfig vdom\nedit client-dupont\nconfig firewall address\nedit \"x-dupont\"\nset subnet 10.0.0.1 255.255.255.255\nnext\nend\nnext\nend\n";
    let m = meme_conversion(t);
    absent(&m, &["dupont"]);
    assert_eq!(sw1tch::lit_fgt::vdoms(&m.texte), ["vdom_1"]);
}
#[test]
fn regles_en_commandes() {
    let t = "CONFIG OBJECT HOST NEW name=\"srv de Paul\" ip=82.64.12.3 resolve=dynamic\nCONFIG OBJECT GROUP NEW name=g\nCONFIG OBJECT GROUP ADDTO group=g node=\"srv de Paul\"\n\
        CONFIG FILTER RULE INSERT index=1 type=filter state=on action=pass srctarget=g srcif=in dsttarget=\"srv de Paul\" dstport=https,9000-9010 rulename=\"Regle Paul\" comment=\"a=b psk=zut\"\n\
        CONFIG NETWORK INTERFACE CREATE ifname=vlan0 name=Dupont Physical=ethernet1 Tag=10 State=1 Address=10.1.10.1 Mask=255.255.255.0\nCONFIG NETWORK ROUTE ADD remote=g gateway=10.1.10.9 interface=dupont\n";
    let m = meme_conversion(t);
    absent(&m, &["paul", "dupont", "zut", "82.64"]);
}

/* ---------- cohérence et adresses ---------- */

#[test]
fn meme_valeur_meme_remplacant() {
    let m = bon(FGT);
    let n = vers(&m, "Compta-Serveur");
    assert!(m.texte.matches(&format!("\"{n}\"")).count() == 2);
    // La casse distingue toujours deux objets, qui restent égaux sans elle.
    let p = vers(&m, "compta-serveur");
    assert!(n != p && n.eq_ignore_ascii_case(p), "{n} {p}");
    let o: HashSet<&String> = m.table.iter().map(|x| &x.1).collect();
    assert_eq!(o.len(), m.table.len(), "deux originaux ont le même remplaçant : {:?}", m.table);
}
#[test]
fn sous_reseaux_gardes() {
    for _ in 0..20 {
        let m = bon(FGT);
        let ip = |a: &str| ip2n(vers(&m, a)).unwrap();
        for a in ["82.64.12.1", "82.64.12.3", "82.64.12.4", "82.64.12.5"] {
            assert_eq!(net_start(ip(a), 29), net_start(ip("82.64.12.2"), 29));
        }
        let (r, l) = cidr(&format!("{} 255.255.0.0", vers(&m, "82.64.0.0"))).unwrap();
        assert_eq!(net_start(r, l), r, "le réseau n'est plus aligné");
        assert_eq!(net_start(ip("82.64.12.2"), 16), r);
        assert_eq!(ip("51.15.4.200") - ip("51.15.3.10"), ip2n("51.15.4.200").unwrap() - ip2n("51.15.3.10").unwrap());
        assert!(ip("51.15.3.10") < ip("51.15.3.77") && ip("51.15.3.77") < ip("51.15.4.200"));
        assert_ne!(net_start(ip("90.12.0.2"), 16), r);
    }
}
#[test]
fn petits_reseaux_vers_les_plages_de_documentation() {
    let t: String = (1..=3).map(|k| format!("host,h{k},8.8.{k}.8,,static,,\"\"\n")).collect();
    let m = bon(&t);
    let doc = ["192.0.2.8", "198.51.100.8", "203.0.113.8"];
    assert!((1..=3).all(|k| doc.contains(&vers(&m, &format!("8.8.{k}.8")))), "{:?}", m.table);
    // Au-delà, 198.18.0.0/15 ; une plage de documentation déjà prise dans la conf n'est pas réutilisée.
    let t: String = (0..10).map(|k| format!("host,h{k},8.8.{k}.8,,static,,\"\"\n")).collect::<String>() + "host,z,192.0.2.8,,static,,\"\"\n";
    let m = bon(&t);
    let v: HashSet<&str> = (0..10).map(|k| vers(&m, &format!("8.8.{k}.8"))).collect();
    assert!(v.len() == 10 && !v.contains("192.0.2.8"));
    assert_eq!(v.iter().filter(|x| x.starts_with("198.18.") || x.starts_with("198.19.")).count(), 8);
}
#[test]
fn adresses_privees() {
    let t = "network,a,10.20.0.0,255.255.0.0,16,,,\"\"\nhost,b,10.20.37.5,,static,,\"\"\nhost,c,192.168.44.7,,static,,\"\"\nhost,d,172.20.3.9,,static,,\"\"\nrange,e,10.20.3.250,10.20.9.4,,,\"\"\n";
    present(&bon(t), &["10.20.0.0,255.255.0.0", "10.20.37.5", "192.168.44.7", "172.20.3.9"]);
    let mut change = false;
    for _ in 0..20 {
        let m = masquer_avec(t, true);
        let v = |a: &str| m.table.iter().find(|x| x.0 == a).map_or(a.to_string(), |x| x.1.clone());
        let n = |a: &str| ip2n(&v(a)).unwrap();
        assert_eq!(net_start(n("10.20.0.0"), 16), n("10.20.0.0"));
        assert_eq!(net_start(n("10.20.37.5"), 16), n("10.20.0.0"));
        assert!(n("10.20.3.250") < n("10.20.9.4"));
        assert!(m.rapport.privees_gardees < 5);
        assert!(v("10.20.0.0").starts_with("10.") && v("192.168.44.7").starts_with("192.168.") && net_start(n("172.20.3.9"), 12) == ip2n("172.16.0.0").unwrap());
        change |= v("10.20.37.5") != "10.20.37.5";
    }
    assert!(change);
}
#[test]
fn tres_grandes_plages() {
    let t = "range,publique,11.0.0.0,172.15.255.255,,,\"\"\nrange,x,5.6.7.8,82.1.2.3,,,\"\"\nnetwork,moitie,128.0.0.0,128.0.0.0,1,,,\"\"\nhost,h,82.9.9.9,,static,,\"\"\n";
    let m = bon(t);
    present(&m, &["11.0.0.0,172.15.255.255", "5.0.0.0,82.255.255.255", "128.0.0.0,128.0.0.0"]);
    absent(&m, &["5.6.7", "82.1.2", "82.9"]);
    assert_eq!((m.rapport.bornes_gardees, m.rapport.bornes_arrondies), (2, 2));
}
#[test]
fn ipv6_et_mac() {
    let t = "config system interface\nedit \"port1\"\nset macaddr 00:09:0f:AA:bb:cc\nconfig ipv6\nset ip6-address 2a01:e0a:12:3400:209:fff:feaa:bbcc/64\nset autre fe80::209:fff:feaa:bbcc\nset doc 2001:db8::1\nset vide ::/0\nend\nnext\nedit \"port2\"\nset macaddr 00-09-0f-aa-bb-cc\nset ip6 2a01:e0a:12:3400::1/64\nend\n";
    let m = bon(t);
    absent(&m, &["2a01", "aa:bb", "feaa", "aa-bb"]);
    present(&m, &["00:00:5e:00:53:00", "00-00-5e-00-53-00", "2001:db8::1", "::/0", "fe80::"]);
    // Même réseau IPv6 : même début.
    assert_eq!(m.texte.matches("2001:db8:1000:1000:").count(), 2, "{}", m.texte);
}

/* ---------- textes difficiles ---------- */

#[test]
fn guillemets_echappes_et_noms_avec_adresse() {
    let t = "config firewall address\nedit \"srv \\\"82.64.12.9\\\" paul\"\nset subnet 82.64.12.9/32\nnext\nedit srv_203.0.113.9\nset subnet 10.0.0.1 255.255.255.255\nnext\nend\n\
        config firewall policy\nedit 7\nset srcintf \"any\"\nset dstintf \"any\"\nset action accept\nset srcaddr \"srv \\\"82.64.12.9\\\" paul\"\nset dstaddr \"srv_203.0.113.9\"\nset schedule \"always\"\nset service \"HTTP\"\nnext\nend\n";
    let m = meme_conversion(t);
    absent(&m, &["paul", "82.64", "203.0.113", "srv"]);
}
#[test]
fn guillemet_jamais_ferme() {
    let t = "config firewall address\nedit \"x\"\nset subnet 10.0.0.1/32\nset comment \"oups Paul\nset fqdn \nnext\nend\n";
    absent(&meme_conversion(t), &["paul", "oups"]);
}
#[test]
fn confs_abimees() {
    // Une commande mal espacée n'est pas lue : le masquage ne doit pas la réparer.
    let t = "CONFIG OBJECT  GROUP NEW name=g\nCONFIG OBJECT GROUP NEW name=h\nCONFIG OBJECT HOST NEW name=a ip=82.64.12.3/\n[ethernet0]\nName=out\nState=1\nAddress=82.64.12.2/\nMask=255.255.255.0\n[ethernet1\nAd\n";
    absent(&meme_conversion(t), &["82.64"]);
    // Clé coupée : le guillemet orphelin avale la suite, sans que ses mots ordinaires bloquent le masquage.
    let t = "config vpn ipsec phase1-interface\nedit \"a\"\nset interface \"wan1\"\nset psksecret ENC c2VjcmV0QmxvYg=\"\nset remote-gw 82.64.12.3\nnext\nedit \"b\"\nset interface \"wan1\"\nnext\nend\nconfig router static\nend\n";
    absent(&meme_conversion(t), &["82.64", "c2Vj"]);
    // Chaque début possible d'une conf : ni panique, ni fuite, ni refus.
    for (t, fuites) in [(FGT, FUITES_FGT), (SNS, FUITES_SNS)] {
        for n in (0..t.len()).step_by(7).filter(|&n| t.is_char_boundary(n)) {
            let m = masquer(&t[..n]);
            assert!(m.refus.iter().all(|r| r.ligne == 0), "{n} : {:?}\n{}", m.refus, &t[..n]);
            absent(&m, fuites);
        }
    }
}
#[test]
fn certificat_sur_plusieurs_lignes_quel_que_soit_le_reglage() {
    let t = "config system global\nset truc \"-----BEGIN CERTIFICATE-----\nMIIDdzCCAl+gAwIBAgIEAgAAuTANBgkqhkiG9w0B\n-----END CERTIFICATE-----\"\nset machin \"ligne une de Paul\nligne deux de Paul\"\nset vrf 30\nend\n";
    let m = bon(t);
    absent(&m, &["MIID", "BEGIN", "END C", "Paul"]);
    present(&m, &["set reglage_1 \"MASQUE\"\n\n\n", "set vrf 30"]);
    // Collé dans un fichier Stormshield, hors de toute syntaxe.
    let m = bon("host,a,10.0.0.1,,static,,\"\"\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAxQ9\nabcd1234==\n-----END RSA PRIVATE KEY-----\n");
    absent(&m, &["MIIE", "abcd1234", "BEGIN"]);
}
#[test]
fn secrets_sous_un_reglage_inconnu() {
    for k in ["mon-pass", "x-secret", "api-key", "psk-bis", "auth-token", "snmp-community", "md5-hash", "private-x", "tout-a-fait-inconnu"] {
        for v in ["azertyuiop", "\"azertyuiop\"", "\"azer tyuiop 12\"", "ENC azertyuiop=="] {
            let m = bon(&format!("config system global\nset {k} {v}\nend\n"));
            absent(&m, &["azer", "tyuiop"]);
            // Le nom du réglage est masqué aussi, sauf s'il est dans les listes.
            present(&m, &[if k == "api-key" { "set api-key MASQUE" } else { "set reglage_1" }].map(|x| x.trim_end_matches(" MASQUE")));
        }
        let c = k.replace('-', "_");
        let m = bon(&format!("CONFIG NETWORK TRUC SET {c}=azertyuiop {c}=\"azer tyuiop\"\n[ethernet0]\n{c}=azertyuiop\n[autre]\n{c}=azertyuiop\n"));
        absent(&m, &["azer", "tyuiop"]);
    }
    // Même court ou fait de chiffres, si le nom du réglage annonce un secret.
    let m = bon("config system global\nset admin-pass 1234\nset api-key enable\nend\n");
    absent(&m, &["1234", "enable"]);
}
#[test]
fn cellules_csv() {
    let t = "host;srv de Paul;82.64.12.3;;static;;\"dit \"\"82.64.12.3\"\" ; psk=abcdef\"\ngroup;g;\"srv de Paul\";\"\"\ntype_slot;state;action;srctarget;dsttarget;dstport;Colonne Paul;comment\nfilter;on;pass;\"g|srv de Paul\";any;\"http,https\";secret de Paul;\"x;y\"\n";
    let m = meme_conversion(t);
    absent(&m, &["paul", "82.64", "abcdef", "x;y"]);
    present(&m, &["\"http,https\"", "colonne_7"]);
}
#[test]
fn invite_de_commande_et_lignes_inconnues() {
    let t = "PAR-FW-ACME # show\nconfig system global\nset hostname \"PAR-FW-ACME\"\nend\nPAR-FW-ACME # get system status\nSerial-Number: FGT60FTK20001234\n";
    absent(&bon(t), &["acme", "FGT60FTK"]);
}
#[test]
fn entrees_vides_ou_illisibles() {
    assert_eq!(bon("").texte, "");
    assert_eq!(bon("\r\n  \r\n").texte, "\r\n  \r\n");
    for t in ["Bonjour, voici le mot de passe : azerty", "config\0firewall"] {
        let m = masquer(t);
        assert!(m.texte.is_empty() && m.refus.len() == 1 && m.refus[0].ligne == 0);
    }
}

/* ---------- filet de sécurité ---------- */

#[test]
fn refus_si_un_secret_reste() {
    // Le même texte sert de mot de passe et de valeur gardée en clair : impossible de garantir l'absence de fuite.
    let t = "config system admin\nedit \"admin\"\nset password \"10.20.30.40\"\nset trusthost1 10.20.30.40/32\nnext\nend\n";
    let m = masquer(t);
    assert!(m.texte.is_empty());
    assert_eq!(m.refus.iter().map(|r| r.ligne).collect::<Vec<_>>(), [4]);
    assert!(!m.refus[0].motif.contains("10.20"));
    assert_eq!(situer(&["a\nb".to_string(), t.to_string()], 6), (1, 4));
}
#[test]
fn refus_evite_pour_un_mot_de_la_syntaxe() {
    bon("config system admin\nedit \"admin\"\nset password \"password\"\nnext\nend\nconfig firewall policy\nend\n");
}
#[test]
fn controle_independant() {
    let c = |t: &str| controler(t, None, &HashSet::from(["Tr0ub4dor".to_string()]), &HashSet::new()).iter().map(|r| r.ligne).collect::<Vec<_>>();
    assert_eq!(c("a\nset x 8.8.8.8\nok 192.0.2.1 10.0.0.1 255.255.255.0 0.0.0.0"), [2]);
    assert_eq!(c("srv_8.8.4.4_x"), [1]);
    assert_eq!(c("a\nb\npaul@acme.fr"), [3]);
    assert_eq!(c("www.acme.fr\nhote-1.example.net\nssl.root"), [1]);
    assert_eq!(c("2a01:e0a::1\n2001:db8::1\nfe80::1"), [1]);
    assert_eq!(c("xxTr0ub4doryy"), [1]);
    assert_eq!(c("-----BEGIN CERTIFICATE-----\nset p ENC abcdefghij"), [1, 2]);
    let m = bon(FGT);
    let c = |t: &str, fgt| controler(t, Some(fgt), &HashSet::new(), &HashSet::new()).iter().map(|r| r.ligne).collect::<Vec<_>>();
    assert!(c(&m.texte, true).is_empty() && c(&bon(SNS).texte, false).is_empty());
    // Chaque mot, nombre ou réglage hors des listes est refusé, même court et sans danger apparent.
    for l in ["set status zorg", "set zorg enable", "set action \"Slack-Zorg\"", "set code 7788", "set vlanid 75008", "config system zorg", "edit \"100234\"", "set member LAN-75008", "set password abc", "set comment bonjour", "zorg", "# zorg", "set psksecret objet_1"] {
        assert_eq!(c(&format!("config user local\n{l}\n"), true), [2], "{l}");
    }
    for l in ["CONFIG AUTH zorg", "CONFIG AUTH auth=Zorg", "zorg=1", "name=zorg", "[Zorg]", "host,zorg,10.0.0.1,,static,,", "host,objet_1,10.0.0.1,75008,static,,", "type,name,Zorg", "zorg", "CONFIG AUTH name=objet_1 zorg", "#type_slot,action,zorg"] {
        assert_eq!(c(l, false), [1], "{l}");
    }
}
#[test]
fn aucun_secret_dans_la_table() {
    for t in [FGT, SNS] {
        let s = format!("{:?}", bon(t).table);
        for x in ["c2Vj", "MIID", "MotDePasse", "4142", "hunter", "jeton", "acmepublic"] {
            assert!(!s.contains(x), "{x}");
        }
    }
}

/* ---------- plusieurs fichiers, gros volume ---------- */

#[test]
fn lot_de_fichiers() {
    let (a, b) = SNS.split_at(SNS.find("#type_slot").unwrap());
    let l = [a.to_string(), b.to_string()];
    let (o, m) = masquer_lot(&l, false);
    assert!(m.refus.is_empty() && o.len() == 2);
    assert!(o[1].starts_with("#type_slot"));
    assert_eq!(empreinte(&l.join("\n")), empreinte(&o.join("\n")));
}
#[test]
fn gros_fichier() {
    let mut t = String::from("config firewall address\n");
    for k in 0..60_000u32 {
        t += &format!("    edit \"poste-dupont-{k}\"\n        set subnet {}.{}.{}.{} 255.255.255.255\n        set comment \"bureau {k}\"\n        set jeton-secret \"s3cret-{k}-abcdef\"\n    next\n", 20 + k % 60, k / 256 % 256, k % 251, k % 250 + 1);
    }
    t += "end\n";
    let d = std::time::Instant::now();
    let m = bon(&t);
    assert!(d.elapsed().as_secs() < 20, "{:?}", d.elapsed());
    absent(&m, &["dupont", "s3cret", "bureau"]);
    assert_eq!(m.rapport.secrets, 60_000);
}

/* ---------- une seule fuite par essai ---------- */

fn fgt(section: &str, corps: &str) -> String {
    format!("config {section}\n    edit \"o1\"\n{corps}\n    next\nend\n")
}
const PORT: &str = "[ethernet0]\nName=out\nState=1\nAddress=82.64.12.2\nMask=255.255.255.0\n";

#[test]
fn mots_hors_liste_masques() {
    let m = bon(&(fgt("system automation-stitch", "set action \"Slack-Zorglub\"\nconfig actions\nedit 1\nset action \"Slack-Zorglub\"\nnext\nend")
        + &fgt("system interface", "set type zorga\nset role zorgb\nset mode zorgc\nset status zorgd\nset color zorge\nset exclude zorgf") + &fgt("vpn ipsec phase1-interface", "set peertype zorg\nset transport zorg\nset protocol zorg\nset proposal zorg-sha256")
        + &fgt("firewall policy", "set action zorg\nset logtraffic zorg")));
    absent(&m, &["zorg", "slack"]);
    let m = bon(&(PORT.to_string() + "CONFIG AUTH zorg auth=ZorgSecret1\nCONFIG FILTER RULE INSERT action=pass srctarget=any dsttarget=any securityinspection=Zorg inspection=Zorg method=Zorg tag=Zorg slot=Zorg state=Zorg loglevel=Zorg\n"));
    absent(&m, &["zorg"]);
    // Les valeurs de la liste restent.
    present(&bon(&fgt("firewall policy", "set action accept\nset logtraffic utm")), &["set action accept", "set logtraffic utm"]);
}
#[test]
fn codes_courts_masques() {
    let m = bon(&fgt("extension-controller extender-profile", "set sim1-pin-code 4821\nset sim2-pin-code \"739154\"\nset pw 123987\nset bindpw 445566\nset code 7788\nset nombre 991133\nset icmpcode 3"));
    absent(&m, &["4821", "739154", "123987", "445566", "7788", "991133"]);
    present(&m, &["set icmpcode 3"]);
    absent(&bon(&(PORT.to_string() + "CONFIG LDAP INIT pw=445566 code=7788\npw=123987\n")), &["445566", "7788", "123987"]);
}
#[test]
fn guillemet_non_ferme_sur_un_mot() {
    let suite = "\nset passwd \"ZorglubPass1\"\nset name \"ZorglubNom\"";
    for debut in ["set status \"enable", "set action accept\"", "set name \"abc", "set member \"abc", "set inconnu \"abc", "set comment \"abc", "edit \"abc", "config \"abc", "set psksecret \"abc", "set subnet \"abc"] {
        let m = bon(&fgt("user local", &format!("{debut}{suite}")));
        absent(&m, &["zorglub"]);
        assert!(!format!("{:?}", m.table).contains("ZorglubPass"), "secret dans la table : {debut}");
        assert_eq!(m.rapport.guillemets, [3], "{debut}");
    }
    assert!(bon(FGT).rapport.guillemets.is_empty());
}
#[test]
fn cles_stormshield_masquees() {
    let t = PORT.to_string() + "[Host]\nsrv_zorglub=10.0.0.4,resolve\n[Users]\njdupont=1\n[Zorglub]\nx=1\nhost,a,10.0.0.1,,static,,\"Tel\nzorglub_lyon=1\n\"\n\
        CONFIG OBJECT HOST NEW name=a ip=10.0.0.1 comment=Site Zorglub-Lyon=3\nCONFIG FILTER RULE INSERT action=pass srctarget=any dsttarget=any comment=voir Dupont=chef\n";
    let m = bon(&t);
    absent(&m, &["zorglub", "dupont", "lyon", "chef", "site"]);
    present(&m, &["cle_1=10.0.0.4,MASQUE", "Address="]);
}
#[test]
fn numeros_et_noms_techniques() {
    let m = bon(&(fgt("firewall address", "set member \"LAN-75008\" \"wan-out-69003\" \"tcp_0612\" VLAN10 tcp_8443 port2.300 vlan_4095 10_75008\nset zip \"75008\"\nset ville \"Zorgville, 75008\"") + "config user local\nedit \"100234\"\nnext\nend\nconfig firewall policy\nedit 100235\nnext\nend\n"));
    absent(&m, &["75008", "69003", "0612", "4095", "100234", "zorgville"]);
    present(&m, &["VLAN10 tcp_8443 port2.300", "edit 100235"]);
}
#[test]
fn privees_non_figees_par_une_plage_entiere() {
    let l = [("10.0.0.0", "255.0.0.0"), ("192.168.0.0", "255.255.0.0"), ("172.16.0.0", "255.240.0.0"), ("10.0.0.0", "255.255.255.0"), ("10.0.0.5", "255.255.255.255"), ("10.20.30.0", "255.255.255.0"), ("10.20.0.0", "255.255.0.0"), ("192.168.1.10", "255.255.255.255")];
    let ini = "[ethernet1]\nName=in\nState=1\nAddress=10.0.0.1\nMask=255.255.255.0\n";
    let t = format!("config firewall address\n{}edit z\nset type iprange\nset start-ip 192.168.0.0\nset end-ip 192.168.255.255\nnext\nend\n", l.iter().enumerate().map(|(i, (a, m))| format!("edit n{i}\nset subnet {a} {m}\nnext\n")).collect::<String>());
    let s = format!("{ini}{}range,z,192.168.0.0,192.168.255.255,,,\"\"\n", l.iter().enumerate().map(|(i, (a, m))| format!("network,n{i},{a},{m},,,,\"\"\n")).collect::<String>());
    let (mut a, mut b, mut c) = (false, false, false);
    for t in [&t, &s] {
        for _ in 0..15 {
            let m = masquer_avec(t, true);
            assert!(m.refus.is_empty(), "{:?}", m.refus);
            present(&m, &["10.0.0.0", "192.168.0.0", "192.168.255.255", "172.16.0.0"]);
            a |= !m.texte.contains("10.0.0.5");
            b |= !m.texte.contains("192.168.1.10");
            c |= !m.texte.contains("10.20.");
            assert_eq!(empreinte(t), empreinte(&m.texte), "\n{}", m.texte);
        }
    }
    assert!(a && b && c, "adresses figées");
    // Le nombre d'adresses inchangées est annoncé.
    let m = masquer_avec("range,z,10.0.0.1,10.255.255.254,,,\"\"\nhost,a,10.0.0.5,,static,,\"\"\n", true);
    assert!(m.rapport.privees_gardees == 3 && m.texte.contains("10.0.0.5"));
}
#[test]
fn quatrieme_bloc_ipv6() {
    let m = bon(&fgt("system interface", "config ipv6\nset ip6-address 2a01:cb00:1234:5678::1/64\nset ip6-autre 2a01:cb00:1234:5678::2/64\nset ip6-encore 2a01:cb00:1234:56ab::1/64\nset ip6-site 2a01:cb00:1234::/48\nend"));
    absent(&m, &["5678", "56ab", "2a01"]);
    assert_eq!(m.texte.matches("2001:db8:1000:1000::").count(), 2);
    present(&m, &["2001:db8:1000:1001::1/64", "2001:db8:1000::/48"]);
}
#[test]
fn reseaux_voisins_des_plages_reservees() {
    let t = "config firewall address\nedit a\nset subnet 203.0.112.0 255.255.254.0\nnext\nedit b\nset subnet 192.0.0.0 255.255.252.0\nnext\nedit c\nset subnet 203.0.113.9 255.255.255.255\nnext\nedit d\nset subnet 81.0.0.0 255.0.0.0\nnext\nend\n";
    for _ in 0..10 {
        let m = meme_conversion(t);
        absent(&m, &["203.0.112.", "192.0.0.0", "81.0.0.0"]);
        // Une adresse de documentation prise dans ce réseau le suit.
        let n = |a: &str| ip2n(vers(&m, a)).unwrap();
        assert_eq!(net_start(n("203.0.113.9"), 23), n("203.0.112.0"));
    }
}
#[test]
fn minuscules_plus_longues_que_l_original() {
    for t in ["type,name,İ zorglub\n", "#type,name,İİİ\n", "İİ,srctarget,action\n", "[İ]\nİ=1\n", "host,İ,10.0.0.1,,static,,İ\n", "CONFIG OBJECT HOST NEW name=İ ip=10.0.0.1 İ=2\nİ\n"] {
        absent(&bon(&(PORT.to_string() + t)), &["İ", "zorglub"]);
        absent(&bon(&(t.to_string() + PORT)), &["İ", "zorglub"]);
    }
    absent(&bon(&fgt("user İ", "set İ İ\nset comment \"İ\"\nset member İ\nset status İ\nset passwd İİİİ")), &["İ"]);
}
#[test]
fn entete_csv_colonnes_connues() {
    let m = bon(&(PORT.to_string() + "type,name,ip,Zorglub_Lyon,comment\n#type,#name,Dupont\n"));
    absent(&m, &["zorglub", "dupont"]);
    present(&m, &["type,name,ip,colonne_4,comment", "#type,#name,colonne_3"]);
    // Fichier coupé dans son en-tête : une seule colonne.
    present(&bon(&(PORT.to_string() + "#type_slot")), &["#type_slot"]);
    absent(&bon(&(PORT.to_string() + "#type_slot_zorglub")), &["zorglub"]);
}
#[test]
fn lot_controle_fichier_par_fichier() {
    let l = |a: &str, b: &str| masquer_lot(&[a.to_string(), b.to_string()], false);
    // Un guillemet ouvert dans le premier n'efface pas le second.
    let (o, m) = l("config system global\nset hostname \"zorg\nend\n", FGT);
    assert!(m.refus.is_empty() && m.rapport.guillemets == [2]);
    assert_eq!(empreinte(FGT), empreinte(&o[1]));
    // Marques mélangées ou fichier illisible : refus, sur le bon fichier.
    for (a, b) in [(FGT, SNS), (SNS, FGT), (FGT, "bonjour\n")] {
        let (o, m) = l(a, b);
        assert!(o.is_empty() && m.texte.is_empty());
        assert_eq!(situer(&[a.to_string(), b.to_string()], m.refus[0].ligne), (1, 1));
    }
}
#[test]
fn secret_egal_a_un_mot_de_l_outil() {
    for p in ["utilisateur", "commentaire", "MASQUE", "example.net", "objet_1", "section", "ligne_masquee", "firewall"] {
        let m = bon(&fgt("user local", &format!("set passwd {p}\nset email-to a@zorg.fr\nset comment \"x\"\nset member zorg")));
        absent(&m, &["zorg"]);
        bon(&(PORT.to_string() + &format!("CONFIG IPSEC PSK ADD identifier=a@zorg.fr psk={p} comment=x\nligne perdue\n")));
    }
}
#[test]
fn tos_en_hexadecimal() {
    for (v, garde) in [("0x00", true), ("0x10", true), ("0", true), ("0xzorg", false), ("0x123456", false)] {
        let t = FGT.replace("        set name \"Acces ACME\"\n", &format!("        set tos {v}\n        set tos-mask {v}\n"));
        let m = meme_conversion(&t);
        assert_eq!(m.texte.contains(&format!("set tos {v}\n")), garde);
    }
}
#[test]
fn mot_technique_entoure_d_espaces() {
    let t = FGT.replace("        set name \"Acces ACME\"\n", "        set name \"Acces ACME\"\n        set dstintf \" any\"\n");
    assert_ne!(t, FGT);
    present(&meme_conversion(&t), &["set dstintf \" any\""]);
    absent(&bon(&fgt("firewall policy", "set dstintf \" zorg\" \"any zorg\" \" 75008\"")), &["zorg", "75008"]);
}
#[test]
fn pays_fuseau_et_couleur() {
    let m = bon(&("config Zorglub Lyon siege\nend\nconfig system zorglub\nend\nconfig system global\nset timezone 28\nend\n".to_string() + &fgt("firewall address", "set type geography\nset country \"FR\"\nset color 1359086340")));
    absent(&m, &["zorglub", "lyon", "siege", "28", "\"FR\"", "1359086340"]);
    present(&m, &["config section_1 section_2 section_3", "config system section_1", "set type geography"]);
    let m = bon(&(PORT.to_string() + "CONFIG FILTER RULE INSERT action=pass srctarget=any dsttarget=any srcgeo=fr dstgeo=de\n"));
    absent(&m, &["=fr", "=de"]);
}

/* ---------- marqueurs partout ---------- */

/// Remplace chaque mot hors syntaxe par un marqueur, une valeur à la fois puis toutes ensemble.
#[test]
fn marqueurs_dans_chaque_valeur_et_chaque_cle() {
    let marques = |m: &Masque, t: &str| {
        assert!(m.refus.is_empty(), "{:?}\n{t}", m.refus);
        assert!(!m.texte.to_lowercase().contains("zq"), "\n{t}\n----\n{}", m.texte);
    };
    let l: Vec<&str> = FGT.lines().collect();
    for i in 0..l.len() {
        let j = l[i].trim_start();
        let Some((mot, reste)) = j.split_once(' ').filter(|x| ["set", "edit", "config"].contains(&x.0)) else { continue };
        let (k, v) = reste.split_once(' ').unwrap_or((reste, ""));
        for n in [format!("{mot} zq{i}a"), format!("{mot} \"Zq {i}\" zq{i}"), format!("{mot} zq{i}-{k} {v}"), format!("{mot} {k} zq{i}"), format!("{mot} {k} \"Zq{i} b\" {v}"), format!("{mot} {k} \"zq{i}"), format!("{mot} {k} {v} zq{i}\""), format!("{mot} {k} enable,zq{i}"), format!("zq{i} {j}")] {
            let mut c = l.clone();
            c[i] = &n;
            let t = c.join("\n");
            marques(&masquer(&t), &n);
        }
    }
    let l: Vec<&str> = SNS.lines().collect();
    for i in 0..l.len() {
        let mut essais = vec![format!("zq{i} {}", l[i]), format!("{} zq{i}", l[i]), format!("{} zq{i}=zq", l[i]), format!("zq{i}={}", l[i]), format!("{},zq{i}", l[i])];
        for (d, _) in l[i].match_indices([',', '=', ' ', '/', '"']) {
            essais.push(format!("{}zq{i}{}", &l[i][..d], &l[i][d..]));
            essais.push(format!("{}zq{i}{}", &l[i][..=d], &l[i][d + 1..]));
        }
        for n in essais {
            let mut c = l.clone();
            c[i] = &n;
            marques(&masquer(&c.join("\n")), &n);
        }
    }
}

/* ---------- secrets hors de leur place ---------- */

#[test]
fn communautes_snmp_des_controleurs() {
    // Un nom ordinaire (« wan1 ») restait en clair : c'est la communauté, donc un mot de passe.
    for t in ["config switch-controller snmp-community\n edit 1\n set name \"wan1\"\n next\nend\n", "config wireless-controller snmp\n config community\n edit 1\n set name \"wan1\"\n next\n end\nend\n"] {
        absent(&bon(t), &["wan1"]);
    }
}
#[test]
fn la_table_ne_recopie_aucun_secret() {
    let t = "config user radius\n edit \"r\"\n set secret ZZsecret1\n next\n edit \"q\"\n set secret ZZse\n next\nend\nconfig system zone\n edit \"ZZsecret1\"\n next\nend\n\
        config firewall address\n edit \"h-ZZsecret1\"\n set comment \"ZZse\"\n next\n edit \"b\"\n set comment \"mot de passe wifi : QQautre22\"\n next\n edit \"c\"\n set comment \"http://h/?x=QQautre22\"\n next\n edit \"d\"\n set comment \"psk chez Paul\"\n next\n edit \"Serveur-Paie\"\n set comment \"Rez-de-chaussee\"\n next\nend\n\
        config switch-controller snmp-community\n edit 1\n set name \"ZZcomm77\"\n next\nend\nconfig firewall policy\n edit 1\n set name \"psk ZZsecret1\"\n next\nend\n";
    let m = bon(t);
    let s = sw1tch::masque::table_csv(&m.table);
    for x in ["ZZse", "QQautre", "ZZcomm", "Paul"] {
        assert!(!s.contains(x) && !m.texte.contains(x), "{x} :\n{s}");
    }
    // Le reste de la table sert toujours.
    assert!(s.contains("Serveur-Paie") && s.contains("Rez-de-chaussee") && s.contains(sw1tch::masque::TU));
}
#[test]
fn les_entrees_d_une_section_restent_distinctes() {
    let t = "config switch-controller snmp-community\n edit 1\n set name \"ZZcomm77\"\n next\n edit 2\n set name \"ZZcomm78\"\n next\n edit \"alpha\"\n next\n edit \"beta\"\n next\n edit \"Beta\"\n next\nend\n\
        config user radius\n edit \"r\"\n set secret ZZsecret1a\n next\nend\nconfig firewall address\n edit \"ZZsecret1a2\"\n set comment \"Bearer QQjeton1abc\"\n next\n edit \"ZZsecret1a_2\"\n set comment \"x zzSECRET1A\"\n next\n edit \"objet_1\"\n next\nend\n";
    let m = bon(t);
    let edits = |t: &str| t.split("end\n").map(|s| s.lines().filter(|l| l.trim_start().starts_with("edit ")).collect::<HashSet<_>>().len()).collect::<Vec<_>>();
    assert_eq!(edits(t), edits(&m.texte), "{}", m.texte);
    let s = format!("{:?}{}", m.table, m.texte).to_lowercase();
    assert!(!s.contains("zzsecret") && !s.contains("qqjeton") && !s.contains("zzcomm") && !s.contains("alpha"), "{s}");
}

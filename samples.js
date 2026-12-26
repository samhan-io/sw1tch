/* Confs fictives (adresses de documentation) pour la démo et les tests. */
window.SAMPLES = {
sns: {
  ifaces: [
    { src: 'out', dst: 'wan1', ip: '203.0.113.2/29', wan: true },
    { src: 'in', dst: 'internal', ip: '10.10.0.1/16', wan: false },
    { src: 'dmz', dst: 'dmz', ip: '172.16.10.1/24', wan: false }
  ],
  text: `host,srv_web,172.16.10.10,,static,,"Serveur web"
host,srv_mail,172.16.10.25,,static,,"Messagerie"
host,srv_ad,10.10.1.5,,static,,"Controleur de domaine"
host,srv_ad_bis,10.10.1.5,,static,,"Ancien nom"
host,pub_mail,203.0.113.4,,static,,"IP publique messagerie"
host,gw_fai,203.0.113.1,,static,,""
host,vieux_nas,10.10.9.9,,static,,"Plus utilise"
network,lan_users,10.10.20.0,255.255.255.0,24,,,"Postes utilisateurs"
network,lan_admin,10.10.30.0,255.255.255.0,24,,,"Equipe IT"
range,imprimantes,10.10.40.10,10.10.40.50,,,"Imprimantes"
fqdn,update.example.com,198.51.100.20,,"Mises a jour"
service,web_alt,tcp,8443,,"Portail"
service,appli_metier,tcp,9000,9010,"ERP"
service,http,tcp,80,,""
service,https,tcp,443,,""
group,g_internes,"lan_users,lan_admin","Reseaux de travail"
servicegroup,web,"http,https","Navigation"
#type_slot,state,action,loglevel,srctarget,srcif,dsttarget,dstif,ipproto,dstport,srcuser,schedule,antivirus,urlfiltering,natsrctarget,natsrcport,natdsttarget,natdstport,rulename,comment
filter,on,pass,log,lan_admin,,"srv_web,srv_mail",,,ssh,,,,,,,,,Admin DMZ,Administration des serveurs
filter,on,pass,,g_internes,,internet,,,web,,,on,0,,,,,Navigation web,Acces internet
filter,on,pass,,lan_users,,srv_ad,,,"dns,ldap,ldaps",,,,,,,,,AD,
filter,on,pass,log,any,out,Firewall_out,,,https,,,,,,,,,Publication web,Site public
filter,on,pass,log,any,out,pub_mail,,,smtp,,,,,,,,,Mail entrant,
filter,on,block,log,lan_users,,srv_mail,,,ssh,,,,,,,,,Blocage SSH,
filter,on,pass,,lan_users,,srv_mail,,,ssh,,,,,,,,,Ancienne regle SSH,Demande 2019
filter,on,pass,,lan_users,,update.example.com,,,https,,,,,,,,,Mises a jour,
filter,on,pass,,any,in,srv_web,,,appli_metier,stagiaire@example.com,,,,,,,,ERP stagiaire,
filter,on,pass,,imprimantes,,srv_ad,,icmp,,,,,,,,,,Ping imprimantes,
filter,on,pass,,lan_admin,,Firewall_in,,,https,,,,,,,,,Admin pare-feu,
filter,off,pass,,any,,any,,,any,,,,,,,,,TEST a supprimer,
filter,on,block,log,any,,any,,,any,,,,,,,,,Refus final,
nat,on,nat,,any,out,Firewall_out,,,https,,,,,original,,srv_web,web_alt,,Publication web
nat,on,nat,,any,out,pub_mail,,,smtp,,,,,original,,srv_mail,,,Mail entrant
nat,on,nat,,g_internes,,internet,out,,any,,,,,Firewall_out,ephemeral_fw,original,,,Sortie internet
CONFIG NETWORK DEFAULTROUTE SET type=ipv4 name=gw_fai
`},
fgt: {
  ifaces: [
    { src: 'wan1', dst: 'out', ip: '203.0.113.2/29', wan: true },
    { src: 'internal', dst: 'in', ip: '10.10.0.1/16', wan: false },
    { src: 'dmz', dst: 'dmz', ip: '172.16.10.1/24', wan: false }
  ],
  text: `#config-version=FGT60F-7.4.4-FW-build2662-240514:opmode=0:vdom=0:user=admin
config system global
    set hostname "FW-DEMO"
end
config system interface
    edit "wan1"
        set ip 203.0.113.2 255.255.255.248
        set role wan
    next
    edit "internal"
        set ip 10.10.0.1 255.255.0.0
        set role lan
    next
    edit "dmz"
        set ip 172.16.10.1 255.255.255.0
        set role dmz
    next
end
config firewall address
    edit "all"
    next
    edit "LAN Users"
        set subnet 10.10.20.0 255.255.255.0
        set comment "Postes utilisateurs"
    next
    edit "LAN Admin"
        set subnet 10.10.30.0 255.255.255.0
    next
    edit "SRV-WEB"
        set subnet 172.16.10.10 255.255.255.255
    next
    edit "Imprimantes"
        set type iprange
        set start-ip 10.10.40.10
        set end-ip 10.10.40.50
    next
    edit "Portail fournisseur"
        set type fqdn
        set fqdn "portail.example.com"
    next
    edit "Pays-FR"
        set type geography
        set country "FR"
    next
end
config firewall addrgrp
    edit "Reseaux internes"
        set member "LAN Users" "LAN Admin"
    next
end
config firewall service custom
    edit "HTTP"
        set tcp-portrange 80
    next
    edit "HTTPS"
        set tcp-portrange 443
    next
    edit "ERP"
        set tcp-portrange 9000-9010 9443
        set udp-portrange 9000
    next
end
config firewall service group
    edit "Web Access"
        set member "HTTP" "HTTPS"
    next
end
config firewall ippool
    edit "pool-admin"
        set startip 203.0.113.5
        set endip 203.0.113.5
    next
end
config firewall vip
    edit "vip-web"
        set extip 203.0.113.3
        set mappedip "172.16.10.10"
        set extintf "wan1"
        set portforward enable
        set extport 443
        set mappedport 8443
    next
end
config vpn ipsec phase1-interface
    edit "agence-lyon"
        set interface "wan1"
        set psksecret ENC ZmljdGlm
    next
end
config firewall policy
    edit 1
        set name "Navigation"
        set srcintf "internal"
        set dstintf "wan1"
        set action accept
        set srcaddr "Reseaux internes"
        set dstaddr "all"
        set schedule "always"
        set service "Web Access" "DNS"
        set utm-status enable
        set av-profile "default"
        set logtraffic all
        set nat enable
    next
    edit 2
        set name "Admin sortie IP dediee"
        set srcintf "internal"
        set dstintf "wan1"
        set action accept
        set srcaddr "LAN Admin"
        set dstaddr "Portail fournisseur"
        set schedule "always"
        set service "HTTPS" "PING"
        set logtraffic all
        set nat enable
        set ippool enable
        set poolname "pool-admin"
    next
    edit 3
        set name "Publication web"
        set srcintf "wan1"
        set dstintf "dmz"
        set action accept
        set srcaddr "all"
        set dstaddr "vip-web"
        set schedule "always"
        set service "TCP_8443"
        set logtraffic all
    next
    edit 4
        set name "ERP"
        set srcintf "internal"
        set dstintf "dmz"
        set action accept
        set srcaddr "Reseaux internes"
        set dstaddr "SRV-WEB"
        set schedule "always"
        set service "ERP"
    next
    edit 5
        set name "Prestataire"
        set srcintf "wan1"
        set dstintf "dmz"
        set action accept
        set srcaddr "Pays-FR"
        set dstaddr "SRV-WEB"
        set schedule "always"
        set service "SSH"
    next
    edit 6
        set name "Refus DMZ"
        set srcintf "dmz"
        set dstintf "internal"
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set logtraffic all
    next
end
config router static
    edit 1
        set gateway 203.0.113.1
        set device "wan1"
    next
    edit 2
        set dst 10.50.0.0 255.255.0.0
        set gateway 10.10.0.254
        set device "internal"
    next
end
`}
};
// Service du port interne de la VIP, ajouté ici pour garder l'exemple lisible.
SAMPLES.fgt.text = SAMPLES.fgt.text.replace('    edit "ERP"\n        set tcp', '    edit "TCP_8443"\n        set tcp-portrange 8443\n    next\n    edit "ERP"\n        set tcp');

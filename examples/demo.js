// Démo : les réponses du programme sont enregistrées, seules les confs d'exemple sont converties.
const AVIS = 'Démo : seule la conf d\'exemple est convertie ici. Pour essayer la vôtre, installer sw1tch sur votre PC.';
const AVIS_R = 'Démo : cette action n\'est pas enregistrée ici. Pour l\'essayer, installer sw1tch sur votre PC.';
// Retouches et comparaisons enregistrées : celles de la liste d'exemple, ensemble ou séparément.
const suite = q => JSON.stringify(q.edits_ops || []);
const retenue = q => (DEMO['/retouches/' + origine] || []).find(x => JSON.stringify(x.ops) === suite(q));
const rejouee = (chemin, q) => {
  if (chemin === '/api/convertir' && q.edits_ops) { const x = retenue(q); return x ? x.res : { erreur: AVIS_R }; }
  if (chemin === '/api/comparer') { const x = !q.meme && !q.a.edits_ops && retenue(q.b); return x ? x.diff : { erreur: AVIS_R }; }
  if (chemin === '/api/pdf') return !q.edits_ops && DEMO[`/api/pdf/${q.kind}/${origine}`] || { erreur: AVIS_R };
};
window.reponseDemo = async (chemin, o) => {
  const q = o && o.body ? JSON.parse(o.body) : {};
  const lb = chemin === '/api/adc' && ['adc', 'adc-nginx', 'adc-apache'].find(x => q.files.length === 1 && DEMO['/api/exemple/' + x].text === q.files[0].text);
  const cle = chemin === '/api/convertir' ? chemin + '/' + origine : chemin === '/api/masquer' ? `${chemin}/${dir}/${!!q.prives}` : chemin === '/api/apm' && q.text !== DEMO['/api/exemple/apm'].text ? '' : chemin === '/api/adc' ? `/api/${lb}/${q.target}` : chemin;
  const r = rejouee(chemin, q); if (r) return { ok: !r.erreur, json: async () => structuredClone(r) };
  const j = Object.hasOwn(DEMO, cle) ? structuredClone(DEMO[cle]) : { erreur: AVIS };
  return { ok: !j.erreur, json: async () => j };
};
const vraiRun = run, vraiDessiner = dessiner;
async function exemple() {
  const s = structuredClone(DEMO['/api/exemple/' + origine]);
  $('keep').checked = false; $('slot').value = 9; for (const k of ['fos', 'mod', 'sns']) $(k).value = '';
  cible = null; setRows(meme ? [] : s.ifaces); clear(); $('in').value = s.text; $('noms').textContent = $('noms').title = 'Exemple';
  $('m-in').value = DEMO['/api/exemple/' + dir].text; mchange(); mdire('');
  return vraiRun();
}
run = async () => {
  const intact = !stale && !cible && $('in').value === DEMO['/api/exemple/' + origine].text && !$('keep').checked && +$('slot').value === 9 && ['fos', 'mod', 'sns'].every(k => !$(k).value.trim());
  if (intact) return vraiRun();
  const ok = await exemple(); msg(AVIS, 'warn'); return ok;
};
// Pas de vraie conf dans une page web : ni collage, ni fichier.
$('in').readOnly = $('m-in').readOnly = $('lb-in').readOnly = $('ad-in').readOnly = true; $('m-ajout').hidden = true;
$('lb-pick').onclick = () => ldire(AVIS, 'warn'); $('ad-pick').onclick = () => adire(AVIS, 'warn');
$('pick').onclick = () => msg(AVIS, 'warn'); $('m-pick').onclick = () => mdire(AVIS, 'warn');
ondrop = e => { e.preventDefault(); document.body.classList.remove('depot'); msg(AVIS, 'warn'); };
choisirFichier = (f, quoi) => { const l = quoi === 'retouches' && DEMO['/retouches/' + origine]; if (l && l.length) chargerOps(new File([JSON.stringify({ sw1tch: 'retouches', version: 1, ops: l[l.length - 1].ops })], 'retouches.json')); else msg(AVIS_R, 'warn'); };
for (const d in V) $('d-' + d).onclick = async () => { if (origine === d) return; ops = []; setDir(d); await exemple(); dessiner(); };
$('sample').onclick = async () => { await exemple(); dessiner(); };
for (const [id, m] of [['v-sns', false], ['v-fgt', true]]) $(id).onclick = async () => { if (meme === m) return; setDest(m); await exemple(); dessiner(); };

// Visite guidée : un écran après l'autre, dans l'ordre d'une conversion.
const TEXTES = {
  source: 'Coller la conf du pare-feu, ou ouvrir ses fichiers. Ici, une conf d\'exemple.',
  interfaces: 'Choisir le port de la cible pour chaque interface, et le côté Internet.',
  synthese: 'Le bilan de la conversion, et ce qu\'il reste à faire avant d\'importer.',
  'a-regler': 'Les règles sans traduction fidèle, à reprendre avant la mise en production.',
  regles: 'Ce que devient chaque règle source. Cliquer sur une ligne pour le détail.',
  objets: 'Les objets de la conf. Dans l\'application, cocher des lignes pour les renommer ensemble.',
  doublons: 'Les objets identiques sous plusieurs noms. « Fusionner » n\'en garde qu\'un, sans changer le trafic.',
  retouches: 'Chaque retouche s\'ajoute à cette liste, avec son effet sur les accès. Ici, « Charger » remplit une liste d\'exemple.',
  tunnels: 'Ce que devient chaque tunnel VPN.',
  verification: 'La conf produite est relue, et des flux d\'essai sont comparés avant et après.',
  points: 'Tout ce qui demande un coup d\'œil, hors des règles.',
  secrets: 'Les secrets ne sont pas recopiés : voici ceux à saisir sur le nouvel équipement.',
  audit: 'Les défauts déjà présents dans la conf de départ : doublons, règles jamais atteintes.',
  comparer: 'Garder une conversion comme référence, retoucher, puis voir ce qui a changé.',
  renommages: 'Les noms changés parce que la cible ne les accepte pas.',
  fichier: 'Les fichiers produits, à relire puis à importer sur un équipement de test.',
  lb: 'Convertir la conf d\'un load balancer, vers F5 LTM ou FortiADC. Ici, une conf d\'exemple.',
  ad: 'Convertir le VPN SSL d\'un FortiGate vers F5 BIG-IP APM. L\'accès reste fermé tant que les étapes ne sont pas faites à la main.',
  masquer: 'Retirer secrets, noms et adresses publiques d\'une conf avant de la partager.',
};
const etapes = () => { const l = sections().flatMap(s => s[2].map(x => x[0])), f = l.find(x => x.startsWith('fichier-')); return Object.keys(TEXTES).map(k => k === 'fichier' ? f : k).filter(k => k && l.includes(k)); };
const vtexte = el('p'), prec = bouton('Précédent', () => pas(-1)), suiv = bouton('Suivant', () => pas(1), 'pri');
vtexte.setAttribute('role', 'status');
function pas(n) { const l = etapes(), i = l.indexOf(vue); aller(l[(i + n + l.length) % l.length]); }
function visite() {
  const l = etapes(), v = vue.startsWith('fichier-') ? l.find(x => x.startsWith('fichier-')) : vue, i = l.indexOf(v), fin = i === l.length - 1;
  vtexte.replaceChildren(el('b', '', `${i + 1}/${l.length}`), TEXTES[v && v.startsWith('fichier-') ? 'fichier' : v] || '');
  prec.disabled = i <= 0; suiv.textContent = fin ? 'Recommencer' : 'Suivant';
}
dessiner = () => { vraiDessiner(); visite(); };
const barre = el('div', 'visite', vtexte, prec, suiv); barre.setAttribute('role', 'group'); barre.setAttribute('aria-label', 'Visite guidée'); $('app').append(barre);

// La démo est dans un cadre : elle ne remplit pas l'historique, et ne prend le focus qu'après un geste.
aller = id => { history.replaceState(null, '', '#' + encodeURIComponent(id)); ouvrir(true); };
addEventListener('click', e => { const a = e.target.closest('a[href^="#"]'); if (a && a.id !== 'saut') { e.preventDefault(); aller(decodeURIComponent(a.hash.slice(1))); } }, true);
const vraiFocus = HTMLElement.prototype.focus; let geste = false;
for (const t of ['pointerdown', 'keydown']) addEventListener(t, () => { geste = true; }, { capture: true, once: true });
HTMLElement.prototype.focus = function (o) { if (geste) vraiFocus.call(this, o); };
lsaisie(DEMO['/api/exemple/adc'].text, 'Exemple'); lconvertir();
$('ad-in').value = DEMO['/api/exemple/apm'].text; $('ad-noms').textContent = 'Exemple'; aconvertir();
exemple().then(() => { modeles = DEMO['/api/modeles']; ouvrir(false); });

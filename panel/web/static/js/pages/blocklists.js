// Firewall-Listen: feeds of the threat history for firewalls – Linux,
// enterprise firewalls, routers and homelab – with a guide per product.
import { el, mount, get, post, put, del, panel, field, toggle, linesInput, toast, errToast, modal, confirmDialog, empty, fmtInt, fmtAgo, fmtUnix, select, copy, can } from '../ui.js';
import { setActions } from '../app.js';

// Products: format, extra query parameters, how to set it up. {URL} is the
// feed URL with the token, {BASE} the panel address, {PATH} the path with
// the token, {TOKEN} the token.
const GUIDES = [
  { group: 'Linux', id: 'nft', name: 'nftables (eigene Tabelle)', format: 'nft', steps: [
    'Sentinel liefert eine vollständige Tabelle inet caddy_sentinel mit Sets und Drop-Regeln für input und forward. nft -f ersetzt sie in einem Schritt.',
    { code: `curl -fsS --max-time 60 '{URL}' -o /etc/caddy-sentinel.nft.new \\
  && nft -c -f /etc/caddy-sentinel.nft.new \\
  && mv /etc/caddy-sentinel.nft.new /etc/caddy-sentinel.nft \\
  && nft -f /etc/caddy-sentinel.nft` },
    'Regelmäßig ausführen, z. B. alle 10 Minuten per Cron (/etc/cron.d/caddy-sentinel):',
    { code: `*/10 * * * * root curl -fsS --max-time 60 '{URL}' -o /etc/caddy-sentinel.nft.new && nft -c -f /etc/caddy-sentinel.nft.new && mv /etc/caddy-sentinel.nft.new /etc/caddy-sentinel.nft && nft -f /etc/caddy-sentinel.nft` },
    'Nach einem Neustart lädt „include \"/etc/caddy-sentinel.nft\"“ am Ende von /etc/nftables.conf die letzte Liste.'] },
  { group: 'Linux', id: 'nftset', name: 'nftables (vorhandene Sets)', format: 'nftset', params: 'table=inet%20filter&set4=caddy_sentinel4&set6=caddy_sentinel6', steps: [
    'Für ein eigenes Regelwerk: Sentinel leert und füllt nur die Sets. Einmalig in deiner Tabelle anlegen und verwenden:',
    { code: `set caddy_sentinel4 { type ipv4_addr; flags interval; auto-merge; }
set caddy_sentinel6 { type ipv6_addr; flags interval; auto-merge; }
# in der input-Kette:
ip saddr @caddy_sentinel4 drop
ip6 saddr @caddy_sentinel6 drop` },
    'Aktualisieren (Cron, alle 10 Minuten):',
    { code: `curl -fsS --max-time 60 '{URL}' | nft -f -` },
    'Tabelle und Set-Namen stehen in den Parametern table, set4 und set6 der URL.'] },
  { group: 'Linux', id: 'ipset', name: 'iptables mit ipset', format: 'ipset', steps: [
    'Die Liste legt die Sets caddy-sentinel4 und caddy-sentinel6 an und tauscht ihren Inhalt atomar aus. Einmal laden, dann die Regeln setzen:',
    { code: `curl -fsS --max-time 60 '{URL}' | ipset restore -exist
iptables  -I INPUT   -m set --match-set caddy-sentinel4 src -j DROP
ip6tables -I INPUT   -m set --match-set caddy-sentinel6 src -j DROP
# Router/Gateway zusätzlich:
iptables  -I FORWARD -m set --match-set caddy-sentinel4 src -j DROP
ip6tables -I FORWARD -m set --match-set caddy-sentinel6 src -j DROP` },
    'Regelmäßig: „curl -fsS … | ipset restore -exist“ per Cron. Die Regeln dauerhaft speichern (netfilter-persistent / iptables-save) und die Sets vor den Regeln laden (ipset-persistent).',
    'Andere Set-Namen: Parameter name= (es werden name4 und name6).'] },
  { group: 'Linux', id: 'ufw', name: 'ufw (Ubuntu)', format: 'ipset', steps: [
    'ufw kennt keine Listen; es nutzt die ipset-Sets. Zuerst die Sets laden (siehe iptables mit ipset):',
    { code: `curl -fsS --max-time 60 '{URL}' | ipset restore -exist` },
    'Dann in /etc/ufw/before.rules (IPv4) bzw. before6.rules (IPv6, Set caddy-sentinel6) direkt nach den Zeilen „*filter“ und den :ufw-…-Ketten einfügen:',
    { code: `-A ufw-before-input -m set --match-set caddy-sentinel4 src -j DROP` },
    { code: `ufw reload` },
    'Die Sets müssen vor ufw geladen sein (z. B. ipset-persistent), sonst startet ufw nicht.'] },
  { group: 'Linux', id: 'firewalld', name: 'firewalld (RHEL, Fedora, SUSE)', format: 'firewalld', steps: [
    'Ein IP-Set je Familie. Herunterladen und einbinden:',
    { code: `curl -fsS --max-time 60 '{URL}' -o /etc/firewalld/ipsets/caddy-sentinel4.xml
curl -fsS --max-time 60 '{URL6}' -o /etc/firewalld/ipsets/caddy-sentinel6.xml
firewall-cmd --reload
firewall-cmd --permanent --zone=drop --add-source=ipset:caddy-sentinel4
firewall-cmd --permanent --zone=drop --add-source=ipset:caddy-sentinel6
firewall-cmd --reload` },
    'Regelmäßig die beiden Dateien neu laden und „firewall-cmd --reload“ ausführen. Die IPv6-Variante ist dieselbe URL mit family=inet6.'] },
  { group: 'Linux', id: 'crowdsec', name: 'CrowdSec', format: 'crowdsec', steps: [
    'Als Entscheidungen importieren (Dauer laut Liste, Standard 24 h); der CrowdSec-Bouncer setzt sie um:',
    { code: `curl -fsS --max-time 60 '{URL}' -o /tmp/caddy-sentinel.json && cscli decisions import -i /tmp/caddy-sentinel.json --format json` },
    'Alternativ die einfache Liste: „/txt“ statt „/crowdsec“ und cscli decisions import -i liste.txt --format values --duration 24h --reason caddy-sentinel.',
    'Regelmäßig ausführen (Cron) – öfter als die Dauer der Entscheidungen.'] },
  { group: 'Enterprise', id: 'paloalto', name: 'Palo Alto Networks (EDL)', format: 'txt', steps: [
    'Objects › External Dynamic Lists › Add: Type „IP List“, Source:',
    { code: '{URL}' },
    'Server-Zertifikat prüfen (Certificate Profile mit der CA des Panels), Repeat: Five Minute oder Hourly. Danach die Liste als Quelle einer Deny-Regel ganz oben verwenden (Zone untrust).',
    'Die Einträge sind Einzeladressen und Netze in CIDR-Schreibweise. Die zulässige Größe einer EDL hängt vom Modell ab – „Höchstzahl“ der Liste entsprechend wählen.'] },
  { group: 'Enterprise', id: 'fortinet', name: 'Fortinet FortiGate', format: 'txt', auth: true, steps: [
    'Security Fabric › External Connectors › Create New › Threat Feeds › IP Address:',
    { code: 'URI: {BASE}/feed/txt\nHTTP basic authentication: an\nBenutzername: beliebig (z. B. fortigate)\nPasswort: {TOKEN}' },
    'Refresh Rate z. B. 5 Minuten. Den Connector als Quelladresse einer Deny-Policy (und für die Verwaltung als Local-In-Policy) verwenden.',
    'Ohne Basic-Auth geht auch die URL mit Token: {URL}'] },
  { group: 'Enterprise', id: 'checkpoint', name: 'Check Point', format: 'txt', steps: [
    'Für Zugriffsregeln (R81.20 und neuer): SmartConsole › New › Network Object › Network Feed, Feed-URL:',
    { code: '{URL}' },
    'Format „Flat List“, Update-Intervall z. B. 10 Minuten; das Objekt als Quelle einer Drop-Regel verwenden.',
    'Für Threat Prevention (Anti-Bot) gibt es den IoC-Feed im Check-Point-CSV-Format: dieselbe URL mit „/checkpoint“ statt „/txt“ als Custom Intelligence Feed (Threat Prevention › Indicators).'] },
  { group: 'Enterprise', id: 'cisco', name: 'Cisco Secure Firewall (FMC/FTD)', format: 'txt', steps: [
    'Objects › Object Management › Security Intelligence › Network Lists and Feeds › Add Network Lists and Feeds: Type „Feed“, Feed URL:',
    { code: '{URL}' },
    'Update Frequency z. B. 30 Minuten. Danach in der Access Control Policy › Security Intelligence die Liste unter „Block List“ eintragen und bereitstellen.'] },
  { group: 'Enterprise', id: 'sophos', name: 'Sophos Firewall', format: 'txt', steps: [
    'Active threat response › Third-party threat feeds › Add: Indicator type „IP address“, External URL:',
    { code: '{URL}' },
    'Action „Block“, Polling interval z. B. 15 Minuten. Die Firewall prüft Verbindungen dann gegen die Liste.'] },
  { group: 'Enterprise', id: 'juniper', name: 'Juniper SRX (Dynamic Address)', format: 'txt', steps: [
    'Dynamic Address aus einem Feed-Server (Beispiel, Syntax je nach Junos-Version):',
    { code: `set security dynamic-address feed-server caddy-sentinel url {BASE}
set security dynamic-address feed-server caddy-sentinel update-interval 300
set security dynamic-address feed-server caddy-sentinel feed-name blocklist path {PATH}
set security dynamic-address address-name caddy-sentinel profile feed-name blocklist` },
    'Die Adresse caddy-sentinel als source-address in einer deny-Policy verwenden.'] },
  { group: 'Router & Homelab', id: 'opnsense', name: 'OPNsense', format: 'txt', steps: [
    'Firewall › Aliases › Add: Type „URL Table (IPs)“, Content:',
    { code: '{URL}' },
    'Refresh Frequency z. B. 0 Tage 1 Stunde. Danach Firewall › Rules › WAN: Block, Source = Alias, ganz oben.'] },
  { group: 'Router & Homelab', id: 'pfsense', name: 'pfSense / pfBlockerNG', format: 'txt', steps: [
    'Firewall › Aliases › URLs › Add: Type „URL Table (IPs)“, URL:',
    { code: '{URL}' },
    'Update frequency 1 Tag oder kürzer, dann eine Block-Regel auf WAN mit dem Alias als Quelle. Mit pfBlockerNG: Firewall › pfBlockerNG › IP › IPv4/IPv6 › Add, Source = URL, Action „Deny Inbound“.'] },
  { group: 'Router & Homelab', id: 'mikrotik', name: 'MikroTik RouterOS', format: 'mikrotik', steps: [
    'Skript und Zeitplan anlegen (Terminal):',
    { code: `/system script add name=caddy-sentinel source={ /tool fetch url="{URL}" dst-path=caddy-sentinel.rsc; :delay 3s; /import file-name=caddy-sentinel.rsc }
/system scheduler add name=caddy-sentinel interval=15m on-event=caddy-sentinel
/ip firewall raw add chain=prerouting src-address-list=caddy-sentinel action=drop comment="Caddy Sentinel"
/ipv6 firewall raw add chain=prerouting src-address-list=caddy-sentinel action=drop comment="Caddy Sentinel"` },
    'Große Listen importiert RouterOS langsam – auf kleinen Geräten „Höchstzahl“ auf etwa 10.000 begrenzen. Der Name der Address-List steht im Parameter name= der URL.'] },
  { group: 'Router & Homelab', id: 'windows', name: 'Windows-Firewall', format: 'windows', steps: [
    'Das PowerShell-Skript legt Blockierregeln der Gruppe „Caddy Sentinel“ an (je 1000 Adressen) und ersetzt sie beim nächsten Lauf. Als geplante Aufgabe (als Administrator):',
    { code: `New-Item -ItemType Directory -Force C:\\ProgramData\\CaddySentinel | Out-Null
$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -Command \`"Invoke-WebRequest -UseBasicParsing '{URL}' -OutFile C:\\ProgramData\\CaddySentinel\\blocklist.ps1; & C:\\ProgramData\\CaddySentinel\\blocklist.ps1\`""
$t = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 30)
Register-ScheduledTask -TaskName 'Caddy Sentinel Sperrliste' -Action $a -Trigger $t -User 'SYSTEM' -RunLevel Highest` },
    'Das Skript enthält nur die Adressen und feste Befehle; es kommt vom Panel – die URL deshalb nur über HTTPS mit gültigem Zertifikat abrufen.'] },
  { group: 'Server & Proxys', id: 'nginx', name: 'nginx', format: 'nginx', steps: [
    'deny-Zeilen einbinden (im http- oder server-Block):',
    { code: 'include /etc/nginx/caddy-sentinel-deny.conf;' },
    'Aktualisieren (Cron):',
    { code: `curl -fsS --max-time 60 '{URL}' -o /etc/nginx/caddy-sentinel-deny.conf.new && mv /etc/nginx/caddy-sentinel-deny.conf.new /etc/nginx/caddy-sentinel-deny.conf && nginx -t && systemctl reload nginx` }] },
  { group: 'Server & Proxys', id: 'haproxy', name: 'HAProxy', format: 'cidr', steps: [
    'Im frontend:',
    { code: `acl caddy_sentinel src -f /etc/haproxy/caddy-sentinel.lst
http-request deny if caddy_sentinel` },
    'Aktualisieren: Datei per curl holen, dann „systemctl reload haproxy“ (oder per Runtime-API „clear acl“/„add acl“).'] },
  { group: 'Server & Proxys', id: 'pf', name: 'pf (OpenBSD, FreeBSD)', format: 'txt', steps: [
    'In /etc/pf.conf:',
    { code: `table <caddy_sentinel> persist file "/etc/pf.caddy-sentinel"
block in quick from <caddy_sentinel>` },
    'Aktualisieren (Cron):',
    { code: `ftp -o /etc/pf.caddy-sentinel '{URL}' && pfctl -t caddy_sentinel -T replace -f /etc/pf.caddy-sentinel` }] },
  { group: 'Sonstige', id: 'sentinel', name: 'Andere Caddy-Sentinel-Installation', format: 'txt', steps: [
    'In der anderen Installation: Threat-Feeds › Eigene Liste anlegen, Download-URL:',
    { code: '{URL}' },
    'und in deren Policies festlegen, was mit Treffern passiert (blockieren, Challenge, markieren).'] },
  { group: 'Sonstige', id: 'generic', name: 'Eigene Skripte (txt, CSV, JSON)', format: 'json', steps: [
    'Alle Formate stehen unter derselben Adresse bereit – nur die Endung wechselt: /txt, /cidr, /csv, /json, /crowdsec, /nft, /nftset, /ipset, /firewalld, /mikrotik, /windows, /checkpoint, /nginx.',
    { code: '{URL}' },
    'Filter lassen sich per Parameter nur verschärfen: min_score (höher), days (weniger), max (weniger), v4=0, v6=0. Der Token geht auch als Bearer-Token oder Basic-Auth-Passwort an {BASE}/feed/<format>.'] },
];

function feedURL(base, token, format, params) {
  return `${base}/feed/${token || '<TOKEN>'}/${format}${params ? '?' + params : ''}`;
}

function guideView(list, base, token, preset) {
  let g = GUIDES.find(x => x.id === preset) || GUIDES[0];
  const tokIn = el('input.mono', { value: token || '', placeholder: 'Token einfügen (sbl_…) – wird nur hier im Browser verwendet', style: { width: '100%' }, oninput: () => draw() });
  const out = el('div');
  const groups = [...new Set(GUIDES.map(x => x.group))];
  const picker = el('select', { onchange: (e) => { g = GUIDES.find(x => x.id === e.target.value); draw(); } },
    groups.map(gr => el('optgroup', { label: gr }, GUIDES.filter(x => x.group === gr).map(x => el('option', { value: x.id, selected: x.id === g.id }, x.name)))));
  function draw() {
    const t = tokIn.value.trim() || '<TOKEN>';
    const url = feedURL(base, t, g.format, g.params);
    const url6 = feedURL(base, t, g.format, 'family=inet6');
    const fill = (s) => s.replaceAll('{URL6}', url6).replaceAll('{URL}', url).replaceAll('{BASE}', base).replaceAll('{PATH}', `/feed/${t}/${g.format}`).replaceAll('{TOKEN}', t);
    mount(out,
      el('div.stack', null, g.steps.map(s => typeof s === 'string' ? el('p', { style: { margin: '4px 0' } }, fill(s)) : el('div', null,
        el('pre.mono', { style: { whiteSpace: 'pre-wrap', wordBreak: 'break-all', userSelect: 'all', margin: '4px 0' } }, fill(s.code)),
        el('button.btn.sm', { onclick: () => copy(fill(s.code)) }, 'Kopieren')))),
      t === '<TOKEN>' ? el('small.muted', null, 'Der Token wird nur beim Anlegen oder Erneuern angezeigt. Fehlt er, „Token erneuern“ – die Firewall braucht dann die neue URL.') : null);
  }
  draw();
  return el('div.stack', null,
    el('div.fields', null, field('Firewall / System', picker), field('Liste', el('b', null, list.name))),
    !token ? field('Token', tokIn) : null,
    out);
}

export function showGuide(list, base, token, preset) {
  modal('Einrichten: ' + list.name, guideView(list, base, token, preset), { wide: true, actions: [{ label: 'Schließen', kind: 'primary' }] });
}

export async function render(root, _p, scope) {
  const d = await get('/blocklists', scope.signal);
  const base = (d.panel_url || location.origin).replace(/\/$/, '');
  const reload = () => render(root, _p, scope);
  const summary = (c) => [
    `Score ≥ ${fmtInt(c.min_score)}`, `gesehen in ${c.days} Tagen`, c.include_bans ? 'mit Sperren' : 'ohne Sperren',
    c.ipv4 && c.ipv6 ? 'IPv4 + IPv6' : c.ipv4 ? 'nur IPv4' : 'nur IPv6', c.ipv6 ? `IPv6 als /${c.v6_prefix}` : null,
    `höchstens ${fmtInt(c.max)}`, c.include_research ? 'mit Forschungsscannern' : null, c.include_private ? 'mit privaten Bereichen' : null,
    (c.insts || []).length ? 'nur Instanzen: ' + c.insts.join(', ') : null, (c.allow_from || []).length ? 'Abruf nur von ' + c.allow_from.join(', ') : 'Abruf von überall',
  ].filter(Boolean).join(' · ');

  const edit = (bl) => {
    const v = { name: bl?.name || '', cfg: { ...(bl ? bl.cfg : d.defaults) } };
    v.cfg.insts = [...(v.cfg.insts || [])];
    v.cfg.allow_from = [...(v.cfg.allow_from || [])];
    const c = v.cfg;
    const num = (k, attrs) => el('input', { type: 'number', value: c[k], ...attrs, oninput: (e) => { c[k] = +e.target.value; } });
    modal(bl ? 'Liste bearbeiten' : 'Firewall-Liste anlegen', el('div.stack', null,
      el('div.fields', null,
        field('Name', el('input', { value: v.name, placeholder: 'z. B. Perimeter-Firewall, MikroTik Büro', oninput: (e) => { v.name = e.target.value; } })),
        field('Mindest-Score', num('min_score', { min: 0 }), 'Höchster Score, den eine Adresse innerhalb des Zeitraums erreicht hat (Sperre ab 100). Nur Belege außerhalb des IDS-Probebetriebs zählen.'),
        field('Zeitraum der Belege (Tage)', num('days', { min: 1, max: 3650 }), 'Score bzw. Sperre muss in diesem Zeitraum liegen – eine alte Spitze mit harmlosem neuem Besuch reicht nicht. Kurze Zeiträume vermeiden Fehlsperren.'),
        field('Höchstzahl', num('max', { min: 1, max: 500000 }), 'Die höchsten Scores zuerst. Grenzen der Firewall beachten (z. B. MikroTik ~10.000).'),
        field('IPv6-Präfix', num('v6_prefix', { min: 32, max: 128 }), '/64 fasst die Adressen eines Anschlusses zusammen.'),
        field('CrowdSec-Dauer', el('input', { value: c.duration, placeholder: '24h', oninput: (e) => { c.duration = e.target.value.trim(); } }))),
      toggle(c.include_bans, (x) => { c.include_bans = x; }, 'Aktuell gesperrte Adressen aufnehmen (auch manuelle Sperren) und Sperren im Zeitraum mitzählen'),
      toggle(c.hold_unchecked, (x) => { c.hold_unchecked = x; }, 'Neue Adressen erst nach der Prüfung auf Forschungsscanner aufnehmen (wenige Minuten; Angreifer mit Exploit/Honeypot sofort)'),
      toggle(c.ipv4, (x) => { c.ipv4 = x; }, 'IPv4'),
      toggle(c.ipv6, (x) => { c.ipv6 = x; }, 'IPv6'),
      toggle(c.include_research, (x) => { c.include_research = x; }, 'Forschungsscanner aufnehmen (Censys, Shodan …) – sonst nur, wenn sie angegriffen haben'),
      toggle(c.include_private, (x) => { c.include_private = x; }, 'Private und reservierte Bereiche aufnehmen (nur für interne Firewalls)'),
      el('div.fields', null,
        el('div.field.wide', null, el('span', null, 'Belege dieser Caddy-Instanzen'), linesInput(c.insts, (x) => { c.insts = x; }, { rows: 2, placeholder: 'Instanz-ID, eine pro Zeile' }),
          el('small', null, 'Leer: Belege der Panel-eigenen Instanz und solche, die mehrere Instanzen bestätigen. Was nur eine entfernte Instanz meldet (und auf sie begrenzte Sperren), kommt nur auf Listen, die diese Instanz hier nennen.')),
        el('div.field.wide', null, el('span', null, 'Abruf nur von (leer = von überall mit Token)'), linesInput(c.allow_from, (x) => { c.allow_from = x; }, { rows: 2, placeholder: '192.0.2.10\n10.0.0.0/8' }),
          el('small', null, 'Adressen der Firewalls, die die Liste holen. Empfohlen, wenn das Panel aus anderen Netzen erreichbar ist.')))), {
      wide: true,
      actions: [{ label: 'Abbrechen' }, {
        label: bl ? 'Speichern' : 'Anlegen', kind: 'primary', onClick: async () => {
          if (bl) { await put('/blocklists/' + bl.id, v); toast('Gespeichert', 'ok'); reload(); return; }
          const r = await post('/blocklists', v);
          reload();
          tokenDialog({ id: r.id, name: v.name }, r.token);
        },
      }],
    });
  };
  const tokenDialog = (bl, token) => modal('Token für „' + bl.name + '“', el('div.stack', null,
    el('p', null, 'Der Token wird nur jetzt angezeigt; Sentinel speichert nur eine Prüfsumme. Wer ihn kennt, kann die Liste abrufen (mehr nicht).'),
    el('pre.mono', { style: { userSelect: 'all', wordBreak: 'break-all', whiteSpace: 'pre-wrap' } }, token),
    guideView(bl, base, token)), { wide: true, actions: [{ label: 'Token kopieren', onClick: () => { copy(token); return false; } }, { label: 'Fertig', kind: 'primary' }] });
  const SKIPPED = { protected: 'geschützt (nie sperren, vertrauenswürdig, Instanzen, Geräte, Resolver)', reserved: 'privat/reserviert', broad: 'zu große Netze', research: 'Forschungsscanner', unchecked: 'noch nicht geprüft', instance: 'andere Instanz', family: 'Adressfamilie', max: 'über der Höchstzahl' };
  const preview = async (bl) => {
    const p = await get(`/blocklists/${bl.id}/preview`);
    modal('Vorschau: ' + bl.name, el('div.stack', null,
      el('p', null, el('b', null, fmtInt(p.total)), ' Einträge · ', fmtInt(p.counts.v4 || 0), ' IPv4 · ', fmtInt(p.counts.v6 || 0), ' IPv6 · ',
        fmtInt(p.counts.manual || 0), ' immer sperren · ', fmtInt(p.counts.ban || 0), ' aus Sperren · ', fmtInt(p.counts.score || 0), ' nach Score'),
      p.top?.length ? el('div.table-wrap', null, el('table', null,
        el('thead', null, el('tr', null, el('th', null, 'Eintrag'), el('th.num', null, 'Score'), el('th', null, 'Grund'), el('th', null, 'Land'), el('th', null, 'Zuletzt'))),
        el('tbody', null, p.top.map(x => el('tr', null, el('td.mono', null, el('a', { href: '#/ip/' + encodeURIComponent(x.net.split('/')[0]) }, x.net)), el('td.num', null, fmtInt(x.score)),
          el('td', null, { manual: 'immer sperren', ban: 'Sperre', score: 'Score' }[x.reason]), el('td', null, x.cc || ''), el('td.nowrap', null, x.last ? fmtAgo(x.last * 1000) : '–')))))) : empty('Die Liste ist leer'),
      el('small.muted', null, 'Die 50 Einträge mit dem höchsten Score.'),
      Object.keys(p.stats?.skipped || {}).length ? el('p', null, el('small.muted', null, 'Ausgelassen: ', Object.entries(p.stats.skipped).map(([k, n]) => `${fmtInt(n)} ${SKIPPED[k] || k}`).join(' · '))) : null), { wide: true, actions: [{ label: 'Schließen', kind: 'primary' }] });
  };

  setActions(el('button.btn.primary', { onclick: () => edit() }, 'Liste anlegen'));
  mount(root,
    el('p.muted', null, 'Sentinel stellt seine Angreifer als Sperrlisten bereit, die Firewalls selbst abholen – so sperrt die Firewall eine Adresse für alle Dienste (SSH, Mail, VPN), nicht nur für die Websites. Jede Liste hat eigene Filter und einen eigenen Token. Abruf: ', el('span.mono', null, base + '/feed/<token>/<format>'), '.'),
    !d.panel_url ? el('div.callout', null, 'Die Adressen verwenden die Adresse, unter der du das Panel gerade öffnest. Unter Einstellungen › Benachrichtigungen › Panel-URL lässt sich die Adresse festlegen, unter der die Firewalls das Panel erreichen.') : null,
    panel('Listen', d.lists.length ? el('div.table-wrap', null, el('table', null,
      el('thead', null, el('tr', null, el('th', null, 'Liste'), el('th', null, 'Token'), el('th', null, 'Zuletzt abgerufen'), el('th.num', null, 'Abrufe'), el('th'))),
      el('tbody', null, d.lists.map(bl => el('tr', null,
        el('td', null, el('b', null, bl.name), el('div', null, el('small.muted', null, summary(bl.cfg)))),
        el('td.mono', null, bl.token_hint + '…'),
        el('td.nowrap', null, bl.last_fetch ? [fmtAgo(bl.last_fetch * 1000), el('div', null, el('small.muted', null, `${bl.last_ip} · ${bl.last_format}`))] : el('span.muted', null, 'noch nie')),
        el('td.num', null, fmtInt(bl.fetches)),
        el('td.right.nowrap', null,
          el('button.btn.sm.primary', { onclick: () => showGuide(bl, base, '') }, 'Einrichten'), ' ',
          el('button.btn.sm', { onclick: () => preview(bl).catch(errToast) }, 'Vorschau'), ' ',
          el('button.btn.sm', { onclick: () => edit(bl) }, 'Bearbeiten'), ' ',
          el('button.btn.sm', { onclick: async () => { if (!await confirmDialog('Token erneuern', 'Der bisherige Token gilt sofort nicht mehr – Firewalls, die ihn nutzen, brauchen die neue URL.', 'Erneuern', 'primary')) return; try { const r = await post(`/blocklists/${bl.id}/token`); tokenDialog(bl, r.token); reload(); } catch (e) { errToast(e); } } }, 'Token'), ' ',
          el('button.btn.sm.danger', { onclick: async () => { if (!await confirmDialog('Liste löschen', `„${bl.name}“ löschen? Firewalls erhalten danach 404.`, 'Löschen')) return; try { await del('/blocklists/' + bl.id); reload(); } catch (e) { errToast(e); } } }, 'Löschen'))))))) :
      empty('Noch keine Liste', 'Lege eine Liste an und richte deine Firewall mit der Anleitung ein.', el('button.btn.primary', { onclick: () => edit() }, 'Liste anlegen'))),
    panel('Unterstützte Systeme', el('div.stack', null,
      [...new Set(GUIDES.map(g => g.group))].map(gr => el('div', null, el('b', null, gr + ': '), GUIDES.filter(g => g.group === gr).map(g => g.name).join(' · '))),
      el('small.muted', null, 'Formate: ', d.formats.map(f => f.id).join(', '), '. Nie auf einer Liste: öffentliche DNS-Resolver, „Nie sperren“, vertrauenswürdige Netze, Caddy-Instanzen, freigegebene Geräte, Adressen mit „nie sperren“ und – wenn nicht ausdrücklich gewünscht – private Bereiche und Forschungsscanner.'))));
}

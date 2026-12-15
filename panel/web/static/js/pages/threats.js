// Angreifer: threat history, "new this week", heat map, campaigns and the
// settings of the history (research scanners, attack rules, DNS lookups).
import { el, mount, get, put, post, panel, field, toggle, select, linesInput, toast, errToast, modal, confirmDialog, empty, tabs, fmtInt, fmtAgo, fmtUnix, fmtDateTime, countryLabel, flag, ipLink, can, debounce } from '../ui.js';
import { seg, kpi } from '../widgets.js';
import { setActions } from '../app.js';

const CAT = { exploit: ['bad', 'Exploit'], attack: ['bad', 'Angriff'], probe: ['warn', 'Suche'], scanner: ['info', 'Scanner'] };
export const catBadge = (c) => { const [k, l] = CAT[c] || ['', c]; return el('span.badge.' + k, null, l); };
const MANUAL = { block: ['bad', 'immer sperren'], allow: ['ok', 'nie sperren'] };
const KIND = { attack: 'Angriff', paths: 'Pfadmuster', ua: 'User-Agent', net: 'Netzblock', asn: 'Netzbetreiber (AS)' };
const SKIP = { protected: 'geschützt', invalid: 'ungültig', too_large: 'zu großes Netz', own: 'eigene Adresse', resolver: 'öffentlicher DNS-Resolver' };
const DAYS = [[7, '7 Tage'], [30, '30 Tage'], [90, '90 Tage'], [365, '1 Jahr']];
const WEEKDAYS = ['Mo', 'Di', 'Mi', 'Do', 'Fr', 'Sa', 'So'];

export function ruleChips(rules, max = 4) {
  const rs = rules || [];
  return [rs.slice(0, max).map(r => el('span.chip', { style: { cursor: 'default', marginRight: '4px' }, title: r.desc }, catBadge(r.cat), ' ', r.cve || r.type)),
    rs.length > max ? el('small.muted', null, ` +${rs.length - max}`) : null];
}

export function threatTags(t) {
  return [
    t.research ? el('span.badge.info', { title: t.research_kind === 'heuristic' ? 'Vermutlich Forschungsscanner – nur am Namen des Netzbetreibers erkannt, nicht bestätigt' : 'Forschungsscanner, per Reverse-DNS mit Gegenprobe bestätigt' + (t.rdns ? ': ' + t.rdns : '') }, (t.research_kind === 'heuristic' ? 'Scanner? ' : 'Scanner: ') + t.research) : null,
    t.banned ? el('span.badge.bad', null, 'gesperrt') : null,
    MANUAL[t.manual] ? el('span.badge.' + MANUAL[t.manual][0], { title: t.note || '' }, MANUAL[t.manual][1]) : null,
  ].filter(Boolean).flatMap((b, i) => i ? [' ', b] : [b]);
}

// manual switch for the firewall lists
export async function manualDialog(ip, cur, onDone) {
  const v = { manual: cur?.manual || '', note: cur?.note || '' };
  modal('Firewall-Listen: ' + ip, el('div.stack', null,
    el('p.muted', { style: { margin: 0 } }, 'Steuert, ob die Adresse auf den Firewall-Sperrlisten steht – unabhängig von ihrem Score. „Nie sperren“ gilt nur für die Listen; für Caddy selbst gibt es „Nie sperren“ unter Einstellungen › IDS oder befristete Freigaben.'),
    seg([['', 'automatisch'], ['block', 'immer sperren', 'bad'], ['allow', 'nie sperren', 'ok']], v.manual, (x) => { v.manual = x; }),
    field('Notiz', el('input', { value: v.note, placeholder: 'z. B. Partner, Ticket 4711', oninput: (e) => { v.note = e.target.value; } }))), {
    actions: [{ label: 'Abbrechen' }, { label: 'Speichern', kind: 'primary', onClick: async () => { await put(`/threats/ip/${encodeURIComponent(ip)}/manual`, v); toast('Gespeichert', 'ok'); onDone && onDone(); } }],
  });
}

export async function render(root, _p, scope, q) {
  let tab = q?.get('tab') || 'overview';
  const body = el('div');
  const draw = () => {
    setActions(null);
    mount(body, el('div.spinner'));
    ({ overview, list, campaigns, settings })[tab](body, scope).catch(e => mount(body, el('div.callout.bad', null, e.message)));
  };
  mount(root, tabs([['overview', 'Lage & Neu'], ['list', 'Angreifer'], ['campaigns', 'Kampagnen'], ['settings', 'Einstellungen']], tab, (t) => { tab = t; history.replaceState(null, '', '#/threats?tab=' + t); draw(); }), body);
  draw();
}

// ---------------------------------------------------------------- overview

async function overview(body, scope) {
  const d = await get('/threats/overview?days=7', scope.signal);
  const byKind = {};
  for (const k of d.new_keys || []) (byKind[k.kind] = byKind[k.kind] || []).push(k);
  const keyList = (kind, label, render) => (byKind[kind] || []).length ? el('div', null, el('h4', null, label, ' ', el('span.badge', null, byKind[kind].length)),
    el('div.chips', null, byKind[kind].slice(0, 30).map(render))) : null;
  const trackingNote = d.tracking_since && Date.now() / 1000 - d.tracking_since < 8 * 86400
    ? el('div.callout', null, 'Die Erstsichtungen werden seit ', fmtUnix(d.tracking_since), ' aufgezeichnet – bis dahin erscheint alles als „neu“.') : null;
  mount(body,
    el('p.muted', null, 'Was Sentinel in den letzten sieben Tagen zum ersten Mal gesehen hat, und wann angegriffen wird. Grundlage ist die Angreifer-Historie: jede Adresse ab dem Mindest-Score (Einstellungen), jede Sperre, jeder Honeypot- oder Exploit-Treffer.'),
    trackingNote,
    el('div.kpis', null,
      kpi('Aktive Angreifer (7 Tage)', fmtInt(d.active)),
      kpi('Davon neu', fmtInt(d.new_ips), { sub: 'Vorwoche: ' + fmtInt(d.prev_new_ips), kind: d.new_ips > d.prev_new_ips * 1.5 && d.new_ips > 20 ? 'warn' : '' }),
      kpi('Neue Angriffsarten', fmtInt((byKind.attack || []).length)),
      kpi('Neue Länder', fmtInt((byKind.country || []).length)),
      kpi('Neue Netzbetreiber', fmtInt((byKind.asn || []).length))),
    el('div.grid.g2', null,
      panel('Neu diese Woche', (d.new_keys || []).length ? el('div.stack', null,
        keyList('attack', 'Angriffsarten', k => el('span.chip', { style: { cursor: 'default' }, title: k.detail || '' }, k.label, el('small.muted', null, ' · ' + fmtInt(k.count)))),
        keyList('country', 'Länder', k => el('a.chip', { href: '#/threats?tab=list&q=' + encodeURIComponent(k.key) }, flag(k.key), ' ', countryLabel(k.key), el('small.muted', null, ' · ' + fmtInt(k.count)))),
        keyList('asn', 'Netzbetreiber', k => el('span.chip', { style: { cursor: 'default' } }, 'AS' + k.label, el('small.muted', null, ' · ' + fmtInt(k.count)))),
        keyList('paths', 'Neue Pfadmuster (Scan-Skripte)', k => el('a.chip', { href: '#/threats?tab=campaigns' }, k.key, el('small.muted', null, ' · ' + fmtInt(k.count) + ' IP')))) :
        empty('Nichts Neues', 'Keine erstmals gesehenen Angriffsarten, Länder oder Netze.')),
      panel('Neue Angreifer mit dem höchsten Score', (d.top_new || []).length ? threatTable(d.top_new, { compact: true }) : empty('Keine neuen Angreifer'))),
    panel('Wann angegriffen wird', heatmap(d.heatmap), el('small.muted', null, `Blockierte Anfragen je Wochentag und Stunde, letzte ${d.heatmap.days} Tage (${d.heatmap.tz})`)));
}

function heatmap(h) {
  if (!h || !h.max) return empty('Noch keine blockierten Anfragen');
  const cell = (d, hr, v) => {
    const pct = v ? Math.max(8, Math.round(100 * Math.sqrt(v / h.max))) : 0;
    return el('div.hm-cell', { style: { background: v ? `color-mix(in srgb, var(--c-blocked) ${pct}%, var(--surface-2))` : 'var(--surface-2)' }, title: `${WEEKDAYS[d]} ${String(hr).padStart(2, '0')}:00–${String(hr).padStart(2, '0')}:59: ${fmtInt(v)} blockiert` });
  };
  return el('div.hm', { role: 'img', 'aria-label': 'Heatmap blockierter Anfragen nach Wochentag und Stunde' },
    el('div.hm-row', null, el('div.hm-label'), Array.from({ length: 24 }, (_, i) => el('div.hm-hour', null, i % 3 === 0 ? String(i) : ''))),
    h.grid.map((row, d) => el('div.hm-row', null, el('div.hm-label', null, WEEKDAYS[d]), row.map((v, hr) => cell(d, hr, v)))),
    el('div.hm-legend', null, el('small.muted', null, 'wenig'), el('div.hm-scale'), el('small.muted', null, 'viel (max. ' + fmtInt(h.max) + ' je Stunde)')));
}

// ---------------------------------------------------------------- list

function threatTable(ts, { compact = false, onChange } = {}) {
  return el('div.table-wrap', null, el('table', null,
    el('thead', null, el('tr', null, el('th', null, 'Adresse'), el('th', null, 'Herkunft'), el('th.num', null, 'Score (max.)'), !compact ? el('th.num', null, 'Anfragen') : null,
      el('th', null, 'Angriffe'), el('th', null, compact ? 'Erstmals' : 'Zuletzt'), !compact && can('firewall') ? el('th') : null)),
    el('tbody', null, ts.map(t => el('tr', null,
      el('td', null, ipLink(t.ip), ' ', threatTags(t), t.rdns && !t.research ? el('div', null, el('small.muted.mono', null, t.rdns)) : null),
      el('td', null, t.cc ? [flag(t.cc), ' ', t.cc] : '', t.asn ? el('div', null, el('small.muted', null, `AS${t.asn} ${t.aso || ''}`)) : null),
      el('td.num', null, fmtInt(t.peak)),
      !compact ? el('td.num', null, fmtInt(t.requests)) : null,
      el('td', null, (t.rules || []).length ? ruleChips(t.rules, compact ? 2 : 3) : el('small.muted', null, Object.keys(t.signals || {}).slice(0, 3).join(', '))),
      el('td.nowrap', { title: fmtDateTime((compact ? t.first_seen : t.last_seen) * 1000) }, fmtAgo((compact ? t.first_seen : t.last_seen) * 1000)),
      !compact && can('firewall') ? el('td.right', null, el('button.btn.sm', { onclick: () => manualDialog(t.ip, t, onChange) }, 'Firewall …')) : null)))));
}

async function list(body, scope) {
  const qp = new URLSearchParams(location.hash.split('?')[1] || '');
  const f = { days: 30, sort: 'last', q: qp.get('q') || '', manual: ['block', 'allow'].includes(qp.get('manual')) ? qp.get('manual') : '', min_score: 0, offset: 0 };
  const out = el('div');
  const load = async (more) => {
    if (!more) f.offset = 0;
    const d = await get(`/threats?days=${f.days}&sort=${f.sort}&q=${encodeURIComponent(f.q)}&manual=${f.manual}&min_score=${f.min_score}&limit=100&offset=${f.offset}`, scope.signal);
    const rows = more ? [...out._rows, ...d.threats] : d.threats;
    out._rows = rows;
    mount(out, rows.length ? [threatTable(rows, { onChange: () => load() }),
      el('div.row', { style: { marginTop: '8px' } }, el('small.muted', null, `${fmtInt(rows.length)} von ${fmtInt(d.total)}`),
        rows.length < d.total ? el('button.btn.sm', { onclick: () => { f.offset = rows.length; load(true).catch(errToast); } }, 'Weitere laden') : null,
        f.manual && can('firewall') ? el('button.btn.sm', { style: { marginLeft: 'auto' }, onclick: () => clearShown(rows) }, `Bei allen ${fmtInt(rows.length)} angezeigten auf „automatisch“`) : null)]
      : empty('Keine Einträge', f.q ? 'Kein Treffer für die Suche.' : 'Die Historie füllt sich, sobald das IDS verdächtige Adressen sieht.'));
  };
  const reload = debounce(() => load().catch(errToast), 300);
  const clearShown = async (rows) => {
    const what = f.manual === 'block' ? '„immer sperren“' : '„nie sperren“';
    if (!await confirmDialog('Markierung zurücknehmen', `${fmtInt(rows.length)} angezeigte Adressen verlieren ${what} und gehen zurück auf „automatisch“ – auf den Firewall-Listen stehen sie dann nur noch, wenn ihr Score es verlangt.`, 'Zurücknehmen', 'primary')) return;
    try {
      const r = await post('/threats/manual/clear', { ips: rows.map(t => t.ip) });
      toast(`${fmtInt(r.count)} Adressen auf „automatisch“ gesetzt`, 'ok');
      load().catch(errToast);
    } catch (e) { errToast(e); }
  };
  mount(body,
    el('p.muted', null, 'Jede Adresse, die das IDS verdächtig fand – mit dem höchsten Score, den sie erreicht hat, und den erkannten Angriffen. Die Historie bleibt nach Ablauf von Sperren erhalten und speist die Firewall-Listen und Kampagnen.'),
    el('div.row.filters', { style: { gap: '8px', flexWrap: 'wrap', marginBottom: '10px' } },
      el('input', { type: 'search', placeholder: 'IP, Netzbetreiber, Land, Regel, rDNS …', value: f.q, style: { minWidth: '260px' }, oninput: (e) => { f.q = e.target.value; reload(); } }),
      select(DAYS.map(([v, l]) => [String(v), 'gesehen in ' + l]), String(f.days), (v) => { f.days = +v; reload(); }),
      select([['last', 'zuletzt gesehen'], ['first', 'erstmals gesehen'], ['peak', 'höchster Score'], ['requests', 'meiste Anfragen']], f.sort, (v) => { f.sort = v; reload(); }),
      select([['', 'alle'], ['block', 'immer sperren'], ['allow', 'nie sperren']], f.manual, (v) => { f.manual = v; reload(); }),
      select([['0', 'jeder Score'], ['50', 'Score ≥ 50'], ['100', 'Score ≥ 100'], ['300', 'Score ≥ 300']], '0', (v) => { f.min_score = +v; reload(); })),
    out);
  await load();
}

// ---------------------------------------------------------------- campaigns

async function campaigns(body, scope) {
  const f = { kind: 'all', days: 30 };
  const out = el('div');
  const banDur = [[3600, '1 Stunde'], [86400, '24 Stunden'], [7 * 86400, '7 Tage'], [30 * 86400, '30 Tage'], [0, 'dauerhaft']];
  const act = async (c, action) => {
    let seconds = 86400;
    if (action !== 'firewall' && action !== 'unfirewall') {
      const sel = { v: 86400 };
      const ok = await new Promise(res => modal(action === 'ban_net' ? 'Netz ' + c.key + ' sperren' : `${c.ips} Adressen sperren`, el('div.stack', null,
        el('p', null, action === 'ban_net' ? 'Sperrt das ganze Netz in Caddy (auch Adressen, die noch nicht aufgefallen sind).' : 'Sperrt alle Adressen dieser Gruppe in Caddy. Geschützte Adressen (nie sperren, vertrauenswürdig) bleiben ausgenommen.'),
        field('Dauer', select(banDur.map(([v, l]) => [String(v), l]), '86400', (v) => { sel.v = +v; }))), {
        actions: [{ label: 'Abbrechen', onClick: () => res(false) }, { label: 'Sperren', kind: 'danger', onClick: () => res(true) }], onClose: () => res(false),
      }));
      if (!ok) return;
      seconds = sel.v;
    } else if (action === 'firewall' && !await confirmDialog('Auf die Firewall-Listen', [
      `${fmtInt(c.ips)} Adressen werden als „immer sperren“ markiert und stehen damit auf allen Firewall-Listen. `,
      'Zurücknehmen: hier auf der Karte mit „Von Firewall-Listen nehmen“, oder einzeln bzw. gesammelt im Reiter ',
      el('a', { href: '#/threats?tab=list&manual=block' }, '„Angreifer“ mit Filter „immer sperren“'), '.'], 'Übernehmen', 'primary')) return;
    else if (action === 'unfirewall' && !await confirmDialog('Von den Firewall-Listen nehmen', `${fmtInt(c.firewall)} Adressen, die diese Gruppe auf „immer sperren“ gesetzt hat, gehen zurück auf „automatisch“ – sie stehen nur noch auf den Listen, wenn ihr Score es verlangt. Von Hand markierte Adressen bleiben unverändert.`, 'Zurücknehmen', 'primary')) return;
    try {
      const r = await post('/threats/campaigns/act', { kind: c.kind, key: c.key, days: f.days, action, seconds, hash: c.hash });
      const sk = Object.entries(r.skipped || {}).map(([k, n]) => `${n} ${SKIP[k] || k}`).join(', ');
      toast(action === 'unfirewall' ? `${fmtInt(r.count)} Adressen von den Firewall-Listen genommen` : `${fmtInt(r.count)} Adressen übernommen` + (sk ? ` – übersprungen: ${sk}` : ''), sk ? 'warn' : 'ok');
      load();
    } catch (e) { errToast(e); }
  };
  const card = (c) => el('section.panel', { style: { marginBottom: '10px' } }, el('div.panel-body', null,
    el('div.row', { style: { justifyContent: 'space-between', gap: '8px', flexWrap: 'wrap' } },
      el('div', null, el('span.badge', null, KIND[c.kind] || c.kind), ' ', el('b', { style: { wordBreak: 'break-all' } }, c.label), c.cve ? [' ', el('span.badge.bad', null, c.cve)] : null,
        c.detail ? el('div', null, el('small.muted', null, c.detail)) : null),
      el('div', null, el('b', null, fmtInt(c.ips)), ' Adressen', c.banned ? el('small.muted', null, ` (${fmtInt(c.banned)} gesperrt)`) : null,
        c.firewall ? el('div', null, el('small.muted', null, `${fmtInt(c.firewall)} auf den Firewall-Listen`)) : null)),
    el('div', null, el('small.muted', null, `aktiv ${fmtUnix(c.first)} – ${fmtUnix(c.last)} · max. Score ${fmtInt(c.peak)} · ${fmtInt(c.requests)} Anfragen · `,
      Object.entries(c.countries || {}).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([cc, n]) => [flag(cc), ` ${cc} ${n}  `]))),
    c.paths ? el('details', null, el('summary', null, el('small', null, 'Pfade')), el('pre.mono', { style: { whiteSpace: 'pre-wrap', fontSize: '12px' } }, c.paths.join('\n'))) : null,
    el('details', null, el('summary', null, el('small', null, 'Adressen')), el('div', { style: { lineHeight: 1.9 } }, c.sample.map(ip => [ipLink(ip), ' ']), c.ips > c.sample.length ? el('small.muted', null, `… und ${fmtInt(c.ips - c.sample.length)} weitere`) : null)),
    el('div', null, el('small.muted', null, 'Gruppierung nach gemeinsamen Merkmalen – ein Hinweis, kein Beweis für eine koordinierte Kampagne. Vor Sperren die Adressen prüfen.')),
    can('firewall') ? el('div.row', { style: { gap: '6px', marginTop: '6px' } },
      el('button.btn.sm.danger', { onclick: () => act(c, 'ban'), disabled: c.ips > 2000 }, 'Alle sperren'),
      c.kind === 'net' ? el('button.btn.sm.danger', { onclick: () => act(c, 'ban_net') }, 'Netz sperren') : null,
      el('button.btn.sm', { onclick: () => act(c, 'firewall') }, 'Auf Firewall-Listen'),
      c.firewall ? el('button.btn.sm', { onclick: () => act(c, 'unfirewall') }, `Von Firewall-Listen nehmen (${fmtInt(c.firewall)})`) : null) : null));
  const load = async () => {
    const d = await get(`/threats/campaigns?days=${f.days}&kind=${f.kind}`, scope.signal);
    mount(out, d.campaigns.length ? d.campaigns.map(card) : empty('Keine Kampagnen', 'Gruppen entstehen, wenn mehrere Adressen denselben Angriff, dieselben Pfade, denselben User-Agent oder dasselbe Netz teilen.'));
  };
  mount(body,
    el('p.muted', null, 'Adressen, die zusammengehören: derselbe Angriff, dieselbe Folge von Pfaden (ein Scan-Skript), derselbe User-Agent, dasselbe /24- bzw. /48-Netz oder derselbe Netzbetreiber. So erscheint ein Botnetz als eine Gruppe und lässt sich mit einem Klick sperren.'),
    el('div.row', { style: { gap: '8px', flexWrap: 'wrap', marginBottom: '10px' } },
      seg([['all', 'Alle'], ...Object.entries(KIND)], f.kind, (v) => { f.kind = v; load().catch(errToast); }),
      select(DAYS.map(([v, l]) => [String(v), l]), String(f.days), (v) => { f.days = +v; load().catch(errToast); })),
    out);
  await load();
}

// ---------------------------------------------------------------- settings

async function settings(body, scope) {
  const d = await get('/threats/settings', scope.signal);
  const c = d.config;
  const admin = can('admin');
  const save = el('button.btn.primary', { disabled: true, onclick: async () => { try { await put('/threats/settings', c); toast('Gespeichert', 'ok'); save.disabled = true; } catch (e) { errToast(e); } } }, 'Speichern');
  const dirty = () => { save.disabled = !admin; };
  const num = (obj, k, attrs) => el('input', { type: 'number', value: obj[k], ...attrs, oninput: (e) => { obj[k] = +e.target.value; dirty(); } });
  mount(body,
    panel('Angreifer-Historie', el('div.stack', null,
      el('div.fields', null,
        field('Aufbewahrung (Tage)', num(c, 'retention_days', { min: 1, max: 3650 }), 'So lange bleibt eine Adresse nach der letzten Sichtung gespeichert. IP-Adressen sind personenbezogene Daten – wähle eine begründbare Frist.'),
        field('Aufnehmen ab Score', num(c, 'min_score', { min: 1 }), 'Sperren, Honeypot- und Exploit-Treffer kommen immer in die Historie.')),
      toggle(c.web_rules, (v) => { c.web_rules = v; dirty(); }, 'Angriffe benennen (Angriffsregeln)'),
      el('small.muted', null, `${fmtInt(d.rules.count)} Regeln aus Krawl (${d.rules.license}), Stand ${d.rules.converted}, Commit ${String(d.rules.commit || '').slice(0, 7)}. Sie benennen CVE-Exploits, Webshells, Injection- und Traversal-Versuche und die Suche nach .env, .git oder Cloud-Zugangsdaten. Fehlgeschlagene oder blockierte Versuche zählen für das IDS (Signale „Exploit-Versuch“ und „Suche nach sensiblen Dateien“); beantwortet eine Anwendung den Pfad normal, wird er nur benannt.`),
      toggle(c.research, (v) => { c.research = v; dirty(); }, 'Forschungsscanner erkennen (Reverse-DNS mit Gegenprobe)'),
      el('small.muted', null, 'Censys, Shodan, Shadowserver, BinaryEdge und andere werden am Reverse-DNS (vorwärts bestätigt) oder am Netzbetreiber erkannt. Sie werden in Caddy normal behandelt, stehen aber nicht auf den Firewall-Listen, solange sie nur scannen. Ein User-Agent allein reicht nicht – den kann jeder fälschen.'))),
    panel('Abfragen auf der IP-Seite', el('div.stack', null,
      el('p.muted', { style: { margin: 0 } }, 'Reine DNS-Abfragen, nur beim Öffnen einer IP-Seite und einen Tag zwischengespeichert. Die Adresse des Angreifers geht dabei an den gewählten DNS-Server und an den Betreiber der Liste. Private Adressen werden nie abgefragt.'),
      field('DNS-Server', el('input.mono', { value: c.lookups.resolver || '', placeholder: 'leer = System-Resolver; z. B. 127.0.0.1 für ein eigenes Unbound', oninput: (e) => { c.lookups.resolver = e.target.value.trim(); dirty(); } }),
        'Ein eigener Resolver hält die Fragen privat und gibt die 127.0.0.x-Antworten der Listen weiter (Pi-hole und viele Router filtern sie). Spamhaus beantwortet Anfragen über öffentliche Resolver nicht.'),
      toggle(c.lookups.cymru, (v) => { c.lookups.cymru = v; dirty(); }, 'Team Cymru: Netzblock, AS, Registry'),
      toggle(c.lookups.abusix, (v) => { c.lookups.abusix = v; dirty(); }, 'Abusix: Abuse-Kontakt (für „Melden“)'),
      toggle(c.lookups.dronebl, (v) => { c.lookups.dronebl = v; dirty(); }, 'DroneBL: Drohnen, offene Proxys, Botnetze'),
      toggle(c.lookups.spamhaus, (v) => { c.lookups.spamhaus = v; dirty(); }, 'Spamhaus ZEN (nur mit eigenem Resolver; Nutzungsbedingungen beachten)'))),
    admin ? el('div.row', null, save) : el('small.muted', null, 'Ändern dürfen Administratoren.'),
    panel('Nie sperren (eingebaut)', el('div.stack', null,
      el('p.muted', { style: { margin: 0 } }, 'Diese öffentlichen DNS-Resolver sperrt das IDS nie und sie stehen nie auf einer Firewall-Liste – auch nicht, wenn ein gefälschter Datensatz sie nennt. Eigene Adressen (WAN, VPN, Server) trägst du unter Einstellungen › IDS › Nie sperren ein; auch sie, vertrauenswürdige Netze, Caddy-Instanzen und freigegebene Geräte fehlen auf den Listen. Private und reservierte Bereiche stehen nur auf Listen, die das ausdrücklich wollen.'),
      el('details', null, el('summary', null, `${d.never_block.length} Adressen`), el('table', null, el('tbody', null, d.never_block.map(x => el('tr', null, el('td.mono', null, x.net), el('td', null, x.name)))))))));
}

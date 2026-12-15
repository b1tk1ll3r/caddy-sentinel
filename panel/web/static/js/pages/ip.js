import { countryLabel, el, mount, get, del, panel, empty, fmtInt, fmtAgo, fmtDateTime, fmtUntil, toast, errToast, confirmDialog, copy, ACTIONS, actionLabel, modal, can, instChip, fmtUnix, field } from '../ui.js';
import { tempDialog, tempTable } from '../temp.js';
import { requestTable, eventList, topTable, kpi } from '../widgets.js';
import { setActions, setTitle } from '../app.js';
import { banDialog } from './security.js';
import { threatTags, manualDialog, catBadge } from './threats.js';

const SIGNAL_LABEL = {
  waf_block: 'WAF-Blocks', waf_detect: 'WAF-Treffer', honeypot: 'Honeypot', not_found: '404-Scans', auth_fail: 'Auth-Fehler', bad_request: 'Fehlerhafte Requests',
  scanner_ua: 'Scanner-Tool', rate_limit: 'Ratelimit', user_agent: 'Gesperrter UA', method: 'Unerlaubte Methode', ip_deny: 'IP-Sperrliste', burst: 'Request-Burst', body_limit: 'Body zu groß', geo_block: 'Geo-Sperre', feed_block: 'Threat-Feed', challenge: 'Bot-Challenge', path_block: 'Pfad-Sperre', bot_fake: 'Falscher Suchmaschinen-Bot', bot: 'Crawler', web_exploit: 'Exploit-Versuch', web_probe: 'Suche nach sensiblen Dateien',
};

export async function render(root, [ip], scope) {
  const [d, x, th] = await Promise.all([get('/ip/' + encodeURIComponent(ip), scope.signal), get('/ip/' + encodeURIComponent(ip) + '/extra', scope.signal).catch(() => ({})),
    get('/threats/ip/' + encodeURIComponent(ip), scope.signal).then(r => r.threat).catch(() => null)]);
  const lookupBox = el('div', null, el('small.muted', null, 'Abfragen laufen …'));
  const pols = await get('/policies', scope.signal).then(r => r.policies).catch(() => []);
  setTitle('IP ' + ip);
  const s = d.summary;
  const reload = () => render(root, [ip], scope);
  setActions(
    el('button.btn', { onclick: () => copy(ip) }, 'IP kopieren'),
    el('a.btn', { href: `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`, target: '_blank', rel: 'noopener noreferrer' }, 'AbuseIPDB'),
    el('a.btn', { href: `https://ipinfo.io/${encodeURIComponent(ip)}`, target: '_blank', rel: 'noopener noreferrer' }, 'ipinfo'),
    can('bans') ? el('button.btn', { onclick: () => tempDialog({ value: ip, scope: 'global', list: can('admin') ? 'trusted' : 'never_ban', policies: pols, onDone: reload }, modal), title: 'Befristet freigeben oder sperren' }, 'Befristet …') : null,
    el('a.btn', { href: '#/flow?ip=' + encodeURIComponent(ip) }, 'Simulieren'),
    !can('bans') ? null : d.ban ? el('button.btn.primary', {
      onclick: async () => {
        if (!await confirmDialog('Sperre aufheben', `${d.ban.ip} wird wieder zugelassen.`, 'Aufheben', 'primary')) return;
        try { await del('/bans/' + encodeURIComponent(d.ban.ip)); toast('Entsperrt', 'ok'); reload(); } catch (e) { errToast(e); }
      },
    }, 'Sperre aufheben') : el('button.btn.danger', { onclick: () => banDialog(reload, ip) }, 'Sperren'));

  const score = d.score;
  const g = d.geo || {};
  mount(root,
    (g.Country || g.ASN || (d.feeds || []).length || d.challenged_until) ? el('div.row', { style: { gap: '8px' } },
      g.Country ? el('span.badge.primary', null, countryLabel(g.Country)) : null,
      g.ASN ? el('a.badge', { href: '#/analytics?asn=' + g.ASN }, `AS${g.ASN} ${g.ASOrg || ''}`) : null,
      (d.feeds || []).map(f => el('a.badge.bad', { href: '#/feeds' }, 'in Liste: ' + f)),
      d.challenged_until ? el('span.badge.warn', null, 'muss Bot-Challenge lösen (' + fmtUntil(d.challenged_until) + ')') : null) : null,
    d.ban ? el('div.callout.bad', null, el('b', null, 'Gesperrt '), fmtUntil(d.ban.until), ' – ', d.ban.reason, d.ban.ip !== ip ? ` (über Netz ${d.ban.ip})` : '', d.ban.note ? el('div', null, '📝 ', d.ban.note, d.ban.author ? ' (' + d.ban.author + ')' : '') : null) : null,
    (x.rdns || []).length || (x.lists || []).length || (x.instances || []).length > 1 ? el('div.callout', null,
      (x.rdns || []).length ? el('div', null, el('b', null, 'Reverse-DNS: '), el('span.mono', null, x.rdns.join(', '))) : null,
      (x.lists || []).length ? el('div', null, el('b', null, 'Steht in: '), x.lists.join(' · ')) : null,
      (x.instances || []).length > 1 ? el('div', null, el('b', null, 'Gesehen auf: '), x.instances.map(i => el('span', { style: { marginRight: '10px' } }, instChip(i.inst, { always: true }), ' ', fmtInt(i.count), ' Anfragen'))) : null) : null,
    (x.temp || []).length ? panel('Befristete Einträge', tempTable(x.temp, { onChange: reload, policies: Object.fromEntries(pols.map(p => [p.id, p.name])) })) : null,
    d.private ? el('div.callout', null, 'Private oder lokale Adresse. Steht Caddy hinter einem Proxy, prüfe ', el('code', null, 'trusted_proxies'), ' – sonst sehen alle Clients wie der Proxy aus.') : null,
    el('div.kpis', null,
      kpi('Bedrohungs-Score', score ? Math.round(score.score) : '0', { kind: score?.score > 50 ? 'bad' : score?.score > 10 ? 'warn' : 'ok' }),
      kpi('Requests (gespeichert)', fmtInt(s.requests)),
      kpi('Fehler', fmtInt(s.errors)),
      kpi('Blockiert', fmtInt(s.blocked), { kind: s.blocked ? 'bad' : '' }),
      kpi('Erstmals gesehen', s.first_seen ? fmtAgo(s.first_seen) : '–', { title: s.first_seen ? fmtDateTime(s.first_seen) : '' }),
      kpi('Zuletzt gesehen', s.last_seen ? fmtAgo(s.last_seen) : '–'),
      kpi('Sperren bisher', fmtInt(d.offender_bans))),
    el('div.grid.g3', null,
      panel('Signale', score && Object.keys(score.signals).length ? el('table', null, el('tbody', null,
        Object.entries(score.signals).sort((a, b) => b[1] - a[1]).map(([k, v]) => el('tr', null, el('td', null, SIGNAL_LABEL[k] || k), el('td.num', null, Math.round(v) + ' Pkt.'), el('td.num.muted', null, (score.counts[k] || 0) + '×')))))
        : empty('Keine aktuellen Signale')),
      panel('Aufgerufene Hosts', topTable(s.hosts, { label: 'Host', showErrors: false })),
      panel('Sentinel-Aktionen', Object.keys(s.actions).length ? el('table', null, el('tbody', null, Object.entries(s.actions).map(([a, n]) => el('tr', null, el('td', null, actionLabel(a)), el('td.num', null, fmtInt(n)))))) : empty('Keine Eingriffe'))),
    el('div.grid.g2', null,
      panel('Pfade', topTable(s.paths, { label: 'Pfad' })),
      panel('User-Agents', topTable(s.uas, { label: 'User-Agent', showBlocked: false }))),
    (x.logins || []).length ? panel('Site-Anmeldungen von dieser IP', el('div.table-wrap', null, el('table', null,
      el('thead', null, el('tr', null, el('th', null, 'Zeit'), el('th', null, 'Konto'), el('th', null, 'Ergebnis'), el('th', null, 'Site'), el('th', null, 'Details'))),
      el('tbody', null, x.logins.map(l => el('tr', null, el('td.nowrap', { title: fmtDateTime(l.ts) }, fmtAgo(l.ts)), el('td', null, l.user || '–'), el('td', null, l.result), el('td.mono', null, l.host), el('td', null, l.detail))))))) : null,
    el('div.grid.g2', null, threatPanel(th, ip, reload), panel('Netz & Listen (DNS)', lookupBox)),
    panel('Ereignisse', eventList(d.events)),
    panel('Letzte Requests', requestTable(d.requests)));
  if (!d.private) loadLookups(ip, lookupBox, false); else mount(lookupBox, el('small.muted', null, 'Private Adresse – keine Abfragen.'));
}

function threatPanel(t, ip, reload) {
  if (!t) {
    return panel('Angreifer-Historie', el('div.stack', null, empty('Nicht in der Historie', 'Die Adresse ist dem IDS bisher nicht aufgefallen.'),
      can('firewall') ? el('button.btn.sm', { onclick: () => manualDialog(ip, null, reload) }, 'Firewall-Listen …') : null));
  }
  return panel('Angreifer-Historie', el('div.stack', null,
    el('div', null, threatTags(t)),
    el('table', null, el('tbody', null,
      el('tr', null, el('td', null, 'Höchster Score'), el('td.num', null, fmtInt(t.peak))),
      el('tr', null, el('td', null, 'Gesehen'), el('td', null, fmtUnix(t.first_seen), ' – ', fmtUnix(t.last_seen))),
      el('tr', null, el('td', null, 'Anfragen (verdächtig)'), el('td.num', null, fmtInt(t.requests))),
      t.rdns ? el('tr', null, el('td', null, 'Reverse-DNS'), el('td.mono', null, t.rdns)) : null,
      t.manual ? el('tr', null, el('td', null, 'Firewall-Listen'), el('td', null, t.manual === 'block' ? 'immer sperren' : 'nie sperren', t.note ? ' – ' + t.note : '', t.author ? el('small.muted', null, ' (' + t.author + ')') : null)) : null)),
    (t.rules || []).length ? el('div', null, el('b', null, 'Erkannte Angriffe'), el('table', null, el('tbody', null, t.rules.map(r => el('tr', null,
      el('td', null, catBadge(r.cat)), el('td', null, el('b', null, r.cve || r.type), el('div', null, el('small.muted', null, r.desc)), r.mitre ? el('small.muted', null, 'MITRE ATT&CK: ' + r.mitre) : null),
      el('td.num', null, fmtInt(r.count) + '×')))))) : null,
    (t.paths || []).length ? el('details', null, el('summary', null, el('small', null, `${t.paths.length} untersuchte Pfade`)), el('pre.mono', { style: { whiteSpace: 'pre-wrap', fontSize: '12px' } }, t.paths.join('\n'))) : null,
    can('firewall') ? el('div.row', null, el('button.btn.sm', { onclick: () => manualDialog(ip, t, reload) }, 'Firewall-Listen …')) : null));
}

async function loadLookups(ip, box, refresh) {
  try {
    const r = await get(`/threats/lookup/${encodeURIComponent(ip)}${refresh ? '?refresh=1' : ''}`);
    if (r.error) { mount(box, el('small.muted', null, r.error)); return; }
    const st = r.status || {};
    const state = (k) => st[k] === 'ok' ? null : st[k] === 'off' ? el('small.muted', null, 'aus') : st[k] === 'refused' ? el('small', { style: { color: 'var(--warn)' } }, 'abgelehnt – eigener Resolver nötig') : el('small', { style: { color: 'var(--warn)' } }, st[k] || '');
    const listed = (arr) => (arr || []).length ? arr.map(x => el('span.badge.bad', { style: { marginRight: '4px' } }, x)) : el('span.badge.ok', null, 'nicht gelistet');
    mount(box, el('div.stack', null,
      el('table', null, el('tbody', null,
        el('tr', null, el('td', null, 'Netzblock'), el('td', null, r.prefix ? el('span.mono', null, r.prefix) : '–', r.neighbours ? el('small.muted', null, ` · ${fmtInt(r.neighbours)} weitere Angreifer aus diesem Netz`) : null, ' ', state('cymru'))),
        r.asn ? el('tr', null, el('td', null, 'AS'), el('td', null, `AS${r.asn} ${r.as_name || ''}`, r.registry ? el('small.muted', null, ` · ${r.registry.toUpperCase()}${r.allocated ? ', vergeben ' + r.allocated : ''}`) : null)) : null,
        el('tr', null, el('td', null, 'Abuse-Kontakt'), el('td', null, (r.abuse || []).length ? r.abuse.join(', ') : '–', ' ', state('abusix'))),
        el('tr', null, el('td', null, 'DroneBL'), el('td', null, st.dronebl === 'ok' ? listed(r.dronebl) : state('dronebl'))),
        el('tr', null, el('td', null, 'Spamhaus ZEN'), el('td', null, st.spamhaus === 'ok' ? listed(r.spamhaus) : state('spamhaus'))))),
      el('div.row', { style: { gap: '6px' } },
        el('button.btn.sm', { onclick: () => report(ip) }, 'Melden …'),
        el('button.btn.sm', { onclick: () => loadLookups(ip, box, true) }, 'Neu abfragen'),
        el('small.muted', null, 'Stand ', fmtUnix(r.fetched)))));
  } catch (e) { mount(box, el('small.muted', null, e.message)); }
}

async function report(ip) {
  const r = await get(`/threats/report/${encodeURIComponent(ip)}`);
  const to = (r.to || []).join(',');
  const body = el('textarea.code', { rows: 14, value: r.body });
  modal('Missbrauch melden: ' + ip, el('div.stack', null,
    el('p.muted', { style: { margin: 0 } }, 'Sentinel sendet nichts selbst: „E-Mail öffnen“ startet dein Mailprogramm mit dem Text. Prüfe vorher, ob er interne Hostnamen enthält, die du nicht weitergeben möchtest.'),
    field('An', el('input', { value: to, readonly: true, placeholder: 'kein Abuse-Kontakt bekannt' })),
    field('Betreff', el('input', { value: r.subject, readonly: true })),
    body), {
    wide: true,
    actions: [{ label: 'Text kopieren', onClick: () => { copy(body.value); return false; } },
      { label: 'E-Mail öffnen', kind: 'primary', onClick: () => { location.href = `mailto:${encodeURIComponent(to).replace(/%2C/g, ',')}?subject=${encodeURIComponent(r.subject)}&body=${encodeURIComponent(body.value.slice(0, 1800))}`; } }],
  });
}

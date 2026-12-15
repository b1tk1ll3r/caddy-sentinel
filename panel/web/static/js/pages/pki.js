import { el, mount, get, post, qs, panel, empty, modal, select, toggle, field, copy, debounce, fmtInt, fmtDateTime, fmtAgo, toast, errToast, can, confirmDialog, instState } from '../ui.js';
import { diffView } from '../diff.js';
import { seg } from '../widgets.js';
import { withInstance } from '../instancebar.js';
import { setActions } from '../app.js';

const CA_STATUS = {
  ok: ['ok', 'gültig'],
  renew: ['info', 'Erneuerung fällig'],
  warn: ['warn', 'überfällig'],
  expired: ['bad', 'abgelaufen'],
};
const ISSUED_STATUS = {
  valid: ['ok', 'gültig'],
  expired: ['', 'abgelaufen'],
  revoked: ['bad', 'gesperrt'],
};

// revocation information in a certificate (sentinel/pkirev)
const REV_MODE = {
  standard: ['', 'Keine Angabe', 'Wie „tls internal“: Das Zertifikat enthält keine Sperrangaben. Clients können eine Sperre nicht erkennen.'],
  norevavail: ['info', 'RFC 9608', 'Das Zertifikat sagt ausdrücklich, dass es keine Sperrinformation gibt (noRevAvail). Gedacht für kurze Laufzeiten – Schutz durch Ablauf statt durch Sperre.'],
  crl: ['ok', 'Sperrliste (CRL)', 'Das Zertifikat verweist auf eine Sperrliste. Clients, die Sperren prüfen, laden sie vom Verteilpunkt und lehnen gesperrte Zertifikate ab.'],
  ocsp: ['ok', 'OCSP', 'Das Zertifikat verweist auf den OCSP-Responder. Clients fragen den Status einzeln ab; Caddy heftet die Antwort selbst an (Stapling).'],
  'crl+ocsp': ['ok', 'CRL + OCSP', 'Sperrliste und OCSP: Clients nutzen, was sie können. Caddy heftet die OCSP-Antwort an und tauscht ein gesperrtes eigenes Zertifikat von selbst aus.'],
};
const INTER_TIP = {
  crl: 'Das Intermediate verweist auf die Sperrliste der Root. Clients mit Prüfung der ganzen Kette (Windows, .NET, certutil -urlfetch) finden damit einen Status statt „unbekannt“.',
  ocsp: 'Das Intermediate verweist auf den OCSP-Responder; die Root beantwortet die Frage nach dem Intermediate.',
  'crl+ocsp': 'Sperrliste der Root und OCSP – Clients nutzen, was sie können.',
  standard: 'Caddy erneuert das Intermediate wieder selbst, ohne Sperrangaben.',
};
const REV_INFO = { norevavail: ['info', 'RFC 9608'], crl: ['ok', 'CRL'], ocsp: ['ok', 'OCSP'], 'crl+ocsp': ['ok', 'CRL + OCSP'] };
const REASONS = [
  [1, 'Schlüssel kompromittiert (keyCompromise)', 'Der private Schlüssel ist abhandengekommen oder könnte bekannt sein.'],
  [4, 'Ersetzt (superseded)', 'Es gibt ein neues Zertifikat; das alte soll nicht mehr gelten.'],
  [5, 'Betrieb eingestellt (cessationOfOperation)', 'Der Dienst wird nicht mehr betrieben.'],
  [3, 'Zugehörigkeit geändert (affiliationChanged)', 'Name oder Zuständigkeit haben sich geändert.'],
  [9, 'Berechtigung entzogen (privilegeWithdrawn)', 'Der Inhaber darf das Zertifikat nicht mehr nutzen.'],
  [6, 'Vorläufig sperren (certificateHold)', 'Sperre auf Zeit – lässt sich wieder aufheben.'],
  [0, 'Ohne Angabe (unspecified)', ''],
];
const REASON_LABEL = Object.fromEntries(REASONS.map(([c, l]) => [c, l.replace(/ \(.*\)$/, '')]));

async function downloadAPI(path, name) {
  const headers = { 'X-Sentinel': '1' };
  const inst = instState.effective();
  if (inst) headers['X-Sentinel-Instance'] = inst;
  const res = await fetch('/api' + path, { headers, credentials: 'same-origin' });
  if (!res.ok) { let m = res.statusText; try { m = (await res.json()).error || m; } catch { } throw new Error(m); }
  const a = el('a', { href: URL.createObjectURL(await res.blob()), download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

// Go durations ("4h0m0s") for people
// Caddy durations (7d, 12h, 1h30m) in seconds; NaN if unreadable
function durSec(s) {
  if (!s) return NaN;
  let total = 0, rest = String(s).trim();
  if (!/^(\d+(\.\d+)?(d|h|m|s|ms))+$/.test(rest)) return NaN;
  for (const [, n, u] of rest.matchAll(/(\d+(?:\.\d+)?)(d|h|ms|m|s)/g)) total += Number(n) * { d: 86400, h: 3600, m: 60, s: 1, ms: 0.001 }[u];
  return total;
}
const fmtSpan = (sec) => sec >= 86400 * 2 ? `${Math.round(sec / 86400 * 10) / 10} Tagen` : sec >= 7200 ? `${Math.round(sec / 3600 * 10) / 10} Stunden` : `${Math.round(sec / 60)} Minuten`;
const goDur = (s) => (s || '').replace(/^(\d+h)0m0s$/, '$1').replace(/^(\d+h)?(\d+m)0s$/, (m, h, mm) => (h || '') + mm);

// addresses that go into the certificates
function revAddrs(sp, ca) {
  const rows = [];
  const crl = ['crl', 'crl+ocsp'].includes(sp.mode), oc = ['ocsp', 'crl+ocsp'].includes(sp.mode);
  if (crl && sp.pki_url) rows.push(['CRL', `${sp.pki_url}/crl/${ca}/…`]);
  if (oc) rows.push(['OCSP', `${sp.ocsp_url || sp.pki_url}/ocsp/${ca}`]);
  if (sp.ca_issuers && sp.pki_url) rows.push(['AIA', `${sp.pki_url}/ca/${ca}/…`]);
  if (!rows.length) return el('span.muted', null, '–');
  return el('div', null, rows.map(([k, u]) => el('div', null, el('small.muted', null, k + ' '), el('small.mono', null, u))));
}

function revBadge(info) {
  const [k, label] = REV_INFO[info] || ['', '–'];
  return info ? el('span.badge.' + k, { title: info === 'norevavail' ? 'noRevAvail (RFC 9608): keine Sperrinformation' : 'Verweis auf Sperrinformationen im Zertifikat' }, label) : el('span.muted', { title: 'Keine Sperrangaben im Zertifikat' }, '–');
}

function left(unix) {
  const s = unix - Date.now() / 1000;
  if (s <= 0) return 'abgelaufen';
  const d = s / 86400;
  if (d >= 730) return Math.floor(d / 365) + ' Jahre';
  if (d >= 2) return Math.floor(d) + ' Tage';
  const h = s / 3600;
  return h >= 1 ? Math.floor(h) + ' Std.' : Math.max(1, Math.floor(s / 60)) + ' Min.';
}

const colonSer = (s) => { s = (s || '').replace(/:/g, '').toUpperCase(); if (s.length % 2) s = '0' + s; return s.replace(/(..)(?=.)/g, '$1:'); };
const shortFp = (fp) => fp ? fp.slice(0, 16).replace(/(..)(?=.)/g, '$1:').toUpperCase() + '…' : '';
const fullFp = (fp) => fp.replace(/(..)(?=.)/g, '$1:').toUpperCase();

function download(name, text) {
  const a = el('a', { href: URL.createObjectURL(new Blob([text], { type: 'application/x-pem-file' })), download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

function lifebar(c) {
  const total = Math.max(1, c.not_after - c.not_before);
  const rest = Math.max(0, Math.min(1, (c.not_after - Date.now() / 1000) / total));
  const [k] = CA_STATUS[c.status] || ['ok'];
  return el('div.sharebar', { title: `${Math.round(rest * 100)} % der Laufzeit übrig` },
    el('span', { style: { width: Math.max(2, rest * 100) + '%', background: `var(--${k === 'info' ? 'ok' : k})` } }));
}

function dl(rows) {
  return el('dl.kv', null, rows.filter(Boolean).flatMap(([k, v]) => [el('dt', null, k), el('dd', null, v)]));
}

function certCard(title, c, extra, filename) {
  if (!c) return panel(title, el('p.muted', null, 'Nicht gefunden.'));
  const [k, label] = CA_STATUS[c.status] || ['', c.status];
  return panel(title, el('div.stack', null,
    el('div.row', null, el('b', null, c.subject), el('span.badge.' + k, null, label), extra || null),
    lifebar(c),
    dl([
      ['Gültig', `${fmtDateTime(c.not_before * 1000)} – ${fmtDateTime(c.not_after * 1000)}`],
      ['Restlaufzeit', left(c.not_after)],
      ['Ausgestellt von', c.issuer],
      ['Seriennummer', el('span.mono.wrap', null, c.serial)],
      ['Schlüssel', c.key_type],
      ['SHA-256', el('span.mono.wrap', { title: 'Klicken zum Kopieren', style: { cursor: 'copy' }, onclick: () => copy(fullFp(c.fingerprint)) }, fullFp(c.fingerprint))],
    ])),
    el('button.btn.sm', { onclick: () => download(filename, c.pem) }, 'PEM herunterladen'));
}

export async function render(root, _p, scope, q) {
  ({ root } = withInstance(root));
  let data;
  let caId = q.get('ca') || '';
  const f = { q: '', status: '', source: '', intermediate: '', latest: false, offset: 0 };
  const LIMIT = 50;

  setActions(can('config') ? el('button.btn', { onclick: () => caDialog(null) }, 'Neue CA') : null, el('button.btn', { onclick: () => load() }, 'Aktualisieren'));

  async function load() {
    data = await get('/pki', scope.signal);
    draw();
  }

  function draw() {
    const cas = data.authorities;
    if (!cas.length) {
      mount(root,
        data.error ? el('div.callout.warn', null, data.error, '. Den Pfad stellst du unter ', el('a', { href: '#/settings?tab=agent' }, 'Einstellungen › Agent & Caddy'), ' ein.') : null,
        empty('Keine interne CA gefunden', `Caddy legt seine CA unter ${data.storage}/pki/authorities an, sobald eine Site „tls internal“ oder „acme_server“ nutzt – oder du sie hier anlegst.`),
        can('config') ? el('div.row', null, el('button.btn.primary', { onclick: () => caDialog(null) }, 'Neue CA anlegen')) : null);
      return;
    }
    if (!cas.find(a => a.id === caId)) caId = cas[0].id;
    const a = cas.find(x => x.id === caId);
    const active = a.intermediates.find(i => i.active) || a.live_intermediate || a.intermediate;
    const live = a.live === 'match'
      ? el('span.badge.ok', { title: 'Die laufende Caddy-Instanz meldet genau dieses Intermediate über die Admin-API.' }, 'von Caddy bestätigt')
      : a.live === 'mismatch'
        ? el('span.badge.warn', { title: 'Caddy nutzt ein anderes Intermediate als im Speicher liegt – meist nach einer Erneuerung bis zum nächsten Reload.' }, 'Caddy nutzt anderes')
        : el('span.badge', { title: a.live_error || '' }, 'Admin-API nicht erreichbar');
    const issuedBody = el('div');
    const revBody = el('div');

    mount(root,
      el('p.muted', null, 'Caddys eingebaute Zertifizierungsstelle: Root und aktives Intermediate, die ACME-Endpunkte sowie alle ausgestellten Zertifikate – über ', el('code', null, 'acme_server'), ' an Clients und per ', el('code', null, 'tls internal'), ' an Caddy selbst.'),
      el('div.row', null,
        cas.length > 1 ? el('span.muted', null, 'CA:') : el('span.muted', null, 'CA ', el('b.mono', null, a.id)),
        cas.length > 1 ? select(cas.map(x => [x.id, `${x.name} (${x.id})`]), caId, (v) => { caId = v; f.intermediate = ''; f.offset = 0; history.replaceState(null, '', '#/pki?ca=' + v); draw(); }) : null,
        can('config') ? el('button.btn.sm', { onclick: () => caDialog(a) }, 'CA bearbeiten …') : null),
      a.errors?.length ? el('div.callout.warn', null, a.errors.join(' · ')) : null,
      a.db_error ? el('div.callout.warn', null, 'ACME-Datenbank: ', a.db_error) : null,
      a.live === 'mismatch' ? el('div.callout.warn', null, 'Caddy signiert gerade mit einem anderen Intermediate (', shortFp(a.live_intermediate.fingerprint), ') als im Speicher liegt (', shortFp(a.intermediate.fingerprint), '). Das passiert nach einer Erneuerung durch eine andere Instanz oder bis zum nächsten Reload.') : null,
      el('div.kpis', null,
        el('div.kpi.' + ((CA_STATUS[active?.status] || ['ok'])[0] === 'ok' ? 'ok' : (CA_STATUS[active?.status] || [''])[0]), null, el('div.label', null, 'Aktives Intermediate'), el('div.value', null, active ? left(active.not_after) : '–'), el('div.muted', null, active ? 'bis ' + fmtDateTime(active.not_after * 1000) : '')),
        el('div.kpi', null, el('div.label', null, 'Root gültig'), el('div.value', null, a.root ? left(a.root.not_after) : '–'), el('div.muted', null, a.root ? 'bis ' + fmtDateTime(a.root.not_after * 1000) : '')),
        el('div.kpi', null, el('div.label', null, 'Ausgestellt'), el('div.value', null, fmtInt(a.stats.total || 0)), el('div.muted', null, `${fmtInt(a.stats.valid || 0)} gültig · ${fmtInt(Math.max(a.stats.revoked || 0, a.revocation?.revocations?.length || 0))} gesperrt`)),
        el('div.kpi', null, el('div.label', null, 'Intermediates'), el('div.value', null, a.intermediates.length), el('div.muted', null, a.intermediate_lifetime ? 'Laufzeit ' + a.intermediate_lifetime : 'Laufzeit 7d (Standard)'))),
      el('div.grid.g2', null,
        certCard('Aktives Intermediate', active, live, `${a.id}-intermediate.crt`),
        certCard('Root-Zertifikat', a.root, el('span.muted', null, 'Diese Datei verteilen Clients als vertrauenswürdige CA.'), `${a.id}-root.crt`)),
      panel('ACME-Endpunkte', a.acme.length ? el('div.table-wrap', null, el('table', null,
        el('thead', null, el('tr', null, el('th', null, 'Directory-URL'), el('th', null, 'Hosts'), el('th', null, 'Zertifikatslaufzeit'), el('th', null, 'Signiert mit'), el('th', null, 'Policy'))),
        el('tbody', null, a.acme.map(e => el('tr', null,
          el('td', null, el('span.mono', { style: { cursor: 'copy' }, title: 'Klicken zum Kopieren', onclick: () => copy(e.directory) }, e.directory), e.extended ? el('div', null, el('span.badge.ok', { title: 'acme_server_extended – Sperrangaben siehe Abschnitt „Sperrinformationen“' }, 'mit Sperrangaben')) : null),
          el('td', null, (e.hosts || []).join(', ') || el('span.muted', null, 'alle')),
          el('td', null, e.lifetime),
          el('td', null, e.sign_with_root ? 'Root' : 'Intermediate'),
          el('td', null, e.policy ? el('code', null, JSON.stringify(e.policy)) : el('span.muted', null, 'keine Einschränkung'))))))) :
        el('p.muted', null, 'Diese CA stellt keine Zertifikate per ACME aus (kein ', el('code', null, 'acme_server'), ' in der laufenden Konfiguration). Zertifikate aus ', el('code', null, 'tls internal'), ' erscheinen trotzdem unten.')),
      panel('Intermediate-Verlauf', el('div.table-wrap', null, el('table', null,
        el('thead', null, el('tr', null, el('th', null, 'Intermediate'), el('th', null, 'Status'), el('th', null, 'Sperrinfo'), el('th', null, 'Gültig von'), el('th', null, 'Gültig bis'), el('th.num', null, 'Ausgestellt'), el('th', null, ''))),
        el('tbody', null, a.intermediates.map(i => {
          const [k, label] = CA_STATUS[i.status] || ['', i.status];
          return el('tr', null,
            el('td', null, el('div', null, i.subject, i.active ? el('span.badge.ok', { style: { marginLeft: '8px' } }, 'aktiv') : null), el('small.mono', null, shortFp(i.fingerprint))),
            el('td', null, i.revoked ? el('span.badge.bad', { title: REASON_LABEL[i.revoke_code] || '' }, 'gesperrt') : i.active || i.status === 'expired' ? el('span.badge.' + k, null, label) : el('span.badge', { title: 'Noch gültig, Caddy signiert aber nicht mehr damit' }, 'abgelöst')),
            el('td', null, revBadge(i.rev_info)),
            el('td.nowrap', null, fmtDateTime(i.not_before * 1000)),
            el('td.nowrap', null, fmtDateTime(i.not_after * 1000)),
            el('td.num', null, i.issued ? el('a', { href: '#', onclick: (ev) => { ev.preventDefault(); f.intermediate = i.fingerprint; f.offset = 0; loadIssued(); issuedBody.scrollIntoView({ behavior: 'smooth' }); } }, fmtInt(i.issued)) : '0'),
            el('td.right.nowrap', null, el('button.btn.sm', { onclick: () => download(`${a.id}-intermediate-${i.fingerprint.slice(0, 8)}.crt`, i.pem) }, 'PEM'),
              !i.active && !i.revoked && i.status !== 'expired' && can('config') && a.revocation?.module
                ? el('button.btn.sm.danger', { style: { marginLeft: '6px' }, title: 'Auf die Sperrliste der Root setzen', onclick: () => interRevokeDialog(a, i) }, 'Sperren') : null));
        }))))),
      revBody,
      issuedBody);

    loadRev(a, revBody).catch((e) => mount(revBody, panel('Sperrinformationen', el('div.callout.warn', null, e.message))));

    async function loadIssued() {
      const r = await get(`/pki/${encodeURIComponent(a.id)}/issued` + qs({ q: f.q, status: f.status, source: f.source, intermediate: f.intermediate, latest: f.latest ? 1 : '', limit: LIMIT, offset: f.offset }), scope.signal);
      const search = el('input', { type: 'search', placeholder: 'Name, Seriennummer, Konto …', value: f.q, style: { minWidth: '240px' }, oninput: debounce((e) => { f.q = e.target.value; f.offset = 0; loadIssued(); }, 250) });
      const inter = f.intermediate ? a.intermediates.find(i => i.fingerprint === f.intermediate) : null;
      const pages = Math.ceil(r.total / LIMIT);
      const page = Math.floor(f.offset / LIMIT) + 1;
      mount(issuedBody, panel('Ausgestellte Zertifikate', el('div.stack', null,
        el('div.row', null, search,
          select([['', 'Alle Status'], ['valid', 'Gültig'], ['expired', 'Abgelaufen'], ['revoked', 'Gesperrt']], f.status, (v) => { f.status = v; f.offset = 0; loadIssued(); }, { 'aria-label': 'Status' }),
          select([['', 'Alle Quellen'], ['acme', 'ACME-Clients'], ['internal', 'tls internal']], f.source, (v) => { f.source = v; f.offset = 0; loadIssued(); }, { 'aria-label': 'Quelle' }),
          toggle(f.latest, (v) => { f.latest = v; f.offset = 0; loadIssued(); }, 'nur neuestes je Name'),
          inter ? el('span.chip.on', { onclick: () => { f.intermediate = ''; loadIssued(); }, title: 'Filter entfernen' }, 'Intermediate ' + shortFp(inter.fingerprint) + ' ✕') : null,
          el('span.grow'), el('span.muted', null, `${fmtInt(r.total)} Treffer · ${fmtInt(r.active_subjects)} Namen mit gültigem Zertifikat`)),
        r.items.length ? el('div.table-wrap', null, el('table', null,
          el('thead', null, el('tr', null, el('th', null, 'Namen'), el('th', null, 'Status'), el('th', null, 'Quelle'), el('th', null, 'Ausgestellt'), el('th', null, 'Gültig bis'), el('th', null, 'Sperrinfo'), el('th', null, 'Signiert von'), el('th', null, 'Seriennummer'))),
          el('tbody', null, r.items.map(c => {
            const [k, label] = ISSUED_STATUS[c.status] || ['', c.status];
            const i = a.intermediates.find(x => x.fingerprint === c.intermediate);
            return el('tr.clickable', { onclick: () => detail(a, c), title: 'Details anzeigen' },
              el('td', null, c.names.slice(0, 3).map(n => el('div.mono', null, n)), c.names.length > 3 ? el('small.muted', null, `+${c.names.length - 3} weitere`) : null),
              el('td', null, el('span.badge.' + k, null, label), c.status === 'valid' ? el('div', null, el('small', null, 'noch ' + left(c.not_after))) : null),
              el('td', null, c.source === 'acme' ? 'ACME' : 'tls internal', c.account ? el('div', null, el('small', null, c.account)) : null),
              el('td.nowrap', { title: fmtDateTime(c.not_before * 1000) }, fmtAgo(c.not_before * 1000)),
              el('td.nowrap', null, fmtDateTime(c.not_after * 1000)),
              el('td', null, revBadge(c.rev_info)),
              el('td', null, i ? el('span', null, i.active ? 'aktives' : 'früheres', ' Intermediate', el('div', null, el('small.mono', null, shortFp(i.fingerprint)))) : (c.signed_by || el('span.muted', null, 'unbekannt'))),
              el('td', null, el('small.mono', null, c.serial.length > 23 ? c.serial.slice(0, 23) + '…' : c.serial)));
          })))) : empty('Keine Zertifikate', f.q || f.status || f.source || f.intermediate ? 'Für diese Filter gibt es keine Treffer.' : 'Diese CA hat noch keine Zertifikate ausgestellt.'),
        pages > 1 ? el('div.row', null,
          el('button.btn.sm', { disabled: page <= 1, onclick: () => { f.offset -= LIMIT; loadIssued(); } }, '‹ Zurück'),
          el('span.muted', null, `Seite ${page} von ${pages}`),
          el('button.btn.sm', { disabled: page >= pages, onclick: () => { f.offset += LIMIT; loadIssued(); } }, 'Weiter ›')) : null)));
    }
    loadIssued();
  }

  // ------------------------------------------------------------ revocation
  async function loadRev(a, box) {
    const v = await get(`/pki/${encodeURIComponent(a.id)}/revocation`, scope.signal);
    const ri = v.revocation || { module: false, revocations: [], issuers: [] };
    const editable = v.editable && can('config');
    const base = v.suggest[0] || '';
    // Caddy merges sites with the same issuer into one policy – one row per site
    const sites = v.sites.flatMap(st => st.hosts.map(h => ({ ...st, hosts: [h] })));
    const modeCell = (sp) => {
      const [k, label, tip] = REV_MODE[sp.mode] || ['', sp.mode, ''];
      return el('span.badge' + (k ? '.' + k : ''), { title: tip }, label);
    };
    const live = ri.issuers || [];
    const crlURL = (ski) => base ? `${base}/crl/${a.id}/${ski}.crl` : '';
    mount(box, panel('Sperrinformationen (RFC 9608 · CRL · OCSP)', el('div.stack', null,
      el('p.muted', { style: { margin: 0 } }, 'Was Zertifikate aus dieser CA über ihre Sperrung sagen. Kurzlebige Zertifikate (Standard 12 Std.) brauchen oft keine Sperre – dann sagt ',
        el('b', null, 'RFC 9608'), ' den Clients ausdrücklich, dass es keine gibt. Soll ein Zertifikat vor Ablauf ungültig werden können, verweist es auf eine ', el('b', null, 'Sperrliste (CRL)'), ' und/oder einen ', el('b', null, 'OCSP-Responder'),
        ', die Caddy selbst ausliefert.'),
      !ri.module ? el('div.callout.warn', null, ri.error || 'Das Sperr-Modul ist nicht verfügbar.') : ri.error ? el('div.callout.warn', null, ri.error) : null,
      ...(v.hints || []).map(h => el('div.callout.warn', null, h)),
      el('h4', { style: { margin: '4px 0 0' } }, 'Sites dieser CA'),
      sites.length ? el('div.table-wrap', null, el('table', null,
        el('thead', null, el('tr', null, el('th', null, 'Site'), el('th', null, 'Sperrangaben'), el('th', null, 'Verteilpunkt'), el('th', null, 'Laufzeit'), editable ? el('th') : null)),
        el('tbody', null, sites.map(st => el('tr', null,
          el('td', null, st.hosts.map(h => el('div.mono', null, h))),
          el('td', null, modeCell(st.spec), st.spec.custom ? el('div', null, el('small.muted', null, 'eigene Adressen')) : null),
          el('td', null, revAddrs(st.spec, a.id)),
          el('td', null, goDur(st.spec.lifetime) || el('span.muted', null, '12h (Standard)')),
          editable ? el('td.right', null, el('button.btn.sm', { disabled: st.spec.custom, title: st.spec.custom ? 'Eigene Adressen – im Editor ändern' : '', onclick: () => siteDialog(a, st, v) }, 'Ändern')) : null))))) :
        el('p.muted', null, 'Keine Site mit eigenem Eintrag nutzt diese CA (', el('code', null, 'tls internal'), ').', v.default_internal ? ' Über „local_certs“ erhalten weitere Sites Zertifikate dieser CA – für Sperrangaben braucht die Site einen eigenen tls-Block.' : ''),
      v.default_internal && sites.length ? el('small.muted', null, 'Sites, die ihr Zertifikat nur über die globale Option „local_certs“ beziehen, erscheinen hier nicht.') : null,
      v.acme.length ? el('h4', { style: { margin: '4px 0 0' } }, 'ACME-Server dieser CA') : null,
      v.acme.length ? el('div.table-wrap', null, el('table', null,
        el('thead', null, el('tr', null, el('th', null, 'ACME-Server'), el('th', null, 'Sperrangaben'), el('th', null, 'Adressen'), el('th', null, 'Laufzeit'), editable ? el('th') : null)),
        el('tbody', null, v.acme.map(ac => el('tr', null,
          el('td', null, (ac.hosts.length ? ac.hosts : ['(alle Hosts)']).map(h => el('div.mono', null, h)), el('small.muted', null, ac.extended ? 'acme_server_extended' : 'acme_server')),
          el('td', null, modeCell(ac.spec), ac.spec.custom ? el('div', null, el('small.muted', null, 'eigene Adressen')) : null),
          el('td', null, revAddrs(ac.spec, a.id)),
          el('td', null, goDur(ac.spec.lifetime) || el('span.muted', null, '12h (Standard)')),
          editable ? el('td.right', null, el('button.btn.sm', { disabled: ac.spec.custom || !ac.hosts.length, title: ac.spec.custom ? 'Eigene Adressen – im Editor ändern' : !ac.hosts.length ? 'ACME-Server ohne Host-Matcher – im Editor ändern' : '', onclick: () => siteDialog(a, ac, v, 'acme') }, 'Ändern')) : null))))) : null,
      ri.module && ri.intermediate ? interSection(a, ri.intermediate, v, editable) : null,
      el('h4', { style: { margin: '4px 0 0' } }, 'Verteilpunkte'),
      v.distribution.length ? el('div.table-wrap', null, el('table', null,
        el('thead', null, el('tr', null, el('th', null, 'Adresse'), el('th', null, 'Listener'), el('th', null, 'CRL gültig'), el('th', null, 'OCSP gültig'))),
        el('tbody', null, v.distribution.map(d => el('tr', null,
          el('td', null, (d.hosts.length ? d.hosts : ['(alle Hosts)']).map(h => el('div.mono', null, (d.https ? 'https://' : 'http://') + h)), d.https ? el('span.badge.warn', { title: 'Üblich ist HTTP – Clients laden Sperrinformationen, bevor sie einer TLS-Verbindung vertrauen.' }, 'HTTPS') : null),
          el('td.mono', null, (d.listen || []).join(', ')),
          el('td', null, goDur(d.crl_validity || ri.crl_validity) || '4h'),
          el('td', null, goDur(d.ocsp_validity || ri.ocsp_validity) || '1h')))))) :
        el('p.muted', null, 'Noch keine Site mit ', el('code', null, 'sentinel_pki'), '. Beim Umstellen einer Site auf CRL oder OCSP legt Sentinel den Verteilpunkt auf Wunsch an.'),
      ri.module && live.length ? el('div.stack', null,
        el('h4', { style: { margin: '4px 0 0' } }, 'Sperrlisten je Aussteller'),
        el('small.muted', null, 'Caddy wechselt sein Intermediate regelmäßig. Jede Sperrliste gehört zu genau einem Aussteller; Sentinel bewahrt frühere Intermediates auf, bis sie ablaufen, damit ihre Zertifikate weiter gesperrt werden können.'),
        el('div.table-wrap', null, el('table', null,
          el('thead', null, el('tr', null, el('th', null, 'Aussteller'), el('th', null, 'CRL-Nummer'), el('th', null, 'Signiert'), el('th', null, 'Gültig bis'), el('th.num', null, 'Einträge'), el('th', null, ''))),
          el('tbody', null, live.map(i => el('tr', null,
            el('td', null, el('div', null, i.subject, i.current ? el('span.badge.ok', { style: { marginLeft: '8px' } }, 'aktiv') : i.root ? el('span.badge', { style: { marginLeft: '8px' } }, 'Root') : el('span.badge', { style: { marginLeft: '8px' }, title: 'Früheres Intermediate – Sperrliste bleibt bis zu seinem Ablauf verfügbar' }, 'früher')),
              el('small.mono', { title: 'Schlüsselkennung (SKI)' }, i.ski.slice(0, 16) + '…'), crlURL(i.ski) ? el('div', null, el('small.mono', { style: { cursor: 'copy' }, title: 'Adresse kopieren', onclick: () => copy(crlURL(i.ski)) }, crlURL(i.ski))) : null),
            el('td.mono', null, i.crl ? i.crl.number : el('span.muted', { title: i.crl_error || '' }, 'Fehler')),
            el('td.nowrap', null, i.crl ? fmtDateTime(i.crl.this_update * 1000) : ''),
            el('td.nowrap', null, i.crl ? fmtDateTime(i.crl.next_update * 1000) : ''),
            el('td.num', null, i.crl ? fmtInt(i.crl.entries) : ''),
            el('td', null, i.crl ? el('button.btn.sm', { onclick: () => downloadAPI(`/pki/${encodeURIComponent(a.id)}/crl/${i.ski}`, `${a.id}-${i.ski.slice(0, 8)}.crl`).catch(errToast) }, 'CRL') : null)))))),
        el('small.muted', null, `Abrufe seit Caddy-Start: ${fmtInt(ri.stats?.crl_requests || 0)} CRL · ${fmtInt(ri.stats?.ocsp_requests || 0)} OCSP (${fmtInt(ri.stats?.ocsp_good || 0)} gültig, ${fmtInt(ri.stats?.ocsp_revoked || 0)} gesperrt, ${fmtInt(ri.stats?.ocsp_unknown || 0)} unbekannt)`)) : null,
      ri.module ? el('div.stack', null,
        el('h4', { style: { margin: '4px 0 0' } }, `Gesperrte Zertifikate (${ri.revocations.length})`),
        ri.revocations.length ? el('div.table-wrap', null, el('table', null,
          el('thead', null, el('tr', null, el('th', null, 'Namen'), el('th', null, 'Grund'), el('th', null, 'Gesperrt'), el('th', null, 'Von'), el('th', null, 'Seriennummer'), el('th', null, ''))),
          el('tbody', null, ri.revocations.map(r => el('tr', null,
            el('td', null, (r.names || []).slice(0, 3).map(n => el('div.mono', null, n)), r.note ? el('small.muted', null, r.note) : null),
            el('td', null, el('span.badge.' + (r.reason === 6 ? 'warn' : 'bad'), null, REASON_LABEL[r.reason] || r.reason), r.not_after && r.not_after * 1000 < Date.now() ? el('div', null, el('small.muted', null, 'abgelaufen – nicht mehr in der Liste')) : null),
            el('td.nowrap', null, fmtDateTime(r.revoked_at * 1000)),
            el('td', null, r.source === 'acme' ? el('span', { title: 'Vom ACME-Client selbst gesperrt (revoke-cert)' }, 'ACME-Client') : (r.by || el('span.muted', null, '–'))),
            el('td', null, el('small.mono', null, r.serial.length > 23 ? r.serial.slice(0, 23) + '…' : r.serial)),
            el('td.right', null, r.reason === 6 && can('config') ? el('button.btn.sm', { onclick: () => unrevoke(a, r) }, 'Sperre aufheben') : null)))))) :
          el('p.muted', null, 'Keine. Sperren kannst du ein Zertifikat in seinen Details (Liste unten).')) : null)));
  }

  async function unrevoke(a, r) {
    if (!await confirmDialog('Vorläufige Sperre aufheben', `Das Zertifikat ${r.names?.[0] || r.serial} gilt danach wieder. Clients sehen das mit der nächsten Sperrliste bzw. OCSP-Antwort.`, 'Aufheben', 'primary')) return;
    try {
      await post(`/pki/${encodeURIComponent(a.id)}/unrevoke`, { serial: r.serial, issuer: r.issuer });
      toast('Sperre aufgehoben', 'ok');
      await load();
    } catch (e) { errToast(e); }
  }

  function siteDialog(a, st, v, kind = 'site') {
    const host = st.hosts[0];
    const acmeKind = kind === 'acme';
    const interKind = kind === 'intermediate';
    const f = {
      mode: st.spec.mode, pki_url: st.spec.pki_url || v.suggest[0] || '', ocsp_url: st.spec.ocsp_url || '',
      ca_issuers: st.spec.mode === 'standard' ? true : !!st.spec.ca_issuers, add_site: true,
    };
    f.ocsp_own = !!f.ocsp_url;
    if (!f.pki_url) {
      const parts = host.split('.');
      f.pki_url = 'http://pki.' + (parts.length > 2 ? parts.slice(1).join('.') : host);
    }
    let preview = null, busy = false;
    const body = el('div.stack');
    const needURL = () => ['crl', 'ocsp', 'crl+ocsp'].includes(f.mode);
    const hasOCSP = () => ['ocsp', 'crl+ocsp'].includes(f.mode);
    const req = (apply) => ({
      kind, host, mode: f.mode, pki_url: needURL() ? f.pki_url : '', ocsp_url: needURL() && hasOCSP() && f.ocsp_own ? f.ocsp_url : '',
      ca_issuers: needURL() && f.ca_issuers, add_site: needURL() && f.add_site, apply,
    });
    const urlInput = (key, ph) => el('input', { value: f[key], list: 'pki-url-suggest', placeholder: ph, oninput: (e) => { f[key] = e.target.value.trim(); preview = null; }, onchange: () => draw() });
    const draw = () => mount(body,
      interKind
        ? el('p', { style: { margin: 0 } }, 'Gilt für die Intermediates der CA ', el('b.mono', null, host), '. Sentinel erzeugt gleich nach dem Übernehmen ein neues Intermediate mit diesen Angaben – signiert von der Root, Sperrliste und OCSP-Antworten kommen von der Root. Danach erneuert Sentinel das Intermediate selbst, kurz bevor Caddy es tun würde. Bereits ausgestellte Zertifikate bleiben gültig; neue erhalten die neue Kette.')
      : acmeKind
        ? el('p', { style: { margin: 0 } }, 'Gilt für alle Zertifikate, die Clients künftig über den ACME-Server von ', el('b.mono', null, host), ' beziehen. Bereits ausgestellte Zertifikate behalten ihre Angaben bis zur Erneuerung. Aus ', el('code', null, 'acme_server'), ' wird dabei ', el('code', null, 'acme_server_extended'), ' – gleiche Optionen, gleiche Datenbank, ACME-Konten bleiben.')
        : el('p', { style: { margin: 0 } }, 'Gilt für den ganzen Site-Block von ', el('b.mono', null, host), '. Caddy stellt danach sofort neue Zertifikate mit diesen Angaben aus.'),
      el('div.stack', { role: 'radiogroup' }, (interKind ? ['crl', 'crl+ocsp', 'ocsp', 'standard'] : ['norevavail', 'crl+ocsp', 'crl', 'ocsp', 'standard']).map(m => {
        const [, label, tip0] = REV_MODE[m];
        const tip = interKind ? INTER_TIP[m] : tip0;
        return el('label.row', { style: { alignItems: 'flex-start', gap: '8px', cursor: 'pointer' } },
          el('input', { type: 'radio', name: 'revmode', checked: f.mode === m, onchange: () => { f.mode = m; preview = null; draw(); } }),
          el('div', { style: { flex: '1', minWidth: '0' } }, el('b', null, label), interKind ? (m === 'crl' ? el('span.badge.ok', { style: { marginLeft: '6px' } }, 'empfohlen') : null) : m === 'crl+ocsp' ? el('span.badge.ok', { style: { marginLeft: '6px' } }, 'empfohlen, wenn gesperrt werden soll') : m === 'norevavail' ? el('span.badge.info', { style: { marginLeft: '6px' } }, 'empfohlen für kurze Laufzeiten') : null,
            el('div', null, el('small.muted', null, m === 'standard' && acmeKind ? 'Wie bisher: Zertifikate enthalten keine Sperrangaben.' : tip))));
      })),
      needURL() ? el('div.stack', null,
        el('label.field', null, el('span', null, hasOCSP() && !f.ocsp_own ? 'Adresse des Verteilpunkts (Sperrliste und OCSP)' : f.mode === 'ocsp' ? 'Adresse des Verteilpunkts' : 'Adresse für Sperrlisten (CDP)'),
          urlInput('pki_url', 'http://cdp.firma.lan'),
          el('datalist', { id: 'pki-url-suggest' }, v.suggest.map(u => el('option', { value: u }))),
          el('small', null, 'Unter dieser Adresse holen Clients die Sperrinformationen – per HTTP, so wie in RFC 5280 vorgesehen. Der Name muss für alle Clients auflösbar sein und auf diesen Caddy zeigen. Sentinel hängt die Pfade an, z. B. ', el('code', null, '/crl/' + a.id + '/<Aussteller>.crl'), '.')),
        hasOCSP() ? toggle(f.ocsp_own, (x) => { f.ocsp_own = x; if (x && !f.ocsp_url) f.ocsp_url = f.pki_url.replace(/\/\/(cdp|pki|crl)\./, '//ocsp.'); preview = null; draw(); }, 'OCSP unter eigener Adresse (z. B. http://ocsp.firma.lan)') : null,
        hasOCSP() && f.ocsp_own ? el('label.field', null, el('span', null, 'Adresse für OCSP'), urlInput('ocsp_url', 'http://ocsp.firma.lan'),
          el('small', null, 'Im Zertifikat steht dann ', el('code', null, (f.ocsp_url || 'http://ocsp.firma.lan') + '/ocsp/' + a.id), '.')) : null,
        toggle(f.ca_issuers, (x) => { f.ca_issuers = x; preview = null; draw(); }, interKind ? 'Adresse des Root-Zertifikats aufnehmen (AIA)' : 'Adresse des Ausstellerzertifikats aufnehmen (AIA) – Clients können eine unvollständige Kette selbst ergänzen'),
        toggle(f.add_site, (x) => { f.add_site = x; preview = null; draw(); }, 'Verteilpunkt-Sites anlegen, falls es sie noch nicht gibt'),
        (f.pki_url.startsWith('https://') || (f.ocsp_own && f.ocsp_url.startsWith('https://'))) ? el('div.callout.warn', null, 'HTTPS ist für Sperrinformationen unüblich: Ein Client müsste dafür erst dem Zertifikat des Verteilpunkts vertrauen.') : null) : null,
      f.mode === 'norevavail' ? el('div.callout', null, 'Zertifikate mit RFC 9608 lassen sich nicht wirksam sperren – Sicherheit entsteht durch die kurze Laufzeit (', st.spec.lifetime || '12h', '). Für längere Laufzeiten besser CRL + OCSP.') : null,
      preview ? el('div.stack', null,
        preview.changed ? diffView(Object.fromEntries(Object.keys(preview.files).map(k => [k, [preview.old[k] ?? null, preview.files[k]]]))) : el('p.muted', null, 'Bereits so eingestellt – nichts zu ändern.'),
        preview.validation?.ok === false
          ? el('div.callout.bad', null, 'Caddy lehnt die Änderung ab: ', preview.validation.error || (preview.validation.diagnostics || []).map(x => x.message).join('; '))
          : preview.changed ? el('div.callout.ok', null, 'Caddy hat die geänderte Konfiguration geprüft – sie ist gültig.') : null) : null);
    draw();
    modal((interKind ? 'Sperrangaben Intermediate: CA ' : acmeKind ? 'Sperrangaben ACME-Server: ' : 'Sperrangaben: ') + host, body, {
      wide: true,
      actions: [{ label: 'Abbrechen' },
        {
          label: 'Vorschau', onClick: async () => {
            if (busy) return false;
            busy = true;
            try { preview = await post('/pki/site', req(false)); draw(); } finally { busy = false; }
            return false;
          },
        },
        {
          label: 'Übernehmen', kind: 'primary', onClick: async () => {
            const r = await post('/pki/site', req(true));
            if (r.validation && r.validation.applied === false) {
              preview = r; draw();
              errToast(new Error('Caddy hat die Konfiguration abgelehnt – nichts geändert'));
              return false;
            }
            toast(r.changed ? (interKind ? (f.mode === 'standard' ? `CA ${host}: Caddy erneuert das Intermediate wieder selbst` : `CA ${host}: neues Intermediate mit ${REV_MODE[f.mode][1]} folgt in wenigen Sekunden`) : acmeKind ? `ACME-Server ${host}: ${REV_MODE[f.mode][1]} – gilt für neue Zertifikate` : `${host}: ${REV_MODE[f.mode][1]} – neue Zertifikate folgen gleich`) : 'Nichts zu ändern', 'ok');
            setTimeout(() => load().catch(() => { }), 2500);
          },
        }],
    });
  }

  // the intermediate: what it carries, who renews it, when
  function interSection(a, it, v, editable) {
    const spec = v.inter_spec || { mode: 'standard' };
    const rows = [['CRL', it.crl], ['OCSP', it.ocsp], ['AIA', it.ca_issuers]].filter(([, l]) => l && l.length);
    const renew = it.managed ? (it.matches ? it.renew_at : 0) : it.caddy_renew_at;
    return el('div.stack', null,
      el('h4', { style: { margin: '4px 0 0' } }, 'Intermediate dieser CA'),
      it.last_error ? el('div.callout.bad', null, 'Erneuern fehlgeschlagen: ', it.last_error) : null,
      it.managed && !it.matches && !it.last_error ? el('div.callout', null, 'Das aktive Intermediate enthält noch nicht die gewünschten Angaben – Sentinel erzeugt gleich ein neues (spätestens in einer Minute).') : null,
      it.from_config ? el('div.callout.warn', null, 'Das Intermediate kommt aus der Konfiguration (pki › ca › intermediate). Weder Caddy noch Sentinel erneuern es.') : null,
      el('div.table-wrap', null, el('table', null,
        el('thead', null, el('tr', null, el('th', null, 'Aktives Intermediate'), el('th', null, 'Sperrangaben'), el('th', null, 'Adressen'), el('th', null, 'Erneuerung'), editable || can('config') ? el('th') : null)),
        el('tbody', null, el('tr', null,
          el('td', null, el('small.mono', { title: 'Seriennummer' }, colonSer(it.serial).slice(0, 23) + '…'), el('div', null, el('small.muted', null, 'bis ' + fmtDateTime(it.not_after * 1000)))),
          el('td', null, revBadge(it.mode), el('div', null, el('small.muted', null, it.managed ? 'Sentinel erneuert' : 'Caddy erneuert (ohne Sperrangaben)'))),
          el('td', null, rows.length ? rows.flatMap(([k, l]) => l.map(u => el('div', null, el('small.muted', null, k + ' '), el('small.mono', { title: u + ' – klicken zum Kopieren', style: { cursor: 'copy' }, onclick: () => copy(u) }, u.replace(/([0-9a-f]{8})[0-9a-f]{16,}/, '$1…'))))) : el('span.muted', null, '–')),
          el('td.nowrap', null, renew ? fmtDateTime(renew * 1000) : it.managed ? 'gleich' : '–',
            it.managed ? el('div', null, el('small.muted', { title: 'Sentinel erneuert vorher, damit Caddy kein Intermediate ohne Sperrangaben erzeugt' }, 'Caddy wäre: ' + fmtDateTime(it.caddy_renew_at * 1000))) : null),
          editable || can('config') ? el('td.right.nowrap', null,
            editable ? el('button.btn.sm', { disabled: spec.custom, title: spec.custom ? 'Eigene Adressen – im Editor ändern' : '', onclick: () => siteDialog(a, { hosts: [a.id], spec }, v, 'intermediate') }, 'Ändern') : null,
            can('config') && !it.from_config ? el('button.btn.sm', { style: { marginLeft: '6px' }, onclick: () => interRenew(a, it) }, 'Jetzt erneuern') : null) : null)))),
      el('small.muted', null, 'Prüft ein Client die ganze Kette (z. B. Windows mit Sperrprüfung, .NET, ', el('code', null, 'certutil -verify -urlfetch'), '), braucht auch das Intermediate einen Verweis auf eine Sperrliste – sonst meldet er „Sperrstatus unbekannt“. Die Root selbst wird nie geprüft.'));
  }

  async function interRenew(a, it) {
    const ok = await confirmDialog('Neues Intermediate erzeugen?',
      `Caddy signiert ab sofort mit einem neuen Intermediate${it.managed ? ' (mit den eingestellten Sperrangaben)' : ' – ohne Sperrangaben, solange unter „Ändern“ keine eingestellt sind'}. Bereits ausgestellte Zertifikate bleiben gültig; das bisherige Intermediate bleibt mit seiner Sperrliste erhalten.`, 'Erneuern');
    if (!ok) return;
    try {
      await post(`/pki/${encodeURIComponent(a.id)}/intermediate/renew`, {});
      toast('Neues Intermediate aktiv', 'ok');
      await load();
    } catch (e) { errToast(e); }
  }

  // create / edit / delete a CA in the global options (pki › ca)
  async function caDialog(a) {
    let cv;
    try { cv = await get('/pki/cas'); } catch (e) { errToast(e); return; }
    if (!cv.editable) { toast(cv.reason || 'Die Caddyfile lässt sich nicht bearbeiten', 'bad', 8000); return; }
    const existing = a ? cv.cas.find(c => c.id === a.id) : null;
    const create = !existing;
    const sp = existing ? JSON.parse(JSON.stringify(existing)) : { id: a ? a.id : '', name: a && a.name !== 'Caddy Local Authority' ? a.name : '' };
    const f = {
      spec: sp, root_files: !!sp.root, inter_files: !!sp.intermediate, skip: cv.skip_install_trust,
    };
    sp.root = sp.root || { cert: '', key: '', format: '' };
    sp.intermediate = sp.intermediate || { cert: '', key: '', format: '' };
    const refs = (existing && cv.refs[existing.id]) || [];
    const acmeLifes = (a?.acme || []).map(e => [e.hosts?.join(', ') || e.directory, e.lifetime]);
    let preview = null, busy = false;
    const body = el('div.stack');
    const inp = (obj, k, attrs = {}) => el('input', { value: obj[k] || '', ...attrs, oninput: (e) => { obj[k] = e.target.value; preview = null; }, onchange: () => draw() });
    const spec = () => {
      const o = { ...sp, root: f.root_files ? sp.root : null, intermediate: f.inter_files ? sp.intermediate : null };
      delete o.file; delete o.line;
      return o;
    };
    const lifeNote = () => {
      const life = durSec(sp.intermediate_lifetime || '7d');
      const ratio = Number(sp.renewal_window_ratio || '0.2');
      if (!isFinite(life) || !(ratio > 0 && ratio <= 1)) return null;
      const notes = [el('div', null, `Caddy erneuert das Intermediate nach ${fmtSpan(life * (1 - ratio))} (wenn noch ${fmtSpan(life * ratio)} übrig sind)`, a?.revocation?.intermediate?.managed ? ' – Sentinel kurz davor, mit Sperrangaben.' : '.')];
      for (const [h, l] of acmeLifes) {
        const ls = durSec(l);
        if (isFinite(ls) && ls >= life) notes.push(el('div.callout.bad', null, `ACME-Server ${h}: Zertifikatslaufzeit ${l} ist nicht kürzer als die Intermediate-Laufzeit – Caddy lehnt das ab.`));
        else if (isFinite(ls) && ls > life * ratio) notes.push(el('div.callout.warn', null, `ACME-Server ${h}: Zertifikate (${l}) können länger gelten als das Intermediate kurz vor seiner Erneuerung – Clients mit Kettenprüfung sehen dann ein abgelaufenes Intermediate. Erneuerungsfenster ≥ ${Math.min(1, Math.ceil(ls / life * 100) / 100)} wählen.`));
      }
      return el('small.muted', null, ...notes);
    };
    const kp = (which, label, on, setOn, warn) => el('div.stack', null,
      el('h4', { style: { margin: '6px 0 0' } }, label),
      seg([['gen', 'Caddy erzeugt und verwaltet'], ['files', 'Aus Dateien']], on ? 'files' : 'gen', (v) => { setOn(v === 'files'); preview = null; draw(); }),
      on ? el('div.fields', null,
        field('Zertifikat (PEM)', inp(sp[which], 'cert', { class: 'mono', placeholder: `/etc/caddy/pki/${which}.crt` })),
        field('Schlüssel (PEM)', inp(sp[which], 'key', { class: 'mono', placeholder: `/etc/caddy/pki/${which}.key` })),
        field('Format', select([['', 'pem_file (Standard)'], ['pem_file', 'pem_file']], sp[which].format || '', (v) => { sp[which].format = v; preview = null; })),
        warn ? el('div.callout.warn', { style: { gridColumn: '1 / -1' } }, warn) : null) : null);
    const draw = () => mount(body,
      create && a ? el('div.callout', null, 'Diese CA nutzt Caddy bisher mit Standardwerten (sie steht nicht in den globalen Optionen). Mit „Übernehmen“ wird sie mit den Angaben unten in ', el('b.mono', null, cv.main_file), ' eingetragen.') : null,
      el('div.fields', null,
        create && !a ? field('CA-ID', inp(sp, 'id', { class: 'mono', placeholder: 'firma_ca', autofocus: true }), 'Nicht nachträglich änderbar – unter dieser ID legt Caddy Root und Schlüssel ab (pki/authorities/<id>).')
          : field('CA-ID', el('input.mono', { value: sp.id, disabled: true })),
        field('Name', inp(sp, 'name', { placeholder: 'Caddy Local Authority' }), 'Erscheint in den Zertifikatsnamen ({pki.ca.name})'),
        field('Name der Root (CN)', inp(sp, 'root_cn', { placeholder: '{pki.ca.name} - {time.now.year} ECC Root' }), 'gilt für neu erzeugte Roots'),
        field('Name der Intermediates (CN)', inp(sp, 'intermediate_cn', { placeholder: '{pki.ca.name} - ECC Intermediate' }), 'gilt ab der nächsten Erneuerung')),
      el('h4', { style: { margin: '6px 0 0' } }, 'Laufzeiten'),
      el('div.fields', null,
        field('Intermediate-Laufzeit', inp(sp, 'intermediate_lifetime', { placeholder: '7d', class: 'mono' }), 'z. B. 7d, 90d, 365d'),
        field('Erneuerungsfenster', inp(sp, 'renewal_window_ratio', { placeholder: '0.2', class: 'mono', inputmode: 'decimal' }), 'Anteil der Laufzeit vor Ablauf (0–1)'),
        field('Wartungsintervall', inp(sp, 'maintenance_interval', { placeholder: '10m', class: 'mono' }), 'wie oft Caddy das Intermediate prüft')),
      lifeNote(),
      el('small.muted', null, 'Die Root gilt 10 Jahre (fest in Caddy). Die Laufzeit der ausgestellten Zertifikate stellst du an den Sites ein: bei „Interne CA“ im TLS-Abschnitt und im ACME-Server.'),
      kp('root', 'Root', f.root_files, (x) => { f.root_files = x; if (!x) f.inter_files = false; },
        existing && !existing.root && f.root_files ? 'Eine andere Root bedeutet: Alle Clients müssen der neuen Root vertrauen, bisher ausgestellte Zertifikate lassen sich mit ihr nicht prüfen.' : existing && existing.root && !f.root_files ? null : null),
      !f.root_files && existing?.root ? el('div.callout.warn', null, 'Ohne Dateien erzeugt Caddy eine eigene, neue Root – alle Clients müssten ihr neu vertrauen.') : null,
      f.root_files ? kp('intermediate', 'Intermediate', f.inter_files, (x) => { f.inter_files = x; },
        'Ein Intermediate aus Dateien erneuert weder Caddy noch Sentinel – du musst es vor Ablauf selbst ersetzen. Sperrangaben für Intermediates (sentinel_pki) sind damit nicht möglich.') : null,
      sp.extra?.length ? el('div.stack', null, el('h4', { style: { margin: '6px 0 0' } }, 'Weitere Zeilen im Block (bleiben erhalten)'), el('pre.mono', { style: { margin: 0 } }, sp.extra.join('\n'))) : null,
      el('h4', { style: { margin: '6px 0 0' } }, 'Für alle CAs'),
      toggle(f.skip, (x) => { f.skip = x; preview = null; draw(); }, 'Root nicht in den Vertrauensspeicher dieses Servers eintragen (skip_install_trust)'),
      refs.length ? el('small.muted', null, 'Verwendet von: ', refs.join(' · ')) : null,
      preview ? el('div.stack', null,
        preview.changed ? diffView(Object.fromEntries(Object.keys(preview.files).map(k => [k, [preview.old[k] ?? null, preview.files[k]]]))) : el('p.muted', null, 'Bereits so eingestellt – nichts zu ändern.'),
        preview.validation?.ok === false
          ? el('div.callout.bad', null, 'Caddy lehnt die Änderung ab: ', preview.validation.error || (preview.validation.diagnostics || []).map(x => x.message).join('; '))
          : preview.changed ? el('div.callout.ok', null, 'Caddy hat die geänderte Konfiguration geprüft – sie ist gültig.') : null) : null);
    draw();
    const req = (apply, action) => ({ action: action || (create ? 'create' : 'update'), spec: spec(), skip_install_trust: f.skip, apply });
    modal(create ? (a ? `CA ${a.id} in die Caddyfile übernehmen` : 'Neue CA') : `CA bearbeiten: ${sp.id}`, body, {
      wide: true,
      actions: [
        ...(!create ? [{
          label: 'CA entfernen …', kind: 'danger', onClick: async () => {
            if (refs.length) { toast('Die CA wird noch verwendet: ' + refs.join(' · '), 'bad', 9000); return false; }
            if (!await confirmDialog(`CA ${sp.id} entfernen?`, 'Der Eintrag verschwindet aus der Caddyfile. Root, Intermediate und Schlüssel bleiben im Speicher von Caddy – legst du die CA mit derselben ID neu an, nutzt Caddy sie wieder.', 'Entfernen')) return false;
            const r = await post('/pki/ca', { action: 'delete', spec: { id: sp.id }, apply: true });
            if (r.validation && r.validation.applied === false) { preview = r; draw(); errToast(new Error('Caddy hat die Konfiguration abgelehnt – nichts geändert')); return false; }
            toast(`CA ${sp.id} entfernt`, 'ok');
            caId = '';
            setTimeout(() => load().catch(() => { }), 1500);
            return true;
          },
        }] : []),
        { label: 'Abbrechen' },
        {
          label: 'Vorschau', onClick: async () => {
            if (busy) return false;
            busy = true;
            try { preview = await post('/pki/ca', req(false)); draw(); } finally { busy = false; }
            return false;
          },
        },
        {
          label: create ? 'Anlegen' : 'Übernehmen', kind: 'primary', onClick: async () => {
            const r = await post('/pki/ca', req(true));
            if (r.validation && r.validation.applied === false) {
              preview = r; draw();
              errToast(new Error('Caddy hat die Konfiguration abgelehnt – nichts geändert'));
              return false;
            }
            toast(r.changed ? (create ? `CA ${sp.id} angelegt – Caddy erzeugt Root und Intermediate` : `CA ${sp.id} geändert`) : 'Nichts zu ändern', 'ok');
            if (create) caId = sp.id;
            setTimeout(() => load().catch(() => { }), 2000);
          },
        }],
    });
  }

  function interRevokeDialog(a, i) {
    const f = { reason: 4, note: '' };
    const body = el('div.stack');
    const draw = () => mount(body,
      el('p', { style: { margin: 0 } }, 'Intermediate ', el('b', null, i.subject), ' (', el('span.mono', null, shortFp(i.fingerprint)), ') auf die Sperrliste der Root setzen. Das lässt sich nicht zurücknehmen.'),
      el('div.callout.warn', null, 'Alle Zertifikate, die dieses Intermediate signiert hat', i.issued ? ` (${fmtInt(i.issued)})` : '', ', gelten danach für Clients mit Prüfung der Kette als gesperrt – auch noch gültige. Erst sperren, wenn diese Clients neue Zertifikate haben.'),
      !a.revocation?.intermediate?.crl?.length && !a.revocation?.intermediate?.ocsp?.length ? el('div.callout', null, 'Das aktive Intermediate verweist noch auf keine Sperrliste der Root. Damit Clients die Sperre sehen, unter „Intermediate dieser CA“ Sperrangaben einstellen.') : null,
      el('label.field', null, el('span', null, 'Grund'),
        select(REASONS.filter(([c]) => c !== 6).map(([k, l]) => [String(k), l]), String(f.reason), (x) => { f.reason = Number(x); draw(); })),
      el('label.field', null, el('span', null, 'Notiz (optional)'), el('input', { value: f.note, maxlength: 500, oninput: (e) => { f.note = e.target.value; } })));
    draw();
    modal('Intermediate sperren', body, {
      actions: [{ label: 'Abbrechen' }, {
        label: 'Sperren', kind: 'danger', onClick: async () => {
          await post(`/pki/${encodeURIComponent(a.id)}/intermediate/revoke`, { serial: i.serial, reason: f.reason, note: f.note });
          toast('Intermediate gesperrt', 'ok');
          await load();
        },
      }],
    });
  }

  function revokeDialog(a, c, closeDetail) {
    const f = { reason: 1, note: '' };
    const body = el('div.stack');
    const ri = c.rev_info;
    const effect = ri === 'norevavail'
      ? el('div.callout.warn', null, 'Dieses Zertifikat sagt den Clients, dass es keine Sperrinformation gibt (RFC 9608). Die Sperre wird vermerkt, aber kein Client erfährt davon. Wirksam: die Site unter „Sperrinformationen“ auf CRL/OCSP umstellen – Caddy stellt dann sofort neue Zertifikate aus.')
      : !ri ? el('div.callout.warn', null, 'Das Zertifikat enthält keinen Verweis auf eine Sperrliste oder OCSP. Die Sperre wird vermerkt, Clients prüfen sie aber nicht.')
        : el('div.callout', null, ri.includes('ocsp') ? 'Clients mit OCSP-Prüfung lehnen das Zertifikat sofort ab; ' : '', ri.includes('crl') ? 'Clients, die die Sperrliste nutzen, sehen die Sperre beim nächsten Abruf (die CRL wird sofort neu signiert; zwischengespeicherte Listen gelten bis zu ihrem Ablauf).' : '');
    const draw = () => mount(body,
      el('p', { style: { margin: 0 } }, 'Zertifikat ', el('b.mono', null, c.names[0] || c.serial), ' sperren. Eine endgültige Sperre lässt sich nicht zurücknehmen.'),
      effect,
      c.source === 'internal' ? el('small.muted', null, 'Caddy nutzt dieses Zertifikat selbst. ', ri && ri.includes('ocsp') ? 'Mit OCSP bemerkt Caddy die Sperre bei der nächsten Statusabfrage (in der Regel innerhalb einer Stunde, nach einem Neustart sofort) und holt sich ein neues Zertifikat.' : 'Ohne OCSP liefert Caddy es bis zur nächsten Erneuerung weiter aus. Sofort ersetzen: die Site auf andere Sperrangaben umstellen (z. B. CRL + OCSP) – Caddy stellt dann gleich ein neues Zertifikat aus.') : null,
      el('label.field', null, el('span', null, 'Grund'),
        select(REASONS.map(([k, l]) => [String(k), l]), String(f.reason), (x) => { f.reason = Number(x); draw(); }),
        el('small', null, (REASONS.find(r => r[0] === f.reason) || [])[2] || '')),
      el('label.field', null, el('span', null, 'Notiz (optional)'), el('input', { value: f.note, maxlength: 500, oninput: (e) => { f.note = e.target.value; } })));
    draw();
    modal('Zertifikat sperren', body, {
      actions: [{ label: 'Abbrechen' }, {
        label: f.reason === 6 ? 'Vorläufig sperren' : 'Sperren', kind: 'danger', onClick: async () => {
          await post(`/pki/${encodeURIComponent(a.id)}/revoke`, { serial: c.serial, reason: f.reason, note: f.note });
          toast('Zertifikat gesperrt', 'ok');
          closeDetail?.();
          await load();
        },
      }],
    });
  }

  async function detail(a, c) {
    const d = await get(`/pki/${encodeURIComponent(a.id)}/issued/${encodeURIComponent(c.serial)}`);
    const [k, label] = ISSUED_STATUS[c.status] || ['', c.status];
    const dm = modal('Zertifikat ' + (c.names[0] || c.serial), [
      el('div.row', null, el('span.badge.' + k, null, label), c.status === 'revoked' ? el('span.muted', null, `am ${fmtDateTime(c.revoked_at * 1000)}${c.revoke_code !== undefined && c.revoked_via === 'sentinel' ? ' – ' + (REASON_LABEL[c.revoke_code] || c.revoke_reason) : c.revoke_reason ? ' – ' + c.revoke_reason : ''}${c.revoked_by ? ' von ' + c.revoked_by : ''}${c.revoked_via === 'acme' ? ' (über ACME)' : ''}`) : null, revBadge(c.rev_info)),
      c.revoke_note ? el('small.muted', null, 'Notiz: ', c.revoke_note) : null,
      dl([
        ['Namen (SAN)', el('div', null, c.names.map(n => el('div.mono', null, n)))],
        ['Subject', d.subject],
        ['Gültig', `${fmtDateTime(c.not_before * 1000)} – ${fmtDateTime(c.not_after * 1000)} (${d.lifetime_hours} Std.)`],
        ['Kette', d.chain.join(' → ')],
        ['Quelle', c.source === 'acme' ? 'ACME' + (c.provisioner ? ' · Provisioner ' + c.provisioner : '') : 'tls internal (Caddy selbst)'],
        c.account ? ['ACME-Konto', c.account] : null,
        c.order ? ['Order-ID', el('span.mono', null, c.order)] : null,
        ['Verwendung', (d.ext_key_usage || []).join(', ') || '–'],
        ['Sperrangaben', c.rev_info === 'norevavail' ? 'keine Sperrinformation (RFC 9608, noRevAvail)' : (d.crl?.length || d.ocsp?.length) ? el('div', null, (d.crl || []).map(u => el('div.mono', null, 'CRL: ' + u)), (d.ocsp || []).map(u => el('div.mono', null, 'OCSP: ' + u))) : el('span.muted', null, 'keine')],
        ['Schlüssel', c.key_type + ' · ' + d.signature_algorithm],
        ['Seriennummer', el('span.mono.wrap', null, c.serial)],
        ['SHA-256', el('span.mono.wrap', { style: { cursor: 'copy' }, onclick: () => copy(fullFp(d.fingerprint)) }, fullFp(d.fingerprint))],
      ]),
      el('details', null, el('summary', null, 'PEM anzeigen'), el('pre.mono', { style: { whiteSpace: 'pre-wrap', fontSize: '11.5px' } }, d.pem)),
    ], {
      wide: true,
      actions: [
        ...(a.revocation?.module && can('config') && c.status === 'valid' ? [{ label: 'Sperren …', kind: 'danger', onClick: () => { revokeDialog(a, c, () => dm.close()); return false; } }] : []),
        ...(a.revocation?.module && can('config') && c.status === 'revoked' && c.revoked_via === 'sentinel' && c.revoke_code === 6 ? [{ label: 'Sperre aufheben', onClick: async () => { await unrevoke(a, { serial: c.serial, issuer: c.aki, names: c.names }); return true; } }] : []),
        { label: 'PEM kopieren', onClick: () => { copy(d.pem); return false; } },
        { label: 'Herunterladen', kind: 'primary', onClick: () => { download((c.names[0] || 'cert').replace(/[*/:]/g, '_') + '.crt', d.pem); return false; } },
        { label: 'Schließen' },
      ],
    });
  }

  await load();
  scope.interval(() => { if (!document.hidden && !document.querySelector('.modal-wrap')) load().catch(() => { }); }, 60000);
}

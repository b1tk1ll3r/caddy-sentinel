import { el, mount, get, post, panel, empty, fmtInt, fmtPct, modal, toast, errToast, can, select } from '../ui.js';
import { withInstance } from '../instancebar.js';

// TLS & encryption: post-quantum key exchange (ML-KEM) per site.

const MODE = {
  pq_only: ['ok', 'Nur Post-Quanten', 'TLS 1.3 mit X25519MLKEM768 – Clients ohne ML-KEM scheitern schon beim Verbindungsaufbau.'],
  hybrid: ['ok', 'ML-KEM + klassisch', 'Caddy bietet X25519MLKEM768 an und fällt für ältere Clients auf X25519/P-256 zurück (Standard).'],
  classic: ['bad', 'Nur klassisch', '„curves“ ohne x25519mlkem768: kein Schutz gegen „jetzt aufzeichnen, später entschlüsseln“.'],
  http: ['warn', 'Kein HTTPS', 'Unverschlüsselt.'],
};

const share = (v) => {
  const t = v.pq + v.classic + v.plain;
  if (!t) return el('small.muted', null, 'keine Verbindungen im Zeitraum');
  const w = (n) => Math.max(n ? 2 : 0, n / t * 100) + '%';
  return el('div', { style: { minWidth: '180px' } },
    el('div.sharebar', { title: `ML-KEM ${fmtInt(v.pq)} · klassisch ${fmtInt(v.classic)} · HTTP ${fmtInt(v.plain)}` },
      el('span', { style: { width: w(v.pq), background: 'var(--ok)' } }),
      el('span', { style: { width: w(v.classic), background: 'var(--warn)' } }),
      el('span', { style: { width: w(v.plain), background: 'var(--bad)' } })),
    el('small', null, `${fmtPct(v.pq / t)} quantensicher · ${fmtInt(t)} Anfragen`));
};

const labels = (by) => Object.entries(by || {}).sort((a, b) => b[1] - a[1]).slice(0, 4)
  .map(([k, n]) => el('div', null, el('small.mono', null, (k || 'HTTP') + ' '), el('small.muted', null, fmtInt(n))));

export async function render(root, params, scope, q) {
  ({ root } = withInstance(root));
  const days = Number(q?.get('days')) || 7;
  let d;
  try {
    d = await get('/tls?days=' + days, scope.signal);
  } catch (e) {
    mount(root, el('div.callout.bad', null, e.message));
    return;
  }
  const reload = () => render(root, params, scope, q);
  const tlsTotal = d.pq + d.classic;
  const pqOnly = d.sites.filter(s => s.mode === 'pq_only').length;
  const classicSites = d.sites.filter(s => s.mode === 'classic').length;

  const change = (s, mode) => {
    const host = s.hosts[0];
    const st = { preview: null, clients: null };
    const body = el('div.stack');
    const draw = () => mount(body,
      mode === 'pq_only'
        ? el('p', null, 'Die Site nimmt nur noch TLS 1.3 mit dem Post-Quanten-Hybrid X25519MLKEM768 an. ',
          s.total ? el('b', null, `Im Zeitraum kamen ${fmtInt(s.classic)} von ${fmtInt(s.pq + s.classic)} TLS-Verbindungen (${fmtPct(s.classic / Math.max(1, s.pq + s.classic))}) ohne ML-KEM – diese Clients erreichen die Site danach nicht mehr.`) : 'Für den Zeitraum liegen keine Verbindungen vor – die Auswirkung ist unbekannt.')
        : el('p', null, 'Entfernt „curves“ und „protocols“ aus dem tls-Block: Caddy bietet wieder ML-KEM an und erlaubt älteren Clients den klassischen Schlüsselaustausch (TLS 1.2 und 1.3).'),
      el('small.muted', null, 'Gilt für den ganzen Site-Block (alle Adressen darin). Andere TLS-Einstellungen bleiben unverändert; die Caddy-Version wird wie im Editor gespeichert und lässt sich zurückholen.'),
      mode === 'pq_only' && s.classic ? el('div', null,
        st.clients ? (st.clients.length ? el('div.table-wrap', null, el('table', null,
          el('thead', null, el('tr', null, el('th', null, 'Client (User-Agent)'), el('th', null, 'TLS'), el('th.num', null, 'Anfragen'), el('th.num', null, 'IPs'))),
          el('tbody', null, st.clients.map(c => el('tr', null, el('td', null, el('small.mono', null, c.ua || '(ohne)')), el('td.mono', null, c.tls), el('td.num', null, fmtInt(c.count)), el('td.num', null, fmtInt(c.ips)))))))
          : el('small.muted', null, 'Keine gespeicherten Anfragen dieser Clients (die Anfrage-Stichprobe enthält sie nicht).'))
          : el('button.btn.sm', { onclick: async () => { try { st.clients = (await get(`/tls/clients?host=${encodeURIComponent(host)}&days=${days}`)).clients; draw(); } catch (e) { errToast(e); } } }, 'Betroffene Clients anzeigen')) : null,
      st.preview ? el('div.stack', null,
        el('h4', { style: { margin: '6px 0 0' } }, st.preview.changed ? 'Änderung in ' + st.preview.file : 'Bereits so eingestellt – nichts zu ändern'),
        st.preview.changed ? el('pre.block', { style: { maxHeight: '240px' } }, siteSnippet(st.preview.content, host)) : null,
        st.preview.validation?.ok === false
          ? el('div.callout.bad', null, 'Caddy lehnt die Änderung ab: ', st.preview.validation.error || (st.preview.validation.diagnostics || []).map(x => x.message).join('; '))
          : el('div.callout.ok', null, 'Caddy hat die geänderte Konfiguration geprüft – sie ist gültig.')) : el('small.muted', null, 'Vorschau wird erstellt …'));
    draw();
    post('/tls/site', { host, mode, apply: false }).then(p => { st.preview = p; draw(); }).catch((e) => { modalRef.close(); errToast(e); });
    const modalRef = modal((mode === 'pq_only' ? 'Nur Post-Quanten: ' : 'TLS-Standard: ') + host, body, {
      wide: true,
      actions: [{ label: 'Abbrechen' }, {
        label: 'Übernehmen', kind: mode === 'pq_only' ? 'danger' : 'primary', onClick: async () => {
          if (!st.preview) return false;
          if (!st.preview.changed) return true;
          const r = await post('/tls/site', { host, mode, apply: true });
          if (r.validation && r.validation.applied === false) {
            errToast(new Error('Caddy hat die Konfiguration abgelehnt – nichts geändert'));
            return false;
          }
          toast(`${host}: ${mode === 'pq_only' ? 'nur noch Post-Quanten-Verbindungen' : 'TLS-Standard wiederhergestellt'}`, 'ok');
          reload();
        },
      }],
    });
  };

  mount(root,
    el('p.muted', null, 'Wie die Verbindungen zu deinen Sites verschlüsselt sind. Entscheidend gegen „jetzt aufzeichnen, später mit einem Quantencomputer entschlüsseln“ ist der ',
      el('b', null, 'Schlüsselaustausch'), ': ML-KEM (FIPS 203) im Hybrid X25519MLKEM768 schützt aufgezeichneten Verkehr auch dann, wenn klassische Verfahren gebrochen werden. Caddy bietet ihn standardmäßig an; aktuelle Browser nutzen ihn.'),
    el('div.row', { style: { gap: '8px', alignItems: 'center' } }, el('span.muted', null, 'Zeitraum'),
      select([['1', '24 Stunden'], ['7', '7 Tage'], ['30', '30 Tage'], ['90', '90 Tage']], String(days), (v) => { location.hash = '#/tls?days=' + v; })),
    d.error ? el('div.callout.warn', null, d.error) : null,
    el('div.kpis', null,
      el('div.kpi.' + (tlsTotal && d.classic / tlsTotal < 0.2 ? 'ok' : ''), null, el('div.label', null, 'Quantensicher (ML-KEM)'), el('div.value', null, tlsTotal ? fmtPct(d.pq / tlsTotal) : '–'), el('div.muted', null, `${fmtInt(d.pq)} von ${fmtInt(tlsTotal)} TLS-Verbindungen`)),
      el('div.kpi', null, el('div.label', null, 'Klassisch (TLS)'), el('div.value', null, tlsTotal ? fmtPct(d.classic / tlsTotal) : '–'), el('div.muted', null, fmtInt(d.classic))),
      el('div.kpi.' + (d.plain ? 'warn' : 'ok'), null, el('div.label', null, 'Unverschlüsselt (HTTP)'), el('div.value', null, fmtInt(d.plain))),
      el('div.kpi.' + (classicSites ? 'bad' : 'ok'), null, el('div.label', null, 'Sites nur Post-Quanten / ohne ML-KEM'), el('div.value', null, `${pqOnly} / ${classicSites}`))),
    panel('Sites', d.sites.length ? el('div.table-wrap', null, el('table', null,
      el('thead', null, el('tr', null, el('th', null, 'Hosts'), el('th', null, 'Einstellung'), el('th', null, 'Verbindungen'), el('th', null, 'TLS-Version / Schlüsselaustausch'), el('th', null, 'HSTS'), el('th', null, 'Hinweise'), can('config') ? el('th') : null)),
      el('tbody', null, d.sites.map(s => {
        const [k, label, title] = MODE[s.mode] || ['', s.mode, ''];
        const named = s.hosts[0] !== '*';
        return el('tr', null,
          el('td', null, s.hosts.map(h => el('div.mono', null, h === '*' ? 'alle Hosts' : h))),
          el('td', null, el('span.badge.' + k, { title }, label),
            s.curves?.length ? el('div', null, el('small.mono', null, 'curves ' + s.curves.join(' '))) : null,
            s.protocol_min ? el('div', null, el('small.mono', null, 'ab ' + s.protocol_min)) : null),
          el('td', null, share(s)),
          el('td', null, labels(s.by_tls)),
          el('td', null, s.mode === 'http' || !named ? '–' : s.hsts ? el('span.badge.ok', { title: s.hsts_by === 'site' ? 'Die Site setzt Strict-Transport-Security selbst (header-Direktive)' : 'Über die Sentinel-Policy „' + s.policy + '“ (Header)' }, s.hsts_by === 'site' ? 'an (Site)' : 'an (Policy)') : el('a', { href: '#/policies/' + s.policy + '?tab=headers' }, el('span.badge.warn', null, 'aus'))),
          el('td', { style: { maxWidth: '360px' } }, (s.advice || []).map(a => el('div', null, el('small', null, '• ' + a)))),
          can('config') ? el('td.right', null, named && s.mode !== 'http' ? (s.mode === 'pq_only'
            ? el('button.btn.sm', { onclick: () => change(s, 'hybrid') }, 'Standard …')
            : el('div.stack', { style: { gap: '4px' } },
              el('button.btn.sm', { onclick: () => change(s, 'pq_only') }, 'Nur Post-Quanten …'),
              s.mode === 'classic' ? el('button.btn.sm.primary', { onclick: () => change(s, 'hybrid') }, 'ML-KEM wieder anbieten …') : null)) : null) : null);
      })))) : empty('Keine Sites', 'Die laufende Caddy-Konfiguration enthält keine HTTP-Server.')),
    panel('Verbindungen zu Backends (reverse_proxy über https)', d.upstreams.length ? el('div.table-wrap', null, el('table', null,
      el('thead', null, el('tr', null, el('th', null, 'Site'), el('th', null, 'Backend'), el('th', null, 'ML-KEM'), el('th', null, 'Zertifikat geprüft'))),
      el('tbody', null, d.upstreams.map(u => el('tr', null,
        el('td.mono', null, u.hosts.join(', ')),
        el('td.mono', null, (u.upstreams || []).join(', ')),
        el('td', null, u.pq ? el('span.badge.ok', { title: 'Caddy bietet ML-KEM an; genutzt wird es, wenn das Backend es kann' }, 'angeboten') : el('span.badge.bad', { title: 'tls_curves ohne x25519mlkem768' }, 'abgeschaltet')),
        el('td', null, u.skip_verify ? el('span.badge.bad', { title: 'tls_insecure_skip_verify' }, 'nein') : el('span.badge.ok', null, 'ja')))))))
      : empty('Keine https-Backends', 'Backends über http im eigenen Netz erscheinen hier nicht; dort hilft ein https-Backend mit eigener CA (tls_trust_pool).')),
    panel('Was Sentinel sonst absichert – und was noch nicht geht', el('div.stack', null,
      el('div', null, el('b', null, 'Bereits quantensicher: '), 'Verbindungen Agent ↔ Panel, Monitore, Threat-Feeds, Geräte-Client und Caddy → https-Backends nutzen Gos Voreinstellung mit ML-KEM, sobald die Gegenstelle es kann. Sicherungen sind mit AES-256-GCM verschlüsselt (symmetrisch, auch gegen Quantencomputer ausreichend).'),
      el('div', null, el('b', null, 'Zertifikate und Signaturen: '), 'RSA bzw. ECDSA in Zertifikaten sind Signaturen – sie müssen nur im Moment des Verbindungsaufbaus halten, ein späterer Quantencomputer entschlüsselt damit keinen aufgezeichneten Verkehr. Den Nachfolger ML-DSA (FIPS 204) unterstützen öffentliche CAs und Browser noch nicht; Sentinel stellt um, sobald das möglich ist.'),
      el('div', null, el('b', null, '„Nur Post-Quanten“ mit Bedacht: '), 'Schließt Clients ohne ML-KEM aus – ältere Browser, viele Skripte (curl/OpenSSL vor 3.5, ältere Java- und .NET-Versionen), Monitoring-Systeme und Geräte. Für interne Anwendungen mit bekannten Clients gut geeignet; vorher hier die betroffenen Clients prüfen.'))),
  );
}

// siteSnippet shows the changed site block (not the whole file).
function siteSnippet(content, host) {
  const lines = content.split('\n');
  const i = lines.findIndex(l => !/^\s/.test(l) && l.includes(host) && l.trim().endsWith('{'));
  if (i < 0) return content.slice(0, 2000);
  let depth = 0; const out = [];
  for (let j = i; j < lines.length; j++) {
    out.push(lines[j]);
    depth += (lines[j].match(/\{/g) || []).length - (lines[j].match(/\}/g) || []).length;
    if (depth <= 0 && j > i) break;
  }
  return out.join('\n');
}

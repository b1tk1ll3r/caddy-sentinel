// Site-Login › Geräte: device approval. A small service on the end devices
// (sentinel-device) reports regularly to /.sentinel/device; the address a
// report comes from is approved for a while. Policies in a device mode only
// admit approved addresses.
import { el, mount, get, post, put, del, panel, field, toggle, linesInput, toast, errToast, confirmDialog, modal, copy, fmtUnix, fmtAgo, ipLink, empty } from '../ui.js';
import { setActions } from '../app.js';

const STATUS = {
  active: ['ok', 'freigegeben'],
  pending: ['warn', 'wartet auf Freigabe'],
  disabled: ['bad', 'gesperrt'],
};
const statusBadge = (s) => { const [k, l] = STATUS[s] || ['', s]; return el('span.badge.' + k, null, l); };
export const DEVICE_MODES = [
  ['', 'aus'],
  ['only', 'Nur freigegebenes Gerät (ersetzt die Anmeldung)'],
  ['and', 'Freigegebenes Gerät und Anmeldung'],
  ['or', 'Freigegebenes Gerät oder Anmeldung'],
];
const modeLabel = (m) => (DEVICE_MODES.find(x => x[0] === m) || [m, m])[1];
const osLabel = (os) => ({ windows: 'Windows', linux: 'Linux', darwin: 'macOS' })[os] || os || '';

// install commands for a site list and a credential flag
function commands(sites, flag, value) {
  const urls = (sites.length ? sites : ['https://<site>']);
  const args = urls.map(u => `--url ${u}`).join(' ');
  let v = String((window.__status || {}).version || '').replace(/^v/, '');
  v = /^\d+\.\d+\.\d+$/.test(v) ? 'v' + v : '<version>';
  return {
    windows: `sentinel-device-${v}-windows-amd64.exe install ${args} ${flag} ${value}`,
    linux: `sudo ./sentinel-device-${v}-linux-amd64 install ${args} ${flag} ${value}`,
  };
}

function commandBlock(cmds) {
  return el('div.stack', null,
    el('div', null, el('b', null, 'Windows'), el('small.muted', null, ' – als Administrator; richtet den Dienst „Caddy Sentinel Device“ (CaddySentinelDevice) ein, auch per Softwareverteilung'),
      el('pre.mono', { style: { userSelect: 'all', whiteSpace: 'pre-wrap', wordBreak: 'break-all' } }, cmds.windows),
      el('button.btn.sm', { onclick: () => copy(cmds.windows) }, 'Kopieren')),
    el('div', null, el('b', null, 'Linux'), el('small.muted', null, ' – richtet einen systemd-Dienst ein'),
      el('pre.mono', { style: { userSelect: 'all', whiteSpace: 'pre-wrap', wordBreak: 'break-all' } }, cmds.linux),
      el('button.btn.sm', { onclick: () => copy(cmds.linux) }, 'Kopieren')),
    el('small.muted', null, 'Die Dateien liegen im Release (auch für ARM: …-arm64). Weitere Sites: --url mehrfach angeben. Status auf dem Gerät: „sentinel-device status“. Entfernen: „sentinel-device uninstall“.'));
}

export async function devicesTab(body, scope, isAdmin) {
  const data = await get('/devices', scope.signal);
  const cfg = { ...data.config, enroll_groups: data.config.enroll_groups || [] };
  const sites = data.sites || [];
  const reload = () => devicesTab(body, scope, isAdmin).catch(errToast);
  const saveBtn = el('button.btn', { disabled: true, onclick: save }, 'Einstellungen speichern');
  const markDirty = () => { saveBtn.disabled = !isAdmin; };
  async function save() {
    saveBtn.disabled = true;
    try { await put('/devices/settings', cfg); toast('Gespeichert', 'ok'); reload(); } catch (e) { saveBtn.disabled = false; errToast(e); }
  }
  const num = (k, attrs) => el('input', { type: 'number', value: cfg[k], ...attrs, oninput: (e) => { cfg[k] = parseInt(e.target.value, 10) || 0; markDirty(); } });

  const create = () => {
    const d = { name: '', groups: [], note: '' };
    modal('Gerät anlegen', el('div.stack', null,
      el('p.muted', { style: { margin: 0 } }, 'Das Gerät ist sofort freigegeben. Sentinel erzeugt ein Token, das du bei der Installation mitgibst – es wird nur einmal angezeigt.'),
      el('div.fields', null,
        field('Name', el('input', { placeholder: 'z. B. Laptop Müller, Kasse 3', oninput: (e) => { d.name = e.target.value; } })),
        el('div.field.wide', null, el('span', null, 'Gruppen (optional)'), linesInput([], (v) => { d.groups = v; }, { rows: 2, placeholder: 'eine pro Zeile, z. B. Vertrieb' }),
          el('small', null, 'Policies können auf Geräte bestimmter Gruppen beschränkt werden.')),
        field('Notiz', el('input', { placeholder: 'Inventarnummer, Benutzer …', oninput: (e) => { d.note = e.target.value; } })))), {
      wide: true,
      actions: [{ label: 'Abbrechen' }, {
        label: 'Anlegen', kind: 'primary', onClick: async () => {
          const r = await post('/devices', d);
          reload();
          showToken('Gerät angelegt', r.token);
        },
      }],
    });
  };
  const showToken = (title, token) => modal(title, el('div.stack', null,
    el('p', null, 'Das Token wird nur jetzt angezeigt – Sentinel speichert nur eine Prüfsumme. Wer es kennt, kann sich als dieses Gerät melden.'),
    el('pre.mono', { style: { userSelect: 'all', whiteSpace: 'pre-wrap', wordBreak: 'break-all' } }, token),
    el('p.muted', null, 'Installation auf dem Gerät:'),
    commandBlock(commands(sites, '--token', token))), {
    wide: true,
    actions: [{ label: 'Token kopieren', onClick: () => { copy(token); return false; } }, { label: 'Fertig', kind: 'primary' }],
  });

  const edit = (d) => {
    const v = { name: d.name, groups: [...(d.groups || [])], note: d.note || '' };
    modal('Gerät bearbeiten', el('div.fields', null,
      field('Name', el('input', { value: v.name, oninput: (e) => { v.name = e.target.value; } })),
      el('div.field.wide', null, el('span', null, 'Gruppen'), linesInput(v.groups, (x) => { v.groups = x; }, { rows: 2 })),
      field('Notiz', el('input', { value: v.note, oninput: (e) => { v.note = e.target.value; } }))), {
      wide: true,
      actions: [{ label: 'Abbrechen' }, { label: 'Speichern', kind: 'primary', onClick: async () => { await put('/devices/' + d.id, v); toast('Gespeichert', 'ok'); reload(); } }],
    });
  };
  const act = async (d, action, msg) => {
    try { const r = await post(`/devices/${d.id}/${action}`); if (r.token) showToken('Neues Token für „' + d.name + '“', r.token); else toast(msg, 'ok'); reload(); } catch (e) { errToast(e); }
  };
  const enrollKey = async () => {
    if (cfg.enroll_key && !await confirmDialog('Registrierungsschlüssel erneuern', 'Der bisherige Schlüssel funktioniert danach nicht mehr für neue Geräte. Bereits registrierte Geräte bleiben unverändert.', 'Erneuern', 'primary')) return;
    try {
      const r = await post('/devices/enroll-key');
      reload();
      modal('Registrierungsschlüssel', el('div.stack', null,
        el('p', null, 'Der Schlüssel wird nur jetzt angezeigt. Mit ihm melden sich Geräte selbst an und erscheinen hier als „wartet auf Freigabe“ – freigegeben wird erst im Panel.'),
        el('pre.mono', { style: { userSelect: 'all', whiteSpace: 'pre-wrap', wordBreak: 'break-all' } }, r.key),
        el('p.muted', null, 'Ein Befehl für alle Geräte (z. B. per Softwareverteilung):'),
        commandBlock(commands(sites, '--key', r.key))), {
        wide: true,
        actions: [{ label: 'Schlüssel kopieren', onClick: () => { copy(r.key); return false; } }, { label: 'Fertig', kind: 'primary' }],
      });
    } catch (e) { errToast(e); }
  };

  setActions(isAdmin ? el('button.btn.primary', { onclick: create }, 'Gerät anlegen') : null);
  const devs = data.devices || [];
  const pending = devs.filter(d => d.status === 'pending');
  const addrCell = (d) => {
    const live = (d.addrs || []).filter(a => a.active);
    if (!live.length) return el('span.muted', null, d.status === 'active' ? 'keine aktive Adresse' : '–');
    return live.map(a => el('div', null, ipLink(a.ip), a.family === 6 ? el('small.muted', null, ' (' + a.net + ')') : null,
      a.shared > 0 ? el('span.badge.warn', { style: { marginLeft: '6px' }, title: 'Diese Adresse ist auch für andere Geräte freigegeben (gemeinsamer Internetanschluss, NAT). Alle Geräte dahinter kommen hinein.' }, `+${a.shared} Gerät${a.shared > 1 ? 'e' : ''}`) : null,
      a.clients > 3 ? el('span.badge.warn', { style: { marginLeft: '6px' }, title: 'Verschiedene Browser/Programme von dieser Adresse in der letzten Stunde – vermutlich teilen sich mehrere Rechner die Adresse (NAT). Sie alle profitieren von der Freigabe.' }, `${a.clients} Clients`) : null,
      el('small.muted', null, ' · ' + fmtAgo(a.last_seen * 1000))));
  };

  mount(body,
    el('p.muted', null, 'Gibt Sites nur für bekannte Endgeräte frei: Ein kleiner Dienst (sentinel-device, für Windows und Linux) meldet sich regelmäßig bei einer oder mehreren Sentinel-Sites. Die Adresse, von der die Meldung kommt, wird für kurze Zeit freigegeben und danach automatisch wieder gesperrt. Ob eine Site ein freigegebenes Gerät verlangt – statt, zusätzlich zu oder alternativ zur Anmeldung – stellst du pro Policy im Reiter „Zugriff“ ein.'),
    !cfg.enabled ? el('div.callout.warn', null, 'Die Geräte-Freigabe ist ausgeschaltet. Policies im Gerätemodus lassen dann niemanden hinein (Modus „oder“: nur die Anmeldung zählt).') : null,
    pending.length ? el('div.callout.warn', null, el('b', null, `${pending.length} Gerät${pending.length > 1 ? 'e warten' : ' wartet'} auf Freigabe.`), ' Prüfe Name, Rechnername und Absenderadresse, bevor du freigibst.') : null,
    panel('Einstellungen', el('div.stack', null,
      toggle(cfg.enabled, (v) => { cfg.enabled = v; markDirty(); }, 'Geräte-Freigabe einschalten'),
      el('div.fields', null,
        field('Meldeintervall (Sekunden)', num('interval', { min: 15, max: 3600 }), 'Wie oft ein Gerät sich meldet (Vorgabe 60).'),
        field('Gültigkeit (Sekunden)', num('valid', { min: 30, max: 86400 }), 'So lange bleibt eine Adresse nach der letzten Meldung frei (Vorgabe 300, mind. 2× Intervall).'),
        field('IPv6-Präfix', num('ipv6_prefix', { min: 48, max: 128 }), 'IPv6 wird als Netz freigegeben (Vorgabe /64: wechselnde Privacy-Adressen des Geräts passen weiter).'),
        field('Adressen pro Gerät', num('keep_addrs', { min: 1, max: 16 }), 'Je Adressfamilie, z. B. bei mehreren Internetanschlüssen (Vorgabe 4).')),
      el('div', null, el('b', null, 'Adresse für die Geräte: '), el('span.mono', null, 'https://<site>' + data.path),
        el('div', null, el('small.muted', null, 'Jede Site mit der Direktive „sentinel“ nimmt Meldungen an – auch eine, die selbst nicht im Gerätemodus ist. Die freigegebene Adresse gilt für alle Policies im Gerätemodus.'))),
      sites.length ? el('div', null, el('small.muted', null, 'Sites im Gerätemodus: '), sites.map(s => el('span.chip.mono', { style: { margin: '1px' } }, s))) : null,
      (data.policies || []).length ? el('div', null, el('small.muted', null, 'Policies: '), data.policies.map(p => el('a.chip', { href: '#/policies/' + p.id + '?tab=access', style: { margin: '1px' } }, p.name + ' · ' + modeLabel(p.mode)))) : el('small.muted', null, 'Noch keine Policy im Gerätemodus.'),
      el('div.row', null, saveBtn))),
    panel('Selbstregistrierung', el('div.stack', null,
      el('p.muted', { style: { margin: 0 } }, 'Statt jedes Gerät einzeln anzulegen, kann ein gemeinsamer Registrierungsschlüssel verteilt werden (z. B. per Softwareverteilung). Neue Geräte melden sich damit selbst an und warten auf deine Freigabe.'),
      cfg.enroll_key ? el('div', null, 'Schlüssel aktiv: ', el('span.mono', null, cfg.enroll_key_prefix + '…'), el('small.muted', null, ' · erzeugt ' + fmtUnix(cfg.enroll_key_created))) : el('div.muted', null, 'Kein Registrierungsschlüssel – nur angelegte Geräte (mit Token) können sich melden.'),
      el('div.field.wide', null, el('span', null, 'Gruppen für selbst registrierte Geräte'), linesInput(cfg.enroll_groups, (v) => { cfg.enroll_groups = v; markDirty(); }, { rows: 2, placeholder: 'eine pro Zeile (optional)' })),
      isAdmin ? el('div.row', null,
        el('button.btn', { onclick: enrollKey }, cfg.enroll_key ? 'Schlüssel erneuern' : 'Schlüssel erzeugen'),
        cfg.enroll_key ? el('button.btn.danger', { onclick: async () => { if (!await confirmDialog('Registrierungsschlüssel löschen', 'Neue Geräte können sich danach nicht mehr selbst anmelden. Bereits registrierte Geräte bleiben unverändert.', 'Löschen')) return; try { await del('/devices/enroll-key'); reload(); } catch (e) { errToast(e); } } }, 'Schlüssel löschen') : null) : null)),
    panel(`Geräte (${devs.length})`, devs.length ? el('div.table-wrap', null, el('table', null,
      el('thead', null, el('tr', null, el('th', null, 'Gerät'), el('th', null, 'Status'), el('th', null, 'Freigegebene Adressen'), el('th', null, 'Client'), el('th', null, 'Zuletzt gemeldet'), el('th'))),
      el('tbody', null, devs.map(d => el('tr', null,
        el('td', null, el('b', null, d.name), (d.groups || []).map(g => el('span.chip', { style: { marginLeft: '4px' } }, g)),
          d.hostname && d.hostname !== d.name ? el('div', null, el('small.muted', null, 'Rechner: ' + d.hostname)) : null,
          d.note ? el('div', null, el('small.muted', null, '📝 ' + d.note)) : null,
          el('div', null, el('small.muted.mono', null, d.token_prefix + '…'), el('small.muted', null, d.enrolled === 'key' ? ' · selbst registriert' + (d.enroll_ip ? ' von ' + d.enroll_ip : '') : ' · angelegt von ' + (d.created_by || '–')))),
        el('td', null, statusBadge(d.status), d.approved_by ? el('div', null, el('small.muted', null, 'von ' + d.approved_by)) : null),
        el('td', null, addrCell(d)),
        el('td', null, d.version ? [osLabel(d.os), d.arch ? ' ' + d.arch : '', el('div', null, el('small.muted', null, 'v' + d.version))] : el('span.muted', null, '–'),
          (d.local_ips || []).length ? el('div', null, el('small.muted', { title: 'Lokale Adressen laut Client (nur zur Information)' }, d.local_ips.slice(0, 3).join(', '))) : null),
        el('td.nowrap', null, d.last_seen ? el('span', { title: fmtUnix(d.last_seen) }, fmtAgo(d.last_seen * 1000)) : el('span.muted', null, 'noch nie')),
        el('td.right.nowrap', null, isAdmin ? [
          d.status === 'pending' ? el('button.btn.sm.primary', { onclick: () => act(d, 'approve', 'Freigegeben') }, 'Freigeben') : null,
          d.status === 'disabled' ? el('button.btn.sm', { onclick: () => act(d, 'enable', 'Wieder freigegeben') }, 'Freigeben') : null,
          d.status === 'active' ? el('button.btn.sm', { onclick: () => act(d, 'disable', 'Gesperrt – die Adressen sind in wenigen Sekunden zu') }, 'Sperren') : null,
          el('button.btn.sm', { onclick: () => edit(d) }, 'Bearbeiten'),
          el('button.btn.sm', { title: 'Neues Token erzeugen – das alte funktioniert sofort nicht mehr', onclick: async () => { if (await confirmDialog('Token erneuern', `Das bisherige Token von „${d.name}“ wird ungültig, seine Adressen werden gesperrt. Das neue Token muss auf dem Gerät eingetragen werden (sentinel-device install … --token …).`, 'Erneuern', 'primary')) act(d, 'token'); } }, 'Token'),
          el('button.btn.sm.danger', { onclick: async () => { if (!await confirmDialog('Gerät entfernen', `„${d.name}“ wird gelöscht, seine Adressen sind in wenigen Sekunden gesperrt.`, 'Entfernen')) return; try { await del('/devices/' + d.id); reload(); } catch (e) { errToast(e); } } }, 'Entfernen'),
        ] : null)))))) :
      empty('Noch keine Geräte', 'Lege ein Gerät an (Token) oder erzeuge einen Registrierungsschlüssel, mit dem sich Geräte selbst anmelden.', isAdmin ? el('button.btn.primary', { onclick: create }, 'Gerät anlegen') : null)));
}

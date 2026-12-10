// Motor de scanare half-open (SYN) prin nmap.
// Node nu poate trimite pachete SYN brute (pe Windows trimiterea de TCP brut e blocată
// din XP SP2). nmap o face prin Npcap, la nivel de legătură. Aici doar îl pornim pe o
// țintă deja validată (privată/loopback, din allowlist) și parsăm XML-ul în formatul PortScope.
// Fără argumente de evaziune (fără -D decoys, -f, --spoof-mac, -T0): doar -sS + porturile.
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import path from 'node:path';

// Ordinea: NMAP_PATH explicit, apoi locațiile standard ale installerului Windows
// (installerul nu adaugă mereu nmap în PATH), apoi „nmap” din PATH.
function locateNmap() {
  if (process.env.NMAP_PATH) return process.env.NMAP_PATH;
  if (process.platform === 'win32') {
    for (const base of [process.env['ProgramFiles(x86)'], process.env.ProgramFiles]) {
      const candidate = base && path.join(base, 'Nmap', 'nmap.exe');
      if (candidate && existsSync(candidate)) return candidate;
    }
  }
  return 'nmap';
}
const NMAP = locateNmap();

// Tipuri de scanare nmap expuse ca „motoare”. Toate sunt tehnici standard de scanare;
// NU includem argumente de evaziune (decoys, fragmentare, spoofing, timing agresiv).
// xmas/fin/null nu funcționează pe ținte Windows (RFC 793 neurmat → totul apare închis).
// udp (-sU) scanează protocolul UDP; multe porturi rămân open|filtered (→ neconcludent).
export const NMAP_FLAGS = { syn: '-sS', xmas: '-sX', ack: '-sA', udp: '-sU' };
// Protocolul pe care nmap îl raportează în XML pentru fiecare motor (<port protocol="...">).
const PROTOCOL = { udp: 'udp' };

export function nmapAvailable(request = spawn) {
  return new Promise(resolve => {
    try {
      const child = request(NMAP, ['--version'], { windowsHide: true });
      let out = '';
      child.stdout?.on('data', c => out += c);
      child.on('error', () => resolve(false));
      child.on('close', code => resolve(code === 0 && /Nmap version/i.test(out) ? out.split('\n')[0].trim() : false));
    } catch { resolve(false); }
  });
}

// Compactează o listă de porturi sortată în specificația nmap "-p" (ex. "22,80,1000-2000"),
// ca argumentul să rămână scurt chiar pentru 1-65535.
export function toPortSpec(ports) {
  const sorted = [...ports].sort((a, b) => a - b);
  const parts = [];
  let start = sorted[0], prev = sorted[0];
  for (let i = 1; i <= sorted.length; i++) {
    const p = sorted[i];
    if (p === prev + 1) { prev = p; continue; }
    parts.push(start === prev ? `${start}` : `${start}-${prev}`);
    start = prev = p;
  }
  return parts.join(',');
}

// nmap -sS dă stări reale: open, closed, filtered (și open|filtered). Le mapăm pe modelul
// PortScope (open/closed/inconclusive), păstrând starea exactă în dovadă.
function mapState(nmapState) {
  if (nmapState === 'open') return 'open';
  if (nmapState === 'closed') return 'closed';
  return 'inconclusive'; // filtered, open|filtered, closed|filtered, unfiltered
}

function row(port, nmapState, reason, serviceHint, svcName, engine, flag, protocol = 'tcp') {
  return {
    port, protocol, state: mapState(nmapState),
    evidence: `nmap ${flag}: ${nmapState} (${reason})`, latency_ms: 0,
    service: serviceHint?.(port) || svcName || 'Necunoscut',
    confidence: `Scanare nmap ${flag} (${protocol.toUpperCase()}). Numele serviciului este ipoteză după port, neconfirmat.`,
    engine, nmap_state: nmapState, nmap_reason: reason,
  };
}
// nmap nu listează fiecare port în XML: comprimă starea dominantă într-un <extraports>
// (ex. "closed", count=9970). Extindem acel rezumat la porturile cerute dar nelistate,
// ca să avem o stare pentru fiecare port, nu rezultate parțiale.
function parse(xml, serviceHint, requested = [], engine = 'syn', flag = '-sS') {
  const proto = PROTOCOL[engine] || 'tcp';
  const results = [], seen = new Set();
  const portRe = new RegExp(`<port\\s+protocol="${proto}"\\s+portid="(\\d+)">(.*?)</port>`, 'gs');
  let m;
  while ((m = portRe.exec(xml))) {
    const port = Number(m[1]), inner = m[2];
    const st = /<state\s+state="([^"]+)"(?:\s+reason="([^"]+)")?/.exec(inner);
    if (!st) continue;
    const svc = /<service\s+name="([^"]+)"/.exec(inner);
    results.push(row(port, st[1], st[2] || 'fără motiv', serviceHint, svc?.[1], engine, flag, proto));
    seen.add(port);
  }
  const remaining = requested.filter(p => !seen.has(p));
  if (remaining.length) {
    const extra = [...xml.matchAll(/<extraports\s+state="([^"]+)"\s+count="(\d+)"/g)].map(e => ({ state: e[1], count: Number(e[2]) }));
    for (const port of remaining) {
      if (extra.length === 1) results.push(row(port, extra[0].state, 'extraports', serviceHint, null, engine, flag, proto));
      else results.push(row(port, 'filtered', extra.length ? 'extraports mixte: ' + extra.map(e => `${e.state}×${e.count}`).join(', ') : 'neraportat de nmap', serviceHint, null, engine, flag, proto));
    }
  }
  return results;
}

// nmapScan({engine, target, ports, signal, maxRetries, serviceHint}) -> rezultate PortScope.
// engine: 'syn' | 'xmas' | 'ack'. Rulează un singur proces nmap pe lotul primit; pentru mai
// mulți „agenți”, runnerul apelează funcția o dată per lot disjunct, în paralel.
export function nmapScan({ engine = 'syn', target, ports, signal, maxRetries = 1, serviceHint, request = spawn }) {
  const flag = NMAP_FLAGS[engine] || NMAP_FLAGS.syn;
  return new Promise((resolve, reject) => {
    if (!ports.length) return resolve([]);
    const args = [flag, '-n', '-Pn', '--max-retries', String(maxRetries), '-p', toPortSpec(ports), '-oX', '-', target];
    const child = request(NMAP, args, { windowsHide: true });
    const chunks = []; let err = '';
    const onAbort = () => child.kill();
    if (signal) { if (signal.aborted) { child.kill(); return reject(new Error('Anulat.')); } signal.addEventListener('abort', onAbort, { once: true }); }
    child.stdout.on('data', c => chunks.push(c));
    child.stderr.on('data', c => err += c);
    child.on('error', e => { signal?.removeEventListener('abort', onAbort); reject(new Error('nmap nu a putut porni: ' + e.message)); });
    child.on('close', code => {
      signal?.removeEventListener('abort', onAbort);
      if (signal?.aborted) return reject(new Error('Anulat.'));
      const xml = Buffer.concat(chunks).toString('utf8');
      if (code !== 0 || !xml.includes('<nmaprun')) {
        if (/requires? (?:r00t|root|administrator)|Operation not permitted|Npcap|dnet:|only works if you are root/i.test(err))
          return reject(new Error('Scanarea ' + flag + ' necesită privilegii (Administrator) și Npcap. Rulează serverul ca Administrator sau folosește motorul TCP connect.'));
        return reject(new Error('nmap a eșuat (cod ' + code + '). ' + err.split('\n')[0]));
      }
      resolve(parse(xml, serviceHint, ports, engine, flag));
    });
  });
}
// Alias retrocompatibil pentru scanarea SYN.
export const synScan = opts => nmapScan({ ...opts, engine: 'syn' });

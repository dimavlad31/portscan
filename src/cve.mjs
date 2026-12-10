// Corelare CVE offline pentru pașii de DUPĂ scanare.
// Mapează ipoteza de serviciu (și, când există, versiunea declarată din inventarul
// importat) la CVE-uri PUBLICATE, pentru ca analistul să prioritizeze VERIFICAREA.
// Acest modul NU execută nimic și NU rulează niciun modul Metasploit: câmpul
// msf_module este doar o referință publică spre o resursă cunoscută, neexecutată aici.
// Baza este o selecție curată pentru mediul de master, nu un flux live NVD.

// Sufixul „pN” din versiunile OpenSSH portabile devine o componentă în plus: 9.3p2 → [9,3,2],
// ca 9.3p2 să fie distinsă de 9.3p1 (altfel ar fi citită ca 9.3 și ar ieși candidați falși).
export function pv(value) {
  const match = String(value || '').match(/(\d+(?:\.\d+)*)(?:p(\d+))?/);
  if (!match) return null;
  const parts = match[1].split('.').map(Number);
  return match[2] ? [...parts, Number(match[2])] : parts;
}
export function vcmp(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const d = (a[i] || 0) - (b[i] || 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}
// inRange(version, min, maxExclusive): min<=v<maxExclusive, oricare capăt poate lipsi.
function inRange(v, min, max) {
  if (!v) return null;
  if (min && vcmp(v, pv(min)) < 0) return false;
  if (max && vcmp(v, pv(max)) >= 0) return false;
  return true;
}

// Fiecare intrare: aliases (cum apare în ipoteza de serviciu), product, cve[].
// vuln(version) -> true/false/null: null = nu putem decide fără versiune.
const KB = {
  ssh: {
    aliases: ['ssh', 'openssh'], product: 'OpenSSH',
    cves: [
      { id: 'CVE-2024-6387', cvss: 8.1, severity: 'Înalt', kev: false, epss: 0.45,
        affects: 'OpenSSH 8.5p1–9.7p1 (regreSSHion)', fixed: '9.8p1',
        vuln: v => inRange(v, '8.5p1', '9.8p1'),
        summary: 'Condiție de cursă în sshd; poate permite RCE neautentificat pe glibc/Linux.',
        msf_module: null, ref: 'https://nvd.nist.gov/vuln/detail/CVE-2024-6387' },
      { id: 'CVE-2023-38408', cvss: 9.8, severity: 'Critic', kev: false, epss: 0.30,
        affects: 'OpenSSH < 9.3p2 (ssh-agent, PKCS#11)', fixed: '9.3p2',
        vuln: v => inRange(v, null, '9.3p2'),
        summary: 'Încărcare nesigură de biblioteci prin agent forwarding; RCE în anumite condiții.',
        msf_module: null, ref: 'https://nvd.nist.gov/vuln/detail/CVE-2023-38408' },
    ],
  },
  http: {
    aliases: ['http', 'https', 'apache', 'httpd', 'http alternativ'], product: 'Apache httpd',
    cves: [
      { id: 'CVE-2021-41773', cvss: 7.5, severity: 'Înalt', kev: true, epss: 0.97,
        affects: 'Apache httpd 2.4.49', fixed: '2.4.50',
        vuln: v => inRange(v, '2.4.49', '2.4.50'),
        summary: 'Path traversal; în config permisive duce la dezvăluire de fișiere sau RCE (CGI).',
        msf_module: 'exploit/multi/http/apache_normalize_path_rce',
        ref: 'https://nvd.nist.gov/vuln/detail/CVE-2021-41773' },
      { id: 'CVE-2021-42013', cvss: 9.8, severity: 'Critic', kev: true, epss: 0.97,
        affects: 'Apache httpd 2.4.49 și 2.4.50', fixed: '2.4.51',
        vuln: v => inRange(v, '2.4.49', '2.4.51'),
        summary: 'Fix incomplet pentru CVE-2021-41773; path traversal exploatabil până la RCE.',
        msf_module: 'exploit/multi/http/apache_normalize_path_rce',
        ref: 'https://nvd.nist.gov/vuln/detail/CVE-2021-42013' },
    ],
  },
  smb: {
    aliases: ['smb', 'microsoft-ds', 'netbios'], product: 'Windows SMB',
    cves: [
      { id: 'CVE-2017-0144', cvss: 8.1, severity: 'Înalt', kev: true, epss: 0.95,
        affects: 'Windows SMBv1 (MS17-010, EternalBlue)', fixed: 'Patch MS17-010',
        vuln: () => null,
        summary: 'Corupere de memorie în SMBv1; RCE neautentificat. Confirmă cu MS17-010.',
        msf_module: 'exploit/windows/smb/ms17_010_eternalblue',
        ref: 'https://nvd.nist.gov/vuln/detail/CVE-2017-0144' },
    ],
  },
  rdp: {
    aliases: ['rdp', 'ms-wbt-server'], product: 'Windows RDP',
    cves: [
      { id: 'CVE-2019-0708', cvss: 9.8, severity: 'Critic', kev: true, epss: 0.95,
        affects: 'RDP pe Windows 7/Server 2008 (BlueKeep)', fixed: 'Patch mai 2019',
        vuln: () => null,
        summary: 'Use-after-free preautentificare în RDP; RCE neautentificat, viermuibil.',
        msf_module: 'exploit/windows/rdp/cve_2019_0708_bluekeep_rce',
        ref: 'https://nvd.nist.gov/vuln/detail/CVE-2019-0708' },
    ],
  },
  ftp: {
    aliases: ['ftp', 'vsftpd'], product: 'FTP',
    cves: [
      { id: 'CVE-2011-2523', cvss: 9.8, severity: 'Critic', kev: false, epss: 0.80,
        affects: 'vsftpd 2.3.4 (backdoor în distribuția compromisă)', fixed: 'Reinstalare din sursă oficială',
        vuln: v => inRange(v, '2.3.4', '2.3.5'),
        summary: 'Backdoor care deschide un shell pe 6200. Afectează doar builduri compromise.',
        msf_module: 'exploit/unix/ftp/vsftpd_234_backdoor',
        ref: 'https://nvd.nist.gov/vuln/detail/CVE-2011-2523' },
    ],
  },
  redis: {
    aliases: ['redis'], product: 'Redis',
    cves: [
      { id: 'CVE-2022-0543', cvss: 10.0, severity: 'Critic', kev: true, epss: 0.94,
        affects: 'Redis prin sandbox Lua (pachete Debian/Ubuntu)', fixed: 'Actualizare pachet distribuție',
        vuln: () => null,
        summary: 'Evadare din sandboxul Lua; RCE. Deseori expus fără autentificare.',
        msf_module: 'exploit/linux/redis/redis_debian_sandbox_escape',
        ref: 'https://nvd.nist.gov/vuln/detail/CVE-2022-0543' },
    ],
  },
  mysql: {
    aliases: ['mysql', 'mariadb'], product: 'MySQL / MariaDB',
    cves: [
      { id: 'CVE-2012-2122', cvss: 5.9, severity: 'Mediu', kev: false, epss: 0.60,
        affects: 'MySQL/MariaDB cu memcmp vulnerabil', fixed: 'Actualizare furnizor',
        vuln: () => null,
        summary: 'Bypass de autentificare prin reîncercări; depinde de platformă.',
        msf_module: 'auxiliary/scanner/mysql/mysql_authbypass_hashdump',
        ref: 'https://nvd.nist.gov/vuln/detail/CVE-2012-2122' },
    ],
  },
};

const INDEX = Object.entries(KB).flatMap(([key, e]) => e.aliases.map(a => [a, key]));

export function serviceKey(service) {
  const s = String(service || '').toLowerCase();
  for (const [alias, key] of INDEX) if (s.includes(alias)) return key;
  return null;
}

// correlate(openResults, attachments): produce candidați CVE pentru porturile DESCHISE.
// Dacă inventarul importat declară o versiune pentru port, filtrăm pe intervalul vulnerabil;
// altfel marcăm candidatul drept ipoteză care necesită confirmarea serviciului și versiunii.
// lookups: rezultatele lookupCves (NVD live). Când există unul pentru produsul și versiunea
// portului, îl folosim în locul bazei offline; altfel revenim la baza offline.
export function correlate(openResults = [], attachments = [], lookups = []) {
  const declared = new Map();
  for (const a of attachments) if (a?.type === 'inventory') declared.set(a.port, { service: a.service, version: a.version });
  const findings = [];
  for (const r of openResults) {
    if (r.state !== 'open') continue;
    const inv = declared.get(r.port);
    const product = inv?.service || r.product, observed = inv?.version || r.version;
    const live = product && observed && lookups.find(l => !l.error && l.product?.toLowerCase() === String(product).toLowerCase() && l.version === observed);
    if (live) {
      for (const f of live.findings) findings.push({ ...f, port: r.port, product: live.product, version: live.version, online: true,
        source: `NVD live · ${inv ? 'versiune din inventar' : 'versiune din banner'}`,
        match: `versiunea ${live.version} în intervalul afectat din NVD (${f.affects}); de confirmat` });
      continue;
    }
    // Prioritate: inventarul declarat, apoi produsul identificat din banner, apoi ipoteza după port.
    const key = serviceKey(inv?.service || r.product || r.service);
    if (!key) continue;
    const entry = KB[key];
    const declaredVersion = inv?.version || r.version || null;
    const version = pv(declaredVersion);
    for (const c of entry.cves) {
      const decided = version ? c.vuln(version) : null;
      if (decided === false) continue; // versiune declarată în afara intervalului vulnerabil
      findings.push({
        port: r.port, product: entry.product,
        source: inv ? 'inventar declarat' : r.service_verified ? (r.version ? 'banner observat' : 'banner observat, fără versiune') : 'ipoteză după numărul portului',
        version: declaredVersion,
        cve: c.id, cvss: c.cvss, severity: c.severity, kev: c.kev, epss: c.epss,
        affects: c.affects, fixed: c.fixed, summary: c.summary,
        msf_module: c.msf_module, ref: c.ref,
        match: decided === true ? `versiune ${inv ? 'declarată' : 'anunțată în banner'} în intervalul vulnerabil (de confirmat)`
          : version ? `versiune ${inv ? 'declarată' : 'anunțată în banner'}; confirmă contextul`
          : 'posibil dacă serviciul și versiunea se confirmă',
      });
    }
  }
  // Prioritizare: KEV întâi, apoi CVSS, apoi EPSS.
  findings.sort((a, b) => Number(b.kev) - Number(a.kev) || b.cvss - a.cvss || (b.epss ?? 0) - (a.epss ?? 0));
  const top = findings.slice(0, 100);
  const summary = {
    ports_open: openResults.filter(r => r.state === 'open').length,
    ports_with_cve: new Set(top.map(f => f.port)).size,
    candidates: findings.length,
    kev: top.filter(f => f.kev).length,
    critical: top.filter(f => f.severity === 'Critic').length,
    online: findings.filter(f => f.online).length, // din toți candidații, nu doar din primii 100
  };
  return { summary, findings: top, truncated: findings.length - top.length };
}

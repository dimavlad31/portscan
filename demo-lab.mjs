// test-lab.mjs — mediu de test local pentru PortScope.
// Deschide câteva porturi TCP pe 127.0.0.1 ca să ai ținte reale de scanat, inclusiv
// un „Apache” pe 8080 pe care inventarul declarat îl pune la versiunea vulnerabilă 2.4.49.
//
// NU conține cod vulnerabil real: sunt doar listeneri inofensivi care răspund cu un text.
// „Vulnerabilitatea” este demonstrată prin INVENTARUL declarat (lab-inventory.json), pe care
// îl imporți în pagină la „Ce susțin probele?”. PortScope nu colectează bannere; versiunea
// vulnerabilă vine din inventar, apoi corelarea CVE o marchează ca Apache 2.4.49 → CVE-2021-41773/42013.
import net from 'node:net';
import http from 'node:http';
import fs from 'node:fs';

// Plasă de siguranță: scanările produc reset-uri de conexiune inofensive.
process.on('uncaughtException', e => { if (!['ECONNRESET', 'EPIPE'].includes(e.code)) { console.error(e); process.exit(1); } });

const target = '127.0.0.1';
// port -> serviciu și versiune, așa cum le-ar ști un administrator (pentru inventar).
const plan = [
  { port: 8080, service: 'Apache httpd', version: '2.4.49', http: true, banner: 'Apache/2.4.49 (Unix)' }, // Apache vulnerabil
  { port: 8000, service: 'Apache httpd', version: '2.4.58', http: true, banner: 'Apache/2.4.58' },         // Apache corectat
  { port: 22,   service: 'OpenSSH',      version: '9.6p1' },   // în intervalul regreSSHion
  { port: 6379, service: 'Redis',        version: '6.0.16' },  // Redis expus
  { port: 9000, service: 'Serviciu intern', version: '1.0' },  // deschis, dar fără CVE în bază
];

const opened = [], servers = [];
console.log('PortScope — mediu de test\n');
for (const item of plan) {
  try {
    const srv = item.http
      ? http.createServer((req, res) => { res.setHeader('Server', item.banner); res.end('PortScope lab\n'); })
      : net.createServer(s => { s.on('error', () => {}); s.write('PortScope lab\r\n'); s.end(); });
    srv.on('clientError', () => {});
    // La pornire, o eroare (ex. EADDRINUSE) respinge promisiunea și portul e sărit.
    await new Promise((resolve, reject) => { srv.once('error', reject); srv.listen(item.port, target, resolve); });
    // După listen reușit, ignorăm erorile de runtime (reset-uri de la scanner) ca să nu cadă mediul.
    srv.on('error', () => {});
    servers.push(srv); opened.push(item);
    console.log(`  deschis  ${target}:${String(item.port).padEnd(5)}  ${item.service} ${item.version}`);
  } catch (e) {
    console.log(`  sărit    ${target}:${String(item.port).padEnd(5)}  (${e.code || e.message}) — probabil deja folosit`);
  }
}

const inventory = opened.map(i => ({ type: 'inventory', target, port: i.port, service: i.service, version: i.version }));
fs.writeFileSync(new URL('./lab-inventory.json', import.meta.url), JSON.stringify(inventory, null, 2));
console.log(`\n${opened.length} porturi deschise pe ${target}. Inventar scris în lab-inventory.json`);
console.log('Scanează un interval care le acoperă, de exemplu 1-10000.');
console.log('Oprește mediul cu Ctrl+C.');

for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => { for (const s of servers) s.close(); process.exit(0); });

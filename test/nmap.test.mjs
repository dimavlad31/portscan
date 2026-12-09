import {test} from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {toPortSpec,synScan,nmapScan,NMAP_FLAGS} from '../src/nmap.mjs';

test('toPortSpec compactează porturile în intervale scurte',()=>{
  assert.equal(toPortSpec([22,80,443]),'22,80,443');
  assert.equal(toPortSpec([1,2,3,4,5]),'1-5');
  assert.equal(toPortSpec([22,80,81,82,443,1000,1001]),'22,80-82,443,1000-1001');
  assert.equal(toPortSpec(Array.from({length:65535},(_,i)=>i+1)),'1-65535');
});

// nmap fals: emite XML/stderr și un cod de ieșire, fără să ruleze nimic.
function fakeNmap(xml,{code=0,stderr=''}={}){
  return ()=>{const ch=new EventEmitter();ch.stdout=new EventEmitter();ch.stderr=new EventEmitter();ch.kill=()=>{};
    queueMicrotask(()=>{if(xml)ch.stdout.emit('data',Buffer.from(xml));if(stderr)ch.stderr.emit('data',Buffer.from(stderr));ch.emit('close',code);});
    return ch;};
}
const XML=`<?xml version="1.0"?><nmaprun><host><ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack" reason_ttl="64"/><service name="ssh"/></port>
<port protocol="tcp" portid="23"><state state="closed" reason="reset" reason_ttl="64"/></port>
<port protocol="tcp" portid="80"><state state="filtered" reason="no-response" reason_ttl="0"/><service name="http"/></port>
</ports></host></nmaprun>`;

test('synScan parsează stările nmap în modelul PortScope (open/closed/inconclusive)',async()=>{
  const r=await synScan({target:'127.0.0.1',ports:[22,23,80],request:fakeNmap(XML)});
  assert.equal(r.length,3);
  const byPort=Object.fromEntries(r.map(x=>[x.port,x]));
  assert.equal(byPort[22].state,'open');assert.equal(byPort[22].nmap_state,'open');
  assert.equal(byPort[23].state,'closed');assert.equal(byPort[23].nmap_state,'closed');
  assert.equal(byPort[80].state,'inconclusive');assert.equal(byPort[80].nmap_state,'filtered'); // filtered → inconclusive, păstrat în dovadă
  assert.ok(r.every(x=>x.engine==='syn'&&/nmap -sS/.test(x.evidence)));
});

test('serviceHint are prioritate la numele serviciului afișat',async()=>{
  const r=await synScan({target:'127.0.0.1',ports:[22],request:fakeNmap(XML),serviceHint:p=>p===22?'SSH':null});
  assert.equal(r.find(x=>x.port===22).service,'SSH');
});

test('lipsa privilegiilor dă un mesaj clar, nu un rezultat gol tăcut',async()=>{
  await assert.rejects(
    ()=>synScan({target:'127.0.0.1',ports:[22],request:fakeNmap('',{code:1,stderr:'You requested a scan type which requires root privileges.'})}),
    /privilegii|Administrator/);
});

test('extraports: porturile nelistate primesc starea comprimată de nmap (fără rezultate parțiale)',async()=>{
  const xml=`<?xml version="1.0"?><nmaprun><host><ports>
<extraports state="closed" count="3"><extrareasons reason="resets" count="3"/></extraports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh"/></port>
</ports></host></nmaprun>`;
  const r=await synScan({target:'127.0.0.1',ports:[22,23,24,25],request:fakeNmap(xml)});
  assert.equal(r.length,4); // toate cele 4 porturi cerute au o stare
  const byPort=Object.fromEntries(r.map(x=>[x.port,x]));
  assert.equal(byPort[22].state,'open');
  for(const p of [23,24,25]){assert.equal(byPort[p].state,'closed');assert.match(byPort[p].evidence,/extraports/);}
});

test('nmapScan folosește flagul corect per motor și îl notează în dovadă',async()=>{
  const seen={};
  const rec=flag=>(cmd,args)=>{seen[flag]=args;const ch=new EventEmitter();ch.stdout=new EventEmitter();ch.stderr=new EventEmitter();ch.kill=()=>{};
    queueMicrotask(()=>{ch.stdout.emit('data',Buffer.from(XML));ch.emit('close',0);});return ch;};
  for(const engine of ['syn','xmas','ack','udp']){
    const r=await nmapScan({engine,target:'127.0.0.1',ports:[22,23,80],request:rec(NMAP_FLAGS[engine])});
    assert.ok(seen[NMAP_FLAGS[engine]].includes(NMAP_FLAGS[engine])); // flagul apare în argumentele nmap
    assert.ok(r.every(x=>x.engine===engine&&x.evidence.includes('nmap '+NMAP_FLAGS[engine])));
  }
});

test('UDP: parsează porturile protocol="udp", open|filtered → neconcludent, marchează protocolul',async()=>{
  const xml=`<?xml version="1.0"?><nmaprun><host><ports>
<port protocol="udp" portid="53"><state state="open" reason="udp-response"/><service name="domain"/></port>
<port protocol="udp" portid="161"><state state="open|filtered" reason="no-response"/><service name="snmp"/></port>
<port protocol="udp" portid="162"><state state="closed" reason="port-unreach"/></port>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http"/></port>
</ports></host></nmaprun>`;
  const r=await nmapScan({engine:'udp',target:'127.0.0.1',ports:[53,161,162],request:fakeNmap(xml)});
  assert.equal(r.length,3); // numai porturile udp, nu și cel tcp care s-ar fi strecurat în XML
  const byPort=Object.fromEntries(r.map(x=>[x.port,x]));
  assert.equal(byPort[53].state,'open');assert.equal(byPort[53].protocol,'udp');assert.equal(byPort[53].service,'domain');
  assert.equal(byPort[161].state,'inconclusive');assert.equal(byPort[161].nmap_state,'open|filtered');
  assert.equal(byPort[162].state,'closed');
  assert.ok(r.every(x=>x.protocol==='udp'&&/nmap -sU/.test(x.evidence)));
  assert.equal(byPort[80],undefined); // portul tcp nu este cules de parserul udp
});

test('Xmas: open|filtered devine neconcludent, closed rămâne închis',async()=>{
  const xml=`<?xml version="1.0"?><nmaprun><host><ports>
<port protocol="tcp" portid="80"><state state="open|filtered" reason="no-response"/></port>
<port protocol="tcp" portid="81"><state state="closed" reason="reset"/></port>
</ports></host></nmaprun>`;
  const r=await nmapScan({engine:'xmas',target:'127.0.0.1',ports:[80,81],request:fakeNmap(xml)});
  const byPort=Object.fromEntries(r.map(x=>[x.port,x]));
  assert.equal(byPort[80].state,'inconclusive');assert.equal(byPort[80].nmap_state,'open|filtered');
  assert.equal(byPort[81].state,'closed');
});

test('lot gol nu pornește nmap',async()=>{
  let called=false;
  const r=await synScan({target:'127.0.0.1',ports:[],request:()=>{called=true;}});
  assert.deepEqual(r,[]);assert.equal(called,false);
});

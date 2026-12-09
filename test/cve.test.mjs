import {test} from 'node:test';
import assert from 'node:assert/strict';
import {correlate,serviceKey} from '../src/cve.mjs';

test('serviceKey mapează ipotezele de serviciu la familia corectă',()=>{
  assert.equal(serviceKey('HTTP'),'http');
  assert.equal(serviceKey('HTTPS'),'http');
  assert.equal(serviceKey('SSH'),'ssh');
  assert.equal(serviceKey('SMB'),'smb');
  assert.equal(serviceKey('Necunoscut'),null);
});

test('corelarea produce candidați doar pentru porturile deschise, prioritizați KEV apoi CVSS',()=>{
  const results=[
    {port:80,state:'open',service:'HTTP'},
    {port:22,state:'open',service:'SSH'},
    {port:3000,state:'closed',service:'Necunoscut'},
    {port:9999,state:'open',service:'Necunoscut'},
  ];
  const {summary,findings}=correlate(results);
  assert.equal(summary.ports_open,3);
  // portul închis și cel fără mapare nu produc candidați
  assert.ok(findings.every(f=>[80,22].includes(f.port)));
  // KEV primul (Apache CVE-urile au kev:true)
  assert.equal(findings[0].kev,true);
  // ordonare descrescătoare după (kev, cvss)
  for(let i=1;i<findings.length;i++){
    const a=findings[i-1],b=findings[i];
    assert.ok(Number(a.kev)>Number(b.kev)||(a.kev===b.kev&&a.cvss>=b.cvss));
  }
  // niciun candidat nu pretinde confirmare sau execuție
  assert.ok(findings.every(f=>/posibil|de confirmat|confirmă/.test(f.match)));
});

test('versiunea declarată în inventar filtrează candidații pe interval',()=>{
  const open=[{port:80,state:'open',service:'HTTP'}];
  // Apache 2.4.49 este în intervalul vulnerabil pentru CVE-2021-41773/42013
  const vulnerable=correlate(open,[{type:'inventory',port:80,service:'Apache httpd',version:'2.4.49'}]);
  assert.ok(vulnerable.findings.some(f=>f.cve==='CVE-2021-41773'));
  assert.ok(vulnerable.findings.every(f=>f.source==='inventar declarat'&&f.version==='2.4.49'));
  // Apache 2.4.62 este în afara intervalului: niciun candidat de versiune
  const patched=correlate(open,[{type:'inventory',port:80,service:'Apache httpd',version:'2.4.62'}]);
  assert.equal(patched.findings.length,0);
});

test('OpenSSH: sufixul pN contează (9.3p2 corectează CVE-2023-38408, regreSSHion rămâne)',()=>{
  const open=[{port:22,state:'open',service:'SSH'}];
  const ids=version=>correlate(open,[{type:'inventory',port:22,service:'OpenSSH',version}]).findings.map(f=>f.cve).sort();
  assert.deepEqual(ids('9.3p2'),['CVE-2024-6387']);                   // 9.3p2 este versiunea corectată pentru 38408
  assert.deepEqual(ids('9.3p1'),['CVE-2023-38408','CVE-2024-6387']);
  assert.deepEqual(ids('8.4p1'),['CVE-2023-38408']);                  // sub regreSSHion
  assert.deepEqual(ids('9.8p1'),[]);                                  // ambele corectate
});

test('referința la modulul Metasploit este doar text, nu o execuție',()=>{
  const {findings}=correlate([{port:445,state:'open',service:'SMB'}]);
  const eternalblue=findings.find(f=>f.cve==='CVE-2017-0144');
  assert.ok(eternalblue);
  assert.equal(typeof eternalblue.msf_module,'string');
  // câmpul este o referință, nu un apel; corelarea nu are efecte de rețea
});

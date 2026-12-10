import {checkLocalModel,partitionPorts,runScanAgent,runBatchScanAgent,runCveAgent} from './local-agents.mjs';
import {cpeFor} from './cve-online.mjs';
import {pv} from './cve.mjs';
import {balancedPartitions,describePorts,scanPool,summarizeResults} from './scanning.mjs';
import {correlate} from './cve.mjs';
import {nmapScan,NMAP_FLAGS} from './nmap.mjs';
import {setMaxListeners} from 'node:events';
import {enrich} from './banner.mjs';

export const BANNER_LIMIT=256;
// Faza de banner grabbing: câte o conexiune completă pe fiecare port TCP deschis, cel mult 8 simultan.
// Lipsește dacă job-ul a dezactivat-o, dacă motorul e UDP sau dacă nu s-a injectat funcția `grab`.
async function grabBanners(j,{grab,log,save,signal}){
  if(!grab||j.banners===false||j.engine==='udp')return;
  const open=j.results.map((r,i)=>[r,i]).filter(([r])=>r.state==='open'&&(r.protocol||'tcp')==='tcp');
  if(!open.length)return;
  const todo=open.slice(0,BANNER_LIMIT);
  log(j,'Analist servicii',`Banner grabbing pe ${todo.length} porturi TCP deschise (conexiune completă, ascultare pasivă, apoi o singură cerere HEAD / INFO; TLS dacă e nevoie).`+(open.length>todo.length?` ${open.length-todo.length} porturi peste limita de ${BANNER_LIMIT} rămân neinterogate.`:'')+(['syn','xmas'].includes(j.engine)?' Atenție: această fază deschide conexiuni TCP complete, vizibile pentru aplicație, spre deosebire de scanarea half-open.':''));
  let cursor=0,identified=0,received=0;
  await Promise.all(Array.from({length:Math.min(8,todo.length)},async()=>{
    while(cursor<todo.length&&!signal.aborted){
      const [r,i]=todo[cursor++];
      try{
        const g=await grab(j.target,r.port,signal);
        j.results[i]=enrich(r,g);
        if(g.banner)received++;if(j.results[i].service_verified)identified++;
      }catch(e){if(signal.aborted)return;j.results[i]={...r,banner:null,banner_error:e.message};}
    }
  }));
  j.stats.banners_received=received;j.stats.banners_identified=identified;
  log(j,'Analist servicii',`Bannere primite: ${received}/${todo.length}; servicii identificate: ${identified}.`);save(j);
}

// Căutare CVE online pentru serviciile cu produs și versiune cunoscute (banner sau inventar).
// Cu Ollama, decide un agent prin tool calling ce caută; serviciile pe care le sare sunt
// completate de backend, ca raportul să nu depindă de cât de harnic e modelul.
async function onlineCves(j,{lookupCves,log,save,signal}){
  if(!lookupCves||j.cve_online===false)return;
  const declared=new Map((j.attachments||[]).filter(a=>a?.type==='inventory').map(a=>[a.port,a]));
  const groups=new Map(),skipped=[];
  for(const r of j.results){
    if(r.state!=='open'||(r.protocol||'tcp')!=='tcp')continue;
    const inv=declared.get(r.port);const product=inv?.service||r.product,version=inv?.version||r.version;
    if(!product||!pv(version)){if(r.service_verified)skipped.push(`${r.port} (${r.service}: fără versiune)`);continue;}
    if(!cpeFor(product)){skipped.push(`${r.port} (${product}: fără corespondență CPE)`);continue;}
    const key=product+'|'+version;if(!groups.has(key))groups.set(key,{product,version,ports:[]});groups.get(key).ports.push(r.port);
  }
  if(skipped.length)log(j,'Agent CVE',`Fără căutare online pentru: ${skipped.slice(0,10).join(', ')}${skipped.length>10?' …':''}. Rămâne corelarea offline.`);
  const services=[...groups.values()];
  if(!services.length){log(j,'Agent CVE','Niciun serviciu cu produs și versiune cunoscute; căutarea online este omisă.');return;}
  log(j,'Agent CVE',`Căutare CVE online pentru ${services.length} servicii (NVD API 2.0 + FIRST EPSS). Spre internet pleacă doar identificatorul CPE al produsului și ID-urile CVE, nu adresa țintei.`);
  const lookups=[];
  const lookup=async s=>{
    let r;try{r=await lookupCves(s,signal);}catch(e){if(signal.aborted)throw e;r={product:s.product,version:s.version,findings:[],error:e.message};}
    r.ports=s.ports;
    log(j,'Agent CVE',r.error?`${s.product} ${s.version}: ${r.error}`:`${s.product} ${s.version}: ${r.findings.length} CVE-uri potrivite (${r.findings.filter(f=>f.kev).length} în KEV) · NVD ${r.stale?`din cache vechi (${r.fetched_at?.slice(0,10)}; rețea indisponibilă)`:r.cache?'din cache':'live'}.`);
    lookups.push(r);return r;
  };
  let remaining=services;
  if(j.provider==='ollama'){
    try{
      const res=await runCveAgent({services,lookup,signal,model:j.model,onEvent:m=>log(j,'Agent CVE',m)});
      j.cve_agent={decisions:res.decisions,skipped:res.skipped};
      remaining=services.filter(s=>res.skipped.includes(`${s.product} ${s.version}`));
      if(remaining.length)log(j,'Agent CVE',`Agentul nu a căutat ${remaining.length} servicii; backendul le completează automat.`);
    }catch(e){if(signal.aborted)throw e;log(j,'Agent CVE','Agent oprit: '+e.message+'; căutare deterministă.');remaining=services.filter(s=>!lookups.some(l=>l.product===s.product&&l.version===s.version));}
  }
  for(const s of remaining){signal.throwIfAborted();await lookup(s);}
  j.cve_lookups=lookups;save(j);
}

export async function runJob(j,{probe,save,log,ai,controller,serviceHint,grab,lookupCves}) {
  const signal=controller.signal;setMaxListeners(64,signal);
  let lastSave=Date.now();
  // Reîncercare pe rezultate neconcludente: a doua probă TCP connect cu timeout mai lung,
  // de cel mult j.retries ori. Separă porturile filtrate de ținta temporar indisponibilă;
  // nu este o tehnică de evaziune și nu trimite pachete brute (net nu poate).
  const perform=async(port,record)=>{
    j.stats.active=(j.stats.active||0)+1;j.stats.peak_connections=Math.max(j.stats.peak_connections||0,j.stats.active);
    try{
      let result=await probe(j.target,port,signal);let attempt=1;
      while(result.state==='inconclusive'&&attempt<=(j.retries||0)&&!signal.aborted){
        result=await probe(j.target,port,signal,1000+attempt*1500);attempt++;
      }
      if(attempt>1){result.attempts=attempt;result.evidence+=` (${attempt} încercări)`;j.stats.retried=(j.stats.retried||0)+1;}
      observe(result,record);return result;
    }
    finally{j.stats.active--;}
  };
  const observe=(result,record)=>{
    if(result.state==='cancelled')return;
    j.results.push({...result,...(record?{agent:record.role}:{})});
    j.stats.scanned++;j.stats[result.state]++;
    if(record)record.scanned++;
    if(j.results.length%4096===0){log(j,'Scanner TCP',`Progres: ${j.results.length}/${j.ports.length} porturi verificate.`);lastSave=Date.now();}
    else if(Date.now()-lastSave>=1000){save(j);lastSave=Date.now();}
  };
  try {
    if(j.provider==='ollama'){
      log(j,'Sistem','Verificare model Ollama local și suport pentru unelte.');
      try{j.model=(await checkLocalModel(j.model,signal)).model;}
      catch(e){throw new Error('AI local indisponibil: '+e.message+' Scanarea nu pornește automat fără agent.');}
    }
    j.phase=0;
    log(j,'Planificator',`Țintă validată: ${j.target}. ${describePorts(j.ports)}. `+(NMAP_FLAGS[j.engine]?`Motor nmap ${NMAP_FLAGS[j.engine]}; nmap gestionează ritmul și retransmisiile.`:`TCP connect activ, maximum ${j.concurrency} conexiuni simultane, timeout 1000 ms.`));
    if(j.ai_enabled){try{j.plan=await ai(j,'Planificator',{target:j.target,allocation:describePorts(j.ports),count:j.ports.length,agents:j.agent_count,max_connections:j.concurrency,method:'Plan fix: scanare TCP connect activă, loturi disjuncte în paralel. Numele serviciilor nu se confirmă. Explică limitele.'},signal);}catch(e){if(signal.aborted)throw e;log(j,'Planificator',e.message+'; continuăm cu alocarea fixă.');}}
    j.phase=1;save(j);
    const nmapEngine=['syn','xmas','ack','udp'].includes(j.engine); // altfel → connect (implicit)
    const flag=NMAP_FLAGS[j.engine]||'';
    const engLabel={syn:'SYN',xmas:'XMAS',ack:'ACK',udp:'UDP'}[j.engine]||'nmap';
    // Registrul local de porturi este TCP; nu-l aplicăm la UDP ca să nu etichetăm greșit serviciile
    // (și, prin corelarea CVE, să producem candidați TCP falși). nmap oferă numele de serviciu UDP.
    const nmapServiceHint=j.engine==='udp'?undefined:serviceHint;
    if(j.engine==='xmas')log(j,'Sistem','Atenție: scanarea Xmas (-sX) nu funcționează pe ținte Windows (RFC 793 neurmat → toate porturile apar închise). Utilă pe ținte Unix/Linux sau pentru a demonstra această limită.');
    if(j.engine==='udp')log(j,'Sistem','Atenție: scanarea UDP (-sU) este lentă (nmap limitează ritmul) și multe porturi rămân open|filtered (neconcludent): fără răspuns nu distinge un serviciu tăcut de un port filtrat. Numele serviciilor provin din nmap, nu din registrul TCP.');
    if(j.provider==='ollama'){
      // Agenții decid prin tool calling. Unealta rulează connect (per-port) sau nmap (pe lot), după engine.
      const branches=(nmapEngine||j.ports.length>32)?balancedPartitions(j.ports,j.agent_count):partitionPorts(j.ports);
      const perAgent=Math.max(1,Math.floor(j.concurrency/branches.length));
      j.branches=branches.map(b=>({role:nmapEngine?b.role.replace('TCP',engLabel):b.role,ports:b.ports,status:'waiting',scanned:0,connections:nmapEngine?null:perAgent}));
      if(nmapEngine)j.stats.peak_connections=null;
      log(j,'Sistem',nmapEngine
        ?`${branches.length} agenți cu tool calling; unealta scan_assigned_ports rulează nmap ${flag} pe lotul fix. nmap gestionează ritmul și retransmisiile (--max-retries ${j.retries}).`
        :`${branches.length} agenți programați în paralel; maximum ${perAgent} conexiuni per agent, plafon global ${j.concurrency}. Inferența este programată de Ollama pe modelul comun.`);
      await Promise.all(branches.map(async(branch,index)=>{
        const record=j.branches[index];record.status='running';
        log(j,record.role,`Context separat; lot alocat: ${describePorts(branch.ports)}.`+(nmapEngine?` Unealtă: scan_assigned_ports → nmap ${flag}.`:''));
        try{
          let result;
          if(nmapEngine){
            // Unealta agentului execută nmap pe lotul fix; agentul doar o autorizează.
            const batchScan=async lot=>{const results=await nmapScan({engine:j.engine,target:j.target,ports:lot,signal,maxRetries:j.retries,serviceHint:nmapServiceHint});for(const r of results)observe(r,record);return results;};
            result=await runBatchScanAgent({role:record.role,ports:branch.ports,target:j.target,model:j.model,signal,onEvent:message=>log(j,record.role,message),batchScan});
          }else{
            const execute=branch.ports.length>32?runBatchScanAgent:runScanAgent;
            result=await execute({...branch,target:j.target,model:j.model,concurrency:perAgent,signal,onEvent:message=>log(j,record.role,message),scan:port=>perform(port,record)});
          }
          const remaining=Array.isArray(result.unscanned)?result.unscanned.length:result.unscanned;
          Object.assign(record,{status:remaining?'partial':'completed',decisions:result.decisions,unscanned_count:remaining});
          log(j,record.role,`${record.scanned}/${branch.ports.length} porturi verificate prin unealtă.`);
        }catch(e){record.status=signal.aborted?'cancelled':'failed';record.error=signal.aborted?'Oprit de utilizator.':e.message;record.unscanned_count=branch.ports.length-record.scanned;log(j,record.role,'Agent oprit: '+record.error);}
      }));
    }else if(nmapEngine){
      // Fără agenți AI: scanare nmap deterministă, câte un proces per lot disjunct.
      const branches=balancedPartitions(j.ports,Math.min(j.agent_count,Math.max(1,j.ports.length)));
      j.branches=branches.map(b=>({role:b.role.replace('TCP',engLabel),ports:b.ports,status:'waiting',scanned:0,connections:null}));
      j.stats.peak_connections=null;
      log(j,'Sistem',`Motor nmap ${flag}. ${branches.length} loturi disjuncte în paralel; nmap gestionează ritmul și retransmisiile (--max-retries ${j.retries}).`);
      let firstError=null;
      await Promise.all(branches.map(async(branch,index)=>{
        const record=j.branches[index];record.status='running';
        log(j,record.role,`Lot alocat: ${describePorts(branch.ports)}. nmap ${flag}.`);
        try{
          const results=await nmapScan({engine:j.engine,target:j.target,ports:branch.ports,signal,maxRetries:j.retries,serviceHint:nmapServiceHint});
          for(const r of results)observe(r,record);
          record.unscanned_count=branch.ports.length-record.scanned;
          record.status=record.unscanned_count?'partial':'completed';
          log(j,record.role,`${record.scanned}/${branch.ports.length} porturi raportate de nmap.`);
        }catch(e){record.status=signal.aborted?'cancelled':'failed';record.error=signal.aborted?'Oprit de utilizator.':e.message;record.unscanned_count=branch.ports.length-record.scanned;log(j,record.role,'nmap oprit: '+record.error);if(!signal.aborted)firstError??=e;}
      }));
      if(firstError&&j.results.length===0)throw firstError;
    }else{
      await scanPool(j.ports,j.concurrency,signal,port=>perform(port));
    }
    signal.throwIfAborted();
    await grabBanners(j,{grab,log,save,signal});
    signal.throwIfAborted();
    j.phase=2;log(j,'Analist servicii',j.stats.banners_identified?'Corelare cu bannerele observate; porturile fără banner rămân ipoteze după număr.':'Corelare cu registrul local de porturi. Numele serviciilor sunt ipoteze.');
    const summary=summarizeResults(j.results,j.ports.length);
    await onlineCves(j,{lookupCves,log,save,signal});
    j.cve=correlate(j.results.filter(r=>r.state==='open'),j.attachments,j.cve_lookups);
    log(j,'Analist servicii',`Corelare CVE${!j.cve.summary.online?' offline':j.cve.summary.online===j.cve.summary.candidates?' din NVD live':` (${j.cve.summary.online} din NVD live, restul din baza offline)`}: ${j.cve.summary.candidates} candidați pentru ${j.cve.summary.ports_with_cve} porturi deschise (${j.cve.summary.kev} în KEV). Doar lookup, fără exploatare.`);
    j.analysis=`${j.stats.scanned}/${j.ports.length} porturi verificate. Deschise: ${j.stats.open}; închise: ${j.stats.closed}; neconcludente: ${j.stats.inconclusive}. Reîncercate: ${j.stats.retried||0}. ${j.stats.banners_received==null?'Nu s-au colectat bannere sau versiuni.':`Bannere primite: ${j.stats.banners_received}; servicii identificate din banner: ${j.stats.banners_identified}.`} Detecția de către firewall necesită loguri independente.`;
    const cveForAI=j.cve.findings.slice(0,8).map(f=>({port:f.port,product:f.product,cve:f.cve,severity:f.severity,kev:f.kev,match:f.match}));
    if(j.ai_enabled){try{j.analysis_ai=await ai(j,'Analist servicii',{observed_summary:summary,cve_candidates:cveForAI,method:'TCP connect activ, urmat de banner grabbing pe porturile deschise. Când service_verified este true, serviciul și versiunea provin din bannerul anunțat de serviciu (poate fi modificat de administrator); altfel service_hint este o ipoteză după port. Candidații CVE provin din NVD live (potrivire pe versiune) sau din baza offline; sunt ipoteze care necesită confirmarea serviciului și versiunii; nu confirma exploatabilitatea și nu propune lansarea de module.',sample_limit:32},signal);}catch(e){if(signal.aborted)throw e;log(j,'Analist servicii',e.message);}}
    j.phase=3;log(j,'Autor raport','Pregătire raport: sumar complet, porturi deschise, limite și jurnal. JSON păstrează toate probele.');
    if(j.ai_enabled){try{j.summary_ai=await ai(j,'Autor raport',{analysis:j.analysis,observed_summary:summary,cve_candidates:cveForAI,task:'Concluzii și recomandări defensive (patch, restricționare acces), fără a confirma identitatea serviciilor sau exploatabilitatea CVE-urilor și fără a propune lansarea de exploit.'},signal);}catch(e){if(signal.aborted)throw e;log(j,'Autor raport',e.message);}}
    signal.throwIfAborted();
    j.status=j.results.length===j.ports.length?'completed':'partial';j.phase=4;
    log(j,'Autor raport',j.status==='completed'?'Raport final disponibil pentru descărcare.':'Raport parțial; unele porturi nu au fost verificate de agenți.');
  }catch(e){j.status=signal.aborted?'cancelled':'failed';log(j,'Sistem',signal.aborted?'Execuție anulată; probele finalizate sunt păstrate.':e.message);}
  finally{j.finished=new Date().toISOString();save(j);}
}

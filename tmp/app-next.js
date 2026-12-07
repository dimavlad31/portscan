const $=id=>document.getElementById(id);
let current=null,timer=null,configuration=null,page=1,generation=0;
const statuses={running:'ÎN EXECUȚIE',completed:'FINALIZAT',partial:'PARȚIAL',cancelled:'OPRIT',failed:'EROARE',interrupted:'ÎNTRERUPT'};
const states={open:'Deschis',closed:'Închis',inconclusive:'Neconcludent'};
const number=n=>Number(n||0).toLocaleString('ro-RO');
async function api(url,options){const res=await fetch(url,options);const data=await res.json();if(!res.ok)throw new Error(data.error||'Eroare de server');return data;}
function el(tag,text,cls){const e=document.createElement(tag);e.textContent=text;if(cls)e.className=cls;return e;}
function render(j){
  current=j;const running=j.status==='running',s=j.stats;
  $('start').disabled=running;$('cancel').hidden=!running;
  for(const id of ['target','profile','ports','authorized','agent-count','concurrency'])$(id).disabled=running;
  $('run-status').textContent=statuses[j.status]||j.status;
  $('metric-scanned').textContent=number(s.scanned);$('metric-open').textContent=number(s.open);
  $('metric-progress').textContent=`din ${number(j.ports_count)} porturi selectate`;
  $('metric-duration').textContent=((new Date(j.finished||Date.now())-new Date(j.started))/1000).toFixed(1)+' s';
  $('metric-tokens').textContent=number(j.ai_calls.reduce((sum,c)=>sum+(c.total_tokens||0),0));
  $('ai-mode').textContent=j.provider==='ollama'?'Tokeni locali · Ollama':j.ai_enabled?'Consum raportat de API':'Mod fără AI · fără apeluri API';
  $('scan-progress').max=j.ports_count;$('scan-progress').value=s.scanned;
  $('progress-label').textContent=`${(s.scanned/j.ports_count*100).toFixed(1)}% · ${number(s.scanned)}/${number(j.ports_count)} · ${s.active||0} conexiuni active · vârf ${s.peak_connections||0}`;
  for(const item of document.querySelectorAll('.agent')){const n=Number(item.dataset.phase),done=j.phase>n;item.classList.toggle('done',done);item.classList.toggle('current',running&&j.phase===n);item.querySelector('.agent-state').textContent=done?'Finalizat':running&&j.phase===n?'În lucru':running?'În așteptare':'Neexecutat';}
  const logs=$('logs');logs.replaceChildren();
  for(const event of j.events){const line=el('div','');line.append(el('span',new Date(event.at).toLocaleTimeString('ro-RO'),'log-time'),el('span',event.role+' · ','log-role'),document.createTextNode(event.message));logs.append(line);}
  logs.scrollTop=logs.scrollHeight;$('event-count').textContent=j.events.length+' evenimente';
  $('result-subtitle').textContent=`${j.target} · ${new Date(j.started).toLocaleString('ro-RO')} · Închise: ${number(s.closed)} · Neconcludente: ${number(s.inconclusive)} · Servicii presupuse`;
  $('analysis').hidden=!(j.analysis||j.analysis_ai||j.summary_ai);
  $('analysis').textContent=[j.analysis,(j.analysis_ai||j.summary_ai)&&'Textul AI necesită verificare. Tabelul conține probele măsurate; numele serviciilor rămân ipoteze.',j.analysis_ai&&'Analiză AI\n'+j.analysis_ai,j.summary_ai&&'Concluzii AI\n'+j.summary_ai].filter(Boolean).join('\n\n');
  $('agent-branches').hidden=!j.branches?.length;
  $('agent-branches').textContent=(j.branches||[]).map(b=>`${b.role} · ${statuses[b.status]||b.status}\nLot: ${b.allocation} · Verificate: ${number(b.scanned??b.ports_count-(b.unscanned_count||0))}/${number(b.ports_count)} · Conexiuni: ${b.connections||1}${b.error?'\n'+b.error:''}`).join('\n\n');
  $('token-details').hidden=!j.ai_enabled;
  $('token-details').textContent=j.ai_calls.map(c=>`${c.role}: ${c.input_tokens??'n/a'} input + ${c.output_tokens??'n/a'} output = ${c.total_tokens??'n/a'} tokeni · ${c.model} · ${c.status}`).join('\n')+(j.provider==='ollama'?'\nTokeni raportați de Ollama local. Modelul primește sumare limitate, nu lista completă a probelor.':'\nDoar consumul primit prin API este înregistrat.');
  $('pdf-download').hidden=running;$('json-download').hidden=running;
  $('pdf-download').href=`/api/jobs/${j.id}/pdf`;$('json-download').href=`/api/jobs/${j.id}/json`;
  $('results-toolbar').hidden=false;
}
async function rows(){
  if(!current)return;const id=current.id,requestedPage=page,filter=$('result-filter').value;
  const data=await api(`/api/jobs/${id}/results?state=${filter}&page=${requestedPage}`);
  if(current?.id!==id||requestedPage!==page||filter!==$('result-filter').value)return;
  $('results').replaceChildren();
  for(const r of data.results){const row=document.createElement('tr'),state=document.createElement('td');state.append(el('span',states[r.state]||r.state,'state '+r.state));const service=el('td',r.service);service.title=r.confidence;row.append(el('td',r.port+' / TCP'),state,service,el('td',r.evidence),el('td',r.latency_ms+' ms'));$('results').append(row);}
  const pages=Math.max(1,Math.ceil(data.total/data.page_size));
  $('page-label').textContent=`Pagina ${page}/${pages} · ${number(data.total)} rezultate`;
  $('page-prev').disabled=page<=1;$('page-next').disabled=page>=pages;
  $('results-empty').hidden=data.results.length>0;$('results-wrap').hidden=!data.results.length;
  $('results-empty').querySelector('h3').textContent=current.stats.scanned?'Niciun port pentru acest filtru.':'Scanarea nu a produs încă rezultate.';
  $('results-empty').querySelector('p').textContent='Tabelul afișează maximum 100 de rânduri pe pagină. Exportul JSON conține toate probele.';
}
async function history(){
  const jobs=await api('/api/jobs');const list=$('history-list');list.replaceChildren();
  if(!jobs.length)list.append(el('p','Nicio execuție salvată.','muted'));
  for(const j of jobs){const row=el('button','','history-row');row.type='button';row.append(el('span',j.target,'history-target'),el('span',number(j.stats.scanned)+'/'+number(j.ports_count)+' porturi'),el('span',statuses[j.status]||j.status,'chip'),el('span',new Date(j.started).toLocaleString('ro-RO'),'history-date'));row.onclick=()=>{if(current?.status==='running'&&current.id!==j.id){$('form-error').textContent='Așteaptă sau oprește execuția activă înainte de a deschide istoricul.';return;}openJob(j.id);};list.append(row);}return jobs;
}
async function openJob(id){
  clearTimeout(timer);const own=++generation;page=1;
  async function poll(){try{const j=await api('/api/jobs/'+id+'?compact=1');if(own!==generation)return;
    if(current?.id!==id)$('result-filter').value=j.ports_count>256?'open':'all';
    render(j);await rows();if(own!==generation)return;if(j.status==='running')timer=setTimeout(poll,1000);else await history();
  }catch(e){if(own===generation)$('form-error').textContent=e.message;}}
  await poll();
}
$('profile').onchange=()=>{const profiles={all:'1-65535',web:'80,443,8000,8080,8443,8787',common:'21,22,25,53,80,110,143,443,445,1433,3306,3389,5432,6379,8080,8787'};if(profiles[$('profile').value])$('ports').value=profiles[$('profile').value];};
$('ports').oninput=()=>$('profile').value='custom';
$('result-filter').onchange=()=>{page=1;rows().catch(e=>$('form-error').textContent=e.message);};
$('page-prev').onclick=()=>{if(page>1){page--;rows().catch(e=>$('form-error').textContent=e.message);}};
$('page-next').onclick=()=>{page++;rows().catch(e=>$('form-error').textContent=e.message);};
$('scan-form').onsubmit=async e=>{e.preventDefault();$('form-error').textContent='';$('start').disabled=true;clearTimeout(timer);generation++;
  try{const j=await api('/api/jobs',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:$('target').value.trim(),ports:$('ports').value.trim(),authorized:$('authorized').checked,concurrency:Number($('concurrency').value),agent_count:Number($('agent-count').value)})});await openJob(j.id);await history();}
  catch(error){$('form-error').textContent=error.message;$('start').disabled=false;}
};
$('cancel').onclick=async()=>{if(!current)return;try{await api(`/api/jobs/${current.id}/cancel`,{method:'POST'});}catch(e){$('form-error').textContent=e.message;}};
async function init(){try{
  configuration=await api('/api/config');$('allowed').textContent='Ținte permise: '+configuration.allowed_targets.join(', ');
  $('runtime-status').textContent=configuration.ai_enabled?'Motor AI: '+configuration.provider+' / '+configuration.model:'Motor AI dezactivat. Pentru agenți locali, pornește start-local.ps1.';
  $('ai-mode').textContent=configuration.ai_enabled?'AI configurat · '+configuration.model:'Mod fără AI';
  document.querySelector('.privacy-note').textContent=configuration.provider==='ollama'?'AI local prin Ollama: IP-ul și sumarele rămân pe acest calculator.':'Cu OpenAI activ, IP-ul și sumarele sunt trimise către OpenAI. Cheia rămâne pe server.';
  document.querySelector('.agents-panel .panel-heading p').textContent='Loturi independente, scanare în paralel.';
  if(configuration.provider==='ollama'){
    document.querySelector('.agent[data-phase="1"] h3').firstChild.textContent='Agenți TCP în paralel ';
    document.querySelector('.agent[data-phase="1"] .agent-kind').textContent='AI local + unelte';
    document.querySelector('.agent[data-phase="1"] p').textContent='Până la 8 agenți, cu plafon comun de 32 conexiuni.';
    const status=await api('/api/ai/status');$('runtime-status').textContent=status.ready?'Motor AI local pregătit: '+status.model+' · Scanările pornesc manual.':status.error;if(!status.ready)$('form-error').textContent=status.error;
  }
  const jobs=await history();if(jobs.length)await openJob(jobs[0].id);
}catch(e){$('form-error').textContent='Backend indisponibil: '+e.message;}}
init();

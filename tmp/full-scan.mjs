import fs from 'node:fs';
import assert from 'node:assert/strict';
const base='http://127.0.0.1:8787';
const config=await(await fetch(base+'/api/config')).json();console.log(JSON.stringify({config}));
const response=await fetch(base+'/api/jobs',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:'127.0.0.1',ports:'1-65535',authorized:true,agent_count:4,concurrency:32})});
let job=await response.json();if(response.status!==202)throw Error(JSON.stringify(job));
const id=job.id;fs.writeFileSync('tmp/full-scan-id.txt',id);let last='';
for(let attempt=0;attempt<900;attempt++){
  job=await(await fetch(base+'/api/jobs/'+id+'?compact=1')).json();
  const key=[job.phase,Math.floor(job.stats.scanned/4096),job.status].join(':');
  if(key!==last){console.log(JSON.stringify({id,status:job.status,phase:job.phase,stats:job.stats,calls:job.ai_calls.length,last:job.events.at(-1)?.message}));last=key;}
  if(job.status!=='running')break;
  await new Promise(r=>setTimeout(r,1000));
}
assert.equal(job.status,'completed');assert.equal(job.ports_count,65535);assert.equal(job.stats.scanned,65535);assert.ok(job.stats.peak_connections>1&&job.stats.peak_connections<=32);assert.equal(job.stats.active,0);
assert.equal(job.branches.length,4);assert.ok(job.branches.every(b=>b.status==='completed'));
const full=await(await fetch(base+'/api/jobs/'+id+'/json')).json();assert.equal(new Set(full.results.map(r=>r.port)).size,65535);assert.ok(full.results.some(r=>r.port===65535));assert.equal(full.results.find(r=>r.port===8787).state,'open');
const page=await(await fetch(base+'/api/jobs/'+id+'/results?state=all&page=656')).json();assert.equal(page.total,65535);assert.equal(page.results.length,35);assert.equal(page.results.at(-1).port,65535);
const summary={id,stats:job.stats,seconds:(Date.parse(job.finished)-Date.parse(job.started))/1000,tokens:job.ai_calls.reduce((sum,c)=>sum+(c.total_tokens||0),0),branches:job.branches.map(b=>({role:b.role,status:b.status,scanned:b.scanned,connections:b.connections}))};
fs.writeFileSync('tmp/full-scan-summary.json',JSON.stringify(summary,null,2));console.log(JSON.stringify(summary));

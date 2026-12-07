import fs from 'node:fs';
const file='server.mjs';let source=fs.readFileSync(file,'utf8');
source=source.replace("import { aiConfig, checkLocalModel, localText, partitionPorts, runScanAgent, evidenceForAI } from './src/local-agents.mjs';", "import { aiConfig, checkLocalModel, localText } from './src/local-agents.mjs';\nimport {parsePorts,describePorts} from './src/scanning.mjs';\nimport {runJob} from './src/runner.mjs';\nexport {parsePorts} from './src/scanning.mjs';");
let start=source.indexOf('export function parsePorts(value) {'),end=source.indexOf('export function probe(',start);if(start<0||end<0)throw Error('parse marker');source=source.slice(0,start)+source.slice(end);
start=source.indexOf('async function run(j, controller) {');end=source.indexOf('function json(',start);if(start<0||end<0)throw Error('run marker');
source=source.slice(0,start)+`async function run(j,controller) {try {await runJob(j,{probe,save,log,ai,controller});} finally {active=null;}}
function stats(j) {return j.stats || {scanned:j.results.length,open:j.results.filter(r=>r.state==='open').length,closed:j.results.filter(r=>r.state==='closed').length,inconclusive:j.results.filter(r=>r.state==='inconclusive').length};}
function compact(j) {
  const {ports,results,branches,...rest}=j;
  return {...rest,ports_count:ports.length,allocation:describePorts(ports),stats:stats(j),events:j.events.slice(-200),branches:branches?.map(({ports,unscanned,...branch})=>({...branch,allocation:describePorts(ports),ports_count:ports.length,unscanned_count:branch.unscanned_count ?? unscanned?.length ?? null}))};
}
`+source.slice(end);
source=source.replace('max_ports:32','max_ports:65535,max_concurrency:32,agent_counts:[1,2,4,8]');
source=source.replace("return json(res,200,[...jobs.values()].sort((a,b)=>b.started.localeCompare(a.started)));", "return json(res,200,[...jobs.values()].sort((a,b)=>b.started.localeCompare(a.started)).map(j=>({id:j.id,target:j.target,status:j.status,started:j.started,finished:j.finished,ports_count:j.ports.length,stats:stats(j)})));");
source=source.replace('const target=validateTarget(data.target); const ports=parsePorts(data.ports);',`const target=validateTarget(data.target); const ports=parsePorts(data.ports);
      const concurrency=data.concurrency ?? 32,agent_count=data.agent_count ?? 4;
      if(![8,16,32].includes(concurrency))throw new Error('Concurența permisă: 8, 16 sau 32.');
      if(![1,2,4,8].includes(agent_count))throw new Error('Numărul de agenți permis: 1, 2, 4 sau 8.');`);
source=source.replace('const j={id:randomUUID(),target,ports,ai_enabled:', 'const j={id:randomUUID(),target,ports,concurrency,agent_count,stats:{scanned:0,open:0,closed:0,inconclusive:0},ai_enabled:');
source=source.replace('save(j);json(res,202,j); void run(j,controller);return;', 'save(j);json(res,202,compact(j)); void run(j,controller);return;');
source=source.replace('(cancel|pdf|json)', '(cancel|pdf|json|results)');
const marker="      if(req.method==='GET'&&match[2]==='pdf')";
const index=source.indexOf(marker);if(index<0)throw Error('results marker');
source=source.slice(0,index)+`      if(req.method==='GET'&&match[2]==='results') {
        const state=url.searchParams.get('state')||'all';
        if(!['all','open','closed','inconclusive'].includes(state))throw new Error('Filtru invalid.');
        const page=Number(url.searchParams.get('page')||1);
        if(!Number.isSafeInteger(page)||page<1)throw new Error('Pagină invalidă.');
        const rows=j.results.filter(r=>state==='all'||r.state===state).sort((a,b)=>a.port-b.port);
        return json(res,200,{page,page_size:100,total:rows.length,results:rows.slice((page-1)*100,page*100)});
      }
`+source.slice(index);
source=source.replace('return json(res,200,j);}',"return json(res,200,url.searchParams.get('compact')==='1'?compact(j):j);}");
fs.writeFileSync(file,source);

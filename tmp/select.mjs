import fs from 'node:fs';
const f='server.mjs';
let s=fs.readFileSync(f,'utf8').replace("if(j.provider==='ollama') return localText({role,input,signal,model:j.model});",`if(j.provider==='ollama'){
    if(role!=='Planificator'){
      try{
        const choice=JSON.parse(fs.readFileSync(path.join(store,'report-model.config'),'utf8'));
        if(['qwen3:4b','qwen3:4b-instruct'].includes(choice.model)&&choice.model!==j.model){
          await checkLocalModel(choice.model,signal);
          const text=await localText({role,input,signal,model:choice.model});
          log(j,role,'Model pentru interpretare · '+choice.model);
          return text;
        }
      }catch(e){if(signal.aborted)throw e;if(e.code!=='ENOENT')log(j,role,'Revenire la modelul implicit · '+e.message);}
    }
    log(j,role,'Model local · '+j.model);
    return localText({role,input,signal,model:j.model});
  }`);
if(!s.includes('report-model.config'))throw Error('missing');
fs.writeFileSync(f,s);

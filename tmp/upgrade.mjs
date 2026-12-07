import fs from 'node:fs';
function edit(f,fn){fs.writeFileSync(f,fn(fs.readFileSync(f,'utf8')))}
edit('server.mjs',s=>"import {review,validateEvidence} from './src/review.mjs';\n"+s.replace('body(req) {','body(req,limit=8192) {').replace('byteLength(text)>8192','byteLength(text)>limit').replace('cancel|pdf|json|results','cancel|pdf|json|results|evidence').replace("if(req.method==='POST'&&match[2]==='cancel')",`if(req.method==='POST'&&match[2]==='evidence'){
        if(!j.finished)throw Error('Așteaptă finalizarea.');
        const rows=validateEvidence(await body(req,6000000),j);
        if((j.attachments?.length||0)+rows.length>50000)throw Error('Limita cumulată este 50.000.');
        j.attachments=[...new Map([...(j.attachments||[]),...rows].map(r=>[JSON.stringify(r),r])).values()];
        delete j.review;save(j);return json(res,200,{count:j.attachments.length});
      }
      if(j.finished&&req.method==='GET'&&match[2]!=='results')j.review??=review(j,jobs.values());
      if(req.method==='POST'&&match[2]==='cancel')`).replace('ports,results,branches,...rest','ports,results,branches,attachments,review:report,...rest').replace('return {...rest,ports_count','return {...rest,review:report&&{lines:report.lines},ports_count'))
edit('src/report.py',s=>s.replace("section('Interpretare și limite'", "if job.get('review'):\n    p('Verificare, istoric și inventar', 'Heading1')\n    for line in job['review']['lines']: p(line)\nsection('Interpretare și limite'"))
edit('public/index.html',s=>s.replace('<section id="method"',`<section class="audit" id="audit" hidden><p class="eyebrow">CONTROL DUPĂ SCANARE</p><h2>Ce susțin probele?</h2><div id="findings"></div><details><summary>Adaugă inventar sau evenimente firewall</summary><p>Importă un tablou JSON cu date TCP pentru ținta selectată. Înregistrările se păstrează local și se adaugă la export. Folosește ore cu fus orar. Exemple fictive</p><pre>[{"type":"inventory","target":"127.0.0.1","port":443,"service":"Exemplu","version":"1.0"},
 {"type":"firewall","target":"127.0.0.1","port":443,"action":"allow","at":"2026-12-05T10:47:00Z"}]</pre><p>Acțiuni acceptate — allow sau deny. Maximum 6 MB per fișier.</p><input type="file" id="evidence" accept=".json"><button id="attach" type="button">Importă date</button><p id="import-status" role="status"></p></details></section>
<section class="audit"><p class="eyebrow">ARHITECTURĂ</p><h2>Fluxul unei scanări</h2><div class="flow"><div>IP autorizat · porturi · limite</div>↓<div>Validare în backend → plan explicat de AI</div>↓<div>Distribuire fixă · până la 8 agenți pe loturi mari</div>↓<div>Conexiuni TCP → probe și jurnal</div>↓<div>Analist AI → concluzii preliminare</div>↓<div>Verificări automate ← istoric + inventar și firewall opționale</div>↓<div>Rezultate în pagină · raport PDF · date JSON</div></div><p>Diagrama descrie modul AI local. Fără AI, backendul execută direct verificările TCP. Profilul istoric se recalculează din ultimele zece scanări complete și nu modifică traficul.</p></section>
<section id="method"`))
edit('public/app.js',s=>s.replace('current=j;const running',`if(current?.id!==j.id){$('import-status').textContent='';$('evidence').value='';}
  $('audit').hidden=!j.review;
  $('findings').replaceChildren(...(j.review?.lines||[]).map(t=>el('p',t)));
  current=j;const running`)+`
$('attach').onclick=async()=>{
 const id=current.id,file=$('evidence').files[0],status=$('import-status');
 try{
 if(!file||file.size>6000000)throw Error('Selectează un fișier JSON de maximum 6 MB.');
 const result=await api('/api/jobs/'+id+'/evidence',{method:'POST',headers:{'Content-Type':'application/json'},body:await file.text()});
 const updated=await api('/api/jobs/'+id+'?compact=1');
 if(current.id===id){render(updated);status.textContent=result.count+' înregistrări salvate. Exporturile sunt actualizate.';}
 }catch(e){if(current.id===id)status.textContent=e.message;}
};
`)
edit('public/styles.css',s=>s+`
.audit{margin:24px 0;padding:clamp(16px,3vw,32px);border:1px solid #324557;border-radius:16px;background:#101d2c;color:#edf6ff;overflow-wrap:anywhere}
.audit[hidden]{display:none}.audit p,.audit summary{line-height:1.65;margin:14px 0}.audit summary,.audit button{cursor:pointer;color:#6ee7cf}.audit pre{overflow:auto;padding:12px;background:#081321}.audit button{background:#193d45;padding:12px;border-radius:8px}.audit input{max-width:100%}.flow{display:grid;justify-items:center;gap:6px;color:#69dfcc;margin:24px auto;text-align:center}.flow div{width:min(100%,610px);padding:14px;background:#192c40;color:#eef7ff;border:1px solid #35536c;border-radius:9px}.flow div:last-child{border-color:#69dfcc}
`)

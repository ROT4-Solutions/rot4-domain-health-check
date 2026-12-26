import {normalizeDomain,normalizeSelector,parseDNS,assess,parseRegistration,selectRegistry} from './model.mjs';
const $=id=>document.getElementById(id);
let result=null,busy=false;
const stateLabels={pass:'Observed',review:'Review',info:'Information',unknown:'Unavailable'};
function el(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=String(text);if(cls)e.className=cls;return e;}
function table(id,rows){$(id).replaceChildren(...rows.map(r=>{const tr=el('tr');for(const v of r)tr.append(el('td',v??'—'));return tr;}));}
function controls(){for(const id of ['domain','selector','registration','consent'])$(id).disabled=busy;$('run').disabled=busy||!$('consent').checked;$('sample').disabled=busy;$('print').disabled=!result;$('export').disabled=!result;}
async function request(url,limit=1024*1024){
 const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),10000);
 try{const response=await fetch(url,{signal:controller.signal,credentials:'omit',referrerPolicy:'no-referrer',cache:'no-store'});
 if(!response.ok)throw Error('HTTP '+response.status);
 if(!response.body)throw Error('Response unavailable.');
 const reader=response.body.getReader(),chunks=[];let count=0;
 try{for(;;){const {done,value}=await reader.read();if(done)break;count+=value.byteLength;if(count>limit){controller.abort();throw Error('Response exceeds size limit.');}chunks.push(value);}}finally{reader.releaseLock();}
 const bytes=new Uint8Array(count);let p=0;for(const c of chunks){bytes.set(c,p);p+=c.length;}
 return JSON.parse(new TextDecoder().decode(bytes));}finally{clearTimeout(timer);}
}
async function query(name,type){
 const u=new URL('https://dns.google/resolve');u.searchParams.set('name',name);u.searchParams.set('type',type);u.searchParams.set('do','1');u.searchParams.set('cd','0');u.searchParams.set('edns_client_subnet','0.0.0.0/0');
 try{return parseDNS(await request(u.href,256*1024),type,name);}catch(e){return {name,type,ok:false,code:e.name==='AbortError'?'Timeout':'DNS request unavailable',records:[],authenticated:false};}
}
async function registration(domain){
 try{const bootstrap=await request('https://data.iana.org/rdap/dns.json');const base=selectRegistry(bootstrap,domain.split('.').at(-1));const url=new URL('domain/'+encodeURIComponent(domain),base);return parseRegistration(await request(url.href));}
 catch(e){return {error:e.name==='AbortError'?'RDAP timed out.':'RDAP unavailable or unsupported for this exact domain. Try the registered apex.'};}
}
function render(r){
 result=r;$('results').hidden=false;$('report-title').textContent=r.domain;$('report-meta').textContent=(r.mode==='sample'?'SYNTHETIC SAMPLE — no external requests':'LIVE DNS / RDAP OBSERVATIONS')+' · '+r.timestamp;
 const counts={pass:0,review:0,info:0,unknown:0};for(const f of r.findings)counts[f.state]++;
 for(const [k,v] of Object.entries(counts))$(k).textContent=v;
 const denominator=counts.pass+counts.review;$('score').replaceChildren(el('span',denominator?Math.round(counts.pass/denominator*100)+'%':'—'),el('small','Observed-check ratio · '+denominator+' applicable checks'));
 $('findings').replaceChildren(...r.findings.map(f=>{const box=el('article',undefined,'finding');const head=el('div',undefined,'check-line');head.append(el('h3',f.title),el('span',stateLabels[f.state],'pill '+f.state));box.append(head,el('p',f.evidence,'evidence'),el('p',f.recommendation,'recommendation'));return box;}));
 table('registration-data',r.registration?.error?[['Status',r.registration.error]]:[['Domain',r.registration.domain],['Registrar',r.registration.registrar],['Registration',r.registration.registration],['Expiration',r.registration.expiration],['Last changed',r.registration.lastChanged],['Status',r.registration.status?.join(', ')||'—']]);
 table('records',Object.values(r.dns).flatMap(q=>q.records.length?q.records.map(x=>[q.name,q.type,q.code+(q.authenticated?' · AD':''),x.ttl??'—',x.value]):[[q.name,q.type,q.code,'—','No record returned']]));
 controls();
}
async function run(){
 let domain,selector;try{domain=normalizeDomain($('domain').value);selector=normalizeSelector($('selector').value);}catch(e){$('notice').textContent=e.message;return;}
 busy=true;controls();$('notice').textContent='Querying public DNS and selected registration service…';
 const plan=[['A',domain,'A'],['AAAA',domain,'AAAA'],['NS',domain,'NS'],['SOA',domain,'SOA'],['MX',domain,'MX'],['TXT',domain,'TXT'],['CAA',domain,'CAA'],['DS',domain,'DS'],['CNAME',domain,'CNAME'],['DMARC','_dmarc.'+domain,'TXT']];
 if(selector)plan.push(['DKIM',selector+'._domainkey.'+domain,'TXT']);
 try{
  const [pairs,reg]=await Promise.all([Promise.all(plan.map(async([key,name,type])=>[key,await query(name,type)])),$('registration').value==='yes'?registration(domain):Promise.resolve({error:'Registration lookup not selected.'})]);
  const dns=Object.fromEntries(pairs);
  render({domain,selector,mode:'live',timestamp:new Date().toISOString(),dns,registration:reg,findings:assess(dns,reg,selector)});
  $('notice').textContent='Assessment complete. Review unavailable or incomplete checks.';
 }catch(e){$('notice').textContent='Assessment could not be completed.';}finally{busy=false;controls();}
}
function sample(){
 const domain='example.test',make=(type,data,name=domain)=>({name,type,ok:true,code:'NOERROR',authenticated:false,records:data.map(v=>({name,type,value:v,ttl:3600}))});
 const dns={A:make('A',['192.0.2.10']),AAAA:make('AAAA',[]),NS:make('NS',['ns1.example.test.','ns2.example.test.']),SOA:make('SOA',['ns1.example.test. hostmaster.example.test. 1 3600 600 86400 300']),MX:make('MX',['10 mail.example.test.']),TXT:make('TXT',['"v=spf1 -all"']),CAA:make('CAA',[]),DS:make('DS',[]),CNAME:make('CNAME',[]),DMARC:make('TXT',['"v=DMARC1; p=none"'],'_dmarc.'+domain)};
 const reg={domain,registrar:'Synthetic example',registration:'2020-01-01T00:00:00Z',expiration:'2030-01-01T00:00:00Z',lastChanged:null,status:['active']};
 render({domain,selector:'',mode:'sample',timestamp:new Date().toISOString(),dns,registration:reg,findings:assess(dns,reg,'')});$('notice').textContent='Sample report loaded; no external requests made.';
}
$('form').addEventListener('submit',e=>{e.preventDefault();if(!busy&&$('consent').checked)run();});$('consent').addEventListener('change',controls);$('sample').addEventListener('click',sample);
$('print').addEventListener('click',()=>window.print());
$('export').addEventListener('click',()=>{if(!result)return;const url=URL.createObjectURL(new Blob([JSON.stringify(result,null,2)+'\n'],{type:'application/json'})),a=el('a');a.href=url;a.download='ROT4-domain-health.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);});
controls();

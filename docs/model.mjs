export const TYPES=Object.freeze({A:1,AAAA:28,MX:15,TXT:16,NS:2,SOA:6,CAA:257,DS:43,CNAME:5});
const statusLabel={0:'NOERROR',2:'SERVFAIL',3:'NXDOMAIN',5:'REFUSED'};
export function normalizeDomain(value){
 if(typeof value!=='string'||value.length>253)throw Error('Enter a public domain name, not a URL.');
 let s=value.trim().toLowerCase().replace(/\.$/,'');
 if(!s||/[\s/:@?#%\\]/.test(s)||s.includes('..'))throw Error('Enter a domain name only, e.g. example.com.');
 try{s=new URL('https://'+s).hostname;}catch{throw Error('Invalid domain name.');}
 if(s.length>253||!s.includes('.')||!s.split('.').every(l=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l))||!/^[a-z][a-z0-9-]*$/.test(s.split('.').at(-1)))throw Error('Enter a valid public domain name.');
 if(/(?:^|\.)(localhost|local|internal|test|invalid|onion|example|home|lan)$/.test(s))throw Error('Local or reserved names are not supported.');
 return s;
}
export function normalizeSelector(value){
 const s=String(value??'').trim().toLowerCase();if(!s)return '';
 if(s.length>100||!s.split('.').every(x=>/^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/.test(x)))throw Error('Enter a valid DKIM selector.');
 return s;
}
export function parseDNS(data,type,name){
 if(!data||!Number.isInteger(data.Status))throw Error('Invalid DNS response.');
 const records=Array.isArray(data.Answer)?data.Answer.slice(0,200).filter(a=>a&&a.type===TYPES[type]&&typeof a.data==='string'&&a.data.length<=8192).map(a=>({name:String(a.name||name).slice(0,253),type,value:a.data,ttl:Number.isFinite(a.TTL)?a.TTL:null})): [];
 return {name,type,ok:(data.Status===0||data.Status===3)&&!data.TC,code:statusLabel[data.Status]||'RCODE '+data.Status,truncated:!!data.TC,authenticated:data.AD===true,records};
}
export function parseTXT(value){const s=String(value);const chunks=[...s.matchAll(/"((?:[^"\\]|\\.)*)"/g)];return chunks.length?chunks.map(x=>x[1].replace(/\\(["\\])/g,'$1')).join(''):s;}
const finding=(id,title,state,evidence,recommendation)=>({id,title,state,evidence,recommendation});
const available=(r)=>r&&r.ok===true;
const values=(r)=>r?.records?.map(x=>x.value)||[];
const unknown=(id,title,r)=>finding(id,title,'unknown',r?.code||'Lookup unavailable.','Retry the lookup or verify the record with an authoritative resolver.');
export function assess(dns,registration,selector){
 const f=[];
 const lookup=(id,title,r,good,empty)=>!available(r)?unknown(id,title,r):values(r).length?finding(id,title,'pass',values(r).join('\n'),good):finding(id,title,'review','No records returned.',empty);
 const address=[dns.A,dns.AAAA].filter(available);
 const addrs=address.flatMap(values);
 f.push(addrs.length?finding('address','Website address','pass',addrs.join('\n'),'Address records were observed; this does not test HTTP availability.'):address.length===2?finding('address','Website address','review','No A or AAAA records.','Check the hosting DNS configuration if a website is expected.'):unknown('address','Website address',dns.A));
 f.push(lookup('ns','Nameservers',dns.NS,'Nameserver records observed. Check redundancy and delegation with the DNS provider.','Verify the domain delegation.'));
 f.push(lookup('soa','SOA record',dns.SOA,'SOA record observed.','Check the zone configuration.'));
 if(available(dns.MX)){
  const mx=values(dns.MX);f.push(mx.length===1&&/^0\s+\.$/.test(mx[0].trim())?finding('mx','Mail routing','info','Null MX: domain declares it does not accept mail.','No mail service expected if intentional.'):mx.length?finding('mx','Mail routing','pass',mx.join('\n'),'Mail routing records observed; delivery is not tested.'):finding('mx','Mail routing','review','No explicit MX records.','Check mail configuration if this domain receives email; SMTP may fall back to address records.'));
 }else f.push(unknown('mx','Mail routing',dns.MX));
 const spf=values(dns.TXT).map(parseTXT).filter(v=>/^v=spf1(?:\s|$)/i.test(v));
 f.push(!available(dns.TXT)?unknown('spf','SPF publication',dns.TXT):spf.length!==1?finding('spf','SPF publication','review',spf.length?spf.join('\n'):'No SPF record observed.','Publish exactly one SPF record if sending mail; review all legitimate senders.'):finding('spf','SPF publication',/(^|\s)\+?all(?:\s|$)/i.test(spf[0])||!/(^|\s)[~-]all(?:\s|$)/i.test(spf[0])?'review':'pass',spf[0],'Record presence and terminal all mechanism only; lookup count and full authorization are not evaluated.'));
 const dmarc=values(dns.DMARC).map(parseTXT).filter(v=>/^v=DMARC1(?:\s*;|$)/i.test(v));
 if(!available(dns.DMARC))f.push(unknown('dmarc','DMARC policy',dns.DMARC));
 else if(dmarc.length!==1)f.push(finding('dmarc','DMARC policy','review',dmarc.join('\n')||'No DMARC record observed.','Publish one valid DMARC record if the domain sends email.'));
 else{const tags=dmarc[0].split(';').map(p=>p.trim().split('='));const policies=tags.filter(([k])=>k?.trim().toLowerCase()==='p').map(([,v])=>v?.trim().toLowerCase());const pct=tags.filter(([k])=>k?.trim().toLowerCase()==='pct').map(([,v])=>v?.trim());const good=policies.length===1&&['quarantine','reject'].includes(policies[0])&&(pct.length===0||(pct.length===1&&pct[0]==='100'));f.push(finding('dmarc','DMARC policy',good?'pass':'review',dmarc[0],'Check DMARC alignment and reporting before enforcing policy. This is not a delivery verification.'));}
 if(selector){const dk=values(dns.DKIM).map(parseTXT).filter(v=>/(?:^|;)\s*p\s*=/i.test(v));f.push(!available(dns.DKIM)?unknown('dkim','DKIM selector '+selector,dns.DKIM):dk.length===1&&/(?:^|;)\s*p\s*=\s*[A-Za-z0-9+/=]+/i.test(dk[0])?finding('dkim','DKIM selector '+selector,'pass','Public key record observed.','Verify actual signed messages; the key strength and signature are not evaluated.'):finding('dkim','DKIM selector '+selector,'review','No unique non-empty public key observed.','Confirm the selector and DNS configuration with the mail provider.'));}else f.push(finding('dkim','DKIM selector','info','No selector provided.','Supply the selector from your email provider to inspect its public key.'));
 f.push(!available(dns.DS)?unknown('dnssec','DNSSEC indicators',dns.DS):values(dns.DS).length&&[dns.A,dns.AAAA,dns.NS].some(r=>available(r)&&values(r).length&&r.authenticated)?finding('dnssec','DNSSEC indicators','pass','DS record and authenticated DNS answer observed by resolver.','Verify end-to-end validation with your DNS operator.'):values(dns.DS).length?finding('dnssec','DNSSEC indicators','review','DS observed but no authenticated positive answer in checked records.','Review signing and chain of trust.'):finding('dnssec','DNSSEC indicators','info','No DS record returned at this name.','DNSSEC status cannot be concluded for arbitrary subdomains; verify delegation at the registered domain.'));
 f.push(!available(dns.CAA)?unknown('caa','CAA records',dns.CAA):values(dns.CAA).length?finding('caa','CAA records','pass',values(dns.CAA).join('\n'),'Check that authorized certificate issuers are intentional.'):finding('caa','CAA records','info','No CAA record returned at this name.','CAA is optional and may be inherited from a parent domain.'));
 f.push(finding('tls','HTTPS / TLS certificate','unknown','Direct HTTPS certificate inspection is not available in a browser-only DNS tool.','Inspect an exported certificate using ROT4 SSL Certificate Decoder.'));
 const exp=registration?.expiration;
 if(exp&&Number.isFinite(Date.parse(exp))){const days=Math.ceil((Date.parse(exp)-Date.now())/86400000);f.push(finding('expiry','Registration expiry',days<=30?'review':'pass',exp+' · '+days+' days from local clock','Verify renewal status with the registrar; RDAP dates may differ from billing dates.'));}
 else f.push(finding('expiry','Registration expiry','unknown',registration?.error||'Expiration date unavailable.','Confirm the registered apex domain and registrar expiration date.'));
 return f;
}
export function parseRegistration(data){
 if(!data||data.objectClassName!=='domain')throw Error('RDAP did not return a domain record.');
 const date=(type)=>{const v=data.events?.find?.(e=>e?.eventAction===type)?.eventDate;return typeof v==='string'&&Number.isFinite(Date.parse(v))?v:null;};
 const registrar=data.entities?.find?.(e=>Array.isArray(e?.roles)&&e.roles.includes('registrar'));
 const registrarName=registrar?.vcardArray?.[1]?.find?.(x=>Array.isArray(x)&&x[0]==='fn')?.[3];
 return {domain:String(data.ldhName||data.unicodeName||'Unknown').slice(0,253),registration:date('registration'),expiration:date('expiration'),lastChanged:date('last changed'),registrar:typeof registrarName==='string'?registrarName.slice(0,300):registrar?.handle?String(registrar.handle).slice(0,300):null,status:Array.isArray(data.status)?data.status.filter(x=>typeof x==='string').slice(0,30):[]};
}
export function selectRegistry(bootstrap,tld){
 if(!Array.isArray(bootstrap?.services))throw Error('Invalid registry bootstrap.');
 const s=bootstrap.services.find(x=>Array.isArray(x?.[0])&&x[0].includes(tld));
 for(const raw of s?.[1]||[]){try{const u=new URL(raw);if(u.protocol==='https:'&&!u.username&&!u.password&&!u.search&&!u.hash&&u.port===''&&u.hostname.includes('.'))return u.href.replace(/\/?$/,'/');}catch{}}
 throw Error('No HTTPS RDAP service available for this extension.');
}

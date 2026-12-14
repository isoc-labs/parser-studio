import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';
// All inputs authored for protocol behavior testing, not original customer logs.
const msg='<134>1 2026-10-19T08:05:00Z host demo 42 evt - action=deny user="김민수"';
const json='{"event_type":"alert","src_ip":"192.0.2.1","username":"김민수"}';
const examples=[
 {id:'RFC6587 octet UTF8',raw:(Buffer.byteLength(msg,'utf8')+' '+msg).repeat(2),n:2},
 {id:'RFC6587 NUL',raw:msg+'\0'+msg+'\0',n:2},
 {id:'RFC7464 JSON sequence',raw:'\x1e'+json+'\n\x1e'+json+'\n',n:2},
 {id:'GELF TCP',raw:'{"version":"1.1","host":"host","short_message":"blocked","level":3}\0',n:1},
 {id:'Journal grouped',raw:'MESSAGE=action=deny src=192.0.2.1\nPRIORITY=5\n\nMESSAGE=action=allow src=192.0.2.2\nPRIORITY=6\n',n:2},
];
for(const item of examples){
 test(item.id+' shows original-source frame review',async({page})=>{
  const errors:string[]=[];
  page.on('pageerror',e=>errors.push(e.message));
  const resps:any[]=[];
  page.on('response',async r=>{if(r.url().endsWith('/api/v1/multipass/preview-batch')&&r.ok())resps.push(await r.json());});
  await page.goto('/');
  const source=page.getByLabel('Auto Parser raw logs');
  await source.fill(item.raw);
  await page.getByRole('button',{name:'Analyze Logs'}).click();
  await expect.poll(()=>resps.length,{timeout:18000}).toBe(1);
  const body=resps[0];
  expect(body.eventCount).toBe(item.n);
  expect(body.events.every((e:any)=>e.preview.status==='PARTIAL')).toBeTruthy();
  expect(body.events.every((e:any)=>e.preview.nativeVerified===false)).toBeTruthy();
  expect(body.separators.some((s:any)=>s.kind==='SOURCE_FRAMING')).toBeTruthy();
  await expect(page.getByLabel('Beginner analysis summary')).toBeVisible();
  await expect(page.getByRole('button',{name:'Review Fields',exact:true})).toBeDisabled();
  await expect(source).toHaveValue(item.raw);
  expect(errors).toEqual([]);
 });
}

test('Journal CRLF upload preserves complete records without claiming native readiness',async({page})=>{
 const rows=['MESSAGE=접근 차단 🌐\r\nPRIORITY=5','MESSAGE=다음 항목\r\nPRIORITY=6'];
 const separator='\r\n\r\n';
 const raw=rows.join(separator);
 const bytes=Buffer.from(raw);
 await page.goto('/');
 await page.getByLabel('Auto Parser file upload').setInputFiles({name:'journal-crlf.log',mimeType:'text/plain',buffer:bytes});
 const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const response=await pending;
 expect(response.request().postDataJSON().raw).toBe(raw);
 const result=await response.json();
 expect(result).toMatchObject({eventCount:2,sourceBytes:bytes.length});
 expect(result.events.map((e:{startByte:number;endByte:number})=>bytes.subarray(e.startByte,e.endByte).toString())).toEqual(rows);
 expect(result.events.map((e:{preview:object})=>e.preview)).toMatchObject([
   {syntax:'JOURNAL_EXPORT_GROUP',status:'PARTIAL',nativeVerified:false,fields:{MESSAGE:'접근 차단 🌐',PRIORITY:'5'}},
   {syntax:'JOURNAL_EXPORT_GROUP',status:'PARTIAL',nativeVerified:false,fields:{MESSAGE:'다음 항목',PRIORITY:'6'}},
 ]);
 const boundary=Buffer.byteLength(rows[0]!);
 expect(result.separators).toContainEqual(expect.objectContaining({kind:'SOURCE_FRAMING',startByte:boundary,endByte:boundary+Buffer.byteLength(separator)}));
 await expect(page.getByLabel('Beginner analysis summary')).toBeVisible();
 await expect(page.getByRole('button',{name:'Review Fields',exact:true})).toBeDisabled();
 await expect(page.getByRole('button',{name:'Create Parser',exact:true})).toHaveCount(0);
});

test('Journal preserves Unicode separators inside a message as content',async({page})=>{
 const message='첫 부분\u2028다음 부분\u2029마지막 🌐';
 const records=['MESSAGE='+message+'\nPRIORITY=5','MESSAGE=다음 레코드\nPRIORITY=6'];
 const raw=records.join('\n\n');
 const bytes=Buffer.from(raw,'utf8');
 await page.goto('/');
 await page.getByLabel('Auto Parser file upload').setInputFiles({name:'journal-unicode.log',mimeType:'text/plain',buffer:bytes});
 const waiting=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const response=await waiting;
 expect(response.request().postDataJSON().raw).toBe(raw);
 const result=await response.json();
 expect(result).toMatchObject({eventCount:2,sourceBytes:bytes.length,events:[
   {preview:{syntax:'JOURNAL_EXPORT_GROUP',status:'PARTIAL',nativeVerified:false,
     fields:{MESSAGE:message,PRIORITY:'5'}}},
   {preview:{syntax:'JOURNAL_EXPORT_GROUP',status:'PARTIAL',nativeVerified:false,
     fields:{MESSAGE:'다음 레코드',PRIORITY:'6'}}},
 ]});
 const first=result.events[0];
 const record=bytes.subarray(first.startByte,first.endByte);
 expect(record.toString()).toBe(records[0]);
 const proof=first.preview.spans.find((span:{path:string})=>span.path==='MESSAGE');
 expect(record.subarray(proof.startByte,proof.endByte).toString()).toBe(message);
 await expect(page.getByLabel('Beginner analysis summary')).toBeVisible();
 await expect(page.getByRole('button',{name:'Review Fields',exact:true})).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

test('Journal export keeps addressing and trusted fields in their original entries',async({page})=>{
 const rows=['__CURSOR=s=first;i=1\r\n_BOOT_ID=boot-1\r\nMESSAGE=접근 차단 🌐\r\n_PID=271','_BOOT_ID=boot-2\r\nMESSAGE=다음 항목\r\n_PID=272','MESSAGE=중복\r\n_PID=273\r\n_PID=274'];
 const separator='\r\n\r\n';
 const raw=rows.join(separator);
 const bytes=Buffer.from(raw);
 await page.goto('/');
 await page.getByLabel('Auto Parser file upload').setInputFiles({name:'journal-crlf.log',mimeType:'text/plain',buffer:bytes});
 const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const response=await pending;
 expect(response.request().postDataJSON().raw).toBe(raw);
 const result=await response.json();
 expect(result).toMatchObject({eventCount:3,sourceBytes:bytes.length});
 expect(result.events.map((e:{startByte:number;endByte:number})=>bytes.subarray(e.startByte,e.endByte).toString())).toEqual(rows);
 expect(result.events.map((e:{preview:object})=>e.preview)).toMatchObject([
   {syntax:'JOURNAL_EXPORT_GROUP',status:'PARTIAL',nativeVerified:false,fields:{__CURSOR:'s=first;i=1',_BOOT_ID:'boot-1',MESSAGE:'접근 차단 🌐',_PID:'271'}},
   {syntax:'JOURNAL_EXPORT_GROUP',status:'PARTIAL',nativeVerified:false,fields:{_BOOT_ID:'boot-2',MESSAGE:'다음 항목',_PID:'272'}},
   {syntax:'JOURNAL_EXPORT_GROUP',status:'RAW_ONLY',nativeVerified:false,fields:{},issues:['FRAMING_JOURNAL_FIELD_INVALID_OR_DUPLICATE']},
 ]);
 const first=result.events[0];
 const firstBytes=bytes.subarray(first.startByte,first.endByte);
 for(const [path,value] of Object.entries({__CURSOR:'s=first;i=1',_BOOT_ID:'boot-1',_PID:'271'})){
   const span=first.preview.spans.find((item:{path:string})=>item.path===path);
   expect(firstBytes.subarray(span.startByte,span.endByte).toString()).toBe(value);
 }
 expect(result.nativeVerified).toBe(false);
 expect(result.targetVerified).toBe(false);
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
 const boundary=Buffer.byteLength(rows[0]!);
 expect(result.separators).toContainEqual(expect.objectContaining({kind:'SOURCE_FRAMING',startByte:boundary,endByte:boundary+Buffer.byteLength(separator)}));
 await expect(page.getByLabel('Beginner analysis summary')).toBeVisible();
 await expect(page.getByRole('button',{name:'Review Fields',exact:true})).toBeDisabled();
 await expect(page.getByRole('button',{name:'Create Parser',exact:true})).toHaveCount(0);
});

test('Journal timestamp-first LF export preserves records and the terminal delimiter',async({page})=>{
 const first='__REALTIME_TIMESTAMP=1797253200000000\nMESSAGE=진행=완료 🌐\n_PID=19';
 const second='_BOOT_ID=00000000000000000000000000000009\nMESSAGE=다음\t기록\n_PID=21';
 const raw=first+'\n\n'+second+'\n\n';
 const bytes=Buffer.from(raw,'utf8');
 await page.goto('/');
 await page.getByLabel('Auto Parser file upload').setInputFiles({name:'journal-terminal-lf.export',mimeType:'text/plain',buffer:bytes});
 const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const response=await pending,b:MultiPassBatchPreview=await response.json();
 expect(response.request().postDataJSON().raw).toBe(raw);
 expect(b).toMatchObject({eventCount:2,sourceBytes:bytes.length,sourceSha256:createHash('sha256').update(bytes).digest('hex'),nativeVerified:false,targetVerified:false});
 expect(b.events.map(e=>bytes.subarray(e.startByte,e.endByte).toString())).toEqual([first,second]);
 expect(b.separators.map(e=>[e.kind,e.startByte,e.endByte])).toEqual([
  ['SOURCE_FRAMING',Buffer.byteLength(first),Buffer.byteLength(first)+2],
  ['SOURCE_FRAMING',bytes.length-2,bytes.length],
 ]);
 expect(b.events.map(e=>e.preview.status)).toEqual(['PARTIAL','PARTIAL']);
 expect(b.events.map(e=>e.preview.fields)).toEqual([
  {__REALTIME_TIMESTAMP:'1797253200000000',MESSAGE:'진행=완료 🌐',_PID:'19'},
  {_BOOT_ID:'00000000000000000000000000000009',MESSAGE:'다음\t기록',_PID:'21'},
 ]);
 for(const e of b.events){
   const record=bytes.subarray(e.startByte,e.endByte);
   for(const s of e.preview.spans)expect(record.subarray(s.startByte,s.endByte).toString()).toBe((e.preview.fields as Record<string,unknown>)[s.path]);
 }
 await expect(page.getByLabel('Beginner analysis summary')).toBeVisible();
 await expect(page.getByRole('button',{name:'Review Fields',exact:true})).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

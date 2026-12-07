import {test,expect,type Page} from '@playwright/test';
import {createHash} from 'node:crypto';
// Authored protocol structures only; not physical-device wire or Stellar native proof.
const audit=[
 'type=SYSCALL msg=audit(1760870000.123:12): syscall=59 success=yes user="김민수"',
 'type=PATH msg=audit(1760870000.123:12): name="/tmp/한글"',
 'type=USER_LOGIN msg=audit(1760870000.125:13): res=failed',
].join('\n')+'\n';
const cri=[
 '2026-10-19T08:20:00.123456789Z stdout P 안녕',
 '2026-10-19T08:20:01.123456789Z stdout F 하세요',
 '2026-10-19T08:20:02Z stderr F denied',
].join('\n')+'\n';
const docker=[
 JSON.stringify({log:'user=김민수\n',stream:'stdout',time:'2026-10-19T08:20:00.123456789Z'}),
 JSON.stringify({log:'connection denied\n',stream:'stderr',time:'2026-10-19T08:20:01Z'}),
].join('\n')+'\n';
const cases=[
 {label:'Linux Audit multi-record event serial',source:audit,count:2,syntax:'LINUX_AUDIT_SERIAL_GROUP',value:'김민수',statuses:['PARTIAL','PARTIAL']},
 {label:'Kubernetes CRI P/F message boundaries',source:cri,count:2,syntax:'CRI_PARTIAL_FINAL_GROUP',value:'안녕',statuses:['PARTIAL','PARTIAL']},
 {label:'Docker JSON-file source wrapper',source:docker,count:2,syntax:'DOCKER_JSON_FILE',value:'김민수',statuses:['PARTIAL','PARTIAL']},
 {label:'Malformed CRI partial without final event fails closed',
   source:'2026-10-19T08:20:00Z stdout P insecure\n',count:1,syntax:'UNSUPPORTED_SOURCE_CONTAINER',
   value:'',statuses:['RAW_ONLY']},
] as const;
async function responseFor(page:Page,source:string){
 const batches:Record<string,unknown>[]=[];
 const errors:string[]=[];
 page.on('pageerror',error=>errors.push(error.message));
 page.on('response',async res=>{
  if(res.url().endsWith('/api/v1/multipass/preview-batch')&&res.ok())
   batches.push(await res.json() as Record<string,unknown>);
 });
 await page.goto('/');
 await page.getByLabel('Auto Parser raw logs').fill(source);
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 await expect.poll(()=>batches.length,{timeout:22000}).toBe(1);
 await expect(page.getByLabel('Beginner analysis summary')).toBeVisible();
 await expect(page.getByLabel('Auto Parser raw logs')).toHaveValue(source);
 expect(errors).toEqual([]);
 return batches[0]!;
}
for(const entry of cases){
 test(entry.label+' — exact source bytes, partial honesty, browser recovery',async({page})=>{
  const body=await responseFor(page,entry.source);
  expect(body.eventCount).toBe(entry.count);
  expect(body.sourceSha256).toBe(createHash('sha256').update(entry.source).digest('hex'));
  expect(body.sourceBytes).toBe(Buffer.byteLength(entry.source));
  const frames=body.events as Array<{
    startByte:number;endByte:number;
    preview:{status:string;syntax:string;issues:string[];nativeVerified:boolean;
     targetVerified:boolean;fields:Record<string,unknown>};
  }>;
  expect(frames.map(frame=>frame.preview.status)).toEqual(entry.statuses);
  expect(frames.map(frame=>frame.preview.syntax)).toContain(entry.syntax);
  expect(frames.every(frame=>frame.preview.nativeVerified===false&&frame.preview.targetVerified===false))
    .toBeTruthy();
  const whole=Buffer.from(entry.source);
  if(entry.value)expect(JSON.stringify(frames.map(f=>f.preview.fields))).toContain(entry.value);
  for(const frame of frames){
   expect(whole.subarray(frame.startByte,frame.endByte).length).toBeGreaterThan(0);
   if(frame.preview.status==='PARTIAL')
    expect(frame.preview.issues).toContain('FRAMING_ORIGINAL_CONTAINER_NOT_IN_DRAFT_COMPILER');
   // Values are checked across the whole batch below; the second event
   // need not contain a value present in the first event.

  }
  const separators=body.separators as Array<{startByte:number;endByte:number}>;
  const accounted=[
   ...frames.map(x=>[x.startByte,x.endByte]),
   ...separators.map(x=>[x.startByte,x.endByte])
  ].sort((a,b)=>a[0]!-b[0]!);
  let cursor=0;
  for(const [start,end] of accounted){
    expect(start).toBe(cursor);
    expect(end).toBeGreaterThan(cursor);
    cursor=end!;
  }
  expect(cursor).toBe(whole.byteLength);
  const review=page.getByRole('button',{name:'Review Fields',exact:true});
  await expect(review).toBeDisabled();
  // The beginner analysis summary and exact API response replace the retired
  // advanced ledger. Event boundaries and every byte are asserted above.
  await expect(page.getByLabel('Beginner analysis summary')).toBeVisible();
  await expect(page.getByLabel('Auto Parser raw logs')).toHaveValue(entry.source);
  if(entry.syntax==='UNSUPPORTED_SOURCE_CONTAINER'){
    expect(frames[0]?.preview.issues).toContain('FRAMING_CRI_UNTERMINATED_PARTIAL');
    const inspector=page.getByLabel('Parse problem inspector');
    await expect(inspector).toContainText('Export a complete CRI sample');
    await expect(inspector).toContainText('final F record');
    await expect(inspector.getByRole('button',{name:'Fix with ChatGPT'})).toHaveCount(0);
    await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
  }
 });
}

test('Linux Audit keeps identical timestamp and serial separate across source hosts',async({page})=>{
 const key='msg=audit(1760870000.123:12):';
 const a='node=fixture-a type=SYSCALL '+key+' syscall=59 success=yes user="검증"';
 const a2='node=fixture-a type=PATH '+key+' name="/tmp/예제"';
 const b='node=fixture-b type=USER_LOGIN '+key+' res=failed acct="별도"';
 const again='node=fixture-a type=PATH '+key+' name="/tmp/다음"';
 const raw=[a,a2,b,again].join('\n')+'\n';
 const bytes=Buffer.from(raw);
 const batch=await responseFor(page,raw);
 expect(batch).toMatchObject({eventCount:3,sourceBytes:bytes.length,
   sourceSha256:createHash('sha256').update(bytes).digest('hex'),nativeVerified:false,targetVerified:false});
 const events=batch.events as Array<{startByte:number;endByte:number;preview:{status:string;syntax:string;
   fields:{audit:{serial:string;timestamp:string;records:{node:string;type:string}[]}};
   spans:{path:string;startByte:number;endByte:number}[]}}>;
 const expected=[[a,a2], [b], [again]];
 const hosts=[['fixture-a','fixture-a'],['fixture-b'],['fixture-a']];
 const types=[['SYSCALL','PATH'],['USER_LOGIN'],['PATH']];
 for(const [i,event] of events.entries()){
  const exact=bytes.subarray(event.startByte,event.endByte);
  expect(exact.toString()).toBe(expected[i]!.join('\n'));
  expect(event.preview).toMatchObject({status:'PARTIAL',syntax:'LINUX_AUDIT_SERIAL_GROUP'});
  const audit=event.preview.fields.audit;
  expect(audit).toMatchObject({serial:'12',timestamp:'1760870000.123'});
  expect(audit.records.map(r=>r.node)).toEqual(hosts[i]);
  expect(audit.records.map(r=>r.type)).toEqual(types[i]);
  for(const [index,record] of audit.records.entries()){
   const span=event.preview.spans.find(s=>s.path==='audit.records['+index+'].node');
   expect(span).toBeDefined();
   expect(exact.subarray(span!.startByte,span!.endByte).toString()).toBe(record.node);
  }
 }
 await expect(page.getByRole('button',{name:'Review Fields',exact:true})).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

test('an incomplete Docker JSON-file sample needs a fresh export, not a parsing rule',async({page})=>{
 const input=page.getByLabel('Auto Parser raw logs');
 const rows=[
   {log:'합성 예제\n내부 줄바꿈',stream:'stdout',time:'2026-12-06T08:20:00.123456789Z'},
   {log:'두 번째 이벤트\n',stream:'stderr',time:'2026-12-06T08:20:01.123456789Z'},
 ];
 const full=rows.map(row=>JSON.stringify(row)).join('\n')+'\n';
 const broken=full.slice(0,-1);
 const preview=async(raw:string)=>{
   await input.fill(raw);
   const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
   await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
   const response=await pending;
   expect(response.request().postDataJSON().raw).toBe(raw);
   const batch=await response.json();
   expect(batch).toMatchObject({sourceBytes:Buffer.byteLength(raw),
     sourceSha256:createHash('sha256').update(raw).digest('hex'),nativeVerified:false,targetVerified:false});
   await expect(input).toHaveValue(raw);
   return batch;
 };

 await page.goto('/');
 const incomplete=await preview(broken);
 expect(incomplete.eventCount).toBe(1);
 expect(incomplete.events[0]).toMatchObject({startByte:0,endByte:Buffer.byteLength(broken),
   preview:{status:'RAW_ONLY',syntax:'UNSUPPORTED_SOURCE_CONTAINER',fields:{},
     issues:['FRAMING_DOCKER_INCOMPLETE_OR_NON_LF_STREAM']}});
 const inspector=page.getByLabel('Parse problem inspector');
 await expect(inspector).toContainText('Export a complete Docker JSON-file sample');
 await expect(inspector).toContainText('including the final line ending');
 await expect(inspector.getByRole('button',{name:'Fix with ChatGPT'})).toHaveCount(0);
 const review=page.getByRole('button',{name:'Review Fields',exact:true});
 await expect(review).toBeDisabled();

 const complete=await preview(full);
 expect(complete.eventCount).toBe(2);
 for(const [index,row] of complete.events.entries()){
   const lexical=Buffer.from(full).subarray(row.startByte,row.endByte).toString('utf8');
   expect(lexical).toBe(JSON.stringify(rows[index]));
   expect(row.preview).toMatchObject({status:'PARTIAL',syntax:'DOCKER_JSON_FILE',fields:rows[index],
     nativeVerified:false,targetVerified:false});
 }
 await expect(inspector).toContainText('not yet be verified for this exact transport or container');
 await expect(review).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

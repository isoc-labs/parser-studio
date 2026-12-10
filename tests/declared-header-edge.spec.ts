import {test,expect} from '@playwright/test';

type SourceSpan={path:string;startByte:number;endByte:number};
type SourceEvent={startByte:number;preview:{status:string;syntax:string;fields:Record<string,unknown>;spans:SourceSpan[]}};
type Batch={eventCount:number;sourceBytes:number;separators:{kind:string}[];events:SourceEvent[]};

const w3c=[
 '#Version: 1.0','#Fields: date c-ip sc-status','2026-12-03 192.0.2.17 200',
 '#Fields: sc-status c-ip date','403 192.0.2.29 2026-12-03',
 '500 192.0.2.31','502 192.0.2.33 2026-12-03 EXTRA','',
].join('\r\n');
const zeek=[
 '#separator \\x09','#set_separator\t,','#empty_field\t(empty)','#unset_field\t-','#path\tconn',
 '#fields\tts\tuid\tid.orig_h\tservice','#types\ttime\tstring\taddr\tstring',
 '1796300000.0\tC1\t192.0.2.10\t-','1796300001.0\tC2\t192.0.2.11\t(empty)',
 '1796300002.0\tC3\t192.0.2.12\t\\x2d','#close\t2026-12-03','',
].join('\n');

for(const scenario of [
 {name:'W3C header changes and malformed row widths preserve distinct source evidence',
  filename:'iis.log', source:w3c, syntax:'W3C_EFL_DECLARED',
  status:['PARTIAL','PARTIAL','RAW_ONLY','RAW_ONLY'],metadata:3,field:'sc-status',values:['200','403',undefined,undefined]},
 {name:'Zeek declared unset, empty and escaped markers remain distinct in source review',
  filename:'conn.log', source:zeek, syntax:'ZEEK_TSV_DECLARED',
  status:['PARTIAL','PARTIAL','PARTIAL'],metadata:8,field:'service',values:['-','(empty)','\\x2d']},
]){
 test(scenario.name,async({page})=>{
  const bytes=Buffer.from(scenario.source,'utf8');
  await page.goto('/');
  await page.getByLabel('Auto Parser file upload').setInputFiles({name:scenario.filename,mimeType:'text/plain',buffer:bytes});
  const response=page.waitForResponse(r=>r.url().includes('/api/v1/multipass/preview-batch')&&r.ok());
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const result=await (await response).json() as Batch;
  expect(result.eventCount).toBe(scenario.status.length);
  expect(result.sourceBytes).toBe(bytes.length);
  expect(result.separators.filter(entry=>entry.kind==='SOURCE_METADATA')).toHaveLength(scenario.metadata);
  expect(result.events.map(entry=>entry.preview.syntax)).toEqual(scenario.status.map(()=>scenario.syntax));
  expect(result.events.map(entry=>entry.preview.status)).toEqual(scenario.status);
  expect(result.events.map(entry=>entry.preview.fields[scenario.field])).toEqual(scenario.values);
  for(const event of result.events){
    const span=event.preview.spans.find(entry=>entry.path===scenario.field);
    if(span)expect(bytes.subarray(event.startByte+span.startByte,event.startByte+span.endByte).toString()).toBe(event.preview.fields[scenario.field]);
  }
  await expect(page.getByLabel('Beginner analysis summary')).toBeVisible();
  await expect(page.getByRole('button',{name:'Review Fields',exact:true})).toBeDisabled();
 });
}

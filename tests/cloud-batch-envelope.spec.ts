import {createHash} from 'node:crypto';
import {test,expect,type Page} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const a={srcip:'192.0.2.21',action:'allow',message:'검증, 승인 🔒'};
const b={srcip:'198.51.100.22',action:'deny',message:'검증, 제외'};
const base={messageType:'DATA_MESSAGE',owner:'000000000000',logGroup:'/example/synthetic-audit',logStream:'test',subscriptionFilters:['synthetic']};
const wrappers=[
 {...base,logEvents:[
   {id:'synthetic-1',timestamp:1796352001000,message:JSON.stringify(a)},
   {id:'synthetic-2',timestamp:1796352002000,message:JSON.stringify(b)},
 ]},
 {...base,logEvents:[{id:'synthetic-3',timestamp:1796352003000,message:'사용자 변경 — srcip=203.0.113.25'}]},
];

async function analyze(page:Page,records:object[]){
 const lines=records.map(row=>JSON.stringify(row));
 const raw=lines.join('\n');
 const bytes=Buffer.from(raw,'utf8');
 await page.goto('/');
 await enterSyntheticParserIdentity(page);
 await page.getByLabel('Auto Parser raw logs').fill(raw);
 const waiting=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const response=await waiting;
 const batch:MultiPassBatchPreview=await response.json();
 expect(response.request().postDataJSON().raw).toBe(raw);
 expect(batch.sourceSha256).toBe(createHash('sha256').update(raw).digest('hex'));
 expect(batch.sourceBytes).toBe(bytes.length);
 expect(batch.eventCount).toBe(lines.length);
 expect(batch.nativeVerified).toBe(false);
 expect(batch.targetVerified).toBe(false);
 for(const [i,event] of batch.events.entries()){
   expect(event.preview.status).toBe('SOURCE_PARSED');
   expect(event.preview.fields).toEqual(records[i]);
   expect(bytes.subarray(event.startByte,event.endByte).toString('utf8')).toBe(lines[i]);
 }
 const review=page.getByRole('button',{name:'Review Fields',exact:true});
 await expect(review).toBeEnabled({timeout:20000});
 await review.click();
 await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
 const map=page.getByLabel('Map Fields stage');
 const check=map.getByLabel('Sample output check');
 await check.getByText('Choose required fields',{exact:true}).click();
 await check.getByLabel('Required Stellar field').fill('srcip');
 await check.getByRole('button',{name:'Add required field',exact:true}).click();
 return {map,check,lines};
}

test('cloud audit batch strings are preserved without becoming normalized member events',async({page})=>{
 const {map,check,lines}=await analyze(page,wrappers);
 await expect(check).toContainText('Parsing complete: 2 / 2 events');
 await expect(check).toContainText('srcip · 0 / 2 events');
 await check.getByRole('button',{name:'Review srcip in event 1',exact:true}).click();
 const missing=check.getByLabel('Missing output example');
 await missing.getByText('Compare original and output',{exact:true}).click();
 await expect(missing.locator('pre').first()).toHaveText(lines[0]!);
 await expect.poll(async()=>JSON.parse((await missing.locator('pre').last().textContent())??'{}').srcip).toBeUndefined();
 await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

test('explicitly unpacked cloud audit events emit only their own source address',async({page})=>{
 const {map,check}=await analyze(page,[a,b]);
 await expect(check).toContainText('Parsing complete: 2 / 2 events');
 await expect(check).toContainText('srcip · 2 / 2 events');
 const normalized=map.locator('.normalization-full-preview pre').nth(2);
 for(const [i,event] of [a,b].entries()){
   await map.getByLabel('Normalization review event').selectOption({index:i});
   await expect.poll(async()=>JSON.parse((await normalized.textContent())??'{}').srcip).toBe(event.srcip);
 }
 await map.getByRole('button',{name:'Create Parser',exact:true}).click();
 await page.getByRole('button',{name:'Create Parser Files',exact:true}).click();
 const files=page.getByLabel('Generated parser files');
 await expect(files).toContainText('Parser files created successfully');
 await expect(files).toContainText('Native runtime and Stellar target verification are separate');
});

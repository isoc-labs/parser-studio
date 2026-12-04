import {createHash} from 'node:crypto';
import {test,expect,type Page} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const maxSafe='{"audit_id":9007199254740991,"action":"allow","srcip":"192.0.2.31","note":"경계 숫자"}';
const inexact='{"audit_id":9007199254740993.0,"action":"deny","srcip":"203.0.113.32","note":"보존 필요 🔒"}';
const exactText='{"audit_id":"9007199254740993","action":"deny","srcip":"198.51.100.33","note":"문자열 ID"}';
const rawInteger=inexact.replace('9007199254740993.0','9007199254740993');

async function analyze(page:Page,lines:string[]){
 const raw=lines.join('\n');
 const bytes=Buffer.from(raw,'utf8');
 await page.goto('/');
 await enterSyntheticParserIdentity(page);
 const source=page.getByLabel('Auto Parser raw logs');
 await source.fill(raw);
 const waiting=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const response=await waiting;
 const body=await response.text();
 const batch=JSON.parse(body) as MultiPassBatchPreview;
 expect(response.request().postDataJSON().raw).toBe(raw);
 expect(batch.sourceSha256).toBe(createHash('sha256').update(raw).digest('hex'));
 expect(batch.sourceBytes).toBe(bytes.length);
 expect(batch.eventCount).toBe(lines.length);
 for(const [i,event] of batch.events.entries())
   expect(bytes.subarray(event.startByte,event.endByte).toString('utf8')).toBe(lines[i]);
 return {batch,body,source};
}

test('NDJSON audit ID precision guidance distinguishes unsafe numeric input from exact quoted IDs',async({page})=>{
 const {batch,source}=await analyze(page,[maxSafe,inexact,exactText]);
 expect(batch.events.map(e=>e.preview.status)).toEqual(['SOURCE_PARSED','PARTIAL','SOURCE_PARSED']);
 expect(batch.events[0]!.preview.fields.audit_id).toBe(Number.MAX_SAFE_INTEGER);
 expect(batch.events[1]!.preview.issues).toContain('SOURCE_SYNTAX_ERROR:JSON_NUMBER_PRECISION_UNSAFE');
 expect(batch.events[1]!.preview.fields.audit_id).toBeUndefined();
 expect(batch.events[2]!.preview.fields.audit_id).toBe('9007199254740993');
 const inspector=page.getByLabel('Parse problem inspector');
 await expect(inspector).toContainText('cannot be kept digit for digit: 9007199254740993.0');
 await expect(inspector).toContainText('A parsing rule cannot repair this');
 await expect(inspector).toContainText('Export the exact number as text');
 await expect(inspector.getByRole('button',{name:'Fix with ChatGPT'})).toHaveCount(0);
 const offer=page.getByLabel('Readable events',{exact:true});
 await expect(offer).toContainText('2 of 3 events were read completely');
 await offer.getByRole('button',{name:'Continue with readable events'}).click();
 await expect(source).toHaveValue(maxSafe+'\n'+exactText);
 const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
 await review.click();
 await page.getByRole('button',{name:'Map Fields',exact:true}).last().click();
 const map=page.getByLabel('Map Fields stage');
 const check=map.getByLabel('Sample output check');
 await expect(check).toContainText('Selected sample parsed: 2 / 2 events');
 await expect(check).toContainText('1 original event excluded.');
 const normalized=map.locator('.normalization-full-preview pre').nth(2);
 for(const [i,address] of ['192.0.2.31','198.51.100.33'].entries()){
   await map.getByLabel('Normalization review event').selectOption({index:i});
   await expect.poll(async()=>JSON.parse((await normalized.textContent())??'{}').srcip).toBe(address);
 }
});

test('NDJSON audit keeps a long unquoted integer out of the readable subset',async({page})=>{
 const {body,source}=await analyze(page,[maxSafe,rawInteger,exactText]);
 expect(body).toMatch(/"audit_id"\s*:\s*9007199254740993(?=[,}])/);
 const inspector=page.getByLabel('Parse problem inspector');
 await expect(inspector).toContainText('cannot be kept digit for digit: 9007199254740993.');
 await expect(inspector).toContainText('Export the exact number as text');
 await expect(inspector.getByRole('button',{name:'Fix with ChatGPT'})).toHaveCount(0);
 await expect(source).toHaveValue(maxSafe+'\n'+rawInteger+'\n'+exactText);
 const offer=page.getByLabel('Readable events',{exact:true});
 await expect(offer).toContainText('2 of 3 events were read completely');
 await offer.getByRole('button',{name:'Continue with readable events'}).click();
 await expect(source).toHaveValue(maxSafe+'\n'+exactText);
});

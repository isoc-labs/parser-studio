import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

test('Endpoint file hashes do not borrow process or alternate hash algorithms',async({page})=>{
 test.setTimeout(65000);
 const hashes=['0123456789abcdef'.repeat(4),'fedcba9876543210'.repeat(4),undefined];
 const rows=hashes.map((sha256,index)=>({
   event:{category:'file',action:'create'},
   target:{hash:{sha256,md5:'0123456789abcdef'.repeat(2)}},
   process:{hash:{sha256:'9e'.repeat(32)}},
   message:'합성 파일 이벤트 '+(index+1),
 }));
 const lines=rows.map(x=>JSON.stringify(x));
 const source=lines.join('\n');
 const bytes=Buffer.from(source);
 await page.goto('/');
 await enterSyntheticParserIdentity(page);
 await page.getByLabel('Auto Parser raw logs').fill(source);
 const waiting=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const trace=await waiting;
 const preview:MultiPassBatchPreview=await trace.json();
 expect(trace.request().postDataJSON().raw).toBe(source);
 expect(preview.sourceSha256).toBe(createHash('sha256').update(bytes).digest('hex'));
 expect(preview.events.map(item=>item.preview.status)).toEqual(['SOURCE_PARSED','SOURCE_PARSED','SOURCE_PARSED']);
 for(const [i,event] of preview.events.entries()){
   const record=bytes.subarray(event.startByte,event.endByte);
   expect(record.toString()).toBe(lines[i]);
   const span=event.preview.spans.find(value=>value.path==='target.hash.sha256');
   const rawValue=span?record.subarray(span.startByte,span.endByte).toString():undefined;
   expect(rawValue).toBe(hashes[i]===undefined?undefined:JSON.stringify(hashes[i]));
 }
 await page.getByRole('button',{name:'Review Fields',exact:true}).click();
 await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
 const map=page.getByLabel('Map Fields stage');
 const verdict=map.getByLabel('Sample output check');
 await expect(verdict).toContainText('Parsing complete: 3 / 3 events');
 await verdict.getByText('Choose required fields',{exact:true}).click();
 await verdict.getByLabel('Required Stellar field').fill('file.hash.sha256');
 await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
 await expect(verdict).toContainText('file.hash.sha256 · 0 / 3 events');
 const row=map.getByLabel('Field mapping editor').locator('article[data-source-path="target.hash.sha256"]');
 if(await row.count()===0){
   const sourceFields=map.getByLabel('Source fields');
   await sourceFields.getByLabel('Search source fields').fill('target.hash.sha256');
   await sourceFields.getByRole('button',{name:'sha256',exact:true}).click();
   await sourceFields.getByRole('button',{name:'Keep as vendor field'}).click();
 }
 const vendor=map.locator('details.normalization-vendor-list');
 if(await vendor.count()&&!await row.isVisible())await vendor.locator('summary').click();
 await row.locator('input[aria-label^="Stellar field"]').fill('file.hash.sha256');
 await expect(verdict).toContainText('file.hash.sha256 · 2 / 3 events');
 const output=map.locator('.normalization-full-preview pre').nth(2);
 for(const [i,value] of hashes.entries()){
   await map.getByLabel('Normalization review event').selectOption({index:i});
   await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').file?.hash?.sha256).toBe(value);
 }
 await verdict.getByRole('button',{name:'Review file.hash.sha256 in event 3',exact:true}).click();
 const example=verdict.getByLabel('Missing output example');
 await example.getByText('Compare original and output',{exact:true}).click();
 await expect(example.locator('pre').first()).toHaveText(lines[2]!);
 expect(JSON.parse((await example.locator('pre').last().textContent())??'{}').file?.hash?.sha256).toBeUndefined();
 await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
});

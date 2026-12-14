import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const rows=[
 {id:'lb-1',upstream:{port:8443},listener:{port:443},reason:'연결됨'},
 {id:'lb-2',upstream:{port:null},listener:{port:443},reason:'업스트림 미선택'},
 {id:'lb-3',upstream:{port:''},listener:{port:443},reason:'업스트림 빈 문자열'},
];
test('upstream port review distinguishes numeric output from explicit null and empty string',async({page})=>{
 const lines=rows.map(row=>JSON.stringify(row));
 const raw=lines.join('\n');
 const bytes=Buffer.from(raw,'utf8');
 await page.goto('/');
 await enterSyntheticParserIdentity(page);
 const source=page.getByLabel('Auto Parser raw logs');
 await source.fill(raw);
 const waiting=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const response=await waiting;
 const batch:MultiPassBatchPreview=await response.json();
 expect(response.request().postDataJSON().raw).toBe(raw);
 expect(batch.sourceBytes).toBe(bytes.length);
 expect(batch.sourceSha256).toBe(createHash('sha256').update(bytes).digest('hex'));
 expect(batch.eventCount).toBe(3);
 expect(batch.nativeVerified).toBe(false);
 expect(batch.targetVerified).toBe(false);
 for(const [i,event] of batch.events.entries()){
   expect(event.preview.status).toBe('SOURCE_PARSED');
   expect(event.preview.fields).toEqual(rows[i]);
   const record=bytes.subarray(event.startByte,event.endByte);
   expect(record.toString('utf8')).toBe(lines[i]);
   const span=event.preview.spans.find(item=>item.path==='upstream.port');
   expect(span).toBeDefined();
   expect(record.subarray(span!.startByte,span!.endByte).toString('utf8')).toBe(JSON.stringify(rows[i]!.upstream.port));
 }
 await page.getByRole('button',{name:'Review Fields',exact:true}).click();
 await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
 const map=page.getByLabel('Map Fields stage');
 const check=map.getByLabel('Sample output check');
 await expect(check).toContainText('Parsing complete: 3 / 3 events');
 await check.getByText('Choose required fields',{exact:true}).click();
 await check.getByLabel('Required Stellar field').fill('dstport');
 await check.getByRole('button',{name:'Add required field',exact:true}).click();
 await expect(check).toContainText('dstport · 0 / 3 events');
 const row=map.getByLabel('Field mapping editor').locator('article[data-source-path="upstream.port"]');
 if(await row.count()===0){
   const sourceFields=map.getByLabel('Source fields');
   await sourceFields.getByLabel('Search source fields').fill('upstream.port');
   await sourceFields.getByRole('button',{name:'port',exact:true}).click();
   await sourceFields.getByRole('button',{name:'Keep as vendor field'}).click();
 }
 const vendorList=map.locator('details.normalization-vendor-list');
 if(await vendorList.count()&&!await row.isVisible())await vendorList.locator('summary').click();
 await row.locator('input[aria-label^="Stellar field"]').fill('dstport');
 await expect(check).toContainText('dstport · 1 / 3 events');
 const output=map.locator('.normalization-full-preview pre').nth(2);
 await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').dstport).toBe(8443);
 for(const index of [1,2]){
   await map.getByLabel('Normalization review event').selectOption({index});
   await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').dstport).toBeUndefined();
 }
 await check.getByRole('button',{name:'Review dstport in event 2',exact:true}).click();
 const missing=check.getByLabel('Missing output example');
 await missing.getByText('Compare original and output',{exact:true}).click();
 await expect(missing.locator('pre').first()).toHaveText(lines[1]!);
 await expect(missing.locator('pre').last()).not.toContainText('"dstport"');
 const create=map.getByRole('button',{name:'Create Parser',exact:true});
 await expect(create).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

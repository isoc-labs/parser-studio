import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const rows=[
 {'client.address':'203.0.113.7',client:{address:'192.0.2.8'},note:'서로 다른 두 주소'},
 {'client.address':'203.0.113.9',note:'중첩 주소 없음'},
];
test('an ambiguous dotted JSON field is not emitted or sent for mapping assistance',async({page})=>{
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
 expect(batch.eventCount).toBe(2);
 expect(batch.nativeVerified).toBe(false);
 expect(batch.targetVerified).toBe(false);
 for(const [i,event] of batch.events.entries()){
   expect(event.preview.status).toBe('SOURCE_PARSED');
   expect(event.preview.fields).toEqual(rows[i]);
   const source=bytes.subarray(event.startByte,event.endByte);
   expect(source.toString('utf8')).toBe(lines[i]);
   expect(event.preview.spans.filter(x=>x.path==='client.address')
     .map(x=>source.subarray(x.startByte,x.endByte).toString('utf8')))
     .toEqual(i===0?['"203.0.113.7"','"192.0.2.8"']:['"203.0.113.9"']);
 }
 await page.getByRole('button',{name:'Review Fields',exact:true}).click();
 await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
 const map=page.getByLabel('Map Fields stage');
 const check=map.getByLabel('Sample output check');
 await expect(check).toContainText('Parsing complete: 2 / 2 events');
 await check.getByText('Choose required fields',{exact:true}).click();
 await check.getByLabel('Required Stellar field').fill('srcip');
 await check.getByRole('button',{name:'Add required field',exact:true}).click();
 await expect(check).toContainText('srcip · 0 / 2 events');
 const row=map.getByLabel('Field mapping editor').locator('article[data-source-path="client.address"]');
 if(await row.count()===0){
   const sourceFields=map.getByLabel('Source fields');
   await sourceFields.getByLabel('Search source fields').fill('client.address');
   await sourceFields.getByRole('button',{name:'address',exact:true}).click();
   await sourceFields.getByRole('button',{name:'Keep as vendor field'}).click();
 }
 const vendorList=map.locator('details.normalization-vendor-list');
 if(await vendorList.count()&&!await row.isVisible())await vendorList.locator('summary').click();
 await row.locator('input[aria-label^="Stellar field"]').fill('srcip');
 await expect(check).toContainText('srcip · 1 / 2 events');
 const output=map.locator('.normalization-full-preview pre').nth(2);
 await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').srcip).toBeUndefined();
 await map.getByLabel('Normalization review event').selectOption({index:1});
 await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').srcip).toBe('203.0.113.9');
 await check.getByRole('button',{name:'Review srcip in event 1',exact:true}).click();
 const missing=check.getByLabel('Missing output example');
 await missing.getByText('Compare original and output',{exact:true}).click();
 await expect(missing.locator('pre').first()).toHaveText(lines[0]!);
 await expect(missing.locator('pre').last()).not.toContainText('"srcip"');
 const assistant=map.getByLabel('ChatGPT JSONata field mapping');
 await assistant.getByRole('button',{name:'Improve mappings with ChatGPT JSONata'}).click();
 await assistant.getByRole('button',{name:'Prepare Mapping Prompt'}).click();
 await expect(assistant.getByRole('alert')).toContainText('ambiguous dotted keys and nested source paths');
 await expect(assistant.getByLabel('ChatGPT JSONata mapping prompt')).toHaveCount(0);
 const create=map.getByRole('button',{name:'Create Parser',exact:true});
 await expect(create).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);

 // Export the intended address as a single nested value in each record.
 const corrected=[
   {client:{address:'192.0.2.31'},note:'중첩 주소만 내보냄'},
   {client:{address:'192.0.2.32'},note:'중첩 주소만 내보냄'},
 ];
 const replacement=corrected.map(event=>JSON.stringify(event)).join('\n');
 await page.getByRole('navigation',{name:'Auto Parser steps'}).getByRole('button',{name:/Add Logs$/}).click();
 await source.fill(replacement);
 const nextPreview=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const updated=await nextPreview;
 const updatedBatch:MultiPassBatchPreview=await updated.json();
 expect(updated.request().postDataJSON().raw).toBe(replacement);
 expect(updatedBatch.sourceSha256).toBe(createHash('sha256').update(replacement).digest('hex'));
 expect(updatedBatch.events.map(e=>e.preview.fields)).toEqual(corrected);
 expect(updatedBatch.events.map(e=>e.preview.spans.filter(x=>x.path==='client.address').length)).toEqual([1,1]);
 await page.getByRole('button',{name:'Review Fields',exact:true}).click();
 await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
 await expect(check).toContainText('Parsing complete: 2 / 2 events');
 await expect(check).toContainText('srcip · 2 / 2 events');
 await expect(missing).toHaveCount(0);
 for(const [index,event] of corrected.entries()){
   await map.getByLabel('Normalization review event').selectOption({index});
   await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').srcip).toBe(event.client.address);
 }
 await expect(assistant.getByText(/ambiguous dotted keys and nested source paths/)).toHaveCount(0);
 await expect(create).toBeEnabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

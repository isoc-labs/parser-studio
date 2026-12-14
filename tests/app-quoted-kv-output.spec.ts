import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const messages=['[state=idle, client=203.0.113.6, 메모]','[state=ready, client=203.0.113.7, 메모]'];
test('quoted Linux application message does not supply a missing client field',async({page})=>{
 const lines=[
   'Dec  4 23:40:00 example app[42]: component=cache status=ready message="'+messages[0]+'" client=192.0.2.4',
   'Dec  4 23:40:01 example app[43]: component=cache status=waiting message="'+messages[1]+'"',
 ];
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
   expect(event.preview.syntax).toBe('BSD_SYSLOG+KV');
   expect(event.preview.fields.body).toEqual({component:'cache',status:i===0?'ready':'waiting',
     message:messages[i],...(i===0?{client:'192.0.2.4'}:{})});
   const exact=bytes.subarray(event.startByte,event.endByte);
   const span=event.preview.spans.find(x=>x.path==='body.message');
   expect(span).toBeDefined();
   expect(exact.subarray(span!.startByte,span!.endByte).toString('utf8')).toBe(messages[i]);
   expect(bytes.subarray(event.startByte,event.endByte).toString('utf8')).toBe(lines[i]);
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
 const row=map.getByLabel('Field mapping editor').locator('article[data-source-path="body.client"]');
 if(await row.count()===0){
   const sourceFields=map.getByLabel('Source fields');
   await sourceFields.getByLabel('Search source fields').fill('body.client');
   await sourceFields.getByRole('button',{name:'client',exact:true}).click();
   await sourceFields.getByRole('button',{name:'Keep as vendor field'}).click();
 }
 const vendorList=map.locator('details.normalization-vendor-list');
 if(await vendorList.count()&&!await row.isVisible())await vendorList.locator('summary').click();
 await row.locator('input[aria-label^="Stellar field"]').fill('srcip');
 await expect(check).toContainText('srcip · 1 / 2 events');
 const output=map.locator('.normalization-full-preview pre').nth(2);
 await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').srcip).toBe('192.0.2.4');
 await map.getByLabel('Normalization review event').selectOption({index:1});
 await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').srcip).toBeUndefined();
 await check.getByRole('button',{name:'Review srcip in event 2',exact:true}).click();
 const missing=check.getByLabel('Missing output example');
 await missing.getByText('Compare original and output',{exact:true}).click();
 await expect(missing.locator('pre').first()).toHaveText(lines[1]!);
 await expect(missing.locator('pre').last()).not.toContainText('"srcip"');
 const create=map.getByRole('button',{name:'Create Parser',exact:true});
 await expect(create).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

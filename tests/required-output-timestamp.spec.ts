import {test,expect,type Page} from '@playwright/test';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

async function inspect(page:Page,lines:string[]){
 const raw=lines.join('\n');
 await page.goto('/');
 await enterSyntheticParserIdentity(page);
 await page.getByLabel('Auto Parser raw logs').fill(raw);
 const response=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const batch:MultiPassBatchPreview=await (await response).json();
 const bytes=Buffer.from(raw);
 expect(batch.sourceBytes).toBe(bytes.length);
 expect(batch.eventCount).toBe(lines.length);
 for(const [i,e] of batch.events.entries()){
   expect(e.preview.status).toBe('SOURCE_PARSED');
   expect(bytes.subarray(e.startByte,e.endByte).toString()).toBe(lines[i]);
 }
 return batch;
}
async function openMap(page:Page){
 const review=page.getByRole('button',{name:'Review Fields',exact:true});
 await expect(review).toBeEnabled({timeout:20000});
 await review.click();
 await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
 const map=page.getByLabel('Map Fields stage');
 const check=map.getByLabel('Sample output check');
 await check.getByText('Choose required fields',{exact:true}).click();
 await check.getByLabel('Required Stellar field').fill('timestamp');
 await check.getByRole('button',{name:'Add required field',exact:true}).click();
 return {map,check};
}
test('JSON audit timestamps retain explicit offset differences without inventing invalid or absent times',async({page})=>{
 test.setTimeout(75000);
 const values=['2026-12-03T01:05:07+09:00','2026-12-03T01:05:07-05:00','2026-12-03T01:05:07','2026-02-29T01:05:07Z',undefined];
 const lines=values.map((observed_at,i)=>JSON.stringify({observed_at,action:'allow',trace:'감사 🌐 '+i}));
 const b=await inspect(page,lines);
 expect(b.events.map(e=>e.preview.fields.observed_at)).toEqual(values);
 const {map,check}=await openMap(page);
 await expect(check).toContainText('timestamp · 0 / 5 events');
 const source=map.getByLabel('Source fields');
 const row=map.getByLabel('Field mapping editor').locator('article[data-source-path="observed_at"]');
 if(await row.count()===0){
   await source.getByRole('button',{name:'observed_at',exact:true}).click();
   await source.getByRole('button',{name:'Keep as vendor field'}).click();
 }
 const vendorList=map.locator('details.normalization-vendor-list');
 if(await vendorList.count()&&!await row.isVisible())await vendorList.locator('summary').click();
 await expect(row).toBeVisible();
 await row.locator('input[aria-label^="Stellar field"]').fill('timestamp');
 await expect(check).toContainText('timestamp · 2 / 5 events');
 const output=map.locator('.normalization-full-preview pre').nth(2);
 for(const [i,time] of ['2026-12-02T16:05:07.000Z','2026-12-03T06:05:07.000Z',undefined,undefined,undefined].entries()){
   if(i)await map.getByLabel('Normalization review event').selectOption({index:i});
   await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').timestamp).toBe(time);
 }
 await check.getByRole('button',{name:'Review timestamp in event 3',exact:true}).click();
 const missing=check.getByLabel('Missing output example');
 await missing.getByText('Compare original and output',{exact:true}).click();
 await expect(missing.locator('pre').first()).toHaveText(lines[2]!);
 await expect(missing.locator('pre').last()).not.toContainText('"timestamp"');
 const create=map.getByRole('button',{name:'Create Parser',exact:true});
 await expect(create).toBeDisabled();
 await check.getByRole('button',{name:'Remove required timestamp',exact:true}).click();
 await expect(create).toBeDisabled();
 await expect(map.getByLabel('Field mapping checks')).toContainText('event 4 · observed_at → timestamp');
 await row.getByRole('button',{name:/Remove normalization/}).click();
 await expect(create).toBeEnabled();
 await create.click();
 await page.getByRole('button',{name:'Create Parser Files',exact:true}).click();
 await expect(page.getByLabel('Generated parser files')).toContainText('Parser files created successfully');
});
test('RFC3164 header clock remains source text and does not satisfy a required timestamp',async({page})=>{
 test.setTimeout(75000);
 const lines=[
  '<134>Dec  3 01:05:07 edge-fw firewall: srcip=192.0.2.11 dstip=198.51.100.2 action=allow',
  '<134>Dec  3 01:05:08 edge-fw firewall: srcip=192.0.2.12 dstip=198.51.100.2 action=deny',
 ];
 const b=await inspect(page,lines);
 for(const [i,e] of b.events.entries()){
  expect(e.preview.fields.syslog).toMatchObject({month:'Dec',day:'3',time:'01:05:0'+(i+7)});
  expect(e.preview.fields.syslog).not.toHaveProperty('timestamp');
 }
 const {map,check}=await openMap(page);
 await expect(check).toContainText('timestamp · 0 / 2 events');
 await check.getByRole('button',{name:'Review timestamp in event 1',exact:true}).click();
 const missing=check.getByLabel('Missing output example');
 await missing.getByText('Compare original and output',{exact:true}).click();
 await expect(missing.locator('pre').first()).toHaveText(lines[0]!);
 await expect(missing.locator('pre').last()).not.toContainText('"timestamp"');
 const create=map.getByRole('button',{name:'Create Parser',exact:true});
 await expect(create).toBeDisabled();
 await check.getByRole('button',{name:'Remove required timestamp',exact:true}).click();
 await expect(create).toBeEnabled();
 await create.click();
 await page.getByRole('button',{name:'Create Parser Files',exact:true}).click();
 await expect(page.getByLabel('Generated parser files')).toContainText('Parser files created successfully');
});

test('Delayed audit delivery does not replace a missing event timestamp with collection time',async({page})=>{
 test.setTimeout(75000);
 const records=[
   {occurredAt:'2026-12-04T08:15:30+09:00',collectorReceivedAt:'2026-12-04T00:20:00Z',note:'지연 수신'},
   {occurredAt:'2026-12-04T08:16:21+09:00',collectorReceivedAt:'2026-12-04T00:20:01Z',note:'동일 배치'},
   {collectorReceivedAt:'2026-12-04T00:20:02Z',note:'발생 시간 없음'},
 ];
 const lines=records.map(record=>JSON.stringify({...record,service:'audit-forwarder'}));
 const batch=await inspect(page,lines);
 for(const [index,event] of batch.events.entries()){
   expect(event.preview.fields).toMatchObject(records[index]!);
   const bytes=Buffer.from(lines[index]!);
   const span=event.preview.spans.find(item=>item.path==='collectorReceivedAt')!;
   expect(bytes.subarray(span.startByte,span.endByte).toString()).toBe(JSON.stringify(records[index]!.collectorReceivedAt));
 }
 expect(batch.events[2]?.preview.fields).not.toHaveProperty('occurredAt');
 const {map,check}=await openMap(page);
 await expect(check).toContainText('Parsing complete: 3 / 3 events');
 const row=map.getByLabel('Field mapping editor').locator('article[data-source-path="occurredAt"]');
 if(await row.count()===0){
   const source=map.getByLabel('Source fields');
   await source.getByRole('button',{name:'occurredAt',exact:true}).click();
   await source.getByRole('button',{name:'Keep as vendor field'}).click();
 }
 const vendor=map.locator('details.normalization-vendor-list');
 if(await vendor.count()&&!await row.isVisible())await vendor.locator('summary').click();
 await row.locator('input[aria-label^="Stellar field"]').fill('timestamp');
 await expect(check).toContainText('timestamp · 2 / 3 events');
 const output=map.locator('.normalization-full-preview pre').nth(2);
 const expected=['2026-12-03T23:15:30.000Z','2026-12-03T23:16:21.000Z',undefined];
 for(const [index,time] of expected.entries()){
   await map.getByLabel('Normalization review event').selectOption({index});
   await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').timestamp).toBe(time);
 }
 await check.getByRole('button',{name:'Review timestamp in event 3',exact:true}).click();
 const missing=check.getByLabel('Missing output example');
 await missing.getByText('Compare original and output',{exact:true}).click();
 await expect(missing.locator('pre').first()).toHaveText(lines[2]!);
 await expect(missing.locator('pre').last()).not.toContainText('"timestamp"');
 await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
});

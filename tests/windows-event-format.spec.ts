import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const records=[
 {System:{EventID:4625,Computer:'EXAMPLE01'},EventData:{TargetUserName:'synthetic-a',IpAddress:'192.0.2.56'},
   RenderingInfo:{Message:'예시 문자열 & 테스트, 주소 203.0.113.56'}},
 {System:{EventID:4625,Computer:'EXAMPLE02'},EventData:{TargetUserName:'synthetic-b'},
   RenderingInfo:{Message:'메시지에만 들어 있는 주소 203.0.113.57 🔒'}},
];

test('Windows Event XML stays unverified; independently supplied JSON maps only the structured address',async({page})=>{
 const xml=records.map(r=>'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'+
   '<EventID>'+r.System.EventID+'</EventID><Computer>'+r.System.Computer+'</Computer></System><EventData>'+
   '<Data Name="TargetUserName">'+r.EventData.TargetUserName+'</Data>'+
   (r.EventData.IpAddress?'<Data Name="IpAddress">'+r.EventData.IpAddress+'</Data>':'')+
   '</EventData><RenderingInfo><Message>'+r.RenderingInfo.Message.replaceAll('&','&amp;')+'</Message></RenderingInfo></Event>');
 const json=records.map(r=>JSON.stringify(r));
 await page.goto('/');
 await enterSyntheticParserIdentity(page);
 const source=page.getByLabel('Auto Parser raw logs');
 const analyze=async(lines:string[])=>{
   const raw=lines.join('\n');
   const bytes=Buffer.from(raw,'utf8');
   await source.fill(raw);
   const waiting=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
   await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
   const response=await waiting;
   const batch:MultiPassBatchPreview=await response.json();
   expect(response.request().postDataJSON().raw).toBe(raw);
   expect(batch.sourceSha256).toBe(createHash('sha256').update(bytes).digest('hex'));
   expect(batch.sourceBytes).toBe(bytes.length);
   expect(batch.eventCount).toBe(2);
   expect(batch.nativeVerified).toBe(false);
   expect(batch.targetVerified).toBe(false);
   for(const [i,event] of batch.events.entries())
     expect(bytes.subarray(event.startByte,event.endByte).toString('utf8')).toBe(lines[i]);
   return batch;
 };

 const xmlBatch=await analyze(xml);
 for(const event of xmlBatch.events)expect(event.preview.status).not.toBe('SOURCE_PARSED');
 const inspector=page.getByLabel('Parse problem inspector');
 await expect(inspector).toContainText('Export Windows Event logs as JSON');
 await expect(source).toHaveValue(xml.join('\n'));
 await expect(page.getByRole('button',{name:'Review Fields',exact:true})).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);

 const jsonBatch=await analyze(json);
 for(const [i,event] of jsonBatch.events.entries()){
   expect(event.preview.status).toBe('SOURCE_PARSED');
   expect(event.preview.fields).toEqual(records[i]);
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
 const mapping=map.getByLabel('Field mapping editor').locator('article[data-source-path="EventData.IpAddress"]');
 if(!await mapping.count()){
   const sourceFields=map.getByLabel('Source fields');
   await sourceFields.getByLabel('Search source fields').fill('EventData.IpAddress');
   await sourceFields.getByRole('button',{name:'IpAddress',exact:true}).click();
   await sourceFields.getByRole('button',{name:'Keep as vendor field'}).click();
 }
 const vendor=map.locator('details.normalization-vendor-list');
 if(await vendor.count()&&!await mapping.isVisible())await vendor.locator('summary').click();
 await mapping.locator('input[aria-label^="Stellar field"]').fill('srcip');
 await expect(check).toContainText('srcip · 1 / 2 events');
 const output=map.locator('.normalization-full-preview pre').nth(2);
 await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').srcip).toBe('192.0.2.56');
 await map.getByLabel('Normalization review event').selectOption({index:1});
 await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').srcip).toBeUndefined();
 await check.getByRole('button',{name:'Review srcip in event 2',exact:true}).click();
 const missing=check.getByLabel('Missing output example');
 await missing.getByText('Compare original and output',{exact:true}).click();
 await expect(missing.locator('pre').first()).toHaveText(json[1]!);
 await expect(missing.locator('pre').last()).not.toContainText('"srcip"');
 await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
});

import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const rows=[
 {_SYSTEMD_UNIT:'example.service',_PID:'271',SYSLOG_PID:'999',MESSAGE:'서비스 시작'},
 {_SYSTEMD_UNIT:'example.service',_PID:['272','273'],SYSLOG_PID:'998',MESSAGE:'반복된 필드 값'},
 {_SYSTEMD_UNIT:'example.service',SYSLOG_PID:'997',MESSAGE:'전송 메타데이터 없음'},
];
test('journal JSON requires an exact scalar process ID without alternate PID fallback',async({page})=>{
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
   const found=(path:string)=>event.preview.spans.find(item=>item.path===path);
   const slice=(span:{startByte:number;endByte:number})=>record.subarray(span.startByte,span.endByte).toString('utf8');
   expect(slice(found('SYSLOG_PID')!)).toBe(JSON.stringify(rows[i]!.SYSLOG_PID));
   if(i===0)expect(slice(found('_PID')!)).toBe('"271"');
   if(i===1){
     const values=event.preview.spans.filter(item=>item.path.startsWith('_PID[')||item.path.startsWith('_PID.'));
     expect(values.map(slice)).toEqual(['"272"','"273"']);
   }
   if(i===2)expect(found('_PID')).toBeUndefined();
 }
 await page.getByRole('button',{name:'Review Fields',exact:true}).click();
 await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
 const map=page.getByLabel('Map Fields stage');
 const check=map.getByLabel('Sample output check');
 await expect(check).toContainText('Parsing complete: 3 / 3 events');
 await check.getByText('Choose required fields',{exact:true}).click();
 await check.getByLabel('Required Stellar field').fill('process_id');
 await check.getByRole('button',{name:'Add required field',exact:true}).click();
 await expect(check).toContainText('process_id · 0 / 3 events');
 const row=map.getByLabel('Field mapping editor').locator('article[data-source-path="_PID"]');
 if(await row.count()===0){
   const sourceFields=map.getByLabel('Source fields');
   await sourceFields.getByLabel('Search source fields').fill('_PID');
   await sourceFields.getByRole('button',{name:'_PID',exact:true}).click();
   await sourceFields.getByRole('button',{name:'Keep as vendor field'}).click();
 }
 const vendorList=map.locator('details.normalization-vendor-list');
 if(await vendorList.count()&&!await row.isVisible())await vendorList.locator('summary').click();
 await row.locator('input[aria-label^="Stellar field"]').fill('process_id');
 await expect(check).toContainText('process_id · 1 / 3 events');
 const output=map.locator('.normalization-full-preview pre').nth(2);
 await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').process_id).toBe(271);
 for(const index of [1,2]){
   await map.getByLabel('Normalization review event').selectOption({index});
   await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').process_id).toBeUndefined();
 }
 await check.getByRole('button',{name:'Review process_id in event 2',exact:true}).click();
 const missing=check.getByLabel('Missing output example');
 await missing.getByText('Compare original and output',{exact:true}).click();
 await expect(missing.locator('pre').first()).toHaveText(lines[1]!);
 await expect(missing.locator('pre').last()).not.toContainText('"process_id"');
 const create=map.getByRole('button',{name:'Create Parser',exact:true});
 await expect(create).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

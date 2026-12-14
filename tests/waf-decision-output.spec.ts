import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const rows=[
 {request_id:'example-1',http:{status_code:200},security:{decision:'deny'},note:'안내 페이지 반환'},
 {request_id:'example-2',http:{status_code:403},security:{decision:'allow'},note:'원본 서버가 요청 거부'},
 {request_id:'example-3',http:{status_code:403},note:'보안 정책 결정 없음'},
];

test('WAF decision coverage does not infer an action from the HTTP response',async({page})=>{
 const lines=rows.map(row=>JSON.stringify(row));
 const raw=lines.join('\n');
 const bytes=Buffer.from(raw,'utf8');
 await page.goto('/');
 await enterSyntheticParserIdentity(page);
 await page.getByLabel('Auto Parser raw logs').fill(raw);
 const waiting=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const response=await waiting;
 const batch:MultiPassBatchPreview=await response.json();
 expect(batch.sourceSha256).toBe(createHash('sha256').update(bytes).digest('hex'));
 expect(batch.sourceBytes).toBe(bytes.length);
 expect(response.request().postDataJSON().raw).toBe(raw);
 expect(batch.eventCount).toBe(3);
 expect(batch.nativeVerified).toBe(false);
 expect(batch.targetVerified).toBe(false);
 for(const [i,event] of batch.events.entries()){
   expect(event.preview.status).toBe('SOURCE_PARSED');
   expect(event.preview.fields).toEqual(rows[i]);
   expect(bytes.subarray(event.startByte,event.endByte).toString('utf8')).toBe(lines[i]);
 }
 await page.getByRole('button',{name:'Review Fields',exact:true}).click();
 await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
 const map=page.getByLabel('Map Fields stage');
 const check=map.getByLabel('Sample output check');
 await expect(check).toContainText('Parsing complete: 3 / 3 events');
 await check.getByText('Choose required fields',{exact:true}).click();
 await check.getByLabel('Required Stellar field').fill('action');
 await check.getByRole('button',{name:'Add required field',exact:true}).click();
 await expect(check).toContainText('action · 0 / 3 events');
 const mapping=map.getByLabel('Field mapping editor').locator('article[data-source-path="security.decision"]');
 if(!await mapping.count()){
   const sourceFields=map.getByLabel('Source fields');
   await sourceFields.getByLabel('Search source fields').fill('security.decision');
   await sourceFields.getByRole('button',{name:'decision',exact:true}).click();
   await sourceFields.getByRole('button',{name:'Keep as vendor field'}).click();
 }
 const vendor=map.locator('details.normalization-vendor-list');
 if(await vendor.count()&&!await mapping.isVisible())await vendor.locator('summary').click();
 await mapping.locator('input[aria-label^="Stellar field"]').fill('action');
 await expect(check).toContainText('action · 2 / 3 events');
 const output=map.locator('.normalization-full-preview pre').nth(2);
 for(const [i,decision] of ['deny','allow',undefined].entries()){
   await map.getByLabel('Normalization review event').selectOption({index:i});
   await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').action).toBe(decision);
 }
 await check.getByRole('button',{name:'Review action in event 3',exact:true}).click();
 const missing=check.getByLabel('Missing output example');
 await missing.getByText('Compare original and output',{exact:true}).click();
 await expect(missing.locator('pre').first()).toHaveText(lines[2]!);
 await expect(missing.locator('pre').last()).not.toContainText('"action"');
 await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
 await mapping.getByRole('button',{name:/Remove normalization/}).click();
 await expect(check).toContainText('action · 0 / 3 events');
 await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
});

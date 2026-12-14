import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

test('NDJSON audit entries with repeated decisions are excluded from the readable subset',async({page})=>{
 test.setTimeout(95000);
 const good='{"action":"deny","srcip":"192.0.2.31","note":"정상 이벤트 🔒"}';
 const conflicting='{"action":"allow","action":"deny","srcip":"198.51.100.32","note":"상반된 결정"}';
 const repeated='{"action":"allow","act\\u0069on":"allow","srcip":"203.0.113.33","note":"같은 결정 반복"}';
 const lines=[conflicting,good,repeated];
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
 expect(batch.sourceSha256).toBe(createHash('sha256').update(bytes).digest('hex'));
 expect(batch.sourceBytes).toBe(bytes.length);
 expect(batch.eventCount).toBe(3);
 expect(batch.nativeVerified).toBe(false);
 expect(batch.targetVerified).toBe(false);
 for(const [i,event] of batch.events.entries()){
   expect(bytes.subarray(event.startByte,event.endByte).toString('utf8')).toBe(lines[i]);
   if(i===1){
     expect(event.preview.status).toBe('SOURCE_PARSED');
     expect(event.preview.fields).toEqual(JSON.parse(good));
   }else{
     expect(event.preview.status).toBe('PARTIAL');
     expect(event.preview.issues).toContain('SOURCE_SYNTAX_ERROR:JSON_DUPLICATE_OR_UNSAFE_KEY');
     expect(event.preview.fields.action).toBeUndefined();
   }
 }
 const summary=page.getByLabel('Beginner analysis summary');
 await expect(summary).toContainText('1 of 3 log events structurally parsed');
 const inspector=page.getByLabel('Parse problem inspector');
 for(const index of [0,1]){
   await inspector.getByLabel('Problem event').selectOption({index});
   await expect(inspector.getByRole('heading',{name:'JSON field names need review'})).toBeVisible();
   await expect(inspector).toContainText('Check the JSON field names and export again');
   await expect(inspector).toContainText('repeated or unsupported field name');
   await expect(inspector.getByRole('button',{name:'Fix with ChatGPT'})).toHaveCount(0);
   await expect(inspector).not.toContainText('Map the remaining JSON fields');
 }
 const offer=page.getByLabel('Readable events',{exact:true});
 await expect(offer).toContainText('1 of 3 events were read completely');
 await expect(source).toHaveValue(raw);
 await offer.getByRole('button',{name:'Continue with readable events'}).click();
 await expect(source).toHaveValue(good);
 await expect(page.getByLabel('Events not covered by this parser')).toContainText('This parser covers 1 of your 3 events');
 const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
 await review.click();
 await page.getByRole('button',{name:'Map Fields',exact:true}).last().click();
 const map=page.getByLabel('Map Fields stage');
 const check=map.getByLabel('Sample output check');
 await expect(check).toContainText('Selected sample parsed: 1 / 1 events');
 await expect(check).toContainText('2 original events excluded.');
 const normalized=map.locator('.normalization-full-preview pre').nth(2);
 await expect.poll(async()=>JSON.parse((await normalized.textContent())??'{}').srcip).toBe('192.0.2.31');
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);

 // Review all original events again before using the complete audit re-export.
 const coverage=page.getByLabel('Events not covered by this parser');
 await coverage.getByRole('button',{name:'Return to all 3 logs',exact:true}).click();
 await expect(source).toHaveValue(raw);
 await expect(coverage).toHaveCount(0);
 const freshLines=[
   '{"action":"allow","srcip":"198.51.100.32","note":"결정 하나로 재내보냄"}',
   good,
   '{"action":"allow","srcip":"203.0.113.33","note":"중복 없이 재내보냄"}',
 ];
 const fresh=freshLines.join('\n');
 const wire=Buffer.from(fresh,'utf8');
 await source.fill(fresh);
 const nextRun=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch')&&
   r.request().postDataJSON().raw===fresh);
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const current:MultiPassBatchPreview=await (await nextRun).json();
 expect(current.sourceSha256).toBe(createHash('sha256').update(wire).digest('hex'));
 expect(current.sourceSha256).not.toBe(batch.sourceSha256);
 expect(current.events.map(e=>e.preview.status)).toEqual(['SOURCE_PARSED','SOURCE_PARSED','SOURCE_PARSED']);
 expect(current.events.map(e=>wire.subarray(e.startByte,e.endByte).toString('utf8'))).toEqual(freshLines);
 expect(current.events.map(e=>e.preview.fields.action)).toEqual(['allow','deny','allow']);
 expect(current.nativeVerified).toBe(false);
 expect(current.targetVerified).toBe(false);
 await expect(summary).toContainText('3 of 3 log events structurally parsed');
 await expect(inspector).toHaveCount(0);
 await expect(offer).toHaveCount(0);
 await expect(review).toBeEnabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

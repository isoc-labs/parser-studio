import {createHash} from 'node:crypto';
import {test,expect,type Page} from '@playwright/test';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const header='id,action,detail';
const incomplete='1,deny,"검토 시작\n이어진 내용\n2,allow,normal';
const repaired=['1,deny,"검토 시작\n이어진 내용"','2,allow,normal'];

async function analyze(page:Page,raw:string){
 const source=page.getByLabel('Auto Parser raw logs');
 await source.fill(raw);
 const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const response=await pending;
 expect(response.request().postDataJSON().raw).toBe(raw);
 const batch:MultiPassBatchPreview=await response.json();
 const blob=Buffer.from(raw);
 expect(batch).toMatchObject({sourceBytes:blob.length,sourceSha256:createHash('sha256').update(raw).digest('hex'),
   nativeVerified:false,targetVerified:false});
 await expect(source).toHaveValue(raw);
 return {blob,batch};
}

test('truncated CSV asks for a fresh export without inventing a row boundary',async({page})=>{
 await page.goto('/');
 const broken=await analyze(page,header+'\n'+incomplete);
 expect(broken.batch.eventCount).toBe(2);
 const frame=broken.batch.events[1]!;
 expect(broken.blob.subarray(frame.startByte,frame.endByte).toString()).toBe(incomplete);
 expect(frame.preview.status).toBe('RAW_ONLY');
 expect(frame.preview.issues).toContain('FRAMING_TRUNCATED_CSV');
 const inspector=page.getByLabel('Parse problem inspector');
 const problem=inspector.getByLabel('Problem event');
 if(await problem.count())await problem.selectOption({label:await problem.locator('option').filter({hasText:'Event 2'}).innerText()});
 await expect(inspector).toContainText('A CSV quoted field did not close');
 await expect(inspector).toContainText('Export a complete CSV sample');
 await expect(inspector.getByRole('button',{name:'Fix with ChatGPT'})).toHaveCount(0);
 const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
 await expect(review).toBeDisabled();

 const fresh=await analyze(page,[header,...repaired].join('\n'));
 expect(fresh.batch.eventCount).toBe(3);
 const [multiline,following]=fresh.batch.events.slice(1);
 expect(fresh.blob.subarray(multiline!.startByte,multiline!.endByte).toString()).toBe(repaired[0]);
 expect(fresh.blob.subarray(following!.startByte,following!.endByte).toString()).toBe(repaired[1]);
 expect(multiline!.preview.issues).toContain('FRAMING_MULTILINE_CSV_REVIEW');
 expect(fresh.batch.events.every(e=>!e.preview.issues.includes('FRAMING_TRUNCATED_CSV'))).toBe(true);
 await expect(review).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

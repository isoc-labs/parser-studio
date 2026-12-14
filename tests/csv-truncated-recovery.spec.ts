import {createHash} from 'node:crypto';
import {test,expect,type Page} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const header='id,action,detail';
const incomplete='1,deny,"검토 시작\n이어진 내용\n2,allow,normal';
const repaired=['1,deny,"검토 시작\n이어진 내용"','2,allow,normal'];

async function analyze(page:Page,raw:string,filename?:string){
 const source=page.getByLabel('Auto Parser raw logs');
 if(filename){
  await page.getByLabel('Auto Parser file upload').setInputFiles({
   name:filename,mimeType:'text/csv',buffer:Buffer.from(raw),
  });
  await expect(page.getByText(filename+' · Maximum 64 KiB / 500 events')).toBeVisible();
 }else await source.fill(raw);
 const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const response=await pending;
 expect(response.request().postDataJSON().raw).toBe(raw);
 const batch:MultiPassBatchPreview=await response.json();
 const blob=Buffer.from(raw);
 expect(batch).toMatchObject({sourceBytes:blob.length,sourceSha256:createHash('sha256').update(raw).digest('hex'),
   nativeVerified:false,targetVerified:false});
 await expect(source).toHaveValue(raw.replaceAll('\r\n','\n'));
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
 await expect(problem.locator('option:checked')).toContainText('Event 2');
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

test('uploaded CRLF CSV preserves an ambiguous tail and recovers exact complete record boundaries',async({page})=>{
 test.setTimeout(80000);
 await page.goto('/');
 await enterSyntheticParserIdentity(page);
 const crlf=(text:string)=>text.replaceAll('\n','\r\n');
 const tail=crlf(incomplete);
 const damaged=await analyze(page,header+'\r\n'+tail,'damaged-export.csv');
 const bad=damaged.batch.events[1]!;
 expect(damaged.batch.eventCount).toBe(2);
 expect(damaged.blob.subarray(bad.startByte,bad.endByte).toString()).toBe(tail);
 expect(bad.preview.issues).toContain('FRAMING_TRUNCATED_CSV');
 const inspector=page.getByLabel('Parse problem inspector');
 await expect(inspector.getByLabel('Problem event').locator('option:checked')).toContainText('Event 2');
 await expect(inspector).toContainText('Export a complete CSV sample');
 await expect(inspector.getByRole('button',{name:'Fix with ChatGPT'})).toHaveCount(0);
 const problem=inspector.getByLabel('Problem event');
 await problem.selectOption({label:await problem.locator('option').filter({hasText:'Event 1'}).innerText()});
 await expect(inspector).toContainText('Original event 1');
 await problem.selectOption({label:await problem.locator('option').filter({hasText:'Event 2'}).innerText()});
 await expect(inspector).toContainText('Export a complete CSV sample');
 const rows=repaired.map(crlf);
 const complete=await analyze(page,[header,...rows].join('\r\n'),'complete-export.csv');
 expect(complete.batch.eventCount).toBe(3);
 expect(complete.batch.events.slice(1).map(event=>
  complete.blob.subarray(event.startByte,event.endByte).toString())).toEqual(rows);
 expect(complete.batch.events[1]?.preview.issues).toContain('FRAMING_MULTILINE_CSV_REVIEW');
 expect(complete.batch.events.every(event=>!event.preview.issues.includes('FRAMING_TRUNCATED_CSV'))).toBe(true);
 await expect(page.getByRole('button',{name:'Review Fields',exact:true}).last()).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
 // Exporter configured for one physical line per record, omitting the separate column header.
 const singleLineRows=['1,deny,"검토 시작 이어진 내용"','2,allow,normal'];
 const singleLine=await analyze(page,singleLineRows.join('\r\n'),'single-line-export.csv');
 expect(singleLine.batch.eventCount).toBe(2);
 expect(singleLine.batch.events.map(event=>
  singleLine.blob.subarray(event.startByte,event.endByte).toString())).toEqual(singleLineRows);
 const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
 await expect(inspector).not.toContainText('Export a complete CSV sample');
 const csv=page.getByLabel('Review CSV column names');
 await csv.getByLabel('Reviewed CSV data separator').selectOption(',');
 await expect(csv).toContainText('3 consistent columns detected');
 await expect(review).toBeDisabled();
 await csv.getByLabel('Reviewed CSV column names').fill(header);
 await csv.getByRole('button',{name:'I Confirm These CSV Column Names'}).click();
 await expect(review).toBeEnabled({timeout:20000});
 await review.click();
 await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
 await expect(page.getByLabel('Sample output check')).toContainText('Parsing complete: 2 / 2 events');
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);

});

import {createHash} from 'node:crypto';
import {test,expect,type Page} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

async function analyze(page:Page,paste:string,file:string){
 await page.goto('/');
 await enterSyntheticParserIdentity(page);
 await page.getByLabel('Auto Parser raw logs').fill(paste);
 await page.getByRole('button',{name:'Add Another Log Type',exact:true}).click();
 await page.getByLabel('Log type name 1').fill('Access CSV');
 await page.getByLabel('Log type name 2').fill('Review CSV');
 await page.getByLabel('Upload log type 2').setInputFiles({
   name:'review.csv',mimeType:'text/csv',buffer:Buffer.from(file,'utf8'),
 });
 await expect(page.getByLabel('Log type sample 2')).toHaveValue(file.replace(/\r\n/g,'\n'));
 return inspectNamedCsv(page,paste,file);
}

async function inspectNamedCsv(page:Page,paste:string,file:string){
 const waiting=page.waitForResponse(response=>response.ok()&&response.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const response=await waiting;
 const batch=await response.json() as MultiPassBatchPreview;
 const raw=paste+'\n'+file;
 const bytes=Buffer.from(raw,'utf8');
 expect(response.request().postDataJSON().raw).toBe(raw);
 expect(batch.sourceBytes).toBe(bytes.length);
 expect(batch.sourceSha256).toBe(createHash('sha256').update(bytes).digest('hex'));
 expect(batch.nativeVerified).toBe(false);
 expect(batch.targetVerified).toBe(false);
 let offset=0;
 for(const span of [...batch.events,...batch.separators].sort((a,b)=>a.startByte-b.startByte)){
   expect(span.startByte).toBe(offset);
   offset=span.endByte;
 }
 expect(offset).toBe(bytes.length);
 return {batch,bytes,boundary:Buffer.byteLength(paste+'\n','utf8')};
}

test('named pasted and uploaded CSV keep quoted LF and CRLF records within their own group',async({page})=>{
 const pasted='192.0.2.61,deny,"조사, 시작\n계속 ""검토"""';
 const filed='192.0.2.72,allow,"운영, 확인\r\n다음 ""단계"""';
 const next='192.0.2.73,deny,"별도 행"';
 const {batch,bytes,boundary}=await analyze(page,pasted,filed+'\r\n'+next+'\r\n');
 expect(batch.eventCount).toBe(3);
 expect(batch.events.map(row=>row.preview.status)).toEqual(['RAW_ONLY','RAW_ONLY','PARTIAL']);
 const [first,second,last]=batch.events;
 expect(first!.endByte).toBeLessThanOrEqual(boundary);
 expect(second!.startByte).toBe(boundary);
 expect(bytes.subarray(first!.startByte,first!.endByte).toString('utf8')).toBe(pasted);
 expect(bytes.subarray(second!.startByte,second!.endByte).toString('utf8')).toBe(filed);
 expect(bytes.subarray(last!.startByte,last!.endByte).toString('utf8')).toBe(next);
 for(const event of [first!,second!]){
   expect(event.preview.issues).toContain('FRAMING_MULTILINE_CSV_REVIEW');
   expect(event.preview.fields).toEqual({});
 }
 expect(last!.preview.fields).toEqual({column_0:'192.0.2.73',column_1:'deny',column_2:'별도 행'});
 await expect(page.getByLabel('Beginner analysis summary').getByLabel('Multiline CSV recovery'))
   .toContainText('not approved for native parser generation');
 await expect(page.getByLabel('Log type entry 1').getByRole('status')).toContainText('Access CSV: 1 event · 0 parsed · 0 partial · 1 raw-only');
 await expect(page.getByLabel('Log type entry 2').getByRole('status')).toContainText('Review CSV: 2 events · 0 parsed · 1 partial · 1 raw-only');
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

test('a quoted CSV record spanning pasted and uploaded named samples cannot qualify for export',async({page})=>{
 const pasted='192.0.2.63,deny,"붙여넣기, 미완성';
 const uploaded='파일에서 닫힘"\r\n';
 const {batch,boundary}=await analyze(page,pasted,uploaded);
 expect(batch.events).toHaveLength(1);
 expect(batch.events[0]!.startByte).toBeLessThan(boundary);
 expect(batch.events[0]!.endByte).toBeGreaterThan(boundary);
 expect(batch.events[0]!.preview.status).toBe('RAW_ONLY');
 await expect(page.getByLabel('Named log type samples')).toContainText('1 analyzed event(s) did not fit wholly within a named sample');
 for(const [index,name] of [[1,'Access CSV'],[2,'Review CSV']] as const){
   await expect(page.getByLabel('Log type entry '+index).getByRole('status'))
     .toContainText(name+': 0 events · 0 parsed · 0 partial · 0 raw-only · An event crossed a group boundary');
 }
 await expect(page.getByRole('button',{name:'Review Fields',exact:true})).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);

 const freshPaste='192.0.2.63,deny,"붙여넣기, 완료"';
 const freshFile='192.0.2.74,allow,"파일, 독립 기록"';
 await page.getByLabel('Log type sample 1').fill(freshPaste);
 await page.getByLabel('Upload log type 2').setInputFiles({
   name:'review-fresh.csv',mimeType:'text/csv',buffer:Buffer.from(freshFile+'\r\n','utf8'),
 });
 await expect(page.getByLabel('Log type sample 2')).toHaveValue(freshFile+'\n');
 const fresh=await inspectNamedCsv(page,freshPaste,freshFile+'\r\n');
 expect(fresh.batch.events).toHaveLength(2);
 expect(fresh.batch.events[0]!.endByte).toBeLessThanOrEqual(fresh.boundary);
 expect(fresh.batch.events[1]!.startByte).toBe(fresh.boundary);
 expect(fresh.batch.events.map(item=>
   fresh.bytes.subarray(item.startByte,item.endByte).toString('utf8'))).toEqual([freshPaste,freshFile]);
 const named=page.getByLabel('Named log type samples');
 await expect(named).not.toContainText('did not fit wholly within a named sample');
 await expect(named.getByLabel('Log type entry 1').getByRole('status')).toContainText('Access CSV: 1 event');
 await expect(named.getByLabel('Log type entry 2').getByRole('status')).toContainText('Review CSV: 1 event');
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

test('CSV column labels inside a quoted note never become a header or separate event',async({page})=>{
 const pasted='192.0.2.61,deny,"독립 행"';
 const filed='192.0.2.72,allow,"검토 시작\r\nsrc_ip,dst_ip,action\r\n끝 ""확인"""';
 const next='192.0.2.73,deny,"다음 기록"';
 const {batch,bytes,boundary}=await analyze(page,pasted,filed+'\r\n'+next+'\r\n');
 expect(batch.events).toHaveLength(3);
 const [first,quoted,last]=batch.events;
 expect(first!.preview.fields).toEqual({column_0:'192.0.2.61',column_1:'deny',column_2:'독립 행'});
 expect(quoted!.startByte).toBe(boundary);
 expect(bytes.subarray(quoted!.startByte,quoted!.endByte).toString('utf8')).toBe(filed);
 expect(quoted!.preview).toMatchObject({status:'RAW_ONLY',fields:{},issues:['FRAMING_MULTILINE_CSV_REVIEW']});
 expect(last!.preview.fields).toEqual({column_0:'192.0.2.73',column_1:'deny',column_2:'다음 기록'});
 expect(bytes.subarray(last!.startByte,last!.endByte).toString('utf8')).toBe(next);
 await expect(page.getByLabel('Log type entry 2').getByRole('status')).toContainText('2 events · 0 parsed · 1 partial · 1 raw-only');
 await expect(page.getByLabel('Beginner analysis summary').getByLabel('Multiline CSV recovery'))
   .toContainText('not approved for native parser generation');
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

test('quoted web access logs retain exact request and timezone without claiming a parser',async({page})=>{
 const signals=[
   {address:'192.0.2.51',time:'04/Dec/2026:09:37:54 -0500',request:'GET /docs?q=hello%20world HTTP/1.1',
     status:200,size:143,referrer:'-',agent:'Example Browser/1.0 (테스트)'},
   {address:'2001:db8::52',time:'04/Dec/2026:23:38:00 +0900',request:'HEAD /info?name=alpha%2Bbeta HTTP/2.0',
     status:304,size:0,referrer:'https://example.test/',agent:'Synthetic Client/2.0'},
 ];
 const lines=signals.map(e=>e.address+' - - ['+e.time+'] "'+e.request+'" '+e.status+' '+e.size+' "'+e.referrer+'" "'+e.agent+'"');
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
 expect(batch.nativeVerified).toBe(false);
 expect(batch.targetVerified).toBe(false);
 expect(batch.eventCount).toBe(2);
 for(const [i,event] of batch.events.entries()){
   const exact=bytes.subarray(event.startByte,event.endByte);
   const signal=signals[i]!;
   expect(exact.toString('utf8')).toBe(lines[i]);
   expect(event.preview.status).toBe('PARTIAL');
   expect(event.preview.issues).toContain('NO_SUPPORTED_GRAMMAR');
   expect(event.preview.fields).toEqual({generic_atoms:i===0?{network:[signal.address]}:
     {network:[signal.address],url:[signal.referrer]}});
   const residual=event.preview.residuals.map(span=>exact.subarray(span.startByte,span.endByte).toString('utf8')).join('');
   for(const value of [signal.time,signal.request,signal.agent])
     expect(residual).toContain(value);
 }
 const inspector=page.getByLabel('Parse problem inspector');
 await expect(page.getByLabel('Beginner analysis summary')).toContainText('0 of 2 log events structurally parsed');
 await expect(page.getByLabel('Readable events',{exact:true})).toHaveCount(0);
 for(const [i,signal] of signals.entries()){
   await inspector.getByLabel('Problem event').selectOption({index:i});
   for(const value of [signal.time,signal.request,signal.agent])
     await expect(inspector.locator('mark').filter({hasText:value})).toBeVisible();
   await expect(inspector).toContainText('Recommended fix · Create a rule for this text format');
 }
 await expect(page.getByRole('button',{name:'Review Fields',exact:true})).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
 await inspector.getByRole('button',{name:'Fix with ChatGPT'}).click();
 const localPrompt=inspector.getByLabel('Generated ChatGPT repair prompt');
 await expect(localPrompt).toHaveValue(/Recommended repair method: Create a rule for this text format/);
 await expect(inspector).toContainText('Parser Studio never sends it automatically.');
 await expect(source).toHaveValue(raw);
 await expect(page.getByRole('button',{name:'Review Fields',exact:true})).toBeDisabled();
});

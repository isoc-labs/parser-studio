import {createHash} from 'node:crypto';
import {test,expect,type Page} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

async function analyze(page:Page){
 const quoted='Dec  4 19:42:00 mail postfix/smtp[1201]: A1B2C3: to=<reader@example.test>, relay=relay.example.test[192.0.2.54]:25, delay=0.4, dsn=2.0.0, status="sent (250 2.0.0 수신, queued)"';
 const unquotedBody='D4E5F6: to=<demo@example.test>, relay=backup.example.test[198.51.100.55]:25, delay=1.1, dsn=4.4.1, status=deferred (450 4.4.1 응답 대기, check later)';
 const unquoted='Dec  4 19:42:03 mail postfix/smtp[1202]: '+unquotedBody;
 const lines=[unquoted,quoted];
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
 for(const [i,event] of batch.events.entries())
   expect(bytes.subarray(event.startByte,event.endByte).toString('utf8')).toBe(lines[i]);
 const ambiguous=batch.events[0]!.preview;
 expect(ambiguous.status).toBe('PARTIAL');
 expect(ambiguous.issues).toContain('UNLABELED_CSV_NEEDS_CORPUS_CONFIRMATION');
 expect(ambiguous.fields.generic).toBeUndefined();
 const body=ambiguous.fields.body as Record<string,string>;
 expect(Object.keys(body)).toEqual(Array.from({length:6},(_,i)=>'column_'+i));
 expect(Object.values(body).join(',')).toBe(unquotedBody);
 const accepted=batch.events[1]!.preview;
 expect(accepted.status).toBe('SOURCE_PARSED');
 expect(accepted.fields).toMatchObject({generic:{fields:{status:'sent (250 2.0.0 수신, queued)'}}});
 return {quoted,unquoted,raw,source,inspector:page.getByLabel('Parse problem inspector')};
}

test('unquoted mail reply stays out of the readable subset without inventing positional field names',async({page})=>{
 const {quoted,raw,source,inspector}=await analyze(page);
 await expect(inspector).toContainText('cannot confirm trustworthy column boundaries or names');
 await expect(inspector.getByRole('button',{name:'Use extracted fields',exact:true})).toBeVisible();
 await expect(inspector.getByRole('button',{name:/Keep all .* values with temporary names/})).toHaveCount(0);
 await expect(source).toHaveValue(raw);
 const offer=page.getByLabel('Readable events',{exact:true});
 await expect(offer).toContainText('1 of 2 events were read completely');
 await offer.getByRole('button',{name:'Continue with readable events'}).click();
 await expect(source).toHaveValue(quoted);
 await expect(page.getByLabel('Events not covered by this parser')).toContainText('This parser covers 1 of your 2 events');
 const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
 await expect(review).toBeEnabled();
 await review.click();
 const evidence=page.getByLabel('Browser-only event inspector');
 await expect(evidence.locator('pre').first()).toHaveText(quoted);
 await expect(evidence.locator('pre').nth(1)).toContainText('sent (250 2.0.0 수신, queued)');
 await expect(evidence.locator('pre').nth(1)).not.toContainText('check later');
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});


test('reviewed generic mail route keeps the complete reply as text without a normalized decision',async({page})=>{
 const {unquoted,raw,source,inspector}=await analyze(page);
 await inspector.getByRole('button',{name:'Use extracted fields',exact:true}).click();
 await expect(source).toHaveValue(raw);
 const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
 await expect(review).toBeEnabled();
 await review.click();
 const evidence=page.getByLabel('Browser-only event inspector');
 await expect(evidence.locator('pre').first()).toHaveText(unquoted);
 await expect.poll(async()=>JSON.parse((await evidence.locator('pre').nth(1).textContent())??'{}'))
   .toMatchObject({generic:{source_raw:unquoted,kv:{
     relay:'backup.example.test[198.51.100.55]:25,',
     status:'deferred (450 4.4.1 응답 대기, check later)',
   }}});
 await expect.poll(async()=>{
    const output=JSON.parse((await evidence.locator('pre').nth(2).textContent())??'{}');
    return [output.action??null,output.srcip??null];
 }).toEqual([null,null]);
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

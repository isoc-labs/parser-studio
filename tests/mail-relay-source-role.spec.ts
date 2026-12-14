import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const samples=[
 {time:'19:42:00',pid:1201,id:'A1B2C3',to:'<reader@example.test>',relay:'relay.example.test[192.0.2.54]:25',
   delay:'0.4',dsn:'2.0.0',status:'sent (250 2.0.0 수신, queued)'},
 {time:'19:42:03',pid:1202,id:'D4E5F6',to:'<demo@example.test>',relay:'backup.example.test[198.51.100.55]:25',
   delay:'1.1',dsn:'4.4.1',status:'deferred (450 4.4.1 응답 대기, relay=reply-text-only)'},
];
test('mail relay and quoted delivery text stay distinct from security action and source address',async({page})=>{
 const lines=samples.map(x=>'Dec  4 '+x.time+' mail postfix/smtp['+x.pid+']: '+x.id+': to='+x.to+
    ', relay='+x.relay+', delay='+x.delay+', dsn='+x.dsn+', status="'+x.status+'"');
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
 expect(batch.nativeVerified).toBe(false);
 expect(batch.targetVerified).toBe(false);
 for(const [i,event] of batch.events.entries()){
   const item=samples[i]!;
   expect(event.preview.status).toBe('SOURCE_PARSED');
   expect(event.preview.syntax).toBe('GENERIC_BSD+DELIMITED_KV');
   const exact=bytes.subarray(event.startByte,event.endByte);
   expect(exact.toString('utf8')).toBe(lines[i]);
   expect(event.preview.fields).toMatchObject({
     syslog:{app_tag:'postfix/smtp['+item.pid+']'},
     generic:{prefix_tokens:[item.id],fields:{to:item.to,relay:item.relay,status:item.status}},
   });
   for(const [path,value] of [['status',item.status],['relay',item.relay]]){
      const ranges=event.preview.spans.filter(span=>span.path==='generic.kv.'+path);
      expect(ranges).toHaveLength(1);
      expect(exact.subarray(ranges[0]!.startByte,ranges[0]!.endByte).toString('utf8')).toBe(value!);
   }
 }
 await page.getByRole('button',{name:'Review Fields',exact:true}).click();
 await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
 const map=page.getByLabel('Map Fields stage');
 const check=map.getByLabel('Sample output check');
 await expect(check).toContainText('Parsing complete: 2 / 2 events');
 await check.getByText('Choose required fields',{exact:true}).click();
 for(const field of ['action','srcip']){
   await check.getByLabel('Required Stellar field').fill(field);
   await check.getByRole('button',{name:'Add required field',exact:true}).click();
   await expect(check).toContainText(field+' · 0 / 2 events');
 }
 const output=map.locator('.normalization-full-preview pre').nth(2);
 for(const index of [0,1]){
   await map.getByLabel('Normalization review event').selectOption({index});
   await expect.poll(async()=>{
     const data=JSON.parse((await output.textContent())??'{}');
     return [data.action??null,data.srcip??null];
   }).toEqual([null,null]);
 }
 await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const rows=[
 {source:'192.0.2.51',uid:'service-a',ruser:'origin-a',tail:' user="검토자"',user:'검토자'},
 {source:'198.51.100.52',uid:'service-b',ruser:'origin-b',tail:'',user:undefined},
 {source:'203.0.113.53',uid:'service-c',ruser:'origin-c',tail:' user=""',user:''},
];
const lines=rows.map((row,i)=>'<134>1 2026-12-07T03:34:5'+(i+1)+'Z example pam '+(321+i)+' - - '+
 'logname='+row.uid+' uid=0 euid=0 tty=ssh ruser='+row.ruser+' rhost='+row.source+row.tail);
const raw=lines.join('\n');

test('PAM target account mapping does not borrow logname or remote user when user is absent or empty',async({page})=>{
 test.setTimeout(85000);
 await page.goto('/');
 await enterSyntheticParserIdentity(page);
 await page.getByLabel('Auto Parser raw logs').fill(raw);
 const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const response=await pending;
 expect(response.request().postDataJSON().raw).toBe(raw);
 const batch:MultiPassBatchPreview=await response.json();
 const bytes=Buffer.from(raw);
 expect(batch).toMatchObject({eventCount:3,sourceBytes:bytes.length,
   sourceSha256:createHash('sha256').update(bytes).digest('hex'),nativeVerified:false,targetVerified:false});
 for(const [index,event] of batch.events.entries()){
   const record=rows[index]!;
   const exact=bytes.subarray(event.startByte,event.endByte);
   expect(exact.toString('utf8')).toBe(lines[index]);
   expect(event.preview).toMatchObject({syntax:'SYSLOG_RFC5424+KV',status:'SOURCE_PARSED',
     fields:{body:{logname:record.uid,ruser:record.ruser,rhost:record.source}}});
   const account=(event.preview.fields.body as Record<string,unknown>).user;
   expect(account).toBe(record.user);
   const span=event.preview.spans.find(s=>s.path==='body.user');
   if(record.user===undefined)expect(span).toBeUndefined();
   else {
     expect(span).toBeDefined();
     expect(exact.subarray(span!.startByte,span!.endByte).toString('utf8')).toBe(record.user);
   }
 }
 const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
 await expect(review).toBeEnabled({timeout:22000});
 await review.click();
 await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
 const map=page.getByLabel('Map Fields stage');
 const check=map.getByLabel('Sample output check');
 await expect(check).toContainText('Parsing complete: 3 / 3 events');
 await check.getByText('Choose required fields',{exact:true}).click();
 await check.getByLabel('Required Stellar field').fill('username');
 await check.getByRole('button',{name:'Add required field',exact:true}).click();
 await expect(check).toContainText('username · 0 / 3 events');

 const field=map.getByLabel('Field mapping editor').locator('article[data-source-path="body.user"]');
 if(!await field.count()){
   const tree=map.getByLabel('Source fields');
   await tree.getByLabel('Search source fields').fill('body.user');
   await tree.getByRole('button',{name:'user',exact:true}).click();
   await tree.getByRole('button',{name:'Keep as vendor field'}).click();
 }
 const vendor=map.locator('details.normalization-vendor-list');
 if(await vendor.count()&&!await field.isVisible())await vendor.locator('summary').click();
 await field.locator('input[aria-label^="Stellar field"]').fill('username');
 await expect(check).toContainText('username · 1 / 3 events');
 const result=map.locator('.normalization-full-preview pre').nth(2);
 for(const [index,record] of rows.entries()){
   await map.getByLabel('Normalization review event').selectOption({index});
   await expect.poll(async()=>{
     const event=JSON.parse((await result.textContent())??'{}');
     return event.username??'';
   }).toBe(record.user??'');
 }
 await check.getByRole('button',{name:'Review username in event 2',exact:true}).click();
 const evidence=check.getByLabel('Missing output example');
 await evidence.getByText('Compare original and output',{exact:true}).click();
 await expect(evidence.locator('pre').first()).toHaveText(lines[1]!);
 await expect(evidence.locator('pre').last()).not.toContainText('"username"');
 await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

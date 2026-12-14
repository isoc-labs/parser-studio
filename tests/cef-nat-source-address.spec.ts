import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const rows=[
 {src:'192.0.2.51',translated:'203.0.113.75',dst:'198.51.100.51'},
 {src:undefined,translated:'203.0.113.76',dst:'198.51.100.52'},
 {src:'2001:db8::53',translated:'203.0.113.77',dst:'198.51.100.53'},
];
const lines=rows.map((row,index)=>'CEF:0|Example|Firewall|1|100|NAT session|3|'+
 (row.src?'src='+row.src+' ':'')+'sourceTranslatedAddress='+row.translated+' dst='+row.dst+' msg=변환 '+(index+1));
const raw=lines.join('\n');

test('CEF NAT keeps the translated address as evidence without filling a missing original source',async({page})=>{
 test.setTimeout(75000);
 await page.goto('/');
 await enterSyntheticParserIdentity(page);
 await page.getByLabel('Auto Parser raw logs').fill(raw);
 const waiting=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const response=await waiting;
 expect(response.request().postDataJSON().raw).toBe(raw);
 const batch:MultiPassBatchPreview=await response.json();
 const bytes=Buffer.from(raw);
 expect(batch).toMatchObject({sourceBytes:bytes.length,eventCount:3,
   sourceSha256:createHash('sha256').update(bytes).digest('hex'),nativeVerified:false,targetVerified:false});
 for(const [index,event] of batch.events.entries()){
   const row=rows[index]!;
   const lexical=bytes.subarray(event.startByte,event.endByte);
   expect(lexical.toString()).toBe(lines[index]);
   expect(event.preview).toMatchObject({status:'SOURCE_PARSED',
     fields:{cef_extension:{sourceTranslatedAddress:row.translated,dst:row.dst}}});
   const fields=event.preview.fields.cef_extension as Record<string,unknown>;
   expect(fields.src).toBe(row.src);
   const span=event.preview.spans.find(span=>span.path.endsWith('.sourceTranslatedAddress'));
   expect(span).toBeDefined();
   expect(lexical.subarray(span!.startByte,span!.endByte).toString()).toBe(row.translated);
 }
 const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
 await expect(review).toBeEnabled({timeout:20000});
 await review.click();
 await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
 const map=page.getByLabel('Map Fields stage');
 const check=map.getByLabel('Sample output check');
 await expect(check).toContainText('Parsing complete: 3 / 3 events');
 await check.getByText('Choose required fields',{exact:true}).click();
 await check.getByLabel('Required Stellar field').fill('srcip');
 await check.getByRole('button',{name:'Add required field',exact:true}).click();

 const field=map.getByLabel('Field mapping editor').locator('article[data-source-path="src"],article[data-source-path$=".src"]');
 if(!await field.count()){
   const tree=map.getByLabel('Source fields');
   await tree.getByRole('button',{name:'src',exact:true}).click();
   await tree.getByRole('button',{name:'Keep as vendor field'}).click();
 }
 const vendor=map.locator('details.normalization-vendor-list');
 if(await vendor.count()&&!await field.isVisible())await vendor.locator('summary').click();
 await field.locator('input[aria-label^="Stellar field"]').fill('srcip');
 await expect(check).toContainText('srcip · 2 / 3 events');
 const result=map.locator('.normalization-full-preview pre').nth(2);
 for(const [index,row] of rows.entries()){
   await map.getByLabel('Normalization review event').selectOption({index});
   await expect.poll(async()=>JSON.parse((await result.textContent())??'{}').srcip).toBe(row.src);
 }
 await check.getByRole('button',{name:'Review srcip in event 2',exact:true}).click();
 const missing=check.getByLabel('Missing output example');
 await missing.getByText('Compare original and output',{exact:true}).click();
 await expect(missing.locator('pre').first()).toHaveText(lines[1]!);
 await expect(missing.locator('pre').last()).toContainText(rows[1]!.translated);
 await expect(missing.locator('pre').last()).not.toContainText('"srcip"');
 await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

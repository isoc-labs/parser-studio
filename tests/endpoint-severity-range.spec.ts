import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

test('An explicit endpoint severity mapping counts 0 and 100 but not 101 or an absent score',async({page})=>{
 test.setTimeout(65000);
 const scores=[0,100,101,undefined];
 const values=[0,100,undefined,undefined];
 const rows=scores.map((riskIndex,index)=>({
   event:{type:'synthetic-endpoint-score',id:'example-'+(index+1)},
   assessment:{riskIndex,analystRank:['normal','urgent','normal','urgent'][index]},
   message:'합성 엔드포인트 이벤트 '+(index+1),
 }));
 const lines=rows.map(x=>JSON.stringify(x));
 const source=lines.join('\n');
 const bytes=Buffer.from(source);
 await page.goto('/');
 await enterSyntheticParserIdentity(page);
 await page.getByLabel('Auto Parser raw logs').fill(source);
 const waiting=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const trace=await waiting;
 const preview:MultiPassBatchPreview=await trace.json();
 expect(trace.request().postDataJSON().raw).toBe(source);
 expect(preview.sourceSha256).toBe(createHash('sha256').update(bytes).digest('hex'));
 expect(preview.events).toHaveLength(4);
 expect(preview.events.every(item=>item.preview.status==='SOURCE_PARSED')).toBe(true);
 for(const [i,event] of preview.events.entries()){
   const record=bytes.subarray(event.startByte,event.endByte);
   expect(record.toString()).toBe(lines[i]);
   const span=event.preview.spans.find(value=>value.path==='assessment.riskIndex');
   const rawValue=span?record.subarray(span.startByte,span.endByte).toString():undefined;
   expect(rawValue).toBe(scores[i]===undefined?undefined:JSON.stringify(scores[i]));
 }
 await page.getByRole('button',{name:'Review Fields',exact:true}).click();
 await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
 const map=page.getByLabel('Map Fields stage');
 const verdict=map.getByLabel('Sample output check');
 await expect(verdict).toContainText('Parsing complete: 4 / 4 events');
 await verdict.getByText('Choose required fields',{exact:true}).click();
 await verdict.getByLabel('Required Stellar field').fill('severity');
 await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
 await expect(verdict).toContainText('severity · 0 / 4 events');
 const row=map.getByLabel('Field mapping editor').locator('article[data-source-path="assessment.riskIndex"]');
 if(await row.count()===0){
   const sourceFields=map.getByLabel('Source fields');
   await sourceFields.getByLabel('Search source fields').fill('assessment.riskIndex');
   await sourceFields.getByRole('button',{name:'riskIndex',exact:true}).click();
   await sourceFields.getByRole('button',{name:'Keep as vendor field'}).click();
 }
 const vendor=map.locator('details.normalization-vendor-list');
 if(await vendor.count()&&!await row.isVisible())await vendor.locator('summary').click();
 await row.locator('input[aria-label^="Stellar field"]').fill('severity');
 await expect(verdict).toContainText('severity · 2 / 4 events');
 const output=map.locator('.normalization-full-preview pre').nth(2);
 for(const [i,value] of values.entries()){
   await map.getByLabel('Normalization review event').selectOption({index:i});
   await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').severity).toBe(value);
 }
 await verdict.getByRole('button',{name:'Review severity in event 3',exact:true}).click();
 const example=verdict.getByLabel('Missing output example');
 await example.getByText('Compare original and output',{exact:true}).click();
 await expect(example.locator('pre').first()).toHaveText(lines[2]!);
 expect(JSON.parse((await example.locator('pre').last().textContent())??'{}').severity).toBeUndefined();
 await expect(map.getByLabel('Field mapping checks')).toContainText('event 3 · assessment.riskIndex → severity');
 await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
});

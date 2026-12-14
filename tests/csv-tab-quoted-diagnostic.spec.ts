import {test,expect} from '@playwright/test';
import {createHash} from 'node:crypto';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';
test('reviewed TSV keeps quoted tabs and key-like note text out of the destination port',async({page})=>{
 test.setTimeout(75000);
 const notes=['정상\tobserved_socket=9443','메모\tobserved_socket=8443','관측\t완료'];
 const vals=['443','','7443'];
 const lines=notes.map((n,i)=>'flow-'+i+'\t'+vals[i]+'\t"'+n+'"');
 const raw=lines.join('\r\n')+'\r\n',wire=Buffer.from(raw);
 await page.goto('/');
 await enterSyntheticParserIdentity(page);
 await page.getByLabel('Auto Parser file upload').setInputFiles({name:'tab-diagnostics.log',mimeType:'text/csv',buffer:wire});
 const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const r=await pending,b:MultiPassBatchPreview=await r.json();
 expect(r.request().postDataJSON().raw).toBe(raw);
 expect(b).toMatchObject({sourceSha256:createHash('sha256').update(wire).digest('hex'),eventCount:3,nativeVerified:false,targetVerified:false});
 expect(b.events.map(e=>wire.subarray(e.startByte,e.endByte).toString())).toEqual(lines);
 expect(b.events.map(e=>e.preview.status)).toEqual(Array(3).fill('RAW_ONLY'));
 const csv=page.getByLabel('Review CSV column names'), review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
 await csv.getByLabel('Reviewed CSV data separator').selectOption('\t');
 await expect(csv).toContainText('3 consistent columns detected');
 await expect(review).toBeDisabled();
 await csv.getByLabel('Reviewed CSV column names').fill('flow_label,observed_socket,note');
 await csv.getByRole('button',{name:'I Confirm These CSV Column Names'}).click();
 await expect(review).toBeEnabled();
 await review.click();
 await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
 const map=page.getByLabel('Map Fields stage'), check=map.getByLabel('Sample output check');
 await expect(check).toContainText('Parsing complete: 3 / 3 events');
 const row=map.getByLabel('Field mapping editor').locator('article[data-source-path$="observed_socket"]');
 if(!await row.count()){
   const sf=map.getByLabel('Source fields');await sf.getByRole('button',{name:'observed_socket',exact:true}).click();
   await sf.getByRole('button',{name:'Keep as vendor field'}).click();
 }
 const vendor=map.locator('details.normalization-vendor-list');
 if(await vendor.count()&&!await row.isVisible())await vendor.locator('summary').click();
 await row.locator('input[aria-label^="Stellar field"]').fill('dstport');
 await expect(row.locator('select[aria-label^="Value type"]')).toHaveValue('integer');
 await check.getByText('Choose required fields',{exact:true}).click();
 await check.getByLabel('Required Stellar field').fill('dstport');
 await check.getByRole('button',{name:'Add required field',exact:true}).click();
 await expect(check).toContainText('dstport · 2 / 3 events');
 const inPreview=map.locator('.normalization-full-preview pre').nth(1), outPreview=map.locator('.normalization-full-preview pre').nth(2);
 for(const [i,note] of notes.entries()){
   await map.getByLabel('Normalization review event').selectOption({index:i});
   await expect.poll(async()=>JSON.parse((await inPreview.textContent())??'{}').note).toBe(note);
   await expect.poll(async()=>JSON.parse((await outPreview.textContent())??'{}').dstport).toBe([443,undefined,7443][i]);
 }
 await check.getByRole('button',{name:'Review dstport in event 2',exact:true}).click();
 const evidence=check.getByLabel('Missing output example');
 await evidence.getByText('Compare original and output',{exact:true}).click();
 expect(await evidence.locator('pre').first().textContent()).toBe(lines[1]!);
 await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

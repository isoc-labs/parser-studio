import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';
test('named Docker and JSON files preserve separate evidence before and after re-export',async({page})=>{
 test.setTimeout(85000);
 const records=[
  {listener:{actual:8443},note:'관측',event_type:'gateway'},
  {listener:{actual:443},note:'관측',event_type:'gateway'},
  {listener:{fallback:9443},note:'별도 수집',event_type:'collector'},
 ];
 const lines=records.map(r=>JSON.stringify(r));
 const app=lines.slice(0,2).join('\n')+'\n';
 const collector=lines[2]!;
 const wrapper=lines.slice(0,2).map((line,i)=>JSON.stringify({log:line+'\n',
  stream:i?'stderr':'stdout',time:'2026-12-11T08:15:0'+i+'Z'}));
 const docker=wrapper.join('\n')+'\n';
 await page.goto('/');
 await enterSyntheticParserIdentity(page);
 await page.getByRole('button',{name:'Add Another Log Type',exact:true}).click();
 await page.getByLabel('Log type name 1').fill('Gateway');
 await page.getByLabel('Log type name 2').fill('Collector');
 await page.getByLabel('Log type sample 2').fill(collector);
 const file=page.getByLabel('Upload log type 1');
 const first=page.getByLabel('Log type entry 1'), second=page.getByLabel('Log type entry 2');
 const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
 const via=async(name:string,group:string,expected?:string[])=>{
  await file.setInputFiles({name,mimeType:'text/plain',buffer:Buffer.from(group)});
  await expect(first.getByLabel('Log type sample 1')).toHaveValue(group);
  await expect(second.getByLabel('Log type sample 2')).toHaveValue(collector);
  const raw=(group.endsWith('\n')?group:group+'\n')+collector;
  const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch')&&r.request().postDataJSON().raw===raw);
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const r=await pending,b:MultiPassBatchPreview=await r.json(), wire=Buffer.from(raw);
  expect(r.request().postDataJSON().raw).toBe(raw);
  expect(b).toMatchObject({sourceSha256:createHash('sha256').update(wire).digest('hex'),nativeVerified:false,targetVerified:false});
  if(expected){
   expect(b.eventCount).toBe(3);
   expect(b.events.map(e=>wire.subarray(e.startByte,e.endByte).toString())).toEqual(expected);
   expect(b.events[2]!.startByte).toBe(Buffer.byteLength(group));
   expect(b.events[2]!.preview.fields).toEqual(records[2]);
  }
  return b;
 };
 const own=(raw:string)=>page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch')&&r.request().postDataJSON().raw===raw);
 const ownDocker=own(docker),ownCollector=own(collector);
 const joined=await via('gateway-json-file.log',docker);
 expect(joined.events[0]!.preview.issues).toContain('FRAMING_DOCKER_INCOMPLETE_OR_NON_LF_STREAM');
 const wrapped:MultiPassBatchPreview=await (await ownDocker).json();
 const isolated:MultiPassBatchPreview=await (await ownCollector).json();
 expect(wrapped.sourceSha256).toBe(createHash('sha256').update(docker).digest('hex'));
 expect(wrapped.events.map(e=>Buffer.from(docker).subarray(e.startByte,e.endByte).toString())).toEqual(wrapper);
 expect(wrapped.events.map(e=>[e.preview.syntax,e.preview.status,e.preview.fields.stream]))
  .toEqual([['DOCKER_JSON_FILE','PARTIAL','stdout'],['DOCKER_JSON_FILE','PARTIAL','stderr']]);
 expect(isolated.events.map(e=>e.preview.fields)).toEqual([records[2]]);
 await expect(first.getByRole('status')).toContainText('Gateway: 2 events · 0 parsed · 2 partial');
 await expect(second.getByRole('status')).toContainText('Collector: 1 event · 1 parsed');
 await expect(page.getByText(/did not fit wholly within a named sample/)).toHaveCount(0);
 await expect(review).toBeDisabled();

 // Do not promote a genuinely damaged Docker file on the strength of its
 // healthy neighbor. A synthetic join delimiter cannot repair the source.
 const broken=docker.slice(0,-1),brokenOwn=own(broken),healthyOwn=own(collector);
 await via('gateway-missing-final-lf.log',broken);
 const damaged:MultiPassBatchPreview=await (await brokenOwn).json();
 await healthyOwn;
 expect(damaged.events[0]!.preview.issues).toContain('FRAMING_DOCKER_INCOMPLETE_OR_NON_LF_STREAM');
 await expect(page.getByText(/did not fit wholly within a named sample/)).toBeVisible();
 await expect(review).toBeDisabled();

 const fresh=await via('gateway-application.ndjson',app,lines);
 expect(fresh.events.map(e=>e.preview.status)).toEqual(Array(3).fill('SOURCE_PARSED'));
 await expect(first.getByRole('status')).toContainText('Gateway: 2 events · 2 parsed');
 await expect(second.getByRole('status')).toContainText('Collector: 1 event · 1 parsed');
 await expect(page.getByText(/did not fit wholly within a named sample/)).toHaveCount(0);
 await expect(review).toBeEnabled();
 await review.click();
 await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
 const map=page.getByLabel('Map Fields stage'),check=map.getByLabel('Sample output check');
 await expect(check).toContainText('Parsing complete: 3 / 3 events');
 await check.getByText('Choose required fields',{exact:true}).click();
 await check.getByLabel('Required Stellar field').fill('dstport');
 await check.getByRole('button',{name:'Add required field',exact:true}).click();
 await expect(check).toContainText('dstport · 0 / 3 events');
 const row=map.getByLabel('Field mapping editor').locator('article[data-source-path="listener.actual"]');
 if(!await row.count()){
  const source=map.getByLabel('Source fields');
  await source.getByLabel('Search source fields').fill('listener.actual');
  await source.getByRole('button',{name:'actual',exact:true}).click();
  await source.getByRole('button',{name:'Keep as vendor field'}).click();
 }
 const vendor=map.locator('details.normalization-vendor-list');
 if(await vendor.count()&&!await row.isVisible())await vendor.locator('summary').click();
 await row.locator('input[aria-label^="Stellar field"]').fill('dstport');
 await expect(check).toContainText('dstport · 2 / 3 events');
 const normalized=map.locator('.normalization-full-preview pre').nth(2);
 for(const [i,port] of [8443,443,undefined].entries()){
  await map.getByLabel('Normalization review event').selectOption({index:i});
  await expect.poll(async()=>JSON.parse((await normalized.textContent())??'{}').dstport).toBe(port);
 }
 await check.getByRole('button',{name:'Review dstport in event 3',exact:true}).click();
 const evidence=check.getByLabel('Missing output example');
 await evidence.getByText('Compare original and output',{exact:true}).click();
 await expect(evidence.locator('pre').first()).toHaveText(collector);
 await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

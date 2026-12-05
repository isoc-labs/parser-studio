import {test,expect} from '@playwright/test';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

const cases=[
 {family:'CloudTrail',key:'sourceIPAddress',expected:'192.0.2.41',logs:[
   {eventSource:'sts.amazonaws.com',eventName:'AssumeRole',eventTime:'2026-12-03T09:05:00Z',
     sourceIPAddress:'192.0.2.41',requestParameters:{forwardedFor:'203.0.113.40, 203.0.113.41'}},
   {eventSource:'sts.amazonaws.com',eventName:'AssumeRole',eventTime:'2026-12-03T09:05:01Z',
     sourceIPAddress:'cloudformation.amazonaws.com',requestParameters:{forwardedFor:'203.0.113.42'}},
   {eventSource:'sts.amazonaws.com',eventName:'AssumeRole',eventTime:'2026-12-03T09:05:02Z',
     requestParameters:{forwardedFor:'203.0.113.43'}},
 ]},
 {family:'Kubernetes Audit',key:'annotations.clientAddress',expected:'2001:db8::5',logs:[
   {apiVersion:'audit.k8s.io/v1',kind:'Event',stage:'ResponseComplete',verb:'get',sourceIPs:['203.0.113.50','203.0.113.51'],
     annotations:{clientAddress:'2001:db8::5',trace:'정상 🌐'}},
   {apiVersion:'audit.k8s.io/v1',kind:'Event',stage:'ResponseComplete',verb:'get',sourceIPs:['203.0.113.52'],
     annotations:{clientAddress:'2001:db8::6, 203.0.113.53',trace:'복수 주소'}},
   {apiVersion:'audit.k8s.io/v1',kind:'Event',stage:'ResponseComplete',verb:'get',sourceIPs:['203.0.113.54'],
     annotations:{trace:'없음 🔒'}},
 ]},
];

for(const c of cases){
 test(c.family+' selected client address does not fall back to a forwarded string or array',async({page})=>{
  test.setTimeout(90000);
  const lines=c.logs.map(row=>JSON.stringify(row));
  const raw=lines.join('\n');
  const bytes=Buffer.from(raw,'utf8');
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser raw logs').fill(raw);
  const response=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const batch:MultiPassBatchPreview=await (await response).json();
  expect(batch.sourceBytes).toBe(bytes.length);
  expect(batch.eventCount).toBe(3);
  for(const [i,e] of batch.events.entries()){
    expect(e.preview.status).toBe('SOURCE_PARSED');
    expect(bytes.subarray(e.startByte,e.endByte).toString()).toBe(lines[i]);
    expect(e.preview.fields).toMatchObject(c.logs[i]!);
  }
  const review=page.getByRole('button',{name:'Review Fields',exact:true});
  await expect(review).toBeEnabled({timeout:20000});
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const check=map.getByLabel('Sample output check');
  await check.getByText('Choose required fields',{exact:true}).click();
  await check.getByLabel('Required Stellar field').fill('srcip');
  await check.getByRole('button',{name:'Add required field',exact:true}).click();
  await expect(check).toContainText('srcip · 0 / 3 events');
  const source=map.getByLabel('Source fields');
  const row=map.getByLabel('Field mapping editor').locator('article[data-source-path="'+c.key+'"]');
  if(await row.count()===0){
    await source.getByLabel('Search source fields').fill(c.key);
    await source.getByRole('button',{name:c.key.split('.').pop()!,exact:true}).click();
    await source.getByRole('button',{name:'Keep as vendor field'}).click();
  }
  await expect(row).toHaveCount(1);
  const vendorList=map.locator('details.normalization-vendor-list');
  if(await vendorList.count()&&!await row.isVisible())await vendorList.locator('summary').click();
  await expect(row).toBeVisible();
  await row.locator('input[aria-label^="Stellar field"]').fill('srcip');
  await expect(check).toContainText('srcip · 1 / 3 events');
  const preview=map.locator('.normalization-full-preview pre').nth(2);
  await expect.poll(async()=>JSON.parse((await preview.textContent())??'{}').srcip).toBe(c.expected);
  for(const i of [1,2]){
    await map.getByLabel('Normalization review event').selectOption({index:i});
    await expect.poll(async()=>JSON.parse((await preview.textContent())??'{}').srcip).toBeUndefined();
  }
  await check.getByRole('button',{name:'Review srcip in event 2',exact:true}).click();
  const missing=check.getByLabel('Missing output example');
  await missing.getByText('Compare original and output',{exact:true}).click();
  await expect(missing.locator('pre').first()).toHaveText(lines[1]!);
  await expect(missing.locator('pre').last()).not.toContainText('"srcip"');
  await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
  await check.getByRole('button',{name:'Remove required srcip',exact:true}).click();
  const create=map.getByRole('button',{name:'Create Parser',exact:true});
  await expect(create).toBeDisabled();
  const checks=map.getByLabel('Field mapping checks');
  await expect(checks).toContainText('A sample value does not fit the selected value type');
  await expect(checks).toContainText('event 2 · '+c.key+' → srcip');
  await row.getByRole('button',{name:/Remove normalization/}).click();
  await expect(create).toBeEnabled();
  await create.click();
  await page.getByRole('button',{name:'Create Parser Files',exact:true}).click();
  await expect(page.getByLabel('Generated parser files')).toContainText('Parser files created successfully');
 });
}

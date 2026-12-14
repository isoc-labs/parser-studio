import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

test('identity audit keeps the method used at login separate from the method requested',async({page})=>{
  test.setTimeout(65000);
  const rows=[
    {result:'ok',auth:{observedMethod:'passkey'},policy:{requestedMethod:'otp'},note:'패스키로 완료'},
    {result:'ok',auth:{observedMethod:'security-key'},policy:{requestedMethod:'otp'},note:'보안 키로 완료'},
    {result:'timeout',auth:{},policy:{requestedMethod:'otp'},note:'완료된 방식 없음'},
  ];
  const lines=rows.map(row=>JSON.stringify(row));
  const raw=lines.join('\n');
  const bytes=Buffer.from(raw,'utf8');
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser raw logs').fill(raw);
  const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const response=await pending;
  const batch:MultiPassBatchPreview=await response.json();
  expect(response.request().postDataJSON().raw).toBe(raw);
  expect(batch.sourceSha256).toBe(createHash('sha256').update(bytes).digest('hex'));
  expect(batch.events.map(e=>e.preview.status)).toEqual(['SOURCE_PARSED','SOURCE_PARSED','SOURCE_PARSED']);
  expect(batch.events.map(e=>e.preview.fields)).toEqual(rows);
  expect(batch.nativeVerified).toBe(false);
  expect(batch.targetVerified).toBe(false);
  for(const [index,event] of batch.events.entries()){
    const record=bytes.subarray(event.startByte,event.endByte);
    expect(record.toString('utf8')).toBe(lines[index]);
    const span=(path:string)=>event.preview.spans.find(item=>item.path===path);
    const sourceValue=(path:string)=>{
      const match=span(path);
      return match?JSON.parse(record.subarray(match.startByte,match.endByte).toString('utf8')):undefined;
    };
    expect(sourceValue('auth.observedMethod')).toBe(rows[index]!.auth.observedMethod);
    expect(sourceValue('policy.requestedMethod')).toBe(rows[index]!.policy.requestedMethod);
  }

  await page.getByRole('button',{name:'Review Fields',exact:true}).click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const verdict=map.getByLabel('Sample output check');
  await expect(verdict).toContainText('Parsing complete: 3 / 3 events');
  await verdict.getByText('Choose required fields',{exact:true}).click();
  await verdict.getByLabel('Required Stellar field').fill('login_type');
  await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
  await expect(verdict).toContainText('login_type · 0 / 3 events');
  const row=map.getByLabel('Field mapping editor').locator('article[data-source-path="auth.observedMethod"]');
  if(await row.count()===0){
    const sourceFields=map.getByLabel('Source fields');
    await sourceFields.getByLabel('Search source fields').fill('auth.observedMethod');
    await sourceFields.getByRole('button',{name:'observedMethod',exact:true}).click();
    await sourceFields.getByRole('button',{name:'Keep as vendor field'}).click();
  }
  const vendor=map.locator('details.normalization-vendor-list');
  if(await vendor.count()&&!await row.isVisible())await vendor.locator('summary').click();
  await row.locator('input[aria-label^="Stellar field"]').fill('login_type');
  await expect(verdict).toContainText('login_type · 2 / 3 events');
  const normalized=map.locator('.normalization-full-preview pre').nth(2);
  for(const [index,value] of ['passkey','security-key',undefined].entries()){
    await map.getByLabel('Normalization review event').selectOption({index});
    await expect.poll(async()=>JSON.parse((await normalized.textContent())??'{}').login_type).toBe(value);
  }
  await verdict.getByRole('button',{name:'Review login_type in event 3',exact:true}).click();
  const missing=verdict.getByLabel('Missing output example');
  await missing.getByText('Compare original and output',{exact:true}).click();
  await expect(missing.locator('pre').first()).toHaveText(lines[2]!);
  await expect.poll(async()=>JSON.parse((await missing.locator('pre').last().textContent())??'{}').login_type).toBeUndefined();
  await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

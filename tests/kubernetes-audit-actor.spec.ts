import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

test('Kubernetes audit never uses an impersonated username as the authenticated actor',async({page})=>{
  test.setTimeout(65000);
  const common={apiVersion:'audit.k8s.io/v1',kind:'Event',stage:'ResponseComplete',verb:'get',responseStatus:{code:200}};
  const rows=[
    {...common,auditID:'synthetic-actor-1',user:{username:'system:serviceaccount:lab:collector'},
      impersonatedUser:{username:'reviewer-a'},objectRef:{resource:'pods',name:'샘플-1'}},
    {...common,auditID:'synthetic-actor-2',
      impersonatedUser:{username:'reviewer-b'},objectRef:{resource:'pods',name:'샘플-2'}},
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
  expect(batch.events.map(e=>e.preview.status)).toEqual(['SOURCE_PARSED','SOURCE_PARSED']);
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
    expect(sourceValue('user.username')).toBe(index===0?'system:serviceaccount:lab:collector':undefined);
    expect(sourceValue('impersonatedUser.username')).toBe(rows[index]!.impersonatedUser.username);
  }

  await page.getByRole('button',{name:'Review Fields',exact:true}).click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const verdict=map.getByLabel('Sample output check');
  await expect(verdict).toContainText('Parsing complete: 2 / 2 events');
  await verdict.getByText('Choose required fields',{exact:true}).click();
  await verdict.getByLabel('Required Stellar field').fill('username');
  await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
  await expect(verdict).toContainText('username · 0 / 2 events');
  const row=map.getByLabel('Field mapping editor').locator('article[data-source-path="user.username"]');
  if(await row.count()===0){
    const sourceFields=map.getByLabel('Source fields');
    await sourceFields.getByLabel('Search source fields').fill('user.username');
    await sourceFields.getByRole('button',{name:'username',exact:true}).click();
    await sourceFields.getByRole('button',{name:'Keep as vendor field'}).click();
  }
  const vendor=map.locator('details.normalization-vendor-list');
  if(await vendor.count()&&!await row.isVisible())await vendor.locator('summary').click();
  await row.locator('input[aria-label^="Stellar field"]').fill('username');
  await expect(verdict).toContainText('username · 1 / 2 events');
  const normalized=map.locator('.normalization-full-preview pre').nth(2);
  for(const [index,value] of ['system:serviceaccount:lab:collector',undefined].entries()){
    await map.getByLabel('Normalization review event').selectOption({index});
    await expect.poll(async()=>JSON.parse((await normalized.textContent())??'{}').username).toBe(value);
  }
  await verdict.getByRole('button',{name:'Review username in event 2',exact:true}).click();
  const missing=verdict.getByLabel('Missing output example');
  await missing.getByText('Compare original and output',{exact:true}).click();
  await expect(missing.locator('pre').first()).toHaveText(lines[1]!);
  await expect.poll(async()=>JSON.parse((await missing.locator('pre').last().textContent())??'{}').username).toBeUndefined();
  await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
});

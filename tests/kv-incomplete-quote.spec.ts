import {createHash} from 'node:crypto';
import {test,expect,type Page} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const broken='srcip=192.0.2.41 action=allow msg="검토 중 dstport=8443';
const complete=broken+'"';
const neighbor='srcip=192.0.2.42 action=deny msg="확인 완료" dstport=443';

async function capture(page:Page,first:string){
  const raw=first+'\n'+neighbor;
  const bytes=Buffer.from(raw);
  const source=page.getByLabel('Auto Parser raw logs');
  await source.fill(raw);
  const request=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const response=await request;
  const batch:MultiPassBatchPreview=await response.json();
  expect(response.request().postDataJSON().raw).toBe(raw);
  expect(batch).toMatchObject({eventCount:2,sourceBytes:bytes.length,
    sourceSha256:createHash('sha256').update(bytes).digest('hex'),nativeVerified:false,targetVerified:false});
  for(const [index,row] of batch.events.entries())
    expect(bytes.subarray(row.startByte,row.endByte).toString('utf8')).toBe([first,neighbor][index]);
  await expect(source).toHaveValue(raw);
  return batch.events.map(row=>row.preview);
}

test('an unclosed KV quote needs a fresh export and never promotes a port inside the note',async({page})=>{
  test.setTimeout(100000);
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  const original=await capture(page,broken);
  expect(original[0]).toMatchObject({status:'PARTIAL',syntax:'KV',issues:['KV_QUOTE_UNCLOSED'],
    fields:{srcip:'192.0.2.41',action:'allow'}});
  expect(original[0]!.fields).not.toHaveProperty('dstport');
  expect(original[1]).toMatchObject({status:'SOURCE_PARSED',fields:{dstport:'443'}});
  const inspector=page.getByLabel('Parse problem inspector');
  await expect(inspector).toContainText('A quoted key/value field is not closed');
  await expect(inspector).toContainText('Export a fresh sample with complete quoted values');
  await expect(inspector.getByRole('button',{name:'Fix with ChatGPT'})).toHaveCount(0);
  const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
  await expect(review).toBeDisabled();

  const fresh=await capture(page,complete);
  expect(fresh[0]).toMatchObject({status:'SOURCE_PARSED',fields:{msg:'검토 중 dstport=8443'}});
  expect(fresh[0]!.fields).not.toHaveProperty('dstport');
  expect(fresh[1]).toMatchObject({status:'SOURCE_PARSED',fields:{dstport:'443'}});
  await expect(review).toBeEnabled({timeout:20000});
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const check=map.getByLabel('Sample output check');
  await expect(check).toContainText('Parsing complete: 2 / 2 events');
  await check.getByText('Choose required fields',{exact:true}).click();
  await check.getByLabel('Required Stellar field').fill('dstport');
  await check.getByRole('button',{name:'Add required field',exact:true}).click();
  await expect(check).toContainText('dstport · 0 / 2 events');
  const field=map.getByLabel('Field mapping editor').locator('article[data-source-path$="dstport"]');
  if(!await field.count()){
    const sourceFields=map.getByLabel('Source fields');
    await sourceFields.getByRole('button',{name:'dstport',exact:true}).click();
    await sourceFields.getByRole('button',{name:'Keep as vendor field'}).click();
  }
  const vendor=map.locator('details.normalization-vendor-list');
  if(await vendor.count()&&!await field.isVisible())await vendor.locator('summary').click();
  await field.locator('input[aria-label^="Stellar field"]').fill('dstport');
  const valueType=field.locator('select[aria-label^="Value type"]');
  if(await valueType.inputValue()!=='integer')await valueType.selectOption('integer');
  await expect(valueType).toHaveValue('integer');
  await expect(check).toContainText('dstport · 1 / 2 events');
  const output=map.locator('.normalization-full-preview pre').nth(2);
  for(const [index,expected] of [undefined,443].entries()){
    await map.getByLabel('Normalization review event').selectOption({index});
    await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').dstport).toBe(expected);
  }
  const next=map.getByRole('button',{name:'Create Parser',exact:true});
  await expect(next).toBeDisabled();
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
  await check.getByRole('button',{name:'Review dstport in event 1',exact:true}).click();
  const missing=check.getByLabel('Missing output example');
  await missing.getByText('Compare original and output',{exact:true}).click();
  await expect(missing.locator('pre').first()).toHaveText(complete);
  await expect.poll(async()=>JSON.parse((await missing.locator('pre').last().textContent())??'{}').dstport).toBeUndefined();

  // The complete export can record a real port alongside the quoted decoy.
  await page.getByRole('navigation',{name:'Auto Parser steps'}).getByRole('button',{name:/Add Logs$/}).click();
  const explicit=await capture(page,complete+' dstport=9443');
  expect(explicit[0]).toMatchObject({status:'SOURCE_PARSED',fields:{
    msg:'검토 중 dstport=8443',dstport:'9443',
  }});
  await expect(inspector).toHaveCount(0);
  await expect(review).toBeEnabled();
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  await expect(check).toContainText('dstport · 2 / 2 events');
  await expect(missing).toHaveCount(0);
  for(const [index,expected] of [9443,443].entries()){
    await map.getByLabel('Normalization review event').selectOption({index});
    await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').dstport).toBe(expected);
  }
  await expect(next).toBeEnabled();
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

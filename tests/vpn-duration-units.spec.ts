import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

test('VPN session duration does not borrow seconds or request timing as milliseconds',async({page})=>{
  test.setTimeout(75000);
  const rows=[
    {event:'disconnect',vpn:{session_duration_ms:0},api:{elapsed_ms:43},note:'세션 즉시 종료'},
    {event:'disconnect',vpn:{session_duration_ms:3400},api:{elapsed_ms:22},note:'세션 종료'},
    {event:'disconnect',vpn:{session_duration_seconds:3.4},api:{elapsed_ms:17},note:'초 단위만 있음'},
  ];
  const lines=rows.map(row=>JSON.stringify(row));
  const raw=lines.join('\n');
  const bytes=Buffer.from(raw,'utf8');
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser raw logs').fill(raw);
  const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const reply=await pending;
  const batch:MultiPassBatchPreview=await reply.json();
  expect(reply.request().postDataJSON().raw).toBe(raw);
  expect(batch.sourceSha256).toBe(createHash('sha256').update(bytes).digest('hex'));
  expect(batch.events.map(item=>item.preview.fields)).toEqual(rows);
  expect(batch.events.map(item=>item.preview.status)).toEqual(['SOURCE_PARSED','SOURCE_PARSED','SOURCE_PARSED']);
  expect(batch.nativeVerified).toBe(false);
  expect(batch.targetVerified).toBe(false);
  for(const [index,event] of batch.events.entries()){
    const record=bytes.subarray(event.startByte,event.endByte);
    expect(record.toString('utf8')).toBe(lines[index]);
    const expected=index===2?['vpn.session_duration_seconds','3.4']:
      ['vpn.session_duration_ms',index===0?'0':'3400'];
    const span=event.preview.spans.find(entry=>entry.path===expected[0]);
    expect(span).toBeDefined();
    expect(record.subarray(span!.startByte,span!.endByte).toString('utf8')).toBe(expected[1]);
  }

  await page.getByRole('button',{name:'Review Fields',exact:true}).click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const verdict=map.getByLabel('Sample output check');
  await expect(verdict).toContainText('Parsing complete: 3 / 3 events');
  await verdict.getByText('Choose required fields',{exact:true}).click();
  await verdict.getByLabel('Required Stellar field').fill('duration');
  await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
  await expect(verdict).toContainText('duration · 0 / 3 events');

  const row=map.getByLabel('Field mapping editor').locator('article[data-source-path="vpn.session_duration_ms"]');
  if(await row.count()===0){
    const sourceFields=map.getByLabel('Source fields');
    await sourceFields.getByLabel('Search source fields').fill('vpn.session_duration_ms');
    await sourceFields.getByRole('button',{name:'session_duration_ms',exact:true}).click();
    await sourceFields.getByRole('button',{name:'Keep as vendor field'}).click();
  }
  const vendorList=map.locator('details.normalization-vendor-list');
  if(await vendorList.count()&&!await row.isVisible())await vendorList.locator('summary').click();
  await row.locator('input[aria-label^="Stellar field"]').fill('duration');
  await expect(verdict).toContainText('duration · 2 / 3 events');
  const normalized=map.locator('.normalization-full-preview pre').nth(2);
  for(const [index,value] of [0,3400,undefined].entries()){
    await map.getByLabel('Normalization review event').selectOption({index});
    await expect.poll(async()=>JSON.parse((await normalized.textContent())??'{}').duration).toBe(value);
  }
  await verdict.getByRole('button',{name:'Review duration in event 3',exact:true}).click();
  const missing=verdict.getByLabel('Missing output example');
  await missing.getByText('Compare original and output',{exact:true}).click();
  await expect(missing.locator('pre').first()).toHaveText(lines[2]!);
  await expect(missing.locator('pre').last()).not.toContainText('"duration"');
  await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

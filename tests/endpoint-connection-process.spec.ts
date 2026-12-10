import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

test('endpoint flow review does not treat a parent process as the connection opener',async({page})=>{
  test.setTimeout(65000);
  const rows=[
    {flow:{id:'synthetic-1'},socket:{processLabel:'relay-agent'},parent:{processLabel:'launcher'},note:'연결을 연 프로세스'},
    {flow:{id:'synthetic-2'},socket:{processLabel:'업데이트 작업'},parent:{processLabel:'service-host'},note:'다른 실행 이름'},
    {flow:{id:'synthetic-3'},socket:{},parent:{processLabel:'launcher'},note:'연결을 연 프로세스 미기록'},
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
    expect(sourceValue('socket.processLabel')).toBe(rows[index]!.socket.processLabel);
    expect(sourceValue('parent.processLabel')).toBe(rows[index]!.parent.processLabel);
  }

  await page.getByRole('button',{name:'Review Fields',exact:true}).click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const verdict=map.getByLabel('Sample output check');
  await expect(verdict).toContainText('Parsing complete: 3 / 3 events');
  await verdict.getByText('Choose required fields',{exact:true}).click();
  await verdict.getByLabel('Required Stellar field').fill('process_name');
  await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
  await expect(verdict).toContainText('process_name · 0 / 3 events');
  const row=map.getByLabel('Field mapping editor').locator('article[data-source-path="socket.processLabel"]');
  if(await row.count()===0){
    const sourceFields=map.getByLabel('Source fields');
    await sourceFields.getByLabel('Search source fields').fill('socket.processLabel');
    await sourceFields.getByRole('button',{name:'processLabel',exact:true}).click();
    await sourceFields.getByRole('button',{name:'Keep as vendor field'}).click();
  }
  const vendor=map.locator('details.normalization-vendor-list');
  if(await vendor.count()&&!await row.isVisible())await vendor.locator('summary').click();
  await row.locator('input[aria-label^="Stellar field"]').fill('process_name');
  await expect(verdict).toContainText('process_name · 2 / 3 events');
  const normalized=map.locator('.normalization-full-preview pre').nth(2);
  for(const [index,value] of ['relay-agent','업데이트 작업',undefined].entries()){
    await map.getByLabel('Normalization review event').selectOption({index});
    await expect.poll(async()=>JSON.parse((await normalized.textContent())??'{}').process_name).toBe(value);
  }
  await verdict.getByRole('button',{name:'Review process_name in event 3',exact:true}).click();
  const missing=verdict.getByLabel('Missing output example');
  await missing.getByText('Compare original and output',{exact:true}).click();
  await expect(missing.locator('pre').first()).toHaveText(lines[2]!);
  await expect.poll(async()=>JSON.parse((await missing.locator('pre').last().textContent())??'{}').process_name).toBeUndefined();
  await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

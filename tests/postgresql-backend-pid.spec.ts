import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

test('PostgreSQL JSON logs never substitute the leader PID for an absent backend PID',async({page})=>{
  test.setTimeout(65000);
  const common={error_severity:'LOG',backend_type:'parallel worker',application_name:'합성 조회'};
  const rows=[
    {...common,pid:29001,leader_pid:28100,session_line_num:1,message:'작업 시작'},
    {...common,leader_pid:28100,session_line_num:2,message:'프로세스 ID 생략'},
    {...common,pid:29003,leader_pid:28200,session_line_num:3,message:'작업 종료'},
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
    expect(sourceValue('pid')).toBe(rows[index]!.pid);
    expect(sourceValue('leader_pid')).toBe(rows[index]!.leader_pid);
    expect(sourceValue('session_line_num')).toBe(rows[index]!.session_line_num);
  }

  await page.getByRole('button',{name:'Review Fields',exact:true}).click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const verdict=map.getByLabel('Sample output check');
  await expect(verdict).toContainText('Parsing complete: 3 / 3 events');
  await verdict.getByText('Choose required fields',{exact:true}).click();
  await verdict.getByLabel('Required Stellar field').fill('process_id');
  await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
  const row=map.getByLabel('Field mapping editor').locator('article[data-source-path="pid"]');
  if(await row.count()===0){
    const sourceFields=map.getByLabel('Source fields');
    await sourceFields.getByLabel('Search source fields').fill('pid');
    await sourceFields.getByRole('button',{name:'pid',exact:true}).click();
    await sourceFields.getByRole('button',{name:'Keep as vendor field'}).click();
  }
  const vendor=map.locator('details.normalization-vendor-list');
  if(await vendor.count()&&!await row.isVisible())await vendor.locator('summary').click();
  await row.locator('input[aria-label^="Stellar field"]').fill('process_id');
  await expect(verdict).toContainText('process_id · 2 / 3 events');
  const normalized=map.locator('.normalization-full-preview pre').nth(2);
  for(const [index,value] of [29001,undefined,29003].entries()){
    await map.getByLabel('Normalization review event').selectOption({index});
    await expect.poll(async()=>JSON.parse((await normalized.textContent())??'{}').process_id).toBe(value);
  }
  await verdict.getByRole('button',{name:'Review process_id in event 2',exact:true}).click();
  const missing=verdict.getByLabel('Missing output example');
  await missing.getByText('Compare original and output',{exact:true}).click();
  await expect(missing.locator('pre').first()).toHaveText(lines[1]!);
  await expect.poll(async()=>JSON.parse((await missing.locator('pre').last().textContent())??'{}').process_id).toBeUndefined();
  await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
});

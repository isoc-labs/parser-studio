import {createHash} from 'node:crypto';
import {expect,test,type Page} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const rows=[
  {srcip:'192.0.2.51',action:'allow',message:'첫 배열 항목'},
  {srcip:'198.51.100.52',action:'deny',message:'두 번째 항목'},
];

async function analyze(page:Page,source:string){
  await page.getByLabel('Auto Parser raw logs').fill(source);
  const waiting=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const response=await waiting;
  expect(response.request().postDataJSON().raw).toBe(source);
  const result:MultiPassBatchPreview=await response.json();
  expect(result).toMatchObject({sourceBytes:Buffer.byteLength(source),
    sourceSha256:createHash('sha256').update(source).digest('hex'),nativeVerified:false,targetVerified:false});
  return result;
}
async function map(page:Page){
  const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
  await expect(review).toBeEnabled();
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  return page.getByLabel('Map Fields stage');
}

test('root JSON array is one preserved source, not two normalized events',async({page})=>{
  test.setTimeout(65000);
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  const raw=JSON.stringify(rows,null,2);
  const parsed=await analyze(page,raw);
  expect(parsed.eventCount).toBe(1);
  expect(parsed.events[0]).toMatchObject({startByte:0,endByte:Buffer.byteLength(raw),
    preview:{status:'SOURCE_PARSED',fields:{$array:rows}}});
  const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
  await expect(page.getByLabel('Beginner analysis summary')).toContainText('Values found in 1 of 1 log event');
  await expect(page.getByLabel('Beginner analysis summary')).toContainText('parser rule needs review');
  await expect(review).toBeDisabled();
  await expect(page.getByLabel('Auto Parser raw logs')).toHaveValue(raw);
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);

  const unpacked=await analyze(page,rows.map(row=>JSON.stringify(row)).join('\n'));
  expect(unpacked.eventCount).toBe(2);
  expect(unpacked.events.map(event=>event.preview.fields)).toEqual(rows);
  const next=await map(page);
  const afterward=next.getByLabel('Sample output check');
  await expect(afterward).toContainText('Parsing complete: 2 / 2 events');
  await afterward.getByText('Choose required fields',{exact:true}).click();
  await afterward.getByLabel('Required Stellar field').fill('srcip');
  await afterward.getByRole('button',{name:'Add required field',exact:true}).click();
  await expect(afterward).toContainText('srcip · 2 / 2 events');
  const output=next.locator('.normalization-full-preview pre').nth(2);
  for(const [index,row] of rows.entries()){
    await next.getByLabel('Normalization review event').selectOption({index});
    await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').srcip).toBe(row.srcip);
  }
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

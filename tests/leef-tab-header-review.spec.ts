import {createHash} from 'node:crypto';
import {expect,test,type Page} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

async function preview(page:Page,raw:string){
  const input=page.getByLabel('Auto Parser raw logs');
  await input.fill(raw);
  const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const response=await pending;
  expect(response.request().postDataJSON().raw).toBe(raw);
  await expect(input).toHaveValue(raw);
  const result:MultiPassBatchPreview=await response.json();
  expect(result).toMatchObject({sourceBytes:Buffer.byteLength(raw),eventCount:2,
    sourceSha256:createHash('sha256').update(raw).digest('hex'),nativeVerified:false,targetVerified:false});
  return result.events.map(e=>e.preview);
}

async function checkMapping(page:Page,addRequired:boolean){
  const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
  await expect(review).toBeEnabled();
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const verdict=map.getByLabel('Sample output check');
  await expect(verdict).toContainText('Parsing complete: 2 / 2 events');
  if(addRequired){
    await verdict.getByText('Choose required fields',{exact:true}).click();
    await verdict.getByLabel('Required Stellar field').fill('srcip');
    await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
  }
  await expect(verdict).toContainText('srcip · 0 / 2 events');
  await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
  const output=map.locator('.normalization-full-preview pre').nth(2);
  for(const index of [0,1]){
    await map.getByLabel('Normalization review event').selectOption({index});
    await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').srcip).toBeUndefined();
  }
}

test('reviewed explicit LEEF TAB header keeps source values without rewriting implicit logs',async({page})=>{
  test.setTimeout(65000);
  const head='LEEF:2.0|Example|Agent|1.0|review|';
  const events=[
    'usrName=검토자 🔐\tsrc=192.0.2.51\taction=allow',
    'usrName=운영자\tsrc=192.0.2.52\taction=deny',
  ];
  const implicit=events.map(x=>head+'\t'+x).join('\n');
  const explicit=events.map(x=>head+'0x09|'+x).join('\n');
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  const original=await preview(page,implicit);
  for(const e of original){
    expect(e).toMatchObject({status:'SOURCE_PARSED',syntax:'LEEF_2_IMPLICIT_TAB'});
    expect(e.fields.leef_header).not.toHaveProperty('delimiter');
  }
  const summary=page.getByLabel('Beginner analysis summary');
  await expect(summary).toContainText('2 of 2 log events structurally parsed');
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
  await expect(page.getByLabel('Auto Parser raw logs')).toHaveValue(implicit);

  await checkMapping(page,true);
  await page.getByRole('navigation',{name:'Auto Parser steps'}).getByRole('button',{name:/Add Logs/}).click();
  const reexport=await preview(page,explicit);
  for(const [i,e] of reexport.entries()){
    expect(e).toMatchObject({status:'SOURCE_PARSED',fields:{leef_header:{delimiter:'0x09'}}});
    expect(e.fields.leef_extension).toEqual(original[i]!.fields.leef_extension);
    expect(e.sourceSha256).not.toBe(original[i]!.sourceSha256);
  }
  await checkMapping(page,false);
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

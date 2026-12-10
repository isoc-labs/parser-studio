import {test,expect,type Page} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

const first={srcip:'192.0.2.51',proto:6,proto_name:'TCP',note:'정상 TCP'};
const second={srcip:'192.0.2.52',proto:6,proto_name:'UDP',note:'원본 프로토콜 확인'};
const third={srcip:'192.0.2.53',proto:17,note:'프로토콜 이름 없음'};
const original=[first,second,third].map(r=>JSON.stringify(r)).join('\n');
const reexport=[first,{...second,proto:17},{...third,proto_name:'UDP'}].map(r=>JSON.stringify(r)).join('\n');

async function mapSample(page:Page,raw:string){
  const source=page.getByLabel('Auto Parser raw logs');
  await source.fill(raw);
  const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const response=await pending;
  expect(response.request().postDataJSON().raw).toBe(raw);
  const batch=await response.json();
  expect(batch.events.map((x:{preview:{status:string}})=>x.preview.status)).toEqual([
    'SOURCE_PARSED','SOURCE_PARSED','SOURCE_PARSED',
  ]);
  await expect(source).toHaveValue(raw);
  const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
  await expect(review).toBeEnabled({timeout:20000});
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const check=map.getByLabel('Sample output check');
  await expect(check).toContainText('Parsing complete: 3 / 3 events');
  const input=check.getByLabel('Required Stellar field');
  if(!await input.isVisible())await check.getByText('Choose required fields',{exact:true}).click();
  for(const name of ['proto','proto_name']){
    if(!await check.getByRole('button',{name:'Remove required '+name,exact:true}).count()){
      await input.fill(name);
      await check.getByRole('button',{name:'Add required field',exact:true}).click();
    }
  }
  return {map,check,next:map.getByRole('button',{name:'Create Parser',exact:true})};
}

test('contradictory normalized protocol fields block a draft without inventing a missing name',async({page})=>{
  test.setTimeout(85000);
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  const broken=await mapSample(page,original);
  await expect(broken.map).toContainText('The IP protocol number and Layer 4 protocol name contradict each other');
  await expect(broken.check).toContainText('proto · 3 / 3 events');
  await expect(broken.check).toContainText('proto_name · 2 / 3 events');
  await broken.check.getByRole('button',{name:'Review proto_name in event 3',exact:true}).click();
  const missing=broken.check.getByLabel('Missing output example');
  await missing.getByText('Compare original and output',{exact:true}).click();
  await expect(missing.locator('pre').first()).toHaveText(JSON.stringify(third));
  await expect(missing.locator('pre').last()).not.toContainText('"proto_name"');
  await broken.check.getByRole('button',{name:'Remove required proto_name',exact:true}).click();
  await expect(broken.next).toBeDisabled();
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);

  await page.getByRole('navigation',{name:'Auto Parser steps'}).getByRole('button',{name:/Add Logs/}).click();
  const fresh=await mapSample(page,reexport);
  await expect(fresh.check).toContainText('proto · 3 / 3 events');
  await expect(fresh.check).toContainText('proto_name · 3 / 3 events');
  await expect(fresh.map).not.toContainText('The IP protocol number and Layer 4 protocol name contradict each other');
  await expect(fresh.next).toBeEnabled();
  await fresh.next.click();
  await page.getByRole('button',{name:'Create Parser Files',exact:true}).click();
  const files=page.getByLabel('Generated parser files');
  await expect(files).toContainText('Parser files created successfully');
  await expect(files).toContainText('Native runtime and Stellar target verification are separate');
});

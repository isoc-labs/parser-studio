import {test,expect} from '@playwright/test';
import type {Page} from '@playwright/test';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

const wrap=(n:number,body:string)=>'<134>1 2026-12-03T08:05:0'+n+'Z gw edge 42 evt - '+body;
const good1=wrap(1,JSON.stringify({event_type:'alert',src_ip:'192.0.2.17',dst_ip:'198.51.100.23',note:'정상 🌐'}));
const good2=wrap(3,JSON.stringify({event_type:'alert',src_ip:'192.0.2.27',note:'정상 🔒'}));
const bad=wrap(2,'{"event_type":"alert","src_ip":"203.0.113.39","dst_ip":"198.51.100.99","note":"손상 🌐",}');

async function analyze(page:Page,lines:string[]){
  const raw=lines.join('\n');
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser raw logs').fill(raw);
  const response=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const result:MultiPassBatchPreview=await (await response).json();
  const bytes=Buffer.from(raw,'utf8');
  expect(result.sourceBytes).toBe(bytes.length);
  expect(result.eventCount).toBe(lines.length);
  for(const [i,event] of result.events.entries()){
    expect(bytes.subarray(event.startByte,event.endByte).toString()).toBe(lines[i]);
  }
  return result;
}

async function checkSelectedOutput(page:Page){
  const review=page.getByRole('button',{name:'Review Fields',exact:true});
  await expect(review).toBeEnabled({timeout:20000});
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const check=map.getByLabel('Sample output check');
  await check.getByText('Choose required fields',{exact:true}).click();
  await check.getByLabel('Required Stellar field').fill('dstip');
  await check.getByRole('button',{name:'Add required field',exact:true}).click();
  await expect(check).toContainText('dstip · 0 / 2 events');
  const row=map.getByLabel('Field mapping editor').locator('article[data-source-path$="dst_ip"]');
  if(await row.count()===0){
    await map.getByLabel('Source fields').getByRole('button',{name:'dst_ip',exact:true}).click();
    await map.getByRole('button',{name:'Keep as vendor field'}).click();
  }
  await expect(row).toHaveCount(1);
  await row.locator('input[aria-label^="Stellar field"]').fill('dstip');
  await expect(check).toContainText('dstip · 1 / 2 events');
  const preview=map.locator('.normalization-full-preview pre').nth(2);
  await expect.poll(async()=>JSON.parse((await preview.textContent())??'{}').dstip).toBe('198.51.100.23');
  await map.getByLabel('Normalization review event').selectOption({index:1});
  await expect.poll(async()=>JSON.parse((await preview.textContent())??'{}').dstip).toBeUndefined();
  const create=map.getByRole('button',{name:'Create Parser',exact:true});
  await expect(create).toBeDisabled();
  await check.getByRole('button',{name:'Remove required dstip',exact:true}).click();
  await create.click();
  await page.getByRole('button',{name:'Create Parser Files',exact:true}).click();
  await expect(page.getByLabel('Generated parser files')).toContainText('Parser files created successfully');
}

test('RFC5424 JSON manual destination mapping only covers the event that has it',async({page})=>{
  test.setTimeout(80000);
  const batch=await analyze(page,[good1,good2]);
  expect(batch.events.map(e=>e.preview.status)).toEqual(['SOURCE_PARSED','SOURCE_PARSED']);
  await checkSelectedOutput(page);
});

test('RFC5424 JSON readable subset excludes a malformed neighboring body',async({page})=>{
  test.setTimeout(80000);
  const batch=await analyze(page,[good1,bad,good2]);
  expect(batch.events.map(e=>e.preview.status)).toEqual(['SOURCE_PARSED','PARTIAL','SOURCE_PARSED']);
  expect(batch.events[1]?.preview.fields.body).toEqual({});
  expect(batch.events[1]?.preview.issues).toContain('SOURCE_SYNTAX_ERROR:JSON_KEY_INVALID');
  await expect(page.getByLabel('Beginner analysis summary')).toContainText('2 of 3 log events structurally parsed');
  const offer=page.getByLabel('Readable events',{exact:true});
  await expect(offer).toContainText('2 of 3 events were read completely',{timeout:18000});
  await offer.getByRole('button',{name:'Continue with readable events'}).click();
  await expect(page.getByLabel('Auto Parser raw logs')).toHaveValue([good1,good2].join('\n'));
  await expect(page.getByLabel('Events not covered by this parser')).toContainText('This parser covers 2 of your 3 events');
  await checkSelectedOutput(page);
});

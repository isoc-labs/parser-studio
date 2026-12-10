import {test,expect} from '@playwright/test';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

const cases=[
  {family:'CEF', key:'dpt', note:'msg', namespace:'cef_extension',
   head:'CEF:0|Example|Gateway|1|200|Conn\\|ection|3|',
   rows:['src=192.0.2.17 msg=실제 🌐 dpt\\=65000 dpt=443 act=allow','src=192.0.2.18 msg=보존 🔒 dpt\\=65001 act=allow'],
   decoded:['실제 🌐 dpt=65000','보존 🔒 dpt=65001']},
  {family:'LEEF', key:'dstPort', note:'note', namespace:'leef_extension',
   head:'LEEF:2.0|Example|Gateway|1|200|^|',
   rows:['src=192.0.2.17^note=실제 🌐 dstPort\\=65000^dstPort=443^action=allow','src=192.0.2.18^note=보존 🔒 dstPort\\=65001^action=allow'],
   decoded:['실제 🌐 dstPort\\=65000','보존 🔒 dstPort\\=65001']},
];

for(const c of cases){
 test(c.family+' escaped field-like text never supplies a missing destination port',async({page})=>{
  test.setTimeout(85000);
  const lines=c.rows.map(row=>c.head+row);
  const raw=lines.join('\n');
  const bytes=Buffer.from(raw,'utf8');
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser raw logs').fill(raw);
  const response=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const batch:MultiPassBatchPreview=await (await response).json();
  expect(batch.sourceBytes).toBe(bytes.length);
  expect(batch.eventCount).toBe(2);
  for(const [i,event] of batch.events.entries()){
    expect(bytes.subarray(event.startByte,event.endByte).toString()).toBe(lines[i]);
    expect(event.preview.syntax).toBe(c.family);
    expect(event.preview.status).toBe('SOURCE_PARSED');
    const fields=event.preview.fields[c.namespace] as Record<string,unknown>;
    expect(fields[c.note]).toBe(c.decoded[i]);
    expect(fields[c.key]).toBe(i===0?'443':undefined);
    const span=event.preview.spans.find(s=>s.path===c.namespace+'.'+c.note)!;
    const wire=(i===0?'실제 🌐 ':'보존 🔒 ')+c.key+'\\='+(65000+i);
    expect(bytes.subarray(event.startByte+span.startByte,event.startByte+span.endByte).toString()).toBe(wire);
  }
  if(c.family==='CEF')expect(batch.events[0]?.preview.fields.cef_header).toMatchObject({name:'Conn|ection'});
  const review=page.getByRole('button',{name:'Review Fields',exact:true});
  await expect(review).toBeEnabled({timeout:25000});
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const check=map.getByLabel('Sample output check');
  await expect(check).toContainText('Parsing complete: 2 / 2 events');
  await check.getByText('Choose required fields',{exact:true}).click();
  await check.getByLabel('Required Stellar field').fill('dstport');
  await check.getByRole('button',{name:'Add required field',exact:true}).click();
  await expect(check).toContainText('dstport · 0 / 2 events');
  const source=map.getByLabel('Source fields');
  const row=map.getByLabel('Field mapping editor')
    .locator('article[data-source-path="'+c.key+'"],article[data-source-path$=".'+c.key+'"]');
  if(await row.count()===0){
    await source.getByRole('button',{name:c.key,exact:true}).click();
    await source.getByRole('button',{name:'Keep as vendor field'}).click();
  }
  await expect(row).toHaveCount(1);
  const vendorList=map.locator('details.normalization-vendor-list');
  if(await vendorList.count()&&!await row.isVisible())await vendorList.locator('summary').click();
  await expect(row).toBeVisible();
  await row.locator('input[aria-label^="Stellar field"]').fill('dstport');
  await expect(check).toContainText('dstport · 1 / 2 events');
  const preview=map.locator('.normalization-full-preview pre').nth(2);
  await expect.poll(async()=>JSON.parse((await preview.textContent())??'{}').dstport).toBe(443);
  await check.getByRole('button',{name:'Review dstport in event 2',exact:true}).click();
  const missing=check.getByLabel('Missing output example');
  await missing.getByText('Compare original and output',{exact:true}).click();
  await expect(missing.locator('pre').first()).toHaveText(lines[1]!);
  await expect(missing.locator('pre').last()).not.toContainText('"dstport"');
  const create=map.getByRole('button',{name:'Create Parser',exact:true});
  await expect(create).toBeDisabled();
  await check.getByRole('button',{name:'Remove required dstport',exact:true}).click();
  await create.click();
  await page.getByRole('button',{name:'Create Parser Files',exact:true}).click();
  await expect(page.getByLabel('Generated parser files')).toContainText('Parser files created successfully');
 });
}

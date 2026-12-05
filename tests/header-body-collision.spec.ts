import {test,expect} from '@playwright/test';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

const headerPath='syslog.structured_data.ctx@32473.dst_ip';
const bodyPath='body.dst_ip';
const wrap=(n:number,header:string,body:string)=>'<134>1 2026-12-03T08:05:0'+n+
  'Z edge gw 42 event [ctx@32473 dst_ip="'+header+'" note="한국🌐"] '+body;
const lines=[
  wrap(1,'203.0.113.12','{"event_type":"network","dst_ip":"198.51.100.8","note":"payload"}'),
  wrap(2,'203.0.113.13','{"event_type":"network","note":"payload only"}'),
];

test('RFC5424 matches a required JSON body address without borrowing the identically named header field',async({page})=>{
  test.setTimeout(85000);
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
    expect(event.preview.status).toBe('SOURCE_PARSED');
    expect(bytes.subarray(event.startByte,event.endByte).toString()).toBe(lines[i]);
    const span=(path:string)=>event.preview.spans.find(x=>x.path===path);
    const slice=(s:{startByte:number;endByte:number})=>bytes.subarray(event.startByte+s.startByte,event.startByte+s.endByte).toString();
    expect(slice(span(headerPath)!)).toBe(i===0?'203.0.113.12':'203.0.113.13');
    if(i===0)expect(slice(span(bodyPath)!)).toBe('"198.51.100.8"');
    else expect(span(bodyPath)).toBeUndefined();
  }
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
  const recommended=map.getByLabel('Recommended field matches');
  for(const field of [bodyPath,'syslog_sd.element_1.params.dst_ip']){
    const proposal=recommended.locator('article').filter({has:page.getByText(field,{exact:true})});
    await expect(proposal).toContainText('Check first');
  }
  const row=map.getByLabel('Field mapping editor').locator('article[data-source-path="body.dst_ip"]');
  if(await row.count()===0){
    const source=map.getByLabel('Source fields');
    await source.getByLabel('Search source fields').fill(bodyPath);
    await source.getByRole('button',{name:'dst_ip',exact:true}).click();
    await source.getByRole('button',{name:'Keep as vendor field'}).click();
  }
  await expect(row).toHaveCount(1);
  const vendorList=map.locator('details.normalization-vendor-list');
  if(await vendorList.count()&&!await row.isVisible())await vendorList.locator('summary').click();
  await expect(row).toBeVisible();
  await row.locator('input[aria-label^="Stellar field"]').fill('dstip');
  await expect(check).toContainText('dstip · 1 / 2 events');
  const preview=map.locator('.normalization-full-preview pre').nth(2);
  await expect.poll(async()=>JSON.parse((await preview.textContent())??'{}').dstip).toBe('198.51.100.8');
  await check.getByRole('button',{name:'Review dstip in event 2',exact:true}).click();
  const missing=check.getByLabel('Missing output example');
  await missing.getByText('Compare original and output',{exact:true}).click();
  await expect(missing.locator('pre').first()).toHaveText(lines[1]!);
  await expect(missing.locator('pre').last()).not.toContainText('"dstip"');
  const create=map.getByRole('button',{name:'Create Parser',exact:true});
  await expect(create).toBeDisabled();
  await check.getByRole('button',{name:'Remove required dstip',exact:true}).click();
  await create.click();
  await page.getByRole('button',{name:'Create Parser Files',exact:true}).click();
  await expect(page.getByLabel('Generated parser files')).toContainText('Parser files created successfully');
});

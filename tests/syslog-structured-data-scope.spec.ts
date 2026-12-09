import {createHash} from 'node:crypto';
import {expect,test} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

test('RFC5424 escaped notes and reordered structured data keep duplicate parameter names separate',async({page})=>{
  test.setTimeout(65000);
  const left='[ingress@32473 dst_ip="192.0.2.5" note="검토\\] \\"문구\\" \\\\ 끝"]';
  const right='[egress@32473 dst_ip="198.51.100.5" note="전달"]';
  const bodies=[
    {event_type:'flow',result:'observed',destination:'203.0.113.63'},
    {event_type:'flow',result:'observed',destination:'203.0.113.64'},
    {event_type:'flow',result:'observed'},
  ];
  const lines=[left+right,right+left,left+right].map((sd,i)=>
    '<134>1 2026-12-04T05:06:0'+i+'Z edge tracer 24 report '+sd+' '+JSON.stringify(bodies[i]));
  const raw=lines.join('\n');
  const bytes=Buffer.from(raw);
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser raw logs').fill(raw);
  const wait=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const response=await wait;
  const result:MultiPassBatchPreview=await response.json();
  expect(response.request().postDataJSON().raw).toBe(raw);
  expect(result).toMatchObject({sourceBytes:bytes.length,eventCount:3,
    sourceSha256:createHash('sha256').update(bytes).digest('hex')});
  for(const [i,event] of result.events.entries()){
    expect(event.preview).toMatchObject({status:'SOURCE_PARSED',fields:{syslog:{structured_data:{
      'ingress@32473':{dst_ip:'192.0.2.5',note:'검토] "문구" \\ 끝'},
      'egress@32473':{dst_ip:'198.51.100.5',note:'전달'},
    }},body:bodies[i]}});
    const record=bytes.subarray(event.startByte,event.endByte);
    expect(record.toString()).toBe(lines[i]);
    const tokens=Object.fromEntries(event.preview.spans
      .filter(x=>x.path.startsWith('syslog.structured_data.')&&/\.(dst_ip|note)$/.test(x.path))
      .map(x=>[x.path,record.subarray(x.startByte,x.endByte).toString()]));
    expect(tokens).toEqual({
      'syslog.structured_data.ingress@32473.dst_ip':'192.0.2.5',
      'syslog.structured_data.ingress@32473.note':'검토\\] \\"문구\\" \\\\ 끝',
      'syslog.structured_data.egress@32473.dst_ip':'198.51.100.5',
      'syslog.structured_data.egress@32473.note':'전달',
    });
  }
  const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
  await expect(review).toBeEnabled();
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const verdict=map.getByLabel('Sample output check');
  await expect(verdict).toContainText('Parsing complete: 3 / 3 events');
  await verdict.getByText('Choose required fields',{exact:true}).click();
  await verdict.getByLabel('Required Stellar field').fill('dstip');
  await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
  await expect(verdict).toContainText('dstip · 0 / 3 events');
  const field=map.getByLabel('Field mapping editor').locator('article[data-source-path="body.destination"]');
  if(await field.count()===0){
    const fields=map.getByLabel('Source fields');
    await fields.getByLabel('Search source fields').fill('body.destination');
    await fields.getByRole('button',{name:'destination',exact:true}).click();
    await fields.getByRole('button',{name:'Keep as vendor field'}).click();
  }
  const vendor=map.locator('details.normalization-vendor-list');
  if(await vendor.count()&&!await field.isVisible())await vendor.locator('summary').click();
  await field.locator('input[aria-label^="Stellar field"]').fill('dstip');
  await expect(verdict).toContainText('dstip · 2 / 3 events');
  const output=map.locator('.normalization-full-preview pre').nth(2);
  for(const [index,event] of bodies.entries()){
    await map.getByLabel('Normalization review event').selectOption({index});
    await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').dstip).toBe(event.destination);
  }
  await verdict.getByRole('button',{name:'Review dstip in event 3',exact:true}).click();
  const missing=verdict.getByLabel('Missing output example');
  await missing.getByText('Compare original and output',{exact:true}).click();
  await expect(missing.locator('pre').first()).toHaveText(lines[2]!);
  await expect.poll(async()=>JSON.parse((await missing.locator('pre').last().textContent())??'{}').dstip).toBeUndefined();
  await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

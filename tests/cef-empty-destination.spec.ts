import {createHash} from 'node:crypto';
import {expect,test} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

test('CEF blank destination and omitted destination stay distinct in evidence but fail the same required output',async({page})=>{
  test.setTimeout(65000);
  const head='CEF:0|Example|Boundary|1|120|Connection summary|3|';
  const lines=[
    head+'src=192.0.2.41 act=allow msg=연결 dst=198.51.100.21',
    head+'src=192.0.2.42 act=allow msg=빈 값 dst=',
    head+'src=192.0.2.43 act=allow msg=필드 없음',
  ];
  const raw=lines.join('\r\n')+'\r\n';
  const bytes=Buffer.from(raw,'utf8');
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser file upload').setInputFiles({
    name:'cef-destination.log',mimeType:'text/plain',buffer:bytes,
  });
  await expect(page.getByText('cef-destination.log · Maximum 64 KiB / 500 events')).toBeVisible();
  const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const response=await pending;
  const result:MultiPassBatchPreview=await response.json();
  expect(response.request().postDataJSON().raw).toBe(raw);
  expect(result).toMatchObject({eventCount:3,sourceBytes:bytes.length,
    sourceSha256:createHash('sha256').update(bytes).digest('hex')});
  for(const [index,event] of result.events.entries()){
    expect(event.preview.status).toBe('SOURCE_PARSED');
    const source=bytes.subarray(event.startByte,event.endByte);
    expect(source.toString('utf8')).toBe(lines[index]);
    if(index===0){
      const dst=event.preview.spans.find(span=>span.path==='dst'||span.path.endsWith('.dst'));
      expect(dst).toBeDefined();
      expect(source.subarray(dst!.startByte,dst!.endByte).toString()).toBe('198.51.100.21');
    }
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
  await expect(verdict).toContainText('dstip · 1 / 3 events');
  const output=map.locator('.normalization-full-preview pre').nth(2);
  for(const [index,dstip] of ['198.51.100.21',undefined,undefined].entries()){
    await map.getByLabel('Normalization review event').selectOption({index});
    await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').dstip).toBe(dstip);
  }
  await verdict.getByRole('button',{name:'Review dstip in event 2',exact:true}).click();
  const missing=verdict.getByLabel('Missing output example');
  await missing.getByText('Compare original and output',{exact:true}).click();
  await expect(missing.locator('pre').first()).toHaveText(lines[1]!);
  await expect(missing.locator('pre').last()).not.toContainText('"dstip"');
  await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

import {createHash} from 'node:crypto';
import {expect,test} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

test('temporary preview failure preserves uploaded bytes for explicit retry',async({page})=>{
  test.setTimeout(65000);
  const lines=[
    'CEF:0|Example|Proxy|1|101|Decision|3|src=192.0.2.21 dst=198.51.100.21 act=allow msg=연결',
    'CEF:0|Example|Proxy|1|101|Decision|3|src=192.0.2.22 act=allow msg=검토',
  ];
  const raw='\uFEFF'+lines.join('\r\n')+'\r\n';
  const bytes=Buffer.from(raw,'utf8');
  const attempts:string[]=[];
  await page.route('**/api/v1/multipass/preview-batch',async route=>{
    const request=route.request();
    if(request.method()!=='POST')return route.continue();
    attempts.push(request.postDataJSON().raw);
    if(attempts.length===1)return route.fulfill({
      status:503,contentType:'application/json',body:JSON.stringify({error:'fixture unavailable'}),
    });
    return route.continue();
  });
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser file upload').setInputFiles({
    name:'retry-proxy.log',mimeType:'text/plain',buffer:bytes,
  });
  const fileLabel=page.getByText('retry-proxy.log · Maximum 64 KiB / 500 events',{exact:true});
  await expect(fileLabel).toBeVisible();
  expect(attempts).toHaveLength(0);
  const analyze=page.getByRole('button',{name:'Analyze Logs',exact:true});
  const failed=page.getByRole('alert').filter({hasText:'Parser Studio could not complete analysis'});
  await analyze.click();
  await expect(failed).toContainText('Your logs were preserved. Retry Analyze Logs');
  await expect(analyze).toBeEnabled();
  await expect(fileLabel).toBeVisible();
  expect(attempts).toEqual([raw]);
  await expect(page.getByLabel('Review Fields stage')).toHaveCount(0);
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);

  const waiting=page.waitForResponse(res=>res.ok()&&res.url().endsWith('/api/v1/multipass/preview-batch'));
  await analyze.click();
  const response=await waiting;
  const result=await response.json();
  expect(attempts).toEqual([raw,raw]);
  expect(result).toMatchObject({sourceBytes:bytes.length,eventCount:2,
    sourceSha256:createHash('sha256').update(bytes).digest('hex')});
  expect(result.events.map((e:{preview:{status:string}})=>e.preview.status)).toEqual(
    ['SOURCE_PARSED','SOURCE_PARSED']);
  await expect(failed).toHaveCount(0);
  const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
  await expect(review).toBeEnabled();
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const verdict=map.getByLabel('Sample output check');
  await expect(verdict).toContainText('Parsing complete: 2 / 2 events');
  await verdict.getByText('Choose required fields',{exact:true}).click();
  await verdict.getByLabel('Required Stellar field').fill('dstip');
  await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
  await expect(verdict).toContainText('dstip · 1 / 2 events');
  await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
});

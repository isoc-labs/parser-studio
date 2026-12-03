import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

const a='{"srcip":"192.0.2.61","dstip":"198.51.100.73","action":"allow","message":"사용자 인증"}';
const c=[
  'CEF:0|Example|Policy Monitor|3.2|1007|Policy decision|3|src=192.0.2.71 dst=198.51.100.74 act=allow msg=검증',
  'CEF:0|Example|Policy Monitor|3.2|1007|Policy decision|3|src=192.0.2.72 dst=198.51.100.75 act=allow msg=탐지',
].join('\r\n')+'\r\n';
test('named file with CRLF retains group and wire identity',async({page})=>{
  test.setTimeout(70000);
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser raw logs').fill(a);
  await page.getByRole('button',{name:'Add Another Log Type',exact:true}).click();
  await page.getByLabel('Log type name 1').fill('Access JSON');
  await page.getByLabel('Log type name 2').fill('Firewall CEF');
  await page.getByLabel('Upload log type 2').setInputFiles({
    name:'firewall-cef.log',mimeType:'text/plain',buffer:Buffer.from(c,'utf8'),
  });
  const first=page.getByLabel('Log type entry 1');
  const second=page.getByLabel('Log type entry 2');
  await expect(second.getByLabel('Log type sample 2')).toHaveValue(/192[.]0[.]2[.]71/);
  await expect(first.getByLabel('Log type sample 1')).toHaveValue(a);
  const wait=page.waitForResponse(response=>response.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const response=await wait;
  expect(response.ok()).toBe(true);
  const raw=response.request().postDataJSON().raw;
  const account=await response.json();
  expect(raw).toBe(a+'\n'+c);
  expect(account.sourceBytes).toBe(Buffer.byteLength(a+'\n'+c,'utf8'));
  await expect(first.getByRole('status')).toContainText('Access JSON: 1 event · 1 parsed');
  await expect(second.getByRole('status')).toContainText('Firewall CEF: 2 events · 2 parsed');
  await expect(page.getByText('analyzed event(s) did not fit wholly within a named sample',{exact:false})).toHaveCount(0);
});

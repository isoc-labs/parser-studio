import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const bom=String.fromCharCode(0xfeff);
const wireA=JSON.stringify({srcip:'192.0.2.31',dstip:'198.51.100.41',action:'allow',message:'문'+bom+'자'});
const wireB=bom+'CEF:0|Example|Access|3.2|1007|Policy|3|src=192.0.2.32 dst=198.51.100.42 act=allow msg=검증\r\n';

test('named later upload preserves framing without removing literal markers',async({page})=>{
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser raw logs').fill(wireA);
  await page.getByRole('button',{name:'Add Another Log Type',exact:true}).click();
  await page.getByLabel('Log type name 1').fill('Access JSON');
  await page.getByLabel('Log type name 2').fill('Firewall CEF');
  await page.getByLabel('Upload log type 2').setInputFiles({
    name:'cef.log',mimeType:'text/plain',buffer:Buffer.from(wireB,'utf8'),
  });
  const second=page.getByLabel('Log type entry 2');
  await expect(second.getByLabel('Log type sample 2')).toHaveValue(wireB.replace(/\r\n/g,'\n'));
  const bodies:string[]=[];
  const responses:Array<Promise<MultiPassBatchPreview>>=[];
  page.on('response',r=>{
    if(r.url().endsWith('/api/v1/multipass/preview-batch')&&r.ok()){
      bodies.push(r.request().postDataJSON().raw);
      responses.push(r.json());
    }
  });
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  await expect(second.getByRole('status')).toContainText('Firewall CEF: 1 event · 1 parsed',{timeout:25000});
  await expect(page.getByLabel('Log type entry 1').getByRole('status')).toContainText('Access JSON: 1 event · 1 parsed');
  expect(bodies).toEqual([wireA,wireB]);
  const [first,secondBody]=await Promise.all(responses);
  expect(first?.events[0]?.preview.fields.message).toBe('문'+bom+'자');
  expect(secondBody?.separators).toContainEqual({startByte:0,endByte:3,kind:'UTF8_BOM'});
  const firstResult=page.getByLabel('Beginner analysis summary');
  await expect(firstResult).toContainText('2 of 2 log events structurally parsed');
  await expect(firstResult).toContainText('No combined parser files for these original logs');
  await expect(firstResult).toContainText('Analyze each log type separately using its original file');
  // The native mixed dispatcher has an exact-prefix rule. The data are
  // readable, but this fixture must not silently be elevated to DRAFT.
  const review=page.getByRole('button',{name:'Review Fields',exact:true});
  await expect(review).toBeEnabled();
  await review.click();
  await expect(page.getByLabel('Parser draft not ready').getByRole('button',{name:'Use ChatGPT Assisted Parser'})).toBeVisible();
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

test('named later JSON upload keeps the original marker and creates a draft',async({page})=>{
  test.setTimeout(70000);
  const other=bom+JSON.stringify({srcip:'192.0.2.43',dstip:'198.51.100.53',action:'allow',message:'정상'});
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser raw logs').fill(wireA);
  await page.getByRole('button',{name:'Add Another Log Type',exact:true}).click();
  await page.getByLabel('Log type name 1').fill('Access');
  await page.getByLabel('Log type name 2').fill('Traffic');
  await page.getByLabel('Upload log type 2').setInputFiles({
    name:'traffic.json',mimeType:'application/json',buffer:Buffer.from(other,'utf8'),
  });
  await expect(page.getByLabel('Log type sample 2')).toHaveValue(other);
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  await expect(page.getByLabel('Log type entry 2').getByRole('status')).toContainText('Traffic: 1 event · 1 parsed');
  await expect(page.getByLabel('Beginner analysis summary')).not.toContainText('No combined parser files for these original logs');
  const review=page.getByRole('button',{name:'Review Fields',exact:true});
  await expect(review).toBeEnabled();
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  await expect(map.getByLabel('Sample output check')).toContainText('Parsing complete: 2 / 2 events');
  await map.getByRole('button',{name:'Create Parser',exact:true}).click();
  await page.getByRole('button',{name:'Create Parser Files',exact:true}).click();
  const files=page.getByLabel('Generated parser files');
  await expect(files).toContainText('Parser files created successfully');
  await expect(files).toContainText('Native runtime and Stellar target verification are separate');
});

test('named mixed upload without file marker can create a combined draft',async({page})=>{
  test.setTimeout(70000);
  const cleanCef=wireB.slice(1);
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser raw logs').fill(wireA);
  await page.getByRole('button',{name:'Add Another Log Type',exact:true}).click();
  await page.getByLabel('Log type name 1').fill('Access JSON');
  await page.getByLabel('Log type name 2').fill('Firewall CEF');
  await page.getByLabel('Upload log type 2').setInputFiles({
    name:'cef.log',mimeType:'text/plain',buffer:Buffer.from(cleanCef,'utf8'),
  });
  const batch=page.waitForResponse(r=>r.url().endsWith('/api/v1/multipass/preview-batch')&&r.ok());
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const reply=await batch;
  const raw=reply.request().postDataJSON().raw as string;
  expect(raw).toContain(wireA);
  expect(raw).toContain(cleanCef);
  const output=await reply.json() as MultiPassBatchPreview;
  expect(output.events[0]?.preview.fields.message).toBe('문'+bom+'자');
  expect(output.separators.some(item=>item.kind==='UTF8_BOM')).toBe(false);
  const firstResult=page.getByLabel('Beginner analysis summary');
  await expect(firstResult).toContainText('2 of 2 log events structurally parsed');
  await expect(firstResult).not.toContainText('No combined parser files for these original logs');
  await page.getByRole('button',{name:'Review Fields',exact:true}).click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const chooser=page.getByRole('combobox',{name:'Mapping event type'});
  await expect(chooser.locator('option')).toHaveCount(2);
  for(const id of ['json','cef']){
    await chooser.selectOption({value:id});
    await expect(map.getByLabel('Sample output check')).toContainText('Selected event type parsed: 1 / 1 events');
  }
  await map.getByRole('button',{name:'Create Parser',exact:true}).click();
  await page.getByRole('button',{name:'Create Parser Files',exact:true}).click();
  const files=page.getByLabel('Generated parser files');
  await expect(files).toContainText('Parser files created successfully');
  await expect(files).toContainText('Native runtime and Stellar target verification are separate');
});

test('named framed uploads still enforce the combined event cap',async({page})=>{
  test.setTimeout(90000);
  const rows=(n:number)=>Array.from({length:n},(_,i)=>JSON.stringify({srcip:'192.0.2.5',action:'allow',i})).join('\n');
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser raw logs').fill(rows(250));
  await page.getByRole('button',{name:'Add Another Log Type',exact:true}).click();
  await page.getByLabel('Upload log type 2').setInputFiles({
    name:'extra.json',mimeType:'application/json',buffer:Buffer.from(bom+rows(251),'utf8'),
  });
  await expect(page.getByLabel('Log type sample 2')).toHaveValue(bom+rows(251));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  await expect(page.getByText('The combined sample has more than 500 events. Reduce the named samples and try again.',
    {exact:false})).toBeVisible({timeout:45000});
  await expect(page.getByRole('button',{name:'Review Fields',exact:true})).toBeDisabled();
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

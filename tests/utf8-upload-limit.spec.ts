import {createHash} from 'node:crypto';
import {expect,test} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

const title='64 KiB UTF-8 upload preserves exact bytes and rejects one-byte overflow';
test(title,async({page})=>{
  test.setTimeout(60000);
  const count=160;
  const ceiling=64*1024;
  const makeRow=(index:number,padding='')=>JSON.stringify({
    event_id:index,
    srcip:'192.0.2.'+index,
    message:'검증😀'.repeat(30)+padding,
  });
  const rows=Array.from({length:count},(_,i)=>makeRow(i+1));
  const unpadded=Buffer.byteLength(rows.join('\n')+'\n');
  expect(unpadded).toBeLessThan(ceiling);
  const last=makeRow(count,'x'.repeat(ceiling-unpadded));
  const raw=rows.slice(0,-1).concat(last).join('\n')+'\n';
  const bytes=Buffer.from(raw,'utf8');
  expect(bytes.length).toBe(ceiling);
  expect(raw.length).toBeLessThan(ceiling);
  const overflow=Buffer.from(raw.replace(/"}\n$/,'x"}\n'),'utf8');
  expect(overflow.length).toBe(ceiling+1);
  expect(overflow.toString().trim().split('\n').map(row=>JSON.parse(row))).toHaveLength(count);
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  const attempts:string[]=[];
  const isAnalysis=(url:string)=>url.includes('/api/v1/multipass/preview');
  page.on('request',request=>{
    if(request.method()==='POST'&&isAnalysis(request.url())) attempts.push(request.url());
  });
  const input=page.getByLabel('Auto Parser file upload');
  const textarea=page.getByLabel('Auto Parser raw logs');
  await input.setInputFiles({name:'exact.json',mimeType:'text/plain',buffer:bytes});
  await expect(page.getByText('exact.json · Maximum 64 KiB / 500 events')).toBeVisible();
  await expect(textarea).toHaveValue(raw);
  expect(attempts).toHaveLength(0);

  await input.setInputFiles({name:'overflow.json',mimeType:'text/plain',buffer:overflow});
  await expect(page.getByText(/file exceeds 64 KiB/i).first()).toBeVisible();
  await expect(page.getByText('exact.json · Maximum 64 KiB / 500 events')).toBeVisible();
  await expect(textarea).toHaveValue(raw);
  expect(attempts).toHaveLength(0);

  const pending=page.waitForResponse(response=>response.request().method()==='POST'&&isAnalysis(response.url()));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const response=await pending;
  expect(response.ok()).toBe(true);
  expect(new URL(response.url()).pathname).toBe('/api/v1/multipass/preview-batch');
  expect(response.request().postDataJSON().raw).toBe(raw);
  const result=await response.json();
  expect(result).toMatchObject({sourceBytes:ceiling,eventCount:count,
    sourceSha256:createHash('sha256').update(bytes).digest('hex')});
  expect(result.events.map((e:{preview:{status:string}})=>e.preview.status)).toEqual(
    Array(count).fill('SOURCE_PARSED'));
  expect(result.events.at(-1)?.preview.fields.message).toBe(JSON.parse(last).message);
});


test('a slower earlier upload cannot replace the latest chosen log file',async({page})=>{
  test.setTimeout(65000);
  const original='{"srcip":"192.0.2.10","action":"deny","message":"이전 파일"}\n';
  const latest='{"srcip":"198.51.100.20","action":"allow","message":"최신 파일"}\r\n';
  type UploadState=Window&{releaseSlowUpload?:()=>void;slowBytesReturned?:boolean};
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.evaluate(()=>{
    const read=File.prototype.arrayBuffer;
    File.prototype.arrayBuffer=async function(){
      if(this.name!=='slow.json')return read.call(this);
      const state=window as Window&{releaseSlowUpload?:()=>void;slowBytesReturned?:boolean};
      await new Promise<void>(resolve=>{state.releaseSlowUpload=resolve;});
      const bytes=await read.call(this);
      // Let the app's awaiting upload handler run before signalling completion to Playwright.
      setTimeout(()=>{state.slowBytesReturned=true;},0);
      return bytes;
    };
  });
  const input=page.getByLabel('Auto Parser file upload');
  const textarea=page.getByLabel('Auto Parser raw logs');
  const requests:string[]=[];
  page.on('request',request=>{
    if(request.method()==='POST'&&request.url().includes('/api/v1/multipass/preview'))
      requests.push(request.postDataJSON().raw);
  });
  await input.setInputFiles({name:'slow.json',mimeType:'application/json',buffer:Buffer.from(original)});
  await page.waitForFunction(()=>typeof (window as UploadState).releaseSlowUpload==='function');
  await input.setInputFiles({name:'latest.json',mimeType:'application/json',buffer:Buffer.from(latest)});
  const label=page.getByText('latest.json · Maximum 64 KiB / 500 events');
  await expect(label).toBeVisible();
  await expect(textarea).toHaveValue(latest.replace('\r\n','\n'));
  await page.evaluate(()=>(window as UploadState).releaseSlowUpload?.());
  await page.waitForFunction(()=>(window as UploadState).slowBytesReturned===true);
  await expect(label).toBeVisible();
  await expect(textarea).toHaveValue(latest.replace('\r\n','\n'));
  expect(requests).toEqual([]);

  const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const response=await pending;
  expect(requests).toEqual([latest]);
  expect(await response.json()).toMatchObject({
    sourceSha256:createHash('sha256').update(latest).digest('hex'),
    sourceBytes:Buffer.byteLength(latest),eventCount:1,
  });

  // A direct edit is also a newer source choice, even without another file read.
  await page.evaluate(()=>{
    const state=window as UploadState;
    delete state.releaseSlowUpload;
    state.slowBytesReturned=false;
  });
  await input.setInputFiles({name:'slow.json',mimeType:'application/json',buffer:Buffer.from(original)});
  await page.waitForFunction(()=>typeof (window as UploadState).releaseSlowUpload==='function');
  const pasted='{"srcip":"203.0.113.70","action":"allow","message":"직접 입력"}\n';
  await textarea.fill(pasted);
  await page.evaluate(()=>(window as UploadState).releaseSlowUpload?.());
  await page.waitForFunction(()=>(window as UploadState).slowBytesReturned===true);
  await expect(textarea).toHaveValue(pasted);
  const pastedPreview=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  await pastedPreview;
  expect(requests).toEqual([latest,pasted]);
});

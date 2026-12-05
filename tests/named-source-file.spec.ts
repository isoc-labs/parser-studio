import {createHash} from 'node:crypto';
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

test('failed named UTF-8 upload keeps existing type bytes and analysis input',async({page})=>{
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  const access='{"srcip":"192.0.2.61","dstip":"198.51.100.73","action":"allow","message":"사용자 인증"}';
  const firewall=[
    'CEF:0|Example|Edge Policy|3.2|1007|Policy decision|3|src=192.0.2.71 dst=198.51.100.74 act=allow msg=검증',
    'CEF:0|Example|Edge Policy|3.2|1007|Policy decision|3|src=192.0.2.72 dst=198.51.100.75 act=allow msg=탐지',
  ].join('\r\n')+'\r\n';
  const requests:string[]=[];
  page.on('request',req=>{
    if(req.method()==='POST'&&req.url().includes('/api/v1/multipass/preview'))requests.push(req.url());
  });
  await page.getByLabel('Auto Parser raw logs').fill(access);
  await page.getByRole('button',{name:'Add Another Log Type',exact:true}).click();
  await page.getByLabel('Log type name 1').fill('Access');
  await page.getByLabel('Log type name 2').fill('Firewall');
  const upload=page.getByLabel('Upload log type 2');
  await upload.setInputFiles({name:'edge.log',mimeType:'text/plain',buffer:Buffer.from(firewall,'utf8')});
  await expect(page.getByLabel('Log type sample 2')).toHaveValue(firewall.replace(/\r\n/g,'\n'));
  await upload.setInputFiles({name:'unreadable.log',mimeType:'text/plain',buffer:Buffer.from([0x61,0xc3,0x28])});
  await expect(page.getByRole('alert').filter({hasText:'Could not read this log as UTF-8. Existing samples were preserved.'})).toBeVisible();
  await expect(page.getByLabel('Log type sample 1')).toHaveValue(access);
  await expect(page.getByLabel('Log type sample 2')).toHaveValue(firewall.replace(/\r\n/g,'\n'));
  expect(requests).toHaveLength(0);
  const waiting=page.waitForResponse(res=>res.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const response=await waiting;
  expect(response.ok()).toBe(true);
  expect(response.request().postDataJSON().raw).toBe(access+'\n'+firewall);
  await expect(page.getByLabel('Log type entry 1').getByRole('status')).toContainText('1 event · 1 parsed');
  await expect(page.getByLabel('Log type entry 2').getByRole('status')).toContainText('2 events · 2 parsed');
});

test('named UTF-8 files count the group separator in the combined byte cap',async({page})=>{
  test.setTimeout(65000);
  const count=80;
  const max=64*1024;
  const group=(kind:string,target:number)=>{
    const rows=Array.from({length:count},(_,index)=>({
      event_type:kind,id:index+1,message:'검증😀'.repeat(30),
    }));
    const asJson=()=>rows.map(row=>JSON.stringify(row)).join('\n');
    const remaining=target-Buffer.byteLength(asJson());
    expect(remaining).toBeGreaterThan(0);
    for(let i=0;i<remaining;i++) rows[i%count].message+='x';
    const text=asJson();
    expect(Buffer.byteLength(text)).toBe(target);
    return text;
  };
  const first=group('access',max/2);
  const second=group('policy',max/2);
  const corrected=second.replace(/x"}$/,'"}');
  expect(Buffer.byteLength(first+'\n'+second)).toBe(max+1);
  const combined=first+'\n'+corrected;
  expect(Buffer.byteLength(combined)).toBe(max);
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  const calls:string[]=[];
  page.on('request',req=>{
    if(req.method()==='POST'&&req.url().includes('/api/v1/multipass/preview'))
      calls.push(req.postDataJSON().raw);
  });
  await page.getByRole('button',{name:'Add Another Log Type',exact:true}).click();
  await page.getByLabel('Log type name 1').fill('Access');
  await page.getByLabel('Log type name 2').fill('Policy');
  const file1=page.getByLabel('Upload log type 1');
  const file2=page.getByLabel('Upload log type 2');
  const sample1=page.getByLabel('Log type sample 1');
  const sample2=page.getByLabel('Log type sample 2');
  const upload=(name:string,raw:string)=>({name,mimeType:'text/plain',buffer:Buffer.from(raw,'utf8')});
  await file1.setInputFiles(upload('access.json',first));
  await expect(sample1).toHaveValue(first);
  await file2.setInputFiles(upload('policy.json',second));
  await expect(sample2).toHaveValue(second);
  const panel=page.getByLabel('Named log type samples');
  const limit=panel.getByRole('alert').filter({hasText:'The combined sample exceeds 64 KiB.'});
  await expect(limit).toBeVisible();
  const analyze=page.getByRole('button',{name:'Analyze Logs',exact:true});
  await analyze.click();
  await expect(page.getByText(/Analysis was not started: the sample is larger than 64 KiB/)).toBeVisible();
  await expect(page.getByText(/Every log type needs a unique name/)).toHaveCount(0);
  expect(calls).toHaveLength(0);
  await expect(sample1).toHaveValue(first);
  await expect(sample2).toHaveValue(second);

  await file2.setInputFiles(upload('policy-corrected.json',corrected));
  await expect(sample2).toHaveValue(corrected);
  await expect(sample1).toHaveValue(first);
  await expect(limit).toHaveCount(0);
  expect(calls).toHaveLength(0);
  const wait=page.waitForResponse(res=>res.url().endsWith('/api/v1/multipass/preview-batch')&&
    res.request().postDataJSON().raw===combined);
  await analyze.click();
  const response=await wait;
  expect(response.ok()).toBe(true);
  const result=await response.json();
  expect(result).toMatchObject({sourceBytes:max,eventCount:2*count,
    sourceSha256:createHash('sha256').update(combined).digest('hex')});
  await expect(page.getByLabel('Log type entry 1').getByRole('status')).toContainText('Access: 80 events · 80 parsed');
  await expect(page.getByLabel('Log type entry 2').getByRole('status')).toContainText('Policy: 80 events · 80 parsed');
});

test('a slow named upload does not undo a different type edit or upload',async({page})=>{
  test.setTimeout(65000);
  const access='{"srcip":"192.0.2.81","action":"allow","message":"접근"}';
  const firewall='{"srcip":"192.0.2.82","action":"deny","message":"방화벽"}\r\n';
  type UploadState=Window&{releaseNamedUpload?:()=>void;namedBytesReturned?:boolean};
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByRole('button',{name:'Add Another Log Type',exact:true}).click();
  await page.evaluate(()=>{
    const read=File.prototype.arrayBuffer;
    File.prototype.arrayBuffer=async function(){
      if(this.name!=='slow-access.json')return read.call(this);
      const state=window as Window&{releaseNamedUpload?:()=>void;namedBytesReturned?:boolean};
      await new Promise<void>(resolve=>{state.releaseNamedUpload=resolve;});
      const bytes=await read.call(this);
      setTimeout(()=>{state.namedBytesReturned=true;},0);
      return bytes;
    };
  });
  await page.getByLabel('Upload log type 1').setInputFiles({
    name:'slow-access.json',mimeType:'application/json',buffer:Buffer.from(access),
  });
  await page.waitForFunction(()=>typeof (window as UploadState).releaseNamedUpload==='function');
  await page.getByLabel('Log type name 2').fill('Firewall after upload started');
  await page.getByLabel('Upload log type 2').setInputFiles({
    name:'firewall.json',mimeType:'application/json',buffer:Buffer.from(firewall),
  });
  const second=page.getByLabel('Log type sample 2');
  await expect(second).toHaveValue(firewall.replace('\r\n','\n'));
  await page.evaluate(()=>(window as UploadState).releaseNamedUpload?.());
  await page.waitForFunction(()=>(window as UploadState).namedBytesReturned===true);
  await expect(page.getByLabel('Log type sample 1')).toHaveValue(access);
  await expect(page.getByLabel('Log type name 2')).toHaveValue('Firewall after upload started');
  await expect(second).toHaveValue(firewall.replace('\r\n','\n'));

  const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const response=await pending;
  const expected=access+'\n'+firewall;
  expect(response.request().postDataJSON().raw).toBe(expected);
  expect(await response.json()).toMatchObject({
    sourceSha256:createHash('sha256').update(expected).digest('hex'),
    sourceBytes:Buffer.byteLength(expected),eventCount:2,
  });
});

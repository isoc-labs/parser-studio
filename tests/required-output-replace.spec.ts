import {test,expect,type Page} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

async function mapCurrentSample(page:Page){
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
  await expect(review).toBeEnabled({timeout:25000});
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  return page.getByLabel('Map Fields stage');
}

const fixtures=[
  {name:'NDJSON gateway',row:(n:number,dst:boolean)=>JSON.stringify({
    srcip:'192.0.2.'+n,...(dst?{dstip:'198.51.100.12'}:{}),action:'allow',hostname:'gateway',
  })},
  {name:'NDJSON address candidate list',missingEvidence:'198.51.100.92',row:(n:number,dst:boolean)=>JSON.stringify({
    srcip:'192.0.2.'+n,dstip:dst?'198.51.100.91':['198.51.100.92','198.51.100.93'],
    action:'allow',hostname:'warehouse-gateway',message:dst?'직접 관측':'후보 목록',
  })},
  {name:'CEF firewall',row:(n:number,dst:boolean)=>
    'CEF:0|Example|Policy Monitor|3.2|1007|Policy decision|3|src=192.0.2.'+n+
    (dst?' dst=198.51.100.12':'')+' act=allow'},
] as const;

for(const f of fixtures){
  test('sample replacement invalidates previous output and artifacts · '+f.name,async({page})=>{
    test.setTimeout(90000);
    await page.goto('/');
    await enterSyntheticParserIdentity(page);
    const input=page.getByLabel('Auto Parser raw logs');
    await input.fill([f.row(10,true),f.row(11,true)].join('\n'));
    const first=await mapCurrentSample(page);
    const verdict=page.getByLabel('Sample output check');
    await verdict.getByText('Choose required fields',{exact:true}).click();
    await verdict.getByLabel('Required Stellar field').fill('dstip');
    await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
    await expect(verdict).toContainText('dstip · 2 / 2 events');
    await first.getByRole('button',{name:'Create Parser',exact:true}).click();
    await page.getByRole('button',{name:'Create Parser Files',exact:true}).click();
    const files=page.getByLabel('Generated parser files');
    await expect(files).toContainText('Parser files created successfully',{timeout:25000});

    const nav=page.getByRole('navigation',{name:'Auto Parser steps'});
    await nav.getByRole('button',{name:/Add Logs/}).click();
    await input.fill([f.row(21,true),f.row(22,false)].join('\n'));
    await nav.getByRole('button',{name:/Create Parser/}).click();
    await expect(page.getByLabel('Add Logs stage')).toBeVisible();
    await expect(files).toHaveCount(0);
    const second=await mapCurrentSample(page);
    await expect(verdict).toContainText('Parsing complete: 2 / 2 events');
    await expect(verdict).toContainText('dstip · 1 / 2 events');
    await verdict.getByRole('button',{name:'Review dstip in event 2',exact:true}).click();
    await expect(verdict.getByLabel('Missing output example')).toContainText('192.0.2.22');
    if('missingEvidence' in f)
      await expect(verdict.getByLabel('Missing output example')).toContainText(f.missingEvidence);
    await expect(second.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
    await nav.getByRole('button',{name:/Create Parser/}).click();
    await expect(page.getByLabel('Create Parser stage')).toHaveCount(0);
    await expect(files).toHaveCount(0);
  });
}

test('late analysis from older uploaded sample cannot replace the current verdict',async({page})=>{
  test.setTimeout(70000);
  const old=[{srcip:'192.0.2.10',dstip:'198.51.100.10',message:'이전'},
    {srcip:'192.0.2.11',dstip:'198.51.100.11',message:'이전'}].map(row=>JSON.stringify(row)).join('\n');
  const current=[{srcip:'192.0.2.61',dstip:'198.51.100.61',message:'새 샘플'},
    {srcip:'192.0.2.62',message:'새 샘플'}].map(row=>JSON.stringify(row)).join('\n');
  let olderReady!:(destinations:string[])=>void;
  let releaseOlder!:()=>void;
  let olderFinished!:()=>void;
  const prepared=new Promise<string[]>(r=>{olderReady=r;});
  const released=new Promise<void>(r=>{releaseOlder=r;});
  const finished=new Promise<void>(r=>{olderFinished=r;});
  const batch='**/api/v1/multipass/preview-batch';
  await page.route(batch,async route=>{
    if(route.request().method()!=='POST'||route.request().postDataJSON().raw!==old)
      return route.continue();
    try{
      const response=await route.fetch();
      expect(response.ok()).toBe(true);
      const prior=await response.json();
      olderReady(prior.events.map((e:{preview:{fields:{dstip:string}}})=>e.preview.fields.dstip));
      await released;
      // The browser may abort the superseded request instead of receiving a tardy body.
      await route.fulfill({response}).catch(()=>{});
    }finally{olderFinished();}
  });
  try{
    await page.goto('/');
    await enterSyntheticParserIdentity(page);
    const file=page.getByLabel('Auto Parser file upload');
    const upload=(name:string,raw:string)=>({name,mimeType:'text/plain',buffer:Buffer.from(raw,'utf8')});
    await file.setInputFiles(upload('old.json',old));
    await expect(page.getByLabel('Auto Parser raw logs')).toHaveValue(old);
    const analyze=page.getByRole('button',{name:'Analyze Logs',exact:true});
    await analyze.click();
    expect(await prepared).toEqual(['198.51.100.10','198.51.100.11']);
    await file.setInputFiles(upload('current.json',current));
    await expect(page.getByLabel('Auto Parser raw logs')).toHaveValue(current);
    await expect(analyze).toBeEnabled();
    const pending=page.waitForResponse(res=>res.ok()&&res.url().endsWith('/api/v1/multipass/preview-batch')&&
      res.request().postDataJSON().raw===current);
    await analyze.click();
    const response=await pending;
    const account=await response.json();
    expect(account.events.map((e:{preview:{fields:object}})=>e.preview.fields)).toEqual(
      current.split('\n').map(row=>JSON.parse(row)));
    const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
    await expect(review).toBeEnabled();
    releaseOlder();
    await finished;
    await review.click();
    await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
    const map=page.getByLabel('Map Fields stage');
    const verdict=map.getByLabel('Sample output check');
    await expect(verdict).toContainText('Parsing complete: 2 / 2 events');
    await verdict.getByText('Choose required fields',{exact:true}).click();
    await verdict.getByLabel('Required Stellar field').fill('dstip');
    await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
    await expect(verdict).toContainText('dstip · 1 / 2 events');
    await verdict.getByRole('button',{name:'Review dstip in event 2',exact:true}).click();
    await expect(verdict.getByLabel('Missing output example')).toContainText('192.0.2.62');
    await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
    await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
  }finally{releaseOlder();}
});

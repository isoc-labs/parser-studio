import {expect,test,type Route} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

test('adding a missing required field blocks access to a previously generated draft',async({page})=>{
  test.setTimeout(85000);
  const raw=[
    {srcip:'192.0.2.31',dstip:'198.51.100.31',action:'allow',message:'검토'},
    {srcip:'192.0.2.32',action:'allow',message:'목적지 없음'},
  ].map(x=>JSON.stringify(x)).join('\n');
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  const attempts:string[]=[];
  page.on('request',req=>{
    if(req.method()==='POST'&&req.url().includes('/api/v1/multipass/preview'))
      attempts.push(req.postDataJSON().raw);
  });
  await page.getByLabel('Auto Parser raw logs').fill(raw);
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
  await expect(review).toBeEnabled();
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const verdict=map.getByLabel('Sample output check');
  const next=map.getByRole('button',{name:'Create Parser',exact:true});
  const files=page.getByLabel('Generated parser files');
  const generate=page.getByRole('button',{name:'Create Parser Files',exact:true});
  await expect(verdict).toContainText('Parsing complete: 2 / 2 events');
  await next.click();
  await generate.click();
  await expect(files).toContainText('Parser files created successfully');
  const stages=page.getByRole('navigation',{name:'Auto Parser steps'});
  await stages.getByRole('button',{name:/Map Fields/}).click();
  const field=verdict.getByLabel('Required Stellar field');
  const add=verdict.getByRole('button',{name:'Add required field',exact:true});
  await verdict.getByText('Choose required fields',{exact:true}).click();
  await field.fill('dstip');
  await add.click();
  await expect(verdict).toContainText('dstip · 1 / 2 events');
  await expect(next).toBeDisabled();
  await stages.getByRole('button',{name:/Create Parser/}).click();
  await expect(map).toBeVisible();
  await expect(files).toHaveCount(0);
  await expect(generate).toHaveCount(0);

  await field.fill('srcip');
  await add.click();
  await expect(verdict).toContainText('srcip · 2 / 2 events');
  await expect(next).toBeDisabled();
  await verdict.getByRole('button',{name:'Remove required dstip',exact:true}).click();
  await expect(next).toBeEnabled();
  await next.click();
  // The currently required srcip must be checked in a new final run;
  // removing the missing dstip must not restore the old, unchecked draft.
  await expect(files).toHaveCount(0);
  await expect(page.getByLabel('Auto Parser test evidence')).toHaveCount(0);
  await generate.click();
  await expect(files).toContainText('Parser files created successfully');
  await expect(files).toContainText('Native runtime and Stellar target verification are separate');
  expect(attempts).toEqual([raw]);
});

test('re-adding a required field does not reopen a dismissed missing-event example',async({page})=>{
  test.setTimeout(65000);
  const raw=[
    {srcip:'192.0.2.31',dstip:'198.51.100.31',action:'allow'},
    {srcip:'192.0.2.32',action:'deny',message:'목적지 없음'},
  ].map(row=>JSON.stringify(row)).join('\n');
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser raw logs').fill(raw);
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
  await expect(review).toBeEnabled();
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const verdict=map.getByLabel('Sample output check');
  const next=map.getByRole('button',{name:'Create Parser',exact:true});
  await verdict.getByText('Choose required fields',{exact:true}).click();
  const addField=async(field:string)=>{
    await verdict.getByLabel('Required Stellar field').fill(field);
    await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
  };
  await addField('dstip');
  await addField('srcip');
  await expect(verdict).toContainText('srcip · 2 / 2 events');
  const show=verdict.getByRole('button',{name:'Review dstip in event 2',exact:true});
  const example=verdict.getByLabel('Missing output example');
  await show.click();
  await expect(example).toContainText('dstip · event 2');
  await verdict.getByRole('button',{name:'Remove required srcip',exact:true}).click();
  await expect(example).toBeVisible();
  await verdict.getByRole('button',{name:'Remove required dstip',exact:true}).click();
  await expect(example).toHaveCount(0);
  await expect(next).toBeEnabled();

  await addField('dstip');
  await expect(verdict).toContainText('dstip · 1 / 2 events');
  await expect(next).toBeDisabled();
  await expect(example).toHaveCount(0);
  await show.click();
  await example.getByText('Compare original and output',{exact:true}).click();
  await expect(example.locator('pre').first()).toHaveText(raw.split('\n')[1]!);
  await expect(example.locator('pre').last()).not.toContainText('"dstip"');
});

test('required field limit keeps existing checks and accepts a replacement only after removal',async({page})=>{
  test.setTimeout(65000);
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  const source=Array.from({length:2},(_,index)=>JSON.stringify({
    srcip:'192.0.2.'+(11+index),dstip:'198.51.100.12',action:'allow',srcport:51000+index,dstport:443,
  })).join('\n');
  await page.getByLabel('Auto Parser raw logs').fill(source);
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
  await expect(review).toBeEnabled();
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const verdict=map.getByLabel('Sample output check');
  const next=map.getByRole('button',{name:'Create Parser',exact:true});
  await expect(verdict).toContainText('Parsing complete: 2 / 2 events');
  await verdict.getByText('Choose required fields',{exact:true}).click();
  const input=verdict.getByLabel('Required Stellar field');
  const add=verdict.getByRole('button',{name:'Add required field',exact:true});
  const fields=['srcip','dstip','srcport','dstport','action','hostname','username','process_id'];
  for(const field of fields){
    await input.fill(field);
    await expect(add).toBeEnabled();
    await add.click();
  }
  await expect(verdict.getByRole('button',{name:/^Remove required /})).toHaveCount(8);
  await expect(verdict).toContainText('srcip · 2 / 2 events');
  await expect(verdict).toContainText('process_id · 0 / 2 events');
  await expect(next).toBeDisabled();
  await input.fill('event_name');
  await expect(add).toBeDisabled();
  await expect(verdict.getByRole('button',{name:'Remove required event_name'})).toHaveCount(0);
  await verdict.getByRole('button',{name:'Remove required process_id'}).click();
  await expect(add).toBeEnabled();
  await add.click();
  await expect(verdict.getByRole('button',{name:/^Remove required /})).toHaveCount(8);
  await expect(verdict).toContainText('event_name · 0 / 2 events');
  for(const field of ['event_name','hostname','username'])
    await verdict.getByRole('button',{name:'Remove required '+field}).click();
  await expect(next).toBeEnabled();
  await input.fill('srcip');
  await expect(add).toBeDisabled();
  await input.fill('not_a_stellar_field');
  await expect(add).toBeDisabled();
  await input.fill('domain_list');
  await expect(add).toBeDisabled();
  const note=verdict.getByText('domain_list is a list. Choose a single-value field from the suggestions.');
  await expect(note).toBeVisible();
  await expect(verdict.getByRole('button',{name:'Remove required domain_list'})).toHaveCount(0);
  await input.fill('dstip');
  await expect(note).toHaveCount(0);
  await expect(verdict.getByRole('button',{name:/^Remove required /})).toHaveCount(5);
});

test('new parser starts without the previous parser required fields',async({page})=>{
  test.setTimeout(85000);
  const logs=(tag:string)=>[
    {srcip:'192.0.2.31',dstip:'198.51.100.31',action:'allow',message:tag},
    {srcip:'192.0.2.32',action:'deny',message:'목적지 없음'},
  ].map(row=>JSON.stringify(row)).join('\n');
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  const map=page.getByLabel('Map Fields stage');
  const verdict=map.getByLabel('Sample output check');
  const next=map.getByRole('button',{name:'Create Parser',exact:true});
  const analyze=async(raw:string)=>{
    await page.getByLabel('Auto Parser raw logs').fill(raw);
    await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
    const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
    await expect(review).toBeEnabled();
    await review.click();
    await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
    await expect(verdict).toContainText('Parsing complete: 2 / 2 events');
  };

  await analyze(logs('첫 파서'));
  await verdict.getByText('Choose required fields',{exact:true}).click();
  await verdict.getByLabel('Required Stellar field').fill('dstip');
  await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
  await expect(verdict).toContainText('dstip · 1 / 2 events');
  await expect(next).toBeDisabled();

  const newParser=page.getByRole('button',{name:'New Parser',exact:true});
  page.once('dialog',dialog=>dialog.dismiss());
  await newParser.click();
  await expect(verdict).toContainText('dstip · 1 / 2 events');
  await expect(next).toBeDisabled();

  page.once('dialog',dialog=>dialog.accept());
  await newParser.click();
  await expect(page.getByLabel('Auto Parser raw logs')).toHaveValue('');
  await enterSyntheticParserIdentity(page);
  await analyze(logs('두 번째 파서'));
  await expect(verdict).toContainText('No required fields selected');
  await expect(verdict).not.toContainText('dstip · 1 / 2 events');
  await expect(next).toBeEnabled();
});

test('editing required output cancels a pending Auto Parser draft without rerunning source analysis',async({page})=>{
  test.setTimeout(85000);
  const raw=[
    {srcip:'192.0.2.81',dstip:'198.51.100.81',action:'allow',message:'최종 시험'},
    {srcip:'192.0.2.82',action:'deny',message:'목적지 없음'},
  ].map(row=>JSON.stringify(row)).join('\n');
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  const previews:string[]=[];
  page.on('request',request=>{
    if(request.method()==='POST'&&request.url().endsWith('/api/v1/multipass/preview-batch'))
      previews.push(request.postDataJSON().raw);
  });
  await page.getByLabel('Auto Parser raw logs').fill(raw);
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  await page.getByRole('button',{name:'Review Fields',exact:true}).last().click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const verdict=map.getByLabel('Sample output check');
  const next=map.getByRole('button',{name:'Create Parser',exact:true});
  await expect(verdict).toContainText('Parsing complete: 2 / 2 events');
  await next.click();
  const generate=page.getByRole('button',{name:'Create Parser Files',exact:true});
  const files=page.getByLabel('Generated parser files');
  const evidence=page.getByLabel('Auto Parser test evidence');
  const endpoint='/api/v1/parser-pairs/generate';
  const matcher='**'+endpoint;
  let release=()=>{};
  let upstreamResolved:(ok:boolean)=>void=()=>{};
  const upstream=new Promise<boolean>(resolve=>{upstreamResolved=resolve;});
  const hold=new Promise<void>(resolve=>{release=resolve;});
  const pause=async(route:Route)=>{
    const actual=await route.fetch();
    upstreamResolved(actual.ok());
    await hold;
    await route.fulfill({response:actual});
  };
  await page.route(matcher,pause,{times:1});
  const isGenerate=(method:string,url:string)=>method==='POST'&&url.endsWith(endpoint);
  const first=page.waitForResponse(response=>isGenerate(response.request().method(),response.url()));
  try{
    await generate.click();
    expect(await upstream).toBe(true);
    await expect(generate).toBeDisabled();
    await page.getByRole('navigation',{name:'Auto Parser steps'}).getByRole('button',{name:/Map Fields/}).click();
    await verdict.getByText('Choose required fields',{exact:true}).click();
    const input=verdict.getByLabel('Required Stellar field');
    const add=verdict.getByRole('button',{name:'Add required field',exact:true});
    await input.fill('dstip');
    await add.click();
    await expect(verdict).toContainText('dstip · 1 / 2 events');
    await expect(next).toBeDisabled();
    await input.fill('srcip');
    await add.click();
    await expect(verdict).toContainText('srcip · 2 / 2 events');
    await verdict.getByRole('button',{name:'Remove required dstip',exact:true}).click();
    await next.click();
    // The stale response is still held at this point, but must no longer block a new final test.
    await expect(generate).toBeEnabled();
    await expect(files).toHaveCount(0);
  }finally{
    release();
  }
  const previous=await first;
  expect(previous.ok()).toBe(true);
  expect(await previous.finished()).toBeNull();
  await expect(files).toHaveCount(0);
  await expect(evidence).toHaveCount(0);
  const fresh=page.waitForResponse(response=>isGenerate(response.request().method(),response.url()));
  await generate.click();
  expect((await fresh).ok()).toBe(true);
  await expect(files).toContainText('Parser files created successfully');
  await expect(files).toContainText('Native runtime and Stellar target verification are separate');
  expect(previews).toEqual([raw]);
});

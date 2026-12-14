import {createHash} from 'node:crypto';
import {test,expect,type Page} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const a={
  timeUnixNano:'1796576101000000001',observedTimeUnixNano:'1796576101000000123',
  body:{stringValue:'승인 이벤트 · 합성 🔒'},severityText:'INFO',
  attributes:[{key:'client.address',value:{stringValue:'192.0.2.51'}}],
};
const b={
  timeUnixNano:'1796576101000000002',observedTimeUnixNano:'1796576101000000456',
  body:{stringValue:'원격 주소만 있음'},severityText:'INFO',
  attributes:[{key:'server.address',value:{stringValue:'203.0.113.52'}}],
};
const rows=[{...a,srcip:'192.0.2.51'},b];
const envelope=(record:typeof a)=>({
  resourceLogs:[{
    resource:{attributes:[{key:'host.name',value:{stringValue:'example-collector'}}]},
    scopeLogs:[{scope:{name:'synthetic.audit'},logRecords:[record]}],
  }],
});

async function analyze(page:Page,objects:object[]){
  const lines=objects.map(value=>JSON.stringify(value));
  const raw=lines.join('\n');
  const bytes=Buffer.from(raw);
  const input=page.getByLabel('Auto Parser raw logs');
  await input.fill(raw);
  const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const response=await pending;
  const batch:MultiPassBatchPreview=await response.json();
  expect(response.request().postDataJSON().raw).toBe(raw);
  expect(batch).toMatchObject({sourceBytes:bytes.length,eventCount:2,
    sourceSha256:createHash('sha256').update(bytes).digest('hex'),nativeVerified:false,targetVerified:false});
  for(const [i,event] of batch.events.entries())
    expect(bytes.subarray(event.startByte,event.endByte).toString('utf8')).toBe(lines[i]);
  await expect(input).toHaveValue(raw);
  return {batch,lines};
}

async function mapping(page:Page){
  const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
  await expect(review).toBeEnabled({timeout:25000});
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const check=map.getByLabel('Sample output check');
  const field=check.getByLabel('Required Stellar field');
  if(!await field.isVisible())await check.getByText('Choose required fields',{exact:true}).click();
  for(const name of ['srcip','timestamp']){
    if(!await check.getByRole('button',{name:'Remove required '+name,exact:true}).count()){
      await field.fill(name);
      await check.getByRole('button',{name:'Add required field',exact:true}).click();
    }
  }
  await expect(check).toContainText('Parsing complete: 2 / 2 events');
  return {map,check};
}

test('deep OTLP JSON needs a simpler export without guessing scalar addresses or timestamps',async({page})=>{
  test.setTimeout(90000);
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  const boxed=await analyze(page,[envelope(a),envelope(b)]);
  for(const event of boxed.batch.events){
    expect(event.preview.status).toBe('RAW_ONLY');
    expect(event.preview.issues).toContain('SOURCE_SYNTAX_ERROR:JSON_DEPTH_OR_FIELD_LIMIT');
    expect(event.preview.fields).toEqual({});
  }
  const summary=page.getByLabel('Beginner analysis summary');
  await expect(summary).toContainText('0 of 2 log events structurally parsed');
  const inspector=page.getByLabel('Parse problem inspector');
  await expect(inspector).toContainText('JSON nesting or field limit');
  await expect(inspector).toContainText('Export JSON with less nesting or fewer fields');
  await expect(inspector.getByRole('button',{name:'Fix with ChatGPT'})).toHaveCount(0);
  await expect(page.getByRole('button',{name:'Review Fields',exact:true}).last()).toBeDisabled();

  const unpacked=await analyze(page,rows);
  for(const [index,event] of unpacked.batch.events.entries())
    expect(event.preview).toMatchObject({status:'SOURCE_PARSED',fields:rows[index]});
  const {map,check}=await mapping(page);
  await expect(check).toContainText('srcip · 1 / 2 events');
  await expect(check).toContainText('timestamp · 0 / 2 events');
  await check.getByRole('button',{name:'Review srcip in event 2',exact:true}).click();
  const evidence=check.getByLabel('Missing output example');
  await evidence.getByText('Compare original and output',{exact:true}).click();
  await expect(evidence.locator('pre').first()).toHaveText(unpacked.lines[1]!);
  await expect.poll(async()=>{
    const normalized=JSON.parse((await evidence.locator('pre').last().textContent())??'{}');
    return {srcip:normalized.srcip,timestamp:normalized.timestamp,
      time:normalized.Demo?.timeUnixNano,observed:normalized.Demo?.observedTimeUnixNano};
  }).toEqual({srcip:undefined,timestamp:undefined,time:b.timeUnixNano,observed:b.observedTimeUnixNano});
  await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

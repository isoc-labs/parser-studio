import {createHash} from 'node:crypto';
import {test,expect,type Page} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const cef='CEF:0|Example|Audit Monitor|1|100|연결 \\| 검토';
const wrapped='<134>1 2026-12-06T16:20:00Z example monitor 42 - - ';
const truncated=[cef,wrapped+cef];
const complete=[
  cef+'|3|src=192.0.2.30 act=allow',
  wrapped+cef+'|5|src=192.0.2.31 act=deny',
];

async function analyze(page:Page,lines:string[]){
  const raw=lines.join('\n');
  const bytes=Buffer.from(raw,'utf8');
  const input=page.getByLabel('Auto Parser raw logs');
  await input.fill(raw);
  const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const response=await pending;
  const result:MultiPassBatchPreview=await response.json();
  expect(response.request().postDataJSON().raw).toBe(raw);
  expect(result).toMatchObject({
    sourceSha256:createHash('sha256').update(raw).digest('hex'),
    sourceBytes:bytes.length,eventCount:2,nativeVerified:false,targetVerified:false,
  });
  for(const [index,row] of result.events.entries())
    expect(bytes.subarray(row.startByte,row.endByte).toString('utf8')).toBe(lines[index]);
  await expect(input).toHaveValue(raw);
  return result.events.map(row=>row.preview);
}

test('incomplete CEF headers ask for a complete export rather than a custom parser rule',async({page})=>{
  test.setTimeout(65000);
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  const broken=await analyze(page,truncated);
  expect(broken.map(row=>row.status)).toEqual(['RAW_ONLY','PARTIAL']);
  for(const row of broken){
    expect(row.issues).toContain('STRUCTURED_HEADER_INCOMPLETE');
    expect(row.fields).not.toHaveProperty('cef_extension');
  }
  const inspector=page.getByLabel('Parse problem inspector');
  for(const index of [0,1]){
    await inspector.getByLabel('Problem event').selectOption({index});
    await expect(inspector).toContainText('The CEF header is incomplete');
    await expect(inspector).toContainText('Export a complete CEF sample');
    await expect(inspector.getByRole('button',{name:'Fix with ChatGPT'})).toHaveCount(0);
    await expect(inspector).not.toContainText('Create a rule');
  }
  const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
  await expect(review).toBeDisabled();
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
  const reexport=await analyze(page,complete);
  expect(reexport.map(row=>row.status)).toEqual(['SOURCE_PARSED','SOURCE_PARSED']);
  expect(reexport[0]!.fields).toMatchObject({cef_header:{name:'연결 | 검토'},
    cef_extension:{src:'192.0.2.30'}});
  expect(reexport[1]!.fields).toMatchObject({body:{cef_header:{name:'연결 | 검토'},
    cef_extension:{src:'192.0.2.31'}}});
  await expect(page.getByLabel('Beginner analysis summary')).toContainText('2 of 2 log events structurally parsed');
});

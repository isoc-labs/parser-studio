import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

const notes=['인증 🌐','차단 🔒'];
const wrap=(row:number,note:string)=>'<165>1 2026-11-26T09:11:0'+row+
  'Z gw-'+row+' security 12 E'+row+' - LEEF:2.0|Example|Policy|1|'+(100+row)+
  '|^|src=192.0.2.'+(60+row)+(row===1?'^dst=198.51.100.24':'')+'^action=allow^note='+note;

const explicitTabTitle='wrapped LEEF with a declared TAB ignores caret-shaped destination text inside a note';
for(const mode of ['caret','tab'] as const){
const title=mode==='caret'?'wrapped multilingual LEEF keeps source spans and identifies a missing output':explicitTabTitle;
test(title,async({page})=>{
  test.setTimeout(90000);
  const eventNotes=mode==='caret'?notes:[notes[0]!,notes[1]!+' ^dst=203.0.113.200'];
  const lines=eventNotes.map((note,i)=>{
    const template=wrap(i+1,'');
    if(mode==='caret')return template+note;
    const [prefix,extension]=template.split('|^|');
    return prefix+'|0x09|'+extension!.replaceAll('^','\t')+note;
  });
  const raw=lines.join('\r\n\r\n')+'\r\n';
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser file upload').setInputFiles({
    name:'wrapped-leef.log',mimeType:'text/plain',buffer:Buffer.from(raw,'utf8'),
  });
  await expect(page.getByText('wrapped-leef.log · Maximum 64 KiB / 500 events')).toBeVisible();
  const response=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const analyzed=await response;
  expect(analyzed.request().postDataJSON().raw).toBe(raw);
  const receipt:MultiPassBatchPreview=await analyzed.json();
  expect(receipt.sourceBytes).toBe(Buffer.byteLength(raw,'utf8'));
  expect(receipt.eventCount).toBe(2);
  const data=Buffer.from(raw,'utf8');
  for(const [i,event] of receipt.events.entries()){
    expect(data.subarray(event.startByte,event.endByte).toString()).toBe(lines[i]);
    expect(event.preview.status).toBe('SOURCE_PARSED');
    const written=event.preview.spans.find(s=>s.path==='note'||s.path.endsWith('.note'));
    expect(written).toBeDefined();
    expect(data.subarray(event.startByte+written!.startByte,event.startByte+written!.endByte).toString()).toBe(eventNotes[i]);
  }
  const review=page.getByRole('button',{name:'Review Fields',exact:true});
  await expect(review).toBeEnabled({timeout:25000});
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const check=map.getByLabel('Sample output check');
  await expect(check).toContainText('Parsing complete: 2 / 2 events');
  await check.getByText('Choose required fields',{exact:true}).click();
  await check.getByLabel('Required Stellar field').fill('dstip');
  await check.getByRole('button',{name:'Add required field',exact:true}).click();
  await expect(check).toContainText('dstip · 1 / 2 events');
  await check.getByRole('button',{name:'Review dstip in event 2',exact:true}).click();
  const missing=check.getByLabel('Missing output example');
  await expect(missing).toContainText('dstip · event 2');
  await expect(missing).toContainText('Sample line 3');
  await missing.getByText('Compare original and output',{exact:true}).click();
  await expect(missing.locator('pre').first()).toHaveText(lines[1]!);
  const next=map.getByRole('button',{name:'Create Parser',exact:true});
  await expect(next).toBeDisabled();
  await check.getByRole('button',{name:'Remove required dstip',exact:true}).click();
  await next.click();
  await page.getByRole('button',{name:'Create Parser Files',exact:true}).click();
  await expect(page.getByLabel('Generated parser files')).toContainText('Parser files created successfully');
});
}

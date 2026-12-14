import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

test('Sysmon command line preserves quotes and never borrows the parent command',async({page})=>{
 test.setTimeout(65000);
 const commandLines=[
   '"C:\\Program Files\\Example\\Example.exe"  "--label=한국 🌐; a=b"',
   '"C:\\Program Files\\Example\\Example.exe" "--folder=C:\\Example Files\\Archive"',
   undefined,
 ];
 const rows=commandLines.map((CommandLine,index)=>({
   System:{EventID:1,Channel:'Microsoft-Windows-Sysmon/Operational'},
   EventData:{
     Image:'C:\\Program Files\\Example\\Example.exe',
     CommandLine,
     ParentCommandLine:'"C:\\Program Files\\Example\\Launcher.exe" --open',
     RuleName:'synthetic-'+(index+1),
   },
 }));
 const lines=rows.map(x=>JSON.stringify(x));
 const source=lines.join('\n');
 const bytes=Buffer.from(source);
 await page.goto('/');
 await enterSyntheticParserIdentity(page);
 await page.getByLabel('Auto Parser raw logs').fill(source);
 const waiting=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const trace=await waiting;
 const preview:MultiPassBatchPreview=await trace.json();
 expect(trace.request().postDataJSON().raw).toBe(source);
 expect(preview.sourceSha256).toBe(createHash('sha256').update(bytes).digest('hex'));
 expect(preview.events.map(item=>item.preview.status)).toEqual(['SOURCE_PARSED','SOURCE_PARSED','SOURCE_PARSED']);
 for(const [i,event] of preview.events.entries()){
   const record=bytes.subarray(event.startByte,event.endByte);
   expect(record.toString()).toBe(lines[i]);
   const span=event.preview.spans.find(value=>value.path==='EventData.CommandLine');
   const rawValue=span?record.subarray(span.startByte,span.endByte).toString():undefined;
   expect(rawValue).toBe(commandLines[i]===undefined?undefined:JSON.stringify(commandLines[i]));
 }
 await page.getByRole('button',{name:'Review Fields',exact:true}).click();
 await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
 const map=page.getByLabel('Map Fields stage');
 const verdict=map.getByLabel('Sample output check');
 await expect(verdict).toContainText('Parsing complete: 3 / 3 events');
 await verdict.getByText('Choose required fields',{exact:true}).click();
 await verdict.getByLabel('Required Stellar field').fill('process.command_line');
 await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
 await expect(verdict).toContainText('process.command_line · 0 / 3 events');
 const row=map.getByLabel('Field mapping editor').locator('article[data-source-path="EventData.CommandLine"]');
 if(await row.count()===0){
   const sourceFields=map.getByLabel('Source fields');
   await sourceFields.getByLabel('Search source fields').fill('EventData.CommandLine');
   await sourceFields.getByRole('button',{name:'CommandLine',exact:true}).click();
   await sourceFields.getByRole('button',{name:'Keep as vendor field'}).click();
 }
 const vendor=map.locator('details.normalization-vendor-list');
 if(await vendor.count()&&!await row.isVisible())await vendor.locator('summary').click();
 await row.locator('input[aria-label^="Stellar field"]').fill('process.command_line');
 await expect(verdict).toContainText('process.command_line · 2 / 3 events');
 const output=map.locator('.normalization-full-preview pre').nth(2);
 for(const [i,value] of commandLines.entries()){
   await map.getByLabel('Normalization review event').selectOption({index:i});
   await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').process?.command_line).toBe(value);
 }
 await verdict.getByRole('button',{name:'Review process.command_line in event 3',exact:true}).click();
 const example=verdict.getByLabel('Missing output example');
 await example.getByText('Compare original and output',{exact:true}).click();
 await expect(example.locator('pre').first()).toHaveText(lines[2]!);
 expect(JSON.parse((await example.locator('pre').last().textContent())??'{}').process?.command_line).toBeUndefined();
 await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
});

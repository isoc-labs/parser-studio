import {test,expect,type Page} from '@playwright/test';
import {createHash} from 'node:crypto';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

const original='allow,2026-12-03T01:05:07+09:00\ndeny,2026-12-03T01:05:07-05:00';
const incompatible='allow,2026-12-04T05:11:21+02:00\ndeny,2026-12-04T05:11:22';
const independent='allow,2026-12-04T05:11:21+02:00\ndeny,2026-12-04T05:11:22Z';
const later='allow,2026-12-05T01:06:51-01:00\ndeny,2026-12-05T02:08:29+03:00';
const reply=JSON.stringify({
 contract:'parser-studio.recipe.v0.2',schemaRevision:'0.2',compilerMode:'REVIEW_ONLY',
 projectId:'draft-demo_firewall',sourceFormat:'csv',bodyFormat:'csv',
 sample:{sha256:createHash('sha256').update(original).digest('hex'),events:2},
 stages:[
  {op:'split_event',boundary:'single-line'},
  {op:'parse_csv',columns:['action','clock'],delimiter:','},
  {op:'map_field',source:'action',target:'custom.action',data_type:'string',group:'top_fields'},
  {op:'map_field',source:'clock',target:'timestamp',data_type:'date',group:'top_fields'},
  {op:'cast_type',target:'timestamp',data_type:'date',timezone:'UTC'},
  {op:'classify',defaultIndex:'syslog',rules:[]},
  {op:'fallback_unparsed',mode:'retain_unparsed'},
 ],nativeVerified:false,targetVerified:false,
});

async function prepare(page:Page){
 await page.goto('/?workspace=chatgpt');
 await enterSyntheticParserIdentity(page);
 await page.getByLabel('ChatGPT local sample logs').fill(original);
 await page.getByRole('button',{name:'Prepare ChatGPT Prompt'}).click();
}
async function propose(page:Page){
 await page.getByLabel('ChatGPT result JSON').fill(reply);
 await page.getByRole('button',{name:'Check ChatGPT Result'}).click();
 await expect(page.getByLabel('ChatGPT result ready for testing')).toBeVisible();
}
async function testHoldout(page:Page,raw:string){
 await page.getByLabel('Additional ChatGPT test logs').fill(raw);
 await page.getByLabel('Confirm test examples are different').check();
 await page.getByRole('button',{name:'Test Proposed Fix',exact:true}).click();
 const result=page.getByLabel('ChatGPT fix test result');
 await expect(result).toContainText('Additional logs tested: YES');
 return result;
}
async function requireTime(page:Page){
 const check=page.getByLabel('Original sample output check');
 await check.getByText('Choose required fields',{exact:true}).click();
 await check.getByLabel('Required Stellar field').fill('timestamp');
 await check.getByRole('button',{name:'Add required field',exact:true}).click();
 await expect(check).toContainText('timestamp · 2 / 2 events');
}
test('Assisted timestamp output reports a zone-less holdout separately and never recommends support for a type error',async({page})=>{
 test.setTimeout(110000);
 await prepare(page);
 const apply=page.getByRole('button',{name:'Apply Fix & Create Parser Files',exact:true});
 for(const attempt of [1,2,3]){
   await propose(page);
   const result=await testHoldout(page,incompatible);
   await expect(result).toContainText('Original logs still pass: YES');
   await expect(result).toContainText('Overall test: FAILED');
   if(attempt===1)await requireTime(page);
   const additionally=page.getByLabel('Additional sample output check');
   await expect(additionally).toContainText('timestamp · 1 / 2 events');
   if(attempt===1){
     const reviewMissing=additionally.getByRole('button',{name:'Review timestamp in event 2',exact:true});
     await expect(reviewMissing).toBeVisible();
     await reviewMissing.click();
     const evidence=additionally.getByLabel('Missing output example');
     await evidence.getByText('Compare original and output',{exact:true}).click();
     await expect(evidence.locator('pre').first()).toHaveText(incompatible.split('\n')[1]!);
     await expect(evidence.locator('pre').last()).not.toContainText('"timestamp"');
     await expect(additionally.getByText('Choose required fields',{exact:true})).toHaveCount(0);
     await expect(page.getByLabel('Original sample output check').getByLabel('Missing output example')).toHaveCount(0);
   }
   await expect(apply).toBeDisabled();
   await expect(page.getByLabel('Approve tested ChatGPT fix')).toHaveCount(0);
   await expect(page.getByRole('link',{name:'Contact Stellar Cyber Support'})).toHaveCount(0);
   if(attempt<3)await page.getByRole('button',{name:'Copy Improved Prompt · Attempt '+(attempt+1)+' of 3'}).click();
 }
 await expect(page.getByText('Three attempts reached. No rules changed.',{exact:true})).toBeVisible();
 await expect(page.getByText('Check the field values or add representative test logs before trying again.',{exact:true})).toBeVisible();
 await expect(page.getByLabel('ChatGPT created parser files')).toHaveCount(0);
});
test('Assisted timestamp approval expires when independent examples are edited',async({page})=>{
 test.setTimeout(85000);
 await page.addInitScript(()=>{
   const control=window as Window&{holdNextPreview?:boolean;releasePreview?:()=>void;heldPreviewSettled?:boolean};
   const RealWorker=window.Worker;
   window.Worker=class extends RealWorker{
     override postMessage(message:unknown){
       if(control.holdNextPreview){
         control.holdNextPreview=false;
         control.releasePreview=()=>{
           this.addEventListener('message',()=>{control.heldPreviewSettled=true;},{once:true});
           super.postMessage(message);
         };
       }else super.postMessage(message);
     }
   };
 });
 await prepare(page);
 await propose(page);
 await page.getByLabel('Additional ChatGPT test logs').fill(independent);
 await page.getByLabel('Confirm test examples are different').check();
 await page.evaluate(()=>{
   (window as Window&{holdNextPreview?:boolean}).holdNextPreview=true;
 });
 await page.getByRole('button',{name:'Test Proposed Fix',exact:true}).click();
 await expect.poll(()=>page.evaluate(()=>typeof (window as Window&{releasePreview?:()=>void}).releasePreview)).toBe('function');
 await expect(page.getByText('Testing the proposed fix…',{exact:true})).toBeVisible({timeout:3500});
 await expect(page.getByRole('button',{name:'Apply Fix & Create Parser Files',exact:true})).toBeDisabled();
 await expect(page.getByRole('button',{name:'Creating parser files…',exact:true})).toHaveCount(0);
 await expect(page.getByLabel('ChatGPT fix test result')).toHaveCount(0);
 const result=page.getByLabel('ChatGPT fix test result');
 const apply=page.getByRole('button',{name:'Apply Fix & Create Parser Files',exact:true});
 await page.getByLabel('Additional ChatGPT test logs').fill(incompatible);
 await expect(page.getByText('Testing the proposed fix…',{exact:true})).toHaveCount(0);
 await expect(page.getByLabel('Confirm test examples are different')).not.toBeChecked();
 await page.evaluate(()=>(window as Window&{releasePreview?:()=>void}).releasePreview?.());
 await expect.poll(()=>page.evaluate(()=>(window as Window&{heldPreviewSettled?:boolean}).heldPreviewSettled)).toBe(true);
 await expect(result).toHaveCount(0);
 await expect(apply).toBeDisabled();
 await testHoldout(page,incompatible);
 await expect(result).toContainText('Overall test: FAILED');
 await expect(page.getByLabel('Approve tested ChatGPT fix')).toHaveCount(0);
 await testHoldout(page,independent);
 await expect(result).toContainText('Overall test: PASS');
 await expect(page.getByText('Testing the proposed fix…',{exact:true})).toHaveCount(0);
 await requireTime(page);
 const extra=page.getByLabel('Additional ChatGPT test logs');
 await page.getByLabel('Approve tested ChatGPT fix').check();
 await expect(apply).toBeEnabled();
 await extra.fill(later);
 await expect(result).toHaveCount(0);
 await expect(page.getByLabel('Confirm test examples are different')).not.toBeChecked();
 await expect(page.getByLabel('Approve tested ChatGPT fix')).toHaveCount(0);
 await expect(apply).toBeDisabled();
 await testHoldout(page,later);
 await expect(result).toContainText('Overall test: PASS');
 await expect(page.getByLabel('Additional sample output check')).toContainText('timestamp · 2 / 2 events');
 await expect(page.getByLabel('Approve tested ChatGPT fix')).not.toBeChecked();
 await page.getByLabel('Approve tested ChatGPT fix').check();
 await apply.click();
 await expect(page.getByLabel('ChatGPT created parser files')).toContainText('target behavior remains NOT VERIFIED');
});
test('Assisted excludes reused logs from independent evidence before allowing fresh examples',async({page})=>{
 test.setTimeout(100000);
 await prepare(page);
 await propose(page);
 await page.getByRole('button',{name:'Test Original Sample Only'}).click();
 const result=page.getByLabel('ChatGPT fix test result');
 await expect(result).toContainText('SAMPLE PASS (NOT GENERALIZED)');
 await expect(result).toContainText('Evidence level: ORIGINAL SAMPLE ONLY');
 await requireTime(page);
 const apply=page.getByRole('button',{name:'Apply Fix & Create Parser Files',exact:true});
 await page.getByLabel('Approve sample-only draft').check();
 await expect(apply).toBeEnabled();
 const [first,second]=original.split('\n');
 const [fresh]=independent.split('\n');
 const cases=[
   [original,'same as the original sample'],
   [[second,first,second].join('\n'),'same as the original sample'],
   [[first,independent].join('\n'),'1 additional example(s) also appear in the original sample'],
   [['   '+first+'  ',independent.replaceAll('\n','\r\n')].join('\r\n'),'1 additional example(s) also appear in the original sample'],
   [[fresh,'   '+fresh+'  ',fresh].join('\r\n'),'Add at least 2 different additional examples; 1 unique example(s) were supplied.'],
 ];
 for(const [logs,reason] of cases){
   await page.getByLabel('Additional ChatGPT test logs').fill(logs);
   await expect(apply).toBeDisabled();
   await page.getByLabel('Confirm test examples are different').check();
   await page.getByRole('button',{name:'Test Proposed Fix',exact:true}).click();
   await expect(result.getByLabel('ChatGPT fix rejection details')).toContainText(reason);
   await expect(result).toContainText('Additional logs tested: NO');
   await expect(result).toContainText('Original logs still pass: YES');
   await expect(result).toContainText('Evidence level: ORIGINAL SAMPLE ONLY');
   await expect(page.getByLabel('Additional sample output check')).toHaveCount(0);
   await expect(page.getByLabel('Approve tested ChatGPT fix')).toHaveCount(0);
   await expect(page.getByRole('link',{name:'Contact Stellar Cyber Support'})).toHaveCount(0);
   await expect(apply).toBeDisabled();
 }
 await testHoldout(page,independent);
 await expect(result).toContainText('Evidence level: INDEPENDENT EXAMPLES');
 await expect(result).toContainText('Overall test: PASS');
 await expect(page.getByLabel('Additional sample output check')).toContainText('timestamp · 2 / 2 events');
 await expect(apply).toBeDisabled();
 await page.getByLabel('Approve tested ChatGPT fix').check();
 await expect(apply).toBeEnabled();
});

test('Assisted required output edits invalidate an in-flight file request without discarding test evidence',async({page})=>{
 test.setTimeout(95000);
 await prepare(page);
 await propose(page);
 const tested=await testHoldout(page,independent);
 await expect(tested).toContainText('Overall test: PASS');
 await requireTime(page);
 const originalCheck=page.getByLabel('Original sample output check');
 const additionalCheck=page.getByLabel('Additional sample output check');
 const approval=page.getByLabel('Approve tested ChatGPT fix');
 const apply=page.getByRole('button',{name:'Apply Fix & Create Parser Files',exact:true});
 const created=page.getByLabel('ChatGPT created parser files');
 const url='**/api/v1/parser-pairs/generate';
 const isGenerate=(method:string,requestUrl:string)=>method==='POST'&&requestUrl.endsWith('/api/v1/parser-pairs/generate');
 let release=()=>{};
 const held=new Promise<void>(resolve=>{release=resolve;});
 const pause=async(route:import('@playwright/test').Route)=>{await held;await route.continue();};
 await page.route(url,pause);

 await approval.check();
 const request=page.waitForRequest(r=>isGenerate(r.method(),r.url()));
 const response=page.waitForResponse(r=>isGenerate(r.request().method(),r.url()));
 try{
   await apply.click();
   await request;
   await expect(page.getByRole('button',{name:'Creating parser files…',exact:true})).toBeDisabled();
   await originalCheck.getByLabel('Required Stellar field').fill('srcip');
   await originalCheck.getByRole('button',{name:'Add required field',exact:true}).click();
   await expect(approval).not.toBeChecked();
   await expect(originalCheck).toContainText('srcip · 0 / 2 events');
   await expect(additionalCheck).toContainText('srcip · 0 / 2 events');
   await expect(originalCheck).toContainText('timestamp · 2 / 2 events');
   await expect(tested).toContainText('Evidence level: INDEPENDENT EXAMPLES');
   await expect(apply).toBeDisabled();
 }finally{
   release();
 }
 const finished=await response;
 expect(finished.ok()).toBe(true);
 await finished.finished();
 await expect(created).toHaveCount(0);
 await expect(apply).toBeDisabled();

 await page.unroute(url,pause);
 await originalCheck.getByRole('button',{name:'Remove required srcip',exact:true}).click();
 await expect(tested).toContainText('Overall test: PASS');
 await expect(approval).not.toBeChecked();
 await expect(apply).toBeDisabled();
 await approval.check();
 const secondRequest=page.waitForRequest(r=>isGenerate(r.method(),r.url()));
 await apply.click();
 await secondRequest;
 await expect(created).toContainText('Stellar Cyber target behavior remains NOT VERIFIED');
});

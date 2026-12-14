import {test,expect,type Page} from '@playwright/test';
import {createHash} from 'node:crypto';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

const source='allow,198.51.100.10\ndeny,203.0.113.4';
const malformedHoldout='allow,not-an-ip\ndeny,still-not-an-ip';
const recipe={
 contract:'parser-studio.recipe.v0.2',schemaRevision:'0.2',compilerMode:'REVIEW_ONLY',
 projectId:'draft-demo_firewall',sourceFormat:'csv',bodyFormat:'csv',
 sample:{sha256:createHash('sha256').update(source).digest('hex'),events:2},
 stages:[
  {op:'split_event',boundary:'single-line'},
  {op:'parse_csv',columns:['action','src_ip'],delimiter:','},
  {op:'map_field',source:'action',target:'custom.action',data_type:'string',group:'top_fields'},
  {op:'map_field',source:'src_ip',target:'custom.source_ip',data_type:'ip',group:'top_fields'},
  {op:'cast_type',target:'custom.source_ip',data_type:'ip'},
  {op:'classify',defaultIndex:'syslog',rules:[]},
  {op:'fallback_unparsed',mode:'retain_unparsed'},
 ],nativeVerified:false,targetVerified:false,
};
async function prepare(page:Page){
 await page.goto('/?workspace=chatgpt');
 await enterSyntheticParserIdentity(page);
 await page.getByLabel('ChatGPT local sample logs').fill(source);
 await page.getByRole('button',{name:'Prepare ChatGPT Prompt'}).click();
}
for(const kind of ['schema','holdout'] as const){
 test('third failed '+kind+' attempt only recommends the appropriate next action',async({page})=>{
  test.setTimeout(140000);
  await prepare(page);
  const help=page.getByRole('link',{name:'Contact Stellar Cyber Support'});
  for(const n of [1,2,3]){
   await page.getByLabel('ChatGPT result JSON').fill(kind==='schema'?'{"contract":"incorrect"}':JSON.stringify(recipe));
   await page.getByRole('button',{name:'Check ChatGPT Result'}).click();
   if(kind==='holdout'){
    await expect(page.getByLabel('ChatGPT result ready for testing')).toBeVisible();
    await page.getByLabel('Additional ChatGPT test logs').fill(malformedHoldout);
    await page.getByLabel('Confirm test examples are different').check();
    await page.getByRole('button',{name:'Test Proposed Fix',exact:true}).click();
    await expect(page.getByLabel('ChatGPT fix test result')).not.toContainText('Overall test: PASS');
   }
   if(n<3){
    await expect(help).toHaveCount(0);
    const retry=page.getByRole('button',{name:'Copy Improved Prompt · Attempt '+(n+1)+' of 3'});
    await expect(retry).toBeEnabled();
    await retry.click();
   }
  }
  await expect(page.getByText('Three attempts reached. No rules changed.',{exact:true})).toBeVisible();
  if(kind==='holdout'){
   await expect(help).toHaveCount(0);
   await expect(page.getByText('Check the field values or add representative test logs before trying again.',{exact:true})).toBeVisible();
  }
  else {
   await expect(help).toHaveCount(0);
   await expect(page.getByText('Review the failed step before trying again.',{exact:true})).toBeVisible();
  }
  await expect(page.getByLabel('ChatGPT created parser files')).toHaveCount(0);
 });
}

import {test,expect} from '@playwright/test';
import {readFileSync} from 'node:fs';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

const root='tests/fixtures/vendor-holdout-20261116';
const examples=[
  ['h_fortigate_webfilter','dstport',2],
  ['h_panos_traffic','srcip',2],
  ['h_imperva_cef','srcip',1],
  ['h_trendmicro_ds_leef','dstport',1],
  ['h_zeek_conn_json','srcip',2],
  ['h_okta_system_log','srcip',1],
  ['h_srx_sd_close_deny','srcip',2],
] as const;

for(const [id,field,total] of examples){
  test('holdout sample output check agrees with fixture oracle · '+id,async({page})=>{
    test.setTimeout(60000);
    const raw=readFileSync(root+'/'+id+'/raw.log','utf8').trimEnd();
    const oracle=JSON.parse(readFileSync(root+'/'+id+'/meta.json','utf8')) as {oracle:{canon:Record<string,unknown>}[]};
    expect(oracle.oracle).toHaveLength(total);
    const expected=oracle.oracle.map(row=>row.canon[field]);
    expect(expected.every(value=>value!==undefined)).toBe(true);
    await page.goto('/');
    await enterSyntheticParserIdentity(page);
    await page.getByLabel('Auto Parser raw logs').fill(raw);
    await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
    const next=page.getByRole('button',{name:'Review Fields',exact:true});
    await expect(next).toBeEnabled({timeout:20000});
    await next.click();
    await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
    const map=page.getByLabel('Map Fields stage');
    const verdict=map.getByLabel('Sample output check');
    await expect(verdict).toContainText('Parsing complete: '+total+' / '+total+' events');
    await verdict.getByText('Choose required fields',{exact:true}).click();
    await verdict.getByLabel('Required Stellar field').fill(field);
    await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
    await expect(verdict).toContainText(field+' · '+total+' / '+total+' events');
    const preview=map.locator('.normalization-full-preview pre').nth(2);
    const select=map.getByLabel('Normalization review event');
    for(const [index,value] of expected.entries()){
      if(index>0)await select.selectOption({index});
      await expect.poll(async()=>JSON.parse((await preview.textContent())??'{}')[field]).toEqual(value);
    }
    await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeEnabled();
  });
}

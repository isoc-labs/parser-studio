import {test,expect,type Page} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

async function mapSample(page:Page,raw:string){
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser raw logs').fill(raw);
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const review=page.getByRole('button',{name:'Review Fields',exact:true});
  await expect(review).toBeEnabled({timeout:20000});
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const result=map.getByLabel('Sample output check');
  await expect(result).toContainText('Parsing complete: 3 / 3 events');
  await result.getByText('Choose required fields',{exact:true}).click();
  await result.getByLabel('Required Stellar field').fill('dstport');
  await result.getByRole('button',{name:'Add required field',exact:true}).click();
  return {map,result};
}

test('an emitted zero port is distinct from an absent output',async({page})=>{
  const source=[0,undefined,65535].map((dstport,i)=>JSON.stringify({
    srcip:'192.0.2.'+(70+i),action:'allow',proto:6,dstport,
  })).join('\n');
  const {map,result}=await mapSample(page,source);
  await expect(result).toContainText('dstport · 2 / 3 events');
  const preview=map.locator('.normalization-full-preview pre').nth(2);
  await expect.poll(async()=>JSON.parse((await preview.textContent())??'{}').dstport).toBe(0);
  await result.getByRole('button',{name:'Review dstport in event 2',exact:true}).click();
  const missing=result.getByLabel('Missing output example');
  await missing.getByText('Compare original and output',{exact:true}).click();
  await expect(missing.locator('pre').first()).toContainText('192.0.2.71');
  await expect(missing.locator('pre').first()).not.toContainText('"dstport"');
  await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
});

test('invalid observed port stays review-only and cannot satisfy a required output',async({page})=>{
  const source=[65536,443,undefined].map((p,i)=>
    'CEF:0|Example|Firewall|1|'+(200+i)+'|Connection|4|src=192.0.2.'+(60+i)+
    ' dst=198.51.100.30 proto=TCP act=allow'+(p===undefined?'':' dpt='+p)).join('\n');
  const {map,result}=await mapSample(page,source);
  const recommended=map.getByLabel('Recommended field matches').filter({hasText:'dpt'});
  await expect(recommended).toContainText('dstport');
  await expect(recommended).toContainText('Check first');
  await expect(result).toContainText('dstport · 0 / 3 events');
  await result.getByRole('button',{name:'Review dstport in event 1',exact:true}).click();
  const missing=result.getByLabel('Missing output example');
  await missing.getByText('Compare original and output',{exact:true}).click();
  await expect(missing.locator('pre').first()).toContainText('dpt=65536');
  await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
});

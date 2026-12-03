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
    await expect(second.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
    await nav.getByRole('button',{name:/Create Parser/}).click();
    await expect(page.getByLabel('Create Parser stage')).toHaveCount(0);
    await expect(files).toHaveCount(0);
  });
}

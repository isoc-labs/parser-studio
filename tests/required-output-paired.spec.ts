import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

const fixtures=[
  {name:'NDJSON endpoint connection',raw:[
    '{"action":"allow","srcip":"192.0.2.41","dstip":"198.51.100.23","hostname":"gateway-a"}',
    '{"action":"allow","srcip":"192.0.2.42","hostname":"gateway-a"}',
  ].join('\n')},
  {name:'CEF firewall policy',raw:[
    'CEF:0|Example|Policy Monitor|3.2|1007|Policy decision|3|src=192.0.2.41 dst=198.51.100.23 act=allow',
    'CEF:0|Example|Policy Monitor|3.2|1007|Policy decision|3|src=192.0.2.42 act=allow',
  ].join('\n')},
  {name:'RFC5424 firewall forwarding',raw:[
    '<165>1 2026-11-13T10:00:01Z edge fw 122 ID122 - srcip=192.0.2.41 dstip=198.51.100.23 action=allow',
    '<165>1 2026-11-13T10:00:02Z edge fw 122 ID122 - srcip=192.0.2.42 action=allow',
  ].join('\n')},
] as const;

for(const f of fixtures){
  test('paired required fields identify the exact missing event · '+f.name,async({page})=>{
    test.setTimeout(70000);
    await page.goto('/');
    await enterSyntheticParserIdentity(page);
    await page.getByLabel('Auto Parser raw logs').fill(f.raw);
    await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
    const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
    await expect(review).toBeEnabled({timeout:25000});
    await review.click();
    await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
    const map=page.getByLabel('Map Fields stage');
    const verdict=map.getByLabel('Sample output check');
    const next=map.getByRole('button',{name:'Create Parser',exact:true});
    await expect(verdict).toContainText('Parsing complete: 2 / 2 events');
    await verdict.getByText('Choose required fields',{exact:true}).click();
    for(const field of ['srcip','dstip']){
      await verdict.getByLabel('Required Stellar field').fill(field);
      await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
    }
    await expect(verdict).toContainText('srcip · 2 / 2 events');
    await expect(verdict).toContainText('dstip · 1 / 2 events');
    await expect(next).toBeDisabled();
    await verdict.getByRole('button',{name:'Review dstip in event 2',exact:true}).click();
    const missing=verdict.getByLabel('Missing output example');
    await expect(missing).toContainText('192.0.2.42');
    await expect(missing).toContainText('Not emitted');
    await verdict.getByRole('button',{name:'Remove required dstip',exact:true}).click();
    await expect(next).toBeEnabled();
    await expect(verdict).toContainText('srcip · 2 / 2 events');
    await next.click();
    await expect(page.getByLabel('Create Parser stage')).toBeVisible();
  });
}

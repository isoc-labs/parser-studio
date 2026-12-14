import {test,expect,type Locator,type Page} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

async function openMapping(page:Page,lines:string[]){
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser raw logs').fill(lines.join('\n'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const review=page.getByRole('button',{name:'Review Fields',exact:true});
  await expect(review).toBeEnabled({timeout:30000});
  await review.click();
  await page.getByRole('button',{name:'Map Fields',exact:true}).last().click();
  return page.getByLabel('Map Fields stage');
}

async function addRequired(verdict:Locator){
  const input=verdict.getByLabel('Required Stellar field');
  if(!await input.isVisible()) await verdict.getByText('Choose required fields',{exact:true}).click();
  await input.fill('dstport');
  await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
}

test('manual port conversion exposes the failed event without borrowing another event type output',async({page})=>{
  test.setTimeout(70000);
  const map=await openMapping(page,[
    '{"src_ip":"192.0.2.10","socket_ref":"443","action":"allow"}',
    'CEF:0|Example|Gateway|1|100|Connection|3|src=192.0.2.40 dpt=8443 act=allow',
    '{"src_ip":"192.0.2.11","socket_ref":"unknown","action":"allow"}',
  ]);
  const choose=page.getByLabel('Mapping event type');
  await choose.selectOption('json');
  const verdict=map.getByLabel('Sample output check');
  await addRequired(verdict);
  await expect(verdict).toContainText('dstport · 0 / 2 events');
  const row=map.getByLabel('Field mapping editor').locator('article[data-source-path$="socket_ref"]');
  if(await row.count()===0){
    await map.getByLabel('Source fields').getByRole('button',{name:'socket_ref',exact:true}).click();
    await map.getByRole('button',{name:'Keep as vendor field'}).click();
  }
  await expect(row).toHaveCount(1);
  await row.locator('input[aria-label^="Stellar field"]').fill('dstport');
  await expect(row.locator('select[aria-label^="Value type"]')).toHaveValue('integer');
  await expect(verdict).toContainText('Selected event type parsed: 2 / 2 events');
  await expect(verdict).toContainText('dstport · 1 / 2 events');
  await verdict.getByRole('button',{name:'Review dstport in event 2',exact:true}).click();
  const example=verdict.getByLabel('Missing output example');
  await expect(example).toContainText('Sample line 3');
  await expect(example).toContainText('review its mapping');
  await example.getByText('Compare original and output',{exact:true}).click();
  await expect(example.locator('pre').first()).toContainText('"socket_ref":"unknown"');
  await expect(example.locator('pre').last()).not.toContainText('"dstport"');
  const next=map.getByRole('button',{name:'Create Parser',exact:true});
  await expect(next).toBeDisabled();
  await choose.selectOption('cef');
  await addRequired(verdict);
  await expect(verdict).toContainText('dstport · 1 / 1 events');
  await expect(map.getByRole('status').filter({hasText:'A required output field is missing in another event type.'})).toBeVisible();
  await expect(next).toBeDisabled();
});

test('switching event type never opens a missing-output example the user did not select',async({page})=>{
  test.setTimeout(70000);
  const map=await openMapping(page,[
    '{"src_ip":"192.0.2.30","activity":"sign-in"}',
    'CEF:0|Example|Gateway|1|200|Connection|3|src=192.0.2.90 act=allow',
  ]);
  const choose=page.getByLabel('Mapping event type');
  const verdict=map.getByLabel('Sample output check');
  await choose.selectOption('json');
  await addRequired(verdict);
  await choose.selectOption('cef');
  await addRequired(verdict);
  await choose.selectOption('json');
  await verdict.getByRole('button',{name:'Review dstport in event 1',exact:true}).click();
  const example=verdict.getByLabel('Missing output example');
  await expect(example).toBeVisible();
  await choose.selectOption('cef');
  await expect(verdict).toContainText('dstport · 0 / 1 events');
  await expect(example).toHaveCount(0);
  await verdict.getByRole('button',{name:'Review dstport in event 1',exact:true}).click();
  await example.getByText('Compare original and output',{exact:true}).click();
  await expect(example.locator('pre').first()).toContainText('src=192.0.2.90');
  await expect(example).toContainText('Sample line 2');
});

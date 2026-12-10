import {test,expect} from '@playwright/test';

test('distinguish vendor preservation, required-field coverage and complete output',async({page})=>{
  test.setTimeout(150000);
  for(const [records,goal,expected,enabled] of [
    [[{username:'alice',policyid:7},{username:'bob',policyid:8}],'username','0 / 2 events',false],
    [[{srcip:'192.0.2.10',policyid:7},{policyid:8}],'srcip','1 / 2 events',false],
    [[{srcip:'192.0.2.10',policyid:7},{srcip:'192.0.2.11',policyid:8}],'srcip','2 / 2 events',true],
  ] as const){
    await page.goto('/');
    await page.getByLabel('Auto Parser raw logs').fill(records.map(r=>JSON.stringify(r)).join('\n'));
    await page.getByLabel('Parser manufacturer').fill('Example Security');
    await page.getByLabel('Parser product',{exact:true}).fill('Output Review');
    await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
    const review=page.getByRole('button',{name:'Review Fields',exact:true});
    await expect(review).toBeEnabled({timeout:20000});await review.click();
    await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields'}).click();
    const map=page.getByLabel('Map Fields stage');
    const next=map.getByRole('button',{name:'Create Parser',exact:true});
    const verdict=map.getByLabel('Sample output check');
    await expect(verdict).toContainText('No required fields selected');
    if(goal==='username')await expect(verdict).toContainText('No Stellar standard fields matched');
    await expect(next).toBeEnabled();
    await verdict.getByText('Choose required fields',{exact:true}).click();
    await verdict.getByLabel('Required Stellar field').fill(goal);
    await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
    await expect(verdict).toContainText(expected);
    if(!enabled){
      await expect(next).toBeDisabled();
      await verdict.getByRole('button',{name:'Review '+goal+' in event '+(goal==='username'?1:2),exact:true}).click();
      await expect(verdict.getByLabel('Missing output example')).toContainText('Not emitted');
      await verdict.getByRole('button',{name:'Remove required '+goal,exact:true}).click();
      await expect(next).toBeEnabled();
    }else{
      await expect(next).toBeEnabled();
      await next.click();
      const nav=page.getByRole('navigation',{name:'Auto Parser steps'});
      await nav.getByRole('button',{name:/Map Fields/}).click();
      await expect(verdict).toContainText('srcip · 2 / 2 events');
      await verdict.getByText('Choose required fields',{exact:true}).click();
      await verdict.getByLabel('Required Stellar field').fill('username');
      await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
      await nav.getByRole('button',{name:/Create Parser/}).click();
      await expect(page.getByText('Review missing required output fields before creating files.',{exact:true})).toBeVisible();
      await expect(page.getByLabel('Create Parser stage')).toHaveCount(0);
    }
  }
});

test('a vendor namespace matching a Stellar namespace does not satisfy a required output',async({page})=>{
  test.setTimeout(65000);
  const hashes=['a'.repeat(64),'b'.repeat(64)];
  const lines=hashes.map((sha256,i)=>JSON.stringify({hash:{sha256},marker:'합성 파일 '+(i+1)}));
  await page.goto('/');
  await page.getByLabel('Parser manufacturer').fill('file');
  await page.getByLabel('Parser product',{exact:true}).fill('Namespace Boundary');
  await page.getByLabel('Auto Parser raw logs').fill(lines.join('\n'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  await page.getByRole('button',{name:'Review Fields',exact:true}).click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields'}).click();
  const map=page.getByLabel('Map Fields stage');
  const verdict=map.getByLabel('Sample output check');
  await expect(verdict).toContainText('Parsing complete: 2 / 2 events');
  await expect(verdict).toContainText('No Stellar standard fields matched');
  const row=map.getByLabel('Field mapping editor').locator('article[data-source-path="hash.sha256"]');
  await row.locator('input[aria-label^="Stellar field"]').fill('hash.sha256');
  await expect(row).toContainText('Destination: hash.sha256 (manufacturer namespace in generated output)');
  const rawOutput=map.locator('.normalization-full-preview pre').nth(2);
  await expect.poll(async()=>JSON.parse((await rawOutput.textContent())??'{}').file?.hash?.sha256).toBe(hashes[0]);
  await verdict.getByText('Choose required fields',{exact:true}).click();
  await verdict.getByLabel('Required Stellar field').fill('file.hash.sha256');
  await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
  await expect(verdict).toContainText('file.hash.sha256 · 0 / 2 events',{timeout:4000});
  await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
  await verdict.getByRole('button',{name:'Review file.hash.sha256 in event 1',exact:true}).click();
  const evidence=verdict.getByLabel('Missing output example');
  await expect(evidence).toContainText('preserved as a vendor field, not a Stellar standard field');
  await evidence.getByText('Compare original and output',{exact:true}).click();
  await expect(evidence.locator('pre').first()).toHaveText(lines[0]!);
  expect(JSON.parse((await evidence.locator('pre').last().textContent())??'{}').file?.hash?.sha256).toBe(hashes[0]);

  // Removing the explicit match preserves this source path as an unmapped
  // vendor value. It still cannot fulfill the required Stellar field.
  await row.getByRole('button',{name:/Remove normalization/}).click();
  await expect(row).toHaveCount(0);
  await expect.poll(async()=>JSON.parse((await rawOutput.textContent())??'{}').file?.hash?.sha256).toBe(hashes[0]);
  await expect(verdict).toContainText('file.hash.sha256 · 0 / 2 events');
  await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
  await expect(evidence).toContainText('preserved as a vendor field, not a Stellar standard field');
});

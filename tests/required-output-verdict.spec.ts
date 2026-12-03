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

import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

const old=[31,32].map(n=>JSON.stringify({srcip:'192.0.2.'+n,dstip:'198.51.100.40',action:'allow'})).join('\n');
const latest=[71,72,73].map((n,i)=>
  'LEEF:2.0|Example|Firewall|1|'+(101+i)+'|^|src=192.0.2.'+n+
  (i===1?'':'^dst=198.51.100.52')+'^action=allow').join('\n');

test('late source analysis cannot replace the newer sample verdict',async({page})=>{
  test.setTimeout(80000);
  let release:()=>void=()=>{};
  let ready:()=>void=()=>{};
  let finished:()=>void=()=>{};
  const readyOld=new Promise<void>(resolve=>{ready=resolve;});
  const unblockOld=new Promise<void>(resolve=>{release=resolve;});
  const finishedOld=new Promise<void>(resolve=>{finished=resolve;});
  const bodies:string[]=[];
  await page.route('**/api/v1/multipass/preview-batch',async route=>{
    const raw:string=route.request().postDataJSON().raw;
    bodies.push(raw);
    if(raw!==old){await route.continue();return;}
    try{
      const delayed=await route.fetch();
      expect(delayed.ok()).toBe(true);
      ready();
      await unblockOld;
      // The client can abort this delivery rather than accept a stale receipt.
      await route.fulfill({response:delayed}).catch(()=>{});
    }finally{finished();}
  });
  try{
    await page.goto('/');
    await enterSyntheticParserIdentity(page);
    const raw=page.getByLabel('Auto Parser raw logs');
    const analyze=page.getByRole('button',{name:'Analyze Logs',exact:true});
    await raw.fill(old);
    await analyze.click();
    await readyOld;
    await expect(page.getByLabel('Beginner analysis summary')).toHaveCount(0);
    await raw.fill(latest);
    await expect(analyze).toBeEnabled();
    await analyze.click();
    const current=page.getByLabel('Beginner analysis summary');
    await expect(current).toContainText('3 of 3 log events structurally parsed',{timeout:25000});
    release();
    await finishedOld;
    expect(bodies).toEqual([old,latest]);
    await expect(current).toContainText('3 of 3 log events structurally parsed');
    const review=page.getByRole('button',{name:'Review Fields',exact:true});
    await expect(review).toBeEnabled();
    await review.click();
    await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
    const map=page.getByLabel('Map Fields stage');
    const check=map.getByLabel('Sample output check');
    await check.getByText('Choose required fields',{exact:true}).click();
    await check.getByLabel('Required Stellar field').fill('dstip');
    await check.getByRole('button',{name:'Add required field',exact:true}).click();
    await expect(check).toContainText('dstip · 2 / 3 events');
    await check.getByRole('button',{name:'Review dstip in event 2',exact:true}).click();
    await expect(check.getByLabel('Missing output example')).toContainText('192.0.2.72');
    await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
    await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
  }finally{release();}
});

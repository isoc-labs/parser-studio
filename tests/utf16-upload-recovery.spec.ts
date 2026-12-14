import {createHash} from 'node:crypto';
import {expect,test} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

test('UTF-16 uploads preserve the current sample until a UTF-8 file is chosen',async({page})=>{
  test.setTimeout(65000);
  const existing='{"srcip":"192.0.2.33","dstip":"198.51.100.33","message":"기존"}';
  const rows=[
    {srcip:'192.0.2.41',dstip:'198.51.100.51',message:'연결됨 🧪'},
    {srcip:'192.0.2.42',message:'미완료'},
  ];
  const raw=rows.map(row=>JSON.stringify(row)).join('\n')+'\n';
  const utf16=Buffer.from('\uFEFF'+raw,'utf16le');
  const wire=Buffer.from(raw,'utf8');
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  const posts:string[]=[];
  page.on('request',req=>{
    if(req.method()==='POST'&&req.url().includes('/api/v1/multipass/preview'))
      posts.push(req.postDataJSON().raw);
  });
  const file=page.getByLabel('Auto Parser file upload');
  const sample=page.getByLabel('Auto Parser raw logs');
  const select=(name:string,buffer:Buffer)=>file.setInputFiles({name,mimeType:'text/plain',buffer});
  await select('previous.json',Buffer.from(existing,'utf8'));
  await expect(page.getByText('previous.json · Maximum 64 KiB / 500 events',{exact:true})).toBeVisible();
  const alert=page.getByRole('alert').filter({hasText:'Only bounded, valid UTF-8 text files can be opened locally.'});
  for(const [name,bytes] of [['utf16le.json',utf16],['utf16be.json',Buffer.from(utf16).swap16()]] as const){
    await select(name,bytes);
    await expect(alert).toBeVisible();
    await expect(sample).toHaveValue(existing);
    await expect(page.getByText('previous.json · Maximum 64 KiB / 500 events',{exact:true})).toBeVisible();
    expect(posts).toHaveLength(0);
    await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
  }

  await select('known-good-utf8.json',Buffer.from(existing,'utf8'));
  await expect(page.getByText('known-good-utf8.json · Maximum 64 KiB / 500 events',{exact:true})).toBeVisible();
  await expect(alert).toHaveCount(0);
  await select('reexported-utf8.json',wire);
  await expect(page.getByText('reexported-utf8.json · Maximum 64 KiB / 500 events',{exact:true})).toBeVisible();
  await expect(sample).toHaveValue(raw);
  expect(posts).toHaveLength(0);
  const waiting=page.waitForResponse(res=>res.ok()&&res.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const response=await waiting;
  expect(posts).toEqual([raw]);
  const result=await response.json();
  expect(result).toMatchObject({eventCount:2,sourceBytes:wire.length,
    sourceSha256:createHash('sha256').update(wire).digest('hex')});
  expect(result.events.map((e:{preview:{fields:object}})=>e.preview.fields)).toEqual(rows);
  const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
  await expect(review).toBeEnabled();
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
  const map=page.getByLabel('Map Fields stage');
  const verdict=map.getByLabel('Sample output check');
  await expect(verdict).toContainText('Parsing complete: 2 / 2 events');
  await verdict.getByText('Choose required fields',{exact:true}).click();
  await verdict.getByLabel('Required Stellar field').fill('dstip');
  await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
  await expect(verdict).toContainText('dstip · 1 / 2 events');
  await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
});

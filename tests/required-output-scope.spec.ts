import {test,expect,type Page} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

async function openMapping(page:Page){
  const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
  await expect(review).toBeEnabled({timeout:30000});await review.click();
  await page.getByRole('button',{name:'Map Fields',exact:true}).last().click();
}
async function analyze(page:Page,raw:string){
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser raw logs').fill(raw);
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
}
async function requireField(page:Page,field:string){
  const verdict=page.getByLabel('Sample output check',{exact:true});
  await verdict.getByText('Choose required fields',{exact:true}).click();
  await verdict.getByLabel('Required Stellar field').fill(field);
  await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
  return verdict;
}

test('mixed KV JSON CEF goal stays scoped across type switches',async({page})=>{
  test.setTimeout(120000);
  const absent='{"ts":"2026-11-25T09:10:09Z","sensor":"brisa-4","src_ip":"192.0.2.87","dst_ip":"203.0.113.41","bytes":1762}';
  await analyze(page,[
    '<134>Nov 25 09:10:01 gw-a fwd: srcip=10.44.7.21 dstip=198.51.100.77 srcport=51522 dstport=8443 action=permit',
    '{"ts":"2026-11-25T09:10:04Z","sensor":"brisa-3","src_ip":"10.9.8.7","dst_ip":"203.0.113.40","destination_socket":8443,"bytes":1820}',
    'CEF:0|Tavora|Sentinel|4.2|1007|Policy hit|6|src=10.3.3.3 dst=203.0.113.9 spt=40112 dpt=22 act=blocked',
    absent,
  ].join('\n'));
  await openMapping(page);
  const chooser=page.getByLabel('Mapping event type');
  await expect(chooser.locator('option')).toHaveCount(3);
  const types=await chooser.locator('option').evaluateAll(nodes=>nodes.map(node=>(node as HTMLOptionElement).value));
  const json=types.find(type=>type.toLowerCase().includes('json'));
  expect(json,types.join(',')).toBeDefined();
  await chooser.selectOption(json!);
  const verdict=await requireField(page,'dstport');
  await expect(verdict).toContainText('Selected event type parsed: 2 / 2 events');
  await expect(verdict).toContainText('dstport · 0 / 2 events');
  const mapping=page.getByLabel('Field mapping editor');
  const socket=mapping.locator('article[data-source-path$="destination_socket"]');
  if(await socket.count()===0){
    await page.getByLabel('Source fields').getByRole('button',{name:'destination_socket',exact:true}).click();
    await page.getByRole('button',{name:'Keep as vendor field'}).click();
  }
  await expect(socket).toHaveCount(1);
  await socket.locator('input[aria-label^="Stellar field"]').fill('dstport');
  await expect(socket.locator('select[aria-label^="Value type"]')).toHaveValue('integer');
  await expect(verdict).toContainText('dstport · 1 / 2 events');
  await verdict.getByRole('button',{name:'Review dstport in event 2',exact:true}).click();
  const evidence=verdict.getByLabel('Missing output example');
  await expect(evidence).toContainText('Sample line 4');
  await evidence.getByText('Compare original and output',{exact:true}).click();
  await expect(evidence.locator('pre').first()).toHaveText(absent);
  await expect.poll(async()=>{
    const parsed=JSON.parse((await evidence.locator('pre').last().textContent())??'{}');
    return {srcip:parsed.srcip,dstport:parsed.dstport};
  }).toEqual({srcip:'192.0.2.87',dstport:undefined});
  const next=page.getByLabel('Map Fields stage').getByRole('button',{name:'Create Parser',exact:true});
  await expect(next).toBeDisabled();
  await chooser.selectOption('rfc3164_kv');
  await expect(verdict).toContainText('No required fields selected');
  await expect(page.getByText('A required output field is missing in another event type.',{exact:false})).toBeVisible();
  await expect(next).toBeDisabled();
  await chooser.selectOption('cef');
  await requireField(page,'dstport');
  await expect(verdict).toContainText('dstport · 1 / 1 events');
  await expect(verdict.getByLabel('Missing output example')).toHaveCount(0);
  await expect(next).toBeDisabled();
  await chooser.selectOption(json!);
  await verdict.getByText('Choose required fields',{exact:true}).click();
  await verdict.getByRole('button',{name:'Remove required dstport',exact:true}).click();
  await expect(next).toBeEnabled();
  await chooser.selectOption('cef');
  await expect(verdict).toContainText('dstport · 1 / 1 events');
  await expect(next).toBeEnabled();
});

test('readable RFC5424 subset keeps the original coverage and the recovery action',async({page})=>{
  test.setTimeout(120000);
  const line=(version:number,n:number)=>'<165>'+version+' 2026-11-13T10:00:0'+n+'Z edge fw 122 ID122 - srcip=10.1.1.'+n+' dstip=203.0.113.9 srcport=1001 dstport=443 action=allow';
  const good=line(1,1).replace(' dstport=443','');
  const original=[line(2,2),'','',good,line(12,3)].join('\n');
  await analyze(page,original);
  const offer=page.getByLabel('Readable events',{exact:true});
  await expect(offer).toContainText('1 of 3 events were read completely');
  await offer.getByRole('button',{name:'Continue with readable events'}).click();
  await openMapping(page);
  const banner=page.getByLabel('Events not covered by this parser');
  await expect(banner).toContainText('This parser covers 1 of your 3 events');
  await expect(banner).toContainText('use ChatGPT Assisted Parser');
  const verdict=await requireField(page,'srcip');
  await expect(verdict).toContainText('srcip · 1 / 1 events');
  await expect(verdict).toContainText('Selected sample parsed: 1 / 1 events');
  await expect(verdict).toContainText('2 original events excluded.');
  await expect(verdict).not.toContainText('Parsing complete');
  await verdict.getByLabel('Required Stellar field').fill('dstport');
  await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
  await expect(verdict).toContainText('dstport · 0 / 1 events');
  await verdict.getByRole('button',{name:'Review dstport in event 1',exact:true}).click();
  const evidence=verdict.getByLabel('Missing output example');
  await evidence.getByText('Compare original and output',{exact:true}).click();
  await expect(evidence.locator('pre').first()).toHaveText(good);
  await expect(evidence).toContainText('Original sample line 4');
  await expect(page.getByLabel('Map Fields stage').getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
  await verdict.getByRole('button',{name:'Remove required dstport',exact:true}).click();
  await page.getByLabel('Map Fields stage').getByRole('button',{name:'Create Parser',exact:true}).click();
  await page.getByRole('button',{name:'Create Parser Files',exact:true}).click();
  const files=page.getByLabel('Generated parser files');
  await expect(files).toContainText('Parser files created successfully');
  await expect(files).toContainText('These draft files were tested on 1 of 3 original events.');
  await expect(files).toContainText('2 original events were excluded and are not covered by this draft.');
  await expect(files).toContainText('Native runtime and Stellar target verification are separate');
  await banner.getByRole('button',{name:'Return to all 3 logs'}).click();
  await expect(page.getByLabel('Auto Parser raw logs')).toHaveValue(original);
  await page.getByRole('navigation',{name:'Auto Parser steps'}).getByRole('button',{name:/Create Parser/}).click();
  await expect(page.getByLabel('Add Logs stage')).toBeVisible();
  await expect(files).toHaveCount(0);
  await expect(page.getByRole('button',{name:'Create Parser Files',exact:true})).toHaveCount(0);

  // New sample has the same readable record but different original coordinates.
  const replacement=[line(4,4),good,'',line(5,5)].join('\n');
  await page.getByLabel('Auto Parser raw logs').fill(replacement);
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  await expect(offer).toContainText('1 of 3 events were read completely');
  await offer.getByRole('button',{name:'Continue with readable events'}).click();
  await openMapping(page);
  const replacementCheck=await requireField(page,'dstport');
  await expect(replacementCheck).toContainText('dstport · 0 / 1 events');
  await replacementCheck.getByRole('button',{name:'Review dstport in event 1',exact:true}).click();
  const replacementEvidence=replacementCheck.getByLabel('Missing output example');
  await expect(replacementEvidence).toContainText('Original sample line 2');
  await expect(replacementEvidence).not.toContainText('Original sample line 4');
  await replacementEvidence.getByText('Compare original and output',{exact:true}).click();
  await expect(replacementEvidence.locator('pre').first()).toHaveText(good);
  await expect(page.getByLabel('Map Fields stage').getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
  await expect(files).toHaveCount(0);
});

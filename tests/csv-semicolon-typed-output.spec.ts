import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

const lines=[
  '192.0.2.41;443;"정상; ""검토 완료"""',
  '192.0.2.42;4,43;"쉼표 표기; 숫자 추정 금지"',
  '192.0.2.43;;"빈 항목; 별도 확인"',
];
const raw=lines.join('\n');

test('reviewed semicolon CSV preserves quoted punctuation and never guesses a locale-specific port',async({page})=>{
  test.setTimeout(80000);
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  const source=page.getByLabel('Auto Parser raw logs');
  await source.fill(raw);
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const csv=page.getByLabel('Review CSV column names');
  await csv.getByLabel('Reviewed CSV data separator').selectOption(';');
  await expect(csv).toContainText('3 consistent columns detected');
  const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
  await expect(review).toBeDisabled();
  await csv.getByLabel('Reviewed CSV column names').fill('src_ip,destination_socket,note');
  await csv.getByRole('button',{name:'I Confirm These CSV Column Names'}).click();
  await expect(source).toHaveValue(raw);
  await expect(review).toBeEnabled({timeout:20000});
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();

  const map=page.getByLabel('Map Fields stage');
  const field=map.getByLabel('Field mapping editor').locator('article[data-source-path$="destination_socket"]');
  if(!await field.count()){
    await map.getByLabel('Source fields').getByRole('button',{name:'destination_socket',exact:true}).click();
    await map.getByRole('button',{name:'Keep as vendor field'}).click();
  }
  const vendor=map.locator('details.normalization-vendor-list');
  if(await vendor.count()&&!await field.isVisible())await vendor.locator('summary').click();
  await field.locator('input[aria-label^="Stellar field"]').fill('dstport');
  await expect(field.locator('select[aria-label^="Value type"]')).toHaveValue('integer');

  const check=map.getByLabel('Sample output check');
  await expect(check).toContainText('Parsing complete: 3 / 3 events');
  await check.getByText('Choose required fields',{exact:true}).click();
  await check.getByLabel('Required Stellar field').fill('dstport');
  await check.getByRole('button',{name:'Add required field',exact:true}).click();
  await expect(check).toContainText('dstport · 1 / 3 events');
  const output=map.locator('.normalization-full-preview pre').nth(2);
  const input=map.locator('.normalization-full-preview pre').nth(1);
  const notes=['정상; "검토 완료"','쉼표 표기; 숫자 추정 금지','빈 항목; 별도 확인'];
  for(const [index,port] of [443,undefined,undefined].entries()){
    await map.getByLabel('Normalization review event').selectOption({index});
    await expect.poll(async()=>{
      const text=JSON.parse((await input.textContent())??'{}');
      return text.note;
    }).toBe(notes[index]);
    await expect.poll(async()=>JSON.parse((await output.textContent())??'{}').dstport).toBe(port);
  }
  await check.getByRole('button',{name:'Review dstport in event 2',exact:true}).click();
  const evidence=check.getByLabel('Missing output example');
  await evidence.getByText('Compare original and output',{exact:true}).click();
  await expect(evidence.locator('pre').first()).toHaveText(lines[1]!);
  await expect(map.getByRole('button',{name:'Create Parser',exact:true})).toBeDisabled();
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

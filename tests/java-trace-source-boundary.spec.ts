import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

test('Java blank-line framing is withdrawn for a truncated cause and keeps complete events separate',async({page})=>{
 const first=[
   'java.lang.IllegalStateException: 결제 상태 점검 🔒',
   '\tat example.Payment.check(Payment.java:24)',
   'Caused by: java.io.IOException: 저장소 응답 없음',
   '\tat example.Store.read(Store.java:9)',
 ].join('\n');
 const second=[
   'java.lang.RuntimeException: 별도 작업',
   '\tat example.Worker.step(Worker.java:61)',
 ].join('\n');
 const valid=first+'\n\n'+second;
 const incomplete=first.slice(0,first.lastIndexOf('\n'))+'\n\n'+second;

 await page.goto('/');
 await enterSyntheticParserIdentity(page);
 const source=page.getByLabel('Auto Parser raw logs');
 const confirm=page.getByRole('button',{name:'I Confirm TCP Java Events Are Separated by LF LF'});
 await source.fill(valid);
 await expect(confirm).toBeVisible();
 await source.fill(incomplete);
 await expect(confirm).toHaveCount(0);
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 await expect(page.getByLabel('Beginner analysis summary')).toBeVisible();
 await expect(source).toHaveValue(incomplete);
 await expect(confirm).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Review Fields',exact:true})).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);

 await source.fill(valid);
 await expect(confirm).toBeVisible();
 await confirm.click();
 await expect(page.getByLabel('Automatic event accounting')).toContainText('2/2 events analyzed locally');
 await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
 await expect(review).toBeEnabled();
 await review.click();
 const picker=page.getByLabel('Auto Parser review event');
 const inspector=page.getByLabel('Browser-only event inspector');
 await expect(picker.locator('option')).toHaveCount(2);
 const expected=[
   {exception_class:'java.lang.IllegalStateException',frame_count:2,cause_class:'java.io.IOException'},
   {exception_class:'java.lang.RuntimeException',frame_count:1},
 ];
 for(const [index,raw] of [first,second].entries()){
   await picker.selectOption({index});
   await expect.poll(async()=>inspector.locator('pre').first().textContent()).toBe(raw);
   await expect.poll(async()=>JSON.parse((await inspector.locator('pre').nth(1).textContent())??'{}')).toEqual(expected[index]);
 }
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);

 // Changing an already reviewed sample must invalidate its earlier complete verdict.
 await page.getByLabel('Auto Parser steps').getByRole('button',{name:'1 Add Logs',exact:true}).click();
 await source.fill(incomplete);
 const stage=page.getByLabel('Add Logs stage');
 await expect(page.getByLabel('Review Fields stage')).toHaveCount(0);
 await stage.getByRole('button',{name:'Analyze Logs',exact:true}).click();
 await expect(stage.getByRole('button',{name:'Review Fields',exact:true})).toBeDisabled();
 await expect(source).toHaveValue(incomplete);
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

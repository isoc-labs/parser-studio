import {test,expect} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';

const bom=String.fromCharCode(0xfeff);
const fixtures=[
  {name:'NDJSON network',suffix:'json',lines:[
    '{"srcip":"192.0.2.51","dstip":"198.51.100.24","action":"allow","message":"운영 로그"}',
    '{"srcip":"192.0.2.52","dstip":"198.51.100.25","action":"allow","message":"검증 로그"}',
  ]},
  {name:'CEF policy',suffix:'log',lines:[
    'CEF:0|Example|Policy Monitor|3.2|1007|Policy decision|3|src=192.0.2.61 dst=198.51.100.24 act=allow msg=운영',
    'CEF:0|Example|Policy Monitor|3.2|1007|Policy decision|3|src=192.0.2.62 dst=198.51.100.25 act=allow msg=검증',
  ]},
] as const;

for(const f of fixtures){
  for(const mode of ['UTF-8 BOM upload','CRLF paste'] as const){
    test(mode+' preserves sample identity and output · '+f.name,async({page})=>{
      test.setTimeout(60000);
      await page.goto('/');
      await enterSyntheticParserIdentity(page);
      const file=f.lines.join('\r\n')+'\r\n';
      const uploaded=mode==='UTF-8 BOM upload';
      const expected=uploaded?bom+file:file.replace(/\r\n/g,'\n');
      if(uploaded){
        const name='sanitized-upload.'+f.suffix;
        await page.getByLabel('Auto Parser file upload').setInputFiles({
          name,mimeType:'text/plain',buffer:Buffer.from(bom+file,'utf8'),
        });
        await expect(page.getByText(name+' · Maximum 64 KiB / 500 events')).toBeVisible();
      }else await page.getByLabel('Auto Parser raw logs').fill(file);
      const pending=page.waitForResponse(res=>res.request().method()==='POST'&&res.url().endsWith('/api/v1/multipass/preview-batch'));
      await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
      const analyzed=await pending;
      expect(analyzed.ok()).toBe(true);
      expect(analyzed.request().postDataJSON().raw).toBe(expected);
      const account=await analyzed.json();
      expect(account).toMatchObject({sourceBytes:Buffer.byteLength(expected,'utf8'),eventCount:2});
      const markers=account.separators.filter((item:{kind:string})=>item.kind==='UTF8_BOM');
      expect(markers).toEqual(uploaded?[{startByte:0,endByte:3,kind:'UTF8_BOM'}]:[]);
      const review=page.getByRole('button',{name:'Review Fields',exact:true}).last();
      await expect(review).toBeEnabled({timeout:25000});
      await review.click();
      await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields',exact:true}).click();
      const map=page.getByLabel('Map Fields stage');
      const verdict=map.getByLabel('Sample output check');
      await expect(verdict).toContainText('Parsing complete: 2 / 2 events');
      await verdict.getByText('Choose required fields',{exact:true}).click();
      await verdict.getByLabel('Required Stellar field').fill('srcip');
      await verdict.getByRole('button',{name:'Add required field',exact:true}).click();
      await expect(verdict).toContainText('srcip · 2 / 2 events');
      await map.getByRole('button',{name:'Create Parser',exact:true}).click();
      await page.getByRole('button',{name:'Create Parser Files',exact:true}).click();
      await expect(page.getByLabel('Generated parser files')).toContainText(
        'Parser files created successfully',{timeout:20000});
    });
  }
}

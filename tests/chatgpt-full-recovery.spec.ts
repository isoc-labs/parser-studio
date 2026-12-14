import {enterSyntheticParserIdentity} from './support/parserIdentity';
import {test,expect} from './support/downloadSink';
import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';

const source='allow,198.51.100.10\ndeny,203.0.113.4';
const holdout='allow,192.0.2.10\ndeny,192.0.2.11';
const recipe=()=>({
 contract:'parser-studio.recipe.v0.2',schemaRevision:'0.2',compilerMode:'REVIEW_ONLY',
 projectId:'draft-demo_firewall',sourceFormat:'csv',bodyFormat:'csv',
 sample:{sha256:createHash('sha256').update(source).digest('hex'),events:2},
 stages:[
  {op:'split_event',boundary:'single-line'},
  {op:'parse_csv',columns:['action','src_ip'],delimiter:','},
  {op:'map_field',source:'action',target:'custom.action',data_type:'string',group:'top_fields'},
  {op:'map_field',source:'src_ip',target:'custom.source_ip',data_type:'ip',group:'top_fields'},
  {op:'cast_type',target:'custom.source_ip',data_type:'ip'},
  {op:'classify',defaultIndex:'syslog',rules:[]},
  {op:'fallback_unparsed',mode:'retain_unparsed'},
 ],nativeVerified:false,targetVerified:false,
});

test.skip(
  process.env.PARSER_STUDIO_LIVE_BACKEND!=='1' &&
  process.env.PARSER_STUDIO_SCOPED_AUTHORING_E2E!=='1',
  'Requires the explicit exact-pinned or scoped loopback authoring backend.'
);
test('RAW_ONLY ChatGPT recovery reaches verified DRAFT Ruby and CONF through the real backend',async({page})=>{
 await page.goto('/?workspace=chatgpt');
 await enterSyntheticParserIdentity(page);
 await expect(page.getByRole('main',{name:'ChatGPT Assisted Parser'})).toBeVisible();
 await expect(page.getByLabel('Parser listener port')).toHaveValue('6801');
 await page.getByLabel('Parser listener port').fill('6819');
 await page.getByLabel('ChatGPT local sample logs').fill(source);
  const prepare=page.getByRole('button',{name:'Prepare ChatGPT Prompt'});
 await expect(prepare).toBeEnabled();
 await prepare.click();
 const prompt=page.getByLabel('ChatGPT copyable prompt');
 await expect(prompt).toContainText('FULL_RECOVERY');
 await expect(prompt).toContainText('draft-demo_firewall');
 await page.getByLabel('ChatGPT result JSON').fill(JSON.stringify(recipe()));
 await page.getByRole('button',{name:'Check ChatGPT Result'}).click();
 await expect(page.getByLabel('ChatGPT result ready for testing')).toContainText('ChatGPT result accepted for testing');
 await page.getByLabel('Additional ChatGPT test logs').fill(holdout);
 await page.getByLabel('Confirm test examples are different').check();
 await page.getByRole('button',{name:'Test Proposed Fix'}).click();
 await expect(page.getByLabel('ChatGPT fix test result')).toContainText('Overall test: PASS');
 const output=page.getByLabel('Original sample output check');
 await expect(output).toContainText('No required fields selected');
 await output.getByText('Choose required fields',{exact:true}).click();
 await output.getByLabel('Required Stellar field').fill('srcip');
 await output.getByRole('button',{name:'Add required field',exact:true}).click();
 await expect(output).toContainText('0 / 2 events');
 await expect(page.getByLabel('Additional sample output check')).toContainText('srcip · 0 / 2 events');
 const summary=page.getByLabel('ChatGPT fix test result');
 await expect(summary).toContainText('Parsing test: PASS');
 await expect(summary).toContainText('Required mapping incomplete. Review missing fields before creating files.');
 await expect(summary).not.toContainText('Overall test: PASS');
 await page.getByLabel('Approve tested ChatGPT fix').check();
 await expect(page.getByRole('button',{name:'Apply Fix & Create Parser Files'})).toBeDisabled();
 await output.getByRole('button',{name:'Remove required srcip',exact:true}).click();
 await expect(summary).toContainText('Overall test: PASS');
 await page.getByLabel('Approve tested ChatGPT fix').check();
 await page.getByRole('button',{name:'Apply Fix & Create Parser Files'}).click();
 const generated=page.getByLabel('ChatGPT created parser files');
 await expect(generated).toContainText('Parser files created successfully');
 await expect(generated.getByRole('button',{name:'Download customized_demo_firewall.conf'})).toBeVisible();
 await expect(generated.getByRole('button',{name:'Download customized_demo_firewall',exact:true})).toBeVisible();
 const downloadPromise=page.waitForEvent('download');
 await generated.getByRole('button',{name:'Download customized_demo_firewall.conf'}).click();
 const download=await downloadPromise;
 expect(download.suggestedFilename()).toBe('customized_demo_firewall.conf');
 const downloadedConf=await readFile(await download.path(),'utf8');
 expect(downloadedConf).toMatch(/^\s+port 6819$/m);
 // This structural extension belongs to the current same-source authoring
 // compiler. The independent pinned legacy compatibility backend intentionally
 // remains unchanged; do not demand newly introduced rules from an older HEAD.
 if(process.env.PARSER_STUDIO_SCOPED_AUTHORING_E2E==='1')
   expect(downloadedConf).toMatch(/<rule>\s+key stellar_log_index\s+pattern \S+\s+tag syslog\s+invert true\s+<\/rule>/);
 await generated.getByRole('button',{name:'Review Fields in Auto Parser'}).click();
 await expect(page.getByRole('main',{name:'Auto Parser v2'})).toBeVisible();
 await expect(page.getByLabel('Auto Parser raw logs')).toHaveValue(source);
});

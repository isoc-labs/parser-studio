import {test,expect,type Page} from './support/downloadSink';
import {verifyOfficialMappings} from './normalizationAcceptance';

const cap={
  contract:'host-customized-pair.v0.1',projectSchemaRevision:'0.1',
  authoring:{receiverProtocols:['udp','tcp'],extractionFormats:['json','kv','csv','syslog_rfc5424','cef','leef'],
    rfc5424BodyFormats:['raw','json','kv','cef','leef'],rfc5424AdjacentStructuredDataSubset:true,
    rfc5424StructuredDataMaxBytes:1024,leefHexSeparatorSubset:true,
    formatCoverage:'reviewed-bounded-subset',httpReceiver:false,multipleDistinctReceiverPorts:false,
    multiline:false,arbitraryRuby:false},
  import:{exactInternalPairsEditable:true,unknownLegacyRubyEditable:false,structuralInspectionOnly:true},
  verification:{engineVerified:false,targetImportVerified:false,liveListenerVerified:false,proprietaryLoaderVerified:false},
  downloads:{individualGeneratedFiles:true,zipWithManifest:true,requiresDpConnection:false,
    requiresApiKey:false,autoDeploys:false,exactArtifactRevision:true},
  limits:{maxProjectBodyBytes:262144,maxInspectBodyBytes:2097152},
};

const rows=(count:number)=>Array.from({length:count},(_,i)=>JSON.stringify({
  src_ip:'192.0.2.'+(i%250+1),dst_port:i%2?443:80,action:i%3?'allow':'deny',
}));

async function open(page:Page,count:number,finalEvent?:string){
  await page.route('**/api/v1/parser-pairs/capabilities',route=>
    route.fulfill({status:200,contentType:'application/json',body:JSON.stringify(cap)}));
  await page.goto('/');
  const source=rows(count);
  if(finalEvent!==undefined)source[count-1]=finalEvent;
  await page.getByLabel('Auto Parser raw logs').fill(source.join('\n'));
}

test('exact 500-event normalization batch remains reviewable with no truncation',async({page})=>{
  test.setTimeout(100000);
  const last=JSON.stringify({src_ip:'203.0.113.77',action:'deny',note:'마지막 이벤트 · 포트 없음'});
  await open(page,500,last);
  await expect(page.getByLabel('Automatic event accounting'))
    .toContainText('500/500 events analyzed locally',{timeout:20000});
  await expect(page.getByLabel('Auto Parser sample limit')).toHaveCount(0);
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const review=page.getByRole('button',{name:'Review Fields',exact:true});
  await expect(review).toBeEnabled({timeout:20000});
  await review.click();
  await page.getByLabel('Review Fields stage').getByRole('button',{name:'Map Fields'}).click();
  const map=page.getByLabel('Map Fields stage');
  // A sparse source field may be retained without an automatic official suggestion.
  const port=map.getByLabel('Field mapping editor').locator('article[data-source-path$="dst_port"]');
  if(!await port.count()){
    const tree=map.getByLabel('Source fields');
    await tree.getByRole('button',{name:'dst_port',exact:true}).click();
    await tree.getByRole('button',{name:'Keep as vendor field'}).click();
  }
  const vendor=map.locator('details.normalization-vendor-list');
  if(await vendor.count()&&!await port.isVisible())await vendor.locator('summary').click();
  await port.locator('input[aria-label^="Stellar field"]').fill('dstport');
  await expect(port.locator('select[aria-label^="Value type"]')).toHaveValue('integer');
  await verifyOfficialMappings(map,['srcip','dstport','action'],'500-event limit');

  const check=map.getByLabel('Sample output check');
  await expect(check).toContainText('Parsing complete: 500 / 500 events');
  await check.getByText('Choose required fields',{exact:true}).click();
  const required=check.getByLabel('Required Stellar field');
  const add=check.getByRole('button',{name:'Add required field',exact:true});
  for(const name of ['srcip','dstport']){
    await required.fill(name);
    await add.click();
  }
  await expect(check).toContainText('srcip · 500 / 500 events');
  await expect(check).toContainText('dstport · 499 / 500 events');
  await check.getByRole('button',{name:'Review dstport in event 500',exact:true}).click();
  const evidence=check.getByLabel('Missing output example');
  await evidence.getByText('Compare original and output',{exact:true}).click();
  await expect(evidence.locator('pre').first()).toHaveText(last);
  await expect.poll(async()=>{
    const out=JSON.parse((await evidence.locator('pre').last().textContent())??'{}');
    return {srcip:out.srcip,dstport:out.dstport};
  }).toEqual({srcip:'203.0.113.77',dstport:undefined});
  const next=map.getByRole('button',{name:'Create Parser',exact:true});
  await expect(next).toBeDisabled();
  await check.getByRole('button',{name:'Remove required dstport',exact:true}).click();
  await expect(next).toBeEnabled();
});

test('501 events fail closed with an explicit beginner-readable limit explanation',async({page})=>{
  await open(page,501);
  const warning=page.getByLabel('Auto Parser sample limit');
  await expect(warning).toBeVisible();
  await expect(warning).toContainText('Use at most 500 logical events and 64 KiB');
  await expect(warning).toContainText('will not silently drop the extra events');
  await expect(page.getByLabel('Automatic event accounting'))
    .toContainText('0/501 events analyzed locally');
  await expect(page.getByRole('button',{name:'Review Fields',exact:true})).toBeDisabled();
});

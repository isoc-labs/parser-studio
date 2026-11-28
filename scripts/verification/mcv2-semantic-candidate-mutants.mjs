/** Independent source-level fault probes for official Stellar mapping
 * candidates. Every mutant is a real source change; the independent oracle
 * includes positive/negative semantic examples and manual provenance.
 * Synthetic values only. This is a selected policy-gate mutation inventory,
 * not an exhaustive AST mutation score of the complete candidate provider.
 */
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import * as esbuild from 'esbuild';
const path='src/guided/normalizationCandidates.ts';
const source=readFileSync(path,'utf8');
async function load(text){
  const result=await esbuild.build({entryPoints:[path],bundle:true,platform:'node',
    format:'esm',write:false,logLevel:'silent',plugins:[{
      name:'semantic-candidate-mutant',setup(build){
        build.onLoad({filter:/normalizationCandidates\.ts$/},()=>({contents:text,loader:'ts'}));
      },
    }]});
  return import('data:text/javascript;base64,'+
    Buffer.from(result.outputFiles[0].text).toString('base64'));
}
const examples=[
  ['src_ip','srcip',{src_ip:'192.0.2.9'},true],
  ['src_ip','srcip',{src_ip:'invalid-ip'},false],
  ['source-port','srcport',{'source-port':594,proto:1},true],
  ['destination-port','dstport',{'destination-port':10400},true],
  ['source-port','srcport',{'source-port':65536},false],
  ['action','action',{action:'block'},true],
  ['proto','proto',{proto:256},false],
  ['proto','proto',{proto:6},true],
  // The value domain of each listed field: a value of the data type that is outside the domain is not approved.
  ['proto','proto',{proto:-1},false],
  ['protocol','proto_name',{protocol:'tcp'},true],
  ['protocol','proto_name',{protocol:'https'},false],
  ['timestamp','timestamp',{timestamp:'2026-11-27T10:00:00Z'},true],
  ['timestamp','timestamp',{timestamp:'2026-11-27 10:00:00'},false],
  ['dst_ip','dstip',{dst_ip:'fw01.example'},false],
];
const forbidden=[
  ['post_nat.source-port',{post_nat:{'source-port':4411}}],
  ['nat_source.source-port',{nat_source:{'source-port':4411}}],
  ['translated_source.source-port',{translated_source:{'source-port':4411}}],
  ['event_type',{event_type:'alert'}],
  ['duration',{duration:2000}],
  ['action',{action:'admin-login'}],
  ['syslog.severity',{syslog:{severity:4}}],
  // Default deny (owner decision 2026-11-28): a field the shared policy does not list is not proposed from its name.
  ['duration_ms',{duration_ms:2000}],
  ['hostname',{hostname:'sensor1'}],
  ['host',{host:'fw01',msg:'link up'}],
  ['severity',{severity:75}],
  ['policyid',{policyid:7}],
  ['file_size',{file_size:1024}],
  ['icmp_type',{icmp_type:'8','protocol-id':1}],
  // ... and a member of an object of the record is not a field of the record, whatever the object is called.
  ['xlate.srcip',{xlate:{srcip:'203.0.113.5'}}],
  ['file.timestamp',{file:{timestamp:'2020-01-01T00:00:00Z'}}],
  ['alert.action',{alert:{action:'allowed'}}],
  ['generic.kv.srcip',{generic:{kv:{srcip:'203.0.113.5'}}}],
  // 2026-11-28 (independent audit of 6eba603, F-01): no check beyond the data type, so not approved from the name (username was HIGH here).
  ['username',{username:'alice'}],
  ['srcmac',{srcmac:'not-a-mac-1'}],
  ['srcmac',{srcmac:'02:00:00:00:00:01'}],
  ['vlan',{vlan:5001}],
  ['vlan',{vlan:120}],
  ['url',{url:'not-a-url-1'}],
  ['url',{url:'https://example.com/a'}],
  ['rule.name',{rule:{name:'allow-web'}}],
];
function runSuite(mod,events,existing=[],options={}){
  return mod.suggestNormalizationCandidatesFromSuite({events:events.map(fields=>({fields}))},
    existing,{},options);
}
function oracle(mod){
  for(const [source,target,fields,high] of examples){
    const row=runSuite(mod,[fields]).find(c=>c.source===source);
    assert.equal(row?.target,target,'independent target '+source);
    assert.equal(row?.confidence,high?'HIGH':'REVIEW','confidence '+source+' '+high);
    assert.equal(row?.safeForBulk,high,'bulk permission '+source);
    assert.equal(row?.catalogVerified,true,'Stellar catalog gate '+source);
  }
  for(const [source,fields] of forbidden)
    assert.equal(runSuite(mod,[fields]).some(c=>c.source===source),false,
      'vendor false friend '+source);
  const alias=runSuite(mod,[{src_ip:'192.0.2.1',source_ip:'198.51.100.1'}]);
  const competition=alias.filter(c=>c.target==='srcip');
  assert.equal(competition.length,2,'both ambiguous aliases retained');
  assert.equal(competition.every(c=>c.confidence==='REVIEW'&&!c.safeForBulk),true,
    'neither ambiguous alias may be bulk-applied');
  assert.equal(runSuite(mod,[{src_ip:'192.0.2.1',source_ip:'198.51.100.1'}],[],
    {skipAmbiguousTargets:true}).some(c=>c.target==='srcip'),false,
    'explicit skip should exclude ambiguous official target');
  const sparse=runSuite(mod,[{src_ip:'192.0.2.1'},{dst_ip:'198.51.100.1'}]);
  assert.equal(sparse.filter(c=>['srcip','dstip'].includes(c.target))
    .every(c=>c.confidence==='REVIEW'&&!c.safeForBulk),true,
    'sparse event family must not bulk-approve');
  const abbreviation=runSuite(mod,[{sport:443,protocol:'icmp'}])
    .find(c=>c.source==='sport');
  assert.equal(abbreviation?.safeForBulk,false,'nontransport abbreviated port');
  const manual={id:'auto-1',source:'src_ip',target:'custom.srcip',type:'string',
    authoring:{version:1,origin:'USER_EDITED'}};
  const edited=runSuite(mod,[{src_ip:'192.0.2.1'}],[manual])[0];
  assert.equal(edited?.safeForBulk,false,'explicit user edit protected');
  assert.equal(edited?.replacesMappingId,'auto-1');
  assert.equal(runSuite(mod,[{src_ip:'192.0.2.1'}],[
    {id:'custom',source:'old',target:'srcip',type:'ip'}]).some(c=>c.target==='srcip'),
    false,'occupied destination cannot get a competing candidate');
  // Mixed record families: an endpoint field that carries the official name itself is approved although one
  // family lacks it; an official name of another kind is not.
  const families=runSuite(mod,[{srcport:51544,proto:6,md5:'69630e4574ec6798239b091cda43dca0'},{note:'system record'}]);
  // Found by the independent audit of 2026-11-21: none of these may be approved.
  const icmpFamily=runSuite(mod,[{srcport:51234,dstport:443,ipproto:6},{srcport:8,dstport:0,ipproto:1},{note:'system record'}]);
  assert.equal(icmpFamily.filter(c=>['srcport','dstport'].includes(c.target)).every(c=>!c.safeForBulk),true,
    'sparse port beside an ICMP record that names its protocol ipproto');
  const noProtocol=runSuite(mod,[{srcport:8,dstport:0},{note:'system record'}]);
  assert.equal(noProtocol.filter(c=>['srcport','dstport'].includes(c.target)).every(c=>!c.safeForBulk),true,
    'sparse port without any protocol in the record');
  const nested=runSuite(mod,[{xlate:{srcip:'203.0.113.5',srcport:40002},proto:6},{note:'system record'}]);
  assert.equal(nested.filter(c=>['srcip','srcport'].includes(c.target)).every(c=>!c.safeForBulk),true,
    'sparse endpoint inside a nested object');
  assert.equal(families.find(c=>c.source==='srcport')?.safeForBulk,true,'sparse official-name endpoint field');
  assert.equal(families.some(c=>c.source==='md5'),false,'an official name the policy does not list');
  // A listed field that is not an endpoint field keeps the full-coverage rule: sparse, it is a review proposal.
  // (2026-11-28 (independent audit of 6eba603, F-01): asserted on action; it was asserted on username and on url, which are not listed.)
  const sparseAction=runSuite(mod,[{srcport:51544,proto:6,action:'deny'},{note:'system record'}]).find(c=>c.source==='action');
  assert.equal(sparseAction?.target,'action','sparse listed name is still proposed');
  assert.equal(sparseAction?.safeForBulk,false,'sparse listed name of another kind is not approved');
  // The container of the reader holds the pairs of the record: the body of a Syslog reading, the key=value node
  // of Generic Structural. Protocol evidence is read in that container.
  const read=(format,...events)=>mod.suggestNormalizationCandidatesFromSuite(
    {events:events.map(fields=>({fields,effectiveFormat:format}))},[]);
  assert.equal(read('syslog_rfc3164',{body:{src_ip:'192.0.2.9'}}).find(c=>c.source==='body.src_ip')?.safeForBulk,true,
    'a name in the body of a Syslog reading');
  assert.equal(read('generic_structural',{generic:{kv:{srcip:'192.0.2.9'}}}).find(c=>c.source==='generic.kv.srcip')?.safeForBulk,true,
    'a name in the key=value node of Generic Structural');
  assert.equal(read('json',{body:{src_ip:'192.0.2.9'}}).length,0,'the same path in a JSON log is an object of the log');
  assert.equal(read('syslog_rfc3164',{body:{sport:51234,dport:443,protocol:'tcp'}},{body:{sport:8,dport:0,protocol:'icmp'}})
    .find(c=>c.source==='body.sport')?.confidence,'REVIEW','ICMP named in the body that holds the port');
  assert.deepEqual(runSuite(mod,[]),[],'empty data has no candidates');
}
const variants=[
  ['allow vendor false friend',
    'if(incompatibleVendorMeaning(source,target,events))return null;',
    'if(false)return null;'],
  ['pretend no type-compatible observations',
    'const compatibleObserved=informativeValues.filter(result=>',
    'const compatibleObserved=informativeValues.filter(result=>false&&'],
  ['propose an official field the policy does not list',
    'if(!target||!APPROVAL_CHECKS.has(target))return null;\n  const inDomain=APPROVAL_CHECKS.get(target)!;',
    'if(!target)return null;\n  const inDomain=APPROVAL_CHECKS.get(target)??(()=>true);'],
  ['take a member of an object of the record for a field of the record',
    'if(!wholePathListed&&!recordLevelSource(recordPathOf(source),carrierFormats))return null;',
    ''],
  ['take any container for the container of the reader',
    "return formats.length>0&&formats.every(format=>RECORD_CONTAINERS[format??'']?.test(source)===true);",
    'return true;'],
  ['take no container for the container of the reader',
    "return formats.length>0&&formats.every(format=>RECORD_CONTAINERS[format??'']?.test(source)===true);",
    'return false;'],
  ['look for the protocol of a port at the root of the event only',
    'const containers=new Map<Record<string,unknown>,string>([[holder.container,holder.written]]);',
    "const containers=new Map<Record<string,unknown>,string>([[fields,source.slice(0,source.lastIndexOf('.')+1).toLowerCase()]]);"],
  ['ignore a non-transport protocol beside the port',
    'informative>0&&!nonTransportPort&&!lacksTransportEvidence;',
    'informative>0&&!lacksTransportEvidence;'],
  ['ignore complete event evidence',
    'compatibleObserved===informative&&(values.length===events.length||namedAsTarget)&&',
    'compatibleObserved===informative&&'],
  ['approve every sparse source',
    'const namedAsTarget=SPARSE_SAFE_TARGETS.has(target)&&\n    (leaf.toLowerCase()===target||specDefinedTargets(source,events,readings).includes(target));',
    'const namedAsTarget=true;'],
  ['approve a sparse source for any official name',
    'const namedAsTarget=SPARSE_SAFE_TARGETS.has(target)&&\n    (leaf.toLowerCase()===target||specDefinedTargets(source,events,readings).includes(target));',
    'const namedAsTarget=(leaf.toLowerCase()===target||specDefinedTargets(source,events,readings).includes(target));'],
  ['approve a sparse alias of an endpoint field',
    'const namedAsTarget=SPARSE_SAFE_TARGETS.has(target)&&\n    (leaf.toLowerCase()===target||specDefinedTargets(source,events,readings).includes(target));',
    'const namedAsTarget=SPARSE_SAFE_TARGETS.has(target);'],
  ['approve a sparse port without TCP or UDP named by the record',
    'informative>0&&!nonTransportPort&&!lacksTransportEvidence;',
    'informative>0&&!nonTransportPort;'],
  // The value domain a listed field names decides its approval (2026-11-28 (independent audit of 6eba603, F-01)).
  ['approve a listed field on its data type alone',
    'const compatibleObserved=informativeValues.filter(result=>inDomain(result.value)).length;',
    'const compatibleObserved=informativeValues.filter(result=>valueFitsMappingType(catalog.mappingType!,result.value)).length;'],
  ['take any text for an IP address',
    "['ip-address',value=>convertValue(value,'ip').error===undefined],",
    "['ip-address',()=>true],"],
  ['take any number for a port',
    "['transport-port',value=>convertValue(value,'port').error===undefined],",
    "['transport-port',()=>true],"],
  ['take any integer for an IP protocol number',
    'return number.error===undefined&&Number(number.value)>=0&&Number(number.value)<=255;',
    'return number.error===undefined;'],
  ['take any text for a protocol name',
    "['ip-protocol-name',value=>typeof value==='string'&&DOCUMENTED_PROTO_NAMES.has(value.trim().toLowerCase())],",
    "['ip-protocol-name',value=>typeof value==='string'],"],
  ['take any text for an enforcement action',
    "typeof value==='string'&&SECURITY_DISPOSITIONS.has(value.trim().toLowerCase());",
    "typeof value==='string';"],
  ['take any text for a timestamp',
    "['timestamp-with-zone',value=>convertValue(value,'timestamp').error===undefined],",
    "['timestamp-with-zone',()=>true],"],
  ['never approve a sparse official-name endpoint field',
    'const namedAsTarget=SPARSE_SAFE_TARGETS.has(target)&&\n    (leaf.toLowerCase()===target||specDefinedTargets(source,events,readings).includes(target));',
    'const namedAsTarget=false;'],
  ['ignore abnormal port protocol',
    'const nonTransportPort=!explicitPort&&(target===\'srcport\'||target===\'dstport\')&&',
    'const nonTransportPort=false&&(target===\'srcport\'||target===\'dstport\')&&'],
  ['ignore existing destination collisions',
    'if(existing.some(rule=>rule.id!==current?.id&&occupies(rule.target,target)))return null;',
    'if(false)return null;'],
  ['allow manual owner edits to auto-promote',
    'safeForBulk:high&&(!current||replaceIsGenerated),',
    'safeForBulk:high,'],
  ['declare every candidate high confidence',
    "confidence:high?'HIGH':'REVIEW',method,",
    "confidence:'HIGH',method,"],
  ['never flag competing aliases',
    '.filter(([,candidates])=>candidates.filter(candidate=>candidate.compatibleObserved>0).length>1)',
    '.filter(([,candidates])=>false)'],
  ['bulk-approve competing aliases',
    "?{...candidate,confidence:'REVIEW' as const,safeForBulk:false,",
    "?{...candidate,confidence:'HIGH' as const,safeForBulk:true,"],
  ['ignore suppression of ambiguous targets',
    '?reviewed.filter(candidate=>!ambiguousTargets.has(candidate.target)):reviewed;',
    '?reviewed:reviewed;'],
];
oracle(await load(source));
let killed=0;
for(const [label,anchor,replace] of variants){
  assert.equal(source.split(anchor).length,2,'mutation anchor changed: '+label);
  const mod=await load(source.replace(anchor,replace));
  let detected=false;
  try{oracle(mod);}catch(error){
    if(error instanceof assert.AssertionError)detected=true;
    else throw error;
  }
  assert.equal(detected,true,'SEMANTIC_MUTANT_SURVIVED '+label);
  killed++;
}
console.log('MCV2_SEMANTIC_CANDIDATE_MUTATION_PASS killed='+killed+'/'+variants.length+
  ' selected source mutations; not comprehensive AST coverage');

import {describe,it,expect} from 'vitest';
import {createDraft,type ParserDraft} from '../model';
import {preview} from '../parser';
import {MAX_NORMALIZED_FIELDS,assessHoldoutIndependence,assistedComparisonNextAction,compareBrowserSuites,compareCandidate,compareMappingCorrectionCandidate,describeScopedTypeChange,normalizedMappingOutputPath,proposeReviewableMapping,typeChangeWording} from './autoParserRegression';

const train=[
 '{"action":"allow","src_ip":"198.51.100.10","dst_port":443,"user":"PRIVATE_A"}',
 '{"action":"deny","src_ip":"203.0.113.5","dst_port":22,"user":"PRIVATE_B"}',
].join('\n');
const holdout=[
 '{"action":"allow","src_ip":"192.0.2.17","dst_port":8080,"user":"PRIVATE_HOLDOUT"}',
 '{"action":"deny","src_ip":"192.0.2.18","dst_port":52,"user":"PRIVATE_HOLDOUT_TWO"}',
].join('\n');
const fixture=():ParserDraft=>({...createDraft(),format:'json'});
const compare=(source=train,draft=fixture())=>{
 const base=preview(source,draft);
 const proposal=proposeReviewableMapping(source,draft,base);
 if(!proposal.ok)throw new Error('No reviewable candidate');
 return {draft,base,proposal,output:compareCandidate({source,baseline:base,
   candidate:preview(source,proposal.candidate),holdout:{source:holdout,
     baseline:preview(holdout,draft),candidate:preview(holdout,proposal.candidate)}})};
};

describe('P0-AP4 exact source, full coverage and holdout candidate regression',()=>{
 it('proposes only one explicit safe field rule without changing the accepted rules',()=>{
   const draft=fixture(),old=structuredClone(draft);
   const base=preview(train,draft);
   const p=proposeReviewableMapping(train,draft,base);
   expect(p).toMatchObject({ok:true,approvalRequired:true,mapping:{source:'user',target:'user'}});
   if(!p.ok)return;
   expect(draft).toEqual(old);
   expect(p.candidate.mappings).toHaveLength(draft.mappings.length+1);
   expect(p.candidate.guided?.receiver.port).toBe(draft.guided?.receiver.port);
   expect(JSON.stringify(p.candidate)).not.toContain('PRIVATE_A');
 });
 it('compares both training and independent held-out values without returning source values',()=>{
   const result=compare();
   expect(result.output.acceptedWithoutRegression).toBe(true);
   expect(result.output.holdoutStatus).toBe('TESTED');
   expect(result.output.baseline).toMatchObject({
     contract:'auto-parser.regression.v0.1',sourceCount:2,accounted:2,
     positiveBefore:0,positiveAfter:2,regressions:0,
     nativeVerified:false,targetVerified:false,browserOnly:true,
   });
   expect(result.output.baseline.fieldAdditions).toBeGreaterThan(0);
   expect(result.output.holdout?.sourceCount).toBe(2);
   expect(result.output.holdout?.regressions).toBe(0);
   for(const sensitive of ['PRIVATE_A','PRIVATE_B','PRIVATE_HOLDOUT','198.51.100.10','192.0.2.17'])
     expect(JSON.stringify(result.output)).not.toContain(sensitive);
 });
 it('retains all four mixed/unknown event families instead of silently skipping input',()=>{
   const draft=fixture();
   const mixed=train+'\nunknown PRIVATE_LOG_CONTENT\n<34>Oct 12 13:14:15 fw app: action=deny';
   const base=preview(mixed,draft);
   const report=compareBrowserSuites(mixed,base,base);
   expect(report.sourceCount).toBe(4);
   expect(report.accounted).toBe(4);
   expect(report.families.reduce((n,f)=>n+f.count,0)).toBe(4);
   expect(report.events.length).toBe(4);
   expect(report.events[2]?.reason).toBe('SOURCE_INVALID');
   expect(report.events[3]?.reason).toBe('COMPILER_UNSUPPORTED');
   expect(JSON.stringify(report)).not.toContain('PRIVATE_LOG_CONTENT');
 });
 it('labels a missing holdout explicitly, never as independently tested',()=>{
   const draft=fixture(),baseline=preview(train,draft);
   const result=compareCandidate({source:train,baseline,candidate:baseline});
   expect(result.holdout).toBeNull();
   expect(result.holdoutStatus).toBe('NOT_SUPPLIED');
   expect(result.holdoutIndependence).toBeNull();
   expect(result.approvalRequired).toBe(true);
 });
 it('rejects identical, overlapping and undersized holdouts before candidate approval',()=>{
   expect(assessHoldoutIndependence(train,train)).toMatchObject({ok:false,reason:'IDENTICAL_TO_TRAINING'});
   expect(assessHoldoutIndependence(train,train.split('\n')[0]+'\n'+holdout.split('\n')[0]))
     .toMatchObject({ok:false,reason:'TRAINING_OVERLAP',overlapCount:1});
   expect(assessHoldoutIndependence(train,holdout.split('\n')[0]!))
     .toMatchObject({ok:false,reason:'TOO_SMALL',holdoutUnique:1,requiredUnique:2});
   expect(assessHoldoutIndependence(train,holdout)).toMatchObject({ok:true,holdoutUnique:2,requiredUnique:2});
   const draft=fixture(),baseline=preview(train,draft);
   const rejected=compareCandidate({source:train,baseline,candidate:baseline,
     holdout:{source:train,baseline:preview(train,draft),candidate:preview(train,draft)}});
   expect(rejected).toMatchObject({holdout:null,holdoutStatus:'REJECTED',acceptedWithoutRegression:false,
     holdoutIndependence:{ok:false,reason:'IDENTICAL_TO_TRAINING'}});
 });
 it('permits exactly one explicitly scoped mapping replacement while protecting every unrelated field',()=>{
   const draft=fixture(),corrected=structuredClone(draft);
   corrected.mappings[0]={...corrected.mappings[0]!,target:'custom.source_address'};
   const generic=compareCandidate({source:train,baseline:preview(train,draft),candidate:preview(train,corrected),
     holdout:{source:holdout,baseline:preview(holdout,draft),candidate:preview(holdout,corrected)}});
   expect(generic.acceptedWithoutRegression).toBe(false);
   const scoped=compareMappingCorrectionCandidate({source:train,baseline:preview(train,draft),candidate:preview(train,corrected),
     holdout:{source:holdout,baseline:preview(holdout,draft),candidate:preview(holdout,corrected)}},
     {oldTarget:'custom.source_ip',newTarget:'custom.source_address'});
   expect(scoped).toMatchObject({acceptedWithoutRegression:true,holdoutStatus:'TESTED',
     baseline:{regressions:0,fieldRemovals:0,typeChanges:0},holdout:{regressions:0,fieldRemovals:0,typeChanges:0}});
   const damaged=structuredClone(corrected);damaged.mappings[1]={...damaged.mappings[1]!,source:'missing_field'};
   const blocked=compareMappingCorrectionCandidate({source:train,baseline:preview(train,draft),candidate:preview(train,damaged)},
     {oldTarget:'custom.source_ip',newTarget:'custom.source_address'});
   expect(blocked.acceptedWithoutRegression).toBe(false);
   expect(blocked.baseline.fieldRemovals).toBeGreaterThan(0);
 });
 it('detects a newly broken known-good mapping and disallows approval',()=>{
   const draft=fixture(),broken=fixture();
   const stable=train.split('\n').map(s=>{
     const {user,...other}=JSON.parse(s) as Record<string,unknown>;
     return JSON.stringify(other);
   }).join('\n');
   broken.mappings[0]={...broken.mappings[0]!,source:'missing_field'};
   const output=compareCandidate({source:stable,baseline:preview(stable,draft),
     candidate:preview(stable,broken)});
   expect(output.acceptedWithoutRegression).toBe(false);
   expect(output.baseline.regressions).toBeGreaterThan(0);
 });
 it('fails closed on truncated, reordered or stale current/holdout preview',()=>{
   const draft=fixture(),suite=preview(train,draft);
   const swap=structuredClone(suite);swap.events.reverse();
   expect(()=>compareBrowserSuites(train,suite,swap)).toThrow();
   expect(()=>compareBrowserSuites(train+'\nnew event',suite,suite)).toThrow();
   const tampered=structuredClone(suite);tampered.counts.total=999;
   expect(()=>compareBrowserSuites(train,suite,tampered)).toThrow();
   const forged=structuredClone(suite);forged.nativeFluentdVerified=true as false;
   expect(()=>compareBrowserSuites(train,suite,forged)).toThrow();
   const fabricated=structuredClone(suite);fabricated.counts.failures=2;
   expect(()=>compareBrowserSuites(train,suite,fabricated)).toThrow();
 });
 it('rejects unsupported, single-event and already complete samples for safe repair',()=>{
   const draft=fixture();
   expect(proposeReviewableMapping(train.split('\n')[0]!,draft,preview(train.split('\n')[0]!,draft)))
     .toMatchObject({ok:false,reason:'INSUFFICIENT_SAMPLE'});
   const minimal=train.split('\n').map(s=>{
     const {user,...other}=JSON.parse(s) as Record<string,unknown>;
     return JSON.stringify(other);
   }).join('\n');
   expect(proposeReviewableMapping(minimal,draft,preview(minimal,draft)))
     .toMatchObject({ok:false,reason:'NO_SAFE_CHANGE'});
 });
});


describe('Exact normalized namespace in reviewed ChatGPT vendor-field correction',()=>{
 const source=[
  'devname=FW01 action=deny srcip=192.0.2.11',
  'devname=FW02 action=allow srcip=192.0.2.12',
 ].join('\n');
 const other=[
  'devname=FW03 action=allow srcip=192.0.2.13',
  'devname=FW04 action=deny srcip=192.0.2.14',
 ].join('\n');
 const baseline=():ParserDraft=>{
   const initial=createDraft();
   return {...initial,format:'kv',vendor:'Fortinet',
     mappings:[
       {id:'vendor-device',source:'devname',target:'devname',type:'string'},
       {id:'top-action',source:'action',target:'action',type:'string'},
     ],guided:{...initial.guided!,
       groups:{...initial.guided!.groups,'vendor-device':'vendor_fields','top-action':'top_fields'}}};
 };
 it('resolves exact manufacturer-prefixed keys instead of comparing unprefixed recipe labels',()=>{
   const draft=baseline(),next=structuredClone(draft);
   next.mappings[0]={...next.mappings[0]!,target:'device_hostname'};
   expect(normalizedMappingOutputPath(draft,'vendor-device')).toBe('Fortinet.devname');
   expect(normalizedMappingOutputPath(next,'vendor-device')).toBe('Fortinet.device_hostname');
   expect(normalizedMappingOutputPath(draft,'top-action')).toBe('action');
   expect(()=>normalizedMappingOutputPath(draft,'missing')).toThrow('mapping identity');
   const first=preview(source,draft),corrected=preview(source,next);
   const holdout={source:other,baseline:preview(other,draft),candidate:preview(other,next)};
   const naive=compareMappingCorrectionCandidate({source,baseline:first,candidate:corrected,holdout},
     {oldTarget:'devname',newTarget:'device_hostname'});
   expect(naive.acceptedWithoutRegression).toBe(false);
   const exact=compareMappingCorrectionCandidate({source,baseline:first,candidate:corrected,holdout},
     {oldTarget:normalizedMappingOutputPath(draft,'vendor-device'),
       newTarget:normalizedMappingOutputPath(next,'vendor-device')});
   expect(exact).toMatchObject({acceptedWithoutRegression:true,holdoutStatus:'TESTED',
     baseline:{regressions:0,fieldRemovals:0,typeChanges:0},
     holdout:{regressions:0,fieldRemovals:0,typeChanges:0}});
   expect(JSON.stringify(exact)).not.toContain('FW01');
   expect(JSON.stringify(exact)).not.toContain('192.0.2.11');
 });
 it('does not suppress unrelated field removal, output type mutation, or insufficient holdout',()=>{
   const before=baseline(),after=structuredClone(before);
   after.mappings[0]={...after.mappings[0]!,target:'device_hostname'};
   const scope={oldTarget:normalizedMappingOutputPath(before,'vendor-device'),
     newTarget:normalizedMappingOutputPath(after,'vendor-device')};
   const broken=structuredClone(after);
   broken.mappings[1]={...broken.mappings[1]!,source:'missing_action'};
   const damage=compareMappingCorrectionCandidate({source,baseline:preview(source,before),
     candidate:preview(source,broken),holdout:{source:other,baseline:preview(other,before),
       candidate:preview(other,broken)}},scope);
   expect(damage.acceptedWithoutRegression).toBe(false);
   expect(damage.baseline.fieldRemovals).toBeGreaterThan(0);
   const typed=structuredClone(preview(source,after));
   // A forged or incorrectly normalized replacement may never bypass a typed
   // scope just because its destination key exists.
   (typed.events[0]!.normalized as Record<string,any>).Fortinet.device_hostname=123;
   const typeRegression=compareMappingCorrectionCandidate({source,baseline:preview(source,before),
     candidate:typed},scope);
   expect(typeRegression.acceptedWithoutRegression).toBe(false);
   expect(typeRegression.baseline.regressions).toBeGreaterThan(0);
   const insufficient=compareMappingCorrectionCandidate({source,baseline:preview(source,before),
     candidate:preview(source,after),holdout:{
       source:other.split('\n')[0]!,baseline:preview(other.split('\n')[0]!,before),
       candidate:preview(other.split('\n')[0]!,after)}},scope);
   expect(insufficient.holdoutStatus).toBe('REJECTED');
   expect(insufficient.acceptedWithoutRegression).toBe(false);
 });
});

describe('comparison bound on normalized output size',()=>{
 const withFields=(count:number)=>{
  const base=preview(train,fixture());
  const sized=structuredClone(base);
  for(const event of sized.events)
   event.normalized=Object.fromEntries(Array.from({length:count},(_,i)=>['field_'+i,'v'+i]));
  return sized;
 };
 it('compares a FortiGate-sized event whose output has well over 100 fields',()=>{
  const sized=withFields(300);
  expect(()=>compareBrowserSuites(train,sized,sized)).not.toThrow();
 });
 it('still fails closed above the bound',()=>{
  const sized=withFields(MAX_NORMALIZED_FIELDS+1);
  expect(()=>compareBrowserSuites(train,sized,sized)).toThrow(/normalized field depth\/count exceeded/);
 });
});

describe('type-only correction is described, not hidden',()=>{
 const codes=['{"action":"allow","code":"200"}','{"action":"deny","code":"404"}'].join('\n');
 const base:ParserDraft={...createDraft(),format:'json',vendor:'Acme',
  mappings:[{id:'vendor-code',source:'code',target:'code',type:'string'},
   {id:'vendor-action',source:'action',target:'action',type:'string'}],
  guided:{...createDraft().guided!,groups:{'vendor-code':'vendor_fields','vendor-action':'vendor_fields'}}};
 const scope=(before:ParserDraft,after:ParserDraft)=>({
  oldTarget:normalizedMappingOutputPath(before,'vendor-code'),
  newTarget:normalizedMappingOutputPath(after,'vendor-code')});
 it('reports the value-free type pair when only the type of the corrected field changes',()=>{
  const typed=structuredClone(base);typed.mappings[0]={...typed.mappings[0]!,type:'integer'};
  const input={source:codes,baseline:preview(codes,base),candidate:preview(codes,typed)};
  const change=describeScopedTypeChange(input,scope(base,typed));
  expect(change).toEqual({from:'string',to:'number'});
  expect(typeChangeWording(change!)).toBe('text \u2192 number');
  expect(JSON.stringify(change)).not.toContain('200');
  expect(compareMappingCorrectionCandidate(input,scope(base,typed)).acceptedWithoutRegression).toBe(false);
 });
 it('stays silent for a rename or an unchanged type',()=>{
  const renamed=structuredClone(base);renamed.mappings[0]={...renamed.mappings[0]!,target:'status_code'};
  const input={source:codes,baseline:preview(codes,base),candidate:preview(codes,renamed)};
  expect(describeScopedTypeChange(input,scope(base,renamed))).toBeNull();
  expect(describeScopedTypeChange({...input,candidate:preview(codes,base)},scope(base,base))).toBeNull();
 });
 it('uses the holdout events too and ignores oversize scopes',()=>{
  const typed=structuredClone(base);typed.mappings[0]={...typed.mappings[0]!,type:'integer'};
  const other=['{"action":"allow","code":"301"}','{"action":"deny","code":"500"}'].join('\n');
  const input={source:codes,baseline:preview(codes,base),candidate:preview(codes,base),
   holdout:{source:other,baseline:preview(other,base),candidate:preview(other,typed)}};
  expect(describeScopedTypeChange(input,scope(base,typed))).toEqual({from:'string',to:'number'});
  expect(describeScopedTypeChange(input,{oldTarget:'x'.repeat(300),newTarget:'y'})).toBeNull();
 });
});

it('reserves support for a verified independent extraction regression',()=>{
 const actualLoss={before:'PASS',after:'FAILED',reason:'EXTRACTION_NO_MATCH'} as const;
 const badValue={before:'PASS',after:'FAILED',reason:'TYPE_CONFLICT'} as const;
 expect(assistedComparisonNextAction({originalPassed:true,typeChanged:false,holdout:[actualLoss]})).toBe('SUPPORT');
 expect(assistedComparisonNextAction({originalPassed:true,typeChanged:false,holdout:[badValue]})).toBe('REVIEW_HOLDOUT');
 expect(assistedComparisonNextAction({originalPassed:true,typeChanged:false,
  holdout:[{...actualLoss,before:'FAILED'}]})).toBe('REVIEW_HOLDOUT');
 expect(assistedComparisonNextAction({originalPassed:false,typeChanged:false,holdout:[actualLoss]})).toBeUndefined();
 expect(assistedComparisonNextAction({originalPassed:true,typeChanged:true,holdout:[actualLoss]})).toBe('MAP_FIELDS');
});

it('routes a known-good reordered KV holdout only when the proposal actually loses extraction',()=>{
  const original=[
    'action=allow src_ip=192.0.2.11 dst_port=443',
    'action=deny src_ip=192.0.2.12 dst_port=22',
  ].join('\n');
  const independent=[
    'dst_port=443 action=deny src_ip=198.51.100.21',
    'src_ip=198.51.100.22 dst_port=22 action=allow',
  ].join('\n');
  const baseline:ParserDraft={...createDraft(),format:'kv'};
  const candidate:ParserDraft={...baseline,format:'regex',
    pattern:'^action=(?<action>allow|deny) src_ip=(?<src_ip>[0-9.]+) dst_port=(?<dst_port>[0-9]+)$'};
  const tested=compareCandidate({source:original,baseline:preview(original,baseline),
    candidate:preview(original,candidate),holdout:{source:independent,
      baseline:preview(independent,baseline),candidate:preview(independent,candidate)}});
  expect(tested).toMatchObject({acceptedWithoutRegression:false,holdoutStatus:'TESTED',
    baseline:{positiveBefore:2,positiveAfter:2,regressions:0},
    holdout:{positiveBefore:2,positiveAfter:0,regressions:2}});
  expect(tested.holdout?.events.map(e=>e.reason)).toEqual(['EXTRACTION_NO_MATCH','EXTRACTION_NO_MATCH']);
  expect(assistedComparisonNextAction({originalPassed:true,typeChanged:false,
    holdout:tested.holdout?.events})).toBe('SUPPORT');
});

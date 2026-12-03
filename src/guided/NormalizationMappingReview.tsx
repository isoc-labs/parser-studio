import {useEffect,useMemo,useState} from 'react';
import type {Dispatch,ReactNode,SetStateAction} from 'react';
import {ArrowLeft,ArrowRight,CheckCircle2,CircleAlert,Search,ShieldCheck,WandSparkles,X} from 'lucide-react';
import type {MappingRule,ParserDraft,SuiteResult} from '../model';
import {listSafeLeafPaths,lookupFieldValue,countUnaddressableSourceValues,safeLocalFieldPath,mappingWhenApplies} from '../fieldPaths';
import {defaultGuidedOptions} from './contract';
import {normalizationCandidateScanStatus,
  type NormalizationCandidate} from './normalizationCandidates';
import {isBlockingNormalizationFinding,reviewNormalizationMappings,
  type NormalizationFindingCode} from './normalizationValidation';
import RequiredOutputReview,{ALL_OUTPUT_SCOPE,fieldsForScope,hasMissingOutput,type OutputGoals} from './RequiredOutputReview';
import {HelpTip,StageGuide} from './BeginnerHelp';
import JsonataMappingAssistant from './JsonataMappingAssistant';
import {reconcileGeneratedMappings} from './generatedMappingReconciliation';
import {isCarriedFamilyMapping} from './multiEventRouting';
import {createCanonicalMappingPlan} from './canonicalMappingPlan';
import {sourceTextForByteRange} from './sourceByteSelection';
import {accountLosslessSource,type LosslessAccounting} from './losslessAccounting';
import {
  findStellarMetadataField,searchStellarMetadataCatalog,STELLAR_METADATA_CATALOG,
  STELLAR_METADATA_CATALOG_PROVENANCE,
} from './stellarMetadataCatalog';

interface Props {
  draft:ParserDraft;
  outputGoals?:OutputGoals;
  setOutputGoals?:Dispatch<SetStateAction<OutputGoals>>;
  outputScope?:string;
  outputScopeBlocked?:boolean;
  requiredOutputSourceLines?:readonly (number|undefined)[];
  excludedOriginalEvents?:number;
  setDraft:Dispatch<SetStateAction<ParserDraft>>;
  suite?:SuiteResult;
  selected:number;
  setSelected:(index:number)=>void;
  pending:boolean;
  onBack:()=>void;
  onContinue:()=>void;
  multipassResiduals?:Array<Array<{startByte:number;endByte:number}>>;
  multipassRawEvents?:string[];
  multipassSourceSample?:string;
  originalRawSample?:string;
  onReviewResiduals?:()=>void;
  /** One event type of a multi-type parser (EventTypeMappingReview): its matches stay as they were built for that type. */
  skipGeneratedReconcile?:boolean;
  /** The whole parser for ChatGPT mapping, which chooses its event type itself. */
  jsonataScope?:{draft:ParserDraft;setDraft:Dispatch<SetStateAction<ParserDraft>>;suite?:SuiteResult};
}

const TYPES:MappingRule['type'][]=['string','integer','number','boolean','ip','port','timestamp'];
const TYPE_LABEL:Record<MappingRule['type'],string>={
  string:'Text',integer:'Whole number',number:'Number',boolean:'Yes / No',
  ip:'IP address',port:'Network port',timestamp:'Date & time',
};
function eventStatusLabel(status:string){
  if(status==='pass')return 'Looks good';
  if(status==='warning')return 'Check details';
  return 'Needs attention';
}

function displayValue(value:unknown):string{
  if(value===undefined)return '—';
  if(typeof value==='string')return value;
  return JSON.stringify(value)??String(value);
}
function sourceValues(suite:SuiteResult|undefined,source:string,kind?:MappingRule['sourcePathKind']):string[]{
  if(!suite)return [];
  const values:string[]=[];
  for(const event of suite.events){
    const found=lookupFieldValue(event.fields,source,kind);
    if(found.found&&!values.includes(displayValue(found.value)))values.push(displayValue(found.value));
    if(values.length===3)break;
  }
  return values;
}
function catalogState(mapping:MappingRule,group:string){
  if(group==='vendor_fields')return {label:'Vendor field',kind:'custom' as const};
  const entry=findStellarMetadataField(mapping.target);
  if(entry?.mappable&&entry.mappingType===mapping.type)return {label:'Matched to Stellar',kind:'verified' as const};
  return {label:'Check this mapping',kind:'review' as const};
}
const FINDING_LABEL:Record<NormalizationFindingCode,string>={
  TARGET_COLLISION:'Two fields use the same Stellar destination',
  TYPE_ERROR:'A sample value does not fit the selected value type',
  SOURCE_NOT_FOUND:'This source field was not found in any applicable sample log',
  UNVERIFIED_TARGET:'This destination is not in the checked Stellar field list',
  CATALOG_TYPE_MISMATCH:'The selected value type does not match the Stellar field',
  TARGET_RESERVED:'This Stellar field is managed by the system',
  BACKEND_TYPE_UNSUPPORTED:'This Stellar field cannot be mapped directly here',
  PROTOCOL_CONFLICT:'The IP protocol number and Layer 4 protocol name contradict each other',
};

/** Vendor-only lists longer than this are folded so the matched fields stay easy to reach. */
const VENDOR_LIST_COLLAPSE_AT=12;

export default function NormalizationMappingReview({
  draft,setDraft,suite,selected,setSelected,pending,onBack,onContinue,multipassResiduals,multipassRawEvents,multipassSourceSample,originalRawSample,onReviewResiduals,skipGeneratedReconcile=false,jsonataScope,outputGoals,setOutputGoals,outputScope=ALL_OUTPUT_SCOPE,outputScopeBlocked=false,excludedOriginalEvents,requiredOutputSourceLines,
}:Props){
  const [localGoals,setLocalGoals]=useState<OutputGoals>({});
  const requiredFields=fieldsForScope(outputGoals??localGoals,outputScope);
  const changeRequired=(fields:readonly string[])=>(setOutputGoals??setLocalGoals)(old=>({...old,[outputScope]:fields}));
  const requiredMissing=hasMissingOutput(suite,requiredFields);
  const [losslessAccounting,setLosslessAccounting]=useState<LosslessAccounting|null>(null);
  useEffect(()=>{
    let aborted=false;
    setLosslessAccounting(null);
    if(originalRawSample===undefined||!suite)return ()=>{aborted=true;};
    const inputs=suite.events.map((event,index)=>{
      const rawMatches=multipassSourceSample===originalRawSample&&event.raw===multipassRawEvents?.[index]&&
        multipassRawEvents?.length===suite.events.length&&multipassResiduals?.length===suite.events.length;
      return {event,residuals:rawMatches?multipassResiduals?.[index]:undefined};
    });
    void accountLosslessSource(originalRawSample,inputs,draft).then(result=>{
      if(!aborted)setLosslessAccounting(result);
    }).catch(()=>{if(!aborted)setLosslessAccounting(null);});
    return ()=>{aborted=true;};
  },[originalRawSample,suite,draft,multipassSourceSample,multipassRawEvents,multipassResiduals]);
  const [vendorListOpen,setVendorListOpen]=useState<boolean|null>(null);
  // Which list a row is shown in follows its destination, but only between edits: the list is fixed when focus
  // enters the row and decided again when focus leaves it. A name that becomes, or stops being, an official field
  // while it is typed ("srcip" on the way to "srcip_host") must not move the row away from the keyboard.
  const [editingRow,setEditingRow]=useState<{id:string;vendor:boolean}|null>(null);
  const [search,setSearch]=useState('');
  const [catalogQuery,setCatalogQuery]=useState('');
  const [activeMappingId,setActiveMappingId]=useState<string|null>(null);
  const [sourceView,setSourceView]=useState<'tree'|'json'>('tree');
  const [sourceSearch,setSourceSearch]=useState('');
  const [selectedSource,setSelectedSource]=useState<string|null>(null);
  const [selectedSourceLeaf,setSelectedSourceLeaf]=useState<string|null>(null);
  // Every automatically generated mapping is reconsidered against the same
  // current dictionary/semantic evidence as a fresh Auto Parser draft.
  // Hand-edited destinations and source conflicts are never rewritten.
  useEffect(()=>{
    if(skipGeneratedReconcile||reconcileGeneratedMappings(draft,suite)===draft)return;
    setDraft(current=>reconcileGeneratedMappings(current,suite));
  },[draft.mappings,draft.guided?.groups,suite,setDraft,skipGeneratedReconcile]);
  const groups=draft.guided?.groups??{};
  // A parser for several event types maps each type with its own rules beside the shared ones (event profiles), and
  // a parser that keeps unmapped fields writes a field without a rule under its original name. The summary and the
  // per-event statements describe that output, not the shared rules alone (independent audit of e8d8d26, A-1).
  const typeRules=useMemo(()=>(draft.eventProfiles?.variants??[]).map(variant=>({name:variant.name,
    rules:variant.mappings.filter(rule=>!isCarriedFamilyMapping(rule))})).filter(item=>item.rules.length>0),[draft.eventProfiles]);
  const rulesOfEvent=(event:SuiteResult['events'][number]|undefined):MappingRule[]=>[...draft.mappings,
    ...(typeRules.find(item=>item.name===event?.eventFamily)?.rules??[])];
  const outputRules=[...draft.mappings,...typeRules.flatMap(item=>item.rules)];
  const keepsUnmapped=draft.preserveUnmapped===true;
  const canonicalPlan=useMemo(()=>createCanonicalMappingPlan(suite,draft),[suite,draft]);
  // A source one event type already matches is not offered again as a match for every type.
  const typeSources=new Set(typeRules.flatMap(item=>item.rules.map(rule=>rule.source)));
  const candidates=canonicalPlan.officialCandidates.filter(candidate=>!typeSources.has(candidate.source));
  const candidateScan=useMemo(()=>normalizationCandidateScanStatus(suite),[suite]);
  const mappingReview=useMemo(()=>reviewNormalizationMappings(suite,draft.mappings,groups),[suite,draft.mappings,groups]);
  const findings=mappingReview.findings;
  const chosen=suite?.events[selected]??suite?.events[0];
  const reviewEventIndex=chosen?suite?.events.indexOf(chosen)??-1:-1;
  const reviewRaw=reviewEventIndex>=0?multipassRawEvents?.[reviewEventIndex]:undefined;
  const exactResiduals=multipassSourceSample===originalRawSample&&reviewRaw===chosen?.raw&&multipassResiduals?.length===suite?.events.length&&multipassRawEvents?.length===suite?.events.length&&reviewEventIndex>=0&&multipassResiduals?.[reviewEventIndex]!==undefined
    ?multipassResiduals[reviewEventIndex]!.map(span=>({span,text:sourceTextForByteRange(multipassRawEvents![reviewEventIndex]!,span.startByte,span.endByte)})).filter(item=>item.text!==null)
    :null;
  // Do not add an authoring-only prefix to the original path shown to users.
  // Keep the complete path here; the source tree presents its leaf label.
  const sourceDisplay=(source:string)=>source.startsWith('parserstudio_source.')
    ?source.slice('parserstudio_source.'.length):source;
  const sourceFields=useMemo(()=>{
    const result=new Set<string>();
    for(const event of suite?.events??[])for(const path of listSafeLeafPaths(event.fields))result.add(path);
    return [...result];
  },[suite]);
  useEffect(()=>{
    if(selectedSource&&!sourceFields.includes(selectedSource)){
      setSelectedSource(null);setSelectedSourceLeaf(null);
    }
  },[selectedSource,sourceFields]);
  const unaddressableCount=useMemo(()=>
    (suite?.events??[]).reduce((count,event)=>count+countUnaddressableSourceValues(event.fields),0),[suite]);
  const mappedSources=new Set(outputRules.map(mapping=>mapping.source));
  const withoutRule=sourceFields.filter(field=>!mappedSources.has(field)).length;
  const rawRetained=(suite?.events??[]).filter(event=>typeof event.raw==='string').length;
  const statusCounts=(suite?.events??[]).reduce((counts,event)=>{
    const status=event.parseStatus??'UNKNOWN';counts[status]=(counts[status]??0)+1;return counts;
  },{} as Record<string,number>);
  const outputPairs=(suite?.events??[]).flatMap((event,eventIndex)=>rulesOfEvent(event).flatMap(mapping=>{
    if(!mappingWhenApplies(event.fields,mapping.when))return [];
    const source=lookupFieldValue(event.fields,mapping.source,mapping.sourcePathKind);
    if(!source.found)return [];
    const group=groups[mapping.id]??'vendor_fields';
    const root=group==='vendor_fields'?event.normalized[draft.vendor]:event.normalized;
    const output=root&&typeof root==='object'&&!Array.isArray(root)
      ?lookupFieldValue(root as Record<string,unknown>,mapping.target):{found:false as const};
    const blocked=findings.some(finding=>finding.source===mapping.source&&
      (finding.event===null||finding.event===eventIndex+1)&&isBlockingNormalizationFinding(finding.code));
    return [{outputFound:output.found&&!blocked,official:catalogState(mapping,group).kind==='verified',target:mapping.target}];
  }));
  const outputPresent=outputPairs.filter(pair=>pair.outputFound).length;
  const emittedStandardCount=new Set(outputPairs.filter(pair=>pair.outputFound&&pair.official).map(pair=>pair.target)).size;
  const officialCount=outputRules.filter(mapping=>catalogState(mapping,groups[mapping.id]??'vendor_fields').kind==='verified').length;
  const vendorCount=outputRules.filter(mapping=>(groups[mapping.id]??'vendor_fields')==='vendor_fields').length+(keepsUnmapped?withoutRule:0);
  const blocking=findings.filter(finding=>isBlockingNormalizationFinding(finding.code));
  const unplanned=canonicalPlan.entries.filter(entry=>entry.disposition==='REVIEW_REQUIRED');
  // Notes that do not block (a source path absent from every applicable event).
  const noteSources=new Set(findings.filter(finding=>!isBlockingNormalizationFinding(finding.code)).map(finding=>finding.source));
  const candidateView=candidates.filter(candidate=>{
    const needle=search.trim().toLowerCase();
    return !needle||candidate.source.toLowerCase().includes(needle)||candidate.target.toLowerCase().includes(needle);
  });
  const catalogResults=searchStellarMetadataCatalog(catalogQuery,30);
  const highBulk=candidates.filter(candidate=>candidate.confidence==='HIGH'&&candidate.safeForBulk);

  const applyCandidate=(candidate:NormalizationCandidate)=>{
    setDraft(old=>{
      if(candidate.when){
        const group=old.guided?.groups??{};
        if(old.mappings.some(mapping=>mapping.source===candidate.source&&
          mapping.target===candidate.target&&group[mapping.id]===candidate.group))
          return old;
        const id='stellar-semantic-'+candidate.target;
        const existing=old.mappings.find(m=>m.id===id);
        if(existing)return old;
        const options=old.guided??defaultGuidedOptions();
        return {...old,mappings:[...old.mappings,
          {id,source:candidate.source,target:candidate.target,type:candidate.type,
            when:candidate.when,authoring:{version:1,origin:'APPROVED'}}],guided:{...options,
            groups:{...options.groups,[id]:candidate.group}}};
      }
      const existing=old.mappings.find(mapping=>mapping.source===candidate.source);
      if(existing&&existing.authoring?.origin!=='AUTO')return old;
      const id=existing?.id??candidate.replacesMappingId??
        'stellar-'+candidate.source.replace(/[^A-Za-z0-9_-]/g,'_')+'-'+String(old.mappings.length+1);
      const next:MappingRule={id,source:candidate.source,target:candidate.target,type:candidate.type,
        authoring:{version:1,origin:'APPROVED'}};
      const mappings=existing
        ?old.mappings.map(mapping=>mapping.id===existing.id?next:mapping)
        :[...old.mappings,next];
      const options=old.guided??defaultGuidedOptions();
      return {...old,mappings,guided:{...options,groups:{...options.groups,[id]:candidate.group}}};
    });
  };
  const applyHighConfidence=()=>{
    const approved=highBulk;
    if(!approved.length)return;
    setDraft(old=>{
      let mappings=[...old.mappings];
      const options=old.guided??defaultGuidedOptions();
      const groups={...options.groups};
      for(const candidate of approved){
        if(candidate.when){
          const id='stellar-semantic-'+candidate.target;
          if(!mappings.some(m=>m.source===candidate.source&&m.target===candidate.target&&
            groups[m.id]===candidate.group)&&!mappings.some(m=>m.id===id)){
            mappings.push({id,source:candidate.source,target:candidate.target,
              type:candidate.type,when:candidate.when,
              authoring:{version:1,origin:'APPROVED'}});
            groups[id]=candidate.group;
          }
          continue;
        }
        const index=mappings.findIndex(mapping=>mapping.source===candidate.source);
        const existing=index>=0?mappings[index]:undefined;
        // Bulk suggestions may fill an empty slot or refresh untouched AUTO
        // output. They never replace reviewed, legacy, or manually edited intent.
        if(existing&&existing.authoring?.origin!=='AUTO')continue;
        const id=existing?.id??'stellar-'+candidate.source.replace(/[^A-Za-z0-9_-]/g,'_')+'-'+String(mappings.length+1);
        const next:MappingRule={id,source:candidate.source,target:candidate.target,type:candidate.type,
        authoring:{version:1,origin:'APPROVED'}};
        if(index>=0)mappings[index]=next;else mappings.push(next);
        groups[id]=candidate.group;
      }
      return {...old,mappings,guided:{...options,groups}};
    });
  };
  const updateMapping=(id:string,key:'source'|'target'|'type',value:string)=>{
    setDraft(old=>{
      const options=old.guided??defaultGuidedOptions();
      const groups={...options.groups};
      const mappings=old.mappings.map(mapping=>{
        if(mapping.id!==id)return mapping;
        // Editing a reviewed mapping invalidates its semantic applicability.
        // Never silently keep a TCP/UDP gate attached to an unrelated target.
        if(key==='type'){
          const {when:_previous,...rest}=mapping;
          return {...rest,type:value as MappingRule['type'],authoring:{version:1 as const,origin:'USER_EDITED' as const}};
        }
        if(key==='source'){
          const {when:_previous,...rest}=mapping;
          return {...rest,source:value,sourcePathKind:undefined,
            authoring:{version:1 as const,origin:'USER_EDITED' as const}};
        }
        const {when:_previous,...rest}=mapping;
        const updated=value===mapping.target?mapping:rest;
        const catalog=findStellarMetadataField(value);
        if(catalog?.mappable&&catalog.mappingType&&catalog.group){
          groups[id]=catalog.group;
          return {...updated,target:value,type:catalog.mappingType,
            authoring:{version:1 as const,origin:'USER_EDITED' as const}};
        }
        groups[id]='vendor_fields';
        return {...updated,target:value,authoring:{version:1 as const,origin:'USER_EDITED' as const}};
      });
      return {...old,mappings,guided:{...options,groups}};
    });
  };
  const removeMapping=(id:string)=>{
    setDraft(old=>{
      const options=old.guided??defaultGuidedOptions();
      const groups={...options.groups};delete groups[id];
      return {...old,mappings:old.mappings.filter(mapping=>mapping.id!==id),
        guided:{...options,groups}};
    });
  };
  const applyCatalogField=(entryName:string)=>{
    if(!activeMappingId)return;
    updateMapping(activeMappingId,'target',entryName);
    setCatalogQuery('');setActiveMappingId(null);
  };

  const addSelectedVendorMapping=()=>{
    if(!selectedSource||!safeLocalFieldPath(selectedSource)||mappedSources.has(selectedSource))return;
    const leaf=selectedSourceLeaf??selectedSource.split('.').at(-1)??selectedSource;
    const id='manual-'+selectedSource.replace(/[^A-Za-z0-9_-]/g,'_');
    const mapping:MappingRule={id,source:selectedSource,target:leaf,type:'string',
      authoring:{version:1,origin:'USER_EDITED'}};
    setDraft(old=>old.mappings.some(item=>item.source===selectedSource)?old:{...old,
      mappings:[...old.mappings,mapping],guided:{...(old.guided??defaultGuidedOptions()),
        groups:{...(old.guided?.groups??{}),[id]:'vendor_fields'}}});
  };
  const renderSourceNode=(value:unknown,path:string,label:string):ReactNode=>{
    if(Array.isArray(value))return <div className="source-tree-node" key={path}>
      <span>{label}</span><code>{displayValue(value)}</code><strong>NOT MAPPABLE · arrays need a supported native selector</strong></div>;
    if(value!==null&&typeof value==='object')return <details className="source-tree-branch" key={path} open>
      <summary>{label}</summary>{Object.entries(value as Record<string,unknown>).map(([key,child])=>
        renderSourceNode(child,path?path+'.'+key:key,key))}</details>;
    const safe=Boolean(path&&sourceFields.includes(path));
    const needle=sourceSearch.trim().toLowerCase();
    const sample=displayValue(value);
    if(needle&&!path.toLowerCase().includes(needle)&&!sample.toLowerCase().includes(needle))return null;
    const applicable=rulesOfEvent(chosen).filter(mapping=>mapping.source===path&&
      mappingWhenApplies(chosen?.fields??{},mapping.when));
    const disposition=value===null?'NOT MAPPABLE · null source value':!safe
      ?'NOT MAPPABLE · retained in the original source'
      :applicable.length===0?(mappedSources.has(path)?'NOT EMITTED · source value present; mapping condition does not apply':keepsUnmapped?'KEPT · original name and value in the vendor fields':'NO MAPPING RULE · source value present')
      :applicable.some(mapping=>{
        const group=groups[mapping.id]??'vendor_fields';
        const root=group==='vendor_fields'?chosen?.normalized[draft.vendor]:chosen?.normalized;
        const target=root&&typeof root==='object'&&!Array.isArray(root)
          ?lookupFieldValue(root as Record<string,unknown>,mapping.target):{found:false as const};
        const blocked=findings.some(finding=>finding.source===mapping.source&&
          (finding.event===null||finding.event===reviewEventIndex+1)&&isBlockingNormalizationFinding(finding.code));
        return target.found&&!blocked;
      })?'EMITTED IN BROWSER PREVIEW · native output UNVERIFIED':'NOT EMITTED · source value present';
    return <div className="source-tree-leaf" key={path}>
      {safe?<button type="button" title={'Full source path: '+path}
        aria-pressed={selectedSource===path} onClick={()=>{setSelectedSource(path);setSelectedSourceLeaf(label);}}>{label}</button>
        :<span>{label}</span>}
      <code>{sample}</code>
      <small>{disposition}</small>
    </div>;
  };

  const findingCounts=new Map<NormalizationFindingCode,number>();
  for(const finding of findings)findingCounts.set(finding.code,(findingCounts.get(finding.code)??0)+1);

  return <section aria-label="Map Fields stage" className="normalization-review">
    <div className="normalization-title-row">
      <div>
        <h2>Map Fields <HelpTip label="Map Fields"
          text="This step connects the field names found in your log to Stellar Cyber's standard field names. Your original values are kept; only the destination field name changes."/></h2>
        <p>Match the fields Parser Studio found to the Stellar Cyber field names you want to use.</p>
      </div>
      <span className="normalization-catalog-badge"><ShieldCheck size={15}/>
        Stellar field dictionary {STELLAR_METADATA_CATALOG_PROVENANCE.release}
      </span>
    </div>
    <RequiredOutputReview suite={suite} fields={requiredFields} onChange={changeRequired}
      pending={pending} standardCount={emittedStandardCount} selectEvent={setSelected} sourceLines={requiredOutputSourceLines}
      excludedOriginalEvents={excludedOriginalEvents} selectedEventType={outputScope!==ALL_OUTPUT_SCOPE}/>
    {!pending&&outputScopeBlocked&&<p role="status">A required output field is missing in another event type. Review that type before continuing.</p>}
    <StageGuide title="Recommended path">
      Apply the recommended matches first, check a few sample results below, and edit only the fields that do not match what you expect.
    </StageGuide>

    <div className="normalization-runtime-note" role="note">
      <strong>Suggestions come from Stellar Cyber's published field list</strong>
      <span>This step only prepares field names inside Parser Studio. Nothing is sent to a Stellar Cyber system from this screen.</span>
    </div>

    {unplanned.length>0&&<div className="normalization-runtime-note" role="alert"
      aria-label="Unresolved mapping decisions">
      <strong>{unplanned.length} source field mapping decision(s) require review</strong>
      <span>These extracted fields remain visible in the source preview; the
        canonical mapping plan did not silently discard or auto-approve them.
        Review the original paths and resolve the listed mapping conditions
        before relying on exported destination fields.</span>
    </div>}

    {candidateScan.exceeded&&<div className="normalization-runtime-note" role="alert"
      aria-label="Official candidate scan incomplete">
      <strong>Official field suggestions require a smaller sample</strong>
      {candidateScan.sourceScanTruncated
        ?<span>At least one event exceeds the {candidateScan.limit}-path
          official mapping scan limit. Its remaining source fields could not
          be checked for competing destinations, so no partial official
          suggestions were applied. Reduce the source paths and retry.</span>
        :<span>{candidateScan.eligiblePaths} source paths could match official fields,
          above the safe review budget of {candidateScan.limit}. No partial official
          suggestions were applied; reduce the number of distinct field paths
          before trusting the mapping recommendations.</span>}
    </div>}

    {typeRules.length>0&&<div className="normalization-runtime-note" role="note" aria-label="Field matches by event type">
      <strong>This parser has {typeRules.length} event types with their own field matches</strong>
      <span>Each event type is matched separately; the summary below counts these matches too. To change the matches
        of one event type, use Improve with ChatGPT and choose that event type. The editable list further down holds
        only the matches shared by every event type.</span>
      {typeRules.map(item=><div key={item.name}><b>{item.name}</b>
        <ul>{item.rules.map(rule=><li key={rule.id}>{sourceDisplay(rule.source)} {'\u2192'} {rule.target}
          {' '}({(groups[rule.id]??'vendor_fields')==='vendor_fields'?'vendor field':'Stellar field'})</li>)}</ul>
      </div>)}
    </div>}

    <div className="normalization-kpis" aria-label="Field mapping summary">
      <div><span>Fields found</span><strong>{sourceFields.length}</strong></div>
      <div><span>Matched to Stellar</span><strong>{officialCount}</strong></div>
      <div><span>Vendor fields retained</span><strong>{vendorCount}</strong></div>
      <div><span>Left out of output</span><strong>{(keepsUnmapped?0:withoutRule)+unaddressableCount}</strong></div>
      {unaddressableCount>0&&<div><span>Unmappable source values</span><strong>{unaddressableCount}</strong></div>}
      <div className={mappingReview.totalBlocking?'attention':''}><span>Must fix before continuing</span><strong>{mappingReview.totalBlocking}</strong></div>
    </div>

    <section className="normalization-coverage" aria-label="Independent parsing and output coverage">
      <div><strong>Raw events retained</strong><span>{rawRetained} / {suite?.events.length??0}</span></div>
      <div><strong>Structurally extracted</strong><span>FULL {statusCounts.FULL??0} · PARTIAL {statusCounts.PARTIAL??0} · UNKNOWN {statusCounts.UNKNOWN??0} · ERROR {statusCounts.ERROR??0}</span></div>
      <div><strong>Outputs present where the source exists</strong><span>{outputPresent} / {outputPairs.length} applicable source values in this preview</span></div>
      <p>Raw retention, extraction completeness, and mapped output are separate checks. A retained original line does not count as extracted or mapped data.</p>
    </section>
    {chosen&&<section className="normalization-runtime-note" aria-label="Unparsed source evidence" role={exactResiduals?.length?'alert':'note'}>
      <strong>Unparsed source text</strong>
      {exactResiduals===null?<span>Exact Multi-Pass residual evidence is unavailable for this event. Status: UNKNOWN / UNVERIFIED. Raw retention does not prove structural parsing. Browser output is a preview; native output remains unverified.</span>
       :exactResiduals.length===0?<span>Multi-Pass review reports no residual byte spans for this event. Browser output is a preview; native output remains unverified.</span>
       :<><span>{exactResiduals.length} unresolved byte range(s) in event {chosen.id}:</span>
         {exactResiduals.map(({span,text},index)=><div key={index}><code>Bytes {span.startByte}–{span.endByte}</code> <code>{JSON.stringify(text)}</code></div>)}
         {onReviewResiduals&&<button type="button" onClick={onReviewResiduals}>Review Fields and repair unparsed text</button>}
         <span>Raw retention does not clear extraction issues. Browser output is a preview; native output remains unverified.</span>
       </>}
    </section>}

    {draft.mappings.some(mapping=>mapping.when)&&<div className="normalization-runtime-note"
      aria-label="Protocol-aware mapping explanation" role="note">
      <strong>Protocol-aware standard fields</strong>
      <span>Some original vendor fields also produce an official field only for
        eligible event protocols. For example, TCP and UDP use Layer 4 ports;
        ICMP and unknown protocols keep their original vendor values without
        inventing a standard port. Standard and vendor mapping counts may overlap.</span>
    </div>}

    {draft.format==='generic_structural'&&<div className="normalization-runtime-note" role="group"
      aria-label="Original line copy">
      <label>
        <input type="checkbox" checked={draft.omitSourceRaw!==true}
          onChange={event=>setDraft(old=>{
            const next={...old};
            if(event.target.checked)delete next.omitSourceRaw;else next.omitSourceRaw=true;
            return next;
          })}/>
        {' '}Copy the full original line into every record (parserstudio_source ... source_raw)
      </label>
      {draft.omitSourceRaw===true
        ?<strong role="alert">The original line will not be emitted in parser output. Only parsed and mapped fields remain; review this deliberate omission before continuing. Your source sample remains unchanged.</strong>
        :<span>On (default): each output record also carries the whole original log line, so the output is about twice the size of the log. Turn it off to keep only the parsed fields. A field you mapped from source_raw still works, and your original log is not changed.</span>}
    </div>}

    <section className="normalization-suggestions" aria-label="Recommended field matches">
      <div className="normalization-section-head">
        <div>
          <h3>Recommended matches <HelpTip label="Recommended matches"
            text="Parser Studio recommends a Stellar Cyber field only for a short reviewed list of fields whose meaning a field name can carry (addresses, ports, protocol, URL, action, time, user), and only when the observed values fit. Every other field keeps its own name and value; map it with ChatGPT or by hand when you know what it means."/></h3>
          <p>Start with the recommended matches. Fields that are ambiguous or system-managed are left alone for you to review.</p>
        </div>
        <button type="button" className="auto-parser-primary"
          aria-label={'Apply '+highBulk.length+' recommended match'+(highBulk.length===1?'':'es')}
          disabled={!highBulk.length||pending}
          onClick={applyHighConfidence}><WandSparkles size={14}/>Apply {highBulk.length} recommended match{highBulk.length===1?'':'es'}</button>
      </div>
      <label className="normalization-search"><Search size={14}/><span className="sr-only">Search mapping suggestions</span>
        <input aria-label="Search normalization suggestions" value={search}
          placeholder="Search source or Stellar field" onChange={event=>setSearch(event.target.value)}/>
      </label>
      {candidateView.length===0?<p className="normalization-empty">{candidateScan.exceeded?'Official mapping suggestions are withheld until the full eligible source set can be reviewed.':'No additional official mapping suggestion needs review for this sample.'}</p>:
        <div className="normalization-candidate-list">
          {candidateView.map(candidate=><article key={candidate.source} className={'normalization-candidate '+candidate.confidence.toLowerCase()}>
            <div className="normalization-source">
              <strong>{sourceDisplay(candidate.source)}</strong>
              <small>{sourceValues(suite,candidate.source).join(' · ')||'No displayable sample value'}</small>
              {candidate.currentTarget&&<span>Current: {candidate.currentTarget}</span>}
            </div>
            <ArrowRight size={17} aria-hidden="true"/>
            <div className="normalization-target">
              <strong>{candidate.target}</strong>
              <span>{candidate.type} · Stellar field</span>
              <small>{candidate.when
                ?'Protocol-gated: '+candidate.eligibleObserved+'/'+candidate.total+
                  ' events eligible · '+candidate.skippedForSemantics+' retained as vendor data'
                :(candidate.method==='EXACT_DICTIONARY_NAME'?'Same name as Stellar field':'Common security-log name')+
                  ' · value seen in '+candidate.observed+'/'+candidate.total+
                  ' event'+(candidate.total===1?'':'s')}</small>
            </div>
            <span className={'normalization-confidence '+candidate.confidence.toLowerCase()}>
              {candidate.confidence==='HIGH'?'Recommended':'Check first'}
            </span>
            <button type="button" aria-label={'Apply official mapping '+candidate.source}
              onClick={()=>applyCandidate(candidate)}>Use this match</button>
            <p>{candidate.explanation}</p>
          </article>)}
        </div>}
    </section>

    {(jsonataScope?.suite??suite)&&<JsonataMappingAssistant draft={jsonataScope?.draft??draft}
      setDraft={jsonataScope?.setDraft??setDraft} suite={(jsonataScope?.suite??suite)!} pending={pending}/>}

    <div className="normalization-three-column" aria-label="Source to output mapping workspace">
    <section className="normalization-source-fields" aria-label="Source fields">
      <div className="normalization-section-head"><div><h3>Source fields</h3>
        <p>Choose a safe extracted path to review its mapping. The leaf label is shown here; the full path identifies the exact source.</p></div>
        <label>Review event <select aria-label="Source field event" value={chosen?.id??''}
          onChange={event=>setSelected(Math.max(0,(suite?.events??[]).findIndex(item=>item.id===event.target.value)))}>
          {(suite?.events??[]).map(entry=><option value={entry.id} key={entry.id}>Event {entry.line}</option>)}
        </select></label>
      </div>
      <div className="source-tree-controls">
        <div role="group" aria-label="Source field view">
          <button type="button" aria-pressed={sourceView==='tree'} onClick={()=>setSourceView('tree')}>Tree</button>
          <button type="button" aria-pressed={sourceView==='json'} onClick={()=>setSourceView('json')}>JSON</button>
        </div>
        <label><span className="sr-only">Search source fields</span><input aria-label="Search source fields"
          value={sourceSearch} placeholder="Search source fields" onChange={event=>setSourceSearch(event.target.value)}/></label>
      </div>
      {chosen&&(sourceView==='json'
        ?<pre className="source-fields-json">{JSON.stringify(chosen.fields,null,2)}</pre>
        :<div className="source-fields-tree">{Object.entries(chosen.fields).map(([key,value])=>renderSourceNode(value,key,key))}</div>)}
      {selectedSource&&<div className="normalization-selected-source" aria-live="polite">
        <strong>{selectedSourceLeaf??selectedSource.split('.').at(-1)}</strong><code>{selectedSource}</code>
        <span>{mappedSources.has(selectedSource)?'A mapping rule already exists for this path.':'This path is safe to map; original source values remain available.'}</span>
        {!mappedSources.has(selectedSource)&&<button type="button" disabled={pending}
          onClick={addSelectedVendorMapping}>Keep as vendor field</button>}
      </div>}
    </section>

    <section className="normalization-editor" aria-label="Field mapping editor">
      <div className="normalization-section-head">
        <div><h3>Review field matches <HelpTip label="Review field matches"
          text="Left is the field Parser Studio found in your log. Right is the field name that will be used in Stellar Cyber. Change the right side only when the suggested destination is wrong for your data."/></h3>
          <p>{keepsUnmapped
            ?'You can change a Stellar field or value type, or remove a match. A field without a match is kept under its original name in the vendor fields. Your original log is not changed.'
            :'You can change a Stellar field or value type, or remove a mapping. Removing a mapping means that field does not appear in the generated parser output. Your original log is not changed.'}</p></div>
      </div>
      <datalist id="stellar-metadata-field-list">
        {STELLAR_METADATA_CATALOG.filter(entry=>entry.mappable).map(entry=><option value={entry.name} key={entry.name}/>)}
      </datalist>
      {(()=>{
      const renderRow=(mapping:MappingRule,index:number,listedAsVendor:boolean)=>{
        const group=draft.guided?.groups[mapping.id]??'vendor_fields';
        const state=catalogState(mapping,group);
        return <article className={'normalization-map-row '+state.kind+
          (selectedSource===mapping.source?' selected-source':'')} key={mapping.id}
          data-source-path={mapping.source} aria-label={'Field mapping '+(index+1)}
          onFocus={()=>setEditingRow(old=>old?.id===mapping.id?old:{id:mapping.id,vendor:listedAsVendor})}
          onBlur={event=>{if(!event.currentTarget.contains(event.relatedTarget as Node|null))setEditingRow(null);}}>
          <div className="normalization-map-status">
            {state.kind==='verified'?<CheckCircle2 size={16}/>:state.kind==='review'?<CircleAlert size={16}/>:<ShieldCheck size={16}/>}
            <span>{state.label}</span>
          </div>
          <label>Field found in the log <HelpTip label="Field found in the log"
            text="This is the field name Parser Studio extracted from your source log. Change it only if the extraction itself used the wrong field name."/>
            <input aria-label={'Source field '+index} value={sourceDisplay(mapping.source)}
              onChange={event=>{
                const value=event.target.value;
                const prefix='parserstudio_source.';
                updateMapping(mapping.id,'source',
                  draft.format==='generic_structural'&&value.startsWith(prefix)
                    ?value.slice(prefix.length):value);
              }}/>
          </label>
          <ArrowRight size={16} className="normalization-row-arrow" aria-hidden="true"/>
          <label>{group==='vendor_fields'?'Vendor field name':'Stellar field name'} <HelpTip
            label={group==='vendor_fields'?'Vendor field name':'Stellar field name'}
            text={group==='vendor_fields'
              ?'This field is not mapped to the published Stellar dictionary. Its destination name stays as entered here; the generated parser stores it under the manufacturer namespace.'
              :'This is where the value will appear in the normalized Stellar Cyber event. Use Choose Stellar field if you are unsure which name to use.'}/>
            <input aria-label={'Stellar field '+index} list="stellar-metadata-field-list"
              value={mapping.target} onChange={event=>updateMapping(mapping.id,'target',event.target.value)}/>
          </label>
          <label>Value type <HelpTip label="Value type"
            text="The kind of value expected here, such as IP address, port, whole number, text, or timestamp. Parser Studio checks your sample values against this choice."/>
            <select aria-label={'Value type '+index} value={mapping.type}
              onChange={event=>updateMapping(mapping.id,'type',event.target.value)}>
              {TYPES.map(type=><option value={type} key={type}>{TYPE_LABEL[type]}</option>)}
            </select>
          </label>
          {mapping.when&&<div className="normalization-mapping-condition">
            Conditional official field: {mapping.when.sourcePath} in
            {' '+mapping.when.values.join(', ')}. Other events keep the original vendor field.
          </div>}
          <div className="normalization-map-meta">
            <span>{state.kind==='verified'?'Uses a Stellar standard field':group==='vendor_fields'?'Destination: '+mapping.target+' (manufacturer namespace in generated output)':'Needs your review'}</span>
            <span>{sourceValues(suite,mapping.source,mapping.sourcePathKind).length} example value{sourceValues(suite,mapping.source,mapping.sourcePathKind).length===1?'':'s'} shown</span>
          </div>
          {mapping.sourcePathKind&&<span className="normalization-source-kind">
            JSONata selector: {mapping.sourcePathKind==='literal_root'?'literal root key':'nested field path'}
          </span>}
          <div className="normalization-map-actions">
            <button type="button" aria-label="Choose Stellar field"
              onClick={()=>{setActiveMappingId(mapping.id);setCatalogQuery(group==='vendor_fields'?'':mapping.target);}}>
              Choose Stellar field
            </button>
            <button type="button" aria-label={'Remove normalization '+index}
              title={keepsUnmapped
                ?'Removes this match. The field is then kept under its original name in the vendor fields; your original log is not changed.'
                :'Removes this mapping. The field will not appear in the generated parser output; your original log is not changed.'}
              onClick={()=>removeMapping(mapping.id)}>
              <X size={14}/>{keepsUnmapped?'Remove match':'Leave out of output'}
            </button>
          </div>
        </article>;
      };
      const rows=draft.mappings.map((mapping,index)=>({mapping,index,
        vendor:editingRow?.id===mapping.id?editingRow.vendor:
          (draft.guided?.groups[mapping.id]??'vendor_fields')==='vendor_fields'}));
      const lead=rows.filter(row=>!row.vendor);
      const vendorRows=rows.filter(row=>row.vendor);
      const collapsible=lead.length>0&&vendorRows.length>VENDOR_LIST_COLLAPSE_AT;
      if(!collapsible)return rows.map(row=>renderRow(row.mapping,row.index,row.vendor));
      return <>
        {lead.map(row=>renderRow(row.mapping,row.index,row.vendor))}
        <details className="normalization-vendor-list" open={vendorListOpen??false}
          onToggle={event=>setVendorListOpen(event.currentTarget.open)}>
          <summary>Vendor-only fields ({vendorRows.length}) · original leaf names, not matched to Stellar</summary>
          <p className="normalization-vendor-note">These fields have no Stellar standard name. Open the list to rename one or leave it out of the output; leaving them as they are is fine.</p>
          {vendorRows.map(row=>renderRow(row.mapping,row.index,row.vendor))}
        </details>
      </>;
      })()}
    </section>

    <section className="normalization-final-event" aria-label="Final event preview">
      <div className="normalization-section-head"><div><h3>Final event</h3>
        <p>Preview the current normalized event and check values not represented by output mappings.</p></div></div>
      {chosen&&<>
        {originalRawSample!==undefined&&<section className="final-event-accounting" aria-label="Lossless source accounting" aria-live="polite">
          <strong>Record accounting {losslessAccounting?.proof==='COMPLETE'?'complete':'UNKNOWN'}</strong>
          {!losslessAccounting?<span>Calculating local source evidence…</span>:<>
            <span>Total source: {losslessAccounting.sourceBytes} UTF-8 bytes · SHA-256 <code title={losslessAccounting.sourceSha256}>{losslessAccounting.sourceSha256.slice(0,12)}…</code>
              <span className="sr-only"> Full SHA-256: {losslessAccounting.sourceSha256}</span></span>
            <span>Events accounted: {losslessAccounting.events.length} / {losslessAccounting.eventCount}</span>
            <span>Structural status: FULL {losslessAccounting.structuralCounts.FULL} · PARTIAL {losslessAccounting.structuralCounts.PARTIAL} · UNKNOWN {losslessAccounting.structuralCounts.UNKNOWN} · ERROR {losslessAccounting.structuralCounts.ERROR}</span>
            <span>Leaves: {losslessAccounting.events.reduce((sum,event)=>sum+event.structuralLeafCount,0)} structured · {losslessAccounting.normalizedPathCount} browser output</span>
            <span>Residual evidence: {losslessAccounting.events.every(event=>event.residuals!==null)?'available for every event':'incomplete; UNKNOWN'}</span>
            <span>Original raw copy output: {draft.format==='generic_structural'&&draft.omitSourceRaw!==true?'retained in generated preview':'not guaranteed by this output mode'}</span>
            <span>Browser preview only · NOT verified with native Ruby / DP.</span>
            {losslessAccounting.proof==='COMPLETE'&&<span>All source records reconciled; this does not mean the records were fully parsed.</span>}
          </>}
          {losslessAccounting?.proof==='UNKNOWN'&&<div role="alert"><strong>Accounting is UNKNOWN.</strong> Missing or mismatched evidence means this summary cannot verify every source value. Structural PARTIAL is a separate parser status.</div>}
          {losslessAccounting?.proof==='UNKNOWN'&&<label>Read-only original raw sample<textarea aria-label="Read-only raw sample" readOnly value={originalRawSample}/></label>}
        </section>}
        <div className="final-event-accounting">
          <span>Raw source retained: {typeof chosen.raw==='string'?'Yes':'No'}</span>
          <span>Structural status: {chosen.parseStatus??'UNKNOWN'}</span>
          <span>Output values present: {outputPresent} / {outputPairs.length}</span>
          {unaddressableCount>0&&<strong>{unaddressableCount} unaddressable source values remain visible in the source tree and original log.</strong>}
          {sourceFields.filter(path=>!mappedSources.has(path)).length>0&&<strong>{sourceFields.filter(path=>!mappedSources.has(path)).length} safe source paths have no mapping rule.{keepsUnmapped?' They are kept under their original names in the vendor fields.':''}</strong>}
        </div>
        <pre>{JSON.stringify(chosen.normalized,null,2)}</pre>
      </>}
    </section>
    </div>

    {activeMappingId&&<section className="normalization-catalog-search" aria-label="Stellar field chooser">
      <div className="normalization-section-head"><div><h3>Choose a Stellar field <HelpTip label="Stellar field list"
        text="Search Stellar Cyber's published field names. Some system-managed or grouped fields are shown for reference but cannot be selected directly."/></h3>
        <p>Search the published Stellar field list by name or description, then choose the field that best matches your source value.</p></div>
        <button type="button" onClick={()=>setActiveMappingId(null)}><X size={14}/>Close</button>
      </div>
      <label><Search size={14}/><span className="sr-only">Search Stellar field list</span>
        <input autoFocus aria-label="Search Stellar field list" value={catalogQuery}
          placeholder="srcip, action, timestamp…" onChange={event=>setCatalogQuery(event.target.value)}/></label>
      <div className="normalization-catalog-results">
        {catalogResults.map(entry=><div key={entry.name}>
          <strong>{entry.name}</strong>
          <span>{entry.documentedTypes.join(' / ')}</span>
          <small>{entry.descriptions[0]??(entry.mappable?'Official standard field':(entry.reason??'Not directly mappable'))}</small>
          <button type="button" disabled={!entry.mappable} onClick={()=>applyCatalogField(entry.name)}>Use</button>
        </div>)}
      </div>
    </section>}

    <section className="normalization-validation" aria-label="Field mapping checks" role="status">
      <div className="normalization-section-head"><div><h3>Check all sample logs <HelpTip label="Check all sample logs"
        text="Parser Studio checks every current sample against every mapping, not just the event you are viewing. This catches missing fields, wrong value types, and duplicate destinations before parser files are created."/></h3>
        <p>Each field match is checked across the full sample so a single unusual event cannot be hidden by the others.</p></div>
        <span className={blocking.length||noteSources.size||requiredMissing?'normalization-confidence review':requiredFields.length>0?'normalization-confidence high':'normalization-confidence'}>
          {mappingReview.totalBlocking?'Fix '+mappingReview.totalBlocking+' issue'+(mappingReview.totalBlocking===1?'':'s')+' to continue'
            :noteSources.size?noteSources.size+' field'+(noteSources.size===1?'':'s')+' to double-check'
            :'No blocking rule errors'}
        </span>
      </div>
      {mappingReview.totalFindings>findings.length&&<p className="normalization-empty">Showing {findings.length} of {mappingReview.totalFindings} sample findings. All logs were checked; required fixes appear first.</p>}
      {findings.length===0?<p className="normalization-pass"><CheckCircle2 size={15}/>Current mapping rules passed the checks applied to this sample.</p>:
        <div className="normalization-finding-summary">
          {[...findingCounts.entries()].map(([code,count])=><div key={code}>
            <strong>{FINDING_LABEL[code]}</strong><span>{count}</span>
            <small>{findings.filter(item=>item.code===code).slice(0,4).map(item=>
              (item.event?'event '+item.event+' · ':'')+item.source+' → '+item.target).join(' | ')}</small>
          </div>)}
        </div>}
      {!blocking.length&&findings.length>0&&<p className="normalization-empty">You can still continue. These notes do not block Create Parser.</p>}
    </section>

    {chosen&&<section className="normalization-comparison" aria-label="Field mapping comparison">
      <div className="normalization-section-head">
        <div><h3>See what will change <HelpTip label="Result preview"
          text="This preview shows the value found in the source log and the Stellar field where that value will appear. Switch events to make sure the mapping works for more than one example."/></h3><p>Check a few events before continuing, especially when the product sends several event types.</p></div>
        <label>Review event
          <select aria-label="Normalization review event" value={chosen.id}
            onChange={event=>setSelected(Math.max(0,(suite?.events??[]).findIndex(item=>item.id===event.target.value)))}>
            {(suite?.events??[]).map(entry=><option value={entry.id} key={entry.id}>Event {entry.line} · {eventStatusLabel(entry.status)}</option>)}
          </select>
        </label>
      </div>
      <div className="normalization-diff-list" aria-label="Field changes only">
        {draft.mappings.map(mapping=>{
          const found=lookupFieldValue(chosen.fields,mapping.source,mapping.sourcePathKind);
          const group=draft.guided?.groups[mapping.id]??'vendor_fields';
          const vendorRoot=chosen.normalized[draft.vendor];
          // A missing vendor namespace means this vendor mapping emitted nothing.
          // Never fall back to an unrelated root field with the same leaf name.
          const afterResult=group==='vendor_fields'
            ?vendorRoot&&typeof vendorRoot==='object'&&!Array.isArray(vendorRoot)
              ?lookupFieldValue(vendorRoot as Record<string,unknown>,mapping.target)
              :{found:false as const}
            :lookupFieldValue(chosen.normalized,mapping.target);
          const after=afterResult.found?afterResult.value:undefined;
          // The destination name is mapping.target, not the enclosing manufacturer
          // namespace. In particular, never present the demo manufacturer as
          // part of a field name while the author has not set their identity.
          const displayTarget=mapping.target;
          return <div key={mapping.id}>
            <strong>{sourceDisplay(mapping.source)}</strong><span>{found.found?displayValue(found.value):'Not present'}</span>
            <ArrowRight size={14}/><strong>{displayTarget}</strong>
            <span>{after===undefined?(pending?'Refreshing preview…':'Not emitted'):displayValue(after)}</span>
          </div>;
        })}
      </div>
      <details className="auto-parser-recipe">
        <summary>See original, fields found, and Stellar output · Full selected-event comparison</summary>
        <div className="auto-parser-preview normalization-full-preview">
          <div><h3>Original log</h3><pre>{chosen.raw}</pre></div>
          <div><h3>Fields Parser Studio found</h3><pre>{JSON.stringify(chosen.fields,null,2)}</pre></div>
          <div><h3>Stellar output preview</h3><pre>{JSON.stringify(chosen.normalized,null,2)}</pre></div>
        </div>
      </details>
    </section>}

    <div className="auto-parser-actions">
      <button type="button" onClick={onBack}><ArrowLeft size={14}/>Back to Review Fields</button>
      <button type="button" className="auto-parser-primary" disabled={pending||!suite||blocking.length>0||requiredMissing||outputScopeBlocked}
        onClick={onContinue}>Create Parser <ArrowRight size={16}/></button>
    </div>
  </section>;
}

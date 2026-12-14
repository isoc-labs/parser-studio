import {useId,useState} from 'react';
import type {SuiteResult} from '../model';
import {lookupFieldValue} from '../fieldPaths';
import {findStellarMetadataField,searchStellarMetadataCatalog} from './stellarMetadataCatalog';

export type OutputGoals=Readonly<Record<string,readonly string[]>>;
export const ALL_OUTPUT_SCOPE='all';
export const outputScopeForType=(name:string)=>'type:'+name;
const EMPTY_GOALS:readonly string[]=[];
export const fieldsForScope=(goals:OutputGoals|undefined,scope=ALL_OUTPUT_SCOPE)=>goals?.[scope]??EMPTY_GOALS;

function hasOutput(value:unknown):boolean{
  return value!==undefined&&value!==null&&
    (typeof value!=='string'||value.trim().length>0)&&
    (!Array.isArray(value)||value.length>0);
}

// Count every event in the applicable sample, even if the source is absent.
export function checkRequiredOutput(events:readonly Pick<SuiteResult['events'][number],'normalized'|'vendorOutputPaths'>[],fields:readonly string[]){
  return fields.map(field=>{
    const missing:number[]=[];
    events.forEach((event,i)=>{
      const found=lookupFieldValue(event.normalized,field);
      if(event.vendorOutputPaths?.includes(field)||!found.found||!hasOutput(found.value))missing.push(i);
    });
    return {field,total:events.length,present:events.length-missing.length,missing};
  });
}

export function hasMissingOutput(suite:SuiteResult|undefined,fields:readonly string[]){
  return fields.length>0&&(!suite?.events.length||
    checkRequiredOutput(suite.events,fields).some(result=>result.missing.length>0));
}

export function hasMissingDraftOutput(suite:SuiteResult|undefined,goals:OutputGoals,typeNames:readonly string[]){
  if(hasMissingOutput(suite,fieldsForScope(goals)))return true;
  return typeNames.some(name=>{
    const fields=fieldsForScope(goals,outputScopeForType(name));
    if(!fields.length)return false;
    const events=suite?.events.filter(event=>event.eventFamily===name)??[];
    return !events.length||checkRequiredOutput(events,fields).some(row=>row.missing.length>0);
  });
}

export default function RequiredOutputReview({suite,fields,onChange,pending=false,standardCount,
  selectEvent,excludedOriginalEvents=0,selectedEventType=false,sourceLines,label='Sample output check'}:{
    suite?:SuiteResult;fields:readonly string[];onChange?:(fields:readonly string[])=>void;
    pending?:boolean;standardCount?:number;selectEvent?:(index:number)=>void;label?:string;
    excludedOriginalEvents?:number;selectedEventType?:boolean;sourceLines?:readonly (number|undefined)[];
  }){
  const suggestions=useId();
  const [input,setInput]=useState('');
  const [example,setExample]=useState<{field:string;index:number}|null>(null);
  const events=suite?.events??[];
  const entry=findStellarMetadataField(input.trim());
  const choices=searchStellarMetadataCatalog(input.trim(),20).filter(field=>field.mappable);
  const parsed=events.filter(event=>event.parseStatus==='FULL').length;
  const output=checkRequiredOutput(events,fields);
  const focused=example&&output.some(row=>row.field===example.field&&row.missing.includes(example.index))
    ?events[example.index]:undefined;
  const sourceLine=example&&(sourceLines?sourceLines[example.index]:focused?.line);
  const hasOriginalLine=excludedOriginalEvents>0&&Boolean(sourceLines);
  function add(){
    if(!onChange||!entry?.mappable||fields.includes(entry.name)||fields.length>=8)return;
    onChange([...fields,entry.name]);
    setInput('');
  }
  function remove(field:string){
    if(example?.field===field)setExample(null);
    onChange?.(fields.filter(item=>item!==field));
  }
  return <section className="normalization-runtime-note required-output-check" aria-label={label}>
    <strong>{label}</strong>
    <div role="status">
      <div>{pending?'Checking sample…':!events.length?'Sample not tested':
        (selectedEventType?'Selected event type parsed: ':excludedOriginalEvents?'Selected sample parsed: ':
          parsed===events.length?'Parsing complete: ':'Parsing incomplete or unverified: ')+parsed+' / '+events.length+' events'}</div>
      {!pending&&excludedOriginalEvents>0&&<div>{excludedOriginalEvents} original {excludedOriginalEvents===1?'event':'events'} excluded.</div>}
      {standardCount===0&&!pending&&events.length>0&&<div>No Stellar standard fields matched in this preview.</div>}
      {fields.length===0?<div>No required fields selected.</div>:
        !pending&&output.map(({field,total,present,missing})=><div key={field}>
          <strong>{field}</strong>{' · '}{total?present+' / '+total+' events':'Not tested'}
          {missing.length>0&&<>{' · Missing in '+missing.length}
            <button type="button" onClick={()=>{setExample({field,index:missing[0]!});selectEvent?.(missing[0]!);}}>
              Review {field} in event {missing[0]!+1}
            </button></>}
        </div>)}
    </div>
    {!pending&&focused&&example&&<section aria-label="Missing output example">
      <strong>{example.field} · event {example.index+1}</strong>
      {typeof sourceLine==='number'&&(hasOriginalLine||sourceLine!==example.index+1)&&
        <small> · {hasOriginalLine?'Original sample line':'Sample line'} {sourceLine}</small>}
      {focused.vendorOutputPaths?.includes(example.field)
        ?<p>A same-named value is preserved as a vendor field, not a Stellar standard field. Review its mapping.</p>
        :<p>Not emitted as a Stellar standard field. Check the original: if the value is present, review its mapping. If it is absent, add a representative example.</p>}
      <details><summary>Compare original and output</summary><pre>{focused.raw}</pre><pre>{JSON.stringify(focused.normalized,null,2)}</pre></details>
    </section>}
    {onChange&&<details>
      <summary>Choose required fields</summary>
      <p>Optional. Check up to eight Stellar fields that must appear in every event in this sample or selected event type.</p>
      <label>Required Stellar field <input list={suggestions} value={input} onChange={event=>setInput(event.target.value)}/></label>
      <datalist id={suggestions}>{choices.map(option=><option key={option.name} value={option.name}/>)}</datalist>
      <button type="button" disabled={!entry?.mappable||fields.includes(entry.name)||fields.length>=8} onClick={add}>Add required field</button>
      {entry?.reason==='NON_SCALAR'&&<p role="status">
        {entry.name} is {entry.documentedTypes[0]?.startsWith('object')?'an object':'a list'}. Choose a single-value field from the suggestions.
      </p>}
      {fields.map(field=><button type="button" key={field} onClick={()=>remove(field)}>Remove required {field}</button>)}
    </details>}
  </section>;
}


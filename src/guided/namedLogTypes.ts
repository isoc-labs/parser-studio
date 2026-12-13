import {requestMultiPassBatchPreview,type MultiPassBatchPreview,type MultiPassRequestOptions,type MultiPassSourcePreview} from './multipassPreviewClient';
import {listSafeLeafPaths} from '../fieldPaths';

export interface NamedLogType {
  id:string;
  name:string;
  sample:string;
}
export interface NamedLogSpan {
  id:string;
  name:string;
  startByte:number;
  endByte:number;
}
export interface NamedLogAssembly {
  source:string;
  spans:NamedLogSpan[];
}
export interface NamedLogValidation {
  ok:boolean;
  issues:string[];
  bytes:number;
}
export interface NamedLogAnalysis {
  id:string;
  name:string;
  events:number;
  parsed:number;
  partial:number;
  rawOnly:number;
  fields:string[];
  boundaryWarning:boolean;
}
export const MAX_NAMED_LOG_TYPES=10;
export const MAX_NAMED_LOG_BYTES=65536;
const encoder=new TextEncoder();
const byteSize=(value:string)=>encoder.encode(value).length;
const SAFE_NAME=/^[^\u0000-\u001f\u007f]{1,64}$/;

export function newNamedLogType(id:string,name:string,sample=''):NamedLogType{
  return {id,name,sample};
}

/** A joined source is a working dataset, not a fabricated on-wire event.
 * Every individual group remains byte-identical; only separators are added.
 */
export function assembleNamedLogs(groups:readonly NamedLogType[]):NamedLogAssembly{
  let source='';
  let size=0;
  const spans:NamedLogSpan[]=[];
  for(const group of groups){
    if(!group.sample.trim())continue;
    // A physical record delimiter may already be supplied by either group.
    // Adding another LF after an existing one fabricates a blank record and
    // invalidates CRI/Docker stream framing. Never trim user-provided bytes.
    if(source.length&&!source.endsWith('\n')&&!group.sample.startsWith('\n')){
      source+='\n';size++;
    }
    const startByte=size;
    source+=group.sample;
    size+=byteSize(group.sample);
    spans.push({id:group.id,name:group.name,startByte,endByte:size});
  }
  return {source,spans};
}

/** File framing is allowed only at a verified start of a named source, not
 * for a U+FEFF anywhere else in the joined working dataset. */
export function namedFileMarkerLines(groups:readonly NamedLogType[]|null,source:string):number[]{
  if(!groups)return [];
  const assembly=assembleNamedLogs(groups);
  if(assembly.source!==source)return [];
  const data=encoder.encode(source);
  const result:number[]=[];
  for(const span of assembly.spans){
    const offset=span.startByte;
    if(offset&&data[offset-1]===10&&data[offset]===0xef&&
       data[offset+1]===0xbb&&data[offset+2]===0xbf){
      let line=1;
      for(let i=0;i<offset;i++)if(data[i]===10)line++;
      result.push(line);
    }
  }
  return result;
}

export async function previewNamedFileGroups(groups:readonly NamedLogType[],source:string,
 options:MultiPassRequestOptions):Promise<Pick<MultiPassBatchPreview,'events'|'separators'>>{
  const assembly=assembleNamedLogs(groups);
  if(!validateNamedLogs(groups).ok||assembly.source!==source)
    throw new Error('Named source identity mismatch.');
  const events:MultiPassBatchPreview['events']=[];
  const separators:MultiPassBatchPreview['separators']=[];
  // Existing same-origin requests verify each exact sample and its source ledger.
  // Caps remain global even though each file has an independent framing context.
  const bytes=encoder.encode(source);
  let offset=0;
  for(const span of assembly.spans){
    if(span.startByte>offset){
      if(span.startByte!==offset+1||bytes[offset]!==10)
        throw new Error('Named source boundary mismatch.');
      separators.push({startByte:offset,endByte:span.startByte,kind:'WHITESPACE'});
    }
    const group=groups.find(item=>item.id===span.id)!;
    const result=await requestMultiPassBatchPreview(group.sample,fetch,options);
    if(events.length+result.eventCount>500)
      throw new Error('NAMED_SAMPLE_EVENT_LIMIT');
    for(const item of result.events)events.push({...item,index:events.length,
      startByte:item.startByte+span.startByte,endByte:item.endByte+span.startByte});
    for(const item of result.separators)separators.push({...item,
      startByte:item.startByte+span.startByte,endByte:item.endByte+span.startByte});
    offset=span.endByte;
  }
  if(offset!==bytes.length)throw new Error('Named source boundary mismatch.');
  return {events,separators};
}

/** Recover a joined-source Docker diagnostic only if each independent sample
 * verifies, with both original Docker records and ordinary JSON present. */
export async function recoverNamedDockerGroups(groups:readonly NamedLogType[],source:string,
 joined:Pick<MultiPassBatchPreview,'events'|'separators'>,
 options:MultiPassRequestOptions):Promise<Pick<MultiPassBatchPreview,'events'|'separators'>>{
  if(groups.length<2||joined.events.length!==1)return joined;
  const event=joined.events[0]!;
  if(event.startByte!==0||event.endByte!==byteSize(source)||
     event.preview.status!=='RAW_ONLY'||event.preview.syntax!=='UNSUPPORTED_SOURCE_CONTAINER'||
     !event.preview.issues.some(issue=>issue==='FRAMING_DOCKER_INCOMPLETE_OR_NON_LF_STREAM'||
       issue==='FRAMING_DOCKER_REQUIRED_FIELDS'))return joined;
  const verified=await previewNamedFileGroups(groups,source,options);
  const isDocker=(item:typeof event)=>item.preview.syntax==='DOCKER_JSON_FILE'&&item.preview.status==='PARTIAL';
  const isJson=(item:typeof event)=>item.preview.syntax==='JSON'&&item.preview.status==='SOURCE_PARSED';
  return verified.events.some(isDocker)&&verified.events.some(isJson)&&
    verified.events.every(item=>isDocker(item)||isJson(item))?verified:joined;
}

export function validateNamedLogs(groups:readonly NamedLogType[]):NamedLogValidation{
  const issues:string[]=[];
  if(groups.length<1||groups.length>MAX_NAMED_LOG_TYPES)
    issues.push('Use 1–10 named log types for one review.');
  const ids=new Set<string>();
  const reserved=new Set(['__proto__','prototype','constructor']);
  const names=new Set<string>();
  groups.forEach((group,index)=>{
    const label='Log type '+(index+1);
    if(!/^[A-Za-z0-9_-]{1,80}$/.test(group.id)||ids.has(group.id)||reserved.has(group.id))
      issues.push(label+': the internal group identity is invalid.');
    ids.add(group.id);
    const name=group.name.trim();
    const folded=name.toLocaleLowerCase('en-US');
    if(!SAFE_NAME.test(name))issues.push(label+': enter a name (up to 64 characters).');
    else if(names.has(folded))issues.push(label+': choose a unique log type name.');
    names.add(folded);
    if(!group.sample.trim())issues.push(label+': paste or upload at least one sample, or remove this type.');
    if(byteSize(group.sample)>MAX_NAMED_LOG_BYTES)
      issues.push(label+': reduce the sample to 64 KiB or less.');
  });
  const bytes=byteSize(assembleNamedLogs(groups).source);
  if(bytes>MAX_NAMED_LOG_BYTES)
    issues.push('The combined sample exceeds 64 KiB. Reduce the log samples.');
  return {ok:issues.length===0,issues,bytes};
}

/** Map verified source UTF-8 byte intervals to user-named groups. A record
 * spanning a synthetic group boundary is never silently assigned to a type.
 * Group names cannot act as event-type routing or parser predicates.
 */
export function analyzeNamedLogs(
  groups:readonly NamedLogType[],
  events:readonly {startByte:number;endByte:number;preview:MultiPassSourcePreview}[],
):{groups:NamedLogAnalysis[];unassigned:number}{
  const spans=assembleNamedLogs(groups).spans;
  const result=groups.map(group=>({
    id:group.id,name:group.name,events:0,parsed:0,partial:0,rawOnly:0,
    fields:[] as string[],boundaryWarning:false,
  }));
  const unique=result.map(()=>new Set<string>());
  let unassigned=0;
  for(const event of events){
    const found=spans.findIndex(span=>event.startByte>=span.startByte&&
      event.endByte<=span.endByte&&event.endByte>event.startByte);
    if(found<0){
      unassigned++;
      for(const [index,span] of spans.entries()){
        if(event.endByte>span.startByte&&event.startByte<span.endByte)
          result[index]!.boundaryWarning=true;
      }
      continue;
    }
    const summary=result.find(entry=>entry.id===spans[found]!.id);
    if(!summary){unassigned++;continue;}
    summary.events++;
    if(event.preview.status==='SOURCE_PARSED')summary.parsed++;
    else if(event.preview.status==='PARTIAL')summary.partial++;
    else summary.rawOnly++;
    if(event.preview.status!=='SOURCE_PARSED')continue;
    for(const path of listSafeLeafPaths(event.preview.fields,101))
      if(path.length<=128&&unique[found]!.size<100)unique[found]!.add(path);
  }
  result.forEach((group,index)=>{group.fields=[...unique[index]!].sort();});
  return {groups:result,unassigned};
}

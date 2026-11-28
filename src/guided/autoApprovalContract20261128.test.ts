import {describe,expect,it} from 'vitest';
import type {SuiteResult} from '../model';
import {suggestNormalizationCandidatesFromSuite,valueFitsNormalizationTarget,VALUE_DOMAINS as ENGINE_DOMAINS} from './normalizationCandidates';
import {findStellarMetadataField} from './stellarMetadataCatalog';
import {readFileSync} from 'node:fs';
import {createDraft} from '../model';
import {preview} from '../parser';
import {analyzeLogEnvelopes,assessEnvelopeCompilation} from './autoParserEnvelope';
import {prepareAutoParserDraft} from './autoParserDraft';
import type {BackendCapabilities} from './backendCapabilities';
import corpus from '../../contracts/conformance-cases.v1.json';
import policy from '../../runtime/multipass/semantic-policy.v1.json';

// Independent audit of 2026-11-28: a listed field was approved from its name and its data type alone
// (srcmac "not-a-mac-1", vlan 5001). The contract of automatic approval:
//
//   approved target AND established source meaning AND valid source context AND valid data type
//   AND valid value domain AND no semantic conflict
//
// The fields below are written here on purpose and are not read from the policy file: listing one more field is
// an owner decision and has to change this test, the corpus and the policy together. A field stays on the list
// only while a value outside its domain can be told from a value inside it by the shared value contract.
const RETAINED=['srcip','dstip','srcport','dstport','proto','proto_name','action','timestamp'];
const NOT_AUTOMATIC=['srcmac','vlan','url','username','rule.name'];
/** The value domains the shared value contract can check. A data type (string, integer) is not one of them. */
const VALUE_DOMAINS=['ip-address','transport-port','ip-protocol-number','ip-protocol-name','security-disposition',
  'timestamp-with-zone'];
const contract=corpus.autoApprovalContract;
type Case=(typeof contract.cases)[number];
/** The complete set of official mappings the product would apply by itself for a JSON sample. */
function automatic(records:readonly unknown[]):Record<string,string>{
  const suite={events:records.map(fields=>({fields,effectiveFormat:'json'}))} as unknown as SuiteResult;
  return Object.fromEntries(suggestNormalizationCandidatesFromSuite(suite,[])
    .filter(candidate=>candidate.confidence==='HIGH'&&candidate.safeForBulk)
    .map(candidate=>[candidate.source,candidate.target]));
}

describe('automatic approval contract, final closure 2026-11-28',()=>{
  it('the policy lists the retained fields only, each with a value domain the shared contract can check',()=>{
    expect(Object.keys(policy.autoApprovedTargets).sort()).toEqual([...RETAINED].sort());
    for(const [name,entry] of Object.entries(policy.autoApprovedTargets))
      expect(VALUE_DOMAINS,name).toContain((entry as {valueDomain?:string}).valueDomain);
    for(const name of NOT_AUTOMATIC)expect(Object.keys(policy.autoApprovalDeclined),name).toContain(name);
    // No alias table may lead to a field that is not approved automatically.
    expect([...new Set([...Object.values(policy.normalizationAliases),...Object.values(policy.explicitPortSourceAliases)])]
      .filter(target=>!RETAINED.includes(target))).toEqual([]);
  });
  it('the corpus states the same contract and, for every retained field, a valid, an invalid and an ambiguous sample',()=>{
    expect(contract.retained).toEqual(RETAINED);
    expect(contract.notAutomatic).toEqual(NOT_AUTOMATIC);
    const kinds=(field:string)=>new Set(contract.cases.filter(item=>item.field===field).map(item=>item.kind));
    for(const field of RETAINED)expect([...kinds(field)].sort(),field).toEqual(['ambiguous','invalid','valid']);
    for(const field of NOT_AUTOMATIC)expect(kinds(field).size,field).toBeGreaterThan(0);
    expect(new Set(contract.cases.map(item=>item.id)).size).toBe(contract.cases.length);
    // An invalid sample of a retained field and every sample of a field that is not automatic allow nothing
    // for that field; a valid sample of a retained field allows it.
    for(const item of contract.cases){
      const targets=Object.values(item.official as Record<string,string>);
      if(RETAINED.includes(item.field)&&item.kind==='valid')expect(targets,item.id).toContain(item.field);
      if(item.kind==='invalid'||NOT_AUTOMATIC.includes(item.field))expect(targets,item.id).not.toContain(item.field);
      expect(targets.filter(target=>!RETAINED.includes(target)),item.id).toEqual([]);
    }
  });
  it('the engine checks exactly the domains a policy entry may name',()=>{
    expect([...ENGINE_DOMAINS.keys()].sort()).toEqual([...VALUE_DOMAINS].sort());
  });
  // The domain decides the approval; the mapping it creates is then validated like any other mapping
  // (valueFitsNormalizationTarget, the check the preview and the generated parser share). A value the domain
  // accepts must be one that check accepts, or an approved mapping would fail its own sample.
  it('accepts no value that the shared check of the resulting mapping refuses',()=>{
    let checked=0;
    for(const item of contract.cases)for(const [source,target] of Object.entries(item.official as Record<string,string>)){
      const domain=(policy.autoApprovedTargets as Record<string,{valueDomain:string}>)[target]!.valueDomain;
      const type=findStellarMetadataField(target)!.mappingType!;
      for(const record of item.records as Record<string,unknown>[]){
        const value=source.split('.').reduce<unknown>((node,key)=>(node as Record<string,unknown>|undefined)?.[key],record)
          ??record[source];
        if(value===undefined)continue;
        expect(ENGINE_DOMAINS.get(domain)!(value),item.id+' '+source).toBe(true);
        expect(valueFitsNormalizationTarget(target,type,value),item.id+' '+source).toBe(true);
        checked++;
      }
    }
    expect(checked).toBeGreaterThan(20);
  });
  it.each(contract.cases as Case[])('$id ($kind): exactly the official fields the specification allows',item=>{
    expect(automatic(item.records),item.spec).toEqual(item.official);
  });
  // The same contract on the path the user takes: the Auto Parser draft, which the screen shows and the generated
  // parser is written from. Found by the browser test of 2026-11-28: of two time fields the one named timestamp
  // became official there, because the vendor field the draft had just named "timestamp" hid the competitor.
  const cap=JSON.parse(readFileSync('tests/fixtures/vendor-holdout-capabilities-20261116.json','utf8')) as BackendCapabilities;
  it.each(contract.cases as Case[])('$id ($kind): the Auto Parser draft maps exactly the same official fields',item=>{
    const raw=item.records.map(record=>JSON.stringify(record)).join('\n');
    const draft=createDraft(),ledger=analyzeLogEnvelopes(raw,'single-line');
    const prepared=prepareAutoParserDraft(raw,draft,preview(raw,draft),ledger,assessEnvelopeCompilation(ledger,cap));
    expect(prepared.ok,item.id).toBe(true);
    if(!prepared.ok)return;
    const official=Object.fromEntries(prepared.draft.mappings
      .filter(mapping=>prepared.draft.guided?.groups[mapping.id]!=='vendor_fields').map(mapping=>[mapping.source,mapping.target]));
    expect(official,item.spec).toEqual(item.official);
  });
});

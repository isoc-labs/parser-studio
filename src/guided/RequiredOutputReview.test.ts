import {describe,it,expect} from 'vitest';
import {checkRequiredOutput} from './RequiredOutputReview';
import {createDraft,type ParserDraft} from '../model';
import {preview} from '../parser';

describe('required sample output coverage',()=>{
  it('counts events with no value and does not promote a same-named vendor field',()=>{
    const result=checkRequiredOutput([
      {normalized:{srcip:'192.0.2.1',srcport:0}},
      {normalized:{Vendor:{srcip:'192.0.2.2'},srcport:null}},
      {normalized:{srcip:' ',srcport:443}},
    ],['srcip','srcport']);
    expect(result).toEqual([
      {field:'srcip',total:3,present:1,missing:[1,2]},
      {field:'srcport',total:3,present:2,missing:[1]},
    ]);
  });
  it('uses emitted path provenance when the vendor and Stellar namespaces overlap',()=>{
    const values={file:{hash:{sha256:'a'.repeat(64),md5:'b'.repeat(32)}}};
    expect(checkRequiredOutput([
      {normalized:values,vendorOutputPaths:['file.hash.sha256']},
      {normalized:values},
    ],['file.hash.sha256','file.hash.md5'])).toEqual([
      {field:'file.hash.sha256',total:2,present:1,missing:[0]},
      {field:'file.hash.md5',total:2,present:2,missing:[]},
    ]);
  });
  it('checks the origin of preserved and enriched values from the actual parser preview',()=>{
    const base=createDraft();
    const vendorHash='a'.repeat(64);
    const officialHash='b'.repeat(32);
    const raw=JSON.stringify({hash:{sha256:vendorHash},sourceMd5:officialHash});
    const retained=preview(raw,{...base,vendor:'file',format:'json',mappings:[],preserveUnmapped:true});
    expect(retained.events[0]?.normalized).toMatchObject({file:{hash:{sha256:vendorHash}}});
    expect(checkRequiredOutput(retained.events,['file.hash.sha256'])[0]?.present).toBe(0);

    const draft:ParserDraft={...base,vendor:'file',format:'json',
      mappings:[{id:'official-md5',source:'sourceMd5',target:'file.hash.md5',type:'string'}],
      guided:{...base.guided!,groups:{'official-md5':'ns_fields'},enrichment:[
        {id:'vendor-hash',operator:'set_const',source:'',target:'file.hash.sha256',value:vendorHash},
      ]}};
    const enriched=preview(raw,draft);
    expect(enriched.events[0]?.normalized).toMatchObject({file:{hash:{sha256:vendorHash,md5:officialHash}}});
    expect(checkRequiredOutput(enriched.events,['file.hash.sha256','file.hash.md5']).map(field=>field.present)).toEqual([0,1]);
    const rolledBack=preview(raw,{...draft,guided:{...draft.guided!,enrichment:[
      ...draft.guided!.enrichment!,
      {id:'bad-copy',operator:'copy',source:'missing',target:'file.hash.sha1',value:''},
    ]}});
    expect(rolledBack.events[0]?.normalized).toMatchObject({file:{hash:{md5:officialHash}}});
    expect(rolledBack.events[0]?.vendorOutputPaths??[]).toEqual([]);
    expect(checkRequiredOutput(rolledBack.events,['file.hash.sha256','file.hash.md5']).map(field=>field.present)).toEqual([0,1]);
  });
  it('distinguishes zero evidence from a complete sample and keeps false values',()=>{
    expect(checkRequiredOutput([],['test.flag'])).toEqual([{field:'test.flag',total:0,present:0,missing:[]}]);
    expect(checkRequiredOutput([{normalized:{test:{flag:false}}}],['test.flag'])[0]?.present).toBe(1);
  });
});

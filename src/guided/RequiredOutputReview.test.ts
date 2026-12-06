import {describe,it,expect} from 'vitest';
import {checkRequiredOutput} from './RequiredOutputReview';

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
  it('distinguishes zero evidence from a complete sample and keeps false values',()=>{
    expect(checkRequiredOutput([],['test.flag'])).toEqual([{field:'test.flag',total:0,present:0,missing:[]}]);
    expect(checkRequiredOutput([{normalized:{test:{flag:false}}}],['test.flag'])[0]?.present).toBe(1);
  });
});

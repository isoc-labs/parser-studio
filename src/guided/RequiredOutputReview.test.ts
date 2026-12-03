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
  it('distinguishes zero evidence from a complete sample and keeps false values',()=>{
    expect(checkRequiredOutput([],['test.flag'])).toEqual([{field:'test.flag',total:0,present:0,missing:[]}]);
    expect(checkRequiredOutput([{normalized:{test:{flag:false}}}],['test.flag'])[0]?.present).toBe(1);
  });
});

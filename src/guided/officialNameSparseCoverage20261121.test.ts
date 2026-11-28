import {describe,expect,it} from 'vitest';
import type {SuiteResult} from '../model';
import {suggestNormalizationCandidatesFromSuite} from './normalizationCandidates';

function suite(...fields:Record<string,unknown>[]):SuiteResult{
  return {events:fields.map(value=>({fields:value}))} as unknown as SuiteResult;
}
function candidateRead(format:string,target:string,...fields:Record<string,unknown>[]){
  const read={events:fields.map(value=>({fields:value,effectiveFormat:format}))} as unknown as SuiteResult;
  return suggestNormalizationCandidatesFromSuite(read,[]).filter(item=>item.target===target)[0];
}
function candidate(target:string,...fields:Record<string,unknown>[]){
  const found=suggestNormalizationCandidatesFromSuite(suite(...fields),[]).filter(item=>item.target===target);
  expect(found.length,'candidates for '+target).toBeLessThanOrEqual(1);
  return found[0];
}
const traffic={srcip:'10.1.10.25',dstip:'142.250.196.14',srcport:51544,dstport:443,proto:6,action:'accept'};
const web={srcip:'10.1.10.31',dstip:'198.51.100.80',srcport:50211,dstport:80,proto:6,url:'http://bad.example.net/a'};
const system={srcip:'10.1.10.2',dstip:'10.1.10.1',logdesc:'Admin login successful'};

describe('a source named as its official Stellar field in a sample of several record families',()=>{
  it('is approved although some record families do not carry it',()=>{
    for(const target of ['srcport','dstport','proto'])
      expect(candidate(target,traffic,web,system),target).toMatchObject({source:target,confidence:'HIGH',safeForBulk:true});
    expect(candidate('srcport',traffic,web,system)).toMatchObject({observed:2,total:3});
    // 2026-11-28 (independent audit of 6eba603, F-01): url left the list (below); the web record keeps it under its own name.
    expect(candidate('url',traffic,web,system)).toBeUndefined();
  });

  it('is approved inside a container as well (generic.kv.dstport)',()=>{
    const wrap=(kv:Record<string,unknown>)=>({generic:{kv}});
    expect(candidateRead('generic_structural','dstport',wrap(traffic),wrap(web),wrap(system)))
      .toMatchObject({source:'generic.kv.dstport',confidence:'HIGH',safeForBulk:true});
    // The same path in a JSON log is an object of the log, and a path alone does not say which it is: a name
    // inside an object of the record is not proposed at all (default deny, 2026-11-28).
    expect(candidateRead('json','dstport',wrap(traffic),wrap(web),wrap(system))).toBeUndefined();
    expect(candidate('dstport',wrap(traffic),wrap(web),wrap(system))).toBeUndefined();
  });

  it('stays a review proposal when one of its values does not fit the field',()=>{
    expect(candidate('dstport',traffic,{...web,dstport:'http'},system)).toMatchObject({confidence:'REVIEW',safeForBulk:false});
    expect(candidate('dstport',traffic,{...web,dstport:70000},system)).toMatchObject({confidence:'REVIEW',safeForBulk:false});
  });

  it('never approves a port beside a protocol that is not TCP or UDP',()=>{
    const icmp={srcip:'10.1.10.9',dstip:'10.1.10.1',srcport:8,dstport:0,proto:1};
    expect(candidate('srcport',traffic,icmp,system)).toMatchObject({confidence:'REVIEW',safeForBulk:false});
    expect(candidate('dstport',traffic,icmp,system)).toMatchObject({confidence:'REVIEW',safeForBulk:false});
  });

  it('never approves a translated port whatever its coverage',()=>{
    expect(candidate('srcport',{nat:{srcport:40000},proto:6},system)).toBeUndefined();
  });

  it('keeps a reviewed abbreviation a review proposal when a record family lacks it',()=>{
    const abbreviated={src:'10.1.10.25',dst:'142.250.196.14',dpt:443,spt:51544,proto:6};
    for(const target of ['srcip','dstip','srcport','dstport'])
      expect(candidate(target,abbreviated,{logdesc:'Admin login successful'}),target)
        .toMatchObject({confidence:'REVIEW',safeForBulk:false});
    // Present in every event, the same abbreviations are approved as before.
    for(const target of ['srcip','dstip','srcport','dstport'])
      expect(candidate(target,abbreviated,{...abbreviated,src:'10.1.10.26'}),target).toMatchObject({confidence:'HIGH'});
  });
});

describe('Zeek conn.log endpoint columns',()=>{
  const conn=(overrides:Record<string,unknown>={})=>({ts:1731719701.123456,uid:'CHhAvVGS1DHFjwGM9',
    'id.orig_h':'10.1.10.25','id.orig_p':51544,'id.resp_h':'142.250.196.14','id.resp_p':443,proto:'tcp',
    service:'ssl',conn_state:'SF',...overrides});

  it('maps originator and responder to source and destination',()=>{
    const events=[conn(),conn({'id.orig_h':'203.0.113.77','id.orig_p':40022,'id.resp_h':'10.1.10.9','id.resp_p':22,proto:'udp'})];
    expect(candidate('srcip',...events)).toMatchObject({source:'id.orig_h',confidence:'HIGH'});
    expect(candidate('dstip',...events)).toMatchObject({source:'id.resp_h',confidence:'HIGH'});
    expect(candidate('srcport',...events)).toMatchObject({source:'id.orig_p',confidence:'HIGH'});
    expect(candidate('dstport',...events)).toMatchObject({source:'id.resp_p',confidence:'HIGH'});
  });

  it('does not take the ICMP type and code columns for ports',()=>{
    const events=[conn(),conn({proto:'icmp','id.orig_p':8,'id.resp_p':0})];
    expect(candidate('srcport',...events)).toMatchObject({confidence:'REVIEW',safeForBulk:false});
    expect(candidate('dstport',...events)).toMatchObject({confidence:'REVIEW',safeForBulk:false});
    expect(candidate('srcip',...events)).toMatchObject({confidence:'HIGH'});
  });
});

describe('a source field called proto',()=>{
  it('is the protocol name when it holds documented protocol names',()=>{
    expect(candidate('proto_name',{proto:'tcp'},{proto:'UDP'})).toMatchObject({source:'proto',confidence:'HIGH'});
    expect(candidate('proto',{proto:'tcp'},{proto:'UDP'})).toBeUndefined();
  });
  it('is the protocol number when it holds numbers',()=>{
    expect(candidate('proto',{proto:6},{proto:'17'})).toMatchObject({source:'proto',confidence:'HIGH'});
    expect(candidate('proto_name',{proto:6},{proto:'17'})).toBeUndefined();
  });
  it('is neither when it holds an application label or a mix',()=>{
    expect(candidate('proto',{proto:'https'},{proto:'ssh'})).toMatchObject({confidence:'REVIEW',safeForBulk:false});
    expect(candidate('proto_name',{proto:'https'},{proto:'ssh'})).toBeUndefined();
    expect(candidate('proto',{proto:'tcp'},{proto:6})).toMatchObject({confidence:'REVIEW',safeForBulk:false});
  });
});

describe('official names whose meaning differs between vendors keep the full-coverage rule',()=>{
  it('does not approve a sparse severity, type-like or hash field by its name alone',()=>{
    const alarm={srcip:'10.0.1.2',dstip:'81.2.69.192',severity:4,md5:'69630e4574ec6798239b091cda43dca0',path:'/eicar.com.txt'};
    const flow={srcip:'10.0.1.3',dstip:'81.2.69.193'};
    for(const target of ['severity','md5','path']){
      const found=candidate(target,alarm,flow);
      if(found)expect(found,target).toMatchObject({confidence:'REVIEW',safeForBulk:false});
    }
  });
});

describe('Junos structured data read with underscore names',()=>{
  const flow=(overrides:Record<string,unknown>={})=>({junos_sd:{source_address:'10.0.0.1',source_port:'37233',
    destination_address:'67.43.156.13',destination_port:'161',protocol_id:'17',icmp_type:'0',...overrides}});
  const read=(target:string,...events:Record<string,unknown>[])=>candidateRead('generic_structural',target,...events);
  it('maps the addresses and the protocol number like the hyphenated spelling',()=>{
    const events=[flow(),flow({source_address:'10.0.0.2',protocol_id:'6'})];
    expect(read('srcip',...events)).toMatchObject({source:'junos_sd.source_address',confidence:'HIGH'});
    expect(read('dstip',...events)).toMatchObject({source:'junos_sd.destination_address',confidence:'HIGH'});
    expect(read('proto',...events)).toMatchObject({source:'junos_sd.protocol_id',confidence:'HIGH'});
    // The same object in a JSON log is an object of the log.
    expect(candidateRead('json','srcip',...events)).toBeUndefined();
  });
  // The policy does not list icmp_type (default deny, 2026-11-28): the value means something only in an ICMP
  // event, and the earlier check for a zero-filled value knew the protocol field of this reader only.
  it('does not propose an ICMP type, zero-filled on a TCP or UDP session or real on an ICMP session',()=>{
    expect(read('icmp_type',flow(),flow({protocol_id:'6'}))).toBeUndefined();
    expect(read('icmp_type',flow({protocol_id:'1',icmp_type:'8'}),flow({protocol_id:'1',icmp_type:'0'}))).toBeUndefined();
  });
});

// Found by the independent audit of 2026-11-21 (F3-F6, F9). Each of these was approved by the first version of
// the sparse rule; none of them may be.
describe('what the sparse rule must not approve',()=>{
  const system={logdesc:'Admin login successful'};
  const review=(target:string,...events:Record<string,unknown>[])=>{
    const found=candidate(target,...events);
    if(found)expect(found,target).toMatchObject({confidence:'REVIEW',safeForBulk:false});
  };
  it('a port of an ICMP record whose protocol field has another name, another container, or is missing',()=>{
    const tcp=(name:string)=>({srcip:'10.0.0.1',dstip:'93.184.216.34',[name]:6,srcport:51234,dstport:443});
    for(const name of ['ipproto','ip_proto','l4proto','protocol_name','protocol_id']){
      const icmp={srcip:'10.0.0.1',dstip:'8.8.8.8',[name]:name==='protocol_name'?'icmp':1,srcport:8,dstport:0};
      review('srcport',tcp(name),icmp,system);
      review('dstport',tcp(name),icmp,system);
    }
    review('srcport',{srcport:8,dstport:0},system);
    review('srcport',{flow:{srcport:8},net:{proto:'icmp'}},system);
    // FortiGate writes the translated source port as transport=<port>: that field is not protocol evidence, and
    // the ports of such a record are still approved through its proto.
    expect(candidate('srcport',{srcport:51544,dstport:443,proto:6,transport:51544},system)).toMatchObject({confidence:'HIGH'});
    // With TCP or UDP named by every record that has the port, the approval stands.
    expect(candidate('srcport',tcp('ipproto'),{...tcp('ipproto'),ipproto:17},system)).toMatchObject({confidence:'HIGH'});
  });
  it('an explicit port label that only some events carry',()=>{
    review('srcport',{'source-port':'12','destination-port':'2048','protocol-id':'1'},system);
    review('srcport',{'source-port':'51234','destination-port':'443','protocol-id':'6'},system);
  });
  it('Zeek id.orig_p and id.resp_p without a TCP or UDP proto (weird.log: ICMP type and code)',()=>{
    const weird={ts:1763719200.1,'id.orig_h':'192.168.1.10','id.orig_p':8,'id.resp_h':'8.8.8.8','id.resp_p':0,name:'bad_ICMP_checksum'};
    review('srcport',weird,{...weird,'id.orig_p':51234,'id.resp_p':443,name:'data_before_established'});
    review('dstport',weird,{...weird,'id.orig_p':51234,'id.resp_p':443,name:'data_before_established'});
  });
  it('a translated or outer endpoint inside a nested object',()=>{
    for(const container of ['xlate','nat','outer','tunnel']){
      const nested={client_addr:'10.0.0.1',[container]:{srcip:'203.0.113.5',srcport:40002,dstip:'93.184.216.34',dstport:443},proto:6};
      for(const target of ['srcip','dstip','srcport','dstport'])review(target,nested,system);
    }
  });
  // 2026-11-28 (independent audit of 6eba603, F-01): the earlier rule approved a field called url when its values looked like a URL
  // (a scheme or a leading slash). That is a guess about the text, not a check of a domain: RFC 3986 also allows
  // a relative reference without a slash, and a vendor writes a category or a list name under the same key. The
  // policy does not list url; whatever the field holds, it is not proposed.
  it('a field called url, whatever it holds',()=>{
    expect(candidate('url',{url:'http://example.com/a'},{url:'category-db-2026.11'},system)).toBeUndefined();
    for(const value of ['update-server-list','10','Malicious Websites','not-a-url-1'])
      expect(candidate('url',{url:value},system),value).toBeUndefined();
    expect(candidate('url',{url:'http://example.com/a'},{url:'/index.html'},system)).toBeUndefined();
    expect(candidate('url',{url:'https://a.example/x'},{url:'https://b.example/y'})).toBeUndefined();
  });
});

// Re-audit of 2026-11-21 (N2, N3, N4).
describe('guards of the sparse rule that the re-audit found incomplete',()=>{
  const system={logdesc:'Admin login successful'};
  it('does not take a JSON object called fields, kv or body for a reader container',()=>{
    for(const name of ['fields','kv','body']){
      const nat={client_addr:'10.0.0.1',proto:6,[name]:{srcip:'203.0.113.5',srcport:40002,dstip:'93.184.216.34',dstport:443}};
      for(const target of ['srcip','dstip','srcport','dstport'])
        expect(candidateRead('json',target,nat,system)?.confidence??'REVIEW',name+'.'+target).toBe('REVIEW');
    }
    const deep={xlate:{fields:{srcip:'203.0.113.5',srcport:40002}},proto:6};
    expect(candidateRead('json','srcip',deep,system)?.confidence??'REVIEW').toBe('REVIEW');
    expect(candidateRead('generic_structural','srcip',deep,system)?.confidence??'REVIEW').toBe('REVIEW');
  });
  it('reads protocol evidence in the object that holds the port, in the same event',()=>{
    const nested=(port:number,inner:Record<string,unknown>)=>({proto:6,body:{srcport:port,dstport:0,...inner}});
    expect(candidateRead('syslog_rfc3164','srcport',nested(8,{kind:'icmp-echo'}),system)?.confidence??'REVIEW').toBe('REVIEW');
    expect(candidateRead('syslog_rfc3164','srcport',nested(51234,{proto:'tcp'}),system)).toMatchObject({confidence:'HIGH'});
    expect(candidate('srcport',{srcport:51234,proto:6},{srcport:8},system)).toMatchObject({confidence:'REVIEW'});
  });
  it('does not count a placeholder as coverage',()=>{
    const events=[{srcport:51234,dstport:443,service:'HTTPS'},{srcport:8,dstport:0,service:'PING'},
      {srcport:'-',dstport:'-',service:'-'}];
    expect(candidate('srcport',...events)).toMatchObject({confidence:'REVIEW',safeForBulk:false});
    expect(candidate('dstport',...events)).toMatchObject({confidence:'REVIEW',safeForBulk:false});
  });
  it('sees a protocol field whose name is written in another case',()=>{
    const tcp={SrcIP:'10.0.0.1',Protocol:'TCP',SrcPort:51234,DstPort:443};
    expect(candidate('srcport',tcp,{...tcp,Protocol:'ICMP',SrcPort:8,DstPort:0})).toMatchObject({confidence:'REVIEW'});
    expect(candidate('srcport',tcp,{...tcp,Protocol:'udp'})).toMatchObject({confidence:'HIGH'});
  });
  it('pins every protocol field name with a positive and a negative record',()=>{
    for(const name of ['protocol-id','protocol_id','protocol','proto','proto_name','protocol_name','ipproto','ip_proto','l4proto']){
      expect(candidate('srcport',{srcport:51234,[name]:'tcp'},system),name).toMatchObject({confidence:'HIGH'});
      expect(candidate('srcport',{srcport:8,[name]:'icmp'},system),name).toMatchObject({confidence:'REVIEW'});
    }
  });
  it('never approves a sparse endpoint under a translated segment of a reader container',()=>{
    const read={generic:{kv:{proto:6}},nat:{kv:{srcip:'203.0.113.5',srcport:40002,proto:6}}};
    expect(candidateRead('generic_structural','srcip',read,{generic:{kv:{note:'x'}}})?.confidence??'REVIEW').toBe('REVIEW');
  });
});

// Owner decision 2026-11-28 (default deny): the policy does not list hostname. A name does not say which host is
// meant - the sender in a Syslog header, the host an HTTP request asked for, a device, an endpoint - and the 7.0
// dictionary defines the field for one source only ("The host name (Linux Audit)."). The earlier rules decided it
// from the values of the record (independent audits F-05, F-06, F-07, G-04, G-08, E2E T13); their samples are
// kept here: none of them is proposed, whichever host it holds.
describe('a host field is never proposed as the official hostname from its name',()=>{
  const hosts=(format:string|undefined,...events:Record<string,unknown>[])=>suggestNormalizationCandidatesFromSuite(
    {events:events.map(fields=>({fields,...(format?{effectiveFormat:format}:{})}))} as unknown as SuiteResult,[])
    .filter(item=>item.target==='hostname'||/host/iu.test(item.source)).map(item=>[item.source,item.target]);
  it('the host an HTTP request asked for',()=>{
    expect(hosts('json',{ts:1763719200.1,uid:'CmES5u32sYpV7JYN',method:'GET',host:'example.com',uri:'/index.html',status_code:200})).toEqual([]);
    expect(hosts('json',{remote_addr:'10.0.0.5',host:'shop.example.com',request:'GET /cart HTTP/1.1',status:200})).toEqual([]);
    expect(hosts('json',{event_type:'http',http:{hostname:'example.com',url:'/index.html',http_method:'GET'}})).toEqual([]);
    expect(hosts('json',{hostname:'example.com',method:'GET',uri:'/',status_code:200})).toEqual([]);
    expect(hosts('json',{client:'10.0.0.5',host:'example.com',url:'http://example.com/a',status:200})).toEqual([]);
  });
  it('the name of a device or an endpoint',()=>{
    expect(hosts('json',{host:'fw01',msg:'link up'},{host:'fw02',msg:'link down'})).toEqual([]);
    expect(hosts('json',{hostname:'WS-FINANCE-023',user:'bob'})).toEqual([]);
    expect(hosts('kv',{device_name:'edge-01',action:'deny'},{device_name:'edge-02',action:'allow'})).toEqual([]);
    expect(hosts('json',{host_name:'edge-01',url:'https://shop.example.invalid/login'})).toEqual([]);
    expect(hosts('json',{agent:{hostname:'collector-7'},message:'pipeline started'})).toEqual([]);
  });
  it('the host of a Syslog header',()=>{
    expect(hosts('syslog_rfc5424',{syslog_hostname:'web01',body:{method:'GET',host:'example.com',uri:'/'}})).toEqual([]);
    expect(hosts('generic_structural',{syslog:{hostname:'web01'},generic:{kv:{method:'GET',host:'example.com',uri:'/'}}})).toEqual([]);
    const header={month:'May',day:'10',time:'15:19:06',hostname:'WatchGuard-Firebox',app_tag:'firewall[10]',pri:'142'};
    expect(hosts('generic_structural',{watchguard_header:header,watchguard:{kv:{msg_id:'3000-0148',disposition:'Allow'}}})).toEqual([]);
  });
});

// Independent audit of 2026-11-21, F-03 and F-04: 714d272 looked for the protocol in the object that holds the
// port and compared whole key names, so a literal dotted key and a structured protocol field said nothing.
describe('protocol evidence beside a port',()=>{
  // Default deny, 2026-11-28: a literal key written with a prefix ("flow.sport") is an attribute of what the
  // prefix names, like a member of an object; the name does not stand for the record and is not proposed.
  it('does not propose a literal dotted key written with a prefix, whatever protocol the record names',()=>{
    const mixed=[{'flow.src':'10.0.0.1','flow.dst':'10.0.0.2','flow.sport':51234,'flow.dport':443,'flow.proto':'tcp'},
      {'flow.src':'10.0.0.3','flow.dst':'8.8.8.8','flow.sport':8,'flow.dport':0,'flow.proto':'icmp'}];
    const transport=[{'flow.sport':51234,'flow.dport':443,'flow.proto':'tcp'},{'flow.sport':53001,'flow.dport':53,'flow.proto':'udp'}];
    for(const events of [mixed,transport,[{'net.sport':8,'net.dport':0,'net.protocol':1}]])
      for(const format of ['json','kv',undefined])expect(suggestNormalizationCandidatesFromSuite(
        {events:events.map(fields=>({fields,...(format?{effectiveFormat:format}:{})}))} as unknown as SuiteResult,[])).toEqual([]);
  });
  it('reads a protocol field that holds an object or a list',()=>{
    const icmp={src:'10.0.0.1',dst:'10.0.0.2',sport:8,dport:0,protocol:{name:'icmp',number:1}};
    expect(candidate('srcport',icmp,icmp)).toMatchObject({confidence:'REVIEW'});
    expect(candidate('srcport',{...icmp,protocol:['icmp']})).toMatchObject({confidence:'REVIEW'});
    // An empty object says nothing, exactly as a null field does.
    expect(candidate('srcport',{...icmp,protocol:{}})?.confidence).toBe(candidate('srcport',{...icmp,protocol:null})?.confidence);
    expect(candidate('srcport',{...icmp,protocol:{name:null}})?.confidence).toBe(candidate('srcport',{...icmp,protocol:null})?.confidence);
    const tcp={src:'10.0.0.1',dst:'10.0.0.2',sport:51234,dport:443,protocol:{name:'tcp',number:6}};
    expect(candidate('srcport',tcp,tcp)).toMatchObject({confidence:'HIGH'});
  });
});

describe('a literal dotted key inside the body of a Syslog record',()=>{
  const body=(kv:Record<string,unknown>)=>({syslog_hostname:'fw01',body:kv});
  it('is not proposed either: body.flow.sport is two levels below the record',()=>{
    const icmp=body({'flow.src':'10.0.0.3','flow.dst':'8.8.8.8','flow.sport':8,'flow.dport':0,'flow.proto':'icmp'});
    const tcp=body({'flow.src':'10.0.0.1','flow.dst':'10.0.0.2','flow.sport':51234,'flow.dport':443,'flow.proto':'tcp'});
    expect(candidateRead('syslog_rfc3164','srcport',tcp,icmp)).toBeUndefined();
    expect(candidateRead('syslog_rfc3164','srcport',tcp,tcp)).toBeUndefined();
    // A name directly in the body is the record's.
    const plain=body({sport:51234,dport:443,proto:'tcp'});
    expect(candidateRead('syslog_rfc3164','srcport',plain,plain)).toMatchObject({source:'body.sport',confidence:'HIGH'});
  });
});

import {test,expect} from '@playwright/test';

const message='<134>1 2026-12-03T08:05:00Z host demo 42 evt - action=deny user="한국🚦"';
const prefix=Buffer.byteLength(message,'utf8')+' ';
const gelf=(text:string)=>JSON.stringify({version:'1.1',host:'fixture-host',short_message:text,level:3});
const streams=[
  {title:'RFC7464 keeps an invalid JSON record and its neighbors in the original blocked stream',
    issue:'FRAMING_JSON_SEQ_RECORD_INVALID', explanation:'A JSON sequence record contains invalid JSON',
    raw:'\x1e{"action":"deny","message":"검증 🌐"}\n\x1e{"action":}\n\x1e{"action":"allow","message":"다음"}\n'},
  {title:'GELF TCP keeps a malformed middle record in the original blocked stream',
    issue:'FRAMING_INVALID_GELF_JSON', explanation:'A GELF record contains invalid JSON',
    raw:gelf('정상 🌐')+'\0{"version":"1.1","host":\0'+gelf('다음')+'\0'},
  {title:'RFC6587 keeps a truncated final octet-counted message in the original blocked stream',
    issue:'FRAMING_OCTET_TRUNCATED', explanation:'A Syslog message ends before its declared byte count',
    raw:prefix+message+prefix+message.slice(0,-6)},
];
type Batch={eventCount:number;sourceBytes:number;events:{startByte:number;endByte:number;preview:{
 status:string;syntax:string;nativeVerified:boolean;issues:string[];fields:Record<string,unknown>
}}[];separators:unknown[]};

for(const {title,raw,issue,explanation} of streams){
  test(title,async({page})=>{
    const bytes=Buffer.from(raw,'utf8');
    const external:string[]=[];
    page.on('request',r=>{if(!new URL(r.url()).hostname.match(/^(127\.0\.0\.1|localhost)$/))external.push(r.url());});
    await page.goto('/');
    const source=page.getByLabel('Auto Parser raw logs');
    await page.getByLabel('Auto Parser file upload').setInputFiles({name:'synthetic-transport.log',mimeType:'text/plain',buffer:bytes});
    const analysis=page.waitForResponse(r=>r.url().endsWith('/api/v1/multipass/preview-batch')&&r.ok());
    await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
    const result=await (await analysis).json() as Batch;
    expect(result.sourceBytes).toBe(bytes.length);
    expect(result.eventCount).toBe(1);
    expect(result.events).toHaveLength(1);
    expect(result.events[0]).toMatchObject({startByte:0,endByte:bytes.length,preview:{
      syntax:'UNSUPPORTED_SOURCE_CONTAINER',status:'RAW_ONLY',nativeVerified:false,fields:{},
    }});
    expect(result.events[0].preview.issues).toEqual([issue]);
    expect(Object.keys(result.events[0].preview.fields)).toEqual([]);
    expect(result.separators).toEqual([]);
    await expect(source).toHaveValue(raw);
    const summary=page.getByLabel('Beginner analysis summary');
    await expect(summary).toBeVisible();
    await expect(summary).toContainText('0 of 1 log event');
    const problem=summary.getByLabel('Parse problem inspector');
    await expect(problem).toContainText(explanation,{timeout:3500});
    await expect(problem).toContainText('Recommended fix · Upload a fresh log export');
    await expect(problem).toContainText('then select Analyze Logs');
    await expect(problem.getByRole('button',{name:'Fix with ChatGPT',exact:true})).toHaveCount(0);
    await expect(page.getByRole('button',{name:'Review Fields',exact:true})).toBeDisabled();
    await expect(page.getByRole('button',{name:'Create Parser',exact:true})).toHaveCount(0);
    expect(external).toEqual([]);
  });
}

test('mixed Journal line endings ask for a consistent export rather than a custom rule',async({page})=>{
  const lines=['MESSAGE=접근 차단 🌐','PRIORITY=5','','MESSAGE=다음 항목','PRIORITY=6'];
  const raw=lines[0]+'\r\n'+lines.slice(1).join('\n');
  const corrected=lines.join('\r\n');
  const requests:string[]=[];
  page.on('request',req=>{
    if(req.method()==='POST'&&req.url().endsWith('/api/v1/multipass/preview-batch'))
      requests.push(req.postDataJSON().raw);
  });
  await page.goto('/');
  const attempt=async(name:string,source:string)=>{
    await page.getByLabel('Auto Parser file upload').setInputFiles({name,mimeType:'text/plain',buffer:Buffer.from(source)});
    const result=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
    await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
    return (await result).json() as Promise<Batch>;
  };
  const first=await attempt('journal-mixed.log',raw);
  expect(requests).toEqual([raw]);
  expect(first).toMatchObject({eventCount:1,sourceBytes:Buffer.byteLength(raw),separators:[],events:[
    {startByte:0,endByte:Buffer.byteLength(raw),preview:{syntax:'UNSUPPORTED_SOURCE_CONTAINER',status:'RAW_ONLY',
      fields:{},nativeVerified:false,issues:['FRAMING_JOURNAL_MIXED_LINE_ENDINGS']}},
  ]});
  const inspector=page.getByLabel('Parse problem inspector');
  await expect(inspector).toContainText('The Journal export mixes LF and CRLF line endings',{timeout:3500});
  await expect(inspector).toContainText('Recommended fix · Export a Journal sample with consistent line endings');
  await expect(inspector.getByRole('button',{name:'Fix with ChatGPT',exact:true})).toHaveCount(0);
  await expect(page.getByRole('button',{name:'Review Fields',exact:true})).toBeDisabled();
  const second=await attempt('journal-crlf.log',corrected);
  expect(requests).toEqual([raw,corrected]);
  expect(second).toMatchObject({eventCount:2,sourceBytes:Buffer.byteLength(corrected),events:[
    {preview:{status:'PARTIAL',nativeVerified:false,fields:{MESSAGE:'접근 차단 🌐'}}},
    {preview:{status:'PARTIAL',nativeVerified:false,fields:{MESSAGE:'다음 항목'}}},
  ]});
  await expect(inspector.getByText('Export a Journal sample with consistent line endings',{exact:false})).toHaveCount(0);
  await expect(page.getByRole('button',{name:'Review Fields',exact:true})).toBeDisabled();
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

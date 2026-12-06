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

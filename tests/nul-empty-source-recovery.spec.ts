import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

test('an empty record in a NUL-delimited GELF stream asks for a fresh export',async({page})=>{
 test.setTimeout(55000);
 const rows=['로그 🌐','후속'].map(short_message=>({version:'1.1',host:'fixture-host',short_message}));
 const lines=rows.map(row=>JSON.stringify(row));
 const len=(s:string)=>Buffer.byteLength(s);
 const nul=String.fromCharCode(0);
 const good=lines.join(nul)+nul;
 const bad=lines.join(nul+nul)+nul;
 await page.goto('/');
 async function upload(name:string,raw:string){
   const bytes=Buffer.from(raw);
   await page.getByLabel('Auto Parser file upload').setInputFiles({name,mimeType:'text/plain',buffer:bytes});
   const pending=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
   await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
   const r=await pending,b:MultiPassBatchPreview=await r.json();
   expect(r.request().postDataJSON().raw).toBe(raw);
   expect(b).toMatchObject({sourceSha256:createHash('sha256').update(bytes).digest('hex'),sourceBytes:bytes.length,nativeVerified:false,targetVerified:false});
   return b;
 }
 const broken=await upload('empty-gelf-record.log',bad);
 expect(broken.events).toMatchObject([{startByte:0,endByte:len(bad),preview:{status:'RAW_ONLY',fields:{},
   issues:['FRAMING_EMPTY_NUL_RECORD']}}]);
 expect(broken.separators).toEqual([]);
 const inspector=page.getByLabel('Parse problem inspector');
 await expect(inspector).toContainText('This log export could not be verified');
 await expect(inspector).toContainText('A NUL-delimited log stream contains an empty record');
 await expect(inspector).toContainText('Recommended fix · Upload a fresh log export');
 await expect(inspector.getByRole('button',{name:'Fix with ChatGPT',exact:true})).toHaveCount(0);
 const review=page.getByRole('button',{name:'Review Fields',exact:true});
 await expect(review).toBeDisabled();
 const fresh=await upload('complete-gelf-export.log',good);
 const wire=Buffer.from(good);
 expect(fresh.events.map(e=>wire.subarray(e.startByte,e.endByte).toString())).toEqual(lines);
 expect(fresh.events.map(e=>e.preview.fields)).toEqual(rows);
 expect(fresh.events.map(e=>e.preview.status)).toEqual(['PARTIAL','PARTIAL']);
 expect(fresh.separators.filter(s=>s.kind==='SOURCE_FRAMING')
   .map(s=>wire.subarray(s.startByte,s.endByte).toString())).toEqual([nul,nul]);
 await expect(inspector).not.toContainText('Recommended fix · Upload a fresh log export');
 await expect(review).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

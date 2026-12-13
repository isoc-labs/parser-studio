import {createHash} from 'node:crypto';
import {test,expect} from '@playwright/test';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

test('a byte count ending inside a UTF-8 character asks for a fresh export',async({page})=>{
 test.setTimeout(55000);
 const rows=[{note:'검증 🌐',count:70},{note:'후속',count:12}];
 const lines=[JSON.stringify(rows[0],null,2),JSON.stringify(rows[1])];
 const len=(s:string)=>Buffer.byteLength(s),prefix=(s:string)=>len(s)+' ';
 const good=lines.map(s=>prefix(s)+s).join('');
 const split=Buffer.from(lines[0]!).indexOf(Buffer.from('🌐'))+1;
 const bad=split+' '+lines[0]+prefix(lines[1]!)+lines[1];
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
 const broken=await upload('split-character.log',bad);
 expect(broken.events).toMatchObject([{startByte:0,endByte:len(bad),preview:{status:'RAW_ONLY',fields:{},
   issues:['FRAMING_OCTET_BOUNDARY_SPLITS_UTF8']}}]);
 expect(broken.separators).toEqual([]);
 const inspector=page.getByLabel('Parse problem inspector');
 await expect(inspector).toContainText('A Syslog byte count ends inside a UTF-8 character');
 await expect(inspector).toContainText('Recommended fix · Upload a fresh log export');
 await expect(inspector.getByRole('button',{name:'Fix with ChatGPT',exact:true})).toHaveCount(0);
 const review=page.getByRole('button',{name:'Review Fields',exact:true});
 await expect(review).toBeDisabled();
 const fresh=await upload('corrected-octet-export.log',good);
 const wire=Buffer.from(good);
 expect(fresh.events.map(e=>wire.subarray(e.startByte,e.endByte).toString())).toEqual(lines);
 expect(fresh.events.map(e=>e.preview.fields)).toEqual(rows);
 expect(fresh.events.map(e=>e.preview.status)).toEqual(['PARTIAL','PARTIAL']);
 expect(fresh.separators.filter(s=>s.kind==='SOURCE_FRAMING')
   .map(s=>wire.subarray(s.startByte,s.endByte).toString())).toEqual(lines.map(prefix));
 await expect(inspector).not.toContainText('Recommended fix · Upload a fresh log export');
 await expect(review).toBeDisabled();
 await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
});

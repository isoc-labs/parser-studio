import {createHash} from 'node:crypto';
import {expect,test} from '@playwright/test';
import {enterSyntheticParserIdentity} from './support/parserIdentity';
import type {MultiPassBatchPreview} from '../src/guided/multipassPreviewClient';

test('partially parsed combined access logs keep both originals and offer a local repair prompt',async({page})=>{
  test.setTimeout(75000);
  const rows=[
    '192.0.2.17 - - [05/Dec/2026:14:05:10 +0000] "GET /healthz HTTP/1.1" 200 19 "-" "Example Browser/1.0"',
    '198.51.100.23 - - [05/Dec/2026:14:05:11 +0000] "GET /not-found HTTP/1.1" 404 61 "https://example.invalid/index" "Example Browser/2.0"',
  ];
  const source=rows.join('\n');
  const bytes=Buffer.from(source,'utf8');
  await page.goto('/');
  await enterSyntheticParserIdentity(page);
  await page.getByLabel('Auto Parser raw logs').fill(source);
  const requests:string[]=[];
  page.on('request',r=>requests.push(r.url()));
  const submitted=page.waitForResponse(r=>r.ok()&&r.url().endsWith('/api/v1/multipass/preview-batch'));
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const response=await submitted;
  const origin=new URL(response.url()).origin;
  const result:MultiPassBatchPreview=await response.json();
  expect(response.request().postDataJSON().raw).toBe(source);
  expect(result.sourceSha256).toBe(createHash('sha256').update(bytes).digest('hex'));
  expect(result.events.map(e=>e.preview.status)).toEqual(['PARTIAL','PARTIAL']);
  for(const event of result.events){
    expect(event.preview.syntax).toBe('UNKNOWN+GENERIC_ATOMS');
    expect(event.preview.issues).toContain('NO_SUPPORTED_GRAMMAR');
  }
  expect(result.events.map(e=>e.preview.fields)).toEqual([
    {generic_atoms:{network:['192.0.2.17']}},
    {generic_atoms:{network:['198.51.100.23'],url:['https://example.invalid/index']}},
  ]);
  expect(result.events.map(e=>bytes.subarray(e.startByte,e.endByte).toString('utf8'))).toEqual(rows);
  expect(result.nativeVerified).toBe(false);
  expect(result.targetVerified).toBe(false);
  const summary=page.getByLabel('Beginner analysis summary');
  await expect(summary).toContainText('0 of 2 log events structurally parsed');
  const inspector=summary.getByLabel('Parse problem inspector');
  const review=page.getByRole('button',{name:'Review Fields',exact:true});
  await expect(review).toBeDisabled();
  await expect(inspector.locator('.beginner-problem-source pre')).toHaveText(rows[0]!);
  // Delay only the first event's local prompt hash. Backend analysis is already complete.
  await page.evaluate(raw=>{
    const digest=crypto.subtle.digest.bind(crypto.subtle);
    type Gate=Window&{releaseFirstPrompt?:()=>void};
    const state=window as Gate;
    let intercepted=false;
    crypto.subtle.digest=async(algorithm,data)=>{
      if(!intercepted&&new TextDecoder().decode(data)===raw){
        intercepted=true;
        await new Promise<void>(release=>{state.releaseFirstPrompt=release;});
      }
      return digest(algorithm,data);
    };
  },rows[0]!);
  await inspector.getByRole('button',{name:'Fix with ChatGPT',exact:true}).click();
  await page.waitForFunction(()=>typeof (window as Window&{releaseFirstPrompt?:()=>void}).releaseFirstPrompt==='function');
  await inspector.getByLabel('Problem event').selectOption({index:1});
  await page.evaluate(()=>{
    (window as Window&{releaseFirstPrompt?:()=>void}).releaseFirstPrompt?.();
  });
  await expect(inspector.getByRole('button',{name:'Fix with ChatGPT',exact:true})).toBeEnabled();
  await expect(inspector.getByLabel('ChatGPT repair prompt',{exact:true})).toHaveCount(0);
  await expect(inspector.locator('.beginner-problem-source pre')).toHaveText(rows[1]!);
  await inspector.getByRole('button',{name:'Fix with ChatGPT',exact:true}).click();
  const repair=inspector.getByLabel('ChatGPT repair prompt',{exact:true});
  await expect(repair).toContainText('never sends it automatically');
  const prompt=repair.getByLabel('Generated ChatGPT repair prompt');
  await expect(prompt).toHaveValue(/Original problem event:[\s\S]*?BEGIN PROBLEM EVENT[^\n]*\n[^\n]*GET \/not-found HTTP\/1\.1/);
  await expect(review).toBeDisabled();
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
  const replacement=[
    '{"src_ip":"192.0.2.44","action":"allow","message":"새 표본 1"}',
    '{"src_ip":"198.51.100.47","action":"deny","message":"새 표본 2"}',
  ];
  const replacementRaw=replacement.join('\n');
  await page.getByLabel('Auto Parser raw logs').fill(replacementRaw);
  await expect(repair).toHaveCount(0);
  await expect(review).toBeDisabled();
  const secondPreview=page.waitForResponse(r=>r.ok()&&
    r.url().endsWith('/api/v1/multipass/preview-batch')&&
    r.request().postDataJSON().raw===replacementRaw);
  await page.getByRole('button',{name:'Analyze Logs',exact:true}).click();
  const fresh:MultiPassBatchPreview=await (await secondPreview).json();
  const replacementBytes=Buffer.from(replacementRaw,'utf8');
  expect(fresh.sourceSha256).toBe(createHash('sha256').update(replacementBytes).digest('hex'));
  expect(fresh.sourceSha256).not.toBe(result.sourceSha256);
  expect(fresh.events.map(event=>replacementBytes.subarray(event.startByte,event.endByte).toString('utf8')))
    .toEqual(replacement);
  await expect(summary).toContainText('2 of 2 log events structurally parsed');
  await expect(inspector).toHaveCount(0);
  await expect(review).toBeEnabled();
  await review.click();
  await expect(page.getByLabel('Review Fields stage')).toBeVisible();
  await expect(page.getByLabel('Generated parser files')).toHaveCount(0);
  expect(fresh.nativeVerified).toBe(false);
  expect(fresh.targetVerified).toBe(false);
  expect(requests.filter(url=>new URL(url).origin!==origin)).toEqual([]);
});

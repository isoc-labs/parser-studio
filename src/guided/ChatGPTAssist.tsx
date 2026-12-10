import {parserExportIdentityIssue,parserExportSettings,parsingRulesKey,withParserExportSettings} from './parserIdentity';
import {useEffect,useLayoutEffect,useMemo,useRef,useState} from 'react';
import {extractRecipeJson} from './aiReplyExtract';
import {describeNonJsonReply,describeRejectedReply,describeFailedCheck,COPY_DAMAGE_HINT} from './chatGptResultNotice';
import type {Dispatch,SetStateAction} from 'react';
import {ArrowRight,ClipboardCopy,FileText,ShieldAlert} from 'lucide-react';
import type {ParserDraft,SuiteResult} from '../model';
import {createPrivacySafeAIPrompt,describeEnrichmentDenial,importRecoveryAIRecipe,importReviewOnlyAIRecipe,
  proposeV01EnrichmentFromAI,proposeV01FieldMappingFromAI,proposeV01MappingCorrectionFromAI,
  proposeV01RecoveryParserFromAI,type AIImportResult} from './aiRecipeExchange';
import {assistedComparisonNextAction,compareCandidate,compareMappingCorrectionCandidate,describeScopedTypeChange,normalizedMappingOutputPath,typeChangeWording,type CandidateComparison} from './autoParserRegression';
import RequiredOutputReview,{hasMissingOutput} from './RequiredOutputReview';
import {explainRejectedChatGPTFix,originalLogsStillPass} from './chatGptFailureExplanation';
import {analyzeLogEnvelopes,assessEnvelopeCompilation} from './autoParserEnvelope';
import {prepareAutoParserDraft} from './autoParserDraft';
import {buildReviewableRecipe} from './parserRecipeV2';
import {toBackendProject} from './backendAdapter';
import {fetchBackendCapabilities,assertBackendProjectSupported,type BackendCapabilities} from './backendCapabilities';
import {validateBackendProject,assertBackendValidationAllowsExport,generateBackendPair,type GeneratedPair} from './backendClient';
import {verifyGeneratedPair} from './artifactPackageClient';
import ReviewedPairPackage from './ReviewedPairPackage';
import {compileReviewedRecipeV02,canonicalJson} from './recipeV2BackendClient';
import {HelpTip,StageGuide} from './BeginnerHelp';
import ParserIdentityCard from './ParserIdentityCard';
import NamedLogTypesPanel from './NamedLogTypesPanel';
import ChatGPTConditionalDraft from './ChatGPTConditionalDraft';
import {familyScopes,familySource,projectFamilyDraft,mergeFamilyCandidate,familyPromptContext,UNRECOGNIZED_SCOPE,
  type FamilyScope} from './familyScopedAssist';
import {validateNamedLogs,type NamedLogType} from './namedLogTypes';
import {buildPromptSourceEvidence} from './chatGptSourceEvidence';
import {buildEventCoverageEvidence} from './chatGptEventCoverage';
import {reviewedSourcePromptContext,checkNamedParserCoverage,
  type AssistedSolutionInfo} from './chatGptSourceContext';
import {composeChatGPTPrompt} from './chatGptPromptBuilder';
import {buildAdaptiveRetryPrompt,summarizeHoldoutFailures,type AdaptiveRepairFailure,type RetryEvidence} from './chatGptAdaptiveRepair';
import {buildSingleSampleVariation,hasExtractedVariationTarget,
  verifySingleSampleVariation} from './singleSampleVariation';

interface Props {
  draft:ParserDraft;
  setDraft:Dispatch<SetStateAction<ParserDraft>>;
  sample:string;
  setSample:(text:string)=>void;
  namedLogTypes?:NamedLogType[]|null;
  onEnableNamedLogTypes?:()=>void;
  onChangeNamedLogTypes?:(groups:NamedLogType[])=>void;
  onExitNamedLogTypes?:()=>void;
  suite?:SuiteResult;
  pending:boolean;
  runPreview:(draft:ParserDraft,source?:string)=>Promise<SuiteResult>;
  onAutoParser:()=>void;
}

/** One event type of a draft with event profiles, handled as an ordinary single-type draft. */
interface FamilyScopeBinding{label:string;context:string;onApply:(candidate:ParserDraft)=>void}
type CoreProps=Props&{familyScope?:FamilyScopeBinding};

const MAX_SAMPLE=64*1024;
const MAX_RECIPE=32768;

const completeSuite=(value:SuiteResult)=>value.counts.total>0&&
  value.counts.matched===value.counts.total&&value.counts.extracted===value.counts.total&&
  value.counts.normalized===value.counts.total&&value.counts.failures===0;

/** The raw source is put in a prompt only in browser memory.
 * Sending the generated prompt to an external AI remains a manual copy action.
 */
function ChatGPTAssistCore({draft,setDraft,sample,setSample,suite,
  pending,runPreview,onAutoParser,namedLogTypes=null,onEnableNamedLogTypes,
  onChangeNamedLogTypes,onExitNamedLogTypes,familyScope}:CoreProps){
  const [goal,setGoal]=useState('Extract event time, action, source and destination IP, user and URL when present.');
  const [prompt,setPrompt]=useState('');
  const [promptError,setPromptError]=useState('');
  const [copied,setCopied]=useState(false);
  const [response,setResponse]=useState('');
  const [attempt,setAttempt]=useState<1|2|3>(1);
  const [retryFailure,setRetryFailure]=useState<{
    failure:AdaptiveRepairFailure;diagnostic?:string;evidence?:RetryEvidence;
    nextAction?:'SUPPORT'|'REVIEW_HOLDOUT'|'MAP_FIELDS';
  }|null>(null);
  const [review,setReview]=useState<AIImportResult|null>(null);
  const [holdout,setHoldout]=useState('');
  const [holdoutAttested,setHoldoutAttested]=useState(false);
  const [candidateApproval,setCandidateApproval]=useState(false);
  const [requiredFields,setRequiredFields]=useState<readonly string[]>([]);
  const [comparison,setComparison]=useState<{
    candidate:ParserDraft;value:CandidateComparison;qualified:boolean;
    evidence:'SAMPLE_ONLY'|'INDEPENDENT';fieldsPreview:string;
    variation:'PASS'|'FAIL'|'NOT_APPLICABLE';originalSuite:SuiteResult;extraSuite:SuiteResult|null;
  }|null>(null);
  const [notice,setNotice]=useState('');
  const [operation,setOperation]=useState<'PREPARE'|'CHECK'|'TEST'|'CREATE'|null>(null);
  const busy=operation!==null;
  const [context,setContext]=useState<{
    sample:string;draft:ParserDraft;suite:SuiteResult;basePrompt:string;details:string;
  }|null>(null);
  const [generated,setGenerated]=useState<{
    pair:GeneratedPair;draft:ParserDraft;sourceKey:string;goal:string;capabilities:BackendCapabilities;port:number;evidence:'SAMPLE_ONLY'|'INDEPENDENT'|'UNCHANGED';
  }|null>(null);
  const sourceKey=useMemo(()=>JSON.stringify([sample,draft,namedLogTypes]),
    [sample,draft,namedLogTypes]);
  // The prompt, the pasted result and its checks depend on the logs and the parsing rules. The parser details
  // (names, version, .conf port) are applied when the files are created, so only created files depend on them.
  const sessionKey=useMemo(()=>JSON.stringify([sample,parsingRulesKey(draft),namedLogTypes]),
    [sample,draft,namedLogTypes]);
  const exportKey=JSON.stringify(parserExportSettings(draft));
  // A prompt embeds the manufacturer, product, version and project name it was prepared with, not the port.
  // It is offered for copying only while those are current; the pasted result and its checks do not depend on it.
  const promptDetails=JSON.stringify({...parserExportSettings(draft),port:0});
  const promptCurrent=context?.details===promptDetails;
  const liveSourceKey=useRef(sourceKey);liveSourceKey.current=sourceKey;
  const namedValidation=namedLogTypes?validateNamedLogs(namedLogTypes):null;
  const namedReady=!namedValidation||(namedValidation.ok&&namedLogTypes!.length>=2);
  // One source of truth across both creation methods. Untouched demo metadata
  // is not falsely presented to ChatGPT as a real security-product identity.
  const declaredInfo:AssistedSolutionInfo={
    vendor:draft.vendor==='Demo Local Draft'?'':draft.vendor,
    product:draft.name==='Untitled parser'?'':draft.name,
    version:draft.version==='1.0.0'?'':draft.version??'',
    delivery:'',
  };
  const reviewedContext=reviewedSourcePromptContext(declaredInfo,null);
  const namedSummary=namedLogTypes&&namedLogTypes.length>=2
    ?'User-declared log type names and original event-group sizes (not independent parser evidence):\n'+
      JSON.stringify(namedLogTypes.map(group=>({
        name:group.name.replace(/[\u0000-\u001f\u007f]/g,' ').slice(0,120),
        byteLength:new TextEncoder().encode(group.sample).byteLength,
      })))+
      '\nGroup names are NOT discriminators. Require explicit source event-type values and reject-unknown behavior before a shared parser is approved.'
    :'';
  // An async review belongs to the exact input and approval that started it.
  // Invalidate synchronously on local edits and on committed source changes.
  const epoch=useRef(0);
  const invalidateOperation=()=>{epoch.current++;setOperation(null);};
  useLayoutEffect(()=>{
    invalidateOperation();
    setPrompt('');setPromptError('');setCopied(false);setReview(null);
    setComparison(null);setNotice('');setContext(null);setGenerated(null);
    setHoldoutAttested(false);setCandidateApproval(false);
    setAttempt(1);setRetryFailure(null);setResponse('');
    return ()=>{epoch.current++;};
  },[sessionKey,goal,familyScope?.context]);
  // Created files carry the parser details: a change makes those files out of date and nothing else.
  useLayoutEffect(()=>{
    if(!generated)return;
    setGenerated(null);
    setNotice('The parser details changed after the files were created. Create the parser files again to use the new details.');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  },[exportKey]);

  async function prepare(){
    if(!suite||pending||busy||!sample.trim()||draft.eventProfiles)return;
    if(!namedReady){
      setPromptError('Complete at least two valid named log types before preparing one combined parser.');
      return;
    }
    if(!reviewedContext.ok){setPromptError(reviewedContext.reason);return;}
    const token=++epoch.current;
    setOperation('PREPARE');setPromptError('');setContext(null);setGenerated(null);
    setReview(null);setComparison(null);setCandidateApproval(false);
    setHoldoutAttested(false);setPrompt('');setCopied(false);setResponse('');
    try {
      let next=draft;
      let local=suite;
      if(!toBackendProject(draft).ok){
        // Format discovery is opportunistic. Even with a disconnected backend,
        // the user may prepare a manually copied source prompt with a privacy warning.
        try{
          const ledger=analyzeLogEnvelopes(sample,'single-line');
          const capabilities=await fetchBackendCapabilities();
          if(token!==epoch.current)return;
          const compilation=assessEnvelopeCompilation(ledger,capabilities);
          const reviewed=prepareAutoParserDraft(sample,draft,suite,ledger,compilation);
          if(reviewed.ok){
            next=reviewed.draft;
            local=await runPreview(next,sample);
          }
        }catch{
          // No provider call, no network egress and no guessed parser readiness.
        }
      }
      if(token!==epoch.current)return;
      const prepared=await createPrivacySafeAIPrompt(sample,next,local);
      if(token!==epoch.current)return;
      if(!prepared.ok){
        setPromptError('The local source needs review before preparing a prompt: '+prepared.reason);
        return;
      }
      const baseline=await buildReviewableRecipe(sample,next,local);
      if(token!==epoch.current)return;
      const projectId=baseline.ok?baseline.recipe.projectId:
        'draft-'+(next.guided??draft.guided)?.slug;
      const basePrompt=composeChatGPTPrompt({
        goal,source:sample,sourceHash:prepared.sampleSha256,
        sourceCount:prepared.sourceCount,projectId,baseline,
        extraContext:reviewedContext.text+(namedSummary?'\n'+namedSummary:''),
        eventProfileContext:familyScope?.context,
        sourceEvidence:buildPromptSourceEvidence(sample).text,
        eventCoverageEvidence:buildEventCoverageEvidence(sample,next,local).text,
      });
      setContext({sample,draft:next,suite:local,basePrompt,details:promptDetails});
      setPrompt(basePrompt);setAttempt(1);setRetryFailure(null);
    }catch{
      if(token===epoch.current)setPromptError('Could not prepare the reviewed AI prompt. No log data was transmitted.');
    }finally{if(token===epoch.current)setOperation(null);}
  }
  async function copyPrompt(){
    if(!prompt)return;
    const token=epoch.current;
    try{await navigator.clipboard.writeText(prompt);if(token===epoch.current)setCopied(true);}
    catch{if(token===epoch.current)setPromptError('Clipboard unavailable. Select and copy the visible prompt manually.');}
  }
  async function copyImprovedPrompt(){
    if(!context||!promptCurrent||!retryFailure||!response.trim()||pending||busy||attempt>=3)return;
    const token=++epoch.current;
    const nextAttempt=(attempt+1) as 2|3;
    try{
      const updated=buildAdaptiveRetryPrompt({
        basePrompt:context.basePrompt,previousResponse:response,
        attempt:nextAttempt,...retryFailure,
      });
      setPrompt(updated);setAttempt(nextAttempt);setRetryFailure(null);
      setResponse('');setReview(null);setComparison(null);setGenerated(null);
      setCandidateApproval(false);setHoldoutAttested(false);setCopied(false);
      try{
        await navigator.clipboard.writeText(updated);
        if(token!==epoch.current)return;
        setCopied(true);
        setNotice('Improved attempt '+nextAttempt+' prompt copied. Paste it into ChatGPT, then bring back the complete JSON.');
      }catch{
        if(token===epoch.current)setNotice('Improved attempt '+nextAttempt+' prompt prepared. Clipboard unavailable: copy the visible prompt manually.');
      }
    }catch{
      if(token===epoch.current)setNotice('Could not prepare a safe retry. Original parser rules remain unchanged.');
    }
  }

  async function validate(){
    if(!context||context.sample!==sample||pending||busy||!response.trim())return;
    const token=++epoch.current;
    setOperation('CHECK');setReview(null);setComparison(null);setGenerated(null);setNotice('');setRetryFailure(null);
    try{
      // ChatGPT often wraps the recipe in explanation. Pick out the one JSON recipe and
      // ignore the surrounding prose; the recipe itself is still fully validated below.
      const extracted=extractRecipeJson(response);
      if(!extracted){
        const nonJson=describeNonJsonReply(response.trim());
        setRetryFailure({failure:'NON_JSON_RESPONSE',diagnostic:nonJson.diagnostic});
        setNotice(nonJson.notice);
        return;
      }
      const text=extracted.text;
      let result=await importReviewOnlyAIRecipe(text,sample,context.draft,context.suite);
      if(token!==epoch.current)return;
      if(!result.ok&&result.reason==='CURRENT_RECIPE_UNAVAILABLE')
        result=await importRecoveryAIRecipe(text,sample,context.draft,context.suite);
      if(token!==epoch.current)return;
      setReview(result);setHoldoutAttested(false);setCandidateApproval(false);
      if(!result.ok){
        const failure:AdaptiveRepairFailure=result.reason==='SOURCE_IDENTITY_MISMATCH'
          ?'SOURCE_IDENTITY_MISMATCH':
          (result.reason==='INVALID_JSON'||result.reason==='UNTRUSTED_RECIPE')
            ?'SCHEMA_REJECTED':'RECIPE_UNSUPPORTED';
        setRetryFailure({failure,diagnostic:result.reason});
        setNotice(describeRejectedReply(result.reason,result.detail));
      }else if(result.report.mode==='FULL_RECOVERY')
        setNotice('ChatGPT result is ready for testing. No parser changes have been applied yet.'+
          (extracted.ignoredText?' Text around the JSON recipe was ignored.':''));
      else if(extracted.ignoredText)setNotice('Text around the JSON recipe was ignored.');
    }catch{
      if(token!==epoch.current)return;
      setRetryFailure({failure:'SCHEMA_REJECTED',diagnostic:'INVALID_JSON'});
      setNotice('The AI response could not be validated. No rules changed. '+COPY_DAMAGE_HINT);
    }finally{if(token===epoch.current)setOperation(null);}
  }
  async function compareMapping(sourceOnly=false){
    if(!context||context.sample!==sample||!review||!review.ok||busy||pending)return;
    if(sourceOnly&&holdout.trim()){
      setNotice('To use the source-only path, clear the additional test examples.');return;
    }
    if(!sourceOnly&&!holdout.trim())return;
    if(!sourceOnly&&!holdoutAttested){
      setNotice('Confirm that the additional examples are different from the original logs.');return;
    }
    if(!sourceOnly&&new TextEncoder().encode(holdout).byteLength>MAX_SAMPLE){
      setNotice('The additional test logs exceed the local 64 KiB limit.');return;
    }
    let proposal:{ok:true;candidate:ParserDraft}|{ok:false;reason:string;field?:string};
    let correctionScope:{oldTarget:string;newTarget:string}|undefined;
    if(review.report.mode==='FULL_RECOVERY')
      proposal=proposeV01RecoveryParserFromAI(review,context.draft);
    else{
      const additive=proposeV01FieldMappingFromAI(review,sample,context.draft,context.suite);
      if(additive.ok)proposal=additive;
      else{
        const correction=proposeV01MappingCorrectionFromAI(
          review,sample,context.draft,context.suite);
        if(correction.ok){
          proposal=correction;
          correctionScope={
            oldTarget:normalizedMappingOutputPath(context.draft,correction.mappingId),
            newTarget:normalizedMappingOutputPath(correction.candidate,correction.mappingId),
          };
        }else proposal=proposeV01EnrichmentFromAI(
          review,sample,context.draft,context.suite);
      }
    }
    if(!proposal.ok){
      setRetryFailure({failure:'RECIPE_UNSUPPORTED',diagnostic:proposal.reason});
      setNotice(describeEnrichmentDenial(proposal.reason,proposal.field)??
        'The proposed grammar cannot be translated into a supported parser: '+proposal.reason);
      return;
    }
    const token=++epoch.current;
    setOperation('TEST');setComparison(null);setGenerated(null);setCandidateApproval(false);setNotice('');
    setRetryFailure(null);
    try{
      const candidate=await runPreview(proposal.candidate,sample);
      if(token!==epoch.current)return;
      const variationCandidate=sourceOnly
        ?buildSingleSampleVariation(sample,proposal.candidate.format):null;
      const changed=variationCandidate&&hasExtractedVariationTarget(variationCandidate,candidate)
        ?variationCandidate:null;
      const changedSuite=changed?await runPreview(proposal.candidate,changed.mutatedSource):null;
      if(token!==epoch.current)return;
      const changedOk=!changed||Boolean(changedSuite&&
        verifySingleSampleVariation(changed,candidate,changedSuite));
      const variation=changed?(changedOk?'PASS' as const:'FAIL' as const):'NOT_APPLICABLE' as const;
      const baselineHoldout=sourceOnly?null:await runPreview(context.draft,holdout);
      if(token!==epoch.current)return;
      const candidateHoldout=sourceOnly?null:await runPreview(proposal.candidate,holdout);
      if(token!==epoch.current)return;
      const input=baselineHoldout&&candidateHoldout
        ?{source:sample,baseline:context.suite,candidate,
            holdout:{source:holdout,baseline:baselineHoldout,candidate:candidateHoldout}}
        :{source:sample,baseline:context.suite,candidate};
      const result=correctionScope
        ?compareMappingCorrectionCandidate(input,correctionScope)
        :compareCandidate(input);
      const typeChange=correctionScope?describeScopedTypeChange(input,correctionScope):null;
      const typeSuites=namedLogTypes
        ?await Promise.all(namedLogTypes.map(group=>runPreview(proposal.candidate,group.sample)))
        :[];
      if(token!==epoch.current)return;
      const typeCoverage=namedLogTypes
        ?checkNamedParserCoverage(proposal.candidate,namedLogTypes,typeSuites)
        :{ok:true as const};
      const qualified=result.acceptedWithoutRegression&&
        result.holdoutStatus===(sourceOnly?'NOT_SUPPLIED':'TESTED')&&
        completeSuite(candidate)&&changedOk&&
        (sourceOnly||Boolean(candidateHoldout&&completeSuite(candidateHoldout)))&&
        typeCoverage.ok;
      const evidence=sourceOnly?'SAMPLE_ONLY' as const:'INDEPENDENT' as const;
      const fieldsPreview=JSON.stringify(candidate.events.slice(0,10).map(event=>({
        sourceLine:event.line,extracted:event.fields,normalized:event.normalized,
        status:event.status,
      })),null,2).slice(0,12000);
      setComparison({candidate:proposal.candidate,value:result,qualified,evidence,fieldsPreview,variation,originalSuite:candidate,extraSuite:result.holdoutStatus==='TESTED'?candidateHoldout:null});
      if(!typeCoverage.ok)
        setNotice('Log type review required: '+typeCoverage.reason+' No rules changed.');
      else if(result.holdoutStatus==='REJECTED'&&result.holdoutIndependence&&!result.holdoutIndependence.ok){
        setRetryFailure(null);
        setNotice('The additional examples were not accepted, so they were not used to test this fix. No rules changed. See the reason below.');
      }else if(!qualified){
        const originalPassed=completeSuite(candidate)&&result.baseline.regressions===0&&
          result.baseline.fieldRemovals===0&&result.baseline.typeChanges===0;
        const nextAction=assistedComparisonNextAction({
          originalPassed,typeChanged:Boolean(typeChange),holdout:result.holdout?.events,
        });
        const failure=variation==='FAIL'?'SYNTHETIC_VALUE_FAILURE'
          :sourceOnly||!originalPassed?'SAMPLE_REGRESSION':'HOLDOUT_REGRESSION';
        setRetryFailure({
          failure,
          diagnostic:failure==='HOLDOUT_REGRESSION'?'HOLDOUT_FAILED'
            :failure==='SYNTHETIC_VALUE_FAILURE'?'SYNTHETIC_VARIANT_FAILED':'SOURCE_TEST_FAILED',
          nextAction,
          evidence:{
            sourceEvents:result.baseline.sourceCount,
            sourcePassed:result.baseline.positiveAfter,
            regressions:result.baseline.regressions,
            removedFields:result.baseline.fieldRemovals,
            typeChanges:result.baseline.typeChanges,
            holdoutStatus:result.holdoutStatus,
            observedOutput:fieldsPreview.slice(0,4096),
            ...(variation==='FAIL'&&changed?{syntheticProbe:JSON.stringify({
              originalValue:changed.previousValue,
              substitutedValue:changed.replacementValue,
              result:'FAILED_NOT_INDEPENDENT',
            })}:{}),
            ...(candidateHoldout?{observedHoldout:summarizeHoldoutFailures(
              candidateHoldout.events.filter(e=>e.status!=='pass'||!e.extracted||!e.normalizedOk)
                .map(e=>({line:e.line,raw:e.raw,fields:e.fields,normalized:e.normalized,diagnostics:e.diagnostics})))}:{}),
          },
        });
        setNotice(sourceOnly
          ?(variation==='FAIL'&&completeSuite(candidate)
            ?'The original sample passed, but the controlled value variation failed. The parser may overfit the exact input value. No rules changed.'
            :'The original sample failed parser validation; no rules changed.')
          :(typeChange
            ?'Fix not applied: the proposed fix would change the type of the corrected field ('+typeChangeWording(typeChange)+'), and a fix that only changes a type is not applied here. To change a field\'s type, use Map Fields. No rules changed.'
            :'The original and independent examples did not both pass; no rules changed.'));
      }else setNotice(sourceOnly
        ?'The original sample passed. Review its extracted fields before accepting a sample-only DRAFT; generalization was not tested.'
        :'Original and independent examples passed. Review and approve the fix.');
    }catch{
      if(token!==epoch.current)return;
      setRetryFailure({failure:'SAMPLE_REGRESSION',diagnostic:'SOURCE_TEST_FAILED'});
      setNotice('Candidate validation failed. Existing rules remain unchanged.');
    }finally{if(token===epoch.current)setOperation(null);}
  }
  async function generateVerifiedDraft(){
    if(requiredMissing)return;
    if(!context||context.sample!==sample||!review?.ok||pending||busy||draft.eventProfiles||parserExportIdentityIssue(draft.vendor,draft.name))return;
    const token=++epoch.current;
    setOperation('CREATE');setGenerated(null);setNotice('');
    try{
      const recovery=review.report.mode==='FULL_RECOVERY';
      const baseline=recovery?null:await buildReviewableRecipe(sample,context.draft,context.suite);
      if(token!==epoch.current)return;
      if(!recovery&&(!baseline||!baseline.ok)){setNotice('No validated baseline is available. No files generated.');return;}
      const unchanged=!recovery&&baseline?.ok&&canonicalJson(baseline.recipe)===canonicalJson(review.candidate);
      const acceptable=Boolean(comparison?.qualified&&(
        comparison.evidence==='INDEPENDENT'&&comparison.value.holdoutStatus==='TESTED'||
        comparison.evidence==='SAMPLE_ONLY'&&comparison.value.holdoutStatus==='NOT_SUPPLIED'));
      if(!unchanged&&(!acceptable||!candidateApproval)){
        setNotice('Validate the proposal on your original sample (and any independent examples) and explicitly approve the evidence level before creating a DRAFT.');
        return;
      }
      // The checked rules, under the parser details as they are now. Everything below runs on this candidate.
      const candidate=withParserExportSettings(unchanged?context.draft:comparison!.candidate,
        parserExportSettings(draft));
      const local=await runPreview(candidate,sample);
      if(token!==epoch.current)return;
      if(!completeSuite(local))
        throw new Error('The complete sample did not pass local parsing and normalization.');
      if(hasMissingOutput(local,requiredFields)){
        setNotice('A required field is missing from the current local output. Review the original sample before creating files.');
        return;
      }
      if(namedLogTypes){
        const perType=await Promise.all(namedLogTypes.map(group=>
          runPreview(candidate,group.sample)));
        if(token!==epoch.current)return;
        const groupCoverage=checkNamedParserCoverage(candidate,namedLogTypes,perType);
        if(!groupCoverage.ok){
          setNotice('Cannot create one parser yet: '+groupCoverage.reason+' No files were generated.');
          return;
        }
      }
      const adapted=toBackendProject(candidate);
      if(!adapted.ok)throw new Error('The proposed parser cannot be represented by the current backend.');
      const cap=await fetchBackendCapabilities();
      if(token!==epoch.current)return;
      assertBackendProjectSupported(adapted.project,cap);
      const validated=await validateBackendProject(adapted.project);
      if(token!==epoch.current)return;
      assertBackendValidationAllowsExport(validated,adapted.project);
      const pair=await generateBackendPair(adapted.project);
      if(token!==epoch.current)return;
      await verifyGeneratedPair(pair);
      if(token!==epoch.current)return;
      const exact=await buildReviewableRecipe(sample,candidate,local);
      if(token!==epoch.current)return;
      // projectId names the project (draft-<file name>); the reviewed stages are compared and compiled unchanged.
      const recipe={...review.candidate,projectId:adapted.project.projectId};
      if(!exact.ok||canonicalJson(exact.recipe)!==canonicalJson(recipe))
        throw new Error('The AI proposal differs from the compiler-owned validated recipe.');
      // Restricted Recipe v0.2 excludes conditional event routing.
      // Those DRAFTs must use the separately reviewed conditional builder.
      if(candidate.eventProfiles)
        throw new Error('Conditional recipes cannot be compiled through v0.2.');
      await compileReviewedRecipeV02({recipe,legacyProject:adapted.project},pair);
      if(token!==epoch.current)return;
      if(liveSourceKey.current!==sourceKey){
        setNotice('The parser details changed while the files were being created. Create the parser files again.');
        return;
      }
      setGenerated({pair,draft:candidate,sourceKey,goal,capabilities:cap,port:adapted.project.receiver.port,
        evidence:unchanged?'UNCHANGED':comparison!.evidence});
      setNotice('DRAFT parser files created after local checks. No deployment or target compatibility is implied.');
    }catch(error){
      if(token!==epoch.current)return;
      const detail=error instanceof Error?error.message:'Parser creation failed.';
      const reason=error&&typeof error==='object'?
        (error as {reason?:string;code?:string}).reason??(error as {code?:string}).code:undefined;
      const targetRejected=Boolean(reason?.startsWith('REGEX_')||reason==='TARGET_RUNTIME_REGEX_UNSUPPORTED');
      setRetryFailure({failure:targetRejected?'RECIPE_UNSUPPORTED':'NATIVE_VALIDATION_FAILED',
        diagnostic:reason??'NATIVE_VALIDATION_FAILED'});
      setNotice((reason?reason+': ':'')+detail+' No files were released and no parser rules were changed.');
    }finally{if(token===epoch.current)setOperation(null);}
  }
  const download=(filename:string,content:string)=>{
    const url=URL.createObjectURL(new Blob([content],{type:'application/octet-stream'}));
    const anchor=document.createElement('a');
    anchor.href=url;anchor.download=filename;document.body.append(anchor);anchor.click();anchor.remove();
    window.setTimeout(()=>URL.revokeObjectURL(url),1000);
  };
  const baselineUnchanged=Boolean(review?.ok&&context&&
    review.report.addedMappings===0&&review.report.removedMappings===0&&
    review.report.changedStageCount===0);
  const checkedOutput=comparison?.originalSuite??(baselineUnchanged?suite:undefined);
  const requiredMissing=hasMissingOutput(checkedOutput,requiredFields)||Boolean(comparison?.extraSuite&&hasMissingOutput(comparison.extraSuite,requiredFields));

  return <main className="auto-parser-workspace" aria-label="ChatGPT Assisted Parser">
    <header className="auto-parser-intro">
      <span className="pane-index">CHATGPT ASSISTED PARSER · MANUAL COPY & PASTE</span>
      <h1>Use ChatGPT for unfamiliar logs.</h1>
      <p>Paste logs locally, copy the prepared prompt into ChatGPT, then paste the JSON result here.
        Parser Studio tests the result before it can change or create any parser files.</p>
    </header>
    <div className="auto-parser-body">
      <section aria-label="ChatGPT preparation">
        <h2>1. Prepare your logs</h2>
        <StageGuide title="Use ChatGPT when Auto Parser needs help">
          Paste actual logs from each event type your security product emits:
          for example traffic, IPS, antivirus, VPN, authentication or system events.
          The copied prompt keeps your original examples; it cannot prove parsing
          of an event type that you did not provide.
        </StageGuide>
        {onEnableNamedLogTypes&&onChangeNamedLogTypes&&onExitNamedLogTypes&&
          <div className="chatgpt-named-source" aria-label="Combine multiple log types">
            <NamedLogTypesPanel groups={namedLogTypes}
              onEnable={onEnableNamedLogTypes}
              onChange={onChangeNamedLogTypes} onExit={onExitNamedLogTypes}/>
          </div>}
        <label>{namedLogTypes?'Combined original logs (local preview, read only)':'Original local logs'}
          <textarea aria-label="ChatGPT local sample logs" rows={6} spellCheck={false}
            maxLength={MAX_SAMPLE} value={sample} readOnly={Boolean(namedLogTypes)||Boolean(familyScope)}
            placeholder="Paste the logs you want to parse."
            onChange={e=>{if(!namedLogTypes){invalidateOperation();setSample(e.target.value);}}}/>
        </label>
        {!familyScope&&<ParserIdentityCard draft={draft} setDraft={setDraft} assisted
          warnIfPlaceholder={Boolean(review?.ok)||Boolean(generated)}/>}
        {namedLogTypes&&namedLogTypes.length>=2&&
          <section className="auto-parser-recipe" aria-label="Combined parser routing review">
            <ChatGPTConditionalDraft draft={draft} setDraft={setDraft} sample={sample}
              suite={suite} pending={pending} runPreview={runPreview}
              namedLogTypes={namedLogTypes} onAutoParser={onAutoParser}/>
            <p>If the review requests a supported source format, select it in Auto Parser,
              then return here with your combined logs preserved.</p>
            <button type="button" className="auto-parser-secondary" onClick={onAutoParser}>Review shared extraction format in Auto Parser</button>
          </section>}
        <label>What do you want Parser Studio to find? <HelpTip label="What should be extracted?"
          text="Describe the values you care about in plain language, for example: source IP, destination IP, username, action, URL, process name, or event ID. You do not need to know Stellar field names yet."/>
          <input aria-label="ChatGPT desired fields" maxLength={512} type="text"
            value={goal} onChange={e=>{invalidateOperation();setGoal(e.target.value);}}/>
        </label>
        <p className="auto-parser-warning" role="alert">
          <ShieldAlert size={17}/> The ChatGPT prompt includes your original log text,
          which may contain IP addresses, account names and other sensitive information.
          Review your logs before copying. Nothing is sent to ChatGPT automatically.
        </p>
        {!namedReady&&<p role="alert" className="auto-parser-warning">
          Complete two or more valid named log types before preparing a combined parser.</p>}
        {!reviewedContext.ok&&<p role="alert" className="auto-parser-warning">
          {reviewedContext.reason}</p>}
        <button type="button" className="auto-parser-primary"
          disabled={!sample.trim()||!namedReady||!reviewedContext.ok||!suite||pending||busy||
            Boolean(draft.eventProfiles)}
          onClick={()=>{void prepare();}}>Prepare ChatGPT Prompt</button>
        {promptError&&<p role="alert" className="auto-parser-warning">{promptError}</p>}
        {context&&!promptCurrent&&<p role="note" className="auto-parser-note" aria-label="ChatGPT prompt out of date">
          The manufacturer, product or version changed after this prompt was prepared, so it is no longer offered for copying.
          A ChatGPT result you already pasted and its checks are kept, and the created files use the new details.
          To ask ChatGPT again with the new details, prepare the prompt again; that starts a new round.</p>}
        {context&&promptCurrent&&<div className="auto-parser-recipe" aria-label="ChatGPT prepared prompt">
          <h3>2. Copy to ChatGPT{attempt>1?' · Attempt '+attempt+' of 3':''}</h3>
          <textarea aria-label="ChatGPT copyable prompt" rows={10} value={prompt}
            onChange={e=>{invalidateOperation();setPrompt(e.target.value);setCopied(false);setReview(null);setComparison(null);setCandidateApproval(false);setHoldoutAttested(false);setGenerated(null);setNotice('');setRetryFailure(null);}}/>
          <button type="button" onClick={()=>{void copyPrompt();}}>
            <ClipboardCopy size={15}/> Copy Prompt</button>
          {copied&&<p role="status">Prompt copied by your action. Paste it into ChatGPT.</p>}
          <p><a href="https://chatgpt.com/" target="_blank" rel="noopener noreferrer">
            Open ChatGPT in a new tab</a></p>
        </div>}
      </section>
      <section aria-label="ChatGPT result review">
        <h2>{prompt?'3. Paste the ChatGPT result':'After preparing the prompt: paste ChatGPT’s JSON result'}</h2>
        <p>Paste the JSON result from ChatGPT. Parser Studio checks it before any parser rule can change.</p>
        <textarea aria-label="ChatGPT result JSON" rows={8} maxLength={MAX_RECIPE}
          spellCheck={false} value={response} onChange={e=>{
            invalidateOperation();setResponse(e.target.value);setReview(null);setComparison(null);setGenerated(null);setRetryFailure(null);setNotice('');setHoldoutAttested(false);setCandidateApproval(false);
          }} placeholder="Paste the JSON result from ChatGPT here."/>
        <button type="button" disabled={!response.trim()||!context||pending||busy}
          className="auto-parser-secondary" onClick={()=>{void validate();}}>Check ChatGPT Result</button>
        {notice&&<p role="status" className="auto-parser-note">{notice}</p>}
        {retryFailure&&attempt<3&&context&&promptCurrent&&<div className="auto-parser-recipe" aria-label="ChatGPT adaptive repair">
          <p>Parser Studio found a problem: {describeFailedCheck(retryFailure.failure)}. The next prompt includes original logs, the previous response and local failure evidence. If additional test logs were supplied, relevant excerpts may be included. Review sensitive information before copying.</p>
          <button type="button" disabled={busy||pending}
            onClick={()=>{void copyImprovedPrompt();}}>
            <ClipboardCopy size={15}/> Copy Improved Prompt · Attempt {attempt+1} of 3
          </button>
        </div>}
        {retryFailure&&attempt===3&&<div>
          <p role="status">Three attempts reached. No rules changed.</p>
          {(retryFailure.failure==='RECIPE_UNSUPPORTED'||retryFailure.nextAction==='SUPPORT')
            ?<a href="https://stellarcyber.ai/support/" target="_blank" rel="noopener noreferrer">Contact Stellar Cyber Support</a>
            :<p>{retryFailure.nextAction==='REVIEW_HOLDOUT'
              ?'Check the field values or add representative test logs before trying again.'
              :retryFailure.nextAction==='MAP_FIELDS'
                ?'Use Map Fields to review the output type.'
                :'Review the failed step before trying again.'}</p>}
        </div>}
        {review?.ok&&<div aria-label="ChatGPT result ready for testing" className="auto-parser-result">
          <strong>ChatGPT result accepted for testing · {review.report.sampleEvents} source event{review.report.sampleEvents===1?'':'s'}</strong>
          <span>No parser rules have changed yet.{!comparison&&!baselineUnchanged?' Sample tests have not run.':''}</span>
          <details className="auto-parser-recipe">
            <summary>Technical change details</summary>
            <span>{review.report.addedMappings} suggested mappings · {review.report.changedStageCount} changed stages ·
              {review.report.mode==='FULL_RECOVERY'?' full parser recovery':' baseline-safe edit'}</span>
          </details>
          <label>Different examples to test the fix <HelpTip label="Different test examples"
            text="Use new, independently collected examples from every relevant event type. Parser Studio tests the complete combined source and rechecks each named type separately."/>
            <textarea aria-label="Additional ChatGPT test logs" rows={4}
              maxLength={MAX_SAMPLE} value={holdout} onChange={e=>{
                invalidateOperation();setHoldout(e.target.value);setHoldoutAttested(false);setCandidateApproval(false);setComparison(null);setGenerated(null);setNotice('');setRetryFailure(null);
              }}/>
          </label>
          {!baselineUnchanged&&<label className="auto-parser-persist-label">
            <input type="checkbox" aria-label="Confirm test examples are different"
              checked={holdoutAttested} onChange={e=>{invalidateOperation();setHoldoutAttested(e.target.checked);setCandidateApproval(false);setComparison(null);setGenerated(null);setNotice('');setRetryFailure(null);}}/>
            These are different log examples from the ones used to create this fix.
          </label>}
          {!baselineUnchanged&&!holdout.trim()&&<button type="button" className="auto-parser-secondary" disabled={busy||pending}
            onClick={()=>{void compareMapping(true);}}>Test Original Sample Only</button>}
          {!baselineUnchanged&&<button type="button" className="auto-parser-secondary" disabled={!holdout.trim()||!holdoutAttested||busy||pending}
            onClick={()=>{void compareMapping(false);}}>Test Proposed Fix</button>}
          {operation==='TEST'&&<p role="status">Testing the proposed fix…</p>}
          {comparison&&<div role="status" aria-label="ChatGPT fix test result">
            <span>Original logs still pass: {originalLogsStillPass(comparison.value)?'YES':'NO'}</span>
            <span>Additional logs tested: {comparison.value.holdoutStatus==='TESTED'?'YES':'NO'}</span>
            <span>Evidence level: {comparison.value.holdoutStatus==='TESTED'?'INDEPENDENT EXAMPLES':'ORIGINAL SAMPLE ONLY'}</span>
            {comparison.evidence==='SAMPLE_ONLY'&&<span>Controlled value variation: {comparison.variation} (synthetic check, not an independent log)</span>}
            {comparison.qualified&&requiredMissing
              ?<><span>Parsing test: {comparison.evidence==='SAMPLE_ONLY'?'SAMPLE PASS (NOT GENERALIZED)':'PASS'}</span>
                <span>Required mapping incomplete. Review missing fields before creating files.</span></>
              :<span>Overall test: {comparison.qualified?(comparison.evidence==='SAMPLE_ONLY'?'SAMPLE PASS (NOT GENERALIZED)':'PASS'):'FAILED'}</span>}
            {!comparison.qualified&&<span aria-label="ChatGPT fix rejection details">
              {explainRejectedChatGPTFix({baseline:comparison.value.baseline,
                holdout:comparison.value.holdout,holdoutIndependence:comparison.value.holdoutIndependence})}
            </span>}
            {comparison.qualified&&<details>
              <summary>Review actual extracted fields before approval</summary>
              <pre className="auto-parser-recipe">{comparison.fieldsPreview}</pre>
            </details>}
          </div>}
          {(comparison||baselineUnchanged)&&<RequiredOutputReview label="Original sample output check" suite={checkedOutput}
             fields={requiredFields} pending={busy||pending} onChange={fields=>{invalidateOperation();setRequiredFields(fields);setCandidateApproval(false);setGenerated(null);}}/>}
           {comparison?.extraSuite&&requiredFields.length>0&&<RequiredOutputReview
             label="Additional sample output check" suite={comparison.extraSuite}
             fields={requiredFields} pending={busy||pending}/>}
           {comparison?.value.holdoutStatus==='TESTED'&&namedLogTypes&&<p>Additional samples were checked as a set. Log types not represented in those examples remain unverified.</p>}
           {!baselineUnchanged&&comparison?.qualified&&<label className="auto-parser-persist-label">
            <input type="checkbox" aria-label={comparison.evidence==='SAMPLE_ONLY'
              ?'Approve sample-only draft':'Approve tested ChatGPT fix'}
              checked={candidateApproval} onChange={e=>{invalidateOperation();setCandidateApproval(e.target.checked);setGenerated(null);setNotice('');setRetryFailure(null);}}/>
            {comparison.evidence==='SAMPLE_ONLY'
              ?'I reviewed the extracted fields and approve a sample-only DRAFT. No independent examples or target validation were performed.'
              :'I reviewed the test result and approve applying this fix.'}
          </label>}
          <button type="button" className="auto-parser-primary"
            disabled={busy||pending||requiredMissing||!!parserExportIdentityIssue(draft.vendor,draft.name)||
              (!baselineUnchanged&&(!comparison?.qualified||!candidateApproval))}
            onClick={()=>{void generateVerifiedDraft();}}>
            {operation==='CREATE'?'Creating parser files…':'Apply Fix & Create Parser Files'} <ArrowRight size={15}/>
          </button>
          {generated?.sourceKey===sourceKey&&generated.goal===goal&&<div className="auto-parser-download"
             aria-label="ChatGPT created parser files">
            <strong>Parser files created successfully</strong>
            <span>{generated.evidence==='UNCHANGED'
              ?'The unchanged previously reviewed parser passed local checks. No different holdout examples were tested in this step.'
              :generated.evidence==='SAMPLE_ONLY'
                ?'DRAFT qualified only against the original input sample. Generalization and Stellar Cyber target behavior remain NOT VERIFIED.'
                :'Original and independently supplied log examples passed local checks. Stellar Cyber target behavior remains NOT VERIFIED.'} Nothing was installed automatically.</span>
            <details className="auto-parser-recipe">
              <summary>Technical verification details</summary>
              <span>Two parser files passed integrity checks before download.</span>
            </details>
            {generated.pair.files.map(file=><button type="button" className="auto-parser-secondary" key={file.name}
              onClick={()=>download(file.name,file.content)}>
              <FileText size={15}/> Download {file.name}</button>)}
            <ReviewedPairPackage key={generated.sourceKey+generated.goal} pair={generated.pair} capabilities={generated.capabilities} port={generated.port}/>
            {familyScope
              ?<button type="button" className="auto-parser-primary"
                onClick={()=>familyScope.onApply(generated.draft)}>
                Apply to event type {familyScope.label}</button>
              :<button type="button" className="auto-parser-secondary" onClick={()=>{
                setDraft(generated.draft);
                onAutoParser();
              }}>Review Fields in Auto Parser</button>}
          </div>}
        </div>}
      </section>
      <p className="auto-parser-note"><ShieldAlert size={16}/>
        If ChatGPT returns something Parser Studio cannot safely use, no parser changes are made.
        Revise the result or return to Auto Parser.</p>
      <button type="button" className="auto-parser-secondary" onClick={onAutoParser}>
        <FileText size={15}/> Return to Auto Parser
      </button>
    </div>
  </main>;
}

const scopeLabel=(scope:FamilyScope)=>(scope.name===UNRECOGNIZED_SCOPE?'Not recognized by any event type':scope.name)+
  ' - '+scope.records.length+(scope.records.length===1?' record':' records')+
  (scope.state==='READ'?', read completely':scope.state==='PARTIAL'?', partly read':'');

const MERGE_NOTICE:Record<string,string>={
  SOURCE_FORMAT_CHANGED:'The result changes how the shared log format is read. Event types share one extraction, so it was not applied.',
  SHARED_MAPPING_CHANGED:'The result changes or removes a field mapping that every event type uses. It was not applied.',
  ENRICHMENT_CHANGED:'The result changes shared enrichment. It was not applied.',
  CLASSIFICATION_CHANGED:'The result changes shared classification. It was not applied.',
  NO_FAMILY_MAPPING:'The result adds no field mapping for this event type. Nothing was changed.',
  DESTINATION_COLLISION:'The result maps a Stellar Cyber field that this parser already fills. It was not applied.',
  NO_SINGLE_DISCRIMINATOR_VALUE:'The records that no event type recognizes do not share one event type value. Add them one type at a time.',
  INVALID_FAMILY:'The merged event types did not pass validation. Nothing was changed.',
  SOURCE_NOT_IN_FAMILY:'The result reads a field that no record of this event type contains. It was not applied.',
  FAMILY_SOURCE_REMOVED:'The result leaves out a field this event type maps; its values would be lost. It was not applied.',
  NO_FAMILY_CHANGE:'The result leaves this event type unchanged. Nothing was applied.',
  UNKNOWN_FAMILY:'The selected event type is no longer part of this parser.',
  NO_EVENT_PROFILES:'This parser no longer has event types.',
};

/** ChatGPT Assisted for a draft with event profiles: one event type at a time.
 * The selected type is projected to an ordinary single-type draft (ParserRecipe v0.2), the existing
 * prepare, review and compare steps run on that type's original lines only, and a reviewed result is
 * merged back into that type. Other event types keep their parsing and mappings. */
function FamilyScopedChatGPT(props:Props){
  const {draft,setDraft,sample,suite,pending,runPreview,onAutoParser}=props;
  const scopes=useMemo(()=>familyScopes(draft,suite)??[],[draft,suite]);
  const [selected,setSelected]=useState('');
  const [applied,setApplied]=useState({count:0,notice:''});
  const active=scopes.find(scope=>scope.name===selected)
    ??scopes.find(scope=>scope.state!=='READ')??scopes[0];
  const scopedSample=active&&suite?familySource(suite,active):'';
  const [scopedDraft,setScopedDraft]=useState<ParserDraft|null>(null);
  const [scopedSuite,setScopedSuite]=useState<{draft:ParserDraft;source:string;suite:SuiteResult}|null>(null);
  // The selected type follows the current parser, including identity edits made above.
  useEffect(()=>{setScopedDraft(active?projectFamilyDraft(draft,active.name):null);},[draft,active?.name]);
  // Every change of the projected draft or of its records is previewed again before it can be used.
  useEffect(()=>{
    if(!scopedDraft||!scopedSample.trim()){setScopedSuite(null);return;}
    let live=true;
    void runPreview(scopedDraft,scopedSample).then(result=>{
      if(live)setScopedSuite({draft:scopedDraft,source:scopedSample,suite:result});
    });
    return ()=>{live=false;};
    // eslint-disable-next-line react-hooks/exhaustive-deps
  },[scopedDraft,scopedSample]);
  const currentSuite=scopedSuite&&scopedSuite.draft===scopedDraft&&scopedSuite.source===scopedSample
    ?scopedSuite.suite:undefined;
  const context=active?familyPromptContext(draft,scopes,active.name):'';
  function apply(candidate:ParserDraft){
    if(!active||!suite)return;
    const merged=mergeFamilyCandidate(draft,active.name,candidate,suite);
    if(!merged.ok){
      setApplied(old=>({count:old.count,notice:MERGE_NOTICE[merged.reason]??'The result was not applied.'}));
      return;
    }
    setApplied(old=>({count:old.count+1,notice:'Applied to event type '+active.name+
      '. Other event types are unchanged. Generate the multi-type parser below to check every event type together.'}));
    setDraft(merged.draft);
  }
  return <>
    <section className="auto-parser-recipe" aria-label="ChatGPT event type selection">
      <h3>Event types in this parser</h3>
      <p>This parser reads several event types. ChatGPT Assisted works on one event type at a time,
        using only that type's original logs. Event types you do not select keep their parsing and mappings.</p>
      <ParserIdentityCard draft={draft} setDraft={setDraft} assisted warnIfPlaceholder={applied.count>0}/>
      {scopes.length>0
        ?<label>Event type to improve
          <select aria-label="ChatGPT event type scope" value={active?.name??''}
            onChange={e=>{setSelected(e.target.value);setApplied(old=>({count:old.count,notice:''}));}}>
            {scopes.map(scope=><option key={scope.name} value={scope.name}>{scopeLabel(scope)}</option>)}
          </select>
        </label>
        :<p role="alert" className="auto-parser-warning">Run a local preview of the original logs first.</p>}
      {applied.notice&&<p role="status" className="auto-parser-note">{applied.notice}</p>}
      <ChatGPTConditionalDraft draft={draft} setDraft={setDraft} sample={sample}
        suite={suite} pending={pending} runPreview={runPreview} onAutoParser={onAutoParser}/>
    </section>
    {active&&scopedDraft&&<ChatGPTAssistCore key={active.name+':'+applied.count} draft={scopedDraft}
      setDraft={update=>setScopedDraft(old=>old&&(typeof update==='function'?update(old):update))}
      sample={scopedSample} setSample={()=>{}} suite={currentSuite} pending={pending||!currentSuite}
      runPreview={runPreview} onAutoParser={onAutoParser}
      familyScope={{label:active.name,context,onApply:apply}}/>}
  </>;
}

export default function ChatGPTAssist(props:Props){
  return props.draft.eventProfiles&&!props.namedLogTypes
    ?<FamilyScopedChatGPT {...props}/>
    :<ChatGPTAssistCore {...props}/>;
}

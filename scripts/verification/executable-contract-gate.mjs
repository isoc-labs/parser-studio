/**
 * Executable architecture gate: prevents accidental shadow semantics and
 * mixed-HEAD E2E certification. Does NOT claim DP import or a formally proven
 * time bound for native Regexp. All validation uses source-only metadata.
 */
import assert from 'node:assert/strict';
import {readFileSync,existsSync} from 'node:fs';
const text=(path)=>readFileSync(path,'utf8');
const json=(path)=>JSON.parse(text(path));
const policy=json('runtime/multipass/semantic-policy.v1.json');
const coverage=json('contracts/execution-coverage.v1.json');
const matrix=json('contracts/executable-capability-matrix.v1.json');
const profiles=json('contracts/target-runtime-profiles.v1.json');

const VALUE_DOMAINS=['ip-address','transport-port','ip-protocol-number','ip-protocol-name','security-disposition',
  'timestamp-with-zone'];
function validateCanonicalPolicy(input){
  assert.equal(input.contract,'parser-studio.semantic-policy.v1');
  const aliases=input.normalizationAliases;
  const advisory=input.advisoryOnlyAliases;
  const allowed=input.advisoryNameOnlySources;
  const types=input.advisoryTargetTypes;
  // Default deny: every table of the policy leads to a listed field only, and every listed field carries its
  // dictionary definition and the basis for taking a name for it. (This replaces a lower bound on the number of
  // aliases: more aliases are not better.)
  const listed=input.autoApprovedTargets,declined=input.autoApprovalDeclined;
  assert.ok(Object.keys(listed).length>0);
  for(const [name,entry] of Object.entries(listed)){
    assert.ok(typeof entry.definition==='string'&&entry.definition.length>0,'listed field without its definition: '+name);
    assert.ok(typeof entry.basis==='string'&&entry.basis.length>80,'listed field without a stated basis: '+name);
    // A name and a data type do not tell a right field from a wrong one: a listed field names the value domain
    // the engine checks every observed value against.
    assert.ok(VALUE_DOMAINS.includes(entry.valueDomain),'listed field without a checked value domain: '+name);
    // The destination-collision rule of the proposals knows root-level official fields only.
    assert.ok(!name.includes('.'),'a nested listed field needs the ancestor-collision rule back: '+name);
    assert.ok(!Object.hasOwn(declined,name),'a field is both listed and declined: '+name);
  }
  for(const [name,entry] of Object.entries(declined))
    assert.ok(typeof entry.definition==='string'&&typeof entry.reason==='string'&&entry.reason.length>20,'declined field without its reason: '+name);
  for(const target of [...Object.values(aliases),...Object.values(advisory),...Object.values(input.explicitPortSourceAliases),
    ...Object.keys(types)])assert.ok(Object.hasOwn(listed,target),'a policy table leads to a field that is not listed: '+target);
  for(const [source,target] of Object.entries(input.explicitPortSourceAliases)){
    assert.equal(aliases[source],target,'explicit ports must share browser semantics');
  }
  for(const required of ['source-port','destination-port','srcport','dstport','srcip','dstip']){
    assert.ok(allowed.includes(required),'missing mandatory name-only identity '+required);
  }
  assert.equal(new Set(allowed).size,allowed.length);
  for(const source of allowed){
    const dest=aliases[source]??advisory[source];
    assert.ok(dest,'unowned advisory alias '+source);
    assert.ok(['ip','port','string'].includes(types[dest]),
      'advisory target needs a reviewed type: '+source);
  }
}
function validateNativeProfiles(input){
  assert.equal(input.contract,'parser-studio.target-runtime-profiles.v1');
  const ruby32=input.profiles.find(p=>p.id==='ci-synthetic-ruby32');
  const ruby24=input.profiles.find(p=>p.id==='stellar70-observed-ruby24');
  assert.equal(ruby32?.ruby,'3.2.11');
  assert.equal(ruby32?.fluentd,'1.17.1');
  assert.equal(ruby32?.targetIndexedEventVerified,false);
  assert.equal(ruby24?.ruby,'2.4.9');
  assert.match(ruby24?.ciContainerImage??'',/^ruby:2\.4\.9@sha256:[0-9a-f]{64}$/);
  assert.equal(ruby24?.fluentd,'1.7.4');
  assert.equal(ruby24?.regexDeadlineCapable,false);
  assert.equal(input.targetVerified,false);
  for(const feature of ['regex-unbounded','syslog-regex-body-unbounded']){
    assert.ok(input.unsupported.some(f=>f.feature===feature&&
      f.profile===ruby24.id&&f.behavior==='FAIL_CLOSED_RUNTIME'&&
      f.shippingExportBehavior==='TARGET_RUNTIME_REGEX_UNSUPPORTED'),
      'an unbounded Ruby2.4 regex cannot be misreported as safe');
  }
  for(const feature of ['regex-bounded','syslog-regex-body-bounded']){
    assert.ok(input.supported.some(f=>f.feature===feature&&
      f.profile===ruby24.id&&f.behavior==='NATIVE_EXECUTION_STATIC_COST_PROOF'),
      'bounded Ruby2.4 regex support must be declared with its proof basis');
  }
  assert.equal(ruby24.regexStaticCostProof?.contract,'parser-studio.ruby24-regex-cost.v1');
  assert.equal(ruby24.regexStaticCostProof?.maxInputBytes,4096);
}
validateCanonicalPolicy(policy);
validateNativeProfiles(profiles);
const shipping=json('contracts/shipping-surface.v1.json');
assert.equal(shipping.contract,'parser-studio.shipping-surface.v1');
assert.equal(shipping.legacyOnlyHttp.mainlineReachable,false);
assert.ok(existsSync('scripts/verification/shipping-entrypoint-reachability.mjs'));
assert.equal(matrix.contract,'parser-studio.executable-capability-matrix.v1');
assert.equal(matrix.targetRuntimeProfiles,'contracts/target-runtime-profiles.v1.json');
assert.equal(matrix.unsupportedTargetRuntime,undefined,'do not duplicate the runtime feature policy');
assert.equal(matrix.independentSemanticCaseCount,26);
assert.ok(existsSync(matrix.independentSemanticOracle));
assert.ok(existsSync(matrix.independentSemanticOracleTruth));
const independent=json(matrix.independentSemanticOracleTruth);
assert.equal(independent.oracleOrigin,'INDEPENDENTLY_AUTHORED_EXPECTED_TARGETS');
assert.equal(independent.cases.length,matrix.independentSemanticCaseCount);
assert.equal(independent.targetIndexedProof,false);
assert.equal(matrix.independentRuntimeProof,false);
assert.equal(matrix.stellar7IndexedProof,false);
assert.deepEqual(
  Object.keys(matrix.formatOraclePaths).sort(),
  [...coverage.extractionFormats].sort(),
  'every advertised extraction grammar needs a declared native oracle');
for(const file of Object.values(matrix.formatOraclePaths))
  assert.ok(existsSync(file),'missing format oracle '+file);
for(const c of matrix.consumers){
  assert.ok(existsSync(c.source),'missing consumer '+c.id);
  assert.ok(existsSync(c.oracle),'missing oracle '+c.id);
  if(c.policy)assert.ok(existsSync(c.policy),'missing policy '+c.id);
  assert.equal(c.targetVerified,false);
}
assert.equal(matrix.consumers.find(c=>c.id==='backend-advisory-hints')?.shippingMainlineRoute,false);
assert.match(text('backend/src/mainline-authoring-server.ts'),/deterministicNameOnlyMappingHttpAvailable:false/);
for(const id of [
  'browser-normalization','backend-advisory-hints',
  'ruby-pair-compiler','browser-http-authoring',
])assert.ok(matrix.consumers.some(c=>c.id===id));
assert.deepEqual(
  readFileSync('backend/semantic-policy.v1.json'),
  readFileSync('runtime/multipass/semantic-policy.v1.json'),
  'backend policy snapshot must be byte-for-byte canonical');
assert.match(text('src/guided/normalizationCandidates.ts'),
  /semanticPolicy\.normalizationAliases/);
assert.match(text('backend/src/mapping-suggestions.ts'),
  /semanticPolicy\.normalizationAliases/);
assert.doesNotMatch(text('backend/src/mapping-suggestions.ts'),
  /const aliases\s*:/);
// One decision in one place: the local Python preview reads a log and names no Stellar field.
assert.ok(!existsSync('runtime/multipass/stellar_dictionary.py'));
assert.ok(!matrix.consumers.some(c=>c.source.startsWith('runtime/multipass/')));
assert.doesNotMatch(text('runtime/multipass/multipass_preview_api.py'),/semantic-policy|targetField/);
assert.doesNotMatch(text('src/guided/multipassPreviewClient.ts'),/targetField|mappingClass/);
for(const domain of VALUE_DOMAINS)
  assert.ok(text('src/guided/normalizationCandidates.ts').includes("['"+domain+"',"),'value domain without a check: '+domain);
assert.ok(existsSync('scripts/verification/mapping-hints-cross-consumer.ts'));
assert.match(text('.github/workflows/quality.yml'),/MAPPING_CROSS_CONSUMER_PARITY_PASS|mapping-hints-cross-consumer\.ts/);
assert.ok(existsSync('scripts/verification/executable-artifact-lineage.ts'));
assert.match(text('.github/workflows/quality.yml'),/parser-studio-artifact-lineage-native/);
assert.match(text('.github/workflows/quality.yml'),/parser-studio-artifact-lineage-web/);
// Ruby 2.4 Regex leaves the shipping export boundary only with a static
// backtracking-cost proof; every other Regex stays refused.
assert.ok(existsSync('backend/src/target-runtime-export.ts'));
assert.ok(existsSync('backend/test/r3-target-regex-export-gate.test.ts'));
assert.match(text('backend/src/mainline-authoring-server.ts'),/requiresUnavailableTargetRegex/);
assert.match(text('backend/src/mainline-authoring-server.ts'),/pairIncludesUnavailableTargetRegex/);
assert.match(text('backend/src/mainline-authoring-server.ts'),/TARGET_REGEX_EXPORT_ERROR/);
assert.match(text('backend/src/target-runtime-export.ts'),/regexExportSupported: true/);
assert.match(text('backend/src/target-runtime-export.ts'),/regexExportMode: "ruby24-static-cost-proof"/);
assert.ok(existsSync('backend/src/ruby24-regex-cost.ts'));
assert.ok(existsSync('backend/test/ruby24-regex-cost.test.ts'));
assert.match(text('backend/src/target-runtime-export.ts'),/ruby: "2.4.9"/);
assert.match(text('backend/src/target-runtime-export.ts'),/fluentd: "1.7.4"/);
assert.match(text('src/guided/backendCapabilities.ts'),/TARGET_RUNTIME_REGEX_UNSUPPORTED/);
assert.match(text('backend/src/compiler.ts'),/Regexp\.respond_to\?\(:timeout=\)/);
assert.match(text('backend/src/compiler.ts'),/Native Regex unsupported/);
const workflow=text('.github/workflows/quality.yml');
assert.match(workflow,/H4_RELEASE_ELIGIBILITY_NOT_EVALUATED_ON_PR/);
assert.match(workflow,/GITHUB_EVENT_NAME.*pull_request/);
assert.match(workflow,/for label in P0 P1/);
assert.doesNotMatch(workflow,/ref: 03624952a8c097e5423df32b40ec64137f029f49/);
const exactPrHeadExpr="${{ github.event_name == 'pull_request' && github.event.pull_request.head.sha || github.sha }}";
assert.equal(workflow.split('ref: '+exactPrHeadExpr).length-1,5,
  'all 5 GitHub Actions checkouts must use exact PR source commit');
assert.match(workflow,/needs: \[native-isolated-synthetic, web-quality, browser-regression\]/);
assert.match(workflow,/actions\/download-artifact@v4/);
assert.match(workflow,/reconcile-artifact-lineage\.mjs/);
assert.ok(workflow.includes('PARSER_STUDIO_BACKEND_HEAD: '+exactPrHeadExpr),
  'browser backend source must follow exact frontend PR head');
assert.equal(workflow.split('PARSER_STUDIO_EXPECTED_SOURCE_HEAD: '+exactPrHeadExpr).length-1,5,
  'all source-validating and release-reconciliation steps must state the exact source SHA');
assert.doesNotMatch(workflow,/PARSER_STUDIO_BACKEND_HEAD: \$\{\{ github\.sha \$\}\}/);
assert.doesNotMatch(workflow,/r\.sourceHead!==process\.env\.GITHUB_SHA/,
  'lineage receipts must compare actual PR source SHA, not GitHub synthetic merge SHA');
assert.equal(
  workflow.split('r.sourceHead!==process.env.PARSER_STUDIO_EXPECTED_SOURCE_HEAD').length-1,
  2,'both Native and Web receipt verifiers must check the same PR source SHA');
assert.match(text('playwright.config.ts'),/liveBackend&&actual!==frontendHead/);
assert.doesNotMatch(workflow,/--grep-invert /);
// Assert a deliberately corrupted contract is detected by the same
// function used on actual source (without mutating repository files).
for(const mutate of [
  p=>{p.explicitPortSourceAliases['source-port']='dstport';},
  p=>{p.advisoryNameOnlySources=p.advisoryNameOnlySources.filter(x=>x!=='srcport');},
]){
  const copy=structuredClone(policy);mutate(copy);
  assert.throws(()=>validateCanonicalPolicy(copy));
}
const forged=structuredClone(profiles);
forged.profiles.find(p=>p.id==='stellar70-observed-ruby24').regexDeadlineCapable=true;
assert.throws(()=>validateNativeProfiles(forged));
console.log('EXECUTABLE_CONTRACT_GATE_PASS: policy, consumers, oracle inventory, runtime truth and same-HEAD CI; targetIndexedProof=false');
// The real UDP reception gate must stay wired to the pinned Ruby 2.4.9 image and the
// shipped Fluentd release, and must run sealed (no network namespace at execution).
assert.match(workflow,/ruby24-fluentd-udp-reception:/);
assert.match(text('scripts/verification/ruby24-fluentd-udp-gate.sh'),/--network none/);
assert.match(text('backend/native_isolation/Dockerfile.ruby24-fluentd'),/fluentd -v 1\.7\.4/);

# Automatic-approval contract: final closure of default deny (2026-11-28)

Change record and evidence. Written by the executor that made the change; **this is not an independent audit**.
Tree: PR #8 (`fix/root-cause-closure-20261127`), on top of `6eba603`. It corrects
`20261128-default-deny-automatic-mapping.md` (see the notice at its top).

## 1. What the independent audit of 6eba603 found, and whether it reproduces

| Finding | Log | Reproduced at the content of 6eba603 |
| --- | --- | --- |
| F-01 | `{"srcip":"192.0.2.1","srcmac":"not-a-mac-1","vlan":5001,"url":"not-a-url-1","severity":71,"hostname":"edge-1"}` | yes: the candidate engine approved `srcip`, `srcmac`, `vlan`, `url`; the auditor's browser run and downloaded Ruby wrote all four as official fields |
| F-02 | `CEF:0\|Imperva\|Cloud WAF\|1\|1\|Request\|5\|src=192.0.2.1 dst=198.51.100.2 cpt=50123 spt=443 proto=TCP` | yes: the Python preview named `cef_extension.spt` `srcport`; the browser engine and the Ruby kept `cpt` and `spt` as vendor fields |

F-02 was shown only in the advanced "Deeper local log analysis" panel ("Suggested Stellar Cyber field names"). The
draft, the Map Fields stage and the generated parser were decided by the browser engine alone. So the defect was a
wrong recommendation on the screen, not a wrong parser; it contradicted what the product then generated.

The claim "It never approves what TypeScript denies" in the earlier document was false. It rested on the shared
corpus only, which had no record with `cpt` beside `spt`.

## 2. Root cause

One cause behind both findings: **the decision "this source is that official field" had no condition that could
fail for a wrong value of the right type, and it was made in two places.**

- An allow-list entry carried prose (`definition`, `basis`). The engine approved "listed + data type fits". For five
  of the thirteen listed fields the data type is the only check that exists (`string` for `srcmac`, `url`,
  `username`, `rule.name`; `integer` for `vlan`), so a name was enough.
- The tests could not see it: the exhaustive test sampled "values its own protections accept" and read the list from
  the policy file, so a field on the list was expected to be approved whatever its values were. The browser helper
  `LISTED_OFFICIAL_FIELDS` also read the policy file.
- The Python preview made its own, smaller decision from the same data (and a third copy of the CEF aliases lived in
  the browser client). Sharing data does not make two decisions agree; the code-level rules (cpt/spt, server ports,
  protocol evidence) existed in TypeScript only.

Found while closing it, same class (the browser test of this change caught it): on the Auto Parser path the
competition check (two sources for one official field) was evaluated against the vendor names the draft had just
generated. A vendor field named `timestamp` occupied the name and hid `event_time`, so `timestamp` became official
although two fields claimed the time. Screen and Ruby agreed, and both were wrong. This was the same at 6eba603.

## 3. The contract, and how each condition is enforced

`AUTO_APPROVAL = APPROVED_TARGET ∧ ESTABLISHED_SOURCE_SEMANTICS ∧ VALID_SOURCE_CONTEXT ∧ VALID_DATA_TYPE ∧
VALID_VALUE_DOMAIN ∧ NO_SEMANTIC_CONFLICT`

| Condition | Enforced by (existing structure) | Change |
| --- | --- | --- |
| APPROVED_TARGET | `autoApprovedTargets` of the shared policy | 13 → 8 entries |
| ESTABLISHED_SOURCE_SEMANTICS | same-name / `normalizationAliases` / CEF-LEEF keys defined by the format | 3 aliases of removed targets dropped (`uri`, `username`, `policy-name`) |
| VALID_SOURCE_CONTEXT | `recordLevelSource` (root, reader container), translated-segment rule | unchanged |
| VALID_DATA_TYPE | `convertValue` (shared value contract) | unchanged |
| VALID_VALUE_DOMAIN | **each entry names a `valueDomain`; the engine checks every observed value against it** | new requirement; the checks are the existing `convertValue` readers and the existing closed vocabularies; no validator was written |
| NO_SEMANTIC_CONFLICT | `incompatibleVendorMeaning` (cpt/spt, action verbs), transport evidence, server-port rule, competing sources | competition now counted over the record, not over the draft's vendor names |

The domains: `ip-address`, `transport-port`, `ip-protocol-number` (0–255), `ip-protocol-name`
(`officialProtocolNames`), `security-disposition` (`securityDispositions`), `timestamp-with-zone`. A target whose
entry names no domain the engine checks is not approved (fail closed). `executable-contract-gate.mjs` refuses a
listed field without one, a nested listed field, and any mapping decision in the Python runtime.

## 4. The thirteen fields

| Field | 7.0 definition | Domain the shared contract can check | Decision |
| --- | --- | --- | --- |
| srcip | Source IP address of the session. | IP address (`convertValue` ip) | RETAIN |
| dstip | Destination IP address of the session. | IP address | RETAIN |
| srcport | Layer 4 source port. | 0–65535 (`convertValue` port) + TCP/UDP evidence | RETAIN |
| dstport | Layer 4 destination port. | 0–65535 + TCP/UDP evidence | RETAIN |
| proto | IP header protocol type (1 ICMP, 2 IGMP, 6 TCP, 17 UDP) | integer 0–255 (IANA registry) | RETAIN |
| proto_name | Layer 4 protocol name: TCP, UDP, ICMP or IGMP. | closed list `officialProtocolNames` | RETAIN |
| action | The action to be taken, e.g. allow or block. | closed list `securityDispositions` | RETAIN |
| timestamp | Time of an action. | ISO 8601 with an explicit zone | RETAIN |
| srcmac | Source MAC address. | none (string only) | REMOVE |
| vlan | VLAN ID. | none (integer only; 802.1Q is 1–4094, and a source called vlan may hold a name) | REMOVE |
| url | The URL that is a reference to a web resource. | none: RFC 3986 section 4.2 makes a relative reference out of almost any text (`not-a-url-1` is a valid `path-noscheme`), and vendors write a path, a host, a category or a list name under the same key | REMOVE |
| username | The user name. | none (free text; and which user: subject, target, administrator) | REMOVE |
| rule.name | Security rule name. | none (free text) | REMOVE |

No validator was added for the five: a MAC syntax check would still not show that `srcmac` is the source MAC of the
session, and a URL check cannot exist (above). They keep their names and values in the manufacturer namespace and
remain available to the ChatGPT mapping the user confirms and to manual mapping (browser test 2).

Per-field valid, invalid and ambiguous samples, each with its source, are the 51 cases of `autoApprovalContract` in
`contracts/conformance-cases.v1.json`.

## 5. Python preview

The preview's mapping projection (`runtime/multipass/stellar_dictionary.py`, 404 lines), its result key
`dictionary`, the browser client's validation of it and the UI block are removed. The preview still reads the log
(fields, spans, residuals, issues, redaction). The browser client drops a `dictionary` member an older preview server
may still send. No mapping recommendation remains that is not the one the parser is generated from.

## 6. Expectations changed, and why

Every changed expectation is commented in place with the date and the reason. None was deleted to make a test pass.

| Where | Before | After | Independent basis |
| --- | --- | --- | --- |
| `contracts/conformance-cases.v1.json` defaultDeny | `allow-username/url/vlan/srcmac` allow | `declined-*` refuse | section 4 |
| `autoApprovalContract` (new) | — | 51 cases: per retained field valid, invalid, ambiguous; per removed field valid-looking and invalid | each case cites RFC 791/4291, RFC 6335, IANA protocol numbers, RFC 3339, IEEE 802 / 802.1Q, RFC 3986, the Stellar definitions, the Imperva log structure |
| `defaultDenyMapping20261128.test.ts`, `tests/normalizationAcceptance.ts` | list read from the policy file | literal list of 8 | owner contract; a list read from the product cannot fail |
| unit tests (EDR userName, Juniper policy-name, nested rule.name, sparse url, family username/rule.name, vendor holdout counts 11→10, 12→10, 11→10) | official | vendor field, value kept | section 4 |
| browser specs (common EDR, Juniper SD, docs practice ×2, Stellar 7.0 families ×2, nested names) | username, rule.name official | vendor field, value kept | section 4 |
| `contracts/semantic-identity-independent-goldens.v1.json` | `username-identity`, `url-identity` approved | refused | section 4 |
| `evals/golden-corpus/stellar70-semantic-goldens.v1.json` | srcmac, vlan official | `notOfficial` (value kept, not written) | section 4 |
| `scripts/verification/vendor-holdout-native-gate.py` FALLBACK | — | FortiGate `url`, SRX `username` kept under own name | value-preservation check |
| oracle / mutant scripts | username, srcmac, vlan HIGH; URL-shaped url HIGH; policy-name → rule.name | absent; value-domain negatives added | section 4 |
| `mcv2-canonical-mutants.mjs` ancestor collision on `rule.name` | conflict | no official destination, no conflict | rule.name not listed |
| Python tests | asserted the removed projection | assert the preview names no field and keeps every value | section 5 |

## 7. Evidence

### 7.1 The auditor's probe, unchanged

`tests/independent-acceptance-probe.spec.ts` was copied byte for byte (sha256 `7db0dc81087519c3…`) from the
auditor's worktree into this tree, run, and removed again; the auditor's worktree and evidence were not touched. Real
Chromium, real backend, downloaded Ruby run on Ruby 2.4.9:

| Scenario | Official on the screen | Downloaded Ruby, event 1 |
| --- | --- | --- |
| `invalid_identifiers` | `srcip` only | `srcip` official; `srcmac "not-a-mac-1"`, `vlan 5001`, `url "not-a-url-1"`, `hostname`, `severity` under the manufacturer namespace |
| `valid_identifiers` | `srcip` only | same, with the well-formed values kept under their own names |
| `cef_port_roles` | `src→srcip`, `dst→dstip`, `proto→proto_name` | `cpt`, `spt` under the manufacturer namespace |

At 6eba603 the same probe had `srcmac`, `vlan`, `url` official.

### 7.2 Browser and Ruby, against the specification

`tests/default-deny-mapping-20261128.spec.ts` (16 journeys, all pass):

- the two default-deny journeys, with `username`, `vlan`, `srcmac`, `url` now on the not-listed side; the second maps
  `username` and `srcmac` through a ChatGPT JSONata reply the user confirms and `vlan` by hand, and checks the
  Ruby output for them. **The ChatGPT reply is a fixed test fixture, not a real ChatGPT response; ChatGPT was not
  called.**
- the two audit logs exactly as the auditor wrote them, on the screen, in the downloaded Ruby, and against the real
  local preview (its response names no Stellar field);
- one journey per field (13): every corpus case of the field, the screen's official rows compared with the case's
  expectation, every record run through the downloaded Ruby (Ruby 2.4.9) and compared with the same expectation,
  plus every value that did not become official must still be in the output. Screen and Ruby are compared with the
  specification, not with each other. Its first run found the `timestamp` defect of section 2.

### 7.3 Fault injection

33 faults on isolated copies of the final tree (one copy per fault, made and run outside the repository, nothing
committed): the 18 faults of the earlier record in their seven classes, adapted where the code they hit was removed
(B2 and C3 now make the Python preview decide a mapping again), and 15 faults in seven new classes. A fault counts as
detected only by a check that fails for the reason the fault introduces; time-outs of the loaded machine are not
counted.

| Id | Class | Fault | Detected by | Detected |
| --- | --- | --- | --- | --- |
| A1 | 1 wrong source/destination | ASA "Built outbound" initiator taken for the source (TS + Python, Ruby regenerated) | unit 2; template-set, semantic-oracle-ts; Python 1; backend 2 | yes |
| A2 | 1 wrong source/destination | policy alias src→dstip, dst→srcip | unit 37 | yes |
| B1 | 2 NAT / original endpoint | member of an object taken for a field of the record (context check removed) | unit 42; tsc, spec-contract, identity-oracle, mcv2-candidate-mutants, mapping-hints | yes |
| B2 | 2 NAT / original endpoint | Python preview decides a mapping again, from members of objects | exec-contract, mcv2-py, py-policy; Python 9 | yes |
| B3 | 2 NAT / original endpoint | policy lists a translated address as an alias | unit 7; mcv2-candidate-mutants | yes |
| C1 | 3 incompatible score/unit | allow-list not consulted | unit 102; spec-contract, identity-oracle, mcv2-candidate-mutants | yes |
| C2 | 3 incompatible score/unit | policy lists severity and duration | unit 4; tsc, exec-contract | yes |
| C3 | 3 incompatible score/unit | Python preview proposes hostname and severity | exec-contract, mcv2-py, py-policy; Python 9 | yes |
| C5 | 3 incompatible score/unit | policy lists sha256 with a plausible basis and a made-up domain | unit 3; exec-contract | yes |
| U1 | 4 control removed while edited | identity card mounted only while the placeholder is shown | browser 1 of 3 | yes |
| U2 | 4 control removed while edited | Version input remounted when it becomes empty | browser 31 of 38 | yes |
| S4 | 5 old result reused | Assisted checks survive a change of the logs | unit 1 | yes |
| S5 | 5 old result reused | created files and evidence not bound to the input | browser 1 of 56 | yes |
| L1 | 6 original value lost | browser preview drops unmapped fields | unit 50; tsc | yes |
| L2 | 6 original value lost | lost key=value pair reported FULL (Ruby regenerated) | unit 15; template-set; backend 13 | yes |
| L3 | 6 original value lost | generated Ruby drops every vendor field | browser 1 of 1 | yes |
| R1 | 7 Ruby differs from screen | Ruby swaps srcip and dstip | browser 1 of 1 | yes |
| R2 | 7 Ruby differs from screen | Ruby writes hostname/severity/policyid as official | browser 1 of 1 | yes |
| V1 | 8 value format check removed | any text is an IP address | unit 23; identity-oracle, mcv2-candidate-mutants; browser 1 of 1 | yes |
| V2 | 8 value format check removed | any value is a timestamp | unit 114; mcv2-candidate-mutants | yes |
| V3 | 8 value format check removed | closed vocabularies (protocol name, action) not consulted | unit 24; tsc, identity-oracle, mcv2-candidate-mutants | yes |
| G1 | 9 value range check removed | any integer is a protocol number | unit 5; mcv2-candidate-mutants | yes |
| G2 | 9 value range check removed | any integer is a port | unit 9; identity-oracle, mcv2-candidate-mutants, mapping-hints | yes |
| X1 | 10 source context check removed | any object taken for the container of the reader | unit 42; tsc, identity-oracle, mcv2-candidate-mutants, mapping-hints | yes |
| M1 | 11 semantic compatibility bypassed | vendor-meaning conflict rule (cpt/spt, action verbs) not consulted | unit 6; tsc, identity-oracle, mcv2-candidate-mutants; browser 1 of 1 | yes |
| M2 | 11 semantic compatibility bypassed | protocol evidence beside a port not consulted | unit 38; tsc, identity-oracle, mcv2-candidate-mutants | yes |
| K1 | 12 allow-list bypassed | vlan listed again under an existing domain | unit 5; mcv2-candidate-mutants; browser 1 of 1 | yes |
| K2 | 12 allow-list bypassed | srcmac listed again without a domain | unit 2; tsc, exec-contract | yes |
| K3 | 12 allow-list bypassed | username reached through an alias table | unit 2; exec-contract | yes |
| P1 | 13 Python recommends a refused field | preview names spt srcport again (F-02) | exec-contract, mcv2-py, py-policy; Python 9 | yes |
| P2 | 13 Python recommends a refused field | same, and the browser client keeps the recommendation | unit 1; exec-contract, mcv2-py, py-policy; Python 9 | yes |
| W1 | 14 screen and Ruby wrong alike | competition counted against the draft's vendor names again | unit 1; browser 1 of 16 | yes |
| W2 | 14 screen and Ruby wrong alike | Auto Parser applies review-only proposals | unit 45; browser 1 of 1 | yes |

All 33 are detected by checks that CI runs. Six are seen only by browser journeys (U1, U2, S5, L3, R1, R2, as
before). W1 is the defect this change found; it is detected by exactly two tests, the Auto Parser contract test and
the browser journey for `timestamp`, so that barrier is narrow.

The candidate mutation gate: 90.19 % (239 of 265 non-equivalent mutants, 8 equivalent). It is not offered as
evidence of safety.

### 7.4 Regression on the final tree

| Check | Result |
| --- | --- |
| `tsc -b`, backend `check` and `build`, web `build` | pass |
| Unit tests (vitest) | 2,739 pass, 0 fail (106 of them in `autoApprovalContract20261128.test.ts`) |
| Python (`unittest discover`) | 274 tests; 1 fails as before the change (`test_nginx_public_no_login_https_and_post_origin_gate` needs the preview host) |
| Backend tests with Ruby 2.4.9 | the same 4 environment failures as on 6eba603, no new failure |
| Repository gates | specification contract, executable contract, download sink, reachability, grammar and ts2rb verify, duplication ratchet, template set (unchanged), semantic oracle TS, identity oracle and its fault test, mapping hints, canonical cross-engine (Ruby 2.4.9), canonical, allocation and bounded candidate AST scores, selected candidate mutants: pass |
| Browser (Chromium, full suite, 3 workers) | 568 journeys: 553 pass, 13 skipped as before, 2 fail as before (`novice-declared-schema` cannot write `/tmp/*.png` on the work server). Two journeys failed in the first full run for this change and were corrected with stated reasons: `issue232` (Juniper policy name is a vendor field now: 7 → 6 official fields) and `ai-split-merge-backend` (split and merge need a mapped field: the user now maps `username` by hand first) |
| Downloaded artifacts | structure contract on every file the run downloaded: pass; golden Ruby gate on Ruby 2.4.9 (local mode): 14 golden cases, 6 assisted, 4 mixed ASA, 15 mapping cases, 27 holdout events with unmapped values preserved: pass |
| Auditor's probe (copied unchanged) | 3 of 3 pass, results in 7.1 |

The container form of the Ruby gates and the six browser shards run in CI on the exact head.

## 8. Constraints that remain (not defects of this change)

- The generated Ruby enforces the data type of a mapping at run time (`parserstudio_coerce`: ip, port, integer,
  timestamp). The value domains (protocol 0–255, the closed vocabularies) are checked on the sample only; a later
  event with `action=login` under a mapping approved from `allow`/`deny` is written with the value it has. Moving
  the domain check into the run time needs a template change, which is not permitted here.
- Fewer automatic mappings: user names, URLs, rule names, MAC addresses and VLAN IDs are vendor fields until the
  user maps them (ChatGPT with confirmation, or by hand).
- The backend name-only hints API (`mapping-suggestions.ts`, REVIEW_REQUIRED, not called by the UI) still answers
  for the advisory names that lead to the eight listed fields.
- The definitions, bases and domains are the executor's reading of the 7.0 dictionary and the cited specifications.
  An independent review of them is still required.

"""The local Multi-Pass preview reads a log. It decides no field mapping.

Requirement (owner instruction 2026-11-28, independent audit of 6eba603, F-02): which official Stellar field a
source field becomes is decided in one place, the candidate engine of the browser
(src/guided/normalizationCandidates.ts), because that decision is what the generated parser is written from.
Until 2026-11-28 this preview made a second, smaller decision of its own and showed it to the user; for a CEF
record that carries both cpt and spt it named cef_extension.spt as srcport while the browser left both unmapped.

The expectations below are that requirement and the logs of the audit. They are not read from the product.
(Until 2026-11-28 this file asserted the port rule of the removed module runtime/multipass/stellar_dictionary.py;
the same rule is asserted on the one remaining decision in src/guided/sourcePortPolicy.test.ts and
src/guided/autoApprovalContract20261128.test.ts.)
"""
import json
import sys
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
RUNTIME=ROOT/'runtime'/'multipass'
sys.path.insert(0,str(RUNTIME))
from multipass_preview_api import preview,preview_batch

# What a preview result consists of. A new key is a deliberate change of this list.
RESULT_KEYS={'contract','status','syntax','sourceSha256','sourceBytes','fields','spans','residuals','issues',
             'redaction','nativeVerified','targetVerified'}
AUDIT_CEF=('CEF:0|Imperva|Cloud WAF|1|1|Request|5|src=192.0.2.1 dst=198.51.100.2 cpt=50123 spt=443 proto=TCP')
AUDIT_JSON=('{"srcip":"192.0.2.1","srcmac":"not-a-mac-1","vlan":5001,"url":"not-a-url-1","severity":71,'
            '"hostname":"edge-1"}')
LOGS=(
    AUDIT_CEF,
    AUDIT_JSON,
    'action=block proto=17 srcport=53215 dstport=443 srcip=192.0.2.1 dstip=198.51.100.2',
    'action=close srcip=192.0.2.1 dstip=198.51.100.2 dstport=443',
    'proto=1 srcport=594 dstport=10400 srcip=192.0.2.1 dstip=198.51.100.2',
    'proto_name=icmp srcport=8 dstport=0 srcip=192.0.2.1',
    ('<14>1 2019-11-14T11:12:46.573+01:00 SRX-GW1 RT_FLOW - RT_FLOW_SESSION_CREATE '
     '[junos@67.43.156.15 source-port="37233" destination-port="161" username="alice" action="deny"]'),
    'CEF:0|Vendor|Product|1|100|Name|5|src=192.0.2.1 spt=50123 dst=198.51.100.2 dpt=443 act=blocked',
)


def names_a_target(value)->bool:
    """True when anything in a result says which Stellar field a source field is."""
    text=json.dumps(value)
    return any(word in text for word in ('targetField','dictionary','mappingClass','documentedType'))


class PreviewDecidesNoMapping(unittest.TestCase):
    def test_a_result_names_no_stellar_field_for_any_source_field(self):
        for raw in LOGS:
            with self.subTest(raw=raw[:40]):
                result=preview(raw)
                self.assertEqual(RESULT_KEYS,set(result))
                self.assertFalse(names_a_target({key:value for key,value in result.items() if key!='fields'}))
                self.assertEqual('SOURCE_PARSED',result['status'])

    def test_a_batch_result_names_no_stellar_field_either(self):
        batch=preview_batch('\n'.join(LOGS))
        events=batch['events']
        self.assertEqual(len(LOGS),len(events))
        for event in events:
            self.assertNotIn('dictionary',event)
            self.assertFalse(names_a_target({key:value for key,value in event.items() if key!='fields'}))

    def test_the_audit_cef_record_keeps_both_ports_under_their_own_names(self):
        result=preview(AUDIT_CEF)
        self.assertEqual({'src':'192.0.2.1','dst':'198.51.100.2','cpt':'50123','spt':'443','proto':'TCP'},
                         result['fields']['cef_extension'])

    def test_the_audit_json_record_keeps_every_name_and_value(self):
        result=preview(AUDIT_JSON)
        self.assertEqual(json.loads(AUDIT_JSON),result['fields'])

    def test_the_runtime_holds_no_second_mapping_decision(self):
        self.assertFalse((RUNTIME/'stellar_dictionary.py').exists())
        for module in sorted(RUNTIME.glob('*.py')):
            text=module.read_text()
            for word in ('semantic-policy','autoApprovedTargets','normalizationAliases','targetField'):
                with self.subTest(module=module.name,word=word):
                    self.assertNotIn(word,text)


if __name__ == '__main__':
    unittest.main()

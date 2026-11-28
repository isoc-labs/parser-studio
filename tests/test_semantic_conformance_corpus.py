"""The local Multi-Pass preview reads every log of the shared fixture corpus and keeps its source values.

Until 2026-11-28 this file compared a mapping decision of the preview with the corpus. That decision was removed
(independent audit of 6eba603, F-02: it disagreed with the browser); the corpus answers are asserted on the one
remaining decision in src/conformanceCorpus20261107.test.ts and src/guided/autoApprovalContract20261128.test.ts.
What is left for the preview is what it still does: read the log, keep each value under its own name, and name
no Stellar field.
"""
import json
import sys
import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"runtime"/"multipass"))
from multipass_preview_api import preview

CASES=json.loads((ROOT/"contracts"/"conformance-cases.v1.json").read_text())

class SharedCorpusIsReadWithoutAMapping(unittest.TestCase):
    def read(self,raw):
        result=preview(raw)
        self.assertEqual("SOURCE_PARSED",result["status"],raw)
        self.assertNotIn("dictionary",result)
        return result["fields"]

    def test_canonical_versioned_corpus(self):
        self.assertEqual("parser-studio.cross-engine-corpus.v1",CASES["contract"])
        self.assertEqual("independently-authored-synthetic",CASES["origin"])

    def test_protocol_evidence_cases_keep_their_ports(self):
        for item in CASES["portEvidence"]:
            with self.subTest(id=item["id"]):
                field="proto" if "proto" in item else "proto_name"
                fields=self.read(f'{field}={item[field]} srcport=594 dstport=10400 srcip=192.0.2.1')
                self.assertEqual(["594","10400","192.0.2.1",str(item[field])],
                                 [str(fields[name]) for name in ("srcport","dstport","srcip",field)])

    def test_default_deny_cases_keep_their_value(self):
        for item in CASES["defaultDeny"]:
            with self.subTest(id=item["id"]):
                fields=self.read(f'{item["field"]}={item["value"]} srcip=192.0.2.1')
                self.assertEqual(item["value"],str(fields[item["field"]]))

    def test_a_member_of_an_object_stays_inside_that_object(self):
        for item in CASES["memberOfObject"]:
            with self.subTest(id=item["id"]):
                self.assertEqual(item["record"],self.read(json.dumps(item["record"])))

    def test_explicit_port_labels_keep_their_value(self):
        for case in CASES["explicitPortAliasEvidence"]:
            with self.subTest(case=case["id"]):
                fields=self.read(f'proto={case["proto"]} source-port={case["sourcePort"]} '
                                 f'destination-port={case["destinationPort"]} srcip=192.0.2.1')
                self.assertEqual(case["sourcePort"],str(fields["source-port"]))
                self.assertEqual(case["destinationPort"],str(fields["destination-port"]))

    def test_every_record_of_the_automatic_approval_cases_is_kept_as_written(self):
        for item in CASES["autoApprovalContract"]["cases"]:
            for record in item["records"]:
                with self.subTest(id=item["id"]):
                    self.assertEqual(record,self.read(json.dumps(record)))

    def test_a_protocol_name_outside_the_vocabulary_is_kept(self):
        for value in ["unknown","https","gre","ospf","icmpv6"]:
            with self.subTest(name=value):
                self.assertEqual(value,self.read(f"proto_name={value} srcip=192.0.2.1")["proto_name"])

    def test_preview_package_carries_no_mapping_policy(self):
        # The preview decides no mapping, so the mapping policy is not part of its package.
        package_script=(ROOT/"ops"/"preview-domain"/"prepare-private-preview.sh").read_text()
        self.assertIn('cp runtime/multipass/*.py "$STAGE/multipass/"',package_script)
        self.assertNotIn("semantic-policy",package_script)

if __name__=="__main__":
    unittest.main()

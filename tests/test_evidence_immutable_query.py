"""Synthetic claim primitives and observer-clock cardinality regressions."""
import json
import unittest
from szl_receipt.evidence import Claim, ClaimValidationError, EvidenceInventory, EvidenceService, ModelEvidence


def measured(**overrides):
    data=dict(claim_id="evaluation/a",slot="evaluation",status="MEASURED",
              evidence_uri="https://example.invalid/fixture",artifact_digest="a"*64,
              evaluated_at="2026-12-27T00:00:00Z",evaluator="fixture")
    data.update(overrides)
    return data


class ImmutableQueryTests(unittest.TestCase):
    def test_direct_and_dict_reject_every_nonstring_field(self):
        fields=("claim_id","slot","status","summary","evidence_uri","artifact_digest",
                "evaluated_at","evaluator","named_gap","notes")
        class TextSubclass(str):
            pass
        for name in fields:
            for value in ([],{},None,True,123,TextSubclass("fixture")):
                for constructor in (lambda d:Claim(**d),Claim.from_dict):
                    with self.subTest(name=name,value_type=type(value),constructor=constructor), self.assertRaises(ClaimValidationError):
                        constructor(measured(**{name:value}))

    def test_unverified_optional_fields_cannot_alias_mutable_values(self):
        for status,overrides in (("SELF_ASSERTED",{}),("MISSING",{"named_gap":"missing fixture"})):
            for field in ("notes","summary","evidence_uri","artifact_digest","evaluator","evaluated_at"):
                for constructor in (lambda d:Claim(**d),Claim.from_dict):
                    with self.subTest(status=status,field=field),self.assertRaises(ClaimValidationError):
                        constructor(dict(claim_id="fixture/a",slot="evaluation",status=status,**overrides,**{field:[]}))
            for horizon in ([],{},True,0,-1,"1"):
                with self.subTest(status=status,horizon=horizon), self.assertRaises(ClaimValidationError):
                    Claim.from_dict(dict(claim_id="fixture/a",slot="evaluation",status=status,**overrides,max_age_days=horizon))

    def test_valid_serialized_claim_is_independent_of_caller_and_output(self):
        data=measured(summary="synthetic summary",notes="synthetic notes",max_age_days=2)
        c=Claim.from_dict(data)
        record=ModelEvidence("synthetic-model","fixture-revision",[c])
        inv=EvidenceInventory([record])
        before=json.dumps(record.to_dict(),sort_keys=True)
        data["summary"]="modified caller"
        data["notes"]=[]
        output=record.to_dict()
        output["slots"]["evaluation"]["claims"][0]["notes"]="modified output"
        self.assertEqual(json.dumps(inv.get("synthetic-model").to_dict(),sort_keys=True),before)

    def test_coverage_clock_omission_and_exact_single_value(self):
        c=Claim.from_dict(measured())
        svc=EvidenceService(EvidenceInventory([ModelEvidence("synthetic-model","r",[c])]))
        for query in ("","as_of=2026-12-27T00:00:00Z","as_of=2026-12-27T00:00:00%2B00:00"):
            with self.subTest(query=query):
                status,body=svc.handle("/api/coverage",query)
                self.assertEqual(status,200)
                self.assertEqual(body["denominator"],1)
        valid="as_of=2026-12-27T00:00:00Z"
        for query in ("as_of","as_of=","as_of=%20",valid+"&as_of=bad",
                      "as_of=bad&"+valid,valid+"&"+valid,valid+"&%61s_of=",
                      "as_of=&"+valid,"as_of=%ff","as_of=2026-12-27T00:00:00",
                      "as_of=2026-02-30T00:00:00Z"):
            with self.subTest(query=query):
                status,body=svc.handle("/api/coverage",query)
                self.assertEqual(status,400)
                self.assertEqual(body["error"]["code"],"bad_request")
                self.assertNotIn("denominator",body)


if __name__=="__main__":
    unittest.main()

"""Synthetic metadata admission only; no real receipt, signer or model."""
import datetime as dt
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from szl_receipt.evidence import claims, inventory, EvidenceService


def measured(**overrides):
    value = dict(claim_id="evaluation/a",slot="evaluation",status=claims.MEASURED,
                 evidence_uri="https://example.invalid/fixture",artifact_digest="a"*64,
                 evaluated_at="2026-12-27T00:00:00Z",evaluator="fixture")
    value.update(overrides)
    return claims.Claim.from_dict(value)


class SnapshotFollowupTests(unittest.TestCase):
    def test_direct_model_constructor_snapshots_and_validates(self):
        original = []
        rec = inventory.ModelEvidence("synthetic-fixture","fixture-rev",original)
        inv = inventory.EvidenceInventory([rec])
        original.append(measured())
        self.assertEqual(rec.claims,())
        self.assertEqual(inv.coverage()["slot_coverage"]["evaluation"][claims.MEASURED],0)
        c=measured()
        for args in ((" ", "r", [c]), ("m","", [c]), ("m","r",[c,c]),
                     ("m","r",[SimpleNamespace(status=claims.MEASURED)]), ("m","r",{})):
            with self.subTest(args=args),self.assertRaises(inventory.InventoryLoadError):
                inventory.ModelEvidence(*args)
        with self.assertRaises(inventory.InventoryLoadError):
            inventory.EvidenceInventory([SimpleNamespace(model_id="m")])

    def test_file_replacement_after_lstat_rejected_before_read(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)/"root";root.mkdir()
            target=root/"model.json";replace=Path(d)/"replacement.json"
            target.write_text(json.dumps(dict(model_id="synthetic-original",revision="r")))
            replace.write_text(json.dumps(dict(model_id="synthetic-replacement",revision="r")))
            real=inventory.os.open
            def swap(path,*args,**kw):
                if Path(path)==target:
                    os.replace(replace,target)
                return real(path,*args,**kw)
            with patch.object(inventory.os,"open",side_effect=swap), patch.object(inventory.os,"fdopen",side_effect=AssertionError("substituted bytes read")):
                with self.assertRaises(inventory.InventoryLoadError):
                    inventory.EvidenceInventory.load_directory(root)

    def test_swapped_symlink_rejected_even_without_nofollow_flag(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"root";root.mkdir()
            target=root/"model.json";outside=Path(d)/"outside.json"
            target.write_text(json.dumps(dict(model_id="synthetic-original",revision="r")))
            outside.write_text(json.dumps(dict(model_id="synthetic-outside",revision="r")))
            link=Path(d)/"link"
            try:
                link.symlink_to(outside)
            except (OSError,NotImplementedError):
                self.skipTest("symlink creation unavailable")
            real=inventory.os.open
            def swap(path,*args,**kw):
                if Path(path)==target:
                    os.replace(link,target)
                return real(path,*args,**kw)
            with patch.object(inventory.os,"O_NOFOLLOW",0,create=True), patch.object(inventory.os,"open",side_effect=swap), patch.object(inventory.os,"fdopen",side_effect=AssertionError("substituted bytes read")):
                with self.assertRaises(inventory.InventoryLoadError):
                    inventory.EvidenceInventory.load_directory(root)

    def test_exact_timestamp_fraction_and_future_negative_evidence(self):
        for digits,expected in (("1",100000),("12",120000),("12345",123450),("123456",123456)):
            stamp="2026-12-27T00:00:00."+digits+"Z"
            self.assertTrue(claims.is_valid_utc_timestamp(stamp))
            self.assertEqual(claims._parse_utc_timestamp(stamp).microsecond,expected)
        self.assertFalse(claims.is_valid_utc_timestamp("2026-12-27T00:00:00.1234567Z"))
        c=measured(evaluated_at="2026-12-27T00:00:00.12Z")
        inv=inventory.EvidenceInventory([inventory.ModelEvidence("synthetic-fixture","r",[c])])
        before=dt.datetime(2026,12,27,tzinfo=dt.timezone.utc)
        cov=inv.coverage(as_of=before)
        self.assertEqual(cov["slot_coverage"]["evaluation"][claims.MEASURED],1)
        self.assertEqual([x["claim_id"] for x in cov["negative_evidence"] if x["issue"]=="future_evaluation"],[c.claim_id])
        after=dt.datetime(2026,12,27,0,0,0,120000,tzinfo=dt.timezone.utc)
        self.assertFalse(any(x["issue"]=="future_evaluation" for x in inv.coverage(as_of=after)["negative_evidence"]))
        service=EvidenceService(inv)
        status,body=service.handle("/api/coverage","as_of=2026-12-27T00:00:00.1Z")
        self.assertEqual(status,200)
        self.assertTrue(any(x["issue"]=="future_evaluation" for x in body["negative_evidence"]))
        self.assertEqual(service.handle("/api/coverage","as_of=2026-12-27T00:00:00.1234567Z")[0],400)

    def test_invalid_observer_clock_on_empty_inventory(self):
        for clock in (dt.datetime(2026,12,27), "unknown"):
            with self.assertRaises(inventory.InventoryLoadError):
                inventory.EvidenceInventory([]).coverage(as_of=clock)


if __name__=="__main__":
    unittest.main()

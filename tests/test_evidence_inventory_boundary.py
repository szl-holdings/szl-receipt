"""Synthetic structural evidence boundaries; no model, provider or signer."""
import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from szl_receipt.evidence import claims, inventory


UTC = dt.timezone.utc
STAMP = "2026-12-27T00:00:00Z"


def measured(**overrides):
    data = {
        "claim_id": "evaluation/a", "slot": "evaluation", "status": "MEASURED",
        "evidence_uri": "https://example.invalid/fixture",
        "artifact_digest": "a" * 64, "evaluated_at": STAMP, "evaluator": "fixture",
    }
    data.update(overrides)
    return data


def record(*rows):
    return {"model_id": "synthetic-fixture", "revision": "fixture-revision", "claims": list(rows)}


class EvidenceBoundary(unittest.TestCase):
    def load(self, raw):
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "fixture.json").write_bytes(raw)
            return inventory.EvidenceInventory.load_directory(temp)

    def test_duplicate_status_and_nested_keys_cannot_promote_claim(self):
        raw = json.dumps(record(measured())).encode()
        raw = raw.replace(b'"status": "MEASURED"', b'"status": "SELF_ASSERTED", "status": "MEASURED"')
        for body in (raw, b'{"model_id":"old","model_id":"fixture","revision":"r","claims":[]}',
                     b'{"model_id":"fixture","revision":"r","claims":[],"metadata":{"x":1,"x":2}}'):
            with self.subTest(body=body), self.assertRaises(inventory.InventoryLoadError):
                self.load(body)

    def test_nonfinite_or_deep_json_fail_closed(self):
        for body in (b'{"model_id":"fixture","revision":"r","claims":[],"other":NaN}',
                     b'{"model_id":"fixture","revision":"r","claims":[],"other":1e999}',
                     b'{"model_id":"fixture","revision":"r","claims":[],"other":' + b"[" * 12000 + b"0" + b"]" * 12000 + b"}"):
            with self.subTest(size=len(body)), self.assertRaises(inventory.InventoryLoadError):
                self.load(body)

    def test_file_size_is_bounded(self):
        body = json.dumps(record()).encode()
        with patch.object(inventory, "MAX_EVIDENCE_FILE_BYTES", len(body)-1, create=True):
            with self.assertRaises(inventory.InventoryLoadError):
                self.load(body)

    def test_exact_size_and_symlink_policy(self):
        body = json.dumps(record()).encode()
        with patch.object(inventory, "MAX_EVIDENCE_FILE_BYTES", len(body)):
            self.assertEqual(len(self.load(body)), 1)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "inventory"
            root.mkdir()
            outside = Path(temp) / "outside.json"
            outside.write_bytes(body)
            try:
                (root / "link.json").symlink_to(outside)
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation not available")
            with self.assertRaises(inventory.InventoryLoadError):
                inventory.EvidenceInventory.load_directory(root)

    def test_zero_and_newline_digests_are_not_identity(self):
        for value in ("0"*64, "a"*64+"\n"):
            with self.subTest(value=value):
                self.assertFalse(claims.is_valid_digest(value))
                with self.assertRaises(claims.ClaimValidationError):
                    claims.Claim.from_dict(measured(artifact_digest=value))

    def test_calendar_and_freshness_overflow_are_rejected_at_load(self):
        for stamp in ("2026-02-29T00:00:00Z", "2026-13-01T00:00:00Z",
                      "2026-12-27T24:00:00Z", STAMP+"\n"):
            with self.subTest(stamp=stamp):
                self.assertFalse(claims.is_valid_utc_timestamp(stamp))
                with self.assertRaises(claims.ClaimValidationError):
                    claims.Claim.from_dict(measured(evaluated_at=stamp))
        for overrides in ({"max_age_days": 10**20},
                          {"evaluated_at": "9999-12-31T00:00:00Z", "max_age_days": 1}):
            with self.subTest(overrides=overrides), self.assertRaises(claims.ClaimValidationError):
                claims.Claim.from_dict(measured(**overrides))

    def test_blank_evidence_is_no_evidence(self):
        for field in ("evidence_uri", "evaluator"):
            with self.subTest(field=field), self.assertRaises(claims.ClaimValidationError):
                claims.Claim.from_dict(measured(**{field: " \t"}))
        with self.assertRaises(claims.ClaimValidationError):
            claims.Claim.from_dict({"claim_id":"safety/a","slot":"safety","status":"MISSING","named_gap":" "})

    def test_mixed_slot_retains_individual_negative_claim_without_false_slot_gap(self):
        missing = {"claim_id":"evaluation/b", "slot":"evaluation",
                   "status":"MISSING", "named_gap":"fixture missing second evaluation"}
        model = inventory.ModelEvidence.from_dict(record(measured(), missing))
        self.assertEqual(model.slot_status("evaluation"), "MEASURED")
        self.assertNotIn("evaluation", model.slot_gaps())
        self.assertEqual(len(model.to_dict()["slots"]["evaluation"]["claims"]), 2)
        negative = inventory.EvidenceInventory([model]).coverage()["negative_evidence"]
        mixed = [x for x in negative if x["slot"] == "evaluation"]
        self.assertEqual(len(mixed), 1)
        self.assertEqual(mixed[0]["issue"], "MISSING")
        self.assertEqual(mixed[0]["claim_id"], "evaluation/b")

    def test_freshness_valid_boundary_and_naive_clock_refusal(self):
        model = inventory.ModelEvidence.from_dict(record(measured(max_age_days=1)))
        self.assertEqual(model.stale_claims(dt.datetime(2026,12,27,23,59,59,tzinfo=UTC)), [])
        self.assertEqual(model.stale_claims(dt.datetime(2026,12,28,tzinfo=UTC)), ["evaluation/a"])
        with self.assertRaises(inventory.InventoryLoadError):
            model.stale_claims(dt.datetime(2026,12,28))

    def test_constructor_snapshot_does_not_alias_mutable_records_list(self):
        model = inventory.ModelEvidence.from_dict(record())
        original = [model]
        inv = inventory.EvidenceInventory(original)
        original.clear()
        self.assertEqual(len(inv), 1)
        self.assertEqual(inv.coverage()["denominator"], 1)
        self.assertIs(inv.get("synthetic-fixture"), model)
        copy = inv.records
        copy.clear()
        self.assertEqual(len(inv), 1)


if __name__ == "__main__":
    unittest.main()

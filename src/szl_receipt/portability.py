# SPDX-License-Identifier: Apache-2.0
# (c) 2026 SZL Holdings - Stephen P. Lutar - ORCID 0009-0001-0110-4173
"""Portability chain over recorded szl_receipt kernel runs (FA4/TK lane).

Doctrine (inherits the kernel's UNSIGNED-honest box):
- FAIL-CLOSED. Every structural doubt is a typed ChainError with a stable
  code; nothing is waived.
- PARITY IS COMPUTED, NEVER ASSERTED. A record carries no report parameter:
  the recorded report is produced by RUNNING the kernel itself
  (Receipt / sign_receipt / verify_receipt), and every verification re-runs
  the kernel and compares canonical bytes. Every outcome the kernel honestly
  produces -- including a verify() that reports ok=False on a tampered or
  digest-mismatched envelope -- is valid recorded evidence; reproducing the
  same outcome is a parity PASS. No manufactured green: a broken envelope is
  recorded as exactly that, never upgraded.
- DETERMINISTIC PROJECTION. Records carry only the deterministic projection of
  each kernel run: envelope fields minus the (randomized) ECDSA signature
  bytes, digests, and (ok, detail) verify tuples. No clock, no RNG output, no
  host paths enter a record. The signed-roundtrip op uses a FIXED test key
  derived deterministically from a constant seed; only the verify outcome is
  projected, never the signature bytes.
- PROBE-FREE VERIFICATION. verify_receipts re-runs the kernel in-package.
  No network, no environment probes gate the verdict. The chain is sealed
  with an honest UNSIGNED_HONEST signature: this module never signs anything
  with a real key, and signature material other than UNSIGNED_HONEST fails
  closed.
- RUN-RELATIVE PATHS. Artifact paths are run-relative POSIX paths. Windows
  backslashes are normalized to "/", drive prefixes and absolute paths are
  refused, traversal components are refused.
- NON-FINITE INPUTS ARE REFUSED AT THE SPEC BOUNDARY. canonical_json refuses
  NaN/Infinity, and strict_load refuses them too, so they fail closed.
- HONESTY BOUNDARY (inherited from the kernel): verify of a keyless envelope
  ALWAYS returns (False, "unsigned-honest") -- never a fake pass. A digest is
  an integrity fingerprint, not a signature. production_admission stays
  NOT_EVALUATED by construction, and a parity-PASS receipt authorizes nothing:
  no trust, no admission, no promotion. Lambda uniqueness stays Conjecture 1,
  untouched.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, Dict, List, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ._canonical import canonical_json
from .receipt import Receipt, sign_receipt, verify_receipt

__all__ = [
    "CHAIN_KIND",
    "GENESIS",
    "ChainError",
    "LAMBDA_STATUS",
    "PRODUCTION_ADMISSION",
    "SEAL_ALGORITHM",
    "SPEC_FLAGS",
    "UNSIGNED_HONEST",
    "build_chain",
    "make_record",
    "normalize_relpath",
    "strict_load",
    "verify_receipts",
]

CHAIN_KIND = "szl-receipt.portability/v1"
SEAL_ALGORITHM = "sha256"
GENESIS = "00" * 32
UNSIGNED_HONEST = "UNSIGNED_HONEST"
LAMBDA_STATUS = "Conjecture 1 - untouched by this module"
PRODUCTION_ADMISSION = "NOT_EVALUATED"

#: Deterministic spec flags. Each enabled flag runs one fixed kernel op.
SPEC_FLAGS = (
    "sign_unsigned",
    "verify_unsigned_honest",
    "digest_stability",
    "signed_roundtrip",
    "tampered_payload",
    "digest_mismatch",
    "nonfinite_body",
)

_KEY_SEED = b"szl-receipt-portability-fixed-test-key-v1"


class ChainError(Exception):
    """Typed fail-closed error with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        super().__init__(f"{code}: {detail}" if detail else code)


def normalize_relpath(path: str) -> str:
    """Normalize a run-relative POSIX path; refuse drive/absolute/traversal."""
    if not isinstance(path, str) or not path:
        raise ChainError("RELPATH_EMPTY")
    p = path.replace("\\", "/")
    if p.startswith("/") or p.startswith("\\"):
        raise ChainError("RELPATH_ABSOLUTE_REFUSED", path)
    if len(p) >= 2 and p[1] == ":" and p[0].isalpha():
        raise ChainError("RELPATH_DRIVE_PREFIX_REFUSED", path)
    parts = [seg for seg in p.split("/") if seg not in ("", ".")]
    if any(seg == ".." for seg in parts):
        raise ChainError("RELPATH_TRAVERSAL_REFUSED", path)
    if not parts:
        raise ChainError("RELPATH_EMPTY")
    return "/".join(parts)


def strict_load(text: str) -> Any:
    """json.loads that refuses NaN/Infinity constants fail-closed."""
    if not isinstance(text, str):
        raise ChainError("STRICT_LOAD_TYPE_REFUSED")

    def _no_constants(name: str) -> Any:
        raise ChainError("STRICT_LOAD_NONFINITE", name)

    try:
        return json.loads(text, parse_constant=_no_constants)
    except ChainError:
        raise
    except Exception as exc:  # malformed JSON
        raise ChainError("STRICT_LOAD_MALFORMED", str(exc)[:120])


def _fixed_keypair() -> Tuple[bytes, bytes]:
    """Deterministic ECDSA-P256 test keypair derived from a constant seed."""
    seed = int.from_bytes(hashlib.sha256(_KEY_SEED).digest(), "big")
    seed = seed % 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551 + 1
    key = ec.derive_private_key(seed, ec.SECP256R1())
    priv = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv, pub


def _envelope_projection(env: Dict[str, Any]) -> Dict[str, Any]:
    """Deterministic envelope projection: never the randomized signature."""
    keys = ("payloadType", "payload", "signed", "organ", "keyid", "digest", "algo", "note")
    return {k: env[k] for k in keys if k in env}


def _run_ops(spec: Dict[str, bool]) -> Dict[str, Any]:
    """RUN the kernel over the enabled spec flags; return the report.

    This is the only place a report comes from: computed, never supplied.
    """
    unknown = sorted(set(spec) - set(SPEC_FLAGS))
    if unknown:
        raise ChainError("SPEC_UNKNOWN_FLAG", ",".join(unknown))
    for flag in SPEC_FLAGS:
        if flag not in spec:
            raise ChainError("SPEC_MISSING_FLAG", flag)
        if not isinstance(spec[flag], bool):
            raise ChainError("SPEC_FLAG_NOT_BOOL", flag)

    ops: List[Dict[str, Any]] = []
    receipt = Receipt(kind="portability", body={"lane": "fa4tk", "model": "portability-kernel", "n": 1})

    if spec["sign_unsigned"]:
        env = sign_receipt(receipt, None, organ="fa4tk")
        ops.append({"sign_unsigned": _envelope_projection(env)})
    if spec["verify_unsigned_honest"]:
        env = sign_receipt(receipt, None, organ="fa4tk")
        ok, detail = verify_receipt(env)
        ops.append({"verify_unsigned_honest": [bool(ok), str(detail)]})
    if spec["digest_stability"]:
        d1 = Receipt(kind="k", body={"a": 1, "b": 2}).digest()
        d2 = Receipt(kind="k", body={"b": 2, "a": 1}).digest()
        ops.append({"digest_stability": {"stable": d1 == d2, "digest": d1}})

    signed_env = None
    if spec["signed_roundtrip"] or spec["tampered_payload"] or spec["digest_mismatch"]:
        priv, _pub = _fixed_keypair()
        signed_env = sign_receipt(receipt, priv, organ="fa4tk", keyid="portability-fixed-test-key")
    if spec["signed_roundtrip"]:
        _priv, pub = _fixed_keypair()
        ok, detail = verify_receipt(signed_env, public_key_pem=pub)
        ops.append({"signed_roundtrip": {"envelope": _envelope_projection(signed_env), "verify": [bool(ok), str(detail)]}})
    if spec["tampered_payload"]:
        _priv, pub = _fixed_keypair()
        raw = bytearray(base64.b64decode(signed_env["payload"]))
        raw[-1] ^= 0x01
        bad = dict(signed_env)
        bad["payload"] = base64.b64encode(bytes(raw)).decode("ascii")
        ok, detail = verify_receipt(bad, public_key_pem=pub)
        ops.append({"tampered_payload": [bool(ok), str(detail)]})
    if spec["digest_mismatch"]:
        _priv, pub = _fixed_keypair()
        bad = dict(signed_env)
        bad["digest"] = "0" * 64
        ok, detail = verify_receipt(bad, public_key_pem=pub)
        ops.append({"digest_mismatch": [bool(ok), str(detail)]})
    if spec["nonfinite_body"]:
        try:
            Receipt(kind="k", body={"x": float("nan")}).digest()
            ops.append({"nonfinite_body": "NOT_REFUSED"})
        except Exception as exc:
            ops.append({"nonfinite_body": "REFUSED", "exc": type(exc).__name__})

    return {"ops": ops}


def make_record(relpath: str, spec: Dict[str, bool]) -> Dict[str, Any]:
    """Build one portability record. The report is COMPUTED by the kernel."""
    if not isinstance(spec, dict):
        raise ChainError("SPEC_TYPE_REFUSED")
    return {
        "kind": CHAIN_KIND,
        "relpath": normalize_relpath(relpath),
        "spec": {flag: bool(spec.get(flag, False)) for flag in SPEC_FLAGS},
        "report": _run_ops(spec),
    }


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _seal(links: List[str], head: str, signature: str) -> Dict[str, Any]:
    if signature != UNSIGNED_HONEST:
        raise ChainError("SIGNATURE_MATERIAL_REFUSED", str(signature)[:40])
    return {
        "kind": CHAIN_KIND,
        "seal_algorithm": SEAL_ALGORITHM,
        "signature": UNSIGNED_HONEST,
        "lambda_status": LAMBDA_STATUS,
        "production_admission": PRODUCTION_ADMISSION,
        "link_count": len(links),
        "links": links,
        "head": head,
    }


def build_chain(records: List[Dict[str, Any]], signature: str = UNSIGNED_HONEST) -> Dict[str, Any]:
    """Hash-link canonical record bytes; seal UNSIGNED_HONEST."""
    if not isinstance(records, list) or not records:
        raise ChainError("CHAIN_EMPTY")
    links: List[str] = []
    prev = GENESIS
    for rec in records:
        if not isinstance(rec, dict) or rec.get("kind") != CHAIN_KIND:
            raise ChainError("RECORD_KIND_REFUSED")
        try:
            body = canonical_json(rec)
        except ValueError as exc:
            raise ChainError("RECORD_NONFINITE_REFUSED", str(exc)[:120])
        except Exception as exc:
            raise ChainError("RECORD_CANON_REFUSED", str(exc)[:120])
        link = _digest(prev.encode("ascii") + body)
        links.append(link)
        prev = link
    return _seal(links, prev, signature)


def verify_receipts(chain: Dict[str, Any], records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Full parity check: re-link the records, then re-run each kernel spec.

    Returns a parity report. Any mismatch, structural doubt, label upgrade,
    or non-honest signature raises ChainError -- fail closed, never waived.
    """
    if not isinstance(chain, dict) or chain.get("kind") != CHAIN_KIND:
        raise ChainError("CHAIN_KIND_REFUSED")
    if chain.get("signature") != UNSIGNED_HONEST:
        raise ChainError("SIGNATURE_MATERIAL_REFUSED", str(chain.get("signature"))[:40])
    if chain.get("production_admission") != PRODUCTION_ADMISSION:
        raise ChainError("LABEL_UPGRADE_REFUSED", str(chain.get("production_admission"))[:40])
    links = chain.get("links")
    if not isinstance(links, list) or not links:
        raise ChainError("CHAIN_EMPTY")
    if chain.get("link_count") != len(links):
        raise ChainError("CHAIN_COUNT_MISMATCH")
    if chain.get("head") != links[-1]:
        raise ChainError("CHAIN_HEAD_MISMATCH")
    if not isinstance(records, list) or len(records) != len(links):
        raise ChainError("RECORDS_COUNT_MISMATCH")

    rebuilt = build_chain(records, signature=chain["signature"])
    if rebuilt["head"] != chain.get("head") or rebuilt["links"] != chain.get("links"):
        raise ChainError("PARITY_MISMATCH", "sealed links differ from rebuilt links")
    per_record = []
    for rec in records:
        rerun = _run_ops(rec["spec"])
        if canonical_json(rerun) != canonical_json(rec["report"]):
            raise ChainError("PARITY_MISMATCH", rec.get("relpath", "?"))
        per_record.append({"relpath": rec["relpath"], "parity": "PASS"})
    return {
        "kind": CHAIN_KIND,
        "parity": "PASS",
        "records": per_record,
        "production_admission": PRODUCTION_ADMISSION,
        "lambda_status": LAMBDA_STATUS,
        "signature": UNSIGNED_HONEST,
    }

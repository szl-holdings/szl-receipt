# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2024 SZL Contributors
# ORCID: 0009-0001-0110-4173
"""
Λ (Lambda-Spine) aggregator — the SZL governance roll-up, as a dependency-light
reference kernel usable inside a Proof-Carrying Inference (PCI) receipt.

Λ is the **weighted geometric mean** of per-axis scores::

    Λ(x) = Π_i x_i ** w_i        with   x_i ∈ [0, 1],  w_i > 0,  Σ_i w_i = 1.

It is deliberately **non-compensatory**: a single zeroed axis drives the whole
aggregate to 0 — a weakness that cannot be bought back by strength elsewhere. It
is an **advisory** gate (Λ ≥ θ), NOT a claim of proven trust or correctness.

Honesty doctrine (never weakened):
  * Λ is advisory. A pass means "cleared an advisory non-compensatory gate",
    never "provably safe/correct".
  * Uniqueness of Λ under the SZL axioms is CONDITIONAL (Theorem U,
    machine-checked). The UNCONDITIONAL uniqueness statement is machine-checked
    **false as stated** (Conjecture 1) — this module never asserts otherwise.

Companion kernel: github.com/szl-holdings/szl-lambda-gate
Ouroboros thesis concept DOI: 10.5281/zenodo.19944926
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Dict, Mapping

#: Tolerance for the Σ wᵢ = 1 constraint.
WEIGHT_SUM_TOL = 1e-9

KERNEL = "szl-lambda-gate"
FORM = "weighted-geometric-mean"

ADVISORY_NOTE = (
    "Advisory, non-compensatory governance roll-up. A pass clears a threshold; "
    "it is NOT a proof of correctness, safety, or conformity. Λ-uniqueness is "
    "conditional (Theorem U); unconditional uniqueness is machine-checked false "
    "as stated (Conjecture 1)."
)


class LambdaGateError(ValueError):
    """Raised on an ill-formed Λ input (out-of-range score, bad weights)."""


def _as_real(value: object, what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise LambdaGateError(f"{what} is not a real number: {value!r}")
    try:
        fv = float(value)
    except OverflowError:
        # Python ints are finite even when binary64 cannot represent them.
        # Keep the int so the caller rejects it using the appropriate domain.
        return value
    if not math.isfinite(fv):
        raise LambdaGateError(f"{what} is not finite: {value!r}")
    return fv


def _display_real(value: float) -> str:
    if isinstance(value, int) and value.bit_length() > 1024:
        return "an integer too large for a float"
    return str(value)


def lambda_score(
    scores: Mapping[str, float], weights: Mapping[str, float]
) -> float:
    """Compute Λ(x) = Π xᵢ ** wᵢ over the shared axes.

    Validates xᵢ ∈ [0, 1], wᵢ > 0, matching axis keys, and Σ wᵢ = 1 (within
    :data:`WEIGHT_SUM_TOL`). Non-compensatory: any xᵢ == 0 yields Λ == 0, but
    only after every score has been validated, so a zero never masks a bad axis.

    Raises:
        LambdaGateError: on any ill-formed input. Λ is never guessed.
    """
    if not isinstance(scores, Mapping) or not isinstance(weights, Mapping):
        raise LambdaGateError("scores and weights must be mappings")
    if not scores or not weights:
        raise LambdaGateError("scores and weights must both be non-empty")
    if set(scores) != set(weights):
        raise LambdaGateError(
            f"axis mismatch: scores={sorted(scores)} weights={sorted(weights)}"
        )

    wsum = 0.0
    for axis, w in weights.items():
        wv = _as_real(w, f"weight for {axis!r}")
        if wv <= 0.0:
            raise LambdaGateError(f"weight for {axis!r} must be > 0 (got {_display_real(wv)})")
        try:
            wsum += wv
        except OverflowError:
            raise LambdaGateError("weights must sum to 1 (got an overflowing sum)") from None
    if abs(wsum - 1.0) > WEIGHT_SUM_TOL:
        raise LambdaGateError(f"weights must sum to 1 (got {wsum})")

    xs: Dict[str, float] = {}
    for axis, x in scores.items():
        xv = _as_real(x, f"score for {axis!r}")
        if xv < 0.0 or xv > 1.0:
            raise LambdaGateError(f"score for {axis!r} must be in [0,1] (got {_display_real(xv)})")
        xs[axis] = xv

    if 0.0 in xs.values():
        return 0.0  # non-compensatory collapse — no other axis can buy it back
    acc = 0.0
    for axis, xv in xs.items():
        acc += float(weights[axis]) * math.log(xv)
    return math.exp(acc)


def check_theta(theta: object) -> float:
    """Validate an advisory threshold θ and return it as a float.

    θ must be a finite real in (0, 1] (szl.lambda/v1: 0 < τ ≤ 1). θ = 0 is
    refused because Λ ≥ 0 always holds, so it would pass a zero-vetoed Λ.

    Raises:
        LambdaGateError: if θ is not a finite real in (0, 1].
    """
    tv = _as_real(theta, "theta")
    if not 0.0 < tv <= 1.0:
        raise LambdaGateError(f"theta must be in (0,1] (got {_display_real(tv)})")
    return tv


@dataclass(frozen=True)
class LambdaVerdict:
    """A bound, self-describing Λ evaluation (the advisory verdict record)."""

    lam: float
    theta: float
    verdict: str  # "advisory-pass" | "advisory-fail"
    scores: Dict[str, float]
    weights: Dict[str, float]
    kernel: str = KERNEL
    form: str = FORM
    note: str = ADVISORY_NOTE

    def to_dict(self) -> Dict[str, object]:
        """Canonical, JSON-friendly dict for binding inside a receipt body."""
        return {
            "kernel": self.kernel,
            "form": self.form,
            "scores": dict(self.scores),
            "weights": dict(self.weights),
            "theta": self.theta,
            "lambda": self.lam,
            "verdict": self.verdict,
            "note": self.note,
        }


def evaluate(
    scores: Mapping[str, float], weights: Mapping[str, float], theta: float
) -> LambdaVerdict:
    """Evaluate Λ and render the advisory Λ ≥ θ verdict.

    Args:
        scores: axis -> score in [0, 1].
        weights: axis -> weight > 0, summing to 1.
        theta: advisory threshold in (0, 1].

    Returns:
        A :class:`LambdaVerdict` carrying Λ, θ, the inputs, and the advisory
        verdict ("advisory-pass" iff Λ ≥ θ, else "advisory-fail").
    """
    tv = check_theta(theta)
    lam = lambda_score(scores, weights)
    verdict = "advisory-pass" if lam >= tv else "advisory-fail"
    return LambdaVerdict(
        lam=lam,
        theta=tv,
        verdict=verdict,
        scores={k: float(v) for k, v in scores.items()},
        weights={k: float(v) for k, v in weights.items()},
    )

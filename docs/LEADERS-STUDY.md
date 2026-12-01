# LEADERS-STUDY: szl-receipt (tranche 7a, 2026-12-01)

Status: PROPOSE-ONLY research card. This file is a study proposal, not an approved plan and not an implementation. Nothing here authorizes any change to this repository. Merge or close is an owner decision. Scope: public-surface study (GitHub + published standards). Detection rule: every technique carries a source + an applicability test. Unverifiable claims are marked unverified and are not adopted.

## Repository under study (measured 2026-12-01)

szl-receipt: shared DSSE / ECDSA-P256 signed-receipt library (cosign-compatible; on PyPI as szl-receipt-dsse), GovernedAction v1 multi-subject release attestation, PCI profile (Proof-Carrying Inference) with Lambda recomputed-on-verify and tier guard. Docs contain RUST_FRONTIER_ADOPTION_20261119.md (read per ruling note: complementary execution plan for Rust adoption, not a study; no overlap claimed), evidence-service.md, receipt-schema-v1.md, estate-audit.json. Fresh docs listing 2026-12-01: no study of any name; zero open PRs at qualification.

## Domain leaders (signed receipts / policy verification)

L1. IETF RATS Attested Inference Receipt (AIR), COSE/CWT profile (drafts -00 to -02). Source: https://datatracker.ietf.org/doc/html/draft-tsyrulnikov-rats-attested-inference-receipt/ . Absorb candidate: map the GovernedAction receipt envelope to an AIR-shaped profile WITHOUT weakening the deny-first verifier. Test: AIR profile fields map one-to-one; every unmapped field fails closed.
L2. DSSE PAE byte-stability (Secure Systems Lab). Source: https://github.com/secure-systems-lab/dsse/blob/master/protocol.md . Absorb candidate: keep frozen SZL DSSE byte vectors as the conformance base for any future verifier. Test: byte-identical PAE re-encoding.
L3. Cedar / cedar-spec: Lean formal model + policy evaluator + differential randomized testing. Source: https://github.com/cedar-policy/cedar-spec and https://arxiv.org/abs/2407.01688 (also cited by this repo's own Rust adoption plan). Absorb candidate: differential counterexample testing for the PCI Lambda recomputation and tier guard; never accept a policy as approved merely because it compiles. Test: generated counterexamples must fail the verifier.
L4. Sigstore cosign interop / Rekor transparency. Source: https://github.com/sigstore/cosign . Absorb candidate: keep cosign-compatibility as the interop floor. Test: bundle verify against a mutated receipt must fail.

## UNAPPROVED absorb candidates (none approved by this card)

A1. Negative conformance vectors per mutated-receipt class (echoes the Aqta round-1 moat). A2. Differential-test harness sketch for the PCI Lambda (recomputed-on-verify property). A3. AIR crosswalk table in docs (crosswalk not certification). A4. Rust verifier alignment items stay with the repo's own adoption plan; no duplication from this card.

## Honest gaps

No adversarial audit of the Lambda recomputation exists. Admin resistance UNVERIFIED. Performance of verification UNBENCHMARKED at study time. Energy/carbon: UNAVAILABLE (not measured). This study is UNSIGNED and is not an authorization artifact, not Khipu, not a merge approval. Same-day observations can drift; re-verify before any use.

## Doctrine preserves

Deny-first stays the default. Receipts are evidence, never authorization. Lambda recomputed-on-verify is a correctness invariant, never a performance claim. MEASURED-only claims. Research pilot only; no obligation, no deadline.

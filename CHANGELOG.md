# Changelog (`cem`)

## [1.0.0-rc1] - 2026-11-30

### Added
- Rust and ISO C99 9-rule DCGM fast-path evaluator (`cem-eval/1`, `cem-unit/1`) and 12 cross-language golden vectors (`testvectors/cem_dcgm_golden_v1.tsv`).
- Standalone Lean 4 proofs in `spec/proofs/CemSettlement.lean` (7 theorems, `0 sorry`).
- Normative specifications (`docs/`), 4 JSON Schemas (`schemas/`), and Python reference CLI (`reference/`).
- Cross-implementation `testvectors/v1/` cases A through G and independent Node.js conformance verifier (`conformance/node/check.mjs`, 114 checks).
- Deterministic CI verification workflow.

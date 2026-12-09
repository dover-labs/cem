# CEM: Compute Evidence Middleware

CEM converts GPU telemetry into offline-verifiable evidence using `cem-eval/1`, signed `cem.bundle/1` records, and `cem-unit/1` Matched GPU-Seconds.

## Scope

- **Rust Core (`src/lib.rs`, `src/dcgm.rs`):** Implements the 9-rule DCGM evaluator, `h100-sxm-8x-dedicated` gate, integer `cem-unit/1` allocator, and settlement safety gate.
- **ISO C99 Reference (`c/cem_dcgm.h`, `c/cem_unit.h`):** Implements standalone 9-rule evaluation and atomic allocation verified against 12 golden vectors (`testvectors/cem_dcgm_golden_v1.tsv`).
- **Formal Proofs (`spec/proofs/CemSettlement.lean`):** Machine-checks 7 Lean 4 theorems for GPU-Seconds conservation and four settlement safety rules (`0 sorry`).
- **Normative Format (`docs/`, `schemas/`, `testvectors/v1/`):** Defines RFC 8785 JSON, domain-separated SHA-256 digests, Merkle roots, Ed25519 bundles, 4 JSON Schemas, and cases A through G.
- **Reference CLI and Verifier (`reference/`, `conformance/node/`):** Provides the Python `cem` CLI (`keygen`, `synth`, `ingest`, `bundle`, `verify`) and a Node.js conformance verifier (`114` checks).

## Verification

Run these commands from the repository root:

```bash
cargo test --release
cc -std=c99 -O3 -Wall -Wextra -Werror -Wpedantic -DNDEBUG -Ic c/test_cem_dcgm.c -o /tmp/test_cem_dcgm && /tmp/test_cem_dcgm
cc -std=c99 -O3 -Wall -Wextra -Werror -Wpedantic -DNDEBUG -Ic c/test_cem_unit.c -o /tmp/test_cem_unit && /tmp/test_cem_unit
lean spec/proofs/CemSettlement.lean
node conformance/node/check.mjs
PYTHONPATH=reference python3 -m pytest -q reference/tests
```

## Layout

| Path | Contents |
| :--- | :--- |
| `src/` | Standalone Rust `cem-eval/1` 9-rule DCGM core and `cem-unit/1` crate (`cem-core`) |
| `c/` | Standalone ISO C99 headers and parity tests |
| `spec/proofs/` | Lean 4 settlement safety theorems (`CemSettlement.lean`) |
| `docs/` | Architecture (`02`), wire spec (`03`), claims policy (`04`), settlement unit (`06`) |
| `schemas/` | JSON Schemas (`observation`, `profile`, `evaluation`, `bundle`) |
| `testvectors/` | Rust/C99 12-case golden TSV and cross-implementation `v1/` cases A through G |
| `reference/` | Python reference CLI, DCGM adapter, synthetic fault generator, and pytest suite |
| `conformance/node/` | Independent Node.js conformance verifier |

## Mandatory Limitations

1. CEM compares environment observations against configured expectations. It does not certify provider delivery.
2. `unobserved` means required evidence is absent. It never counts as `matched` and never triggers payment or penalty alone.
3. `potential_discrepancy` is an observation mismatch, not a legal breach verdict.
4. Guest-observed telemetry cannot exclude host or hypervisor falsification. Settlement triggers must declare accepted source classes.
5. Code is unaudited unless `CHANGELOG.md` lists a signed audit report.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.

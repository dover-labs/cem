# CEM: architecture

Status: v1.0.0-rc1. The Rust core, C99 reference, Lean 4 proofs, Python CLI, and Node.js verifier run offline against golden vectors. Items marked *planned* are not built.

## 1. Data Flow

1. Approved telemetry sources (`DCGM Exporter`) emit raw metrics.
2. Adapters emit normalized `cem.observation/1` records inside the customer environment.
3. The policy engine (`cem-eval/1`) evaluates a window against a contract profile.
4. The bundle builder writes signed, chained `cem.bundle/1` records to a local append-only store and an external checkpoint log.
5. Customer workflows consume bundles and evaluation results offline.

Raw telemetry stays inside the customer environment by default. An optional control plane sees only tenant, version, and adapter-health metadata unless the customer enables more.

Anchoring, attestations, and settlement belong to [Envelope](https://github.com/dover-labs/envelope). The CEM checkpoint log acts as one Envelope anchor.

## 2. Components

| Component | Responsibility | Reference status |
|---|---|---|
| **Adapter** | Read one source; emit normalized observations with source class, definition, raw digest; declare fields collected and blind spots | `dcgm-prometheus` 0.1.0 done (strict parser, exact decimals, label observations) |
| **Observation store** | Append-only per-node record of observations, keyed by digest | Planned (reference uses JSONL files) |
| **Policy engine** | Deterministic `cem-eval/1`: compatibility gate, coverage, ten bundle rules (`docs/03-evidence-spec.md`), 9-rule Rust/C99 DCGM fast-path (`src/dcgm.rs`, `c/cem_dcgm.h`), four statuses with reason codes | Done |
| **Profile builder** | Turn a contract or template into a closed, content-addressed profile, recording each expectation's origin | Format and validation done; the authoring UI is planned |
| **Bundle builder** | Canonical body, Merkle root over observations, Ed25519 signature, chain link, mandatory limitations | Done |
| **Verifier** | Offline checks 8.1 and 8.2: strict input, signature, roots, well-formedness, reproduce, chain, checkpoints | Done (CLI) |
| **Checkpointer** | Periodically write bundle ids to a customer-owned log the collector cannot rewrite | Format support done; the writer is planned |
| **Exporters** | Bundles and results into OTel/Prometheus, object storage, ticketing, FinOps | Planned |
| **Control plane** | Signed policy packs and adapter updates, adapter health; never raw telemetry by default | Planned |

## 3. Deployment modes (planned, in order)

1. **Kubernetes quick start.** A signed Helm chart runs the collector as a DaemonSet beside DCGM Exporter. It scrapes on slot-aligned intervals and writes locally. Collection is read-only and passive.
2. **OpenTelemetry gateway.** A receiver and processor fit an existing pipeline. The engine runs as a processor over a window and emits bundles through an exporter.
3. **Bare-metal or VM agent.** The same collector, packaged as a system service.
4. **Self-hosted control plane** for air-gapped environments.

**Operational targets.** None of these targets are demonstrated yet. Each target must hold across three independent environments before any deployment claims it:

- install in under one working day, aiming for under 60 minutes;
- passive collection uses no GPU compute, under 1% P95 host CPU, and under 500 MB of memory per node;
- at least 24 hours of local buffering;
- one-command uninstall.

## 4. Implementations and conformance

This repository ships four independent verification surfaces:

- **Rust core (`src/`):** Standalone `cem-eval/1` DCGM evaluator, `cem-unit/1` Matched GPU-Seconds allocator, and settlement safety gate.
- **ISO C99 reference (`c/`):** Standalone no-allocation evaluator and allocator verified bit-exact against `testvectors/cem_dcgm_golden_v1.tsv`.
- **Lean 4 proofs (`spec/proofs/CemSettlement.lean`):** 7 machine-checked theorems covering GPU-Seconds conservation and all four settlement safety rules.
- **Python CLI (`reference/`) and Node.js verifier (`conformance/node/`):** Implements `cem.bundle/1` signing, RFC 8785 canonicalization, Merkle roots, and schema checks. Passes 114 cross-implementation checks on `testvectors/v1/`.

Any production collector implementation must satisfy three conformance requirements:

- byte-identical results on every case in `testvectors/v1/`;
- passing verification of every bundle it produces by the reference verifier, and the reverse;
- fail-closed refusal of invalid profiles and short windows as specified in `docs/03-evidence-spec.md`.

## 5. Trust boundaries and threat model

| Party or threat | Can do | CEM's position |
|---|---|---|
| Provider or host | Lie to the guest (fake DCGM values, substitute hardware below the hypervisor) | Out of reach for guest-observed evidence, and this is stated in every bundle. Mitigation path: hardware-attested sources, topology certificates, co-signing |
| Root on the collector | Forge observations, rewrite or truncate the local chain | Detectable only up to the last external checkpoint. Bundles never claim more than "this key signed this" |
| Stolen collector key | Sign false bundles | Pinned keys and key ids in every bundle. No in-chain revocation exists yet (spec Section 10) |
| Network partition or collector crash | Missing slots | Reported as gaps and `unobserved`, never matched |
| Exporter misconfiguration | Missing fields or labels | Rules report `unobserved`. A missing model label makes compatibility `unknown`, so calibrated rules are `indeterminate` |
| Malicious bundle author | Craft records the verifier accepts | Strict UTF-8 and JSON, closed schemas, canonical order, window checks, and deterministic replay reject tampered bundles |
| Whoever operates tooling on these rails | See customer data | Nothing leaves the customer by default, and verification needs no service from anyone |

## 6. Data minimisation

The DCGM adapter collects only device health and configuration counters, plus GPU and node identity labels. It never reads processes, workloads, prompts, datasets, weights or outputs. Its field list is declared in `reference/cem/adapters/dcgm.py` (`FIELDS_COLLECTED`), and its blind spots are written into every bundle.

Telemetry can still reveal capacity, architecture, utilization and commercial relationships. It is handled as confidential operational data.

## 7. Repository layout

```
cem/
  README.md                    scope, verification commands, and mandatory limitations
  Cargo.toml                   Rust crate manifest (cem-core)
  src/                         Rust standalone cem-eval/1 and cem-unit/1 implementation
  c/                           ISO C99 standalone reference headers and tests
  spec/proofs/                 Lean 4 settlement safety proofs (CemSettlement.lean)
  docs/02-architecture.md      components, deployment modes, and threat model
  docs/03-evidence-spec.md     normative wire format (cem-eval/1, cem.bundle/1)
  docs/04-claims-policy.md     allowed and prohibited claims
  docs/06-settlement-unit.md   cem-unit/1, Matched GPU-Seconds
  schemas/                     JSON Schemas 2020-12 (normative for structure)
  testvectors/                 Rust/C99 golden TSV and cross-implementation v1 cases A-G
  reference/                   Python reference CLI, adapters, tests, and profiles
  conformance/node/            independent Node.js conformance verifier
```

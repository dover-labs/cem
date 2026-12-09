# CEM settlement unit: Matched GPU-Seconds (`cem-unit/1`)

Status: v1.0.0-rc1. Implemented in Rust (`src/lib.rs`) and ISO C99 (`c/cem_unit.h`), and machine-checked by 7 Lean 4 theorems (`spec/proofs/CemSettlement.lean`).

Design rule: use an industry standard where one exists, and the simplest verifiable design where none exists.

## 1. What already exists, and the gap

| Standard or convention | What it fixes | What it leaves open |
|---|---|---|
| **FOCUS 1.2** (FinOps Open Cost and Usage Specification, a FinOps Foundation / Linux Foundation project) | How usage is reported in billing data. `ConsumedQuantity`/`ConsumedUnit`, and a Unit Format where time-based units are written `<singular-unit>-<plural-time-units>` (e.g. "GB-Hours"). New count nouns may be introduced, capitalized. | No GPU unit is defined; nothing about delivered quality |
| **CME Silicon Data H100 / B200 Rental Index futures** | Contract unit of 730 GPU-hours, priced in USD per GPU-hour, financially settled on the index | The contract specs do not define what counts as a GPU-hour |
| **Silicon Data index methodology** | Price normalization: a server's rental price ÷ GPU count ÷ hours, basis-adjusted across rental type (on-demand, reserved, spot), country, CPU platform and form factor (SXM, PCIe) | The price side only; whether the hours were actually delivered is outside it |

Units, the GPU-hour quantity convention and price normalization are all standardized. **No standard says whether a GPU-hour was delivered as contracted.** CEM defines that, and defines nothing else.

## 2. Definition

The inputs are:

- one verified CEM bundle (the window), plus the profile it references;
- a **delivery set**: the expectation ids that the parties to a contract decide must hold. This is a contract parameter, not part of CEM;
- optionally, the set of **accepted source classes**, also a contract parameter.

**Preconditions.** If any of these fails, there is no unit statement:

1. Every delivery-set id exists in the evaluation.
2. The delivery set contains exactly one `gpu_count_eq` expectation. Its `count` is the nominal number of GPUs per node.
3. The window length D, in seconds, is a whole number.

**Nominal quantity.** N = count × (number of scope nodes) × D, in GPU-Seconds.

**Window delivery status.** Apply the first matching row over the delivery-set results:

| # | Condition | Window status |
|---|---|---|
| 1 | any result is `potential_discrepancy` | `potential_discrepancy` |
| 2 | any result is `indeterminate` | `indeterminate` |
| 3 | any result is `unobserved` | `unobserved` |
| 4 | otherwise | `matched` |

**Allocation.** All N GPU-Seconds go to the bucket named by the window status, and the other three buckets are 0. The window is atomic.

**Source classes.** The record carries the sorted union of `source_classes` over the delivery-set results. A contract that lists accepted classes treats any class outside its list as failing the contract's own condition. The unit itself never ranks classes.

## 3. Record (`cem.unit/1`)

```json
{
  "schema": "cem.unit/1",
  "unit_def": "cem-unit/1",
  "bundle_id": "sha256:…",
  "profile": {"id": "…", "version": "…", "digest": "sha256:…"},
  "window": {"start": "2026-10-16T00:00:00Z", "end": "2026-10-16T01:00:00Z"},
  "delivery_set": ["fb-total", "gpu-count", "gpu-model", "no-dbe", "no-mig", "no-xid", "sm-clock-busy"],
  "nominal": {"gpus_per_node": 8, "nodes": 1, "seconds": 3600},
  "unit": "GPU-Seconds",
  "status": "matched",
  "quantities": {"matched": 28800, "potential_discrepancy": 0, "indeterminate": 0, "unobserved": 0},
  "source_classes": ["derived", "guest-observed"]
}
```

- Canonical encoding and digests follow `docs/03-evidence-spec.md` Sections 2 and 3, with a new digest kind, `unit`.
- `delivery_set` is sorted by code point.
- Quantities are integers. 2^53 GPU-Seconds is about 2.5 trillion GPU-hours, so integer overflow is not a practical concern.
- Display conversion: GPU-Hours = GPU-Seconds ÷ 3600. With the recommended hourly windows, this is a whole number.

## 4. Why this design

| Choice | Reason |
|---|---|
| Derived from an existing bundle | Nothing new is collected. Anyone holding the bundle recomputes the unit, so a fraud proof needs only the bundle |
| Integer GPU-Seconds as the canonical quantity | 1/3600 is not a terminating decimal, and integers never round. "GPU-Seconds" and "GPU-Hours" both conform to FOCUS Unit Format |
| Window-atomic allocation | `cem-eval/1` has window-level results; percentile rules are aggregates by nature, and listed mismatch entries are capped at 20. Attributing within a window would invent precision the evidence lacks |
| **Recommended windows: 3600 s, aligned to UTC hours, with 60 s slots** | Matches per-GPU-hour pricing (index and futures) and hourly billing rows. Settlement granularity is the window length |
| Per-node settlement through one scope per node | Results are aggregated across scope nodes. Separate per-node profiles give per-node units without new semantics |
| The delivery set and accepted classes belong to the contract | The rails measure. Which expectations matter, and what each status triggers, is for the parties to decide |

## 5. Mapping to markets (illustrative, not advice)

- **One CME contract** is 730 GPU-hours, or 2,628,000 GPU-Seconds, about one GPU for a 730-hour month. A delivery-adjusted forward built by others could settle on index price × matched GPU-hours. CME's own contracts are price-only and stay that way.
- **Profile alignment.** The index basis-adjusts across rental types and form factors. CEM profiles pin one hardware profile, `h100-sxm-8x-dedicated`. Anyone mapping matched hours to an index price has to state which index segment corresponds to which CEM profile. CEM does not claim an equivalence.
- **Billing reconciliation.** A FOCUS row with a ConsumedQuantity of 8 "GPU-Hours" for one node-hour reconciles against that hour's unit record. A matched quantity of 28,800 GPU-Seconds is the same 8 GPU-hours, delivered as configured.

## 6. Rules that travel with the unit

These are binding for anything that claims to settle on `cem-unit/1`. They are repeated in the Envelope settlement layer.

1. **The unobserved bucket never triggers payment or penalty alone.** Unobserved means the pipeline saw no evidence, which the collector operator can cause. It may contribute only when paired with independent evidence of an external cause.
2. **`potential_discrepancy` is not breach.** A contract maps buckets to consequences explicitly, and the parties opt in.
3. **A trigger declares its accepted source classes.** Payouts on guest-observed evidence alone let whoever runs the collector manufacture claims.
4. **A challenge window precedes finality**, so that anyone can recompute the unit from the anchored bundle and contest it.

## Sources

- [FOCUS 1.2: ConsumedUnit](https://focus.finops.org/docs/specification/v1-2/columns/consumed-unit/)
- [FOCUS 1.2: Unit Format](https://focus.finops.org/docs/specification/v1-2/attributes/unit-format/)
- [CME new-product notice, SER-9785 (H100/B200 rental index futures)](https://www.cmegroup.com/content/dam/cmegroup/notices/ser/2026/08/ser-9785.pdf)
- [Silicon Data index methodology](https://www.silicondata.com/documents/silicon-data-index-methodology.pdf)

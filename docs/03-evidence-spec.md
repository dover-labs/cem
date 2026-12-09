# CEM evidence format, version 1

Status: v1.0.0-rc1. Normative where it uses MUST, SHOULD, or MAY (RFC 2119).

| Companion | Location |
|---|---|
| Reference implementation (Python) | `reference/` |
| Cross-implementation test vectors | `testvectors/v1/` |
| JSON Schemas (2020-12) | `schemas/` |

If this text and the reference disagree, the test vectors decide until the bug is fixed.
An independent Node.js verifier (`conformance/node/check.mjs`) checks this specification against cases A through G.

## 1. Scope

This document defines four records and how they are hashed, signed, chained and verified.

| Record | Schema id | What it is |
|---|---|---|
| Observation | `cem.observation/1` | One normalized value from one source at one instant |
| Contract profile | `cem.profile/1` | Customer-approved, measurable expectations, each with a recorded origin |
| Evaluation | `cem.evaluation/1` | Deterministic result of applying a profile to observations over a window |
| Evidence bundle | `cem.bundle/1` | Signed, content-addressed, chainable package of one evaluated window |

The evaluation semantics in section 6 have their own identifier, `cem-eval/1`. Every engine that claims `cem-eval/1` MUST produce byte-identical canonical evaluations from the same profile, observations and window, whoever wrote it. Which implementation produced a bundle is recorded separately, in `collector.software`.

This document does not define how a collector is deployed, how alerts are routed or how anyone should act on a result.

### 1.1 What a bundle does and does not establish

A valid bundle establishes two things:

- the holder of a collector key produced this exact body;
- the results follow deterministically from the included observations and the referenced profile.

It does not establish any of the following:

- that a source was truthful;
- that the collector was uncompromised;
- that a provider did or did not fulfil a contract;
- that a discrepancy was caused by the provider.

Every bundle carries these limitations (section 7.5).

## 2. Encoding

### 2.1 Value types

Hashed and signed records MUST contain only these values:

- strings;
- integers with absolute value at most 2^53 − 1;
- `true`, `false` and `null`;
- arrays;
- objects with string keys.

Producers MUST NOT emit a JSON number with a fraction or exponent. Producers MUST reject fractional or exponent numbers when the parser detects them. Measured quantities travel as decimal strings (section 2.3).

A verifier whose JSON parser cannot tell `1.0` from `1` will hash `1`. Such a verifier cannot detect this producer error. It can only fail the content-id check if the producer hashed something else.

### 2.2 Canonical form

The canonical bytes of a record are its UTF-8 JSON serialization, with:

- object members sorted by key, comparing keys by Unicode code point;
- no whitespace outside strings, and `,` and `:` as the only separators;
- strings escaped per RFC 8785: `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, and `\t`. Encode code points below U+0020 as lowercase `\u00xx`. Emit all other characters as raw UTF-8;
- integers in shortest decimal form.

All keys in this version are ASCII. For records that satisfy section 2.1, this output equals the RFC 8785 JSON Canonicalization Scheme.

### 2.3 Decimal strings

A decimal string uses plain notation with no exponent, no trailing fractional zeros, no leading `+`, and `0` rather than `-0`. It matches this pattern and is not the string `-0`:

```
^-?(0|[1-9][0-9]*)(\.[0-9]*[1-9])?$
```

Where a rule needs a number, a value **is a number** exactly when it is a decimal string in this form. Strings such as `"1.50"`, `"1e3"`, `" 5"` and `"NaN"` are not numbers. They are rejected as written, not normalized.

A **ratio** is a decimal string in [0, 1]. Coverage values and coverage thresholds are ratios. Normalization is exact decimal arithmetic on the source text. Implementations MUST NOT round through binary floating point.

### 2.4 Timestamps

Timestamps are UTC with second precision, written `YYYY-MM-DDTHH:MM:SSZ`.

`observed_at` is the collector's clock at scrape time. Exporter-supplied sample timestamps are not used in version 1.

## 3. Digests and Merkle roots

### 3.1 Digest

```
digest(kind, record) = "sha256:" || lowercase_hex( SHA-256( "cem/v1/" || kind || 0x00 || canonical(record) ) )
```

`kind` is ASCII. Because the hash input includes `kind`, digests of different kinds cannot collide over the same canonical bytes.

| kind | input |
|---|---|
| `observation` | an observation record |
| `profile` | a contract profile, exactly as approved |
| `bundle` | a bundle `body` |
| `raw-sample` | `{"line": L}`, where L is the exposition line with surrounding whitespace and the line terminator removed |
| `derived-inputs` | the ascending-sorted array of `raw_digest` strings a derived observation was computed from |
| `test` | used only in the test vectors |

### 3.2 Merkle root

The root is computed over an ordered list of digest strings:

```
P          = "cem/v1/merkle" || 0x00
leaf(s)    = SHA-256( P || 0x00 || ascii(s) )          s is the full "sha256:..." string
node(l, r) = SHA-256( P || 0x01 || l || r )            l, r are 32-byte hashes
empty      = SHA-256( P || 0x02 )
```

Pair adjacent hashes left to right. If a level has an odd number of hashes, promote the last one unchanged to the next level; do not duplicate it. The root is `"sha256:" || lowercase_hex(top)`.

### 3.3 Observation order

Sort observations by the tuple `(observed_at, node, gpu or "", metric, value, digest)`. All comparisons are by Unicode code point, and `gpu` is compared as a string, so `"10"` sorts before `"2"`.

This order is used for:

- every Merkle root over observations;
- `inline` in a bundle;
- the per-GPU sequences in section 6.4.

## 4. Observation (`cem.observation/1`)

Every field is always present. A missing value is `null`, never omitted.

| Field | Type | Meaning |
|---|---|---|
| `schema` | const | `cem.observation/1` |
| `source.adapter` | string | Adapter name, e.g. `dcgm-prometheus` |
| `source.adapter_version` | string | Adapter version |
| `source.class` | enum | See 4.1 |
| `node` | string | Node identity as the source reported it |
| `gpu` | string or null | Device index as reported; null for node-level values |
| `gpu_uuid` | string or null | Device UUID as reported |
| `metric` | string | Normalized metric name |
| `unit` | string | Unit |
| `definition` | string | `namespace:identifier@version`: exactly what was measured |
| `value` | string | Decimal string for numbers; the verbatim string for labels |
| `observed_at` | timestamp | Collector clock at scrape |
| `raw_digest` | digest or null | See 4.2 |
| `extra` | object of strings | Adapter-specific context; empty in version 1 |

### 4.1 Source classes

The classes are:

- `guest-observed`
- `externally-observed`
- `provider-supplied`
- `hardware-attested`
- `cross-source-corroborated`
- `co-signed`
- `derived`

An adapter labels each observation with the class of its weakest material input. A value read inside the customer's guest is `guest-observed` whoever signs it later. Signing a bundle never upgrades a class.

### 4.2 DCGM Exporter adapter (`dcgm-prometheus`, version `0.1.0`)

**Input.** The input is one Prometheus text-exposition scrape plus the collector's `observed_at`.

Parse it as follows:

1. Split the text on LF, remove one trailing CR from each line, and trim ASCII spaces and tabs. No other characters are trimmed, including a BOM.
2. Ignore empty lines and lines that then start with `#`.
3. Parse each remaining line with this grammar, where `WS` is one or more spaces or tabs:

   ```
   line    = name [ "{" labels "}" ] WS value [ WS timestamp ]
   labels  = [WS] [ label *( [WS] "," [WS] label ) [WS] [","] [WS] ]
   label   = lname "=" DQUOTE *( char / escape ) DQUOTE
   escape  = BACKSLASH ( BACKSLASH / DQUOTE / "n" )     ; nothing else may follow a backslash
   char    = any character except BACKSLASH and DQUOTE
   name    = [a-zA-Z_:][a-zA-Z0-9_:]*
   lname   = [a-zA-Z_][a-zA-Z0-9_]*
   value, timestamp = any run of non-WS characters (the timestamp is ignored)
   ```

   - Whitespace is allowed after `{`, around commas and before `}`.
   - A trailing comma and empty braces `{}` are allowed.
   - Any line that does not match, or that repeats a label name, is **unparseable**. An unparseable line is reported and yields nothing, not even labels.
4. A label whose value is the empty string is treated as absent, for every label (Prometheus semantics).
5. Consider only samples whose name starts with `DCGM_FI_`.

A sample's node is its `Hostname` label. If that label is absent, the collector's node hint is used instead. A sample with neither is skipped and reported.

**Values.** A sample value is accepted as a number when it matches `^[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?$` with an exponent of absolute value at most 30. It is then normalized exactly per section 2.3: `2.619e3` becomes `2619`, `690.500` becomes `690.5`, and `0700` becomes `700`.

`NaN`, `+Inf`, `-Inf` and `Inf` are non-finite. Every other value text is unsupported. Both kinds are skipped and reported.

**Identity.**

- Within a scrape, the adapter groups lines that have a `gpu` label by `(node, gpu label)`.
- Lines without a `gpu` label belong to no group. They still yield their own mapped observation (with `gpu: null`) and contribute to `node.driver_version`.
- A mapped observation carries its own line's `gpu` and `UUID` labels; either is `null` when absent.
- A per-scrape label observation carries the `UUID` label of the group's first line, in scrape order.
- All observations from this adapter are `guest-observed`, except `gpu.fb_total`, which is `derived`.

**Mapped metrics.** Each mapped sample becomes one observation:

- `value` is the sample's value text, normalized per section 2.3;
- `definition` is `dcgm:<FIELD>@1`;
- `raw_digest` is the `raw-sample` digest of its line.

A non-finite value (`NaN`, `+Inf`, `-Inf`) produces no observation and is reported as skipped. Unmapped `DCGM_FI_*` names are reported as unmapped and produce no observation.

| DCGM field | metric | unit |
|---|---|---|
| `DCGM_FI_DEV_SM_CLOCK` | `gpu.sm_clock` | MHz |
| `DCGM_FI_DEV_MEM_CLOCK` | `gpu.mem_clock` | MHz |
| `DCGM_FI_DEV_GPU_TEMP` | `gpu.temp` | Cel |
| `DCGM_FI_DEV_POWER_USAGE` | `gpu.power` | W |
| `DCGM_FI_DEV_ENFORCED_POWER_LIMIT` | `gpu.power_limit` | W |
| `DCGM_FI_DEV_GPU_UTIL` | `gpu.util` | % |
| `DCGM_FI_DEV_FB_FREE` | `gpu.fb_free` | MiB |
| `DCGM_FI_DEV_FB_USED` | `gpu.fb_used` | MiB |
| `DCGM_FI_DEV_FB_RESERVED` | `gpu.fb_reserved` | MiB |
| `DCGM_FI_DEV_XID_ERRORS` | `gpu.xid_last` | code |
| `DCGM_FI_DEV_ECC_DBE_VOL_TOTAL` | `gpu.ecc_dbe_volatile` | count |
| `DCGM_FI_DEV_UNCORRECTABLE_REMAPPED_ROWS` | `gpu.remapped_rows_uncorrectable` | count |
| `DCGM_FI_DEV_ROW_REMAP_FAILURE` | `gpu.row_remap_failure` | bool |
| `DCGM_FI_DEV_PCIE_REPLAY_COUNTER` | `gpu.pcie_replay` | count |
| `DCGM_FI_DEV_NVLINK_BANDWIDTH_TOTAL` | `gpu.nvlink_bandwidth_total` | count |

**Per-scrape observations.** The adapter emits these from the labels of every parsed `DCGM_FI_*` sample. That includes unmapped samples and samples skipped for a non-finite or unsupported value:

| metric | unit | emitted | value | definition | raw_digest |
|---|---|---|---|---|---|
| `gpu.model` | `label` | once per distinct `modelName` label value per GPU | the label value | `dcgm:label:modelName@1` | first line (scrape order) for that GPU carrying that value |
| `gpu.mig_mode` | `bool` | once per GPU | `"1"` if any line for the GPU has a `GPU_I_ID` label, else `"0"` | `dcgm:label:GPU_I_ID-present@1` | first line for the GPU with `GPU_I_ID` if `"1"`, else the GPU's first line |
| `gpu.fb_total` | `MiB` | once per GPU that has both `gpu.fb_free` and `gpu.fb_used` observations and at most one observation per FB field (several, as with MIG instances, means no total; skipped lines do not count) | sum of fb_free, fb_used and fb_reserved (whichever of reserved is present), exact | `derived:fb_free+fb_used+fb_reserved@1` | `derived-inputs` digest over the summed observations' raw digests |
| `node.driver_version` | `label` | once per distinct `DCGM_FI_DRIVER_VERSION` label value per node (`gpu` and `gpu_uuid` null) | the label value | `dcgm:label:DCGM_FI_DRIVER_VERSION@1` | first line on the node carrying that value |

**Declared blind spots.** These strings, verbatim, are appended to `body.limitations` of any bundle with observations from this adapter:

- `Sees only what DCGM reports to the guest; cannot detect host-side substitution or a malicious hypervisor.`
- `No multi-node fabric, external storage or network quality.`
- `MIG is detected from exporter labels only; MIG-based capacity is outside the supported profile.`

**Exporter configuration.** The DCGM Exporter counters file MUST enable every mapped field and the `DCGM_FI_DRIVER_VERSION` label. A missing field never yields `matched`. It yields `unobserved`, or `indeterminate` when the model label is missing (section 6.5).

## 5. Contract profile (`cem.profile/1`)

The required members are `schema`, `profile_id`, `version`, `approved_by`, `scope`, `sampling` and `expectations`.

- `scope.nodes`: the nodes in scope; distinct, non-empty strings, at least one.
- `scope.supported_profile`: required string. It names the calibrated hardware profile (section 6.2), so that unsupported hardware fails closed.
- `scope.provider_alias` and `scope.window`: optional and informational.
- `sampling.interval_seconds`: a positive integer.
- `sampling.min_coverage`: a ratio; the default coverage an expectation requires.

Each expectation has these members:

- `id`: unique within the profile.
- `rule`: see 6.4.
- `params`: see 6.4. Any rule also accepts `min_coverage` (a ratio), which overrides `sampling.min_coverage` for that expectation.
- `origin`: one of `customer-entered`, `imported-from-contract`, `vendor-template`, `directly-observed`, `derived-by-rule`.
- `ref` and `note`: optional strings.

Parameter types:

- `count` and `percentile` are integers.
- `min`, `max` and `when.gte` are integers or decimal strings in the normalized form of section 2.3.
- `models` and `versions` are non-empty arrays of strings.

`origin` records where an expectation came from. It does not decide which source prevails. Legal text that cannot be reduced to an observable rule stays in `note` or `ref` and is never evaluated.

A profile is **closed**: it may contain only the members named in this section, with the stated types. `schemas/profile.schema.json` expresses the structure normatively, and section 2 adds the canonical-encoding constraints. `expectations` must be non-empty, and `profile_id`, `version`, `approved_by` and every `id` must be non-empty strings.

A profile that violates this section is invalid. Invalid profiles include unknown members (such as `sampling.tolerance_seconds`), unknown rules, mistyped parameters, invalid `min_coverage` ratios, and duplicate IDs. An engine MUST refuse to evaluate an invalid profile. It MUST NOT produce results for it.

A profile is referenced by `digest("profile", profile)`. Any edit, including to a note, makes a new profile.

## 6. Evaluation (`cem-eval/1`, record `cem.evaluation/1`)

### 6.1 Window, slots and scope

The window is `[start, end)`, and `end − start` MUST be at least one `interval`. An engine MUST refuse shorter windows. The expected slots are `start + i·interval` for `0 ≤ i < floor((end − start) / interval)`.

**In-scope observations** are those whose `node` is in `scope.nodes` and whose `observed_at` falls in the window. Observations with equal digests count once.

Rules use every in-scope observation. Coverage counts only observations whose `observed_at` equals an expected slot exactly, so collectors MUST align scrapes to slot boundaries.

### 6.2 Compatibility

**Observed models** are the distinct values of in-scope `gpu.model` observations, sorted by code point.

Apply the first matching row:

| status | when | reasons (array of `{code, value}`) |
|---|---|---|
| `incompatible` | `supported_profile` unknown to the engine | `{"code":"unknown_supported_profile","value":<name>}` |
| `incompatible` | any observed model outside the profile | `{"code":"model_outside_profile","value":<model>}` per such model, in observed-model order |
| `unknown` | no model observed | `{"code":"no_model_observed","value":null}` |
| `compatible` | otherwise | `[]` |

`cem-eval/1` defines one supported profile: `h100-sxm-8x-dedicated`, whose only model is `NVIDIA H100 80GB HBM3`. New supported profiles require a new evaluation identifier, such as `cem-eval/1.1`.

**Identity rules** are `gpu_count_eq`, `gpu_model_in`, `mig_disabled`, `driver_version_in` and `sample_coverage_min`. Every other rule is **calibrated**.

### 6.3 Coverage metrics, coverage and inputs

Each rule has **coverage metrics**:

| Rule | Coverage metrics |
|---|---|
| `gpu_count_eq`, `gpu_model_in` | `gpu.model` |
| `mig_disabled` | `gpu.mig_mode` |
| `driver_version_in` | `node.driver_version` |
| `sample_coverage_min` | all metrics (`*`) |
| `min_percentile` | `params.metric`, and `params.when.metric` if `when` is given and names a different metric |
| all others | `params.metric` |

**Coverage of a node.** Count the expected slots that contain an observation of every coverage metric for that node (for `*`, any observation). Divide by the number of expected slots and quantize half-even to 4 decimal places. Then write the result as a ratio, so `1.0000` becomes `"1"` and `0.9500` becomes `"0.95"`.

**Coverage of an expectation.** This is the minimum over the scope's nodes. It is `0` when there are no expected slots.

**Inputs of an expectation.** These are all in-scope observations whose metric is a coverage metric (for `*`, all in-scope observations), in 3.3 order. `inputs.root` is their Merkle root; `source_classes` lists their distinct classes, sorted.

Coverage and inputs are computed for every expectation, including those that end `indeterminate`.

### 6.4 Rules

A rule produces three things:

- **mismatch entries**: evidence that did not match;
- **conflict entries**: evidence that contradicts itself or cannot be read;
- for `min_percentile` only, a **no qualifying samples** flag.

A **mismatch entry** is the object `{node, gpu, gpu_uuid, at, metric, value, n}`:

- `at` is the observation's `observed_at`, or `null` for a whole-window aggregate;
- `value` is a string;
- `n` is the number of samples aggregated, or `null` for a single observation.

A **conflict entry** is a mismatch entry plus `reason`, which is one of `multiple_values`, `not_a_number` or `counter_decreased`.

Wherever a rule needs a number, a value that is not a finite decimal produces a conflict entry for that observation, with `reason: "not_a_number"`. That observation contributes nothing else to the rule.

**GPU key.** The key of an observation is `(node, gpu_uuid or "", gpu or "")`. This is the only notion of "the same GPU" in the engine:

- **Per-GPU grouping** groups observations by GPU key, each group in 3.3 order.
- **Distinct GPUs** in `gpu_count_eq` are distinct GPU keys.
- **`when` matching** pairs observations that have the same GPU key and the same `observed_at`.

An entry derived from a group carries that group's `gpu` and `gpu_uuid`, with `null` for an empty component.

| Rule | Params | Mismatch entries | Conflict entries |
|---|---|---|---|
| `gpu_count_eq` | `count` | For each (node, observed_at) that has at least one `gpu.model` observation: let k be the number of distinct GPU keys reporting a model. If k != count, emit `{node, gpu:null, gpu_uuid:null, at:observed_at, metric:"gpu.count", value:str(k), n:null}`. A (node, slot) with no model observation is not a mismatch; coverage reports it. | none |
| `gpu_model_in` | `models` | Per GPU group with exactly one distinct model, if that model is not in `models`: `{..., at:null, metric:"gpu.model", value:model, n:group size}` | Per GPU group with more than one distinct model, one entry per model: `{..., at:null, metric:"gpu.model", value:model, n:count of that model, reason:"multiple_values"}` |
| `mig_disabled` | none | Each `gpu.mig_mode` observation with value != `"0"` | none |
| `driver_version_in` | `versions` | Each `node.driver_version` observation with value not in `versions` | none |
| `min_value` | `metric`, `min` | Each observation of `metric` with value < `min` | not a number |
| `max_value` | `metric`, `max` | Each observation of `metric` with value > `max` | not a number |
| `min_percentile` | `metric`, `percentile` (1 to 100), `min`, optional `when {metric, gte}` | Per GPU group, over qualifying samples: sort (number, original text) ascending and take element `ceil(percentile*n/100)` (1-based, at least 1). If that number < `min`, emit `{..., at:null, metric:"<metric>.p<percentile>", value:<original text>, n:<qualifying count>}` | not a number (in `metric` or `when.metric`) |
| `counter_increase_max` | `metric`, `max` | Per GPU group with no conflicts, if last - first > `max`: `{..., at:null, metric:"<metric>.increase", value:<difference>, n:<group size>}` | Checked in order, stopping at the first that applies: (1) not a number, for every such observation in the group; (2) every observation sharing an `observed_at` with a different value, with `reason:"multiple_values"`; (3) the first observation whose value is lower than its predecessor, with `reason:"counter_decreased"`. A group with any conflict yields no mismatch. |
| `no_nonzero` | `metric` | Each observation of `metric` with value != 0 | not a number |
| `sample_coverage_min` | none | none | none |

**Single-observation entries.** An entry for one observation copies that observation's `node`, `gpu`, `gpu_uuid` and `observed_at` (as `at`), its `metric` and `value`, and sets `n: null`.

**Qualifying samples for `min_percentile`.** Without `when`, every readable sample qualifies. With `when`, a sample qualifies only if both of these hold:

- at least one readable observation of `when.metric` has the same GPU key and `observed_at`;
- the largest such value is ≥ `gte`.

Every in-scope observation of `when.metric` that is not a number produces a conflict entry, whether or not it pairs with a sample.

If `metric` has in-scope observations but no GPU group has a qualifying sample, set *no qualifying samples*.

### 6.5 Status and reason

The first matching row decides each expectation:

| # | Condition | status | reason |
|---|---|---|---|
| 1 | compatibility `incompatible` and rule is calibrated | `indeterminate` | `incompatible_hardware` |
| 2 | compatibility `unknown`, rule is calibrated, and the expectation has at least one input | `indeterminate` | `hardware_unconfirmed` |
| 3 | any conflict entry | `indeterminate` | `conflicting_evidence` |
| 4 | any mismatch entry | `potential_discrepancy` | `null` |
| 5 | coverage = 0 | `unobserved` | `no_evidence` |
| 6 | no qualifying samples | `unobserved` | `no_qualifying_samples` |
| 7 | coverage < required | `unobserved` | `coverage_below_minimum` |
| 8 | otherwise | `matched` | `null` |

Three consequences follow:

- A mismatch outranks missing evidence.
- Missing evidence is never `matched`.
- Calibrated rules never judge hardware that is unconfirmed or outside the profile.

`potential_discrepancy` is not a finding of breach, fault or causation.

Mismatch and conflict entries are always listed and counted, whatever the status. Under rows 1 and 2 they are informational: they show what the rule saw but do not affect the status.

### 6.6 Output

```
{
  "schema": "cem.evaluation/1",
  "engine": "cem-eval/1",
  "profile": {"id", "version", "digest"},
  "window": {"start", "end"},
  "sampling": {"interval_seconds", "expected_slots_per_node"},
  "compatibility": {"status", "reasons", "supported_profile", "observed_models"},
  "coverage": { "<node>": {"expected", "received", "gaps"} , ... },   // one member per scope node
  "results": [ ... ],                                                  // one per expectation, profile order
  "summary": {"matched", "potential_discrepancy", "unobserved", "indeterminate"}   // all four, counts
}
```

- `coverage.<node>.received` is the number of expected slots with any observation for that node.
- `gaps` lists maximal runs of empty expected slots as `[start, end]` pairs (end exclusive), in time order.

Each result has these members:

- `expectation_id`, `rule`, `params` and `origin`, copied from the profile;
- `status` and `reason` (section 6.5);
- `coverage` and `min_coverage`, both ratios (`min_coverage` is the required coverage, normalized);
- `mismatch_count` and `mismatches`;
- `conflict_count` and `conflicts`;
- `inputs`: `{count, root}`;
- `source_classes`.

The `*_count` members count distinct entries. The lists hold the first 20 distinct entries in canonical-byte order (section 2.2).

## 7. Evidence bundle (`cem.bundle/1`)

```json
{
  "bundle_id": "sha256:…",
  "body": {
    "schema": "cem.bundle/1",
    "created_at": "…Z",
    "collector": {"id": "…", "software": "…", "key_id": "ed25519:…"},
    "profile": {"id": "…", "version": "…", "digest": "sha256:…"},
    "engine": "cem-eval/1",
    "window": {"start": "…Z", "end": "…Z"},
    "observations": {"count": 0, "root": "sha256:…", "inline": [ … ] | null},
    "evaluation": { … },
    "source_classes": ["…"],
    "limitations": ["…"],
    "prev": "sha256:…" | null
  },
  "signature": {"alg": "ed25519", "key_id": "ed25519:…", "value": "<base64>"}
}
```

### 7.1 Body

- `created_at`: the producer's clock when the bundle was built.
- `collector.id`: a customer-assigned name for the collector.
- `collector.software`: the producing implementation and its version (for the reference, `cem-reference/0.1.0`).
- `profile`, `engine` and `window`: equal to the same members of `evaluation`.
- `observations.count` and `observations.root`: the count and Merkle root of the in-scope observations (section 6.1), in 3.3 order.
- `observations.inline`: those observation records in that order, or `null` for a digests-only bundle. A digests-only bundle cannot be re-evaluated.
- `source_classes`: the distinct classes of the in-scope observations, sorted.
- `limitations`: section 7.5.
- `prev`: see 7.3.

### 7.2 Identity and signature

`bundle_id = digest("bundle", body)`.

The signature is Ed25519 (RFC 8032) over the following input, encoded in standard base64 with padding (RFC 4648 Section 4):

```
"cem/v1/bundle-signature" || 0x00 || ascii(bundle_id)
```

The key id is `"ed25519:" || lowercase_hex(SHA-256(raw 32-byte public key))`.

The private key MUST stay in the customer environment. Verifiers MUST pin the expected public key. A bundle cannot introduce its own key.

### 7.3 Chain

`prev` is the `bundle_id` of the collector's previous bundle, or `null` for its first. Successive windows MUST NOT overlap or run backwards.

### 7.4 External checkpoints

A local chain can be rewritten or truncated by anyone holding the collector key or root on the collector.

To make deletion and rewriting detectable, the customer SHOULD periodically write bundle ids to a log the collector cannot rewrite. Examples are object storage with retention lock, a transparency log, or a ticket system.

Truncation after the last checkpoint remains undetectable. Checkpoint frequency bounds that exposure.

### 7.5 Limitations

`body.limitations` MUST begin with these five strings, verbatim and in this order. Append each contributing adapter's declared blind spots next. Sort adapters by ascending name and preserve each adapter's declared string order.

1. `Guest-observed inputs: a customer-controlled agent cannot see facts unavailable to the guest or defeat a malicious host.`
2. `The signature shows which collector key produced this bundle. It does not show that sources were truthful or that a provider fulfilled a contract.`
3. `Missing evidence is reported as unobserved, never as matched.`
4. `A potential discrepancy is not a finding of breach, fault or causation.`
5. `The local chain can be rewritten by an attacker with root on the collector unless earlier bundle ids were checkpointed outside it.`

## 8. Verification

### 8.1 Single bundle

The inputs are the bundle, the pinned public key and, optionally, the profile. The bundle verifies only if every check performed passes.

1. **schema**: `body.schema` is `cem.bundle/1`.
2. **content id**: `digest("bundle", body)` equals `bundle_id`.
3. **key id**: `signature.key_id`, `body.collector.key_id` and the pinned key's id are equal.
4. **signature**: Ed25519 verification per 7.2.
5. **metadata consistent**: `body.window`, `body.profile` and `body.engine` equal those members of `body.evaluation`.
6. **observations root**: if `inline` is present, the count and the Merkle root of `inline` (taken in the order given) equal `observations.count` and `observations.root`.
7. **observations well-formed**: if `inline` is present, each record MUST be a valid observation. Records MUST appear in strictly increasing section 3.3 order, which ensures uniqueness. A valid observation conforms to `schemas/observation.schema.json`: exactly the section 4 members, with the stated types. Each `observed_at` lies inside `body.window`. If a profile is supplied, each `node` is in `scope.nodes`.
8. **profile digest** (profile supplied): `digest("profile", profile)` equals `body.profile.digest`.
9. **results reproduce** (profile supplied and observations inline): re-running the evaluation yields canonical bytes equal to `body.evaluation`. This check is reported as skipped if the verifier does not implement `body.engine`, or if observations are not inline. If the engine refuses to evaluate (an invalid profile, or a window shorter than one interval), the check fails.

### 8.2 Chain

1. The first bundle has `prev = null`.
2. Every bundle verifies per 8.1.
3. Each later bundle's `prev` equals the preceding `bundle_id`.
4. Each later bundle's `window.start` ≥ the preceding `window.end`.

With a checkpoint list, two further checks apply: every checkpointed id appears in the chain, and checkpointed ids appear in the logged order.

### 8.3 Input strictness

A verifier MUST reject a bundle that does any of the following, before running any other check:

- is not strict UTF-8, or begins with a byte-order mark;
- contains a duplicate object key;
- contains a JSON number with a fraction or exponent;
- contains an integer beyond ±(2^53 − 1).

It MUST also treat a signature value that is not canonical standard base64 as a failed signature.

### 8.4 Normative schemas

The JSON Schemas in `schemas/` are normative for record structure: member sets, types and patterns. This document is normative for everything else.

## 9. Versioning

The following changes require a new major version (`cem/v2`, `*/2`):

- canonicalization, digest kinds, Merkle construction or signature input;
- record structure.

New evaluation semantics, including a new rule, supported profile or reason code, require a new evaluation identifier (`cem-eval/1.1`, `cem-eval/2`). An engine MAY implement several.

New adapters and new adapter versions are identified by `source.adapter` and `source.adapter_version`. They MUST NOT change the meaning of an existing adapter version.

## 10. Known gaps in version 1

- **Planned split.** Sections 2, 3, 7 and 8 are domain-agnostic. They will move to the separate Envelope spec with the namespace as a parameter. CEM v1 stays byte-identical as the profile `ns = cem`. Anchors, attestations (TEE, hardware) and settlement will be specified there, not here.

- **Per-scrape record keeping.** There is no clock-source record or collection sequence number per scrape. Planned as `extra` fields before 1.0 final.
- **Slot alignment.** Coverage requires exact alignment. Real collectors with jitter need a declared tolerance, planned as `sampling.tolerance_seconds` in `cem-eval/1.1`.
- **Adapters.** There are no Kubernetes, provider, billing or incident adapters.
- **Hardware attestation.** No `hardware-attested` source exists yet. NVIDIA GPU attestation and topology certificates are the planned first one.
- **Key rotation.** There is no rotation record inside the chain. Rotation today means starting a new chain whose first bundle is checkpointed alongside the last bundle of the old one.
- **Active tests.** There are no active (challenge) tests. When they are added, passive observations and active results MUST stay separate records.

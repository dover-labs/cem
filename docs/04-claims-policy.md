# CEM: claims policy

Status: v1.0.0-rc1. This document is a release gate for published CEM documentation and guidance for implementers building on CEM or Envelope.

## 1. The sentence everything else derives from

> CEM records what the customer's environment observed and compares it with the customer's configured expectations. It does not certify what the provider delivered or decide what the contract requires.

## 2. Allowed language

- "Collects customer-environment observations about supported GPU infrastructure."
- "Normalizes signals from existing telemetry."
- "Compares observations with customer-configured expectations."
- "Flags potential discrepancies, incomplete coverage and configuration drift."
- "Produces signed, versioned evidence bundles that anyone can re-check offline with the open verifier."
- "Keeps raw telemetry in the customer environment by default."
- "Missing evidence is reported as unobserved, never as a pass."
- "Open evidence format: spec, schemas, test vectors and a reference verifier."

## 3. Prohibited language

- "certifies", "audits", "assures", "independently verifies", "attests delivered compute"
- "proves" fraud, throttling, breach, causation or provider fault
- "guarantees" invoice accuracy, credits, admissibility or third-party acceptance
- "neutral provider ratings", league tables, or provider scores
- "verified GPU-hours", "true GPU-hours", "settlement-grade data"
- "regulator approved", "court ready", "immutable", "tamper-proof", "trustless"
- "anonymous data" merely because obvious identifiers were removed
- any single score presented as a substitute for the four statuses

"Tamper-evident" needs care. A bundle is tamper-evident against edits after signing. The chain is tamper-evident only up to the last external checkpoint or anchor. State that scope explicitly, or omit the term.

Use **"trust-minimized"** for the philosophy. When you name a trust level, name its rung on the Envelope ladder: signed, anchored, attested collection, hardware-attested inputs, multi-party. A ledger makes history tamper-evident; it never makes a sensor honest.

## 4. Status language

| Status | Say | Never say |
|---|---|---|
| matched | "The available observations matched the configured expectation for this window." | "The provider delivered", "compliant", "passed" |
| potential discrepancy | "One or more observations did not match the configured expectation." | "Breach", "violation by the provider", "throttled" |
| unobserved | "Required evidence was absent for all or part of the window." | "Down", "outage", "failed" |
| indeterminate | "Evidence was conflicting, or outside the supported method." | Anything that picks a side |

The evidence format calls non-matching evidence **mismatch entries**, and contradictory or unreadable evidence **conflict entries**. The format deliberately avoids "violation". Do not reintroduce it in UI, exports or docs.

## 5. Mandatory qualifiers on any external claim

Every external claim names:

- the supported deployment profile (today: 8×H100 SXM 80GB, dedicated, Kubernetes);
- the observation point (guest);
- the data sources (DCGM Exporter);
- the evaluation version (`cem-eval/1`);
- the customer-supplied assumptions (the profile);
- what was not observed;
- the host-control limitation.

## 6. Competitive comparison

Describe competitors only from their own public statements, and cite them. Do not call another product's score wrong or its claims unlawful.

The comparison that is allowed: CEM reports four states with explicit completeness and limitations, and its bundles can be verified with open tools. The reader draws the conclusion.

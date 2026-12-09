# Independent conformance checker (Node.js)

`check.mjs` implements the CEM v1 evidence format from `docs/03-evidence-spec.md`, `testvectors/v1/`, and `schemas/` using Node 22 built-ins only.

It verifies:

- canonical encoding, digests, and Merkle roots;
- the DCGM adapter;
- the `cem-eval/1` engine;
- the bundle verifier (Sections 8.1 to 8.3), including Ed25519 signing with the public test seed;
- JSON Schema 2020-12 record structure;
- negative checks for tampered bundles, strict JSON rules, and closed-profile refusal.

Run from this directory:

```bash
node check.mjs [path-to-testvectors/v1]
```

This script is a conformance test tool, not a production verifier.

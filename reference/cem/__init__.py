"""Compute Evidence Middleware (CEM) reference implementation.

Records what a customer environment observed about supported GPU infrastructure,
compares it with customer-configured expectations, and packages the result as a
signed, offline-verifiable evidence bundle. It does not certify what a provider
delivered or decide what a contract requires.
"""

__version__ = "0.1.0"
IMPLEMENTATION = f"cem-reference/{__version__}"
# Evaluation semantics defined by the evidence spec, not this implementation.
# Every conforming engine that claims it must produce byte-identical evaluations.
ENGINE = "cem-eval/1"

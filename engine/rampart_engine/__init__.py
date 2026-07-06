"""RAMPART engine — the AI core ("Cortex") and the deterministic plumbing around it.

Design invariants (see docs/architecture.md):
  * AI is the brain; execution / polling / correlation / audit stay deterministic.
  * SIEM-agnostic and multi-tenant by interface (siem.SiemConnector, tenant_id threading).
  * Established frameworks only; the LLM may only call audited helpers.
  * Every decision is traced with _meta.source (llm | deterministic | cache | fallback).
"""

__version__ = "0.0.1"

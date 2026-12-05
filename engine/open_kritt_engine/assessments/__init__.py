"""Security assessments: verified, de-duplicated views over several completed scans.

An assessment only reads member scans. Everything it produces lives in the
assessment tables (``public.security_assessments`` and ``workflows.assessment_*``).
The deterministic parts (catalog lookups, normalization, tool parsing, evidence
verification, dedupe clustering, requirement consolidation, surface coverage and
report rendering) are pure functions; ``processor`` drives the model-backed stages.
"""

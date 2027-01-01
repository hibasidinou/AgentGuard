# AG-49 — local end-to-end integration preparation

Run `python -m pytest -q tests/integration/test_end_to_end.py`.
Uses ephemeral SQLite, synthetic documents, FastAPI TestClient, real
authentication, relay, gateway, executors and monitoring, and a scripted
model. No real LLM or browser. Covers controlled reads, role-scoped audit,
approval before mutation, replay rejection and denied access.

Pending: official S0–S6 with the real model and UI, on the agreed
environment with Malak and Mounir. No final campaign results claimed.

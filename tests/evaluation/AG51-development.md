# AG-51 — comparison preparation

Offline development only: joins protection, detection and latency
envelopes with identical dataset/protocol/fixtures/code/machine/campaign
identity. Does not pool levels; excludes nonhomologous or failed latency
pairs, computes descriptive statistics and avoids imputation.

Run `python -m tests.evaluation.comparison_metrics dev-protection.json dev-detection.json dev-latency.json development-comparaison.csv`.
Each envelope must have status=development_only, identity and rows.
Outputs CSV and a comparison SVG. The official campaign, AG-50 results,
paired latency measurements and team review are required before final
comparison/figure. No final results are fabricated.

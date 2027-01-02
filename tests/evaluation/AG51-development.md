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

## Official campaign command after freeze

Use the unchanged A and B output directories from AG-33, the AG50
directory from detection_metrics --campaign, and the official paired
latency JSON from #85. All sources must identify the same campaign and
machine. For the first campaign use agentguard-20270102-01 and mounir-cpu-01
in both manifests and in the latency command. PyMuPDF is required locally
for PNG export (the existing figures.to_png helper).

    python -m tests.evaluation.latency --manifest ../A/manifest.json --campaign-id agentguard-20270102-01 --machine-id mounir-cpu-01 --output ../latency.csv --pairs ../latency_pairs.json
    python -m tests.evaluation.comparison_metrics --campaign ../A --level-b ../B ../AG50 ../latency_pairs.json ../AG51

The new AG51 directory contains comparaison.csv, manifest.json and
06_comparaison_configurations.svg/.png. B uses only origin=all. AG-40
provides level A pairs only. B latency remains NE. The median is a
signed difference on successful homologous pairs. Keep the raw data
outside Git. Review before copying final figures or tables into results.

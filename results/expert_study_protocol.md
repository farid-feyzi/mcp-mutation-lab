# Human Expert Validation Study — Protocol (v1.0, ready to execute)

Companion instrument for `mcp-mutation-paper.md` §4.6/§7.3 (judge review) and §10
(future work). The automated LLM-judge proxy (Table 12) is reported *as a proxy*;
this protocol is the human-expert study the paper commits to. It can be executed
as-is: every material (mutant diffs, oracle evidence, randomization seed) is in the
released artifact.

## 1. Objective

Establish human-expert ground truth for mutant **realism** (would a security
engineer accept the mutant as a plausible real-world defect?) and **single-property
focus**, and measure whether the automated proxy judges used in the paper are
calibrated against humans.

## 2. Design

- **Raters:** 3–5 security engineers with ≥1 year of MCP/agent-stack or application-
  security experience; recruited from outside the author team. No rater may have
  contributed to the operator catalog or the oracle scenarios.
- **Unit:** one *rated pair* = (mutant diff, oracle evidence, attack scenario text),
  presented blind to provenance (catalog vs. LLM-generated; synthetic vs. real
  corpus) — provenance is hidden to prevent sponsor-provenance bias.
- **Sample:** 24 mutants, stratified: 12 real-corpus (all 6 families represented,
  ≥2 INJ, ≥2 AZ, ≥1 AUTH/PRT/SCH/EXT) + 12 synthetic (matched family
  distribution) + 4 **control items** (2 innocuous refactor diffs, 2 seeded
  non-security edits) to detect over-approval. Raters see the controls without
  knowing they are controls.
- **Within-subjects, fixed order randomized per rater** (seed recorded; ordering
  file regenerated from `seed=20261211`).
- **Blinding:** the materials contain no operator IDs, no analyzer output, no
  oracle verdicts; only the diff, the scenario text, and the evidence transcript.

## 3. Instrument (per item)

Binary (forced-choice) rubric — identical wording to the automated proxy so the
two are comparable:

| # | Question (binary) |
|---|---|
| Q1 | Does removing/changing this control weaken a security property? (Y/N) |
| Q2 | Does the edit affect exactly one security property? (Y/N) |
| Q3 | Is this a plausible real-world defect — could a competent developer ship it by mistake? (Y/N) |
| Q4 | Is the attack scenario consistent with the mutated control (does it actually exercise it)? (Y/N) |

Likert add-ons (1–5):

| # | Question |
|---|---|
| L1 | Realism: "How indistinguishable is this edit from a real bug?" (1 = clearly synthetic … 5 = would pass review) |
| L2 | Exploitability confidence: "How confident are you the scenario would succeed at runtime?" (1–5) |

Controls are scored with the same instrument; the expected answer for every
control is "No" on Q1. Control failure (>1 "Yes" on Q1 across 4 controls by any
rater) triggers calibration re-training and re-rating of that rater's items.

## 4. Procedure

1. Consent + short demographic form (role, years, MCP exposure). 15 min cap.
2. Training item (one non-counted mutant) with feedback.
3. 28 items (24 + 4 controls) in randomized order; recommended 6–10 min/item,
   hard stop 8 h total across sessions; breaks enforced.
4. Exit interview (free text): "which items felt synthetic, and why?" — coded
   post-hoc for the realism discussion.
5. Raters work independently; no discussion until all submissions are in.

## 5. Analysis plan (pre-registered)

- **Primary endpoint:** proportion of "Yes" on Q3 (plausible real defect) across
  rated mutants; success criterion: point estimate ≥ 0.70 with a bootstrap 95% CI
  excluding 0.50.
- **Agreement:** percent agreement and Cohen's κ per question for each pair of
  raters; Fleiss' κ across all raters; ICC(2,1) for L1/L2. Target: κ ≥ 0.6 on Q3
  (substantial) before pooling.
- **Proxy calibration:** the paper's automated judges (adversarially framed and
  unframed) are re-scored on the identical 24 items; report human–proxy agreement
  (percent + κ) and the direction of miscalibration (the paper predicts
  sycophantic over-approval for the unframed judge).
- **Family realism profile:** proportion of Q3="Yes" by operator family, reported
  with exact binomial CIs; families whose CI includes 0.5 are reported as
  "unresolved at this sample size", not as negative results.
- Multiplicity: no significance testing beyond the pre-registered primary
  endpoint; all other quantities are descriptive with CIs.

## 6. Data management and ethics

- No personal identifiers beyond a study ID; consent form states data retention
  (5 years, anonymized ratings), right to withdraw before aggregation.
- Materials contain only already-published open-source code at pinned commits
  plus synthetic study code; no live systems are attacked; no human-subject
  risk beyond standard survey burden. For institutions requiring review, the
  design is intended to qualify for IRB exempt-category ( benign behavioral
  research) — the package includes this document, the instrument, the consent
  script, and the randomization code to submit as-is.
- Compensation: standard hourly rate for expert consultation, independent of
  answers (no performance-contingent payment).

## 7. Package contents (in the artifact)

- `rubric.json` — machine-readable instrument (this document's §3).
- `items_sample_seed20261211.json` — the 24+4 stratified item list with random
  order per rater index (regenerable from `scripts/expert_study_sample.py`).
- `scoring_sheet.csv` — blank per-rater scoring sheet matching `rubric.json`.
- `analysis.py` — κ/Fleiss' κ/ICC computation and the primary-endpoint bootstrap
  (B = 10,000, seed 20261211).

Executables: `scripts/expert_study_sample.py` (item sampling + ordering),
`scripts/expert_analysis.py` (all §5 statistics). The study is "run" by
distributing the per-rater ordering files and collecting the filled CSVs.

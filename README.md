# mcp-mutation-lab (µMCP)

A mutation-based evaluation framework for **static security analyzers** of
Model Context Protocol (MCP) servers: it injects single-site
security-property violations into MCP servers, proves every violation on an
independent runtime evidence channel through a five-gate Security Oracle, and
then measures — and explains — how far static analyzers detect the violations.

Companion artifact of the paper
*“Measuring and Explaining the Detection Boundary of Static Security Analysis
for Model Context Protocol Servers: A Mutation-Based Study”* (single-file
preprint under `paper/`; LaTeX source included).

## Headline results

| Corpus | Validated mutants | Battery / arm | Detected | Interval |
|---|---|---|---|---|
| Synthetic D1 (5 servers, dev) | 49 primary of 50 | baseline battery (static union) | 10/49 = 20.4% | server-clustered 95% CI [11.5, 30.6] |
| Real D2 (11 servers, 7 projects, held-out) | 52 of 56 instantiations | 7-analyzer baseline | **0/52** | exact 95% CI [0.0, 6.8] |
| Real D2 (same frozen 52) | 52 | 12-rule MCP-aware Semgrep pack v2.1 | 10/52 = 19.2% | exact 95% CI [9.6, 32.5] |
| Real D2 (same frozen 52) | 52 | 13-query CodeQL pack v2.1 (interfile taint + dead-guard) | 5/52 = 9.6% | exact 95% CI [3.2, 21.0] |
| Real D2 (same frozen 52) | 52 | union of the two enhanced arms | **14/52 = 26.9%** | exact 95% CI [15.6, 41.0]; exact McNemar vs 0/52: p = 1.22e-4 |

The detection boundary is **representational**: all 14 enhanced detections carry
one syntactic residue (a boolean literal forced into a guard); residue-free
violations — a neutralized scheme guard, the entire 19-mutant schema family —
cross every measured instrument (14/15 vs 0/37, Fisher p = 8.5e-12). A
controlled A/B/C experiment that varies only the representation of the same
oracle-confirmed violation reproduces the split causally
(`results/m12_raw/`). The claim is scoped to the measured instruments and
configurations, and the enhanced-arms delta is bounded above by authorship
affinity (the instruments were written by the mutant authors).

Complementary studies: LLM-based mutant generation (75%/66.7% valid yield, no
novel weakness class; raw runs in `experiments/results/llm/seed1_raw/`,
`seed2_raw/`) and a schema-pinning defense (precision 79.5–93.1% vs recall
87.1–100% on a 45-event drift corpus; `moduleb/`, `results/moduleb_results.json`).

## Operator catalog (30 operators)

| Family | Operators | Target |
|---|---|---|
| AUTH | AUTH-01 … AUTH-04 | token signature, expiry, scope checks |
| AZ | AZ-01 … AZ-04 | authorization, path containment, allowlists |
| INJ | INJ-01 … INJ-04 | command/exec, SQL, path traversal injection |
| SCH | SCH-01 … SCH-04 | manifest integrity, description poisoning, schema binds |
| PRT | PRT-01 … PRT-04 | transport auth, Host validation, replay, registry consistency |
| EXT | EXT-TOK-01 | token-hygiene / output-masking extension operator |
| SUP | SUP-01 … SUP-04 | manifest-level supply chain (pins, ranges, lifecycle hooks, registry substitution) — decided by gate G5 |
| NET | NET-01 … NET-02 | host allowlists and URL-scheme guards |
| SEC | SEC-01 … SEC-03 | JWT verification, TLS verification, token comparators |

Each mutant is an AST-located, single-hunk edit: it differs from its original
in exactly one guarded construct or manifest field.

## Five-gate validation pipeline

Every scored mutant passes all five gates:

1. **Build** — the mutated server builds/transpiles.
2. **Startup** — the server starts and answers the protocol handshake.
3. **Original-secure** — the *unmodified* server refuses the paired attack.
4. **Mutant-violation** — the mutant exhibits the violation on an independent
   evidence channel (canary files, marker files, argv records, database rows,
   loopback HTTP).
5. **Install-time resolution (G5)** — for manifest-level SUP mutants: clean
   two-sided reinstall against the local registry mirror (verdaccio 7.2.0),
   replicated three times per side (`results/m11_raw/g5_campaign_record.json`).

Statuses: `VALID` / `EQUIVALENT` / `INVALID` / `UNOBSERVABLE` /
`OUT_OF_SCOPE`; every equivalence exclusion is mechanical and re-derivable.
The Security Oracle shares no rules with the analyzers under evaluation, and
all 52 scored D2 mutants were additionally accepted by a blinded
three-reviewer validation (rubric and protocol under `results/`).

## Reproduce

```bash
python3 run_pilot.py full                      # synthetic D1
python3 realcorpus/prepare_real.py             # clone + pin the real corpus
python3 realcorpus/run_real.py                 # D2 oracle pass
python3 realcorpus/analyze_real.py             # D2 baseline analyzer pass
python3 scripts/llm_mutants.py                 # LLM generation study
python3 moduleb/run_moduleb.py                 # schema-pinning evaluation
python3 scripts/semgrep_prepare.py             # whole-tree Semgrep pass
python3 scripts/semgrep_scan.py all|analyze     # scans + strict ladder
python3 scripts/semgrep_capability.py          # capability controls
python3 scripts/semgrep_pack_pins.py           # registry content pins
python3 scripts/paper2_exact_stats.py          # every CI/McNemar in the paper
python3 scripts/m11_reconcile.py               # 76-check reconciliation ledger
python3 scripts/rebuild_m4_taint_diff.py       # taint subtraction record
python3 scripts/rebuild_m1_m3_ablation.py      # residue/LOPO/family ablation
python3 scripts/rebuild_m6_codeql_fp.py        # CodeQL FP adjudication record
python3 scripts/export_survivor_analysis.py    # survivor root causes
```

The reconciliation driver recomputes every headline number from the raw
records and reproduces `scripts/m11_reconciliation.txt` (76 checks, 0
failures) byte-for-byte in this tree.

## Repository layout

```
mcp-mutation-lab/
├── run_pilot.py               # experiment CLI (synthetic corpus)
├── corpus/                    # synthetic servers + real-server inventory
├── operators/                 # operator catalog (JSON specs) + mutation engines
├── mutant_generator/          # mutant generation + registry + LLM prompts
├── execution/                 # protocol clients (stdio/HTTP) + orchestrator
├── analyzers/                 # analyzer adapters (real tools + baselines)
├── evaluators/                # five-gate Security Oracle, metrics, reports
├── realcorpus/                # real-server preparation, run, analysis
├── moduleb/                   # schema-pinning defense + drift corpus
├── tools/                     # pinned node deps
├── scripts/                   # audits, statistics, campaigns, rebuilders
├── experiments/results/       # pilot + full + LLM raw runs (seed1_raw/, seed2_raw/)
├── results/                   # result documents referenced by the paper
│   ├── m10_raw/               # raw re-measurement: 52+base Semgrep JSON & CodeQL
│   │                          #   SARIF, packs v2.1 (content-pinned), controls,
│   │                          #   FP evaluations, ext-cohort scans, taint-diff and
│   │                          #   ablation records
│   ├── m11_raw/               # campaign records: W1-R re-instantiation, registry
│   │                          #   drift samples, taint-sensitivity suite, G5
│   ├── m12_raw/               # A/B/C controlled residue experiment (24 trees,
│   │                          #   raw scans, pre-registered predictions)
│   └── …                      # audits, stats, pins, expert-study kit
├── paper/                     # final manuscript (LaTeX source + compiled PDF)
└── semgrep_scans/             # per-tree raw registry-arm scans
```

## Key result documents (`results/`)

| File | Content |
|---|---|
| `full_results.json`, `pilot_results.json`, `survivor_analysis.json` | synthetic D1 run + survivor root causes |
| `real_results.json`, `real_stats.json`, `real_mutant_audit.json`, `real_raw_findings_audit.json` | D2 run, stats, 56/56 mechanical audits |
| `m10_raw/m10_semgrep_52.json`, `m10_codeql_52.json`, `instantiation_52.json` | frozen-52 raw re-measurement (per-mutant strict ladder) |
| `m10_raw/m10_fp_eval.json`, `m10_raw/m6_codeql_fp.json` | false-positive adjudications on the 11 unmutated trees |
| `m10_raw/m1_m3_ablation.json`, `m10_raw/m4_taint_diff.json` | residue / LOPO / family ablation; per-family taint subtraction |
| `m12_raw/abc_residue_experiment.json` | controlled A/B/C residue experiment |
| `m11_raw/` | W1-R, registry-drift, taint-suite, G5 campaign records (provenance-labeled) |
| `paper2_stats_m11.json`, `m11_reconciliation.txt` (in `scripts/`) | canonical statistics + 76-check ledger |
| `llm_mutants*.json`, `experiments/results/llm/` | LLM generation study, raw runs |
| `moduleb_results.json` | schema-pinning evaluation (45-event drift corpus) |
| `expert_study_protocol.md`, `rubric.json`, `expert_items.json` | blinded validation kit (D2 completed; D3 packaged, unexecuted) |
| `environment_pins.json`, `version_matrix.json`, `semgrep_pack_pins.json` | pinned toolchain, protocol-version matrix, per-rule content pins |
| `cross_language.json`, `version_matrix.json` | matched-pair comparison; operator-vs-revision classification |

## Artifact honesty notes

- **Raw-backed numbers.** The v1.0 enhanced instruments and their raw scans
  were lost in an artifact migration; both packs were rebuilt from their
  written specifications (content-pinned, 18/18 per-rule controls) and every
  enhanced-arms number in the paper is the raw re-measurement
  (`results/m10_raw/`), reproducing the adjudicated primary endpoint with
  zero divergence.
- **Disclosed losses.** The per-repetition G5 install logs, the W1-R/taint-suite
  per-file raw outputs, and the registry-drift per-rule comparison files were
  lost in the same migration; each loss is disclosed in the corresponding
  record under `results/m11_raw/` and in the paper, and no raw output is
  reconstructed or invented.
- **Registry drift.** A pack *name* is not a reproducibility unit: 18 of 1,484
  pinned rules changed content in three days with no pack version change —
  hence the per-rule sha256 pins (`semgrep_pack_pins.json`).
- Analyzers are language-bound and configuration-bound; every claim is scoped
  to the measured instruments and configurations (versions in
  `results/environment_pins.json`), never to static analysis as a technique.

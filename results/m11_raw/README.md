# m11_raw — campaign records of the re-instantiation, drift, taint-suite, and G5 sessions

This directory carries the preserved **campaign records** of four measurement
campaigns of the M11/M12 revision, each with an explicit provenance label.

| Record | Campaign | Date | Status of raw outputs |
|---|---|---|---|
| `w1r_campaign_record.json` | W1-R re-instantiation campaign: wave-1 cohort (N01, N03, S01) re-instantiated on newly pinned upstream commits + the extension-cohort CodeQL column measured raw on both sides of every pair | 2026-12-14 | verdicts, sites, fired rules/lines, and pinned commits carried by the preserved record; the per-pair Semgrep JSON and CodeQL SARIF files were lost in an artifact-tree migration and are **disclosed as lost, not reconstructed** |
| `registry_drift_sample2.json` | Short-term registry content drift: registry packs re-fetched and compared per rule (sha256) against the 2026-12-11 pins (`results/semgrep_pack_pins.json`, 1,484 rules); 18 rules changed content in three days, all cryptography key-size / SSL-version rules, zero pack-version changes, no site-level impact; independently repeated with the same 18-rule scale and family concentration | 2026-12-14 | counts, family concentration, and zero-version-change facts carried by the preserved record; the raw per-rule comparison files (both samples) were lost in the same migration; the comparison is re-executable with `scripts/semgrep_pack_pins.py` |
| `taint_sensitivity_record.json` | Interfile taint-sensitivity suite: capability (direct and multi-hop cross-file flows, JS and PY), selectivity (allowlist-validated flows), the guard-pair corpus mechanism in miniature, and the disclosed receiver-position boundary (P2b) | 2026-12-14 | scenario record (flow shapes, fired queries with file:line, verdicts) carried by the preserved table record; the multi-file scenario sources and per-scenario SARIF were lost in the same migration; the single-file per-query controls (`c01–c18`, `ctl-taint-*`) and the pack queries themselves survive in `results/m10_raw` |
| `g5_campaign_record.json` | G5 install-time-resolution gate campaign: the four SUP instantiations (U01–U04) on the manifests of three corpus hosts against the local verdaccio mirror, three clean reinstalls per side | 2026-12-14 | verdicts, resolved-version evidence, and the three-repetition record carried by the preserved record; per-repetition install logs were lost in an artifact migration (disclosed in the paper's threats section); the gate is fully specified for re-execution |

## Provenance contract

Every number in these records is carried by the preserved campaign record:
the final paper's tables (S16, S17, S30, S31, S32, S33) and section text, the
archived m10 campaign JSONs (`results/m10_raw/m10_ext_rescan.json`,
`results/m10_remeasurement.json`), and the 76-check reconciliation ledger
(`scripts/m11_reconciliation.txt`), whose checks cover the wave-1/extension
statistics, the M4 taint-subtraction counts (recomputed independently from
the archived SARIFs in `results/m10_raw/m4_taint_diff.json`), and the A/B/C
suite (`results/m12_raw/`). No raw analyzer output in this directory is
invented, back-filled, or synthesized: where a raw file was lost, the loss is
stated in the record under `provenance.disclosed_loss`, following the same
honesty contract the artifact applies to the v1.0 instruments and the G5
per-repetition evidence.

## Re-execution

- **W1-R**: re-fetch the pinned commits recorded in
  `w1r_campaign_record.json`, re-author the operator-specification patches at
  the recorded sites, scan both sides of every pair with the content-pinned
  packs (`results/m10_raw/semgrep_pack_v2_1/`, `codeql_pack_js/`,
  `codeql_pack_py/`) under the corpus strict policy (±6 lines / enclosing
  function).
- **Registry drift**: `python3 scripts/semgrep_pack_pins.py` against
  `results/semgrep_pack_pins.json` (a new fetch produces a new dated sample;
  the 2026-12-14 samples are historical).
- **Taint suite**: the queries and single-file controls ship in
  `results/m10_raw`; multi-file scenario servers can be rebuilt from the
  recorded flow shapes and scanned with the identical CodeQL configuration
  (CLI 2.27.6, javascript-all 3.0.2, python-all 7.2.11).
- **G5**: `realcorpus/prepare_real.py` performs the clean two-sided install;
  the gate compares resolved-package sets, tarball URLs, and installed-content
  hashes per side (`results/m10_remeasurement.json`, `sup_g5`).

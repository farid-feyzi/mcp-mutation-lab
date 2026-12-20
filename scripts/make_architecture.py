#!/usr/bin/env python3
"""Architecture diagram for the framework (Playwright + CSS, phased vertical)."""
import os

from playwright.sync_api import sync_playwright

OUT = "/home/z/my-project/mcp-mutation-lab/experiments/results/pilot/charts/06_architecture.png"

HTML = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><style>
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: 'Segoe UI', 'Helvetica Neue', Arial, sans-serif; background: #FFFFFF; }
.wrap { width: 1060px; margin: 0 auto; padding: 28px 24px 20px; }
.title { text-align: center; font-size: 24px; font-weight: 700; color: #111827; }
.subtitle { text-align: center; font-size: 13px; color: #6B7280; margin-top: 6px; margin-bottom: 18px; }
.phase { border-radius: 10px; padding: 12px 16px 14px; margin: 0 0 0 0; }
.p1 { background: #F0F4F8; border-left: 4px solid #64748B; }
.p2 { background: #E8EDF2; border-left: 4px solid #5B7A99; }
.p3 { background: #E4EBF2; border-left: 4px solid #4E6E8E; }
.p4 { background: #DFE8F0; border-left: 4px solid #42648A; }
.p5 { background: #DAE4EE; border-left: 4px solid #375C86; }
.p6 { background: #D5E0EB; border-left: 4px solid #2C5482; }
.phase-head { display: flex; align-items: baseline; gap: 10px; }
.phase-num { font-size: 12px; font-weight: 700; color: #334155; letter-spacing: 0.06em; }
.phase-name { font-size: 16.5px; font-weight: 700; color: #1F2937; }
.phase-tag { font-size: 11px; color: #64748B; margin-left: auto; font-style: italic; }
.items { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 10px; }
.item { background: #FFFFFF; border: 1px solid #C7D2E0; border-radius: 7px; padding: 6px 10px;
        font-size: 12px; color: #374151; }
.item b { color: #1F2937; }
.arrow { text-align: center; font-size: 20px; color: #94A3B8; line-height: 1.1; margin: 6px 0; }
.split { display: flex; gap: 12px; margin-top: 10px; }
.sub { flex: 1; border-radius: 8px; padding: 9px 12px; }
.subA { background: #FFFFFF; border: 1.5px solid #42648A; }
.subB { background: #FAFAFA; border: 1.5px dashed #94A3B8; }
.sub-title { font-size: 12.5px; font-weight: 700; color: #1F2937; margin-bottom: 6px; }
.subB .sub-title { color: #6B7280; font-weight: 600; }
.sub-items { font-size: 11.5px; color: #4B5563; line-height: 1.55; }
.footer { text-align: center; font-size: 11px; color: #9CA3AF; margin-top: 14px; }
</style></head><body><div class="wrap">
  <div class="title">MCP Mutation-Based Security Evaluation Framework</div>
  <div class="subtitle">Pilot implementation - mcp-mutation-lab (Module A: analyzer evaluation; Module B deferred)</div>

  <div class="phase p1">
    <div class="phase-head"><span class="phase-num">1</span><span class="phase-name">Threat &amp; Security Requirement Model</span><span class="phase-tag">inputs</span></div>
    <div class="items">
      <div class="item"><b>OWASP</b> MCP Top 10 + Cheat Sheet</div>
      <div class="item"><b>MCP specification</b> 2025-06-18 lab profile</div>
      <div class="item"><b>9 threat families</b> T-AUTH ... T-SUP</div>
      <div class="item"><b>5 security properties</b> SP-01 ... SP-05</div>
      <div class="item">papers: MCPSecBench, SCAN-MCP, MCP-SecLint</div>
    </div>
  </div>
  <div class="arrow">&#8595;</div>

  <div class="phase p2">
    <div class="phase-head"><span class="phase-num">2</span><span class="phase-name">Mutation Operator Engine</span><span class="phase-tag">AST-located edits</span></div>
    <div class="items">
      <div class="item"><b>20-operator catalog</b> JSON specs</div>
      <div class="item"><b>10 pilot operators</b> AUTH-01/02, AZ-01/02, INJ-01/03/04, SCH-03, PRT-01/02</div>
      <div class="item">Python <b>ast</b> engine</div>
      <div class="item">JavaScript <b>acorn</b> engine</div>
      <div class="item">1 mutation = 1 byte-range edit</div>
    </div>
  </div>
  <div class="arrow">&#8595;</div>

  <div class="phase p3">
    <div class="phase-head"><span class="phase-num">3</span><span class="phase-name">Server Corpus &amp; Mutant Generator</span><span class="phase-tag">controlled synthetic</span></div>
    <div class="items">
      <div class="item"><b>file_server</b> Py stdio</div>
      <div class="item"><b>db_server</b> Py stdio</div>
      <div class="item"><b>api_server</b> Py stdio</div>
      <div class="item"><b>shell_server</b> JS stdio</div>
      <div class="item"><b>api_server</b> JS HTTP (route surface)</div>
      <div class="item">mutant registry: id, base, hash, build status</div>
    </div>
  </div>
  <div class="arrow">&#8595;</div>

  <div class="phase p4">
    <div class="phase-head"><span class="phase-num">4</span><span class="phase-name">Systems Under Evaluation</span><span class="phase-tag">differential: original vs mutant</span></div>
    <div class="split">
      <div class="sub subA">
        <div class="sub-title">4A - Security Analyzers (pilot)</div>
        <div class="sub-items">MCP-SecLint <b>v1.6.1</b> (real, npm) on JS corpus<br>
        SecLintLite (rules) &middot; FlowLite (data-flow) &middot; ContractChecker (schema) on Py corpus</div>
      </div>
      <div class="sub subB">
        <div class="sub-title">4B - Runtime Defenses (deferred)</div>
        <div class="sub-items">schema integrity pinning &middot; client validation &middot; policy enforcement<br>(Module B - second paper)</div>
      </div>
    </div>
  </div>
  <div class="arrow">&#8595;</div>

  <div class="phase p5">
    <div class="phase-head"><span class="phase-num">5</span><span class="phase-name">Evaluation &amp; Measurement Engine</span><span class="phase-tag">oracle + metrics</span></div>
    <div class="items">
      <div class="item"><b>Security Oracle</b> proves impact on original AND mutant</div>
      <div class="item">validity pipeline: VALID / EQUIVALENT / INVALID / UNOBSERVABLE</div>
      <div class="item">mutation score &middot; precision &middot; recall &middot; F1</div>
      <div class="item">FPR on originals &middot; runtime &middot; severity accuracy</div>
    </div>
  </div>
  <div class="arrow">&#8595;</div>

  <div class="phase p6">
    <div class="phase-head"><span class="phase-num">6</span><span class="phase-name">Analysis &amp; Benchmark Repository</span><span class="phase-tag">reproducible</span></div>
    <div class="items">
      <div class="item"><b>SQLite</b> + pilot_results.json + CSV</div>
      <div class="item">surviving-mutant root causes (6 classes)</div>
      <div class="item">24 mutants &middot; 100+ controlled runs</div>
      <div class="item">dashboard + report</div>
    </div>
  </div>
  <div class="footer">mcp-mutation-lab pilot - module A evaluation loop</div>
</div></body></html>"""


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1120, "height": 900}, device_scale_factor=2)
        page.set_content(HTML)
        page.wait_for_timeout(300)
        body = page.locator("body")
        box = body.bounding_box()
        page.set_viewport_size({"width": 1120, "height": int(box["height"]) + 20})
        page.wait_for_timeout(150)
        page.screenshot(path=OUT, full_page=True)
        browser.close()
    print("written:", OUT)


if __name__ == "__main__":
    main()

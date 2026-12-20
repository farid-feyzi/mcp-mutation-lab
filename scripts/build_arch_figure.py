#!/usr/bin/env python3
"""Architecture figure builder: measures real card boxes in the headless
browser, then generates the connector SVG from the measured geometry and
renders the final vector PDF. Overlap-free by construction."""
import json
import re
import subprocess

HERE = "/home/z/my-project/scripts/paper/figures"
HTML = HERE + "/architecture.html"


def browser_eval(expr):
    out = subprocess.run(["agent-browser", "eval", expr], capture_output=True, text=True,
                         timeout=60).stdout.strip()
    # output like: "{...}" possibly with a leading log line
    for line in out.splitlines():
        if line.startswith("{") or line.startswith('"'):
            return json.loads(line.replace('\\"', '"').strip('"') if line.startswith('"')
                             else line)
    raise RuntimeError("browser eval failed: " + out[:300])


def measure():
    cards = browser_eval(
        "JSON.stringify([...document.querySelectorAll('.card')].map(el => {"
        "const r = el.getBoundingClientRect();"
        "return {t: Math.round(r.top), b: Math.round(r.bottom),"
        "l: Math.round(r.left), r: Math.round(r.right)}; }))")
    page = browser_eval(
        "JSON.stringify({w: document.body.scrollWidth, h: document.body.scrollHeight})")
    return cards, page


def build_wires(c, page_h):
    corpus, engine, mutants, analyzers, oracle, metrics, stats, survivors, moduleb = c
    cx = (corpus["l"] + corpus["r"]) // 2
    a_mid = (analyzers["l"] + analyzers["r"]) // 2
    o_mid = (oracle["l"] + oracle["r"]) // 2
    paths = []

    def seg(points, dashed=False):
        d = " ".join("%s %s" % (str(x), str(y)) for x, y in points)
        paths.append('<path d="M %s" fill="none" stroke="%s" stroke-width="2.4"%s%s/>'
                     % (d, "#64748b" if not dashed else "#db2777",
                        ' stroke-dasharray="7 6"' if dashed else "",
                        ' marker-end="url(#arr)"' if True else ""))

    # vertical main flow
    seg([(cx, corpus["b"]), (cx, engine["t"])])
    seg([(cx, engine["b"]), (cx, mutants["t"])])
    # split to analyzers / oracle
    ysplit = (mutants["b"] + analyzers["t"]) // 2
    seg([(cx, mutants["b"]), (cx, ysplit), (a_mid, ysplit), (a_mid, analyzers["t"])])
    seg([(cx, mutants["b"]), (cx, ysplit), (o_mid, ysplit), (o_mid, oracle["t"])])
    # converge into metrics
    yjoin = max(analyzers["b"], oracle["b"]) + 16
    paths.append('<path d="M %s %s L %s %s L %s %s" fill="none" stroke="#64748b" stroke-width="2.4"/>'
                 % (a_mid, analyzers["b"], a_mid, yjoin, cx, yjoin))
    paths.append('<path d="M %s %s L %s %s L %s %s" fill="none" stroke="#64748b" stroke-width="2.4"/>'
                 % (o_mid, oracle["b"], o_mid, yjoin, cx, yjoin))
    paths.append('<line x1="%s" y1="%s" x2="%s" y2="%s" stroke="#64748b" stroke-width="2.4" marker-end="url(#arr)"/>'
                 % (cx, yjoin, cx, metrics["t"]))
    # split into statistics / survivors
    ysplit2 = (metrics["b"] + stats["t"]) // 2
    s_mid = (stats["l"] + stats["r"]) // 2
    v_mid = (survivors["l"] + survivors["r"]) // 2
    seg([(cx, metrics["b"]), (cx, ysplit2), (s_mid, ysplit2), (s_mid, stats["t"])])
    seg([(cx, metrics["b"]), (cx, ysplit2), (v_mid, ysplit2), (v_mid, survivors["t"])])
    # dashed detour: corpus -> module B along left margin
    m_mid = (moduleb["t"] + moduleb["b"]) // 2
    seg([(corpus["l"], (corpus["t"] + corpus["b"]) // 2),
         (44, (corpus["t"] + corpus["b"]) // 2), (44, m_mid), (moduleb["l"] - 6, m_mid)],
        dashed=True)
    return paths, ysplit, yjoin, ysplit2


def main():
    # pass 1: measure with wires removed (deterministic text layout)
    cards, page = measure()
    print("measured cards:", json.dumps(cards))
    print("page:", json.dumps(page))
    paths, ysplit, yjoin, ysplit2 = build_wires(cards, page["h"])

    labels = [
        ('wirelabel', 'left:%dpx; top:%dpx;' % (cx_label(cards), (cards[0]["b"] + cards[1]["t"]) // 2 - 9),
         "apply operators"),
    ]
    html = open(HTML).read()
    svg_head = ('<svg class="wires" viewBox="0 0 %d %d" xmlns="http://www.w3.org/2000/svg">'
                % (page["w"], page["h"]))
    svg = svg_head + '<defs><marker id="arr" markerWidth="9" markerHeight="8" refX="7.5" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#64748b"/></marker></defs>' + "".join(paths) + "</svg>"
    # replace placeholder svg
    html = re.sub(r'<svg class="wires".*?</svg>', svg, html, flags=re.S)
    # fix canvas height to measured page height
    html = re.sub(r'height: \d+px;', 'height: %dpx;' % page["h"], html, count=2)
    html = re.sub(r'size: 1240px \d+px;', 'size: 1240px %dpx;' % page["h"], html)
    # wire labels
    cx = (cards[0]["l"] + cards[0]["r"]) // 2
    label_html = (
        '<span class="wirelabel" style="left:%dpx; top:%dpx;">apply operators</span>'
        % (cx + 10, (cards[0]["b"] + cards[1]["t"]) // 2 - 9) +
        '<span class="wirelabel" style="left:%dpx; top:%dpx;">evaluate on originals + mutants</span>'
        % (cx + 10, ysplit - 9) +
        '<span class="wirelabel" style="left:%dpx; top:%dpx;">detections vs. ground truth</span>'
        % (cx + 10, yjoin - 9) +
        '<span class="wirelabel" style="left:%dpx; top:%dpx;">tool manifests</span>'
        % (52, (cards[0]["t"] + cards[0]["b"]) // 2 + 40))
    html = html.replace("<!--WIRELABELS-->", label_html)
    open(HTML, "w").write(html)
    print("wires injected; page height", page["h"])


def cx_label(cards):
    return (cards[0]["l"] + cards[0]["r"]) // 2 + 10


if __name__ == "__main__":
    main()

"""Write reports/card.json, the portfolio card, from results.json. The thumbnail draws expected loss by driver for
Options A and D, so the card carries no typed number.

    python tools/make_card.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from render import load_context, render_text  # noqa: E402

DESC = ("My cyber incident decision brief for a fictional payment processor, re-checked against the case's evidence "
        "packet: {{results.prose.n_brief_num_ok}} of {{results.prose.n_brief_num}} numbers recompute, the packet fails "
        "{{results.prose.n_packet_bad}} of its own cross-checks, and the contain-and-cut-over call wins in "
        "{{results.monte_carlo.share_d_cheaper:.0%}} of Monte Carlo draws.")


def thumb(res: dict) -> str:
    rows = {r["Driver"]: r for r in res["tables"]["decision"]["rows"] if r["Driver"] != "total"}
    top = max(max(r["Option A, $M"], r["Option D, $M"]) for r in rows.values())
    parts = ['<svg viewBox="0 0 320 160" preserveAspectRatio="none">',
             '<text x="160" y="16" font-family="IBM Plex Mono,monospace" font-size="8.5" fill="rgba(20,30,20,.45)" '
             'text-anchor="middle">EXPECTED LOSS BY DRIVER, A VS D</text>']
    for i, r in enumerate(rows.values()):
        y = 28 + i * 32
        wa, wd = 270 * r["Option A, $M"] / top, 270 * r["Option D, $M"] / top
        parts.append(f'<rect x="30" y="{y}" width="{max(wa, 0.5):.1f}" height="12" rx="3" fill="#f47230"/>')
        parts.append(f'<rect x="30" y="{y + 14}" width="{max(wd, 0.5):.1f}" height="12" rx="3" fill="#257de0"/>')
    parts.append("</svg>")
    return "".join(parts)


if __name__ == "__main__":
    ctx = load_context(ROOT)
    card = {"tag": "Course project",
            "title": "Re-checking a Cyber Incident Decision Brief",
            "desc": render_text(DESC, ctx),
            "stack": ["Python", "Decision analysis", "Monte Carlo", "Incident response", "PKI"],
            "page": "projects/cyber-novapay-incident-decision-brief.html",
            "thumb": thumb(ctx["results"])}
    out = ROOT / "reports" / "card.json"
    out.write_text(json.dumps(card, indent=1, ensure_ascii=False), encoding="utf-8")
    print(out.relative_to(ROOT))

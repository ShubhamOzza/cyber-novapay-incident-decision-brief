"""Check the exhibit quotes, judge every claim, rebuild the expected-loss decision, measure the key file, and write
reports/results.json and the figures.

    PYTHONPATH=src python -m novapay.run_all
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.dates as mdates  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import yaml  # noqa: E402
from scipy.stats import beta as beta_dist  # noqa: E402

from novapay import decision as M  # noqa: E402
from novapay import vizstyle as V  # noqa: E402
from novapay.checks import judge, namespace, parse_time, quote_found  # noqa: E402
from novapay.keysize import pem_sizes  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
ARCHIVE = ROOT / "_archive_old_version"
PDFS = {"packet": "NOVAPAY CYBER INCIDENT ARTIFACTS-1.pdf", "scenario": "CYBERSECURITY INCIDENT Assignment #1-1.pdf"}
INTERVAL_FUNCS = ("seconds(", "minutes(", "hours(", "days(", "months(")
V.apply()


def pdf_text(name: str) -> str | None:
    p = ARCHIVE / name
    if not p.exists():
        return None
    import pymupdf
    with pymupdf.open(p) as doc:
        return "\n".join(page.get_text() for page in doc)


def fmt(v: float) -> str:
    if v is None:
        return "not measured"
    a = abs(v)
    s = f"{v:,.0f}" if a >= 1000 else f"{v:,.2f}" if a >= 1 else f"{v:.4f}"
    return s.rstrip("0").rstrip(".") if "." in s else s


def check_text(c: dict, j: dict) -> str:
    if c["kind"] in ("number", "at_least", "keysize"):
        return f"{fmt(j['value'])} ({c['unit']})"
    if c["kind"] == "source":
        return f"{fmt(j['value'])} ($M), {c['note']}"
    return f"\"{c['quote']}\" ({c['quote_where']})"


def joined(first: str, note: str) -> str:
    first = first.rstrip()
    if note and first[-1] not in '.!?"':
        first += "."
    return f"{first} {note}".strip()


def save(fig, name: str) -> str:
    out = ROOT / "figures" / name
    out.parent.mkdir(exist_ok=True)
    fig.savefig(out)
    plt.close(fig)
    (ROOT / "docs" / "figures").mkdir(parents=True, exist_ok=True)
    shutil.copy(out, ROOT / "docs" / "figures" / name)
    return f"figures/{name}"


TIMELINE = [  # (evidence key, row, short label)
    ("t_mfa_push", 0, "MFA push from Ashburn"), ("t_mfa_approve", 0, "approved"),
    ("t_fc_update", 1, "fc-update starts"), ("t_root", 1, ".svcdiag runs as root"),
    ("t_bash", 1, "root shell, tar of certs/"), ("t_key_read", 1, "key file read"),
    ("t_c2_first_edr", 2, "first C2 connection"), ("t_8443_first", 2, "8443 payloads"),
    ("t_soc_first_outbound", 3, "'unusual outbound'"), ("t_soc_priv_process", 3, "'privileged process'"),
    ("t_soc_cert_dir", 3, "'service account, cert dir'"), ("t_edr_alert", 3, "EDR alert"), ("t_sev1", 3, "SEV-1"),
]
ROWS = ["Identity log (Ex. 2)", "EDR and file audit (Ex. 6, 10)", "Network logs (Ex. 7, 13)", "SOC summary (Ex. 1)"]
PAIRS = [("t_c2_first_edr", "t_soc_first_outbound"), ("t_bash", "t_soc_priv_process"), ("t_key_read", "t_soc_cert_dir")]


def fig_timeline(ev: dict) -> str:
    t = {k: parse_time(ev[k]["value"]) for k, _, _ in TIMELINE}
    fig, ax = plt.subplots(figsize=(10, 4.2))
    for a, b in PAIRS:
        ra = next(r for k, r, _ in TIMELINE if k == a)
        ax.plot([t[a], t[b]], [ra, 3], color=V.NEUTRAL, lw=1, ls="--", zorder=1)
    for k, r, lab in TIMELINE:
        col = V.SERIES[1] if r == 3 else V.SERIES[0]
        ax.scatter(t[k], r, s=60, color=col, edgecolor="white", linewidth=1.5, zorder=3)
    labelled = {"t_mfa_push": (-4, 10), "t_root": (-4, 10), "t_bash": (6, -14), "t_key_read": (-4, 10),
                "t_c2_first_edr": (-60, 10), "t_8443_first": (6, -14), "t_soc_first_outbound": (-40, 10), "t_soc_priv_process": (6, -16),
                "t_soc_cert_dir": (4, 10), "t_edr_alert": (-60, -16), "t_sev1": (4, 10)}
    for k, r, lab in TIMELINE:
        if k in labelled:
            ax.annotate(lab, (t[k], r), xytext=labelled[k], textcoords="offset points", fontsize=8, color=V.INK)
    ax.set_yticks(range(4), ROWS)
    ax.set_ylim(-0.6, 3.7)
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%a %H:%M"))
    ax.xaxis.set_major_locator(mdates.HourLocator(interval=2))
    ax.grid(axis="y", visible=False)
    ax.set_title("The same three events sit at different times in the SOC summary and in the raw logs")
    ax.text(0, -0.2, "Dashed lines join one event in a raw log to the SOC summary's line for it. Times are Central, 18 to 19 October 2026.",
            transform=ax.transAxes, fontsize=8, color=V.INK_2)
    return save(fig, "fig1_timeline.png")


def fig_lines(ln: dict) -> str:
    names = {"forged": "forged instructions", "banks": "two partner banks leave", "outage": "destructive outage",
             "cutover": "cutover and re-keying"}
    keys = list(names)
    y = np.arange(len(keys))
    fig, ax = plt.subplots(figsize=(7.6, 3.4))
    h = 0.36
    a = [ln[k][0] for k in keys]
    d = [ln[k][1] for k in keys]
    ax.barh(y - h / 2 - 0.01, a, height=h, color=V.SERIES[1], label="Option A, keep processing")
    ax.barh(y + h / 2 + 0.01, d, height=h, color=V.SERIES[0], label="Option D, contain and cut over")
    for yi, v in zip(y, a):
        ax.text(v + 0.12, yi - h / 2, f"{v:.2f}", va="center", fontsize=8, color=V.INK)
    for yi, v in zip(y, d):
        ax.text(v + 0.12, yi + h / 2, f"{v:.2f}", va="center", fontsize=8, color=V.INK)
    ax.set_yticks(y, [names[k] for k in keys])
    ax.invert_yaxis()
    ax.set_xlabel("expected loss, $M")
    ax.grid(axis="y", visible=False)
    ax.legend(loc="lower right")
    ax.set_title("Expected loss by driver, inputs from Appendix C without its rounding")
    return save(fig, "fig2_expected_loss.png")


def fig_tornado(rows: list, point: float) -> str:
    rows = rows[:9]
    fig, ax = plt.subplots(figsize=(8, 4.2))
    for i, r in enumerate(rows):
        lo, hi = sorted([r["saving_low"], r["saving_high"]])
        ax.barh(i, hi - lo, left=lo, height=0.6, color=V.SERIES[0])
    ax.axvline(point, color=V.INK_2, lw=1)
    ax.axvline(0, color=V.CRITICAL, lw=1.2, ls="--")
    ax.text(point, len(rows) - 0.35, " point estimate", fontsize=8, color=V.INK_2)
    ax.text(0, len(rows) - 0.35, " A and D cost the same", fontsize=8, color=V.CRITICAL)
    ax.set_yticks(range(len(rows)), [M.LABELS[r["input"]] for r in rows])
    ax.set_ylim(len(rows) - 0.1, -0.6)
    ax.set_xlim(left=min(-1, min(min(r["saving_low"], r["saving_high"]) for r in rows) - 1))
    ax.set_xlabel("saving from Option D, $M (A minus D)")
    ax.grid(axis="y", visible=False)
    ax.set_title("One input at a time, from its 5th to its 95th percentile")
    return save(fig, "fig3_one_way.png")


def fig_mc(s: np.ndarray, share_d: float) -> str:
    fig, ax = plt.subplots(figsize=(7.6, 3.6))
    lo, hi = np.percentile(s, [0.2, 99.5])
    bins = np.linspace(min(lo, -2), hi, 70)
    ax.hist(s[(s >= bins[0]) & (s <= hi)], bins=bins, color=V.SERIES[0], edgecolor="white", linewidth=0.5)
    ax.axvline(0, color=V.CRITICAL, lw=1.2, ls="--")
    ax.text(-0.5, ax.get_ylim()[1] * 0.6, f"A cheaper in {100 * (1 - share_d):.1f}% of draws ", fontsize=8.5, color=V.INK, ha="right")
    ax.text(0, -0.2, "The lowest 0.2% and highest 0.5% of draws are cut from the plot, not from the share.", transform=ax.transAxes,
            fontsize=8, color=V.INK_2)
    ax.set_xlabel("saving from Option D, $M (A minus D)")
    ax.set_ylabel("draws")
    ax.set_title("Monte Carlo over the pre-registered input ranges")
    return save(fig, "fig4_monte_carlo.png")


def table(columns: list, rows: list) -> dict:
    return {"columns": columns, "rows": rows}


def main() -> dict:
    cfg = yaml.safe_load((ROOT / "config.yaml").read_text(encoding="utf-8"))
    tgt = json.loads((ROOT / "paper" / "targets.json").read_text(encoding="utf-8"))
    ev, dec, mc, chk = tgt["evidence"], cfg["decision"], cfg["monte_carlo"], cfg["check"]
    order = cfg["verdicts"]["order"]

    # 1. Every exhibit value is a quote that must appear in the local course PDF.
    texts = {k: pdf_text(v) for k, v in PDFS.items()}
    found = {k: (quote_found(e["quote"], texts[e["source"]]) if texts[e["source"]] else None) for k, e in ev.items()}
    packet_present = all(texts.values())
    ev_rows = [{"Value": k, "Stored": str(e["value"]), "Where": e["where"], "Quote": e["quote"],
                "Found in PDF": "yes" if found[k] else ("not checked" if found[k] is None else "NO")} for k, e in ev.items()]

    # 2. Key size.
    ks = cfg["keysize"]
    sizes = pem_sizes(ks["bits"], ks["public_exponent"], ks["samples"])
    kb8 = float(np.mean(sizes["pkcs8"])) / 1000
    kb1 = float(np.mean(sizes["pkcs1"])) / 1000

    # 3. Claims.
    ns = namespace(ev, dec)
    judged = {c["id"]: judge(c, ns, chk["imprecise_rel"], float(chk["epsilon"]), kb8) for c in tgt["claims"]}
    tables, counts = {}, {}
    for part in cfg["parts"]:
        rows = [{"ID": c["id"], "Where": c["where"], "Claim": c["topic"], "Text says": c["deck_text"],
                 "Check gives": check_text(c, judged[c["id"]]), "Verdict": judged[c["id"]]["verdict"]}
                for c in tgt["claims"] if c["part"] == part]
        tables[part] = table(["ID", "Where", "Claim", "Text says", "Check gives", "Verdict"], rows)
        counts[part] = {v: sum(r["Verdict"] == v for r in rows) for v in order} | {"total": len(rows)}
    tables["summary"] = table(["Part"] + [v.capitalize() for v in order] + ["Claims"],
                              [{"Part": cfg["parts"][p], **{v.capitalize(): counts[p][v] for v in order}, "Claims": counts[p]["total"]}
                               for p in counts])
    tables["corrections"] = table(["ID", "Claim", "Verdict", "What the check shows"],
                                  [{"ID": c["id"], "Claim": c["topic"], "Verdict": judged[c["id"]]["verdict"],
                                    "What the check shows": joined(check_text(c, judged[c["id"]]), c["note"])}
                                   for c in tgt["claims"] if judged[c["id"]]["verdict"] != "matches"])
    tables["evidence"] = table(["Value", "Stored", "Where", "Quote", "Found in PDF"], ev_rows)
    tables["sources"] = table(["Source", "Type", "Link"],
                              [{"Source": s["name"], "Type": s["type"], "Link": s["url"]} for s in tgt["sources"].values()])

    # 4. Decision model.
    x = M.point_inputs(dec, ev["volume_day_musd"]["value"], ev["partner_banks"]["value"])
    ln = M.lines(x)
    a_tot, d_tot = M.totals(x)
    tables["decision"] = table(["Driver", "Option A, $M", "Option D, $M"],
                               [{"Driver": k, "Option A, $M": round(v[0], 3), "Option D, $M": round(v[1], 3)} for k, v in ln.items()]
                               + [{"Driver": "total", "Option A, $M": round(a_tot, 3), "Option D, $M": round(d_tot, 3)}])
    be = {}
    for name in M.PROB + M.LOSS + M.COST:
        v = M.break_even(x, name)
        if name in M.PROB:
            feasible = 0 <= v <= 1
        else:
            feasible = v >= 0
        be[name] = {"point": x[name], "break_even": v, "feasible": bool(feasible)}
    tables["break_even"] = table(["Input", "Point value", "Value where A = D", "Reachable?"],
                                 [{"Input": M.LABELS[k], "Point value": round(b["point"], 4),
                                   "Value where A = D": round(b["break_even"], 4) if np.isfinite(b["break_even"]) else "none",
                                   "Reachable?": "yes" if b["feasible"] else "no"} for k, b in be.items()])
    rng = np.random.default_rng(mc["seed"])
    dr = M.draw(x, dec, mc, mc["draws"], rng)
    s = M.saving(dr)
    a_mc, d_mc = M.totals(dr)
    share_d = float((s > 0).mean())
    ow = M.one_way(x, dr, cfg["sensitivity"]["low_pct"], cfg["sensitivity"]["high_pct"])
    tables["one_way"] = table(["Input", "5th pct", "95th pct", "Saving at 5th, $M", "Saving at 95th, $M"],
                              [{"Input": M.LABELS[r["input"]], "5th pct": round(r["low_value"], 4), "95th pct": round(r["high_value"], 4),
                                "Saving at 5th, $M": round(r["saving_low"], 2), "Saving at 95th, $M": round(r["saving_high"], 2)} for r in ow])
    # The A-side scale at break-even, with and without the brief's rounding.
    a_scale = d_tot / a_tot
    # Bank line alone under A against all of D.
    banks_a_vs_d = ln["banks"][0] > d_tot

    # 5. Pre-registered claims h1-h6.
    brief_num = [c for c in tgt["claims"] if c["part"] == "brief" and c["kind"] in ("number", "at_least", "keysize", "source")]
    n_num_ok = sum(judged[c["id"]]["verdict"] == "matches" for c in brief_num)
    intervals = [c for c in tgt["claims"] if c["part"] == "brief" and any(f in c.get("expr", "") for f in INTERVAL_FUNCS)]
    n_int_ok = sum(judged[c["id"]]["verdict"] == "matches" for c in intervals)
    as_written_a, as_written_d = judged["C16"]["value"], judged["C17"]["value"]
    flips = [r["input"] for r in ow if min(r["saving_low"], r["saving_high"]) <= 0]
    hyp = {
        "h1": {"text": cfg["claims"]["h1"], "holds": n_num_ok / len(brief_num) >= 0.9,
               "evidence": f"{n_num_ok} of {len(brief_num)} numeric claims match ({100 * n_num_ok / len(brief_num):.1f}%)"},
        "h2": {"text": cfg["claims"]["h2"], "holds": n_int_ok == len(intervals),
               "evidence": f"{n_int_ok} of {len(intervals)} intervals match"
                           + "".join(f"; {c['id']} does not" for c in intervals if judged[c["id"]]["verdict"] != "matches")},
        "h3": {"text": cfg["claims"]["h3"], "holds": as_written_d < as_written_a and d_tot < a_tot,
               "evidence": f"as written {as_written_a:.3f} vs {as_written_d:.3f}; unrounded {a_tot:.3f} vs {d_tot:.3f}"},
        "h4": {"text": cfg["claims"]["h4"], "holds": share_d >= 0.9, "evidence": f"D cheaper in {100 * share_d:.1f}% of draws"},
        "h5": {"text": cfg["claims"]["h5"], "holds": not flips,
               "evidence": "no input flips the decision" if not flips else "flips: " + ", ".join(flips)},
        "h6": {"text": cfg["claims"]["h6"], "holds": ks["low_kb"] <= kb8 <= ks["high_kb"] and ks["low_kb"] <= kb1 <= ks["high_kb"],
               "evidence": f"PKCS#8 {kb8:.3f} kB, PKCS#1 {kb1:.3f} kB"},
    }
    tables["claims"] = table(["Claim", "What I registered", "Result", "Holds?"],
                             [{"Claim": k, "What I registered": h["text"], "Result": h["evidence"], "Holds?": "yes" if h["holds"] else "no"}
                              for k, h in hyp.items()])

    # 6. Figures.
    figs = {"timeline": fig_timeline(ev), "lines": fig_lines(ln), "one_way": fig_tornado(ow, a_tot - d_tot),
            "monte_carlo": fig_mc(s, share_d)}

    pct = lambda arr, q: float(np.percentile(arr, q))  # noqa: E731
    all_counts = {v: sum(counts[p][v] for p in counts) for v in order} | {"total": sum(counts[p]["total"] for p in counts)}
    res = {
        "verdicts": {k: v["verdict"] for k, v in judged.items()},
        "claims": {k: {kk: vv for kk, vv in v.items() if kk != "id"} for k, v in judged.items()},
        "counts": counts | {"all": all_counts},
        "evidence": {"n": len(ev), "found": sum(bool(v) for v in found.values()), "packet_present": packet_present},
        "keysize": {"pkcs8_kb": kb8, "pkcs1_kb": kb1, "pkcs8_kib": kb8 * 1000 / 1024, "samples": ks["samples"],
                    "pkcs8_min": min(sizes["pkcs8"]), "pkcs8_max": max(sizes["pkcs8"]),
                    "session_mb": ev["flow_c2_gb"]["value"] * 1000 / ev["flow_c2_sessions"]["value"]},
        "decision": {"a": a_tot, "d": d_tot, "saving": a_tot - d_tot, "a_as_written": as_written_a, "d_as_written": as_written_d,
                     "saving_as_written": as_written_a - as_written_d, "a_scale": a_scale,
                     "a_scale_as_written": as_written_d / as_written_a,
                     "banks_loss": x["banks_loss"], "forged_loss": x["forged_loss"], "banks_line_a": ln["banks"][0],
                     "banks_a_beats_all_d": bool(banks_a_vs_d), "share_banks_in_gap": (ln["banks"][0] - ln["banks"][1]) / (a_tot - d_tot)},
        "break_even": be,
        "monte_carlo": {"draws": mc["draws"], "share_d_cheaper": share_d, "share_a_cheaper": 1 - share_d,
                        "saving_mean": float(s.mean()), "saving_p5": pct(s, 5), "saving_p50": pct(s, 50), "saving_p95": pct(s, 95),
                        "a_mean": float(a_mc.mean()), "d_mean": float(d_mc.mean())},
        "one_way": ow,
        "hypotheses": {k: {"holds": h["holds"], "evidence": h["evidence"]} for k, h in hyp.items()},
        "figures": figs,
        "tables": tables,
    }
    res["prose"] = {
        "n_claims": all_counts["total"], "n_ok": all_counts["matches"],
        "n_brief": counts["brief"]["total"], "n_brief_ok": counts["brief"]["matches"],
        "n_brief_num": len(brief_num), "n_brief_num_ok": n_num_ok,
        "n_packet": counts["packet"]["total"], "n_packet_ok": counts["packet"]["matches"],
        "n_packet_bad": counts["packet"]["total"] - counts["packet"]["matches"],
        "n_hold": sum(h["holds"] for h in hyp.values()), "n_hyp": len(hyp),
        "p04_hours": judged["P04"]["value"], "p05_days": judged["P05"]["value"], "p08_min": judged["P08"]["value"],
        "p09_min": judged["P09"]["value"], "p11_min": judged["P11"]["value"], "c05": judged["C05"]["value"],
        "c22": judged["C22"]["value"], "b18": judged["B18"]["value"], "b11_bridge_h": (parse_time(ev["t_bridge"]["value"]) - parse_time(ev["t_root"]["value"])).total_seconds() / 3600,
        "key_share_of_session": 100 * kb8 * 1e3 / (ev["flow_c2_gb"]["value"] * 1e9 / ev["flow_c2_sessions"]["value"]),
        "flips": ", ".join(M.LABELS[f] for f in flips) if flips else "",
        "be_banks_a": be["p_banks_leave_a"]["break_even"], "be_used_a": be["p_used_a"]["break_even"],
        "be_key_left": be["p_key_left"]["break_even"], "be_cutover": be["cutover"]["break_even"],
        "be_banks_loss": be["banks_loss"]["break_even"],
        "n_infeasible": sum(not b["feasible"] for b in be.values()), "n_be": len(be),
        "one_in": float(np.floor(1 / (1 - share_d))) if share_d < 1 else float("inf"),
        "ow_banks_a_low": min(r["saving_low"], r["saving_high"]) if (r := next(o for o in ow if o["input"] == "p_banks_leave_a")) else None,
        "b18_gap": judged["B18"]["value"] - judged["B18"]["deck_value"], "c05_gap": judged["C05"]["value"] - judged["C05"]["deck_value"],
        "c22_gap": judged["C22"]["value"] - judged["C22"]["deck_value"], "p05_gap": judged["P05"]["value"] - judged["P05"]["deck_value"],
        "b01": judged["B01"]["value"], "b02": judged["B02"]["value"], "b04": judged["B04"]["value"], "b13_min": judged["B13"]["value"],
        "beta_lo": float(beta_dist(dec["p_banks_leave_a"] * mc["beta_concentration"], (1 - dec["p_banks_leave_a"]) * mc["beta_concentration"]).ppf(0.05)),
        "beta_hi": float(beta_dist(dec["p_banks_leave_a"] * mc["beta_concentration"], (1 - dec["p_banks_leave_a"]) * mc["beta_concentration"]).ppf(0.95)),
    }
    (ROOT / "reports").mkdir(exist_ok=True)
    (ROOT / "reports" / "results.json").write_text(json.dumps(res, indent=1, ensure_ascii=False, default=float), encoding="utf-8")
    return res


if __name__ == "__main__":
    r = main()
    print(json.dumps(r["counts"]["all"]), r["evidence"])
    print({k: v for k, v in r["verdicts"].items() if v != "matches"})
    print(json.dumps(r["hypotheses"], indent=1))
    print(json.dumps(r["decision"], indent=1), json.dumps(r["monte_carlo"], indent=1))
    print(r["tables"]["break_even"]["rows"])
    print(r["keysize"], r["prose"])

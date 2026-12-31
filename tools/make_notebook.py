"""Write notebooks/NovaPay_Incident_Decision_Brief.ipynb (executed afterwards with nbconvert).

The notebook recomputes each check from the exhibit values in paper/targets.json and compares it with
reports/results.json. Prose numbers are {{tokens}} rendered by tools/render.py.

    python tools/make_notebook.py           write the notebook
    python tools/make_notebook.py --check   exit 1 if the notebook's text is out of date (used by the tests)
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import nbformat as nbf

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from render import load_context, render_text  # noqa: E402

OUT = ROOT / "notebooks" / "NovaPay_Incident_Decision_Brief.ipynb"

CELLS = [
("md", """# Did my NovaPay incident brief get its numbers right, and does its call survive when the guesses move?

The cybersecurity course at UT Dallas (Fall 2026) gave us a fictional payment processor, NovaPay, on one very bad
Monday. A signed vendor update ran attacker code as root on the main payment server, an engineer approved an MFA
push without having tried to log in, a critical CVE had sat unpatched for days, gigabytes had left the network and the private key
NovaPay uses with {{targets.evidence.partner_banks.value}} partner banks had been read. The analyst gets 30 minutes to
brief the CEO, who has to choose between keeping payments running and stopping them at about
${{targets.evidence.volume_hour_musd.value}}M of volume an hour. I submitted a {{targets.brief.pages}}-page decision
brief that recommended Option {{targets.brief.chosen}}: contain the attacker, cut over to a clean server in a bounded
window, and rotate the partner-bank key. This notebook re-checks that brief after grading.

Short version. {{results.prose.n_brief_num_ok}} of the {{results.prose.n_brief_num}} numbers and intervals in my brief
recompute from the exhibits. The four that do not are small, and none of them changes the decision. The case packet
itself is less tidy: {{results.prose.n_packet_bad}} of its {{results.prose.n_packet}} cross-checks fail, mostly because
the SOC summary and the raw logs disagree about when things happened. The expected-loss comparison behind my
recommendation holds up when its inputs move: Option D is cheaper in
{{results.monte_carlo.share_d_cheaper:.1%}} of {{results.monte_carlo.draws:,}} random draws, and no single input flips
it inside its plausible range.

Main results.

* Rebuilt without my rounding, the expected loss is ${{results.decision.a:.2f}}M for Option A and
  ${{results.decision.d:.2f}}M for Option D; the brief said ${{results.decision.a_as_written:.2f}}M and
  ${{results.decision.d_as_written:.3f}}M.
* The partner-bank line carries {{results.decision.share_banks_in_gap:.0%}} of the gap between the two options. Option A
  wins only if the chance of losing two banks under A falls below {{results.prose.be_banks_a:.1%}}.
* The scenario's "36 hours" of beaconing fits in {{results.prose.p04_hours:.1f}} hours of logs, and the SOC summary
  runs {{results.prose.p08_min:.0f}} and {{results.prose.p09_min:.0f}} minutes behind the endpoint log for two events.
* A PEM-encoded RSA-3072 private key is {{results.keysize.pkcs8_kb:.2f}} kB, about
  {{results.prose.key_share_of_session:.4f}}% of an average session to the attacker's server.
* {{results.prose.n_hold}} of the {{results.prose.n_hyp}} claims I registered before running anything hold."""),

("md", """## Where I left off

The assignment had six graded parts: an attack chain with at least five stages, a CIA impact ranking, five ranked
control failures, a yes or no on revoking the partner-bank key, an executive decision among four options with the
exposure for 1, 4, 8 and 24 hours of downtime, and a "twist" at 10:11 a.m. when the vendor confirms its build system
was compromised. The evidence came as a 21-page packet of 16 exhibits.

My brief argued for a supply-chain chain (Hypothesis B) on the strength of the EDR process tree, voted to rotate the key
in a staged way, and picked a fifth option over the four on offer. To put the cyber risk in the same units as the
downtime, Appendix C priced three loss drivers (forged instructions with the stolen key, partner banks leaving,
a destructive outage) under Option A and Option D, with probabilities I set by judgment.

| | Submission | This re-check |
|---|---|---|
| Numbers in the brief | Computed by hand | Each recomputed in code from the exhibit values, with a verdict |
| Exhibit values | Read off the PDF | Stored with a quote, and each quote searched for in the PDF |
| Case packet | Taken as given | Its scenario text tested against its own exhibits |
| Expected loss | One table at point values | Rebuilt without rounding, then break-evens, one-way sensitivity and a Monte Carlo |
| Key size claim | Stated as about 2.5 KB | Measured on generated RSA-3072 keys |

This is a decision analysis, not a model trained on data, so most of the machine learning life cycle does not apply.
The parts that do are the data parts: where each value comes from (section 1), whether it agrees with other values
(section 2), and how much the answer depends on the inputs I chose (sections 5 to 8).

| Choice | Value | Why |
|---|---|---|
| Rounding rule | within half a unit of the last digit written | "17.7" claims one decimal, so anything from 17.65 to 17.75 is right |
| Imprecise band | gap up to {{config.check.imprecise_rel:.0%}} of the value | separates a rounding slip from a wrong number |
| Dates on log times | Sunday 18 and Monday 19 October 2026 | EDR and audit logs give only clock times; Ex. 1 and Ex. 2 fix the days |
| Probability ranges | Beta, mean at my point value, concentration {{config.monte_carlo.beta_concentration}} | wide enough that a {{config.decision.p_banks_leave_a:.0%}} guess spans {{results.prose.beta_lo:.0%}} to {{results.prose.beta_hi:.0%}} (5th to 95th percentile) |
| Loss ranges | triangular, {{config.monte_carlo.loss_low_mult}}x to {{config.monte_carlo.loss_high_mult}}x the point value | losses are more likely to be underestimated than overestimated |
| Sensitivity range | {{config.sensitivity.low_pct}}th to {{config.sensitivity.high_pct}}th percentile | the same ranges as the Monte Carlo, one input at a time |
| Kilobyte | 1,000 bytes | the brief wrote "KB" without saying; I report the 1,024-byte figure too |

All of these were fixed in config.yaml before any check ran."""),

("md", """## 0. Setup

The code is in `src/novapay/`. `checks.py` holds the verdict rules, `decision.py` the expected-loss model and
`keysize.py` the key measurement; `python -m novapay.run_all` runs everything and writes `reports/results.json` and the
figures. This cell loads the settings, the exhibit values and the stored results, and defines helpers for a stored
table, a stored figure, and a check that a number computed here equals the stored one."""),

("code", """import json, sys
from pathlib import Path

import numpy as np
import pandas as pd
import yaml
from IPython.display import Image, display

ROOT = Path.cwd().parent if Path.cwd().name == "notebooks" else Path.cwd()
sys.path.insert(0, str(ROOT / "src"))
from novapay import decision as M
from novapay.checks import evaluate, judge, namespace
from novapay.keysize import pem_sizes

cfg = yaml.safe_load((ROOT / "config.yaml").read_text(encoding="utf-8"))
tgt = json.loads((ROOT / "paper" / "targets.json").read_text(encoding="utf-8"))
res = json.loads((ROOT / "reports" / "results.json").read_text(encoding="utf-8"))
ev, claims = tgt["evidence"], {c["id"]: c for c in tgt["claims"]}
ns = namespace(ev, cfg["decision"])
pd.set_option("display.width", 170)
pd.set_option("display.max_colwidth", 90)

def tab(name):
    t = res["tables"][name]
    return pd.DataFrame(t["rows"], columns=t["columns"])

def fig(key):
    display(Image(str(ROOT / res["figures"][key])))

def same(a, b, tol=1e-9):
    assert np.isclose(a, b, rtol=tol, atol=tol), (a, b)

print(len(ev), "exhibit values,", len(claims), "claims")"""),

("md", """## 1. The exhibit values

Every number and timestamp the checks use is stored in `paper/targets.json` with the exhibit it comes from and a short
quote. The packet itself is course material and stays out of the repository, so the quote is the link back to it: when
the PDF is on disk, `run_all` searches for every quote in its text. A value with no matching quote would mean I typed it
wrong. The table below is the stored result of that search."""),

("code", """t = tab("evidence")
print(res["evidence"])
t[["Value", "Stored", "Where", "Found in PDF"]]"""),

("md", """All {{results.evidence.found}} of {{results.evidence.n}} quotes were found in the course PDFs, so the values below
are the packet's own. Two caveats. The EDR and file-audit logs give clock times only, and I attach the date from the
SOC timeline. And SOC times are to the minute, while the EDR log is to the second, so a gap of under a minute between
the two means nothing."""),

("md", """## 2. Does the case packet agree with itself?

The scenario text states several numbers the exhibits let me test: the hourly volume, the 36 hours of beaconing, the
4.2 GB, the 11-day-old patch and the 14 months left on the certificate. The SOC summary (Ex. 1) also restates events
that the raw logs record to the second. I recompute three of the interval checks here, from the stored values, and
compare them with the results file."""),

("code", """for cid in ["P04", "P08", "P09"]:
    v = evaluate(claims[cid]["expr"], ns)
    same(v, res["claims"][cid]["value"])
    print(cid, claims[cid]["topic"], "->", round(v, 2), claims[cid]["unit"])
tab("packet")[["ID", "Claim", "Check gives", "Verdict"]]"""),

("md", """{{results.prose.n_packet_ok}} of the {{results.prose.n_packet}} packet checks pass. The failures fall into three
groups.

The scenario overstates the beaconing. Event 4 says the server talked to the outside IP "during the previous 36
hours", but the first connection in the EDR log is at 21:11 on Sunday, {{results.prose.p04_hours:.1f}} hours before the
9:03 a.m. alert, and Ex. 7 says there was no earlier contact in 90 days. The patch age is off by a day: the patch came
out on {{targets.evidence.d_patch_released.value}}, which is {{results.prose.p05_days:.0f}} days before the Monday briefing, not 11. The 8-hour exposure
multiplies the rounded $17.7M rate instead of taking a third of a day.

The SOC summary disagrees with the raw logs. It puts the first unusual outbound connection
{{results.prose.p08_min:.0f}} minutes after the EDR log does, and the privileged process {{results.prose.p09_min:.0f}}
minutes after it. The two gaps differ, so one wrong clock cannot explain both. It also says a service account touched
the certificate directory at 5:02, when the file audit shows the implant reading the key as root.

Event 5 says nobody can tell whether the key was accessed, while Ex. 10 shows the read. My brief caught most of these
(it flagged the clock gaps and the 36 hours) but repeated "11 days" and the 8-hour figure without checking."""),

("code", """fig("timeline")"""),

("md", """The dashed lines join one event in a raw log to the SOC summary's line for the same event. The first two slope
by different amounts, which is the "not one clock offset" point. The third is vertical: the SOC got the time of the key
read right and the actor wrong."""),

("md", """## 3. Do my brief's numbers hold?

There are {{results.prose.n_brief}} claims from the brief: times between events, byte counts, the exposure table, the
fee-loss column, one outside figure (IBM's average breach cost for financial firms) and every line of the Appendix C
table. Appendix C rows are checked against the inputs the table itself states, so a rounding choice upstream does not
count against the arithmetic below it; the upstream choice is checked on its own line (C05). I re-judge every brief
claim here and compare the verdicts with the stored ones."""),

("code", """kb = res["keysize"]["pkcs8_kb"]
rel, eps = cfg["check"]["imprecise_rel"], float(cfg["check"]["epsilon"])
mine = {cid: judge(c, ns, rel, eps, kb)["verdict"] for cid, c in claims.items() if c["part"] == "brief"}
assert all(mine[k] == res["verdicts"][k] for k in mine)
print(pd.Series(mine).value_counts().to_dict())
t = tab("corrections")
t[~t["ID"].str.startswith("P")]"""),

("md", """{{results.prose.n_brief_num_ok}} of {{results.prose.n_brief_num}} match. The four that do not:

* B03, the patch age, is the scenario's "11 days" copied without checking; counting to the Monday briefing gives
  {{results.prose.p05_days:.0f}}.
* B18, the 8-hour exposure of $141.6M, copies Ex. 16; a third of $425M is ${{results.prose.b18:.2f}}M.
* C05 rounds two banks' fees to $45M when the inputs give ${{results.prose.c05:.2f}}M, and the table then uses $45M.
* C22 says Option A would win at "roughly a 6% chance of losing two banks". The arithmetic gives
  {{results.prose.c22:.1f}}%, which rounds to 7%.

None of the four touches the direction of the decision. The interval checks that matter for the attack chain all hold:
the implant started {{results.prose.b01:.0f}} seconds after the updater, the C2 domain was {{results.prose.b02:.0f}} days
old, the 8443 traffic came {{results.prose.b13_min:.1f}} minutes after root, and the MFA push was approved in
{{results.prose.b04:.0f}} seconds."""),

("md", """## 4. How big is the stolen key file?

Part IV of the brief argued that transfer volume says nothing about whether the key left, because the key file is
tiny. The exhibit gives the key as RSA with {{targets.evidence.key_bits.value}} bits. I generate keys of that size
and measure the unencrypted PEM file in the two usual layouts (PKCS#8 and the older PKCS#1). Three keys are enough
here; `run_all` used {{results.keysize.samples}}."""),

("code", """sz = pem_sizes(cfg["keysize"]["bits"], cfg["keysize"]["public_exponent"], 3)
print({k: sorted(set(v)) for k, v in sz.items()})
same(np.mean(sz["pkcs8"]) / 1000, res["keysize"]["pkcs8_kb"], tol=0.01)
print("average session to 91.214.67.44:", round(res["keysize"]["session_mb"], 1), "MB")"""),

("md", """The PKCS#8 file is {{results.keysize.pkcs8_kb:.3f}} kB ({{results.keysize.pkcs8_kib:.2f}} KiB) and the PKCS#1
file {{results.keysize.pkcs1_kb:.3f}} kB, so "about 2.5 KB" holds at one decimal place in kilobytes; in kibibytes
it would be {{results.keysize.pkcs8_kib:.1f}}. The 48 sessions to the attacker's server averaged {{results.keysize.session_mb:.1f}} MB each;
the key is about {{results.prose.key_share_of_session:.4f}}% of one session. Byte counts cannot settle whether it left."""),

("md", """## 5. The expected-loss table, rebuilt

Appendix C priced three drivers under each option. For Option A: the chance the key left
({{config.decision.p_key_left:.0%}}) times the chance a stolen key is used within the certificate's life
({{config.decision.p_used_a:.0%}}) times the loss from forged instructions (half of one bank's daily volume); the
chance two banks leave ({{config.decision.p_banks_leave_a:.0%}}) times a year of their fees; and the chance of a
destructive outage ({{config.decision.p_destructive_a:.0%}}) times ${{config.decision.destructive_loss_musd:.0f}}M. Option D has smaller chances and adds the cost
of the cutover and re-keying. Here I derive the loss sizes from the exhibits without the brief's rounding and
recompute both totals.

The structure follows the incident response sequence in Edwards and Weaver (2024, ch. {{targets.refs.ir_chapter}},
p. {{targets.refs.ir_page}}): Option D is containment, eradication and recovery done in that order, and its cost
line is the price of doing them now instead of after a loss."""),

("code", """x = M.point_inputs(cfg["decision"], ev["volume_day_musd"]["value"], ev["partner_banks"]["value"])
a, d = M.totals(x)
same(a, res["decision"]["a"]); same(d, res["decision"]["d"])
print("forged loss", round(x["forged_loss"], 3), " two banks' fees", round(x["banks_loss"], 3))
tab("decision")"""),

("code", """fig("lines")"""),

("md", """Without rounding, Option A costs ${{results.decision.a:.2f}}M and Option D ${{results.decision.d:.2f}}M, a gap
of ${{results.decision.saving:.2f}}M against the brief's ${{results.decision.saving_as_written:.3f}}M. The partner-bank
line is {{results.decision.share_banks_in_gap:.0%}} of that gap, and under Option A it is larger on its own
(${{results.decision.banks_line_a:.2f}}M) than all of Option D, which is what the brief said in words. That also means
the decision rests mostly on one judgment: how likely two banks are to leave if NovaPay waits."""),

("md", """## 6. Break-evens: how far must one input move?

The saving from Option D is linear in each input, so for each one I can solve for the value at which the two options
cost the same, holding the others at their point values. A break-even outside the input's possible range (below zero,
or above one for a probability) means that input alone cannot flip the decision."""),

("code", """for name in ["p_banks_leave_a", "p_banks_leave_d", "cutover"]:
    same(M.break_even(x, name), res["break_even"][name]["break_even"])
tab("break_even")"""),

("md", """{{results.prose.n_infeasible}} of the {{results.prose.n_be}} inputs cannot flip the decision on their own. Of the
rest, Option A wins only if the chance of losing two banks under A falls below {{results.prose.be_banks_a:.1%}}, if the
same chance under D rises from {{config.decision.p_banks_leave_d:.0%}} to
{{results.break_even.p_banks_leave_d.break_even:.0%}} (higher than A's own {{config.decision.p_banks_leave_a:.0%}}), or if the cutover costs
${{results.prose.be_cutover:.2f}}M instead of ${{results.break_even.cutover.point:.2f}}M. The first is the weak
point: if I thought the banks would shrug off a delayed rotation, Option A would come out ahead. Edwards and Weaver call
this the organization's risk appetite and tolerance (2024, p. {{targets.refs.risk_appetite_page}}); the brief never
asked the CEO to state one, and this number is the question it should have asked."""),

("md", """## 7. One input at a time

Break-evens show how far an input must move; the one-way sensitivity shows how far it plausibly moves. Each input goes
to the 5th and the 95th percentile of the range registered in config.yaml while the others stay at their point
values."""),

("code", """fig("one_way")
tab("one_way").head(6)"""),

("md", """The bank inputs dominate, as the break-evens suggested. At its 5th percentile the chance of losing two banks
under A still leaves Option D ${{results.prose.ow_banks_a_low:.2f}}M cheaper, and no input reaches zero inside its
range."""),

("md", """## 8. Everything at once

The Monte Carlo draws every input from its registered range at the same time, {{results.monte_carlo.draws:,}} times
with seed {{config.monte_carlo.seed}}. The chance the key left is shared by both options in each draw, since it is the
same key. I rerun it here and compare the share with the stored one."""),

("code", """rng = np.random.default_rng(cfg["monte_carlo"]["seed"])
dr = M.draw(x, cfg["decision"], cfg["monte_carlo"], cfg["monte_carlo"]["draws"], rng)
s = M.saving(dr)
same((s > 0).mean(), res["monte_carlo"]["share_d_cheaper"])
print("D cheaper in", f"{(s > 0).mean():.1%}", "of draws; saving percentiles 5/50/95:", np.percentile(s, [5, 50, 95]).round(2))
fig("monte_carlo")"""),

("md", """Option D is cheaper in {{results.monte_carlo.share_d_cheaper:.1%}} of draws. The median saving is
${{results.monte_carlo.saving_p50:.2f}}M and the 5th percentile is still positive at
${{results.monte_carlo.saving_p5:.2f}}M. The draws where Option A wins are the ones where the bank chances come out low
under A and high under D together. The ranges are my own, so this measures how hard the decision leans on my guesses,
not whether the guesses are right."""),

("md", """## 9. The claims I registered

These six were committed in config.yaml before any check ran."""),

("code", """tab("claims")"""),

("md", """{{results.prose.n_hold}} of {{results.prose.n_hyp}} hold. h2 fails on one interval, the patch age, which I copied
from the scenario."""),

("md", """## 10. Re-evaluation

What holds up. The attack-chain timings, the byte arithmetic, the exposure and fee tables, the IBM figure and every
row of the Appendix C table recompute. The recommendation survives the stress tests I set for it in advance: fewer than one
draw in {{results.prose.one_in:.0f}} favours Option A, and no single input flips it inside its range.

What does not. Four numbers are loose: {{results.prose.p05_gap:.0f}} day on the patch age,
${{results.prose.b18_gap:.2f}}M on the 8-hour exposure, ${{results.prose.c05_gap:.2f}}M on the bank fees and
{{results.prose.c22_gap:.1f}} percentage points on the break-even chance of losing banks. Two of these I copied from the case without checking,
while I did check others against the exhibits (the 4.2 GB, the 36 hours).

Why, in order. First, I trusted the scenario text for figures that looked like givens; the exhibits are the evidence,
and the scenario is a summary of them. Second, I rounded the bank figure before using it, so the error carried into the
totals ({{results.decision.a_as_written:.2f}} instead of {{results.decision.a:.2f}}). Third, the break-even sentence
in Appendix C scaled the totals in my head and rounded down.

What I got wrong in the argument. The brief called the bounded window "an easy decision". The numbers support the
direction but show it hangs on one judgment, the chance that partner banks leave if NovaPay waits. A better brief
would have named that input and asked the CEO to state how much partner risk NovaPay accepts, instead of presenting the
total as settled.

Against my proposal. Everything planned was done. After pre-registration I added the timeline figure and the in-notebook
key generation; no claim depends on either.

Limits. The probabilities are judgments made on the morning of the case, and the ranges around them are mine too. The
model has no time dimension: the bank loss counts one year of fees and the fraud loss a single event. Options B and C
are not priced."""),

("md", """## 11. Wrap up

My brief's numbers mostly hold: {{results.prose.n_brief_num_ok}} of {{results.prose.n_brief_num}} recompute from the
exhibits, and the four that do not are rounding or copying slips that leave the decision where it was. The
recommendation to contain and cut over survives when its inputs move: Option D is cheaper in
{{results.monte_carlo.share_d_cheaper:.1%}} of draws. The re-check also shows what the brief left unsaid: the case for
acting now rests on the partner banks, and Option A wins only if losing two of them is close to
impossible."""),
]


CURRENCY = re.compile(r"(?<![\\$])\$(?=\d[\d,]*(?:\.\d+)?(?![\d\\^_{}]))")


def escape_dollars(md: str) -> str:
    """Write "$5" as "\\$5" so Jupyter and GitHub do not read two amounts as one formula.

    Code and any paragraph with real math (a backslash, ^, _ or braces between dollar signs)
    are left as they are.
    """
    chunks = re.split(r"(```.*?```)", md, flags=re.S)
    for i, chunk in enumerate(chunks):
        if chunk.startswith("```"):
            continue
        paras = re.split(r"(\n\s*\n)", chunk)
        for j, para in enumerate(paras):
            if re.search(r"\$[^$\n]*[\\^_{}][^$\n]*\$", re.sub(r"`[^`\n]*`", "", para)):
                continue
            bits = re.split(r"(`[^`\n]*`)", para)
            paras[j] = "".join(b if b.startswith("`") else CURRENCY.sub(r"\\$", b) for b in bits)
        chunks[i] = "".join(paras)
    return "".join(chunks)


def build(ctx: dict) -> nbf.NotebookNode:
    cells = []
    for kind, text in CELLS:
        if kind == "md":
            cells.append(nbf.v4.new_markdown_cell(escape_dollars(render_text(text, ctx))))
        else:
            cells.append(nbf.v4.new_code_cell(text))
    nb = nbf.v4.new_notebook(cells=cells)
    nb.metadata["kernelspec"] = {"name": "python3", "display_name": "Python 3", "language": "python"}
    return nb


def markdown_of(nb) -> list[str]:
    return [c["source"] for c in nb["cells"] if c["cell_type"] == "markdown"]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    nb = build(load_context(ROOT))
    if args.check:
        current = nbf.read(OUT, as_version=4) if OUT.exists() else None
        if current is None or markdown_of(current) != markdown_of(nb):
            print("out of date:", OUT.relative_to(ROOT))
            sys.exit(1)
        print("up to date")
    else:
        OUT.parent.mkdir(exist_ok=True)
        nbf.write(nb, OUT)
        print(OUT.relative_to(ROOT))

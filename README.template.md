# Did my NovaPay incident brief get its numbers right, and does its call survive when the guesses move?

NovaPay is a fictional payment processor from the cybersecurity course at UT Dallas (Fall 2026). On one Monday morning
a signed vendor update has run attacker code as root on its main payment server, an engineer has approved an MFA push
without trying to log in, a critical CVE is unpatched, data has left the network and the private key NovaPay uses with
{{targets.evidence.partner_banks.value}} partner banks has been read. The analyst has 30 minutes to brief a CEO who
loses about ${{targets.evidence.volume_hour_musd.value}}M of volume for every hour payments stop. I submitted a
{{targets.brief.pages}}-page decision brief recommending Option {{targets.brief.chosen}}: contain the attacker, cut
over to a clean server in a bounded window and rotate the key. This repository re-checks that brief after grading,
using only the exhibit values in the case's evidence packet.

{{results.prose.n_brief_num_ok}} of the {{results.prose.n_brief_num}} numbers and intervals in my brief recompute from
the exhibits, and the four that miss do not change the decision. The case packet is less tidy:
{{results.prose.n_packet_bad}} of its {{results.prose.n_packet}} cross-checks fail, mostly where the SOC summary and the
raw logs disagree. The expected-loss comparison behind the recommendation holds when its inputs move: Option D is
cheaper in {{results.monte_carlo.share_d_cheaper:.1%}} of {{results.monte_carlo.draws:,}} random draws, and no single
input flips it inside its plausible range. What it does show is that the case for acting rests on one judgment, the
chance that partner banks leave if NovaPay waits.

## Results

{{table:summary}}

Every claim that did not match, from the packet (P) and from my brief (B, C):

{{table:corrections}}

![The SOC summary and the raw logs place the same events at different times](figures/fig1_timeline.png)

## The decision, rebuilt

Appendix C of the brief priced three loss drivers under Option A (keep processing) and Option D (contain and cut over).
Rebuilt from the same inputs without the brief's rounding:

{{table:decision}}

The brief said ${{results.decision.a_as_written:.2f}}M against ${{results.decision.d_as_written:.3f}}M. The partner-bank
line is {{results.decision.share_banks_in_gap:.0%}} of the gap.

![Expected loss by driver](figures/fig2_expected_loss.png)

Holding the other inputs fixed, {{results.prose.n_infeasible}} of {{results.prose.n_be}} inputs cannot flip the
decision whatever value they take. Option A wins only if the chance of losing two banks under A drops below
{{results.prose.be_banks_a:.1%}}, if the same chance under D rises to {{results.break_even.p_banks_leave_d.break_even:.0%}},
or if the cutover costs ${{results.prose.be_cutover:.2f}}M.

{{table:break_even}}

![One input at a time, 5th to 95th percentile](figures/fig3_one_way.png)

![Monte Carlo over the registered ranges](figures/fig4_monte_carlo.png)

## Claims registered before any check

{{table:claims}}

These were committed in [config.yaml](config.yaml) with the rounding rule and the Monte Carlo ranges before the checker
existed. They were not blind: I wrote the brief and had re-read it.

## Data and method

The data is the case's evidence packet: 16 exhibits of logs, flow counts, transaction counts and dollar figures. The
packet is course material and is not in this repository. Each value the checks use is stored in
[paper/targets.json](paper/targets.json) with its exhibit and a short quote; when the PDF is on disk, the run searches
for every quote in it ({{results.evidence.found}} of {{results.evidence.n}} found). A number in the brief matches when the
recomputed value is within half a unit of its last written digit, is "imprecise" when the gap is under
{{config.check.imprecise_rel:.0%}}, and "differs" beyond that. The key-size claim is tested by generating RSA-3072 keys
and measuring the PEM file ({{results.keysize.pkcs8_kb:.3f}} kB). The decision model, its break-evens, the one-way
sensitivity and the Monte Carlo are in [src/novapay/decision.py](src/novapay/decision.py).

There is no prediction target, so there is no trained model and no model card. The probabilities are my judgments from
the morning of the case; the sensitivity work measures how much the decision leans on them, not whether they are right.

Sources: the course evidence packet and scenario; IBM's 2024 cost of a data breach figure for financial firms
([Security Intelligence](https://securityintelligence.com/articles/cost-of-a-data-breach-2024-financial-industry));
Edwards and Weaver, *The Cybersecurity Guide to Governance, Risk, and Compliance* (Wiley, 2024), for the incident
response sequence (ch. {{targets.refs.ir_chapter}}) and risk appetite and tolerance (p. {{targets.refs.risk_appetite_page}}).

## Reproduce

```bash
pip install -r requirements.txt
PYTHONPATH=src python -m novapay.run_all   # writes reports/results.json and the figures
python tools/render.py                     # writes README.md and docs/index.html
python tools/make_notebook.py              # writes the notebook; then run it with jupyter nbconvert --execute
python tools/make_card.py
pytest -q
```

Without the course PDFs the quote search is skipped and everything else runs from paper/targets.json.

## Files

[notebooks/NovaPay_Incident_Decision_Brief.ipynb](notebooks/NovaPay_Incident_Decision_Brief.ipynb) walks through every
step. [HISTORY.md](HISTORY.md) is the log and [docs/proposal.md](docs/proposal.md) the plan written before the checks.
The course brief, the evidence packet and my submitted brief are kept locally and not published.

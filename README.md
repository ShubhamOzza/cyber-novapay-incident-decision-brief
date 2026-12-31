# Did my NovaPay incident brief get its numbers right, and does its call survive when the guesses move?

NovaPay is a fictional payment processor from the cybersecurity course at UT Dallas (Fall 2026). On one Monday morning
a signed vendor update has run attacker code as root on its main payment server, an engineer has approved an MFA push
without trying to log in, a critical CVE is unpatched, data has left the network and the private key NovaPay uses with
17 partner banks has been read. The analyst has 30 minutes to brief a CEO who
loses about $17.7M of volume for every hour payments stop. I submitted a
9-page decision brief recommending Option D: contain the attacker, cut
over to a clean server in a bounded window and rotate the key. This repository re-checks that brief after grading,
using only the exhibit values in the case's evidence packet.

46 of the 50 numbers and intervals in my brief recompute from
the exhibits, and the four that miss do not change the decision. The case packet is less tidy:
8 of its 11 cross-checks fail, mostly where the SOC summary and the
raw logs disagree. The expected-loss comparison behind the recommendation holds when its inputs move: Option D is
cheaper in 96.1% of 100,000 random draws, and no single
input flips it inside its plausible range. What it does show is that the case for acting rests on one judgment, the
chance that partner banks leave if NovaPay waits.

## Results

| Part | Matches | Imprecise | Differs | Contradicted | Unverified | Claims |
|---|---|---|---|---|---|---|
| Does the case packet agree with itself (scenario text against the exhibits)? | 3 | 1 | 5 | 2 | 0 | 11 |
| Do the numbers and times in my brief recompute from the exhibits? | 46 | 2 | 2 | 0 | 0 | 50 |

Every claim that did not match, from the packet (P) and from my brief (B, C):

| ID | Claim | Verdict | What the check shows |
|---|---|---|---|
| P02 | 8-hour exposure | imprecise | 141.67 ($M). The table multiplies the rounded hourly rate (17.7 x 8). A third of a day is 141.67. |
| P04 | Length of the beaconing | differs | 11.86 (hours from the first EDR connection to 91.214.67.44 to 9:03 a.m.). Ex. 7 says the server had not talked to 91.214.67.44 in the prior 90 days, so no earlier contact exists to fill the gap. |
| P05 | Patch age | differs | 12 (days from release to the Monday briefing). Counting to Sunday 18 October, the day of the update, gives 11. |
| P07 | Was the key accessed? | contradicted | "Audit logging confirms that the private-key file was read." (Ex. 10). Copying is still unknown; access is not. |
| P08 | First outbound connection, SOC time vs EDR time | differs | 34.6 (minutes the SOC time lags the EDR record). A zero gap is what one event in two logs should show; SOC times are to the minute. |
| P09 | Privileged process, SOC time vs EDR time | differs | 119.9 (minutes the SOC time lags the EDR record). The two lags differ, so one clock offset cannot explain both. |
| P10 | Who touched the key at 5:02? | contradicted | "PROCESS=/tmp/.cache-sync USER=root ACTION=READ FILE=/opt/novapay/certs/bank_partner_auth.key" (Ex. 10). The service account's access is in Ex. 12 at about 4:18 a.m.; the 5:02 read was the implant running as root. |
| P11 | When was the unusual process found? | differs | 25 (minutes between the EDR alert (Ex. 1) and the time in Event 4). 9:03 is the SEV-1 escalation in Ex. 1; the EDR alert came at 8:38. |
| B03 | Patch age | differs | 12 (days to the Monday briefing). Copied from the scenario text (P05); 11 holds only if counted to Sunday. |
| B18 | 8-hour exposure | imprecise | 141.67 ($M). Copied from Ex. 16 (P02). |
| C05 | Fees from two banks a year | imprecise | 45.62 ($M). The table then uses $45M, not $45.6M, in the bank rows. |
| C22 | Break-even chance of losing two banks | differs | 6.57 (%). 25% x 0.263 is 6.6%, which rounds to 7%. |

![The SOC summary and the raw logs place the same events at different times](figures/fig1_timeline.png)

## The decision, rebuilt

Appendix C of the brief priced three loss drivers under Option A (keep processing) and Option D (contain and cut over).
Rebuilt from the same inputs without the brief's rounding:

| Driver | Option A, $M | Option D, $M |
|---|---|---|
| forged | 3.0 | 0.375 |
| banks | 11.406 | 2.281 |
| outage | 0.5 | 0.1 |
| cutover | 0.0 | 1.15 |
| total | 14.906 | 3.906 |

The brief said $14.75M against $3.875M. The partner-bank
line is 83% of the gap.

![Expected loss by driver](figures/fig2_expected_loss.png)

Holding the other inputs fixed, 8 of 12 inputs cannot flip the
decision whatever value they take. Option A wins only if the chance of losing two banks under A drops below
0.9%, if the same chance under D rises to 29%,
or if the cutover costs $11.85M.

| Input | Point value | Value where A = D | Reachable? |
|---|---|---|---|
| chance the key left NovaPay | 0.6 | -1.9143 | no |
| chance a stolen key is used, A | 0.4 | -1.0667 | no |
| chance it is used before rotation, D | 0.05 | 1.5167 | no |
| chance two banks leave, A | 0.25 | 0.0089 | yes |
| chance two banks leave, D | 0.05 | 0.2911 | yes |
| chance of a destructive outage, A | 0.1 | -2.1 | no |
| chance of a destructive outage, D | 0.02 | 2.22 | no |
| loss from forged instructions | 12.5 | -39.881 | no |
| fees lost with two banks | 45.625 | -9.375 | no |
| loss from a destructive outage | 5.0 | -132.5 | no |
| cutover cost | 0.85 | 11.85 | yes |
| re-keying cost | 0.3 | 11.3 | yes |

![One input at a time, 5th to 95th percentile](figures/fig3_one_way.png)

![Monte Carlo over the registered ranges](figures/fig4_monte_carlo.png)

## Claims registered before any check

| Claim | What I registered | Result | Holds? |
|---|---|---|---|
| h1 | At least 90% of the numeric claims in my brief match the exhibits within half a unit of their last digit. | 46 of 50 numeric claims match (92.0%) | yes |
| h2 | Every time interval my brief states (seconds, minutes, hours, days) agrees with the exhibit timestamps. | 10 of 11 intervals match; B03 does not | no |
| h3 | Recomputed from the brief's own inputs, Option D has the lower expected loss (14.75 versus 3.88, $M). | as written 14.750 vs 3.875; unrounded 14.906 vs 3.906 | yes |
| h4 | With every input drawn from the ranges below, Option D is cheaper than Option A in at least 90% of draws. | D cheaper in 96.1% of draws | yes |
| h5 | No single input, moved alone from its 5th to its 95th percentile, makes Option A cheaper than Option D. | no input flips the decision | yes |
| h6 | A PEM-encoded RSA-3072 private key is between 2.3 and 2.6 KB, so it fits in any one of the 48 sessions. | PKCS#8 2.484 kB, PKCS#1 2.456 kB | yes |

These were committed in [config.yaml](config.yaml) with the rounding rule and the Monte Carlo ranges before the checker
existed. They were not blind: I wrote the brief and had re-read it.

## Data and method

The data is the case's evidence packet: 16 exhibits of logs, flow counts, transaction counts and dollar figures. The
packet is course material and is not in this repository. Each value the checks use is stored in
[paper/targets.json](paper/targets.json) with its exhibit and a short quote; when the PDF is on disk, the run searches
for every quote in it (38 of 38 found). A number in the brief matches when the
recomputed value is within half a unit of its last written digit, is "imprecise" when the gap is under
5%, and "differs" beyond that. The key-size claim is tested by generating RSA-3072 keys
and measuring the PEM file (2.484 kB). The decision model, its break-evens, the one-way
sensitivity and the Monte Carlo are in [src/novapay/decision.py](src/novapay/decision.py).

There is no prediction target, so there is no trained model and no model card. The probabilities are my judgments from
the morning of the case; the sensitivity work measures how much the decision leans on them, not whether they are right.

Sources: the course evidence packet and scenario; IBM's 2024 cost of a data breach figure for financial firms
([Security Intelligence](https://securityintelligence.com/articles/cost-of-a-data-breach-2024-financial-industry));
Edwards and Weaver, *The Cybersecurity Guide to Governance, Risk, and Compliance* (Wiley, 2024), for the incident
response sequence (ch. 30) and risk appetite and tolerance (p. 78).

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

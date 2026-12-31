# Proposal: re-checking my NovaPay cyber incident decision brief

## Where we left off

The cybersecurity course (UT Dallas, Fall 2026) gave a case about NovaPay, a fictional payment processor that moves
about $425M a day. A signed vendor update, a phished engineer, an unpatched critical CVE and 4.2 GB of outbound
traffic all show up on the same Monday morning, and the analyst has 30 minutes to brief the CEO. The case came with a
21-page evidence packet (16 exhibits: SOC timeline, MFA log, EDR process tree, flow summary, key-file audit and so
on). I submitted a nine-page decision brief that picked a supply-chain attack chain, voted to rotate the partner-bank
key and recommended a fifth option, "contain, cut over, re-key", instead of the four the brief offered.

There is no dataset to model. The evidence packet is the data: timestamps, byte counts, transaction counts and
dollar figures. The useful questions are whether my brief got those numbers right, whether the packet agrees with
itself, and whether my recommendation still holds when the guesses behind it move.

## Method

1. Write down every number and time interval in my brief, with its page, and the exhibit values it came from.
2. Recompute each one in code from the exhibit values and judge it under the rounding rule in config.yaml.
3. Run the same check on the case packet itself: the scenario text states several numbers (36 hours, 4.2 GB,
   11 days, 14 months, $17.7M an hour) that the exhibits let me test.
4. Rebuild the expected-loss table in Appendix C of my brief from its stated inputs, then ask how far the inputs
   must move to flip the decision: a break-even for each input, a one-way sensitivity from the 5th to the 95th
   percentile, and a Monte Carlo with the ranges fixed in config.yaml.
5. Generate RSA-3072 keys and measure their PEM size, to test the brief's claim that the key is about 2.5 KB.

## What would change my mind

If Option A comes out cheaper in more than 10% of the Monte Carlo draws, or if one input on its own can flip the
decision inside its plausible range, the recommendation is fragile and the brief should have said so.

## Honest limits

I wrote the brief, and I re-read it before writing this plan, so a few loose numbers had already caught my eye
(the 8-hour exposure and the $45M bank figure). No code had been run. The probabilities in Appendix C are my judgment on the morning of the case; the Monte Carlo tests
how much the decision leans on them, not whether they are right. The course brief, the evidence packet and my
submitted PDF stay local and unpublished; the repository quotes only the exhibit values it checks.

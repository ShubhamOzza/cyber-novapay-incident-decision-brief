# History

A research log for this repository, one entry per commit, mistakes included.

## Pre-register the rounding rule, claims h1 to h6 and the Monte Carlo ranges

I committed config.yaml and docs/proposal.md before any checker existed. The rounding rule (half a unit of the last
digit), the 5% "imprecise" band, the decision inputs from Appendix C of my brief, the Beta and triangular ranges for the
Monte Carlo and the six claims were fixed here. This was not blind: I wrote the brief and had re-read it, and two loose
numbers had caught my eye (the 8-hour exposure and the $45M bank figure). No code had been run.

## Build the checker, the decision model and the write-up

paper/targets.json stores 38 exhibit values, each with its exhibit and a quote, and 61 claims: 11 from the case packet
and 50 from my brief. run_all searches the local course PDFs for every quote; all 38 were found. The brief's numbers
mostly recompute (46 of 50). The packet fails 8 of its 11 cross-checks, mostly where the SOC summary disagrees with the
raw logs.

The decision model rebuilt Appendix C from its inputs without rounding (14.91 against 3.91, $M) and the Monte Carlo put
Option D ahead in 96.1% of draws. Five of the six registered claims hold; h2 fails because I copied the scenario's
"11 days" patch age, which is 12 days to the Monday briefing.

Changes after pre-registration, none of which any claim depends on:

- I added the timeline figure, which plots the SOC summary against the raw logs.
- I added a scaled-down key generation (three keys) inside the notebook so the key size can be seen being measured.
- The config comment on the Beta range first said "roughly 5% to 50%"; I computed it (about 7% to 49%) and fixed the
  comment before committing.

Mistakes along the way, before anything was published:

- A first draft stored a verbatim-looking quote for the IBM figure that I had only seen in a search summary. I replaced
  it with a plain note and the article link.
- The first notebook draft listed packet corrections in the section about my brief; that section now shows only brief
  claims.
- A sentence said every line of Appendix C recomputes. The table rows do, but two sentences around the table (C05 and
  C22) do not, so the sentence now says "every row of the Appendix C table".
- The tornado and Monte Carlo figures had labels on top of the title and the bars; they were moved.

## Dollar amounts no longer read as math

Jupyter and GitHub's notebook viewer read two dollar amounts in the same paragraph as the two ends of a formula,
so the words between them came out in math italics with the spaces gone. `tools/make_notebook.py` now writes each
amount with an escaped sign (`\$`), leaving code and any paragraph with real math alone. Only the markdown text
changed; the code cells and their outputs are the ones already executed, and `--check` still passes.

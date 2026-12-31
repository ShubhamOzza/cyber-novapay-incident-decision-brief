"""Verdicts for the claims in paper/targets.json, judged against the exhibit values stored there."""
from __future__ import annotations

import re
from datetime import datetime
from decimal import Decimal


def half_unit(deck: str) -> float:
    """Half a unit of the last digit written: '0.44' -> 0.005, '35' -> 0.5."""
    return 0.5 * 10.0 ** Decimal(deck.replace(",", "")).as_tuple().exponent


def parse_time(s: str) -> datetime:
    return datetime.fromisoformat(s) if " " in s else datetime.fromisoformat(s + " 00:00:00")


def namespace(evidence: dict, decision: dict) -> dict:
    """Names a claim's expression may use: every exhibit value, every decision input, and interval helpers.
    Time helpers take two names of time values and return b - a."""
    ns = {k: (parse_time(v["value"]) if v["kind"] == "time" else v["value"]) for k, v in evidence.items()}
    ns.update(decision)

    def sec(a, b):
        return (b - a).total_seconds()

    ns.update(seconds=sec, minutes=lambda a, b: sec(a, b) / 60, hours=lambda a, b: sec(a, b) / 3600,
              days=lambda a, b: sec(a, b) / 86400,
              months=lambda a, b: (b.year - a.year) * 12 + (b.month - a.month) + (b.day - a.day) / 30.4375)
    return ns


def evaluate(expr: str, ns: dict) -> float:
    """Arithmetic on stored values. The expressions come from this repository's targets.json, not from users."""
    return float(eval(expr, {"__builtins__": {}}, ns))  # noqa: S307


def number_verdict(deck: str, value: float, rel: float, eps: float) -> str:
    d = float(deck.replace(",", ""))
    gap = abs(d - value)
    if gap <= half_unit(deck) + eps:
        return "matches"
    base = max(abs(value), abs(d))
    return "imprecise" if base > 0 and gap / base <= rel else "differs"


def judge(claim: dict, ns: dict, rel: float, eps: float, keysize_kb: float | None = None,
          sources: dict | None = None) -> dict:
    out = {"id": claim["id"], "part": claim["part"], "kind": claim["kind"]}
    k = claim["kind"]
    if k == "number":
        v = evaluate(claim["expr"], ns)
        out.update(value=v, deck_value=float(claim["deck"]), verdict=number_verdict(claim["deck"], v, rel, eps))
    elif k == "at_least":
        v = evaluate(claim["expr"], ns)
        out.update(value=v, deck_value=float(claim["deck"]),
                   verdict="matches" if v > float(claim["deck"]) else "contradicted")
    elif k == "keysize":
        if keysize_kb is None:
            out.update(value=None, verdict="unverified")
        else:
            out.update(value=keysize_kb, deck_value=float(claim["deck"]),
                       verdict=number_verdict(claim["deck"], keysize_kb, rel, eps))
    elif k == "source":
        out.update(value=claim["value"], deck_value=float(claim["deck"]),
                   verdict=number_verdict(claim["deck"], claim["value"], rel, eps))
    else:
        out["verdict"] = claim["verdict"]
    return out


def squash(s: str) -> str:
    """Collapse whitespace and drop the tree-drawing characters so a quote can be found in extracted PDF text."""
    s = s.replace("└──", " ").replace("\u00a0", " ")
    return re.sub(r"\s+", " ", s).strip()


def quote_found(quote: str, text: str) -> bool:
    return squash(quote) in squash(text)

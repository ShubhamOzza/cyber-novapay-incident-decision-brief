"""The expected-loss comparison from Appendix C of the brief, rebuilt from its inputs, with break-evens,
one-way sensitivity and a Monte Carlo over pre-registered ranges.

All money is in $M. Option A keeps processing while investigating; Option D contains, cuts over and re-keys.
"""
from __future__ import annotations

import numpy as np

PROB = ["p_key_left", "p_used_a", "p_used_d", "p_banks_leave_a", "p_banks_leave_d", "p_destructive_a", "p_destructive_d"]
LOSS = ["forged_loss", "banks_loss", "destructive_loss_musd"]
COST = ["cutover", "rekey_musd"]

LABELS = {
    "p_key_left": "chance the key left NovaPay",
    "p_used_a": "chance a stolen key is used, A",
    "p_used_d": "chance it is used before rotation, D",
    "p_banks_leave_a": "chance two banks leave, A",
    "p_banks_leave_d": "chance two banks leave, D",
    "p_destructive_a": "chance of a destructive outage, A",
    "p_destructive_d": "chance of a destructive outage, D",
    "forged_loss": "loss from forged instructions",
    "banks_loss": "fees lost with two banks",
    "destructive_loss_musd": "loss from a destructive outage",
    "cutover": "cutover cost",
    "rekey_musd": "re-keying cost",
}


def point_inputs(dec: dict, volume_day: float, banks: int) -> dict:
    """Inputs at the brief's point values, derived from the exhibits without the brief's rounding."""
    x = {k: dec[k] for k in PROB + ["destructive_loss_musd", "rekey_musd"]}
    x["forged_loss"] = dec["forged_share_of_bank_day"] * volume_day / banks
    x["banks_loss"] = dec["banks_lost"] * volume_day * 365 * dec["take_rate"] / banks
    x["cutover"] = (dec["cutover_low_musd"] + dec["cutover_high_musd"]) / 2
    return x


def lines(x: dict) -> dict:
    """Expected loss by driver for each option. Works on scalars or on arrays of draws."""
    return {
        "forged": (x["p_key_left"] * x["p_used_a"] * x["forged_loss"], x["p_key_left"] * x["p_used_d"] * x["forged_loss"]),
        "banks": (x["p_banks_leave_a"] * x["banks_loss"], x["p_banks_leave_d"] * x["banks_loss"]),
        "outage": (x["p_destructive_a"] * x["destructive_loss_musd"], x["p_destructive_d"] * x["destructive_loss_musd"]),
        "cutover": (0.0 * x["cutover"], x["cutover"] + x["rekey_musd"]),
    }


def totals(x: dict) -> tuple:
    ln = lines(x)
    return sum(v[0] for v in ln.values()), sum(v[1] for v in ln.values())


def saving(x: dict):
    a, d = totals(x)
    return a - d


def break_even(x: dict, name: str) -> float:
    """Value of one input, others fixed, at which A and D cost the same. The saving is linear in each input."""
    lo, hi = dict(x), dict(x)
    lo[name], hi[name] = 0.0, 1.0
    s0, s1 = saving(lo), saving(hi)
    slope = s1 - s0
    return float("nan") if slope == 0 else -s0 / slope


def draw(x: dict, dec: dict, mc: dict, n: int, rng: np.random.Generator) -> dict:
    """Random inputs. Probabilities: Beta with mean at the point value. Losses: triangular around the point value.
    Cutover: uniform on the brief's range. Re-keying: triangular."""
    k = mc["beta_concentration"]
    out = {}
    for p in PROB:
        m = x[p]
        out[p] = rng.beta(m * k, (1 - m) * k, n)
    for l in LOSS:
        m = x[l]
        out[l] = rng.triangular(m * mc["loss_low_mult"], m, m * mc["loss_high_mult"], n)
    out["cutover"] = rng.uniform(dec["cutover_low_musd"], dec["cutover_high_musd"], n)
    out["rekey_musd"] = rng.triangular(mc["rekey_low_musd"], dec["rekey_musd"], mc["rekey_high_musd"], n)
    return out


def one_way(x: dict, draws: dict, lo_pct: float, hi_pct: float) -> list[dict]:
    """Saving when one input sits at its low or high percentile of its own draw distribution, others at point."""
    rows = []
    for name in PROB + LOSS + COST:
        lo_v, hi_v = np.percentile(draws[name], [lo_pct, hi_pct])
        a, b = dict(x), dict(x)
        a[name], b[name] = float(lo_v), float(hi_v)
        rows.append({"input": name, "low_value": float(lo_v), "high_value": float(hi_v),
                     "saving_low": float(saving(a)), "saving_high": float(saving(b))})
    rows.sort(key=lambda r: -abs(r["saving_high"] - r["saving_low"]))
    return rows

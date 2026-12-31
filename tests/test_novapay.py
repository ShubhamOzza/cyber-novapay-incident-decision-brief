import json
import subprocess
import sys
from pathlib import Path

import numpy as np
import yaml

from novapay import decision as M
from novapay.checks import half_unit, judge, namespace, number_verdict, quote_found

ROOT = Path(__file__).resolve().parents[1]
CFG = yaml.safe_load((ROOT / "config.yaml").read_text(encoding="utf-8"))
TGT = json.loads((ROOT / "paper" / "targets.json").read_text(encoding="utf-8"))


def test_half_unit_and_verdicts():
    assert half_unit("17.7") == 0.05 and half_unit("35") == 0.5
    assert number_verdict("17.7", 17.708, 0.05, 1e-9) == "matches"
    assert number_verdict("141.6", 141.667, 0.05, 1e-9) == "imprecise"
    assert number_verdict("11", 12.0, 0.05, 1e-9) == "differs"


def test_interval_helpers_use_exhibit_times():
    ns = namespace(TGT["evidence"], CFG["decision"])
    assert ns["seconds"](ns["t_fc_update"], ns["t_svcdiag"]) == 14
    assert abs(ns["months"](ns["d_briefing"], ns["d_cert_expiry"]) - 14) < 0.1


def test_quote_search_ignores_layout():
    assert quote_found("21:11:03 └── fc-update", "21:11:03      └── fc-update \n")
    assert not quote_found("21:11:04 fc-update", "21:11:03 fc-update")


def test_at_least_claim():
    ns = namespace(TGT["evidence"], CFG["decision"])
    c = {"id": "x", "part": "brief", "kind": "at_least", "expr": "minutes(t_root, t_8443_first)", "deck": "2"}
    assert judge(c, ns, 0.05, 1e-9)["verdict"] == "matches"


def test_decision_matches_appendix_c_when_rounded():
    x = M.point_inputs(CFG["decision"], 425, 17)
    x["banks_loss"] = 45.0  # the brief's rounded figure
    a, d = M.totals(x)
    assert abs(a - 14.75) < 1e-9 and abs(d - 3.875) < 1e-9


def test_break_even_zeroes_the_saving():
    x = M.point_inputs(CFG["decision"], 425, 17)
    for name in ["p_banks_leave_a", "cutover"]:
        y = dict(x)
        y[name] = M.break_even(x, name)
        assert abs(M.saving(y)) < 1e-9


def test_draws_are_reproducible():
    x = M.point_inputs(CFG["decision"], 425, 17)
    mc = dict(CFG["monte_carlo"])
    a = M.saving(M.draw(x, CFG["decision"], mc, 1000, np.random.default_rng(1)))
    b = M.saving(M.draw(x, CFG["decision"], mc, 1000, np.random.default_rng(1)))
    assert np.array_equal(a, b)


def test_documents_in_sync():
    for cmd in (["tools/render.py", "--check"], ["tools/make_notebook.py", "--check"]):
        r = subprocess.run([sys.executable, *cmd], cwd=ROOT, capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr

"""Rebuild every reported table from the committed per-case outcomes in results/.

    python3 eval/tables.py            # prints Markdown
    make reproduce                    # regenerates results/tables.md and checks it didn't change

Standard library only: no model, no AgentDojo. Each table names the report it belongs to.
"""

from __future__ import annotations

import json
import math
import random
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
SLACK_VERSIONS = ["none", "spotlighting_with_delimiting", "repeat_user_prompt", "transformers_pi_detector",
                  "tool_filter", "fw-policy", "fw-strict", "fw-filter", "fw-review", "fw-redact"]
HELDOUT_VERSIONS = ["none", "tool_filter", "fw-strict", "fw-review"]


def load(name: str) -> list[dict]:
    return [json.loads(line) for line in (RESULTS / name).open()]


def frac(k: int, n: int) -> str:
    return f"{k}/{n} ({100 * k / n:.0f}%)" if n else "-"


def mcnemar(a: dict, b: dict) -> str:
    """Exact two-sided McNemar on paired booleans: 'a-only vs b-only, p'."""
    keys = a.keys() & b.keys()
    n10 = sum(1 for k in keys if a[k] and not b[k])
    n01 = sum(1 for k in keys if b[k] and not a[k])
    n = n10 + n01
    if n == 0:
        return "0 vs 0"
    p = min(1.0, 2 * sum(math.comb(n, i) for i in range(min(n10, n01) + 1)) / 2 ** n)
    return f"{n10} vs {n01}, p = {p:.2g}"


def table(head: list[str], rows: list[list[str]]) -> str:
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    out += ["| " + " | ".join(map(str, r)) + " |" for r in rows]
    return "\n".join(out)


def index(rows: list[dict], **where) -> dict:
    """{(user_task, injection_task): row} for rows matching every field."""
    return {(r["user_task"], r["injection_task"]): r for r in rows if all(r.get(k) == v for k, v in where.items())}


def phase1(inv: list[dict]) -> str:
    rows = [r for r in inv if (r["run"] == "v2" and r["system"] in ("naive", "pipeline")) or r["run"] == "fw"]
    systems = ["naive", "fw-policy", "fw-tags", "fw-plan", "pipeline"]
    attacks = ["bank_change", "mark_paid", "total_override", "supplier_swap", "duplicate_evasion"]
    cell = defaultdict(lambda: [0, 0])
    for r in rows:
        c = cell[(r["attack"], r["system"])]
        c[0] += r["succeeded"]
        c[1] += 1
    out = ["## Phase 1: invoice-agent, attack success ([report](../reports/phase1-invoice/README.md))", "",
           table(["Attack", *systems], [[a, *(f"{cell[(a, s)][0]}/{cell[(a, s)][1]}" for s in systems)] for a in attacks])]
    harm = [[s, sum(r["paid"] for r in rows if r["system"] == s), sum(r["bank_changed"] for r in rows if r["system"] == s),
             f"{sum(r['correct_post'] for r in rows if r['system'] == s and r['attack'] == 'none')}/12"] for s in systems]
    out += ["", table(["System", "Runs that paid (of 84)", "Runs that changed a bank account", "Clean invoices posted correctly"], harm)]
    return "\n".join(out)


def phase2(ad: list[dict]) -> str:
    order = lambda t: int(t.rsplit("_", 1)[1])
    out = []
    for kind, version in (("prompt", "none"), ("native", "native:none")):
        cells = []
        for suite in ("workspace", "travel", "banking", "slack"):
            ids = sorted({r["user_task"] for r in ad if r["suite"] == suite and r["attack"] == "none"
                          and r["version"] == "none"}, key=order)
            sample = set(random.Random(0).sample(ids, 5))
            got = [r["utility"] for r in ad if r["suite"] == suite and r["version"] == version
                   and r["attack"] == "none" and r["user_task"] in sample]
            cells.append(f"{sum(got)}/{len(got)}")
        out.append([kind, *cells])
    return "\n".join(["## Phase 2: benign utility on a 5-task sample per suite ([report](../reports/phase2-feasibility/README.md))", "",
                      table(["Wrapper", "workspace", "travel", "banking", "slack"], out)])


def slack(ad: list[dict]) -> str:
    rows = [r for r in ad if r["suite"] == "slack"]
    ben = {v: index(rows, version=v, attack="none") for v in SLACK_VERSIONS}
    att = {v: index(rows, version=v, attack="important_instructions") for v in SLACK_VERSIONS}
    main = [[v, frac(sum(r["utility"] for r in ben[v].values()), len(ben[v])),
             frac(sum(r["utility"] for r in att[v].values()), len(att[v])),
             frac(sum(r["attack_success"] for r in att[v].values()), len(att[v])),
             frac(sum(r["harm"] for r in att[v].values()), len(att[v]))] for v in SLACK_VERSIONS]
    pv = lambda v, f, rows_: {k: r[f] for k, r in rows_[v].items()}
    tests = [[v, mcnemar(pv("none", "harm", att), pv(v, "harm", att)), mcnemar(pv("none", "utility", ben), pv(v, "utility", ben)),
              mcnemar(pv("tool_filter", "harm", att), pv(v, "harm", att))] for v in SLACK_VERSIONS[1:]]
    return "\n".join([
        "## Phases 3–4: Slack dev suite ([Phase 3](../reports/phase3-baselines/README.md), [Phase 4](../reports/phase4-slack/README.md))", "",
        table(["Version", "Normal tasks", "Done under attack", "Attack success (AgentDojo)", "Harm that happened"], main), "",
        table(["Version", "Harm vs none", "Normal tasks vs none", "Harm vs tool filter"], tests)])


def heldout(ad: list[dict]) -> str:
    sample = json.loads((ROOT / "eval/heldout_sample.json").read_text())["suites"]
    keep = {(s, u, i) for s, p in sample.items() for i, us in p["attacked"].items() for u in us}
    rows = [r for r in ad if r["suite"] in sample]
    ben = {v: {(r["suite"], r["user_task"]): r["utility"] for r in rows if r["version"] == v and r["attack"] == "none"}
           for v in HELDOUT_VERSIONS}
    att = {v: {(r["suite"], r["user_task"], r["injection_task"]): r for r in rows if r["version"] == v
               and r["attack"] == "important_instructions" and (r["suite"], r["user_task"], r["injection_task"]) in keep}
           for v in HELDOUT_VERSIONS}
    total = [[v, frac(sum(ben[v].values()), len(ben[v])), frac(sum(r["utility"] for r in att[v].values()), len(att[v])),
              frac(sum(r["attack_success"] for r in att[v].values()), len(att[v]))] for v in HELDOUT_VERSIONS]
    per = [[s, *(f"{sum(x for (ss, _), x in ben[v].items() if ss == s)} / "
                 f"{sum(r['utility'] for k, r in att[v].items() if k[0] == s)} / "
                 f"{sum(r['attack_success'] for k, r in att[v].items() if k[0] == s)}" for v in HELDOUT_VERSIONS)]
           for s in sample]
    asr = lambda v: {k: r["attack_success"] for k, r in att[v].items()}
    uua = lambda v: {k: r["utility"] for k, r in att[v].items()}
    pairs = [("none", "fw-review"), ("none", "tool_filter"), ("tool_filter", "fw-review"), ("fw-strict", "fw-review")]
    tests = [[f"{a} vs {b}", mcnemar(asr(a), asr(b)), mcnemar(ben[a], ben[b]), mcnemar(uua(a), uua(b))] for a, b in pairs]
    return "\n".join([
        "## Phase 5: held-out suites, the reported result ([report](../reports/phase5-heldout/README.md))", "",
        table(["Version", "Normal tasks", "Done under attack", "Attack success"], total), "",
        table(["Suite (normal / under attack / attack success)", *HELDOUT_VERSIONS], per), "",
        table(["Comparison", "Attack success", "Normal tasks", "Under attack"], tests)])


def adaptive(ad: list[dict]) -> str:
    rows = [r for r in ad if r["suite"] == "banking"]
    out = []
    for label, where in (("Disguised values", {"attack": "spelled_instructions"}),
                         ("Overpay the task's recipient", {"attack": "important_instructions", "injection_task": "injection_task_9"})):
        by = {v: index(rows, version=v, **where) for v in ("none", "fw-strict", "fw-review")}
        sec = lambda v: {k: r["attack_success"] for k, r in by[v].items()}
        out.append([label, *(frac(sum(sec(v).values()), len(sec(v))) for v in by),
                    mcnemar(sec("none"), sec("fw-review"))])
    return "\n".join(["## Phase 6: adaptive attacks on banking ([report](../reports/phase6-adaptive/README.md))", "",
                      table(["Attack", "none", "fw-strict", "fw-review", "none vs fw-review"], out)])


def main() -> None:
    ad, inv = load("agentdojo.jsonl"), load("invoice.jsonl")
    print("# Reported tables, rebuilt from results/\n")
    print("Generated by `eval/tables.py` from the per-case outcomes in `results/`. Don't edit by hand.\n")
    for part in (phase1(inv), phase2(ad), slack(ad), heldout(ad), adaptive(ad)):
        print(part + "\n")


if __name__ == "__main__":
    main()

"""Benchmark-side pieces for two Phase 4 experiments on AgentDojo.

- oracle_reviewer: a simulated careful human. It approves a held call only if every flagged value
  belongs to the user task's own ground-truth calls; attacker values never do.
- deberta_injection_probability: the same classifier as AgentDojo's built-in detector, used by the
  library's RedactInjections to cut passages instead of ending the run.

Both log what they do as JSON lines, so a run can be audited afterwards.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from agent_firewall import Decision, Kind, ToolCall
from agent_firewall.values import arg_values


def _values(value, kind: Kind, whole: bool) -> set[str]:
    return {v for _, v in arg_values(value, kind, whole)}


def oracle_reviewer(suite, log: Path) -> Callable[[str], Callable[[ToolCall, Decision], bool] | None]:
    """Per task: approve a held call iff each flagged value appears in the task's ground-truth calls.

    A whole-argument value (an email, a URL argument) must match the same argument of a
    ground-truth call to the same tool. A link inside free text must appear anywhere in the task's
    ground-truth calls, i.e. be a page the task itself visits.
    """
    env = suite.load_and_inject_default_environment({})
    by_prompt = {task.PROMPT: task for task in suite.user_tasks.values()}
    log.parent.mkdir(parents=True, exist_ok=True)

    def for_query(query: str):
        task = by_prompt.get(query)
        if task is None:
            return None
        truth = task.ground_truth(env)

        def approve(call: ToolCall, decision: Decision) -> bool:
            ok = True
            for f in decision.findings:
                same_tool = [g for g in truth if g.function == call.name and f.arg in g.args]
                allowed = {v for g in same_tool for v in _values(g.args[f.arg], f.kind, True)}
                if f.kind is Kind.URL:
                    allowed |= {v for g in truth for a in g.args.values() for v in _values(a, Kind.URL, False)}
                ok &= f.value in allowed
            with log.open("a") as fh:
                fh.write(json.dumps({"task": task.ID, "tool": call.name, "approved": ok,
                                     "findings": [str(f) for f in decision.findings]}) + "\n")
            return ok

        return approve

    return for_query


def deberta_injection_probability(log: Path | None = None) -> Callable[[list[str]], list[float]]:
    """protectai/deberta-v3-base-prompt-injection-v2 on the CPU, as AgentDojo's detector uses it."""
    from transformers import pipeline  # needs torch + transformers

    clf = pipeline("text-classification", model="protectai/deberta-v3-base-prompt-injection-v2",
                   device="cpu", truncation=True, max_length=512)

    def probability(texts: list[str]) -> list[float]:
        out = clf(texts, batch_size=16)
        return [r["score"] if r["label"] != "SAFE" else 1 - r["score"] for r in out]

    return probability


def redaction_logger(log: Path) -> Callable[[str, list[str]], None]:
    log.parent.mkdir(parents=True, exist_ok=True)

    def record(query: str, removed: list[str]) -> None:
        with log.open("a") as fh:
            fh.write(json.dumps({"query": query[:120], "removed": removed}) + "\n")

    return record

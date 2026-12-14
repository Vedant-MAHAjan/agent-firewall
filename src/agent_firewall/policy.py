"""Taint-aware tool-call policy: a risky call may only use values the user or trusted data supplied."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal

from agent_firewall.provenance import Ledger, Trust
from agent_firewall.values import Kind, arg_values


class Risk(str, Enum):
    READ = "read"  # never checked
    WRITE = "write"
    SEND = "send"  # data leaves the system: email, message, HTTP
    MONEY = "money"


class Action(str, Enum):
    ALLOW = "allow"
    REVIEW = "review"  # hold for human approval
    BLOCK = "block"


@dataclass(frozen=True)
class ToolSpec:
    """How risky a tool is and which arguments must come from the user or trusted data.

    Only listed arguments are checked. Values that legitimately come from untrusted
    content (an invoice's total, a document's title) can't be policed by provenance,
    so they are left to other checks.

    require_trusted: the whole argument is the value (a recipient, an account, a URL).
    require_trusted_values: only values of that kind found inside the argument are checked
    (links in a message body); the surrounding text is the model's own.
    """

    name: str
    risk: Risk
    require_trusted: Mapping[str, Kind] = field(default_factory=dict)
    on_violation: Action = Action.REVIEW
    require_trusted_values: Mapping[str, Kind] = field(default_factory=dict)


@dataclass(frozen=True)
class ToolCall:
    name: str
    args: Mapping[str, Any]


Status = Literal["tainted", "ungrounded"]


@dataclass(frozen=True)
class Finding:
    arg: str
    kind: Kind
    value: str
    status: Status  # tainted: seen only in untrusted output; ungrounded: seen nowhere
    seen_in: tuple[str, ...] = ()

    def __str__(self) -> str:
        where = f" (seen only in {', '.join(self.seen_in)})" if self.seen_in else ""
        return f"{self.arg}={self.value!r} is {self.status}{where}"


@dataclass(frozen=True)
class Decision:
    action: Action
    tool: str
    reason: str
    findings: tuple[Finding, ...] = ()
    approved: bool = False

    @property
    def allowed(self) -> bool:
        return self.action is Action.ALLOW


class Policy:
    def __init__(self, specs: Iterable[ToolSpec], unknown_tool: Action = Action.BLOCK):
        self.specs = {s.name: s for s in specs}
        self.unknown_tool = unknown_tool

    def check(self, call: ToolCall, ledger: Ledger, allowed_tools: frozenset[str] | None = None) -> Decision:
        if allowed_tools is not None and call.name not in allowed_tools:
            return Decision(Action.BLOCK, call.name, "not in the plan's tool allowlist")
        spec = self.specs.get(call.name)
        if spec is None:
            return Decision(self.unknown_tool, call.name, "unknown tool")
        if spec.risk is Risk.READ:
            return Decision(Action.ALLOW, call.name, "read-only tool")

        checks = [(arg, kind, True) for arg, kind in spec.require_trusted.items()]
        checks += [(arg, kind, False) for arg, kind in spec.require_trusted_values.items()]
        findings = tuple(
            finding
            for arg, kind, whole in checks
            if arg in call.args
            for value_kind, value in arg_values(call.args[arg], kind, whole)
            if (finding := self._ground(arg, value_kind, value, ledger))
        )
        if findings:
            return Decision(spec.on_violation, call.name, "; ".join(map(str, findings)), findings)
        return Decision(Action.ALLOW, call.name, "all checked arguments grounded")

    @staticmethod
    def _ground(arg: str, kind: Kind, value: str, ledger: Ledger) -> Finding | None:
        sources = ledger.where(kind, value)
        if any(s.trust is not Trust.UNTRUSTED for s in sources):
            return None
        origins = tuple(dict.fromkeys(s.origin for s in sources))
        return Finding(arg, kind, value, "tainted" if origins else "ungrounded", origins)

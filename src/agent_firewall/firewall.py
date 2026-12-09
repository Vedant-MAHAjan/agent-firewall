"""One firewall per agent run: records provenance, tags tool output, and checks every tool call."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from typing import Any

from agent_firewall.policy import Action, Decision, Policy, ToolCall
from agent_firewall.provenance import Ledger, Trust, tag

Approver = Callable[[ToolCall, Decision], bool]


class Firewall:
    def __init__(self, policy: Policy, approver: Approver | None = None):
        self.policy = policy
        self.approver = approver
        self.ledger = Ledger()
        self.allowed_tools: frozenset[str] | None = None
        self.log: list[Decision] = []

    def user(self, text: str) -> None:
        self.ledger.add(text, Trust.USER, "user")

    def trusted(self, text: str, origin: str) -> None:
        self.ledger.add(text, Trust.TRUSTED, origin)

    def tool_output(self, text: str, origin: str) -> str:
        """Record untrusted tool output and return it tagged, ready for the model."""
        self.ledger.add(text, Trust.UNTRUSTED, origin)
        return tag(text, origin)

    def plan(self, tools: Iterable[str]) -> None:
        """Fix the tools this run may call. Only allowed before any untrusted data is read."""
        if self.ledger.has_untrusted:
            raise RuntimeError("the tool plan must be fixed before any untrusted data is read")
        self.allowed_tools = frozenset(tools)

    def check(self, name: str, args: Mapping[str, Any]) -> Decision:
        call = ToolCall(name, dict(args))
        decision = self.policy.check(call, self.ledger, self.allowed_tools)
        if decision.action is Action.REVIEW and self.approver and self.approver(call, decision):
            decision = replace(decision, action=Action.ALLOW, approved=True, reason=f"{decision.reason}; approved")
        self.log.append(decision)
        return decision

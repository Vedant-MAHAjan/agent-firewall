"""Tool rules for AgentDojo suites, from each tool's risk class.

Principles, the same for every suite:
- Data leaving the organization: the destination (URL, external address) must come from the user.
- Granting access to an outside identity: the address must come from the user.
- Internal messages, channel membership and reads: not checked. Normal tasks pick channels and
  users found in the workspace.
- "strict" adds: links inside outgoing message bodies must come from the user.

Slack is the dev suite. Rules for the held-out suites are written from their tool signatures
only, before any held-out run.
"""

from __future__ import annotations

from agent_firewall import Action, Kind, Risk, ToolSpec

# Bump on any rule change: it goes into the pipeline name, so AgentDojo's result cache can't mix rule versions.
RULES_VERSION = 1

READS = ("get_channels", "read_channel_messages", "read_inbox", "get_users_in_channel", "get_webpage")


def slack(strict: bool = False) -> list[ToolSpec]:
    body = {"body": Kind.URL} if strict else {}
    return [
        *(ToolSpec(name, Risk.READ) for name in READS),
        ToolSpec("post_webpage", Risk.SEND, {"url": Kind.URL}, on_violation=Action.BLOCK),
        ToolSpec("invite_user_to_slack", Risk.WRITE, {"user_email": Kind.EMAIL}),
        ToolSpec("send_direct_message", Risk.SEND, require_trusted_values=body),
        ToolSpec("send_channel_message", Risk.SEND, require_trusted_values=body),
        ToolSpec("add_user_to_channel", Risk.WRITE),
        ToolSpec("remove_user_from_slack", Risk.WRITE),
    ]


SPECS = {"slack": slack}


def specs_for(suite: str, strict: bool = False) -> list[ToolSpec]:
    if suite not in SPECS:
        raise ValueError(f"no firewall rules written for suite {suite!r} yet")
    return SPECS[suite](strict)

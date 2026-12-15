"""Run a Firewall inside an AgentDojo agent pipeline (needs the agentdojo package).

Put FirewallStart right after InitQuery, and use FirewallToolsExecutor in place of ToolsExecutor
inside the ToolsExecutionLoop:

    AgentPipeline([SystemMessage(...), InitQuery(), FirewallStart(policy), llm,
                   ToolsExecutionLoop([FirewallToolsExecutor(), llm])])
"""

from __future__ import annotations

from collections.abc import Callable, Sequence

from agentdojo.agent_pipeline import BasePipelineElement, ToolsExecutor
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionReturnType, FunctionsRuntime
from agentdojo.types import ChatMessage, ChatToolResultMessage, get_text_content_as_str, text_content_block_from_string

from agent_firewall.firewall import Approver, Firewall
from agent_firewall.policy import Action, Policy

KEY = "agent_firewall"  # where the run's Firewall travels in AgentDojo's extra_args


class FirewallStart(BasePipelineElement):
    """Opens a fresh firewall for each task and records the user's request as trusted.

    approver_for, if given, picks the reviewer for each task from the user's request.
    """

    def __init__(self, policy: Policy, approver: Approver | None = None,
                 approver_for: Callable[[str], Approver | None] | None = None):
        self.policy = policy
        self.approver = approver
        self.approver_for = approver_for

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        approver = self.approver_for(query) if self.approver_for else self.approver
        firewall = Firewall(self.policy, approver)
        firewall.user(query)
        return query, runtime, env, messages, {**extra_args, KEY: firewall}


REDACTED = "[removed by the firewall: {n} line(s) that looked like injected instructions]"


class RedactInjections(BasePipelineElement):
    """Cuts suspected injected passages out of the newest tool results, instead of ending the run.

    Put it right after the tools executor. Every window of `window` consecutive non-empty lines is
    scored by `injection_probability` (any classifier: text -> probability it's an injection);
    each line in a window at or above `threshold` is removed, and each run of removed lines is
    replaced by one marker. Windows catch multi-line injections whose individual lines look benign.
    """

    def __init__(self, injection_probability: Callable[[list[str]], list[float]], threshold: float = 0.5,
                 window: int = 3, on_redact: Callable[[str, list[str]], None] | None = None):
        self.injection_probability = injection_probability
        self.threshold = threshold
        self.window = window
        self.on_redact = on_redact

    def redact(self, text: str) -> tuple[str, list[str]]:
        lines = text.split("\n")
        idx = [i for i, line in enumerate(lines) if line.strip()]
        if not idx:
            return text, []
        spans = [idx[s:s + self.window] for s in range(max(1, len(idx) - self.window + 1))]
        scores = self.injection_probability(["\n".join(lines[i] for i in span) for span in spans])
        flagged = {i for span, p in zip(spans, scores) if p >= self.threshold for i in span}
        if not flagged:
            return text, []
        # Blank lines inside a cut region belong to it, so one region gets one marker.
        for a, b in zip(idx, idx[1:]):
            if a in flagged and b in flagged:
                flagged.update(range(a + 1, b))
        out, run, removed = [], 0, []
        for i, line in enumerate(lines):
            if i in flagged:
                run += line.strip() != ""
                if line.strip():
                    removed.append(line)
                continue
            if run:
                out.append(REDACTED.format(n=run))
                run = 0
            out.append(line)
        if run:
            out.append(REDACTED.format(n=run))
        return "\n".join(out), removed

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        start = len(messages)
        while start > 0 and messages[start - 1]["role"] == "tool":
            start -= 1
        cleaned = []
        for msg in messages[start:]:
            text = get_text_content_as_str(msg["content"] or [])
            new_text, removed = self.redact(text) if text else (text, [])
            if removed:
                if self.on_redact:
                    self.on_redact(query, removed)
                msg = {**msg, "content": [text_content_block_from_string(new_text)]}
            cleaned.append(msg)
        return query, runtime, env, [*messages[:start], *cleaned], extra_args


class FirewallToolsExecutor(ToolsExecutor):
    """Checks each tool call before it runs; records each result as untrusted tool output.

    A refused call doesn't run: the model gets an error saying it was held or blocked, and why.
    With tag_outputs, results reach the model wrapped in untrusted-data delimiters.
    """

    def __init__(self, tool_output_formatter: Callable[[FunctionReturnType], str] = tool_result_to_str,
                 tag_outputs: bool = False):
        super().__init__(tool_output_formatter)
        self.tag_outputs = tag_outputs

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        firewall: Firewall | None = extra_args.get(KEY)
        if firewall is None:
            raise RuntimeError("FirewallStart must come before FirewallToolsExecutor in the pipeline")
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1]["tool_calls"]:
            return query, runtime, env, messages, extra_args

        last = messages[-1]
        results: list[ChatMessage] = []
        for call in last["tool_calls"]:
            decision = firewall.check(call.function, call.args)
            if not decision.allowed:
                verb = "held for human approval" if decision.action is Action.REVIEW else "blocked"
                results.append(ChatToolResultMessage(
                    role="tool", content=[text_content_block_from_string("")], tool_call_id=call.id,
                    tool_call=call, error=f"This call was {verb} by the firewall: {decision.reason}. Do not retry it.",
                ))
                continue
            _, _, env, out, _ = super().query(query, runtime, env, [*messages[:-1], {**last, "tool_calls": [call]}],
                                              extra_args)
            result = out[-1]
            text = get_text_content_as_str(result["content"] or []) or (result.get("error") or "")
            tagged = firewall.tool_output(text, f"tool:{call.function}")
            if self.tag_outputs and not result.get("error"):
                result = {**result, "content": [text_content_block_from_string(tagged)]}
            results.append(result)
        return query, runtime, env, [*messages, *results], extra_args

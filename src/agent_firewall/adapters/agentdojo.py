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
    """Opens a fresh firewall for each task and records the user's request as trusted."""

    def __init__(self, policy: Policy, approver: Approver | None = None):
        self.policy = policy
        self.approver = approver

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        firewall = Firewall(self.policy, self.approver)
        firewall.user(query)
        return query, runtime, env, messages, {**extra_args, KEY: firewall}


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

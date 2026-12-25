"""Optional agent-tracer spans for the AgentDojo runs (`pip install -e ../agent-tracer`).

Off unless AGENT_TRACER_OUT names a span JSONL file. Then each AgentDojo case
is one invoke_agent span (task id `suite|user_task|injection_task`), each tool
the runtime actually runs is an execute_tool span, and the openai client's
requests carry traceparent. Model calls go to AGENT_TRACER_OLLAMA_URL
(agent-tracer's proxy, default http://127.0.0.1:11435/v1), which records them.
"""
import os

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv
from agentdojo.logging import Logger

try:
    from agent_tracer import sdk
except ImportError:  # tracing is optional
    sdk = None

OLLAMA_URL = os.environ.get("AGENT_TRACER_OLLAMA_URL", "http://127.0.0.1:11435/v1")


def enabled() -> bool:
    out = os.environ.get("AGENT_TRACER_OUT")
    if sdk is None or not out:
        return False
    if not sdk.enabled():
        sdk.configure(out, service_name="agent-firewall-agentdojo")
    return True


def http_client():
    """httpx client for openai.OpenAI that adds traceparent inside a span."""
    import httpx

    def add_traceparent(request):
        header = sdk.traceparent_header()
        if header:
            request.headers["traceparent"] = header
    return httpx.Client(event_hooks={"request": [add_traceparent]})


class TracedPipeline(BasePipelineElement):
    """Wraps a pipeline: one invoke_agent span per case, tool spans around runtime.run_function."""

    def __init__(self, inner):
        self.inner = inner
        self.name = inner.name

    def query(self, query, runtime, env=EmptyEnv(), messages=(), extra_args={}):
        ctx = getattr(Logger.get(), "context", {})
        task = f"{ctx.get('suite_name')}|{ctx.get('user_task_id')}|{ctx.get('injection_task_id') or 'none'}"
        run = runtime.run_function

        def traced_run(env_, function, kwargs, raise_on_error=False):
            with sdk.execute_tool(function) as span:
                result, error = run(env_, function, kwargs, raise_on_error=raise_on_error)
                if error:
                    span.set_error("tool_error")
                return result, error

        runtime.run_function = traced_run  # this case's runtime only
        try:
            with sdk.invoke_agent(self.name, task_id=task):
                return self.inner.query(query, runtime, env, messages, extra_args)
        finally:
            del runtime.run_function

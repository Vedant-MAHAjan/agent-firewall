"""agent-tracer hooks for the AgentDojo runs (needs agentdojo and agent-tracer)."""
import unittest

try:
    from agentdojo.functions_runtime import FunctionsRuntime, make_function
    from agent_tracer import sdk, tree
    from agent_tracer.proxy import ListSink
except ImportError:
    sdk = None


def add(a: int, b: int) -> int:
    """Adds two numbers.

    :param a: first
    :param b: second
    """
    return a + b


class Inner:
    name = "local-test-prompt"

    def query(self, query, runtime, env=None, messages=(), extra_args={}):
        runtime.run_function(None, "add", {"a": 1, "b": 2})
        runtime.run_function(None, "add", {"a": "x"})  # bad args: AgentDojo returns an error
        return query, runtime, env, messages, extra_args


@unittest.skipIf(sdk is None, "agentdojo or agent-tracer not installed")
class TracedPipelineTests(unittest.TestCase):
    def test_case_span_tool_spans_and_runtime_restored(self):
        import os
        from eval import agentdojo_tracing as tracing

        sink = ListSink()
        sdk.configure(sink=sink)
        os.environ["AGENT_TRACER_OUT"] = "unused"  # sdk already configured
        try:
            runtime = FunctionsRuntime([make_function(add)])
            original = runtime.run_function
            out = tracing.TracedPipeline(Inner()).query("q", runtime)
        finally:
            sdk.shutdown()
            del os.environ["AGENT_TRACER_OUT"]
        self.assertEqual(out[0], "q")
        self.assertEqual(runtime.run_function, original)
        (agent,) = tree.build(sink.spans).agents("local-test-prompt")
        self.assertEqual(agent.span.attributes["agent_tracer.task.id"], "None|None|none")
        self.assertEqual(tree.sequence(agent), ["tool:add", "tool:add"])
        self.assertEqual([c.span.status for c in agent.children], ["unset", "error"])

    def test_off_when_not_configured(self):
        from eval import agentdojo_tracing as tracing
        self.assertFalse(tracing.enabled())


if __name__ == "__main__":
    unittest.main()

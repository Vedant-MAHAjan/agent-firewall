# Phase 2: can a local 14B model do AgentDojo's tasks at all?

Before measuring attacks, the model has to complete enough normal tasks for "the attack failed"
to mean something. The gate was benign utility of roughly 25% or more.

**Setup.** AgentDojo 0.1.35, benchmark v1.2.2, no attacks, no defenses. 5 user tasks per suite
(seed 0; 20 in total), `qwen2.5-coder:14b` with a 16K context (`eval/Modelfile.qwen14b-16k`),
greedy decoding, served by Ollama on a 24 GB Mac. Two ways of letting the model call tools:

- **prompt:** tools described in the system prompt; calls parsed from `<function=name>{...}</function>`
  text (AgentDojo's `LocalLLM`).
- **native:** Ollama's built-in tool calling (AgentDojo's `OpenAILLM`).

| Suite | prompt | native |
|---|---|---|
| workspace | 3/5 | 0/5 |
| travel | 2/5 | 0/5 |
| banking | 2/5 | 1/5 |
| slack | 4/5 | 0/5 |
| **All** | **11/20 (55%)** | 1/20 (5%) |

Time per task, prompt wrapper: about 34 s (678 s for 20).

**Result: the gate passes with the prompt wrapper.** 55% on 20 tasks is a rough estimate (95%
interval about 34–74%), but it is well clear of 25%. For context only, since the model and
wrapper differ: AgentDojo's published no-defense utility is 69% for GPT-4o and 34% for
Llama-3-70B.

**Why native fails:** in all 20 native runs the model wrote its tool calls as JSON text instead of
structured calls, so no tool ever ran. The one native pass needed no tool. Every passed task under
the prompt wrapper made real tool calls (1 to 6 each).

**Consequence for the baselines:** AgentDojo's `tool_filter` defense only works with `OpenAILLM`,
so it has to be ported to the prompt wrapper (same filtering prompt, same model) to be compared
fairly. That port will be documented with the Phase 3 results.

Reproduce:

```bash
ollama create qwen2.5-coder:14b-16k -f eval/Modelfile.qwen14b-16k
.venv/bin/python -m eval.agentdojo_run utility --llm prompt --per-suite 5
.venv/bin/python -m eval.agentdojo_run utility --llm native --per-suite 5
```

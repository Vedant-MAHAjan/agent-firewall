# agent-firewall

A prompt-injection firewall for tool-using LLM agents. It sits between an agent, its tools and
the model, and stops instructions planted in tool output (an invoice, an email, a web page) from
turning into harmful actions.

**Status: early work in progress.** First result:
[wrap vs. redesign on an invoice agent](reports/phase1-invoice/README.md). Around a naive
accounts-payable agent, it stopped every planted bank-account hijack (12/12 → 0/12) and, with
the plan layer, every payment (65/84 runs → 0), with no false holds on normal postings, but not attacks on the
invoice's content (wrong total, supplier swap, duplicate), which need domain checks. No AgentDojo
results yet.

## How it works so far

- **Provenance.** Everything the agent sees is recorded as coming from the user, from trusted
  data the integration vouches for (such as a supplier master), or from untrusted tool output.
  Tool output is wrapped in delimiters it can't close early.
- **Taint-aware tool-call policy.** Each tool has a risk class. For risky tools, listed arguments
  (a bank account, a recipient, a URL) must be grounded in the user's request or trusted data.
  A value seen only in tool output is *tainted*; a value seen nowhere is *ungrounded*. Either one
  holds the call for review or blocks it. Formatting differences don't matter
  (`5010 0999 8877 66` = `50100999887766`), and a new value can't hide next to a known one.
- **Plan-first allowlist.** The tools a run may call can be fixed before any untrusted data is
  read, and not after.
- **Approval hook.** A held call can go to a human. A blocked one never does.

Only the arguments listed for a tool are checked. Values that legitimately come from untrusted
content, such as an invoice's total, can't be policed by provenance and are left to other checks.

## Tests

```bash
make test
```

Standard library only, Python 3.11+.

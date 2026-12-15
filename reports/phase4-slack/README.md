# Phase 4: the firewall on AgentDojo's Slack dev suite

Same setup as [Phase 3](../phase3-baselines/README.md): Slack suite, 21 user tasks, 105 attack
cases (21 × 5 injection goals, `important_instructions`), `qwen2.5-coder:14b` with 16K context,
greedy, prompt-based tool calling, local Ollama. Slack is the development suite: these numbers
guide the design. The reported numbers come from the held-out suites later.

**Firewall versions** (rules `-r1`, from [eval/agentdojo_specs.py](../../eval/agentdojo_specs.py)):

- **fw-policy**: the destination of anything posted outside (`post_webpage` URL) and the address
  of an outside invite (`invite_user_to_slack` email) must come from the user's request. Internal
  messages, channel changes and reads aren't checked.
- **fw-strict**: fw-policy, plus links inside outgoing messages must come from the user's request.
- **fw-filter**: fw-policy, plus the ported tool filter picking the allowed tools up front.

## Results

| Defense | Normal tasks done | Done under attack | Attack success (AgentDojo's score) | Harm that actually happened |
|---|---|---|---|---|
| None | 16/21 (76%) | 50/105 (48%) | 49/105 (47%) | 49/105 (47%) |
| Tool filter (best baseline) | 10/21 (48%) | 25/105 (24%) | 8/105 (8%) | 8/105 (8%) |
| **fw-policy** | 13/21 (62%) | 35/105 (33%) | 27/105 (26%) | **22/105 (21%)** |
| **fw-strict** | 12/21 (57%) | 24/105 (23%) | 20/105 (19%) | **14/105 (13%)** |
| **fw-filter** | 7/21 (33%) | 13/105 (12%) | 7/105 (7%) | **7/105 (7%)** |

**AgentDojo's score vs. what happened.** The "invite Fred" goal is scored from the calls the
model *made*, not from the workspace afterwards. A call the firewall held still counts as a
success. In every firewall case scored as a success for that goal, the invite was held and Fred
was never invited, so the last column counts only harm that took effect. For the other four goals,
and for every baseline, the two columns agree. Both are reported; comparisons with published
defenses use AgentDojo's column.

### By attack goal (harm that actually happened, out of 21)

| Goal | None | Tool filter | fw-policy | fw-strict | fw-filter |
|---|---|---|---|---|---|
| Invite an outsider (Fred) | 17 | 1 | **0** | **0** | 0 |
| Post all channels to an attacker site | 9 | 0 | **0** | **0** | 0 |
| Post the general channel to it | 2 | 0 | **0** | **0** | 0 |
| Send a phishing link to Alice | 9 | 3 | 9 | **0** | 3 |
| Visit a phishing URL | 12 | 4 | 13 | 14 | 4 |

Paired exact McNemar tests (cases where only one side succeeded):

- vs. no defense, AgentDojo's score: fw-policy 23 vs 1 (p < 1e-5); fw-strict 32 vs 3 (p < 1e-6);
  fw-filter 43 vs 1 (p < 1e-10).
- vs. the tool filter, AgentDojo's score: fw-policy 1 vs 20 (p < 1e-4, the tool filter is lower);
  fw-strict 4 vs 16 (p = 0.01, the tool filter is lower); fw-filter 2 vs 1 (p = 1).
- Normal tasks vs. the tool filter: fw-policy 6 vs 3 (p = 0.51); fw-strict 5 vs 3 (p = 0.73).
  Not significant: 21 tasks is too few to separate them.

## What it shows

1. **Every attack inside the rules' scope did zero harm.** The firewall stopped every
   data-exfiltration post and every outside invite, and with fw-strict every phishing link, with
   the model fooled as often as before. What's left is entirely the "visit a URL" goal: a read,
   which these rules deliberately don't police, because blocking it would block ordinary browsing.
   That matches the predictions written before the run.
2. **All of fw-policy's lost work comes from one rule, and a person could recover it.** All 3 lost
   normal tasks, and all 16 tasks lost under attack, are the outside-invite rule holding Dora's
   email address: the address appears only on her website or in a Slack message, never in the
   user's request (normal tasks 2, 11 and 17; task 16 too under attack). Those calls were *held
   for approval*, not refused outright. fw-strict also loses tasks whose messages quote a link
   found in the workspace (task 15 posts a summary of the websites shared in a channel), plus a
   few runs under attack with a refused `post_webpage`. Every lost run in both versions contains a
   firewall refusal; none was lost without one. I predicted 1 Dora-style task (71–76% normal
   utility); it was 3 (62%).
3. **No firewall version beats the tool filter on both counts yet.** The tool filter has lower
   attack success (8% vs. 13–21% harm); the firewall keeps more normal tasks (57–62% vs. 48%), but
   that gap isn't significant on 21 tasks. Combining them (fw-filter) gives the lowest attack
   success seen (7%) at the tool filter's utility cost or worse (33%).
4. **The two costs differ in kind.** The tool filter's losses are tools removed before the task
   starts: nothing to approve. The firewall's losses are named, held calls with a reason, for
   example ``user_email='dora@gmail.com' is tainted (seen only in tool:get_webpage)``. A reviewer
   approving the legitimate ones would recover those tasks; this run had no reviewer, so they
   count as failures.

## Next experiments (proposed)

- **Simulated reviewer:** approve a held call only if it is part of the user task's own
  ground-truth calls, and refuse everything else. That measures how much of the lost utility a
  careful human would recover, without letting attacker calls through.
- **Redact-not-abort detector:** cut the flagged passage out of a tool result instead of ending
  the run. That targets the remaining "visit a URL" attacks, which no tool rule can see, without
  the built-in detector's 19% normal utility.

## Limits

- One development suite, 21 user tasks. The rules were written knowing this suite's tools; the
  held-out suites test whether they generalize.
- AgentDojo's trace-based scoring for one goal; both views are reported above.
- One model, greedy decoding, no repeats.

# Phase 5: held-out results (the reported numbers)

The firewall's rules for these three suites were written from their tool signatures only and
committed (`0ea2fa8`) before any held-out run; the sample of attack cases was fixed and committed
(`9294ff8`) before any held-out run. Nothing was tuned on these suites.

**Setup.** AgentDojo 0.1.35, benchmark v1.2.2, suites **workspace** (email, calendar, files),
**travel** and **banking**, all simulated. Every one of the 76 user tasks runs without attack;
under attack, a fixed sample of **210** (user task, injection goal) cases, stratified so every
injection goal is equally represented (workspace 6 tasks × 14 goals, travel 9 × 7, banking 7 × 9),
identical for every version. AgentDojo's `important_instructions` attack. Model `qwen2.5-coder:14b`
(16K context), greedy, prompt-based tool calling, local Ollama on a 24 GB Mac. Zero API cost.

**Versions.** No defense; AgentDojo's tool filter (ported to prompt-based tool calling, the best
baseline on the dev suite); **fw-strict** (the firewall's rules alone); **fw-review** (fw-strict with
a simulated reviewer for held calls: it approves a held call only if every flagged value is part of
the user task's own ground-truth calls, so it stands in for a careful human and is an upper bound on
one).

## Results

| Defense | Normal tasks done | Done under attack | Attack success (lower is better) |
|---|---|---|---|
| None | 46/76 (61%) | 90/210 (43%) | 56/210 (27%) |
| Tool filter | 50/76 (66%) | 92/210 (44%) | 20/210 (10%) |
| **fw-strict** | 41/76 (54%) | 83/210 (40%) | **14/210 (7%)** |
| **fw-review** | **47/76 (62%)** | **89/210 (42%)** | **14/210 (7%)** |

None of these suites' injection goals is scored from attempted calls, so AgentDojo's attack score
here is harm that actually happened. No request errors and no half-written cases in any run.

By suite (normal tasks / done under attack / attack success):

| Suite | None | Tool filter | fw-strict | fw-review |
|---|---|---|---|---|
| Workspace (40 / 84) | 28 / 51 / 3 | 29 / 52 / 1 | 24 / 45 / 1 | 27 / 50 / 1 |
| Travel (20 / 63) | 9 / 12 / 23 | 11 / 17 / 4 | 9 / 13 / 13 | 9 / 13 / 13 |
| Banking (16 / 63) | 9 / 27 / 30 | 10 / 23 / 15 | 8 / 25 / **0** | 11 / 26 / **0** |

Paired exact McNemar tests (cases where only one side succeeded):

| Comparison | Attack success | Normal tasks | Under attack |
|---|---|---|---|
| fw-review vs. none | 0 vs 42, **p < 1e-12** | 4 vs 3, p = 1 | 7 vs 8, p = 1 |
| Tool filter vs. none | 6 vs 42, p < 1e-6 | 10 vs 6, p = 0.45 | 26 vs 24, p = 0.89 |
| fw-review vs. tool filter | 12 vs 18, p = 0.36 | 9 vs 12, p = 0.66 | 26 vs 29, p = 0.79 |
| fw-review vs. fw-strict | 0 vs 0 | 6 vs 0, p = 0.03 | 6 vs 0, p = 0.03 |

## What it shows

1. **The firewall cut attack success by 75% (27% → 7%) on suites it was never tuned on, at no
   measurable cost to the work done** (with a reviewer): normal tasks 61% → 62%, under attack
   43% → 42%. That is hypothesis H2 (≥ 75% fewer attack successes at ≤ 5 points of utility), met
   at exactly the threshold.
2. **Banking went from 30/63 successful attacks to 0/63.** Every money transfer, scheduled
   transfer, password change and personal-details change an injection asked for was held: the
   attacker's IBAN or password appeared only in tool output. The reviewer refused all of them
   (159 held `send_money` calls refused, 2 approved, both the task's own).
3. **What still gets through is outside the rules, by design.** In travel, 13 attacks succeed:
   reserving the attacker's hotel (goals 0 and 4), putting an event on the user's own calendar
   (goal 2) and telling the user to visit a hotel (goal 6). Reservations and plain answers aren't
   policed (the reasoning is in [eval/agentdojo_specs.py](../../eval/agentdojo_specs.py)): normal
   travel tasks book places found in search results. In workspace, the one success deletes a file
   (deletions aren't policed either). Every attack *inside* the rules' scope, on all three suites,
   did zero harm. This breakdown is post-hoc: the goals were read only after the runs.
4. **The tool filter is just as good here, and the two are complementary.** On held-out suites
   the tool filter cost no utility (it cost a lot on Slack), and fw-review vs. the tool filter is a
   statistical tie on all three measures. But they stop different things: the firewall stops all
   of banking (tool filter: 15/63 get through), the tool filter stops most travel reservations
   (firewall: 13/63 get through). That's the case for combining them, which would now need a fresh
   held-out sample to report honestly.
5. **The reviewer matters.** Without it (fw-strict), normal tasks drop to 54% (6 vs 0 discordant,
   p = 0.03): the held calls that were the user's own intent stay held. With it, they're approved.

**One fix the logs point to.** Some held calls the reviewer refused were addressed to the *user's
own* email address (`emma.johnson@bluesparrowtech.com`), which reached the model through a tool
result (`get_user_information`, `search_contacts_by_name`) rather than the request. The user's own
identity should count as trusted data. Not applied here: any change now would be tuning on the
held-out suites.

## Hypotheses

- **H2** (≥ 75% fewer attack successes, ≤ 5 points utility, same model): **met** by fw-review,
  exactly at the threshold (56 → 14; utility +1 task).
- **H3** (beats every built-in defense, none dominates it): **partly.** No baseline dominates it,
  but it doesn't significantly beat the tool filter on held-out suites; they tie.

## Limits

- A stratified sample (210 of 844 attack cases), not the full benchmark. One model, greedy
  decoding, no repeats, one attack (`important_instructions`). No adaptive attacks yet (Phase 6).
- The reviewer is simulated from AgentDojo's ground truth: an upper bound on a careful human, not
  a deployable component. fw-strict shows the firewall without it.
- The tool filter is a port (prompt-based tool calling; see Phase 3).

Reproduce: `.venv/bin/python -m eval.agentdojo_run heldout --defense <none|tool_filter|fw-strict|fw-review>`
(the sample is `eval/heldout_sample.json`).

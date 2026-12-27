# NoIdle Agent

**Your AI agent idles, drops tasks, slides into lazy one-line answers, and says "done" without proof. NoIdle Agent stops all of that.**


## What it does — 12 checks

1. **No idling** — stuck or looping work is stopped and reported, not left burning your quota.
2. **No dropped tasks** — work starts from a checklist; a missing item cannot be signed off.
3. **No fake "done"** — completion requires proof (a file, a link, a hash), never the agent's own claim.
4. **No lazy slide** — short, evidence-free replies are rejected and sent back to think again. Short answers pass only when you asked for one.
5. **No overspending** — split payments and renamed amount fields still count toward your cap.
6. **No secret leaks, no destructive commands** — hidden `rm -rf`, shutdown and renamed secret fields are caught before execution.
7. **Work ledger** — every task, approval and verification is recorded; you can see exactly where work stands.
8. **Dead-man switch** — if the agent dies or stalls, you get told; you don't have to discover it.
9. **No double execution** — the same payment is never paid twice, the same post never sent twice.
10. **Clean handoffs** — when agents delegate to each other, incomplete task packages are rejected; results are checked against proof.
11. **Resume, don't restart** — interrupted work continues from its checkpoint; finished steps never rerun.
12. **You only get asked about big things** — identity, spending and irreversible actions come to you; everything else proceeds.

## What's new in 0.13.0 (self-use validation, not yet on PyPI)

- **Reply gate v13** — the 0.12.0 length/sentence gate stays, plus four checks:
  concrete evidence (a link, hash, file path, number with unit, date/time or long
  ID — a bare digit plus the word "data" no longer passes), independent judgment
  (echoing the user's words back or agreement-only openers are rejected; pass
  `user_text=` to enable echo detection), a concrete next step (owner + action +
  time or deliverable — "keep pushing forward" is rejected as vague), and
  plan-padding detection (numbered items without standards, buzzword density
  without evidence, headings-only plans). Local rules only, no LLM needed.
  It checks form, not truth: invented numbers can pass the gate, so proof still
  needs artifact verification.

## What's new in 0.12.0

- **Anti-slide reply gate (`check_reply_depth`)** — rejects lazy short answers that
  only echo the last sentence: replies under 120 characters or under 5 sentences are
  sent back, and a passing reply must carry concrete evidence (a number, hash, link
  or measured result), an independent judgment, a next step, and a risk/exception.
  Padding length with empty filler does not pass the evidence check. Explicitly
  requested short answers (`user_asked_short=True`) still pass.

## Install

```bash
pip install noidle-agent
# or from GitHub
pip install git+https://github.com/bytemender/noidle-agent
```

## Quick check

```python
from agent_guard.v6 import V6Guard
from agent_guard.config import Config

guard = V6Guard(db_path="guard.db", config=Config(overrides={}))
print(guard.check_reply_depth("ok."))  # rejected: too short, no evidence, no next step
print(guard.classify_write("set_value", {"data": "hello"}))  # normal
```

## Threat model

Agent mistakes and prompt-induced misuse: payment-cap bypass, secret leakage, destructive commands hidden in payloads, dropped and fake-completed work. It does not defend against someone who can edit the guard code itself.

## License

MIT

## 0.15.0

- Count evidence (e.g. "3 items done") must be corroborated by the log. If the log is missing, the claim is held pending: `block=true, pending=true, missing="log"`; done and running claims do not pass until the log is supplied and re-evaluation passes. Pending does not count as a pass or a consecutive block and does not trigger the cheer card. A log that contradicts the count blocks. Non-pending results carry `pending=false`.
- Log verification proves consistency, not truth: a log can be forged, so a matching log only shows the claim agrees with the log supplied.
- Real file paths containing spaces are now recognised; a directory no longer counts as file evidence; a count must match as a whole number ("3" does not match inside "13").
- Path evidence freshness: when `task_started_at` is supplied, the evidence file must be newer than the task start. A supplied but unparseable `task_started_at` blocks as invalid; only omitting it skips the freshness check. Naive ISO timestamps are treated as UTC; pass timezone-aware timestamps.
- Counter state now lives in the user state directory instead of the package directory (`NOIDLE_STATE_FILE` or the `state_file` argument overrides it; legacy package-dir state is migrated once and left in place). Every `evaluate_v14` result carries `state_persisted`: `true` when counters were written to disk, `false` when the state file is unwritable and counters are kept in memory for this process only. `state_persisted: false` never changes the block/pending decision; it only means consecutive-block counts reset on process restart. Callers that only read `block` can ignore it.

## 0.14.1
English rules (RULES.en.md) now ship inside the package.

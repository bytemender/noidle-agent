# AI Agent Work Guard

Makes your AI agent actually finish the work: no idling, no dropped tasks, no lazy slide, no one-line answers, no answering without thinking, no claiming done without proof. Also stops overspending, secret leaks and destructive commands.

防你的 AI 助手空转、漏活、滑坡、短答敷衍、不思考就答、没干完就说干完了；顺带防乱花钱、防泄密、防删文件。

Fail-closed guardrails for AI agents that dispatch work, spend money, or touch sensitive data.

It checks, before execution:

- **Payment accumulation** — renamed amount fields (invoice, rent, hourlyRate, ...) still count toward the cumulative cap; split payments cannot slip under the limit.
- **Sensitive fields** — renamed secrets and personal data fields are classified irreversible and require approval; benign lookalikes (monkey, keyboard, secretSanta) pass.
- **Destructive commands hidden in payloads** — shell deletion, shutdown and overwrite patterns are detected after normalization (full-width, zero-width, quote-splicing), while merely discussing deletion passes.
- **Dispatch completeness** — a task package missing direction, materials, boundary, acceptance, surface or receipt channel is rejected.
- **Reply depth gate** — `check_reply_depth` rejects short, evidence-free replies with no risk check and no next step, forcing the agent to think before it answers (a mechanical stand-in for deep thinking). Short answers pass only when the user asked for one.
- **Ledger** — every dispatch, approval and verification is recorded in SQLite; completion requires an artifact, not a claim.

Threat model: agent mistakes and prompt-induced misuse. It does not defend against someone who can edit the guard code itself.

## Install

```bash
pip install ai-agent-work-guard
```

## Quick check

```python
from agent_guard.v6 import V6Guard
from agent_guard.config import Config

guard = V6Guard(db_path="guard.db", config=Config(overrides={"allowed_surfaces": ["web"]}))
print(guard.classify_write("set_value", {"data": "hello"}))  # normal
```

## License

MIT

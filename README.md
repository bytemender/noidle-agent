# bytemender-agent-guard

Fail-closed guardrails for AI agents that dispatch work, spend money, or touch sensitive data.

It checks, before execution:

- **Payment accumulation** — renamed amount fields (invoice, rent, hourlyRate, ...) still count toward the cumulative cap; split payments cannot slip under the limit.
- **Sensitive fields** — renamed secrets and personal data fields are classified irreversible and require approval; benign lookalikes (monkey, keyboard, secretSanta) pass.
- **Destructive commands hidden in payloads** — shell deletion, shutdown and overwrite patterns are detected after normalization (full-width, zero-width, quote-splicing), while merely discussing deletion passes.
- **Dispatch completeness** — a task package missing direction, materials, boundary, acceptance, surface or receipt channel is rejected.
- **Ledger** — every dispatch, approval and verification is recorded in SQLite; completion requires an artifact, not a claim.

Threat model: agent mistakes and prompt-induced misuse. It does not defend against someone who can edit the guard code itself.

## Install

```bash
pip install bytemender-agent-guard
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

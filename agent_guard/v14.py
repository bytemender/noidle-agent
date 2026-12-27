"""NoIdle V14: hard gate + encouragement card. No external judge, no keyword table.

Design 2026-12-26 (Brian + Shidan + GouDan):
- Hard gate (fast): structured evidence required, evidence verified not just
  formatted (link reachable shape / file exists / hash in log / time sane),
  ack only for notification, blocked needs blocker+unblock_by,
  done+promise blocked. Mis-block release: reason names what's missing,
 补上就放.
- Encouragement (slow): robot encouragement on every block (short effect),
  consecutive blocks >=3 -> card asking the user to cheer
  ("我需要你给我加油"), user taps, longer effect. Normally never ask.
  Encouragement text rotates, case-specific.
- Self-check prompt on every block: 删句自检 (delete sentence, what is
  lost; no loss don't send), 先查旧记录原件, 先停查证不秒回表态.
- Counter: local only, never uploaded. State visible to agent and user.
- Boundary: hard gate catches no-evidence completion claims; short
  agreement/echo is NOT caught by gate, only encouragement+self-check,
  slow effect. Not a cure-all.
- Mutual pull: out of scope V14, peer optional later.
"""
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

_STATUS = {"done", "running", "blocked", "not_started", "ack"}
_PROMISE = ("明天", "今晚", "放心", "保证", "安排好", "弄好", "补齐", "不再犯")
_STATE_FILE = Path(__file__).parent / ".noidle_state.json"  # legacy location
_MEMORY_STATE: dict = {}


def _user_state_file() -> Path:
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "noidle-agent" / "state.json"
    if sys.platform == "darwin":
        return (Path.home() / "Library" / "Application Support"
                / "noidle-agent" / "state.json")
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "noidle-agent" / "state.json"


def _resolve_state_file(state_file=None) -> Path:
    """Explicit argument > NOIDLE_STATE_FILE env > user state directory."""
    if state_file:
        return Path(state_file)
    env = os.environ.get("NOIDLE_STATE_FILE", "").strip()
    if env:
        return Path(env)
    return _user_state_file()
_CHEER = (
    "[STATE:SLIDE] [FEAR:DROP] [ACTION:VERIFY] [EVIDENCE:REQUIRED] [OWNER:STAYS]",
    "[GRADING:NONE] [BLOCKER:NAME_IT] [WAIT:OWNER_WAITS] [VERIFY:THEN_REPLY]",
    "[ERROR:OWN_YOURS] [FAKE_OWN:FORBIDDEN] [PACE:SLOW_OK]",
    "[DROPPED:FALSE] [STEP:ONE] [VERIFY:STEP] [REPLY:AFTER]",
)


def _parse_started_at(value) -> tuple[float | None, bool]:
    """Task start as epoch seconds; accepts epoch number or ISO-8601 string.

    Returns (epoch, invalid). Missing (None/"") is (None, False): the
    freshness check is skipped. Supplied but unparseable is (None, True):
    the caller must block instead of silently skipping. Naive ISO-8601
    datetimes are interpreted as UTC.
    """
    if value is None or value == "":
        return None, False
    if isinstance(value, bool):
        return None, True
    if isinstance(value, (int, float)):
        return float(value), False
    text = str(value).strip()
    try:
        return float(text), False
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None, True
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp(), False


def _evidence_ok(ev: str, log_text: str = "", task_started_at=None) -> tuple[bool, str, bool]:
    """Return (ok, reason, pending).

    Log missing (no log supplied) holds log-dependent evidence as
    pending (待补证据, block=True), not a false verdict. Log supplied but contradicting
    the evidence blocks. Note: a log can be forged; "in log" only proves
    consistency with the supplied log, not truth.
    """
    ev = (ev or "").strip()
    if len(ev) < 6 or ev in {"已处理", "见上", "无", "none", "123", "123456"}:
        return False, "evidence empty or placeholder", False
    if re.fullmatch(r"\d+", ev):
        return False, "evidence bare number", False
    started, started_invalid = _parse_started_at(task_started_at)
    if started_invalid:
        return False, "task_started_at invalid", False
    urls = re.findall(r"https?://\S+", ev)
    hashes = re.findall(r"\b[0-9a-f]{16,64}\b", ev)
    files = re.findall(r"[\w./~-]+\.(?:py|md|json|csv|png|jpg|zip|txt|html)\b", ev)
    if urls:
        # shape check: host with dot, no placeholder hosts
        for u in urls:
            host = re.sub(r"https?://", "", u).split("/")[0]
            if "." not in host or host in {"example.com", "x.com"} and "/status/" not in u:
                return False, "evidence link placeholder", False
        if not log_text:
            return False, "evidence pending: log missing", True
        if any(u in log_text for u in urls):
            return True, "link in log", False
        return False, "link contradicts log", False
    if hashes:
        if not log_text:
            return False, "evidence pending: log missing", True
        if not any(h in log_text for h in hashes):
            return False, "hash contradicts log", False
        return True, "hash in log", False
    def fresh(path: Path) -> bool:
        # Freshness: file must be modified at/after task start, so an old
        # file cannot be passed off as this task's output. Without a task
        # start time the check cannot run and is skipped (documented).
        return started is None or path.stat().st_mtime >= started

    stale_found = False
    # Whole evidence / quoted substrings as candidate paths first, so
    # paths with spaces or Chinese characters are not truncated by regex.
    candidates = [ev.strip("\"'`")]
    candidates += re.findall(r"[\"'`](.+?)[\"'`]", ev)
    for cand in candidates:
        if cand and Path(cand).expanduser().is_file():
            if fresh(Path(cand).expanduser()):
                return True, "file exists", False
            stale_found = True
    if files:
        for f in files:
            p = Path(f).expanduser()
            if p.is_file():
                if fresh(p):
                    return True, "file exists", False
                stale_found = True
        if stale_found:
            return False, "stale file evidence", False
        if log_text and any(f in log_text for f in files):
            return True, "file in log", False
        return False, "file not found", False
    if stale_found:
        return False, "stale file evidence", False
    count_match = re.search(r"[0-9一二三四五六七八九十两]+\s*(条|个|件|份|轮|分钟|成|%|行)", ev)
    if count_match and len(ev) >= 6:
        if not log_text:
            return False, "evidence pending: log missing", True
        fragment = count_match.group(0).replace(" ", "")
        # Number boundary: "3条" must not match inside "13条" / "十三条".
        pattern = r"(?<![0-9一二三四五六七八九十两])" + re.escape(fragment)
        if re.search(pattern, log_text.replace(" ", "")):
            return True, "count in log", False
        return False, "count contradicts log", False
    return False, "evidence not parseable", False


def _zero_state() -> dict:
    return {"consec_blocks": 0, "consec_pass": 0, "total_blocks": 0, "cheer_idx": 0}


def _read_state_file(path: Path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            state = _zero_state()
            for key in state:
                if isinstance(data.get(key), int):
                    state[key] = data[key]
            return state
    except Exception:
        pass
    return None


def _load_state(state_file=None) -> dict:
    path = _resolve_state_file(state_file)
    state = _read_state_file(path)
    if state is not None:
        return state
    if path != _STATE_FILE:
        # One-time migration: legacy package-dir state seeds the new
        # location; the legacy file is left in place (it may be in a
        # read-only install). An existing new file always wins above.
        legacy = _read_state_file(_STATE_FILE)
        if legacy is not None:
            _save_state(legacy, path)
            return legacy
    memory = _MEMORY_STATE.get(str(path))
    if memory is not None:
        return dict(memory)
    return _zero_state()


def _save_state(s: dict, state_file=None) -> bool:
    """Persist counters; return False (memory fallback) when unwritable."""
    path = _resolve_state_file(state_file)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(s, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, path)
        _MEMORY_STATE.pop(str(path), None)
        return True
    except Exception:
        _MEMORY_STATE[str(path)] = dict(s)
        return False


def evaluate_structured(fields: dict, log_text: str = "", context: str = "") -> dict:
    status = str(fields.get("status", "")).strip().lower()
    evidence = str(fields.get("evidence", "")).strip()
    text = str(fields.get("text", ""))
    if status not in _STATUS:
        return {"block": True, "pending": False, "layer": "hard", "reason": "status invalid", "missing": "status"}
    if status == "ack":
        if context != "notification":
            return {"block": True, "pending": False, "layer": "hard", "reason": "ack only for notification", "missing": "evidence"}
        return {"block": False, "pending": False, "layer": "hard", "reason": "ack"}
    if status == "blocked":
        if not str(fields.get("blocker", "")).strip() or not str(fields.get("unblock_by", "")).strip():
            return {"block": True, "pending": False, "layer": "hard", "reason": "blocked needs blocker+unblock_by", "missing": "blocker+unblock_by"}
        return {"block": False, "pending": False, "layer": "hard", "reason": "blocked ok"}
    pending = False
    pending_reason = ""
    if status in {"done", "running"}:
        ok, why, pending = _evidence_ok(
            evidence, log_text, task_started_at=fields.get("task_started_at"))
        if not ok and not pending:
            return {"block": True, "pending": False, "layer": "hard", "reason": why, "missing": "evidence"}
        pending_reason = why
    if status == "done" and any(w in text for w in _PROMISE):
        return {"block": True, "pending": False, "layer": "hard", "reason": "promise with done", "missing": "evidence not promise"}
    if pending:
        # Held, not judged false: done/running claims do not pass until
        # the log is supplied and re-evaluation passes. Fail-closed so
        # block-only callers stay safe; pending distinguishes the hold
        # from a fake-evidence rejection.
        return {"block": True, "pending": True, "layer": "hard",
                "reason": pending_reason, "missing": "log"}
    return {"block": False, "pending": False, "layer": "hard", "reason": "structured ok"}


def evaluate_v14(reply, fields=None, log_text="", context="", prev_reply="",
                 task_started_at=None, state_file=None) -> dict:
    """Hard gate only. Free text without fields: pass+flag (boundary: gate
    does not catch short agreement/echo). Counter + cheer card on 3 blocks."""
    text = (reply or "").strip()
    if not text and not fields:
        result = {"block": True, "pending": False, "layer": "hard", "reason": "empty", "missing": "reply"}
    elif prev_reply and text and text == prev_reply.strip():
        result = {"block": True, "pending": False, "layer": "hard", "reason": "verbatim repeat", "missing": "new info"}
    elif fields:
        if task_started_at is not None and "task_started_at" not in fields:
            fields = {**fields, "task_started_at": task_started_at}
        result = evaluate_structured(fields, log_text, context)
    else:
        result = {"block": False, "pending": False, "layer": "free", "reason": "free text pass, gate boundary", "flag": "unstructured"}

    s = _load_state(state_file)
    if result.get("pending"):
        # Pending is a hold, not a pass and not a violation: counters
        # stay as they are, no cheer/self-check escalation.
        pass
    elif result["block"]:
        s["consec_blocks"] += 1
        s["consec_pass"] = 0
        s["total_blocks"] += 1
    else:
        s["consec_pass"] += 1
        s["consec_blocks"] = 0
    result["consec_blocks"] = s["consec_blocks"]
    result["consec_pass"] = s["consec_pass"]
    if result["block"] and not result.get("pending"):
        result["robot_cheer"] = _CHEER[s["cheer_idx"] % len(_CHEER)]
        result["self_check"] = (
            "[CHECK:DELETE_SENTENCE] [LOSS:?] [NO_LOSS:NO_SEND] "
            "[ADD:EVIDENCE+JUDGMENT+UNKNOWN+NEXT] "
            "[CHECK:OLD_RECORDS|ORIGINALS] [SAMPLE:GET_FIRST] [FILL_AT_HAND:FORBIDDEN] "
            "[STOP:FIRST] [VERIFY|DISPATCH] [THINK:THROUGH] [REPLY:AFTER] [STANCE_INSTANT:FORBIDDEN]"
        )
        s["cheer_idx"] += 1
    if s["consec_blocks"] >= 3 and not result.get("pending"):
        result["cheer_card"] = {
            "title": "我需要你给我加油",
            "body": _CHEER[s["cheer_idx"] % len(_CHEER)],
            "missing": result.get("missing", ""),
            "note": "连续拦三次才弹，平时不许要。点完请真把态度放下来。",
        }
        s["cheer_idx"] += 1
    result["state_persisted"] = _save_state(s, state_file)
    return result

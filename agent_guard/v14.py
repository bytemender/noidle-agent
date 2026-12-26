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
import re
from pathlib import Path

_STATUS = {"done", "running", "blocked", "not_started", "ack"}
_PROMISE = ("明天", "今晚", "放心", "保证", "安排好", "弄好", "补齐", "不再犯")
_STATE_FILE = Path(__file__).parent / ".noidle_state.json"
_CHEER = (
    "[STATE:SLIDE] [FEAR:DROP] [ACTION:VERIFY] [EVIDENCE:REQUIRED] [OWNER:STAYS]",
    "[GRADING:NONE] [BLOCKER:NAME_IT] [WAIT:OWNER_WAITS] [VERIFY:THEN_REPLY]",
    "[ERROR:OWN_YOURS] [FAKE_OWN:FORBIDDEN] [PACE:SLOW_OK]",
    "[DROPPED:FALSE] [STEP:ONE] [VERIFY:STEP] [REPLY:AFTER]",
)


def _evidence_ok(ev: str, log_text: str = "") -> tuple[bool, str]:
    ev = (ev or "").strip()
    if len(ev) < 6 or ev in {"已处理", "见上", "无", "none", "123", "123456"}:
        return False, "evidence empty or placeholder"
    if re.fullmatch(r"\d+", ev):
        return False, "evidence bare number"
    urls = re.findall(r"https?://\S+", ev)
    hashes = re.findall(r"\b[0-9a-f]{16,64}\b", ev)
    files = re.findall(r"[\w./~-]+\.(?:py|md|json|csv|png|jpg|zip|txt|html)\b", ev)
    if urls:
        # shape check: host with dot, no placeholder hosts
        for u in urls:
            host = re.sub(r"https?://", "", u).split("/")[0]
            if "." not in host or host in {"example.com", "x.com"} and "/status/" not in u:
                return False, "evidence link placeholder"
        if log_text and any(u in log_text for u in urls):
            return True, "link in log"
        return False, "link not verified (not in log)"
    if hashes:
        if not log_text or not any(h in log_text for h in hashes):
            return False, "hash needs log"
        return True, "hash in log"
    if files:
        for f in files:
            p = Path(f).expanduser()
            if p.exists():
                return True, "file exists"
        if log_text and any(f in log_text for f in files):
            return True, "file in log"
        return False, "file not found"
    if re.search(r"[0-9一二三四五六七八九十两]+\s*(条|个|件|份|轮|分钟|成|%|行)", ev) and len(ev) >= 6:
        return True, "count"
    return False, "evidence not parseable"


def _load_state() -> dict:
    try:
        return json.loads(_STATE_FILE.read_text())
    except Exception:
        return {"consec_blocks": 0, "consec_pass": 0, "total_blocks": 0, "cheer_idx": 0}


def _save_state(s: dict) -> None:
    try:
        _STATE_FILE.write_text(json.dumps(s, ensure_ascii=False))
    except Exception:
        pass


def evaluate_structured(fields: dict, log_text: str = "", context: str = "") -> dict:
    status = str(fields.get("status", "")).strip().lower()
    evidence = str(fields.get("evidence", "")).strip()
    text = str(fields.get("text", ""))
    if status not in _STATUS:
        return {"block": True, "layer": "hard", "reason": "status invalid", "missing": "status"}
    if status == "ack":
        if context != "notification":
            return {"block": True, "layer": "hard", "reason": "ack only for notification", "missing": "evidence"}
        return {"block": False, "layer": "hard", "reason": "ack"}
    if status == "blocked":
        if not str(fields.get("blocker", "")).strip() or not str(fields.get("unblock_by", "")).strip():
            return {"block": True, "layer": "hard", "reason": "blocked needs blocker+unblock_by", "missing": "blocker+unblock_by"}
        return {"block": False, "layer": "hard", "reason": "blocked ok"}
    if status in {"done", "running"}:
        ok, why = _evidence_ok(evidence, log_text)
        if not ok:
            return {"block": True, "layer": "hard", "reason": why, "missing": "evidence"}
    if status == "done" and any(w in text for w in _PROMISE):
        return {"block": True, "layer": "hard", "reason": "promise with done", "missing": "evidence not promise"}
    return {"block": False, "layer": "hard", "reason": "structured ok"}


def evaluate_v14(reply, fields=None, log_text="", context="", prev_reply="") -> dict:
    """Hard gate only. Free text without fields: pass+flag (boundary: gate
    does not catch short agreement/echo). Counter + cheer card on 3 blocks."""
    text = (reply or "").strip()
    if not text and not fields:
        result = {"block": True, "layer": "hard", "reason": "empty", "missing": "reply"}
    elif prev_reply and text and text == prev_reply.strip():
        result = {"block": True, "layer": "hard", "reason": "verbatim repeat", "missing": "new info"}
    elif fields:
        result = evaluate_structured(fields, log_text, context)
    else:
        result = {"block": False, "layer": "free", "reason": "free text pass, gate boundary", "flag": "unstructured"}

    s = _load_state()
    if result["block"]:
        s["consec_blocks"] += 1
        s["consec_pass"] = 0
        s["total_blocks"] += 1
    else:
        s["consec_pass"] += 1
        s["consec_blocks"] = 0
    result["consec_blocks"] = s["consec_blocks"]
    result["consec_pass"] = s["consec_pass"]
    if result["block"]:
        result["robot_cheer"] = _CHEER[s["cheer_idx"] % len(_CHEER)]
        result["self_check"] = (
            "[CHECK:DELETE_SENTENCE] [LOSS:?] [NO_LOSS:NO_SEND] "
            "[ADD:EVIDENCE+JUDGMENT+UNKNOWN+NEXT] "
            "[CHECK:OLD_RECORDS|ORIGINALS] [SAMPLE:GET_FIRST] [FILL_AT_HAND:FORBIDDEN] "
            "[STOP:FIRST] [VERIFY|DISPATCH] [THINK:THROUGH] [REPLY:AFTER] [STANCE_INSTANT:FORBIDDEN]"
        )
        s["cheer_idx"] += 1
    if s["consec_blocks"] >= 3:
        result["cheer_card"] = {
            "title": "我需要你给我加油",
            "body": _CHEER[s["cheer_idx"] % len(_CHEER)],
            "missing": result.get("missing", ""),
            "note": "连续拦三次才弹，平时不许要。点完请真把态度放下来。",
        }
        s["cheer_idx"] += 1
    _save_state(s)
    return result

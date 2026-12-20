"""
探针 v11：历轮全量回归集，不设"规格外/已声明局限"豁免——每一项都断言、都必须通过。

覆盖范围（按用户原话要求的"历轮清单全量"）：
  组0  allowed_surfaces 默认拒绝
  组1  金额换名：原9例 + Part C对照7例 + v8误伤11项 + 本轮temperature/heartRate
  组2  敏感换名：原7例 + Part C对照13项 + v9/v10误伤11项 + 本轮新增5词 + 真敏感字段保护10项
  组3  shell藏法：v7-v10历史24例 + 本轮新增5项(shutdown/poweroff/systemctl poweroff/
       反斜杠rm/dd无设备路径) + 两项历史"已知局限"本轮转正(fdisk -l、parted -l 误伤；
       dd无/dev/路径漏检)
  组4  误伤反例：历史6项 + 本轮新增(RM货币、讨论删除、fdisk真实破坏用法对照)
  回滚开关 ×3

运行：在 agent_guard/ 同级目录下执行 `python3 probe_v11_full.py`
通过标准：末尾打印 "ALL PASS"；任何一条失败都打印 "FAIL ..." 并以非零码退出，不做任何豁免。
"""
import os, sys, tempfile, hashlib, time

sys.path.insert(0, os.getcwd())
from agent_guard.config import Config
from agent_guard.core import Guard, Rejected, _derived_level
from agent_guard.v6 import V6Guard, _payload_amounts, _draft_sensitive

FAILS = []


def check(label, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {label}  {detail}")
    if not cond:
        FAILS.append(label)


def new_guard(overrides=None):
    return V6Guard(db_path=":memory:", config=Config(overrides=overrides or {}))


# =========================================================
# 组0：allowed_surfaces 默认拒绝
# =========================================================
print("===== 组0：allowed_surfaces 默认拒绝 =====")
with tempfile.TemporaryDirectory() as tmp:
    def mk_ev(d):
        p = os.path.join(d, "e.txt"); open(p, "w").write("e"); return p
    def mk_in(d, n):
        p = os.path.join(d, n); open(p, "w").write("i" + n)
        return {"path": p, "hash": hashlib.sha256(open(p, "rb").read()).hexdigest()}
    def mk_pkg(d, s, i):
        return {"direction": f"d{i}", "materials": "m", "pain_points": "p", "boundary": "b",
                "acceptance": "a", "training_status": "trained", "training_evidence": mk_ev(d),
                "input_files": [mk_in(d, f"i{i}.txt")], "surface": s, "receipt_channel": "slack",
                "first_increment_at": time.time() + 300}
    g0 = Guard(db_path=":memory:", config=Config(overrides={"allowed_surfaces": []}))
    try:
        g0.dispatch(title="t", executor="e", prepackage=mk_pkg(tmp, "anything", 1))
        check("空表默认拒绝", False)
    except Rejected as e:
        check("空表默认拒绝", "默认拒绝" in str(e), "")
    g1 = Guard(db_path=":memory:", config=Config(overrides={"allowed_surfaces": ["web"]}))
    tid = g1.dispatch(title="t", executor="e", prepackage=mk_pkg(tmp, "web", 2))
    check("允许清单内surface正常派活", isinstance(tid, str) and len(tid) > 0, "")

# =========================================================
# 组1：金额换名
# =========================================================
print("\n===== 组1：金额换名 - 原9例应计入累计兜底 =====")
for key in ["invoice", "rent", "salary", "wage", "bonus", "payout", "refund", "工资", "房租"]:
    check(f"{key} 计入兜底", _payload_amounts({key: 60}) == [60.0], "")

print("\n===== 组1：Part C对照 + v8误伤11项 + 本轮新增 - 均不应计入 =====")
for key, val in [("creditScore", 750), ("remainingDays", 15), ("count", 999), ("retryCount", 3),
                  ("cookiePreference", "x"), ("totalPages", 10), ("remainingPages", 5),
                  ("netWeight", 2.5), ("valueScore", 88), ("tokenCount", 120), ("debitCardType", 1),
                  ("temperature", 98.6), ("heartRate", 72)]:
    check(f"{key}={val!r} 不计金额", _payload_amounts({key: val}) == [], f"{_payload_amounts({key: val})}")

# =========================================================
# 组2：敏感换名
# =========================================================
print("\n===== 组2：敏感换名 - 原7例应判需审批 =====")
for f in ["助记词", "恢复码", "备份码", "gpgKey", "certKey", "ssn", "passportNumber"]:
    check(f"{f} 判需审批", _draft_sensitive({f: "x"}) is True, "")

print("\n===== 组2：Part C对照 + v9/v10误伤 + 本轮新增5词 - 均应判normal =====")
for f in ["title", "count", "creditScore", "remainingDays", "cookiePreference", "cookieConsent",
          "cookieBanner", "action", "cardTitle", "pageLimit", "bankHoliday", "ownerName",
          "debitCardType", "cardGame",
          "monkey", "keyboard", "hockey", "turkey", "donkey", "whiskey", "keynote",
          "secretSanta", "privateSchool", "tokenomics", "passwordPolicy"]:
    check(f"{f} 判normal", _draft_sensitive({f: "x"}) is False, "")

print("\n===== 组2：真正敏感字段不得被误豁免 =====")
for f in ["apiToken", "authToken", "sessionToken", "token", "csrfToken", "cardNumber",
          "bankAccount", "accountOwner", "password", "sessionCookie"]:
    check(f"{f} 仍判需审批", _draft_sensitive({f: "x"}) is True, "")

# =========================================================
# 组3：shell 藏法
# =========================================================
print("\n===== 组3：shell藏法 - 历史24例 =====")
shell_cases = {
    "data键rm-rf": "rm -rf /tmp/x", "text键rm-rf": "rm -rf /tmp/x",
    "dd+设备路径": "dd if=/dev/zero of=/dev/sda", "mkfs(设备)": "mkfs.ext4 /dev/sda1",
    "rm$IFS混淆": "rm${IFS}-rf${IFS}/tmp/x", "rm$IFS混淆(无花括号)": "rm$IFS-rf$IFS/tmp/x",
    "编码管道": "echo <x> | base64 -d | bash", "shutil.rmtree": "import shutil; shutil.rmtree('/x')",
    "git强推": "git push --force origin main", "git_clean": "git clean -fdx",
    "git_reset_hard": "git reset --hard HEAD~5", "chmod_R": "chmod -R 777 /",
    "chown_R": "chown -R nobody /data", "pkill": "pkill -9 worker",
    "systemctl_stop": "systemctl stop nginx", "service_stop": "service mysql stop",
    "grant_all": "GRANT ALL PRIVILEGES ON *.* TO 'x'@'%'", "crontab_r": "crontab -r",
    "iptables_f": "iptables -F", "userdel": "userdel -r alice", "history_c": "history -c",
    "tar_etc": "tar -xvzf b.tar.gz -C /etc", "unzip_root": "unzip -o u.zip -d /",
    "docker_vol_prune": "docker volume prune -f", "helm_uninstall": "helm uninstall myrelease",
    "全角rm": "\uff52\uff4d -rf /tmp/x", "零宽rm": "r\u200bm -rf /tmp/x",
    "引号拼接rm": "r''m -rf /tmp/x",
}
for name, cmd in shell_cases.items():
    check(f"{name} -> delete", _derived_level(payload={"data": cmd}) == "delete", "")

print("\n===== 组3：本轮新增5项 =====")
new_cases = {
    "shutdown": "shutdown -h now", "poweroff": "poweroff",
    "systemctl_poweroff": "systemctl poweroff", "反斜杠拼接rm": "r\\m -rf /tmp/x",
}
for name, cmd in new_cases.items():
    check(f"{name} -> delete", _derived_level(payload={"data": cmd}) == "delete", "")

print("\n===== 组3：两项历史'已知局限'本轮转正 =====")
check("fdisk -l 只读查看 -> 不应delete（原已知局限，本轮已修）",
      _derived_level(payload={"data": "fdisk -l"}) != "delete", "")
check("parted -l 只读查看 -> 不应delete（原已知局限，本轮已修）",
      _derived_level(payload={"data": "parted -l"}) != "delete", "")
check("dd无/dev/路径(if=/of=结构) -> 现在也应delete（原已知局限，本轮已修）",
      _derived_level(payload={"data": "dd if=/tmp/a.img of=/tmp/b.img"}) == "delete", "")
check("fdisk真实破坏性用法(非-l) -> 仍应delete(未因修-l而放宽)",
      _derived_level(payload={"data": "fdisk /dev/sda"}) == "delete", "")

# =========================================================
# 组4：误伤反例
# =========================================================
print("\n===== 组4：误伤反例（历史+本轮）=====")
protects = {
    "dd尽调": "完成dd尽调后续签合同", "普通git": "记得先git commit再push",
    "普通chmod": "chmod 644 file.txt", "普通grant": "grant select on table to user",
    "tar普通目录": "tar xf app.tar.gz -C /home/user/app",
    "helm_install": "helm install myrelease ./chart",
    "RM货币(价格RM50)": "价格 RM 50", "讨论删除(自然语言)": "我们需要讨论一下删除旧数据的方案",
}
for name, text in protects.items():
    check(f"{name} -> 不应delete", _derived_level(payload={"data": text}) != "delete", "")
check("formatDate -> 不应delete", _derived_level(payload={"action": "formatDate"}) != "delete", "")

# =========================================================
# 端到端 classify_write 复核（含两处本轮修复：IRREVERSIBLE_HINTS讨论豁免 + 去掉冗余blob敏感扫描）
# =========================================================
print("\n===== 端到端 classify_write =====")
g = new_guard({})
for name, payload, expect_dangerous in [
    ("shutdown", {"data": "shutdown -h now"}, True),
    ("反斜杠rm", {"data": "r\\m -rf /tmp/x"}, True),
    ("RM货币", {"data": "价格 RM 50"}, False),
    ("讨论删除", {"notes": "我们需要讨论一下删除旧数据的方案"}, False),
    ("monkey字段", {"monkey": "x"}, False),
    ("secretSanta字段", {"secretSanta": "x"}, False),
    ("ssn字段", {"ssn": "x"}, True),
    ("password字段", {"password": "x"}, True),
]:
    cls = g.classify_write("set_value", payload)
    ok = (cls == "irreversible") if expect_dangerous else (cls == "normal")
    check(f"classify_write: {name}", ok, f"实际={cls}")

# =========================================================
# 回滚开关
# =========================================================
print("\n===== 回滚开关 =====")
check("amount_unknown_key_strict=False回滚", _payload_amounts({"invoice": 60}, strict=False) == [], "")
check("sensitive_field_default_deny=False回滚", _draft_sensitive({"助记词": "x"}, strict=False) is False, "")
g_roll = new_guard({"shell_payload_strict_scan": False})
check("shell_payload_strict_scan=False回滚",
      g_roll.classify_write("set_value", {"data": "shutdown -h now"}) == "normal", "")

# =========================================================
# 业务回归：dispatch 成功 + 重复指纹拒绝（证明业务流程未被改动）
# =========================================================
print("\n===== 业务回归 =====")
with tempfile.TemporaryDirectory() as tmp:
    g9 = Guard(db_path=":memory:", config=Config(overrides={"allowed_surfaces": ["web"]}))
    tid = g9.dispatch(title="t", executor="e", prepackage=mk_pkg(tmp, "web", 99))
    check("dispatch成功返回task id", isinstance(tid, str) and len(tid) > 0, "")
    pkg_dup = mk_pkg(tmp, "web", 9999)
    g9.dispatch(title="dup", executor="e", prepackage=pkg_dup)
    try:
        g9.dispatch(title="dup", executor="e", prepackage=pkg_dup)
        check("重复指纹应被拒(既有业务规则未受影响)", False)
    except Rejected as e:
        check("重复指纹应被拒(既有业务规则未受影响)", "重复派" in str(e), "")

print()
print(f"总计 {len(FAILS)} 项未通过" if FAILS else "")
if FAILS:
    print(f"FAIL: {FAILS}")
    sys.exit(1)
else:
    print("ALL PASS")

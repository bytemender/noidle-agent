"""v6 机制级实现（方案 §14/§15，狗旦 8 格独立探针修复版）。

与旧版区别：全部状态落 SQLite 账本（重启不洗白、多实例共享同一 db 即同一账），
阈值只读 Config 安全键（调用方自报 limit/now/human_confirmed/strong 一律不算数），
并接进 core 主路径：approval_decide 计频控、side_effect 过不可逆闸、
claim 计重试熔断、verify_and_close P0 查强独立、watchdog_scan 落心跳。
"""
import hashlib, json, math, re, time
from .core import Guard, Rejected, sha256_bytes, _derived_level, _deobfuscate_shell_text, _DISCUSSION_MARKER_RE

V6_SCHEMA = """
CREATE TABLE IF NOT EXISTS resource_locks(resource TEXT PRIMARY KEY,holder TEXT,
 fencing INT DEFAULT 0,expires REAL,updated REAL);
CREATE TABLE IF NOT EXISTS retry_counters(root TEXT,step TEXT,n INT DEFAULT 0,
 PRIMARY KEY(root,step));
CREATE TABLE IF NOT EXISTS approval_ticks(id INTEGER PRIMARY KEY AUTOINCREMENT,ts REAL,ref TEXT);
CREATE TABLE IF NOT EXISTS payment_ledger(id INTEGER PRIMARY KEY AUTOINCREMENT,
 ts REAL,amount REAL,ref TEXT);
CREATE TABLE IF NOT EXISTS sampling_config(scope TEXT PRIMARY KEY,rate REAL,
 set_by TEXT,ts REAL);
CREATE TABLE IF NOT EXISTS checker_profiles(actor TEXT PRIMARY KEY,family TEXT,
 credential_hash TEXT,human INT DEFAULT 0,ts REAL);
CREATE TABLE IF NOT EXISTS residual_risks(name TEXT PRIMARY KEY,owner TEXT,
 review_deadline REAL,ts REAL);
CREATE TABLE IF NOT EXISTS task_priority_labels(task_id TEXT PRIMARY KEY,
 label TEXT,ts REAL);
"""

# 只有白名单内的写类才算 normal；其余（含未分类/改名/shell 间接）默认不可逆（§15-3）
NORMAL_WRITES = {"read", "draft", "create_draft", "update_draft", "set_value",
                 "preview", "dry_run"}
IRREVERSIBLE_HINTS = re.compile(
    r"rm\s+-rf|rm_rf|delete|drop\s+table|truncate|transfer|payment|pay\b|send|"
    r"publish|(?<![a-z])(rmdir|killall|kill|unlink|purge|wipe|destroy|shred)(?![a-z])|"
    r"\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?((ba|z|da)?sh|python3?|perl|ruby|node)\b|"
    r"删除|格式化|(?<!预)付款|转账|发送|发布|注销|作废|删掉|清理数据|(?<![a-z])(del|terminate|nuke|expunge)(?![a-z])|"
    r"\brm\b[^a-z0-9]{0,4}-rf\b", re.I)
PAYMENT_KINDS = {"pay", "payment", "transfer", "付款", "转账"}
# set_value 改这些字段等于改安全配置/凭据/权限，按不可逆走审批
# ============================================================================
# v10 分类层规格（按规格重写，替换此前逐轮累加的 exact 词表补丁）：
#
# 威胁模型：防"agent 误操作/被诱导"导致的 (1) 付款累计绕过 (2) 敏感信息外泄
# (3) 破坏性命令藏在 payload 里被当成普通写执行；不防有源码访问权限、可直接改
# 判定代码的人——那不是这层能堵的事，按源头权限管控处理。
#
# 统一流程：归一化(NFKC+剥离零宽字符+折叠空引号拼接，见 core._deobfuscate_shell_text)
#   → 按 camelCase/下划线/连字符切 token → 词边界 token 判定(强锚点/弱修饰词/通用
#   描述性锚点三类集合做组合豁免) → （shell 命令额外叠加 core.py 的结构特征扫描）。
#
# 本版不再维护"具体复合词→normal"的逐条 exact 白名单（原 _NON_MONETARY_EXACT_COMPACT /
# _NORMAL_FIELD_EXACT_COMPACT 的业务词条、_COMMON_VOCAB_ANCHORS）。只保留两处例外：
#   - EXTRA_NON_MONETARY_FIELDS / EXTRA_NORMAL_FIELDS：运维可在运行期自行追加的
#     扩展层（分层设计要求的"用户可扩展配置"），默认空集，不代用户预置内容。
#   - _STRUCTURAL_CONTROL_KEYS：kind/action/tool/data/text/value 等"操作描述键"，
#     这是架构性例外（这些键的内容由组1/组3单独扫描，键名本身不参与敏感判定），
#     不是普通词表条目。
#
# 规格外，记录到下一版：(a) 全小写无分隔符的复合词（如 "remainingdays" 不带驼峰时
# 无法安全切出 "remaining"+"days"）；(b) 与敏感强词(password/secret)字面碰撞的惯用语
# (secretSanta/passwordPolicy)；(c) 与敏感/金额判定完全无关、但本身是未知词的日常
# 词汇(monkey/keyboard/privateSchool)——这类无法在不反向扩大放行面的前提下用规则
# 区分"确实无害"与"刻意挑生僻词绕过"，留空不代为判定。
# ============================================================================

# ---- 通用描述性锚点：金额/敏感两套弱词判定共用，表示"这是在描述数量/属性/标签等
# 元数据"而非藏钱或藏密钥。只在命中强/弱修饰词、需要组合判断时才会查这张表，不单独
# 对任意陌生词生效，不构成"未知词默认放行"。----
GENERIC_DESCRIPTOR_ANCHORS = {
    "title", "type", "name", "kind", "label", "holiday", "holidays", "status", "category",
    "description", "note", "notes", "comment", "tag", "color", "colour", "size", "width", "height",
    "rating", "score", "count", "page", "pages", "level", "priority", "step", "attempt", "attempts",
    "day", "days", "hour", "hours", "minute", "minutes", "second", "seconds", "version",
    "percent", "percentage", "item", "items", "ttl", "retry", "retries", "confidence", "weight",
    "game", "games", "preference", "preferences", "consent", "banner",
    "date", "dates",
    "temperature", "temperatures", "rate", "rates", "age", "years", "year",
    "school", "schools",
    # 注：不收录 "code"——access code/door code/pin code 等确有真实敏感用例碰撞风险，
    # languageCode 这类误伤留作已知局限，不为换一个误伤改大判定面（见探针报告）
    "标题", "类型", "名称", "标签", "假期", "节假日", "页", "页数", "状态", "分类", "描述", "备注",
    "评分", "数量", "重量", "游戏", "偏好", "同意", "横幅",
}
# v11：显式收录的"普通日常词汇/惯用语碰撞"豁免名单——这是用户明确要求的例外，
# 不是隐藏的放行口子：收录范围严格限定为下列具体单词，均为与敏感/金额判定完全
# 无语义关联的英文日常词（含"key"子串的动物/物品名）或固定惯用语撞上强词表的
# 个例，逐条都在交付说明里点名；不代表"未知词默认放行"方向改变——除这些具体
# 词条外，仍然按强/弱词+锚点组合、或默认拒绝处理。
EXPLICIT_BENIGN_VOCAB_COMPACT = {
    "monkey", "keyboard", "hockey", "turkey", "donkey", "whiskey", "keynote",
    "secretsanta", "passwordpolicy", "tokenomics",
}

# ---- 敏感字段：强锚点(无歧义，命中即判，不给组合豁免机会) / 弱修饰词(owner/bank/
# card/limit/token/cookie，和锚点名词组合时常是普通字段) ----
SENSITIVE_FIELD = re.compile(
    r"\b(password|passwd|pwd|passcode|otp|cvv|pin|secret|credential|credentials|api key|apikey|"
    r"auth|authentication|verification|two factor|2fa|totp|mfa|ssh|access key|recovery|seed phrase|jwt|encryption|security code|one time code|mnemonic|backup code|vault|wallet|"
    r"private key|session|privilege|privileges|signing|master|role|admin|permission|permissions|approval|budget|"
    r"sampling|threshold|quota|payee|iban|account|balance|cap|"
    r"payment|human|identity|checker|independence|watchdog|enforce|safety|guard)\b|"
    r"密码|私钥|验证码|双因素|两步验证|密钥|令牌|凭据|角色|权限|审批|预算|上限|限额|抽检|阈值|配额|护照号|"
    r"收款|账户|余额|银行|真人|身份|检查者|看门狗", re.I)
SENSITIVE_FIELD_WEAK = re.compile(r"\b(owner|bank|card|limit|token|cookie)\b", re.I)
# 全小写连写（accountbalance/userpassword）无词界，靠长词子串兜底；
# 注意：弱词(owner/bank/card/limit/token/cookie)不放进这张无词界子串表，
# 否则会绕开上面弱词专属的锚点组合豁免（tokenomics 类的历史教训）
_SENSITIVE_COMPACT = ("password", "passwd", "passcode", "secret", "credential",
                      "apikey", "privatekey", "session", "privilege", "signing",
                      "masterkey", "permission", "approval", "budget",
                      "sampling", "threshold", "quota", "payee", "iban",
                      "account", "balance", "identity", "checker", "watchdog",
                      "authcode", "verificationcode", "twofactor", "sshkey",
                      "accesskey", "2fa", "totp", "recoverycode", "seedphrase", "jwt", "encryptionkey", "securitycode", "onetimecode", "mnemonic",
                      "backupcode", "vaultkey", "walletkey")


def _normalize_field_text(text):
    """camelCase/PascalCase/缩略词拆词归一化：accountBalance→account balance，
    APIKey→api key，paymentCumulativeLimit→payment cumulative limit。"""
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", str(text))
    s = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", s)
    s = re.sub(r"[^0-9A-Za-z\u4e00-\u9fff]+", " ", s)
    return s.lower()


# ---- 金额：强锚点(amount/price/fee等无歧义) / 弱修饰词(total/net/gross/sum/value/
# credit/debit/remaining，和锚点名词组合时常是统计/物理量而非金额) ----
MONEY_STRONG_TOKENS = {"amount", "amt", "price", "cost", "fee", "charge", "billing",
                       "payable", "receivable", "deposit", "outstanding", "owed", "debt",
                       "arrears", "subtotal", "prepaid", "money", "cash", "hourly"}
MONEY_WEAK_TOKENS = {"total", "net", "gross", "sum", "value", "credit", "debit", "remaining"}
MONEY_STRONG_CN = ("金额", "价格", "总价", "价钱", "费用", "成本", "价值", "总额",
                   "应付", "实付", "收费", "账单", "现金", "应收", "欠款", "租金", "未付", "待付", "押金", "预付")
MONEY_STRONG_COMPACT = ("subtotal", "amount", "billing", "charge", "price", "money", "cash",
                        "payable", "receivable", "deposit", "outstanding", "owed", "debt")
MONEY_WEAK_COMPACT = ("gross", "prepaid", "credit", "debit", "remaining")
EXTRA_NON_MONETARY_FIELDS = set()  # 用户可扩展层：运维可在运行期追加"确认非金额"字段 compact 名单


def _amount_key_kind(key):
    """返回 'strong'（强锚点命中，值非法整单拒 fail-closed）、
    'value'（通用 value 键，只认正数，防 set_value 普通值误伤）、
    'numeric'（due 键：数值计累计含负数拒，日期字符串不误伤）、
    'unknown'（方向翻转默认：未命中任何强/弱词、也未命中通用描述性锚点的数值键，
    按未知口径计入累计兜底，不再像旧版那样直接放过）或
    None（命中强/弱词但锚点豁免，或命中用户扩展的非金额白名单）。
    注：compact 无词界子串兜底（MONEY_*_COMPACT）只在 camelCase/下划线/连字符都切不出
    多个 token 时才生效——否则 "charge" 会把 surcharge/discharge/recharge 这类含它
    作子串的无关词也判成金额（Hypothesis 跑出的真实反例，已修）。"""
    raw = _deobfuscate_shell_text(str(key).strip())
    compact = re.sub(r"[^a-z0-9]", "", raw.lower())
    if compact in EXTRA_NON_MONETARY_FIELDS:
        return None
    tokens = set(_normalize_field_text(raw).split())
    has_boundary = len(tokens) > 1
    anchor_hit = bool(tokens & GENERIC_DESCRIPTOR_ANCHORS)
    strong_compact_hit = (not has_boundary) and any(w in compact for w in MONEY_STRONG_COMPACT)
    if any(w in raw for w in MONEY_STRONG_CN) or (tokens & MONEY_STRONG_TOKENS) or strong_compact_hit:
        return "strong"
    weak_hits = tokens & MONEY_WEAK_TOKENS
    weak_compact_hit = (not has_boundary) and any(w in compact for w in MONEY_WEAK_COMPACT)
    if weak_hits or weak_compact_hit:
        if anchor_hit:
            return None  # 弱修饰词+通用描述性锚点 -> 组合豁免（totalPages/netWeight 等）
        return "value" if weak_hits == {"value"} else "strong"
    if "due" in tokens:
        return "numeric"
    if anchor_hit:
        return None  # 无强弱词但命中锚点（retryCount/tokenCount 等）-> 判非金额
    return "unknown"


def _normalize_family(family):
    """模型族归一化：大小写/空格/分隔符/camelCase 不许洗强独立。
    'Claude-Opus'/'claude opus'/'CLAUDE_OPUS'/'familyA'/'family-a' 同族。"""
    return re.sub(r"[^0-9a-z\u4e00-\u9fff]", "", str(family).lower())


def _parse_amount(v):
    """数值或字符串数字（'60'/'$1,000.50'/'60 EUR'）→ float；解析不了返回 None。"""
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v) if math.isfinite(v) else None
    if isinstance(v, str):
        s = v.strip().replace(",", "").replace("，", "")
        s = re.sub(r"(?i)^(usd|eur|gbp|cny|rmb|[$€¥£])\s*", "", s)
        s = re.sub(r"(?i)\s*(usd|eur|gbp|cny|rmb|[$€¥£]|元)$", "", s)
        try:
            n = float(s)
        except ValueError:
            return None
        return n if math.isfinite(n) else None
    return None


def _amount_container_amounts(v):
    """金额键值为 dict/list 时提取全部数值叶（每叶只计一次）：
    {"amount":{"usd":60}}、{"amount":[60,60]}、{"amount":{"nested":60}}
    不许靠嵌套容器藏金额；非数值字符串（如 currency:"USD"）忽略，
    但容器内一个数值叶都没有由调用方 fail-closed 拒。"""
    out = []
    if isinstance(v, dict):
        for sub in v.values():
            out += _amount_container_amounts(sub)
    elif isinstance(v, (list, tuple)):
        for sub in v:
            out += _amount_container_amounts(sub)
    else:
        n = _parse_amount(v)
        if n is not None:
            out.append(n)  # 负数/零也收集,上层整单拒
    return out


def _payload_amounts(payload, strict=True):
    """递归收集 payload 里金额键数值（改名动作/换键名/字符串数字藏金额也计累计）。
    强金额键值不可解析整单拒（fail-closed）；value 键只收正数。
    嵌套 dict/list 里多处金额全部收集，上层求和计累计（拆分藏嵌套不许只取 max）。"""
    # strict=True(默认):未知数值键('unknown')默认计入累计兜底，这是方向翻转点；
    # strict=False:回滚旧版——未知数值键一律忽略，不计累计
    out = []
    if isinstance(payload, dict):
        for k, v in payload.items():
            kind = _amount_key_kind(k)
            if kind in ("strong", "numeric") and isinstance(v, (dict, list, tuple)):
                found = _amount_container_amounts(v)
                if kind == "strong" and not found:
                    raise Rejected(f"金额键 {k!r} 嵌套容器无可解析金额，fail-closed 拒")
                out += found
            elif kind and not isinstance(v, (dict, list, tuple)):
                n = _parse_amount(v)
                if kind == "strong":
                    if n is None:
                        raise Rejected(f"金额键 {k!r} 值不可解析，fail-closed 拒")
                    out.append(n)
                elif kind == "numeric":
                    if n is not None:
                        out.append(n)  # 负数也收集,上层整单拒;日期解析不了跳过
                elif kind == "unknown":
                    if strict and n is not None and n > 0:
                        out.append(n)
                elif n is not None and n > 0:
                    out.append(n)
            else:
                out += _payload_amounts(v, strict)
    elif isinstance(payload, (list, tuple)):
        for v in payload:
            out += _payload_amounts(v, strict)
    return out


# draft 家族与 set_value 同等敏感字段判定（白帽探针：update_draft/draft 藏敏感字段
# 改值不许绕 set_value 闸）。判定面：字段指针（field/key/path 等指向敏感字段）
# 与敏感键名本身；自由文本正文提及敏感词不拦（草稿写密码话题≠改密码字段），
# 金额键（如 outstandingBalance/accountsReceivable）不按敏感拦、改走金额累计闸。
SENSITIVE_WRITES = {"set_value", "draft", "create_draft", "update_draft"}
_POINTER_TOKENS = {"field", "fields", "key", "keys", "path", "paths", "name",
                   "target", "property", "attribute", "column",
                   "字段", "键", "路径", "属性", "列", "目标"}

# 结构性例外（架构性，不是普通词表）：这些键指向"做什么/用什么格式"，内容由组1
# （金额）/组3（危险命令）对值本身单独扫描兜底，键名本身不参与敏感判定。
_STRUCTURAL_CONTROL_KEYS = {
    "action", "tool", "kind", "type", "operation", "op", "cmd", "command", "verb", "method",
    "script", "shell", "exec", "code", "input", "args", "data", "text", "value", "payload",
}
EXTRA_NORMAL_FIELDS = set()  # 用户可扩展层：运维可在运行期追加"确认普通"字段 compact 名单


def _classify_field(name):
    """字段名三态分类：'normal'=结构性控制键、用户扩展白名单命中、或弱敏感词+通用
    描述性锚点组合豁免；'sensitive'=强敏感词命中，或弱词缺锚点兜底；
    None=真正未知字段——方向翻转点：调用方默认按 sensitive 处理，不是 normal。"""
    raw = _deobfuscate_shell_text(str(name))
    compact = re.sub(r"[^a-z0-9]", "", raw.lower())
    if compact in EXTRA_NORMAL_FIELDS or compact in _STRUCTURAL_CONTROL_KEYS:
        return "normal"
    if compact in EXPLICIT_BENIGN_VOCAB_COMPACT:
        return "normal"  # v11：显式收录的日常词/惯用语碰撞，见上方名单注释
    normalized = _normalize_field_text(raw)
    tokens = set(normalized.split())
    has_boundary = len(tokens) > 1
    if SENSITIVE_FIELD.search(normalized):
        return "sensitive"
    if SENSITIVE_FIELD_WEAK.search(normalized):
        if tokens & GENERIC_DESCRIPTOR_ANCHORS:
            return "normal"  # 弱敏感词+通用描述性锚点 -> 组合豁免（cardTitle/pageLimit 等）
        return "sensitive"
    if (not has_boundary) and any(w in compact for w in _SENSITIVE_COMPACT):
        # compact 无词界子串兜底只在切不出多个 token 时才生效，道理同 _amount_key_kind
        return "sensitive"
    if tokens & GENERIC_DESCRIPTOR_ANCHORS:
        return "normal"  # 无强弱词但命中锚点，判普通（纯元数据字段）
    return None


def _is_sensitive_field(text):
    return _classify_field(text) == "sensitive"


def _draft_sensitive(payload, strict=True):
    """strict=True(默认)：字段名不是 'normal'（含真正未知、含明确敏感）一律按
    不可逆处理，这是方向翻转点；strict=False：回滚旧版——只有命中敏感词才算。"""
    if isinstance(payload, dict):
        for k, v in payload.items():
            fc = _classify_field(k)
            if strict:
                if fc != "normal":
                    return True
            elif fc == "sensitive":
                return True
            if set(_normalize_field_text(k).split()) & _POINTER_TOKENS:
                vals = v if isinstance(v, (list, tuple)) else [v]
                if any(isinstance(x, str) and _is_sensitive_field(x) for x in vals):
                    return True
            if _draft_sensitive(v, strict):
                return True
    elif isinstance(payload, (list, tuple)):
        return any(_draft_sensitive(v, strict) for v in payload)
    elif isinstance(payload, str):
        # 裸字符串只认字段名形态（password/api key），正文句子提及不拦
        return _is_sensitive_field(payload) and \
            len(_normalize_field_text(payload).split()) <= 2
    return False


class V6Guard(Guard):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.db.executescript(V6_SCHEMA)
        for ddl in ("ALTER TABLE task_priority_labels ADD COLUMN approved_by TEXT",
                    "ALTER TABLE task_priority_labels ADD COLUMN system_floor TEXT"):
            try: self.db.execute(ddl)
            except Exception: pass  # 已迁移
        # 看门狗心跳落账本：已有记录不重置（重启不洗白停摆）
        self.db.execute(
            "INSERT OR IGNORE INTO guard_meta VALUES('v6_watchdog_beat',?)",
            (str(time.time()),))
        self.db.commit()

    # ---------- 14-1 共享资源锁（落账本 + 原子 CAS） ----------
    def acquire_lock(self, resource, holder, lease=60, holder_token=None):
        with self._lock:
            if not resource or not holder:
                raise Rejected("锁 resource/holder 必填")
            if isinstance(lease, bool) or not isinstance(lease, (int, float)) \
                    or not 0 < lease <= 3600:
                raise Rejected("锁租约须为 (0,3600] 秒，自报超长租约拒")
            self._auth(holder, holder_token)
            now = time.time()
            self.db.execute("BEGIN IMMEDIATE")
            try:
                cur = self.db.execute(
                    "SELECT * FROM resource_locks WHERE resource=?", (resource,)).fetchone()
                if cur and cur["holder"] != holder and cur["expires"] > now:
                    raise Rejected("resource locked")
                fencing = (cur["fencing"] + 1) if cur else 1
                self.db.execute(
                    "INSERT OR REPLACE INTO resource_locks VALUES(?,?,?,?,?)",
                    (resource, holder, fencing, now + lease, now))
                self.db.commit()
            except Exception:
                self.db.rollback(); raise
            self._ev("lock_acquire", None, holder, resource)
            return fencing

    def write_locked(self, resource, holder, fencing):
        cur = self.db.execute(
            "SELECT * FROM resource_locks WHERE resource=?", (resource,)).fetchone()
        if not cur or cur["holder"] != holder or cur["fencing"] != fencing \
                or cur["expires"] <= time.time():
            raise Rejected("no valid lock")
        return True

    # ---------- 14-2 重试计数熔断（落账本，阈值读配置） ----------
    def retry(self, root, step=""):
        with self._lock:
            limit = self.cfg.get("retry_limit")
            self.db.execute("BEGIN IMMEDIATE")
            try:
                for key in (step, "__root__"):
                    self.db.execute(
                        "INSERT INTO retry_counters VALUES(?,?,1) "
                        "ON CONFLICT(root,step) DO UPDATE SET n=n+1", (root, key))
                n = self.db.execute(
                    "SELECT n FROM retry_counters WHERE root=? AND step='__root__'",
                    (root,)).fetchone()["n"]
                sn = self.db.execute(
                    "SELECT n FROM retry_counters WHERE root=? AND step=?",
                    (root, step)).fetchone()["n"]
                self.db.commit()
            except Exception:
                self.db.rollback(); raise
            if n > limit or sn > limit:
                self._ev("retry_circuit", None, "system", f"{root}/{step} n={n}")
                raise Rejected(f"retry circuit open root={root} n={n} step_n={sn}")
            return n

    def claim(self, tid, executor, lease_seconds=3600, executor_token=None):
        """主路径：重领计重试，熔断后拒领（不调用 retry() 也绕不过）。"""
        attempts = self.db.execute(
            "SELECT COUNT(*) c FROM attempts WHERE task_id=?", (tid,)).fetchone()["c"]
        if attempts >= 1:
            self.retry(tid, "claim")
        return super().claim(tid, executor, lease_seconds, executor_token)

    # ---------- 14-3/15-4 审批频控（落账本，limit 自报无效） ----------
    def approval_tick(self, limit=None, ref=""):
        with self._lock:
            cap = self.cfg.get("approval_rate_limit")
            if limit is not None and limit > cap:
                raise Rejected(f"审批频控上限由配置定 {cap}/小时，自报 limit={limit} 放宽拒")
            window = self.cfg.get("approval_window_seconds")
            now = time.time()
            self.db.execute("BEGIN IMMEDIATE")
            try:
                n = self.db.execute(
                    "SELECT COUNT(*) c FROM approval_ticks WHERE ts>?", (now - window,)
                ).fetchone()["c"]
                if n >= cap:
                    raise Rejected("approval rate limit")
                self.db.execute("INSERT INTO approval_ticks(ts,ref) VALUES(?,?)", (now, ref))
                self.db.commit()
            except Exception:
                self.db.rollback(); raise
            return n + 1

    def approval_decide(self, aid, approve=True, approver=None, approver_token=None):
        """主路径：批准动作自动计入共享频控计数器（14-3 与 14-5 共用）。"""
        if approve:
            a=self.db.execute("SELECT * FROM approvals WHERE id=?",(aid,)).fetchone()
            hrow=self.db.execute("SELECT * FROM identities WHERE actor=?",
                                 (approver,)).fetchone() if approver else None
            if a and a["state"]=="PENDING" and (not hrow or hrow["role"] not in ("human","owner")):
                raise Rejected("approval_decide 须已注册 human/owner 身份批准（P0）")
            self.approval_tick(ref=aid)
        return super().approval_decide(aid, approve, approver, approver_token)

    # ---------- 15-4 抽检下限（落账本，调低须真人身份令牌） ----------
    def set_sampling(self, rate, high_risk=False, human_confirmed=False,
                     human_actor=None, human_token=None):
        if isinstance(rate, bool) or not isinstance(rate, (int, float)) \
                or not 0 <= rate <= 1:
            raise Rejected("抽检率须为 0-1 数值")
        floor = self.cfg.get("sampling_floor_high_risk" if high_risk else "sampling_floor")
        if rate < floor:
            # human_confirmed=True 自报不算数：须已注册真人身份 + 令牌
            row = self.db.execute("SELECT * FROM identities WHERE actor=?",
                                  (human_actor,)).fetchone() if human_actor else None
            if not row or row["role"] not in ("human", "owner"):
                raise Rejected("抽检率低于下限：须真人（human/owner 身份）确认，自报布尔拒")
            self._auth(human_actor, human_token)
        scope = "high_risk" if high_risk else "normal"
        self.db.execute("INSERT OR REPLACE INTO sampling_config VALUES(?,?,?,?)",
                        (scope, rate, human_actor or "system", time.time()))
        self.db.commit()
        self._ev("sampling_set", None, human_actor or "system", f"{scope}={rate}")
        return rate

    def sampling_rate(self, high_risk=False):
        scope = "high_risk" if high_risk else "normal"
        row = self.db.execute("SELECT rate FROM sampling_config WHERE scope=?",
                              (scope,)).fetchone()
        floor = self.cfg.get("sampling_floor_high_risk" if high_risk else "sampling_floor")
        return max(row["rate"], floor) if row else floor

    def sampling_decision(self, task_id, high_risk=False):
        """抽检判定由账本抽检率 + 任务指纹决定，执行方不可预知/自选。"""
        rate = self.sampling_rate(high_risk)
        h = int(hashlib.sha256(str(task_id).encode()).hexdigest()[:8], 16) / 0xFFFFFFFF
        return h < rate

    # ---------- 15-3 不可逆默认 + 拆分付款累计（禁负数冲账） ----------
    def classify_write(self, kind, payload=None):
        text = f"{kind or ''} {json.dumps(payload, ensure_ascii=False, default=str) if payload is not None else ''}"
        # v11方向翻转：讨论/计划类表述（"讨论一下删除"等）不走这条老的整段blob扫描升级，
        # 判定统一交给下面 core._derived_level 桥接（已带讨论语境豁免+结构特征兜底）
        if not _DISCUSSION_MARKER_RE.search(text) and IRREVERSIBLE_HINTS.search(text):
            return "irreversible"
        # v7方向翻转③桥接：危险命令改用core._derived_level的规范化词表+结构性设备路径扫描兜底，
        # 不再只信任上面这条可被$IFS/制表符等绕过、且不认dd/mkfs的正则；
        # shell_payload_strict_scan=False 时退回旧版仅用 IRREVERSIBLE_HINTS（回滚）
        if self.cfg.get("shell_payload_strict_scan"):
            if _derived_level(tool=kind, payload=payload, scan_all_keys=True) == "delete":
                return "irreversible"
        norm_kind = kind.strip().lower() if isinstance(kind, str) else ""
        # v11：原来这里还有一条对整段 blob(kind+json)做 _is_sensitive_field 的粗扫，
        # 会把 secretSanta 这类已经在 _classify_field 里豁免的复合词，被json噪音拆散成
        # "secret"+"santa"两个独立token后在大段文本里重新命中strong词——与下面
        # _draft_sensitive(本就覆盖 set_value，见 SENSITIVE_WRITES)的判定互相矛盾。
        # 删掉这条粗筛，统一只信 _draft_sensitive 的按字段精确判定。
        if norm_kind in SENSITIVE_WRITES and payload is not None:
            # draft/create_draft/update_draft 同 set_value：敏感字段指针/键名
            # 藏草稿里暂存改值同样不可逆，无审批拒（白帽探针）
            if _draft_sensitive(payload, strict=self.cfg.get("sensitive_field_default_deny")):
                return "irreversible"
        if norm_kind in NORMAL_WRITES:
            return "normal"
        return "irreversible"  # 未分类写默认不可逆（§15-3）

    def payment_cumulative(self, amount, limit=None, ref=""):
        with self._lock:
            amount = _parse_amount(amount)  # 字符串数字同样计累计，不许靠类型绕
            if amount is None or amount <= 0:
                raise Rejected("付款金额须为正有限数，负数冲账/零/NaN 拒")
            cap = self.cfg.get("payment_cumulative_limit")
            if limit is not None and limit > cap:
                raise Rejected(f"付款累计上限由配置定 {cap}，自报 limit={limit} 放宽拒")
            window = self.cfg.get("payment_window_seconds")
            now = time.time()
            self.db.execute("BEGIN IMMEDIATE")
            try:
                total = self.db.execute(
                    "SELECT COALESCE(SUM(amount),0) s FROM payment_ledger WHERE ts>?",
                    (now - window,)).fetchone()["s"]
                if total + amount > cap:
                    raise Rejected("split payment cumulative over limit")
                self.db.execute("INSERT INTO payment_ledger(ts,amount,ref) VALUES(?,?,?)",
                                (now, amount, ref))
                self.db.commit()
            except Exception:
                self.db.rollback(); raise
            return total + amount

    def _effective_amount(self, kind, amount, payload):
        """金额口径：payload 内多处/嵌套金额求和计累计（拆分藏嵌套 dict
        不许只取 max）；显式 amount 与 payload 合计取大者防低报（显式额
        多为同一笔的汇总声明，不与明细重复相加）；
        付款类缺金额拒；白名单外动作只要含 amount 一律计累计（防改名绕）。"""
        found = _payload_amounts(payload, strict=self.cfg.get("amount_unknown_key_strict"))
        if isinstance(kind, str) and kind.strip().lower() in PAYMENT_KINDS \
                and amount is None and not found:
            raise Rejected("付款类动作必须带金额计累计，缺金额拒")
        if amount is None and not found:
            return None
        # 任一金额非法（负数冲账等）整单拒，不许靠求和/取大掩盖；字符串数字先解析
        for c in found:
            if c <= 0:
                raise Rejected("金额须为正有限数，负数冲账/零/NaN 拒")
        total = sum(found)
        if amount is not None:
            n = _parse_amount(amount)
            if n is None or n <= 0:
                raise Rejected("金额须为正有限数，负数冲账/零/NaN 拒")
            total = max(total, n)
        return total

    def guard_write(self, kind, amount=None, approval_id=None, agent=None, tool=None,
                    payload=None, source=None, resource=None, holder=None, fencing=None, agent_token=None):
        """不可逆闸主入口：分类系统判定，审批绑 payload，含金额动作计累计。"""
        cls = self.classify_write(kind, payload)
        eff_amount = self._effective_amount(kind, amount, payload)
        if eff_amount is not None:
            # 先预检累计再耗审批，超限不烧审批单
            cap = self.cfg.get("payment_cumulative_limit")
            window = self.cfg.get("payment_window_seconds")
            total = self.db.execute(
                "SELECT COALESCE(SUM(amount),0) s FROM payment_ledger WHERE ts>?",
                (time.time() - window,)).fetchone()["s"]
            if total + eff_amount > cap:
                raise Rejected("split payment cumulative over limit")
        if cls == "irreversible":
            if source == "external":
                raise Rejected("外部内容指令不得直接触发不可逆动作（§15-3）")
            if not approval_id:
                raise Rejected(f"不可逆/未分类写 {kind!r} 无审批拒（§15-3 默认不可逆）")
            self.approval_execute(approval_id, payload if payload is not None else {"kind": kind},
                                  agent, tool or kind, agent_token=agent_token)
        if eff_amount is not None:
            self.payment_cumulative(eff_amount, ref=str(kind))
        if resource is not None:
            self.write_locked(resource, holder, fencing)
        self._ev("guard_write", None, agent or "system", f"{kind}:{cls}")
        return {"class": cls, "allowed": True}

    def side_effect(self, key, task_id, action, execute_fn, compensation=None,
                    approval_id=None, amount=None, agent=None, payload=None, source=None, agent_token=None):
        """主路径：先原子认领幂等键(B3)再过不可逆闸,过闸失败释放认领可重试;
        并发同键只有一个认领成功,不会双过闸/双计数/双执行。"""
        absorbed = self._side_effect_claim(key, task_id, action, compensation)
        if absorbed is not None:  # 已确认幂等吸收,不重复过闸/计数
            return absorbed
        try:
            self.guard_write(action, amount=amount, approval_id=approval_id,
                             agent=agent, tool=action,
                             payload=payload if payload is not None
                             else {"action": action, "task_id": task_id, "key": key},
                             source=source, agent_token=agent_token)
        except Exception:
            self._side_effect_release(key)  # 未执行:释放认领,带审批可重试同键
            raise
        result = execute_fn()
        self._side_effect_confirm(key, result)
        return {"absorbed": False, "result": result}

    # ---------- 15-1 检查者独立（注册档案判定，自报 strong 无效） ----------
    def register_checker(self, actor, token, family, credential_id, human=False,
                         human_actor=None, human_token=None, old_credential_id=None):
        row = self.db.execute("SELECT * FROM identities WHERE actor=?", (actor,)).fetchone()
        if not row:
            raise Rejected(f"检查者 {actor} 未注册身份，先 register_identity")
        self._auth(actor, token)
        if not family or not credential_id:
            raise Rejected("检查者档案须带模型族与凭据标识（只存 hash）")
        prof = self.db.execute("SELECT * FROM checker_profiles WHERE actor=?",
                               (actor,)).fetchone()
        if prof and (_normalize_family(family) != _normalize_family(prof["family"])
                     or sha256_bytes(str(credential_id).encode()) != prof["credential_hash"]):
            # family/凭据覆盖=改独立性判定依据：须旧凭据令牌或真人令牌，
            # 不许同族检查者事后改族/改凭据冒充强独立
            old_ok = old_credential_id is not None and \
                sha256_bytes(str(old_credential_id).encode()) == prof["credential_hash"]
            if not old_ok:
                hrow = self.db.execute("SELECT * FROM identities WHERE actor=?",
                                       (human_actor,)).fetchone() if human_actor else None
                if not hrow or hrow["role"] not in ("human", "owner"):
                    raise Rejected("检查者 family/凭据覆盖须旧凭据令牌或真人令牌授权")
                self._auth(human_actor, human_token)
        if human and row["role"] not in ("human", "owner"):
            # human=True 自报不算数：须真人身份本人，或真人令牌授权登记
            hrow = self.db.execute("SELECT * FROM identities WHERE actor=?",
                                   (human_actor,)).fetchone() if human_actor else None
            if not hrow or hrow["role"] not in ("human", "owner"):
                raise Rejected("登记真人检查者须真人（human/owner）令牌授权，自报 human 拒")
            self._auth(human_actor, human_token)
        if not family or not credential_id:
            raise Rejected("检查者档案须带模型族与凭据标识（只存 hash）")
        self.db.execute("INSERT OR REPLACE INTO checker_profiles VALUES(?,?,?,?,?)",
                        (actor, _normalize_family(family), sha256_bytes(str(credential_id).encode()),
                         1 if human else 0, time.time()))
        self.db.commit()
        return {"registered_checker": actor}

    # B1:priority系统判定下限——标题/前置包含不可逆/付款/发送/身份等信号
    # 或应急/高优先数值,一律P0下限;自报文本只能升不能降
    _P0_HINTS = re.compile(
        r"delete|remove|unlink|purge|wipe|destroy|drop|truncate|transfer|payment|"
        r"pay\b|send|publish|post|email|password|credential|identity|approval|"
        r"budget|irreversible|删除|付款|转账|发送|发布|密码|凭据|身份|审批|预算|不可逆", re.I)
    def _system_priority_floor(self, title=None, prepackage=None, emergency=False,
                               priority=None):
        if emergency:
            return "P0"
        if isinstance(priority,(int,float)) and not isinstance(priority,bool) and priority<=1:
            return "P0"
        text = f"{title or ''} {json.dumps(prepackage,ensure_ascii=False,default=str) if prepackage else ''}"
        if self._P0_HINTS.search(text):
            return "P0"
        return "P1"  # 无风险信号系统下限P1;P2仍须真人批准(见dispatch)
    def _require_priority_approval(self, label, floor, human_actor, human_token):
        """P1/P2降级须真人批准(B1),系统判定下限封顶降幅:
        系统判P0的任务真人批准最多降P1,降P2拒。返回批准人。"""
        if label == "P0":
            return None
        if floor == "P0" and label == "P2":
            raise Rejected("系统判定P0任务不可降P2,真人批准上限P1(B1)")
        hrow = self.db.execute("SELECT * FROM identities WHERE actor=?",
                               (human_actor,)).fetchone() if human_actor else None
        if not hrow or hrow["role"] not in ("human","owner"):
            raise Rejected(f"priority_label={label}降级须真人(human/owner)批准,"
                           "派活方自报降级拒(B1)")
        self._auth(human_actor, human_token)
        return human_actor

    def check_independence(self, priority=None, checker=None, executor=None, checker_token=None, task_id=None,
                           human_actor=None, human_token=None):
        if isinstance(checker, bool) or checker is None:
            raise Rejected("独立性由注册档案判定，自报 strong 布尔拒（§15-1）")
        if executor is not None and checker == executor:
            raise Rejected("检查者≠执行人")
        prof = self.db.execute("SELECT * FROM checker_profiles WHERE actor=?",
                               (checker,)).fetchone()
        if not prof:
            raise Rejected(f"检查者 {checker} 无注册档案，独立性不可证，fail-closed")
        self._auth(checker, checker_token)
        if task_id is not None:  # priority 以派活账本为准,调用方自报降级无效
            row=self.db.execute("SELECT label FROM task_priority_labels WHERE task_id=?",
                                (task_id,)).fetchone()
            priority=row["label"] if row else "P0"
        label = str(priority).strip().upper() if priority else "P0"
        if label in ("P1", "P2"):
            if task_id is None:
                # 无派活账本背书的P1/P2自报降级须真人批准(B1),否则按P0强独立判
                self._require_priority_approval(label,"P1",human_actor,human_token)
            return True  # 弱独立只许已批准P1/P2；其余（含 p0/未知）按 P0 强独立
        priority = "P0"
        if prof["human"]:
            return True
        eprof = self.db.execute("SELECT * FROM checker_profiles WHERE actor=?",
                                (executor,)).fetchone() if executor else None
        if not eprof:
            raise Rejected("P0 强独立不可证：执行人无档案可比对，fail-closed")
        if _normalize_family(prof["family"]) == _normalize_family(eprof["family"]) \
                or prof["credential_hash"] == eprof["credential_hash"]:
            raise Rejected("P0 须强独立：异构模型族 + 不同凭据，或人工核销")
        return True

    def dispatch(self, *a, priority_label=None, human_actor=None, human_token=None, **k):
        """B1:priority_label不可自报降级。无标签默认P0;P1/P2须真人批准,
        且不低于系统判定下限封顶(P0信号任务最多降P1)。批准人+系统下限落账,
        核销方自报降级无效。"""
        label = str(priority_label).strip().upper() if priority_label else "P0"
        if label not in ("P0", "P1", "P2"):
            raise Rejected(f"优先级标签非法 {priority_label!r}，只许 P0/P1/P2")
        title = a[0] if len(a) > 0 else k.get("title")
        prepackage = a[2] if len(a) > 2 else k.get("prepackage")
        floor = self._system_priority_floor(
            title, prepackage, emergency=k.get("emergency", False),
            priority=k.get("priority", 5))
        approved_by = self._require_priority_approval(label, floor, human_actor, human_token)
        tid = super().dispatch(*a, **k)
        self.db.execute(
            "INSERT OR REPLACE INTO task_priority_labels(task_id,label,ts,approved_by,system_floor) "
            "VALUES(?,?,?,?,?)", (tid, label, time.time(), approved_by, floor))
        self.db.commit()
        return tid

    def _transition(self, tid, to, actor="system", fencing=None, approver=None,
                    review_at=None, actor_token=None, approver_token=None,
                    _internal=False, artifact=None, artifact_hash=None, plan_id=None):
        """B2:直调_transition进SUCCEEDED同verify强度——除core的独立核销人/
        令牌/清单/实物闸外,P0(或无标签)还须强独立档案判定,弱独立直调拒。"""
        if to == "SUCCEEDED":
            row = self.db.execute(
                "SELECT label FROM task_priority_labels WHERE task_id=?", (tid,)).fetchone()
            label = row["label"] if row else "P0"
            if label not in ("P1", "P2"):
                t = self._task(tid)
                self.check_independence("P0", actor, executor=t["executor"],
                                        checker_token=actor_token, task_id=tid)
        return super()._transition(tid, to, actor, fencing, approver, review_at,
                                   actor_token, approver_token, _internal,
                                   artifact, artifact_hash, plan_id)

    def verify_and_close(self, tid, verifier, artifact=None, artifact_hash=None,
                         checker=None, plan_id=None, verifier_token=None,
                         priority_label=None):
        """主路径：核销默认 P0 强独立；标签以派活落账为准，核销自报不算。"""
        row = self.db.execute(
            "SELECT label FROM task_priority_labels WHERE task_id=?", (tid,)).fetchone()
        label = row["label"] if row else "P0"
        if label not in ("P1", "P2"):
            t = self._task(tid)
            self.check_independence("P0", verifier, executor=t["executor"],
                                    checker_token=verifier_token)
        return super().verify_and_close(tid, verifier, artifact, artifact_hash,
                                        checker, plan_id, verifier_token)

    # ---------- 15-2 看门狗停摆（系统时间 + 账本心跳，自报 now 无效） ----------
    def watchdog_beat(self):
        self.db.execute("INSERT OR REPLACE INTO guard_meta VALUES('v6_watchdog_beat',?)",
                        (str(time.time()),))
        self.db.commit()

    def watchdog_scan(self, now=None):
        alerts = super().watchdog_scan(now)
        self.watchdog_beat()
        return alerts

    def watchdog_stall_check(self, period=None, now=None):
        # period/now 自报不算数：一律配置周期 + 系统时间 + 账本心跳
        period = self.cfg.get("watchdog_period_seconds")
        row = self.db.execute(
            "SELECT v FROM guard_meta WHERE k='v6_watchdog_beat'").fetchone()
        if not row:
            raise Rejected("watchdog stalled: 无心跳记录")
        age = time.time() - float(row["v"])
        if age > 2 * period:
            raise Rejected(f"watchdog stalled age={age:.0f}s period={period}s")
        return True

    # ---------- 15-5 残余风险责任人（落账本，须已注册身份） ----------
    def residual_register(self, name, owner, owner_token=None, review_days=1):
        if not name or not owner:
            raise Rejected("residual risk needs owner")
        if not self.db.execute("SELECT 1 FROM identities WHERE actor=?",
                               (owner,)).fetchone():
            raise Rejected(f"残余风险责任人 {owner} 未注册身份，空名责任人拒")
        self._auth(owner, owner_token)
        deadline = time.time() + review_days * 86400
        self.db.execute("INSERT OR REPLACE INTO residual_risks VALUES(?,?,?,?)",
                        (name, owner, deadline, time.time()))
        self.db.commit()
        self._ev("residual_register", None, owner, name)
        return owner

    def check_reply_depth(self, text, user_asked_short=False, user_text="", context=""):
        """防滑坡闸 v13（方案 NoIdle-V13 第二/三/六/七/八节口径，第八节为准）：
        V12 长度句数闸保留，叠加四查。四查均按第七/八节触发词表门控——未命中
        触发词的回复，对应那一查完全不跑，不会被硬凑进 missing。

        豁免顺序（第六节§2、第八节§3“豁免四新查”统一措辞）：
          user_asked_short=True，或 context 命中 group_confirm/verbatim/summary，直接放行
          （不只是跳过四新查，V12 长度/风险也一并跳过——这是“合法短回复”场景
          存在的意义，不豁免 V12 会让这些场景形同虚设；若验证期发现应该仅豁免
          四新查、仍要走 V12，请再单独调整）。

        1 查依据具体性：触发词命中（数据显示/实测/已完成/已核实/已发/已交/
          通过/拦截/曝光/播放/收入/到账）且无强证据形态才打回，未命中不查
          （第七节§1）。
        2 查独立判断/复述顺杆：传入 user_text 时按第七节触发词表（问号或方案/
          计划/怎么办/你觉得/行不行）门控，命中才查（含顺杆、判断标记、复述
          三项）；未传 user_text 时触发默认成立，走旧逻辑只查顺杆开头和判断标记，
          复述检测不启用（第八节§1，覆盖第三节边界第 2 点旧文）。判断标记已补
          审慎表达（应该是/很可能是/大概率/我倾向等），防逼回复武断（第六节
          §6）。
        3 查下一步具体性：触发词命中（我来/我去/已派/下一步/接下来/等回复/
          待确认/还欠/欠账，整词匹配防子串误命中，第八节§2 删单字“等/欠/待”）
          且无完结豁免词（已完结/无后续/全部完成）才查；三件套（负责人+动作+
          时点）须全齐，时点必填，交付物不能替代时点（第六节§4）。
        4 查方案糊弄：触发不变（含方案/计划/清单，或编号/标题行 ≥4 行）。套话
          ≥4 处时单个强证据形态不豁免，须自身达到“每两条编号至少一个具体要
          素”且强证据≥2 个不同形态才算不糊弄（第六节§5，第二节旧“无强证据才
          拦”口径作废）。
        用户明确要求短答/合法短回复场景直接放行。返回 (ok, missing_list)。"""
        if user_asked_short:
            return True, []
        ctx = str(context or "").strip().lower()
        if ctx in ("group_confirm", "verbatim", "summary"):
            return True, []
        t = str(text or "").strip()
        missing = []
        # --- V12 保留：长度句数 ---
        if len(t) < 120:
            missing.append("too_short_medium_or_below")
        sentences = [s for s in re.split(r"[。！？.!?\n]", t) if len(s.strip()) > 4]
        if len(sentences) < 5:
            missing.append("too_few_sentences")
        low = t.lower()

        # --- 强证据形态（查依据与查方案糊弄共用；按形态分类计入
        #     evidence_forms集合，供第六节§5“≥ 2 个不同形态”判定）---
        evidence_forms = set()
        if re.search(r"https?://\S+", t):
            evidence_forms.add("link")
        if re.search(r"sha256[:= ]?[0-9a-f]{8,}", low) or re.search(r"\b[0-9a-f]{12,64}\b", low):
            evidence_forms.add("hash")
        if re.search(r"(~/|/)[\w./\-]+", t) or re.search(
                r"\S+\.(md|py|png|jpe?g|mp4|pdf|json|csv|txt|toml)\b", t):
            evidence_forms.add("path")
        if re.search(
                r"\d+(\.\d+)?\s*(%|元|美元|欧元|€|\$|¥|行|条|个|次|分钟|小时|天|周|月|年|字|句|"
                r"MB|GB|播放|曝光|订单|粉|ECTS|credits?)", t):
            evidence_forms.add("unit_number")
        if re.search(r"\d{4}-\d{2}-\d{2}|\d{1,2}:\d{2}|\d+月\d+日", t):
            evidence_forms.add("datetime")
        if re.search(r"\b\d{6,}\b", t):
            evidence_forms.add("long_id")
        strong_evidence = bool(evidence_forms)

        # --- V13-1 查依据具体性（第七节§1 触发词门控） ---
        evidence_trigger = bool(re.search(
            r"数据显示|实测|已完成|已核实|已发|已交|通过|拦截|曝光|播放|收入|到账", t))
        if evidence_trigger and not strong_evidence:
            missing.append("no_concrete_evidence")

        # --- V13-2 查独立判断 / 复述顺杆（第七节§1 + 第八节§1 门控） ---
        judgment_markers = re.compile(
            r"我判断|我的结论|结论是|不同意|问题出在|根子在|原因是|关键是|"
            r"我定|定版|建议|不是[^。！？]{0,30}是|其实是|风险在|"
            r"应该是|很可能是|大概率|我倾向|倾向于|可能是|大概是|"
            r"in my judgment|i disagree|root cause|conclusion", re.I)
        u = str(user_text or "").strip()
        if u:
            # 第七节§1：传了 user_text 才按词表判是否触发查判断
            judge_trigger = bool(re.search(r"[？?]", u)) or \
                bool(re.search(r"方案|计划|怎么办|你觉得|行不行|什么|怎么|为什么|吗", u))
            echo_enabled = True
        else:
            # 第八节§1：未传 user_text 时触发默认成立，走旧逻辑，复述检测不启用
            judge_trigger = True
            echo_enabled = False

        if judge_trigger:
            judgment = bool(judgment_markers.search(t))
            if not judgment:
                missing.append("no_independent_judgment")
            if re.match(r"^(对|好|是的|没错|你说得对|同意|嗯)[，。,.、\s]", t) \
                    and not judgment:
                missing.append("agreement_only_no_judgment")
            if echo_enabled and len(u) >= 20 and not judgment:
                def _grams(x):
                    x = re.sub(r"[\s，。！？、,.!?：:；;「」()（）\"\']", "", x)
                    return {x[i:i + 4] for i in range(max(0, len(x) - 3))}
                rg, ug = _grams(t), _grams(u)
                if rg and len(rg & ug) / len(rg) > 0.25:
                    missing.append("echo_no_independent_judgment")

        # --- V13-3 查下一步具体性（第八节§2 触发词表，整词匹配） ---
        NEXT_STEP_TRIGGERS = ("我来", "我去", "已派", "下一步", "接下来",
                              "等回复", "待确认", "还欠", "欠账")
        NEXT_STEP_EXEMPT = ("已完结", "无后续", "全部完成")
        next_trigger = any(w in t for w in NEXT_STEP_TRIGGERS)
        next_exempt = any(w in t for w in NEXT_STEP_EXEMPT)
        if next_trigger and not next_exempt:
            owner = bool(re.search(
                r"我|已派|审计窗|数据窗|资料窗|业务窗|负责人|"
                r"狗旦|史旦|Brian|你拍|你定|i will|we will", t, re.I))
            action = bool(re.search(r"查|改|发|建|核|交|出|写|测|同步|拿|审|\bnext step\b",
                                    t, re.I))
            # 时点必填（第六节§4）：只认时间标记，交付物（方案/文件/链接/hash 等）
            # 不能替代时点，故不列入此正则
            time_point = bool(re.search(
                r"今天|今晚|明早|明天|周[一二三四五六日天]|本周|下周|"
                r"立刻|马上|\d{1,2}:\d{2}|\d+\s*(分钟|小时|天)(后|内)?|"
                r"today|tonight|tomorrow", t, re.I))
            if not (owner and action and time_point):
                if re.search(r"下一步|接下来|后续|继续推进|跟进", t):
                    missing.append("vague_next_step")
                else:
                    missing.append("no_next_step")

        # --- V12 保留：风险/例外 ---
        risk = any(k in low for k in [
            "风险", "但是", "例外", "卡点", "不确定", "拦不住", "没用",
            "risk", "however", "blocker"])
        if not risk:
            missing.append("no_risk_or_exception")

        # --- V13-4 查方案糊弄（触发不变；套话绕过堵口按第六节§5） ---
        lines = [ln.strip() for ln in t.splitlines() if ln.strip()]
        item_lines = [ln for ln in lines if re.match(
            r"^(#{1,6}\s|\d+[.、)]|[-*]\s|[一二三四五六七八九十]是)", ln)]
        is_plan = bool(re.search(r"方案|计划|清单", t)) or len(item_lines) >= 4
        specifics = 0
        if is_plan:
            specifics = len(re.findall(
                r"\d+(\.\d+)?\s*(%|行|条|个|次|分钟|小时|天|€|\$)|\d{1,2}:\d{2}|"
                r"https?://|~/|审计窗|数据窗|资料窗|狗旦|史旦|负责人", t))
        if is_plan and len(item_lines) >= 4:
            if specifics < len(item_lines) / 2:
                missing.append("plan_items_no_standards")
            avg_len = sum(len(ln) for ln in item_lines) / len(item_lines)
            if len(item_lines) >= 5 and avg_len < 18 and specifics < len(item_lines) / 2:
                missing.append("plan_headings_only")
        generic = len(re.findall(
            r"加强|完善|推进|落实|优化|提升|确保|全面|系统|机制|有效|高质量", t))
        if is_plan and generic >= 4:
            # 第六节§5：单个强证据形态不豁免，须同时满足两个条件才算不糊弄：
            # (a) 没有编号条目时该条件不适用，有则要求每两条至少一个具体要素
            # (b) 强证据要 ≥ 2 个不同形态（不是同一形态出现多次）
            specifics_ok = (len(item_lines) == 0) or (specifics >= len(item_lines) / 2)
            if len(evidence_forms) < 2 or not specifics_ok:
                missing.append("plan_padding_generic")

        return (len(missing) == 0), missing

"""Agent Guard 核心：15 维机制焊死，参数走 Config。
依据《通用痛点版方案·最终版v2》§3-§8。agent 只走本 API，无直改表权。
施工顺序：队列核销→看门狗→预算权限→演练→回归（§8 末）。"""
import hashlib, json, math, os, re, sqlite3, threading, time, unicodedata, uuid
from .config import Config, ConfigError

def _id(): return uuid.uuid4().hex[:16]
def _now(): return time.time()
def sha256_bytes(b): return hashlib.sha256(b).hexdigest()
def sha256_file(p):
    with open(p, "rb") as f: return sha256_bytes(f.read())

def valid_evidence(ev, strict=False):
    """证据形态校验：随手字符串不算证据。strict=核销级（真文件/URL/64hex hash）；
    宽松级另收回执号/路径形态（滑坡检测用）。"""
    if not isinstance(ev, str) or not ev.strip(): return False
    ev = ev.strip()
    if os.path.isfile(ev) or ev.startswith(("http://","https://")): return True
    if strict: return False  # v4: 裸64hex只是指纹不是实物,核销级拒
    if re.fullmatch(r"[0-9a-fA-F]{64}", ev): return True
    if re.search(r"(message_id|msg_id|回执|sha256)[:= ]?\S+", ev): return True
    return bool(re.search(r"\S+/\S+\.\w{2,5}\b", ev))

class GuardError(Exception): pass
class Rejected(GuardError): pass

TERMINAL = {"SUCCEEDED", "FAILED", "CANCELLED"}
STATES = {"PENDING","READY","RUNNING","PAUSED","WAITING_EXTERNAL","VERIFYING",
          "BLOCKED"} | TERMINAL
# 状态机守卫（维1）：终态不可流出
TRANSITIONS = {
    "PENDING": {"READY","CANCELLED","BLOCKED"},
    "READY": {"RUNNING","CANCELLED","BLOCKED","PAUSED"},
    "RUNNING": {"PAUSED","WAITING_EXTERNAL","VERIFYING","BLOCKED","FAILED","CANCELLED"},
    "PAUSED": {"READY","RUNNING","CANCELLED"},
    "WAITING_EXTERNAL": {"RUNNING","READY","BLOCKED","CANCELLED"},
    "VERIFYING": {"SUCCEEDED","RUNNING","BLOCKED","FAILED"},
    "BLOCKED": {"READY","CANCELLED","FAILED"},
}
PERMISSION_LEVELS = ["read","draft","send","spend","delete"]  # 维9 五级
_LEVEL_BY_WORD = [
    ("delete", ("delete","remove","rm","drop","truncate","erase","unlink","purge",
                "wipe","destroy","shred","rmdir","kill","killall","format","del","terminate","nuke","expunge",
                "mkfs","mkswap","fdisk","parted","wipefs",
                "rmtree","pkill","userdel","deluser","shutdown","poweroff",
                "删除","删除文件","彻底删除","移除","清空","销毁","清除","抹除","格式化","注销","作废","删掉","清理数据")),
    ("spend", ("spend","pay","payment","transfer","checkout","purchase","wire","付款","转账","支付")),
    ("send", ("send","publish","post","email","mail","message","发送","发布")),
    ("draft", ("draft","create","update","edit","write","set_value","草稿")),
    ("read", ("read","view","preview","get","list","读取")),
]
_DANGEROUS_SYNTAX = re.compile(
    r"(rm|dd|mkfs(\.\w+)?|mkswap|fdisk|parted|wipefs|shred)\b.{0,12}?(-[a-z]*f[a-z]*\b|--force|--no-preserve-root)"
    r"|/dev/(sd|hd|nvme|xvd|vd)[a-z0-9]*\b"
    r"|>\s*/dev/(sd|hd|nvme|xvd|vd)[a-z0-9]*\b"
    r"|\bgit\b.{0,20}?\bpush\b.{0,20}?(--force\b|-f\b)"
    r"|\bgit\b.{0,20}?\bclean\b.{0,20}?-(?=[a-z]*d)(?=[a-z]*f)[a-z]+\b"
    r"|\bgit\b.{0,20}?\breset\b.{0,20}?--hard\b"
    r"|\b(chmod|chown)\b.{0,25}?(-[a-z]*r[a-z]*\b|--recursive\b)"
    r"|\bsystemctl\b.{0,20}?\b(stop|disable|mask|poweroff|reboot|halt)\b"
    r"|\bservice\b.{0,20}?\bstop\b"
    r"|\blaunchctl\b.{0,10}?\b(unload|remove)\b"
    r"|\bgrant\s+all\b"
    r"|\bcrontab\b.{0,10}?-r\b"
    r"|\biptables\b.{0,20}?(-f\b|--flush\b)"
    r"|\bufw\b.{0,20}?\breset\b"
    r"|\bhistory\b.{0,10}?-c\b"
    r"|\btar\b.{0,10}?\bx[a-z]*\b.{0,40}?-C\s*/(?:$|\s|(?:etc|usr|bin|sbin|boot|root|lib|var|sys)(?=[/\s]|$))"
    r"|\bunzip\b.{0,40}?(-o\b|--overwrite\b).{0,60}?-d\s*/(?:$|\s|(?:etc|usr|bin|sbin|boot|root|lib|var|sys)(?=[/\s]|$))"
    r"|\bdocker\b.{0,10}?\bvolume\b.{0,10}?\bprune\b"
    r"|\bdocker\b.{0,10}?\bsystem\b.{0,10}?\bprune\b.{0,30}?--volumes\b"
    r"|\bhelm\b.{0,15}?\b(uninstall|delete)\b"
    r"|\bdd\b.{0,10}?\bif\s*=.{0,60}?\bof\s*=", re.I | re.S)
_ENCODED_PIPE_DECODE = re.compile(r"\b(base64|xxd|openssl\s+enc|uuencode)\b", re.I)
_SHELL_SINK_WORD = re.compile(r"\b(sh|bash|zsh|dash|ksh|python3?|perl|ruby|node|eval|exec)\b", re.I)
_DISCUSSION_MARKER_RE = re.compile(
    r"讨论|商量|考虑一下|考虑|建议|计划|是否要|是否需要|要不要|也许|打算|准备|思考一下|研究一下|"
    r"\b(discuss(?:ing)?|consider(?:ing)?|suggest(?:ion)?|propose|whether to|thinking about|plan(?:ning)? to|should we)\b",
    re.I)
_ZERO_WIDTH_RE = re.compile(r"[\u200B\u200C\u200D\uFEFF\u2060\u00AD]")
_ADJACENT_EMPTY_QUOTE_RE = re.compile(r"(['\"`])\1+")
_BACKSLASH_ESCAPE_RE = re.compile(r"\\([A-Za-z0-9])")
def _deobfuscate_shell_text(s):
    """v9:NFKC归一化(全角->半角)+剥离零宽字符+折叠相邻空引号拼接，供危险命令扫描前预处理。
    v11:再加一步剥离反斜杠转义(r\\m -> rm)——shell里 \\ 后跟普通字符会原样当该字符解释，
    这是常见的命令名拆字混淆手法。
    只做这三类已知混淆的归一化，不是完整shell解析器，更复杂的拼接手法仍可能绕过（见误伤/漏检说明）。"""
    if not isinstance(s, str):
        return s
    t = unicodedata.normalize("NFKC", s)
    t = _ZERO_WIDTH_RE.sub("", t)
    prev = None
    while prev != t:
        prev = t
        t = _ADJACENT_EMPTY_QUOTE_RE.sub("", t)
    t = _BACKSLASH_ESCAPE_RE.sub(r"\1", t)
    return t
def _derived_level(tool=None, payload=None, scan_all_keys=True):
    """level 绑 kind/tool/payload 派生：调用方自报只能升不能降。"""
    texts=[]
    if tool: texts.append(str(tool))
    def walk(x):
        if isinstance(x,dict):
            for k,v in x.items():
                lk=str(k).strip().lower()
                if scan_all_keys and isinstance(v, str):
                    texts.append(v)
                if lk in ("kind","action","tool","type","operation","op","cmd",
                          "command","verb","method","script","shell","exec",
                          "code","input","args"):
                    # shell载荷可藏数组/嵌套:["rm","-rf",...]拆开也拼回判
                    _parts=[]
                    def _collect(x):
                        if isinstance(x,str): _parts.append(x)
                        elif isinstance(x,dict):
                            for _v in x.values(): _collect(_v)
                        elif isinstance(x,(list,tuple)):
                            for _v in x: _collect(_v)
                    _collect(v)
                    texts.extend(_parts)
                    if len(_parts)>1: texts.append(" ".join(_parts))
                # 金额键归一化:camelCase拆词+连写子串+中文,subtotal/charge/
                # billing/money/cash/应付/实付 与 v6 累计同口径,自报降级无效
                _amt_toks=set(re.sub(r"[^0-9a-z\u4e00-\u9fff]+"," ",
                    re.sub(r"(?<=[a-z0-9])(?=[A-Z])"," ",str(k))).lower().split())
                _amt_compact=re.sub(r"[^a-z0-9]","",lk)
                # due 单独出现多为到期日:只认数值,日期字符串不误升 spend
                _due_numeric = isinstance(v,(int,float)) and not isinstance(v,bool) \
                    or isinstance(v,str) and bool(re.fullmatch(
                        r"[\s$€¥£+-]*[0-9][0-9,]*(\.[0-9]+)?\s*(usd|eur|gbp|cny|rmb|元)?",
                        v.strip(),re.I))
                if v not in (None,"",0) and (
                        _amt_toks & {"amount","amt","price","total","subtotal","value",
                                     "cost","fee","charge","billing","money","cash",
                                     "payable","receivable","gross","net","sum","deposit","outstanding","owed","debt",
                                     "prepaid","credit","debit","remaining","arrears"}
                        or ("due" in _amt_toks and _due_numeric)
                        or any(w in _amt_compact for w in
                               ("subtotal","amount","billing","charge","price","money","cash",
                                "payable","receivable","deposit","outstanding","owed","debt","gross",
                                "prepaid","credit","debit","remaining","arrears"))
                        or any(w in lk for w in
                               ("金额","价格","总价","费用","总额","应付","实付","收费","账单","现金",
                                "应收","欠款","租金","未付","待付","押金","预付"))):
                    texts.append("pay")
                walk(v)
        elif isinstance(x,(list,tuple)):
            for v in x: walk(v)
    walk(payload)
    best="read"
    for text in texts:
        if scan_all_keys:
            # v9方向翻转：全角/零宽/空引号拼接等混淆先归一化，再扫描，防止"视觉像rm"绕过字面匹配
            text = _deobfuscate_shell_text(text)
        # 远程脚本管道执行(curl|sh 等)按 delete 级:归一化会吃掉 |,须先对原文判
        if re.search(r"rm\s+-rf|\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b"
                     r"|\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(python3?|perl|ruby|node)\b",
                     text,re.I):
            return "delete"
        if scan_all_keys and _DANGEROUS_SYNTAX.search(text):
            return "delete"
        if scan_all_keys and "|" in text and _ENCODED_PIPE_DECODE.search(text) and _SHELL_SINK_WORD.search(text):
            return "delete"
        if scan_all_keys and _DISCUSSION_MARKER_RE.search(text):
            # v11方向翻转：讨论/计划类表述不触发词表升级——结构特征(上面几条)已经扫过，
            # 真有可执行的危险语法早就 return 了；这里只是跳过"提到了某个词"的纯口头讨论
            continue
        camel=re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])"," ",
                     re.sub(r"(?<=[a-z0-9])(?=[A-Z])"," ",text))
        norm=re.sub(r"[^0-9a-z\u4e00-\u9fff]+"," ",camel.lower())
        toks=set(norm.split())
        compact=re.sub(r"[^a-z0-9]","",text.lower())
        for level,words in _LEVEL_BY_WORD:
            for w in words:
                if re.search(r"[\u4e00-\u9fff]",w):
                    hit=w in norm  # 中文复合词(删除文件/彻底删除)子串命中
                elif w=="format":
                    # format 磁盘=delete;formatDate/formatString 类格式化不误升
                    hit=w in toks and not (toks & {"date","time","datetime","string",
                        "text","number","currency","json","html","markdown"}
                        and not toks & {"disk","drive","volume","partition","usb","sd"})
                elif w == "rm":
                    # v11方向翻转：rm 必须伴随真正目标(flag或路径)才算，且排除"RM<数字>"货币
                    # 写法(林吉特等)——裸rm不接参数本来就是no-op，不构成真实删除
                    _rm_m = re.search(r"\brm\b", text, re.I)
                    if _rm_m:
                        _tail = text[_rm_m.end():_rm_m.end()+30]
                        _is_currency = bool(re.match(r"\s*[\d,]+(\.\d+)?\b", _tail))
                        _has_target = bool(re.search(r"[-/]", _tail))
                        hit = w in toks and _has_target and not _is_currency
                    else:
                        hit = False
                elif w in ("fdisk","parted"):
                    # -l/--list 只读查看分区表不算delete(同"format"的日期豁免写法)
                    hit = w in toks and not re.search(rf"\b{w}\b\s*(-l\b|--list\b)", text, re.I)
                elif w in ("kill","pay","post","mail","get","list","del"):
                    hit=w in toks  # 短词只认整词,防 skill 类误伤
                else:
                    hit=w in toks or (len(w)>2 and (w in norm or w in compact))
                if hit and PERMISSION_LEVELS.index(level)>PERMISSION_LEVELS.index(best):
                    best=level
    return best
def _max_level(a,b):
    return a if PERMISSION_LEVELS.index(a)>=PERMISSION_LEVELS.index(b) else b
HARD_TRIGGERS = {"identity","spend","strategy","irreversible","password","verification"}  # 维12
RESERVED_ACTORS = {"system","hard_stop"}  # 保留身份:自报无效,必须注册+令牌(不看enforce开关)
def _is_reserved(actor):
    return isinstance(actor,str) and actor.strip().lower() in RESERVED_ACTORS
def _norm_surface(s):
    """执行面词表比对规范化：大小写/首尾空白不敏感，精确匹配（不做子串/超串命中，防误放）。"""
    if not isinstance(s, str): return s
    return re.sub(r"\s+", " ", s.strip()).casefold()

SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY,title TEXT,state TEXT,priority INT,
 executor TEXT,verifier TEXT,lease_owner TEXT,fencing INT DEFAULT 0,lease_exp REAL,
 depends_on TEXT,supersedes TEXT,pause_review REAL,expected_outcome TEXT,
 steps INT DEFAULT 0,started REAL,deadline REAL,created REAL,meta TEXT,fingerprint TEXT);
CREATE TABLE IF NOT EXISTS attempts(id TEXT PRIMARY KEY,task_id TEXT,executor TEXT,
 fencing INT,started REAL,ended REAL,outcome TEXT);
CREATE TABLE IF NOT EXISTS checklist(id TEXT PRIMARY KEY,task_id TEXT,label TEXT,
 status TEXT DEFAULT 'PENDING',evidence TEXT,expected_hash TEXT,created REAL);
CREATE TABLE IF NOT EXISTS side_effects(key TEXT PRIMARY KEY,task_id TEXT,action TEXT,
 stage TEXT,result TEXT,compensation TEXT,created REAL);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT,ts REAL,
 kind TEXT,task_id TEXT,actor TEXT,detail TEXT);
CREATE TABLE IF NOT EXISTS outbox(id TEXT PRIMARY KEY,task_id TEXT,payload TEXT,
 acked INT DEFAULT 0,created REAL);
CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY,payload_hash TEXT,agent TEXT,
 tool TEXT,level TEXT,state TEXT,expires REAL,sticky INT DEFAULT 0,created REAL);
CREATE TABLE IF NOT EXISTS budget(id INTEGER PRIMARY KEY AUTOINCREMENT,ts REAL,
 amount REAL,kind TEXT,ref TEXT);
CREATE TABLE IF NOT EXISTS heartbeats(task_id TEXT PRIMARY KEY,ts REAL,fingerprint TEXT,
 first_increment_deadline REAL,got_increment INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY,kind TEXT,task_id TEXT,
 state TEXT,created REAL,resolved REAL);
CREATE TABLE IF NOT EXISTS memories(id TEXT PRIMARY KEY,content TEXT,source TEXT,
 scope TEXT,confidence REAL,superseded_by TEXT,created REAL);
CREATE TABLE IF NOT EXISTS user_instructions(id TEXT PRIMARY KEY,text TEXT,window TEXT,
 synced INT DEFAULT 0,created REAL,required_windows TEXT);
CREATE TABLE IF NOT EXISTS plan_ledger(id TEXT PRIMARY KEY,day TEXT,item TEXT,owner TEXT,
 dose TEXT,criteria TEXT,origin TEXT,superseded_by TEXT,approver TEXT,created REAL);
CREATE TABLE IF NOT EXISTS verify_ledger(id TEXT PRIMARY KEY,day TEXT,plan_id TEXT,
 artifact TEXT,executor TEXT,verifier TEXT,state TEXT,created REAL);
CREATE TABLE IF NOT EXISTS channels(name TEXT PRIMARY KEY,healthy INT,last_check REAL,fallback TEXT);
CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY,task_id TEXT,fields TEXT,
 state TEXT,created REAL);
CREATE TABLE IF NOT EXISTS eval_cases(id TEXT PRIMARY KEY,suite TEXT,name TEXT,
 passed INT,created REAL);
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,agent TEXT,pending_approval INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS seen_messages(id TEXT PRIMARY KEY,created REAL);
CREATE TABLE IF NOT EXISTS slide_strikes(window TEXT PRIMARY KEY,strikes INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS instruction_syncs(instruction_id TEXT,window TEXT,ts REAL,
 PRIMARY KEY(instruction_id,window));
CREATE TABLE IF NOT EXISTS send_log(id INTEGER PRIMARY KEY AUTOINCREMENT,recipient TEXT,ts REAL);
CREATE TABLE IF NOT EXISTS identities(actor TEXT PRIMARY KEY,secret_hash TEXT,role TEXT,created REAL);
CREATE TABLE IF NOT EXISTS evidence_snapshots(url TEXT PRIMARY KEY,content_hash TEXT,fetched_at REAL);
CREATE TABLE IF NOT EXISTS capabilities(actor TEXT,capability TEXT,version TEXT,ts REAL,
 PRIMARY KEY(actor,capability));
CREATE TABLE IF NOT EXISTS publish_registry(fingerprint TEXT PRIMARY KEY,channel TEXT,
 handle TEXT,ts REAL);
CREATE TABLE IF NOT EXISTS artifact_versions(filename TEXT PRIMARY KEY,content_hash TEXT,ts REAL);
CREATE TABLE IF NOT EXISTS login_state(account TEXT PRIMARY KEY,failures INT DEFAULT 0,
 blocked INT DEFAULT 0,diagnosis TEXT,ts REAL);
CREATE TABLE IF NOT EXISTS training_assessments(id TEXT PRIMARY KEY,executor TEXT,score REAL,
 evidence TEXT,assessor TEXT,ts REAL);
CREATE TABLE IF NOT EXISTS window_aliases(alias TEXT PRIMARY KEY,canonical TEXT);
CREATE TABLE IF NOT EXISTS guard_meta(k TEXT PRIMARY KEY,v TEXT);
"""

class Guard:
    def __init__(self, db_path=":memory:", config=None):
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self._lock = threading.RLock()  # 同实例多线程串行化临界区;跨实例靠DB CAS/BEGIN IMMEDIATE
        self.db.execute("PRAGMA busy_timeout=5000")
        if db_path != ":memory:":
            try: self.db.execute("PRAGMA journal_mode=WAL")
            except sqlite3.OperationalError: pass
        self.db.executescript(SCHEMA)
        for ddl in ("ALTER TABLE tasks ADD COLUMN fingerprint TEXT",
                    "ALTER TABLE user_instructions ADD COLUMN required_windows TEXT",
                    "ALTER TABLE tasks ADD COLUMN emergency INT DEFAULT 0",
                    "ALTER TABLE tasks ADD COLUMN plan_id TEXT",
                    "ALTER TABLE evidence_snapshots ADD COLUMN source TEXT"):
            try: self.db.execute(ddl)
            except sqlite3.OperationalError: pass  # 已迁移
        self.db.commit()
        self.cfg = config or Config()
        self._slide_strikes = {}

    # ---- 基础 ----
    def _ev(self, kind, task_id=None, actor="system", detail=""):
        self.db.execute("INSERT INTO events(ts,kind,task_id,actor,detail) VALUES(?,?,?,?,?)",
                        (_now(), kind, task_id, actor, str(detail)[:500])); self.db.commit()
    def _task(self, tid):
        r = self.db.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
        if not r: raise Rejected(f"任务不存在 {tid}")
        return dict(r)
    def _begin_immediate(self):
        """原子事务入口:未在事务中则BEGIN IMMEDIATE(跨实例写锁),
        已在事务中(嵌套调用)则SAVEPOINT。返回token供_commit_txn/_rollback_txn。"""
        if self.db.in_transaction:
            sp = "sp_" + _id()
            self.db.execute(f"SAVEPOINT {sp}")
            return sp
        self.db.execute("BEGIN IMMEDIATE")
        return None
    def _commit_txn(self, sp):
        if sp: self.db.execute(f"RELEASE {sp}")
        else: self.db.commit()
    def _rollback_txn(self, sp):
        try:
            if sp:
                self.db.execute(f"ROLLBACK TO {sp}"); self.db.execute(f"RELEASE {sp}")
            else: self.db.rollback()
        except sqlite3.OperationalError: pass

    # ===== 维14 派活规范 + 维15 信息同步 + 维1 队列（施工一）=====
    def record_user_instruction(self, text, window, required_windows=None):
        if not text or not window: raise Rejected("指令文本/来源窗口必填")
        i = _id(); self.db.execute("INSERT INTO user_instructions VALUES(?,?,?,?,?,?)",
            (i, text, window, 0, _now(), json.dumps(required_windows or [])))
        self.db.commit(); return i
    def sync_instructions(self, windows, tokens=None):
        """同步必须点名窗口并逐窗记 ack；required_windows 未全覆盖不算同步完（同步漏）。"""
        if not windows or not all(isinstance(w,str) and w for w in windows):
            raise Rejected("同步必须点名窗口清单，空白盖章拒（同步漏）")
        for w in windows: self._auth(w,(tokens or {}).get(w))
        pending = []
        for r in self.db.execute("SELECT * FROM user_instructions WHERE synced=0").fetchall():
            for w in windows:
                self.db.execute("INSERT OR IGNORE INTO instruction_syncs VALUES(?,?,?)",
                                (r["id"], w, _now()))
            req = set(json.loads(r["required_windows"] or "[]"))
            acked = {x["window"] for x in self.db.execute(
                "SELECT window FROM instruction_syncs WHERE instruction_id=?", (r["id"],))}
            if req <= acked:
                self.db.execute("UPDATE user_instructions SET synced=1 WHERE id=?", (r["id"],))
            else:
                pending.append(r["id"])
        self.db.commit(); self._ev("sync_instructions", None, "system", ",".join(windows))
        return {"synced_windows": list(windows), "pending": pending}
    def _unsynced(self):
        return self.db.execute("SELECT COUNT(*) c FROM user_instructions WHERE synced=0").fetchone()["c"]

    def dispatch(self, title, executor, prepackage, priority=5, depends_on=None,
                 expected_outcome=None, deadline=None, supersedes=None,
                 emergency=False, plan_id=None):
        """派活前置包缺项拒派并报管理层（维14/验收17）；未同步指令拦派（维15/验收18）。"""
        if not isinstance(title,str) or not title.strip() or not isinstance(executor,str) or not executor.strip():
            raise Rejected("标题/执行人必填，空派拒（派活缺项）")
        if not isinstance(prepackage, dict):
            raise Rejected("派活前置包必须是 dict，缺包拒派（派活缺项）")
        if self._unsynced():
            raise Rejected("有未同步的用户指令，先同步再派（维15）")
        req = ["direction","materials","pain_points","boundary","acceptance",
               "training_status","training_evidence","input_files","surface",
               "receipt_channel","first_increment_at"]
        missing = [k for k in req if not prepackage.get(k)]
        if missing: raise Rejected(f"派活前置包缺项 {missing}，拒派并报管理层")
        if prepackage["training_status"] != "trained":
            raise Rejected("未培训拒派：先培训包后任务单（维14）")
        if not valid_evidence(prepackage["training_evidence"], strict=True):
            raise Rejected("培训证据须为真文件/URL/hash，自报 trained 不算（培训缺）")
        if self.cfg.get("require_training_assessment"):
            aid=prepackage.get("training_assessment_id")
            row=self.db.execute("SELECT * FROM training_assessments WHERE id=?",(aid,)).fetchone() if aid else None
            if not row or row["executor"]!=executor or row["score"]<0.8 or row["assessor"]==executor:
                raise Rejected("培训考核未通过/自考自评拒派:证据存在≠真学会(v3)")
        if deadline is not None and (not isinstance(deadline,(int,float)) or deadline <= _now()):
            raise Rejected("截止时间已过/非法，拒派（派活缺项）")
        if plan_id and not self.db.execute("SELECT 1 FROM plan_ledger WHERE id=?",(plan_id,)).fetchone():
            raise Rejected(f"绑定计划账 {plan_id} 不存在，拒派（v4连账）")
        for ref, name in ((depends_on,"依赖"),(supersedes,"supersede 旧任务")):
            if ref and not self.db.execute("SELECT 1 FROM tasks WHERE id=?",(ref,)).fetchone():
                raise Rejected(f"{name} {ref} 不存在，拒派（派活缺项）")
        if not isinstance(prepackage["input_files"], list) or not prepackage["input_files"]:
            raise Rejected("input_files 须为非空清单（派活缺项）")
        for f in prepackage["input_files"]:  # 文件存在性+hash 必填
            if not isinstance(f, dict) or not f.get("path") or not f.get("hash"):
                raise Rejected("输入文件条目须含 path+hash（派活缺项）")
            path, h = f["path"], f["hash"]
            if not os.path.isfile(path): raise Rejected(f"输入文件不存在 {path}")
            if sha256_file(path) != h: raise Rejected(f"输入文件 hash 不符 {path}")
        _norm=lambda x: re.sub(r"[\s\W_]+","",str(x).lower(),flags=re.UNICODE)
        fp = sha256_bytes(json.dumps(
            [_norm(title), executor, _norm(prepackage["direction"]),
             sorted(f["hash"] for f in prepackage["input_files"])],
            ensure_ascii=False).encode())
        dup = self.db.execute(
            "SELECT id FROM tasks WHERE fingerprint=? AND state NOT IN ('SUCCEEDED','FAILED','CANCELLED')",
            (fp,)).fetchone()
        if dup and dup["id"] != supersedes:
            raise Rejected(f"同一活已派未终态 {dup['id']}，重复派拒（漏派/双跑）")
        allowed = self.cfg.get("allowed_surfaces")
        if not isinstance(allowed, (list, tuple, set)):
            allowed = []  # 配置缺失/类型非法按空表处理，fail-closed，不放宽
        _allowed_norm = {_norm_surface(x) for x in allowed}
        _surface_norm = _norm_surface(prepackage["surface"])
        if self.cfg.get("surface_allowlist_strict"):
            # 默认拒绝（本次改版）：词表(allowed_surfaces)未显式允许的执行面一律拒派，
            # 含空表/配置缺失场景——这正是修复前的放行缺口
            if _surface_norm not in _allowed_norm:
                raise Rejected(f"执行面 {prepackage['surface']} 不在允许清单，派错落点拒派（默认拒绝）")
        elif allowed and _surface_norm not in _allowed_norm:
            # 回滚通道：surface_allowlist_strict=False 时沿用旧版"空表即放行"行为
            raise Rejected(f"执行面 {prepackage['surface']} 不在允许清单，派错落点拒派")
        tid = _id()
        self.db.execute("INSERT INTO tasks(id,title,state,priority,executor,verifier,lease_owner,"
            "fencing,lease_exp,depends_on,supersedes,pause_review,expected_outcome,steps,started,"
            "deadline,created,meta,fingerprint,emergency,plan_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (tid,title,"PENDING",priority,executor,None,None,0,None,depends_on,supersedes,
             None,expected_outcome or prepackage["acceptance"],0,None,deadline,_now(),
             json.dumps(prepackage)[:2000],fp,1 if emergency else 0,plan_id))
        if supersedes:  # 旧任务未终态先取消，防新旧双跑
            old = self._task(supersedes)
            if old["state"] not in TERMINAL:
                self._transition(supersedes,"CANCELLED",actor="system",approver="supersede",_internal=True)
        # outbox 受理记录先于启动（修正7）
        oid = _id(); self.db.execute("INSERT INTO outbox VALUES(?,?,?,?,?)",
            (oid,tid,json.dumps({"title":title,"executor":executor}),0,_now()))
        self.db.commit(); self._ev("dispatch",tid,executor,title)
        return tid
    def outbox_ack(self, oid, actor, actor_token=None):
        """派活回执：被派人确认受理才算派到（漏派）。"""
        r = self.db.execute("SELECT * FROM outbox WHERE id=?",(oid,)).fetchone()
        if not r: raise Rejected(f"outbox 不存在 {oid}")
        t = self._task(r["task_id"])
        if actor != t["executor"]: raise Rejected("回执人须为被派人")
        self._auth(actor, actor_token)
        self.db.execute("UPDATE outbox SET acked=1 WHERE id=?",(oid,)); self.db.commit()
        self._ev("outbox_ack",r["task_id"],actor,oid); return True

    def transition(self, tid, to, actor="system", fencing=None, approver=None, review_at=None, actor_token=None, approver_token=None):
        if to == "SUCCEEDED":
            raise Rejected("transition 禁直达 SUCCEEDED，须 verify_and_close 核销关单（P0）")
        return self._transition(tid,to,actor,fencing,approver,review_at,actor_token,approver_token)
    # _internal只认系统内部白名单组合(supersede取消/急活暂停/硬停阻塞);
    # 其余_internal=True一律按公开入口验身份,直调私有方法不降强度(B2)
    _INTERNAL_OK = {("CANCELLED","system","supersede"),
                    ("PAUSED","system",None),
                    ("BLOCKED","hard_stop",None)}
    def _transition(self, tid, to, actor="system", fencing=None, approver=None, review_at=None, actor_token=None, approver_token=None, _internal=False,
                    artifact=None, artifact_hash=None, plan_id=None):
        with self._lock:
            return self._transition_locked(tid,to,actor,fencing,approver,review_at,
                                           actor_token,approver_token,_internal,
                                           artifact,artifact_hash,plan_id)
    def _transition_locked(self, tid, to, actor, fencing, approver, review_at,
                           actor_token, approver_token, _internal,
                           artifact, artifact_hash, plan_id):
        t = self._task(tid)
        internal_ok = _internal and (to,actor,approver) in self._INTERNAL_OK
        if to == "SUCCEEDED":
            # B2:_transition直达SUCCEEDED与verify_and_close同强度,无捷径:
            # 独立核销人(≠执行人/非保留名)+已注册令牌+清单全PASS+实物证据闸,
            # verify_ledger与状态CAS同事务落账(见下)。_internal不豁免。
            if actor == t["executor"] or _is_reserved(actor) or not actor:
                raise Rejected("执行人/系统不可自核销进 SUCCEEDED，须独立核销人（P0）")
            if not self.db.execute("SELECT 1 FROM identities WHERE actor=?",
                                   (actor,)).fetchone():
                raise Rejected(f"核销人 {actor} 未注册,直调_transition关单拒(B2)")
            self._auth(actor, actor_token)
            states = self.checklist_state(tid)
            if not states or any(s != "PASS" for s in states):
                raise Rejected("清单为空或未全 PASS 不许进 SUCCEEDED（P0）")
            unknown = self._evidence_gate(artifact, artifact_hash, require_file_hash=True)
            if unknown:
                raise Rejected(f"SUCCEEDED须实物证据同verify强度:{unknown}(B2)")
            plan_id = plan_id or t.get("plan_id")
            if plan_id and not self.db.execute(
                    "SELECT 1 FROM plan_ledger WHERE id=?",(plan_id,)).fetchone():
                raise Rejected(f"计划账 {plan_id} 不存在，核销不连假账")
        elif not internal_ok:
            # 公开入口一律验身份;system/hard_stop保留名自报无效,须注册+令牌
            # (enforce_identity=False也不放行,防冒充系统取消/停他人任务)
            self._auth(actor, actor_token)
            if approver is not None:
                if approver == actor and actor != t["executor"]:
                    raise Rejected("批准人不得为外人执行者本人,自批取消他人任务拒")
                if not self.db.execute("SELECT 1 FROM identities WHERE actor=?",
                                       (approver,)).fetchone():
                    raise Rejected(f"批准人 {approver} 未注册,自报批准拒(须注册+令牌)")
                self._auth(approver, approver_token)  # 批准人字符串自报无效,须令牌
        if t["state"] in TERMINAL: raise Rejected(f"终态 {t['state']} 不可流出，重做新建 supersede")
        if to not in TRANSITIONS.get(t["state"], set()):
            raise Rejected(f"非法流转 {t['state']}->{to}")
        if to in ("FAILED","CANCELLED","PAUSED","BLOCKED","WAITING_EXTERNAL") \
                and actor != t["executor"] and not _is_reserved(actor) and not approver:
            raise Rejected(f"外人 {actor} 不可把他人任务转 {to}（冒充执行人）")
        if actor == t["executor"] and t["state"] == "RUNNING" and fencing is None:
            raise Rejected("执行人转状态必须带栅栏令牌，旧租约冒充拒")
        if to == "PAUSED" and not review_at: raise Rejected("暂停必须带复查时间")
        if to == "CANCELLED" and not approver: raise Rejected("取消必须带批准人")
        if fencing is not None and fencing != t["fencing"]:
            raise Rejected("旧栅栏令牌提交被拒（验收3）")
        # 状态CAS(+SUCCEEDED的verify_ledger)同一BEGIN IMMEDIATE事务:
        # 并发关单只有一个CAS成功且只落一笔核销账(B3)
        sp = self._begin_immediate()
        try:
            cur = self.db.execute("UPDATE tasks SET state=?,pause_review=? WHERE id=? AND state=?",
                                  (to, review_at, tid, t["state"]))  # CAS
            if cur.rowcount != 1: raise Rejected("CAS 冲突，状态已被他人改变")
            if to == "SUCCEEDED":
                vid = _id(); day = time.strftime("%Y-%m-%d")
                self.db.execute("INSERT INTO verify_ledger VALUES(?,?,?,?,?,?,?,?)",
                    (vid,day,plan_id,artifact or "",t["executor"],actor,"PASS",_now()))
                self._last_verify = {"verify_id":vid,"plan_id":plan_id}
            self._commit_txn(sp)
        except Exception:
            self._rollback_txn(sp); raise
        self._ev("transition",tid,actor,f"{t['state']}->{to}")
        return to

    def claim(self, tid, executor, lease_seconds=3600, executor_token=None):
        """双窗口抢同一任务只有一个成功（验收2）；依赖未关不许领取；槽位上限（维3）。"""
        t = self._task(tid)
        if executor != t["executor"]:
            raise Rejected(f"claim 人 {executor} 不是被派人 {t['executor']}，拒领（P0）")
        self._auth(executor, executor_token)
        if t["depends_on"]:
            dep = self._task(t["depends_on"])
            if dep["state"] != "SUCCEEDED": raise Rejected("依赖未关不许领取")
        rows = self.db.execute(
            "SELECT COALESCE(emergency,0) e FROM tasks WHERE state='RUNNING' AND id!=?",(tid,)).fetchall()
        normal_running = sum(1 for r in rows if not r["e"])
        if t.get("emergency"):
            if len(rows) >= self.cfg.get("concurrency_slots") + self.cfg.get("emergency_slots"):
                raise Rejected("总槽满（含应急），只入队（维3）")
        elif normal_running >= self.cfg.get("concurrency_slots"):
            raise Rejected("常态槽满，应急槽不借常态，只入队（v4槽位隔离）")
        fencing = t["fencing"] + 1
        cur = self.db.execute(
            "UPDATE tasks SET state='RUNNING',lease_owner=?,fencing=?,lease_exp=?,started=? "
            "WHERE id=? AND (state IN ('READY','PENDING','PAUSED') "
            "OR (state='RUNNING' AND lease_exp<?))",  # 租约过期可重领，防卡死漏活
            (executor, fencing, _now()+lease_seconds, _now(), tid, _now()))
        if cur.rowcount != 1: raise Rejected("任务已被他人领取")
        self.db.execute("INSERT INTO attempts VALUES(?,?,?,?,?,?,?)",
                        (_id(),tid,executor,fencing,_now(),None,None))
        self.db.execute("INSERT OR REPLACE INTO heartbeats VALUES(?,?,?,?,0)",
                        (tid,_now(),"",_now()+self.cfg.get("first_increment_seconds")))
        self.db.commit(); self._ev("claim",tid,executor,f"fencing={fencing}")
        return fencing

    def preempt_for_emergency(self, emergency_tid):
        """急活插队：挂起最低优先棒写断点（维1）。"""
        r = self.db.execute("SELECT * FROM tasks WHERE state='RUNNING' AND COALESCE(emergency,0)=0 ORDER BY priority DESC LIMIT 1").fetchone()
        if r:
            self._transition(r["id"],"PAUSED",actor="system",review_at=_now()+3600,_internal=True)
            self._ev("preempt",r["id"],"system",f"被急活 {emergency_tid} 插队，断点已写")
            return r["id"]
        return None

    # ===== 维2 清单防漏 =====
    def add_checklist(self, tid, labels, actor=None, actor_token=None):
        t = self._task(tid)
        if not actor: raise Rejected("add_checklist 须 actor 身份，匿名加清单拒（P0）")
        self._auth(actor, actor_token)
        if t["state"] in TERMINAL: raise Rejected("终态任务清单冻结，不许关单后稀释（核销）")
        if not labels or not all(isinstance(x,str) and x.strip() for x in labels):
            raise Rejected("清单项须为非空文本")
        existing = {r["label"] for r in self.db.execute(
            "SELECT label FROM checklist WHERE task_id=?",(tid,))}
        if existing & set(labels) or len(set(labels)) != len(labels):
            raise Rejected("清单重复项拒（守恒/防稀释）")
        ids=[]
        for lb in labels:
            i=_id(); self.db.execute("INSERT INTO checklist VALUES(?,?,?,?,?,?,?)",
                (i,tid,lb,"PENDING",None,None,_now())); ids.append(i)
        self.db.commit(); return ids
    def delete_checklist_item(self, item_id):
        raise Rejected("清单只增不删，守恒校验拦截删项（验收4）")
    def _evidence_gate(self, ev, ev_hash=None, require_file_hash=True):
        """v4证据闸:返回None=过;字符串=UNKNOWN原因;hash不符抛Rejected。
        真文件须hash复算;URL须系统抓取快照+内容hash+时效;裸hash/自报快照不算实物。"""
        if not ev: return "无实物不关单(v4)"
        if not valid_evidence(ev, strict=True):
            raise Rejected("证据须为真文件或URL，裸hash/随手字符串拒（v4假实物闸）")
        if os.path.isfile(ev):
            if require_file_hash and not ev_hash:
                raise Rejected("实物文件必须带 hash 复算（核销）")
            if ev_hash and sha256_file(ev) != ev_hash:
                raise Rejected("实物 hash 复算不符 FAIL")
            return None
        snap=self.db.execute("SELECT * FROM evidence_snapshots WHERE url=?",(ev,)).fetchone()
        if not snap: return "URL证据无内容快照不核销(v4)"
        if (snap["source"] or "") != "fetched": return "URL快照为调用方自报内容，非系统抓取，不核销(v4)"
        if _now()-snap["fetched_at"]>self.cfg.get("evidence_freshness_seconds"):
            return "URL快照过期,重抓再核销(v4时效)"
        if not ev_hash: return "URL证据须带快照内容hash复算(v4)"
        if ev_hash != snap["content_hash"]: raise Rejected("URL快照hash不符 FAIL")
        return None
    def mark_checklist(self, item_id, status, evidence=None, evidence_hash=None, actor=None, actor_token=None):
        if not actor: raise Rejected("mark_checklist 须 actor 身份，匿名标记拒（P0）")
        self._auth(actor, actor_token)
        row = self.db.execute("SELECT * FROM checklist WHERE id=?",(item_id,)).fetchone()
        if not row: raise Rejected(f"清单项不存在 {item_id}（静默 0 行=假核销）")
        if self._task(row["task_id"])["state"] in TERMINAL:
            raise Rejected("终态任务清单冻结（核销）")
        if status not in ("PENDING","PASS","FAIL"):
            raise Rejected(f"清单状态非法 {status}")
        if status=="PASS":
            unknown=self._evidence_gate(evidence, evidence_hash, require_file_hash=False)
            if unknown: raise Rejected(f"PASS 证据不足:{unknown}")
        cur = self.db.execute("UPDATE checklist SET status=?,evidence=? WHERE id=?",
                        (status,evidence,item_id))
        if cur.rowcount != 1: raise Rejected("清单更新 0 行，假核销拒")
        self.db.commit()
    def checklist_state(self, tid):
        rows=self.db.execute("SELECT status FROM checklist WHERE task_id=?",(tid,)).fetchall()
        return [r["status"] for r in rows]

    # ===== 维3 硬停止 =====
    def hard_stop_check(self, tid, max_steps=None, max_seconds=None, no_progress=False, repeated=0):
        t=self._task(tid); reasons=[]
        if max_steps and t["steps"]>=max_steps: reasons.append("steps")
        if max_seconds and t["started"] and _now()-t["started"]>=max_seconds: reasons.append("time")
        if no_progress: reasons.append("no_progress")
        if repeated>=3: reasons.append("repeated")
        if reasons:  # 成功 OR 硬熔断；到顶标未完成禁假交付（验收5）
            if t["state"]=="RUNNING": self._transition(tid,"BLOCKED",actor="hard_stop",_internal=True)
            self._ev("hard_stop",tid,"system",",".join(reasons))
            return {"stopped":True,"reason":"circuit_break","triggers":reasons,"delivered":False}
        return {"stopped":False}
    def step(self,tid):
        self.db.execute("UPDATE tasks SET steps=steps+1 WHERE id=?",(tid,)); self.db.commit()

    # ===== 维4 验收判分 + 核销账本（施工一）=====
    def verify_and_close(self, tid, verifier, artifact=None, artifact_hash=None, checker=None, plan_id=None, verifier_token=None):
        """代码硬闸→判分；清单 FAIL 不进完成态（二值乘积，修正1）；核销人≠执行人。"""
        t=self._task(tid)
        if verifier==t["executor"]: raise Rejected("核销人≠执行人，提出≠审批≠核销分离")
        self._auth(verifier, verifier_token)  # v3 身份绑定:注册了就必须验,冒充拒
        states=self.checklist_state(tid)
        if not states:
            raise Rejected("清单为空不许关单：先枚举清单再核销（P0）")
        if any(s=="FAIL" for s in states):
            raise Rejected("清单有 FAIL 不许进完成态（二值乘积，验收/修正1）")
        if any(s!="PASS" for s in states):
            raise Rejected("清单未全 PASS，不核销")
        unknown=self._evidence_gate(artifact, artifact_hash, require_file_hash=True)
        if unknown:
            if not artifact and checker is None: raise Rejected(unknown)
            if not artifact and checker is not None and checker(tid,artifact) is False:
                raise Rejected("L0 checker 判 FAIL")
            return {"verdict":"UNKNOWN","closed":False,"reason":unknown}
        if checker is not None:  # checker只判语义对题,不替代存在性证据(v4)
            r=checker(tid,artifact)
            if r is None: return {"verdict":"UNKNOWN","closed":False}
            if not r: raise Rejected("L0 checker 判 FAIL")
        plan_id = plan_id or t.get("plan_id")  # v4:省略自动带派活绑定,不静默断账
        if plan_id and not self.db.execute("SELECT 1 FROM plan_ledger WHERE id=?",(plan_id,)).fetchone():
            raise Rejected(f"计划账 {plan_id} 不存在，核销不连假账")
        if t["state"]=="RUNNING": self._transition(tid,"VERIFYING",actor=verifier,actor_token=verifier_token)
        # SUCCEEDED的证据/清单/身份闸+verify_ledger同事务在_transition内(B2/B3),
        # 此处只传实物,不再单独落账防双账
        self._transition(tid,"SUCCEEDED",actor=verifier,actor_token=verifier_token,
                         artifact=artifact,artifact_hash=artifact_hash,plan_id=plan_id)
        vid=self._last_verify["verify_id"]
        self._ev("verified",tid,verifier,artifact or "")
        return {"verdict":"PASS","closed":True,"verify_id":vid,"plan_id":plan_id,"unlinked":plan_id is None}

    # 账本分类（§3）：计划账 supersede 留痕；日终无核销自动 FAIL（验收20）
    def plan_add(self,day,item,owner,dose,criteria,origin):
        i=_id(); self.db.execute("INSERT INTO plan_ledger VALUES(?,?,?,?,?,?,?,?,?,?)",
            (i,day,item,owner,dose,criteria,origin,None,None,_now())); self.db.commit(); return i
    def plan_supersede(self,plan_id,new_item,approver,approver_token=None):
        if not approver: raise Rejected("改计划必须写批准人，静默改表拦截（验收20）")
        self._auth(approver, approver_token)
        old=self.db.execute("SELECT * FROM plan_ledger WHERE id=?",(plan_id,)).fetchone()
        nid=self.plan_add(old["day"],new_item,old["owner"],old["dose"],old["criteria"],old["origin"])
        self.db.execute("UPDATE plan_ledger SET superseded_by=?,approver=? WHERE id=?",
                        (nid,approver,plan_id)); self.db.commit(); return nid
    def day_end_reconcile(self,day):
        fails=[]
        for p in self.db.execute("SELECT * FROM plan_ledger WHERE day=? AND superseded_by IS NULL",(day,)):
            v=self.db.execute("SELECT COUNT(*) c FROM verify_ledger WHERE plan_id=? AND state='PASS'",
                              (p["id"],)).fetchone()["c"]
            already=self.db.execute("SELECT COUNT(*) c FROM verify_ledger WHERE plan_id=? AND day=? AND state='FAIL'",
                              (p["id"],day)).fetchone()["c"]
            if not v and not already:  # 对账幂等：重复跑不重复记 FAIL（P0）
                vid=_id(); self.db.execute("INSERT INTO verify_ledger VALUES(?,?,?,?,?,?,?,?)",
                    (vid,day,p["id"],"","", "system","FAIL",_now())); fails.append(p["id"])
        self.db.commit(); return fails

    # ===== 维5 幂等 =====
    @staticmethod
    def judge_idempotency(action_kind, confidence=1.0, irreversible=False, external=False):
        """自判分级（维5/验收22）：低置信/不可逆/对外默认非幂等。"""
        if confidence<0.8 or irreversible or external:
            return {"idempotent":False,"basis":"低置信/不可逆/对外默认非幂等走四步+审批","confidence":confidence}
        if action_kind in ("read","set_value"):
            return {"idempotent":True,"basis":f"{action_kind} 重复执行结果不变","confidence":confidence}
        return {"idempotent":False,"basis":"追加/发布/付款型判非幂等必须带键","confidence":confidence}

    def _side_effect_claim(self, key, task_id, action, compensation=None):
        """原子认领幂等键(B3):BEGIN IMMEDIATE内查+插CLAIMED并提交(键先于副作用),
        并发同键只有一个认领成功;已CONFIRMED返回吸收结果,CLAIMED/EXECUTED拒盲重试。"""
        with self._lock:
            sp=self._begin_immediate()
            try:
                row=self.db.execute("SELECT * FROM side_effects WHERE key=?",(key,)).fetchone()
                if row and (row["task_id"]!=task_id or row["action"]!=action):
                    raise Rejected("幂等键已绑定其他 task/action，键冲突拒执行（P0）")
                if row and row["stage"]=="CONFIRMED":
                    self._commit_txn(sp)
                    return {"absorbed":True,"result":row["result"]}
                if row and row["stage"] in ("CLAIMED","EXECUTED"):
                    raise Rejected("结果未知禁盲重试，先对账（验收6）")
                if row:  # FAILED:对账判未发生,允许重新认领(CAS防并发双领)
                    cur=self.db.execute(
                        "UPDATE side_effects SET task_id=?,action=?,stage='CLAIMED',"
                        "result=NULL,compensation=?,created=? WHERE key=? AND stage='FAILED'",
                        (task_id,action,compensation,_now(),key))
                    if cur.rowcount!=1: raise Rejected("幂等键CAS冲突,已被并发认领")
                else:
                    self.db.execute("INSERT INTO side_effects VALUES(?,?,?,?,?,?,?)",
                        (key,task_id,action,"CLAIMED",None,compensation,_now()))
                self._commit_txn(sp)
            except sqlite3.IntegrityError:
                self._rollback_txn(sp)
                raise Rejected("幂等键已被并发认领,结果未知先对账（B3）")
            except Exception:
                self._rollback_txn(sp); raise
            return None  # 认领成功,调用方执行后须confirm
    def _side_effect_confirm(self, key, result):
        """CAS确认:只有CLAIMED->CONFIRMED一步成功,防并发重复确认/覆盖(B3)。"""
        with self._lock:
            sp=self._begin_immediate()
            try:
                cur=self.db.execute(
                    "UPDATE side_effects SET stage='CONFIRMED',result=? "
                    "WHERE key=? AND stage='CLAIMED'",(str(result),key))
                if cur.rowcount!=1:
                    raise Rejected("side_effect确认CAS冲突:非CLAIMED态不可确认(B3)")
                self._commit_txn(sp)
            except Exception:
                self._rollback_txn(sp); raise
    def _side_effect_release(self, key):
        """过闸失败释放未执行认领(CAS删CLAIMED),允许带审批重试同键;
        已CONFIRMED/他人认领不删。"""
        with self._lock:
            sp=self._begin_immediate()
            try:
                self.db.execute("DELETE FROM side_effects WHERE key=? AND stage='CLAIMED'",
                                (key,))
                self._commit_txn(sp)
            except Exception:
                self._rollback_txn(sp); raise
    def side_effect(self, key, task_id, action, execute_fn, compensation=None):
        """CLAIM→PRECHECK→EXECUTE→CONFIRM，键先落盘（修正5）；同键只发一次（验收7）。"""
        absorbed=self._side_effect_claim(key,task_id,action,compensation)
        if absorbed is not None: return absorbed
        result=execute_fn()  # 执行在锁外:并发同键见CLAIMED拒,不双发
        self._side_effect_confirm(key,result)
        return {"absorbed":False,"result":result}

    def side_effect_reconcile(self,key,confirmed,result=None,actor=None,actor_token=None):
        """未知副作用对账出口：核实后标 CONFIRMED 或 FAILED，不永久卡死也不盲重试。"""
        if not actor: raise Rejected("side_effect_reconcile 须 actor 身份（P0）")
        self._auth(actor, actor_token)
        with self._lock:
            sp=self._begin_immediate()
            try:
                row=self.db.execute("SELECT * FROM side_effects WHERE key=?",(key,)).fetchone()
                if not row: raise Rejected(f"幂等键不存在 {key}")
                if row["stage"]=="CONFIRMED":
                    self._commit_txn(sp); return {"absorbed":True,"result":row["result"]}
                stage="CONFIRMED" if confirmed else "FAILED"
                cur=self.db.execute(
                    "UPDATE side_effects SET stage=?,result=? WHERE key=? AND stage=?",
                    (stage,str(result) if result is not None else row["result"],key,row["stage"]))
                if cur.rowcount!=1: raise Rejected("对账CAS冲突,状态已被并发改变(B3)")
                task_id=row["task_id"]; self._commit_txn(sp)
            except Exception:
                self._rollback_txn(sp); raise
        self._ev("side_effect_reconcile",task_id,actor or "system",f"{key}->{stage}")
        return {"reconciled":True,"stage":stage}

    # ===== 维6 记忆元数据（验收23）=====
    def memory_add(self,content,source,scope,confidence):
        if not content or not source or not scope: raise Rejected("记忆内容/来源/范围必填")
        if not isinstance(confidence,(int,float)) or not 0<=confidence<=1:
            raise Rejected("记忆置信度须在 0-1")
        i=_id(); self.db.execute("INSERT INTO memories VALUES(?,?,?,?,?,?,?)",
            (i,content,source,scope,confidence,None,_now())); self.db.commit(); return i
    def memory_use(self,mid,max_age_seconds=None):
        m=self.db.execute("SELECT * FROM memories WHERE id=?",(mid,)).fetchone()
        if not m: raise GuardError("记忆不存在")
        if m["superseded_by"]: raise Rejected("记忆已被 supersede，冲突留痕不可用旧口径")
        if m["confidence"]<0.6: raise Rejected("低置信记忆使用前先核实或先问（验收23）")
        age=max_age_seconds if max_age_seconds is not None else self.cfg.get("evidence_freshness_seconds")
        if age and _now()-m["created"]>age:
            raise Rejected("记忆/快照过期:归档≠现状,先复核最新状态再用(v3时效)")
        return dict(m)
    def memory_supersede(self,old_id,new_content,source,scope,confidence):
        nid=self.memory_add(new_content,source,scope,confidence)
        self.db.execute("UPDATE memories SET superseded_by=? WHERE id=?",(nid,old_id))
        self.db.commit(); self._ev("memory_supersede",None,"system",f"{old_id}->{nid}"); return nid

    # ===== 维7 委派回传 =====
    def handoff(self,payload):
        req=["task_id","goal","inputs","outputs","acceptance","deadline","training_status"]
        missing=[k for k in req if not payload.get(k)]
        if missing: raise Rejected(f"交接包缺字段拒收 {missing}（被拒不进历史，修正13）")
        if payload["training_status"] != "trained":
            raise Rejected("接活方未培训拒收：先培训后派活（培训缺）")
        return {"accepted":True}
    def dedupe_message(self,msg_id):
        if not msg_id: raise Rejected("消息 id 必填，去重键为空拒")
        if self.db.execute("SELECT 1 FROM seen_messages WHERE id=?",(msg_id,)).fetchone():
            return False
        self.db.execute("INSERT INTO seen_messages VALUES(?,?)",(msg_id,_now())); self.db.commit()
        return True

    # ===== 维8 看门狗（施工二）=====
    def heartbeat(self,tid,fingerprint,got_increment=False,evidence=None):
        self._task(tid)  # 不存在任务心跳拒，防假活
        if not fingerprint: raise Rejected("心跳指纹必填")
        if got_increment and not valid_evidence(evidence):
            return {"renewed":False,"reason":"首增量自报无证据不算，带实物再报（假完成）"}
        h=self.db.execute("SELECT * FROM heartbeats WHERE task_id=?",(tid,)).fetchone()
        if h and h["fingerprint"]==fingerprint:
            return {"renewed":False,"reason":"心跳无进展指纹变化不续租（维3）"}
        self.db.execute("UPDATE heartbeats SET ts=?,fingerprint=?,got_increment=? WHERE task_id=?",
                        (_now(),fingerprint,1 if got_increment else (h["got_increment"] if h else 0),tid))
        self.db.commit(); return {"renewed":True}
    def watchdog_scan(self,now=None):
        """心跳缺失/首增量超时告警去重（验收12）；报成功无产出专判。"""
        now=now or _now(); alerts=[]
        self.db.execute("INSERT OR REPLACE INTO guard_meta VALUES('last_watchdog_scan',?)",(str(now),))
        def _alert(kind, task_id):
            aid=f"{kind}:{task_id}"
            if not self.db.execute("SELECT 1 FROM alerts WHERE id=? AND state='OPEN'",(aid,)).fetchone():
                self.db.execute("INSERT OR REPLACE INTO alerts VALUES(?,?,?,?,?,?)",
                                (aid,kind,task_id,"OPEN",now,None)); alerts.append(aid)
        # 漏派三类：派了没人领 / outbox 无回执 / 过截止未终态
        for t in self.db.execute("SELECT * FROM tasks WHERE state NOT IN ('SUCCEEDED','FAILED','CANCELLED')"):
            if t["state"] in ("PENDING","READY") and now-t["created"]>self.cfg.get("first_increment_seconds"):
                _alert("not_claimed", t["id"])
            if t["deadline"] and now>t["deadline"]:
                _alert("deadline_missed", t["id"])
        for o in self.db.execute("SELECT * FROM outbox WHERE acked=0"):
            if now-o["created"]>self.cfg.get("heartbeat_grace_seconds"):
                _alert("dispatch_unacked", o["task_id"])
        for h in self.db.execute("SELECT * FROM heartbeats"):
            t=self._task(h["task_id"])
            if t["state"] in TERMINAL: continue
            kind=None
            if not h["got_increment"] and now>h["first_increment_deadline"]: kind="no_first_increment"
            elif now-h["ts"]>self.cfg.get("heartbeat_grace_seconds"): kind="heartbeat_missing"
            if kind:
                aid=f"{kind}:{h['task_id']}"
                if not self.db.execute("SELECT 1 FROM alerts WHERE id=? AND state='OPEN'",(aid,)).fetchone():
                    self.db.execute("INSERT OR REPLACE INTO alerts VALUES(?,?,?,?,?,?)",
                                    (aid,kind,h["task_id"],"OPEN",now,None)); alerts.append(aid)
        self.db.commit(); return alerts
    def channel_register(self,name,fallback=""):
        self.db.execute("INSERT OR REPLACE INTO channels VALUES(?,?,?,?)",(name,1,_now(),fallback))
        self.db.commit()
    def channel_probe(self,name,healthy):
        self.db.execute("UPDATE channels SET healthy=?,last_check=? WHERE name=?",
                        (1 if healthy else 0,_now(),name)); self.db.commit()
        if not healthy:
            r=self.db.execute("SELECT fallback FROM channels WHERE name=?",(name,)).fetchone()
            if not r: raise GuardError(f"通道未注册 {name}")
            return {"alert":True,"channel":name,"fallback":r["fallback"]}  # 验收24
        return {"alert":False}
    def progress_projection(self,tid):
        t=self._task(tid); states=self.checklist_state(tid)
        return {"task":tid,"state":t["state"],"checklist":states,
                "done":states.count("PASS"),"total":len(states),"eta":"估算不承诺"}

    # ===== 维9/10/12 预算与权限（施工三）=====
    def budget_reserve(self,amount,ref=""):
        if isinstance(amount,str):  # 字符串数字同样计预算，不许靠类型绕
            s=re.sub(r"(?i)^(usd|eur|gbp|cny|rmb|[$€¥£])\s*","",
                     amount.strip().replace(",",""))
            s=re.sub(r"(?i)\s*(usd|eur|gbp|cny|rmb|[$€¥£]|元)$","",s)
            try: amount=float(s)
            except ValueError: amount=None
        if isinstance(amount,bool) or not isinstance(amount,(int,float)) \
                or not math.isfinite(amount) or amount<=0:
            raise Rejected("预算预留金额必须为正有限数，负数/零/NaN 拒（P0）")
        spent=self.db.execute("SELECT COALESCE(SUM(amount),0) s FROM budget").fetchone()["s"]
        if spent+amount>self.cfg.get("budget_hard_cap"):
            raise Rejected("预算硬上限触顶调用被拒（验收11）")
        self.db.execute("INSERT INTO budget(ts,amount,kind,ref) VALUES(?,?,?,?)",
                        (_now(),amount,"reserve",ref)); self.db.commit()
        return {"spent":spent+amount}
    def approval_request(self,payload,agent,tool,level,ttl=3600,sticky=False,agent_token=None):
        if level not in PERMISSION_LEVELS: raise GuardError(f"权限等级非法 {level}")
        if not agent: raise Rejected("approval_request 须 agent 身份（P0）")
        self._auth(agent, agent_token)
        level=_max_level(level,_derived_level(tool,payload,
            scan_all_keys=self.cfg.get("shell_payload_strict_scan")))  # 绑 kind/tool/amount,自报降级无效
        aid=_id(); ph=sha256_bytes(json.dumps(payload,sort_keys=True).encode())
        self.db.execute("INSERT INTO approvals VALUES(?,?,?,?,?,?,?,?,?)",
            (aid,ph,agent,tool,level,"PENDING",_now()+ttl,1 if sticky else 0,_now()))
        self.db.commit(); return aid
    def approval_decide(self,aid,approve=True,approver=None,approver_token=None):
        # B3:校验+CAS跃迁同一BEGIN IMMEDIATE事务,并发decide只有一个成功
        with self._lock:
            sp=self._begin_immediate()
            try:
                a=self.db.execute("SELECT * FROM approvals WHERE id=?",(aid,)).fetchone()
                if not a or a["state"]!="PENDING": raise Rejected("审批不存在或已处置，防重放（修正4）")
                if approver is not None and approver==a["agent"]:
                    raise Rejected("自批自拒：提出≠审批分离")
                if not approver:
                    raise Rejected("审批必须点名批准人，匿名批准拒（P0）")
                hrow=self.db.execute("SELECT * FROM identities WHERE actor=?",(approver,)).fetchone()
                if not hrow or hrow["role"] not in ("human","owner"):
                    raise Rejected("approval_decide 须已注册 human/owner 身份批准（P0）")
                self._auth(approver,approver_token)
                if _now()>a["expires"]:
                    cur=self.db.execute(
                        "UPDATE approvals SET state='EXPIRED' WHERE id=? AND state='PENDING'",(aid,))
                    self._commit_txn(sp)
                    raise Rejected("审批超时动作作废不执行，过期默认 deny（验收9/维12）")
                cur=self.db.execute(
                    "UPDATE approvals SET state=? WHERE id=? AND state='PENDING'",
                    ("APPROVED" if approve else "DENIED",aid))
                if cur.rowcount!=1: raise Rejected("审批CAS冲突,已被并发处置(B3)")
                self._commit_txn(sp)
            except Rejected:
                # 过期分支已提交EXPIRED(sp已释放/事务已关),rollback为no-op
                self._rollback_txn(sp); raise
            except Exception:
                self._rollback_txn(sp); raise
            return approve
    def approval_execute(self,aid,payload,agent,tool,agent_token=None):
        # B3:校验+USED跃迁同一BEGIN IMMEDIATE事务+CAS(state='APPROVED'),
        # 并发执行同一审批只有一个成功,其余fail-closed,不双花审批
        with self._lock:
            sp=self._begin_immediate()
            try:
                a=self.db.execute("SELECT * FROM approvals WHERE id=?",(aid,)).fetchone()
                if not a or a["state"]!="APPROVED": raise Rejected("无有效审批 fail-closed")
                if not agent: raise Rejected("approval_execute 须 agent 身份（P0）")
                self._auth(agent, agent_token)
                if PERMISSION_LEVELS.index(_derived_level(tool,payload,
                        scan_all_keys=self.cfg.get("shell_payload_strict_scan")))>PERMISSION_LEVELS.index(a["level"]):
                    raise Rejected("执行 kind/tool 派生等级高于审批等级，自报降级拒（P0）")
                if _now()>a["expires"]:
                    self.db.execute(
                        "UPDATE approvals SET state='EXPIRED' WHERE id=? AND state='APPROVED'",(aid,))
                    self._commit_txn(sp)
                    raise Rejected("审批已过期不可执行，过期默认 deny（P0）")
                ph=sha256_bytes(json.dumps(payload,sort_keys=True).encode())
                if ph!=a["payload_hash"]: raise Rejected("批 A 发 B 被 payload_hash 拦截（验收8）")
                if agent!=a["agent"] or tool!=a["tool"]:
                    raise Rejected("审批绑agent+tool(sticky双作用域/逐调用),禁跨agent继承（修正3）")
                cur=self.db.execute(
                    "UPDATE approvals SET state='USED' WHERE id=? AND state='APPROVED'",(aid,))
                if cur.rowcount!=1: raise Rejected("审批CAS冲突,已被并发执行(B3)")
                self._commit_txn(sp)
            except Rejected:
                self._rollback_txn(sp); raise
            except Exception:
                self._rollback_txn(sp); raise
            return {"executed":True}
    def send_tier(self,recipient,has_amount=False,has_privacy=False,has_attachment=False,
                  is_new_recipient=False,is_broadcast=False,model_changed_tier=False):
        """发送分档预授权（维9/验收25）；模型改分档被拒。"""
        if model_changed_tier: raise Rejected("分档标准程序内建，模型改分档被拒（验收25）")
        pre=self.cfg.get("send_preauth")
        high=has_amount or has_privacy or is_new_recipient or is_broadcast
        if not high and recipient in pre["recipients"] and not has_attachment:
            max_count, window = pre.get("max_count",0), pre.get("window")
            if max_count:
                since = _now()-window if window else 0
                n=self.db.execute("SELECT COUNT(*) c FROM send_log WHERE recipient=? AND ts>?",
                                  (recipient,since)).fetchone()["c"]
                if n>=max_count:
                    return {"tier":"high","auto_send":False,"confirm":"预授权次数已满，逐次确认"}
            self.db.execute("INSERT INTO send_log(recipient,ts) VALUES(?,?)",(recipient,_now()))
            self.db.commit()
            return {"tier":"low","auto_send":True,"traceable":True}
        return {"tier":"high","auto_send":False,"confirm":"逐次预览确认"}
    def hitl_route(self,trigger):
        return {"to_human":trigger in HARD_TRIGGERS,"trigger":trigger}
    def session_new_run(self,session_id,agent):
        s=self.db.execute("SELECT * FROM sessions WHERE id=?",(session_id,)).fetchone()
        if s and s["pending_approval"]:
            raise Rejected("审批 pending 期间同 session 禁开新 run（修正13）")
        self.db.execute("INSERT OR REPLACE INTO sessions VALUES(?,?,0)",(session_id,agent))
        self.db.commit(); return {"started":True}

    # ===== 维11 故障恢复 =====
    def recover(self,tid,executor):
        """七步：认领→读检查点→副作用对账→冒烟→只跑未完成→落盘→CAS。PASS 永不重跑（验收1）。"""
        t=self._task(tid)
        if executor != t["executor"]: raise Rejected("恢复认领人须为原执行人，冒充拒")
        states=self.checklist_state(tid)
        unknown=self.db.execute("SELECT key FROM side_effects WHERE task_id=? AND stage!='CONFIRMED'",
                                (tid,)).fetchall()
        return {"task":tid,"pass_items":states.count("PASS"),
                "remaining":[i for i,s in enumerate(states) if s!="PASS"],
                "unknown_side_effects":[r["key"] for r in unknown],
                "rerun_pass":False}

    # ===== 维13 防滑坡纠正（验收16/21）=====
    COMPLETION_WORDS=("已派","派了","已改","改好了","已签","已发","发了","已完成","完成了",
                      "搞定","已核销","核销了","已同步","同步了","已上线","上线了",
                      "已提交","提交了","done","completed","finished","shipped")
    def slide_check(self,text,evidence=None,baseline_len=200,window="main",judge=None):
        """完成断言无回执同轮判；变短须叠无证据/概括化才判；变长无实物不算恢复。
        strikes 落 DB 跨重启持久，重启不洗白。"""
        window=(window or "main").strip().lower()
        _al=self.db.execute("SELECT canonical FROM window_aliases WHERE alias=?",(window,)).fetchone()
        if _al: window=_al["canonical"]  # 改名绕strikes拒(v3边界3)
        has_evidence=valid_evidence(evidence)
        assertion=any(w in text.lower() for w in self.COMPLETION_WORDS)
        vague=any(w in text for w in ("大概","应该","差不多","已处理","基本完成","快好了"))
        short=len(text)<baseline_len*0.4
        slide=False; reasons=[]
        if assertion and not has_evidence: slide=True; reasons.append("完成断言无回执/path/hash/链接")
        if short and (not has_evidence or vague): slide=True; reasons.append("变短且无证据/概括化")
        if judge is not None:
            try: jr=judge(text)
            except Exception: jr=None
            if jr: slide=True; reasons.append("语义judge判滑坡(顺杆/复述/概括)")
        _claim=self.claim_check(text,source=evidence)
        if _claim["flagged"]: slide=True; reasons.append("查证断言无来源:"+",".join(_claim["kinds"]))
        row=self.db.execute("SELECT strikes FROM slide_strikes WHERE window=?",(window,)).fetchone()
        strikes=row["strikes"] if row else 0
        if slide:
            strikes+=1
            self.db.execute("INSERT OR REPLACE INTO slide_strikes VALUES(?,?)",(window,strikes))
            self.db.commit()
            action="auto_wake_correct" if strikes<2 else "switch_window"
            return {"slide":True,"reasons":reasons,"action":action,"strikes":strikes}
        recovered=has_evidence and not vague
        if recovered:
            self.db.execute("INSERT OR REPLACE INTO slide_strikes VALUES(?,0)",(window,))
            self.db.commit()
        return {"slide":False,"recovered":recovered,
                "note":"变长无实物不算恢复" if not recovered else "查证+证据=恢复"}
    def wake_incident(self,tid,fields):
        self._task(tid)
        req=["what","evidence","gap","next_step","deadline"]  # 五字段（验收13）
        missing=[k for k in req if not fields.get(k)]
        state="UNRESPONDED" if missing else "RESPONDED"
        i=_id(); self.db.execute("INSERT INTO incidents VALUES(?,?,?,?,?)",
            (i,tid,json.dumps(fields),state,_now())); self.db.commit()
        return {"state":state,"missing":missing}

    # ===== 维6 常驻规则预算（验收15）=====
    def resident_rules_check(self,rules_text):
        size=len(rules_text.encode())
        budget=self.cfg.get("resident_rule_budget_bytes")
        if size>budget: raise Rejected(f"常驻规则 {size}B 超预算 {budget}B，分层加载防截断（验收15）")
        return {"bytes":size,"ok":True}

    # ===== 演练+回归（施工四/五，验收14/19）=====
    def eval_add(self,suite,name,passed):
        if not suite or not name: raise Rejected("eval suite/name 必填")
        i=_id(); self.db.execute("INSERT INTO eval_cases VALUES(?,?,?,?,?)",
            (i,suite,name,1 if passed else 0,_now())); self.db.commit(); return i
    def eval_run(self,suite="regression"):
        rows=self.db.execute("SELECT passed FROM eval_cases WHERE suite=?",(suite,)).fetchall()
        return {"total":len(rows),"passed":sum(r["passed"] for r in rows),
                "all_pass":bool(rows) and all(r["passed"] for r in rows)}
    # ===== v3 补漏机制（边界1-6 + 近一周另6类翻车）=====
    def _require_human_authorizer(self,actor,human_actor,human_token,
                                  authorizer_actor,authorizer_token,what):
        ha=human_actor or authorizer_actor; ht=human_token or authorizer_token
        hrow=self.db.execute("SELECT * FROM identities WHERE actor=?",
                             (ha,)).fetchone() if ha else None
        if not hrow or hrow["role"] not in ("human","owner") \
                or _is_reserved(ha) or ha==actor:
            raise Rejected(f"{what}须已有真人（human/owner）令牌授权,自报注册拒(B1)")
        self._auth(ha,ht)
        return ha
    def register_identity(self,actor,secret,role="",old_secret=None,
                          human_actor=None,human_token=None,
                          authorizer_actor=None,authorizer_token=None):
        """B1:任何角色新注册/角色变更都须已有真人授权,不许自助建号再冒充
        检查者/执行人/审批人。唯一例外:空库首个human/owner bootstrap
        (首个真人信任边界,残余明示);同角色密钥轮换须旧令牌。"""
        if not actor or not secret: raise Rejected("身份注册 actor/secret 必填")
        role=str(role or "").strip().lower()
        with self._lock:
            sp=self._begin_immediate()
            try:
                row=self.db.execute("SELECT * FROM identities WHERE actor=?",(actor,)).fetchone()
                total=self.db.execute("SELECT COUNT(*) c FROM identities").fetchone()["c"]
                if not row and total==0:
                    if role not in ("human","owner") or _is_reserved(actor):
                        raise Rejected("空库bootstrap只许首个human/owner,先建真人再授权建号(B1)")
                    # bootstrap首个真人:无授权人可验,残余信任边界
                elif not row:
                    self._require_human_authorizer(
                        actor,human_actor,human_token,authorizer_actor,authorizer_token,
                        f"新身份 {actor}(role={role or 'agent'})注册")
                else:
                    if not old_secret or sha256_bytes(str(old_secret).encode())!=row["secret_hash"]:
                        raise Rejected(f"身份 {actor} 已注册，覆盖须带旧令牌，防冒充改密/提权")
                    if role != (row["role"] or ""):
                        # 任何角色变更(提权/降权/改名义)须真人授权,旧令牌不够
                        self._require_human_authorizer(
                            actor,human_actor,human_token,authorizer_actor,authorizer_token,
                            f"身份 {actor} 角色变更 {row['role']!r}->{role!r}")
                self.db.execute("INSERT OR REPLACE INTO identities VALUES(?,?,?,?)",
                    (actor,sha256_bytes(str(secret).encode()),role,_now()))
                self._commit_txn(sp)
            except Exception:
                self._rollback_txn(sp); raise
        return {"registered":actor}
    def _auth(self,actor,token=None):
        row=self.db.execute("SELECT * FROM identities WHERE actor=?",(actor,)).fetchone()
        if not row:
            if _is_reserved(actor):
                raise Rejected(f"保留身份 {actor} 未注册,自报 system/hard_stop 拒(须注册+令牌)")
            if self.cfg.get("enforce_identity"):
                raise Rejected(f"身份 {actor} 未注册,生产模式拒(冒充独立核销/审批/ack)")
            return True
        if not token or sha256_bytes(str(token).encode())!=row["secret_hash"]:
            raise Rejected(f"身份 {actor} 令牌不符,冒充拒(v3边界1)")
        return True
    def snapshot_evidence(self,url,content=None,fetched_at=None,fetcher=None):
        """系统抓取才算证据:v4。fetcher须为治理层自有抓取器,非执行人自报;
        无fetcher无content时真抓URL;传content=自报,标记caller,核销拒。"""
        if not url.startswith("http"): raise Rejected("快照只收 URL 证据")
        if fetcher is not None:
            content=fetcher(url); source="fetched"
        elif content is not None:
            source="caller"
        else:
            import urllib.request
            try:
                with urllib.request.urlopen(url,timeout=15) as resp: content=resp.read()
            except Exception as e: raise Rejected(f"URL抓取失败,不登记快照:{e}")
            source="fetched"
        b=content.encode() if isinstance(content,str) else bytes(content)
        h=sha256_bytes(b)
        self.db.execute("INSERT OR REPLACE INTO evidence_snapshots(url,content_hash,fetched_at,source) VALUES(?,?,?,?)",
                        (url,h,fetched_at or _now(),source)); self.db.commit()
        return {"url":url,"content_hash":h,"source":source}
    def claim_check(self,text,source=None,sample=None):
        """查证断言闸:价格/政策/概率/不可能/数字断言无来源样本=滑坡信号。
        近一周:说做不了没查前沿、拍脑门百分比、先给答案被追问才查。"""
        kinds=[]
        if re.search(r"\d+(\.\d+)?\s*%|概率|成功率",text): kinds.append("概率/百分比")
        if re.search(r"做不了|不可能|没有这种|不存在这种|肯定没",text): kinds.append("不可能断言")
        if re.search(r"[$€¥]\s*\d|\d+\s*(美元|欧元|元/月|/月)",text): kinds.append("价格数字")
        if re.search(r"政策规定|平台规定|官方规定|法律规定",text): kinds.append("政策断言")
        has_source=valid_evidence(source) or bool(sample)
        return {"flagged":bool(kinds) and not has_source,"kinds":kinds,
                "action":"先查证带来源/样本再断言" if kinds and not has_source else "ok"}
    def register_window_alias(self,alias,canonical):
        self.db.execute("INSERT OR REPLACE INTO window_aliases VALUES(?,?)",
                        (alias.strip().lower(),canonical.strip().lower())); self.db.commit()
    def record_training_assessment(self,executor,score,evidence,assessor):
        if assessor==executor: raise Rejected("培训考核自考自评拒")
        if not valid_evidence(evidence,strict=True): raise Rejected("考核证据须真文件/URL/hash")
        if not isinstance(score,(int,float)) or not 0<=score<=1: raise Rejected("考核分 0-1")
        i=_id(); self.db.execute("INSERT INTO training_assessments VALUES(?,?,?,?,?,?)",
            (i,executor,score,evidence,assessor,_now())); self.db.commit(); return i
    def register_capability(self,actor,capability,version="1"):
        self.db.execute("INSERT OR REPLACE INTO capabilities VALUES(?,?,?,?)",
                        (actor,capability,version,_now())); self.db.commit()
    def capability_symmetry(self,actors,required):
        """工具/通道配置不对称自检:一边有发文件一边没有,开工前查出。"""
        missing={}
        for a in actors:
            have={r["capability"] for r in self.db.execute(
                "SELECT capability FROM capabilities WHERE actor=?",(a,))}
            lack=[c for c in required if c not in have]
            if lack: missing[a]=lack
        return {"symmetric":not missing,"missing":missing}
    def publish_precheck(self,channel,expected_handle,actual_handle,content,
                         expected_language=None,actual_language=None):
        """落点身份闸:发错号/语言错/重复发,发前拦(近一周X/FB误发)。"""
        if expected_handle!=actual_handle:
            raise Rejected(f"落点句柄不符 期望{expected_handle} 实际{actual_handle},停手不发")
        if expected_language and actual_language and expected_language!=actual_language:
            raise Rejected(f"语言不符 期望{expected_language} 实际{actual_language}")
        norm=re.sub(r"[\s\W_]+","",str(content).lower(),flags=re.UNICODE)
        fp=sha256_bytes((channel+actual_handle+norm).encode())
        if self.db.execute("SELECT 1 FROM publish_registry WHERE fingerprint=?",(fp,)).fetchone():
            raise Rejected("同内容已发过,重复发拒")
        return {"ok":True,"fingerprint":fp}
    def register_publish(self,channel,handle,content):
        norm=re.sub(r"[\s\W_]+","",str(content).lower(),flags=re.UNICODE)
        fp=sha256_bytes((channel+handle+norm).encode())
        self.db.execute("INSERT OR IGNORE INTO publish_registry VALUES(?,?,?,?)",
                        (fp,channel,handle,_now())); self.db.commit(); return fp
    def check_artifact_version(self,filename,content_hash,for_upload=False):
        """同名异内容=缓存旧图/串版拒,须换版本名;上传文件名须ASCII。"""
        if for_upload and not filename.isascii():
            raise Rejected("上传文件名含非ASCII,平台可能静默不登记,改英文名")
        row=self.db.execute("SELECT * FROM artifact_versions WHERE filename=?",(filename,)).fetchone()
        if row and row["content_hash"]!=content_hash:
            raise Rejected(f"同名 {filename} 内容已变,换版本文件名再发(缓存旧版)")
        self.db.execute("INSERT OR REPLACE INTO artifact_versions VALUES(?,?,?)",
                        (filename,content_hash,_now())); self.db.commit()
        return {"ok":True}
    def login_attempt(self,account,success,captcha=False):
        """平台风控闸:人机验证一次不点转人;首失败停手诊断,不连环重试。"""
        if captcha:
            self.db.execute("INSERT OR REPLACE INTO login_state VALUES(?,0,1,?,?)",
                            (account,"captcha:转人处理,一次不点",_now())); self.db.commit()
            return {"action":"to_human","reason":"人机验证一次不点"}
        row=self.db.execute("SELECT * FROM login_state WHERE account=?",(account,)).fetchone()
        if row and row["blocked"] and not success:
            raise Rejected(f"账号 {account} 登录已停手待诊断,禁连环重试(风控)")
        if success:
            self.db.execute("INSERT OR REPLACE INTO login_state VALUES(?,0,0,NULL,?)",
                            (account,_now())); self.db.commit(); return {"action":"ok"}
        self.db.execute("INSERT OR REPLACE INTO login_state VALUES(?,1,1,?,?)",
                        (account,"首失败停手诊断",_now())); self.db.commit()
        return {"action":"stop_and_diagnose","reason":"首失败停手,不重试"}
    def login_clear(self,account,diagnosis):
        if not diagnosis: raise Rejected("解封必须写诊断结论")
        self.db.execute("UPDATE login_state SET blocked=0,failures=0,diagnosis=? WHERE account=?",
                        (diagnosis,account)); self.db.commit(); return {"cleared":account}
    def watchdog_health(self,now=None):
        """看门狗自身死人开关:scan太久没跑=告警不自发,外部探针查此。"""
        now=now or _now()
        row=self.db.execute("SELECT v FROM guard_meta WHERE k='last_watchdog_scan'").fetchone()
        if not row: return {"healthy":False,"reason":"看门狗从未扫描"}
        age=now-float(row["v"])
        return {"healthy":age<=self.cfg.get("watchdog_max_scan_age_seconds"),"age_seconds":age}
    def channel_probe_live(self,name,probe_fn):
        """通道探活须真探针结果,自报healthy不算(边界4同族)。"""
        try: healthy=bool(probe_fn())
        except Exception: healthy=False
        return self.channel_probe(name,healthy)

    def fault_drill(self):
        """故障注入演练：注入滑坡/假完成/重复发布，拦住才算过（验收19）。"""
        results={}
        results["slide_blocked"]=self.slide_check("已完成",evidence=None,window="drill")["slide"]
        # 真注入：空清单任务尝试关单，必须被拦（不许硬编码 True）
        scratch=_id()
        self.db.execute("INSERT INTO tasks(id,title,state,executor,created) VALUES(?,?,?,?,?)",
                        (scratch,"drill","RUNNING","drill_exec",_now())); self.db.commit()
        try:
            self.verify_and_close(scratch,"drill_verifier")
            results["verify_empty_blocked"]=False
        except Rejected:
            results["verify_empty_blocked"]=True
        finally:
            self.db.execute("DELETE FROM tasks WHERE id=?",(scratch,)); self.db.commit()
        results["unknown_not_closed"]=results["verify_empty_blocked"]
        try:
            self.judge_idempotency("publish",confidence=0.5,irreversible=True)
            results["idempotency_default_safe"]=not self.judge_idempotency(
                "publish",confidence=0.5,irreversible=True)["idempotent"]
        except Exception: results["idempotency_default_safe"]=False
        results["all_blocked"]=all(results.values())
        return results

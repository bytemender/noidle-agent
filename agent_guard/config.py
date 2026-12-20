"""配置层：机制焊死、参数可调。安全类参数不自适应放宽（方案 §6）。"""
import copy

DEFAULTS = {
    "first_increment_seconds": 300,          # 首增量 5 分钟
    "concurrency_slots": 3,
    "emergency_slots": 1,
    "slide_sensitivity": "medium",           # low/medium/high
    "heartbeat_grace_seconds": 300,
    "channel_check_seconds": 300,
    "budget_hard_cap": 1000,                 # 安全类：只许收紧/人工改
    "approval_threshold": "send",            # 安全类
    "quota_tier": "balanced",                # 省电/均衡/全开（选择题）
    "allowed_surfaces": [],                  # 执行面用户定义
    "send_preauth": {"recipients": [], "max_count": 0, "window": None},
    "surface_allowlist_strict": True,        # v7安全类:allowed_surfaces未显式允许的执行面默认一律拒派；
                                              # False=回滚旧版"空表即放行"行为（仅应急回滚用）
    "amount_unknown_key_strict": True,       # v7安全类:未知数值键默认计入付款累计兜底；
                                              # False=回滚旧版"未知键不计累计"行为（仅应急回滚用）
    "sensitive_field_default_deny": True,    # v7安全类:未知字段名默认按irreversible(需审批)处理，
                                              # 只有明确普通字段白名单才判normal；False=回滚旧版行为
    "shell_payload_strict_scan": True,       # v7安全类:任意键值都扫危险命令/设备路径特征，
                                              # 未知命令按结构性特征兜底；False=回滚旧版"仅扫固定键名"行为
    "resident_rule_budget_bytes": 8192,
    "enforce_identity": True,                # 默认开:未注册身份拒核销/审批/同步ack,防冒充
    "require_training_assessment": False,    # v3: 开则派活须带通过的培训考核
    "evidence_freshness_seconds": 86400,     # v3: URL快照/记忆时效
    "watchdog_max_scan_age_seconds": 600,    # v3: 看门狗自身死人开关
    "approval_rate_limit": 20,               # v6安全类:审批频控/小时,调用方不可自报放宽
    "approval_window_seconds": 3600,
    "payment_cumulative_limit": 100,         # v6安全类:拆分付款累计上限[设计],用户人工改
    "payment_window_seconds": 86400,
    "sampling_floor": 0.05,                  # v6安全类:抽检下限
    "sampling_floor_high_risk": 0.20,
    "retry_limit": 3,                        # v6:根任务重试熔断[设计]
    "watchdog_period_seconds": 600,          # v6:看门狗周期,系统时间判停摆
}
SAFETY_KEYS = {"budget_hard_cap", "approval_threshold", "enforce_identity", "approval_rate_limit",
               "payment_cumulative_limit", "sampling_floor", "sampling_floor_high_risk",
               "surface_allowlist_strict", "amount_unknown_key_strict",
               "sensitive_field_default_deny", "shell_payload_strict_scan"}
QUOTA_TIERS = {"saver": "步骤/验证轮次减少，完整度下降",
               "balanced": "默认验证轮次",
               "full": "全量验证，额度消耗最高"}

class ConfigError(Exception): pass

class Config:
    def __init__(self, overrides=None):
        self._v = copy.deepcopy(DEFAULTS)
        self._set = set(); self.history = []
        for k, v in (overrides or {}).items():
            self.set(k, v, source="init")

    def get(self, k):
        if k not in DEFAULTS: raise ConfigError(f"未知配置项 {k}")
        return copy.deepcopy(self._v[k])

    def set(self, k, v, source="user", force=False):
        # 双写静默覆盖必须报错（深读修正15）
        if k not in DEFAULTS: raise ConfigError(f"未知配置项 {k}")
        if k in SAFETY_KEYS and source not in ("user","init","rollback"):
            raise ConfigError(f"安全类参数 {k} 只许用户人工改，source={source} 拒")
        if k in self._set and self._v[k] != v and not force:
            raise ConfigError(f"配置双写冲突 {k}: {self._v[k]!r} vs {v!r}，须显式 force 并留痕")
        old = self._v[k]; self._v[k] = copy.deepcopy(v); self._set.add(k)
        self.history.append({"key": k, "old": old, "new": v, "source": source})

    def adapt(self, k, v, basis=""):
        """自适应微调：安全类禁止放宽，调整留痕可回滚。"""
        if k in SAFETY_KEYS:
            raise ConfigError(f"安全类参数 {k} 不自适应放宽，只许收紧或用户人工改")
        old = self._v[k]
        self.set(k, v, source=f"adapt:{basis}", force=True)
        return {"key": k, "old": old, "new": v, "basis": basis}

    def rollback(self, k):
        for h in reversed(self.history):
            if h["key"] == k:
                self.set(k, h["old"], source="rollback", force=True); return h["old"]
        raise ConfigError(f"{k} 无调整记录")

"""V13 探针：四查正反例 + V12 回归。运行：python3 test_v13.py，末尾 ALL PASS。"""
import os, sys
sys.path.insert(0, os.getcwd())
from agent_guard.config import Config
from agent_guard.v6 import V6Guard

g = V6Guard(db_path=":memory:", config=Config(overrides={}))
FAILS = []

def check(label, cond, detail=""):
    print(f"[{'PASS' if cond else 'FAIL'}] {label}  {detail}")
    if not cond:
        FAILS.append(label)

GOOD = ("结论是曝光起来了但点击没跟上。Fiverr 近 7 天 231 曝光、0 点击、0 订单。"
        "问题出在封面标题不勾人，不是流量没进来。数据窗今晚 21:47 出漏斗分析报告。"
        "我明早拿结论改封面。但是样本只有 7 天，风险是误判季节因素，先看点击率再定。")
ok, miss = g.check_reply_depth(GOOD)
check("正常回复通过", ok, str(miss))

ok, miss = g.check_reply_depth("ok.")
check("V12短答仍拦", not ok and "too_short_medium_or_below" in miss, str(miss))
ok, miss = g.check_reply_depth("好。", user_asked_short=True)
check("用户要求短答放行", ok, str(miss))

# 1 查依据：裸数字+数据二字、无强证据
NO_EVIDENCE = ("结论是效果不错。数据显示有几个方面在变好。问题出在节奏还没稳住。"
               "我今晚出报告给你看。但是风险是判断太早。样本还不够大，"
               "需要再等一段时间才能确认趋势是不是真的成立，不能急着下结论。")
ok, miss = g.check_reply_depth(NO_EVIDENCE)
check("无具体依据打回", not ok and "no_concrete_evidence" in miss, str(miss))

# 2 复述顺杆
USER = "资料管理员要收集什么数据保存什么数据标好日期别拿旧数据来用还要定期拆解头部视频和爆款数据"
ECHO = ("对，资料管理员要收集数据保存数据标好日期别拿旧数据来用，"
        "还要定期拆解头部视频和爆款数据，这样用的时候直接拿来用方便很多。"
        "我接下来今晚把方案文件交给你看。但是风险是范围太大，"
        "一开始铺太开反而落不了地，所以先从最常用的几类开始整理归档。")
ok, miss = g.check_reply_depth(ECHO, user_text=USER)
check("复述顺杆打回", not ok and ("echo_no_independent_judgment" in miss
      or "agreement_only_no_judgment" in miss or "no_independent_judgment" in miss), str(miss))

# 3 下一步 vague
VAGUE_NEXT = ("结论是 231 曝光说明第一步走通了，问题出在点击率为 0，封面要改。"
              "下一步继续推进，后续跟进落实。但是风险是改封面期间曝光可能回落，"
              "需要观察至少 7 天数据才能判断新封面到底有没有效果，不能急着下结论。")
ok, miss = g.check_reply_depth(VAGUE_NEXT)
check("下一步喊口号打回", not ok and "vague_next_step" in miss, str(miss))

# 4 方案糊弄：标题清单无标准
PADDED_PLAN = ("资料管理员方案如下，全面系统地加强管理机制，完善流程确保有效落实。\n"
               "1. 收集管理\n2. 保存管理\n3. 日期管理\n4. 拆解管理\n5. 索引管理\n6. 预警管理\n"
               "结论是按这个方案推进就能提升效率，问题出在以前没人管。"
               "我今晚把方案文件交出去。但是风险是执行不到位，机制再好也要有人盯着落地才行。")
ok, miss = g.check_reply_depth(PADDED_PLAN)
check("糊弄方案打回", not ok and any(m.startswith("plan_") for m in miss), str(miss))

# 4b 真方案通过：条目带负责人时点标准
REAL_PLAN = ("结论是资料窗今天建，问题出在台账散落没人管，账号记混就是证据。\n"
             "1. 资料窗今晚 21:17 前建索引，登记 193 个文件 path+hash\n"
             "2. 审计窗每日抽查 3 件，hash 实算不过记 FAIL\n"
             "3. 数据窗周日上午交周表，头部基准标来源口径\n"
             "4. 我周日晚 22:00 汇总讨论，调整同轮清旧口径\n"
             "但是风险是第一周登记量大，资料窗可能漏项，审计抽查兜底。")
ok, miss = g.check_reply_depth(REAL_PLAN)
check("真方案通过", ok, str(miss))

print()
if FAILS:
    print(f"FAIL: {FAILS}"); sys.exit(1)
print("ALL PASS")

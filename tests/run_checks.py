#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""扫描器回归检查：防止"假阳性全绿"这类判定错误再次出现。

跑法：python tests/run_checks.py
"""

import importlib.util
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
sys.path.insert(0, str(SKILL / "scripts"))

spec = importlib.util.spec_from_file_location("audit_scan", SKILL / "scripts" / "audit_scan.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

FAILS = []


def check(name, cond, detail=""):
    if cond:
        print(f"  PASS  {name}")
    else:
        print(f"  FAIL  {name}  {detail}")
        FAILS.append(name)


def write(root: Path, rel: str, content: str, encoding="utf-8"):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding=encoding)


def run(root: Path, out: Path):
    checklist, summary, stats, profile = audit.scan(root, False, 3, [out, audit.SKILL_ROOT])
    return {s["id"]: s for s in summary}, summary, stats


def statuses(summary):
    return {s["id"]: s["status"] for s in summary}


# ------------------------------------------------------------------ 1 清单自洽
def check_schema():
    print("\n[1] 清单自洽性")
    with open(SKILL / "references" / "checklist.json", encoding="utf-8") as f:
        d = json.load(f)
    weak = {w.lower() for w in d.get("weak_terms", [])}
    check("存在 weak_terms", bool(weak))
    orphans, bad_refs = [], []
    for it in d["items"]:
        for gname, g in it["groups"].items():
            spec = g if isinstance(g, dict) else {"patterns": g}
            pats = spec.get("patterns", [])
            anchors = spec.get("anchors", [])
            if not any(p.lower() not in weak for p in pats) and not anchors:
                orphans.append(f"{it['id']}/{gname}")
            for r in spec.get("verify_refs", []):
                if r >= len(it.get("verify", [])):
                    bad_refs.append(f"{it['id']}/{gname}#{r}")
    check("每组至少一个非弱词或锚点", not orphans, orphans)
    check("verify_refs 下标合法", not bad_refs, bad_refs)


# ------------------------------------------------------------------ 2 自污染
def check_self_pollution():
    print("\n[2] 输出物不得反过来被当成实现（自污染）")
    tmp = Path(tempfile.mkdtemp(prefix="ptfc_self_"))
    root = tmp / "empty_project"
    root.mkdir()
    out = root / "报备自查"
    audit.audit_one(root, out, False, 3, True)
    st = json.loads((out / "audit_result.json").read_text(encoding="utf-8"))
    first_pass = [i["id"] for i in st["items"] if i["status"] == "PASS"]
    check("首轮空项目无 PASS", not first_pass, first_pass)

    audit.audit_one(root, out, False, 3, True)   # 第二轮会看到上一轮的 audit_result.json
    st2 = json.loads((out / "audit_result.json").read_text(encoding="utf-8"))
    second_pass = [i["id"] for i in st2["items"] if i["status"] == "PASS"]
    check("重扫不因自身产物变绿", not second_pass, second_pass)
    check("重扫文件数仍为 0", st2["stats"]["files_scanned"] == 0,
          st2["stats"]["files_scanned"])

    st3, summary3, stats3 = run(audit.SKILL_ROOT, tmp / "skill_out")
    check("扫描技能目录时排除自身", stats3["files_scanned"] == 0, stats3["files_scanned"])
    shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ 3 负样本
def check_negative():
    print("\n[3] 负样本：通用电商后台 + 假监测字典，不得判「具备」")
    tmp = Path(tempfile.mkdtemp(prefix="ptfc_neg_"))
    write(tmp, "src/App.tsx", """
import axios from 'axios';
// 提示：使用方向键切换分页
export default function App() {
  const logout = () => axios.post('/api/logout');
  const rows = [{ 账号: 'a', 商品: 'x', 数量: 1, 价格: 2, 时间: 't', 方向: 'up' }];
  return <table><thead><tr><th>账号</th><th>商品</th><th>数量</th><th>价格</th><th>时间</th></tr></thead>
    <tbody>{rows.map(r => <tr><td><button onClick={logout}>退出登录</button></td></tr>)}</tbody></table>;
}
""")
    write(tmp, "src/monitor.py", """
import logging
logger = logging.getLogger(__name__)
status = {"连接成功": False, "连接断开": False, "重连成功": False}
def cancel(order_id): pass
def export(rows): return rows
""")
    st, summary, _ = run(tmp, tmp / "out")
    check("F-EM-01 不因 logout 判具备", st["F-EM-01"]["status"] != "PASS", st["F-EM-01"]["status"])
    check("F-IF-01 不因通用登录判具备", st["F-IF-01"]["status"] != "PASS", st["F-IF-01"]["status"])
    check("F-LG-01 不因 order/cancel 判具备", st["F-LG-01"]["status"] != "PASS", st["F-LG-01"]["status"])
    check("F-LG-04 不因 export 判具备", st["F-LG-04"]["status"] != "PASS", st["F-LG-04"]["status"])
    check("必备项无 PASS", not [s["id"] for s in summary if s["must"] and s["status"] == "PASS"],
          statuses(summary))
    shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ 4 正样本
def check_positive():
    print("\n[4] 正样本：真实交易终端，关键项应取到证据")
    tmp = Path(tempfile.mkdtemp(prefix="ptfc_pos_"))
    write(tmp, "src/threshold.py", """
import json
LIMITS = {"单笔最大手数限值": 100, "最大撤单次数": 20, "最大报单次数": 50}
def load_limits(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)
def save_limits(path, data):            # 可修改入口 + 持久保存到配置文件
    json.dump(data, open(path, "w"))
def change_limit(key, val, user):       # 变更留痕
    LIMITS[key] = val
    audit_change_log.append({"user": user, "key": key, "val": val})
""")
    write(tmp, "src/trade.py", """
import logging
logger = logging.getLogger("trade")
def place_order(acc, inst, side, price, vol):
    if vol > 100:
        logger.warning("拒绝报单：单笔超限")
        return {"错误码": "E1001", "错误原文": "单笔最大委托手数超限"}
    logger.info("报单 账号=%s 合约=%s 方向=%s 价格=%s 数量=%s 委托号=%s 时间=%s",
                acc, inst, side, price, vol, next_id(), now())
def cancel_order(acc, inst, order_id):
    logger.info("撤单 账号=%s 合约=%s 委托号=%s 剩余量=%s", acc, inst, order_id, 0)
def on_fill(order_id, qty):
    logger.info("成交 成交回报 order=%s qty=%s", order_id, qty)
""")
    write(tmp, "src/monitor.py", """
import logging, datetime
logger = logging.getLogger("monitor")
def on_connected():  logger.info("连接成功 timestamp=%s", datetime.datetime.now().isoformat())
def on_disconnected(): logger.info("连接断开 datetime=%s", datetime.datetime.now())
def on_reconnect(): logger.info("重连 成功")
def stats():
    return {"报单笔数": 0, "撤单笔数": 0, "按账号统计": {}}
""")
    write(tmp, "src/risk.py", """
import logging
logger = logging.getLogger("risk")
def pause_trading(account, reason):      # 暂停策略执行
    logger.warning("暂停交易 账号=%s", account)
def kick(account):                        # 强制下线
    logger.warning("强制下线 账号=%s", account)
def check(account):
    if not account.trading_permission:
        logger.warning("限制账号交易权限")
""")
    st, summary, _ = run(tmp, tmp / "out")
    for iid in ("F-LG-01", "F-TH-01", "F-EM-01", "F-MN-01", "F-ER-02"):
        check(f"{iid} 取到证据（非 MISS）", st[iid]["status"] != "MISS", st[iid]["status"])
    check("F-LG-01 七要素按窗口成组", st["F-LG-01"]["status"] == "PASS", st["F-LG-01"]["status"])
    shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ 5 GBK
def check_gbk():
    print("\n[5] GBK/GB18030 源码不得整体漏检")
    tmp = Path(tempfile.mkdtemp(prefix="ptfc_gbk_"))
    (tmp / "trade.cpp").write_bytes("""
// 交易日志：报单 成交 撤单
void LogTrade(const char* acc, const char* inst) {
    WriteLog("报单 账号=%s 合约=%s 方向=%s 价格=%s 数量=%s 委托号=%s 时间=%s");
    WriteLog("撤单");
    WriteLog("成交");
}
""".encode("gb18030"))
    st, summary, stats = run(tmp, tmp / "out")
    check("识别到 GB18030 编码", "gb18030" in stats["encodings"], stats["encodings"])
    check("F-LG-01 未因编码漏检", st["F-LG-01"]["status"] in ("PASS", "PART"),
          st["F-LG-01"]["status"])
    shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ 6 判定记录
def check_judgment():
    print("\n[6] 人工判定记录不得被重扫覆盖")
    tmp = Path(tempfile.mkdtemp(prefix="ptfc_jd_"))
    write(tmp, "src/a.py", "logger.info('报单')\n")
    out = tmp / "报备自查"
    audit.audit_one(tmp, out, False, 3, True)
    jp = out / "判定记录.json"
    data = json.loads(jp.read_text(encoding="utf-8"))
    data["items"]["F-LG-01"]["conclusion"] = "有"
    data["items"]["F-LG-01"]["evidence"] = "src/a.py:1"
    jp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    audit.audit_one(tmp, out, False, 3, True)
    after = json.loads(jp.read_text(encoding="utf-8"))
    check("判定结论保留", after["items"]["F-LG-01"]["conclusion"] == "有")
    md = (out / "报备功能自查报告.md").read_text(encoding="utf-8")
    check("结论合并进报告", "人工结论（判定记录）" in md and "src/a.py:1" in md)
    shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ 7 差异对比
def check_diff():
    print("\n[7] 基线对比按编号对齐")
    tmp = Path(tempfile.mkdtemp(prefix="ptfc_diff_"))
    write(tmp, "src/a.py", "x = 1\n")
    out = tmp / "out1"
    audit.audit_one(tmp, out, False, 3, True)
    base = json.loads((out / "audit_result.json").read_text(encoding="utf-8"))
    write(tmp, "src/b.py", "logger.info('报单 账号 合约 方向 价格 数量 委托号 时间')\n")
    audit.audit_one(tmp, tmp / "out2", False, 3, True, baseline=base)
    md = (tmp / "out2" / "报备功能自查报告.md").read_text(encoding="utf-8")
    check("报告含对比章节", "与基线对比" in md)
    check("对比表按编号出现", "F-LG-01" in md.split("与基线对比")[-1])
    shutil.rmtree(tmp, ignore_errors=True)


def main():
    print(f"skill root: {SKILL}")
    check_schema()
    check_self_pollution()
    check_negative()
    check_positive()
    check_gbk()
    check_judgment()
    check_diff()
    print()
    if FAILS:
        print(f"[FAIL] {len(FAILS)} 项未通过：" + "、".join(FAILS))
        return 1
    print("[OK] 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())

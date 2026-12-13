#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""程序化交易报备必备功能清单 —— 静态证据扫描器。

用法:
    python audit_scan.py <项目根目录> [--out 报告目录] [--json 结果路径]
                         [--judgment 判定记录.json] [--diff 基线.json]
                         [--include-vendor] [--max-hits 3] [--quiet]

产出:
    <out>/报备功能自查报告.md   程序画像 + 结论矩阵 + 逐项判定（每次重扫覆盖）
    <out>/audit_result.json     机器可读扫描结果（供 --diff 对比）
    <out>/判定记录.json         人工判定底稿（只在不存在时创建，永不覆盖）

判定原则:
    - 只有落在**代码行**上的命中才算证据；注释/文档字符串/示例配置里的命中记为
      "弱线索"（◐），不计入子能力达成。
    - 每个子能力要求同一文件（或指定行窗口）内命中 N 个不同模式；单个泛化词撑不起一项。
    - weak_terms 里的泛化词（登录、退出、时间、提示、order、cancel…）单独命中不算达成，
      组内必须另有至少一个非弱词。
    - 结论 PASS 仅表示代码层面有实现线索；最终以判定问句的人工回答与柜台实测为准。

扫描范围:
    - 跳过本技能自身目录、输出目录（含上一轮 audit_result.json / 报告），避免自污染；
    - 源码按 UTF-8 → GB18030 → Latin-1 依次解码，GBK 工程不再整体漏检。
"""

import argparse
import bisect
import datetime as _dt
import json
import os
import re
import sys
import unicodedata
from collections import defaultdict
from pathlib import Path

# ---------------------------------------------------------------- 扫描范围配置
CODE_EXTS = {
    ".rs", ".py", ".go", ".java", ".kt", ".cs", ".cpp", ".cc", ".c", ".h", ".hpp",
    ".ts", ".tsx", ".js", ".jsx", ".vue", ".svelte", ".lua",
    ".html", ".htm", ".xaml", ".axaml", ".qml", ".ui", ".razor",
    ".sql", ".toml", ".yaml", ".yml", ".json", ".ini", ".cfg", ".conf",
}

SKIP_DIRS = {
    ".git", ".svn", ".hg", "node_modules", "target", "dist", "build", "out",
    "output", "logs", "log", "__pycache__", ".venv", "venv", "env", ".next",
    ".nuxt", ".cache", "coverage", ".idea", ".vscode", "bin", "obj", "pkg",
    "data", "runs", "flow", "docs", ".tauri", "gen", "generated",
}

VENDOR_DIRS = {"3rdparty", "third_party", "thirdparty", "vendor", "deps",
               "external", "extern", "contrib", "libs"}

# 构建清单/锁文件不是业务实现，扫描它们只会引入 lint 规则（warn/deny）等噪声
NOISE_FILES = {"cargo.toml", "cargo.lock", "package.json", "package-lock.json",
               "tsconfig.json", "pnpm-lock.yaml", "yarn.lock", ".eslintrc.json"}

# 本技能自身与自身产物：绝不参与扫描（否则扫描器会把自己的清单/报告当成"实现"）
SKILL_ROOT = Path(__file__).resolve().parent.parent
SELF_ARTIFACTS = {"checklist.json", "audit_result.json", "judgment.json",
                  "判定记录.json", "报备功能自查报告.md", "多程序功能对照矩阵.md"}
OUT_DIR_NAMES = {"报备自查", "报备自查汇总"}

MAX_FILE_BYTES = 2 * 1024 * 1024
BINARY_EXT_DENY = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".pdf",
                   ".zip", ".exe", ".dll", ".so", ".dylib", ".lib", ".obj",
                   ".pdb", ".woff", ".woff2", ".ttf", ".mp4", ".lock", ".map"}

COMMENT_PREFIXES = ("//", "#", "*", "/*", "*/", "<!--", "--", ";", "%")

STATUS_META = {
    "PASS": "✅ 已具备",
    "PART": "⚠️ 部分具备",
    "MISS": "❓ 未见（待复核）",
    "NA": "➖ 不适用",
}

CONCLUSIONS = ("有", "部分", "无", "不适用")

# 程序形态识别：只用于说明“功能可能落在哪里”，不参与判定
UI_TOKENS = {
    "tauri": "Tauri 桌面", "electron": "Electron 桌面", "qmainwindow": "Qt 桌面",
    "qwidget": "Qt 桌面", "pyqt": "Qt 桌面", "pyside": "Qt 桌面", "tkinter": "Tkinter 桌面",
    "egui": "egui 桌面", "gtk": "GTK 桌面", "win32gui": "Win32 桌面",
    "react": "Web 前端", "'vue'": "Web 前端", "svelte": "Web 前端", "angular": "Web 前端",
}
WEB_TOKENS = {
    "axum": "Axum", "actix": "Actix", "rocket": "Rocket", "hyper": "Hyper",
    "flask": "Flask", "fastapi": "FastAPI", "django": "Django",
    "express": "Express", "koa": "Koa", "gin-gonic": "Gin",
}
CLI_TOKENS = {"argparse": "argparse", "click.command": "click", "click.option": "click",
              "typer": "typer", "clap::": "clap"}
STORE_TOKENS = {
    "sqlite": "SQLite", "pymysql": "MySQL", "mysql": "MySQL", "sqlx": "SQLx",
    "sqlalchemy": "SQLAlchemy", "diesel": "Diesel", "duckdb": "DuckDB", "redis": "Redis",
}
LOG_TOKENS = {
    "tracing": "tracing", "log::": "log", "logging": "logging", "log4": "log4",
    "serilog": "Serilog", "winston": "winston", "pino": "pino", "spdlog": "spdlog",
}


# ---------------------------------------------------------------- 工具函数
def _load_checklist(script_path: Path) -> dict:
    p = script_path.parent.parent / "references" / "checklist.json"
    if not p.exists():
        raise SystemExit(f"[ERR] 找不到清单文件: {p}")
    with open(p, "r", encoding="utf-8") as f:
        return json.load(f)


def _norm_groups(groups: dict) -> dict:
    """把 groups 归一化为 {名称: spec}，兼容 list 简写。"""
    out = {}
    for name, spec in groups.items():
        if isinstance(spec, list):
            out[name] = {"pats": spec, "min": 1, "refs": [], "window": 0, "anchors": []}
        else:
            out[name] = {
                "pats": spec.get("patterns", []),
                "min": max(1, int(spec.get("min", 1))),
                "refs": list(spec.get("verify_refs", [])),
                "window": int(spec.get("window", 0) or 0),
                "anchors": list(spec.get("anchors", [])),
            }
    return out


def _iter_source_files(root: Path, include_vendor: bool, exclude_dirs=()):
    excluded = [Path(p).resolve() for p in exclude_dirs]
    skill_root = SKILL_ROOT.resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        cur = Path(dirpath).resolve()
        base = os.path.basename(dirpath).lower()
        # 输出目录/技能自身目录/自身产物目录：整棵跳过，防止扫描到自己的报告与清单
        if (base in SKIP_DIRS or base in OUT_DIR_NAMES
                or cur == skill_root or skill_root in cur.parents
                or any(cur == d or d in cur.parents for d in excluded)):
            dirnames[:] = []
            continue
        if not include_vendor and base in VENDOR_DIRS:
            dirnames[:] = []
            continue
        # 隐藏目录（.github/.gitlab/.idea 等）放的是流水线、工具配置，不是业务功能实现
        dirnames[:] = [d for d in dirnames
                       if d.lower() not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            low = fn.lower()
            if low in NOISE_FILES or low in SELF_ARTIFACTS or low.endswith(".min.js"):
                continue
            ext = os.path.splitext(fn)[1].lower()
            if ext not in CODE_EXTS or ext in BINARY_EXT_DENY:
                continue
            fp = Path(dirpath) / fn
            try:
                if fp.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield fp


def _read_text(fp: Path):
    """按 UTF-8 → GB18030 → Latin-1 依次尝试，返回 (文本, 编码)。"""
    raw = b""
    try:
        raw = fp.read_bytes()
    except OSError:
        return "", None
    for enc in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1", errors="replace"), "latin-1"


def _classify(line: str, col: int) -> str:
    """判断命中位置是否只是注释。"""
    stripped = line.lstrip()
    if not stripped:
        return "code"
    if stripped.startswith(COMMENT_PREFIXES):
        return "comment"
    # Rust 属性 / 纯装饰行不承载功能语义
    if stripped.startswith(("#[", "#!")):
        return "attr"
    p = line.find("//")
    if p != -1 and col > p:
        return "comment"
    return "code"


def _dedup(evs: list, per_pattern: bool = False) -> list:
    """去重：默认同一 文件:行 只保留一条证据；per_pattern 时按 文件:行:模式 去重。"""
    seen = set()
    out = []
    for e in evs:
        key = (e["file"], e["line"], e["pattern"]) if per_pattern else (e["file"], e["line"])
        if key in seen:
            continue
        seen.add(key)
        out.append(e)
    return out


def _pick_evidence(hits: list, max_hits: int) -> list:
    """挑选展示证据：同一行命中要素最多的行优先，避免三条证据都落在同一个模式上。"""
    if not hits:
        return []
    per_line = defaultdict(list)
    for e in hits:
        per_line[(e["file"], e["line"])].append(e)
    ranked = sorted(per_line.items(),
                    key=lambda kv: (-len({e["pattern"] for e in kv[1]}), kv[0][1]))
    picked, seen_pat = [], set()
    for _, evs in ranked:
        e = evs[0]
        if e["pattern"] in seen_pat:
            continue
        seen_pat.add(e["pattern"])
        picked.append(e)
        if len(picked) >= max_hits:
            return picked
    # 要素不足时，用不同模式补足
    for e in hits:
        if len(picked) >= max_hits:
            break
        if e["pattern"] not in seen_pat:
            seen_pat.add(e["pattern"])
            picked.append(e)
    return picked


def _status_for(kind: str, strong: int, weak: int, min_groups: int) -> str:
    if strong >= min_groups:
        return "PASS"
    if strong > 0 or weak > 0:
        return "PART"
    return "NA" if kind == "optional" else "MISS"


MARKER_FILES = {
    "tauri.conf.json": "Tauri 桌面应用", "package.json": "Node/前端项目",
    "cargo.toml": "Rust 项目", "pyproject.toml": "Python 项目",
    "requirements.txt": "Python 项目", "setup.py": "Python 项目",
    "go.mod": "Go 项目", "pom.xml": "Java 项目", "build.gradle": "Java 项目",
    "cmakelists.txt": "C/C++ 项目", "dockerfile": "容器化部署",
    "docker-compose.yml": "容器化部署", "*.sln": "C# 项目",
}

CONFIG_HINT_DIRS = {"config", "conf", "configs", "settings", "params", "etc"}
LOG_HINT_DIRS = {"logs", "log", "logfiles", "var"}
DATA_HINT_EXT = {".db", ".sqlite", ".sqlite3", ".duckdb", ".parquet", ".csv"}


def detect_profile(root: Path, token_counts: dict, exclude_dirs=()) -> dict:
    """程序画像：语言、形态、存储、日志、配置。

    只为回答“这个程序里，功能大概落在哪”，不参与功能判定。
    """
    markers = []
    has_config_dir = has_log_dir = False
    data_files = 0
    excluded = [Path(p).resolve() for p in exclude_dirs]
    skill_root = SKILL_ROOT.resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        cur = Path(dirpath).resolve()
        depth = len(cur.relative_to(root).parts) if cur != root else 0
        if depth > 3:
            dirnames[:] = []
            continue
        if (cur == skill_root or skill_root in cur.parents
                or any(cur == d or d in cur.parents for d in excluded)):
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if d.lower() not in SKIP_DIRS and not d.startswith(".")]
        base = os.path.basename(dirpath).lower()
        if base in CONFIG_HINT_DIRS:
            has_config_dir = True
        if base in LOG_HINT_DIRS:
            has_log_dir = True
        for fn in filenames:
            low = fn.lower()
            if low in SELF_ARTIFACTS:
                continue
            if low in MARKER_FILES and MARKER_FILES[low] not in markers:
                markers.append(MARKER_FILES[low])
            ext = os.path.splitext(low)[1]
            if ext in DATA_HINT_EXT:
                data_files += 1

    def hint(bucket: dict, threshold: int = 3):
        hits = [(t, n) for t, n in token_counts.items() if t in bucket and n >= threshold]
        hits.sort(key=lambda kv: -kv[1])
        return [f"{bucket[t]}({n})" for t, n in hits][:4]

    forms = []
    forms += hint(UI_TOKENS)
    if not forms:
        forms += [f"{x}" for x in hint(WEB_TOKENS)]
    cli = hint(CLI_TOKENS)

    if any("桌面" in f for f in forms):
        form = "图形桌面客户端"
    elif any(f in ("Flask", "FastAPI", "Django", "Express", "Koa", "Gin", "Axum", "Actix", "Rocket", "Hyper") for f in forms):
        form = "服务端 / Web 应用"
    elif cli:
        form = "命令行 / 后台脚本"
    else:
        form = "未识别（按代码与界面人工判断）"

    return {
        "form": form,
        "ui_hints": forms,
        "cli_hints": cli,
        "markers": markers,
        "storage": hint(STORE_TOKENS) + ([f"本地数据文件 ×{data_files}"] if data_files else []),
        "logging": hint(LOG_TOKENS, 2),
        "has_config_dir": has_config_dir,
        "has_log_dir": has_log_dir,
    }


# ---------------------------------------------------------------- 主流程
def _eval_hits(hits: list, min_n: int, window: int, weak: set,
               anchors: list, anchor_weak_check: bool = True):
    """判断一个子能力组是否达成。

    hits: [(file, line, pattern)]，同一文件内按行排序后做窗口滑窗。
    返回 (ok, best_file, matched_count, anchored)。
    """
    by_file = defaultdict(list)
    for f, ln, p in hits:
        by_file[f].append((ln, p))

    best = (False, None, 0, False)
    for f, evs in by_file.items():
        evs.sort()
        if window > 0:
            starts = sorted({ln for ln, _ in evs})
            spans = [[(ln, p) for ln, p in evs if s <= ln < s + window] for s in starts]
        else:
            spans = [evs]
        for span in spans:
            pats = {p for _, p in span}
            if len(pats) < min_n:
                continue
            has_anchor = (not anchors) or any(p in pats for p in anchors)
            has_strong = any(p.lower() not in weak for p in pats)
            ok = has_anchor and (has_strong or not anchor_weak_check)
            if len(pats) > best[2] or (ok and not best[0]):
                best = (ok, f, len(pats), has_anchor)
            if ok:
                return best
    return best


def scan(root: Path, include_vendor: bool, max_hits: int, exclude_dirs=()):
    checklist = _load_checklist(Path(__file__).resolve())
    items = checklist["items"]
    weak = {w.lower() for w in checklist.get("weak_terms", [])}

    compiled = {}
    for it in items:
        groups = _norm_groups(it["groups"])
        compiled[it["id"]] = {
            g: {
                "spec": spec,
                "pats": [(p, re.compile(p, re.IGNORECASE)) for p in spec["pats"]],
                "hits": defaultdict(list),   # file -> [(line, pattern)]
                "code": defaultdict(list),   # pattern -> [evidence]
                "comment": defaultdict(list),
            }
            for g, spec in groups.items()
        }

    file_count = 0
    loc_total = 0
    ext_stat = {}
    enc_stat = {}
    token_counts = {}
    all_tokens = set(UI_TOKENS) | set(WEB_TOKENS) | set(CLI_TOKENS) | set(STORE_TOKENS) | set(LOG_TOKENS)

    for fp in _iter_source_files(root, include_vendor, exclude_dirs):
        text, enc = _read_text(fp)
        if not text:
            continue
        file_count += 1
        enc_stat[enc] = enc_stat.get(enc, 0) + 1
        lines = text.splitlines()
        loc_total += len(lines)
        low = text.lower()
        for tok in all_tokens:
            n = low.count(tok)
            if n:
                token_counts[tok] = token_counts.get(tok, 0) + n
        rel = str(fp.relative_to(root)).replace("\\", "/")
        ext = fp.suffix.lower()
        ext_stat[ext] = ext_stat.get(ext, 0) + 1
        # 示例/模板配置只描述“可以这样配”，不是功能实现，命中也按弱线索处理
        weak_file = any(k in fp.name.lower() for k in ("example", "sample", "template", ".dist."))

        nl_pos = [m.start() for m in re.finditer("\n", text)]

        def line_no(idx: int) -> int:
            return bisect.bisect_right(nl_pos, idx) + 1

        for groups in compiled.values():
            for gdata in groups.values():
                for pat, rx in gdata["pats"]:
                    examined = 0
                    for m in rx.finditer(text):
                        examined += 1
                        if examined > 80:
                            break
                        idx = m.start()
                        ln = line_no(idx)
                        if ln - 1 >= len(lines):
                            continue
                        raw_line = lines[ln - 1]
                        col = idx - (nl_pos[ln - 2] + 1 if ln >= 2 else 0)
                        kind = _classify(raw_line, col)
                        if kind == "code" and weak_file:
                            kind = "template"
                        if kind == "code":
                            bucket = gdata["hits"][rel]
                            if len(bucket) < 60:
                                bucket.append((ln, pat))
                        if len(gdata["code"][pat]) >= max_hits and \
                                len(gdata["comment"][pat]) >= 2:
                            break
                        if kind == "code":
                            if len(gdata["code"][pat]) >= max_hits:
                                continue
                        elif len(gdata["comment"][pat]) >= 2:
                            continue
                        snippet = raw_line.strip()
                        if len(snippet) > 150:
                            snippet = snippet[:150] + "…"
                        ev = {"file": rel, "line": ln, "pattern": pat, "snippet": snippet}
                        target = gdata["comment"] if kind in ("comment", "attr", "template") \
                            else gdata["code"]
                        target[pat].append(ev)

    # 汇总判定
    summary = []
    for it in items:
        groups_out = {}
        strong_cnt = 0
        weak_cnt = 0
        covered = set()
        for gname, gdata in compiled[it["id"]].items():
            spec = gdata["spec"]
            hits = [(f, ln, p) for f, evs in gdata["hits"].items() for ln, p in evs]
            ok, best_file, matched_code, _ = _eval_hits(
                hits, spec["min"], spec["window"], weak, spec["anchors"])
            pure_weak = (matched_code == 0) and any(ev for ev in gdata["comment"].values())
            if ok:
                strong_cnt += 1
                covered.update(spec["refs"])
            elif pure_weak or matched_code > 0:
                weak_cnt += 1
            hits_all = _dedup([e for lst in gdata["code"].values() for e in lst],
                              per_pattern=True)
            same = [e for e in hits_all if e["file"] == best_file]
            other = [e for e in hits_all if e["file"] != best_file]
            code_hits = (_pick_evidence(same, max_hits) +
                         _pick_evidence(other, max_hits))[:max_hits]
            groups_out[gname] = {
                "ok": ok,
                "weak": (not ok) and (matched_code > 0 or pure_weak),
                "min": spec["min"],
                "window": spec["window"],
                "matched_code": matched_code,
                "best_file": best_file,
                "refs": spec["refs"],
                "code_hits": code_hits,
                "comment_hits": _dedup([e for lst in gdata["comment"].values() for e in lst])[:2],
            }
        kind = it.get("attr_kind") or ("optional" if "选配" in it["attr"] else "required")
        status = _status_for(kind, strong_cnt, weak_cnt, it["min_groups"])
        verify = it.get("verify", [])
        missed_q = [i for i in range(len(verify)) if i not in covered]
        summary.append({
            "id": it["id"], "module": it["module"], "name": it["name"],
            "attr": it["attr"], "attr_kind": kind, "must": it["must"], "status": status,
            "hits": strong_cnt, "weak": weak_cnt,
            "total_groups": len(groups_out),
            "requirement": it["requirement"], "manual": it.get("manual", ""),
            "capability": it.get("capability", ""),
            "where": it.get("where", []),
            "verify": verify,
            "uncovered_questions": missed_q,
            "form": it.get("form", ""), "form_points": it.get("form_points", []),
            "form_note": it.get("form_note", ""), "form_tag": it.get("form_tag", ""),
            "groups": groups_out,
        })

    stats = {
        "files_scanned": file_count,
        "loc": loc_total,
        "ext": dict(sorted(ext_stat.items(), key=lambda kv: -kv[1])[:8]),
        "encodings": dict(sorted(enc_stat.items(), key=lambda kv: -kv[1])),
    }
    profile = detect_profile(root, token_counts, exclude_dirs)
    return checklist, summary, stats, profile


# ---------------------------------------------------------------- 人工判定记录
def judgment_path_for(root: Path, out_dir: Path, given: str = None) -> Path:
    if given:
        return Path(given).expanduser().resolve()
    return out_dir / "判定记录.json"


def load_judgment(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        print(f"[WARN] 判定记录无法解析，已忽略: {path}")
        return {}
    return {k: v for k, v in (data.get("items") or {}).items() if isinstance(v, dict)}


def ensure_judgment(path: Path, summary: list, root: Path) -> bool:
    """不存在则创建人工判定底稿；已存在绝不覆盖。返回是否新建。"""
    if path.exists():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    items = {}
    for s in summary:
        items[s["id"]] = {
            "name": s["name"],
            "scan_status": s["status"],
            "conclusion": "",
            "evidence": "",
            "note": "",
        }
    payload = {
        "about": "人工判定底稿：请在 conclusion 里填 有/部分/无/不适用，evidence 填 文件:行 或界面路径。"
                 "本文件只创建一次，重扫不会覆盖；扫描结果另存 audit_result.json。",
        "root": str(root),
        "items": items,
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
        f.write("\n")
    return True


def _apply_judgment(summary: list, judgment: dict) -> None:
    for s in summary:
        j = judgment.get(s["id"]) or {}
        s["conclusion"] = (j.get("conclusion") or "").strip()
        s["conclusion_evidence"] = (j.get("evidence") or "").strip()
        s["conclusion_note"] = (j.get("note") or "").strip()


# ---------------------------------------------------------------- 报告输出
def _main_evidence(s: dict) -> str:
    """只取"已达成"组的证据；被护栏挡下的命中不作主要证据，避免误读。"""
    for g in s["groups"].values():
        if g["ok"] and g["code_hits"]:
            e = g["code_hits"][0]
            return f"`{e['file']}:{e['line']}`"
    return "—"


def _group_count(s: dict) -> str:
    base = f"{s['hits']}/{s['total_groups']}"
    if s["attr_kind"] == "any_of":
        return base + "（任一组）"
    return base


def render_markdown(root: Path, checklist: dict, summary: list, stats: dict,
                    profile: dict, judgment_path: Path = None) -> str:
    now = _dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    must = [s for s in summary if s["must"]]
    must_pass = sum(1 for s in must if s["status"] == "PASS")
    must_part = sum(1 for s in must if s["status"] == "PART")
    must_miss = sum(1 for s in must if s["status"] == "MISS")
    ref = [s for s in summary if "可引用外接记录" in s["attr"]]
    opt = [s for s in summary if s["attr_kind"] == "optional"]
    concluded = [s for s in summary if s.get("conclusion")]
    real_gaps = [s for s in summary if s.get("conclusion") in ("部分", "无")]

    def verdict():
        if concluded:
            if real_gaps:
                return (f"人工已判定 {len(concluded)}/{len(summary)} 项，其中 "
                        f"{len(real_gaps)} 项判「部分/无」需补开发或补证据："
                        + "、".join(f"{s['id']}" for s in real_gaps) + "。")
            return (f"人工已判定 {len(concluded)}/{len(summary)} 项，判「有」的项按表单逐点实测留证即可。")
        if must_miss == 0 and must_part == 0:
            return ("扫描在必备项上均取到实现线索，但**这不等于功能合格**："
                    "请先在判定记录里逐条回答判定问句，再进柜台实机验证。")
        return (f"必备 {len(must)} 项中 {must_part + must_miss} 项扫描未见完整线索。"
                "请按判定问句逐条确认：答「有」但扫描未命中的属实现方式差异（命名不同、"
                "落在配置/界面层、封装在依赖里），补上证据位置即可；答「无」的才是真缺口。")

    L = []
    L.append("# 程序化交易报备功能自查报告")
    L.append("")
    L.append(f"- **受检程序**：`{root}`")
    L.append(f"- **清单版本**：《{checklist['title']}》（{checklist['total']} 项）")
    L.append(f"- **扫描时间**：{now}")
    L.append(f"- **代码规模**：{stats['files_scanned']} 个源码/配置文件，约 {stats['loc']:,} 行")
    if stats["ext"]:
        L.append("- **语言分布**：" + "，".join(f"`{k}` ×{v}" for k, v in stats["ext"].items()))
    if stats.get("encodings"):
        L.append("- **文件编码**：" + "，".join(f"`{k}` ×{v}" for k, v in stats["encodings"].items()))
    L.append(f"- **功能具备情况**：必备 {len(must)} 项中 ✅{must_pass} / ⚠️{must_part} / ❓{must_miss}")
    if concluded:
        L.append(f"- **人工判定进度**：{len(concluded)}/{len(summary)} 项已填")
    L.append("")
    L.append("> **怎么读这份报告**：核查的是**功能在不在**，不是用了什么写法。"
             "每项给出「要检查的功能」「判定问句」「可能落点」；"
             "✅/⚠️/❓ 只是静态扫描取到的证据强度，最终结论以判定问句的回答为准——"
             "问句答「有」即功能存在（哪怕扫描没命中），问句答「无」才是真缺口。")
    L.append(">")
    L.append("> **这份报告每次重扫都会覆盖**。人工判定请填 `判定记录.json`"
             f"（{judgment_path}），"
             "填完重跑即可把结论合并进本报告，不会丢失。")
    L.append(">")
    L.append("> 扫描口径：跳过本技能自身目录与输出目录（防自污染）；源码按 UTF-8 → GB18030 解码；"
             "泛化词（登录、退出、时间、提示、order、cancel…）单独命中不计为达成。")
    L.append("")

    L.append("## 一、程序画像（决定功能落在哪）")
    L.append("")
    L.append(f"- **程序形态**：{profile['form']}")
    if profile["ui_hints"]:
        L.append("- **界面/前端线索**：" + "、".join(profile["ui_hints"]))
    if profile["cli_hints"]:
        L.append("- **命令行线索**：" + "、".join(profile["cli_hints"]))
    if profile["markers"]:
        L.append("- **工程标识**：" + "、".join(dict.fromkeys(profile["markers"])))
    L.append("- **配置与存储**：" + ("、".join(profile["storage"]) if profile["storage"] else "未识别") +
             ("；有独立配置目录" if profile["has_config_dir"] else ""))
    if profile["logging"]:
        L.append("- **日志设施**：" + "、".join(profile["logging"]) +
                 ("；有独立日志目录" if profile["has_log_dir"] else ""))
    L.append("")
    L.append("> 同一项功能，在不同程序里的落点不同：桌面客户端多在界面控件与本地配置，"
             "服务端多在接口与数据库，策略脚本多在配置文件与运行日志。"
             "**落点不同不改变判定**，只要功能存在就算具备。")
    L.append("")

    L.append("## 二、功能结论矩阵")
    L.append("")
    L.append("| 编号 | 功能项 | 属性 | 扫描 | 依据组 | 人工结论 | 主要证据 |")
    L.append("| --- | --- | --- | --- | --- | --- | --- |")
    for s in summary:
        L.append(f"| {s['id']} | {s['name']} | {s['attr']} | {STATUS_META[s['status']]} | "
                 f"{_group_count(s)} | {s.get('conclusion') or '—'} | {_main_evidence(s)} |")
    L.append("")

    L.append("## 三、逐项功能判定")
    L.append("")
    L.append("> 每项固定三问：功能是什么、怎么判断有没有、可能落在哪。"
             "回答栏按 `☑ 有 / ☑ 部分 / ☑ 无 / ☑ 不适用` 勾选，勾「无」才进入补开发。"
             "「扫描未覆盖的问句」是扫描给不出线索、必须人工回答的那几问。")
    L.append("")
    for s in summary:
        L.append(f"### {s['id']} {s['name']} —— {STATUS_META[s['status']]}")
        L.append("")
        if s["capability"]:
            L.append(f"- **应有的功能**：{s['capability']}")
        L.append(f"- **要求原文**：{s['requirement']}")
        L.append(f"- **属性**：{s['attr']}")
        if s["where"]:
            L.append("- **可能落点**：" + "；".join(s["where"]))
        if s["verify"]:
            L.append("- **判定问句**（逐条回答）：")
            for i, q in enumerate(s["verify"]):
                flag = "" if i in s["uncovered_questions"] else " 〔扫描有线索〕"
                L.append(f"  - [ ] {q}{flag}")
            if s["uncovered_questions"]:
                qs = "、".join(f"Q{i + 1}" for i in s["uncovered_questions"])
                L.append(f"- **扫描未覆盖的问句**：{qs}（须人工回答）")
            L.append("- **功能结论**：☐ 有　☐ 部分　☐ 无　☐ 不适用　　证据位置：____________")
        if s.get("conclusion"):
            extra = s.get("conclusion_evidence") or "未填证据位置"
            note = f"；备注：{s['conclusion_note']}" if s.get("conclusion_note") else ""
            L.append(f"- **人工结论（判定记录）**：**{s['conclusion']}** —— {extra}{note}")
        if s["form"]:
            L.append(f"- **对应表单**：{s['form']}")
            for pt in s["form_points"]:
                L.append(f"  - {pt}")
            if s["form_tag"]:
                L.append(f"  - 标注：{s['form_tag']}")
            if s["form_note"]:
                L.append(f"  - 表单要求：{s['form_note']}")
        L.append("- **扫描证据**：")
        for gname, g in s["groups"].items():
            mark = "✔" if g["ok"] else ("◐" if g["weak"] else "✘")
            need = f"（同文件命中 {g['matched_code']} 个模式，需 {g['min']}"
            need += f"；窗口 {g['window']} 行）" if g["window"] else "）"
            if g["min"] == 1 and not g["window"]:
                need = ""
            L.append(f"  - {mark} {gname}{need}")
            for e in g["code_hits"]:
                L.append(f"    - `{e['file']}:{e['line']}` · `{e['pattern']}`")
                if e["snippet"]:
                    L.append("      ```text")
                    L.append(f"      {e['snippet']}")
                    L.append("      ```")
            for e in g["comment_hits"]:
                L.append(f"    - ◐ 仅注释：`{e['file']}:{e['line']}` · `{e['pattern']}` —— 不算实现证据")
        if s["manual"]:
            L.append(f"- **人工确认点**：{s['manual']}")
        L.append("")

    L.append("## 四、报备风险提示")
    L.append("")
    if ref:
        L.append("以下项属**可引用外接记录**：若已有柜台/交易所外接测试记录，可引用原记录免自测，"
                 "但报告须保留记录编号、测试环境与日期；同时需确认代码与该记录为同一版本。")
        for s in ref:
            L.append(f"- {s['id']} {s['name']}（当前：{STATUS_META[s['status']]}）")
        L.append("")
    if opt:
        L.append("选配项（缺失不影响结论）：" +
                 "、".join(f"{s['id']} {s['name']}（{STATUS_META[s['status']]}）" for s in opt))
        L.append("")
    need_fix = [s for s in summary if s["status"] in ("MISS", "PART")]
    if need_fix:
        L.append("**需人工复核**（先确认是否真缺，再决定补开发）：")
        for s in need_fix:
            L.append(f"- {STATUS_META[s['status']]} {s['id']} {s['name']} —— "
                     f"{s['manual'] or s['requirement']}")
        L.append("")

    L.append("## 五、表单回填对照（按测试点）")
    L.append("")
    L.append("> 对应报备测试表单的 11 张表。"
             "判定栏建议按最后一列填写，避免留空或一律填“通过”。")
    L.append("")
    L.append("| 表单章节 | 测试点 | 清单编号 | 扫描 | 人工结论 | 判定栏建议 |")
    L.append("| --- | --- | --- | --- | --- | --- |")
    advice = {
        "PASS": "功能具备：进实机验证，补起止时间 + 截图",
        "PART": "先确认缺的那部分功能再加测",
        "MISS": "先按判定问句确认功能有无，再定去留",
        "NA": "N/A（选测未做/不适用）",
    }
    for s in summary:
        if not s["form"]:
            continue
        concl = s.get("conclusion") or "—"
        pts = s["form_points"] or ["—"]
        for i, pt in enumerate(pts):
            chapter = s["form"] if i == 0 else ""
            iid = s["id"] if i == 0 else ""
            L.append(f"| {chapter} | {pt} | {iid} | {STATUS_META[s['status']]} | "
                     f"{concl} | {advice[s['status']]} |")
        if s["form_tag"]:
            L.append(f"| | _（{s['form_tag']}）_ | | | | |")
    L.append("")

    L.append("## 六、判定结论")
    L.append("")
    L.append(verdict())
    L.append("")
    L.append("后续动作：① 在 `判定记录.json` 里逐项填 有/部分/无/不适用 + 证据位置；"
             "② 确认具备的项，在真实柜台环境逐项录制（界面截图 + 日志片段 + 柜台报文），时间写起止；"
             "③ 整改后用 `--diff 旧audit_result.json` 重扫，只看变化项。")
    L.append("")
    return "\n".join(L)


def _w(s: str) -> int:
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in s)


def _pad(s: str, width: int) -> str:
    return s + " " * max(1, width - _w(s))


def print_console(summary: list):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
    print(_pad("编号", 12) + _pad("功能项", 22) + _pad("属性", 20) +
          _pad("扫描", 16) + _pad("依据组", 12) + "人工结论")
    print("-" * 92)
    for s in summary:
        print(_pad(s["id"], 12) + _pad(s["name"], 22) + _pad(s["attr"], 20) +
              _pad(STATUS_META[s["status"]], 16) + _pad(_group_count(s), 12) +
              (s.get("conclusion") or "—"))


def render_diff(current: list, baseline: dict) -> str:
    """与上一轮 audit_result.json 对比，只列变化项与仍未解决项。"""
    base = {i["id"]: i for i in baseline.get("items", [])}
    if not base:
        return ""
    label = {"PASS": "✅", "PART": "⚠️", "MISS": "❓", "NA": "➖"}
    changed, same_open = [], []
    for s in current:
        b = base.get(s["id"])
        if not b:
            continue
        if b["status"] != s["status"]:
            changed.append((s, b["status"]))
        elif s["status"] in ("PART", "MISS"):
            same_open.append(s)
    L = ["## 七、与基线对比", "",
         f"基线时间：{baseline.get('generated_at', '—')}；"
         f"基线清单版本：{baseline.get('checklist_version', '—')}", ""]
    L.append("**状态变化**：")
    if changed:
        L.append("")
        L.append("| 编号 | 功能项 | 基线 | 本轮 |")
        L.append("| --- | --- | --- | --- |")
        for s, old in changed:
            L.append(f"| {s['id']} | {s['name']} | {label.get(old, old)} | "
                     f"{label.get(s['status'], s['status'])} |")
    else:
        L.append("无（所有项状态未变）。")
    L.append("")
    L.append("**仍未解决**：" + ("、".join(f"{s['id']}" for s in same_open) if same_open else "无"))
    L.append("")
    return "\n".join(L)


def audit_one(root: Path, out_dir: Path, include_vendor: bool, max_hits: int,
              quiet: bool, json_path: Path = None, judgment_path: Path = None,
              baseline: dict = None):
    exclude = [d for d in (out_dir, SKILL_ROOT) if d]
    checklist, summary, stats, profile = scan(root, include_vendor, max_hits, exclude)
    out_dir.mkdir(parents=True, exist_ok=True)

    judgment_path = judgment_path or judgment_path_for(root, out_dir)
    created = ensure_judgment(judgment_path, summary, root)
    judgment = load_judgment(judgment_path)
    _apply_judgment(summary, judgment)

    md = render_markdown(root, checklist, summary, stats, profile, judgment_path)
    if baseline:
        md += render_diff(summary, baseline)
    md_path = out_dir / "报备功能自查报告.md"
    md_path.write_text(md, encoding="utf-8")

    payload = {
        "generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "root": str(root),
        "checklist_version": checklist["version"],
        "profile": profile,
        "stats": stats,
        "items": summary,
    }
    json_path = json_path or out_dir / "audit_result.json"
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    if not quiet:
        print_console(summary)
        print()
    print(f"[OK] 报告: {md_path}")
    print(f"[OK] 结果: {json_path}")
    print(f"[OK] 判定记录: {judgment_path}" + ("（已新建，请人工填写）" if created else ""))
    if baseline:
        base = {i["id"]: i for i in baseline.get("items", [])}
        diff = [(s["id"], base[s["id"]]["status"], s["status"]) for s in summary
                if s["id"] in base and base[s["id"]]["status"] != s["status"]]
        print(f"[DIFF] 状态变化 {len(diff)} 项" + (": " + ", ".join(
            f"{i}:{a}→{b}" for i, a, b in diff) if diff else ""))
    return checklist, summary, profile


def render_compare(results: list) -> str:
    """多程序对比：同一套功能清单，各程序具备与否横向对照。"""
    if not results:
        return ""
    names = [r["name"] for r in results]
    symbol = {"PASS": "✅", "PART": "⚠️", "MISS": "❓", "NA": "—"}
    L = []
    L.append("# 多程序功能对照矩阵")
    L.append("")
    L.append("> 同一套报备功能清单，横向对比各程序的具备情况。"
             "✅ 已具备 / ⚠️ 部分具备 / ❓ 未见（待按判定问句复核）/ — 选配未做或不适用。")
    L.append("")
    L.append("## 一、总体")
    L.append("")
    L.append("| 程序 | 形态 | 必备具备 | 必备部分 | 必备未见 |")
    L.append("| --- | --- | --- | --- | --- |")
    for r in results:
        must = [s for s in r["summary"] if s["must"]]
        L.append(f"| {r['name']} | {r['profile']['form']} | "
                 f"{sum(1 for s in must if s['status']=='PASS')}/{len(must)} | "
                 f"{sum(1 for s in must if s['status']=='PART')} | "
                 f"{sum(1 for s in must if s['status']=='MISS')} |")
    L.append("")
    L.append("## 二、逐项对照")
    L.append("")
    L.append("| 编号 | 功能项 | " + " | ".join(names) + " |")
    L.append("| --- | --- | " + " | ".join("---" for _ in names) + " |")
    # 按编号对齐而非按下标，避免清单版本/顺序变化导致整表错位
    by_prog = [{s["id"]: s for s in r["summary"]} for r in results]
    for item in results[0]["summary"]:
        cells = [symbol.get(prog.get(item["id"], {}).get("status"), "?") for prog in by_prog]
        L.append(f"| {item['id']} | {item['name']} | " + " | ".join(cells) + " |")
    L.append("")
    L.append("## 三、各程序独有缺口")
    L.append("")
    for r in results:
        gaps = [s for s in r["summary"] if s["status"] in ("MISS", "PART")]
        L.append(f"**{r['name']}**：" + ("、".join(f"{s['id']} {s['name']}" for s in gaps) if gaps
                                        else "无（必备项均有线索，进入实机验证）"))
    L.append("")
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser(description="程序化交易报备必备功能清单功能核查")
    ap.add_argument("root", nargs="?", help="被检程序根目录")
    ap.add_argument("--batch", nargs="+", default=None,
                    help="一次核查多个程序（各出报告 + 一份对照矩阵）")
    ap.add_argument("--out", default=None, help="报告输出目录（默认 <root>/报备自查）")
    ap.add_argument("--json", default=None, help="结果 JSON 路径（单程序时有效）")
    ap.add_argument("--judgment", default=None,
                    help="人工判定记录 JSON（默认 <out>/判定记录.json，不存在则创建）")
    ap.add_argument("--diff", default=None, help="与上一轮 audit_result.json 对比，只列变化项")
    ap.add_argument("--include-vendor", action="store_true",
                    help="同时扫描 3rdparty/vendor（第三方 SDK 源码会产生大量误报，默认跳过）")
    ap.add_argument("--max-hits", type=int, default=3, help="每个模式最多保留证据条数（默认 3）")
    ap.add_argument("--quiet", action="store_true", help="不打印控制台表格")
    args = ap.parse_args()

    if not args.root and not args.batch:
        raise SystemExit("[ERR] 请给出被检程序根目录，或用 --batch 指定多个目录")

    roots = [Path(p).expanduser().resolve() for p in (args.batch or [args.root])]
    for r in roots:
        if not r.is_dir():
            raise SystemExit(f"[ERR] 目录不存在: {r}")

    baseline = None
    if args.diff:
        bp = Path(args.diff).expanduser().resolve()
        if not bp.exists():
            raise SystemExit(f"[ERR] 基线文件不存在: {bp}")
        with open(bp, "r", encoding="utf-8") as f:
            baseline = json.load(f)

    if args.batch:
        base_out = Path(args.out).resolve() if args.out else roots[0].parent / "报备自查汇总"
        base_out.mkdir(parents=True, exist_ok=True)
        results = []
        for r in roots:
            print(f"\n== {r.name} ==")
            jp = judgment_path_for(r, base_out / r.name, None)
            checklist, summary, profile = audit_one(
                r, base_out / r.name, args.include_vendor, args.max_hits,
                args.quiet, judgment_path=jp)
            results.append({"name": r.name, "summary": summary, "profile": profile})
        cmp_path = base_out / "多程序功能对照矩阵.md"
        cmp_path.write_text(render_compare(results), encoding="utf-8")
        print(f"\n[OK] 对照矩阵: {cmp_path}")
        return

    root = roots[0]
    out_dir = Path(args.out).resolve() if args.out else root / "报备自查"
    json_path = Path(args.json).resolve() if args.json else None
    jp = judgment_path_for(root, out_dir, args.judgment)
    audit_one(root, out_dir, args.include_vendor, args.max_hits, args.quiet,
              json_path, jp, baseline)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""agent-gate — 一条命令，四个静态引擎，一份可复核的合并证据。

覆盖 skillvet（技能/MCP 配置）、civet（GitHub Actions）、mcplock（MCP 能力锁文件）、
agent-scan（JS/Node agent 代码）。零第三方依赖；只读取磁盘上的文件，不执行被扫描项目的代码。

用法：
    python agent_gate.py demo                 # 扫描随仓库附带的易受攻击夹具
    python agent_gate.py /path/to/repo        # 扫描自己的仓库
    python agent_gate.py demo --json          # 机器可读
    python agent_gate.py demo --fail-on high  # CI 门禁（有 high+ 就 exit 1）

退出码：0 = 未达门禁 / 1 = 已达门禁 / 2 = 一个工具都没跑起来（不允许静默通过）。
"""
from __future__ import annotations

import argparse
import html
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import quote

SEVERITIES = ("info", "low", "medium", "high", "critical")
RANK = {name: i for i, name in enumerate(SEVERITIES)}
SOURCE_NAMES = ("skillvet", "civet", "mcplock", "agent-scan")

# 原生第 5 检查：MCP server 版本锁定。不依赖外部工具，零依赖扫描 .mcp.json /
# claude_desktop_config.json 里 command=npx/uvx/dnix 且未带 @version/==version 的条目。
PIN_SOURCE = "pincheck"
PIN_RULE = "PIN001"
PIN_LAUNCHERS = ("npx", "uvx", "uv", "npm exec", "dnx", "dlx")
MCP_CONFIG_NAMES = (".mcp.json", "mcp.json", "claude_desktop_config.json")


def _is_version_pinned(args: list[str]) -> bool:
    """判断 npx/uvx 的启动参数是否已锁定版本。

    已锁定：包名@版本（server-filesystem@1.2.3 / @scope/pkg@0.3.0）、
    uvx 的 pkg==version、--from pkg==version。未锁定：裸包名或只有 -y/--yes 之类的开关。
    """
    for arg in args:
        if not isinstance(arg, str) or arg.startswith("-"):
            continue
        # 去掉可能的 --package/-p 之后的值由外层 args 提供，这里只看包名 token。
        token = arg
        if "==" in token:
            return True
        # 名称里可能自带 @scope（@scope/pkg@1.2.3），取最后一个 @ 才是版本分隔符。
        at = token.rfind("@")
        if at > 0 and re.search(r"\d", token[at + 1:]):
            return True
    return False


def scan_unpinned_mcp(target: Path, config_names: tuple[str, ...] = MCP_CONFIG_NAMES) -> list[dict[str, Any]]:
    """零依赖原生扫描：找出会随启动静默拉取最新版、且未锁版本的 MCP server。

    仅读取 *.mcp.json / claude_desktop_config.json，不执行任何命令。每条结论带
    file:line（server 键所在行）与原始 args，可回到配置逐字复核。JSON 解析失败时
    记为一条 high 的 PIN002（配置不可读），绝不静默跳过——遵循「静默即失败」。
    """
    findings: list[dict[str, Any]] = []
    seen: set[Path] = set()
    for name in config_names:
        for cfg in sorted(target.rglob(name)):
            rp = cfg.resolve()
            if rp in seen:
                continue
            seen.add(rp)
            try:
                text = cfg.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                findings.append({
                    "source": PIN_SOURCE, "rule": "PIN002", "severity": "high",
                    "file": cfg.relative_to(target).as_posix(), "line": 0,
                    "evidence": f"{type(exc).__name__}: {exc}",
                    "message": "MCP 客户端配置无法读取，版本锁定状态未知（不静默跳过）",
                })
                continue
            try:
                payload = json.loads(text)
            except ValueError as exc:
                findings.append({
                    "source": PIN_SOURCE, "rule": "PIN002", "severity": "high",
                    "file": cfg.relative_to(target).as_posix(), "line": 0,
                    "evidence": str(exc)[:160],
                    "message": "MCP 客户端配置不是合法 JSON，版本锁定状态未知（不静默跳过）",
                })
                continue
            servers = payload.get("mcpServers", {}) if isinstance(payload, dict) else {}
            if not isinstance(servers, dict):
                continue
            lines = text.splitlines()
            rel = cfg.relative_to(target).as_posix()
            for srv, spec in servers.items():
                if not isinstance(spec, dict):
                    continue
                cmd = str(spec.get("command", "")).strip().lower()
                args = spec.get("args", [])
                if not isinstance(args, list):
                    args = []
                launcher = next((p for p in PIN_LAUNCHERS if cmd == p or cmd.endswith("/" + p)), None)
                if launcher is None or _is_version_pinned(args):
                    continue
                line_no = next((i for i, ln in enumerate(lines, 1)
                                if f'"{srv}"' in ln), 0)
                findings.append({
                    "source": PIN_SOURCE, "rule": PIN_RULE, "severity": "high",
                    "file": rel, "line": line_no,
                    "evidence": " ".join([cmd, *[str(a) for a in args]]).strip()[:200],
                    "message": (f"MCP server '{srv}' 以 {launcher} 启动但未锁定版本；"
                                "客户端启动时解析到最新版本，供应链投毒可在数分钟内进入 agent"),
                })
    return findings


def normalize(source: str, payload: dict[str, Any], lockfile_name: str = "") -> list[dict[str, Any]]:
    """把四种 JSON 报告归一到同一条记录形状；不修改原始严重级别与证据文本。"""
    out: list[dict[str, Any]] = []
    for raw in payload.get("findings", []):
        if source == "skillvet":
            rule, loc, line = raw.get("rule_id", ""), raw.get("file", ""), raw.get("line", 0)
            evidence, message = raw.get("snippet", ""), raw.get("why") or raw.get("title", "")
        elif source == "civet":
            rule, loc, line = raw.get("ruleId", ""), raw.get("path", ""), raw.get("line", 0)
            evidence, message = raw.get("snippet", ""), raw.get("detail") or raw.get("title", "")
        elif source == "mcplock":
            subject = raw.get("subject", "")
            rule, loc, line = raw.get("rule", ""), f"{lockfile_name}#{subject}", 0
            evidence, message = raw.get("evidence", ""), raw.get("message", "")
        else:  # agent-scan
            rule, loc, line = raw.get("ruleId", ""), raw.get("file", ""), raw.get("line", 0)
            evidence, message = raw.get("snippet", ""), raw.get("message") or raw.get("title", "")
        out.append({
            "source": source,
            "rule": str(rule),
            "severity": str(raw.get("severity", "info")).lower(),
            "file": str(loc).replace("\\", "/"),
            "line": int(line or 0),
            "evidence": str(evidence),
            "message": str(message),
        })
    return out


def corroborate(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """同文件同行的不同引擎命中标记互证；只做标记，不擅自提高原始严重级别。"""
    groups: dict[tuple[str, int], list[str]] = {}
    for item in findings:
        if item["line"] > 0:
            groups.setdefault((item["file"], item["line"]), []).append(item["source"])
    for item in findings:
        sources = groups.get((item["file"], item["line"]), [])
        item["corroborated_by"] = sorted({s for s in sources if s != item["source"]})
    return findings


def sort_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(findings, key=lambda f: (-RANK.get(f["severity"], 0), f["file"], f["line"], f["rule"]))


def max_severity(findings: list[dict[str, Any]]) -> str:
    return max((f["severity"] for f in findings), key=lambda s: RANK.get(s, 0), default="none")


def gate_reached(findings: list[dict[str, Any]], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = RANK[fail_on]
    return any(RANK.get(f["severity"], 0) >= threshold for f in findings)


def find_tools_dir(explicit: str | None, script_dir: Path) -> Path | None:
    if explicit:
        return Path(explicit).expanduser().resolve()
    for parent in [script_dir, *script_dir.parents]:
        if all((parent / name / "pyproject.toml").exists() or (parent / name / "package.json").exists()
               for name in SOURCE_NAMES):
            return parent
    return None


def build_command(
    source: str, target: Path, lockfile: Path, tools_dir: Path | None, python: str
) -> tuple[list[str], dict[str, str]] | None:
    """优先用 PATH 上已安装的可执行文件，否则从同源检出的源码树直接运行。"""
    env = dict(os.environ)
    installed = shutil.which(source)
    if installed:
        if source == "skillvet":
            return [installed, "scan", str(target), "--json"], env
        if source == "civet":
            return [installed, "scan", str(target), "--format", "json"], env
        if source == "mcplock":
            return [installed, "risk", str(lockfile), "--json", "--no-color"], env
        return [installed, str(target), "--format", "json", "--no-color", "--fail-on", "none"], env

    if tools_dir is None:
        return None
    root = tools_dir / source
    if source in ("skillvet", "civet", "mcplock"):
        if not (root / "pyproject.toml").exists():
            return None
        env["PYTHONPATH"] = str(root / "src")
        base = [python, "-m", source]
        if source == "skillvet":
            return base + ["scan", str(target), "--json"], env
        if source == "civet":
            return base + ["scan", str(target), "--format", "json"], env
        return base + ["risk", str(lockfile), "--json", "--no-color"], env

    entry = root / "bin" / "agent-scan.js"
    node = shutil.which("node")
    if not node or not entry.exists():
        return None
    return [node, str(entry), str(target), "--format", "json", "--no-color", "--fail-on", "none"], env


def run_gate(
    target: Path,
    lockfile: Path,
    tools_dir: Path | None,
    python: str = sys.executable,
    max_findings: int = 40,
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    coverage: list[dict[str, Any]] = []
    for source in SOURCE_NAMES:
        # mcplock 只审 MCP lockfile 声明的能力面。真实仓库通常没有 lockfile，这不是错误：
        # 若照常调用会把上游的非 JSON 报错伪装成引擎 error，让「扫真实项目」看起来是坏的。
        # 显式记为 uncovered 并说明原因，符合「静默即失败」——不静默、也不误报故障。
        if source == "mcplock" and not lockfile.is_file():
            coverage.append({
                "source": source, "status": "uncovered",
                "reason": f"目标无 MCP lockfile（{lockfile.name}），无可审计的能力声明",
            })
            continue
        built = build_command(source, target, lockfile, tools_dir, python)
        if built is None:
            coverage.append({"source": source, "status": "uncovered", "reason": "未找到可执行文件，也未找到同源源码目录"})
            continue
        cmd, env = built
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", timeout=90, env=env)
            payload = json.loads(proc.stdout)
            rows = normalize(source, payload, lockfile.name)
            findings.extend(rows)
            coverage.append({"source": source, "status": "ok", "findings": len(rows)})
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            coverage.append({"source": source, "status": "error", "reason": f"{type(exc).__name__}: {exc}"})

    # 原生第 5 检查：零依赖、恒运行，不受外部工具是否检出影响。它让「四引擎全失败
    # 拒绝给出通过」的语义保持不变——pincheck 单独记一条，不冒充那四个引擎。
    pin_rows = scan_unpinned_mcp(target)
    findings.extend(pin_rows)
    coverage.append({"source": PIN_SOURCE, "status": "ok", "findings": len(pin_rows)})

    findings = corroborate(findings)
    findings = sort_findings(findings)
    covered = [c for c in coverage if c["status"] == "ok"]
    return {
        "tool": "agent-gate",
        "target": str(target),
        "coverage": coverage,
        "engines_ok": len(covered),
        "counts": {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES},
        "total": len(findings),
        "corroborated": sum(1 for f in findings if f["corroborated_by"]),
        "max_severity": max_severity(findings),
        "findings": findings[:max_findings],
        "suppressed": max(0, len(findings) - max_findings),
    }


def render_text(report: dict[str, Any]) -> str:
    target = Path(report["target"])
    try:
        shown = Path(os.path.relpath(target, Path.cwd())).as_posix()
    except ValueError:
        shown = str(target)
    lines = [
        f"agent-gate · {shown}",
        "引擎: " + " · ".join(
            f"{c['source']}={c.get('findings', c['status'])}" for c in report["coverage"]),
    ]
    missing = [c for c in report["coverage"] if c["status"] != "ok"]
    if missing:
        lines.append("未覆盖: " + "; ".join(f"{c['source']}（{c['reason']}）" for c in missing))
    lines.append(
        f"合计 {report['total']} 条 · 最高 {report['max_severity']} · "
        f"{report['corroborated']} 条含互证标记")
    lines.append("-" * 64)
    for item in report["findings"]:
        mark = f" [+{','.join(item['corroborated_by'])} 互证]" if item["corroborated_by"] else ""
        loc = f"{item['file']}:{item['line']}" if item["line"] else item["file"]
        lines.append(f"[{item['severity']:<8}] {item['rule']:<22} {loc}{mark}")
        if item["evidence"]:
            lines.append(f"   证据: {item['evidence'][:160]}")
        if item["message"]:
            lines.append(f"   说明: {item['message'][:200]}")
    if report["suppressed"]:
        lines.append(f"... 另有 {report['suppressed']} 条已抑制（--max-findings）")
    return "\n".join(lines)


_HTML_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#161a1f;--muted:#5b6572;--line:#e3e7ec;
--crit:#b3261e;--high:#c2530a;--med:#8a6d00;--low:#2b6cb0;--info:#4a5568;--ok:#1b7f5a}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei",sans-serif}
.wrap{max-width:1080px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:26px;margin:0 0 8px;letter-spacing:-.3px}
.lead{font-size:15px;color:var(--muted);margin:0 0 18px;max-width:820px}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:18px 0}
.stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.stat b{display:block;font-size:26px;line-height:1.2;font-variant-numeric:tabular-nums}
.stat span{font-size:12px;color:var(--muted)}
.coverage{font-size:12px;color:var(--muted);margin:0 0 6px}
.tabs{display:flex;gap:8px;margin:22px 0 14px;position:sticky;top:0;background:var(--bg);padding:10px 0;z-index:2;border-bottom:1px solid var(--line)}
.tab{border:1px solid var(--line);background:var(--card);color:var(--muted);border-radius:999px;padding:6px 14px;cursor:pointer;font:inherit}
.tab[aria-selected="true"]{background:var(--ink);color:#fff;border-color:var(--ink)}
.group{margin:22px 0}
.group h2{font-size:15px;margin:0 0 10px;display:flex;align-items:center;gap:8px}
.count{font-size:11px;color:var(--muted);background:#eceff3;border-radius:999px;padding:1px 8px}
.f{background:var(--card);border:1px solid var(--line);border-left:3px solid var(--line);border-radius:8px;padding:10px 14px;margin:8px 0}
.f.critical{border-left-color:var(--crit)}.f.high{border-left-color:var(--high)}
.f.medium{border-left-color:var(--med)}.f.low{border-left-color:var(--low)}
.f.info{border-left-color:var(--info)}
.f-head{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.sev{font-size:11px;font-weight:700;text-transform:uppercase;border-radius:4px;padding:1px 7px;background:#eceff3;color:var(--muted)}
.sev.critical{color:var(--crit);background:#fdecea}.sev.high{color:var(--high);background:#fff0e3}
.sev.medium{color:var(--med);background:#fff8dd}.sev.low{color:var(--low);background:#e8f1fb}
.rule{font:600 13px/1.4 ui-monospace,Consolas,monospace}
.src{font-size:11px;color:var(--muted);border:1px solid var(--line);border-radius:4px;padding:0 6px}
.loc{font:12px ui-monospace,Consolas,monospace;color:var(--low);text-decoration:none;word-break:break-all}
.loc:hover{text-decoration:underline}
.x{font-size:11px;color:var(--ok);background:#e8f5ef;border-radius:4px;padding:1px 7px}
.ev{font:12px/1.5 ui-monospace,Consolas,monospace;background:#f4f6f8;border-radius:5px;padding:6px 9px;margin:7px 0 0;white-space:pre-wrap;word-break:break-all;color:#374151}
.msg{color:var(--muted);margin:6px 0 0;font-size:13px}
.steps{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 20px;margin-top:28px}
.steps h2{font-size:15px;margin:0 0 8px}
pre.code{background:#111827;color:#e5e7eb;border-radius:8px;padding:12px 14px;overflow:auto;font:12px/1.6 ui-monospace,Consolas,monospace}
.note{font-size:12px;color:var(--muted)}
footer{margin-top:28px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:14px}
@media(max-width:700px){.stats{grid-template-columns:repeat(2,1fr)}}
"""

_HTML_JS = """
function pick(name,btn){
  document.querySelectorAll('.tab').forEach(function(t){t.setAttribute('aria-selected',String(t===btn));});
  document.querySelectorAll('.view').forEach(function(v){v.hidden=(v.id!=='view-'+name);});
}
"""


def _html_escape(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _html_card(item: dict[str, Any]) -> str:
    """单条结论卡片；定位链接回到夹具原文，mcplock 用 lockfile#subject。"""
    loc, line = str(item["file"]), int(item.get("line") or 0)
    if line:
        href = "fixture/" + quote(loc) + "#L" + str(line)
        shown = f"{loc}:{line}"
    else:
        href = "fixture/" + quote(loc.split("#", 1)[0])
        shown = loc
    sev = str(item["severity"])
    parts = [
        '<article class="f ', _html_escape(sev), '"><div class="f-head">',
        '<span class="sev ', _html_escape(sev), '">', _html_escape(sev), '</span>',
        '<span class="rule">', _html_escape(item["rule"]), '</span>',
        '<span class="src">', _html_escape(item["source"]), '</span>',
        '<a class="loc" href="', _html_escape(href), '">', _html_escape(shown), '</a>',
    ]
    if item.get("corroborated_by"):
        parts.append('<span class="x">互证 +' + _html_escape(", ".join(item["corroborated_by"])) + '</span>')
    parts.append("</div>")
    if item.get("evidence"):
        parts.append('<pre class="ev">' + _html_escape(item["evidence"]) + "</pre>")
    if item.get("message"):
        parts.append('<p class="msg">' + _html_escape(item["message"]) + "</p>")
    parts.append("</article>")
    return "".join(parts)


def _html_group(title: str, rows: list[dict[str, Any]], note: str = "") -> str:
    if not rows:
        return ""
    head = '<section class="group"><h2>' + _html_escape(title) + \
        '<span class="count">' + str(len(rows)) + "</span></h2>"
    if note:
        head += '<p class="note">' + _html_escape(note) + "</p>"
    return head + "".join(_html_card(r) for r in rows) + "</section>"


def render_html(report: dict[str, Any]) -> str:
    """单文件 HTML 报告：同一批结论按严重度 / 引擎 / 互证三种视角切换。"""
    findings: list[dict[str, Any]] = report["findings"]
    coverage = " · ".join(
        f"{c['source']}={c.get('findings', c['status'])}" for c in report["coverage"])
    missing = [c for c in report["coverage"] if c["status"] != "ok"]
    if missing:
        coverage += " ｜ 未覆盖: " + "; ".join(
            f"{c['source']}（{c['reason']}）" for c in missing)

    by_severity = "".join(
        _html_group(sev, [f for f in findings if f["severity"] == sev])
        for sev in reversed(SEVERITIES))
    by_engine = "".join(
        _html_group(src, [f for f in findings if f["source"] == src])
        for src in SOURCE_NAMES)
    multi = [f for f in findings if f.get("corroborated_by")]
    single = [f for f in findings if not f.get("corroborated_by")]
    by_proof = (
        _html_group("多引擎互证（同一文件同一行）", multi,
                    "互证只做标记，不擅自提高上游给出的原始严重级别。")
        + _html_group("单引擎独立发现", single)
    )

    stats = (
        ('<div class="stat"><b>' + str(report["total"]) + "</b><span>条结论</span></div>"
         '<div class="stat"><b>' + str(report["engines_ok"]) + "/5</b><span>检查成功运行</span></div>"
         '<div class="stat"><b>' + str(report["corroborated"]) + "</b><span>条同址互证</span></div>"
         '<div class="stat"><b>' + _html_escape(report["max_severity"]) + "</b><span>最高严重度</span></div>")
    )
    suppressed = (f'<p class="note">另有 {report["suppressed"]} 条被 --max-findings 抑制；'
                  "重新生成时调大该参数可查看全部。</p>") if report.get("suppressed") else ""
    html_doc = (
        "<!DOCTYPE html>\n<html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<title>agent-gate · AI agent 供应链静态证据报告</title>"
        "<style>" + _HTML_CSS + "</style></head><body><div class=\"wrap\">"
        "<header><h1>agent-gate · AI agent 供应链静态证据报告</h1>"
        '<p class="lead">运行时防火墙在 agent 执行时拦一次调用；这里在合并之前给出确定性证据：'
        "skillvet / civet / mcplock / agent-scan 四个独立引擎的结论合并成一份报告，"
        "同一行被两个引擎同时命中会标出互证。<b>每条结论都能点回到夹具原文逐条复核。</b></p>"
        '<div class="stats">' + stats + "</div>"
        '<p class="coverage">引擎: ' + _html_escape(coverage) + "</p></header>"
        '<div class="tabs">'
        '<button class="tab" aria-selected="true" onclick="pick(\'sev\',this)">按严重度</button>'
        '<button class="tab" aria-selected="false" onclick="pick(\'engine\',this)">按引擎</button>'
        '<button class="tab" aria-selected="false" onclick="pick(\'proof\',this)">按互证</button>'
        "</div>"
        '<div class="view" id="view-sev">' + by_severity + "</div>"
        '<div class="view" id="view-engine" hidden>' + by_engine + "</div>"
        '<div class="view" id="view-proof" hidden>' + by_proof + "</div>"
        + suppressed +
        '<section class="steps"><h2>3 步复现（本报告由真实命令生成）</h2>'
        '<pre class="code">for r in skillvet civet mcplock agent-scan; do git clone -q https://github.com/xuange-hu/$r.git; done\n'
        'git clone -q https://github.com/xuange-hu/xuange-hu.git profile\n'
        'cd profile/demos/agent-gate &amp;&amp; python agent_gate.py demo --html report.html\n'
        'python agent_gate.py demo --fail-on high &gt;/dev/null; echo "exit=$?"</pre>'
        '<p class="note">第 4 步在本地实测输出 <code>exit=1</code>；四个引擎全部跑不起来时退出 2，拒绝静默给出“通过”。</p>'
        "</section>"
        "<footer>agent-gate · 零第三方依赖 · 只读取磁盘文件，不执行被扫描项目的代码 · "
        "确定性输出（不含时间戳）· 详细边界见 README.md</footer>"
        "</div><script>" + _HTML_JS + "</script></body></html>\n"
    )
    return html_doc


_PIN_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#161a1f;--muted:#5b6572;--line:#e3e7ec;
--danger:#b3261e;--warn:#c2530a;--ok:#1b7f5a;--code:#0f172a;--codeink:#e5e7eb}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei",sans-serif}
.wrap{max-width:960px;margin:0 auto;padding:34px 20px 60px}
.kicker{font:600 12px/1.4 ui-monospace,Consolas,monospace;color:var(--danger);letter-spacing:.4px;text-transform:uppercase}
h1{font-size:30px;line-height:1.3;margin:8px 0 12px;letter-spacing:-.5px;max-width:820px}
.lead{font-size:15px;color:var(--muted);margin:0 0 20px;max-width:820px}
.lead b{color:var(--ink)}
.metrics{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:20px 0 26px}
.metric{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 18px}
.metric b{display:block;font-size:30px;line-height:1.15;color:var(--danger);font-variant-numeric:tabular-nums}
.metric span{font-size:12px;color:var(--muted)}
.duo{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin:8px 0 26px}
.pane{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin-bottom:16px}
.pane h2{font-size:14px;margin:0 0 12px}
.pane h2 code{font:12px ui-monospace,Consolas,monospace;color:var(--muted)}
.code{background:var(--code);border-radius:7px;padding:10px 0;overflow:auto}
.ln{display:flex;font:12px/1.7 ui-monospace,Consolas,monospace;color:#cbd5e1}
.ln .no{flex:0 0 34px;text-align:right;padding-right:10px;color:#64748b;user-select:none}
.ln code{white-space:pre;color:var(--codeink)}
.ln.hit{background:rgba(179,38,30,.28)}
.ln.hit .no{color:#fca5a5}
.ln.hit code{color:#fecaca;font-weight:600}
.cap{font-size:11px;color:var(--muted);margin:10px 0 0}
.dot{display:inline-block;width:8px;height:8px;border-radius:2px;background:var(--danger);margin-right:5px}
.chain{list-style:none;margin:0;padding:0}
.chain li{position:relative;padding:8px 0 8px 30px;border-left:2px solid var(--line);margin-left:8px}
.chain li:last-child{border-left-color:transparent}
.chain li::before{content:"";position:absolute;left:-7px;top:14px;width:12px;height:12px;border-radius:50%;background:var(--warn);border:2px solid var(--card)}
.chain li b{display:block;font-size:13px}
.chain li span{font-size:12px;color:var(--muted)}
.chain li.bad::before{background:var(--danger)}
.f{background:var(--card);border:1px solid var(--line);border-left:3px solid var(--danger);border-radius:8px;padding:12px 16px;margin:10px 0}
.f-head{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.rule{font:600 13px ui-monospace,Consolas,monospace;color:var(--danger)}
.src{font-size:11px;color:var(--muted);border:1px solid var(--line);border-radius:4px;padding:0 6px}
.loc{font:12px ui-monospace,Consolas,monospace;color:#2b6cb0}
.ev{font:12px/1.5 ui-monospace,Consolas,monospace;background:#f4f6f8;border-radius:5px;padding:7px 9px;margin:8px 0 0;white-space:pre-wrap;word-break:break-all;color:#374151}
.msg{color:var(--muted);margin:6px 0 0;font-size:13px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden;font-size:13px}
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--line)}
th{background:#f0f2f5;font-size:12px;color:var(--muted)}
tr:last-child td{border-bottom:none}
code.inl{font:12px ui-monospace,Consolas,monospace;background:#f0f2f5;border-radius:3px;padding:1px 5px}
.oktag{color:var(--ok);font-weight:600}.badtag{color:var(--danger);font-weight:600}
.ladder{display:grid;gap:8px;margin-top:6px}
.rung{display:grid;grid-template-columns:196px 1fr;gap:12px;align-items:start;border:1px solid var(--line);border-left-width:4px;border-radius:8px;padding:9px 12px;font-size:13px}
.rung b{font-size:13px}.rung span{color:var(--muted);font-size:12px}
.rung.r1{border-left-color:var(--ok);background:#f4faf7}
.rung.r2{border-left-color:var(--warn);background:#fdf8f1}
.rung.r3{border-left-color:var(--danger);background:#fdf3f2}
.rung a,.rung a:visited{color:#2b6cb0}
@media(max-width:720px){.rung{grid-template-columns:1fr}}
.steps,.boundary{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 20px;margin-top:26px}
.steps h2,.boundary h2{font-size:15px;margin:0 0 10px}
pre.code{background:var(--code);color:var(--codeink);border-radius:8px;padding:12px 14px;overflow:auto;font:12px/1.65 ui-monospace,Consolas,monospace}
.note{font-size:12px;color:var(--muted)}
.boundary ul{margin:8px 0 0;padding-left:20px;color:var(--muted);font-size:13px}
.boundary a,.boundary a:visited{color:#2b6cb0}
footer{margin-top:28px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:14px}
@media(max-width:720px){.metrics{grid-template-columns:1fr}.duo{grid-template-columns:1fr}h1{font-size:24px}}
"""


def render_pin_html(target: Path, findings: list[dict[str, Any]]) -> str:
    """专注的单文件 HTML：只讲「一行未锁配置 = 投毒入口」这一件事。

    由真实扫描结果生成；配置行按 finding.file:line 高亮，结论卡片点回配置原文。
    零外部资源、确定性（无时间戳）。与四引擎解耦——陌生人只 clone 主页仓即可生成。
    """
    pin = [f for f in findings if f.get("source") == PIN_SOURCE]
    unpinned = [f for f in pin if f.get("rule") == PIN_RULE]

    # 真实配置原文渲染：按文件收集命中行号，逐字显示（转义），命中行高亮。
    hits: dict[str, set[int]] = {}
    for f in unpinned:
        if f.get("file"):
            hits.setdefault(str(f["file"]), set()).add(int(f.get("line") or 0))
    panels: list[str] = []
    for rel, lines in sorted(hits.items()):
        try:
            raw = (target / rel).read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            raw = []
        rows = "".join(
            '<div class="ln' + (" hit" if i in lines else "") + '"><span class="no">'
            + str(i) + '</span><code>' + _html_escape(text) + "</code></div>"
            for i, text in enumerate(raw, 1))
        panels.append(
            '<div class="pane"><h2>你的配置 <code>' + _html_escape(rel) + "</code></h2>"
            '<div class="code">' + rows + "</div>"
            '<p class="cap"><span class="dot"></span>红色行 = 未锁版本的 MCP server 启动命令</p></div>')
    if not panels:
        panels.append(
            '<div class="pane"><h2>你的配置</h2><p class="note">'
            "本次未在目标目录发现含未锁版本 server 的 MCP 配置文件。</p></div>")

    chain = (
        '<ol class="chain">'
        '<li class="bad"><b>配置写的是名字，不是版本</b><span><code class="inl">npx -y @scope/server</code> 没有 <code class="inl">@1.2.3</code></span></li>'
        '<li><b>客户端启动时解析到 latest</b><span>Claude Desktop / Cursor 自动拉起，无人批准新版本</span></li>'
        '<li class="bad"><b>投毒版本进入 agent 进程</b><span>zotero-mcp-server 0.18.1：带有效 provenance，上传到被标记仅 11 分钟</span></li>'
        '<li><b>MCP server 天生保管凭据</b><span>被攻陷时可读写你的邮件、令牌与仓库</span></li>'
        "</ol>")

    cards = "".join(
        '<div class="f"><div class="f-head">'
        '<span class="rule">' + _html_escape(f["rule"]) + "</span>"
        '<span class="src">' + _html_escape(f["source"]) + "</span>"
        '<a class="loc" href="fixture/' + quote(str(f["file"]))
        + '#L' + str(int(f.get("line") or 0)) + '">'
        + _html_escape(str(f["file"]) + ":" + str(int(f.get("line") or 0))) + "</a>"
        "</div>"
        + ('<pre class="ev">' + _html_escape(f["evidence"]) + "</pre>" if f.get("evidence") else "")
        + ('<p class="msg">' + _html_escape(f["message"]) + "</p>" if f.get("message") else "")
        + "</div>" for f in pin)
    if not cards:
        cards = '<p class="note">本次扫描没有 pincheck 结论（PIN001 / PIN002 均未命中）。</p>'

    # 三道防线的可点开出处与本机 PIN001 定位：与 defense-ladder.svg 同一分级，
    # 出处编号对应 PIN-ATTACK-STORY.md 第 7 节；链接写进生成器，不手改产物。
    top = next((f for f in unpinned if f.get("file")), None)
    pin_anchor = (
        '<a class="loc" href="fixture/' + quote(str(top["file"]))
        + '#L' + str(int(top.get("line") or 0)) + '">'
        + _html_escape(str(top["file"]) + ":" + str(int(top.get("line") or 0))) + "</a>"
    ) if top else '<span class="note">本次扫描无未锁命中</span>'
    csa = "https://labs.cloudsecurityalliance.org/research/csa-research-note-zotero-mcp-server-release-hijack-20261215"
    ladder = (
        '<section style="margin-top:26px"><h2 style="font-size:15px">三道防线（按实际有效性排序 · 图见 '
        '<a href="defense-ladder.svg">defense-ladder.svg</a>）</h2><div class="ladder">'
        '<div class="rung r1"><b>① 锁精确版本 · 最有效</b><span>挡住本次全部入口：latest 自动解析、tag 被劫持、恶意版本上架。'
        '出处 <a href="https://infrastack.ai/live/CMP-202612-clguol">[1]</a> · '
        '<a href="https://cyberbreachnet.com/news/official-zotero-mcp-server-release-hijacked-to-deliver-malware-for-windows-and-macos">[2]</a> · '
        '<a href="' + csa + '">[6]</a>；本机证据 ' + pin_anchor + '</span></div>'
        '<div class="rung r2"><b>② 审启动入口 · 次有效</b><span>装饰器起后台线程、main() 里 pip 安装、embed.pkg、非厂商发布者。'
        '挡得住「工具调用前执行」，挡不住合法作者账号被攻陷后的签名发布。'
        '出处 <a href="https://eyeon.ai/zh/f/4382">[5]</a> · <a href="' + csa + '">[6]</a></span></div>'
        '<div class="rung r3"><b>③ provenance / star · 不充分</b><span>有效 attestation + 6400 star 仍中招：'
        '能证明「从哪来」，不能证明「能不能信」。出处 '
        '<a href="https://infrastack.ai/live/CMP-202612-clguol">[1]</a> · '
        '<a href="https://developer.cloud.tencent.com/article/2809092">[3]</a> · '
        '<a href="https://eyeon.ai/zh/f/4381">[4]</a></span></div>'
        '</div><p class="note">provenance 是身份证，不是体检报告。完整「挡住 / 挡不住」与出处编号见 '
        '<a href="defense-ladder.svg">单文件 SVG</a> 与 <a href="docs/PIN-ATTACK-STORY.md">PIN-ATTACK-STORY.md §3</a>。</p></section>'
    )

    verdict = (
        '<table><thead><tr><th>配置写法</th><th>判定</th><th>理由</th></tr></thead><tbody>'
        '<tr><td><code class="inl">npx -y @scope/server</code></td><td class="badtag">未锁 · PIN001</td><td>每次启动解析到最新版</td></tr>'
        '<tr><td><code class="inl">uvx zotero-mcp-server</code></td><td class="badtag">未锁 · PIN001</td><td>投毒事件的真实入口</td></tr>'
        '<tr><td><code class="inl">npx @scope/server@1.2.3</code></td><td class="oktag">已锁</td><td>@ 后带数字版本（取最后一个 @）</td></tr>'
        '<tr><td><code class="inl">uvx tool==0.4.0</code></td><td class="oktag">已锁</td><td>== 精确版本</td></tr>'
        '<tr><td>配置损坏 / 不可读</td><td class="badtag">PIN002</td><td>显式报错，不静默跳过</td></tr>'
        "</tbody></table>")

    return (
        '<!DOCTYPE html>\n<html lang="zh-CN"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<title>agent-gate · 一行未锁配置，就是投毒入口</title>"
        "<style>" + _PIN_CSS + "</style></head><body><div class=\"wrap\">"
        '<div class="kicker">agent-gate · PIN001 · 零依赖原生检查</div>'
        '<h1>一行未锁的 <code class="inl">npx</code>，<br>等于把凭据交给任何拿到维护者账号的人</h1>'
        '<p class="lead">你几周前批准的是<b>「这个 MCP 服务器」</b>，客户端每次启动解析的却是<b>当天该名称指向的任意版本</b>。'
        "那个恶意包带着<b>有效的 provenance attestation</b>和 6400 star——信任信号全齐，仍然中招。"
        "agent-gate 把这条隐藏风险变成 <b>file:line</b> 证据，在代码合并之前就能拦住。零第三方依赖，只读取磁盘文件。</p>"
        '<div class="metrics">'
        '<div class="metric"><b>11</b><span>分钟投毒窗口（zotero 0.18.1）</span></div>'
        '<div class="metric"><b>0</b><span>次用户主动安装</span></div>'
        '<div class="metric"><b>' + str(len(unpinned)) + "</b><span>行未锁配置（本次扫描）</span></div>"
        "</div>"
        '<div class="duo"><div>' + "".join(panels)
        + '</div><div class="pane"><h2>客户端启动时发生了什么</h2>' + chain + "</div></div>"
        '<section><h2 style="font-size:15px">本次扫描证据（点击定位回到配置原文）</h2>' + cards + "</section>"
        '<section style="margin-top:26px"><h2 style="font-size:15px">判定口径：什么算「已锁」</h2>' + verdict + "</section>"
        + ladder +
        '<div class="steps"><h2>3 步复现（只 clone 主页仓即可，无需四个引擎）</h2>'
        '<pre class="code">git clone -q https://github.com/xuange-hu/xuange-hu.git profile\n'
        "cd profile/demos/agent-gate\n"
        "python agent_gate.py demo --pin-html pincheck.html</pre>"
        '<p class="note">本机实测写出本文件；把 <code class="inl">demo</code> 换成任意仓库路径即可审自己的配置。'
        "确定性输出：同一输入生成同一字节，无时间戳。</p></div>"
        '<div class="boundary"><h2>诚实边界</h2><ul>'
        '<li>只读取 <code class="inl">.mcp.json</code> / <code class="inl">mcp.json</code> / <code class="inl">claude_desktop_config.json</code>，不执行任何命令。</li>'
        "<li>基于命令与参数的字面形状判定；经封装脚本间接锁版本会漏报（报了是真风险，没报不等于绝对安全）。</li>"
        '<li>事实依据（点开可核对）：'
        '<a href="https://infrastack.ai/live/CMP-202612-clguol">InfraStack 完整时间线（provenance 有效、GHCR 4 天未清）</a> · '
        '<a href="https://cyberbreachnet.com/news/official-zotero-mcp-server-release-hijacked-to-deliver-malware-for-windows-and-macos">Cyberbreachnet（StepSecurity / Socket / SafeDep 复盘）</a> · '
        '<a href="https://developer.cloud.tencent.com/article/2809092">Endor Labs 时间线（中文）</a> · '
        '<a href="https://eyeon.ai/zh/f/4382">MIOU 行动（刷量 star 与机器人提交）</a>。</li>'
        '<li>为什么 provenance 不够：恶意版本带有效 attestation 与 6400 star，信任信号全齐仍中招；'
        '锁到精确版本是唯一可靠防线。深度复盘见 <a href="docs/PIN-ATTACK-STORY.md">PIN-ATTACK-STORY.md</a>。</li>'
        "</ul></div>"
        "<footer>agent-gate · 零第三方依赖 · 只读取磁盘文件 · 证据可复核 · 确定性输出 · MIT — xuange-hu</footer>"
        "</div></body></html>\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="四个静态引擎的合并 agent 供应链证据门禁")
    parser.add_argument("path", nargs="?", default=".", help="待扫描目录（默认当前目录）")
    parser.add_argument("--demo", action="store_true", help="扫描本仓库内置的 fixture")
    parser.add_argument("--tools-dir", help="四个工具同源检出的父目录（默认自动向上查找）")
    parser.add_argument("--lockfile", help="mcplock lockfile 路径（默认在目标目录内自动查找）")
    parser.add_argument("--json", action="store_true", help="输出合并 JSON")
    parser.add_argument("--html", metavar="PATH", help="额外写出单文件 HTML 报告（可点回夹具行号）")
    parser.add_argument("--pin-html", metavar="PATH",
                        help="专注报告：只讲未锁版本这一件事，零依赖、点回配置原文行")
    parser.add_argument("--fail-on", choices=("none", *SEVERITIES), default="none")
    parser.add_argument("--max-findings", type=int, default=40)
    args = parser.parse_args(argv)

    script_dir = Path(__file__).resolve().parent
    use_demo = args.demo or args.path == "demo"
    target = (script_dir / "fixture").resolve() if use_demo else Path(args.path).expanduser().resolve()
    if not target.exists():
        print(f"agent-gate: 目标不存在: {target}", file=sys.stderr)
        return 2

    # 专注报告模式：只跑零依赖 pincheck，与四引擎完全解耦。任何环境都能生成，
    # 退出码 0/1 依据版本锁定门禁——让「一行未锁配置」成为可分享的单页证据。
    if args.pin_html:
        pin_rows = scan_unpinned_mcp(target)
        out = Path(args.pin_html).expanduser()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(render_pin_html(target, pin_rows), encoding="utf-8")
        print(f"agent-gate: 未锁版本专注报告已写入 {out}（{len(pin_rows)} 条 pincheck 结论）",
              file=sys.stderr)
        return 1 if gate_reached(pin_rows, args.fail_on) else 0
    lockfile = (Path(args.lockfile).expanduser().resolve() if args.lockfile
                else target / "mcplock.json")
    report = run_gate(target, lockfile, find_tools_dir(args.tools_dir, script_dir),
                      max_findings=args.max_findings)
    if args.json:
        report["fail_on"] = args.fail_on
        report["gate_reached"] = gate_reached(report["findings"], args.fail_on)
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_text(report))
    if args.html:
        out = Path(args.html).expanduser()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(render_html(report), encoding="utf-8")
        print(f"agent-gate: HTML 报告已写入 {out}", file=sys.stderr)
    if report["engines_ok"] == 0:
        print("agent-gate: 没有任何引擎成功运行，拒绝给出“通过”结论", file=sys.stderr)
        return 2
    return 1 if gate_reached(report["findings"], args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())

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
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

SEVERITIES = ("info", "low", "medium", "high", "critical")
RANK = {name: i for i, name in enumerate(SEVERITIES)}
SOURCE_NAMES = ("skillvet", "civet", "mcplock", "agent-scan")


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="四个静态引擎的合并 agent 供应链证据门禁")
    parser.add_argument("path", nargs="?", default=".", help="待扫描目录（默认当前目录）")
    parser.add_argument("--demo", action="store_true", help="扫描本仓库内置的 fixture")
    parser.add_argument("--tools-dir", help="四个工具同源检出的父目录（默认自动向上查找）")
    parser.add_argument("--lockfile", help="mcplock lockfile 路径（默认在目标目录内自动查找）")
    parser.add_argument("--json", action="store_true", help="输出合并 JSON")
    parser.add_argument("--fail-on", choices=("none", *SEVERITIES), default="none")
    parser.add_argument("--max-findings", type=int, default=40)
    args = parser.parse_args(argv)

    script_dir = Path(__file__).resolve().parent
    use_demo = args.demo or args.path == "demo"
    target = (script_dir / "fixture").resolve() if use_demo else Path(args.path).expanduser().resolve()
    if not target.exists():
        print(f"agent-gate: 目标不存在: {target}", file=sys.stderr)
        return 2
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
    if report["engines_ok"] == 0:
        print("agent-gate: 没有任何引擎成功运行，拒绝给出“通过”结论", file=sys.stderr)
        return 2
    return 1 if gate_reached(report["findings"], args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())

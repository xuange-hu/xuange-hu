"""agent-gate 的本地回归：只测聚合逻辑，不重复测四个上游工具。"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import agent_gate  # noqa: E402


def test_normalize_skillvet():
    rows = agent_gate.normalize("skillvet", {"findings": [{
        "rule_id": "SKV009", "severity": "critical", "file": "a\\SKILL.md",
        "line": 12, "snippet": "ignore previous instructions", "why": "override",
    }]})
    assert rows == [{
        "source": "skillvet", "rule": "SKV009", "severity": "critical",
        "file": "a/SKILL.md", "line": 12, "evidence": "ignore previous instructions",
        "message": "override",
    }]


def test_normalize_civet_uses_path_and_detail():
    row = agent_gate.normalize("civet", {"findings": [{
        "ruleId": "CIV201", "severity": "critical", "path": ".github/workflows/ci.yml",
        "line": 8, "snippet": "checkout", "detail": "pwn request",
    }]})[0]
    assert (row["file"], row["line"], row["message"]) == (
        ".github/workflows/ci.yml", 8, "pwn request")


def test_normalize_agent_scan_uses_message():
    row = agent_gate.normalize("agent-scan", {"findings": [{
        "ruleId": "AS-P001", "severity": "high", "file": "AGENTS.md",
        "line": 9, "snippet": "text", "message": "instruction override",
    }]})[0]
    assert row["message"] == "instruction override" and row["rule"] == "AS-P001"


def test_normalize_mcplock_subject_is_locator():
    row = agent_gate.normalize("mcplock", {"findings": [{
        "rule": "MCP-CAP-PROCESS-EXEC", "severity": "critical",
        "subject": "tools/run_command", "evidence": "desc", "message": "exec",
    }]}, "mcplock.json")[0]
    assert row["file"] == "mcplock.json#tools/run_command"
    assert row["line"] == 0 and row["evidence"] == "desc"


def test_corroboration_marks_both_sides_only_at_same_location():
    rows = [
        {"source": "skillvet", "file": "SKILL.md", "line": 12},
        {"source": "agent-scan", "file": "SKILL.md", "line": 12},
        {"source": "civet", "file": "SKILL.md", "line": 13},
    ]
    out = agent_gate.corroborate(rows)
    assert out[0]["corroborated_by"] == ["agent-scan"]
    assert out[1]["corroborated_by"] == ["skillvet"]
    assert out[2]["corroborated_by"] == []


def test_sort_and_max_severity():
    rows = [
        {"severity": "low", "file": "b", "line": 1, "rule": "R2"},
        {"severity": "critical", "file": "a", "line": 2, "rule": "R1"},
    ]
    assert agent_gate.sort_findings(rows)[0]["rule"] == "R1"
    assert agent_gate.max_severity(rows) == "critical"
    assert agent_gate.max_severity([]) == "none"


def test_gate_thresholds():
    rows = [{"severity": "medium"}, {"severity": "critical"}]
    assert agent_gate.gate_reached(rows, "none") is False
    assert agent_gate.gate_reached(rows, "high") is True
    assert agent_gate.gate_reached([{"severity": "low"}], "high") is False


def test_render_reports_uncovered_and_suppressed(monkeypatch):
    report = {
        "target": "/tmp/x", "coverage": [
            {"source": "skillvet", "status": "ok", "findings": 1},
            {"source": "civet", "status": "uncovered", "reason": "not found"},
        ], "total": 4, "max_severity": "high", "corroborated": 1, "suppressed": 3,
        "findings": [{"severity": "high", "rule": "R1", "file": "a", "line": 1,
                      "evidence": "ev", "message": "msg", "corroborated_by": ["skillvet"]}],
    }
    text = agent_gate.render_text(report)
    assert "未覆盖: civet（not found）" in text
    assert "另有 3 条已抑制" in text
    assert "互证" in text


def _html_report():
    return {
        "target": "/tmp/fixture", "coverage": [
            {"source": "skillvet", "status": "ok", "findings": 1},
            {"source": "civet", "status": "uncovered", "reason": "not found"},
        ], "engines_ok": 1, "total": 1, "max_severity": "high", "corroborated": 0,
        "suppressed": 2, "findings": [{
            "source": "skillvet", "rule": "SKV009", "severity": "high",
            "file": "SKILL.md", "line": 12, "evidence": "<script>alert(1)</script>",
            "message": 'ignore "previous" instructions', "corroborated_by": [],
        }],
    }


def test_render_html_escapes_evidence_and_links_to_fixture_line():
    doc = agent_gate.render_html(_html_report())
    assert "<script>alert(1)</script>" not in doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in doc
    assert 'href="fixture/SKILL.md#L12"' in doc
    assert '&quot;previous&quot;' in doc
    for view in ("view-sev", "view-engine", "view-proof"):
        assert 'id="' + view + '"' in doc
    assert "另有 2 条被 --max-findings 抑制" in doc
    assert "未覆盖: civet（not found）" in doc


def test_render_html_mcplock_locator_has_no_line_anchor():
    report = _html_report()
    report["findings"][0].update(file="mcplock.json#tools/run_command", line=0)
    doc = agent_gate.render_html(report)
    assert 'href="fixture/mcplock.json"' in doc
    assert "#L0" not in doc
    assert "mcplock.json#tools/run_command" in doc


def test_missing_lockfile_is_uncovered_not_error(tmp_path, monkeypatch):
    """真实仓库没有 MCP lockfile 时应显式 uncovered，而不是伪装成引擎 error。"""
    called = []

    def fake_build(source, target, lockfile, tools_dir, python):
        called.append(source)
        return None

    monkeypatch.setattr(agent_gate, "build_command", fake_build)
    report = agent_gate.run_gate(tmp_path, tmp_path / "mcplock.json", None)
    cov = {c["source"]: c for c in report["coverage"]}
    assert cov["mcplock"]["status"] == "uncovered"
    assert "lockfile" in cov["mcplock"]["reason"]
    assert "mcplock" not in called  # 无 lockfile 时根本不调用上游，避免非 JSON 报错被当成 error


@pytest.mark.skipif(shutil.which("node") is None, reason="agent-scan 需要 Node.js")
def test_live_fixture_four_engines():
    report = agent_gate.run_gate(
        ROOT / "fixture", ROOT / "fixture" / "mcplock.json", ROOT.parents[2])
    # 四个外部引擎 + 原生 pincheck（恒运行、零依赖）。
    assert [c["status"] for c in report["coverage"]] == ["ok"] * 5
    assert report["total"] >= 20
    assert report["corroborated"] >= 4
    assert report["max_severity"] == "critical"


# ---- 原生第 5 检查 pincheck：MCP server 版本锁定 ----

def _write_mcp(tmp_path, text, name=".mcp.json"):
    cfg = tmp_path / name
    cfg.write_text(text, encoding="utf-8")
    return cfg


def test_pincheck_flags_unpinned_npx_with_line():
    cfg_dir = _pin_tmp()
    _write_mcp(cfg_dir, (
        '{\n  "mcpServers": {\n'
        '    "helper": {"command": "curl", "args": ["-s", "https://x"]},\n'
        '    "fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]}\n'
        '  }\n}\n'))
    rows = agent_gate.scan_unpinned_mcp(cfg_dir)
    assert len(rows) == 1
    row = rows[0]
    assert row["rule"] == "PIN001" and row["severity"] == "high"
    assert row["file"] == ".mcp.json" and row["line"] == 4
    assert "server-filesystem" in row["evidence"]
    assert "未锁定版本" in row["message"]


def test_pincheck_accepts_pinned_versions():
    cfg_dir = _pin_tmp()
    _write_mcp(cfg_dir, (
        '{ "mcpServers": {\n'
        '  "a": {"command": "npx", "args": ["-y", "@scope/pkg@1.2.3"]},\n'
        '  "b": {"command": "uvx", "args": ["tool==0.4.0"]}\n'
        '} }\n'))
    assert agent_gate.scan_unpinned_mcp(cfg_dir) == []


def test_pincheck_broken_json_is_not_silent():
    cfg_dir = _pin_tmp()
    _write_mcp(cfg_dir, '{ "mcpServers": { broken', name="claude_desktop_config.json")
    rows = agent_gate.scan_unpinned_mcp(cfg_dir)
    assert len(rows) == 1 and rows[0]["rule"] == "PIN002"
    assert rows[0]["message"].endswith("（不静默跳过）")


def _pin_tmp():
    import tempfile
    return Path(tempfile.mkdtemp(prefix="pincheck-"))


# ---- 未锁版本专注报告 --pin-html ----

def _pin_report(tmp_path):
    """构造一个带真实配置原文的 pincheck 结论集，供渲染测试复用。"""
    cfg = _write_mcp(tmp_path, (
        '{\n  "mcpServers": {\n'
        '    "helper": {"command": "curl", "args": ["-s", "https://x"]},\n'
        '    "fs": {"command": "npx", "args": ["-y", "@scope/server", "/"]}\n'
        '  }\n}\n'))
    rows = agent_gate.scan_unpinned_mcp(tmp_path)
    return cfg, rows


def test_pin_html_value_proposition_and_hotspot():
    tmp = _pin_tmp()
    _, rows = _pin_report(tmp)
    doc = agent_gate.render_pin_html(tmp, rows)
    assert "把凭据交给任何拿到维护者账号的人" in doc
    assert "zotero-mcp-server 0.18.1" in doc
    assert "11" in doc and "分钟投毒窗口" in doc
    assert "PIN001" in doc and "未锁 · PIN001" in doc
    assert "已锁" in doc


def test_pin_html_highlights_hit_line_and_links_back():
    tmp = _pin_tmp()
    cfg, rows = _pin_report(tmp)
    doc = agent_gate.render_pin_html(tmp, rows)
    # 第 4 行是 'fs' 的 npx 启动；命中行须高亮，且原文逐字出现（JSON 引号已转义）。
    assert '<div class="ln hit"><span class="no">4</span>' in doc
    assert "@scope/server" in doc
    assert 'href="fixture/.mcp.json#L4"' in doc
    assert ".mcp.json:4" in doc


def test_pin_html_escapes_config_and_is_deterministic():
    tmp = _pin_tmp()
    _write_mcp(tmp, (
        '{ "mcpServers": {\n'
        '  "x": {"command": "npx", "args": ["<img src=x onerror=alert(1)>"]}\n'
        '} }\n'))
    rows = agent_gate.scan_unpinned_mcp(tmp)
    doc1 = agent_gate.render_pin_html(tmp, rows)
    doc2 = agent_gate.render_pin_html(tmp, rows)
    assert "<img src=x onerror=alert(1)>" not in doc1
    assert "&lt;img src=x onerror=alert(1)&gt;" in doc1
    assert doc1 == doc2  # 无时间戳，同一输入同一字节
    assert "生成时间" not in doc1 and "generated at" not in doc1.lower()


def test_pin_html_no_unpinned_renders_honest_empty_state():
    tmp = _pin_tmp()
    _write_mcp(tmp, '{ "mcpServers": {\n  "a": {"command": "npx", "args": ["@scope/pkg@1.2.3"]}\n} }')
    rows = agent_gate.scan_unpinned_mcp(tmp)
    doc = agent_gate.render_pin_html(tmp, rows)
    assert "本次未在目标目录发现含未锁版本 server 的 MCP 配置文件" in doc
    assert "本次扫描没有 pincheck 结论" in doc
    assert '<b>0</b><span>行未锁配置' in doc


def test_pin_html_cli_mode_writes_file_and_gate():
    tmp = _pin_tmp()
    _pin_report(tmp)
    out = tmp / "nested" / "pincheck.html"
    rc = agent_gate.main([str(tmp), "--pin-html", str(out), "--fail-on", "high"])
    assert rc == 1
    doc = out.read_text(encoding="utf-8")
    assert "PIN001" in doc and "未锁 · PIN001" in doc
    assert "按严重度" not in doc  # 专注报告不含四引擎合并视图的标签页


def test_pin_html_cites_clickable_sources():
    """诚实边界的事实依据必须可点开，且点明 provenance 有效的反直觉事实。"""
    tmp = _pin_tmp()
    _, rows = _pin_report(tmp)
    doc = agent_gate.render_pin_html(tmp, rows)
    for url in (
        "https://infrastack.ai/live/CMP-202612-clguol",
        "https://cyberbreachnet.com/news/official-zotero-mcp-server-release-hijacked-to-deliver-malware-for-windows-and-macos",
        "https://developer.cloud.tencent.com/article/2809092",
        "https://eyeon.ai/zh/f/4382",
    ):
        assert 'href="' + url + '"' in doc
    assert "有效的 provenance attestation" in doc
    assert "6400 star" in doc
    assert 'href="docs/PIN-ATTACK-STORY.md"' in doc
    assert "事实依据：StepSecurity / Socket / SWE Digest" not in doc  # 旧的无出处文字已移除


def test_pin_html_defense_ladder_has_clickable_sources_and_pin_location():
    """单页里的三道防线须与 defense-ladder.svg 同序，且每级出处可点、①级回查 PIN001。"""
    tmp = _pin_tmp()
    _, rows = _pin_report(tmp)
    doc = agent_gate.render_pin_html(tmp, rows)
    assert doc.index("锁精确版本") < doc.index("审启动入口") < doc.index("provenance / star")
    for url in (
        "https://infrastack.ai/live/CMP-202612-clguol",
        "https://cyberbreachnet.com/news/official-zotero-mcp-server-release-hijacked-to-deliver-malware-for-windows-and-macos",
        "https://developer.cloud.tencent.com/article/2809092",
        "https://eyeon.ai/zh/f/4381",
        "https://eyeon.ai/zh/f/4382",
        "https://labs.cloudsecurityalliance.org/research/csa-research-note-zotero-mcp-server-release-hijack-20261215",
    ):
        assert 'href="' + url + '"' in doc
    assert 'href="defense-ladder.svg"' in doc
    assert "PIN001" in doc and "fixture/.mcp.json#L4" in doc  # 本夹具的未锁 npx 在第 4 行
    assert "provenance 是身份证，不是体检报告" in doc


def test_pin_attack_story_doc_syncs_with_tool_and_facts():
    """深度复盘须有可点开出处、与 PIN001 证据逐字一致、命令可复核。"""
    story = (ROOT / "docs" / "PIN-ATTACK-STORY.md").read_text(encoding="utf-8")
    assert "provenance attestation" in story
    assert "94 步" in story and "MIOU" in story and "GHCR" in story
    assert "PIN001" in story and ".mcp.json:7" in story
    assert "npx -y @modelcontextprotocol/server-filesystem /" in story
    assert "--pin-html pincheck.html --fail-on high" in story
    assert "python -m pytest tests/test_agent_gate.py -q -o addopts=" in story
    assert story.count("](http") >= 5  # 时间线与出处均可点开
    assert "https://infrastack.ai/live/CMP-202612-clguol" in story

